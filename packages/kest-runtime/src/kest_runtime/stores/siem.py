from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

import httpx

from kest_runtime._internal_io import internal_io_scope
from kest_runtime.errors import KestDeniedError
from kest_runtime.otel import KestTelemetry

logger = logging.getLogger(__name__)

_SCOPE_NAME = "kest.ledger"
_SCOPE_VERSION = "2.1.0"
_MAX_RESPONSE_BODY_BYTES = 1024 * 1024  # 1 MiB
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_SANITIZE_STORE_ID_RE = re.compile(r"[^A-Za-z0-9._-]")
_NONNEG_INT_STR_RE = re.compile(r"\A[0-9]+\Z")
_TRACE_ID_HEX_RE = re.compile(r"\A[0-9a-fA-F]{32}\Z")

_URL_USERINFO_RE = re.compile(r"(https?://)([^/\s@]+)@")
_URL_QUERY_RE = re.compile(r"(https?://[^\s?#\"']+)\?[^\s\"']*")
_URL_FRAGMENT_RE = re.compile(r"(https?://[^\s?#\"']+)#[^\s\"']*")
_AUTH_HEADER_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])(["']?authorization["']?\s*[:=]\s*)"""
    r"""(?:"[^"]*"|'[^']*'|(?:(?:bearer|basic|token|apikey|api_key)\s+)?[^\s,;"'}\]]+)"""
)
_BEARER_RE = re.compile(r"""(?i)\b(bearer\s+|basic\s+)(?:"[^"]*"|'[^']*'|[^\s,;"'}\]]+)""")
_SECRET_KV_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_])"""
    r"""(["']?(?:x-)?(?:api[_-]?key|access[_-]?token|token|secret|password)["']?\s*[:=]\s*)"""
    r"""(?:"[^"]*"|'[^']*'|[^\s,;"'&}\]]+)"""
)


def sanitize_store_id(val: str | None) -> str:
    """Sanitize a store identifier / db stem for SIEM resource attribution."""
    return _SANITIZE_STORE_ID_RE.sub("_", val or "unknown")


def scrub_tailer_error(message: str) -> str:
    """Scrub URL credentials, query/fragment strings, and auth headers/tokens from error messages."""
    cleaned = message.replace("\r", " ").replace("\n", " ").strip()
    cleaned = _URL_USERINFO_RE.sub(r"\1***@", cleaned)
    cleaned = _URL_QUERY_RE.sub(r"\1?<redacted>", cleaned)
    cleaned = _URL_FRAGMENT_RE.sub(r"\1#<redacted>", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1<redacted>", cleaned)
    cleaned = _BEARER_RE.sub(r"\1<redacted>", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1<redacted>", cleaned)
    if len(cleaned) > 512:
        cleaned = cleaned[:509] + "..."
    return cleaned


@dataclass(frozen=True)
class TailerConfig:
    batch_size: int = 100
    poll_interval_seconds: float = 0.5
    cursor_flush_interval_seconds: float = 1.0
    retry_base_seconds: float = 1.0
    retry_max_seconds: float = 60.0

    def __post_init__(self) -> None:
        if (
            isinstance(self.batch_size, bool)
            or not isinstance(self.batch_size, int)
            or self.batch_size <= 0
        ):
            raise ValueError(f"batch_size must be a positive integer, got {self.batch_size!r}")

        float_fields = (
            ("poll_interval_seconds", self.poll_interval_seconds),
            ("cursor_flush_interval_seconds", self.cursor_flush_interval_seconds),
            ("retry_base_seconds", self.retry_base_seconds),
            ("retry_max_seconds", self.retry_max_seconds),
        )
        for name, val in float_fields:
            if (
                isinstance(val, bool)
                or not isinstance(val, (int, float))
                or not math.isfinite(val)
                or val <= 0
            ):
                raise ValueError(f"{name} must be a positive finite number, got {val!r}")

        if self.retry_base_seconds > self.retry_max_seconds:
            raise ValueError("TailerConfig requires retry_base_seconds <= retry_max_seconds")


@dataclass(frozen=True)
class LedgerLogRecord:
    """Zero-payload, zero-secret signed decision log record exported to SIEM."""

    generation: int
    rowid: int
    entry_id: str
    session_id: str
    seq: int
    event_kind: str
    denial_code: str | None
    entry_sha256: str
    jws_compact: str
    trace_id: str | None
    agent_id: str
    worker_instance_id: str
    store_id: str
    created_at_utc: int


class LedgerLogSink(Protocol):
    @property
    def name(self) -> str: ...

    async def export_batch(self, records: Sequence[LedgerLogRecord]) -> bool: ...


@dataclass(frozen=True)
class TailerTopology:
    active_generation: int
    surviving_generations: tuple[int, ...]
    active_max_rowid: int
    sealed_entry_count: dict[int, int]
    rotation_enabled: bool


@dataclass(frozen=True)
class TailerReadResult:
    status: Literal["ok", "missing"]
    records: tuple[LedgerLogRecord, ...]
    is_sealed: bool


class TailerStoreHooks(Protocol):
    """Internal hooks exposed by SqliteCoalescedStore to LedgerTailer."""

    async def load_tailer_cursor(self, sink_name: str) -> tuple[int, int] | None: ...

    async def persist_tailer_cursor(
        self,
        sink_name: str,
        last_generation: int,
        last_rowid: int,
        now_utc: int,
    ) -> bool: ...

    def get_tailer_topology_sync(self) -> TailerTopology: ...

    def is_generation_ready_sync(self, generation: int) -> bool: ...

    def read_tailer_batch_sync(
        self,
        generation: int,
        after_rowid: int,
        batch_size: int,
    ) -> TailerReadResult: ...


def _is_valid_non_zero_trace_id(trace_id: str | None) -> bool:
    if not trace_id or trace_id == "0" * 32:
        return False
    return _TRACE_ID_HEX_RE.fullmatch(trace_id) is not None and int(trace_id, 16) != 0


def _parse_trace_id_int(trace_id: str | None) -> int:
    if trace_id is None or not _is_valid_non_zero_trace_id(trace_id):
        return 0
    return int(trace_id, 16)


def _record_is_warn(record: LedgerLogRecord) -> bool:
    return record.event_kind in ("DENY", "INDETERMINATE") or bool(record.denial_code)


def _group_records_by_identity(
    records: Sequence[LedgerLogRecord],
) -> list[tuple[tuple[str, str, str], list[LedgerLogRecord]]]:
    grouped: dict[tuple[str, str, str], list[LedgerLogRecord]] = {}
    for rec in records:
        key = (rec.agent_id, rec.worker_instance_id, rec.store_id)
        grouped.setdefault(key, []).append(rec)
    return list(grouped.items())


def _build_otlp_json_payload(records: Sequence[LedgerLogRecord]) -> dict[str, Any]:
    resource_logs: list[dict[str, Any]] = []
    for (agent_id, worker_instance_id, store_id), group_recs in _group_records_by_identity(records):
        log_entries: list[dict[str, Any]] = []
        for rec in group_recs:
            time_unix_nano = str(int(rec.created_at_utc) * 1_000_000_000)
            is_warn = _record_is_warn(rec)
            log_entry: dict[str, Any] = {
                "timeUnixNano": time_unix_nano,
                "observedTimeUnixNano": time_unix_nano,
                "severityNumber": 13 if is_warn else 9,
                "severityText": "WARN" if is_warn else "INFO",
                "body": {"stringValue": rec.jws_compact},
                "attributes": [
                    {"key": "kest.entry_id", "value": {"stringValue": rec.entry_id}},
                    {"key": "kest.session_id", "value": {"stringValue": rec.session_id}},
                    {"key": "kest.event_kind", "value": {"stringValue": rec.event_kind}},
                    {"key": "kest.denial_code", "value": {"stringValue": rec.denial_code or ""}},
                    {"key": "kest.entry_sha256", "value": {"stringValue": rec.entry_sha256}},
                    {"key": "kest.seq", "value": {"intValue": str(int(rec.seq))}},
                    {"key": "kest.generation", "value": {"intValue": str(int(rec.generation))}},
                    {"key": "kest.rowid", "value": {"intValue": str(int(rec.rowid))}},
                ],
            }
            if rec.trace_id is not None and _is_valid_non_zero_trace_id(rec.trace_id):
                log_entry["traceId"] = rec.trace_id.lower()
            log_entries.append(log_entry)

        resource_logs.append(
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": agent_id}},
                        {"key": "kest.agent_id", "value": {"stringValue": agent_id}},
                        {
                            "key": "kest.worker_instance_id",
                            "value": {"stringValue": worker_instance_id},
                        },
                        {"key": "kest.store_id", "value": {"stringValue": store_id}},
                    ]
                },
                "scopeLogs": [
                    {
                        "scope": {"name": _SCOPE_NAME, "version": _SCOPE_VERSION},
                        "logRecords": log_entries,
                    }
                ],
            }
        )
    return {"resourceLogs": resource_logs}


def _is_zero_rejected_records(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return val == 0
    if isinstance(val, str):
        return _NONNEG_INT_STR_RE.fullmatch(val) is not None and int(val) == 0
    return False


class OtlpHttpJsonLogSink:
    """Zero-extra-dependency OTLP/HTTP JSON log exporter reusing httpx."""

    def __init__(
        self,
        endpoint: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 5.0,
        allow_insecure_http: bool = False,
        name: str = "otlp-http-json",
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name must be a non-empty string")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError(
                f"timeout_seconds must be a positive finite number, got {timeout_seconds!r}"
            )
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise ValueError("endpoint must be a non-empty http/https URL")

        parsed = urllib.parse.urlsplit(endpoint.strip())
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"unsupported OTLP endpoint scheme: {parsed.scheme!r}")
        hostname = parsed.hostname
        if not hostname:
            raise ValueError("OTLP endpoint must include a non-empty hostname")
        # Validate port if present (raises ValueError on invalid port)
        port = parsed.port

        if scheme == "http" and hostname.lower() not in _LOOPBACK_HOSTS and not allow_insecure_http:
            raise ValueError(
                "cleartext http:// OTLP endpoint is rejected for non-loopback hosts unless "
                "allow_insecure_http=True"
            )

        clean_path = parsed.path.rstrip("/")
        final_path = clean_path if clean_path.endswith("/v1/logs") else f"{clean_path}/v1/logs"
        self._url = urllib.parse.urlunsplit((scheme, parsed.netloc, final_path, parsed.query, ""))
        host_fmt = f"[{hostname}]" if ":" in hostname else hostname
        port_fmt = f":{port}" if port is not None else ""
        self._scrubbed_endpoint = f"{scheme}://{host_fmt}{port_fmt}{final_path}"

        self._headers: dict[str, str] = dict(headers) if headers is not None else {}
        self._timeout_seconds = float(timeout_seconds)
        self._owns_client: bool = client is None
        self._client_closed = False
        if client is None:
            with internal_io_scope():
                self._client = httpx.AsyncClient(
                    follow_redirects=False,
                    timeout=self._timeout_seconds,
                )
        else:
            self._client = client

        self._name = name
        self.last_error: str | None = None

    @property
    def name(self) -> str:
        return self._name

    @property
    def endpoint(self) -> str:
        return self._url

    def __repr__(self) -> str:
        return f"OtlpHttpJsonLogSink(endpoint={self._scrubbed_endpoint!r}, name={self._name!r})"

    async def aclose(self) -> None:
        if self._owns_client and not self._client_closed:
            self._client_closed = True
            with internal_io_scope():
                await self._client.aclose()

    async def _read_bounded_body(self, resp: httpx.Response) -> bytes | None:
        cl_header = resp.headers.get("content-length") if hasattr(resp, "headers") else None
        if cl_header is not None:
            with contextlib.suppress(ValueError):
                if int(cl_header) > _MAX_RESPONSE_BODY_BYTES:
                    return None

        chunks: list[bytes] = []
        total = 0
        async for chunk in resp.aiter_bytes(chunk_size=65_536):
            total += len(chunk)
            if total > _MAX_RESPONSE_BODY_BYTES:
                return None
            chunks.append(chunk)
        return b"".join(chunks)

    async def export_batch(self, records: Sequence[LedgerLogRecord]) -> bool:
        if not records:
            self.last_error = None
            return True

        payload = _build_otlp_json_payload(records)
        req_headers = dict(self._headers) if self._headers else None

        async def _send_and_read() -> tuple[int, bytes | None]:
            async with self._client.stream(
                "POST",
                self._url,
                json=payload,
                headers=req_headers,
                follow_redirects=False,
                timeout=self._timeout_seconds,
            ) as resp:
                status = int(resp.status_code)
                if not (200 <= status < 300):
                    return (status, None)
                body = await self._read_bounded_body(resp)
                return (status, body)

        try:
            if self._owns_client:
                with internal_io_scope():
                    status_code, raw_body = await _send_and_read()
            else:
                status_code, raw_body = await _send_and_read()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate transport/client failures with scrubbed template
            self.last_error = (
                f"OTLP HTTP export to {self._scrubbed_endpoint} failed: {type(exc).__name__}"
            )
            return False

        if not (200 <= status_code < 300):
            self.last_error = (
                f"OTLP HTTP export to {self._scrubbed_endpoint} returned HTTP {status_code}"
            )
            return False

        if raw_body is None:
            self.last_error = (
                f"OTLP HTTP export to {self._scrubbed_endpoint} exceeded 1 MiB response body limit"
            )
            return False

        if not raw_body.strip():
            self.last_error = None
            return True

        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.last_error = (
                f"OTLP HTTP export to {self._scrubbed_endpoint} returned malformed JSON"
            )
            return False

        if not isinstance(parsed, dict):
            self.last_error = (
                f"OTLP HTTP export to {self._scrubbed_endpoint} returned non-object JSON"
            )
            return False

        partial = parsed.get("partialSuccess")
        if partial is not None:
            if not isinstance(partial, dict):
                self.last_error = (
                    f"OTLP HTTP export to {self._scrubbed_endpoint} returned invalid partialSuccess"
                )
                return False
            if (
                "rejectedLogRecords" in partial
                and partial["rejectedLogRecords"] is not None
                and not _is_zero_rejected_records(partial["rejectedLogRecords"])
            ):
                self.last_error = (
                    f"OTLP HTTP export to {self._scrubbed_endpoint} reported rejected records"
                )
                return False

        self.last_error = None
        return True


@dataclass(frozen=True)
class _ShimResource:
    attributes: dict[str, str]


@dataclass(frozen=True)
class _ShimInstrumentationScope:
    name: str
    version: str


@dataclass(frozen=True)
class _ShimLogRecord:
    timestamp: int
    observed_timestamp: int
    trace_id: int
    span_id: int
    trace_flags: int
    severity_number: int
    severity_text: str
    body: str
    attributes: dict[str, str | int]


@dataclass(frozen=True)
class _ShimReadableLogRecord:
    log_record: _ShimLogRecord
    resource: _ShimResource
    instrumentation_scope: _ShimInstrumentationScope


def _load_otel_sdk_log_types() -> tuple[Any, Any, Any, Any, Any, Any, Any] | None:
    """Optionally load opentelemetry-sdk log types without requiring opentelemetry-sdk."""
    try:
        from opentelemetry.context import Context
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.util.instrumentation import InstrumentationScope
        from opentelemetry.trace import TraceFlags
    except ImportError:
        return None

    try:
        from opentelemetry.logs import LogRecord, SeverityNumber
        from opentelemetry.sdk.logs import ReadableLogRecord

        return (
            ReadableLogRecord,
            LogRecord,
            SeverityNumber,
            Resource,
            InstrumentationScope,
            Context,
            TraceFlags,
        )
    except ImportError:
        pass

    try:
        from opentelemetry._logs import LogRecord as LegacyApiLogRecord
        from opentelemetry._logs import SeverityNumber as LegacySeverityNumber
        from opentelemetry.sdk._logs import ReadableLogRecord as LegacyReadable

        return (
            LegacyReadable,
            LegacyApiLogRecord,
            LegacySeverityNumber,
            Resource,
            InstrumentationScope,
            Context,
            TraceFlags,
        )
    except ImportError:
        return None


def _is_otel_export_success(res: Any) -> bool:
    if isinstance(res, bool):
        return False
    if getattr(res, "name", None) == "SUCCESS":
        return True
    val = getattr(res, "value", res)
    if isinstance(val, bool):
        return False
    return bool(val == 0)


class OtelLogExporterSink:
    """Adapter wrapping a caller-supplied OpenTelemetry LogExporter (optional SDK dep)."""

    def __init__(self, exporter: Any, *, name: str = "otel-log-exporter") -> None:
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name must be a non-empty string")
        if not callable(getattr(exporter, "export", None)):
            raise TypeError("exporter must expose a callable export(batch) method")
        self._exporter = exporter
        self._name = name
        self.last_error: str | None = None

    @property
    def name(self) -> str:
        return self._name

    def _translate_batch(self, records: Sequence[LedgerLogRecord]) -> list[Any]:
        sdk_types = _load_otel_sdk_log_types()
        translated: list[Any] = []

        for (agent_id, worker_instance_id, store_id), group_recs in _group_records_by_identity(
            records
        ):
            resource_attrs: dict[str, str] = {
                "service.name": agent_id,
                "kest.agent_id": agent_id,
                "kest.worker_instance_id": worker_instance_id,
                "kest.store_id": store_id,
            }
            if sdk_types is not None:
                (
                    readable_cls,
                    log_record_cls,
                    severity_enum,
                    resource_cls,
                    scope_cls,
                    context_cls,
                    trace_flags_cls,
                ) = sdk_types
                resource = resource_cls.create(resource_attrs)
                scope = scope_cls(_SCOPE_NAME, _SCOPE_VERSION)
                for rec in group_recs:
                    ts_ns = int(rec.created_at_utc) * 1_000_000_000
                    is_warn = _record_is_warn(rec)
                    sev_num = severity_enum.WARN if is_warn else severity_enum.INFO
                    sev_text = "WARN" if is_warn else "INFO"
                    attrs: dict[str, str | int] = {
                        "kest.entry_id": rec.entry_id,
                        "kest.session_id": rec.session_id,
                        "kest.event_kind": rec.event_kind,
                        "kest.denial_code": rec.denial_code or "",
                        "kest.entry_sha256": rec.entry_sha256,
                        "kest.seq": int(rec.seq),
                        "kest.generation": int(rec.generation),
                        "kest.rowid": int(rec.rowid),
                    }
                    try:
                        log_rec = log_record_cls(
                            timestamp=ts_ns,
                            observed_timestamp=ts_ns,
                            context=context_cls(),
                            severity_number=sev_num,
                            severity_text=sev_text,
                            body=rec.jws_compact,
                            attributes=attrs,
                        )
                    except TypeError:
                        log_rec = log_record_cls(
                            timestamp=ts_ns,
                            observed_timestamp=ts_ns,
                            severity_number=sev_num,
                            severity_text=sev_text,
                            body=rec.jws_compact,
                            attributes=attrs,
                        )
                    log_rec.trace_id = _parse_trace_id_int(rec.trace_id)
                    log_rec.span_id = 0
                    log_rec.trace_flags = trace_flags_cls(0)
                    translated.append(
                        readable_cls(
                            log_record=log_rec,
                            resource=resource,
                            instrumentation_scope=scope,
                        )
                    )
            else:
                shim_resource = _ShimResource(attributes=resource_attrs)
                shim_scope = _ShimInstrumentationScope(name=_SCOPE_NAME, version=_SCOPE_VERSION)
                for rec in group_recs:
                    ts_ns = int(rec.created_at_utc) * 1_000_000_000
                    is_warn = _record_is_warn(rec)
                    attrs = {
                        "kest.entry_id": rec.entry_id,
                        "kest.session_id": rec.session_id,
                        "kest.event_kind": rec.event_kind,
                        "kest.denial_code": rec.denial_code or "",
                        "kest.entry_sha256": rec.entry_sha256,
                        "kest.seq": int(rec.seq),
                        "kest.generation": int(rec.generation),
                        "kest.rowid": int(rec.rowid),
                    }
                    shim_lr = _ShimLogRecord(
                        timestamp=ts_ns,
                        observed_timestamp=ts_ns,
                        trace_id=_parse_trace_id_int(rec.trace_id),
                        span_id=0,
                        trace_flags=0,
                        severity_number=13 if is_warn else 9,
                        severity_text="WARN" if is_warn else "INFO",
                        body=rec.jws_compact,
                        attributes=attrs,
                    )
                    translated.append(
                        _ShimReadableLogRecord(
                            log_record=shim_lr,
                            resource=shim_resource,
                            instrumentation_scope=shim_scope,
                        )
                    )
        return translated

    async def export_batch(self, records: Sequence[LedgerLogRecord]) -> bool:
        if not records:
            self.last_error = None
            return True

        otel_batch = self._translate_batch(records)
        # Execute synchronous caller-supplied exporter.export(batch) outside internal_io_scope().
        try:
            res = await asyncio.to_thread(self._exporter.export, otel_batch)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - isolate caller exporter errors
            self.last_error = scrub_tailer_error(
                f"OTel log exporter {self._name!r} raised {type(exc).__name__}"
            )
            return False

        if not _is_otel_export_success(res):
            self.last_error = scrub_tailer_error(
                f"OTel log exporter {self._name!r} returned non-success result"
            )
            return False

        self.last_error = None
        return True


class LedgerTailer:
    """Managed background asyncio.Task streaming committed SQLite ledger rows to a LedgerLogSink."""

    def __init__(
        self,
        *,
        hooks: TailerStoreHooks,
        sink: LedgerLogSink,
        config: TailerConfig | None = None,
        telemetry: KestTelemetry | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self._hooks = hooks
        self._sink = sink
        self._config = config if config is not None else TailerConfig()
        self._telemetry = telemetry
        self._clock: Callable[[], int] = clock if clock is not None else (lambda: int(time.time()))

        self._lock = threading.Lock()
        self._cursor_initialized = False
        self._cursor_generation = 1
        self._cursor_rowid = 0
        self._cursor_dirty = False
        self._last_cursor_flush_mono = 0.0
        self._last_error: str | None = None
        self._skipped_segments_total = 0

        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake_event: asyncio.Event | None = None
        self._stop_event: asyncio.Event | None = None
        self._task: asyncio.Task[None] | None = None

    @property
    def is_running(self) -> bool:
        return self._task is not None and not self._task.done()

    def _compute_lag_entries(self) -> int:
        topo = self._hooks.get_tailer_topology_sync()
        with self._lock:
            cur_gen = self._cursor_generation
            cur_rowid = self._cursor_rowid
        active_gen = topo.active_generation
        if cur_gen == active_gen:
            return max(0, topo.active_max_rowid - cur_rowid)
        if cur_gen < active_gen:
            cur_gen_rem = max(0, topo.sealed_entry_count.get(cur_gen, 0) - cur_rowid)
            middle_total = sum(
                cnt for g, cnt in topo.sealed_entry_count.items() if cur_gen < g < active_gen
            )
            return cur_gen_rem + middle_total + topo.active_max_rowid
        return 0

    def health_snapshot(self) -> tuple[int, str | None, int]:
        lag = self._compute_lag_entries()
        with self._lock:
            return (lag, self._last_error, self._skipped_segments_total)

    def _emit_telemetry(
        self,
        *,
        error_delta: int = 0,
        skipped_segments_delta: int = 0,
    ) -> None:
        if self._telemetry is not None:
            self._telemetry.record_otlp_tailer_state(
                lag_entries=self._compute_lag_entries(),
                error_delta=error_delta,
                skipped_segments_delta=skipped_segments_delta,
            )

    async def initialize_cursor(self) -> None:
        persisted = await self._hooks.load_tailer_cursor(self._sink.name)
        topo = self._hooks.get_tailer_topology_sync()
        earliest_gen = (
            topo.surviving_generations[0] if topo.surviving_generations else topo.active_generation
        )
        skipped = 0
        clamped_from: int | None = None
        with self._lock:
            if persisted is None:
                self._cursor_generation = earliest_gen
                self._cursor_rowid = 0
                self._cursor_dirty = False
            else:
                persisted_gen, persisted_rowid = persisted
                if persisted_gen < earliest_gen:
                    skipped = earliest_gen - persisted_gen
                    self._cursor_generation = earliest_gen
                    self._cursor_rowid = 0
                    self._skipped_segments_total += skipped
                    self._cursor_dirty = True
                elif persisted_gen > topo.active_generation:
                    clamped_from = persisted_gen
                    self._cursor_generation = topo.active_generation
                    self._cursor_rowid = 0
                    self._cursor_dirty = True
                else:
                    self._cursor_generation = persisted_gen
                    self._cursor_rowid = max(0, persisted_rowid)
                    self._cursor_dirty = False
            self._cursor_initialized = True
            self._last_cursor_flush_mono = time.monotonic()

        if skipped > 0:
            logger.warning(
                "LedgerTailer (%s) skipped %d already-archived generation(s); resuming at generation %d rowid 0",
                self._sink.name,
                skipped,
                earliest_gen,
            )
            await self._flush_cursor()
        elif clamped_from is not None:
            logger.warning(
                "LedgerTailer (%s) clamped persisted generation %d ahead of active generation %d to rowid 0",
                self._sink.name,
                clamped_from,
                topo.active_generation,
            )
            await self._flush_cursor()
        self._emit_telemetry(skipped_segments_delta=skipped)

    def start(self, loop: asyncio.AbstractEventLoop) -> None:
        if self._task is not None and not self._task.done():
            return
        self._loop = loop
        self._wake_event = asyncio.Event()
        self._stop_event = asyncio.Event()
        self._task = loop.create_task(self._run(), name=f"kest-siem-tailer-{self._sink.name}")

    def wake(self) -> None:
        loop = self._loop
        ev = self._wake_event
        if loop is not None and ev is not None and not loop.is_closed():
            try:
                loop.call_soon_threadsafe(ev.set)
            except RuntimeError:
                pass

    async def stop(self, timeout_seconds: float = 10.0) -> None:
        task = self._task
        if self._stop_event is not None:
            self._stop_event.set()
        if self._wake_event is not None:
            self._wake_event.set()

        try:
            if task is not None and not task.done():
                try:
                    await asyncio.wait_for(task, timeout=max(0.0, timeout_seconds))
                except TimeoutError:
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
                except asyncio.CancelledError:
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
                    raise
            self._task = None
        finally:
            # Close owned HTTP client ONLY; never shut down caller-injected exporters/clients.
            if getattr(self._sink, "_owns_client", False):
                aclose_fn = getattr(self._sink, "aclose", None)
                if callable(aclose_fn):
                    with contextlib.suppress(Exception):
                        await aclose_fn()

    def _read_batch_scoped(
        self,
        generation: int,
        after_rowid: int,
        batch_size: int,
    ) -> TailerReadResult:
        with internal_io_scope():
            return self._hooks.read_tailer_batch_sync(generation, after_rowid, batch_size)

    def _is_generation_ready_scoped(self, generation: int) -> bool:
        with internal_io_scope():
            return self._hooks.is_generation_ready_sync(generation)

    async def _flush_cursor(self) -> bool:
        with self._lock:
            if not self._cursor_dirty:
                return True
            gen = self._cursor_generation
            rowid = self._cursor_rowid
        now_utc = int(self._clock())
        ok = False
        try:
            ok = await self._hooks.persist_tailer_cursor(self._sink.name, gen, rowid, now_utc)
        except (sqlite3.OperationalError, KestDeniedError) as exc:
            logger.warning(
                "LedgerTailer (%s) cursor flush deferred due to storage error: %s",
                self._sink.name,
                scrub_tailer_error(str(exc)),
            )
            ok = False

        with self._lock:
            self._last_cursor_flush_mono = time.monotonic()
            if ok and self._cursor_generation == gen and self._cursor_rowid == rowid:
                self._cursor_dirty = False
        return ok

    async def _maybe_skip_archived_generations(self) -> bool:
        topo = self._hooks.get_tailer_topology_sync()
        if not topo.surviving_generations:
            return False
        with self._lock:
            cur_gen = self._cursor_generation
            next_surviving = next(
                (g for g in topo.surviving_generations if g >= cur_gen),
                None,
            )
            if next_surviving is None or next_surviving <= cur_gen:
                return False
            skipped = next_surviving - cur_gen
            self._cursor_generation = next_surviving
            self._cursor_rowid = 0
            self._skipped_segments_total += skipped
            self._cursor_dirty = True

        logger.warning(
            "LedgerTailer (%s) skipped %d archived generation(s); advancing cursor to generation %d rowid 0",
            self._sink.name,
            skipped,
            next_surviving,
        )
        self._emit_telemetry(skipped_segments_delta=skipped)
        await self._flush_cursor()
        return True

    async def _run(self) -> None:
        wake_ev = self._wake_event
        stop_ev = self._stop_event
        if wake_ev is None or stop_ev is None:
            return

        if not self._cursor_initialized:
            await self.initialize_cursor()

        attempt = 0
        try:
            while not stop_ev.is_set():
                wake_ev.clear()

                if await self._maybe_skip_archived_generations():
                    continue

                with self._lock:
                    cur_gen = self._cursor_generation
                    cur_rowid = self._cursor_rowid

                try:
                    read_res = await asyncio.to_thread(
                        self._read_batch_scoped,
                        cur_gen,
                        cur_rowid,
                        self._config.batch_size,
                    )
                except (OSError, sqlite3.Error) as exc:
                    err_msg = scrub_tailer_error(
                        f"LedgerTailer read error on generation {cur_gen}: {type(exc).__name__}: {exc}"
                    )
                    with self._lock:
                        self._last_error = err_msg
                    self._emit_telemetry(error_delta=1)
                    attempt = await self._backoff_wait(stop_ev, attempt)
                    continue

                if read_res.status == "missing":
                    if await self._maybe_skip_archived_generations():
                        continue
                    await self._idle_wait(wake_ev, stop_ev)
                    continue

                if read_res.records:
                    # Connection is already closed and reader refcount released before sink export.
                    # Custom caller sinks run OUTSIDE internal_io_scope().
                    sink_ok = False
                    sink_err: str | None = None
                    try:
                        sink_ok = bool(await self._sink.export_batch(read_res.records))
                        if not sink_ok:
                            raw_err = getattr(self._sink, "last_error", None)
                            sink_err = scrub_tailer_error(
                                str(raw_err)
                                if raw_err
                                else f"LedgerLogSink {self._sink.name!r} returned False"
                            )
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:  # noqa: BLE001 - isolate sink failures
                        sink_ok = False
                        sink_err = scrub_tailer_error(
                            f"LedgerLogSink {self._sink.name!r} raised {type(exc).__name__}: {exc}"
                        )

                    if not sink_ok:
                        with self._lock:
                            self._last_error = (
                                sink_err or f"LedgerLogSink {self._sink.name!r} failed"
                            )
                        self._emit_telemetry(error_delta=1)
                        attempt = await self._backoff_wait(stop_ev, attempt)
                        continue

                    attempt = 0
                    new_rowid = read_res.records[-1].rowid
                    should_flush = False
                    with self._lock:
                        self._cursor_rowid = new_rowid
                        self._cursor_dirty = True
                        self._last_error = None
                        elapsed = time.monotonic() - self._last_cursor_flush_mono
                        should_flush = elapsed >= self._config.cursor_flush_interval_seconds

                    self._emit_telemetry()
                    if should_flush:
                        await self._flush_cursor()
                    # Immediately loop to drain remaining records or observe seal_jws IS NOT NULL
                    continue

                # 0 rows remained in cur_gen: advance to (cur_gen + 1, 0) ONLY when
                # seal_jws IS NOT NULL was observed in that same read AND active_generation >= N + 1
                # (with gen-(N+1).db existing on disk).
                if read_res.is_sealed:
                    next_gen = cur_gen + 1
                    next_ready = await asyncio.to_thread(self._is_generation_ready_scoped, next_gen)
                    if next_ready:
                        with self._lock:
                            self._cursor_generation = next_gen
                            self._cursor_rowid = 0
                            self._cursor_dirty = True
                        self._emit_telemetry()
                        await self._flush_cursor()
                        continue

                self._emit_telemetry()
                if self._cursor_dirty:
                    with self._lock:
                        elapsed = time.monotonic() - self._last_cursor_flush_mono
                    if elapsed >= self._config.cursor_flush_interval_seconds:
                        await self._flush_cursor()

                await self._idle_wait(wake_ev, stop_ev)
        finally:
            if self._cursor_dirty:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(self._flush_cursor(), timeout=2.0)

    async def _backoff_wait(self, stop_ev: asyncio.Event, attempt: int) -> int:
        base_delay = min(
            self._config.retry_max_seconds,
            self._config.retry_base_seconds * (2 ** min(attempt, 20)),
        )
        jitter = 0.5 + (secrets.randbelow(501) / 1000.0)
        delay = base_delay * jitter
        try:
            await asyncio.wait_for(stop_ev.wait(), timeout=delay)
        except TimeoutError:
            pass
        return attempt + 1

    async def _idle_wait(self, wake_ev: asyncio.Event, stop_ev: asyncio.Event) -> None:
        if stop_ev.is_set() or wake_ev.is_set():
            return
        timeout = self._config.poll_interval_seconds
        with self._lock:
            if self._cursor_dirty:
                rem_flush = max(
                    0.01,
                    self._config.cursor_flush_interval_seconds
                    - (time.monotonic() - self._last_cursor_flush_mono),
                )
                timeout = min(timeout, rem_flush)
        try:
            await asyncio.wait_for(wake_ev.wait(), timeout=timeout)
        except TimeoutError:
            pass


__all__ = [
    "LedgerLogRecord",
    "LedgerLogSink",
    "LedgerTailer",
    "OtelLogExporterSink",
    "OtlpHttpJsonLogSink",
    "TailerConfig",
    "TailerReadResult",
    "TailerStoreHooks",
    "TailerTopology",
    "sanitize_store_id",
    "scrub_tailer_error",
]
