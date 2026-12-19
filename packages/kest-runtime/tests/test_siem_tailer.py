from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import kest_kernel
import pytest
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestRuntime,
    LedgerRecord,
    RotationConfig,
    SignerConfig,
    SqliteCoalescedStore,
)
from kest_runtime._internal_io import _KEST_INTERNAL_IO, internal_io_scope
from kest_runtime.coordinator import make_segment_signer
from kest_runtime.otel import KestTelemetry
from kest_runtime.stores.base import SegmentArtifact
from kest_runtime.stores.siem import (
    LedgerLogRecord,
    OtelLogExporterSink,
    OtlpHttpJsonLogSink,
    TailerConfig,
    scrub_tailer_error,
)
from opentelemetry.sdk.logs import ReadableLogRecord
from opentelemetry.sdk.logs.export import InMemoryLogRecordExporter, LogRecordExportResult
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

_CEDAR_SCHEMA = """namespace Kest {
  type Session = {
    is_locked: Bool,
    taints: Set<String>,
  };
  entity Agent = {
    agent_id: String,
  };
  entity Tool = {
    tool_id: String,
    egress_class: String,
    mutation_class: String,
    zone_id: String,
    coi_group: String,
  };
  action "ToolCall" appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: {
      session: Session,
      has_valid_approval: Bool,
    }
  };
  action "HandoffOut" appliesTo {
    principal: [Agent],
    resource: [Agent],
    context: {
      session: Session,
      remaining_depth: Long,
    }
  };
}
"""
_SCHEMA_SHA = hashlib.sha256(_CEDAR_SCHEMA.encode("utf-8")).hexdigest()


class _FakeClock:
    def __init__(self, now: int = 1_750_000_000) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


def _make_signed_env() -> dict[str, Any]:
    m_priv, m_pub_json = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub_json = kest_kernel.generate_keypair("EdDSA")
    _a_priv, a_pub_json = kest_kernel.generate_keypair("ES256")
    l_priv, l_pub_json = kest_kernel.generate_keypair("EdDSA")
    w_priv, w_pub_json = kest_kernel.generate_keypair("EdDSA")
    m_pub = json.loads(m_pub_json)
    p_pub = json.loads(p_pub_json)

    trust_json = json.dumps(
        {
            "schema_version": "2.0",
            "bundle_id": "siem-unit-bundle",
            "manifest_signers": [
                {"kid": "m1", "alg": "EdDSA", "jwk": m_pub, "not_after": 2_000_000_000}
            ],
            "policy_signers": [
                {"kid": "p1", "alg": "EdDSA", "jwk": p_pub, "not_after": 2_000_000_000}
            ],
            "approval_signers": [
                {
                    "kid": "a1",
                    "alg": "ES256",
                    "jwk": json.loads(a_pub_json),
                    "not_after": 2_000_000_000,
                }
            ],
            "ledger_verifiers": [
                {
                    "kid": "l1",
                    "issuer_id": "unit-svc",
                    "alg": "EdDSA",
                    "jwk": json.loads(l_pub_json),
                    "not_after": 2_000_000_000,
                }
            ],
        }
    )
    manifest = {
        "schema_version": "2.0",
        "bundle_epoch": 10,
        "revocation_epoch": 10,
        "exp": 1_800_000_000,
        "coi_groups": {},
        "quarantine_schemas": {},
        "tool_registry": {
            "read_pub": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "send_ext": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "explicit_egress",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
        },
        "agents": {
            "agent-siem": {
                "identities": [
                    {
                        "kid": "w1",
                        "alg": "EdDSA",
                        "jwk": json.loads(w_pub_json),
                        "not_after": 2_000_000_000,
                    }
                ],
                "enforcement_mode": "enforce",
                "shadow_expires_at": None,
                "allowed_tools": ["read_pub", "send_ext"],
                "allowed_zones": [],
                "allowed_egress_classes": ["none", "explicit_egress"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 1,
            }
        },
    }
    policy = {
        "schema_version": "2.0",
        "bundle_epoch": 10,
        "revocation_epoch": 10,
        "exp": 1_800_000_000,
        "cedar_schema_sha256": _SCHEMA_SHA,
        "cedar_policies": (
            '@id("allow-safe") permit(principal, action == Kest::Action::"ToolCall", resource);'
        ),
    }
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", m_priv, json.dumps(manifest)
    )
    p_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p1", "EdDSA", p_priv, json.dumps(policy)
    )
    return {
        "trust": trust_json,
        "m_jws": m_jws,
        "p_jws": p_jws,
        "w_signer": SignerConfig(kid="w1", alg="EdDSA", private_pkcs8_pem=w_priv),
        "l_signer": SignerConfig(
            kid="l1", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id="unit-svc"
        ),
    }


def _make_record(
    *,
    entry_id: str,
    session_id: str = "sess-a",
    seq: int = 0,
    event_kind: str = "ALLOW",
    denial_code: str | None = None,
    created_at_utc: int = 1_750_000_000,
    trace_id: str | None = None,
) -> LedgerRecord:
    sha = hashlib.sha256(f"{entry_id}:{session_id}:{seq}".encode()).hexdigest()
    return LedgerRecord(
        entry_id=entry_id,
        session_id=session_id,
        seq=seq,
        parent_hashes=[],
        event_kind=event_kind,
        denial_code=denial_code,
        entry_sha256=sha,
        jws_compact=f"eyJhbGciOiJFZERTQSJ9.{entry_id}.sig",
        created_at_utc=created_at_utc,
        trace_id=trace_id,
    )


def _make_log_record(
    *,
    generation: int = 1,
    rowid: int = 1,
    entry_id: str = "e-1",
    session_id: str = "sess-1",
    seq: int = 0,
    event_kind: str = "ALLOW",
    denial_code: str | None = None,
    trace_id: str | None = "a" * 32,
    agent_id: str = "agent-siem",
    worker_instance_id: str = "pod-0",
    store_id: str = "store-01",
    created_at_utc: int = 1_750_000_001,
) -> LedgerLogRecord:
    sha = hashlib.sha256(f"{entry_id}:{seq}".encode()).hexdigest()
    return LedgerLogRecord(
        generation=generation,
        rowid=rowid,
        entry_id=entry_id,
        session_id=session_id,
        seq=seq,
        event_kind=event_kind,
        denial_code=denial_code,
        entry_sha256=sha,
        jws_compact=f"hdr.{entry_id}.sig",
        trace_id=trace_id,
        agent_id=agent_id,
        worker_instance_id=worker_instance_id,
        store_id=store_id,
        created_at_utc=created_at_utc,
    )


async def _wait_until(predicate: Any, *, timeout: float = 5.0, interval: float = 0.02) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        await asyncio.sleep(interval)
    raise AssertionError(f"condition not satisfied within {timeout}s")


def _collect_metrics(reader: InMemoryMetricReader) -> dict[str, list[tuple[dict[str, Any], float]]]:
    data = reader.get_metrics_data()
    out: dict[str, list[tuple[dict[str, Any], float]]] = {}
    if data is None:
        return out
    for rm in data.resource_metrics:
        for sm in rm.scope_metrics:
            for metric in sm.metrics:
                pts: list[tuple[dict[str, Any], float]] = []
                for pt in metric.data.data_points:
                    attrs = dict(pt.attributes or {})
                    val = float(getattr(pt, "value", getattr(pt, "sum", 0.0)))
                    pts.append((attrs, val))
                out[metric.name] = pts
    return out


class _MemoryLogSink:
    def __init__(self, *, name: str = "mem-sink", fail: bool = False) -> None:
        self.name = name
        self.fail = fail
        self.records: list[LedgerLogRecord] = []
        self.batches: list[list[LedgerLogRecord]] = []
        self.saw_internal_io: list[bool] = []
        self.last_error: str | None = None

    async def export_batch(self, records: Sequence[LedgerLogRecord]) -> bool:
        self.saw_internal_io.append(_KEST_INTERNAL_IO.get())
        if self.fail:
            self.last_error = "transient failure"
            return False
        batch = list(records)
        self.batches.append(batch)
        self.records.extend(batch)
        self.last_error = None
        return True


class _InstantArchiveSink:
    def __init__(self) -> None:
        self.archived: list[SegmentArtifact] = []

    async def archive_segment(self, artifact: SegmentArtifact) -> bool:
        self.archived.append(artifact)
        return True


# ---------------------------------------------------------------------------
# 1. TailerConfig & Scrubbing Validation
# ---------------------------------------------------------------------------


def test_tailer_config_validation() -> None:
    cfg = TailerConfig()
    assert cfg.batch_size == 100
    assert cfg.poll_interval_seconds == 0.5
    assert cfg.cursor_flush_interval_seconds == 1.0
    assert cfg.retry_base_seconds == 1.0
    assert cfg.retry_max_seconds == 60.0

    bad_configs: tuple[dict[str, Any], ...] = (
        {"batch_size": 0},
        {"batch_size": -1},
        {"batch_size": True},
        {"poll_interval_seconds": 0.0},
        {"poll_interval_seconds": float("nan")},
        {"poll_interval_seconds": float("inf")},
        {"poll_interval_seconds": False},
        {"cursor_flush_interval_seconds": -0.5},
        {"retry_base_seconds": True},
        {"retry_max_seconds": 0.0},
        {"retry_base_seconds": 10.0, "retry_max_seconds": 5.0},
    )
    for bad_kwargs in bad_configs:
        with pytest.raises(ValueError):
            TailerConfig(**bad_kwargs)


def test_scrub_tailer_error_strips_credentials_and_headers() -> None:
    raw = (
        "POST https://alice:supersecret@otel.example.com:4318/v1/logs?api_key=tok123&x=1 "
        "Authorization: Bearer jwt-secret-token api_key=abc123\nmultiline"
    )
    scrubbed = scrub_tailer_error(raw)
    assert "supersecret" not in scrubbed
    assert "tok123" not in scrubbed
    assert "jwt-secret-token" not in scrubbed
    assert "abc123" not in scrubbed
    assert "\n" not in scrubbed

    quoted_and_dict = (
        'api_key="my-secret" '
        "password='hunter2' "
        'Authorization: "Token raw-123" '
        "{'Authorization': 'ApiKey dict-raw-123', 'X-Api-Key': 'key-999'} "
        "https://collector.example.com/v1/logs#frag-secret-777"
    )
    scrubbed_q = scrub_tailer_error(quoted_and_dict)
    for leaked in (
        "my-secret",
        "hunter2",
        "raw-123",
        "dict-raw-123",
        "key-999",
        "frag-secret-777",
    ):
        assert leaked not in scrubbed_q, f"{leaked!r} leaked in {scrubbed_q!r}"


# ---------------------------------------------------------------------------
# 2. CUJ 5: Second-Level Export, 503 Resilience, WAL Checkpoint Safety & Restart
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cuj5_second_level_export_503_wal_checkpoint_and_restart(tmp_path: Path) -> None:
    env = _make_signed_env()
    clock = _FakeClock()
    metric_reader = InMemoryMetricReader()
    meter_provider = MeterProvider(metric_readers=[metric_reader])
    span_exporter = InMemorySpanExporter()
    tracer_provider = TracerProvider()
    tracer_provider.add_span_processor(SimpleSpanProcessor(span_exporter))
    telemetry = KestTelemetry(tracer_provider=tracer_provider, meter_provider=meter_provider)

    status_mode = {"code": 200}
    received_payloads: list[dict[str, Any]] = []
    seen_headers: list[dict[str, str]] = []
    seen_follow_redirects: list[bool] = []
    injected_saw_internal_io: list[bool] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        injected_saw_internal_io.append(_KEST_INTERNAL_IO.get())
        seen_headers.append(dict(request.headers))
        if status_mode["code"] != 200:
            return httpx.Response(status_mode["code"], text="service unavailable")
        body = json.loads(request.content.decode("utf-8"))
        received_payloads.append(body)
        return httpx.Response(200, json={})

    injected_client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    orig_stream = injected_client.stream

    def _spy_stream(*args: Any, **kwargs: Any) -> Any:
        seen_follow_redirects.append(bool(kwargs.get("follow_redirects", True)))
        return orig_stream(*args, **kwargs)

    injected_client.stream = _spy_stream  # type: ignore[method-assign]

    sink = OtlpHttpJsonLogSink(
        "https://user:secretpass@collector.example.com:4318?token=tok_xyz",
        headers={"Authorization": "Bearer secret-jwt-token"},
        client=injected_client,
        name="siem-cuj5",
    )

    db_path = tmp_path / "kest.db"
    rot = RotationConfig(
        segment_max_bytes=64 * 1024,
        segment_max_entries=100,
        soft_max_disk_bytes=128 * 1024,
        max_disk_bytes=256 * 1024,
        drain_headroom_bytes=32 * 1024,
        store_id="store-cuj5",
    )
    # Use a long poll_interval (30s) to prove commit-signaled wakeup delivers in <1s!
    tcfg = TailerConfig(
        batch_size=10,
        poll_interval_seconds=30.0,
        cursor_flush_interval_seconds=0.05,
        retry_base_seconds=0.05,
        retry_max_seconds=0.2,
    )
    store = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        agent_id="agent-siem",
        worker_instance_id="pod-cuj5-0",
        clock=clock,
        telemetry=telemetry,
        log_sink=sink,
        tailer_config=tcfg,
    )
    await store.initialize()

    runtime = KestRuntime.from_bundle(
        trust_bundle_json=env["trust"],
        manifest_jws=env["m_jws"],
        policy_jws=env["p_jws"],
        agent_id="agent-siem",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(store),
        telemetry=telemetry,
        clock=clock,
    )
    sess = runtime.new_session()

    # Phase 1: Healthy collector -> commit-signaled export well below 30s poll_interval
    t0 = time.monotonic()

    async with runtime.guard(sess, "read_pub", {"prompt": "SECRET_ARG_PAYLOAD_999"}) as permit:
        await permit.inspect_response(b"SECRET_RESPONSE_BODY_888")

    def _exported_entry_ids() -> list[str]:
        ids: list[str] = []
        for p in received_payloads:
            for rl in p["resourceLogs"]:
                for sl in rl["scopeLogs"]:
                    for lr in sl["logRecords"]:
                        attrs = {a["key"]: a["value"] for a in lr["attributes"]}
                        ids.append(attrs["kest.entry_id"]["stringValue"])
        return ids

    await _wait_until(lambda: len(_exported_entry_ids()) >= 2, timeout=3.0)
    elapsed = time.monotonic() - t0
    assert elapsed < 3.0, f"expected commit-signaled export <3s, got {elapsed:.2f}s"

    # Verify zero secret/payload leakage and valid non-zero traceId
    all_json = json.dumps(received_payloads)
    assert "SECRET_ARG_PAYLOAD_999" not in all_json
    assert "SECRET_RESPONSE_BODY_888" not in all_json

    first_rl = received_payloads[0]["resourceLogs"][0]
    res_attrs = {a["key"]: a["value"]["stringValue"] for a in first_rl["resource"]["attributes"]}
    assert res_attrs == {
        "service.name": "agent-siem",
        "kest.agent_id": "agent-siem",
        "kest.worker_instance_id": "pod-cuj5-0",
        "kest.store_id": "store-cuj5",
    }
    first_lr = first_rl["scopeLogs"][0]["logRecords"][0]
    assert "traceId" in first_lr
    assert len(first_lr["traceId"]) == 32
    assert first_lr["traceId"] != "0" * 32
    assert seen_follow_redirects and all(fr is False for fr in seen_follow_redirects)
    # Injected client MUST run outside internal_io_scope()
    assert injected_saw_internal_io and all(v is False for v in injected_saw_internal_io)

    # Phase 2: Collector returns HTTP 503 -> hot path unaffected, WAL checkpoint unpinned,
    # error scrubbed of URL userinfo/query/Authorization header.
    before_count = len(_exported_entry_ids())
    status_mode["code"] = 503

    t_call = time.monotonic()
    async with runtime.guard(sess, "read_pub", {"k": "v2"}) as permit2:
        await permit2.inspect_response(b"response-v2")
    assert time.monotonic() - t_call < 2.0

    await _wait_until(lambda: store.health_status()["tailer_last_error"] is not None, timeout=3.0)
    hs_503 = store.health_status()
    assert hs_503["tailer_lag_entries"] >= 1
    assert hs_503["tailer_last_error"] is not None
    assert "503" in hs_503["tailer_last_error"]
    assert "secretpass" not in hs_503["tailer_last_error"]
    assert "tok_xyz" not in hs_503["tailer_last_error"]
    assert "secret-jwt-token" not in hs_503["tailer_last_error"]
    assert "Bearer" not in hs_503["tailer_last_error"]

    # Confirm WAL checkpointing is NOT pinned during 503 retries
    def _checkpoint_active() -> tuple[int, int, int]:
        with internal_io_scope():
            assert store._conn is not None
            row = store._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
            assert row is not None
            return (int(row[0]), int(row[1]), int(row[2]))

    cp_busy, _cp_log, _cp_ckpt = await store._on_worker(_checkpoint_active)
    assert cp_busy == 0, "WAL checkpoint must not be pinned while SIEM sink is returning 503"

    # Phase 3: Collector recovers -> entries delivered and cursor flushed
    status_mode["code"] = 200
    await _wait_until(lambda: len(_exported_entry_ids()) > before_count, timeout=3.0)
    await _wait_until(
        lambda: (
            store.health_status()["tailer_lag_entries"] == 0
            and store.health_status()["tailer_last_error"] is None
        ),
        timeout=3.0,
    )
    exported_before_restart = list(_exported_entry_ids())

    # Verify OTel metrics recorded with zero high-cardinality labels
    metrics = _collect_metrics(metric_reader)
    assert "kest_otlp_tailer_lag_entries" in metrics
    assert "kest_otlp_tailer_errors_total" in metrics
    for name in ("kest_otlp_tailer_lag_entries", "kest_otlp_tailer_errors_total"):
        for attrs, _val in metrics[name]:
            assert attrs == {}
    assert sum(v for _, v in metrics["kest_otlp_tailer_errors_total"]) >= 1.0

    # Shutdown first pod: injected_client MUST NOT be closed!
    await store.close()
    assert not injected_client.is_closed

    # Phase 4: Pod restart on same PVC -> resumes persisted (generation, rowid) without duplicates
    store2 = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        agent_id="agent-siem",
        worker_instance_id="pod-cuj5-1",
        clock=clock,
        telemetry=telemetry,
        log_sink=sink,
        tailer_config=tcfg,
    )
    await store2.initialize()
    try:
        # Sleep briefly to ensure already-exported entries are NOT re-exported on startup
        await asyncio.sleep(0.15)
        assert _exported_entry_ids() == exported_before_restart

        # Append one new record -> delivered immediately with no duplicates
        await store2.append_entry(
            _make_record(entry_id="after-restart-1", session_id="sess-r2", seq=0)
        )
        await _wait_until(
            lambda: "after-restart-1" in _exported_entry_ids(),
            timeout=3.0,
        )
        assert _exported_entry_ids() == [*exported_before_restart, "after-restart-1"]
    finally:
        await store2.close()
        await injected_client.aclose()


# ---------------------------------------------------------------------------
# 3. Single-File Mode (rotation=None) & Default health_status()
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_single_file_mode_tailing_and_sanitized_store_id(tmp_path: Path) -> None:
    # First check defaults when log_sink=None
    plain_store = SqliteCoalescedStore(tmp_path / "plain.db")
    await plain_store.initialize()
    try:
        hs_plain = plain_store.health_status()
        assert hs_plain["tailer_lag_entries"] == 0
        assert hs_plain["tailer_last_error"] is None
        assert hs_plain["tailer_skipped_segments"] == 0
    finally:
        await plain_store.close()

    sink = _MemoryLogSink(name="single-file-sink")
    db_path = tmp_path / "my ledger!prod@1.db"
    store = SqliteCoalescedStore(
        db_path,
        agent_id="agent-single",
        worker_instance_id="worker-single",
        log_sink=sink,
        tailer_config=TailerConfig(
            poll_interval_seconds=10.0,
            cursor_flush_interval_seconds=0.05,
        ),
    )
    await store.initialize()
    try:
        await store.append_entry(
            _make_record(
                entry_id="sf-1",
                session_id="s1",
                seq=0,
                event_kind="ALLOW",
                trace_id="0" * 32,  # normalized to None
            )
        )
        await _wait_until(lambda: len(sink.records) == 1, timeout=3.0)
        rec = sink.records[0]
        assert rec.generation == 1
        assert rec.rowid == 1
        assert rec.entry_id == "sf-1"
        assert rec.agent_id == "agent-single"
        assert rec.worker_instance_id == "worker-single"
        assert rec.store_id == "my_ledger_prod_1"
        assert rec.trace_id is None
        assert sink.saw_internal_io == [False]
        assert store.health_status()["tailer_lag_entries"] == 0
    finally:
        await store.close()


# ---------------------------------------------------------------------------
# 4. Per-Generation segment_meta Identity in Rotation Mode
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rotated_per_generation_segment_meta_identity(tmp_path: Path) -> None:
    env = _make_signed_env()
    seg_signer = make_segment_signer(env["l_signer"])
    clock = _FakeClock()
    db_path = tmp_path / "rot_ident.db"
    rot = RotationConfig(
        segment_max_bytes=64 * 1024,
        segment_max_entries=100,
        soft_max_disk_bytes=128 * 1024,
        max_disk_bytes=256 * 1024,
        drain_headroom_bytes=32 * 1024,
        store_id="store-ident",
    )

    # Pod A writes gen-1 and rotates to gen-2 (without a tailer yet)
    store_a = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        segment_signer=seg_signer,
        agent_id="agent-siem",
        worker_instance_id="pod-alpha",
        clock=clock,
    )
    await store_a.initialize()
    await store_a.append_entry(_make_record(entry_id="gen1-e1", session_id="s1", seq=0))
    new_gen = await store_a.rotate_now()
    assert new_gen == 2
    await store_a.close()

    # Pod B boots on same PVC with worker_instance_id="pod-beta" and attaches tailer
    sink = _MemoryLogSink(name="ident-sink")
    store_b = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        segment_signer=seg_signer,
        agent_id="agent-siem",
        worker_instance_id="pod-beta",
        clock=clock,
        log_sink=sink,
        tailer_config=TailerConfig(
            poll_interval_seconds=0.05,
            cursor_flush_interval_seconds=0.05,
        ),
    )
    await store_b.initialize()
    try:
        await store_b.append_entry(_make_record(entry_id="gen2-e1", session_id="s1", seq=1))
        await _wait_until(lambda: len(sink.records) == 2, timeout=3.0)
        by_id = {r.entry_id: r for r in sink.records}
        assert by_id["gen1-e1"].generation == 1
        assert by_id["gen1-e1"].worker_instance_id == "pod-alpha"
        assert by_id["gen1-e1"].store_id == "store-ident"
        assert by_id["gen2-e1"].generation == 2
        assert by_id["gen2-e1"].worker_instance_id == "pod-beta"
        assert by_id["gen2-e1"].store_id == "store-ident"
    finally:
        await store_b.close()


# ---------------------------------------------------------------------------
# 5. Restored PVC Initial Cursor (No False Skip) & Exact Skipped-Segment Delta
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_restored_pvc_zero_false_skips_and_exact_skipped_delta_with_rowid_reset(
    tmp_path: Path,
) -> None:
    env = _make_signed_env()
    seg_signer = make_segment_signer(env["l_signer"])
    clock = _FakeClock()
    db_path = tmp_path / "skip_test.db"
    rot = RotationConfig(
        segment_max_bytes=64 * 1024,
        segment_max_entries=100,
        soft_max_disk_bytes=128 * 1024,
        max_disk_bytes=256 * 1024,
        drain_headroom_bytes=32 * 1024,
        store_id="store-skip",
    )
    arch = _InstantArchiveSink()

    # Create generations 1..4 and archive/unlink 1..3 so only gen-4 survives (simulating restored PVC)
    setup_store = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        archive_sink=arch,
        segment_signer=seg_signer,
        agent_id="agent-siem",
        worker_instance_id="pod-0",
        clock=clock,
    )
    await setup_store.initialize()
    for gen_idx in range(1, 4):
        for row_idx in range(3):
            await setup_store.append_entry(
                _make_record(
                    entry_id=f"g{gen_idx}-r{row_idx}", session_id=f"s{gen_idx}", seq=row_idx
                )
            )
        await setup_store.rotate_now()
    await _wait_until(lambda: len(arch.archived) == 3, timeout=5.0)
    await _wait_until(lambda: setup_store.health_status()["unarchived_segments"] == 0, timeout=5.0)
    # Write 2 entries in gen-4 (rowids 1, 2)
    await setup_store.append_entry(_make_record(entry_id="g4-r1", session_id="s4", seq=0))
    await setup_store.append_entry(_make_record(entry_id="g4-r2", session_id="s4", seq=1))
    await setup_store.close()

    # Case A: Brand-new sink (no persisted tailer_cursor row) on PVC starting at gen-4 -> ZERO false skips!
    reader_a = InMemoryMetricReader()
    tel_a = KestTelemetry(meter_provider=MeterProvider(metric_readers=[reader_a]))
    sink_a = _MemoryLogSink(name="fresh-sink")
    store_a = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        segment_signer=seg_signer,
        agent_id="agent-siem",
        worker_instance_id="pod-1",
        clock=clock,
        telemetry=tel_a,
        log_sink=sink_a,
        tailer_config=TailerConfig(poll_interval_seconds=0.05, cursor_flush_interval_seconds=0.05),
    )
    await store_a.initialize()
    try:
        await _wait_until(lambda: len(sink_a.records) == 2, timeout=3.0)
        assert [r.entry_id for r in sink_a.records] == ["g4-r1", "g4-r2"]
        assert store_a.health_status()["tailer_skipped_segments"] == 0
        metrics_a = _collect_metrics(reader_a)
        assert (
            sum(v for _, v in metrics_a.get("kest_otlp_tailer_skipped_segments_total", [])) == 0.0
        )

        # Seed a stale persisted cursor for sink_b at (generation=1, last_rowid=50)
        ok = await store_a._persist_tailer_cursor("stale-sink", 1, 50, clock())
        assert ok is True
    finally:
        await store_a.close()

    # Case B: Persisted cursor (gen=1, rowid=50) while earliest surviving is gen=4 ->
    # skips 4 - 1 = 3 segments, resets last_rowid = 0, exports g4-r1 and g4-r2!
    reader_b = InMemoryMetricReader()
    tel_b = KestTelemetry(meter_provider=MeterProvider(metric_readers=[reader_b]))
    sink_b = _MemoryLogSink(name="stale-sink")
    store_b = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        segment_signer=seg_signer,
        agent_id="agent-siem",
        worker_instance_id="pod-2",
        clock=clock,
        telemetry=tel_b,
        log_sink=sink_b,
        tailer_config=TailerConfig(poll_interval_seconds=0.05, cursor_flush_interval_seconds=0.05),
    )
    await store_b.initialize()
    try:
        await _wait_until(lambda: len(sink_b.records) == 2, timeout=3.0)
        assert [r.entry_id for r in sink_b.records] == ["g4-r1", "g4-r2"]
        assert [r.rowid for r in sink_b.records] == [1, 2]
        assert store_b.health_status()["tailer_skipped_segments"] == 3
        metrics_b = _collect_metrics(reader_b)
        assert sum(v for _, v in metrics_b["kest_otlp_tailer_skipped_segments_total"]) == 3.0
    finally:
        await store_b.close()


# ---------------------------------------------------------------------------
# 6. Mid-Cutover Hold Until gen-(N+1).db Exists & Two-Branch Lag Estimation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mid_cutover_hold_until_next_gen_exists(tmp_path: Path) -> None:
    env = _make_signed_env()
    seg_signer = make_segment_signer(env["l_signer"])
    clock = _FakeClock()
    db_path = tmp_path / "cutover_hold.db"
    rot = RotationConfig(
        segment_max_bytes=64 * 1024,
        segment_max_entries=100,
        soft_max_disk_bytes=128 * 1024,
        max_disk_bytes=256 * 1024,
        drain_headroom_bytes=32 * 1024,
        store_id="store-hold",
    )
    sink = _MemoryLogSink(name="hold-sink")
    store = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        segment_signer=seg_signer,
        agent_id="agent-siem",
        worker_instance_id="pod-0",
        clock=clock,
        log_sink=sink,
        tailer_config=TailerConfig(poll_interval_seconds=0.03, cursor_flush_interval_seconds=0.03),
    )
    await store.initialize()
    try:
        await store.append_entry(_make_record(entry_id="g1-only", session_id="s1", seq=0))
        await _wait_until(lambda: len(sink.records) == 1, timeout=3.0)
        assert store._tailer is not None
        await _wait_until(lambda: not store._tailer._cursor_dirty, timeout=3.0)

        # Simulate mid-cutover: seal_jws IS NOT NULL committed on gen-1, but gen-2.db does NOT exist yet!
        def _seal_gen1_without_cutover() -> None:
            with internal_io_scope():
                assert store._conn is not None
                sha_row = store._conn.execute(
                    "SELECT entry_sha256 FROM ledger_entries ORDER BY session_id ASC, seq ASC"
                ).fetchall()
                digest = hashlib.sha256(
                    "\n".join(str(r[0]) for r in sha_row).encode("ascii")
                ).hexdigest()
                seal_jws = seg_signer(
                    {
                        "store_id": "store-hold",
                        "agent_id": "agent-siem",
                        "worker_instance_id": "pod-0",
                        "generation": 1,
                        "segment_id": "store-hold-gen-000001",
                        "prev_generation": None,
                        "prev_segment_id": None,
                        "prev_segment_sha256": None,
                        "entry_count": 1,
                        "min_created_at_utc": clock(),
                        "max_created_at_utc": clock(),
                        "merkle_entries_digest": digest,
                        "sealed_at_utc": clock(),
                    }
                )
                store._conn.execute("BEGIN IMMEDIATE")
                store._conn.execute(
                    """
                    UPDATE segment_meta
                    SET entry_count = 1,
                        min_created_at_utc = ?,
                        max_created_at_utc = ?,
                        merkle_entries_digest = ?,
                        sealed_at_utc = ?,
                        seal_jws = ?
                    WHERE singleton_id = 1
                    """,
                    (clock(), clock(), digest, clock(), seal_jws),
                )
                store._conn.execute("COMMIT")
                store._pending_cutover = True
                store._set_generation_reader_state(1, "seal_pending")

        await store._on_worker(_seal_gen1_without_cutover)
        # Let tailer poll multiple times while mid-cutover is pending
        await asyncio.sleep(0.15)
        assert store._tailer is not None
        assert store._tailer._cursor_generation == 1
        assert store._tailer._cursor_rowid == 1

        # Now complete cutover (gen-2.db created & active_generation == 2) and append in gen-2
        await store.append_entry(_make_record(entry_id="g2-first", session_id="s1", seq=1))
        await _wait_until(lambda: len(sink.records) == 2, timeout=3.0)
        assert [r.entry_id for r in sink.records] == ["g1-only", "g2-first"]
        assert store._tailer._cursor_generation == 2
        assert store._tailer._cursor_rowid == 1
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_two_branch_lag_estimation(tmp_path: Path) -> None:
    env = _make_signed_env()
    seg_signer = make_segment_signer(env["l_signer"])
    clock = _FakeClock()
    db_path = tmp_path / "lag_test.db"
    rot = RotationConfig(
        segment_max_bytes=256 * 1024,
        segment_max_entries=100,
        soft_max_disk_bytes=1 * 1024 * 1024,
        max_disk_bytes=2 * 1024 * 1024,
        drain_headroom_bytes=64 * 1024,
        store_id="store-lag",
    )
    sink = _MemoryLogSink(name="lag-sink", fail=False)
    store = SqliteCoalescedStore(
        db_path,
        rotation=rot,
        segment_signer=seg_signer,
        agent_id="agent-siem",
        worker_instance_id="pod-0",
        clock=clock,
        log_sink=sink,
        tailer_config=TailerConfig(
            batch_size=1,
            poll_interval_seconds=0.05,
            cursor_flush_interval_seconds=0.05,
            retry_base_seconds=5.0,
            retry_max_seconds=5.0,
        ),
    )
    await store.initialize()
    try:
        # Gen 1: 1 exported entry, then pause sink
        await store.append_entry(_make_record(entry_id="g1-1", session_id="s1", seq=0))
        await _wait_until(lambda: len(sink.records) == 1, timeout=3.0)
        assert store.health_status()["tailer_lag_entries"] == 0

        # Branch 1 (last_gen == active_gen == 1): add 2 more rows while sink fails
        sink.fail = True
        await store.append_entry(_make_record(entry_id="g1-2", session_id="s1", seq=1))
        await store.append_entry(_make_record(entry_id="g1-3", session_id="s1", seq=2))
        assert store.health_status()["tailer_lag_entries"] == 2

        # Rotate to Gen 2 (add 4 rows) and Rotate to Gen 3 (add 2 rows)
        # Branch 2: (3 - 1) in gen1 + 4 in gen2 + 2 in gen3 == 8!
        await store.rotate_now()
        for idx in range(4):
            await store.append_entry(_make_record(entry_id=f"g2-{idx}", session_id="s2", seq=idx))
        await store.rotate_now()
        for idx in range(2):
            await store.append_entry(_make_record(entry_id=f"g3-{idx}", session_id="s3", seq=idx))

        assert store.health_status()["active_generation"] == 3
        assert store.health_status()["tailer_lag_entries"] == 8
    finally:
        await store.close()


# ---------------------------------------------------------------------------
# 7. OtlpHttpJsonLogSink Schema, URL Validation, 1 MiB Cap, partialSuccess & Owned Client
# ---------------------------------------------------------------------------


def test_otlp_http_sink_url_validation_and_normalization() -> None:
    # Scheme & hostname validation
    for bad_url in (
        "",
        "   ",
        "ftp://collector.example.com/v1/logs",
        "file:///etc/passwd",
        "https:///v1/logs",
        "http://",
        "http://collector.internal:4318",
        "http://10.0.0.5:4318/v1/logs",
    ):
        with pytest.raises(ValueError):
            OtlpHttpJsonLogSink(bad_url)

    # Loopback cleartext allowed
    s1 = OtlpHttpJsonLogSink("http://localhost:4318")
    assert s1.endpoint == "http://localhost:4318/v1/logs"
    s2 = OtlpHttpJsonLogSink("http://127.0.0.1:4318/v1/logs/")
    assert s2.endpoint == "http://127.0.0.1:4318/v1/logs"
    s3 = OtlpHttpJsonLogSink("http://[::1]:4318/otlp/")
    assert s3.endpoint == "http://[::1]:4318/otlp/v1/logs"

    # Non-loopback http allowed only with allow_insecure_http=True
    s4 = OtlpHttpJsonLogSink("http://otel.monitoring.svc:4318/", allow_insecure_http=True)
    assert s4.endpoint == "http://otel.monitoring.svc:4318/v1/logs"

    # No duplicate /v1/logs
    s5 = OtlpHttpJsonLogSink("https://otel.example.com/prefix/v1/logs/")
    assert s5.endpoint == "https://otel.example.com/prefix/v1/logs"

    # Bad timeout / name
    with pytest.raises(ValueError):
        OtlpHttpJsonLogSink("https://otel.example.com", timeout_seconds=True)
    with pytest.raises(ValueError):
        OtlpHttpJsonLogSink("https://otel.example.com", name="   ")


@pytest.mark.asyncio
async def test_otlp_http_sink_exact_schema_grouping_and_response_rules() -> None:
    captured_payloads: list[dict[str, Any]] = []
    next_response: dict[str, httpx.Response] = {"resp": httpx.Response(200, json={})}

    def _handler(request: httpx.Request) -> httpx.Response:
        captured_payloads.append(json.loads(request.content.decode("utf-8")))
        return next_response["resp"]

    client = httpx.AsyncClient(transport=httpx.MockTransport(_handler))
    sink = OtlpHttpJsonLogSink("https://otel.example.com", client=client)
    try:
        # Multi-identity batch + ALLOW/DENY/INDETERMINATE + trace_id omission & normalization rules
        recs = [
            _make_log_record(
                generation=1,
                rowid=1,
                entry_id="e1",
                seq=0,
                event_kind="ALLOW",
                denial_code=None,
                trace_id="0123456789ABCDEF0123456789ABCDEF",
                agent_id="agent-a",
                worker_instance_id="pod-1",
                store_id="store-1",
                created_at_utc=1_700_000_000,
            ),
            _make_log_record(
                generation=1,
                rowid=2,
                entry_id="e2",
                seq=1,
                event_kind="DENY",
                denial_code="POLICY_DENIED",
                trace_id="abc",  # non-32-hex must be omitted
                agent_id="agent-a",
                worker_instance_id="pod-1",
                store_id="store-1",
                created_at_utc=1_700_000_005,
            ),
            _make_log_record(
                generation=2,
                rowid=1,
                entry_id="e3",
                seq=2,
                event_kind="INDETERMINATE",
                denial_code=None,
                trace_id="0" * 32,
                agent_id="agent-a",
                worker_instance_id="pod-2",
                store_id="store-1",
                created_at_utc=1_700_000_010,
            ),
        ]
        assert await sink.export_batch(recs) is True
        payload = captured_payloads[-1]
        assert len(payload["resourceLogs"]) == 2

        rl0 = payload["resourceLogs"][0]
        assert rl0["resource"]["attributes"] == [
            {"key": "service.name", "value": {"stringValue": "agent-a"}},
            {"key": "kest.agent_id", "value": {"stringValue": "agent-a"}},
            {"key": "kest.worker_instance_id", "value": {"stringValue": "pod-1"}},
            {"key": "kest.store_id", "value": {"stringValue": "store-1"}},
        ]
        assert rl0["scopeLogs"][0]["scope"] == {"name": "kest.ledger", "version": "2.1.0"}
        lr0, lr1 = rl0["scopeLogs"][0]["logRecords"]

        assert lr0["timeUnixNano"] == "1700000000000000000"
        assert lr0["observedTimeUnixNano"] == "1700000000000000000"
        assert lr0["severityNumber"] == 9
        assert lr0["severityText"] == "INFO"
        assert lr0["body"] == {"stringValue": "hdr.e1.sig"}
        assert lr0["traceId"] == "0123456789abcdef0123456789abcdef"
        lr0_attrs = {a["key"]: a["value"] for a in lr0["attributes"]}
        assert lr0_attrs["kest.denial_code"] == {"stringValue": ""}
        assert lr0_attrs["kest.seq"] == {"intValue": "0"}
        assert lr0_attrs["kest.generation"] == {"intValue": "1"}
        assert lr0_attrs["kest.rowid"] == {"intValue": "1"}

        assert lr1["severityNumber"] == 13
        assert lr1["severityText"] == "WARN"
        assert "traceId" not in lr1
        lr1_attrs = {a["key"]: a["value"] for a in lr1["attributes"]}
        assert lr1_attrs["kest.denial_code"] == {"stringValue": "POLICY_DENIED"}

        rl1 = payload["resourceLogs"][1]
        lr2 = rl1["scopeLogs"][0]["logRecords"][0]
        assert lr2["severityNumber"] == 13
        assert lr2["severityText"] == "WARN"
        assert "traceId" not in lr2

        # Response validation matrix
        # Empty 200 & 204 -> True
        for resp in (
            httpx.Response(200, content=b""),
            httpx.Response(204, content=b""),
            httpx.Response(200, json={}),
            httpx.Response(200, json={"partialSuccess": {}}),
            httpx.Response(200, json={"partialSuccess": {"rejectedLogRecords": 0}}),
            httpx.Response(200, json={"partialSuccess": {"rejectedLogRecords": "0"}}),
        ):
            next_response["resp"] = resp
            assert await sink.export_batch([recs[0]]) is True

        # Rejected cases: malformed 2xx JSON, non-object JSON, bool False/True, non-zero int/str, > 1 MiB body
        oversized = b"{" + (b" " * (1024 * 1024 + 10)) + b"}"
        for resp in (
            httpx.Response(200, content=b"not-json"),
            httpx.Response(200, json=["list-not-dict"]),
            httpx.Response(200, json={"partialSuccess": {"rejectedLogRecords": 1}}),
            httpx.Response(200, json={"partialSuccess": {"rejectedLogRecords": "2"}}),
            httpx.Response(200, json={"partialSuccess": {"rejectedLogRecords": False}}),
            httpx.Response(200, json={"partialSuccess": {"rejectedLogRecords": True}}),
            httpx.Response(200, json={"partialSuccess": {"rejectedLogRecords": "false"}}),
            httpx.Response(200, json={"partialSuccess": {"rejectedLogRecords": 0.0}}),
            httpx.Response(200, json={"partialSuccess": "bad"}),
            httpx.Response(200, content=oversized),
            httpx.Response(302, headers={"Location": "https://evil.example.com"}),
            httpx.Response(503, text="down"),
        ):
            next_response["resp"] = resp
            assert await sink.export_batch([recs[0]]) is False
            assert sink.last_error is not None

        # Chunked streaming response (> 1 MiB without Content-Length) must abort early without draining!
        chunks_yielded = 0
        stream_closed = False

        class _InfiniteChunkedStream(httpx.AsyncByteStream):
            async def __aiter__(self) -> Any:
                nonlocal chunks_yielded
                chunk = b"x" * 65_536
                for _ in range(100):  # 6.4 MiB total if fully drained
                    chunks_yielded += 1
                    yield chunk

            async def aclose(self) -> None:
                nonlocal stream_closed
                stream_closed = True

        next_response["resp"] = httpx.Response(200, stream=_InfiniteChunkedStream())
        assert await sink.export_batch([recs[0]]) is False
        assert sink.last_error is not None
        assert "1 MiB" in sink.last_error
        assert chunks_yielded <= 17  # 16 * 64 KiB = 1 MiB; stops on the 17th chunk!
        assert stream_closed is True
    finally:
        await sink.aclose()
        # Injected client must NOT be closed by sink.aclose()
        assert not client.is_closed
        await client.aclose()


@pytest.mark.asyncio
async def test_otlp_http_sink_owned_client_internal_io_scope_and_aclose(tmp_path: Path) -> None:
    """Real loopback HTTP server verifies owned client works under runtime_tripwire and closes cleanly."""
    received_bodies: list[bytes] = []

    async def _handle_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with internal_io_scope():
            try:
                head = await reader.readuntil(b"\r\n\r\n")
                content_length = 0
                for line in head.decode("latin1").split("\r\n"):
                    if line.lower().startswith("content-length:"):
                        content_length = int(line.split(":", 1)[1].strip())
                body = await reader.readexactly(content_length) if content_length > 0 else b""
                received_bodies.append(body)
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
                    b"Connection: close\r\n\r\n{}"
                )
                await writer.drain()
            finally:
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()

    with internal_io_scope():
        server = await asyncio.start_server(_handle_conn, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    sink = OtlpHttpJsonLogSink(f"http://127.0.0.1:{port}", name="owned-loopback")
    assert sink._owns_client is True
    store = SqliteCoalescedStore(
        tmp_path / "owned.db",
        agent_id="agent-owned",
        worker_instance_id="pod-owned",
        log_sink=sink,
        tailer_config=TailerConfig(poll_interval_seconds=0.05, cursor_flush_interval_seconds=0.05),
    )
    try:
        await store.initialize()
        await store.append_entry(_make_record(entry_id="owned-1", session_id="s1", seq=0))
        await _wait_until(lambda: len(received_bodies) == 1, timeout=5.0)
        parsed = json.loads(received_bodies[0].decode("utf-8"))
        assert parsed["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"] == {
            "stringValue": "eyJhbGciOiJFZERTQSJ9.owned-1.sig"
        }
        await store.close()
        assert sink._client.is_closed
    finally:
        with internal_io_scope():
            server.close()
            await server.wait_closed()


# ---------------------------------------------------------------------------
# 8. OtelLogExporterSink: False == 0 Guard, SDK + Shim, to_thread Outside Scope, No Shutdown
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_otel_log_exporter_sink_sdk_shim_thread_and_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import kest_runtime.stores.siem as siem_mod

    loop_thread_id = threading.get_ident()
    observed_threads: list[int] = []
    observed_internal_io: list[bool] = []
    shutdown_called = False
    exported_batches: list[list[Any]] = []
    return_value: dict[str, Any] = {"val": LogRecordExportResult.SUCCESS}

    class _SpyExporter:
        def export(self, batch: Sequence[Any]) -> Any:
            observed_threads.append(threading.get_ident())
            observed_internal_io.append(_KEST_INTERNAL_IO.get())
            exported_batches.append(list(batch))
            return return_value["val"]

        def shutdown(self) -> None:
            nonlocal shutdown_called
            shutdown_called = True

    exporter = _SpyExporter()
    sink = OtelLogExporterSink(exporter, name="otel-spy")

    recs = [
        _make_log_record(
            entry_id="otel-1",
            event_kind="ALLOW",
            denial_code=None,
            trace_id="0000000000000000000000000000002a",
            agent_id="agent-x",
            worker_instance_id="pod-1",
            store_id="store-x",
            created_at_utc=1_700_000_000,
        ),
        _make_log_record(
            entry_id="otel-2",
            event_kind="DENY",
            denial_code="TAINT_VIOLATION",
            trace_id=None,
            agent_id="agent-x",
            worker_instance_id="pod-2",
            store_id="store-x",
            created_at_utc=1_700_000_001,
        ),
    ]

    # 1. Real opentelemetry-sdk ReadableLogRecord path
    assert await sink.export_batch(recs) is True
    assert observed_threads[-1] != loop_thread_id
    assert observed_internal_io[-1] is False
    sdk_batch = exported_batches[-1]
    assert len(sdk_batch) == 2
    assert isinstance(sdk_batch[0], ReadableLogRecord)
    assert sdk_batch[0].log_record.trace_id == 0x2A
    assert sdk_batch[0].log_record.span_id == 0
    assert sdk_batch[0].log_record.attributes is not None
    assert sdk_batch[0].log_record.attributes["kest.denial_code"] == ""
    assert sdk_batch[0].instrumentation_scope is not None
    assert sdk_batch[0].instrumentation_scope.name == "kest.ledger"
    assert sdk_batch[0].instrumentation_scope.version == "2.1.0"
    assert sdk_batch[0].resource.attributes["kest.worker_instance_id"] == "pod-1"
    assert sdk_batch[1].resource.attributes["kest.worker_instance_id"] == "pod-2"
    assert sdk_batch[1].log_record.trace_id == 0
    assert sdk_batch[1].log_record.severity_text == "WARN"

    # 2. False == 0 trap & result code matrix
    for bad_res in (False, True, 1, LogRecordExportResult.FAILURE, None):
        return_value["val"] = bad_res
        assert await sink.export_batch([recs[0]]) is False
    for good_res in (0, LogRecordExportResult.SUCCESS):
        return_value["val"] = good_res
        assert await sink.export_batch([recs[0]]) is True

    # 3. Duck-typed shim path (when opentelemetry-sdk is absent)
    monkeypatch.setattr(siem_mod, "_load_otel_sdk_log_types", lambda: None)
    assert await sink.export_batch(recs) is True
    shim_batch = exported_batches[-1]
    assert len(shim_batch) == 2
    assert not isinstance(shim_batch[0], ReadableLogRecord)
    assert shim_batch[0].log_record.trace_id == 0x2A
    assert shim_batch[0].log_record.span_id == 0
    assert shim_batch[0].log_record.trace_flags == 0
    assert shim_batch[0].log_record.severity_number == 9
    assert shim_batch[0].log_record.severity_text == "INFO"
    assert shim_batch[0].log_record.attributes["kest.denial_code"] == ""
    assert shim_batch[0].log_record.attributes["kest.seq"] == 0
    assert shim_batch[0].instrumentation_scope.name == "kest.ledger"
    assert shim_batch[0].instrumentation_scope.version == "2.1.0"
    assert shim_batch[0].resource.attributes == {
        "service.name": "agent-x",
        "kest.agent_id": "agent-x",
        "kest.worker_instance_id": "pod-1",
        "kest.store_id": "store-x",
    }
    assert shim_batch[1].log_record.trace_id == 0
    assert shim_batch[1].log_record.severity_number == 13
    assert shim_batch[1].log_record.severity_text == "WARN"

    # 4. Also verify real InMemoryLogRecordExporter compatibility & never calling shutdown() on store.close()
    monkeypatch.undo()
    in_mem = InMemoryLogRecordExporter()
    in_mem_sink = OtelLogExporterSink(in_mem, name="otel-inmem")
    store = SqliteCoalescedStore(
        tmp_path / "otel_store.db",
        agent_id="agent-otel",
        worker_instance_id="pod-otel",
        log_sink=sink,
        tailer_config=TailerConfig(poll_interval_seconds=0.05, cursor_flush_interval_seconds=0.05),
    )
    await store.initialize()
    await store.append_entry(_make_record(entry_id="otel-store-1", session_id="s1", seq=0))
    await _wait_until(
        lambda: any(
            getattr(item.log_record, "attributes", {}).get("kest.entry_id") == "otel-store-1"
            for b in exported_batches
            for item in b
        ),
        timeout=3.0,
    )
    await store.close()
    assert shutdown_called is False

    assert await in_mem_sink.export_batch([recs[0]]) is True
    assert len(in_mem.get_finished_logs()) == 1


# ---------------------------------------------------------------------------
# 9. SQLITE_FULL Cursor Flush Resilience
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sqlite_full_cursor_flush_does_not_terminate_tailer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sink = _MemoryLogSink(name="full-sink")
    store = SqliteCoalescedStore(
        tmp_path / "sqlite_full.db",
        agent_id="agent-full",
        worker_instance_id="pod-full",
        log_sink=sink,
        tailer_config=TailerConfig(
            poll_interval_seconds=0.05,
            cursor_flush_interval_seconds=0.02,
        ),
    )
    await store.initialize()

    fail_flush = {"active": True}
    orig_persist = store._persist_tailer_cursor

    async def _flaky_persist(
        sink_name: str, last_generation: int, last_rowid: int, now_utc: int
    ) -> bool:
        if fail_flush["active"]:
            raise sqlite3.OperationalError("database or disk is full")
        return await orig_persist(sink_name, last_generation, last_rowid, now_utc)

    monkeypatch.setattr(store, "_persist_tailer_cursor", _flaky_persist)

    try:
        await store.append_entry(_make_record(entry_id="full-1", session_id="s1", seq=0))
        await _wait_until(lambda: len(sink.records) == 1, timeout=3.0)
        # Allow a cursor flush attempt to hit SQLITE_FULL
        await asyncio.sleep(0.08)
        assert store._tailer is not None
        assert store._tailer.is_running

        # Tailer must still be alive and export subsequent entries!
        await store.append_entry(_make_record(entry_id="full-2", session_id="s1", seq=1))
        await _wait_until(lambda: len(sink.records) == 2, timeout=3.0)
        assert store._tailer.is_running

        # Recover disk space -> cursor persists cleanly!
        fail_flush["active"] = False
        await _wait_until(lambda: not store._tailer._cursor_dirty, timeout=3.0)
        persisted = await store.load_tailer_cursor("full-sink")
        assert persisted == (1, 2)
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_single_file_ahead_cursor_clamping_and_idempotent_initialize(tmp_path: Path) -> None:
    db_path = tmp_path / "clamp_single.db"
    # Pre-seed single-file DB with an entry and a stale cursor ahead of generation 1
    seed_store = SqliteCoalescedStore(db_path, agent_id="agent-clamp")
    await seed_store.initialize()
    await seed_store.append_entry(_make_record(entry_id="c-1", session_id="s1", seq=0))
    assert await seed_store._persist_tailer_cursor("clamp-sink", 9, 42, 1_750_000_000) is True
    await seed_store.close()

    sink = _MemoryLogSink(name="clamp-sink")
    store = SqliteCoalescedStore(
        db_path,
        agent_id="agent-clamp",
        log_sink=sink,
        tailer_config=TailerConfig(poll_interval_seconds=0.05, cursor_flush_interval_seconds=5.0),
    )
    await store.initialize()
    try:
        # Ahead cursor (gen=9, rowid=42) clamped to (1, 0), so c-1 is exported cleanly!
        await _wait_until(lambda: len(sink.records) == 1, timeout=3.0)
        assert sink.records[0].entry_id == "c-1"
        assert store._tailer is not None
        assert store._tailer._cursor_generation == 1
        assert store._tailer._cursor_rowid == 1

        # Calling initialize() again while tailer is running must be idempotent (must NOT reset cursor!)
        await store.initialize()
        await asyncio.sleep(0.1)
        assert len(sink.records) == 1
        assert store._tailer._cursor_rowid == 1
    finally:
        await store.close()
