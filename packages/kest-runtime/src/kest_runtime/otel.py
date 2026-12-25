from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from opentelemetry import metrics, trace
from opentelemetry.metrics import Meter, MeterProvider
from opentelemetry.trace import Span, Tracer, TracerProvider

from kest_runtime._internal_io import internal_io_scope


class KestTelemetry:
    """OpenTelemetry spans (10 mandatory attributes plus optional kest.store_backend) and metrics (zero payload leakage)."""

    def __init__(
        self,
        *,
        tracer_provider: TracerProvider | None = None,
        meter_provider: MeterProvider | None = None,
    ) -> None:
        with internal_io_scope():
            self._tracer: Tracer = trace.get_tracer(
                "kest.runtime",
                "2.2.1",
                tracer_provider=tracer_provider,
            )
            meter: Meter = metrics.get_meter(
                "kest.runtime",
                "2.2.1",
                meter_provider=meter_provider,
            )
            self._kernel_eval_ms = meter.create_histogram(
                "kest_kernel_eval_duration_ms",
                unit="ms",
            )
            self._store_commit_ms = meter.create_histogram(
                "kest_store_commit_duration_ms",
                unit="ms",
            )
            self._decisions_total = meter.create_counter("kest_decisions_total")
            self._quarantine_returns_total = meter.create_counter("kest_quarantine_returns_total")
            self._bundle_epoch_current = meter.create_gauge("kest_bundle_epoch_current")
            self._store_errors_total = meter.create_counter("kest_store_errors_total")
            self._ledger_disk_bytes = meter.create_gauge("kest_ledger_disk_bytes", unit="By")
            self._ledger_disk_pressure_state = meter.create_gauge(
                "kest_ledger_disk_pressure_state",
                unit="1",
            )
            self._ledger_unarchived_segments = meter.create_gauge(
                "kest_ledger_unarchived_segments",
                unit="1",
            )
            self._ledger_oldest_unarchived_age_seconds = meter.create_gauge(
                "kest_ledger_oldest_unarchived_age_seconds",
                unit="s",
            )
            self._ledger_rotations_total = meter.create_counter(
                "kest_ledger_rotations_total",
                unit="1",
            )
            self._ledger_archive_attempts_total = meter.create_counter(
                "kest_ledger_archive_attempts_total",
                unit="1",
            )
            self._ledger_archive_duration_ms = meter.create_histogram(
                "kest_ledger_archive_duration_ms",
                unit="ms",
            )
            self._otlp_tailer_lag_entries = meter.create_gauge(
                "kest_otlp_tailer_lag_entries",
                unit="1",
            )
            self._otlp_tailer_errors_total = meter.create_counter(
                "kest_otlp_tailer_errors_total",
                unit="1",
            )
            self._otlp_tailer_skipped_segments_total = meter.create_counter(
                "kest_otlp_tailer_skipped_segments_total",
                unit="1",
            )
            self._lease_reclaimed_late_arrivals_total = meter.create_counter(
                "kest_lease_reclaimed_late_arrivals_total",
                unit="1",
            )
            self._postgres_pool_wait_duration_ms = meter.create_histogram(
                "kest_postgres_pool_wait_duration_ms",
                unit="ms",
            )
            self._postgres_tx_retries_total = meter.create_counter(
                "kest_postgres_tx_retries_total",
                unit="1",
            )
            self._postgres_pruned_rows_total = meter.create_counter(
                "kest_postgres_pruned_rows_total",
                unit="1",
            )
            self._receipt_verifications_total = meter.create_counter(
                "kest_receipt_verifications_total",
                unit="1",
            )
            self._receipt_size_bytes = meter.create_histogram(
                "kest_receipt_size_bytes",
                unit="By",
            )
            self._mcp_request_header_meta_mismatch_total = meter.create_counter(
                "kest_mcp_request_header_meta_mismatch_total",
                unit="1",
            )

    @contextmanager
    def start_eval_span(self) -> Iterator[tuple[Span, str]]:
        with internal_io_scope(), self._tracer.start_as_current_span("kest.evaluate") as span:
            ctx = span.get_span_context()
            trace_id = f"{ctx.trace_id:032x}" if ctx and ctx.trace_id else "0" * 32
            yield span, trace_id

    def annotate_eval_span(
        self,
        span: Span,
        *,
        entry_id: str,
        root_hash: str,
        tip_hash: str,
        manifest_id: str,
        bundle_epoch: int,
        session_seq: int,
        event_kind: str,
        decision: str,
        denial_code: str | None,
        enforcement_mode: str,
        direction: str,
        kernel_eval_ms: float | None = None,
        store_commit_ms: float | None = None,
        quarantine_outcome: str | None = None,
        store_backend: str = "",
        verifier_mode: str = "",
        remote_aud: str = "",
    ) -> None:
        with internal_io_scope():
            attrs: dict[str, Any] = {
                "kest.entry_id": entry_id,
                "kest.root_hash": root_hash,
                "kest.tip_hash": tip_hash,
                "kest.manifest_id": manifest_id,
                "kest.bundle_epoch": int(bundle_epoch),
                "kest.session_seq": int(session_seq),
                "kest.event_kind": event_kind,
                "kest.decision": decision,
                "kest.denial_code": denial_code or "",
                "kest.enforcement_mode": enforcement_mode,
            }
            if store_backend:
                attrs["kest.store_backend"] = store_backend
            if verifier_mode:
                attrs["kest.verifier_mode"] = verifier_mode
            if remote_aud:
                attrs["kest.remote_aud"] = remote_aud
            span.set_attributes(attrs)
            self._decisions_total.add(
                1,
                {
                    "decision": decision,
                    "denial_code": denial_code or "",
                    "direction": direction,
                    "enforcement_mode": enforcement_mode,
                },
            )
            self._bundle_epoch_current.set(int(bundle_epoch))
            if kernel_eval_ms is not None:
                self._kernel_eval_ms.record(kernel_eval_ms, {"event_kind": event_kind})
            if store_commit_ms is not None:
                self._store_commit_ms.record(store_commit_ms, {"event_kind": event_kind})
            if quarantine_outcome is not None:
                self._quarantine_returns_total.add(1, {"outcome": quarantine_outcome})

    def annotate_aborted_eval_span(
        self,
        span: Span,
        *,
        entry_id: str,
        denial_code: str,
        event_kind: str,
        direction: str,
        enforcement_mode: str,
        manifest_id: str = "",
        bundle_epoch: int | None = None,
        root_hash: str = "",
        tip_hash: str = "",
        session_seq: int = 0,
        store_backend: str = "",
        verifier_mode: str = "",
        remote_aud: str = "",
    ) -> None:
        with internal_io_scope():
            attrs: dict[str, Any] = {
                "kest.entry_id": entry_id,
                "kest.root_hash": root_hash,
                "kest.tip_hash": tip_hash,
                "kest.manifest_id": manifest_id,
                "kest.bundle_epoch": int(bundle_epoch or 0),
                "kest.session_seq": int(session_seq),
                "kest.event_kind": event_kind,
                "kest.decision": "Deny",
                "kest.denial_code": denial_code,
                "kest.enforcement_mode": enforcement_mode,
            }
            if store_backend:
                attrs["kest.store_backend"] = store_backend
            if verifier_mode:
                attrs["kest.verifier_mode"] = verifier_mode
            if remote_aud:
                attrs["kest.remote_aud"] = remote_aud
            span.set_attributes(attrs)
            self._decisions_total.add(
                1,
                {
                    "decision": "Deny",
                    "denial_code": denial_code,
                    "direction": direction,
                    "enforcement_mode": enforcement_mode,
                },
            )
            if bundle_epoch is not None and bundle_epoch > 0:
                self._bundle_epoch_current.set(int(bundle_epoch))

    def record_store_error(self, store_name: str) -> None:
        with internal_io_scope():
            self._store_errors_total.add(1, {"store": store_name})

    def record_reclaimed_late_arrival(self, store_name: str) -> None:
        with internal_io_scope():
            self._lease_reclaimed_late_arrivals_total.add(1, {"store": store_name})

    def record_postgres_pool_wait(self, duration_ms: float) -> None:
        with internal_io_scope():
            self._postgres_pool_wait_duration_ms.record(float(duration_ms), {"store": "postgres"})

    def record_postgres_tx_retry(self, sqlstate: str) -> None:
        with internal_io_scope():
            self._postgres_tx_retries_total.add(1, {"store": "postgres", "sqlstate": sqlstate})

    def record_postgres_pruned_rows(self, table: str, count: int) -> None:
        if count > 0:
            with internal_io_scope():
                self._postgres_pruned_rows_total.add(
                    int(count),
                    {"store": "postgres", "table": table},
                )

    def record_ledger_disk_state(
        self,
        *,
        disk_bytes: int,
        pressure_state: int,
        unarchived_segments: int,
        oldest_unarchived_age_seconds: float,
    ) -> None:
        with internal_io_scope():
            self._ledger_disk_bytes.set(int(disk_bytes))
            self._ledger_disk_pressure_state.set(int(pressure_state))
            self._ledger_unarchived_segments.set(int(unarchived_segments))
            self._ledger_oldest_unarchived_age_seconds.set(float(oldest_unarchived_age_seconds))

    def record_ledger_rotation(self) -> None:
        with internal_io_scope():
            self._ledger_rotations_total.add(1)

    def record_ledger_archive_attempt(
        self,
        *,
        outcome: str,
        duration_ms: float,
    ) -> None:
        with internal_io_scope():
            attrs = {"outcome": outcome}
            self._ledger_archive_attempts_total.add(1, attrs)
            self._ledger_archive_duration_ms.record(float(duration_ms), attrs)

    def record_otlp_tailer_state(
        self,
        *,
        lag_entries: int,
        error_delta: int = 0,
        skipped_segments_delta: int = 0,
    ) -> None:
        with internal_io_scope():
            self._otlp_tailer_lag_entries.set(max(0, int(lag_entries)))
            if error_delta > 0:
                self._otlp_tailer_errors_total.add(int(error_delta))
            if skipped_segments_delta > 0:
                self._otlp_tailer_skipped_segments_total.add(int(skipped_segments_delta))

    def record_receipt_verification(
        self,
        outcome: str,
        remote_aud: str,
        size_bytes: int | None = None,
    ) -> None:
        allowed = {
            "ok",
            "missing",
            "invalid_sig",
            "binding_mismatch",
            "downgrade",
            "overflow_lock",
            "verified_deny",
        }
        norm_outcome = outcome if outcome in allowed else "binding_mismatch"
        with internal_io_scope():
            attrs = {"outcome": norm_outcome, "remote_aud": remote_aud}
            self._receipt_verifications_total.add(1, attrs)
            if size_bytes is not None and size_bytes >= 0:
                self._receipt_size_bytes.record(int(size_bytes), {"remote_aud": remote_aud})

    def record_mcp_header_meta_mismatch(self) -> None:
        with internal_io_scope():
            self._mcp_request_header_meta_mismatch_total.add(1)
