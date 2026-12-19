from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from opentelemetry import metrics, trace
from opentelemetry.metrics import Meter, MeterProvider
from opentelemetry.trace import Span, Tracer, TracerProvider

from kest_runtime._internal_io import internal_io_scope


class KestTelemetry:
    """OpenTelemetry spans (11 mandatory attributes) and metrics (zero payload leakage)."""

    def __init__(
        self,
        *,
        tracer_provider: TracerProvider | None = None,
        meter_provider: MeterProvider | None = None,
    ) -> None:
        with internal_io_scope():
            self._tracer: Tracer = trace.get_tracer(
                "kest.runtime",
                "2.0.1",
                tracer_provider=tracer_provider,
            )
            meter: Meter = metrics.get_meter(
                "kest.runtime",
                "2.0.1",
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

    def record_store_error(self, store_name: str) -> None:
        with internal_io_scope():
            self._store_errors_total.add(1, {"store": store_name})
