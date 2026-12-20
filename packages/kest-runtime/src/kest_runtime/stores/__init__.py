from __future__ import annotations

from typing import TYPE_CHECKING, Any

from kest_runtime.stores.base import (
    ArchiveSink,
    CommitResult,
    EntrySigner,
    InflightIntentRecord,
    LedgerRecord,
    LedgerSignInput,
    LineageStore,
    PruneResult,
    ResponseGateResult,
    RotationConfig,
    SegmentArtifact,
    SegmentSigner,
    SessionSnapshotData,
    SessionStateStore,
    ToolCallPermitContext,
)
from kest_runtime.stores.memory import InMemoryCoalescedStore
from kest_runtime.stores.siem import (
    LedgerLogRecord,
    LedgerLogSink,
    OtelLogExporterSink,
    OtlpHttpJsonLogSink,
    TailerConfig,
)
from kest_runtime.stores.sqlite_store import SqliteCoalescedStore

if TYPE_CHECKING:
    from kest_runtime.stores.postgres_store import PostgresCoalescedStore


def __getattr__(name: str) -> Any:
    if name == "PostgresCoalescedStore":
        try:
            from kest_runtime.stores.postgres_store import PostgresCoalescedStore as _PgStore
        except ImportError as exc:
            raise ImportError(
                "Install kest-runtime[postgres] to use PostgresCoalescedStore"
            ) from exc
        return _PgStore
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ArchiveSink",
    "CommitResult",
    "EntrySigner",
    "InMemoryCoalescedStore",
    "InflightIntentRecord",
    "LedgerLogRecord",
    "LedgerLogSink",
    "LedgerRecord",
    "LedgerSignInput",
    "LineageStore",
    "OtelLogExporterSink",
    "OtlpHttpJsonLogSink",
    "PostgresCoalescedStore",
    "PruneResult",
    "ResponseGateResult",
    "RotationConfig",
    "SegmentArtifact",
    "SegmentSigner",
    "SessionSnapshotData",
    "SessionStateStore",
    "SqliteCoalescedStore",
    "TailerConfig",
    "ToolCallPermitContext",
]
