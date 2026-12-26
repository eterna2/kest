from __future__ import annotations

from typing import TYPE_CHECKING, Any

from kest_runtime import (
    ArchiveSink,
    BundleRing,
    CoalescedCommitCoordinator,
    CommitCoordinator,
    CommitResult,
    DenialCode,
    EntrySigner,
    ExecutionPermit,
    IdentityVerifier,
    InflightIntentRecord,
    InMemoryCoalescedStore,
    KestDeniedError,
    KestRuntime,
    KestSession,
    KestTelemetry,
    LedgerLogRecord,
    LedgerLogSink,
    LedgerRecord,
    LedgerSignInput,
    LineageStore,
    LocalKeyPopVerifier,
    OtelLogExporterSink,
    OtlpHttpJsonLogSink,
    PermitState,
    PruneResult,
    ResponseGateResult,
    RotationConfig,
    SegmentArtifact,
    SegmentSigner,
    SessionSnapshotData,
    SessionStateStore,
    SignerConfig,
    SqliteCoalescedStore,
    StatelessMcpVerifier,
    TailerConfig,
    ToolCallPermitContext,
    ToolSpec,
    freeze_initial_tools,
    get_active_permit,
)

if TYPE_CHECKING:
    from kest_runtime.stores.postgres_store import PostgresCoalescedStore

__version__ = "2.2.1"


def __getattr__(name: str) -> Any:
    if name == "PostgresCoalescedStore":
        try:
            from kest_runtime.stores.postgres_store import PostgresCoalescedStore as _PgStore
        except ImportError as exc:
            raise ImportError("Install kest[postgres] to use PostgresCoalescedStore") from exc
        return _PgStore
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ArchiveSink",
    "BundleRing",
    "CoalescedCommitCoordinator",
    "CommitCoordinator",
    "CommitResult",
    "DenialCode",
    "EntrySigner",
    "ExecutionPermit",
    "IdentityVerifier",
    "InMemoryCoalescedStore",
    "InflightIntentRecord",
    "KestDeniedError",
    "KestRuntime",
    "KestSession",
    "KestTelemetry",
    "LedgerLogRecord",
    "LedgerLogSink",
    "LedgerRecord",
    "LedgerSignInput",
    "LineageStore",
    "LocalKeyPopVerifier",
    "OtelLogExporterSink",
    "OtlpHttpJsonLogSink",
    "PermitState",
    "PostgresCoalescedStore",
    "PruneResult",
    "ResponseGateResult",
    "RotationConfig",
    "SegmentArtifact",
    "SegmentSigner",
    "SessionSnapshotData",
    "SessionStateStore",
    "SignerConfig",
    "SqliteCoalescedStore",
    "StatelessMcpVerifier",
    "TailerConfig",
    "ToolCallPermitContext",
    "ToolSpec",
    "__version__",
    "freeze_initial_tools",
    "get_active_permit",
]
