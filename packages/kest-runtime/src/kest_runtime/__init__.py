from __future__ import annotations

from typing import TYPE_CHECKING, Any

from kest_kernel import DenialCode

from kest_runtime.coordinator import CoalescedCommitCoordinator, CommitCoordinator
from kest_runtime.errors import KestDeniedError
from kest_runtime.identity.base import IdentityVerifier
from kest_runtime.identity.pop import LocalKeyPopVerifier
from kest_runtime.mcp_verifier import StatelessMcpVerifier
from kest_runtime.otel import KestTelemetry
from kest_runtime.permit import ExecutionPermit, PermitState, get_active_permit
from kest_runtime.runtime import BundleRing, KestRuntime
from kest_runtime.session import KestSession, SignerConfig, ToolSpec
from kest_runtime.steering import freeze_initial_tools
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
    "freeze_initial_tools",
    "get_active_permit",
]
