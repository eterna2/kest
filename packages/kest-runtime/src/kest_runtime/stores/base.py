from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from kest_kernel import ExecutionPermitSpec, KernelEffect

from kest_runtime.permit import ExecutionPermit


@dataclass(frozen=True)
class LedgerSignInput:
    entry_id: str
    session_id: str
    scope_id: str
    seq: int
    parent_hashes: list[str]
    event_kind: str
    action_kind: str
    denial_code: str | None
    tool_id: str | None
    zone_id: str | None
    bundle_epoch: int
    manifest_digest: str
    enforcement_mode: str
    matched_cedar_rule_ids: list[str]
    payload_sha256: str
    approval_jti: str | None
    approver_kid: str | None
    witnessed_peer: dict[str, str] | None
    created_at_utc: int


EntrySigner = Callable[[LedgerSignInput], str]


@dataclass(frozen=True)
class LedgerRecord:
    entry_id: str
    session_id: str
    seq: int
    parent_hashes: list[str]
    event_kind: str
    denial_code: str | None
    entry_sha256: str
    jws_compact: str
    created_at_utc: int


@dataclass(frozen=True)
class InflightIntentRecord:
    entry_id: str
    session_id: str
    scope_id: str
    worker_instance_id: str
    lease_expires_at_utc: int
    tool_id: str
    payload_sha256: str
    worst_taints: list[str]
    worst_zones: list[str]
    created_at_utc: int


@dataclass(frozen=True)
class SessionSnapshotData:
    local_agent_id: str
    session_id: str
    scope_id: str
    tip_hash: str
    state_version: int
    pinned_manifest_digest: str
    pinned_policy_digest: str
    pinned_bundle_epoch: int
    is_locked: bool
    scope_taints: dict[str, dict[str, int]] = field(default_factory=dict)
    scope_parents: dict[str, str | None] = field(default_factory=dict)
    scope_limits: dict[str, dict[str, Any]] = field(default_factory=dict)
    coi_locks: dict[str, str] = field(default_factory=dict)
    observed_zones: list[str] = field(default_factory=list)
    quarantined_returns: int = 0
    quarantined_return_bytes: int = 0
    active_inflight: list[InflightIntentRecord] = field(default_factory=list)
    expired_inflight: list[InflightIntentRecord] = field(default_factory=list)
    consumed_pop_jtis: set[str] = field(default_factory=set)
    consumed_approval_jtis: set[str] = field(default_factory=set)
    max_bundle_epoch: int = 0
    max_revocation_epoch: int = 0


@dataclass(frozen=True)
class CommitResult:
    entry_id: str
    seq: int
    root_hash: str
    tip_hash: str
    state_version: int
    bundle_epoch: int
    decision: str
    denial_code: str | None = None


@dataclass(frozen=True)
class ResponseGateResult:
    decision: str
    commit: CommitResult
    denial_code: str | None = None


@dataclass(frozen=True)
class ToolCallPermitContext:
    permit: ExecutionPermit
    commit: CommitResult
    pre_scoped_zone: str | None


class SessionStateStore(Protocol):
    async def get_snapshot(
        self,
        session_id: str,
        scope_id: str,
        now_utc: int,
    ) -> SessionSnapshotData | None: ...

    async def get_epoch_watermarks(self) -> tuple[int, int]: ...

    async def commit_precall_reservation(
        self,
        snapshot: SessionSnapshotData,
        effect: KernelEffect,
        entry_signer: EntrySigner,
        now_utc: int,
        *,
        entry_id: str,
        scope_id: str,
        tool_id: str,
        payload_sha256: str,
        bundle_epoch: int,
        revocation_epoch: int,
        manifest_digest: str,
        enforcement_mode: str,
        egress_or_mutation: bool,
        zone_to_coi: dict[str, str],
        approval_jti: str | None = None,
        approver_kid: str | None = None,
        trace_id: str = "",
    ) -> CommitResult: ...

    async def commit_post_response(
        self,
        session_id: str,
        scope_id: str,
        intent_entry_id: str,
        outcome_entry_id: str,
        tool_id: str,
        action_kind: str,
        effect: KernelEffect,
        entry_signer: EntrySigner,
        now_utc: int,
        *,
        payload_sha256: str,
        bundle_epoch: int,
        manifest_digest: str,
        enforcement_mode: str,
        zone_to_coi: dict[str, str],
        trace_id: str = "",
    ) -> CommitResult: ...

    async def commit_handoff_or_return(
        self,
        snapshot: SessionSnapshotData,
        effect: KernelEffect,
        entry_signer: EntrySigner,
        now_utc: int,
        *,
        entry_id: str,
        scope_id: str,
        action_kind: str,
        payload_sha256: str,
        bundle_epoch: int,
        revocation_epoch: int,
        manifest_digest: str,
        enforcement_mode: str,
        zone_to_coi: dict[str, str],
        extra_parent_hashes: list[str] | None = None,
        witnessed_peer: dict[str, str] | None = None,
        trace_id: str = "",
        max_quarantined_returns: int | None = None,
        max_quarantined_return_bytes: int | None = None,
        lineage_finalizer: Callable[[str, int, set[str], dict[str, str]], str] | None = None,
    ) -> tuple[CommitResult, Any, str | None]: ...

    async def update_epoch_watermarks(
        self,
        max_bundle_epoch: int,
        max_revocation_epoch: int,
        now_utc: int,
    ) -> None: ...


class LineageStore(Protocol):
    async def append_entry(self, record: LedgerRecord) -> None: ...

    async def read_session_entries(
        self,
        session_id: str,
        limit: int | None = None,
    ) -> list[LedgerRecord]: ...


__all__ = [
    "CommitResult",
    "EntrySigner",
    "ExecutionPermitSpec",
    "InflightIntentRecord",
    "LedgerRecord",
    "LedgerSignInput",
    "LineageStore",
    "ResponseGateResult",
    "SessionSnapshotData",
    "SessionStateStore",
    "ToolCallPermitContext",
]
