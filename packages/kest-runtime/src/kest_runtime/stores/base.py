from __future__ import annotations

import math
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from kest_kernel import ExecutionPermitSpec, KernelEffect

from kest_runtime.permit import ExecutionPermit

_STORE_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")


@dataclass(frozen=True)
class RotationConfig:
    segment_max_bytes: int = 64 * 1024 * 1024
    segment_max_entries: int = 100_000
    segment_max_age_seconds: int = 3_600
    soft_max_disk_bytes: int = 768 * 1024 * 1024
    max_disk_bytes: int = 1_024 * 1024 * 1024
    drain_headroom_bytes: int = 16 * 1024 * 1024
    disk_check_interval_commits: int = 32
    archive_retry_base_seconds: float = 1.0
    archive_retry_max_seconds: float = 60.0
    store_id: str | None = None

    def __post_init__(self) -> None:
        int_fields = (
            ("segment_max_bytes", self.segment_max_bytes),
            ("segment_max_entries", self.segment_max_entries),
            ("segment_max_age_seconds", self.segment_max_age_seconds),
            ("soft_max_disk_bytes", self.soft_max_disk_bytes),
            ("max_disk_bytes", self.max_disk_bytes),
            ("drain_headroom_bytes", self.drain_headroom_bytes),
            ("disk_check_interval_commits", self.disk_check_interval_commits),
        )
        for name, val in int_fields:
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise ValueError(f"{name} must be a positive integer, got {val!r}")

        float_fields = (
            ("archive_retry_base_seconds", self.archive_retry_base_seconds),
            ("archive_retry_max_seconds", self.archive_retry_max_seconds),
        )
        for name, fval in float_fields:
            if (
                isinstance(fval, bool)
                or not isinstance(fval, (int, float))
                or not math.isfinite(fval)
                or fval <= 0
            ):
                raise ValueError(f"{name} must be a positive finite number, got {fval!r}")

        if not (2 * self.segment_max_bytes <= self.soft_max_disk_bytes < self.max_disk_bytes):
            raise ValueError(
                "RotationConfig requires 2 * segment_max_bytes <= soft_max_disk_bytes < max_disk_bytes"
            )
        if self.archive_retry_base_seconds > self.archive_retry_max_seconds:
            raise ValueError(
                "RotationConfig requires archive_retry_base_seconds <= archive_retry_max_seconds"
            )
        if self.store_id is not None and (
            not isinstance(self.store_id, str)
            or _STORE_ID_RE.fullmatch(self.store_id) is None
            or self.store_id in (".", "..")
            or self.store_id.endswith(".")
        ):
            raise ValueError(f"invalid store_id: {self.store_id!r}")


@dataclass(frozen=True)
class SegmentArtifact:
    generation: int
    local_path: Path
    archive_name: str
    sha256: str
    size_bytes: int
    entry_count: int
    agent_id: str
    worker_instance_id: str
    store_id: str
    min_created_at_utc: int | None
    max_created_at_utc: int | None
    sealed_at_utc: int
    seal_jws: str


class ArchiveSink(Protocol):
    async def archive_segment(self, artifact: SegmentArtifact) -> bool: ...


SegmentSigner = Callable[[dict[str, Any]], str]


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
    trace_id: str | None = None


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
    signed_lineage: str | None = None
    signed_receipt: str | None = None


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


@dataclass(frozen=True)
class PruneResult:
    """Summary of expired hot-state rows removed by ``prune_expired()``."""

    sessions_pruned: int
    tombstones_pruned: int
    jtis_pruned: int
    handoff_heads_pruned: int
    has_more: bool


class SessionStateStore(Protocol):
    """Hot mutable security state store.

    Concrete store implementations expose ``backend_name: str`` (``"sqlite"``,
    ``"postgres"``, or ``"memory"``). Custom external stores that omit
    ``backend_name`` fall back to ``"unknown"`` in coordinator telemetry.
    """

    async def get_snapshot(
        self,
        session_id: str,
        scope_id: str,
        now_utc: int,
        *,
        session_ttl_seconds: int | None = None,
        allow_unseen_handoff: bool = False,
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
        action_kind: str = "ToolCall",
        pop_jti: str | None = None,
        pop_exp: int | None = None,
        allow_unseen_handoff: bool = False,
        state_scope_id: str | None = None,
        lineage_finalizer: Callable[[str, int, set[str], dict[str, str]], str] | None = None,
        receipt_finalizer: Callable[[str, str, str, str, str | None, bool], str | None]
        | None = None,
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
        extra_parent_hashes: list[str] | None = None,
        witnessed_peer: dict[str, str] | None = None,
        receipt_finalizer: Callable[[str, str, str, str, str | None, bool], str | None]
        | None = None,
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
    "ArchiveSink",
    "CommitResult",
    "EntrySigner",
    "ExecutionPermitSpec",
    "InflightIntentRecord",
    "LedgerRecord",
    "LedgerSignInput",
    "LineageStore",
    "PruneResult",
    "ResponseGateResult",
    "RotationConfig",
    "SegmentArtifact",
    "SegmentSigner",
    "SessionSnapshotData",
    "SessionStateStore",
    "ToolCallPermitContext",
]
