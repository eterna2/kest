from __future__ import annotations

import asyncio
import copy
from collections.abc import Callable
from dataclasses import replace
from typing import Any, TypeVar

from kest_kernel import KernelEffect

from kest_runtime.stores._engine import (
    StoredSessionState,
    TxBackend,
    _extract_unverified_jws_payload,
    _normalize_trace_id,
    compute_tombstone_expiry_pure,
    tx_commit_handoff_or_return,
    tx_commit_post_response,
    tx_commit_precall_reservation,
    tx_read_snapshot,
    validate_positive_int,
)
from kest_runtime.stores.base import (
    CommitResult,
    EntrySigner,
    InflightIntentRecord,
    LedgerRecord,
    SessionSnapshotData,
)

_T = TypeVar("_T")


class _MemoryTxBackend(TxBackend):
    def __init__(self, store: InMemoryCoalescedStore) -> None:
        self._s = store

    @property
    def session_ttl_seconds(self) -> int:
        return self._s.session_ttl_seconds

    @property
    def custom_tombstone_ttl_seconds(self) -> int:
        return self._s.custom_tombstone_ttl_seconds

    @property
    def max_unpersisted_handoff_heads(self) -> int:
        return self._s.max_unpersisted_handoff_heads

    @property
    def max_tombstone_rows(self) -> int:
        return self._s.max_tombstone_rows

    def get_epoch_watermarks(self) -> tuple[int, int]:
        return (self._s._max_bundle_epoch, self._s._max_revocation_epoch)

    def set_epoch_watermarks(
        self, max_bundle_epoch: int, max_revocation_epoch: int, now_utc: int
    ) -> None:
        self._s._max_bundle_epoch = max(self._s._max_bundle_epoch, max_bundle_epoch)
        self._s._max_revocation_epoch = max(self._s._max_revocation_epoch, max_revocation_epoch)

    def get_session(self, session_id: str) -> StoredSessionState | None:
        state = self._s._sessions.get(session_id)
        return copy.deepcopy(state) if state is not None else None

    def upsert_session(self, state: StoredSessionState) -> None:
        self._s._sessions[state.session_id] = copy.deepcopy(state)
        self._s._unpersisted_handoff_heads.pop(state.session_id, None)

    def get_inflight(self, session_id: str) -> list[InflightIntentRecord]:
        items = [r for r in self._s._inflight.values() if r.session_id == session_id]
        items.sort(key=lambda r: (r.created_at_utc, r.entry_id))
        return items

    def insert_inflight(self, rec: InflightIntentRecord) -> None:
        self._s._inflight[rec.entry_id] = rec

    def delete_inflight(self, entry_id: str) -> int:
        return 1 if self._s._inflight.pop(entry_id, None) is not None else 0

    def is_jti_consumed(self, kind: str, jti: str, now_utc: int) -> bool:
        entry = self._s._consumed_jtis.get((kind, jti))
        return entry is not None and entry[1] >= now_utc

    def get_active_jtis(self, session_id: str, now_utc: int) -> tuple[set[str], set[str]]:
        pops: set[str] = set()
        approvals: set[str] = set()
        for (kind, jti), (sid, exp) in self._s._consumed_jtis.items():
            if sid == session_id and exp >= now_utc:
                if kind == "pop":
                    pops.add(jti)
                elif kind == "approval":
                    approvals.add(jti)
        return pops, approvals

    def insert_consumed_jti(
        self, kind: str, jti: str, session_id: str, expires_at_utc: int
    ) -> None:
        self._s._consumed_jtis[(kind, jti)] = (session_id, expires_at_utc)

    def claim_jti(
        self, kind: str, jti: str, session_id: str, expires_at_utc: int, now_utc: int
    ) -> bool:
        entry = self._s._consumed_jtis.get((kind, jti))
        if entry is not None and entry[1] >= now_utc:
            return False
        self._s._consumed_jtis[(kind, jti)] = (session_id, expires_at_utc)
        return True

    def delete_jti(self, kind: str, jti: str) -> None:
        self._s._consumed_jtis.pop((kind, jti), None)

    def lazy_prune(self, now_utc: int) -> None:
        expired_jtis = [k for k, (_, exp) in self._s._consumed_jtis.items() if exp < now_utc]
        for k in expired_jtis:
            self._s._consumed_jtis.pop(k, None)

        # 1. Delete expired session_tombstones first.
        expired_tombstones = [
            sid for sid, (_sealed, exp) in self._s._session_tombstones.items() if exp < now_utc
        ]
        for sid in expired_tombstones:
            self._s._session_tombstones.pop(sid, None)

        # 2. Delete expired unpersisted_handoff_heads without tombstoning or advancing watermark.
        expired_heads = [
            sid
            for sid, (_root, _seq, _tip, exp) in self._s._unpersisted_handoff_heads.items()
            if exp < now_utc
        ]
        for sid in expired_heads:
            self._s._unpersisted_handoff_heads.pop(sid, None)

        # 3. Prune expired authenticated session_state rows into tombstones + watermark.
        expired_sessions = [
            sid
            for sid, st in self._s._sessions.items()
            if st.expires_at_utc < now_utc
            and not any(r.session_id == sid for r in self._s._inflight.values())
        ]
        for sid in expired_sessions:
            tombstone_exp, created_utc = compute_tombstone_expiry_pure(
                sid,
                now_utc,
                session_ttl_seconds=self.session_ttl_seconds,
                custom_tombstone_ttl_seconds=self.custom_tombstone_ttl_seconds,
            )
            if created_utc is not None and created_utc <= now_utc:
                self.update_max_pruned_created_utc(created_utc)
            self.insert_session_tombstone(sid, now_utc, tombstone_exp)
            self._s._sessions.pop(sid, None)

    def get_root_hash(self, session_id: str) -> str | None:
        entries = self._s._ledger.get(session_id, [])
        if not entries:
            return None
        for rec in entries:
            if rec.seq == 0:
                return rec.entry_sha256
        return None

    def get_ledger_head(self, session_id: str) -> tuple[int, str | None]:
        entries = self._s._ledger.get(session_id, [])
        if not entries:
            return (0, None)
        last = entries[-1]
        return (last.seq + 1, last.entry_sha256)

    def append_ledger(self, record: LedgerRecord) -> None:
        norm_trace = _normalize_trace_id(record.trace_id)
        if norm_trace != record.trace_id:
            record = replace(record, trace_id=norm_trace)
        self._s._ledger.setdefault(record.session_id, []).append(record)

    def is_session_tombstoned(self, session_id: str, now_utc: int) -> bool:
        entry = self._s._session_tombstones.get(session_id)
        return entry is not None and entry[1] >= now_utc

    def count_session_tombstones(self) -> int:
        return len(self._s._session_tombstones)

    def insert_session_tombstone(
        self, session_id: str, sealed_at_utc: int, expires_at_utc: int
    ) -> None:
        existing = self._s._session_tombstones.get(session_id)
        if existing is not None and existing[1] > expires_at_utc:
            return
        self._s._session_tombstones[session_id] = (sealed_at_utc, expires_at_utc)

    def get_unpersisted_handoff_head(self, session_id: str) -> tuple[str, int, str] | None:
        entry = self._s._unpersisted_handoff_heads.get(session_id)
        if entry is None:
            return None
        root_hash, next_seq, tip_hash, _expires_at = entry
        return (root_hash, next_seq, tip_hash)

    def count_unpersisted_handoff_heads(self) -> int:
        return len(self._s._unpersisted_handoff_heads)

    def upsert_unpersisted_handoff_head(
        self,
        session_id: str,
        root_hash: str,
        next_seq: int,
        tip_hash: str,
        expires_at_utc: int,
    ) -> None:
        self._s._unpersisted_handoff_heads[session_id] = (
            root_hash,
            next_seq,
            tip_hash,
            expires_at_utc,
        )

    def delete_unpersisted_handoff_head(self, session_id: str) -> None:
        self._s._unpersisted_handoff_heads.pop(session_id, None)

    def get_max_pruned_created_utc(self) -> int:
        return self._s._max_pruned_created_utc

    def update_max_pruned_created_utc(self, created_utc: int) -> None:
        self._s._max_pruned_created_utc = max(self._s._max_pruned_created_utc, created_utc)

    def has_only_unpersisted_handoff_denies(self, session_id: str) -> bool:
        entries = self._s._ledger.get(session_id, [])
        if not entries:
            return False
        if any(rec.event_kind != "DENY" for rec in entries):
            return False
        for rec in entries:
            claims = _extract_unverified_jws_payload(rec.jws_compact)
            if (
                not isinstance(claims, dict)
                or claims.get("event_kind") != "DENY"
                or claims.get("action_kind") not in ("HandoffIn", "McpCall")
            ):
                return False
        return True


class InMemoryCoalescedStore:
    """In-memory SessionStateStore and LineageStore for deterministic unit testing."""

    backend_name = "memory"

    def __init__(
        self,
        *,
        worker_instance_id: str = "mem-worker",
        session_ttl_seconds: int = 86_400,
        lease_ttl_seconds: int = 30,
        custom_tombstone_ttl_seconds: int = 604_800,
        max_unpersisted_handoff_heads: int = 10_000,
        max_tombstone_rows: int = 100_000,
    ) -> None:
        self.worker_instance_id = worker_instance_id
        self.session_ttl_seconds = validate_positive_int("session_ttl_seconds", session_ttl_seconds)
        self.lease_ttl_seconds = validate_positive_int("lease_ttl_seconds", lease_ttl_seconds)
        self.custom_tombstone_ttl_seconds = validate_positive_int(
            "custom_tombstone_ttl_seconds", custom_tombstone_ttl_seconds
        )
        self.max_unpersisted_handoff_heads = validate_positive_int(
            "max_unpersisted_handoff_heads", max_unpersisted_handoff_heads
        )
        self.max_tombstone_rows = validate_positive_int("max_tombstone_rows", max_tombstone_rows)
        self._lock = asyncio.Lock()
        self._sessions: dict[str, StoredSessionState] = {}
        self._inflight: dict[str, InflightIntentRecord] = {}
        self._consumed_jtis: dict[tuple[str, str], tuple[str, int]] = {}
        self._ledger: dict[str, list[LedgerRecord]] = {}
        self._max_bundle_epoch = 0
        self._max_revocation_epoch = 0
        self._session_tombstones: dict[str, tuple[int, int]] = {}
        self._unpersisted_handoff_heads: dict[str, tuple[str, int, str, int]] = {}
        self._max_pruned_created_utc = 0

    def _snapshot_state(self) -> tuple[Any, ...]:
        return (
            copy.deepcopy(self._sessions),
            copy.deepcopy(self._inflight),
            dict(self._consumed_jtis),
            copy.deepcopy(self._ledger),
            self._max_bundle_epoch,
            self._max_revocation_epoch,
            copy.deepcopy(self._session_tombstones),
            copy.deepcopy(self._unpersisted_handoff_heads),
            self._max_pruned_created_utc,
        )

    def _restore_state(self, snap: tuple[Any, ...]) -> None:
        (
            self._sessions,
            self._inflight,
            self._consumed_jtis,
            self._ledger,
            self._max_bundle_epoch,
            self._max_revocation_epoch,
            self._session_tombstones,
            self._unpersisted_handoff_heads,
            self._max_pruned_created_utc,
        ) = snap

    async def _run_in_tx(self, fn: Callable[[_MemoryTxBackend], _T]) -> _T:
        async with self._lock:
            saved = self._snapshot_state()
            try:
                return fn(_MemoryTxBackend(self))
            except BaseException:
                self._restore_state(saved)
                raise

    async def get_snapshot(
        self,
        session_id: str,
        scope_id: str,
        now_utc: int,
        *,
        session_ttl_seconds: int | None = None,
        allow_unseen_handoff: bool = False,
    ) -> SessionSnapshotData | None:
        async with self._lock:
            return tx_read_snapshot(
                _MemoryTxBackend(self),
                session_id,
                scope_id,
                now_utc,
                session_ttl_seconds=session_ttl_seconds,
                allow_unseen_handoff=allow_unseen_handoff,
            )

    async def get_epoch_watermarks(self) -> tuple[int, int]:
        async with self._lock:
            return (self._max_bundle_epoch, self._max_revocation_epoch)

    async def update_epoch_watermarks(
        self,
        max_bundle_epoch: int,
        max_revocation_epoch: int,
        now_utc: int,
    ) -> None:
        async with self._lock:
            _MemoryTxBackend(self).set_epoch_watermarks(
                max_bundle_epoch, max_revocation_epoch, now_utc
            )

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
    ) -> CommitResult:
        return await self._run_in_tx(
            lambda b: tx_commit_precall_reservation(
                b,
                snapshot=snapshot,
                effect=effect,
                entry_signer=entry_signer,
                now_utc=now_utc,
                entry_id=entry_id,
                scope_id=scope_id,
                tool_id=tool_id,
                payload_sha256=payload_sha256,
                bundle_epoch=bundle_epoch,
                revocation_epoch=revocation_epoch,
                manifest_digest=manifest_digest,
                enforcement_mode=enforcement_mode,
                egress_or_mutation=egress_or_mutation,
                zone_to_coi=zone_to_coi,
                worker_instance_id=self.worker_instance_id,
                session_ttl_seconds=self.session_ttl_seconds,
                lease_ttl_seconds=self.lease_ttl_seconds,
                approval_jti=approval_jti,
                approver_kid=approver_kid,
                trace_id=trace_id,
                action_kind=action_kind,
                pop_jti=pop_jti,
                pop_exp=pop_exp,
                allow_unseen_handoff=allow_unseen_handoff,
                state_scope_id=state_scope_id,
                lineage_finalizer=lineage_finalizer,
                receipt_finalizer=receipt_finalizer,
            )
        )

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
    ) -> CommitResult:
        return await self._run_in_tx(
            lambda b: tx_commit_post_response(
                b,
                session_id=session_id,
                scope_id=scope_id,
                intent_entry_id=intent_entry_id,
                outcome_entry_id=outcome_entry_id,
                tool_id=tool_id,
                action_kind=action_kind,
                effect=effect,
                entry_signer=entry_signer,
                now_utc=now_utc,
                payload_sha256=payload_sha256,
                bundle_epoch=bundle_epoch,
                manifest_digest=manifest_digest,
                enforcement_mode=enforcement_mode,
                zone_to_coi=zone_to_coi,
                session_ttl_seconds=self.session_ttl_seconds,
                extra_parent_hashes=extra_parent_hashes,
                witnessed_peer=witnessed_peer,
                receipt_finalizer=receipt_finalizer,
                trace_id=trace_id,
            )
        )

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
    ) -> tuple[CommitResult, StoredSessionState, str | None]:
        return await self._run_in_tx(
            lambda b: tx_commit_handoff_or_return(
                b,
                snapshot=snapshot,
                effect=effect,
                entry_signer=entry_signer,
                now_utc=now_utc,
                entry_id=entry_id,
                scope_id=scope_id,
                action_kind=action_kind,
                payload_sha256=payload_sha256,
                bundle_epoch=bundle_epoch,
                revocation_epoch=revocation_epoch,
                manifest_digest=manifest_digest,
                enforcement_mode=enforcement_mode,
                zone_to_coi=zone_to_coi,
                session_ttl_seconds=self.session_ttl_seconds,
                extra_parent_hashes=extra_parent_hashes,
                witnessed_peer=witnessed_peer,
                trace_id=trace_id,
                max_quarantined_returns=max_quarantined_returns,
                max_quarantined_return_bytes=max_quarantined_return_bytes,
                lineage_finalizer=lineage_finalizer,
            )
        )

    async def append_entry(self, record: LedgerRecord) -> None:
        async with self._lock:
            norm_trace = _normalize_trace_id(record.trace_id)
            if norm_trace != record.trace_id:
                record = replace(record, trace_id=norm_trace)
            self._ledger.setdefault(record.session_id, []).append(record)

    async def read_session_entries(
        self,
        session_id: str,
        limit: int | None = None,
    ) -> list[LedgerRecord]:
        async with self._lock:
            items = list(self._ledger.get(session_id, []))
            return items[:limit] if limit is not None else items

    async def has_entry(self, session_id: str, entry_id: str) -> bool:
        async with self._lock:
            return any(r.entry_id == entry_id for r in self._ledger.get(session_id, ()))

    async def close(self) -> None:
        return None
