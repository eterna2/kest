from __future__ import annotations

import asyncio
import copy
from collections.abc import Callable
from typing import Any, TypeVar

from kest_kernel import KernelEffect

from kest_runtime.stores._engine import (
    StoredSessionState,
    TxBackend,
    tx_commit_handoff_or_return,
    tx_commit_post_response,
    tx_commit_precall_reservation,
    tx_read_snapshot,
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

    def get_inflight(self, session_id: str) -> list[InflightIntentRecord]:
        items = [r for r in self._s._inflight.values() if r.session_id == session_id]
        items.sort(key=lambda r: (r.created_at_utc, r.entry_id))
        return items

    def insert_inflight(self, rec: InflightIntentRecord) -> None:
        self._s._inflight[rec.entry_id] = rec

    def delete_inflight(self, entry_id: str) -> None:
        self._s._inflight.pop(entry_id, None)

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

    def lazy_prune(self, now_utc: int) -> None:
        expired_jtis = [k for k, (_, exp) in self._s._consumed_jtis.items() if exp < now_utc]
        for k in expired_jtis:
            self._s._consumed_jtis.pop(k, None)
        expired_sessions = [
            sid
            for sid, st in self._s._sessions.items()
            if st.expires_at_utc < now_utc
            and not any(r.session_id == sid for r in self._s._inflight.values())
        ]
        for sid in expired_sessions:
            self._s._sessions.pop(sid, None)

    def get_root_hash(self, session_id: str) -> str | None:
        entries = self._s._ledger.get(session_id, [])
        return entries[0].entry_sha256 if entries else None

    def get_ledger_head(self, session_id: str) -> tuple[int, str | None]:
        entries = self._s._ledger.get(session_id, [])
        if not entries:
            return (0, None)
        last = entries[-1]
        return (last.seq + 1, last.entry_sha256)

    def append_ledger(self, record: LedgerRecord) -> None:
        self._s._ledger.setdefault(record.session_id, []).append(record)


class InMemoryCoalescedStore:
    """In-memory SessionStateStore and LineageStore for deterministic unit testing."""

    def __init__(
        self,
        *,
        worker_instance_id: str = "mem-worker",
        session_ttl_seconds: int = 86_400,
        lease_ttl_seconds: int = 30,
    ) -> None:
        self.worker_instance_id = worker_instance_id
        self.session_ttl_seconds = session_ttl_seconds
        self.lease_ttl_seconds = lease_ttl_seconds
        self._lock = asyncio.Lock()
        self._sessions: dict[str, StoredSessionState] = {}
        self._inflight: dict[str, InflightIntentRecord] = {}
        self._consumed_jtis: dict[tuple[str, str], tuple[str, int]] = {}
        self._ledger: dict[str, list[LedgerRecord]] = {}
        self._max_bundle_epoch = 0
        self._max_revocation_epoch = 0

    def _snapshot_state(self) -> tuple[Any, ...]:
        return (
            copy.deepcopy(self._sessions),
            copy.deepcopy(self._inflight),
            dict(self._consumed_jtis),
            copy.deepcopy(self._ledger),
            self._max_bundle_epoch,
            self._max_revocation_epoch,
        )

    def _restore_state(self, snap: tuple[Any, ...]) -> None:
        (
            self._sessions,
            self._inflight,
            self._consumed_jtis,
            self._ledger,
            self._max_bundle_epoch,
            self._max_revocation_epoch,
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
    ) -> SessionSnapshotData | None:
        async with self._lock:
            return tx_read_snapshot(_MemoryTxBackend(self), session_id, scope_id, now_utc)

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
            self._ledger.setdefault(record.session_id, []).append(record)

    async def read_session_entries(
        self,
        session_id: str,
        limit: int | None = None,
    ) -> list[LedgerRecord]:
        async with self._lock:
            items = list(self._ledger.get(session_id, []))
            return items[:limit] if limit is not None else items

    async def close(self) -> None:
        return None
