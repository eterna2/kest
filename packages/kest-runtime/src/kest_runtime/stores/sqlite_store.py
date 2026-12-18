from __future__ import annotations

import asyncio
import json
import sqlite3
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Literal, TypeVar

from kest_kernel import KernelEffect

from kest_runtime._internal_io import internal_io_scope
from kest_runtime.stores._engine import (
    StoredSessionState,
    TxBackend,
    genesis_tip_hash,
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

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS session_state (
    session_id               TEXT PRIMARY KEY,
    schema_version           TEXT NOT NULL,
    state_version            INTEGER NOT NULL,
    next_seq                 INTEGER NOT NULL,
    tip_hash                 TEXT NOT NULL,
    pinned_manifest_digest   TEXT NOT NULL,
    pinned_policy_digest     TEXT NOT NULL,
    pinned_bundle_epoch      INTEGER NOT NULL,
    scope_taints_json        TEXT NOT NULL,
    scope_parents_json       TEXT NOT NULL,
    scope_limits_json        TEXT NOT NULL,
    coi_locks_json           TEXT NOT NULL,
    observed_zones_json      TEXT NOT NULL,
    is_locked                INTEGER NOT NULL DEFAULT 0,
    quarantined_returns      INTEGER NOT NULL DEFAULT 0,
    quarantined_return_bytes INTEGER NOT NULL DEFAULT 0,
    expires_at_utc           INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS consumed_jtis (
    kind           TEXT NOT NULL CHECK (kind IN ('pop', 'approval')),
    jti            TEXT NOT NULL,
    session_id     TEXT NOT NULL,
    expires_at_utc INTEGER NOT NULL,
    PRIMARY KEY (kind, jti)
);

CREATE TABLE IF NOT EXISTS epoch_watermarks (
    singleton_id         INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    max_bundle_epoch     INTEGER NOT NULL,
    max_revocation_epoch INTEGER NOT NULL,
    updated_at_utc       INTEGER NOT NULL
);

INSERT OR IGNORE INTO epoch_watermarks (singleton_id, max_bundle_epoch, max_revocation_epoch, updated_at_utc)
VALUES (1, 0, 0, 0);

CREATE TABLE IF NOT EXISTS inflight_intents (
    entry_id             TEXT PRIMARY KEY,
    session_id           TEXT NOT NULL,
    scope_id             TEXT NOT NULL,
    worker_instance_id   TEXT NOT NULL,
    lease_expires_at_utc INTEGER NOT NULL,
    tool_id              TEXT NOT NULL,
    payload_sha256       TEXT NOT NULL,
    worst_taints_json    TEXT NOT NULL,
    worst_zones_json     TEXT NOT NULL,
    created_at_utc       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_entries (
    entry_id           TEXT PRIMARY KEY,
    session_id         TEXT NOT NULL,
    seq                INTEGER NOT NULL,
    parent_hashes_json TEXT NOT NULL,
    event_kind         TEXT NOT NULL,
    denial_code        TEXT,
    entry_sha256       TEXT NOT NULL,
    jws_compact        TEXT NOT NULL,
    created_at_utc     INTEGER NOT NULL,
    UNIQUE(session_id, seq)
);

CREATE TRIGGER IF NOT EXISTS ledger_entries_no_update BEFORE UPDATE ON ledger_entries
BEGIN SELECT RAISE(ABORT, 'ledger_entries is append-only'); END;

CREATE TRIGGER IF NOT EXISTS ledger_entries_no_delete BEFORE DELETE ON ledger_entries
BEGIN SELECT RAISE(ABORT, 'ledger_entries is append-only'); END;
"""


class _SqliteTxBackend(TxBackend):
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn

    def get_epoch_watermarks(self) -> tuple[int, int]:
        row = self._conn.execute(
            "SELECT max_bundle_epoch, max_revocation_epoch FROM epoch_watermarks WHERE singleton_id = 1"
        ).fetchone()
        if row is None:
            return (0, 0)
        return (int(row[0]), int(row[1]))

    def set_epoch_watermarks(
        self, max_bundle_epoch: int, max_revocation_epoch: int, now_utc: int
    ) -> None:
        cur_b, cur_r = self.get_epoch_watermarks()
        self._conn.execute(
            """
            UPDATE epoch_watermarks
            SET max_bundle_epoch = ?, max_revocation_epoch = ?, updated_at_utc = ?
            WHERE singleton_id = 1
            """,
            (max(cur_b, max_bundle_epoch), max(cur_r, max_revocation_epoch), now_utc),
        )

    def get_session(self, session_id: str) -> StoredSessionState | None:
        row = self._conn.execute(
            """
            SELECT session_id, schema_version, state_version, next_seq, tip_hash,
                   pinned_manifest_digest, pinned_policy_digest, pinned_bundle_epoch,
                   scope_taints_json, scope_parents_json, scope_limits_json,
                   coi_locks_json, observed_zones_json, is_locked,
                   quarantined_returns, quarantined_return_bytes, expires_at_utc
            FROM session_state
            WHERE session_id = ?
            """,
            (session_id,),
        ).fetchone()
        if row is None:
            return None
        return StoredSessionState(
            session_id=row[0],
            schema_version=row[1],
            state_version=int(row[2]),
            next_seq=int(row[3]),
            tip_hash=row[4],
            pinned_manifest_digest=row[5],
            pinned_policy_digest=row[6],
            pinned_bundle_epoch=int(row[7]),
            scope_taints=json.loads(row[8]),
            scope_parents=json.loads(row[9]),
            scope_limits=json.loads(row[10]),
            coi_locks=json.loads(row[11]),
            observed_zones=json.loads(row[12]),
            is_locked=bool(row[13]),
            quarantined_returns=int(row[14]),
            quarantined_return_bytes=int(row[15]),
            expires_at_utc=int(row[16]),
        )

    def upsert_session(self, state: StoredSessionState) -> None:
        self._conn.execute(
            """
            INSERT INTO session_state (
                session_id, schema_version, state_version, next_seq, tip_hash,
                pinned_manifest_digest, pinned_policy_digest, pinned_bundle_epoch,
                scope_taints_json, scope_parents_json, scope_limits_json,
                coi_locks_json, observed_zones_json, is_locked,
                quarantined_returns, quarantined_return_bytes, expires_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                schema_version = excluded.schema_version,
                state_version = excluded.state_version,
                next_seq = excluded.next_seq,
                tip_hash = excluded.tip_hash,
                pinned_manifest_digest = excluded.pinned_manifest_digest,
                pinned_policy_digest = excluded.pinned_policy_digest,
                pinned_bundle_epoch = excluded.pinned_bundle_epoch,
                scope_taints_json = excluded.scope_taints_json,
                scope_parents_json = excluded.scope_parents_json,
                scope_limits_json = excluded.scope_limits_json,
                coi_locks_json = excluded.coi_locks_json,
                observed_zones_json = excluded.observed_zones_json,
                is_locked = excluded.is_locked,
                quarantined_returns = excluded.quarantined_returns,
                quarantined_return_bytes = excluded.quarantined_return_bytes,
                expires_at_utc = excluded.expires_at_utc
            """,
            (
                state.session_id,
                state.schema_version,
                state.state_version,
                state.next_seq,
                state.tip_hash,
                state.pinned_manifest_digest,
                state.pinned_policy_digest,
                state.pinned_bundle_epoch,
                json.dumps(state.scope_taints),
                json.dumps(state.scope_parents),
                json.dumps(state.scope_limits),
                json.dumps(state.coi_locks),
                json.dumps(state.observed_zones),
                1 if state.is_locked else 0,
                state.quarantined_returns,
                state.quarantined_return_bytes,
                state.expires_at_utc,
            ),
        )

    def get_inflight(self, session_id: str) -> list[InflightIntentRecord]:
        rows = self._conn.execute(
            """
            SELECT entry_id, session_id, scope_id, worker_instance_id,
                   lease_expires_at_utc, tool_id, payload_sha256,
                   worst_taints_json, worst_zones_json, created_at_utc
            FROM inflight_intents
            WHERE session_id = ?
            ORDER BY created_at_utc ASC, entry_id ASC
            """,
            (session_id,),
        ).fetchall()
        return [
            InflightIntentRecord(
                entry_id=r[0],
                session_id=r[1],
                scope_id=r[2],
                worker_instance_id=r[3],
                lease_expires_at_utc=int(r[4]),
                tool_id=r[5],
                payload_sha256=r[6],
                worst_taints=json.loads(r[7]),
                worst_zones=json.loads(r[8]),
                created_at_utc=int(r[9]),
            )
            for r in rows
        ]

    def insert_inflight(self, rec: InflightIntentRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO inflight_intents (
                entry_id, session_id, scope_id, worker_instance_id,
                lease_expires_at_utc, tool_id, payload_sha256,
                worst_taints_json, worst_zones_json, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec.entry_id,
                rec.session_id,
                rec.scope_id,
                rec.worker_instance_id,
                rec.lease_expires_at_utc,
                rec.tool_id,
                rec.payload_sha256,
                json.dumps(rec.worst_taints),
                json.dumps(rec.worst_zones),
                rec.created_at_utc,
            ),
        )

    def delete_inflight(self, entry_id: str) -> None:
        self._conn.execute("DELETE FROM inflight_intents WHERE entry_id = ?", (entry_id,))

    def is_jti_consumed(self, kind: str, jti: str, now_utc: int) -> bool:
        row = self._conn.execute(
            "SELECT expires_at_utc FROM consumed_jtis WHERE kind = ? AND jti = ?",
            (kind, jti),
        ).fetchone()
        return row is not None and int(row[0]) >= now_utc

    def get_active_jtis(self, session_id: str, now_utc: int) -> tuple[set[str], set[str]]:
        rows = self._conn.execute(
            "SELECT kind, jti FROM consumed_jtis WHERE session_id = ? AND expires_at_utc >= ?",
            (session_id, now_utc),
        ).fetchall()
        pops: set[str] = set()
        approvals: set[str] = set()
        for kind, jti in rows:
            if kind == "pop":
                pops.add(jti)
            elif kind == "approval":
                approvals.add(jti)
        return pops, approvals

    def insert_consumed_jti(
        self, kind: str, jti: str, session_id: str, expires_at_utc: int
    ) -> None:
        self._conn.execute(
            """
            INSERT OR REPLACE INTO consumed_jtis (kind, jti, session_id, expires_at_utc)
            VALUES (?, ?, ?, ?)
            """,
            (kind, jti, session_id, expires_at_utc),
        )

    def lazy_prune(self, now_utc: int) -> None:
        self._conn.execute(
            "DELETE FROM consumed_jtis WHERE expires_at_utc < ?",
            (now_utc,),
        )
        self._conn.execute(
            """
            DELETE FROM session_state
            WHERE expires_at_utc < ?
              AND NOT EXISTS (
                  SELECT 1 FROM inflight_intents WHERE inflight_intents.session_id = session_state.session_id
              )
            """,
            (now_utc,),
        )

    def get_root_hash(self, session_id: str) -> str | None:
        row = self._conn.execute(
            "SELECT entry_sha256 FROM ledger_entries WHERE session_id = ? AND seq = 0",
            (session_id,),
        ).fetchone()
        return str(row[0]) if row is not None else None

    def get_ledger_head(self, session_id: str) -> tuple[int, str | None]:
        row = self._conn.execute(
            "SELECT seq, entry_sha256 FROM ledger_entries WHERE session_id = ? ORDER BY seq DESC LIMIT 1",
            (session_id,),
        ).fetchone()
        if row is None:
            return (0, None)
        return (int(row[0]) + 1, str(row[1]))

    def append_ledger(self, record: LedgerRecord) -> None:
        self._conn.execute(
            """
            INSERT INTO ledger_entries (
                entry_id, session_id, seq, parent_hashes_json, event_kind,
                denial_code, entry_sha256, jws_compact, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.entry_id,
                record.session_id,
                record.seq,
                json.dumps(record.parent_hashes),
                record.event_kind,
                record.denial_code,
                record.entry_sha256,
                record.jws_compact,
                record.created_at_utc,
            ),
        )


class SqliteCoalescedStore:
    """Single-host SQLite WAL store implementing SessionStateStore and LineageStore."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        worker_instance_id: str = "sqlite-worker",
        session_ttl_seconds: int = 86_400,
        lease_ttl_seconds: int = 30,
        synchronous: Literal["NORMAL", "FULL"] = "NORMAL",
    ) -> None:
        if synchronous not in ("NORMAL", "FULL"):
            raise ValueError(f"invalid synchronous mode: {synchronous!r}")
        self.db_path = Path(db_path)
        self.worker_instance_id = worker_instance_id
        self.session_ttl_seconds = session_ttl_seconds
        self.lease_ttl_seconds = lease_ttl_seconds
        self.synchronous = synchronous
        self._async_lock = asyncio.Lock()
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="kest-sqlite")
        self._conn: sqlite3.Connection | None = None

    def _ensure_conn_sync(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        with internal_io_scope():
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=True)
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute(f"PRAGMA synchronous = {self.synchronous};")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.executescript(SCHEMA_SQL)
            self._conn = conn
            return conn

    def _run_in_tx_sync(self, fn: Callable[[_SqliteTxBackend], _T]) -> _T:
        conn = self._ensure_conn_sync()
        backend = _SqliteTxBackend(conn)
        with internal_io_scope():
            conn.execute("BEGIN IMMEDIATE")
            try:
                result = fn(backend)
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            return result

    def _run_readonly_sync(self, fn: Callable[[_SqliteTxBackend, sqlite3.Connection], _T]) -> _T:
        conn = self._ensure_conn_sync()
        backend = _SqliteTxBackend(conn)
        with internal_io_scope():
            return fn(backend, conn)

    async def _on_worker(self, fn: Callable[[], _T]) -> _T:
        async with self._async_lock:
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(self._executor, fn)

    async def initialize(self) -> None:
        await self._on_worker(self._ensure_conn_sync)

    async def get_snapshot(
        self,
        session_id: str,
        scope_id: str,
        now_utc: int,
    ) -> SessionSnapshotData | None:
        return await self._on_worker(
            lambda: self._run_readonly_sync(
                lambda b, _c: tx_read_snapshot(b, session_id, scope_id, now_utc)
            )
        )

    async def get_epoch_watermarks(self) -> tuple[int, int]:
        return await self._on_worker(
            lambda: self._run_readonly_sync(lambda b, _c: b.get_epoch_watermarks())
        )

    async def update_epoch_watermarks(
        self,
        max_bundle_epoch: int,
        max_revocation_epoch: int,
        now_utc: int,
    ) -> None:
        await self._on_worker(
            lambda: self._run_in_tx_sync(
                lambda b: b.set_epoch_watermarks(max_bundle_epoch, max_revocation_epoch, now_utc)
            )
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
        def op() -> CommitResult:
            return self._run_in_tx_sync(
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

        return await self._on_worker(op)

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
        def op() -> CommitResult:
            return self._run_in_tx_sync(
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

        return await self._on_worker(op)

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
        def op() -> tuple[CommitResult, StoredSessionState, str | None]:
            return self._run_in_tx_sync(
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

        return await self._on_worker(op)

    async def append_entry(self, record: LedgerRecord) -> None:
        await self._on_worker(lambda: self._run_in_tx_sync(lambda b: b.append_ledger(record)))

    async def read_session_entries(
        self,
        session_id: str,
        limit: int | None = None,
    ) -> list[LedgerRecord]:
        def query(_b: _SqliteTxBackend, conn: sqlite3.Connection) -> list[LedgerRecord]:
            sql = (
                "SELECT entry_id, session_id, seq, parent_hashes_json, event_kind, "
                "denial_code, entry_sha256, jws_compact, created_at_utc "
                "FROM ledger_entries WHERE session_id = ? ORDER BY seq ASC"
            )
            params: tuple[Any, ...] = (session_id,)
            if limit is not None:
                sql += " LIMIT ?"
                params = (session_id, limit)
            rows = conn.execute(sql, params).fetchall()
            return [
                LedgerRecord(
                    entry_id=r[0],
                    session_id=r[1],
                    seq=int(r[2]),
                    parent_hashes=json.loads(r[3]),
                    event_kind=r[4],
                    denial_code=r[5],
                    entry_sha256=r[6],
                    jws_compact=r[7],
                    created_at_utc=int(r[8]),
                )
                for r in rows
            ]

        return await self._on_worker(lambda: self._run_readonly_sync(query))

    async def close(self) -> None:
        def _close_sync() -> None:
            if self._conn is not None:
                with internal_io_scope():
                    self._conn.close()
                self._conn = None

        await self._on_worker(_close_sync)
        self._executor.shutdown(wait=True)


__all__ = ["SCHEMA_SQL", "SqliteCoalescedStore", "genesis_tip_hash"]
