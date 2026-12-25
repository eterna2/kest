from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TypeVar

from kest_kernel import DenialCode, KernelEffect

from kest_runtime._internal_io import internal_io_scope
from kest_runtime.errors import KestDeniedError
from kest_runtime.otel import KestTelemetry
from kest_runtime.stores._archive import ArchiveWorker, format_archive_name
from kest_runtime.stores._engine import (
    StoredSessionState,
    TxBackend,
    _extract_unverified_jws_payload,
    _normalize_trace_id,
    compute_tombstone_expiry_pure,
    genesis_tip_hash,
    tx_commit_handoff_or_return,
    tx_commit_post_response,
    tx_commit_precall_reservation,
    tx_read_snapshot,
    tx_recover_expired_leases_only,
    validate_identity_str,
    validate_no_nul,
    validate_nonneg_int,
    validate_positive_int,
)
from kest_runtime.stores._lock import DirectoryFileLock
from kest_runtime.stores.base import (
    ArchiveSink,
    CommitResult,
    EntrySigner,
    InflightIntentRecord,
    LedgerRecord,
    PruneResult,
    RotationConfig,
    SegmentArtifact,
    SegmentSigner,
    SessionSnapshotData,
)
from kest_runtime.stores.siem import (
    LedgerLogRecord,
    LedgerLogSink,
    LedgerTailer,
    TailerConfig,
    TailerReadResult,
    TailerTopology,
    sanitize_store_id,
)

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

ReaderState = Literal["active", "draining", "seal_pending", "sealed_ro", "unlinking"]
PressureLabel = Literal["ok", "soft_warn", "hard_blocked"]

_PRESSURE_LABELS: tuple[PressureLabel, PressureLabel, PressureLabel] = (
    "ok",
    "soft_warn",
    "hard_blocked",
)
_STORE_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,64}\Z")
_GEN_FILE_RE = re.compile(r"\Agen-(\d{6})\.db\Z")
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")

_CREATE_TABLE_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS session_state (
        session_id               TEXT PRIMARY KEY,
        schema_version           TEXT NOT NULL,
        state_version            INTEGER NOT NULL CHECK (state_version >= 0),
        next_seq                 INTEGER NOT NULL CHECK (next_seq >= 0),
        tip_hash                 TEXT NOT NULL,
        pinned_manifest_digest   TEXT NOT NULL,
        pinned_policy_digest     TEXT NOT NULL,
        pinned_bundle_epoch      INTEGER NOT NULL CHECK (pinned_bundle_epoch >= 0),
        scope_taints_json        TEXT NOT NULL,
        scope_parents_json       TEXT NOT NULL,
        scope_limits_json        TEXT NOT NULL,
        coi_locks_json           TEXT NOT NULL,
        observed_zones_json      TEXT NOT NULL,
        is_locked                INTEGER NOT NULL DEFAULT 0,
        quarantined_returns      INTEGER NOT NULL DEFAULT 0 CHECK (quarantined_returns >= 0),
        quarantined_return_bytes INTEGER NOT NULL DEFAULT 0 CHECK (quarantined_return_bytes >= 0),
        expires_at_utc           INTEGER NOT NULL,
        root_hash                TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS unpersisted_handoff_heads (
        session_id     TEXT PRIMARY KEY,
        root_hash      TEXT NOT NULL,
        next_seq       INTEGER NOT NULL CHECK (next_seq >= 0),
        tip_hash       TEXT NOT NULL,
        expires_at_utc INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS consumed_jtis (
        kind           TEXT NOT NULL CHECK (kind IN ('pop', 'approval')),
        jti            TEXT NOT NULL,
        session_id     TEXT NOT NULL,
        expires_at_utc INTEGER NOT NULL,
        PRIMARY KEY (kind, jti)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS epoch_watermarks (
        singleton_id           INTEGER PRIMARY KEY CHECK (singleton_id = 1),
        max_bundle_epoch       INTEGER NOT NULL CHECK (max_bundle_epoch >= 0),
        max_revocation_epoch   INTEGER NOT NULL CHECK (max_revocation_epoch >= 0),
        updated_at_utc         INTEGER NOT NULL CHECK (updated_at_utc >= 0),
        max_pruned_created_utc INTEGER NOT NULL DEFAULT 0 CHECK (max_pruned_created_utc >= 0)
    )
    """,
    """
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
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS session_tombstones (
        session_id     TEXT PRIMARY KEY,
        sealed_at_utc  INTEGER NOT NULL,
        expires_at_utc INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS segment_meta (
        singleton_id       INTEGER PRIMARY KEY CHECK (singleton_id = 1),
        generation         INTEGER NOT NULL,
        segment_id         TEXT NOT NULL,
        store_id           TEXT NOT NULL,
        agent_id           TEXT NOT NULL,
        worker_instance_id TEXT NOT NULL,
        prev_generation    INTEGER,
        prev_segment_id    TEXT,
        prev_segment_sha256 TEXT,
        entry_count        INTEGER NOT NULL DEFAULT 0,
        min_created_at_utc INTEGER,
        max_created_at_utc INTEGER,
        merkle_entries_digest TEXT,
        sealed_at_utc      INTEGER,
        seal_jws           TEXT,
        opened_at_utc      INTEGER NOT NULL,
        baseline_bytes     INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS tailer_cursor (
        sink_name       TEXT PRIMARY KEY,
        last_generation INTEGER NOT NULL,
        last_rowid      INTEGER NOT NULL,
        updated_at_utc  INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ledger_entries (
        entry_id           TEXT PRIMARY KEY,
        session_id         TEXT NOT NULL,
        seq                INTEGER NOT NULL CHECK (seq >= 0),
        parent_hashes_json TEXT NOT NULL,
        event_kind         TEXT NOT NULL,
        denial_code        TEXT,
        entry_sha256       TEXT NOT NULL,
        jws_compact        TEXT NOT NULL,
        created_at_utc     INTEGER NOT NULL,
        trace_id           TEXT,
        UNIQUE(session_id, seq)
    )
    """,
)

_SEED_EPOCH_WATERMARKS_SQL = """
INSERT OR IGNORE INTO epoch_watermarks (
    singleton_id, max_bundle_epoch, max_revocation_epoch, updated_at_utc, max_pruned_created_utc
) VALUES (1, 0, 0, 0, 0)
"""

_CREATE_TRIGGER_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TRIGGER IF NOT EXISTS ledger_entries_no_insert_after_seal
    BEFORE INSERT ON ledger_entries
    BEGIN
        SELECT RAISE(ABORT, 'segment is sealed')
        WHERE EXISTS (SELECT 1 FROM segment_meta WHERE seal_jws IS NOT NULL);
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS ledger_entries_no_update BEFORE UPDATE ON ledger_entries
    BEGIN SELECT RAISE(ABORT, 'ledger_entries is append-only'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS ledger_entries_no_delete BEFORE DELETE ON ledger_entries
    BEGIN SELECT RAISE(ABORT, 'ledger_entries is append-only'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS segment_meta_singleton_insert
    BEFORE INSERT ON segment_meta
    WHEN (SELECT COUNT(*) FROM segment_meta) >= 1
    BEGIN SELECT RAISE(ABORT, 'segment_meta allows at most one row'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS segment_meta_no_delete
    BEFORE DELETE ON segment_meta
    BEGIN SELECT RAISE(ABORT, 'segment_meta is immutable'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS segment_meta_no_update_after_seal
    BEFORE UPDATE ON segment_meta
    WHEN OLD.seal_jws IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'segment_meta is sealed'); END
    """,
)

SCHEMA_SQL = (
    ";\n".join(
        stmt.strip()
        for stmt in (
            *_CREATE_TABLE_STATEMENTS,
            _SEED_EPOCH_WATERMARKS_SQL,
            *_CREATE_TRIGGER_STATEMENTS,
        )
    )
    + ";\n"
)


def _validate_identity_str(val: str, field_name: str) -> str:
    return validate_identity_str(field_name, val)


def _is_valid_store_id(val: object) -> bool:
    return (
        isinstance(val, str)
        and _STORE_ID_RE.fullmatch(val) is not None
        and val not in (".", "..")
        and not val.endswith(".")
    )


def _stat_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _stat_db_and_sidecars(db_file: Path) -> int:
    return (
        _stat_size(db_file)
        + _stat_size(Path(f"{db_file}-wal"))
        + _stat_size(Path(f"{db_file}-shm"))
        + _stat_size(Path(f"{db_file}-journal"))
    )


def _stat_tmp_files(segments_dir: Path) -> int:
    total = 0
    try:
        for p in segments_dir.iterdir():
            if (
                p.name.endswith((".tmp", ".tmp-wal", ".tmp-shm", ".tmp-journal"))
                or ".db.tmp" in p.name
                or p.name.startswith("CURRENT.tmp")
            ):
                total += _stat_size(p)
    except OSError:
        pass
    return total


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65_536):
            digest.update(chunk)
    return digest.hexdigest()


def _fsync_file_rdwr(path: Path) -> None:
    """Fsync a closed file on disk (callers MUST close sqlite3 handles first on Windows)."""
    fd = os.open(str(path), os.O_RDWR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir_if_posix(dir_path: Path) -> None:
    if os.name != "nt":
        with contextlib.suppress(OSError):
            dfd = os.open(str(dir_path), os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)


def _write_json_atomic(target_path: Path, payload: dict[str, Any]) -> None:
    tmp_path = target_path.parent / f"{target_path.name}.tmp"
    serialized = json.dumps(payload, sort_keys=True) + "\n"
    with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(serialized)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, target_path)
    _fsync_dir_if_posix(target_path.parent)


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name});").fetchall()
    return {str(r[1]) for r in rows}


def _has_table(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def _apply_schema_and_migrate_sync(conn: sqlite3.Connection) -> None:
    """Create tables/triggers and run idempotent v2.0 -> user_version=1 migration atomically."""
    user_version_row = conn.execute("PRAGMA user_version;").fetchone()
    user_version = int(user_version_row[0]) if user_version_row is not None else 0

    conn.execute("BEGIN IMMEDIATE")
    try:
        for stmt in _CREATE_TABLE_STATEMENTS:
            conn.execute(stmt)

        sess_cols = _table_columns(conn, "session_state")
        if "root_hash" not in sess_cols:
            conn.execute("ALTER TABLE session_state ADD COLUMN root_hash TEXT")

        wm_cols = _table_columns(conn, "epoch_watermarks")
        if "max_pruned_created_utc" not in wm_cols:
            conn.execute(
                "ALTER TABLE epoch_watermarks "
                "ADD COLUMN max_pruned_created_utc INTEGER NOT NULL DEFAULT 0 "
                "CHECK (max_pruned_created_utc >= 0)"
            )

        le_cols = _table_columns(conn, "ledger_entries")
        if "trace_id" not in le_cols:
            conn.execute("ALTER TABLE ledger_entries ADD COLUMN trace_id TEXT")

        conn.execute(_SEED_EPOCH_WATERMARKS_SQL)

        for trig_stmt in _CREATE_TRIGGER_STATEMENTS:
            conn.execute(trig_stmt)

        if user_version < 1:
            missing_rows = conn.execute(
                """
                SELECT session_id
                FROM session_state
                WHERE next_seq > 0 AND (root_hash IS NULL OR root_hash = '')
                """
            ).fetchall()
            for (sid,) in missing_rows:
                seq0_row = conn.execute(
                    "SELECT entry_sha256 FROM ledger_entries WHERE session_id = ? AND seq = 0",
                    (sid,),
                ).fetchone()
                if seq0_row is None or not seq0_row[0]:
                    raise KestDeniedError(
                        DenialCode.SESSION_STORE_UNAVAILABLE,
                        "",
                        "",
                        f"cannot backfill root_hash for session {sid!r}: missing seq=0 entry",
                    )
                conn.execute(
                    "UPDATE session_state SET root_hash = ? WHERE session_id = ?",
                    (str(seq0_row[0]), sid),
                )
            conn.execute("PRAGMA user_version = 1;")

        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


@dataclass
class _GenReaderEntry:
    state: ReaderState
    refcount: int = 0


class _SqliteTxBackend(TxBackend):
    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        session_ttl_seconds: int = 86_400,
        custom_tombstone_ttl_seconds: int = 604_800,
        max_unpersisted_handoff_heads: int = 10_000,
        max_tombstone_rows: int = 100_000,
    ) -> None:
        self._conn = conn
        self._session_ttl_seconds = session_ttl_seconds
        self._custom_tombstone_ttl_seconds = custom_tombstone_ttl_seconds
        self._max_unpersisted_handoff_heads = max_unpersisted_handoff_heads
        self._max_tombstone_rows = max_tombstone_rows
        self._appended_count = 0
        self._max_appended_rowid = 0

    @property
    def session_ttl_seconds(self) -> int:
        return self._session_ttl_seconds

    @property
    def custom_tombstone_ttl_seconds(self) -> int:
        return self._custom_tombstone_ttl_seconds

    @property
    def max_unpersisted_handoff_heads(self) -> int:
        return self._max_unpersisted_handoff_heads

    @property
    def max_tombstone_rows(self) -> int:
        return self._max_tombstone_rows

    def get_epoch_watermarks(self) -> tuple[int, int]:
        row = self._conn.execute(
            "SELECT max_bundle_epoch, max_revocation_epoch "
            "FROM epoch_watermarks WHERE singleton_id = 1"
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
            SET max_bundle_epoch = ?,
                max_revocation_epoch = ?,
                updated_at_utc = MAX(updated_at_utc, ?)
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
                   quarantined_returns, quarantined_return_bytes, expires_at_utc,
                   root_hash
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
            root_hash=str(row[17]) if row[17] is not None else "",
        )

    def upsert_session(self, state: StoredSessionState) -> None:
        self._conn.execute(
            """
            INSERT INTO session_state (
                session_id, schema_version, state_version, next_seq, tip_hash,
                pinned_manifest_digest, pinned_policy_digest, pinned_bundle_epoch,
                scope_taints_json, scope_parents_json, scope_limits_json,
                coi_locks_json, observed_zones_json, is_locked,
                quarantined_returns, quarantined_return_bytes, expires_at_utc,
                root_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                expires_at_utc = excluded.expires_at_utc,
                root_hash = excluded.root_hash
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
                state.root_hash,
            ),
        )
        self.delete_unpersisted_handoff_head(state.session_id)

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

    def delete_inflight(self, entry_id: str) -> int:
        cur = self._conn.execute("DELETE FROM inflight_intents WHERE entry_id = ?", (entry_id,))
        return max(0, int(cur.rowcount))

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

    def claim_jti(
        self, kind: str, jti: str, session_id: str, expires_at_utc: int, now_utc: int
    ) -> bool:
        cur = self._conn.execute(
            """
            INSERT INTO consumed_jtis (kind, jti, session_id, expires_at_utc)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(kind, jti) DO UPDATE SET
                session_id = excluded.session_id,
                expires_at_utc = excluded.expires_at_utc
            WHERE consumed_jtis.expires_at_utc < ?
            RETURNING jti
            """,
            (kind, jti, session_id, expires_at_utc, now_utc),
        )
        return cur.fetchone() is not None

    def delete_jti(self, kind: str, jti: str) -> None:
        self._conn.execute(
            "DELETE FROM consumed_jtis WHERE kind = ? AND jti = ?",
            (kind, jti),
        )

    def lazy_prune(self, now_utc: int) -> None:
        self._conn.execute(
            "DELETE FROM consumed_jtis WHERE expires_at_utc < ?",
            (now_utc,),
        )
        # 1. Delete expired session_tombstones first.
        self._conn.execute(
            "DELETE FROM session_tombstones WHERE expires_at_utc < ?",
            (now_utc,),
        )
        # 2. Delete expired unpersisted_handoff_heads without tombstoning or advancing watermark.
        self._conn.execute(
            "DELETE FROM unpersisted_handoff_heads WHERE expires_at_utc < ?",
            (now_utc,),
        )
        # 3. Prune expired authenticated session_state rows into tombstones + watermark.
        expired_rows = self._conn.execute(
            """
            SELECT session_id
            FROM session_state
            WHERE expires_at_utc < ?
              AND NOT EXISTS (
                  SELECT 1 FROM inflight_intents
                  WHERE inflight_intents.session_id = session_state.session_id
              )
            """,
            (now_utc,),
        ).fetchall()
        if expired_rows:
            max_created: int | None = None
            for (sid_raw,) in expired_rows:
                sid = str(sid_raw)
                tombstone_exp, wm_candidate = compute_tombstone_expiry_pure(
                    sid,
                    now_utc,
                    session_ttl_seconds=self._session_ttl_seconds,
                    custom_tombstone_ttl_seconds=self._custom_tombstone_ttl_seconds,
                )
                if wm_candidate is not None:
                    max_created = (
                        wm_candidate if max_created is None else max(max_created, wm_candidate)
                    )
                self.insert_session_tombstone(sid, now_utc, tombstone_exp)
            if max_created is not None:
                self.update_max_pruned_created_utc(max_created)
            self._conn.execute(
                """
                DELETE FROM session_state
                WHERE expires_at_utc < ?
                  AND NOT EXISTS (
                      SELECT 1 FROM inflight_intents
                      WHERE inflight_intents.session_id = session_state.session_id
                  )
                """,
                (now_utc,),
            )

    def prune_expired_batch(self, now_utc: int, batch_size: int) -> PruneResult:
        tomb_cur = self._conn.execute(
            """
            DELETE FROM session_tombstones
            WHERE rowid IN (
                SELECT rowid FROM session_tombstones
                WHERE expires_at_utc < ?
                LIMIT ?
            )
            """,
            (now_utc, batch_size),
        )
        tombstones_pruned = max(0, int(tomb_cur.rowcount))

        hoff_cur = self._conn.execute(
            """
            DELETE FROM unpersisted_handoff_heads
            WHERE rowid IN (
                SELECT rowid FROM unpersisted_handoff_heads
                WHERE expires_at_utc < ?
                LIMIT ?
            )
            """,
            (now_utc, batch_size),
        )
        handoff_heads_pruned = max(0, int(hoff_cur.rowcount))

        jti_cur = self._conn.execute(
            """
            DELETE FROM consumed_jtis
            WHERE rowid IN (
                SELECT rowid FROM consumed_jtis
                WHERE expires_at_utc < ?
                LIMIT ?
            )
            """,
            (now_utc, batch_size),
        )
        jtis_pruned = max(0, int(jti_cur.rowcount))

        doomed_rows = self._conn.execute(
            """
            SELECT rowid, session_id
            FROM session_state
            WHERE expires_at_utc < ?
              AND NOT EXISTS (
                  SELECT 1 FROM inflight_intents
                  WHERE inflight_intents.session_id = session_state.session_id
              )
            LIMIT ?
            """,
            (now_utc, batch_size),
        ).fetchall()
        sessions_pruned = 0
        if doomed_rows:
            max_created: int | None = None
            doomed_rowids: list[tuple[int]] = []
            for raw_rid, raw_sid in doomed_rows:
                sid = str(raw_sid)
                doomed_rowids.append((int(raw_rid),))
                tombstone_exp, wm_candidate = compute_tombstone_expiry_pure(
                    sid,
                    now_utc,
                    session_ttl_seconds=self._session_ttl_seconds,
                    custom_tombstone_ttl_seconds=self._custom_tombstone_ttl_seconds,
                )
                if wm_candidate is not None:
                    max_created = (
                        wm_candidate if max_created is None else max(max_created, wm_candidate)
                    )
                self.insert_session_tombstone(sid, now_utc, tombstone_exp)
            if max_created is not None:
                self.update_max_pruned_created_utc(max_created)
            self._conn.executemany(
                "DELETE FROM session_state WHERE rowid = ?",
                doomed_rowids,
            )
            sessions_pruned = len(doomed_rowids)

        counts = (sessions_pruned, tombstones_pruned, jtis_pruned, handoff_heads_pruned)
        return PruneResult(
            sessions_pruned=counts[0],
            tombstones_pruned=counts[1],
            jtis_pruned=counts[2],
            handoff_heads_pruned=counts[3],
            has_more=any(c == batch_size for c in counts),
        )

    def get_root_hash(self, session_id: str) -> str | None:
        row = self._conn.execute(
            "SELECT entry_sha256 FROM ledger_entries WHERE session_id = ? AND seq = 0",
            (session_id,),
        ).fetchone()
        return str(row[0]) if row is not None else None

    def get_ledger_head(self, session_id: str) -> tuple[int, str | None]:
        row = self._conn.execute(
            "SELECT seq, entry_sha256 FROM ledger_entries "
            "WHERE session_id = ? ORDER BY seq DESC LIMIT 1",
            (session_id,),
        ).fetchone()
        if row is None:
            return (0, None)
        return (int(row[0]) + 1, str(row[1]))

    def append_ledger(self, record: LedgerRecord) -> None:
        norm_trace = _normalize_trace_id(record.trace_id)
        cur = self._conn.execute(
            """
            INSERT INTO ledger_entries (
                entry_id, session_id, seq, parent_hashes_json, event_kind,
                denial_code, entry_sha256, jws_compact, created_at_utc, trace_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                norm_trace,
            ),
        )
        self._appended_count += 1
        if cur.lastrowid is not None:
            self._max_appended_rowid = max(self._max_appended_rowid, int(cur.lastrowid))

    def is_session_tombstoned(self, session_id: str, now_utc: int) -> bool:
        row = self._conn.execute(
            "SELECT expires_at_utc FROM session_tombstones WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        return row is not None and int(row[0]) >= now_utc

    def count_session_tombstones(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM session_tombstones").fetchone()
        return int(row[0]) if row is not None else 0

    def insert_session_tombstone(
        self, session_id: str, sealed_at_utc: int, expires_at_utc: int
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO session_tombstones (session_id, sealed_at_utc, expires_at_utc)
            VALUES (?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                sealed_at_utc = CASE
                    WHEN excluded.expires_at_utc >= session_tombstones.expires_at_utc
                        THEN excluded.sealed_at_utc
                    ELSE session_tombstones.sealed_at_utc
                END,
                expires_at_utc = MAX(session_tombstones.expires_at_utc, excluded.expires_at_utc)
            """,
            (session_id, sealed_at_utc, expires_at_utc),
        )

    def get_unpersisted_handoff_head(self, session_id: str) -> tuple[str, int, str] | None:
        row = self._conn.execute(
            "SELECT root_hash, next_seq, tip_hash "
            "FROM unpersisted_handoff_heads WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if row is None:
            return None
        return (str(row[0]), int(row[1]), str(row[2]))

    def count_unpersisted_handoff_heads(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM unpersisted_handoff_heads").fetchone()
        return int(row[0]) if row is not None else 0

    def upsert_unpersisted_handoff_head(
        self,
        session_id: str,
        root_hash: str,
        next_seq: int,
        tip_hash: str,
        expires_at_utc: int,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO unpersisted_handoff_heads (
                session_id, root_hash, next_seq, tip_hash, expires_at_utc
            ) VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
                root_hash = excluded.root_hash,
                next_seq = excluded.next_seq,
                tip_hash = excluded.tip_hash,
                expires_at_utc = excluded.expires_at_utc
            """,
            (session_id, root_hash, next_seq, tip_hash, expires_at_utc),
        )

    def delete_unpersisted_handoff_head(self, session_id: str) -> None:
        self._conn.execute(
            "DELETE FROM unpersisted_handoff_heads WHERE session_id = ?",
            (session_id,),
        )

    def get_max_pruned_created_utc(self) -> int:
        row = self._conn.execute(
            "SELECT max_pruned_created_utc FROM epoch_watermarks WHERE singleton_id = 1"
        ).fetchone()
        return int(row[0]) if row is not None else 0

    def update_max_pruned_created_utc(self, created_utc: int) -> None:
        cur = self.get_max_pruned_created_utc()
        if created_utc > cur:
            self._conn.execute(
                "UPDATE epoch_watermarks SET max_pruned_created_utc = ? WHERE singleton_id = 1",
                (created_utc,),
            )

    def has_only_unpersisted_handoff_denies(self, session_id: str) -> bool:
        non_deny = self._conn.execute(
            "SELECT 1 FROM ledger_entries WHERE session_id = ? AND event_kind != 'DENY' LIMIT 1",
            (session_id,),
        ).fetchone()
        if non_deny is not None:
            return False
        rows = self._conn.execute(
            "SELECT event_kind, jws_compact FROM ledger_entries WHERE session_id = ?",
            (session_id,),
        ).fetchall()
        if not rows:
            return False
        for sql_event_kind, jws_compact in rows:
            if sql_event_kind != "DENY":
                return False
            claims = _extract_unverified_jws_payload(str(jws_compact))
            if (
                not isinstance(claims, dict)
                or claims.get("event_kind") != "DENY"
                or claims.get("action_kind") not in ("HandoffIn", "McpCall")
            ):
                return False
        return True


class SqliteCoalescedStore:
    """Single-host SQLite WAL store implementing SessionStateStore and LineageStore."""

    backend_name = "sqlite"

    def __init__(
        self,
        db_path: str | Path,
        *,
        worker_instance_id: str | None = None,
        session_ttl_seconds: int = 86_400,
        lease_ttl_seconds: int = 30,
        synchronous: Literal["NORMAL", "FULL"] = "NORMAL",
        rotation: RotationConfig | None = None,
        archive_sink: ArchiveSink | None = None,
        segment_signer: SegmentSigner | None = None,
        agent_id: str | None = None,
        clock: Callable[[], int] | None = None,
        custom_tombstone_ttl_seconds: int = 604_800,
        max_unpersisted_handoff_heads: int = 10_000,
        max_tombstone_rows: int = 100_000,
        telemetry: KestTelemetry | None = None,
        log_sink: LedgerLogSink | None = None,
        tailer_config: TailerConfig | None = None,
    ) -> None:
        if synchronous not in ("NORMAL", "FULL"):
            raise ValueError(f"invalid synchronous mode: {synchronous!r}")
        if agent_id is not None:
            _validate_identity_str(agent_id, "agent_id")
        if worker_instance_id is not None:
            _validate_identity_str(worker_instance_id, "worker_instance_id")
        if tailer_config is not None and not isinstance(tailer_config, TailerConfig):
            raise TypeError(
                f"tailer_config must be a TailerConfig or None, got {type(tailer_config).__name__}"
            )

        self.db_path = Path(db_path)
        self._explicit_worker_instance_id = worker_instance_id is not None
        self.worker_instance_id = (
            worker_instance_id if worker_instance_id is not None else "sqlite-worker"
        )
        self.agent_id = agent_id if agent_id is not None else "unknown-agent"
        self._explicit_clock = clock is not None
        self.clock: Callable[[], int] = clock if clock is not None else (lambda: int(time.time()))

        self.session_ttl_seconds = validate_positive_int("session_ttl_seconds", session_ttl_seconds)
        self.lease_ttl_seconds = validate_positive_int("lease_ttl_seconds", lease_ttl_seconds)
        self.synchronous: Literal["NORMAL", "FULL"] = synchronous
        self.rotation = rotation
        self.custom_tombstone_ttl_seconds = validate_positive_int(
            "custom_tombstone_ttl_seconds", custom_tombstone_ttl_seconds
        )
        self.max_unpersisted_handoff_heads = validate_positive_int(
            "max_unpersisted_handoff_heads", max_unpersisted_handoff_heads
        )
        self.max_tombstone_rows = validate_positive_int("max_tombstone_rows", max_tombstone_rows)

        self._archive_sink = archive_sink
        self._segment_signer = segment_signer
        self._telemetry = telemetry

        self._segments_dir = self.db_path.parent / f"{self.db_path.name}.segments"
        self._dir_lock: DirectoryFileLock | None = None
        self._store_id: str | None = None
        self._active_generation = 1
        self._active_db_path = self.db_path
        self._segment_opened_at_utc = 0
        self._generation_baseline_bytes = 0
        self._active_max_rowid = 0
        self._active_entry_count = 0
        self._pending_cutover = False
        self._identity_dirty = False
        self._migrated_gen1_archive_pending = False

        # Per-generation 5-state reader refcount tracking
        self._reader_cond = threading.Condition()
        self._gen_readers: dict[int, _GenReaderEntry] = {}
        self._reader_drain_timeout_seconds = 5.0
        self._unlink_drain_timeout_seconds = 5.0

        # Thread-safe cached health & disk state
        self._state_lock = threading.Lock()
        self._sealed_segment_bytes: dict[int, int] = {}
        self._sealed_entry_count: dict[int, int] = {}
        self._sealed_at_utc: dict[int, int] = {}
        self._active_db_wal_shm_bytes = 0
        self._cached_disk_bytes = 0
        self._superseded_db_bytes = 0
        self._cached_pressure_int = 0
        self._commits_since_disk_stat = 0
        self._last_archive_error: str | None = None
        self._last_rotation_error: str | None = None
        self._rotation_deferred_reason: str | None = None

        # Managed background tasks & Phase B hooks
        self._loop: asyncio.AbstractEventLoop | None = None
        self._archive_worker: ArchiveWorker | None = None
        self._post_wire_task: asyncio.Task[None] | None = None
        self._tailer: LedgerTailer | None = None
        self._log_sink: LedgerLogSink | None = log_sink
        self._tailer_config: TailerConfig = (
            tailer_config if tailer_config is not None else TailerConfig()
        )

        self._initialized = False
        self._closing = False
        self._closed = False
        self._async_lock = asyncio.Lock()
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="kest-sqlite")
        self._conn: sqlite3.Connection | None = None

    # ------------------------------------------------------------------
    # Identity, Signer & Phase B Hooks
    # ------------------------------------------------------------------

    def configure_identity(
        self,
        agent_id: str,
        worker_instance_id: str | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        _validate_identity_str(agent_id, "agent_id")
        if worker_instance_id is not None:
            _validate_identity_str(worker_instance_id, "worker_instance_id")

        should_schedule_migrated = False
        with self._state_lock:
            if self.agent_id != "unknown-agent" and agent_id != self.agent_id:
                raise ValueError(
                    f"SqliteCoalescedStore already bound to agent_id={self.agent_id!r}, "
                    f"cannot rebind to {agent_id!r}"
                )
            changed = False
            if self.agent_id != agent_id:
                self.agent_id = agent_id
                changed = True
            if (
                worker_instance_id is not None
                and not self._explicit_worker_instance_id
                and self.worker_instance_id != worker_instance_id
            ):
                self.worker_instance_id = worker_instance_id
                changed = True
            if clock is not None and not self._explicit_clock:
                self.clock = clock
            if changed:
                self._identity_dirty = True
            if (
                self._rotation_deferred_reason == "agent_id_unset"
                and self.agent_id != "unknown-agent"
            ):
                self._rotation_deferred_reason = (
                    "segment_signer_unset" if self._segment_signer is None else None
                )
            should_schedule_migrated = self._should_trigger_migrated_gen1_locked()

        if should_schedule_migrated:
            self._schedule_post_wire_migrated_rotation()

    def set_segment_signer(self, signer: SegmentSigner) -> None:
        should_schedule_migrated = False
        with self._state_lock:
            self._segment_signer = signer
            if self._rotation_deferred_reason == "segment_signer_unset":
                self._rotation_deferred_reason = (
                    "agent_id_unset" if self.agent_id == "unknown-agent" else None
                )
            should_schedule_migrated = self._should_trigger_migrated_gen1_locked()

        if should_schedule_migrated:
            self._schedule_post_wire_migrated_rotation()

    def _should_trigger_migrated_gen1_locked(self) -> bool:
        return (
            self.rotation is not None
            and not self._closing
            and self._conn is not None
            and self._active_generation == 1
            and self._generation_baseline_bytes == 0
            and self._cached_disk_bytes >= self.rotation.segment_max_bytes
            and self._segment_signer is not None
            and self.agent_id != "unknown-agent"
        )

    def _schedule_post_wire_migrated_rotation(self) -> None:
        loop = self._loop
        if loop is None or loop.is_closed() or self._closing:
            return

        def _spawn() -> None:
            if self._closing or loop.is_closed():
                return
            if self._post_wire_task is not None and not self._post_wire_task.done():
                return
            self._post_wire_task = loop.create_task(
                self._run_post_wire_migrated_rotation(),
                name="kest-migrated-gen1-rotate",
            )

        try:
            loop.call_soon_threadsafe(_spawn)
        except RuntimeError:
            pass

    async def _run_post_wire_migrated_rotation(self) -> None:
        if self._closing:
            return
        now_utc = int(self.clock())
        rotated = False
        with contextlib.suppress(Exception):
            rotated = await self._on_worker(lambda: self._try_migrated_gen1_rotation_sync(now_utc))
        if rotated and self._archive_worker is not None and self._archive_worker.is_running:
            await self._archive_worker.wait_one_cycle(timeout_seconds=5.0)
            with self._state_lock:
                self._migrated_gen1_archive_pending = False

    def _notify_tailer(self) -> None:
        tailer = self._tailer
        if tailer is not None:
            wake = getattr(tailer, "wake", None)
            if callable(wake):
                wake()

    async def _persist_tailer_cursor(
        self,
        sink_name: str,
        last_generation: int,
        last_rowid: int,
        now_utc: int,
    ) -> bool:
        """Unconditionally allowed cursor upsert for Phase B LedgerTailer (catches SQLITE_FULL)."""
        if self._closed:
            return False

        def _op() -> bool:
            if self._closed or self._conn is None:
                return False
            try:
                self._run_in_tx_sync(
                    lambda _b: self._conn.execute(  # type: ignore[union-attr]
                        """
                        INSERT INTO tailer_cursor (
                            sink_name, last_generation, last_rowid, updated_at_utc
                        ) VALUES (?, ?, ?, ?)
                        ON CONFLICT(sink_name) DO UPDATE SET
                            last_generation = excluded.last_generation,
                            last_rowid = excluded.last_rowid,
                            updated_at_utc = excluded.updated_at_utc
                        """,
                        (sink_name, last_generation, last_rowid, now_utc),
                    )
                )
                return True
            except sqlite3.OperationalError:
                return False

        return await self._on_worker(_op)

    async def load_tailer_cursor(self, sink_name: str) -> tuple[int, int] | None:
        """Read persisted (last_generation, last_rowid) for a Phase B LedgerTailer sink."""
        if self._closed:
            return None

        def _read(_b: _SqliteTxBackend, conn: sqlite3.Connection) -> tuple[int, int] | None:
            row = conn.execute(
                "SELECT last_generation, last_rowid FROM tailer_cursor WHERE sink_name = ?",
                (sink_name,),
            ).fetchone()
            if row is None:
                return None
            return (int(row[0]), int(row[1]))

        return await self._on_worker(lambda: self._run_readonly_sync(_read))

    async def persist_tailer_cursor(
        self,
        sink_name: str,
        last_generation: int,
        last_rowid: int,
        now_utc: int,
    ) -> bool:
        return await self._persist_tailer_cursor(sink_name, last_generation, last_rowid, now_utc)

    def get_tailer_topology_sync(self) -> TailerTopology:
        with self._reader_cond:
            surviving = tuple(
                sorted(g for g, entry in self._gen_readers.items() if entry.state != "unlinking")
            )
            active_gen = self._active_generation
            rotation_enabled = self.rotation is not None
        with self._state_lock:
            active_max_rowid = self._active_max_rowid
            sealed_counts = dict(self._sealed_entry_count)
        return TailerTopology(
            active_generation=active_gen,
            surviving_generations=surviving,
            active_max_rowid=active_max_rowid,
            sealed_entry_count=sealed_counts,
            rotation_enabled=rotation_enabled,
        )

    def is_generation_ready_sync(self, generation: int) -> bool:
        with self._reader_cond:
            active_gen = self._active_generation
            rotation_enabled = self.rotation is not None
        if not rotation_enabled:
            return generation == 1 and self.db_path.is_file()
        if active_gen < generation:
            return False
        if active_gen > generation:
            return True
        return self._generation_db_path(generation).is_file()

    def read_tailer_batch_sync(
        self,
        generation: int,
        after_rowid: int,
        batch_size: int,
    ) -> TailerReadResult:
        if not self._acquire_generation_reader(
            generation,
            allowed_states=("active", "seal_pending", "sealed_ro"),
            wait_if_draining=True,
            timeout_seconds=self._reader_drain_timeout_seconds,
        ):
            return TailerReadResult(status="missing", records=(), is_sealed=False)

        seg_path = self._generation_db_path(generation)
        try:
            if not seg_path.is_file():
                return TailerReadResult(status="missing", records=(), is_sealed=False)
            uri = f"{seg_path.resolve().as_uri()}?mode=ro"
            with contextlib.closing(
                sqlite3.connect(uri, uri=True, isolation_level=None)
            ) as ro_conn:
                ro_conn.execute("PRAGMA busy_timeout = 5000;")
                ro_conn.execute("BEGIN DEFERRED")
                try:
                    if self.rotation is not None:
                        meta_row = ro_conn.execute(
                            """
                            SELECT store_id, agent_id, worker_instance_id, seal_jws
                            FROM segment_meta
                            WHERE singleton_id = 1
                            """
                        ).fetchone()
                        if meta_row is not None:
                            rec_store_id = str(meta_row[0])
                            rec_agent_id = str(meta_row[1])
                            rec_worker_id = str(meta_row[2])
                            is_sealed = meta_row[3] is not None
                        else:
                            with self._state_lock:
                                rec_agent_id = self.agent_id
                                rec_worker_id = self.worker_instance_id
                            rec_store_id = self._store_id or sanitize_store_id(self.db_path.stem)
                            is_sealed = False
                    else:
                        with self._state_lock:
                            rec_agent_id = self.agent_id
                            rec_worker_id = self.worker_instance_id
                        rec_store_id = sanitize_store_id(self.db_path.stem)
                        is_sealed = False

                    rows = ro_conn.execute(
                        """
                        SELECT rowid, entry_id, session_id, seq, event_kind, denial_code,
                               entry_sha256, jws_compact, trace_id, created_at_utc
                        FROM ledger_entries
                        WHERE rowid > ?
                        ORDER BY rowid ASC
                        LIMIT ?
                        """,
                        (after_rowid, batch_size),
                    ).fetchall()
                finally:
                    if ro_conn.in_transaction:
                        ro_conn.execute("ROLLBACK")

            records = tuple(
                LedgerLogRecord(
                    generation=generation,
                    rowid=int(r[0]),
                    entry_id=str(r[1]),
                    session_id=str(r[2]),
                    seq=int(r[3]),
                    event_kind=str(r[4]),
                    denial_code=str(r[5]) if r[5] is not None else None,
                    entry_sha256=str(r[6]),
                    jws_compact=str(r[7]),
                    trace_id=_normalize_trace_id(r[8]),
                    agent_id=rec_agent_id,
                    worker_instance_id=rec_worker_id,
                    store_id=rec_store_id,
                    created_at_utc=int(r[9]),
                )
                for r in rows
            )
            return TailerReadResult(status="ok", records=records, is_sealed=is_sealed)
        finally:
            self._release_generation_reader(generation)

    # ------------------------------------------------------------------
    # 5-State Reader Lock Management
    # ------------------------------------------------------------------

    def _generation_db_path(self, generation: int) -> Path:
        if self.rotation is None:
            return self.db_path
        return self._segments_dir / f"gen-{generation:06d}.db"

    def _acquire_generation_reader(
        self,
        generation: int,
        *,
        allowed_states: tuple[ReaderState, ...] = ("active", "seal_pending", "sealed_ro"),
        wait_if_draining: bool = False,
        timeout_seconds: float = 5.0,
    ) -> bool:
        deadline = time.monotonic() + timeout_seconds
        with self._reader_cond:
            while True:
                entry = self._gen_readers.get(generation)
                if entry is None or entry.state == "unlinking":
                    return False
                if entry.state in allowed_states:
                    entry.refcount += 1
                    return True
                if wait_if_draining and entry.state == "draining":
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return False
                    self._reader_cond.wait(timeout=rem)
                    continue
                return False

    def _release_generation_reader(self, generation: int) -> None:
        with self._reader_cond:
            entry = self._gen_readers.get(generation)
            if entry is not None:
                entry.refcount = max(0, entry.refcount - 1)
                if entry.refcount == 0:
                    self._reader_cond.notify_all()

    def _begin_drain_and_wait(self, generation: int, timeout_seconds: float) -> bool:
        deadline = time.monotonic() + timeout_seconds
        with self._reader_cond:
            entry = self._gen_readers.get(generation)
            if entry is None:
                return True
            entry.state = "draining"
            while entry.refcount > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    entry.state = "seal_pending"
                    self._reader_cond.notify_all()
                    return False
                self._reader_cond.wait(timeout=rem)
            return True

    def _set_generation_reader_state(self, generation: int, new_state: ReaderState) -> None:
        with self._reader_cond:
            entry = self._gen_readers.get(generation)
            if entry is None:
                self._gen_readers[generation] = _GenReaderEntry(state=new_state, refcount=0)
            else:
                entry.state = new_state
            self._reader_cond.notify_all()

    def _begin_unlink_and_wait(
        self,
        generation: int,
        timeout_seconds: float,
        *,
        release_caller_ref: bool = False,
    ) -> Literal["ready", "absent", "not_sealed_ro", "timeout"]:
        deadline = time.monotonic() + timeout_seconds
        with self._reader_cond:
            entry = self._gen_readers.get(generation)
            if entry is None:
                return "absent"
            if release_caller_ref:
                entry.refcount = max(0, entry.refcount - 1)
            if entry.state != "sealed_ro":
                if release_caller_ref:
                    self._reader_cond.notify_all()
                return "not_sealed_ro"
            entry.state = "unlinking"
            while entry.refcount > 0:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    entry.state = "sealed_ro"
                    self._reader_cond.notify_all()
                    return "timeout"
                self._reader_cond.wait(timeout=rem)
            return "ready"

    def _remove_unlinked_generation_reader(self, generation: int) -> None:
        with self._reader_cond:
            self._gen_readers.pop(generation, None)
            self._reader_cond.notify_all()

    def _acquire_active_backup_pin(
        self, timeout_seconds: float = 5.0
    ) -> tuple[Literal["ok", "need_cutover"], int, Path, str | None]:
        deadline = time.monotonic() + timeout_seconds
        with self._reader_cond:
            while not self._closing:
                gen = self._active_generation
                entry = self._gen_readers.get(gen)
                if entry is not None and entry.state == "active" and not self._pending_cutover:
                    entry.refcount += 1
                    return ("ok", gen, self._active_db_path, self._store_id)
                if self._pending_cutover or (entry is not None and entry.state == "seal_pending"):
                    return ("need_cutover", gen, self._active_db_path, self._store_id)
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._reader_cond.wait(timeout=rem)
        raise KestDeniedError(
            DenialCode.SESSION_STORE_UNAVAILABLE,
            "",
            "",
            "unable to pin active generation for backup_live_state",
        )

    # ------------------------------------------------------------------
    # ArchiveWorker Hooks
    # ------------------------------------------------------------------

    def list_sealed_generations_sync(self) -> list[int]:
        if self.rotation is None:
            return []
        with self._reader_cond:
            active_gen = self._active_generation
            return sorted(
                g
                for g, entry in self._gen_readers.items()
                if g < active_gen and entry.state == "sealed_ro"
            )

    def prepare_segment_artifact_sync(self, generation: int) -> SegmentArtifact | None:
        if self.rotation is None:
            return None
        if not self._acquire_generation_reader(generation, allowed_states=("sealed_ro",)):
            return None
        seg_path = self._generation_db_path(generation)
        try:
            if not seg_path.is_file():
                return None
            uri = f"{seg_path.resolve().as_uri()}?mode=ro"
            with contextlib.closing(sqlite3.connect(uri, uri=True)) as ro_conn:
                ro_conn.execute("PRAGMA busy_timeout = 5000;")
                row = ro_conn.execute(
                    """
                    SELECT generation, store_id, agent_id, worker_instance_id,
                           entry_count, min_created_at_utc, max_created_at_utc,
                           sealed_at_utc, seal_jws
                    FROM segment_meta
                    WHERE singleton_id = 1
                    """
                ).fetchone()
            if row is None or row[7] is None or row[8] is None:
                return None
            sha256 = _sha256_file(seg_path)
            size_bytes = _stat_size(seg_path)
            gen_num = int(row[0])
            store_id = str(row[1])
            agent_id = str(row[2])
            worker_id = str(row[3])
            entry_count = int(row[4])
            min_ts = int(row[5]) if row[5] is not None else None
            max_ts = int(row[6]) if row[6] is not None else None
            sealed_ts = int(row[7])
            seal_jws = str(row[8])
            archive_name = format_archive_name(
                agent_id=agent_id,
                store_id=store_id,
                generation=gen_num,
                min_created_at_utc=min_ts,
                sealed_at_utc=sealed_ts,
                sha256=sha256,
            )
            return SegmentArtifact(
                generation=gen_num,
                local_path=seg_path,
                archive_name=archive_name,
                sha256=sha256,
                size_bytes=size_bytes,
                entry_count=entry_count,
                agent_id=agent_id,
                worker_instance_id=worker_id,
                store_id=store_id,
                min_created_at_utc=min_ts,
                max_created_at_utc=max_ts,
                sealed_at_utc=sealed_ts,
                seal_jws=seal_jws,
            )
        finally:
            self._release_generation_reader(generation)

    def _finish_unlink_sync(self, generation: int, seg_path: Path) -> tuple[bool, str | None]:
        try:
            seg_path.unlink(missing_ok=True)
        except OSError as exc:
            self._set_generation_reader_state(generation, "sealed_ro")
            err = f"failed to unlink generation {generation}: {exc}"
            self.record_archive_error_sync(err)
            return (False, err)

        self._remove_unlinked_generation_reader(generation)
        with self._state_lock:
            self._sealed_segment_bytes.pop(generation, None)
            self._sealed_entry_count.pop(generation, None)
            self._sealed_at_utc.pop(generation, None)
            self._last_archive_error = None
        self._refresh_disk_state_sync(
            force_stat=True,
            now_utc=int(self.clock()),
            include_tmp_scan=True,
        )
        return (True, None)

    def unlink_archived_segment_sync(self, generation: int) -> tuple[bool, str | None]:
        seg_path = self._generation_db_path(generation)
        unlink_state = self._begin_unlink_and_wait(generation, self._unlink_drain_timeout_seconds)
        if unlink_state in ("absent", "not_sealed_ro"):
            return (False, None)
        if unlink_state == "timeout":
            err = f"timed out waiting for readers on generation {generation} before unlink"
            self.record_archive_error_sync(err)
            return (False, err)
        return self._finish_unlink_sync(generation, seg_path)

    def record_archive_attempt_sync(
        self,
        *,
        outcome: str,
        duration_ms: float,
        error: str | None,
    ) -> None:
        with self._state_lock:
            if error is not None:
                self._last_archive_error = error
        if self._telemetry is not None:
            self._telemetry.record_ledger_archive_attempt(
                outcome=outcome,
                duration_ms=duration_ms,
            )
        self._refresh_disk_state_sync(force_stat=False, now_utc=int(self.clock()))

    def record_archive_error_sync(self, error: str) -> None:
        with self._state_lock:
            self._last_archive_error = error
        self._refresh_disk_state_sync(force_stat=False, now_utc=int(self.clock()))

    # ------------------------------------------------------------------
    # Disk Pressure Accounting
    # ------------------------------------------------------------------

    def _disk_free_bytes(self, target_dir: Path) -> int:
        return int(shutil.disk_usage(target_dir).free)

    def _refresh_disk_state_sync(
        self,
        *,
        force_stat: bool,
        now_utc: int | None = None,
        include_tmp_scan: bool = False,
    ) -> tuple[int, int]:
        with internal_io_scope():
            if self.rotation is None:
                size = (
                    _stat_db_and_sidecars(self.db_path) if force_stat else self._cached_disk_bytes
                )
                with self._state_lock:
                    self._cached_disk_bytes = size
                    self._cached_pressure_int = 0
                return (size, 0)

            ts = int(self.clock()) if now_utc is None else now_utc
            with self._state_lock:
                prev_pressure = self._cached_pressure_int
            should_stat = force_stat or prev_pressure >= 1
            if should_stat:
                active_bytes = _stat_db_and_sidecars(self._active_db_path)
                tmp_bytes = _stat_tmp_files(self._segments_dir) if include_tmp_scan else 0
                superseded_bytes = (
                    _stat_db_and_sidecars(self.db_path) if self.db_path.is_file() else 0
                )
            else:
                with self._state_lock:
                    active_bytes = self._active_db_wal_shm_bytes
                    superseded_bytes = self._superseded_db_bytes
                tmp_bytes = 0

            free_bytes = self._disk_free_bytes(self._segments_dir)
            with self._state_lock:
                if should_stat:
                    self._active_db_wal_shm_bytes = active_bytes
                    self._superseded_db_bytes = superseded_bytes
                    self._commits_since_disk_stat = 0
                sealed_total = sum(self._sealed_segment_bytes.values())
                total_bytes = sealed_total + self._active_db_wal_shm_bytes + tmp_bytes
                if (
                    total_bytes >= self.rotation.max_disk_bytes
                    or free_bytes < self.rotation.drain_headroom_bytes
                ):
                    pressure_int = 2
                elif total_bytes >= self.rotation.soft_max_disk_bytes:
                    pressure_int = 1
                else:
                    pressure_int = 0

                self._cached_disk_bytes = total_bytes
                self._cached_pressure_int = pressure_int
                unarchived_cnt = len(self._sealed_segment_bytes)
                oldest_age = (
                    float(max(0, ts - min(self._sealed_at_utc.values())))
                    if self._sealed_at_utc
                    else 0.0
                )

            if self._telemetry is not None:
                self._telemetry.record_ledger_disk_state(
                    disk_bytes=total_bytes,
                    pressure_state=pressure_int,
                    unarchived_segments=unarchived_cnt,
                    oldest_unarchived_age_seconds=oldest_age,
                )
            return (total_bytes, pressure_int)

    def _on_commit_disk_check_sync(self, now_utc: int) -> tuple[int, int]:
        if self.rotation is None:
            return (0, 0)
        with self._state_lock:
            self._commits_since_disk_stat += 1
            force = (
                self._cached_pressure_int >= 1
                or self._commits_since_disk_stat >= self.rotation.disk_check_interval_commits
            )
        return self._refresh_disk_state_sync(
            force_stat=force,
            now_utc=now_utc,
            include_tmp_scan=False,
        )

    # ------------------------------------------------------------------
    # SQLite Connection Lifecycle, Crash Recovery & Rotation
    # ------------------------------------------------------------------

    def _make_tx_backend(self, conn: sqlite3.Connection) -> _SqliteTxBackend:
        return _SqliteTxBackend(
            conn,
            session_ttl_seconds=self.session_ttl_seconds,
            custom_tombstone_ttl_seconds=self.custom_tombstone_ttl_seconds,
            max_unpersisted_handoff_heads=self.max_unpersisted_handoff_heads,
            max_tombstone_rows=self.max_tombstone_rows,
        )

    def _apply_active_pragmas_sync(self, conn: sqlite3.Connection) -> None:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute(f"PRAGMA synchronous = {self.synchronous};")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA recursive_triggers = ON;")

    def _cleanup_orphan_tmps_sync(self) -> None:
        try:
            for p in list(self._segments_dir.iterdir()):
                if p.is_file() and (
                    p.name.endswith((".tmp", ".tmp-wal", ".tmp-shm", ".tmp-journal"))
                    or ".db.tmp" in p.name
                    or p.name.startswith("CURRENT.tmp")
                ):
                    p.unlink(missing_ok=True)
        except OSError:
            pass

    def _write_current_sync(
        self,
        *,
        active_generation: int,
        active_file: str,
        store_id: str,
    ) -> None:
        _write_json_atomic(
            self._segments_dir / "CURRENT",
            {
                "schema_version": "1.0",
                "active_generation": active_generation,
                "active_file": active_file,
                "store_id": store_id,
            },
        )

    def _read_current_sync(self) -> tuple[int, str, str]:
        current_path = self._segments_dir / "CURRENT"
        try:
            raw = current_path.read_text(encoding="utf-8")
            obj = json.loads(raw)
        except (OSError, json.JSONDecodeError) as exc:
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                "",
                "",
                f"failed reading CURRENT pointer: {exc}",
            ) from exc
        if not isinstance(obj, dict) or obj.get("schema_version") != "1.0":
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                "",
                "",
                "invalid CURRENT pointer schema_version",
            )
        gen = obj.get("active_generation")
        active_file = obj.get("active_file")
        store_id = obj.get("store_id")
        if isinstance(gen, bool) or not isinstance(gen, int) or gen < 1:
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                "",
                "",
                f"invalid CURRENT active_generation: {gen!r}",
            )
        expected_file = f"gen-{gen:06d}.db"
        if active_file != expected_file or not _is_valid_store_id(store_id):
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                "",
                "",
                "invalid CURRENT active_file or store_id",
            )
        if (
            self.rotation is not None
            and self.rotation.store_id is not None
            and self.rotation.store_id != store_id
        ):
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                "",
                "",
                f"RotationConfig.store_id {self.rotation.store_id!r} mismatches CURRENT {store_id!r}",
            )
        return (gen, expected_file, str(store_id))

    def _estimate_live_state_bytes_sync(self, conn: sqlite3.Connection) -> int:
        page_row = conn.execute("PRAGMA page_size;").fetchone()
        page_size = int(page_row[0]) if page_row is not None else 4096
        queries = (
            """
            SELECT COALESCE(SUM(
                LENGTH(session_id) + LENGTH(schema_version) + LENGTH(tip_hash) +
                LENGTH(pinned_manifest_digest) + LENGTH(pinned_policy_digest) +
                LENGTH(scope_taints_json) + LENGTH(scope_parents_json) +
                LENGTH(scope_limits_json) + LENGTH(coi_locks_json) +
                LENGTH(observed_zones_json) + COALESCE(LENGTH(root_hash), 0) + 64
            ), 0) FROM session_state
            """,
            """
            SELECT COALESCE(SUM(
                LENGTH(session_id) + LENGTH(root_hash) + LENGTH(tip_hash) + 32
            ), 0) FROM unpersisted_handoff_heads
            """,
            """
            SELECT COALESCE(SUM(
                LENGTH(entry_id) + LENGTH(session_id) + LENGTH(scope_id) +
                LENGTH(worker_instance_id) + LENGTH(tool_id) + LENGTH(payload_sha256) +
                LENGTH(worst_taints_json) + LENGTH(worst_zones_json) + 32
            ), 0) FROM inflight_intents
            """,
            """
            SELECT COALESCE(SUM(
                LENGTH(kind) + LENGTH(jti) + LENGTH(session_id) + 16
            ), 0) FROM consumed_jtis
            """,
            """
            SELECT COALESCE(SUM(LENGTH(session_id) + 24), 0) FROM session_tombstones
            """,
            """
            SELECT COALESCE(SUM(LENGTH(sink_name) + 32), 0) FROM tailer_cursor
            """,
        )
        sum_live = 8 * page_size + 64  # epoch_watermarks singleton + btree headers
        for sql in queries:
            row = conn.execute(sql).fetchone()
            if row is not None:
                sum_live += int(row[0])
        return max(131_072, int(sum_live * 1.5))

    def _copy_live_tables_to_tmp_sync(
        self,
        src_conn: sqlite3.Connection,
        tmp_next_path: Path,
    ) -> None:
        tmp_next_path.unlink(missing_ok=True)
        Path(f"{tmp_next_path}-journal").unlink(missing_ok=True)
        tmp_conn = sqlite3.connect(
            str(tmp_next_path),
            isolation_level=None,
            check_same_thread=True,
        )
        try:
            tmp_conn.execute("PRAGMA journal_mode = DELETE;")
            tmp_conn.execute("PRAGMA foreign_keys = ON;")
            tmp_conn.execute("PRAGMA recursive_triggers = ON;")
            _apply_schema_and_migrate_sync(tmp_conn)

            sess_rows = src_conn.execute(
                """
                SELECT session_id, schema_version, state_version, next_seq, tip_hash,
                       pinned_manifest_digest, pinned_policy_digest, pinned_bundle_epoch,
                       scope_taints_json, scope_parents_json, scope_limits_json,
                       coi_locks_json, observed_zones_json, is_locked,
                       quarantined_returns, quarantined_return_bytes, expires_at_utc,
                       root_hash
                FROM session_state
                """
            ).fetchall()
            uh_rows = src_conn.execute(
                """
                SELECT session_id, root_hash, next_seq, tip_hash, expires_at_utc
                FROM unpersisted_handoff_heads
                """
            ).fetchall()
            inf_rows = src_conn.execute(
                """
                SELECT entry_id, session_id, scope_id, worker_instance_id,
                       lease_expires_at_utc, tool_id, payload_sha256,
                       worst_taints_json, worst_zones_json, created_at_utc
                FROM inflight_intents
                """
            ).fetchall()
            jti_rows = src_conn.execute(
                """
                SELECT kind, jti, session_id, expires_at_utc
                FROM consumed_jtis
                """
            ).fetchall()
            wm_rows = src_conn.execute(
                """
                SELECT singleton_id, max_bundle_epoch, max_revocation_epoch,
                       updated_at_utc, max_pruned_created_utc
                FROM epoch_watermarks
                """
            ).fetchall()
            tomb_rows = src_conn.execute(
                """
                SELECT session_id, sealed_at_utc, expires_at_utc
                FROM session_tombstones
                """
            ).fetchall()
            cursor_rows = src_conn.execute(
                """
                SELECT sink_name, last_generation, last_rowid, updated_at_utc
                FROM tailer_cursor
                """
            ).fetchall()

            tmp_conn.execute("BEGIN IMMEDIATE")
            if sess_rows:
                tmp_conn.executemany(
                    """
                    INSERT INTO session_state (
                        session_id, schema_version, state_version, next_seq, tip_hash,
                        pinned_manifest_digest, pinned_policy_digest, pinned_bundle_epoch,
                        scope_taints_json, scope_parents_json, scope_limits_json,
                        coi_locks_json, observed_zones_json, is_locked,
                        quarantined_returns, quarantined_return_bytes, expires_at_utc,
                        root_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    sess_rows,
                )
            if uh_rows:
                tmp_conn.executemany(
                    """
                    INSERT INTO unpersisted_handoff_heads (
                        session_id, root_hash, next_seq, tip_hash, expires_at_utc
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    uh_rows,
                )
            if inf_rows:
                tmp_conn.executemany(
                    """
                    INSERT INTO inflight_intents (
                        entry_id, session_id, scope_id, worker_instance_id,
                        lease_expires_at_utc, tool_id, payload_sha256,
                        worst_taints_json, worst_zones_json, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    inf_rows,
                )
            if jti_rows:
                tmp_conn.executemany(
                    """
                    INSERT INTO consumed_jtis (kind, jti, session_id, expires_at_utc)
                    VALUES (?, ?, ?, ?)
                    """,
                    jti_rows,
                )
            if wm_rows:
                tmp_conn.executemany(
                    """
                    INSERT OR REPLACE INTO epoch_watermarks (
                        singleton_id, max_bundle_epoch, max_revocation_epoch,
                        updated_at_utc, max_pruned_created_utc
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    wm_rows,
                )
            if tomb_rows:
                tmp_conn.executemany(
                    """
                    INSERT INTO session_tombstones (session_id, sealed_at_utc, expires_at_utc)
                    VALUES (?, ?, ?)
                    """,
                    tomb_rows,
                )
            if cursor_rows:
                tmp_conn.executemany(
                    """
                    INSERT INTO tailer_cursor (
                        sink_name, last_generation, last_rowid, updated_at_utc
                    ) VALUES (?, ?, ?, ?)
                    """,
                    cursor_rows,
                )
            tmp_conn.execute("COMMIT")
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                if tmp_conn.in_transaction:
                    tmp_conn.execute("ROLLBACK")
            with contextlib.suppress(sqlite3.Error):
                tmp_conn.close()
            tmp_next_path.unlink(missing_ok=True)
            Path(f"{tmp_next_path}-journal").unlink(missing_ok=True)
            raise
        else:
            tmp_conn.close()

    def _insert_unsealed_segment_meta_on_tmp_sync(
        self,
        tmp_path: Path,
        *,
        generation: int,
        store_id: str,
        agent_id: str,
        worker_instance_id: str,
        prev_generation: int | None,
        prev_segment_id: str | None,
        prev_segment_sha256: str | None,
        opened_at_utc: int,
        baseline_bytes: int,
    ) -> None:
        tmp_conn = sqlite3.connect(
            str(tmp_path),
            isolation_level=None,
            check_same_thread=True,
        )
        try:
            tmp_conn.execute("PRAGMA journal_mode = DELETE;")
            tmp_conn.execute("PRAGMA foreign_keys = ON;")
            tmp_conn.execute("PRAGMA recursive_triggers = ON;")
            tmp_conn.execute("BEGIN IMMEDIATE")
            tmp_conn.execute(
                """
                INSERT INTO segment_meta (
                    singleton_id, generation, segment_id, store_id,
                    agent_id, worker_instance_id,
                    prev_generation, prev_segment_id, prev_segment_sha256,
                    entry_count, min_created_at_utc, max_created_at_utc,
                    merkle_entries_digest, sealed_at_utc, seal_jws,
                    opened_at_utc, baseline_bytes
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, NULL, NULL, NULL, ?, ?)
                """,
                (
                    generation,
                    f"{store_id}-gen-{generation:06d}",
                    store_id,
                    agent_id,
                    worker_instance_id,
                    prev_generation,
                    prev_segment_id,
                    prev_segment_sha256,
                    opened_at_utc,
                    baseline_bytes,
                ),
            )
            tmp_conn.execute("COMMIT")
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                if tmp_conn.in_transaction:
                    tmp_conn.execute("ROLLBACK")
            raise
        finally:
            tmp_conn.close()

    def _finalize_sealed_file_to_delete_mode_sync(
        self,
        db_file: Path,
        open_conn: sqlite3.Connection | None,
    ) -> None:
        """Checkpoint WAL, switch sealed segment to DELETE mode, close, verify no sidecars, fsync."""
        conn = open_conn
        if conn is None:
            conn = sqlite3.connect(
                str(db_file),
                isolation_level=None,
                check_same_thread=True,
            )
            conn.execute("PRAGMA busy_timeout = 5000;")

        need_fsync = False
        try:
            mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
            cur_mode = str(mode_row[0]).lower() if mode_row is not None else ""
            wal_path = Path(f"{db_file}-wal")
            shm_path = Path(f"{db_file}-shm")
            if (
                cur_mode != "delete"
                or wal_path.exists()
                or shm_path.exists()
                or open_conn is not None
            ):
                need_fsync = True
                if cur_mode == "wal" or wal_path.exists() or shm_path.exists():
                    cp = conn.execute("PRAGMA wal_checkpoint(TRUNCATE);").fetchone()
                    if cp is None or int(cp[0]) != 0:
                        raise RuntimeError(f"wal_checkpoint(TRUNCATE) busy on {db_file.name}: {cp}")
                del_row = conn.execute("PRAGMA journal_mode = DELETE;").fetchone()
                if del_row is None or str(del_row[0]).lower() != "delete":
                    raise RuntimeError(
                        f"failed switching {db_file.name} to journal_mode=DELETE: {del_row}"
                    )
        finally:
            conn.close()

        if Path(f"{db_file}-wal").exists() or Path(f"{db_file}-shm").exists():
            raise RuntimeError(f"WAL/SHM sidecars still present after closing {db_file.name}")

        if need_fsync:
            _fsync_file_rdwr(db_file)

    def _bootstrap_initial_generation_sync(self, now_utc: int) -> tuple[bool, bool]:
        """Create gen-000001.db and CURRENT when CURRENT is absent. Returns (was_fresh, was_migrated)."""
        assert_rot = self.rotation
        if assert_rot is None:
            return (False, False)

        store_id = assert_rot.store_id or f"store-{uuid.uuid4().hex[:16]}"
        tmp_gen1 = self._segments_dir / "gen-000001.db.tmp"
        gen1_path = self._segments_dir / "gen-000001.db"
        tmp_gen1.unlink(missing_ok=True)

        with self._state_lock:
            init_agent_id = self.agent_id
            init_worker_id = self.worker_instance_id

        if self.db_path.is_file():
            # Non-mutating in-place upgrade from existing single-file v2.0 DB
            required_free = (
                _stat_size(self.db_path)
                + _stat_size(Path(f"{self.db_path}-wal"))
                + assert_rot.drain_headroom_bytes
            )
            if self._disk_free_bytes(self._segments_dir) < required_free:
                raise KestDeniedError(
                    DenialCode.SESSION_STORE_UNAVAILABLE,
                    "",
                    "",
                    "insufficient free disk space for non-mutating v2.0 rotation upgrade",
                )

            src_uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
            try:
                with (
                    contextlib.closing(sqlite3.connect(src_uri, uri=True)) as src_conn,
                    contextlib.closing(
                        sqlite3.connect(str(tmp_gen1), isolation_level=None)
                    ) as dst_conn,
                ):
                    src_conn.execute("PRAGMA busy_timeout = 5000;")
                    src_conn.backup(dst_conn)

                tmp_conn = sqlite3.connect(
                    str(tmp_gen1),
                    isolation_level=None,
                    check_same_thread=True,
                )
                try:
                    tmp_conn.execute("PRAGMA journal_mode = DELETE;")
                    tmp_conn.execute("PRAGMA foreign_keys = ON;")
                    tmp_conn.execute("PRAGMA recursive_triggers = ON;")
                    qc = tmp_conn.execute("PRAGMA quick_check(1);").fetchone()
                    if qc is None or str(qc[0]).lower() != "ok":
                        raise KestDeniedError(
                            DenialCode.SESSION_STORE_UNAVAILABLE,
                            "",
                            "",
                            f"PRAGMA quick_check failed during upgrade of {self.db_path}",
                        )
                    _apply_schema_and_migrate_sync(tmp_conn)
                    existing_meta = tmp_conn.execute("SELECT COUNT(*) FROM segment_meta").fetchone()
                    has_meta = existing_meta is not None and int(existing_meta[0]) > 0
                finally:
                    tmp_conn.close()

                if not has_meta:
                    self._insert_unsealed_segment_meta_on_tmp_sync(
                        tmp_gen1,
                        generation=1,
                        store_id=store_id,
                        agent_id=init_agent_id,
                        worker_instance_id=init_worker_id,
                        prev_generation=None,
                        prev_segment_id=None,
                        prev_segment_sha256=None,
                        opened_at_utc=now_utc,
                        baseline_bytes=0,
                    )

                _fsync_file_rdwr(tmp_gen1)
                os.replace(tmp_gen1, gen1_path)
                self._write_current_sync(
                    active_generation=1,
                    active_file="gen-000001.db",
                    store_id=store_id,
                )
            except BaseException as exc:
                tmp_gen1.unlink(missing_ok=True)
                Path(f"{tmp_gen1}-journal").unlink(missing_ok=True)
                if isinstance(exc, KestDeniedError):
                    raise
                raise KestDeniedError(
                    DenialCode.SESSION_STORE_UNAVAILABLE,
                    "",
                    "",
                    f"failed non-mutating upgrade from {self.db_path}: {exc}",
                ) from exc

            logger.info(
                "Upgraded %s non-mutatingly into %s; remove rollback backup %s once verified.",
                self.db_path,
                gen1_path,
                self.db_path,
            )
            return (False, True)

        # Fresh rotated store
        try:
            tmp_conn = sqlite3.connect(
                str(tmp_gen1),
                isolation_level=None,
                check_same_thread=True,
            )
            try:
                tmp_conn.execute("PRAGMA journal_mode = DELETE;")
                tmp_conn.execute("PRAGMA foreign_keys = ON;")
                tmp_conn.execute("PRAGMA recursive_triggers = ON;")
                _apply_schema_and_migrate_sync(tmp_conn)
            finally:
                tmp_conn.close()

            self._insert_unsealed_segment_meta_on_tmp_sync(
                tmp_gen1,
                generation=1,
                store_id=store_id,
                agent_id=init_agent_id,
                worker_instance_id=init_worker_id,
                prev_generation=None,
                prev_segment_id=None,
                prev_segment_sha256=None,
                opened_at_utc=now_utc,
                baseline_bytes=-1,
            )
            _fsync_file_rdwr(tmp_gen1)
            os.replace(tmp_gen1, gen1_path)
            self._write_current_sync(
                active_generation=1,
                active_file="gen-000001.db",
                store_id=store_id,
            )
        except BaseException as exc:
            tmp_gen1.unlink(missing_ok=True)
            Path(f"{tmp_gen1}-journal").unlink(missing_ok=True)
            if isinstance(exc, KestDeniedError):
                raise
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                "",
                "",
                f"failed initializing fresh rotated generation 1: {exc}",
            ) from exc

        return (True, False)

    def _cutover_from_sealed_generation_sync(
        self,
        *,
        gen_n: int,
        gen_n_path: Path,
        store_id: str,
        now_utc: int,
        open_conn: sqlite3.Connection | None,
        pre_staged_tmp: Path | None,
        fail_with_unavailable: bool,
    ) -> sqlite3.Connection:
        """Complete Steps 5..8 from a sealed gen-N.db to active WAL gen-(N+1).db."""
        err_code = (
            DenialCode.SESSION_STORE_UNAVAILABLE
            if fail_with_unavailable
            else DenialCode.LEDGER_WRITE_FAILED
        )
        drained = self._begin_drain_and_wait(gen_n, self._reader_drain_timeout_seconds)
        if not drained:
            if open_conn is not None and open_conn is not self._conn:
                with contextlib.suppress(sqlite3.Error):
                    open_conn.close()
            if pre_staged_tmp is not None:
                pre_staged_tmp.unlink(missing_ok=True)
            self._pending_cutover = True
            msg = f"timed out draining readers on generation {gen_n}; cutover pending"
            self._record_rotation_error(msg)
            raise KestDeniedError(err_code, "", "", msg)

        try:
            self._finalize_sealed_file_to_delete_mode_sync(gen_n_path, open_conn)
        except BaseException as exc:
            self._conn = None
            if pre_staged_tmp is not None:
                pre_staged_tmp.unlink(missing_ok=True)
            self._set_generation_reader_state(gen_n, "seal_pending")
            self._pending_cutover = True
            msg = f"failed switching sealed generation {gen_n} to DELETE mode: {exc}"
            self._record_rotation_error(msg)
            raise KestDeniedError(err_code, "", "", msg) from exc

        self._conn = None
        self._set_generation_reader_state(gen_n, "sealed_ro")

        # Read sealed metadata from finalized DELETE-mode gen-N.db
        ro_uri = f"{gen_n_path.resolve().as_uri()}?mode=ro"
        with contextlib.closing(sqlite3.connect(ro_uri, uri=True)) as ro_conn:
            ro_conn.execute("PRAGMA busy_timeout = 5000;")
            meta_row = ro_conn.execute(
                """
                SELECT segment_id, agent_id, entry_count, sealed_at_utc
                FROM segment_meta
                WHERE singleton_id = 1
                """
            ).fetchone()
            if meta_row is None or meta_row[3] is None:
                self._pending_cutover = True
                raise KestDeniedError(
                    DenialCode.SESSION_STORE_UNAVAILABLE,
                    "",
                    "",
                    f"missing sealed segment_meta on generation {gen_n}",
                )
            prev_seg_id = str(meta_row[0])
            sealed_agent_id = str(meta_row[1])
            sealed_entry_cnt = int(meta_row[2])
            sealed_at = int(meta_row[3])

            gen_next = gen_n + 1
            tmp_next_path = self._segments_dir / f"gen-{gen_next:06d}.db.tmp"
            if pre_staged_tmp is None or not pre_staged_tmp.is_file():
                self._copy_live_tables_to_tmp_sync(ro_conn, tmp_next_path)

        prev_sha256 = _sha256_file(gen_n_path)

        with self._state_lock:
            if (
                sealed_agent_id != "unknown-agent"
                and self.agent_id != "unknown-agent"
                and self.agent_id != sealed_agent_id
            ):
                tmp_next_path.unlink(missing_ok=True)
                raise ValueError(
                    f"constructor agent_id={self.agent_id!r} conflicts with "
                    f"persisted segment_meta.agent_id={sealed_agent_id!r}"
                )
            if self.agent_id == "unknown-agent" and sealed_agent_id != "unknown-agent":
                self.agent_id = sealed_agent_id
            next_agent_id = self.agent_id
            next_worker_id = self.worker_instance_id

        next_path = self._segments_dir / f"gen-{gen_next:06d}.db"
        try:
            self._insert_unsealed_segment_meta_on_tmp_sync(
                tmp_next_path,
                generation=gen_next,
                store_id=store_id,
                agent_id=next_agent_id,
                worker_instance_id=next_worker_id,
                prev_generation=gen_n,
                prev_segment_id=prev_seg_id,
                prev_segment_sha256=prev_sha256,
                opened_at_utc=now_utc,
                baseline_bytes=-1,
            )
            _fsync_file_rdwr(tmp_next_path)
            os.replace(tmp_next_path, next_path)
            self._write_current_sync(
                active_generation=gen_next,
                active_file=next_path.name,
                store_id=store_id,
            )
        except BaseException as exc:
            tmp_next_path.unlink(missing_ok=True)
            self._pending_cutover = True
            msg = f"failed finalizing generation {gen_next}: {exc}"
            self._record_rotation_error(msg)
            if isinstance(exc, ValueError):
                raise
            raise KestDeniedError(err_code, "", "", msg) from exc

        # CURRENT now points to gen_next on disk: commit in-memory pointer & sealed state immediately
        # so any failure opening new_conn closes cleanly and recovers from CURRENT on next access.
        sealed_size = _stat_size(gen_n_path)
        self._store_id = store_id
        self._active_generation = gen_next
        self._active_db_path = next_path
        self._segment_opened_at_utc = now_utc
        self._generation_baseline_bytes = 0
        self._active_max_rowid = 0
        self._active_entry_count = 0
        self._pending_cutover = False
        self._set_generation_reader_state(gen_next, "active")

        with self._state_lock:
            self._sealed_segment_bytes[gen_n] = sealed_size
            self._sealed_entry_count[gen_n] = sealed_entry_cnt
            self._sealed_at_utc[gen_n] = sealed_at
            self._active_max_rowid = 0
            self._last_rotation_error = None
            self._identity_dirty = False

        # Step 8: Open new active WAL connection, apply all 5 PRAGMAs, record baseline & wake archive
        new_conn = sqlite3.connect(
            str(next_path),
            isolation_level=None,
            check_same_thread=True,
        )
        try:
            self._apply_active_pragmas_sync(new_conn)
            # Execute initial write in WAL mode first so -wal and 32KB -shm files exist before measuring baseline
            new_conn.execute("BEGIN IMMEDIATE")
            new_conn.execute(
                """
                UPDATE segment_meta
                SET opened_at_utc = ?
                WHERE singleton_id = 1 AND seal_jws IS NULL
                """,
                (now_utc,),
            )
            new_conn.execute("COMMIT")
            baseline = _stat_db_and_sidecars(next_path)
            new_conn.execute("BEGIN IMMEDIATE")
            new_conn.execute(
                """
                UPDATE segment_meta
                SET baseline_bytes = ?
                WHERE singleton_id = 1 AND seal_jws IS NULL
                """,
                (baseline,),
            )
            new_conn.execute("COMMIT")
            baseline = _stat_db_and_sidecars(next_path)
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                if new_conn.in_transaction:
                    new_conn.execute("ROLLBACK")
            with contextlib.suppress(sqlite3.Error):
                new_conn.close()
            self._conn = None
            raise

        self._conn = new_conn
        self._generation_baseline_bytes = baseline

        self._refresh_disk_state_sync(
            force_stat=True,
            now_utc=now_utc,
            include_tmp_scan=True,
        )
        if self._telemetry is not None:
            self._telemetry.record_ledger_rotation()
        if self._archive_worker is not None:
            self._archive_worker.wake()
        self._notify_tailer()
        return new_conn

    def _record_rotation_error(self, message: str) -> None:
        with self._state_lock:
            self._last_rotation_error = message

    def _reconcile_identity_in_tx_sync(self, conn: sqlite3.Connection) -> bool:
        if self.rotation is None:
            return False
        with self._state_lock:
            if not self._identity_dirty:
                return False
            cur_agent = self.agent_id
            cur_worker = self.worker_instance_id
        if self._active_generation == 1 and self._active_entry_count == 0:
            prev_ag_row = conn.execute(
                "SELECT agent_id FROM segment_meta WHERE singleton_id = 1"
            ).fetchone()
            was_unconfigured = prev_ag_row is not None and str(prev_ag_row[0]) == "unknown-agent"
        else:
            was_unconfigured = False

        if was_unconfigured and cur_agent != "unknown-agent":
            now_sync = int(self.clock())
            conn.execute(
                """
                UPDATE segment_meta
                SET agent_id = ?, worker_instance_id = ?, opened_at_utc = ?
                WHERE singleton_id = 1 AND seal_jws IS NULL
                """,
                (cur_agent, cur_worker, now_sync),
            )
            self._segment_opened_at_utc = now_sync
        else:
            conn.execute(
                """
                UPDATE segment_meta
                SET agent_id = ?, worker_instance_id = ?
                WHERE singleton_id = 1 AND seal_jws IS NULL
                """,
                (cur_agent, cur_worker),
            )
        return True

    def _clamp_ahead_tailer_cursors_sync(
        self,
        conn: sqlite3.Connection,
        active_gen: int,
        now_utc: int,
    ) -> None:
        ahead_rows = conn.execute(
            "SELECT sink_name, last_generation FROM tailer_cursor WHERE last_generation > ?",
            (active_gen,),
        ).fetchall()
        if ahead_rows:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    UPDATE tailer_cursor
                    SET last_generation = ?, last_rowid = 0, updated_at_utc = ?
                    WHERE last_generation > ?
                    """,
                    (active_gen, now_utc, active_gen),
                )
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            logger.warning(
                "Clamped tailer_cursor ahead of active generation %d: %r",
                active_gen,
                ahead_rows,
            )

    def _ensure_conn_sync(self) -> sqlite3.Connection:
        if self._conn is not None and not self._pending_cutover:
            return self._conn

        with internal_io_scope():
            now_utc = int(self.clock())

            if self.rotation is None:
                self.db_path.parent.mkdir(parents=True, exist_ok=True)
                conn = sqlite3.connect(
                    str(self.db_path),
                    isolation_level=None,
                    check_same_thread=True,
                )
                try:
                    self._apply_active_pragmas_sync(conn)
                    _apply_schema_and_migrate_sync(conn)
                    self._clamp_ahead_tailer_cursors_sync(conn, 1, now_utc)
                    row_agg = conn.execute(
                        "SELECT COALESCE(MAX(rowid), 0), COUNT(*) FROM ledger_entries"
                    ).fetchone()
                    self._active_max_rowid = int(row_agg[0]) if row_agg is not None else 0
                    self._active_entry_count = int(row_agg[1]) if row_agg is not None else 0
                except BaseException:
                    conn.close()
                    raise
                self._conn = conn
                self._initialized = True
                self._active_generation = 1
                self._active_db_path = self.db_path
                self._set_generation_reader_state(1, "active")
                self._refresh_disk_state_sync(
                    force_stat=True,
                    now_utc=now_utc,
                    include_tmp_scan=True,
                )
                return conn

            # Rotation mode
            if self._pending_cutover:
                assert_store_id = self._store_id
                if assert_store_id is None:
                    _g, _f, assert_store_id = self._read_current_sync()
                return self._cutover_from_sealed_generation_sync(
                    gen_n=self._active_generation,
                    gen_n_path=self._active_db_path,
                    store_id=assert_store_id,
                    now_utc=now_utc,
                    open_conn=self._conn,
                    pre_staged_tmp=None,
                    fail_with_unavailable=True,
                )

            self._segments_dir.mkdir(parents=True, exist_ok=True)
            acquired_lock_here = False
            if self._dir_lock is None:
                lock = DirectoryFileLock(self._segments_dir / ".kest.lock")
                lock.acquire()
                self._dir_lock = lock
                acquired_lock_here = True

            try:
                self._cleanup_orphan_tmps_sync()
                was_fresh_gen1 = False
                if not (self._segments_dir / "CURRENT").exists():
                    was_fresh_gen1, _was_migrated = self._bootstrap_initial_generation_sync(now_utc)

                active_gen, active_file, store_id = self._read_current_sync()
                active_path = self._segments_dir / active_file
                if not active_path.is_file():
                    raise KestDeniedError(
                        DenialCode.SESSION_STORE_UNAVAILABLE,
                        "",
                        "",
                        f"CURRENT active generation file missing: {active_path}",
                    )

                # Inspect active_path WITHOUT enabling WAL before verifying seal_jws IS NULL!
                probe_conn = sqlite3.connect(
                    str(active_path),
                    isolation_level=None,
                    check_same_thread=True,
                )
                try:
                    probe_conn.execute("PRAGMA busy_timeout = 5000;")
                    qc = probe_conn.execute("PRAGMA quick_check(1);").fetchone()
                    if qc is None or str(qc[0]).lower() != "ok":
                        raise KestDeniedError(
                            DenialCode.SESSION_STORE_UNAVAILABLE,
                            "",
                            "",
                            f"SQLite quick_check failed on {active_file}",
                        )
                    if not _has_table(probe_conn, "segment_meta"):
                        raise KestDeniedError(
                            DenialCode.SESSION_STORE_UNAVAILABLE,
                            "",
                            "",
                            f"missing segment_meta table in rotated generation {active_file}",
                        )
                    meta_row = probe_conn.execute(
                        """
                        SELECT generation, store_id, agent_id, worker_instance_id,
                               opened_at_utc, baseline_bytes, seal_jws
                        FROM segment_meta
                        WHERE singleton_id = 1
                        """
                    ).fetchone()
                    if (
                        meta_row is None
                        or int(meta_row[0]) != active_gen
                        or str(meta_row[1]) != store_id
                    ):
                        raise KestDeniedError(
                            DenialCode.SESSION_STORE_UNAVAILABLE,
                            "",
                            "",
                            f"segment_meta mismatch against CURRENT in {active_file}",
                        )
                    is_sealed = meta_row[6] is not None
                except BaseException:
                    probe_conn.close()
                    raise

                if is_sealed:
                    # Crash occurred between Step 4 (seal commit) and Step 7 (CURRENT flip).
                    # Never enable WAL on the sealed DB; cut over cleanly to N + 1!
                    self._set_generation_reader_state(active_gen, "seal_pending")
                    conn = self._cutover_from_sealed_generation_sync(
                        gen_n=active_gen,
                        gen_n_path=active_path,
                        store_id=store_id,
                        now_utc=now_utc,
                        open_conn=probe_conn,
                        pre_staged_tmp=None,
                        fail_with_unavailable=True,
                    )
                    active_gen = self._active_generation
                    active_path = self._active_db_path
                    self._clamp_ahead_tailer_cursors_sync(conn, active_gen, now_utc)
                else:
                    conn = probe_conn
                    try:
                        self._apply_active_pragmas_sync(conn)
                        _apply_schema_and_migrate_sync(conn)
                        self._clamp_ahead_tailer_cursors_sync(conn, active_gen, now_utc)

                        needs_baseline_hydration = was_fresh_gen1 or (
                            active_gen == 1 and int(meta_row[5]) < 0
                        )
                        if needs_baseline_hydration:
                            # Materialize WAL + SHM sidecars first so baseline_bytes includes the 32KB -shm
                            conn.execute("BEGIN IMMEDIATE")
                            conn.execute(
                                "UPDATE segment_meta SET opened_at_utc = ? "
                                "WHERE singleton_id = 1 AND seal_jws IS NULL",
                                (now_utc,),
                            )
                            conn.execute("COMMIT")
                            baseline = _stat_db_and_sidecars(active_path)
                            conn.execute("BEGIN IMMEDIATE")
                            conn.execute(
                                "UPDATE segment_meta SET baseline_bytes = ? "
                                "WHERE singleton_id = 1 AND seal_jws IS NULL",
                                (baseline,),
                            )
                            conn.execute("COMMIT")
                            baseline = _stat_db_and_sidecars(active_path)

                        hydrated = conn.execute(
                            """
                            SELECT agent_id, worker_instance_id, opened_at_utc, baseline_bytes
                            FROM segment_meta
                            WHERE singleton_id = 1
                            """
                        ).fetchone()
                        if hydrated is None:
                            raise KestDeniedError(
                                DenialCode.SESSION_STORE_UNAVAILABLE,
                                "",
                                "",
                                "missing segment_meta row during hydration",
                            )
                        persisted_agent = str(hydrated[0])
                        persisted_worker = str(hydrated[1])
                        self._segment_opened_at_utc = int(hydrated[2])
                        self._generation_baseline_bytes = (
                            baseline if needs_baseline_hydration else int(hydrated[3])
                        )

                        need_reconcile = False
                        with self._state_lock:
                            if persisted_agent != "unknown-agent":
                                if (
                                    self.agent_id != "unknown-agent"
                                    and self.agent_id != persisted_agent
                                ):
                                    raise ValueError(
                                        f"constructor agent_id={self.agent_id!r} conflicts with "
                                        f"persisted segment_meta.agent_id={persisted_agent!r}"
                                    )
                                if self.agent_id == "unknown-agent":
                                    self.agent_id = persisted_agent
                            elif self.agent_id != "unknown-agent":
                                self._identity_dirty = True
                                need_reconcile = True
                            if self.worker_instance_id != persisted_worker:
                                self._identity_dirty = True
                                need_reconcile = True

                        agg_row = conn.execute(
                            "SELECT COALESCE(MAX(rowid), 0), COUNT(*) FROM ledger_entries"
                        ).fetchone()
                        self._active_max_rowid = int(agg_row[0]) if agg_row is not None else 0
                        self._active_entry_count = int(agg_row[1]) if agg_row is not None else 0

                        if need_reconcile or self._identity_dirty:
                            conn.execute("BEGIN IMMEDIATE")
                            self._reconcile_identity_in_tx_sync(conn)
                            conn.execute("COMMIT")
                            with self._state_lock:
                                self._identity_dirty = False
                    except BaseException:
                        conn.close()
                        raise

                    self._conn = conn
                    self._initialized = True
                    self._store_id = store_id
                    self._active_generation = active_gen
                    self._active_db_path = active_path
                    self._pending_cutover = False
                    self._set_generation_reader_state(active_gen, "active")

                # Scan surviving older gen-*.db segments (< active_gen)
                self._scan_older_sealed_segments_sync(active_gen)
                self._refresh_disk_state_sync(
                    force_stat=True,
                    now_utc=now_utc,
                    include_tmp_scan=True,
                )
                return conn
            except BaseException:
                if self._conn is not None:
                    with contextlib.suppress(sqlite3.Error):
                        self._conn.close()
                    self._conn = None
                self._initialized = False
                if acquired_lock_here and self._dir_lock is not None:
                    self._dir_lock.close()
                    self._dir_lock = None
                raise

    def _scan_older_sealed_segments_sync(self, active_gen: int) -> None:
        older_files: list[tuple[int, Path]] = []
        for p in self._segments_dir.iterdir():
            if not p.is_file():
                continue
            m = _GEN_FILE_RE.fullmatch(p.name)
            if m is None:
                continue
            gen_num = int(m.group(1))
            if gen_num < active_gen:
                older_files.append((gen_num, p))
        older_files.sort(key=lambda pair: pair[0])

        sealed_bytes: dict[int, int] = {}
        sealed_counts: dict[int, int] = {}
        sealed_times: dict[int, int] = {}

        for old_gen, old_path in older_files:
            old_conn = sqlite3.connect(
                str(old_path),
                isolation_level=None,
                check_same_thread=True,
            )
            try:
                old_conn.execute("PRAGMA busy_timeout = 5000;")
                if not _has_table(old_conn, "segment_meta"):
                    raise KestDeniedError(
                        DenialCode.SESSION_STORE_UNAVAILABLE,
                        "",
                        "",
                        f"older generation {old_gen} missing segment_meta",
                    )
                row = old_conn.execute(
                    "SELECT entry_count, sealed_at_utc, seal_jws "
                    "FROM segment_meta WHERE singleton_id = 1"
                ).fetchone()
                if row is None or row[1] is None or row[2] is None:
                    raise KestDeniedError(
                        DenialCode.SESSION_STORE_UNAVAILABLE,
                        "",
                        "",
                        f"older generation {old_gen} is unsealed",
                    )
                entry_cnt = int(row[0])
                sealed_at = int(row[1])
            except BaseException:
                old_conn.close()
                raise

            try:
                self._finalize_sealed_file_to_delete_mode_sync(old_path, old_conn)
            except BaseException as exc:
                raise KestDeniedError(
                    DenialCode.SESSION_STORE_UNAVAILABLE,
                    "",
                    "",
                    f"failed finalizing older sealed generation {old_gen}: {exc}",
                ) from exc

            sealed_bytes[old_gen] = _stat_size(old_path)
            sealed_counts[old_gen] = entry_cnt
            sealed_times[old_gen] = sealed_at
            self._set_generation_reader_state(old_gen, "sealed_ro")

        with self._state_lock:
            self._sealed_segment_bytes = sealed_bytes
            self._sealed_entry_count = sealed_counts
            self._sealed_at_utc = sealed_times

    def _rotate_generation_sync(
        self,
        now_utc: int,
        *,
        forced: bool = False,
        allow_migrated_gen1_over_cap: bool = False,
    ) -> int:
        if self.rotation is None:
            if forced:
                raise KestDeniedError(
                    DenialCode.LEDGER_WRITE_FAILED,
                    "",
                    "",
                    "cannot rotate: rotation is not configured",
                )
            return self._active_generation

        conn = self._ensure_conn_sync()
        if not forced:
            with self._state_lock:
                cur_active_bytes = self._active_db_wal_shm_bytes
            is_large_migrated_gen1 = (
                allow_migrated_gen1_over_cap
                and self._active_generation == 1
                and self._generation_baseline_bytes == 0
                and cur_active_bytes >= self.rotation.segment_max_bytes
            )
            if self._active_entry_count < 1 and not is_large_migrated_gen1:
                return self._active_generation
            net_growth = cur_active_bytes - self._generation_baseline_bytes
            age = now_utc - self._segment_opened_at_utc
            threshold_met = (
                net_growth >= self.rotation.segment_max_bytes
                or self._active_entry_count >= self.rotation.segment_max_entries
                or age >= self.rotation.segment_max_age_seconds
            )
            if not threshold_met:
                return self._active_generation

        with self._state_lock:
            signer = self._segment_signer
            cur_agent = self.agent_id
            cur_worker = self.worker_instance_id

        if signer is None:
            with self._state_lock:
                self._rotation_deferred_reason = "segment_signer_unset"
            if forced:
                raise KestDeniedError(
                    DenialCode.LEDGER_WRITE_FAILED,
                    "",
                    "",
                    "cannot rotate: segment_signer is unset",
                )
            return self._active_generation

        if not cur_agent.strip() or cur_agent == "unknown-agent":
            with self._state_lock:
                self._rotation_deferred_reason = "agent_id_unset"
            if forced:
                raise KestDeniedError(
                    DenialCode.LEDGER_WRITE_FAILED,
                    "",
                    "",
                    "cannot rotate: agent_id is unset",
                )
            return self._active_generation

        with self._state_lock:
            self._rotation_deferred_reason = None

        gen_n = self._active_generation
        gen_n_path = self._active_db_path
        store_id = self._store_id
        if store_id is None:
            raise KestDeniedError(
                DenialCode.LEDGER_WRITE_FAILED,
                "",
                "",
                "missing store_id during rotation",
            )

        with internal_io_scope():
            total_bytes, _pressure = self._refresh_disk_state_sync(
                force_stat=True,
                now_utc=now_utc,
                include_tmp_scan=True,
            )
            if not (forced or allow_migrated_gen1_over_cap) and (
                total_bytes >= self.rotation.max_disk_bytes
            ):
                return self._active_generation

            free_bytes = self._disk_free_bytes(self._segments_dir)
            live_bytes = self._estimate_live_state_bytes_sync(conn)
            min_required_free = live_bytes + self.rotation.drain_headroom_bytes
            if free_bytes < min_required_free:
                msg = (
                    f"insufficient free disk space for rotation "
                    f"(free={free_bytes}, required={min_required_free})"
                )
                self._record_rotation_error(msg)
                if forced:
                    raise KestDeniedError(DenialCode.LEDGER_WRITE_FAILED, "", "", msg)
                return self._active_generation
            # Step 1: Reconcile identity & lazy_prune expired live rows
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    UPDATE segment_meta
                    SET agent_id = ?, worker_instance_id = ?
                    WHERE singleton_id = 1 AND seal_jws IS NULL
                    """,
                    (cur_agent, cur_worker),
                )
                self._make_tx_backend(conn).lazy_prune(now_utc)
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            with self._state_lock:
                self._identity_dirty = False

            # Step 2: Pre-stage gen-(N+1).db.tmp in DELETE mode BEFORE sealing gen-N.db
            gen_next = gen_n + 1
            tmp_next_path = self._segments_dir / f"gen-{gen_next:06d}.db.tmp"
            self._copy_live_tables_to_tmp_sync(conn, tmp_next_path)

            # Step 3: Compute canonical merkle_entries_digest & sign seal_jws
            try:
                prev_row = conn.execute(
                    """
                    SELECT prev_generation, prev_segment_id, prev_segment_sha256,
                           agent_id, worker_instance_id
                    FROM segment_meta
                    WHERE singleton_id = 1
                    """
                ).fetchone()
                if prev_row is None:
                    raise KestDeniedError(
                        DenialCode.LEDGER_WRITE_FAILED,
                        "",
                        "",
                        "missing segment_meta row before seal",
                    )

                sha_rows = conn.execute(
                    "SELECT entry_sha256 FROM ledger_entries ORDER BY session_id ASC, seq ASC"
                ).fetchall()
                if not sha_rows:
                    merkle_digest = hashlib.sha256(b"").hexdigest()
                else:
                    shas: list[str] = []
                    for (raw_sha,) in sha_rows:
                        if not isinstance(raw_sha, str) or _HEX64_RE.fullmatch(raw_sha) is None:
                            raise KestDeniedError(
                                DenialCode.LEDGER_WRITE_FAILED,
                                "",
                                "",
                                f"malformed entry_sha256 in ledger_entries: {raw_sha!r}",
                            )
                        shas.append(raw_sha)
                    merkle_digest = hashlib.sha256("\n".join(shas).encode("ascii")).hexdigest()

                agg = conn.execute(
                    "SELECT COUNT(*), MIN(created_at_utc), MAX(created_at_utc) FROM ledger_entries"
                ).fetchone()
                entry_count = int(agg[0]) if agg is not None else 0
                min_created = (
                    int(agg[1])
                    if agg is not None and entry_count > 0 and agg[1] is not None
                    else None
                )
                max_created = (
                    int(agg[2])
                    if agg is not None and entry_count > 0 and agg[2] is not None
                    else None
                )

                seg_id = f"{store_id}-gen-{gen_n:06d}"
                claims_13: dict[str, Any] = {
                    "store_id": store_id,
                    "agent_id": str(prev_row[3]),
                    "worker_instance_id": str(prev_row[4]),
                    "generation": gen_n,
                    "segment_id": seg_id,
                    "prev_generation": int(prev_row[0]) if prev_row[0] is not None else None,
                    "prev_segment_id": str(prev_row[1]) if prev_row[1] is not None else None,
                    "prev_segment_sha256": str(prev_row[2]) if prev_row[2] is not None else None,
                    "entry_count": entry_count,
                    "min_created_at_utc": min_created,
                    "max_created_at_utc": max_created,
                    "merkle_entries_digest": merkle_digest,
                    "sealed_at_utc": now_utc,
                }
                seal_jws = signer(claims_13)

                # Step 4: Commit seal_jws to segment_meta on gen-N.db
                conn.execute("BEGIN IMMEDIATE")
                try:
                    conn.execute(
                        """
                        UPDATE segment_meta
                        SET entry_count = ?,
                            min_created_at_utc = ?,
                            max_created_at_utc = ?,
                            merkle_entries_digest = ?,
                            sealed_at_utc = ?,
                            seal_jws = ?
                        WHERE singleton_id = 1
                        """,
                        (
                            entry_count,
                            min_created,
                            max_created,
                            merkle_digest,
                            now_utc,
                            seal_jws,
                        ),
                    )
                    conn.execute("COMMIT")
                except BaseException:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
            except BaseException:
                tmp_next_path.unlink(missing_ok=True)
                raise

            # Steps 5..8: Drain readers, checkpoint/DELETE mode, fsync, flip CURRENT, open gen-(N+1)
            self._cutover_from_sealed_generation_sync(
                gen_n=gen_n,
                gen_n_path=gen_n_path,
                store_id=store_id,
                now_utc=now_utc,
                open_conn=conn,
                pre_staged_tmp=tmp_next_path,
                fail_with_unavailable=False,
            )
            return self._active_generation

    def _try_migrated_gen1_rotation_sync(self, now_utc: int) -> bool:
        if self.rotation is None:
            return False
        self._ensure_conn_sync()
        if self._active_generation != 1 or self._generation_baseline_bytes != 0:
            return False
        total_bytes, _ = self._refresh_disk_state_sync(
            force_stat=True,
            now_utc=now_utc,
            include_tmp_scan=True,
        )
        if total_bytes < self.rotation.segment_max_bytes:
            return False
        prev_gen = self._active_generation
        try:
            new_gen = self._rotate_generation_sync(
                now_utc,
                forced=False,
                allow_migrated_gen1_over_cap=True,
            )
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            self._record_rotation_error(str(exc))
            return False
        rotated = new_gen > prev_gen
        if rotated:
            with self._state_lock:
                self._migrated_gen1_archive_pending = True
        return rotated

    def _maybe_auto_rotate_post_commit_sync(self, now_utc: int) -> None:
        if self.rotation is None:
            return
        is_migrated_gen1 = self._active_generation == 1 and self._generation_baseline_bytes == 0
        try:
            self._rotate_generation_sync(
                now_utc,
                forced=False,
                allow_migrated_gen1_over_cap=is_migrated_gen1,
            )
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            self._record_rotation_error(str(exc))
            logger.warning("Post-commit ledger rotation isolated error: %s", exc)

    async def _pre_admission_migrated_gen1_guard(self, now_utc: int) -> None:
        if self.rotation is None:
            return
        pw_task = self._post_wire_task
        if pw_task is not None and not pw_task.done():
            with contextlib.suppress(Exception):
                await pw_task

        with self._state_lock:
            need_rotate = (
                self._active_generation == 1
                and self._generation_baseline_bytes == 0
                and self._cached_disk_bytes >= self.rotation.max_disk_bytes
                and self._segment_signer is not None
                and self.agent_id != "unknown-agent"
            )
            need_wait_archive = (
                self._migrated_gen1_archive_pending and 1 in self._sealed_segment_bytes
            )

        if need_rotate:
            rotated = await self._on_worker(lambda: self._try_migrated_gen1_rotation_sync(now_utc))
            if rotated and self._archive_worker is not None and self._archive_worker.is_running:
                await self._archive_worker.wait_one_cycle(timeout_seconds=5.0)
                with self._state_lock:
                    self._migrated_gen1_archive_pending = False
        elif need_wait_archive:
            if self._archive_worker is not None and self._archive_worker.is_running:
                await self._archive_worker.wait_one_cycle(timeout_seconds=5.0)
            with self._state_lock:
                self._migrated_gen1_archive_pending = False

    def _check_not_closing(self, entry_id: str = "", trace_id: str = "") -> None:
        if self._closing:
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                entry_id,
                trace_id,
                "SqliteCoalescedStore is closing",
            )

    def _enforce_new_call_pressure_sync(
        self,
        *,
        now_utc: int,
        entry_id: str,
        trace_id: str,
        recover_session_id: str | None = None,
        entry_signer: EntrySigner | None = None,
        zone_to_coi: dict[str, str] | None = None,
    ) -> None:
        if self.rotation is None:
            return
        if self._active_generation == 1 and self._generation_baseline_bytes == 0:
            self._try_migrated_gen1_rotation_sync(now_utc)

        with self._state_lock:
            force = (
                self._cached_pressure_int >= 1
                or self._commits_since_disk_stat >= self.rotation.disk_check_interval_commits
            )
        total_bytes, pressure_int = self._refresh_disk_state_sync(
            force_stat=force,
            now_utc=now_utc,
        )
        if pressure_int < 2:
            return

        # Pre-rejection INDETERMINATE expired-lease drain transaction within drain_headroom_bytes
        if (
            recover_session_id is not None
            and entry_signer is not None
            and zone_to_coi is not None
            and total_bytes < self.rotation.max_disk_bytes + self.rotation.drain_headroom_bytes
        ):
            try:
                recovered = self._run_in_tx_sync(
                    lambda b: tx_recover_expired_leases_only(
                        b,
                        recover_session_id,
                        entry_signer,
                        now_utc,
                        zone_to_coi=zone_to_coi,
                    )
                )
                if recovered:
                    self._on_commit_disk_check_sync(now_utc)
            except sqlite3.OperationalError:
                pass

        raise KestDeniedError(
            DenialCode.LEDGER_WRITE_FAILED,
            entry_id,
            trace_id,
            "ledger disk pressure hard_blocked: max_disk_bytes or free headroom reached",
        )

    def _enforce_drain_call_pressure_sync(
        self,
        *,
        now_utc: int,
        entry_id: str,
        trace_id: str,
    ) -> None:
        if self.rotation is None:
            return
        total_bytes, _ = self._refresh_disk_state_sync(
            force_stat=True,
            now_utc=now_utc,
            include_tmp_scan=True,
        )
        if total_bytes >= self.rotation.max_disk_bytes + self.rotation.drain_headroom_bytes:
            raise KestDeniedError(
                DenialCode.LEDGER_WRITE_FAILED,
                entry_id,
                trace_id,
                "ledger drain_headroom_bytes exhausted",
            )

    # ------------------------------------------------------------------
    # Transaction & Worker Execution Helpers
    # ------------------------------------------------------------------

    def _run_in_tx_sync(self, fn: Callable[[_SqliteTxBackend], _T]) -> _T:
        conn = self._ensure_conn_sync()
        backend = self._make_tx_backend(conn)
        with internal_io_scope():
            conn.execute("BEGIN IMMEDIATE")
            reconciled = False
            try:
                reconciled = self._reconcile_identity_in_tx_sync(conn)
                result = fn(backend)
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        if reconciled:
            with self._state_lock:
                self._identity_dirty = False
        if backend._appended_count > 0:
            self._active_entry_count += backend._appended_count
            with self._state_lock:
                self._active_max_rowid = max(self._active_max_rowid, backend._max_appended_rowid)
            self._notify_tailer()
        return result

    def _run_readonly_sync(self, fn: Callable[[_SqliteTxBackend, sqlite3.Connection], _T]) -> _T:
        conn = self._ensure_conn_sync()
        backend = self._make_tx_backend(conn)
        with internal_io_scope():
            started_tx = not conn.in_transaction
            if started_tx:
                conn.execute("BEGIN DEFERRED")
            try:
                return fn(backend, conn)
            finally:
                if started_tx and conn.in_transaction:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")

    async def _on_worker(self, fn: Callable[[], _T]) -> _T:
        async with self._async_lock:
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(self._executor, fn)

    # ------------------------------------------------------------------
    # Public Store Lifecycle & SessionStateStore / LineageStore APIs
    # ------------------------------------------------------------------

    async def initialize(self) -> None:
        self._check_not_closing()
        self._loop = asyncio.get_running_loop()

        def _init_op() -> None:
            self._ensure_conn_sync()
            if self.rotation is not None:
                self._try_migrated_gen1_rotation_sync(int(self.clock()))

        await self._on_worker(_init_op)

        if self.rotation is not None and self._archive_sink is not None:
            if self._archive_worker is None:
                self._archive_worker = ArchiveWorker(
                    hooks=self,
                    sink=self._archive_sink,
                    retry_base_seconds=self.rotation.archive_retry_base_seconds,
                    retry_max_seconds=self.rotation.archive_retry_max_seconds,
                )
            self._archive_worker.start(self._loop)
            with self._state_lock:
                has_unarchived = bool(self._sealed_segment_bytes)
            if has_unarchived:
                self._archive_worker.wake()

        if self._log_sink is not None:
            if self._tailer is None:
                self._tailer = LedgerTailer(
                    hooks=self,
                    sink=self._log_sink,
                    config=self._tailer_config,
                    telemetry=self._telemetry,
                    clock=lambda: int(self.clock()),
                )
            if not self._tailer.is_running:
                await self._tailer.initialize_cursor()
                self._tailer.start(self._loop)
            self._tailer.wake()

    async def get_snapshot(
        self,
        session_id: str,
        scope_id: str,
        now_utc: int,
        *,
        session_ttl_seconds: int | None = None,
        allow_unseen_handoff: bool = False,
    ) -> SessionSnapshotData | None:
        validate_no_nul("session_id", session_id)
        return await self._on_worker(
            lambda: self._run_readonly_sync(
                lambda b, _c: tx_read_snapshot(
                    b,
                    session_id,
                    scope_id,
                    now_utc,
                    session_ttl_seconds=session_ttl_seconds,
                    allow_unseen_handoff=allow_unseen_handoff,
                )
            )
        )

    async def check_readiness(self) -> bool:
        if (
            self._closing
            or self._closed
            or not self._initialized
            or self._conn is None
            or self._pending_cutover
        ):
            return False

        def _probe() -> bool:
            conn = self._conn
            if (
                self._closing
                or self._closed
                or not self._initialized
                or conn is None
                or self._pending_cutover
            ):
                return False
            with internal_io_scope():
                started_tx = not conn.in_transaction
                if started_tx:
                    conn.execute("BEGIN DEFERRED")
                try:
                    return (
                        conn.execute(
                            "SELECT 1 FROM epoch_watermarks WHERE singleton_id = 1"
                        ).fetchone()
                        is not None
                    )
                finally:
                    if started_tx and conn.in_transaction:
                        with contextlib.suppress(sqlite3.Error):
                            conn.execute("ROLLBACK")

        try:
            return await self._on_worker(_probe)
        except Exception:  # noqa: BLE001 - readiness probe fails closed without leaking errors
            return False

    async def prune_expired(self, batch_size: int = 500) -> PruneResult:
        self._check_not_closing()
        bs = validate_positive_int("batch_size", batch_size)
        return await self._on_worker(
            lambda: self._run_in_tx_sync(lambda b: b.prune_expired_batch(int(self.clock()), bs))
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
        self._check_not_closing()
        be = validate_nonneg_int("max_bundle_epoch", max_bundle_epoch)
        re_ = validate_nonneg_int("max_revocation_epoch", max_revocation_epoch)
        ts = validate_nonneg_int("now_utc", now_utc)
        await self._on_worker(
            lambda: self._run_in_tx_sync(lambda b: b.set_epoch_watermarks(be, re_, ts))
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
        self._check_not_closing(entry_id, trace_id)
        validate_no_nul("session_id", snapshot.session_id)
        await self._pre_admission_migrated_gen1_guard(now_utc)

        def op() -> CommitResult:
            self._check_not_closing(entry_id, trace_id)
            self._ensure_conn_sync()
            self._enforce_new_call_pressure_sync(
                now_utc=now_utc,
                entry_id=entry_id,
                trace_id=trace_id,
                recover_session_id=snapshot.session_id,
                entry_signer=entry_signer,
                zone_to_coi=zone_to_coi,
            )
            with self._state_lock:
                cur_worker = self.worker_instance_id
            res = self._run_in_tx_sync(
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
                    worker_instance_id=cur_worker,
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
            self._on_commit_disk_check_sync(now_utc)
            self._maybe_auto_rotate_post_commit_sync(now_utc)
            return res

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
        extra_parent_hashes: list[str] | None = None,
        witnessed_peer: dict[str, str] | None = None,
        receipt_finalizer: Callable[[str, str, str, str, str | None, bool], str | None]
        | None = None,
        trace_id: str = "",
    ) -> CommitResult:
        self._check_not_closing(outcome_entry_id, trace_id)
        validate_no_nul("session_id", session_id)

        def op() -> CommitResult:
            self._check_not_closing(outcome_entry_id, trace_id)
            self._ensure_conn_sync()
            self._enforce_drain_call_pressure_sync(
                now_utc=now_utc,
                entry_id=outcome_entry_id,
                trace_id=trace_id,
            )
            res = self._run_in_tx_sync(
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
            self._on_commit_disk_check_sync(now_utc)
            self._maybe_auto_rotate_post_commit_sync(now_utc)
            return res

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
        self._check_not_closing(entry_id, trace_id)
        validate_no_nul("session_id", snapshot.session_id)
        if action_kind != "ResultReturn":
            await self._pre_admission_migrated_gen1_guard(now_utc)

        def op() -> tuple[CommitResult, StoredSessionState, str | None]:
            self._check_not_closing(entry_id, trace_id)
            self._ensure_conn_sync()
            if action_kind == "ResultReturn":
                self._enforce_drain_call_pressure_sync(
                    now_utc=now_utc,
                    entry_id=entry_id,
                    trace_id=trace_id,
                )
            else:
                self._enforce_new_call_pressure_sync(
                    now_utc=now_utc,
                    entry_id=entry_id,
                    trace_id=trace_id,
                    recover_session_id=snapshot.session_id,
                    entry_signer=entry_signer,
                    zone_to_coi=zone_to_coi,
                )
            res = self._run_in_tx_sync(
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
            self._on_commit_disk_check_sync(now_utc)
            self._maybe_auto_rotate_post_commit_sync(now_utc)
            return res

        return await self._on_worker(op)

    async def append_entry(self, record: LedgerRecord) -> None:
        tr = record.trace_id or ""
        self._check_not_closing(record.entry_id, tr)
        validate_no_nul("session_id", record.session_id)
        await self._pre_admission_migrated_gen1_guard(record.created_at_utc)

        def op() -> None:
            self._check_not_closing(record.entry_id, tr)
            self._ensure_conn_sync()
            self._enforce_new_call_pressure_sync(
                now_utc=record.created_at_utc,
                entry_id=record.entry_id,
                trace_id=tr,
            )
            self._run_in_tx_sync(lambda b: b.append_ledger(record))
            self._on_commit_disk_check_sync(record.created_at_utc)
            self._maybe_auto_rotate_post_commit_sync(record.created_at_utc)

        await self._on_worker(op)

    async def read_session_entries(
        self,
        session_id: str,
        limit: int | None = None,
    ) -> list[LedgerRecord]:
        validate_no_nul("session_id", session_id)
        if limit is not None and limit <= 0:
            return []

        if self.rotation is None:

            def query(_b: _SqliteTxBackend, conn: sqlite3.Connection) -> list[LedgerRecord]:
                sql = (
                    "SELECT entry_id, session_id, seq, parent_hashes_json, event_kind, "
                    "denial_code, entry_sha256, jws_compact, created_at_utc, trace_id "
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
                        trace_id=_normalize_trace_id(r[9]),
                    )
                    for r in rows
                ]

            return await self._on_worker(lambda: self._run_readonly_sync(query))

        if self._conn is None or self._pending_cutover:
            await self._on_worker(self._ensure_conn_sync)

        def _read_multi_sync() -> list[LedgerRecord]:
            with internal_io_scope():
                with self._reader_cond:
                    candidate_gens = sorted(self._gen_readers.keys())

                by_seq: dict[int, LedgerRecord] = {}
                for gen in candidate_gens:
                    if not self._acquire_generation_reader(
                        gen,
                        allowed_states=("active", "seal_pending", "sealed_ro"),
                        wait_if_draining=True,
                        timeout_seconds=self._reader_drain_timeout_seconds,
                    ):
                        # Segment transitioned to "unlinking" or was already unlinked; skip it.
                        continue
                    seg_path = self._generation_db_path(gen)
                    try:
                        if not seg_path.is_file():
                            continue
                        uri = f"{seg_path.resolve().as_uri()}?mode=ro"
                        with contextlib.closing(sqlite3.connect(uri, uri=True)) as ro_conn:
                            ro_conn.execute("PRAGMA busy_timeout = 5000;")
                            sql = (
                                "SELECT entry_id, session_id, seq, parent_hashes_json, "
                                "event_kind, denial_code, entry_sha256, jws_compact, "
                                "created_at_utc, trace_id "
                                "FROM ledger_entries WHERE session_id = ? ORDER BY seq ASC"
                            )
                            params: tuple[Any, ...] = (session_id,)
                            if limit is not None:
                                rem = limit - len(by_seq)
                                if rem <= 0:
                                    break
                                sql += " LIMIT ?"
                                params = (session_id, rem)
                            rows = ro_conn.execute(sql, params).fetchall()
                        for r in rows:
                            seq_num = int(r[2])
                            by_seq[seq_num] = LedgerRecord(
                                entry_id=r[0],
                                session_id=r[1],
                                seq=seq_num,
                                parent_hashes=json.loads(r[3]),
                                event_kind=r[4],
                                denial_code=r[5],
                                entry_sha256=r[6],
                                jws_compact=r[7],
                                created_at_utc=int(r[8]),
                                trace_id=_normalize_trace_id(r[9]),
                            )
                    finally:
                        self._release_generation_reader(gen)

                    if limit is not None and len(by_seq) >= limit:
                        break

                ordered = [by_seq[k] for k in sorted(by_seq)]
                return ordered[:limit] if limit is not None else ordered

        return await asyncio.to_thread(_read_multi_sync)

    async def has_entry(self, session_id: str, entry_id: str) -> bool:
        validate_no_nul("session_id", session_id)
        validate_no_nul("entry_id", entry_id)

        if self.rotation is None:

            def query(_b: _SqliteTxBackend, conn: sqlite3.Connection) -> bool:
                row = conn.execute(
                    "SELECT 1 FROM ledger_entries WHERE session_id = ? AND entry_id = ? LIMIT 1",
                    (session_id, entry_id),
                ).fetchone()
                return row is not None

            return await self._on_worker(lambda: self._run_readonly_sync(query))

        if self._conn is None or self._pending_cutover:
            await self._on_worker(self._ensure_conn_sync)

        def _has_multi_sync() -> bool:
            with internal_io_scope():
                with self._reader_cond:
                    candidate_gens = sorted(self._gen_readers.keys(), reverse=True)
                for gen in candidate_gens:
                    if not self._acquire_generation_reader(
                        gen,
                        allowed_states=("active", "seal_pending", "sealed_ro"),
                        wait_if_draining=True,
                        timeout_seconds=self._reader_drain_timeout_seconds,
                    ):
                        continue
                    seg_path = self._generation_db_path(gen)
                    try:
                        if not seg_path.is_file():
                            continue
                        uri = f"{seg_path.resolve().as_uri()}?mode=ro"
                        with contextlib.closing(sqlite3.connect(uri, uri=True)) as ro_conn:
                            ro_conn.execute("PRAGMA busy_timeout = 5000;")
                            row = ro_conn.execute(
                                "SELECT 1 FROM ledger_entries "
                                "WHERE session_id = ? AND entry_id = ? LIMIT 1",
                                (session_id, entry_id),
                            ).fetchone()
                            if row is not None:
                                return True
                    finally:
                        self._release_generation_reader(gen)
                return False

        return await asyncio.to_thread(_has_multi_sync)

    # ------------------------------------------------------------------
    # Operational Helpers: rotate_now, acknowledge_archived, backup, health, close
    # ------------------------------------------------------------------

    async def rotate_now(self, *, now_utc: int | None = None) -> int:
        self._check_not_closing()
        ts = int(self.clock()) if now_utc is None else int(now_utc)
        return await self._on_worker(lambda: self._rotate_generation_sync(ts, forced=True))

    async def acknowledge_archived(self, generation: int, expected_sha256: str) -> bool:
        self._check_not_closing()
        if self._conn is None:
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                "",
                "",
                "SqliteCoalescedStore is not initialized",
            )
        if self.rotation is None:
            raise ValueError("acknowledge_archived requires rotation to be configured")
        if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
            raise ValueError(f"generation must be an integer >= 1, got {generation!r}")
        if not isinstance(expected_sha256, str) or not expected_sha256.strip():
            raise ValueError("expected_sha256 must be a non-empty hex digest")

        if self._pending_cutover:
            await self._on_worker(self._ensure_conn_sync)

        if generation >= self._active_generation:
            raise ValueError(
                f"cannot acknowledge active or future generation {generation} "
                f"(active_generation={self._active_generation})"
            )

        norm_expected = expected_sha256.strip().lower()
        if _SHA256_HEX_RE.fullmatch(norm_expected) is None:
            raise ValueError(
                f"expected_sha256 must be a 64-character hex digest, got {expected_sha256!r}"
            )

        def _ack_sync() -> bool:
            with internal_io_scope():
                seg_path = self._generation_db_path(generation)
                if not seg_path.is_file():
                    return False

                if not self._acquire_generation_reader(
                    generation,
                    allowed_states=("sealed_ro",),
                    wait_if_draining=True,
                    timeout_seconds=self._reader_drain_timeout_seconds,
                ):
                    return False

                released_for_unlink = False
                try:
                    if not seg_path.is_file():
                        return False
                    uri = f"{seg_path.resolve().as_uri()}?mode=ro"
                    with contextlib.closing(sqlite3.connect(uri, uri=True)) as ro_conn:
                        ro_conn.execute("PRAGMA busy_timeout = 5000;")
                        row = ro_conn.execute(
                            "SELECT seal_jws FROM segment_meta WHERE singleton_id = 1"
                        ).fetchone()
                    if row is None or row[0] is None:
                        raise ValueError(f"generation {generation} is unsealed (seal_jws is NULL)")
                    actual_sha = _sha256_file(seg_path)
                    if actual_sha != norm_expected:
                        raise ValueError(
                            f"SHA-256 mismatch for generation {generation}: "
                            f"expected {norm_expected!r}, got {actual_sha!r}"
                        )
                    released_for_unlink = True
                    unlink_state = self._begin_unlink_and_wait(
                        generation,
                        self._unlink_drain_timeout_seconds,
                        release_caller_ref=True,
                    )
                finally:
                    if not released_for_unlink:
                        self._release_generation_reader(generation)

                if unlink_state in ("absent", "not_sealed_ro"):
                    return False
                if unlink_state == "timeout":
                    err = f"timed out waiting for readers on generation {generation} before unlink"
                    self.record_archive_error_sync(err)
                    return False
                unlinked, _err = self._finish_unlink_sync(generation, seg_path)
                return unlinked

        return await asyncio.to_thread(_ack_sync)

    async def backup_live_state(
        self,
        dest_path: str | Path,
        *,
        pages_per_step: int = 128,
    ) -> dict[str, Any]:
        if (
            isinstance(pages_per_step, bool)
            or not isinstance(pages_per_step, int)
            or pages_per_step <= 0
        ):
            raise ValueError(f"pages_per_step must be a positive integer, got {pages_per_step!r}")
        if self._conn is None or self._closing:
            raise KestDeniedError(
                DenialCode.SESSION_STORE_UNAVAILABLE,
                "",
                "",
                "backup_live_state requires an initialized open SqliteCoalescedStore",
            )

        dest = Path(dest_path)
        dest_tmp = dest.parent / f"{dest.name}.tmp"

        def _cleanup_dest_tmp() -> None:
            with internal_io_scope():
                for suffix in ("", "-wal", "-shm", "-journal"):
                    Path(f"{dest_tmp}{suffix}").unlink(missing_ok=True)

        for attempt in range(2):
            if self._pending_cutover:
                try:
                    await self._on_worker(self._ensure_conn_sync)
                except BaseException as exc:
                    _cleanup_dest_tmp()
                    if isinstance(exc, KestDeniedError):
                        raise
                    raise KestDeniedError(
                        DenialCode.SESSION_STORE_UNAVAILABLE,
                        "",
                        "",
                        f"backup cutover failed: {exc}",
                    ) from exc

            def _backup_attempt_sync() -> tuple[
                Literal["ok", "sealed_mid_backup"],
                dict[str, Any] | None,
            ]:
                with internal_io_scope():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    pin_status, pinned_gen, pinned_db, pinned_store_id = (
                        self._acquire_active_backup_pin(self._reader_drain_timeout_seconds)
                    )
                    if pin_status == "need_cutover":
                        return ("sealed_mid_backup", None)

                    src_conn: sqlite3.Connection | None = None
                    dst_conn: sqlite3.Connection | None = None
                    try:
                        for suffix in ("", "-wal", "-shm", "-journal"):
                            Path(f"{dest_tmp}{suffix}").unlink(missing_ok=True)

                        src_uri = f"{pinned_db.resolve().as_uri()}?mode=ro"
                        src_conn = sqlite3.connect(src_uri, uri=True)
                        src_conn.execute("PRAGMA busy_timeout = 5000;")

                        dst_conn = sqlite3.connect(str(dest_tmp), isolation_level=None)
                        src_conn.backup(dst_conn, pages=pages_per_step)
                        src_conn.close()
                        src_conn = None

                        if self.rotation is not None and _has_table(dst_conn, "segment_meta"):
                            seal_row = dst_conn.execute(
                                "SELECT seal_jws FROM segment_meta WHERE singleton_id = 1"
                            ).fetchone()
                            if seal_row is not None and seal_row[0] is not None:
                                dst_conn.close()
                                dst_conn = None
                                for suffix in ("", "-wal", "-shm", "-journal"):
                                    Path(f"{dest_tmp}{suffix}").unlink(missing_ok=True)
                                return ("sealed_mid_backup", None)

                        now_snap = int(self.clock())
                        sess_row = dst_conn.execute(
                            "SELECT COUNT(*) FROM session_state WHERE expires_at_utc >= ?",
                            (now_snap,),
                        ).fetchone()
                        active_sessions = int(sess_row[0]) if sess_row is not None else 0

                        wm_row = dst_conn.execute(
                            "SELECT max_bundle_epoch, max_revocation_epoch "
                            "FROM epoch_watermarks WHERE singleton_id = 1"
                        ).fetchone()
                        max_be = int(wm_row[0]) if wm_row is not None else 0
                        max_re = int(wm_row[1]) if wm_row is not None else 0

                        del_row = dst_conn.execute("PRAGMA journal_mode = DELETE;").fetchone()
                        if del_row is None or str(del_row[0]).lower() != "delete":
                            raise KestDeniedError(
                                DenialCode.SESSION_STORE_UNAVAILABLE,
                                "",
                                "",
                                "failed switching backup to journal_mode=DELETE",
                            )
                        dst_conn.close()
                        dst_conn = None

                        _fsync_file_rdwr(dest_tmp)
                        sha256 = _sha256_file(dest_tmp)
                        size_bytes = _stat_size(dest_tmp)
                        os.replace(dest_tmp, dest)
                        _fsync_dir_if_posix(dest.parent)

                        if self.rotation is not None:
                            _write_json_atomic(
                                Path(f"{dest}.current.json"),
                                {
                                    "schema_version": "1.0",
                                    "active_generation": pinned_gen,
                                    "active_file": f"gen-{pinned_gen:06d}.db",
                                    "store_id": pinned_store_id,
                                    "sha256": sha256,
                                },
                            )

                        return (
                            "ok",
                            {
                                "sha256": sha256,
                                "generation": pinned_gen if self.rotation is not None else 1,
                                "store_id": pinned_store_id if self.rotation is not None else None,
                                "size_bytes": size_bytes,
                                "active_sessions": active_sessions,
                                "max_bundle_epoch": max_be,
                                "max_revocation_epoch": max_re,
                            },
                        )
                    except BaseException as exc:
                        if src_conn is not None:
                            with contextlib.suppress(sqlite3.Error):
                                src_conn.close()
                        if dst_conn is not None:
                            with contextlib.suppress(sqlite3.Error):
                                dst_conn.close()
                        for suffix in ("", "-wal", "-shm", "-journal"):
                            Path(f"{dest_tmp}{suffix}").unlink(missing_ok=True)
                        if isinstance(exc, KestDeniedError):
                            raise
                        raise KestDeniedError(
                            DenialCode.SESSION_STORE_UNAVAILABLE,
                            "",
                            "",
                            f"backup_live_state failed: {exc}",
                        ) from exc
                    finally:
                        self._release_generation_reader(pinned_gen)

            status, summary = await asyncio.to_thread(_backup_attempt_sync)
            if status == "ok" and summary is not None:
                return summary

            # Observed seal_jws IS NOT NULL mid-backup: complete pending cutover and retry once.
            if attempt == 0:
                try:
                    await self._on_worker(self._ensure_conn_sync)
                except BaseException as exc:
                    _cleanup_dest_tmp()
                    if isinstance(exc, KestDeniedError):
                        raise
                    raise KestDeniedError(
                        DenialCode.SESSION_STORE_UNAVAILABLE,
                        "",
                        "",
                        f"backup cutover failed after mid-backup seal: {exc}",
                    ) from exc

        _cleanup_dest_tmp()
        raise KestDeniedError(
            DenialCode.SESSION_STORE_UNAVAILABLE,
            "",
            "",
            "backup_live_state observed sealed generation across retry",
        )

    def health_status(self) -> dict[str, Any]:
        """Return synchronous, non-blocking 14-key operational snapshot (for /readyz)."""
        tailer = self._tailer
        if tailer is not None and hasattr(tailer, "health_snapshot"):
            t_lag, t_err, t_skip = tailer.health_snapshot()
        else:
            t_lag, t_err, t_skip = (0, None, 0)

        if self.rotation is None:
            with internal_io_scope():
                disk_bytes = _stat_db_and_sidecars(self.db_path) if self.db_path.exists() else 0
            return {
                "pressure_state": "ok",
                "disk_bytes": disk_bytes,
                "superseded_db_bytes": 0,
                "soft_max_disk_bytes": None,
                "max_disk_bytes": None,
                "active_generation": 1,
                "unarchived_segments": 0,
                "oldest_unarchived_age_seconds": 0.0,
                "last_archive_error": None,
                "last_rotation_error": None,
                "rotation_deferred_reason": None,
                "tailer_lag_entries": int(t_lag),
                "tailer_last_error": t_err,
                "tailer_skipped_segments": int(t_skip),
            }

        now_utc = int(self.clock())
        with self._state_lock:
            p_label = _PRESSURE_LABELS[self._cached_pressure_int]
            disk_bytes = self._cached_disk_bytes
            superseded = self._superseded_db_bytes
            unarchived_cnt = len(self._sealed_segment_bytes)
            oldest_age = (
                float(max(0, now_utc - min(self._sealed_at_utc.values())))
                if self._sealed_at_utc
                else 0.0
            )
            last_arch_err = self._last_archive_error
            last_rot_err = self._last_rotation_error
            deferred = self._rotation_deferred_reason
            active_gen = self._active_generation

        return {
            "pressure_state": p_label,
            "disk_bytes": disk_bytes,
            "superseded_db_bytes": superseded,
            "soft_max_disk_bytes": self.rotation.soft_max_disk_bytes,
            "max_disk_bytes": self.rotation.max_disk_bytes,
            "active_generation": active_gen,
            "unarchived_segments": unarchived_cnt,
            "oldest_unarchived_age_seconds": oldest_age,
            "last_archive_error": last_arch_err,
            "last_rotation_error": last_rot_err,
            "rotation_deferred_reason": deferred,
            "tailer_lag_entries": int(t_lag),
            "tailer_last_error": t_err,
            "tailer_skipped_segments": int(t_skip),
        }

    async def close(self, timeout_seconds: float = 10.0) -> None:
        if self._closed:
            return
        self._closing = True
        with self._reader_cond:
            self._reader_cond.notify_all()

        def _close_sync() -> None:
            if self._conn is not None:
                with internal_io_scope():
                    with contextlib.suppress(sqlite3.Error):
                        mode_row = self._conn.execute("PRAGMA journal_mode;").fetchone()
                        if mode_row is not None and str(mode_row[0]).lower() == "wal":
                            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                    self._conn.close()
                self._conn = None

        executor_shutdown = False
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        try:
            # 1. Stop & drain background asyncio.Tasks BEFORE acquiring self._async_lock
            if self._post_wire_task is not None and not self._post_wire_task.done():
                rem = max(0.0, deadline - time.monotonic())
                try:
                    await asyncio.wait_for(self._post_wire_task, timeout=rem)
                except TimeoutError:
                    self._post_wire_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await self._post_wire_task
            self._post_wire_task = None

            if self._archive_worker is not None:
                rem = max(0.0, deadline - time.monotonic())
                await self._archive_worker.stop(timeout_seconds=rem)
                self._archive_worker = None

            if self._tailer is not None:
                stop_fn = getattr(self._tailer, "stop", None)
                if callable(stop_fn):
                    rem = max(0.0, deadline - time.monotonic())
                    await stop_fn(rem)

            # 2. Acquire self._async_lock to checkpoint active WAL and close self._conn / executor
            await self._on_worker(_close_sync)
            self._executor.shutdown(wait=True)
            executor_shutdown = True
        finally:
            # 3. Unconditionally close owned HTTP client (Phase B), ensure conn/executor closed,
            #    and release .kest.lock last so no SQLite handle outlives directory ownership.
            sink = self._log_sink
            if sink is not None and getattr(sink, "_owns_client", False):
                aclose_fn = getattr(sink, "aclose", None)
                if callable(aclose_fn):
                    with contextlib.suppress(Exception):
                        await aclose_fn()

            if self._conn is not None or not executor_shutdown:
                with contextlib.suppress(BaseException):
                    if self._conn is not None:
                        self._executor.submit(_close_sync).result(timeout=5.0)
                with contextlib.suppress(BaseException):
                    self._executor.shutdown(wait=True)

            if self._dir_lock is not None:
                self._dir_lock.close()
                self._dir_lock = None
            self._closed = True


__all__ = ["SCHEMA_SQL", "SqliteCoalescedStore", "genesis_tip_hash"]
