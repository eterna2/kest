from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from kest_kernel import DenialCode
from kest_runtime import (
    KestDeniedError,
    PostgresCoalescedStore,
    PruneResult,
    SqliteCoalescedStore,
)
from kest_runtime.stores._engine import NeedRetryEvalError, genesis_tip_hash
from kest_runtime.stores._postgres_schema import (
    POSTGRES_SCHEMA_VERSION,
    render_postgres_schema_sql,
)
from kest_runtime.stores.base import LedgerRecord, LedgerSignInput, SessionSnapshotData
from kest_runtime.stores.memory import InMemoryCoalescedStore

from tests.test_postgres_store import _FakeConn, _FakePool, _InMemoryPgBackend


def _dummy_signer(inp: LedgerSignInput) -> str:
    payload = {
        "schema_version": "2.0",
        "kid": "k1",
        "issuer_id": "parity-svc",
        "entry_id": inp.entry_id,
        "session_id": inp.session_id,
        "scope_id": inp.scope_id,
        "seq": inp.seq,
        "parent_hashes": inp.parent_hashes,
        "event_kind": inp.event_kind,
        "action_kind": inp.action_kind,
        "denial_code": inp.denial_code,
        "created_at_utc": inp.created_at_utc,
    }
    raw = json.dumps(payload, sort_keys=True).encode("utf-8")
    import base64

    hdr = base64.urlsafe_b64encode(b'{"alg":"EdDSA","kid":"k1"}').rstrip(b"=").decode("ascii")
    bdy = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    sig = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode("ascii")
    return f"{hdr}.{bdy}.{sig}"


def _make_snapshot(
    session_id: str,
    *,
    scope_taints: dict[str, dict[str, int]] | None = None,
    coi_locks: dict[str, str] | None = None,
    observed_zones: list[str] | None = None,
) -> SessionSnapshotData:
    return SessionSnapshotData(
        local_agent_id="agent-a",
        session_id=session_id,
        scope_id="root",
        tip_hash=genesis_tip_hash(session_id),
        state_version=0,
        pinned_manifest_digest="m" * 64,
        pinned_policy_digest="p" * 64,
        pinned_bundle_epoch=1,
        is_locked=False,
        scope_taints=scope_taints or {},
        scope_parents={"root": None},
        scope_limits={},
        coi_locks=coi_locks or {},
        observed_zones=observed_zones or [],
    )


class _ParityPgBackend(_InMemoryPgBackend):
    """Extends _InMemoryPgBackend with DELETE FROM consumed_jtis and tx snapshots."""

    def snapshot(self) -> tuple[Any, ...]:
        return (
            copy.deepcopy(self.sessions),
            copy.deepcopy(self.inflight),
            copy.deepcopy(self.epochs),
            copy.deepcopy(self.pruned_wm),
            copy.deepcopy(self.tombstones),
            copy.deepcopy(self.handoffs),
            copy.deepcopy(self.jtis),
            copy.deepcopy(self.ledger),
        )

    def restore(self, snap: tuple[Any, ...]) -> None:
        (
            self.sessions,
            self.inflight,
            self.epochs,
            self.pruned_wm,
            self.tombstones,
            self.handoffs,
            self.jtis,
            self.ledger,
        ) = snap

    def handle(self, q: str, params: tuple[Any, ...] | None) -> Any:
        p = params or ()
        if "DELETE FROM" in q and "consumed_jtis" in q and "WITH doomed" not in q:
            key = (p[0], p[1], p[2])
            existing = self.jtis.get(key)
            if existing is not None and existing == (p[3], p[4]):
                del self.jtis[key]
            return []
        if "SELECT 1 FROM" in q and "ledger_entries" in q and "entry_id = %s" in q:
            found = any(r[2] == p[0] and r[4] == p[1] and r[1] == p[2] for r in self.ledger)
            return [(1,)] if found else []
        return super().handle(q, params)


class _TxFakeConn(_FakeConn):
    def __init__(self, db: _ParityPgBackend) -> None:
        super().__init__(db.handle)
        self._db = db

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[None]:
        saved = self._db.snapshot()
        try:
            yield
        except BaseException:
            self._db.restore(saved)
            raise


class _TxFakePool(_FakePool):
    def __init__(self, db: _ParityPgBackend) -> None:
        super().__init__(db.handle)
        self._db = db

    @asynccontextmanager
    async def connection(self) -> AsyncIterator[_FakeConn]:
        yield _TxFakeConn(self._db)


async def _make_pg_store(
    now_utc: int = 1_700_000_000,
) -> tuple[PostgresCoalescedStore, _ParityPgBackend]:
    db = _ParityPgBackend(now_utc=now_utc)
    store = PostgresCoalescedStore(
        _TxFakePool(db),  # type: ignore[arg-type]
        agent_id="agent-a",
        worker_instance_id="w-parity",
        session_ttl_seconds=100,
        lease_ttl_seconds=10,
        custom_tombstone_ttl_seconds=500,
        opportunistic_prune_cooldown_seconds=None,
    )
    await store.initialize()
    return store, db


def test_identity_and_ttl_validation_parity(tmp_path: Path) -> None:
    dummy_pool: Any = _FakePool(lambda _q, _p: [])

    # Both backends must reject empty, whitespace, NUL, and >256 UTF-8 byte identities
    for bad in ("", "   ", "bad\x00id", "a" * 257, "é" * 129):
        with pytest.raises(ValueError, match="agent_id"):
            SqliteCoalescedStore(tmp_path / "s.db", agent_id=bad)
        with pytest.raises(ValueError, match="worker_instance_id"):
            SqliteCoalescedStore(tmp_path / "s.db", worker_instance_id=bad)
        with pytest.raises(ValueError, match="agent_id"):
            PostgresCoalescedStore(dummy_pool, agent_id=bad)
        with pytest.raises(ValueError, match="worker_instance_id"):
            PostgresCoalescedStore(dummy_pool, worker_instance_id=bad)

    # configure_identity validates worker_instance_id even when constructor supplied it
    sq = SqliteCoalescedStore(tmp_path / "sq.db", worker_instance_id="explicit-w")
    pg = PostgresCoalescedStore(dummy_pool, worker_instance_id="explicit-w")
    try:
        for bad in ("", "   ", "bad\x00id", "a" * 257, "é" * 129):
            with pytest.raises(ValueError, match="worker_instance_id"):
                sq.configure_identity("agent-a", worker_instance_id=bad)
            with pytest.raises(ValueError, match="worker_instance_id"):
                pg.configure_identity("agent-a", worker_instance_id=bad)
    finally:
        sq._executor.shutdown(wait=True)

    # SqliteCoalescedStore rejects non-positive / bool TTLs and row caps (matches Postgres)
    for kw in (
        {"session_ttl_seconds": 0},
        {"session_ttl_seconds": -5},
        {"session_ttl_seconds": True},
        {"lease_ttl_seconds": 0},
        {"lease_ttl_seconds": False},
        {"custom_tombstone_ttl_seconds": 0},
        {"max_unpersisted_handoff_heads": 0},
        {"max_tombstone_rows": -1},
    ):
        with pytest.raises(ValueError):
            SqliteCoalescedStore(tmp_path / "bad.db", **kw)


@pytest.mark.asyncio
async def test_session_id_nul_rejected_on_sqlite_and_postgres(tmp_path: Path) -> None:
    sq = SqliteCoalescedStore(tmp_path / "nul.db", agent_id="agent-a")
    pg, _ = await _make_pg_store()
    await sq.initialize()
    try:
        for store in (sq, pg):
            with pytest.raises(ValueError, match="session_id"):
                await store.get_snapshot("bad\x00sid", "root", 1_700_000_000)
            with pytest.raises(ValueError, match="session_id"):
                await store.read_session_entries("bad\x00sid")
            with pytest.raises(ValueError, match="session_id"):
                await store.append_entry(
                    LedgerRecord(
                        entry_id="ent-nul",
                        session_id="bad\x00sid",
                        seq=0,
                        parent_hashes=[],
                        event_kind="DENY",
                        denial_code="CEDAR_DEFAULT_DENY",
                        entry_sha256="a" * 64,
                        jws_compact="h.b.s",
                        created_at_utc=1_700_000_000,
                    )
                )
    finally:
        await sq.close(timeout_seconds=5.0)
        await pg.close(timeout_seconds=5.0)


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["memory", "sqlite", "postgres"])
async def test_approval_jti_precedence_and_non_burn_parity(tmp_path: Path, backend: str) -> None:
    now = 1_700_000_000
    pg_db: _ParityPgBackend | None = None
    if backend == "memory":
        store: Any = InMemoryCoalescedStore(session_ttl_seconds=100, lease_ttl_seconds=10)
    elif backend == "sqlite":
        store = SqliteCoalescedStore(
            tmp_path / "appr.db", agent_id="agent-a", session_ttl_seconds=100, lease_ttl_seconds=10
        )
        await store.initialize()
    else:
        store, pg_db = await _make_pg_store(now_utc=now)

    try:
        sid = f"sess-{now}-{uuid.uuid4().hex}"
        zone_to_coi = {"Client_A": "clients", "Client_B": "clients"}

        # Seed session with Client_A observed so Client_B triggers CHINESE_WALL_CONFLICT
        snap0 = _make_snapshot(sid)
        eff_allow_a: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json=json.dumps({"added_observed_zones": ["Client_A"]}),
            matched_cedar_rule_ids=["allow-a"],
            intent_draft_json=json.dumps({"zone_id": "Client_A"}),
            consumed_approval_jti=None,
            consumed_pop_jti=None,
        )
        await store.commit_precall_reservation(
            snap0,
            eff_allow_a,
            _dummy_signer,
            now,
            entry_id="ent-seed-a",
            scope_id="root",
            tool_id="crm_a",
            payload_sha256="1" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi=zone_to_coi,
        )
        snap = await store.get_snapshot(sid, "root", now)
        assert snap is not None

        # 1. Valid fresh approval_jti encountering CHINESE_WALL_CONFLICT must NOT be burned!
        eff_coi_fresh: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json=json.dumps({"added_coi_locks": {"clients": "Client_B"}}),
            matched_cedar_rule_ids=["allow-b"],
            intent_draft_json=json.dumps({"zone_id": "Client_B"}),
            consumed_approval_jti=("jti-fresh-1", now + 300),
            consumed_pop_jti=None,
        )
        r_coi = await store.commit_precall_reservation(
            snap,
            eff_coi_fresh,
            _dummy_signer,
            now,
            entry_id="ent-coi-fresh",
            scope_id="root",
            tool_id="crm_b",
            payload_sha256="2" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi=zone_to_coi,
        )
        assert r_coi.denial_code == DenialCode.CHINESE_WALL_CONFLICT.value

        # Re-use jti-fresh-1 on a non-conflicting call -> MUST succeed (not burned above!)
        eff_ok: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json="{}",
            matched_cedar_rule_ids=["allow-ok"],
            intent_draft_json="{}",
            consumed_approval_jti=("jti-fresh-1", now + 300),
            consumed_pop_jti=None,
        )
        r_ok = await store.commit_precall_reservation(
            snap,
            eff_ok,
            _dummy_signer,
            now,
            entry_id="ent-ok-reuse",
            scope_id="root",
            tool_id="send_ext",
            payload_sha256="3" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi=zone_to_coi,
        )
        assert r_ok.decision == "Allow"

        # 2. Already-consumed jti-fresh-1 with CHINESE_WALL_CONFLICT -> APPROVAL_REPLAYED wins!
        r_rep_vs_coi = await store.commit_precall_reservation(
            snap,
            eff_coi_fresh,
            _dummy_signer,
            now,
            entry_id="ent-rep-coi",
            scope_id="root",
            tool_id="crm_b",
            payload_sha256="4" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi=zone_to_coi,
        )
        assert r_rep_vs_coi.denial_code == DenialCode.APPROVAL_REPLAYED.value

        # 3. Already-consumed jti-fresh-1 with taint growth -> APPROVAL_REPLAYED beats NeedRetryEvalError!
        eff_taint: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json=json.dumps({"added_scope_taints": {"root": ["untrusted"]}}),
            matched_cedar_rule_ids=["allow-t"],
            intent_draft_json="{}",
            consumed_approval_jti=None,
            consumed_pop_jti=None,
        )
        await store.commit_precall_reservation(
            snap,
            eff_taint,
            _dummy_signer,
            now,
            entry_id="ent-add-taint",
            scope_id="root",
            tool_id="read_web",
            payload_sha256="5" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi=zone_to_coi,
        )
        r_rep_vs_retry = await store.commit_precall_reservation(
            snap,
            eff_ok,
            _dummy_signer,
            now,
            entry_id="ent-rep-retry",
            scope_id="root",
            tool_id="send_ext",
            payload_sha256="6" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=True,
            zone_to_coi=zone_to_coi,
        )
        assert r_rep_vs_retry.denial_code == DenialCode.APPROVAL_REPLAYED.value

        # 4. Fresh jti-fresh-2 with taint growth -> NeedRetryEvalError raised and jti NOT burned!
        eff_fresh2: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json="{}",
            matched_cedar_rule_ids=["allow-ok"],
            intent_draft_json="{}",
            consumed_approval_jti=("jti-fresh-2", now + 300),
            consumed_pop_jti=None,
        )
        with pytest.raises(NeedRetryEvalError):
            await store.commit_precall_reservation(
                snap,
                eff_fresh2,
                _dummy_signer,
                now,
                entry_id="ent-retry-fresh",
                scope_id="root",
                tool_id="send_ext",
                payload_sha256="7" * 64,
                bundle_epoch=1,
                revocation_epoch=1,
                manifest_digest="m" * 64,
                enforcement_mode="enforce",
                egress_or_mutation=True,
                zone_to_coi=zone_to_coi,
            )
        if pg_db is not None:
            assert ("agent-a", "approval", "jti-fresh-2") not in pg_db.jtis
        snap_after = await store.get_snapshot(sid, "root", now)
        assert snap_after is not None
        assert "jti-fresh-2" not in snap_after.consumed_approval_jtis
    finally:
        await store.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["memory", "sqlite", "postgres"])
async def test_pop_jti_not_burned_on_manifest_ceiling_exceeded(
    tmp_path: Path, backend: str
) -> None:
    now = 1_700_000_000
    if backend == "memory":
        store: Any = InMemoryCoalescedStore(session_ttl_seconds=100, lease_ttl_seconds=10)
    elif backend == "sqlite":
        store = SqliteCoalescedStore(
            tmp_path / "pop.db", agent_id="agent-a", session_ttl_seconds=100, lease_ttl_seconds=10
        )
        await store.initialize()
    else:
        store, _ = await _make_pg_store(now_utc=now)

    try:
        sid = f"sess-{now}-{uuid.uuid4().hex}"
        snap = _make_snapshot(sid)
        eff_pop: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json="{}",
            matched_cedar_rule_ids=["allow-h"],
            intent_draft_json="{}",
            consumed_approval_jti=None,
            consumed_pop_jti=("pop-jti-1", now + 300),
        )
        r_big, _, _ = await store.commit_handoff_or_return(
            snap,
            eff_pop,
            _dummy_signer,
            now,
            entry_id="ent-h-big",
            scope_id="root",
            action_kind="HandoffOut",
            payload_sha256="1" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            zone_to_coi={},
            lineage_finalizer=lambda _tip, _v, _t, _c: "x" * 2049,
        )
        assert r_big.denial_code == DenialCode.MANIFEST_CEILING_EXCEEDED.value

        # pop-jti-1 must NOT have been burned by MANIFEST_CEILING_EXCEEDED
        snap2 = await store.get_snapshot(sid, "root", now)
        assert snap2 is not None
        assert "pop-jti-1" not in snap2.consumed_pop_jtis

        # Retrying with a valid-sized lineage succeeds and consumes pop-jti-1
        r_ok, _, lin = await store.commit_handoff_or_return(
            snap2,
            eff_pop,
            _dummy_signer,
            now,
            entry_id="ent-h-ok",
            scope_id="root",
            action_kind="HandoffOut",
            payload_sha256="2" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            zone_to_coi={},
            lineage_finalizer=lambda _tip, _v, _t, _c: "ok-lineage",
        )
        assert r_ok.decision == "Allow" and lin == "ok-lineage"

        # Now already-consumed pop-jti-1 beats MANIFEST_CEILING_EXCEEDED -> TOKEN_ROLLBACK_DETECTED
        r_rep, _, _ = await store.commit_handoff_or_return(
            snap2,
            eff_pop,
            _dummy_signer,
            now,
            entry_id="ent-h-rep",
            scope_id="root",
            action_kind="HandoffOut",
            payload_sha256="3" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            zone_to_coi={},
            lineage_finalizer=lambda _tip, _v, _t, _c: "x" * 2049,
        )
        assert r_rep.denial_code == DenialCode.TOKEN_ROLLBACK_DETECTED.value
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_postgres_root_hash_fallback_and_trace_normalization() -> None:
    now = 1_700_000_000
    store, db = await _make_pg_store(now_utc=now)
    try:
        sid = f"sess-{now}-{uuid.uuid4().hex}"
        snap0 = _make_snapshot(sid)
        eff_allow: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json="{}",
            matched_cedar_rule_ids=["r1"],
            intent_draft_json="{}",
            consumed_approval_jti=None,
            consumed_pop_jti=None,
        )
        r0 = await store.commit_precall_reservation(
            snap0,
            eff_allow,
            _dummy_signer,
            now,
            entry_id="ent-rh-0",
            scope_id="root",
            tool_id="read_pub",
            payload_sha256="0" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi={},
        )

        # Simulate NULL root_hash in session_state for existing session (seq > 0)
        row = list(db.sessions[("agent-a", sid)])
        row[17] = None
        db.sessions[("agent-a", sid)] = tuple(row)

        # Cold-path fallback recovers root_hash from ledger_entries seq=0
        r_post = await store.commit_post_response(
            sid,
            "root",
            "ent-rh-0",
            "ent-rh-1",
            "read_pub",
            "ToolCall",
            eff_allow,
            _dummy_signer,
            now,
            payload_sha256="1" * 64,
            bundle_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            zone_to_coi={},
        )
        assert r_post.root_hash == r0.root_hash

        # Trace ID of all zeros stored externally normalizes to None on read
        db.ledger.append(
            (
                now,
                "ent-zero-trace",
                "agent-a",
                "w-ext",
                sid,
                99,
                "[]",
                "DENY",
                "CEDAR_DEFAULT_DENY",
                "a" * 64,
                "h.b.s",
                "0" * 32,
            )
        )
        entries = await store.read_session_entries(sid)
        zero_rec = next(e for e in entries if e.entry_id == "ent-zero-trace")
        assert zero_rec.trace_id is None
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_postgres_append_entry_does_not_retry_23505() -> None:
    attempts = 0

    class _DupErr(psycopg.IntegrityError):
        sqlstate = "23505"

    def _handler(q: str, _p: tuple[Any, ...] | None) -> Any:
        nonlocal attempts
        if "server_version_num" in q:
            return [(170000, POSTGRES_SCHEMA_VERSION)]
        if "INSERT INTO" in q and "ledger_entries" in q:
            attempts += 1
            return _DupErr("duplicate key value violates unique constraint")
        return []

    store = PostgresCoalescedStore(
        _FakePool(_handler),  # type: ignore[arg-type]
        agent_id="agent-a",
        max_retries=3,
        base_delay_seconds=0.01,
        max_delay_seconds=0.02,
    )
    await store.initialize()
    try:
        with pytest.raises(KestDeniedError) as exc:
            await store.append_entry(
                LedgerRecord(
                    entry_id="ent-dup",
                    session_id="sess-dup",
                    seq=0,
                    parent_hashes=[],
                    event_kind="DENY",
                    denial_code="CEDAR_DEFAULT_DENY",
                    entry_sha256="a" * 64,
                    jws_compact="h.b.s",
                    created_at_utc=1_700_000_000,
                )
            )
        assert exc.value.code == DenialCode.LEDGER_WRITE_FAILED
        assert attempts == 1
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_sqlite_operational_parity_readiness_prune_tombstone_and_checks(
    tmp_path: Path,
) -> None:
    now = [1_700_000_000]
    db_path = tmp_path / "ops.db"
    store = SqliteCoalescedStore(
        db_path,
        agent_id="agent-a",
        session_ttl_seconds=100,
        lease_ttl_seconds=10,
        custom_tombstone_ttl_seconds=500,
        clock=lambda: now[0],
    )
    assert await store.check_readiness() is False
    assert not db_path.exists()
    await store.initialize()
    assert await store.check_readiness() is True

    # Tombstone monotonicity: never shorten expires_at_utc, and preserve sealed_at_utc on shorter upsert
    def _tomb_test() -> tuple[tuple[int, int], tuple[int, int]]:
        conn = store._ensure_conn_sync()
        b = store._make_tx_backend(conn)
        conn.execute("BEGIN IMMEDIATE")
        b.insert_session_tombstone("t-mono", now[0], now[0] + 900)
        b.insert_session_tombstone("t-mono", now[0] + 10, now[0] + 100)
        conn.execute("COMMIT")
        row1 = conn.execute(
            "SELECT sealed_at_utc, expires_at_utc FROM session_tombstones WHERE session_id = 't-mono'"
        ).fetchone()
        conn.execute("BEGIN IMMEDIATE")
        b.insert_session_tombstone("t-mono", now[0] + 20, now[0] + 1200)
        conn.execute("COMMIT")
        row2 = conn.execute(
            "SELECT sealed_at_utc, expires_at_utc FROM session_tombstones WHERE session_id = 't-mono'"
        ).fetchone()
        return (int(row1[0]), int(row1[1])), (int(row2[0]), int(row2[1]))

    t1, t2 = await store._on_worker(_tomb_test)
    assert t1 == (now[0], now[0] + 900)
    assert t2 == (now[0] + 20, now[0] + 1200)

    # Non-negative CHECK constraints reject negative seq / state_version / epochs on fresh DB
    def _check_constraints() -> None:
        conn = store._ensure_conn_sync()
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO ledger_entries ("
                "entry_id, session_id, seq, parent_hashes_json, event_kind, "
                "denial_code, entry_sha256, jws_compact, created_at_utc, trace_id"
                ") VALUES ('e-neg', 's-neg', -1, '[]', 'DENY', NULL, 'aa', 'h.b.s', 1, NULL)"
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("UPDATE epoch_watermarks SET max_bundle_epoch = -1 WHERE singleton_id = 1")

    await store._on_worker(_check_constraints)

    # Explicit bounded prune_expired() parity (tiered TTL, watermark guard, has_more)
    gen_old = f"sess-{now[0] - 50:010d}-{'a' * 32}"
    gen_fut = f"sess-{now[0] + 200:010d}-{'b' * 32}"
    custom_old = "custom-expired-1"
    eff_allow: Any = SimpleNamespace(
        decision="Allow",
        denial_code=None,
        state_mutations_json="{}",
        matched_cedar_rule_ids=["r1"],
        intent_draft_json="{}",
        consumed_approval_jti=None,
        consumed_pop_jti=None,
    )
    for sid in (gen_old, gen_fut, custom_old):
        await store.commit_precall_reservation(
            _make_snapshot(sid),
            eff_allow,
            _dummy_signer,
            now[0],
            entry_id=f"ent-{sid[:12]}",
            scope_id="root",
            tool_id="read_pub",
            payload_sha256="1" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi={},
        )
        await store.commit_post_response(
            sid,
            "root",
            f"ent-{sid[:12]}",
            f"out-{sid[:12]}",
            "read_pub",
            "ToolCall",
            eff_allow,
            _dummy_signer,
            now[0],
            payload_sha256="2" * 64,
            bundle_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            zone_to_coi={},
        )

    now[0] += 150
    res1 = await store.prune_expired(batch_size=2)
    assert isinstance(res1, PruneResult)
    assert res1.sessions_pruned == 2
    assert res1.has_more is True

    res2 = await store.prune_expired(batch_size=2)
    assert res2.sessions_pruned == 1
    assert res2.has_more is False

    # Future-skewed generated session MUST NOT poison max_pruned_created_utc
    wm = await store._on_worker(
        lambda: int(
            store._ensure_conn_sync()
            .execute("SELECT max_pruned_created_utc FROM epoch_watermarks WHERE singleton_id = 1")
            .fetchone()[0]
        )
    )
    assert wm == 1_700_000_000 - 50
    tomb_rows = await store._on_worker(
        lambda: dict(
            store._ensure_conn_sync()
            .execute("SELECT session_id, expires_at_utc FROM session_tombstones")
            .fetchall()
        )
    )
    assert tomb_rows[gen_old] == now[0] + 2 * 100
    assert tomb_rows[custom_old] == now[0] + 500

    # Readonly multi-query snapshot uses BEGIN DEFERRED
    async def _check_ro_tx() -> bool:
        return await store._on_worker(
            lambda: store._run_readonly_sync(lambda _b, c: bool(c.in_transaction))
        )

    assert await _check_ro_tx() is True

    await store.close(timeout_seconds=5.0)
    assert await store.check_readiness() is False


def test_postgres_ddl_includes_append_only_triggers() -> None:
    for partitioned in (False, True):
        ddl = render_postgres_schema_sql("kest", partitioned=partitioned)
        fn_marker = "CREATE OR REPLACE FUNCTION kest.ledger_entries_append_only_fn()"
        tbl_marker = "CREATE TABLE IF NOT EXISTS kest.ledger_entries ("
        assert fn_marker in ddl
        assert ddl.index(fn_marker) < ddl.index(tbl_marker)
        assert "SECURITY INVOKER" in ddl
        assert "SET search_path" not in ddl
        assert "ledger_entries is append-only" in ddl
        assert "CREATE OR REPLACE TRIGGER ledger_entries_no_update_or_delete" in ddl
        assert "BEFORE UPDATE OR DELETE ON kest.ledger_entries" in ddl
        assert "CREATE OR REPLACE TRIGGER ledger_entries_no_truncate" in ddl
        assert "BEFORE TRUNCATE ON kest.ledger_entries" in ddl
        assert "REVOKE UPDATE, DELETE, TRUNCATE ON kest.ledger_entries" in ddl
        assert (
            "ALTER DEFAULT PRIVILEGES IN SCHEMA kest GRANT SELECT ON TABLES TO kest_verifier_role;"
            in ddl
        )
        if partitioned:
            assert "CREATE OR REPLACE TRIGGER ledger_entries_default_no_truncate" in ddl
            assert "BEFORE TRUNCATE ON kest.ledger_entries_default" in ddl


@pytest.mark.asyncio
async def test_live_pg_append_only_triggers_partition_detach_and_jti_parity() -> None:
    import os

    admin_dsn = os.environ.get("KEST_TEST_PG_ADMIN_DSN")
    runtime_dsn = os.environ.get("KEST_TEST_PG_DSN")
    if not admin_dsn or not runtime_dsn:
        if os.environ.get("KEST_CI_REQUIRE_PG") == "1":
            pytest.fail("KEST_TEST_PG_ADMIN_DSN and KEST_TEST_PG_DSN required")
        pytest.skip("PostgreSQL test DSNs not configured")

    from psycopg import sql as pg_sql

    schema = f"kest_par_{uuid.uuid4().hex[:8]}"
    s_id = pg_sql.Identifier(schema)
    t_ledger = pg_sql.SQL("{}.{}").format(s_id, pg_sql.Identifier("ledger_entries"))
    t_default = pg_sql.SQL("{}.{}").format(s_id, pg_sql.Identifier("ledger_entries_default"))
    t_p1 = pg_sql.SQL("{}.{}").format(s_id, pg_sql.Identifier("ledger_entries_p1"))
    t_tomb = pg_sql.SQL("{}.{}").format(s_id, pg_sql.Identifier("session_tombstones"))
    t_fn = pg_sql.SQL("{}.{}").format(s_id, pg_sql.Identifier("ledger_entries_append_only_fn"))
    t_ver = pg_sql.SQL("{}.{}").format(s_id, pg_sql.Identifier("kest_schema_version"))
    mut_tables = pg_sql.SQL(", ").join(
        pg_sql.SQL("{}.{}").format(s_id, pg_sql.Identifier(name))
        for name in (
            "session_state",
            "unpersisted_handoff_heads",
            "consumed_jtis",
            "epoch_watermarks",
            "pruned_watermarks",
            "inflight_intents",
            "session_tombstones",
        )
    )
    async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as conn:
        ddl = render_postgres_schema_sql(schema, partitioned=True)
        # Apply twice to verify CREATE OR REPLACE FUNCTION/TRIGGER idempotency on PG 14+
        await conn.execute(ddl)
        await conn.execute(ddl)
        await conn.execute(
            pg_sql.SQL(
                "CREATE TABLE {} PARTITION OF {} FOR VALUES FROM (1700000000) TO (1700010000)"
            ).format(t_p1, t_ledger)
        )
        await conn.execute(
            pg_sql.SQL(
                "CREATE OR REPLACE TRIGGER ledger_entries_p1_no_truncate "
                "BEFORE TRUNCATE ON {} FOR EACH STATEMENT EXECUTE FUNCTION {}()"
            ).format(t_p1, t_fn)
        )
        await conn.execute(
            """
            DO $$ BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kest_runtime_role') THEN
                    CREATE ROLE kest_runtime_role LOGIN PASSWORD 'kest_runtime_pw';
                END IF;
            END $$;
            """
        )
        await conn.execute(pg_sql.SQL("GRANT USAGE ON SCHEMA {} TO kest_runtime_role").format(s_id))
        await conn.execute(pg_sql.SQL("GRANT SELECT ON {} TO kest_runtime_role").format(t_ver))
        await conn.execute(
            pg_sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON {} TO kest_runtime_role").format(
                mut_tables
            )
        )
        await conn.execute(
            pg_sql.SQL("GRANT SELECT, INSERT ON {} TO kest_runtime_role").format(t_ledger)
        )
        await conn.execute(
            pg_sql.SQL("REVOKE UPDATE, DELETE, TRUNCATE ON {} FROM kest_runtime_role").format(
                t_ledger
            )
        )

    store = PostgresCoalescedStore.from_conninfo(
        runtime_dsn,
        schema=schema,
        agent_id="agent-a",
        session_ttl_seconds=100,
        lease_ttl_seconds=10,
        clock_override=lambda: 1_700_000_000,
        opportunistic_prune_cooldown_seconds=None,
    )
    try:
        await store.initialize()
        now = 1_700_000_000
        sid = f"sess-{now}-{uuid.uuid4().hex}"
        zone_to_coi = {"Client_A": "clients", "Client_B": "clients"}
        eff_allow_a: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json=json.dumps({"added_observed_zones": ["Client_A"]}),
            matched_cedar_rule_ids=["allow-a"],
            intent_draft_json=json.dumps({"zone_id": "Client_A"}),
            consumed_approval_jti=None,
            consumed_pop_jti=None,
        )
        await store.commit_precall_reservation(
            _make_snapshot(sid),
            eff_allow_a,
            _dummy_signer,
            now,
            entry_id="ent-live-a",
            scope_id="root",
            tool_id="crm_a",
            payload_sha256="1" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi=zone_to_coi,
        )
        snap = await store.get_snapshot(sid, "root", now)
        assert snap is not None

        # 1. Valid approval_jti encountering CHINESE_WALL_CONFLICT is NOT burned
        eff_coi: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json=json.dumps({"added_coi_locks": {"clients": "Client_B"}}),
            matched_cedar_rule_ids=["allow-b"],
            intent_draft_json=json.dumps({"zone_id": "Client_B"}),
            consumed_approval_jti=("live-jti-1", now + 300),
            consumed_pop_jti=None,
        )
        r_coi = await store.commit_precall_reservation(
            snap,
            eff_coi,
            _dummy_signer,
            now,
            entry_id="ent-live-coi",
            scope_id="root",
            tool_id="crm_b",
            payload_sha256="2" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi=zone_to_coi,
        )
        assert r_coi.denial_code == DenialCode.CHINESE_WALL_CONFLICT.value

        eff_ok: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json="{}",
            matched_cedar_rule_ids=["allow-ok"],
            intent_draft_json="{}",
            consumed_approval_jti=("live-jti-1", now + 300),
            consumed_pop_jti=None,
        )
        r_ok = await store.commit_precall_reservation(
            snap,
            eff_ok,
            _dummy_signer,
            now,
            entry_id="ent-live-ok",
            scope_id="root",
            tool_id="send_ext",
            payload_sha256="3" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi=zone_to_coi,
        )
        assert r_ok.decision == "Allow"

        # 2. Consumed approval_jti beats CHINESE_WALL_CONFLICT -> APPROVAL_REPLAYED
        r_rep = await store.commit_precall_reservation(
            snap,
            eff_coi,
            _dummy_signer,
            now,
            entry_id="ent-live-rep",
            scope_id="root",
            tool_id="crm_b",
            payload_sha256="4" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi=zone_to_coi,
        )
        assert r_rep.denial_code == DenialCode.APPROVAL_REPLAYED.value

        # 3. Runtime role gets InsufficientPrivilege on UPDATE/DELETE/TRUNCATE (parent + partitions)
        mut_stmts = (
            pg_sql.SQL("UPDATE {} SET event_kind = 'ALLOW'").format(t_ledger),
            pg_sql.SQL("DELETE FROM {}").format(t_ledger),
            pg_sql.SQL("TRUNCATE {}").format(t_ledger),
            pg_sql.SQL("TRUNCATE {}").format(t_default),
            pg_sql.SQL("TRUNCATE {}").format(t_p1),
        )
        async with await psycopg.AsyncConnection.connect(runtime_dsn, autocommit=True) as rconn:
            for stmt in mut_stmts:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    await rconn.execute(stmt)

        # 4. Even table owner/admin is blocked by append-only triggers (incl. child TRUNCATE);
        #    DETACH/DROP still works, and tombstone upsert preserves sealed_at_utc on shorter expiry.
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as aconn:
            for stmt in mut_stmts:
                with pytest.raises(
                    psycopg.errors.RaiseException, match="ledger_entries is append-only"
                ):
                    await aconn.execute(stmt)
            await aconn.execute(store._q.upsert_tombstone, ("agent-a", "t-pg", now, now + 900))
            await aconn.execute(store._q.upsert_tombstone, ("agent-a", "t-pg", now + 10, now + 100))
            cur_tb = await aconn.execute(
                pg_sql.SQL(
                    "SELECT sealed_at_utc, expires_at_utc FROM {} "
                    "WHERE agent_id = %s AND session_id = %s"
                ).format(t_tomb),
                ("agent-a", "t-pg"),
            )
            assert await cur_tb.fetchone() == (now, now + 900)
            await aconn.execute(
                store._q.upsert_tombstone, ("agent-a", "t-pg", now + 20, now + 1200)
            )
            cur_tb2 = await aconn.execute(
                pg_sql.SQL(
                    "SELECT sealed_at_utc, expires_at_utc FROM {} "
                    "WHERE agent_id = %s AND session_id = %s"
                ).format(t_tomb),
                ("agent-a", "t-pg"),
            )
            assert await cur_tb2.fetchone() == (now + 20, now + 1200)
            await aconn.execute(
                pg_sql.SQL("ALTER TABLE {} DETACH PARTITION {}").format(t_ledger, t_p1)
            )
            await aconn.execute(pg_sql.SQL("DROP TABLE {}").format(t_p1))
    finally:
        await store.close(timeout_seconds=5.0)
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as conn:
            await conn.execute(pg_sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(s_id))


@pytest.mark.asyncio
async def test_postgres_commit_precall_does_not_retry_23505() -> None:
    attempts = 0

    class _DupErr(psycopg.IntegrityError):
        sqlstate = "23505"

    def _handler(q: str, _p: tuple[Any, ...] | None) -> Any:
        nonlocal attempts
        if "server_version_num" in q:
            return [(170000, POSTGRES_SCHEMA_VERSION)]
        if "clock_timestamp" in q:
            return [(1_700_000_000,)]
        if "INSERT INTO" in q and "ledger_entries" in q:
            attempts += 1
            return _DupErr("duplicate key value violates unique constraint")
        return []

    store = PostgresCoalescedStore(
        _FakePool(_handler),  # type: ignore[arg-type]
        agent_id="agent-a",
        max_retries=3,
        base_delay_seconds=0.01,
        max_delay_seconds=0.02,
    )
    await store.initialize()
    try:
        sid = f"sess-{1_700_000_000}-{uuid.uuid4().hex}"
        eff_allow: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json="{}",
            matched_cedar_rule_ids=["r1"],
            intent_draft_json="{}",
            consumed_approval_jti=None,
            consumed_pop_jti=None,
        )
        with pytest.raises(KestDeniedError) as exc:
            await store.commit_precall_reservation(
                _make_snapshot(sid),
                eff_allow,
                _dummy_signer,
                1_700_000_000,
                entry_id="ent-dup-pc",
                scope_id="root",
                tool_id="read_pub",
                payload_sha256="1" * 64,
                bundle_epoch=1,
                revocation_epoch=1,
                manifest_digest="m" * 64,
                enforcement_mode="enforce",
                egress_or_mutation=False,
                zone_to_coi={},
            )
        assert exc.value.code == DenialCode.LEDGER_WRITE_FAILED
        assert attempts == 1
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_postgres_close_timeout_keeps_closed_false_and_retries() -> None:
    import asyncio

    close_calls = 0

    class _SlowClosePool(_FakePool):
        closed_flag = False

        async def open(self, wait: bool = True) -> None:
            return None

        async def close(self) -> None:
            nonlocal close_calls
            close_calls += 1
            if close_calls == 1:
                await asyncio.sleep(0.5)
            self.closed_flag = True

    pool = _SlowClosePool(
        lambda q, _p: (
            [(170000, POSTGRES_SCHEMA_VERSION)]
            if "server_version_num" in q
            else [(POSTGRES_SCHEMA_VERSION,)]
            if "kest_schema_version" in q
            else []
        )
    )
    store = PostgresCoalescedStore(pool, agent_id="agent-a", owns_pool=True)  # type: ignore[arg-type]
    await store.initialize()
    with pytest.raises(TimeoutError):
        await store.close(timeout_seconds=0.02)
    assert store.health_status()["closed"] is False
    assert pool.closed_flag is False
    assert await store.check_readiness() is False
    with pytest.raises(KestDeniedError) as exc:
        await store.get_epoch_watermarks()
    assert exc.value.code == DenialCode.SESSION_STORE_UNAVAILABLE

    await store.close(timeout_seconds=1.0)
    assert close_calls == 2
    assert store.health_status()["closed"] is True
    assert pool.closed_flag is True


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["memory", "sqlite", "postgres"])
async def test_jti_expiry_floor_on_clock_skew_parity(tmp_path: Path, backend: str) -> None:
    now = 1_700_000_000
    pg_db: _ParityPgBackend | None = None
    if backend == "memory":
        store: Any = InMemoryCoalescedStore(session_ttl_seconds=100, lease_ttl_seconds=10)
    elif backend == "sqlite":
        store = SqliteCoalescedStore(
            tmp_path / "skew.db",
            agent_id="agent-a",
            session_ttl_seconds=100,
            lease_ttl_seconds=10,
            clock=lambda: now,
        )
        await store.initialize()
    else:
        store, pg_db = await _make_pg_store(now_utc=now)

    try:
        sid = f"sess-{now}-{uuid.uuid4().hex}"
        snap = _make_snapshot(sid)
        # Simulate pod clock skew / lag: token exp is already 120s behind store clock
        stale_exp = now - 120
        eff_appr: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json="{}",
            matched_cedar_rule_ids=["r1"],
            intent_draft_json="{}",
            consumed_approval_jti=("skew-appr-1", stale_exp),
            consumed_pop_jti=None,
        )
        r_ok = await store.commit_precall_reservation(
            snap,
            eff_appr,
            _dummy_signer,
            now,
            entry_id="ent-skew-a1",
            scope_id="root",
            tool_id="send_ext",
            payload_sha256="1" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi={},
        )
        assert r_ok.decision == "Allow"

        # Immediate replay at `now` must be denied because expiry was floored to `now + 60`
        r_rep = await store.commit_precall_reservation(
            snap,
            eff_appr,
            _dummy_signer,
            now,
            entry_id="ent-skew-a2",
            scope_id="root",
            tool_id="send_ext",
            payload_sha256="2" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            egress_or_mutation=False,
            zone_to_coi={},
        )
        assert r_rep.denial_code == DenialCode.APPROVAL_REPLAYED.value

        # Same floor for pop_jti on handoff
        eff_pop: Any = SimpleNamespace(
            decision="Allow",
            denial_code=None,
            state_mutations_json="{}",
            matched_cedar_rule_ids=["r2"],
            intent_draft_json="{}",
            consumed_approval_jti=None,
            consumed_pop_jti=("skew-pop-1", stale_exp),
        )
        snap2 = await store.get_snapshot(sid, "root", now)
        assert snap2 is not None
        r_p1, _, _ = await store.commit_handoff_or_return(
            snap2,
            eff_pop,
            _dummy_signer,
            now,
            entry_id="ent-skew-p1",
            scope_id="root",
            action_kind="HandoffOut",
            payload_sha256="3" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            zone_to_coi={},
        )
        assert r_p1.decision == "Allow"
        r_p2, _, _ = await store.commit_handoff_or_return(
            snap2,
            eff_pop,
            _dummy_signer,
            now,
            entry_id="ent-skew-p2",
            scope_id="root",
            action_kind="HandoffOut",
            payload_sha256="4" * 64,
            bundle_epoch=1,
            revocation_epoch=1,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            zone_to_coi={},
        )
        assert r_p2.denial_code == DenialCode.TOKEN_ROLLBACK_DETECTED.value

        if backend == "memory":
            assert store._consumed_jtis[("approval", "skew-appr-1")] == (sid, now + 60)
            assert store._consumed_jtis[("pop", "skew-pop-1")] == (sid, now + 60)
        elif backend == "sqlite":
            rows = await store._on_worker(
                lambda: dict(
                    store._ensure_conn_sync()
                    .execute("SELECT kind || ':' || jti, expires_at_utc FROM consumed_jtis")
                    .fetchall()
                )
            )
            assert rows["approval:skew-appr-1"] == now + 60
            assert rows["pop:skew-pop-1"] == now + 60
        else:
            assert pg_db is not None
            assert pg_db.jtis[("agent-a", "approval", "skew-appr-1")] == (sid, now + 60)
            assert pg_db.jtis[("agent-a", "pop", "skew-pop-1")] == (sid, now + 60)
    finally:
        await store.close()


def test_memory_tombstone_monotonicity() -> None:
    from kest_runtime.stores.memory import _MemoryTxBackend

    store = InMemoryCoalescedStore()
    tx = _MemoryTxBackend(store)
    tx.insert_session_tombstone("t-mem", 100, 900)
    tx.insert_session_tombstone("t-mem", 110, 200)
    assert store._session_tombstones["t-mem"] == (100, 900)
    tx.insert_session_tombstone("t-mem", 120, 1200)
    assert store._session_tombstones["t-mem"] == (120, 1200)


@pytest.mark.asyncio
async def test_update_epoch_watermarks_validation_and_migrated_check(tmp_path: Path) -> None:
    sq = SqliteCoalescedStore(tmp_path / "wm.db", agent_id="agent-a")
    pg, _ = await _make_pg_store()
    await sq.initialize()
    try:
        for store in (sq, pg):
            for bad in (-1, True, False, "1"):
                with pytest.raises(ValueError, match="max_bundle_epoch"):
                    await store.update_epoch_watermarks(bad, 0, 1_700_000_000)  # type: ignore[arg-type]
                with pytest.raises(ValueError, match="max_revocation_epoch"):
                    await store.update_epoch_watermarks(0, bad, 1_700_000_000)  # type: ignore[arg-type]
                with pytest.raises(ValueError, match="now_utc"):
                    await store.update_epoch_watermarks(0, 0, bad)  # type: ignore[arg-type]

        # SQLite updated_at_utc stays monotonic
        await sq.update_epoch_watermarks(2, 1, 2000)
        await sq.update_epoch_watermarks(1, 0, 1000)
        row = await sq._on_worker(
            lambda: (
                sq._ensure_conn_sync()
                .execute(
                    "SELECT max_bundle_epoch, max_revocation_epoch, updated_at_utc "
                    "FROM epoch_watermarks WHERE singleton_id = 1"
                )
                .fetchone()
            )
        )
        assert row == (2, 1, 2000)

        # Migrated v2.0 DB gets CHECK (max_pruned_created_utc >= 0) on ALTER TABLE ADD COLUMN
        mig_path = tmp_path / "legacy.db"
        with sqlite3.connect(str(mig_path)) as c:
            c.execute(
                "CREATE TABLE epoch_watermarks ("
                "singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1), "
                "max_bundle_epoch INTEGER NOT NULL, "
                "max_revocation_epoch INTEGER NOT NULL, "
                "updated_at_utc INTEGER NOT NULL)"
            )
            c.execute("INSERT INTO epoch_watermarks VALUES (1, 0, 0, 0)")
            c.execute("CREATE TABLE session_state (session_id TEXT PRIMARY KEY, next_seq INTEGER)")
            c.execute("CREATE TABLE ledger_entries (entry_id TEXT PRIMARY KEY)")
            c.commit()
        mig_store = SqliteCoalescedStore(mig_path, agent_id="agent-a")
        await mig_store.initialize()
        try:

            def _neg_mig() -> None:
                conn = mig_store._ensure_conn_sync()
                with pytest.raises(sqlite3.IntegrityError):
                    conn.execute(
                        "UPDATE epoch_watermarks SET max_pruned_created_utc = -1 WHERE singleton_id = 1"
                    )

            await mig_store._on_worker(_neg_mig)
        finally:
            await mig_store.close()
    finally:
        await sq.close()
        await pg.close()


@pytest.mark.asyncio
async def test_memory_validation_and_get_snapshot_kwonly_parity(tmp_path: Path) -> None:
    for kw in (
        "session_ttl_seconds",
        "lease_ttl_seconds",
        "custom_tombstone_ttl_seconds",
        "max_unpersisted_handoff_heads",
        "max_tombstone_rows",
    ):
        for bad in (0, -1, True):
            with pytest.raises(ValueError, match=kw):
                kwargs: dict[str, Any] = {kw: bad}
                InMemoryCoalescedStore(**kwargs)

    mem = InMemoryCoalescedStore()
    sq = SqliteCoalescedStore(tmp_path / "kw.db", agent_id="agent-a")
    pg, _ = await _make_pg_store()
    await sq.initialize()
    try:
        for store in (mem, sq, pg):
            with pytest.raises(TypeError):
                await store.get_snapshot("sess-kw", "root", 1_700_000_000, 60)  # type: ignore[call-arg]
    finally:
        await sq.close()
        await pg.close()


@pytest.mark.asyncio
async def test_sqlite_acknowledge_archived_rejects_bad_hex_and_seal_pending(
    tmp_path: Path,
) -> None:
    from kest_runtime.stores.base import RotationConfig

    rot = RotationConfig(
        segment_max_bytes=1024 * 1024,
        soft_max_disk_bytes=2 * 1024 * 1024,
        max_disk_bytes=4 * 1024 * 1024,
    )
    sq = SqliteCoalescedStore(
        tmp_path / "ack.db",
        agent_id="agent-a",
        rotation=rot,
        segment_signer=lambda _claims: "hdr.bdy.sig",
    )
    await sq.initialize()
    try:
        await sq.rotate_now()
        with pytest.raises(ValueError, match="64-character hex digest"):
            await sq.acknowledge_archived(1, "not-a-sha256")
        sq._set_generation_reader_state(1, "seal_pending")
        assert await sq.acknowledge_archived(1, "0" * 64) is False
    finally:
        await sq.close()


@pytest.mark.asyncio
async def test_sqlite_fresh_gen1_baseline_sentinel_survives_crash_window(
    tmp_path: Path,
) -> None:
    from kest_runtime.stores.base import RotationConfig

    db_path = tmp_path / "fresh.db"
    rot = RotationConfig(
        segment_max_bytes=1024 * 1024,
        soft_max_disk_bytes=2 * 1024 * 1024,
        max_disk_bytes=4 * 1024 * 1024,
    )
    sq = SqliteCoalescedStore(db_path, agent_id="agent-a", rotation=rot)
    await sq.initialize()
    gen1_path = db_path.parent / f"{db_path.name}.segments" / "gen-000001.db"
    try:
        # Simulate crash immediately after CURRENT flip before baseline hydration:
        # fresh gen-000001 writes baseline_bytes=-1, never 0 (migrated-v2.0 sentinel).
        def _set_neg_one() -> None:
            conn = sq._ensure_conn_sync()
            conn.execute("UPDATE segment_meta SET baseline_bytes = -1 WHERE singleton_id = 1")
            conn.commit()

        await sq._on_worker(_set_neg_one)
    finally:
        await sq.close()

    sq2 = SqliteCoalescedStore(db_path, agent_id="agent-a", rotation=rot)
    await sq2.initialize()
    try:
        with sqlite3.connect(str(gen1_path)) as c:
            row = c.execute(
                "SELECT baseline_bytes FROM segment_meta WHERE singleton_id = 1"
            ).fetchone()
        assert row is not None and int(row[0]) > 0
        assert sq2._generation_baseline_bytes > 0
    finally:
        await sq2.close()


@pytest.mark.asyncio
async def test_has_entry_parity_and_rotated_sqlite(tmp_path: Path) -> None:
    from kest_runtime.stores.base import RotationConfig

    mem = InMemoryCoalescedStore()
    sq = SqliteCoalescedStore(tmp_path / "he.db", agent_id="agent-a")
    pg, _ = await _make_pg_store()
    rot = RotationConfig(
        segment_max_bytes=1024 * 1024,
        soft_max_disk_bytes=2 * 1024 * 1024,
        max_disk_bytes=4 * 1024 * 1024,
    )
    sq_rot = SqliteCoalescedStore(
        tmp_path / "he_rot.db",
        agent_id="agent-a",
        rotation=rot,
        segment_signer=lambda _claims: "hdr.bdy.sig",
    )
    await sq.initialize()
    await sq_rot.initialize()
    try:
        sid = "sess-has-entry"
        rec = LedgerRecord(
            entry_id="ent-he-1",
            session_id=sid,
            seq=0,
            parent_hashes=[],
            event_kind="OUTCOME",
            denial_code=None,
            entry_sha256="a" * 64,
            jws_compact=_dummy_signer(
                LedgerSignInput(
                    entry_id="ent-he-1",
                    session_id=sid,
                    scope_id="root",
                    seq=0,
                    parent_hashes=[],
                    event_kind="OUTCOME",
                    action_kind="ToolCall",
                    denial_code=None,
                    tool_id="read_pub",
                    zone_id=None,
                    bundle_epoch=1,
                    manifest_digest="m" * 64,
                    enforcement_mode="enforce",
                    matched_cedar_rule_ids=[],
                    payload_sha256="b" * 64,
                    approval_jti=None,
                    approver_kid=None,
                    witnessed_peer=None,
                    created_at_utc=1_700_000_000,
                )
            ),
            created_at_utc=1_700_000_000,
        )
        for store in (mem, sq, pg, sq_rot):
            assert await store.has_entry(sid, "ent-he-1") is False
            await store.append_entry(rec)
            assert await store.has_entry(sid, "ent-he-1") is True
            assert await store.has_entry(sid, "ent-missing") is False
        await sq_rot.rotate_now()
        assert await sq_rot.has_entry(sid, "ent-he-1") is True
        for store in (sq, pg):
            with pytest.raises(ValueError, match="entry_id"):
                await store.has_entry(sid, "bad\x00eid")
    finally:
        await sq.close()
        await sq_rot.close()
        await pg.close()


@pytest.mark.asyncio
async def test_v23_mcp_store_parity_and_session_unwrapping(tmp_path: Path) -> None:
    import kest_kernel
    from kest_runtime.stores._engine import (
        compute_tombstone_expiry_pure,
        parse_generated_session_created_utc,
    )

    from tests.test_stateless_mcp_verifier import _make_v23_bundle

    # 1. parse_generated_session_created_utc unwraps length-prefixed mcp:{len}:{agent}:{sid}
    now = 1_800_000_000
    inner_sid = f"sess-{now}-{'a' * 32}"
    colon_agent = "org:team:é"
    wrapped = f"mcp:{len(colon_agent.encode('utf-8'))}:{colon_agent}:{inner_sid}"
    assert parse_generated_session_created_utc(wrapped) == now
    assert parse_generated_session_created_utc("mcp:notlen:a:sess-1-x") is None
    assert parse_generated_session_created_utc("mcp:99:short:sess-1-x") is None
    assert parse_generated_session_created_utc(f"mcp:3:abc:{inner_sid}") == now

    # watermark_candidate is always None for mcp:-prefixed IDs
    exp_utc, wm_cand = compute_tombstone_expiry_pure(
        wrapped,
        now_utc=now + 50,
        session_ttl_seconds=100,
        custom_tombstone_ttl_seconds=500,
    )
    assert exp_utc == now + 250
    assert wm_cand is None

    # 2. Parity across memory, SQLite, and fake PostgreSQL for dual-JTI, state_scope_id="root",
    #    monotonic enforcement_mode meet, lineage_finalizer > 2048 rollback, and witnessed_peer
    env = _make_v23_bundle(now=now)
    bundle = kest_kernel.CompiledBundle.from_bundles(env["trust"], env["m_jws"], env["p_jws"], now)
    mem = InMemoryCoalescedStore()
    sq = SqliteCoalescedStore(
        tmp_path / "v23_parity.db",
        agent_id="mcp-dur",
        worker_instance_id="w1",
        session_ttl_seconds=100,
        lease_ttl_seconds=10,
        custom_tombstone_ttl_seconds=500,
    )
    db_pg = _ParityPgBackend(now_utc=now)
    pg = PostgresCoalescedStore(
        _TxFakePool(db_pg),  # type: ignore[arg-type]
        agent_id="mcp-dur",
        worker_instance_id="w1",
        session_ttl_seconds=100,
        lease_ttl_seconds=10,
        custom_tombstone_ttl_seconds=500,
        opportunistic_prune_cooldown_seconds=None,
    )
    await sq.initialize()
    await pg.initialize()
    try:
        for store in (mem, sq, pg):
            sid = f"mcp:{len('agent-a')}:agent-a:sess-{now}-p1"
            snap = _make_snapshot(sid)
            snap = SessionSnapshotData(
                **{
                    **snap.__dict__,
                    "local_agent_id": "mcp-dur",
                    "pinned_manifest_digest": bundle.manifest_digest,
                    "pinned_policy_digest": bundle.policy_digest,
                    "pinned_bundle_epoch": bundle.bundle_epoch,
                    "scope_parents": {},
                    "scope_limits": {},
                }
            )
            eff_allow = bundle.evaluate(
                now,
                json.dumps(
                    {
                        "local_agent_id": "mcp-dur",
                        "session_id": sid,
                        "scope_id": "root",
                        "tip_hash": genesis_tip_hash(sid),
                        "state_version": 0,
                        "pinned_manifest_digest": bundle.manifest_digest,
                        "pinned_policy_digest": bundle.policy_digest,
                        "pinned_bundle_epoch": bundle.bundle_epoch,
                        "is_locked": False,
                        "scope_taints": {},
                        "scope_parents": {"root": None},
                        "scope_limits": {
                            "root": {
                                "agent_id": "mcp-dur",
                                "effective_limits": json.loads(
                                    bundle.charter_effective_limits_json("mcp-dur")
                                ),
                                "remaining_depth": 0,
                            }
                        },
                        "coi_locks": {},
                        "observed_zones": [],
                        "quarantined_returns": 0,
                        "quarantined_return_bytes": 0,
                    }
                ),
                json.dumps(
                    {
                        "kind": "ToolCall",
                        "entry_id": "e-p1",
                        "scope_id": "root",
                        "tool_id": "ro_static",
                        "args_json": {},
                        "target_aud": "local",
                    }
                ),
                "{}",
            )
            # Oversized lineage_finalizer (> 2,048 bytes) flips Tx 1 to DENY MANIFEST_CEILING_EXCEEDED
            # and unburns newly claimed approval_jti while keeping pop_jti burned
            res_big = await store.commit_precall_reservation(
                snap,
                eff_allow,
                _dummy_signer,
                now,
                entry_id="e-big-lin",
                scope_id="turn-1",
                tool_id="ro_static",
                payload_sha256="1" * 64,
                bundle_epoch=1,
                revocation_epoch=1,
                manifest_digest=bundle.manifest_digest,
                enforcement_mode="enforce",
                egress_or_mutation=False,
                zone_to_coi={"Client_A": "clients", "Client_B": "clients"},
                action_kind="McpCall",
                pop_jti="pop-big-1",
                pop_exp=now + 60,
                approval_jti="appr-big-1",
                approver_kid="a1",
                allow_unseen_handoff=True,
                state_scope_id="root",
                lineage_finalizer=lambda *_a: "x" * 2049,
                receipt_finalizer=lambda *_a: None,
            )
            assert res_big.decision == "Deny"
            assert res_big.denial_code == DenialCode.MANIFEST_CEILING_EXCEEDED.value
            assert res_big.signed_receipt is None

            # pop_jti stayed burned -> replay denies with TOKEN_ROLLBACK_DETECTED
            # approval_jti was unburned -> reusing it succeeds!
            sid2 = sid
            res_pop_replay = await store.commit_precall_reservation(
                snap,
                eff_allow,
                _dummy_signer,
                now,
                entry_id="e-pop-rep",
                scope_id="turn-2",
                tool_id="ro_static",
                payload_sha256="2" * 64,
                bundle_epoch=1,
                revocation_epoch=1,
                manifest_digest=bundle.manifest_digest,
                enforcement_mode="enforce",
                egress_or_mutation=False,
                zone_to_coi={"Client_A": "clients", "Client_B": "clients"},
                action_kind="McpCall",
                pop_jti="pop-big-1",
                pop_exp=now + 60,
                approval_jti="appr-big-1",
                approver_kid="a1",
                allow_unseen_handoff=True,
                state_scope_id="root",
            )
            assert res_pop_replay.decision == "Deny"
            assert res_pop_replay.denial_code == DenialCode.TOKEN_ROLLBACK_DETECTED.value

            # Fresh pop_jti with unburned appr-big-1 succeeds!
            res_ok = await store.commit_precall_reservation(
                snap,
                eff_allow,
                _dummy_signer,
                now,
                entry_id="e-ok-1",
                scope_id="turn-3",
                tool_id="ro_static",
                payload_sha256="3" * 64,
                bundle_epoch=1,
                revocation_epoch=1,
                manifest_digest=bundle.manifest_digest,
                enforcement_mode="enforce",
                egress_or_mutation=False,
                zone_to_coi={"Client_A": "clients", "Client_B": "clients"},
                action_kind="McpCall",
                pop_jti="pop-ok-1",
                pop_exp=now + 60,
                approval_jti="appr-big-1",
                approver_kid="a1",
                allow_unseen_handoff=True,
                state_scope_id="root",
                receipt_finalizer=lambda *_a: "rcpt-ok-1",
            )
            assert res_ok.decision == "Allow"
            assert res_ok.signed_receipt == "rcpt-ok-1"

            # commit_post_response records extra_parent_hashes + witnessed_peer + receipt_finalizer
            wp = {"session_id": sid2, "entry_id": "peer-e1", "tip_hash": "f" * 64}
            res_post = await store.commit_post_response(
                sid2,
                "root",
                "e-ok-1",
                "e-ok-2",
                "ro_static",
                "McpCall",
                eff_allow,
                _dummy_signer,
                now,
                payload_sha256="4" * 64,
                bundle_epoch=1,
                manifest_digest=bundle.manifest_digest,
                enforcement_mode="enforce",
                zone_to_coi={"Client_A": "clients", "Client_B": "clients"},
                extra_parent_hashes=["f" * 64],
                witnessed_peer=wp,
                receipt_finalizer=lambda *_a: "rcpt-ok-2",
            )
            assert res_post.decision == "Allow"
            assert res_post.signed_receipt == "rcpt-ok-2"
            entries = await store.read_session_entries(sid2)
            assert "f" * 64 in entries[-1].parent_hashes
    finally:
        await sq.close()
        await pg.close()
