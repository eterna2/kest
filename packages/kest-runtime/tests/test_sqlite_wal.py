from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import kest_kernel
import pytest
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    SqliteCoalescedStore,
)

from tests.test_runtime_unit import SCHEMA_SHA, _make_signed_env


@pytest.mark.asyncio
async def test_sqlite_wal_pragmas_and_append_only_triggers(tmp_path: Path) -> None:
    db_path = tmp_path / "kest.db"
    env = _make_signed_env()
    store = SqliteCoalescedStore(db_path, synchronous="FULL", lease_ttl_seconds=15)
    await store.initialize()
    try:
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: 1_700_000_000,
        )
        s1 = rt.new_session("sess-wal-1")
        async with rt.guard(s1, "crm_a", {"q": "hello"}):
            pass

        # Verify foreign_keys, busy_timeout=5000, and synchronous=2 (FULL) inside the store's worker
        pragmas = await store._on_worker(
            lambda: (
                int(store._ensure_conn_sync().execute("PRAGMA foreign_keys;").fetchone()[0]),
                int(store._ensure_conn_sync().execute("PRAGMA busy_timeout;").fetchone()[0]),
                int(store._ensure_conn_sync().execute("PRAGMA synchronous;").fetchone()[0]),
            )
        )
        assert pragmas == (1, 5000, 2)

        conn = sqlite3.connect(str(db_path))
        try:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            assert str(mode).lower() == "wal"

            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                conn.execute("UPDATE ledger_entries SET event_kind = 'ALLOW'")
            with pytest.raises(sqlite3.DatabaseError, match="append-only"):
                conn.execute("DELETE FROM ledger_entries")
        finally:
            conn.close()

        entries = await store.read_session_entries("sess-wal-1")
        assert [e.event_kind for e in entries] == ["INTENT", "OUTCOME"]
        assert entries[1].parent_hashes == [entries[0].entry_sha256]
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_sqlite_lazy_prune_and_approval_rollback_preservation(tmp_path: Path) -> None:
    db_path = tmp_path / "kest.db"
    env = _make_signed_env()
    now = [1_700_000_000]
    store = SqliteCoalescedStore(db_path, session_ttl_seconds=100, lease_ttl_seconds=10)
    await store.initialize()
    try:
        # Insert an expired consumed_jti and expired idle session row on the dedicated worker thread
        def _seed_expired() -> None:
            wconn = store._ensure_conn_sync()
            wconn.execute("BEGIN IMMEDIATE")
            wconn.execute(
                "INSERT INTO consumed_jtis (kind, jti, session_id, expires_at_utc) VALUES ('approval', 'old-jti', 'old-sess', ?)",
                (now[0] - 5,),
            )
            wconn.execute(
                """
                INSERT INTO session_state (
                    session_id,
                    schema_version,
                    state_version,
                    next_seq,
                    tip_hash,
                    pinned_manifest_digest,
                    pinned_policy_digest,
                    pinned_bundle_epoch,
                    scope_taints_json,
                    scope_parents_json,
                    scope_limits_json,
                    coi_locks_json,
                    observed_zones_json,
                    is_locked,
                    quarantined_returns,
                    quarantined_return_bytes,
                    expires_at_utc
                ) VALUES ('expired-sess', '2.0', 0, 0, '00', 'd', 'p', 10, '{}', '{}', '{}', '{}', '[]', 0, 0, 0, ?)
                """,
                (now[0] - 5,),
            )
            wconn.execute("COMMIT")

        await store._on_worker(_seed_expired)

        # Fail during ledger write and verify rollback doesn't corrupt watermarks or state
        class FaultyCommitStore(SqliteCoalescedStore):
            async def commit_precall_reservation(self, *args: Any, **kwargs: Any) -> Any:
                raise RuntimeError("simulated I/O failure")

        faulty_store = FaultyCommitStore(db_path)
        faulty_rt = KestRuntime.from_bundle(
            str(env["trust"]),
            str(env["m_jws"]),
            str(env["p_jws"]),
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(faulty_store),
            clock=lambda: now[0],
        )
        with pytest.raises(KestDeniedError) as exc_io:
            async with faulty_rt.guard(faulty_rt.new_session("s-io"), "read_pub", {}):
                pass
        assert exc_io.value.code == DenialCode.LEDGER_WRITE_FAILED
        await faulty_store.close()

        # Real write triggers lazy_prune of expired rows
        m_mod = dict(env["manifest"])
        m_mod["tool_registry"]["restart_svc"] = {
            "sensitivity": "internal",
            "adds_taints": [],
            "egress_class": "none",
            "mutation_class": "privileged_mutation",
            "zone_mode": {"kind": "none"},
        }
        m_mod["agents"]["agent-a"]["allowed_tools"].append("restart_svc")
        m_mod["agents"]["agent-a"]["allowed_mutation_classes"] = ["none", "privileged_mutation"]
        m_mod_jws = kest_kernel.sign_jws_jcs(
            "application/kest-manifest+jws", "m1", "EdDSA", str(env["m_priv"]), json.dumps(m_mod)
        )
        p_mod_jws = kest_kernel.sign_jws_jcs(
            "application/kest-policy+jws",
            "p1",
            "EdDSA",
            str(env["p_priv"]),
            json.dumps(
                {
                    "schema_version": "2.0",
                    "bundle_epoch": 10,
                    "revocation_epoch": 10,
                    "exp": 1_800_000_000,
                    "cedar_schema_sha256": SCHEMA_SHA,
                    "cedar_policies": (
                        '@id("allow-safe") permit(principal, action == Kest::Action::"ToolCall", resource) '
                        'when { resource.mutation_class == "none" };\n'
                        '@id("allow-apr") permit(principal, action == Kest::Action::"ToolCall", resource == Kest::Tool::"restart_svc") '
                        "when { context.has_valid_approval == true };"
                    ),
                }
            ),
        )
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            m_mod_jws,
            p_mod_jws,
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: now[0],
        )
        s_appr = rt.new_session("s-fresh")
        async with rt.guard(s_appr, "read_pub", {}):
            pass

        args = {"svc": "api"}
        args_sha = kest_kernel.canonicalize_jcs(json.dumps(args))
        import hashlib

        approval_jws = kest_kernel.sign_jws_jcs(
            "application/kest-approval+jws",
            "a1",
            "ES256",
            str(env["a_priv"]),
            json.dumps(
                {
                    "schema_version": "2.0",
                    "kid": "a1",
                    "jti": "apr-wal-1",
                    "session_id": "s-fresh",
                    "agent_id": "agent-a",
                    "tool_id": "restart_svc",
                    "args_sha256": hashlib.sha256(args_sha).hexdigest(),
                    "iat": now[0],
                    "exp": now[0] + 300,
                }
            ),
        )

        # Inject a real SQLite failure on ledger_entries INSERT inside BEGIN IMMEDIATE and verify
        # consumed_jtis rolls back cleanly so the same approval_jws still works afterward.
        def _install_fail_trigger() -> None:
            wconn = store._ensure_conn_sync()
            wconn.execute(
                "CREATE TRIGGER fail_ledger_insert BEFORE INSERT ON ledger_entries "
                "BEGIN SELECT RAISE(ABORT, 'simulated disk error'); END;"
            )

        await store._on_worker(_install_fail_trigger)
        with pytest.raises(KestDeniedError) as exc_fail:
            async with rt.guard(s_appr, "restart_svc", args, approval_jws=approval_jws):
                pass
        assert exc_fail.value.code == DenialCode.LEDGER_WRITE_FAILED

        def _drop_trigger_and_check() -> int:
            wconn = store._ensure_conn_sync()
            wconn.execute("DROP TRIGGER fail_ledger_insert;")
            return int(
                wconn.execute(
                    "SELECT COUNT(*) FROM consumed_jtis WHERE kind = 'approval' AND jti = 'apr-wal-1'"
                ).fetchone()[0]
            )

        assert await store._on_worker(_drop_trigger_and_check) == 0

        # Same approval_jws succeeds cleanly now that SQLite rolled back consumed_jtis atomically
        async with rt.guard(s_appr, "restart_svc", args, approval_jws=approval_jws):
            pass

        conn = sqlite3.connect(str(db_path))
        try:
            row_jti = conn.execute(
                "SELECT COUNT(*) FROM consumed_jtis WHERE jti = 'old-jti'"
            ).fetchone()[0]
            row_sess = conn.execute(
                "SELECT COUNT(*) FROM session_state WHERE session_id = 'expired-sess'"
            ).fetchone()[0]
        finally:
            conn.close()
        assert int(row_jti) == 0
        assert int(row_sess) == 0
    finally:
        await store.close()


@pytest.mark.asyncio
async def test_sqlite_expired_multizone_twophase_locks_session(tmp_path: Path) -> None:
    db_path = tmp_path / "kest.db"
    env = _make_signed_env()
    m = dict(env["manifest"])
    m["tool_registry"]["crm_search"] = {
        "sensitivity": "sensitive",
        "adds_taints": ["sensitive_data"],
        "egress_class": "none",
        "mutation_class": "none",
        "zone_mode": {
            "kind": "two_phase",
            "request_arg_pointer": "/account_id",
            "require_precall_scope": False,
            "pointer": "/records/*/account_id",
            "zone_map": {"a1": "Client_A", "b1": "Client_B"},
        },
    }
    m["agents"]["agent-a"]["allowed_tools"].append("crm_search")
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", str(env["m_priv"]), json.dumps(m)
    )
    p_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws",
        "p1",
        "EdDSA",
        str(env["p_priv"]),
        json.dumps(
            {
                "schema_version": "2.0",
                "bundle_epoch": 10,
                "revocation_epoch": 10,
                "exp": 1_800_000_000,
                "cedar_schema_sha256": SCHEMA_SHA,
                "cedar_policies": (
                    '@id("allow") permit(principal, action == Kest::Action::"ToolCall", resource);\n'
                    '@id("allow-handoff") permit(principal, action == Kest::Action::"HandoffOut", resource);'
                ),
            }
        ),
    )
    now = [1_700_000_000]
    store = SqliteCoalescedStore(db_path, lease_ttl_seconds=5)
    await store.initialize()
    try:
        rt = KestRuntime.from_bundle(
            str(env["trust"]),
            m_jws,
            p_jws,
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store),
            clock=lambda: now[0],
        )
        s = rt.new_session("sess-crash-2p")
        with pytest.raises(RuntimeError):
            async with rt.guard(s, "crm_search", {"q": "all"}):
                raise RuntimeError("pod killed before response")

        now[0] += 10  # expire lease
        with pytest.raises(KestDeniedError) as exc_locked:
            async with rt.guard(s, "read_pub", {}):
                pass
        assert exc_locked.value.code == DenialCode.SESSION_LOCKED
        entries = await store.read_session_entries("sess-crash-2p")
        assert [e.event_kind for e in entries] == ["INTENT", "INDETERMINATE", "DENY"]

        # Unseen-session denied HandoffIn records DENY ledger entry WITHOUT inserting empty-scope_limits session_state
        s_dummy = rt.new_session("dummy-for-mint")
        bad_lin = await rt.handoff_out(
            s_dummy, child_scope_id="victim-c", subject_agent_id="agent-a"
        )
        from kest_runtime.stores._engine import _extract_unverified_jws_payload

        bad_claims = _extract_unverified_jws_payload(bad_lin)
        assert bad_claims is not None
        bad_claims["session_id"] = "victim-sess"
        spoofed_lin = kest_kernel.sign_jws_jcs(
            "application/kest-lineage+jws",
            "w1",
            "EdDSA",
            env["w_signer"].private_pkcs8_pem,
            json.dumps(bad_claims),
        )
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "agent-a", "{}")
        spoofed_pop = await rt.identity_verifier.sign_pop(
            "agent-a", "svc", rt.ring.current.manifest_digest, req_sha, now[0]
        )
        with pytest.raises(KestDeniedError) as exc_spoof:
            await rt.handoff_in(
                target_aud="wrong-aud",
                request_sha256=req_sha,
                lineage_jws=spoofed_lin,
                pop_jws=spoofed_pop,
            )
        assert exc_spoof.value.code == DenialCode.MANIFEST_POP_FAILED
        row_cnt = await store._on_worker(
            lambda: int(
                store._ensure_conn_sync()
                .execute("SELECT COUNT(*) FROM session_state WHERE session_id = 'victim-sess'")
                .fetchone()[0]
            )
        )
        assert row_cnt == 0

        # Legitimate session on victim-sess starts cleanly afterwards without poisoned scope_limits={}
        s_victim = rt.new_session("victim-sess")
        async with rt.guard(s_victim, "read_pub", {}):
            pass
        victim_entries = await store.read_session_entries("victim-sess")
        assert [e.event_kind for e in victim_entries] == ["DENY", "INTENT", "OUTCOME"]
        verify_report = json.loads(
            kest_kernel.verify_ledger_chain(
                str(env["trust"]), [e.jws_compact for e in victim_entries], []
            )
        )
        assert verify_report["merkle_verified"] is True
    finally:
        await store.close()
