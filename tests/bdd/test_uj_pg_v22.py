from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import kest_kernel
import psycopg
import pytest
import pytest_asyncio
from kest_devtools.cli import app
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    KestTelemetry,
    PostgresCoalescedStore,
    PruneResult,
    SignerConfig,
)
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from psycopg import sql
from psycopg_pool import AsyncConnectionPool
from typer.testing import CliRunner

RUNNER = CliRunner()

CEDAR_SCHEMA = """namespace Kest {
  type Session = {
    is_locked: Bool,
    taints: Set<String>,
  };
  entity Agent = {
    agent_id: String,
  };
  entity Tool = {
    tool_id: String,
    egress_class: String,
    mutation_class: String,
    zone_id: String,
    coi_group: String,
  };
  action "ToolCall" appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: {
      session: Session,
      has_valid_approval: Bool,
    }
  };
  action "HandoffOut" appliesTo {
    principal: [Agent],
    resource: [Agent],
    context: {
      session: Session,
      remaining_depth: Long,
    }
  };
}
"""
SCHEMA_SHA = hashlib.sha256(CEDAR_SCHEMA.encode("utf-8")).hexdigest()


def _make_bdd_bundle() -> dict[str, Any]:
    m_priv, m_pub = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub = kest_kernel.generate_keypair("EdDSA")
    a_priv, a_pub = kest_kernel.generate_keypair("ES256")
    la_priv, la_pub = kest_kernel.generate_keypair("EdDSA")
    lb_priv, lb_pub = kest_kernel.generate_keypair("EdDSA")
    w_priv, w_pub = kest_kernel.generate_keypair("EdDSA")
    trust = {
        "schema_version": "2.0",
        "bundle_id": "bdd-pg-v22",
        "manifest_signers": [
            {"kid": "m1", "alg": "EdDSA", "jwk": json.loads(m_pub), "not_after": 2_000_000_000}
        ],
        "policy_signers": [
            {"kid": "p1", "alg": "EdDSA", "jwk": json.loads(p_pub), "not_after": 2_000_000_000}
        ],
        "approval_signers": [
            {"kid": "a1", "alg": "ES256", "jwk": json.loads(a_pub), "not_after": 2_000_000_000}
        ],
        "ledger_verifiers": [
            {
                "kid": "la",
                "issuer_id": "bdd-svc-a",
                "alg": "EdDSA",
                "jwk": json.loads(la_pub),
                "not_after": 2_000_000_000,
            },
            {
                "kid": "lb",
                "issuer_id": "bdd-svc-b",
                "alg": "EdDSA",
                "jwk": json.loads(lb_pub),
                "not_after": 2_000_000_000,
            },
        ],
    }
    manifest = {
        "schema_version": "2.0",
        "bundle_epoch": 1,
        "revocation_epoch": 1,
        "exp": 1_900_000_000,
        "coi_groups": {"clients": ["Client_A", "Client_B"]},
        "quarantine_schemas": {},
        "tool_registry": {
            "read_pub": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "crm_a": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "static", "zone": "Client_A"},
            },
            "crm_b": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "static", "zone": "Client_B"},
            },
            "send_ext": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "explicit_egress",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
        },
        "agents": {
            aid: {
                "identities": [
                    {
                        "kid": "w1",
                        "alg": "EdDSA",
                        "jwk": json.loads(w_pub),
                        "not_after": 2_000_000_000,
                    }
                ],
                "enforcement_mode": "enforce",
                "allowed_tools": ["read_pub", "crm_a", "crm_b", "send_ext"],
                "allowed_zones": ["Client_A", "Client_B"],
                "allowed_egress_classes": ["none", "explicit_egress"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 2,
            }
            for aid in ("agent-a", "agent-b")
        },
    }
    policy = {
        "schema_version": "2.0",
        "bundle_epoch": 1,
        "revocation_epoch": 1,
        "exp": 1_900_000_000,
        "cedar_schema_sha256": SCHEMA_SHA,
        "cedar_policies": (
            '@id("allow-safe") permit(principal, action == Kest::Action::"ToolCall", resource)\n'
            '  unless { resource.egress_class == "explicit_egress" };\n'
            '@id("allow-egress") permit(principal, action == Kest::Action::"ToolCall", resource)\n'
            '  when { resource.egress_class == "explicit_egress" && context.has_valid_approval };\n'
            '@id("allow-handoff") permit(principal, action == Kest::Action::"HandoffOut", resource);'
        ),
    }
    return {
        "trust_json": json.dumps(trust),
        "a_priv": a_priv,
        "m_jws": kest_kernel.sign_jws_jcs(
            "application/kest-manifest+jws", "m1", "EdDSA", m_priv, json.dumps(manifest)
        ),
        "p_jws": kest_kernel.sign_jws_jcs(
            "application/kest-policy+jws", "p1", "EdDSA", p_priv, json.dumps(policy)
        ),
        "w_signer": SignerConfig(kid="w1", alg="EdDSA", private_pkcs8_pem=w_priv),
        "la_signer": SignerConfig(
            kid="la", alg="EdDSA", private_pkcs8_pem=la_priv, issuer_id="bdd-svc-a"
        ),
        "lb_signer": SignerConfig(
            kid="lb", alg="EdDSA", private_pkcs8_pem=lb_priv, issuer_id="bdd-svc-b"
        ),
    }


def _sign_approval(
    env: dict[str, Any],
    *,
    jti: str,
    session_id: str,
    tool_id: str,
    payload: dict[str, Any],
    now_utc: int,
) -> str:
    args_sha = hashlib.sha256(kest_kernel.canonicalize_jcs(json.dumps(payload))).hexdigest()
    return kest_kernel.sign_jws_jcs(
        "application/kest-approval+jws",
        "a1",
        "ES256",
        str(env["a_priv"]),
        json.dumps(
            {
                "schema_version": "2.0",
                "kid": "a1",
                "jti": jti,
                "agent_id": "agent-a",
                "session_id": session_id,
                "tool_id": tool_id,
                "args_sha256": args_sha,
                "iat": now_utc - 5,
                "exp": now_utc + 300,
            }
        ),
    )


def _metric_total(reader: InMemoryMetricReader, name: str) -> float:
    total = 0.0
    data = reader.get_metrics_data()
    if data is None:
        return total
    for rm in data.resource_metrics:
        for sm in rm.scope_metrics:
            for m in sm.metrics:
                if m.name == name:
                    for dp in m.data.data_points:
                        val = getattr(dp, "value", None)
                        total += float(
                            val if isinstance(val, (int, float)) else getattr(dp, "count", 0)
                        )
    return total


def _require_pg_dsns() -> tuple[str, str, str]:
    admin = os.environ.get("KEST_TEST_PG_ADMIN_DSN", "").strip()
    runtime = os.environ.get("KEST_TEST_PG_DSN", "").strip()
    verifier = os.environ.get("KEST_TEST_PG_VERIFIER_DSN", "").strip()
    require = os.environ.get("KEST_CI_REQUIRE_PG", "").strip() == "1"
    if not admin or not runtime or not verifier:
        msg = "KEST_TEST_PG_{ADMIN,DSN,VERIFIER}_DSN required for live PostgreSQL BDD CUJs"
        if require:
            pytest.fail(msg)
        pytest.skip(msg)
    return admin, runtime, verifier


def _grant_sql(schema: str) -> str:
    return """
GRANT USAGE ON SCHEMA __S__ TO kest_runtime_role;
GRANT SELECT ON __S__.kest_schema_version TO kest_runtime_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    __S__.session_state,
    __S__.unpersisted_handoff_heads,
    __S__.consumed_jtis,
    __S__.epoch_watermarks,
    __S__.pruned_watermarks,
    __S__.inflight_intents,
    __S__.session_tombstones
  TO kest_runtime_role;
GRANT SELECT, INSERT ON __S__.ledger_entries TO kest_runtime_role;
REVOKE UPDATE, DELETE, TRUNCATE ON __S__.ledger_entries FROM kest_runtime_role;
GRANT USAGE ON SCHEMA __S__ TO kest_verifier_role;
GRANT SELECT ON ALL TABLES IN SCHEMA __S__ TO kest_verifier_role;
""".replace("__S__", schema)


@pytest_asyncio.fixture
async def provisioned_schema() -> AsyncIterator[tuple[str, str, str, str]]:
    admin_dsn, runtime_dsn, verifier_dsn = _require_pg_dsns()
    schema = f"kest_bdd_{uuid.uuid4().hex[:8]}"
    ddl_res = RUNNER.invoke(
        app, ["db", "schema", "--backend", "postgres", "--schema", schema, "--partitioned"]
    )
    assert ddl_res.exit_code == 0, ddl_res.stdout
    async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as conn:
        await conn.execute(
            """
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kest_runtime_role') THEN
                    CREATE ROLE kest_runtime_role NOLOGIN;
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kest_verifier_role') THEN
                    CREATE ROLE kest_verifier_role NOLOGIN;
                END IF;
            END
            $$;
            """
        )
        await conn.execute(ddl_res.stdout)
        await conn.execute(_grant_sql(schema))
    try:
        yield schema, admin_dsn, runtime_dsn, verifier_dsn
    finally:
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as conn:
            await conn.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema))
            )


@pytest.mark.asyncio
async def test_uj_pg_01_stateless_multi_replica_concurrency_and_replay(
    provisioned_schema: tuple[str, str, str, str],
) -> None:
    """CUJ 1: Multi-replica unseen seq=0 races, CoI enforcement, and cross-pod JTI replay DENY."""
    schema, _, runtime_dsn, _ = provisioned_schema
    env = _make_bdd_bundle()
    now_utc = 1_700_000_000

    s1 = PostgresCoalescedStore.from_conninfo(
        runtime_dsn,
        schema=schema,
        agent_id="agent-a",
        worker_instance_id="pod-1",
        clock_override=lambda: now_utc,
    )
    s2 = PostgresCoalescedStore.from_conninfo(
        runtime_dsn,
        schema=schema,
        agent_id="agent-a",
        worker_instance_id="pod-2",
        clock_override=lambda: now_utc,
    )
    await s1.initialize()
    await s2.initialize()
    try:
        rt1 = KestRuntime.from_bundle(
            env["trust_json"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["la_signer"],
            coordinator=CoalescedCommitCoordinator(s1),
            clock=lambda: now_utc,
        )
        rt2 = KestRuntime.from_bundle(
            env["trust_json"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["la_signer"],
            coordinator=CoalescedCommitCoordinator(s2),
            clock=lambda: now_utc,
        )
        sid = f"sess-{now_utc}-{uuid.uuid4().hex}"
        sess1, sess2 = rt1.new_session(sid), rt2.new_session(sid)

        async def _crm(rt: KestRuntime, sess: Any, tool: str) -> str:
            try:
                async with rt.guard(sess, tool, {"id": 1}):
                    return "ALLOW"
            except KestDeniedError as exc:
                return exc.code.value

        coi_outcomes = await asyncio.gather(_crm(rt1, sess1, "crm_a"), _crm(rt2, sess2, "crm_b"))
        assert sorted(coi_outcomes) == ["ALLOW", DenialCode.CHINESE_WALL_CONFLICT.value]

        payload = {"to": "ops@example.com"}
        approval = _sign_approval(
            env,
            jti="bdd-jti-1",
            session_id=sid,
            tool_id="send_ext",
            payload=payload,
            now_utc=now_utc,
        )

        async def _egress(rt: KestRuntime, sess: Any) -> str:
            try:
                async with rt.guard(sess, "send_ext", payload, approval_jws=approval):
                    return "ALLOW"
            except KestDeniedError as exc:
                return exc.code.value

        rep_outcomes = await asyncio.gather(_egress(rt1, sess1), _egress(rt2, sess2))
        assert sorted(rep_outcomes) == ["ALLOW", DenialCode.APPROVAL_REPLAYED.value]
        entries = await s1.read_session_entries(sid)
        assert [e.seq for e in entries] == list(range(len(entries)))
        vr = json.loads(
            kest_kernel.verify_ledger_chain(env["trust_json"], [e.jws_compact for e in entries], [])
        )
        assert vr["merkle_verified"] is True
    finally:
        await s1.close()
        await s2.close()


@pytest.mark.asyncio
async def test_uj_pg_02_injected_pool_lifecycle_and_scrubbed_errors(
    provisioned_schema: tuple[str, str, str, str],
) -> None:
    """CUJ 2: Caller-injected pool (owns_pool=False, min_size=0), telemetry, and scrubbed errors."""
    schema, _, runtime_dsn, _ = provisioned_schema
    mr = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[mr])
    tel = KestTelemetry(meter_provider=mp)

    pool: AsyncConnectionPool[Any] = AsyncConnectionPool(
        conninfo=runtime_dsn, min_size=0, max_size=2, open=False, kwargs={"prepare_threshold": None}
    )
    await pool.open(wait=True)
    now_utc = 1_700_000_000
    store = PostgresCoalescedStore(
        pool,
        schema=schema,
        agent_id="agent-a",
        telemetry=tel,
        clock_override=lambda: now_utc,
        owns_pool=False,
    )
    env = _make_bdd_bundle()
    await store.initialize()
    assert await store.check_readiness() is True
    assert store.health_status()["owns_pool"] is False
    rt = KestRuntime.from_bundle(
        env["trust_json"],
        env["m_jws"],
        env["p_jws"],
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["la_signer"],
        coordinator=CoalescedCommitCoordinator(store),
        clock=lambda: now_utc,
        telemetry=tel,
    )
    sess = rt.new_session(f"sess-{now_utc}-{uuid.uuid4().hex}")
    async with rt.guard(sess, "read_pub", {"q": 1}):
        pass
    metrics_data = mr.get_metrics_data()
    assert metrics_data is not None
    pg_wait_points = [
        dp
        for rm in metrics_data.resource_metrics
        for sm in rm.scope_metrics
        for m in sm.metrics
        if m.name == "kest_postgres_pool_wait_duration_ms"
        for dp in m.data.data_points
    ]
    assert pg_wait_points and all(
        dict(dp.attributes or {}).get("store") == "postgres" for dp in pg_wait_points
    )
    await store.close()
    assert pool.closed is False  # caller keeps pool ownership
    await pool.close()

    # Unreachable bad DSN scrubs credentials from KestDeniedError.detail
    bad_store = PostgresCoalescedStore.from_conninfo(
        "postgresql://admin:UltraSecretPw123@127.0.0.1:1/kest_test?sslmode=disable",
        schema=schema,
        pool_timeout=1.0,
    )
    with pytest.raises(KestDeniedError) as exc_bad:
        await bad_store.initialize()
    assert exc_bad.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
    assert "UltraSecretPw123" not in (exc_bad.value.detail or "")
    assert bad_store.health_status()["closed"] is True


@pytest.mark.asyncio
async def test_uj_pg_03_zero_ddl_and_least_privilege_enforcement(
    provisioned_schema: tuple[str, str, str, str],
) -> None:
    """CUJ 3: Partitioned CLI DDL provisioned externally; runtime role blocked from ledger mutations."""
    schema, admin_dsn, runtime_dsn, _ = provisioned_schema
    async with await psycopg.AsyncConnection.connect(runtime_dsn, autocommit=True) as rconn:
        tbl = sql.SQL("{}.{}").format(sql.Identifier(schema), sql.Identifier("ledger_entries"))
        for stmt in (
            sql.SQL("UPDATE {} SET event_kind = 'FORGED'").format(tbl),
            sql.SQL("DELETE FROM {}").format(tbl),
            sql.SQL("TRUNCATE {}").format(tbl),
        ):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                await rconn.execute(stmt)

    # Confirm schema_version mismatch fails closed
    bad_schema = f"kest_bad_{uuid.uuid4().hex[:8]}"
    ddl = RUNNER.invoke(app, ["db", "schema", "--backend", "postgres", "--schema", bad_schema])
    async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as aconn:
        await aconn.execute(ddl.stdout)
        await aconn.execute(_grant_sql(bad_schema))
        await aconn.execute(
            sql.SQL("UPDATE {}.kest_schema_version SET schema_version = 42").format(
                sql.Identifier(bad_schema)
            )
        )
    try:
        bs = PostgresCoalescedStore.from_conninfo(
            runtime_dsn, schema=bad_schema, agent_id="agent-a"
        )
        with pytest.raises(KestDeniedError) as exc_ver:
            await bs.initialize()
        assert exc_ver.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
    finally:
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as aconn:
            await aconn.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(bad_schema))
            )


@pytest.mark.asyncio
async def test_uj_pg_04_prune_skip_locked_and_reclaimed_lease_fencing(
    provisioned_schema: tuple[str, str, str, str],
) -> None:
    """CUJ 4: Reclaimed stalled lease returns EXECUTION_PERMIT_MISSING without store errors; pruning seals IDs."""
    schema, admin_dsn, runtime_dsn, _ = provisioned_schema
    env = _make_bdd_bundle()
    now_box = [1_700_000_000]
    mr = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[mr])
    tel = KestTelemetry(meter_provider=mp)

    sa = PostgresCoalescedStore.from_conninfo(
        runtime_dsn,
        schema=schema,
        agent_id="agent-a",
        worker_instance_id="w-a",
        session_ttl_seconds=60,
        lease_ttl_seconds=10,
        opportunistic_prune_cooldown_seconds=None,
        clock_override=lambda: now_box[0],
        telemetry=tel,
    )
    sb = PostgresCoalescedStore.from_conninfo(
        runtime_dsn,
        schema=schema,
        agent_id="agent-a",
        worker_instance_id="w-b",
        session_ttl_seconds=60,
        lease_ttl_seconds=10,
        opportunistic_prune_cooldown_seconds=None,
        clock_override=lambda: now_box[0],
        telemetry=tel,
    )
    await sa.initialize()
    await sb.initialize()
    try:
        rta = KestRuntime.from_bundle(
            env["trust_json"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["la_signer"],
            coordinator=CoalescedCommitCoordinator(sa),
            clock=lambda: now_box[0],
            telemetry=tel,
        )
        rtb = KestRuntime.from_bundle(
            env["trust_json"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["la_signer"],
            coordinator=CoalescedCommitCoordinator(sb),
            clock=lambda: now_box[0],
            telemetry=tel,
        )
        sid = f"sess-{now_box[0]}-{uuid.uuid4().hex}"
        s_a, s_b = rta.new_session(sid), rtb.new_session(sid)

        with pytest.raises(KestDeniedError) as exc_late:
            async with rta.guard(s_a, "crm_a", {"id": 1}):
                now_box[0] += 15
                async with rtb.guard(s_b, "read_pub", {"q": 1}):
                    pass
        assert exc_late.value.code == DenialCode.EXECUTION_PERMIT_MISSING
        assert _metric_total(mr, "kest_lease_reclaimed_late_arrivals_total") == 1.0
        assert _metric_total(mr, "kest_store_errors_total") == 0.0

        now_box[0] += 120
        pr = await sa.prune_expired(batch_size=50)
        assert isinstance(pr, PruneResult) and pr.sessions_pruned == 1
        # Even after tombstone deletion, generated ID remains sealed via pruned_watermarks
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as aconn:
            await aconn.execute(
                sql.SQL("DELETE FROM {}.session_tombstones").format(sql.Identifier(schema))
            )
        with pytest.raises(KestDeniedError) as exc_sealed:
            async with rta.guard(s_a, "read_pub", {"q": 2}):
                pass
        assert exc_sealed.value.code == DenialCode.SESSION_LOCKED
    finally:
        await sa.close()
        await sb.close()


async def _seed_handoff_pair(
    schema: str, runtime_dsn: str, env: dict[str, Any], now_utc: int
) -> str:
    sa = PostgresCoalescedStore.from_conninfo(
        runtime_dsn, schema=schema, agent_id="agent-a", clock_override=lambda: now_utc
    )
    sb = PostgresCoalescedStore.from_conninfo(
        runtime_dsn, schema=schema, agent_id="agent-b", clock_override=lambda: now_utc
    )
    await sa.initialize()
    await sb.initialize()
    try:
        rta = KestRuntime.from_bundle(
            env["trust_json"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["la_signer"],
            coordinator=CoalescedCommitCoordinator(sa),
            clock=lambda: now_utc,
        )
        rtb = KestRuntime.from_bundle(
            env["trust_json"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-b",
            workload_signer=env["w_signer"],
            ledger_signer=env["lb_signer"],
            coordinator=CoalescedCommitCoordinator(sb),
            clock=lambda: now_utc,
        )
        s_a = rta.new_session(f"sess-{now_utc}-{uuid.uuid4().hex}")
        async with rta.guard(s_a, "read_pub", {"q": 1}):
            pass
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "agent-b", "{}")
        lin = await rta.handoff_out(s_a, child_scope_id="hop-b", subject_agent_id="agent-b")
        pop = await rta.identity_verifier.sign_pop(
            "agent-a", "agent-b", rta.ring.current.manifest_digest, req_sha, now_utc
        )
        s_b = await rtb.handoff_in(
            target_aud="agent-b", request_sha256=req_sha, lineage_jws=lin, pop_jws=pop
        )
        async with rtb.guard(s_b, "crm_a", {"doc": 1}):
            pass
        return s_a.session_id
    finally:
        await sa.close()
        await sb.close()


async def _export_jsonl_snapshot(
    schema: str, verifier_dsn: str, ledger_jsonl: Path, state_jsonl: Path
) -> None:
    async with await psycopg.AsyncConnection.connect(verifier_dsn, autocommit=False) as vconn:
        await vconn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        cur_l = await vconn.execute(
            sql.SQL(
                "SELECT row_to_json(t) FROM (SELECT * FROM {}.ledger_entries "
                "ORDER BY agent_id, session_id, seq, entry_id) t"
            ).format(sql.Identifier(schema))
        )
        ledger_jsonl.write_text(
            "\n".join(json.dumps(r[0]) for r in await cur_l.fetchall()) + "\n", encoding="utf-8"
        )
        cur_s = await vconn.execute(
            sql.SQL("SELECT row_to_json(t) FROM (SELECT * FROM {}.session_state) t").format(
                sql.Identifier(schema)
            )
        )
        state_jsonl.write_text(
            "\n".join(json.dumps(r[0]) for r in await cur_s.fetchall()) + "\n", encoding="utf-8"
        )
        await vconn.rollback()


@pytest.mark.asyncio
async def test_uj_pg_05_cli_verify_explain_and_jsonl_snapshot(
    provisioned_schema: tuple[str, str, str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CUJ 5: Live read-only PG + JSONL CLI verify/explain with witnessed_peer and active heads."""
    schema, _admin_dsn, runtime_dsn, verifier_dsn = provisioned_schema
    env = _make_bdd_bundle()
    trust_path = tmp_path / "trust.json"
    trust_path.write_text(env["trust_json"], encoding="utf-8")
    session_id = await _seed_handoff_pair(schema, runtime_dsn, env, 1_700_000_000)

    monkeypatch.setenv("BDD_PG_VERIFIER_DSN", verifier_dsn)
    v_live = RUNNER.invoke(
        app,
        [
            "verify",
            "--pg-dsn-env",
            "BDD_PG_VERIFIER_DSN",
            "--schema",
            schema,
            "--trust-bundle",
            str(trust_path),
            "--json",
        ],
    )
    assert v_live.exit_code == 0, v_live.stdout
    v_json = json.loads(v_live.stdout)
    assert v_json["merkle_verified"] is True
    assert v_json["completeness_scope"] == "active_heads_checked"
    assert v_json["segment_chain_verified"] is None
    assert len(v_json["witness_checks"]) >= 1

    e_ambig = RUNNER.invoke(
        app,
        [
            "explain",
            "--pg-dsn-env",
            "BDD_PG_VERIFIER_DSN",
            "--schema",
            schema,
            "--session-id",
            session_id,
            "--trust-bundle",
            str(trust_path),
            "--json",
        ],
    )
    assert e_ambig.exit_code == 2 and "multiple agent_id" in e_ambig.output

    e_live = RUNNER.invoke(
        app,
        [
            "explain",
            "--pg-dsn-env",
            "BDD_PG_VERIFIER_DSN",
            "--schema",
            schema,
            "--session-id",
            session_id,
            "--agent-id",
            "agent-a",
            "--trust-bundle",
            str(trust_path),
            "--json",
        ],
    )
    assert e_live.exit_code == 0, e_live.output
    assert json.loads(e_live.stdout)["causal_summary"]["session_state_complete"] is True

    ledger_jsonl = tmp_path / "ledger.jsonl"
    state_jsonl = tmp_path / "state.jsonl"
    await _export_jsonl_snapshot(schema, verifier_dsn, ledger_jsonl, state_jsonl)

    v_jsonl = RUNNER.invoke(
        app,
        [
            "verify",
            "--jsonl",
            str(ledger_jsonl),
            "--session-state-jsonl",
            str(state_jsonl),
            "--trust-bundle",
            str(trust_path),
            "--json",
        ],
    )
    assert v_jsonl.exit_code == 0, v_jsonl.stdout
    assert json.loads(v_jsonl.stdout)["completeness_scope"] == "active_heads_checked"


@pytest.mark.asyncio
async def test_uj_pg_06_tampering_truncation_and_witness_defense(
    provisioned_schema: tuple[str, str, str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CUJ 6: Relabeled agent_id signer mismatch and truncated co-resident witness defense."""
    schema, _admin_dsn, runtime_dsn, verifier_dsn = provisioned_schema
    env = _make_bdd_bundle()
    trust_path = tmp_path / "trust.json"
    trust_path.write_text(env["trust_json"], encoding="utf-8")
    await _seed_handoff_pair(schema, runtime_dsn, env, 1_700_000_000)
    # Also seed an independent agent-b session so relabeling it into agent-a passes Rust
    # per-session checks and specifically triggers post-Rust issuer_id/kid partition failure.
    sb_ind = PostgresCoalescedStore.from_conninfo(
        runtime_dsn, schema=schema, agent_id="agent-b", clock_override=lambda: 1_700_000_000
    )
    await sb_ind.initialize()
    try:
        rtb_ind = KestRuntime.from_bundle(
            env["trust_json"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-b",
            workload_signer=env["w_signer"],
            ledger_signer=env["lb_signer"],
            coordinator=CoalescedCommitCoordinator(sb_ind),
            clock=lambda: 1_700_000_000,
        )
        ind_s = rtb_ind.new_session(f"sess-{1_700_000_000}-{uuid.uuid4().hex}")
        async with rtb_ind.guard(ind_s, "read_pub", {"q": 42}):
            pass
    finally:
        await sb_ind.close()

    ledger_jsonl = tmp_path / "ledger.jsonl"
    state_jsonl = tmp_path / "state.jsonl"
    await _export_jsonl_snapshot(schema, verifier_dsn, ledger_jsonl, state_jsonl)

    raw_rows = [
        json.loads(line)
        for line in ledger_jsonl.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    tampered_rows = []
    for rr in raw_rows:
        copy = dict(rr)
        if copy["agent_id"] == "agent-b" and copy["session_id"] == ind_s.session_id:
            copy["agent_id"] = "agent-a"
        tampered_rows.append(copy)
    tampered_rows.sort(key=lambda r: (r["agent_id"], r["session_id"], r["seq"], r["entry_id"]))
    tampered_path = tmp_path / "tampered.jsonl"
    tampered_path.write_text(
        "\n".join(json.dumps(r) for r in tampered_rows) + "\n", encoding="utf-8"
    )

    v_tamp = RUNNER.invoke(
        app,
        ["verify", "--jsonl", str(tampered_path), "--trust-bundle", str(trust_path), "--json"],
    )
    assert v_tamp.exit_code == 1
    assert any(
        "inconsistent issuer_id/kid" in f["reason"] for f in json.loads(v_tamp.stdout)["failures"]
    )

    # Deleting seq=0 from agent-a must fail --agent-id agent-b verification via full witness chain check
    trunc_rows = [r for r in raw_rows if not (r["agent_id"] == "agent-a" and r["seq"] == 0)]
    trunc_path = tmp_path / "trunc_coresident.jsonl"
    trunc_path.write_text("\n".join(json.dumps(r) for r in trunc_rows) + "\n", encoding="utf-8")
    v_trunc = RUNNER.invoke(
        app,
        [
            "verify",
            "--jsonl",
            str(trunc_path),
            "--agent-id",
            "agent-b",
            "--trust-bundle",
            str(trust_path),
            "--json",
        ],
    )
    assert v_trunc.exit_code == 1, v_trunc.stdout
    assert json.loads(v_trunc.stdout)["merkle_verified"] is False
    monkeypatch.delenv("BDD_PG_VERIFIER_DSN", raising=False)
