from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any, Self

import kest_kernel
import psycopg
import pytest
import pytest_asyncio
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
from kest_runtime.stores._engine import NeedRetryEvalError
from kest_runtime.stores._postgres_schema import (
    POSTGRES_SCHEMA_VERSION,
    render_postgres_schema_sql,
    validate_pg_schema_name,
)
from kest_runtime.stores.base import (
    LedgerRecord,
    LedgerSignInput,
)
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from psycopg import sql
from psycopg_pool import AsyncConnectionPool, PoolTimeout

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


def _make_bundle_env() -> dict[str, Any]:
    m_priv, m_pub_json = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub_json = kest_kernel.generate_keypair("EdDSA")
    a_priv, a_pub_json = kest_kernel.generate_keypair("ES256")
    l_priv, l_pub_json = kest_kernel.generate_keypair("EdDSA")
    w_priv, w_pub_json = kest_kernel.generate_keypair("EdDSA")
    trust_json = json.dumps(
        {
            "schema_version": "2.0",
            "bundle_id": "pg-test-bundle",
            "manifest_signers": [
                {
                    "kid": "m1",
                    "alg": "EdDSA",
                    "jwk": json.loads(m_pub_json),
                    "not_after": 2_000_000_000,
                }
            ],
            "policy_signers": [
                {
                    "kid": "p1",
                    "alg": "EdDSA",
                    "jwk": json.loads(p_pub_json),
                    "not_after": 2_000_000_000,
                }
            ],
            "approval_signers": [
                {
                    "kid": "a1",
                    "alg": "ES256",
                    "jwk": json.loads(a_pub_json),
                    "not_after": 2_000_000_000,
                }
            ],
            "ledger_verifiers": [
                {
                    "kid": "l1",
                    "issuer_id": "pg-test-svc",
                    "alg": "EdDSA",
                    "jwk": json.loads(l_pub_json),
                    "not_after": 2_000_000_000,
                }
            ],
        }
    )
    manifest = {
        "schema_version": "2.0",
        "bundle_epoch": 5,
        "revocation_epoch": 5,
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
            agent_name: {
                "identities": [
                    {
                        "kid": "w1",
                        "alg": "EdDSA",
                        "jwk": json.loads(w_pub_json),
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
            for agent_name in ("agent-a", "agent-b")
        },
    }
    policy = {
        "schema_version": "2.0",
        "bundle_epoch": 5,
        "revocation_epoch": 5,
        "exp": 1_900_000_000,
        "cedar_schema_sha256": SCHEMA_SHA,
        "cedar_policies": (
            '@id("allow-safe") permit(principal, action == Kest::Action::"ToolCall", resource)\n'
            '  unless { resource.egress_class == "explicit_egress" };\n'
            '@id("allow-egress-approved") permit(principal, action == Kest::Action::"ToolCall", resource)\n'
            '  when { resource.egress_class == "explicit_egress" && context.has_valid_approval };\n'
            '@id("allow-handoff-out") permit(principal, action == Kest::Action::"HandoffOut", resource);'
        ),
    }
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", m_priv, json.dumps(manifest)
    )
    p_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p1", "EdDSA", p_priv, json.dumps(policy)
    )
    return {
        "trust": trust_json,
        "a_priv": a_priv,
        "m_jws": m_jws,
        "p_jws": p_jws,
        "manifest": manifest,
        "w_signer": SignerConfig(kid="w1", alg="EdDSA", private_pkcs8_pem=w_priv),
        "l_signer": SignerConfig(
            kid="l1", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id="pg-test-svc"
        ),
    }


def _make_entry_signer(l_signer: SignerConfig) -> Callable[[LedgerSignInput], str]:
    def _sign(inp: LedgerSignInput) -> str:
        payload: dict[str, Any] = {
            "schema_version": "2.0",
            "issuer_id": l_signer.issuer_id,
            "kid": l_signer.kid,
            "entry_id": inp.entry_id,
            "session_id": inp.session_id,
            "scope_id": inp.scope_id,
            "seq": inp.seq,
            "parent_hashes": list(inp.parent_hashes),
            "event_kind": inp.event_kind,
            "action_kind": inp.action_kind,
            "denial_code": inp.denial_code,
            "tool_id": inp.tool_id,
            "zone_id": inp.zone_id,
            "bundle_epoch": inp.bundle_epoch,
            "manifest_digest": inp.manifest_digest,
            "enforcement_mode": inp.enforcement_mode,
            "matched_cedar_rule_ids": list(inp.matched_cedar_rule_ids),
            "payload_sha256": inp.payload_sha256,
            "created_at_utc": inp.created_at_utc,
        }
        if inp.approval_jti is not None:
            payload["approval_jti"] = inp.approval_jti
        if inp.approver_kid is not None:
            payload["approver_kid"] = inp.approver_kid
        if inp.witnessed_peer is not None:
            payload["witnessed_peer"] = inp.witnessed_peer
        return kest_kernel.sign_jws_jcs(
            "application/kest-entry+jws",
            l_signer.kid,
            l_signer.alg,
            l_signer.private_pkcs8_pem,
            json.dumps(payload),
        )

    return _sign


def _make_approval(
    env: dict[str, Any],
    *,
    jti: str,
    session_id: str,
    agent_id: str = "agent-a",
    tool_id: str,
    payload: dict[str, Any],
    now_utc: int,
) -> str:
    payload_sha = hashlib.sha256(kest_kernel.canonicalize_jcs(json.dumps(payload))).hexdigest()
    claims = {
        "schema_version": "2.0",
        "kid": "a1",
        "jti": jti,
        "agent_id": agent_id,
        "session_id": session_id,
        "tool_id": tool_id,
        "args_sha256": payload_sha,
        "iat": now_utc - 5,
        "exp": now_utc + 300,
    }
    return kest_kernel.sign_jws_jcs(
        "application/kest-approval+jws", "a1", "ES256", str(env["a_priv"]), json.dumps(claims)
    )


def _metric_value(reader: InMemoryMetricReader, name: str) -> int | float:
    total: float = 0.0
    data = reader.get_metrics_data()
    if data is None:
        return total
    for rm in data.resource_metrics:
        for sm in rm.scope_metrics:
            for m in sm.metrics:
                if m.name == name:
                    for dp in m.data.data_points:
                        val = getattr(dp, "value", None)
                        if isinstance(val, (int, float)):
                            total += float(val)
                        else:
                            total += float(getattr(dp, "count", 0))
    return total


def _require_pg_dsns() -> tuple[str, str, str]:
    admin = os.environ.get("KEST_TEST_PG_ADMIN_DSN", "").strip()
    runtime = os.environ.get("KEST_TEST_PG_DSN", "").strip()
    verifier = os.environ.get("KEST_TEST_PG_VERIFIER_DSN", "").strip()
    require = os.environ.get("KEST_CI_REQUIRE_PG", "").strip() == "1"
    if not admin or not runtime:
        msg = "KEST_TEST_PG_ADMIN_DSN and KEST_TEST_PG_DSN must be set for live PostgreSQL tests"
        if require:
            pytest.fail(msg)
        pytest.skip(msg)
    return admin, runtime, verifier


_GRANT_SQL_TEMPLATE = """
GRANT USAGE ON SCHEMA __SCHEMA__ TO kest_runtime_role;
GRANT SELECT ON __SCHEMA__.kest_schema_version TO kest_runtime_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    __SCHEMA__.session_state,
    __SCHEMA__.unpersisted_handoff_heads,
    __SCHEMA__.consumed_jtis,
    __SCHEMA__.epoch_watermarks,
    __SCHEMA__.pruned_watermarks,
    __SCHEMA__.inflight_intents,
    __SCHEMA__.session_tombstones
  TO kest_runtime_role;
GRANT SELECT, INSERT ON __SCHEMA__.ledger_entries TO kest_runtime_role;
REVOKE UPDATE, DELETE, TRUNCATE ON __SCHEMA__.ledger_entries FROM kest_runtime_role;
GRANT USAGE ON SCHEMA __SCHEMA__ TO kest_verifier_role;
GRANT SELECT ON ALL TABLES IN SCHEMA __SCHEMA__ TO kest_verifier_role;
"""


def _grant_sql(schema: str) -> str:
    return _GRANT_SQL_TEMPLATE.replace("__SCHEMA__", validate_pg_schema_name(schema))


@pytest_asyncio.fixture
async def pg_schema() -> AsyncIterator[tuple[str, str, str]]:
    admin_dsn, runtime_dsn, _ = _require_pg_dsns()
    schema = f"kest_t_{uuid.uuid4().hex[:8]}"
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
        await conn.execute(render_postgres_schema_sql(schema))
        await conn.execute(_grant_sql(schema))
    try:
        yield schema, admin_dsn, runtime_dsn
    finally:
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as conn:
            await conn.execute(f"DROP SCHEMA IF EXISTS {schema} CASCADE")


# ---------------------------------------------------------------------------
# Offline unit tests (deterministic edge cases; zero Docker requirement)
# ---------------------------------------------------------------------------


class _FakeCursor:
    def __init__(self, rows: list[tuple[Any, ...]] | None = None) -> None:
        self._rows = list(rows or [])

    async def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class _FakeConn:
    def __init__(self, handler: Callable[[str, tuple[Any, ...] | None], Any]) -> None:
        self._handler = handler

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[None]:
        yield

    @asynccontextmanager
    async def pipeline(self) -> AsyncIterator[None]:
        yield

    async def execute(self, query: Any, params: tuple[Any, ...] | None = None) -> _FakeCursor:
        sql_text = query.as_string(None) if hasattr(query, "as_string") else str(query)
        result = self._handler(sql_text, params)
        if isinstance(result, Exception):
            raise result
        if isinstance(result, _FakeCursor):
            return result
        return _FakeCursor(result)


class _FakePool:
    def __init__(
        self,
        handler: Callable[[str, tuple[Any, ...] | None], Any],
        *,
        open_exc: Exception | None = None,
        stats: dict[str, Any] | None = None,
    ) -> None:
        self._handler = handler
        self._open_exc = open_exc
        self._stats = stats
        self.opened = False
        self.closed = False

    async def open(self, wait: bool = True) -> None:
        _ = wait
        if self._open_exc is not None:
            raise self._open_exc
        self.opened = True

    async def close(self) -> None:
        self.closed = True

    def get_stats(self) -> dict[str, Any]:
        return dict(self._stats or {})

    @asynccontextmanager
    async def connection(self) -> AsyncIterator[_FakeConn]:
        yield _FakeConn(self._handler)


def test_schema_validation_and_ddl_contract() -> None:
    assert validate_pg_schema_name("kest") == "kest"
    assert validate_pg_schema_name("_audit_2") == "_audit_2"
    for bad in ("", "Kest", "1kest", "kest-prod", "a;drop", "a" * 64):
        with pytest.raises(ValueError, match="Invalid PostgreSQL schema name"):
            validate_pg_schema_name(bad)

    plain = render_postgres_schema_sql("kest")
    assert "PARTITION BY RANGE" not in plain
    assert "tx_id" not in plain and "xid8" not in plain
    assert "SET search_path" not in plain
    assert "app.kest_agent_id" not in plain
    assert "REVOKE UPDATE, DELETE, TRUNCATE ON kest.ledger_entries" in plain
    assert plain.count("CREATE POLICY kest_agent_isolation_") == 8

    part = render_postgres_schema_sql("custom_s", partitioned=True)
    assert "PARTITION BY RANGE (created_at_utc)" in part
    assert "custom_s.ledger_entries_default" in part


def test_constructor_validation_and_from_conninfo_pool_kwargs() -> None:
    dummy_pool: Any = _FakePool(lambda _q, _p: [])
    with pytest.raises(ValueError, match="session_ttl_seconds"):
        PostgresCoalescedStore(dummy_pool, session_ttl_seconds=0)
    with pytest.raises(ValueError, match="session_ttl_seconds"):
        PostgresCoalescedStore(dummy_pool, session_ttl_seconds=True)
    with pytest.raises(ValueError, match="max_retries"):
        PostgresCoalescedStore(dummy_pool, max_retries=-1)
    with pytest.raises(ValueError, match="opportunistic_prune_cooldown_seconds"):
        PostgresCoalescedStore(dummy_pool, opportunistic_prune_cooldown_seconds=5.0)
    with pytest.raises(ValueError, match="opportunistic_prune_cooldown_seconds"):
        PostgresCoalescedStore(dummy_pool, opportunistic_prune_cooldown_seconds=float("nan"))
    with pytest.raises(ValueError, match="opportunistic_prune_cooldown_seconds"):
        PostgresCoalescedStore(dummy_pool, opportunistic_prune_cooldown_seconds=True)
    with pytest.raises(ValueError, match="base_delay_seconds"):
        PostgresCoalescedStore(dummy_pool, base_delay_seconds=0.5, max_delay_seconds=0.1)
    with pytest.raises(ValueError, match="worker_instance_id"):
        PostgresCoalescedStore(dummy_pool, worker_instance_id="bad\x00worker")

    for bad_key in ("conninfo", "open", "timeout", "min_size", "max_size", "max_lifetime"):
        with pytest.raises(ValueError, match="reserved pool parameters"):
            PostgresCoalescedStore.from_conninfo(
                "postgresql://u:p@127.0.0.1:5432/db", pool_kwargs={bad_key: 1}
            )
    with pytest.raises(ValueError, match="must be a mapping"):
        PostgresCoalescedStore.from_conninfo(
            "postgresql://u:p@127.0.0.1:5432/db", pool_kwargs={"kwargs": "not-a-dict"}
        )

    store = PostgresCoalescedStore.from_conninfo(
        "postgresql://u:p@127.0.0.1:5432/db",
        schema="kest_app",
        pool_kwargs={"kwargs": {"prepare_threshold": 5, "application_name": "kest-test"}},
    )
    assert store._owns_pool is True
    assert store._pool.closed is True
    assert isinstance(store._pool.kwargs, dict)
    assert store._pool.kwargs["prepare_threshold"] is None
    assert store._pool.kwargs["application_name"] == "kest-test"
    assert store.health_status()["backend"] == "postgres"
    assert store.health_status()["initialized"] is False
    assert store.health_status()["last_prune_at_utc"] is None
    assert set(store.health_status().keys()) == {
        "backend",
        "initialized",
        "closed",
        "owns_pool",
        "schema",
        "agent_id",
        "last_prune_at_utc",
        "last_error",
        "pool_stats",
    }

    store.configure_identity("agent-a", "w-1")
    store.configure_identity("agent-a", "w-2")
    with pytest.raises(ValueError, match="cannot rebind"):
        store.configure_identity("agent-b")


@pytest.mark.asyncio
async def test_offline_init_guards_retries_scrubbing_and_prune_isolation() -> None:
    # 1. Server version < 140000 fails closed and closes owned pool
    old_pool = _FakePool(
        lambda q, _p: [(130010, POSTGRES_SCHEMA_VERSION)] if "server_version_num" in q else []
    )
    s_old = PostgresCoalescedStore(old_pool, owns_pool=True)  # type: ignore[arg-type]
    with pytest.raises(KestDeniedError) as exc_old:
        await s_old.initialize()
    assert exc_old.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
    assert old_pool.closed is True

    # 2. Empty kest_schema_version fails closed
    empty_pool = _FakePool(lambda _q, _p: [])
    s_empty = PostgresCoalescedStore(empty_pool)  # type: ignore[arg-type]
    with pytest.raises(KestDeniedError) as exc_empty:
        await s_empty.initialize()
    assert exc_empty.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
    assert empty_pool.closed is False

    # 3. Wrong schema_version fails closed
    bad_ver_pool = _FakePool(lambda q, _p: [(170000, 99)] if "server_version_num" in q else [])
    s_ver = PostgresCoalescedStore(bad_ver_pool)  # type: ignore[arg-type]
    with pytest.raises(KestDeniedError) as exc_ver:
        await s_ver.initialize()
    assert "99" in (exc_ver.value.detail or "")

    # Verify scrub_store_error handles uppercase DSN schemes and '@' inside passwords (MINOR-1)
    from kest_runtime.stores._scrub import scrub_store_error

    scrubbed = scrub_store_error(
        "failed POSTGRESQL://admin:p@ssword@db.internal:5432/kest?sslpassword=secret#frag"
    )
    assert "p@ssword" not in scrubbed
    assert "secret" not in scrubbed
    assert "frag" not in scrubbed
    assert "***@" in scrubbed

    # Verify non-psycopg IAM/OAuth SDK exception fails closed with scrubbed detail (MAJOR-4)
    class _IamTokenError(Exception):
        pass

    class _BoomConn:
        prepare_threshold: int | None = 5

        async def __aenter__(self) -> Self:
            raise _IamTokenError("oauth failed https://tok:supersecret@auth.example/token")

        async def __aexit__(self, *_: object) -> None:
            return None

    class _BoomPool:
        closed = False

        async def open(self, wait: bool = True) -> None:
            return None

        async def close(self) -> None:
            self.closed = True

        def connection(self) -> _BoomConn:
            return _BoomConn()

    s_boom = PostgresCoalescedStore(_BoomPool(), agent_id="agent-a", owns_pool=True)  # type: ignore[arg-type]
    with pytest.raises(KestDeniedError) as exc_boom:
        await s_boom.initialize()
    assert exc_boom.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
    assert "supersecret" not in (exc_boom.value.detail or "")
    assert s_boom.health_status()["closed"] is True

    # 4. initialize() succeeds when agent_id is None; per-agent methods fail closed until bound
    ok_pool = _FakePool(
        lambda q, _p: (
            [(170000, POSTGRES_SCHEMA_VERSION)]
            if "server_version_num" in q
            else [(POSTGRES_SCHEMA_VERSION,)]
            if "kest_schema_version" in q
            else [(1_700_000_000,)]
            if "clock_timestamp" in q
            else []
        )
    )
    # Verify explicit worker_instance_id is NOT overwritten by KestRuntime default (MAJOR-2)
    s_explicit = PostgresCoalescedStore(ok_pool, agent_id="agent-a", worker_instance_id="pod-42")  # type: ignore[arg-type]
    s_explicit.configure_identity("agent-a", "kest-worker")
    assert s_explicit._worker_instance_id == "pod-42"

    # Verify internal_io_scope() is active during pool/query I/O and inactive outside (MAJOR-5)
    from kest_runtime._internal_io import _KEST_INTERNAL_IO

    io_flags: list[bool] = []

    def _recording_handler(q: str, _p: Any) -> list[tuple[Any, ...]]:
        io_flags.append(bool(_KEST_INTERNAL_IO.get()))
        if "server_version_num" in q:
            return [(170000, POSTGRES_SCHEMA_VERSION)]
        if "kest_schema_version" in q:
            return [(POSTGRES_SCHEMA_VERSION,)]
        return []

    io_pool = _FakePool(_recording_handler)
    s_io = PostgresCoalescedStore(io_pool, agent_id="agent-a")  # type: ignore[arg-type]
    assert _KEST_INTERNAL_IO.get() is False
    await s_io.initialize()
    assert io_flags and all(io_flags)
    assert _KEST_INTERNAL_IO.get() is False

    # Verify caller-injected pool gets prepare_threshold coerced to None on acquire (MINOR-2)
    raw_conn = _FakeConn(
        lambda q, _p: [(170000, POSTGRES_SCHEMA_VERSION)] if "server_version_num" in q else []
    )
    raw_conn.prepare_threshold = 5  # type: ignore[attr-defined]

    class _PtPool:
        closed = False

        def connection(self) -> Any:
            class _Ctx:
                async def __aenter__(self) -> Any:
                    return raw_conn

                async def __aexit__(self, *_: object) -> None:
                    return None

            return _Ctx()

    s_pt = PostgresCoalescedStore(_PtPool(), agent_id="agent-a")  # type: ignore[arg-type]
    async with s_pt._acquire_connection() as coerced:
        assert coerced.prepare_threshold is None
    s_ok = PostgresCoalescedStore(ok_pool, agent_id=None)  # type: ignore[arg-type]
    await s_ok.initialize()
    assert await s_ok.check_readiness() is True
    with pytest.raises(KestDeniedError) as exc_unb:
        await s_ok.get_epoch_watermarks()
    assert exc_unb.value.code == DenialCode.SESSION_STORE_UNAVAILABLE

    # 5. Scrubbing on PoolTimeout + retry telemetry on SQLSTATE 40001 + NeedRetryEvalError bypass
    mr = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[mr])
    tel = KestTelemetry(meter_provider=mp)

    attempts = 0

    class _RetryErr(psycopg.OperationalError):
        sqlstate = "40001"

    def _retry_handler(q: str, _p: tuple[Any, ...] | None) -> Any:
        nonlocal attempts
        if "server_version_num" in q:
            return [(170000, POSTGRES_SCHEMA_VERSION)]
        if "clock_timestamp" in q:
            return [(1_700_000_000,)]
        if "epoch_watermarks" in q:
            attempts += 1
            if attempts == 1:
                return _RetryErr("serialization failure postgres://u:s3cr3t@h/db")
            return [(7, 3)]
        return []

    s_retry = PostgresCoalescedStore(
        _FakePool(_retry_handler),  # type: ignore[arg-type]
        agent_id="agent-a",
        base_delay_seconds=0.001,
        max_delay_seconds=0.002,
        telemetry=tel,
    )
    await s_retry.initialize()
    assert await s_retry.get_epoch_watermarks() == (7, 3)
    assert attempts == 2
    assert _metric_value(mr, "kest_postgres_tx_retries_total") == 1.0

    # NeedRetryEvalError bypasses retries
    bypass_calls = 0

    async def _need_retry(_conn: Any) -> Any:
        nonlocal bypass_calls
        bypass_calls += 1
        raise NeedRetryEvalError

    with pytest.raises(NeedRetryEvalError):
        await s_retry._run_with_retries(_need_retry, error_code=DenialCode.LEDGER_WRITE_FAILED)
    assert bypass_calls == 1

    # PoolTimeout is scrubbed in KestDeniedError.detail
    init_done = False

    def _timeout_handler(q: str, _p: tuple[Any, ...] | None) -> Any:
        if not init_done:
            if "server_version_num" in q:
                return [(170000, POSTGRES_SCHEMA_VERSION)]
            return []
        return PoolTimeout(
            "timeout connecting postgresql://admin:topsecret@10.0.0.1/kest password=pw"
        )

    s_timeout = PostgresCoalescedStore(
        _FakePool(_timeout_handler),  # type: ignore[arg-type]
        agent_id="agent-a",
    )
    await s_timeout.initialize()
    init_done = True
    assert await s_timeout.check_readiness() is False
    assert "topsecret" not in (s_timeout.health_status()["last_error"] or "")
    with pytest.raises(KestDeniedError) as exc_to:
        await s_timeout.get_epoch_watermarks()
    assert exc_to.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
    assert "topsecret" not in (exc_to.value.detail or "")

    # Opportunistic prune error is isolated and increments kest_store_errors_total
    def _prune_fail_handler(q: str, _p: tuple[Any, ...] | None) -> Any:
        if "server_version_num" in q:
            return [(170000, POSTGRES_SCHEMA_VERSION)]
        if "clock_timestamp" in q:
            return [(1_700_000_000,)]
        if "DELETE FROM" in q:
            return psycopg.OperationalError("deadlock")
        return []

    s_pfail = PostgresCoalescedStore(
        _FakePool(_prune_fail_handler),  # type: ignore[arg-type]
        agent_id="agent-a",
        max_retries=0,
        telemetry=tel,
    )
    await s_pfail.initialize()
    await s_pfail._maybe_opportunistic_prune()
    assert _metric_value(mr, "kest_store_errors_total") == 1.0


class _InMemoryPgBackend:
    """Minimal in-memory SQL interpreter for offline PostgresCoalescedStore branch coverage."""

    def __init__(self, now_utc: int = 1_700_000_000) -> None:
        self.now_utc = now_utc
        self.sessions: dict[tuple[str, str], tuple[Any, ...]] = {}
        self.inflight: dict[tuple[str, str], tuple[Any, ...]] = {}
        self.epochs: dict[str, tuple[int, int, int]] = {}
        self.pruned_wm: dict[str, tuple[int, int]] = {}
        self.tombstones: dict[tuple[str, str], tuple[int, int]] = {}
        self.handoffs: dict[tuple[str, str], tuple[str, int, str, int]] = {}
        self.jtis: dict[tuple[str, str, str], tuple[str, int]] = {}
        self.ledger: list[tuple[Any, ...]] = []

    def handle(self, q: str, params: tuple[Any, ...] | None) -> Any:
        p = params or ()
        if "current_setting('server_version_num')" in q:
            return [(170000, POSTGRES_SCHEMA_VERSION)]
        if "SELECT schema_version FROM" in q:
            return [(POSTGRES_SCHEMA_VERSION,)]
        if "clock_timestamp()" in q:
            return [(self.now_utc,)]
        if "set_config(" in q or "pg_advisory_xact_lock(" in q:
            return [(1,)]
        if "WITH doomed AS" in q and "session_tombstones" in q:
            doomed = [k for k, v in self.tombstones.items() if k[0] == p[0] and v[1] < p[1]][
                : int(p[2])
            ]
            for k in doomed:
                del self.tombstones[k]
            return [(k[1],) for k in doomed]
        if "WITH doomed AS" in q and "unpersisted_handoff_heads" in q:
            doomed = [k for k, v in self.handoffs.items() if k[0] == p[0] and v[3] < p[1]][
                : int(p[2])
            ]
            for k in doomed:
                del self.handoffs[k]
            return [(k[1],) for k in doomed]
        if "WITH doomed AS" in q and "consumed_jtis" in q:
            doomed_j = [k for k, v in self.jtis.items() if k[0] == p[0] and v[1] < p[1]][
                : int(p[2])
            ]
            for jk in doomed_j:
                del self.jtis[jk]
            return [(jk[2],) for jk in doomed_j]
        if "WITH doomed AS" in q and "session_state" in q:
            doomed_s = [
                k
                for k, v in self.sessions.items()
                if k[0] == p[0]
                and int(v[16]) < p[1]
                and not any(ik[0] == k[0] and iv[2] == k[1] for ik, iv in self.inflight.items())
            ][: int(p[2])]
            for k in doomed_s:
                del self.sessions[k]
            return [(k[1],) for k in doomed_s]
        if "FROM " in q and "session_state" in q and "SELECT session_id," in q:
            row = self.sessions.get((p[0], p[1]))
            return [row] if row is not None else []
        if "INSERT INTO" in q and "session_state" in q:
            # agent_id, session_id, schema_version, ...
            self.sessions[(p[0], p[1])] = p[1:]
            return []
        if "SELECT entry_id, session_id, scope_id," in q and "inflight_intents" in q:
            rows = [v[1:] for k, v in self.inflight.items() if k[0] == p[0] and v[2] == p[1]]
            return rows
        if "INSERT INTO" in q and "inflight_intents" in q:
            self.inflight[(p[0], p[1])] = p
            return []
        if "DELETE FROM" in q and "inflight_intents" in q:
            removed = self.inflight.pop((p[0], p[1]), None)
            if "RETURNING entry_id" in q:
                return [(removed[1],)] if removed is not None else []
            return []
        if "SELECT max_bundle_epoch," in q and "epoch_watermarks" in q:
            ep = self.epochs.get(p[0])
            return [(ep[0], ep[1])] if ep is not None else []
        if "INSERT INTO" in q and "epoch_watermarks" in q:
            old = self.epochs.get(p[0], (0, 0, 0))
            self.epochs[p[0]] = (max(old[0], p[1]), max(old[1], p[2]), max(old[2], p[3]))
            return []
        if "SELECT max_pruned_created_utc FROM" in q:
            pw = self.pruned_wm.get(p[0])
            return [(pw[0],)] if pw is not None else []
        if "INSERT INTO" in q and "pruned_watermarks" in q:
            old_pw = self.pruned_wm.get(p[0], (0, 0))
            self.pruned_wm[p[0]] = (max(old_pw[0], p[1]), max(old_pw[1], p[2]))
            return []
        if "SELECT 1 FROM" in q and "session_tombstones" in q:
            tb = self.tombstones.get((p[0], p[1]))
            return [(1,)] if tb is not None and tb[1] >= p[2] else []
        if "INSERT INTO" in q and "session_tombstones" in q:
            old_tb = self.tombstones.get((p[0], p[1]), (0, 0))
            self.tombstones[(p[0], p[1])] = (p[2], max(old_tb[1], p[3]))
            return []
        if "SELECT root_hash, next_seq, tip_hash FROM" in q:
            hf = self.handoffs.get((p[0], p[1]))
            return [(hf[0], hf[1], hf[2])] if hf is not None else []
        if "INSERT INTO" in q and "unpersisted_handoff_heads" in q:
            self.handoffs[(p[0], p[1])] = (p[2], p[3], p[4], p[5])
            return []
        if "DELETE FROM" in q and "unpersisted_handoff_heads" in q and "WITH doomed" not in q:
            self.handoffs.pop((p[0], p[1]), None)
            return []
        if "SELECT kind, jti FROM" in q and "consumed_jtis" in q:
            return [
                (k[1], k[2])
                for k, v in self.jtis.items()
                if k[0] == p[0] and v[0] == p[1] and v[1] >= p[2]
            ]
        if "INSERT INTO" in q and "consumed_jtis" in q:
            key = (p[0], p[1], p[2])
            existing = self.jtis.get(key)
            if existing is None or existing[1] < p[5]:
                self.jtis[key] = (p[3], p[4])
                return [(p[2],)]
            return []
        if "INSERT INTO" in q and "ledger_entries" in q:
            self.ledger.append(p)
            return []
        if "SELECT seq, entry_sha256 FROM" in q and "ledger_entries" in q:
            matches = [r for r in self.ledger if r[2] == p[0] and r[4] == p[1]]
            if not matches:
                return []
            best = max(matches, key=lambda r: int(r[5]))
            return [(best[5], best[9])]
        if "SELECT entry_sha256 FROM" in q and "ledger_entries" in q:
            for r in self.ledger:
                if r[2] == p[0] and r[4] == p[1] and int(r[5]) == 0:
                    return [(r[9],)]
            return []
        if "SELECT EXISTS" in q and "event_kind != 'DENY'" in q:
            return [(any(r[2] == p[0] and r[4] == p[1] and r[7] != "DENY" for r in self.ledger),)]
        if "SELECT jws_compact FROM" in q and "event_kind = 'DENY'" in q:
            return [
                (r[10],) for r in self.ledger if r[2] == p[0] and r[4] == p[1] and r[7] == "DENY"
            ]
        if "SELECT entry_id, session_id, seq," in q and "ledger_entries" in q:
            matched = [
                (r[1], r[4], r[5], r[6], r[7], r[8], r[9], r[10], r[0], r[11])
                for r in self.ledger
                if r[2] == p[0] and r[4] == p[1]
            ]
            matched.sort(key=lambda x: int(x[2]))
            if "LIMIT %s" in q:
                return matched[: int(p[2])]
            return matched
        return []


@pytest.mark.asyncio
async def test_offline_pipeline_commit_paths_and_prune_branches() -> None:
    env = _make_bundle_env()
    db = _InMemoryPgBackend(now_utc=1_700_000_000)
    mr = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[mr])
    tel = KestTelemetry(meter_provider=mp)

    store = PostgresCoalescedStore(
        _FakePool(db.handle),  # type: ignore[arg-type]
        agent_id="agent-a",
        worker_instance_id="w-offline",
        session_ttl_seconds=100,
        lease_ttl_seconds=10,
        custom_tombstone_ttl_seconds=500,
        opportunistic_prune_cooldown_seconds=10.0,
        telemetry=tel,
    )
    await store.initialize()
    rt = KestRuntime.from_bundle(
        env["trust"],
        env["m_jws"],
        env["p_jws"],
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(store),
        clock=lambda: db.now_utc,
        telemetry=tel,
    )

    # 1. Normal unseen session + ALLOW + pure-DENY + approval replay
    sid = f"sess-{db.now_utc}-{uuid.uuid4().hex}"
    s = rt.new_session(sid)
    async with rt.guard(s, "read_pub", {"q": 1}):
        pass
    with pytest.raises(KestDeniedError) as exc_deny:
        async with rt.guard(s, "send_ext", {"q": 2}):
            pass
    assert exc_deny.value.code == DenialCode.CEDAR_DEFAULT_DENY

    egress_payload = {"to": "ops@example.com"}
    app_jws = _make_approval(
        env,
        jti="jti-off-1",
        session_id=sid,
        tool_id="send_ext",
        payload=egress_payload,
        now_utc=db.now_utc,
    )
    async with rt.guard(s, "send_ext", egress_payload, approval_jws=app_jws):
        pass
    with pytest.raises(KestDeniedError) as exc_rep:
        async with rt.guard(s, "send_ext", egress_payload, approval_jws=app_jws):
            pass
    assert exc_rep.value.code == DenialCode.APPROVAL_REPLAYED

    # 2. Chinese Wall conflict + post-response reclaimed lease
    async with rt.guard(s, "crm_a", {"id": 1}):
        pass
    with pytest.raises(KestDeniedError) as exc_coi:
        async with rt.guard(s, "crm_b", {"id": 2}):
            pass
    assert exc_coi.value.code == DenialCode.CHINESE_WALL_CONFLICT

    with pytest.raises(KestDeniedError) as exc_recl:
        async with rt.guard(s, "read_pub", {"q": 3}):
            db.inflight.clear()
    assert exc_recl.value.code == DenialCode.EXECUTION_PERMIT_MISSING

    # 3. HandoffOut -> HandoffIn -> PoP replay + cold-miss unpersisted handoff check
    req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "agent-a", "{}")
    lin = await rt.handoff_out(s, child_scope_id="child-1", subject_agent_id="agent-a")
    pop = await rt.identity_verifier.sign_pop(
        "agent-a", "svc", rt.ring.current.manifest_digest, req_sha, db.now_utc
    )
    child_s = await rt.handoff_in(
        target_aud="svc", request_sha256=req_sha, lineage_jws=lin, pop_jws=pop
    )
    assert child_s.session_id
    with pytest.raises(KestDeniedError) as exc_pop_rep:
        await rt.handoff_in(target_aud="svc", request_sha256=req_sha, lineage_jws=lin, pop_jws=pop)
    assert exc_pop_rep.value.code == DenialCode.TOKEN_ROLLBACK_DETECTED

    signer = _make_entry_signer(env["l_signer"])

    # Exercise direct commit_precall_reservation + commit_post_response error/lock/expired branches
    snap = await store.get_snapshot(sid, "root", db.now_utc)
    assert snap is not None
    # BUNDLE_ROLLBACK_DETECTED via lower revocation_epoch
    from types import SimpleNamespace

    eff_allow: Any = SimpleNamespace(
        decision="Allow",
        denial_code=None,
        state_mutations_json="{}",
        matched_cedar_rule_ids=["allow-safe"],
        intent_draft_json="{}",
        consumed_approval_jti=None,
        consumed_pop_jti=None,
    )
    res_rb = await store.commit_precall_reservation(
        snap,
        eff_allow,
        signer,
        db.now_utc,
        entry_id="ent-rb-1",
        scope_id="root",
        tool_id="read_pub",
        payload_sha256="a" * 64,
        bundle_epoch=1,
        revocation_epoch=0,
        manifest_digest="m" * 64,
        enforcement_mode="enforce",
        egress_or_mutation=False,
        zone_to_coi={"Client_A": "clients", "Client_B": "clients"},
        trace_id="0" * 32,
    )
    assert res_rb.denial_code == DenialCode.BUNDLE_ROLLBACK_DETECTED.value

    # Expired lease recovery during commit_precall_reservation
    with pytest.raises(KestDeniedError) as exc_rec:
        async with rt.guard(s, "read_pub", {"q": 99}):
            db.now_utc += 20
            snap2 = await store.get_snapshot(sid, "root", db.now_utc)
            assert snap2 is not None and len(snap2.expired_inflight) == 1
            await store.commit_precall_reservation(
                snap2,
                eff_allow,
                signer,
                db.now_utc,
                entry_id="ent-rec-1",
                scope_id="root",
                tool_id="read_pub",
                payload_sha256="a" * 64,
                bundle_epoch=5,
                revocation_epoch=5,
                manifest_digest="m" * 64,
                enforcement_mode="enforce",
                egress_or_mutation=False,
                zone_to_coi={"Client_A": "clients", "Client_B": "clients"},
                trace_id="0" * 32,
            )
    assert exc_rec.value.code == DenialCode.EXECUTION_PERMIT_MISSING

    # Unreclaimed past-lease_ttl_seconds delete_inflight == 1 still commits OUTCOME cleanly,
    # and direct commit_post_response on missing session raises EXECUTION_PERMIT_MISSING with zero writes.
    async with rt.guard(s, "read_pub", {"q": 4}):
        db.now_utc += 15  # Past lease_ttl_seconds=10, but nobody reclaimed the row yet
    before_missing = len(db.ledger)
    with pytest.raises(KestDeniedError) as exc_missing_sess:
        await store.commit_post_response(
            "sess-does-not-exist",
            "root",
            "ent-none",
            "ent-out-none",
            "read_pub",
            "ToolResponseInspect",
            eff_allow,
            signer,
            db.now_utc,
            payload_sha256="a" * 64,
            bundle_epoch=5,
            manifest_digest="m" * 64,
            enforcement_mode="enforce",
            zone_to_coi={"Client_A": "clients", "Client_B": "clients"},
            trace_id="0" * 32,
        )
    assert exc_missing_sess.value.code == DenialCode.EXECUTION_PERMIT_MISSING
    assert len(db.ledger) == before_missing

    # MAJOR-1 regression: an unresolved peer inflight_intents row whose lease expired
    # between get_snapshot and commit_post_response (before INDETERMINATE recovery)
    # MUST still trigger POST_RESPONSE_ZONE_VIOLATION on a conflicting CoI zone.
    s_coi_race = rt.new_session(f"sess-{db.now_utc}-{uuid.uuid4().hex}")
    async with rt.guard(s_coi_race, "read_pub", {"q": 1}):
        pass
    db.inflight[("agent-a", "ent-peer-expired")] = (
        "agent-a",
        "ent-peer-expired",
        s_coi_race.session_id,
        "root",
        "w-peer",
        db.now_utc - 1,  # expired before commit_post_response runs
        "crm_a",
        "a" * 64,
        "[]",
        json.dumps(["Client_A"]),
        db.now_utc - 11,
    )
    db.inflight[("agent-a", "ent-self-active")] = (
        "agent-a",
        "ent-self-active",
        s_coi_race.session_id,
        "root",
        "w-offline",
        db.now_utc + 10,
        "crm_b",
        "b" * 64,
        "[]",
        json.dumps(["Client_B"]),
        db.now_utc,
    )
    eff_coi_b: Any = SimpleNamespace(
        decision="Allow",
        denial_code=None,
        state_mutations_json=json.dumps({"added_coi_locks": {"clients": "Client_B"}}),
        matched_cedar_rule_ids=["allow-crm-b"],
        intent_draft_json="{}",
        consumed_approval_jti=None,
        consumed_pop_jti=None,
    )
    coi_res = await store.commit_post_response(
        s_coi_race.session_id,
        "root",
        "ent-self-active",
        "ent-out-coi-race",
        "crm_b",
        "ToolResponseInspect",
        eff_coi_b,
        signer,
        db.now_utc,
        payload_sha256="b" * 64,
        bundle_epoch=5,
        manifest_digest="m" * 64,
        enforcement_mode="enforce",
        zone_to_coi={"Client_A": "clients", "Client_B": "clients"},
        trace_id="0" * 32,
    )
    assert coi_res.decision == "Deny"
    assert coi_res.denial_code == DenialCode.POST_RESPONSE_ZONE_VIOLATION.value
    db.inflight.pop(("agent-a", "ent-peer-expired"), None)

    # Record RT1/RT1b pipeline SQL statement order and skipped epoch_watermarks upsert
    recorded_sql: list[str] = []

    def _recording_db_handle(query: str, params: Any) -> list[tuple[Any, ...]]:
        recorded_sql.append(query)
        rows: list[tuple[Any, ...]] = db.handle(query, params)
        return rows

    store_rec = PostgresCoalescedStore(
        _FakePool(_recording_db_handle),  # type: ignore[arg-type]
        agent_id="agent-a",
        worker_instance_id="w-rec",
        session_ttl_seconds=100,
        lease_ttl_seconds=10,
        opportunistic_prune_cooldown_seconds=None,
    )
    await store_rec.initialize()
    recorded_sql.clear()
    rt_rec = KestRuntime.from_bundle(
        env["trust"],
        env["m_jws"],
        env["p_jws"],
        agent_id="agent-a",
        workload_signer=env["w_signer"],
        ledger_signer=env["l_signer"],
        coordinator=CoalescedCommitCoordinator(store_rec),
        clock=lambda: db.now_utc,
    )
    rec_sid = f"sess-{db.now_utc}-{uuid.uuid4().hex}"
    rec_s = rt_rec.new_session(rec_sid)
    async with rt_rec.guard(rec_s, "read_pub", {"q": 7}):
        pass
    # RT1 sets local timeouts, locks session_state FOR UPDATE before clock_timestamp(),
    # and RT1b acquires pg_advisory_xact_lock -> session_state FOR UPDATE -> clock_timestamp().
    idx_rt1 = next(i for i, q in enumerate(recorded_sql) if "set_config('lock_timeout'" in q)
    assert ", true)" in recorded_sql[idx_rt1]
    idx_for_update = next(
        i for i, q in enumerate(recorded_sql) if i > idx_rt1 and "FOR UPDATE" in q
    )
    idx_first_clock = next(
        i for i, q in enumerate(recorded_sql) if i > idx_rt1 and "clock_timestamp()" in q
    )
    assert idx_for_update < idx_first_clock
    idx_adv = next(
        i for i, q in enumerate(recorded_sql) if i > idx_rt1 and "pg_advisory_xact_lock" in q
    )
    idx_re_lock = next(i for i, q in enumerate(recorded_sql) if i > idx_adv and "FOR UPDATE" in q)
    idx_re_clock = next(
        i for i, q in enumerate(recorded_sql) if i > idx_adv and "clock_timestamp()" in q
    )
    assert idx_adv < idx_re_lock < idx_re_clock

    # Follow-up call with same epochs must skip epoch_watermarks upsert
    recorded_sql.clear()
    async with rt_rec.guard(rec_s, "read_pub", {"q": 8}):
        pass
    assert not any("INSERT INTO" in q and "epoch_watermarks" in q for q in recorded_sql)
    await store_rec.close()

    # Test clock_override=None uses DB clock_timestamp()
    store_dbclk = PostgresCoalescedStore(
        _FakePool(db.handle),  # type: ignore[arg-type]
        agent_id="agent-a",
        clock_override=None,
        opportunistic_prune_cooldown_seconds=None,
    )
    await store_dbclk.initialize()
    assert await store_dbclk.get_snapshot(sid, "root", 1) is not None
    await store_dbclk.close()

    # 4. Epoch watermarks update, append_entry, read_session_entries limit, and prune_expired
    await store.update_epoch_watermarks(9, 8, db.now_utc)
    assert await store.get_epoch_watermarks() == (9, 8)
    assert len(await store.read_session_entries(sid, limit=2)) == 2
    assert await store.read_session_entries(sid, limit=0) == []

    # Seed expired custom session, future-skewed generated session, expired tombstone/jti/handoff
    db.sessions[("agent-a", "custom-exp")] = (
        "custom-exp",
        "2.0",
        1,
        1,
        "a" * 64,
        "m" * 64,
        "p" * 64,
        5,
        "{}",
        "{}",
        "{}",
        "{}",
        "[]",
        False,
        0,
        0,
        db.now_utc - 50,
        "a" * 64,
    )
    fut_sid = f"sess-{db.now_utc + 999}-{uuid.uuid4().hex}"
    db.sessions[("agent-a", fut_sid)] = (
        fut_sid,
        "2.0",
        1,
        1,
        "a" * 64,
        "m" * 64,
        "p" * 64,
        5,
        "{}",
        "{}",
        "{}",
        "{}",
        "[]",
        False,
        0,
        0,
        db.now_utc - 50,
        "a" * 64,
    )
    db.tombstones[("agent-a", "old-tb")] = (db.now_utc - 200, db.now_utc - 10)
    db.handoffs[("agent-a", "old-hf")] = ("r" * 64, 1, "t" * 64, db.now_utc - 10)
    db.jtis[("agent-a", "approval", "old-jti")] = ("s-old", db.now_utc - 10)
    db.now_utc += 150
    pr = await store.prune_expired(batch_size=10)
    assert pr.sessions_pruned >= 2
    assert pr.tombstones_pruned == 1
    assert pr.handoff_heads_pruned == 1
    assert pr.jtis_pruned == 1
    assert pr.has_more is False
    # Future-skewed generated session did not poison pruned_watermarks beyond now_utc
    assert ("agent-a", "custom-exp") not in db.sessions
    assert ("agent-a", fut_sid) not in db.sessions
    assert ("agent-a", sid) in db.sessions  # skipped due to active inflight_intents
    assert db.pruned_wm.get("agent-a", (0, 0))[0] <= db.now_utc

    await store.close()
    assert store.health_status()["closed"] is True


# ---------------------------------------------------------------------------
# Live PostgreSQL integration & concurrency tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_pg_partitioned_schema_and_least_privilege_roles(
    pg_schema: tuple[str, str, str],
) -> None:
    _, admin_dsn, runtime_dsn = pg_schema
    part_schema = f"kest_p_{uuid.uuid4().hex[:8]}"
    async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as conn:
        await conn.execute(render_postgres_schema_sql(part_schema, partitioned=True))
        await conn.execute(_grant_sql(part_schema))
    try:
        store = PostgresCoalescedStore.from_conninfo(
            runtime_dsn, schema=part_schema, agent_id="agent-a"
        )
        await store.initialize()
        assert await store.check_readiness() is True
        env = _make_bundle_env()
        signer = _make_entry_signer(env["l_signer"])
        jws = signer(
            LedgerSignInput(
                entry_id=f"ent-{uuid.uuid4().hex[:24]}",
                session_id="s-part-1",
                scope_id="root",
                seq=0,
                parent_hashes=[],
                event_kind="DENY",
                action_kind="ToolCall",
                denial_code="CEDAR_DEFAULT_DENY",
                tool_id="read_pub",
                zone_id=None,
                bundle_epoch=5,
                manifest_digest="m" * 64,
                enforcement_mode="enforce",
                matched_cedar_rule_ids=["r1"],
                payload_sha256="p" * 64,
                approval_jti=None,
                approver_kid=None,
                witnessed_peer=None,
                created_at_utc=1_700_000_000,
            )
        )
        await store.append_entry(
            LedgerRecord(
                entry_id="ent-part-0",
                session_id="s-part-1",
                seq=0,
                parent_hashes=[],
                event_kind="DENY",
                denial_code="CEDAR_DEFAULT_DENY",
                entry_sha256="a" * 64,
                jws_compact=jws,
                created_at_utc=1_700_000_000,
                trace_id="0" * 32,
            )
        )
        assert await store.read_session_entries("s-part-1", limit=0) == []
        entries = await store.read_session_entries("s-part-1")
        assert len(entries) == 1 and entries[0].entry_id == "ent-part-0"

        # Runtime role cannot mutate or truncate ledger_entries
        async with await psycopg.AsyncConnection.connect(runtime_dsn, autocommit=True) as rconn:
            tbl = sql.SQL("{}.{}").format(
                sql.Identifier(part_schema), sql.Identifier("ledger_entries")
            )
            for stmt in (
                sql.SQL("UPDATE {} SET event_kind = 'ALLOW'").format(tbl),
                sql.SQL("DELETE FROM {}").format(tbl),
                sql.SQL("TRUNCATE {}").format(tbl),
            ):
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    await rconn.execute(stmt)
        await store.close()
        assert store.health_status()["closed"] is True
    finally:
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as conn:
            await conn.execute(f"DROP SCHEMA IF EXISTS {part_schema} CASCADE")


@pytest.mark.asyncio
async def test_live_pg_unseen_races_allow_deny_chain_and_jti_replay(
    pg_schema: tuple[str, str, str],
) -> None:
    schema, admin_dsn, runtime_dsn = pg_schema
    env = _make_bundle_env()
    now_utc = 1_700_000_000
    s_a1 = PostgresCoalescedStore.from_conninfo(
        runtime_dsn,
        schema=schema,
        agent_id="agent-a",
        worker_instance_id="w-1",
        clock_override=lambda: now_utc,
    )
    s_a2 = PostgresCoalescedStore.from_conninfo(
        runtime_dsn,
        schema=schema,
        agent_id="agent-a",
        worker_instance_id="w-2",
        clock_override=lambda: now_utc,
    )
    s_b = PostgresCoalescedStore.from_conninfo(
        runtime_dsn,
        schema=schema,
        agent_id="agent-b",
        worker_instance_id="w-b",
        clock_override=lambda: now_utc,
    )
    await s_a1.initialize()
    await s_a2.initialize()
    await s_b.initialize()
    try:
        rt_a1 = KestRuntime.from_bundle(
            env["trust"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(s_a1),
            clock=lambda: now_utc,
        )
        rt_a2 = KestRuntime.from_bundle(
            env["trust"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(s_a2),
            clock=lambda: now_utc,
        )
        rt_b = KestRuntime.from_bundle(
            env["trust"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-b",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(s_b),
            clock=lambda: now_utc,
        )

        # Unseen session seq=0 race on same (agent_id, session_id) + cross-agent same session_id
        shared_sid = f"sess-{now_utc}-{uuid.uuid4().hex}"
        sess_a1 = rt_a1.new_session(shared_sid)
        sess_a2 = rt_a2.new_session(shared_sid)
        sess_b = rt_b.new_session(shared_sid)

        async def _call_read(rt: KestRuntime, sess: Any, q: int) -> str:
            async with rt.guard(sess, "read_pub", {"q": q}):
                return "ALLOW"

        async def _call_denied_egress(rt: KestRuntime, sess: Any, q: int) -> str:
            try:
                async with rt.guard(sess, "send_ext", {"q": q}):
                    return "ALLOW"
            except KestDeniedError as exc:
                return exc.code.value

        results = await asyncio.gather(
            _call_read(rt_a1, sess_a1, 1),
            _call_read(rt_a2, sess_a2, 2),
            _call_denied_egress(rt_a1, sess_a1, 3),
            _call_denied_egress(rt_a2, sess_a2, 4),
            _call_read(rt_b, sess_b, 99),
        )
        assert results[0] == "ALLOW" and results[1] == "ALLOW"
        assert results[2] == DenialCode.CEDAR_DEFAULT_DENY.value
        assert results[3] == DenialCode.CEDAR_DEFAULT_DENY.value
        assert results[4] == "ALLOW"

        # Verify distinct worker_instance_id values persisted in ledger_entries (MAJOR-2)
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as aconn:
            cur_w = await aconn.execute(
                sql.SQL(
                    "SELECT DISTINCT worker_instance_id FROM {}.ledger_entries "
                    "WHERE agent_id = %s AND session_id = %s"
                ).format(sql.Identifier(schema)),
                ("agent-a", shared_sid),
            )
            worker_ids = {str(r[0]) for r in await cur_w.fetchall()}
        assert worker_ids == {"w-1", "w-2"}

        # Verify agent-a chain is contiguous & cryptographically valid in Rust
        a_entries = await s_a1.read_session_entries(shared_sid)
        assert [e.seq for e in a_entries] == list(range(len(a_entries)))
        vr = json.loads(
            kest_kernel.verify_ledger_chain(env["trust"], [e.jws_compact for e in a_entries], [])
        )
        assert vr["merkle_verified"] is True and vr["failures"] == []

        # Cross-worker approval_jti replay commits signed DENY (APPROVAL_REPLAYED)
        egress_payload = {"to": "ops@example.com"}
        approval_jws = _make_approval(
            env,
            jti="jti-replay-1",
            session_id=shared_sid,
            tool_id="send_ext",
            payload=egress_payload,
            now_utc=now_utc,
        )

        async def _try_approved(rt: KestRuntime, sess: Any) -> str:
            try:
                async with rt.guard(sess, "send_ext", egress_payload, approval_jws=approval_jws):
                    return "ALLOW"
            except KestDeniedError as exc:
                return exc.code.value

        replay_outcomes = await asyncio.gather(
            _try_approved(rt_a1, sess_a1),
            _try_approved(rt_a2, sess_a2),
        )
        assert sorted(replay_outcomes) == ["ALLOW", DenialCode.APPROVAL_REPLAYED.value]
        a_after = await s_a1.read_session_entries(shared_sid)
        assert any(e.denial_code == DenialCode.APPROVAL_REPLAYED.value for e in a_after)
        vr2 = json.loads(
            kest_kernel.verify_ledger_chain(env["trust"], [e.jws_compact for e in a_after], [])
        )
        assert vr2["merkle_verified"] is True and vr2["failures"] == []

        # Cross-worker pop_jti replay race on HandoffIn commits signed DENY (TOKEN_ROLLBACK_DETECTED)
        req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "agent-a", "{}")
        lin_race = await rt_a1.handoff_out(
            sess_a1, child_scope_id="hop-race", subject_agent_id="agent-a"
        )
        pop_race = await rt_a1.identity_verifier.sign_pop(
            "agent-a", "svc", rt_a1.ring.current.manifest_digest, req_sha, now_utc
        )

        async def _try_handoff(rt: KestRuntime) -> str:
            try:
                child = await rt.handoff_in(
                    target_aud="svc", request_sha256=req_sha, lineage_jws=lin_race, pop_jws=pop_race
                )
                return f"ALLOW:{child.session_id}"
            except KestDeniedError as exc:
                return exc.code.value

        pop_outcomes = await asyncio.gather(_try_handoff(rt_a1), _try_handoff(rt_a2))
        assert sum(1 for o in pop_outcomes if o.startswith("ALLOW:")) == 1
        assert DenialCode.TOKEN_ROLLBACK_DETECTED.value in pop_outcomes
    finally:
        await s_a1.close()
        await s_a2.close()
        await s_b.close()


@pytest.mark.asyncio
async def test_live_pg_lease_fencing_pruning_and_cold_miss_handoff(
    pg_schema: tuple[str, str, str],
) -> None:
    schema, admin_dsn, runtime_dsn = pg_schema
    env = _make_bundle_env()
    clock_val = [1_700_000_000]
    mr = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[mr])
    tel = KestTelemetry(meter_provider=mp)

    shared_pool: AsyncConnectionPool[Any] = AsyncConnectionPool(
        conninfo=runtime_dsn,
        min_size=0,
        max_size=6,
        open=False,
        kwargs={"prepare_threshold": None},
    )
    await shared_pool.open(wait=True)
    store_a = PostgresCoalescedStore(
        shared_pool,
        schema=schema,
        agent_id="agent-a",
        worker_instance_id="w-a",
        session_ttl_seconds=100,
        lease_ttl_seconds=10,
        custom_tombstone_ttl_seconds=500,
        opportunistic_prune_cooldown_seconds=None,
        clock_override=lambda: clock_val[0],
        telemetry=tel,
        owns_pool=False,
    )
    store_b = PostgresCoalescedStore(
        shared_pool,
        schema=schema,
        agent_id="agent-a",
        worker_instance_id="w-b",
        session_ttl_seconds=100,
        lease_ttl_seconds=10,
        custom_tombstone_ttl_seconds=500,
        opportunistic_prune_cooldown_seconds=None,
        clock_override=lambda: clock_val[0],
        telemetry=tel,
        owns_pool=False,
    )
    await store_a.initialize()
    await store_b.initialize()
    try:
        rt_a = KestRuntime.from_bundle(
            env["trust"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store_a),
            clock=lambda: clock_val[0],
            telemetry=tel,
        )
        rt_b = KestRuntime.from_bundle(
            env["trust"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-a",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store_b),
            clock=lambda: clock_val[0],
            telemetry=tel,
        )

        sid = f"sess-{clock_val[0]}-{uuid.uuid4().hex}"
        s_a = rt_a.new_session(sid)
        s_b = rt_b.new_session(sid)

        # Worker A starts crm_a, stalls past lease_ttl_seconds=10 while Worker B recovers it as INDETERMINATE
        with pytest.raises(KestDeniedError) as exc_late:
            async with rt_a.guard(s_a, "crm_a", {"id": 1}):
                clock_val[0] += 15
                async with rt_b.guard(s_b, "read_pub", {"q": 1}):
                    pass
                # prune_expired while no inflight exists does not touch still-active session
        assert exc_late.value.code == DenialCode.EXECUTION_PERMIT_MISSING
        assert _metric_value(mr, "kest_lease_reclaimed_late_arrivals_total") == 1.0
        assert _metric_value(mr, "kest_store_errors_total") == 0.0

        entries = await store_a.read_session_entries(sid)
        assert any(e.event_kind == "INDETERMINATE" for e in entries)

        # Expired idle session is pruned atomically by prune_expired() and sealed against taint resurrection
        clock_val[0] += 120
        with pytest.raises(KestDeniedError) as exc_locked:
            await store_a.get_snapshot(sid, "root", clock_val[0])
        assert exc_locked.value.code == DenialCode.SESSION_LOCKED

        pr = await store_a.prune_expired(batch_size=50)
        assert isinstance(pr, PruneResult)
        assert pr.sessions_pruned == 1
        assert pr.has_more is False
        assert store_a.health_status()["last_prune_at_utc"] == clock_val[0]

        # Delete tombstone row to prove pruned_watermarks still blocks taint resurrection of generated ID
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as aconn:
            await aconn.execute(
                sql.SQL("DELETE FROM {}.session_tombstones WHERE agent_id = %s").format(
                    sql.Identifier(schema)
                ),
                ("agent-a",),
            )
        with pytest.raises(KestDeniedError) as exc_resurrect:
            await store_a.get_snapshot(sid, "root", clock_val[0])
        assert exc_resurrect.value.code == DenialCode.SESSION_LOCKED

        # Cold-miss unpersisted_handoff_heads fallback (end-to-end cross-agent via KestRuntime):
        # 1) Denied HandoffIn on unseen session on agent-b writes seq=0 DENY + unpersisted_handoff_heads.
        # 2) Delete only unpersisted_handoff_heads to simulate cold-miss / expiry eviction.
        # 3) Follow-up valid HandoffIn hydrates seq=1 chained off seq=0 and passes Rust verification.
        store_peer_b = PostgresCoalescedStore(
            shared_pool,
            schema=schema,
            agent_id="agent-b",
            worker_instance_id="w-peer-b",
            session_ttl_seconds=100,
            lease_ttl_seconds=10,
            custom_tombstone_ttl_seconds=500,
            opportunistic_prune_cooldown_seconds=None,
            clock_override=lambda: clock_val[0],
            telemetry=tel,
            owns_pool=False,
        )
        await store_peer_b.initialize()
        rt_peer_b = KestRuntime.from_bundle(
            env["trust"],
            env["m_jws"],
            env["p_jws"],
            agent_id="agent-b",
            workload_signer=env["w_signer"],
            ledger_signer=env["l_signer"],
            coordinator=CoalescedCommitCoordinator(store_peer_b),
            clock=lambda: clock_val[0],
            telemetry=tel,
        )
        hoff_lin_deny = await rt_a.handoff_out(
            rt_a.new_session(f"sess-{clock_val[0]}-{uuid.uuid4().hex}"),
            child_scope_id="cold-deny-child",
            subject_agent_id="agent-b",
        )
        req_sha_cold = kest_kernel.compute_mcp_request_sha256("tools/call", "agent-b", "{}")
        # Trigger real HandoffIn denial by passing an invalid PoP audience (sender is agent-a)
        bad_pop = await rt_a.identity_verifier.sign_pop(
            "agent-a",
            "wrong-aud",
            rt_a.ring.current.manifest_digest,
            req_sha_cold,
            clock_val[0],
        )
        with pytest.raises(KestDeniedError):
            await rt_peer_b.handoff_in(
                target_aud="svc",
                request_sha256=req_sha_cold,
                lineage_jws=hoff_lin_deny,
                pop_jws=bad_pop,
            )
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as aconn:
            cur_hd = await aconn.execute(
                sql.SQL(
                    "SELECT session_id FROM {}.unpersisted_handoff_heads "
                    "WHERE agent_id = %s LIMIT 1"
                ).format(sql.Identifier(schema)),
                ("agent-b",),
            )
            hd_row = await cur_hd.fetchone()
            assert hd_row is not None
            hoff_sid = str(hd_row[0])
            await aconn.execute(
                sql.SQL(
                    "DELETE FROM {}.unpersisted_handoff_heads "
                    "WHERE agent_id = %s AND session_id = %s"
                ).format(sql.Identifier(schema)),
                ("agent-b", hoff_sid),
            )
        good_pop = await rt_a.identity_verifier.sign_pop(
            "agent-a",
            "svc",
            rt_a.ring.current.manifest_digest,
            req_sha_cold,
            clock_val[0],
        )
        recovered_sess = await rt_peer_b.handoff_in(
            target_aud="svc",
            request_sha256=req_sha_cold,
            lineage_jws=hoff_lin_deny,
            pop_jws=good_pop,
        )
        assert recovered_sess.session_id == hoff_sid
        hoff_entries = await store_peer_b.read_session_entries(hoff_sid)
        parent_entries = await store_a.read_session_entries(hoff_sid)
        assert [e.seq for e in hoff_entries] == list(range(len(hoff_entries)))
        vr_hoff = json.loads(
            kest_kernel.verify_ledger_chain(
                env["trust"],
                [e.jws_compact for e in hoff_entries],
                [[e.jws_compact for e in parent_entries]],
            )
        )
        assert vr_hoff["merkle_verified"] is True and vr_hoff["failures"] == [], vr_hoff
        await store_peer_b.close()

        # Live initialize() fail-closed on unprovisioned schema and mismatched schema_version
        unprov_store = PostgresCoalescedStore.from_conninfo(
            runtime_dsn, schema="kest_does_not_exist", agent_id="agent-a"
        )
        with pytest.raises(KestDeniedError) as exc_unprov:
            await unprov_store.initialize()
        assert exc_unprov.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
        assert unprov_store._pool.closed is True

        bad_schema = f"kest_m_{uuid.uuid4().hex[:8]}"
        async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as aconn:
            await aconn.execute(render_postgres_schema_sql(bad_schema))
            await aconn.execute(_grant_sql(bad_schema))
            await aconn.execute(
                sql.SQL("UPDATE {}.kest_schema_version SET schema_version = 99").format(
                    sql.Identifier(bad_schema)
                )
            )
        try:
            bad_store = PostgresCoalescedStore.from_conninfo(
                runtime_dsn, schema=bad_schema, agent_id="agent-a"
            )
            with pytest.raises(KestDeniedError) as exc_mismatch:
                await bad_store.initialize()
            assert exc_mismatch.value.code == DenialCode.SESSION_STORE_UNAVAILABLE
            assert bad_store._pool.closed is True
        finally:
            async with await psycopg.AsyncConnection.connect(admin_dsn, autocommit=True) as aconn:
                await aconn.execute(
                    sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(bad_schema))
                )

        # owns_pool=False leaves caller-injected pool open on close()
        await store_a.close()
        await store_b.close()
        assert shared_pool.closed is False
    finally:
        await shared_pool.close()
