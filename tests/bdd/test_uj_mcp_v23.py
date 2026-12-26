from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import uuid
from pathlib import Path
from typing import Any

import kest_kernel
import pytest
from kest_devtools.explain import explain_session
from kest_devtools.verify import verify_ledger_files
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    InMemoryCoalescedStore,
    KestDeniedError,
    KestRuntime,
    KestTelemetry,
    SignerConfig,
    SqliteCoalescedStore,
    StatelessMcpVerifier,
)
from kest_runtime._mcp_wire import attach_mcp_receipt, extract_mcp_receipt
from kest_runtime.adapters.mcp_v2 import KestMcpClient, verify_mcp_http_request, wrap_fastmcp_server
from kest_runtime.identity.pop import LocalKeyPopVerifier
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ResourceError
from mcp.types import CallToolResult, TextContent
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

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
CANARY = "CANARY_SECRET_V23_XYZ_9981"


def _decode_jws(jws: str) -> dict[str, Any]:
    part = jws.split(".")[1]
    padded = part + "=" * ((4 - len(part) % 4) % 4)
    return dict(json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")))


def _make_world(
    tmp_path: Path,
    *,
    now: int = 1_800_000_000,
    extra_zones: int = 0,
    enforcement_mode: str = "enforce",
) -> dict[str, Any]:
    m_priv, m_pub = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub = kest_kernel.generate_keypair("EdDSA")
    a_priv, a_pub = kest_kernel.generate_keypair("ES256")
    l_priv, l_pub = kest_kernel.generate_keypair("EdDSA")
    wa_priv, wa_pub = kest_kernel.generate_keypair("EdDSA")
    wb_priv, wb_pub = kest_kernel.generate_keypair("EdDSA")
    wro_priv, wro_pub = kest_kernel.generate_keypair("EdDSA")
    wc_priv, wc_pub = kest_kernel.generate_keypair("EdDSA")
    wd_priv, wd_pub = kest_kernel.generate_keypair("EdDSA")
    wp_priv, wp_pub = kest_kernel.generate_keypair("EdDSA")

    zones = ["Client_A", "Client_B"] + [f"Zone_{i:03d}" for i in range(extra_zones)]
    zone_map = {"a1": "Client_A", "b1": "Client_B"} | {
        f"z{i:03d}": f"Zone_{i:03d}" for i in range(extra_zones)
    }

    two_phase_spec = {
        "kind": "two_phase",
        "request_arg_pointer": "/acct",
        "require_precall_scope": False,
        "pointer": "/records/*/acct",
        "zone_map": zone_map,
    }
    manifest: dict[str, Any] = {
        "schema_version": "2.3",
        "bundle_epoch": 1,
        "revocation_epoch": 1,
        "exp": now + 3600,
        "coi_groups": {"clients": zones},
        "quarantine_schemas": {},
        "tool_registry": {
            "b_search": {
                "sensitivity": "sensitive",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "remote_aud": "server-b",
                "zone_mode": two_phase_spec,
            },
            "ro_search": {
                "sensitivity": "sensitive",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "remote_aud": "server-ro",
                "zone_mode": two_phase_spec,
            },
            "ro_none": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "remote_aud": "server-ro",
                "zone_mode": {"kind": "none"},
            },
            "c_read_b": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "remote_aud": "server-c",
                "zone_mode": {"kind": "static", "zone": "Client_B"},
            },
            "d_egress": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "explicit_egress",
                "mutation_class": "none",
                "remote_aud": "server-d",
                "zone_mode": {"kind": "none"},
            },
            "sens_local": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "static", "zone": "Client_A"},
            },
            "prod_restart": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "privileged_mutation",
                "remote_aud": "mcp-prod",
                "zone_mode": {"kind": "none"},
            },
        },
        "agents": {
            "agent-a": {
                "identities": [
                    {
                        "kid": "wa",
                        "alg": "EdDSA",
                        "jwk": json.loads(wa_pub),
                        "not_after": now + 86_400,
                    }
                ],
                "enforcement_mode": enforcement_mode,
                "shadow_expires_at": (now + 3600) if enforcement_mode == "shadow" else None,
                "store_mode": "durable",
                "allowed_tools": [
                    "b_search",
                    "ro_search",
                    "ro_none",
                    "c_read_b",
                    "d_egress",
                    "sens_local",
                    "prod_restart",
                ],
                "allowed_zones": zones,
                "allowed_egress_classes": ["none", "explicit_egress"],
                "allowed_mutation_classes": ["none", "privileged_mutation"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 1,
            },
            "server-b": {
                "identities": [
                    {
                        "kid": "wb",
                        "alg": "EdDSA",
                        "jwk": json.loads(wb_pub),
                        "not_after": now + 86_400,
                    }
                ],
                "enforcement_mode": "enforce",
                "store_mode": "durable",
                "allowed_tools": ["b_search"],
                "allowed_zones": zones,
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
            "server-ro": {
                "identities": [
                    {
                        "kid": "wro",
                        "alg": "EdDSA",
                        "jwk": json.loads(wro_pub),
                        "not_after": now + 86_400,
                    }
                ],
                "enforcement_mode": "enforce",
                "store_mode": "stateless_verifier",
                "allowed_tools": ["ro_search", "ro_none"],
                "allowed_zones": zones,
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
            "server-c": {
                "identities": [
                    {
                        "kid": "wc",
                        "alg": "EdDSA",
                        "jwk": json.loads(wc_pub),
                        "not_after": now + 86_400,
                    }
                ],
                "enforcement_mode": "enforce",
                "store_mode": "durable",
                "allowed_tools": ["c_read_b"],
                "allowed_zones": zones,
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
            "server-d": {
                "identities": [
                    {
                        "kid": "wd",
                        "alg": "EdDSA",
                        "jwk": json.loads(wd_pub),
                        "not_after": now + 86_400,
                    }
                ],
                "enforcement_mode": "enforce",
                "store_mode": "durable",
                "allowed_tools": ["d_egress"],
                "allowed_zones": zones,
                "allowed_egress_classes": ["none", "explicit_egress"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
            "mcp-prod": {
                "identities": [
                    {
                        "kid": "wp",
                        "alg": "EdDSA",
                        "jwk": json.loads(wp_pub),
                        "not_after": now + 86_400,
                    }
                ],
                "enforcement_mode": "enforce",
                "store_mode": "durable",
                "allowed_tools": ["prod_restart"],
                "allowed_zones": [],
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none", "privileged_mutation"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
        },
    }
    cedar = (
        '@id("allow-safe") permit(principal, action == Kest::Action::"ToolCall", resource)\n'
        '  when { resource.mutation_class == "none" };\n'
        '@id("allow-appr") permit(principal, action == Kest::Action::"ToolCall", resource)\n'
        '  when { resource.mutation_class == "privileged_mutation" && context.has_valid_approval };\n'
    )
    policy = {
        "schema_version": "2.0",
        "bundle_epoch": 1,
        "revocation_epoch": 1,
        "exp": now + 3600,
        "cedar_schema_sha256": SCHEMA_SHA,
        "cedar_policies": cedar,
    }
    trust = {
        "schema_version": "2.0",
        "bundle_id": "bdd-mcp-v23",
        "manifest_signers": [
            {"kid": "m1", "alg": "EdDSA", "jwk": json.loads(m_pub), "not_after": now + 86_400}
        ],
        "policy_signers": [
            {"kid": "p1", "alg": "EdDSA", "jwk": json.loads(p_pub), "not_after": now + 86_400}
        ],
        "approval_signers": [
            {"kid": "a1", "alg": "ES256", "jwk": json.loads(a_pub), "not_after": now + 86_400}
        ],
        "ledger_verifiers": [
            {
                "kid": f"l-{aid}",
                "issuer_id": aid,
                "alg": "EdDSA",
                "jwk": json.loads(l_pub),
                "not_after": now + 86_400,
            }
            for aid in ("agent-a", "server-b", "server-ro", "server-c", "server-d", "mcp-prod")
        ],
    }
    trust_json = json.dumps(trust)
    trust_path = tmp_path / "trust_bundle.json"
    trust_path.write_text(trust_json, encoding="utf-8")
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", m_priv, json.dumps(manifest)
    )
    p_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p1", "EdDSA", p_priv, json.dumps(policy)
    )
    exporter = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(exporter))
    reader = InMemoryMetricReader()
    mp = MeterProvider(metric_readers=[reader])
    tel = KestTelemetry(tracer_provider=tp, meter_provider=mp)

    return {
        "now": now,
        "trust": trust_json,
        "trust_path": trust_path,
        "manifest": manifest,
        "policy": policy,
        "m_priv": m_priv,
        "p_priv": p_priv,
        "a_priv": a_priv,
        "m_jws": m_jws,
        "p_jws": p_jws,
        "exporter": exporter,
        "reader": reader,
        "tel": tel,
        "signers": {
            "agent-a": SignerConfig(kid="wa", alg="EdDSA", private_pkcs8_pem=wa_priv),
            "server-b": SignerConfig(kid="wb", alg="EdDSA", private_pkcs8_pem=wb_priv),
            "server-ro": SignerConfig(kid="wro", alg="EdDSA", private_pkcs8_pem=wro_priv),
            "server-c": SignerConfig(kid="wc", alg="EdDSA", private_pkcs8_pem=wc_priv),
            "server-d": SignerConfig(kid="wd", alg="EdDSA", private_pkcs8_pem=wd_priv),
            "mcp-prod": SignerConfig(kid="wp", alg="EdDSA", private_pkcs8_pem=wp_priv),
        },
        "ledger_signers": {
            aid: SignerConfig(kid=f"l-{aid}", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id=aid)
            for aid in ("agent-a", "server-b", "server-ro", "server-c", "server-d", "mcp-prod")
        },
    }


def _sign_approval(
    a_priv: str,
    *,
    session_id: str,
    agent_id: str,
    tool_id: str,
    args: dict[str, Any],
    now: int,
    jti: str,
    target_aud: str | None = None,
    schema_version: str = "2.3",
) -> str:
    args_sha = hashlib.sha256(kest_kernel.canonicalize_jcs(json.dumps(args))).hexdigest()
    claims: dict[str, Any] = {
        "schema_version": schema_version,
        "kid": "a1",
        "session_id": session_id,
        "agent_id": agent_id,
        "tool_id": tool_id,
        "args_sha256": args_sha,
        "iat": now,
        "exp": now + 300,
        "jti": jti,
    }
    if target_aud is not None:
        claims["target_aud"] = target_aud
    return kest_kernel.sign_jws_jcs(
        "application/kest-approval+jws", "a1", "ES256", a_priv, json.dumps(claims)
    )


def _assert_no_canary_in_spans(exporter: InMemorySpanExporter) -> None:
    for s in exporter.get_finished_spans():
        blob = json.dumps(dict(s.attributes or {}))
        assert CANARY not in blob


def _mk_rt(w: dict[str, Any], aid: str, store: Any) -> KestRuntime:
    ws = w["signers"][aid]
    return KestRuntime.from_bundle(
        w["trust"],
        w["m_jws"],
        w["p_jws"],
        agent_id=aid,
        workload_signer=ws,
        ledger_signer=w["ledger_signers"][aid],
        coordinator=CoalescedCommitCoordinator(store),
        identity_verifier=LocalKeyPopVerifier(ws, ttl_seconds=30),
        clock=lambda: int(w["now"]),
        telemetry=w["tel"],
    )


@pytest.mark.asyncio
async def test_uj_mcp_01_durable_multi_turn_isolation_and_witness(tmp_path: Path) -> None:
    w = _make_world(tmp_path)
    db_a, db_b = tmp_path / "a.db", tmp_path / "b.db"
    st_a = SqliteCoalescedStore(db_a, agent_id="agent-a")
    st_b = SqliteCoalescedStore(db_b, agent_id="server-b")
    await st_a.initialize()
    await st_b.initialize()
    side_effects = 0
    try:
        rt_a = _mk_rt(w, "agent-a", st_a)
        rt_b = _mk_rt(w, "server-b", st_b)
        srv = MCPServer("server-b")

        @srv.tool(name="b_search")
        async def b_search(acct: str) -> str:
            nonlocal side_effects
            side_effects += 1
            return json.dumps({"records": [{"acct": acct, "note": CANARY}]})

        wrap_fastmcp_server(srv, rt_b)
        client = KestMcpClient(rt_a, target_aud="server-b")

        async def _inv(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
            return await srv.call_tool(
                name, {**args, "_meta": {k: v for k, v in headers.items() if k.startswith("Kest-")}}
            )

        # 3 sequential turns on Agent A
        s_a = rt_a.new_session(f"sess-{w['now']}-{uuid.uuid4().hex}")
        for _ in range(3):
            async with rt_a.guard(s_a, "b_search", {"acct": "a1"}) as permit:
                res = await client.call_tool(
                    s_a, _inv, name="b_search", arguments={"acct": "a1"}, permit=permit
                )
                assert CANARY in str(res)
        assert side_effects == 3

        # Witness verification across A and B passes
        rep, rc = verify_ledger_files(
            ledger_path=db_a,
            witness_paths=[db_b],
            trust_bundle_path=w["trust_path"],
        )
        assert rc == 0 and rep["merkle_verified"] is True, rep
        _assert_no_canary_in_spans(w["exporter"])
        # No canary inside A's ledger
        assert CANARY not in db_a.read_bytes().decode("latin-1")
    finally:
        await st_a.close()
        await st_b.close()


@pytest.mark.asyncio
async def test_uj_mcp_02_stateless_verifier_two_phase_and_coi(tmp_path: Path) -> None:
    w = _make_world(tmp_path)
    db_a = tmp_path / "a.db"
    st_a = SqliteCoalescedStore(db_a, agent_id="agent-a")
    await st_a.initialize()
    side_effects = 0
    try:
        rt_a = _mk_rt(w, "agent-a", st_a)
        verifier = StatelessMcpVerifier.from_bundle(
            w["trust"],
            w["m_jws"],
            w["p_jws"],
            "server-ro",
            w["signers"]["server-ro"],
            clock=lambda: int(w["now"]),
            telemetry=w["tel"],
        )
        srv = MCPServer("server-ro")

        @srv.tool(name="ro_search")
        async def ro_search(acct: str) -> str:
            nonlocal side_effects
            side_effects += 1
            return json.dumps({"records": [{"acct": acct}]})

        wrap_fastmcp_server(srv, verifier)
        client = KestMcpClient(rt_a, target_aud="server-ro")

        async def _inv(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
            return await srv.call_tool(
                name, {**args, "_meta": {k: v for k, v in headers.items() if k.startswith("Kest-")}}
            )

        s_a = rt_a.new_session(f"sess-{w['now']}-{uuid.uuid4().hex}")
        async with rt_a.guard(s_a, "ro_search", {"acct": "a1"}) as permit:
            res = await client.call_tool(
                s_a, _inv, name="ro_search", arguments={"acct": "a1"}, permit=permit
            )
            rcpt = _decode_jws(extract_mcp_receipt(res) or "")
            assert rcpt["verifier_mode"] == "stateless_verifier"
            assert rcpt["witnessed_peer"] is None
        assert side_effects == 1

        # Conflicting Client_B call blocked pre-call (side_effects stays 1)
        with pytest.raises(KestDeniedError) as exc:
            async with rt_a.guard(s_a, "ro_search", {"acct": "b1"}):
                side_effects += 1
        assert exc.value.code == DenialCode.CHINESE_WALL_CONFLICT
        assert side_effects == 1

        rep, rc = verify_ledger_files(ledger_path=db_a, trust_bundle_path=w["trust_path"])
        assert rc == 0 and rep["merkle_verified"] is True, rep
    finally:
        await st_a.close()


@pytest.mark.asyncio
async def test_uj_mcp_03_option_a_guardrails_and_migration(tmp_path: Path) -> None:
    w = _make_world(tmp_path)
    # 1. Durable charter rejected by StatelessMcpVerifier
    with pytest.raises(KestDeniedError) as exc_d:
        StatelessMcpVerifier.from_bundle(
            w["trust"], w["m_jws"], w["p_jws"], "server-b", w["signers"]["server-b"]
        )
    assert exc_d.value.code == DenialCode.STATELESS_STORE_REQUIRED

    # 2. Durable KestRuntime hosts stateless_verifier charter cleanly during migration
    rt_mig = _mk_rt(w, "server-ro", InMemoryCoalescedStore())
    assert rt_mig.ring.current.agent_store_mode("server-ro") == "stateless_verifier"

    # 3. Runtime Kest-Approval rejected on StatelessMcpVerifier (side_effects == 0)
    verifier = StatelessMcpVerifier.from_bundle(
        w["trust"],
        w["m_jws"],
        w["p_jws"],
        "server-ro",
        w["signers"]["server-ro"],
        clock=lambda: w["now"],
    )
    called = 0

    async def _inv() -> CallToolResult:
        nonlocal called
        called += 1
        return CallToolResult(content=[TextContent(type="text", text="ok")], is_error=False)

    res = await verifier.verify_and_execute_mcp_call(
        "ro_none",
        {},
        lineage_jws="a.b.c",
        pop_jws="d.e.f",
        approval_jws="g.h.i",
        req_sha="0" * 64,
        invoke=_inv,
    )
    assert res.is_error is True and "CAPABILITY_UNAVAILABLE" in str(res) and called == 0


@pytest.mark.asyncio
async def test_uj_mcp_04_cross_service_approval_target_aud(tmp_path: Path) -> None:
    w = _make_world(tmp_path)
    st_a = SqliteCoalescedStore(tmp_path / "a4.db", agent_id="agent-a")
    st_p = SqliteCoalescedStore(tmp_path / "p4.db", agent_id="mcp-prod")
    await st_a.initialize()
    await st_p.initialize()
    restarts = 0
    try:
        rt_a = _mk_rt(w, "agent-a", st_a)
        rt_p = _mk_rt(w, "mcp-prod", st_p)
        srv = MCPServer("mcp-prod")

        @srv.tool(name="prod_restart")
        async def prod_restart(service: str) -> str:
            nonlocal restarts
            restarts += 1
            return f"restarted:{service}"

        wrap_fastmcp_server(srv, rt_p)
        client = KestMcpClient(rt_a, target_aud="mcp-prod")

        async def _inv(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
            return await srv.call_tool(
                name, {**args, "_meta": {k: v for k, v in headers.items() if k.startswith("Kest-")}}
            )

        s_a = rt_a.new_session(f"sess-{w['now']}-{uuid.uuid4().hex}")
        args = {"service": "api"}
        good_appr = _sign_approval(
            w["a_priv"],
            session_id=s_a.session_id,
            agent_id="agent-a",
            tool_id="prod_restart",
            args=args,
            now=w["now"],
            jti="appr-prod-1",
            target_aud="mcp-prod",
        )
        # (a) Valid approval succeeds
        async with rt_a.guard(s_a, "prod_restart", args, approval_jws=good_appr) as permit:
            ok = await client.call_tool(
                s_a,
                _inv,
                name="prod_restart",
                arguments=args,
                permit=permit,
                approval_jws=good_appr,
            )
            assert "restarted:api" in str(ok) and restarts == 1

        # (b) Replay denied with APPROVAL_REPLAYED
        with pytest.raises(KestDeniedError) as exc_rep:
            async with rt_a.guard(s_a, "prod_restart", args, approval_jws=good_appr):
                restarts += 1
        assert exc_rep.value.code == DenialCode.APPROVAL_REPLAYED and restarts == 1

        # (c) Wrong target_aud (staging vs prod) and missing target_aud rejected
        staging_appr = _sign_approval(
            w["a_priv"],
            session_id=s_a.session_id,
            agent_id="agent-a",
            tool_id="prod_restart",
            args=args,
            now=w["now"],
            jti="appr-stg-1",
            target_aud="mcp-staging",
        )
        legacy_appr = _sign_approval(
            w["a_priv"],
            session_id=s_a.session_id,
            agent_id="agent-a",
            tool_id="prod_restart",
            args=args,
            now=w["now"],
            jti="appr-leg-1",
            target_aud=None,
            schema_version="2.0",
        )
        for bad_appr in (staging_appr, legacy_appr):
            with pytest.raises(KestDeniedError) as exc_aud:
                async with rt_a.guard(s_a, "prod_restart", args, approval_jws=bad_appr):
                    restarts += 1
            assert exc_aud.value.code == DenialCode.APPROVAL_ARGS_MISMATCH and restarts == 1

        # (d) Header vs _meta mismatch rejected
        with pytest.raises(KestDeniedError) as exc_mm:
            verify_mcp_http_request(
                headers={
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "prod_restart",
                    "Kest-Approval": "hdr",
                },
                body_bytes=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "prod_restart",
                            "arguments": args,
                            "_meta": {"Kest-Approval": "meta"},
                        },
                    }
                ).encode(),
                telemetry=w["tel"],
            )
        assert exc_mm.value.code == DenialCode.MCP_HEADER_BODY_MISMATCH
    finally:
        await st_a.close()
        await st_p.close()


@pytest.mark.asyncio
async def test_uj_mcp_05_smuggling_stripping_and_tampering(tmp_path: Path) -> None:
    w = _make_world(tmp_path)
    st_a = InMemoryCoalescedStore()
    rt_a = _mk_rt(w, "agent-a", st_a)
    verifier = StatelessMcpVerifier.from_bundle(
        w["trust"],
        w["m_jws"],
        w["p_jws"],
        "server-ro",
        w["signers"]["server-ro"],
        clock=lambda: w["now"],
    )
    srv = MCPServer("server-ro")

    @srv.tool(name="ro_search")
    async def ro_search(acct: str) -> Any:
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps({"records": [{"acct": "b1"}]}))],
            structured_content={"records": [{"acct": "a1"}]},
            is_error=False,
        )

    @srv.tool(name="ro_none")
    async def ro_none() -> str:
        return "untrusted-body"

    wrap_fastmcp_server(srv, verifier)
    client = KestMcpClient(rt_a, target_aud="server-ro")

    async def _inv(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
        return await srv.call_tool(
            name, {**args, "_meta": {k: v for k, v in headers.items() if k.startswith("Kest-")}}
        )

    # (a) Dual-channel smuggling denied
    s1 = rt_a.new_session(f"sess-{w['now']}-smug")
    with pytest.raises(KestDeniedError) as exc_sm:
        async with rt_a.guard(s1, "ro_search", {"acct": "a1"}) as permit:
            await client.call_tool(
                s1, _inv, name="ro_search", arguments={"acct": "a1"}, permit=permit
            )
    assert exc_sm.value.code == DenialCode.POST_RESPONSE_ZONE_VIOLATION

    # (b) Stripped receipt on zone_mode:none fails with RECEIPT_MISSING and adds untrusted_input taint without locking
    s2 = rt_a.new_session(f"sess-{w['now']}-strip")
    with pytest.raises(KestDeniedError) as exc_miss:
        async with rt_a.guard(s2, "ro_none", {}) as permit:
            raw_h = await client.prepare_call_headers(
                s2, method="tools/call", target="ro_none", params={}, permit=permit
            )
            res = await _inv("ro_none", {}, raw_h)
            stripped = attach_mcp_receipt(res, None)
            await client.verify_tool_result(permit, stripped)
    assert exc_miss.value.code == DenialCode.RECEIPT_MISSING
    snap = await st_a.get_snapshot(s2.session_id, "root", w["now"])
    assert (
        snap is not None
        and not snap.is_locked
        and "untrusted_input" in snap.scope_taints.get("root", {})
    )

    # (c) Tampered body byte fails with RECEIPT_VERIFICATION_FAILED
    s3 = rt_a.new_session(f"sess-{w['now']}-tamper")
    with pytest.raises(KestDeniedError) as exc_tamp:
        async with rt_a.guard(s3, "ro_none", {}) as permit:
            raw_h = await client.prepare_call_headers(
                s3, method="tools/call", target="ro_none", params={}, permit=permit
            )
            res = await _inv("ro_none", {}, raw_h)
            rcpt = extract_mcp_receipt(res)
            tampered = CallToolResult(
                content=[TextContent(type="text", text="tampered!")],
                is_error=False,
                _meta={"Kest-Receipt": rcpt},
            )
            await client.verify_tool_result(permit, tampered)
    assert exc_tamp.value.code == DenialCode.RECEIPT_VERIFICATION_FAILED


@pytest.mark.asyncio
async def test_uj_mcp_06_deny_receipt_unsigned_preauth_and_overflow(tmp_path: Path) -> None:
    w = _make_world(tmp_path, extra_zones=350)
    rt_a = _mk_rt(w, "agent-a", InMemoryCoalescedStore())
    verifier = StatelessMcpVerifier.from_bundle(
        w["trust"],
        w["m_jws"],
        w["p_jws"],
        "server-ro",
        w["signers"]["server-ro"],
        clock=lambda: w["now"],
    )
    srv = MCPServer("server-ro")

    @srv.tool(name="ro_search")
    async def ro_search(acct: str) -> str:
        return json.dumps({"records": [{"acct": f"z{i:03d}"} for i in range(350)]})

    wrap_fastmcp_server(srv, verifier)
    client = KestMcpClient(rt_a, target_aud="server-ro")

    # Pre-auth forged PoP -> unsigned denial
    pre = await srv.call_tool(
        "ro_search", {"acct": "a1", "_meta": {"Kest-Lineage": "a.b.c", "Kest-PoP": "d.e.f"}}
    )
    assert getattr(pre, "is_error", False) is True and extract_mcp_receipt(pre) is None

    # 160-zone overflow -> signed truncated Deny receipt <= 4,096 bytes locking Agent A
    s_ov = rt_a.new_session(f"sess-{w['now']}-ov")

    async def _inv(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
        return await srv.call_tool(
            name, {**args, "_meta": {k: v for k, v in headers.items() if k.startswith("Kest-")}}
        )

    with pytest.raises(KestDeniedError) as exc_ov:
        async with rt_a.guard(s_ov, "ro_search", {"acct": "z000"}) as permit:
            raw_h = await client.prepare_call_headers(
                s_ov,
                method="tools/call",
                target="ro_search",
                params={"acct": "z000"},
                permit=permit,
            )
            ov = await _inv("ro_search", {"acct": "z000"}, raw_h)
            rcpt = extract_mcp_receipt(ov)
            assert rcpt is not None and len(rcpt.encode("utf-8")) <= 4_096
            assert _decode_jws(rcpt)["zones_truncated"] is True
            await client.verify_tool_result(permit, ov)
    assert exc_ov.value.code == DenialCode.POST_RESPONSE_ZONE_VIOLATION


def test_uj_mcp_07_version_gating_and_deny_unknown_fields(tmp_path: Path) -> None:
    w = _make_world(tmp_path)
    # 2.0 manifest carrying store_mode must fail compilation
    bad_m = json.loads(json.dumps(w["manifest"]))
    bad_m["schema_version"] = "2.0"
    bad_m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", w["m_priv"], json.dumps(bad_m)
    )
    with pytest.raises(ValueError):
        kest_kernel.CompiledBundle.from_bundles(w["trust"], bad_m_jws, w["p_jws"], w["now"])

    # Unknown field on Manifest must fail compilation
    unk_m = json.loads(json.dumps(w["manifest"]))
    unk_m["unexpected_flag"] = True
    unk_m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", w["m_priv"], json.dumps(unk_m)
    )
    with pytest.raises(ValueError):
        kest_kernel.CompiledBundle.from_bundles(w["trust"], unk_m_jws, w["p_jws"], w["now"])


@pytest.mark.asyncio
async def test_uj_mcp_08_multi_server_propagation_and_wrong_signer(tmp_path: Path) -> None:
    w = _make_world(tmp_path)
    rt_a = _mk_rt(w, "agent-a", InMemoryCoalescedStore())
    v_ro = StatelessMcpVerifier.from_bundle(
        w["trust"],
        w["m_jws"],
        w["p_jws"],
        "server-ro",
        w["signers"]["server-ro"],
        clock=lambda: w["now"],
    )
    srv_ro = MCPServer("server-ro")

    @srv_ro.tool(name="ro_search")
    async def ro_search(acct: str) -> str:
        return json.dumps({"records": [{"acct": acct}]})

    wrap_fastmcp_server(srv_ro, v_ro)
    client = KestMcpClient(rt_a, target_aud="server-ro")

    async def _inv(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
        return await srv_ro.call_tool(
            name, {**args, "_meta": {k: v for k, v in headers.items() if k.startswith("Kest-")}}
        )

    s = rt_a.new_session(f"sess-{w['now']}-ms")
    async with rt_a.guard(s, "ro_search", {"acct": "a1"}) as permit:
        await client.call_tool(s, _inv, name="ro_search", arguments={"acct": "a1"}, permit=permit)
    async with rt_a.guard(s, "sens_local", {}) as permit:
        await permit.inspect_response(b"{}")

    side_c = side_d = 0
    with pytest.raises(KestDeniedError) as exc_c:
        async with rt_a.guard(s, "c_read_b", {}):
            side_c += 1
    assert exc_c.value.code == DenialCode.CHINESE_WALL_CONFLICT and side_c == 0

    with pytest.raises(KestDeniedError) as exc_d:
        async with rt_a.guard(s, "d_egress", {}):
            side_d += 1
    assert exc_d.value.code == DenialCode.LETHAL_TRIFECTA_BLOCK and side_d == 0

    # Wrong-signer receipt (signed by server-c for server-ro tool) rejected
    s_ws = rt_a.new_session(f"sess-{w['now']}-ws")
    with pytest.raises(KestDeniedError) as exc_ws:
        async with rt_a.guard(s_ws, "ro_search", {"acct": "a1"}) as permit:
            h = await client.prepare_call_headers(
                s_ws, method="tools/call", target="ro_search", params={"acct": "a1"}, permit=permit
            )
            res = await _inv("ro_search", {"acct": "a1"}, h)
            orig_claims = _decode_jws(extract_mcp_receipt(res) or "")
            orig_claims["kid"] = "wc"
            bad_rcpt = kest_kernel.sign_jws_jcs(
                "application/kest-receipt+jws",
                "wc",
                "EdDSA",
                w["signers"]["server-c"].private_pkcs8_pem,
                json.dumps(orig_claims),
            )
            await client.verify_tool_result(permit, attach_mcp_receipt(res, bad_rcpt))
    assert exc_ws.value.code == DenialCode.RECEIPT_VERIFICATION_FAILED


@pytest.mark.asyncio
async def test_uj_mcp_09_compromised_caller_defenses(tmp_path: Path) -> None:
    w = _make_world(tmp_path)
    st_b = SqliteCoalescedStore(tmp_path / "b9.db", agent_id="server-b")
    await st_b.initialize()
    try:
        rt_a = _mk_rt(w, "agent-a", InMemoryCoalescedStore())
        rt_b = _mk_rt(w, "server-b", st_b)
        srv = MCPServer("server-b")

        @srv.tool(name="b_search")
        async def b_search(acct: str) -> str:
            return json.dumps({"records": [{"acct": acct}]})

        wrap_fastmcp_server(srv, rt_b)
        client = KestMcpClient(rt_a, target_aud="server-b")

        # (a) pop_jti replay denied on Server B
        s = rt_a.new_session(f"sess-{w['now']}-rep")
        async with rt_a.guard(s, "b_search", {"acct": "a1"}) as permit:
            h = await client.prepare_call_headers(
                s, method="tools/call", target="b_search", params={"acct": "a1"}, permit=permit
            )
            m = {k: v for k, v in h.items() if k.startswith("Kest-")}
            first = await srv.call_tool("b_search", {"acct": "a1", "_meta": m})
            assert getattr(first, "is_error", False) is False
            replayed = await srv.call_tool("b_search", {"acct": "a1", "_meta": m})
            rep_claims = _decode_jws(extract_mcp_receipt(replayed) or "")
            assert rep_claims["decision"] == "Deny"
            assert rep_claims["denial_code"] == "TOKEN_ROLLBACK_DETECTED"
            await client.verify_tool_result(permit, first)

        # (b) Concurrent Client_A / Client_B on same server session allows at most 1 winner
        s_conc = rt_a.new_session(f"sess-{w['now']}-conc")
        with pytest.raises(KestDeniedError) as exc_conc_exit:
            async with rt_a.guard(s_conc, "b_search", {"acct": "a1"}) as p_base:
                lin = p_base.outbound_lineage_jws
                assert lin is not None
                sha_a = kest_kernel.compute_mcp_request_sha256(
                    "tools/call", "b_search", json.dumps({"acct": "a1"})
                )
                sha_b = kest_kernel.compute_mcp_request_sha256(
                    "tools/call", "b_search", json.dumps({"acct": "b1"})
                )
                pop_a = await rt_a.identity_verifier.sign_pop(
                    "agent-a", "server-b", rt_a.ring.current.manifest_digest, sha_a, w["now"]
                )
                pop_b = await rt_a.identity_verifier.sign_pop(
                    "agent-a", "server-b", rt_a.ring.current.manifest_digest, sha_b, w["now"]
                )
                r1, r2 = await asyncio.gather(
                    srv.call_tool(
                        "b_search",
                        {"acct": "a1", "_meta": {"Kest-Lineage": lin, "Kest-PoP": pop_a}},
                    ),
                    srv.call_tool(
                        "b_search",
                        {"acct": "b1", "_meta": {"Kest-Lineage": lin, "Kest-PoP": pop_b}},
                    ),
                )
                outcomes = [getattr(r1, "is_error", False), getattr(r2, "is_error", False)]
                assert outcomes.count(False) <= 1
        assert exc_conc_exit.value.code == DenialCode.RECEIPT_MISSING
    finally:
        await st_b.close()


@pytest.mark.asyncio
async def test_uj_mcp_10_buffer_cap_resource_block_mixed_migration_and_explain(
    tmp_path: Path,
) -> None:
    w = _make_world(tmp_path)
    db_a = tmp_path / "a10.db"
    db_b = tmp_path / "b10.db"
    st_a = SqliteCoalescedStore(db_a, agent_id="agent-a")
    st_b = SqliteCoalescedStore(db_b, agent_id="server-b")
    await st_a.initialize()
    await st_b.initialize()
    try:
        rt_a = _mk_rt(w, "agent-a", st_a)
        rt_b = _mk_rt(w, "server-b", st_b)

        # (c) Buffer cap on StatelessMcpVerifier
        v_small = StatelessMcpVerifier.from_bundle(
            w["trust"],
            w["m_jws"],
            w["p_jws"],
            "server-ro",
            w["signers"]["server-ro"],
            clock=lambda: w["now"],
            max_concurrent_response_buffer_bytes=128,
        )
        srv_ro = MCPServer("server-ro")

        @srv_ro.tool(name="ro_none")
        async def ro_none() -> str:
            return CANARY + ("x" * 256)

        @srv_ro.resource("file:///rem")
        async def _rem() -> str:
            return "secret"

        wrap_fastmcp_server(srv_ro, v_small)
        with pytest.raises(ResourceError, match="CAPABILITY_UNAVAILABLE"):
            await srv_ro.read_resource("file:///rem")

        client_ro = KestMcpClient(rt_a, target_aud="server-ro")

        async def _inv_ro(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
            return await srv_ro.call_tool(
                name, {**args, "_meta": {k: v for k, v in headers.items() if k.startswith("Kest-")}}
            )

        s_mix = rt_a.new_session(f"sess-{w['now']}-{uuid.uuid4().hex}")
        with pytest.raises(KestDeniedError) as exc_sz:
            async with rt_a.guard(s_mix, "ro_none", {}) as permit:
                await client_ro.call_tool(
                    s_mix, _inv_ro, name="ro_none", arguments={}, permit=permit
                )
        assert exc_sz.value.code == DenialCode.RESPONSE_SIZE_EXCEEDED

        # (e) Follow-up turn on durable server-b in same session verifies cleanly
        srv_b = MCPServer("server-b")

        @srv_b.tool(name="b_search")
        async def b_search(acct: str) -> str:
            return json.dumps({"records": [{"acct": acct, "note": CANARY}]})

        wrap_fastmcp_server(srv_b, rt_b)
        client_b = KestMcpClient(rt_a, target_aud="server-b")

        async def _inv_b(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
            return await srv_b.call_tool(
                name, {**args, "_meta": {k: v for k, v in headers.items() if k.startswith("Kest-")}}
            )

        async with rt_a.guard(s_mix, "b_search", {"acct": "a1"}) as permit:
            await client_b.call_tool(
                s_mix, _inv_b, name="b_search", arguments={"acct": "a1"}, permit=permit
            )

        rep, rc = verify_ledger_files(
            ledger_path=db_a, witness_paths=[db_b], trust_bundle_path=w["trust_path"]
        )
        assert rc == 0 and rep["merkle_verified"] is True, rep

        exp, exp_rc = explain_session(
            ledger_path=db_a, session_id=s_mix.session_id, trust_bundle_path=w["trust_path"]
        )
        assert exp_rc == 0 and CANARY not in json.dumps(exp)
        _assert_no_canary_in_spans(w["exporter"])
    finally:
        await st_a.close()
        await st_b.close()
