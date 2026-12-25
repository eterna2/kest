from __future__ import annotations

import base64
import hashlib
import json
import sys
from typing import Any

import kest_kernel
import pytest
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    InMemoryCoalescedStore,
    KestDeniedError,
    KestRuntime,
    KestTelemetry,
    SignerConfig,
    StatelessMcpVerifier,
)
from kest_runtime._mcp_wire import CANONICAL_MCP_DENIAL_RESULT_JSON, extract_mcp_receipt
from kest_runtime.adapters.mcp_v2 import KestMcpClient, wrap_fastmcp_server
from kest_runtime.identity.pop import LocalKeyPopVerifier
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult, TextContent
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from tests.test_runtime_unit import SCHEMA_SHA


def _decode_jws(jws: str) -> dict[str, Any]:
    part = jws.split(".")[1]
    padded = part + "=" * ((4 - len(part) % 4) % 4)
    return dict(json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")))


def _make_v23_bundle(
    *,
    now: int = 1_800_000_000,
    ro_store_mode: str = "stateless_verifier",
    extra_zones: int = 0,
    max_response_bytes: int | None = None,
) -> dict[str, Any]:
    m_priv, m_pub = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub = kest_kernel.generate_keypair("EdDSA")
    a_priv, a_pub = kest_kernel.generate_keypair("ES256")
    l_priv, l_pub = kest_kernel.generate_keypair("EdDSA")
    wa_priv, wa_pub = kest_kernel.generate_keypair("EdDSA")
    wb_priv, wb_pub = kest_kernel.generate_keypair("EdDSA")
    wc_priv, wc_pub = kest_kernel.generate_keypair("EdDSA")

    zones = ["Client_A", "Client_B"] + [f"Zone_{i:03d}" for i in range(extra_zones)]
    zone_map = {"a1": "Client_A", "b1": "Client_B"} | {
        f"z{i:03d}": f"Zone_{i:03d}" for i in range(extra_zones)
    }

    ro_search_spec: dict[str, Any] = {
        "sensitivity": "sensitive",
        "adds_taints": ["untrusted_input"],
        "egress_class": "none",
        "mutation_class": "none",
        "remote_aud": "mcp-ro",
        "zone_mode": {
            "kind": "two_phase",
            "request_arg_pointer": "/acct",
            "require_precall_scope": False,
            "pointer": "/records/*/acct",
            "zone_map": zone_map,
        },
    }
    if max_response_bytes is not None:
        ro_search_spec["max_response_bytes"] = max_response_bytes

    manifest: dict[str, Any] = {
        "schema_version": "2.3",
        "bundle_epoch": 1,
        "revocation_epoch": 1,
        "exp": now + 3600,
        "coi_groups": {"clients": zones},
        "quarantine_schemas": {},
        "tool_registry": {
            "ro_search": ro_search_spec,
            "ro_none": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "remote_aud": "mcp-ro",
                "zone_mode": {"kind": "none"},
            },
            "ro_static": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "remote_aud": "mcp-ro",
                "zone_mode": {"kind": "static", "zone": "Client_A"},
            },
            "durable_mut": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "privileged_mutation",
                "remote_aud": "mcp-dur",
                "zone_mode": {"kind": "none"},
            },
            "egress_ext": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "explicit_egress",
                "mutation_class": "none",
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
                "enforcement_mode": "enforce",
                "store_mode": "durable",
                "allowed_tools": ["ro_search", "ro_none", "ro_static", "durable_mut", "egress_ext"],
                "allowed_zones": zones,
                "allowed_egress_classes": ["none", "explicit_egress"],
                "allowed_mutation_classes": ["none", "privileged_mutation"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 1,
            },
            "mcp-ro": {
                "identities": [
                    {
                        "kid": "wb",
                        "alg": "EdDSA",
                        "jwk": json.loads(wb_pub),
                        "not_after": now + 86_400,
                    }
                ],
                "enforcement_mode": "enforce",
                "store_mode": ro_store_mode,
                "allowed_tools": ["ro_search", "ro_none", "ro_static"],
                "allowed_zones": zones,
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
            "mcp-dur": {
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
                "allowed_tools": ["ro_search", "ro_none", "ro_static", "durable_mut"],
                "allowed_zones": zones,
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none", "privileged_mutation"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
        },
    }
    policy = {
        "schema_version": "2.0",
        "bundle_epoch": 1,
        "revocation_epoch": 1,
        "exp": now + 3600,
        "cedar_schema_sha256": SCHEMA_SHA,
        "cedar_policies": (
            '@id("allow-tools") permit(principal, action == Kest::Action::"ToolCall", resource);\n'
            '@id("allow-handoff") permit(principal, action == Kest::Action::"HandoffOut", resource);'
        ),
    }
    trust = {
        "schema_version": "2.0",
        "bundle_id": "v23-stateless-test",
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
                "kid": "la",
                "issuer_id": "agent-a",
                "alg": "EdDSA",
                "jwk": json.loads(l_pub),
                "not_after": now + 86_400,
            },
            {
                "kid": "lb",
                "issuer_id": "mcp-dur",
                "alg": "EdDSA",
                "jwk": json.loads(l_pub),
                "not_after": now + 86_400,
            },
        ],
    }
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", m_priv, json.dumps(manifest)
    )
    p_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p1", "EdDSA", p_priv, json.dumps(policy)
    )
    return {
        "now": now,
        "trust": json.dumps(trust),
        "manifest": manifest,
        "policy": policy,
        "m_priv": m_priv,
        "p_priv": p_priv,
        "a_priv": a_priv,
        "m_jws": m_jws,
        "p_jws": p_jws,
        "wa": SignerConfig(kid="wa", alg="EdDSA", private_pkcs8_pem=wa_priv),
        "wb": SignerConfig(kid="wb", alg="EdDSA", private_pkcs8_pem=wb_priv),
        "wc": SignerConfig(kid="wc", alg="EdDSA", private_pkcs8_pem=wc_priv),
        "la": SignerConfig(kid="la", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id="agent-a"),
        "lb": SignerConfig(kid="lb", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id="mcp-dur"),
    }


def _sign_pop(
    signer: SignerConfig,
    agent_id: str,
    aud: str,
    manifest_digest: str,
    req_sha: str,
    *,
    iat: int,
    exp: int,
    jti: str,
) -> str:
    return kest_kernel.sign_jws_jcs(
        "application/kest-pop+jws",
        signer.kid,
        signer.alg,
        signer.private_pkcs8_pem,
        json.dumps(
            {
                "schema_version": "2.0",
                "kid": signer.kid,
                "agent_id": agent_id,
                "aud": aud,
                "manifest_digest": manifest_digest,
                "request_sha256": req_sha,
                "iat": iat,
                "exp": exp,
                "jti": jti,
            }
        ),
    )


def test_stateless_verifier_startup_and_reload_reject_durable_charter() -> None:
    env = _make_v23_bundle()
    now = int(env["now"])

    # StatelessMcpVerifier rejects durable charter at startup
    with pytest.raises(KestDeniedError) as exc_start:
        StatelessMcpVerifier.from_bundle(
            env["trust"], env["m_jws"], env["p_jws"], "mcp-dur", env["wc"], clock=lambda: now
        )
    assert exc_start.value.code == DenialCode.STATELESS_STORE_REQUIRED

    # StatelessMcpVerifier rejects reload_bundle switching charter to durable
    verifier = StatelessMcpVerifier.from_bundle(
        env["trust"], env["m_jws"], env["p_jws"], "mcp-ro", env["wb"], clock=lambda: now
    )
    m2 = json.loads(json.dumps(env["manifest"]))
    m2["bundle_epoch"] = 2
    m2["agents"]["mcp-ro"]["store_mode"] = "durable"
    m2_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", env["m_priv"], json.dumps(m2)
    )
    p2 = dict(env["policy"], bundle_epoch=2)
    p2_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p1", "EdDSA", env["p_priv"], json.dumps(p2)
    )
    with pytest.raises(KestDeniedError) as exc_reload:
        verifier.reload_bundle(m2_jws, p2_jws)
    assert exc_reload.value.code == DenialCode.STATELESS_STORE_REQUIRED

    # Durable KestRuntime accepts stateless_verifier charter for zero-downtime migration
    rt_mig = KestRuntime.from_bundle(
        env["trust"],
        env["m_jws"],
        env["p_jws"],
        agent_id="mcp-ro",
        workload_signer=env["wb"],
        ledger_signer=SignerConfig(
            kid="lb",
            alg="EdDSA",
            private_pkcs8_pem=env["lb"].private_pkcs8_pem,
            issuer_id="mcp-dur",
        ),
        coordinator=CoalescedCommitCoordinator(InMemoryCoalescedStore()),
        clock=lambda: now,
    )
    assert rt_mig.ring.current.agent_store_mode("mcp-ro") == "stateless_verifier"


@pytest.mark.asyncio
async def test_stateless_verifier_rejects_approval_jws_and_pop_ttl_over_30s() -> None:
    env = _make_v23_bundle()
    now = int(env["now"])
    exporter = InMemorySpanExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(exporter))
    tel = KestTelemetry(tracer_provider=tp)

    rt_a = KestRuntime.from_bundle(
        env["trust"],
        env["m_jws"],
        env["p_jws"],
        agent_id="agent-a",
        workload_signer=env["wa"],
        ledger_signer=env["la"],
        coordinator=CoalescedCommitCoordinator(InMemoryCoalescedStore()),
        identity_verifier=LocalKeyPopVerifier(env["wa"], ttl_seconds=30),
        clock=lambda: now,
    )
    verifier = StatelessMcpVerifier.from_bundle(
        env["trust"],
        env["m_jws"],
        env["p_jws"],
        "mcp-ro",
        env["wb"],
        clock=lambda: now,
        telemetry=tel,
    )
    sess = rt_a.new_session(f"sess-{now}-0001")
    args = {"acct": "a1"}
    req_sha = kest_kernel.compute_mcp_request_sha256("tools/call", "ro_search", json.dumps(args))
    invocations = 0

    async def _invoke() -> CallToolResult:
        nonlocal invocations
        invocations += 1
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps({"records": [{"acct": "a1"}]}))],
            is_error=False,
        )

    async with rt_a.guard(sess, "ro_search", args) as permit:
        assert permit.outbound_lineage_jws is not None
        lin = permit.outbound_lineage_jws
        # 1. Incoming Kest-Approval rejected with STATELESS_STORE_REQUIRED (unsigned)
        pop_30 = _sign_pop(
            env["wa"],
            "agent-a",
            "mcp-ro",
            rt_a.ring.current.manifest_digest,
            req_sha,
            iat=now,
            exp=now + 30,
            jti="pop-appr",
        )
        res_appr = await verifier.verify_and_execute_mcp_call(
            "ro_search",
            args,
            lineage_jws=lin,
            pop_jws=pop_30,
            approval_jws="fake.approval.jws",
            req_sha=req_sha,
            invoke=_invoke,
        )
        assert res_appr.is_error is True
        assert extract_mcp_receipt(res_appr) is None
        assert invocations == 0

        # 2. PoP TTL 31s rejected (unsigned)
        pop_31 = _sign_pop(
            env["wa"],
            "agent-a",
            "mcp-ro",
            rt_a.ring.current.manifest_digest,
            req_sha,
            iat=now,
            exp=now + 31,
            jti="pop-31",
        )
        res_31 = await verifier.verify_and_execute_mcp_call(
            "ro_search", args, lineage_jws=lin, pop_jws=pop_31, req_sha=req_sha, invoke=_invoke
        )
        assert res_31.is_error is True and extract_mcp_receipt(res_31) is None

        # 3. PoP iat skewed +16s rejected (STATELESS_CLOCK_SKEW_SECONDS = 15)
        pop_skew = _sign_pop(
            env["wa"],
            "agent-a",
            "mcp-ro",
            rt_a.ring.current.manifest_digest,
            req_sha,
            iat=now + 16,
            exp=now + 46,
            jti="pop-skew",
        )
        res_skew = await verifier.verify_and_execute_mcp_call(
            "ro_search", args, lineage_jws=lin, pop_jws=pop_skew, req_sha=req_sha, invoke=_invoke
        )
        assert res_skew.is_error is True and extract_mcp_receipt(res_skew) is None
        assert invocations == 0

        # 4. PoP TTL exactly 30s succeeds and returns signed receipt
        res_ok = await verifier.verify_and_execute_mcp_call(
            "ro_search", args, lineage_jws=lin, pop_jws=pop_30, req_sha=req_sha, invoke=_invoke
        )
        assert res_ok.is_error is False and invocations == 1
        rcpt = extract_mcp_receipt(res_ok)
        assert rcpt is not None
        claims = _decode_jws(rcpt)
        assert claims["verifier_mode"] == "stateless_verifier"
        assert claims["witnessed_peer"] is None
        assert claims["observed_zones"] == ["Client_A"]

        permit.bind_mcp_call("pop-appr", req_sha)
        client = KestMcpClient(rt_a, target_aud="mcp-ro")
        await client.verify_tool_result(permit, res_ok)

    spans = exporter.get_finished_spans()
    assert any(
        dict(s.attributes or {}).get("kest.denial_code") == "STATELESS_STORE_REQUIRED"
        for s in spans
    )
    assert all("pop-appr" not in json.dumps(dict(s.attributes or {})) for s in spans)


@pytest.mark.asyncio
async def test_stateless_verifier_zero_db_two_phase_overflow_and_buffer_budget() -> None:
    # Ensure StatelessMcpVerifier module itself does not import sqlite3 or psycopg
    import kest_runtime.mcp_verifier as mv

    assert "sqlite3" not in mv.__dict__ and "psycopg" not in mv.__dict__
    assert "kest_runtime.mcp_verifier" in sys.modules

    env = _make_v23_bundle(extra_zones=350)
    now = int(env["now"])
    rt_a = KestRuntime.from_bundle(
        env["trust"],
        env["m_jws"],
        env["p_jws"],
        agent_id="agent-a",
        workload_signer=env["wa"],
        ledger_signer=env["la"],
        coordinator=CoalescedCommitCoordinator(InMemoryCoalescedStore()),
        identity_verifier=LocalKeyPopVerifier(env["wa"], ttl_seconds=30),
        clock=lambda: now,
    )
    verifier = StatelessMcpVerifier.from_bundle(
        env["trust"],
        env["m_jws"],
        env["p_jws"],
        "mcp-ro",
        env["wb"],
        clock=lambda: now,
        max_concurrent_response_buffer_bytes=512,
    )
    srv = MCPServer("mcp-ro")
    mode = {"val": "clean"}

    @srv.tool(name="ro_search")
    async def ro_search(acct: str) -> str:
        if mode["val"] == "clean":
            return json.dumps({"records": [{"acct": acct}]})
        if mode["val"] == "overflow":
            return json.dumps({"records": [{"acct": f"z{i:03d}"} for i in range(350)]})
        if mode["val"] == "huge":
            return json.dumps({"records": [{"acct": "a1", "pad": "x" * 700}]})
        return json.dumps({"records": [{"acct": "b1"}]})

    wrap_fastmcp_server(srv, verifier)
    client = KestMcpClient(rt_a, target_aud="mcp-ro")

    async def _call(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
        meta = {k: v for k, v in headers.items() if k.startswith("Kest-")}
        return await srv.call_tool(name, {**args, "_meta": meta})

    # 1. Pre-auth forged PoP returns unsigned CAPABILITY_UNAVAILABLE
    bad_res = await srv.call_tool(
        "ro_search", {"acct": "a1", "_meta": {"Kest-Lineage": "a.b.c", "Kest-PoP": "d.e.f"}}
    )
    assert getattr(bad_res, "is_error", False) is True
    assert extract_mcp_receipt(bad_res) is None

    # 2. Buffer cap exceeded -> signed Deny (RESPONSE_SIZE_EXCEEDED, session_locked=False)
    s_buf = rt_a.new_session(f"sess-{now}-buf")
    mode["val"] = "huge"
    with pytest.raises(KestDeniedError) as exc_buf:
        async with rt_a.guard(s_buf, "ro_search", {"acct": "a1"}) as permit:
            await client.call_tool(
                s_buf, _call, name="ro_search", arguments={"acct": "a1"}, permit=permit
            )
    assert exc_buf.value.code == DenialCode.RESPONSE_SIZE_EXCEEDED

    # 3. Post-auth Deny hashes canonical denial JSON and locks session
    s_deny = rt_a.new_session(f"sess-{now}-deny")
    mode["val"] = "clean"
    async with rt_a.guard(s_deny, "ro_search", {"acct": "a1"}) as permit:
        await client.call_tool(
            s_deny, _call, name="ro_search", arguments={"acct": "a1"}, permit=permit
        )
    mode["val"] = "conflict"
    with pytest.raises(KestDeniedError) as exc_coi:
        async with rt_a.guard(s_deny, "ro_search", {"acct": "a1"}) as permit:
            raw_hdrs = await client.prepare_call_headers(
                s_deny,
                method="tools/call",
                target="ro_search",
                params={"acct": "a1"},
                permit=permit,
            )
            raw_res = await _call("ro_search", {"acct": "a1"}, raw_hdrs)
            rcpt = extract_mcp_receipt(raw_res)
            assert rcpt is not None
            dc = _decode_jws(rcpt)
            assert dc["decision"] == "Deny"
            assert dc["session_locked"] is True
            assert (
                dc["response_sha256"]
                == hashlib.sha256(CANONICAL_MCP_DENIAL_RESULT_JSON.encode("utf-8")).hexdigest()
            )
            await client.verify_tool_result(permit, raw_res)
    assert exc_coi.value.code == DenialCode.POST_RESPONSE_ZONE_VIOLATION

    # 4. 4,096-byte overflow receipt sets zones_truncated=True & session_locked=True
    verifier_big = StatelessMcpVerifier.from_bundle(
        env["trust"], env["m_jws"], env["p_jws"], "mcp-ro", env["wb"], clock=lambda: now
    )
    srv_ov = MCPServer("mcp-ro-ov")

    @srv_ov.tool(name="ro_search")
    async def ro_search_ov(acct: str) -> str:
        return json.dumps({"records": [{"acct": f"z{i:03d}"} for i in range(350)]})

    wrap_fastmcp_server(srv_ov, verifier_big)

    async def _call_ov(name: str, args: dict[str, Any], headers: dict[str, str]) -> Any:
        meta = {k: v for k, v in headers.items() if k.startswith("Kest-")}
        return await srv_ov.call_tool(name, {**args, "_meta": meta})

    s_ov = rt_a.new_session(f"sess-{now}-ov")
    with pytest.raises(KestDeniedError) as exc_ov:
        async with rt_a.guard(s_ov, "ro_search", {"acct": "z000"}) as permit:
            hdrs = await client.prepare_call_headers(
                s_ov,
                method="tools/call",
                target="ro_search",
                params={"acct": "z000"},
                permit=permit,
            )
            ov_res = await _call_ov("ro_search", {"acct": "z000"}, hdrs)
            ov_rcpt = extract_mcp_receipt(ov_res)
            assert ov_rcpt is not None and len(ov_rcpt.encode("utf-8")) <= 4_096
            oc = _decode_jws(ov_rcpt)
            assert oc["zones_truncated"] is True
            assert oc["session_locked"] is True
            assert oc["denial_code"] == "POST_RESPONSE_ZONE_VIOLATION"
            await client.verify_tool_result(permit, ov_res)
    assert exc_ov.value.code == DenialCode.POST_RESPONSE_ZONE_VIOLATION
