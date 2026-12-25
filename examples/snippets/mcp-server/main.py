from __future__ import annotations

import asyncio
import json
import tempfile
from contextvars import ContextVar
from pathlib import Path

import kest_kernel
from kest import (
    CoalescedCommitCoordinator,
    DenialCode,
    InMemoryCoalescedStore,
    KestDeniedError,
    KestRuntime,
    KestSession,
    SignerConfig,
    SqliteCoalescedStore,
    StatelessMcpVerifier,
)
from kest_devtools.keygen import (
    CANONICAL_CEDAR_SCHEMA_SHA256,
    LEDGER_DEV_ISSUER_ID,
    LEDGER_DEV_KID,
    WORKLOAD_DEV_KID,
    run_dev_keygen,
)
from kest_runtime._mcp_wire import extract_mcp_receipt
from kest_runtime.adapters.mcp_v2 import KestMcpClient, verify_mcp_http_request, wrap_fastmcp_server
from kest_runtime.identity.pop import LocalKeyPopVerifier
from mcp.server.mcpserver import MCPServer


async def main() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    tpl_dir = (
        repo_root
        / "packages"
        / "kest-devtools"
        / "src"
        / "kest_devtools"
        / "templates"
        / "devsecops"
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        keys_dir = tmp_path / "keys"
        keygen = run_dev_keygen(out_dir=keys_dir, bundle_id="mcp-server-example", sign_dir=tpl_dir)
        now = min(int(keygen["not_after"]) - 10_000, 1_800_000_000)

        store = SqliteCoalescedStore(tmp_path / "mcp.db", synchronous="FULL")
        await store.initialize()
        try:
            runtime = KestRuntime.from_bundle(
                (keys_dir / "trust_bundle.json").read_text(encoding="utf-8"),
                (keys_dir / "manifest.jws").read_text(encoding="utf-8"),
                (keys_dir / "policy.jws").read_text(encoding="utf-8"),
                agent_id="secops-triage",
                workload_signer=SignerConfig(
                    kid=WORKLOAD_DEV_KID,
                    alg="EdDSA",
                    private_pkcs8_pem=(keys_dir / "workload_priv.pem").read_text(encoding="utf-8"),
                ),
                ledger_signer=SignerConfig(
                    kid=LEDGER_DEV_KID,
                    alg="EdDSA",
                    private_pkcs8_pem=(keys_dir / "ledger_verifier_priv.pem").read_text(
                        encoding="utf-8"
                    ),
                    issuer_id=LEDGER_DEV_ISSUER_ID,
                ),
                coordinator=CoalescedCommitCoordinator(store),
                clock=lambda: now,
            )

            session_var: ContextVar[KestSession | None] = ContextVar("mcp_sess", default=None)
            mcp_server = MCPServer("kest-demo-mcp")

            @mcp_server.tool(name="read_logs")
            async def mcp_read_logs(service: str = "prod-api") -> str:
                return json.dumps({"service": service, "status": "healthy"})

            wrap_fastmcp_server(mcp_server, runtime, session_getter=session_var.get)

            # 1. Unbound MCP call fails closed with CAPABILITY_UNAVAILABLE
            unbound = await mcp_server.call_tool("read_logs", {"service": "prod-api"})
            assert getattr(unbound, "is_error", False) is True
            assert "CAPABILITY_UNAVAILABLE" in str(unbound)

            # 2. Bound session executes tool under KestRuntime.guard()
            session = runtime.new_session("sess-mcp-001")
            tok = session_var.set(session)
            try:
                ok = await mcp_server.call_tool("read_logs", {"service": "prod-api"})
                assert getattr(ok, "is_error", False) is False
                assert "healthy" in str(ok)
            finally:
                session_var.reset(tok)

            # 3. Prepare paired Kest-Lineage + Kest-PoP + Mcp-* headers for Streamable HTTP
            mcp_client = KestMcpClient(runtime, target_aud="secops-triage")
            call_args = {"service": "prod-api"}
            headers = await mcp_client.prepare_call_headers(
                session,
                child_scope_id="mcp-hop",
                subject_agent_id="secops-deployer",
                method="tools/call",
                target="read_logs",
                params=call_args,
            )
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "read_logs", "arguments": call_args},
                }
            ).encode("utf-8")
            method, target, parsed_args, kest_hdrs = verify_mcp_http_request(
                headers=headers, body_bytes=body
            )
            assert method == "tools/call"
            assert target == "read_logs"
            assert parsed_args == call_args
            assert "kest-lineage" in kest_hdrs and "kest-pop" in kest_hdrs

            # 4. Header-body smuggling mismatch fails closed
            smuggled_body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "rotate_prod_secret", "arguments": {}},
                }
            ).encode("utf-8")
            try:
                verify_mcp_http_request(headers=headers, body_bytes=smuggled_body)
                raise AssertionError("header/body mismatch must raise KestDeniedError")
            except KestDeniedError as exc:
                assert exc.code == DenialCode.MCP_HEADER_BODY_MISMATCH
        finally:
            await store.close()

    await _run_v23_stateless_mcp_demo()
    print("MCP v2 server example passed cleanly.")


async def _run_v23_stateless_mcp_demo() -> None:
    """Demonstrate v2.3 Option A StatelessMcpVerifier + Kest-Receipt verification."""
    now = 1_800_000_000
    m_priv, m_pub = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub = kest_kernel.generate_keypair("EdDSA")
    _a_priv, a_pub = kest_kernel.generate_keypair("ES256")
    l_priv, l_pub = kest_kernel.generate_keypair("EdDSA")
    wa_priv, wa_pub = kest_kernel.generate_keypair("EdDSA")
    wb_priv, wb_pub = kest_kernel.generate_keypair("EdDSA")

    trust = json.dumps(
        {
            "schema_version": "2.0",
            "bundle_id": "mcp-v23-demo",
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
                    "issuer_id": "caller-agent",
                    "alg": "EdDSA",
                    "jwk": json.loads(l_pub),
                    "not_after": now + 86_400,
                }
            ],
        }
    )
    manifest = {
        "schema_version": "2.3",
        "bundle_epoch": 1,
        "revocation_epoch": 1,
        "exp": now + 3600,
        "coi_groups": {"clients": ["Client_A", "Client_B"]},
        "quarantine_schemas": {},
        "tool_registry": {
            "search_docs": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "remote_aud": "ro-mcp",
                "zone_mode": {"kind": "none"},
            }
        },
        "agents": {
            "caller-agent": {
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
                "allowed_tools": ["search_docs"],
                "allowed_zones": ["Client_A", "Client_B"],
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
            "ro-mcp": {
                "identities": [
                    {
                        "kid": "wb",
                        "alg": "EdDSA",
                        "jwk": json.loads(wb_pub),
                        "not_after": now + 86_400,
                    }
                ],
                "enforcement_mode": "enforce",
                "store_mode": "stateless_verifier",
                "allowed_tools": ["search_docs"],
                "allowed_zones": ["Client_A", "Client_B"],
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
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
        "cedar_schema_sha256": CANONICAL_CEDAR_SCHEMA_SHA256,
        "cedar_policies": (
            '@id("allow-tools") permit(principal, action == Kest::Action::"ToolCall", resource);'
        ),
    }
    m_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m1", "EdDSA", m_priv, json.dumps(manifest)
    )
    p_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p1", "EdDSA", p_priv, json.dumps(policy)
    )
    wa = SignerConfig(kid="wa", alg="EdDSA", private_pkcs8_pem=wa_priv)
    wb = SignerConfig(kid="wb", alg="EdDSA", private_pkcs8_pem=wb_priv)
    caller = KestRuntime.from_bundle(
        trust,
        m_jws,
        p_jws,
        agent_id="caller-agent",
        workload_signer=wa,
        ledger_signer=SignerConfig(
            kid="la", alg="EdDSA", private_pkcs8_pem=l_priv, issuer_id="caller-agent"
        ),
        coordinator=CoalescedCommitCoordinator(InMemoryCoalescedStore()),
        identity_verifier=LocalKeyPopVerifier(wa, ttl_seconds=30),
        clock=lambda: now,
    )
    verifier = StatelessMcpVerifier.from_bundle(
        trust, m_jws, p_jws, "ro-mcp", wb, clock=lambda: now
    )
    ro_srv = MCPServer("ro-mcp")

    @ro_srv.tool(name="search_docs")
    async def search_docs(query: str) -> str:
        return json.dumps({"query": query, "hits": 1})

    wrap_fastmcp_server(ro_srv, verifier)
    client = KestMcpClient(caller, target_aud="ro-mcp")

    async def _invoke(name: str, args: dict[str, object], headers: dict[str, str]) -> object:
        meta = {k: v for k, v in headers.items() if k.startswith("Kest-")}
        return await ro_srv.call_tool(name, {**args, "_meta": meta})

    sess = caller.new_session()
    async with caller.guard(sess, "search_docs", {"query": "kest"}) as permit:
        res = await client.call_tool(
            sess, _invoke, name="search_docs", arguments={"query": "kest"}, permit=permit
        )
        assert extract_mcp_receipt(res) is not None


if __name__ == "__main__":
    asyncio.run(main())
