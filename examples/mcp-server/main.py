from __future__ import annotations

import asyncio
import json
import tempfile
from contextvars import ContextVar
from pathlib import Path

from kest_devtools.keygen import (
    LEDGER_DEV_ISSUER_ID,
    LEDGER_DEV_KID,
    WORKLOAD_DEV_KID,
    run_dev_keygen,
)
from kest_kernel import DenialCode
from kest_runtime import (
    CoalescedCommitCoordinator,
    KestDeniedError,
    KestRuntime,
    KestSession,
    SignerConfig,
    SqliteCoalescedStore,
)
from kest_runtime.adapters.mcp_v2 import KestMcpClient, verify_mcp_http_request, wrap_fastmcp_server
from mcp.server.mcpserver import MCPServer


async def main() -> None:
    repo_root = Path(__file__).resolve().parents[2]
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
            mcp_client = KestMcpClient(runtime, target_aud="secops-deployer")
            call_args = {"service": "prod-api"}
            headers = await mcp_client.prepare_call_headers(
                session,
                child_scope_id="mcp-hop",
                subject_agent_id="secops-deployer",
                method="tools/call",
                target="read_logs",
                params={"name": "read_logs", "arguments": call_args},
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

    print("MCP v2 server example passed cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
