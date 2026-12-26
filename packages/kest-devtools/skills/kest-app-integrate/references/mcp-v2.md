# MCP v2 Adapter Reference

Concrete integration patterns matching `kest_runtime.adapters.mcp_v2` and `examples/snippets/mcp-server/main.py`.

## 1. Wrapping `MCPServer` / `FastMCP` (`wrap_fastmcp_server`)

Wrap every MCP server instance (`mcp >= 2.0`) immediately after registering `@srv.tool(...)` and `@srv.resource(...)` handlers. `wrap_fastmcp_server` accepts either a durable `KestRuntime` (using `PostgresCoalescedStore` or `SqliteCoalescedStore`) or a zero-DB Option A `StatelessMcpVerifier` (strictly for read-only, non-egressing tools with `store_mode: "stateless_verifier"`, `max_depth: 0`, no approvals, and no `remote_aud` chaining):

```python
from contextvars import ContextVar
from mcp.server.mcpserver import MCPServer
from kest import KestSession, StatelessMcpVerifier
from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server

session_var: ContextVar[KestSession | None] = ContextVar("mcp_sess", default=None)
srv = MCPServer("research-mcp")


@srv.tool(name="read_email")
async def read_email(msg_id: str) -> dict[str, str]:
    return {"id": msg_id}


# Durable multi-replica or local server:
wrap_fastmcp_server(srv, runtime, session_getter=session_var.get)

# Or zero-DB Option A read-only MCP server (requires store_mode="stateless_verifier" in manifest):
# verifier = StatelessMcpVerifier.from_bundle(trust, manifest_jws, policy_jws, "ro-mcp", workload_signer)
# wrap_fastmcp_server(srv, verifier)

# Local single-hop calls bind active session per request (reset inside finally):
tok = session_var.set(active_session)
try:
    result = await srv.call_tool("read_email", {"msg_id": "m-1"})
finally:
    session_var.reset(tok)
```

### Server Wrapper Behavior

- **Request Hashing & `_meta` Stripping:** Strips `Kest-Lineage`, `Kest-PoP`, `Kest-Approval`, and `Kest-Receipt` from `_meta` (`strip_kest_meta`) before computing `kest_kernel.compute_mcp_request_sha256("tools/call", name, json.dumps(clean_args))` (or `"resources/read"`). Rejects conflicting HTTP header vs `_meta` values with `MCP_HEADER_BODY_MISMATCH`.
- **Cross-Service `McpCall` & Signed Receipts (`v2.3`):**
  - On `StatelessMcpVerifier`, paired `Kest-Lineage` + `Kest-PoP` tokens run through `verify_and_execute_mcp_call(...)` (`0 <= pop.exp - pop.iat <= 30s`, `15s` clock skew; rejects any `Kest-Approval` with `STATELESS_STORE_REQUIRED`).
  - On durable `KestRuntime`, paired inbound tokens take the coalesced 2-transaction `runtime.guard_mcp_call(...)` path (`action_kind="McpCall"`, `state_scope_id="root"`, length-prefixed `mcp:{len}:{agent}:{sid}` isolation).
  - Unpaired tokens fail closed (`MANIFEST_POP_FAILED`). Local calls with no inbound tokens fall back to `session_getter()` / `get_current_session()`; missing session fails closed (`EXECUTION_PERMIT_MISSING`).
- **Response Inspection & `_meta["Kest-Receipt"]`:** Always inspects the canonical camelCase `CallToolResult` envelope (including `structuredContent`, multi-block `content`, and `isError`), strips any handler-supplied `_meta["Kest-Receipt"]`, attaches a signed `application/kest-receipt+jws` (`<= 4_096` bytes) on `Allow`, `ShadowAllow`, and post-auth `Deny`, and masks `KestDeniedError` behind `CallToolResult(content=[TextContent(type="text", text="CAPABILITY_UNAVAILABLE")], is_error=True)` (or `ResourceError("CAPABILITY_UNAVAILABLE")`).
- **`resources/read`:** Fails closed when a `ToolSpec` declares a remote `remote_aud` or when hosted on `StatelessMcpVerifier`.

## 2. Outbound MCP v2 Client & HTTP Parity (`KestMcpClient`, `verify_mcp_http_request`)

Inside `async with runtime.guard(session, tool_id, args, approval_jws=...) as permit:`, `KestMcpClient` sources `Kest-Lineage` from `permit.outbound_lineage_jws` (zero extra `handoff_out` call), latches single-use dispatch via `permit.bind_mcp_call(pop_jti, req_sha)`, validates `target_aud` against `ToolSpec.remote_aud`, and verifies `_meta["Kest-Receipt"]` on return:

```python
from kest_runtime.adapters.mcp_v2 import KestMcpClient, verify_mcp_http_request
from kest_runtime.identity.pop import LocalKeyPopVerifier

# Target stateless_verifier servers with PoP TTL <= 30s:
# pop_verifier = LocalKeyPopVerifier(workload_signer, ttl_seconds=30)

call_args = {"doc": "q4"}
mcp_client = KestMcpClient(runtime, target_aud="worker-mcp")

async with runtime.guard(session, "read_client_a_memo", call_args) as permit:
    # `call_tool` prepares HTTP headers (`transport="http"`) or `_meta` (`transport="stdio"`),
    # catches post-dispatch transport errors to commit RECEIPT_MISSING immediately,
    # and calls `verify_tool_result(permit, raw_result)` automatically:
    result = await mcp_client.call_tool(
        session,
        transport_invoke,
        name="read_client_a_memo",
        arguments=call_args,
        transport="http",
        permit=permit,
        approval_jws=optional_approval_jws,  # requires target_aud in v2.3 approvals
    )

method, target, hash_params, kest_headers = verify_mcp_http_request(
    headers=headers,
    body_bytes=json_rpc_body_bytes,
    telemetry=runtime.telemetry,
)
```

- **Strict Streamable HTTP Checks:** `verify_mcp_http_request` rejects JSON-RPC batch arrays, mismatches between `Mcp-Method` / `Mcp-Name` HTTP headers and the JSON-RPC body, and differing HTTP header vs `_meta` token values (`MCP_HEADER_BODY_MISMATCH`, incrementing `kest_mcp_request_header_meta_mismatch_total`).
- **Single-Dispatch Permit Latching:** Calling `prepare_call_headers` / `prepare_call_meta` twice with the same `permit` raises `EXECUTION_PERMIT_MISSING`.
- **Sub-Agent Result Return:** Always return quarantined child outputs back to the parent via `await runtime.result_return(child_session, parent_scope_id="root", quarantine_schema_id=..., payload=...)`.
