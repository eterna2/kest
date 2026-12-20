# MCP v2 Adapter Reference

Concrete integration patterns matching `kest_runtime.adapters.mcp_v2` and `examples/mcp-server/main.py`.

## 1. Wrapping `MCPServer` / `FastMCP` (`wrap_fastmcp_server`)

Wrap every MCP server instance (`mcp >= 2.0`) immediately after registering `@srv.tool(...)` and `@srv.resource(...)` handlers, binding the active session via `ContextVar` (always reset inside `finally`):

```python
from contextvars import ContextVar
from mcp.server.mcpserver import MCPServer
from kest import KestSession
from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server

session_var: ContextVar[KestSession | None] = ContextVar("mcp_sess", default=None)
srv = MCPServer("research-mcp")


@srv.tool(name="read_email")
async def read_email(msg_id: str) -> dict[str, str]:
    return {"id": msg_id}


# Always wrap every server instance before serving or returning it:
wrap_fastmcp_server(srv, runtime, session_getter=session_var.get)

# Bind active session per call/request:
tok = session_var.set(active_session)
try:
    result = await srv.call_tool("read_email", {"msg_id": "m-1"})
finally:
    session_var.reset(tok)
```

### Server Wrapper Behavior

- **Request Hashing & `_meta` Stripping:** Strips `params["_meta"]["Kest-Lineage"]` and `params["_meta"]["Kest-PoP"]` (`strip_kest_meta`) before computing `kest_kernel.compute_mcp_request_sha256("tools/call", name, json.dumps(clean_args))` (or `"resources/read"`).
- **Cross-Agent Handoff & Session Resolution:** If paired `Kest-Lineage` + `Kest-PoP` metadata tokens are supplied, calls `await runtime.handoff_in(...)`; unpaired tokens fail closed (`MANIFEST_POP_FAILED`). Otherwise uses `session_getter()` or `get_current_session()`; missing session fails closed (`EXECUTION_PERMIT_MISSING`).
- **Two-Phase Inspection & Opaque Errors:** Calls `await permit.inspect_response(...)` for `two_phase` tools before returning output, and masks `KestDeniedError` behind `CallToolResult(content=[TextContent(type="text", text="CAPABILITY_UNAVAILABLE")], is_error=True)` (or `ResourceError("CAPABILITY_UNAVAILABLE")`).

## 2. Outbound MCP v2 Client & HTTP Parity (`KestMcpClient`, `verify_mcp_http_request`)

Use `KestMcpClient` when forwarding a `handoff_out` call to a downstream MCP service, and validate Streamable HTTP transport requests with `verify_mcp_http_request`:

```python
from kest_runtime.adapters.mcp_v2 import KestMcpClient, verify_mcp_http_request

call_args = {"doc": "q4"}
mcp_client = KestMcpClient(runtime, target_aud="worker-agent")
headers = await mcp_client.prepare_call_headers(
    parent_session,
    child_scope_id="child-1",
    subject_agent_id="worker-agent",
    method="tools/call",
    target="read_client_a_memo",
    # IMPORTANT: pass the tool arguments dict directly (NOT the outer JSON-RPC
    # {"name": ..., "arguments": ...} envelope) so PoP hashes match wrap_fastmcp_server!
    params=call_args,
)

method, target, hash_params, kest_headers = verify_mcp_http_request(
    headers=headers,
    body_bytes=json_rpc_body_bytes,
)
```

- **Strict Streamable HTTP Checks:** `verify_mcp_http_request` rejects JSON-RPC batch arrays and mismatches between `Mcp-Method` / `Mcp-Name` HTTP headers and the JSON-RPC body (`MCP_HEADER_BODY_MISMATCH`).
- **Sub-Agent Result Return:** Always return quarantined child outputs back to the parent via `await runtime.result_return(child_session, parent_scope_id="root", quarantine_schema_id=..., payload=...)`.
