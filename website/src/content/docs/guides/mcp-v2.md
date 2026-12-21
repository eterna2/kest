---
title: FastMCP & MCP v2
description: Wrap MCPServer instances fail-closed with wrap_fastmcp_server, sign Streamable HTTP calls with KestMcpClient, and block header-body smuggling with verify_mcp_http_request.
---

MCP servers frequently expose broad tool catalogs (GitHub, cloud IAM, databases) shared across multiple agents. Without runtime enforcement, any agent connected to the MCP server can invoke any tool — and Streamable HTTP proxies risk **header-body smuggling**, where HTTP headers declare a benign tool (`read_logs`) while the JSON-RPC body executes a privileged mutation (`rotate_prod_secret`).

## Core Helpers (`kest_runtime.adapters.mcp_v2`)

| Helper | Where It Runs | Purpose |
| :--- | :--- | :--- |
| `wrap_fastmcp_server(server, runtime, *, session_getter=None)` | In-process `MCPServer` (`mcp>=2.0`) | Intercepts `call_tool` (and `read_resource`), resolves the active session via `session_getter` or `_meta` lineage/PoP tokens, binds `normalized_request_sha256`, runs `runtime.guard(...)`, and performs two-phase inspection when `permit.is_two_phase` is true. |
| `KestMcpClient(runtime, *, target_aud)` | Upstream MCP HTTP client | `prepare_call_headers(...)` calls `handoff_out`, signs `PoP` bound to `compute_mcp_request_sha256`, and returns paired `Kest-Lineage`, `Kest-PoP`, `Mcp-Method`, and `Mcp-Name` headers. |
| `verify_mcp_http_request(*, headers, body_bytes)` | Downstream MCP HTTP endpoint | Rejects JSON-RPC batch arrays, verifies `Mcp-Method` and `Mcp-Name` match the JSON-RPC body exactly (`MCP_HEADER_BODY_MISMATCH`), extracts `Kest-Lineage` / `Kest-PoP` (headers or `_meta`), and strips `_meta` Kest fields via `strip_kest_meta`. |

## Realistic Server + Client + Smuggling Check

```python
import json
from contextvars import ContextVar
from mcp.server.mcpserver import MCPServer
from kest import DenialCode, KestDeniedError, KestSession
from kest_runtime.adapters.mcp_v2 import (
    KestMcpClient,
    verify_mcp_http_request,
    wrap_fastmcp_server,
)

# 1. Wrap MCPServer in-process — unbound calls fail closed automatically
session_var: ContextVar[KestSession | None] = ContextVar("mcp_sess", default=None)
mcp_server = MCPServer("kest-demo-mcp")

@mcp_server.tool(name="read_logs")
async def mcp_read_logs(service: str = "prod-api") -> str:
    return json.dumps({"service": service, "status": "healthy"})

wrap_fastmcp_server(mcp_server, runtime, session_getter=session_var.get)

# Unbound call returns CallToolResult(is_error=True, content=[TextContent(type="text", text="CAPABILITY_UNAVAILABLE")])
unbound = await mcp_server.call_tool("read_logs", {"service": "prod-api"})

# Bound call executes under runtime.guard()
session = runtime.new_session("sess-mcp-001")
tok = session_var.set(session)
try:
    ok = await mcp_server.call_tool("read_logs", {"service": "prod-api"})
finally:
    session_var.reset(tok)

# 2. Client prepares signed Streamable HTTP headers
mcp_client = KestMcpClient(runtime, target_aud="secops-deployer")
call_args = {"service": "prod-api"}
headers = await mcp_client.prepare_call_headers(
    session,
    child_scope_id="mcp-hop",
    subject_agent_id="secops-deployer",
    method="tools/call",
    target="read_logs",
    params=call_args,
)

# 3. Downstream server verifies headers match the JSON-RPC body verbatim
body = json.dumps({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {"name": "read_logs", "arguments": call_args},
}).encode("utf-8")
method, target, parsed_args, kest_hdrs = verify_mcp_http_request(headers=headers, body_bytes=body)

# 4. Smuggled body (`rotate_prod_secret` behind `read_logs` headers) fails closed
smuggled_body = json.dumps({
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {"name": "rotate_prod_secret", "arguments": {}},
}).encode("utf-8")
try:
    verify_mcp_http_request(headers=headers, body_bytes=smuggled_body)
except KestDeniedError as exc:
    assert exc.code is DenialCode.MCP_HEADER_BODY_MISMATCH
```

## Production Multi-Replica Deployment

Run stateless MCP server replicas behind a load balancer using `PostgresCoalescedStore` rather than a `StatefulSet` PVC. Concurrent calls targeting the same `(agent_id, session_id)` serialize behind a short per-session PostgreSQL row lock, and single-use `pop_jti` / `approval_jti` replays are rejected across all replicas via `consumed_jtis`. See [Choosing a Store](/guides/choosing-a-store/) and [PostgreSQL Stateless Deployments](/guides/postgres-deployments/).

## Common Pitfalls

- **Sending JSON-RPC batch arrays (`[{...}, {...}]`):** `verify_mcp_http_request` rejects non-object JSON-RPC payloads with `MCP_HEADER_BODY_MISMATCH` to prevent smuggling multiple tool calls behind one header signature.
- **Forgetting to bind `session_var` in a `finally` block:** Unbound calls fail closed with `EXECUTION_PERMIT_MISSING` (masked as `is_error=True`, `"CAPABILITY_UNAVAILABLE"`).
- **Assuming MCP tools can bypass `manifest.json`:** Even if `@mcp_server.tool(name="merge_pr")` is registered on the server, omitting `merge_pr` from the agent's signed manifest rejects the call before the Python handler executes.

## Runnable Examples & Next Steps

- **Full FastMCP server + `KestMcpClient` + smuggling block:** [MCP v2 Server & Client Proofs](/examples/mcp-server/)
- **MCP wrapped inside a real DevSecOps agent:** [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/)
- **Engineering Deep Dive:** [Hardening MCP & Multi-Agent Handoffs](/blog/hardening-mcp-and-multi-agent-handoffs/)
- **Next:** [Subagents & Quarantined Returns](/guides/subagents-and-lineage/)
