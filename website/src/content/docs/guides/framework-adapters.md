---
title: Framework Adapters
description: Step-by-step wiring for FastAPI/ASGI, HTTPX SSRF defense, LangGraph parallel tool nodes, and MCP v2 servers.
---

Use the adapters in `kest_runtime.adapters` to bind request context, enforce pinned-IP egress, merge LangGraph branch lineage, and guard MCP tool endpoints.

## FastAPI / ASGI

Wrap your ASGI app with `KestMiddleware` so inbound HTTP hops carrying `Kest-Lineage` and `Kest-PoP` headers are verified atomically and bound to `get_current_session()`:

```python
from fastapi import FastAPI
from kest_runtime.adapters.fastapi import KestMiddleware, get_current_session

app = FastAPI()

@app.get("/health")
async def health():
    session = get_current_session()
    return {"session": session.session_id if session else None}

asgi_app = KestMiddleware(app, runtime=runtime)
```

## HTTPX SSRF-Safe Egress Client

Use `create_kest_async_client(runtime)` whenever an agent makes outbound HTTP requests. All requests must execute inside an active `async with runtime.guard(...)` block bound to the canonical HTTP request digest via `kest_kernel.compute_http_request_sha256(...)`:

```python
import kest_kernel
from kest_runtime.adapters.httpx_transport import create_kest_async_client

http_client = create_kest_async_client(runtime)
req_sha = kest_kernel.compute_http_request_sha256("GET", "https://example.org", "/runbook.md", b"")

async with runtime.guard(
    session,
    "read_runbook",
    {"url": "https://example.org/runbook.md"},
    normalized_request_sha256=req_sha,
) as permit:
    resp = await http_client.get("https://example.org/runbook.md")
    # Loopback & 169.254.169.254 link-local IPs are unconditionally blocked, and follow_redirects=False stops 302 redirects
```

## LangGraph (`KestToolNode` & `Lineage`)

For parallel `Send()` graph workflows, use `Lineage.merge` as the state reducer and dispatch tools through `KestToolNode`:

```python
from kest_runtime.adapters.langgraph import KestToolNode, Lineage

tool_node = KestToolNode(runtime, tools=[read_public_feed, write_internal_draft])
```

Parallel branch taints union automatically, and conflicting COI locks across concurrent branches immediately lock the merged session state (`is_locked=True`).

## MCP v2 (`wrap_fastmcp_server` & `KestMcpClient`)

Secure `MCPServer` instances without modifying tool handlers:

```python
from kest_runtime.adapters.mcp_v2 import wrap_fastmcp_server
from mcp.server.mcpserver import MCPServer

mcp_server = MCPServer("research-mcp")

@mcp_server.tool(name="read_public_feed")
async def read_public_feed(topic: str) -> str:
    return f"feed:{topic}"

wrap_fastmcp_server(mcp_server, runtime, session_getter=get_current_session)
```

For full constructor signatures, see the [Adapters API Reference](/reference/adapters/).
