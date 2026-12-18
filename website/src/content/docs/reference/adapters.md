---
title: Framework Adapters
description: API reference for FastAPI, HTTPX, LangGraph, and MCP v2 boundary adapters in kest_runtime.adapters.
---

Kest v2 ships four drop-in boundary adapters under `kest_runtime.adapters.*`.

---

## FastAPI / ASGI (`KestMiddleware`)

Module: `kest_runtime.adapters.fastapi`

```python
from kest_runtime.adapters.fastapi import KestMiddleware, get_current_session
```

### `KestMiddleware`

```python
class KestMiddleware:
    def __init__(
        self,
        app: Any,
        *,
        runtime: KestRuntime,
        header_prefix: str = "Kest-",
        session_resolver: Callable[[dict[str, Any]], KestSession] | None = None,
    ) -> None
```

- When paired `Kest-Lineage` and `Kest-PoP` headers are present, buffers and hashes the HTTP request via `kest_kernel.compute_http_request_sha256(...)`, calls `runtime.handoff_in(...)`, and binds the resulting `KestSession` to a `ContextVar` retrievable via `get_current_session()`.
- Rejects unpaired headers with `DenialCode.MANIFEST_POP_FAILED`.
- Translates any unhandled `KestDeniedError` thrown before response start into HTTP JSON `403` `{"error": "CAPABILITY_UNAVAILABLE", "denial_code": exc.code.value, "entry_id": exc.entry_id, "trace_id": exc.trace_id}` — scrubbing raw policy rules, zone names, and prompts while preserving safe correlation IDs for callers and telemetry.

### `get_current_session() -> KestSession | None`

Returns the request-scoped `KestSession` inside downstream route handlers or MCP handlers.

---

## HTTPX SSRF-Guarded Egress (`KestAsyncTransport`)

Module: `kest_runtime.adapters.httpx_transport`

```python
from kest_runtime.adapters.httpx_transport import (
    KestAsyncTransport,
    create_kest_async_client,
    is_ip_allowed,
)
```

### `create_kest_async_client(...)`

```python
client = create_kest_async_client(
    runtime,
    inner_transport=...,          # Optional custom AsyncBaseTransport (e.g. offline test transport)
    resolver=default_resolver,    # Optional async (host, port) -> Sequence[str] DNS resolver
)
```

- Requires an active `ExecutionPermit` (`get_active_permit()`) bound to the current `runtime.guard(...)` scope (`EXECUTION_PERMIT_MISSING` if invoked outside `guard()`).
- Resolves hostnames via `resolver`, filters IPs with `is_ip_allowed(ip_str, allow_private_egress=permit.spec.allow_private_egress)` blocking loopback, link-local (`169.254.0.0/16`), `0.0.0.0/8`, CGNAT (`100.64.0.0/10`), multicast, and IPv4-mapped IPv6 addresses.
- Pins the verified target IP into `_PinnedIpNetworkBackend` and configures `follow_redirects=False` so DNS rebinding and unfollowed `302` cloud metadata redirects cannot bypass `guard()`.
- Enforces `permit.spec.max_response_bytes` (`RESPONSE_SIZE_EXCEEDED`), and invokes `await permit.inspect_response(body_bytes)` whenever `permit.is_two_phase` is enabled (otherwise `runtime.guard()` commits `b""` on exit).

---

## LangGraph (`KestToolNode` & `Lineage.merge`)

Module: `kest_runtime.adapters.langgraph`

```python
from kest_runtime.adapters.langgraph import KestToolNode, Lineage, LineageState
```

### `LineageState` & `Lineage.merge(left, right)`

Synchronous TypedDict state reducer for parallel LangGraph `Send()` branches:
- Unions branch `taints` deduplicated in order.
- Merges `coi_locks`; marks `is_locked=True` fail-closed if two branches accessed conflicting zones within the same COI group.

### `KestToolNode(runtime, tools)`

- Maps tool functions by `.name` or `.__name__`.
- Wraps every dispatched tool invocation in `async with self.runtime.guard(session, tool_name, args):`.
- Copies `contextvars` across concurrent branches so active `ExecutionPermit` isolation never leaks across parallel tool calls.

---

## MCP v2 (`wrap_fastmcp_server` & `KestMcpClient`)

Module: `kest_runtime.adapters.mcp_v2`

```python
from kest_runtime.adapters.mcp_v2 import (
    KestMcpClient,
    strip_kest_meta,
    verify_mcp_http_request,
    wrap_fastmcp_server,
)
```

### `wrap_fastmcp_server(server, runtime, *, session_getter=None)`

Wraps `call_tool` (`tools/call`) and `read_resource` (`resources/read`) dispatchers on an `MCPServer` (`mcp >= 2.0`) or FastMCP-compatible instance so incoming MCP calls acquire a `KestRuntime.guard(...)` permit before executing the underlying coroutine.

### `KestMcpClient(runtime, *, target_aud)`

Prepares outgoing MCP Streamable HTTP headers:
- Computes canonical request digest via `kest_kernel.compute_mcp_request_sha256(method, target, json.dumps(clean_params))` after `strip_kest_meta(...)`.
- Attaches paired `Kest-Lineage`, `Kest-PoP`, `Mcp-Method`, and `Mcp-Name` headers.

### `verify_mcp_http_request(*, headers, body_bytes)`

Validates exact parity between `Mcp-Method` / `Mcp-Name` HTTP headers and JSON-RPC body fields (raising `DenialCode.MCP_HEADER_BODY_MISMATCH` on batch arrays, malformed JSON, or mismatches).
