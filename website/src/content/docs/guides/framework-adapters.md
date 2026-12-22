---
title: Framework Adapters Overview
description: Choose the right Kest adapter for HTTPX egress, FastAPI/ASGI services, LangGraph/DeepAgents workflows, and FastMCP / MCP v2 servers.
---

Kest keeps core policy evaluation in a pure-Rust kernel (`kest-kernel`) and ships thin Python adapters under `kest_runtime.adapters.*` that connect your framework boundaries to `KestRuntime.guard(...)`, `handoff_out`, `handoff_in`, and `result_return`.

## Which Adapter Should I Use?

| Boundary in Your App | Adapter / Module | Install Extra | Dedicated Guide |
| :--- | :--- | :--- | :--- |
| **Outbound HTTP calls (`httpx`)** | `kest_runtime.adapters.httpx_transport` (`create_kest_async_client`, `KestAsyncTransport`) | `pip install kest` *(included)* | [HTTPX SSRF-Safe Egress](/guides/httpx-egress/) |
| **Inbound HTTP API / microservice (`FastAPI` / Asynchronous Server Gateway Interface (`ASGI`))** | `kest_runtime.adapters.fastapi` (`KestMiddleware`, `get_current_session`) | `pip install "kest[fastapi]"` | [FastAPI Services & PoP Handoff](/guides/fastapi-services/) |
| **Parallel tool fan-out & graphs (`LangGraph`)** | `kest_runtime.adapters.langgraph` (`KestToolNode`, `Lineage`, `LineageState`) | `pip install "kest[langgraph]"` | [LangGraph & DeepAgents](/guides/langgraph-and-deepagents/) |
| **Supervised multi-agent (`DeepAgents`)** | `StructuredTool` + `ContextVar` + `CompiledSubAgent` | `deepagents` + `kest` | [LangGraph & DeepAgents](/guides/langgraph-and-deepagents/) |
| **Model Context Protocol (`MCP`) tool server & Streamable HTTP client (`mcp>=2.0`)** | `kest_runtime.adapters.mcp_v2` (`wrap_fastmcp_server`, `KestMcpClient`, `verify_mcp_http_request`) | `pip install "kest[mcp]"` | [FastMCP & MCP v2](/guides/mcp-v2/) |
| **Cross-process / subagent lineage & quarantine** | `runtime.handoff_out` / `handoff_in` / `result_return` | `pip install kest` *(included)* | [Subagents & Quarantined Returns](/guides/subagents-and-lineage/) |

> **Quick decision tip:** Use `KestToolNode` for plain Python sync/async callables in LangGraph parallel tool fan-out; use `StructuredTool` wrapping `runtime.guard()` directly when passing tools to an LLM-driven node or `DeepAgents`. Use `KestMiddleware` to verify HTTP `Kest-Lineage` / Proof-of-Possession (`PoP`) headers on FastAPI/ASGI routes; use `wrap_fastmcp_server` to guard MCP `call_tool` and `read_resource` dispatches directly.

## Boundary Responsibility Split

- **Your application code** owns business logic, prompts, tool implementations, and catching `KestDeniedError` from `runtime.guard()` or `KestToolNode` (which returns exceptions inside `out["tool_results"]`) to return `exc.llm_message` (`"CAPABILITY_UNAVAILABLE"`) to the LLM.
- **Kest adapters** handle session propagation (`ContextVar`, `Kest-Lineage`, `Kest-PoP`, and `Mcp-*` headers such as `Mcp-Method` and `Mcp-Name`), pinned-IP Server-Side Request Forgery (`SSRF`) checks, and parallel branch Conflict-of-Interest (`COI`) state reduction. Two adapters translate denials automatically: `wrap_fastmcp_server` turns `call_tool` denials into `CallToolResult(is_error=True, ...)` and `read_resource` denials into `ResourceError("CAPABILITY_UNAVAILABLE")`; `KestMiddleware` turns unhandled pre-response denials into HTTP `403` JSON.
- **`kest-kernel` (pure Rust)** makes every allow/deny decision deterministically before any tool runs.

> **Import convention:** Top-level runtime classes (`KestRuntime`, `DenialCode`, `KestDeniedError`, `SqliteCoalescedStore`, `PostgresCoalescedStore`, etc.) import from `kest` (or `kest_runtime`). Framework adapters always import from `kest_runtime.adapters.*`. The `kest_kernel` module exposes pure-Rust cryptography and request-hashing helpers (`compute_http_request_sha256`, `compute_mcp_request_sha256`), and `PostgresCoalescedStore` requires `pip install "kest[postgres]"`.

## Common Pitfalls

- **Mixing raw `httpx.AsyncClient` with guarded tools:** Always replace raw `httpx.AsyncClient(...)` with `create_kest_async_client(runtime)`. `kest audit static` flags raw HTTP imports (`TID251`) as well as subprocesses, `urllib3`, `websockets`, `importlib.import_module`, and private `kest_runtime.permit` / `kest_runtime._internal_io` access. `kest audit runtime` runs `pytest` with an audit-hook tripwire that traps unpermitted socket and subprocess calls during tests (it is a test check, not a production runtime guard).
- **Forgetting to bind a session on MCP entry:** Unbound `wrap_fastmcp_server` calls fail closed immediately with `CAPABILITY_UNAVAILABLE`.
- **Sharing a single `ContextVar` across parallel branches without `copy_context()`:** `KestToolNode` handles this automatically; custom `asyncio.gather` fan-outs should spawn each branch via `asyncio.create_task(coro, context=contextvars.copy_context())`.

## Next Steps

- Pick your stack guide above, or inspect exact constructor signatures in the [Adapters API Reference](/reference/adapters/).
- Choose your production state store: [Choosing a Store: SQLite vs. PostgreSQL](/guides/choosing-a-store/) ([SQLite](/guides/sqlite-ledger-operations/) · [PostgreSQL](/guides/postgres-deployments/)).
- End-to-end multi-adapter blueprints: [Enterprise Research Agent (E2E)](/examples/research-agent/), [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/), [PostgreSQL 17 Workbench (E2E)](/examples/postgres-workbench/), [Quarantined Subagent Return](/examples/quarantined-subagent-return/), and [Two-Phase Geo Zone Barrier](/examples/two-phase-zone-barrier/).
