---
title: Framework Adapters Overview
description: Choose the right Kest adapter for HTTPX egress, FastAPI/ASGI services, LangGraph/DeepAgents workflows, and FastMCP / MCP v2 servers.
---

Kest keeps core policy evaluation in a pure-Rust kernel (`kest-kernel`) and ships thin Python adapters under `kest_runtime.adapters.*` that connect your framework boundaries to `KestRuntime.guard(...)`, `handoff_out`, and `handoff_in`.

## Which Adapter Should I Use?

| Boundary in Your App | Adapter / Module | Install Extra | Dedicated Guide |
| :--- | :--- | :--- | :--- |
| **Outbound HTTP calls (`httpx`)** | `kest_runtime.adapters.httpx_transport` (`create_kest_async_client`, `KestAsyncTransport`) | `pip install kest` *(included)* | [HTTPX SSRF-Safe Egress](/guides/httpx-egress/) |
| **Inbound HTTP API / microservice (`FastAPI` / ASGI)** | `kest_runtime.adapters.fastapi` (`KestMiddleware`, `get_current_session`) | `pip install "kest[fastapi]"` | [FastAPI Services & PoP Handoff](/guides/fastapi-services/) |
| **Parallel tool fan-out & graphs (`LangGraph`)** | `kest_runtime.adapters.langgraph` (`KestToolNode`, `Lineage`, `LineageState`) | `pip install "kest[langgraph]"` | [LangGraph & DeepAgents](/guides/langgraph-and-deepagents/) |
| **Supervised multi-agent (`DeepAgents`)** | `StructuredTool` + `ContextVar` + `CompiledSubAgent` | `deepagents` + `kest` | [LangGraph & DeepAgents](/guides/langgraph-and-deepagents/) |
| **MCP tool server & Streamable HTTP client (`mcp>=2.0`)** | `kest_runtime.adapters.mcp_v2` (`wrap_fastmcp_server`, `KestMcpClient`, `verify_mcp_http_request`) | `pip install "kest[mcp]"` | [FastMCP & MCP v2](/guides/mcp-v2/) |
| **Cross-process / subagent lineage & quarantine** | `runtime.handoff_out` / `handoff_in` / `result_return` | `pip install kest` *(included)* | [Subagents & Quarantined Returns](/guides/subagents-and-lineage/) |

## Boundary Responsibility Split

- **Your application code** owns business logic, prompts, tool implementations, and returning `exc.llm_message` (`"CAPABILITY_UNAVAILABLE"`) to the LLM on denials.
- **Kest adapters** handle session propagation (`ContextVar`, `Kest-Lineage`, `Kest-PoP`, `Mcp-*`), pinned-IP SSRF checks, parallel branch state reduction, and opaque HTTP `403` / MCP `is_error=True` translation.
- **`kest-kernel` (pure Rust)** makes every allow/deny decision deterministically before any tool runs.

> **Import convention:** Top-level runtime classes (`KestRuntime`, `DenialCode`, `KestDeniedError`, `SqliteCoalescedStore`, `PostgresCoalescedStore`, etc.) import from `kest` (or `kest_runtime`). Framework adapters always import from `kest_runtime.adapters.*`.

## Common Pitfalls

- **Mixing raw `httpx.AsyncClient` with guarded tools:** Always replace raw `httpx.AsyncClient(...)` with `create_kest_async_client(runtime)`. `kest audit static` flags raw HTTP imports (`TID251`) and `kest audit runtime` traps unpermitted socket calls.
- **Forgetting to bind a session on MCP entry:** Unbound `wrap_fastmcp_server` calls fail closed immediately with `CAPABILITY_UNAVAILABLE`.
- **Sharing a single `ContextVar` across parallel branches without `copy_context()`:** `KestToolNode` handles this automatically; custom `asyncio.gather` fan-outs should copy context explicitly.

## Next Steps

- Pick your stack guide above, or inspect exact constructor signatures in the [Adapters API Reference](/reference/adapters/).
- Choose your production state store: [PostgreSQL Stateless Deployments](/guides/postgres-deployments/) (multi-replica) or [SQLite Ledger Operations](/guides/sqlite-ledger-operations/) (single-host).
- End-to-end multi-adapter blueprints: [Enterprise Research Agent (E2E)](/examples/research-agent/) and [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/).
