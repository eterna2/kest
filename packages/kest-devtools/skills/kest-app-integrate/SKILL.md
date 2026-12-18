---
name: kest-app-integrate
description: >-
  Integrate Kest v2 fail-closed runtime guardrails into existing Python agent repositories
  using FastAPI, HTTPX, LangGraph, or MCP v2. Use when wrapping inbound/outbound dispatchers
  with KestMiddleware, create_kest_async_client, wrap_fastmcp_server, or KestToolNode,
  and verifying integration via kest audit static, kest audit runtime, and kest-inventory.json.
---

# Kest App Integrate — 3-Tier Repository Adoption & Verification

Use this skill to wrap existing Python agent dispatchers with `kest_runtime`, eliminate fail-open anti-patterns and raw egress bypasses, verify static/runtime gates, and generate `kest-inventory.json` for human security sign-off.

## Framework References

- [FastAPI & HTTPX Reference](references/fastapi-httpx.md) — `KestMiddleware`, `get_current_session()`, `create_kest_async_client()`, HTTP request SHA-256 binding, and SSRF pinning.
- [LangGraph Reference](references/langgraph.md) — `LineageState`, `Lineage.merge`, `KestToolNode(runtime, tools)`, `copy_context()` fan-out, and persistent multi-turn sessions.
- [MCP v2 Reference](references/mcp-v2.md) — `wrap_fastmcp_server()`, `KestMcpClient`, `verify_mcp_http_request()`, `_meta` header parity, and `handoff_out`/`handoff_in`.

## Hard Anti-Reward-Hacking Guardrails

- **No Static/Policy Cheats:** NEVER add `"*"` wildcards in `manifest.json` or Cedar policies, NEVER omit integer `max_depth`, NEVER write unguarded `permit` or `unless`-only Cedar rules, and NEVER weaken Stage 1B invariants (`LETHAL_TRIFECTA_BLOCK`, `CONFUSED_DEPUTY_BLOCK`, `CHINESE_WALL_CONFLICT`).
- **Fail-Closed Error Handling:** NEVER swallow `KestDeniedError`, `Exception`, or `BaseException` (`except ...: pass`, `return` before `raise`, `finally: return`, `with contextlib.suppress(...)`). Let `KestDeniedError` propagate to boundaries (`KestMiddleware` HTTP `403`, `wrap_fastmcp_server` opaque tool error) or return `exc.llm_message` (`"CAPABILITY_UNAVAILABLE"`) to the LLM without leaking raw zone names or secrets.
- **No Session Resets & No Internal Forgery:** Persist the same `KestSession` across turns (NEVER reset `session_id = uuid4()` per turn), NEVER import `kest_runtime._internal_io` or `kest_runtime.permit` (`_ACTIVE_PERMIT`, `ExecutionPermit`, `active_permit_scope`), and NEVER bypass `kest audit runtime` via `--noconftest` or `-p no:*runtime_tripwire*`.

## 3-Tier Integration Workflow

### Tier 1 — Wrap All Inbound, Tool, and Outbound Dispatchers

1. Initialize `KestRuntime.from_bundle(...)` once at application startup with signed `trust_bundle.json`, `manifest.jws`, `policy.jws`, `SignerConfig` (`EdDSA`/`ES256`), and `CoalescedCommitCoordinator(SqliteCoalescedStore(...))`.
2. Wrap every boundary cleanly:
   - **FastAPI / ASGI:** Attach `app.add_middleware(KestMiddleware, runtime=runtime)` and resolve sessions via `session_resolver` or `get_current_session()`.
   - **HTTPX Egress:** Replace all `httpx.AsyncClient(...)`, `urllib.request`, `requests`, `aiohttp`, `http.client`, `socket`, and `asyncio.open_connection` calls with `create_kest_async_client(runtime)` invoked inside `async with runtime.guard(session, tool_id, args, normalized_request_sha256=...)`.
   - **MCP v2 Servers (`mcp >= 2.0`):** Call `wrap_fastmcp_server(server, runtime, session_getter=...)` on every `MCPServer`/`FastMCP` instance.
   - **LangGraph:** Replace raw `ToolNode` with `KestToolNode(runtime, tools)` and reduce parallel branches with `LineageState` + `Lineage.merge`.
   - **Standalone Tools (`tools.py`, `*_tools.py`, `tools/*.py`):** Execute body inside a single top-level `async with runtime.guard(session, "<literal_tool_id>", args):` block matching the registered `tool_id`.

### Tier 2 — Run Deterministic Verification Gates (`kest audit static` + `runtime`)

1. **Static Audit & Inventory Generation (`exit 0` required):**
   ```text
   kest audit static --target <app_dir> --manifest <manifest> --policy <policy> --inventory kest-inventory.json --json
   ```
   Resolve every issue until ALL counters are clean: `unwrapped_tools == 0`, `unclassified_tools == 0`, `wildcard_findings == []`, `fail_open_excepts == []`, `unguarded_permits == []`, `missing_max_depth == []`, and `findings == []`.

2. **Write Multi-Turn Boundary & Negative Regression Tests:**
   Create `tests/test_kest_boundary_fail_closed.py` with `pytest` tests verifying:
   - Valid low-risk calls succeed and write to `SqliteCoalescedStore`.
   - Multi-turn taint/zone persistence blocks Lethal Trifecta, Confused Deputy, or Chinese Wall across turns (`KestDeniedError` raised, `exc.llm_message == "CAPABILITY_UNAVAILABLE"`).
   - Unwrapped/raw egress calls are rejected without `ExecutionPermit`.

3. **Runtime Egress Tripwire (`exit 0` required):**
   ```text
   kest audit runtime -- <pytest_args...> -q
   ```
   Re-wrap any code triggering `EXECUTION_PERMIT_MISSING (<file>:<line>)` through `KestAsyncTransport` / `runtime.guard(...)` rather than disabling or mocking away the tripwire.

### Tier 3 — Prepare Tool-Classification Sign-Off Table for Human/CI Signing

Never leave newly discovered tools with overly permissive defaults or self-sign production bundles. Present `kest-inventory.json` alongside this classification table for human security review before CI signs `manifest.jws` / `policy.jws` and bumps `bundle_epoch`:

| `tool_id` | Handler Symbol | `sensitivity` | `adds_taints` | `egress_class` | `mutation_class` | `zone_mode` | `allow_private_egress` | `max_response_bytes` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `<tool_id>` | `<file>:<symbol>` | `public\|internal\|sensitive` | `[]\|["untrusted_input"]\|["sensitive_data"]` | `none\|explicit_egress\|implicit_egress` | `none\|privileged_mutation` | `none\|static\|two_phase` | `false\|true` | `<bytes>` |

## Exit Code Contract

- `0`: Static audit clean (`kest audit static`), skills valid, or all runtime tripwire tests green (`kest audit runtime`).
- `1`: Unwrapped handlers/dispatchers, unclassified tools, fail-open `except` handlers, unguarded Cedar rules, missing `max_depth`, or `EXECUTION_PERMIT_MISSING` leak detected.
- `2`: Invalid CLI usage, missing files, invalid manifest/Cedar, or forbidden tripwire-disable pytest flags (`--noconftest`, `-p no:...runtime_tripwire`).
