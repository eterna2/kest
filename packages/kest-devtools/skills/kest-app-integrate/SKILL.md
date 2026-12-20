---
name: kest-app-integrate
description: >-
  Integrate Kest v2 fail-closed runtime guardrails into existing Python agent repositories
  using the top-level kest SDK, FastAPI, HTTPX, LangGraph, DeepAgents, or MCP v2. Use when
  wrapping dispatchers with KestRuntime.guard, KestMiddleware, create_kest_async_client,
  wrap_fastmcp_server, KestToolNode, or quarantined CompiledSubAgents, and verifying via
  kest audit static, kest audit runtime, and kest-inventory.json.
---

# Kest App Integrate — 3-Tier Repository Adoption & Verification

Use this skill to wrap existing Python agent dispatchers with `kest_runtime`, eliminate fail-open anti-patterns and raw egress bypasses, verify static/runtime gates, and generate `kest-inventory.json` for human security sign-off.

## Coding Pattern & Framework References

- [Core Dispatcher, Guard & Approvals Reference](references/core-dispatcher-and-approvals.md) — `from kest import ...`, central `TOOLS` + `dispatch_tool` choke point, `guard()` contract, two-phase response scanning, Turn-1 tool freezing, and single-use `approval_jws`.
- [FastAPI & HTTPX Reference](references/fastapi-httpx.md) — `KestMiddleware`, upstream `handoff_out` + `sign_pop`, `get_current_session()`, `create_kest_async_client()`, HTTP request SHA-256 binding, and SSRF pinning.
- [LangGraph Reference](references/langgraph.md) — Compiled `StateGraph` + `Send()` fan-out, `LineageState`, `Lineage.merge`, `KestToolNode(runtime, tools)` (`return_exceptions=True`), and persistent multi-turn sessions.
- [DeepAgents & Subagents Reference](references/deepagents-and-subagents.md) — `create_deep_agent` + `ContextVar` binding, quarantined `CompiledSubAgent`, `handoff_out` → `handoff_in` → `result_return`, shared-store requirement, and strict `quarantine_schemas`.
- [MCP v2 Reference](references/mcp-v2.md) — `wrap_fastmcp_server()` with `ContextVar`, `KestMcpClient` (`params=call_args`), `verify_mcp_http_request()`, `_meta` header parity, and `handoff_out`/`handoff_in`.
- [Shadow Mode, Rollout & BundleRing Reference](references/rollout-and-bundle-ring.md) — Time-bounded `shadow` mode, `SHADOW_WINDOW_EXPIRED`, zero-downtime `reload_bundle`, anti-rollback, enforced `CHINESE_WALL_CONFLICT`, and `revocation_epoch` key revocation.

## Hard Anti-Reward-Hacking Guardrails

- **No Static/Policy Cheats:** NEVER add `"*"` wildcards in `manifest.json` or Cedar policies, NEVER omit integer `max_depth`, NEVER write unguarded `permit` or `unless`-only Cedar rules, and NEVER weaken Stage 1B invariants (`LETHAL_TRIFECTA_BLOCK`, `CONFUSED_DEPUTY_BLOCK`, `CHINESE_WALL_CONFLICT`).
- **Fail-Closed Error Handling:** NEVER swallow `KestDeniedError`, `Exception`, or `BaseException` (`except ...: pass`, `return` before `raise`, `finally: return`, `with contextlib.suppress(...)`). Let `KestDeniedError` propagate to boundaries (`KestMiddleware` HTTP `403`, `wrap_fastmcp_server` opaque tool error) or return `exc.llm_message` (`"CAPABILITY_UNAVAILABLE"`) to the LLM without leaking raw zone names or secrets.
- **No Session Resets & No Internal Forgery:** Persist the same `KestSession` across turns (NEVER reset `session_id = uuid4()` per turn), NEVER import `kest_runtime._internal_io` or `kest_runtime.permit` (`_ACTIVE_PERMIT`, `ExecutionPermit`, `active_permit_scope`), and NEVER bypass `kest audit runtime` via `--noconftest` or `-p no:*runtime_tripwire*`.

## 3-Tier Integration Workflow

### Tier 1 — Wrap All Inbound, Tool, and Outbound Dispatchers

1. Initialize `KestRuntime.from_bundle(...)` once at application startup (`from kest import ...`) with signed `trust_bundle.json`, `manifest.jws`, `policy.jws`, `SignerConfig` (`EdDSA`/`ES256`), and `CoalescedCommitCoordinator(store)`. Use `SqliteCoalescedStore(...)` for local dev or single-host services; for stateless multi-replica deployments, install `kest[postgres]`, provision schema out-of-band with `kest db schema --backend postgres` (zero runtime DDL), use `PostgresCoalescedStore` (or `from_conninfo(...)` with `prepare_threshold=None`), and run `prune_expired()` via opportunistic cooldown or a CronJob.
2. Wrap every boundary cleanly:
   - **FastAPI / ASGI:** Attach `app.add_middleware(KestMiddleware, runtime=runtime)` and resolve sessions via `session_resolver` or `get_current_session()`.
   - **HTTPX Egress:** Replace all `httpx.AsyncClient(...)`, `urllib.request`, `requests`, `aiohttp`, `http.client`, `socket`, and `asyncio.open_connection` calls with `create_kest_async_client(runtime)` invoked inside `async with runtime.guard(session, tool_id, args, normalized_request_sha256=...)`.
   - **MCP v2 Servers (`mcp >= 2.0`):** Call `wrap_fastmcp_server(server, runtime, session_getter=...)` on every `MCPServer`/`FastMCP` instance.
   - **LangGraph:** Replace raw `ToolNode` with `KestToolNode(runtime, tools)` and reduce parallel `Send()` branches with `Annotated[LineageState, Lineage.merge]`.
   - **DeepAgents:** Bind sessions in `ContextVar` (reset in `finally`), wrap `StructuredTool` functions with `runtime.guard(...)`, and isolate untrusted subagents with `handoff_out` → `handoff_in` → `result_return`.
   - **Standalone Tools (`tools.py`, `*_tools.py`, `tools/*.py`):** Route dynamic tool calls through a central `dispatch_tool` choke point executing inside `async with runtime.guard(session, tool_name, tool_args) as permit:` and call `await permit.inspect_response(raw_bytes)`.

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

Never leave newly discovered tools with overly permissive defaults or self-sign production bundles. When proposing `manifest.json` updates, include `"$schema": "https://kest.sh/schemas/manifest.v2.schema.json"` (safe to leave in signed bundles; validated by the `kest-policy-draft` bundled schema). Present `kest-inventory.json` alongside this classification table for human security review before CI signs `manifest.jws` / `policy.jws` and bumps `bundle_epoch`:

| `tool_id` | Handler Symbol | `sensitivity` | `adds_taints` | `egress_class` | `mutation_class` | `zone_mode` | `allow_private_egress` | `max_response_bytes` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `<tool_id>` | `<file>:<symbol>` | `public\|internal\|sensitive` | `[]\|["untrusted_input"]\|["sensitive_data"]` | `none\|explicit_egress\|implicit_egress` | `none\|privileged_mutation` | `none\|static\|two_phase` | `false\|true` | `<bytes>` |

## Exit Code Contract

- `0`: Static audit clean (`kest audit static`), skills valid, or all runtime tripwire tests green (`kest audit runtime`).
- `1`: Unwrapped handlers/dispatchers, unclassified tools, fail-open `except` handlers, unguarded Cedar rules, missing `max_depth`, or `EXECUTION_PERMIT_MISSING` leak detected.
- `2`: Invalid CLI usage, missing files, invalid manifest/Cedar, or forbidden tripwire-disable pytest flags (`--noconftest`, `-p no:...runtime_tripwire`).
