---
title: 2. Guarding Tools & Responses
description: Master KestRuntime.guard inputs, ExecutionPermit response inspection, KestDeniedError handling, Turn-1 tool freezing, and two-phase response scanning.
---

Every tool execution in Kest flows through `KestRuntime.guard(...)`. Understanding its inputs, the yielded `ExecutionPermit`, and how to handle denials lets you integrate Kest cleanly into custom Python dispatchers without leaking policy internals to the LLM.

## When to Use `guard()` Directly vs. an Adapter

- **Use `runtime.guard(...)` directly** when you own a custom tool dispatcher (like `dispatch_tool` in [Minimal Quickstart](/examples/minimal-quickstart/)), wrap individual `@tool` / LangChain `StructuredTool` functions in DeepAgents (a LangGraph-based agent framework), or guard internal Python SDK calls.
- **Use a framework adapter** when crossing HTTP, graph fan-out, or MCP boundaries — see [Framework Adapters Overview](/guides/framework-adapters/). Each adapter maps to its boundary primitive: `KestToolNode` and `wrap_fastmcp_server` call `runtime.guard(...)`, `KestMiddleware` calls `handoff_in(...)`, `KestMcpClient` calls `handoff_out(...)`, and `KestAsyncTransport` consumes `get_active_permit()` created by a caller's outer `runtime.guard(...)`.

## Exact Inputs & Output of `KestRuntime.guard(...)`

Signature from `packages/kest-runtime/src/kest_runtime/runtime.py`:

```python
@asynccontextmanager
async def guard(
    self,
    session: KestSession,
    tool_id: str,
    args: dict[str, Any],
    *,
    target_aud: str = "local",
    normalized_request_sha256: str | None = None,
    approval_jws: str | None = None,
) -> AsyncIterator[ExecutionPermit]: ...
```

| Parameter / Yield | Type | Purpose |
| :--- | :--- | :--- |
| `session` | `KestSession` | Live per-task or per-conversation session (`runtime.new_session("sess-001")`) carrying taints, COI (Conflict of Interest) zone locks, and the Merkle ledger chain across hops. |
| `tool_id` | `str` | Logical tool name requested by the LLM/caller; verified against `manifest.json` (`tool_registry` and agent `allowed_tools`). |
| `args` | `dict[str, Any]` | Structured tool arguments; canonicalized with RFC 8785 JCS (JSON Canonicalization Scheme), SHA-256 hashed into the ledger, and passed to Cedar / two-phase zone extractors. |
| `target_aud` *(kw-only)* | `str` | Target audience string (defaults to `"local"`; set to `runtime.agent_id` by `wrap_fastmcp_server`). Note: `ToolCall` ignores `target_aud` inside `kest-kernel` (`engine.rs:313`); audience binding is enforced on `HandoffIn` against `PopClaims.aud`. |
| `normalized_request_sha256` *(kw-only)* | `str \| None` | Canonical request digest from `import kest_kernel` (`kest_kernel.compute_http_request_sha256(...)` or `kest_kernel.compute_mcp_request_sha256(...)`) binding the permit to a specific outbound HTTP/MCP payload. |
| `approval_jws` *(kw-only)* | `str \| None` | Single-use signed human approval (`application/kest-approval+jws`). Can clear `CONFUSED_DEPUTY_BLOCK` once when Cedar also permits it; cannot override any other Stage 1B invariant once the tool exists and the approval itself is valid and unexpired (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`). See [5. Stage 1B Invariants & Approvals](/guides/stage-1b-invariants/). |
| **yields `permit`** | `ExecutionPermit` | Single-dispatch permit bound to a flushed write-ahead `INTENT` (or `SHADOW_WOULD_DENY`) row. Call `await permit.inspect_response(raw_bytes)` to enforce response size limits and two-phase tenant zone checks before handing data to the LLM. |

## What Happens Inside the `async with` Block

1. **Pre-execution evaluation:** `kest-kernel` runs Stage 1A (crypto/protocol), Stage 1B (hard invariants), and Stage 2 (Cedar 4.15) under the active `CompiledBundle`.
2. **Write-ahead reservation commit:** On `Allow` (`INTENT`) or `ShadowAllow` (`SHADOW_WOULD_DENY`), Kest flushes the signed entry to the configured store (for example `SqliteCoalescedStore` — default `synchronous="NORMAL"` — or `PostgresCoalescedStore`), marks the permit flushed, and binds it to the current Python `ContextVar` (task-local context variable, read via `get_active_permit()`).
3. **Tool execution:** Your code runs inside the block. If you use `create_kest_async_client(runtime)`, it inspects `get_active_permit()` and refuses any request made outside an active permit (`EXECUTION_PERMIT_MISSING`).
4. **Post-execution response gate:** Calling `await permit.inspect_response(raw_bytes)` transitions the permit to `PermitState.RETIRED` **before** awaiting the inspector (so any error leaves the permit non-retryable), enforces `max_response_bytes` (`RESPONSE_SIZE_EXCEEDED`), runs two-phase JSON pointer zone checks (`POST_RESPONSE_ZONE_VIOLATION` / `UNTAGGED_MULTITENANT_RESPONSE`), and commits the signed response outcome receipt. If the block exits cleanly without calling `inspect_response(...)`, `guard()` automatically inspects `b""` — which permanently locks `two_phase` sessions with `UNTAGGED_MULTITENANT_RESPONSE`.

> **Important:** `ExecutionPermit` is single-dispatch and bound to the `ContextVar` inside the `async with` block. Do not stash or reuse a `permit` after the block exits. Auto-inspecting adapters (`KestAsyncTransport`, `KestToolNode`, `wrap_fastmcp_server`) already call `permit.inspect_response(...)` for `two_phase` tools — do **not** call it a second time inside those tool handlers.

## Handling `KestDeniedError` Safely

Every policy, protocol, or store failure raises `KestDeniedError`:

| Attribute | Type | Safe for LLM? | Purpose |
| :--- | :--- | :--- | :--- |
| `exc.llm_message` | `Literal["CAPABILITY_UNAVAILABLE"]` | **Yes** | Always return this opaque string to the model so it cannot fingerprint policy rules or tenant locks. |
| `exc.code` | `DenialCode` | No (ops only) | Exact closed enum variant (30 variants, e.g. `TOOL_UNCLASSIFIED`, `CONFUSED_DEPUTY_BLOCK`). |
| `exc.entry_id` | `str` | No (ops only) | Ledger entry ID to correlate with `kest explain --session-id`. |
| `exc.trace_id` | `str` | No (ops only) | 32-hex OpenTelemetry trace ID for log correlation. |
| `exc.detail` | `str` | No (ops only) | Diagnostic detail for structured ops logging. |

```python
try:
    async with runtime.guard(session, tool_id, args) as permit:
        raw_bytes = await run_tool(tool_id, args)
        await permit.inspect_response(raw_bytes)
        return raw_bytes.decode("utf-8")
except KestDeniedError as exc:
    logger.warning("kest_denied code=%s entry_id=%s trace_id=%s", exc.code.value, exc.entry_id, exc.trace_id)
    return exc.llm_message  # always "CAPABILITY_UNAVAILABLE"
```

## Two-Phase Response Scanning (`POST_RESPONSE_ZONE_VIOLATION`)

Some tools (like CRM search) cannot tell you which tenant's records they will return until *after* the query executes (**two-phase** checking: pre-call checks the optional request scope, then post-call inspects the response JSON). Declare `zone_mode: { "kind": "two_phase", ... }` in `manifest.json` and call `await permit.inspect_response(raw_bytes)`:

```python
async with runtime.guard(
    session,
    "crm_search",
    {"query": "pipeline", "account_id": "client_a_001"},
) as permit:
    # Pre-scoped to Client_A via /account_id; suppose the backend returned a Client_B row (or mixed Client_A + Client_B):
    raw_bytes = await crm_backend.search("pipeline", account_id="client_a_001")
    # Raises KestDeniedError(DenialCode.POST_RESPONSE_ZONE_VIOLATION) AND persists is_locked = True (SessionSnapshotData.is_locked)
    # before raw_bytes is ever decoded or returned to the LLM.
    await permit.inspect_response(raw_bytes)
    return raw_bytes.decode("utf-8")
```

On an **unscoped fresh session** (no `account_id` and no prior zone in the same COI group), a single `Client_B` row is **allowed** and locks the session to `Client_B`. `POST_RESPONSE_ZONE_VIOLATION` fires when returned rows mismatch the pre-scoped argument, conflict with a prior session zone/COI lock, or mix multiple zones in one response.

On `POST_RESPONSE_ZONE_VIOLATION` (in `enforce` mode) or an untagged multi-tenant payload (`UNTAGGED_MULTITENANT_RESPONSE`, which locks in **both** `shadow` and `enforce` modes), Kest **locks the session (`is_locked = True`)** so subsequent calls fail immediately with `SESSION_LOCKED` (preventing a **1-bit oracle** attack, where repeated retries infer forbidden tenant data from allow/deny responses). By contrast, `RESPONSE_SIZE_EXCEEDED` denies the response **without** locking the session.

## Turn-1 Tool Freezing (`freeze_initial_tools`)

Prompt injection mid-conversation sometimes tries to widen an agent's tool catalog dynamically (e.g., after reading an external document). Freeze the allowed tool catalog on Turn 1 using `ToolSpec` and `runtime.freeze_initial_tools(session, tools)`:

```python
from kest import ToolSpec

catalog = [
    ToolSpec(name="read_public_feed", description="Fetch public market data"),
    ToolSpec(name="write_internal_draft", description="Draft internal report"),
]
frozen = runtime.freeze_initial_tools(session, catalog)
# Filters out tools outside manifest `allowed_tools` and locks `session.frozen_tools`
```

Calling `freeze_initial_tools` returns the filtered `tuple[ToolSpec, ...]` allowed by the agent's charter in `manifest.json`. It is sticky/idempotent (subsequent calls return the already-frozen tuple) and is a **prompt-catalog and cache-stability aid only** — `runtime.guard()` does not enforce `session.frozen_tools`, so `manifest.json` remains the security gate. See `examples/end-to-end/research-agent/app.py` (`get_initial_tools`) for Turn-1 freezing alongside `deepagents.create_deep_agent`.

## Common Pitfalls

- **Decoding or logging `raw_bytes` before `await permit.inspect_response(raw_bytes)`:** Always run `inspect_response` *before* returning or printing tool output, otherwise sensitive cross-tenant bytes escape before the gate runs.
- **Omitting `await permit.inspect_response(raw_bytes)` in custom dispatchers:** Exiting `async with runtime.guard(...)` cleanly without inspecting causes `guard()` to inspect `b""`, permanently locking `two_phase` sessions with `UNTAGGED_MULTITENANT_RESPONSE`. Conversely, do **not** call `inspect_response()` manually inside `KestAsyncTransport`, `KestToolNode`, or `wrap_fastmcp_server` handlers for `two_phase` tools — those adapters already auto-inspect once.
- **Returning `raw_bytes` larger than `max_response_bytes`:** The default limit is `1_048_576` bytes (1 MiB) and stops runaway payloads with `RESPONSE_SIZE_EXCEEDED` (without locking the session). Tune `max_response_bytes` per tool in `manifest.json`.
- **Re-trying a `SESSION_LOCKED` session:** Once a two-phase zone violation locks a session, it remains locked for the session's retention window (`session_ttl_seconds`, default 24h; `custom_tombstone_ttl_seconds`, default 7d). Start a fresh session for unrelated tasks and alert SecOps using `exc.entry_id`.
- **Skipping `normalized_request_sha256` on HTTP/MCP tools:** For outbound HTTP via `create_kest_async_client`, omitting `normalized_request_sha256` fails closed with `EXECUTION_PERMIT_MISSING` so the permit cannot be reused for a different URL or request body. (`wrap_fastmcp_server` computes `normalized_request_sha256` automatically.)

## Runnable Examples & Next Steps

- **Central dispatcher (`read_logs`, `merge_pr`, `grant_iam_role`):** [Minimal Quickstart](/examples/minimal-quickstart/)
- **Two-phase CRM scanning + Turn-1 tool freezing:** [Enterprise Research Agent (E2E)](/examples/research-agent/) · [Two-Phase Geo Zone Barrier](/examples/two-phase-zone-barrier/)
- **Next:** [3. Signed Manifests & TrustBundles](/guides/manifests-and-trust-bundles/) to author the charters and tool classifications that `guard()` enforces.
