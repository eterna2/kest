---
title: 2. Guarding Tools & Responses
description: Master KestRuntime.guard inputs, ExecutionPermit response inspection, KestDeniedError handling, Turn-1 tool freezing, and two-phase response scanning.
---

Every tool execution in Kest flows through `KestRuntime.guard(...)`. Understanding its inputs, the yielded `ExecutionPermit`, and how to handle denials lets you integrate Kest cleanly into custom Python dispatchers without leaking policy internals to the LLM.

## When to Use `guard()` Directly vs. an Adapter

- **Use `runtime.guard(...)` directly** when you own a custom tool dispatcher (like `dispatch_tool` in [Minimal Quickstart](/examples/minimal-quickstart/)), wrap individual `@tool` / `StructuredTool` functions in DeepAgents, or guard internal Python SDK calls.
- **Use a framework adapter** when crossing HTTP, graph fan-out, or MCP boundaries — see [Framework Adapters Overview](/guides/framework-adapters/). (Under the hood, every adapter delegates to `runtime.guard(...)`.)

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
| `session` | `KestSession` | Live per-task or per-conversation session (`runtime.new_session("sess-001")`) carrying taints, COI zone locks, and the Merkle ledger chain across hops. |
| `tool_id` | `str` | Logical tool name requested by the LLM/caller; verified against `manifest.json` (`tool_registry` and agent `allowed_tools`). |
| `args` | `dict[str, Any]` | Structured tool arguments; JCS-canonicalized (RFC 8785), SHA-256 hashed into `kest.db`, and passed to Cedar / two-phase zone extractors. |
| `target_aud` *(kw-only)* | `str` | Target audience string (defaults to `"local"`; set to `runtime.agent_id` by `wrap_fastmcp_server`). |
| `normalized_request_sha256` *(kw-only)* | `str \| None` | Canonical request digest from `kest_kernel.compute_http_request_sha256(...)` or `compute_mcp_request_sha256(...)` binding the permit to a specific outbound HTTP/MCP payload. |
| `approval_jws` *(kw-only)* | `str \| None` | Single-use signed human approval (`application/kest-approval+jws`). Can clear `CONFUSED_DEPUTY_BLOCK` once when Cedar also permits it; cannot override any other Stage 1B invariant (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`). |
| **yields `permit`** | `ExecutionPermit` | Single-dispatch permit bound to a flushed write-ahead `INTENT` row. Call `await permit.inspect_response(raw_bytes)` to enforce response size limits and two-phase tenant zone checks before handing data to the LLM. |

## What Happens Inside the `async with` Block

1. **Pre-execution evaluation:** `kest-kernel` runs Stage 1A (crypto/protocol), Stage 1B (hard invariants), and Stage 2 (Cedar 4.15) under the active `CompiledBundle`.
2. **Write-ahead `INTENT` commit:** On `Allow`, Kest flushes the signed `INTENT` entry to `SqliteCoalescedStore` (`synchronous="FULL"` when configured; default is `"NORMAL"`), marks the permit `_intent_flushed = True`, and binds it to the current `ContextVar` (`get_active_permit()`).
3. **Tool execution:** Your code runs inside the block. If you use `create_kest_async_client(runtime)`, it inspects `get_active_permit()` and refuses any request made outside an active permit (`EXECUTION_PERMIT_MISSING`).
4. **Post-execution response gate:** Calling `await permit.inspect_response(raw_bytes)` transitions the permit to `PermitState.RETIRED`, enforces `max_response_bytes` (`RESPONSE_SIZE_EXCEEDED`), runs two-phase JSON pointer zone checks (`POST_RESPONSE_ZONE_VIOLATION` / `UNTAGGED_MULTITENANT_RESPONSE`), and commits the signed response outcome receipt.

> **Important:** `ExecutionPermit` is single-dispatch and bound to the `ContextVar` inside the `async with` block. Do not stash or reuse a `permit` after the block exits.

## Handling `KestDeniedError` Safely

Every policy, protocol, or store failure raises `KestDeniedError`:

| Attribute | Type | Safe for LLM? | Purpose |
| :--- | :--- | :--- | :--- |
| `exc.llm_message` | `Literal["CAPABILITY_UNAVAILABLE"]` | **Yes** | Always return this opaque string to the model so it cannot fingerprint policy rules or tenant locks. |
| `exc.code` | `DenialCode` | No (ops only) | Exact closed enum variant (30 variants, e.g. `TOOL_UNCLASSIFIED`, `CONFUSED_DEPUTY_BLOCK`). |
| `exc.entry_id` | `str` | No (ops only) | Ledger entry ID to correlate with `kest explain --session-id`. |
| `exc.trace_id` | `str` | No (ops only) | 32-hex OpenTelemetry trace ID for log correlation. |
| `exc.detail` | `str` | No (ops only) | Diagnostic detail for structured ops logging. |

## Two-Phase Response Scanning (`POST_RESPONSE_ZONE_VIOLATION`)

Some tools (like CRM search) cannot tell you which tenant's records they will return until *after* the query executes. Declare `zone_mode: { "kind": "two_phase", ... }` in `manifest.json` and call `await permit.inspect_response(raw_bytes)`:

```python
async with runtime.guard(session, "search_crm", {"query": "pipeline"}) as permit:
    # Even if the caller passed Client_A, suppose the backend returned a Client_B row:
    raw_bytes = await crm_backend.search("pipeline")
    # Raises KestDeniedError(DenialCode.POST_RESPONSE_ZONE_VIOLATION) AND persists is_locked = True in the session store (SessionSnapshotData.is_locked)
    # before raw_bytes is ever decoded or returned to the LLM.
    await permit.inspect_response(raw_bytes)
    return raw_bytes.decode("utf-8")
```

On a mismatch (`POST_RESPONSE_ZONE_VIOLATION` in enforce mode) or an untagged multi-tenant payload (`UNTAGGED_MULTITENANT_RESPONSE`, which locks in **both** shadow and enforce modes), Kest **locks the session (`is_locked = True`)** so subsequent calls in that session fail immediately with `SESSION_LOCKED` (preventing a 1-bit oracle attack).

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

Calling `freeze_initial_tools` returns the filtered `tuple[ToolSpec, ...]` allowed by the agent's charter in `manifest.json`. See `examples/research-agent/app.py` (`get_initial_tools`) for Turn-1 freezing alongside `deepagents.create_deep_agent`.

## Common Pitfalls

- **Decoding or logging `raw_bytes` before `await permit.inspect_response(raw_bytes)`:** Always run `inspect_response` *before* returning or printing tool output, otherwise sensitive cross-tenant bytes escape before the gate runs.
- **Using `response_bytes` larger than `max_response_bytes`:** The default limit stops runaway payloads with `RESPONSE_SIZE_EXCEEDED`. Tune `max_response_bytes` per tool in `manifest.json`.
- **Re-trying a `SESSION_LOCKED` session:** Once a two-phase zone violation locks a session, it is permanently poisoned. Start a fresh session for unrelated tasks and alert SecOps using `exc.entry_id`.
- **Skipping `normalized_request_sha256` on HTTP/MCP tools:** For outbound HTTP via `create_kest_async_client`, passing `normalized_request_sha256` is mandatory so the permit cannot be reused for a different URL or request body.

## Runnable Examples & Next Steps

- **Central dispatcher (`read_logs`, `merge_pr`, `grant_iam_role`):** [Minimal Quickstart](/examples/minimal-quickstart/)
- **Two-phase CRM scanning + Turn-1 tool freezing:** [Enterprise Research Agent (E2E)](/examples/research-agent/)
- **Next:** [3. Signed Manifests & TrustBundles](/guides/manifests-and-trust-bundles/) to author the charters and tool classifications that `guard()` enforces.
