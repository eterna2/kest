---
title: Subagents & Quarantined Returns
description: Delegate safely across subagent boundaries with handoff_out, sign_pop, handoff_in, monotonic attenuation, and schema-validated result_return.
---

Multi-agent systems frequently delegate untrusted tasks (reading external SEC filings, tickets, or web pages) to specialized worker agents. Without cryptographic handoff lineage, a subagent can either **exceed its parent's permissions** or **inject raw prompt text back upward** into a privileged orchestrator.

## The 4-Step Delegation Lifecycle

| Step | Method | Executed By | What It Proves |
| :--- | :--- | :--- | :--- |
| 1 | `await runtime.handoff_out(parent_session, child_scope_id=..., subject_agent_id=..., ephemeral_bounds=...)` | Parent agent | Child is chartered (`SUBAGENT_UNCHARTERED`), `remaining_depth > 0` (`MAX_DEPTH_EXCEEDED`), and `lineage_jws` carries active taints, COI locks, and monotonic bounds. |
| 2 | `await runtime.identity_verifier.sign_pop(caller_id, target_aud, manifest_digest, request_sha256, now_utc)` | Parent agent | Proof-of-Possession JWS binding the caller's workload key to this exact canonical request digest. |
| 3 | `await child_runtime.handoff_in(target_aud=..., request_sha256=..., lineage_jws=..., pop_jws=...)` | Child agent | Verifies both JWS tokens, replay `jti` (`TOKEN_ROLLBACK_DETECTED`), audience, and digest (`MANIFEST_POP_FAILED`), returning the attenuated `child_session`. |
| 4 | `await child_runtime.result_return(child_session, parent_scope_id=..., quarantine_schema_id=..., payload=...)` | Child agent | Validates returned JSON strictly against `quarantine_schemas.<id>` so untrusted child taint does not poison the parent (`UPWARD_TAINT_REJECTED` on raw/invalid returns). |

## Complete Code Walkthrough

```python
import kest_kernel

# 1. Parent emits attenuated lineage token for `filing-reader`
lineage_jws = await runtime.handoff_out(
    parent_session,
    child_scope_id="scope-filing-1",
    subject_agent_id="filing-reader",
)

# 2. Compute canonical request hash & sign Proof-of-Possession (PoP)
req_sha = kest_kernel.compute_mcp_request_sha256(
    "tools/call", "read_external_filing", '{"ticker":"ACME"}'
)
pop_jws = await runtime.identity_verifier.sign_pop(
    "research-lead",
    "filing-reader",
    runtime.ring.current.manifest_digest,
    req_sha,
    now_utc,
)

# 3. Child verifies lineage + PoP and receives an attenuated child session
child_session = await child_runtime.handoff_in(
    target_aud="filing-reader",
    request_sha256=req_sha,
    lineage_jws=lineage_jws,
    pop_jws=pop_jws,
)

# 4. Child returns ONLY schema-validated structured fields (no free-form prompt text!)
await child_runtime.result_return(
    child_session,
    parent_scope_id="root",
    quarantine_schema_id="filing_summary_v1",
    payload={"sentiment": "NEUTRAL", "fiscal_year": 2025, "ticker": "ACME"},
)
```

## Strict `quarantine_schemas` Rules

Kest rejects loose schemas at bundle load time with `DenialCode.UNSAFE_QUARANTINE_SCHEMA`. Every quarantine schema (`crates/kest-kernel/src/quarantine.rs`) must satisfy:

- Root/node types are restricted to `boolean`, `integer`, `number`, `string`, `array`, or `object` — every `object` node requires `"additionalProperties": false`.
- **None** of the 10 forbidden keywords: `$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `not`, `patternProperties`, `unevaluatedProperties`, `additionalItems`.
- Maximum nesting depth of **4**.
- String constraints: either `enum` (1–64 entries, 1–64 bytes each; cannot mix with `pattern`) **or** anchored `pattern` (`^...$`, ≤ 64 chars, no top-level `|`, no trivial wildcards; runtime value cap 256 bytes).
- Array/numeric bounds: `array` requires homogeneous `items` and `maxItems` (1–32); `integer`/`number` require finite `minimum`/`maximum`.

Returning `quarantine_schema_id=None` from a child when `require_quarantined_return` is `true` on either the parent or child (otherwise it allows the return and propagates the child's taints to `parent_scope_id`), or returning a payload failing schema validation, fails closed with `DenialCode.UPWARD_TAINT_REJECTED`.

## Shared Store Requirement for `result_return`

> **Important:** `result_return` updates the parent scope inside the active `SessionStateStore`. When `child_runtime` calls `result_return(..., parent_scope_id="root")`, it **must share the store** containing `parent_scope_id` (as shown in `examples/research-agent/app.py`). When sharing a `SqliteCoalescedStore`, pass **`bind_store_identity=False`** on the child's `KestRuntime.from_bundle(...)` call so `segment_meta.agent_id` and `segment_signer` stay bound to the parent workload (otherwise `configure_identity()` raises `ValueError`). Calling `result_return` against an isolated store populated only via `handoff_in` fails closed with `MANIFEST_CEILING_EXCEEDED` because the parent scope tree is absent.

For cross-service HTTP hops where you do not return upward into an in-process parent scope (e.g., `secops-triage` → `secops-deployer` via FastAPI), use separate SQLite ledgers on each service and cross-verify them offline with `kest verify --witness-ledger`.

## Common Pitfalls

- **Exceeding parent `max_depth`:** Set parent `max_depth >= 1` and leaf worker `max_depth: 0` so leaf workers cannot spawn runaway chains (`MAX_DEPTH_EXCEEDED`).
- **Forgetting `bind_store_identity=False` on shared `SqliteCoalescedStore` children:** Binding a second distinct `agent_id` to an already-configured `SqliteCoalescedStore` raises `ValueError` by default; pass `bind_store_identity=False` on in-process child runtimes.
- **Passing extra keys in `payload`:** With `additionalProperties: false`, even one unexpected field triggers `UPWARD_TAINT_REJECTED`.
- **Calling `handoff_in` with a mismatched `request_sha256`:** Any drift in method, URL, tool name, or JSON body causes `MANIFEST_POP_FAILED`.

## Runnable Examples & Next Steps

- **Quarantined `filing-reader` subagent (blocked raw return + valid `filing_summary_v1`):** [Enterprise Research Agent (E2E)](/examples/research-agent/)
- **Cross-service HTTP `handoff_out` → `KestMiddleware` `handoff_in`:** [FastAPI Service & PoP Handoff](/examples/fastapi-service/)
- **Engineering Deep Dive:** [Hardening MCP & Multi-Agent Handoffs](/blog/hardening-mcp-and-multi-agent-handoffs/)
- **Next:** [Shadow Mode, Rollout & Revocation](/guides/production-rollout/)
