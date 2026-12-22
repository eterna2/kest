---
title: Subagents & Quarantined Returns
description: Delegate safely across subagent boundaries with handoff_out, sign_pop, handoff_in, monotonic attenuation, and schema-validated result_return.
---

Multi-agent systems frequently delegate untrusted tasks (reading external SEC filings, tickets, or web pages) to specialized worker agents. Without cryptographic handoff lineage and **monotonic attenuation** (a child session can only keep or narrow its parent's permissions — never widen them), a subagent can either **exceed its parent's permissions** or **inject raw prompt text back upward** into a privileged orchestrator.

## The 4-Step Delegation Lifecycle

| Step | Method | Executed By | What It Proves |
| :--- | :--- | :--- | :--- |
| 1 | `await runtime.handoff_out(parent_session, child_scope_id=..., subject_agent_id=..., ephemeral_bounds=...)` | Parent agent | `subject_agent_id` and `ephemeral_bounds` are **mutually exclusive** (exactly one must be set, else `MANIFEST_CEILING_EXCEEDED`). Passing `ephemeral_bounds` requires `allow_ephemeral_children: true` on the parent (else `SUBAGENT_UNCHARTERED`). Proves child is chartered (`SUBAGENT_UNCHARTERED`), `remaining_depth > 0` (`MAX_DEPTH_EXCEEDED`), and the JSON Web Signature (`JWS`) `lineage_jws` carries active taints, Conflict-of-Interest (`COI`) locks, and monotonic bounds. |
| 2 | `await runtime.identity_verifier.sign_pop(caller_id, target_aud, manifest_digest, request_sha256, now_utc)` | Parent agent | Proof-of-Possession (`PoP`) JWS binding the caller's workload key to this exact canonical request digest. |
| 3 | `await child_runtime.handoff_in(target_aud=..., request_sha256=..., lineage_jws=..., pop_jws=...)` | Child agent | Enforces the `2048`-byte `lineage_jws` cap, verifies both JWS tokens, single-use JWT ID (`jti`) replay (`TOKEN_ROLLBACK_DETECTED`), audience, and digest (`MANIFEST_POP_FAILED`), and checks bundle/session invariants (`MANIFEST_EXPIRED`, `BUNDLE_ROLLBACK_DETECTED`, `CHINESE_WALL_CONFLICT`, `SESSION_LOCKED`), returning the attenuated `child_session`. |
| 4 | `await child_runtime.result_return(child_session, parent_scope_id=..., quarantine_schema_id=..., payload=...)` | Child agent | Validates returned JSON strictly against `quarantine_schemas.<id>` so untrusted child taint does not poison the parent (`UPWARD_TAINT_REJECTED` on raw/invalid returns). |

## Complete Code Walkthrough

```python
import kest_kernel

# Setup pattern (`runtime`, `child_runtime`, `parent_session`, `now_utc`):
# see `examples/end-to-end/research-agent/app.py` (uses `research-lead` / `filing-reader`)
# or `examples/snippets/quarantined-subagent-return/main.py` (uses `orchestrator` / `researcher`
# and passes `bind_store_identity=False` on the shared-store child runtime).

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
    parent_session.pinned_manifest_digest or runtime.ring.current.manifest_digest,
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

### Quarantined Return Preconditions

When `quarantine_schema_id` is supplied, the kernel checks all 5 preconditions before accepting a return into `parent_scope_id` (any failure raises `DenialCode.UPWARD_TAINT_REJECTED`):

1. Child effective `allowed_egress_classes` is strictly `["none"]`.
2. `parent_scope_id` is the exact direct parent of `child_session.scope_id`.
3. Parent effective `allowed_quarantine_schemas` contains `quarantine_schema_id`.
4. `payload` is not `None`.
5. Per-session quotas are not exceeded: `max_quarantined_returns_per_session` (default `8`) and `max_quarantined_return_bytes` (default `4096` JCS bytes).

## Strict `quarantine_schemas` Rules

Kest rejects loose schemas at bundle load time with `DenialCode.UNSAFE_QUARANTINE_SCHEMA`. Every quarantine schema (`crates/kest-kernel/src/quarantine.rs`) must satisfy:

- Root/node types are restricted to `boolean`, `integer`, `number`, `string`, `array`, or `object` — every `object` node requires both `"additionalProperties": false` and `"properties"`.
- **None** of the 10 forbidden keywords: `$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `not`, `patternProperties`, `unevaluatedProperties`, `additionalItems`.
- Maximum container nesting depth (`MAX_CONTAINER_DEPTH = 4`), counting `object`/`array` containers only.
- String constraints: either `enum` (1–64 entries, 1–64 bytes each; cannot mix with `pattern`) **or** anchored `pattern` (`^...$`, ≤ 64 chars, no top-level `|`, no trivial wildcards, and must reject both unconstrained-prose probes `"\x00\n<arbitrary-unconstrained-prose>"` and `"arbitrary!@#prose\t123"`; runtime value cap 256 bytes).
- Array/numeric bounds: `array` requires homogeneous `items` and `maxItems` (1–32); `integer` requires `i64` `minimum`/`maximum`; `number` requires finite `f64` `minimum`/`maximum` (booleans are rejected at runtime).

Returning `quarantine_schema_id=None` from a child when `require_quarantined_return` is `true` on either the parent or child (otherwise it allows the return and propagates the child's taints to `parent_scope_id`), or returning a payload failing schema validation, fails closed with `DenialCode.UPWARD_TAINT_REJECTED`.

## Shared Store Requirement for `result_return`

> **Important:** `result_return` updates the parent scope inside the active `SessionStateStore`. When `child_runtime` calls `result_return(..., parent_scope_id="root")`, it **must share the store** containing `parent_scope_id` (as shown in `examples/end-to-end/research-agent/app.py`). When sharing a `SqliteCoalescedStore` or `PostgresCoalescedStore`, pass **`bind_store_identity=False`** on the child's `KestRuntime.from_bundle(...)` call so `segment_meta.agent_id` and `segment_signer` stay bound to the parent workload (otherwise `configure_identity()` raises `ValueError`). In PostgreSQL, this keeps parent and child in the same `agent_id` partition for `result_return`; cross-service peers use separate `agent_id` store instances. Calling `result_return` against an isolated store populated only via `handoff_in` fails closed with `MANIFEST_CEILING_EXCEEDED` because the parent scope tree is absent.

For cross-service HTTP hops where you do not return upward into an in-process parent scope (e.g., `secops-triage` → `secops-deployer` via FastAPI), use separate ledgers on each service and cross-verify them offline with `kest verify --ledger <primary.db> --witness-ledger <peer.db> --trust-bundle <trust_bundle.json>`.

## Common Pitfalls

- **Exceeding parent `max_depth`:** Set parent `max_depth >= 1` and leaf worker `max_depth: 0` so leaf workers cannot spawn runaway chains (`MAX_DEPTH_EXCEEDED`).
- **Forgetting `bind_store_identity=False` on shared `SqliteCoalescedStore` or `PostgresCoalescedStore` children:** Binding a second distinct `agent_id` to an already-configured store raises `ValueError` by default; pass `bind_store_identity=False` on in-process child runtimes.
- **Passing extra keys in `payload`:** With `additionalProperties: false`, even one unexpected field triggers `UPWARD_TAINT_REJECTED`.
- **Calling `handoff_in` with a mismatched `request_sha256`:** Any drift in method, URL, tool name, or JSON body causes `MANIFEST_POP_FAILED`.

## Runnable Examples & Next Steps

- **Standalone quarantined return proof:** [Quarantined Subagent Return](/examples/quarantined-subagent-return/)
- **Quarantined `filing-reader` subagent (blocked raw return + valid `filing_summary_v1`):** [Enterprise Research Agent (E2E)](/examples/research-agent/)
- **Cross-service HTTP `handoff_out` → `KestMiddleware` `handoff_in`:** [FastAPI Service & PoP Handoff](/examples/fastapi-service/)
- **Shared-store PostgreSQL multi-agent deployment:** [PostgreSQL 17 Workbench (E2E)](/examples/postgres-workbench/)
- **Engineering Deep Dive:** [Hardening MCP & Multi-Agent Handoffs](/blog/hardening-mcp-and-multi-agent-handoffs/)
- **Next:** [Shadow Mode, Rollout & Revocation](/guides/production-rollout/)
