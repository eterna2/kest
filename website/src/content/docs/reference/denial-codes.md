---
title: Denial Codes (30 Variants)
description: Closed deterministic DenialCode taxonomy returned by kest-kernel and KestDeniedError.
---

Every denial in `crates/kest-kernel` maps to a closed enum of **30 `DenialCode` variants** exposed in Python via `kest_kernel.DenialCode` (`KestDeniedError.code`). There are no ambiguous catch-all runtime exceptions that degrade fail-open.

Use `DenialCode.from_str(code)` or `int(code)` / `code.value` when parsing ledger summaries.

---

## Signature, Identity & Bundle Integrity (7 Codes)

| DenialCode | Layer | Trigger Condition |
| :--- | :--- | :--- |
| `NON_CANONICAL_PAYLOAD` | Kernel / Crypto | Payload fails RFC 8785 JSON canonicalization or UTF-8 validation. |
| `MANIFEST_SIGNATURE_INVALID` | Bundle / Crypto | `manifest.jws` signature verification failed or untrusted `kid`. |
| `POLICY_SIGNATURE_INVALID` | Bundle / Crypto | `policy.jws` signature invalid, tampered, or failed Cedar parse. |
| `MANIFEST_POP_FAILED` | PoP / Transport | Missing, expired, invalid, or mismatched `Kest-PoP` signature (or unpaired `Kest-Lineage` / `Kest-PoP` headers). |
| `MANIFEST_EXPIRED` | Bundle Lifecycle | Current timestamp exceeds `manifest.exp`, `policy.exp`, `approval.exp` (strict, no skew grace), or `Kest-Lineage` `exp` (+60s skew). |
| `BUNDLE_ROLLBACK_DETECTED` | Ring / Epoch | Attempted downgrade of `bundle_epoch` or `revocation_epoch`. |
| `TOKEN_ROLLBACK_DETECTED` | Hop Replay | Replayed `Kest-PoP` `jti` or incoming `Kest-Lineage` omitting a session taint committed at `<= lineage.state_version`. |

## Stage 1B Security Invariants & Session State (12 Codes)

| DenialCode | Layer | Trigger Condition |
| :--- | :--- | :--- |
| `MANIFEST_CEILING_EXCEEDED` | Stage 1B | Requested tool, zone, egress class, or mutation exceeds charter ceiling. |
| `SESSION_LOCKED` | Stage 1B / Store | Subsequent calls rejected after session entered locked/tampered state, expired (`now_utc > expires_at_utc`, tombstone, or `max_pruned_created_utc`), exceeded future skew (`> 300s`), or hit saturated `unpersisted_handoff_heads`. |
| `CHINESE_WALL_CONFLICT` | Stage 1B (COI) | Tool or resource zone conflicts with an already-locked zone in the same COI group. |
| `POST_RESPONSE_ZONE_VIOLATION` | Stage 1B (2-Phase) | Response payload JSON matched a conflicting COI zone after execution. Returns `Deny` and locks session in `enforce` mode; returns `ShadowAllow` (does **not** lock) in `shadow` mode. |
| `LETHAL_TRIFECTA_BLOCK` | Stage 1B | Session mixes untrusted external input, sensitive data/secrets, and external egress. |
| `CONFUSED_DEPUTY_BLOCK` | Stage 1B | Untrusted session provenance attempts `mutation_class == "privileged_mutation"` (unless cleared once by a valid single-use `application/kest-approval+jws` receipt when Cedar permits). |
| `SUBAGENT_UNCHARTERED` | Delegation | Target `subject_agent_id` is absent from manifest `agents`. |
| `MAX_DEPTH_EXCEEDED` | Delegation | Subagent `handoff_out` exceeds manifest `max_depth`. |
| `UPWARD_TAINT_REJECTED` | Delegation | Child attempts unsanitized taint promotion or exceeds quarantine limits on `result_return`. |
| `UNSAFE_QUARANTINE_SCHEMA` | Stage 1A / Delegation | Quarantine schema missing `additionalProperties: false`, using any of the 10 forbidden keywords (`$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `not`, `patternProperties`, `unevaluatedProperties`, `additionalItems`), exceeding nesting depth `4`, or permitting unconstrained strings. |
| `UNTAGGED_MULTITENANT_RESPONSE` | Stage 1B (2-Phase) | Two-phase resource returned response missing required tenant zone mapping. Fails closed (`Deny`) and locks session in **both `shadow` and `enforce` modes**. |
| `SHADOW_WINDOW_EXPIRED` | Governance | Audit-only shadow mode window (`shadow_expires_at`) elapsed; all calls, response inspections, handoffs, and returns fail closed with `Deny(SHADOW_WINDOW_EXPIRED)` (and lock the session if `observed_zones` has a COI conflict) until the manifest is updated. |

### Stage 1B Runtime Precedence & Approval Override Matrix

- **Evaluation order (`invariants.rs`):** `SESSION_LOCKED` → `MANIFEST_CEILING_EXCEEDED` → `CHINESE_WALL_CONFLICT` → `CONFUSED_DEPUTY_BLOCK` → `LETHAL_TRIFECTA_BLOCK` → handoff/quarantine (`engine.rs` checks `snapshot.is_locked` before `TOOL_UNCLASSIFIED`, and `precall_error` before `check_tool_invariants`, then Stage 2 Cedar).
- **Approval override:** `CONFUSED_DEPUTY_BLOCK` is the **only** Stage 1B invariant clearable once by a single-use `application/kest-approval+jws` receipt (when Stage 2 Cedar also permits it). `SESSION_LOCKED`, `MANIFEST_CEILING_EXCEEDED`, `CHINESE_WALL_CONFLICT`, and `LETHAL_TRIFECTA_BLOCK` fail with `APPROVAL_CANNOT_OVERRIDE_INVARIANT`.

## Boundary, Permit, Approval & Stage 2 Rules (11 Codes)

| DenialCode | Layer | Trigger Condition |
| :--- | :--- | :--- |
| `TOOL_UNCLASSIFIED` | Manifest / Node | Tool is missing from `tool_registry` or unregistered in `KestToolNode`. |
| `EXECUTION_PERMIT_MISSING` | Runtime Boundary | Egress or handler attempted without an active `ExecutionPermit`. |
| `SESSION_STORE_UNAVAILABLE` | Storage | SQLite WAL or configured `SessionStateStore` / `LineageStore` unavailable (fail-closed). |
| `LEDGER_WRITE_FAILED` | Storage / Rotation | Atomic WAL ledger append failed prior to permit release, `hard_blocked` disk pressure (`max_disk_bytes` / `drain_headroom_bytes`) blocked admission, `max_tombstone_rows` cap hit on custom opaque session creation, missing `root_hash` when `seq > 0`, or `verify_segment_meta` signature/claim validation failed. |
| `RESPONSE_SIZE_EXCEEDED` | Permit Gate | Tool or HTTP response exceeded `max_response_bytes`. Returns `Deny` (`lock_session: false`) in **both `shadow` and `enforce` modes**. |
| `APPROVAL_REPLAYED` | Approval JWS | Signed approval token `jti` was already consumed in this session. |
| `APPROVAL_ARGS_MISMATCH` | Approval JWS | Signed approval payload mismatches `session_id`, `agent_id`, `tool_id`, or canonical `args_sha256`. |
| `APPROVAL_SIGNER_UNTRUSTED` | Approval JWS | Approval `kid` not authorized in `TrustBundle` (`approval_signers`). |
| `APPROVAL_CANNOT_OVERRIDE_INVARIANT` | Stage 1B | Human approval cannot override the 4 non-overridable Stage 1B invariants (`SESSION_LOCKED`, `MANIFEST_CEILING_EXCEEDED`, `CHINESE_WALL_CONFLICT`, `LETHAL_TRIFECTA_BLOCK`); only `CONFUSED_DEPUTY_BLOCK` is clearable once. |
| `MCP_HEADER_BODY_MISMATCH` | MCP v2 Adapter | `Mcp-Method`/`Mcp-Name` headers mismatch JSON-RPC payload or batch array rejected. |
| `CEDAR_DEFAULT_DENY` | Stage 2 | Valid inputs satisfied Stage 1A/1B checks, but no Cedar `permit` rule matched. |
