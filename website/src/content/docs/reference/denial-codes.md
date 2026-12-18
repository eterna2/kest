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
| `MANIFEST_EXPIRED` | Bundle Lifecycle | Current timestamp exceeds `manifest.exp`, `policy.exp`, `approval.exp`, or `Kest-Lineage` `exp` (+60s skew). |
| `BUNDLE_ROLLBACK_DETECTED` | Ring / Epoch | Attempted downgrade of `bundle_epoch` or `revocation_epoch`. |
| `TOKEN_ROLLBACK_DETECTED` | Hop Replay | Replayed `Kest-PoP` `jti` or incoming `Kest-Lineage` omitting a session taint committed at `<= lineage.state_version`. |

## Stage 1B Security Invariants & Session State (12 Codes)

| DenialCode | Layer | Trigger Condition |
| :--- | :--- | :--- |
| `MANIFEST_CEILING_EXCEEDED` | Stage 1B | Requested tool, zone, egress class, or mutation exceeds charter ceiling. |
| `SESSION_LOCKED` | Stage 1B | Subsequent calls rejected after session entered locked/tampered state. |
| `CHINESE_WALL_CONFLICT` | Stage 1B (COI) | Tool or resource zone conflicts with an already-locked zone in the same COI group. |
| `POST_RESPONSE_ZONE_VIOLATION` | Stage 1B (2-Phase) | Response payload JSON matched a conflicting COI zone after execution. |
| `LETHAL_TRIFECTA_BLOCK` | Stage 1B | Session mixes untrusted external input, sensitive data/secrets, and external egress. |
| `CONFUSED_DEPUTY_BLOCK` | Stage 1B | Untrusted session provenance attempts `mutation_class == "privileged_mutation"`. |
| `SUBAGENT_UNCHARTERED` | Delegation | Target `subject_agent_id` is absent from manifest `agents`. |
| `MAX_DEPTH_EXCEEDED` | Delegation | Subagent `handoff_out` exceeds manifest `max_depth`. |
| `UPWARD_TAINT_REJECTED` | Delegation | Child attempts unsanitized taint promotion or exceeds quarantine limits on `result_return`. |
| `UNSAFE_QUARANTINE_SCHEMA` | Stage 1A / Delegation | Quarantine schema missing `additionalProperties: false`, using forbidden keywords (`$ref`, `oneOf`, `anyOf`, `allOf`), exceeding nesting depth `4`, or permitting unconstrained strings. |
| `UNTAGGED_MULTITENANT_RESPONSE` | Stage 1B (2-Phase) | Two-phase resource returned response missing required tenant zone mapping. |
| `SHADOW_WINDOW_EXPIRED` | Governance | Audit-only shadow mode window (`shadow_expires_at`) elapsed; enforcement is now strict. |

## Boundary, Permit, Approval & Stage 2 Rules (11 Codes)

| DenialCode | Layer | Trigger Condition |
| :--- | :--- | :--- |
| `TOOL_UNCLASSIFIED` | Manifest / Node | Tool is missing from `tool_registry` or unregistered in `KestToolNode`. |
| `EXECUTION_PERMIT_MISSING` | Runtime Boundary | Egress or handler attempted without an active `ExecutionPermit`. |
| `SESSION_STORE_UNAVAILABLE` | Storage | SQLite WAL or configured `SessionStateStore` / `LineageStore` unavailable (fail-closed). |
| `LEDGER_WRITE_FAILED` | Storage | Atomic WAL ledger append failed prior to permit release. |
| `RESPONSE_SIZE_EXCEEDED` | Permit Gate | Tool or HTTP response exceeded `max_response_bytes`. |
| `APPROVAL_REPLAYED` | Approval JWS | Signed approval token `jti` was already consumed in this session. |
| `APPROVAL_ARGS_MISMATCH` | Approval JWS | Signed approval payload mismatches `session_id`, `agent_id`, `tool_id`, or canonical `args_sha256`. |
| `APPROVAL_SIGNER_UNTRUSTED` | Approval JWS | Approval `kid` not authorized in `TrustBundle` (`approval_signers`). |
| `APPROVAL_CANNOT_OVERRIDE_INVARIANT` | Stage 1B | Human approval cannot override a hard Stage 1B kernel invariant. |
| `MCP_HEADER_BODY_MISMATCH` | MCP v2 Adapter | `Mcp-Method`/`Mcp-Name` headers mismatch JSON-RPC payload or batch array rejected. |
| `CEDAR_DEFAULT_DENY` | Stage 2 | Valid inputs satisfied Stage 1A/1B checks, but no Cedar `permit` rule matched. |
