---
title: 5. Stage 1B Invariants & Approvals
description: Understand the exact precedence order of Stage 1B kernel invariants, which one supports single-use human approval overrides, and how approval replay/tampering are blocked.
---

**Stage 1B invariants** are compiled Rust security checks evaluated *unconditionally* in deterministic priority order **after** Stage 1A crypto/protocol verification and **before** Stage 2 Cedar evaluation inside `crates/kest-kernel/src/invariants.rs`.

## Approval Override Matrix

Every Stage 1B invariant is hard-enforced — **except `CONFUSED_DEPUTY_BLOCK`**, which is the *only* Stage 1B rule that can be cleared once by a signed single-use `application/kest-approval+jws` receipt bound to `(session_id, agent_id, tool_id, args_sha256, jti)` (and only if Stage 2 Cedar also permits the call):

| Priority | Stage 1B Invariant | DenialCode | Can `approval_jws` Override It? |
| :--- | :--- | :--- | :--- |
| 1 | Session Lock / Conflicting Observed Zones | `SESSION_LOCKED` | **No** → returns `APPROVAL_CANNOT_OVERRIDE_INVARIANT` |
| 2 | Manifest Capability Ceilings | `MANIFEST_CEILING_EXCEEDED` | **No** → returns `APPROVAL_CANNOT_OVERRIDE_INVARIANT` |
| 3 | Chinese Wall Conflict | `CHINESE_WALL_CONFLICT` | **No** → returns `APPROVAL_CANNOT_OVERRIDE_INVARIANT` |
| 4 | Confused Deputy | `CONFUSED_DEPUTY_BLOCK` | **Yes (single-use)** if signature, `args_sha256`, `session_id`, `agent_id`, `tool_id`, `jti`, and Cedar all pass |
| 5 | Lethal Trifecta | `LETHAL_TRIFECTA_BLOCK` | **No** → returns `APPROVAL_CANNOT_OVERRIDE_INVARIANT` |
| 6 | Subagent Handoff & Quarantine | `SUBAGENT_UNCHARTERED` / `MAX_DEPTH_EXCEEDED` / `UPWARD_TAINT_REJECTED` | **No** (no approval override path on handoff/return) |

> *Note:* The table above reflects the exact runtime evaluation order in `crates/kest-kernel/src/invariants.rs` (Chinese Wall runs at priority 3, before Confused Deputy at 4 and Lethal Trifecta at 5). Section headings below retain stable URL anchors.

## 1. Session Lock (`SESSION_LOCKED`)

Evaluated first: once a session sets `is_locked = true` (due to `POST_RESPONSE_ZONE_VIOLATION` in enforce mode, `UNTAGGED_MULTITENANT_RESPONSE` in **both** shadow and enforce modes, expired shadow mode with conflicting `observed_zones`, or ambiguous crash recovery) — or when an `enforce` session observes conflicting zones within the same COI group — every subsequent `ToolCall`, `HandoffOut`, `HandoffIn`, and `ResultReturn` fails closed immediately.

## 2. Manifest Capability Ceilings (`MANIFEST_CEILING_EXCEEDED`)

Ensures requested `tool_id`, `egress_class`, `mutation_class`, and resolved `zone` stay within the active agent's signed manifest ceiling (intersected with any parent `HandoffOut` / ephemeral bounds). Passing a signed human approval receipt cannot raise a manifest ceiling (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`).

## 3. Lethal Trifecta (`LETHAL_TRIFECTA_BLOCK`)

Triggers when a single session trajectory mixes all three ingredients:

1. `untrusted_input` taint (e.g., `read_external_pr`, `read_email`, `http_get`)
2. `sensitive_data` taint (committed pre-execution by tools declaring `"adds_taints": ["sensitive_data"]`)
3. Attempted external egress (`egress_class != "none"`, such as `"implicit_egress"` or `"explicit_egress"`)

Attempting to pass a signed `approval_jws` for an egress call blocked by the Lethal Trifecta fails with `APPROVAL_CANNOT_OVERRIDE_INVARIANT`.

## 4. Confused Deputy (`CONFUSED_DEPUTY_BLOCK`)

Triggers when a session holding `untrusted_input` taint attempts any tool marked `mutation_class == "privileged_mutation"` (such as `grant_iam_role`, `rotate_prod_secret`, or `restart_service`), protecting downstream APIs even when the agent holds charter permission.

### How Single-Use Human Approval Works

An out-of-band approval portal (human clicks **Approve** in Slack/PagerDuty/UI) signs an `application/kest-approval+jws` receipt using a key in `trust_bundle.approval_signers`:

```python
import hashlib, json, kest_kernel

args = {"service": "billing-api", "reason": "INC-900 OOM"}
args_sha = hashlib.sha256(kest_kernel.canonicalize_jcs(json.dumps(args))).hexdigest()

approval_jws = kest_kernel.sign_jws_jcs(
    "application/kest-approval+jws",
    approval_kid,
    "EdDSA",
    approval_priv_pem,
    json.dumps({
        "schema_version": "2.0",
        "kid": approval_kid,
        "session_id": session.session_id,
        "agent_id": "secops-triage",
        "tool_id": "restart_service",
        "args_sha256": args_sha,
        "iat": now_utc,
        "exp": now_utc + 300,
        "jti": "appr-inc900-001",
    }),
)

# Pass approval_jws into runtime.guard(...) — valid ONCE for these exact arguments:
async with runtime.guard(session, "restart_service", args, approval_jws=approval_jws) as permit:
    result = await restart_service(**args)
    await permit.inspect_response(result)
```

Kest automatically blocks:
- **Replaying the same token (`jti`):** `DenialCode.APPROVAL_REPLAYED`
- **Modifying any argument (e.g., changing `service`):** `DenialCode.APPROVAL_ARGS_MISMATCH`
- **Signing with a key absent from `approval_signers`:** `DenialCode.APPROVAL_SIGNER_UNTRUSTED`

## 5. Chinese Wall & Two-Phase Zones (`CHINESE_WALL_CONFLICT`, `POST_RESPONSE_ZONE_VIOLATION`)

Tools in `tool_registry` declare either:

- **Static zones** (`zone_mode: { kind: "static", zone: "Client_A" }`) — reading `Client_A` locks the `"clients"` `coi_group` in that session so later calls to `Client_B` fail pre-execution with `CHINESE_WALL_CONFLICT`.
- **Two-phase zones** (`zone_mode: { kind: "two_phase", request_arg_pointer: "/account_id", pointer: "/records/*/account_id", zone_map: ... }`) — extracts the tenant zone dynamically from JSON payloads during `await permit.inspect_response(body)` and blocks mismatched or untagged multi-tenant responses (`POST_RESPONSE_ZONE_VIOLATION`, `UNTAGGED_MULTITENANT_RESPONSE`), locking the session immediately.

## 6. Subagent & Quarantine Guards (`SUBAGENT_UNCHARTERED`, `MAX_DEPTH_EXCEEDED`, `UPWARD_TAINT_REJECTED`)

- Unregistered ephemeral subagents fail with `SUBAGENT_UNCHARTERED` unless `allow_ephemeral_children: true` and `remaining_depth > 0`.
- Child charters cannot exceed parent depth (`MAX_DEPTH_EXCEEDED`) or parent allowed tools/zones (`MANIFEST_CEILING_EXCEEDED`).
- When `require_quarantined_return: true` is set on the parent or child charter, unquarantined returns (`quarantine_schema_id=None`) fail closed with `UPWARD_TAINT_REJECTED`; otherwise raw returns propagate the child's taints upward into the parent scope.
- Quarantine schemas missing `additionalProperties: false` on `object` nodes, using any of the 10 forbidden keywords (`$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `not`, `patternProperties`, `unevaluatedProperties`, `additionalItems`), nesting deeper than 4, or allowing unconstrained string/array/number fields fail bundle validation with `UNSAFE_QUARANTINE_SCHEMA`.

## Runnable Examples & Next Steps

- **Confused Deputy + break-glass `approval_jws` + replay/tamper checks:** [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/)
- **Lethal Trifecta + two-phase CRM + quarantined subagent return:** [Enterprise Research Agent (E2E)](/examples/research-agent/)
- **Shadow `CHINESE_WALL_CONFLICT` → enforced hard denial:** [Shadow Mode, Epoch Rollout & Revocation](/examples/shadow-to-enforce-rollout/)
- **Engineering Deep Dive:** [Defeating the Lethal Trifecta at Runtime](/blog/defeating-the-lethal-trifecta-at-runtime/)
- **Next:** [Framework Adapters Overview](/guides/framework-adapters/)
