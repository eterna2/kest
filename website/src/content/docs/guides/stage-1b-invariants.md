---
title: 5. Stage 1B Invariants & Approvals
description: Understand the exact precedence order of Stage 1B kernel invariants, which one supports single-use human approval overrides, and how approval replay/tampering are blocked.
---

**Stage 1B invariants** are compiled Rust security checks evaluated *unconditionally* in deterministic priority order **after** Stage 1A crypto/protocol verification and **before** Stage 2 Cedar evaluation inside `crates/kest-kernel/src/invariants.rs`.

## Approval Override Matrix

Every Stage 1B invariant is hard-enforced — **except `CONFUSED_DEPUTY_BLOCK`**, which is the *only* Stage 1B rule that can be cleared once by a signed single-use `application/kest-approval+jws` receipt bound to `(session_id, agent_id, tool_id, args_sha256, jti)` (and only if Stage 2 Cedar also permits the call). Every approval receipt must satisfy `schema_version == "2.0"`, `now_utc <= key.not_after`, and `now_utc <= exp` with **zero clock-skew tolerance** (unlike `HandoffIn`'s `±60s`). Replay (`jti`) is checked only after signature, expiry, and argument checks pass, and `jti` is consumed only on `Allow` or `ShadowAllow`.

| Priority | Stage 1B Invariant | DenialCode | Can `approval_jws` Override It? |
| :--- | :--- | :--- | :--- |
| 1 | Session Lock / Conflicting Observed Zones | `SESSION_LOCKED` | **No** → `ToolCall` with valid `approval_jws` returns `APPROVAL_CANNOT_OVERRIDE_INVARIANT`; handoff/return events return `SESSION_LOCKED` |
| 2 | Manifest Capability Ceilings | `MANIFEST_CEILING_EXCEEDED` | **No** → returns `APPROVAL_CANNOT_OVERRIDE_INVARIANT` |
| 3 | Chinese Wall Conflict | `CHINESE_WALL_CONFLICT` | **No** → returns `APPROVAL_CANNOT_OVERRIDE_INVARIANT` |
| 4 | Confused Deputy | `CONFUSED_DEPUTY_BLOCK` | **Yes (single-use)** if signature, `schema_version`, `not_after`, `exp`, `args_sha256`, `session_id`, `agent_id`, `tool_id`, `jti`, and Cedar all pass |
| 5 | Lethal Trifecta | `LETHAL_TRIFECTA_BLOCK` | **No** → returns `APPROVAL_CANNOT_OVERRIDE_INVARIANT` |
| 6 | Subagent Handoff & Quarantine | `SUBAGENT_UNCHARTERED` / `MAX_DEPTH_EXCEEDED` / `UPWARD_TAINT_REJECTED` | **No** (no approval override path on handoff/return) |

> *Evaluation order on `ToolCall`:* After approval verification, `engine.rs` checks `is_locked` → `TOOL_UNCLASSIFIED` → `has_conflicting_observed_zones` → `precall_error` → `check_tool_invariants` (priorities 1–5 above). Section headings below show explicit `[Priority N]` tags matching the table above.

## 1. Session Lock (`SESSION_LOCKED`)

Evaluated first: once a session sets `is_locked = true` (due to `POST_RESPONSE_ZONE_VIOLATION` in `enforce` mode, `UNTAGGED_MULTITENANT_RESPONSE` in **both** `shadow` and `enforce` modes, expired shadow mode with conflicting `observed_zones`, or ambiguous crash recovery) — or when an `enforce` session observes conflicting zones within the same COI group — every subsequent `ToolCall`, `HandoffOut`, `HandoffIn`, and `ResultReturn` fails closed immediately. On `ToolCall`, passing a valid `approval_jws` returns `APPROVAL_CANNOT_OVERRIDE_INVARIANT`; `HandoffOut`, `HandoffIn`, and `ResultReturn` accept no `approval_jws` and return `SESSION_LOCKED`.

## 2. Manifest Capability Ceilings (`MANIFEST_CEILING_EXCEEDED`)

Ensures requested `tool_id`, `egress_class`, `mutation_class`, and resolved `zone` stay within the active agent's signed manifest ceiling (intersected with any parent `HandoffOut` / ephemeral bounds). Passing a signed human approval receipt cannot raise a manifest ceiling (`APPROVAL_CANNOT_OVERRIDE_INVARIANT`).

## 3. Lethal Trifecta (`LETHAL_TRIFECTA_BLOCK`)

**Precedence: Priority 5** *(fires after Confused Deputy when no approval is supplied; still blocks egress even with a valid approval).*

Triggers when a single session trajectory mixes all three ingredients:

1. `untrusted_input` taint (e.g., `read_external_pr`, `read_email`, `http_get`)
2. `sensitive_data` taint (committed pre-execution by tools declaring `"adds_taints": ["sensitive_data"]`)
3. Attempted external egress (`egress_class != "none"`, such as `"implicit_egress"` or `"explicit_egress"`)

Attempting to pass a signed `approval_jws` for an egress call blocked by the Lethal Trifecta fails with `APPROVAL_CANNOT_OVERRIDE_INVARIANT`.

> **Dual-trigger example:** A `privileged_mutation` tool that also has `egress_class != "none"` called on a session holding both `untrusted_input` and `sensitive_data` fails with `CONFUSED_DEPUTY_BLOCK` without approval (priority 4 fires first), and fails with `APPROVAL_CANNOT_OVERRIDE_INVARIANT` (reason `kest:invariant:LETHAL_TRIFECTA_BLOCK`) **with** a valid approval (priority 5 still refuses egress).

## 4. Confused Deputy (`CONFUSED_DEPUTY_BLOCK`)

**Precedence: Priority 4** *(only Stage 1B invariant clearable once by a single-use `approval_jws`).*

Triggers when a session holding `untrusted_input` taint attempts any tool marked `mutation_class == "privileged_mutation"` (such as `grant_iam_role`, `rotate_prod_secret`, or `restart_service`), protecting downstream APIs even when the agent holds charter permission.

### How Single-Use Human Approval Works

An out-of-band approval portal (human clicks **Approve** in Slack/PagerDuty/UI) signs an `application/kest-approval+jws` receipt using a key in `trust_bundle.approval_signers`:

```python
import hashlib, json, kest_kernel

# Placeholders supplied by your approval portal & runtime (see examples/snippets/break-glass-approval/main.py):
# approval_kid: str, approval_priv_pem: str, now_utc: int, session: KestSession,
# runtime: KestRuntime, restart_service: Callable[..., Awaitable[bytes]] (must return `bytes`).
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
    result: bytes = await restart_service(**args)
    await permit.inspect_response(result)
```

Kest automatically blocks:
- **Replaying the same token (`jti`):** `DenialCode.APPROVAL_REPLAYED` (checked after signature, expiry, and argument validation)
- **Modifying `session_id`, `agent_id`, `tool_id`, or any argument:** `DenialCode.APPROVAL_ARGS_MISMATCH`
- **Expired receipt (`now_utc > exp`, zero clock-skew tolerance):** `DenialCode.MANIFEST_EXPIRED` *(there is no `APPROVAL_EXPIRED` code)*
- **Unknown key, wrong/legacy `schema_version != "2.0"`, or expired signer (`now_utc > key.not_after`):** `DenialCode.APPROVAL_SIGNER_UNTRUSTED`

## 5. Chinese Wall & Two-Phase Zones (`CHINESE_WALL_CONFLICT`, `POST_RESPONSE_ZONE_VIOLATION`)

**Precedence: Priority 3** *(cannot be overridden by `approval_jws`).*

Tools in `tool_registry` declare either:

- **Static zones** (`zone_mode: { "kind": "static", "zone": "Client_A" }`) — reading `Client_A` locks the `"clients"` `coi_group` in that session so later calls to `Client_B` fail pre-execution with `CHINESE_WALL_CONFLICT`.
- **Two-phase zones** (`zone_mode: { "kind": "two_phase", "request_arg_pointer": "/account_id", "require_precall_scope": false, "pointer": "/records/*/account_id", "zone_map": { ... }, "max_response_bytes": 8192 }`, where `max_response_bytes` is optional and intersects via `.min()` with the tool's top-level cap) — extracts the tenant zone dynamically from JSON payloads during `await permit.inspect_response(body)`.
  - **`POST_RESPONSE_ZONE_VIOLATION`** locks the session (`lock_session = true`) **only in `enforce` mode**; in `shadow` mode it returns `ShadowAllow` with `lock_session = false`.
  - **`UNTAGGED_MULTITENANT_RESPONSE`** denies and locks the session in **both** `shadow` and `enforce` modes.
  - **Empty-array gotcha:** `{"records": []}` is `Clean` when a `pre_scoped_zone` was provided via `request_arg_pointer`, but fails and locks with `UNTAGGED_MULTITENANT_RESPONSE` when unscoped.

## 6. Subagent & Quarantine Guards (`SUBAGENT_UNCHARTERED`, `MAX_DEPTH_EXCEEDED`, `UPWARD_TAINT_REJECTED`)

- Passing an unregistered named `subject_agent_id` **always** fails with `SUBAGENT_UNCHARTERED`, even when `allow_ephemeral_children: true`. Ephemeral delegation requires `subject_agent_id=None` plus `ephemeral_bounds={...}` (and `remaining_depth > 0`).
- **Meet-lattice charter narrowing:** Delegating to a registered child whose charter is wider than the parent's does **not** fail at `handoff_out`; Kest intersects limits (`remaining_depth = min(parent.remaining_depth - 1, child.max_depth)`). `MAX_DEPTH_EXCEEDED` fires when `parent.remaining_depth == 0`, and `MANIFEST_CEILING_EXCEEDED` fires later if the child calls outside the intersected bounds (or if `lineage_jws` exceeds `2048` bytes).
- **Quarantined `result_return` prerequisites:** Child `allowed_egress_classes` must be strictly `["none"]`, the parent must list `quarantine_schema_id` in `allowed_quarantine_schemas`, and the return must stay within per-session quotas (`max_quarantined_returns_per_session`, default `8`; `max_quarantined_return_bytes`, default `4096`). When `require_quarantined_return: true` is set on the parent or child charter, passing `quarantine_schema_id=None` fails closed with `UPWARD_TAINT_REJECTED` even if the child accumulated zero taints.
- Quarantine schemas missing `additionalProperties: false` or `properties` on `object` nodes, using any of the 10 forbidden keywords (`$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `not`, `patternProperties`, `unevaluatedProperties`, `additionalItems`), nesting deeper than 4, or allowing unconstrained string/array/number fields fail bundle validation with `UNSAFE_QUARANTINE_SCHEMA`.

## Runnable Examples & Next Steps

- **Confused Deputy + break-glass `approval_jws` + replay/tamper checks:** [Break-Glass v2.0 Approvals](/examples/break-glass-approval/) · [Enterprise DevSecOps Agent (E2E)](/examples/devsecops-agent/)
- **Lethal Trifecta + two-phase CRM + quarantined subagent return:** [Two-Phase Geo Zone Barrier](/examples/two-phase-zone-barrier/) · [Quarantined Subagent Return](/examples/quarantined-subagent-return/) · [Enterprise Research Agent (E2E)](/examples/research-agent/)
- **Shadow `CHINESE_WALL_CONFLICT` → enforced hard denial:** [Shadow Mode, Epoch Rollout & Revocation](/examples/shadow-to-enforce-rollout/)
- **Engineering Deep Dive:** [Defeating the Lethal Trifecta at Runtime](/blog/defeating-the-lethal-trifecta-at-runtime/)
- **Next:** [Framework Adapters Overview](/guides/framework-adapters/)
