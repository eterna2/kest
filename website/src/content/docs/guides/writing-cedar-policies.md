---
title: 4. Writing Cedar 4.15 Policies
description: Author Stage 2 default-deny Cedar 4.15 policies, use the exact Kest entity/context vocabulary, and gate policy changes with kest policy check in CI.
---

Stage 2 authorization in Kest runs **Cedar `4.15`** compiled directly inside `crates/kest-kernel`. It executes **after** Stage 1A (crypto/protocol) and Stage 1B (hard invariants) pass, under **default-deny**: if no `permit(...)` rule matches (or any `forbid` rule matches), the kernel emits `DenialCode.CEDAR_DEFAULT_DENY`.

## Exact Policy Vocabulary

| Element | Identifier / Attributes | Notes |
| :--- | :--- | :--- |
| **Principal** | `Kest::Agent::"<agent_id>"` | Must exist in `manifest.agents`. |
| **Action: `ToolCall`** | `Kest::Action::"ToolCall"` | Resource is `Kest::Tool::"<tool_id>"`. |
| **Action: `HandoffOut`** | `Kest::Action::"HandoffOut"` | Resource is `Kest::Agent::"<target_agent_id>"`. |
| **`Kest::Tool` attributes** | `tool_id`, `egress_class`, `mutation_class`, `zone_id`, `coi_group` | All strings (unscoped tools use `""`). `sensitivity` is **not** exposed on `Kest::Tool`. |
| **`Kest::Agent` attribute** | `agent_id` | String matching the target agent ID. |
| **Shared `context` fields** | `context.session.taints` (`Set<String>`), `context.session.is_locked` (`Bool`) | Available on both `ToolCall` and `HandoffOut`. |
| **`ToolCall`-only `context`** | `context.has_valid_approval` (`Bool`) | `true` only when an unexpired, verified single-use `application/kest-approval+jws` receipt matches `(session_id, agent_id, tool_id, args_sha256)` with an unconsumed `jti`. |
| **`HandoffOut`-only `context`** | `context.remaining_depth` (`Long`) | Decrements on every hop; must be `> 0` to hand off. |

## 4 Practical Policy Patterns

From `packages/kest-devtools/src/kest_devtools/templates/devsecops/policy.cedar`:

```cedar
// 1. Safe internal reads & notes (no egress, no privileged mutation)
@id("org:allow-safe-reads-and-internal")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class == "none" &&
  resource.mutation_class == "none"
};

// 2. Outbound egress only while session has NOT ingested untrusted input
@id("org:allow-clean-egress")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class != "none" &&
  !context.session.taints.contains("untrusted_input")
};

// 3. Privileged mutations on clean sessions OR explicit human-approved break-glass
@id("org:allow-clean-mutation")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.mutation_class == "privileged_mutation" &&
  !context.session.taints.contains("untrusted_input")
};

@id("org:allow-approved-restart")
permit(
  principal == Kest::Agent::"secops-triage",
  action == Kest::Action::"ToolCall",
  resource == Kest::Tool::"restart_service"
) when {
  context.has_valid_approval == true
};

// 4. Subagent delegation bounded by remaining depth
@id("org:allow-handoff")
permit(
  principal,
  action == Kest::Action::"HandoffOut",
  resource
) when {
  context.remaining_depth > 0
};
```

> **Remember:** Even if a Cedar rule writes `permit(principal, action, resource);` with no `when` clause, **Stage 1B invariants still run first**. Cedar can restrict *more* than Stage 1B, never *less*.

## Gating Policy Changes in CI (`kest policy check`)

Before deploying a candidate `manifest.jws` + `policy.jws` pair, compare it against production and replay golden security fixtures (positive allows + negative attacks):

```bash
kest policy check \
  --base ./prod-bundle \
  --candidate ./candidate-bundle \
  --fixtures ./fixtures.json \
  --trust-bundle ./trust_bundle.json \
  --out ./kest-policy-diff.json \
  --json
```

`kest policy check` verifies signatures, computes structural diffs (`added_tools`, `added_zones`, `added_egress_classes`, `added_mutation_classes`, `increased_max_depth`, `widened_cedar_rules`), and replays every fixture against Stage 1A + Stage 1B + Stage 2 Cedar. It exits **`1`** whenever:

- Any fixture regresses (`actual_decision != expected_decision`), **or**
- `candidate.bundle_epoch < base.bundle_epoch` or `candidate.revocation_epoch < base.revocation_epoch`.

### Writing a Golden Fixture

Full fixture object from `packages/kest-devtools/src/kest_devtools/templates/devsecops/fixtures.json`:

```json
{
  "fixture_id": "secops-deny-confused-deputy-iam",
  "session_snapshot": {
    "local_agent_id": "secops-triage",
    "session_id": "fixture-ops-2",
    "scope_id": "root",
    "tip_hash": "genesis",
    "state_version": 1,
    "pinned_manifest_digest": "__MANIFEST_DIGEST__",
    "pinned_policy_digest": "__POLICY_DIGEST__",
    "pinned_bundle_epoch": 1,
    "is_locked": false,
    "scope_taints": {
      "root": { "untrusted_input": 1 }
    },
    "scope_parents": { "root": null },
    "scope_limits": {
      "root": {
        "agent_id": "secops-triage",
        "remaining_depth": 1,
        "effective_limits": {
          "manifest_digest": "__MANIFEST_DIGEST__",
          "lineage_chain": ["secops-triage"],
          "narrowed_bounds": null,
          "require_quarantined_return": false,
          "enforcement_mode": "enforce",
          "allow_ephemeral_children": false,
          "remaining_depth": 1
        }
      }
    },
    "coi_locks": {},
    "observed_zones": [],
    "quarantined_returns": 0,
    "quarantined_return_bytes": 0
  },
  "event": {
    "kind": "ToolCall",
    "entry_id": "fx-ops-deny-deputy",
    "scope_id": "root",
    "tool_id": "grant_iam_role",
    "args_json": { "role": "admin" },
    "target_aud": "local",
    "normalized_request_sha256": null
  },
  "raw_proofs": {
    "pop_jws": null,
    "approval_jws": null,
    "max_bundle_epoch": 1,
    "max_revocation_epoch": 1,
    "pop_jti_consumed": false,
    "approval_jti_consumed": false
  },
  "expected_decision": "Deny"
}
```

Use `"__MANIFEST_DIGEST__"` and `"__POLICY_DIGEST__"` placeholders — `kest policy check` hydrates them automatically for the candidate bundle.

## Common Pitfalls

- **Referencing `resource.sensitivity` in Cedar:** It does not exist on `Kest::Tool`. Check `context.session.taints.contains("sensitive_data")` or `resource.egress_class` / `resource.mutation_class` instead.
- **Omitting `@id("...")` annotations:** Give every Cedar rule a stable `@id(...)` so `kest explain` and `kest policy check` (`widened_cedar_rules`) can identify exactly which rule matched or changed.
- **Assuming `forbid` is redundant:** Use explicit `forbid(...)` statements for org-wide red lines (e.g., blocking a specific tool during an incident) — in Cedar, `forbid` always beats `permit`.

## Runnable Example & Next Steps

- **Run `kest policy check` on passing & regressed bundles:** [CI Policy Check, Audits & Skills](/examples/ci-audit-and-policy-check/)
- **Next:** [5. Stage 1B Invariants & Approvals](/guides/stage-1b-invariants/)
