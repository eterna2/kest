---
title: 4. Writing Cedar 4.15 Policies
description: Author Stage 2 default-deny Cedar 4.15 policies, use the exact Kest entity/context vocabulary, and gate policy changes with kest policy check in CI.
---

Stage 2 authorization in Kest runs **Cedar `4.15`** compiled directly inside `crates/kest-kernel`. It executes **after** Stage 1A (crypto/protocol) and Stage 1B (hard invariants) pass, under **default-deny**: if no `permit(...)` rule matches (empty `matched_cedar_rule_ids`: `[]`) or any `forbid(...)` rule matches (non-empty `matched_cedar_rule_ids`, e.g. `["policy1"]`), the kernel emits `DenialCode.CEDAR_DEFAULT_DENY`.

## Exact Policy Vocabulary

| Element | Identifier / Attributes | Notes |
| :--- | :--- | :--- |
| **Principal** | `Kest::Agent::"<agent_id>"` | Must exist in `manifest.agents`. Ephemeral child scopes use `ephemeral:<issuer>:<child_scope_id>` (not in `manifest.agents`). |
| **Action: `ToolCall`** | `Kest::Action::"ToolCall"` | Resource is `Kest::Tool::"<tool_id>"`. |
| **Action: `HandoffOut`** | `Kest::Action::"HandoffOut"` | Resource is `Kest::Agent::"<target_agent_id>"` (or `ephemeral:<issuer>:<child_scope_id>`). |
| **`Kest::Tool` attributes** | `tool_id`, `egress_class`, `mutation_class`, `zone_id`, `coi_group` | All strings. Unscoped tools — and unscoped `two_phase` calls where `request_arg_pointer` yields null/absent — have `zone_id == ""` and `coi_group == ""`. `sensitivity` is **not** exposed on `Kest::Tool`. |
| **`Kest::Agent` attribute** | `agent_id` | String matching the calling principal on `ToolCall`, and both principal (`issuer_agent_id`) and resource (`subject_agent_id` or `ephemeral:...`) on `HandoffOut`. |
| **Shared `context` fields** | `context.session.taints` (`Set<String>`), `context.session.is_locked` (`Bool`) | Available on both `ToolCall` and `HandoffOut`. |
| **`ToolCall`-only `context`** | `context.has_valid_approval` (`Bool`) | `true` only when a verified single-use `application/kest-approval+jws` receipt passes `schema_version == "2.0"`, `now_utc <= key.not_after`, `now_utc <= exp`, matches `(session_id, agent_id, tool_id, args_sha256)`, and has an unconsumed `jti`. |
| **`HandoffOut`-only `context`** | `context.remaining_depth` (`Long`) | Decrements on every hop. Stage 1B already rejects `remaining_depth == 0` with `MAX_DEPTH_EXCEEDED` before Cedar runs. |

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

And an explicit `forbid` red line (from `examples/snippets/cedar-forbid-override/main.py`):

```cedar
// 5. Allowed on clean sessions, overridden with CEDAR_DEFAULT_DENY after `sensitive_data` taint.
@id("org:forbid-web-search-after-sensitive")
forbid(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.tool_id == "web_search" &&
  context.session.taints.contains("sensitive_data")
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

`kest policy check` requires `--base` to contain **signed** `manifest.jws` + `policy.jws`, while `--candidate` accepts both signed `.jws` and unsigned `manifest.json` + `policy.cedar` (**preferring** unsigned drafts when both exist, signed ephemerally for validation). It computes structural diffs (`added_tools`, `added_zones`, `added_egress_classes`, `added_mutation_classes`, `increased_max_depth`, and `widened_cedar_rules` — which also merges manifest security downgrades), auto-bumps `raw_proofs.max_bundle_epoch` to at least `candidate.bundle_epoch` during fixture replay, and always writes `kest-policy-diff.json` to the current working directory when `--out` is omitted. It exits **`1`** whenever:

- Any fixture regresses (`actual_decision != expected_decision`), **or**
- `candidate.bundle_epoch < base.bundle_epoch` or `candidate.revocation_epoch < base.revocation_epoch`.

### Writing a Golden Fixture

`fixtures.json` must be a **JSON array** (`[ ... ]`). Example adapted from `packages/kest-devtools/src/kest_devtools/templates/devsecops/fixtures.json`:

```json
[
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
]
```

Field notes:
- `"__MANIFEST_DIGEST__"` and `"__POLICY_DIGEST__"` placeholders are hydrated automatically for the candidate bundle.
- `scope_taints` maps each `scope_id` to `{ taint_name: state_version }` (an integer recording when the taint was applied).
- `expected_decision` accepts `"Allow"`, `"Deny"`, or `"ShadowAllow"`.
- Supported `event.kind` values: `"ToolCall"`, `"HandoffOut"`, `"HandoffIn"`, `"ResultReturn"`, `"ToolResponseInspect"`.

## Common Pitfalls

- **Referencing `resource.sensitivity` in Cedar:** It does not exist on `Kest::Tool`. Check `context.session.taints.contains("sensitive_data")` or `resource.egress_class` / `resource.mutation_class` instead.
- **Expecting `@id("...")` in runtime `kest explain` output:** Give every Cedar rule a stable `@id(...)` for `kest policy check` (`widened_cedar_rules`), which parses `@id` annotations today. At runtime, however, `matched_cedar_rule_ids` and `kest explain` currently report Cedar's sequential `PolicyId` (`"policy0"`, `"policy1"`, ...).
- **Distinguishing explicit `forbid` from default-deny:** Both return `DenialCode.CEDAR_DEFAULT_DENY`. Check `matched_cedar_rule_ids`: an explicit `forbid(...)` populates it (e.g. `["policy1"]`), whereas no matching `permit(...)` leaves it empty (`[]`).
- **Assuming `forbid` is redundant:** Use explicit `forbid(...)` statements for org-wide red lines (e.g., blocking a tool once `sensitive_data` is tainted) — in Cedar, `forbid` always beats `permit`.

## Runnable Example & Next Steps

- **Explicit `forbid` overriding `permit`:** [Cedar Forbid Override](/examples/cedar-forbid-override/)
- **Run `kest policy check` on passing & regressed bundles:** [CI Policy Check, Audits & Skills](/examples/ci-audit-and-policy-check/)
- **`PolicyPayload` signing schema:** [3. Signed Manifests & TrustBundles](/guides/manifests-and-trust-bundles/)
- **Next:** [5. Stage 1B Invariants & Approvals](/guides/stage-1b-invariants/)
