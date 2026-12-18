---
title: Writing Cedar 4.15 Policies
description: Author Stage 2 org Cedar policies and run deterministic diff + golden fixture checks via kest policy check.
---

Stage 2 authorization in Kest uses **Cedar `4.15`** compiled directly inside `crates/kest-kernel`, evaluated after **Stage 1A** crypto/protocol verification and **Stage 1B** hard invariants pass. Kest evaluates Cedar under **default-deny**: if no `permit(...)` statement matches (or any explicit `forbid` blocks it), the kernel emits `DenialCode.CEDAR_DEFAULT_DENY`.

## Policy Vocabulary

- **Principal**: `Kest::Agent::"<agent_id>"` (declared under `manifest.agents`)
- **Actions**: `Kest::Action::"ToolCall"` (`resource`: `Kest::Tool`) and `Kest::Action::"HandoffOut"` (`resource`: `Kest::Agent`)
- **Tool Resource Attributes (`Kest::Tool`)**: `tool_id`, `egress_class`, `mutation_class`, `zone_id`, `coi_group` *(all strings; unscoped tools use `""`; `sensitivity` is not exposed on `Kest::Tool`)*
- **Agent Resource Attribute (`Kest::Agent`)**: `agent_id`
- **Context**: `context.session.taints` (`Set<String>`) and `context.session.is_locked` (`Bool`) on both actions; `context.has_valid_approval` (`Bool`) on `ToolCall`; `context.remaining_depth` (`Long`) on `HandoffOut`

## Example Policy (`policy.cedar`)

Excerpt (3 of 5 rules) from `packages/kest-devtools/src/kest_devtools/templates/devsecops/policy.cedar` (which also defines `org:allow-clean-mutation` and `org:allow-handoff`):

```cedar
@id("org:allow-safe-reads-and-internal")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class == "none" &&
  resource.mutation_class == "none"
};

@id("org:allow-clean-egress")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class != "none" &&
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
```

## Validating Diffs & Replaying Golden Security Fixtures

Before deploying candidate policy changes, run `kest policy check` in CI or locally:

```bash
kest policy check \
  --base ./prod-bundle \
  --candidate ./candidate-bundle \
  --fixtures ./tests/golden_fixtures.json \
  --trust-bundle ./trust_bundle.json \
  --out ./kest-policy-diff.json \
  --json
```

This verifies manifest/policy signatures, computes structural rule diffs, and replays negative/positive security test vectors against Stage 1A/1B kernel invariants and Stage 2 Cedar rules.
