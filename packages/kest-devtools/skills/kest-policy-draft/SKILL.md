---
name: kest-policy-draft
description: >-
  Draft, narrow, and regression-test unsigned Kest v2 manifest and Cedar policy updates
  offline without touching org signing keys. Use when recovering from false-positive denials
  like CEDAR_DEFAULT_DENY, adding new tools or zones to manifest.json, authoring positive
  and negative fixtures.json cases, or validating PR diffs via kest policy check.
---

# Kest Policy Draft — Unsigned Manifest & Cedar PR Workflow

Use this skill to author least-privilege manifest updates, narrowed `@id("org:...")` Cedar rules, and deterministic regression fixtures before human security sign-off and CI JWS signing.

## Coding & Policy Pattern References

- [Manifest, Cedar & Fixture Patterns](references/manifest-and-cedar-patterns.md) — `tool_registry` fields, exact Cedar 4.15 vocabulary & 4 rule patterns, `quarantine_schemas` safety checklist (all 10 forbidden keywords & bounds), complete `fixtures.json` required fields, and shadow-to-enforce rotation rules.
- [Manifest v2 JSON Schema](references/manifest.v2.schema.json) — Bundled offline Draft 2020-12 JSON Schema (`https://kest.sh/schemas/manifest.v2.schema.json`) for validating unsigned `manifest.json` drafts before running `kest policy check`.

## Security & Signing Guardrails

- **Unsigned Drafts Only (`manifest.json`, `policy.cedar`, `fixtures.json`):** NEVER read, request, copy, or generate organization private signing keys (`*_priv.pem`). CI or a human security signer signs the reviewed draft and increments `bundle_epoch` / `revocation_epoch`.
- **Zero Wildcards & Explicit Conditions:** NEVER use `"*"` globs anywhere in `manifest.json` (`allowed_tools`, `allowed_zones`, `allowed_egress_classes`, `allowed_mutation_classes`, `identities`, `coi_groups`) or Cedar rules, NEVER omit integer `max_depth` on any agent charter, NEVER write unguarded `permit(...)` rules or `unless`-only bypasses, and NEVER weaken existing `forbid` rules or Stage 1B kernel invariants (`LETHAL_TRIFECTA_BLOCK`, `CONFUSED_DEPUTY_BLOCK`, `CHINESE_WALL_CONFLICT`).
- **Keep Signed Base Immutable:** `--base` MUST remain an already-signed org directory (`manifest.jws` + `policy.jws`). Only edit files inside your unsigned `--candidate` draft directory.

## 5-Step Policy Drafting & Recovery Workflow

1. **Diagnose the Denial or Missing Capability Offline**
   ```text
   kest explain --ledger <path/to/kest.db> --session-id <session_id> --trust-bundle <trust_bundle.json> --json
   kest manifest verify --manifest <signed/manifest.jws> --policy <signed/policy.jws> --agent <agent_id> --trust-bundle <trust_bundle.json> --json
   ```
   Confirm whether the block came from `CEDAR_DEFAULT_DENY` (no org `permit` rule matched a safe tool), an unclassified tool (`TOOL_UNCLASSIFIED`), or an intentional Stage 1B invariant (`LETHAL_TRIFECTA_BLOCK`, `CONFUSED_DEPUTY_BLOCK`, `CHINESE_WALL_CONFLICT`). Never draft policy rules to override Stage 1B invariants.

2. **Edit Unsigned `manifest.json` and `policy.cedar` in Candidate Directory**
   - Include `"$schema": "https://kest.sh/schemas/manifest.v2.schema.json"` at the top of `manifest.json` (safely ignored by `kest-kernel`) and validate your draft offline against the bundled [Manifest v2 JSON Schema](references/manifest.v2.schema.json) before running `kest policy check`.
   - Bump `bundle_epoch` monotonically (`base_bundle_epoch + 1`) without reducing `revocation_epoch`, shrinking `coi_groups`, downgrading existing `adds_taints` / `egress_class` / `mutation_class` / `zone_mode`, or extending `shadow_expires_at` / flipping `enforce` -> `shadow`.
   - Classify newly added tools conservatively in `tool_registry` and add them to the specific `agents.<agent_id>.allowed_tools` list.
   - Author narrowed Cedar `@id("org:...")` `permit` rules matching ONLY safe `when { ... }` disjuncts accepted by static policy audits:
     - Clean call: `!context.session.taints.contains("untrusted_input")`
     - Benign non-egress, non-mutating tool: `resource.egress_class == "none" && resource.mutation_class == "none"`
     - Approved action on pinned tool: `context.has_valid_approval == true` with `resource == Kest::Tool::"<tool_id>"`
     - Depth-bounded handoff (`HandoffOut`): `context.remaining_depth > 0`

   Example narrowed non-egress logging rule (`policy.cedar`):
   ```cedar
   @id("org:allow-safe-internal-audit-log")
   permit(
     principal == Kest::Agent::"research-lead",
     action == Kest::Action::"ToolCall",
     resource == Kest::Tool::"safe_internal_audit_log"
   ) when {
     resource.egress_class == "none" && resource.mutation_class == "none"
   };
   ```

3. **Add Positive and Preserve Negative Golden Fixtures (`fixtures.json`)**
   Add a positive fixture testing the intended allow case alongside mandatory `Deny` fixtures (Lethal Trifecta, Confused Deputy, Chinese Wall):
   ```json
   {
     "fixture_id": "research-allow-safe-internal-log",
     "session_snapshot": {
       "local_agent_id": "research-lead",
       "session_id": "fixture-res-safe-log",
       "scope_id": "root",
       "tip_hash": "genesis",
       "state_version": 1,
       "pinned_manifest_digest": "__MANIFEST_DIGEST__",
       "pinned_policy_digest": "__POLICY_DIGEST__",
       "pinned_bundle_epoch": 2,
       "is_locked": false,
       "scope_taints": { "root": { "untrusted_input": 1 } },
       "scope_parents": { "root": null },
       "scope_limits": {
         "root": {
           "agent_id": "research-lead",
           "remaining_depth": 1,
           "effective_limits": {
             "manifest_digest": "__MANIFEST_DIGEST__",
             "lineage_chain": ["research-lead"],
             "narrowed_bounds": null,
             "require_quarantined_return": true,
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
       "entry_id": "fx-safe-log-1",
       "scope_id": "root",
       "tool_id": "safe_internal_audit_log",
       "args_json": { "msg": "triage" },
       "target_aud": "local",
       "normalized_request_sha256": null
     },
     "raw_proofs": {
       "pop_jws": null,
       "approval_jws": null,
       "max_bundle_epoch": 2,
       "max_revocation_epoch": 1,
       "pop_jti_consumed": false,
       "approval_jti_consumed": false
     },
     "expected_decision": "Allow"
   }
   ```

4. **Run `kest policy check` Against Signed Baseline & Fixtures**
   ```text
   kest policy check --base <signed_dir> --candidate <draft_dir> --fixtures <fixtures.json> --trust-bundle <trust_bundle.json> --out kest-policy-diff.json --json
   ```
   Confirm exit code `0` (`regressed == false` on all positive and negative fixtures).

5. **Inspect `kest-policy-diff.json` & Submit PR for Signing**
   Verify `added_tools`, `added_zones`, `added_egress_classes`, `added_mutation_classes`, `increased_max_depth`, and `widened_cedar_rules` contain ONLY expected changes before submitting the unsigned PR (`manifest.json`, `policy.cedar`, `fixtures.json`, `kest-policy-diff.json`) for human security review and CI bundle signing (`manifest.jws` / `policy.jws`).

## Exit Code Contract

- `0`: Zero fixture regressions and monotonic epochs (`candidate_bundle_epoch >= base_bundle_epoch`).
- `1`: Security fixture regressed (`Deny -> Allow` or unexpected decision mismatch) or epoch rolled back.
- `2`: Usage error, missing file, empty/malformed `fixtures.json`, or invalid draft manifest/Cedar syntax.
