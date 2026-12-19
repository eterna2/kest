# Manifest, Cedar 4.15 & Fixture Patterns Reference

Exact schema and policy patterns matching `crates/kest-kernel/src/types.rs`, `crates/kest-kernel/src/engine.rs`, `crates/kest-kernel/src/quarantine.rs`, and `kest_devtools.audit.policy_check`.

## 1. `tool_registry.<tool_id>` Fields (`manifest.json`)

> **IDE Autocomplete & Offline Schema:** Include `"$schema": "https://kest.sh/schemas/manifest.v2.schema.json"` at the top of `manifest.json` (safe to leave in signed bundles; full guide at `https://kest.sh/reference/manifest-schema/`). For offline inspection/validation, read the bundled copy at `references/manifest.v2.schema.json`.

| Field | Values / Default | Runtime Effect |
| :--- | :--- | :--- |
| `sensitivity` | `"public"` \| `"internal"` \| `"sensitive"` | Classification metadata. **Not exposed on `Kest::Tool` in Cedar** — add `"sensitive_data"` to `adds_taints` to trigger Lethal Trifecta protection. |
| `adds_taints` | `list[str]` (e.g., `["untrusted_input"]`, `["sensitive_data"]`) | Added to active scope on `Allow` before execution. |
| `egress_class` | `"none"` \| `"implicit_egress"` \| `"explicit_egress"` | Non-`"none"` tools trigger Lethal Trifecta checks and agent egress ceilings. |
| `mutation_class` | `"none"` \| `"privileged_mutation"` | `"privileged_mutation"` triggers `CONFUSED_DEPUTY_BLOCK` when tainted with `"untrusted_input"`. |
| `allow_private_egress` | `bool` (default `false`) | Allows RFC1918 IPs inside `KestAsyncTransport`; loopback, link-local (`169.254.169.254`), `0.0.0.0/8`, CGNAT, and `::ffff:*` remain unconditionally blocked. |
| `max_response_bytes` | `int` (default `1_048_576`) | Hard cap enforced by `KestAsyncTransport` and `permit.inspect_response(...)` (`RESPONSE_SIZE_EXCEEDED`). |
| `zone_mode` | `none` \| `static` \| `two_phase` | Controls Chinese Wall isolation statically or dynamically via JSON pointer scanning. |

## 2. Exact Cedar 4.15 Vocabulary

- **Principal:** `Kest::Agent::"<agent_id>"`
- **Actions:** `Kest::Action::"ToolCall"` (`resource`: `Kest::Tool`) and `Kest::Action::"HandoffOut"` (`resource`: `Kest::Agent`)
- **`Kest::Tool` attributes:** `tool_id`, `egress_class`, `mutation_class`, `zone_id`, `coi_group` *(all strings; unscoped tools use `""`; `sensitivity` is NOT exposed)*
- **`Kest::Agent` attribute:** `agent_id`
- **Shared `context`:** `context.session.taints` (`Set<String>`), `context.session.is_locked` (`Bool`)
- **`ToolCall`-only `context`:** `context.has_valid_approval` (`Bool`)
- **`HandoffOut`-only `context`:** `context.remaining_depth` (`Long`)

### 4 Safe Cedar Rule Patterns (`policy.cedar`)

```cedar
// 1. Safe internal reads & notes
@id("org:allow-safe-reads-and-internal")
permit(principal, action == Kest::Action::"ToolCall", resource) when {
  resource.egress_class == "none" && resource.mutation_class == "none"
};

// 2. Outbound egress only on untainted sessions
@id("org:allow-clean-egress")
permit(principal, action == Kest::Action::"ToolCall", resource) when {
  resource.egress_class != "none" && !context.session.taints.contains("untrusted_input")
};

// 3. Privileged mutation: clean session OR human-approved break-glass on pinned tool
@id("org:allow-clean-mutation")
permit(principal, action == Kest::Action::"ToolCall", resource) when {
  resource.mutation_class == "privileged_mutation" && !context.session.taints.contains("untrusted_input")
};

@id("org:allow-approved-restart")
permit(
  principal == Kest::Agent::"secops-triage",
  action == Kest::Action::"ToolCall",
  resource == Kest::Tool::"restart_service"
) when {
  context.has_valid_approval == true
};

// 4. Depth-bounded subagent handoff
@id("org:allow-handoff")
permit(principal, action == Kest::Action::"HandoffOut", resource) when {
  context.remaining_depth > 0
};
```

## 3. `quarantine_schemas` Safety Checklist (`UNSAFE_QUARANTINE_SCHEMA`)

- Allowed types: `boolean`, `integer`, `number`, `string`, `array`, `object` (every `object` node requires `"additionalProperties": false`).
- **Forbidden keywords (10):** `$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `not`, `patternProperties`, `unevaluatedProperties`, `additionalItems`.
- Max nesting depth: **4**.
- Strings: `enum` (1–64 entries, 1–64 bytes each; cannot mix with `pattern`) OR anchored `pattern` (`^...$`, ≤ 64 chars, no top-level `|`, no trivial wildcards; runtime cap 256 bytes).
- Arrays/Numbers: `array` requires homogeneous `items` + `maxItems` (1–32); `integer`/`number` require finite `minimum`/`maximum`.

## 4. Golden Fixtures (`fixtures.json`) Mandatory Fields

When authoring `fixtures.json` for `kest policy check`, include all required fields (no `#[serde(default)]` in Rust `SessionSnapshot` / `KernelEvent::ToolCall`):

- `session_snapshot`: `local_agent_id`, `session_id`, `scope_id`, `tip_hash`, `state_version`, `pinned_manifest_digest` (`"__MANIFEST_DIGEST__"`), `pinned_policy_digest` (`"__POLICY_DIGEST__"`), `pinned_bundle_epoch`, `is_locked`, `scope_taints`, `scope_parents`, `scope_limits` (must include `root`), `coi_locks`, `observed_zones`, `quarantined_returns`, `quarantined_return_bytes`.
- `event`: `kind`, `entry_id`, `scope_id`, `tool_id`, `args_json`, `target_aud`, `normalized_request_sha256`.
- `raw_proofs`: `pop_jws`, `approval_jws`, `max_bundle_epoch`, `max_revocation_epoch`, `pop_jti_consumed`, `approval_jti_consumed`.
- `expected_decision`: `"Allow"` or `"Deny"`.

## 5. Shadow-to-Enforce Rotation Rules

- Never extend `shadow_expires_at` or downgrade `"enforce"` → `"shadow"` in a candidate PR.
- Always increment `bundle_epoch` monotonically (`base_bundle_epoch + 1`); bump `revocation_epoch` on key compromise to clear `BundleRing.previous`.
