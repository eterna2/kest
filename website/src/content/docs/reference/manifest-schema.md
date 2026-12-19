---
title: Manifest JSON Schema (v2.0)
description: Official JSON Schema (Draft 2020-12) for Kest v2 manifest.json with IDE autocomplete setup and a human-readable field-by-field guide.
---

Kest v2 publishes an official **JSON Schema (Draft 2020-12)** derived directly from `crates/kest-kernel/src/types.rs`, `manifest.rs`, `zone_extract.rs`, and `quarantine.rs`. Use it to get live autocomplete, hover docs, and typo/constraint validation while authoring `manifest.json`.

- **Canonical Schema URL:** [`https://kest.sh/schemas/manifest.v2.schema.json`](/schemas/manifest.v2.schema.json)
- **Repository Source:** [`schemas/manifest.v2.schema.json`](https://github.com/eterna2/kest/blob/main/schemas/manifest.v2.schema.json)

## 1. Enable Editor Autocomplete & Validation

### Option A: Inline `$schema` Field (Recommended)

Add `"$schema"` at the top of your `manifest.json`. `kest-kernel` safely ignores unknown `$schema` metadata during JCS signing and verification, and `kest audit static` accepts it cleanly:

```json
{
  "$schema": "https://kest.sh/schemas/manifest.v2.schema.json",
  "schema_version": "2.0",
  "bundle_epoch": 1,
  "revocation_epoch": 1,
  "exp": 2000000000,
  "tool_registry": {},
  "agents": {}
}
```

### Option B: VS Code / Cursor Workspace Mapping (Zero Extra Key)

If you prefer not to include `"$schema"` inside signed manifest JSON payloads, map it in `.vscode/settings.json`:

```json
{
  "json.schemas": [
    {
      "fileMatch": ["**/manifest.json", "**/policy-bundle/manifest.json"],
      "url": "https://kest.sh/schemas/manifest.v2.schema.json"
    }
  ]
}
```

---

## 2. Top-Level Envelope & Anti-Rollback Epochs

| Field | Required | Type / Constraint | Meaning & Runtime Behavior |
| :--- | :---: | :--- | :--- |
| `$schema` | No | `string` (URI) | IDE schema hint only; ignored by `kest-kernel`. |
| `schema_version` | Yes | `"2.0"` (`const`) | Must be `"2.0"`; any other value fails with `MANIFEST_SIGNATURE_INVALID`. |
| `bundle_epoch` | Yes | `integer >= 1` (`u64`) | Monotonically incremented on every release. Downgrades fail closed with `BUNDLE_ROLLBACK_DETECTED`. |
| `revocation_epoch` | Yes | `integer >= 1` (`u64`) | Increment to revoke compromised keys; immediately clears `BundleRing.previous` grace slots across all sessions. |
| `exp` | Yes | `integer` (`i64`) | Unix epoch timestamp (seconds) when this manifest expires (`MANIFEST_EXPIRED`). |
| `coi_groups` | No | `map<group, zone[]>` | Defaults to `{}`. Mutually exclusive Chinese Wall groups (see below). |
| `quarantine_schemas` | No | `map<id, schema>` | Defaults to `{}`. Strict JSON Schemas allowed back across subagent boundaries via `result_return()`. |
| `tool_registry` | Yes | `map<tool_id, ToolSpec>` | Explicit allowlist and classification of every callable tool. Missing tools fail closed with `TOOL_UNCLASSIFIED`. |
| `agents` | Yes | `map<agent_id, AgentCharter>` | Non-empty map (`minProperties: 1`) declaring each agent's hard capability ceiling. |

---

## 3. Conflict-of-Interest Groups (`coi_groups`)

```json
"coi_groups": {
  "clients": ["Client_A", "Client_B", "Client_C"]
}
```

- Keys and zone names must be non-empty and cannot contain `*`.
- Within a single group, zones are mutually exclusive per session: accessing `Client_A` locks `"clients"` to `"Client_A"`, so any later access to `Client_B` fails with `CHINESE_WALL_CONFLICT`.
- Each zone name may belong to **at most one** COI group (enforced by `manifest.rs`).

---

## 4. Quarantine Schemas (`quarantine_schemas`)

Used by `child_runtime.result_return(..., quarantine_schema_id="...")` to prevent untrusted subagents from smuggling raw prompt text back to privileged parents. Loose schemas fail bundle loading with `UNSAFE_QUARANTINE_SCHEMA`.

- **Allowed `type` values:** `boolean`, `integer`, `number`, `string`, `array`, `object` (every `object` node **must** declare `"additionalProperties": false` and `"properties"`).
- **10 forbidden keywords:** `$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `not`, `patternProperties`, `unevaluatedProperties`, `additionalItems`.
- **Max nesting depth:** `4`.
- **Strings:** either `enum` (`1–64` items, `1–64` bytes each; cannot mix with `pattern`) **or** anchored `pattern` (`^...$`, `<= 64` chars, no top-level `|`, no trivial wildcards, must reject unconstrained-prose probes such as `"\x00\n<arbitrary-unconstrained-prose>"` and `"arbitrary!@#prose\t123"`; runtime value cap `256` bytes).
- **Arrays & numbers:** `array` requires homogeneous `items` and `maxItems` (`1–32`); `integer` requires integer `minimum` and `maximum` (`i64`), and `number` requires finite `minimum` and `maximum`.

---

## 5. Tool Registry (`tool_registry.<tool_id>`)

| Field | Required | Type / Values | Default | Notes |
| :--- | :---: | :--- | :--- | :--- |
| `sensitivity` | Yes | `"public"` \| `"internal"` \| `"sensitive"` | — | Metadata only; **not** exposed on `Kest::Tool` in Cedar. Add `"sensitive_data"` to `adds_taints` to trigger Lethal Trifecta checks. |
| `adds_taints` | No | `string[]` | `[]` | Stamped on the session scope on `Allow` before execution (e.g., `["untrusted_input"]`, `["sensitive_data"]`). |
| `egress_class` | Yes | `"none"` \| `"implicit_egress"` \| `"explicit_egress"` | — | Non-`"none"` tools participate in Lethal Trifecta checks and agent `allowed_egress_classes` ceilings. |
| `mutation_class` | Yes | `"none"` \| `"privileged_mutation"` | — | `"privileged_mutation"` triggers `CONFUSED_DEPUTY_BLOCK` when tainted with `"untrusted_input"`. |
| `allow_private_egress` | No | `boolean` | `false` | Allows RFC1918 private IPs in `KestAsyncTransport`. Loopback, link-local (`169.254.169.254`), `0.0.0.0/8`, CGNAT, multicast, unspecified, reserved, and `::ffff:*` remain unconditionally blocked. |
| `max_response_bytes` | No | `integer >= 1` \| `null` | `1048576` | Hard cap enforced by `KestAsyncTransport` and `permit.inspect_response(...)` (`RESPONSE_SIZE_EXCEEDED`). |
| `zone_mode` | Yes | `ZoneMode` object | — | Discriminated on `kind`: `"none"`, `"static"`, or `"two_phase"`. |

### `zone_mode` Variants

- **`kind: "none"`:** tool is unscoped.
- **`kind: "static"`:** fixed zone checked pre-execution (`{ "kind": "static", "zone": "Client_A" }`).
- **`kind: "two_phase"`:** resolves zone dynamically from request args and validates response JSON inside `permit.inspect_response(...)` (`POST_RESPONSE_ZONE_VIOLATION` locks session in `enforce` mode only; `UNTAGGED_MULTITENANT_RESPONSE` locks session in **both `shadow` and `enforce` modes**):
  - `request_arg_pointer`: RFC 6901 pointer into tool args — **no `*` wildcard** (e.g., `"/account_id"`).
  - `require_precall_scope` *(default `false`)*: require `request_arg_pointer` to resolve before execution.
  - `pointer`: RFC 6901 pointer into response JSON — **at most one `*` segment** (e.g., `"/records/*/account_id"`).
  - `zone_map`: maps raw extracted IDs (e.g., `"client_a_001"`) to canonical COI zone names (`"Client_A"`).
  - `max_response_bytes`: optional tighter byte cap intersected via `min(...)` with `ToolSpec.max_response_bytes`.

---

## 6. Agent Charters (`agents.<agent_id>`)

| Field | Required | Type / Constraint | Default | Notes |
| :--- | :---: | :--- | :--- | :--- |
| `identities` | Yes | `SignerKey[]` | — | Unsigned drafts may pass `[]` (`kest dev-keygen --sign-dir` auto-fills a dev key); signed bundles require `>= 1` entry with unique `kid`s. |
| `enforcement_mode` | Yes | `"enforce"` \| `"shadow"` | — | `"shadow"` logs `SHADOW_WOULD_DENY` as `ShadowAllow` until `shadow_expires_at`. |
| `shadow_expires_at` | If `shadow` | `integer` \| `null` | `null` | Required non-null Unix timestamp when `enforcement_mode == "shadow"` (`SHADOW_WINDOW_EXPIRED` after expiry). |
| `allowed_tools` | Yes | `string[]` (no `*`) | — | Every entry must exist in `tool_registry`. |
| `allowed_zones` | Yes | `string[]` (no `*`) | — | Every entry must be declared in `coi_groups` or a tool's `zone_mode`. |
| `allowed_egress_classes` | Yes | `EgressClass[]` | — | Hard ceiling for this agent (`MANIFEST_CEILING_EXCEEDED`). |
| `allowed_mutation_classes` | Yes | `MutationClass[]` | — | Hard ceiling for this agent (`MANIFEST_CEILING_EXCEEDED`). |
| `allowed_quarantine_schemas` | No | `string[]` (no `*`) | `[]` | Every entry must exist in `quarantine_schemas`. |
| `require_quarantined_return` | No | `boolean` | `false` | Forces tainted child subagents spawned by this agent to return schema-validated data. |
| `allow_ephemeral_children` | No | `boolean` | `false` | Permits delegating to unchartered ephemeral child scopes (still bounded by `max_depth`). |
| `max_depth` | Yes | `integer` (`0..255`, `u8`) | — | Use `0` for leaf workers and `>= 1` for orchestrators (`MAX_DEPTH_EXCEEDED`). |
| `max_quarantined_returns_per_session` | No | `integer >= 0` (`u32`) | `8` | Cap on quarantined `result_return()` calls per session. |
| `max_quarantined_return_bytes` | No | `integer >= 0` | `4096` | Cumulative byte cap for quarantined `result_return()` payloads per session. |

---

## 7. Cross-Field Checks Enforced by `kest-kernel` Beyond JSON Schema

When compiling `manifest.jws`, `crates/kest-kernel/src/manifest.rs` also enforces rules that JSON Schema alone cannot express:

1. **Referential integrity:** Every `allowed_tools`, `allowed_zones`, and `allowed_quarantine_schemas` entry must exist in `tool_registry`, `coi_groups`/tool `zone_mode`s, and `quarantine_schemas`.
2. **Disjoint COI groups:** A zone name cannot appear in two different `coi_groups`.
3. **Signed identity requirement:** Every agent charter in a signed bundle must declare `>= 1` valid public JWK in `identities` with unique `kid`s matching `alg`.
4. **Effective byte cap > 0:** `min(tool.max_response_bytes, zone_mode.max_response_bytes)` cannot be `0`.
5. **Deep quarantine validation:** Enforces nesting depth `<= 4`, anchored regex syntax, no top-level `|`, no trivial wildcards, and no mixing `enum` with `pattern`.
6. **RFC 6901 pointer validation:** Rejects pointers not starting with `/`, invalid `~` escapes, empty pointers (`"/"`), `*` in `request_arg_pointer`, and more than one `*` segment in `pointer`.

## Next Steps

- Walk through creating and signing a manifest: [3. Signed Manifests & TrustBundles](/guides/manifests-and-trust-bundles/)
- Validate diffs and golden fixtures in CI: [4. Writing Cedar 4.15 Policies](/guides/writing-cedar-policies/)
- Roll out `shadow` → `enforce` live: [Shadow Mode, Rollout & Revocation](/guides/production-rollout/)
