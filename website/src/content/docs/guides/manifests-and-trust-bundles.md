---
title: 3. Signed Manifests & TrustBundles
description: Declare agent charters, tool classifications, COI groups, and quarantine schemas in signed manifest.jws bundles verified against a pinned TrustBundle.
---

In Kest v2, agents cannot self-declare privileges inside application code. Every capability ceiling lives in a cryptographically signed `AgentManifest` (`manifest.jws`) paired with signed Cedar policies (`policy.jws`) and verified against a pinned `TrustBundle` (`trust_bundle.json`).

> **Terms used in this guide:** **COI (Conflict of Interest)** / **Chinese Wall** groups mutually exclusive tenant zones so a session locked to one client cannot read another. **RFC 8785 JCS** is deterministic JSON Canonicalization Scheme serialization before signing/hashing. **Lethal Trifecta** blocks combining untrusted input, sensitive data, and external egress; **Confused Deputy** blocks privileged mutations after untrusted input. **`ShadowAllow`** logs a would-be violation without blocking during shadow rollouts; **`ToolResponseInspect`** is the post-response inspection event for two-phase tools. **`handoff_out`** delegates work to a subagent; **quarantine schemas** restrict structured data returned from untrusted subagents.

## What Problem This Solves

If an attacker modifies Python prompt strings or tricks an agent into calling an unlisted tool from a shared MCP server, the signed manifest remains immutable and fails the call closed (`TOOL_UNCLASSIFIED` or `MANIFEST_CEILING_EXCEEDED`).

## 1. Signer Roles in `trust_bundle.json`

A `TrustBundle` separates duties across four independent key arrays (`EdDSA` or `ES256` public JWKs with `kid` and `not_after`):

| Field | Used To Verify | Typical Production Owner |
| :--- | :--- | :--- |
| `manifest_signers` | `application/kest-manifest+jws` (`manifest.jws`) | Platform / Security release pipeline (KMS/HSM) |
| `policy_signers` | `application/kest-policy+jws` (`policy.jws`) | Security engineering / Policy CI signer |
| `approval_signers` | `application/kest-approval+jws` (break-glass human receipts) | Out-of-band approval portal (e.g., Slack/PagerDuty/IAM gate) |
| `ledger_verifiers` | Signed SQLite WAL / PostgreSQL ledger entries (`issuer_id` + `kid`) | Runtime ledger verifier key set (public keys distributed to auditors) |

Required `TrustBundle` constraints enforced by `crates/kest-kernel/src/crypto.rs`:

- `schema_version` must be `"2.0"` and `bundle_id` must be present.
- Every `kid` must be non-empty and **globally unique across all four arrays** (no reusing a `kid` between roles).
- Every key in `ledger_verifiers` must define a non-empty `issuer_id`.
- Every `jwk` must be a **public** key — private parameter `"d"` is strictly rejected.

```json
{
  "schema_version": "2.0",
  "bundle_id": "prod-2026-01",
  "manifest_signers": [
    { "kid": "manifest-1", "alg": "EdDSA", "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "<base64url-32B>" }, "not_after": 1831536000 }
  ],
  "policy_signers": [
    { "kid": "policy-1", "alg": "EdDSA", "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "<base64url-32B>" }, "not_after": 1831536000 }
  ],
  "approval_signers": [
    { "kid": "approval-1", "alg": "EdDSA", "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "<base64url-32B>" }, "not_after": 1831536000 }
  ],
  "ledger_verifiers": [
    { "kid": "ledger-1", "issuer_id": "kest-prod-us", "alg": "EdDSA", "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "<base64url-32B>" }, "not_after": 1831536000 }
  ]
}
```

```mermaid
flowchart LR
  TB["trust_bundle.json (v2.0)"] --> MS["manifest_signers"]
  TB --> PS["policy_signers"]
  TB --> AS["approval_signers"]
  TB --> LV["ledger_verifiers (+ issuer_id)"]
  MS --> MJ["manifest.jws"]
  PS --> PJ["policy.jws"]
  AS --> AJ["approval_jws (break-glass)"]
  LV --> LE["SQLite WAL / PostgreSQL ledger"]
```

## 2. Anatomy of `manifest.json`

> **IDE Autocomplete & Validation:** Add `"$schema": "https://kest.sh/schemas/manifest.v2.schema.json"` at the top of `manifest.json` for live editor hints and typo checks (`kest-kernel` safely ignores `$schema`). See the full [Manifest JSON Schema (v2.0) Reference](/reference/manifest-schema/) or download [`/schemas/manifest.v2.schema.json`](/schemas/manifest.v2.schema.json).

Excerpt from `packages/kest-devtools/src/kest_devtools/templates/research/manifest.json` (with optional `$schema` added):

```json
{
  "$schema": "https://kest.sh/schemas/manifest.v2.schema.json",
  "schema_version": "2.0",
  "bundle_epoch": 1,
  "revocation_epoch": 1,
  "exp": 2000000000,
  "coi_groups": {
    "clients": ["Client_A", "Client_B", "Client_C"]
  },
  "quarantine_schemas": {
    "filing_summary_v1": {
      "type": "object",
      "additionalProperties": false,
      "required": ["sentiment", "fiscal_year", "ticker"],
      "properties": {
        "sentiment": {
          "type": "string",
          "enum": ["NEGATIVE", "NEUTRAL", "POSITIVE"]
        },
        "fiscal_year": {
          "type": "integer",
          "minimum": 2000,
          "maximum": 2100
        },
        "ticker": {
          "type": "string",
          "pattern": "^[A-Z]{1,10}$"
        }
      }
    }
  },
  "tool_registry": {
    "read_client_a_memo": {
      "sensitivity": "sensitive",
      "adds_taints": ["sensitive_data"],
      "egress_class": "none",
      "mutation_class": "none",
      "zone_mode": { "kind": "static", "zone": "Client_A" }
    },
    "read_client_b_memo": {
      "sensitivity": "sensitive",
      "adds_taints": ["sensitive_data"],
      "egress_class": "none",
      "mutation_class": "none",
      "zone_mode": { "kind": "static", "zone": "Client_B" }
    }
  },
  "agents": {
    "research-lead": {
      "identities": [],
      "enforcement_mode": "enforce",
      "shadow_expires_at": null,
      "allowed_tools": ["read_client_a_memo", "read_client_b_memo"],
      "allowed_zones": ["Client_A", "Client_B"],
      "allowed_egress_classes": ["none", "implicit_egress", "explicit_egress"],
      "allowed_mutation_classes": ["none"],
      "allowed_quarantine_schemas": ["filing_summary_v1"],
      "require_quarantined_return": true,
      "allow_ephemeral_children": false,
      "max_depth": 1
    }
  }
}
```

### Tool Registry Fields (`tool_registry.<tool_id>`)

| Field | Values | Effect at Runtime |
| :--- | :--- | :--- |
| `sensitivity` | `"public"` \| `"internal"` \| `"sensitive"` | Classification metadata in the manifest. *(Not exposed as a Cedar attribute on `Kest::Tool`; add `"sensitive_data"` to `adds_taints` to trigger Lethal Trifecta protection.)* |
| `adds_taints` | `list[str]` (e.g. `["untrusted_input"]`, `["sensitive_data"]`) | Added to the active scope on `Allow` and `ShadowAllow` before execution (and on clean/`ShadowAllow` two-phase `ToolResponseInspect`) (`engine.rs`). |
| `egress_class` | `"none"` \| `"implicit_egress"` \| `"explicit_egress"` | Non-`"none"` tools participate in Lethal Trifecta checks and agent `allowed_egress_classes` ceilings. |
| `mutation_class` | `"none"` \| `"privileged_mutation"` | `"privileged_mutation"` triggers `CONFUSED_DEPUTY_BLOCK` when the session holds `"untrusted_input"`. |
| `allow_private_egress` | `bool` (default `false`) | Allows private RFC1918 IPv4 and IPv6 Unique Local (`fc00::/7`) IPs inside `KestAsyncTransport`. Loopback, link-local (`169.254.169.254`), multicast, unspecified (`0.0.0.0/8`, `::`), reserved, CGNAT (Carrier-Grade NAT, `100.64.0.0/10`), and IPv4-mapped IPv6 (`::ffff:*`) addresses remain unconditionally blocked. |
| `max_response_bytes` | `int` (default `1_048_576`) | Hard cap enforced by `KestAsyncTransport` and `permit.inspect_response(...)` (`RESPONSE_SIZE_EXCEEDED`). For `two_phase` tools, the effective cap is `min(tool.max_response_bytes, zone_mode.max_response_bytes)` when both are set. |
| `zone_mode` | `none` \| `static` \| `two_phase` | Controls Chinese Wall isolation statically or dynamically via JSON pointers during `inspect_response(...)`. `two_phase` fields: `request_arg_pointer`, `require_precall_scope` (default `false`), `pointer`, `zone_map`, and optional `max_response_bytes`. |

### Agent Charter Fields (`agents.<agent_id>`)

- **`identities`**: Workload public-key bindings (`kid`, `alg`, `jwk`, `not_after`). Populated automatically by `kest dev-keygen --sign-dir` during local development.
- **`enforcement_mode` & `shadow_expires_at`**: Set `"enforce"` for production blocking, or `"shadow"` with a Unix timestamp expiry for time-bounded observation (fails closed with `SHADOW_WINDOW_EXPIRED` when expired). See [Shadow Mode, Rollout & Revocation](/guides/production-rollout/).
- **`allowed_tools`, `allowed_zones`, `allowed_egress_classes`, `allowed_mutation_classes`**: Hard Stage 1B ceilings (`MANIFEST_CEILING_EXCEEDED`).
- **`allowed_quarantine_schemas`, `require_quarantined_return`**: Controls structured data return from untrusted subagents.
- **`max_quarantined_returns_per_session` & `max_quarantined_return_bytes`**: Per-session quarantine quotas (defaults: `8` returns and `4096` canonical JSON bytes).
- **`allow_ephemeral_children`, `max_depth`**: Bounds downstream `handoff_out` delegation (`SUBAGENT_UNCHARTERED`, `MAX_DEPTH_EXCEEDED`).

## 3. Signing & Verifying Locally vs. CI/CD

For local development, sign unsigned `manifest.json` + `policy.cedar` files with `kest dev-keygen`:

```bash
kest dev-keygen \
  --out .kest-dev \
  --bundle-id dev-local \
  --sign-dir ./policy-bundle

kest manifest verify \
  --manifest .kest-dev/manifest.jws \
  --policy .kest-dev/policy.jws \
  --trust-bundle .kest-dev/trust_bundle.json \
  --agent secops-triage \
  --json
```

Passing `--agent <agent_id>` verifies that the agent charter exists and is not in an expired shadow window. In production, sign the RFC 8785 JCS canonicalized JSON payloads with your KMS/HSM using JWS protected headers containing `typ`, `alg`, and `kid` (also JCS-canonicalized; `typ: "application/kest-manifest+jws"` and `typ: "application/kest-policy+jws"`), incrementing `bundle_epoch` monotonically on every release.

### `PolicyPayload` (`policy.jws` Claims)

```json
{
  "schema_version": "2.0",
  "bundle_epoch": 1,
  "revocation_epoch": 1,
  "exp": 2000000000,
  "cedar_schema_sha256": "<sha256-of-canonical-kest-cedar-schema>",
  "cedar_policies": "@id(\"org:allow-safe-reads\") permit(...);"
}
```

> **Epoch parity rule:** `manifest.bundle_epoch == policy.bundle_epoch` and `manifest.revocation_epoch == policy.revocation_epoch` must match **exactly**, or bundle loading fails with `BUNDLE_ROLLBACK_DETECTED`.

## Common Pitfalls

- **Marking `sensitivity: "sensitive"` without `"adds_taints": ["sensitive_data"]`:** The Lethal Trifecta invariant checks the `"sensitive_data"` taint in `scope_taints`, not the `sensitivity` label alone.
- **Re-using an old `bundle_epoch`:** `BundleRing.rotate()` strictly rejects any bundle with a lower `bundle_epoch` or `revocation_epoch` (`BUNDLE_ROLLBACK_DETECTED`). *(At evaluation time, `CompiledBundle.evaluate()` permits a 1-epoch overlap — `bundle_epoch + 1 >= max_bundle_epoch` — for in-flight sessions when `revocation_epoch` is unchanged.)*
- **Loose `quarantine_schemas`:** Missing `additionalProperties: false` or `properties` on `object` nodes, using any of the 10 forbidden keywords (`$ref`, `$defs`, `definitions`, `oneOf`, `anyOf`, `allOf`, `not`, `patternProperties`, `unevaluatedProperties`, `additionalItems`), or violating kernel bounds fails loading with `UNSAFE_QUARANTINE_SCHEMA`. Exact caps: `enum` 1–64 strings of 1–64 bytes; anchored `pattern` `^...$` (≤64 chars, no top-level `|`, no trivial wildcards, runtime match cap 256 bytes); `maxItems` 1–32 with homogeneous `items`; finite `minimum` + `maximum` on `integer`/`number`; container nesting depth ≤4 (counting root as 1). See [Manifest JSON Schema (v2.0)](/reference/manifest-schema/).

## Runnable Examples & Next Steps

- **Dev keygen + manifest verify + CI checks:** [CI Policy Check, Audits & Skills](/examples/ci-audit-and-policy-check/)
- **Quarantine schemas & two-phase zones:** [Quarantined Subagent Return](/examples/quarantined-subagent-return/) · [Two-Phase Geo Zone Barrier](/examples/two-phase-zone-barrier/)
- **Live epoch rotation & revocation:** [Shadow Mode, Rollout & Revocation](/guides/production-rollout/) and [Shadow Mode Example](/examples/shadow-to-enforce-rollout/)
- **Next:** [4. Writing Cedar 4.15 Policies](/guides/writing-cedar-policies/) · [Manifest JSON Schema (v2.0)](/reference/manifest-schema/)
