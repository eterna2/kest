---
title: Signed Manifests & TrustBundles
description: Declare agent charters, tool registries, COI zones, and rotate bundles safely without rollback vulnerabilities.
---

In Kest v2, agents cannot self-declare privileges inside application code. Every capability ceiling lives in a cryptographically signed `AgentManifest` (`manifest.jws`) pinned against a `TrustBundle` (`trust_bundle.json`).

## Anatomy of an `AgentManifest`

Excerpt from `packages/kest-devtools/src/kest_devtools/templates/research/manifest.json` (showing core COI, quarantine schema, tool, and charter fields):

```json
{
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

### Key Charter Controls
- **`identities`**: Workload public-key bindings populated automatically when signing unsigned templates with `kest dev-keygen --sign-dir` (or explicitly in production bundles).
- **`enforcement_mode`**: `"enforce"` or time-bounded audit shadow mode (`shadow_expires_at`). Once expired, Kest fails closed with `SHADOW_WINDOW_EXPIRED`.
- **`tool_registry`**: Classifies every tool's `sensitivity` (`public`, `internal`, `sensitive`), `adds_taints`, `egress_class` (`none`, `implicit_egress`, `explicit_egress`), `mutation_class` (`none`, `privileged_mutation`), `allow_private_egress` (`bool`, default `false`), `max_response_bytes`, and `zone_mode` (`none`, `static`, or `two_phase`).
- **`max_depth`**: Caps downstream subagent spawning hops (`MAX_DEPTH_EXCEEDED`).

## Zero-Downtime Upgrades with `BundleRing`

Use `KestRuntime.reload_bundle(manifest_jws, policy_jws)` to rotate bundles live:

1. `kest_kernel.CompiledBundle.from_bundles(...)` verifies signatures (`EdDSA` / `ES256`) and agent charter presence.
2. `BundleRing.rotate(...)` rejects any decrease in `bundle_epoch` or `revocation_epoch` with `DenialCode.BUNDLE_ROLLBACK_DETECTED`.
3. If `revocation_epoch` increased (e.g., key compromise revocation), the grace-window `previous` slot is cleared immediately so revoked credentials fail closed across all sessions.
