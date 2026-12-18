from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

import kest_kernel


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


CANONICAL_CEDAR_SCHEMA = """namespace Kest {
  type Session = {
    is_locked: Bool,
    taints: Set<String>,
  };
  entity Agent = {
    agent_id: String,
  };
  entity Tool = {
    tool_id: String,
    egress_class: String,
    mutation_class: String,
    zone_id: String,
    coi_group: String,
  };
  action "ToolCall" appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: {
      session: Session,
      has_valid_approval: Bool,
    }
  };
  action "HandoffOut" appliesTo {
    principal: [Agent],
    resource: [Agent],
    context: {
      session: Session,
      remaining_depth: Long,
    }
  };
}
"""


@dataclass(frozen=True)
class BundleFixture:
    trust_bundle_json: str
    manifest_jws: str
    policy_jws: str
    manifest_digest: str
    policy_digest: str
    manifest_priv: str
    policy_priv: str
    approval_priv: str
    ledger_priv: str
    lead_priv: str
    child_priv: str
    snapshot_json: str
    now_utc: int


def make_bundle_fixture(
    *,
    now_utc: int = 1_700_000_000,
    enforcement_mode: str = "enforce",
    shadow_expires_at: int | None = None,
) -> BundleFixture:
    not_after = now_utc + 100_000
    m_priv, m_jwk_s = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_jwk_s = kest_kernel.generate_keypair("EdDSA")
    a_priv, a_jwk_s = kest_kernel.generate_keypair("ES256")
    l_priv, l_jwk_s = kest_kernel.generate_keypair("EdDSA")
    lead_priv, lead_jwk_s = kest_kernel.generate_keypair("EdDSA")
    child_priv, child_jwk_s = kest_kernel.generate_keypair("ES256")

    trust_bundle = {
        "schema_version": "2.0",
        "bundle_id": "py-test-bundle",
        "manifest_signers": [
            {
                "kid": "m-kid",
                "alg": "EdDSA",
                "jwk": json.loads(m_jwk_s),
                "not_after": not_after,
            }
        ],
        "policy_signers": [
            {
                "kid": "p-kid",
                "alg": "EdDSA",
                "jwk": json.loads(p_jwk_s),
                "not_after": not_after,
            }
        ],
        "approval_signers": [
            {
                "kid": "a-kid",
                "alg": "ES256",
                "jwk": json.loads(a_jwk_s),
                "not_after": not_after,
            }
        ],
        "ledger_verifiers": [
            {
                "kid": "l-kid",
                "issuer_id": "svc-py",
                "alg": "EdDSA",
                "jwk": json.loads(l_jwk_s),
                "not_after": not_after,
            }
        ],
    }

    manifest = {
        "schema_version": "2.0",
        "bundle_epoch": 12,
        "revocation_epoch": 4,
        "exp": now_utc + 10_000,
        "coi_groups": {"clients": ["Client_A", "Client_B"]},
        "quarantine_schemas": {
            "summary_v1": {
                "type": "object",
                "additionalProperties": False,
                "required": ["ok", "count"],
                "properties": {
                    "ok": {"type": "boolean"},
                    "count": {"type": "integer", "minimum": 0, "maximum": 100},
                },
            }
        },
        "tool_registry": {
            "read_email": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "allow_private_egress": False,
                "zone_mode": {"kind": "none"},
            },
            "crm_search": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "allow_private_egress": False,
                "max_response_bytes": 4096,
                "zone_mode": {
                    "kind": "two_phase",
                    "request_arg_pointer": "/account_id",
                    "require_precall_scope": True,
                    "pointer": "/records/*/account_id",
                    "zone_map": {"a1": "Client_A", "b1": "Client_B"},
                    "max_response_bytes": 2048,
                },
            },
            "restart_service": {
                "sensitivity": "internal",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "privileged_mutation",
                "allow_private_egress": False,
                "zone_mode": {"kind": "none"},
            },
            "http_get": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "implicit_egress",
                "mutation_class": "none",
                "allow_private_egress": False,
                "max_response_bytes": 1048576,
                "zone_mode": {"kind": "none"},
            },
        },
        "agents": {
            "research-lead": {
                "identities": [
                    {
                        "kid": "lead-k1",
                        "alg": "EdDSA",
                        "jwk": json.loads(lead_jwk_s),
                        "not_after": not_after,
                    }
                ],
                "enforcement_mode": enforcement_mode,
                "shadow_expires_at": shadow_expires_at,
                "allowed_tools": ["read_email", "crm_search", "restart_service", "http_get"],
                "allowed_zones": ["Client_A", "Client_B"],
                "allowed_egress_classes": ["none", "implicit_egress"],
                "allowed_mutation_classes": ["none", "privileged_mutation"],
                "allowed_quarantine_schemas": ["summary_v1"],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 1,
                "max_quarantined_returns_per_session": 8,
                "max_quarantined_return_bytes": 4096,
            },
            "quarantine-worker": {
                "identities": [
                    {
                        "kid": "child-k1",
                        "alg": "ES256",
                        "jwk": json.loads(child_jwk_s),
                        "not_after": not_after,
                    }
                ],
                "enforcement_mode": "enforce",
                "shadow_expires_at": None,
                "allowed_tools": ["read_email", "crm_search"],
                "allowed_zones": ["Client_A", "Client_B"],
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": ["summary_v1"],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
                "max_quarantined_returns_per_session": 4,
                "max_quarantined_return_bytes": 1024,
            },
        },
    }

    manifest_json = json.dumps(manifest)
    manifest_digest = sha256_hex(kest_kernel.canonicalize_jcs(manifest_json))
    manifest_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", "m-kid", "EdDSA", m_priv, manifest_json
    )

    cedar_policies = """
@id("org:allow-safe")
permit(principal, action == Kest::Action::"ToolCall", resource) when {
  !context.session.is_locked && resource.mutation_class == "none"
};
@id("org:allow-approved-mutation")
permit(principal, action == Kest::Action::"ToolCall", resource) when {
  !context.session.is_locked && resource.mutation_class == "privileged_mutation" && context.has_valid_approval
};
@id("org:allow-handoff")
permit(principal, action == Kest::Action::"HandoffOut", resource) when {
  !context.session.is_locked && context.remaining_depth > 0
};
"""
    policy = {
        "schema_version": "2.0",
        "bundle_epoch": 12,
        "revocation_epoch": 4,
        "exp": now_utc + 10_000,
        "cedar_schema_sha256": sha256_hex(CANONICAL_CEDAR_SCHEMA.encode("utf-8")),
        "cedar_policies": cedar_policies,
    }
    policy_json = json.dumps(policy)
    policy_digest = sha256_hex(kest_kernel.canonicalize_jcs(policy_json))
    policy_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", "p-kid", "EdDSA", p_priv, policy_json
    )

    lead_limits = {
        "manifest_digest": manifest_digest,
        "lineage_chain": ["research-lead"],
        "narrowed_bounds": None,
        "require_quarantined_return": False,
        "enforcement_mode": enforcement_mode,
        "allow_ephemeral_children": False,
        "remaining_depth": 1,
    }
    snapshot = {
        "local_agent_id": "research-lead",
        "session_id": "sess-py-1",
        "scope_id": "root",
        "tip_hash": sha256_hex(b"kest:genesis:sess-py-1"),
        "state_version": 0,
        "pinned_manifest_digest": manifest_digest,
        "pinned_policy_digest": policy_digest,
        "pinned_bundle_epoch": 12,
        "is_locked": False,
        "scope_taints": {"root": {}},
        "scope_parents": {"root": None},
        "scope_limits": {
            "root": {
                "agent_id": "research-lead",
                "effective_limits": lead_limits,
                "remaining_depth": 1,
            }
        },
        "coi_locks": {},
        "observed_zones": [],
        "quarantined_returns": 0,
        "quarantined_return_bytes": 0,
    }

    return BundleFixture(
        trust_bundle_json=json.dumps(trust_bundle),
        manifest_jws=manifest_jws,
        policy_jws=policy_jws,
        manifest_digest=manifest_digest,
        policy_digest=policy_digest,
        manifest_priv=m_priv,
        policy_priv=p_priv,
        approval_priv=a_priv,
        ledger_priv=l_priv,
        lead_priv=lead_priv,
        child_priv=child_priv,
        snapshot_json=json.dumps(snapshot),
        now_utc=now_utc,
    )
