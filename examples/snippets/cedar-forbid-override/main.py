from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path

import kest_kernel
from kest import (
    CoalescedCommitCoordinator,
    DenialCode,
    KestDeniedError,
    KestRuntime,
    SignerConfig,
    SqliteCoalescedStore,
)
from kest_devtools.keygen import (
    APPROVAL_DEV_KID,
    CANONICAL_CEDAR_SCHEMA_SHA256,
    LEDGER_DEV_ISSUER_ID,
    LEDGER_DEV_KID,
    MANIFEST_DEV_KID,
    POLICY_DEV_KID,
    WORKLOAD_DEV_KID,
)

# Explicit Cedar `forbid` always overrides any matching `permit`.
POLICY_CEDAR = """
@id("org:allow-safe-reads")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.egress_class == "none" &&
  resource.mutation_class == "none"
};

@id("org:forbid-web-search-after-sensitive")
forbid(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  resource.tool_id == "web_search" &&
  context.session.taints.contains("sensitive_data")
};
""".strip()


def _build_signed_bundle(now: int) -> tuple[str, str, str, str, str]:
    not_after = now + 365 * 86_400
    w_priv, w_pub = kest_kernel.generate_keypair("EdDSA")
    m_priv, m_pub = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub = kest_kernel.generate_keypair("EdDSA")
    _a_priv, a_pub = kest_kernel.generate_keypair("EdDSA")
    l_priv, l_pub = kest_kernel.generate_keypair("EdDSA")

    trust = {
        "schema_version": "2.0",
        "bundle_id": "cedar-forbid-override",
        "manifest_signers": [
            {
                "kid": MANIFEST_DEV_KID,
                "alg": "EdDSA",
                "jwk": json.loads(m_pub),
                "not_after": not_after,
            }
        ],
        "policy_signers": [
            {
                "kid": POLICY_DEV_KID,
                "alg": "EdDSA",
                "jwk": json.loads(p_pub),
                "not_after": not_after,
            }
        ],
        "approval_signers": [
            {
                "kid": APPROVAL_DEV_KID,
                "alg": "EdDSA",
                "jwk": json.loads(a_pub),
                "not_after": not_after,
            }
        ],
        "ledger_verifiers": [
            {
                "kid": LEDGER_DEV_KID,
                "issuer_id": LEDGER_DEV_ISSUER_ID,
                "alg": "EdDSA",
                "jwk": json.loads(l_pub),
                "not_after": not_after,
            }
        ],
    }
    manifest = {
        "schema_version": "2.0",
        "bundle_epoch": 1,
        "revocation_epoch": 1,
        "exp": not_after,
        "coi_groups": {},
        "quarantine_schemas": {},
        "tool_registry": {
            "web_search": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "read_deal_memo": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
        },
        "agents": {
            "analyst": {
                "identities": [
                    {
                        "kid": WORKLOAD_DEV_KID,
                        "alg": "EdDSA",
                        "jwk": json.loads(w_pub),
                        "not_after": not_after,
                    }
                ],
                "enforcement_mode": "enforce",
                "shadow_expires_at": None,
                "allowed_tools": ["web_search", "read_deal_memo"],
                "allowed_zones": [],
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": [],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            }
        },
    }
    policy = {
        "schema_version": "2.0",
        "bundle_epoch": 1,
        "revocation_epoch": 1,
        "exp": not_after,
        "cedar_schema_sha256": CANONICAL_CEDAR_SCHEMA_SHA256,
        "cedar_policies": POLICY_CEDAR,
    }
    manifest_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws", MANIFEST_DEV_KID, "EdDSA", m_priv, json.dumps(manifest)
    )
    policy_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws", POLICY_DEV_KID, "EdDSA", p_priv, json.dumps(policy)
    )
    return json.dumps(trust), manifest_jws, policy_jws, w_priv, l_priv


async def main() -> None:
    now = 1_800_000_000
    trust_json, manifest_jws, policy_jws, w_priv, l_priv = _build_signed_bundle(now)

    with tempfile.TemporaryDirectory() as tmp:
        store = SqliteCoalescedStore(Path(tmp) / "forbid.db", synchronous="FULL")
        await store.initialize()
        try:
            rt = KestRuntime.from_bundle(
                trust_json,
                manifest_jws,
                policy_jws,
                agent_id="analyst",
                workload_signer=SignerConfig(
                    kid=WORKLOAD_DEV_KID, alg="EdDSA", private_pkcs8_pem=w_priv
                ),
                ledger_signer=SignerConfig(
                    kid=LEDGER_DEV_KID,
                    alg="EdDSA",
                    private_pkcs8_pem=l_priv,
                    issuer_id=LEDGER_DEV_ISSUER_ID,
                ),
                coordinator=CoalescedCommitCoordinator(store),
                clock=lambda: now,
            )
            sess = rt.new_session("sess-forbid-001")

            # 1. ALLOWED: clean context matches `org:allow-safe-reads`
            async with rt.guard(sess, "web_search", {"query": "MCP security"}):
                pass

            # 2. ALLOWED: reading sensitive memo stamps `sensitive_data` taint
            async with rt.guard(sess, "read_deal_memo", {"doc": "deal-404"}):
                pass

            # 3. DENIED: `org:forbid-web-search-after-sensitive` overrides `org:allow-safe-reads`
            denied_code: DenialCode | None = None
            try:
                async with rt.guard(sess, "web_search", {"query": "deal-404 acquirer"}):
                    raise AssertionError("forbid rule should have blocked web_search")
            except KestDeniedError as exc:
                denied_code = exc.code
            assert denied_code is DenialCode.CEDAR_DEFAULT_DENY
        finally:
            await store.close()

    print("Cedar forbid override snippet passed cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
