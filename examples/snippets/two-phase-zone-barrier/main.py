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
        "bundle_id": "two-phase-zone-barrier",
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
        "coi_groups": {"regions": ["US", "EU", "CN", "ROW"]},
        "quarantine_schemas": {},
        "tool_registry": {
            "save_note": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "crm_search": {
                "sensitivity": "sensitive",
                "adds_taints": ["sensitive_data"],
                "egress_class": "none",
                "mutation_class": "none",
                "max_response_bytes": 8192,
                "zone_mode": {
                    "kind": "two_phase",
                    "request_arg_pointer": "/account_id",
                    "require_precall_scope": False,
                    "pointer": "/records/*/account_id",
                    "zone_map": {
                        "acct_us_001": "US",
                        "acct_eu_001": "EU",
                        "acct_cn_001": "CN",
                        "acct_row_001": "ROW",
                    },
                    "max_response_bytes": 8192,
                },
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
                "allowed_tools": ["save_note", "crm_search"],
                "allowed_zones": ["US", "EU", "CN", "ROW"],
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
        store = SqliteCoalescedStore(Path(tmp) / "zone.db", synchronous="FULL")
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
            sess = rt.new_session("sess-zone-001")

            # 1. ALLOWED: US query locks `regions=US`
            us_reply = json.dumps(
                {"records": [{"account_id": "acct_us_001", "note": "US pipeline"}]}
            ).encode("utf-8")
            async with rt.guard(
                sess, "crm_search", {"query": "us", "account_id": "acct_us_001"}
            ) as permit:
                await permit.inspect_response(us_reply)

            # 2. PRE-CALL DENY: `request_arg_pointer` catches EU request before DB execution
            eu_code: DenialCode | None = None
            try:
                async with rt.guard(
                    sess, "crm_search", {"query": "eu", "account_id": "acct_eu_001"}
                ):
                    raise AssertionError("EU request should be blocked pre-call")
            except KestDeniedError as exc:
                eu_code = exc.code
            assert eu_code is DenialCode.CHINESE_WALL_CONFLICT

            # 3. POST-RESPONSE DENY + LOCK: unscoped query leaks EU record; caught before LLM sees bytes
            leaked_reply = json.dumps(
                {"records": [{"account_id": "acct_us_001"}, {"account_id": "acct_eu_001"}]}
            ).encode("utf-8")
            leak_code: DenialCode | None = None
            try:
                async with rt.guard(sess, "crm_search", {"query": "all"}) as permit:
                    await permit.inspect_response(leaked_reply)
            except KestDeniedError as exc:
                leak_code = exc.code
            assert leak_code is DenialCode.POST_RESPONSE_ZONE_VIOLATION

            # 4. POST-LOCK DENY: even clean un-zoned `save_note` is blocked once locked
            lock_code: DenialCode | None = None
            try:
                async with rt.guard(sess, "save_note", {"title": "Post-Lock"}):
                    raise AssertionError("Session should be locked")
            except KestDeniedError as exc:
                lock_code = exc.code
            assert lock_code is DenialCode.SESSION_LOCKED
        finally:
            await store.close()

    print("Two-phase geo zone barrier snippet passed cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
