from __future__ import annotations

import asyncio
import hashlib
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
permit(principal, action == Kest::Action::"ToolCall", resource)
when { resource.egress_class == "none" && resource.mutation_class == "none" };

@id("org:allow-approved-mutation")
permit(principal, action == Kest::Action::"ToolCall", resource)
when {
  resource.mutation_class == "privileged_mutation" &&
  context.has_valid_approval == true
};
""".strip()


def _sign_approval(
    *,
    priv_pem: str,
    session_id: str,
    agent_id: str,
    tool_id: str,
    args: dict[str, str],
    jti: str,
    now: int,
    schema_version: str,
) -> str:
    args_sha = hashlib.sha256(kest_kernel.canonicalize_jcs(json.dumps(args))).hexdigest()
    payload = {
        "schema_version": schema_version,
        "kid": APPROVAL_DEV_KID,
        "session_id": session_id,
        "agent_id": agent_id,
        "tool_id": tool_id,
        "args_sha256": args_sha,
        "iat": now,
        "exp": now + 300,
        "jti": jti,
    }
    return kest_kernel.sign_jws_jcs(
        "application/kest-approval+jws", APPROVAL_DEV_KID, "EdDSA", priv_pem, json.dumps(payload)
    )


def _build_signed_bundle(now: int) -> tuple[str, str, str, str, str, str]:
    not_after = now + 365 * 86_400
    w_priv, w_pub = kest_kernel.generate_keypair("EdDSA")
    m_priv, m_pub = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub = kest_kernel.generate_keypair("EdDSA")
    a_priv, a_pub = kest_kernel.generate_keypair("EdDSA")
    l_priv, l_pub = kest_kernel.generate_keypair("EdDSA")

    trust = {
        "schema_version": "2.0",
        "bundle_id": "break-glass-approval",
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
            "read_web": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "grant_iam_role": {
                "sensitivity": "sensitive",
                "adds_taints": [],
                "egress_class": "none",
                "mutation_class": "privileged_mutation",
                "zone_mode": {"kind": "none"},
            },
        },
        "agents": {
            "ops": {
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
                "allowed_tools": ["read_web", "grant_iam_role"],
                "allowed_zones": [],
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none", "privileged_mutation"],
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
    return json.dumps(trust), manifest_jws, policy_jws, w_priv, a_priv, l_priv


async def main() -> None:
    now = 1_800_000_000
    trust_json, manifest_jws, policy_jws, w_priv, a_priv, l_priv = _build_signed_bundle(now)
    args = {"role": "admin"}

    with tempfile.TemporaryDirectory() as tmp:
        store = SqliteCoalescedStore(Path(tmp) / "approval.db", synchronous="FULL")
        await store.initialize()
        try:
            rt = KestRuntime.from_bundle(
                trust_json,
                manifest_jws,
                policy_jws,
                agent_id="ops",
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
            sid = "sess-approval-001"
            sess = rt.new_session(sid)

            # Stamp `untrusted_input` taint first.
            async with rt.guard(sess, "read_web", {"url": "https://example.test"}):
                pass

            # 1. No approval receipt -> CONFUSED_DEPUTY_BLOCK
            no_apr_code: DenialCode | None = None
            try:
                async with rt.guard(sess, "grant_iam_role", args):
                    raise AssertionError("Unapproved mutation should be denied")
            except KestDeniedError as exc:
                no_apr_code = exc.code
            assert no_apr_code is DenialCode.CONFUSED_DEPUTY_BLOCK

            # 2. Legacy v1.0 approval receipt -> APPROVAL_SIGNER_UNTRUSTED
            v1_jws = _sign_approval(
                priv_pem=a_priv,
                session_id=sid,
                agent_id="ops",
                tool_id="grant_iam_role",
                args=args,
                jti="apr-v1",
                now=now,
                schema_version="1.0",
            )
            v1_code: DenialCode | None = None
            try:
                async with rt.guard(sess, "grant_iam_role", args, approval_jws=v1_jws):
                    raise AssertionError("v1.0 receipt should be rejected")
            except KestDeniedError as exc:
                v1_code = exc.code
            assert v1_code is DenialCode.APPROVAL_SIGNER_UNTRUSTED

            # 3. Signed v2.0 receipt -> ALLOWED exactly once
            v2_jws = _sign_approval(
                priv_pem=a_priv,
                session_id=sid,
                agent_id="ops",
                tool_id="grant_iam_role",
                args=args,
                jti="apr-v2-once",
                now=now,
                schema_version="2.0",
            )
            async with rt.guard(sess, "grant_iam_role", args, approval_jws=v2_jws):
                pass

            # 4. Replaying the spent v2.0 receipt -> APPROVAL_REPLAYED
            replay_code: DenialCode | None = None
            try:
                async with rt.guard(sess, "grant_iam_role", args, approval_jws=v2_jws):
                    raise AssertionError("Replayed receipt should be denied")
            except KestDeniedError as exc:
                replay_code = exc.code
            assert replay_code is DenialCode.APPROVAL_REPLAYED
        finally:
            await store.close()

    print("Break-glass v2.0 approval snippet passed cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
