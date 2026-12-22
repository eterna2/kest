from __future__ import annotations

import asyncio
import copy
import json
import tempfile
from pathlib import Path
from typing import Any

import kest_kernel
from kest import (
    CoalescedCommitCoordinator,
    DenialCode,
    KestDeniedError,
    KestRuntime,
    SignerConfig,
    SqliteCoalescedStore,
)
from kest_devtools.explain import explain_session
from kest_devtools.keygen import (
    APPROVAL_DEV_KID,
    CANONICAL_CEDAR_SCHEMA_SHA256,
    LEDGER_DEV_ISSUER_ID,
    LEDGER_DEV_KID,
    MANIFEST_DEV_KID,
    POLICY_DEV_KID,
    WORKLOAD_DEV_KID,
)
from kest_devtools.verify import verify_ledger_files


def _sign_manifest_and_policy(
    *,
    base_manifest: dict[str, Any],
    policy_cedar: str,
    bundle_epoch: int,
    revocation_epoch: int,
    enforcement_mode: str,
    shadow_expires_at: int | None,
    manifest_priv: str,
    policy_priv: str,
    workload_pub_jwk: dict[str, Any],
    not_after: int,
) -> tuple[str, str]:
    manifest = copy.deepcopy(base_manifest)
    manifest["bundle_epoch"] = bundle_epoch
    manifest["revocation_epoch"] = revocation_epoch
    manifest["exp"] = not_after
    for charter in manifest["agents"].values():
        charter["enforcement_mode"] = enforcement_mode
        charter["shadow_expires_at"] = shadow_expires_at
        charter["identities"] = [
            {
                "kid": WORKLOAD_DEV_KID,
                "alg": "EdDSA",
                "jwk": workload_pub_jwk,
                "not_after": not_after,
            }
        ]

    manifest_jws = kest_kernel.sign_jws_jcs(
        "application/kest-manifest+jws",
        MANIFEST_DEV_KID,
        "EdDSA",
        manifest_priv,
        json.dumps(manifest),
    )
    policy_payload = {
        "schema_version": "2.0",
        "bundle_epoch": bundle_epoch,
        "revocation_epoch": revocation_epoch,
        "exp": not_after,
        "cedar_schema_sha256": CANONICAL_CEDAR_SCHEMA_SHA256,
        "cedar_policies": policy_cedar,
    }
    policy_jws = kest_kernel.sign_jws_jcs(
        "application/kest-policy+jws",
        POLICY_DEV_KID,
        "EdDSA",
        policy_priv,
        json.dumps(policy_payload),
    )
    return manifest_jws, policy_jws


async def main() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    tpl_dir = (
        repo_root
        / "packages"
        / "kest-devtools"
        / "src"
        / "kest_devtools"
        / "templates"
        / "research"
    )
    base_manifest = json.loads((tpl_dir / "manifest.json").read_text(encoding="utf-8"))
    policy_cedar = (tpl_dir / "policy.cedar").read_text(encoding="utf-8")

    now = [1_800_000_000]
    not_after = now[0] + 365 * 86_400

    workload_priv, workload_pub = kest_kernel.generate_keypair("EdDSA")
    manifest_priv, manifest_pub = kest_kernel.generate_keypair("EdDSA")
    policy_priv, policy_pub = kest_kernel.generate_keypair("EdDSA")
    _approval_priv, approval_pub = kest_kernel.generate_keypair("EdDSA")
    ledger_priv, ledger_pub = kest_kernel.generate_keypair("EdDSA")

    trust_bundle_json = json.dumps(
        {
            "schema_version": "2.0",
            "bundle_id": "rollout-demo",
            "manifest_signers": [
                {
                    "kid": MANIFEST_DEV_KID,
                    "alg": "EdDSA",
                    "jwk": json.loads(manifest_pub),
                    "not_after": not_after,
                }
            ],
            "policy_signers": [
                {
                    "kid": POLICY_DEV_KID,
                    "alg": "EdDSA",
                    "jwk": json.loads(policy_pub),
                    "not_after": not_after,
                }
            ],
            "approval_signers": [
                {
                    "kid": APPROVAL_DEV_KID,
                    "alg": "EdDSA",
                    "jwk": json.loads(approval_pub),
                    "not_after": not_after,
                }
            ],
            "ledger_verifiers": [
                {
                    "kid": LEDGER_DEV_KID,
                    "issuer_id": LEDGER_DEV_ISSUER_ID,
                    "alg": "EdDSA",
                    "jwk": json.loads(ledger_pub),
                    "not_after": not_after,
                }
            ],
        }
    )

    workload_jwk = json.loads(workload_pub)
    shadow_exp = now[0] + 7 * 86_400
    m1_jws, p1_jws = _sign_manifest_and_policy(
        base_manifest=base_manifest,
        policy_cedar=policy_cedar,
        bundle_epoch=1,
        revocation_epoch=1,
        enforcement_mode="shadow",
        shadow_expires_at=shadow_exp,
        manifest_priv=manifest_priv,
        policy_priv=policy_priv,
        workload_pub_jwk=workload_jwk,
        not_after=not_after,
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_path = tmp_path / "rollout.db"
        trust_bundle_path = tmp_path / "trust_bundle.json"
        trust_bundle_path.write_text(trust_bundle_json, encoding="utf-8")

        store = SqliteCoalescedStore(db_path, synchronous="FULL", session_ttl_seconds=30 * 86_400)
        await store.initialize()
        try:
            runtime = KestRuntime.from_bundle(
                trust_bundle_json,
                m1_jws,
                p1_jws,
                agent_id="research-lead",
                workload_signer=SignerConfig(
                    kid=WORKLOAD_DEV_KID, alg="EdDSA", private_pkcs8_pem=workload_priv
                ),
                ledger_signer=SignerConfig(
                    kid=LEDGER_DEV_KID,
                    alg="EdDSA",
                    private_pkcs8_pem=ledger_priv,
                    issuer_id=LEDGER_DEV_ISSUER_ID,
                ),
                coordinator=CoalescedCommitCoordinator(store),
                clock=lambda: now[0],
            )
            sess = runtime.new_session("sess-rollout-001")

            # 1. Within shadow window, conflicting COI call runs as ShadowAllow
            async with runtime.guard(sess, "read_client_a_memo", {"doc": "a"}):
                pass
            now[0] += 1
            async with runtime.guard(sess, "read_client_b_memo", {"doc": "b"}):
                pass

            # 2. Past shadow expiry, runtime fails closed (SHADOW_WINDOW_EXPIRED)
            now[0] = shadow_exp + 1
            try:
                async with runtime.guard(sess, "read_public_feed", {"q": "rates"}):
                    raise AssertionError("expired shadow bundle must deny")
            except KestDeniedError as exc:
                assert exc.code == DenialCode.SHADOW_WINDOW_EXPIRED

            # 3. Live zero-downtime upgrade to bundle_epoch=2 (enforce) retains previous grace slot
            #    until revocation_epoch bumps
            m2_jws, p2_jws = _sign_manifest_and_policy(
                base_manifest=base_manifest,
                policy_cedar=policy_cedar,
                bundle_epoch=2,
                revocation_epoch=1,
                enforcement_mode="enforce",
                shadow_expires_at=None,
                manifest_priv=manifest_priv,
                policy_priv=policy_priv,
                workload_pub_jwk=workload_jwk,
                not_after=not_after,
            )
            runtime.reload_bundle(m2_jws, p2_jws)
            assert runtime.ring.current.bundle_epoch == 2
            assert runtime.ring.previous is not None

            # 4a. Rollback attempt to epoch=1 is rejected
            try:
                runtime.reload_bundle(m1_jws, p1_jws)
                raise AssertionError("rollback must fail closed")
            except KestDeniedError as exc:
                assert exc.code == DenialCode.BUNDLE_ROLLBACK_DETECTED

            # 4b. Prove the previously shadow-allowed COI conflict is now hard-denied in enforce mode
            enforce_sess = runtime.new_session("sess-enforce-001")
            async with runtime.guard(enforce_sess, "read_client_a_memo", {"doc": "a"}):
                pass
            now[0] += 1
            try:
                async with runtime.guard(enforce_sess, "read_client_b_memo", {"doc": "b"}):
                    raise AssertionError("conflicting COI read must deny in enforce mode")
            except KestDeniedError as exc:
                assert exc.code == DenialCode.CHINESE_WALL_CONFLICT

            # 5. Emergency revocation bump clears grace-window previous bundle immediately
            m3_jws, p3_jws = _sign_manifest_and_policy(
                base_manifest=base_manifest,
                policy_cedar=policy_cedar,
                bundle_epoch=3,
                revocation_epoch=2,
                enforcement_mode="enforce",
                shadow_expires_at=None,
                manifest_priv=manifest_priv,
                policy_priv=policy_priv,
                workload_pub_jwk=workload_jwk,
                not_after=not_after,
            )
            runtime.reload_bundle(m3_jws, p3_jws)
            assert runtime.ring.current.revocation_epoch == 2
            assert runtime.ring.previous is None
        finally:
            await store.close()

        # 6. Verify ledger integrity and inspect both shadow and enforced sessions offline
        verify_report, verify_exit = verify_ledger_files(
            ledger_path=db_path,
            trust_bundle_path=trust_bundle_path,
        )
        assert verify_exit == 0
        assert verify_report["merkle_verified"] is True

        explain_shadow, shadow_exit = explain_session(
            ledger_path=db_path,
            session_id="sess-rollout-001",
            trust_bundle_path=trust_bundle_path,
        )
        assert shadow_exit == 0
        assert explain_shadow["causal_summary"]["denial_code"] == "SHADOW_WINDOW_EXPIRED"

        explain_enforce, enforce_exit = explain_session(
            ledger_path=db_path,
            session_id="sess-enforce-001",
            trust_bundle_path=trust_bundle_path,
        )
        assert enforce_exit == 0
        assert explain_enforce["causal_summary"]["denial_code"] == "CHINESE_WALL_CONFLICT"

    print("Shadow-to-enforce rollout example passed cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
