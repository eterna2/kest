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
    KestSession,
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

@id("org:allow-clean-egress")
permit(principal, action == Kest::Action::"ToolCall", resource)
when { resource.egress_class != "none" && !context.session.taints.contains("untrusted_input") };

@id("org:allow-handoff")
permit(principal, action == Kest::Action::"HandoffOut", resource)
when { context.remaining_depth > 0 };
""".strip()


def _build_signed_bundle(now: int) -> tuple[str, str, str, str, str]:
    not_after = now + 365 * 86_400
    w_priv, w_pub = kest_kernel.generate_keypair("EdDSA")
    m_priv, m_pub = kest_kernel.generate_keypair("EdDSA")
    p_priv, p_pub = kest_kernel.generate_keypair("EdDSA")
    _a_priv, a_pub = kest_kernel.generate_keypair("EdDSA")
    l_priv, l_pub = kest_kernel.generate_keypair("EdDSA")

    ident = [
        {"kid": WORKLOAD_DEV_KID, "alg": "EdDSA", "jwk": json.loads(w_pub), "not_after": not_after}
    ]
    trust = {
        "schema_version": "2.0",
        "bundle_id": "quarantined-subagent-return",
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
        "quarantine_schemas": {
            "research_summary_v1": {
                "type": "object",
                "additionalProperties": False,
                "required": ["topic", "sentiment", "source_count"],
                "properties": {
                    "topic": {"type": "string", "enum": ["MCP_SECURITY", "MACRO", "GENERAL"]},
                    "sentiment": {"type": "string", "enum": ["NEGATIVE", "NEUTRAL", "POSITIVE"]},
                    "source_count": {"type": "integer", "minimum": 0, "maximum": 50},
                },
            }
        },
        "tool_registry": {
            "web_search": {
                "sensitivity": "public",
                "adds_taints": ["untrusted_input"],
                "egress_class": "none",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
            "send_email": {
                "sensitivity": "public",
                "adds_taints": [],
                "egress_class": "explicit_egress",
                "mutation_class": "none",
                "zone_mode": {"kind": "none"},
            },
        },
        "agents": {
            "orchestrator": {
                "identities": ident,
                "enforcement_mode": "enforce",
                "shadow_expires_at": None,
                "allowed_tools": ["web_search", "send_email"],
                "allowed_zones": [],
                "allowed_egress_classes": ["none", "explicit_egress"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": ["research_summary_v1"],
                "require_quarantined_return": True,
                "allow_ephemeral_children": False,
                "max_depth": 1,
                "max_quarantined_returns_per_session": 8,
                "max_quarantined_return_bytes": 4096,
            },
            "researcher": {
                "identities": ident,
                "enforcement_mode": "enforce",
                "shadow_expires_at": None,
                "allowed_tools": ["web_search"],
                "allowed_zones": [],
                "allowed_egress_classes": ["none"],
                "allowed_mutation_classes": ["none"],
                "allowed_quarantine_schemas": ["research_summary_v1"],
                "require_quarantined_return": False,
                "allow_ephemeral_children": False,
                "max_depth": 0,
            },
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
        store = SqliteCoalescedStore(Path(tmp) / "quarantine.db", synchronous="FULL")
        await store.initialize()
        try:
            coordinator = CoalescedCommitCoordinator(store)
            w_signer = SignerConfig(kid=WORKLOAD_DEV_KID, alg="EdDSA", private_pkcs8_pem=w_priv)
            l_signer = SignerConfig(
                kid=LEDGER_DEV_KID,
                alg="EdDSA",
                private_pkcs8_pem=l_priv,
                issuer_id=LEDGER_DEV_ISSUER_ID,
            )
            orch = KestRuntime.from_bundle(
                trust_json,
                manifest_jws,
                policy_jws,
                agent_id="orchestrator",
                workload_signer=w_signer,
                ledger_signer=l_signer,
                coordinator=coordinator,
                clock=lambda: now,
            )
            researcher = KestRuntime.from_bundle(
                trust_json,
                manifest_jws,
                policy_jws,
                agent_id="researcher",
                workload_signer=w_signer,
                ledger_signer=l_signer,
                coordinator=coordinator,
                clock=lambda: now,
                bind_store_identity=False,
            )
            parent = orch.new_session("sess-quarantine-001")

            async def spawn_tainted_child(scope_id: str) -> KestSession:
                lineage = await orch.handoff_out(
                    parent, child_scope_id=scope_id, subject_agent_id="researcher"
                )
                req_sha = kest_kernel.compute_mcp_request_sha256(
                    "tools/call", "web_search", f'{{"scope":"{scope_id}"}}'
                )
                assert orch.identity_verifier is not None
                pop = await orch.identity_verifier.sign_pop(
                    "orchestrator", "researcher", orch.ring.current.manifest_digest, req_sha, now
                )
                child = await researcher.handoff_in(
                    target_aud="researcher",
                    request_sha256=req_sha,
                    lineage_jws=lineage,
                    pop_jws=pop,
                )
                async with researcher.guard(child, "web_search", {"scope": scope_id}):
                    pass
                return child

            # 1. DENIED: unvalidated raw upward return from a tainted child fails closed
            raw_child = await spawn_tainted_child("child-raw")
            raw_code: DenialCode | None = None
            try:
                await researcher.result_return(
                    raw_child, parent_scope_id="root", quarantine_schema_id=None, payload=None
                )
                raise AssertionError("Raw upward return should be denied")
            except KestDeniedError as exc:
                raw_code = exc.code
            assert raw_code is DenialCode.UPWARD_TAINT_REJECTED

            # 2. ALLOWED: strict enum-constrained JSON passes quarantine and keeps root untainted
            safe_child = await spawn_tainted_child("child-safe")
            await researcher.result_return(
                safe_child,
                parent_scope_id="root",
                quarantine_schema_id="research_summary_v1",
                payload={"topic": "MCP_SECURITY", "sentiment": "POSITIVE", "source_count": 3},
            )
            async with orch.guard(parent, "send_email", {"to": "team@corp.test"}):
                pass
        finally:
            await store.close()

    print("Quarantined subagent return snippet passed cleanly.")


if __name__ == "__main__":
    asyncio.run(main())
