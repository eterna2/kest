use std::collections::BTreeMap;
use std::time::Instant;

use kest_kernel::{
    AgentCharter, CompiledBundle, EnforcementMode, JWS_TYP_MANIFEST, JWS_TYP_POLICY, JwsAlg,
    KernelDecision, KernelEvent, Manifest, PolicyPayload, RawProofs, ScopeLimitRecord,
    SessionSnapshot, SignerKey, ToolSpec, TrustBundle, ZoneMode, canonical_cedar_schema_sha256,
    canonicalize_jcs, generate_keypair, sha256_hex, sign_jws_jcs,
};
use serde_json::json;

#[test]
fn latency_slo_under_1ms_p99() {
    let not_after = 1_800_000_000;
    let now = 1_700_000_000;
    let (m_priv, m_jwk_s) = generate_keypair(JwsAlg::EdDSA).expect("m key");
    let (p_priv, p_jwk_s) = generate_keypair(JwsAlg::EdDSA).expect("p key");
    let (_l_priv, l_jwk_s) = generate_keypair(JwsAlg::EdDSA).expect("l key");

    let tb = TrustBundle {
        schema_version: "2.0".into(),
        bundle_id: "slo-bundle".into(),
        manifest_signers: vec![SignerKey {
            kid: "m1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&m_jwk_s).expect("jwk"),
            not_after,
            issuer_id: None,
        }],
        policy_signers: vec![SignerKey {
            kid: "p1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&p_jwk_s).expect("jwk"),
            not_after,
            issuer_id: None,
        }],
        approval_signers: vec![],
        ledger_verifiers: vec![],
    };

    let mut tools = BTreeMap::new();
    tools.insert(
        "read_email".into(),
        ToolSpec {
            sensitivity: "public".into(),
            adds_taints: vec!["untrusted_input".into()],
            egress_class: "none".into(),
            mutation_class: "none".into(),
            allow_private_egress: false,
            max_response_bytes: None,
            remote_aud: None,
            zone_mode: ZoneMode::None,
        },
    );

    let mut quarantine_schemas = BTreeMap::new();
    quarantine_schemas.insert(
        "summary_v1".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["ok"],
            "properties": { "ok": { "type": "boolean" } }
        }),
    );

    let mut agents = BTreeMap::new();
    agents.insert(
        "lead".into(),
        AgentCharter {
            identities: vec![SignerKey {
                kid: "lead-k1".into(),
                alg: JwsAlg::EdDSA,
                jwk: serde_json::from_str(&l_jwk_s).expect("jwk"),
                not_after,
                issuer_id: None,
            }],
            enforcement_mode: EnforcementMode::Enforce,
            shadow_expires_at: None,
            store_mode: None,
            allowed_tools: vec!["read_email".into()],
            allowed_zones: vec![],
            allowed_egress_classes: vec!["none".into()],
            allowed_mutation_classes: vec!["none".into()],
            allowed_quarantine_schemas: vec!["summary_v1".into()],
            require_quarantined_return: false,
            allow_ephemeral_children: false,
            max_depth: 1,
            max_quarantined_returns_per_session: 8,
            max_quarantined_return_bytes: 1024,
        },
    );
    agents.insert(
        "worker".into(),
        AgentCharter {
            identities: vec![SignerKey {
                kid: "w-k1".into(),
                alg: JwsAlg::EdDSA,
                jwk: serde_json::from_str(&l_jwk_s).expect("jwk"),
                not_after,
                issuer_id: None,
            }],
            enforcement_mode: EnforcementMode::Enforce,
            shadow_expires_at: None,
            store_mode: None,
            allowed_tools: vec!["read_email".into()],
            allowed_zones: vec![],
            allowed_egress_classes: vec!["none".into()],
            allowed_mutation_classes: vec!["none".into()],
            allowed_quarantine_schemas: vec![],
            require_quarantined_return: false,
            allow_ephemeral_children: false,
            max_depth: 0,
            max_quarantined_returns_per_session: 1,
            max_quarantined_return_bytes: 256,
        },
    );

    let manifest = Manifest {
        schema_uri: None,
        schema_version: "2.0".into(),
        bundle_epoch: 1,
        revocation_epoch: 1,
        exp: 1_750_000_000,
        coi_groups: BTreeMap::new(),
        quarantine_schemas,
        tool_registry: tools,
        agents,
    };
    let manifest_json = serde_json::to_string(&manifest).expect("json");
    let manifest_digest = sha256_hex(&canonicalize_jcs(&manifest_json).expect("jcs"));
    let manifest_jws = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m1",
        JwsAlg::EdDSA,
        &m_priv,
        &manifest_json,
    )
    .expect("sign");

    let policy = PolicyPayload {
        schema_version: "2.0".into(),
        bundle_epoch: 1,
        revocation_epoch: 1,
        exp: 1_750_000_000,
        cedar_schema_sha256: canonical_cedar_schema_sha256(),
        cedar_policies: r#"
permit(principal, action == Kest::Action::"ToolCall", resource);
permit(principal, action == Kest::Action::"HandoffOut", resource);
"#
        .into(),
    };
    let policy_jws = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p1",
        JwsAlg::EdDSA,
        &p_priv,
        &serde_json::to_string(&policy).expect("pjson"),
    )
    .expect("psign");

    let bundle = CompiledBundle::from_bundles(
        &serde_json::to_string(&tb).expect("tb"),
        &manifest_jws,
        &policy_jws,
        now,
    )
    .expect("compiled");

    let mut scope_parents = BTreeMap::new();
    scope_parents.insert("root".into(), None);
    scope_parents.insert("child".into(), Some("root".into()));

    let mut scope_limits = BTreeMap::new();
    scope_limits.insert(
        "root".into(),
        ScopeLimitRecord {
            agent_id: "lead".into(),
            effective_limits: kest_kernel::manifest::charter_to_effective_limits(
                "lead",
                &manifest.agents["lead"],
                &manifest_digest,
            ),
            remaining_depth: 1,
        },
    );
    scope_limits.insert(
        "child".into(),
        ScopeLimitRecord {
            agent_id: "worker".into(),
            effective_limits: kest_kernel::manifest::charter_to_effective_limits(
                "worker",
                &manifest.agents["worker"],
                &manifest_digest,
            ),
            remaining_depth: 0,
        },
    );

    let snap = SessionSnapshot {
        local_agent_id: "lead".into(),
        session_id: "slo-sess".into(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"genesis"),
        state_version: 1,
        pinned_manifest_digest: manifest_digest,
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 1,
        is_locked: false,
        scope_taints: BTreeMap::new(),
        scope_parents,
        scope_limits,
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    };

    let events = [
        KernelEvent::ToolCall {
            entry_id: "e1".into(),
            scope_id: "root".into(),
            tool_id: "read_email".into(),
            args_json: json!({"id": 1}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        KernelEvent::HandoffOut {
            entry_id: "e2".into(),
            issuer_agent_id: "lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "c2".into(),
            subject_agent_id: Some("worker".into()),
            ephemeral_bounds: None,
            ttl_seconds: 300,
        },
        KernelEvent::ResultReturn {
            entry_id: "e3".into(),
            parent_scope_id: "root".into(),
            child_scope_id: "child".into(),
            quarantine_schema_id: Some("summary_v1".into()),
            payload_json: Some(json!({"ok": true})),
        },
    ];
    let proofs = RawProofs::default();

    // Warmup
    for i in 0..50 {
        let eff = bundle.evaluate(now, &snap, &events[i % events.len()], &proofs);
        assert_eq!(eff.decision, KernelDecision::Allow);
    }

    let mut samples_ns = Vec::with_capacity(1_000);
    for i in 0..1_000 {
        let ev = &events[i % events.len()];
        let t0 = Instant::now();
        let eff = bundle.evaluate(now, &snap, ev, &proofs);
        let dt = t0.elapsed().as_nanos();
        assert_eq!(eff.decision, KernelDecision::Allow);
        samples_ns.push(dt);
    }
    samples_ns.sort_unstable();
    let p99_ns = samples_ns[(samples_ns.len() * 99) / 100];
    assert!(
        p99_ns < 1_000_000,
        "p99 latency {} ns exceeded 1,000,000 ns (1.0 ms)",
        p99_ns
    );
}
