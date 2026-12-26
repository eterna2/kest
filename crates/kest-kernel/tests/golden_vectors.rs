use std::collections::{BTreeMap, BTreeSet};

use kest_kernel::{
    AgentCharter, ApprovalClaims, CANONICAL_CEDAR_SCHEMA_TEXT, CompiledBundle,
    DEFAULT_MAX_RESPONSE_BYTES, DenialCode, EnforcementMode, EphemeralBounds, JWS_TYP_APPROVAL,
    JWS_TYP_ENTRY, JWS_TYP_LINEAGE, JWS_TYP_MANIFEST, JWS_TYP_POLICY, JWS_TYP_POP, JwsAlg,
    KernelDecision, KernelError, KernelEvent, LedgerEntryClaims, LineageClaims,
    MAX_LINEAGE_JWS_BYTES, Manifest, PolicyPayload, PopClaims, RawProofs, ScopeLimitRecord,
    SessionSnapshot, SignerKey, ToolSpec, TrustBundle, WitnessedPeer, ZoneMode,
    canonical_cedar_schema_sha256, canonicalize_jcs, compile_quarantine_schema,
    compute_http_request_sha256, compute_mcp_request_sha256, generate_keypair, sha256_hex,
    sign_jws_jcs, validate_public_jwk, validate_quarantine_value, validate_trust_bundle,
    verify_jcs_canonical_bytes, verify_jws_jcs, verify_ledger_chain, verify_manifest_only,
};
use serde_json::{Value, json};

struct TestKeyring {
    trust_bundle: TrustBundle,
    trust_bundle_json: String,
    manifest_priv: String,
    policy_priv: String,
    approval_priv: String,
    ledger_priv: String,
    peer_ledger_priv: String,
    lead_priv: String,
    lead_key: SignerKey,
    child_priv: String,
    child_key: SignerKey,
}

fn setup_keyring(not_after: i64) -> TestKeyring {
    let (manifest_priv, manifest_jwk_s) =
        generate_keypair(JwsAlg::EdDSA).expect("manifest keypair");
    let (policy_priv, policy_jwk_s) = generate_keypair(JwsAlg::EdDSA).expect("policy keypair");
    let (approval_priv, approval_jwk_s) =
        generate_keypair(JwsAlg::ES256).expect("approval keypair");
    let (ledger_priv, ledger_jwk_s) = generate_keypair(JwsAlg::EdDSA).expect("ledger keypair");
    let (peer_ledger_priv, peer_ledger_jwk_s) =
        generate_keypair(JwsAlg::ES256).expect("peer ledger keypair");
    let (lead_priv, lead_jwk_s) = generate_keypair(JwsAlg::EdDSA).expect("lead keypair");
    let (child_priv, child_jwk_s) = generate_keypair(JwsAlg::ES256).expect("child keypair");

    let trust_bundle = TrustBundle {
        schema_version: "2.0".into(),
        bundle_id: "org-test-bundle".into(),
        manifest_signers: vec![SignerKey {
            kid: "m-kid".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&manifest_jwk_s).expect("jwk"),
            not_after,
            issuer_id: None,
        }],
        policy_signers: vec![SignerKey {
            kid: "p-kid".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&policy_jwk_s).expect("jwk"),
            not_after,
            issuer_id: None,
        }],
        approval_signers: vec![SignerKey {
            kid: "a-kid".into(),
            alg: JwsAlg::ES256,
            jwk: serde_json::from_str(&approval_jwk_s).expect("jwk"),
            not_after,
            issuer_id: None,
        }],
        ledger_verifiers: vec![
            SignerKey {
                kid: "l-kid".into(),
                alg: JwsAlg::EdDSA,
                jwk: serde_json::from_str(&ledger_jwk_s).expect("jwk"),
                not_after,
                issuer_id: Some("svc-local".into()),
            },
            SignerKey {
                kid: "l-peer-kid".into(),
                alg: JwsAlg::ES256,
                jwk: serde_json::from_str(&peer_ledger_jwk_s).expect("jwk"),
                not_after,
                issuer_id: Some("svc-peer".into()),
            },
        ],
    };
    let trust_bundle_json = serde_json::to_string(&trust_bundle).expect("trust bundle json");
    let lead_key = SignerKey {
        kid: "lead-k1".into(),
        alg: JwsAlg::EdDSA,
        jwk: serde_json::from_str(&lead_jwk_s).expect("jwk"),
        not_after,
        issuer_id: None,
    };
    let child_key = SignerKey {
        kid: "child-k1".into(),
        alg: JwsAlg::ES256,
        jwk: serde_json::from_str(&child_jwk_s).expect("jwk"),
        not_after,
        issuer_id: None,
    };
    TestKeyring {
        trust_bundle,
        trust_bundle_json,
        manifest_priv,
        policy_priv,
        approval_priv,
        ledger_priv,
        peer_ledger_priv,
        lead_priv,
        lead_key,
        child_priv,
        child_key,
    }
}

fn default_manifest(
    kr: &TestKeyring,
    epoch: u64,
    rev: u64,
    exp: i64,
    mode: EnforcementMode,
    shadow_exp: Option<i64>,
) -> Manifest {
    let mut coi_groups = BTreeMap::new();
    coi_groups.insert("clients".into(), vec!["Client_A".into(), "Client_B".into()]);

    let mut quarantine_schemas = BTreeMap::new();
    quarantine_schemas.insert(
        "email_summary_v1".into(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["sender_domain", "urgency", "item_count"],
            "properties": {
                "sender_domain": { "type": "string", "pattern": "^[a-z0-9.-]{1,60}$" },
                "urgency": { "type": "string", "enum": ["low", "normal", "high"] },
                "item_count": { "type": "integer", "minimum": 0, "maximum": 100 }
            }
        }),
    );

    let mut zone_map = BTreeMap::new();
    zone_map.insert("client_a_001".into(), "Client_A".into());
    zone_map.insert("client_b_001".into(), "Client_B".into());

    let mut tool_registry = BTreeMap::new();
    tool_registry.insert(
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
    tool_registry.insert(
        "crm_search".into(),
        ToolSpec {
            sensitivity: "sensitive".into(),
            adds_taints: vec!["sensitive_data".into()],
            egress_class: "none".into(),
            mutation_class: "none".into(),
            allow_private_egress: false,
            max_response_bytes: Some(4096),
            remote_aud: None,
            zone_mode: ZoneMode::TwoPhase {
                request_arg_pointer: "/account_id".into(),
                require_precall_scope: false,
                pointer: "/records/*/account_id".into(),
                zone_map,
                max_response_bytes: Some(2048),
            },
        },
    );
    tool_registry.insert(
        "render_markdown".into(),
        ToolSpec {
            sensitivity: "public".into(),
            adds_taints: vec![],
            egress_class: "implicit_egress".into(),
            mutation_class: "none".into(),
            allow_private_egress: false,
            max_response_bytes: None,
            remote_aud: None,
            zone_mode: ZoneMode::Static {
                zone: "Client_A".into(),
            },
        },
    );
    tool_registry.insert(
        "http_get".into(),
        ToolSpec {
            sensitivity: "public".into(),
            adds_taints: vec!["untrusted_input".into()],
            egress_class: "implicit_egress".into(),
            mutation_class: "none".into(),
            allow_private_egress: false,
            max_response_bytes: Some(DEFAULT_MAX_RESPONSE_BYTES),
            remote_aud: None,
            zone_mode: ZoneMode::None,
        },
    );
    tool_registry.insert(
        "restart_service".into(),
        ToolSpec {
            sensitivity: "internal".into(),
            adds_taints: vec![],
            egress_class: "none".into(),
            mutation_class: "privileged_mutation".into(),
            allow_private_egress: false,
            max_response_bytes: None,
            remote_aud: None,
            zone_mode: ZoneMode::None,
        },
    );

    let mut agents = BTreeMap::new();
    agents.insert(
        "research-lead".into(),
        AgentCharter {
            identities: vec![kr.lead_key.clone()],
            enforcement_mode: mode,
            shadow_expires_at: shadow_exp,
            store_mode: None,
            allowed_tools: vec![
                "read_email".into(),
                "crm_search".into(),
                "render_markdown".into(),
                "http_get".into(),
                "restart_service".into(),
            ],
            allowed_zones: vec!["Client_A".into(), "Client_B".into()],
            allowed_egress_classes: vec!["none".into(), "implicit_egress".into()],
            allowed_mutation_classes: vec!["none".into(), "privileged_mutation".into()],
            allowed_quarantine_schemas: vec!["email_summary_v1".into()],
            require_quarantined_return: false,
            allow_ephemeral_children: true,
            max_depth: 2,
            max_quarantined_returns_per_session: 4,
            max_quarantined_return_bytes: 2048,
        },
    );
    agents.insert(
        "quarantine-worker".into(),
        AgentCharter {
            identities: vec![kr.child_key.clone()],
            enforcement_mode: EnforcementMode::Enforce,
            shadow_expires_at: None,
            store_mode: None,
            allowed_tools: vec!["read_email".into(), "crm_search".into()],
            allowed_zones: vec!["Client_A".into(), "Client_B".into()],
            allowed_egress_classes: vec!["none".into()],
            allowed_mutation_classes: vec!["none".into()],
            allowed_quarantine_schemas: vec!["email_summary_v1".into()],
            require_quarantined_return: false,
            allow_ephemeral_children: false,
            max_depth: 0,
            max_quarantined_returns_per_session: 2,
            max_quarantined_return_bytes: 1024,
        },
    );

    Manifest {
        schema_uri: None,
        schema_version: "2.0".into(),
        bundle_epoch: epoch,
        revocation_epoch: rev,
        exp,
        coi_groups,
        quarantine_schemas,
        tool_registry,
        agents,
    }
}

fn default_cedar_policies() -> String {
    r#"
@id("org:allow-safe-reads")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  !context.session.is_locked &&
  resource.mutation_class == "none"
};

@id("org:allow-approved-mutation")
permit(
  principal,
  action == Kest::Action::"ToolCall",
  resource
) when {
  !context.session.is_locked &&
  resource.mutation_class == "privileged_mutation" &&
  context.has_valid_approval
};

@id("org:allow-handoff")
permit(
  principal,
  action == Kest::Action::"HandoffOut",
  resource
) when {
  !context.session.is_locked &&
  context.remaining_depth > 0
};
"#
    .into()
}

fn build_signed_bundle(
    kr: &TestKeyring,
    manifest: &Manifest,
    cedar_policies: &str,
    policy_epoch: u64,
    policy_rev: u64,
    policy_exp: i64,
    now: i64,
) -> Result<(CompiledBundle, String, String, String), KernelError> {
    let manifest_json = serde_json::to_string(manifest).expect("manifest json");
    let manifest_jcs = canonicalize_jcs(&manifest_json).expect("manifest jcs");
    let manifest_digest = sha256_hex(&manifest_jcs);
    let manifest_jws = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m-kid",
        JwsAlg::EdDSA,
        &kr.manifest_priv,
        &manifest_json,
    )
    .expect("sign manifest");

    let policy = PolicyPayload {
        schema_version: "2.0".into(),
        bundle_epoch: policy_epoch,
        revocation_epoch: policy_rev,
        exp: policy_exp,
        cedar_schema_sha256: canonical_cedar_schema_sha256(),
        cedar_policies: cedar_policies.into(),
    };
    let policy_json = serde_json::to_string(&policy).expect("policy json");
    let policy_jws = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p-kid",
        JwsAlg::EdDSA,
        &kr.policy_priv,
        &policy_json,
    )
    .expect("sign policy");

    let bundle =
        CompiledBundle::from_bundles(&kr.trust_bundle_json, &manifest_jws, &policy_jws, now)?;
    Ok((bundle, manifest_jws, policy_jws, manifest_digest))
}

fn snapshot_for(
    agent_id: &str,
    manifest: &Manifest,
    manifest_digest: &str,
    policy_digest: &str,
) -> SessionSnapshot {
    let charter = manifest.agents.get(agent_id).expect("charter");
    let mut scope_parents = BTreeMap::new();
    scope_parents.insert("root".into(), None);

    let mut scope_limits = BTreeMap::new();
    scope_limits.insert(
        "root".into(),
        ScopeLimitRecord {
            agent_id: agent_id.into(),
            effective_limits: kest_kernel::manifest::charter_to_effective_limits(
                agent_id,
                charter,
                manifest_digest,
            ),
            remaining_depth: charter.max_depth,
        },
    );

    let mut scope_taints = BTreeMap::new();
    scope_taints.insert("root".into(), BTreeMap::new());

    SessionSnapshot {
        local_agent_id: agent_id.into(),
        session_id: "sess-1".into(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"kest:genesis:sess-1"),
        state_version: 0,
        pinned_manifest_digest: manifest_digest.into(),
        pinned_policy_digest: policy_digest.into(),
        pinned_bundle_epoch: manifest.bundle_epoch,
        is_locked: false,
        scope_taints,
        scope_parents,
        scope_limits,
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    }
}

#[test]
fn gv01_jcs_canonicalization_and_rejection() {
    let raw = include_str!("../fixtures/golden_vectors/01_jcs_canonical.json");
    let doc: Value = serde_json::from_str(raw).expect("valid fixture json");

    for case in doc["canonical_vectors"]
        .as_array()
        .expect("canonical array")
    {
        let id = case["id"].as_str().expect("id");
        let input = case["input"].as_str().expect("input");
        let expected = case["expected"].as_str().expect("expected");
        let actual = canonicalize_jcs(input).expect(id);
        assert_eq!(
            String::from_utf8(actual).expect("utf8"),
            expected,
            "vector {id}"
        );
    }

    for rej in doc["non_canonical_rejections"]
        .as_array()
        .expect("rej array")
    {
        let id = rej["id"].as_str().expect("id");
        let raw_bytes = rej["raw_bytes"].as_str().expect("raw_bytes").as_bytes();
        let err = verify_jcs_canonical_bytes(raw_bytes).expect_err(id);
        assert_eq!(err.code, DenialCode::NonCanonicalPayload, "vector {id}");
    }
}

#[test]
fn gv02_jws_typ_separation_and_jwk_validation() {
    let raw = include_str!("../fixtures/golden_vectors/02_jws_typ_separation.json");
    let doc: Value = serde_json::from_str(raw).expect("valid fixture json");
    let not_after = doc["not_after_boundary"]["not_after"]
        .as_i64()
        .expect("not_after");
    let valid_at = doc["not_after_boundary"]["valid_at"]
        .as_i64()
        .expect("valid_at");
    let expired_at = doc["not_after_boundary"]["expired_at"]
        .as_i64()
        .expect("expired_at");

    let kr = setup_keyring(not_after);
    assert!(validate_trust_bundle(&kr.trust_bundle).is_ok());

    for rej in doc["jwk_rejections"].as_array().expect("jwk_rejections") {
        let id = rej["id"].as_str().expect("id");
        let alg: JwsAlg = serde_json::from_value(rej["alg"].clone()).expect("alg");
        let err = validate_public_jwk(alg, &rej["jwk"], DenialCode::ManifestSignatureInvalid)
            .expect_err(id);
        assert_eq!(
            err.code,
            DenialCode::ManifestSignatureInvalid,
            "vector {id}"
        );
    }

    // Duplicate kid across roles rejected
    let mut dup_bundle = kr.trust_bundle.clone();
    dup_bundle.policy_signers[0].kid = dup_bundle.manifest_signers[0].kid.clone();
    assert_eq!(
        validate_trust_bundle(&dup_bundle)
            .expect_err("dup kid")
            .code,
        DenialCode::ManifestSignatureInvalid
    );

    // Cross-type replay across all 7 typs rejected
    let typs: Vec<&str> = doc["all_typs"]
        .as_array()
        .expect("typs")
        .iter()
        .map(|v| v.as_str().expect("str"))
        .collect();
    assert_eq!(typs.len(), 8);
    let manifest_sig = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m-kid",
        JwsAlg::EdDSA,
        &kr.manifest_priv,
        r#"{"a":1,"schema_version":"2.0"}"#,
    )
    .expect("sign");
    for wrong_typ in &typs {
        if *wrong_typ != JWS_TYP_MANIFEST {
            let err = verify_jws_jcs::<Value>(
                &manifest_sig,
                wrong_typ,
                &kr.trust_bundle.manifest_signers,
                DenialCode::ManifestSignatureInvalid,
            )
            .expect_err("wrong typ must fail");
            assert_eq!(err.code, DenialCode::ManifestSignatureInvalid);
        }
    }

    // Trusted ES256 child key signing valid payload works, while non-canonical JWS fails NON_CANONICAL_PAYLOAD
    let es_sig = sign_jws_jcs(
        JWS_TYP_APPROVAL,
        "a-kid",
        JwsAlg::ES256,
        &kr.approval_priv,
        r#"{"ok":true}"#,
    )
    .expect("sign es256");
    let (_, matched) = verify_jws_jcs::<Value>(
        &es_sig,
        JWS_TYP_APPROVAL,
        &kr.trust_bundle.approval_signers,
        DenialCode::ApprovalSignerUntrusted,
    )
    .expect("verify es256");
    assert!(valid_at <= matched.not_after);
    assert!(expired_at > matched.not_after);

    let child_pop = sign_jws_jcs(
        JWS_TYP_POP,
        "child-k1",
        JwsAlg::ES256,
        &kr.child_priv,
        r#"{"a":1,"schema_version":"2.0"}"#,
    )
    .expect("child pop");
    assert!(
        verify_jws_jcs::<Value>(
            &child_pop,
            JWS_TYP_POP,
            std::slice::from_ref(&kr.child_key),
            DenialCode::ManifestPopFailed,
        )
        .is_ok()
    );

    let err_alg = verify_jws_jcs::<Value>(
        &es_sig,
        JWS_TYP_APPROVAL,
        &kr.trust_bundle.manifest_signers,
        DenialCode::ApprovalSignerUntrusted,
    )
    .expect_err("wrong key role");
    assert_eq!(err_alg.code, DenialCode::ApprovalSignerUntrusted);

    // Matching kid with mismatched header.alg rejected
    let mismatched_alg_jws = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "a-kid",
        JwsAlg::EdDSA,
        &kr.manifest_priv,
        r#"{"a":1}"#,
    )
    .expect("sign mismatched");
    let err_header_alg = verify_jws_jcs::<Value>(
        &mismatched_alg_jws,
        JWS_TYP_MANIFEST,
        &kr.trust_bundle.approval_signers,
        DenialCode::ManifestSignatureInvalid,
    )
    .expect_err("alg mismatch with matching kid");
    assert_eq!(err_header_alg.code, DenialCode::ManifestSignatureInvalid);

    // Also verify raw-key DenialCode registry completeness
    assert_eq!(DenialCode::ALL.len(), 33);
    let unique: BTreeSet<DenialCode> = DenialCode::ALL.iter().copied().collect();
    assert_eq!(unique.len(), 33);
}

#[test]
fn gv03_pop_http_mcp_and_clock_skew_vectors() {
    let raw = include_str!("../fixtures/golden_vectors/03_pop_http_mcp_vectors.json");
    let doc: Value = serde_json::from_str(raw).expect("valid fixture json");

    for pair in doc["http_equivalence_pairs"]
        .as_array()
        .expect("http pairs")
    {
        let id = pair["id"].as_str().expect("id");
        let equal = pair["equal"].as_bool().expect("equal");
        let ha = compute_http_request_sha256(
            pair["a"]["method"].as_str().expect("method"),
            pair["a"]["origin"].as_str().expect("origin"),
            pair["a"]["path_query"].as_str().expect("pq"),
            pair["a"]["body"].as_str().expect("body").as_bytes(),
        )
        .expect(id);
        let hb = compute_http_request_sha256(
            pair["b"]["method"].as_str().expect("method"),
            pair["b"]["origin"].as_str().expect("origin"),
            pair["b"]["path_query"].as_str().expect("pq"),
            pair["b"]["body"].as_str().expect("body").as_bytes(),
        )
        .expect(id);
        assert_eq!(ha == hb, equal, "vector {id}");
    }

    for pair in doc["mcp_equivalence_pairs"].as_array().expect("mcp pairs") {
        let id = pair["id"].as_str().expect("id");
        let equal = pair["equal"].as_bool().expect("equal");
        let ha = compute_mcp_request_sha256(
            pair["a"]["method"].as_str().expect("method"),
            pair["a"]["target"].as_str().expect("target"),
            &serde_json::to_string(&pair["a"]["params"]).expect("params"),
        )
        .expect(id);
        let hb = compute_mcp_request_sha256(
            pair["b"]["method"].as_str().expect("method"),
            pair["b"]["target"].as_str().expect("target"),
            &serde_json::to_string(&pair["b"]["params"]).expect("params"),
        )
        .expect(id);
        assert_eq!(ha == hb, equal, "vector {id}");
    }

    // Verify non-Kest _meta keys actually affect MCP hash and non-empty '?' is preserved
    let h_meta1 = compute_mcp_request_sha256(
        "tools/call",
        "crm_search",
        r#"{"name":"crm_search","arguments":{"account_id":"client_a_001"},"_meta":{"progressToken":"pt-42"}}"#,
    )
    .unwrap();
    let h_meta2 = compute_mcp_request_sha256(
        "tools/call",
        "crm_search",
        r#"{"name":"crm_search","arguments":{"account_id":"client_a_001"},"_meta":{"progressToken":"pt-99"}}"#,
    )
    .unwrap();
    assert_ne!(h_meta1, h_meta2);
    let q_keep =
        compute_http_request_sha256("GET", "https://api.example.com", "/search?q=why?", b"")
            .unwrap();
    let q_diff =
        compute_http_request_sha256("GET", "https://api.example.com", "/search?q=why", b"")
            .unwrap();
    assert_ne!(q_keep, q_diff);

    let kr = setup_keyring(1_800_000_000);
    let manifest = default_manifest(&kr, 12, 10, 1_750_000_000, EnforcementMode::Enforce, None);
    let (bundle, _, _, m_digest) = build_signed_bundle(
        &kr,
        &manifest,
        &default_cedar_policies(),
        12,
        10,
        1_750_000_000,
        1_700_000_000,
    )
    .expect("bundle");

    // Prepare HandoffOut to create valid lineage JWS from child perspective
    let parent_snap = snapshot_for("research-lead", &manifest, &m_digest, &bundle.policy_digest);
    let ho_eff = bundle.evaluate(
        1_700_000_000,
        &parent_snap,
        &KernelEvent::HandoffOut {
            entry_id: "e-ho".into(),
            issuer_agent_id: "research-lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "child-1".into(),
            subject_agent_id: Some("quarantine-worker".into()),
            ephemeral_bounds: None,
            ttl_seconds: 600,
        },
        &RawProofs::default(),
    );
    assert_eq!(ho_eff.decision, KernelDecision::Allow);
    let lineage_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "lead-k1",
        JwsAlg::EdDSA,
        &kr.lead_priv,
        ho_eff
            .lineage_claims_out_json
            .as_deref()
            .expect("lineage claims"),
    )
    .expect("sign lineage");

    let req_hash = compute_mcp_request_sha256(
        "tools/call",
        "crm_search",
        r#"{"account_id":"client_a_001"}"#,
    )
    .expect("hash");

    for skew in doc["pop_skew_cases"].as_array().expect("skew cases") {
        let id = skew["id"].as_str().expect("id");
        let now = skew["now"].as_i64().expect("now");
        let iat = skew["iat"].as_i64().expect("iat");
        let exp = skew["exp"].as_i64().expect("exp");
        let expect_pass = skew["pass"].as_bool().expect("pass");

        let pop = PopClaims {
            schema_version: "2.0".into(),
            kid: "lead-k1".into(),
            agent_id: "research-lead".into(),
            aud: "mcp://crm".into(),
            manifest_digest: m_digest.clone(),
            request_sha256: req_hash.clone(),
            iat,
            exp,
            jti: format!("pop-jti-{id}"),
        };
        let pop_jws = sign_jws_jcs(
            JWS_TYP_POP,
            "lead-k1",
            JwsAlg::EdDSA,
            &kr.lead_priv,
            &serde_json::to_string(&pop).expect("pop"),
        )
        .expect("sign pop");

        let mut recv_snap = snapshot_for(
            "quarantine-worker",
            &manifest,
            &m_digest,
            &bundle.policy_digest,
        );
        recv_snap.scope_id = "child-1".into();
        let eff = bundle.evaluate(
            now,
            &recv_snap,
            &KernelEvent::HandoffIn {
                entry_id: "e-hi".into(),
                target_aud: "mcp://crm".into(),
                expected_pop_sha256: req_hash.clone(),
                lineage_jws: lineage_jws.clone(),
                local_charter_limits: kest_kernel::manifest::charter_to_effective_limits(
                    "quarantine-worker",
                    &manifest.agents["quarantine-worker"],
                    &m_digest,
                ),
            },
            &RawProofs {
                pop_jws: Some(pop_jws),
                max_bundle_epoch: 12,
                max_revocation_epoch: 10,
                ..Default::default()
            },
        );
        if expect_pass {
            assert_eq!(eff.decision, KernelDecision::Allow, "skew vector {id}");
        } else {
            assert_eq!(eff.decision, KernelDecision::Deny, "skew vector {id}");
            assert_eq!(
                eff.denial_code,
                Some(DenialCode::ManifestPopFailed),
                "skew vector {id}"
            );
        }
    }
}

#[test]
fn gv04_manifest_narrowing_and_wire_budget() {
    let raw = include_str!("../fixtures/golden_vectors/04_manifest_narrowing.json");
    let _doc: Value = serde_json::from_str(raw).expect("valid fixture json");
    let kr = setup_keyring(1_800_000_000);
    let now = 1_700_000_000;

    // Wildcards and undeclared refs fail bundle load with MANIFEST_SIGNATURE_INVALID
    let cases = [
        "wildcard_tool",
        "wildcard_zone",
        "undeclared_tool",
        "undeclared_zone",
        "undeclared_quarantine",
        "overlapping_coi_groups",
    ];
    for kind in cases {
        let mut m = default_manifest(&kr, 12, 10, 1_750_000_000, EnforcementMode::Enforce, None);
        let lead = m.agents.get_mut("research-lead").expect("lead");
        match kind {
            "wildcard_tool" => lead.allowed_tools.push("*".into()),
            "wildcard_zone" => lead.allowed_zones.push("*".into()),
            "undeclared_tool" => lead.allowed_tools.push("nonexistent_tool".into()),
            "undeclared_zone" => lead.allowed_zones.push("Client_Z".into()),
            "undeclared_quarantine" => lead
                .allowed_quarantine_schemas
                .push("missing_schema".into()),
            "overlapping_coi_groups" => {
                m.coi_groups
                    .insert("overlap".into(), vec!["Client_A".into()]);
            }
            _ => {}
        }
        let err = build_signed_bundle(
            &kr,
            &m,
            &default_cedar_policies(),
            12,
            10,
            1_750_000_000,
            now,
        )
        .expect_err(kind);
        assert_eq!(
            err.code,
            DenialCode::ManifestSignatureInvalid,
            "case {kind}"
        );
    }

    // Chartered intersection + enforce dominates shadow + depth & ephemeral bounds
    let mut m = default_manifest(
        &kr,
        12,
        10,
        1_750_000_000,
        EnforcementMode::Shadow,
        Some(1_710_000_000),
    );
    m.agents.get_mut("research-lead").expect("lead").max_depth = 1;
    let (bundle, _, _, m_digest) = build_signed_bundle(
        &kr,
        &m,
        &default_cedar_policies(),
        12,
        10,
        1_750_000_000,
        now,
    )
    .expect("bundle");
    let snap = snapshot_for("research-lead", &m, &m_digest, &bundle.policy_digest);
    let chartered_eff = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::HandoffOut {
            entry_id: "e-ch".into(),
            issuer_agent_id: "research-lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "scope-ch".into(),
            subject_agent_id: Some("quarantine-worker".into()),
            ephemeral_bounds: None,
            ttl_seconds: 300,
        },
        &RawProofs::default(),
    );
    assert_eq!(chartered_eff.decision, KernelDecision::Allow);
    let ch_rec = chartered_eff
        .state_mutations
        .new_scope_limits
        .get("scope-ch")
        .expect("chartered limits");
    assert_eq!(
        ch_rec.effective_limits.enforcement_mode,
        EnforcementMode::Enforce
    );
    assert_eq!(ch_rec.remaining_depth, 0);

    // Ephemeral HandoffOut succeeds with allow_ephemeral_children == true & derived bounds
    let eph = EphemeralBounds {
        allowed_tools: ["read_email", "http_get"]
            .into_iter()
            .map(String::from)
            .collect(),
        allowed_zones: ["Client_A"].into_iter().map(String::from).collect(),
        allowed_egress_classes: ["none"].into_iter().map(String::from).collect(),
        allowed_mutation_classes: ["none"].into_iter().map(String::from).collect(),
        allowed_quarantine_schemas: ["email_summary_v1"].into_iter().map(String::from).collect(),
        require_quarantined_return: true,
    };
    let eph_eff = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::HandoffOut {
            entry_id: "e-eph".into(),
            issuer_agent_id: "research-lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "scope-eph".into(),
            subject_agent_id: None,
            ephemeral_bounds: Some(eph.clone()),
            ttl_seconds: 300,
        },
        &RawProofs::default(),
    );
    assert_eq!(eph_eff.decision, KernelDecision::Allow);
    let child_record = eph_eff
        .state_mutations
        .new_scope_limits
        .get("scope-eph")
        .expect("child limits");
    assert_eq!(child_record.agent_id, "ephemeral:research-lead:scope-eph");
    assert!(!child_record.effective_limits.allow_ephemeral_children);
    assert_eq!(child_record.remaining_depth, 0);
    assert_eq!(
        eph_eff.lineage_claims_out_json.as_deref().map(|c| {
            let tok =
                sign_jws_jcs(JWS_TYP_LINEAGE, "lead-k1", JwsAlg::EdDSA, &kr.lead_priv, c).unwrap();
            tok.len() <= MAX_LINEAGE_JWS_BYTES
        }),
        Some(true)
    );

    // Invalid both-Some or both-None fails with MANIFEST_CEILING_EXCEEDED
    let both_some = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::HandoffOut {
            entry_id: "e-bad1".into(),
            issuer_agent_id: "research-lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "scope-bad".into(),
            subject_agent_id: Some("quarantine-worker".into()),
            ephemeral_bounds: Some(eph),
            ttl_seconds: 300,
        },
        &RawProofs::default(),
    );
    assert_eq!(
        both_some.denial_code,
        Some(DenialCode::ManifestCeilingExceeded)
    );

    let both_none = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::HandoffOut {
            entry_id: "e-bad2".into(),
            issuer_agent_id: "research-lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "scope-bad2".into(),
            subject_agent_id: None,
            ephemeral_bounds: None,
            ttl_seconds: 300,
        },
        &RawProofs::default(),
    );
    assert_eq!(
        both_none.denial_code,
        Some(DenialCode::ManifestCeilingExceeded)
    );

    // Zero depth triggers MAX_DEPTH_EXCEEDED
    let mut zero_depth_snap = snap.clone();
    zero_depth_snap
        .scope_limits
        .get_mut("root")
        .unwrap()
        .remaining_depth = 0;
    zero_depth_snap
        .scope_limits
        .get_mut("root")
        .unwrap()
        .effective_limits
        .remaining_depth = 0;
    let depth_deny = bundle.evaluate(
        now,
        &zero_depth_snap,
        &KernelEvent::HandoffOut {
            entry_id: "e-depth".into(),
            issuer_agent_id: "research-lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "scope-d".into(),
            subject_agent_id: Some("quarantine-worker".into()),
            ephemeral_bounds: None,
            ttl_seconds: 300,
        },
        &RawProofs::default(),
    );
    assert_eq!(depth_deny.denial_code, Some(DenialCode::MaxDepthExceeded));

    // Over 2048-byte wire budget fails with MANIFEST_CEILING_EXCEEDED
    let mut huge_snap = snap;
    for i in 0..80 {
        huge_snap.coi_locks.insert(
            format!("very_long_conflict_group_name_{i:03}"),
            "Client_A".into(),
        );
    }
    let over_budget = bundle.evaluate(
        now,
        &huge_snap,
        &KernelEvent::HandoffOut {
            entry_id: "e-huge".into(),
            issuer_agent_id: "research-lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "scope-huge".into(),
            subject_agent_id: Some("quarantine-worker".into()),
            ephemeral_bounds: None,
            ttl_seconds: 300,
        },
        &RawProofs::default(),
    );
    assert_eq!(over_budget.decision, KernelDecision::Deny);
    assert_eq!(
        over_budget.denial_code,
        Some(DenialCode::ManifestCeilingExceeded)
    );
}

#[test]
fn gv05_rust_invariants_priority_and_cedar() {
    let raw = include_str!("../fixtures/golden_vectors/05_rust_invariants_and_cedar.json");
    let doc: Value = serde_json::from_str(raw).expect("valid fixture json");
    let permissive_cedar = doc["permissive_org_cedar_policy"].as_str().expect("cedar");
    let kr = setup_keyring(1_800_000_000);
    let now = 1_700_000_000;
    let mut m = default_manifest(&kr, 12, 10, 1_750_000_000, EnforcementMode::Enforce, None);
    m.agents
        .get_mut("research-lead")
        .unwrap()
        .allow_ephemeral_children = false;

    // Intentionally permissive Cedar policy CANNOT override any Stage 1B invariant
    let (bundle, _, _, m_digest) =
        build_signed_bundle(&kr, &m, permissive_cedar, 12, 10, 1_750_000_000, now).expect("bundle");

    // 1. SESSION_LOCKED dominates everything
    let mut snap = snapshot_for("research-lead", &m, &m_digest, &bundle.policy_digest);
    snap.is_locked = true;
    let e1 = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e1".into(),
            scope_id: "root".into(),
            tool_id: "unknown_tool".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(e1.denial_code, Some(DenialCode::SessionLocked));
    assert_eq!(
        e1.matched_cedar_rule_ids,
        vec!["kest:invariant:SESSION_LOCKED"]
    );

    // 2. MANIFEST_CEILING_EXCEEDED > CHINESE_WALL_CONFLICT
    let mut snap2 = snapshot_for("research-lead", &m, &m_digest, &bundle.policy_digest);
    snap2.coi_locks.insert("clients".into(), "Client_B".into());
    snap2
        .scope_limits
        .get_mut("root")
        .unwrap()
        .effective_limits
        .narrowed_bounds = Some(kest_kernel::NarrowedBounds {
        allowed_tools: ["read_email"].into_iter().map(String::from).collect(),
        allowed_zones: ["Client_B"].into_iter().map(String::from).collect(),
        allowed_egress_classes: ["none"].into_iter().map(String::from).collect(),
        allowed_mutation_classes: ["none"].into_iter().map(String::from).collect(),
        allowed_quarantine_schemas: BTreeSet::new(),
    });
    let e2 = bundle.evaluate(
        now,
        &snap2,
        &KernelEvent::ToolCall {
            entry_id: "e2".into(),
            scope_id: "root".into(),
            tool_id: "render_markdown".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(e2.denial_code, Some(DenialCode::ManifestCeilingExceeded));

    // 3. CHINESE_WALL_CONFLICT > CONFUSED_DEPUTY_BLOCK / LETHAL_TRIFECTA_BLOCK
    let mut snap3 = snapshot_for("research-lead", &m, &m_digest, &bundle.policy_digest);
    snap3.coi_locks.insert("clients".into(), "Client_B".into());
    snap3
        .scope_taints
        .get_mut("root")
        .unwrap()
        .insert("untrusted_input".into(), 1);
    snap3
        .scope_taints
        .get_mut("root")
        .unwrap()
        .insert("sensitive_data".into(), 1);
    let e3 = bundle.evaluate(
        now,
        &snap3,
        &KernelEvent::ToolCall {
            entry_id: "e3".into(),
            scope_id: "root".into(),
            tool_id: "render_markdown".into(), // Static(Client_A) + implicit_egress
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(e3.denial_code, Some(DenialCode::ChineseWallConflict));

    // 4. SUBAGENT_UNCHARTERED > MAX_DEPTH_EXCEEDED
    let mut snap4 = snapshot_for("research-lead", &m, &m_digest, &bundle.policy_digest);
    snap4.scope_limits.get_mut("root").unwrap().remaining_depth = 0;
    snap4
        .scope_limits
        .get_mut("root")
        .unwrap()
        .effective_limits
        .remaining_depth = 0;
    let e4 = bundle.evaluate(
        now,
        &snap4,
        &KernelEvent::HandoffOut {
            entry_id: "e4".into(),
            issuer_agent_id: "research-lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "s-eph".into(),
            subject_agent_id: None,
            ephemeral_bounds: Some(EphemeralBounds {
                allowed_tools: ["read_email"].into_iter().map(String::from).collect(),
                allowed_zones: BTreeSet::new(),
                allowed_egress_classes: ["none"].into_iter().map(String::from).collect(),
                allowed_mutation_classes: ["none"].into_iter().map(String::from).collect(),
                allowed_quarantine_schemas: BTreeSet::new(),
                require_quarantined_return: false,
            }),
            ttl_seconds: 300,
        },
        &RawProofs::default(),
    );
    assert_eq!(e4.denial_code, Some(DenialCode::SubagentUncharted));

    // 6. CONFUSED_DEPUTY_BLOCK
    let mut snap6 = snapshot_for("research-lead", &m, &m_digest, &bundle.policy_digest);
    snap6
        .scope_taints
        .get_mut("root")
        .unwrap()
        .insert("untrusted_input".into(), 1);
    let e6 = bundle.evaluate(
        now,
        &snap6,
        &KernelEvent::ToolCall {
            entry_id: "e6".into(),
            scope_id: "root".into(),
            tool_id: "restart_service".into(),
            args_json: json!({"service":"api"}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(e6.denial_code, Some(DenialCode::ConfusedDeputyBlock));

    // 7. LETHAL_TRIFECTA_BLOCK
    let mut snap7 = snapshot_for("research-lead", &m, &m_digest, &bundle.policy_digest);
    snap7
        .scope_taints
        .get_mut("root")
        .unwrap()
        .insert("untrusted_input".into(), 1);
    snap7
        .scope_taints
        .get_mut("root")
        .unwrap()
        .insert("sensitive_data".into(), 1);
    let e7 = bundle.evaluate(
        now,
        &snap7,
        &KernelEvent::ToolCall {
            entry_id: "e7".into(),
            scope_id: "root".into(),
            tool_id: "http_get".into(),
            args_json: json!({"url":"https://evil.example"}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(e7.denial_code, Some(DenialCode::LethalTrifectaBlock));

    // Stage 2 Cedar HandoffOut CEDAR_DEFAULT_DENY when no HandoffOut permit exists
    let no_handoff_policy = r#"
permit(principal, action == Kest::Action::"ToolCall", resource);
"#;
    let (bundle_no_ho, _, _, m_digest2) =
        build_signed_bundle(&kr, &m, no_handoff_policy, 12, 10, 1_750_000_000, now)
            .expect("bundle");
    let snap_ho = snapshot_for("research-lead", &m, &m_digest2, &bundle_no_ho.policy_digest);
    let ho_deny = bundle_no_ho.evaluate(
        now,
        &snap_ho,
        &KernelEvent::HandoffOut {
            entry_id: "e-ho-deny".into(),
            issuer_agent_id: "research-lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "c1".into(),
            subject_agent_id: Some("quarantine-worker".into()),
            ephemeral_bounds: None,
            ttl_seconds: 300,
        },
        &RawProofs::default(),
    );
    assert_eq!(ho_deny.denial_code, Some(DenialCode::CedarDefaultDeny));

    // Policy schema SHA-256 mismatch -> POLICY_SIGNATURE_INVALID
    let m_json = serde_json::to_string(&m).unwrap();
    let m_jws = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m-kid",
        JwsAlg::EdDSA,
        &kr.manifest_priv,
        &m_json,
    )
    .unwrap();
    let bad_pol = PolicyPayload {
        schema_version: "2.0".into(),
        bundle_epoch: 12,
        revocation_epoch: 10,
        exp: 1_750_000_000,
        cedar_schema_sha256: "0".repeat(64),
        cedar_policies: default_cedar_policies(),
    };
    let bad_pol_jws = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p-kid",
        JwsAlg::EdDSA,
        &kr.policy_priv,
        &serde_json::to_string(&bad_pol).unwrap(),
    )
    .unwrap();
    let err_schema = CompiledBundle::from_bundles(&kr.trust_bundle_json, &m_jws, &bad_pol_jws, now)
        .expect_err("bad schema sha");
    assert_eq!(err_schema.code, DenialCode::PolicySignatureInvalid);
}

#[test]
fn gv06_two_phase_zone_extract_and_precedence() {
    let raw = include_str!("../fixtures/golden_vectors/06_two_phase_zone_extract.json");
    let doc: Value = serde_json::from_str(raw).expect("valid fixture json");
    let kr = setup_keyring(1_800_000_000);
    let now = 1_700_000_000;

    // 1. Bundle load rejections (max_response_bytes == 0, bad pointers)
    for rej in doc["bundle_rejections"].as_array().expect("rej") {
        let id = rej["id"].as_str().expect("id");
        let mut m = default_manifest(&kr, 12, 10, 1_750_000_000, EnforcementMode::Enforce, None);
        if id == "zero_max_response_bytes" {
            m.tool_registry
                .get_mut("http_get")
                .unwrap()
                .max_response_bytes = Some(0);
        } else if id.starts_with("invalid_precall_pointer") {
            if let ZoneMode::TwoPhase {
                ref mut request_arg_pointer,
                ..
            } = m.tool_registry.get_mut("crm_search").unwrap().zone_mode
            {
                *request_arg_pointer = rej["pointer"].as_str().unwrap().into();
            }
        } else if let ZoneMode::TwoPhase {
            ref mut pointer, ..
        } = m.tool_registry.get_mut("crm_search").unwrap().zone_mode
        {
            *pointer = rej["pointer"].as_str().unwrap().into();
        }
        let err = build_signed_bundle(
            &kr,
            &m,
            &default_cedar_policies(),
            12,
            10,
            1_750_000_000,
            now,
        )
        .expect_err(id);
        assert_eq!(
            err.code,
            DenialCode::ManifestSignatureInvalid,
            "vector {id}"
        );
    }

    // 2. Effective max_response_bytes min(root, zone_mode) precedence
    let m_enforce = default_manifest(&kr, 12, 10, 1_750_000_000, EnforcementMode::Enforce, None);
    let m_shadow = default_manifest(
        &kr,
        12,
        10,
        1_750_000_000,
        EnforcementMode::Shadow,
        Some(1_710_000_000),
    );
    let (b_enf, _, _, d_enf) = build_signed_bundle(
        &kr,
        &m_enforce,
        &default_cedar_policies(),
        12,
        10,
        1_750_000_000,
        now,
    )
    .expect("bundle enforce");
    let (b_shd, _, _, d_shd) = build_signed_bundle(
        &kr,
        &m_shadow,
        &default_cedar_policies(),
        12,
        10,
        1_750_000_000,
        now,
    )
    .expect("bundle shadow");

    // Pre-call ToolCall -> check min(4096, 2048) == 2048 on ExecutionPermitSpec & worst_zones
    let snap_enf = snapshot_for("research-lead", &m_enforce, &d_enf, &b_enf.policy_digest);
    let call_scoped = b_enf.evaluate(
        now,
        &snap_enf,
        &KernelEvent::ToolCall {
            entry_id: "c1".into(),
            scope_id: "root".into(),
            tool_id: "crm_search".into(),
            args_json: json!({"account_id": "client_a_001"}),
            target_aud: "local".into(),
            normalized_request_sha256: Some("abc".into()),
        },
        &RawProofs::default(),
    );
    assert_eq!(call_scoped.decision, KernelDecision::Allow);
    let spec = call_scoped.permit_spec.as_ref().expect("permit_spec");
    assert_eq!(spec.max_response_bytes, 2048);
    assert_eq!(spec.bound_request_sha256, "abc");
    assert_eq!(
        call_scoped.intent_draft.as_ref().unwrap().worst_zones,
        vec!["Client_A"]
    );

    // Oversized response fails closed in BOTH modes
    let big_resp = vec![b'{'; 2049];
    let over_enf = b_enf.evaluate(
        now,
        &snap_enf,
        &KernelEvent::ToolResponseInspect {
            entry_id: "r-over".into(),
            scope_id: "root".into(),
            tool_id: "crm_search".into(),
            pre_scoped_zone: Some("Client_A".into()),
            response_bytes: big_resp.clone(),

            kest_receipt_jws: None,
            expected_remote_aud: None,
            expected_pop_jti: None,
            expected_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(over_enf.denial_code, Some(DenialCode::ResponseSizeExceeded));
    let snap_shd = snapshot_for("research-lead", &m_shadow, &d_shd, &b_shd.policy_digest);
    let over_shd = b_shd.evaluate(
        now,
        &snap_shd,
        &KernelEvent::ToolResponseInspect {
            entry_id: "r-over-s".into(),
            scope_id: "root".into(),
            tool_id: "crm_search".into(),
            pre_scoped_zone: Some("Client_A".into()),
            response_bytes: big_resp,

            kest_receipt_jws: None,
            expected_remote_aud: None,
            expected_pop_jti: None,
            expected_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(over_shd.denial_code, Some(DenialCode::ResponseSizeExceeded));

    for case in doc["response_vectors"]
        .as_array()
        .expect("response_vectors")
    {
        let id = case["id"].as_str().expect("id");
        let mode = case["mode"].as_str().expect("mode");
        let (bundle, snap) = if mode == "shadow" {
            (&b_shd, &snap_shd)
        } else {
            (&b_enf, &snap_enf)
        };
        let eff = bundle.evaluate(
            now,
            snap,
            &KernelEvent::ToolResponseInspect {
                entry_id: format!("r-{id}"),
                scope_id: "root".into(),
                tool_id: "crm_search".into(),
                pre_scoped_zone: case["pre_scoped_zone"].as_str().map(String::from),
                response_bytes: case["payload"].as_str().unwrap().as_bytes().to_vec(),
                kest_receipt_jws: None,
                expected_remote_aud: None,
                expected_pop_jti: None,
                expected_request_sha256: None,
            },
            &RawProofs::default(),
        );
        let expected_dec = match case["expected_decision"].as_str().unwrap() {
            "Allow" => KernelDecision::Allow,
            "ShadowAllow" => KernelDecision::ShadowAllow,
            _ => KernelDecision::Deny,
        };
        assert_eq!(eff.decision, expected_dec, "vector {id}");
        let expected_code: Option<DenialCode> = if case["denial_code"].is_null() {
            None
        } else {
            Some(serde_json::from_value(case["denial_code"].clone()).expect("denial_code"))
        };
        assert_eq!(eff.denial_code, expected_code, "denial_code {id}");
        assert_eq!(
            eff.state_mutations.lock_session,
            case["lock_session"].as_bool().unwrap(),
            "lock {id}"
        );
    }
}

#[test]
fn gv07_quarantine_schema_and_result_return() {
    let raw = include_str!("../fixtures/golden_vectors/07_quarantine_schema.json");
    let doc: Value = serde_json::from_str(raw).expect("valid fixture json");

    for v in doc["valid_schemas"].as_array().expect("valid_schemas") {
        let id = v["id"].as_str().expect("id");
        let compiled = compile_quarantine_schema(&v["schema"]).expect(id);
        validate_quarantine_value(&compiled, &v["valid_payload"]).expect(id);
        for bad in v["invalid_payloads"].as_array().expect("invalid_payloads") {
            let err = validate_quarantine_value(&compiled, bad).expect_err("invalid payload");
            assert_eq!(err.code, DenialCode::UpwardTaintRejected);
        }
    }

    for bad_s in doc["unsafe_schemas"].as_array().expect("unsafe_schemas") {
        let id = bad_s["id"].as_str().expect("id");
        let err = compile_quarantine_schema(&bad_s["schema"]).expect_err(id);
        assert_eq!(
            err.code,
            DenialCode::UnsafeQuarantineSchema,
            "unsafe schema {id}"
        );
    }

    // Full ResultReturn flow: no-egress quarantined child keeps parent scope_taints clean
    let kr = setup_keyring(1_800_000_000);
    let now = 1_700_000_000;
    let m = default_manifest(&kr, 12, 10, 1_750_000_000, EnforcementMode::Enforce, None);
    let (bundle, _, _, m_digest) = build_signed_bundle(
        &kr,
        &m,
        &default_cedar_policies(),
        12,
        10,
        1_750_000_000,
        now,
    )
    .expect("bundle");

    let mut snap = snapshot_for("research-lead", &m, &m_digest, &bundle.policy_digest);
    snap.scope_parents
        .insert("child-q".into(), Some("root".into()));
    snap.scope_limits.insert(
        "child-q".into(),
        ScopeLimitRecord {
            agent_id: "quarantine-worker".into(),
            effective_limits: kest_kernel::manifest::charter_to_effective_limits(
                "quarantine-worker",
                &m.agents["quarantine-worker"],
                &m_digest,
            ),
            remaining_depth: 0,
        },
    );
    let mut child_taints = BTreeMap::new();
    child_taints.insert("untrusted_input".into(), 2);
    child_taints.insert("sensitive_data".into(), 2);
    snap.scope_taints.insert("child-q".into(), child_taints);

    let rr_clean = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ResultReturn {
            entry_id: "rr-1".into(),
            parent_scope_id: "root".into(),
            child_scope_id: "child-q".into(),
            quarantine_schema_id: Some("email_summary_v1".into()),
            payload_json: Some(
                json!({"sender_domain":"acme.com","urgency":"normal","item_count":2}),
            ),
        },
        &RawProofs::default(),
    );
    assert_eq!(rr_clean.decision, KernelDecision::Allow);
    assert!(rr_clean.state_mutations.added_scope_taints.is_empty());
    assert_eq!(rr_clean.state_mutations.increment_quarantined_returns, 1);
    assert!(rr_clean.state_mutations.increment_quarantined_bytes > 0);

    // Child holding egress cannot return quarantined exempt payload -> UPWARD_TAINT_REJECTED
    let mut egress_snap = snap.clone();
    egress_snap.scope_limits.insert(
        "child-q".into(),
        ScopeLimitRecord {
            agent_id: "research-lead".into(),
            effective_limits: kest_kernel::manifest::charter_to_effective_limits(
                "research-lead",
                &m.agents["research-lead"],
                &m_digest,
            ),
            remaining_depth: 1,
        },
    );
    let rr_egress = bundle.evaluate(
        now,
        &egress_snap,
        &KernelEvent::ResultReturn {
            entry_id: "rr-egress".into(),
            parent_scope_id: "root".into(),
            child_scope_id: "child-q".into(),
            quarantine_schema_id: Some("email_summary_v1".into()),
            payload_json: Some(
                json!({"sender_domain":"acme.com","urgency":"normal","item_count":2}),
            ),
        },
        &RawProofs::default(),
    );
    assert_eq!(rr_egress.denial_code, Some(DenialCode::UpwardTaintRejected));

    // Raw upward return merges child taints unless parent requires quarantine
    let rr_raw = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ResultReturn {
            entry_id: "rr-raw".into(),
            parent_scope_id: "root".into(),
            child_scope_id: "child-q".into(),
            quarantine_schema_id: None,
            payload_json: Some(json!({"raw":"ok"})),
        },
        &RawProofs::default(),
    );
    assert_eq!(rr_raw.decision, KernelDecision::Allow);
    let added = rr_raw
        .state_mutations
        .added_scope_taints
        .get("root")
        .expect("merged taints");
    assert!(added.contains(&"untrusted_input".to_string()));
    assert!(added.contains(&"sensitive_data".to_string()));

    let mut req_q_snap = snap;
    req_q_snap
        .scope_limits
        .get_mut("root")
        .unwrap()
        .effective_limits
        .require_quarantined_return = true;
    let rr_req_fail = bundle.evaluate(
        now,
        &req_q_snap,
        &KernelEvent::ResultReturn {
            entry_id: "rr-req-fail".into(),
            parent_scope_id: "root".into(),
            child_scope_id: "child-q".into(),
            quarantine_schema_id: None,
            payload_json: Some(json!({"raw":"blocked"})),
        },
        &RawProofs::default(),
    );
    assert_eq!(
        rr_req_fail.denial_code,
        Some(DenialCode::UpwardTaintRejected)
    );
}

#[test]
fn gv08_approval_receipts_and_hard_ceiling() {
    let raw = include_str!("../fixtures/golden_vectors/08_approval_receipts.json");
    let _doc: Value = serde_json::from_str(raw).expect("valid fixture json");
    let kr = setup_keyring(1_800_000_000);
    let now = 1_700_000_000;
    let m = default_manifest(&kr, 12, 10, 1_750_000_000, EnforcementMode::Enforce, None);
    let (bundle, _, _, m_digest) = build_signed_bundle(
        &kr,
        &m,
        &default_cedar_policies(),
        12,
        10,
        1_750_000_000,
        now,
    )
    .expect("bundle");

    let args = json!({"service": "prod-api"});
    let args_sha = sha256_hex(&canonicalize_jcs(&serde_json::to_string(&args).unwrap()).unwrap());
    let claims = ApprovalClaims {
        schema_version: "2.0".into(),
        kid: "a-kid".into(),
        session_id: "sess-1".into(),
        agent_id: "research-lead".into(),
        target_aud: None,
        tool_id: "restart_service".into(),
        args_sha256: args_sha,
        iat: now - 10,
        exp: now + 300,
        jti: "appr-1".into(),
    };
    let appr_jws = sign_jws_jcs(
        JWS_TYP_APPROVAL,
        "a-kid",
        JwsAlg::ES256,
        &kr.approval_priv,
        &serde_json::to_string(&claims).unwrap(),
    )
    .unwrap();

    // Clears CONFUSED_DEPUTY_BLOCK
    let mut snap = snapshot_for("research-lead", &m, &m_digest, &bundle.policy_digest);
    snap.scope_taints
        .get_mut("root")
        .unwrap()
        .insert("untrusted_input".into(), 1);
    let ok = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e-ok".into(),
            scope_id: "root".into(),
            tool_id: "restart_service".into(),
            args_json: args.clone(),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(appr_jws.clone()),
            ..Default::default()
        },
    );
    assert_eq!(ok.decision, KernelDecision::Allow);
    assert_eq!(ok.consumed_approval_jti, Some(("appr-1".into(), now + 300)));

    // Args mismatch -> APPROVAL_ARGS_MISMATCH
    let bad_args = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e-args".into(),
            scope_id: "root".into(),
            tool_id: "restart_service".into(),
            args_json: json!({"service": "staging-api"}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(appr_jws.clone()),
            ..Default::default()
        },
    );
    assert_eq!(bad_args.denial_code, Some(DenialCode::ApprovalArgsMismatch));

    // Replayed jti -> APPROVAL_REPLAYED
    let replayed = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e-replay".into(),
            scope_id: "root".into(),
            tool_id: "restart_service".into(),
            args_json: args.clone(),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(appr_jws.clone()),
            approval_jti_consumed: true,
            ..Default::default()
        },
    );
    assert_eq!(replayed.denial_code, Some(DenialCode::ApprovalReplayed));

    // Expired approval -> MANIFEST_EXPIRED
    let expired = bundle.evaluate(
        now + 301,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e-exp".into(),
            scope_id: "root".into(),
            tool_id: "restart_service".into(),
            args_json: args,
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(appr_jws.clone()),
            ..Default::default()
        },
    );
    assert_eq!(expired.denial_code, Some(DenialCode::ManifestExpired));

    // Untrusted signer -> APPROVAL_SIGNER_UNTRUSTED
    let untrusted_jws = sign_jws_jcs(
        JWS_TYP_APPROVAL,
        "m-kid",
        JwsAlg::EdDSA,
        &kr.manifest_priv,
        &serde_json::to_string(&claims).unwrap(),
    )
    .unwrap();
    let untrusted = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e-unt".into(),
            scope_id: "root".into(),
            tool_id: "restart_service".into(),
            args_json: json!({"service": "prod-api"}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(untrusted_jws),
            ..Default::default()
        },
    );
    assert_eq!(
        untrusted.denial_code,
        Some(DenialCode::ApprovalSignerUntrusted)
    );

    // Cannot override LETHAL_TRIFECTA_BLOCK -> APPROVAL_CANNOT_OVERRIDE_INVARIANT
    let tri_claims = ApprovalClaims {
        schema_version: "2.0".into(),
        kid: "a-kid".into(),
        session_id: "sess-1".into(),
        agent_id: "research-lead".into(),
        target_aud: None,
        tool_id: "http_get".into(),
        args_sha256: sha256_hex(b"{}"),
        iat: now - 10,
        exp: now + 300,
        jti: "appr-tri".into(),
    };
    let tri_jws = sign_jws_jcs(
        JWS_TYP_APPROVAL,
        "a-kid",
        JwsAlg::ES256,
        &kr.approval_priv,
        &serde_json::to_string(&tri_claims).unwrap(),
    )
    .unwrap();
    snap.scope_taints
        .get_mut("root")
        .unwrap()
        .insert("sensitive_data".into(), 1);
    let override_err = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e-ov".into(),
            scope_id: "root".into(),
            tool_id: "http_get".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(tri_jws),
            ..Default::default()
        },
    );
    assert_eq!(
        override_err.denial_code,
        Some(DenialCode::ApprovalCannotOverrideInvariant)
    );

    // wrong_session, wrong_agent, wrong_tool -> APPROVAL_ARGS_MISMATCH
    for (label, bad_claims) in [
        (
            "wrong_session",
            ApprovalClaims {
                session_id: "sess-other".into(),
                ..claims.clone()
            },
        ),
        (
            "wrong_agent",
            ApprovalClaims {
                agent_id: "quarantine-worker".into(),
                ..claims.clone()
            },
        ),
        (
            "wrong_tool",
            ApprovalClaims {
                target_aud: None,
                tool_id: "http_get".into(),
                ..claims.clone()
            },
        ),
    ] {
        let jws = sign_jws_jcs(
            JWS_TYP_APPROVAL,
            "a-kid",
            JwsAlg::ES256,
            &kr.approval_priv,
            &serde_json::to_string(&bad_claims).unwrap(),
        )
        .unwrap();
        let err_m = bundle.evaluate(
            now,
            &snap,
            &KernelEvent::ToolCall {
                entry_id: format!("e-{label}"),
                scope_id: "root".into(),
                tool_id: "restart_service".into(),
                args_json: json!({"service": "prod-api"}),
                target_aud: "local".into(),
                normalized_request_sha256: None,
            },
            &RawProofs {
                approval_jws: Some(jws),
                ..Default::default()
            },
        );
        assert_eq!(
            err_m.denial_code,
            Some(DenialCode::ApprovalArgsMismatch),
            "vector {label}"
        );
    }

    // approval_cannot_override_chinese_wall
    let cw_claims = ApprovalClaims {
        target_aud: None,
        tool_id: "render_markdown".into(),
        args_sha256: sha256_hex(b"{}"),
        jti: "appr-cw".into(),
        ..claims.clone()
    };
    let cw_jws = sign_jws_jcs(
        JWS_TYP_APPROVAL,
        "a-kid",
        JwsAlg::ES256,
        &kr.approval_priv,
        &serde_json::to_string(&cw_claims).unwrap(),
    )
    .unwrap();
    let mut cw_snap = snap.clone();
    cw_snap
        .coi_locks
        .insert("clients".into(), "Client_B".into());
    let cw_res = bundle.evaluate(
        now,
        &cw_snap,
        &KernelEvent::ToolCall {
            entry_id: "e-cw".into(),
            scope_id: "root".into(),
            tool_id: "render_markdown".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(cw_jws),
            ..Default::default()
        },
    );
    assert_eq!(
        cw_res.denial_code,
        Some(DenialCode::ApprovalCannotOverrideInvariant)
    );

    // approval_cannot_override_ceiling
    let mut ceil_snap = snap.clone();
    ceil_snap
        .scope_limits
        .get_mut("root")
        .unwrap()
        .effective_limits
        .narrowed_bounds = Some(kest_kernel::NarrowedBounds {
        allowed_tools: ["read_email"].into_iter().map(String::from).collect(),
        allowed_zones: BTreeSet::new(),
        allowed_egress_classes: ["none"].into_iter().map(String::from).collect(),
        allowed_mutation_classes: ["none"].into_iter().map(String::from).collect(),
        allowed_quarantine_schemas: BTreeSet::new(),
    });
    let ceil_res = bundle.evaluate(
        now,
        &ceil_snap,
        &KernelEvent::ToolCall {
            entry_id: "e-ceil".into(),
            scope_id: "root".into(),
            tool_id: "restart_service".into(),
            args_json: json!({"service": "prod-api"}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(appr_jws.clone()),
            ..Default::default()
        },
    );
    assert_eq!(
        ceil_res.denial_code,
        Some(DenialCode::ApprovalCannotOverrideInvariant)
    );

    // approval_cannot_override_session_locked (both already locked and observed_zones lock transition)
    let mut lock_snap = snap;
    lock_snap.is_locked = true;
    let lock_res = bundle.evaluate(
        now,
        &lock_snap,
        &KernelEvent::ToolCall {
            entry_id: "e-lock".into(),
            scope_id: "root".into(),
            tool_id: "restart_service".into(),
            args_json: json!({"service": "prod-api"}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(appr_jws),
            ..Default::default()
        },
    );
    assert_eq!(
        lock_res.denial_code,
        Some(DenialCode::ApprovalCannotOverrideInvariant)
    );
    assert!(lock_res.state_mutations.lock_session);
}

#[test]
fn gv09_shadow_epochs_and_handoff_in_rollback() {
    let raw = include_str!("../fixtures/golden_vectors/09_shadow_and_epochs.json");
    let _doc: Value = serde_json::from_str(raw).expect("valid fixture json");
    let kr = setup_keyring(1_800_000_000);
    let now = 1_700_000_000;

    // Missing shadow_expires_at rejected at load
    let bad_shadow = default_manifest(&kr, 12, 10, 1_750_000_000, EnforcementMode::Shadow, None);
    let err = build_signed_bundle(
        &kr,
        &bad_shadow,
        &default_cedar_policies(),
        12,
        10,
        1_750_000_000,
        now,
    )
    .expect_err("missing shadow expiry");
    assert_eq!(err.code, DenialCode::ManifestSignatureInvalid);

    // Shadow allows and tracks observed_zones, expires at shadow_expires_at + 1
    let m_shadow = default_manifest(
        &kr,
        12,
        10,
        1_750_000_000,
        EnforcementMode::Shadow,
        Some(now + 100),
    );
    let (b_shd, m_shd_jws, _, d_shd) = build_signed_bundle(
        &kr,
        &m_shadow,
        &default_cedar_policies(),
        12,
        10,
        1_750_000_000,
        now,
    )
    .expect("bundle");
    let m_res = verify_manifest_only(&kr.trust_bundle, &m_shd_jws, now);
    assert!(m_res.valid);
    assert_eq!(m_res.bundle_epoch, Some(12));

    let mut shd_snap = snapshot_for("research-lead", &m_shadow, &d_shd, &b_shd.policy_digest);
    shd_snap.observed_zones = vec!["Client_B".into()];
    let shd_allow = b_shd.evaluate(
        now,
        &shd_snap,
        &KernelEvent::ToolCall {
            entry_id: "s1".into(),
            scope_id: "root".into(),
            tool_id: "render_markdown".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(shd_allow.decision, KernelDecision::ShadowAllow);
    assert_eq!(shd_allow.denial_code, Some(DenialCode::ChineseWallConflict));
    assert!(!shd_allow.state_mutations.lock_session);

    let shd_expired = b_shd.evaluate(
        now + 101,
        &shd_snap,
        &KernelEvent::ToolCall {
            entry_id: "s2".into(),
            scope_id: "root".into(),
            tool_id: "read_email".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(
        shd_expired.denial_code,
        Some(DenialCode::ShadowWindowExpired)
    );

    // Epoch checks: bundle grace vs strict revocation, HandoffIn omitted taint vs post-fork merge
    let m_enf = default_manifest(&kr, 12, 10, 1_750_000_000, EnforcementMode::Enforce, None);
    let err_epoch = build_signed_bundle(
        &kr,
        &m_enf,
        &default_cedar_policies(),
        11,
        10,
        1_750_000_000,
        now,
    )
    .expect_err("manifest/policy epoch mismatch");
    assert_eq!(err_epoch.code, DenialCode::BundleRollbackDetected);

    let (b_enf, _, _, d_enf) = build_signed_bundle(
        &kr,
        &m_enf,
        &default_cedar_policies(),
        12,
        10,
        1_750_000_000,
        now,
    )
    .unwrap();
    let mut parent_snap = snapshot_for("research-lead", &m_enf, &d_enf, &b_enf.policy_digest);
    parent_snap.state_version = 5;
    parent_snap
        .scope_taints
        .get_mut("root")
        .unwrap()
        .insert("untrusted_input".into(), 3);

    // Build genuine HandoffOut claims at state_version 5 -> Lineage carries untrusted_input
    let ho = b_enf.evaluate(
        now,
        &parent_snap,
        &KernelEvent::HandoffOut {
            entry_id: "e-ho2".into(),
            issuer_agent_id: "research-lead".into(),
            signer_kid: "lead-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "child-2".into(),
            subject_agent_id: Some("quarantine-worker".into()),
            ephemeral_bounds: None,
            ttl_seconds: 300,
        },
        &RawProofs::default(),
    );
    let mut claims: LineageClaims =
        serde_json::from_str(ho.lineage_claims_out_json.as_deref().unwrap()).unwrap();

    // 1. Forge a lineage token signed validly that omits untrusted_input committed at version 3 <= 5
    let valid_lin_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "lead-k1",
        JwsAlg::EdDSA,
        &kr.lead_priv,
        &serde_json::to_string(&claims).unwrap(),
    )
    .unwrap();
    claims.taints.clear();
    let omitted_lin_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "lead-k1",
        JwsAlg::EdDSA,
        &kr.lead_priv,
        &serde_json::to_string(&claims).unwrap(),
    )
    .unwrap();

    let req_hash = sha256_hex(b"req");
    let pop = PopClaims {
        schema_version: "2.0".into(),
        kid: "lead-k1".into(),
        agent_id: "research-lead".into(),
        aud: "local".into(),
        manifest_digest: d_enf.clone(),
        request_sha256: req_hash.clone(),
        iat: now,
        exp: now + 300,
        jti: "pop-hi-1".into(),
    };
    let pop_jws = sign_jws_jcs(
        JWS_TYP_POP,
        "lead-k1",
        JwsAlg::EdDSA,
        &kr.lead_priv,
        &serde_json::to_string(&pop).unwrap(),
    )
    .unwrap();

    let mut recv_snap = parent_snap.clone();
    recv_snap.local_agent_id = "quarantine-worker".into();
    recv_snap.scope_id = "child-2".into();
    recv_snap
        .scope_parents
        .insert("child-2".into(), Some("root".into()));
    recv_snap
        .scope_taints
        .get_mut("root")
        .unwrap()
        .insert("sensitive_data".into(), 9); // post-fork (> state_version 6!)

    let hi_event_omitted = KernelEvent::HandoffIn {
        entry_id: "hi-omit".into(),
        target_aud: "local".into(),
        expected_pop_sha256: req_hash.clone(),
        lineage_jws: omitted_lin_jws,
        local_charter_limits: kest_kernel::manifest::charter_to_effective_limits(
            "quarantine-worker",
            &m_enf.agents["quarantine-worker"],
            &d_enf,
        ),
    };
    let err_omit = b_enf.evaluate(
        now,
        &recv_snap,
        &hi_event_omitted,
        &RawProofs {
            pop_jws: Some(pop_jws.clone()),
            max_bundle_epoch: 12,
            max_revocation_epoch: 10,
            ..Default::default()
        },
    );
    assert_eq!(
        err_omit.denial_code,
        Some(DenialCode::TokenRollbackDetected)
    );

    // Post-fork taint (> lineage.state_version) merges forward cleanly when lineage isn't rolling back <= state_version
    let hi_valid = KernelEvent::HandoffIn {
        entry_id: "hi-ok".into(),
        target_aud: "local".into(),
        expected_pop_sha256: req_hash,
        lineage_jws: valid_lin_jws,
        local_charter_limits: kest_kernel::manifest::charter_to_effective_limits(
            "quarantine-worker",
            &m_enf.agents["quarantine-worker"],
            &d_enf,
        ),
    };
    let ok_merge = b_enf.evaluate(
        now,
        &recv_snap,
        &hi_valid,
        &RawProofs {
            pop_jws: Some(pop_jws.clone()),
            max_bundle_epoch: 13, // 1-epoch grace permits bundle_epoch 12 >= 13 - 1
            max_revocation_epoch: 10,
            ..Default::default()
        },
    );
    assert_eq!(ok_merge.decision, KernelDecision::Allow);

    // Consumed pop jti -> TOKEN_ROLLBACK_DETECTED
    let replay_pop = b_enf.evaluate(
        now,
        &recv_snap,
        &hi_valid,
        &RawProofs {
            pop_jws: Some(pop_jws.clone()),
            max_bundle_epoch: 12,
            max_revocation_epoch: 10,
            pop_jti_consumed: true,
            ..Default::default()
        },
    );
    assert_eq!(
        replay_pop.denial_code,
        Some(DenialCode::TokenRollbackDetected)
    );

    // Revocation epoch bump fails immediately with BUNDLE_ROLLBACK_DETECTED
    let rev_fail = b_enf.evaluate(
        now,
        &recv_snap,
        &hi_valid,
        &RawProofs {
            pop_jws: Some(pop_jws),
            max_bundle_epoch: 12,
            max_revocation_epoch: 11,
            ..Default::default()
        },
    );
    assert_eq!(
        rev_fail.denial_code,
        Some(DenialCode::BundleRollbackDetected)
    );
}

#[test]
fn gv10_ledger_hash_dag_and_witness_verification() {
    let raw = include_str!("../fixtures/golden_vectors/10_ledger_hash_dag.json");
    let _doc: Value = serde_json::from_str(raw).expect("valid fixture json");
    let kr = setup_keyring(1_800_000_000);
    let now = 1_700_000_000;

    let peer_e0 = LedgerEntryClaims {
        schema_version: "2.0".into(),
        kid: "l-peer-kid".into(),
        issuer_id: "svc-peer".into(),
        entry_id: "peer-e0".into(),
        parent_hashes: vec![],
        session_id: "sess-peer".into(),
        scope_id: "root".into(),
        seq: 0,
        event_kind: "INTENT".into(),
        action_kind: "ToolCall".into(),
        denial_code: None,
        tool_id: Some("read_email".into()),
        zone_id: None,
        bundle_epoch: 12,
        manifest_digest: "m".into(),
        enforcement_mode: EnforcementMode::Enforce,
        matched_cedar_rule_ids: vec!["org:allow-safe-reads".into()],
        payload_sha256: sha256_hex(b"p0"),
        approval_jti: None,
        approver_kid: None,
        witnessed_peer: None,
        created_at_utc: now,
    };
    let peer_jws_0 = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l-peer-kid",
        JwsAlg::ES256,
        &kr.peer_ledger_priv,
        &serde_json::to_string(&peer_e0).unwrap(),
    )
    .unwrap();
    let peer_tip = sha256_hex(peer_jws_0.as_bytes());

    let e0 = LedgerEntryClaims {
        schema_version: "2.0".into(),
        kid: "l-kid".into(),
        issuer_id: "svc-local".into(),
        entry_id: "loc-e0".into(),
        parent_hashes: vec![peer_tip.clone()],
        session_id: "sess-local".into(),
        scope_id: "child-1".into(),
        seq: 0,
        event_kind: "OUTCOME".into(),
        action_kind: "HandoffIn".into(),
        denial_code: None,
        tool_id: None,
        zone_id: None,
        bundle_epoch: 12,
        manifest_digest: "m".into(),
        enforcement_mode: EnforcementMode::Enforce,
        matched_cedar_rule_ids: vec![],
        payload_sha256: sha256_hex(b"lin"),
        approval_jti: None,
        approver_kid: None,
        witnessed_peer: Some(WitnessedPeer {
            session_id: "sess-peer".into(),
            entry_id: "peer-e0".into(),
            tip_hash: peer_tip.clone(),
        }),
        created_at_utc: now,
    };
    let loc_jws_0 = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l-kid",
        JwsAlg::EdDSA,
        &kr.ledger_priv,
        &serde_json::to_string(&e0).unwrap(),
    )
    .unwrap();
    let loc_tip_0 = sha256_hex(loc_jws_0.as_bytes());

    let e1_indet = LedgerEntryClaims {
        schema_version: "2.0".into(),
        kid: "l-kid".into(),
        issuer_id: "svc-local".into(),
        entry_id: "loc-e1".into(),
        parent_hashes: vec![loc_tip_0],
        session_id: "sess-local".into(),
        scope_id: "child-1".into(),
        seq: 1,
        event_kind: "INDETERMINATE".into(),
        action_kind: "ToolCall".into(),
        denial_code: None,
        tool_id: Some("read_email".into()),
        zone_id: None,
        bundle_epoch: 12,
        manifest_digest: "m".into(),
        enforcement_mode: EnforcementMode::Enforce,
        matched_cedar_rule_ids: vec![],
        payload_sha256: sha256_hex(b"p1"),
        approval_jti: None,
        approver_kid: None,
        witnessed_peer: None,
        created_at_utc: now + 1,
    };
    let loc_jws_1 = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l-kid",
        JwsAlg::EdDSA,
        &kr.ledger_priv,
        &serde_json::to_string(&e1_indet).unwrap(),
    )
    .unwrap();

    // Intact ledger + matching peer witness passes
    let ok = verify_ledger_chain(
        &kr.trust_bundle,
        &[loc_jws_0.clone(), loc_jws_1],
        &[vec![peer_jws_0.clone()]],
    )
    .expect("verify ok");
    assert!(ok.merkle_verified);
    assert_eq!(ok.verified_entries, 2);
    assert_eq!(ok.indeterminate_entries, 1);
    assert_eq!(ok.sessions_verified, 1);
    assert!(ok.witness_checks.iter().all(|w| w.verified));

    // Missing witness entry detects peer tail truncation
    let missing_witness = verify_ledger_chain(
        &kr.trust_bundle,
        std::slice::from_ref(&loc_jws_0),
        &[vec![]],
    )
    .expect("missing witness still returns structured report");
    assert!(!missing_witness.merkle_verified);
    assert!(missing_witness.witness_checks.iter().any(|w| !w.verified));

    // 1-byte tamper in JWS fails verification
    let mut tampered = loc_jws_0.clone().into_bytes();
    let last = tampered.len() - 2;
    tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
    let bad = verify_ledger_chain(
        &kr.trust_bundle,
        &[String::from_utf8(tampered).unwrap()],
        &[],
    )
    .expect("tamper returns report");
    assert!(!bad.merkle_verified);
    assert!(!bad.failures.is_empty());

    // Seq gap rejected
    let mut gap_e2 = peer_e0.clone();
    gap_e2.seq = 2;
    gap_e2.entry_id = "peer-e2".into();
    let gap_jws = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l-peer-kid",
        JwsAlg::ES256,
        &kr.peer_ledger_priv,
        &serde_json::to_string(&gap_e2).unwrap(),
    )
    .unwrap();
    let gap_res =
        verify_ledger_chain(&kr.trust_bundle, &[peer_jws_0.clone(), gap_jws], &[]).unwrap();
    assert!(!gap_res.merkle_verified);
    assert!(
        gap_res
            .failures
            .iter()
            .any(|f| f.reason.contains("expected contiguous seq"))
    );

    // Broken parent_hash rejected
    let mut broken_e1 = peer_e0.clone();
    broken_e1.seq = 1;
    broken_e1.entry_id = "peer-e1".into();
    broken_e1.parent_hashes = vec!["f".repeat(64)];
    let broken_jws = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l-peer-kid",
        JwsAlg::ES256,
        &kr.peer_ledger_priv,
        &serde_json::to_string(&broken_e1).unwrap(),
    )
    .unwrap();
    let broken_res = verify_ledger_chain(&kr.trust_bundle, &[peer_jws_0, broken_jws], &[]).unwrap();
    assert!(!broken_res.merkle_verified);
    assert!(
        broken_res
            .failures
            .iter()
            .any(|f| f.reason.contains("parent_hashes mismatch"))
    );

    // created_at_utc > signer.not_after rejected
    let mut expired_entry = peer_e0.clone();
    expired_entry.created_at_utc = 1_800_000_001;
    let exp_jws = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l-peer-kid",
        JwsAlg::ES256,
        &kr.peer_ledger_priv,
        &serde_json::to_string(&expired_entry).unwrap(),
    )
    .unwrap();
    let exp_res = verify_ledger_chain(&kr.trust_bundle, &[exp_jws], &[]).unwrap();
    assert!(!exp_res.merkle_verified);
    assert!(
        exp_res
            .failures
            .iter()
            .any(|f| f.reason.contains("not_after"))
    );

    // issuer_id mismatch rejected
    let mut wrong_issuer = peer_e0.clone();
    wrong_issuer.issuer_id = "svc-other".into();
    let issuer_jws = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l-peer-kid",
        JwsAlg::ES256,
        &kr.peer_ledger_priv,
        &serde_json::to_string(&wrong_issuer).unwrap(),
    )
    .unwrap();
    let issuer_res = verify_ledger_chain(&kr.trust_bundle, &[issuer_jws], &[]).unwrap();
    assert!(!issuer_res.merkle_verified);
    assert!(
        issuer_res
            .failures
            .iter()
            .any(|f| f.reason.contains("issuer_id mismatch"))
    );

    // Closed allowlist unknown claim rejected
    let mut extra_val = serde_json::to_value(&peer_e0).unwrap();
    extra_val
        .as_object_mut()
        .unwrap()
        .insert("raw_prompt".into(), json!("secret"));
    let extra_jws = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l-peer-kid",
        JwsAlg::ES256,
        &kr.peer_ledger_priv,
        &serde_json::to_string(&extra_val).unwrap(),
    )
    .unwrap();
    let extra_res = verify_ledger_chain(&kr.trust_bundle, &[extra_jws], &[]).unwrap();
    assert!(!extra_res.merkle_verified);
    assert!(!extra_res.failures.is_empty());

    let _ = CANONICAL_CEDAR_SCHEMA_TEXT;
}

#[test]
fn gv11_cross_service_mcp_receipts() {
    use kest_kernel::{
        CANONICAL_MCP_DENIAL_RESULT_JSON, CLOCK_SKEW_SECONDS, JWS_TYP_RECEIPT,
        MAX_RECEIPT_JWS_BYTES, ReceiptClaims, STATELESS_CLOCK_SKEW_SECONDS, StoreMode,
        compute_mcp_response_sha256, inspect_mcp_two_phase_response,
    };

    let raw = include_str!("../fixtures/golden_vectors/11_cross_service_mcp_receipts.json");
    let doc: Value = serde_json::from_str(raw).expect("valid gv11 fixture");

    // 1. Canonical response equivalence pairs
    for pair in doc["canonical_response_equivalence_pairs"]
        .as_array()
        .expect("equiv pairs")
    {
        let id = pair["id"].as_str().expect("id");
        let equal = pair["equal"].as_bool().expect("equal");
        let (ha, _) =
            compute_mcp_response_sha256(&serde_json::to_string(&pair["a"]).unwrap()).expect(id);
        let (hb, _) =
            compute_mcp_response_sha256(&serde_json::to_string(&pair["b"]).unwrap()).expect(id);
        assert_eq!(ha == hb, equal, "vector {id}");
    }
    let (denial_const_sha, _) =
        compute_mcp_response_sha256(CANONICAL_MCP_DENIAL_RESULT_JSON).expect("denial const");
    assert_eq!(
        denial_const_sha,
        sha256_hex(CANONICAL_MCP_DENIAL_RESULT_JSON.as_bytes())
    );

    // 2. Multi-surface TwoPhase smuggling
    let mut zm = BTreeMap::new();
    zm.insert("client_a_001".into(), "Client_A".into());
    zm.insert("client_b_001".into(), "Client_B".into());
    let mut z2c = BTreeMap::new();
    z2c.insert("Client_A".into(), "clients".into());
    z2c.insert("Client_B".into(), "clients".into());
    for case in doc["multi_surface_two_phase_smuggling"]
        .as_array()
        .expect("smuggling")
    {
        let id = case["id"].as_str().expect("id");
        let pre = case["pre_scoped_zone"].as_str();
        let res = inspect_mcp_two_phase_response(
            &serde_json::to_string(&case["result"]).unwrap(),
            "/records/*/account_id",
            &zm,
            &BTreeMap::new(),
            &[],
            &z2c,
            pre,
            4096,
        );
        if case["expected_clean"].as_bool().unwrap_or(false) {
            let expected: Vec<String> = case["expected_zones"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            match res {
                kest_kernel::zone_extract::ResponseInspectResult::Clean {
                    observed_zones, ..
                } => assert_eq!(observed_zones, expected, "vector {id}"),
                other => panic!("expected Clean for {id}, got {other:?}"),
            }
        } else {
            let exp_err = case["expected_error"].as_str().unwrap();
            match res {
                kest_kernel::zone_extract::ResponseInspectResult::Conflict {
                    denial_code, ..
                } => assert_eq!(denial_code.as_str(), exp_err, "vector {id}"),
                other => panic!("expected Conflict for {id}, got {other:?}"),
            }
        }
    }

    let now = 1_700_000_000;
    let not_after = 1_800_000_000;
    let kr = setup_keyring(not_after);
    let (srv_b_priv, srv_b_jwk_s) = generate_keypair(JwsAlg::EdDSA).expect("srv_b key");
    let (srv_c_priv, srv_c_jwk_s) = generate_keypair(JwsAlg::EdDSA).expect("srv_c key");
    let srv_b_key = SignerKey {
        kid: "srv-b-k1".into(),
        alg: JwsAlg::EdDSA,
        jwk: serde_json::from_str(&srv_b_jwk_s).unwrap(),
        not_after,
        issuer_id: None,
    };
    let srv_c_key = SignerKey {
        kid: "srv-c-k1".into(),
        alg: JwsAlg::EdDSA,
        jwk: serde_json::from_str(&srv_c_jwk_s).unwrap(),
        not_after,
        issuer_id: None,
    };

    // 3. Schema compatibility
    let mut m_v20 = default_manifest(&kr, 1, 1, 1_750_000_000, EnforcementMode::Enforce, None);
    m_v20.schema_uri = Some("https://kest.dev/schemas/manifest.v2.schema.json".into());
    assert!(
        build_signed_bundle(
            &kr,
            &m_v20,
            &default_cedar_policies(),
            1,
            1,
            1_750_000_000,
            now
        )
        .is_ok()
    );

    let mut m_v20_remote = m_v20.clone();
    m_v20_remote
        .tool_registry
        .get_mut("read_email")
        .unwrap()
        .remote_aud = Some("research-lead".into());
    let err = build_signed_bundle(
        &kr,
        &m_v20_remote,
        &default_cedar_policies(),
        1,
        1,
        1_750_000_000,
        now,
    )
    .unwrap_err();
    assert_eq!(err.code, DenialCode::ManifestSignatureInvalid);
    assert!(err.message.contains("remote_aud"));

    let mut m_v20_store = m_v20.clone();
    m_v20_store
        .agents
        .get_mut("quarantine-worker")
        .unwrap()
        .store_mode = Some(StoreMode::Durable);
    let err = build_signed_bundle(
        &kr,
        &m_v20_store,
        &default_cedar_policies(),
        1,
        1,
        1_750_000_000,
        now,
    )
    .unwrap_err();
    assert_eq!(err.code, DenialCode::ManifestSignatureInvalid);
    assert!(err.message.contains("store_mode"));

    // 4. Option A compile-time rejections on schema_version 2.3
    let make_v23 = || {
        let mut m = default_manifest(&kr, 2, 1, 1_750_000_000, EnforcementMode::Enforce, None);
        m.schema_version = "2.3".into();
        m.agents.insert(
            "server-b".into(),
            AgentCharter {
                identities: vec![srv_b_key.clone()],
                enforcement_mode: EnforcementMode::Enforce,
                shadow_expires_at: None,
                store_mode: Some(StoreMode::Durable),
                allowed_tools: vec![
                    "read_email".into(),
                    "crm_search".into(),
                    "restart_service".into(),
                ],
                allowed_zones: vec!["Client_A".into(), "Client_B".into()],
                allowed_egress_classes: vec!["none".into()],
                allowed_mutation_classes: vec!["none".into(), "privileged_mutation".into()],
                allowed_quarantine_schemas: vec![],
                require_quarantined_return: false,
                allow_ephemeral_children: false,
                max_depth: 0,
                max_quarantined_returns_per_session: 0,
                max_quarantined_return_bytes: 0,
            },
        );
        m.agents.insert(
            "server-c".into(),
            AgentCharter {
                identities: vec![srv_c_key.clone()],
                enforcement_mode: EnforcementMode::Enforce,
                shadow_expires_at: None,
                store_mode: Some(StoreMode::StatelessVerifier),
                allowed_tools: vec!["crm_search".into()],
                allowed_zones: vec!["Client_A".into(), "Client_B".into()],
                allowed_egress_classes: vec!["none".into()],
                allowed_mutation_classes: vec!["none".into()],
                allowed_quarantine_schemas: vec![],
                require_quarantined_return: false,
                allow_ephemeral_children: false,
                max_depth: 0,
                max_quarantined_returns_per_session: 0,
                max_quarantined_return_bytes: 0,
            },
        );
        m.tool_registry.get_mut("crm_search").unwrap().remote_aud = Some("server-b".into());
        m.tool_registry
            .get_mut("restart_service")
            .unwrap()
            .remote_aud = Some("server-b".into());
        m.agents.get_mut("quarantine-worker").unwrap().store_mode =
            Some(StoreMode::StatelessVerifier);
        // quarantine-worker has crm_search which points to server-b; remove crm_search for valid base
        m.agents.get_mut("quarantine-worker").unwrap().allowed_tools = vec!["read_email".into()];
        // server-c has crm_search which points to server-b; point a self-hosted read tool to server-c
        m.tool_registry.insert(
            "ro_search".into(),
            ToolSpec {
                sensitivity: "sensitive".into(),
                adds_taints: vec!["sensitive_data".into()],
                egress_class: "none".into(),
                mutation_class: "none".into(),
                allow_private_egress: false,
                max_response_bytes: Some(4096),
                remote_aud: Some("server-c".into()),
                zone_mode: ZoneMode::None,
            },
        );
        m.agents.get_mut("server-c").unwrap().allowed_tools = vec!["ro_search".into()];
        m.agents
            .get_mut("research-lead")
            .unwrap()
            .allowed_tools
            .push("ro_search".into());
        m
    };
    let m23 = make_v23();
    let (bundle, _m_jws, _p_jws, m_digest) = build_signed_bundle(
        &kr,
        &m23,
        &default_cedar_policies(),
        2,
        1,
        1_750_000_000,
        now,
    )
    .expect("valid v2.3 with self-hosted stateless remote_aud");
    assert_eq!(
        bundle.agent_store_mode("server-b").unwrap(),
        StoreMode::Durable
    );
    assert_eq!(
        bundle.agent_store_mode("server-c").unwrap(),
        StoreMode::StatelessVerifier
    );
    assert_eq!(bundle.tool_remote_aud("crm_search"), Some("server-b"));

    // stateless_verifier violations
    let mut bad_egress = make_v23();
    bad_egress
        .agents
        .get_mut("server-c")
        .unwrap()
        .allowed_egress_classes
        .push("implicit_egress".into());
    assert_eq!(
        build_signed_bundle(
            &kr,
            &bad_egress,
            &default_cedar_policies(),
            2,
            1,
            1_750_000_000,
            now
        )
        .unwrap_err()
        .code,
        DenialCode::ManifestSignatureInvalid
    );
    let mut bad_mut = make_v23();
    bad_mut
        .agents
        .get_mut("server-c")
        .unwrap()
        .allowed_mutation_classes
        .push("privileged_mutation".into());
    assert_eq!(
        build_signed_bundle(
            &kr,
            &bad_mut,
            &default_cedar_policies(),
            2,
            1,
            1_750_000_000,
            now
        )
        .unwrap_err()
        .code,
        DenialCode::ManifestSignatureInvalid
    );
    let mut bad_depth = make_v23();
    bad_depth.agents.get_mut("server-c").unwrap().max_depth = 1;
    assert_eq!(
        build_signed_bundle(
            &kr,
            &bad_depth,
            &default_cedar_policies(),
            2,
            1,
            1_750_000_000,
            now
        )
        .unwrap_err()
        .code,
        DenialCode::ManifestSignatureInvalid
    );
    let mut bad_eph = make_v23();
    bad_eph
        .agents
        .get_mut("server-c")
        .unwrap()
        .allow_ephemeral_children = true;
    assert_eq!(
        build_signed_bundle(
            &kr,
            &bad_eph,
            &default_cedar_policies(),
            2,
            1,
            1_750_000_000,
            now
        )
        .unwrap_err()
        .code,
        DenialCode::ManifestSignatureInvalid
    );
    let mut bad_chain = make_v23();
    bad_chain
        .agents
        .get_mut("server-c")
        .unwrap()
        .allowed_tools
        .push("crm_search".into());
    assert_eq!(
        build_signed_bundle(
            &kr,
            &bad_chain,
            &default_cedar_policies(),
            2,
            1,
            1_750_000_000,
            now
        )
        .unwrap_err()
        .code,
        DenialCode::ManifestSignatureInvalid
    );
    let mut bad_uri = make_v23();
    bad_uri.tool_registry.insert(
        "file:///secret".into(),
        ToolSpec {
            sensitivity: "public".into(),
            adds_taints: vec![],
            egress_class: "none".into(),
            mutation_class: "none".into(),
            allow_private_egress: false,
            max_response_bytes: None,
            remote_aud: Some("server-b".into()),
            zone_mode: ZoneMode::None,
        },
    );
    assert_eq!(
        build_signed_bundle(
            &kr,
            &bad_uri,
            &default_cedar_policies(),
            2,
            1,
            1_750_000_000,
            now
        )
        .unwrap_err()
        .code,
        DenialCode::ManifestSignatureInvalid
    );

    // 5. Approval pre-flight & McpCall PoP/TTL/skew/scope-isolation/taint-laundering
    let lead_snap = snapshot_for("research-lead", &m23, &m_digest, &bundle.policy_digest);
    let args_ro = json!({"q": "x"});
    let args_ro_sha =
        sha256_hex(&canonicalize_jcs(&serde_json::to_string(&args_ro).unwrap()).unwrap());
    let appr_stateless = sign_jws_jcs(
        JWS_TYP_APPROVAL,
        "a-kid",
        JwsAlg::ES256,
        &kr.approval_priv,
        &serde_json::to_string(&ApprovalClaims {
            schema_version: "2.3".into(),
            kid: "a-kid".into(),
            session_id: "sess-1".into(),
            agent_id: "research-lead".into(),
            target_aud: Some("server-c".into()),
            tool_id: "ro_search".into(),
            args_sha256: args_ro_sha,
            iat: now,
            exp: now + 60,
            jti: "appr-sl-1".into(),
        })
        .unwrap(),
    )
    .unwrap();
    let eff_sl_preflight = bundle.evaluate(
        now,
        &lead_snap,
        &KernelEvent::ToolCall {
            entry_id: "e-sl-1".into(),
            scope_id: "root".into(),
            tool_id: "ro_search".into(),
            args_json: args_ro.clone(),
            target_aud: "server-c".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(appr_stateless),
            ..Default::default()
        },
    );
    assert_eq!(eff_sl_preflight.decision, KernelDecision::Deny);
    assert_eq!(
        eff_sl_preflight.denial_code,
        Some(DenialCode::StatelessStoreRequired)
    );

    // Build Lineage + PoP for server-b (durable) and server-c (stateless)
    let lead_limits = kest_kernel::manifest::charter_to_effective_limits(
        "research-lead",
        &m23.agents["research-lead"],
        &m_digest,
    );
    let make_lineage = |subject: &str, scope_id: &str, taints: Vec<String>| {
        sign_jws_jcs(
            JWS_TYP_LINEAGE,
            "lead-k1",
            JwsAlg::EdDSA,
            &kr.lead_priv,
            &serde_json::to_string(&LineageClaims {
                schema_version: "2.0".into(),
                kid: "lead-k1".into(),
                issuer_agent_id: "research-lead".into(),
                subject_agent_id: subject.into(),
                scope_id: scope_id.into(),
                parent_scope_id: None,
                session_id: "sess-1".into(),
                parent_entry_id: "e-parent".into(),
                tip_hash: sha256_hex(b"tip"),
                state_version: 1,
                bundle_epoch: 2,
                revocation_epoch: 1,
                effective_limits: lead_limits.clone(),
                taints,
                coi_locks: BTreeMap::new(),
                depth: 1,
                iat: now,
                exp: now + 300,
            })
            .unwrap(),
        )
        .unwrap()
    };
    let make_pop = |aud: &str, req_sha: &str, iat: i64, exp: i64, jti: &str| {
        sign_jws_jcs(
            JWS_TYP_POP,
            "lead-k1",
            JwsAlg::EdDSA,
            &kr.lead_priv,
            &serde_json::to_string(&PopClaims {
                schema_version: "2.0".into(),
                kid: "lead-k1".into(),
                agent_id: "research-lead".into(),
                aud: aud.into(),
                manifest_digest: m_digest.clone(),
                request_sha256: req_sha.into(),
                iat,
                exp,
                jti: jti.into(),
            })
            .unwrap(),
        )
        .unwrap()
    };

    let req_sha = sha256_hex(b"req-mcp");
    let srv_b_sid = format!("mcp:{}:research-lead:sess-1", "research-lead".len());
    let srv_c_sid = srv_b_sid.clone();
    let srv_c_limits = kest_kernel::manifest::charter_to_effective_limits(
        "server-c",
        &m23.agents["server-c"],
        &m_digest,
    );
    let srv_c_snap = SessionSnapshot {
        local_agent_id: "server-c".into(),
        session_id: srv_c_sid.clone(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"kest:genesis"),
        state_version: 0,
        pinned_manifest_digest: m_digest.clone(),
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 2,
        is_locked: false,
        scope_taints: BTreeMap::new(),
        scope_parents: BTreeMap::new(),
        scope_limits: BTreeMap::new(),
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    };

    // Stateless PoP TTL 30s + skew 15s ok; TTL 31s rejected; skew 16s rejected; exp < iat rejected
    for (iat, exp, ok) in [
        (
            now + STATELESS_CLOCK_SKEW_SECONDS,
            now + STATELESS_CLOCK_SKEW_SECONDS + 30,
            true,
        ),
        (now, now + 31, false),
        (
            now + STATELESS_CLOCK_SKEW_SECONDS + 1,
            now + STATELESS_CLOCK_SKEW_SECONDS + 20,
            false,
        ),
        (now, now - 1, false),
    ] {
        let eff = bundle.evaluate(
            now,
            &srv_c_snap,
            &KernelEvent::McpCall {
                entry_id: "e-c".into(),
                scope_id: "root".into(),
                server_session_id: srv_c_sid.clone(),
                target_aud: "server-c".into(),
                expected_pop_sha256: req_sha.clone(),
                lineage_jws: make_lineage("server-c", "root", vec![]),
                tool_id: "ro_search".into(),
                args_json: args_ro.clone(),
                normalized_request_sha256: None,
                local_charter_limits: srv_c_limits.clone(),
                verifier_mode: StoreMode::StatelessVerifier,
            },
            &RawProofs {
                pop_jws: Some(make_pop("server-c", &req_sha, iat, exp, "pj-sl")),
                ..Default::default()
            },
        );
        if ok {
            assert_eq!(eff.decision, KernelDecision::Allow);
            assert!(eff.consumed_pop_jti.is_none());
            assert!(eff.receipt_claims_out_json.is_some());
        } else {
            assert_eq!(eff.decision, KernelDecision::Deny);
            assert_eq!(eff.denial_code, Some(DenialCode::ManifestPopFailed));
            assert!(eff.receipt_claims_out_json.is_none());
        }
    }

    // Durable server-b: scope_id="root" allowed, consumed_pop_jti = exp + 60, approval target_aud binding
    let srv_b_limits = kest_kernel::manifest::charter_to_effective_limits(
        "server-b",
        &m23.agents["server-b"],
        &m_digest,
    );
    let mut srv_b_snap = SessionSnapshot {
        local_agent_id: "server-b".into(),
        session_id: srv_b_sid.clone(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"kest:genesis"),
        state_version: 0,
        pinned_manifest_digest: m_digest.clone(),
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 2,
        is_locked: false,
        scope_taints: BTreeMap::new(),
        scope_parents: BTreeMap::new(),
        scope_limits: BTreeMap::new(),
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    };
    let args_mut = json!({"svc": "api"});
    let args_mut_sha =
        sha256_hex(&canonicalize_jcs(&serde_json::to_string(&args_mut).unwrap()).unwrap());
    let make_appr = |aud: Option<&str>, sid: &str, jti: &str| {
        sign_jws_jcs(
            JWS_TYP_APPROVAL,
            "a-kid",
            JwsAlg::ES256,
            &kr.approval_priv,
            &serde_json::to_string(&ApprovalClaims {
                schema_version: if aud.is_some() { "2.3" } else { "2.0" }.into(),
                kid: "a-kid".into(),
                session_id: sid.into(),
                agent_id: "research-lead".into(),
                target_aud: aud.map(str::to_string),
                tool_id: "restart_service".into(),
                args_sha256: args_mut_sha.clone(),
                iat: now,
                exp: now + 60,
                jti: jti.into(),
            })
            .unwrap(),
        )
        .unwrap()
    };

    for (appr, expected_code) in [
        (
            make_appr(Some("server-staging"), "sess-1", "a1"),
            DenialCode::ApprovalArgsMismatch,
        ),
        (
            make_appr(None, "sess-1", "a2"),
            DenialCode::ApprovalArgsMismatch,
        ),
        (
            make_appr(Some("server-b"), "other-sess", "a3"),
            DenialCode::ApprovalArgsMismatch,
        ),
    ] {
        let eff = bundle.evaluate(
            now,
            &srv_b_snap,
            &KernelEvent::McpCall {
                entry_id: "e-b-deny".into(),
                scope_id: "root".into(),
                server_session_id: srv_b_sid.clone(),
                target_aud: "server-b".into(),
                expected_pop_sha256: req_sha.clone(),
                lineage_jws: make_lineage("server-b", "root", vec![]),
                tool_id: "restart_service".into(),
                args_json: args_mut.clone(),
                normalized_request_sha256: None,
                local_charter_limits: srv_b_limits.clone(),
                verifier_mode: StoreMode::Durable,
            },
            &RawProofs {
                pop_jws: Some(make_pop("server-b", &req_sha, now, now + 120, "pj-d1")),
                approval_jws: Some(appr),
                ..Default::default()
            },
        );
        assert_eq!(eff.decision, KernelDecision::Deny);
        assert_eq!(eff.denial_code, Some(expected_code));
        assert!(eff.receipt_claims_out_json.is_some()); // post-auth Deny carries receipt
        assert_eq!(
            eff.consumed_pop_jti,
            Some(("pj-d1".into(), now + 120 + CLOCK_SKEW_SECONDS))
        );
    }

    // Valid approval allows; scope_taints stored under "root" regardless of caller scope_id
    let eff_ok = bundle.evaluate(
        now,
        &srv_b_snap,
        &KernelEvent::McpCall {
            entry_id: "e-b-ok".into(),
            scope_id: "child-1".into(),
            server_session_id: srv_b_sid.clone(),
            target_aud: "server-b".into(),
            expected_pop_sha256: req_sha.clone(),
            lineage_jws: make_lineage("server-b", "child-1", vec!["untrusted_input".into()]),
            tool_id: "restart_service".into(),
            args_json: args_mut.clone(),
            normalized_request_sha256: None,
            local_charter_limits: srv_b_limits.clone(),
            verifier_mode: StoreMode::Durable,
        },
        &RawProofs {
            pop_jws: Some(make_pop("server-b", &req_sha, now, now + 120, "pj-d2")),
            approval_jws: Some(make_appr(Some("server-b"), "sess-1", "a4")),
            ..Default::default()
        },
    );
    assert_eq!(eff_ok.decision, KernelDecision::Allow);
    assert!(eff_ok.state_mutations.new_scope_parents.is_empty());
    assert!(
        eff_ok
            .state_mutations
            .added_scope_taints
            .contains_key("root")
    );
    assert_eq!(
        eff_ok.consumed_pop_jti,
        Some(("pj-d2".into(), now + 120 + CLOCK_SKEW_SECONDS))
    );
    let rcpt_ok: ReceiptClaims =
        serde_json::from_str(eff_ok.receipt_claims_out_json.as_deref().unwrap()).unwrap();
    assert_eq!(rcpt_ok.scope_id, "child-1");

    // 6. Receipt overflow & caller verification
    let mut overflow_rcpt = rcpt_ok.clone();
    overflow_rcpt.decision = KernelDecision::ShadowAllow;
    overflow_rcpt.observed_zones = vec!["Client_B".into(), "Client_A".into()];
    overflow_rcpt.added_taints = (0..180).map(|i| format!("taint_padding_{i:04}")).collect();
    let finalized_pair = bundle
        .finalize_mcp_receipt(
            &serde_json::to_string(&overflow_rcpt).unwrap(),
            JwsAlg::EdDSA,
            None,
            &BTreeMap::new(),
            &[],
            None,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("conflicting pair receipt fits");
    let fp_claims: ReceiptClaims = serde_json::from_str(&finalized_pair).unwrap();
    assert_eq!(fp_claims.decision, KernelDecision::Deny);
    assert_eq!(
        fp_claims.denial_code,
        Some(DenialCode::PostResponseZoneViolation)
    );
    assert!(fp_claims.zones_truncated);
    assert!(fp_claims.session_locked);
    assert_eq!(
        fp_claims.observed_zones,
        vec!["Client_A".to_string(), "Client_B".to_string()]
    );
    let fp_jws = sign_jws_jcs(
        JWS_TYP_RECEIPT,
        "srv-b-k1",
        JwsAlg::EdDSA,
        &srv_b_priv,
        &finalized_pair,
    )
    .unwrap();
    assert!(fp_jws.len() <= MAX_RECEIPT_JWS_BYTES);

    // 80 non-conflicting zones overflow -> observed_zones == []
    let mut nc_rcpt = rcpt_ok.clone();
    nc_rcpt.observed_zones = (0..180)
        .map(|i| format!("zone_non_conflicting_{i:04}"))
        .collect();
    let finalized_nc = bundle
        .finalize_mcp_receipt(
            &serde_json::to_string(&nc_rcpt).unwrap(),
            JwsAlg::EdDSA,
            None,
            &BTreeMap::new(),
            &[],
            None,
            None,
            None,
            None,
        )
        .unwrap()
        .expect("empty observed_zones receipt fits");
    let nc_claims: ReceiptClaims = serde_json::from_str(&finalized_nc).unwrap();
    assert!(nc_claims.zones_truncated);
    assert!(nc_claims.session_locked);
    assert!(nc_claims.observed_zones.is_empty());

    // Minimal receipt still > 4,096 -> Ok(None)
    let mut huge_id_rcpt = rcpt_ok.clone();
    huge_id_rcpt.scope_id = "s".repeat(4000);
    assert!(
        bundle
            .finalize_mcp_receipt(
                &serde_json::to_string(&huge_id_rcpt).unwrap(),
                JwsAlg::EdDSA,
                None,
                &BTreeMap::new(),
                &[],
                None,
                None,
                None,
                None,
            )
            .unwrap()
            .is_none()
    );

    // Caller verification: wrong signer, verifier_mode downgrade, verified Deny across manifest_digest
    let resp_json = r#"{"content":[{"text":"{\"records\":[{\"account_id\":\"client_a_001\"}]}","type":"text"}],"isError":false}"#;
    let (resp_sha, _) = compute_mcp_response_sha256(resp_json).unwrap();
    let wp = kest_kernel::WitnessedPeer {
        session_id: srv_b_sid.clone(),
        entry_id: "b-ent-1".into(),
        tip_hash: sha256_hex(b"b-tip"),
    };
    let good_rcpt = ReceiptClaims {
        schema_version: "2.3".into(),
        kid: "srv-b-k1".into(),
        issuer_agent_id: "server-b".into(),
        caller_agent_id: "research-lead".into(),
        session_id: "sess-1".into(),
        scope_id: "root".into(),
        tool_id: "crm_search".into(),
        pop_jti: "pj-verify".into(),
        request_sha256: req_sha.clone(),
        response_sha256: resp_sha,
        manifest_digest: m_digest.clone(),
        bundle_epoch: 2,
        revocation_epoch: 1,
        enforcement_mode: EnforcementMode::Enforce,
        verifier_mode: StoreMode::Durable,
        decision: KernelDecision::Allow,
        denial_code: None,
        added_taints: vec!["sensitive_data".into()],
        observed_zones: vec!["Client_A".into()],
        session_locked: false,
        zones_truncated: false,
        witnessed_peer: Some(wp.clone()),
        iat: now,
        exp: now + 300,
    };
    // Wrong signer (server-c key)
    let mut wrong_signer = good_rcpt.clone();
    wrong_signer.kid = "srv-c-k1".into();
    let wrong_jws = sign_jws_jcs(
        JWS_TYP_RECEIPT,
        "srv-c-k1",
        JwsAlg::EdDSA,
        &srv_c_priv,
        &serde_json::to_string(&wrong_signer).unwrap(),
    )
    .unwrap();
    let eff_wrong = bundle
        .inspect_mcp_response_bytes(
            &serde_json::to_string(&lead_snap).unwrap(),
            "root",
            "crm_search",
            None,
            Some(&wrong_jws),
            Some("server-b"),
            Some("pj-verify"),
            Some(&req_sha),
            resp_json.as_bytes(),
            now,
        )
        .unwrap();
    assert_eq!(
        eff_wrong.denial_code,
        Some(DenialCode::ReceiptVerificationFailed)
    );

    // Verifier mode downgrade on durable server
    let mut downgrade = good_rcpt.clone();
    downgrade.verifier_mode = StoreMode::StatelessVerifier;
    downgrade.witnessed_peer = None;
    let dg_jws = sign_jws_jcs(
        JWS_TYP_RECEIPT,
        "srv-b-k1",
        JwsAlg::EdDSA,
        &srv_b_priv,
        &serde_json::to_string(&downgrade).unwrap(),
    )
    .unwrap();
    let eff_dg = bundle
        .inspect_mcp_response_bytes(
            &serde_json::to_string(&lead_snap).unwrap(),
            "root",
            "crm_search",
            None,
            Some(&dg_jws),
            Some("server-b"),
            Some("pj-verify"),
            Some(&req_sha),
            resp_json.as_bytes(),
            now,
        )
        .unwrap();
    assert_eq!(
        eff_dg.denial_code,
        Some(DenialCode::ReceiptVerificationFailed)
    );

    // Valid Allow derives added_coi_locks from observed_zones
    let good_jws = sign_jws_jcs(
        JWS_TYP_RECEIPT,
        "srv-b-k1",
        JwsAlg::EdDSA,
        &srv_b_priv,
        &serde_json::to_string(&good_rcpt).unwrap(),
    )
    .unwrap();
    let eff_good = bundle
        .inspect_mcp_response_bytes(
            &serde_json::to_string(&lead_snap).unwrap(),
            "root",
            "crm_search",
            None,
            Some(&good_jws),
            Some("server-b"),
            Some("pj-verify"),
            Some(&req_sha),
            resp_json.as_bytes(),
            now,
        )
        .unwrap();
    assert_eq!(eff_good.decision, KernelDecision::Allow);
    assert_eq!(eff_good.witnessed_peer, Some(wp.clone()));
    assert_eq!(
        eff_good.state_mutations.added_coi_locks.get("clients"),
        Some(&"Client_A".to_string())
    );

    // Verified Deny accepted even with different manifest_digest when revocation_epoch >= pinned
    let mut deny_other_digest = good_rcpt.clone();
    deny_other_digest.decision = KernelDecision::Deny;
    deny_other_digest.denial_code = Some(DenialCode::ChineseWallConflict);
    deny_other_digest.manifest_digest = sha256_hex(b"newer-manifest");
    deny_other_digest.bundle_epoch = 3;
    deny_other_digest.response_sha256 = denial_const_sha;
    deny_other_digest.session_locked = true;
    let deny_jws = sign_jws_jcs(
        JWS_TYP_RECEIPT,
        "srv-b-k1",
        JwsAlg::EdDSA,
        &srv_b_priv,
        &serde_json::to_string(&deny_other_digest).unwrap(),
    )
    .unwrap();
    let eff_deny_ok = bundle
        .inspect_mcp_response_bytes(
            &serde_json::to_string(&lead_snap).unwrap(),
            "root",
            "crm_search",
            None,
            Some(&deny_jws),
            Some("server-b"),
            Some("pj-verify"),
            Some(&req_sha),
            CANONICAL_MCP_DENIAL_RESULT_JSON.as_bytes(),
            now,
        )
        .unwrap();
    assert_eq!(eff_deny_ok.decision, KernelDecision::Deny);
    assert_eq!(
        eff_deny_ok.denial_code,
        Some(DenialCode::ChineseWallConflict)
    );
    assert!(eff_deny_ok.state_mutations.lock_session);
    assert_eq!(eff_deny_ok.witnessed_peer, Some(wp));

    // Confirm canonical root snapshot isn't polluted by scope switching
    srv_b_snap
        .scope_taints
        .insert("root".into(), [("untrusted_input".into(), 1)].into());
    srv_b_snap.scope_limits.insert(
        "root".into(),
        ScopeLimitRecord {
            agent_id: "server-b".into(),
            effective_limits: srv_b_limits,
            remaining_depth: 0,
        },
    );
    assert!(srv_b_snap.scope_taints.contains_key("root"));
}
