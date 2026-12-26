use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kest_kernel::zone_extract::{
    ResponseInspectResult, extract_precall_zone, inspect_two_phase_response,
    validate_precall_pointer, validate_response_pointer,
};
use kest_kernel::{
    AgentCharter, ApprovalClaims, CompiledBundle, DenialCode, EnforcementMode, JWS_TYP_APPROVAL,
    JWS_TYP_ENTRY, JWS_TYP_LINEAGE, JWS_TYP_MANIFEST, JWS_TYP_POLICY, JWS_TYP_POP, JwsAlg,
    KernelDecision, KernelEvent, LedgerEntryClaims, LineageClaims, Manifest, PolicyPayload,
    PopClaims, RawProofs, ScopeLimitRecord, SessionSnapshot, SignerKey, ToolSpec, TrustBundle,
    ZoneMode, canonical_cedar_schema_sha256, canonicalize_jcs, compile_quarantine_schema,
    compute_http_request_sha256, compute_mcp_request_sha256, generate_keypair, sha256_hex,
    sign_jws_jcs, validate_public_jwk, validate_quarantine_value, validate_trust_bundle,
    verify_jws_jcs, verify_ledger_chain, verify_manifest_only,
};
use serde_json::{Value, json};

#[test]
fn all_denial_codes_display_and_serde_roundtrip() {
    assert_eq!(DenialCode::ALL.len(), 33);
    for code in DenialCode::ALL {
        let s = code.as_str();
        assert_eq!(code.to_string(), s);
        let serialized = serde_json::to_string(&code).expect("serialize");
        let parsed: DenialCode = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed, code);
    }
    assert_eq!(EnforcementMode::Shadow.as_str(), "shadow");
    assert_eq!(EnforcementMode::Enforce.as_str(), "enforce");
}

#[test]
fn jcs_http_ipv6_and_mcp_error_edges() {
    let h1 = compute_http_request_sha256("get", "http://[::1]:80/", "/a/b?", b"").expect("ipv6");
    let h2 = compute_http_request_sha256("GET", "http://[::1]", "/a/b", b"").expect("ipv6 norm");
    assert_eq!(h1, h2);

    let err_method = compute_http_request_sha256("   ", "https://example.com", "/", b"")
        .expect_err("empty method");
    assert_eq!(err_method.code, DenialCode::ManifestPopFailed);

    let err_origin =
        compute_http_request_sha256("GET", "example.com", "/", b"").expect_err("missing scheme");
    assert_eq!(err_origin.code, DenialCode::ManifestPopFailed);

    let err_mcp = compute_mcp_request_sha256("tools/call", "crm_search", "{not-json")
        .expect_err("bad mcp json");
    assert_eq!(err_mcp.code, DenialCode::McpHeaderBodyMismatch);

    let m1 = compute_mcp_request_sha256(
        "tools/call",
        "tool_x",
        r#"{"a":1,"_meta":{"Kest-PoP":"sig"}}"#,
    )
    .expect("mcp without arguments field");
    let m2 = compute_mcp_request_sha256("tools/call", "tool_x", r#"{"a":1}"#).expect("clean");
    assert_eq!(m1, m2);
}

#[test]
fn crypto_malformed_jws_noncanonical_and_trust_bundle_edges() {
    let (ed_priv, ed_jwk) = generate_keypair(JwsAlg::EdDSA).expect("ed");
    let (es_priv, es_jwk) = generate_keypair(JwsAlg::ES256).expect("es");

    let ed_key = SignerKey {
        kid: "ed1".into(),
        alg: JwsAlg::EdDSA,
        jwk: serde_json::from_str(&ed_jwk).unwrap(),
        not_after: 2_000_000_000,
        issuer_id: None,
    };
    let es_key = SignerKey {
        kid: "es1".into(),
        alg: JwsAlg::ES256,
        jwk: serde_json::from_str(&es_jwk).unwrap(),
        not_after: 2_000_000_000,
        issuer_id: None,
    };

    // Reject bad TrustBundle schema_version, empty kid, missing ledger issuer_id
    let mut tb = TrustBundle {
        schema_version: "1.0".into(),
        bundle_id: "b".into(),
        manifest_signers: vec![ed_key.clone()],
        policy_signers: vec![],
        approval_signers: vec![],
        ledger_verifiers: vec![],
    };
    assert_eq!(
        validate_trust_bundle(&tb)
            .expect_err("bad schema_version")
            .code,
        DenialCode::ManifestSignatureInvalid
    );
    tb.schema_version = "2.0".into();
    tb.ledger_verifiers.push(es_key.clone()); // issuer_id: None -> fail
    assert_eq!(
        validate_trust_bundle(&tb)
            .expect_err("missing issuer_id")
            .code,
        DenialCode::ManifestSignatureInvalid
    );

    // Bad ES256 JWK shapes
    assert!(
        validate_public_jwk(
            JwsAlg::ES256,
            &json!({"kty":"EC","crv":"P-256","x":"AA"}),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );
    assert!(
        validate_public_jwk(
            JwsAlg::ES256,
            &json!({"kty":"EC","crv":"P-384","x":"AA","y":"BB"}),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );
    assert!(
        validate_public_jwk(
            JwsAlg::EdDSA,
            &json!({"kty":"OKP","crv":"Ed25519","x":"AA"}),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );

    // Sign raw non-canonical JSON payload manually with EdDSA and ES256 -> NON_CANONICAL_PAYLOAD after valid signature
    let raw_hdr = URL_SAFE_NO_PAD
        .encode(br#"{"alg":"EdDSA","kid":"ed1","typ":"application/kest-manifest+jws"}"#);
    let raw_pay = URL_SAFE_NO_PAD.encode(br#"{ "b": 1, "a": 2 }"#);
    // Use sign_jws_jcs rejection on invalid PEM
    assert!(
        sign_jws_jcs(
            JWS_TYP_MANIFEST,
            "ed1",
            JwsAlg::EdDSA,
            "not-a-pem",
            r#"{"a":1}"#
        )
        .is_err()
    );
    assert!(
        sign_jws_jcs(
            JWS_TYP_MANIFEST,
            "es1",
            JwsAlg::ES256,
            "not-a-pem",
            r#"{"a":1}"#
        )
        .is_err()
    );

    // Malformed compact JWS formats
    for bad in [
        "abc",
        "a.b",
        "a.b.c.d",
        "..",
        "!.b.c",
        &format!("{raw_hdr}.{raw_pay}.AAAA"),
    ] {
        assert!(
            verify_jws_jcs::<Value>(
                bad,
                JWS_TYP_MANIFEST,
                std::slice::from_ref(&ed_key),
                DenialCode::ManifestSignatureInvalid
            )
            .is_err()
        );
    }

    // Wrong ES256 signature length & corrupted ES256 signature
    let valid_es =
        sign_jws_jcs(JWS_TYP_ENTRY, "es1", JwsAlg::ES256, &es_priv, r#"{"x":1}"#).unwrap();
    let es_parts: Vec<&str> = valid_es.split('.').collect();
    let short_sig_es = format!("{}.{}.AAAA", es_parts[0], es_parts[1]);
    assert_eq!(
        verify_jws_jcs::<Value>(
            &short_sig_es,
            JWS_TYP_ENTRY,
            std::slice::from_ref(&es_key),
            DenialCode::LedgerWriteFailed
        )
        .expect_err("short sig")
        .code,
        DenialCode::LedgerWriteFailed
    );
    let mut corrupt_sig = URL_SAFE_NO_PAD.decode(es_parts[2].as_bytes()).unwrap();
    corrupt_sig[0] ^= 0xff;
    let bad_es = format!(
        "{}.{}.{}",
        es_parts[0],
        es_parts[1],
        URL_SAFE_NO_PAD.encode(corrupt_sig)
    );
    assert_eq!(
        verify_jws_jcs::<Value>(
            &bad_es,
            JWS_TYP_ENTRY,
            std::slice::from_ref(&es_key),
            DenialCode::LedgerWriteFailed
        )
        .expect_err("bad es256 sig")
        .code,
        DenialCode::LedgerWriteFailed
    );

    // Sign valid non-canonical payload using ed_priv directly via ed25519_dalek pkcs8 test helper: verify NON_CANONICAL_PAYLOAD triggers on whitespace JSON
    use ed25519_dalek::Signer as _;
    use p256::pkcs8::DecodePrivateKey as _;
    let sk = ed25519_dalek::SigningKey::from_pkcs8_pem(&ed_priv).unwrap();
    let sig_nc = sk
        .sign(format!("{raw_hdr}.{raw_pay}").as_bytes())
        .to_bytes();
    let jws_nc = format!("{raw_hdr}.{raw_pay}.{}", URL_SAFE_NO_PAD.encode(sig_nc));
    let err_nc = verify_jws_jcs::<Value>(
        &jws_nc,
        JWS_TYP_MANIFEST,
        std::slice::from_ref(&ed_key),
        DenialCode::ManifestSignatureInvalid,
    )
    .expect_err("non canonical");
    assert_eq!(err_nc.code, DenialCode::NonCanonicalPayload);
}

#[test]
fn quarantine_and_zone_extract_boundary_cases() {
    // Quarantine schema compiler edge rejections
    for bad in [
        json!(123),
        json!({"type": "integer", "minimum": 10, "maximum": 5}),
        json!({"type": "number", "minimum": 5.0, "maximum": 1.0}),
        json!({"type": "string", "enum": []}),
        json!({"type": "string", "enum": ["a"], "pattern": "^a$"}),
        json!({"type": "string", "pattern": "^["}),
        json!({"type": "array", "maxItems": 2, "items": [{"type":"boolean"}]}),
        json!({"type": "object", "additionalProperties": false, "properties": {"a":{"type":"boolean"}}, "required": ["missing"]}),
        json!({"type": "null"}),
    ] {
        assert_eq!(
            compile_quarantine_schema(&bad)
                .expect_err("bad schema")
                .code,
            DenialCode::UnsafeQuarantineSchema
        );
    }

    // Validate runtime rejections (array length > max, string > 256B, wrong number/bool types)
    let arr_schema = compile_quarantine_schema(&json!({
        "type": "array",
        "maxItems": 1,
        "items": { "type": "number", "minimum": 0.0, "maximum": 10.0 }
    }))
    .unwrap();
    assert!(validate_quarantine_value(&arr_schema, &json!([1.5])).is_ok());
    assert!(validate_quarantine_value(&arr_schema, &json!([1.0, 2.0])).is_err());
    assert!(validate_quarantine_value(&arr_schema, &json!([true])).is_err());
    assert!(validate_quarantine_value(&arr_schema, &json!([99.0])).is_err());

    let pat_schema = compile_quarantine_schema(&json!({
        "type": "string",
        "pattern": "^[a-z]+$"
    }))
    .unwrap();
    let long_s = "a".repeat(257);
    assert!(validate_quarantine_value(&pat_schema, &json!(long_s)).is_err());

    // RFC 6901 unescaping & array index zone extraction
    assert!(validate_precall_pointer("/items/0/a~1b~0c").is_ok());
    assert!(validate_precall_pointer("/bad~2escape").is_err());
    assert!(validate_response_pointer("/items/*/id").is_ok());

    let mut zm = BTreeMap::new();
    zm.insert("acct1".into(), "Client_A".into());
    zm.insert("acct2".into(), "Client_B".into());
    let mut z2c = BTreeMap::new();
    z2c.insert("Client_A".into(), "clients".into());
    z2c.insert("Client_B".into(), "clients".into());

    let args = json!({"items": [{"a/b~c": "acct1"}]});
    assert_eq!(
        extract_precall_zone("/items/0/a~1b~0c", &args, &zm).unwrap(),
        Some("Client_A".into())
    );
    assert_eq!(
        extract_precall_zone(
            "/items/0/a~1b~0c",
            &json!({"items": [{"a/b~c": "unmapped"}]}),
            &zm
        )
        .expect_err("unmapped")
        .code,
        DenialCode::ManifestCeilingExceeded
    );
    assert_eq!(
        extract_precall_zone("/items/0/a~1b~0c", &json!({"items": [{"a/b~c": 42}]}), &zm)
            .expect_err("non-string")
            .code,
        DenialCode::ManifestCeilingExceeded
    );

    // Single-object (no wildcard) response pointer + COI lock conflict + pre_scoped mismatch
    let locks = BTreeMap::from([("clients".to_string(), "Client_B".to_string())]);
    let single = inspect_two_phase_response(
        "/meta/account",
        &zm,
        &locks,
        &[],
        &z2c,
        Some("Client_A"),
        4096,
        br#"{"meta":{"account":"acct1"}}"#,
    );
    assert_eq!(
        single,
        ResponseInspectResult::Conflict {
            observed_zones: vec!["Client_A".into()],
            denial_code: DenialCode::PostResponseZoneViolation,
        }
    );

    let non_arr = inspect_two_phase_response(
        "/records/*/id",
        &zm,
        &BTreeMap::new(),
        &[],
        &z2c,
        Some("Client_A"),
        4096,
        br#"{"records":"not-an-array"}"#,
    );
    assert_eq!(
        non_arr,
        ResponseInspectResult::Conflict {
            observed_zones: vec![],
            denial_code: DenialCode::UntaggedMultitenantResponse,
        }
    );
}

#[test]
fn bundle_engine_and_ledger_edge_paths() {
    let not_after = 1_800_000_000;
    let now = 1_700_000_000;
    let (m_priv, m_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (p_priv, p_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (w_priv, w_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (l_priv, l_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();

    let tb = TrustBundle {
        schema_version: "2.0".into(),
        bundle_id: "b".into(),
        manifest_signers: vec![SignerKey {
            kid: "m1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&m_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        policy_signers: vec![SignerKey {
            kid: "p1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&p_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        approval_signers: vec![],
        ledger_verifiers: vec![SignerKey {
            kid: "l1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&l_jwk).unwrap(),
            not_after,
            issuer_id: Some("svc-1".into()),
        }],
    };
    let tb_json = serde_json::to_string(&tb).unwrap();

    let mut zm = BTreeMap::new();
    zm.insert("c_a".into(), "Client_A".into());
    let mut tools = BTreeMap::new();
    tools.insert(
        "scoped_crm".into(),
        ToolSpec {
            sensitivity: "sensitive".into(),
            adds_taints: vec!["sensitive_data".into()],
            egress_class: "none".into(),
            mutation_class: "none".into(),
            allow_private_egress: false,
            max_response_bytes: Some(128),
            remote_aud: None,
            zone_mode: ZoneMode::TwoPhase {
                request_arg_pointer: "/acct".into(),
                require_precall_scope: true,
                pointer: "/rows/*/acct".into(),
                zone_map: zm,
                max_response_bytes: None,
            },
        },
    );
    tools.insert(
        "ping".into(),
        ToolSpec {
            sensitivity: "public".into(),
            adds_taints: vec![],
            egress_class: "none".into(),
            mutation_class: "none".into(),
            allow_private_egress: false,
            max_response_bytes: Some(16),
            remote_aud: None,
            zone_mode: ZoneMode::None,
        },
    );
    let mut coi = BTreeMap::new();
    coi.insert("clients".into(), vec!["Client_A".into()]);
    let mut q_schemas = BTreeMap::new();
    q_schemas.insert(
        "q1".into(),
        json!({"type":"object","additionalProperties":false,"properties":{"ok":{"type":"boolean"}}}),
    );
    let mut agents = BTreeMap::new();
    agents.insert(
        "lead".into(),
        AgentCharter {
            identities: vec![SignerKey {
                kid: "w1".into(),
                alg: JwsAlg::EdDSA,
                jwk: serde_json::from_str(&w_jwk).unwrap(),
                not_after,
                issuer_id: None,
            }],
            enforcement_mode: EnforcementMode::Enforce,
            shadow_expires_at: None,
            store_mode: None,
            allowed_tools: vec!["scoped_crm".into(), "ping".into()],
            allowed_zones: vec!["Client_A".into()],
            allowed_egress_classes: vec!["none".into()],
            allowed_mutation_classes: vec!["none".into()],
            allowed_quarantine_schemas: vec!["q1".into()],
            require_quarantined_return: false,
            allow_ephemeral_children: true,
            max_depth: 1,
            max_quarantined_returns_per_session: 1,
            max_quarantined_return_bytes: 32,
        },
    );

    let m = Manifest {
        schema_uri: None,
        schema_version: "2.0".into(),
        bundle_epoch: 2,
        revocation_epoch: 1,
        exp: now + 500,
        coi_groups: coi,
        quarantine_schemas: q_schemas,
        tool_registry: tools,
        agents,
    };
    let m_json = serde_json::to_string(&m).unwrap();
    let m_digest = sha256_hex(&canonicalize_jcs(&m_json).unwrap());
    let m_jws = sign_jws_jcs(JWS_TYP_MANIFEST, "m1", JwsAlg::EdDSA, &m_priv, &m_json).unwrap();
    let pol = PolicyPayload {
        schema_version: "2.0".into(),
        bundle_epoch: 2,
        revocation_epoch: 1,
        exp: now + 500,
        cedar_schema_sha256: canonical_cedar_schema_sha256(),
        cedar_policies: r#"
permit(principal, action == Kest::Action::"ToolCall", resource);
permit(principal, action == Kest::Action::"HandoffOut", resource);
"#
        .into(),
    };
    let p_jws = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p1",
        JwsAlg::EdDSA,
        &p_priv,
        &serde_json::to_string(&pol).unwrap(),
    )
    .unwrap();

    // Expired manifest check via verify_manifest_only
    let m_res_exp = verify_manifest_only(&tb, &m_jws, now + 501);
    assert!(!m_res_exp.valid);
    assert_eq!(m_res_exp.error_code, Some(DenialCode::ManifestExpired));

    let bundle = CompiledBundle::from_bundles(&tb_json, &m_jws, &p_jws, now).unwrap();
    let mut snap = SessionSnapshot {
        local_agent_id: "lead".into(),
        session_id: "s1".into(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"gen"),
        state_version: 1,
        pinned_manifest_digest: m_digest.clone(),
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 2,
        is_locked: false,
        scope_taints: BTreeMap::new(),
        scope_parents: BTreeMap::from([("root".into(), None), ("c".into(), Some("root".into()))]),
        scope_limits: BTreeMap::from([
            (
                "root".into(),
                ScopeLimitRecord {
                    agent_id: "lead".into(),
                    effective_limits: kest_kernel::manifest::charter_to_effective_limits(
                        "lead",
                        &m.agents["lead"],
                        &m_digest,
                    ),
                    remaining_depth: 1,
                },
            ),
            (
                "c".into(),
                ScopeLimitRecord {
                    agent_id: "lead".into(),
                    effective_limits: kest_kernel::manifest::charter_to_effective_limits(
                        "lead",
                        &m.agents["lead"],
                        &m_digest,
                    ),
                    remaining_depth: 0,
                },
            ),
        ]),
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 1,
        quarantined_return_bytes: 0,
    };

    // require_precall_scope missing arg -> MANIFEST_CEILING_EXCEEDED
    let missing_scope = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e1".into(),
            scope_id: "root".into(),
            tool_id: "scoped_crm".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(
        missing_scope.denial_code,
        Some(DenialCode::ManifestCeilingExceeded)
    );

    // Unclassified tool -> TOOL_UNCLASSIFIED
    let uncl = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e2".into(),
            scope_id: "root".into(),
            tool_id: "nope".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(uncl.denial_code, Some(DenialCode::ToolUnclassified));

    // Non-two-phase ToolResponseInspect size cap & ok
    let ok_resp = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolResponseInspect {
            entry_id: "e3".into(),
            scope_id: "root".into(),
            tool_id: "ping".into(),
            pre_scoped_zone: None,
            response_bytes: b"ok".to_vec(),

            kest_receipt_jws: None,
            expected_remote_aud: None,
            expected_pop_jti: None,
            expected_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(ok_resp.decision, KernelDecision::Allow);
    let big_resp = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolResponseInspect {
            entry_id: "e4".into(),
            scope_id: "root".into(),
            tool_id: "ping".into(),
            pre_scoped_zone: None,
            response_bytes: vec![b'a'; 32],

            kest_receipt_jws: None,
            expected_remote_aud: None,
            expected_pop_jti: None,
            expected_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(big_resp.denial_code, Some(DenialCode::ResponseSizeExceeded));

    // ResultReturn session quota exceeded -> UPWARD_TAINT_REJECTED
    let rr_quota = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ResultReturn {
            entry_id: "e5".into(),
            parent_scope_id: "root".into(),
            child_scope_id: "c".into(),
            quarantine_schema_id: Some("q1".into()),
            payload_json: Some(json!({"ok": true})),
        },
        &RawProofs::default(),
    );
    assert_eq!(rr_quota.denial_code, Some(DenialCode::UpwardTaintRejected));

    // HandoffIn missing pop_jws, wrong subject_agent_id, expired lineage
    let lin = LineageClaims {
        schema_version: "2.0".into(),
        kid: "w1".into(),
        issuer_agent_id: "lead".into(),
        subject_agent_id: "wrong-agent".into(),
        scope_id: "c".into(),
        parent_scope_id: Some("root".into()),
        session_id: "s1".into(),
        parent_entry_id: "e-parent".into(),
        tip_hash: sha256_hex(b"tip"),
        state_version: 2,
        bundle_epoch: 2,
        revocation_epoch: 1,
        effective_limits: snap.scope_limits["c"].effective_limits.clone(),
        taints: vec![],
        coi_locks: BTreeMap::new(),
        depth: 1,
        iat: now,
        exp: now + 60,
    };
    let lin_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "w1",
        JwsAlg::EdDSA,
        &w_priv,
        &serde_json::to_string(&lin).unwrap(),
    )
    .unwrap();
    let wrong_subj = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::HandoffIn {
            entry_id: "hi1".into(),
            target_aud: "local".into(),
            expected_pop_sha256: sha256_hex(b"x"),
            lineage_jws: lin_jws,
            local_charter_limits: snap.scope_limits["c"].effective_limits.clone(),
        },
        &RawProofs::default(),
    );
    assert_eq!(wrong_subj.denial_code, Some(DenialCode::ManifestPopFailed));

    // Test HandoffIn expired lineage + missing pop_jws when subject matches
    let mut lin_ok = lin;
    lin_ok.subject_agent_id = "lead".into();
    let lin_ok_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "w1",
        JwsAlg::EdDSA,
        &w_priv,
        &serde_json::to_string(&lin_ok).unwrap(),
    )
    .unwrap();
    let exp_lin = bundle.evaluate(
        now + 121,
        &snap,
        &KernelEvent::HandoffIn {
            entry_id: "hi2".into(),
            target_aud: "local".into(),
            expected_pop_sha256: sha256_hex(b"x"),
            lineage_jws: lin_ok_jws.clone(),
            local_charter_limits: snap.scope_limits["c"].effective_limits.clone(),
        },
        &RawProofs::default(),
    );
    assert_eq!(exp_lin.denial_code, Some(DenialCode::ManifestExpired));

    let no_pop = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::HandoffIn {
            entry_id: "hi3".into(),
            target_aud: "local".into(),
            expected_pop_sha256: sha256_hex(b"x"),
            lineage_jws: lin_ok_jws,
            local_charter_limits: snap.scope_limits["c"].effective_limits.clone(),
        },
        &RawProofs::default(),
    );
    assert_eq!(no_pop.denial_code, Some(DenialCode::ManifestPopFailed));

    // HandoffIn COI lock conflict -> CHINESE_WALL_CONFLICT
    let mut lin_coi = lin_ok;
    lin_coi
        .coi_locks
        .insert("clients".into(), "Client_A".into());
    snap.coi_locks.insert("clients".into(), "Client_B".into());
    let pop = PopClaims {
        schema_version: "2.0".into(),
        kid: "w1".into(),
        agent_id: "lead".into(),
        aud: "local".into(),
        manifest_digest: m_digest,
        request_sha256: sha256_hex(b"x"),
        iat: now,
        exp: now + 60,
        jti: "pop-edge".into(),
    };
    let pop_jws = sign_jws_jcs(
        JWS_TYP_POP,
        "w1",
        JwsAlg::EdDSA,
        &w_priv,
        &serde_json::to_string(&pop).unwrap(),
    )
    .unwrap();
    let lin_coi_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "w1",
        JwsAlg::EdDSA,
        &w_priv,
        &serde_json::to_string(&lin_coi).unwrap(),
    )
    .unwrap();
    let coi_conflict = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::HandoffIn {
            entry_id: "hi4".into(),
            target_aud: "local".into(),
            expected_pop_sha256: sha256_hex(b"x"),
            lineage_jws: lin_coi_jws,
            local_charter_limits: snap.scope_limits["c"].effective_limits.clone(),
        },
        &RawProofs {
            pop_jws: Some(pop_jws),
            max_bundle_epoch: 2,
            max_revocation_epoch: 1,
            ..Default::default()
        },
    );
    assert_eq!(
        coi_conflict.denial_code,
        Some(DenialCode::ChineseWallConflict)
    );

    // Ledger invalid schema_version & invalid event_kind
    let mut bad_l = LedgerEntryClaims {
        schema_version: "1.0".into(),
        kid: "l1".into(),
        issuer_id: "svc-1".into(),
        entry_id: "le1".into(),
        parent_hashes: vec![],
        session_id: "s1".into(),
        scope_id: "root".into(),
        seq: 0,
        event_kind: "INTENT".into(),
        action_kind: "ToolCall".into(),
        denial_code: None,
        tool_id: None,
        zone_id: None,
        bundle_epoch: 2,
        manifest_digest: "m".into(),
        enforcement_mode: EnforcementMode::Enforce,
        matched_cedar_rule_ids: vec![],
        payload_sha256: sha256_hex(b"p"),
        approval_jti: None,
        approver_kid: None,
        witnessed_peer: None,
        created_at_utc: now,
    };
    let bad_l_jws = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l1",
        JwsAlg::EdDSA,
        &l_priv,
        &serde_json::to_string(&bad_l).unwrap(),
    )
    .unwrap();
    let lres1 = verify_ledger_chain(&tb, &[bad_l_jws], &[]).unwrap();
    assert!(!lres1.merkle_verified);

    bad_l.schema_version = "2.0".into();
    bad_l.event_kind = "UNKNOWN_KIND".into();
    let bad_l_jws2 = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l1",
        JwsAlg::EdDSA,
        &l_priv,
        &serde_json::to_string(&bad_l).unwrap(),
    )
    .unwrap();
    let lres2 = verify_ledger_chain(&tb, &[bad_l_jws2], &[]).unwrap();
    assert!(!lres2.merkle_verified);
}

#[test]
fn remaining_crypto_manifest_quarantine_zone_engine_ledger_branches() {
    use ed25519_dalek::Signer as _;
    use p256::pkcs8::DecodePrivateKey as _;

    let now = 1_700_000_000;
    let not_after = 1_800_000_000;
    let (ed_priv, ed_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (_, es_jwk) = generate_keypair(JwsAlg::ES256).unwrap();
    let ed_key = SignerKey {
        kid: "k-ed".into(),
        alg: JwsAlg::EdDSA,
        jwk: serde_json::from_str(&ed_jwk).unwrap(),
        not_after,
        issuer_id: None,
    };
    let es_key = SignerKey {
        kid: "k-es".into(),
        alg: JwsAlg::ES256,
        jwk: serde_json::from_str(&es_jwk).unwrap(),
        not_after,
        issuer_id: None,
    };

    // Crypto JWK & signature error edges
    assert!(
        validate_public_jwk(
            JwsAlg::EdDSA,
            &json!("not-obj"),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );
    assert!(
        validate_public_jwk(
            JwsAlg::EdDSA,
            &json!({"kty":"OKP","crv":"Ed25519","x":"!!!"}),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );
    assert!(
        validate_public_jwk(
            JwsAlg::ES256,
            &json!({"kty":"EC","crv":"P-256","x":"!!!","y":"AA"}),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );
    assert!(validate_public_jwk(JwsAlg::ES256, &json!({"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"!!!"}), DenialCode::ManifestSignatureInvalid).is_err());
    assert!(validate_public_jwk(JwsAlg::ES256, &json!({"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AA"}), DenialCode::ManifestSignatureInvalid).is_err());

    // Invalid base64 / non-JSON header + EdDSA wrong sig length & corrupted EdDSA sig + bad schema T
    assert!(
        verify_jws_jcs::<Value>(
            "bm90LWpzb24.e30.AAAA",
            JWS_TYP_MANIFEST,
            std::slice::from_ref(&ed_key),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );
    let valid_ed = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "k-ed",
        JwsAlg::EdDSA,
        &ed_priv,
        r#"{"x":1}"#,
    )
    .unwrap();
    let p: Vec<&str> = valid_ed.split('.').collect();
    assert!(
        verify_jws_jcs::<Value>(
            &format!("{}.{}.AAAA", p[0], p[1]),
            JWS_TYP_MANIFEST,
            std::slice::from_ref(&ed_key),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );
    let mut bad_ed_sig = URL_SAFE_NO_PAD.decode(p[2].as_bytes()).unwrap();
    bad_ed_sig[0] ^= 0x01;
    assert!(
        verify_jws_jcs::<Value>(
            &format!("{}.{}.{}", p[0], p[1], URL_SAFE_NO_PAD.encode(bad_ed_sig)),
            JWS_TYP_MANIFEST,
            std::slice::from_ref(&ed_key),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );
    assert!(
        verify_jws_jcs::<Manifest>(
            &valid_ed,
            JWS_TYP_MANIFEST,
            std::slice::from_ref(&ed_key),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );

    // Quarantine validate_quarantine_value error branches for bool/int/enum/pattern/array/object/required
    let q_obj = compile_quarantine_schema(&json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["b", "i", "e", "p", "a", "nested"],
        "properties": {
            "b": { "type": "boolean" },
            "i": { "type": "integer", "minimum": 1, "maximum": 5 },
            "e": { "type": "string", "enum": ["x", "y"] },
            "p": { "type": "string", "pattern": "^[a-z]+$" },
            "a": { "type": "array", "maxItems": 2, "items": { "type": "boolean" } },
            "nested": { "type": "object", "additionalProperties": false, "properties": { "ok": { "type": "boolean" } } }
        }
    })).unwrap();
    assert!(validate_quarantine_value(&q_obj, &json!([])).is_err());
    assert!(validate_quarantine_value(&q_obj, &json!({})).is_err());
    for bad_val in [
        json!({"b":1,"i":2,"e":"x","p":"a","a":[true],"nested":{"ok":true}}),
        json!({"b":true,"i":1.5,"e":"x","p":"a","a":[true],"nested":{"ok":true}}),
        json!({"b":true,"i":2,"e":9,"p":"a","a":[true],"nested":{"ok":true}}),
        json!({"b":true,"i":2,"e":"x","p":9,"a":[true],"nested":{"ok":true}}),
        json!({"b":true,"i":2,"e":"x","p":"a","a":"not-arr","nested":{"ok":true}}),
        json!({"b":true,"i":2,"e":"x","p":"a","a":[true],"nested":"not-obj"}),
    ] {
        assert!(validate_quarantine_value(&q_obj, &bad_val).is_err());
    }

    // Zone extract non-wildcard Clean & missing/unmapped, plus out-of-bounds array index
    let zm = BTreeMap::from([("acct1".into(), "Client_A".into())]);
    let z2c = BTreeMap::from([("Client_A".into(), "clients".into())]);
    assert_eq!(
        extract_precall_zone("/items/9/acct", &json!({"items":[]}), &zm).unwrap(),
        None
    );
    assert_eq!(
        inspect_two_phase_response(
            "/acct",
            &zm,
            &BTreeMap::new(),
            &[],
            &z2c,
            Some("Client_A"),
            4096,
            br#"{"acct":"acct1"}"#
        ),
        ResponseInspectResult::Clean {
            observed_zones: vec!["Client_A".into()],
            effective_zone: Some("Client_A".into())
        }
    );
    assert_eq!(
        inspect_two_phase_response(
            "/acct",
            &zm,
            &BTreeMap::new(),
            &[],
            &z2c,
            None,
            4096,
            br#"{"other":"x"}"#
        ),
        ResponseInspectResult::Conflict {
            observed_zones: vec![],
            denial_code: DenialCode::UntaggedMultitenantResponse
        }
    );
    assert_eq!(
        inspect_two_phase_response(
            "/acct",
            &zm,
            &BTreeMap::new(),
            &[],
            &z2c,
            None,
            4096,
            br#"{"acct":"unknown"}"#
        ),
        ResponseInspectResult::Conflict {
            observed_zones: vec![],
            denial_code: DenialCode::UntaggedMultitenantResponse
        }
    );

    // Manifest compiler rejection branches + verify_manifest_only malformed
    let base_tb = TrustBundle {
        schema_version: "2.0".into(),
        bundle_id: "b".into(),
        manifest_signers: vec![ed_key.clone()],
        policy_signers: vec![SignerKey {
            kid: "k-p".into(),
            ..ed_key.clone()
        }],
        approval_signers: vec![],
        ledger_verifiers: vec![SignerKey {
            kid: "k-l".into(),
            issuer_id: Some("svc".into()),
            ..es_key
        }],
    };
    let bad_vm = verify_manifest_only(&base_tb, "invalid.jws.str", now);
    assert!(!bad_vm.valid);

    let (m_priv2, m_jwk2) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (p_priv2, p_jwk2) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (w_priv2, w_jwk2) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let tb2 = TrustBundle {
        schema_version: "2.0".into(),
        bundle_id: "b2".into(),
        manifest_signers: vec![SignerKey {
            kid: "m2".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&m_jwk2).unwrap(),
            not_after,
            issuer_id: None,
        }],
        policy_signers: vec![SignerKey {
            kid: "p2".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&p_jwk2).unwrap(),
            not_after,
            issuer_id: None,
        }],
        approval_signers: vec![],
        ledger_verifiers: vec![SignerKey {
            kid: "l2".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&ed_jwk).unwrap(),
            not_after,
            issuer_id: Some("svc".into()),
        }],
    };
    let tb2_json = serde_json::to_string(&tb2).unwrap();

    let mut base_m = Manifest {
        schema_uri: None,
        schema_version: "2.0".into(),
        bundle_epoch: 5,
        revocation_epoch: 2,
        exp: now + 1000,
        coi_groups: BTreeMap::from([(
            "clients".into(),
            vec!["Client_A".into(), "Client_B".into()],
        )]),
        quarantine_schemas: BTreeMap::from([("q".into(), json!({"type":"boolean"}))]),
        tool_registry: BTreeMap::from([(
            "t_static".into(),
            ToolSpec {
                sensitivity: "public".into(),
                adds_taints: vec![],
                egress_class: "none".into(),
                mutation_class: "none".into(),
                allow_private_egress: false,
                max_response_bytes: None,
                remote_aud: None,
                zone_mode: ZoneMode::Static {
                    zone: "Client_A".into(),
                },
            },
        )]),
        agents: BTreeMap::from([(
            "lead".into(),
            AgentCharter {
                identities: vec![SignerKey {
                    kid: "w2".into(),
                    alg: JwsAlg::EdDSA,
                    jwk: serde_json::from_str(&w_jwk2).unwrap(),
                    not_after,
                    issuer_id: None,
                }],
                enforcement_mode: EnforcementMode::Enforce,
                shadow_expires_at: None,
                store_mode: None,
                allowed_tools: vec!["t_static".into()],
                allowed_zones: vec!["Client_A".into(), "Client_B".into()],
                allowed_egress_classes: vec!["none".into()],
                allowed_mutation_classes: vec!["none".into()],
                allowed_quarantine_schemas: vec!["q".into()],
                require_quarantined_return: false,
                allow_ephemeral_children: false,
                max_depth: 1,
                max_quarantined_returns_per_session: 4,
                max_quarantined_return_bytes: 512,
            },
        )]),
    };

    let good_m_jws = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m2",
        JwsAlg::EdDSA,
        &m_priv2,
        &serde_json::to_string(&base_m).unwrap(),
    )
    .unwrap();
    let good_pol = PolicyPayload {
        schema_version: "2.0".into(),
        bundle_epoch: 5,
        revocation_epoch: 2,
        exp: now + 1000,
        cedar_schema_sha256: canonical_cedar_schema_sha256(),
        cedar_policies: r#"permit(principal, action == Kest::Action::"ToolCall", resource);"#
            .into(),
    };
    let good_p_jws = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p2",
        JwsAlg::EdDSA,
        &p_priv2,
        &serde_json::to_string(&good_pol).unwrap(),
    )
    .unwrap();

    // from_bundles failures: bad TrustBundle JSON, expired signer, bad policy schema_version/exp/syntax
    assert!(CompiledBundle::from_bundles("{bad", &good_m_jws, &good_p_jws, now).is_err());
    assert!(
        CompiledBundle::from_bundles(&tb2_json, &good_m_jws, &good_p_jws, not_after + 1).is_err()
    );
    let mut bad_pol = good_pol.clone();
    bad_pol.schema_version = "1.0".into();
    let bad_p1 = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p2",
        JwsAlg::EdDSA,
        &p_priv2,
        &serde_json::to_string(&bad_pol).unwrap(),
    )
    .unwrap();
    assert_eq!(
        CompiledBundle::from_bundles(&tb2_json, &good_m_jws, &bad_p1, now)
            .expect_err("pol schema_ver")
            .code,
        DenialCode::PolicySignatureInvalid
    );
    bad_pol.schema_version = "2.0".into();
    bad_pol.exp = now - 1;
    let bad_p2 = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p2",
        JwsAlg::EdDSA,
        &p_priv2,
        &serde_json::to_string(&bad_pol).unwrap(),
    )
    .unwrap();
    assert_eq!(
        CompiledBundle::from_bundles(&tb2_json, &good_m_jws, &bad_p2, now)
            .expect_err("pol exp")
            .code,
        DenialCode::ManifestExpired
    );
    bad_pol.exp = now + 1000;
    bad_pol.cedar_policies = "invalid cedar {".into();
    let bad_p3 = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p2",
        JwsAlg::EdDSA,
        &p_priv2,
        &serde_json::to_string(&bad_pol).unwrap(),
    )
    .unwrap();
    assert_eq!(
        CompiledBundle::from_bundles(&tb2_json, &good_m_jws, &bad_p3, now)
            .expect_err("pol syntax")
            .code,
        DenialCode::PolicySignatureInvalid
    );
    bad_pol.cedar_policies = r#"permit(principal, action == Kest::Action::"ToolCall", resource) when { context.missing_attr };"#.into();
    let bad_p4 = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p2",
        JwsAlg::EdDSA,
        &p_priv2,
        &serde_json::to_string(&bad_pol).unwrap(),
    )
    .unwrap();
    assert_eq!(
        CompiledBundle::from_bundles(&tb2_json, &good_m_jws, &bad_p4, now)
            .expect_err("cedar validate")
            .code,
        DenialCode::PolicySignatureInvalid
    );

    // Bad manifest variants: schema_version, empty identities, bad static zone
    let mut bad_m = base_m.clone();
    bad_m.schema_version = "1.0".into();
    let bm1 = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m2",
        JwsAlg::EdDSA,
        &m_priv2,
        &serde_json::to_string(&bad_m).unwrap(),
    )
    .unwrap();
    assert!(!verify_manifest_only(&tb2, &bm1, now).valid);
    base_m.agents.get_mut("lead").unwrap().identities.clear();
    let bm2 = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m2",
        JwsAlg::EdDSA,
        &m_priv2,
        &serde_json::to_string(&base_m).unwrap(),
    )
    .unwrap();
    assert!(!verify_manifest_only(&tb2, &bm2, now).valid);

    // Engine & invariants extra branches: unknown scope_id, enforce observed_zones conflict, locked HandoffOut/Inspect/ResultReturn/HandoffIn
    let bundle = CompiledBundle::from_bundles(&tb2_json, &good_m_jws, &good_p_jws, now).unwrap();
    let mut snap = SessionSnapshot {
        local_agent_id: "lead".into(),
        session_id: "s2".into(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"g2"),
        state_version: 1,
        pinned_manifest_digest: bundle.validated_manifest.manifest_digest.clone(),
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 5,
        is_locked: false,
        scope_taints: BTreeMap::new(),
        scope_parents: BTreeMap::from([("root".into(), None)]),
        scope_limits: BTreeMap::from([(
            "root".into(),
            ScopeLimitRecord {
                agent_id: "lead".into(),
                effective_limits: EffectiveLimitsStub::from_snap_manual(&bundle),
                remaining_depth: 1,
            },
        )]),
        coi_locks: BTreeMap::new(),
        observed_zones: vec!["Client_A".into(), "Client_B".into()],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    };

    // Observed zones conflict in enforce triggers SESSION_LOCKED
    let tc_locked_obs = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e-obs".into(),
            scope_id: "root".into(),
            tool_id: "t_static".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(tc_locked_obs.denial_code, Some(DenialCode::SessionLocked));
    assert!(tc_locked_obs.state_mutations.lock_session);

    // Unknown scope_id
    let tc_bad_scope = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e-sc".into(),
            scope_id: "missing-scope".into(),
            tool_id: "t_static".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(
        tc_bad_scope.denial_code,
        Some(DenialCode::ManifestCeilingExceeded)
    );

    // Locked paths across Inspect, HandoffOut, HandoffIn, ResultReturn
    snap.is_locked = true;
    assert_eq!(
        bundle
            .evaluate(
                now,
                &snap,
                &KernelEvent::ToolResponseInspect {
                    entry_id: "r1".into(),
                    scope_id: "root".into(),
                    tool_id: "t_static".into(),
                    pre_scoped_zone: None,
                    response_bytes: vec![],

                    kest_receipt_jws: None,
                    expected_remote_aud: None,
                    expected_pop_jti: None,
                    expected_request_sha256: None,
                },
                &RawProofs::default()
            )
            .denial_code,
        Some(DenialCode::SessionLocked)
    );
    assert_eq!(
        bundle
            .evaluate(
                now,
                &snap,
                &KernelEvent::HandoffOut {
                    entry_id: "h1".into(),
                    issuer_agent_id: "lead".into(),
                    signer_kid: "w2".into(),
                    signer_alg: JwsAlg::EdDSA,
                    parent_scope_id: "root".into(),
                    child_scope_id: "c1".into(),
                    subject_agent_id: Some("lead".into()),
                    ephemeral_bounds: None,
                    ttl_seconds: 60,
                },
                &RawProofs::default()
            )
            .denial_code,
        Some(DenialCode::SessionLocked)
    );
    assert_eq!(
        bundle
            .evaluate(
                now,
                &snap,
                &KernelEvent::HandoffIn {
                    entry_id: "hi".into(),
                    target_aud: "local".into(),
                    expected_pop_sha256: "0".repeat(64),
                    lineage_jws: "a.b.c".into(),
                    local_charter_limits: snap.scope_limits["root"].effective_limits.clone(),
                },
                &RawProofs::default()
            )
            .denial_code,
        Some(DenialCode::SessionLocked)
    );
    assert_eq!(
        bundle
            .evaluate(
                now,
                &snap,
                &KernelEvent::ResultReturn {
                    entry_id: "rr".into(),
                    parent_scope_id: "root".into(),
                    child_scope_id: "c1".into(),
                    quarantine_schema_id: None,
                    payload_json: None,
                },
                &RawProofs::default()
            )
            .denial_code,
        Some(DenialCode::SessionLocked)
    );

    // Witness mismatch in ledger verification
    let peer_claims = LedgerEntryClaims {
        schema_version: "2.0".into(),
        kid: "l2".into(),
        issuer_id: "svc".into(),
        entry_id: "p0".into(),
        parent_hashes: vec![],
        session_id: "sp".into(),
        scope_id: "root".into(),
        seq: 0,
        event_kind: "INTENT".into(),
        action_kind: "ToolCall".into(),
        denial_code: None,
        tool_id: None,
        zone_id: None,
        bundle_epoch: 5,
        manifest_digest: "m".into(),
        enforcement_mode: EnforcementMode::Enforce,
        matched_cedar_rule_ids: vec![],
        payload_sha256: sha256_hex(b"p"),
        approval_jti: None,
        approver_kid: None,
        witnessed_peer: None,
        created_at_utc: now,
    };
    let peer_jws = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l2",
        JwsAlg::EdDSA,
        &ed_priv,
        &serde_json::to_string(&peer_claims).unwrap(),
    )
    .unwrap();
    let local_claims = LedgerEntryClaims {
        entry_id: "l0".into(),
        session_id: "sl".into(),
        parent_hashes: vec!["a".repeat(64)],
        witnessed_peer: Some(kest_kernel::WitnessedPeer {
            session_id: "sp".into(),
            entry_id: "p0".into(),
            tip_hash: "a".repeat(64),
        }),
        ..peer_claims
    };
    let local_jws = sign_jws_jcs(
        JWS_TYP_ENTRY,
        "l2",
        JwsAlg::EdDSA,
        &ed_priv,
        &serde_json::to_string(&local_claims).unwrap(),
    )
    .unwrap();
    let w_mismatch = verify_ledger_chain(
        &tb2,
        &[local_jws],
        &[vec![peer_jws, "bad.witness.jws".into()]],
    )
    .unwrap();
    assert!(!w_mismatch.merkle_verified);
    assert!(w_mismatch.witness_checks.iter().any(|w| !w.verified));

    // Also test non-canonical via raw ED signature + unused imports keep clean
    let sk_dummy = ed25519_dalek::SigningKey::from_pkcs8_pem(&w_priv2).unwrap();
    let _ = sk_dummy.sign(b"test");
    let _ = p256::ecdsa::SigningKey::from_pkcs8_pem(&ed_priv).is_err();
    let _ = URL_SAFE_NO_PAD.encode(b"ok");
}

struct EffectiveLimitsStub;
impl EffectiveLimitsStub {
    fn from_snap_manual(bundle: &CompiledBundle) -> kest_kernel::EffectiveLimits {
        kest_kernel::manifest::charter_to_effective_limits(
            "lead",
            &bundle.validated_manifest.manifest.agents["lead"],
            &bundle.validated_manifest.manifest_digest,
        )
    }
}

#[test]
fn extra_manifest_crypto_engine_paths() {
    let now = 1_700_000_000;
    let not_after = 1_800_000_000;

    // Invalid P-256 curve point (all zeros) & sign_jws_jcs bad payload JSON
    assert!(
        validate_public_jwk(
            JwsAlg::ES256,
            &json!({"kty":"EC","crv":"P-256","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}),
            DenialCode::ManifestSignatureInvalid
        )
        .is_err()
    );
    let (m_priv, m_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (p_priv, p_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (w_priv, w_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    assert!(sign_jws_jcs(JWS_TYP_MANIFEST, "m", JwsAlg::EdDSA, &m_priv, "{bad-json").is_err());

    let m_key = SignerKey {
        kid: "m".into(),
        alg: JwsAlg::EdDSA,
        jwk: serde_json::from_str(&m_jwk).unwrap(),
        not_after,
        issuer_id: None,
    };
    let p_key = SignerKey {
        kid: "p".into(),
        alg: JwsAlg::EdDSA,
        jwk: serde_json::from_str(&p_jwk).unwrap(),
        not_after,
        issuer_id: None,
    };
    let w_key = SignerKey {
        kid: "w".into(),
        alg: JwsAlg::EdDSA,
        jwk: serde_json::from_str(&w_jwk).unwrap(),
        not_after,
        issuer_id: None,
    };
    let tb = TrustBundle {
        schema_version: "2.0".into(),
        bundle_id: "b".into(),
        manifest_signers: vec![m_key.clone()],
        policy_signers: vec![p_key],
        approval_signers: vec![],
        ledger_verifiers: vec![],
    };
    let tb_json = serde_json::to_string(&tb).unwrap();

    // Manifest compiler edge rejections
    let base_m = Manifest {
        schema_uri: None,
        schema_version: "2.0".into(),
        bundle_epoch: 1,
        revocation_epoch: 1,
        exp: now + 1000,
        coi_groups: BTreeMap::from([(
            "clients".into(),
            vec!["Client_A".into(), "Client_B".into()],
        )]),
        quarantine_schemas: BTreeMap::from([("q".into(), json!({"type":"boolean"}))]),
        tool_registry: BTreeMap::from([(
            "ping".into(),
            ToolSpec {
                sensitivity: "public".into(),
                adds_taints: vec![],
                egress_class: "none".into(),
                mutation_class: "none".into(),
                allow_private_egress: false,
                max_response_bytes: None,
                remote_aud: None,
                zone_mode: ZoneMode::Static {
                    zone: "Client_A".into(),
                },
            },
        )]),
        agents: BTreeMap::from([(
            "lead".into(),
            AgentCharter {
                identities: vec![w_key.clone()],
                enforcement_mode: EnforcementMode::Shadow,
                shadow_expires_at: Some(now + 10),
                store_mode: None,
                allowed_tools: vec!["ping".into()],
                allowed_zones: vec!["Client_A".into(), "Client_B".into()],
                allowed_egress_classes: vec!["none".into()],
                allowed_mutation_classes: vec!["none".into()],
                allowed_quarantine_schemas: vec!["q".into()],
                require_quarantined_return: false,
                allow_ephemeral_children: false,
                max_depth: 1,
                max_quarantined_returns_per_session: 4,
                max_quarantined_return_bytes: 512,
            },
        )]),
    };

    for mut bad_m in [
        {
            let mut x = base_m.clone();
            x.coi_groups.insert("".into(), vec!["Z".into()]);
            x
        },
        {
            let mut x = base_m.clone();
            x.quarantine_schemas
                .insert("*".into(), json!({"type":"boolean"}));
            x
        },
        {
            let mut x = base_m.clone();
            let spec = x.tool_registry["ping"].clone();
            x.tool_registry.insert("*".into(), spec);
            x
        },
        {
            let mut x = base_m.clone();
            x.tool_registry.get_mut("ping").unwrap().zone_mode =
                ZoneMode::Static { zone: "*".into() };
            x
        },
        {
            let mut x = base_m.clone();
            let c = x.agents["lead"].clone();
            x.agents.insert("*".into(), c);
            x
        },
        {
            let mut x = base_m.clone();
            x.agents.get_mut("lead").unwrap().identities.push(w_key);
            x
        },
    ] {
        let mj = sign_jws_jcs(
            JWS_TYP_MANIFEST,
            "m",
            JwsAlg::EdDSA,
            &m_priv,
            &serde_json::to_string(&bad_m).unwrap(),
        )
        .unwrap();
        assert!(!verify_manifest_only(&tb, &mj, now).valid);
        bad_m.bundle_epoch = 2;
    }

    // signer not_after exceeded on validate_and_compile_manifest
    assert_eq!(
        kest_kernel::manifest::validate_and_compile_manifest(
            base_m.clone(),
            "d".into(),
            not_after + 1,
            &m_key,
        )
        .expect_err("not_after")
        .code,
        DenialCode::ManifestSignatureInvalid
    );

    // Shadow expiry on ToolResponseInspect, HandoffOut, ResultReturn + ResultReturn None payload + HandoffIn edge denials
    let m_jws = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m",
        JwsAlg::EdDSA,
        &m_priv,
        &serde_json::to_string(&base_m).unwrap(),
    )
    .unwrap();
    let pol = PolicyPayload {
        schema_version: "2.0".into(),
        bundle_epoch: 1,
        revocation_epoch: 1,
        exp: now + 1000,
        cedar_schema_sha256: canonical_cedar_schema_sha256(),
        cedar_policies: r#"
permit(principal, action == Kest::Action::"ToolCall", resource);
permit(principal, action == Kest::Action::"HandoffOut", resource);
"#
        .into(),
    };
    let p_jws = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p",
        JwsAlg::EdDSA,
        &p_priv,
        &serde_json::to_string(&pol).unwrap(),
    )
    .unwrap();
    let bundle = CompiledBundle::from_bundles(&tb_json, &m_jws, &p_jws, now).unwrap();
    let mut snap = SessionSnapshot {
        local_agent_id: "lead".into(),
        session_id: "s-shd".into(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"g"),
        state_version: 1,
        pinned_manifest_digest: bundle.validated_manifest.manifest_digest.clone(),
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 1,
        is_locked: false,
        scope_taints: BTreeMap::new(),
        scope_parents: BTreeMap::from([("root".into(), None), ("c".into(), Some("root".into()))]),
        scope_limits: BTreeMap::from([
            (
                "root".into(),
                ScopeLimitRecord {
                    agent_id: "lead".into(),
                    effective_limits: EffectiveLimitsStub::from_snap_manual(&bundle),
                    remaining_depth: 1,
                },
            ),
            (
                "c".into(),
                ScopeLimitRecord {
                    agent_id: "lead".into(),
                    effective_limits: EffectiveLimitsStub::from_snap_manual(&bundle),
                    remaining_depth: 0,
                },
            ),
        ]),
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    };

    // Expired shadow on ToolResponseInspect, HandoffOut, ResultReturn
    assert_eq!(
        bundle
            .evaluate(
                now + 11,
                &snap,
                &KernelEvent::ToolResponseInspect {
                    entry_id: "e1".into(),
                    scope_id: "root".into(),
                    tool_id: "ping".into(),
                    pre_scoped_zone: None,
                    response_bytes: vec![],

                    kest_receipt_jws: None,
                    expected_remote_aud: None,
                    expected_pop_jti: None,
                    expected_request_sha256: None,
                },
                &RawProofs::default(),
            )
            .denial_code,
        Some(DenialCode::ShadowWindowExpired)
    );
    assert_eq!(
        bundle
            .evaluate(
                now + 11,
                &snap,
                &KernelEvent::HandoffOut {
                    entry_id: "e2".into(),
                    issuer_agent_id: "lead".into(),
                    signer_kid: "w".into(),
                    signer_alg: JwsAlg::EdDSA,
                    parent_scope_id: "root".into(),
                    child_scope_id: "c1".into(),
                    subject_agent_id: Some("lead".into()),
                    ephemeral_bounds: None,
                    ttl_seconds: 60,
                },
                &RawProofs::default(),
            )
            .denial_code,
        Some(DenialCode::ShadowWindowExpired)
    );
    assert_eq!(
        bundle
            .evaluate(
                now + 11,
                &snap,
                &KernelEvent::ResultReturn {
                    entry_id: "e3".into(),
                    parent_scope_id: "root".into(),
                    child_scope_id: "c".into(),
                    quarantine_schema_id: None,
                    payload_json: None,
                },
                &RawProofs::default(),
            )
            .denial_code,
        Some(DenialCode::ShadowWindowExpired)
    );

    // Quarantined ResultReturn with None payload & wrong parent_scope
    assert_eq!(
        bundle
            .evaluate(
                now,
                &snap,
                &KernelEvent::ResultReturn {
                    entry_id: "e4".into(),
                    parent_scope_id: "root".into(),
                    child_scope_id: "c".into(),
                    quarantine_schema_id: Some("q".into()),
                    payload_json: None,
                },
                &RawProofs::default(),
            )
            .denial_code,
        Some(DenialCode::UpwardTaintRejected)
    );
    assert_eq!(
        bundle
            .evaluate(
                now,
                &snap,
                &KernelEvent::ResultReturn {
                    entry_id: "e5".into(),
                    parent_scope_id: "root".into(),
                    child_scope_id: "unknown".into(),
                    quarantine_schema_id: None,
                    payload_json: None,
                },
                &RawProofs::default(),
            )
            .denial_code,
        Some(DenialCode::UpwardTaintRejected)
    );

    // HandoffIn unknown issuer, bad b64, future iat, wrong aud
    assert_eq!(
        bundle
            .evaluate(
                now,
                &snap,
                &KernelEvent::HandoffIn {
                    entry_id: "hi1".into(),
                    target_aud: "local".into(),
                    expected_pop_sha256: "0".repeat(64),
                    lineage_jws: "hdr.!!!.sig".into(),
                    local_charter_limits: snap.scope_limits["root"].effective_limits.clone(),
                },
                &RawProofs::default(),
            )
            .denial_code,
        Some(DenialCode::ManifestPopFailed)
    );

    let future_lin = LineageClaims {
        schema_version: "2.0".into(),
        kid: "w".into(),
        issuer_agent_id: "lead".into(),
        subject_agent_id: "lead".into(),
        scope_id: "c".into(),
        parent_scope_id: Some("root".into()),
        session_id: "s-shd".into(),
        parent_entry_id: "e0".into(),
        tip_hash: sha256_hex(b"t"),
        state_version: 2,
        bundle_epoch: 1,
        revocation_epoch: 1,
        effective_limits: snap.scope_limits["root"].effective_limits.clone(),
        taints: vec![],
        coi_locks: BTreeMap::new(),
        depth: 1,
        iat: now + 100,
        exp: now + 300,
    };
    let future_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "w",
        JwsAlg::EdDSA,
        &w_priv,
        &serde_json::to_string(&future_lin).unwrap(),
    )
    .unwrap();
    assert_eq!(
        bundle
            .evaluate(
                now,
                &snap,
                &KernelEvent::HandoffIn {
                    entry_id: "hi2".into(),
                    target_aud: "local".into(),
                    expected_pop_sha256: "0".repeat(64),
                    lineage_jws: future_jws,
                    local_charter_limits: snap.scope_limits["root"].effective_limits.clone(),
                },
                &RawProofs::default(),
            )
            .denial_code,
        Some(DenialCode::ManifestPopFailed)
    );

    // Non-shadow conflicting observed_zones -> SESSION_LOCKED during HandoffIn
    let mut enforce_m = base_m;
    enforce_m.agents.get_mut("lead").unwrap().enforcement_mode = EnforcementMode::Enforce;
    enforce_m.agents.get_mut("lead").unwrap().shadow_expires_at = None;
    let em_jws = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m",
        JwsAlg::EdDSA,
        &m_priv,
        &serde_json::to_string(&enforce_m).unwrap(),
    )
    .unwrap();
    let e_bundle = CompiledBundle::from_bundles(&tb_json, &em_jws, &p_jws, now).unwrap();
    snap.observed_zones = vec!["Client_A".into(), "Client_B".into()];
    let mut lin_ok = future_lin;
    lin_ok.iat = now;
    lin_ok.effective_limits = EffectiveLimitsStub::from_snap_manual(&e_bundle);
    let lin_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "w",
        JwsAlg::EdDSA,
        &w_priv,
        &serde_json::to_string(&lin_ok).unwrap(),
    )
    .unwrap();
    let pop = PopClaims {
        schema_version: "2.0".into(),
        kid: "w".into(),
        agent_id: "lead".into(),
        aud: "local".into(),
        manifest_digest: e_bundle.validated_manifest.manifest_digest.clone(),
        request_sha256: sha256_hex(b"r"),
        iat: now,
        exp: now + 60,
        jti: "pop-z".into(),
    };
    let pop_jws = sign_jws_jcs(
        JWS_TYP_POP,
        "w",
        JwsAlg::EdDSA,
        &w_priv,
        &serde_json::to_string(&pop).unwrap(),
    )
    .unwrap();
    let obs_err = e_bundle.evaluate(
        now,
        &snap,
        &KernelEvent::HandoffIn {
            entry_id: "hi3".into(),
            target_aud: "local".into(),
            expected_pop_sha256: sha256_hex(b"r"),
            lineage_jws: lin_jws,
            local_charter_limits: EffectiveLimitsStub::from_snap_manual(&e_bundle),
        },
        &RawProofs {
            pop_jws: Some(pop_jws),
            max_bundle_epoch: 1,
            max_revocation_epoch: 1,
            ..Default::default()
        },
    );
    assert_eq!(obs_err.denial_code, Some(DenialCode::SessionLocked));
}

#[test]
fn carbon_security_regressions_blocking1_and_majors() {
    use std::collections::BTreeSet;

    let now = 1_700_000_000;
    let not_after = 1_800_000_000;
    let (m_priv, m_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (p_priv, p_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (a_priv, a_jwk) = generate_keypair(JwsAlg::ES256).unwrap();
    let (low_priv, low_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (_, high_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();

    let tb = TrustBundle {
        schema_version: "2.0".into(),
        bundle_id: "b-sec".into(),
        manifest_signers: vec![SignerKey {
            kid: "m1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&m_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        policy_signers: vec![SignerKey {
            kid: "p1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&p_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        approval_signers: vec![SignerKey {
            kid: "a1".into(),
            alg: JwsAlg::ES256,
            jwk: serde_json::from_str(&a_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        ledger_verifiers: vec![],
    };
    let tb_json = serde_json::to_string(&tb).unwrap();

    let zm = BTreeMap::from([
        ("a".into(), "Client_A".into()),
        ("b".into(), "Client_B".into()),
    ]);
    let manifest = Manifest {
        schema_uri: None,
        schema_version: "2.0".into(),
        bundle_epoch: 10,
        revocation_epoch: 3,
        exp: now + 1000,
        coi_groups: BTreeMap::from([(
            "clients".into(),
            vec!["Client_A".into(), "Client_B".into()],
        )]),
        quarantine_schemas: BTreeMap::new(),
        tool_registry: BTreeMap::from([
            (
                "low_tool".into(),
                ToolSpec {
                    sensitivity: "public".into(),
                    adds_taints: vec![],
                    egress_class: "none".into(),
                    mutation_class: "none".into(),
                    allow_private_egress: false,
                    max_response_bytes: None,
                    remote_aud: None,
                    zone_mode: ZoneMode::None,
                },
            ),
            (
                "high_tool".into(),
                ToolSpec {
                    sensitivity: "sensitive".into(),
                    adds_taints: vec!["sensitive_data".into()],
                    egress_class: "none".into(),
                    mutation_class: "privileged_mutation".into(),
                    allow_private_egress: false,
                    max_response_bytes: None,
                    remote_aud: None,
                    zone_mode: ZoneMode::None,
                },
            ),
            (
                "unscoped_crm".into(),
                ToolSpec {
                    sensitivity: "sensitive".into(),
                    adds_taints: vec!["sensitive_data".into()],
                    egress_class: "none".into(),
                    mutation_class: "none".into(),
                    allow_private_egress: false,
                    max_response_bytes: None,
                    remote_aud: None,
                    zone_mode: ZoneMode::TwoPhase {
                        request_arg_pointer: "/acct".into(),
                        require_precall_scope: false,
                        pointer: "/rows/*/acct".into(),
                        zone_map: zm,
                        max_response_bytes: None,
                    },
                },
            ),
            (
                "strict_crm".into(),
                ToolSpec {
                    sensitivity: "sensitive".into(),
                    adds_taints: vec!["sensitive_data".into()],
                    egress_class: "none".into(),
                    mutation_class: "none".into(),
                    allow_private_egress: false,
                    max_response_bytes: None,
                    remote_aud: None,
                    zone_mode: ZoneMode::TwoPhase {
                        request_arg_pointer: "/acct".into(),
                        require_precall_scope: true,
                        pointer: "/rows/*/acct".into(),
                        zone_map: BTreeMap::from([("a".into(), "Client_A".into())]),
                        max_response_bytes: None,
                    },
                },
            ),
        ]),
        agents: BTreeMap::from([
            (
                "low-priv".into(),
                AgentCharter {
                    identities: vec![SignerKey {
                        kid: "low-k1".into(),
                        alg: JwsAlg::EdDSA,
                        jwk: serde_json::from_str(&low_jwk).unwrap(),
                        not_after,
                        issuer_id: None,
                    }],
                    enforcement_mode: EnforcementMode::Enforce,
                    shadow_expires_at: None,
                    store_mode: None,
                    allowed_tools: vec!["low_tool".into()],
                    allowed_zones: vec!["Client_A".into()],
                    allowed_egress_classes: vec!["none".into()],
                    allowed_mutation_classes: vec!["none".into()],
                    allowed_quarantine_schemas: vec![],
                    require_quarantined_return: true,
                    allow_ephemeral_children: false,
                    max_depth: 0,
                    max_quarantined_returns_per_session: 4,
                    max_quarantined_return_bytes: 512,
                },
            ),
            (
                "high-priv".into(),
                AgentCharter {
                    identities: vec![SignerKey {
                        kid: "high-k1".into(),
                        alg: JwsAlg::EdDSA,
                        jwk: serde_json::from_str(&high_jwk).unwrap(),
                        not_after,
                        issuer_id: None,
                    }],
                    enforcement_mode: EnforcementMode::Shadow,
                    shadow_expires_at: Some(now + 500),
                    store_mode: None,
                    allowed_tools: vec![
                        "low_tool".into(),
                        "high_tool".into(),
                        "unscoped_crm".into(),
                        "strict_crm".into(),
                    ],
                    allowed_zones: vec!["Client_A".into(), "Client_B".into()],
                    allowed_egress_classes: vec!["none".into()],
                    allowed_mutation_classes: vec!["none".into(), "privileged_mutation".into()],
                    allowed_quarantine_schemas: vec![],
                    require_quarantined_return: false,
                    allow_ephemeral_children: true,
                    max_depth: 4,
                    max_quarantined_returns_per_session: 4,
                    max_quarantined_return_bytes: 512,
                },
            ),
        ]),
    };

    let m_jws = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m1",
        JwsAlg::EdDSA,
        &m_priv,
        &serde_json::to_string(&manifest).unwrap(),
    )
    .unwrap();
    let pol = PolicyPayload {
        schema_version: "2.0".into(),
        bundle_epoch: 10,
        revocation_epoch: 3,
        exp: now + 1000,
        cedar_schema_sha256: canonical_cedar_schema_sha256(),
        cedar_policies: r#"
permit(principal, action == Kest::Action::"ToolCall", resource);
permit(principal, action == Kest::Action::"HandoffOut", resource);
"#
        .into(),
    };
    let p_jws = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p1",
        JwsAlg::EdDSA,
        &p_priv,
        &serde_json::to_string(&pol).unwrap(),
    )
    .unwrap();
    let bundle = CompiledBundle::from_bundles(&tb_json, &m_jws, &p_jws, now).unwrap();
    let m_digest = bundle.validated_manifest.manifest_digest.clone();
    let req_hash = sha256_hex(b"req");

    let mut high_snap = SessionSnapshot {
        local_agent_id: "high-priv".into(),
        session_id: "sess-sec".into(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"g"),
        state_version: 5,
        pinned_manifest_digest: m_digest.clone(),
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 10,
        is_locked: false,
        scope_taints: BTreeMap::from([(
            "root".into(),
            BTreeMap::from([("untrusted_input".into(), 2)]),
        )]),
        scope_parents: BTreeMap::from([("root".into(), None)]),
        scope_limits: BTreeMap::from([(
            "root".into(),
            ScopeLimitRecord {
                agent_id: "high-priv".into(),
                effective_limits: kest_kernel::manifest::charter_to_effective_limits(
                    "high-priv",
                    &manifest.agents["high-priv"],
                    &m_digest,
                ),
                remaining_depth: 4,
            },
        )]),
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    };

    let pop = PopClaims {
        schema_version: "2.0".into(),
        kid: "low-k1".into(),
        agent_id: "low-priv".into(),
        aud: "local".into(),
        manifest_digest: m_digest.clone(),
        request_sha256: req_hash.clone(),
        iat: now,
        exp: now + 60,
        jti: "low-pop-1".into(),
    };
    let pop_jws = sign_jws_jcs(
        JWS_TYP_POP,
        "low-k1",
        JwsAlg::EdDSA,
        &low_priv,
        &serde_json::to_string(&pop).unwrap(),
    )
    .unwrap();

    // 1. BLOCKING #1a: Forged lineage_chain omitting issuer_agent_id ("low-priv") is rejected
    let spoofed_chain_claims = LineageClaims {
        schema_version: "2.0".into(),
        kid: "low-k1".into(),
        issuer_agent_id: "low-priv".into(),
        subject_agent_id: "high-priv".into(),
        scope_id: "fresh-child".into(),
        parent_scope_id: Some("root".into()),
        session_id: "sess-sec".into(),
        parent_entry_id: "e-sp".into(),
        tip_hash: sha256_hex(b"t"),
        state_version: 5,
        bundle_epoch: 10,
        revocation_epoch: 3,
        effective_limits: kest_kernel::EffectiveLimits {
            manifest_digest: m_digest.clone(),
            lineage_chain: vec!["high-priv".into()], // omits "low-priv"!
            narrowed_bounds: None,
            require_quarantined_return: false,
            enforcement_mode: EnforcementMode::Shadow,
            allow_ephemeral_children: true,
            remaining_depth: 99,
        },
        taints: vec!["untrusted_input".into()],
        coi_locks: BTreeMap::new(),
        depth: 1,
        iat: now,
        exp: now + 60,
    };
    let spoofed_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "low-k1",
        JwsAlg::EdDSA,
        &low_priv,
        &serde_json::to_string(&spoofed_chain_claims).unwrap(),
    )
    .unwrap();
    let blk1a = bundle.evaluate(
        now,
        &high_snap,
        &KernelEvent::HandoffIn {
            entry_id: "hi-b1".into(),
            target_aud: "local".into(),
            expected_pop_sha256: req_hash.clone(),
            lineage_jws: spoofed_jws,
            local_charter_limits: high_snap.scope_limits["root"].effective_limits.clone(),
        },
        &RawProofs {
            pop_jws: Some(pop_jws.clone()),
            max_bundle_epoch: 10,
            max_revocation_epoch: 3,
            ..Default::default()
        },
    );
    assert_eq!(blk1a.denial_code, Some(DenialCode::ManifestPopFailed));

    // 2. BLOCKING #1b: Even when low-priv IS in chain, wire flags cannot escalate mode/ephemeral/depth/quarantine
    let mut forged_flags = spoofed_chain_claims.clone();
    forged_flags.effective_limits.lineage_chain = vec!["low-priv".into(), "high-priv".into()];
    let forged_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "low-k1",
        JwsAlg::EdDSA,
        &low_priv,
        &serde_json::to_string(&forged_flags).unwrap(),
    )
    .unwrap();
    let blk1b = bundle.evaluate(
        now,
        &high_snap,
        &KernelEvent::HandoffIn {
            entry_id: "hi-b2".into(),
            target_aud: "local".into(),
            expected_pop_sha256: req_hash.clone(),
            lineage_jws: forged_jws,
            local_charter_limits: high_snap.scope_limits["root"].effective_limits.clone(),
        },
        &RawProofs {
            pop_jws: Some(pop_jws.clone()),
            max_bundle_epoch: 10,
            max_revocation_epoch: 3,
            ..Default::default()
        },
    );
    assert_eq!(blk1b.decision, KernelDecision::Allow);
    let clamped = &blk1b.state_mutations.new_scope_limits["fresh-child"].effective_limits;
    assert_eq!(clamped.enforcement_mode, EnforcementMode::Enforce);
    assert!(!clamped.allow_ephemeral_children);
    assert!(clamped.require_quarantined_return);
    assert_eq!(clamped.remaining_depth, 0);
    let nb = clamped.narrowed_bounds.as_ref().unwrap();
    assert_eq!(nb.allowed_tools, BTreeSet::from(["low_tool".into()]));

    // 3. MAJOR #1: Fresh unseen child scope_id STILL detects omitted parent taint on root -> TOKEN_ROLLBACK_DETECTED
    let mut omit_unseen = forged_flags.clone();
    omit_unseen.taints.clear();
    let omit_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "low-k1",
        JwsAlg::EdDSA,
        &low_priv,
        &serde_json::to_string(&omit_unseen).unwrap(),
    )
    .unwrap();
    let m1 = bundle.evaluate(
        now,
        &high_snap,
        &KernelEvent::HandoffIn {
            entry_id: "hi-m1".into(),
            target_aud: "local".into(),
            expected_pop_sha256: req_hash.clone(),
            lineage_jws: omit_jws,
            local_charter_limits: high_snap.scope_limits["root"].effective_limits.clone(),
        },
        &RawProofs {
            pop_jws: Some(pop_jws.clone()),
            max_bundle_epoch: 10,
            max_revocation_epoch: 3,
            ..Default::default()
        },
    );
    assert_eq!(m1.denial_code, Some(DenialCode::TokenRollbackDetected));

    // Also scope_id == "root" collision blocked
    let mut root_collide = forged_flags;
    root_collide.scope_id = "root".into();
    let root_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "low-k1",
        JwsAlg::EdDSA,
        &low_priv,
        &serde_json::to_string(&root_collide).unwrap(),
    )
    .unwrap();
    let m1_col = bundle.evaluate(
        now,
        &high_snap,
        &KernelEvent::HandoffIn {
            entry_id: "hi-col".into(),
            target_aud: "local".into(),
            expected_pop_sha256: req_hash,
            lineage_jws: root_jws,
            local_charter_limits: high_snap.scope_limits["root"].effective_limits.clone(),
        },
        &RawProofs {
            pop_jws: Some(pop_jws),
            max_bundle_epoch: 10,
            max_revocation_epoch: 3,
            ..Default::default()
        },
    );
    assert_eq!(
        m1_col.denial_code,
        Some(DenialCode::ManifestCeilingExceeded)
    );

    // 4. MAJOR #2: ToolCall rejects stale bundle_epoch / revocation_epoch -> BUNDLE_ROLLBACK_DETECTED
    let stale_tc = bundle.evaluate(
        now,
        &high_snap,
        &KernelEvent::ToolCall {
            entry_id: "tc-stale".into(),
            scope_id: "root".into(),
            tool_id: "low_tool".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            max_bundle_epoch: 12,
            max_revocation_epoch: 3,
            ..Default::default()
        },
    );
    assert_eq!(
        stale_tc.denial_code,
        Some(DenialCode::BundleRollbackDetected)
    );

    // 5. MAJOR #3: Unscoped TwoPhase ToolResponseInspect in Shadow checks observed_zones across turns
    high_snap.observed_zones = vec!["Client_A".into()];
    let shd_inspect = bundle.evaluate(
        now,
        &high_snap,
        &KernelEvent::ToolResponseInspect {
            entry_id: "ri-m3".into(),
            scope_id: "root".into(),
            tool_id: "unscoped_crm".into(),
            pre_scoped_zone: None,
            response_bytes: br#"{"rows":[{"acct":"b"}]}"#.to_vec(),

            kest_receipt_jws: None,
            expected_remote_aud: None,
            expected_pop_jti: None,
            expected_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(shd_inspect.decision, KernelDecision::ShadowAllow);
    assert_eq!(
        shd_inspect.denial_code,
        Some(DenialCode::PostResponseZoneViolation)
    );
    assert!(!shd_inspect.state_mutations.lock_session);

    // 6. MAJOR #4: enforce observed_zones conflict locks session even with valid approval, and beats missing precall scope
    let mut enforce_snap = high_snap.clone();
    enforce_snap.observed_zones = vec!["Client_A".into(), "Client_B".into()];
    enforce_snap
        .scope_limits
        .get_mut("root")
        .unwrap()
        .effective_limits
        .enforcement_mode = EnforcementMode::Enforce;

    let appr_jws = sign_jws_jcs(
        JWS_TYP_APPROVAL,
        "a1",
        JwsAlg::ES256,
        &a_priv,
        &serde_json::to_string(&ApprovalClaims {
            schema_version: "2.0".into(),
            kid: "a1".into(),
            session_id: "sess-sec".into(),
            agent_id: "high-priv".into(),
            target_aud: None,
            tool_id: "strict_crm".into(),
            args_sha256: sha256_hex(b"{}"),
            iat: now - 5,
            exp: now + 60,
            jti: "appr-obs".into(),
        })
        .unwrap(),
    )
    .unwrap();
    let m4_lock = bundle.evaluate(
        now,
        &enforce_snap,
        &KernelEvent::ToolCall {
            entry_id: "tc-m4a".into(),
            scope_id: "root".into(),
            tool_id: "strict_crm".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(appr_jws),
            ..Default::default()
        },
    );
    assert_eq!(
        m4_lock.denial_code,
        Some(DenialCode::ApprovalCannotOverrideInvariant)
    );
    assert!(m4_lock.state_mutations.lock_session);

    let m4_prio = bundle.evaluate(
        now,
        &enforce_snap,
        &KernelEvent::ToolCall {
            entry_id: "tc-m4b".into(),
            scope_id: "root".into(),
            tool_id: "strict_crm".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(m4_prio.denial_code, Some(DenialCode::SessionLocked));
    assert!(m4_prio.state_mutations.lock_session);

    // SUBAGENT_UNCHARTERED > MAX_DEPTH_EXCEEDED + issuer_agent_id mismatch on HandoffOut
    enforce_snap.observed_zones.clear();
    enforce_snap
        .scope_limits
        .get_mut("root")
        .unwrap()
        .remaining_depth = 0;
    let ho_unchartered = bundle.evaluate(
        now,
        &enforce_snap,
        &KernelEvent::HandoffOut {
            entry_id: "ho-m4".into(),
            issuer_agent_id: "high-priv".into(),
            signer_kid: "high-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "c1".into(),
            subject_agent_id: Some("ghost-agent".into()),
            ephemeral_bounds: None,
            ttl_seconds: 60,
        },
        &RawProofs::default(),
    );
    assert_eq!(
        ho_unchartered.denial_code,
        Some(DenialCode::SubagentUncharted)
    );

    let ho_spoof = bundle.evaluate(
        now,
        &enforce_snap,
        &KernelEvent::HandoffOut {
            entry_id: "ho-spoof".into(),
            issuer_agent_id: "low-priv".into(), // mismatch!
            signer_kid: "low-k1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "c1".into(),
            subject_agent_id: Some("high-priv".into()),
            ephemeral_bounds: None,
            ttl_seconds: 60,
        },
        &RawProofs::default(),
    );
    assert_eq!(
        ho_spoof.denial_code,
        Some(DenialCode::ManifestCeilingExceeded)
    );

    // 7. MINOR #1: Quarantine pattern bypasses rejected cleanly; parenthesized ^(foo|bar)$ accepted
    for bypass in ["^a|b$", "^(?:.*)$", "^.{0,256}$", "^[^\\n]*$"] {
        assert_eq!(
            compile_quarantine_schema(&json!({"type": "string", "pattern": bypass}))
                .expect_err(bypass)
                .code,
            DenialCode::UnsafeQuarantineSchema
        );
    }
    assert!(
        compile_quarantine_schema(&json!({"type": "string", "pattern": "^(foo|bar)$"})).is_ok()
    );

    // 8. Multi-agent shadow chain takes earliest shadow_expires_at uniformly on ToolCall & HandoffIn
    let mut m_shd = manifest;
    m_shd.agents.get_mut("low-priv").unwrap().enforcement_mode = EnforcementMode::Shadow;
    m_shd.agents.get_mut("low-priv").unwrap().shadow_expires_at = Some(now + 20);
    m_shd.agents.get_mut("high-priv").unwrap().shadow_expires_at = Some(now + 500);
    let m_shd_jws = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m1",
        JwsAlg::EdDSA,
        &m_priv,
        &serde_json::to_string(&m_shd).unwrap(),
    )
    .unwrap();
    let b_shd = CompiledBundle::from_bundles(&tb_json, &m_shd_jws, &p_jws, now).unwrap();
    let mut multi_shd_snap = high_snap;
    multi_shd_snap
        .scope_limits
        .get_mut("root")
        .unwrap()
        .effective_limits
        .lineage_chain = vec!["low-priv".into(), "high-priv".into()];
    multi_shd_snap
        .scope_limits
        .get_mut("root")
        .unwrap()
        .effective_limits
        .enforcement_mode = EnforcementMode::Shadow;
    let tc_exp = b_shd.evaluate(
        now + 21,
        &multi_shd_snap,
        &KernelEvent::ToolCall {
            entry_id: "tc-shd-chain".into(),
            scope_id: "root".into(),
            tool_id: "low_tool".into(),
            args_json: json!({}),
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(tc_exp.denial_code, Some(DenialCode::ShadowWindowExpired));

    // Also test HandoffIn multi-agent ShadowWindowExpired at now + 21
    let shd_hi_claims = LineageClaims {
        schema_version: "2.0".into(),
        kid: "low-k1".into(),
        issuer_agent_id: "low-priv".into(),
        subject_agent_id: "high-priv".into(),
        scope_id: "shd-child".into(),
        parent_scope_id: Some("root".into()),
        session_id: "sess-sec".into(),
        parent_entry_id: "e-shd-hi".into(),
        tip_hash: sha256_hex(b"s"),
        state_version: 5,
        bundle_epoch: 10,
        revocation_epoch: 3,
        effective_limits: kest_kernel::EffectiveLimits {
            manifest_digest: b_shd.validated_manifest.manifest_digest.clone(),
            lineage_chain: vec!["low-priv".into(), "high-priv".into()],
            narrowed_bounds: None,
            require_quarantined_return: true,
            enforcement_mode: EnforcementMode::Shadow,
            allow_ephemeral_children: false,
            remaining_depth: 0,
        },
        taints: vec!["untrusted_input".into()],
        coi_locks: BTreeMap::new(),
        depth: 2,
        iat: now,
        exp: now + 60,
    };
    let shd_hi_jws = sign_jws_jcs(
        JWS_TYP_LINEAGE,
        "low-k1",
        JwsAlg::EdDSA,
        &low_priv,
        &serde_json::to_string(&shd_hi_claims).unwrap(),
    )
    .unwrap();
    let shd_hi_pop = sign_jws_jcs(
        JWS_TYP_POP,
        "low-k1",
        JwsAlg::EdDSA,
        &low_priv,
        &serde_json::to_string(&PopClaims {
            schema_version: "2.0".into(),
            kid: "low-k1".into(),
            agent_id: "low-priv".into(),
            aud: "local".into(),
            manifest_digest: b_shd.validated_manifest.manifest_digest.clone(),
            request_sha256: sha256_hex(b"r-shd"),
            iat: now,
            exp: now + 60,
            jti: "pop-shd-hi".into(),
        })
        .unwrap(),
    )
    .unwrap();
    let mut local_shd_high = kest_kernel::manifest::charter_to_effective_limits(
        "high-priv",
        &m_shd.agents["high-priv"],
        &b_shd.validated_manifest.manifest_digest,
    );
    local_shd_high.enforcement_mode = EnforcementMode::Shadow;
    let hi_exp = b_shd.evaluate(
        now + 21,
        &multi_shd_snap,
        &KernelEvent::HandoffIn {
            entry_id: "hi-shd-exp".into(),
            target_aud: "local".into(),
            expected_pop_sha256: sha256_hex(b"r-shd"),
            lineage_jws: shd_hi_jws,
            local_charter_limits: local_shd_high,
        },
        &RawProofs {
            pop_jws: Some(shd_hi_pop),
            max_bundle_epoch: 10,
            max_revocation_epoch: 3,
            ..Default::default()
        },
    );
    assert_eq!(hi_exp.denial_code, Some(DenialCode::ShadowWindowExpired));

    // 9. Detached parent_scope_id (None / unknown) blocked on HandoffIn against active tree
    let detached_pop = sign_jws_jcs(
        JWS_TYP_POP,
        "low-k1",
        JwsAlg::EdDSA,
        &low_priv,
        &serde_json::to_string(&PopClaims {
            schema_version: "2.0".into(),
            kid: "low-k1".into(),
            agent_id: "low-priv".into(),
            aud: "local".into(),
            manifest_digest: m_digest.clone(),
            request_sha256: sha256_hex(b"r-det"),
            iat: now,
            exp: now + 60,
            jti: "pop-det".into(),
        })
        .unwrap(),
    )
    .unwrap();
    for bad_parent in [None, Some("nonexistent-scope".into())] {
        let det_lin = LineageClaims {
            parent_scope_id: bad_parent,
            scope_id: "detached-child".into(),
            taints: vec![],
            effective_limits: kest_kernel::EffectiveLimits {
                manifest_digest: m_digest.clone(),
                lineage_chain: vec!["low-priv".into(), "high-priv".into()],
                narrowed_bounds: None,
                require_quarantined_return: true,
                enforcement_mode: EnforcementMode::Enforce,
                allow_ephemeral_children: false,
                remaining_depth: 0,
            },
            ..shd_hi_claims.clone()
        };
        let det_jws = sign_jws_jcs(
            JWS_TYP_LINEAGE,
            "low-k1",
            JwsAlg::EdDSA,
            &low_priv,
            &serde_json::to_string(&det_lin).unwrap(),
        )
        .unwrap();
        let det_res = bundle.evaluate(
            now,
            &multi_shd_snap,
            &KernelEvent::HandoffIn {
                entry_id: "hi-det".into(),
                target_aud: "local".into(),
                expected_pop_sha256: sha256_hex(b"r-det"),
                lineage_jws: det_jws,
                local_charter_limits: kest_kernel::manifest::charter_to_effective_limits(
                    "high-priv",
                    &m_shd.agents["high-priv"],
                    &m_digest,
                ),
            },
            &RawProofs {
                pop_jws: Some(detached_pop.clone()),
                max_bundle_epoch: 10,
                max_revocation_epoch: 3,
                ..Default::default()
            },
        );
        assert_eq!(det_res.denial_code, Some(DenialCode::ManifestPopFailed));
    }

    // 10. Shadow -> Enforce observed_zones blocks ToolResponseInspect Client_B and HandoffIn Client_B lock
    let mut shd_to_enf = multi_shd_snap.clone();
    shd_to_enf.observed_zones = vec!["Client_A".into()];
    shd_to_enf
        .scope_limits
        .get_mut("root")
        .unwrap()
        .effective_limits
        .enforcement_mode = EnforcementMode::Enforce;
    let cross_resp = bundle.evaluate(
        now,
        &shd_to_enf,
        &KernelEvent::ToolResponseInspect {
            entry_id: "ri-shd-enf".into(),
            scope_id: "root".into(),
            tool_id: "unscoped_crm".into(),
            pre_scoped_zone: None,
            response_bytes: br#"{"rows":[{"acct":"b"}]}"#.to_vec(),

            kest_receipt_jws: None,
            expected_remote_aud: None,
            expected_pop_jti: None,
            expected_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(
        cross_resp.denial_code,
        Some(DenialCode::PostResponseZoneViolation)
    );
    assert!(cross_resp.state_mutations.lock_session);

    let hi_cross = bundle.evaluate(
        now,
        &shd_to_enf,
        &KernelEvent::HandoffIn {
            entry_id: "hi-cw".into(),
            target_aud: "local".into(),
            expected_pop_sha256: sha256_hex(b"r-det"),
            lineage_jws: sign_jws_jcs(
                JWS_TYP_LINEAGE,
                "low-k1",
                JwsAlg::EdDSA,
                &low_priv,
                &serde_json::to_string(&LineageClaims {
                    scope_id: "cw-child".into(),
                    coi_locks: BTreeMap::from([("clients".into(), "Client_B".into())]),
                    taints: vec!["untrusted_input".into()],
                    effective_limits: kest_kernel::EffectiveLimits {
                        manifest_digest: m_digest.clone(),
                        lineage_chain: vec!["low-priv".into(), "high-priv".into()],
                        narrowed_bounds: None,
                        require_quarantined_return: true,
                        enforcement_mode: EnforcementMode::Enforce,
                        allow_ephemeral_children: false,
                        remaining_depth: 0,
                    },
                    ..shd_hi_claims
                })
                .unwrap(),
            )
            .unwrap(),
            local_charter_limits: kest_kernel::manifest::charter_to_effective_limits(
                "high-priv",
                &m_shd.agents["high-priv"],
                &m_digest,
            ),
        },
        &RawProofs {
            pop_jws: Some(detached_pop),
            max_bundle_epoch: 10,
            max_revocation_epoch: 3,
            ..Default::default()
        },
    );
    assert_eq!(hi_cross.denial_code, Some(DenialCode::ChineseWallConflict));

    // 11. child_rec.require_quarantined_return == true blocks raw ResultReturn even if parent is false
    let mut rr_snap = shd_to_enf;
    rr_snap
        .scope_parents
        .insert("q-c".into(), Some("root".into()));
    let mut c_lim = kest_kernel::manifest::charter_to_effective_limits(
        "low-priv",
        &m_shd.agents["low-priv"],
        &m_digest,
    );
    c_lim.require_quarantined_return = true;
    rr_snap.scope_limits.insert(
        "q-c".into(),
        ScopeLimitRecord {
            agent_id: "low-priv".into(),
            effective_limits: c_lim,
            remaining_depth: 0,
        },
    );
    rr_snap
        .scope_limits
        .get_mut("root")
        .unwrap()
        .effective_limits
        .require_quarantined_return = false;
    let rr_child_req = bundle.evaluate(
        now,
        &rr_snap,
        &KernelEvent::ResultReturn {
            entry_id: "rr-cr".into(),
            parent_scope_id: "root".into(),
            child_scope_id: "q-c".into(),
            quarantine_schema_id: None,
            payload_json: Some(json!({"raw": 1})),
        },
        &RawProofs::default(),
    );
    assert_eq!(
        rr_child_req.denial_code,
        Some(DenialCode::UpwardTaintRejected)
    );
}

#[test]
fn denial_code_serde_matches_as_str_for_all_30_variants() {
    for code in DenialCode::ALL {
        let serialized = serde_json::to_string(&code).unwrap();
        let expected = format!("\"{}\"", code.as_str());
        assert_eq!(serialized, expected, "serde mismatch for {:?}", code);
        let round_trip: DenialCode = serde_json::from_str(&expected).unwrap();
        assert_eq!(round_trip, code);
    }
}

#[test]
fn approval_schema_version_closed_enums_and_zone_conflict_locks() {
    let now = 1_700_000_000;
    let not_after = 1_800_000_000;
    let (m_priv, m_pub_j) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (p_priv, p_pub_j) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (a_priv, a_pub_j) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (_w_priv, w_pub_j) = generate_keypair(JwsAlg::EdDSA).unwrap();

    let tb_json = json!({
        "schema_version": "2.0",
        "bundle_id": "reg-bundle",
        "manifest_signers": [{"kid": "m1", "alg": "EdDSA", "jwk": serde_json::from_str::<Value>(&m_pub_j).unwrap(), "not_after": not_after}],
        "policy_signers": [{"kid": "p1", "alg": "EdDSA", "jwk": serde_json::from_str::<Value>(&p_pub_j).unwrap(), "not_after": not_after}],
        "approval_signers": [{"kid": "a1", "alg": "EdDSA", "jwk": serde_json::from_str::<Value>(&a_pub_j).unwrap(), "not_after": not_after}],
        "ledger_verifiers": [],
    })
    .to_string();

    let p_jws = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p1",
        JwsAlg::EdDSA,
        &p_priv,
        &serde_json::to_string(&PolicyPayload {
            schema_version: "2.0".into(),
            bundle_epoch: 1,
            revocation_epoch: 1,
            exp: not_after,
            cedar_schema_sha256: canonical_cedar_schema_sha256(),
            cedar_policies: "permit(principal, action, resource);".into(),
        })
        .unwrap(),
    )
    .unwrap();

    let base_manifest = Manifest {
        schema_uri: None,
        schema_version: "2.0".into(),
        bundle_epoch: 1,
        revocation_epoch: 1,
        exp: not_after,
        coi_groups: BTreeMap::from([(
            "clients".into(),
            vec!["Client_A".into(), "Client_B".into()],
        )]),
        quarantine_schemas: BTreeMap::new(),
        tool_registry: BTreeMap::from([(
            "crm_tp".into(),
            ToolSpec {
                sensitivity: "sensitive".into(),
                adds_taints: vec![],
                egress_class: "none".into(),
                mutation_class: "none".into(),
                allow_private_egress: false,
                max_response_bytes: None,
                remote_aud: None,
                zone_mode: ZoneMode::TwoPhase {
                    request_arg_pointer: "/tenant".into(),
                    require_precall_scope: false,
                    pointer: "/tenant".into(),
                    zone_map: BTreeMap::from([
                        ("a".into(), "Client_A".into()),
                        ("b".into(), "Client_B".into()),
                    ]),
                    max_response_bytes: None,
                },
            },
        )]),
        agents: BTreeMap::from([(
            "lead".into(),
            AgentCharter {
                identities: vec![SignerKey {
                    kid: "w1".into(),
                    alg: JwsAlg::EdDSA,
                    jwk: serde_json::from_str(&w_pub_j).unwrap(),
                    not_after,
                    issuer_id: None,
                }],
                enforcement_mode: EnforcementMode::Enforce,
                shadow_expires_at: None,
                store_mode: None,
                allowed_tools: vec!["crm_tp".into()],
                allowed_zones: vec!["Client_A".into(), "Client_B".into()],
                allowed_egress_classes: vec!["none".into()],
                allowed_mutation_classes: vec!["none".into()],
                allowed_quarantine_schemas: vec![],
                require_quarantined_return: false,
                allow_ephemeral_children: false,
                max_depth: 1,
                max_quarantined_returns_per_session: 4,
                max_quarantined_return_bytes: 1024,
            },
        )]),
    };

    // 1. Closed-enum rejection on typos in tool_registry and agent charters
    let mut bad_sens = base_manifest.clone();
    bad_sens
        .tool_registry
        .get_mut("crm_tp")
        .unwrap()
        .sensitivity = "secret".into();
    let mut bad_egress = base_manifest.clone();
    bad_egress
        .tool_registry
        .get_mut("crm_tp")
        .unwrap()
        .egress_class = "external".into();
    let mut bad_mut = base_manifest.clone();
    bad_mut
        .tool_registry
        .get_mut("crm_tp")
        .unwrap()
        .mutation_class = "priviliged_mutation".into();
    let mut bad_charter_egress = base_manifest.clone();
    bad_charter_egress
        .agents
        .get_mut("lead")
        .unwrap()
        .allowed_egress_classes = vec!["bogus".into()];
    let mut bad_charter_mut = base_manifest.clone();
    bad_charter_mut
        .agents
        .get_mut("lead")
        .unwrap()
        .allowed_mutation_classes = vec!["bogus".into()];
    for bad in [
        bad_sens,
        bad_egress,
        bad_mut,
        bad_charter_egress,
        bad_charter_mut,
    ] {
        let mj = sign_jws_jcs(
            JWS_TYP_MANIFEST,
            "m1",
            JwsAlg::EdDSA,
            &m_priv,
            &serde_json::to_string(&bad).unwrap(),
        )
        .unwrap();
        let err = CompiledBundle::from_bundles(&tb_json, &mj, &p_jws, now).unwrap_err();
        assert_eq!(err.code, DenialCode::ManifestSignatureInvalid);
    }

    // Build valid bundle
    let m_jws = sign_jws_jcs(
        JWS_TYP_MANIFEST,
        "m1",
        JwsAlg::EdDSA,
        &m_priv,
        &serde_json::to_string(&base_manifest).unwrap(),
    )
    .unwrap();
    let bundle = CompiledBundle::from_bundles(&tb_json, &m_jws, &p_jws, now).unwrap();
    let lead_lim = kest_kernel::manifest::charter_to_effective_limits(
        "lead",
        &base_manifest.agents["lead"],
        &bundle.validated_manifest.manifest_digest,
    );
    let snap = SessionSnapshot {
        local_agent_id: "lead".into(),
        session_id: "s-reg".into(),
        scope_id: "root".into(),
        tip_hash: "0".repeat(64),
        state_version: 0,
        pinned_manifest_digest: bundle.validated_manifest.manifest_digest.clone(),
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 1,
        is_locked: false,
        scope_taints: BTreeMap::new(),
        scope_parents: BTreeMap::from([("root".into(), None)]),
        scope_limits: BTreeMap::from([(
            "root".into(),
            ScopeLimitRecord {
                agent_id: "lead".into(),
                effective_limits: lead_lim.clone(),
                remaining_depth: 1,
            },
        )]),
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    };

    // 2. ApprovalClaims.schema_version != "2.0" rejected
    let args = json!({"tenant": "a"});
    let args_sha = sha256_hex(&canonicalize_jcs(&args.to_string()).unwrap());
    let bad_appr = sign_jws_jcs(
        JWS_TYP_APPROVAL,
        "a1",
        JwsAlg::EdDSA,
        &a_priv,
        &serde_json::to_string(&ApprovalClaims {
            schema_version: "1.0".into(),
            kid: "a1".into(),
            session_id: "s-reg".into(),
            agent_id: "lead".into(),
            target_aud: None,
            tool_id: "crm_tp".into(),
            args_sha256: args_sha,
            iat: now,
            exp: now + 60,
            jti: "jti-bad-ver".into(),
        })
        .unwrap(),
    )
    .unwrap();
    let eff_bad_ver = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e-appr".into(),
            scope_id: "root".into(),
            tool_id: "crm_tp".into(),
            args_json: args,
            target_aud: "lead".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(bad_appr),
            ..Default::default()
        },
    );
    assert_eq!(
        eff_bad_ver.denial_code,
        Some(DenialCode::ApprovalSignerUntrusted)
    );

    // 3. Pre-existing conflicting observed_zones locks session on ToolResponseInspect, HandoffOut, ResultReturn
    let mut conflict_snap = snap;
    conflict_snap.observed_zones = vec!["Client_A".into(), "Client_B".into()];
    let eff_inspect = bundle.evaluate(
        now,
        &conflict_snap,
        &KernelEvent::ToolResponseInspect {
            entry_id: "e-ri".into(),
            scope_id: "root".into(),
            tool_id: "crm_tp".into(),
            pre_scoped_zone: None,
            response_bytes: br#"{"tenant":"a"}"#.to_vec(),

            kest_receipt_jws: None,
            expected_remote_aud: None,
            expected_pop_jti: None,
            expected_request_sha256: None,
        },
        &RawProofs::default(),
    );
    assert_eq!(eff_inspect.denial_code, Some(DenialCode::SessionLocked));
    assert!(eff_inspect.state_mutations.lock_session);

    let eff_ho = bundle.evaluate(
        now,
        &conflict_snap,
        &KernelEvent::HandoffOut {
            entry_id: "e-ho".into(),
            issuer_agent_id: "lead".into(),
            signer_kid: "w1".into(),
            signer_alg: JwsAlg::EdDSA,
            parent_scope_id: "root".into(),
            child_scope_id: "c1".into(),
            subject_agent_id: Some("lead".into()),
            ephemeral_bounds: None,
            ttl_seconds: 60,
        },
        &RawProofs::default(),
    );
    assert_eq!(eff_ho.denial_code, Some(DenialCode::SessionLocked));
    assert!(eff_ho.state_mutations.lock_session);

    let mut rr_snap = conflict_snap;
    rr_snap
        .scope_parents
        .insert("c1".into(), Some("root".into()));
    rr_snap.scope_limits.insert(
        "c1".into(),
        ScopeLimitRecord {
            agent_id: "lead".into(),
            effective_limits: lead_lim,
            remaining_depth: 0,
        },
    );
    let eff_rr = bundle.evaluate(
        now,
        &rr_snap,
        &KernelEvent::ResultReturn {
            entry_id: "e-rr".into(),
            parent_scope_id: "root".into(),
            child_scope_id: "c1".into(),
            quarantine_schema_id: None,
            payload_json: Some(json!({"ok": true})),
        },
        &RawProofs::default(),
    );
    assert_eq!(eff_rr.denial_code, Some(DenialCode::SessionLocked));
    assert!(eff_rr.state_mutations.lock_session);
}

#[test]
fn v23_deny_unknown_fields_future_iat_and_shadow_receipt_fail_closed() {
    use kest_kernel::{
        JWS_TYP_RECEIPT, ReceiptClaims, StoreMode, WitnessedPeer, compute_mcp_response_sha256,
    };

    // 1. deny_unknown_fields on Manifest, ToolSpec, AgentCharter, ApprovalClaims, ReceiptClaims
    assert!(serde_json::from_str::<Manifest>(r#"{"schema_version":"2.0","bundle_epoch":1,"revocation_epoch":1,"exp":1,"tool_registry":{},"agents":{},"extra":1}"#).is_err());
    assert!(serde_json::from_str::<ToolSpec>(r#"{"sensitivity":"public","egress_class":"none","mutation_class":"none","zone_mode":{"kind":"none"},"extra":1}"#).is_err());
    assert!(serde_json::from_str::<AgentCharter>(r#"{"identities":[],"enforcement_mode":"enforce","allowed_tools":[],"allowed_zones":[],"allowed_egress_classes":[],"allowed_mutation_classes":[],"max_depth":0,"extra":1}"#).is_err());
    assert!(serde_json::from_str::<ApprovalClaims>(r#"{"schema_version":"2.0","kid":"k","session_id":"s","agent_id":"a","tool_id":"t","args_sha256":"x","iat":1,"exp":2,"jti":"j","extra":1}"#).is_err());
    assert!(
        serde_json::from_str::<ReceiptClaims>(r#"{"schema_version":"2.3","extra":1}"#).is_err()
    );

    let now = 1_700_000_000;
    let not_after = 1_800_000_000;
    let (m_priv, m_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (p_priv, p_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (a_priv, a_jwk) = generate_keypair(JwsAlg::ES256).unwrap();
    let (_l_priv, l_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (b_priv, b_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();

    let tb = TrustBundle {
        schema_version: "2.0".into(),
        bundle_id: "tb".into(),
        manifest_signers: vec![SignerKey {
            kid: "m1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&m_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        policy_signers: vec![SignerKey {
            kid: "p1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&p_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        approval_signers: vec![SignerKey {
            kid: "a1".into(),
            alg: JwsAlg::ES256,
            jwk: serde_json::from_str(&a_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        ledger_verifiers: vec![],
    };

    let mut zm = BTreeMap::new();
    zm.insert("a".into(), "ZoneA".into());
    zm.insert("b".into(), "ZoneB".into());
    let mut coi = BTreeMap::new();
    coi.insert("grp".into(), vec!["ZoneA".into(), "ZoneB".into()]);
    let mut tools = BTreeMap::new();
    tools.insert(
        "remote_tp".into(),
        ToolSpec {
            sensitivity: "sensitive".into(),
            adds_taints: vec!["sensitive_data".into()],
            egress_class: "none".into(),
            mutation_class: "none".into(),
            allow_private_egress: false,
            max_response_bytes: None,
            remote_aud: Some("srv-b".into()),
            zone_mode: ZoneMode::TwoPhase {
                request_arg_pointer: "/t".into(),
                require_precall_scope: false,
                pointer: "/t".into(),
                zone_map: zm,
                max_response_bytes: None,
            },
        },
    );
    tools.insert(
        "local_mut".into(),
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
        "lead".into(),
        AgentCharter {
            identities: vec![SignerKey {
                kid: "l1".into(),
                alg: JwsAlg::EdDSA,
                jwk: serde_json::from_str(&l_jwk).unwrap(),
                not_after,
                issuer_id: None,
            }],
            enforcement_mode: EnforcementMode::Shadow,
            shadow_expires_at: Some(now + 3600),
            store_mode: Some(StoreMode::Durable),
            allowed_tools: vec!["remote_tp".into(), "local_mut".into()],
            allowed_zones: vec!["ZoneA".into(), "ZoneB".into()],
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
    agents.insert(
        "srv-b".into(),
        AgentCharter {
            identities: vec![SignerKey {
                kid: "b1".into(),
                alg: JwsAlg::EdDSA,
                jwk: serde_json::from_str(&b_jwk).unwrap(),
                not_after,
                issuer_id: None,
            }],
            enforcement_mode: EnforcementMode::Enforce,
            shadow_expires_at: None,
            store_mode: Some(StoreMode::Durable),
            allowed_tools: vec!["remote_tp".into()],
            allowed_zones: vec!["ZoneA".into(), "ZoneB".into()],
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
    let m = Manifest {
        schema_uri: None,
        schema_version: "2.3".into(),
        bundle_epoch: 1,
        revocation_epoch: 1,
        exp: now + 3600,
        coi_groups: coi,
        quarantine_schemas: BTreeMap::new(),
        tool_registry: tools,
        agents,
    };
    let m_json = serde_json::to_string(&m).unwrap();
    let m_digest = sha256_hex(&canonicalize_jcs(&m_json).unwrap());
    let m_jws = sign_jws_jcs(JWS_TYP_MANIFEST, "m1", JwsAlg::EdDSA, &m_priv, &m_json).unwrap();
    let p_jws = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p1",
        JwsAlg::EdDSA,
        &p_priv,
        &serde_json::to_string(&PolicyPayload {
            schema_version: "2.0".into(),
            bundle_epoch: 1,
            revocation_epoch: 1,
            exp: now + 3600,
            cedar_schema_sha256: canonical_cedar_schema_sha256(),
            cedar_policies: r#"permit(principal, action == Kest::Action::"ToolCall", resource);"#
                .into(),
        })
        .unwrap(),
    )
    .unwrap();
    let bundle =
        CompiledBundle::from_bundles(&serde_json::to_string(&tb).unwrap(), &m_jws, &p_jws, now)
            .unwrap();

    let mut scope_limits = BTreeMap::new();
    scope_limits.insert(
        "root".into(),
        ScopeLimitRecord {
            agent_id: "lead".into(),
            effective_limits: kest_kernel::manifest::charter_to_effective_limits(
                "lead",
                &m.agents["lead"],
                &m_digest,
            ),
            remaining_depth: 0,
        },
    );
    let snap = SessionSnapshot {
        local_agent_id: "lead".into(),
        session_id: "sess-1".into(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"g"),
        state_version: 0,
        pinned_manifest_digest: m_digest.clone(),
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 1,
        is_locked: false,
        scope_taints: BTreeMap::new(),
        scope_parents: [("root".into(), None)].into(),
        scope_limits,
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    };

    // 2. Approval future iat > now + 60 -> ManifestExpired
    let args = json!({"k": "v"});
    let args_sha = sha256_hex(&canonicalize_jcs(&serde_json::to_string(&args).unwrap()).unwrap());
    let fut_appr = sign_jws_jcs(
        JWS_TYP_APPROVAL,
        "a1",
        JwsAlg::ES256,
        &a_priv,
        &serde_json::to_string(&ApprovalClaims {
            schema_version: "2.3".into(),
            kid: "a1".into(),
            session_id: "sess-1".into(),
            agent_id: "lead".into(),
            target_aud: Some("local".into()),
            tool_id: "local_mut".into(),
            args_sha256: args_sha,
            iat: now + 61,
            exp: now + 120,
            jti: "fut-jti".into(),
        })
        .unwrap(),
    )
    .unwrap();
    let eff_fut = bundle.evaluate(
        now,
        &snap,
        &KernelEvent::ToolCall {
            entry_id: "e-fut".into(),
            scope_id: "root".into(),
            tool_id: "local_mut".into(),
            args_json: args,
            target_aud: "local".into(),
            normalized_request_sha256: None,
        },
        &RawProofs {
            approval_jws: Some(fut_appr),
            ..Default::default()
        },
    );
    assert_eq!(eff_fut.decision, KernelDecision::Deny);
    assert_eq!(eff_fut.denial_code, Some(DenialCode::ManifestExpired));

    // 3. ReceiptMissing fails closed in shadow mode with worst-case folding (ZoneA + ZoneB -> lock_session: true)
    let resp_json = r#"{"content":[{"text":"{\"t\":\"a\"}","type":"text"}],"isError":false}"#;
    let eff_miss = bundle
        .inspect_mcp_response_bytes(
            &serde_json::to_string(&snap).unwrap(),
            "root",
            "remote_tp",
            None,
            None,
            Some("srv-b"),
            Some("pj"),
            Some("rq"),
            resp_json.as_bytes(),
            now,
        )
        .unwrap();
    assert_eq!(eff_miss.decision, KernelDecision::Deny);
    assert_eq!(eff_miss.denial_code, Some(DenialCode::ReceiptMissing));
    assert!(eff_miss.state_mutations.lock_session);
    assert_eq!(
        eff_miss.state_mutations.added_scope_taints.get("root"),
        Some(&vec!["sensitive_data".to_string()])
    );
    assert_eq!(
        eff_miss.state_mutations.added_observed_zones,
        vec!["ZoneA".to_string(), "ZoneB".to_string()]
    );

    // 4. zones_truncated == true with decision != Deny -> ReceiptVerificationFailed
    let (resp_sha, _) = compute_mcp_response_sha256(resp_json).unwrap();
    let bad_trunc = ReceiptClaims {
        schema_version: "2.3".into(),
        kid: "b1".into(),
        issuer_agent_id: "srv-b".into(),
        caller_agent_id: "lead".into(),
        session_id: "sess-1".into(),
        scope_id: "root".into(),
        tool_id: "remote_tp".into(),
        pop_jti: "pj".into(),
        request_sha256: "rq".into(),
        response_sha256: resp_sha,
        manifest_digest: m_digest,
        bundle_epoch: 1,
        revocation_epoch: 1,
        enforcement_mode: EnforcementMode::Enforce,
        verifier_mode: StoreMode::Durable,
        decision: KernelDecision::Allow,
        denial_code: None,
        added_taints: vec![],
        observed_zones: vec!["ZoneA".into()],
        session_locked: false,
        zones_truncated: true,
        witnessed_peer: Some(WitnessedPeer {
            session_id: "mcp:4:lead:sess-1".into(),
            entry_id: "b-1".into(),
            tip_hash: sha256_hex(b"t"),
        }),
        iat: now,
        exp: now + 300,
    };
    let bad_trunc_jws = sign_jws_jcs(
        JWS_TYP_RECEIPT,
        "b1",
        JwsAlg::EdDSA,
        &b_priv,
        &serde_json::to_string(&bad_trunc).unwrap(),
    )
    .unwrap();
    let eff_trunc = bundle
        .inspect_mcp_response_bytes(
            &serde_json::to_string(&snap).unwrap(),
            "root",
            "remote_tp",
            None,
            Some(&bad_trunc_jws),
            Some("srv-b"),
            Some("pj"),
            Some("rq"),
            resp_json.as_bytes(),
            now,
        )
        .unwrap();
    assert_eq!(eff_trunc.decision, KernelDecision::Deny);
    assert_eq!(
        eff_trunc.denial_code,
        Some(DenialCode::ReceiptVerificationFailed)
    );
    assert!(eff_trunc.state_mutations.lock_session);
}

#[test]
fn v23_mcp_jcs_zone_and_receipt_coverage_edges() {
    use kest_kernel::{
        JWS_TYP_RECEIPT, ReceiptClaims, StoreMode, WitnessedPeer, compute_mcp_request_sha256,
        compute_mcp_response_sha256, inspect_mcp_two_phase_response,
        zone_extract::ResponseInspectResult,
    };

    // 1. jcs::compute_mcp_response_sha256 error branches
    for bad in [
        "{not-json",
        "[]",
        r#"{"isError":false}"#,
        r#"{"content":{},"isError":false}"#,
        r#"{"content":[]}"#,
        r#"{"content":[],"isError":"nope"}"#,
        r#"{"content":[],"isError":false,"_meta":123}"#,
    ] {
        assert_eq!(
            compute_mcp_response_sha256(bad).unwrap_err().code,
            DenialCode::NonCanonicalPayload,
            "expected NonCanonicalPayload for {bad}"
        );
    }

    // 2. zone_extract::inspect_mcp_two_phase_response error branches
    let zmap = BTreeMap::from([("a".into(), "ZoneA".into())]);
    let zcoi = BTreeMap::from([("ZoneA".into(), "g".into())]);
    let empty_map = BTreeMap::new();
    for (payload, max_bytes, expected) in [
        ("{bad", 1024, DenialCode::UntaggedMultitenantResponse),
        (
            r#"{"content":[{"type":"text","text":"{\"t\":\"a\"}"}],"isError":false}"#,
            10,
            DenialCode::ResponseSizeExceeded,
        ),
        (
            r#"{"isError":false}"#,
            1024,
            DenialCode::UntaggedMultitenantResponse,
        ),
        (
            r#"{"content":[123],"isError":false}"#,
            1024,
            DenialCode::UntaggedMultitenantResponse,
        ),
        (
            r#"{"content":[{"type":"image","data":"xx"}],"isError":false}"#,
            1024,
            DenialCode::UntaggedMultitenantResponse,
        ),
        (
            r#"{"content":[{"type":"text","text":42}],"isError":false}"#,
            1024,
            DenialCode::UntaggedMultitenantResponse,
        ),
        (
            r#"{"content":[],"structuredContent":null,"isError":false}"#,
            1024,
            DenialCode::UntaggedMultitenantResponse,
        ),
        (
            r#"{"content":[],"structuredContent":{"t":"missing"},"isError":false}"#,
            1024,
            DenialCode::UntaggedMultitenantResponse,
        ),
    ] {
        match inspect_mcp_two_phase_response(
            payload,
            "/t",
            &zmap,
            &empty_map,
            &[],
            &zcoi,
            None,
            max_bytes,
        ) {
            ResponseInspectResult::Conflict { denial_code, .. } => {
                assert_eq!(denial_code, expected, "payload={payload}");
            }
            other => panic!("expected Conflict({expected:?}) for {payload}, got {other:?}"),
        }
    }

    // 3. McpCall, finalize_mcp_receipt, and inspect_mcp_response_bytes branches
    let now = 1_700_000_000i64;
    let not_after = now + 100_000;
    let (m_priv, m_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (p_priv, p_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (a_priv, a_jwk) = generate_keypair(JwsAlg::ES256).unwrap();
    let (l_priv, l_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (b_priv, b_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();
    let (c_priv, c_jwk) = generate_keypair(JwsAlg::EdDSA).unwrap();

    let tb = TrustBundle {
        schema_version: "2.0".into(),
        bundle_id: "cov-b".into(),
        manifest_signers: vec![SignerKey {
            kid: "m1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&m_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        policy_signers: vec![SignerKey {
            kid: "p1".into(),
            alg: JwsAlg::EdDSA,
            jwk: serde_json::from_str(&p_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        approval_signers: vec![SignerKey {
            kid: "a1".into(),
            alg: JwsAlg::ES256,
            jwk: serde_json::from_str(&a_jwk).unwrap(),
            not_after,
            issuer_id: None,
        }],
        ledger_verifiers: vec![],
    };

    let coi = BTreeMap::from([("g".into(), vec!["ZoneA".into(), "ZoneB".into()])]);
    let zm = BTreeMap::from([("a".into(), "ZoneA".into()), ("b".into(), "ZoneB".into())]);
    let mut tools = BTreeMap::new();
    tools.insert(
        "ro_tp".into(),
        ToolSpec {
            sensitivity: "internal".into(),
            adds_taints: vec!["sensitive_data".into()],
            egress_class: "none".into(),
            mutation_class: "none".into(),
            allow_private_egress: false,
            max_response_bytes: Some(256),
            remote_aud: Some("srv-b".into()),
            zone_mode: ZoneMode::TwoPhase {
                request_arg_pointer: "/t".into(),
                require_precall_scope: false,
                pointer: "/t".into(),
                zone_map: zm.clone(),
                max_response_bytes: Some(256),
            },
        },
    );
    tools.insert(
        "ro_sl".into(),
        ToolSpec {
            sensitivity: "public".into(),
            adds_taints: vec![],
            egress_class: "none".into(),
            mutation_class: "none".into(),
            allow_private_egress: false,
            max_response_bytes: None,
            remote_aud: Some("srv-c".into()),
            zone_mode: ZoneMode::None,
        },
    );
    tools.insert(
        "mut_srv".into(),
        ToolSpec {
            sensitivity: "internal".into(),
            adds_taints: vec![],
            egress_class: "none".into(),
            mutation_class: "privileged_mutation".into(),
            allow_private_egress: false,
            max_response_bytes: None,
            remote_aud: Some("srv-b".into()),
            zone_mode: ZoneMode::None,
        },
    );
    let mut agents = BTreeMap::new();
    agents.insert(
        "lead".into(),
        AgentCharter {
            identities: vec![SignerKey {
                kid: "l1".into(),
                alg: JwsAlg::EdDSA,
                jwk: serde_json::from_str(&l_jwk).unwrap(),
                not_after,
                issuer_id: None,
            }],
            enforcement_mode: EnforcementMode::Shadow,
            shadow_expires_at: Some(now + 3600),
            store_mode: Some(StoreMode::Durable),
            allowed_tools: vec!["ro_tp".into(), "ro_sl".into(), "mut_srv".into()],
            allowed_zones: vec!["ZoneA".into(), "ZoneB".into()],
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
    agents.insert(
        "srv-b".into(),
        AgentCharter {
            identities: vec![SignerKey {
                kid: "b1".into(),
                alg: JwsAlg::EdDSA,
                jwk: serde_json::from_str(&b_jwk).unwrap(),
                not_after,
                issuer_id: None,
            }],
            enforcement_mode: EnforcementMode::Shadow,
            shadow_expires_at: Some(now + 3600),
            store_mode: Some(StoreMode::Durable),
            allowed_tools: vec!["ro_tp".into(), "mut_srv".into()],
            allowed_zones: vec!["ZoneA".into(), "ZoneB".into()],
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
    agents.insert(
        "srv-c".into(),
        AgentCharter {
            identities: vec![SignerKey {
                kid: "c1".into(),
                alg: JwsAlg::EdDSA,
                jwk: serde_json::from_str(&c_jwk).unwrap(),
                not_after,
                issuer_id: None,
            }],
            enforcement_mode: EnforcementMode::Enforce,
            shadow_expires_at: None,
            store_mode: Some(StoreMode::StatelessVerifier),
            allowed_tools: vec!["ro_sl".into()],
            allowed_zones: vec![],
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
    let m = Manifest {
        schema_uri: None,
        schema_version: "2.3".into(),
        bundle_epoch: 1,
        revocation_epoch: 1,
        exp: now + 3600,
        coi_groups: coi,
        quarantine_schemas: BTreeMap::new(),
        tool_registry: tools,
        agents,
    };
    let m_json = serde_json::to_string(&m).unwrap();
    let m_digest = sha256_hex(&canonicalize_jcs(&m_json).unwrap());
    let m_jws = sign_jws_jcs(JWS_TYP_MANIFEST, "m1", JwsAlg::EdDSA, &m_priv, &m_json).unwrap();
    // Policy denies mut_srv so ShadowAllow branch executes on srv-b.
    let p_jws = sign_jws_jcs(
        JWS_TYP_POLICY,
        "p1",
        JwsAlg::EdDSA,
        &p_priv,
        &serde_json::to_string(&PolicyPayload {
            schema_version: "2.0".into(),
            bundle_epoch: 1,
            revocation_epoch: 1,
            exp: now + 3600,
            cedar_schema_sha256: canonical_cedar_schema_sha256(),
            cedar_policies: r#"permit(principal, action == Kest::Action::"ToolCall", resource) when { resource.tool_id == "ro_tp" || resource.tool_id == "ro_sl" };"#
                .into(),
        })
        .unwrap(),
    )
    .unwrap();
    let bundle =
        CompiledBundle::from_bundles(&serde_json::to_string(&tb).unwrap(), &m_jws, &p_jws, now)
            .unwrap();

    assert_eq!(
        bundle.agent_store_mode("unknown-agent").unwrap_err().code,
        DenialCode::SubagentUncharted
    );
    let _ = (&c_priv, &b_priv);

    let lead_lim =
        kest_kernel::manifest::charter_to_effective_limits("lead", &m.agents["lead"], &m_digest);
    let srv_b_lim =
        kest_kernel::manifest::charter_to_effective_limits("srv-b", &m.agents["srv-b"], &m_digest);
    let srv_c_lim =
        kest_kernel::manifest::charter_to_effective_limits("srv-c", &m.agents["srv-c"], &m_digest);

    let make_lineage = |aud: &str, coi_locks: BTreeMap<String, String>| {
        sign_jws_jcs(
            JWS_TYP_LINEAGE,
            "l1",
            JwsAlg::EdDSA,
            &l_priv,
            &serde_json::to_string(&LineageClaims {
                schema_version: "2.0".into(),
                kid: "l1".into(),
                issuer_agent_id: "lead".into(),
                subject_agent_id: aud.into(),
                scope_id: "root".into(),
                parent_scope_id: None,
                session_id: "sess-1".into(),
                parent_entry_id: "e-parent".into(),
                tip_hash: sha256_hex(b"tip"),
                state_version: 1,
                bundle_epoch: 1,
                revocation_epoch: 1,
                effective_limits: lead_lim.clone(),
                taints: vec![],
                coi_locks,
                depth: 1,
                iat: now,
                exp: now + 300,
            })
            .unwrap(),
        )
        .unwrap()
    };
    let make_pop = |aud: &str, req_sha: &str, jti: &str| {
        sign_jws_jcs(
            JWS_TYP_POP,
            "l1",
            JwsAlg::EdDSA,
            &l_priv,
            &serde_json::to_string(&PopClaims {
                schema_version: "2.0".into(),
                kid: "l1".into(),
                agent_id: "lead".into(),
                aud: aud.into(),
                manifest_digest: m_digest.clone(),
                request_sha256: req_sha.into(),
                iat: now,
                exp: now + 20,
                jti: jti.into(),
            })
            .unwrap(),
        )
        .unwrap()
    };

    let srv_b_snap = SessionSnapshot {
        local_agent_id: "srv-b".into(),
        session_id: "mcp:4:lead:sess-1".into(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"g"),
        state_version: 0,
        pinned_manifest_digest: m_digest.clone(),
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 1,
        is_locked: false,
        scope_taints: BTreeMap::new(),
        scope_parents: BTreeMap::new(),
        scope_limits: BTreeMap::new(),
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    };
    let args_mut = json!({"k": "v"});
    let req_mut = compute_mcp_request_sha256(
        "tools/call",
        "mut_srv",
        &serde_json::to_string(&args_mut).unwrap(),
    )
    .unwrap();
    let args_ro = json!({"t": "a"});
    let req_ro = compute_mcp_request_sha256(
        "tools/call",
        "ro_sl",
        &serde_json::to_string(&args_ro).unwrap(),
    )
    .unwrap();
    let args_mut_sha =
        sha256_hex(&canonicalize_jcs(&serde_json::to_string(&args_mut).unwrap()).unwrap());
    let valid_appr = sign_jws_jcs(
        JWS_TYP_APPROVAL,
        "a1",
        JwsAlg::ES256,
        &a_priv,
        &serde_json::to_string(&ApprovalClaims {
            schema_version: "2.3".into(),
            kid: "a1".into(),
            session_id: "sess-1".into(),
            agent_id: "lead".into(),
            target_aud: Some("srv-b".into()),
            tool_id: "mut_srv".into(),
            args_sha256: args_mut_sha,
            iat: now,
            exp: now + 120,
            jti: "ok-appr".into(),
        })
        .unwrap(),
    )
    .unwrap();

    // pop_jti_consumed on durable -> TokenRollbackDetected
    assert_eq!(
        bundle
            .evaluate(
                now,
                &srv_b_snap,
                &KernelEvent::McpCall {
                    entry_id: "e1".into(),
                    scope_id: "root".into(),
                    server_session_id: "mcp:4:lead:sess-1".into(),
                    target_aud: "srv-b".into(),
                    expected_pop_sha256: req_mut.clone(),
                    lineage_jws: make_lineage("srv-b", BTreeMap::new()),
                    tool_id: "mut_srv".into(),
                    args_json: args_mut.clone(),
                    normalized_request_sha256: None,
                    local_charter_limits: srv_b_lim.clone(),
                    verifier_mode: StoreMode::Durable,
                },
                &RawProofs {
                    pop_jws: Some(make_pop("srv-b", &req_mut, "pj1")),
                    pop_jti_consumed: true,
                    ..Default::default()
                },
            )
            .denial_code,
        Some(DenialCode::TokenRollbackDetected)
    );

    // approval_jws on stateless_verifier -> StatelessStoreRequired
    let srv_c_snap = SessionSnapshot {
        local_agent_id: "srv-c".into(),
        ..srv_b_snap.clone()
    };
    assert_eq!(
        bundle
            .evaluate(
                now,
                &srv_c_snap,
                &KernelEvent::McpCall {
                    entry_id: "e2".into(),
                    scope_id: "root".into(),
                    server_session_id: "mcp:4:lead:sess-1".into(),
                    target_aud: "srv-c".into(),
                    expected_pop_sha256: req_ro.clone(),
                    lineage_jws: make_lineage("srv-c", BTreeMap::new()),
                    tool_id: "ro_sl".into(),
                    args_json: args_ro.clone(),
                    normalized_request_sha256: None,
                    local_charter_limits: srv_c_lim,
                    verifier_mode: StoreMode::StatelessVerifier,
                },
                &RawProofs {
                    pop_jws: Some(make_pop("srv-c", &req_ro, "pj2")),
                    approval_jws: Some(valid_appr.clone()),
                    ..Default::default()
                },
            )
            .denial_code,
        Some(DenialCode::StatelessStoreRequired)
    );

    // Unknown tool on McpCall -> ToolUnclassified
    assert_eq!(
        bundle
            .evaluate(
                now,
                &srv_b_snap,
                &KernelEvent::McpCall {
                    entry_id: "e3".into(),
                    scope_id: "root".into(),
                    server_session_id: "mcp:4:lead:sess-1".into(),
                    target_aud: "srv-b".into(),
                    expected_pop_sha256: req_mut.clone(),
                    lineage_jws: make_lineage("srv-b", BTreeMap::new()),
                    tool_id: "no_such_tool".into(),
                    args_json: args_mut.clone(),
                    normalized_request_sha256: None,
                    local_charter_limits: srv_b_lim.clone(),
                    verifier_mode: StoreMode::Durable,
                },
                &RawProofs {
                    pop_jws: Some(make_pop("srv-b", &req_mut, "pj3")),
                    ..Default::default()
                },
            )
            .denial_code,
        Some(DenialCode::ToolUnclassified)
    );

    // Locked session with and without approval
    let locked_snap = SessionSnapshot {
        is_locked: true,
        ..srv_b_snap.clone()
    };
    assert_eq!(
        bundle
            .evaluate(
                now,
                &locked_snap,
                &KernelEvent::McpCall {
                    entry_id: "e4".into(),
                    scope_id: "root".into(),
                    server_session_id: "mcp:4:lead:sess-1".into(),
                    target_aud: "srv-b".into(),
                    expected_pop_sha256: req_mut.clone(),
                    lineage_jws: make_lineage("srv-b", BTreeMap::new()),
                    tool_id: "mut_srv".into(),
                    args_json: args_mut.clone(),
                    normalized_request_sha256: None,
                    local_charter_limits: srv_b_lim.clone(),
                    verifier_mode: StoreMode::Durable,
                },
                &RawProofs {
                    pop_jws: Some(make_pop("srv-b", &req_mut, "pj4")),
                    ..Default::default()
                },
            )
            .denial_code,
        Some(DenialCode::SessionLocked)
    );
    assert_eq!(
        bundle
            .evaluate(
                now,
                &locked_snap,
                &KernelEvent::McpCall {
                    entry_id: "e5".into(),
                    scope_id: "root".into(),
                    server_session_id: "mcp:4:lead:sess-1".into(),
                    target_aud: "srv-b".into(),
                    expected_pop_sha256: req_mut.clone(),
                    lineage_jws: make_lineage("srv-b", BTreeMap::new()),
                    tool_id: "mut_srv".into(),
                    args_json: args_mut.clone(),
                    normalized_request_sha256: None,
                    local_charter_limits: srv_b_lim.clone(),
                    verifier_mode: StoreMode::Durable,
                },
                &RawProofs {
                    pop_jws: Some(make_pop("srv-b", &req_mut, "pj5")),
                    approval_jws: Some(valid_appr.clone()),
                    ..Default::default()
                },
            )
            .denial_code,
        Some(DenialCode::ApprovalCannotOverrideInvariant)
    );

    // Caller coi_locks unknown zone -> ManifestCeilingExceeded; conflicting observed_zones -> ChineseWallConflict
    assert_eq!(
        bundle
            .evaluate(
                now,
                &srv_b_snap,
                &KernelEvent::McpCall {
                    entry_id: "e6".into(),
                    scope_id: "root".into(),
                    server_session_id: "mcp:4:lead:sess-1".into(),
                    target_aud: "srv-b".into(),
                    expected_pop_sha256: req_mut.clone(),
                    lineage_jws: make_lineage(
                        "srv-b",
                        BTreeMap::from([("g".into(), "ZoneUnknown".into())])
                    ),
                    tool_id: "mut_srv".into(),
                    args_json: args_mut.clone(),
                    normalized_request_sha256: None,
                    local_charter_limits: srv_b_lim.clone(),
                    verifier_mode: StoreMode::Durable,
                },
                &RawProofs {
                    pop_jws: Some(make_pop("srv-b", &req_mut, "pj6")),
                    ..Default::default()
                },
            )
            .denial_code,
        Some(DenialCode::ManifestCeilingExceeded)
    );
    let obs_b_snap = SessionSnapshot {
        observed_zones: vec!["ZoneB".into()],
        ..srv_b_snap.clone()
    };
    assert_eq!(
        bundle
            .evaluate(
                now,
                &obs_b_snap,
                &KernelEvent::McpCall {
                    entry_id: "e7".into(),
                    scope_id: "root".into(),
                    server_session_id: "mcp:4:lead:sess-1".into(),
                    target_aud: "srv-b".into(),
                    expected_pop_sha256: req_mut.clone(),
                    lineage_jws: make_lineage(
                        "srv-b",
                        BTreeMap::from([("g".into(), "ZoneA".into())])
                    ),
                    tool_id: "mut_srv".into(),
                    args_json: args_mut.clone(),
                    normalized_request_sha256: None,
                    local_charter_limits: srv_b_lim.clone(),
                    verifier_mode: StoreMode::Durable,
                },
                &RawProofs {
                    pop_jws: Some(make_pop("srv-b", &req_mut, "pj7")),
                    ..Default::default()
                },
            )
            .denial_code,
        Some(DenialCode::ChineseWallConflict)
    );

    // Shadow mode policy deny on McpCall -> ShadowAllow with receipt_claims_out_json + finalize_mcp_receipt with witnessed_peer
    let shd_eff = bundle.evaluate(
        now,
        &srv_b_snap,
        &KernelEvent::McpCall {
            entry_id: "e8".into(),
            scope_id: "root".into(),
            server_session_id: "mcp:4:lead:sess-1".into(),
            target_aud: "srv-b".into(),
            expected_pop_sha256: req_mut.clone(),
            lineage_jws: make_lineage("srv-b", BTreeMap::new()),
            tool_id: "mut_srv".into(),
            args_json: args_mut,
            normalized_request_sha256: None,
            local_charter_limits: srv_b_lim,
            verifier_mode: StoreMode::Durable,
        },
        &RawProofs {
            pop_jws: Some(make_pop("srv-b", &req_mut, "pj8")),
            ..Default::default()
        },
    );
    assert_eq!(shd_eff.decision, KernelDecision::ShadowAllow);
    let draft_json = shd_eff.receipt_claims_out_json.unwrap();
    let wp = WitnessedPeer {
        session_id: "mcp:4:lead:sess-1".into(),
        entry_id: "b-8".into(),
        tip_hash: sha256_hex(b"tip"),
    };
    let resp_sha_hex = sha256_hex(b"resp");
    let finalized = bundle
        .finalize_mcp_receipt(
            &draft_json,
            JwsAlg::EdDSA,
            Some(&serde_json::to_string(&wp).unwrap()),
            &BTreeMap::new(),
            &[],
            None,
            None,
            None,
            Some(&resp_sha_hex),
        )
        .unwrap()
        .expect("finalized receipt");
    assert!(finalized.contains("witnessed_peer"));

    // inspect_mcp_response_bytes: ResponseSizeExceeded & heterogeneous zones in shadow and enforce mode
    let lead_shadow_snap = SessionSnapshot {
        local_agent_id: "lead".into(),
        session_id: "sess-1".into(),
        scope_id: "root".into(),
        tip_hash: sha256_hex(b"g"),
        state_version: 0,
        pinned_manifest_digest: m_digest.clone(),
        pinned_policy_digest: bundle.policy_digest.clone(),
        pinned_bundle_epoch: 1,
        is_locked: false,
        scope_taints: BTreeMap::new(),
        scope_parents: [("root".into(), None)].into(),
        scope_limits: [(
            "root".into(),
            ScopeLimitRecord {
                agent_id: "lead".into(),
                effective_limits: lead_lim.clone(),
                remaining_depth: 0,
            },
        )]
        .into(),
        coi_locks: BTreeMap::new(),
        observed_zones: vec![],
        quarantined_returns: 0,
        quarantined_return_bytes: 0,
    };
    let make_valid_rcpt = |resp_json: &str, zones: Vec<String>| {
        let (resp_sha, _) = compute_mcp_response_sha256(resp_json).unwrap();
        let rcpt = ReceiptClaims {
            schema_version: "2.3".into(),
            kid: "b1".into(),
            issuer_agent_id: "srv-b".into(),
            caller_agent_id: "lead".into(),
            session_id: "sess-1".into(),
            scope_id: "root".into(),
            tool_id: "ro_tp".into(),
            pop_jti: "pj-r".into(),
            request_sha256: "rq-r".into(),
            response_sha256: resp_sha,
            manifest_digest: m_digest.clone(),
            bundle_epoch: 1,
            revocation_epoch: 1,
            enforcement_mode: EnforcementMode::Enforce,
            verifier_mode: StoreMode::Durable,
            decision: KernelDecision::Allow,
            denial_code: None,
            added_taints: vec![],
            observed_zones: zones,
            session_locked: false,
            zones_truncated: false,
            witnessed_peer: Some(wp.clone()),
            iat: now,
            exp: now + 300,
        };
        sign_jws_jcs(
            JWS_TYP_RECEIPT,
            "b1",
            JwsAlg::EdDSA,
            &b_priv,
            &serde_json::to_string(&rcpt).unwrap(),
        )
        .unwrap()
    };

    let big_resp = format!(
        r#"{{"content":[{{"text":"{}","type":"text"}}],"isError":false}}"#,
        "x".repeat(300)
    );
    let big_rcpt = make_valid_rcpt(&big_resp, vec!["ZoneA".into()]);
    let eff_big = bundle
        .inspect_mcp_response_bytes(
            &serde_json::to_string(&lead_shadow_snap).unwrap(),
            "root",
            "ro_tp",
            None,
            Some(&big_rcpt),
            Some("srv-b"),
            Some("pj-r"),
            Some("rq-r"),
            big_resp.as_bytes(),
            now,
        )
        .unwrap();
    assert_eq!(eff_big.denial_code, Some(DenialCode::ResponseSizeExceeded));

    let ok_resp = r#"{"content":[{"text":"{\"t\":\"a\"}","type":"text"}],"isError":false}"#;
    let het_rcpt = make_valid_rcpt(ok_resp, vec!["ZoneA".into(), "ZoneB".into()]);
    let eff_shd_z = bundle
        .inspect_mcp_response_bytes(
            &serde_json::to_string(&lead_shadow_snap).unwrap(),
            "root",
            "ro_tp",
            None,
            Some(&het_rcpt),
            Some("srv-b"),
            Some("pj-r"),
            Some("rq-r"),
            ok_resp.as_bytes(),
            now,
        )
        .unwrap();
    assert_eq!(eff_shd_z.decision, KernelDecision::ShadowAllow);
    assert_eq!(
        eff_shd_z.denial_code,
        Some(DenialCode::PostResponseZoneViolation)
    );
    assert!(!eff_shd_z.state_mutations.lock_session);

    let mut enf_lim = lead_lim;
    enf_lim.enforcement_mode = EnforcementMode::Enforce;
    let lead_enf_snap = SessionSnapshot {
        scope_limits: [(
            "root".into(),
            ScopeLimitRecord {
                agent_id: "lead".into(),
                effective_limits: enf_lim,
                remaining_depth: 0,
            },
        )]
        .into(),
        ..lead_shadow_snap
    };
    let eff_enf_z = bundle
        .inspect_mcp_response_bytes(
            &serde_json::to_string(&lead_enf_snap).unwrap(),
            "root",
            "ro_tp",
            None,
            Some(&het_rcpt),
            Some("srv-b"),
            Some("pj-r"),
            Some("rq-r"),
            ok_resp.as_bytes(),
            now,
        )
        .unwrap();
    assert_eq!(eff_enf_z.decision, KernelDecision::Deny);
    assert_eq!(
        eff_enf_z.denial_code,
        Some(DenialCode::PostResponseZoneViolation)
    );
    assert!(eff_enf_z.state_mutations.lock_session);
}
