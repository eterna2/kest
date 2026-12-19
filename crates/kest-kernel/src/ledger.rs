use std::collections::BTreeMap;

use crate::crypto::{validate_trust_bundle, verify_jws_jcs};
use crate::jcs::sha256_hex;
use crate::types::{
    DenialCode, JWS_TYP_ENTRY, JWS_TYP_SEGMENT_META, KernelError, LedgerEntryClaims, LedgerFailure,
    SegmentMetaClaims, TrustBundle, VerifyLedgerResult, WitnessCheck,
};

const VALID_EVENT_KINDS: &[&str] = &[
    "INTENT",
    "OUTCOME",
    "DENY",
    "SHADOW_WOULD_DENY",
    "INDETERMINATE",
];

fn verify_entry_slice(
    trust_bundle: &TrustBundle,
    entries_jws: &[String],
    failures: &mut Vec<LedgerFailure>,
) -> Vec<(String, LedgerEntryClaims)> {
    let mut verified = Vec::with_capacity(entries_jws.len());
    for (idx, jws) in entries_jws.iter().enumerate() {
        let entry_sha256 = sha256_hex(jws.as_bytes());
        match verify_jws_jcs::<LedgerEntryClaims>(
            jws,
            JWS_TYP_ENTRY,
            &trust_bundle.ledger_verifiers,
            DenialCode::LedgerWriteFailed,
        ) {
            Ok((v, key)) => {
                let c = &v.claims;
                if c.schema_version != "2.0" {
                    failures.push(LedgerFailure {
                        session_id: c.session_id.clone(),
                        entry_id: c.entry_id.clone(),
                        seq: c.seq,
                        reason: "invalid schema_version".into(),
                    });
                    continue;
                }
                if key.issuer_id.as_deref() != Some(c.issuer_id.as_str()) {
                    failures.push(LedgerFailure {
                        session_id: c.session_id.clone(),
                        entry_id: c.entry_id.clone(),
                        seq: c.seq,
                        reason: format!("issuer_id mismatch for kid '{}'", key.kid),
                    });
                    continue;
                }
                if c.created_at_utc > key.not_after {
                    failures.push(LedgerFailure {
                        session_id: c.session_id.clone(),
                        entry_id: c.entry_id.clone(),
                        seq: c.seq,
                        reason: "entry created_at_utc exceeds signer not_after".into(),
                    });
                    continue;
                }
                if !VALID_EVENT_KINDS.contains(&c.event_kind.as_str()) {
                    failures.push(LedgerFailure {
                        session_id: c.session_id.clone(),
                        entry_id: c.entry_id.clone(),
                        seq: c.seq,
                        reason: format!("unknown event_kind '{}'", c.event_kind),
                    });
                    continue;
                }
                verified.push((entry_sha256, v.claims));
            }
            Err(err) => {
                failures.push(LedgerFailure {
                    session_id: String::new(),
                    entry_id: format!("index:{idx}"),
                    seq: idx as u64,
                    reason: err.to_string(),
                });
            }
        }
    }
    verified
}

fn is_lowercase_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_store_id(store_id: &str) -> bool {
    if store_id.is_empty()
        || store_id.len() > 64
        || store_id == "."
        || store_id == ".."
        || store_id.ends_with('.')
    {
        return false;
    }
    store_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn verify_segment_meta(
    trust_bundle: &TrustBundle,
    segment_meta_jws: &str,
) -> Result<SegmentMetaClaims, KernelError> {
    validate_trust_bundle(trust_bundle)?;

    let (verified, key) = verify_jws_jcs::<SegmentMetaClaims>(
        segment_meta_jws,
        JWS_TYP_SEGMENT_META,
        &trust_bundle.ledger_verifiers,
        DenialCode::LedgerWriteFailed,
    )?;
    let claims = verified.claims;

    if claims.schema_version != "1.0" {
        return Err(KernelError::new(
            DenialCode::LedgerWriteFailed,
            format!(
                "invalid segment_meta schema_version '{}'",
                claims.schema_version
            ),
        ));
    }
    if claims.kid != key.kid {
        return Err(KernelError::new(
            DenialCode::LedgerWriteFailed,
            format!(
                "segment_meta claims.kid '{}' does not match JWS header kid '{}'",
                claims.kid, key.kid
            ),
        ));
    }
    if key.issuer_id.as_deref() != Some(claims.issuer_id.as_str()) {
        return Err(KernelError::new(
            DenialCode::LedgerWriteFailed,
            format!("issuer_id mismatch for kid '{}'", key.kid),
        ));
    }
    if claims.sealed_at_utc > key.not_after {
        return Err(KernelError::new(
            DenialCode::LedgerWriteFailed,
            "segment_meta sealed_at_utc exceeds signer not_after",
        ));
    }
    if !is_valid_store_id(&claims.store_id) {
        return Err(KernelError::new(
            DenialCode::LedgerWriteFailed,
            format!("invalid segment_meta store_id '{}'", claims.store_id),
        ));
    }
    if claims.agent_id.trim().is_empty() || claims.agent_id.len() > 256 {
        return Err(KernelError::new(
            DenialCode::LedgerWriteFailed,
            "segment_meta agent_id must be non-empty and <= 256 UTF-8 bytes",
        ));
    }
    if claims.worker_instance_id.trim().is_empty() || claims.worker_instance_id.len() > 256 {
        return Err(KernelError::new(
            DenialCode::LedgerWriteFailed,
            "segment_meta worker_instance_id must be non-empty and <= 256 UTF-8 bytes",
        ));
    }
    if claims.generation < 1 {
        return Err(KernelError::new(
            DenialCode::LedgerWriteFailed,
            "segment_meta generation must be >= 1",
        ));
    }
    let expected_segment_id = format!("{}-gen-{:06}", claims.store_id, claims.generation);
    if claims.segment_id != expected_segment_id {
        return Err(KernelError::new(
            DenialCode::LedgerWriteFailed,
            format!(
                "segment_meta segment_id '{}' does not match expected '{}'",
                claims.segment_id, expected_segment_id
            ),
        ));
    }
    if !is_lowercase_hex64(&claims.merkle_entries_digest) {
        return Err(KernelError::new(
            DenialCode::LedgerWriteFailed,
            "segment_meta merkle_entries_digest must be 64 lowercase hex characters",
        ));
    }

    match (
        claims.entry_count,
        claims.min_created_at_utc,
        claims.max_created_at_utc,
    ) {
        (0, None, None) => {}
        (n, Some(min_ts), Some(max_ts)) if n > 0 && min_ts <= max_ts => {}
        _ => {
            return Err(KernelError::new(
                DenialCode::LedgerWriteFailed,
                "segment_meta entry_count and min/max_created_at_utc are inconsistent",
            ));
        }
    }

    if claims.generation == 1 {
        if claims.prev_generation.is_some()
            || claims.prev_segment_id.is_some()
            || claims.prev_segment_sha256.is_some()
        {
            return Err(KernelError::new(
                DenialCode::LedgerWriteFailed,
                "generation 1 segment_meta must have null prev_generation, prev_segment_id, and prev_segment_sha256",
            ));
        }
    } else {
        let expected_prev_gen = claims.generation - 1;
        if claims.prev_generation != Some(expected_prev_gen) {
            return Err(KernelError::new(
                DenialCode::LedgerWriteFailed,
                format!(
                    "segment_meta prev_generation {:?} does not match expected {}",
                    claims.prev_generation, expected_prev_gen
                ),
            ));
        }
        let expected_prev_id = format!("{}-gen-{:06}", claims.store_id, expected_prev_gen);
        if claims.prev_segment_id.as_deref() != Some(expected_prev_id.as_str()) {
            return Err(KernelError::new(
                DenialCode::LedgerWriteFailed,
                format!(
                    "segment_meta prev_segment_id {:?} does not match expected '{}'",
                    claims.prev_segment_id, expected_prev_id
                ),
            ));
        }
        if !claims
            .prev_segment_sha256
            .as_deref()
            .is_some_and(is_lowercase_hex64)
        {
            return Err(KernelError::new(
                DenialCode::LedgerWriteFailed,
                "segment_meta prev_segment_sha256 must be 64 lowercase hex characters for generation > 1",
            ));
        }
    }

    Ok(claims)
}

pub fn verify_ledger_chain(
    trust_bundle: &TrustBundle,
    ledger_entries_jws: &[String],
    witness_entries_jws: &[Vec<String>],
) -> Result<VerifyLedgerResult, KernelError> {
    verify_ledger_chain_with_options(trust_bundle, ledger_entries_jws, witness_entries_jws, false)
}

pub fn verify_ledger_chain_with_options(
    trust_bundle: &TrustBundle,
    ledger_entries_jws: &[String],
    witness_entries_jws: &[Vec<String>],
    allow_archived_prefix: bool,
) -> Result<VerifyLedgerResult, KernelError> {
    validate_trust_bundle(trust_bundle)?;

    let mut failures = Vec::new();
    let verified = verify_entry_slice(trust_bundle, ledger_entries_jws, &mut failures);
    let indeterminate_entries = verified
        .iter()
        .filter(|(_, c)| c.event_kind == "INDETERMINATE")
        .count();

    let mut witness_map: BTreeMap<(String, String), (Option<String>, String)> = BTreeMap::new();
    for (peer_idx, peer_entries) in witness_entries_jws.iter().enumerate() {
        let mut peer_failures = Vec::new();
        let peer_verified = verify_entry_slice(trust_bundle, peer_entries, &mut peer_failures);
        for pf in peer_failures {
            failures.push(LedgerFailure {
                session_id: pf.session_id,
                entry_id: pf.entry_id,
                seq: pf.seq,
                reason: format!("witness ledger #{peer_idx}: {}", pf.reason),
            });
        }
        for (sha, claims) in peer_verified {
            witness_map.insert(
                (claims.session_id, claims.entry_id),
                (Some(format!("witness-{peer_idx}")), sha),
            );
        }
    }

    let mut by_session: BTreeMap<String, Vec<(String, LedgerEntryClaims)>> = BTreeMap::new();
    for (sha, claims) in &verified {
        by_session
            .entry(claims.session_id.clone())
            .or_default()
            .push((sha.clone(), claims.clone()));
    }

    let mut witness_checks = Vec::new();
    let mut sessions_verified = 0usize;

    for (session_id, mut entries) in by_session {
        entries.sort_by_key(|(_, c)| c.seq);
        let mut session_ok = true;
        let mut prev_sha: Option<String> = None;
        let base_seq = if allow_archived_prefix {
            entries.first().map_or(0, |(_, c)| c.seq)
        } else {
            0
        };

        for (idx, (sha, claims)) in entries.into_iter().enumerate() {
            match base_seq.checked_add(idx as u64) {
                Some(expected_seq) => {
                    if claims.seq != expected_seq {
                        session_ok = false;
                        failures.push(LedgerFailure {
                            session_id: session_id.clone(),
                            entry_id: claims.entry_id.clone(),
                            seq: claims.seq,
                            reason: format!(
                                "expected contiguous seq {expected_seq}, got {}",
                                claims.seq
                            ),
                        });
                    }
                }
                None => {
                    session_ok = false;
                    failures.push(LedgerFailure {
                        session_id: session_id.clone(),
                        entry_id: claims.entry_id.clone(),
                        seq: claims.seq,
                        reason: "expected contiguous seq overflow".into(),
                    });
                }
            }

            let parents_ok = if idx == 0 && allow_archived_prefix && base_seq > 0 {
                match &claims.witnessed_peer {
                    None => {
                        claims.parent_hashes.len() == 1
                            && is_lowercase_hex64(&claims.parent_hashes[0])
                    }
                    Some(wp) => {
                        claims.parent_hashes.len() == 2
                            && is_lowercase_hex64(&claims.parent_hashes[0])
                            && claims.parent_hashes[1] == wp.tip_hash
                    }
                }
            } else {
                let expected_parents: Vec<String> = match (idx, &claims.witnessed_peer) {
                    (0, None) => vec![],
                    (0, Some(wp)) => vec![wp.tip_hash.clone()],
                    (_, None) => prev_sha.iter().cloned().collect(),
                    (_, Some(wp)) => {
                        let mut p = Vec::with_capacity(2);
                        if let Some(prev) = &prev_sha {
                            p.push(prev.clone());
                        }
                        p.push(wp.tip_hash.clone());
                        p
                    }
                };
                claims.parent_hashes == expected_parents
            };

            if !parents_ok {
                session_ok = false;
                failures.push(LedgerFailure {
                    session_id: session_id.clone(),
                    entry_id: claims.entry_id.clone(),
                    seq: claims.seq,
                    reason: "parent_hashes mismatch".into(),
                });
            }

            if let Some(wp) = &claims.witnessed_peer {
                match witness_map.get(&(wp.session_id.clone(), wp.entry_id.clone())) {
                    Some((peer_label, peer_sha)) if peer_sha == &wp.tip_hash => {
                        witness_checks.push(WitnessCheck {
                            peer_ledger: peer_label.clone(),
                            session_id: wp.session_id.clone(),
                            witnessed_entry_id: wp.entry_id.clone(),
                            verified: true,
                            reason: None,
                        });
                    }
                    Some((peer_label, _)) => {
                        session_ok = false;
                        witness_checks.push(WitnessCheck {
                            peer_ledger: peer_label.clone(),
                            session_id: wp.session_id.clone(),
                            witnessed_entry_id: wp.entry_id.clone(),
                            verified: false,
                            reason: Some("witnessed peer tip_hash mismatch".into()),
                        });
                    }
                    None => {
                        session_ok = false;
                        witness_checks.push(WitnessCheck {
                            peer_ledger: None,
                            session_id: wp.session_id.clone(),
                            witnessed_entry_id: wp.entry_id.clone(),
                            verified: false,
                            reason: Some(
                                "witnessed peer entry missing from witness ledgers".into(),
                            ),
                        });
                    }
                }
            }

            prev_sha = Some(sha);
        }

        if session_ok {
            sessions_verified += 1;
        }
    }

    let merkle_verified = failures.is_empty() && witness_checks.iter().all(|w| w.verified);

    Ok(VerifyLedgerResult {
        merkle_verified,
        verified_entries: verified.len(),
        indeterminate_entries,
        sessions_verified,
        witness_checks,
        failures,
    })
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use p256::pkcs8::DecodePrivateKey as _;
    use serde_json::json;

    use super::*;
    use crate::crypto::{generate_keypair, sign_jws_jcs};
    use crate::types::{EnforcementMode, JwsAlg, SignerKey, WitnessedPeer};

    struct LedgerTestKeys {
        tb: TrustBundle,
        ed_priv: String,
        es_priv: String,
        manifest_priv: String,
        not_after: i64,
    }

    fn setup_keys() -> LedgerTestKeys {
        let not_after = 1_900_000_000;
        let (ed_priv, ed_jwk) = generate_keypair(JwsAlg::EdDSA).expect("ed25519");
        let (es_priv, es_jwk) = generate_keypair(JwsAlg::ES256).expect("es256");
        let (manifest_priv, manifest_jwk) = generate_keypair(JwsAlg::EdDSA).expect("manifest");
        let tb = TrustBundle {
            schema_version: "2.0".into(),
            bundle_id: "tb-seg-test".into(),
            manifest_signers: vec![SignerKey {
                kid: "m-kid".into(),
                alg: JwsAlg::EdDSA,
                jwk: serde_json::from_str(&manifest_jwk).expect("jwk"),
                not_after,
                issuer_id: None,
            }],
            policy_signers: vec![],
            approval_signers: vec![],
            ledger_verifiers: vec![
                SignerKey {
                    kid: "l-ed".into(),
                    alg: JwsAlg::EdDSA,
                    jwk: serde_json::from_str(&ed_jwk).expect("jwk"),
                    not_after,
                    issuer_id: Some("svc-alpha".into()),
                },
                SignerKey {
                    kid: "l-es".into(),
                    alg: JwsAlg::ES256,
                    jwk: serde_json::from_str(&es_jwk).expect("jwk"),
                    not_after,
                    issuer_id: Some("svc-beta".into()),
                },
            ],
        };
        LedgerTestKeys {
            tb,
            ed_priv,
            es_priv,
            manifest_priv,
            not_after,
        }
    }

    fn base_gen1_claims() -> SegmentMetaClaims {
        SegmentMetaClaims {
            schema_version: "1.0".into(),
            kid: "l-ed".into(),
            issuer_id: "svc-alpha".into(),
            store_id: "store-0123456789abcdef".into(),
            agent_id: "secops-triage".into(),
            worker_instance_id: "secops-pod-0".into(),
            generation: 1,
            segment_id: "store-0123456789abcdef-gen-000001".into(),
            prev_generation: None,
            prev_segment_id: None,
            prev_segment_sha256: None,
            entry_count: 3,
            min_created_at_utc: Some(1_700_000_000),
            max_created_at_utc: Some(1_700_000_120),
            merkle_entries_digest: sha256_hex(b"entries"),
            sealed_at_utc: 1_700_000_200,
        }
    }

    fn sign_seg(keys: &LedgerTestKeys, claims: &SegmentMetaClaims) -> String {
        sign_jws_jcs(
            JWS_TYP_SEGMENT_META,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(claims).expect("json"),
        )
        .expect("sign segment_meta")
    }

    fn make_entry_claims(
        kid: &str,
        issuer_id: &str,
        session_id: &str,
        entry_id: &str,
        seq: u64,
        parent_hashes: Vec<String>,
        witnessed_peer: Option<WitnessedPeer>,
    ) -> LedgerEntryClaims {
        LedgerEntryClaims {
            schema_version: "2.0".into(),
            kid: kid.into(),
            issuer_id: issuer_id.into(),
            entry_id: entry_id.into(),
            parent_hashes,
            session_id: session_id.into(),
            scope_id: "root".into(),
            seq,
            event_kind: "INTENT".into(),
            action_kind: "ToolCall".into(),
            denial_code: None,
            tool_id: Some("read_email".into()),
            zone_id: None,
            bundle_epoch: 1,
            manifest_digest: "m-digest".into(),
            enforcement_mode: EnforcementMode::Enforce,
            matched_cedar_rule_ids: vec![],
            payload_sha256: sha256_hex(entry_id.as_bytes()),
            approval_jti: None,
            approver_kid: None,
            witnessed_peer,
            created_at_utc: 1_700_000_000 + seq as i64,
        }
    }

    #[test]
    fn verify_segment_meta_valid_gen1_empty_populated_and_gen2_es256() {
        let keys = setup_keys();

        // Gen 1 populated
        let c1 = base_gen1_claims();
        let jws1 = sign_seg(&keys, &c1);
        let out1 = verify_segment_meta(&keys.tb, &jws1).expect("valid gen1");
        assert_eq!(out1, c1);

        // Gen 1 empty (entry_count == 0, min/max None) + exact boundary not_after + 256-byte UTF-8 identities + valid dotted store_id
        let utf8_256 = "é".repeat(128);
        assert_eq!(utf8_256.len(), 256);
        let mut c1_empty = base_gen1_claims();
        c1_empty.store_id = "svc.tmp".into();
        c1_empty.segment_id = "svc.tmp-gen-000001".into();
        c1_empty.agent_id = utf8_256.clone();
        c1_empty.worker_instance_id = utf8_256;
        c1_empty.entry_count = 0;
        c1_empty.min_created_at_utc = None;
        c1_empty.max_created_at_utc = None;
        c1_empty.merkle_entries_digest = sha256_hex(b"");
        c1_empty.sealed_at_utc = keys.not_after;
        let out_empty =
            verify_segment_meta(&keys.tb, &sign_seg(&keys, &c1_empty)).expect("valid empty gen1");
        assert_eq!(out_empty, c1_empty);

        // Gen 2 signed with ES256 and min == max timestamp
        let c2 = SegmentMetaClaims {
            schema_version: "1.0".into(),
            kid: "l-es".into(),
            issuer_id: "svc-beta".into(),
            store_id: ".a_B-9".into(),
            agent_id: "agent-1".into(),
            worker_instance_id: "pod-2".into(),
            generation: 2,
            segment_id: ".a_B-9-gen-000002".into(),
            prev_generation: Some(1),
            prev_segment_id: Some(".a_B-9-gen-000001".into()),
            prev_segment_sha256: Some("0123456789abcdef".repeat(4)),
            entry_count: 1,
            min_created_at_utc: Some(1_700_000_500),
            max_created_at_utc: Some(1_700_000_500),
            merkle_entries_digest: "fedcba9876543210".repeat(4),
            sealed_at_utc: 1_700_000_600,
        };
        let jws2 = sign_jws_jcs(
            JWS_TYP_SEGMENT_META,
            "l-es",
            JwsAlg::ES256,
            &keys.es_priv,
            &serde_json::to_string(&c2).expect("json"),
        )
        .expect("sign es256");
        let out2 = verify_segment_meta(&keys.tb, &jws2).expect("valid gen2 es256");
        assert_eq!(out2, c2);
    }

    #[test]
    fn verify_segment_meta_rejects_bundle_typ_role_jcs_schema_and_unknown_fields() {
        let keys = setup_keys();
        let c1 = base_gen1_claims();
        let valid_jws = sign_seg(&keys, &c1);

        // Invalid TrustBundle
        let mut bad_tb = keys.tb.clone();
        bad_tb.schema_version = "1.0".into();
        assert_eq!(
            verify_segment_meta(&bad_tb, &valid_jws)
                .expect_err("bad bundle")
                .code,
            DenialCode::ManifestSignatureInvalid
        );

        // Wrong JWS typ
        let wrong_typ = sign_jws_jcs(
            JWS_TYP_ENTRY,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(&c1).expect("json"),
        )
        .expect("sign");
        assert_eq!(
            verify_segment_meta(&keys.tb, &wrong_typ)
                .expect_err("wrong typ")
                .code,
            DenialCode::LedgerWriteFailed
        );

        // Signed with manifest_signers key (role separation)
        let mut wrong_role_claims = c1.clone();
        wrong_role_claims.kid = "m-kid".into();
        let wrong_role_jws = sign_jws_jcs(
            JWS_TYP_SEGMENT_META,
            "m-kid",
            JwsAlg::EdDSA,
            &keys.manifest_priv,
            &serde_json::to_string(&wrong_role_claims).expect("json"),
        )
        .expect("sign");
        assert_eq!(
            verify_segment_meta(&keys.tb, &wrong_role_jws)
                .expect_err("wrong role")
                .code,
            DenialCode::LedgerWriteFailed
        );

        // Non-canonical JCS payload
        let raw_hdr = URL_SAFE_NO_PAD
            .encode(br#"{"alg":"EdDSA","kid":"l-ed","typ":"application/kest-segment-meta+jws"}"#);
        let raw_pay =
            URL_SAFE_NO_PAD.encode(format!("  {}  ", serde_json::to_string(&c1).unwrap()));
        let sk = EdSigningKey::from_pkcs8_pem(&keys.ed_priv).expect("pem");
        let sig = sk
            .sign(format!("{raw_hdr}.{raw_pay}").as_bytes())
            .to_bytes();
        let non_canon_jws = format!("{raw_hdr}.{raw_pay}.{}", URL_SAFE_NO_PAD.encode(sig));
        assert_eq!(
            verify_segment_meta(&keys.tb, &non_canon_jws)
                .expect_err("non canonical")
                .code,
            DenialCode::NonCanonicalPayload
        );

        // Unknown extra field rejected by deny_unknown_fields
        let mut extra_val = serde_json::to_value(&c1).expect("val");
        extra_val
            .as_object_mut()
            .expect("obj")
            .insert("extra".into(), json!(true));
        let extra_jws = sign_jws_jcs(
            JWS_TYP_SEGMENT_META,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(&extra_val).expect("json"),
        )
        .expect("sign");
        assert_eq!(
            verify_segment_meta(&keys.tb, &extra_jws)
                .expect_err("unknown field")
                .code,
            DenialCode::LedgerWriteFailed
        );

        // Wrong schema_version
        let mut bad_ver = c1;
        bad_ver.schema_version = "2.0".into();
        assert_eq!(
            verify_segment_meta(&keys.tb, &sign_seg(&keys, &bad_ver))
                .expect_err("bad schema_version")
                .code,
            DenialCode::LedgerWriteFailed
        );
    }

    #[test]
    fn verify_segment_meta_rejects_kid_issuer_and_not_after_mismatches() {
        let keys = setup_keys();

        // Payload kid != header/verifier kid
        let mut bad_kid = base_gen1_claims();
        bad_kid.kid = "l-es".into();
        let err_kid =
            verify_segment_meta(&keys.tb, &sign_seg(&keys, &bad_kid)).expect_err("kid mismatch");
        assert_eq!(err_kid.code, DenialCode::LedgerWriteFailed);
        assert!(err_kid.message.contains("kid"));

        // issuer_id mismatch
        let mut bad_issuer = base_gen1_claims();
        bad_issuer.issuer_id = "svc-beta".into();
        let err_iss = verify_segment_meta(&keys.tb, &sign_seg(&keys, &bad_issuer))
            .expect_err("issuer mismatch");
        assert_eq!(err_iss.code, DenialCode::LedgerWriteFailed);
        assert!(err_iss.message.contains("issuer_id"));

        // sealed_at_utc > key.not_after
        let mut expired = base_gen1_claims();
        expired.sealed_at_utc = keys.not_after + 1;
        let err_exp =
            verify_segment_meta(&keys.tb, &sign_seg(&keys, &expired)).expect_err("not_after");
        assert_eq!(err_exp.code, DenialCode::LedgerWriteFailed);
        assert!(err_exp.message.contains("not_after"));
    }

    #[test]
    fn verify_segment_meta_rejects_invalid_store_id_and_identity_bounds() {
        let keys = setup_keys();

        let max_store = "s".repeat(64);
        let mut ok_max = base_gen1_claims();
        ok_max.store_id = max_store.clone();
        ok_max.segment_id = format!("{max_store}-gen-000001");
        assert!(verify_segment_meta(&keys.tb, &sign_seg(&keys, &ok_max)).is_ok());

        let too_long_store = "s".repeat(65);
        for bad_store in [
            "",
            ".",
            "..",
            "...",
            "abc.",
            "a/b",
            "a\\b",
            "a b",
            "störe",
            too_long_store.as_str(),
        ] {
            let mut c = base_gen1_claims();
            c.store_id = bad_store.into();
            c.segment_id = format!("{bad_store}-gen-000001");
            let err =
                verify_segment_meta(&keys.tb, &sign_seg(&keys, &c)).expect_err("bad store_id");
            assert_eq!(err.code, DenialCode::LedgerWriteFailed, "store={bad_store}");
        }

        // agent_id & worker_instance_id empty, whitespace-only, > 256 ASCII bytes, > 256 UTF-8 bytes
        let utf8_258 = "é".repeat(129); // 129 chars, 258 UTF-8 bytes
        assert_eq!(utf8_258.chars().count(), 129);
        assert_eq!(utf8_258.len(), 258);
        let ascii_257 = "a".repeat(257);

        for bad_ident in ["", "   \t\n ", ascii_257.as_str(), utf8_258.as_str()] {
            let mut bad_agent = base_gen1_claims();
            bad_agent.agent_id = bad_ident.into();
            assert_eq!(
                verify_segment_meta(&keys.tb, &sign_seg(&keys, &bad_agent))
                    .expect_err("bad agent_id")
                    .code,
                DenialCode::LedgerWriteFailed
            );

            let mut bad_worker = base_gen1_claims();
            bad_worker.worker_instance_id = bad_ident.into();
            assert_eq!(
                verify_segment_meta(&keys.tb, &sign_seg(&keys, &bad_worker))
                    .expect_err("bad worker_instance_id")
                    .code,
                DenialCode::LedgerWriteFailed
            );
        }
    }

    #[test]
    fn verify_segment_meta_rejects_generation_segment_id_digest_timestamps_and_prev_chain() {
        let keys = setup_keys();

        // generation == 0
        let mut gen0 = base_gen1_claims();
        gen0.generation = 0;
        gen0.segment_id = format!("{}-gen-000000", gen0.store_id);
        assert_eq!(
            verify_segment_meta(&keys.tb, &sign_seg(&keys, &gen0))
                .expect_err("gen 0")
                .code,
            DenialCode::LedgerWriteFailed
        );

        // segment_id format mismatch
        for bad_seg_id in [
            "store-0123456789abcdef-gen-1",
            "other-store-gen-000001",
            "store-0123456789abcdef-gen-000002",
        ] {
            let mut c = base_gen1_claims();
            c.segment_id = bad_seg_id.into();
            assert_eq!(
                verify_segment_meta(&keys.tb, &sign_seg(&keys, &c))
                    .expect_err("bad segment_id")
                    .code,
                DenialCode::LedgerWriteFailed
            );
        }

        // merkle_entries_digest invalid hex (uppercase, short, long, non-hex)
        let upper_digest = format!("{}A", "a".repeat(63));
        let short_digest = "a".repeat(63);
        let long_digest = "a".repeat(65);
        let non_hex_digest = format!("{}g", "a".repeat(63));
        for bad_digest in [
            upper_digest.as_str(),
            short_digest.as_str(),
            long_digest.as_str(),
            non_hex_digest.as_str(),
        ] {
            let mut c = base_gen1_claims();
            c.merkle_entries_digest = bad_digest.into();
            assert_eq!(
                verify_segment_meta(&keys.tb, &sign_seg(&keys, &c))
                    .expect_err("bad merkle_entries_digest")
                    .code,
                DenialCode::LedgerWriteFailed
            );
        }

        // Half-populated timestamps & min > max & entry_count == 0 with timestamps
        for (cnt, min_ts, max_ts) in [
            (0, Some(100), None),
            (0, None, Some(100)),
            (0, Some(100), Some(100)),
            (1, None, None),
            (1, Some(100), None),
            (1, None, Some(100)),
            (2, Some(200), Some(199)),
        ] {
            let mut c = base_gen1_claims();
            c.entry_count = cnt;
            c.min_created_at_utc = min_ts;
            c.max_created_at_utc = max_ts;
            assert_eq!(
                verify_segment_meta(&keys.tb, &sign_seg(&keys, &c))
                    .expect_err("bad timestamps")
                    .code,
                DenialCode::LedgerWriteFailed
            );
        }

        // Gen 1 with any non-None prev_* field
        let mut g1_pg = base_gen1_claims();
        g1_pg.prev_generation = Some(0);
        assert!(verify_segment_meta(&keys.tb, &sign_seg(&keys, &g1_pg)).is_err());

        let mut g1_pid = base_gen1_claims();
        g1_pid.prev_segment_id = Some("store-0123456789abcdef-gen-000000".into());
        assert!(verify_segment_meta(&keys.tb, &sign_seg(&keys, &g1_pid)).is_err());

        let mut g1_psha = base_gen1_claims();
        g1_psha.prev_segment_sha256 = Some("a".repeat(64));
        assert!(verify_segment_meta(&keys.tb, &sign_seg(&keys, &g1_psha)).is_err());

        // Gen > 1 prev_* mismatches
        let mut valid_g3 = base_gen1_claims();
        valid_g3.generation = 3;
        valid_g3.segment_id = format!("{}-gen-000003", valid_g3.store_id);
        valid_g3.prev_generation = Some(2);
        valid_g3.prev_segment_id = Some(format!("{}-gen-000002", valid_g3.store_id));
        valid_g3.prev_segment_sha256 = Some("b".repeat(64));
        assert!(verify_segment_meta(&keys.tb, &sign_seg(&keys, &valid_g3)).is_ok());

        for bad_pg in [None, Some(1), Some(3)] {
            let mut c = valid_g3.clone();
            c.prev_generation = bad_pg;
            assert!(verify_segment_meta(&keys.tb, &sign_seg(&keys, &c)).is_err());
        }
        for bad_pid in [
            None,
            Some(format!("{}-gen-000001", valid_g3.store_id)),
            Some("other-gen-000002".into()),
        ] {
            let mut c = valid_g3.clone();
            c.prev_segment_id = bad_pid;
            assert!(verify_segment_meta(&keys.tb, &sign_seg(&keys, &c)).is_err());
        }
        for bad_psha in [
            None,
            Some(upper_digest),
            Some(short_digest),
            Some(non_hex_digest),
        ] {
            let mut c = valid_g3.clone();
            c.prev_segment_sha256 = bad_psha;
            assert!(verify_segment_meta(&keys.tb, &sign_seg(&keys, &c)).is_err());
        }
    }

    #[test]
    fn verify_ledger_chain_with_options_archived_prefix_and_witnessed_peer() {
        let keys = setup_keys();
        let archived_sha = sha256_hex(b"archived-seq-2");

        // Session "s-arch" starting at base_seq = 3 (seq 3, 4) without witnessed_peer
        let e3 = make_entry_claims(
            "l-ed",
            "svc-alpha",
            "s-arch",
            "e3",
            3,
            vec![archived_sha.clone()],
            None,
        );
        let jws3 = sign_jws_jcs(
            JWS_TYP_ENTRY,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(&e3).unwrap(),
        )
        .unwrap();
        let sha3 = sha256_hex(jws3.as_bytes());

        let e4 = make_entry_claims(
            "l-ed",
            "svc-alpha",
            "s-arch",
            "e4",
            4,
            vec![sha3.clone()],
            None,
        );
        let jws4 = sign_jws_jcs(
            JWS_TYP_ENTRY,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(&e4).unwrap(),
        )
        .unwrap();

        // Session "s-fresh" starting at seq = 0 alongside "s-arch"
        let f0 = make_entry_claims("l-ed", "svc-alpha", "s-fresh", "f0", 0, vec![], None);
        let jws_f0 = sign_jws_jcs(
            JWS_TYP_ENTRY,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(&f0).unwrap(),
        )
        .unwrap();

        // allow_archived_prefix = false (and verify_ledger_chain) rejects base_seq > 0
        let res_disallow = verify_ledger_chain(&keys.tb, &[jws3.clone(), jws4.clone()], &[])
            .expect("verify disallow");
        assert!(!res_disallow.merkle_verified);
        assert!(
            res_disallow
                .failures
                .iter()
                .any(|f| f.reason.contains("expected contiguous seq 0, got 3"))
        );

        // allow_archived_prefix = true accepts out-of-order [jws4, jws3] + fresh [jws_f0]
        let res_allow = verify_ledger_chain_with_options(
            &keys.tb,
            &[jws4.clone(), jws3.clone(), jws_f0],
            &[],
            true,
        )
        .expect("verify allow");
        assert!(res_allow.merkle_verified);
        assert_eq!(res_allow.sessions_verified, 2);
        assert_eq!(res_allow.verified_entries, 3);
        assert!(res_allow.failures.is_empty());

        // Session starting at base_seq = 5 WITH witnessed_peer on entries[0]
        let peer_e0 = make_entry_claims("l-es", "svc-beta", "s-peer", "pe0", 0, vec![], None);
        let peer_jws = sign_jws_jcs(
            JWS_TYP_ENTRY,
            "l-es",
            JwsAlg::ES256,
            &keys.es_priv,
            &serde_json::to_string(&peer_e0).unwrap(),
        )
        .unwrap();
        let peer_tip = sha256_hex(peer_jws.as_bytes());
        let wp = WitnessedPeer {
            session_id: "s-peer".into(),
            entry_id: "pe0".into(),
            tip_hash: peer_tip.clone(),
        };

        let w5 = make_entry_claims(
            "l-ed",
            "svc-alpha",
            "s-wit",
            "w5",
            5,
            vec![archived_sha.clone(), peer_tip.clone()],
            Some(wp.clone()),
        );
        let jws_w5 = sign_jws_jcs(
            JWS_TYP_ENTRY,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(&w5).unwrap(),
        )
        .unwrap();
        let sha_w5 = sha256_hex(jws_w5.as_bytes());

        let w6 = make_entry_claims("l-ed", "svc-alpha", "s-wit", "w6", 6, vec![sha_w5], None);
        let jws_w6 = sign_jws_jcs(
            JWS_TYP_ENTRY,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(&w6).unwrap(),
        )
        .unwrap();

        let res_wit = verify_ledger_chain_with_options(
            &keys.tb,
            &[jws_w5, jws_w6],
            std::slice::from_ref(&vec![peer_jws.clone()]),
            true,
        )
        .expect("verify wit");
        assert!(res_wit.merkle_verified);
        assert_eq!(res_wit.sessions_verified, 1);
        assert_eq!(res_wit.witness_checks.len(), 1);
        assert!(res_wit.witness_checks[0].verified);

        // Negative cases under allow_archived_prefix = true:
        // 1. base_seq > 0 without witnessed_peer: empty parent_hashes, 2 parent_hashes, or uppercase hex parent_hashes[0]
        let upper_hex = format!("{}F", "a".repeat(63));
        for bad_parents in [
            vec![],
            vec![archived_sha.clone(), archived_sha.clone()],
            vec![upper_hex.clone()],
        ] {
            let bad_e = make_entry_claims("l-ed", "svc-alpha", "s-bad", "b3", 3, bad_parents, None);
            let bad_jws = sign_jws_jcs(
                JWS_TYP_ENTRY,
                "l-ed",
                JwsAlg::EdDSA,
                &keys.ed_priv,
                &serde_json::to_string(&bad_e).unwrap(),
            )
            .unwrap();
            let r = verify_ledger_chain_with_options(&keys.tb, &[bad_jws], &[], true).unwrap();
            assert!(!r.merkle_verified);
            assert!(
                r.failures
                    .iter()
                    .any(|f| f.reason == "parent_hashes mismatch")
            );
        }

        // 2. base_seq > 0 WITH witnessed_peer: len 1, wrong peer tip_hash, or uppercase archived_parent_sha
        for bad_wp_parents in [
            vec![archived_sha.clone()],
            vec![archived_sha.clone(), "0".repeat(64)],
            vec![upper_hex, peer_tip],
        ] {
            let bad_w = make_entry_claims(
                "l-ed",
                "svc-alpha",
                "s-bad-w",
                "bw5",
                5,
                bad_wp_parents,
                Some(wp.clone()),
            );
            let bad_jws = sign_jws_jcs(
                JWS_TYP_ENTRY,
                "l-ed",
                JwsAlg::EdDSA,
                &keys.ed_priv,
                &serde_json::to_string(&bad_w).unwrap(),
            )
            .unwrap();
            let r = verify_ledger_chain_with_options(
                &keys.tb,
                &[bad_jws],
                std::slice::from_ref(&vec![peer_jws.clone()]),
                true,
            )
            .unwrap();
            assert!(!r.merkle_verified);
            assert!(
                r.failures
                    .iter()
                    .any(|f| f.reason == "parent_hashes mismatch")
            );
        }

        // 3. Seq gap after base_seq > 0 (seq 3 -> seq 5) and broken entries[1] parent_hashes
        let e5_gap = make_entry_claims("l-ed", "svc-alpha", "s-arch", "e5", 5, vec![sha3], None);
        let jws5_gap = sign_jws_jcs(
            JWS_TYP_ENTRY,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(&e5_gap).unwrap(),
        )
        .unwrap();
        let r_gap =
            verify_ledger_chain_with_options(&keys.tb, &[jws3.clone(), jws5_gap], &[], true)
                .unwrap();
        assert!(!r_gap.merkle_verified);
        assert!(
            r_gap
                .failures
                .iter()
                .any(|f| f.reason.contains("expected contiguous seq 4, got 5"))
        );

        let e4_bad_parent = make_entry_claims(
            "l-ed",
            "svc-alpha",
            "s-arch",
            "e4-bad",
            4,
            vec!["c".repeat(64)],
            None,
        );
        let jws4_bad_parent = sign_jws_jcs(
            JWS_TYP_ENTRY,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(&e4_bad_parent).unwrap(),
        )
        .unwrap();
        let r_bad_p =
            verify_ledger_chain_with_options(&keys.tb, &[jws3, jws4_bad_parent], &[], true)
                .unwrap();
        assert!(!r_bad_p.merkle_verified);
        assert!(
            r_bad_p
                .failures
                .iter()
                .any(|f| f.reason == "parent_hashes mismatch")
        );

        // 4. base_seq == 0 under allow_archived_prefix = true still requires empty parent_hashes
        let f0_bad = make_entry_claims(
            "l-ed",
            "svc-alpha",
            "s-zero-bad",
            "f0-bad",
            0,
            vec![archived_sha],
            None,
        );
        let jws_f0_bad = sign_jws_jcs(
            JWS_TYP_ENTRY,
            "l-ed",
            JwsAlg::EdDSA,
            &keys.ed_priv,
            &serde_json::to_string(&f0_bad).unwrap(),
        )
        .unwrap();
        let r_zero_bad =
            verify_ledger_chain_with_options(&keys.tb, &[jws_f0_bad], &[], true).unwrap();
        assert!(!r_zero_bad.merkle_verified);
    }
}
