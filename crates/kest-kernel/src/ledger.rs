use std::collections::BTreeMap;

use crate::crypto::{validate_trust_bundle, verify_jws_jcs};
use crate::jcs::sha256_hex;
use crate::types::{
    DenialCode, KernelError, LedgerEntryClaims, LedgerFailure, TrustBundle, VerifyLedgerResult,
    WitnessCheck,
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
            crate::types::JWS_TYP_ENTRY,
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

pub fn verify_ledger_chain(
    trust_bundle: &TrustBundle,
    ledger_entries_jws: &[String],
    witness_entries_jws: &[Vec<String>],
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

        for (expected_seq, (sha, claims)) in entries.into_iter().enumerate() {
            if claims.seq != expected_seq as u64 {
                session_ok = false;
                failures.push(LedgerFailure {
                    session_id: session_id.clone(),
                    entry_id: claims.entry_id.clone(),
                    seq: claims.seq,
                    reason: format!("expected contiguous seq {expected_seq}, got {}", claims.seq),
                });
            }

            let expected_parents: Vec<String> = match (expected_seq, &claims.witnessed_peer) {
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
            if claims.parent_hashes != expected_parents {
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
