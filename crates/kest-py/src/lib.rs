use std::collections::BTreeMap;
use std::sync::Arc;

use kest_kernel::manifest::charter_to_effective_limits;
use kest_kernel::{
    CompiledBundle, DenialCode, JwsAlg, KernelDecision, KernelEvent, RawProofs, SessionSnapshot,
    TrustBundle,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

pub mod types;

use types::{PyDenialCode, PyExecutionPermitSpec, PyKernelEffect, kernel_err_to_py};

fn parse_jws_alg(alg: &str) -> PyResult<JwsAlg> {
    match alg {
        "EdDSA" => Ok(JwsAlg::EdDSA),
        "ES256" => Ok(JwsAlg::ES256),
        other => Err(PyValueError::new_err(format!(
            "unsupported JWS algorithm '{other}': expected 'EdDSA' or 'ES256'"
        ))),
    }
}

fn parse_kernel_decision(decision: &str) -> PyResult<KernelDecision> {
    match decision {
        "Allow" => Ok(KernelDecision::Allow),
        "ShadowAllow" => Ok(KernelDecision::ShadowAllow),
        "Deny" => Ok(KernelDecision::Deny),
        other => Err(PyValueError::new_err(format!(
            "unsupported KernelDecision '{other}': expected 'Allow', 'ShadowAllow', or 'Deny'"
        ))),
    }
}

fn parse_denial_code(code: &str) -> PyResult<DenialCode> {
    DenialCode::ALL
        .iter()
        .copied()
        .find(|c| c.as_str() == code)
        .ok_or_else(|| PyValueError::new_err(format!("unknown DenialCode: '{code}'")))
}

#[pyclass(name = "CompiledBundle", frozen, module = "kest_kernel._kest_kernel")]
#[derive(Debug, Clone)]
pub struct PyCompiledBundle {
    inner: Arc<CompiledBundle>,
}

#[pymethods]
impl PyCompiledBundle {
    #[staticmethod]
    fn from_bundles(
        py: Python<'_>,
        trust_bundle_json: &str,
        manifest_jws: &str,
        policy_jws: &str,
        now_utc: i64,
    ) -> PyResult<Self> {
        let bundle = py
            .detach(|| {
                CompiledBundle::from_bundles(trust_bundle_json, manifest_jws, policy_jws, now_utc)
            })
            .map_err(kernel_err_to_py)?;
        Ok(Self {
            inner: Arc::new(bundle),
        })
    }

    fn evaluate(
        &self,
        py: Python<'_>,
        now_utc: i64,
        session_snapshot_json: &str,
        event_json: &str,
        raw_proofs_json: &str,
    ) -> PyResult<PyKernelEffect> {
        let bundle = Arc::clone(&self.inner);
        let result: Result<PyKernelEffect, String> = py.detach(move || {
            let snapshot: SessionSnapshot = serde_json::from_str(session_snapshot_json)
                .map_err(|e| format!("invalid session_snapshot_json: {e}"))?;
            let event: KernelEvent =
                serde_json::from_str(event_json).map_err(|e| format!("invalid event_json: {e}"))?;
            let proofs: RawProofs = serde_json::from_str(raw_proofs_json)
                .map_err(|e| format!("invalid raw_proofs_json: {e}"))?;
            let effect = bundle.evaluate(now_utc, &snapshot, &event, &proofs);
            PyKernelEffect::from_kernel_effect(effect)
        });
        result.map_err(PyValueError::new_err)
    }

    #[getter]
    fn bundle_epoch(&self) -> u64 {
        self.inner.bundle_epoch
    }

    #[getter]
    fn revocation_epoch(&self) -> u64 {
        self.inner.revocation_epoch
    }

    #[getter]
    fn manifest_digest(&self) -> &str {
        &self.inner.validated_manifest.manifest_digest
    }

    #[getter]
    fn policy_digest(&self) -> &str {
        &self.inner.policy_digest
    }

    fn charter_effective_limits_json(&self, agent_id: &str) -> PyResult<String> {
        let charter = self
            .inner
            .validated_manifest
            .manifest
            .agents
            .get(agent_id)
            .ok_or_else(|| {
                PyValueError::new_err(format!("unknown agent_id '{agent_id}' in manifest"))
            })?;
        let limits = charter_to_effective_limits(
            agent_id,
            charter,
            &self.inner.validated_manifest.manifest_digest,
        );
        serde_json::to_string(&limits)
            .map_err(|e| PyValueError::new_err(format!("failed to serialize limits: {e}")))
    }

    fn agent_store_mode(&self, agent_id: &str) -> PyResult<String> {
        self.inner
            .agent_store_mode(agent_id)
            .map(|m| m.as_str().to_string())
            .map_err(kernel_err_to_py)
    }

    fn tool_remote_aud(&self, tool_id: &str) -> Option<String> {
        self.inner.tool_remote_aud(tool_id).map(str::to_string)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        receipt_claims_json,
        signer_alg,
        witnessed_peer_json,
        coi_locks,
        observed_zones_history,
        override_decision = None,
        override_denial_code = None,
        override_session_locked = None,
        override_response_sha256 = None,
    ))]
    fn finalize_mcp_receipt(
        &self,
        py: Python<'_>,
        receipt_claims_json: &str,
        signer_alg: &str,
        witnessed_peer_json: Option<&str>,
        coi_locks: BTreeMap<String, String>,
        observed_zones_history: Vec<String>,
        override_decision: Option<&str>,
        override_denial_code: Option<&str>,
        override_session_locked: Option<bool>,
        override_response_sha256: Option<&str>,
    ) -> PyResult<Option<String>> {
        let parsed_alg = parse_jws_alg(signer_alg)?;
        let parsed_decision = override_decision.map(parse_kernel_decision).transpose()?;
        let parsed_denial_code = override_denial_code.map(parse_denial_code).transpose()?;
        let bundle = Arc::clone(&self.inner);
        py.detach(move || {
            bundle.finalize_mcp_receipt(
                receipt_claims_json,
                parsed_alg,
                witnessed_peer_json,
                &coi_locks,
                &observed_zones_history,
                parsed_decision,
                parsed_denial_code,
                override_session_locked,
                override_response_sha256,
            )
        })
        .map_err(kernel_err_to_py)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        snapshot_json,
        scope_id,
        tool_id,
        pre_scoped_zone,
        kest_receipt_jws,
        expected_remote_aud,
        expected_pop_jti,
        expected_request_sha256,
        response_bytes,
        now_utc,
    ))]
    fn inspect_mcp_response_bytes(
        &self,
        py: Python<'_>,
        snapshot_json: &str,
        scope_id: &str,
        tool_id: &str,
        pre_scoped_zone: Option<&str>,
        kest_receipt_jws: Option<&str>,
        expected_remote_aud: Option<&str>,
        expected_pop_jti: Option<&str>,
        expected_request_sha256: Option<&str>,
        response_bytes: &[u8],
        now_utc: i64,
    ) -> PyResult<PyKernelEffect> {
        let bundle = Arc::clone(&self.inner);
        let response_owned = response_bytes.to_vec();
        let effect = py
            .detach(move || {
                bundle.inspect_mcp_response_bytes(
                    snapshot_json,
                    scope_id,
                    tool_id,
                    pre_scoped_zone,
                    kest_receipt_jws,
                    expected_remote_aud,
                    expected_pop_jti,
                    expected_request_sha256,
                    &response_owned,
                    now_utc,
                )
            })
            .map_err(kernel_err_to_py)?;
        PyKernelEffect::from_kernel_effect(effect).map_err(PyValueError::new_err)
    }
}

#[pyfunction]
#[pyo3(signature = (alg="EdDSA"))]
fn generate_keypair(alg: &str) -> PyResult<(String, String)> {
    let parsed = parse_jws_alg(alg)?;
    kest_kernel::generate_keypair(parsed).map_err(kernel_err_to_py)
}

#[pyfunction]
fn sign_jws_jcs(
    typ: &str,
    kid: &str,
    alg: &str,
    private_pkcs8_pem: &str,
    payload_json: &str,
) -> PyResult<String> {
    let parsed = parse_jws_alg(alg)?;
    kest_kernel::sign_jws_jcs(typ, kid, parsed, private_pkcs8_pem, payload_json)
        .map_err(kernel_err_to_py)
}

#[pyfunction]
fn canonicalize_jcs<'py>(py: Python<'py>, payload_json: &str) -> PyResult<Bound<'py, PyBytes>> {
    let bytes = kest_kernel::canonicalize_jcs(payload_json).map_err(kernel_err_to_py)?;
    Ok(PyBytes::new(py, &bytes))
}

#[pyfunction]
fn compute_http_request_sha256(
    method: &str,
    origin: &str,
    path_query: &str,
    body_bytes: &[u8],
) -> PyResult<String> {
    kest_kernel::compute_http_request_sha256(method, origin, path_query, body_bytes)
        .map_err(kernel_err_to_py)
}

#[pyfunction]
fn compute_mcp_request_sha256(method: &str, target: &str, params_json: &str) -> PyResult<String> {
    kest_kernel::compute_mcp_request_sha256(method, target, params_json).map_err(kernel_err_to_py)
}

#[pyfunction]
fn compute_mcp_response_sha256(result_json: &str) -> PyResult<(String, usize)> {
    kest_kernel::compute_mcp_response_sha256(result_json).map_err(kernel_err_to_py)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    result_json,
    pointer,
    zone_map,
    coi_locks,
    observed_zones_history,
    zone_to_coi,
    pre_scoped_zone,
    max_response_bytes,
))]
fn inspect_mcp_two_phase_response(
    py: Python<'_>,
    result_json: &str,
    pointer: &str,
    zone_map: BTreeMap<String, String>,
    coi_locks: BTreeMap<String, String>,
    observed_zones_history: Vec<String>,
    zone_to_coi: BTreeMap<String, String>,
    pre_scoped_zone: Option<&str>,
    max_response_bytes: usize,
) -> PyResult<String> {
    let result_owned = result_json.to_string();
    let pointer_owned = pointer.to_string();
    let pre_owned = pre_scoped_zone.map(str::to_string);
    let json_out = py.detach(move || {
        let res = kest_kernel::inspect_mcp_two_phase_response(
            &result_owned,
            &pointer_owned,
            &zone_map,
            &coi_locks,
            &observed_zones_history,
            &zone_to_coi,
            pre_owned.as_deref(),
            max_response_bytes,
        );
        match res {
            kest_kernel::zone_extract::ResponseInspectResult::Clean {
                observed_zones,
                effective_zone,
            } => serde_json::json!({
                "status": "clean",
                "observed_zones": observed_zones,
                "effective_zone": effective_zone,
            }),
            kest_kernel::zone_extract::ResponseInspectResult::Conflict {
                observed_zones,
                denial_code,
            } => serde_json::json!({
                "status": "conflict",
                "observed_zones": observed_zones,
                "denial_code": denial_code.as_str(),
            }),
        }
        .to_string()
    });
    Ok(json_out)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (
    bundle,
    now_utc,
    session_snapshot_json,
    scope_id,
    tool_id,
    pre_scoped_zone,
    envelope_json,
))]
fn evaluate_mcp_server_response(
    py: Python<'_>,
    bundle: &PyCompiledBundle,
    now_utc: i64,
    session_snapshot_json: &str,
    scope_id: &str,
    tool_id: &str,
    pre_scoped_zone: Option<&str>,
    envelope_json: &str,
) -> PyResult<PyKernelEffect> {
    let inner = Arc::clone(&bundle.inner);
    let snap_owned = session_snapshot_json.to_string();
    let scope_owned = scope_id.to_string();
    let tool_owned = tool_id.to_string();
    let pre_owned = pre_scoped_zone.map(str::to_string);
    let env_owned = envelope_json.to_string();
    let result: Result<PyKernelEffect, String> = py.detach(move || {
        let snapshot: SessionSnapshot = serde_json::from_str(&snap_owned)
            .map_err(|e| format!("invalid session_snapshot_json: {e}"))?;
        let deny = |code: DenialCode, lock: bool, obs: Vec<String>| kest_kernel::KernelEffect {
            decision: KernelDecision::Deny,
            denial_code: Some(code),
            matched_cedar_rule_ids: vec![format!("kest:invariant:{}", code.as_str())],
            intent_draft: None,
            permit_spec: None,
            lineage_claims_out_json: None,
            receipt_claims_out_json: None,
            witnessed_peer: None,
            state_mutations: kest_kernel::StateMutations {
                lock_session: lock,
                added_observed_zones: obs,
                ..Default::default()
            },
            consumed_pop_jti: None,
            consumed_approval_jti: None,
        };

        let Some(scope_rec) = snapshot.scope_limits.get(&scope_owned) else {
            return PyKernelEffect::from_kernel_effect(deny(
                DenialCode::ManifestCeilingExceeded,
                false,
                vec![],
            ));
        };
        let is_enforce =
            scope_rec.effective_limits.enforcement_mode == kest_kernel::EnforcementMode::Enforce;
        if snapshot.is_locked {
            return PyKernelEffect::from_kernel_effect(deny(
                DenialCode::SessionLocked,
                true,
                vec![],
            ));
        }
        let Some(tool_spec) = inner
            .validated_manifest
            .manifest
            .tool_registry
            .get(&tool_owned)
        else {
            return PyKernelEffect::from_kernel_effect(deny(
                DenialCode::ToolUnclassified,
                false,
                vec![],
            ));
        };
        let max_bytes = inner
            .validated_manifest
            .tool_max_response_bytes
            .get(&tool_owned)
            .copied()
            .unwrap_or(kest_kernel::DEFAULT_MAX_RESPONSE_BYTES);

        let effect = match &tool_spec.zone_mode {
            kest_kernel::ZoneMode::TwoPhase {
                pointer, zone_map, ..
            } => {
                match kest_kernel::inspect_mcp_two_phase_response(
                    &env_owned,
                    pointer,
                    zone_map,
                    &snapshot.coi_locks,
                    &snapshot.observed_zones,
                    &inner.validated_manifest.zone_to_coi,
                    pre_owned.as_deref(),
                    max_bytes,
                ) {
                    kest_kernel::zone_extract::ResponseInspectResult::Clean {
                        observed_zones,
                        effective_zone,
                    } => {
                        let mut added_scope_taints = BTreeMap::new();
                        if !tool_spec.adds_taints.is_empty() {
                            added_scope_taints
                                .insert(scope_owned.clone(), tool_spec.adds_taints.clone());
                        }
                        let mut added_coi_locks = BTreeMap::new();
                        if is_enforce
                            && let Some(z) = effective_zone
                            && let Some(grp) = inner.validated_manifest.zone_to_coi.get(&z)
                            && !snapshot.coi_locks.contains_key(grp)
                        {
                            added_coi_locks.insert(grp.clone(), z);
                        }
                        kest_kernel::KernelEffect {
                            decision: KernelDecision::Allow,
                            denial_code: None,
                            matched_cedar_rule_ids: vec![],
                            intent_draft: None,
                            permit_spec: None,
                            lineage_claims_out_json: None,
                            receipt_claims_out_json: None,
                            witnessed_peer: None,
                            state_mutations: kest_kernel::StateMutations {
                                added_scope_taints,
                                added_coi_locks,
                                added_observed_zones: observed_zones,
                                ..Default::default()
                            },
                            consumed_pop_jti: None,
                            consumed_approval_jti: None,
                        }
                    }
                    kest_kernel::zone_extract::ResponseInspectResult::Conflict {
                        observed_zones,
                        denial_code,
                    } => {
                        if denial_code == DenialCode::ResponseSizeExceeded
                            || denial_code == DenialCode::UntaggedMultitenantResponse
                        {
                            let lock = denial_code == DenialCode::UntaggedMultitenantResponse;
                            deny(denial_code, lock, observed_zones)
                        } else if !is_enforce {
                            let mut added_scope_taints = BTreeMap::new();
                            if !tool_spec.adds_taints.is_empty() {
                                added_scope_taints
                                    .insert(scope_owned.clone(), tool_spec.adds_taints.clone());
                            }
                            kest_kernel::KernelEffect {
                                decision: KernelDecision::ShadowAllow,
                                denial_code: Some(denial_code),
                                matched_cedar_rule_ids: vec![format!(
                                    "kest:invariant:{}",
                                    denial_code.as_str()
                                )],
                                intent_draft: None,
                                permit_spec: None,
                                lineage_claims_out_json: None,
                                receipt_claims_out_json: None,
                                witnessed_peer: None,
                                state_mutations: kest_kernel::StateMutations {
                                    added_scope_taints,
                                    added_observed_zones: observed_zones,
                                    lock_session: false,
                                    ..Default::default()
                                },
                                consumed_pop_jti: None,
                                consumed_approval_jti: None,
                            }
                        } else {
                            deny(denial_code, true, observed_zones)
                        }
                    }
                }
            }
            _ => match kest_kernel::compute_mcp_response_sha256(&env_owned) {
                Ok((_sha, canonical_len)) if canonical_len <= max_bytes => {
                    let mut added_scope_taints = BTreeMap::new();
                    if !tool_spec.adds_taints.is_empty() {
                        added_scope_taints
                            .insert(scope_owned.clone(), tool_spec.adds_taints.clone());
                    }
                    kest_kernel::KernelEffect {
                        decision: KernelDecision::Allow,
                        denial_code: None,
                        matched_cedar_rule_ids: vec![],
                        intent_draft: None,
                        permit_spec: None,
                        lineage_claims_out_json: None,
                        receipt_claims_out_json: None,
                        witnessed_peer: None,
                        state_mutations: kest_kernel::StateMutations {
                            added_scope_taints,
                            ..Default::default()
                        },
                        consumed_pop_jti: None,
                        consumed_approval_jti: None,
                    }
                }
                Ok(_) => deny(DenialCode::ResponseSizeExceeded, false, vec![]),
                Err(_) => deny(DenialCode::NonCanonicalPayload, false, vec![]),
            },
        };
        let _ = now_utc;
        PyKernelEffect::from_kernel_effect(effect)
    });
    result.map_err(PyValueError::new_err)
}

#[pyfunction]
fn verify_manifest_only(
    py: Python<'_>,
    trust_bundle_json: &str,
    manifest_jws: &str,
    now_utc: i64,
) -> PyResult<String> {
    let result: Result<String, String> = py.detach(|| {
        let trust_bundle: TrustBundle = serde_json::from_str(trust_bundle_json)
            .map_err(|e| format!("invalid trust_bundle_json: {e}"))?;
        let res = kest_kernel::verify_manifest_only(&trust_bundle, manifest_jws, now_utc);
        serde_json::to_string(&res).map_err(|e| format!("failed to serialize result: {e}"))
    });
    result.map_err(PyValueError::new_err)
}

#[pyfunction]
#[pyo3(signature = (trust_bundle_json, ledger_entries_jws, witness_entries_jws, allow_archived_prefix = false))]
fn verify_ledger_chain(
    py: Python<'_>,
    trust_bundle_json: &str,
    ledger_entries_jws: Vec<String>,
    witness_entries_jws: Vec<Vec<String>>,
    allow_archived_prefix: bool,
) -> PyResult<String> {
    let result: Result<String, String> = py.detach(|| {
        let trust_bundle: TrustBundle = serde_json::from_str(trust_bundle_json)
            .map_err(|e| format!("invalid trust_bundle_json: {e}"))?;
        let res = kest_kernel::verify_ledger_chain_with_options(
            &trust_bundle,
            &ledger_entries_jws,
            &witness_entries_jws,
            allow_archived_prefix,
        )
        .map_err(|e| format!("{}: {}", e.code, e.message))?;
        serde_json::to_string(&res).map_err(|e| format!("failed to serialize ledger result: {e}"))
    });
    result.map_err(PyValueError::new_err)
}

#[pyfunction]
fn verify_segment_meta(
    py: Python<'_>,
    trust_bundle_json: &str,
    segment_meta_jws: &str,
) -> PyResult<String> {
    let result: Result<String, String> = py.detach(|| {
        let trust_bundle: TrustBundle = serde_json::from_str(trust_bundle_json)
            .map_err(|e| format!("invalid trust_bundle_json: {e}"))?;
        let claims = kest_kernel::verify_segment_meta(&trust_bundle, segment_meta_jws)
            .map_err(|e| format!("{}: {}", e.code, e.message))?;
        serde_json::to_string(&claims)
            .map_err(|e| format!("failed to serialize segment_meta claims: {e}"))
    });
    result.map_err(PyValueError::new_err)
}

#[pymodule]
fn _kest_kernel(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyDenialCode>()?;
    m.add_class::<PyExecutionPermitSpec>()?;
    m.add_class::<PyKernelEffect>()?;
    m.add_class::<PyCompiledBundle>()?;
    m.add_function(wrap_pyfunction!(generate_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(sign_jws_jcs, m)?)?;
    m.add_function(wrap_pyfunction!(canonicalize_jcs, m)?)?;
    m.add_function(wrap_pyfunction!(compute_http_request_sha256, m)?)?;
    m.add_function(wrap_pyfunction!(compute_mcp_request_sha256, m)?)?;
    m.add_function(wrap_pyfunction!(compute_mcp_response_sha256, m)?)?;
    m.add_function(wrap_pyfunction!(inspect_mcp_two_phase_response, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_mcp_server_response, m)?)?;
    m.add_function(wrap_pyfunction!(verify_manifest_only, m)?)?;
    m.add_function(wrap_pyfunction!(verify_ledger_chain, m)?)?;
    m.add_function(wrap_pyfunction!(verify_segment_meta, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use kest_kernel::{DenialCode, KernelDecision, KernelEffect, StateMutations};

    use super::types::{PyDenialCode, PyKernelEffect};

    #[test]
    fn denial_code_33_variant_bijection() {
        assert_eq!(DenialCode::ALL.len(), 33);
        let mut seen = BTreeSet::new();
        for code in DenialCode::ALL {
            let py_code = PyDenialCode::from(code);
            let roundtrip: DenialCode = py_code.into();
            assert_eq!(roundtrip, code);
            seen.insert(py_code as u8);
        }
        assert_eq!(seen.len(), 33);
    }

    #[test]
    fn kernel_effect_converts_cleanly() {
        let effect = KernelEffect {
            decision: KernelDecision::Deny,
            denial_code: Some(DenialCode::ChineseWallConflict),
            matched_cedar_rule_ids: vec!["kest:invariant:CHINESE_WALL_CONFLICT".into()],
            intent_draft: None,
            permit_spec: None,
            lineage_claims_out_json: None,
            receipt_claims_out_json: None,
            witnessed_peer: None,
            state_mutations: StateMutations::default(),
            consumed_pop_jti: None,
            consumed_approval_jti: None,
        };
        let py_eff = PyKernelEffect::from_kernel_effect(effect).expect("convert");
        assert_eq!(py_eff.decision, "Deny");
        assert_eq!(py_eff.denial_code, Some(PyDenialCode::ChineseWallConflict));
    }
}
