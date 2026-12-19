use std::sync::Arc;

use kest_kernel::manifest::charter_to_effective_limits;
use kest_kernel::{CompiledBundle, JwsAlg, KernelEvent, RawProofs, SessionSnapshot, TrustBundle};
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
    fn denial_code_30_variant_bijection() {
        assert_eq!(DenialCode::ALL.len(), 30);
        let mut seen = BTreeSet::new();
        for code in DenialCode::ALL {
            let py_code = PyDenialCode::from(code);
            let roundtrip: DenialCode = py_code.into();
            assert_eq!(roundtrip, code);
            seen.insert(py_code as u8);
        }
        assert_eq!(seen.len(), 30);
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
            state_mutations: StateMutations::default(),
            consumed_pop_jti: None,
            consumed_approval_jti: None,
        };
        let py_eff = PyKernelEffect::from_kernel_effect(effect).expect("convert");
        assert_eq!(py_eff.decision, "Deny");
        assert_eq!(py_eff.denial_code, Some(PyDenialCode::ChineseWallConflict));
    }
}
