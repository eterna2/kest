use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use kest_kernel::{DenialCode, ExecutionPermitSpec, KernelDecision, KernelEffect, KernelError};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

fn hash_value<T: Hash>(value: &T) -> isize {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    (hasher.finish() & (isize::MAX as u64)) as isize
}

pub fn kernel_err_to_py(err: KernelError) -> PyErr {
    PyValueError::new_err(format!("{}: {}", err.code, err.message))
}

#[pyclass(
    name = "DenialCode",
    eq,
    eq_int,
    frozen,
    module = "kest_kernel._kest_kernel"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PyDenialCode {
    #[pyo3(name = "NON_CANONICAL_PAYLOAD")]
    NonCanonicalPayload = 0,
    #[pyo3(name = "MANIFEST_SIGNATURE_INVALID")]
    ManifestSignatureInvalid = 1,
    #[pyo3(name = "POLICY_SIGNATURE_INVALID")]
    PolicySignatureInvalid = 2,
    #[pyo3(name = "MANIFEST_POP_FAILED")]
    ManifestPopFailed = 3,
    #[pyo3(name = "MANIFEST_EXPIRED")]
    ManifestExpired = 4,
    #[pyo3(name = "BUNDLE_ROLLBACK_DETECTED")]
    BundleRollbackDetected = 5,
    #[pyo3(name = "TOKEN_ROLLBACK_DETECTED")]
    TokenRollbackDetected = 6,
    #[pyo3(name = "MANIFEST_CEILING_EXCEEDED")]
    ManifestCeilingExceeded = 7,
    #[pyo3(name = "SESSION_LOCKED")]
    SessionLocked = 8,
    #[pyo3(name = "CHINESE_WALL_CONFLICT")]
    ChineseWallConflict = 9,
    #[pyo3(name = "POST_RESPONSE_ZONE_VIOLATION")]
    PostResponseZoneViolation = 10,
    #[pyo3(name = "LETHAL_TRIFECTA_BLOCK")]
    LethalTrifectaBlock = 11,
    #[pyo3(name = "CONFUSED_DEPUTY_BLOCK")]
    ConfusedDeputyBlock = 12,
    #[pyo3(name = "SUBAGENT_UNCHARTERED")]
    SubagentUncharted = 13,
    #[pyo3(name = "MAX_DEPTH_EXCEEDED")]
    MaxDepthExceeded = 14,
    #[pyo3(name = "UPWARD_TAINT_REJECTED")]
    UpwardTaintRejected = 15,
    #[pyo3(name = "UNSAFE_QUARANTINE_SCHEMA")]
    UnsafeQuarantineSchema = 16,
    #[pyo3(name = "UNTAGGED_MULTITENANT_RESPONSE")]
    UntaggedMultitenantResponse = 17,
    #[pyo3(name = "TOOL_UNCLASSIFIED")]
    ToolUnclassified = 18,
    #[pyo3(name = "EXECUTION_PERMIT_MISSING")]
    ExecutionPermitMissing = 19,
    #[pyo3(name = "SESSION_STORE_UNAVAILABLE")]
    SessionStoreUnavailable = 20,
    #[pyo3(name = "LEDGER_WRITE_FAILED")]
    LedgerWriteFailed = 21,
    #[pyo3(name = "RESPONSE_SIZE_EXCEEDED")]
    ResponseSizeExceeded = 22,
    #[pyo3(name = "SHADOW_WINDOW_EXPIRED")]
    ShadowWindowExpired = 23,
    #[pyo3(name = "APPROVAL_REPLAYED")]
    ApprovalReplayed = 24,
    #[pyo3(name = "APPROVAL_ARGS_MISMATCH")]
    ApprovalArgsMismatch = 25,
    #[pyo3(name = "APPROVAL_SIGNER_UNTRUSTED")]
    ApprovalSignerUntrusted = 26,
    #[pyo3(name = "APPROVAL_CANNOT_OVERRIDE_INVARIANT")]
    ApprovalCannotOverrideInvariant = 27,
    #[pyo3(name = "MCP_HEADER_BODY_MISMATCH")]
    McpHeaderBodyMismatch = 28,
    #[pyo3(name = "CEDAR_DEFAULT_DENY")]
    CedarDefaultDeny = 29,
    #[pyo3(name = "RECEIPT_MISSING")]
    ReceiptMissing = 30,
    #[pyo3(name = "RECEIPT_VERIFICATION_FAILED")]
    ReceiptVerificationFailed = 31,
    #[pyo3(name = "STATELESS_STORE_REQUIRED")]
    StatelessStoreRequired = 32,
}

impl From<DenialCode> for PyDenialCode {
    fn from(value: DenialCode) -> Self {
        match value {
            DenialCode::NonCanonicalPayload => Self::NonCanonicalPayload,
            DenialCode::ManifestSignatureInvalid => Self::ManifestSignatureInvalid,
            DenialCode::PolicySignatureInvalid => Self::PolicySignatureInvalid,
            DenialCode::ManifestPopFailed => Self::ManifestPopFailed,
            DenialCode::ManifestExpired => Self::ManifestExpired,
            DenialCode::BundleRollbackDetected => Self::BundleRollbackDetected,
            DenialCode::TokenRollbackDetected => Self::TokenRollbackDetected,
            DenialCode::ManifestCeilingExceeded => Self::ManifestCeilingExceeded,
            DenialCode::SessionLocked => Self::SessionLocked,
            DenialCode::ChineseWallConflict => Self::ChineseWallConflict,
            DenialCode::PostResponseZoneViolation => Self::PostResponseZoneViolation,
            DenialCode::LethalTrifectaBlock => Self::LethalTrifectaBlock,
            DenialCode::ConfusedDeputyBlock => Self::ConfusedDeputyBlock,
            DenialCode::SubagentUncharted => Self::SubagentUncharted,
            DenialCode::MaxDepthExceeded => Self::MaxDepthExceeded,
            DenialCode::UpwardTaintRejected => Self::UpwardTaintRejected,
            DenialCode::UnsafeQuarantineSchema => Self::UnsafeQuarantineSchema,
            DenialCode::UntaggedMultitenantResponse => Self::UntaggedMultitenantResponse,
            DenialCode::ToolUnclassified => Self::ToolUnclassified,
            DenialCode::ExecutionPermitMissing => Self::ExecutionPermitMissing,
            DenialCode::SessionStoreUnavailable => Self::SessionStoreUnavailable,
            DenialCode::LedgerWriteFailed => Self::LedgerWriteFailed,
            DenialCode::ResponseSizeExceeded => Self::ResponseSizeExceeded,
            DenialCode::ShadowWindowExpired => Self::ShadowWindowExpired,
            DenialCode::ApprovalReplayed => Self::ApprovalReplayed,
            DenialCode::ApprovalArgsMismatch => Self::ApprovalArgsMismatch,
            DenialCode::ApprovalSignerUntrusted => Self::ApprovalSignerUntrusted,
            DenialCode::ApprovalCannotOverrideInvariant => Self::ApprovalCannotOverrideInvariant,
            DenialCode::McpHeaderBodyMismatch => Self::McpHeaderBodyMismatch,
            DenialCode::CedarDefaultDeny => Self::CedarDefaultDeny,
            DenialCode::ReceiptMissing => Self::ReceiptMissing,
            DenialCode::ReceiptVerificationFailed => Self::ReceiptVerificationFailed,
            DenialCode::StatelessStoreRequired => Self::StatelessStoreRequired,
        }
    }
}

impl From<PyDenialCode> for DenialCode {
    fn from(value: PyDenialCode) -> Self {
        match value {
            PyDenialCode::NonCanonicalPayload => Self::NonCanonicalPayload,
            PyDenialCode::ManifestSignatureInvalid => Self::ManifestSignatureInvalid,
            PyDenialCode::PolicySignatureInvalid => Self::PolicySignatureInvalid,
            PyDenialCode::ManifestPopFailed => Self::ManifestPopFailed,
            PyDenialCode::ManifestExpired => Self::ManifestExpired,
            PyDenialCode::BundleRollbackDetected => Self::BundleRollbackDetected,
            PyDenialCode::TokenRollbackDetected => Self::TokenRollbackDetected,
            PyDenialCode::ManifestCeilingExceeded => Self::ManifestCeilingExceeded,
            PyDenialCode::SessionLocked => Self::SessionLocked,
            PyDenialCode::ChineseWallConflict => Self::ChineseWallConflict,
            PyDenialCode::PostResponseZoneViolation => Self::PostResponseZoneViolation,
            PyDenialCode::LethalTrifectaBlock => Self::LethalTrifectaBlock,
            PyDenialCode::ConfusedDeputyBlock => Self::ConfusedDeputyBlock,
            PyDenialCode::SubagentUncharted => Self::SubagentUncharted,
            PyDenialCode::MaxDepthExceeded => Self::MaxDepthExceeded,
            PyDenialCode::UpwardTaintRejected => Self::UpwardTaintRejected,
            PyDenialCode::UnsafeQuarantineSchema => Self::UnsafeQuarantineSchema,
            PyDenialCode::UntaggedMultitenantResponse => Self::UntaggedMultitenantResponse,
            PyDenialCode::ToolUnclassified => Self::ToolUnclassified,
            PyDenialCode::ExecutionPermitMissing => Self::ExecutionPermitMissing,
            PyDenialCode::SessionStoreUnavailable => Self::SessionStoreUnavailable,
            PyDenialCode::LedgerWriteFailed => Self::LedgerWriteFailed,
            PyDenialCode::ResponseSizeExceeded => Self::ResponseSizeExceeded,
            PyDenialCode::ShadowWindowExpired => Self::ShadowWindowExpired,
            PyDenialCode::ApprovalReplayed => Self::ApprovalReplayed,
            PyDenialCode::ApprovalArgsMismatch => Self::ApprovalArgsMismatch,
            PyDenialCode::ApprovalSignerUntrusted => Self::ApprovalSignerUntrusted,
            PyDenialCode::ApprovalCannotOverrideInvariant => Self::ApprovalCannotOverrideInvariant,
            PyDenialCode::McpHeaderBodyMismatch => Self::McpHeaderBodyMismatch,
            PyDenialCode::CedarDefaultDeny => Self::CedarDefaultDeny,
            PyDenialCode::ReceiptMissing => Self::ReceiptMissing,
            PyDenialCode::ReceiptVerificationFailed => Self::ReceiptVerificationFailed,
            PyDenialCode::StatelessStoreRequired => Self::StatelessStoreRequired,
        }
    }
}

#[pymethods]
impl PyDenialCode {
    #[getter]
    fn value(&self) -> &'static str {
        DenialCode::from(*self).as_str()
    }

    fn __str__(&self) -> &'static str {
        DenialCode::from(*self).as_str()
    }

    fn __repr__(&self) -> String {
        format!("DenialCode.{}", DenialCode::from(*self).as_str())
    }

    fn __hash__(&self) -> u64 {
        *self as u64
    }

    #[staticmethod]
    fn from_str(code: &str) -> PyResult<Self> {
        DenialCode::ALL
            .iter()
            .copied()
            .find(|c| c.as_str() == code)
            .map(Self::from)
            .ok_or_else(|| PyValueError::new_err(format!("unknown DenialCode: '{code}'")))
    }
}

#[pyclass(
    name = "ExecutionPermitSpec",
    eq,
    frozen,
    get_all,
    module = "kest_kernel._kest_kernel"
)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PyExecutionPermitSpec {
    pub permit_id: String,
    pub session_id: String,
    pub scope_id: String,
    pub tool_id: String,
    pub bound_request_sha256: String,
    pub allow_private_egress: bool,
    pub max_response_bytes: usize,
    pub expires_at_utc: i64,
    pub remote_aud: Option<String>,
}

impl From<ExecutionPermitSpec> for PyExecutionPermitSpec {
    fn from(spec: ExecutionPermitSpec) -> Self {
        Self {
            permit_id: spec.permit_id,
            session_id: spec.session_id,
            scope_id: spec.scope_id,
            tool_id: spec.tool_id,
            bound_request_sha256: spec.bound_request_sha256,
            allow_private_egress: spec.allow_private_egress,
            max_response_bytes: spec.max_response_bytes,
            expires_at_utc: spec.expires_at_utc,
            remote_aud: spec.remote_aud,
        }
    }
}

#[pymethods]
impl PyExecutionPermitSpec {
    fn __hash__(&self) -> isize {
        hash_value(self)
    }

    fn __repr__(&self) -> String {
        format!(
            "ExecutionPermitSpec(permit_id={:?}, tool_id={:?}, max_response_bytes={})",
            self.permit_id, self.tool_id, self.max_response_bytes
        )
    }
}

#[pyclass(
    name = "KernelEffect",
    eq,
    frozen,
    get_all,
    module = "kest_kernel._kest_kernel"
)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PyKernelEffect {
    pub decision: String,
    pub denial_code: Option<PyDenialCode>,
    pub matched_cedar_rule_ids: Vec<String>,
    pub intent_draft_json: Option<String>,
    pub permit_spec: Option<PyExecutionPermitSpec>,
    pub lineage_claims_out_json: Option<String>,
    pub receipt_claims_out_json: Option<String>,
    pub witnessed_peer_json: Option<String>,
    pub state_mutations_json: String,
    pub consumed_pop_jti: Option<(String, i64)>,
    pub consumed_approval_jti: Option<(String, i64)>,
}

impl PyKernelEffect {
    pub fn from_kernel_effect(effect: KernelEffect) -> Result<Self, String> {
        let decision = match effect.decision {
            KernelDecision::Allow => "Allow",
            KernelDecision::ShadowAllow => "ShadowAllow",
            KernelDecision::Deny => "Deny",
        }
        .to_string();

        let intent_draft_json = effect
            .intent_draft
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| format!("failed to serialize intent_draft: {e}"))?;

        let witnessed_peer_json = effect
            .witnessed_peer
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| format!("failed to serialize witnessed_peer: {e}"))?;

        let state_mutations_json = serde_json::to_string(&effect.state_mutations)
            .map_err(|e| format!("failed to serialize state_mutations: {e}"))?;

        Ok(Self {
            decision,
            denial_code: effect.denial_code.map(PyDenialCode::from),
            matched_cedar_rule_ids: effect.matched_cedar_rule_ids,
            intent_draft_json,
            permit_spec: effect.permit_spec.map(PyExecutionPermitSpec::from),
            lineage_claims_out_json: effect.lineage_claims_out_json,
            receipt_claims_out_json: effect.receipt_claims_out_json,
            witnessed_peer_json,
            state_mutations_json,
            consumed_pop_jti: effect.consumed_pop_jti,
            consumed_approval_jti: effect.consumed_approval_jti,
        })
    }
}

#[pymethods]
impl PyKernelEffect {
    fn __hash__(&self) -> isize {
        hash_value(self)
    }

    fn __repr__(&self) -> String {
        format!(
            "KernelEffect(decision={:?}, denial_code={:?})",
            self.decision,
            self.denial_code.map(|c| DenialCode::from(c).as_str())
        )
    }
}
