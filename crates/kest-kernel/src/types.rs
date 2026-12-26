use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const JWS_TYP_MANIFEST: &str = "application/kest-manifest+jws";
pub const JWS_TYP_POLICY: &str = "application/kest-policy+jws";
pub const JWS_TYP_POP: &str = "application/kest-pop+jws";
pub const JWS_TYP_LINEAGE: &str = "application/kest-lineage+jws";
pub const JWS_TYP_ENTRY: &str = "application/kest-entry+jws";
pub const JWS_TYP_APPROVAL: &str = "application/kest-approval+jws";
pub const JWS_TYP_SEGMENT_META: &str = "application/kest-segment-meta+jws";
pub const JWS_TYP_RECEIPT: &str = "application/kest-receipt+jws";

pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1_048_576;
pub const MAX_LINEAGE_JWS_BYTES: usize = 2_048;
pub const MAX_RECEIPT_JWS_BYTES: usize = 4_096;
pub const MAX_STATELESS_POP_TTL_SECONDS: i64 = 30;
pub const CLOCK_SKEW_SECONDS: i64 = 60;
pub const STATELESS_CLOCK_SKEW_SECONDS: i64 = 15;
pub const P1363_B64_SIG_LEN: usize = 86;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DenialCode {
    NonCanonicalPayload,
    ManifestSignatureInvalid,
    PolicySignatureInvalid,
    ManifestPopFailed,
    ManifestExpired,
    BundleRollbackDetected,
    TokenRollbackDetected,
    ManifestCeilingExceeded,
    SessionLocked,
    ChineseWallConflict,
    PostResponseZoneViolation,
    LethalTrifectaBlock,
    ConfusedDeputyBlock,
    #[serde(rename = "SUBAGENT_UNCHARTERED")]
    SubagentUncharted,
    MaxDepthExceeded,
    UpwardTaintRejected,
    UnsafeQuarantineSchema,
    UntaggedMultitenantResponse,
    ToolUnclassified,
    ExecutionPermitMissing,
    SessionStoreUnavailable,
    LedgerWriteFailed,
    ResponseSizeExceeded,
    ShadowWindowExpired,
    ApprovalReplayed,
    ApprovalArgsMismatch,
    ApprovalSignerUntrusted,
    ApprovalCannotOverrideInvariant,
    McpHeaderBodyMismatch,
    CedarDefaultDeny,
    ReceiptMissing,
    ReceiptVerificationFailed,
    StatelessStoreRequired,
}

impl DenialCode {
    pub const ALL: [DenialCode; 33] = [
        Self::NonCanonicalPayload,
        Self::ManifestSignatureInvalid,
        Self::PolicySignatureInvalid,
        Self::ManifestPopFailed,
        Self::ManifestExpired,
        Self::BundleRollbackDetected,
        Self::TokenRollbackDetected,
        Self::ManifestCeilingExceeded,
        Self::SessionLocked,
        Self::ChineseWallConflict,
        Self::PostResponseZoneViolation,
        Self::LethalTrifectaBlock,
        Self::ConfusedDeputyBlock,
        Self::SubagentUncharted,
        Self::MaxDepthExceeded,
        Self::UpwardTaintRejected,
        Self::UnsafeQuarantineSchema,
        Self::UntaggedMultitenantResponse,
        Self::ToolUnclassified,
        Self::ExecutionPermitMissing,
        Self::SessionStoreUnavailable,
        Self::LedgerWriteFailed,
        Self::ResponseSizeExceeded,
        Self::ShadowWindowExpired,
        Self::ApprovalReplayed,
        Self::ApprovalArgsMismatch,
        Self::ApprovalSignerUntrusted,
        Self::ApprovalCannotOverrideInvariant,
        Self::McpHeaderBodyMismatch,
        Self::CedarDefaultDeny,
        Self::ReceiptMissing,
        Self::ReceiptVerificationFailed,
        Self::StatelessStoreRequired,
    ];

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::NonCanonicalPayload => "NON_CANONICAL_PAYLOAD",
            Self::ManifestSignatureInvalid => "MANIFEST_SIGNATURE_INVALID",
            Self::PolicySignatureInvalid => "POLICY_SIGNATURE_INVALID",
            Self::ManifestPopFailed => "MANIFEST_POP_FAILED",
            Self::ManifestExpired => "MANIFEST_EXPIRED",
            Self::BundleRollbackDetected => "BUNDLE_ROLLBACK_DETECTED",
            Self::TokenRollbackDetected => "TOKEN_ROLLBACK_DETECTED",
            Self::ManifestCeilingExceeded => "MANIFEST_CEILING_EXCEEDED",
            Self::SessionLocked => "SESSION_LOCKED",
            Self::ChineseWallConflict => "CHINESE_WALL_CONFLICT",
            Self::PostResponseZoneViolation => "POST_RESPONSE_ZONE_VIOLATION",
            Self::LethalTrifectaBlock => "LETHAL_TRIFECTA_BLOCK",
            Self::ConfusedDeputyBlock => "CONFUSED_DEPUTY_BLOCK",
            Self::SubagentUncharted => "SUBAGENT_UNCHARTERED",
            Self::MaxDepthExceeded => "MAX_DEPTH_EXCEEDED",
            Self::UpwardTaintRejected => "UPWARD_TAINT_REJECTED",
            Self::UnsafeQuarantineSchema => "UNSAFE_QUARANTINE_SCHEMA",
            Self::UntaggedMultitenantResponse => "UNTAGGED_MULTITENANT_RESPONSE",
            Self::ToolUnclassified => "TOOL_UNCLASSIFIED",
            Self::ExecutionPermitMissing => "EXECUTION_PERMIT_MISSING",
            Self::SessionStoreUnavailable => "SESSION_STORE_UNAVAILABLE",
            Self::LedgerWriteFailed => "LEDGER_WRITE_FAILED",
            Self::ResponseSizeExceeded => "RESPONSE_SIZE_EXCEEDED",
            Self::ShadowWindowExpired => "SHADOW_WINDOW_EXPIRED",
            Self::ApprovalReplayed => "APPROVAL_REPLAYED",
            Self::ApprovalArgsMismatch => "APPROVAL_ARGS_MISMATCH",
            Self::ApprovalSignerUntrusted => "APPROVAL_SIGNER_UNTRUSTED",
            Self::ApprovalCannotOverrideInvariant => "APPROVAL_CANNOT_OVERRIDE_INVARIANT",
            Self::McpHeaderBodyMismatch => "MCP_HEADER_BODY_MISMATCH",
            Self::CedarDefaultDeny => "CEDAR_DEFAULT_DENY",
            Self::ReceiptMissing => "RECEIPT_MISSING",
            Self::ReceiptVerificationFailed => "RECEIPT_VERIFICATION_FAILED",
            Self::StatelessStoreRequired => "STATELESS_STORE_REQUIRED",
        }
    }
}

impl core::fmt::Display for DenialCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{code}: {message}")]
pub struct KernelError {
    pub code: DenialCode,
    pub message: String,
}

impl KernelError {
    pub fn new(code: DenialCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JwsAlg {
    EdDSA,
    ES256,
}

impl JwsAlg {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::EdDSA => "EdDSA",
            Self::ES256 => "ES256",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    Shadow,
    Enforce,
}

impl EnforcementMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Enforce => "enforce",
        }
    }

    pub fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Enforce, _) | (_, Self::Enforce) => Self::Enforce,
            (Self::Shadow, Self::Shadow) => Self::Shadow,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreMode {
    Durable,
    StatelessVerifier,
}

impl StoreMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Durable => "durable",
            Self::StatelessVerifier => "stateless_verifier",
        }
    }
}

impl core::fmt::Display for StoreMode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KernelDecision {
    Allow,
    ShadowAllow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerKey {
    pub kid: String,
    pub alg: JwsAlg,
    pub jwk: serde_json::Value,
    pub not_after: i64,
    #[serde(default)]
    pub issuer_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBundle {
    pub schema_version: String,
    pub bundle_id: String,
    #[serde(default)]
    pub manifest_signers: Vec<SignerKey>,
    #[serde(default)]
    pub policy_signers: Vec<SignerKey>,
    #[serde(default)]
    pub approval_signers: Vec<SignerKey>,
    #[serde(default)]
    pub ledger_verifiers: Vec<SignerKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ZoneMode {
    None,
    Static {
        zone: String,
    },
    TwoPhase {
        request_arg_pointer: String,
        #[serde(default)]
        require_precall_scope: bool,
        pointer: String,
        zone_map: BTreeMap<String, String>,
        #[serde(default)]
        max_response_bytes: Option<usize>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolSpec {
    pub sensitivity: String,
    #[serde(default)]
    pub adds_taints: Vec<String>,
    pub egress_class: String,
    pub mutation_class: String,
    #[serde(default)]
    pub allow_private_egress: bool,
    #[serde(default)]
    pub max_response_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_aud: Option<String>,
    pub zone_mode: ZoneMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCharter {
    pub identities: Vec<SignerKey>,
    pub enforcement_mode: EnforcementMode,
    #[serde(default)]
    pub shadow_expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_mode: Option<StoreMode>,
    pub allowed_tools: Vec<String>,
    pub allowed_zones: Vec<String>,
    pub allowed_egress_classes: Vec<String>,
    pub allowed_mutation_classes: Vec<String>,
    #[serde(default)]
    pub allowed_quarantine_schemas: Vec<String>,
    #[serde(default)]
    pub require_quarantined_return: bool,
    #[serde(default)]
    pub allow_ephemeral_children: bool,
    pub max_depth: u8,
    #[serde(default = "default_max_quarantined_returns")]
    pub max_quarantined_returns_per_session: u32,
    #[serde(default = "default_max_quarantined_return_bytes")]
    pub max_quarantined_return_bytes: usize,
}

const fn default_max_quarantined_returns() -> u32 {
    8
}

const fn default_max_quarantined_return_bytes() -> usize {
    4096
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
    pub schema_uri: Option<String>,
    pub schema_version: String,
    pub bundle_epoch: u64,
    pub revocation_epoch: u64,
    pub exp: i64,
    #[serde(default)]
    pub coi_groups: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub quarantine_schemas: BTreeMap<String, serde_json::Value>,
    pub tool_registry: BTreeMap<String, ToolSpec>,
    pub agents: BTreeMap<String, AgentCharter>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPayload {
    pub schema_version: String,
    pub bundle_epoch: u64,
    pub revocation_epoch: u64,
    pub exp: i64,
    pub cedar_schema_sha256: String,
    pub cedar_policies: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PopClaims {
    pub schema_version: String,
    pub kid: String,
    pub agent_id: String,
    pub aud: String,
    pub manifest_digest: String,
    pub request_sha256: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrowedBounds {
    pub allowed_tools: BTreeSet<String>,
    pub allowed_zones: BTreeSet<String>,
    pub allowed_egress_classes: BTreeSet<String>,
    pub allowed_mutation_classes: BTreeSet<String>,
    pub allowed_quarantine_schemas: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralBounds {
    pub allowed_tools: BTreeSet<String>,
    pub allowed_zones: BTreeSet<String>,
    pub allowed_egress_classes: BTreeSet<String>,
    pub allowed_mutation_classes: BTreeSet<String>,
    pub allowed_quarantine_schemas: BTreeSet<String>,
    #[serde(default)]
    pub require_quarantined_return: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveLimits {
    pub manifest_digest: String,
    pub lineage_chain: Vec<String>,
    #[serde(default)]
    pub narrowed_bounds: Option<NarrowedBounds>,
    pub require_quarantined_return: bool,
    pub enforcement_mode: EnforcementMode,
    pub allow_ephemeral_children: bool,
    pub remaining_depth: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageClaims {
    pub schema_version: String,
    pub kid: String,
    pub issuer_agent_id: String,
    pub subject_agent_id: String,
    pub scope_id: String,
    pub parent_scope_id: Option<String>,
    pub session_id: String,
    pub parent_entry_id: String,
    pub tip_hash: String,
    pub state_version: u64,
    pub bundle_epoch: u64,
    pub revocation_epoch: u64,
    pub effective_limits: EffectiveLimits,
    pub taints: Vec<String>,
    pub coi_locks: BTreeMap<String, String>,
    pub depth: u8,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalClaims {
    pub schema_version: String,
    pub kid: String,
    pub session_id: String,
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_aud: Option<String>,
    pub tool_id: String,
    pub args_sha256: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptClaims {
    pub schema_version: String,
    pub kid: String,
    pub issuer_agent_id: String,
    pub caller_agent_id: String,
    pub session_id: String,
    pub scope_id: String,
    pub tool_id: String,
    pub pop_jti: String,
    pub request_sha256: String,
    pub response_sha256: String,
    pub manifest_digest: String,
    pub bundle_epoch: u64,
    pub revocation_epoch: u64,
    pub enforcement_mode: EnforcementMode,
    pub verifier_mode: StoreMode,
    pub decision: KernelDecision,
    pub denial_code: Option<DenialCode>,
    pub added_taints: Vec<String>,
    pub observed_zones: Vec<String>,
    pub session_locked: bool,
    pub zones_truncated: bool,
    pub witnessed_peer: Option<WitnessedPeer>,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessedPeer {
    pub session_id: String,
    pub entry_id: String,
    pub tip_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerEntryClaims {
    pub schema_version: String,
    pub kid: String,
    pub issuer_id: String,
    pub entry_id: String,
    pub parent_hashes: Vec<String>,
    pub session_id: String,
    pub scope_id: String,
    pub seq: u64,
    pub event_kind: String,
    pub action_kind: String,
    pub denial_code: Option<DenialCode>,
    pub tool_id: Option<String>,
    pub zone_id: Option<String>,
    pub bundle_epoch: u64,
    pub manifest_digest: String,
    pub enforcement_mode: EnforcementMode,
    pub matched_cedar_rule_ids: Vec<String>,
    pub payload_sha256: String,
    pub approval_jti: Option<String>,
    pub approver_kid: Option<String>,
    pub witnessed_peer: Option<WitnessedPeer>,
    pub created_at_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentMetaClaims {
    pub schema_version: String,
    pub kid: String,
    pub issuer_id: String,
    pub store_id: String,
    pub agent_id: String,
    pub worker_instance_id: String,
    pub generation: u64,
    pub segment_id: String,
    pub prev_generation: Option<u64>,
    pub prev_segment_id: Option<String>,
    pub prev_segment_sha256: Option<String>,
    pub entry_count: u64,
    pub min_created_at_utc: Option<i64>,
    pub max_created_at_utc: Option<i64>,
    pub merkle_entries_digest: String,
    pub sealed_at_utc: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeLimitRecord {
    pub agent_id: String,
    pub effective_limits: EffectiveLimits,
    pub remaining_depth: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub local_agent_id: String,
    pub session_id: String,
    pub scope_id: String,
    pub tip_hash: String,
    pub state_version: u64,
    pub pinned_manifest_digest: String,
    pub pinned_policy_digest: String,
    pub pinned_bundle_epoch: u64,
    pub is_locked: bool,
    #[serde(default)]
    pub scope_taints: BTreeMap<String, BTreeMap<String, u64>>,
    #[serde(default)]
    pub scope_parents: BTreeMap<String, Option<String>>,
    #[serde(default)]
    pub scope_limits: BTreeMap<String, ScopeLimitRecord>,
    #[serde(default)]
    pub coi_locks: BTreeMap<String, String>,
    #[serde(default)]
    pub observed_zones: Vec<String>,
    #[serde(default)]
    pub quarantined_returns: u32,
    #[serde(default)]
    pub quarantined_return_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum KernelEvent {
    ToolCall {
        entry_id: String,
        scope_id: String,
        tool_id: String,
        args_json: serde_json::Value,
        target_aud: String,
        #[serde(default)]
        normalized_request_sha256: Option<String>,
    },
    ToolResponseInspect {
        entry_id: String,
        scope_id: String,
        tool_id: String,
        #[serde(default)]
        pre_scoped_zone: Option<String>,
        response_bytes: Vec<u8>,
        #[serde(default)]
        kest_receipt_jws: Option<String>,
        #[serde(default)]
        expected_remote_aud: Option<String>,
        #[serde(default)]
        expected_pop_jti: Option<String>,
        #[serde(default)]
        expected_request_sha256: Option<String>,
    },
    McpCall {
        entry_id: String,
        scope_id: String,
        server_session_id: String,
        target_aud: String,
        expected_pop_sha256: String,
        lineage_jws: String,
        tool_id: String,
        args_json: serde_json::Value,
        #[serde(default)]
        normalized_request_sha256: Option<String>,
        local_charter_limits: EffectiveLimits,
        verifier_mode: StoreMode,
    },
    HandoffOut {
        entry_id: String,
        issuer_agent_id: String,
        signer_kid: String,
        signer_alg: JwsAlg,
        parent_scope_id: String,
        child_scope_id: String,
        #[serde(default)]
        subject_agent_id: Option<String>,
        #[serde(default)]
        ephemeral_bounds: Option<EphemeralBounds>,
        ttl_seconds: i64,
    },
    HandoffIn {
        entry_id: String,
        target_aud: String,
        expected_pop_sha256: String,
        lineage_jws: String,
        local_charter_limits: EffectiveLimits,
    },
    ResultReturn {
        entry_id: String,
        parent_scope_id: String,
        child_scope_id: String,
        #[serde(default)]
        quarantine_schema_id: Option<String>,
        #[serde(default)]
        payload_json: Option<serde_json::Value>,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawProofs {
    #[serde(default)]
    pub pop_jws: Option<String>,
    #[serde(default)]
    pub approval_jws: Option<String>,
    #[serde(default)]
    pub max_bundle_epoch: u64,
    #[serde(default)]
    pub max_revocation_epoch: u64,
    #[serde(default)]
    pub pop_jti_consumed: bool,
    #[serde(default)]
    pub approval_jti_consumed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentDraft {
    pub entry_id: String,
    pub scope_id: String,
    pub tool_id: String,
    pub zone_id: Option<String>,
    pub payload_sha256: String,
    pub worst_taints: Vec<String>,
    pub worst_zones: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPermitSpec {
    pub permit_id: String,
    pub session_id: String,
    pub scope_id: String,
    pub tool_id: String,
    pub bound_request_sha256: String,
    pub allow_private_egress: bool,
    pub max_response_bytes: usize,
    pub expires_at_utc: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_aud: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateMutations {
    #[serde(default)]
    pub added_scope_taints: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub new_scope_parents: BTreeMap<String, Option<String>>,
    #[serde(default)]
    pub new_scope_limits: BTreeMap<String, ScopeLimitRecord>,
    #[serde(default)]
    pub added_coi_locks: BTreeMap<String, String>,
    #[serde(default)]
    pub added_observed_zones: Vec<String>,
    #[serde(default)]
    pub lock_session: bool,
    #[serde(default)]
    pub increment_quarantined_returns: u32,
    #[serde(default)]
    pub increment_quarantined_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelEffect {
    pub decision: KernelDecision,
    pub denial_code: Option<DenialCode>,
    pub matched_cedar_rule_ids: Vec<String>,
    pub intent_draft: Option<IntentDraft>,
    pub permit_spec: Option<ExecutionPermitSpec>,
    pub lineage_claims_out_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_claims_out_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witnessed_peer: Option<WitnessedPeer>,
    pub state_mutations: StateMutations,
    pub consumed_pop_jti: Option<(String, i64)>,
    pub consumed_approval_jti: Option<(String, i64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentManifestSummary {
    pub enforcement_mode: EnforcementMode,
    pub shadow_expires_at: Option<i64>,
    pub store_mode: StoreMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyManifestResult {
    pub valid: bool,
    pub bundle_epoch: Option<u64>,
    pub revocation_epoch: Option<u64>,
    pub agents: BTreeMap<String, AgentManifestSummary>,
    pub error_code: Option<DenialCode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessCheck {
    pub peer_ledger: Option<String>,
    pub session_id: String,
    pub witnessed_entry_id: String,
    pub verified: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerFailure {
    pub session_id: String,
    pub entry_id: String,
    pub seq: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyLedgerResult {
    pub merkle_verified: bool,
    pub verified_entries: usize,
    pub indeterminate_entries: usize,
    pub sessions_verified: usize,
    pub witness_checks: Vec<WitnessCheck>,
    pub failures: Vec<LedgerFailure>,
}
