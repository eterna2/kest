use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use serde::Deserialize;
use serde_json::json;

use crate::crypto::{canonical_jws_header_b64, validate_trust_bundle, verify_jws_jcs};
use crate::invariants::{
    ToolInvariantInput, check_handoff_invariants, check_tool_invariants,
    has_conflicting_observed_zones,
};
use crate::jcs::{
    CANONICAL_MCP_DENIAL_RESULT_JSON, canonicalize_value, compute_mcp_response_sha256, sha256_hex,
};
use crate::manifest::{
    ValidatedManifest, meet_charter_limits, meet_ephemeral_limits,
    recompute_effective_limits_from_chain, resolve_bounds, validate_and_compile_manifest,
};
use crate::quarantine::validate_quarantine_value;
use crate::types::{
    ApprovalClaims, CLOCK_SKEW_SECONDS, DenialCode, EnforcementMode, EphemeralBounds,
    ExecutionPermitSpec, IntentDraft, JWS_TYP_APPROVAL, JWS_TYP_LINEAGE, JWS_TYP_MANIFEST,
    JWS_TYP_POLICY, JWS_TYP_POP, JWS_TYP_RECEIPT, JwsAlg, KernelDecision, KernelEffect,
    KernelError, KernelEvent, LineageClaims, MAX_LINEAGE_JWS_BYTES, MAX_RECEIPT_JWS_BYTES,
    MAX_STATELESS_POP_TTL_SECONDS, Manifest, P1363_B64_SIG_LEN, PolicyPayload, PopClaims,
    RawProofs, ReceiptClaims, STATELESS_CLOCK_SKEW_SECONDS, ScopeLimitRecord, SessionSnapshot,
    StateMutations, StoreMode, TrustBundle, WitnessedPeer, ZoneMode,
};
use crate::zone_extract::{
    ResponseInspectResult, extract_precall_zone, inspect_two_phase_response,
};

pub const CANONICAL_CEDAR_SCHEMA_TEXT: &str = r#"namespace Kest {
  type Session = {
    is_locked: Bool,
    taints: Set<String>,
  };
  entity Agent = {
    agent_id: String,
  };
  entity Tool = {
    tool_id: String,
    egress_class: String,
    mutation_class: String,
    zone_id: String,
    coi_group: String,
  };
  action "ToolCall" appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: {
      session: Session,
      has_valid_approval: Bool,
    }
  };
  action "HandoffOut" appliesTo {
    principal: [Agent],
    resource: [Agent],
    context: {
      session: Session,
      remaining_depth: Long,
    }
  };
}
"#;

pub fn canonical_cedar_schema_sha256() -> String {
    sha256_hex(CANONICAL_CEDAR_SCHEMA_TEXT.as_bytes())
}

#[derive(Debug, Clone)]
pub struct CompiledBundle {
    pub trust_bundle: TrustBundle,
    pub validated_manifest: ValidatedManifest,
    pub bundle_epoch: u64,
    pub revocation_epoch: u64,
    pub policy_digest: String,
    cedar_schema: Schema,
    policy_set: PolicySet,
    authorizer: Authorizer,
}

#[derive(Debug, Deserialize)]
struct UnverifiedLineageHeader {
    issuer_agent_id: String,
}

fn deny_effect(code: DenialCode, rule_ids: Vec<String>, lock_session: bool) -> KernelEffect {
    KernelEffect {
        decision: KernelDecision::Deny,
        denial_code: Some(code),
        matched_cedar_rule_ids: rule_ids,
        intent_draft: None,
        permit_spec: None,
        lineage_claims_out_json: None,
        receipt_claims_out_json: None,
        witnessed_peer: None,
        state_mutations: StateMutations {
            lock_session,
            ..Default::default()
        },
        consumed_pop_jti: None,
        consumed_approval_jti: None,
    }
}

fn first_conflicting_coi_pair(
    zone_to_coi: &BTreeMap<String, String>,
    observed_zones: &[String],
    coi_locks: &BTreeMap<String, String>,
    observed_zones_history: &[String],
) -> Option<Vec<String>> {
    let mut by_group: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for z in observed_zones {
        if let Some(grp) = zone_to_coi.get(z) {
            by_group.entry(grp.as_str()).or_default().insert(z.as_str());
        }
    }
    for (grp, z) in coi_locks {
        if zone_to_coi.get(z).map(String::as_str) == Some(grp.as_str()) {
            by_group.entry(grp.as_str()).or_default().insert(z.as_str());
        }
    }
    for z in observed_zones_history {
        if let Some(grp) = zone_to_coi.get(z) {
            by_group.entry(grp.as_str()).or_default().insert(z.as_str());
        }
    }
    by_group.into_values().find_map(|zones| {
        if zones.len() >= 2 {
            Some(zones.into_iter().take(2).map(str::to_string).collect())
        } else {
            None
        }
    })
}

fn sort_dedup_vec(mut items: Vec<String>) -> Vec<String> {
    items.sort();
    items.dedup();
    items
}

fn derive_added_coi_locks(
    observed_zones: &[String],
    existing_locks: &BTreeMap<String, String>,
    zone_to_coi: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut added = BTreeMap::new();
    for z in observed_zones {
        if let Some(grp) = zone_to_coi.get(z)
            && !existing_locks.contains_key(grp)
            && !added.contains_key(grp)
        {
            added.insert(grp.clone(), z.clone());
        }
    }
    added
}

struct ToolCallCoreOutput {
    resolved_zone: Option<String>,
    worst_zones: Vec<String>,
    eval_result: Result<Vec<String>, (DenialCode, Vec<String>)>,
    payload_sha256: String,
    max_response_bytes: usize,
}

#[allow(clippy::too_many_arguments)]
struct PostAuthReceiptInput<'a> {
    kid: String,
    issuer_agent_id: &'a str,
    caller_agent_id: &'a str,
    session_id: &'a str,
    scope_id: &'a str,
    tool_id: &'a str,
    pop_jti: &'a str,
    request_sha256: &'a str,
    response_sha256: String,
    enforcement_mode: EnforcementMode,
    verifier_mode: StoreMode,
    decision: KernelDecision,
    denial_code: Option<DenialCode>,
    added_taints: Vec<String>,
    observed_zones: Vec<String>,
    session_locked: bool,
    now_utc: i64,
}

fn collect_lineage_scope_taints(snapshot: &SessionSnapshot, scope_id: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut cur = Some(scope_id.to_string());
    while let Some(id) = cur {
        if !visited.insert(id.clone()) {
            break;
        }
        if let Some(taint_map) = snapshot.scope_taints.get(&id) {
            for k in taint_map.keys() {
                out.insert(k.clone());
            }
        }
        cur = snapshot.scope_parents.get(&id).and_then(|p| p.clone());
    }
    out
}

fn check_shadow_expiry_for_limits(
    manifest: &Manifest,
    limits: &crate::types::EffectiveLimits,
    snapshot: &SessionSnapshot,
    zone_to_coi: &BTreeMap<String, String>,
    now_utc: i64,
) -> Option<KernelEffect> {
    if limits.enforcement_mode == EnforcementMode::Shadow {
        let min_exp = if limits.lineage_chain.is_empty() {
            None
        } else {
            limits.lineage_chain.iter().try_fold(i64::MAX, |acc, id| {
                manifest
                    .agents
                    .get(id)
                    .and_then(|c| c.shadow_expires_at)
                    .map(|exp| acc.min(exp))
            })
        };
        if min_exp.is_none_or(|exp| now_utc > exp) {
            let conflict = has_conflicting_observed_zones(&snapshot.observed_zones, zone_to_coi);
            return Some(deny_effect(
                DenialCode::ShadowWindowExpired,
                vec![format!(
                    "kest:invariant:{}",
                    DenialCode::ShadowWindowExpired
                )],
                conflict,
            ));
        }
    }
    None
}

fn check_shadow_expiry(
    manifest: &Manifest,
    scope_rec: &ScopeLimitRecord,
    snapshot: &SessionSnapshot,
    zone_to_coi: &BTreeMap<String, String>,
    now_utc: i64,
) -> Option<KernelEffect> {
    check_shadow_expiry_for_limits(
        manifest,
        &scope_rec.effective_limits,
        snapshot,
        zone_to_coi,
        now_utc,
    )
}

fn make_entity_uid(type_name: &str, id: &str) -> Result<EntityUid, KernelError> {
    let tn = EntityTypeName::from_str(type_name)
        .map_err(|e| KernelError::new(DenialCode::PolicySignatureInvalid, e.to_string()))?;
    let Ok(eid) = EntityId::from_str(id);
    Ok(EntityUid::from_type_name_and_id(tn, eid))
}

struct ToolCedarAuthInput<'a> {
    agent_id: &'a str,
    tool_id: &'a str,
    egress_class: &'a str,
    mutation_class: &'a str,
    zone_id: Option<&'a str>,
    is_locked: bool,
    taints: &'a BTreeSet<String>,
    has_valid_approval: bool,
}

impl CompiledBundle {
    pub fn from_bundles(
        trust_bundle_json: &str,
        manifest_jws: &str,
        policy_jws: &str,
        now_utc: i64,
    ) -> Result<Self, KernelError> {
        let trust_bundle: TrustBundle = serde_json::from_str(trust_bundle_json).map_err(|e| {
            KernelError::new(
                DenialCode::ManifestSignatureInvalid,
                format!("invalid TrustBundle JSON: {e}"),
            )
        })?;
        validate_trust_bundle(&trust_bundle)?;

        let (verified_manifest, manifest_key) = verify_jws_jcs::<Manifest>(
            manifest_jws,
            JWS_TYP_MANIFEST,
            &trust_bundle.manifest_signers,
            DenialCode::ManifestSignatureInvalid,
        )?;
        let validated_manifest = validate_and_compile_manifest(
            verified_manifest.claims,
            verified_manifest.payload_sha256,
            now_utc,
            manifest_key,
        )?;

        let (verified_policy, policy_key) = verify_jws_jcs::<PolicyPayload>(
            policy_jws,
            JWS_TYP_POLICY,
            &trust_bundle.policy_signers,
            DenialCode::PolicySignatureInvalid,
        )?;
        if now_utc > policy_key.not_after {
            return Err(KernelError::new(
                DenialCode::PolicySignatureInvalid,
                "policy signer key not_after exceeded",
            ));
        }
        let policy = verified_policy.claims;
        if policy.schema_version != "2.0" {
            return Err(KernelError::new(
                DenialCode::PolicySignatureInvalid,
                "policy schema_version must be '2.0'",
            ));
        }
        if now_utc > policy.exp {
            return Err(KernelError::new(
                DenialCode::ManifestExpired,
                "policy exp exceeded",
            ));
        }

        if validated_manifest.manifest.bundle_epoch != policy.bundle_epoch
            || validated_manifest.manifest.revocation_epoch != policy.revocation_epoch
        {
            return Err(KernelError::new(
                DenialCode::BundleRollbackDetected,
                "manifest and policy (bundle_epoch, revocation_epoch) mismatch",
            ));
        }

        if policy.cedar_schema_sha256 != canonical_cedar_schema_sha256() {
            return Err(KernelError::new(
                DenialCode::PolicySignatureInvalid,
                "cedar_schema_sha256 does not match canonical Kest Cedar schema",
            ));
        }

        let (cedar_schema, _warnings) =
            Schema::from_cedarschema_str(CANONICAL_CEDAR_SCHEMA_TEXT)
                .map_err(|e| KernelError::new(DenialCode::PolicySignatureInvalid, e.to_string()))?;
        let policy_set = PolicySet::from_str(&policy.cedar_policies)
            .map_err(|e| KernelError::new(DenialCode::PolicySignatureInvalid, e.to_string()))?;
        let validator = Validator::new(cedar_schema.clone());
        let validation = validator.validate(&policy_set, ValidationMode::Strict);
        if !validation.validation_passed() {
            let errs: Vec<String> = validation
                .validation_errors()
                .map(|e| e.to_string())
                .collect();
            return Err(KernelError::new(
                DenialCode::PolicySignatureInvalid,
                format!("Cedar policy validation failed: {}", errs.join("; ")),
            ));
        }

        let bundle_epoch = validated_manifest.manifest.bundle_epoch;
        let revocation_epoch = validated_manifest.manifest.revocation_epoch;
        Ok(Self {
            trust_bundle,
            validated_manifest,
            bundle_epoch,
            revocation_epoch,
            policy_digest: verified_policy.payload_sha256,
            cedar_schema,
            policy_set,
            authorizer: Authorizer::new(),
        })
    }

    pub fn agent_store_mode(&self, agent_id: &str) -> Result<StoreMode, KernelError> {
        self.validated_manifest
            .agent_store_modes
            .get(agent_id)
            .copied()
            .ok_or_else(|| {
                KernelError::new(
                    DenialCode::SubagentUncharted,
                    format!("agent '{agent_id}' not found in manifest"),
                )
            })
    }

    pub fn tool_remote_aud(&self, tool_id: &str) -> Option<&str> {
        self.validated_manifest
            .manifest
            .tool_registry
            .get(tool_id)
            .and_then(|s| s.remote_aud.as_deref())
    }

    fn default_agent_kid(&self, agent_id: &str) -> String {
        self.validated_manifest
            .manifest
            .agents
            .get(agent_id)
            .and_then(|c| c.identities.first())
            .map(|k| k.kid.clone())
            .unwrap_or_default()
    }

    fn build_post_auth_receipt_json(&self, input: PostAuthReceiptInput<'_>) -> Option<String> {
        let claims = ReceiptClaims {
            schema_version: "2.3".into(),
            kid: input.kid,
            issuer_agent_id: input.issuer_agent_id.into(),
            caller_agent_id: input.caller_agent_id.into(),
            session_id: input.session_id.into(),
            scope_id: input.scope_id.into(),
            tool_id: input.tool_id.into(),
            pop_jti: input.pop_jti.into(),
            request_sha256: input.request_sha256.into(),
            response_sha256: input.response_sha256,
            manifest_digest: self.validated_manifest.manifest_digest.clone(),
            bundle_epoch: self.bundle_epoch,
            revocation_epoch: self.revocation_epoch,
            enforcement_mode: input.enforcement_mode,
            verifier_mode: input.verifier_mode,
            decision: input.decision,
            denial_code: input.denial_code,
            added_taints: sort_dedup_vec(input.added_taints),
            observed_zones: sort_dedup_vec(input.observed_zones),
            session_locked: input.session_locked,
            zones_truncated: false,
            witnessed_peer: None,
            iat: input.now_utc,
            exp: input.now_utc.saturating_add(300),
        };
        let val = serde_json::to_value(&claims).ok()?;
        let jcs = canonicalize_value(&val).ok()?;
        String::from_utf8(jcs).ok()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finalize_mcp_receipt(
        &self,
        receipt_claims_json: &str,
        signer_alg: JwsAlg,
        witnessed_peer_json: Option<&str>,
        coi_locks: &BTreeMap<String, String>,
        observed_zones_history: &[String],
        override_decision: Option<KernelDecision>,
        override_denial_code: Option<DenialCode>,
        override_session_locked: Option<bool>,
        override_response_sha256: Option<&str>,
    ) -> Result<Option<String>, KernelError> {
        let mut claims: ReceiptClaims = serde_json::from_str(receipt_claims_json).map_err(|e| {
            KernelError::new(
                DenialCode::NonCanonicalPayload,
                format!("invalid ReceiptClaims JSON: {e}"),
            )
        })?;
        claims.schema_version = "2.3".into();
        claims.exp = claims.iat.saturating_add(300);
        if let Some(wp_json) = witnessed_peer_json {
            let wp: WitnessedPeer = serde_json::from_str(wp_json).map_err(|e| {
                KernelError::new(
                    DenialCode::NonCanonicalPayload,
                    format!("invalid WitnessedPeer JSON: {e}"),
                )
            })?;
            claims.witnessed_peer = Some(wp);
        }
        if let Some(dec) = override_decision {
            claims.decision = dec;
            if dec == KernelDecision::Deny {
                claims.added_taints.clear();
            }
        }
        if let Some(code) = override_denial_code {
            claims.denial_code = Some(code);
        } else if claims.decision == KernelDecision::Allow {
            claims.denial_code = None;
        }
        if let Some(locked) = override_session_locked {
            claims.session_locked = locked;
        }
        if let Some(resp_sha) = override_response_sha256 {
            claims.response_sha256 = resp_sha.to_string();
        } else if claims.decision == KernelDecision::Deny && claims.response_sha256.is_empty() {
            claims.response_sha256 = sha256_hex(CANONICAL_MCP_DENIAL_RESULT_JSON.as_bytes());
        }
        claims.added_taints = sort_dedup_vec(claims.added_taints);
        claims.observed_zones = sort_dedup_vec(claims.observed_zones);

        let header_b64 = canonical_jws_header_b64(JWS_TYP_RECEIPT, &claims.kid, signer_alg)?;
        let project_len = |c: &ReceiptClaims| -> Result<(String, usize), KernelError> {
            let val = serde_json::to_value(c).map_err(|e| {
                KernelError::new(DenialCode::NonCanonicalPayload, e.to_string())
            })?;
            let jcs = canonicalize_value(&val)?;
            let payload_b64 = URL_SAFE_NO_PAD.encode(&jcs);
            let projected = header_b64.len() + 1 + payload_b64.len() + 1 + P1363_B64_SIG_LEN;
            let json = String::from_utf8(jcs).map_err(|e| {
                KernelError::new(DenialCode::NonCanonicalPayload, e.to_string())
            })?;
            Ok((json, projected))
        };

        let (initial_json, initial_len) = project_len(&claims)?;
        if initial_len <= MAX_RECEIPT_JWS_BYTES {
            return Ok(Some(initial_json));
        }

        // Fail-closed overflow: override even ShadowAllow to Deny and lock session.
        let original_zones = std::mem::take(&mut claims.observed_zones);
        claims.decision = KernelDecision::Deny;
        claims.denial_code = Some(DenialCode::PostResponseZoneViolation);
        claims.zones_truncated = true;
        claims.session_locked = true;
        claims.added_taints.clear();
        claims.response_sha256 = sha256_hex(CANONICAL_MCP_DENIAL_RESULT_JSON.as_bytes());

        if let Some(pair) = first_conflicting_coi_pair(
            &self.validated_manifest.zone_to_coi,
            &original_zones,
            coi_locks,
            observed_zones_history,
        ) {
            claims.observed_zones = pair;
            let (pair_json, pair_len) = project_len(&claims)?;
            if pair_len <= MAX_RECEIPT_JWS_BYTES {
                return Ok(Some(pair_json));
            }
            claims.observed_zones.clear();
        }

        let (min_json, min_len) = project_len(&claims)?;
        if min_len <= MAX_RECEIPT_JWS_BYTES {
            Ok(Some(min_json))
        } else {
            Ok(None)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn inspect_mcp_response_bytes(
        &self,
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
    ) -> Result<KernelEffect, KernelError> {
        let snapshot: SessionSnapshot = serde_json::from_str(snapshot_json).map_err(|e| {
            KernelError::new(
                DenialCode::NonCanonicalPayload,
                format!("invalid SessionSnapshot JSON: {e}"),
            )
        })?;
        Ok(self.eval_tool_response_inspect(
            now_utc,
            &snapshot,
            scope_id,
            tool_id,
            pre_scoped_zone,
            response_bytes,
            kest_receipt_jws,
            expected_remote_aud,
            expected_pop_jti,
            expected_request_sha256,
        ))
    }

    pub fn evaluate(
        &self,
        now_utc: i64,
        snapshot: &SessionSnapshot,
        event: &KernelEvent,
        proofs: &RawProofs,
    ) -> KernelEffect {
        if self.revocation_epoch < proofs.max_revocation_epoch
            || self.bundle_epoch.saturating_add(1) < proofs.max_bundle_epoch
        {
            return deny_effect(DenialCode::BundleRollbackDetected, vec![], false);
        }
        match event {
            KernelEvent::ToolCall {
                entry_id,
                scope_id,
                tool_id,
                args_json,
                target_aud: _,
                normalized_request_sha256,
            } => self.eval_tool_call(
                now_utc,
                snapshot,
                entry_id,
                scope_id,
                tool_id,
                args_json,
                normalized_request_sha256.as_deref(),
                proofs,
            ),
            KernelEvent::ToolResponseInspect {
                entry_id: _,
                scope_id,
                tool_id,
                pre_scoped_zone,
                response_bytes,
                kest_receipt_jws,
                expected_remote_aud,
                expected_pop_jti,
                expected_request_sha256,
            } => self.eval_tool_response_inspect(
                now_utc,
                snapshot,
                scope_id,
                tool_id,
                pre_scoped_zone.as_deref(),
                response_bytes,
                kest_receipt_jws.as_deref(),
                expected_remote_aud.as_deref(),
                expected_pop_jti.as_deref(),
                expected_request_sha256.as_deref(),
            ),
            KernelEvent::McpCall {
                entry_id,
                scope_id,
                server_session_id,
                target_aud,
                expected_pop_sha256,
                lineage_jws,
                tool_id,
                args_json,
                normalized_request_sha256,
                local_charter_limits,
                verifier_mode,
            } => self.eval_mcp_call(
                now_utc,
                snapshot,
                entry_id,
                scope_id,
                server_session_id,
                target_aud,
                expected_pop_sha256,
                lineage_jws,
                tool_id,
                args_json,
                normalized_request_sha256.as_deref(),
                local_charter_limits,
                *verifier_mode,
                proofs,
            ),
            KernelEvent::HandoffOut {
                entry_id,
                issuer_agent_id,
                signer_kid,
                signer_alg,
                parent_scope_id,
                child_scope_id,
                subject_agent_id,
                ephemeral_bounds,
                ttl_seconds,
            } => self.eval_handoff_out(
                now_utc,
                snapshot,
                entry_id,
                issuer_agent_id,
                signer_kid,
                *signer_alg,
                parent_scope_id,
                child_scope_id,
                subject_agent_id.as_deref(),
                ephemeral_bounds.as_ref(),
                *ttl_seconds,
            ),
            KernelEvent::HandoffIn {
                entry_id: _,
                target_aud,
                expected_pop_sha256,
                lineage_jws,
                local_charter_limits,
            } => self.eval_handoff_in(
                now_utc,
                snapshot,
                target_aud,
                expected_pop_sha256,
                lineage_jws,
                local_charter_limits,
                proofs,
            ),
            KernelEvent::ResultReturn {
                entry_id: _,
                parent_scope_id,
                child_scope_id,
                quarantine_schema_id,
                payload_json,
            } => self.eval_result_return(
                now_utc,
                snapshot,
                parent_scope_id,
                child_scope_id,
                quarantine_schema_id.as_deref(),
                payload_json.as_ref(),
            ),
        }
    }

    fn authorize_tool_cedar(
        &self,
        input: &ToolCedarAuthInput<'_>,
    ) -> Result<Vec<String>, (DenialCode, Vec<String>)> {
        let Ok(principal) = make_entity_uid("Kest::Agent", input.agent_id) else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };
        let Ok(action) = make_entity_uid("Kest::Action", "ToolCall") else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };
        let Ok(resource) = make_entity_uid("Kest::Tool", input.tool_id) else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };

        let coi_group = input
            .zone_id
            .and_then(|z| self.validated_manifest.zone_to_coi.get(z))
            .map(String::as_str)
            .unwrap_or("");

        let mut agent_attrs = HashMap::new();
        agent_attrs.insert(
            "agent_id".to_string(),
            RestrictedExpression::new_string(input.agent_id.to_string()),
        );
        let mut tool_attrs = HashMap::new();
        tool_attrs.insert(
            "tool_id".to_string(),
            RestrictedExpression::new_string(input.tool_id.to_string()),
        );
        tool_attrs.insert(
            "egress_class".to_string(),
            RestrictedExpression::new_string(input.egress_class.to_string()),
        );
        tool_attrs.insert(
            "mutation_class".to_string(),
            RestrictedExpression::new_string(input.mutation_class.to_string()),
        );
        tool_attrs.insert(
            "zone_id".to_string(),
            RestrictedExpression::new_string(input.zone_id.unwrap_or("").to_string()),
        );
        tool_attrs.insert(
            "coi_group".to_string(),
            RestrictedExpression::new_string(coi_group.to_string()),
        );

        let Ok(agent_entity) = Entity::new(principal.clone(), agent_attrs, HashSet::new()) else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };
        let Ok(tool_entity) = Entity::new(resource.clone(), tool_attrs, HashSet::new()) else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };
        let Ok(entities) =
            Entities::from_entities([agent_entity, tool_entity], Some(&self.cedar_schema))
        else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };

        let taints_vec: Vec<&str> = input.taints.iter().map(String::as_str).collect();
        let ctx_val = json!({
            "session": {
                "is_locked": input.is_locked,
                "taints": taints_vec,
            },
            "has_valid_approval": input.has_valid_approval,
        });
        let Ok(context) = Context::from_json_value(ctx_val, Some((&self.cedar_schema, &action)))
        else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };

        let Ok(req) = Request::new(
            principal,
            action,
            resource,
            context,
            Some(&self.cedar_schema),
        ) else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };

        let resp = self
            .authorizer
            .is_authorized(&req, &self.policy_set, &entities);
        let reasons: Vec<String> = resp
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        if resp.decision() == Decision::Allow {
            Ok(reasons)
        } else {
            Err((DenialCode::CedarDefaultDeny, reasons))
        }
    }

    fn authorize_handoff_cedar(
        &self,
        issuer_id: &str,
        subject_id: &str,
        is_locked: bool,
        taints: &BTreeSet<String>,
        remaining_depth: u8,
    ) -> Result<Vec<String>, (DenialCode, Vec<String>)> {
        let Ok(principal) = make_entity_uid("Kest::Agent", issuer_id) else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };
        let Ok(action) = make_entity_uid("Kest::Action", "HandoffOut") else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };
        let Ok(resource) = make_entity_uid("Kest::Agent", subject_id) else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };

        let mut p_attrs = HashMap::new();
        p_attrs.insert(
            "agent_id".to_string(),
            RestrictedExpression::new_string(issuer_id.to_string()),
        );
        let mut r_attrs = HashMap::new();
        r_attrs.insert(
            "agent_id".to_string(),
            RestrictedExpression::new_string(subject_id.to_string()),
        );

        let Ok(p_ent) = Entity::new(principal.clone(), p_attrs, HashSet::new()) else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };
        let entities = if principal == resource {
            let Ok(e) = Entities::from_entities([p_ent], Some(&self.cedar_schema)) else {
                return Err((DenialCode::CedarDefaultDeny, vec![]));
            };
            e
        } else {
            let Ok(r_ent) = Entity::new(resource.clone(), r_attrs, HashSet::new()) else {
                return Err((DenialCode::CedarDefaultDeny, vec![]));
            };
            let Ok(e) = Entities::from_entities([p_ent, r_ent], Some(&self.cedar_schema)) else {
                return Err((DenialCode::CedarDefaultDeny, vec![]));
            };
            e
        };

        let taints_vec: Vec<&str> = taints.iter().map(String::as_str).collect();
        let ctx_val = json!({
            "session": {
                "is_locked": is_locked,
                "taints": taints_vec,
            },
            "remaining_depth": i64::from(remaining_depth),
        });
        let Ok(context) = Context::from_json_value(ctx_val, Some((&self.cedar_schema, &action)))
        else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };
        let Ok(req) = Request::new(
            principal,
            action,
            resource,
            context,
            Some(&self.cedar_schema),
        ) else {
            return Err((DenialCode::CedarDefaultDeny, vec![]));
        };

        let resp = self
            .authorizer
            .is_authorized(&req, &self.policy_set, &entities);
        let reasons: Vec<String> = resp
            .diagnostics()
            .reason()
            .map(ToString::to_string)
            .collect();
        if resp.decision() == Decision::Allow {
            Ok(reasons)
        } else {
            Err((DenialCode::CedarDefaultDeny, reasons))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_approval_claims(
        &self,
        now_utc: i64,
        approval_jws: &str,
        expected_session_id: &str,
        expected_agent_id: &str,
        expected_target_aud: Option<&str>,
        tool_id: &str,
        args_json: &serde_json::Value,
        approval_jti_consumed: bool,
    ) -> Result<(String, i64), DenialCode> {
        let (verified, key) = verify_jws_jcs::<ApprovalClaims>(
            approval_jws,
            JWS_TYP_APPROVAL,
            &self.trust_bundle.approval_signers,
            DenialCode::ApprovalSignerUntrusted,
        )
        .map_err(|e| e.code)?;
        if now_utc > key.not_after {
            return Err(DenialCode::ApprovalSignerUntrusted);
        }
        let claims = verified.claims;
        if claims.schema_version != "2.0" && claims.schema_version != "2.3" {
            return Err(DenialCode::ApprovalSignerUntrusted);
        }
        if claims.schema_version == "2.0" && claims.target_aud.is_some() {
            return Err(DenialCode::ApprovalSignerUntrusted);
        }
        if now_utc > claims.exp || claims.iat > now_utc.saturating_add(CLOCK_SKEW_SECONDS) {
            return Err(DenialCode::ManifestExpired);
        }
        let args_bytes = canonicalize_value(args_json).map_err(|_| DenialCode::NonCanonicalPayload)?;
        let args_sha = sha256_hex(&args_bytes);
        if claims.session_id != expected_session_id
            || claims.agent_id != expected_agent_id
            || claims.tool_id != tool_id
            || claims.args_sha256 != args_sha
        {
            return Err(DenialCode::ApprovalArgsMismatch);
        }
        let aud_ok = match expected_target_aud {
            None => claims.target_aud.is_none() || claims.target_aud.as_deref() == Some("local"),
            Some(aud) => claims.target_aud.as_deref() == Some(aud),
        };
        if !aud_ok {
            return Err(DenialCode::ApprovalArgsMismatch);
        }
        if approval_jti_consumed {
            return Err(DenialCode::ApprovalReplayed);
        }
        Ok((claims.jti, claims.exp))
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_inbound_lineage_and_pop(
        &self,
        now_utc: i64,
        snapshot: &SessionSnapshot,
        target_aud: &str,
        expected_pop_sha256: &str,
        lineage_jws: &str,
        proofs: &RawProofs,
        verifier_mode: StoreMode,
        expected_session_id: Option<&str>,
    ) -> Result<(LineageClaims, PopClaims), DenialCode> {
        if lineage_jws.len() > MAX_LINEAGE_JWS_BYTES {
            return Err(DenialCode::ManifestCeilingExceeded);
        }

        // Extract unverified issuer_agent_id strictly for public key lookup before verification.
        let mut segs = lineage_jws.split('.');
        let _hdr = segs.next();
        let pay_b64 = segs.next().ok_or(DenialCode::ManifestPopFailed)?;
        let pay_bytes = URL_SAFE_NO_PAD
            .decode(pay_b64.as_bytes())
            .map_err(|_| DenialCode::ManifestPopFailed)?;
        let unverified = serde_json::from_slice::<UnverifiedLineageHeader>(&pay_bytes)
            .map_err(|_| DenialCode::ManifestPopFailed)?;
        let issuer_charter = self
            .validated_manifest
            .manifest
            .agents
            .get(&unverified.issuer_agent_id)
            .ok_or(DenialCode::ManifestPopFailed)?;

        let (verified_lineage, lin_key) = verify_jws_jcs::<LineageClaims>(
            lineage_jws,
            JWS_TYP_LINEAGE,
            &issuer_charter.identities,
            DenialCode::ManifestPopFailed,
        )
        .map_err(|e| e.code)?;
        let lineage = verified_lineage.claims;
        if now_utc > lin_key.not_after {
            return Err(DenialCode::ManifestPopFailed);
        }
        let session_ok = match expected_session_id {
            Some(expected_sid) => lineage.session_id == expected_sid,
            None => !lineage.session_id.is_empty(),
        };
        if lineage.schema_version != "2.0"
            || !session_ok
            || lineage.parent_entry_id.is_empty()
            || lineage.subject_agent_id != snapshot.local_agent_id
        {
            return Err(DenialCode::ManifestPopFailed);
        }
        if lineage.effective_limits.manifest_digest != self.validated_manifest.manifest_digest {
            return Err(DenialCode::BundleRollbackDetected);
        }
        if now_utc > lineage.exp.saturating_add(CLOCK_SKEW_SECONDS) {
            return Err(DenialCode::ManifestExpired);
        }
        if lineage.iat > now_utc.saturating_add(CLOCK_SKEW_SECONDS) {
            return Err(DenialCode::ManifestPopFailed);
        }

        let pop_jws = proofs
            .pop_jws
            .as_deref()
            .ok_or(DenialCode::ManifestPopFailed)?;
        let (verified_pop, pop_key) = verify_jws_jcs::<PopClaims>(
            pop_jws,
            JWS_TYP_POP,
            &issuer_charter.identities,
            DenialCode::ManifestPopFailed,
        )
        .map_err(|e| e.code)?;
        let pop = verified_pop.claims;
        let pop_skew = match verifier_mode {
            StoreMode::StatelessVerifier => STATELESS_CLOCK_SKEW_SECONDS,
            StoreMode::Durable => CLOCK_SKEW_SECONDS,
        };
        if now_utc > pop_key.not_after
            || pop.schema_version != "2.0"
            || pop.agent_id != lineage.issuer_agent_id
            || pop.aud != target_aud
            || pop.manifest_digest != self.validated_manifest.manifest_digest
            || pop.request_sha256 != expected_pop_sha256
            || pop.exp < pop.iat
            || pop.iat > now_utc.saturating_add(pop_skew)
            || now_utc > pop.exp.saturating_add(pop_skew)
        {
            return Err(DenialCode::ManifestPopFailed);
        }
        if verifier_mode == StoreMode::StatelessVerifier
            && pop.exp.saturating_sub(pop.iat) > MAX_STATELESS_POP_TTL_SECONDS
        {
            return Err(DenialCode::ManifestPopFailed);
        }

        if lineage.revocation_epoch < proofs.max_revocation_epoch
            || self.revocation_epoch < proofs.max_revocation_epoch
            || lineage.bundle_epoch.saturating_add(1) < proofs.max_bundle_epoch
            || self.bundle_epoch.saturating_add(1) < proofs.max_bundle_epoch
        {
            return Err(DenialCode::BundleRollbackDetected);
        }

        Ok((lineage, pop))
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_tool_call_core(
        &self,
        agent_id: &str,
        tool_id: &str,
        tool_spec: &crate::types::ToolSpec,
        args_json: &serde_json::Value,
        effective_limits: &crate::types::EffectiveLimits,
        snapshot: &SessionSnapshot,
        coi_locks: &BTreeMap<String, String>,
        scope_taints: &BTreeSet<String>,
        is_enforce: bool,
        has_valid_approval: bool,
    ) -> Result<ToolCallCoreOutput, DenialCode> {
        let mut precall_error: Option<DenialCode> = None;
        let (resolved_zone, worst_zones): (Option<String>, Vec<String>) = match &tool_spec.zone_mode
        {
            ZoneMode::None => (None, Vec::new()),
            ZoneMode::Static { zone } => (Some(zone.clone()), vec![zone.clone()]),
            ZoneMode::TwoPhase {
                request_arg_pointer,
                require_precall_scope,
                zone_map,
                ..
            } => match extract_precall_zone(request_arg_pointer, args_json, zone_map) {
                Ok(Some(z)) => (Some(z.clone()), vec![z]),
                Ok(None) => {
                    if *require_precall_scope {
                        precall_error = Some(DenialCode::ManifestCeilingExceeded);
                        (None, Vec::new())
                    } else {
                        let all: BTreeSet<String> = zone_map.values().cloned().collect();
                        (None, all.into_iter().collect())
                    }
                }
                Err(err) => {
                    precall_error = Some(err.code);
                    (None, Vec::new())
                }
            },
        };

        let bounds = resolve_bounds(&self.validated_manifest.manifest, effective_limits)
            .map_err(|_| DenialCode::ManifestCeilingExceeded)?;

        let eval_result: Result<Vec<String>, (DenialCode, Vec<String>)> = if is_enforce
            && has_conflicting_observed_zones(
                &snapshot.observed_zones,
                &self.validated_manifest.zone_to_coi,
            ) {
            let final_code = if has_valid_approval {
                DenialCode::ApprovalCannotOverrideInvariant
            } else {
                DenialCode::SessionLocked
            };
            Err((
                final_code,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
            ))
        } else if let Some(code) = precall_error {
            let final_code = if has_valid_approval {
                DenialCode::ApprovalCannotOverrideInvariant
            } else {
                code
            };
            Err((final_code, vec![format!("kest:invariant:{code}")]))
        } else {
            match check_tool_invariants(&ToolInvariantInput {
                session_is_locked: snapshot.is_locked,
                observed_zones: &snapshot.observed_zones,
                coi_locks,
                zone_to_coi: &self.validated_manifest.zone_to_coi,
                effective_limits,
                allowed_tools: &bounds.allowed_tools,
                allowed_zones: &bounds.allowed_zones,
                allowed_egress_classes: &bounds.allowed_egress_classes,
                allowed_mutation_classes: &bounds.allowed_mutation_classes,
                tool_id,
                egress_class: &tool_spec.egress_class,
                mutation_class: &tool_spec.mutation_class,
                resolved_zone: resolved_zone.as_deref(),
                scope_taints,
                is_enforce_mode: is_enforce,
                has_valid_approval,
            }) {
                Ok(()) => self.authorize_tool_cedar(&ToolCedarAuthInput {
                    agent_id,
                    tool_id,
                    egress_class: &tool_spec.egress_class,
                    mutation_class: &tool_spec.mutation_class,
                    zone_id: resolved_zone.as_deref(),
                    is_locked: snapshot.is_locked,
                    taints: scope_taints,
                    has_valid_approval,
                }),
                Err(e) => Err(e),
            }
        };

        let payload_obj = json!({
            "tool_id": tool_id,
            "args": args_json,
        });
        let payload_sha256 = canonicalize_value(&payload_obj)
            .map(|b| sha256_hex(&b))
            .unwrap_or_else(|_| sha256_hex(b"{}"));

        let max_response_bytes = self
            .validated_manifest
            .tool_max_response_bytes
            .get(tool_id)
            .copied()
            .unwrap_or(crate::types::DEFAULT_MAX_RESPONSE_BYTES);

        Ok(ToolCallCoreOutput {
            resolved_zone,
            worst_zones,
            eval_result,
            payload_sha256,
            max_response_bytes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_tool_call(
        &self,
        now_utc: i64,
        snapshot: &SessionSnapshot,
        entry_id: &str,
        scope_id: &str,
        tool_id: &str,
        args_json: &serde_json::Value,
        normalized_request_sha256: Option<&str>,
        proofs: &RawProofs,
    ) -> KernelEffect {
        let Some(scope_rec) = snapshot.scope_limits.get(scope_id) else {
            return deny_effect(
                DenialCode::ManifestCeilingExceeded,
                vec![format!(
                    "kest:invariant:{}",
                    DenialCode::ManifestCeilingExceeded
                )],
                false,
            );
        };
        if let Some(expired_eff) = check_shadow_expiry(
            &self.validated_manifest.manifest,
            scope_rec,
            snapshot,
            &self.validated_manifest.zone_to_coi,
            now_utc,
        ) {
            return expired_eff;
        }
        let is_enforce = scope_rec.effective_limits.enforcement_mode == EnforcementMode::Enforce;

        // Preserve SESSION_LOCKED dominance when no approval is supplied;
        // when approval_jws is present, look up tool_spec before checking/burning approval_jti.
        if snapshot.is_locked && proofs.approval_jws.is_none() {
            return deny_effect(
                DenialCode::SessionLocked,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
            );
        }

        let Some(tool_spec) = self.validated_manifest.manifest.tool_registry.get(tool_id) else {
            return deny_effect(DenialCode::ToolUnclassified, vec![], snapshot.is_locked);
        };
        let remote_aud = tool_spec
            .remote_aud
            .as_deref()
            .filter(|&aud| aud != snapshot.local_agent_id);

        if proofs.approval_jws.is_some()
            && let Some(aud) = remote_aud
            && self.agent_store_mode(aud) == Ok(StoreMode::StatelessVerifier)
        {
            return deny_effect(
                DenialCode::StatelessStoreRequired,
                vec![],
                snapshot.is_locked,
            );
        }

        let mut verified_approval: Option<(String, i64)> = None;
        if let Some(appr_jws) = &proofs.approval_jws {
            match self.verify_approval_claims(
                now_utc,
                appr_jws,
                &snapshot.session_id,
                &scope_rec.agent_id,
                remote_aud,
                tool_id,
                args_json,
                proofs.approval_jti_consumed,
            ) {
                Ok(v) => verified_approval = Some(v),
                Err(code) => return deny_effect(code, vec![], snapshot.is_locked),
            }
        }

        if snapshot.is_locked {
            if verified_approval.is_some() {
                return deny_effect(
                    DenialCode::ApprovalCannotOverrideInvariant,
                    vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                    true,
                );
            }
            return deny_effect(
                DenialCode::SessionLocked,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
            );
        }

        let has_valid_approval = verified_approval.is_some();
        let scope_taints = collect_lineage_scope_taints(snapshot, scope_id);
        let core = match self.eval_tool_call_core(
            &scope_rec.agent_id,
            tool_id,
            tool_spec,
            args_json,
            &scope_rec.effective_limits,
            snapshot,
            &snapshot.coi_locks,
            &scope_taints,
            is_enforce,
            has_valid_approval,
        ) {
            Ok(c) => c,
            Err(code) => {
                return deny_effect(code, vec![format!("kest:invariant:{code}")], false);
            }
        };

        let mut added_scope_taints = BTreeMap::new();
        if !tool_spec.adds_taints.is_empty() {
            added_scope_taints.insert(scope_id.to_string(), tool_spec.adds_taints.clone());
        }
        let mut added_observed_zones = Vec::new();
        let mut added_coi_locks = BTreeMap::new();
        if let Some(ref z) = core.resolved_zone {
            added_observed_zones.push(z.clone());
            if is_enforce
                && let Some(grp) = self.validated_manifest.zone_to_coi.get(z)
                && !snapshot.coi_locks.contains_key(grp)
            {
                added_coi_locks.insert(grp.clone(), z.clone());
            }
        }

        let make_permit = || ExecutionPermitSpec {
            permit_id: entry_id.to_string(),
            session_id: snapshot.session_id.clone(),
            scope_id: scope_id.to_string(),
            tool_id: tool_id.to_string(),
            bound_request_sha256: normalized_request_sha256.unwrap_or("").to_string(),
            allow_private_egress: tool_spec.allow_private_egress,
            max_response_bytes: core.max_response_bytes,
            expires_at_utc: now_utc.saturating_add(CLOCK_SKEW_SECONDS),
            remote_aud: remote_aud.map(str::to_string),
        };

        let make_intent = || IntentDraft {
            entry_id: entry_id.to_string(),
            scope_id: scope_id.to_string(),
            tool_id: tool_id.to_string(),
            zone_id: core.resolved_zone.clone(),
            payload_sha256: core.payload_sha256.clone(),
            worst_taints: tool_spec.adds_taints.clone(),
            worst_zones: core.worst_zones.clone(),
        };

        match core.eval_result {
            Ok(rule_ids) => KernelEffect {
                decision: KernelDecision::Allow,
                denial_code: None,
                matched_cedar_rule_ids: rule_ids,
                intent_draft: Some(make_intent()),
                permit_spec: Some(make_permit()),
                lineage_claims_out_json: None,
                receipt_claims_out_json: None,
                witnessed_peer: None,
                state_mutations: StateMutations {
                    added_scope_taints,
                    added_coi_locks,
                    added_observed_zones,
                    ..Default::default()
                },
                consumed_pop_jti: None,
                consumed_approval_jti: verified_approval,
            },
            Err((code, rule_ids)) => {
                if !is_enforce {
                    KernelEffect {
                        decision: KernelDecision::ShadowAllow,
                        denial_code: Some(code),
                        matched_cedar_rule_ids: rule_ids,
                        intent_draft: Some(make_intent()),
                        permit_spec: Some(make_permit()),
                        lineage_claims_out_json: None,
                        receipt_claims_out_json: None,
                        witnessed_peer: None,
                        state_mutations: StateMutations {
                            added_scope_taints,
                            added_observed_zones,
                            ..Default::default()
                        },
                        consumed_pop_jti: None,
                        consumed_approval_jti: verified_approval,
                    }
                } else {
                    let should_lock = code == DenialCode::SessionLocked
                        || rule_ids
                            .iter()
                            .any(|r| r == "kest:invariant:SESSION_LOCKED");
                    deny_effect(code, rule_ids, should_lock)
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_mcp_call(
        &self,
        now_utc: i64,
        snapshot: &SessionSnapshot,
        entry_id: &str,
        _scope_id: &str,
        server_session_id: &str,
        target_aud: &str,
        expected_pop_sha256: &str,
        lineage_jws: &str,
        tool_id: &str,
        args_json: &serde_json::Value,
        normalized_request_sha256: Option<&str>,
        local_charter_limits: &crate::types::EffectiveLimits,
        verifier_mode: StoreMode,
        proofs: &RawProofs,
    ) -> KernelEffect {
        // Pre-auth verification: failures return unsigned Deny (receipt_claims_out_json: None).
        if target_aud != snapshot.local_agent_id {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        }
        let (lineage, pop) = match self.verify_inbound_lineage_and_pop(
            now_utc,
            snapshot,
            target_aud,
            expected_pop_sha256,
            lineage_jws,
            proofs,
            verifier_mode,
            None,
        ) {
            Ok(v) => v,
            Err(code) => return deny_effect(code, vec![], false),
        };
        let expected_server_sid = format!(
            "mcp:{}:{}:{}",
            lineage.issuer_agent_id.len(),
            lineage.issuer_agent_id,
            lineage.session_id
        );
        if server_session_id != expected_server_sid
            || (verifier_mode == StoreMode::Durable && snapshot.session_id != server_session_id)
        {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        }

        // From here on, PoP is verified: all denials are post-auth and carry ReceiptClaims JSON.
        let server_kid = self.default_agent_kid(&snapshot.local_agent_id);
        let canonical_denial_sha = sha256_hex(CANONICAL_MCP_DENIAL_RESULT_JSON.as_bytes());
        let consumed_pop = match verifier_mode {
            StoreMode::Durable => Some((pop.jti.clone(), pop.exp.saturating_add(CLOCK_SKEW_SECONDS))),
            StoreMode::StatelessVerifier => None,
        };
        let default_mode = snapshot
            .scope_limits
            .get("root")
            .map(|r| r.effective_limits.enforcement_mode)
            .unwrap_or(EnforcementMode::Enforce)
            .meet(local_charter_limits.enforcement_mode);

        let post_auth_deny = |code: DenialCode,
                              rule_ids: Vec<String>,
                              lock_session: bool,
                              mode: EnforcementMode,
                              pop_to_consume: Option<(String, i64)>|
         -> KernelEffect {
            let receipt_json = self.build_post_auth_receipt_json(PostAuthReceiptInput {
                kid: server_kid.clone(),
                issuer_agent_id: &snapshot.local_agent_id,
                caller_agent_id: &pop.agent_id,
                session_id: &lineage.session_id,
                scope_id: &lineage.scope_id,
                tool_id,
                pop_jti: &pop.jti,
                request_sha256: expected_pop_sha256,
                response_sha256: canonical_denial_sha.clone(),
                enforcement_mode: mode,
                verifier_mode,
                decision: KernelDecision::Deny,
                denial_code: Some(code),
                added_taints: Vec::new(),
                observed_zones: Vec::new(),
                session_locked: lock_session,
                now_utc,
            });
            KernelEffect {
                decision: KernelDecision::Deny,
                denial_code: Some(code),
                matched_cedar_rule_ids: rule_ids,
                intent_draft: None,
                permit_spec: None,
                lineage_claims_out_json: None,
                receipt_claims_out_json: receipt_json,
                witnessed_peer: None,
                state_mutations: StateMutations {
                    lock_session,
                    ..Default::default()
                },
                consumed_pop_jti: pop_to_consume,
                consumed_approval_jti: None,
            }
        };

        if verifier_mode == StoreMode::Durable && proofs.pop_jti_consumed {
            return post_auth_deny(
                DenialCode::TokenRollbackDetected,
                vec![],
                snapshot.is_locked,
                default_mode,
                None,
            );
        }

        if verifier_mode == StoreMode::StatelessVerifier && proofs.approval_jws.is_some() {
            return post_auth_deny(
                DenialCode::StatelessStoreRequired,
                vec![],
                false,
                default_mode,
                None,
            );
        }

        let mut merged_limits = match recompute_effective_limits_from_chain(
            &self.validated_manifest.manifest,
            &lineage.issuer_agent_id,
            &lineage.effective_limits,
            local_charter_limits,
        ) {
            Ok(lim) => lim,
            Err(e) => {
                return post_auth_deny(
                    e.code,
                    vec![],
                    snapshot.is_locked,
                    default_mode,
                    consumed_pop,
                );
            }
        };
        if verifier_mode == StoreMode::Durable
            && let Some(existing_root) = snapshot.scope_limits.get("root")
        {
            merged_limits.enforcement_mode = merged_limits
                .enforcement_mode
                .meet(existing_root.effective_limits.enforcement_mode);
        }
        let is_enforce = merged_limits.enforcement_mode == EnforcementMode::Enforce;

        if let Some(expired_eff) = check_shadow_expiry_for_limits(
            &self.validated_manifest.manifest,
            &merged_limits,
            snapshot,
            &self.validated_manifest.zone_to_coi,
            now_utc,
        ) {
            return post_auth_deny(
                expired_eff
                    .denial_code
                    .unwrap_or(DenialCode::ShadowWindowExpired),
                expired_eff.matched_cedar_rule_ids,
                expired_eff.state_mutations.lock_session,
                merged_limits.enforcement_mode,
                consumed_pop,
            );
        }

        let Some(tool_spec) = self.validated_manifest.manifest.tool_registry.get(tool_id) else {
            return post_auth_deny(
                DenialCode::ToolUnclassified,
                vec![],
                snapshot.is_locked,
                merged_limits.enforcement_mode,
                consumed_pop,
            );
        };

        let mut verified_approval: Option<(String, i64)> = None;
        if let Some(appr_jws) = &proofs.approval_jws {
            match self.verify_approval_claims(
                now_utc,
                appr_jws,
                &lineage.session_id,
                &pop.agent_id,
                Some(target_aud),
                tool_id,
                args_json,
                proofs.approval_jti_consumed,
            ) {
                Ok(v) => verified_approval = Some(v),
                Err(code) => {
                    return post_auth_deny(
                        code,
                        vec![],
                        snapshot.is_locked,
                        merged_limits.enforcement_mode,
                        consumed_pop,
                    );
                }
            }
        }

        if snapshot.is_locked {
            let code = if verified_approval.is_some() {
                DenialCode::ApprovalCannotOverrideInvariant
            } else {
                DenialCode::SessionLocked
            };
            return post_auth_deny(
                code,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
                merged_limits.enforcement_mode,
                consumed_pop,
            );
        }

        // Verify caller COI locks compatibility against server coi_locks and observed_zones.
        let mut incoming_coi_locks = BTreeMap::new();
        for (grp, zone) in &lineage.coi_locks {
            if self.validated_manifest.zone_to_coi.get(zone) != Some(grp) {
                return post_auth_deny(
                    DenialCode::ManifestCeilingExceeded,
                    vec![],
                    false,
                    merged_limits.enforcement_mode,
                    consumed_pop,
                );
            }
            let conflicts_lock = snapshot
                .coi_locks
                .get(grp)
                .is_some_and(|existing| existing != zone);
            let conflicts_observed = snapshot
                .observed_zones
                .iter()
                .any(|oz| self.validated_manifest.zone_to_coi.get(oz) == Some(grp) && oz != zone);
            if conflicts_lock || conflicts_observed {
                return post_auth_deny(
                    DenialCode::ChineseWallConflict,
                    vec![format!(
                        "kest:invariant:{}",
                        DenialCode::ChineseWallConflict
                    )],
                    false,
                    merged_limits.enforcement_mode,
                    consumed_pop,
                );
            }
            if !snapshot.coi_locks.contains_key(grp) {
                incoming_coi_locks.insert(grp.clone(), zone.clone());
            }
        }

        let mut effective_coi_locks = snapshot.coi_locks.clone();
        for (grp, zone) in &incoming_coi_locks {
            effective_coi_locks.insert(grp.clone(), zone.clone());
        }

        let mut effective_taints = match verifier_mode {
            StoreMode::Durable => collect_lineage_scope_taints(snapshot, "root"),
            StoreMode::StatelessVerifier => BTreeSet::new(),
        };
        for t in &lineage.taints {
            effective_taints.insert(t.clone());
        }

        let has_valid_approval = verified_approval.is_some();
        let core = match self.eval_tool_call_core(
            &snapshot.local_agent_id,
            tool_id,
            tool_spec,
            args_json,
            &merged_limits,
            snapshot,
            &effective_coi_locks,
            &effective_taints,
            is_enforce,
            has_valid_approval,
        ) {
            Ok(c) => c,
            Err(code) => {
                return post_auth_deny(
                    code,
                    vec![format!("kest:invariant:{code}")],
                    false,
                    merged_limits.enforcement_mode,
                    consumed_pop,
                );
            }
        };

        let mut added_scope_taints = BTreeMap::new();
        let mut new_scope_limits = BTreeMap::new();
        if verifier_mode == StoreMode::Durable {
            let mut root_taints_vec = lineage.taints.clone();
            root_taints_vec.extend(tool_spec.adds_taints.iter().cloned());
            let root_taints_vec = sort_dedup_vec(root_taints_vec);
            if !root_taints_vec.is_empty() {
                added_scope_taints.insert("root".to_string(), root_taints_vec);
            }
            new_scope_limits.insert(
                "root".to_string(),
                ScopeLimitRecord {
                    agent_id: snapshot.local_agent_id.clone(),
                    remaining_depth: merged_limits.remaining_depth,
                    effective_limits: merged_limits.clone(),
                },
            );
        }

        let mut added_observed_zones = Vec::new();
        let mut added_coi_locks = incoming_coi_locks;
        if let Some(ref z) = core.resolved_zone {
            added_observed_zones.push(z.clone());
            if is_enforce
                && let Some(grp) = self.validated_manifest.zone_to_coi.get(z)
                && !snapshot.coi_locks.contains_key(grp)
                && !added_coi_locks.contains_key(grp)
            {
                added_coi_locks.insert(grp.clone(), z.clone());
            }
        }

        let permit_scope_id = match verifier_mode {
            StoreMode::Durable => "root".to_string(),
            StoreMode::StatelessVerifier => lineage.scope_id.clone(),
        };
        let make_permit = || ExecutionPermitSpec {
            permit_id: entry_id.to_string(),
            session_id: match verifier_mode {
                StoreMode::Durable => snapshot.session_id.clone(),
                StoreMode::StatelessVerifier => server_session_id.to_string(),
            },
            scope_id: permit_scope_id.clone(),
            tool_id: tool_id.to_string(),
            bound_request_sha256: normalized_request_sha256
                .unwrap_or(expected_pop_sha256)
                .to_string(),
            allow_private_egress: tool_spec.allow_private_egress,
            max_response_bytes: core.max_response_bytes,
            expires_at_utc: now_utc.saturating_add(CLOCK_SKEW_SECONDS),
            remote_aud: None,
        };
        let make_intent = || match verifier_mode {
            StoreMode::Durable => Some(IntentDraft {
                entry_id: entry_id.to_string(),
                scope_id: "root".to_string(),
                tool_id: tool_id.to_string(),
                zone_id: core.resolved_zone.clone(),
                payload_sha256: core.payload_sha256.clone(),
                worst_taints: tool_spec.adds_taints.clone(),
                worst_zones: core.worst_zones.clone(),
            }),
            StoreMode::StatelessVerifier => None,
        };

        let receipt_taints = tool_spec.adds_taints.clone();
        let receipt_zones = added_observed_zones.clone();

        match core.eval_result {
            Ok(rule_ids) => {
                let receipt_json = self.build_post_auth_receipt_json(PostAuthReceiptInput {
                    kid: server_kid,
                    issuer_agent_id: &snapshot.local_agent_id,
                    caller_agent_id: &pop.agent_id,
                    session_id: &lineage.session_id,
                    scope_id: &lineage.scope_id,
                    tool_id,
                    pop_jti: &pop.jti,
                    request_sha256: expected_pop_sha256,
                    response_sha256: String::new(),
                    enforcement_mode: merged_limits.enforcement_mode,
                    verifier_mode,
                    decision: KernelDecision::Allow,
                    denial_code: None,
                    added_taints: receipt_taints,
                    observed_zones: receipt_zones,
                    session_locked: false,
                    now_utc,
                });
                KernelEffect {
                    decision: KernelDecision::Allow,
                    denial_code: None,
                    matched_cedar_rule_ids: rule_ids,
                    intent_draft: make_intent(),
                    permit_spec: Some(make_permit()),
                    lineage_claims_out_json: None,
                    receipt_claims_out_json: receipt_json,
                    witnessed_peer: None,
                    state_mutations: StateMutations {
                        added_scope_taints,
                        new_scope_limits,
                        added_coi_locks,
                        added_observed_zones,
                        ..Default::default()
                    },
                    consumed_pop_jti: consumed_pop,
                    consumed_approval_jti: verified_approval,
                }
            }
            Err((code, rule_ids)) => {
                if !is_enforce {
                    let receipt_json = self.build_post_auth_receipt_json(PostAuthReceiptInput {
                        kid: server_kid,
                        issuer_agent_id: &snapshot.local_agent_id,
                        caller_agent_id: &pop.agent_id,
                        session_id: &lineage.session_id,
                        scope_id: &lineage.scope_id,
                        tool_id,
                        pop_jti: &pop.jti,
                        request_sha256: expected_pop_sha256,
                        response_sha256: String::new(),
                        enforcement_mode: merged_limits.enforcement_mode,
                        verifier_mode,
                        decision: KernelDecision::ShadowAllow,
                        denial_code: Some(code),
                        added_taints: receipt_taints,
                        observed_zones: receipt_zones,
                        session_locked: false,
                        now_utc,
                    });
                    KernelEffect {
                        decision: KernelDecision::ShadowAllow,
                        denial_code: Some(code),
                        matched_cedar_rule_ids: rule_ids,
                        intent_draft: make_intent(),
                        permit_spec: Some(make_permit()),
                        lineage_claims_out_json: None,
                        receipt_claims_out_json: receipt_json,
                        witnessed_peer: None,
                        state_mutations: StateMutations {
                            added_scope_taints,
                            new_scope_limits,
                            added_observed_zones,
                            ..Default::default()
                        },
                        consumed_pop_jti: consumed_pop,
                        consumed_approval_jti: verified_approval,
                    }
                } else {
                    let should_lock = code == DenialCode::SessionLocked
                        || rule_ids
                            .iter()
                            .any(|r| r == "kest:invariant:SESSION_LOCKED");
                    post_auth_deny(
                        code,
                        rule_ids,
                        should_lock,
                        merged_limits.enforcement_mode,
                        consumed_pop,
                    )
                }
            }
        }
    }

    fn worst_case_receipt_fail_effect(
        &self,
        tool_spec: &crate::types::ToolSpec,
        scope_id: &str,
        pre_scoped_zone: Option<&str>,
        denial_code: DenialCode,
        snapshot: &SessionSnapshot,
        is_enforce: bool,
    ) -> KernelEffect {
        let mut added_scope_taints = BTreeMap::new();
        if !tool_spec.adds_taints.is_empty() {
            added_scope_taints.insert(scope_id.to_string(), tool_spec.adds_taints.clone());
        }
        let added_observed_zones: Vec<String> = match &tool_spec.zone_mode {
            ZoneMode::None => Vec::new(),
            ZoneMode::Static { zone } => vec![zone.clone()],
            ZoneMode::TwoPhase { zone_map, .. } => {
                if let Some(pre) = pre_scoped_zone {
                    vec![pre.to_string()]
                } else {
                    let all: BTreeSet<String> = zone_map.values().cloned().collect();
                    all.into_iter().collect()
                }
            }
        };

        let mut combined_observed = snapshot.observed_zones.clone();
        combined_observed.extend(added_observed_zones.iter().cloned());
        let lock_from_obs = has_conflicting_observed_zones(
            &combined_observed,
            &self.validated_manifest.zone_to_coi,
        );
        let lock_from_existing = added_observed_zones.iter().any(|z| {
            self.validated_manifest
                .zone_to_coi
                .get(z)
                .and_then(|grp| snapshot.coi_locks.get(grp))
                .is_some_and(|locked| locked != z)
        });
        let lock_session = snapshot.is_locked || lock_from_obs || lock_from_existing;
        let added_coi_locks = if is_enforce && !lock_session {
            derive_added_coi_locks(
                &added_observed_zones,
                &snapshot.coi_locks,
                &self.validated_manifest.zone_to_coi,
            )
        } else {
            BTreeMap::new()
        };

        KernelEffect {
            decision: KernelDecision::Deny,
            denial_code: Some(denial_code),
            matched_cedar_rule_ids: vec![format!("kest:invariant:{}", denial_code.as_str())],
            intent_draft: None,
            permit_spec: None,
            lineage_claims_out_json: None,
            receipt_claims_out_json: None,
            witnessed_peer: None,
            state_mutations: StateMutations {
                added_scope_taints,
                added_coi_locks,
                added_observed_zones,
                lock_session,
                ..Default::default()
            },
            consumed_pop_jti: None,
            consumed_approval_jti: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_tool_response_inspect(
        &self,
        now_utc: i64,
        snapshot: &SessionSnapshot,
        scope_id: &str,
        tool_id: &str,
        pre_scoped_zone: Option<&str>,
        response_bytes: &[u8],
        kest_receipt_jws: Option<&str>,
        expected_remote_aud: Option<&str>,
        expected_pop_jti: Option<&str>,
        expected_request_sha256: Option<&str>,
    ) -> KernelEffect {
        let Some(scope_rec) = snapshot.scope_limits.get(scope_id) else {
            return deny_effect(DenialCode::ManifestCeilingExceeded, vec![], false);
        };
        if let Some(expired_eff) = check_shadow_expiry(
            &self.validated_manifest.manifest,
            scope_rec,
            snapshot,
            &self.validated_manifest.zone_to_coi,
            now_utc,
        ) {
            return expired_eff;
        }
        if snapshot.is_locked {
            return deny_effect(
                DenialCode::SessionLocked,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
            );
        }
        let is_enforce = scope_rec.effective_limits.enforcement_mode == EnforcementMode::Enforce;
        if is_enforce
            && has_conflicting_observed_zones(
                &snapshot.observed_zones,
                &self.validated_manifest.zone_to_coi,
            )
        {
            return deny_effect(
                DenialCode::SessionLocked,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
            );
        }
        let Some(tool_spec) = self.validated_manifest.manifest.tool_registry.get(tool_id) else {
            return deny_effect(DenialCode::ToolUnclassified, vec![], false);
        };

        let max_bytes = self
            .validated_manifest
            .tool_max_response_bytes
            .get(tool_id)
            .copied()
            .unwrap_or(crate::types::DEFAULT_MAX_RESPONSE_BYTES);

        let remote_aud = tool_spec
            .remote_aud
            .as_deref()
            .filter(|&aud| aud != snapshot.local_agent_id);

        if let Some(expected_aud) = remote_aud {
            let fail = |code: DenialCode| {
                self.worst_case_receipt_fail_effect(
                    tool_spec,
                    scope_id,
                    pre_scoped_zone,
                    code,
                    snapshot,
                    is_enforce,
                )
            };
            if expected_remote_aud.is_some_and(|passed| passed != expected_aud) {
                return fail(DenialCode::ReceiptVerificationFailed);
            }
            let Some(receipt_jws) = kest_receipt_jws else {
                return fail(DenialCode::ReceiptMissing);
            };
            if receipt_jws.len() > MAX_RECEIPT_JWS_BYTES {
                return fail(DenialCode::ReceiptVerificationFailed);
            }
            let Some(remote_charter) = self.validated_manifest.manifest.agents.get(expected_aud)
            else {
                return fail(DenialCode::ReceiptVerificationFailed);
            };
            let Ok((verified, key)) = verify_jws_jcs::<ReceiptClaims>(
                receipt_jws,
                JWS_TYP_RECEIPT,
                &remote_charter.identities,
                DenialCode::ReceiptVerificationFailed,
            ) else {
                return fail(DenialCode::ReceiptVerificationFailed);
            };
            let claims = verified.claims;
            if claims.schema_version != "2.3"
                || claims.kid != verified.kid
                || claims.issuer_agent_id != expected_aud
                || claims.exp < claims.iat
                || claims.iat > key.not_after
                || now_utc > key.not_after
                || claims.iat > now_utc.saturating_add(CLOCK_SKEW_SECONDS)
                || now_utc > claims.exp.saturating_add(CLOCK_SKEW_SECONDS)
            {
                return fail(DenialCode::ReceiptVerificationFailed);
            }
            if claims.caller_agent_id != snapshot.local_agent_id
                || claims.session_id != snapshot.session_id
                || claims.scope_id != scope_id
                || claims.tool_id != tool_id
                || expected_pop_jti.is_none_or(|j| claims.pop_jti != j)
                || expected_request_sha256.is_none_or(|r| claims.request_sha256 != r)
            {
                return fail(DenialCode::ReceiptVerificationFailed);
            }
            let Ok(response_str) = std::str::from_utf8(response_bytes) else {
                return fail(DenialCode::ReceiptVerificationFailed);
            };
            let Ok((computed_resp_sha, canonical_len)) = compute_mcp_response_sha256(response_str)
            else {
                return fail(DenialCode::ReceiptVerificationFailed);
            };
            if claims.response_sha256 != computed_resp_sha {
                return fail(DenialCode::ReceiptVerificationFailed);
            }
            if claims.revocation_epoch < self.revocation_epoch {
                return fail(DenialCode::ReceiptVerificationFailed);
            }
            if claims.decision != KernelDecision::Deny
                && claims.manifest_digest != snapshot.pinned_manifest_digest
            {
                return fail(DenialCode::ReceiptVerificationFailed);
            }
            if is_enforce && claims.enforcement_mode == EnforcementMode::Shadow {
                return fail(DenialCode::ReceiptVerificationFailed);
            }
            let required_store_mode = remote_charter.store_mode.unwrap_or(StoreMode::Durable);
            if required_store_mode == StoreMode::Durable
                && (claims.verifier_mode != StoreMode::Durable || claims.witnessed_peer.is_none())
            {
                return fail(DenialCode::ReceiptVerificationFailed);
            }
            if claims.zones_truncated
                && (claims.decision != KernelDecision::Deny || !claims.session_locked)
            {
                return fail(DenialCode::ReceiptVerificationFailed);
            }

            if claims.decision == KernelDecision::Deny {
                let mut combined_obs = snapshot.observed_zones.clone();
                combined_obs.extend(claims.observed_zones.iter().cloned());
                let conflict = has_conflicting_observed_zones(
                    &combined_obs,
                    &self.validated_manifest.zone_to_coi,
                );
                let lock_session = claims.session_locked || conflict;
                let added_coi_locks = if is_enforce && !lock_session {
                    derive_added_coi_locks(
                        &claims.observed_zones,
                        &snapshot.coi_locks,
                        &self.validated_manifest.zone_to_coi,
                    )
                } else {
                    BTreeMap::new()
                };
                let deny_code = claims.denial_code.unwrap_or(DenialCode::CedarDefaultDeny);
                return KernelEffect {
                    decision: KernelDecision::Deny,
                    denial_code: Some(deny_code),
                    matched_cedar_rule_ids: vec![format!("kest:invariant:{}", deny_code.as_str())],
                    intent_draft: None,
                    permit_spec: None,
                    lineage_claims_out_json: None,
                    receipt_claims_out_json: None,
                    witnessed_peer: claims.witnessed_peer,
                    state_mutations: StateMutations {
                        added_coi_locks,
                        added_observed_zones: claims.observed_zones,
                        lock_session,
                        ..Default::default()
                    },
                    consumed_pop_jti: None,
                    consumed_approval_jti: None,
                };
            }

            if canonical_len > max_bytes {
                return KernelEffect {
                    decision: KernelDecision::Deny,
                    denial_code: Some(DenialCode::ResponseSizeExceeded),
                    matched_cedar_rule_ids: vec![format!(
                        "kest:invariant:{}",
                        DenialCode::ResponseSizeExceeded
                    )],
                    intent_draft: None,
                    permit_spec: None,
                    lineage_claims_out_json: None,
                    receipt_claims_out_json: None,
                    witnessed_peer: claims.witnessed_peer,
                    state_mutations: StateMutations::default(),
                    consumed_pop_jti: None,
                    consumed_approval_jti: None,
                };
            }

            let mut merged_taints = claims.added_taints;
            merged_taints.extend(tool_spec.adds_taints.iter().cloned());
            let merged_taints = sort_dedup_vec(merged_taints);
            let mut added_scope_taints = BTreeMap::new();
            if !merged_taints.is_empty() {
                added_scope_taints.insert(scope_id.to_string(), merged_taints);
            }

            let heterogeneous = claims.observed_zones.len() > 1;
            let mismatches_prescope = pre_scoped_zone
                .is_some_and(|pre| claims.observed_zones.iter().any(|z| z.as_str() != pre));
            let coi_conflict = claims.observed_zones.iter().any(|z| {
                self.validated_manifest
                    .zone_to_coi
                    .get(z)
                    .and_then(|grp| snapshot.coi_locks.get(grp))
                    .is_some_and(|locked| locked != z)
            });
            let mut combined_obs = snapshot.observed_zones.clone();
            combined_obs.extend(claims.observed_zones.iter().cloned());
            let observed_conflict = has_conflicting_observed_zones(
                &combined_obs,
                &self.validated_manifest.zone_to_coi,
            );
            let has_zone_violation =
                heterogeneous || mismatches_prescope || coi_conflict || observed_conflict;

            if has_zone_violation || claims.session_locked {
                if is_enforce || claims.session_locked {
                    return KernelEffect {
                        decision: KernelDecision::Deny,
                        denial_code: Some(DenialCode::PostResponseZoneViolation),
                        matched_cedar_rule_ids: vec![format!(
                            "kest:invariant:{}",
                            DenialCode::PostResponseZoneViolation
                        )],
                        intent_draft: None,
                        permit_spec: None,
                        lineage_claims_out_json: None,
                        receipt_claims_out_json: None,
                        witnessed_peer: claims.witnessed_peer,
                        state_mutations: StateMutations {
                            added_observed_zones: claims.observed_zones,
                            lock_session: true,
                            ..Default::default()
                        },
                        consumed_pop_jti: None,
                        consumed_approval_jti: None,
                    };
                }
                return KernelEffect {
                    decision: KernelDecision::ShadowAllow,
                    denial_code: Some(DenialCode::PostResponseZoneViolation),
                    matched_cedar_rule_ids: vec![format!(
                        "kest:invariant:{}",
                        DenialCode::PostResponseZoneViolation
                    )],
                    intent_draft: None,
                    permit_spec: None,
                    lineage_claims_out_json: None,
                    receipt_claims_out_json: None,
                    witnessed_peer: claims.witnessed_peer,
                    state_mutations: StateMutations {
                        added_scope_taints,
                        added_observed_zones: claims.observed_zones,
                        lock_session: false,
                        ..Default::default()
                    },
                    consumed_pop_jti: None,
                    consumed_approval_jti: None,
                };
            }

            let added_coi_locks = if is_enforce {
                derive_added_coi_locks(
                    &claims.observed_zones,
                    &snapshot.coi_locks,
                    &self.validated_manifest.zone_to_coi,
                )
            } else {
                BTreeMap::new()
            };
            return KernelEffect {
                decision: claims.decision,
                denial_code: claims.denial_code,
                matched_cedar_rule_ids: vec![],
                intent_draft: None,
                permit_spec: None,
                lineage_claims_out_json: None,
                receipt_claims_out_json: None,
                witnessed_peer: claims.witnessed_peer,
                state_mutations: StateMutations {
                    added_scope_taints,
                    added_coi_locks,
                    added_observed_zones: claims.observed_zones,
                    lock_session: false,
                    ..Default::default()
                },
                consumed_pop_jti: None,
                consumed_approval_jti: None,
            };
        }

        match &tool_spec.zone_mode {
            ZoneMode::TwoPhase {
                pointer, zone_map, ..
            } => {
                match inspect_two_phase_response(
                    pointer,
                    zone_map,
                    &snapshot.coi_locks,
                    &snapshot.observed_zones,
                    &self.validated_manifest.zone_to_coi,
                    pre_scoped_zone,
                    max_bytes,
                    response_bytes,
                ) {
                    ResponseInspectResult::Clean {
                        observed_zones,
                        effective_zone,
                    } => {
                        let mut added_scope_taints = BTreeMap::new();
                        if !tool_spec.adds_taints.is_empty() {
                            added_scope_taints
                                .insert(scope_id.to_string(), tool_spec.adds_taints.clone());
                        }
                        let mut added_coi_locks = BTreeMap::new();
                        if is_enforce
                            && let Some(z) = effective_zone
                            && let Some(grp) = self.validated_manifest.zone_to_coi.get(&z)
                            && !snapshot.coi_locks.contains_key(grp)
                        {
                            added_coi_locks.insert(grp.clone(), z);
                        }
                        KernelEffect {
                            decision: KernelDecision::Allow,
                            denial_code: None,
                            matched_cedar_rule_ids: vec![],
                            intent_draft: None,
                            permit_spec: None,
                            lineage_claims_out_json: None,
                            receipt_claims_out_json: None,
                            witnessed_peer: None,
                            state_mutations: StateMutations {
                                added_scope_taints,
                                added_coi_locks,
                                added_observed_zones: observed_zones,
                                ..Default::default()
                            },
                            consumed_pop_jti: None,
                            consumed_approval_jti: None,
                        }
                    }
                    ResponseInspectResult::Conflict {
                        observed_zones,
                        denial_code,
                    } => {
                        // RESPONSE_SIZE_EXCEEDED and UNTAGGED_MULTITENANT_RESPONSE always fail closed in BOTH modes.
                        if denial_code == DenialCode::ResponseSizeExceeded
                            || denial_code == DenialCode::UntaggedMultitenantResponse
                        {
                            let lock = denial_code == DenialCode::UntaggedMultitenantResponse;
                            return KernelEffect {
                                decision: KernelDecision::Deny,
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
                                state_mutations: StateMutations {
                                    added_observed_zones: observed_zones,
                                    lock_session: lock,
                                    ..Default::default()
                                },
                                consumed_pop_jti: None,
                                consumed_approval_jti: None,
                            };
                        }

                        if !is_enforce {
                            let mut added_scope_taints = BTreeMap::new();
                            if !tool_spec.adds_taints.is_empty() {
                                added_scope_taints
                                    .insert(scope_id.to_string(), tool_spec.adds_taints.clone());
                            }
                            KernelEffect {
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
                                state_mutations: StateMutations {
                                    added_scope_taints,
                                    added_observed_zones: observed_zones,
                                    lock_session: false,
                                    ..Default::default()
                                },
                                consumed_pop_jti: None,
                                consumed_approval_jti: None,
                            }
                        } else {
                            KernelEffect {
                                decision: KernelDecision::Deny,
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
                                state_mutations: StateMutations {
                                    added_observed_zones: observed_zones,
                                    lock_session: true,
                                    ..Default::default()
                                },
                                consumed_pop_jti: None,
                                consumed_approval_jti: None,
                            }
                        }
                    }
                }
            }
            _ => {
                if response_bytes.len() > max_bytes {
                    deny_effect(
                        DenialCode::ResponseSizeExceeded,
                        vec![format!(
                            "kest:invariant:{}",
                            DenialCode::ResponseSizeExceeded
                        )],
                        false,
                    )
                } else {
                    KernelEffect {
                        decision: KernelDecision::Allow,
                        denial_code: None,
                        matched_cedar_rule_ids: vec![],
                        intent_draft: None,
                        permit_spec: None,
                        lineage_claims_out_json: None,
                        receipt_claims_out_json: None,
                        witnessed_peer: None,
                        state_mutations: StateMutations::default(),
                        consumed_pop_jti: None,
                        consumed_approval_jti: None,
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_handoff_out(
        &self,
        now_utc: i64,
        snapshot: &SessionSnapshot,
        entry_id: &str,
        issuer_agent_id: &str,
        signer_kid: &str,
        signer_alg: JwsAlg,
        parent_scope_id: &str,
        child_scope_id: &str,
        subject_agent_id: Option<&str>,
        ephemeral_bounds: Option<&EphemeralBounds>,
        ttl_seconds: i64,
    ) -> KernelEffect {
        let Some(parent_rec) = snapshot.scope_limits.get(parent_scope_id) else {
            return deny_effect(DenialCode::ManifestCeilingExceeded, vec![], false);
        };
        if issuer_agent_id != parent_rec.agent_id {
            return deny_effect(DenialCode::ManifestCeilingExceeded, vec![], false);
        }
        if let Some(expired_eff) = check_shadow_expiry(
            &self.validated_manifest.manifest,
            parent_rec,
            snapshot,
            &self.validated_manifest.zone_to_coi,
            now_utc,
        ) {
            return expired_eff;
        }
        if snapshot.is_locked {
            return deny_effect(
                DenialCode::SessionLocked,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
            );
        }
        if parent_rec.effective_limits.enforcement_mode == EnforcementMode::Enforce
            && has_conflicting_observed_zones(
                &snapshot.observed_zones,
                &self.validated_manifest.zone_to_coi,
            )
        {
            return deny_effect(
                DenialCode::SessionLocked,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
            );
        }
        if subject_agent_id.is_some() == ephemeral_bounds.is_some() {
            return deny_effect(DenialCode::ManifestCeilingExceeded, vec![], false);
        }

        let child_authorized = match (subject_agent_id, ephemeral_bounds) {
            (Some(subj), None) => self.validated_manifest.manifest.agents.contains_key(subj),
            (None, Some(_)) => parent_rec.effective_limits.allow_ephemeral_children,
            _ => false,
        };
        if let Err((code, rule_ids)) = check_handoff_invariants(
            snapshot.is_locked,
            child_authorized,
            parent_rec.remaining_depth,
        ) {
            return deny_effect(code, rule_ids, false);
        }

        let (subject_str, child_effective) = match (subject_agent_id, ephemeral_bounds) {
            (Some(subj), None) => {
                let Some(child_charter) = self.validated_manifest.manifest.agents.get(subj) else {
                    return deny_effect(
                        DenialCode::SubagentUncharted,
                        vec![format!("kest:invariant:{}", DenialCode::SubagentUncharted)],
                        false,
                    );
                };
                match meet_charter_limits(&parent_rec.effective_limits, subj, child_charter) {
                    Ok(lim) => (subj.to_string(), lim),
                    Err(e) => {
                        return deny_effect(
                            e.code,
                            vec![format!("kest:invariant:{}", e.code.as_str())],
                            false,
                        );
                    }
                }
            }
            (None, Some(eph)) => {
                match meet_ephemeral_limits(
                    &parent_rec.effective_limits,
                    &self.validated_manifest.manifest,
                    eph,
                ) {
                    Ok(lim) => (format!("ephemeral:{issuer_agent_id}:{child_scope_id}"), lim),
                    Err(e) => {
                        return deny_effect(
                            e.code,
                            vec![format!("kest:invariant:{}", e.code.as_str())],
                            false,
                        );
                    }
                }
            }
            _ => unreachable!(),
        };

        let parent_taints = collect_lineage_scope_taints(snapshot, parent_scope_id);
        let cedar_reasons = match self.authorize_handoff_cedar(
            issuer_agent_id,
            &subject_str,
            snapshot.is_locked,
            &parent_taints,
            parent_rec.remaining_depth,
        ) {
            Ok(reasons) => reasons,
            Err((code, reasons)) => return deny_effect(code, reasons, false),
        };

        let taints_vec: Vec<String> = parent_taints.into_iter().collect();
        let claims = LineageClaims {
            schema_version: "2.0".into(),
            kid: signer_kid.to_string(),
            issuer_agent_id: issuer_agent_id.to_string(),
            subject_agent_id: subject_str.clone(),
            scope_id: child_scope_id.to_string(),
            parent_scope_id: Some(parent_scope_id.to_string()),
            session_id: snapshot.session_id.clone(),
            parent_entry_id: entry_id.to_string(),
            tip_hash: "0".repeat(64),
            state_version: snapshot.state_version.saturating_add(1),
            bundle_epoch: self.bundle_epoch,
            revocation_epoch: self.revocation_epoch,
            effective_limits: child_effective.clone(),
            taints: taints_vec,
            coi_locks: snapshot.coi_locks.clone(),
            depth: u8::try_from(child_effective.lineage_chain.len()).unwrap_or(u8::MAX),
            iat: now_utc,
            exp: now_utc.saturating_add(ttl_seconds),
        };

        let Ok(header_b64) = canonical_jws_header_b64(JWS_TYP_LINEAGE, signer_kid, signer_alg)
        else {
            return deny_effect(DenialCode::ManifestSignatureInvalid, vec![], false);
        };
        let Ok(claims_val) = serde_json::to_value(&claims) else {
            return deny_effect(DenialCode::NonCanonicalPayload, vec![], false);
        };
        let Ok(claims_jcs) = canonicalize_value(&claims_val) else {
            return deny_effect(DenialCode::NonCanonicalPayload, vec![], false);
        };
        let payload_b64 = URL_SAFE_NO_PAD.encode(&claims_jcs);
        let projected_len = header_b64.len() + 1 + payload_b64.len() + 1 + P1363_B64_SIG_LEN;
        if projected_len > MAX_LINEAGE_JWS_BYTES {
            return deny_effect(
                DenialCode::ManifestCeilingExceeded,
                vec![format!(
                    "kest:invariant:{}",
                    DenialCode::ManifestCeilingExceeded
                )],
                false,
            );
        }

        let Ok(claims_json) = String::from_utf8(claims_jcs) else {
            return deny_effect(DenialCode::NonCanonicalPayload, vec![], false);
        };

        let mut new_scope_parents = BTreeMap::new();
        new_scope_parents.insert(
            child_scope_id.to_string(),
            Some(parent_scope_id.to_string()),
        );
        let mut new_scope_limits = BTreeMap::new();
        new_scope_limits.insert(
            child_scope_id.to_string(),
            ScopeLimitRecord {
                agent_id: subject_str,
                remaining_depth: child_effective.remaining_depth,
                effective_limits: child_effective,
            },
        );

        KernelEffect {
            decision: KernelDecision::Allow,
            denial_code: None,
            matched_cedar_rule_ids: cedar_reasons,
            intent_draft: None,
            permit_spec: None,
            lineage_claims_out_json: Some(claims_json),
            receipt_claims_out_json: None,
            witnessed_peer: None,
            state_mutations: StateMutations {
                new_scope_parents,
                new_scope_limits,
                ..Default::default()
            },
            consumed_pop_jti: None,
            consumed_approval_jti: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_handoff_in(
        &self,
        now_utc: i64,
        snapshot: &SessionSnapshot,
        target_aud: &str,
        expected_pop_sha256: &str,
        lineage_jws: &str,
        local_charter_limits: &crate::types::EffectiveLimits,
        proofs: &RawProofs,
    ) -> KernelEffect {
        if snapshot.is_locked {
            return deny_effect(
                DenialCode::SessionLocked,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
            );
        }

        let (lineage, pop) = match self.verify_inbound_lineage_and_pop(
            now_utc,
            snapshot,
            target_aud,
            expected_pop_sha256,
            lineage_jws,
            proofs,
            StoreMode::Durable,
            Some(&snapshot.session_id),
        ) {
            Ok(v) => v,
            Err(code) => return deny_effect(code, vec![], false),
        };

        if proofs.pop_jti_consumed {
            return deny_effect(DenialCode::TokenRollbackDetected, vec![], false);
        }

        // Prevent incoming lineage from overwriting root scope, reparenting an existing scope,
        // or detaching from an active session tree via missing/unknown parent_scope_id.
        if lineage.scope_id == "root"
            || snapshot.scope_parents.get(&lineage.scope_id) == Some(&None)
            || (snapshot.scope_parents.contains_key(&lineage.scope_id)
                && snapshot.scope_parents.get(&lineage.scope_id) != Some(&lineage.parent_scope_id))
        {
            return deny_effect(DenialCode::ManifestCeilingExceeded, vec![], false);
        }
        let has_local_tree = !snapshot.scope_parents.is_empty()
            || !snapshot.scope_taints.is_empty()
            || snapshot.state_version > 0;
        if has_local_tree {
            let parent_exists = lineage
                .parent_scope_id
                .as_deref()
                .is_some_and(|pid| snapshot.scope_parents.contains_key(pid));
            if !parent_exists {
                return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
            }
        }

        let lineage_taints_set: BTreeSet<&str> =
            lineage.taints.iter().map(String::as_str).collect();
        let mut visited = BTreeSet::new();
        let mut cur = Some(lineage.scope_id.clone());
        while let Some(sc_id) = cur {
            if !visited.insert(sc_id.clone()) {
                break;
            }
            if let Some(committed) = snapshot.scope_taints.get(&sc_id) {
                for (taint_name, committed_ver) in committed {
                    if *committed_ver <= lineage.state_version
                        && !lineage_taints_set.contains(taint_name.as_str())
                    {
                        return deny_effect(DenialCode::TokenRollbackDetected, vec![], false);
                    }
                }
            }
            cur = if sc_id == lineage.scope_id {
                snapshot
                    .scope_parents
                    .get(&sc_id)
                    .and_then(|p| p.clone())
                    .or_else(|| lineage.parent_scope_id.clone())
            } else {
                snapshot.scope_parents.get(&sc_id).and_then(|p| p.clone())
            };
        }

        // Verify COI locks compatibility against both coi_locks and observed_zones, and collect locks to merge.
        let mut added_coi_locks = BTreeMap::new();
        for (grp, zone) in &lineage.coi_locks {
            if self.validated_manifest.zone_to_coi.get(zone) != Some(grp) {
                return deny_effect(DenialCode::ManifestCeilingExceeded, vec![], false);
            }
            let conflicts_lock = snapshot
                .coi_locks
                .get(grp)
                .is_some_and(|existing| existing != zone);
            let conflicts_observed = snapshot
                .observed_zones
                .iter()
                .any(|oz| self.validated_manifest.zone_to_coi.get(oz) == Some(grp) && oz != zone);
            if conflicts_lock || conflicts_observed {
                return deny_effect(
                    DenialCode::ChineseWallConflict,
                    vec![format!(
                        "kest:invariant:{}",
                        DenialCode::ChineseWallConflict
                    )],
                    false,
                );
            }
            if !snapshot.coi_locks.contains_key(grp) {
                added_coi_locks.insert(grp.clone(), zone.clone());
            }
        }

        let merged_limits = match recompute_effective_limits_from_chain(
            &self.validated_manifest.manifest,
            &lineage.issuer_agent_id,
            &lineage.effective_limits,
            local_charter_limits,
        ) {
            Ok(lim) => lim,
            Err(e) => return deny_effect(e.code, vec![], false),
        };

        if let Some(expired_eff) = check_shadow_expiry_for_limits(
            &self.validated_manifest.manifest,
            &merged_limits,
            snapshot,
            &self.validated_manifest.zone_to_coi,
            now_utc,
        ) {
            return expired_eff;
        }

        if merged_limits.enforcement_mode == EnforcementMode::Enforce
            && has_conflicting_observed_zones(
                &snapshot.observed_zones,
                &self.validated_manifest.zone_to_coi,
            )
        {
            return deny_effect(
                DenialCode::SessionLocked,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
            );
        }

        let mut new_scope_parents = BTreeMap::new();
        new_scope_parents.insert(lineage.scope_id.clone(), lineage.parent_scope_id.clone());
        let mut new_scope_limits = BTreeMap::new();
        new_scope_limits.insert(
            lineage.scope_id.clone(),
            ScopeLimitRecord {
                agent_id: snapshot.local_agent_id.clone(),
                remaining_depth: merged_limits.remaining_depth,
                effective_limits: merged_limits,
            },
        );
        let mut added_scope_taints = BTreeMap::new();
        if !lineage.taints.is_empty() {
            added_scope_taints.insert(lineage.scope_id, lineage.taints);
        }

        KernelEffect {
            decision: KernelDecision::Allow,
            denial_code: None,
            matched_cedar_rule_ids: vec![],
            intent_draft: None,
            permit_spec: None,
            lineage_claims_out_json: None,
            receipt_claims_out_json: None,
            witnessed_peer: None,
            state_mutations: StateMutations {
                added_scope_taints,
                new_scope_parents,
                new_scope_limits,
                added_coi_locks,
                ..Default::default()
            },
            consumed_pop_jti: Some((pop.jti, pop.exp.saturating_add(CLOCK_SKEW_SECONDS))),
            consumed_approval_jti: None,
        }
    }

    fn eval_result_return(
        &self,
        now_utc: i64,
        snapshot: &SessionSnapshot,
        parent_scope_id: &str,
        child_scope_id: &str,
        quarantine_schema_id: Option<&str>,
        payload_json: Option<&serde_json::Value>,
    ) -> KernelEffect {
        let Some(parent_rec) = snapshot.scope_limits.get(parent_scope_id) else {
            return deny_effect(DenialCode::ManifestCeilingExceeded, vec![], false);
        };
        if let Some(expired_eff) = check_shadow_expiry(
            &self.validated_manifest.manifest,
            parent_rec,
            snapshot,
            &self.validated_manifest.zone_to_coi,
            now_utc,
        ) {
            return expired_eff;
        }
        if snapshot.is_locked {
            return deny_effect(
                DenialCode::SessionLocked,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
            );
        }
        if parent_rec.effective_limits.enforcement_mode == EnforcementMode::Enforce
            && has_conflicting_observed_zones(
                &snapshot.observed_zones,
                &self.validated_manifest.zone_to_coi,
            )
        {
            return deny_effect(
                DenialCode::SessionLocked,
                vec![format!("kest:invariant:{}", DenialCode::SessionLocked)],
                true,
            );
        }

        if snapshot.scope_parents.get(child_scope_id) != Some(&Some(parent_scope_id.to_string())) {
            return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
        }
        let Some(child_rec) = snapshot.scope_limits.get(child_scope_id) else {
            return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
        };

        if let Some(q_id) = quarantine_schema_id {
            let Ok(child_bounds) = resolve_bounds(
                &self.validated_manifest.manifest,
                &child_rec.effective_limits,
            ) else {
                return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
            };
            let egress_only_none = child_bounds.allowed_egress_classes.len() == 1
                && child_bounds.allowed_egress_classes.contains("none");
            if !egress_only_none {
                return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
            }

            let Ok(parent_bounds) = resolve_bounds(
                &self.validated_manifest.manifest,
                &parent_rec.effective_limits,
            ) else {
                return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
            };
            if !parent_bounds.allowed_quarantine_schemas.contains(q_id) {
                return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
            }
            let Some(compiled_schema) = self
                .validated_manifest
                .compiled_quarantine_schemas
                .get(q_id)
            else {
                return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
            };
            let Some(payload) = payload_json else {
                return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
            };
            if let Err(err) = validate_quarantine_value(compiled_schema, payload) {
                return deny_effect(err.code, vec![], false);
            }
            let Ok(payload_bytes) = canonicalize_value(payload) else {
                return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
            };
            let quota = parent_rec.effective_limits.lineage_chain.iter().try_fold(
                (u32::MAX, usize::MAX),
                |(mr, mb), id| {
                    self.validated_manifest.manifest.agents.get(id).map(|c| {
                        (
                            mr.min(c.max_quarantined_returns_per_session),
                            mb.min(c.max_quarantined_return_bytes),
                        )
                    })
                },
            );
            let Some((max_returns, max_bytes)) = quota else {
                return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
            };
            let next_returns = snapshot
                .quarantined_returns
                .checked_add(1)
                .filter(|&n| n <= max_returns);
            let next_bytes = snapshot
                .quarantined_return_bytes
                .checked_add(payload_bytes.len())
                .filter(|&n| n <= max_bytes);
            if next_returns.is_none() || next_bytes.is_none() {
                return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
            }

            KernelEffect {
                decision: KernelDecision::Allow,
                denial_code: None,
                matched_cedar_rule_ids: vec![],
                intent_draft: None,
                permit_spec: None,
                lineage_claims_out_json: None,
                receipt_claims_out_json: None,
                witnessed_peer: None,
                state_mutations: StateMutations {
                    increment_quarantined_returns: 1,
                    increment_quarantined_bytes: payload_bytes.len(),
                    ..Default::default()
                },
                consumed_pop_jti: None,
                consumed_approval_jti: None,
            }
        } else {
            if parent_rec.effective_limits.require_quarantined_return
                || child_rec.effective_limits.require_quarantined_return
            {
                return deny_effect(DenialCode::UpwardTaintRejected, vec![], false);
            }
            let mut added_scope_taints = BTreeMap::new();
            if let Some(child_taints) = snapshot.scope_taints.get(child_scope_id) {
                let taint_names: Vec<String> = child_taints.keys().cloned().collect();
                if !taint_names.is_empty() {
                    added_scope_taints.insert(parent_scope_id.to_string(), taint_names);
                }
            }
            KernelEffect {
                decision: KernelDecision::Allow,
                denial_code: None,
                matched_cedar_rule_ids: vec![],
                intent_draft: None,
                permit_spec: None,
                lineage_claims_out_json: None,
                receipt_claims_out_json: None,
                witnessed_peer: None,
                state_mutations: StateMutations {
                    added_scope_taints,
                    ..Default::default()
                },
                consumed_pop_jti: None,
                consumed_approval_jti: None,
            }
        }
    }
}
