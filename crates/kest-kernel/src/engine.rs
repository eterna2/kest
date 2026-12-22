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
use crate::jcs::{canonicalize_value, sha256_hex};
use crate::manifest::{
    ValidatedManifest, meet_charter_limits, meet_ephemeral_limits,
    recompute_effective_limits_from_chain, resolve_bounds, validate_and_compile_manifest,
};
use crate::quarantine::validate_quarantine_value;
use crate::types::{
    ApprovalClaims, CLOCK_SKEW_SECONDS, DenialCode, EnforcementMode, EphemeralBounds,
    ExecutionPermitSpec, IntentDraft, JWS_TYP_APPROVAL, JWS_TYP_LINEAGE, JWS_TYP_MANIFEST,
    JWS_TYP_POLICY, JWS_TYP_POP, JwsAlg, KernelDecision, KernelEffect, KernelError, KernelEvent,
    LineageClaims, MAX_LINEAGE_JWS_BYTES, Manifest, P1363_B64_SIG_LEN, PolicyPayload, PopClaims,
    RawProofs, ScopeLimitRecord, SessionSnapshot, StateMutations, TrustBundle, ZoneMode,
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
        state_mutations: StateMutations {
            lock_session,
            ..Default::default()
        },
        consumed_pop_jti: None,
        consumed_approval_jti: None,
    }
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
            } => self.eval_tool_response_inspect(
                now_utc,
                snapshot,
                scope_id,
                tool_id,
                pre_scoped_zone.as_deref(),
                response_bytes,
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

        let mut verified_approval: Option<(String, i64)> = None;
        if let Some(appr_jws) = &proofs.approval_jws {
            let (verified, key) = match verify_jws_jcs::<ApprovalClaims>(
                appr_jws,
                JWS_TYP_APPROVAL,
                &self.trust_bundle.approval_signers,
                DenialCode::ApprovalSignerUntrusted,
            ) {
                Ok(v) => v,
                Err(e) => return deny_effect(e.code, vec![], snapshot.is_locked),
            };
            if now_utc > key.not_after {
                return deny_effect(
                    DenialCode::ApprovalSignerUntrusted,
                    vec![],
                    snapshot.is_locked,
                );
            }
            if verified.claims.schema_version != "2.0" {
                return deny_effect(
                    DenialCode::ApprovalSignerUntrusted,
                    vec![],
                    snapshot.is_locked,
                );
            }
            if now_utc > verified.claims.exp {
                return deny_effect(DenialCode::ManifestExpired, vec![], snapshot.is_locked);
            }
            let Ok(args_bytes) = canonicalize_value(args_json) else {
                return deny_effect(DenialCode::NonCanonicalPayload, vec![], snapshot.is_locked);
            };
            let args_sha = sha256_hex(&args_bytes);
            if verified.claims.session_id != snapshot.session_id
                || verified.claims.agent_id != scope_rec.agent_id
                || verified.claims.tool_id != tool_id
                || verified.claims.args_sha256 != args_sha
            {
                return deny_effect(DenialCode::ApprovalArgsMismatch, vec![], snapshot.is_locked);
            }
            if proofs.approval_jti_consumed {
                return deny_effect(DenialCode::ApprovalReplayed, vec![], snapshot.is_locked);
            }
            verified_approval = Some((verified.claims.jti, verified.claims.exp));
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

        let Some(tool_spec) = self.validated_manifest.manifest.tool_registry.get(tool_id) else {
            return deny_effect(DenialCode::ToolUnclassified, vec![], false);
        };

        let has_valid_approval = verified_approval.is_some();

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

        let Ok(bounds) = resolve_bounds(
            &self.validated_manifest.manifest,
            &scope_rec.effective_limits,
        ) else {
            return deny_effect(
                DenialCode::ManifestCeilingExceeded,
                vec![format!(
                    "kest:invariant:{}",
                    DenialCode::ManifestCeilingExceeded
                )],
                false,
            );
        };
        let scope_taints = collect_lineage_scope_taints(snapshot, scope_id);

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
                coi_locks: &snapshot.coi_locks,
                zone_to_coi: &self.validated_manifest.zone_to_coi,
                effective_limits: &scope_rec.effective_limits,
                allowed_tools: &bounds.allowed_tools,
                allowed_zones: &bounds.allowed_zones,
                allowed_egress_classes: &bounds.allowed_egress_classes,
                allowed_mutation_classes: &bounds.allowed_mutation_classes,
                tool_id,
                egress_class: &tool_spec.egress_class,
                mutation_class: &tool_spec.mutation_class,
                resolved_zone: resolved_zone.as_deref(),
                scope_taints: &scope_taints,
                is_enforce_mode: is_enforce,
                has_valid_approval,
            }) {
                Ok(()) => self.authorize_tool_cedar(&ToolCedarAuthInput {
                    agent_id: &scope_rec.agent_id,
                    tool_id,
                    egress_class: &tool_spec.egress_class,
                    mutation_class: &tool_spec.mutation_class,
                    zone_id: resolved_zone.as_deref(),
                    is_locked: snapshot.is_locked,
                    taints: &scope_taints,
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

        let mut added_scope_taints = BTreeMap::new();
        if !tool_spec.adds_taints.is_empty() {
            added_scope_taints.insert(scope_id.to_string(), tool_spec.adds_taints.clone());
        }
        let mut added_observed_zones = Vec::new();
        let mut added_coi_locks = BTreeMap::new();
        if let Some(ref z) = resolved_zone {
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
            max_response_bytes,
            expires_at_utc: now_utc.saturating_add(CLOCK_SKEW_SECONDS),
        };

        let make_intent = || IntentDraft {
            entry_id: entry_id.to_string(),
            scope_id: scope_id.to_string(),
            tool_id: tool_id.to_string(),
            zone_id: resolved_zone.clone(),
            payload_sha256: payload_sha256.clone(),
            worst_taints: tool_spec.adds_taints.clone(),
            worst_zones: worst_zones.clone(),
        };

        match eval_result {
            Ok(rule_ids) => KernelEffect {
                decision: KernelDecision::Allow,
                denial_code: None,
                matched_cedar_rule_ids: rule_ids,
                intent_draft: Some(make_intent()),
                permit_spec: Some(make_permit()),
                lineage_claims_out_json: None,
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

    fn eval_tool_response_inspect(
        &self,
        now_utc: i64,
        snapshot: &SessionSnapshot,
        scope_id: &str,
        tool_id: &str,
        pre_scoped_zone: Option<&str>,
        response_bytes: &[u8],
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
        if lineage_jws.len() > MAX_LINEAGE_JWS_BYTES {
            return deny_effect(DenialCode::ManifestCeilingExceeded, vec![], false);
        }

        // Extract unverified issuer_agent_id strictly for public key lookup before verification.
        let mut segs = lineage_jws.split('.');
        let _hdr = segs.next();
        let Some(pay_b64) = segs.next() else {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        };
        let Ok(pay_bytes) = URL_SAFE_NO_PAD.decode(pay_b64.as_bytes()) else {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        };
        let Ok(unverified) = serde_json::from_slice::<UnverifiedLineageHeader>(&pay_bytes) else {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        };
        let Some(issuer_charter) = self
            .validated_manifest
            .manifest
            .agents
            .get(&unverified.issuer_agent_id)
        else {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        };

        let (verified_lineage, lin_key) = match verify_jws_jcs::<LineageClaims>(
            lineage_jws,
            JWS_TYP_LINEAGE,
            &issuer_charter.identities,
            DenialCode::ManifestPopFailed,
        ) {
            Ok(v) => v,
            Err(e) => return deny_effect(e.code, vec![], false),
        };
        let lineage = verified_lineage.claims;
        if now_utc > lin_key.not_after {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        }
        if lineage.schema_version != "2.0"
            || lineage.session_id != snapshot.session_id
            || lineage.parent_entry_id.is_empty()
            || lineage.subject_agent_id != snapshot.local_agent_id
        {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        }
        if lineage.effective_limits.manifest_digest != self.validated_manifest.manifest_digest {
            return deny_effect(DenialCode::BundleRollbackDetected, vec![], false);
        }
        if now_utc > lineage.exp.saturating_add(CLOCK_SKEW_SECONDS) {
            return deny_effect(DenialCode::ManifestExpired, vec![], false);
        }
        if lineage.iat > now_utc.saturating_add(CLOCK_SKEW_SECONDS) {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        }

        let Some(pop_jws) = &proofs.pop_jws else {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        };
        let (verified_pop, pop_key) = match verify_jws_jcs::<PopClaims>(
            pop_jws,
            JWS_TYP_POP,
            &issuer_charter.identities,
            DenialCode::ManifestPopFailed,
        ) {
            Ok(v) => v,
            Err(e) => return deny_effect(e.code, vec![], false),
        };
        let pop = verified_pop.claims;
        if now_utc > pop_key.not_after
            || pop.schema_version != "2.0"
            || pop.agent_id != lineage.issuer_agent_id
            || pop.aud != target_aud
            || pop.manifest_digest != self.validated_manifest.manifest_digest
            || pop.request_sha256 != expected_pop_sha256
            || pop.iat > now_utc.saturating_add(CLOCK_SKEW_SECONDS)
            || now_utc > pop.exp.saturating_add(CLOCK_SKEW_SECONDS)
        {
            return deny_effect(DenialCode::ManifestPopFailed, vec![], false);
        }

        if lineage.revocation_epoch < proofs.max_revocation_epoch
            || self.revocation_epoch < proofs.max_revocation_epoch
            || lineage.bundle_epoch.saturating_add(1) < proofs.max_bundle_epoch
            || self.bundle_epoch.saturating_add(1) < proofs.max_bundle_epoch
        {
            return deny_effect(DenialCode::BundleRollbackDetected, vec![], false);
        }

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
