use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::{validate_public_jwk, verify_jws_jcs};
use crate::quarantine::{CompiledQuarantineSchema, compile_quarantine_schema};
use crate::types::{
    AgentCharter, AgentManifestSummary, DEFAULT_MAX_RESPONSE_BYTES, DenialCode, EffectiveLimits,
    EnforcementMode, EphemeralBounds, JWS_TYP_MANIFEST, KernelError, Manifest, NarrowedBounds,
    SignerKey, StoreMode, TrustBundle, VerifyManifestResult, ZoneMode,
};
use crate::zone_extract::{validate_precall_pointer, validate_response_pointer};

#[derive(Debug, Clone)]
pub struct ValidatedManifest {
    pub manifest: Manifest,
    pub manifest_digest: String,
    pub zone_to_coi: BTreeMap<String, String>,
    pub compiled_quarantine_schemas: BTreeMap<String, CompiledQuarantineSchema>,
    pub tool_max_response_bytes: BTreeMap<String, usize>,
    pub agent_store_modes: BTreeMap<String, StoreMode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBounds {
    pub allowed_tools: BTreeSet<String>,
    pub allowed_zones: BTreeSet<String>,
    pub allowed_egress_classes: BTreeSet<String>,
    pub allowed_mutation_classes: BTreeSet<String>,
    pub allowed_quarantine_schemas: BTreeSet<String>,
}

fn manifest_err(msg: impl Into<String>) -> KernelError {
    KernelError::new(DenialCode::ManifestSignatureInvalid, msg)
}

fn validate_closed_enum(value: &str, allowed: &[&str], label: &str) -> Result<(), KernelError> {
    if !allowed.contains(&value) {
        return Err(manifest_err(format!(
            "invalid {label} '{value}'; expected one of {allowed:?}"
        )));
    }
    Ok(())
}

const VALID_SENSITIVITIES: &[&str] = &["public", "internal", "sensitive"];
const VALID_EGRESS_CLASSES: &[&str] = &["none", "implicit_egress", "explicit_egress"];
const VALID_MUTATION_CLASSES: &[&str] = &["none", "privileged_mutation"];

fn forbid_wildcard(items: &[String], label: &str) -> Result<(), KernelError> {
    if items.iter().any(|s| s.contains('*') || s.is_empty()) {
        return Err(manifest_err(format!(
            "unexpanded wildcard or empty string forbidden in {label}"
        )));
    }
    Ok(())
}

pub fn validate_and_compile_manifest(
    manifest: Manifest,
    manifest_digest: String,
    now_utc: i64,
    signer_key: &SignerKey,
) -> Result<ValidatedManifest, KernelError> {
    if now_utc > signer_key.not_after {
        return Err(manifest_err("manifest signer key not_after exceeded"));
    }
    if manifest.schema_version != "2.0" && manifest.schema_version != "2.3" {
        return Err(manifest_err(
            "manifest schema_version must be '2.0' or '2.3'",
        ));
    }
    if manifest.schema_version == "2.0" {
        for (tool_id, spec) in &manifest.tool_registry {
            if spec.remote_aud.is_some() {
                return Err(manifest_err(format!(
                    "tool '{tool_id}' sets remote_aud which requires schema_version '2.3'"
                )));
            }
        }
        for (agent_id, charter) in &manifest.agents {
            if charter.store_mode.is_some() {
                return Err(manifest_err(format!(
                    "agent '{agent_id}' sets store_mode which requires schema_version '2.3'"
                )));
            }
        }
    }
    if now_utc > manifest.exp {
        return Err(KernelError::new(
            DenialCode::ManifestExpired,
            "manifest exp exceeded",
        ));
    }

    let mut zone_to_coi = BTreeMap::new();
    let mut declared_zones = BTreeSet::new();
    for (group, zones) in &manifest.coi_groups {
        if group.is_empty() || group.contains('*') {
            return Err(manifest_err("invalid COI group name"));
        }
        forbid_wildcard(zones, "coi_groups")?;
        for zone in zones {
            if zone_to_coi.insert(zone.clone(), group.clone()).is_some() {
                return Err(manifest_err(format!(
                    "zone '{zone}' belongs to multiple coi_groups"
                )));
            }
            declared_zones.insert(zone.clone());
        }
    }

    let mut compiled_quarantine_schemas = BTreeMap::new();
    for (schema_id, schema_val) in &manifest.quarantine_schemas {
        if schema_id.is_empty() || schema_id.contains('*') {
            return Err(manifest_err("invalid quarantine schema id"));
        }
        compiled_quarantine_schemas
            .insert(schema_id.clone(), compile_quarantine_schema(schema_val)?);
    }

    let mut tool_max_response_bytes = BTreeMap::new();
    for (tool_id, spec) in &manifest.tool_registry {
        if tool_id.is_empty() || tool_id.contains('*') {
            return Err(manifest_err("invalid tool_id in tool_registry"));
        }
        validate_closed_enum(
            &spec.sensitivity,
            VALID_SENSITIVITIES,
            &format!("tool '{tool_id}' sensitivity"),
        )?;
        validate_closed_enum(
            &spec.egress_class,
            VALID_EGRESS_CLASSES,
            &format!("tool '{tool_id}' egress_class"),
        )?;
        validate_closed_enum(
            &spec.mutation_class,
            VALID_MUTATION_CLASSES,
            &format!("tool '{tool_id}' mutation_class"),
        )?;
        let mut effective_cap = spec
            .max_response_bytes
            .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES);
        match &spec.zone_mode {
            ZoneMode::None => {}
            ZoneMode::Static { zone } => {
                if zone.is_empty() || zone.contains('*') {
                    return Err(manifest_err("invalid static zone"));
                }
                declared_zones.insert(zone.clone());
            }
            ZoneMode::TwoPhase {
                request_arg_pointer,
                pointer,
                zone_map,
                max_response_bytes,
                ..
            } => {
                validate_precall_pointer(request_arg_pointer)?;
                validate_response_pointer(pointer)?;
                for zone in zone_map.values() {
                    if zone.is_empty() || zone.contains('*') {
                        return Err(manifest_err("invalid zone in two_phase zone_map"));
                    }
                    declared_zones.insert(zone.clone());
                }
                if let Some(zm_cap) = max_response_bytes {
                    effective_cap = effective_cap.min(*zm_cap);
                }
            }
        }
        if effective_cap == 0 {
            return Err(manifest_err(format!(
                "tool '{tool_id}' effective max_response_bytes cannot be 0"
            )));
        }
        if let Some(ref aud) = spec.remote_aud {
            if aud.is_empty() || aud.contains('*') {
                return Err(manifest_err(format!(
                    "tool '{tool_id}' has invalid remote_aud '{aud}'"
                )));
            }
            if !manifest.agents.contains_key(aud) {
                return Err(manifest_err(format!(
                    "tool '{tool_id}' remote_aud '{aud}' missing from manifest.agents"
                )));
            }
            if tool_id.contains("://") {
                return Err(manifest_err(format!(
                    "tool '{tool_id}' with URI scheme '://' cannot set remote_aud (resources/read deferred)"
                )));
            }
        }
        tool_max_response_bytes.insert(tool_id.clone(), effective_cap);
    }

    let mut agent_store_modes = BTreeMap::new();
    for (agent_id, charter) in &manifest.agents {
        if agent_id.is_empty() || agent_id.contains('*') {
            return Err(manifest_err("invalid agent_id"));
        }
        if charter.enforcement_mode == EnforcementMode::Shadow
            && charter.shadow_expires_at.is_none()
        {
            return Err(manifest_err(format!(
                "agent '{agent_id}' uses shadow mode without shadow_expires_at"
            )));
        }
        if charter.identities.is_empty() {
            return Err(manifest_err(format!(
                "agent '{agent_id}' must declare at least one workload identity"
            )));
        }
        let mut agent_kids = BTreeSet::new();
        for id_key in &charter.identities {
            if id_key.kid.is_empty() || !agent_kids.insert(id_key.kid.as_str()) {
                return Err(manifest_err(format!(
                    "duplicate or empty identity kid in agent '{agent_id}'"
                )));
            }
            validate_public_jwk(
                id_key.alg,
                &id_key.jwk,
                DenialCode::ManifestSignatureInvalid,
            )?;
        }

        forbid_wildcard(&charter.allowed_tools, "allowed_tools")?;
        forbid_wildcard(&charter.allowed_zones, "allowed_zones")?;
        forbid_wildcard(&charter.allowed_egress_classes, "allowed_egress_classes")?;
        forbid_wildcard(
            &charter.allowed_mutation_classes,
            "allowed_mutation_classes",
        )?;
        forbid_wildcard(
            &charter.allowed_quarantine_schemas,
            "allowed_quarantine_schemas",
        )?;

        for t in &charter.allowed_tools {
            if !manifest.tool_registry.contains_key(t) {
                return Err(manifest_err(format!(
                    "agent '{agent_id}' references undeclared tool '{t}'"
                )));
            }
        }
        for z in &charter.allowed_zones {
            if !declared_zones.contains(z) {
                return Err(manifest_err(format!(
                    "agent '{agent_id}' references undeclared zone '{z}'"
                )));
            }
        }
        for q in &charter.allowed_quarantine_schemas {
            if !compiled_quarantine_schemas.contains_key(q) {
                return Err(manifest_err(format!(
                    "agent '{agent_id}' references undeclared quarantine_schema '{q}'"
                )));
            }
        }
        for ec in &charter.allowed_egress_classes {
            validate_closed_enum(
                ec,
                VALID_EGRESS_CLASSES,
                &format!("agent '{agent_id}' allowed_egress_classes"),
            )?;
        }
        for mc in &charter.allowed_mutation_classes {
            validate_closed_enum(
                mc,
                VALID_MUTATION_CLASSES,
                &format!("agent '{agent_id}' allowed_mutation_classes"),
            )?;
        }

        let store_mode = charter.store_mode.unwrap_or(StoreMode::Durable);
        if store_mode == StoreMode::StatelessVerifier {
            if charter.allowed_egress_classes.iter().any(|c| c != "none") {
                return Err(manifest_err(format!(
                    "agent '{agent_id}' with store_mode 'stateless_verifier' may only allow egress_class 'none'"
                )));
            }
            if charter.allowed_mutation_classes.iter().any(|c| c != "none") {
                return Err(manifest_err(format!(
                    "agent '{agent_id}' with store_mode 'stateless_verifier' may only allow mutation_class 'none'"
                )));
            }
            if charter.max_depth > 0 {
                return Err(manifest_err(format!(
                    "agent '{agent_id}' with store_mode 'stateless_verifier' must set max_depth = 0"
                )));
            }
            if charter.allow_ephemeral_children {
                return Err(manifest_err(format!(
                    "agent '{agent_id}' with store_mode 'stateless_verifier' must set allow_ephemeral_children = false"
                )));
            }
            for t in &charter.allowed_tools {
                let Some(tool_spec) = manifest.tool_registry.get(t) else {
                    continue;
                };
                if tool_spec.egress_class != "none" || tool_spec.mutation_class != "none" {
                    return Err(manifest_err(format!(
                        "agent '{agent_id}' with store_mode 'stateless_verifier' cannot allow tool '{t}' with egress='{}' mutation='{}'",
                        tool_spec.egress_class, tool_spec.mutation_class
                    )));
                }
                if tool_spec
                    .remote_aud
                    .as_deref()
                    .is_some_and(|aud| aud != agent_id)
                {
                    return Err(manifest_err(format!(
                        "agent '{agent_id}' with store_mode 'stateless_verifier' cannot allow remote tool '{t}'"
                    )));
                }
            }
        }
        agent_store_modes.insert(agent_id.clone(), store_mode);
    }

    Ok(ValidatedManifest {
        manifest,
        manifest_digest,
        zone_to_coi,
        compiled_quarantine_schemas,
        tool_max_response_bytes,
        agent_store_modes,
    })
}

pub fn charter_to_effective_limits(
    agent_id: &str,
    charter: &AgentCharter,
    manifest_digest: &str,
) -> EffectiveLimits {
    EffectiveLimits {
        manifest_digest: manifest_digest.to_string(),
        lineage_chain: vec![agent_id.to_string()],
        narrowed_bounds: None,
        require_quarantined_return: charter.require_quarantined_return,
        enforcement_mode: charter.enforcement_mode,
        allow_ephemeral_children: charter.allow_ephemeral_children,
        remaining_depth: charter.max_depth,
    }
}

pub fn charter_bounds(charter: &AgentCharter) -> ResolvedBounds {
    ResolvedBounds {
        allowed_tools: charter.allowed_tools.iter().cloned().collect(),
        allowed_zones: charter.allowed_zones.iter().cloned().collect(),
        allowed_egress_classes: charter.allowed_egress_classes.iter().cloned().collect(),
        allowed_mutation_classes: charter.allowed_mutation_classes.iter().cloned().collect(),
        allowed_quarantine_schemas: charter.allowed_quarantine_schemas.iter().cloned().collect(),
    }
}

pub fn intersect_bounds(a: &ResolvedBounds, b: &ResolvedBounds) -> ResolvedBounds {
    ResolvedBounds {
        allowed_tools: a
            .allowed_tools
            .intersection(&b.allowed_tools)
            .cloned()
            .collect(),
        allowed_zones: a
            .allowed_zones
            .intersection(&b.allowed_zones)
            .cloned()
            .collect(),
        allowed_egress_classes: a
            .allowed_egress_classes
            .intersection(&b.allowed_egress_classes)
            .cloned()
            .collect(),
        allowed_mutation_classes: a
            .allowed_mutation_classes
            .intersection(&b.allowed_mutation_classes)
            .cloned()
            .collect(),
        allowed_quarantine_schemas: a
            .allowed_quarantine_schemas
            .intersection(&b.allowed_quarantine_schemas)
            .cloned()
            .collect(),
    }
}

pub fn resolve_bounds(
    manifest: &Manifest,
    limits: &EffectiveLimits,
) -> Result<ResolvedBounds, KernelError> {
    let mut iter = limits.lineage_chain.iter();
    let first_id = iter.next().ok_or_else(|| {
        KernelError::new(DenialCode::ManifestCeilingExceeded, "empty lineage_chain")
    })?;
    let first_charter = manifest.agents.get(first_id).ok_or_else(|| {
        KernelError::new(
            DenialCode::SubagentUncharted,
            format!("unchartered agent '{first_id}' in lineage_chain"),
        )
    })?;
    let mut acc = charter_bounds(first_charter);
    for agent_id in iter {
        if let Some(c) = manifest.agents.get(agent_id) {
            acc = intersect_bounds(&acc, &charter_bounds(c));
        } else if limits.narrowed_bounds.is_none() {
            return Err(KernelError::new(
                DenialCode::SubagentUncharted,
                format!("unchartered agent '{agent_id}' without narrowed_bounds"),
            ));
        }
    }
    if let Some(nb) = &limits.narrowed_bounds {
        let nb_bounds = ResolvedBounds {
            allowed_tools: nb.allowed_tools.clone(),
            allowed_zones: nb.allowed_zones.clone(),
            allowed_egress_classes: nb.allowed_egress_classes.clone(),
            allowed_mutation_classes: nb.allowed_mutation_classes.clone(),
            allowed_quarantine_schemas: nb.allowed_quarantine_schemas.clone(),
        };
        acc = intersect_bounds(&acc, &nb_bounds);
    }
    Ok(acc)
}

pub fn meet_charter_limits(
    parent: &EffectiveLimits,
    child_agent_id: &str,
    child_charter: &AgentCharter,
) -> Result<EffectiveLimits, KernelError> {
    if parent.remaining_depth == 0 {
        return Err(KernelError::new(
            DenialCode::MaxDepthExceeded,
            "parent remaining_depth is 0",
        ));
    }
    let mut chain = parent.lineage_chain.clone();
    chain.push(child_agent_id.to_string());
    Ok(EffectiveLimits {
        manifest_digest: parent.manifest_digest.clone(),
        lineage_chain: chain,
        narrowed_bounds: parent.narrowed_bounds.clone(),
        require_quarantined_return: parent.require_quarantined_return
            || child_charter.require_quarantined_return,
        enforcement_mode: parent.enforcement_mode.meet(child_charter.enforcement_mode),
        allow_ephemeral_children: parent.allow_ephemeral_children
            && child_charter.allow_ephemeral_children,
        remaining_depth: (parent.remaining_depth - 1).min(child_charter.max_depth),
    })
}

pub fn meet_ephemeral_limits(
    parent: &EffectiveLimits,
    manifest: &Manifest,
    bounds: &EphemeralBounds,
) -> Result<EffectiveLimits, KernelError> {
    if !parent.allow_ephemeral_children {
        return Err(KernelError::new(
            DenialCode::SubagentUncharted,
            "parent does not allow ephemeral children",
        ));
    }
    if parent.remaining_depth == 0 {
        return Err(KernelError::new(
            DenialCode::MaxDepthExceeded,
            "parent remaining_depth is 0",
        ));
    }
    let parent_resolved = resolve_bounds(manifest, parent)?;
    let eph_resolved = ResolvedBounds {
        allowed_tools: bounds.allowed_tools.clone(),
        allowed_zones: bounds.allowed_zones.clone(),
        allowed_egress_classes: bounds.allowed_egress_classes.clone(),
        allowed_mutation_classes: bounds.allowed_mutation_classes.clone(),
        allowed_quarantine_schemas: bounds.allowed_quarantine_schemas.clone(),
    };
    let narrowed = intersect_bounds(&parent_resolved, &eph_resolved);

    Ok(EffectiveLimits {
        manifest_digest: parent.manifest_digest.clone(),
        lineage_chain: parent.lineage_chain.clone(),
        narrowed_bounds: Some(NarrowedBounds {
            allowed_tools: narrowed.allowed_tools,
            allowed_zones: narrowed.allowed_zones,
            allowed_egress_classes: narrowed.allowed_egress_classes,
            allowed_mutation_classes: narrowed.allowed_mutation_classes,
            allowed_quarantine_schemas: narrowed.allowed_quarantine_schemas,
        }),
        require_quarantined_return: parent.require_quarantined_return
            || bounds.require_quarantined_return,
        enforcement_mode: parent.enforcement_mode,
        allow_ephemeral_children: false,
        remaining_depth: parent.remaining_depth - 1,
    })
}

pub fn recompute_effective_limits_from_chain(
    manifest: &Manifest,
    issuer_agent_id: &str,
    incoming: &EffectiveLimits,
    local_limits: &EffectiveLimits,
) -> Result<EffectiveLimits, KernelError> {
    if incoming.lineage_chain.is_empty()
        || !incoming
            .lineage_chain
            .iter()
            .any(|id| id == issuer_agent_id)
    {
        return Err(KernelError::new(
            DenialCode::ManifestPopFailed,
            "incoming lineage_chain must include verified issuer_agent_id",
        ));
    }

    let mut chain = incoming.lineage_chain.clone();
    for id in &local_limits.lineage_chain {
        if !manifest.agents.contains_key(id) {
            return Err(KernelError::new(
                DenialCode::SubagentUncharted,
                format!("local agent '{id}' missing from manifest"),
            ));
        }
        if !chain.contains(id) {
            chain.push(id.clone());
        }
    }

    let mut chain_mode = EnforcementMode::Shadow;
    let mut chain_req_quarantine = false;
    let mut chain_allow_ephemeral = true;
    let mut chain_depth = u8::MAX;

    for (idx, id) in chain.iter().enumerate() {
        let Some(charter) = manifest.agents.get(id) else {
            return Err(KernelError::new(
                DenialCode::SubagentUncharted,
                format!("agent '{id}' in lineage_chain missing from manifest"),
            ));
        };
        chain_mode = chain_mode.meet(charter.enforcement_mode);
        chain_req_quarantine |= charter.require_quarantined_return;
        chain_allow_ephemeral &= charter.allow_ephemeral_children;
        chain_depth = if idx == 0 {
            charter.max_depth
        } else {
            chain_depth.saturating_sub(1).min(charter.max_depth)
        };
    }

    let resolved_in = resolve_bounds(manifest, incoming)?;
    let resolved_loc = resolve_bounds(manifest, local_limits)?;
    let merged = intersect_bounds(&resolved_in, &resolved_loc);

    let issuer_depth_cap = manifest
        .agents
        .get(issuer_agent_id)
        .map_or(0, |c| c.max_depth.saturating_sub(1));

    Ok(EffectiveLimits {
        manifest_digest: local_limits.manifest_digest.clone(),
        lineage_chain: chain,
        narrowed_bounds: Some(NarrowedBounds {
            allowed_tools: merged.allowed_tools,
            allowed_zones: merged.allowed_zones,
            allowed_egress_classes: merged.allowed_egress_classes,
            allowed_mutation_classes: merged.allowed_mutation_classes,
            allowed_quarantine_schemas: merged.allowed_quarantine_schemas,
        }),
        require_quarantined_return: chain_req_quarantine
            || incoming.require_quarantined_return
            || local_limits.require_quarantined_return,
        enforcement_mode: chain_mode
            .meet(incoming.enforcement_mode)
            .meet(local_limits.enforcement_mode),
        allow_ephemeral_children: chain_allow_ephemeral
            && incoming.allow_ephemeral_children
            && local_limits.allow_ephemeral_children,
        remaining_depth: chain_depth
            .min(issuer_depth_cap)
            .min(incoming.remaining_depth)
            .min(local_limits.remaining_depth),
    })
}

pub fn verify_manifest_only(
    trust_bundle: &TrustBundle,
    manifest_jws: &str,
    now_utc: i64,
) -> VerifyManifestResult {
    let res: Result<ValidatedManifest, KernelError> = (|| {
        crate::crypto::validate_trust_bundle(trust_bundle)?;
        let (verified, key) = verify_jws_jcs::<Manifest>(
            manifest_jws,
            JWS_TYP_MANIFEST,
            &trust_bundle.manifest_signers,
            DenialCode::ManifestSignatureInvalid,
        )?;
        validate_and_compile_manifest(verified.claims, verified.payload_sha256, now_utc, key)
    })();

    match res {
        Ok(vm) => {
            let agents = vm
                .manifest
                .agents
                .into_iter()
                .map(|(k, c)| {
                    (
                        k,
                        AgentManifestSummary {
                            enforcement_mode: c.enforcement_mode,
                            shadow_expires_at: c.shadow_expires_at,
                            store_mode: c.store_mode.unwrap_or(StoreMode::Durable),
                        },
                    )
                })
                .collect();
            VerifyManifestResult {
                valid: true,
                bundle_epoch: Some(vm.manifest.bundle_epoch),
                revocation_epoch: Some(vm.manifest.revocation_epoch),
                agents,
                error_code: None,
            }
        }
        Err(err) => VerifyManifestResult {
            valid: false,
            bundle_epoch: None,
            revocation_epoch: None,
            agents: BTreeMap::new(),
            error_code: Some(err.code),
        },
    }
}
