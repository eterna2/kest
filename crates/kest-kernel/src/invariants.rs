use std::collections::{BTreeMap, BTreeSet};

use crate::types::{DenialCode, EffectiveLimits};

pub const KEST_INVARIANT_PREFIX: &str = "kest:invariant:";

#[derive(Debug, Clone)]
pub struct ToolInvariantInput<'a> {
    pub session_is_locked: bool,
    pub observed_zones: &'a [String],
    pub coi_locks: &'a BTreeMap<String, String>,
    pub zone_to_coi: &'a BTreeMap<String, String>,
    pub effective_limits: &'a EffectiveLimits,
    pub allowed_tools: &'a BTreeSet<String>,
    pub allowed_zones: &'a BTreeSet<String>,
    pub allowed_egress_classes: &'a BTreeSet<String>,
    pub allowed_mutation_classes: &'a BTreeSet<String>,
    pub tool_id: &'a str,
    pub egress_class: &'a str,
    pub mutation_class: &'a str,
    pub resolved_zone: Option<&'a str>,
    pub scope_taints: &'a BTreeSet<String>,
    pub is_enforce_mode: bool,
    pub has_valid_approval: bool,
}

fn invariant_reason(code: DenialCode) -> Vec<String> {
    vec![format!("{KEST_INVARIANT_PREFIX}{}", code.as_str())]
}

pub fn has_conflicting_observed_zones(
    observed_zones: &[String],
    zone_to_coi: &BTreeMap<String, String>,
) -> bool {
    let mut first_per_group: BTreeMap<&str, &str> = BTreeMap::new();
    for z in observed_zones {
        if let Some(group) = zone_to_coi.get(z.as_str()) {
            match first_per_group.get(group.as_str()) {
                Some(&prev) if prev != z.as_str() => return true,
                _ => {
                    first_per_group.insert(group.as_str(), z.as_str());
                }
            }
        }
    }
    false
}

fn apply_approval_hard_ceiling(
    invariant: DenialCode,
    has_valid_approval: bool,
) -> (DenialCode, Vec<String>) {
    if has_valid_approval && invariant != DenialCode::ConfusedDeputyBlock {
        (
            DenialCode::ApprovalCannotOverrideInvariant,
            invariant_reason(invariant),
        )
    } else {
        (invariant, invariant_reason(invariant))
    }
}

pub fn check_tool_invariants(
    input: &ToolInvariantInput<'_>,
) -> Result<(), (DenialCode, Vec<String>)> {
    if input.session_is_locked
        || (input.is_enforce_mode
            && has_conflicting_observed_zones(input.observed_zones, input.zone_to_coi))
    {
        return Err(apply_approval_hard_ceiling(
            DenialCode::SessionLocked,
            input.has_valid_approval,
        ));
    }

    let _ = input.effective_limits;
    let zone_ok = match input.resolved_zone {
        Some(z) => input.allowed_zones.contains(z),
        None => true,
    };
    if !input.allowed_tools.contains(input.tool_id)
        || !input.allowed_egress_classes.contains(input.egress_class)
        || !input
            .allowed_mutation_classes
            .contains(input.mutation_class)
        || !zone_ok
    {
        return Err(apply_approval_hard_ceiling(
            DenialCode::ManifestCeilingExceeded,
            input.has_valid_approval,
        ));
    }

    if let Some(z) = input.resolved_zone
        && let Some(coi_group) = input.zone_to_coi.get(z)
    {
        let lock_conflict = input
            .coi_locks
            .get(coi_group)
            .is_some_and(|locked| locked.as_str() != z);
        let observed_conflict = input
            .observed_zones
            .iter()
            .any(|oz| input.zone_to_coi.get(oz.as_str()) == Some(coi_group) && oz.as_str() != z);
        if lock_conflict || observed_conflict {
            return Err(apply_approval_hard_ceiling(
                DenialCode::ChineseWallConflict,
                input.has_valid_approval,
            ));
        }
    }

    let has_untrusted = input.scope_taints.contains("untrusted_input");
    let has_sensitive = input.scope_taints.contains("sensitive_data");

    if has_untrusted && input.mutation_class == "privileged_mutation" && !input.has_valid_approval {
        return Err((
            DenialCode::ConfusedDeputyBlock,
            invariant_reason(DenialCode::ConfusedDeputyBlock),
        ));
    }

    if has_untrusted && has_sensitive && input.egress_class != "none" {
        return Err(apply_approval_hard_ceiling(
            DenialCode::LethalTrifectaBlock,
            input.has_valid_approval,
        ));
    }

    Ok(())
}

pub fn check_handoff_invariants(
    session_is_locked: bool,
    child_authorized: bool,
    remaining_depth: u8,
) -> Result<(), (DenialCode, Vec<String>)> {
    if session_is_locked {
        return Err((
            DenialCode::SessionLocked,
            invariant_reason(DenialCode::SessionLocked),
        ));
    }
    if !child_authorized {
        return Err((
            DenialCode::SubagentUncharted,
            invariant_reason(DenialCode::SubagentUncharted),
        ));
    }
    if remaining_depth == 0 {
        return Err((
            DenialCode::MaxDepthExceeded,
            invariant_reason(DenialCode::MaxDepthExceeded),
        ));
    }
    Ok(())
}
