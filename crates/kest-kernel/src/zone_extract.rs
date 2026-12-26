use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::types::{DenialCode, KernelError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseInspectResult {
    Clean {
        observed_zones: Vec<String>,
        effective_zone: Option<String>,
    },
    Conflict {
        observed_zones: Vec<String>,
        denial_code: DenialCode,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PointerSegment {
    Wildcard,
    Key(String),
}

fn unescape_rfc6901_token(raw: &str) -> Result<String, KernelError> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => {
                    return Err(KernelError::new(
                        DenialCode::ManifestSignatureInvalid,
                        format!("invalid RFC 6901 escape in pointer segment '{raw}'"),
                    ));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_pointer_segments(
    pointer: &str,
    allow_single_wildcard: bool,
) -> Result<Vec<PointerSegment>, KernelError> {
    if !pointer.starts_with('/') || pointer == "/" {
        return Err(KernelError::new(
            DenialCode::ManifestSignatureInvalid,
            format!("pointer '{pointer}' must start with '/' and be non-empty"),
        ));
    }
    let mut wildcards = 0usize;
    let mut segments = Vec::new();
    for raw_seg in pointer[1..].split('/') {
        if raw_seg == "*" {
            wildcards += 1;
            if !allow_single_wildcard || wildcards > 1 {
                return Err(KernelError::new(
                    DenialCode::ManifestSignatureInvalid,
                    format!("pointer '{pointer}' has invalid '*' wildcard segment"),
                ));
            }
            segments.push(PointerSegment::Wildcard);
        } else {
            let unescaped = unescape_rfc6901_token(raw_seg)?;
            segments.push(PointerSegment::Key(unescaped));
        }
    }
    Ok(segments)
}

pub fn validate_precall_pointer(pointer: &str) -> Result<(), KernelError> {
    parse_pointer_segments(pointer, false).map(|_| ())
}

pub fn validate_response_pointer(pointer: &str) -> Result<(), KernelError> {
    parse_pointer_segments(pointer, true).map(|_| ())
}

fn traverse_exact<'a>(mut current: &'a Value, segments: &[PointerSegment]) -> Option<&'a Value> {
    for seg in segments {
        let PointerSegment::Key(key) = seg else {
            return None;
        };
        match current {
            Value::Object(map) => {
                current = map.get(key)?;
            }
            Value::Array(arr) => {
                let idx: usize = key.parse().ok()?;
                current = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

pub fn extract_precall_zone(
    pointer: &str,
    args_json: &Value,
    zone_map: &BTreeMap<String, String>,
) -> Result<Option<String>, KernelError> {
    let segments = parse_pointer_segments(pointer, false)?;
    match traverse_exact(args_json, &segments) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw_val)) => zone_map.get(raw_val).cloned().map(Some).ok_or_else(|| {
            KernelError::new(
                DenialCode::ManifestCeilingExceeded,
                format!("unmapped pre-call zone value '{raw_val}'"),
            )
        }),
        Some(_) => Err(KernelError::new(
            DenialCode::ManifestCeilingExceeded,
            "pre-call zone argument must be a string or null",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn inspect_two_phase_response(
    pointer: &str,
    zone_map: &BTreeMap<String, String>,
    coi_locks: &BTreeMap<String, String>,
    observed_zones_history: &[String],
    zone_to_coi: &BTreeMap<String, String>,
    pre_scoped_zone: Option<&str>,
    max_response_bytes: usize,
    response_bytes: &[u8],
) -> ResponseInspectResult {
    if response_bytes.len() > max_response_bytes {
        return ResponseInspectResult::Conflict {
            observed_zones: Vec::new(),
            denial_code: DenialCode::ResponseSizeExceeded,
        };
    }

    let Ok(root) = serde_json::from_slice::<Value>(response_bytes) else {
        return ResponseInspectResult::Conflict {
            observed_zones: Vec::new(),
            denial_code: DenialCode::UntaggedMultitenantResponse,
        };
    };

    let Ok(segments) = parse_pointer_segments(pointer, true) else {
        return ResponseInspectResult::Conflict {
            observed_zones: Vec::new(),
            denial_code: DenialCode::UntaggedMultitenantResponse,
        };
    };

    let mut mapped_zones = BTreeSet::new();

    if let Some(wc_pos) = segments
        .iter()
        .position(|s| matches!(s, PointerSegment::Wildcard))
    {
        let prefix = &segments[..wc_pos];
        let suffix = &segments[wc_pos + 1..];
        let Some(Value::Array(items)) = traverse_exact(&root, prefix) else {
            return ResponseInspectResult::Conflict {
                observed_zones: Vec::new(),
                denial_code: DenialCode::UntaggedMultitenantResponse,
            };
        };

        if items.is_empty() {
            if let Some(pre) = pre_scoped_zone {
                return ResponseInspectResult::Clean {
                    observed_zones: Vec::new(),
                    effective_zone: Some(pre.to_string()),
                };
            }
            return ResponseInspectResult::Conflict {
                observed_zones: Vec::new(),
                denial_code: DenialCode::UntaggedMultitenantResponse,
            };
        }

        for item in items {
            let Some(Value::String(raw_id)) = traverse_exact(item, suffix) else {
                return ResponseInspectResult::Conflict {
                    observed_zones: mapped_zones.into_iter().collect(),
                    denial_code: DenialCode::UntaggedMultitenantResponse,
                };
            };
            let Some(zone) = zone_map.get(raw_id) else {
                return ResponseInspectResult::Conflict {
                    observed_zones: mapped_zones.into_iter().collect(),
                    denial_code: DenialCode::UntaggedMultitenantResponse,
                };
            };
            mapped_zones.insert(zone.clone());
        }
    } else {
        let Some(Value::String(raw_id)) = traverse_exact(&root, &segments) else {
            return ResponseInspectResult::Conflict {
                observed_zones: Vec::new(),
                denial_code: DenialCode::UntaggedMultitenantResponse,
            };
        };
        let Some(zone) = zone_map.get(raw_id) else {
            return ResponseInspectResult::Conflict {
                observed_zones: Vec::new(),
                denial_code: DenialCode::UntaggedMultitenantResponse,
            };
        };
        mapped_zones.insert(zone.clone());
    }

    let observed_zones: Vec<String> = mapped_zones.iter().cloned().collect();

    let heterogeneous = mapped_zones.len() > 1;
    let mismatches_prescope =
        pre_scoped_zone.is_some_and(|pre| mapped_zones.iter().any(|z| z.as_str() != pre));
    let coi_conflict = mapped_zones.iter().any(|z| {
        zone_to_coi
            .get(z)
            .and_then(|grp| coi_locks.get(grp))
            .is_some_and(|locked| locked != z)
    });
    let observed_conflict = mapped_zones.iter().any(|z| {
        zone_to_coi.get(z).is_some_and(|grp| {
            observed_zones_history
                .iter()
                .any(|oz| zone_to_coi.get(oz) == Some(grp) && oz != z)
        })
    });

    if heterogeneous || mismatches_prescope || coi_conflict || observed_conflict {
        return ResponseInspectResult::Conflict {
            observed_zones,
            denial_code: DenialCode::PostResponseZoneViolation,
        };
    }

    ResponseInspectResult::Clean {
        effective_zone: observed_zones
            .first()
            .cloned()
            .or_else(|| pre_scoped_zone.map(String::from)),
        observed_zones,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn inspect_mcp_two_phase_response(
    result_json: &str,
    pointer: &str,
    zone_map: &BTreeMap<String, String>,
    coi_locks: &BTreeMap<String, String>,
    observed_zones_history: &[String],
    zone_to_coi: &BTreeMap<String, String>,
    pre_scoped_zone: Option<&str>,
    max_response_bytes: usize,
) -> ResponseInspectResult {
    let Ok((_sha, canonical_len)) = crate::jcs::compute_mcp_response_sha256(result_json) else {
        return ResponseInspectResult::Conflict {
            observed_zones: Vec::new(),
            denial_code: DenialCode::UntaggedMultitenantResponse,
        };
    };
    if canonical_len > max_response_bytes {
        return ResponseInspectResult::Conflict {
            observed_zones: Vec::new(),
            denial_code: DenialCode::ResponseSizeExceeded,
        };
    }

    let Ok(root) = serde_json::from_str::<Value>(result_json) else {
        return ResponseInspectResult::Conflict {
            observed_zones: Vec::new(),
            denial_code: DenialCode::UntaggedMultitenantResponse,
        };
    };
    let structured = root.get("structuredContent").filter(|v| !v.is_null());
    let Some(content_arr) = root.get("content").and_then(Value::as_array) else {
        return ResponseInspectResult::Conflict {
            observed_zones: Vec::new(),
            denial_code: DenialCode::UntaggedMultitenantResponse,
        };
    };

    let mut text_blocks = Vec::with_capacity(content_arr.len());
    for block in content_arr {
        let Some(obj) = block.as_object() else {
            return ResponseInspectResult::Conflict {
                observed_zones: Vec::new(),
                denial_code: DenialCode::UntaggedMultitenantResponse,
            };
        };
        if obj.get("type").and_then(Value::as_str) != Some("text") {
            return ResponseInspectResult::Conflict {
                observed_zones: Vec::new(),
                denial_code: DenialCode::UntaggedMultitenantResponse,
            };
        }
        let Some(text_str) = obj.get("text").and_then(Value::as_str) else {
            return ResponseInspectResult::Conflict {
                observed_zones: Vec::new(),
                denial_code: DenialCode::UntaggedMultitenantResponse,
            };
        };
        text_blocks.push(text_str);
    }

    if structured.is_none() && content_arr.is_empty() {
        return ResponseInspectResult::Conflict {
            observed_zones: Vec::new(),
            denial_code: DenialCode::UntaggedMultitenantResponse,
        };
    }

    let mut all_observed = BTreeSet::new();
    let mut had_conflict = false;

    if let Some(sc) = structured {
        // mcp>=2.0 wraps `-> str` tool outputs as `{"result": "<json>"}`.
        // Inspect the inner string only when `structuredContent` has the exact single key
        // `"result"` holding a string and the pointer does not target `/result`.
        let wrapped_str = if pointer != "/result"
            && !pointer.starts_with("/result/")
            && let Some(obj) = sc.as_object()
            && obj.len() == 1
            && let Some(Value::String(inner)) = obj.get("result")
        {
            Some(inner.as_bytes())
        } else {
            None
        };
        let owned_sc_bytes;
        let sc_bytes: &[u8] = if let Some(inner_b) = wrapped_str {
            inner_b
        } else {
            let Ok(bytes) = serde_json::to_vec(sc) else {
                return ResponseInspectResult::Conflict {
                    observed_zones: Vec::new(),
                    denial_code: DenialCode::UntaggedMultitenantResponse,
                };
            };
            owned_sc_bytes = bytes;
            &owned_sc_bytes
        };
        match inspect_two_phase_response(
            pointer,
            zone_map,
            coi_locks,
            observed_zones_history,
            zone_to_coi,
            pre_scoped_zone,
            usize::MAX,
            sc_bytes,
        ) {
            ResponseInspectResult::Clean { observed_zones, .. } => {
                all_observed.extend(observed_zones);
            }
            ResponseInspectResult::Conflict {
                observed_zones,
                denial_code: DenialCode::UntaggedMultitenantResponse,
            } => {
                all_observed.extend(observed_zones);
                return ResponseInspectResult::Conflict {
                    observed_zones: all_observed.into_iter().collect(),
                    denial_code: DenialCode::UntaggedMultitenantResponse,
                };
            }
            ResponseInspectResult::Conflict { observed_zones, .. } => {
                all_observed.extend(observed_zones);
                had_conflict = true;
            }
        }
    }

    for text_str in text_blocks {
        match inspect_two_phase_response(
            pointer,
            zone_map,
            coi_locks,
            observed_zones_history,
            zone_to_coi,
            pre_scoped_zone,
            usize::MAX,
            text_str.as_bytes(),
        ) {
            ResponseInspectResult::Clean { observed_zones, .. } => {
                all_observed.extend(observed_zones);
            }
            ResponseInspectResult::Conflict {
                observed_zones,
                denial_code: DenialCode::UntaggedMultitenantResponse,
            } => {
                all_observed.extend(observed_zones);
                return ResponseInspectResult::Conflict {
                    observed_zones: all_observed.into_iter().collect(),
                    denial_code: DenialCode::UntaggedMultitenantResponse,
                };
            }
            ResponseInspectResult::Conflict { observed_zones, .. } => {
                all_observed.extend(observed_zones);
                had_conflict = true;
            }
        }
    }

    let observed_zones: Vec<String> = all_observed.iter().cloned().collect();
    let heterogeneous = all_observed.len() > 1;
    let mismatches_prescope =
        pre_scoped_zone.is_some_and(|pre| all_observed.iter().any(|z| z.as_str() != pre));
    let coi_conflict = all_observed.iter().any(|z| {
        zone_to_coi
            .get(z)
            .and_then(|grp| coi_locks.get(grp))
            .is_some_and(|locked| locked != z)
    });
    let observed_conflict = all_observed.iter().any(|z| {
        zone_to_coi.get(z).is_some_and(|grp| {
            observed_zones_history
                .iter()
                .any(|oz| zone_to_coi.get(oz) == Some(grp) && oz != z)
        })
    });

    if had_conflict || heterogeneous || mismatches_prescope || coi_conflict || observed_conflict {
        return ResponseInspectResult::Conflict {
            observed_zones,
            denial_code: DenialCode::PostResponseZoneViolation,
        };
    }

    ResponseInspectResult::Clean {
        effective_zone: observed_zones
            .first()
            .cloned()
            .or_else(|| pre_scoped_zone.map(String::from)),
        observed_zones,
    }
}
