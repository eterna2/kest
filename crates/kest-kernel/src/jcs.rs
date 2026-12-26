use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::types::{DenialCode, KernelError};

pub fn canonicalize_jcs(payload_json: &str) -> Result<Vec<u8>, KernelError> {
    let value: Value = serde_json::from_str(payload_json)
        .map_err(|e| KernelError::new(DenialCode::NonCanonicalPayload, e.to_string()))?;
    canonicalize_value(&value)
}

pub fn canonicalize_value(value: &Value) -> Result<Vec<u8>, KernelError> {
    serde_json_canonicalizer::to_vec(value)
        .map_err(|e| KernelError::new(DenialCode::NonCanonicalPayload, e.to_string()))
}

pub fn verify_jcs_canonical_bytes(raw_bytes: &[u8]) -> Result<Value, KernelError> {
    let value: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| KernelError::new(DenialCode::NonCanonicalPayload, e.to_string()))?;
    let canonical = canonicalize_value(&value)?;
    if canonical.as_slice() != raw_bytes {
        return Err(KernelError::new(
            DenialCode::NonCanonicalPayload,
            "JWS payload bytes do not match RFC 8785 JCS canonical form",
        ));
    }
    Ok(value)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn normalize_origin(origin: &str) -> Result<String, KernelError> {
    let trimmed = origin.trim().trim_end_matches('/');
    let (scheme_raw, authority_raw) = trimmed.split_once("://").ok_or_else(|| {
        KernelError::new(
            DenialCode::ManifestPopFailed,
            "HTTP origin must include scheme://host",
        )
    })?;
    let scheme = scheme_raw.trim().to_ascii_lowercase();
    let authority_lower = authority_raw.trim().to_ascii_lowercase();

    let default_port = match scheme.as_str() {
        "http" => Some(":80"),
        "https" => Some(":443"),
        _ => None,
    };

    let authority = match (default_port, authority_lower.rsplit_once(':')) {
        (Some(port_suffix), Some((host, port))) => {
            let expected_port = &port_suffix[1..];
            if port == expected_port && (!host.contains(':') || host.ends_with(']')) {
                host.to_string()
            } else {
                authority_lower
            }
        }
        _ => authority_lower,
    };

    Ok(format!("{scheme}://{authority}"))
}

pub fn compute_http_request_sha256(
    method: &str,
    origin: &str,
    path_query: &str,
    body_bytes: &[u8],
) -> Result<String, KernelError> {
    let method_norm = method.trim().to_ascii_uppercase();
    if method_norm.is_empty() {
        return Err(KernelError::new(
            DenialCode::ManifestPopFailed,
            "HTTP method cannot be empty",
        ));
    }
    let origin_norm = normalize_origin(origin)?;
    let pq_norm = match path_query.split_once('?') {
        Some((path, "")) => path,
        _ => path_query,
    };
    let body_sha256 = sha256_hex(body_bytes);

    let obj = json!({
        "method": method_norm,
        "origin": origin_norm,
        "path_query": pq_norm,
        "body_sha256": body_sha256,
    });
    let canonical = canonicalize_value(&obj)?;
    Ok(sha256_hex(&canonical))
}

pub const CANONICAL_MCP_DENIAL_RESULT_JSON: &str =
    r#"{"content":[{"text":"CAPABILITY_UNAVAILABLE","type":"text"}],"isError":true}"#;

pub fn strip_kest_mcp_meta(mut params: Value) -> Value {
    if let Value::Object(ref mut map) = params {
        let remove_meta = if let Some(Value::Object(meta)) = map.get_mut("_meta") {
            meta.remove("Kest-Lineage");
            meta.remove("Kest-PoP");
            meta.remove("Kest-Approval");
            meta.remove("Kest-Receipt");
            meta.is_empty()
        } else {
            false
        };
        if remove_meta {
            map.remove("_meta");
        }
    }
    params
}

pub fn compute_mcp_request_sha256(
    method: &str,
    target: &str,
    params_json: &str,
) -> Result<String, KernelError> {
    let raw_params: Value = serde_json::from_str(params_json).map_err(|e| {
        KernelError::new(
            DenialCode::McpHeaderBodyMismatch,
            format!("invalid MCP params JSON: {e}"),
        )
    })?;

    let canonical_params = strip_kest_mcp_meta(raw_params);

    let obj = json!({
        "method": method,
        "target": target,
        "params": canonical_params,
    });
    let canonical = canonicalize_value(&obj)?;
    Ok(sha256_hex(&canonical))
}

pub fn compute_mcp_response_sha256(result_json: &str) -> Result<(String, usize), KernelError> {
    let raw: Value = serde_json::from_str(result_json).map_err(|e| {
        KernelError::new(
            DenialCode::NonCanonicalPayload,
            format!("invalid MCP CallToolResult JSON: {e}"),
        )
    })?;
    let Some(obj) = raw.as_object() else {
        return Err(KernelError::new(
            DenialCode::NonCanonicalPayload,
            "MCP CallToolResult must be a JSON object",
        ));
    };

    let Some(content) = obj.get("content") else {
        return Err(KernelError::new(
            DenialCode::NonCanonicalPayload,
            "MCP CallToolResult missing required 'content' field",
        ));
    };
    if !content.is_array() {
        return Err(KernelError::new(
            DenialCode::NonCanonicalPayload,
            "MCP CallToolResult 'content' must be a JSON array",
        ));
    }

    let Some(is_error) = obj.get("isError") else {
        return Err(KernelError::new(
            DenialCode::NonCanonicalPayload,
            "MCP CallToolResult missing required 'isError' field",
        ));
    };
    if !is_error.is_boolean() {
        return Err(KernelError::new(
            DenialCode::NonCanonicalPayload,
            "MCP CallToolResult 'isError' must be a boolean",
        ));
    }

    let mut envelope = serde_json::Map::new();
    envelope.insert("content".to_string(), content.clone());
    envelope.insert("isError".to_string(), is_error.clone());

    if let Some(sc) = obj.get("structuredContent")
        && !sc.is_null()
    {
        envelope.insert("structuredContent".to_string(), sc.clone());
    }

    if let Some(meta_val) = obj.get("_meta")
        && !meta_val.is_null()
    {
        let Some(meta_obj) = meta_val.as_object() else {
            return Err(KernelError::new(
                DenialCode::NonCanonicalPayload,
                "MCP CallToolResult '_meta' must be a JSON object",
            ));
        };
        let mut cleaned_meta = meta_obj.clone();
        cleaned_meta.remove("Kest-Receipt");
        if !cleaned_meta.is_empty() {
            envelope.insert("_meta".to_string(), Value::Object(cleaned_meta));
        }
    }

    let canonical = canonicalize_value(&Value::Object(envelope))?;
    let canonical_len = canonical.len();
    Ok((sha256_hex(&canonical), canonical_len))
}
