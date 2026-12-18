use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use serde_json::{Map, Value};

use crate::types::{DenialCode, KernelError};

const MAX_CONTAINER_DEPTH: usize = 4;
const MAX_ENUM_COUNT: usize = 64;
const MAX_ENUM_BYTES: usize = 64;
const MAX_PATTERN_CHARS: usize = 64;
const MAX_RUNTIME_PATTERN_BYTES: usize = 256;
const MAX_ARRAY_ITEMS: usize = 32;

const FORBIDDEN_KEYWORDS: &[&str] = &[
    "$ref",
    "$defs",
    "definitions",
    "oneOf",
    "anyOf",
    "allOf",
    "not",
    "patternProperties",
    "unevaluatedProperties",
    "additionalItems",
];

#[derive(Debug, Clone)]
pub enum CompiledQuarantineSchema {
    Boolean,
    Integer {
        minimum: i64,
        maximum: i64,
    },
    Number {
        minimum: f64,
        maximum: f64,
    },
    StringEnum {
        allowed: BTreeSet<String>,
    },
    StringPattern {
        pattern: String,
        regex: Regex,
    },
    Array {
        max_items: usize,
        items: Box<CompiledQuarantineSchema>,
    },
    Object {
        properties: BTreeMap<String, CompiledQuarantineSchema>,
        required: BTreeSet<String>,
    },
}

fn unsafe_schema(msg: impl Into<String>) -> KernelError {
    KernelError::new(DenialCode::UnsafeQuarantineSchema, msg)
}

fn upward_rejected(msg: impl Into<String>) -> KernelError {
    KernelError::new(DenialCode::UpwardTaintRejected, msg)
}

pub fn compile_quarantine_schema(
    schema_json: &Value,
) -> Result<CompiledQuarantineSchema, KernelError> {
    compile_node(schema_json, 1)
}

fn compile_node(
    schema_json: &Value,
    next_depth: usize,
) -> Result<CompiledQuarantineSchema, KernelError> {
    let obj = schema_json
        .as_object()
        .ok_or_else(|| unsafe_schema("quarantine schema node must be an object"))?;

    for forbidden in FORBIDDEN_KEYWORDS {
        if obj.contains_key(*forbidden) {
            return Err(unsafe_schema(format!(
                "forbidden schema keyword '{forbidden}'"
            )));
        }
    }

    let ty = obj.get("type").and_then(Value::as_str).ok_or_else(|| {
        unsafe_schema("quarantine schema must specify scalar or container 'type'")
    })?;

    match ty {
        "boolean" => Ok(CompiledQuarantineSchema::Boolean),
        "integer" => compile_integer(obj),
        "number" => compile_number(obj),
        "string" => compile_string(obj),
        "array" => compile_array(obj, next_depth),
        "object" => compile_object(obj, next_depth),
        other => Err(unsafe_schema(format!("unsupported schema type '{other}'"))),
    }
}

fn compile_integer(obj: &Map<String, Value>) -> Result<CompiledQuarantineSchema, KernelError> {
    let min_val = obj
        .get("minimum")
        .and_then(Value::as_i64)
        .ok_or_else(|| unsafe_schema("integer schema requires integer minimum"))?;
    let max_val = obj
        .get("maximum")
        .and_then(Value::as_i64)
        .ok_or_else(|| unsafe_schema("integer schema requires integer maximum"))?;
    if min_val > max_val {
        return Err(unsafe_schema("integer minimum exceeds maximum"));
    }
    Ok(CompiledQuarantineSchema::Integer {
        minimum: min_val,
        maximum: max_val,
    })
}

fn compile_number(obj: &Map<String, Value>) -> Result<CompiledQuarantineSchema, KernelError> {
    let min_val = obj
        .get("minimum")
        .and_then(Value::as_f64)
        .ok_or_else(|| unsafe_schema("number schema requires finite minimum"))?;
    let max_val = obj
        .get("maximum")
        .and_then(Value::as_f64)
        .ok_or_else(|| unsafe_schema("number schema requires finite maximum"))?;
    if !min_val.is_finite() || !max_val.is_finite() || min_val > max_val {
        return Err(unsafe_schema(
            "number bounds must be finite with minimum <= maximum",
        ));
    }
    Ok(CompiledQuarantineSchema::Number {
        minimum: min_val,
        maximum: max_val,
    })
}

fn compile_string(obj: &Map<String, Value>) -> Result<CompiledQuarantineSchema, KernelError> {
    if let Some(enum_val) = obj.get("enum") {
        if obj.contains_key("pattern") {
            return Err(unsafe_schema("string schema cannot mix enum and pattern"));
        }
        let arr = enum_val
            .as_array()
            .ok_or_else(|| unsafe_schema("enum must be an array"))?;
        if arr.is_empty() || arr.len() > MAX_ENUM_COUNT {
            return Err(unsafe_schema("enum must contain 1..=64 items"));
        }
        let mut allowed = BTreeSet::new();
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| unsafe_schema("enum entries must be strings"))?;
            if s.is_empty() || s.len() > MAX_ENUM_BYTES {
                return Err(unsafe_schema("enum entry must be 1..=64 bytes"));
            }
            allowed.insert(s.to_string());
        }
        return Ok(CompiledQuarantineSchema::StringEnum { allowed });
    }

    let pat = obj
        .get("pattern")
        .and_then(Value::as_str)
        .ok_or_else(|| unsafe_schema("string schema must specify enum or anchored pattern"))?;
    if pat.chars().count() > MAX_PATTERN_CHARS {
        return Err(unsafe_schema("string pattern exceeds 64 chars"));
    }
    if !pat.starts_with('^') || !pat.ends_with('$') {
        return Err(unsafe_schema("string pattern must be anchored with ^...$"));
    }
    if has_top_level_alternation(pat) {
        return Err(unsafe_schema(
            "top-level '|' alternation bypasses ^...$ anchoring",
        ));
    }
    if matches!(
        pat,
        "^.*$" | "^.+$" | "^(?:.*)$" | "^(?:.+)$" | "^[\\s\\S]*$" | "^[\\s\\S]+$"
    ) {
        return Err(unsafe_schema("trivial wildcard patterns are forbidden"));
    }
    let regex =
        Regex::new(pat).map_err(|e| unsafe_schema(format!("invalid regex pattern: {e}")))?;
    if regex.is_match("\x00\n<arbitrary-unconstrained-prose>")
        || regex.is_match("arbitrary!@#prose\t123")
    {
        return Err(unsafe_schema("pattern must not accept unconstrained prose"));
    }

    Ok(CompiledQuarantineSchema::StringPattern {
        pattern: pat.to_string(),
        regex,
    })
}

fn has_top_level_alternation(pat: &str) -> bool {
    let mut paren_depth = 0usize;
    let mut in_class = false;
    let mut escaped = false;
    for ch in pat.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '[' && !in_class {
            in_class = true;
            continue;
        }
        if ch == ']' && in_class {
            in_class = false;
            continue;
        }
        if !in_class {
            match ch {
                '(' => paren_depth += 1,
                ')' => paren_depth = paren_depth.saturating_sub(1),
                '|' if paren_depth == 0 => return true,
                _ => {}
            }
        }
    }
    false
}

fn compile_array(
    obj: &Map<String, Value>,
    depth: usize,
) -> Result<CompiledQuarantineSchema, KernelError> {
    if depth > MAX_CONTAINER_DEPTH {
        return Err(unsafe_schema("container nesting depth exceeds 4"));
    }
    let max_items_u64 = obj
        .get("maxItems")
        .and_then(Value::as_u64)
        .ok_or_else(|| unsafe_schema("array schema requires maxItems"))?;
    if max_items_u64 == 0 || max_items_u64 > MAX_ARRAY_ITEMS as u64 {
        return Err(unsafe_schema("array maxItems must be 1..=32"));
    }
    let max_items = max_items_u64 as usize;
    let items_json = obj
        .get("items")
        .ok_or_else(|| unsafe_schema("array schema requires homogeneous 'items'"))?;
    if items_json.is_array() {
        return Err(unsafe_schema("tuple array 'items' is unsupported"));
    }
    let compiled_items = compile_node(items_json, depth + 1)?;
    Ok(CompiledQuarantineSchema::Array {
        max_items,
        items: Box::new(compiled_items),
    })
}

fn compile_object(
    obj: &Map<String, Value>,
    depth: usize,
) -> Result<CompiledQuarantineSchema, KernelError> {
    if depth > MAX_CONTAINER_DEPTH {
        return Err(unsafe_schema("container nesting depth exceeds 4"));
    }
    if obj.get("additionalProperties") != Some(&Value::Bool(false)) {
        return Err(unsafe_schema(
            "object schema must set additionalProperties: false",
        ));
    }
    let props_obj = obj
        .get("properties")
        .and_then(Value::as_object)
        .ok_or_else(|| unsafe_schema("object schema requires 'properties'"))?;

    let mut properties = BTreeMap::new();
    for (k, prop_schema) in props_obj {
        properties.insert(k.clone(), compile_node(prop_schema, depth + 1)?);
    }

    let mut required = BTreeSet::new();
    if let Some(req_val) = obj.get("required") {
        let req_arr = req_val
            .as_array()
            .ok_or_else(|| unsafe_schema("'required' must be an array of strings"))?;
        for r in req_arr {
            let key = r
                .as_str()
                .ok_or_else(|| unsafe_schema("'required' entries must be strings"))?;
            if !properties.contains_key(key) {
                return Err(unsafe_schema(format!(
                    "'required' field '{key}' missing from properties"
                )));
            }
            required.insert(key.to_string());
        }
    }

    Ok(CompiledQuarantineSchema::Object {
        properties,
        required,
    })
}

pub fn validate_quarantine_value(
    schema: &CompiledQuarantineSchema,
    value: &Value,
) -> Result<(), KernelError> {
    match schema {
        CompiledQuarantineSchema::Boolean => {
            if value.is_boolean() {
                Ok(())
            } else {
                Err(upward_rejected("expected boolean"))
            }
        }
        CompiledQuarantineSchema::Integer { minimum, maximum } => {
            let n = value
                .as_i64()
                .ok_or_else(|| upward_rejected("expected integer within i64 bounds"))?;
            if n < *minimum || n > *maximum {
                return Err(upward_rejected("integer out of bounds"));
            }
            Ok(())
        }
        CompiledQuarantineSchema::Number { minimum, maximum } => {
            if value.is_boolean() {
                return Err(upward_rejected("expected number"));
            }
            let n = value
                .as_f64()
                .ok_or_else(|| upward_rejected("expected finite number"))?;
            if !n.is_finite() || n < *minimum || n > *maximum {
                return Err(upward_rejected("number out of bounds"));
            }
            Ok(())
        }
        CompiledQuarantineSchema::StringEnum { allowed } => {
            let s = value
                .as_str()
                .ok_or_else(|| upward_rejected("expected enum string"))?;
            if !allowed.contains(s) {
                return Err(upward_rejected("string value not in allowed enum"));
            }
            Ok(())
        }
        CompiledQuarantineSchema::StringPattern { pattern: _, regex } => {
            let s = value
                .as_str()
                .ok_or_else(|| upward_rejected("expected pattern string"))?;
            if s.len() > MAX_RUNTIME_PATTERN_BYTES || !regex.is_match(s) {
                return Err(upward_rejected(
                    "string violates length cap or anchored pattern",
                ));
            }
            Ok(())
        }
        CompiledQuarantineSchema::Array { max_items, items } => {
            let arr = value
                .as_array()
                .ok_or_else(|| upward_rejected("expected array"))?;
            if arr.len() > *max_items {
                return Err(upward_rejected("array exceeds maxItems"));
            }
            for elem in arr {
                validate_quarantine_value(items, elem)?;
            }
            Ok(())
        }
        CompiledQuarantineSchema::Object {
            properties,
            required,
        } => {
            let map = value
                .as_object()
                .ok_or_else(|| upward_rejected("expected object"))?;
            for req in required {
                if !map.contains_key(req) {
                    return Err(upward_rejected(format!("missing required field '{req}'")));
                }
            }
            for (k, v) in map {
                let prop_schema = properties
                    .get(k)
                    .ok_or_else(|| upward_rejected(format!("unexpected property '{k}'")))?;
                validate_quarantine_value(prop_schema, v)?;
            }
            Ok(())
        }
    }
}
