//! Workspace intent for Tier 0 application (`memory_reflect_policy.py`).

use std::path::Path;

use serde_json::{Value, json};

use super::io::{self, ReflectIoError};
use super::preflight::preflight_payload;

pub const PATH: &str = ".brigade/memory/reflect/policy.json";
pub const SCHEMA: &str = "brigade.memory-reflect-policy.v1";
pub const CLASSES: &[&str] = &[
    "append_evidence",
    "merge_exact_duplicates",
    "anchor_blocks",
];

pub fn default_policy() -> Value {
    json!({
        "schema": SCHEMA,
        "auto_apply": true,
        "tier0_op_classes": CLASSES,
    })
}

pub fn load(target: &Path) -> Result<Value, ReflectIoError> {
    let obj = io::read_object(&target.join(PATH), false)?;
    let valid_keys = obj.len() == 3
        && obj.contains_key("schema")
        && obj.contains_key("auto_apply")
        && obj.contains_key("tier0_op_classes");
    let schema_ok = obj.get("schema").and_then(Value::as_str) == Some(SCHEMA);
    let auto_ok = obj.get("auto_apply").and_then(Value::as_bool).is_some();
    let classes_ok = obj
        .get("tier0_op_classes")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .all(|v| v.as_str().is_some_and(|s| CLASSES.contains(&s)))
        });
    if !(valid_keys && schema_ok && auto_ok && classes_ok) {
        return Err(ReflectIoError::Invalid("invalid reflect policy".into()));
    }
    Ok(Value::Object(obj))
}

pub fn set_enabled(target: &Path, enabled: bool) -> Result<Value, ReflectIoError> {
    let path = target.join(PATH);
    let mut value = match load(target) {
        Ok(v) => v,
        Err(ReflectIoError::NotFound(_)) => default_policy(),
        Err(err) => {
            if enabled && path.exists() {
                return Err(err);
            }
            default_policy()
        }
    };
    if let Some(map) = value.as_object_mut() {
        map.insert("auto_apply".into(), Value::Bool(enabled));
    }
    io::atomic_replace(&path, &io::json_bytes(&value))?;
    Ok(value)
}

pub fn allowed(target: &Path, op_types: &[&str]) -> Option<&'static str> {
    let value = match load(target) {
        Ok(v) => v,
        Err(_) => return Some("reflect_policy_unavailable"),
    };
    if !value
        .get("auto_apply")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Some("auto_apply_disabled");
    }
    let classes: Vec<&str> = value
        .get("tier0_op_classes")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if op_types.iter().any(|t| !classes.contains(t)) {
        return Some("class_disabled");
    }
    None
}

pub fn local_fallback(target: &Path, candidates: &[Value]) -> Vec<Value> {
    let mut results = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let Some(cid) = candidate.get("candidate_id").and_then(Value::as_str) else {
            continue;
        };
        let reason = allowed(target, &[]);
        let checks = if reason.is_some() {
            Value::Array(Vec::new())
        } else {
            preflight_payload(target, cid, None)
                .get("checks")
                .cloned()
                .unwrap_or_else(|| Value::Array(Vec::new()))
        };
        results.push(json!({
            "candidate_id": cid,
            "state": "pending",
            "reason": reason.unwrap_or("local_authority_unbound"),
            "checks": checks,
        }));
    }
    results
}
