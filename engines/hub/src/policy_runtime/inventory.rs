//! Native handler for `POST /policy` action `inventory-ingest`.
//!
//! Mirrors `fleet_hub_policy_api._ingest_inventory` and `fleet_model_inventory.ingest`.

use super::{
    ApiErr, RTResult, ensure_lazy_tx, fetch_current_tx, format_iso_z, get_field, hex_sha256,
    parse_aware_iso_us, py_obj, sql_text, text_field, unknown_keys,
};
use crate::policy::{Outcome, PyValue};
use crate::policy_doc;
use crate::wire;
use crate::writer::WriteTx;
use rusqlite::types::Value as SqlValue;
use std::collections::HashSet;

const PAYLOAD_SCHEMA: &str = "brigade.fleet_model_inventory.v1";
const DEFAULT_ALLOWED_SOURCES: [&str; 5] = [
    "cli:agy",
    "cli:opencode",
    "cli:cursor-agent",
    "cli:grok",
    "manual:browser",
];
const ALLOWED_PAYLOAD_KEYS: [&str; 13] = [
    "schema",
    "source",
    "provider",
    "harness",
    "account_id",
    "scope",
    "status",
    "captured_at",
    "expires_at",
    "models",
    "error_reason",
    "evidence_type",
    "operator",
];
const ALLOWED_MODEL_KEYS: [&str; 5] = [
    "model_id",
    "native_id",
    "state",
    "display_name",
    "description",
];
const KNOWN_ERROR_CODES: [&str; 23] = [
    "probe-failed",
    "probe-timed-out",
    "executable-not-found",
    "permission-denied",
    "command-not-allowed",
    "output-too-large",
    "unsupported-output-shape",
    "unsupported-harness-no-verified-live-model-list",
    "authentication-revoked",
    "authentication-required",
    "rate-limit-exceeded",
    "quota-exceeded",
    "network-unavailable",
    "same-instant-conflict",
    "inventory-expired",
    "divergent-read",
    "provider-error",
    "future-timestamp-beyond-skew",
    "invalid-timeout",
    "ambiguous-provider-coverage",
    "coverage-not-found",
    "provider-not-inventoried",
    "partial-inventory-cannot-prove-missing",
];

const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
const MAX_MODELS_COUNT: usize = 1000;
const MAX_STRING_LENGTH: usize = 1024;
const MAX_JSON_DEPTH: usize = 8;
const MAX_JSON_NODES: usize = 8192;
const DEFAULT_MAX_CLOCK_SKEW_SECONDS: f64 = 300.0;
const DEFAULT_MAX_TTL_SECONDS: f64 = 30.0 * 86400.0;

fn check_no_credential_urls(text: &str, field_name: &str) -> Result<(), ApiErr> {
    if text.contains("://") && text.contains('@') {
        if let Some((_, after)) = text.split_once("://") {
            let authority = after.split('/').next().unwrap_or("");
            if authority.contains('@') {
                return Err(ApiErr::invalid(format!(
                    "credential-bearing URL rejected in {field_name}"
                )));
            }
        }
    }
    Ok(())
}

fn validate_safe_string(value: Option<&PyValue>, name: &str) -> Result<String, ApiErr> {
    let Some(s) = value.and_then(PyValue::as_str) else {
        return Err(ApiErr::invalid(format!("{name} must be a string")));
    };
    if policy_doc::char_len(s) > MAX_STRING_LENGTH {
        return Err(ApiErr::invalid(format!(
            "{name} exceeds max length {MAX_STRING_LENGTH}"
        )));
    }
    if s.chars().any(|c| (c as u32) < 32 || (c as u32) == 127) {
        return Err(ApiErr::invalid(format!(
            "{name} contains forbidden control characters"
        )));
    }
    check_no_credential_urls(s, name)?;
    Ok(s.to_string())
}

fn validate_strict_json(val: &PyValue, depth: usize, nodes: &mut usize) -> Result<(), ApiErr> {
    *nodes += 1;
    if *nodes > MAX_JSON_NODES {
        return Err(ApiErr::invalid("JSON node count exceeds limit"));
    }
    if depth > MAX_JSON_DEPTH {
        return Err(ApiErr::invalid("JSON nesting depth exceeds limit"));
    }
    match val {
        PyValue::Null
        | PyValue::Bool(_)
        | PyValue::Int(_)
        | PyValue::UInt(_)
        | PyValue::BigInt(_) => Ok(()),
        PyValue::Float(f) => {
            if !f.is_finite() {
                return Err(ApiErr::invalid("non-finite float rejected"));
            }
            Ok(())
        }
        PyValue::Str(s) => {
            if policy_doc::char_len(s) > MAX_STRING_LENGTH {
                return Err(ApiErr::invalid("string value exceeds maximum length"));
            }
            if s.chars().any(|c| (c as u32) < 32 || (c as u32) == 127) {
                return Err(ApiErr::invalid("control character in string value"));
            }
            Ok(())
        }
        PyValue::Array(items) => {
            if items.len() > MAX_MODELS_COUNT {
                return Err(ApiErr::invalid("array length exceeds limit"));
            }
            for item in items {
                validate_strict_json(item, depth + 1, nodes)?;
            }
            Ok(())
        }
        PyValue::Object(pairs) => {
            for (k, v) in pairs {
                if policy_doc::char_len(k) > MAX_STRING_LENGTH {
                    return Err(ApiErr::invalid("object key exceeds maximum length"));
                }
                validate_strict_json(v, depth + 1, nodes)?;
            }
            Ok(())
        }
    }
}

fn parse_fmi_iso(raw: Option<&PyValue>, field_name: &str) -> Result<i64, ApiErr> {
    let Some(s) = raw.and_then(PyValue::as_str) else {
        return Err(ApiErr::invalid(format!(
            "{field_name} must be a non-empty ISO-8601 string"
        )));
    };
    let trimmed = wire::py_trim(s);
    if trimmed.is_empty() {
        return Err(ApiErr::invalid(format!(
            "{field_name} must be a non-empty ISO-8601 string"
        )));
    }
    let Some(us) = parse_aware_iso_us(trimmed) else {
        return Err(ApiErr::invalid(format!(
            "{field_name} must be a timezone-aware ISO-8601 timestamp"
        )));
    };
    Ok(us)
}

fn sanitize_error_reason(raw: Option<&PyValue>) -> String {
    if let Some(s) = raw.and_then(PyValue::as_str) {
        let trimmed = wire::py_trim(s);
        if KNOWN_ERROR_CODES.contains(&trimmed) {
            return trimmed.to_string();
        }
    }
    "provider-error".to_string()
}

fn sorted_py_json(val: &PyValue) -> String {
    match val {
        PyValue::Object(pairs) => {
            let mut sorted: Vec<(String, PyValue)> = pairs
                .iter()
                .map(|(k, v)| (k.clone(), sort_recursive(v)))
                .collect();
            sorted.sort_by(|(a, _), (b, _)| a.cmp(b));
            PyValue::Object(sorted).to_json()
        }
        other => sort_recursive(other).to_json(),
    }
}

fn sort_recursive(val: &PyValue) -> PyValue {
    match val {
        PyValue::Object(pairs) => {
            let mut sorted: Vec<(String, PyValue)> = pairs
                .iter()
                .map(|(k, v)| (k.clone(), sort_recursive(v)))
                .collect();
            sorted.sort_by(|(a, _), (b, _)| a.cmp(b));
            PyValue::Object(sorted)
        }
        PyValue::Array(items) => PyValue::Array(items.iter().map(sort_recursive).collect()),
        other => other.clone(),
    }
}

fn set_or_insert(obj: &mut Vec<(String, PyValue)>, key: &str, val: PyValue) {
    if let Some((_, slot)) = obj.iter_mut().find(|(k, _)| k == key) {
        *slot = val;
    } else {
        obj.push((key.to_string(), val));
    }
}

/// `POST /policy` action `inventory-ingest`
pub fn handle_inventory_ingest(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: Option<&str>,
    is_admin: bool,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let mut envelope: Vec<(String, PyValue)> = payload
        .iter()
        .filter(|(k, _)| k != "action")
        .cloned()
        .collect();
    if get_field(&envelope, "schema").is_none() {
        if let Some(doc_obj) = get_field(payload, "document").and_then(PyValue::as_object) {
            envelope = doc_obj.to_vec();
        }
    }

    let current = fetch_current_tx(tx)?;
    let collectors = current
        .document
        .get("routing")
        .and_then(|r| r.get("inventory_collectors"))
        .and_then(PyValue::as_object);
    let Some(collectors) = collectors.filter(|c| !c.is_empty()) else {
        return Err(ApiErr::forbidden("inventory collectors are not configured").into());
    };

    let provider = text_field(get_field(&envelope, "provider"), "provider", true)?.unwrap();
    let harness = match get_field(&envelope, "harness") {
        None | Some(PyValue::Null) => String::new(),
        Some(PyValue::Str(s)) => wire::py_trim(s).to_string(),
        Some(_) => {
            return Err(ApiErr::invalid("policy field 'harness' must be a string").into());
        }
    };
    let account_id = match get_field(&envelope, "account_id") {
        None | Some(PyValue::Null) => String::new(),
        Some(PyValue::Str(s)) => wire::py_trim(s).to_string(),
        Some(_) => {
            return Err(ApiErr::invalid("policy field 'account_id' must be a string").into());
        }
    };
    let claimed_source = get_field(&envelope, "source").and_then(PyValue::as_str);
    let claimed_ev = get_field(&envelope, "evidence_type").and_then(PyValue::as_str);
    let manual = claimed_source == Some("manual:browser") || claimed_ev == Some("manual_browser");

    let mut ingest_payload = envelope.clone();
    set_or_insert(&mut ingest_payload, "provider", PyValue::s(&provider));
    set_or_insert(&mut ingest_payload, "harness", PyValue::s(&harness));
    set_or_insert(&mut ingest_payload, "account_id", PyValue::s(&account_id));

    let match_collectors =
        |node_filter: Option<&str>, source_filter: Option<&str>| -> Vec<&PyValue> {
            let mut matched = Vec::new();
            for (_, rec) in collectors {
                if !rec.is_object() {
                    continue;
                }
                if rec.get("provider").and_then(PyValue::as_str) != Some(provider.as_str()) {
                    continue;
                }
                let r_harness = rec.get("harness").and_then(PyValue::as_str).unwrap_or("");
                let r_acct = rec
                    .get("account_id")
                    .and_then(PyValue::as_str)
                    .unwrap_or("");
                if r_harness != harness || r_acct != account_id {
                    continue;
                }
                if let Some(nf) = node_filter {
                    if rec.get("node_id").and_then(PyValue::as_str) != Some(nf) {
                        continue;
                    }
                }
                if let Some(sf) = source_filter {
                    if rec.get("source").and_then(PyValue::as_str) != Some(sf) {
                        continue;
                    }
                }
                matched.push(rec);
            }
            matched
        };

    let trusted_source: String;
    if manual {
        if !is_admin {
            return Err(ApiErr::forbidden(
                "manual:browser inventory is limited to the admin token",
            )
            .into());
        }
        let operator = get_field(&envelope, "operator")
            .and_then(PyValue::as_str)
            .map(wire::py_trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiErr::invalid("manual:browser inventory requires operator provenance")
            })?;
        let matched = match_collectors(None, Some("manual:browser"));
        if matched.is_empty() {
            return Err(ApiErr::forbidden(
                "inventory observation does not match the configured collector",
            )
            .into());
        }
        trusted_source = "manual:browser".to_string();
        // Mirror build_manual_browser_payload validation.
        let _ = validate_safe_string(Some(&PyValue::s(&provider)), "provider")?;
        let _ = validate_safe_string(Some(&PyValue::s(operator)), "operator")?;
        let _ = validate_safe_string(Some(&PyValue::s(&harness)), "harness")?;
        let _ = validate_safe_string(Some(&PyValue::s(&account_id)), "account_id")?;
        let cap_raw = get_field(&envelope, "captured_at")
            .and_then(PyValue::as_str)
            .unwrap_or("");
        let exp_raw = get_field(&envelope, "expires_at")
            .and_then(PyValue::as_str)
            .unwrap_or("");
        let _ = parse_fmi_iso(Some(&PyValue::s(cap_raw)), "captured_at")?;
        let _ = parse_fmi_iso(Some(&PyValue::s(exp_raw)), "expires_at")?;
        let scope_val = match get_field(&envelope, "scope") {
            None | Some(PyValue::Null) => PyValue::s("complete"),
            Some(v) => v.clone(),
        };
        let models_val = match get_field(&envelope, "models") {
            None | Some(PyValue::Null) => PyValue::Array(Vec::new()),
            Some(PyValue::Array(a)) => PyValue::Array(a.clone()),
            Some(v) => v.clone(),
        };
        set_or_insert(&mut ingest_payload, "schema", PyValue::s(PAYLOAD_SCHEMA));
        set_or_insert(&mut ingest_payload, "source", PyValue::s("manual:browser"));
        set_or_insert(&mut ingest_payload, "scope", scope_val);
        set_or_insert(&mut ingest_payload, "status", PyValue::s("ok"));
        set_or_insert(&mut ingest_payload, "captured_at", PyValue::s(cap_raw));
        set_or_insert(&mut ingest_payload, "expires_at", PyValue::s(exp_raw));
        set_or_insert(
            &mut ingest_payload,
            "evidence_type",
            PyValue::s("manual_browser"),
        );
        set_or_insert(&mut ingest_payload, "models", models_val);
        set_or_insert(&mut ingest_payload, "operator", PyValue::s(operator));
    } else {
        if is_admin || caller_node.is_none() {
            return Err(ApiErr::forbidden(
                "inventory probe writes are limited to the configured collector node",
            )
            .into());
        }
        let matched = match_collectors(caller_node, None);
        if matched.is_empty() {
            return Err(ApiErr::forbidden(
                "inventory observation does not match the configured collector",
            )
            .into());
        }
        let mut sources: HashSet<String> = HashSet::new();
        for rec in matched {
            if let Some(s) = rec.get("source").and_then(PyValue::as_str) {
                if !s.is_empty() {
                    sources.insert(s.to_string());
                }
            }
        }
        if sources.len() != 1 {
            return Err(ApiErr::invalid("inventory collector mapping is ambiguous").into());
        }
        trusted_source = sources.into_iter().next().unwrap();
        if trusted_source == "manual:browser" {
            return Err(ApiErr::forbidden(
                "manual:browser inventory is limited to the admin token",
            )
            .into());
        }
        set_or_insert(&mut ingest_payload, "source", PyValue::s(&trusted_source));
    }

    ensure_lazy_tx(tx, "fleet_model_inventory")?;
    ingest_tx(tx, &ingest_payload, &trusted_source, clock)
}

fn ingest_tx(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    trusted_source: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let payload_val = PyValue::Object(payload.to_vec());
    let mut nodes = 0usize;
    validate_strict_json(&payload_val, 0, &mut nodes)?;

    let unknown = unknown_keys(payload, &ALLOWED_PAYLOAD_KEYS);
    if !unknown.is_empty() {
        return Err(ApiErr::invalid("unknown keys in payload").into());
    }

    let raw_bytes = sorted_py_json(&payload_val);
    if raw_bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(ApiErr::invalid(format!(
            "payload size {} bytes exceeds limit {MAX_PAYLOAD_BYTES}",
            raw_bytes.len()
        ))
        .into());
    }

    if !DEFAULT_ALLOWED_SOURCES.contains(&trusted_source) {
        return Err(ApiErr::forbidden("trusted_source is not in allowed sources").into());
    }
    if get_field(payload, "source").and_then(PyValue::as_str) != Some(trusted_source) {
        return Err(
            ApiErr::forbidden("payload source does not match caller trusted_source").into(),
        );
    }
    if get_field(payload, "schema").and_then(PyValue::as_str) != Some(PAYLOAD_SCHEMA) {
        return Err(ApiErr::invalid("invalid payload schema").into());
    }

    let provider = wire::py_trim(&validate_safe_string(
        get_field(payload, "provider"),
        "provider",
    )?)
    .to_string();
    if provider.is_empty() {
        return Err(ApiErr::invalid("provider must be a non-empty string").into());
    }
    let harness = match get_field(payload, "harness") {
        None | Some(PyValue::Null) => String::new(),
        Some(v) => wire::py_trim(&validate_safe_string(Some(v), "harness")?).to_string(),
    };
    let account_id = match get_field(payload, "account_id") {
        None | Some(PyValue::Null) => String::new(),
        Some(v) => wire::py_trim(&validate_safe_string(Some(v), "account_id")?).to_string(),
    };

    let scope = match get_field(payload, "scope").and_then(PyValue::as_str) {
        Some(s @ ("complete" | "partial")) => s.to_string(),
        _ => return Err(ApiErr::invalid("scope must be either 'complete' or 'partial'").into()),
    };
    let status = match get_field(payload, "status").and_then(PyValue::as_str) {
        Some(s @ ("ok" | "error")) => s.to_string(),
        _ => return Err(ApiErr::invalid("status must be either 'ok' or 'error'").into()),
    };

    let now_us = wire::epoch_us(clock);
    let captured_us = parse_fmi_iso(get_field(payload, "captured_at"), "captured_at")?;
    let expires_us = parse_fmi_iso(get_field(payload, "expires_at"), "expires_at")?;

    if (captured_us - now_us) as f64 / 1_000_000.0 > DEFAULT_MAX_CLOCK_SKEW_SECONDS {
        return Err(ApiErr::invalid(
            "captured_at cannot be in the future beyond allowed clock skew",
        )
        .into());
    }
    if expires_us < captured_us {
        return Err(
            ApiErr::invalid("expires_at must be greater than or equal to captured_at").into(),
        );
    }
    if (expires_us - captured_us) as f64 / 1_000_000.0 > DEFAULT_MAX_TTL_SECONDS {
        return Err(ApiErr::invalid("expires_at exceeds maximum allowed TTL").into());
    }

    let captured_iso = format_iso_z(captured_us);
    let expires_iso = format_iso_z(expires_us);

    let expected_evidence_type = match trusted_source {
        "manual:browser" => "manual_browser",
        "cli:opencode" => "catalog",
        _ => "cli_probe",
    };
    if let Some(ev) = get_field(payload, "evidence_type") {
        if !matches!(ev, PyValue::Null) {
            let Some(ev_str) = ev.as_str() else {
                return Err(ApiErr::invalid("evidence_type must be a string").into());
            };
            if ev_str != expected_evidence_type {
                return Err(ApiErr::invalid("evidence_type is not permitted for source").into());
            }
        }
    }
    let evidence_type = expected_evidence_type;

    let mut canonical_models: Vec<(String, String, PyValue)> = Vec::new();
    let mut error_reason: Option<String> = None;

    if status == "ok" {
        let Some(models_raw) = get_field(payload, "models").and_then(PyValue::as_array) else {
            return Err(ApiErr::invalid("models must be a list for status 'ok'").into());
        };
        if models_raw.len() > MAX_MODELS_COUNT {
            return Err(
                ApiErr::invalid(format!("models count exceeds limit {MAX_MODELS_COUNT}")).into(),
            );
        }
        let mut seen: HashSet<String> = HashSet::new();
        for (idx, item) in models_raw.iter().enumerate() {
            match item {
                PyValue::Str(_) => {
                    let s = wire::py_trim(&validate_safe_string(
                        Some(item),
                        &format!("models[{idx}]"),
                    )?)
                    .to_string();
                    if s.is_empty() {
                        continue;
                    }
                    if !seen.insert(s.clone()) {
                        return Err(ApiErr::invalid("duplicate model id in models list").into());
                    }
                    let obj = py_obj(vec![
                        ("description", PyValue::s("")),
                        ("display_name", PyValue::s(&s)),
                        ("model_id", PyValue::s(&s)),
                        ("native_id", PyValue::s(&s)),
                        ("state", PyValue::s("available")),
                    ]);
                    canonical_models.push((s.clone(), s, obj));
                }
                PyValue::Object(m_obj) => {
                    let unk = unknown_keys(m_obj, &ALLOWED_MODEL_KEYS);
                    if !unk.is_empty() {
                        return Err(ApiErr::invalid(format!(
                            "unknown keys in models[{idx}] record"
                        ))
                        .into());
                    }
                    let mid = wire::py_trim(&validate_safe_string(
                        get_field(m_obj, "model_id"),
                        &format!("models[{idx}].model_id"),
                    )?)
                    .to_string();
                    if mid.is_empty() {
                        return Err(ApiErr::invalid(format!(
                            "models[{idx}].model_id cannot be empty"
                        ))
                        .into());
                    }
                    if !seen.insert(mid.clone()) {
                        return Err(ApiErr::invalid("duplicate model id in models list").into());
                    }
                    let nid_raw = match get_field(m_obj, "native_id") {
                        Some(PyValue::Str(s)) if !s.is_empty() => PyValue::s(s),
                        None | Some(PyValue::Null) => PyValue::s(&mid),
                        Some(v) => v.clone(),
                    };
                    let nid = wire::py_trim(&validate_safe_string(
                        Some(&nid_raw),
                        &format!("models[{idx}].native_id"),
                    )?)
                    .to_string();
                    let mstate = match get_field(m_obj, "state") {
                        None | Some(PyValue::Null) => "available",
                        Some(PyValue::Str(s)) if s.is_empty() => "available",
                        Some(PyValue::Str(s))
                            if matches!(s.as_str(), "available" | "retired" | "blocked") =>
                        {
                            s.as_str()
                        }
                        _ => {
                            return Err(ApiErr::invalid(format!(
                                "invalid state at models[{idx}].state"
                            ))
                            .into());
                        }
                    };
                    let dname_raw = match get_field(m_obj, "display_name") {
                        Some(PyValue::Str(s)) if !s.is_empty() => PyValue::s(s),
                        None | Some(PyValue::Null) => PyValue::s(&mid),
                        Some(v) => v.clone(),
                    };
                    let dname = wire::py_trim(&validate_safe_string(
                        Some(&dname_raw),
                        &format!("models[{idx}].display_name"),
                    )?)
                    .to_string();
                    let desc_raw = match get_field(m_obj, "description") {
                        None | Some(PyValue::Null) => PyValue::s(""),
                        Some(v) => v.clone(),
                    };
                    let desc = wire::py_trim(&validate_safe_string(
                        Some(&desc_raw),
                        &format!("models[{idx}].description"),
                    )?)
                    .to_string();
                    let obj = py_obj(vec![
                        ("description", PyValue::s(&desc)),
                        ("display_name", PyValue::s(&dname)),
                        ("model_id", PyValue::s(&mid)),
                        ("native_id", PyValue::s(&nid)),
                        ("state", PyValue::s(mstate)),
                    ]);
                    canonical_models.push((mid, nid, obj));
                }
                _ => {
                    return Err(ApiErr::invalid(format!(
                        "models[{idx}] must be a string or mapping"
                    ))
                    .into());
                }
            }
        }
        canonical_models.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    } else {
        error_reason = Some(sanitize_error_reason(get_field(payload, "error_reason")));
    }

    let models_arr = PyValue::Array(canonical_models.into_iter().map(|(_, _, v)| v).collect());
    let measurement = py_obj(vec![
        ("account_id", PyValue::s(&account_id)),
        ("captured_at", PyValue::s(&captured_iso)),
        (
            "error_reason",
            error_reason
                .as_deref()
                .map(PyValue::s)
                .unwrap_or(PyValue::Null),
        ),
        ("evidence_type", PyValue::s(evidence_type)),
        ("expires_at", PyValue::s(&expires_iso)),
        ("harness", PyValue::s(&harness)),
        ("models", models_arr.clone()),
        ("provider", PyValue::s(&provider)),
        ("schema", PyValue::s(PAYLOAD_SCHEMA)),
        ("scope", PyValue::s(&scope)),
        ("source", PyValue::s(trusted_source)),
        ("status", PyValue::s(&status)),
    ]);

    let measurement_canonical = policy_doc::canonical_json(&measurement);
    let observation_id = hex_sha256(measurement_canonical.as_bytes());
    let models_json = models_arr.to_json();
    let created_at_iso = format_iso_z(now_us);

    let existing_obs = tx.query(
        "SELECT observation_id, source, provider, harness, account_id, \
         scope, status, captured_at, expires_at, models_json, \
         error_reason, evidence_type \
         FROM fleet_model_inventory_observations WHERE observation_id = ?",
        &[SqlValue::Text(observation_id.clone())],
    )?;
    if let Some(ex) = existing_obs.first() {
        let same = sql_text(&ex[1]).as_deref() == Some(trusted_source)
            && sql_text(&ex[2]).as_deref() == Some(provider.as_str())
            && sql_text(&ex[3]).as_deref() == Some(harness.as_str())
            && sql_text(&ex[4]).as_deref() == Some(account_id.as_str())
            && sql_text(&ex[5]).as_deref() == Some(scope.as_str())
            && sql_text(&ex[6]).as_deref() == Some(status.as_str())
            && sql_text(&ex[7]).as_deref() == Some(captured_iso.as_str())
            && sql_text(&ex[8]).as_deref() == Some(expires_iso.as_str())
            && sql_text(&ex[9]).as_deref() == Some(models_json.as_str())
            && sql_text(&ex[10]) == error_reason
            && sql_text(&ex[11]).as_deref() == Some(evidence_type);
        if !same {
            return Err(ApiErr::invalid(format!(
                "observation hash collision detected on id {observation_id}"
            ))
            .into());
        }
    } else {
        tx.execute(
            "INSERT INTO fleet_model_inventory_observations (\
                observation_id, source, provider, harness, account_id,\
                scope, status, captured_at, expires_at, models_json,\
                error_reason, evidence_type, created_at\
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                SqlValue::Text(observation_id.clone()),
                SqlValue::Text(trusted_source.to_string()),
                SqlValue::Text(provider.clone()),
                SqlValue::Text(harness.clone()),
                SqlValue::Text(account_id.clone()),
                SqlValue::Text(scope.clone()),
                SqlValue::Text(status.clone()),
                SqlValue::Text(captured_iso.clone()),
                SqlValue::Text(expires_iso.clone()),
                SqlValue::Text(models_json.clone()),
                error_reason
                    .clone()
                    .map(SqlValue::Text)
                    .unwrap_or(SqlValue::Null),
                SqlValue::Text(evidence_type.to_string()),
                SqlValue::Text(created_at_iso.clone()),
            ],
        )?;
    }

    let cur_proj = tx.query(
        "SELECT observation_id, captured_at, status, models_json, error_reason, scope \
         FROM fleet_model_inventory_projections \
         WHERE provider = ? AND harness = ? AND account_id = ?",
        &[
            SqlValue::Text(provider.clone()),
            SqlValue::Text(harness.clone()),
            SqlValue::Text(account_id.clone()),
        ],
    )?;

    let projection_action = if cur_proj.is_empty() {
        tx.execute(
            "INSERT INTO fleet_model_inventory_projections (\
                provider, harness, account_id, observation_id, source,\
                scope, status, captured_at, expires_at, models_json,\
                error_reason, evidence_type, updated_at\
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                SqlValue::Text(provider.clone()),
                SqlValue::Text(harness.clone()),
                SqlValue::Text(account_id.clone()),
                SqlValue::Text(observation_id.clone()),
                SqlValue::Text(trusted_source.to_string()),
                SqlValue::Text(scope),
                SqlValue::Text(status.clone()),
                SqlValue::Text(captured_iso),
                SqlValue::Text(expires_iso),
                SqlValue::Text(models_json),
                error_reason.map(SqlValue::Text).unwrap_or(SqlValue::Null),
                SqlValue::Text(evidence_type.to_string()),
                SqlValue::Text(created_at_iso),
            ],
        )?;
        "created"
    } else {
        let row = &cur_proj[0];
        let cur_obs_id = sql_text(&row[0]).unwrap_or_default();
        let cur_cap_str = sql_text(&row[1]).unwrap_or_default();
        let cur_status = sql_text(&row[2]).unwrap_or_default();
        let cur_cap_us = parse_fmi_iso(
            Some(&PyValue::s(&cur_cap_str)),
            "current projection captured_at",
        )?;

        let update_proj = |tx: &dyn WriteTx| -> RTResult<()> {
            tx.execute(
                "UPDATE fleet_model_inventory_projections \
                 SET observation_id = ?, source = ?, scope = ?, status = ?, \
                 captured_at = ?, expires_at = ?, models_json = ?, \
                 error_reason = ?, evidence_type = ?, updated_at = ? \
                 WHERE provider = ? AND harness = ? AND account_id = ?",
                &[
                    SqlValue::Text(observation_id.clone()),
                    SqlValue::Text(trusted_source.to_string()),
                    SqlValue::Text(scope.clone()),
                    SqlValue::Text(status.clone()),
                    SqlValue::Text(captured_iso.clone()),
                    SqlValue::Text(expires_iso.clone()),
                    SqlValue::Text(models_json.clone()),
                    error_reason
                        .clone()
                        .map(SqlValue::Text)
                        .unwrap_or(SqlValue::Null),
                    SqlValue::Text(evidence_type.to_string()),
                    SqlValue::Text(created_at_iso.clone()),
                    SqlValue::Text(provider.clone()),
                    SqlValue::Text(harness.clone()),
                    SqlValue::Text(account_id.clone()),
                ],
            )?;
            Ok(())
        };

        if cur_status == "conflict" {
            if captured_us <= cur_cap_us {
                "conflict_marked_unknown"
            } else {
                update_proj(tx)?;
                "superseded"
            }
        } else if captured_us < cur_cap_us {
            "ignored_older_snapshot"
        } else if captured_us == cur_cap_us {
            if observation_id == cur_obs_id {
                "idempotent"
            } else {
                tx.execute(
                    "UPDATE fleet_model_inventory_projections \
                     SET status = 'conflict', error_reason = 'same-instant-conflict', \
                     models_json = '[]', updated_at = ? \
                     WHERE provider = ? AND harness = ? AND account_id = ?",
                    &[
                        SqlValue::Text(created_at_iso),
                        SqlValue::Text(provider.clone()),
                        SqlValue::Text(harness.clone()),
                        SqlValue::Text(account_id.clone()),
                    ],
                )?;
                "conflict_marked_unknown"
            }
        } else {
            update_proj(tx)?;
            "superseded"
        }
    };

    Ok(Outcome::Json(
        200,
        py_obj(vec![
            ("observation_id", PyValue::s(&observation_id)),
            ("provider", PyValue::s(&provider)),
            ("harness", PyValue::s(&harness)),
            ("account_id", PyValue::s(&account_id)),
            ("status", PyValue::s(&status)),
            ("projection_action", PyValue::s(projection_action)),
        ]),
    ))
}
