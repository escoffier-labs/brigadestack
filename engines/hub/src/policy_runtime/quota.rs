//! Native handler for `POST /policy` action `quota-ingest`.
//!
//! Mirrors `fleet_hub_policy_api._quota_ingest` and `fleet_quota.ingest_observations`.

use super::{
    ApiErr, RTResult, fetch_current_tx, get_field, hex_sha256, parse_aware_iso_us, py_f64, py_i64,
    py_obj, sql_i64, sql_text, unknown_keys, valid_policy_identity, valid_policy_name,
};
use crate::policy::{Outcome, PyValue};
use crate::policy_doc;
use crate::wire;
use crate::writer::WriteTx;
use rusqlite::types::Value as SqlValue;

const QUOTA_SCHEMA: &str = "brigade.fleet_quota_observations.v1";
const QUOTA_SOURCES: [&str; 3] = ["crossusage-probe", "operator", "grokbot-export"];
const QUOTA_STATUSES: [&str; 4] = ["current", "unknown", "stale", "error"];
const WINDOW_UNITS: [&str; 2] = ["percent", "requests"];
const MAX_OBSERVATIONS: usize = 256;
const MAX_WINDOWS: usize = 32;
const MAX_RAW_BYTES: usize = 65_536;
const MAX_REASON: usize = 512;

const NAME_PATTERN_STR: &str = "^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$";
const IDENTITY_PATTERN_STR: &str = "^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$";

fn q_text(
    raw: Option<&PyValue>,
    where_: &str,
    optional: bool,
    limit: usize,
) -> Result<Option<String>, ApiErr> {
    let Some(raw) = raw else {
        return if optional {
            Ok(None)
        } else {
            Err(ApiErr::invalid(format!("fleet quota {where_} is required")))
        };
    };
    if matches!(raw, PyValue::Null) {
        return if optional {
            Ok(None)
        } else {
            Err(ApiErr::invalid(format!("fleet quota {where_} is required")))
        };
    }
    let Some(s) = raw.as_str() else {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be a string"
        )));
    };
    if s.is_empty() && !optional {
        return Err(ApiErr::invalid(format!("fleet quota {where_} is required")));
    }
    if policy_doc::char_len(s) > limit {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be at most {limit} characters"
        )));
    }
    if policy_doc::c0_or_del(s) {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must not contain control characters"
        )));
    }
    Ok(Some(s.to_string()))
}

fn q_name(raw: Option<&PyValue>, where_: &str) -> Result<String, ApiErr> {
    let v = q_text(raw, where_, false, policy_doc::MAX_TEXT)?.unwrap();
    if !valid_policy_name(&v) {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must match {NAME_PATTERN_STR}"
        )));
    }
    Ok(v)
}

fn q_identity(raw: Option<&PyValue>, where_: &str) -> Result<String, ApiErr> {
    let v = q_text(raw, where_, false, policy_doc::MAX_TEXT)?.unwrap();
    if !valid_policy_identity(&v) {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must match {IDENTITY_PATTERN_STR}"
        )));
    }
    Ok(v)
}

fn q_enum(raw: Option<&PyValue>, where_: &str, allowed: &[&str]) -> Result<String, ApiErr> {
    let v = q_text(raw, where_, false, policy_doc::MAX_TEXT)?.unwrap();
    if !allowed.contains(&v.as_str()) {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be one of: {}",
            allowed.join(", ")
        )));
    }
    Ok(v)
}

fn q_timestamp(
    raw: Option<&PyValue>,
    where_: &str,
    optional: bool,
) -> Result<Option<String>, ApiErr> {
    let Some(v) = q_text(raw, where_, optional, policy_doc::MAX_TEXT)? else {
        return Ok(None);
    };
    // Check if it parses at all vs lacks tzinfo.
    let parsed_any = crate::policy::parse_iso_us(&v);
    let parsed_aware = parse_aware_iso_us(&v);
    match (parsed_any, parsed_aware) {
        (None, _) => Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be an ISO-8601 timestamp"
        ))),
        (Some(_), None) => Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be timezone-aware"
        ))),
        (Some(_), Some(us)) => Ok(Some(wire::iso_us(us))),
    }
}

fn q_number(raw: Option<&PyValue>, where_: &str) -> Result<f64, ApiErr> {
    let Some(raw) = raw else {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be a finite number"
        )));
    };
    if matches!(raw, PyValue::Bool(_)) {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be a finite number"
        )));
    }
    let Some(v) = py_f64(raw) else {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be a finite number"
        )));
    };
    if !v.is_finite() {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be a finite number"
        )));
    }
    Ok(v)
}

fn q_int(raw: Option<&PyValue>, where_: &str, optional: bool) -> Result<Option<i64>, ApiErr> {
    let Some(raw) = raw else {
        return if optional {
            Ok(None)
        } else {
            Err(ApiErr::invalid(format!("fleet quota {where_} is required")))
        };
    };
    if matches!(raw, PyValue::Null) {
        return if optional {
            Ok(None)
        } else {
            Err(ApiErr::invalid(format!("fleet quota {where_} is required")))
        };
    }
    if !matches!(raw, PyValue::Int(_)) {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be an integer"
        )));
    }
    let n = py_i64(raw).unwrap();
    if n < 0 {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be a non-negative integer"
        )));
    }
    Ok(Some(n))
}

fn parse_window(raw: &PyValue, where_: &str) -> Result<PyValue, ApiErr> {
    let Some(obj) = raw.as_object() else {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be a JSON object"
        )));
    };
    let unknown = unknown_keys(
        obj,
        &[
            "window_id",
            "label",
            "used",
            "limit",
            "unit",
            "resets_at",
            "period_duration_ms",
        ],
    );
    if !unknown.is_empty() {
        return Err(ApiErr::invalid(format!(
            "unknown fleet quota {where_} field(s): {}",
            unknown.join(", ")
        )));
    }
    let used = q_number(get_field(obj, "used"), &format!("{where_}.used"))?;
    let limit = q_number(get_field(obj, "limit"), &format!("{where_}.limit"))?;
    let unit = q_text(
        get_field(obj, "unit"),
        &format!("{where_}.unit"),
        false,
        policy_doc::MAX_TEXT,
    )?
    .unwrap();
    if !WINDOW_UNITS.contains(&unit.as_str()) {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_}.unit must be one of: {}",
            WINDOW_UNITS.join(", ")
        )));
    }
    let window_id = q_name(get_field(obj, "window_id"), &format!("{where_}.window_id"))?;
    let label = q_text(
        get_field(obj, "label"),
        &format!("{where_}.label"),
        false,
        policy_doc::MAX_TEXT,
    )?
    .unwrap();
    let resets_at = q_timestamp(
        get_field(obj, "resets_at"),
        &format!("{where_}.resets_at"),
        true,
    )?;
    let period_duration_ms = q_int(
        get_field(obj, "period_duration_ms"),
        &format!("{where_}.period_duration_ms"),
        true,
    )?;
    Ok(py_obj(vec![
        ("window_id", PyValue::s(&window_id)),
        ("label", PyValue::s(&label)),
        ("used", PyValue::Float(used)),
        ("limit", PyValue::Float(limit)),
        ("unit", PyValue::s(&unit)),
        (
            "resets_at",
            resets_at.map(PyValue::Str).unwrap_or(PyValue::Null),
        ),
        (
            "period_duration_ms",
            period_duration_ms
                .map(PyValue::Int)
                .unwrap_or(PyValue::Null),
        ),
    ]))
}

struct ParsedObs {
    observation_id: String,
    account_id: String,
    pool_id: String,
    provider: String,
    source: String,
    source_ref: Option<String>,
    collected_at: String,
    provider_time: Option<String>,
    expires_at: Option<String>,
    status: String,
    reason: Option<String>,
    overrides_observation_id: Option<String>,
    value: PyValue,
}

fn parse_observation(raw: &PyValue, where_: &str) -> Result<ParsedObs, ApiErr> {
    let Some(obj) = raw.as_object() else {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_} must be a JSON object"
        )));
    };
    let unknown = unknown_keys(
        obj,
        &[
            "observation_id",
            "account_id",
            "pool_id",
            "provider",
            "source",
            "source_ref",
            "collected_at",
            "provider_time",
            "expires_at",
            "status",
            "windows",
            "reason",
            "overrides_observation_id",
        ],
    );
    if !unknown.is_empty() {
        return Err(ApiErr::invalid(format!(
            "unknown fleet quota {where_} field(s): {}",
            unknown.join(", ")
        )));
    }
    let source = q_enum(
        get_field(obj, "source"),
        &format!("{where_}.source"),
        &QUOTA_SOURCES,
    )?;
    let status = q_enum(
        get_field(obj, "status"),
        &format!("{where_}.status"),
        &QUOTA_STATUSES,
    )?;
    let reason = q_text(
        get_field(obj, "reason"),
        &format!("{where_}.reason"),
        true,
        MAX_REASON,
    )?;
    let overrides = q_text(
        get_field(obj, "overrides_observation_id"),
        &format!("{where_}.overrides_observation_id"),
        true,
        policy_doc::MAX_TEXT,
    )?;
    let expires_at = q_timestamp(
        get_field(obj, "expires_at"),
        &format!("{where_}.expires_at"),
        true,
    )?;
    let Some(windows_raw) = get_field(obj, "windows").and_then(PyValue::as_array) else {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_}.windows must be a list"
        )));
    };
    if windows_raw.len() > MAX_WINDOWS {
        return Err(ApiErr::invalid(format!(
            "fleet quota {where_}.windows must hold at most {MAX_WINDOWS} items"
        )));
    }
    let mut windows = Vec::with_capacity(windows_raw.len());
    for (idx, item) in windows_raw.iter().enumerate() {
        windows.push(parse_window(item, &format!("{where_}.windows[{idx}]"))?);
    }
    if source == "operator" {
        if reason.as_deref().unwrap_or("").is_empty() {
            return Err(ApiErr::invalid(format!(
                "fleet quota {where_}.reason is required for an operator correction"
            )));
        }
        if overrides.as_deref().unwrap_or("").is_empty() {
            return Err(ApiErr::invalid(format!(
                "fleet quota {where_}.overrides_observation_id is required for an operator correction"
            )));
        }
        if expires_at.as_deref().unwrap_or("").is_empty() {
            return Err(ApiErr::invalid(format!(
                "fleet quota {where_}.expires_at is required for an operator correction"
            )));
        }
    }
    let observation_id = q_identity(
        get_field(obj, "observation_id"),
        &format!("{where_}.observation_id"),
    )?;
    let account_id = q_identity(
        get_field(obj, "account_id"),
        &format!("{where_}.account_id"),
    )?;
    let pool_id = q_name(get_field(obj, "pool_id"), &format!("{where_}.pool_id"))?;
    let provider = q_name(get_field(obj, "provider"), &format!("{where_}.provider"))?;
    let source_ref = q_text(
        get_field(obj, "source_ref"),
        &format!("{where_}.source_ref"),
        true,
        policy_doc::MAX_TEXT,
    )?;
    let collected_at = q_timestamp(
        get_field(obj, "collected_at"),
        &format!("{where_}.collected_at"),
        false,
    )?
    .unwrap();
    let provider_time = q_timestamp(
        get_field(obj, "provider_time"),
        &format!("{where_}.provider_time"),
        true,
    )?;

    let value = py_obj(vec![
        ("observation_id", PyValue::s(&observation_id)),
        ("account_id", PyValue::s(&account_id)),
        ("pool_id", PyValue::s(&pool_id)),
        ("provider", PyValue::s(&provider)),
        ("source", PyValue::s(&source)),
        (
            "source_ref",
            source_ref
                .clone()
                .map(PyValue::Str)
                .unwrap_or(PyValue::Null),
        ),
        ("collected_at", PyValue::s(&collected_at)),
        (
            "provider_time",
            provider_time
                .clone()
                .map(PyValue::Str)
                .unwrap_or(PyValue::Null),
        ),
        (
            "expires_at",
            expires_at
                .clone()
                .map(PyValue::Str)
                .unwrap_or(PyValue::Null),
        ),
        ("status", PyValue::s(&status)),
        ("windows", PyValue::Array(windows)),
        (
            "reason",
            reason.clone().map(PyValue::Str).unwrap_or(PyValue::Null),
        ),
        (
            "overrides_observation_id",
            overrides.clone().map(PyValue::Str).unwrap_or(PyValue::Null),
        ),
    ]);

    Ok(ParsedObs {
        observation_id,
        account_id,
        pool_id,
        provider,
        source,
        source_ref,
        collected_at,
        provider_time,
        expires_at,
        status,
        reason,
        overrides_observation_id: overrides,
        value,
    })
}

fn parse_observations_envelope(raw: &PyValue) -> Result<Vec<ParsedObs>, ApiErr> {
    let parsed_doc: PyValue;
    let obj = match raw {
        PyValue::Str(s) => {
            if s.len() > MAX_RAW_BYTES {
                return Err(ApiErr::invalid(
                    "fleet quota document exceeded the size limit",
                ));
            }
            parsed_doc = crate::policy::parse_json(s)
                .map_err(|e| ApiErr::invalid(format!("invalid fleet quota JSON: {e}")))?;
            let Some(o) = parsed_doc.as_object() else {
                return Err(ApiErr::invalid(
                    "fleet quota document must be a JSON object",
                ));
            };
            o
        }
        PyValue::Object(o) => o.as_slice(),
        _ => {
            return Err(ApiErr::invalid(
                "fleet quota document must be a JSON object",
            ));
        }
    };
    let unknown = unknown_keys(obj, &["schema", "collected_at", "observations"]);
    if !unknown.is_empty() {
        return Err(ApiErr::invalid(format!(
            "unknown fleet quota document field(s): {}",
            unknown.join(", ")
        )));
    }
    if get_field(obj, "schema").and_then(PyValue::as_str) != Some(QUOTA_SCHEMA) {
        return Err(ApiErr::invalid(format!(
            "fleet quota field 'schema' must be '{QUOTA_SCHEMA}'"
        )));
    }
    let Some(obs_raw) = get_field(obj, "observations").and_then(PyValue::as_array) else {
        return Err(ApiErr::invalid(
            "fleet quota field 'observations' must be a list",
        ));
    };
    if obs_raw.len() > MAX_OBSERVATIONS {
        return Err(ApiErr::invalid(format!(
            "fleet quota field 'observations' must hold at most {MAX_OBSERVATIONS} items"
        )));
    }
    let mut observations = Vec::with_capacity(obs_raw.len());
    for (idx, item) in obs_raw.iter().enumerate() {
        observations.push(parse_observation(item, &format!("observations[{idx}]"))?);
    }
    let _ = q_timestamp(get_field(obj, "collected_at"), "collected_at", false)?;
    Ok(observations)
}

fn ensure_quota_schema_tx(tx: &dyn WriteTx, now_iso: &str) -> RTResult<()> {
    let has_table = !tx
        .query(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fleet_quota_observations'",
            &[],
        )?
        .is_empty();
    if !has_table {
        tx.execute(
            "CREATE TABLE IF NOT EXISTS fleet_quota_observations (\
                observation_id TEXT NOT NULL PRIMARY KEY,\
                account_id TEXT NOT NULL,\
                pool_id TEXT NOT NULL,\
                provider TEXT NOT NULL,\
                source TEXT NOT NULL,\
                source_ref TEXT,\
                collected_at TEXT NOT NULL,\
                provider_time TEXT,\
                expires_at TEXT,\
                status TEXT NOT NULL,\
                digest TEXT NOT NULL,\
                document TEXT NOT NULL,\
                raw TEXT NOT NULL,\
                overrides_observation_id TEXT,\
                reason TEXT,\
                created_at TEXT NOT NULL\
            )",
            &[],
        )?;
        tx.execute(
            "CREATE TABLE IF NOT EXISTS fleet_quota_meta (\
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\
                version INTEGER NOT NULL,\
                updated_at TEXT NOT NULL\
            )",
            &[],
        )?;
        tx.execute(
            "CREATE INDEX IF NOT EXISTS fleet_quota_observations_pool \
             ON fleet_quota_observations (pool_id, account_id)",
            &[],
        )?;
    }
    let exists = tx.query("SELECT 1 FROM fleet_quota_meta WHERE singleton=1", &[])?;
    if exists.is_empty() {
        tx.execute(
            "INSERT INTO fleet_quota_meta (singleton, version, updated_at) VALUES (1, 0, ?)",
            &[SqlValue::Text(now_iso.to_string())],
        )?;
    }
    Ok(())
}

/// `POST /policy` action `quota-ingest`
pub fn handle_quota_ingest(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: Option<&str>,
    is_admin: bool,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let mut env_fields: Vec<(String, PyValue)> = payload
        .iter()
        .filter(|(k, _)| k != "action")
        .cloned()
        .collect();
    let has_schema = get_field(&env_fields, "schema").is_some();
    let envelope = if !has_schema
        && get_field(payload, "document")
            .and_then(PyValue::as_object)
            .is_some()
    {
        get_field(payload, "document").unwrap().clone()
    } else if !has_schema && get_field(&env_fields, "observations").is_some() {
        let collected_at = get_field(&env_fields, "collected_at")
            .cloned()
            .unwrap_or(PyValue::Null);
        let observations = get_field(&env_fields, "observations")
            .cloned()
            .unwrap_or(PyValue::Null);
        py_obj(vec![
            ("schema", PyValue::s(QUOTA_SCHEMA)),
            ("collected_at", collected_at),
            ("observations", observations),
        ])
    } else {
        PyValue::Object(std::mem::take(&mut env_fields))
    };

    let observations = parse_observations_envelope(&envelope)?;
    let current = fetch_current_tx(tx)?;

    let pools = current
        .document
        .get("routing")
        .and_then(|r| r.get("quota_pools"))
        .and_then(PyValue::as_object)
        .unwrap_or(&[]);

    for obs in &observations {
        let Some((_, pool)) = pools.iter().find(|(k, _)| k == &obs.pool_id) else {
            return Err(ApiErr::invalid(format!(
                "quota pool {} is not configured",
                policy_doc::py_repr(&obs.pool_id)
            ))
            .into());
        };
        if !pool.is_object() {
            return Err(ApiErr::invalid(format!(
                "quota pool {} is not configured",
                policy_doc::py_repr(&obs.pool_id)
            ))
            .into());
        }
        let pool_account = pool.get("account_id").and_then(PyValue::as_str);
        let pool_provider = pool.get("provider").and_then(PyValue::as_str);
        if pool_account != Some(obs.account_id.as_str())
            || pool_provider != Some(obs.provider.as_str())
        {
            return Err(ApiErr::forbidden(
                "quota observation does not match the configured account",
            )
            .into());
        }
        if obs.source == "operator" {
            if !is_admin {
                return Err(ApiErr::forbidden(
                    "only the admin token may write an operator correction",
                )
                .into());
            }
        } else {
            let collector = pool.get("collector_node").and_then(PyValue::as_str);
            if caller_node.is_none() || collector != caller_node {
                return Err(ApiErr::forbidden(
                    "quota probe writes are limited to the configured collector node",
                )
                .into());
            }
        }
    }

    let now_iso = wire::iso_us(wire::epoch_us(clock));
    ensure_quota_schema_tx(tx, &now_iso)?;

    let mut accepted = 0i64;
    let mut duplicate = 0i64;
    for obs in &observations {
        let canonical = policy_doc::canonical_json(&obs.value);
        if canonical.len() > MAX_RAW_BYTES {
            return Err(ApiErr::invalid("fleet quota observation exceeded the size limit").into());
        }
        let digest = format!("sha256:{}", hex_sha256(canonical.as_bytes()));
        let existing = tx.query(
            "SELECT digest FROM fleet_quota_observations WHERE observation_id=?",
            &[SqlValue::Text(obs.observation_id.clone())],
        )?;
        if let Some(row) = existing.first() {
            let stored_digest = sql_text(&row[0]).unwrap_or_default();
            if stored_digest != digest {
                return Err(ApiErr::invalid(format!(
                    "fleet quota observation {} conflicts with stored content",
                    policy_doc::py_repr(&obs.observation_id)
                ))
                .into());
            }
            duplicate += 1;
            continue;
        }
        tx.execute(
            "INSERT INTO fleet_quota_observations (observation_id, account_id, pool_id, provider, source, \
             source_ref, collected_at, provider_time, expires_at, status, digest, document, raw, \
             overrides_observation_id, reason, created_at) VALUES \
             (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                SqlValue::Text(obs.observation_id.clone()),
                SqlValue::Text(obs.account_id.clone()),
                SqlValue::Text(obs.pool_id.clone()),
                SqlValue::Text(obs.provider.clone()),
                SqlValue::Text(obs.source.clone()),
                obs.source_ref
                    .clone()
                    .map(SqlValue::Text)
                    .unwrap_or(SqlValue::Null),
                SqlValue::Text(obs.collected_at.clone()),
                obs.provider_time
                    .clone()
                    .map(SqlValue::Text)
                    .unwrap_or(SqlValue::Null),
                obs.expires_at
                    .clone()
                    .map(SqlValue::Text)
                    .unwrap_or(SqlValue::Null),
                SqlValue::Text(obs.status.clone()),
                SqlValue::Text(digest),
                SqlValue::Text(canonical.clone()),
                SqlValue::Text(canonical),
                obs.overrides_observation_id
                    .clone()
                    .map(SqlValue::Text)
                    .unwrap_or(SqlValue::Null),
                obs.reason
                    .clone()
                    .map(SqlValue::Text)
                    .unwrap_or(SqlValue::Null),
                SqlValue::Text(now_iso.clone()),
            ],
        )?;
        accepted += 1;
    }

    if accepted > 0 {
        tx.execute(
            "UPDATE fleet_quota_meta SET version=version+?, updated_at=? WHERE singleton=1",
            &[SqlValue::Integer(accepted), SqlValue::Text(now_iso)],
        )?;
    }
    let ver_rows = tx.query(
        "SELECT version FROM fleet_quota_meta WHERE singleton=1",
        &[],
    )?;
    let version = ver_rows.first().and_then(|r| sql_i64(&r[0])).unwrap_or(0);

    Ok(Outcome::Json(
        200,
        py_obj(vec![
            ("accepted", PyValue::Int(accepted)),
            ("duplicate", PyValue::Int(duplicate)),
            ("version", PyValue::Int(version)),
        ]),
    ))
}
