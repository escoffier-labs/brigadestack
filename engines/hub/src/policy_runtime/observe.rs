//! Native handlers for `telemetry-observe`, `projects-observe`, and `t3-observe`.
//!
//! Mirrors:
//! - `fleet_hub_routing.observe_machine`
//! - `fleet_node_projects.observe_projects`
//! - `fleet_t3_health.observe_t3`

use super::{
    ApiErr, RTResult, ensure_lazy_tx, fetch_current_tx, get_field, hex_sha256, machine_for_node,
    parse_aware_iso_us, py_i64, py_obj, routing_bounded, routing_ratio, routing_string_list,
    sql_f64, sql_i64, sql_text, unknown_keys,
};
use crate::policy::{self, Outcome, PyValue};
use crate::policy_doc;
use crate::wire;
use crate::writer::WriteTx;
use rusqlite::types::Value as SqlValue;
use std::collections::{BTreeMap, HashMap};

const MAX_FUTURE_SECONDS: f64 = 300.0;
const MAX_JSON: usize = 65_536;
const TELEMETRY_STATUSES: [&str; 5] = ["available", "busy", "draining", "unavailable", "unknown"];
const CREDENTIAL_STATES: [&str; 4] = ["ok", "missing", "stale", "error"];
const CENTER_URL_KEY_PREFIX: &str = "fleet-center-url:";
const RUNNER_KEY_PREFIX: &str = "fleet-github-runners:";
const MAX_CENTER_URL_LENGTH: usize = 2048;
const MAX_RUNNERS: usize = 8;
const RUNNER_FUTURE_SKEW_SECONDS: f64 = 5.0;

const MAX_PROJECTS: usize = 2_000;
const MAX_ID_CHARS: usize = 512;
const MAX_PROJECT_ID_CHARS: usize = 128;
pub(crate) const MAX_ENVIRONMENT_ID_CHARS: usize = 256;

const T3_FIELDS: [&str; 3] = ["node_id", "ok", "memory_used"];

fn dump_routing_json(value: &PyValue) -> Result<String, ApiErr> {
    let rendered = policy_doc::canonical_json(value);
    if rendered.len() > MAX_JSON {
        return Err(ApiErr::invalid(
            "fleet routing payload exceeded the size limit",
        ));
    }
    Ok(rendered)
}

/// `fleet_center_links.validate_center_url`
pub fn validate_center_url(raw: Option<&PyValue>) -> Option<String> {
    let value = raw.and_then(PyValue::as_str)?;
    if value.is_empty() || value.len() > MAX_CENTER_URL_LENGTH {
        return None;
    }
    if value.bytes().any(|b| b <= 32 || b >= 127) {
        return None;
    }
    if value.contains('\\') || value.contains('?') || value.contains('#') {
        return None;
    }
    let lower = value.to_ascii_lowercase();
    let rest = if lower.starts_with("https://") {
        &value[8..]
    } else if lower.starts_with("http://") {
        &value[7..]
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty()
        || authority.contains('%')
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
        || authority.matches(':').count() > 1
    {
        return None;
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if let Some(p) = port {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u32 = p.parse().ok()?;
        if !(1..=65535).contains(&n) {
            return None;
        }
    }
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return None;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return None;
        }
    }
    let last = *labels.last()?;
    if is_browser_number(last) {
        return None;
    }
    // Bad percent escape in path: `%` not followed by two hex digits.
    let pbytes = path.as_bytes();
    for i in 0..pbytes.len() {
        if pbytes[i] == b'%'
            && (i + 2 >= pbytes.len()
                || !pbytes[i + 1].is_ascii_hexdigit()
                || !pbytes[i + 2].is_ascii_hexdigit())
        {
            return None;
        }
    }
    Some(value.to_string())
}

fn is_browser_number(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let lower = label.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        return hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn machine_center_url_tx(tx: &dyn WriteTx, node_id: &str) -> RTResult<Option<String>> {
    let ids_json = PyValue::Array(vec![PyValue::s(node_id)]).to_json();
    let rows = tx.query(
        "SELECT telemetry.node_id, CASE WHEN json_valid(meta.value) THEN \
         CASE WHEN json_extract(meta.value, '$[0]') = telemetry.observed_id \
         THEN json_extract(meta.value, '$[1]') END END \
         FROM json_each(?) AS ids \
         CROSS JOIN fleet_machine_telemetry AS telemetry ON telemetry.node_id=ids.value \
         CROSS JOIN hub_meta AS meta ON meta.key=? || telemetry.node_id",
        &[
            SqlValue::Text(ids_json),
            SqlValue::Text(CENTER_URL_KEY_PREFIX.to_string()),
        ],
    )?;
    for row in rows {
        if sql_text(&row[0]).as_deref() == Some(node_id) {
            if let Some(raw) = sql_text(&row[1]) {
                return Ok(validate_center_url(Some(&PyValue::Str(raw))));
            }
        }
    }
    Ok(None)
}

fn store_machine_center_url_tx(
    tx: &dyn WriteTx,
    node_id: &str,
    observed_id: &str,
    center_url: Option<&str>,
) -> RTResult<()> {
    let key = format!("{CENTER_URL_KEY_PREFIX}{node_id}");
    if let Some(url) = center_url {
        let val = PyValue::Array(vec![PyValue::s(observed_id), PyValue::s(url)]).to_json();
        tx.execute(
            "INSERT INTO hub_meta (key, value) VALUES (?, ?) \
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            &[SqlValue::Text(key), SqlValue::Text(val)],
        )?;
    } else {
        tx.execute("DELETE FROM hub_meta WHERE key=?", &[SqlValue::Text(key)])?;
    }
    Ok(())
}

// --- GitHub runner samples (`fleet_machine_runners.store_samples`) ---

fn runner_text(raw: Option<&PyValue>, limit: usize) -> Option<String> {
    let s = raw.and_then(PyValue::as_str)?;
    if s.is_empty() || policy_doc::char_len(s) > limit {
        return None;
    }
    if s.chars().any(is_unicode_control_category) {
        return None;
    }
    Some(s.to_string())
}

fn is_unicode_control_category(c: char) -> bool {
    c.is_control()
        || matches!(
            c as u32,
            0x00AD
                | 0x061C
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x206F
                | 0xFEFF
        )
}

fn runner_provider_id(raw: Option<&PyValue>) -> Option<i64> {
    let v = raw?;
    if !matches!(v, PyValue::Int(_)) {
        return None;
    }
    let n = py_i64(v)?;
    if n >= 1 { Some(n) } else { None }
}

fn runner_name_ok(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b' ' | b'/' | b'-'))
}

fn runner_utc_sample(raw: Option<&PyValue>) -> Option<(String, i64)> {
    let s = raw.and_then(PyValue::as_str)?;
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    // Check `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)`
    let (body, tz_ok) = if let Some(b) = s.strip_suffix('Z') {
        (b, true)
    } else {
        let b = s.strip_suffix("+00:00")?;
        (b, true)
    };
    if !tz_ok {
        return None;
    }
    let (base, frac) = match body.split_once('.') {
        Some((b, f)) => (b, Some(f)),
        None => (body, None),
    };
    let bb = base.as_bytes();
    if bb.len() != 19
        || bb[4] != b'-'
        || bb[7] != b'-'
        || bb[10] != b'T'
        || bb[13] != b':'
        || bb[16] != b':'
    {
        return None;
    }
    if !bb
        .iter()
        .enumerate()
        .all(|(i, c)| matches!(i, 4 | 7 | 10 | 13 | 16) || c.is_ascii_digit())
    {
        return None;
    }
    if let Some(f) = frac {
        if f.is_empty() || f.len() > 6 || !f.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    let us = policy::parse_iso_us(s)?;
    let normalized = super::format_iso_z(us);
    Some((normalized, us))
}

fn ci_repo_name(raw: Option<&PyValue>) -> Option<String> {
    let s = raw.and_then(PyValue::as_str)?;
    let trimmed = wire::py_trim(s);
    let (owner, repo) = trimmed.split_once('/')?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return None;
    }
    let ok = |part: &str| {
        !part.is_empty()
            && part.len() <= 100
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !ok(owner) || !ok(repo) {
        return None;
    }
    Some(format!(
        "{}/{}",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    ))
}

fn runner_job(raw: Option<&PyValue>) -> Option<PyValue> {
    let obj = raw.and_then(PyValue::as_object)?;
    let repo = ci_repo_name(get_field(obj, "repository"))?;
    let workflow = runner_text(get_field(obj, "workflow"), 128)?;
    let name = runner_text(get_field(obj, "name"), 128)?;
    let run_id = runner_provider_id(get_field(obj, "run_id"))?;
    let url = runner_text(get_field(obj, "run_url"), 220)?;
    if !url.is_ascii() {
        return None;
    }
    let rest = url.strip_prefix("https://github.com/")?;
    let (url_repo, run_part) = rest.split_once("/actions/runs/")?;
    if url_repo.to_ascii_lowercase() != repo || run_part != run_id.to_string() {
        return None;
    }
    Some(py_obj(vec![
        ("repository", PyValue::s(&repo)),
        ("workflow", PyValue::s(&workflow)),
        ("name", PyValue::s(&name)),
        ("run_id", PyValue::Int(run_id)),
        ("run_url", PyValue::s(&url)),
    ]))
}

fn normalize_runners(raw: Option<&PyValue>) -> Vec<(String, PyValue, i64)> {
    let Some(items) = raw.and_then(PyValue::as_array) else {
        return Vec::new();
    };
    if items.len() > MAX_RUNNERS {
        return Vec::new();
    }
    let mut order: Vec<String> = Vec::new();
    let mut by_name: HashMap<String, (PyValue, i64)> = HashMap::new();
    for entry in items {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(name) = runner_text(get_field(obj, "name"), 128) else {
            continue;
        };
        if !runner_name_ok(&name) {
            continue;
        }
        let Some(service) = get_field(obj, "service_state").and_then(PyValue::as_str) else {
            continue;
        };
        if !matches!(service, "active" | "inactive" | "failed" | "unknown") {
            continue;
        }
        let agent_val = match get_field(obj, "agent_id") {
            None | Some(PyValue::Null) => PyValue::Null,
            Some(v) => match runner_provider_id(Some(v)) {
                Some(n) => PyValue::Int(n),
                None => continue,
            },
        };
        let connected_val = match get_field(obj, "connected") {
            None | Some(PyValue::Null) => PyValue::Null,
            Some(PyValue::Bool(b)) => PyValue::Bool(*b),
            _ => continue,
        };
        let busy_val = match get_field(obj, "busy") {
            None | Some(PyValue::Null) => PyValue::Null,
            Some(PyValue::Bool(b)) => PyValue::Bool(*b),
            _ => continue,
        };
        let Some((sample_iso, sample_us)) = runner_utc_sample(get_field(obj, "sampled_at")) else {
            continue;
        };
        let mut fields = vec![
            ("name".to_string(), PyValue::s(&name)),
            ("agent_id".to_string(), agent_val),
            ("service_state".to_string(), PyValue::s(service)),
            ("connected".to_string(), connected_val),
            ("busy".to_string(), busy_val),
            ("sampled_at".to_string(), PyValue::s(&sample_iso)),
        ];
        if let Some(j) = get_field(obj, "job") {
            if !matches!(j, PyValue::Null) {
                fields.push((
                    "job".to_string(),
                    runner_job(Some(j)).unwrap_or(PyValue::Null),
                ));
            }
        }
        let reading = PyValue::Object(fields);
        match by_name.get(&name) {
            None => {
                order.push(name.clone());
                by_name.insert(name, (reading, sample_us));
            }
            Some((_, prev_us)) if sample_us > *prev_us => {
                by_name.insert(name, (reading, sample_us));
            }
            _ => {}
        }
    }
    order
        .into_iter()
        .filter_map(|n| by_name.remove(&n).map(|(v, us)| (n, v, us)))
        .collect()
}

fn ci_repo_is_public_tx(tx: &dyn WriteTx, repo: &str) -> RTResult<bool> {
    let rows = match tx.query(
        "SELECT visibility FROM ci_repo_state WHERE repo=?",
        &[SqlValue::Text(repo.to_string())],
    ) {
        Ok(r) => r,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg))) if msg.contains("no such table") => {
            return Ok(false);
        }
        Err(e) => return Err(e.into()),
    };
    Ok(rows.first().and_then(|r| sql_text(&r[0])).as_deref() == Some("public"))
}

fn store_runner_samples_tx(
    tx: &dyn WriteTx,
    node_id: &str,
    observed_id: &str,
    raw: Option<&PyValue>,
    now_us: i64,
    same_instant: bool,
) -> RTResult<()> {
    let mut samples = normalize_runners(raw);
    let key = format!("{RUNNER_KEY_PREFIX}{node_id}");
    if samples.is_empty() {
        let is_empty_list = matches!(raw, Some(PyValue::Array(a)) if a.is_empty());
        if !same_instant || is_empty_list {
            tx.execute("DELETE FROM hub_meta WHERE key=?", &[SqlValue::Text(key)])?;
        }
        return Ok(());
    }
    // Load previous stored samples for this node if correlated.
    let ids_json = PyValue::Array(vec![PyValue::s(node_id)]).to_json();
    let prev_rows = tx.query(
        "SELECT telemetry.node_id, CASE WHEN json_valid(meta.value) THEN \
         CASE WHEN json_extract(meta.value, '$[0]') = telemetry.observed_id \
         THEN json_extract(meta.value, '$[1]') END END \
         FROM json_each(?) AS ids \
         CROSS JOIN fleet_machine_telemetry AS telemetry ON telemetry.node_id=ids.value \
         CROSS JOIN hub_meta AS meta ON meta.key=? || telemetry.node_id",
        &[
            SqlValue::Text(ids_json),
            SqlValue::Text(RUNNER_KEY_PREFIX.to_string()),
        ],
    )?;
    let mut previous: HashMap<String, PyValue> = HashMap::new();
    for r in prev_rows {
        if let Some(json_str) = sql_text(&r[1]) {
            if let Ok(PyValue::Array(entries)) = policy::parse_json(&json_str) {
                for e in entries {
                    if let Some(name) = e.get("name").and_then(PyValue::as_str) {
                        previous.insert(name.to_string(), e);
                    }
                }
            }
        }
    }

    let mut final_samples: Vec<PyValue> = Vec::with_capacity(samples.len());
    for (name, mut sample, stamp_us) in samples.drain(..) {
        let skew_secs = (stamp_us - now_us) as f64 / 1_000_000.0;
        if skew_secs > RUNNER_FUTURE_SKEW_SECONDS {
            if let PyValue::Object(ref mut fields) = sample {
                if let Some((_, v)) = fields.iter_mut().find(|(k, _)| k == "sampled_at") {
                    *v = PyValue::Null;
                }
            }
        } else if let Some(stored) = previous.get(&name) {
            let old_us = runner_utc_sample(stored.get("sampled_at")).map(|(_, us)| us);
            if let Some(ous) = old_us {
                if stamp_us <= ous {
                    sample = stored.clone();
                }
            }
        }
        // Check job visibility.
        let keep_job = if let Some(job) = sample.get("job") {
            if let Some(repo) = job.get("repository").and_then(PyValue::as_str) {
                ci_repo_is_public_tx(tx, repo)?
            } else {
                false
            }
        } else {
            false
        };
        if !keep_job {
            if let PyValue::Object(ref mut fields) = sample {
                fields.retain(|(k, _)| k != "job");
            }
        }
        final_samples.push(sample);
    }

    let val =
        PyValue::Array(vec![PyValue::s(observed_id), PyValue::Array(final_samples)]).to_json();
    tx.execute(
        "INSERT INTO hub_meta (key, value) VALUES (?, ?) \
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        &[SqlValue::Text(key), SqlValue::Text(val)],
    )?;
    Ok(())
}

/// `POST /policy` action `telemetry-observe`
pub fn handle_telemetry_observe(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let t_obj_vec: Vec<(String, PyValue)> = payload
        .iter()
        .filter(|(k, _)| k != "action")
        .cloned()
        .collect();
    let t_obj = t_obj_vec.as_slice();
    let node_id = routing_bounded(
        get_field(t_obj, "node_id"),
        "node_id",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    let caller = routing_bounded(
        Some(&PyValue::s(caller_node)),
        "caller_node",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    if node_id != caller {
        return Err(ApiErr::forbidden(format!(
            "telemetry node_id {} does not match the caller ({caller})",
            policy_doc::py_repr(&node_id)
        ))
        .into());
    }
    let observed_at = routing_bounded(
        get_field(t_obj, "observed_at"),
        "observed_at",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    let Some(stamp_us) = policy::parse_iso_us(&observed_at) else {
        return Err(ApiErr::invalid(
            "fleet routing field 'observed_at' must be an ISO-8601 timestamp",
        )
        .into());
    };
    let now_us = wire::epoch_us(clock);
    let skew = (stamp_us - now_us) as f64 / 1_000_000.0;
    if skew > MAX_FUTURE_SECONDS {
        return Err(
            ApiErr::invalid("fleet routing field 'observed_at' is too far in the future").into(),
        );
    }
    let ttl = match get_field(t_obj, "ttl_seconds") {
        None => super::DEFAULT_TELEMETRY_TTL_SECONDS,
        Some(v) if matches!(v, PyValue::Int(_)) => {
            let n = py_i64(v).unwrap();
            if !(1..=policy_doc::MAX_TIMEOUT_SECONDS).contains(&n) {
                return Err(ApiErr::invalid(
                    "fleet routing field 'ttl_seconds' must be an integer in 1..86400",
                )
                .into());
            }
            n
        }
        _ => {
            return Err(ApiErr::invalid(
                "fleet routing field 'ttl_seconds' must be an integer in 1..86400",
            )
            .into());
        }
    };
    let status = routing_bounded(
        get_field(t_obj, "status"),
        "status",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    if !TELEMETRY_STATUSES.contains(&status.as_str()) {
        return Err(ApiErr::invalid(format!(
            "fleet routing field 'status' must be one of: {}",
            TELEMETRY_STATUSES.join(", ")
        ))
        .into());
    }
    let Some(cred_raw) = get_field(t_obj, "credential_state") else {
        return Err(ApiErr::invalid("fleet routing field 'credential_state' is required").into());
    };
    let credential_state = routing_bounded(
        Some(cred_raw),
        "credential_state",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    if !CREDENTIAL_STATES.contains(&credential_state.as_str()) {
        return Err(ApiErr::invalid(format!(
            "fleet routing field 'credential_state' must be one of: {}",
            CREDENTIAL_STATES.join(", ")
        ))
        .into());
    }
    let load = routing_ratio(get_field(t_obj, "load"), "load")?;
    let memory_pressure = routing_ratio(get_field(t_obj, "memory_pressure"), "memory_pressure")?;
    let swap_pressure = routing_ratio(get_field(t_obj, "swap_pressure"), "swap_pressure")?;
    let center_url = validate_center_url(get_field(t_obj, "center_url"));

    let running = match get_field(t_obj, "running") {
        None | Some(PyValue::Null) => py_obj(vec![
            ("session_ids", PyValue::Array(Vec::new())),
            ("run_ids", PyValue::Array(Vec::new())),
        ]),
        Some(PyValue::Object(r_obj)) => {
            let sids = routing_string_list(get_field(r_obj, "session_ids"), "running.session_ids")?;
            let rids = routing_string_list(get_field(r_obj, "run_ids"), "running.run_ids")?;
            py_obj(vec![
                (
                    "session_ids",
                    PyValue::Array(sids.into_iter().map(PyValue::Str).collect()),
                ),
                (
                    "run_ids",
                    PyValue::Array(rids.into_iter().map(PyValue::Str).collect()),
                ),
            ])
        }
        Some(_) => {
            return Err(
                ApiErr::invalid("fleet routing field 'running' must be a JSON object").into(),
            );
        }
    };
    let claims = routing_string_list(get_field(t_obj, "active_claims"), "active_claims")?;
    let Some(usable_raw) = get_field(t_obj, "usable_seats") else {
        return Err(ApiErr::invalid("fleet routing field 'usable_seats' is required").into());
    };
    let usable = routing_string_list(Some(usable_raw), "usable_seats")?;

    let current = fetch_current_tx(tx)?;
    let Some(machine) = machine_for_node(&current.document, &node_id) else {
        return Err(ApiErr::invalid(format!(
            "telemetry node_id {} is not a configured machine",
            policy_doc::py_repr(&node_id)
        ))
        .into());
    };

    let mut observed_id = format!(
        "obs-{}",
        &hex_sha256(format!("{node_id}\0{observed_at}").as_bytes())[..16]
    );

    let existing_rows = tx.query(
        "SELECT observed_at, load, status, usable_seats, credential_state, \
         memory_pressure, swap_pressure, observed_id \
         FROM fleet_machine_telemetry WHERE node_id=?",
        &[SqlValue::Text(node_id.clone())],
    )?;
    let mut ignored = false;
    let mut same_instant = false;
    let mut stored_load = load;
    let mut existing_observed_at: Option<String> = None;

    if let Some(ex) = existing_rows.first() {
        let ex_obs = sql_text(&ex[0]).unwrap_or_default();
        let ex_load = sql_f64(&ex[1]);
        let ex_status = sql_text(&ex[2]).unwrap_or_default();
        let ex_usable_raw = sql_text(&ex[3]).unwrap_or_default();
        let ex_cred = sql_text(&ex[4]).unwrap_or_default();
        let ex_mem = sql_f64(&ex[5]);
        let ex_swap = sql_f64(&ex[6]);
        let ex_obs_id = sql_text(&ex[7]).unwrap_or_default();
        existing_observed_at = Some(ex_obs.clone());

        if let Some(prev_us) = policy::parse_iso_us(&ex_obs) {
            match stamp_us.cmp(&prev_us) {
                std::cmp::Ordering::Less => {
                    ignored = true;
                    stored_load = ex_load;
                }
                std::cmp::Ordering::Equal => {
                    let prev_usable: Vec<String> = policy::parse_json(&ex_usable_raw)
                        .ok()
                        .and_then(|v| {
                            v.as_array().map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(str::to_string))
                                    .collect()
                            })
                        })
                        .unwrap_or_default();
                    let prev_center = machine_center_url_tx(tx, &node_id)?;
                    if ex_status != status
                        || ex_load != load
                        || prev_usable != usable
                        || ex_cred != credential_state
                        || ex_mem != memory_pressure
                        || ex_swap != swap_pressure
                        || prev_center != center_url
                    {
                        return Err(ApiErr::conflict(
                            "telemetry-conflict: same-instant snapshots for this node disagree",
                        )
                        .into());
                    }
                    same_instant = true;
                    observed_id = ex_obs_id;
                }
                std::cmp::Ordering::Greater => {}
            }
        }
    }

    if !ignored {
        store_runner_samples_tx(
            tx,
            &node_id,
            &observed_id,
            get_field(t_obj, "github_runners"),
            now_us,
            same_instant,
        )?;
        let running_json = dump_routing_json(&running)?;
        let claims_json = dump_routing_json(&PyValue::Array(
            claims.into_iter().map(PyValue::Str).collect(),
        ))?;
        let usable_json = dump_routing_json(&PyValue::Array(
            usable.into_iter().map(PyValue::Str).collect(),
        ))?;
        let updated_at = wire::iso_us(now_us);
        tx.execute(
            "INSERT INTO fleet_machine_telemetry (node_id, machine, observed_at, ttl_seconds, status, load, \
             running, active_claims, usable_seats, credential_state, observed_id, updated_at, memory_pressure, swap_pressure) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(node_id) DO UPDATE SET machine=excluded.machine, observed_at=excluded.observed_at, \
             ttl_seconds=excluded.ttl_seconds, status=excluded.status, load=excluded.load, \
             running=excluded.running, active_claims=excluded.active_claims, \
             usable_seats=excluded.usable_seats, credential_state=excluded.credential_state, \
             observed_id=excluded.observed_id, updated_at=excluded.updated_at, \
             memory_pressure=excluded.memory_pressure, swap_pressure=excluded.swap_pressure",
            &[
                SqlValue::Text(node_id.clone()),
                SqlValue::Text(machine.clone()),
                SqlValue::Text(observed_at.clone()),
                SqlValue::Integer(ttl),
                SqlValue::Text(status.clone()),
                load.map(SqlValue::Real).unwrap_or(SqlValue::Null),
                SqlValue::Text(running_json),
                SqlValue::Text(claims_json),
                SqlValue::Text(usable_json),
                SqlValue::Text(credential_state),
                SqlValue::Text(observed_id.clone()),
                SqlValue::Text(updated_at),
                memory_pressure.map(SqlValue::Real).unwrap_or(SqlValue::Null),
                swap_pressure.map(SqlValue::Real).unwrap_or(SqlValue::Null),
            ],
        )?;
        store_machine_center_url_tx(tx, &node_id, &observed_id, center_url.as_deref())?;
    }

    let out_obs = if ignored {
        existing_observed_at.unwrap_or(observed_at)
    } else {
        observed_at
    };
    Ok(Outcome::Json(
        200,
        py_obj(vec![
            ("node_id", PyValue::s(&node_id)),
            ("machine", PyValue::s(&machine)),
            ("observed_at", PyValue::s(&out_obs)),
            (
                "status",
                if ignored {
                    PyValue::Null
                } else {
                    PyValue::s(&status)
                },
            ),
            (
                "load",
                stored_load.map(PyValue::Float).unwrap_or(PyValue::Null),
            ),
            ("observed_id", PyValue::s(&observed_id)),
            ("ignored", PyValue::Bool(ignored)),
        ]),
    ))
}

// --- `projects-observe` (`fleet_node_projects.observe_projects`) ---

pub(crate) fn clean_id(raw: Option<&PyValue>, limit: usize) -> Option<String> {
    let s = raw.and_then(PyValue::as_str)?;
    let len = policy_doc::char_len(s);
    if len == 0 || len > limit {
        return None;
    }
    if s.chars()
        .any(|c| wire::py_space(c) || c.is_control() || is_unicode_control_category(c))
    {
        return None;
    }
    Some(s.to_string())
}

pub(crate) fn clean_project_id(raw: Option<&PyValue>) -> Option<String> {
    let s = raw.and_then(PyValue::as_str)?;
    let b = s.as_bytes();
    if b.is_empty() || b.len() > MAX_PROJECT_ID_CHARS || s.contains("..") {
        return None;
    }
    if !b[0].is_ascii_alphanumeric() {
        return None;
    }
    if !b
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'.' | b'-'))
    {
        return None;
    }
    Some(s.to_string())
}

pub fn normalize_repo_key(raw: Option<&PyValue>) -> Option<String> {
    let s = raw.and_then(PyValue::as_str)?;
    if policy_doc::char_len(s) > MAX_ID_CHARS {
        return None;
    }
    let lower = s.to_lowercase();
    let key = lower.strip_suffix(".git").unwrap_or(&lower);
    if key.len() > MAX_ID_CHARS || key.contains("..") {
        return None;
    }
    let mut parts = key.split('/');
    let host = parts.next()?;
    let segs: Vec<&str> = parts.collect();
    if segs.len() < 2 {
        return None;
    }
    // Host: `[a-z0-9-]+(?:\.[a-z0-9-]+)+`
    let host_labels: Vec<&str> = host.split('.').collect();
    if host_labels.len() < 2 {
        return None;
    }
    for lbl in host_labels {
        if lbl.is_empty()
            || !lbl
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }
    for seg in segs {
        if seg.is_empty()
            || seg.bytes().all(|b| b == b'.')
            || !seg.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return None;
        }
    }
    Some(key.to_string())
}

fn validated_projects(raw: Option<&PyValue>) -> Result<Vec<(String, String)>, ApiErr> {
    let Some(items) = raw.and_then(PyValue::as_array) else {
        return Err(ApiErr::invalid(
            "node projects field 'projects' must be a list",
        ));
    };
    if items.len() > MAX_PROJECTS {
        return Err(ApiErr::invalid(format!(
            "node projects field 'projects' must have at most {MAX_PROJECTS} entries"
        )));
    }
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for (index, item) in items.iter().enumerate() {
        let row = item.as_object().and_then(|obj| {
            let pid = clean_project_id(get_field(obj, "project_id"))?;
            let key = normalize_repo_key(get_field(obj, "repo_key"))?;
            Some((pid, key))
        });
        let Some((pid, key)) = row else {
            return Err(ApiErr::invalid(format!(
                "node projects field 'projects[{index}]' needs a bounded project_id and a canonical repo_key \
                 (lowercase host.tld/segment/segment, no scheme, path or userinfo)"
            )));
        };
        if seen.contains_key(&pid) {
            return Err(ApiErr::invalid(format!(
                "node projects field 'projects[{index}]' repeats a project_id"
            )));
        }
        seen.insert(pid, key);
    }
    Ok(seen.into_iter().collect())
}

/// `POST /policy` action `projects-observe`
pub fn handle_projects_observe(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let p_obj_vec: Vec<(String, PyValue)> = payload
        .iter()
        .filter(|(k, _)| k != "action")
        .cloned()
        .collect();
    let p_obj = p_obj_vec.as_slice();
    let node_id = routing_bounded(
        get_field(p_obj, "node_id"),
        "node_id",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    let caller = routing_bounded(
        Some(&PyValue::s(caller_node)),
        "caller_node",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    if node_id != caller {
        return Err(ApiErr::forbidden(format!(
            "projects node_id {} does not match the caller ({caller})",
            policy_doc::py_repr(&node_id)
        ))
        .into());
    }
    let observed_at = routing_bounded(
        get_field(p_obj, "observed_at"),
        "observed_at",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    let Some(stamp_us) = parse_aware_iso_us(&observed_at) else {
        return Err(ApiErr::invalid(
            "node projects field 'observed_at' must be an ISO-8601 timestamp",
        )
        .into());
    };
    let now_us = wire::epoch_us(clock);
    if (stamp_us - now_us) as f64 / 1_000_000.0 > MAX_FUTURE_SECONDS {
        return Err(
            ApiErr::invalid("node projects field 'observed_at' is too far in the future").into(),
        );
    }
    let ttl = match get_field(p_obj, "ttl_seconds") {
        Some(v) if matches!(v, PyValue::Int(_)) => {
            let n = py_i64(v).unwrap();
            if !(1..=policy_doc::MAX_TIMEOUT_SECONDS).contains(&n) {
                return Err(ApiErr::invalid(
                    "node projects field 'ttl_seconds' must be an integer in 1..86400",
                )
                .into());
            }
            n
        }
        _ => {
            return Err(ApiErr::invalid(
                "node projects field 'ttl_seconds' must be an integer in 1..86400",
            )
            .into());
        }
    };
    let Some(env_id) = clean_id(get_field(p_obj, "environment_id"), MAX_ENVIRONMENT_ID_CHARS)
        .map(|s| s.to_lowercase())
    else {
        return Err(ApiErr::invalid(format!(
            "node projects field 'environment_id' must be a printable token of at most {MAX_ENVIRONMENT_ID_CHARS} characters"
        ))
        .into());
    };
    let rows = validated_projects(get_field(p_obj, "projects"))?;

    let current = fetch_current_tx(tx)?;
    let Some(machine) = machine_for_node(&current.document, &node_id) else {
        return Err(ApiErr::invalid(format!(
            "projects node_id {} is not a configured machine",
            policy_doc::py_repr(&node_id)
        ))
        .into());
    };
    let bound_id = current
        .document
        .get("machines")
        .and_then(|m| m.get(&machine))
        .and_then(|r| r.get("t3_environment_id"))
        .and_then(PyValue::as_str)
        .filter(|s| !s.is_empty());

    let existing = match tx.query(
        "SELECT observed_at, environment_id, ttl_seconds FROM fleet_node_project_snapshots WHERE node_id=?",
        &[SqlValue::Text(node_id.clone())],
    ) {
        Ok(r) => r.into_iter().next(),
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg)))
            if msg.contains("no such table") =>
        {
            None
        }
        Err(e) => return Err(e.into()),
    };
    let prev_obs = existing.as_ref().and_then(|r| sql_text(&r[0]));
    let prev_us = prev_obs.as_deref().and_then(policy::parse_iso_us);

    if let Some(bid) = bound_id {
        if bid.to_lowercase() != env_id {
            if prev_us.is_none_or(|p| stamp_us >= p) {
                for table in ["fleet_node_projects", "fleet_node_project_snapshots"] {
                    let present = tx.query(
                        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?",
                        &[SqlValue::Text(table.to_string())],
                    )?;
                    if !present.is_empty() {
                        tx.execute(
                            &format!("DELETE FROM {table} WHERE node_id=?"),
                            &[SqlValue::Text(node_id.clone())],
                        )?;
                    }
                }
            }
            // Return Ok(403) so the writer commits the stale-row clear just like Python!
            return Ok(ApiErr::forbidden(
                "environment-binding-mismatch: the reported T3 environment is not bound to this machine",
            )
            .outcome());
        }
    }

    ensure_lazy_tx(tx, "fleet_node_projects")?;
    let bound = if bound_id.is_some() { 1i64 } else { 0i64 };

    if let Some(ref ex) = existing {
        if let Some(pus) = prev_us {
            if stamp_us < pus {
                return Ok(Outcome::Json(
                    200,
                    py_obj(vec![
                        ("node_id", PyValue::s(&node_id)),
                        ("machine", PyValue::s(&machine)),
                        ("observed_at", PyValue::s(prev_obs.as_deref().unwrap_or(""))),
                        ("ignored", PyValue::Bool(true)),
                    ]),
                ));
            }
            if stamp_us == pus {
                let stored_rows = tx.query(
                    "SELECT project_id, repo_key FROM fleet_node_projects WHERE node_id=? ORDER BY project_id",
                    &[SqlValue::Text(node_id.clone())],
                )?;
                let stored: Vec<(String, String)> = stored_rows
                    .into_iter()
                    .map(|r| {
                        (
                            sql_text(&r[0]).unwrap_or_default(),
                            sql_text(&r[1]).unwrap_or_default(),
                        )
                    })
                    .collect();
                let ex_env = sql_text(&ex[1]).unwrap_or_default();
                let ex_ttl = sql_i64(&ex[2]).unwrap_or(0);
                if stored != rows || ex_env != env_id || ex_ttl != ttl {
                    return Err(ApiErr::conflict(
                        "projects-conflict: same-instant snapshots for this node disagree",
                    )
                    .into());
                }
            }
        }
    }

    let updated = wire::iso_us(now_us);
    tx.execute(
        "DELETE FROM fleet_node_projects WHERE node_id=?",
        &[SqlValue::Text(node_id.clone())],
    )?;
    for (pid, key) in &rows {
        tx.execute(
            "INSERT INTO fleet_node_projects (node_id, environment_id, project_id, repo_key, \
             observed_at, ttl_seconds, updated_at, bound) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                SqlValue::Text(node_id.clone()),
                SqlValue::Text(env_id.clone()),
                SqlValue::Text(pid.clone()),
                SqlValue::Text(key.clone()),
                SqlValue::Text(observed_at.clone()),
                SqlValue::Integer(ttl),
                SqlValue::Text(updated.clone()),
                SqlValue::Integer(bound),
            ],
        )?;
    }
    tx.execute(
        "INSERT INTO fleet_node_project_snapshots (node_id, environment_id, observed_at, ttl_seconds, updated_at) \
         VALUES (?, ?, ?, ?, ?) ON CONFLICT(node_id) DO UPDATE SET environment_id=excluded.environment_id, \
         observed_at=excluded.observed_at, ttl_seconds=excluded.ttl_seconds, updated_at=excluded.updated_at",
        &[
            SqlValue::Text(node_id.clone()),
            SqlValue::Text(env_id),
            SqlValue::Text(observed_at.clone()),
            SqlValue::Integer(ttl),
            SqlValue::Text(updated),
        ],
    )?;

    Ok(Outcome::Json(
        200,
        py_obj(vec![
            ("node_id", PyValue::s(&node_id)),
            ("machine", PyValue::s(&machine)),
            ("observed_at", PyValue::s(&observed_at)),
            ("projects", PyValue::Int(rows.len() as i64)),
            ("bound", PyValue::Bool(bound != 0)),
            ("ignored", PyValue::Bool(false)),
        ]),
    ))
}

// --- `t3-observe` (`fleet_t3_health.observe_t3`) ---

fn t3_memory(obj: &[(String, PyValue)]) -> Result<Option<f64>, ApiErr> {
    let Some(raw) = get_field(obj, "memory_used") else {
        return Ok(None);
    };
    if matches!(raw, PyValue::Null) {
        return Ok(None);
    }
    if matches!(raw, PyValue::Bool(_)) {
        return Err(ApiErr::invalid(
            "t3 observation field 'memory_used' must be a number in 0..1",
        ));
    }
    let Some(v) = super::py_f64(raw) else {
        return Err(ApiErr::invalid(
            "t3 observation field 'memory_used' must be a number in 0..1",
        ));
    };
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        return Err(ApiErr::invalid(
            "t3 observation field 'memory_used' must be a number in 0..1",
        ));
    }
    Ok(Some(v))
}

/// `POST /policy` action `t3-observe`
pub fn handle_t3_observe(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let t3_obj_vec: Vec<(String, PyValue)> = payload
        .iter()
        .filter(|(k, _)| k != "action")
        .cloned()
        .collect();
    let t3_obj = t3_obj_vec.as_slice();
    let unknown = unknown_keys(t3_obj, &T3_FIELDS);
    if !unknown.is_empty() {
        return Err(ApiErr::invalid(format!(
            "t3 observation report has unknown field {}",
            policy_doc::py_repr(&unknown[0])
        ))
        .into());
    }
    let node_id = routing_bounded(
        get_field(t3_obj, "node_id"),
        "node_id",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    let caller = routing_bounded(
        Some(&PyValue::s(caller_node)),
        "caller_node",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    if node_id != caller {
        return Err(ApiErr::forbidden(format!(
            "t3 observation node_id {} does not match the caller ({caller})",
            policy_doc::py_repr(&node_id)
        ))
        .into());
    }
    let Some(ok) = get_field(t3_obj, "ok").and_then(PyValue::as_bool) else {
        return Err(ApiErr::invalid("t3 observation field 'ok' must be a boolean").into());
    };
    let memory = t3_memory(t3_obj)?;

    let current = fetch_current_tx(tx)?;
    let Some(machine) = machine_for_node(&current.document, &node_id) else {
        return Err(ApiErr::invalid(format!(
            "t3 observation node_id {} is not a configured machine",
            policy_doc::py_repr(&node_id)
        ))
        .into());
    };
    ensure_lazy_tx(tx, "fleet_t3_observations")?;
    let stamp = wire::iso_us(wire::epoch_us(clock));
    let ok_flag = if ok { 1i64 } else { 0i64 };
    tx.execute(
        "INSERT INTO fleet_t3_observations (node_id, last_success_at, last_attempt_at, updated_at, memory_used) \
         VALUES (?, ?, ?, ?, ?) ON CONFLICT(node_id) DO UPDATE SET \
         last_success_at=CASE WHEN ? THEN excluded.last_success_at ELSE last_success_at END, \
         memory_used=CASE WHEN ? THEN excluded.memory_used ELSE memory_used END, \
         last_attempt_at=excluded.last_attempt_at, updated_at=excluded.updated_at",
        &[
            SqlValue::Text(node_id.clone()),
            if ok {
                SqlValue::Text(stamp.clone())
            } else {
                SqlValue::Null
            },
            SqlValue::Text(stamp.clone()),
            SqlValue::Text(stamp.clone()),
            if ok {
                memory.map(SqlValue::Real).unwrap_or(SqlValue::Null)
            } else {
                SqlValue::Null
            },
            SqlValue::Integer(ok_flag),
            SqlValue::Integer(ok_flag),
        ],
    )?;

    Ok(Outcome::Json(
        200,
        py_obj(vec![
            ("node_id", PyValue::s(&node_id)),
            ("machine", PyValue::s(&machine)),
            ("ok", PyValue::Bool(ok)),
            ("observed_at", PyValue::s(&stamp)),
        ]),
    ))
}
