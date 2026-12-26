//! Native handlers for `route`, `work-next`, `reservation-accept`,
//! `reservation-renew`, and `reservation-release`, plus shared candidate
//! evaluation (`collect_candidates`) reused by `placement.rs`.
//!
//! Mirrors `src/brigade/fleet_hub_routing.py` and `fleet_hub_policy_api._accept_reservation`.

use super::session::{
    admissible_seat, binding_launch_models, effective_seat_bindings, load_decision_row_tx,
    raw_retired_rows_tx, resolve_policy, retired_reason,
};
use super::{
    ApiErr, RTResult, fetch_current_tx, get_field, hex_sha256, mint_id, node_for_machine,
    parse_aware_iso_us, py_obj, routing_bounded, sql_f64, sql_i64, sql_text, text_field,
    unknown_keys, validate_repo_identity,
};
use crate::policy::{self, Outcome, PyValue};
use crate::policy_doc;
use crate::policy_write;
use crate::wire;
use crate::writer::WriteTx;
use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use std::collections::HashSet;

pub const ROUTE_SCHEMA: &str = "brigade.fleet_route.v1";
pub const RESERVATION_SCHEMA: &str = "brigade.fleet_reservation.v1";
pub const WORK_NEXT_SCHEMA: &str = "brigade.fleet_work_next.v1";
const WORK_NEXT_CONSIDERED_MAX: usize = 25;
const BURN_SCAN_MAX: i64 = 500;
const MAX_JSON: usize = 65_536;

/// Minimal read-only SQL abstraction so candidate evaluation runs identically on
/// `&rusqlite::Connection` (read-only `place` / `work-next`) and `&dyn WriteTx`
/// (transactional `route` / `reservation-accept`).
pub trait SqlRead {
    fn query_rows(&self, sql: &str, params: &[SqlValue]) -> rusqlite::Result<Vec<Vec<SqlValue>>>;
}

impl SqlRead for Connection {
    fn query_rows(&self, sql: &str, params: &[SqlValue]) -> rusqlite::Result<Vec<Vec<SqlValue>>> {
        let mut stmt = self.prepare(sql)?;
        let cols = stmt.column_count();
        let refs: Vec<&dyn rusqlite::ToSql> =
            params.iter().map(|v| v as &dyn rusqlite::ToSql).collect();
        let mut rows = stmt.query(refs.as_slice())?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let mut vals = Vec::with_capacity(cols);
            for i in 0..cols {
                vals.push(r.get::<_, SqlValue>(i)?);
            }
            out.push(vals);
        }
        Ok(out)
    }
}

impl SqlRead for &dyn WriteTx {
    fn query_rows(&self, sql: &str, params: &[SqlValue]) -> rusqlite::Result<Vec<Vec<SqlValue>>> {
        self.query(sql, params)
    }
}

pub fn role_for_workload(workload: &str) -> &str {
    match workload {
        "writing" | "frontend" => workload,
        _ => "impl",
    }
}

pub fn rank_machine(document: &PyValue, machine_name: &str, workload: &str) -> (i64, i64, i64) {
    let Some(machine) = document.get("machines").and_then(|m| m.get(machine_name)) else {
        return (9, 9, 0);
    };
    let in_list = |key: &str| {
        machine
            .get(key)
            .and_then(PyValue::as_array)
            .is_some_and(|a| a.iter().filter_map(PyValue::as_str).any(|s| s == workload))
    };
    let preferred = if in_list("preferred_workloads") { 0 } else { 1 };
    let discouraged = if in_list("discouraged_workloads") {
        1
    } else {
        0
    };
    let priority = -machine.get("priority").and_then(super::py_i64).unwrap_or(0);
    (preferred, discouraged, priority)
}

fn chain_names(start: Option<&str>, records: &[(String, PyValue)], field: &str) -> Vec<String> {
    let mut ordered = Vec::new();
    let Some(s) = start.filter(|s| !s.is_empty()) else {
        return ordered;
    };
    let mut pending = vec![s.to_string()];
    let mut seen: HashSet<String> = HashSet::new();
    while !pending.is_empty() {
        let name = pending.remove(0);
        if name.is_empty() || seen.contains(&name) {
            continue;
        }
        let Some((_, rec)) = records.iter().find(|(k, _)| k == &name) else {
            continue;
        };
        seen.insert(name.clone());
        ordered.push(name);
        if let Some(arr) = rec.get(field).and_then(PyValue::as_array) {
            for item in arr {
                if let Some(next) = item.as_str() {
                    pending.push(next.to_string());
                }
            }
        }
    }
    ordered
}

#[derive(Clone, Debug)]
pub struct TelemetryRow {
    pub observed_at: String,
    pub ttl_seconds: i64,
    pub status: String,
    pub load: Option<f64>,
    pub running_sessions: Vec<String>,
    pub running_runs: Vec<String>,
    pub usable_seats: Option<Vec<String>>,
    pub credential_state: Option<String>,
    pub observed_id: String,
    pub memory_pressure: Option<f64>,
    pub swap_pressure: Option<f64>,
}

pub fn load_telemetry<R: SqlRead>(
    reader: &R,
    node_id: Option<&str>,
) -> RTResult<Option<TelemetryRow>> {
    let Some(nid) = node_id.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let rows = match reader.query_rows(
        "SELECT node_id, machine, observed_at, ttl_seconds, status, load, running, active_claims, \
         usable_seats, credential_state, observed_id, memory_pressure, swap_pressure \
         FROM fleet_machine_telemetry WHERE node_id=?",
        &[SqlValue::Text(nid.to_string())],
    ) {
        Ok(r) => r,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg))) if msg.contains("no such table") => {
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    let running_val = sql_text(&r[6])
        .and_then(|s| policy::parse_json(&s).ok())
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    let running_sessions = running_val
        .get("session_ids")
        .and_then(PyValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let running_runs = running_val
        .get("run_ids")
        .and_then(PyValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let usable_seats = sql_text(&r[8]).and_then(|s| {
        policy::parse_json(&s).ok().and_then(|v| {
            v.as_array().map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
        })
    });
    Ok(Some(TelemetryRow {
        observed_at: sql_text(&r[2]).unwrap_or_default(),
        ttl_seconds: sql_i64(&r[3]).unwrap_or(super::DEFAULT_TELEMETRY_TTL_SECONDS),
        status: sql_text(&r[4]).unwrap_or_default(),
        load: sql_f64(&r[5]),
        running_sessions,
        running_runs,
        usable_seats,
        credential_state: sql_text(&r[9]),
        observed_id: sql_text(&r[10]).unwrap_or_default(),
        memory_pressure: sql_f64(&r[11]),
        swap_pressure: sql_f64(&r[12]),
    }))
}

fn machine_wide_reasons(
    machine: &PyValue,
    telemetry: Option<&TelemetryRow>,
    routing: &PyValue,
    seat_name: &str,
    now_us: i64,
) -> Vec<String> {
    let mut reasons = Vec::new();
    if machine.get("enabled").and_then(PyValue::as_bool) == Some(false) {
        reasons.push("machine-disabled".to_string());
    }
    if machine.get("draining").and_then(PyValue::as_bool) == Some(true) {
        reasons.push("machine-draining".to_string());
    }
    let ttl = routing
        .get("telemetry_ttl_seconds")
        .and_then(super::py_i64)
        .filter(|n| *n > 0)
        .unwrap_or(super::DEFAULT_TELEMETRY_TTL_SECONDS);
    let Some(t) = telemetry else {
        reasons.push("machine-unknown-telemetry".to_string());
        return reasons;
    };
    let report_ttl = if t.ttl_seconds > 0 {
        t.ttl_seconds
    } else {
        ttl
    };
    let effective_ttl = ttl.min(report_ttl);
    let stale = match policy::parse_iso_us(&t.observed_at) {
        Some(obs_us) => (now_us - obs_us) as f64 / 1_000_000.0 >= effective_ttl as f64,
        None => true,
    };
    if stale {
        reasons.push("machine-stale-telemetry".to_string());
    }
    match t.status.as_str() {
        "unknown" => reasons.push("machine-unknown-telemetry".to_string()),
        "unavailable" | "draining" => reasons.push(format!("machine-{}", t.status)),
        "busy" => reasons.push("machine-busy".to_string()),
        _ => {}
    }
    match t.credential_state.as_deref() {
        None => reasons.push("machine-unknown-auth".to_string()),
        Some("ok") => {}
        Some(_) => reasons.push("machine-stale-auth".to_string()),
    }
    match &t.usable_seats {
        None => reasons.push("machine-unknown-inventory".to_string()),
        Some(usable) => {
            if !usable.iter().any(|s| s == seat_name) {
                reasons.push("machine-seat-unusable".to_string());
            }
        }
    }
    reasons
}

fn machine_occupancy<R: SqlRead>(
    reader: &R,
    machine: &str,
    node_id: Option<&str>,
    now_us: i64,
    telemetry: Option<&TelemetryRow>,
    exclude_reservation_id: Option<&str>,
) -> RTResult<(usize, HashSet<String>)> {
    let mut identities: HashSet<String> = HashSet::new();
    let res_rows = match reader.query_rows(
        "SELECT reservation_id, session_id, state, accepted, expires_at FROM fleet_reservations \
         WHERE machine=? AND state != 'released'",
        &[SqlValue::Text(machine.to_string())],
    ) {
        Ok(r) => r,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg))) if msg.contains("no such table") => {
            Vec::new()
        }
        Err(e) => return Err(e.into()),
    };
    for r in res_rows {
        let rid = sql_text(&r[0]).unwrap_or_default();
        if exclude_reservation_id == Some(rid.as_str()) {
            continue;
        }
        let sid = sql_text(&r[1]).unwrap_or_default();
        let accepted = sql_i64(&r[3]).unwrap_or(0) != 0;
        let exp = sql_text(&r[4]).and_then(|s| policy::parse_iso_us(&s));
        let live = accepted || exp.is_some_and(|e| e > now_us);
        if live {
            if !sid.is_empty() {
                identities.insert(format!("session:{sid}"));
            } else {
                identities.insert(format!("res:{rid}"));
            }
        }
    }
    if let Some(nid) = node_id {
        let now_epoch = now_us as f64 / 1_000_000.0;
        let claim_rows = match reader.query_rows(
            "SELECT c.target, c.owner_node, c.session, f.generation \
             FROM claims c LEFT JOIN claim_fences f ON f.target = c.target \
             WHERE c.owner_node=? AND c.expires_at > ?",
            &[SqlValue::Text(nid.to_string()), SqlValue::Real(now_epoch)],
        ) {
            Ok(r) => r,
            Err(rusqlite::Error::SqliteFailure(_, Some(ref msg)))
                if msg.contains("no such table") =>
            {
                Vec::new()
            }
            Err(e) => return Err(e.into()),
        };
        for r in claim_rows {
            let generation = sql_i64(&r[3]);
            if !generation.is_some_and(|g| (1..i64::MAX).contains(&g)) {
                return Err(ApiErr::invalid("corrupt claim fence").into());
            }
            let target = sql_text(&r[0]).unwrap_or_default();
            let session = sql_text(&r[2]).unwrap_or_default();
            if !session.is_empty() {
                identities.insert(format!("session:{session}"));
            } else {
                identities.insert(format!("claim:{target}"));
            }
        }
    }
    if let Some(t) = telemetry {
        for s in &t.running_sessions {
            if !s.is_empty() {
                identities.insert(format!("session:{s}"));
            }
        }
        for run in &t.running_runs {
            if !run.is_empty() && !identities.contains(&format!("session:{run}")) {
                identities.insert(format!("run:{run}"));
            }
        }
    }
    Ok((identities.len(), identities))
}

fn seat_occupancy<R: SqlRead>(
    reader: &R,
    seat_name: &str,
    now_us: i64,
    exclude_reservation_id: Option<&str>,
) -> RTResult<usize> {
    let mut used = 0usize;
    let mut seen_executions: HashSet<(String, String, String)> = HashSet::new();
    let res_rows = match reader.query_rows(
        "SELECT reservation_id, decision_id, session_id, node_id, accepted, expires_at \
         FROM fleet_reservations WHERE seat=? AND state != 'released'",
        &[SqlValue::Text(seat_name.to_string())],
    ) {
        Ok(r) => r,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg))) if msg.contains("no such table") => {
            Vec::new()
        }
        Err(e) => return Err(e.into()),
    };
    for r in res_rows {
        let rid = sql_text(&r[0]).unwrap_or_default();
        if exclude_reservation_id == Some(rid.as_str()) {
            continue;
        }
        let accepted = sql_i64(&r[4]).unwrap_or(0) != 0;
        let exp = sql_text(&r[5]).and_then(|s| policy::parse_iso_us(&s));
        if accepted || exp.is_some_and(|e| e > now_us) {
            let dec = sql_text(&r[1]).unwrap_or_default();
            let sid = sql_text(&r[2]).unwrap_or_default();
            let nid = sql_text(&r[3]).unwrap_or_default();
            if !dec.is_empty() && !sid.is_empty() && !nid.is_empty() {
                seen_executions.insert((dec, sid, nid));
            }
            used += 1;
        }
    }
    let now_epoch = now_us as f64 / 1_000_000.0;
    let lease_rows = match reader.query_rows(
        "SELECT owner_node, expires_at, released_at, provider, model, \
         decision_id, session_id, consumer, context_hash FROM model_leases WHERE seat=?",
        &[SqlValue::Text(seat_name.to_string())],
    ) {
        Ok(r) => r,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg))) if msg.contains("no such table") => {
            Vec::new()
        }
        Err(e) => return Err(e.into()),
    };
    for r in lease_rows {
        let released = match &r[2] {
            SqlValue::Null => false,
            SqlValue::Text(s) => !s.is_empty(),
            SqlValue::Integer(i) => *i != 0,
            SqlValue::Real(f) => *f != 0.0,
            SqlValue::Blob(b) => !b.is_empty(),
        };
        if released {
            continue;
        }
        let live = match &r[1] {
            SqlValue::Real(f) => *f > now_epoch,
            SqlValue::Integer(i) => (*i as f64) > now_epoch,
            SqlValue::Text(s) => policy::parse_iso_us(s).is_some_and(|e| e > now_us),
            _ => false,
        };
        if !live {
            continue;
        }
        let nid = sql_text(&r[0]).unwrap_or_default();
        let prov = sql_text(&r[3]).unwrap_or_default();
        let model = sql_text(&r[4]).unwrap_or_default();
        let dec = sql_text(&r[5]).unwrap_or_default();
        let sid = sql_text(&r[6]).unwrap_or_default();
        let cons = sql_text(&r[7]).unwrap_or_default();
        let chash = sql_text(&r[8]).unwrap_or_default();
        let exec = if !dec.is_empty() && !sid.is_empty() && !nid.is_empty() {
            Some((dec, sid, nid))
        } else {
            None
        };
        let linked = exec.is_some()
            && !prov.is_empty()
            && !model.is_empty()
            && !cons.is_empty()
            && !chash.is_empty();
        if let Some(ref key) = exec {
            if linked && seen_executions.contains(key) {
                continue;
            }
            if linked {
                seen_executions.insert(key.clone());
            }
        }
        used += 1;
    }
    Ok(used)
}

fn admit_pool<R: SqlRead>(
    reader: &R,
    pool_id: &str,
    routing: &PyValue,
    now_us: i64,
) -> RTResult<(bool, Vec<String>)> {
    let Some(pool) = routing
        .get("quota_pools")
        .and_then(|p| p.get(pool_id))
        .filter(|v| v.is_object())
    else {
        return Ok((false, vec!["quota-pool-missing".to_string()]));
    };
    let ttl = pool
        .get("freshness_seconds")
        .and_then(super::py_i64)
        .or_else(|| pool.get("freshness_ttl_seconds").and_then(super::py_i64))
        .unwrap_or(super::DEFAULT_TELEMETRY_TTL_SECONDS);
    let reserve_pct = pool
        .get("reserve_percent")
        .and_then(super::py_f64)
        .unwrap_or_else(|| {
            let global = routing
                .get("quota_reserve_percent")
                .and_then(super::py_f64)
                .unwrap_or(0.0);
            if global == 0.0 { 4.0 } else { global }
        });
    let account_id = pool
        .get("account_id")
        .and_then(PyValue::as_str)
        .unwrap_or("");
    let pool_provider = pool.get("provider").and_then(PyValue::as_str);
    let configured_windows = pool
        .get("windows")
        .and_then(PyValue::as_object)
        .unwrap_or(&[]);
    let rows = match reader.query_rows(
        "SELECT observation_id, source, collected_at, expires_at, status, document, overrides_observation_id \
         FROM fleet_quota_observations WHERE pool_id=? AND account_id=? ORDER BY collected_at DESC, created_at DESC",
        &[
            SqlValue::Text(pool_id.to_string()),
            SqlValue::Text(account_id.to_string()),
        ],
    ) {
        Ok(r) => r,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg)))
            if msg.contains("no such table") =>
        {
            return Ok((false, vec!["quota-unknown".to_string()]));
        }
        Err(e) => return Err(e.into()),
    };
    if rows.is_empty() {
        return Ok((false, vec!["quota-unknown".to_string()]));
    }

    // Collect per-window entries across all matching observations, mirroring fleet_quota.admit_pool.
    let mut by_window: std::collections::BTreeMap<String, Vec<(PyValue, PyValue, bool)>> =
        std::collections::BTreeMap::new();
    for r in &rows {
        let Some(obs) = sql_text(&r[5]).and_then(|s| policy::parse_json(&s).ok()) else {
            continue;
        };
        if let Some(pp) = pool_provider {
            if obs.get("provider").and_then(PyValue::as_str) != Some(pp) {
                continue;
            }
        }
        let src = obs.get("source").and_then(PyValue::as_str).unwrap_or("");
        if src == "operator" {
            let exp = obs
                .get("expires_at")
                .and_then(PyValue::as_str)
                .and_then(policy::parse_iso_us);
            if exp.is_none_or(|e| e <= now_us) {
                continue;
            }
        }
        let Some(windows) = obs.get("windows").and_then(PyValue::as_array) else {
            continue;
        };
        for w in windows {
            let Some(wid) = w.get("window_id").and_then(PyValue::as_str) else {
                continue;
            };
            let cfg = configured_windows
                .iter()
                .find(|(k, _)| k == wid)
                .map(|(_, v)| v);
            let mut mismatch = false;
            if let Some(c) = cfg {
                if let Some(cu) = c.get("unit").and_then(PyValue::as_str) {
                    if !cu.is_empty() && w.get("unit").and_then(PyValue::as_str) != Some(cu) {
                        mismatch = true;
                    }
                }
                if let Some(cl) = c.get("limit").and_then(super::py_f64) {
                    let wl = w.get("limit").and_then(super::py_f64).unwrap_or(0.0);
                    if (wl - cl).abs() > f64::EPSILON {
                        mismatch = true;
                    }
                }
            }
            by_window
                .entry(wid.to_string())
                .or_default()
                .push((obs.clone(), w.clone(), mismatch));
        }
    }

    let required: Vec<String> = if !configured_windows.is_empty() {
        configured_windows.iter().map(|(k, _)| k.clone()).collect()
    } else {
        by_window.keys().cloned().collect()
    };
    if required.is_empty() {
        return Ok((false, vec!["quota-unknown".to_string()]));
    }

    let mut admitted = true;
    let mut reasons: Vec<String> = Vec::new();
    for wid in &required {
        let Some(raw_entries) = by_window.get(wid) else {
            admitted = false;
            reasons.push("quota-unknown".to_string());
            continue;
        };
        let entries: Vec<&(PyValue, PyValue, bool)> =
            raw_entries.iter().filter(|(_, _, m)| !*m).collect();
        if entries.is_empty() {
            admitted = false;
            reasons.push("quota-unknown".to_string());
            continue;
        }
        // Active, non-reset operator overrides supersede the observations they target.
        let mut overridden: HashSet<&str> = HashSet::new();
        let mut active_overrides: Vec<&(PyValue, PyValue, bool)> = Vec::new();
        for e in &entries {
            if e.0.get("source").and_then(PyValue::as_str) == Some("operator") {
                let window_reset =
                    e.1.get("resets_at")
                        .and_then(PyValue::as_str)
                        .and_then(policy::parse_iso_us)
                        .is_some_and(|r| r <= now_us);
                if window_reset {
                    continue;
                }
                if let Some(ov) =
                    e.0.get("overrides_observation_id")
                        .and_then(PyValue::as_str)
                {
                    overridden.insert(ov);
                }
                active_overrides.push(*e);
            }
        }
        let used_override = !active_overrides.is_empty();
        let candidates: Vec<&(PyValue, PyValue, bool)> = if used_override {
            active_overrides
        } else {
            entries
                .into_iter()
                .filter(|e| {
                    e.0.get("observation_id")
                        .and_then(PyValue::as_str)
                        .is_none_or(|oid| !overridden.contains(oid))
                })
                .collect()
        };
        let mut best_ts: Option<i64> = None;
        let mut latest: Vec<&(PyValue, PyValue, bool)> = Vec::new();
        for e in candidates {
            let Some(ts) =
                e.0.get("collected_at")
                    .and_then(PyValue::as_str)
                    .and_then(policy::parse_iso_us)
            else {
                continue;
            };
            match best_ts {
                None => {
                    best_ts = Some(ts);
                    latest.push(e);
                }
                Some(b) if ts > b => {
                    best_ts = Some(ts);
                    latest.clear();
                    latest.push(e);
                }
                Some(b) if ts == b => latest.push(e),
                _ => {}
            }
        }
        if latest.is_empty() {
            admitted = false;
            reasons.push("quota-unknown".to_string());
            continue;
        }
        // Conflicting current readings at the exact same collected_at fail closed.
        let first_w = &latest[0].1;
        let first_used = first_w.get("used").and_then(super::py_f64).unwrap_or(0.0);
        let first_limit = first_w.get("limit").and_then(super::py_f64).unwrap_or(0.0);
        let first_unit = first_w.get("unit").and_then(PyValue::as_str);
        let conflict = latest.iter().skip(1).any(|e| {
            let u = e.1.get("used").and_then(super::py_f64).unwrap_or(0.0);
            let l = e.1.get("limit").and_then(super::py_f64).unwrap_or(0.0);
            let un = e.1.get("unit").and_then(PyValue::as_str);
            (u - first_used).abs() > f64::EPSILON
                || (l - first_limit).abs() > f64::EPSILON
                || un != first_unit
        });
        if conflict {
            admitted = false;
            reasons.push("quota-unknown".to_string());
            continue;
        }
        let obs = &latest[0].0;
        let status = obs
            .get("status")
            .and_then(PyValue::as_str)
            .unwrap_or("unknown");
        if !used_override && status != "current" {
            admitted = false;
            reasons.push("quota-unknown".to_string());
            continue;
        }
        let collected_us = best_ts.unwrap();
        if !used_override {
            let age = (now_us - collected_us) as f64 / 1_000_000.0;
            if !(-60.0..=ttl as f64).contains(&age) {
                admitted = false;
                reasons.push("quota-unknown".to_string());
                continue;
            }
            if let Some(pt_str) = obs.get("provider_time").and_then(PyValue::as_str) {
                let pt_ok = policy::parse_iso_us(pt_str).is_some_and(|pt_us| {
                    let p_age = (now_us - pt_us) as f64 / 1_000_000.0;
                    (-60.0..=ttl as f64).contains(&p_age)
                });
                if !pt_ok {
                    admitted = false;
                    reasons.push("quota-unknown".to_string());
                    continue;
                }
            }
        }
        if let Some(exp_us) = obs
            .get("expires_at")
            .and_then(PyValue::as_str)
            .and_then(policy::parse_iso_us)
        {
            if exp_us <= now_us {
                admitted = false;
                reasons.push("quota-unknown".to_string());
                continue;
            }
        }
        if let Some(reset_us) = first_w
            .get("resets_at")
            .and_then(PyValue::as_str)
            .and_then(policy::parse_iso_us)
        {
            if reset_us <= now_us {
                admitted = false;
                reasons.push("quota-unknown".to_string());
                continue;
            }
        }
        if first_limit <= 0.0 || !first_limit.is_finite() || !first_used.is_finite() {
            admitted = false;
            reasons.push("quota-unknown".to_string());
            continue;
        }
        let remaining_pct = ((first_limit - first_used) / first_limit) * 100.0;
        if remaining_pct <= reserve_pct {
            admitted = false;
            reasons.push("quota-exhausted".to_string());
        }
    }
    Ok((admitted, reasons))
}

#[derive(Clone, Debug)]
pub struct CandidateRow {
    pub machine: String,
    pub seat: String,
    pub eligible: bool,
    pub reasons: Vec<String>,
    pub observed_id: Option<String>,
}

impl CandidateRow {
    pub fn to_py(&self) -> PyValue {
        py_obj(vec![
            ("machine", PyValue::s(&self.machine)),
            ("seat", PyValue::s(&self.seat)),
            ("eligible", PyValue::Bool(self.eligible)),
            (
                "reasons",
                PyValue::Array(self.reasons.iter().map(|s| PyValue::s(s)).collect()),
            ),
            (
                "observed_id",
                self.observed_id
                    .as_deref()
                    .map(PyValue::s)
                    .unwrap_or(PyValue::Null),
            ),
        ])
    }

    pub fn to_public_py(&self) -> PyValue {
        let reason = if self.reasons.is_empty() {
            PyValue::Null
        } else {
            PyValue::s(&self.reasons.join(", "))
        };
        py_obj(vec![
            ("machine", PyValue::s(&self.machine)),
            ("seat", PyValue::s(&self.seat)),
            ("eligible", PyValue::Bool(self.eligible)),
            ("reason", reason),
        ])
    }
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_pair<R, F>(
    reader: &R,
    document: &PyValue,
    routing: &PyValue,
    machine_name: &str,
    seat_name: &str,
    workload: &str,
    requirements: &PyValue,
    resolution: &PyValue,
    now_us: i64,
    exclude_reservation_id: Option<&str>,
    extra_reasons: &mut Option<F>,
) -> RTResult<CandidateRow>
where
    R: SqlRead,
    F: FnMut(&str, &PyValue, Option<&TelemetryRow>) -> Vec<String>,
{
    let Some(machine) = document.get("machines").and_then(|m| m.get(machine_name)) else {
        return Ok(CandidateRow {
            machine: machine_name.to_string(),
            seat: seat_name.to_string(),
            eligible: false,
            reasons: vec!["machine-unmapped-node".to_string()],
            observed_id: None,
        });
    };
    let Some(seat) = document.get("seats").and_then(|s| s.get(seat_name)) else {
        return Ok(CandidateRow {
            machine: machine_name.to_string(),
            seat: seat_name.to_string(),
            eligible: false,
            reasons: vec!["unknown-seat".to_string()],
            observed_id: None,
        });
    };
    let mut reasons = Vec::new();
    let node_id = machine
        .get("node_id")
        .and_then(PyValue::as_str)
        .filter(|s| !s.is_empty());
    let telemetry = load_telemetry(reader, node_id)?;
    let observed_id = telemetry.as_ref().map(|t| t.observed_id.clone());
    if node_id.is_none() {
        reasons.push("machine-unmapped-node".to_string());
    }
    let (_, adm_reasons) = admissible_seat(document, seat_name, resolution);
    reasons.extend(adm_reasons);
    if let Some(req_os) = requirements
        .get("os")
        .and_then(PyValue::as_str)
        .filter(|s| !s.is_empty() && *s != "unknown")
    {
        if machine.get("os").and_then(PyValue::as_str) != Some(req_os) {
            reasons.push("machine-wrong-os".to_string());
        }
    }
    if let Some(req_caps) = requirements.get("capabilities").and_then(PyValue::as_array) {
        let m_caps = machine.get("capabilities").and_then(PyValue::as_array);
        let missing = req_caps.iter().filter_map(PyValue::as_str).any(|c| {
            !m_caps.is_some_and(|mc| mc.iter().filter_map(PyValue::as_str).any(|x| x == c))
        });
        if missing {
            reasons.push("machine-missing-capability".to_string());
        }
    }
    if machine
        .get("prohibited_workloads")
        .and_then(PyValue::as_array)
        .is_some_and(|a| a.iter().filter_map(PyValue::as_str).any(|w| w == workload))
    {
        reasons.push("machine-prohibited-workload".to_string());
    }
    if let Some(elig) = seat.get("eligible_machines").and_then(PyValue::as_array) {
        if !elig.is_empty()
            && !elig
                .iter()
                .filter_map(PyValue::as_str)
                .any(|m| m == machine_name)
        {
            reasons.push("machine-not-eligible".to_string());
        }
    }
    reasons.extend(machine_wide_reasons(
        machine,
        telemetry.as_ref(),
        routing,
        seat_name,
        now_us,
    ));
    if let Some(cb) = extra_reasons.as_mut() {
        reasons.extend(cb(machine_name, machine, telemetry.as_ref()));
    }
    let (occ, tokens) = machine_occupancy(
        reader,
        machine_name,
        node_id,
        now_us,
        telemetry.as_ref(),
        exclude_reservation_id,
    )?;
    let capacity = machine
        .get("concurrency")
        .and_then(super::py_i64)
        .unwrap_or(0)
        .max(0) as usize;
    let seat_capacity = seat
        .get("concurrency")
        .and_then(super::py_i64)
        .unwrap_or(0)
        .max(0) as usize;
    let seat_used = seat_occupancy(reader, seat_name, now_us, exclude_reservation_id)?;
    if capacity == 0 {
        reasons.push("machine-disabled".to_string());
        reasons.push("machine-capacity".to_string());
    } else if occ >= capacity {
        if tokens.iter().any(|t| t.starts_with("claim:")) {
            reasons.push("machine-claim-collision".to_string());
        }
        reasons.push("machine-capacity".to_string());
    }
    if seat_capacity == 0 || seat_used >= seat_capacity {
        reasons.push("machine-capacity".to_string());
    }
    if let Some(pool_id) = seat
        .get("quota_pool")
        .and_then(PyValue::as_str)
        .filter(|s| !s.is_empty())
    {
        let (admitted, q_reasons) = admit_pool(reader, pool_id, routing, now_us)?;
        if !admitted {
            if q_reasons.iter().any(|r| r == "quota-unknown") {
                reasons.push("seat-quota-unknown".to_string());
            } else if q_reasons.iter().any(|r| r == "quota-exhausted") {
                reasons.push("seat-quota-exhausted".to_string());
            } else {
                reasons.push("seat-quota-unknown".to_string());
            }
        }
    }

    let mut unique = Vec::new();
    for r in reasons {
        if !unique.contains(&r) {
            unique.push(r);
        }
    }
    let eligible = unique.is_empty();
    Ok(CandidateRow {
        machine: machine_name.to_string(),
        seat: seat_name.to_string(),
        eligible,
        reasons: unique,
        observed_id,
    })
}

pub type ExtraReasonsFn = fn(&str, &PyValue, Option<&TelemetryRow>) -> Vec<String>;

pub type CandidateCollection = (
    Vec<CandidateRow>,
    Vec<CandidateRow>,
    Option<CandidateRow>,
    Option<&'static str>,
);

#[allow(clippy::too_many_arguments)]
pub fn collect_candidates<R, F>(
    reader: &R,
    document: &PyValue,
    routing: &PyValue,
    workload: &str,
    requirements: &PyValue,
    resolution: &PyValue,
    now_us: i64,
    machine_override: Option<&str>,
    seat_override: Option<&str>,
    mut extra_reasons: Option<F>,
) -> RTResult<CandidateCollection>
where
    R: SqlRead,
    F: FnMut(&str, &PyValue, Option<&TelemetryRow>) -> Vec<String>,
{
    let role = role_for_workload(workload);
    let role_seat = resolution
        .get("effective")
        .and_then(|e| e.get("roles"))
        .and_then(|r| r.get(role))
        .and_then(PyValue::as_str);
    let start_seat = seat_override.or(role_seat);
    let seats_obj = document
        .get("seats")
        .and_then(PyValue::as_object)
        .unwrap_or(&[]);
    let seats = if seat_override.is_none() && role != "impl" {
        if let Some(ss) = start_seat {
            if seats_obj.iter().any(|(k, _)| k == ss) {
                chain_names(Some(ss), seats_obj, "fallback")
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    } else {
        chain_names(start_seat, seats_obj, "fallback")
    };
    if seats.is_empty() {
        return Ok((Vec::new(), Vec::new(), None, Some("unknown-role")));
    }

    let machines_obj = document
        .get("machines")
        .and_then(PyValue::as_object)
        .unwrap_or(&[]);
    let all_machine_names: Vec<String> = machines_obj.iter().map(|(k, _)| k.clone()).collect();

    let mut candidates = Vec::new();
    let mut eligible = Vec::new();

    for seat_name in &seats {
        let seat_rec = seats_obj
            .iter()
            .find(|(k, _)| k == seat_name)
            .map(|(_, v)| v);
        let mut machine_names: Vec<String> = seat_rec
            .and_then(|r| r.get("eligible_machines"))
            .and_then(PyValue::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| all_machine_names.clone());
        if let Some(m) = machine_override {
            if !machine_names.iter().any(|x| x == m) {
                machine_names.insert(0, m.to_string());
            }
        }
        let mut ordered = if let Some(m) = machine_override {
            if machine_names.iter().any(|x| x == m) {
                let mut v = vec![m.to_string()];
                v.extend(machine_names.into_iter().filter(|x| x != m));
                v
            } else {
                machine_names
            }
        } else {
            let preferred = machine_names.iter().find(|name| {
                machines_obj
                    .iter()
                    .find(|(k, _)| k == *name)
                    .and_then(|(_, r)| r.get("preferred_workloads"))
                    .and_then(PyValue::as_array)
                    .is_some_and(|a| a.iter().filter_map(PyValue::as_str).any(|w| w == workload))
            });
            let start_m = preferred
                .or_else(|| machine_names.first())
                .map(String::as_str);
            let sub_records: Vec<(String, PyValue)> = machines_obj
                .iter()
                .filter(|(k, _)| machine_names.iter().any(|n| n == k))
                .cloned()
                .collect();
            let mut chained = chain_names(start_m, &sub_records, "fallback");
            for name in machine_names {
                if !chained.contains(&name) {
                    chained.push(name);
                }
            }
            chained
        };
        ordered.sort_by_key(|name| rank_machine(document, name, workload));

        for machine_name in ordered {
            let row = evaluate_pair(
                reader,
                document,
                routing,
                &machine_name,
                seat_name,
                workload,
                requirements,
                resolution,
                now_us,
                None,
                &mut extra_reasons,
            )?;
            if row.eligible {
                eligible.push(row.clone());
            }
            candidates.push(row);
        }
    }

    let selected = if machine_override.is_some() || seat_override.is_some() {
        let matching: Vec<&CandidateRow> = eligible
            .iter()
            .filter(|r| {
                machine_override.is_none_or(|m| r.machine == m)
                    && seat_override.is_none_or(|s| r.seat == s)
            })
            .collect();
        if matching.is_empty() {
            return Ok((
                candidates,
                eligible,
                None,
                Some("machine-override-ineligible"),
            ));
        }
        Some(matching[0].clone())
    } else {
        eligible.first().cloned()
    };

    if selected.is_none() {
        return Ok((candidates, eligible, None, Some("no-eligible-candidate")));
    }
    Ok((candidates, eligible, selected, None))
}

// --- Work item eligibility check (for `route`, `reservation-accept`, `work-next`) ---

pub fn evaluate_work_item_read<R: SqlRead>(
    reader: &R,
    work_id: &str,
    now_us: i64,
) -> RTResult<(bool, Option<&'static str>, Option<String>)> {
    let rows = match reader.query_rows(
        "SELECT status, burn_eligible, execution_mode, attempt_count, review_after, spend_by, \
         acceptance_json, blocker FROM work_items WHERE work_id=?",
        &[SqlValue::Text(work_id.to_string())],
    ) {
        Ok(r) => r,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg))) if msg.contains("no such table") => {
            return Ok((false, Some("work-missing"), None));
        }
        Err(e) => return Err(e.into()),
    };
    let Some(r) = rows.first() else {
        return Ok((false, Some("work-missing"), None));
    };
    let status = sql_text(&r[0]).unwrap_or_default();
    let burn_eligible = sql_i64(&r[1]).unwrap_or(0) != 0;
    let execution_mode = sql_text(&r[2]).unwrap_or_default();
    let attempt_count = sql_i64(&r[3]).unwrap_or(0);
    let review_after = sql_text(&r[4]);
    let spend_by = sql_text(&r[5]);
    let acceptance_json = sql_text(&r[6]).unwrap_or_default();
    let blocker = sql_text(&r[7]).unwrap_or_default();

    let campaign_excluded = match reader.query_rows(
        "SELECT c.work_id, m.repo FROM work_campaign_members m \
         JOIN work_campaigns c ON c.campaign_key = m.campaign_key \
         WHERE m.work_id = ? LIMIT 1",
        &[SqlValue::Text(work_id.to_string())],
    ) {
        Ok(rows) if !rows.is_empty() => {
            let camp_work_id = sql_text(&rows[0][0]).unwrap_or_default();
            let member_repo = sql_text(&rows[0][1]).unwrap_or_default();
            match reader.query_rows(
                "SELECT detail_json FROM work_events \
                 WHERE work_id = ? AND event_type = 'campaign-offered' \
                 ORDER BY seq DESC LIMIT 1",
                &[SqlValue::Text(camp_work_id)],
            ) {
                Ok(ev_rows) if !ev_rows.is_empty() => {
                    let raw = sql_text(&ev_rows[0][0]).unwrap_or_default();
                    match policy::parse_json(&raw)
                        .ok()
                        .and_then(|v| v.get("offer").cloned())
                        .and_then(|o| {
                            o.get("exclusions")
                                .and_then(PyValue::as_array)
                                .map(<[PyValue]>::to_vec)
                        }) {
                        Some(exclusions) => exclusions.iter().any(|e| {
                            e.as_str()
                                .is_some_and(|s| s.eq_ignore_ascii_case(&member_repo))
                        }),
                        None => true,
                    }
                }
                _ => false,
            }
        }
        _ => false,
    };

    if status != "ready" {
        return Ok((false, Some("work-held"), Some("not-ready".to_string())));
    }
    if campaign_excluded || !burn_eligible {
        return Ok((false, Some("work-held"), Some("not-eligible".to_string())));
    }

    // Check links (using stale_at, not stale) for source_policy and inherited acceptance.
    // Inherited acceptance comes from the oldest eligible source link (even if stale),
    // matching worklore::store::link_summary.
    let mut has_source_link = false;
    let mut has_eligible_non_stale = false;
    let mut blocking_policy: Option<String> = None;
    let mut link_acceptance: Option<Vec<PyValue>> = None;
    if let Ok(link_rows) = reader.query_rows(
        "SELECT source_policy, stale_at FROM work_links WHERE work_id=?",
        &[SqlValue::Text(work_id.to_string())],
    ) {
        if !link_rows.is_empty() {
            has_source_link = true;
            for lr in &link_rows {
                let sp = sql_text(&lr[0]).unwrap_or_default();
                let is_stale = sql_text(&lr[1]).is_some_and(|s| !s.is_empty());
                if !is_stale && sp == "eligible" {
                    has_eligible_non_stale = true;
                } else if !is_stale && sp != "eligible" && blocking_policy.is_none() {
                    blocking_policy = Some(sp);
                }
            }
        }
    }
    if let Ok(auth_rows) = reader.query_rows(
        "SELECT source_acceptance_json FROM work_links \
         WHERE work_id = ? AND source_policy = 'eligible' \
         AND link_type IN ('github', 'brigade') \
         ORDER BY synced_at ASC, link_id ASC LIMIT 1",
        &[SqlValue::Text(work_id.to_string())],
    ) {
        if let Some(ar) = auth_rows.first() {
            if let Some(arr) = sql_text(&ar[0])
                .and_then(|s| policy::parse_json(&s).ok())
                .and_then(|v| v.as_array().map(<[PyValue]>::to_vec))
                .filter(|a| !a.is_empty())
            {
                link_acceptance = Some(arr);
            }
        }
    }

    let item_acceptance = policy::parse_json(&acceptance_json)
        .ok()
        .and_then(|v| v.as_array().map(<[PyValue]>::to_vec))
        .unwrap_or_default();
    let effective_acceptance = if !item_acceptance.is_empty() {
        item_acceptance
    } else {
        link_acceptance.unwrap_or_default()
    };
    if effective_acceptance.is_empty() || effective_acceptance.len() > 20 {
        return Ok((
            false,
            Some("work-held"),
            Some("acceptance-required".to_string()),
        ));
    }
    if execution_mode == "manual" {
        return Ok((false, Some("work-held"), Some("manual-mode".to_string())));
    }
    if !blocker.is_empty() {
        return Ok((false, Some("work-held"), Some("blocker".to_string())));
    }
    if attempt_count >= 2 {
        return Ok((false, Some("work-held"), Some("attempt-limit".to_string())));
    }
    if let Some(ra) = review_after.as_deref() {
        if let Some(ra_us) = policy::parse_iso_us(ra) {
            if ra_us > now_us {
                return Ok((false, Some("work-held"), Some("review-after".to_string())));
            }
        }
    }
    if let Some(sb) = spend_by.as_deref() {
        if let Some(sb_us) = policy::parse_iso_us(sb) {
            if sb_us <= now_us {
                return Ok((false, Some("work-held"), Some("spend-by".to_string())));
            }
        }
    }
    if has_source_link && (!has_eligible_non_stale || blocking_policy.is_some()) {
        return Ok((false, Some("work-held"), Some("source-policy".to_string())));
    }
    Ok((true, None, None))
}

// --- Reservation helpers ---

struct ReservationRequest {
    reservation_id: String,
    decision_id: String,
    session_id: String,
}

fn parse_reservation_request(payload: &[(String, PyValue)]) -> Result<ReservationRequest, ApiErr> {
    let reservation_id = routing_bounded(
        get_field(payload, "reservation_id"),
        "reservation_id",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    let decision_id = routing_bounded(
        get_field(payload, "decision_id"),
        "decision_id",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    let session_id = routing_bounded(
        get_field(payload, "session_id"),
        "session_id",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    Ok(ReservationRequest {
        reservation_id,
        decision_id,
        session_id,
    })
}

struct ReservationRow {
    reservation_id: String,
    decision_id: String,
    session_id: String,
    machine: String,
    seat: String,
    node_id: String,
    state: String,
    accepted: bool,
    expires_at: String,
}

fn load_reservation_tx(tx: &dyn WriteTx, req: &ReservationRequest) -> RTResult<ReservationRow> {
    let rows = tx.query(
        "SELECT reservation_id, decision_id, session_id, machine, seat, node_id, origin_node, \
         state, accepted, expires_at FROM fleet_reservations WHERE reservation_id=?",
        &[SqlValue::Text(req.reservation_id.clone())],
    )?;
    let Some(r) = rows.first() else {
        return Err(ApiErr::invalid(format!(
            "fleet reservation {} does not exist",
            policy_doc::py_repr(&req.reservation_id)
        ))
        .into());
    };
    let row = ReservationRow {
        reservation_id: sql_text(&r[0]).unwrap_or_default(),
        decision_id: sql_text(&r[1]).unwrap_or_default(),
        session_id: sql_text(&r[2]).unwrap_or_default(),
        machine: sql_text(&r[3]).unwrap_or_default(),
        seat: sql_text(&r[4]).unwrap_or_default(),
        node_id: sql_text(&r[5]).unwrap_or_default(),
        state: sql_text(&r[7]).unwrap_or_default(),
        accepted: sql_i64(&r[8]).unwrap_or(0) != 0,
        expires_at: sql_text(&r[9]).unwrap_or_default(),
    };
    if row.decision_id != req.decision_id || row.session_id != req.session_id {
        return Err(
            ApiErr::invalid("fleet reservation does not match decision_id/session_id").into(),
        );
    }
    Ok(row)
}

fn reservation_payload(row: &ReservationRow, state_override: Option<&str>) -> PyValue {
    py_obj(vec![
        ("schema", PyValue::s(RESERVATION_SCHEMA)),
        ("reservation_id", PyValue::s(&row.reservation_id)),
        ("decision_id", PyValue::s(&row.decision_id)),
        ("state", PyValue::s(state_override.unwrap_or(&row.state))),
        ("expires_at", PyValue::s(&row.expires_at)),
    ])
}

/// `POST /policy` action `reservation-accept`
pub fn handle_reservation_accept(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let parsed = parse_reservation_request(payload)?;
    let row = load_reservation_tx(tx, &parsed)?;
    let Some(decision) = load_decision_row_tx(tx, &parsed.decision_id)? else {
        return Err(ApiErr::invalid("fleet routing decision does not exist").into());
    };
    let current = fetch_current_tx(tx)?;
    let sel_machine = decision.selected.get("machine").and_then(PyValue::as_str);
    let sel_seat = decision.selected.get("seat").and_then(PyValue::as_str);
    if decision.reservation_id.as_deref() != Some(row.reservation_id.as_str())
        || decision.selected_machine.as_deref() != Some(row.machine.as_str())
        || decision.selected_seat.as_deref() != Some(row.seat.as_str())
        || sel_machine != Some(row.machine.as_str())
        || sel_seat != Some(row.seat.as_str())
        || node_for_machine(&current.document, &row.machine).as_deref()
            != Some(row.node_id.as_str())
    {
        return Err(ApiErr::invalid("stored decision and reservation bindings disagree").into());
    }
    if row.node_id != caller_node {
        return Err(
            ApiErr::forbidden("only the selected target node may accept this reservation").into(),
        );
    }
    if row.state == "released" {
        return Err(ApiErr::invalid("fleet reservation is already released").into());
    }
    let now_us = wire::epoch_us(clock);
    let valid_expiry = parse_aware_iso_us(&row.expires_at).is_some_and(|e| e > now_us);
    if !valid_expiry {
        return Err(ApiErr::invalid("fleet reservation expiry is invalid or expired").into());
    }
    if row.accepted {
        return Ok(Outcome::Json(
            200,
            reservation_payload(&row, Some("accepted")),
        ));
    }
    let consumer = text_field(
        decision.consumer.as_deref().map(PyValue::s).as_ref(),
        "consumer",
        true,
    )?
    .unwrap();
    if current
        .document
        .get("consumers")
        .and_then(|c| c.get(&consumer))
        .and_then(PyValue::as_object)
        .is_none()
    {
        return Err(ApiErr::new(
            400,
            "enrollment-required",
            format!("consumer '{consumer}' is not enrolled in the current policy"),
        )
        .with_extra("coverage", PyValue::s("unknown"))
        .into());
    }
    let Some(workload) = decision
        .request_document
        .get("workload")
        .and_then(PyValue::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Err(ApiErr::invalid("stored decision workload is missing").into());
    };
    revalidate_tx(
        tx,
        &parsed.decision_id,
        &parsed.session_id,
        &consumer,
        decision.repo_identity.as_deref(),
        workload,
        caller_node,
        clock,
    )?;

    if let Some(seat) = current.document.get("seats").and_then(|s| s.get(&row.seat)) {
        let bindings = effective_seat_bindings(&current.document, Some(&consumer), &row.seat);
        let retirements = raw_retired_rows_tx(tx)?;
        let provider = seat.get("provider").and_then(PyValue::as_str).unwrap_or("");
        for identity in binding_launch_models(seat, &bindings) {
            if retired_reason(provider, &identity, Some(&retirements)).is_some() {
                return Err(ApiErr::new(400, "retired", "the selected model is retired").into());
            }
        }
    }

    if let Some(work_id) = decision.work_id.as_deref().filter(|s| !s.is_empty()) {
        let (ok, reason, detail) = evaluate_work_item_read(&tx, work_id, now_us)?;
        if !ok {
            let held = detail.unwrap_or_else(|| reason.unwrap_or("work-held").to_string());
            return Err(ApiErr::invalid(format!(
                "the bound work item is no longer eligible: {held}"
            ))
            .into());
        }
    }

    let now_iso = wire::iso_us(now_us);
    tx.execute(
        "UPDATE fleet_reservations SET accepted=1, updated_at=? WHERE reservation_id=?",
        &[
            SqlValue::Text(now_iso.clone()),
            SqlValue::Text(row.reservation_id.clone()),
        ],
    )?;
    tx.execute(
        "UPDATE fleet_dispatch_intents SET state='accepted', updated_at=? WHERE decision_id=?",
        &[
            SqlValue::Text(now_iso),
            SqlValue::Text(row.decision_id.clone()),
        ],
    )?;

    Ok(Outcome::Json(
        200,
        reservation_payload(&row, Some("accepted")),
    ))
}

/// `POST /policy` action `reservation-renew`
pub fn handle_reservation_renew(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let parsed = parse_reservation_request(payload)?;
    let mut row = load_reservation_tx(tx, &parsed)?;
    if row.node_id != caller_node {
        return Err(
            ApiErr::forbidden("only the selected target node may renew this reservation").into(),
        );
    }
    if !row.accepted {
        return Err(ApiErr::forbidden("only an accepted target reservation may be renewed").into());
    }
    if row.state == "released" {
        return Err(ApiErr::invalid("fleet reservation is already released").into());
    }
    let now_us = wire::epoch_us(clock);
    if policy::parse_iso_us(&row.expires_at).is_none_or(|e| e <= now_us) {
        return Err(
            ApiErr::invalid("fleet reservation has expired and cannot be resurrected").into(),
        );
    }
    let current = fetch_current_tx(tx)?;
    let ttl = current
        .document
        .get("routing")
        .and_then(|r| r.get("reservation_ttl_seconds"))
        .and_then(super::py_i64)
        .unwrap_or(super::DEFAULT_RESERVATION_TTL_SECONDS);
    let new_expiry = wire::iso_us(now_us + ttl * 1_000_000);
    let now_iso = wire::iso_us(now_us);
    tx.execute(
        "UPDATE fleet_reservations SET expires_at=?, updated_at=? WHERE reservation_id=?",
        &[
            SqlValue::Text(new_expiry.clone()),
            SqlValue::Text(now_iso),
            SqlValue::Text(row.reservation_id.clone()),
        ],
    )?;
    row.expires_at = new_expiry;
    Ok(Outcome::Json(200, reservation_payload(&row, None)))
}

/// `POST /policy` action `reservation-release`
pub fn handle_reservation_release(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let parsed = parse_reservation_request(payload)?;
    let mut row = load_reservation_tx(tx, &parsed)?;
    if row.node_id != caller_node {
        return Err(ApiErr::forbidden(
            "only the selected target node may release this reservation",
        )
        .into());
    }
    if !row.accepted && row.state != "released" {
        return Err(
            ApiErr::forbidden("only an accepted target reservation may be released").into(),
        );
    }
    let now_iso = wire::iso_us(wire::epoch_us(clock));
    tx.execute(
        "UPDATE fleet_reservations SET state='released', updated_at=? WHERE reservation_id=?",
        &[
            SqlValue::Text(now_iso.clone()),
            SqlValue::Text(row.reservation_id.clone()),
        ],
    )?;
    tx.execute(
        "UPDATE fleet_dispatch_intents SET state='released', updated_at=? WHERE decision_id=?",
        &[
            SqlValue::Text(now_iso),
            SqlValue::Text(row.decision_id.clone()),
        ],
    )?;
    row.state = "released".to_string();
    Ok(Outcome::Json(200, reservation_payload(&row, None)))
}

// --- `route` (`fleet_hub_routing.route` + `public_route`) ---

#[allow(clippy::too_many_arguments)]
fn revalidate_tx(
    tx: &dyn WriteTx,
    decision_id: &str,
    session_id: &str,
    consumer: &str,
    repo_identity: Option<&str>,
    workload: &str,
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<PyValue> {
    let Some(stored) = load_decision_row_tx(tx, decision_id)? else {
        return Err(ApiErr::invalid(format!(
            "fleet routing decision {} does not exist",
            policy_doc::py_repr(decision_id)
        ))
        .into());
    };
    let current = fetch_current_tx(tx)?;
    let target_node = stored
        .selected_machine
        .as_deref()
        .and_then(|m| node_for_machine(&current.document, m));
    if target_node.as_deref() != Some(caller_node) {
        return Err(ApiErr::forbidden(
            "only the selected target node may revalidate this decision",
        )
        .into());
    }
    if stored.session_id.as_deref() != Some(session_id) {
        return Err(ApiErr::forbidden("session does not match the stored decision").into());
    }
    if stored.consumer.as_deref() != Some(consumer) {
        return Err(ApiErr::forbidden("consumer does not match the stored decision").into());
    }
    if stored.repo_identity.as_deref().unwrap_or("") != repo_identity.unwrap_or("") {
        return Err(ApiErr::forbidden("repository does not match the stored decision").into());
    }
    if stored.policy_version != current.revision || stored.policy_digest != current.digest {
        return Err(ApiErr::conflict(
            "policy-mismatch: current policy does not match the stored decision",
        )
        .into());
    }
    let now_us = wire::epoch_us(clock);
    let res_id = stored.reservation_id.as_deref().unwrap_or("");
    let res_rows = tx.query(
        "SELECT state, accepted, expires_at FROM fleet_reservations WHERE reservation_id=?",
        &[SqlValue::Text(res_id.to_string())],
    )?;
    let Some(res_r) = res_rows.first() else {
        return Err(ApiErr::invalid("fleet routing reservation is not live").into());
    };
    if sql_text(&res_r[0]).as_deref() == Some("released") {
        return Err(ApiErr::invalid("fleet routing reservation is not live").into());
    }
    let accepted = sql_i64(&res_r[1]).unwrap_or(0) != 0;
    let exp_us = sql_text(&res_r[2]).and_then(|s| policy::parse_iso_us(&s));
    if !accepted && exp_us.is_none_or(|e| e <= now_us) {
        return Err(ApiErr::invalid(
            "fleet routing reservation expired unclaimed and cannot launch",
        )
        .into());
    }
    if accepted && exp_us.is_some_and(|e| e <= now_us) {
        return Err(
            ApiErr::conflict("reservation-unknown: accepted reservation lost heartbeat").into(),
        );
    }
    if let (Some(sm), Some(ss)) = (&stored.selected_machine, &stored.selected_seat) {
        let routing = current
            .document
            .get("routing")
            .cloned()
            .unwrap_or_else(|| PyValue::Object(Vec::new()));
        let reqs = routing
            .get("workload_requirements")
            .and_then(|w| w.get(workload))
            .cloned()
            .unwrap_or_else(|| PyValue::Object(Vec::new()));
        let resolution =
            resolve_policy(&current.document, Some(consumer), repo_identity, None, None)?;
        let mut no_extra: Option<ExtraReasonsFn> = None;
        let pair = evaluate_pair(
            &tx,
            &current.document,
            &routing,
            sm,
            ss,
            workload,
            &reqs,
            &resolution,
            now_us,
            Some(res_id),
            &mut no_extra,
        )?;
        if !pair.eligible {
            return Err(ApiErr::conflict(format!(
                "revalidate-ineligible: {}",
                pair.reasons.join(", ")
            ))
            .into());
        }
    }
    // Load stored document for public_route projection.
    let doc_rows = tx.query(
        "SELECT document FROM fleet_route_decisions WHERE decision_id=?",
        &[SqlValue::Text(decision_id.to_string())],
    )?;
    let doc = doc_rows
        .first()
        .and_then(|r| sql_text(&r[0]))
        .and_then(|s| policy_write::parse_stored_json(&s).ok())
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    Ok(public_route_py(&doc))
}

fn public_route_py(payload: &PyValue) -> PyValue {
    let mut cands = Vec::new();
    if let Some(arr) = payload.get("candidates").and_then(PyValue::as_array) {
        for row in arr {
            let reason = if let Some(reasons) = row.get("reasons").and_then(PyValue::as_array) {
                let parts: Vec<&str> = reasons
                    .iter()
                    .filter_map(PyValue::as_str)
                    .filter(|s| !s.is_empty())
                    .collect();
                if parts.is_empty() {
                    PyValue::Null
                } else {
                    PyValue::s(&parts.join(", "))
                }
            } else {
                row.get("reason").cloned().unwrap_or(PyValue::Null)
            };
            cands.push(py_obj(vec![
                (
                    "machine",
                    row.get("machine").cloned().unwrap_or(PyValue::Null),
                ),
                ("seat", row.get("seat").cloned().unwrap_or(PyValue::Null)),
                (
                    "eligible",
                    PyValue::Bool(
                        row.get("eligible")
                            .and_then(PyValue::as_bool)
                            .unwrap_or(false),
                    ),
                ),
                ("reason", reason),
            ]));
        }
    }
    py_obj(vec![
        ("schema", PyValue::s(ROUTE_SCHEMA)),
        (
            "decision_id",
            payload.get("decision_id").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "policy_version",
            payload
                .get("policy_version")
                .cloned()
                .unwrap_or(PyValue::Null),
        ),
        (
            "policy_digest",
            payload
                .get("policy_digest")
                .cloned()
                .unwrap_or(PyValue::Null),
        ),
        (
            "selected",
            payload.get("selected").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "reason",
            payload.get("reason").cloned().unwrap_or(PyValue::Null),
        ),
        ("candidates", PyValue::Array(cands)),
        (
            "reservation_id",
            payload
                .get("reservation_id")
                .cloned()
                .unwrap_or(PyValue::Null),
        ),
        (
            "expires_at",
            payload.get("expires_at").cloned().unwrap_or(PyValue::Null),
        ),
    ])
}

fn route_request_digest(req: &PyValue) -> String {
    let material = py_obj(vec![
        (
            "consumer",
            req.get("consumer").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "repo_identity",
            req.get("repo_identity").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "session_id",
            req.get("session_id").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "origin",
            req.get("origin").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "workload",
            req.get("workload").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "machine",
            req.get("machine").cloned().unwrap_or(PyValue::Null),
        ),
        ("seat", req.get("seat").cloned().unwrap_or(PyValue::Null)),
        (
            "override_reason",
            req.get("override_reason").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "work_id",
            req.get("work_id").cloned().unwrap_or(PyValue::Null),
        ),
    ]);
    let canonical = policy_doc::canonical_json(&material);
    format!("sha256:{}", hex_sha256(canonical.as_bytes()))
}

fn dump_json(value: &PyValue) -> Result<String, ApiErr> {
    let rendered = policy_doc::canonical_json(value);
    if rendered.len() > MAX_JSON {
        return Err(ApiErr::invalid(
            "fleet routing payload exceeded the size limit",
        ));
    }
    Ok(rendered)
}

#[allow(clippy::too_many_arguments)]
fn store_decision_tx(
    tx: &dyn WriteTx,
    req_py: &PyValue,
    req_digest: &str,
    caller_node: &str,
    current: &super::CurrentPolicy,
    selected: Option<(&str, &str)>,
    reason: &str,
    candidates: &[CandidateRow],
    override_reason: Option<&str>,
    reservation_id: Option<&str>,
    expires_at: Option<&str>,
    decision_id: &str,
    generation: i64,
    task_role: Option<PyValue>,
    now_iso: &str,
) -> RTResult<PyValue> {
    let selected_val = match selected {
        Some((m, s)) => py_obj(vec![("machine", PyValue::s(m)), ("seat", PyValue::s(s))]),
        None => PyValue::Null,
    };
    let cands_py: Vec<PyValue> = candidates.iter().map(CandidateRow::to_py).collect();
    let mut fields = vec![
        ("schema".to_string(), PyValue::s(ROUTE_SCHEMA)),
        ("decision_id".to_string(), PyValue::s(decision_id)),
        ("policy_version".to_string(), PyValue::Int(current.revision)),
        ("policy_digest".to_string(), PyValue::s(&current.digest)),
        ("selected".to_string(), selected_val),
        ("reason".to_string(), PyValue::s(reason)),
        ("candidates".to_string(), PyValue::Array(cands_py)),
        (
            "reservation_id".to_string(),
            reservation_id.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        (
            "expires_at".to_string(),
            expires_at.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        (
            "override_reason".to_string(),
            override_reason.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        ("created_at".to_string(), PyValue::s(now_iso)),
        (
            "work_id".to_string(),
            req_py.get("work_id").cloned().unwrap_or(PyValue::Null),
        ),
        ("admission_generation".to_string(), PyValue::Int(generation)),
    ];
    if let Some(tr) = task_role {
        fields.push(("task_role".to_string(), tr));
    }
    let payload = PyValue::Object(fields);

    let consumer = req_py
        .get("consumer")
        .and_then(PyValue::as_str)
        .unwrap_or("");
    let repo_id = req_py.get("repo_identity").and_then(PyValue::as_str);
    let session_id = req_py
        .get("session_id")
        .and_then(PyValue::as_str)
        .unwrap_or("");
    let origin = req_py.get("origin").and_then(PyValue::as_str);
    let workload = req_py.get("workload").and_then(PyValue::as_str);
    let work_id = req_py.get("work_id").and_then(PyValue::as_str);

    let req_key = format!(
        "{caller_node}\0{consumer}\0{}\0{session_id}\0{generation}",
        repo_id.unwrap_or("")
    );
    let req_doc_json = dump_json(req_py)?;
    let doc_json = dump_json(&payload)?;

    tx.execute(
        "INSERT INTO fleet_route_decisions (decision_id, request_key, request_digest, admission_generation, \
         policy_version, policy_digest, origin, origin_node, session_id, consumer, repo_identity, workload, \
         work_id, selected_machine, selected_seat, reservation_id, reason, override_reason, request_document, \
         document, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            SqlValue::Text(decision_id.to_string()),
            SqlValue::Text(req_key),
            SqlValue::Text(req_digest.to_string()),
            SqlValue::Integer(generation),
            SqlValue::Integer(current.revision),
            SqlValue::Text(current.digest.clone()),
            origin
                .map(|s| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            SqlValue::Text(caller_node.to_string()),
            SqlValue::Text(session_id.to_string()),
            SqlValue::Text(consumer.to_string()),
            repo_id
                .map(|s| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            workload
                .map(|s| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            work_id
                .map(|s| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            selected
                .map(|(m, _)| SqlValue::Text(m.to_string()))
                .unwrap_or(SqlValue::Null),
            selected
                .map(|(_, s)| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            reservation_id
                .map(|s| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            SqlValue::Text(reason.to_string()),
            override_reason
                .map(|s| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            SqlValue::Text(req_doc_json),
            SqlValue::Text(doc_json),
            SqlValue::Text(now_iso.to_string()),
        ],
    )?;

    Ok(public_route_py(&payload))
}

/// `POST /policy` action `route`
pub fn handle_route(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let routed_fields: Vec<(String, PyValue)> = payload
        .iter()
        .filter(|(k, _)| k != "action")
        .cloned()
        .collect();
    let unknown = unknown_keys(
        &routed_fields,
        &[
            "consumer",
            "repo_identity",
            "session_id",
            "origin",
            "workload",
            "machine",
            "seat",
            "override_reason",
            "work_id",
            "decision_id",
        ],
    );
    if !unknown.is_empty() {
        return Err(ApiErr::invalid(format!(
            "unknown fleet routing field(s): {}",
            unknown.join(", ")
        ))
        .into());
    }
    let consumer = routing_bounded(
        get_field(&routed_fields, "consumer"),
        "consumer",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    let repo_identity = routing_bounded(
        get_field(&routed_fields, "repo_identity"),
        "repo_identity",
        policy_doc::MAX_TEXT,
        false,
    )?;
    let session_id = routing_bounded(
        get_field(&routed_fields, "session_id"),
        "session_id",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    let origin = routing_bounded(
        get_field(&routed_fields, "origin"),
        "origin",
        policy_doc::MAX_TEXT,
        false,
    )?;
    let workload = routing_bounded(
        get_field(&routed_fields, "workload"),
        "workload",
        policy_doc::MAX_TEXT,
        true,
    )?
    .unwrap();
    let machine = routing_bounded(
        get_field(&routed_fields, "machine"),
        "machine",
        policy_doc::MAX_TEXT,
        false,
    )?;
    let seat = routing_bounded(
        get_field(&routed_fields, "seat"),
        "seat",
        policy_doc::MAX_TEXT,
        false,
    )?;
    let override_reason = routing_bounded(
        get_field(&routed_fields, "override_reason"),
        "override_reason",
        512,
        false,
    )?;
    let work_id = routing_bounded(
        get_field(&routed_fields, "work_id"),
        "work_id",
        policy_doc::MAX_TEXT,
        false,
    )?;
    let decision_id = routing_bounded(
        get_field(&routed_fields, "decision_id"),
        "decision_id",
        policy_doc::MAX_TEXT,
        false,
    )?;

    let current = fetch_current_tx(tx)?;
    let now_us = wire::epoch_us(clock);
    let now_iso = wire::iso_us(now_us);

    if decision_id.is_none() {
        let Some(orig) = origin.as_deref().filter(|s| !s.is_empty()) else {
            return Err(ApiErr::invalid("fleet routing field 'origin' is required").into());
        };
        let ok = orig == caller_node
            || current
                .document
                .get("machines")
                .and_then(|m| m.get(orig))
                .and_then(|r| r.get("node_id"))
                .and_then(PyValue::as_str)
                == Some(caller_node);
        if !ok {
            return Err(
                ApiErr::forbidden("origin must authenticate as the mapped caller node").into(),
            );
        }
    }
    if let Some(ref ri) = repo_identity {
        if validate_repo_identity(ri).is_none() {
            return Err(
                ApiErr::invalid("repo_identity must be a credential-free canonical id").into(),
            );
        }
    }
    if let Some(ref dec_id) = decision_id {
        let out = revalidate_tx(
            tx,
            dec_id,
            &session_id,
            &consumer,
            repo_identity.as_deref(),
            &workload,
            caller_node,
            clock,
        )?;
        return Ok(Outcome::Json(200, out));
    }

    let req_py = py_obj(vec![
        ("consumer", PyValue::s(&consumer)),
        (
            "repo_identity",
            repo_identity
                .as_deref()
                .map(PyValue::s)
                .unwrap_or(PyValue::Null),
        ),
        ("session_id", PyValue::s(&session_id)),
        (
            "origin",
            origin.as_deref().map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        ("workload", PyValue::s(&workload)),
        (
            "machine",
            machine.as_deref().map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        (
            "seat",
            seat.as_deref().map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        (
            "override_reason",
            override_reason
                .as_deref()
                .map(PyValue::s)
                .unwrap_or(PyValue::Null),
        ),
        (
            "work_id",
            work_id.as_deref().map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        ("decision_id", PyValue::Null),
    ]);
    let digest = route_request_digest(&req_py);

    // Check idempotent replay / conflict on latest decision for (session_id, consumer, repo_identity).
    let existing_rows = tx.query(
        "SELECT document, origin_node, request_digest, reservation_id, admission_generation \
         FROM fleet_route_decisions WHERE session_id=? AND IFNULL(consumer,'')=? \
         AND IFNULL(repo_identity,'')=? ORDER BY admission_generation DESC, created_at DESC LIMIT 1",
        &[
            SqlValue::Text(session_id.clone()),
            SqlValue::Text(consumer.clone()),
            SqlValue::Text(repo_identity.clone().unwrap_or_default()),
        ],
    )?;
    let mut generation = 0i64;
    if let Some(ex) = existing_rows.first() {
        let ex_origin = sql_text(&ex[1]).unwrap_or_default();
        let ex_digest = sql_text(&ex[2]).unwrap_or_default();
        let ex_res_id = sql_text(&ex[3]);
        let ex_gen = sql_i64(&ex[4]).unwrap_or(0);
        if ex_origin != caller_node {
            return Err(ApiErr::forbidden("session key is owned by another node").into());
        }
        if ex_digest != digest {
            return Err(ApiErr::conflict(
                "request-conflict: session already has a different routing request",
            )
            .into());
        }
        let ex_doc = sql_text(&ex[0])
            .and_then(|s| policy_write::parse_stored_json(&s).ok())
            .unwrap_or_else(|| PyValue::Object(Vec::new()));
        if ex_doc
            .get("selected")
            .is_some_and(|v| !matches!(v, PyValue::Null))
        {
            if let Some(ref rid) = ex_res_id {
                let res_r = tx.query(
                    "SELECT state, accepted, expires_at FROM fleet_reservations WHERE reservation_id=?",
                    &[SqlValue::Text(rid.clone())],
                )?;
                if let Some(rr) = res_r.first() {
                    if sql_text(&rr[0]).as_deref() != Some("released") {
                        let accepted = sql_i64(&rr[1]).unwrap_or(0) != 0;
                        let exp_us = sql_text(&rr[2]).and_then(|s| policy::parse_iso_us(&s));
                        if accepted && exp_us.is_some_and(|e| e <= now_us) {
                            return Err(ApiErr::conflict(
                                "reservation-unknown: accepted reservation lost heartbeat",
                            )
                            .into());
                        }
                        if accepted || exp_us.is_some_and(|e| e > now_us) {
                            return Ok(Outcome::Json(200, public_route_py(&ex_doc)));
                        }
                    }
                }
            }
        }
        generation = ex_gen + 1;
    }

    let deny_and_store = |reason: &str,
                          cands: &[CandidateRow],
                          ov_reason: Option<&str>,
                          task_role: Option<PyValue>|
     -> RTResult<Outcome> {
        let dec_id = mint_id("dec-");
        let out = store_decision_tx(
            tx,
            &req_py,
            &digest,
            caller_node,
            &current,
            None,
            reason,
            cands,
            ov_reason,
            None,
            None,
            &dec_id,
            generation,
            task_role,
            &now_iso,
        )?;
        Ok(Outcome::Json(200, out))
    };

    if current
        .document
        .get("consumers")
        .and_then(|c| c.get(&consumer))
        .is_none()
    {
        return deny_and_store("enrollment-required", &[], override_reason.as_deref(), None);
    }
    if let Some(ref wid) = work_id {
        let (ok, reason, _) = evaluate_work_item_read(&tx, wid, now_us)?;
        if !ok {
            return deny_and_store(
                reason.unwrap_or("work-held"),
                &[],
                override_reason.as_deref(),
                None,
            );
        }
    }
    if (machine.is_some() || seat.is_some()) && override_reason.is_none() {
        return deny_and_store("override-reason-required", &[], None, None);
    }
    let routing = current
        .document
        .get("routing")
        .cloned()
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    if routing.get("enabled").and_then(PyValue::as_bool) != Some(true) {
        return deny_and_store("routing-disabled", &[], override_reason.as_deref(), None);
    }
    let Some(requirements) = routing
        .get("workload_requirements")
        .and_then(|w| w.get(&workload))
    else {
        return deny_and_store("unknown-workload", &[], override_reason.as_deref(), None);
    };

    let resolution = resolve_policy(
        &current.document,
        Some(&consumer),
        repo_identity.as_deref(),
        None,
        override_reason.as_deref(),
    )?;
    let role = role_for_workload(&workload);
    let task_role = if role != "impl" {
        let role_seat = resolution
            .get("effective")
            .and_then(|e| e.get("roles"))
            .and_then(|r| r.get(role))
            .and_then(PyValue::as_str);
        let src_layer = resolution
            .get("sources")
            .and_then(|s| s.get(&format!("roles.{role}")))
            .and_then(|x| x.get("layer"))
            .cloned()
            .unwrap_or(PyValue::Null);
        let fallback_val = if seat.is_some() {
            PyValue::s("explicit-seat")
        } else {
            let seats_obj = current
                .document
                .get("seats")
                .and_then(PyValue::as_object)
                .unwrap_or(&[]);
            let ch = chain_names(role_seat, seats_obj, "fallback");
            if ch.len() > 1 {
                PyValue::Array(ch[1..].iter().map(|s| PyValue::s(s)).collect())
            } else {
                PyValue::s("disabled")
            }
        };
        Some(py_obj(vec![
            ("workload", PyValue::s(&workload)),
            ("role", PyValue::s(role)),
            (
                "seat",
                seat.as_deref()
                    .or(role_seat)
                    .map(PyValue::s)
                    .unwrap_or(PyValue::Null),
            ),
            ("source_layer", src_layer),
            ("fallback", fallback_val),
            ("explicit_seat", PyValue::Bool(seat.is_some())),
        ]))
    } else {
        None
    };

    let no_extra: Option<ExtraReasonsFn> = None;
    let (candidates, _eligible, selected_row, denial) = collect_candidates(
        &tx,
        &current.document,
        &routing,
        &workload,
        requirements,
        &resolution,
        now_us,
        machine.as_deref(),
        seat.as_deref(),
        no_extra,
    )?;

    if let Some(denial_reason) = denial {
        return deny_and_store(
            denial_reason,
            &candidates,
            override_reason.as_deref(),
            task_role,
        );
    }
    let sel = selected_row.unwrap();
    let dec_id = mint_id("dec-");
    let res_id = mint_id("rsv-");
    let ttl = routing
        .get("reservation_ttl_seconds")
        .and_then(super::py_i64)
        .unwrap_or(super::DEFAULT_RESERVATION_TTL_SECONDS);
    let expires_at = wire::iso_us(now_us + ttl * 1_000_000);
    let target_node = node_for_machine(&current.document, &sel.machine).unwrap_or_default();

    tx.execute(
        "INSERT INTO fleet_reservations (reservation_id, decision_id, session_id, machine, seat, node_id, \
         origin_node, state, accepted, expires_at, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 0, ?, ?, ?)",
        &[
            SqlValue::Text(res_id.clone()),
            SqlValue::Text(dec_id.clone()),
            SqlValue::Text(session_id.clone()),
            SqlValue::Text(sel.machine.clone()),
            SqlValue::Text(sel.seat.clone()),
            SqlValue::Text(target_node.clone()),
            SqlValue::Text(caller_node.to_string()),
            SqlValue::Text(expires_at.clone()),
            SqlValue::Text(now_iso.clone()),
            SqlValue::Text(now_iso.clone()),
        ],
    )?;
    tx.execute(
        "INSERT INTO fleet_dispatch_intents (decision_id, reservation_id, session_id, origin_node, \
         target_node, state, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)",
        &[
            SqlValue::Text(dec_id.clone()),
            SqlValue::Text(res_id.clone()),
            SqlValue::Text(session_id.clone()),
            SqlValue::Text(caller_node.to_string()),
            SqlValue::Text(target_node),
            SqlValue::Text(now_iso.clone()),
            SqlValue::Text(now_iso.clone()),
        ],
    )?;

    let out = store_decision_tx(
        tx,
        &req_py,
        &digest,
        caller_node,
        &current,
        Some((&sel.machine, &sel.seat)),
        "selected",
        &candidates,
        override_reason.as_deref(),
        Some(&res_id),
        Some(&expires_at),
        &dec_id,
        generation,
        task_role,
        &now_iso,
    )?;
    Ok(Outcome::Json(200, out))
}

// --- `work-next` (read-only on `ReaderPool`) ---

fn work_next_empty(reason: &str, considered: Vec<PyValue>) -> PyValue {
    py_obj(vec![
        ("schema", PyValue::s(WORK_NEXT_SCHEMA)),
        ("work_id", PyValue::Null),
        ("item", PyValue::Null),
        (
            "route",
            py_obj(vec![
                ("selected", PyValue::Null),
                ("candidates", PyValue::Array(Vec::new())),
                ("reason", PyValue::s(reason)),
            ]),
        ),
        ("considered", PyValue::Array(considered)),
    ])
}

fn preview_route_for_work(
    c: &Connection,
    consumer: &str,
    workload: &str,
    now_us: i64,
) -> RTResult<PyValue> {
    let rev: i64 = c
        .query_row(
            "SELECT current_revision FROM fleet_policy_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(|_| ApiErr::invalid("fleet policy is not initialized"))?;
    let doc_text: String = c
        .query_row(
            "SELECT document FROM fleet_policy_revisions WHERE revision=?",
            [rev],
            |r| r.get(0),
        )
        .map_err(|_| ApiErr::invalid("fleet policy is not initialized"))?;
    let document = policy_write::parse_stored_json(&doc_text)
        .map_err(|_| ApiErr::invalid("stored fleet policy document is not valid JSON"))?;
    let routing = document
        .get("routing")
        .cloned()
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    if document
        .get("consumers")
        .and_then(|m| m.get(consumer))
        .is_none()
    {
        return Ok(py_obj(vec![
            ("selected", PyValue::Null),
            ("candidates", PyValue::Array(Vec::new())),
            ("reason", PyValue::s("enrollment-required")),
        ]));
    }
    if routing.get("enabled").and_then(PyValue::as_bool) != Some(true) {
        return Ok(py_obj(vec![
            ("selected", PyValue::Null),
            ("candidates", PyValue::Array(Vec::new())),
            ("reason", PyValue::s("routing-disabled")),
        ]));
    }
    let Some(requirements) = routing
        .get("workload_requirements")
        .and_then(|w| w.get(workload))
    else {
        return Ok(py_obj(vec![
            ("selected", PyValue::Null),
            ("candidates", PyValue::Array(Vec::new())),
            ("reason", PyValue::s("unknown-workload")),
        ]));
    };
    let resolution = resolve_policy(&document, Some(consumer), None, None, None)?;
    let no_extra: Option<ExtraReasonsFn> = None;
    let (candidates, _eligible, selected_row, denial) = collect_candidates(
        c,
        &document,
        &routing,
        workload,
        requirements,
        &resolution,
        now_us,
        None,
        None,
        no_extra,
    )?;
    let cands_py: Vec<PyValue> = candidates.iter().map(CandidateRow::to_py).collect();
    if let Some(d) = denial {
        return Ok(py_obj(vec![
            ("selected", PyValue::Null),
            ("candidates", PyValue::Array(cands_py)),
            ("reason", PyValue::s(d)),
        ]));
    }
    let sel = selected_row.unwrap();
    Ok(py_obj(vec![
        (
            "selected",
            py_obj(vec![
                ("machine", PyValue::s(&sel.machine)),
                ("seat", PyValue::s(&sel.seat)),
            ]),
        ),
        ("candidates", PyValue::Array(cands_py)),
        ("reason", PyValue::s("selected")),
    ]))
}

/// `POST /policy` action `work-next` (pure read on query-only reader).
pub fn handle_work_next(
    c: &Connection,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> Outcome {
    let unknown = unknown_keys(payload, &["action", "consumer", "workload"]);
    if !unknown.is_empty() {
        return ApiErr::invalid(format!(
            "unknown work-next field(s): {}",
            unknown.join(", ")
        ))
        .outcome();
    }
    let consumer = match text_field(get_field(payload, "consumer"), "consumer", false) {
        Ok(Some(v)) => v,
        Ok(None) => "brigade-run".to_string(),
        Err(e) => return e.outcome(),
    };
    let workload = match text_field(get_field(payload, "workload"), "workload", false) {
        Ok(Some(v)) => v,
        Ok(None) => "general".to_string(),
        Err(e) => return e.outcome(),
    };

    let now_us = wire::epoch_us(clock);
    let caller_opt = if caller_node.is_empty() {
        None
    } else {
        Some(caller_node)
    };
    let mut candidate_checks = crate::worklore::WorkNextChecks::new(caller_opt, clock);
    let rows = match c.query_rows(
        "SELECT work_id, title, kind, status, priority, burn_rank \
         FROM work_items \
         ORDER BY burn_rank ASC, (spend_by IS NULL OR spend_by = '') ASC, \
         COALESCE(spend_by, '') ASC, COALESCE(ready_at, '') ASC, work_id ASC LIMIT ?",
        &[SqlValue::Integer(BURN_SCAN_MAX)],
    ) {
        Ok(r) => r,
        Err(_) => return Outcome::Json(200, work_next_empty("worklore-unavailable", Vec::new())),
    };

    let mut considered = Vec::new();
    for r in rows {
        let work_id = sql_text(&r[0]).unwrap_or_default();
        let (ok, reason, detail) = match evaluate_work_item_read(c, &work_id, now_us) {
            Ok(v) => v,
            Err(_) => (false, Some("work-held"), Some("unreadable".to_string())),
        };
        let bucket = if ok {
            match candidate_checks.refusal(c, &work_id) {
                Ok(None) => None,
                Ok(Some(refusal)) => Some(refusal.to_string()),
                Err(()) => Some("unreadable".to_string()),
            }
        } else {
            Some(detail.unwrap_or_else(|| reason.unwrap_or("work-held").to_string()))
        };
        if bucket.is_none() {
            let preview = match preview_route_for_work(c, &consumer, &workload, now_us) {
                Ok(p) => p,
                Err(super::RTError::Api(e)) => return e.outcome(),
                Err(super::RTError::Sqlite(e)) => return ApiErr::invalid(e.to_string()).outcome(),
            };
            let title: String = sql_text(&r[1])
                .unwrap_or_default()
                .chars()
                .take(240)
                .collect();
            let item = py_obj(vec![
                ("work_id", PyValue::s(&work_id)),
                ("title", PyValue::s(&title)),
                ("kind", PyValue::s(&sql_text(&r[2]).unwrap_or_default())),
                ("status", PyValue::s(&sql_text(&r[3]).unwrap_or_default())),
                ("priority", PyValue::s(&sql_text(&r[4]).unwrap_or_default())),
                ("burn_rank", PyValue::Int(sql_i64(&r[5]).unwrap_or(0))),
            ]);
            return Outcome::Json(
                200,
                py_obj(vec![
                    ("schema", PyValue::s(WORK_NEXT_SCHEMA)),
                    ("work_id", PyValue::s(&work_id)),
                    ("item", item),
                    ("route", preview),
                    ("considered", PyValue::Array(considered)),
                ]),
            );
        }
        if considered.len() < WORK_NEXT_CONSIDERED_MAX {
            considered.push(py_obj(vec![
                ("work_id", PyValue::s(&work_id)),
                ("bucket", PyValue::s(&bucket.unwrap())),
            ]));
        }
    }

    Outcome::Json(200, work_next_empty("no-eligible-work", considered))
}
