//! Native read-only handler for `POST /policy` action `place`.
//!
//! Mirrors `src/brigade/fleet_hub_placement.py`. Executes on the query-only
//! reader pool (`PRAGMA query_only=ON`) and never writes.

use super::observe::normalize_repo_key;
use super::routing::{CandidateRow, SqlRead, TelemetryRow, collect_candidates, rank_machine};
use super::session::resolve_policy;
use super::{
    ApiErr, get_field, machine_for_node, py_obj, routing_bounded, routing_number, sql_f64, sql_i64,
    sql_text, unknown_keys,
};
use crate::policy::{self, Outcome, PyValue};
use crate::policy_doc;
use crate::policy_write;
use crate::wire;
use rusqlite::Connection;
use rusqlite::types::Value as SqlValue;
use std::collections::{HashMap, HashSet};

pub const PLACEMENT_SCHEMA: &str = "brigade.fleet_placement.v1";
const DEFAULT_THRESHOLD: f64 = 0.70;
const SWAP_MEMORY_FLOOR: f64 = 0.80;
const ADVICE_TTL_SECONDS: i64 = 120;
const TRUST: &str = "node-reported telemetry and inventory; advisory only, never admission";
const WORKLOAD: &str = "general";
const T3_STALE_AFTER_SECONDS: f64 = 300.0;

const INVENTORY_REASONS: [&str; 4] = [
    "inventory-unbound",
    "inventory-stale",
    "inventory-invalid",
    "repo-not-placeable",
];

#[derive(Clone, Debug)]
struct ProjectRow {
    machine: String,
    environment_id: String,
    project_id: String,
    observed_at: String,
    expires_at_us: Option<i64>,
    bound: bool,
    stale: bool,
}

#[derive(Clone, Debug)]
struct LoadInfo {
    effective_load: Option<f64>,
    cpu: Option<f64>,
    sessions: Option<i64>,
    memory: Option<f64>,
    memory_pressure: Option<f64>,
    swap_pressure: Option<f64>,
    concurrency: i64,
    agent_sessions: i64,
    agent_session_weight: f64,
    telemetry_observed_at: Option<String>,
    telemetry_expires_us: Option<i64>,
}

impl LoadInfo {
    fn load_inputs_py(&self) -> PyValue {
        py_obj(vec![
            ("cpu", self.cpu.map(PyValue::Float).unwrap_or(PyValue::Null)),
            (
                "sessions",
                self.sessions.map(PyValue::Int).unwrap_or(PyValue::Null),
            ),
            (
                "memory",
                self.memory.map(PyValue::Float).unwrap_or(PyValue::Null),
            ),
            (
                "memory_pressure",
                self.memory_pressure
                    .map(PyValue::Float)
                    .unwrap_or(PyValue::Null),
            ),
            (
                "swap_pressure",
                self.swap_pressure
                    .map(PyValue::Float)
                    .unwrap_or(PyValue::Null),
            ),
            ("concurrency", PyValue::Int(self.concurrency)),
            ("agent_sessions", PyValue::Int(self.agent_sessions)),
            (
                "agent_session_weight",
                PyValue::Float(self.agent_session_weight),
            ),
        ])
    }
}

fn round4(v: f64) -> f64 {
    if !v.is_finite() {
        return v;
    }
    let r = format!("{v:.4}").parse::<f64>().unwrap_or(v);
    if r == 0.0 { 0.0 } else { r }
}

fn session_load_ratio(
    sessions: Option<i64>,
    agent_sessions: i64,
    capacity: i64,
    weight: f64,
) -> Option<f64> {
    let s = sessions?;
    if capacity <= 0 {
        return Some(1.0);
    }
    if (weight - 1.0).abs() == 0.0 {
        return Some(s as f64 / capacity as f64);
    }
    let val = (s - agent_sessions) as f64 / capacity as f64
        + weight * (agent_sessions as f64 / capacity as f64);
    Some(if val.is_finite() { val } else { f64::MAX })
}

fn telemetry_expiry_us(telemetry: Option<&TelemetryRow>, routing: &PyValue) -> Option<i64> {
    let t = telemetry?;
    let obs_us = policy::parse_iso_us(&t.observed_at)?;
    let ttl = routing
        .get("telemetry_ttl_seconds")
        .and_then(super::py_i64)
        .filter(|n| *n > 0)
        .unwrap_or(super::DEFAULT_TELEMETRY_TTL_SECONDS);
    let report_ttl = if t.ttl_seconds > 0 {
        t.ttl_seconds
    } else {
        ttl
    };
    Some(obs_us + ttl.min(report_ttl) * 1_000_000)
}

fn projects_for_repo(
    c: &Connection,
    document: &PyValue,
    key: &str,
    now_us: i64,
) -> Vec<ProjectRow> {
    let rows = match c.query_rows(
        "SELECT node_id, environment_id, project_id, observed_at, ttl_seconds \
         FROM fleet_node_projects WHERE repo_key=?",
        &[SqlValue::Text(key.to_string())],
    ) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for r in rows {
        let node_id = sql_text(&r[0]).unwrap_or_default();
        let Some(machine) = machine_for_node(document, &node_id) else {
            continue;
        };
        let env_id = sql_text(&r[1]).unwrap_or_default();
        let project_id = sql_text(&r[2]).unwrap_or_default();
        let observed_at = sql_text(&r[3]).unwrap_or_default();
        let ttl = sql_i64(&r[4]).unwrap_or(0);
        let bound_id = document
            .get("machines")
            .and_then(|m| m.get(&machine))
            .and_then(|rec| rec.get("t3_environment_id"))
            .and_then(PyValue::as_str)
            .filter(|s| !s.is_empty());
        let bound = bound_id.is_some_and(|b| b.to_lowercase() == env_id.to_lowercase());
        let expires_at_us = policy::parse_iso_us(&observed_at).map(|obs| obs + ttl * 1_000_000);
        let stale = expires_at_us.is_none_or(|e| now_us >= e);
        out.push(ProjectRow {
            machine,
            environment_id: env_id,
            project_id,
            observed_at,
            expires_at_us,
            bound,
            stale,
        });
    }
    out
}

fn count_sessions_by_node(
    c: &Connection,
    now_epoch: f64,
) -> Option<(HashMap<String, i64>, HashMap<String, i64>)> {
    let live_rows = c
        .query_rows(
            "SELECT observer.node_id, COUNT(*) \
             FROM interactive_sessions AS observer \
             WHERE observer.state = 'active' AND observer.expires_at > ? \
             AND NOT ( \
                 coalesce(json_extract(observer.cloud_context_json, '$.version'), 0) = 2 \
                 AND coalesce(json_extract(observer.cloud_context_json, '$.reported_state'), '') \
                     IN ('completed', 'failed', 'cancelled') \
             ) \
             AND NOT ( \
                 observer.harness = 't3' AND observer.provider_link_json IS NOT NULL \
                 AND EXISTS ( \
                     SELECT 1 FROM interactive_sessions AS provider \
                     WHERE observer.node_id = provider.node_id \
                     AND CAST(json_extract(observer.provider_link_json, '$.harness') AS TEXT) = provider.harness \
                     AND CAST(json_extract(observer.provider_link_json, '$.session_id') AS TEXT) = provider.session_id \
                     AND provider.checkout_path = observer.checkout_path \
                     AND provider.state = 'active' AND provider.expires_at > ? \
                 ) \
             ) \
             GROUP BY observer.node_id",
            &[SqlValue::Real(now_epoch), SqlValue::Real(now_epoch)],
        )
        .ok()?;
    let standalone_rows = c
        .query_rows(
            "SELECT provider.node_id, COUNT(*) FROM interactive_sessions AS provider \
             WHERE provider.state = 'active' AND provider.expires_at > ? \
             AND NOT ( \
                 coalesce(json_extract(provider.cloud_context_json, '$.version'), 0) = 2 \
                 AND coalesce(json_extract(provider.cloud_context_json, '$.reported_state'), '') \
                     IN ('completed', 'failed', 'cancelled') \
             ) \
             AND provider.harness != 't3' \
             AND NOT EXISTS ( \
                 SELECT 1 FROM interactive_sessions AS observer \
                 WHERE observer.harness = 't3' AND observer.provider_link_json IS NOT NULL \
                 AND observer.state = 'active' AND observer.expires_at > ? \
                 AND observer.node_id = provider.node_id \
                 AND CAST(json_extract(observer.provider_link_json, '$.harness') AS TEXT) = provider.harness \
                 AND CAST(json_extract(observer.provider_link_json, '$.session_id') AS TEXT) = provider.session_id \
                 AND provider.checkout_path = observer.checkout_path \
             ) \
             GROUP BY provider.node_id",
            &[SqlValue::Real(now_epoch), SqlValue::Real(now_epoch)],
        )
        .ok()?;
    let mut live = HashMap::new();
    for r in live_rows {
        if let Some(nid) = sql_text(&r[0]) {
            live.insert(nid, sql_i64(&r[1]).unwrap_or(0));
        }
    }
    let mut standalone = HashMap::new();
    for r in standalone_rows {
        if let Some(nid) = sql_text(&r[0]) {
            standalone.insert(nid, sql_i64(&r[1]).unwrap_or(0));
        }
    }
    Some((live, standalone))
}

type HealthAndMemory = (Option<HashMap<String, bool>>, Option<HashMap<String, f64>>);

fn t3_health_and_memory(c: &Connection, now_us: i64) -> HealthAndMemory {
    let rows = match c.query_rows(
        "SELECT node_id, last_success_at, memory_used FROM fleet_t3_observations",
        &[],
    ) {
        Ok(r) => r,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg))) if msg.contains("no such table") => {
            return (Some(HashMap::new()), Some(HashMap::new()));
        }
        Err(_) => return (None, None),
    };
    let mut health = HashMap::new();
    let mut memory = HashMap::new();
    for r in rows {
        let Some(nid) = sql_text(&r[0]) else {
            continue;
        };
        let fresh = sql_text(&r[1])
            .and_then(|s| policy::parse_iso_us(&s))
            .is_some_and(|s_us| {
                let age = (now_us - s_us) as f64 / 1_000_000.0;
                age < T3_STALE_AFTER_SECONDS
            });
        health.insert(nid.clone(), fresh);
        if fresh {
            if let Some(mem) = sql_f64(&r[2]) {
                if mem.is_finite() && (0.0..=1.0).contains(&mem) {
                    memory.insert(nid, mem);
                }
            }
        }
    }
    (Some(health), Some(memory))
}

fn fold_pairs(pairs: &[CandidateRow]) -> Vec<CandidateRow> {
    let mut order: Vec<String> = Vec::new();
    let mut folded: HashMap<String, CandidateRow> = HashMap::new();
    for pair in pairs {
        match folded.get(&pair.machine) {
            None => {
                order.push(pair.machine.clone());
                folded.insert(pair.machine.clone(), pair.clone());
            }
            Some(held) => {
                if !held.eligible && (pair.eligible || pair.reasons.len() < held.reasons.len()) {
                    folded.insert(pair.machine.clone(), pair.clone());
                }
            }
        }
    }
    order
        .into_iter()
        .filter_map(|m| folded.remove(&m))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn envelope(
    revision: i64,
    digest: &str,
    key: &str,
    threshold: f64,
    origin: Option<&str>,
    now_us: i64,
    reason: &str,
    recommended: Option<PyValue>,
    candidates: Vec<PyValue>,
    expires_us: Option<i64>,
) -> PyValue {
    let ceiling_us = now_us + ADVICE_TTL_SECONDS * 1_000_000;
    let exp = expires_us.map(|e| e.min(ceiling_us)).unwrap_or(ceiling_us);
    py_obj(vec![
        ("schema", PyValue::s(PLACEMENT_SCHEMA)),
        (
            "status",
            PyValue::s(if recommended.is_some() {
                "recommended"
            } else {
                "none"
            }),
        ),
        ("advisory", PyValue::Bool(true)),
        ("trust", PyValue::s(TRUST)),
        ("reason", PyValue::s(reason)),
        ("repo_key", PyValue::s(key)),
        ("threshold", PyValue::Float(threshold)),
        (
            "origin_machine",
            origin.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        ("recommended", recommended.unwrap_or(PyValue::Null)),
        ("candidates", PyValue::Array(candidates)),
        ("policy_version", PyValue::Int(revision)),
        ("policy_digest", PyValue::s(digest)),
        ("decided_at", PyValue::s(&wire::iso_us(now_us))),
        ("expires_at", PyValue::s(&wire::iso_us(exp))),
    ])
}

/// `POST /policy` action `place` (pure read on query-only reader).
pub fn handle_place(
    c: &Connection,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> Outcome {
    let unknown = unknown_keys(payload, &["action", "repo", "threshold"]);
    if !unknown.is_empty() {
        return ApiErr::invalid(format!("unknown place field(s): {}", unknown.join(", ")))
            .outcome();
    }
    let repo_raw = match routing_bounded(
        get_field(payload, "repo"),
        "repo",
        policy_doc::MAX_TEXT,
        true,
    ) {
        Ok(Some(v)) => v,
        Ok(None) => return ApiErr::invalid("fleet routing field 'repo' is required").outcome(),
        Err(e) => return e.outcome(),
    };
    let Some(key) = normalize_repo_key(Some(&PyValue::s(&repo_raw))) else {
        return ApiErr::invalid(
            "place field 'repo' must be a canonical repository key such as host.tld/owner/name",
        )
        .outcome();
    };
    let threshold = match routing_number(get_field(payload, "threshold"), "threshold", true) {
        Ok(Some(t)) => {
            if !(0.0..=1.0).contains(&t) {
                return ApiErr::invalid("place field 'threshold' must be a number in 0..1")
                    .outcome();
            }
            t
        }
        Ok(None) => DEFAULT_THRESHOLD,
        Err(e) => return e.outcome(),
    };

    let now_us = wire::epoch_us(clock);
    let now_epoch = now_us as f64 / 1_000_000.0;

    let (revision, digest, document) = match read_current_policy(c) {
        Ok(v) => v,
        Err(msg) => return ApiErr::invalid(msg).outcome(),
    };
    let routing = document
        .get("routing")
        .cloned()
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    let origin = machine_for_node(&document, caller_node);

    let denied = |reason: &str, candidates: Vec<PyValue>| -> Outcome {
        Outcome::Json(
            200,
            envelope(
                revision,
                &digest,
                &key,
                threshold,
                origin.as_deref(),
                now_us,
                reason,
                None,
                candidates,
                None,
            ),
        )
    };

    // Check required routing tables exist.
    let tables: HashSet<String> = c
        .query_rows(
            "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('fleet_machine_telemetry', 'fleet_reservations')",
            &[],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| sql_text(&r[0]))
        .collect();
    if !tables.contains("fleet_machine_telemetry") || !tables.contains("fleet_reservations") {
        return denied("routing-not-initialized", Vec::new());
    }
    if routing.get("enabled").and_then(PyValue::as_bool) != Some(true) {
        return denied("routing-disabled", Vec::new());
    }
    let Some(requirements) = routing
        .get("workload_requirements")
        .and_then(|w| w.get(WORKLOAD))
    else {
        return denied("unknown-workload", Vec::new());
    };

    let mut repo_matches: Vec<String> = document
        .get("repositories")
        .and_then(PyValue::as_object)
        .map(|repos| {
            repos
                .iter()
                .filter(|(name, _)| {
                    normalize_repo_key(Some(&PyValue::s(name))).as_deref() == Some(key.as_str())
                })
                .map(|(name, _)| name.clone())
                .collect()
        })
        .unwrap_or_default();
    repo_matches.sort();
    if repo_matches.len() > 1 {
        return denied("repo-policy-ambiguous", Vec::new());
    }
    let policy_repo = repo_matches.first().cloned().unwrap_or_else(|| key.clone());

    let inventory = projects_for_repo(c, &document, &key, now_us);
    let mut by_machine: HashMap<String, Vec<ProjectRow>> = HashMap::new();
    let mut usable: HashMap<String, Vec<ProjectRow>> = HashMap::new();
    for row in &inventory {
        by_machine
            .entry(row.machine.clone())
            .or_default()
            .push(row.clone());
        let valid_ids = super::observe::clean_project_id(Some(&PyValue::s(&row.project_id)))
            .is_some()
            && super::observe::clean_id(
                Some(&PyValue::s(&row.environment_id)),
                super::observe::MAX_ENVIRONMENT_ID_CHARS,
            )
            .is_some();
        if valid_ids && row.bound && !row.stale {
            usable
                .entry(row.machine.clone())
                .or_default()
                .push(row.clone());
        }
    }
    for list in usable.values_mut() {
        list.sort_by(|a, b| a.project_id.cmp(&b.project_id));
    }
    if usable.is_empty() {
        return denied("repo-not-placeable", Vec::new());
    }

    let repo_machines: Vec<String> = document
        .get("repositories")
        .and_then(|r| r.get(&policy_repo))
        .and_then(|r| r.get("eligible_machines"))
        .and_then(PyValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let weight = routing
        .get("agent_session_weight")
        .and_then(super::py_f64)
        .unwrap_or(0.0);

    let session_counts = count_sessions_by_node(c, now_epoch);
    let (health, memory_readings) = t3_health_and_memory(c, now_us);
    let mut loads: HashMap<String, LoadInfo> = HashMap::new();

    let resolution = match resolve_policy(&document, None, Some(&policy_repo), None, None) {
        Ok(r) => r,
        Err(e) => return e.outcome(),
    };

    let (pairs, _elig, _sel, denial) = match collect_candidates(
        c,
        &document,
        &routing,
        WORKLOAD,
        requirements,
        &resolution,
        now_us,
        None,
        None,
        Some(
            |name: &str, machine: &PyValue, telemetry: Option<&TelemetryRow>| {
                let mut reasons = Vec::new();
                let rows = by_machine.get(name);
                if !usable.contains_key(name) {
                    if let Some(rs) = rows {
                        if rs.iter().any(|r| r.bound && !r.stale) {
                            reasons.push("inventory-invalid".to_string());
                        } else if rs.iter().any(|r| r.bound) {
                            reasons.push("inventory-stale".to_string());
                        } else if !rs.is_empty() {
                            reasons.push("inventory-unbound".to_string());
                        } else {
                            reasons.push("repo-not-placeable".to_string());
                        }
                    } else {
                        reasons.push("repo-not-placeable".to_string());
                    }
                }
                if !repo_machines.is_empty() && !repo_machines.iter().any(|m| m == name) {
                    reasons.push("repo-machine-not-eligible".to_string());
                }
                let expiry = telemetry_expiry_us(telemetry, &routing);
                let cpu = telemetry.and_then(|t| t.load);
                let mem_p = telemetry.and_then(|t| t.memory_pressure);
                let swap_p = telemetry.and_then(|t| t.swap_pressure);
                let capacity = machine
                    .get("concurrency")
                    .and_then(super::py_i64)
                    .unwrap_or(0);
                let node = machine
                    .get("node_id")
                    .and_then(PyValue::as_str)
                    .unwrap_or("");
                let mut sessions: Option<i64> = None;
                let mut agent_sessions: i64 = 0;
                if let Some((ref live, ref standalone)) = session_counts {
                    agent_sessions = *standalone.get(node).unwrap_or(&0);
                    match &health {
                        None => reasons.push("sessions-unknown".to_string()),
                        Some(hmap) => match hmap.get(node) {
                            None => reasons.push("t3-health-missing".to_string()),
                            Some(false) => reasons.push("sessions-unknown".to_string()),
                            Some(true) => {
                                sessions = Some(*live.get(node).unwrap_or(&0));
                            }
                        },
                    }
                } else {
                    reasons.push("sessions-unknown".to_string());
                }
                let sess_ratio = session_load_ratio(sessions, agent_sessions, capacity, weight);
                let memory = memory_readings.as_ref().and_then(|m| m.get(node).copied());
                let fresh = expiry.is_some_and(|e| now_us < e);
                let effective = if fresh {
                    if let (Some(c_val), Some(sr)) = (cpu, sess_ratio) {
                        let mut eff = c_val
                            .max(sr)
                            .max(memory.unwrap_or(0.0))
                            .max(mem_p.unwrap_or(0.0));
                        if let (Some(sp), Some(mp)) = (swap_p, mem_p) {
                            if mp >= SWAP_MEMORY_FLOOR {
                                eff = eff.max(sp);
                            }
                        }
                        Some(eff)
                    } else {
                        None
                    }
                } else {
                    None
                };
                loads.insert(
                    name.to_string(),
                    LoadInfo {
                        effective_load: effective.map(round4),
                        cpu,
                        sessions,
                        memory,
                        memory_pressure: mem_p,
                        swap_pressure: swap_p,
                        concurrency: capacity,
                        agent_sessions,
                        agent_session_weight: weight,
                        telemetry_observed_at: telemetry.map(|t| t.observed_at.clone()),
                        telemetry_expires_us: expiry,
                    },
                );
                match effective {
                    None => {
                        if !reasons
                            .iter()
                            .any(|r| r == "sessions-unknown" || r == "t3-health-missing")
                        {
                            reasons.push("machine-load-unknown".to_string());
                        }
                    }
                    Some(eff) if eff >= threshold => {
                        reasons.push("machine-load-shed".to_string());
                    }
                    _ => {}
                }
                reasons
            },
        ),
    ) {
        Ok(v) => v,
        Err(super::RTError::Api(e)) => return e.outcome(),
        Err(super::RTError::Sqlite(_)) => {
            return ApiErr::invalid("placement-unavailable: OperationalError").outcome();
        }
    };

    if denial == Some("unknown-role") {
        return denied("unknown-role", Vec::new());
    }

    let rows = fold_pairs(&pairs);
    let placeable: Vec<String> = rows
        .iter()
        .filter(|r| r.eligible)
        .filter(|r| {
            loads
                .get(&r.machine)
                .and_then(|l| l.effective_load)
                .is_some()
        })
        .map(|r| r.machine.clone())
        .collect();

    let candidate_rows = |chosen: Option<&str>| -> Vec<PyValue> {
        let mut result = Vec::with_capacity(rows.len());
        for row in &rows {
            let name = &row.machine;
            let mut reasons = row.reasons.clone();
            if origin.as_deref() != Some(name.as_str()) {
                let mut dedup = Vec::new();
                for r in reasons {
                    let mapped = if INVENTORY_REASONS.contains(&r.as_str()) {
                        "not-placeable".to_string()
                    } else {
                        r
                    };
                    if !dedup.contains(&mapped) {
                        dedup.push(mapped);
                    }
                }
                reasons = dedup;
            }
            if usable.get(name).is_some_and(|u| u.len() > 1)
                && (origin.as_deref() == Some(name.as_str()) || chosen == Some(name.as_str()))
            {
                reasons.push("multiple-projects".to_string());
            }
            let info = loads.get(name);
            if let Some(li) = info {
                if li.memory.is_none() && li.memory_pressure.is_none() {
                    reasons.push("memory-unknown".to_string());
                }
            }
            let mut cand_inputs = vec![
                (
                    "agent_sessions".to_string(),
                    PyValue::Int(info.map_or(0, |l| l.agent_sessions)),
                ),
                ("agent_session_weight".to_string(), PyValue::Float(weight)),
            ];
            if origin.as_deref() == Some(name.as_str()) {
                cand_inputs.push((
                    "memory_pressure".to_string(),
                    info.and_then(|l| l.memory_pressure)
                        .map(PyValue::Float)
                        .unwrap_or(PyValue::Null),
                ));
                cand_inputs.push((
                    "swap_pressure".to_string(),
                    info.and_then(|l| l.swap_pressure)
                        .map(PyValue::Float)
                        .unwrap_or(PyValue::Null),
                ));
            }
            result.push(py_obj(vec![
                ("machine", PyValue::s(name)),
                ("eligible", PyValue::Bool(row.eligible)),
                (
                    "effective_load",
                    info.and_then(|l| l.effective_load)
                        .map(PyValue::Float)
                        .unwrap_or(PyValue::Null),
                ),
                (
                    "reasons",
                    PyValue::Array(reasons.into_iter().map(PyValue::Str).collect()),
                ),
                ("load_inputs", PyValue::Object(cand_inputs)),
            ]));
        }
        result
    };

    if placeable.is_empty() {
        return denied("no-eligible-candidate", candidate_rows(None));
    }

    let (chosen, reason) = if let Some(ref orig) = origin {
        if placeable.iter().any(|p| p == orig) {
            (orig.clone(), "local-under-threshold")
        } else {
            let best = pick_best(&document, &placeable, &loads);
            (best, "peer-ranked")
        }
    } else {
        let best = pick_best(&document, &placeable, &loads);
        (best, "peer-ranked")
    };

    let cands = candidate_rows(Some(&chosen));
    let choices = &usable[&chosen];
    let row = &choices[0];
    let info = &loads[&chosen];
    let mut expiries = Vec::new();
    if let Some(te) = info.telemetry_expires_us {
        expiries.push(te);
    }
    if let Some(ie) = row.expires_at_us {
        expiries.push(ie);
    }
    let min_exp = expiries.into_iter().min();
    let recommended = py_obj(vec![
        ("machine", PyValue::s(&chosen)),
        ("environment_id", PyValue::s(&row.environment_id)),
        ("project_id", PyValue::s(&row.project_id)),
        ("project_choices", PyValue::Int(choices.len() as i64)),
        (
            "effective_load",
            info.effective_load
                .map(PyValue::Float)
                .unwrap_or(PyValue::Null),
        ),
        ("load_inputs", info.load_inputs_py()),
        (
            "telemetry_observed_at",
            info.telemetry_observed_at
                .as_deref()
                .map(PyValue::s)
                .unwrap_or(PyValue::Null),
        ),
        ("inventory_observed_at", PyValue::s(&row.observed_at)),
    ]);

    Outcome::Json(
        200,
        envelope(
            revision,
            &digest,
            &key,
            threshold,
            origin.as_deref(),
            now_us,
            reason,
            Some(recommended),
            cands,
            min_exp,
        ),
    )
}

fn pick_best(
    document: &PyValue,
    placeable: &[String],
    loads: &HashMap<String, LoadInfo>,
) -> String {
    let norm = |v: f64| if v == 0.0 { 0.0 } else { v };
    let mut best = placeable[0].clone();
    for cand in &placeable[1..] {
        let best_rank = rank_machine(document, &best, WORKLOAD);
        let cand_rank = rank_machine(document, cand, WORKLOAD);
        let best_load = norm(loads[&best].effective_load.unwrap_or(f64::MAX));
        let cand_load = norm(loads[cand].effective_load.unwrap_or(f64::MAX));
        let ord = cand_rank
            .cmp(&best_rank)
            .then_with(|| cand_load.total_cmp(&best_load))
            .then_with(|| cand.as_str().cmp(best.as_str()));
        if ord.is_lt() {
            best = cand.clone();
        }
    }
    best
}

fn read_current_policy(c: &Connection) -> Result<(i64, String, PyValue), String> {
    let rev: i64 = c
        .query_row(
            "SELECT current_revision FROM fleet_policy_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(|_| "placement-unavailable: FleetHubError".to_string())?;
    let (digest, doc_text): (String, String) = c
        .query_row(
            "SELECT digest, document FROM fleet_policy_revisions WHERE revision=?",
            [rev],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| "placement-unavailable: FleetHubError".to_string())?;
    let doc = policy_write::parse_stored_json(&doc_text)
        .map_err(|_| "placement-unavailable: ValueError".to_string())?;
    Ok((rev, digest, doc))
}

#[cfg(test)]
mod tests {
    use super::round4;

    #[test]
    fn round4_matches_python_double_round() {
        let cases = [
            (0.41025, 0.4103),
            (0.41024, 0.4102),
            (0.00005, 0.0001),
            (0.00015, 0.0001),
            (0.00025, 0.0003),
            (0.00035, 0.0003),
            (1.00005, 1.0001),
            (0.12345, 0.1235),
            (-0.41025, -0.4103),
        ];
        for (input, expected) in cases {
            assert_eq!(round4(input), expected, "round4({input})");
        }
        assert_eq!(round4(-0.0).to_bits(), 0.0_f64.to_bits());
    }
}
