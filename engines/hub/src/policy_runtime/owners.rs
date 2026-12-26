//! Native `GET /owners` handler (`brigade.fleet_owners.v1`).
//!
//! Pure read-only handler mirroring `src/brigade/fleet_owners.py`.
//! `include_grokbot` is true for the admin token and false for node tokens.

use super::py_obj;
use crate::policy::{self, Outcome, PyValue};
use crate::wire;
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const SCHEMA: &str = "brigade.fleet_owners.v1";
const SOURCE_LIMIT: usize = 500;
const LIST_ACTIVE_LIMIT: usize = 500;
const JSON_HOLDINGS_LIMIT: usize = 100;
const JSON_RESPONSE_BUDGET_BYTES: usize = 480 * 1024;
const MATCH_KEYS: [&str; 8] = [
    "nodes",
    "harnesses",
    "conductors",
    "session_harnesses",
    "adapters",
    "principals",
    "findings",
    "grokbot_jobs",
];

#[derive(Clone, Debug)]
struct Holding {
    kind: &'static str,
    ref_: String,
    repo: String,
    node_label: String,
    detail: String,
    since: String,
    nodes: Vec<String>,
    harness: String,
    conductor: String,
    session_harness: String,
    adapter: String,
    finding_kind: String,
}

impl Holding {
    fn public(&self) -> PyValue {
        py_obj(vec![
            ("kind", PyValue::s(self.kind)),
            ("ref", PyValue::s(&self.ref_)),
            ("repo", PyValue::s(&self.repo)),
            ("node_label", PyValue::s(&self.node_label)),
            ("detail", PyValue::s(&self.detail)),
            ("since", PyValue::s(&self.since)),
        ])
    }
}

struct Overlap {
    item: Holding,
    owners: Vec<String>,
}

fn label(labels: &HashMap<String, String>, node_id: Option<&str>) -> String {
    let Some(node_id) = node_id.filter(|s| !s.is_empty()) else {
        return String::new();
    };
    if let Some(lbl) = labels.get(node_id) {
        return lbl.clone();
    }
    node_id.chars().take(8).collect()
}

fn node_labels(c: &Connection) -> HashMap<String, String> {
    let Ok(mut stmt) =
        c.prepare("SELECT node_id, label FROM nodes WHERE label IS NOT NULL AND label != ''")
    else {
        return HashMap::new();
    };
    let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
    else {
        return HashMap::new();
    };
    rows.flatten().collect()
}

fn matches_charter(match_obj: &PyValue, item: &Holding) -> bool {
    if match_obj
        .get("grokbot_jobs")
        .and_then(PyValue::as_bool)
        .unwrap_or(false)
        && item.kind == "grokbot-job"
    {
        return true;
    }
    if let Some(nodes) = match_obj.get("nodes").and_then(PyValue::as_array) {
        if nodes
            .iter()
            .filter_map(PyValue::as_str)
            .any(|n| item.nodes.iter().any(|it| it == n))
        {
            return true;
        }
    }
    let checks = [
        ("harnesses", item.harness.as_str()),
        ("conductors", item.conductor.as_str()),
        ("session_harnesses", item.session_harness.as_str()),
        ("adapters", item.adapter.as_str()),
        ("findings", item.finding_kind.as_str()),
    ];
    for (key, value) in checks {
        if !value.is_empty() {
            if let Some(list) = match_obj.get(key).and_then(PyValue::as_array) {
                if list.iter().filter_map(PyValue::as_str).any(|s| s == value) {
                    return true;
                }
            }
        }
    }
    false
}

fn charter_only(match_obj: &PyValue) -> bool {
    !MATCH_KEYS.iter().any(|key| match match_obj.get(key) {
        Some(PyValue::Bool(b)) => *b,
        Some(PyValue::Array(a)) => !a.is_empty(),
        Some(PyValue::Object(o)) => !o.is_empty(),
        Some(PyValue::Str(s)) => !s.is_empty(),
        Some(PyValue::Int(n)) => *n != 0,
        _ => false,
    })
}

fn load_findings(c: &Connection) -> Result<Vec<Holding>, rusqlite::Error> {
    let mut stmt = c.prepare(
        "SELECT finding_id, kind, first_seen FROM fleet_findings WHERE state != 'resolved' \
         ORDER BY first_seen DESC, finding_id LIMIT ?",
    )?;
    let rows = stmt.query_map([(SOURCE_LIMIT + 1) as i64], |r| {
        let fid: String = r.get(0)?;
        let kind: String = r.get(1)?;
        let seen: f64 = r.get(2)?;
        Ok(Holding {
            kind: "finding",
            ref_: fid,
            repo: String::new(),
            node_label: String::new(),
            detail: kind.clone(),
            since: wire::iso(seen),
            nodes: Vec::new(),
            harness: String::new(),
            conductor: String::new(),
            session_harness: String::new(),
            adapter: String::new(),
            finding_kind: kind,
        })
    })?;
    rows.collect()
}

fn load_claims(
    c: &Connection,
    labels: &HashMap<String, String>,
    now_epoch: f64,
) -> Result<Vec<Holding>, String> {
    let mut stmt = c
        .prepare(
            "SELECT c.target, c.owner_node, c.owner_conductor, c.role, c.harness, c.acquired_at, f.generation \
             FROM claims c LEFT JOIN claim_fences f ON f.target = c.target \
             WHERE c.expires_at > ? ORDER BY c.target LIMIT ?",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![now_epoch, (SOURCE_LIMIT + 1) as i64], |r| {
            let target: String = r.get(0)?;
            let owner_node: String = r.get(1)?;
            let owner_conductor: Option<String> = r.get(2)?;
            let role: Option<String> = r.get(3)?;
            let harness: Option<String> = r.get(4)?;
            let acquired_at: rusqlite::types::Value = r.get(5)?;
            let generation: Option<i64> = r.get(6)?;
            let since = match acquired_at {
                rusqlite::types::Value::Text(s) => s,
                rusqlite::types::Value::Real(f) => wire::iso(f),
                rusqlite::types::Value::Integer(i) => wire::iso(i as f64),
                _ => String::new(),
            };
            Ok((
                target,
                owner_node,
                owner_conductor,
                role,
                harness,
                since,
                generation,
            ))
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in rows {
        let (target, owner_node, owner_conductor, role, harness, since, generation) =
            row.map_err(|e| e.to_string())?;
        // Mirror fleet_hub_claims._checked_generation: generation must be >= 1 and < 2^63 - 1.
        match generation {
            Some(g) if (1..i64::MAX).contains(&g) => {}
            _ => return Err("claim generation fence missing or invalid".into()),
        }
        let mut parts = Vec::new();
        if let Some(ref r) = role {
            if !r.is_empty() {
                parts.push(r.as_str());
            }
        }
        if let Some(ref h) = harness {
            if !h.is_empty() {
                parts.push(h.as_str());
            }
        }
        let detail = if parts.is_empty() {
            "claim".to_string()
        } else {
            parts.join(" ")
        };
        out.push(Holding {
            kind: "claim",
            ref_: target.clone(),
            repo: target,
            node_label: label(labels, Some(&owner_node)),
            detail,
            since,
            nodes: vec![owner_node],
            harness: harness.unwrap_or_default(),
            conductor: owner_conductor.unwrap_or_default(),
            session_harness: String::new(),
            adapter: String::new(),
            finding_kind: String::new(),
        });
    }
    Ok(out)
}

fn load_grokbot_jobs(
    c: &Connection,
    labels: &HashMap<String, String>,
) -> Result<Vec<Holding>, rusqlite::Error> {
    let mut stmt = c.prepare(
        "SELECT job_id, repository, role, state, claimant_node, queued_at, claimed_at \
         FROM grokbot_jobs \
         WHERE state IN ('claimed', 'queued', 'running') \
         ORDER BY updated_at DESC, job_id LIMIT ?",
    )?;
    let rows = stmt.query_map([(SOURCE_LIMIT + 1) as i64], |r| {
        let job_id: String = r.get(0)?;
        let repository: String = r.get(1)?;
        let role: String = r.get(2)?;
        let state: String = r.get(3)?;
        let claimant: Option<String> = r.get(4)?;
        let queued_at: String = r.get(5)?;
        let claimed_at: Option<String> = r.get(6)?;
        let since = claimed_at.filter(|s| !s.is_empty()).unwrap_or(queued_at);
        let nodes = claimant
            .as_ref()
            .filter(|s| !s.is_empty())
            .cloned()
            .into_iter()
            .collect();
        Ok(Holding {
            kind: "grokbot-job",
            ref_: job_id,
            repo: repository,
            node_label: label(labels, claimant.as_deref()),
            detail: format!("{role} {state}"),
            since,
            nodes,
            harness: String::new(),
            conductor: String::new(),
            session_harness: String::new(),
            adapter: String::new(),
            finding_kind: String::new(),
        })
    })?;
    rows.collect()
}

const VISIBLE_SESSION_SQL: &str = "AND NOT ( \
    observer.harness = 't3' AND provider_link_json IS NOT NULL \
    AND observer.state = 'active' AND observer.expires_at > ? \
    AND EXISTS ( \
        SELECT 1 FROM interactive_sessions AS provider \
        WHERE observer.node_id = provider.node_id \
        AND CAST(json_extract(observer.provider_link_json, '$.harness') AS TEXT) = provider.harness \
        AND CAST(json_extract(observer.provider_link_json, '$.session_id') AS TEXT) = provider.session_id \
        AND provider.checkout_path = observer.checkout_path \
        AND provider.state = 'active' AND provider.expires_at > ? \
    ) \
)";

fn load_sessions(
    c: &Connection,
    labels: &HashMap<String, String>,
    now_epoch: f64,
) -> Result<Vec<Holding>, rusqlite::Error> {
    let sql = format!(
        "SELECT node_id, harness, session_id, repo_identity, repo_label, branch, started_at \
         FROM interactive_sessions AS observer \
         WHERE (0 = 1 OR (state = 'active' AND expires_at > ?)) \
         {VISIBLE_SESSION_SQL} \
         ORDER BY heartbeat_at DESC, started_at DESC, node_id, harness, session_id \
         LIMIT ?"
    );
    let mut stmt = c.prepare(&sql)?;
    let rows = stmt.query_map(
        params![now_epoch, now_epoch, now_epoch, LIST_ACTIVE_LIMIT as i64],
        |r| {
            let node_id: String = r.get(0)?;
            let harness: String = r.get(1)?;
            let session_id: String = r.get(2)?;
            let repo_identity: Option<String> = r.get(3)?;
            let repo_label: Option<String> = r.get(4)?;
            let branch: Option<String> = r.get(5)?;
            let started_at: String = r.get(6)?;
            let repo = repo_identity
                .filter(|s| !s.is_empty())
                .or_else(|| repo_label.filter(|s| !s.is_empty()))
                .unwrap_or_default();
            let mut detail_parts = Vec::new();
            if !harness.is_empty() {
                detail_parts.push(harness.as_str());
            }
            if let Some(ref b) = branch {
                if !b.is_empty() {
                    detail_parts.push(b.as_str());
                }
            }
            Ok(Holding {
                kind: "session",
                ref_: session_id,
                repo,
                node_label: label(labels, Some(&node_id)),
                detail: detail_parts.join(" "),
                since: started_at,
                nodes: vec![node_id],
                harness: String::new(),
                conductor: String::new(),
                session_harness: harness,
                adapter: String::new(),
                finding_kind: String::new(),
            })
        },
    )?;
    rows.collect()
}

fn load_delegations(
    c: &Connection,
    labels: &HashMap<String, String>,
    now_iso: &str,
) -> Result<Vec<Holding>, rusqlite::Error> {
    let mut stmt = c.prepare(
        "SELECT d.delegation_id, d.origin_node, d.target_node, d.adapter, d.repo_identity, \
         d.seat, d.workload, d.created_at \
         FROM fleet_policy_delegations d \
         JOIN fleet_reservations r ON r.reservation_id = d.reservation_id \
         WHERE r.state != 'released' AND (r.accepted = 1 OR julianday(r.expires_at) > julianday(?)) \
         ORDER BY d.created_at DESC, d.delegation_id LIMIT ?",
    )?;
    let rows = stmt.query_map(params![now_iso, (SOURCE_LIMIT + 1) as i64], |r| {
        let delegation_id: String = r.get(0)?;
        let origin: String = r.get(1)?;
        let target: String = r.get(2)?;
        let adapter: String = r.get(3)?;
        let repo: String = r.get(4)?;
        let seat: String = r.get(5)?;
        let workload: String = r.get(6)?;
        let created_at: String = r.get(7)?;
        let detail = format!("{seat} {workload}").trim().to_string();
        Ok(Holding {
            kind: "delegation",
            ref_: delegation_id,
            repo,
            node_label: label(labels, Some(&target)),
            detail,
            since: created_at,
            nodes: vec![origin, target],
            harness: String::new(),
            conductor: String::new(),
            session_harness: String::new(),
            adapter,
            finding_kind: String::new(),
        })
    })?;
    rows.collect()
}

fn load_principals(c: &Connection) -> Result<HashSet<String>, rusqlite::Error> {
    let mut stmt =
        c.prepare("SELECT name FROM fleet_message_principals WHERE revoked_at IS NULL")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    rows.collect()
}

fn json_size(value: &PyValue) -> usize {
    value.to_json().len() + 2
}

fn fill(target: &mut Vec<PyValue>, rows: &[PyValue], limit: usize, remaining: &mut isize) {
    for row in rows.iter().take(limit) {
        let cost = json_size(row) as isize;
        if cost > *remaining {
            return;
        }
        target.push(row.clone());
        *remaining -= cost;
    }
}

/// Handle `GET /owners` on a read-only connection.
pub fn handle_owners(c: &Connection, include_grokbot: bool, clock: Option<&str>) -> Outcome {
    let now_epoch = wire::epoch(clock);
    let now_iso = wire::iso(now_epoch);

    let (policy_version, policy_error, charters): (
        Option<i64>,
        Option<String>,
        BTreeMap<String, PyValue>,
    ) = match read_charters(c) {
        Ok((rev, map)) => (Some(rev), None, map),
        Err(err_name) => (
            None,
            Some(format!("policy read failed: {err_name}")),
            BTreeMap::new(),
        ),
    };

    let labels = node_labels(c);
    let mut unknown_sources: Vec<String> = Vec::new();
    let mut truncated_sources: Vec<String> = Vec::new();
    let mut items: Vec<Holding> = Vec::new();

    // Loader order matches Python: findings, claims, (grokbot-jobs), sessions, delegations.
    let mut push_loaded = |name: &str, res: Result<Vec<Holding>, String>| match res {
        Ok(loaded) => {
            let full_session_page = name == "sessions" && loaded.len() >= LIST_ACTIVE_LIMIT;
            if loaded.len() > SOURCE_LIMIT || full_session_page {
                truncated_sources.push(name.to_string());
            }
            items.extend(loaded.into_iter().take(SOURCE_LIMIT));
        }
        Err(_) => unknown_sources.push(name.to_string()),
    };

    push_loaded("findings", load_findings(c).map_err(|e| e.to_string()));
    push_loaded("claims", load_claims(c, &labels, now_epoch));
    if include_grokbot {
        push_loaded(
            "grokbot-jobs",
            load_grokbot_jobs(c, &labels).map_err(|e| e.to_string()),
        );
    }
    push_loaded(
        "sessions",
        load_sessions(c, &labels, now_epoch).map_err(|e| e.to_string()),
    );
    push_loaded(
        "delegations",
        load_delegations(c, &labels, &now_iso).map_err(|e| e.to_string()),
    );

    let enrolled = match load_principals(c) {
        Ok(set) => set,
        Err(_) => {
            unknown_sources.push("principals".to_string());
            HashSet::new()
        }
    };

    // Attribute holdings to charters.
    let mut by_owner: BTreeMap<String, Vec<Holding>> =
        charters.keys().map(|k| (k.clone(), Vec::new())).collect();
    let mut unassigned: Vec<Holding> = Vec::new();
    let mut overlaps: Vec<Overlap> = Vec::new();
    let empty_match = PyValue::Object(Vec::new());

    for item in items {
        let mut matched_owners = Vec::new();
        for (name, charter) in &charters {
            let match_obj = charter.get("match").unwrap_or(&empty_match);
            if matches_charter(match_obj, &item) {
                matched_owners.push(name.clone());
            }
        }
        if matched_owners.is_empty() {
            unassigned.push(item);
            continue;
        }
        for name in &matched_owners {
            if let Some(list) = by_owner.get_mut(name) {
                list.push(item.clone());
            }
        }
        if matched_owners.len() > 1 {
            overlaps.push(Overlap {
                item,
                owners: matched_owners,
            });
        }
    }

    // Build owner entries in sorted name order.
    let mut owner_entries: Vec<(String, PyValue)> = Vec::with_capacity(charters.len());
    for (name, charter) in &charters {
        let match_obj = charter.get("match").unwrap_or(&empty_match);
        let public_match = match match_obj.as_object() {
            Some(pairs) => PyValue::Object(
                pairs
                    .iter()
                    .filter(|(k, _)| k != "principals")
                    .cloned()
                    .collect(),
            ),
            None => PyValue::Object(Vec::new()),
        };
        let principals = match match_obj.get("principals").and_then(PyValue::as_array) {
            Some(arr) => arr
                .iter()
                .map(|p| {
                    let pname = p.as_str().unwrap_or("");
                    py_obj(vec![
                        ("name", p.clone()),
                        ("enrolled", PyValue::Bool(enrolled.contains(pname))),
                    ])
                })
                .collect(),
            None => Vec::new(),
        };
        let holdings_total = by_owner.get(name).map_or(0, Vec::len) as i64;
        let entry = py_obj(vec![
            ("name", PyValue::s(name)),
            (
                "label",
                charter.get("label").cloned().unwrap_or(PyValue::Null),
            ),
            (
                "summary",
                charter.get("summary").cloned().unwrap_or(PyValue::Null),
            ),
            (
                "owns",
                charter
                    .get("owns")
                    .and_then(PyValue::as_array)
                    .map(|a| PyValue::Array(a.to_vec()))
                    .unwrap_or_else(|| PyValue::Array(Vec::new())),
            ),
            (
                "never",
                charter
                    .get("never")
                    .and_then(PyValue::as_array)
                    .map(|a| PyValue::Array(a.to_vec()))
                    .unwrap_or_else(|| PyValue::Array(Vec::new())),
            ),
            (
                "intake",
                charter
                    .get("intake")
                    .and_then(PyValue::as_array)
                    .map(|a| PyValue::Array(a.to_vec()))
                    .unwrap_or_else(|| PyValue::Array(Vec::new())),
            ),
            (
                "contact",
                charter.get("contact").cloned().unwrap_or(PyValue::Null),
            ),
            ("match", public_match),
            ("charter_only", PyValue::Bool(charter_only(match_obj))),
            ("principals", PyValue::Array(principals)),
            ("holdings", PyValue::Array(Vec::new())),
            ("holdings_total", PyValue::Int(holdings_total)),
        ]);
        owner_entries.push((name.clone(), entry));
    }

    let all_owner_names: Vec<PyValue> = owner_entries.iter().map(|(n, _)| PyValue::s(n)).collect();
    let base_payload = py_obj(vec![
        ("schema", PyValue::s(SCHEMA)),
        (
            "policy_version",
            policy_version.map(PyValue::Int).unwrap_or(PyValue::Null),
        ),
        (
            "policy_error",
            policy_error
                .as_deref()
                .map(PyValue::s)
                .unwrap_or(PyValue::Null),
        ),
        ("owners", PyValue::Array(Vec::new())),
        ("owners_total", PyValue::Int(owner_entries.len() as i64)),
        ("truncated_owners", PyValue::Array(all_owner_names.clone())),
        ("unassigned", PyValue::Array(Vec::new())),
        ("unassigned_total", PyValue::Int(unassigned.len() as i64)),
        ("overlaps", PyValue::Array(Vec::new())),
        ("overlaps_total", PyValue::Int(overlaps.len() as i64)),
        (
            "unknown_sources",
            PyValue::Array(unknown_sources.iter().map(|s| PyValue::s(s)).collect()),
        ),
        (
            "truncated_sources",
            PyValue::Array(truncated_sources.iter().map(|s| PyValue::s(s)).collect()),
        ),
    ]);

    let mut remaining = JSON_RESPONSE_BUDGET_BYTES as isize - json_size(&base_payload) as isize;

    let owner_vals: Vec<PyValue> = owner_entries.iter().map(|(_, v)| v.clone()).collect();
    let mut filled_owners: Vec<PyValue> = Vec::new();
    fill(
        &mut filled_owners,
        &owner_vals,
        owner_vals.len(),
        &mut remaining,
    );
    let truncated_owners: Vec<PyValue> = all_owner_names[filled_owners.len()..].to_vec();

    let unassigned_rows: Vec<PyValue> = unassigned
        .iter()
        .take(JSON_HOLDINGS_LIMIT)
        .map(Holding::public)
        .collect();
    let mut filled_unassigned: Vec<PyValue> = Vec::new();
    fill(
        &mut filled_unassigned,
        &unassigned_rows,
        JSON_HOLDINGS_LIMIT,
        &mut remaining,
    );

    let overlap_rows: Vec<PyValue> = overlaps
        .iter()
        .take(JSON_HOLDINGS_LIMIT)
        .map(|ov| {
            let mut fields = match ov.item.public() {
                PyValue::Object(f) => f,
                _ => unreachable!(),
            };
            fields.push((
                "owners".to_string(),
                PyValue::Array(ov.owners.iter().map(|s| PyValue::s(s)).collect()),
            ));
            PyValue::Object(fields)
        })
        .collect();
    let mut filled_overlaps: Vec<PyValue> = Vec::new();
    fill(
        &mut filled_overlaps,
        &overlap_rows,
        JSON_HOLDINGS_LIMIT,
        &mut remaining,
    );

    for (idx, owner_val) in filled_owners.iter_mut().enumerate() {
        let name = &owner_entries[idx].0;
        let holding_rows: Vec<PyValue> = by_owner
            .get(name)
            .map(|list| {
                list.iter()
                    .take(JSON_HOLDINGS_LIMIT)
                    .map(Holding::public)
                    .collect()
            })
            .unwrap_or_default();
        let mut filled_holdings: Vec<PyValue> = Vec::new();
        fill(
            &mut filled_holdings,
            &holding_rows,
            JSON_HOLDINGS_LIMIT,
            &mut remaining,
        );
        if let PyValue::Object(fields) = owner_val {
            if let Some((_, slot)) = fields.iter_mut().find(|(k, _)| k == "holdings") {
                *slot = PyValue::Array(filled_holdings);
            }
        }
    }

    let final_payload = py_obj(vec![
        ("schema", PyValue::s(SCHEMA)),
        (
            "policy_version",
            policy_version.map(PyValue::Int).unwrap_or(PyValue::Null),
        ),
        (
            "policy_error",
            policy_error
                .as_deref()
                .map(PyValue::s)
                .unwrap_or(PyValue::Null),
        ),
        ("owners", PyValue::Array(filled_owners)),
        ("owners_total", PyValue::Int(owner_entries.len() as i64)),
        ("truncated_owners", PyValue::Array(truncated_owners)),
        ("unassigned", PyValue::Array(filled_unassigned)),
        ("unassigned_total", PyValue::Int(unassigned.len() as i64)),
        ("overlaps", PyValue::Array(filled_overlaps)),
        ("overlaps_total", PyValue::Int(overlaps.len() as i64)),
        (
            "unknown_sources",
            PyValue::Array(unknown_sources.iter().map(|s| PyValue::s(s)).collect()),
        ),
        (
            "truncated_sources",
            PyValue::Array(truncated_sources.iter().map(|s| PyValue::s(s)).collect()),
        ),
    ]);
    Outcome::Json(200, final_payload)
}

fn read_charters(c: &Connection) -> Result<(i64, BTreeMap<String, PyValue>), &'static str> {
    let rev: i64 = c
        .query_row(
            "SELECT current_revision FROM fleet_policy_meta WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => "FleetHubError",
            _ => "OperationalError",
        })?;
    let doc_text: String = c
        .query_row(
            "SELECT document FROM fleet_policy_revisions WHERE revision=?",
            [rev],
            |r| r.get(0),
        )
        .map_err(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => "FleetHubError",
            _ => "OperationalError",
        })?;
    let doc = policy::parse_json(&doc_text).map_err(|_| "JSONDecodeError")?;
    let mut map = BTreeMap::new();
    if let Some(owners) = doc.get("owners").and_then(PyValue::as_object) {
        for (k, v) in owners {
            map.insert(k.clone(), v.clone());
        }
    }
    Ok((rev, map))
}
