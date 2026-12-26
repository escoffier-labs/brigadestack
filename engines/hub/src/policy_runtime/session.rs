//! Native handlers for `resolve`, `prepare`, `acknowledge`, and `refresh`,
//! plus shared policy resolution, seat binding/admission, and retired-model helpers.
//!
//! Mirrors `fleet_hub_policy_api.py` (`_resolve_document`, `_select_seat`,
//! `_acknowledge`, `_refresh`), `fleet_policy.py` (`resolve_policy`,
//! `effective_seat_bindings`, `matching_seats`, `admissible_seat`), and
//! `fleet_hub_policy.py` (`record_pending_policy`, `record_acknowledged_policy`,
//! `record_session_policy`, `request_session_refresh`, `acknowledge_session_refresh`).

use super::delegation;
use super::{
    ApiErr, CurrentPolicy, RTResult, fetch_current_tx, fetch_revision_tx, get_field, hex_sha256,
    int_field, node_for_machine, py_obj, repo_identity_field, sql_i64, sql_text, text_field,
};
use crate::policy::{self, Outcome, PyValue};
use crate::policy_doc;
use crate::policy_write;
use crate::wire;
use crate::writer::WriteTx;
use rusqlite::types::Value as SqlValue;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const POLICY_SESSION_SCHEMA: &str = "brigade.fleet_policy_session.v1";
const MAX_SESSION_ID: usize = 256;
const MAX_ORIGIN: usize = 256;
const MAX_SOURCE: usize = 64;
const MAX_REASON: usize = 512;
const MAX_DETAIL: usize = 512;
const MAX_ACTOR: usize = 128;
const MAX_PENDING_JSON: usize = 65_536;

fn is_py_truthy(v: &PyValue) -> bool {
    match v {
        PyValue::Null => false,
        PyValue::Bool(b) => *b,
        PyValue::Int(i) => *i != 0,
        PyValue::UInt(u) => *u != 0,
        PyValue::BigInt(s) => s != "0",
        PyValue::Float(f) => *f != 0.0,
        PyValue::Str(s) => !s.is_empty(),
        PyValue::Array(a) => !a.is_empty(),
        PyValue::Object(o) => !o.is_empty(),
    }
}

/// Mirror Python `payload.get(primary) or payload.get(alias)`: fall through on
/// absent or falsy (`null`, `""`, `0`, `false`, empty collection).
fn truthy_alias<'a>(
    payload: &'a [(String, PyValue)],
    primary: &str,
    alias: &str,
) -> Option<&'a PyValue> {
    if let Some(v) = get_field(payload, primary) {
        if is_py_truthy(v) {
            return Some(v);
        }
    }
    get_field(payload, alias).or_else(|| get_field(payload, primary))
}

const OPENCODE_MUSE_SPARK_1_3_IDS: [&str; 3] = [
    "muse-spark-1.3-contributor-free",
    "opencode/muse-spark-1.3-contributor-free",
    "opencode-muse-spark-1.3-contributor-free",
];

const PERMANENT_RETIRED_FAMILIES: [(&str, &str); 2] =
    [("openai", "gpt-5.4"), ("openai", "gpt-5.5")];
const PERMANENT_REASON: &str = "permanently-retired";

const PENDING_COLUMNS: &str = "pending_key, session_id, consumer, owner_node, repo_identity, origin, \
    revision, digest, overrides, override_reason, effective, sources, selected, instructions, \
    context_hash, source, created_at, updated_at";

const ACK_COLUMNS: &str = "receipt_key, external_session_id, consumer, owner_node, repo_identity, origin, \
    revision, digest, source, effective, sources, selected, overrides, override_reason, \
    context_hash, loaded_at, acknowledged_at";

pub fn canonicalize_provider(provider: &str) -> String {
    let lower = wire::py_trim(provider).to_ascii_lowercase();
    match lower.as_str() {
        "codex" | "openai-codex" => "openai".to_string(),
        _ => lower,
    }
}

pub fn normalize_model(provider: &str, model: &str) -> String {
    let raw = wire::py_trim(model).to_ascii_lowercase();
    let prov = wire::py_trim(provider).to_ascii_lowercase();
    for sep in ['/', ':'] {
        let token = format!("{prov}{sep}");
        if let Some(stripped) = raw.strip_prefix(&token) {
            return stripped.to_string();
        }
    }
    raw
}

pub fn family_matches(family: &str, model: &str) -> bool {
    if model == family {
        return true;
    }
    for sep in ['-', '/', ':'] {
        if model.starts_with(&format!("{family}{sep}")) {
            return true;
        }
    }
    false
}

pub fn retired_reason(
    provider: &str,
    model: &str,
    rows: Option<&[(String, String, String)]>,
) -> Option<String> {
    let canonical = canonicalize_provider(provider);
    let step1 = normalize_model(provider, model);
    let normalized = normalize_model(&canonical, &step1);
    let mut families: Vec<(String, String, String)> = PERMANENT_RETIRED_FAMILIES
        .iter()
        .map(|(p, f)| {
            (
                canonicalize_provider(p),
                (*f).to_string(),
                PERMANENT_REASON.to_string(),
            )
        })
        .collect();
    if let Some(extra) = rows {
        for (p, f, reason) in extra {
            let cp = canonicalize_provider(p);
            let nf = normalize_model(&cp, &normalize_model(p, f));
            if let Some(existing) = families
                .iter_mut()
                .find(|(ep, ef, _)| *ep == cp && *ef == nf)
            {
                existing.2 = reason.clone();
            } else {
                families.push((cp, nf, reason.clone()));
            }
        }
    }
    for (p, fam, reason) in families {
        if p == canonical && family_matches(&fam, &normalized) {
            return Some(reason);
        }
    }
    None
}

pub fn raw_retired_rows_tx(tx: &dyn WriteTx) -> RTResult<Vec<(String, String, String)>> {
    let rows = match tx.query(
        "SELECT provider, family, reason FROM fleet_model_retirements",
        &[],
    ) {
        Ok(r) => r,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg))) if msg.contains("no such table") => {
            return Ok(Vec::new());
        }
        Err(e) => return Err(e.into()),
    };
    let mut out = Vec::new();
    for r in rows {
        if let (Some(p), Some(f), Some(reason)) =
            (sql_text(&r[0]), sql_text(&r[1]), sql_text(&r[2]))
        {
            out.push((p, f, reason));
        }
    }
    Ok(out)
}

pub fn binding_launch_models(seat: &PyValue, bindings: &PyValue) -> Vec<String> {
    let mut models = Vec::new();
    if let Some(m) = seat.get("model").and_then(PyValue::as_str) {
        if !m.is_empty() {
            models.push(m.to_string());
        }
    }
    for group in ["brigade", "native", "t3_fleet"] {
        if let Some(m) = bindings
            .get(group)
            .and_then(|g| g.get("model"))
            .and_then(PyValue::as_str)
        {
            if !m.is_empty() && !models.iter().any(|x| x == m) {
                models.push(m.to_string());
            }
        }
    }
    models
}

fn is_opencode_contributor_free(provider: Option<&str>, model: Option<&str>) -> bool {
    let Some(m) = model.filter(|s| !s.is_empty()) else {
        return false;
    };
    if provider == Some("opencode") && OPENCODE_MUSE_SPARK_1_3_IDS.contains(&m) {
        return true;
    }
    if OPENCODE_MUSE_SPARK_1_3_IDS.contains(&m) {
        return true;
    }
    if let Some(rest) = m.strip_prefix("opencode/") {
        if OPENCODE_MUSE_SPARK_1_3_IDS.contains(&rest) {
            return true;
        }
    }
    false
}

/// `fleet_policy.effective_seat_bindings`
pub fn effective_seat_bindings(document: &PyValue, consumer: Option<&str>, seat: &str) -> PyValue {
    let Some(record) = document.get("seats").and_then(|s| s.get(seat)) else {
        return py_obj(vec![
            ("brigade", py_obj(vec![])),
            ("t3_fleet", py_obj(vec![])),
            ("native", py_obj(vec![])),
        ]);
    };
    let mut groups: BTreeMap<String, BTreeMap<String, PyValue>> = BTreeMap::new();
    if let Some(bindings) = record.get("bindings").and_then(PyValue::as_object) {
        for (g, v) in bindings {
            let mut map = BTreeMap::new();
            if let Some(fields) = v.as_object() {
                for (k, fv) in fields {
                    map.insert(k.clone(), fv.clone());
                }
            }
            groups.insert(g.clone(), map);
        }
    }
    if let Some(c_name) = consumer {
        if let Some(overlay) = document
            .get("consumers")
            .and_then(|c| c.get(c_name))
            .and_then(|c| c.get("seat_bindings"))
            .and_then(|sb| sb.get(seat))
            .and_then(PyValue::as_object)
        {
            for (g, v) in overlay {
                let target = groups.entry(g.clone()).or_default();
                if let Some(fields) = v.as_object() {
                    for (k, fv) in fields {
                        if !matches!(fv, PyValue::Null) {
                            target.insert(k.clone(), fv.clone());
                        }
                    }
                }
            }
        }
    }
    let out_fields: Vec<(String, PyValue)> = groups
        .into_iter()
        .map(|(g, fields)| (g, PyValue::Object(fields.into_iter().collect())))
        .collect();
    PyValue::Object(out_fields)
}

fn flatten_settings(settings: &PyValue) -> BTreeMap<String, PyValue> {
    let mut flat = BTreeMap::new();
    let Some(obj) = settings.as_object() else {
        return flat;
    };
    let mut sections: Vec<(&str, &PyValue)> = obj.iter().map(|(k, v)| (k.as_str(), v)).collect();
    sections.sort_by_key(|(k, _)| *k);
    for (section, body) in sections {
        let Some(body_obj) = body.as_object() else {
            continue;
        };
        let has_orch = body_obj.iter().any(|(k, _)| k == "orchestrator");
        let mut keys: Vec<(&str, &PyValue)> =
            body_obj.iter().map(|(k, v)| (k.as_str(), v)).collect();
        keys.sort_by_key(|(k, _)| *k);
        for (key, val) in keys {
            let role = if section == "roles" && key == "chef" {
                "orchestrator"
            } else {
                key
            };
            if key == "chef" && has_orch {
                continue;
            }
            flat.insert(format!("{section}.{role}"), val.clone());
        }
    }
    flat
}

fn nest_flat(flat: &BTreeMap<String, PyValue>) -> PyValue {
    let mut nested: BTreeMap<String, Vec<(String, PyValue)>> = BTreeMap::new();
    for (path, val) in flat {
        let (section, key) = path.split_once('.').unwrap_or((path.as_str(), ""));
        nested
            .entry(section.to_string())
            .or_default()
            .push((key.to_string(), val.clone()));
    }
    PyValue::Object(
        nested
            .into_iter()
            .map(|(s, pairs)| (s, PyValue::Object(pairs)))
            .collect(),
    )
}

/// `fleet_policy.resolve_policy`
pub fn resolve_policy(
    document: &PyValue,
    consumer: Option<&str>,
    repo_identity: Option<&str>,
    overrides: Option<&PyValue>,
    override_reason: Option<&str>,
) -> Result<PyValue, ApiErr> {
    // Base settings floor
    let mut fleet: BTreeMap<String, PyValue> = BTreeMap::new();
    fleet.insert("data.allow_free".to_string(), PyValue::Bool(false));
    fleet.insert("data.allow_training".to_string(), PyValue::Bool(false));
    fleet.insert("data.retention".to_string(), PyValue::Null);
    fleet.insert("execution.concurrency".to_string(), PyValue::Int(1));
    fleet.insert("execution.machine".to_string(), PyValue::Null);
    fleet.insert("execution.timeout_seconds".to_string(), PyValue::Null);

    if let Some(defaults) = document.get("defaults") {
        for (path, val) in flatten_settings(defaults) {
            if !matches!(val, PyValue::Null) {
                fleet.insert(path, val);
            }
        }
    }
    let consumer_rec = consumer.and_then(|c| document.get("consumers").and_then(|m| m.get(c)));
    let repo_rec = repo_identity.and_then(|r| document.get("repositories").and_then(|m| m.get(r)));

    let consumer_flat = consumer_rec
        .and_then(|r| r.get("default_patches"))
        .map(flatten_settings)
        .unwrap_or_default();
    let repo_flat = repo_rec
        .and_then(|r| r.get("patches"))
        .map(flatten_settings)
        .unwrap_or_default();
    let session_parsed = match overrides {
        Some(v) => {
            policy_doc::parse_settings(v, "session overrides").map_err(|e| ApiErr::invalid(e.0))?
        }
        None => policy_doc::parse_settings(&PyValue::Object(Vec::new()), "session overrides")
            .map_err(|e| ApiErr::invalid(e.0))?,
    };
    let session_flat = flatten_settings(&session_parsed);

    let layers: Vec<(String, BTreeMap<String, PyValue>)> = vec![
        ("fleet-defaults".to_string(), fleet),
        (
            consumer
                .map(|c| format!("consumer:{c}"))
                .unwrap_or_else(|| "consumer".to_string()),
            consumer_flat,
        ),
        (
            repo_identity
                .map(|r| format!("repo:{r}"))
                .unwrap_or_else(|| "repo".to_string()),
            repo_flat,
        ),
        ("session".to_string(), session_flat),
    ];

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    for (_, layer) in &layers {
        for p in layer.keys() {
            all_paths.insert(p.clone());
        }
    }

    let mut effective_flat: BTreeMap<String, PyValue> = BTreeMap::new();
    let mut sources: BTreeMap<String, (PyValue, Option<String>, Vec<PyValue>)> = BTreeMap::new();

    for path in all_paths {
        let mut chain = Vec::new();
        let mut value = PyValue::Null;
        let mut winning: Option<String> = None;
        for (name, layer) in &layers {
            match layer.get(&path) {
                None => {
                    chain.push(py_obj(vec![
                        ("layer", PyValue::s(name)),
                        ("value", PyValue::Null),
                        ("action", PyValue::s("unset")),
                    ]));
                }
                Some(PyValue::Null) => {
                    chain.push(py_obj(vec![
                        ("layer", PyValue::s(name)),
                        ("value", PyValue::Null),
                        ("action", PyValue::s("inherit")),
                    ]));
                }
                Some(candidate) => {
                    chain.push(py_obj(vec![
                        ("layer", PyValue::s(name)),
                        ("value", candidate.clone()),
                        ("action", PyValue::s("set")),
                    ]));
                    value = candidate.clone();
                    winning = Some(name.clone());
                }
            }
        }
        if winning.is_some() {
            effective_flat.insert(path.clone(), value.clone());
        }
        sources.insert(path, (value, winning, chain));
    }

    let mut warnings = Vec::new();
    if let Some(c) = consumer {
        if !c.is_empty() && consumer_rec.is_none() {
            warnings.push(PyValue::s("unregistered-consumer"));
        }
    }
    if let Some(r) = repo_identity {
        if !r.is_empty() && repo_rec.is_none() {
            warnings.push(PyValue::s("unknown-repository"));
        }
    }
    let privacy = repo_rec
        .and_then(|r| r.get("privacy"))
        .and_then(PyValue::as_str)
        .unwrap_or("unknown");

    let mut constraints = Vec::new();
    let mut denied = Vec::new();
    if privacy != "public"
        && matches!(
            effective_flat.get("data.allow_training"),
            Some(PyValue::Bool(true))
        )
    {
        let prev_layer = sources
            .get("data.allow_training")
            .and_then(|(_, l, _)| l.clone());
        denied.push(py_obj(vec![
            ("path", PyValue::s("data.allow_training")),
            ("requested", PyValue::Bool(true)),
            (
                "layer",
                prev_layer.map(PyValue::Str).unwrap_or(PyValue::Null),
            ),
            (
                "reason",
                PyValue::s(if repo_rec.is_none() {
                    "unknown-repository"
                } else {
                    "private-repository"
                }),
            ),
        ]));
        effective_flat.insert("data.allow_training".to_string(), PyValue::Bool(false));
        if let Some((v, l, _)) = sources.get_mut("data.allow_training") {
            *v = PyValue::Bool(false);
            *l = Some("constraint:repo-privacy-training".to_string());
        }
        constraints.push(py_obj(vec![
            ("rule", PyValue::s("repo-privacy-training")),
            ("effect", PyValue::s("deny")),
            ("path", PyValue::s("data.allow_training")),
            (
                "repository",
                repo_identity.map(PyValue::s).unwrap_or(PyValue::Null),
            ),
            ("privacy", PyValue::s(privacy)),
        ]));
    }

    let sources_obj = PyValue::Object(
        sources
            .into_iter()
            .map(|(path, (val, layer, chain))| {
                (
                    path,
                    py_obj(vec![
                        ("value", val),
                        ("layer", layer.map(PyValue::Str).unwrap_or(PyValue::Null)),
                        ("chain", PyValue::Array(chain)),
                    ]),
                )
            })
            .collect(),
    );

    Ok(py_obj(vec![
        ("schema", PyValue::s(policy::POLICY_SCHEMA)),
        (
            "consumer",
            consumer.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        (
            "repository",
            repo_identity.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        ("repository_privacy", PyValue::s(privacy)),
        ("effective", nest_flat(&effective_flat)),
        ("sources", sources_obj),
        ("constraints", PyValue::Array(constraints)),
        ("denied_overrides", PyValue::Array(denied)),
        (
            "override_reason",
            override_reason.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        ("warnings", PyValue::Array(warnings)),
    ]))
}

/// `fleet_policy.admissible_seat`
pub fn admissible_seat(
    document: &PyValue,
    seat: &str,
    resolution: &PyValue,
) -> (bool, Vec<String>) {
    let Some(record) = document.get("seats").and_then(|s| s.get(seat)) else {
        return (false, vec!["unknown-seat".to_string()]);
    };
    let mut reasons = Vec::new();
    if record.get("enabled").and_then(PyValue::as_bool) != Some(true) {
        reasons.push("seat-disabled".to_string());
    }
    let consumer = resolution.get("consumer").and_then(PyValue::as_str);
    let provider = record.get("provider").and_then(PyValue::as_str);

    let mut potential_models: Vec<Option<String>> = vec![
        record
            .get("model")
            .and_then(PyValue::as_str)
            .map(str::to_string),
    ];
    if let Some(c) = consumer {
        let bindings = effective_seat_bindings(document, Some(c), seat);
        potential_models.push(
            bindings
                .get("native")
                .and_then(|g| g.get("model"))
                .and_then(PyValue::as_str)
                .map(str::to_string),
        );
        potential_models.push(
            bindings
                .get("brigade")
                .and_then(|g| g.get("model"))
                .and_then(PyValue::as_str)
                .map(str::to_string),
        );
    } else {
        let sb = record.get("bindings");
        potential_models.push(
            sb.and_then(|b| b.get("native"))
                .and_then(|g| g.get("model"))
                .and_then(PyValue::as_str)
                .map(str::to_string),
        );
        potential_models.push(
            sb.and_then(|b| b.get("brigade"))
                .and_then(|g| g.get("model"))
                .and_then(PyValue::as_str)
                .map(str::to_string),
        );
        if let Some(consumers) = document.get("consumers").and_then(PyValue::as_object) {
            for (c_name, _) in consumers {
                let cb = effective_seat_bindings(document, Some(c_name), seat);
                potential_models.push(
                    cb.get("native")
                        .and_then(|g| g.get("model"))
                        .and_then(PyValue::as_str)
                        .map(str::to_string),
                );
                potential_models.push(
                    cb.get("brigade")
                        .and_then(|g| g.get("model"))
                        .and_then(PyValue::as_str)
                        .map(str::to_string),
                );
            }
        }
    }

    let is_contributor = potential_models
        .iter()
        .any(|m| is_opencode_contributor_free(provider, m.as_deref()));
    let (cost_class, requires_training) = if is_contributor {
        ("free", true)
    } else {
        (
            record
                .get("cost_class")
                .and_then(PyValue::as_str)
                .unwrap_or("unknown"),
            record
                .get("training_allowed")
                .and_then(PyValue::as_bool)
                .unwrap_or(false),
        )
    };

    let effective = resolution.get("effective");
    let allow_training = effective
        .and_then(|e| e.get("data"))
        .and_then(|d| d.get("allow_training"))
        .and_then(PyValue::as_bool)
        .unwrap_or(false);
    let allow_free = effective
        .and_then(|e| e.get("data"))
        .and_then(|d| d.get("allow_free"))
        .and_then(PyValue::as_bool)
        .unwrap_or(false);

    if requires_training && !allow_training {
        reasons.push("training-not-permitted".to_string());
    }
    if cost_class == "free" && !allow_free {
        reasons.push("free-not-permitted".to_string());
    }
    if let Some(machine) = effective
        .and_then(|e| e.get("execution"))
        .and_then(|ex| ex.get("machine"))
        .and_then(PyValue::as_str)
        .filter(|s| !s.is_empty())
    {
        if let Some(eligible) = record.get("eligible_machines").and_then(PyValue::as_array) {
            if !eligible.is_empty()
                && !eligible
                    .iter()
                    .filter_map(PyValue::as_str)
                    .any(|m| m == machine)
            {
                reasons.push("machine-not-eligible".to_string());
            }
        }
    }
    (reasons.is_empty(), reasons)
}

fn matching_seats(
    document: &PyValue,
    consumer: Option<&str>,
    provider: &str,
    model: &str,
    instance_id: &str,
    reasoning: Option<&str>,
) -> Vec<String> {
    let mut names = Vec::new();
    let Some(seats) = document.get("seats").and_then(PyValue::as_object) else {
        return names;
    };
    for (seat_name, seat) in seats {
        if seat.get("provider").and_then(PyValue::as_str) != Some(provider) {
            continue;
        }
        let bindings = effective_seat_bindings(document, consumer, seat_name);
        if consumer == Some("brigade-run") {
            let launch_model = bindings
                .get("brigade")
                .and_then(|g| g.get("model"))
                .and_then(PyValue::as_str);
            if let Some(lm) = launch_model {
                if lm != model {
                    continue;
                }
            } else if seat.get("model").and_then(PyValue::as_str) != Some(model) {
                continue;
            }
            let cli = bindings
                .get("brigade")
                .and_then(|g| g.get("cli"))
                .and_then(PyValue::as_str);
            if cli.is_none() || cli == Some("") || cli != Some(instance_id) {
                continue;
            }
        } else {
            let native_model = bindings
                .get("native")
                .and_then(|g| g.get("model"))
                .and_then(PyValue::as_str);
            if let Some(nm) = native_model {
                if nm != model {
                    continue;
                }
            } else if seat.get("model").and_then(PyValue::as_str) != Some(model) {
                continue;
            }
            let native_id = bindings
                .get("native")
                .and_then(|g| g.get("instance_id"))
                .and_then(PyValue::as_str);
            let fleet_id = bindings
                .get("t3_fleet")
                .and_then(|g| g.get("instance_id"))
                .and_then(PyValue::as_str);
            if let Some(nid) = native_id {
                if nid != instance_id {
                    continue;
                }
            } else if let Some(fid) = fleet_id {
                if fid != instance_id {
                    continue;
                }
            } else {
                continue;
            }
        }
        if let Some(r) = reasoning {
            if seat.get("effort").and_then(PyValue::as_str) != Some(r) {
                continue;
            }
        }
        names.push(seat_name.clone());
    }
    names
}

pub fn session_key(
    node_id: &str,
    consumer: &str,
    repo_identity: Option<&str>,
    session_id: &str,
) -> String {
    let material = format!(
        "{node_id}\x1f{consumer}\x1f{}\x1f{session_id}",
        repo_identity.unwrap_or("")
    );
    format!("p:{}", hex_sha256(material.as_bytes()))
}

fn require_enrolled(document: &PyValue, consumer: &str) -> Result<(), ApiErr> {
    let rec = document
        .get("consumers")
        .and_then(|c| c.get(consumer))
        .and_then(PyValue::as_object);
    if rec.is_none() {
        return Err(ApiErr::new(
            400,
            "enrollment-required",
            format!("consumer '{consumer}' is not enrolled in the current policy"),
        )
        .with_extra("coverage", PyValue::s("unknown")));
    }
    Ok(())
}

fn validate_origin(
    document: &PyValue,
    origin: &str,
    caller_node: Option<&str>,
    is_admin: bool,
) -> Result<String, ApiErr> {
    if origin == "local" {
        return Ok("local".to_string());
    }
    if caller_node == Some(origin) {
        return Ok(origin.to_string());
    }
    if let Some(rec) = document
        .get("machines")
        .and_then(|m| m.get(origin))
        .and_then(PyValue::as_object)
    {
        let mapped = get_field(rec, "node_id").and_then(PyValue::as_str);
        if caller_node.is_some() && mapped == caller_node {
            return Ok(origin.to_string());
        }
        if is_admin {
            return Ok(origin.to_string());
        }
    }
    Err(ApiErr::invalid(
        "origin must be the authenticated node, local, or a mapped machine alias",
    ))
}

fn overrides_present(overrides: &PyValue) -> Result<bool, ApiErr> {
    let Some(obj) = overrides.as_object() else {
        return Ok(false);
    };
    if obj.is_empty() {
        return Ok(false);
    }
    let parsed = policy_doc::parse_settings(overrides, "session overrides")
        .map_err(|e| ApiErr::invalid(e.0))?;
    let any = parsed.as_object().is_some_and(|sections| {
        sections
            .iter()
            .any(|(_, sec)| sec.as_object().is_some_and(|m| !m.is_empty()))
    });
    Ok(any)
}

fn coverage_of(document: &PyValue, consumer: &str) -> String {
    let Some(rec) = document.get("consumers").and_then(|c| c.get(consumer)) else {
        return "unknown".to_string();
    };
    rec.get("coverage")
        .and_then(PyValue::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("unverified")
        .to_string()
}

fn build_instructions(
    current: &CurrentPolicy,
    resolved: &PyValue,
    origin: &str,
    selected: Option<&PyValue>,
) -> String {
    let consumer = resolved
        .get("consumer")
        .and_then(PyValue::as_str)
        .unwrap_or("");
    let coverage = coverage_of(&current.document, consumer);
    let reload = current
        .document
        .get("consumers")
        .and_then(|c| c.get(consumer))
        .and_then(|r| r.get("reload"))
        .and_then(PyValue::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("none");
    let mut lines = vec![
        format!(
            "schema={} version={} digest={}",
            policy::POLICY_SCHEMA,
            current.revision,
            current.digest
        ),
        format!("origin={origin} (native origin is local; worker routing is separate)"),
        format!("consumer={consumer} coverage={coverage} reload={reload}"),
        "effective:".to_string(),
    ];
    if let Some(sources) = resolved.get("sources").and_then(PyValue::as_object) {
        let mut sorted: Vec<(&str, &PyValue)> =
            sources.iter().map(|(k, v)| (k.as_str(), v)).collect();
        sorted.sort_by_key(|(k, _)| *k);
        for (path, src) in sorted {
            let val_repr = py_val_repr(src.get("value").unwrap_or(&PyValue::Null));
            let layer_str = match src.get("layer") {
                Some(PyValue::Str(s)) => s.as_str(),
                _ => "None",
            };
            lines.push(format!("  {path}={val_repr} layer={layer_str}"));
        }
    }
    if let Some(sel) = selected {
        let seat = sel.get("seat").and_then(PyValue::as_str).unwrap_or("None");
        let prov = sel
            .get("provider")
            .and_then(PyValue::as_str)
            .unwrap_or("None");
        let model = sel.get("model").and_then(PyValue::as_str).unwrap_or("None");
        let iid = sel
            .get("instance_id")
            .and_then(PyValue::as_str)
            .unwrap_or("None");
        lines.push(format!(
            "selected seat={seat} provider={prov} model={model} instance_id={iid}"
        ));
    }
    lines.push("ack_required=true".to_string());
    lines.join("\n")
}

fn py_val_repr(v: &PyValue) -> String {
    match v {
        PyValue::Null => "None".to_string(),
        PyValue::Bool(true) => "True".to_string(),
        PyValue::Bool(false) => "False".to_string(),
        PyValue::Int(n) => n.to_string(),
        PyValue::UInt(n) => n.to_string(),
        PyValue::BigInt(s) => s.clone(),
        PyValue::Float(f) => wire::py_float(*f),
        PyValue::Str(s) => policy_doc::py_repr(s),
        PyValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(py_val_repr).collect();
            format!("[{}]", parts.join(", "))
        }
        PyValue::Object(pairs) => {
            let parts: Vec<String> = pairs
                .iter()
                .map(|(k, v)| format!("{}: {}", policy_doc::py_repr(k), py_val_repr(v)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_context_hash(
    current: &CurrentPolicy,
    consumer: &str,
    repo_identity: Option<&str>,
    origin: &str,
    selected: Option<&PyValue>,
    effective: &PyValue,
    sources: &PyValue,
    overrides: &PyValue,
    override_reason: Option<&str>,
    instructions: Option<&str>,
    session_id: &str,
    owner_node: &str,
    decision_id: Option<&str>,
    delegation_id: Option<&str>,
) -> String {
    let doc = py_obj(vec![
        ("schema", PyValue::s(policy::POLICY_SCHEMA)),
        ("version", PyValue::Int(current.revision)),
        ("digest", PyValue::s(&current.digest)),
        ("consumer", PyValue::s(consumer)),
        (
            "repo_identity",
            repo_identity.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        ("session_id", PyValue::s(session_id)),
        ("owner_node", PyValue::s(owner_node)),
        ("origin", PyValue::s(origin)),
        ("effective", effective.clone()),
        ("sources", sources.clone()),
        ("overrides", overrides.clone()),
        (
            "override_reason",
            override_reason.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        (
            "instructions",
            instructions.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        ("selected", selected.cloned().unwrap_or(PyValue::Null)),
        (
            "decision_id",
            decision_id.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        (
            "delegation_id",
            delegation_id.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
    ]);
    let canonical = policy_doc::canonical_json(&doc);
    format!("sha256:{}", hex_sha256(canonical.as_bytes()))
}

struct PendingRow {
    pending_key: String,
    session_id: String,
    consumer: String,
    owner_node: String,
    repo_identity: Option<String>,
    origin: String,
    revision: i64,
    digest: String,
    overrides: PyValue,
    override_reason: Option<String>,
    effective: PyValue,
    sources: PyValue,
    selected: Option<PyValue>,
    _instructions: Option<String>,
    context_hash: Option<String>,
    source: String,
}

fn parse_pending_row(row: &[SqlValue]) -> PendingRow {
    let parse_or = |v: &SqlValue, fallback: PyValue| -> PyValue {
        sql_text(v)
            .and_then(|s| policy_write::parse_stored_json(&s).ok())
            .unwrap_or(fallback)
    };
    PendingRow {
        pending_key: sql_text(&row[0]).unwrap_or_default(),
        session_id: sql_text(&row[1]).unwrap_or_default(),
        consumer: sql_text(&row[2]).unwrap_or_default(),
        owner_node: sql_text(&row[3]).unwrap_or_default(),
        repo_identity: sql_text(&row[4]),
        origin: sql_text(&row[5]).unwrap_or_default(),
        revision: sql_i64(&row[6]).unwrap_or(0),
        digest: sql_text(&row[7]).unwrap_or_default(),
        overrides: parse_or(&row[8], PyValue::Object(Vec::new())),
        override_reason: sql_text(&row[9]),
        effective: parse_or(&row[10], PyValue::Object(Vec::new())),
        sources: parse_or(&row[11], PyValue::Object(Vec::new())),
        selected: sql_text(&row[12]).and_then(|s| policy_write::parse_stored_json(&s).ok()),
        _instructions: sql_text(&row[13]),
        context_hash: sql_text(&row[14]),
        source: sql_text(&row[15]).unwrap_or_default(),
    }
}

fn find_pending_tx(
    tx: &dyn WriteTx,
    session_id: &str,
    consumer: &str,
    repo_identity: Option<&str>,
    node_id: &str,
) -> RTResult<Option<PendingRow>> {
    let key = session_key(node_id, consumer, repo_identity, session_id);
    let rows = tx.query(
        &format!("SELECT {PENDING_COLUMNS} FROM fleet_policy_pending WHERE pending_key=?"),
        &[SqlValue::Text(key)],
    )?;
    Ok(rows.first().map(|r| parse_pending_row(r)))
}

fn dump_pending_json(val: &PyValue, field: &str) -> Result<String, ApiErr> {
    let rendered = policy_doc::canonical_json(val);
    if rendered.len() > MAX_PENDING_JSON {
        return Err(ApiErr::invalid(format!(
            "fleet policy field '{field}' exceeded the size limit"
        )));
    }
    Ok(rendered)
}

#[allow(clippy::too_many_arguments)]
fn record_pending_tx(
    tx: &dyn WriteTx,
    session_id: &str,
    consumer: &str,
    node_id: &str,
    repo_identity: Option<&str>,
    origin: &str,
    revision: i64,
    digest: &str,
    overrides: &PyValue,
    override_reason: Option<&str>,
    effective: &PyValue,
    sources: &PyValue,
    selected: Option<&PyValue>,
    instructions: Option<&str>,
    context_hash: Option<&str>,
    source: &str,
    clock: Option<&str>,
) -> RTResult<PendingRow> {
    if policy_doc::char_len(session_id) > MAX_SESSION_ID {
        return Err(ApiErr::invalid(format!(
            "fleet policy field 'session_id' must be at most {MAX_SESSION_ID} characters"
        ))
        .into());
    }
    if policy_doc::char_len(origin) > MAX_ORIGIN {
        return Err(ApiErr::invalid(format!(
            "fleet policy field 'origin' must be at most {MAX_ORIGIN} characters"
        ))
        .into());
    }
    if policy_doc::char_len(source) > MAX_SOURCE {
        return Err(ApiErr::invalid(format!(
            "fleet policy field 'source' must be at most {MAX_SOURCE} characters"
        ))
        .into());
    }
    if let Some(r) = override_reason {
        if policy_doc::char_len(r) > MAX_REASON {
            return Err(ApiErr::invalid(format!(
                "fleet policy field 'override_reason' must be at most {MAX_REASON} characters"
            ))
            .into());
        }
    }
    let stored = fetch_revision_tx(tx, revision)?;
    if stored.digest != digest {
        return Err(ApiErr::invalid(format!(
            "fleet policy digest does not match revision {revision}"
        ))
        .into());
    }
    let key = session_key(node_id, consumer, repo_identity, session_id);
    let now = wire::iso_us(wire::epoch_us(clock));
    let overrides_json = dump_pending_json(overrides, "overrides")?;
    let effective_json = dump_pending_json(effective, "effective")?;
    let sources_json = dump_pending_json(sources, "sources")?;
    let selected_json = match selected {
        Some(s) => SqlValue::Text(dump_pending_json(s, "selected")?),
        None => SqlValue::Null,
    };
    tx.execute(
        &format!(
            "INSERT INTO fleet_policy_pending ({PENDING_COLUMNS}) VALUES \
             (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(pending_key) DO UPDATE SET origin=excluded.origin, revision=excluded.revision, \
             digest=excluded.digest, overrides=excluded.overrides, override_reason=excluded.override_reason, \
             effective=excluded.effective, sources=excluded.sources, selected=excluded.selected, \
             instructions=excluded.instructions, context_hash=excluded.context_hash, source=excluded.source, \
             updated_at=excluded.updated_at"
        ),
        &[
            SqlValue::Text(key.clone()),
            SqlValue::Text(session_id.to_string()),
            SqlValue::Text(consumer.to_string()),
            SqlValue::Text(node_id.to_string()),
            repo_identity
                .map(|s| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            SqlValue::Text(origin.to_string()),
            SqlValue::Integer(revision),
            SqlValue::Text(digest.to_string()),
            SqlValue::Text(overrides_json),
            override_reason
                .map(|s| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            SqlValue::Text(effective_json),
            SqlValue::Text(sources_json),
            selected_json,
            instructions
                .map(|s| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            context_hash
                .map(|s| SqlValue::Text(s.to_string()))
                .unwrap_or(SqlValue::Null),
            SqlValue::Text(source.to_string()),
            SqlValue::Text(now.clone()),
            SqlValue::Text(now),
        ],
    )?;
    let rows = tx.query(
        &format!("SELECT {PENDING_COLUMNS} FROM fleet_policy_pending WHERE pending_key=?"),
        &[SqlValue::Text(key)],
    )?;
    Ok(parse_pending_row(&rows[0]))
}

pub struct DecisionRow {
    pub decision_id: String,
    pub selected_machine: Option<String>,
    pub selected_seat: Option<String>,
    pub reservation_id: Option<String>,
    pub policy_version: i64,
    pub policy_digest: String,
    pub consumer: Option<String>,
    pub repo_identity: Option<String>,
    pub session_id: Option<String>,
    pub origin: Option<String>,
    pub origin_node: String,
    pub work_id: Option<String>,
    pub override_reason: Option<String>,
    pub request_document: PyValue,
    pub selected: PyValue,
}

pub fn load_decision_row_tx(tx: &dyn WriteTx, decision_id: &str) -> RTResult<Option<DecisionRow>> {
    let rows = tx.query(
        "SELECT decision_id, document, selected_machine, selected_seat, reservation_id, \
         policy_version, policy_digest, consumer, repo_identity, session_id, origin, \
         origin_node, work_id, override_reason, request_document \
         FROM fleet_route_decisions WHERE decision_id=?",
        &[SqlValue::Text(decision_id.to_string())],
    )?;
    let Some(r) = rows.first() else {
        return Ok(None);
    };
    let doc = sql_text(&r[1])
        .and_then(|s| policy_write::parse_stored_json(&s).ok())
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    let selected = doc
        .get("selected")
        .cloned()
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    let req_doc = sql_text(&r[14])
        .and_then(|s| policy_write::parse_stored_json(&s).ok())
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    Ok(Some(DecisionRow {
        decision_id: sql_text(&r[0]).unwrap_or_default(),
        selected_machine: sql_text(&r[2]),
        selected_seat: sql_text(&r[3]),
        reservation_id: sql_text(&r[4]),
        policy_version: sql_i64(&r[5]).unwrap_or(0),
        policy_digest: sql_text(&r[6]).unwrap_or_default(),
        consumer: sql_text(&r[7]),
        repo_identity: sql_text(&r[8]),
        session_id: sql_text(&r[9]),
        origin: sql_text(&r[10]),
        origin_node: sql_text(&r[11]).unwrap_or_default(),
        work_id: sql_text(&r[12]),
        override_reason: sql_text(&r[13]),
        request_document: req_doc,
        selected,
    }))
}

/// `POST /policy` actions `resolve` and `prepare`
pub fn handle_resolve_or_prepare(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    is_admin: bool,
    source: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let current = fetch_current_tx(tx)?;
    let delegation_id = text_field(get_field(payload, "delegation_id"), "delegation_id", false)?;
    let decision_id_opt = text_field(get_field(payload, "decision_id"), "decision_id", false)?;

    let mut delegation_env: Option<PyValue> = None;
    let mut decision_row: Option<DecisionRow> = None;

    let consumer: String;
    let repo: Option<String>;
    let session_id: String;
    let origin: String;
    let overrides: PyValue;
    let reason: Option<String>;

    if let Some(ref del_id) = delegation_id {
        let phase = if source == "prepare" {
            "prepare"
        } else {
            "read"
        };
        let del = delegation::validate_delegation_tx(tx, del_id, caller_node, phase, clock)?;
        let del_dec_id = del
            .get("decision_id")
            .and_then(PyValue::as_str)
            .unwrap_or("")
            .to_string();
        let Some(drow) = load_decision_row_tx(tx, &del_dec_id)? else {
            return Err(ApiErr::invalid(format!(
                "fleet routing decision {} does not exist",
                policy_doc::py_repr(&del_dec_id)
            ))
            .into());
        };
        let del_consumer = del.get("consumer").and_then(PyValue::as_str).unwrap_or("");
        if let Some(bc) = get_field(payload, "consumer") {
            if !matches!(bc, PyValue::Null) && bc.as_str() != Some(del_consumer) {
                return Err(ApiErr::invalid("consumer does not match the delegation").into());
            }
        }
        consumer = del_consumer.to_string();

        let del_repo = del
            .get("repo_identity")
            .and_then(PyValue::as_str)
            .unwrap_or("");
        let body_repo = truthy_alias(payload, "repo_identity", "repo");
        if let Some(br) = body_repo {
            if !matches!(br, PyValue::Null) && br.as_str() != Some(del_repo) {
                return Err(ApiErr::invalid("repository does not match the delegation").into());
            }
        }
        repo = repo_identity_field(Some(&PyValue::s(del_repo)))?;

        let del_sess = del
            .get("session_id")
            .and_then(PyValue::as_str)
            .unwrap_or("");
        if let Some(bs) = get_field(payload, "session_id") {
            if !matches!(bs, PyValue::Null) && bs.as_str() != Some(del_sess) {
                return Err(ApiErr::invalid("session does not match the delegation").into());
            }
        }
        session_id = del_sess.to_string();

        if let Some(bd) = get_field(payload, "decision_id") {
            if !matches!(bd, PyValue::Null) && bd.as_str() != Some(del_dec_id.as_str()) {
                return Err(ApiErr::invalid("decision does not match the delegation").into());
            }
        }

        let stored_origin = drow
            .origin
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                drow.request_document
                    .get("origin")
                    .and_then(PyValue::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "None".to_string());
        let del_origin_node = del
            .get("origin_node")
            .and_then(PyValue::as_str)
            .unwrap_or("");
        if let Some(bo) = get_field(payload, "origin") {
            if !matches!(bo, PyValue::Null)
                && bo.as_str() != Some(stored_origin.as_str())
                && bo.as_str() != Some(del_origin_node)
            {
                return Err(ApiErr::invalid("origin does not match the stored decision").into());
            }
        }
        origin = stored_origin;
        overrides = drow
            .request_document
            .get("overrides")
            .cloned()
            .unwrap_or_else(|| PyValue::Object(Vec::new()));
        reason = drow.override_reason.clone();
        delegation_env = Some(del);
        decision_row = Some(drow);
    } else if let Some(ref dec_id) = decision_id_opt {
        let Some(drow) = load_decision_row_tx(tx, dec_id)? else {
            return Err(ApiErr::invalid(format!(
                "fleet routing decision {} does not exist",
                policy_doc::py_repr(dec_id)
            ))
            .into());
        };
        let target_node = drow
            .selected_machine
            .as_deref()
            .and_then(|m| node_for_machine(&current.document, m));
        if target_node.as_deref() != Some(caller_node) {
            return Err(ApiErr::forbidden(
                "only the selected target node may recover this decision origin",
            )
            .into());
        }
        let res_id = drow.reservation_id.as_deref().unwrap_or("");
        let now_us = wire::epoch_us(clock);
        let res_rows = tx.query(
            "SELECT state, expires_at FROM fleet_reservations WHERE reservation_id=?",
            &[SqlValue::Text(res_id.to_string())],
        )?;
        let Some(res_r) = res_rows.first() else {
            return Err(ApiErr::invalid("fleet routing reservation is not live").into());
        };
        if sql_text(&res_r[0]).as_deref() == Some("released") {
            return Err(ApiErr::invalid("fleet routing reservation is not live").into());
        }
        let exp_str = sql_text(&res_r[1]).unwrap_or_default();
        let exp_us = policy::parse_iso_us(&exp_str);
        if exp_us.is_none_or(|e| e <= now_us) {
            return Err(ApiErr::invalid(
                "fleet routing reservation expired unclaimed and cannot launch",
            )
            .into());
        }
        if drow.policy_version != current.revision || drow.policy_digest != current.digest {
            return Err(
                ApiErr::conflict("current policy does not match the stored decision").into(),
            );
        }
        if let Some(bc) = get_field(payload, "consumer") {
            if !matches!(bc, PyValue::Null) && bc.as_str() != drow.consumer.as_deref() {
                return Err(ApiErr::invalid("consumer does not match the stored decision").into());
            }
        }
        consumer = match drow.consumer.clone().filter(|s| !s.is_empty()) {
            Some(c) => c,
            None => text_field(get_field(payload, "consumer"), "consumer", true)?.unwrap(),
        };
        let body_repo = truthy_alias(payload, "repo_identity", "repo");
        if let Some(br) = body_repo {
            if !matches!(br, PyValue::Null) && br.as_str() != drow.repo_identity.as_deref() {
                return Err(
                    ApiErr::invalid("repository does not match the stored decision").into(),
                );
            }
        }
        repo = match drow.repo_identity.clone().filter(|s| !s.is_empty()) {
            Some(r) => Some(r),
            None => repo_identity_field(body_repo)?,
        };
        if let Some(bs) = get_field(payload, "session_id") {
            if !matches!(bs, PyValue::Null) && bs.as_str() != drow.session_id.as_deref() {
                return Err(ApiErr::invalid("session does not match the stored decision").into());
            }
        }
        session_id = match drow.session_id.clone().filter(|s| !s.is_empty()) {
            Some(s) => s,
            None => text_field(get_field(payload, "session_id"), "session_id", true)?.unwrap(),
        };
        let stored_origin = drow
            .origin
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                drow.request_document
                    .get("origin")
                    .and_then(PyValue::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "None".to_string());
        if let Some(bo) = get_field(payload, "origin") {
            if !matches!(bo, PyValue::Null)
                && bo.as_str() != Some(stored_origin.as_str())
                && bo.as_str() != Some(drow.origin_node.as_str())
            {
                return Err(ApiErr::invalid("origin does not match the stored decision").into());
            }
        }
        origin = stored_origin;
        overrides = drow
            .request_document
            .get("overrides")
            .cloned()
            .unwrap_or_else(|| PyValue::Object(Vec::new()));
        reason = drow.override_reason.clone();
        decision_row = Some(drow);
    } else {
        consumer = text_field(get_field(payload, "consumer"), "consumer", true)?.unwrap();
        let body_repo = truthy_alias(payload, "repo_identity", "repo");
        repo = repo_identity_field(body_repo)?;
        session_id = text_field(get_field(payload, "session_id"), "session_id", true)?.unwrap();
        let origin_raw = text_field(get_field(payload, "origin"), "origin", true)?.unwrap();
        origin = validate_origin(&current.document, &origin_raw, Some(caller_node), is_admin)?;
        overrides = match get_field(payload, "overrides") {
            None | Some(PyValue::Null) => PyValue::Object(Vec::new()),
            Some(PyValue::Object(o)) => PyValue::Object(o.clone()),
            Some(_) => {
                return Err(
                    ApiErr::invalid("policy field 'overrides' must be a JSON object").into(),
                );
            }
        };
        reason = text_field(
            get_field(payload, "override_reason"),
            "override_reason",
            false,
        )?;
    }

    require_enrolled(&current.document, &consumer)?;
    if overrides_present(&overrides)? && reason.is_none() {
        return Err(
            ApiErr::invalid("override_reason is required when overrides are present").into(),
        );
    }

    let expected_version = int_field(
        get_field(payload, "expected_version"),
        "expected_version",
        false,
    )?;
    let expected_digest = text_field(
        get_field(payload, "expected_digest"),
        "expected_digest",
        false,
    )?;
    let existing_pending =
        find_pending_tx(tx, &session_id, &consumer, repo.as_deref(), caller_node)?;
    if existing_pending.is_some() && (expected_version.is_some() || expected_digest.is_some()) {
        let ver_mismatch = expected_version.is_some_and(|v| v != current.revision);
        let dig_mismatch = expected_digest
            .as_deref()
            .is_some_and(|d| d != current.digest);
        if ver_mismatch || dig_mismatch {
            let exp_str = match (expected_version, expected_digest.as_deref()) {
                (Some(v), _) => v.to_string(),
                (None, Some(d)) => d.to_string(),
                (None, None) => String::new(),
            };
            return Err(ApiErr::conflict(format!(
                "expected {exp_str}, current {}",
                current.revision
            ))
            .into());
        }
    }

    let resolved = resolve_policy(
        &current.document,
        Some(&consumer),
        repo.as_deref(),
        Some(&overrides),
        reason.as_deref(),
    )?;
    let effective = resolved
        .get("effective")
        .cloned()
        .unwrap_or_else(|| PyValue::Object(Vec::new()));
    let sources = resolved
        .get("sources")
        .cloned()
        .unwrap_or_else(|| PyValue::Object(Vec::new()));

    let mut pending = record_pending_tx(
        tx,
        &session_id,
        &consumer,
        caller_node,
        repo.as_deref(),
        &origin,
        current.revision,
        &current.digest,
        &overrides,
        reason.as_deref(),
        &effective,
        &sources,
        None,
        None,
        None,
        source,
        clock,
    )?;

    if source == "prepare" {
        let selected = select_seat(
            tx,
            &current,
            &resolved,
            payload,
            &consumer,
            delegation_env.as_ref(),
            decision_row.as_ref(),
        )?;
        let instructions =
            build_instructions(&current, &resolved, &pending.origin, Some(&selected));
        let (ctx_dec_id, ctx_del_id) = if let Some(ref del) = delegation_env {
            (
                del.get("decision_id").and_then(PyValue::as_str),
                del.get("delegation_id").and_then(PyValue::as_str),
            )
        } else if let Some(ref drow) = decision_row {
            (
                (!drow.decision_id.is_empty()).then_some(drow.decision_id.as_str()),
                None,
            )
        } else {
            (None, None)
        };
        let context_hash = compute_context_hash(
            &current,
            &consumer,
            pending.repo_identity.as_deref(),
            &pending.origin,
            Some(&selected),
            &pending.effective,
            &pending.sources,
            &pending.overrides,
            pending.override_reason.as_deref(),
            Some(&instructions),
            &pending.session_id,
            &pending.owner_node,
            ctx_dec_id,
            ctx_del_id,
        );
        pending = record_pending_tx(
            tx,
            &pending.session_id,
            &pending.consumer,
            &pending.owner_node,
            pending.repo_identity.as_deref(),
            &pending.origin,
            pending.revision,
            &pending.digest,
            &pending.overrides,
            pending.override_reason.as_deref(),
            &pending.effective,
            &pending.sources,
            Some(&selected),
            Some(&instructions),
            Some(&context_hash),
            "prepare",
            clock,
        )?;
        return Ok(Outcome::Json(
            200,
            py_obj(vec![
                ("schema", PyValue::s(policy::POLICY_SCHEMA)),
                ("version", PyValue::Int(current.revision)),
                ("digest", PyValue::s(&current.digest)),
                ("effective", effective),
                ("sources", sources),
                ("ack_required", PyValue::Bool(true)),
                ("selected", selected),
                ("instructions", PyValue::s(&instructions)),
                (
                    "repo_identity",
                    pending
                        .repo_identity
                        .as_deref()
                        .map(PyValue::s)
                        .unwrap_or(PyValue::Null),
                ),
                ("context_hash", PyValue::s(&context_hash)),
            ]),
        ));
    }

    Ok(Outcome::Json(
        200,
        py_obj(vec![
            ("schema", PyValue::s(policy::POLICY_SCHEMA)),
            ("version", PyValue::Int(current.revision)),
            ("digest", PyValue::s(&current.digest)),
            ("effective", effective),
            ("sources", sources),
            ("ack_required", PyValue::Bool(true)),
        ]),
    ))
}

#[allow(clippy::too_many_arguments)]
fn select_seat(
    tx: &dyn WriteTx,
    current: &CurrentPolicy,
    resolved: &PyValue,
    payload: &[(String, PyValue)],
    consumer: &str,
    delegation: Option<&PyValue>,
    decision: Option<&DecisionRow>,
) -> Result<PyValue, ApiErr> {
    let provider = text_field(get_field(payload, "provider"), "provider", true)?.unwrap();
    let model = text_field(get_field(payload, "model"), "model", true)?.unwrap();
    let instance_id = text_field(get_field(payload, "instance_id"), "instance_id", true)?.unwrap();
    let reasoning = text_field(
        truthy_alias(payload, "reasoning", "effort"),
        "reasoning",
        false,
    )?;

    let seat_name: String = if let Some(del) = delegation {
        let sname = del
            .get("seat")
            .and_then(PyValue::as_str)
            .unwrap_or("")
            .to_string();
        let Some(seat) = current.document.get("seats").and_then(|s| s.get(&sname)) else {
            return Err(ApiErr::new(
                400,
                "seat-unresolved",
                "no configured seat binding matches the requested identity",
            ));
        };
        if seat.get("enabled").and_then(PyValue::as_bool) != Some(true) {
            return Err(ApiErr::new(
                400,
                "seat-disabled",
                format!("seat '{sname}' is disabled"),
            ));
        }
        let eff = effective_seat_bindings(&current.document, Some(consumer), &sname);
        let expected_model = eff
            .get("native")
            .and_then(|g| g.get("model"))
            .and_then(PyValue::as_str)
            .or_else(|| {
                eff.get("t3_fleet")
                    .and_then(|g| g.get("model"))
                    .and_then(PyValue::as_str)
            })
            .or_else(|| seat.get("model").and_then(PyValue::as_str))
            .unwrap_or("");
        let expected_instance = eff
            .get("native")
            .and_then(|g| g.get("instance_id"))
            .and_then(PyValue::as_str)
            .or_else(|| {
                eff.get("t3_fleet")
                    .and_then(|g| g.get("instance_id"))
                    .and_then(PyValue::as_str)
            });
        if seat.get("provider").and_then(PyValue::as_str) != Some(provider.as_str())
            || expected_instance != Some(instance_id.as_str())
            || model != expected_model
            || reasoning
                .as_deref()
                .is_some_and(|r| seat.get("effort").and_then(PyValue::as_str) != Some(r))
        {
            return Err(ApiErr::new(
                400,
                "seat-unresolved",
                "no configured seat binding matches the requested identity",
            ));
        }
        sname
    } else {
        let mut matches = matching_seats(
            &current.document,
            Some(consumer),
            &provider,
            &model,
            &instance_id,
            reasoning.as_deref(),
        );
        if matches.is_empty() {
            let legacy_bootstrap = current
                .document
                .get("consumers")
                .and_then(|c| c.get(consumer))
                .and_then(|r| r.get("legacy_bootstrap"))
                .and_then(PyValue::as_bool)
                .unwrap_or(false);
            if legacy_bootstrap {
                matches = legacy_bootstrap_seats_tx(tx, &provider, &model, &instance_id);
            }
            if matches.is_empty() {
                return Err(ApiErr::new(
                    400,
                    "seat-unresolved",
                    "no configured seat binding matches the requested identity",
                ));
            }
        }
        if let Some(dec) = decision {
            if let Some(ref dseat) = dec.selected_seat.as_deref().filter(|s| !s.is_empty()) {
                if !matches.iter().any(|m| m == dseat) {
                    return Err(ApiErr::new(
                        400,
                        "seat-unresolved",
                        "requested identity does not match the decision's selected seat",
                    ));
                }
                (*dseat).to_string()
            } else if matches.len() > 1 {
                return Err(ApiErr::new(
                    400,
                    "ambiguous-seat",
                    "multiple configured seat bindings match the requested identity",
                ));
            } else {
                matches[0].clone()
            }
        } else if matches.len() > 1 {
            return Err(ApiErr::new(
                400,
                "ambiguous-seat",
                "multiple configured seat bindings match the requested identity",
            ));
        } else {
            matches[0].clone()
        }
    };

    let Some(seat) = current
        .document
        .get("seats")
        .and_then(|s| s.get(&seat_name))
    else {
        return Err(ApiErr::new(
            400,
            "seat-unresolved",
            "no configured seat binding matches the requested identity",
        ));
    };
    if seat.get("enabled").and_then(PyValue::as_bool) != Some(true) {
        return Err(ApiErr::new(
            400,
            "seat-disabled",
            format!("seat '{seat_name}' is disabled"),
        ));
    }
    let (admissible, reasons) = admissible_seat(&current.document, &seat_name, resolved);
    if reasons.iter().any(|r| r == "training-not-permitted") {
        return Err(ApiErr::new(
            400,
            "training-disallowed",
            format!("seat '{seat_name}' is not permitted for this repository"),
        ));
    }
    if !admissible {
        return Err(ApiErr::new(
            400,
            "seat-unresolved",
            format!(
                "seat '{seat_name}' is not admissible ({})",
                reasons.join(", ")
            ),
        ));
    }
    if let Some(retired) = retired_reason(&provider, &model, None) {
        return Err(ApiErr::new(
            400,
            "retired",
            format!("model '{model}' is retired ({retired})"),
        ));
    }

    let seat_provider = seat.get("provider").and_then(PyValue::as_str).unwrap_or("");
    let seat_model = seat.get("model").and_then(PyValue::as_str).unwrap_or("");
    let seat_effort = seat.get("effort").and_then(PyValue::as_str);
    let selected_reasoning = reasoning
        .as_deref()
        .or(seat_effort)
        .map(PyValue::s)
        .unwrap_or(PyValue::Null);
    let mut fields = vec![
        ("seat".to_string(), PyValue::s(&seat_name)),
        ("provider".to_string(), PyValue::s(seat_provider)),
        ("model".to_string(), PyValue::s(seat_model)),
        ("reasoning".to_string(), selected_reasoning),
        ("instance_id".to_string(), PyValue::s(&instance_id)),
    ];
    if model != seat_model {
        fields.push(("launch_model".to_string(), PyValue::s(&model)));
    }
    Ok(PyValue::Object(fields))
}

fn legacy_bootstrap_seats_tx(
    tx: &dyn WriteTx,
    provider: &str,
    model: &str,
    instance_id: &str,
) -> Vec<String> {
    let Ok(rows) = tx.query(
        "SELECT seat, provider, model, t3_instance_id FROM model_policy ORDER BY seat",
        &[],
    ) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for r in rows {
        let Some(seat) = sql_text(&r[0]).filter(|s| !s.is_empty()) else {
            continue;
        };
        let prov = sql_text(&r[1]).unwrap_or_default();
        let mod_ = sql_text(&r[2]).unwrap_or_default();
        let inst = sql_text(&r[3]).unwrap_or_default();
        if prov == provider && mod_ == model && inst == instance_id {
            names.push(seat);
        }
    }
    names
}

fn is_sha256_digest(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn compute_session_state(
    revision: Option<i64>,
    refresh_state: &str,
    current_revision: i64,
    reload_cap: Option<&str>,
) -> &'static str {
    let Some(rev) = revision else {
        return "unknown";
    };
    let pending = matches!(refresh_state, "requested" | "failed");
    if rev == current_revision && !pending {
        return "current";
    }
    if reload_cap == Some("restart-required") {
        "restart-required"
    } else if reload_cap == Some("refreshable") {
        "refreshable"
    } else {
        "stale"
    }
}

struct SessionRow {
    session_id: String,
    receipt_key: Option<String>,
    external_session_id: Option<String>,
    consumer: String,
    owner_node: String,
    repo_identity: Option<String>,
    revision: Option<i64>,
    digest: Option<String>,
    loaded_at: Option<String>,
    _refresh_state: String,
    context_hash: Option<String>,
}

fn list_loaded_sessions_tx(tx: &dyn WriteTx) -> RTResult<Vec<SessionRow>> {
    let ack_rows = tx.query(
        "SELECT receipt_key, external_session_id, context_hash FROM fleet_policy_acknowledged",
        &[],
    )?;
    let mut ack_by_key: HashMap<String, (String, Option<String>)> = HashMap::new();
    for r in ack_rows {
        let rk = sql_text(&r[0]).unwrap_or_default();
        let ext = sql_text(&r[1]).unwrap_or_default();
        let ch = sql_text(&r[2]);
        ack_by_key.insert(rk, (ext, ch));
    }

    let sess_rows = tx.query(
        "SELECT session_id, consumer, owner_node, repo_identity, revision, digest, \
         loaded_at, refresh_state FROM fleet_policy_sessions",
        &[],
    )?;
    let mut out = Vec::with_capacity(sess_rows.len());
    for r in sess_rows {
        let sid = sql_text(&r[0]).unwrap_or_default();
        let (rk, ext, ch) = match ack_by_key.get(&sid) {
            Some((e, c)) => (Some(sid.clone()), Some(e.clone()), c.clone()),
            None => (None, None, None),
        };
        out.push(SessionRow {
            session_id: sid,
            receipt_key: rk,
            external_session_id: ext,
            consumer: sql_text(&r[1]).unwrap_or_default(),
            owner_node: sql_text(&r[2]).unwrap_or_default(),
            repo_identity: sql_text(&r[3]),
            revision: sql_i64(&r[4]),
            digest: sql_text(&r[5]),
            loaded_at: sql_text(&r[6]),
            _refresh_state: sql_text(&r[7]).unwrap_or_else(|| "none".to_string()),
            context_hash: ch,
        });
    }
    Ok(out)
}

fn find_loaded_session_tx(
    tx: &dyn WriteTx,
    session_id: &str,
    consumer: &str,
    repo_identity: Option<&str>,
    node_id: Option<&str>,
) -> RTResult<Option<SessionRow>> {
    let norm_repo = repo_identity.unwrap_or("");
    let all = list_loaded_sessions_tx(tx)?;
    let matches: Vec<SessionRow> = if let Some(nid) = node_id {
        let key = session_key(nid, consumer, repo_identity, session_id);
        all.into_iter()
            .filter(|row| {
                row.consumer == consumer
                    && row.repo_identity.as_deref().unwrap_or("") == norm_repo
                    && row.owner_node == nid
                    && (row.receipt_key.as_deref() == Some(key.as_str())
                        || row.receipt_key.as_deref() == Some(session_id)
                        || row.session_id == key
                        || row.session_id == session_id
                        || row.external_session_id.as_deref() == Some(session_id))
            })
            .collect()
    } else {
        all.into_iter()
            .filter(|row| {
                if row.consumer != consumer
                    || row.repo_identity.as_deref().unwrap_or("") != norm_repo
                {
                    return false;
                }
                let owner_key = if !row.owner_node.is_empty() {
                    Some(session_key(
                        &row.owner_node,
                        consumer,
                        repo_identity,
                        session_id,
                    ))
                } else {
                    None
                };
                row.receipt_key.as_deref() == Some(session_id)
                    || row.external_session_id.as_deref() == Some(session_id)
                    || row.session_id == session_id
                    || owner_key.as_deref().is_some_and(|k| {
                        row.receipt_key.as_deref() == Some(k) || row.session_id == k
                    })
            })
            .collect()
    };
    if matches.len() == 1 {
        Ok(matches.into_iter().next())
    } else {
        Ok(None)
    }
}

#[allow(clippy::too_many_arguments)]
fn ack_payload(
    current: &CurrentPolicy,
    session_id: &str,
    consumer: &str,
    repo_identity: Option<&str>,
    revision: Option<i64>,
    digest: Option<&str>,
    state_override: Option<&str>,
    refresh_state: &str,
    loaded_at: Option<&str>,
    applied: bool,
    context_hash: Option<&str>,
) -> PyValue {
    let reload_cap = current
        .document
        .get("consumers")
        .and_then(|c| c.get(consumer))
        .and_then(|r| r.get("reload"))
        .and_then(PyValue::as_str);
    let state = state_override.unwrap_or_else(|| {
        compute_session_state(revision, refresh_state, current.revision, reload_cap)
    });
    py_obj(vec![
        ("schema", PyValue::s(POLICY_SESSION_SCHEMA)),
        ("session_id", PyValue::s(session_id)),
        ("consumer", PyValue::s(consumer)),
        (
            "repo_identity",
            repo_identity.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        (
            "version",
            revision.map(PyValue::Int).unwrap_or(PyValue::Null),
        ),
        ("digest", digest.map(PyValue::s).unwrap_or(PyValue::Null)),
        ("state", PyValue::s(state)),
        (
            "loaded_at",
            loaded_at.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
        ("applied", PyValue::Bool(applied)),
        (
            "context_hash",
            context_hash.map(PyValue::s).unwrap_or(PyValue::Null),
        ),
    ])
}

/// `POST /policy` action `acknowledge`
pub fn handle_acknowledge(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: &str,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let consumer = text_field(get_field(payload, "consumer"), "consumer", true)?.unwrap();
    let session_id = text_field(get_field(payload, "session_id"), "session_id", true)?.unwrap();
    let repo = repo_identity_field(truthy_alias(payload, "repo_identity", "repo"))?;
    let version = int_field(
        truthy_alias(payload, "version", "revision"),
        "version",
        true,
    )?
    .unwrap();
    let digest = text_field(get_field(payload, "digest"), "digest", true)?.unwrap();
    let status = text_field(get_field(payload, "status"), "status", false)?
        .unwrap_or_else(|| "applied".to_string());
    let reason = text_field(truthy_alias(payload, "reason", "detail"), "reason", false)?;
    let requested_hash = text_field(get_field(payload, "context_hash"), "context_hash", false)?;

    if !matches!(status.as_str(), "applied" | "failed") {
        return Err(ApiErr::invalid("status must be applied or failed").into());
    }
    if let Some(ref rh) = requested_hash {
        if !is_sha256_digest(rh) {
            return Err(ApiErr::invalid(
                "policy field 'context_hash' must be a sha256:64hex digest",
            )
            .into());
        }
    }

    let Some(pending) = find_pending_tx(tx, &session_id, &consumer, repo.as_deref(), caller_node)?
    else {
        return Err(
            ApiErr::forbidden("no pending policy receipt for this authenticated node").into(),
        );
    };
    if pending.owner_node != caller_node {
        return Err(ApiErr::forbidden("fleet policy session is owned by another node").into());
    }
    if pending.consumer != consumer || pending.session_id != session_id {
        return Err(ApiErr::forbidden(
            "pending policy identity does not match the acknowledgement",
        )
        .into());
    }
    if pending.repo_identity.as_deref().unwrap_or("") != repo.as_deref().unwrap_or("") {
        return Err(ApiErr::forbidden(
            "pending policy identity does not match the acknowledgement",
        )
        .into());
    }
    if !pending.effective.is_object() || !pending.sources.is_object() {
        return Err(ApiErr::invalid("pending policy snapshot is incomplete").into());
    }
    let prepared = pending.source == "prepare";
    if prepared {
        let sel_ok = pending
            .selected
            .as_ref()
            .and_then(|s| s.get("seat"))
            .and_then(PyValue::as_str)
            .is_some_and(|s| !s.is_empty());
        if !sel_ok {
            return Err(ApiErr::invalid("pending policy snapshot is incomplete").into());
        }
    }

    let current = fetch_current_tx(tx)?;
    if pending.revision != version || pending.digest != digest {
        return Err(
            ApiErr::conflict("acknowledgement does not match the prepared snapshot").into(),
        );
    }
    if current.revision != version || current.digest != digest {
        return Err(
            ApiErr::conflict("acknowledgement does not match the current policy snapshot").into(),
        );
    }

    let now = wire::iso_us(wire::epoch_us(clock));

    if status == "failed" {
        let loaded = find_loaded_session_tx(
            tx,
            &session_id,
            &consumer,
            repo.as_deref(),
            Some(caller_node),
        )?;
        let Some(loaded) = loaded else {
            return Ok(Outcome::Json(
                200,
                ack_payload(
                    &current,
                    &session_id,
                    &consumer,
                    repo.as_deref(),
                    Some(pending.revision),
                    Some(&pending.digest),
                    Some("unknown"),
                    "none",
                    None,
                    false,
                    None,
                ),
            ));
        };
        if let Some(ref d) = reason {
            if policy_doc::char_len(d) > MAX_DETAIL {
                return Err(ApiErr::invalid(format!(
                    "fleet policy field 'detail' must be at most {MAX_DETAIL} characters"
                ))
                .into());
            }
        }
        tx.execute(
            "UPDATE fleet_policy_sessions SET refresh_state='failed', refresh_updated_at=?, \
             refresh_detail=?, updated_at=? WHERE session_id=?",
            &[
                SqlValue::Text(now.clone()),
                reason.map(SqlValue::Text).unwrap_or(SqlValue::Null),
                SqlValue::Text(now),
                SqlValue::Text(loaded.session_id.clone()),
            ],
        )?;
        return Ok(Outcome::Json(
            200,
            ack_payload(
                &current,
                &session_id,
                &loaded.consumer,
                loaded.repo_identity.as_deref(),
                loaded.revision,
                loaded.digest.as_deref(),
                None,
                "failed",
                loaded.loaded_at.as_deref(),
                false,
                loaded.context_hash.as_deref(),
            ),
        ));
    }

    if prepared {
        let Some(ref req_hash) = requested_hash else {
            return Err(ApiErr::invalid("policy field 'context_hash' is required").into());
        };
        let Some(ref stored_hash) = pending.context_hash else {
            return Err(ApiErr::invalid(
                "fleet policy pending receipt has no context_hash; refusing acknowledgement",
            )
            .into());
        };
        if stored_hash != req_hash {
            return Err(ApiErr::invalid(format!(
                "fleet policy pending context hash {} does not match expected {}",
                policy_doc::py_repr(stored_hash),
                policy_doc::py_repr(req_hash)
            ))
            .into());
        }

        let receipt_key = &pending.pending_key;
        let last_rows = tx.query(
            &format!("SELECT {ACK_COLUMNS} FROM fleet_policy_acknowledged WHERE receipt_key=?"),
            &[SqlValue::Text(receipt_key.clone())],
        )?;
        let is_identical = last_rows.first().is_some_and(|r| {
            let l_rev = sql_i64(&r[6]).unwrap_or(-1);
            let l_dig = sql_text(&r[7]).unwrap_or_default();
            let l_src = sql_text(&r[8]).unwrap_or_default();
            let l_eff = sql_text(&r[9])
                .and_then(|s| policy_write::parse_stored_json(&s).ok())
                .unwrap_or(PyValue::Null);
            let l_srcs = sql_text(&r[10])
                .and_then(|s| policy_write::parse_stored_json(&s).ok())
                .unwrap_or(PyValue::Null);
            let l_sel = sql_text(&r[11]).and_then(|s| policy_write::parse_stored_json(&s).ok());
            let l_ov = sql_text(&r[12])
                .and_then(|s| policy_write::parse_stored_json(&s).ok())
                .unwrap_or(PyValue::Null);
            let l_ov_r = sql_text(&r[13]);
            let l_ch = sql_text(&r[14]);
            let l_orig = sql_text(&r[5]).unwrap_or_default();

            l_rev == pending.revision
                && l_dig == pending.digest
                && policy_doc::py_eq(&l_eff, &pending.effective)
                && policy_doc::py_eq(&l_srcs, &pending.sources)
                && match (&l_sel, &pending.selected) {
                    (Some(a), Some(b)) => policy_doc::py_eq(a, b),
                    (None, None) => true,
                    _ => false,
                }
                && policy_doc::py_eq(&l_ov, &pending.overrides)
                && l_ov_r == pending.override_reason
                && l_ch.as_deref() == Some(stored_hash.as_str())
                && l_src == pending.source
                && l_orig == pending.origin
        });

        let loaded_at = if is_identical {
            tx.execute(
                "UPDATE fleet_policy_sessions SET updated_at=? WHERE session_id=?",
                &[
                    SqlValue::Text(now.clone()),
                    SqlValue::Text(receipt_key.clone()),
                ],
            )?;
            sql_text(&last_rows[0][15]).unwrap_or_else(|| now.clone())
        } else {
            let eff_json = dump_pending_json(&pending.effective, "effective")?;
            let srcs_json = dump_pending_json(&pending.sources, "sources")?;
            let sel_json = match pending.selected {
                Some(ref s) => SqlValue::Text(dump_pending_json(s, "selected")?),
                None => SqlValue::Null,
            };
            let ov_json = dump_pending_json(&pending.overrides, "overrides")?;
            let params_common = vec![
                SqlValue::Text(receipt_key.clone()),
                SqlValue::Text(pending.session_id.clone()),
                SqlValue::Text(pending.consumer.clone()),
                SqlValue::Text(caller_node.to_string()),
                pending
                    .repo_identity
                    .clone()
                    .map(SqlValue::Text)
                    .unwrap_or(SqlValue::Null),
                SqlValue::Text(pending.origin.clone()),
                SqlValue::Integer(pending.revision),
                SqlValue::Text(pending.digest.clone()),
                SqlValue::Text(pending.source.clone()),
                SqlValue::Text(eff_json),
                SqlValue::Text(srcs_json),
                sel_json,
                SqlValue::Text(ov_json),
                pending
                    .override_reason
                    .clone()
                    .map(SqlValue::Text)
                    .unwrap_or(SqlValue::Null),
                SqlValue::Text(stored_hash.clone()),
                SqlValue::Text(now.clone()),
                SqlValue::Text(now.clone()),
            ];
            tx.execute(
                "INSERT INTO fleet_policy_acknowledged_history \
                 (receipt_key, external_session_id, consumer, owner_node, repo_identity, origin, revision, digest, \
                 source, effective, sources, selected, overrides, override_reason, context_hash, loaded_at, acknowledged_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                &params_common,
            )?;
            tx.execute(
                "INSERT INTO fleet_policy_acknowledged \
                 (receipt_key, external_session_id, consumer, owner_node, repo_identity, origin, revision, digest, \
                 source, effective, sources, selected, overrides, override_reason, context_hash, loaded_at, acknowledged_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(receipt_key) DO UPDATE SET \
                 external_session_id=excluded.external_session_id, consumer=excluded.consumer, \
                 owner_node=excluded.owner_node, repo_identity=excluded.repo_identity, origin=excluded.origin, \
                 revision=excluded.revision, digest=excluded.digest, source=excluded.source, \
                 effective=excluded.effective, sources=excluded.sources, selected=excluded.selected, \
                 overrides=excluded.overrides, override_reason=excluded.override_reason, \
                 context_hash=excluded.context_hash, loaded_at=excluded.loaded_at, \
                 acknowledged_at=excluded.acknowledged_at",
                &params_common,
            )?;
            tx.execute(
                "INSERT INTO fleet_policy_sessions (session_id, consumer, owner_node, repo_identity, revision, digest, \
                 source, loaded_at, refresh_state, refresh_requested_at, refresh_updated_at, refresh_detail, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'none', NULL, NULL, NULL, ?) \
                 ON CONFLICT(session_id) DO UPDATE SET consumer=excluded.consumer, repo_identity=excluded.repo_identity, \
                 revision=excluded.revision, digest=excluded.digest, source=excluded.source, \
                 loaded_at=excluded.loaded_at, refresh_state='none', refresh_requested_at=NULL, \
                 refresh_updated_at=NULL, refresh_detail=NULL, updated_at=excluded.updated_at",
                &[
                    SqlValue::Text(receipt_key.clone()),
                    SqlValue::Text(pending.consumer.clone()),
                    SqlValue::Text(caller_node.to_string()),
                    pending
                        .repo_identity
                        .clone()
                        .map(SqlValue::Text)
                        .unwrap_or(SqlValue::Null),
                    SqlValue::Integer(pending.revision),
                    SqlValue::Text(pending.digest.clone()),
                    SqlValue::Text(pending.source.clone()),
                    SqlValue::Text(now.clone()),
                    SqlValue::Text(now.clone()),
                ],
            )?;
            now.clone()
        };

        if pending.session_id != *receipt_key {
            tx.execute(
                "DELETE FROM fleet_policy_sessions WHERE session_id=? AND consumer=? AND owner_node=? \
                 AND IFNULL(repo_identity, '') = IFNULL(?, '')",
                &[
                    SqlValue::Text(pending.session_id.clone()),
                    SqlValue::Text(pending.consumer.clone()),
                    SqlValue::Text(caller_node.to_string()),
                    pending
                        .repo_identity
                        .clone()
                        .map(SqlValue::Text)
                        .unwrap_or(SqlValue::Null),
                ],
            )?;
        }

        // Read back refresh_state (important on idempotent ack where refresh_state is preserved).
        let rs_rows = tx.query(
            "SELECT refresh_state FROM fleet_policy_sessions WHERE session_id=?",
            &[SqlValue::Text(receipt_key.clone())],
        )?;
        let refresh_state = rs_rows
            .first()
            .and_then(|r| sql_text(&r[0]))
            .unwrap_or_else(|| "none".to_string());

        return Ok(Outcome::Json(
            200,
            ack_payload(
                &current,
                &session_id,
                &pending.consumer,
                pending.repo_identity.as_deref(),
                Some(pending.revision),
                Some(&pending.digest),
                None,
                &refresh_state,
                Some(&loaded_at),
                true,
                Some(stored_hash),
            ),
        ));
    }

    // Non-prepared (`resolve`) acknowledgement: record_session_policy
    let key = &pending.pending_key;
    let existing_sess = tx.query(
        "SELECT owner_node, consumer, repo_identity FROM fleet_policy_sessions WHERE session_id=?",
        &[SqlValue::Text(key.clone())],
    )?;
    if let Some(ex) = existing_sess.first() {
        let ex_owner = sql_text(&ex[0]).unwrap_or_default();
        if ex_owner != caller_node {
            return Err(ApiErr::forbidden(format!(
                "fleet policy session {} is owned by another node; refusing the write",
                policy_doc::py_repr(key)
            ))
            .into());
        }
        let ex_cons = sql_text(&ex[1]).unwrap_or_default();
        let ex_repo = sql_text(&ex[2]);
        if ex_cons != consumer || ex_repo.as_deref().unwrap_or("") != repo.as_deref().unwrap_or("")
        {
            return Err(ApiErr::invalid(
                "fleet policy session is already owned by a different consumer or repository",
            )
            .into());
        }
    }
    tx.execute(
        "INSERT INTO fleet_policy_sessions (session_id, consumer, owner_node, repo_identity, revision, digest, \
         source, loaded_at, refresh_state, refresh_requested_at, refresh_updated_at, refresh_detail, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, 'ack', ?, 'none', NULL, NULL, NULL, ?) \
         ON CONFLICT(session_id) DO UPDATE SET consumer=excluded.consumer, repo_identity=excluded.repo_identity, \
         revision=excluded.revision, digest=excluded.digest, source=excluded.source, \
         loaded_at=excluded.loaded_at, refresh_state='none', refresh_requested_at=NULL, \
         refresh_updated_at=NULL, refresh_detail=NULL, updated_at=excluded.updated_at",
        &[
            SqlValue::Text(key.clone()),
            SqlValue::Text(consumer.clone()),
            SqlValue::Text(caller_node.to_string()),
            repo.clone().map(SqlValue::Text).unwrap_or(SqlValue::Null),
            SqlValue::Integer(version),
            SqlValue::Text(digest.clone()),
            SqlValue::Text(now.clone()),
            SqlValue::Text(now.clone()),
        ],
    )?;

    Ok(Outcome::Json(
        200,
        ack_payload(
            &current,
            &session_id,
            &consumer,
            repo.as_deref(),
            Some(version),
            Some(&digest),
            None,
            "none",
            Some(&now),
            true,
            None,
        ),
    ))
}

/// `POST /policy` action `refresh`
pub fn handle_refresh(
    tx: &dyn WriteTx,
    payload: &[(String, PyValue)],
    caller_node: Option<&str>,
    is_admin: bool,
    clock: Option<&str>,
) -> RTResult<Outcome> {
    let consumer = text_field(get_field(payload, "consumer"), "consumer", true)?.unwrap();
    let session_id = text_field(get_field(payload, "session_id"), "session_id", true)?.unwrap();
    let repo = repo_identity_field(truthy_alias(payload, "repo_identity", "repo"))?;
    let loaded = find_loaded_session_tx(
        tx,
        &session_id,
        &consumer,
        repo.as_deref(),
        if is_admin { None } else { caller_node },
    )?;
    let Some(loaded) = loaded else {
        return Err(ApiErr::invalid("no loaded policy receipt matches this session").into());
    };
    if !is_admin && Some(loaded.owner_node.as_str()) != caller_node {
        return Err(ApiErr::forbidden("fleet policy session is owned by another node").into());
    }
    let actor = if is_admin {
        "admin"
    } else {
        caller_node.unwrap_or("node")
    };
    if policy_doc::char_len(actor) > MAX_ACTOR {
        return Err(ApiErr::invalid(format!(
            "fleet policy field 'actor' must be at most {MAX_ACTOR} characters"
        ))
        .into());
    }
    let now = wire::iso_us(wire::epoch_us(clock));
    tx.execute(
        "UPDATE fleet_policy_sessions SET refresh_state='requested', refresh_requested_at=?, \
         refresh_updated_at=NULL, refresh_detail=NULL, updated_at=? WHERE session_id=?",
        &[
            SqlValue::Text(now.clone()),
            SqlValue::Text(now),
            SqlValue::Text(loaded.session_id.clone()),
        ],
    )?;
    let current = fetch_current_tx(tx)?;
    let mut base = match ack_payload(
        &current,
        &session_id,
        &loaded.consumer,
        loaded.repo_identity.as_deref(),
        loaded.revision,
        loaded.digest.as_deref(),
        None,
        "requested",
        loaded.loaded_at.as_deref(),
        false,
        loaded.context_hash.as_deref(),
    ) {
        PyValue::Object(fields) => fields,
        _ => unreachable!(),
    };
    base.push(("refresh_state".to_string(), PyValue::s("requested")));
    Ok(Outcome::Json(200, PyValue::Object(base)))
}
