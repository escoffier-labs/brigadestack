//! Read-only impact preview for checked, journaled local handoff writes
//! (`src/brigade/memory_rollback_preview.py`).

use crate::care::has_symlink_component;
use crate::care::journal::JOURNAL_REL;
use crate::fsio;
use crate::pyjson::{self, Style};
use crate::vault::kernel::content_digest;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const SCHEMA: &str = "brigade.memory_rollback_preview.v1";
const MAX_DECISIONS: usize = 500;
const MAX_PATHS_PER_DECISION: usize = 64;
const MAX_BRANCH_DEPTH: usize = 16;
const MAX_ARTIFACT_BYTES: usize = 1024 * 1024;

static DECISION_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{8}T[0-9]{6}Z-[a-z]+-[0-9a-f]{8}$").expect("static regex"));
static SHA256_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").expect("static regex"));
static SAFE_LOCAL_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$").expect("static regex"));

const ARTIFACT_KINDS: &[&str] = &[
    "plan",
    "run",
    "worker-result",
    "synthesis",
    "verify",
    "outcome",
    "handoff",
];

#[derive(Debug, Clone)]
pub struct RollbackPreviewResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn safe_local_id(id: &str) -> bool {
    SAFE_LOCAL_ID_RE.is_match(id)
}

fn parse_local_subject(subject: &str) -> Result<(String, String), String> {
    let Some((kind, artifact_id)) = subject.split_once(':') else {
        return Err("subject must use a known artifact kind and safe id".to_string());
    };
    if !ARTIFACT_KINDS.contains(&kind)
        || !safe_local_id(artifact_id)
        || (kind != "worker-result" && artifact_id.contains(':'))
    {
        return Err("subject must use a known artifact kind and safe id".to_string());
    }
    Ok((kind.to_string(), artifact_id.to_string()))
}

fn read_bounded_no_symlink(
    root: &Path,
    rel: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, std::io::Error> {
    if has_symlink_component(root, rel) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "symlink component",
        ));
    }
    let path = root.join(rel);
    let meta = fs::symlink_metadata(&path)?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() as usize > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "artifact exceeds max bytes",
        ));
    }
    fs::read(&path)
}

fn read_local_json(root: &Path, rel: &str) -> Option<Map<String, Value>> {
    let bytes = read_bounded_no_symlink(root, rel, MAX_ARTIFACT_BYTES).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    val.as_object().cloned()
}

fn has_tz_offset(stamp: &str) -> bool {
    if stamp.ends_with('Z') || stamp.ends_with('z') {
        return true;
    }
    if let Some(t_idx) = stamp.find(['T', 't', ' ']) {
        let time_part = &stamp[t_idx + 1..];
        return time_part.contains('+') || time_part.contains('-');
    }
    false
}

fn is_canonical_rel(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 4096
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || path.contains('\\')
        || path.contains('\0')
    {
        return false;
    }
    !path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn validate_row(row: &Map<String, Value>, name: &str) -> Result<(), ()> {
    if row.get("decision_id").and_then(Value::as_str) != Some(name) {
        return Err(());
    }
    let stamp = row.get("created_at").and_then(Value::as_str).ok_or(())?;
    if !has_tz_offset(stamp) {
        return Err(());
    }
    let paths = row.get("paths").and_then(Value::as_array).ok_or(())?;
    if paths.is_empty() || paths.len() > MAX_PATHS_PER_DECISION {
        return Err(());
    }
    let after = row
        .get("after_sha256")
        .and_then(Value::as_object)
        .ok_or(())?;
    let absent = row
        .get("before_absent")
        .and_then(Value::as_array)
        .ok_or(())?;
    if absent.len() != paths.len() || !absent.iter().all(Value::is_boolean) {
        return Err(());
    }
    let mut seen = BTreeSet::new();
    for p_val in paths {
        let p = p_val.as_str().ok_or(())?;
        if !is_canonical_rel(p) || !seen.insert(p) {
            return Err(());
        }
        let digest = after.get(p).ok_or(())?;
        match digest {
            Value::Null => {}
            Value::String(s) if SHA256_RE.is_match(s) => {}
            _ => return Err(()),
        }
    }
    Ok(())
}

fn load_records(target: &Path, gaps: &mut BTreeSet<String>) -> Vec<Map<String, Value>> {
    let root = target.join(JOURNAL_REL);
    if !root.exists() {
        gaps.insert("journal_missing".to_string());
        return Vec::new();
    }
    if has_symlink_component(target, JOURNAL_REL) {
        gaps.insert("journal_unreadable".to_string());
        return Vec::new();
    }
    let rd = match fs::read_dir(&root) {
        Ok(rd) => rd,
        Err(_) => {
            gaps.insert("journal_unreadable".to_string());
            return Vec::new();
        }
    };
    let mut names = Vec::new();
    for entry in rd {
        let Ok(e) = entry else {
            gaps.insert("journal_unreadable".to_string());
            return Vec::new();
        };
        if let Ok(name) = e.file_name().into_string() {
            names.push(name);
            if names.len() > MAX_DECISIONS {
                gaps.insert("journal_truncated".to_string());
                return Vec::new();
            }
        }
    }

    let mut records = Vec::new();
    for name in names {
        if !DECISION_ID_RE.is_match(&name) {
            continue;
        }
        let rel = format!("{JOURNAL_REL}/{name}/decision.json");
        let Some(row) = read_local_json(target, &rel) else {
            gaps.insert("journal_record_unavailable".to_string());
            continue;
        };
        let status = row.get("status").and_then(Value::as_str).unwrap_or("");
        if status != "committed" {
            if matches!(status, "pending" | "prepared") {
                gaps.insert("journal_write_in_progress".to_string());
            } else if status != "abandoned" {
                gaps.insert("legacy_journal_record".to_string());
            }
            continue;
        }
        if validate_row(&row, &name).is_ok() {
            records.push(row);
        } else {
            gaps.insert("journal_record_unavailable".to_string());
        }
    }
    if records.is_empty() {
        gaps.insert("no_committed_decisions".to_string());
    }
    records.sort_by(|a, b| {
        let ca = a.get("created_at").and_then(Value::as_str).unwrap_or("");
        let cb = b.get("created_at").and_then(Value::as_str).unwrap_or("");
        let da = a.get("decision_id").and_then(Value::as_str).unwrap_or("");
        let db = b.get("decision_id").and_then(Value::as_str).unwrap_or("");
        ca.cmp(cb).then_with(|| da.cmp(db))
    });
    records
}

fn checked_handoff_shape(receipt: Option<&Value>) -> Option<&Map<String, Value>> {
    let obj = receipt?.as_object()?;
    let subject = obj.get("subject")?.as_object()?;
    if subject.get("kind").and_then(Value::as_str) != Some("handoff") {
        return None;
    }
    let subj_id = subject.get("id").and_then(Value::as_str)?;
    if !safe_local_id(subj_id) {
        return None;
    }
    if obj.contains_key("parent_manifest") {
        return None;
    }
    let parents = obj.get("parents")?.as_array()?;
    if parents.len() != 1 {
        return None;
    }
    let parent = parents[0].as_object()?;
    if parent.get("relation").and_then(Value::as_str) != Some("handed_off_from") {
        return None;
    }
    if parent.get("kind").and_then(Value::as_str) == Some("handoff") {
        return None;
    }
    if parent.get("link").and_then(Value::as_str) != Some("recorded") {
        return None;
    }
    let digest = parent.get("digest").and_then(Value::as_str)?;
    if !SHA256_RE.is_match(digest) {
        return None;
    }
    Some(obj)
}

fn resolve_local_receipt(
    target: &Path,
    kind: &str,
    artifact_id: &str,
) -> Option<Map<String, Value>> {
    let rel = match kind {
        "run" => format!(".brigade/runs/{artifact_id}/run.json"),
        "plan" => format!(".brigade/runs/{artifact_id}/plan.json"),
        "synthesis" => format!(".brigade/runs/{artifact_id}/synthesis.json"),
        "verify" => format!(".brigade/work/verify-runs/{artifact_id}/receipt.json"),
        _ => return None,
    };
    let doc = read_local_json(target, &rel)?;
    doc.get("causal_receipt")
        .and_then(Value::as_object)
        .cloned()
}

fn branch_parent(target: &Path, run_id: &str) -> (Option<String>, bool) {
    let rel = format!(".brigade/runs/{run_id}/run.json");
    let Some(meta) = read_local_json(target, &rel) else {
        return (None, false);
    };
    let Some(lineage) = meta.get("lineage").and_then(Value::as_object) else {
        return (None, meta.get("lineage").is_none());
    };
    if lineage.get("kind").and_then(Value::as_str) != Some("child") {
        return (None, false);
    }
    let Some(parent) = lineage.get("parent_run_id").and_then(Value::as_str) else {
        return (None, false);
    };
    if !safe_local_id(parent) || parent == run_id || parent.contains('/') {
        return (None, false);
    }
    (Some(parent.to_string()), true)
}

fn walk_ancestors(
    target: &Path,
    receipt: &Map<String, Value>,
) -> (BTreeSet<(String, String)>, bool) {
    let mut available = BTreeSet::new();
    let mut missing = false;
    let mut stack: Vec<Map<String, Value>> = vec![receipt.clone()];
    let mut visited: BTreeSet<(String, String)> = BTreeSet::new();

    if let Some(subj) = receipt.get("subject").and_then(Value::as_object) {
        if let (Some(k), Some(id)) = (
            subj.get("kind").and_then(Value::as_str),
            subj.get("id").and_then(Value::as_str),
        ) {
            available.insert((k.to_string(), id.to_string()));
        }
    }

    while let Some(cur) = stack.pop() {
        let Some(parents) = cur.get("parents").and_then(Value::as_array) else {
            continue;
        };
        for p_val in parents {
            let Some(p) = p_val.as_object() else {
                missing = true;
                continue;
            };
            let (Some(k), Some(id)) = (
                p.get("kind").and_then(Value::as_str),
                p.get("id").and_then(Value::as_str),
            ) else {
                missing = true;
                continue;
            };
            let key = (k.to_string(), id.to_string());
            if !visited.insert(key.clone()) {
                continue;
            }
            if let Some(parent_receipt) = resolve_local_receipt(target, k, id) {
                available.insert(key);
                stack.push(parent_receipt);
            } else {
                missing = true;
            }
        }
    }

    (available, missing)
}

fn collect_branches(
    target: &Path,
    run_ids: &BTreeSet<String>,
    gaps: &mut BTreeSet<String>,
) -> (BTreeSet<String>, bool) {
    let mut parents = BTreeSet::new();
    let mut complete = true;
    for start in run_ids {
        let mut cur = start.clone();
        let mut seen = BTreeSet::new();
        seen.insert(cur.clone());
        let mut reached_root = false;
        for _ in 0..MAX_BRANCH_DEPTH {
            let (parent, checked) = branch_parent(target, &cur);
            if !checked {
                complete = false;
                reached_root = true;
                break;
            }
            match parent {
                None => {
                    reached_root = true;
                    break;
                }
                Some(p) => {
                    if !seen.insert(p.clone()) {
                        complete = false;
                        reached_root = true;
                        break;
                    }
                    parents.insert(p.clone());
                    cur = p;
                }
            }
        }
        if !reached_root {
            gaps.insert("lineage_truncated".to_string());
            complete = false;
        }
    }
    (parents, complete)
}

fn classify_decisions(
    target: &Path,
    records: Vec<Map<String, Value>>,
    subject: &(String, String),
    gaps: &mut BTreeSet<String>,
) -> Vec<(Map<String, Value>, &'static str)> {
    let mut query_runs = BTreeSet::new();
    if subject.0 == "run" {
        query_runs.insert(subject.1.clone());
    }
    let (query_parents, query_complete) = collect_branches(target, &query_runs, gaps);
    if !query_complete
        || (query_parents.is_empty()
            && resolve_local_receipt(target, &subject.0, &subject.1).is_none()
            && subject.0 != "handoff")
    {
        gaps.insert("subject_lineage_unavailable".to_string());
    }

    let mut out = Vec::with_capacity(records.len());
    for row in records {
        let status = if row.get("kind").and_then(Value::as_str) != Some("inbox")
            || row.get("decision").and_then(Value::as_str) != Some("content-policy")
        {
            "outside_coverage"
        } else if let Some(receipt) = checked_handoff_shape(row.get("handoff_receipt")) {
            let (available, missing_ancestor) = walk_ancestors(target, receipt);
            if missing_ancestor {
                gaps.insert("ancestor_unavailable".to_string());
            }
            if available.contains(subject) {
                "attributable"
            } else {
                let run_ids: BTreeSet<String> = available
                    .iter()
                    .filter(|(k, _)| k == "run")
                    .map(|(_, id)| id.clone())
                    .collect();
                let (parent_ids, branches_complete) = if !query_runs.is_empty() {
                    collect_branches(target, &run_ids, gaps)
                } else {
                    (BTreeSet::new(), true)
                };
                let query_all: BTreeSet<&String> =
                    query_runs.iter().chain(query_parents.iter()).collect();
                let shared = run_ids
                    .iter()
                    .chain(parent_ids.iter())
                    .any(|id| query_all.contains(id));
                if shared {
                    "shared_derivation"
                } else if !branches_complete || !query_complete || missing_ancestor {
                    gaps.insert("ancestor_unavailable".to_string());
                    "unknown"
                } else {
                    "unrelated"
                }
            }
        } else {
            gaps.insert("unbound_or_legacy_decisions".to_string());
            "unknown"
        };
        out.push((row, status));
    }
    out
}

fn build_revision(
    target: &Path,
    gaps: &mut BTreeSet<String>,
    path: &str,
    row: &Map<String, Value>,
    status: &str,
) -> Value {
    let paths = row.get("paths").and_then(Value::as_array);
    let idx = paths
        .and_then(|arr| arr.iter().position(|v| v.as_str() == Some(path)))
        .unwrap_or(0);
    let before_absent = row
        .get("before_absent")
        .and_then(Value::as_array)
        .and_then(|arr| arr.get(idx))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let decision_id = row.get("decision_id").and_then(Value::as_str).unwrap_or("");
    let created_at = row.get("created_at").and_then(Value::as_str).unwrap_or("");
    let after_sha256 = row
        .get("after_sha256")
        .and_then(Value::as_object)
        .and_then(|m| m.get(path))
        .cloned()
        .unwrap_or(Value::Null);

    let mut rev = Map::new();
    rev.insert("decision_id".to_string(), json!(decision_id));
    rev.insert("created_at".to_string(), json!(created_at));
    rev.insert("attribution".to_string(), json!(status));
    if before_absent {
        rev.insert("before_sha256".to_string(), Value::Null);
    } else {
        let rel = format!("{JOURNAL_REL}/{decision_id}/before/{idx}.bin");
        match read_bounded_no_symlink(target, &rel, MAX_ARTIFACT_BYTES) {
            Ok(bytes) => {
                rev.insert(
                    "before_sha256".to_string(),
                    json!(content_digest(Some(&bytes))),
                );
            }
            Err(_) => {
                rev.insert("before_unknown".to_string(), json!(true));
                gaps.insert("before_image_unavailable".to_string());
            }
        }
    }
    rev.insert("after_sha256".to_string(), after_sha256);
    Value::Object(rev)
}

fn build_paths(
    target: &Path,
    records: &[(Map<String, Value>, &'static str)],
    gaps: &mut BTreeSet<String>,
) -> Vec<Value> {
    let mut matched_paths: BTreeSet<String> = BTreeSet::new();
    for (row, status) in records {
        if matches!(*status, "attributable" | "shared_derivation") {
            if let Some(paths) = row.get("paths").and_then(Value::as_array) {
                for p in paths {
                    if let Some(s) = p.as_str() {
                        matched_paths.insert(s.to_string());
                    }
                }
            }
        }
    }

    type PathTimeline<'a> = BTreeMap<String, Vec<(&'a Map<String, Value>, &'static str)>>;
    let mut timeline: PathTimeline<'_> = BTreeMap::new();
    for (row, status) in records {
        if let Some(paths) = row.get("paths").and_then(Value::as_array) {
            for p in paths {
                if let Some(s) = p.as_str() {
                    if matched_paths.contains(s) {
                        timeline
                            .entry(s.to_string())
                            .or_default()
                            .push((row, *status));
                    }
                }
            }
        }
    }

    let mut reports: Vec<(String, Value)> = Vec::new();
    for (path, history) in timeline {
        let writes: Vec<(&Map<String, Value>, &'static str)> = history
            .iter()
            .copied()
            .filter(|(_, st)| matches!(*st, "attributable" | "shared_derivation"))
            .collect();
        let first_stamp = writes
            .first()
            .and_then(|(row, _)| row.get("created_at").and_then(Value::as_str))
            .unwrap_or("");
        let later: Vec<(&Map<String, Value>, &'static str)> = history
            .iter()
            .copied()
            .filter(|(row, st)| {
                !matches!(*st, "attributable" | "shared_derivation")
                    && row.get("created_at").and_then(Value::as_str).unwrap_or("") > first_stamp
            })
            .collect();

        let path_id = content_digest(Some(path.as_bytes()));
        let writes_json: Vec<Value> = writes
            .iter()
            .map(|(row, st)| build_revision(target, gaps, &path, row, st))
            .collect();
        let later_json: Vec<Value> = later
            .iter()
            .map(|(row, st)| build_revision(target, gaps, &path, row, st))
            .collect();

        let mut report = Map::new();
        report.insert("path_id".to_string(), json!(path_id));
        report.insert("writes".to_string(), Value::Array(writes_json));
        report.insert("later_writes".to_string(), Value::Array(later_json));

        let live_res = read_bounded_no_symlink(target, &path, MAX_ARTIFACT_BYTES);
        match live_res {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                report.insert("live".to_string(), json!("unknown"));
                gaps.insert("live_revision_unavailable".to_string());
                reports.push((path_id, Value::Object(report)));
                continue;
            }
            other => {
                let live_sha = match other {
                    Ok(bytes) => Some(content_digest(Some(&bytes))),
                    Err(_) => None,
                };
                let latest_stamp = history
                    .last()
                    .and_then(|(row, _)| row.get("created_at").and_then(Value::as_str))
                    .unwrap_or("");
                let latest_set: BTreeSet<Option<String>> = history
                    .iter()
                    .filter(|(row, _)| {
                        row.get("created_at").and_then(Value::as_str).unwrap_or("") == latest_stamp
                    })
                    .map(|(row, _)| {
                        row.get("after_sha256")
                            .and_then(Value::as_object)
                            .and_then(|m| m.get(&path))
                            .and_then(Value::as_str)
                            .map(ToString::to_string)
                    })
                    .collect();
                let live_label = if latest_set.len() != 1 {
                    gaps.insert("journal_order_unknown".to_string());
                    "unknown"
                } else if latest_set.contains(&live_sha) {
                    "matches_journal"
                } else {
                    "drift"
                };
                report.insert(
                    "live_sha256".to_string(),
                    live_sha.map(Value::String).unwrap_or(Value::Null),
                );
                report.insert("live".to_string(), json!(live_label));
                reports.push((path_id, Value::Object(report)));
            }
        }
    }

    reports.sort_by(|a, b| a.0.cmp(&b.0));
    reports.into_iter().map(|(_, v)| v).collect()
}

pub fn preview(target: &Path, subject: &str) -> Result<Value, String> {
    let identity = parse_local_subject(subject)?;
    let expanded = fsio::expand_user(target);
    let abs_target = if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(expanded)
    };
    let mut gaps: BTreeSet<String> = BTreeSet::new();
    gaps.insert("limited_producer_coverage".to_string());
    let records = load_records(&abs_target, &mut gaps);
    let classified = classify_decisions(&abs_target, records, &identity, &mut gaps);
    let paths = build_paths(&abs_target, &classified, &mut gaps);
    let unknown_decisions = classified
        .iter()
        .filter(|(_, status)| *status == "unknown")
        .count();

    Ok(json!({
        "schema": SCHEMA,
        "schema_version": 1,
        "subject_kind": identity.0,
        "subject_id_sha256": content_digest(Some(identity.1.as_bytes())),
        "paths": paths,
        "coverage": {
            "status": "partial",
            "gaps": gaps.into_iter().collect::<Vec<_>>(),
            "unknown_decisions": unknown_decisions,
        },
    }))
}

pub fn rollback_preview_command(
    target: &Path,
    subject: &str,
    json_output: bool,
) -> RollbackPreviewResult {
    let result = match preview(target, subject) {
        Ok(r) => r,
        Err(_) => {
            return RollbackPreviewResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: "error: subject must use a known artifact kind and safe id\n".to_string(),
            };
        }
    };
    if json_output {
        return RollbackPreviewResult {
            exit_code: 0,
            stdout: format!("{}\n", pyjson::dumps(&result, Style::Compact)),
            stderr: String::new(),
        };
    }

    let kind = result
        .get("subject_kind")
        .and_then(Value::as_str)
        .unwrap_or("");
    let gaps: Vec<&str> = result
        .get("coverage")
        .and_then(|c| c.get("gaps"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let unknown = result
        .get("coverage")
        .and_then(|c| c.get("unknown_decisions"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut out = String::new();
    out.push_str(&format!("Rollback preview for {kind} receipt\n"));
    out.push_str(&format!("Coverage: partial ({})\n", gaps.join(", ")));
    out.push_str(&format!("Decisions with unknown attribution: {unknown}\n"));
    if let Some(paths) = result.get("paths").and_then(Value::as_array) {
        for path in paths {
            let path_id = path.get("path_id").and_then(Value::as_str).unwrap_or("");
            let live = path.get("live").and_then(Value::as_str).unwrap_or("");
            out.push_str(&format!("Path SHA256 {path_id} (live: {live})\n"));
            let mut writes: Vec<&Value> = Vec::new();
            if let Some(w) = path.get("writes").and_then(Value::as_array) {
                writes.extend(w.iter());
            }
            if let Some(lw) = path.get("later_writes").and_then(Value::as_array) {
                writes.extend(lw.iter());
            }
            writes.sort_by(|a, b| {
                let ca = a.get("created_at").and_then(Value::as_str).unwrap_or("");
                let cb = b.get("created_at").and_then(Value::as_str).unwrap_or("");
                let da = a.get("decision_id").and_then(Value::as_str).unwrap_or("");
                let db = b.get("decision_id").and_then(Value::as_str).unwrap_or("");
                ca.cmp(cb).then_with(|| da.cmp(db))
            });
            for w in writes {
                let did = w.get("decision_id").and_then(Value::as_str).unwrap_or("");
                let attr = w.get("attribution").and_then(Value::as_str).unwrap_or("");
                let before = if let Some(b) = w.get("before_sha256").and_then(Value::as_str) {
                    b
                } else if w.get("before_unknown").and_then(Value::as_bool) == Some(true) {
                    "unknown"
                } else {
                    "absent"
                };
                let after = w
                    .get("after_sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("absent");
                out.push_str(&format!("  {did} {attr}: {before} -> {after}\n"));
            }
        }
    }
    RollbackPreviewResult {
        exit_code: 0,
        stdout: out,
        stderr: String::new(),
    }
}
