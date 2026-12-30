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

const MAX_RESOLUTIONS: usize = 256;
const MAX_BRANCH_LOOKUPS: usize = 64;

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
    let lmeta = fs::symlink_metadata(&path)?;
    if !lmeta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(&path)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.nlink() != 1 || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "hardlink or metadata mismatch",
            ));
        }
    }
    if fmeta.len() as usize > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "artifact exceeds max bytes",
        ));
    }
    use std::io::Read;
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "artifact exceeds max bytes",
        ));
    }
    Ok(buf)
}

fn read_local_json(root: &Path, rel: &str) -> Option<Map<String, Value>> {
    let bytes = read_bounded_no_symlink(root, rel, MAX_ARTIFACT_BYTES).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    val.as_object().cloned()
}

fn days_from_civil(y: i64, m: i64, d: i64) -> Option<i64> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let max_d = match m {
        2 => {
            let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
            if leap { 29 } else { 28 }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if d > max_d {
        return None;
    }
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn parse_iso_instant_nanos(stamp: &str) -> Option<i128> {
    let s = stamp.trim();
    if s.len() < 20 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let days = days_from_civil(year, month, day)?;
    let rest = &s[11..];
    if rest.len() < 9 || rest.as_bytes()[2] != b':' || rest.as_bytes()[5] != b':' {
        return None;
    }
    let hour: i64 = rest[0..2].parse().ok()?;
    let minute: i64 = rest[3..5].parse().ok()?;
    let second: i64 = rest[6..8].parse().ok()?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=60).contains(&second) {
        return None;
    }
    let mut tail = &rest[8..];
    let mut nanos: i128 = 0;
    if let Some(after_dot) = tail.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 {
            return None;
        }
        let frac = &after_dot[..digits_len];
        let mut padded = String::with_capacity(9);
        for ch in frac.chars().take(9) {
            padded.push(ch);
        }
        while padded.len() < 9 {
            padded.push('0');
        }
        nanos = padded.parse::<i128>().ok()?;
        tail = &after_dot[digits_len..];
    }
    let offset_secs: i64 = if tail == "Z" || tail == "z" {
        0
    } else if tail.starts_with('+') || tail.starts_with('-') {
        let sign = if tail.starts_with('-') { -1 } else { 1 };
        let off = &tail[1..];
        let (oh_s, om_s) = if off.len() == 5 && off.as_bytes()[2] == b':' {
            (&off[0..2], &off[3..5])
        } else if off.len() == 4 {
            (&off[0..2], &off[2..4])
        } else {
            return None;
        };
        let oh: i64 = oh_s.parse().ok()?;
        let om: i64 = om_s.parse().ok()?;
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs;
    Some((secs as i128) * 1_000_000_000 + nanos)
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
    if parse_iso_instant_nanos(stamp).is_none() {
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
        let ca = a
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_iso_instant_nanos)
            .unwrap_or(i128::MIN);
        let cb = b
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_iso_instant_nanos)
            .unwrap_or(i128::MIN);
        let da = a.get("decision_id").and_then(Value::as_str).unwrap_or("");
        let db = b.get("decision_id").and_then(Value::as_str).unwrap_or("");
        ca.cmp(&cb).then_with(|| da.cmp(db))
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
    let Some(point) = lineage.get("branch_point_event_id").and_then(Value::as_str) else {
        return (None, false);
    };
    let Some(prefix) = lineage.get("shared_prefix").and_then(Value::as_object) else {
        return (None, false);
    };
    if !safe_local_id(parent) || !safe_local_id(point) || parent == run_id || parent.contains('/') {
        return (None, false);
    }
    let parse_journal = |rel: &str, expected_run: &str| -> Option<Vec<Map<String, Value>>> {
        let bytes = read_bounded_no_symlink(target, rel, MAX_ARTIFACT_BYTES).ok()?;
        let text = std::str::from_utf8(&bytes).ok()?;
        if !text.is_empty() && !text.ends_with('\n') {
            return None;
        }
        let mut events = Vec::new();
        let mut last_sequence: i64 = 0;
        let mut last_digest: Option<String> = None;
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let obj = serde_json::from_str::<Value>(line)
                .ok()?
                .as_object()?
                .clone();
            let seq = obj.get("sequence").and_then(Value::as_i64)?;
            if seq != last_sequence + 1 {
                return None;
            }
            let ev_run = obj.get("run_id").and_then(Value::as_str)?;
            if ev_run != expected_run {
                return None;
            }
            let prev = obj.get("previous_digest");
            if seq == 1 {
                if !matches!(prev, Some(Value::Null) | None) {
                    return None;
                }
            } else if prev.and_then(Value::as_str) != last_digest.as_deref() {
                return None;
            }
            let ev_digest = obj.get("event_digest").and_then(Value::as_str)?;
            let mut subset = obj.clone();
            subset.remove("event_digest");
            subset.remove("event_id");
            let canonical = pyjson::dumps_utf8(&Value::Object(subset), Style::Compact);
            let recomputed = content_digest(Some(canonical.as_bytes()));
            if recomputed != ev_digest {
                return None;
            }
            let ev_id = obj.get("event_id").and_then(Value::as_str)?;
            if ev_digest.len() < 12 || ev_id != format!("{ev_run}-{seq:06}-{}", &ev_digest[..12]) {
                return None;
            }
            let idem = obj.get("idempotency_key").and_then(Value::as_str)?;
            if !seen_keys.insert(idem.to_string()) {
                return None;
            }
            last_sequence = seq;
            last_digest = Some(ev_digest.to_string());
            events.push(obj);
        }
        Some(events)
    };
    let child_j = format!(".brigade/runs/{run_id}/events/lifecycle.jsonl");
    let parent_j = format!(".brigade/runs/{parent}/events/lifecycle.jsonl");
    let (Some(child_events), Some(parent_events)) = (
        parse_journal(&child_j, run_id),
        parse_journal(&parent_j, parent),
    ) else {
        return (None, false);
    };
    if child_events.is_empty() {
        return (None, false);
    }
    let expected_key = format!("runs-child:{parent}:{point}");
    let created_ok = child_events.iter().any(|e| {
        e.get("event_type").and_then(Value::as_str) == Some("run.created")
            && e.get("run_id").and_then(Value::as_str) == Some(run_id)
            && e.get("idempotency_key").and_then(Value::as_str) == Some(expected_key.as_str())
    });
    if !created_ok {
        return (None, false);
    }
    let Some(bp_event) = parent_events.iter().find(|e| {
        e.get("event_id").and_then(Value::as_str) == Some(point)
            && e.get("run_id").and_then(Value::as_str) == Some(parent)
    }) else {
        return (None, false);
    };
    let prefix_ok = prefix.len() == 3
        && prefix.get("event_sequence") == bp_event.get("sequence")
        && prefix.get("event_digest") == bp_event.get("event_digest")
        && prefix.get("previous_digest") == bp_event.get("previous_digest");
    if !prefix_ok {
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
    let mut resolutions: usize = 0;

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
            if resolutions >= MAX_RESOLUTIONS {
                missing = true;
                break;
            }
            resolutions += 1;
            if let Some(parent_receipt) = resolve_local_receipt(target, k, id) {
                if p.get("link").and_then(Value::as_str) != Some("recorded") {
                    missing = true;
                    continue;
                }
                let Some(expected_digest) = p.get("digest").and_then(Value::as_str) else {
                    missing = true;
                    continue;
                };
                let canonical =
                    pyjson::dumps_utf8(&Value::Object(parent_receipt.clone()), Style::Compact);
                let actual_digest = content_digest(Some(canonical.as_bytes()));
                if expected_digest != actual_digest {
                    missing = true;
                    continue;
                }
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
    let mut lookups: usize = 0;
    for start in run_ids {
        let mut cur = start.clone();
        let mut seen = BTreeSet::new();
        seen.insert(cur.clone());
        let mut reached_root = false;
        for _ in 0..MAX_BRANCH_DEPTH {
            if lookups >= MAX_BRANCH_LOOKUPS {
                complete = false;
                reached_root = true;
                break;
            }
            lookups += 1;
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
            .and_then(parse_iso_instant_nanos)
            .unwrap_or(i128::MAX);
        let later: Vec<(&Map<String, Value>, &'static str)> = history
            .iter()
            .copied()
            .filter(|(row, st)| {
                !matches!(*st, "attributable" | "shared_derivation")
                    && row
                        .get("created_at")
                        .and_then(Value::as_str)
                        .and_then(parse_iso_instant_nanos)
                        .is_some_and(|t| t > first_stamp)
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
                    .and_then(parse_iso_instant_nanos);
                let latest_set: BTreeSet<Option<String>> = history
                    .iter()
                    .filter(|(row, _)| {
                        row.get("created_at")
                            .and_then(Value::as_str)
                            .and_then(parse_iso_instant_nanos)
                            == latest_stamp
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
                let ca = a
                    .get("created_at")
                    .and_then(Value::as_str)
                    .and_then(parse_iso_instant_nanos)
                    .unwrap_or(i128::MIN);
                let cb = b
                    .get("created_at")
                    .and_then(Value::as_str)
                    .and_then(parse_iso_instant_nanos)
                    .unwrap_or(i128::MIN);
                let da = a.get("decision_id").and_then(Value::as_str).unwrap_or("");
                let db = b.get("decision_id").and_then(Value::as_str).unwrap_or("");
                ca.cmp(&cb).then_with(|| da.cmp(db))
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
