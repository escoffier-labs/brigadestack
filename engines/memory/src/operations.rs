//! Read-only memory operations: `memory topology` and `memory inventory`
//! (`memory_operations.py`).

use crate::cards::discover;
use crate::config::{CHECKS, DEFAULT_OUTPUT_PATH, MemoryCareConfig, config_or_default};
use crate::frontmatter::Frontmatter;
use crate::handoff::{SOURCES_REL, WRITER_INBOXES, ingest_runs_root, pending_handoff_paths};
use crate::pytext::{Lit, Value as FmValue, py_lower};
use crate::{Error, Result, fsio, pytime};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

pub const SCHEMA_NAME: &str = "memory-topology";
pub const SCHEMA_VERSION: u32 = 1;

pub const INVENTORY_SCHEMA_NAME: &str = "memory-inventory";
pub const INVENTORY_SCHEMA_VERSION: u32 = 1;
pub const INVENTORY_DEFAULT_LIMIT: usize = 100;
pub const INVENTORY_MAX_LIMIT: usize = 500;
pub const FRONTMATTER_READ_MAX_BYTES: usize = 64 * 1024;
pub const INVENTORY_FIELD_MAX_CHARS: usize = 256;

pub const HANDOFF_BACKLOG_STALE_SECONDS: i64 = 3 * 24 * 60 * 60;

pub const STORE_TYPES: &[&str] = &["card", "rule", "tools", "user", "learning"];
pub const FRESHNESS_VALUES: &[&str] = &[
    "fresh",
    "stale",
    "missing",
    "unassessable",
    "not_applicable",
];
pub const REVIEW_STATES: &[&str] = &["reviewed", "missing"];
pub const EVIDENCE_STATES: &[&str] = &["present", "missing", "unresolved"];
pub const INVENTORY_RECEIPT_STATUSES: &[&str] = &[
    "ok",
    "warn",
    "fail",
    "failed",
    "error",
    "skipped",
    "completed",
    "missing",
];

const CANONICAL_OWNER: &str = "canonical memory system";
const BRIGADE_OWNER: &str = "brigade";
const SCHEDULER_OWNER: &str = "scheduler";
const MANUAL_OWNER: &str = "manual process";
const CYCLE_EXEMPT_EDGE_ID: &str = "edge:cards:care_scan";

const CANONICAL_DESTINATIONS: &[(&str, &str, &str)] = &[
    ("cards", "memory/cards", "Memory cards"),
    ("rules", "rules", "Rules"),
    ("tools", "TOOLS.md", "TOOLS.md"),
    ("user", "USER.md", "USER.md"),
    ("learnings", ".learnings", "Learnings"),
];

struct CareEntrySpec {
    id: &'static str,
    description: &'static str,
    runbook_rel: Option<&'static str>,
    cadence: &'static str,
}

const CARE_ENTRIES: &[CareEntrySpec] = &[
    CareEntrySpec {
        id: "daily-care",
        description: "Brigade daily memory care pass",
        runbook_rel: Some(".brigade/memory-care/runbooks/daily-care-pass.json"),
        cadence: "daily",
    },
    CareEntrySpec {
        id: "ingest-sweep",
        description: "Brigade handoff ingest sweep",
        runbook_rel: Some(".brigade/memory-care/runbooks/ingest-sweep.json"),
        cadence: "every_30m",
    },
    CareEntrySpec {
        id: "weekly-outcome-ratchet",
        description: "Brigade weekly outcome ratchet",
        runbook_rel: Some(".brigade/memory-care/runbooks/weekly-outcome-ratchet.json"),
        cadence: "weekly",
    },
    CareEntrySpec {
        id: "daily-observability",
        description: "Brigade daily observability pass",
        runbook_rel: Some(".brigade/memory-care/runbooks/daily-observability.json"),
        cadence: "daily",
    },
    CareEntrySpec {
        id: "nightly-ops",
        description: "Brigade nightly maintenance runbook",
        runbook_rel: Some(".brigade/runbooks/nightly-maintenance.json"),
        cadence: "nightly",
    },
    CareEntrySpec {
        id: "memory-reflect",
        description: "Brigade policy-gated memory reflection",
        runbook_rel: None,
        cadence: "scheduled",
    },
];

fn cadence_stale_seconds(cadence: &str) -> Option<i64> {
    match cadence {
        "every_30m" => Some(6 * 60 * 60),
        "daily" | "nightly" | "scheduled" => Some(HANDOFF_BACKLOG_STALE_SECONDS),
        "weekly" => Some(8 * 24 * 60 * 60),
        _ => None,
    }
}

fn care_cadence(writer: &str) -> Option<&'static str> {
    match writer {
        "daily-care" => Some("daily"),
        "ingest-sweep" => Some("every_30m"),
        "weekly-outcome-ratchet" => Some("weekly"),
        "daily-observability" => Some("daily"),
        "nightly-ops" => Some("nightly"),
        _ => None,
    }
}

fn store_logical(store_type: &str) -> &'static str {
    match store_type {
        "card" => "cards",
        "rule" => "rules",
        "tools" => "tools",
        "user" => "user",
        "learning" => "learnings",
        _ => "cards",
    }
}

/// Filter options for `memory inventory`.
#[derive(Clone, Debug, Default)]
pub struct InventoryOptions {
    pub offset: i64,
    pub limit: i64,
    pub store_type: Vec<String>,
    pub category: Vec<String>,
    pub tag: Vec<String>,
    pub freshness: Vec<String>,
    pub review_state: Vec<String>,
    pub evidence_state: Vec<String>,
    pub source_harness: Vec<String>,
    pub owning_workflow: Vec<String>,
}

impl InventoryOptions {
    pub fn with_defaults() -> Self {
        Self {
            offset: 0,
            limit: INVENTORY_DEFAULT_LIMIT as i64,
            ..Default::default()
        }
    }
}

/// Normalize case-insensitive enum filters; return `Error::Invalid` on unknown values.
pub fn normalize_inventory_enum_filter(
    values: &[String],
    allowed: &[&str],
    flag: &str,
) -> Result<Vec<String>> {
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for value in values {
        let key = py_lower(value.trim());
        let Some(&canonical) = allowed.iter().find(|&&item| item == key) else {
            return Err(Error::Invalid(format!(
                "{flag} must be one of: {}",
                allowed.join(", ")
            )));
        };
        if !out.iter().any(|s| s == canonical) {
            out.push(canonical.to_string());
        }
    }
    Ok(out)
}

fn normalize_filter_values(values: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for value in values {
        let text = py_lower(value.trim());
        if !text.is_empty() && !out.contains(&text) {
            out.push(text);
        }
    }
    out
}

fn is_path_like(text: &str) -> bool {
    let value = text.trim();
    if value.is_empty() {
        return false;
    }
    if value.starts_with('~') || value.starts_with('/') || value.starts_with('\\') {
        return true;
    }
    if value.contains('\\') {
        return true;
    }
    let bytes = value.as_bytes();
    bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic()
}

pub(crate) fn safe_repo_path(value: &str) -> Option<String> {
    let mut text = value.trim();
    if text.is_empty() {
        return None;
    }
    while let Some(rest) = text.strip_prefix("./") {
        text = rest;
    }
    if text.starts_with('~') || text.starts_with('/') || text.starts_with('\\') {
        return None;
    }
    if text.contains('\\') {
        return None;
    }
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return None;
    }
    let normalized = text.replace('\\', "/");
    let normalized = normalized.trim_matches('/');
    if normalized.is_empty()
        || normalized.starts_with("..")
        || format!("/{normalized}/").contains("/../")
    {
        return None;
    }
    if Path::new(normalized)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    Some(normalized.to_string())
}

fn bound_single_line(value: &str, max_chars: usize, allow_path_like: bool) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    let normalized = value.replace("\r\n", "\n").replace('\r', "\n");
    let first_line = normalized.split('\n').next().unwrap_or("");
    let cleaned: String = first_line
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !allow_path_like && is_path_like(trimmed) {
        return None;
    }
    let bounded: String = trimmed.chars().take(max_chars).collect();
    Some(bounded)
}

fn has_symlinked_ancestor(target: &Path, path: &Path) -> bool {
    if path.strip_prefix(target).is_err() {
        return true;
    }
    let mut cur = path.parent();
    while let Some(ancestor) = cur {
        if ancestor == target {
            return false;
        }
        match std::fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => return true,
            Err(_) => return true,
            Ok(_) => {}
        }
        cur = ancestor.parent();
    }
    false
}

fn canonical_relpath(target: &Path, path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if has_symlinked_ancestor(target, path) {
        return None;
    }
    let rel = path.strip_prefix(target).ok()?;
    let text = rel.to_string_lossy().replace('\\', "/");
    if text.starts_with("../") || text == ".." || format!("/{text}/").contains("/../") {
        return None;
    }
    Some(text)
}

fn safe_file_size(path: &Path) -> Option<u64> {
    std::fs::metadata(path).ok().map(|m| m.len())
}

fn read_frontmatter_only(path: &Path) -> Frontmatter {
    let Ok(file) = File::open(path) else {
        return Frontmatter::default();
    };
    let mut reader = BufReader::new(file.take((FRONTMATTER_READ_MAX_BYTES + 1) as u64));
    let mut buf = Vec::new();
    let mut line = Vec::new();

    let Ok(n) = reader.read_until(b'\n', &mut line) else {
        return Frontmatter::default();
    };
    if n == 0 || line.len() > FRONTMATTER_READ_MAX_BYTES {
        return Frontmatter::default();
    }
    if line != b"---\n" && line != b"---\r\n" {
        return Frontmatter::default();
    }
    buf.extend_from_slice(&line);

    loop {
        line.clear();
        let Ok(n) = reader.read_until(b'\n', &mut line) else {
            return Frontmatter::default();
        };
        if n == 0 {
            return Frontmatter::default();
        }
        if line.len() > FRONTMATTER_READ_MAX_BYTES
            || buf.len().saturating_add(line.len()) > FRONTMATTER_READ_MAX_BYTES
        {
            return Frontmatter::default();
        }
        buf.extend_from_slice(&line);
        if line == b"---\n" || line == b"---\r\n" || line == b"---" {
            break;
        }
    }

    let Ok(raw) = String::from_utf8(buf) else {
        return Frontmatter::default();
    };
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    Frontmatter::parse(&normalized)
}

fn fm_first<'a>(fm: &'a Frontmatter, keys: &[&str]) -> Option<&'a FmValue> {
    for &key in keys {
        if let Some(val) = fm.get(key) {
            match val {
                FmValue::Lit(Lit::None) => continue,
                FmValue::Str(s) if s.is_empty() => continue,
                _ => return Some(val),
            }
        }
    }
    None
}

fn lit_to_string(lit: &Lit) -> Option<String> {
    match lit {
        Lit::Str(s) => Some(s.text.clone()),
        Lit::Bool(b) => Some(if *b { "True" } else { "False" }.to_string()),
        Lit::Int(n) => Some(n.to_string()),
        Lit::Float(f) => Some(f.to_string()),
        Lit::None | Lit::List(_) | Lit::Tuple(_) => None,
    }
}

fn fm_value_to_string(val: &FmValue) -> Option<String> {
    match val {
        FmValue::Str(s) => Some(s.clone()),
        FmValue::Bool(b) => Some(if *b { "True" } else { "False" }.to_string()),
        FmValue::Lit(lit) => lit_to_string(lit),
    }
}

fn split_inline_tag_sequence(value: &str) -> Option<Vec<String>> {
    let text = value.trim();
    if !(text.starts_with('[') && text.ends_with(']') && text.len() >= 2) {
        return None;
    }
    let inner = &text[1..text.len() - 1];
    let mut items = Vec::new();
    for part in inner.split(',') {
        let mut item = part.trim();
        if item.len() >= 2
            && ((item.starts_with('\'') && item.ends_with('\''))
                || (item.starts_with('"') && item.ends_with('"')))
        {
            item = item[1..item.len() - 1].trim();
        }
        items.push(item.to_string());
    }
    Some(items)
}

fn inventory_tags(fm: &Frontmatter) -> Vec<String> {
    let Some(val) = fm_first(fm, &["tags", "tag"]) else {
        return Vec::new();
    };
    let raw_items: Vec<String> = match val {
        FmValue::Lit(Lit::List(items) | Lit::Tuple(items)) => {
            items.iter().filter_map(lit_to_string).collect()
        }
        FmValue::Str(s) => split_inline_tag_sequence(s).unwrap_or_else(|| vec![s.clone()]),
        other => fm_value_to_string(other).into_iter().collect(),
    };
    let mut tags = Vec::new();
    for item in raw_items {
        if let Some(bound) = bound_single_line(&item, INVENTORY_FIELD_MAX_CHARS, false) {
            if !tags.contains(&bound) {
                tags.push(bound);
            }
        }
    }
    tags
}

fn fmt_date_days(days: i64) -> String {
    let (y, m, d) = pytime::civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

fn today_utc_days() -> i64 {
    (pytime::now_seconds() as i64).div_euclid(86_400)
}

fn explicit_date_string(fm: &Frontmatter, keys: &[&str]) -> Option<String> {
    let FmValue::Str(s) = fm_first(fm, keys)? else {
        return None;
    };
    if s.trim().is_empty() {
        return None;
    }
    if let Some(days) = pytime::parse_card_date(s) {
        return Some(fmt_date_days(days));
    }
    bound_single_line(s, INVENTORY_FIELD_MAX_CHARS, false)
}

fn compute_freshness(
    store_type: &str,
    fresh_until_raw: Option<&FmValue>,
    today_days: i64,
) -> &'static str {
    let Some(raw) = fresh_until_raw else {
        return if store_type == "card" {
            "missing"
        } else {
            "not_applicable"
        };
    };
    let FmValue::Str(s) = raw else {
        return "unassessable";
    };
    let Some(parsed) = pytime::parse_card_date(s) else {
        return "unassessable";
    };
    if parsed < today_days {
        "stale"
    } else {
        "fresh"
    }
}

fn has_evidence(fm: &Frontmatter) -> bool {
    let Some(val) = fm_first(fm, &["evidence", "sources", "source", "refs", "links"]) else {
        return false;
    };
    match val {
        FmValue::Lit(Lit::List(items) | Lit::Tuple(items)) => !items.is_empty(),
        FmValue::Str(s) => !s.trim().is_empty(),
        FmValue::Lit(Lit::None) => false,
        _ => true,
    }
}

fn parse_iso8601_timestamp(val: Option<&FmValue>) -> Option<String> {
    let raw = val.and_then(fm_value_to_string)?;
    let text = bound_single_line(&raw, INVENTORY_FIELD_MAX_CHARS, false)?;
    pytime::parse_timestamp_micros(&text)?;
    Some(text)
}

fn finite_nonnegative_number(val: Option<&FmValue>) -> Option<serde_json::Value> {
    let num: f64 = match val? {
        FmValue::Lit(Lit::Int(n)) => n.parse::<f64>().ok()?,
        FmValue::Lit(Lit::Float(f)) => *f,
        FmValue::Str(s) => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if !num.is_finite() || num < 0.0 {
        return None;
    }
    if num.fract() == 0.0 && num <= (i64::MAX as f64) {
        Some(serde_json::json!(num as i64))
    } else {
        Some(serde_json::json!(num))
    }
}

fn inventory_last_mutation(fm: &Frontmatter) -> serde_json::Value {
    let Some(workflow) = fm_first(fm, &["last_mutation_workflow"])
        .and_then(fm_value_to_string)
        .and_then(|s| bound_single_line(&s, INVENTORY_FIELD_MAX_CHARS, false))
    else {
        return serde_json::Value::Null;
    };
    let status = fm_first(fm, &["last_mutation_status"])
        .and_then(fm_value_to_string)
        .and_then(|s| bound_single_line(&s, INVENTORY_FIELD_MAX_CHARS, false))
        .and_then(|s| {
            let lower = py_lower(&s);
            INVENTORY_RECEIPT_STATUSES
                .iter()
                .find(|&&st| st == lower)
                .map(|&st| st.to_string())
        });
    let run_id = fm_first(fm, &["last_mutation_run_id"])
        .and_then(fm_value_to_string)
        .and_then(|s| bound_single_line(&s, INVENTORY_FIELD_MAX_CHARS, false));
    let completed_at = parse_iso8601_timestamp(fm_first(fm, &["last_mutation_completed_at"]));
    let evidence_state = fm_first(fm, &["last_mutation_evidence_state"])
        .and_then(fm_value_to_string)
        .and_then(|s| bound_single_line(&s, INVENTORY_FIELD_MAX_CHARS, false))
        .and_then(|s| {
            let lower = py_lower(&s);
            EVIDENCE_STATES.iter().find(|&&st| st == lower).copied()
        })
        .unwrap_or("missing");
    let duration_seconds =
        finite_nonnegative_number(fm_first(fm, &["last_mutation_duration_seconds"]));
    serde_json::json!({
        "workflow": workflow,
        "receipt": {
            "evidence_state": evidence_state,
            "status": status,
            "run_id": run_id,
            "completed_at": completed_at,
            "duration_seconds": duration_seconds,
        }
    })
}

fn safe_json_object(path: &Path) -> Option<serde_json::Map<String, serde_json::Value>> {
    if !path.is_file() {
        return None;
    }
    let raw = fsio::read_bounded(path, fsio::MAX_STATE_BYTES).ok()?;
    let val: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    val.as_object().cloned()
}

#[derive(Default)]
struct CareIndexEntry {
    issues: Vec<String>,
    queued_action: Option<String>,
}

fn care_action_from_row(row: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    let raw = row
        .get("suggested_refresh_action")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| row.get("action").and_then(|v| v.as_str()));
    raw.and_then(|s| bound_single_line(s, INVENTORY_FIELD_MAX_CHARS, false))
}

const LEGACY_CARE_OUTPUT_PATH: &str = "memory/cards/decay";

fn care_read_output_dir(target: &Path, cfg: &MemoryCareConfig) -> PathBuf {
    let output = target.join(&cfg.output_path);
    if cfg.output_path == DEFAULT_OUTPUT_PATH && !output.join("scan-latest.json").is_file() {
        let legacy = target.join(LEGACY_CARE_OUTPUT_PATH);
        if legacy.join("scan-latest.json").is_file() || legacy.join("refresh-queue.json").is_file()
        {
            return legacy;
        }
    }
    output
}

fn load_care_index(target: &Path) -> HashMap<String, CareIndexEntry> {
    let mut index: HashMap<String, CareIndexEntry> = HashMap::new();
    let allowed: HashSet<&str> = CHECKS.iter().copied().collect();
    let cfg = config_or_default(target).unwrap_or_default();
    let out_dir = care_read_output_dir(target, &cfg);
    let scan_path = out_dir.join("scan-latest.json");
    let queue_path = out_dir.join("refresh-queue.json");

    if let Some(rows) = safe_json_object(&scan_path)
        .and_then(|s| s.get("issues").and_then(|v| v.as_array()).cloned())
    {
        for row in rows.iter().filter_map(|v| v.as_object()) {
            let raw_path = row
                .get("file")
                .or_else(|| row.get("path"))
                .or_else(|| row.get("card_file"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .replace('\\', "/");
            if raw_path.is_empty() || is_path_like(&raw_path) {
                continue;
            }
            let Some(safe) = safe_repo_path(&raw_path) else {
                continue;
            };
            let entry = index.entry(safe).or_default();
            if let Some(issue_type) = row.get("issue_type").and_then(|v| v.as_str()) {
                let it = issue_type.trim();
                if allowed.contains(it) && !entry.issues.iter().any(|x| x == it) {
                    entry.issues.push(it.to_string());
                }
            }
            if entry.queued_action.is_none() {
                entry.queued_action = care_action_from_row(row);
            }
        }
    }

    if let Some(rows) = safe_json_object(&queue_path)
        .and_then(|q| q.get("cards").and_then(|v| v.as_array()).cloned())
    {
        for row in rows.iter().filter_map(|v| v.as_object()) {
            let raw_path = row
                .get("file")
                .or_else(|| row.get("path"))
                .or_else(|| row.get("card_file"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .replace('\\', "/");
            if raw_path.is_empty() || is_path_like(&raw_path) {
                continue;
            }
            let Some(safe) = safe_repo_path(&raw_path) else {
                continue;
            };
            let entry = index.entry(safe).or_default();
            if let Some(issue_type) = row
                .get("issue_type")
                .or_else(|| row.get("refresh_reason"))
                .and_then(|v| v.as_str())
            {
                let it = issue_type.trim();
                if allowed.contains(it) && !entry.issues.iter().any(|x| x == it) {
                    entry.issues.push(it.to_string());
                }
            }
            if entry.queued_action.is_none() {
                entry.queued_action = care_action_from_row(row);
            }
        }
    }

    index
}

fn enumerate_inventory_sources(target: &Path) -> Vec<(&'static str, PathBuf, String)> {
    let mut sources = Vec::new();
    let mut seen = HashSet::new();
    let cfg = config_or_default(target).unwrap_or_default();

    for card in discover(target, &cfg).unwrap_or_default() {
        if let Some(rel) = canonical_relpath(target, &card.path) {
            if seen.insert(rel.clone()) {
                sources.push(("card", card.path, rel));
            }
        }
    }

    let rules_dir = target.join("rules");
    if rules_dir.is_dir()
        && std::fs::symlink_metadata(&rules_dir).is_ok_and(|m| !m.file_type().is_symlink())
    {
        if let Ok(entries) = std::fs::read_dir(&rules_dir) {
            let mut paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
                .collect();
            paths.sort();
            for path in paths {
                if path.is_file() {
                    if let Some(rel) = canonical_relpath(target, &path) {
                        if seen.insert(rel.clone()) {
                            sources.push(("rule", path, rel));
                        }
                    }
                }
            }
        }
    }

    for (store_type, rel) in [("tools", "TOOLS.md"), ("user", "USER.md")] {
        let path = target.join(rel);
        if path.is_file()
            && canonical_relpath(target, &path).is_some()
            && seen.insert(rel.to_string())
        {
            sources.push((store_type, path, rel.to_string()));
        }
    }

    let learnings_dir = target.join(".learnings");
    if learnings_dir.is_dir()
        && std::fs::symlink_metadata(&learnings_dir).is_ok_and(|m| !m.file_type().is_symlink())
    {
        if let Ok(entries) = std::fs::read_dir(&learnings_dir) {
            let mut paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
                .collect();
            paths.sort();
            for path in paths {
                if path.is_file() {
                    if let Some(rel) = canonical_relpath(target, &path) {
                        if seen.insert(rel.clone()) {
                            sources.push(("learning", path, rel));
                        }
                    }
                }
            }
        }
    }

    sources.sort_by(|a, b| a.2.cmp(&b.2));
    sources
}

fn master_index_payload(target: &Path) -> serde_json::Value {
    let path = target.join("MEMORY.md");
    if !path.is_file() || canonical_relpath(target, &path).is_none() {
        return serde_json::Value::Null;
    }
    let Some(size_bytes) = safe_file_size(&path) else {
        return serde_json::Value::Null;
    };
    serde_json::json!({
        "canonical_path": "MEMORY.md",
        "size_bytes": size_bytes,
    })
}

fn item_matches_filters(item: &serde_json::Value, filters: &BTreeMap<&str, Vec<String>>) -> bool {
    let check_scalar = |field: &str, allowed: &[String]| -> bool {
        if allowed.is_empty() {
            return true;
        }
        let val = py_lower(item.get(field).and_then(|v| v.as_str()).unwrap_or(""));
        allowed.contains(&val)
    };
    if !check_scalar("store_type", &filters["store_type"]) {
        return false;
    }
    if !check_scalar("category", &filters["category"]) {
        return false;
    }
    if !filters["tag"].is_empty() {
        let tags: HashSet<String> = item
            .get("tags")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(py_lower)
                    .collect()
            })
            .unwrap_or_default();
        if !filters["tag"].iter().all(|t| tags.contains(t)) {
            return false;
        }
    }
    if !check_scalar("freshness", &filters["freshness"]) {
        return false;
    }
    if !check_scalar("review_state", &filters["review_state"]) {
        return false;
    }
    if !check_scalar("evidence_state", &filters["evidence_state"]) {
        return false;
    }
    if !check_scalar("source_harness", &filters["source_harness"]) {
        return false;
    }
    if !check_scalar("owning_workflow", &filters["owning_workflow"]) {
        return false;
    }
    true
}

/// Build the versioned `memory-inventory` v1 JSON payload.
pub fn inventory_payload(target: &Path, opts: &InventoryOptions) -> Result<serde_json::Value> {
    let target = fsio::resolve(&fsio::expand_user(target));
    if !target.is_dir() {
        return Err(Error::Invalid(format!(
            "--target is not a directory: {}",
            target.display()
        )));
    }
    if opts.offset < 0 {
        return Err(Error::Invalid("offset must be >= 0".into()));
    }
    if opts.limit < 1 || opts.limit > INVENTORY_MAX_LIMIT as i64 {
        return Err(Error::Invalid(format!(
            "limit must be between 1 and {INVENTORY_MAX_LIMIT}"
        )));
    }

    let store_type =
        normalize_inventory_enum_filter(&opts.store_type, STORE_TYPES, "--store-type")?;
    let freshness =
        normalize_inventory_enum_filter(&opts.freshness, FRESHNESS_VALUES, "--freshness")?;
    let review_state =
        normalize_inventory_enum_filter(&opts.review_state, REVIEW_STATES, "--review-state")?;
    let evidence_state =
        normalize_inventory_enum_filter(&opts.evidence_state, EVIDENCE_STATES, "--evidence-state")?;

    let mut filters: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    filters.insert("store_type", normalize_filter_values(&store_type));
    filters.insert("category", normalize_filter_values(&opts.category));
    filters.insert("tag", normalize_filter_values(&opts.tag));
    filters.insert("freshness", normalize_filter_values(&freshness));
    filters.insert("review_state", normalize_filter_values(&review_state));
    filters.insert("evidence_state", normalize_filter_values(&evidence_state));
    filters.insert(
        "source_harness",
        normalize_filter_values(&opts.source_harness),
    );
    filters.insert(
        "owning_workflow",
        normalize_filter_values(&opts.owning_workflow),
    );

    let today_days = today_utc_days();
    let care_index = load_care_index(&target);
    let sources = enumerate_inventory_sources(&target);
    let mut items = Vec::with_capacity(sources.len());

    for (st, path, canonical_path) in sources {
        let fm = read_frontmatter_only(&path);
        let title = fm_first(&fm, &["title"])
            .and_then(fm_value_to_string)
            .and_then(|s| bound_single_line(&s, INVENTORY_FIELD_MAX_CHARS, false))
            .or_else(|| {
                path.file_stem()
                    .and_then(|s| s.to_str())
                    .and_then(|s| bound_single_line(s, INVENTORY_FIELD_MAX_CHARS, false))
            })
            .unwrap_or_else(|| "untitled".to_string());
        let category = fm_first(&fm, &["category"])
            .and_then(fm_value_to_string)
            .and_then(|s| bound_single_line(&s, INVENTORY_FIELD_MAX_CHARS, false));
        let tags = inventory_tags(&fm);
        let created_at = explicit_date_string(&fm, &["created", "created_at"]);
        let updated_at = explicit_date_string(&fm, &["updated", "updated_at"]);
        let last_reviewed =
            explicit_date_string(&fm, &["last_reviewed", "last_reviewed_at", "reviewed_at"]);
        let fresh_until_raw = fm_first(&fm, &["fresh_until", "expires_at", "expires"]);
        let freshness_val = compute_freshness(st, fresh_until_raw, today_days);
        let fresh_until = match fresh_until_raw {
            Some(FmValue::Str(s)) if !s.trim().is_empty() => {
                if let Some(days) = pytime::parse_card_date(s) {
                    Some(fmt_date_days(days))
                } else {
                    bound_single_line(s, INVENTORY_FIELD_MAX_CHARS, false)
                }
            }
            _ => None,
        };
        let review_state_val = if last_reviewed.is_some() {
            "reviewed"
        } else {
            "missing"
        };
        let care_entry = care_index.get(&canonical_path);
        let mut care_issues: Vec<String> = care_entry
            .map(|e| {
                e.issues
                    .iter()
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            })
            .unwrap_or_default();
        care_issues.sort();
        let evidence_state_val = if !has_evidence(&fm) {
            "missing"
        } else if care_issues.iter().any(|i| i == "missing-evidence-ref") {
            "unresolved"
        } else {
            "present"
        };
        let source_harness = fm_first(&fm, &["source_harness"])
            .and_then(fm_value_to_string)
            .and_then(|s| bound_single_line(&s, INVENTORY_FIELD_MAX_CHARS, false))
            .unwrap_or_else(|| "unknown".to_string());
        let source_handoff = fm_first(&fm, &["source_handoff"])
            .and_then(fm_value_to_string)
            .and_then(|s| bound_single_line(&s, INVENTORY_FIELD_MAX_CHARS, false))
            .and_then(|s| safe_repo_path(&s));
        let owning_workflow = fm_first(&fm, &["owning_workflow"])
            .and_then(fm_value_to_string)
            .and_then(|s| bound_single_line(&s, INVENTORY_FIELD_MAX_CHARS, false))
            .unwrap_or_else(|| "unknown".to_string());

        items.push(serde_json::json!({
            "id": format!("{st}:{canonical_path}"),
            "title": title,
            "canonical_path": canonical_path,
            "size_bytes": safe_file_size(&path),
            "logical_destination": store_logical(st),
            "store_type": st,
            "category": category,
            "tags": tags,
            "created_at": created_at,
            "updated_at": updated_at,
            "last_reviewed": last_reviewed,
            "fresh_until": fresh_until,
            "freshness": freshness_val,
            "review_state": review_state_val,
            "evidence_state": evidence_state_val,
            "source_harness": source_harness,
            "source_handoff": source_handoff,
            "owning_workflow": owning_workflow,
            "last_mutation": inventory_last_mutation(&fm),
            "care": {
                "issues": care_issues,
                "queued_action": care_entry.and_then(|e| e.queued_action.clone()),
            },
        }));
    }

    let filtered: Vec<serde_json::Value> = items
        .into_iter()
        .filter(|item| item_matches_filters(item, &filters))
        .collect();
    let total = filtered.len();
    let offset = opts.offset as usize;
    let limit = opts.limit as usize;
    let page: Vec<serde_json::Value> = filtered.into_iter().skip(offset).take(limit).collect();
    let returned = page.len();
    let has_more = offset.saturating_add(returned) < total;
    let next_offset = if has_more {
        Some(offset + returned)
    } else {
        None
    };

    Ok(serde_json::json!({
        "schema_version": INVENTORY_SCHEMA_VERSION,
        "schema": {"name": INVENTORY_SCHEMA_NAME, "version": INVENTORY_SCHEMA_VERSION},
        "target": ".",
        "generated_at": pytime::utc_now_iso_z(),
        "master_index": master_index_payload(&target),
        "pagination": {
            "offset": offset,
            "limit": limit,
            "total": total,
            "returned": returned,
            "has_more": has_more,
            "next_offset": next_offset,
        },
        "filters": filters,
        "items": page,
    }))
}

/// Format `memory inventory` text output matching Python.
pub fn format_inventory_text(payload: &serde_json::Value) -> String {
    let page = &payload["pagination"];
    let total = page["total"].as_u64().unwrap_or(0);
    let offset = page["offset"].as_u64().unwrap_or(0);
    let limit = page["limit"].as_u64().unwrap_or(0);
    let returned = page["returned"].as_u64().unwrap_or(0);
    let mut lines = vec![format!(
        "memory inventory: total={total} offset={offset} limit={limit} returned={returned}"
    )];
    if let Some(items) = payload["items"].as_array() {
        for item in items.iter().take(12) {
            let path = item["canonical_path"].as_str().unwrap_or("");
            let st = item["store_type"].as_str().unwrap_or("");
            let title = item["title"].as_str().unwrap_or("");
            let freshness = item["freshness"].as_str().unwrap_or("");
            lines.push(format!("- {path} [{st}] {title} freshness={freshness}"));
        }
    }
    if returned > 12 {
        lines.push(format!("... {} more", returned - 12));
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// memory topology
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn make_node(
    node_id: &str,
    kind: &str,
    label: &str,
    owner: &str,
    authority: &str,
    state: &str,
    path: Option<&str>,
    schedule: serde_json::Value,
    counts: serde_json::Value,
    latest_run: serde_json::Value,
    next_action: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "id": node_id,
        "kind": kind,
        "label": label,
        "owner": owner,
        "authority": authority,
        "state": state,
        "path": path,
        "schedule": schedule,
        "counts": counts,
        "latest_run": latest_run,
        "next_action": next_action,
    })
}

#[allow(clippy::too_many_arguments)]
fn make_edge(
    edge_id: &str,
    frm: &str,
    to: &str,
    flow: &str,
    authority: &str,
    writer_component: Option<&str>,
    latest_receipt: serde_json::Value,
    enabled: bool,
    cycle_exempt: bool,
) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("id".into(), serde_json::json!(edge_id));
    obj.insert("from".into(), serde_json::json!(frm));
    obj.insert("to".into(), serde_json::json!(to));
    obj.insert("flow".into(), serde_json::json!(flow));
    obj.insert("authority".into(), serde_json::json!(authority));
    obj.insert(
        "writer_component".into(),
        serde_json::json!(writer_component),
    );
    obj.insert("latest_receipt".into(), latest_receipt);
    obj.insert("enabled".into(), serde_json::json!(enabled));
    if cycle_exempt || edge_id == CYCLE_EXEMPT_EDGE_ID {
        obj.insert("cycle_exempt".into(), serde_json::json!(true));
    }
    serde_json::Value::Object(obj)
}

fn receipt_completion_timestamp(receipt: &serde_json::Value) -> Option<&str> {
    for key in ["finished_at", "completed_at", "generated_at", "started_at"] {
        if let Some(s) = receipt.get(key).and_then(|v| v.as_str()) {
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

fn normalize_receipt(
    receipt: Option<&serde_json::Value>,
    next_action: Option<&str>,
) -> serde_json::Value {
    let Some(obj) = receipt.and_then(|v| v.as_object()) else {
        return serde_json::json!({"evidence_state": "missing"});
    };
    if obj.is_empty() {
        return serde_json::json!({"evidence_state": "missing"});
    }
    let completed = receipt.and_then(receipt_completion_timestamp);
    let status = obj.get("status").filter(|v| !v.is_null());
    let run_id = obj.get("run_id").filter(|v| !v.is_null());
    if completed.is_none() && status.is_none() && run_id.is_none() {
        return serde_json::json!({"evidence_state": "missing"});
    }
    let mut out = serde_json::Map::new();
    out.insert("evidence_state".into(), serde_json::json!("present"));
    out.insert(
        "status".into(),
        status.cloned().unwrap_or(serde_json::Value::Null),
    );
    out.insert(
        "started_at".into(),
        obj.get("started_at")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    );
    out.insert("completed_at".into(), serde_json::json!(completed));
    out.insert(
        "run_id".into(),
        run_id.cloned().unwrap_or(serde_json::Value::Null),
    );
    if let Some(dur) = obj.get("duration_seconds") {
        if dur.is_i64() || dur.is_u64() || dur.is_f64() {
            out.insert("duration_seconds".into(), dur.clone());
        }
    }
    if let Some(na) = next_action {
        out.insert("next_action".into(), serde_json::json!(na));
    }
    serde_json::Value::Object(out)
}

fn latest_backfill_receipt(target: &Path) -> Option<serde_json::Value> {
    let dir = target.join(".brigade/memory-care/backfills");
    if !dir.is_dir() {
        return None;
    }
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(&dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_backfill_stamp_filename)
        })
        .collect();
    candidates.sort();
    candidates.reverse();
    for path in candidates {
        let raw = fsio::read_bounded(&path, fsio::MAX_STATE_BYTES).ok()?;
        let val: serde_json::Value = serde_json::from_slice(&raw).ok()?;
        let obj = val.as_object()?;
        if obj.get("dry_run").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        return Some(val);
    }
    None
}

fn is_backfill_stamp_filename(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".json") else {
        return false;
    };
    let b = stem.as_bytes();
    b.len() == 15
        && b[8] == b'T'
        && b[..8].iter().all(|c| c.is_ascii_digit())
        && b[9..].iter().all(|c| c.is_ascii_digit())
}

fn latest_ingest_receipt(target: &Path) -> Option<serde_json::Value> {
    let runs_dir = ingest_runs_root(target);
    if !runs_dir.is_dir() {
        return None;
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(&runs_dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json") && p.is_file())
        .collect();
    files.sort();
    files.reverse();
    for path in files {
        if let Some(obj) = safe_json_object(&path) {
            return Some(serde_json::Value::Object(obj));
        }
    }
    None
}

fn count_md_files(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.ends_with(".md") && !s.starts_with('.') && s != "TEMPLATE.md" && e.path().is_file()
        })
        .count()
}

fn opaque_adapter_id(kind: &str, parts: &[&str]) -> String {
    let joined = parts.join(":");
    let digest = Sha256::digest(joined.as_bytes());
    let mut hex = String::with_capacity(12);
    for b in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("adapter:{kind}:{hex}")
}

fn stale_threshold_seconds(
    edge: &serde_json::Value,
    nodes_by_id: &HashMap<&str, &serde_json::Value>,
) -> Option<i64> {
    let writer = edge
        .get("writer_component")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if let Some(cadence) = care_cadence(writer) {
        return Some(cadence_stale_seconds(cadence).unwrap_or(HANDOFF_BACKLOG_STALE_SECONDS));
    }
    if let Some(cadence) = edge
        .get("from")
        .and_then(|v| v.as_str())
        .and_then(|id| nodes_by_id.get(id))
        .and_then(|frm| frm.get("schedule"))
        .and_then(|s| s.get("cadence"))
        .and_then(|v| v.as_str())
    {
        if matches!(cadence, "on_demand" | "manual") {
            return None;
        }
        if let Some(sec) = cadence_stale_seconds(cadence) {
            return Some(sec);
        }
    }
    if let Some(cadence) = edge
        .get("to")
        .and_then(|v| v.as_str())
        .and_then(|id| nodes_by_id.get(id))
        .and_then(|to| to.get("schedule"))
        .and_then(|s| s.get("cadence"))
        .and_then(|v| v.as_str())
    {
        if matches!(cadence, "on_demand" | "manual") {
            return None;
        }
    }
    Some(HANDOFF_BACKLOG_STALE_SECONDS)
}

fn detect_cycles(edges: &[serde_json::Value]) -> Vec<Vec<String>> {
    let mut graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for edge in edges {
        if !edge
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
        {
            continue;
        }
        if edge
            .get("cycle_exempt")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || edge.get("id").and_then(|v| v.as_str()) == Some(CYCLE_EXEMPT_EDGE_ID)
        {
            continue;
        }
        let frm = edge.get("from").and_then(|v| v.as_str()).unwrap_or("");
        let to = edge.get("to").and_then(|v| v.as_str()).unwrap_or("");
        if !frm.is_empty() && !to.is_empty() {
            graph
                .entry(frm.to_string())
                .or_default()
                .push(to.to_string());
        }
    }

    let mut cycles = Vec::new();
    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    let mut stack = Vec::new();

    fn dfs(
        node: &str,
        graph: &BTreeMap<String, Vec<String>>,
        visiting: &mut HashSet<String>,
        visited: &mut HashSet<String>,
        stack: &mut Vec<String>,
        cycles: &mut Vec<Vec<String>>,
    ) {
        if visiting.contains(node) {
            if let Some(pos) = stack.iter().position(|n| n == node) {
                let mut cycle = stack[pos..].to_vec();
                cycle.push(node.to_string());
                cycles.push(cycle);
            }
            return;
        }
        if visited.contains(node) {
            return;
        }
        visiting.insert(node.to_string());
        stack.push(node.to_string());
        if let Some(nexts) = graph.get(node) {
            for nxt in nexts {
                dfs(nxt, graph, visiting, visited, stack, cycles);
            }
        }
        stack.pop();
        visiting.remove(node);
        visited.insert(node.to_string());
    }

    let keys: Vec<String> = graph.keys().cloned().collect();
    for node in keys {
        dfs(
            &node,
            &graph,
            &mut visiting,
            &mut visited,
            &mut stack,
            &mut cycles,
        );
    }
    cycles
}

/// Detect topology flags (`memory_operations.detect_flags`).
pub fn detect_flags(
    nodes: &[serde_json::Value],
    edges: &[serde_json::Value],
    health: &serde_json::Value,
) -> Vec<serde_json::Value> {
    let mut flags = Vec::new();
    let nodes_by_id: HashMap<&str, &serde_json::Value> = nodes
        .iter()
        .filter_map(|n| n.get("id").and_then(|v| v.as_str()).map(|id| (id, n)))
        .collect();

    let mut writers_by_dest: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut queue_producers: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for edge in edges {
        if !edge
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let authority = edge.get("authority").and_then(|v| v.as_str()).unwrap_or("");
        let flow = edge.get("flow").and_then(|v| v.as_str()).unwrap_or("");
        let dest = edge
            .get("to")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let writer = edge
            .get("writer_component")
            .and_then(|v| v.as_str())
            .or_else(|| edge.get("from").and_then(|v| v.as_str()))
            .unwrap_or("unknown")
            .to_string();
        if !matches!(authority, "canonical_writer" | "derived_writer")
            && !matches!(flow, "write" | "mutate")
        {
            if authority == "queue_producer" {
                let eid = edge.get("id").and_then(|v| v.as_str()).unwrap_or("");
                if !eid.is_empty() {
                    queue_producers
                        .entry((dest, writer))
                        .or_default()
                        .insert(eid.to_string());
                }
            }
            continue;
        }
        writers_by_dest.entry(dest).or_default().insert(writer);
    }

    for (dest, writers) in writers_by_dest {
        if writers.len() > 1 {
            let unique: Vec<String> = writers.into_iter().collect();
            flags.push(serde_json::json!({
                "kind": "duplicate_enabled_writer",
                "destination": dest,
                "writers": unique,
                "detail": format!("{} enabled writers for {dest}", unique.len()),
            }));
        }
    }
    for ((dest, writer), edge_ids) in queue_producers {
        if edge_ids.len() > 1 {
            let unique: Vec<String> = edge_ids.into_iter().collect();
            flags.push(serde_json::json!({
                "kind": "duplicate_enabled_queue_producer",
                "destination": dest,
                "writer_component": writer,
                "edge_ids": unique,
                "detail": format!("{} enabled queue producers for {dest} ({writer})", unique.len()),
            }));
        }
    }

    let now = pytime::now_seconds();
    let mut stale_groups: BTreeMap<(String, String, String, i64), BTreeSet<String>> =
        BTreeMap::new();
    for edge in edges {
        if !edge
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let Some(receipt) = edge.get("latest_receipt").filter(|v| v.is_object()) else {
            continue;
        };
        if receipt.get("evidence_state").and_then(|v| v.as_str()) != Some("present") {
            continue;
        }
        let Some(completed) = receipt_completion_timestamp(receipt) else {
            continue;
        };
        let Some(micros) = pytime::parse_timestamp_micros(completed) else {
            continue;
        };
        let ts = (micros as f64) / 1_000_000.0;
        let age = (now - ts).max(0.0);
        let Some(threshold) = stale_threshold_seconds(edge, &nodes_by_id) else {
            continue;
        };
        if age < threshold as f64 {
            continue;
        }
        let eid = edge.get("id").and_then(|v| v.as_str()).unwrap_or("");
        if eid.is_empty() {
            continue;
        }
        let writer = edge
            .get("writer_component")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let run_id = receipt
            .get("run_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        stale_groups
            .entry((writer, run_id, completed.to_string(), threshold))
            .or_default()
            .insert(eid.to_string());
    }
    for ((writer, _run_id, _completed, threshold), edge_ids) in stale_groups {
        let unique: Vec<String> = edge_ids.into_iter().collect();
        let days = (threshold / 86_400).max(1);
        flags.push(serde_json::json!({
            "kind": "stale_receipt",
            "edge_id": unique[0],
            "edge_ids": unique,
            "writer_component": writer,
            "detail": format!("receipt older than {days}d for cadence"),
        }));
    }

    for node in nodes {
        if node.get("owner").and_then(|v| v.as_str()) == Some("unknown") {
            let nid = node.get("id").and_then(|v| v.as_str()).unwrap_or("");
            flags.push(serde_json::json!({
                "kind": "missing_owner",
                "node_id": nid,
                "detail": format!("owner unknown for {nid}"),
            }));
        }
    }

    let closeout_status = health
        .get("closeout")
        .and_then(|v| v.get("status"))
        .and_then(|v| v.as_str());
    let refresh_count = health
        .get("refresh_queue")
        .and_then(|v| v.get("count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if matches!(closeout_status, None | Some("missing" | "absent")) && refresh_count > 0 {
        flags.push(serde_json::json!({
            "kind": "missing_closeout",
            "detail": "refresh queue has items but no memory-care closeout",
        }));
    }

    for cycle in detect_cycles(edges) {
        let detail = cycle.join(" -> ");
        flags.push(serde_json::json!({
            "kind": "cycle",
            "nodes": cycle,
            "detail": detail,
        }));
    }

    flags
}

fn load_configured_harnesses(target: &Path) -> (HashSet<String>, bool) {
    let config_path = target.join(".brigade/config.json");
    if !config_path.is_file() {
        return (HashSet::new(), false);
    }
    let Ok(raw) = fsio::read_bounded(&config_path, fsio::MAX_STATE_BYTES) else {
        return (HashSet::new(), true);
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return (HashSet::new(), true);
    };
    let Some(obj) = val.as_object() else {
        return (HashSet::new(), true);
    };
    let known: HashSet<&str> = WRITER_INBOXES.iter().map(|(h, _)| *h).collect();
    let harnesses = obj
        .get("selection")
        .and_then(|s| s.get("harnesses"))
        .and_then(|h| h.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .filter(|h| known.contains(h))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    (harnesses, false)
}

fn latest_closeout(target: &Path) -> Option<serde_json::Map<String, serde_json::Value>> {
    let dir = target.join(".brigade/memory-care/closeouts");
    if !dir.is_dir() {
        return None;
    }
    let mut payloads: Vec<serde_json::Map<String, serde_json::Value>> = Vec::new();
    for entry in std::fs::read_dir(&dir).ok()?.flatten() {
        let candidate = entry.path().join("closeout.json");
        if let Some(mut obj) = safe_json_object(&candidate) {
            obj.entry("path".to_string())
                .or_insert_with(|| serde_json::json!(candidate.display().to_string()));
            payloads.push(obj);
        }
    }
    payloads.sort_by(|a, b| {
        let ka = a
            .get("created_at")
            .or_else(|| a.get("closeout_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let kb = b
            .get("created_at")
            .or_else(|| b.get("closeout_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        kb.cmp(ka)
    });
    payloads.into_iter().next()
}

/// Build the versioned `memory-topology` v1 JSON payload.
pub fn topology_payload(target: &Path) -> Result<serde_json::Value> {
    let target = fsio::resolve(&fsio::expand_user(target));
    if !target.is_dir() {
        return Err(Error::Invalid(format!(
            "--target is not a directory: {}",
            target.display()
        )));
    }

    let mut nodes: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut edges: Vec<serde_json::Value> = Vec::new();
    let mut paths: Vec<serde_json::Value> = Vec::new();
    let mut flags: Vec<serde_json::Value> = Vec::new();

    let cfg = config_or_default(&target).unwrap_or_default();
    let out_dir = care_read_output_dir(&target, &cfg);
    let scan_obj = safe_json_object(&out_dir.join("scan-latest.json"));
    let queue_obj = safe_json_object(&out_dir.join("refresh-queue.json"));
    let closeout_obj = latest_closeout(&target);

    let scan_issue_count: Option<u64> = scan_obj
        .as_ref()
        .and_then(|o| o.get("issues").and_then(|v| v.as_array()))
        .map(|a| a.len() as u64);
    let scan_status = if scan_obj.is_some() { "ok" } else { "missing" };
    let queue_count: u64 = queue_obj
        .as_ref()
        .and_then(|o| o.get("cards").and_then(|v| v.as_array()))
        .map(|a| a.len() as u64)
        .unwrap_or(0);
    let queue_status = if queue_obj.is_some() { "ok" } else { "missing" };
    let scan_ts = scan_obj
        .as_ref()
        .and_then(|o| o.get("scanned_at").or_else(|| o.get("generated_at")))
        .and_then(|v| v.as_str())
        .map(|s| serde_json::json!({"completed_at": s}))
        .unwrap_or(serde_json::Value::Null);
    let closeout_ts = closeout_obj
        .as_ref()
        .and_then(|o| o.get("created_at").and_then(|v| v.as_str()))
        .map(|s| serde_json::json!({"completed_at": s}))
        .unwrap_or(serde_json::Value::Null);

    // Shared stages
    nodes.insert(
        "stage:lint".into(),
        make_node(
            "stage:lint",
            "stage",
            "handoff lint",
            BRIGADE_OWNER,
            "read_only",
            "enabled",
            None,
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::Value::Null,
            Some("brigade handoff lint"),
        ),
    );
    nodes.insert(
        "stage:ingest".into(),
        make_node(
            "stage:ingest",
            "stage",
            "handoff ingest",
            BRIGADE_OWNER,
            "canonical_writer",
            "enabled",
            None,
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::Value::Null,
            Some("brigade ingest"),
        ),
    );

    // Canonical destinations
    for &(key, rel, label) in CANONICAL_DESTINATIONS {
        let id = format!("canonical:{key}");
        nodes.insert(
            id.clone(),
            make_node(
                &id,
                "canonical",
                label,
                CANONICAL_OWNER,
                "canonical_writer",
                "canonical",
                Some(rel),
                serde_json::Value::Null,
                serde_json::json!({}),
                serde_json::Value::Null,
                None,
            ),
        );
    }

    // Manual refresh
    nodes.insert(
        "stage:manual_refresh".into(),
        make_node(
            "stage:manual_refresh",
            "manual_writer",
            "manual card refresh / backfill",
            MANUAL_OWNER,
            "canonical_writer",
            "manual",
            Some(".brigade/memory-care"),
            serde_json::json!({"source": "manual", "cadence": "on_demand"}),
            serde_json::json!({}),
            serde_json::Value::Null,
            Some("brigade memory care backfill"),
        ),
    );

    // Care nodes
    nodes.insert(
        "stage:care_scan".into(),
        make_node(
            "stage:care_scan",
            "stage",
            "memory care scan",
            BRIGADE_OWNER,
            "queue_producer",
            "manual",
            Some(".brigade/memory-care"),
            serde_json::json!({"source": "manual", "cadence": "on_demand"}),
            serde_json::json!({"issue_count": scan_issue_count}),
            scan_ts,
            Some("brigade memory care scan"),
        ),
    );
    nodes.insert(
        "stage:refresh_queue".into(),
        make_node(
            "stage:refresh_queue",
            "queue",
            "memory care refresh queue",
            BRIGADE_OWNER,
            "queue_producer",
            "manual",
            Some(".brigade/memory-care"),
            serde_json::Value::Null,
            serde_json::json!({"queued": queue_count}),
            closeout_ts,
            if queue_count > 0 {
                Some("brigade memory care plan-fixes")
            } else {
                None
            },
        ),
    );
    for entry in CARE_ENTRIES {
        let id = format!("care_job:{}", entry.id);
        let safe_path = entry
            .runbook_rel
            .map(|r| safe_repo_path(r).unwrap_or_else(|| "redacted:unsafe-path".into()));
        nodes.insert(
            id.clone(),
            make_node(
                &id,
                "care_job",
                entry.description,
                SCHEDULER_OWNER,
                "queue_producer",
                "disabled",
                safe_path.as_deref(),
                serde_json::json!({"source": "brigade_care", "cadence": entry.cadence}),
                serde_json::json!({"consecutive_failures": 0}),
                serde_json::Value::Null,
                Some("brigade care install"),
            ),
        );
    }

    // Evidence projection node (fail-open offline status)
    nodes.insert(
        "stage:evidence_projection".into(),
        make_node(
            "stage:evidence_projection",
            "derived",
            "evidence projection",
            BRIGADE_OWNER,
            "derived_writer",
            "derived",
            Some(".brigade/evidence"),
            serde_json::Value::Null,
            serde_json::json!({
                "canonical_count": null,
                "live_count": null,
                "status": "unknown",
            }),
            serde_json::Value::Null,
            Some("brigade evidence status"),
        ),
    );

    // Shared ingest edges
    let ingest_receipt = normalize_receipt(latest_ingest_receipt(&target).as_ref(), None);
    let mut shared_edge_ids = vec!["edge:lint:ingest".to_string()];
    edges.push(make_edge(
        "edge:lint:ingest",
        "stage:lint",
        "stage:ingest",
        "approve",
        "read_only",
        None,
        serde_json::json!({"evidence_state": "missing"}),
        true,
        false,
    ));
    for &(key, _, _) in CANONICAL_DESTINATIONS {
        let eid = format!("edge:ingest:write:{key}");
        edges.push(make_edge(
            &eid,
            "stage:ingest",
            &format!("canonical:{key}"),
            "write",
            "canonical_writer",
            Some("ingest"),
            ingest_receipt.clone(),
            true,
            false,
        ));
        shared_edge_ids.push(eid);
    }

    // Active writer harnesses
    let (configured_harnesses, config_malformed) = load_configured_harnesses(&target);
    for &(harness, inbox_rel) in &WRITER_INBOXES {
        let inbox_path = target.join(inbox_rel);
        let present = inbox_path.is_dir();
        let pending = if present {
            count_md_files(&inbox_path)
        } else {
            0
        };
        let processed = if present {
            count_md_files(&inbox_path.join("processed"))
        } else {
            0
        };
        if configured_harnesses.contains(harness) || present || pending > 0 || processed > 0 {
            let harness_id = format!("harness:{harness}");
            let inbox_id = format!("inbox:{harness}");
            nodes.insert(
                harness_id.clone(),
                make_node(
                    &harness_id,
                    "harness",
                    harness,
                    harness,
                    "queue_producer",
                    if present { "present" } else { "configured" },
                    None,
                    serde_json::Value::Null,
                    serde_json::json!({}),
                    serde_json::Value::Null,
                    None,
                ),
            );
            nodes.insert(
                inbox_id.clone(),
                make_node(
                    &inbox_id,
                    "inbox",
                    &format!("{harness} handoff inbox"),
                    harness,
                    "queue_producer",
                    if present { "present" } else { "missing" },
                    Some(inbox_rel),
                    serde_json::json!({}),
                    serde_json::json!({"pending": pending, "processed": processed}),
                    serde_json::Value::Null,
                    if pending > 0 {
                        Some("brigade handoff lint")
                    } else {
                        None
                    },
                ),
            );
            // Note: Python sets schedule: null on inbox nodes.
            if let Some(obj) = nodes.get_mut(&inbox_id).and_then(|v| v.as_object_mut()) {
                obj.insert("schedule".into(), serde_json::Value::Null);
            }
            let emit_id = format!("edge:{harness}:emit");
            let lint_id = format!("edge:{harness}:lint");
            edges.push(make_edge(
                &emit_id,
                &harness_id,
                &inbox_id,
                "emit",
                "queue_producer",
                None,
                serde_json::json!({"evidence_state": "missing"}),
                true,
                false,
            ));
            edges.push(make_edge(
                &lint_id,
                &inbox_id,
                "stage:lint",
                "validate",
                "read_only",
                None,
                serde_json::json!({"evidence_state": "missing"}),
                true,
                false,
            ));
            let mut node_ids = vec![
                harness_id,
                inbox_id,
                "stage:lint".to_string(),
                "stage:ingest".to_string(),
            ];
            for &(key, _, _) in CANONICAL_DESTINATIONS {
                node_ids.push(format!("canonical:{key}"));
            }
            let mut edge_ids = vec![emit_id, lint_id];
            edge_ids.extend(shared_edge_ids.iter().cloned());
            paths.push(serde_json::json!({
                "id": format!("path:{harness}"),
                "harness": harness,
                "node_ids": node_ids,
                "edge_ids": edge_ids,
            }));
        }
    }

    // Unknown adapter nodes from .brigade/handoff-sources.json
    let known_inboxes: HashSet<&str> = WRITER_INBOXES.iter().map(|(_, inbox)| *inbox).collect();
    if let Some(sources) = safe_json_object(&target.join(SOURCES_REL))
        .and_then(|o| o.get("sources").and_then(|v| v.as_array()).cloned())
    {
        let mut seen = HashSet::new();
        for entry in sources.iter().filter_map(|v| v.as_object()) {
            let root = entry.get("root").and_then(|v| v.as_str()).unwrap_or(".");
            let Some(inboxes) = entry.get("inboxes").and_then(|v| v.as_array()) else {
                continue;
            };
            if root != "." {
                for inbox in inboxes.iter().filter_map(|v| v.as_str()) {
                    let nid = opaque_adapter_id("external", &[root, inbox]);
                    if seen.insert(nid.clone()) {
                        nodes.insert(
                            nid.clone(),
                            make_node(
                                &nid,
                                "adapter",
                                "external handoff source",
                                "unknown",
                                "queue_producer",
                                "unknown",
                                Some("redacted:external-root"),
                                serde_json::Value::Null,
                                serde_json::json!({}),
                                serde_json::Value::Null,
                                Some("identify owning adapter"),
                            ),
                        );
                    }
                }
                continue;
            }
            for inbox in inboxes.iter().filter_map(|v| v.as_str()) {
                let Some(safe) = safe_repo_path(inbox) else {
                    let nid = opaque_adapter_id("redacted", &[inbox]);
                    if seen.insert(nid.clone()) {
                        nodes.insert(
                            nid.clone(),
                            make_node(
                                &nid,
                                "adapter",
                                "redacted adapter inbox",
                                "unknown",
                                "queue_producer",
                                "unknown",
                                Some("redacted:unsafe-path"),
                                serde_json::Value::Null,
                                serde_json::json!({}),
                                serde_json::Value::Null,
                                Some("identify owning adapter"),
                            ),
                        );
                    }
                    continue;
                };
                if known_inboxes.contains(safe.as_str()) || !seen.insert(safe.clone()) {
                    continue;
                }
                let nid = format!("adapter:{safe}");
                let present = target.join(&safe).is_dir();
                nodes.insert(
                    nid.clone(),
                    make_node(
                        &nid,
                        "adapter",
                        &safe,
                        "unknown",
                        "queue_producer",
                        if present { "present" } else { "missing" },
                        Some(&safe),
                        serde_json::Value::Null,
                        serde_json::json!({}),
                        serde_json::Value::Null,
                        Some("identify owning adapter"),
                    ),
                );
                edges.push(make_edge(
                    &format!("edge:unknown:{safe}:lint"),
                    &nid,
                    "stage:lint",
                    "validate",
                    "read_only",
                    None,
                    serde_json::json!({"evidence_state": "missing"}),
                    true,
                    false,
                ));
            }
        }
    }

    // Care and evidence edges
    let backfill_receipt = normalize_receipt(latest_backfill_receipt(&target).as_ref(), None);
    let missing_receipt = serde_json::json!({"evidence_state": "missing"});
    edges.push(make_edge(
        "edge:care_scan:queue",
        "stage:care_scan",
        "stage:refresh_queue",
        "enqueue",
        "queue_producer",
        Some("memory-care-scan"),
        missing_receipt.clone(),
        true,
        false,
    ));
    edges.push(make_edge(
        "edge:queue:manual_refresh",
        "stage:refresh_queue",
        "stage:manual_refresh",
        "review",
        "read_only",
        Some("memory-care-review"),
        missing_receipt.clone(),
        true,
        false,
    ));
    edges.push(make_edge(
        "edge:manual_refresh:cards",
        "stage:manual_refresh",
        "canonical:cards",
        "mutate",
        "canonical_writer",
        Some("memory-care-backfill"),
        backfill_receipt,
        false,
        false,
    ));
    edges.push(make_edge(
        "edge:cards:care_scan",
        "canonical:cards",
        "stage:care_scan",
        "scan",
        "read_only",
        Some("memory-care-scan"),
        missing_receipt.clone(),
        true,
        true,
    ));
    for entry in CARE_ENTRIES {
        let nid = format!("care_job:{}", entry.id);
        let dest = match entry.id {
            "daily-care" => "stage:care_scan",
            "ingest-sweep" => "stage:ingest",
            _ => "stage:refresh_queue",
        };
        edges.push(make_edge(
            &format!("edge:care_job:{}", entry.id),
            &nid,
            dest,
            "schedule",
            "queue_producer",
            Some(entry.id),
            missing_receipt.clone(),
            false,
            false,
        ));
    }
    edges.push(make_edge(
        "edge:cards:evidence",
        "canonical:cards",
        "stage:evidence_projection",
        "project",
        "derived_writer",
        Some("evidence-projection"),
        missing_receipt,
        true,
        false,
    ));

    // Health blocks
    let pending_total = pending_handoff_paths(&target, None).len();
    let closeout_block = match closeout_obj {
        Some(obj) if !obj.is_empty() => serde_json::json!({
            "status": obj.get("status").and_then(|v| v.as_str()).unwrap_or("ok"),
            "closeout_id": obj.get("closeout_id").cloned().unwrap_or(serde_json::Value::Null),
            "created_at": obj.get("created_at").cloned().unwrap_or(serde_json::Value::Null),
        }),
        _ => serde_json::json!({
            "status": "missing",
            "closeout_id": null,
            "created_at": null,
        }),
    };
    let health = serde_json::json!({
        "care_scan": {"status": scan_status, "issue_count": scan_issue_count},
        "refresh_queue": {"status": queue_status, "count": queue_count},
        "handoff_backlog": {
            "status": if pending_total == 0 { "ok" } else { "warn" },
            "pending": pending_total,
            "draft_pending": null,
            "draft_reviewed": null,
        },
        "quarantine": {"status": "unknown", "count": null},
        "closeout": closeout_block,
        "evidence_projection": {
            "status": "unknown",
            "healthy": null,
            "capability": null,
        },
        "config": {
            "status": if config_malformed { "malformed" } else { "ok" },
        },
    });

    if config_malformed {
        flags.push(serde_json::json!({
            "kind": "malformed_config",
            "detail": "brigade config.json is malformed or unreadable",
        }));
    }

    let node_list: Vec<serde_json::Value> = nodes.into_values().collect();
    edges.sort_by(|a, b| {
        let ka = a.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let kb = b.get("id").and_then(|v| v.as_str()).unwrap_or("");
        ka.cmp(kb)
    });
    paths.sort_by(|a, b| {
        let ka = a.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let kb = b.get("id").and_then(|v| v.as_str()).unwrap_or("");
        ka.cmp(kb)
    });
    flags.extend(detect_flags(&node_list, &edges, &health));

    Ok(serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "schema": {"name": SCHEMA_NAME, "version": SCHEMA_VERSION},
        "target": ".",
        "generated_at": pytime::utc_now_iso_z(),
        "nodes": node_list,
        "edges": edges,
        "paths": paths,
        "flags": flags,
        "health": health,
    }))
}

/// Format `memory topology` text output matching Python.
pub fn format_topology_text(payload: &serde_json::Value) -> String {
    let nodes = payload["nodes"].as_array().map(Vec::len).unwrap_or(0);
    let edges = payload["edges"].as_array().map(Vec::len).unwrap_or(0);
    let paths = payload["paths"].as_array().map(Vec::len).unwrap_or(0);
    let flags = payload["flags"].as_array().map(Vec::len).unwrap_or(0);
    let mut lines = vec![format!(
        "memory topology: nodes={nodes} edges={edges} paths={paths} flags={flags}"
    )];
    if let Some(health) = payload["health"].as_object() {
        for (key, block) in health {
            let status = block
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            lines.push(format!("health.{key}: {status}"));
        }
    }
    if let Some(flag_arr) = payload["flags"].as_array().filter(|a| !a.is_empty()) {
        lines.push("flags:".to_string());
        for flag in flag_arr.iter().take(12) {
            let kind = flag.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let detail = flag
                .get("detail")
                .or_else(|| flag.get("destination"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let line = format!("- {kind}: {detail}");
            lines.push(line.trim_end_matches(": ").to_string());
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn inventory_enumerates_and_filters() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("memory/cards")).unwrap();
        std::fs::write(dir.path().join("MEMORY.md"), "# Index\n").unwrap();
        std::fs::write(
            dir.path().join("memory/cards/alpha.md"),
            "---\ntitle: Alpha\ncategory: ops\ntags: [rust, cli]\nfresh_until: 2099-01-01\nlast_reviewed: 2026-01-01\nevidence: [doc.md]\n---\nBody\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("TOOLS.md"), "# Tools\n").unwrap();

        let payload = inventory_payload(dir.path(), &InventoryOptions::with_defaults()).unwrap();
        assert_eq!(payload["schema"]["name"], "memory-inventory");
        assert_eq!(payload["pagination"]["total"], 2);
        assert_eq!(payload["master_index"]["canonical_path"], "MEMORY.md");

        let mut opts = InventoryOptions::with_defaults();
        opts.store_type = vec!["card".into()];
        opts.tag = vec!["rust".into()];
        let filtered = inventory_payload(dir.path(), &opts).unwrap();
        assert_eq!(filtered["pagination"]["total"], 1);
        assert_eq!(filtered["items"][0]["freshness"], "fresh");
        assert_eq!(filtered["items"][0]["review_state"], "reviewed");
        assert_eq!(filtered["items"][0]["evidence_state"], "present");
    }

    #[test]
    fn topology_reports_malformed_config_and_active_harness() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".brigade")).unwrap();
        std::fs::write(dir.path().join(".brigade/config.json"), "{not-json").unwrap();
        std::fs::create_dir_all(dir.path().join(".claude/memory-handoffs")).unwrap();

        let payload = topology_payload(dir.path()).unwrap();
        assert_eq!(payload["schema"]["name"], "memory-topology");
        assert_eq!(payload["health"]["config"]["status"], "malformed");
        assert!(
            payload["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["kind"] == "malformed_config")
        );
        assert!(
            payload["paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["harness"] == "claude")
        );
    }
}
