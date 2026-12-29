//! Outcome capture, `--capture auto` attribution, `capture_before_retry`,
//! `--code-graph-timeout` validation, and scoreability notices for
//! `brigade work verify run`.
//!
//! Mirrors `src/brigade/work_cmd/verification.py`,
//! `src/brigade/outcome_attribution.py`, `src/brigade/config.py`, and
//! `src/brigade/work_cmd/verify_scoreability.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use brigade_verify_engine::sha256_hex;
use brigade_work::clock::Timestamp;
use brigade_work::json::{Value as WorkJsonValue, object as work_json_object, shlex_quote};
use brigade_work::outcome::{AttributionSource, OutcomeRecord, append_records, load_records};
use brigade_work::session::{ActivePointer, claude_session_fingerprint, inspect_active_pointer};
use brigade_work::workspace::Workspace;
use clap::ValueEnum;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::commands::work_verify::collect_verify_receipts;
use crate::commands::work_verify_manifest::{
    list_base_manifests, load_base_manifest, resolve_base,
};

const DEFAULT_CODE_GRAPH_DELTA_TIMEOUT_SECONDS: f64 = 0.5;
const DEFAULT_GRAPH_CAPTURE_TIMEOUT_SECONDS: f64 = 10.0;
const CODE_GRAPH_DELTA_TIMEOUT_KEY: &str = "code_graph_delta_timeout_seconds";
const DEFAULT_CAPTURE_BEFORE_RETRY: &str = "warn";
const DEFAULT_CAPTURE_ARTIFACT_ID: &str = "brigade-work";
pub(super) const AUTO_CAPTURE: &str = "auto";
const MAX_STATE_BYTES: u64 = 1_048_576;
const MAX_STATES_SCANNED: usize = 512;

const ADHOC_SCOREABILITY_REMEDIATION: &str = "ad-hoc --command/--argv-json receipts are audit-only evidence and never score an artifact; \
run `brigade work verify run --manifest <id>` against a manifest tracked under \
verify/manifests/ to produce a scoreable receipt";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum CaptureKind {
    #[default]
    #[value(name = "skill")]
    Skill,
    #[value(name = "card")]
    Card,
}

impl CaptureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Skill => "skill",
            Self::Card => "card",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CapturePlan {
    pub artifact_ids: Vec<String>,
    pub artifact_kind: CaptureKind,
    pub observed: bool,
    pub session_fingerprint: Option<String>,
    pub stderr_notes: Vec<String>,
}

impl CapturePlan {
    pub fn primary_artifact_id(&self) -> &str {
        self.artifact_ids
            .first()
            .map(String::as_str)
            .unwrap_or(DEFAULT_CAPTURE_ARTIFACT_ID)
    }
}

pub(super) struct CaptureOutcomeOutput {
    pub stdout_lines: Vec<String>,
    pub stderr_lines: Vec<String>,
    pub had_error: bool,
}

fn read_workspace_config(target: &Path) -> Result<Option<JsonMap<String, JsonValue>>, String> {
    let canonical = target.join(".brigade").join("config.json");
    let legacy = target.join(".solo-mise").join("config.json");
    let path = if canonical.is_file() {
        canonical
    } else if legacy.is_file() {
        legacy
    } else {
        return Ok(None);
    };
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let trimmed = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let parsed: JsonValue = serde_json::from_str(trimmed)
        .map_err(|err| format!("invalid JSON in {}: {err}", path.display()))?;
    let Some(obj) = parsed.as_object() else {
        return Err(format!("{} must contain a JSON object", path.display()));
    };
    Ok(Some(obj.clone()))
}

pub(super) fn resolve_code_graph_timeout(
    target: &Path,
    cli_override: Option<f64>,
) -> Result<(f64, f64), String> {
    if let Some(value) = cli_override {
        if !value.is_finite() || value <= 0.0 {
            return Err("--code-graph-timeout must be a positive number".to_string());
        }
        return Ok((value, value));
    }
    let Some(cfg) = read_workspace_config(target)? else {
        return Ok((
            DEFAULT_CODE_GRAPH_DELTA_TIMEOUT_SECONDS,
            DEFAULT_GRAPH_CAPTURE_TIMEOUT_SECONDS,
        ));
    };
    if let Some(val) = cfg.get(CODE_GRAPH_DELTA_TIMEOUT_KEY) {
        if val.is_boolean() {
            return Err(format!(
                "{CODE_GRAPH_DELTA_TIMEOUT_KEY} must be a positive number"
            ));
        }
        let Some(num) = val.as_f64() else {
            return Err(format!(
                "{CODE_GRAPH_DELTA_TIMEOUT_KEY} must be a positive number"
            ));
        };
        if !num.is_finite() || num <= 0.0 {
            return Err(format!(
                "{CODE_GRAPH_DELTA_TIMEOUT_KEY} must be a positive number"
            ));
        }
        return Ok((num, num));
    }
    Ok((
        DEFAULT_CODE_GRAPH_DELTA_TIMEOUT_SECONDS,
        DEFAULT_GRAPH_CAPTURE_TIMEOUT_SECONDS,
    ))
}

pub(super) fn resolve_capture_before_retry(target: &Path) -> Result<String, String> {
    let Some(cfg) = read_workspace_config(target)? else {
        return Ok(DEFAULT_CAPTURE_BEFORE_RETRY.to_string());
    };
    let Some(val) = cfg.get("capture_before_retry") else {
        return Ok(DEFAULT_CAPTURE_BEFORE_RETRY.to_string());
    };
    let Some(raw) = val.as_str() else {
        return Err("capture_before_retry must be one of: warn, block, off".to_string());
    };
    let mode = raw.trim().to_ascii_lowercase();
    if matches!(mode.as_str(), "warn" | "block" | "off") {
        Ok(mode)
    } else {
        Err("capture_before_retry must be one of: warn, block, off".to_string())
    }
}

fn validate_artifact_id(value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("artifact_id cannot be empty".to_string());
    }
    if trimmed != value {
        return Err(format!(
            "artifact_id must not have leading/trailing whitespace: {value:?}"
        ));
    }
    if trimmed == "." || trimmed == ".." {
        return Err(format!("invalid artifact_id: {value:?}"));
    }
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(format!("invalid artifact_id: {value:?}"));
    }
    Ok(())
}

fn is_hex_fingerprint(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hash_session_id(raw: &str) -> String {
    let payload = work_json_object([("claude_session_id", WorkJsonValue::str(raw))]);
    let digest = sha256_hex(payload.to_compact().as_bytes());
    digest.get(0..16).unwrap_or(&digest).to_string()
}

fn session_fingerprint_from_env() -> Option<String> {
    if let Ok(explicit) = std::env::var("BRIGADE_CLAUDE_SESSION") {
        if !explicit.is_empty() {
            return is_hex_fingerprint(&explicit).then_some(explicit);
        }
    }
    if std::env::var("BRIGADE_RUN_ID")
        .ok()
        .is_some_and(|v| !v.is_empty())
    {
        return None;
    }
    if let Some(fp) = claude_session_fingerprint() {
        return Some(fp);
    }
    if std::env::var("CLAUDE_CODE_SESSION_ID")
        .ok()
        .is_some_and(|v| !v.is_empty())
    {
        return None;
    }
    std::env::var("BRIGADE_AGENT_SESSION")
        .ok()
        .filter(|v| is_hex_fingerprint(v))
}

fn skill_id_from_read_path(item: &str) -> Option<String> {
    if item.starts_with('/') || item.starts_with('\\') {
        return None;
    }
    let bytes = item.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return None;
    }
    let normalized = item.replace('\\', "/");
    let mut parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    while parts.first() == Some(&".") {
        parts.remove(0);
    }
    let folded: Vec<String> = parts.iter().map(|p| p.to_ascii_lowercase()).collect();
    let skill_id = if parts.len() == 4
        && parts[0].starts_with('.')
        && folded[0] != ".brigade"
        && folded[1] == "skills"
    {
        parts[2]
    } else if parts.len() == 5
        && folded[0] == ".brigade"
        && folded[1] == "skills"
        && folded[2] == "registry"
    {
        parts[3]
    } else {
        return None;
    };
    if folded.last().map(String::as_str) != Some("skill.md") || matches!(skill_id, "" | "." | "..")
    {
        return None;
    }
    Some(skill_id.to_string())
}

fn known_skill_names(root: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut scan_dir = |dir: PathBuf| {
        let Ok(entries) = fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            if child.is_dir() && child.join("SKILL.md").is_file() {
                if let Some(name) = child.file_name().and_then(|n| n.to_str()) {
                    names.insert(name.to_string());
                }
            }
        }
    };
    scan_dir(root.join(".brigade").join("skills").join("registry"));
    scan_dir(root.join(".brigade").join("skills"));
    scan_dir(root.join(".claude").join("skills"));
    scan_dir(root.join(".codex").join("skills"));
    scan_dir(root.join("skills"));
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') && name != ".brigade" && path.is_dir() {
                scan_dir(path.join("skills"));
            }
        }
    }
    names
}

fn state_matches(state: &JsonMap<String, JsonValue>, fingerprint: &str) -> bool {
    if state.get("session_fingerprint").and_then(JsonValue::as_str) != Some(fingerprint) {
        return false;
    }
    match state.get("session_id") {
        None | Some(JsonValue::Null) => true,
        Some(JsonValue::String(id)) => hash_session_id(id) == fingerprint,
        _ => false,
    }
}

fn invoked_skill_names(state: &JsonMap<String, JsonValue>) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["skill_invocations", "invoked_skills"] {
        let Some(items) = state.get(key).and_then(JsonValue::as_array) else {
            continue;
        };
        for item in items {
            if let Some(s) = item.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    out.push(trimmed.to_string());
                }
            } else if let Some(obj) = item.as_object() {
                for field in ["skill", "name", "skill_name"] {
                    if let Some(s) = obj.get(field).and_then(JsonValue::as_str) {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            out.push(trimmed.to_string());
                            break;
                        }
                    }
                }
            }
        }
    }
    out
}

fn read_hook_session_states(root: &Path) -> Vec<JsonMap<String, JsonValue>> {
    let dir = root
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("sessions");
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut candidates: Vec<(u128, String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".json") {
            continue;
        }
        let Ok(cmeta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if cmeta.file_type().is_symlink() || !cmeta.is_file() || cmeta.len() > MAX_STATE_BYTES {
            continue;
        }
        let mtime = cmeta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        candidates.push((mtime, name.to_string(), path));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    candidates.truncate(MAX_STATES_SCANNED);

    let mut out = Vec::new();
    for (_, _, path) in candidates {
        let Ok(raw) = fs::read(&path) else {
            continue;
        };
        if raw.len() as u64 > MAX_STATE_BYTES {
            continue;
        }
        let Ok(JsonValue::Object(obj)) = serde_json::from_slice::<JsonValue>(&raw) else {
            continue;
        };
        out.push(obj);
    }
    out
}

fn resolve_observed_skill_ids(target: &Path, fingerprint: &str) -> Vec<String> {
    let mut roots = vec![target.to_path_buf()];
    if let Ok(hook_target) = std::env::var("BRIGADE_CLAUDE_SESSION_TARGET") {
        let p = PathBuf::from(&hook_target);
        if p.is_absolute() && p.is_dir() {
            let resolved = brigade_memory::fsio::resolve(&p);
            if !roots.contains(&resolved) {
                roots.push(resolved);
            }
        }
    }

    let mut known: BTreeMap<String, String> = BTreeMap::new();
    for root in &roots {
        for name in known_skill_names(root) {
            known.entry(name.to_ascii_lowercase()).or_insert(name);
        }
    }
    if known.is_empty() {
        return Vec::new();
    }

    for root in &roots {
        for state in read_hook_session_states(root) {
            if !state_matches(&state, fingerprint) {
                continue;
            }
            let mut named: Vec<String> = Vec::new();
            if let Some(reads) = state.get("read_files").and_then(JsonValue::as_array) {
                for item in reads {
                    if let Some(s) = item.as_str() {
                        if let Some(id) = skill_id_from_read_path(s) {
                            named.push(id);
                        }
                    }
                }
            }
            named.extend(invoked_skill_names(&state));
            let mut resolved = Vec::new();
            let mut seen = BTreeSet::new();
            for name in named {
                if let Some(canonical) = known.get(&name.to_ascii_lowercase()) {
                    if seen.insert(canonical.clone()) {
                        resolved.push(canonical.clone());
                    }
                }
            }
            if !resolved.is_empty() {
                return resolved;
            }
            break;
        }
    }
    Vec::new()
}

pub(crate) fn resolve_capture_plan(
    target: &Path,
    capture: Option<&str>,
    capture_kind: CaptureKind,
) -> Result<Option<CapturePlan>, String> {
    let Some(raw) = capture else {
        return Ok(None);
    };
    if raw == AUTO_CAPTURE {
        let fp = session_fingerprint_from_env();
        if let Some(ref fingerprint) = fp {
            let ids = resolve_observed_skill_ids(target, fingerprint);
            if !ids.is_empty() {
                return Ok(Some(CapturePlan {
                    artifact_ids: ids,
                    artifact_kind: CaptureKind::Skill,
                    observed: true,
                    session_fingerprint: fp,
                    stderr_notes: Vec::new(),
                }));
            }
        }
        let in_claude = std::env::var("CLAUDECODE")
            .ok()
            .is_some_and(|v| !v.is_empty())
            && std::env::var("BRIGADE_RUN_ID")
                .ok()
                .is_none_or(|v| v.is_empty());
        let hint = if in_claude && fp.is_none() {
            "; no single Claude session identity was found, so rerun the verify command the hook printed"
        } else {
            ""
        };
        let note = format!(
            "outcome capture: auto found no skill read in this session; capturing against {DEFAULT_CAPTURE_ARTIFACT_ID} (caller typed){hint}"
        );
        return Ok(Some(CapturePlan {
            artifact_ids: vec![DEFAULT_CAPTURE_ARTIFACT_ID.to_string()],
            artifact_kind: CaptureKind::Skill,
            observed: false,
            session_fingerprint: None,
            stderr_notes: vec![note],
        }));
    }
    validate_artifact_id(raw)?;
    Ok(Some(CapturePlan {
        artifact_ids: vec![raw.to_string()],
        artifact_kind: capture_kind,
        observed: false,
        session_fingerprint: None,
        stderr_notes: Vec::new(),
    }))
}

fn normalize_command_identity(cmd: &str) -> String {
    match super::split_verify_command(cmd) {
        Ok(parts) if !parts.is_empty() => parts
            .iter()
            .map(|tok| shlex_quote(tok))
            .collect::<Vec<_>>()
            .join(" "),
        _ => cmd.trim().to_string(),
    }
}

fn receipt_planned_identity(receipt: &JsonMap<String, JsonValue>) -> Option<Vec<String>> {
    if let Some(planned) = receipt
        .get("planned_commands")
        .and_then(JsonValue::as_array)
    {
        let mut out = Vec::with_capacity(planned.len());
        for item in planned {
            if let Some(s) = item.as_str() {
                out.push(normalize_command_identity(s));
            }
        }
        if !out.is_empty() {
            return Some(out);
        }
    }
    let commands = receipt.get("commands").and_then(JsonValue::as_array)?;
    let mut out = Vec::new();
    for item in commands {
        if let Some(cmd) = item
            .as_object()
            .and_then(|o| o.get("command"))
            .and_then(JsonValue::as_str)
        {
            out.push(normalize_command_identity(cmd));
        }
    }
    (!out.is_empty()).then_some(out)
}

fn receipt_has_outcome_capture(target: &Path, receipt: &JsonMap<String, JsonValue>) -> bool {
    let Ok(workspace) = Workspace::open(target) else {
        return false;
    };
    let records = load_records(&workspace);
    let Some(run_path) = receipt.get("path").and_then(JsonValue::as_str) else {
        return false;
    };
    let receipt_file = PathBuf::from(run_path).join("receipt.json");
    let rel_ref = format_evidence_ref(target, &receipt_file);
    let resolved_file = brigade_memory::fsio::resolve(&receipt_file);
    for record in records {
        if record.evidence_ref == rel_ref {
            return true;
        }
        let rec_path = Path::new(&record.evidence_ref);
        let full = if rec_path.is_absolute() {
            rec_path.to_path_buf()
        } else {
            target.join(rec_path)
        };
        if brigade_memory::fsio::resolve(&full) == resolved_file {
            return true;
        }
    }
    false
}

fn receipt_is_observed(receipt: &JsonMap<String, JsonValue>) -> bool {
    receipt
        .get("outcome_capture")
        .and_then(JsonValue::as_object)
        .and_then(|c| c.get("attribution_source"))
        .and_then(JsonValue::as_str)
        == Some("session_observed")
}

fn receipt_capture_artifact_id(receipt: &JsonMap<String, JsonValue>) -> Option<String> {
    receipt
        .get("outcome_capture")
        .and_then(JsonValue::as_object)
        .and_then(|c| c.get("artifact_id"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(super) fn enforce_capture_before_retry(
    target: &Path,
    planned_display: &[String],
    mode: &str,
    capture_plan: Option<&CapturePlan>,
) -> Result<Option<String>, String> {
    if mode == "off" {
        return Ok(None);
    }
    let planned_identity: Vec<String> = planned_display
        .iter()
        .map(|s| normalize_command_identity(s))
        .collect();
    let Ok(receipts) = collect_verify_receipts(target) else {
        return Ok(None);
    };
    let mut uncaptured_failed: Option<JsonMap<String, JsonValue>> = None;
    for receipt in receipts {
        if receipt.get("status").and_then(JsonValue::as_str) == Some("busy") {
            continue;
        }
        let receipt_matches = match receipt_planned_identity(&receipt) {
            Some(ref prev) if prev == &planned_identity => true,
            Some(ref prev)
                if receipt.get("blood_run").is_some()
                    && prev.len() == planned_identity.len() + 1
                    && prev[..planned_identity.len()] == planned_identity[..] =>
            {
                true
            }
            _ => false,
        };
        if !receipt_matches {
            continue;
        }
        if receipt.get("status").and_then(JsonValue::as_str) != Some("failed") {
            break;
        }
        if receipt_has_outcome_capture(target, &receipt) {
            break;
        }
        uncaptured_failed = Some(receipt);
        break;
    }
    let Some(failed) = uncaptured_failed else {
        return Ok(None);
    };
    let current_is_observed = capture_plan.is_some_and(|p| p.observed);
    let artifact_id = if receipt_is_observed(&failed) || current_is_observed {
        AUTO_CAPTURE.to_string()
    } else if let Some(prev_id) = receipt_capture_artifact_id(&failed) {
        prev_id
    } else if let Some(plan) = capture_plan {
        plan.primary_artifact_id().to_string()
    } else {
        DEFAULT_CAPTURE_ARTIFACT_ID.to_string()
    };
    let run_id = failed
        .get("run_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let message = format!(
        "brigade outcome capture {} --run-id {}",
        shlex_quote(&artifact_id),
        shlex_quote(run_id)
    );
    if mode == "block" {
        Err(format!("error: {message}"))
    } else {
        Ok(Some(format!("warning: {message}")))
    }
}

pub(super) fn stamp_outcome_capture(
    receipt: &mut JsonMap<String, JsonValue>,
    plan: Option<&CapturePlan>,
) {
    let Some(plan) = plan else {
        return;
    };
    let mut obj = JsonMap::new();
    obj.insert(
        "artifact_id".into(),
        JsonValue::String(plan.primary_artifact_id().to_string()),
    );
    obj.insert(
        "artifact_kind".into(),
        JsonValue::String(plan.artifact_kind.as_str().to_string()),
    );
    if plan.observed {
        obj.insert(
            "attribution_source".into(),
            JsonValue::String("session_observed".to_string()),
        );
        obj.insert(
            "observed_artifact_ids".into(),
            JsonValue::Array(
                plan.artifact_ids
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        obj.insert(
            "session_fingerprint".into(),
            plan.session_fingerprint
                .clone()
                .map(JsonValue::String)
                .unwrap_or(JsonValue::Null),
        );
    }
    receipt.insert("outcome_capture".into(), JsonValue::Object(obj));
}

pub(super) fn stamp_producer_work_session_id(
    target: &Path,
    receipt: &mut JsonMap<String, JsonValue>,
) {
    let session_id =
        Workspace::open(target)
            .ok()
            .and_then(|ws| match inspect_active_pointer(&ws) {
                ActivePointer::Valid { id, .. } => Some(id),
                _ => None,
            });
    receipt.insert(
        "producer_work_session_id".into(),
        session_id.map(JsonValue::String).unwrap_or(JsonValue::Null),
    );
}

fn format_evidence_ref(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| path.display().to_string())
}

fn safe_receipt_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains("..")
        && !id.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
}

fn read_confined_regular_file(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn canonical_verify_receipt_path(
    root: &Path,
    initial_path: &Path,
    initial_payload: &JsonMap<String, JsonValue>,
) -> PathBuf {
    let verify_root = root.join(".brigade").join("work").join("verify-runs");
    let mut current_path = initial_path.to_path_buf();
    let mut current_payload = initial_payload.clone();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    loop {
        let Some(reused) = current_payload
            .get("reused_from")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return current_path;
        };
        if !seen.insert(reused.to_string()) || !safe_receipt_id(reused) {
            return current_path;
        }
        let run_dir = verify_root.join(reused);
        let Ok(dir_meta) = fs::symlink_metadata(&run_dir) else {
            return run_dir.join("receipt.json");
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return current_path;
        }
        let next_path = run_dir.join("receipt.json");
        let Some(raw) = read_confined_regular_file(&next_path, MAX_STATE_BYTES) else {
            return current_path;
        };
        let Ok(JsonValue::Object(next_payload)) = serde_json::from_str::<JsonValue>(&raw) else {
            return next_path;
        };
        current_path = next_path;
        current_payload = next_payload;
    }
}

fn contained_under(root: &Path, candidate: &Path) -> Option<PathBuf> {
    let canonical_root = fs::canonicalize(root).ok()?;
    let resolved = fs::canonicalize(candidate).ok()?;
    if !resolved.is_file() || !resolved.starts_with(&canonical_root) {
        return None;
    }
    Some(resolved)
}

fn resolve_artifact_file(root: &Path, kind: CaptureKind, artifact_id: &str) -> Option<PathBuf> {
    if !safe_receipt_id(artifact_id) {
        return None;
    }
    match kind {
        CaptureKind::Skill => {
            let candidates = [
                root.join(".claude")
                    .join("skills")
                    .join(artifact_id)
                    .join("SKILL.md"),
                root.join(".codex")
                    .join("skills")
                    .join(artifact_id)
                    .join("SKILL.md"),
                root.join(".brigade")
                    .join("skills")
                    .join("registry")
                    .join(artifact_id)
                    .join("SKILL.md"),
                root.join(".brigade")
                    .join("skills")
                    .join(artifact_id)
                    .join("SKILL.md"),
                root.join("skills").join(artifact_id).join("SKILL.md"),
            ];
            candidates
                .into_iter()
                .find_map(|p| contained_under(root, &p).map(|_| p))
        }
        CaptureKind::Card => {
            let card = root
                .join("memory")
                .join("cards")
                .join(format!("{artifact_id}.md"));
            contained_under(root, &card).map(|_| card)
        }
    }
}

fn collect_bundle_files(skill_root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), ".DS_Store" | "skill.json") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Some(resolved) = contained_under(skill_root, &path) {
                if resolved.is_file() {
                    out.push(path);
                }
            }
            continue;
        }
        if meta.is_dir() {
            collect_bundle_files(skill_root, &path, out);
        } else if meta.is_file() && contained_under(skill_root, &path).is_some() {
            out.push(path);
        }
    }
}

fn skill_bundle_fingerprint(skill_dir: &Path) -> Option<String> {
    let skill_root = fs::canonicalize(skill_dir).ok()?;
    let mut files = Vec::new();
    collect_bundle_files(&skill_root, skill_dir, &mut files);
    if files.is_empty() {
        return None;
    }
    let mut rel_files: Vec<(Vec<String>, String, PathBuf)> = files
        .into_iter()
        .filter_map(|p| {
            let rel = p.strip_prefix(skill_dir).ok()?;
            let parts: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            let rel_posix = parts.join("/");
            Some((parts, rel_posix, p))
        })
        .collect();
    // Sort by path-component tuple to match Python's `sorted(Path.rglob("*"))`.
    rel_files.sort_by(|a, b| a.0.cmp(&b.0));
    if rel_files.len() == 1 && rel_files[0].1 == "SKILL.md" {
        let bytes = fs::read(&rel_files[0].2).ok()?;
        return Some(sha256_hex(&bytes));
    }
    let mut buf = Vec::new();
    for (_, rel_posix, path) in rel_files {
        let bytes = fs::read(&path).ok()?;
        let file_hex = sha256_hex(&bytes);
        buf.extend_from_slice(rel_posix.as_bytes());
        buf.push(0);
        buf.extend_from_slice(file_hex.as_bytes());
        buf.push(0);
    }
    Some(sha256_hex(&buf))
}

fn extract_wiki_link_stems(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'[' && bytes[i + 1] == b'[' {
            let start = i + 2;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'[' && bytes[j] != b']' && bytes[j] != b'\n' {
                j += 1;
            }
            if j > start && j + 1 < bytes.len() && bytes[j] == b']' && bytes[j + 1] == b']' {
                let raw = &text[start..j];
                let body = raw
                    .split('|')
                    .next()
                    .unwrap_or("")
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim();
                let stripped = body.strip_prefix("cards/").unwrap_or(body);
                let stem = stripped.strip_suffix(".md").unwrap_or(stripped).trim();
                if !stem.is_empty() && !stem.contains('/') && !stem.contains('\\') {
                    out.push(stem.to_ascii_lowercase());
                }
                i = j + 2;
                continue;
            }
            i = start;
            continue;
        }
        i += 1;
    }
    out
}

fn card_fingerprint(card_path: &Path) -> Option<String> {
    let cards_dir = card_path.parent()?;
    let cards_root = fs::canonicalize(cards_dir).ok()?;
    contained_under(&cards_root, card_path)?;
    let self_bytes = fs::read(card_path).ok()?;
    let root_stem = card_path.file_stem()?.to_str()?;

    let mut stem_by_lower: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    if let Ok(entries) = fs::read_dir(cards_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("md")
                && contained_under(&cards_root, &p).is_some()
            {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    stem_by_lower.insert(stem.to_ascii_lowercase(), stem.to_string());
                }
            }
        }
    }

    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(root_stem.to_ascii_lowercase());
    let mut reached: BTreeSet<String> = BTreeSet::new();
    let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    queue.push_back(root_stem.to_string());

    while let Some(cur_stem) = queue.pop_front() {
        let cur_path = cards_dir.join(format!("{cur_stem}.md"));
        let Ok(text) = fs::read_to_string(&cur_path) else {
            continue;
        };
        for slug in extract_wiki_link_stems(&text) {
            if !visited.insert(slug.clone()) {
                continue;
            }
            if let Some(actual) = stem_by_lower.get(&slug) {
                reached.insert(actual.clone());
                queue.push_back(actual.clone());
            }
        }
    }

    if reached.is_empty() {
        return Some(sha256_hex(&self_bytes));
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(sha256_hex(&self_bytes).as_bytes());
    buf.push(0);
    for stem in reached {
        let linked = cards_dir.join(format!("{stem}.md"));
        if contained_under(&cards_root, &linked).is_none() {
            continue;
        }
        let linked_bytes = fs::read(&linked).ok()?;
        buf.extend_from_slice(stem.as_bytes());
        buf.push(0);
        buf.extend_from_slice(sha256_hex(&linked_bytes).as_bytes());
        buf.push(0);
    }
    Some(sha256_hex(&buf))
}

fn artifact_fingerprint(artifact_file: &Path, kind: CaptureKind) -> Option<String> {
    match kind {
        CaptureKind::Skill => skill_bundle_fingerprint(artifact_file.parent()?),
        CaptureKind::Card => card_fingerprint(artifact_file),
    }
}

fn verify_signal_from_status(status: &str) -> i64 {
    match status {
        "completed" => 1,
        "failed" | "timed_out" => -1,
        _ => 0,
    }
}

pub(super) fn capture_run_outcomes(
    target: &Path,
    receipt: &JsonMap<String, JsonValue>,
    plan: &CapturePlan,
) -> CaptureOutcomeOutput {
    let mut stdout_lines = Vec::new();
    let mut stderr_lines = Vec::new();
    let mut had_error = false;

    let workspace = match Workspace::open(target) {
        Ok(ws) => ws,
        Err(err) => {
            stderr_lines.push(format!("error: {}", err.message));
            return CaptureOutcomeOutput {
                stdout_lines,
                stderr_lines,
                had_error: true,
            };
        }
    };
    let root = workspace.root();
    let Some(run_dir) = receipt.get("path").and_then(JsonValue::as_str) else {
        stderr_lines.push("error: verify receipt missing path".to_string());
        return CaptureOutcomeOutput {
            stdout_lines,
            stderr_lines,
            had_error: true,
        };
    };
    let receipt_ts = receipt
        .get("completed_at")
        .or_else(|| receipt.get("started_at"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| Timestamp::now().isoformat());
    let receipt_path = PathBuf::from(run_dir).join("receipt.json");
    let status = receipt
        .get("status")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let signal_value = verify_signal_from_status(status);
    let own_ref = format_evidence_ref(root, &receipt_path);
    let canonical_path = canonical_verify_receipt_path(root, &receipt_path, receipt);
    let canonical_ref = format_evidence_ref(root, &canonical_path);
    let reused_evidence_ref = (own_ref != canonical_ref).then_some(own_ref);
    let attribution_source = if plan.observed {
        AttributionSource::SessionObserved
    } else {
        AttributionSource::CallerTyped
    };

    for artifact_id in &plan.artifact_ids {
        let artifact_file = resolve_artifact_file(root, plan.artifact_kind, artifact_id);
        if artifact_file.is_none() {
            stderr_lines.push(format!(
                "warning: {} {:?} not found under {}; recording anyway",
                plan.artifact_kind.as_str(),
                artifact_id,
                root.display()
            ));
        }
        let content_fingerprint = artifact_file
            .as_deref()
            .and_then(|p| artifact_fingerprint(p, plan.artifact_kind));
        let record = OutcomeRecord {
            ts: receipt_ts.clone(),
            artifact_kind: plan.artifact_kind.as_str().to_string(),
            artifact_id: artifact_id.clone(),
            task_id: String::new(),
            signal_value,
            source: "verify".to_string(),
            evidence_ref: canonical_ref.clone(),
            reused_evidence_ref: reused_evidence_ref.clone(),
            content_fingerprint,
            attribution_source,
            ..OutcomeRecord::default()
        };
        match append_records(&workspace, std::slice::from_ref(&record)) {
            Ok(digests) => {
                let digest = digests.into_iter().next().unwrap_or_default();
                let sign = if signal_value > 0 {
                    format!("+{signal_value}")
                } else {
                    signal_value.to_string()
                };
                stdout_lines.push(format!(
                    "captured outcome: [{}] {} signal={} source=verify status={} digest={}",
                    plan.artifact_kind.as_str(),
                    artifact_id,
                    sign,
                    status,
                    &digest[..digest.len().min(12)]
                ));
            }
            Err(err) => {
                had_error = true;
                stderr_lines.push(format!("error: {}", err.message));
            }
        }
    }

    CaptureOutcomeOutput {
        stdout_lines,
        stderr_lines,
        had_error,
    }
}

pub(super) fn compute_scoreability_notice(
    target: &Path,
    receipt: &JsonMap<String, JsonValue>,
) -> JsonMap<String, JsonValue> {
    let binding = receipt
        .get("subject_binding")
        .and_then(JsonValue::as_object);
    let (eligible, reason, attributed) = match binding {
        None => (false, "unattributed", false),
        Some(binding_obj) => {
            let binding_mode = binding_obj
                .get("binding_mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let has_identity = ["artifact_kind", "artifact_id", "content_fingerprint"]
                .iter()
                .all(|key| {
                    binding_obj
                        .get(*key)
                        .and_then(JsonValue::as_str)
                        .is_some_and(|s| !s.is_empty())
                });
            let commands_have_role = receipt
                .get("commands")
                .and_then(JsonValue::as_array)
                .is_some_and(|cmds| {
                    !cmds.is_empty()
                        && cmds.iter().all(|c| {
                            c.as_object()
                                .and_then(|o| o.get("check_role"))
                                .and_then(JsonValue::as_str)
                                .is_some_and(|r| !r.is_empty())
                        })
                });
            let has_digest = receipt
                .get("digests")
                .and_then(JsonValue::as_object)
                .and_then(|d| d.get("receipt_sha256"))
                .and_then(JsonValue::as_str)
                .is_some_and(|s| !s.is_empty());
            if !commands_have_role {
                (false, "missing_check_role", true)
            } else if binding_mode == "fixture_eval" {
                let fb_ok = binding_obj
                    .get("fixture_binding")
                    .and_then(JsonValue::as_object)
                    .is_some_and(|fb| {
                        ["manifest_id", "case_id", "check_id"].iter().all(|k| {
                            fb.get(*k)
                                .and_then(JsonValue::as_str)
                                .is_some_and(|s| !s.is_empty())
                        })
                    });
                if !fb_ok {
                    (false, "fixture_binding_incomplete", true)
                } else if !has_identity {
                    (false, "missing_subject_binding", true)
                } else if !has_digest {
                    (false, "missing_receipt_digest", true)
                } else {
                    // Fail closed until full verify_trial.project_trial cryptographic
                    // digest/signature/manifest-binding projection is ported to Rust.
                    (false, "trial_projection_unported", true)
                }
            } else if binding_mode == "patch_backed" {
                let pb_ok = binding_obj
                    .get("patch_binding")
                    .and_then(JsonValue::as_object)
                    .is_some_and(|pb| {
                        pb.get("subject_path")
                            .and_then(JsonValue::as_str)
                            .is_some_and(|s| !s.is_empty())
                            && pb
                                .get("subject_hash")
                                .and_then(JsonValue::as_str)
                                .is_some_and(|s| !s.is_empty())
                    });
                let producer_ok = binding_obj
                    .get("producer_binding")
                    .and_then(JsonValue::as_object)
                    .is_some();
                if !pb_ok {
                    (false, "patch_binding_incomplete", true)
                } else if !producer_ok {
                    (false, "producer_session_missing", true)
                } else if !has_identity {
                    (false, "missing_subject_binding", true)
                } else if !has_digest {
                    (false, "missing_receipt_digest", true)
                } else {
                    (false, "trial_projection_unported", true)
                }
            } else {
                (false, "missing_subject_binding", true)
            }
        }
    };

    let mut notice = JsonMap::new();
    notice.insert("eligible".into(), JsonValue::Bool(eligible));
    notice.insert("reason".into(), JsonValue::String(reason.to_string()));
    notice.insert("attributed".into(), JsonValue::Bool(attributed));
    if eligible {
        notice.insert(
            "registered_manifest_ids".into(),
            JsonValue::Array(Vec::new()),
        );
        notice.insert("manifest_base_unresolved".into(), JsonValue::Null);
        notice.insert("remediation".into(), JsonValue::Null);
        return notice;
    }

    let base = resolve_base(target, "HEAD");
    let mut manifest_ids = Vec::new();
    let mut base_unresolved = JsonValue::Null;
    if base.commit.is_some() {
        if let Ok(paths) = list_base_manifests(target, &base) {
            for rel_path in paths {
                if let Ok(entry) = load_base_manifest(target, &rel_path, &base) {
                    if let Some(id) = entry
                        .payload
                        .get("manifest_id")
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        manifest_ids.push(id.to_string());
                    }
                }
            }
            manifest_ids.sort();
            manifest_ids.dedup();
        }
    } else if base.status != "not_git" {
        base_unresolved = json!({
            "tried": base.reference.as_deref().unwrap_or("origin/HEAD"),
            "remediation": base.message.as_deref().unwrap_or("set BRIGADE_VERIFY_BASE_REF or add an origin default branch"),
        });
    }

    notice.insert(
        "registered_manifest_ids".into(),
        JsonValue::Array(manifest_ids.into_iter().map(JsonValue::String).collect()),
    );
    notice.insert("manifest_base_unresolved".into(), base_unresolved);
    notice.insert(
        "remediation".into(),
        JsonValue::String(ADHOC_SCOREABILITY_REMEDIATION.to_string()),
    );
    notice
}

pub(super) fn format_scoreability_notice(notice: &JsonMap<String, JsonValue>) -> Vec<String> {
    if notice.get("eligible").and_then(JsonValue::as_bool) == Some(true) {
        return vec!["scoreable: yes".to_string()];
    }
    let reason = notice
        .get("reason")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown");
    let mut lines = vec![format!(
        "warning: scoreable: no (reason={reason}); this receipt cannot score the captured artifact"
    )];
    if let Some(remediation) = notice.get("remediation").and_then(JsonValue::as_str) {
        lines.push(format!("  {remediation}"));
    }
    let manifest_ids: Vec<&str> = notice
        .get("registered_manifest_ids")
        .and_then(JsonValue::as_array)
        .map(|arr| arr.iter().filter_map(JsonValue::as_str).collect())
        .unwrap_or_default();
    if !manifest_ids.is_empty() {
        lines.push(format!(
            "  registered manifests: {}",
            manifest_ids.join(", ")
        ));
    } else if let Some(unresolved) = notice
        .get("manifest_base_unresolved")
        .and_then(JsonValue::as_object)
    {
        let tried = unresolved
            .get("tried")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let remediation = unresolved
            .get("remediation")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        lines.push(format!(
            "  registered manifests: base unresolved; tried {tried}; {remediation}"
        ));
    } else {
        lines.push(
            "  registered manifests: none tracked under verify/manifests/ in this target"
                .to_string(),
        );
    }
    lines
}
