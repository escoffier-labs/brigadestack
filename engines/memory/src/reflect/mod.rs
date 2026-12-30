//! Local reflection pipeline and CLI surface (`memory_reflect.py`).

pub mod candidates;
pub mod evidence;
pub mod io;
pub mod policy;
pub mod preflight;
pub mod propose;
pub mod schedule;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde_json::{Map, Value, json};

use crate::hub_search::load_workspace_hub_settings;
use crate::pyjson::{Style, dumps_utf8};
use crate::pytime::parse_timestamp_micros;

use self::candidates::{CandidateError, configuration, generate, read_cards};
use self::evidence::EvidenceLog;
use self::io::ReflectIoError;

pub const ROOT: &str = ".brigade/memory/reflect/runs";
pub const DEFAULT_LIMIT: usize = 20;
pub const MAX_LIMIT: usize = 100;
pub const RETAIN_RUNS: usize = 50;
pub const RETAIN_DAYS: i64 = 30;

static RUN_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{8}-\d{6}-\d{6}-[0-9a-f]{8}$").expect("run name regex"));
static CANDIDATE_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^candidate-[0-9a-f]{24}$").expect("candidate id regex"));

#[derive(Debug, Clone)]
pub struct ReflectCommandResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl ReflectCommandResult {
    fn err(exit_code: i32, stderr: String) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr,
        }
    }

    fn from_payload(payload: &Value, command: &str, dry_run: bool, json_output: bool) -> Self {
        let exit_code = match payload.get("status").and_then(Value::as_str) {
            Some("failed") => 1,
            Some("refused") => 2,
            _ => 0,
        };
        let stdout = if json_output {
            format!("{}\n", dumps_utf8(payload, Style::Indent2))
        } else {
            format_human(payload, command, dry_run)
        };
        Self {
            exit_code,
            stdout,
            stderr: String::new(),
        }
    }
}

fn terminal_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let cp = ch as u32;
        if ((cp < 32) || (127..=159).contains(&cp)) && ch != '\n' && ch != '\r' && ch != '\t' {
            out.push_str(&format!("\\x{cp:02x}"));
        } else {
            out.push(ch);
        }
    }
    out
}

fn format_human(payload: &Value, command: &str, dry_run: bool) -> String {
    let mut out = String::new();
    let status = payload
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| payload.get("kind").and_then(Value::as_str))
        .unwrap_or("ok");
    out.push_str(&format!("memory reflect: {status}\n"));
    if let Some(err) = payload.get("error").and_then(Value::as_str) {
        out.push_str(&terminal_text(&format!("error: {err}\n")));
        if let Some(reason) = payload.get("reason").and_then(Value::as_str) {
            out.push_str(&terminal_text(&format!("reason: {reason}\n")));
        }
    }
    if command == "propose" {
        if let Some(id) = payload.get("id").and_then(Value::as_str) {
            let digest = payload.get("digest").and_then(Value::as_str).unwrap_or("");
            out.push_str(&terminal_text(&format!("{id} digest: {digest}\n")));
            if let Some(diff) = payload.get("diff").and_then(Value::as_str) {
                out.push_str(&terminal_text(diff));
                if !diff.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
    }
    if payload.get("latest_run").is_some() {
        out.push_str(&dumps_utf8(payload, Style::Indent2));
        out.push('\n');
    }
    let cands: Vec<&Value> = if let Some(arr) = payload.get("candidates").and_then(Value::as_array)
    {
        arr.iter().collect()
    } else if payload.get("candidate_id").is_some() {
        vec![payload]
    } else {
        Vec::new()
    };
    for cand in cands {
        let cid = cand
            .get("candidate_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let kind = cand.get("kind").and_then(Value::as_str).unwrap_or("");
        let summary = cand.get("summary").and_then(Value::as_str).unwrap_or("");
        out.push_str(&terminal_text(&format!("{cid} {kind}: {summary}\n")));
        if dry_run || command == "show" {
            if let Some(diff) = cand.get("diff").and_then(Value::as_str) {
                if !diff.is_empty() {
                    out.push_str(&terminal_text(diff));
                    if !diff.ends_with('\n') {
                        out.push('\n');
                    }
                }
            }
        }
    }
    out
}

fn resolve_target(target: &Path) -> Result<PathBuf, String> {
    let p = fs::canonicalize(target).map_err(|e| format!("invalid target directory: {e}"))?;
    if !p.is_dir() {
        return Err("target must be a directory".into());
    }
    Ok(p)
}

fn hub_mode_enabled(target: &Path) -> Result<bool, String> {
    load_workspace_hub_settings(target)
        .map(|s| s.mode != "off")
        .map_err(|e| e.to_string())
}

fn runs_root(target: &Path) -> PathBuf {
    target.join(ROOT)
}

fn read_runs(target: &Path) -> Result<(Vec<Map<String, Value>>, usize), ReflectIoError> {
    let root = runs_root(target);
    if !root.exists() {
        return Ok((Vec::new(), 0));
    }
    io::check_directory(&root, false)?;
    let mut names = Vec::new();
    let entries = fs::read_dir(&root)
        .map_err(|e| ReflectIoError::Io(format!("cannot read reflect runs: {e}")))?;
    for entry in entries {
        let entry = entry.map_err(|e| ReflectIoError::Io(e.to_string()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if RUN_NAME_RE.is_match(&name) {
            names.push(name);
        }
    }
    names.sort();
    names.reverse();
    names.truncate(io::MAX_FILES);

    let mut runs = Vec::new();
    let mut invalid = 0usize;
    for name in names {
        let receipt_path = root.join(&name).join("receipt.json");
        let receipt = match io::read_object(&receipt_path, true) {
            Ok(r) => r,
            Err(ReflectIoError::NotFound(_)) => continue,
            Err(_) => {
                invalid += 1;
                continue;
            }
        };
        let count_ok = receipt
            .get("candidate_count")
            .and_then(Value::as_u64)
            .is_some_and(|c| c <= MAX_LIMIT as u64);
        let run_id_ok = receipt.get("run_id").and_then(Value::as_str) == Some(name.as_str());
        let schema_ok =
            receipt.get("schema").and_then(Value::as_str) == Some("brigade.memory-reflect-run.v1");
        let status_ok = matches!(
            receipt.get("status").and_then(Value::as_str),
            Some("completed" | "failed")
        );
        if !run_id_ok || !schema_ok || !status_ok || !count_ok {
            invalid += 1;
            continue;
        }
        runs.push(receipt);
    }
    Ok((runs, invalid))
}

fn read_run_candidates(
    target: &Path,
    run: &Map<String, Value>,
) -> Result<Vec<Value>, ReflectIoError> {
    let run_id = run
        .get("run_id")
        .and_then(Value::as_str)
        .ok_or_else(|| ReflectIoError::Invalid("missing run_id".into()))?;
    if !RUN_NAME_RE.is_match(run_id) {
        return Err(ReflectIoError::Invalid("invalid run_id".into()));
    }
    let expected_count = run
        .get("candidate_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let path = runs_root(target).join(run_id).join("candidates.jsonl");
    let raw = io::read_text(&path, io::MAX_STATE_BYTES, true, true)?.unwrap_or_default();
    let mut candidates = Vec::new();
    for line in raw.lines() {
        let val: Value = serde_json::from_str(line)
            .map_err(|_| ReflectIoError::Invalid("invalid candidate JSONL line".into()))?;
        candidates.push(val);
    }
    if candidates.len() != expected_count || candidates.len() > MAX_LIMIT {
        return Err(ReflectIoError::Invalid(
            "reflect candidate count mismatch".into(),
        ));
    }
    for cand in &candidates {
        let Some(obj) = cand.as_object() else {
            return Err(ReflectIoError::Invalid(
                "invalid retained reflect candidate".into(),
            ));
        };
        if obj.get("schema").and_then(Value::as_str) != Some("brigade.memory-reflect-candidate.v1")
        {
            return Err(ReflectIoError::Invalid(
                "invalid retained reflect candidate".into(),
            ));
        }
        let stored_id = obj
            .get("candidate_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut content = obj.clone();
        content.remove("candidate_id");
        let expected_id = format!(
            "candidate-{}",
            &io::sha256(&io::json_bytes(&Value::Object(content)))[..24]
        );
        if stored_id != expected_id {
            return Err(ReflectIoError::Invalid(
                "reflect candidate digest mismatch".into(),
            ));
        }
    }
    Ok(candidates)
}

pub fn load_candidate_with_run_id(
    target: &Path,
    candidate_id: &str,
) -> Result<Option<(String, Value)>, ReflectIoError> {
    if !CANDIDATE_ID_RE.is_match(candidate_id) {
        return Err(ReflectIoError::Invalid("invalid candidate id".into()));
    }
    let (runs, _) = read_runs(target)?;
    for run in runs
        .iter()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("completed"))
    {
        let Ok(cands) = read_run_candidates(target, run) else {
            continue;
        };
        let run_id = run
            .get("run_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        for cand in cands {
            if cand.get("candidate_id").and_then(Value::as_str) == Some(candidate_id) {
                return Ok(Some((run_id, cand)));
            }
        }
    }
    Ok(None)
}

pub fn load_candidate(target: &Path, candidate_id: &str) -> Result<Option<Value>, ReflectIoError> {
    Ok(load_candidate_with_run_id(target, candidate_id)?.map(|(_, cand)| cand))
}

#[cfg(unix)]
fn is_safe_prune_file(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe_free_current_uid();
    meta.is_file() && meta.nlink() == 1 && uid.is_none_or(|u| meta.uid() == u)
}

#[cfg(not(unix))]
fn is_safe_prune_file(meta: &fs::Metadata) -> bool {
    meta.is_file()
}

#[cfg(unix)]
fn unsafe_free_current_uid() -> Option<u32> {
    std::fs::metadata("/proc/self")
        .ok()
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
}

fn parse_run_dir_timestamp_micros(name: &str) -> Option<i64> {
    // Format: YYYYMMDD-HHMMSS-UUUUUU-<hex>
    let parts: Vec<&str> = name.split('-').collect();
    if parts.len() != 4 || parts[0].len() != 8 || parts[1].len() != 6 || parts[2].len() != 6 {
        return None;
    }
    let iso = format!(
        "{}-{}-{}T{}:{}:{}.{}Z",
        &parts[0][0..4],
        &parts[0][4..6],
        &parts[0][6..8],
        &parts[1][0..2],
        &parts[1][2..4],
        &parts[1][4..6],
        parts[2],
    );
    parse_timestamp_micros(&iso)
}

fn prune_runs(target: &Path) -> Result<usize, ReflectIoError> {
    const ALLOWED_ARTIFACTS: &[&str] = &["receipt.json", "candidates.jsonl", "automatic.json"];
    const IN_PROGRESS_GRACE_MICROS: i64 = 3600 * 1_000_000;

    let root = runs_root(target);
    if !root.exists() {
        return Ok(0);
    }
    io::check_directory(&root, false)?;
    let (valid_runs, _) = read_runs(target)?;
    let latest_completed_id = valid_runs
        .iter()
        .find(|r| r.get("status").and_then(Value::as_str) == Some("completed"))
        .and_then(|r| r.get("run_id").and_then(Value::as_str))
        .map(String::from);

    let now_micros = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0);
    let cutoff_micros = now_micros - RETAIN_DAYS * 86_400 * 1_000_000;

    let mut names = Vec::new();
    for entry in fs::read_dir(&root)
        .map_err(|e| ReflectIoError::Io(format!("cannot read reflect runs: {e}")))?
    {
        let entry = entry.map_err(|e| ReflectIoError::Io(e.to_string()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !RUN_NAME_RE.is_match(&name) {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| ReflectIoError::Io(format!("cannot stat reflect run: {e}")))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(ReflectIoError::Io(
                "reflect run directory is not a regular directory".into(),
            ));
        }
        names.push(name);
    }
    names.sort();
    names.reverse();

    let mut retained_recent = 0usize;
    let mut pruned = 0usize;
    for name in names {
        let dir = root.join(&name);
        let dir_meta = fs::symlink_metadata(&dir)
            .map_err(|e| ReflectIoError::Io(format!("cannot stat reflect run: {e}")))?;
        let dir_mtime_micros = dir_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_micros() as i64)
            .unwrap_or(0);
        if dir_mtime_micros > now_micros {
            continue;
        }
        let started_micros = parse_run_dir_timestamp_micros(&name);
        if started_micros.is_some_and(|s| s > now_micros) {
            continue;
        }
        let receipt_path = dir.join("receipt.json");
        if !receipt_path.exists() && now_micros - dir_mtime_micros < IN_PROGRESS_GRACE_MICROS {
            continue;
        }
        let over_age = started_micros.is_some_and(|s| s < cutoff_micros);
        let over_count = retained_recent >= RETAIN_RUNS;
        if !over_age && !over_count {
            retained_recent += 1;
            continue;
        }
        if latest_completed_id.as_deref() == Some(name.as_str()) {
            continue;
        }

        // Verify directory contains only allowed safe regular single-link files owned by current UID.
        let mut to_remove = Vec::new();
        for entry in fs::read_dir(&dir)
            .map_err(|e| ReflectIoError::Io(format!("cannot read reflect run dir: {e}")))?
        {
            let entry = entry.map_err(|e| ReflectIoError::Io(e.to_string()))?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !ALLOWED_ARTIFACTS.contains(&fname.as_str()) {
                return Err(ReflectIoError::Io(format!(
                    "unexpected file in reflect run directory: {fname}"
                )));
            }
            let fmeta = fs::symlink_metadata(entry.path())
                .map_err(|e| ReflectIoError::Io(format!("cannot stat reflect artifact: {e}")))?;
            if fmeta.file_type().is_symlink() || !is_safe_prune_file(&fmeta) {
                return Err(ReflectIoError::Io(format!(
                    "unsafe reflect artifact cannot be pruned: {fname}"
                )));
            }
            to_remove.push(entry.path());
        }
        for p in to_remove {
            fs::remove_file(&p)
                .map_err(|e| ReflectIoError::Io(format!("cannot remove reflect artifact: {e}")))?;
        }
        fs::remove_dir(&dir)
            .map_err(|e| ReflectIoError::Io(format!("cannot remove reflect run dir: {e}")))?;
        pruned += 1;
    }
    Ok(pruned)
}

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub target: PathBuf,
    pub scope: Option<String>,
    pub limit: usize,
    pub apply: bool,
    pub dry_run: bool,
    pub hub: bool,
    pub scheduled: bool,
    pub json_output: bool,
}

pub fn run_command(opts: &RunOptions) -> ReflectCommandResult {
    let target = match resolve_target(&opts.target) {
        Ok(t) => t,
        Err(e) => {
            let payload = json!({"status": "refused", "error": e});
            return ReflectCommandResult::from_payload(
                &payload,
                "run",
                opts.dry_run,
                opts.json_output,
            );
        }
    };

    let hub_enabled = match hub_mode_enabled(&target) {
        Ok(v) => v,
        Err(e) => {
            let payload = json!({"status": "refused", "error": e});
            return ReflectCommandResult::from_payload(
                &payload,
                "run",
                opts.dry_run,
                opts.json_output,
            );
        }
    };
    if opts.hub || hub_enabled {
        return ReflectCommandResult::err(
            3,
            "error: memory reflect run --hub (or hub mode != off) is not yet ported to Rust (use Python CLI)\n".into(),
        );
    }

    if opts.limit == 0 || opts.limit > MAX_LIMIT {
        let payload = json!({"status": "refused", "error": "--limit must be from 1 to 100"});
        return ReflectCommandResult::from_payload(&payload, "run", opts.dry_run, opts.json_output);
    }
    if let Some(ref scope) = opts.scope {
        if scope.trim().is_empty() || scope.len() > 1024 || scope.chars().any(|c| (c as u32) < 32) {
            let payload = json!({"status": "refused", "error": "invalid scope"});
            return ReflectCommandResult::from_payload(
                &payload,
                "run",
                opts.dry_run,
                opts.json_output,
            );
        }
    }

    let (run_id, started_at) = io::make_run_id();
    let relative = format!("{ROOT}/{run_id}");
    let receipt_path = format!("{relative}/receipt.json");
    let candidates_path = format!("{relative}/candidates.jsonl");

    let mut payload = Map::new();
    payload.insert("schema".into(), json!("brigade.memory-reflect-run.v1"));
    payload.insert("run_id".into(), json!(run_id));
    payload.insert("started_at".into(), json!(started_at));
    payload.insert(
        "scope".into(),
        match &opts.scope {
            Some(s) => json!(s),
            None => Value::Null,
        },
    );
    payload.insert("limit".into(), json!(opts.limit));
    payload.insert("dry_run".into(), json!(opts.dry_run));
    payload.insert("receipt_path".into(), json!(receipt_path));
    payload.insert("candidates_path".into(), json!(candidates_path));
    payload.insert("candidates".into(), json!([]));
    payload.insert("status".into(), json!("failed"));
    payload.insert("stage".into(), json!("configuration"));
    payload.insert("skipped_cards".into(), json!([]));
    payload.insert("total_candidates".into(), json!(0));
    payload.insert("truncated".into(), json!(false));

    let run_result: Result<(), CandidateError> = (|| {
        let care = configuration(&target)?;
        payload.insert("stage".into(), json!("evidence-log"));
        let ledger = EvidenceLog::load_checked(&target)?;
        let unsupported = ledger.unsupported;
        let invalid_warnings = ledger.invalid_warning_count;
        payload.insert("evidence_log".into(), Value::Object(ledger.summary.clone()));
        if unsupported || invalid_warnings > 0 {
            return Err(CandidateError::Other(
                "evidence log is incomplete or unreadable".into(),
            ));
        }
        payload.insert("stage".into(), json!("cards"));
        let (cards, skipped_cards) = read_cards(&target, &care, &ledger, opts.scope.as_deref())?;
        payload.insert("skipped_cards".into(), Value::Array(skipped_cards));
        payload.insert("stage".into(), json!("candidates"));
        let mut cands = generate(&target, &care, &ledger, &cards)?;
        payload.insert("total_candidates".into(), json!(cands.len()));
        payload.insert("truncated".into(), json!(cands.len() > opts.limit));
        cands.truncate(opts.limit);
        payload.insert("stage".into(), json!("persist"));
        let mut jsonl = Vec::new();
        for c in &cands {
            jsonl.extend_from_slice(&io::json_bytes(c));
        }
        io::write_exclusive(&target.join(&candidates_path), &jsonl)?;
        payload.insert("candidates".into(), Value::Array(cands));
        payload.insert("status".into(), json!("completed"));
        payload.insert("stage".into(), json!("completed"));
        Ok(())
    })();

    if let Err(err) = run_result {
        match err {
            CandidateError::UnsafeState(msg) => {
                // Never write a failure receipt inside a canonical card root.
                let refused = json!({"status": "refused", "error": msg});
                return ReflectCommandResult::from_payload(
                    &refused,
                    "run",
                    opts.dry_run,
                    opts.json_output,
                );
            }
            CandidateError::Other(msg) => {
                payload.insert("error".into(), json!(msg));
            }
        }
    }

    let cand_count = payload
        .get("candidates")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    payload.insert("candidate_count".into(), json!(cand_count));

    let mut receipt = payload.clone();
    receipt.remove("candidates");
    if let Err(e) = io::write_exclusive(
        &target.join(&receipt_path),
        &io::json_bytes(&Value::Object(receipt)),
    ) {
        let refused = json!({"status": "refused", "error": e.to_string()});
        return ReflectCommandResult::from_payload(&refused, "run", opts.dry_run, opts.json_output);
    }

    if prune_runs(&target).is_err() {
        payload.insert(
            "retention_warning".into(),
            json!("reflect history could not be pruned safely"),
        );
    }

    if (opts.apply || opts.scheduled) && !opts.dry_run {
        let cands = payload
            .get("candidates")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let automatic = policy::local_fallback(&target, &cands);
        let auto_val = Value::Array(automatic);
        payload.insert("automatic".into(), auto_val.clone());
        if let Err(e) = io::write_exclusive(
            &target.join(format!("{ROOT}/{run_id}/automatic.json")),
            &io::json_bytes(&auto_val),
        ) {
            let err_payload = json!({"status": "refused", "error": e.to_string()});
            return ReflectCommandResult::from_payload(
                &err_payload,
                "run",
                opts.dry_run,
                opts.json_output,
            );
        }
    }

    ReflectCommandResult::from_payload(
        &Value::Object(payload),
        "run",
        opts.dry_run,
        opts.json_output,
    )
}

pub fn status_command(target: &Path, json_output: bool) -> ReflectCommandResult {
    let target = match resolve_target(target) {
        Ok(t) => t,
        Err(e) => {
            let payload = json!({"status": "refused", "error": e});
            return ReflectCommandResult::from_payload(&payload, "status", false, json_output);
        }
    };
    let (runs, invalid) = match read_runs(&target) {
        Ok(v) => v,
        Err(e) => {
            let payload = json!({"status": "refused", "error": e.to_string()});
            return ReflectCommandResult::from_payload(&payload, "status", false, json_output);
        }
    };
    let latest_run = runs
        .first()
        .cloned()
        .map(Value::Object)
        .unwrap_or(Value::Null);
    let payload = json!({
        "schedule": schedule::schedule_summary(&target),
        "anchoring": schedule::anchoring_status(&target),
        "status": "ok",
        "run_count": runs.len(),
        "invalid_runs": invalid,
        "latest_run": latest_run,
    });
    ReflectCommandResult::from_payload(&payload, "status", false, json_output)
}

pub fn candidates_command(target: &Path, json_output: bool) -> ReflectCommandResult {
    let target = match resolve_target(target) {
        Ok(t) => t,
        Err(e) => {
            let payload = json!({"status": "refused", "error": e});
            return ReflectCommandResult::from_payload(&payload, "candidates", false, json_output);
        }
    };
    let (runs, mut invalid) = match read_runs(&target) {
        Ok(v) => v,
        Err(e) => {
            let payload = json!({"status": "refused", "error": e.to_string()});
            return ReflectCommandResult::from_payload(&payload, "candidates", false, json_output);
        }
    };
    for run in runs
        .iter()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("completed"))
    {
        match read_run_candidates(&target, run) {
            Ok(cands) => {
                let payload = json!({
                    "status": "ok",
                    "run_id": run.get("run_id").cloned().unwrap_or(Value::Null),
                    "candidates": cands,
                    "invalid_runs": invalid,
                });
                return ReflectCommandResult::from_payload(
                    &payload,
                    "candidates",
                    false,
                    json_output,
                );
            }
            Err(_) => {
                invalid += 1;
            }
        }
    }
    let payload = json!({
        "status": "ok",
        "run_id": Value::Null,
        "candidates": [],
        "invalid_runs": invalid,
    });
    ReflectCommandResult::from_payload(&payload, "candidates", false, json_output)
}

pub fn show_command(target: &Path, candidate_id: &str, json_output: bool) -> ReflectCommandResult {
    let target = match resolve_target(target) {
        Ok(t) => t,
        Err(e) => {
            let payload = json!({"status": "refused", "error": e});
            return ReflectCommandResult::from_payload(&payload, "show", false, json_output);
        }
    };
    match load_candidate(&target, candidate_id) {
        Ok(Some(cand)) => ReflectCommandResult::from_payload(&cand, "show", false, json_output),
        Ok(None) => {
            let payload = json!({"status": "refused", "error": "candidate not found"});
            ReflectCommandResult::from_payload(&payload, "show", false, json_output)
        }
        Err(e) => {
            let payload = json!({"status": "refused", "error": e.to_string()});
            ReflectCommandResult::from_payload(&payload, "show", false, json_output)
        }
    }
}

pub fn auto_apply_command(target: &Path, mode: &str, json_output: bool) -> ReflectCommandResult {
    let target = match resolve_target(target) {
        Ok(t) => t,
        Err(e) => {
            let payload = json!({"status": "refused", "error": e});
            return ReflectCommandResult::from_payload(&payload, "auto-apply", false, json_output);
        }
    };
    let enabled = match mode {
        "on" => true,
        "off" => false,
        _ => {
            let payload =
                json!({"status": "refused", "error": format!("invalid auto-apply mode: {mode}")});
            return ReflectCommandResult::from_payload(&payload, "auto-apply", false, json_output);
        }
    };
    match policy::set_enabled(&target, enabled) {
        Ok(pol) => {
            let payload = json!({"status": "ok", "policy": pol});
            ReflectCommandResult::from_payload(&payload, "auto-apply", false, json_output)
        }
        Err(e) => {
            let payload = json!({"status": "refused", "error": e.to_string()});
            ReflectCommandResult::from_payload(&payload, "auto-apply", false, json_output)
        }
    }
}

pub fn propose_command(
    target: &Path,
    candidate_id: &str,
    reason: &str,
    json_output: bool,
) -> ReflectCommandResult {
    let target = match resolve_target(target) {
        Ok(t) => t,
        Err(e) => {
            let payload = json!({"status": "refused", "error": e});
            return ReflectCommandResult::from_payload(&payload, "propose", false, json_output);
        }
    };
    let (run_id, cand) = match load_candidate_with_run_id(&target, candidate_id) {
        Ok(Some(c)) => c,
        Ok(None) => {
            let payload = json!({"status": "refused", "error": "candidate not found"});
            return ReflectCommandResult::from_payload(&payload, "propose", false, json_output);
        }
        Err(e) => {
            let payload = json!({"status": "refused", "error": e.to_string()});
            return ReflectCommandResult::from_payload(&payload, "propose", false, json_output);
        }
    };
    let run_id_opt = if run_id.is_empty() {
        None
    } else {
        Some(run_id.as_str())
    };
    match propose::propose_candidate(&target, &cand, run_id_opt, Some(reason)) {
        Ok(proposal) => {
            ReflectCommandResult::from_payload(&proposal, "propose", false, json_output)
        }
        Err(e) => {
            let payload = json!({"status": "refused", "error": e});
            ReflectCommandResult::from_payload(&payload, "propose", false, json_output)
        }
    }
}

pub fn preflight_command(
    target: &Path,
    candidate_id: &str,
    policy_path: Option<&str>,
    json_output: bool,
) -> ReflectCommandResult {
    let target = match resolve_target(target) {
        Ok(t) => t,
        Err(e) => {
            let payload = json!({"status": "refused", "error": e});
            return ReflectCommandResult::from_payload(&payload, "preflight", false, json_output);
        }
    };
    let payload = preflight::preflight_payload_with_policy(&target, candidate_id, policy_path);
    let exit_code = if payload.get("status").and_then(Value::as_str) == Some("refused") {
        2
    } else {
        0
    };
    let stdout = if json_output {
        format!("{}\n", dumps_utf8(&payload, Style::Indent2))
    } else {
        let st = payload
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("refused");
        let mut out = format!("memory reflect preflight: {st} (diagnostic only, eligible=false)\n");
        if let Some(checks) = payload.get("checks").and_then(Value::as_array) {
            for c in checks {
                let state = c.get("state").and_then(Value::as_str).unwrap_or("fail");
                let code = c.get("code").and_then(Value::as_str).unwrap_or("?");
                let exp = c.get("explanation").and_then(Value::as_str).unwrap_or("");
                out.push_str(&format!("{state}: {code}: {exp}\n"));
            }
        }
        out
    };
    ReflectCommandResult {
        exit_code,
        stdout,
        stderr: String::new(),
    }
}

pub fn rollback_command(
    _target: &Path,
    _proposal_id: &str,
    _json_output: bool,
) -> ReflectCommandResult {
    ReflectCommandResult::err(
        3,
        "error: memory reflect rollback requires Hub API transport which is not yet ported to Rust (use Python CLI)\n"
            .into(),
    )
}
