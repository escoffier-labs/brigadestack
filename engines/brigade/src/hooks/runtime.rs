//! Rust runtime for Claude Code work-loop hook events.
//!
//! Implemented events:
//! - `SessionStart`: wired target discovery, unwired real-git-checkout init hint,
//!   `brigade_work` brief injection, audience-aware `brigade_memory` recall, and
//!   idempotent `briefed` session state persistence.
//! - `UserPromptSubmit`: wired target check and audience-aware prompt recall via
//!   `brigade_memory`.
//! - `Stop`: `stop_hook_active` handling, work-mode gating (`strict` blocks once,
//!   `observe`/`off` do not block), covering verify-receipt evaluation via
//!   `brigade_verify_engine::work_gate::evaluate_stop`, and session state cleanup /
//!   unverified-end recording.
//!
//! Residual events (`PostModelSwitch`, `PreToolUse`, `PostToolUse`,
//! `PostToolUseFailure`, `PreCompact`, `SessionEnd`) remain explicit `NotPorted`
//! (exit 3) so valid unported invocations never fake success.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use brigade_memory::recall::{DEFAULT_RECALL_LIMIT, QuerySource, RecallRequest, RecallStatus};
use brigade_verify_engine::work_gate::{PolicyMode, ReceiptView, StopEvalRequest, evaluate_stop};
use brigade_work::brief::{BriefArgs, build_brief};
use brigade_work::clock::Timestamp;
use brigade_work::json::shlex_quote;
use brigade_work::workspace::Workspace;
use serde_json::{Map, Value};

use crate::CommandOutcome;
use crate::commands::short_text;
use crate::hooks::envelope::{
    append_log, block_envelope, degraded_envelope, empty_envelope, parse_hook_stdin,
    read_bounded_stdin, render_additional_context, serialize_envelope,
};
use crate::hooks::install::resolve_work_mode;
use crate::hooks::package::{PACKAGE_REF, is_managed_event};
use crate::hooks::paths::{is_operator_home, resolved_path};
use crate::hooks::recall_audience;
use crate::hooks::state::{
    clear_session_state, effective_hook_target, is_unwired_real_git_checkout, normalize_state,
    payload_session_id, read_session_state, resolve_memory_recall_target, session_fingerprint,
    write_session_state,
};

const COMPACT_RESTORE_PREFIX: &str =
    "Context was compacted. Re-read the active work brief below before continuing:";
const STOP_POLICY_BUDGET_MS: u64 = 4_000;
const CLAUDE_SESSION_ENV: &str = "BRIGADE_CLAUDE_SESSION";

struct HookDegraded {
    message: String,
    log_target: Option<PathBuf>,
}

impl HookDegraded {
    fn new(message: impl Into<String>, log_target: Option<PathBuf>) -> Self {
        Self {
            message: message.into(),
            log_target,
        }
    }
}

/// True for the three hot work-loop events ported to Rust in this slice.
pub fn is_ported_event(event: &str) -> bool {
    matches!(event, "SessionStart" | "UserPromptSubmit" | "Stop")
}

/// Dispatch `brigade-hook` / `brigade work hook-run`.
pub fn hook_run(event: &str, package: &str, target: Option<&Path>) -> CommandOutcome {
    let mut stdin = io::stdin().lock();
    hook_run_with_reader(event, package, target, &mut stdin)
}

/// Testable entry point accepting an arbitrary stdin reader.
pub fn hook_run_with_reader<R: io::Read>(
    event: &str,
    package: &str,
    target: Option<&Path>,
    reader: &mut R,
) -> CommandOutcome {
    if !is_managed_event(event) {
        return CommandOutcome::err(
            2,
            format!("brigade work hook-run: error: invalid hook event: {event}"),
        );
    }
    if !is_ported_event(event) {
        return CommandOutcome::not_ported("work hook-run");
    }
    if package != PACKAGE_REF {
        return emit_ok_envelope(&empty_envelope(event));
    }

    let pin_log_target = best_effort_log_target(target, None);
    let raw = match read_bounded_stdin(reader) {
        Ok(bytes) => bytes,
        Err(msg) => return fail_open(event, pin_log_target.as_deref(), &msg),
    };
    let payload = match parse_hook_stdin(&raw) {
        Ok(map) => map,
        Err(msg) => return fail_open(event, pin_log_target.as_deref(), &msg),
    };

    let result = match event {
        "SessionStart" => handle_session_start(&payload, target),
        "UserPromptSubmit" => handle_user_prompt_submit(&payload, target),
        "Stop" => handle_stop(&payload, target),
        _ => return CommandOutcome::not_ported("work hook-run"),
    };

    match result {
        Ok(Some(envelope)) => emit_ok_envelope(&envelope),
        Ok(None) => emit_ok_envelope(&empty_envelope(event)),
        Err(degraded) => {
            let log_target = degraded
                .log_target
                .or_else(|| best_effort_log_target(target, Some(&payload)));
            fail_open(event, log_target.as_deref(), &degraded.message)
        }
    }
}

fn emit_ok_envelope(payload: &Value) -> CommandOutcome {
    CommandOutcome {
        exit_code: 0,
        stdout: Some(serialize_envelope(payload)),
        stderr: None,
    }
}

fn fail_open(event: &str, log_target: Option<&Path>, detail: &str) -> CommandOutcome {
    if let Some(target) = log_target {
        append_log(target, &format!("{event}: degraded: {detail}"));
    }
    emit_ok_envelope(&degraded_envelope(event))
}

fn best_effort_log_target(
    pin: Option<&Path>,
    payload: Option<&Map<String, Value>>,
) -> Option<PathBuf> {
    if let Some(p) = payload {
        if let Some(wired) = effective_hook_target(p, pin) {
            return Some(wired);
        }
    }
    if let Some(p) = pin {
        if let Some(resolved) = resolved_path(p) {
            if resolved.is_dir() && !is_operator_home(&resolved) {
                return Some(resolved);
            }
        }
    }
    None
}

fn payload_cwd(payload: &Map<String, Value>, fallback: &Path) -> PathBuf {
    payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| resolved_path(Path::new(s)))
        .unwrap_or_else(|| fallback.to_path_buf())
}

fn render_work_brief(target: &Path) -> Result<String, String> {
    let workspace =
        Workspace::open(target).map_err(|err| format!("open workspace failed: {err}"))?;
    let brief = build_brief(&workspace, &BriefArgs::default())
        .map_err(|err| format!("brief failed: {err}"))?;
    let mut lines = vec![
        format!("work brief: {}", brief.target),
        format!("tasks_path: {}", brief.tasks_path),
        format!("pending: {}", brief.pending_tasks.len()),
        format!("ready: {}", brief.ready_tasks.len()),
        format!("active_claims: {}", brief.active_claims.len()),
        format!("stale_claims: {}", brief.stale_claims.len()),
        format!("next_source: {}", brief.next_source.as_str()),
    ];
    if let Some(task_id) = &brief.next_task_id {
        lines.push(format!("task_id: {}", task_id.py_str()));
    }
    lines.push(format!("next: {}", short_text(&brief.next, 120)));
    lines.push(format!("suggested_command: {}", brief.suggested_command));
    Ok(lines.join("\n"))
}

fn split_nonempty_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect()
}

/// Run audience-aware local memory recall via `brigade_memory::recall::recall_cards`.
///
/// Fails closed for `connector` audience (or whenever the local marker / env
/// refuses `local`) because the full `memory_content_scan` egress scanner is
/// not linked into `brigade-cli`.
fn run_audience_aware_recall(wired_target: &Path, cwd: &Path, prompt: Option<&str>) -> String {
    if recall_audience::audience() != recall_audience::LOCAL {
        return String::new();
    }
    let Some(recall_target) = resolve_memory_recall_target(wired_target) else {
        return String::new();
    };
    if !recall_target.exists() {
        return String::new();
    }
    let (query, query_source) = match prompt {
        Some(p) => {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                return String::new();
            }
            (Some(trimmed), QuerySource::Prompt)
        }
        None => (None, QuerySource::Cwd),
    };
    let req = RecallRequest {
        target: &recall_target,
        cwd,
        limit: DEFAULT_RECALL_LIMIT,
        query,
        query_source,
        exclude: &[],
    };
    let payload = brigade_memory::recall::recall_cards(&req);
    if payload.status != RecallStatus::Ok || payload.matches.is_empty() {
        return String::new();
    }
    payload.to_text()
}

fn handle_unwired_init_hint(payload: &Map<String, Value>) -> Result<Option<Value>, HookDegraded> {
    let Some(raw_cwd) = payload
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let cwd_path = Path::new(raw_cwd);
    if !is_unwired_real_git_checkout(cwd_path) {
        return Ok(None);
    }
    let resolved = resolved_path(cwd_path).unwrap_or_else(|| cwd_path.to_path_buf());
    let command = format!(
        "brigade init --target {} --depth repo --harnesses claude --owner claude --git-exclude",
        shlex_quote(&resolved.to_string_lossy())
    );
    let session_id = payload_session_id(payload).unwrap_or("unwired");
    let records = vec![
        format!(
            "This git repository is not Brigade-wired. Configure it before real work so verification and memory are captured: {command}"
        ),
        "Then start with: brigade work brief --target .".to_string(),
    ];
    let env = render_additional_context("SessionStart", &records, None, session_id)
        .map_err(|msg| HookDegraded::new(msg, None))?;
    Ok(Some(env))
}

fn handle_session_start(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(target) = effective_hook_target(payload, pin) else {
        if pin.is_none() {
            return handle_unwired_init_hint(payload);
        }
        return Ok(None);
    };
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };

    let persisted = read_session_state(&target, session_id).map_err(|err| {
        HookDegraded::new(
            format!("session state read failed: {err}"),
            Some(target.clone()),
        )
    })?;
    let mut state = normalize_state(session_id, persisted.clone());
    let source = payload.get("source").and_then(Value::as_str);

    if source != Some("compact") && state.get("briefed") == Some(&Value::Bool(true)) {
        if persisted.as_ref() != Some(&state) {
            write_session_state(&target, session_id, &state).map_err(|err| {
                HookDegraded::new(
                    format!("session state write failed: {err}"),
                    Some(target.clone()),
                )
            })?;
        }
        return Ok(None);
    }

    let brief_text =
        render_work_brief(&target).map_err(|msg| HookDegraded::new(msg, Some(target.clone())))?;
    let cwd = payload_cwd(payload, &target);
    let recall_text = run_audience_aware_recall(&target, &cwd, None);

    state.insert("briefed".to_string(), Value::Bool(true));
    write_session_state(&target, session_id, &state).map_err(|err| {
        HookDegraded::new(
            format!("session state write failed: {err}"),
            Some(target.clone()),
        )
    })?;

    let mut records = Vec::new();
    if source == Some("compact") {
        records.push(COMPACT_RESTORE_PREFIX.to_string());
    }
    records.extend(split_nonempty_lines(&brief_text));
    if !recall_text.trim().is_empty() {
        records.extend(split_nonempty_lines(&recall_text));
    }

    let env = render_additional_context("SessionStart", &records, Some(&target), session_id)
        .map_err(|msg| HookDegraded::new(msg, Some(target.clone())))?;
    Ok(Some(env))
}

fn handle_user_prompt_submit(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };
    let Some(target) = effective_hook_target(payload, pin) else {
        return Ok(None);
    };
    let Some(prompt) = payload
        .get("prompt")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        return Ok(None);
    };

    let cwd = payload_cwd(payload, &target);
    let recall_text = run_audience_aware_recall(&target, &cwd, Some(prompt));
    let records = split_nonempty_lines(&recall_text);
    if records.is_empty() {
        return Ok(None);
    }

    let env = render_additional_context("UserPromptSubmit", &records, Some(&target), session_id)
        .map_err(|msg| HookDegraded::new(msg, Some(target.clone())))?;
    Ok(Some(env))
}

fn load_verify_receipts(target: &Path) -> Vec<ReceiptView> {
    let root = target.join(".brigade").join("work").join("verify-runs");
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut receipts: Vec<(String, ReceiptView)> = Vec::new();
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let receipt_path = dir.join("receipt.json");
        let Ok(raw) = fs::read_to_string(&receipt_path) else {
            continue;
        };
        let Ok(view) = serde_json::from_str::<ReceiptView>(&raw) else {
            continue;
        };
        let sort_key = view
            .completed_at
            .clone()
            .or_else(|| view.started_at.clone())
            .unwrap_or_default();
        receipts.push((sort_key, view));
    }
    receipts.sort_by(|a, b| b.0.cmp(&a.0));
    receipts.into_iter().map(|(_, v)| v).collect()
}

fn verify_replacement_command(target: &Path, default_command: &Value, fingerprint: &str) -> String {
    let target_arg = shlex_quote(&target.to_string_lossy());
    let fp_arg = shlex_quote(fingerprint);
    let (option, value) = match default_command {
        Value::String(cmd) if !cmd.trim().is_empty() => ("--command", cmd.clone()),
        Value::Array(items) if !items.is_empty() => (
            "--argv-json",
            serde_json::to_string(items).unwrap_or_else(|_| "[\"<check>\"]".to_string()),
        ),
        _ => ("--command", "<check>".to_string()),
    };
    let val_arg = shlex_quote(&value);
    format!(
        "{CLAUDE_SESSION_ENV}={fp_arg} brigade work verify run --target {target_arg} {option} {val_arg}"
    )
}

fn has_nonempty_str(state: &Map<String, Value>, key: &str) -> bool {
    state
        .get(key)
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn handle_stop(
    payload: &Map<String, Value>,
    pin: Option<&Path>,
) -> Result<Option<Value>, HookDegraded> {
    let Some(target) = effective_hook_target(payload, pin) else {
        return Ok(None);
    };
    let Some(session_id) = payload_session_id(payload) else {
        return Ok(None);
    };

    let stop_hook_active = payload.get("stop_hook_active") == Some(&Value::Bool(true));
    let persisted = read_session_state(&target, session_id).map_err(|err| {
        HookDegraded::new(
            format!("session state read failed: {err}"),
            Some(target.clone()),
        )
    })?;
    let mut state = normalize_state(session_id, persisted);

    let write_observed = state.get("write_observed") == Some(&Value::Bool(true))
        || has_nonempty_str(&state, "pending_write_at");
    if !write_observed {
        return Ok(None);
    }

    let mode = resolve_work_mode(&target);
    if mode != "strict" {
        // `observe` and `off` never block closeout at Stop.
        let _ = clear_session_state(&target, session_id);
        return Ok(None);
    }

    let fingerprint = state
        .get("session_fingerprint")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| session_fingerprint(session_id));

    let receipt_threshold = state
        .get("last_verification_write_at")
        .or_else(|| state.get("last_write_at"))
        .or_else(|| state.get("started_at"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let receipts = load_verify_receipts(&target);
    let display_target = target.display().to_string();
    let request = StopEvalRequest {
        root: target.clone(),
        display_target: Some(display_target.clone()),
        policy: None,
        current_tree: None,
        started_at: receipt_threshold.clone(),
        session_fingerprint: Some(fingerprint.clone()),
        receipts,
        timeout_ms: Some(STOP_POLICY_BUDGET_MS),
        prior_last_ineligible: None,
        replacement: None,
        since: receipt_threshold,
    };
    let report = evaluate_stop(&request);

    if report.timed_out {
        return Ok(None);
    }

    if report.matched_index.is_some() {
        clear_session_state(&target, session_id).map_err(|err| {
            HookDegraded::new(
                format!("session state clear failed: {err}"),
                Some(target.clone()),
            )
        })?;
        return Ok(None);
    }

    let already_blocked = has_nonempty_str(&state, "stop_blocked_at");
    if stop_hook_active || already_blocked {
        if !has_nonempty_str(&state, "ended_unverified") {
            state.insert(
                "ended_unverified".to_string(),
                Value::String(Timestamp::now().isoformat()),
            );
            write_session_state(&target, session_id, &state).map_err(|err| {
                HookDegraded::new(
                    format!("session state write failed: {err}"),
                    Some(target.clone()),
                )
            })?;
        }
        return Ok(None);
    }

    state.insert(
        "stop_blocked_at".to_string(),
        Value::String(Timestamp::now().isoformat()),
    );
    write_session_state(&target, session_id, &state).map_err(|err| {
        HookDegraded::new(
            format!("session state write failed: {err}"),
            Some(target.clone()),
        )
    })?;

    let replacement = verify_replacement_command(&target, &report.command, &fingerprint);
    let mut lines = Vec::new();
    if report.policy.mode == PolicyMode::Unresolved {
        lines.push(format!(
            "{display_target}: {}",
            report.policy.policy_error()
        ));
    } else {
        let mut msg = format!("{display_target}: run `{replacement}` in a POSIX shell.");
        if report.policy.mode == PolicyMode::AuditOnly {
            msg.push_str("\n  This repository declares no required check.");
        }
        if let Some(inel) = &report.last_ineligible {
            msg.push_str(&format!("\n  Last receipt ineligible: {}.", inel.reason));
        }
        lines.push(msg);
    }
    if let Some(notice) = report.notice {
        lines.push(notice);
    }
    Ok(Some(block_envelope(&lines.join("\n"))))
}
