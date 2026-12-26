//! `brigade work closeout` — write a work closeout packet for a work session.
//!
//! Mirrors `src/brigade/work_cmd/verification.py::closeout` and
//! `src/brigade/work_cmd/closeout_receipt.py`, delegating closeout receipt
//! policy directly to `brigade_verify_engine::evaluate_closeout` and CI
//! evidence to `work_verify_ci::closeout_evidence`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use brigade_verify_engine::{ReceiptView, evaluate_closeout};
use brigade_work::brief::collect_sessions;
use brigade_work::clock::Timestamp;
use brigade_work::workspace::Workspace;
use clap::Args;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::json_pretty;
use crate::commands::work_verify::{collect_verify_receipts, resolve_existing_dir};
use crate::commands::work_verify_ci::{closeout_evidence, closeout_summary};
use crate::commands::work_verify_run::{read_worktree_identity, same_verification_tree};

const WORK_CLOSEOUT_SCHEMA_VERSION: u64 = 1;
static CLOSEOUT_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Args)]
pub struct WorkCloseoutArgs {
    /// Work session id or unique prefix (defaults to latest).
    pub session_id: Option<String>,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

fn ensure_confined_dir(root: &Path, rel_components: &[&str]) -> Result<PathBuf, String> {
    let canonical_root =
        fs::canonicalize(root).map_err(|e| format!("cannot resolve target root: {e}"))?;
    let mut cur = canonical_root.clone();
    for comp in rel_components {
        if comp.is_empty()
            || *comp == "."
            || *comp == ".."
            || comp.contains('/')
            || comp.contains('\\')
        {
            return Err(format!("invalid path component: {comp}"));
        }
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlinked closeout path: {}",
                        cur.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "expected directory in closeout path: {}",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|err| format!("failed to create {}: {err}", cur.display()))?;
            }
            Err(e) => {
                return Err(format!("cannot inspect {}: {e}", cur.display()));
            }
        }
        let resolved =
            fs::canonicalize(&cur).map_err(|e| format!("cannot resolve {}: {e}", cur.display()))?;
        if !resolved.starts_with(&canonical_root) {
            return Err(format!(
                "closeout path escapes workspace root: {}",
                cur.display()
            ));
        }
    }
    Ok(cur)
}

fn format_closeout_id(now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let ts = Timestamp::now();
    let compact = ts.compact();
    let seq = CLOSEOUT_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let hash_input = format!(
        "{}-{}-{}-{}",
        secs,
        now.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos(),
        std::process::id(),
        seq
    );
    let digest = brigade_verify_engine::sha256_hex(hash_input.as_bytes());
    let suffix = digest.get(0..6).unwrap_or("000000");
    format!("{compact}-work-closeout-{suffix}")
}

fn resolve_session(
    target: &Path,
    selector: Option<&str>,
) -> Result<(PathBuf, JsonMap<String, JsonValue>), String> {
    let ws = Workspace::open(target).map_err(|e| format!("failed to open workspace: {e}"))?;
    let (sessions, _) = collect_sessions(&ws);
    if sessions.is_empty() {
        return Err("no work sessions found".to_string());
    }
    let parsed: Vec<(PathBuf, String, JsonMap<String, JsonValue>)> = sessions
        .into_iter()
        .filter_map(|(path, payload)| {
            let val: JsonValue = serde_json::from_str(&payload.to_pretty()).ok()?;
            let obj = val.as_object()?.clone();
            let id = obj
                .get("id")
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| {
                    path.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                });
            Some((path, id, obj))
        })
        .collect();
    if parsed.is_empty() {
        return Err("no work sessions found".to_string());
    }
    let Some(sel) = selector
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("latest"))
    else {
        let (path, _, obj) = parsed.into_iter().next().unwrap();
        return Ok((path, obj));
    };
    if let Some((path, _, obj)) = parsed.iter().find(|(_, id, _)| id == sel) {
        return Ok((path.clone(), obj.clone()));
    }
    let matches: Vec<&(PathBuf, String, JsonMap<String, JsonValue>)> = parsed
        .iter()
        .filter(|(_, id, _)| id.starts_with(sel))
        .collect();
    match matches.len() {
        0 => Err(format!("work session not found: {sel}")),
        1 => Ok((matches[0].0.clone(), matches[0].2.clone())),
        _ => {
            let ids = matches
                .iter()
                .map(|(_, id, _)| id.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!("ambiguous work session prefix: {sel} ({ids})"))
        }
    }
}

fn harness_identity(obj: &JsonMap<String, JsonValue>) -> Option<(String, String)> {
    let hs = obj.get("harness_session")?.as_object()?;
    let harness = hs.get("harness")?.as_str()?.trim();
    let sid = hs
        .get("fingerprint")
        .or_else(|| hs.get("session_id"))
        .and_then(JsonValue::as_str)?
        .trim();
    if harness.is_empty() || sid.is_empty() {
        return None;
    }
    Some((harness.to_string(), sid.to_string()))
}

fn receipt_belongs_to_session(
    receipt: &JsonMap<String, JsonValue>,
    session_id: &str,
    session: &JsonMap<String, JsonValue>,
) -> bool {
    if let Some(producer) = receipt
        .get("producer_work_session_id")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return producer == session_id;
    }
    let Some(session_harness) = harness_identity(session) else {
        return false;
    };
    let Some(receipt_harness) = harness_identity(receipt) else {
        return false;
    };
    if session_harness != receipt_harness {
        return false;
    }
    let receipt_started = receipt
        .get("started_at")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let receipt_finished = receipt
        .get("finished_at")
        .or_else(|| receipt.get("completed_at"))
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let session_started = session
        .get("started_at")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let session_ended = session
        .get("ended_at")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let (Some(rs), Some(ss)) = (receipt_started, session_started) {
        if rs < ss {
            return false;
        }
    }
    if let (Some(rs), Some(se)) = (receipt_started, session_ended) {
        if rs > se {
            return false;
        }
    }
    if let (Some(rf), Some(se)) = (receipt_finished, session_ended) {
        if rf > se {
            return false;
        }
    }
    true
}

struct CloseoutVerification {
    receipt: Option<JsonMap<String, JsonValue>>,
    eligible: bool,
    reason: String,
    explanation: Option<String>,
}

fn select_closeout_receipt(
    target: &Path,
    session_id: &str,
    session: &JsonMap<String, JsonValue>,
    current_tree: Option<&str>,
) -> CloseoutVerification {
    let receipts = collect_verify_receipts(target).unwrap_or_default();
    let matched: Vec<JsonMap<String, JsonValue>> = receipts
        .into_iter()
        .filter(|r| receipt_belongs_to_session(r, session_id, session))
        .collect();
    if matched.is_empty() {
        return CloseoutVerification {
            receipt: None,
            eligible: false,
            reason: "missing_verify_receipt".to_string(),
            explanation: Some(
                "No verification receipt recorded for this work session.".to_string(),
            ),
        };
    }

    // Evaluate only the newest non-busy receipt belonging to this session so an
    // older pass can never mask a newer failure, and fail closed if the current
    // worktree no longer matches the receipt's tree fingerprint.
    let newest = matched
        .into_iter()
        .find(|r| r.get("status").and_then(JsonValue::as_str) != Some("busy"));
    let Some(receipt) = newest else {
        return CloseoutVerification {
            receipt: None,
            eligible: false,
            reason: "missing_verify_receipt".to_string(),
            explanation: Some(
                "No verification receipt recorded for this work session.".to_string(),
            ),
        };
    };

    let receipt_tree = receipt
        .get("tree_fingerprint_after")
        .or_else(|| receipt.get("tree_fingerprint"))
        .and_then(JsonValue::as_str);
    let tree_matches = match (current_tree, receipt_tree) {
        (Some(cur), Some(rec)) => same_verification_tree(target, rec, cur),
        (None, _) => true,
        (Some(_), None) => false,
    };
    if !tree_matches {
        return CloseoutVerification {
            receipt: Some(receipt),
            eligible: false,
            reason: "tree_changed".to_string(),
            explanation: Some(
                "Latest verification receipt does not match the current worktree.".to_string(),
            ),
        };
    }

    let view: ReceiptView =
        serde_json::from_value(JsonValue::Object(receipt.clone())).unwrap_or_default();
    let effective_tree = current_tree.and(receipt_tree);
    let decision = evaluate_closeout(target, &view, effective_tree, None);
    CloseoutVerification {
        receipt: Some(receipt),
        eligible: decision.eligible,
        reason: decision.reason,
        explanation: decision.explanation,
    }
}

fn render_closeout_markdown(payload: &JsonMap<String, JsonValue>) -> String {
    let closeout_id = payload
        .get("closeout_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown");
    let status = payload
        .get("status")
        .and_then(JsonValue::as_str)
        .unwrap_or("incomplete");
    let session = payload.get("session").and_then(JsonValue::as_object);
    let session_id = session
        .and_then(|s| s.get("id"))
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown");
    let session_status = session
        .and_then(|s| s.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown");
    let verification = payload.get("verification").and_then(JsonValue::as_object);
    let verify_run_id = verification
        .and_then(|v| v.get("run_id"))
        .and_then(JsonValue::as_str)
        .unwrap_or("none");
    let verify_status = verification
        .and_then(|v| v.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("missing");
    let ci_summary = payload
        .get("ci_summary")
        .and_then(JsonValue::as_str)
        .unwrap_or("CI on HEAD: unknown");

    let mut md = String::new();
    md.push_str(&format!("# Work Closeout: {closeout_id}\n\n"));
    md.push_str(&format!("- Status: `{status}`\n"));
    md.push_str(&format!("- Session: `{session_id}` ({session_status})\n"));
    md.push_str(&format!(
        "- Verification: `{verify_run_id}` ({verify_status})\n"
    ));
    md.push_str(&format!("- {ci_summary}\n"));
    if let Some(blockers) = payload.get("blockers").and_then(JsonValue::as_array) {
        if !blockers.is_empty() {
            md.push_str("\n## Blockers\n\n");
            for b in blockers {
                if let Some(text) = b.as_str() {
                    md.push_str(&format!("- {text}\n"));
                }
            }
        }
    }
    md
}

pub(super) fn run_closeout(args: &WorkCloseoutArgs) -> CommandOutcome {
    let resolved = match resolve_existing_dir(&args.target) {
        Ok(dir) => dir,
        Err(bad) => {
            return CommandOutcome::err(
                2,
                format!("error: --target is not a directory: {}", bad.display()),
            );
        }
    };

    let (session_path, session) = match resolve_session(&resolved, args.session_id.as_deref()) {
        Ok(found) => found,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let session_id = session
        .get("id")
        .and_then(JsonValue::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| {
            session_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        });
    let session_status = session
        .get("status")
        .and_then(JsonValue::as_str)
        .unwrap_or("active")
        .to_string();

    let (current_tree, _head) = read_worktree_identity(&resolved);
    let verification =
        select_closeout_receipt(&resolved, &session_id, &session, current_tree.as_deref());
    let ci = closeout_evidence(&resolved);
    let ci_line = closeout_summary(&ci);

    let mut blockers: Vec<String> = Vec::new();
    let ended = session_status == "ended"
        || session
            .get("ended_at")
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.trim().is_empty());
    if !ended {
        blockers.push("Work session has not ended yet.".to_string());
    }
    if !verification.eligible {
        let msg = verification
            .explanation
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!("Verification receipt not eligible: {}", verification.reason)
            });
        blockers.push(msg);
    }
    if ci.get("state").and_then(JsonValue::as_str) == Some("failed") && ci.get("reason").is_none() {
        blockers.push("CI on HEAD failed.".to_string());
    }

    let ready = blockers.is_empty();
    let status = if ready { "ready" } else { "incomplete" };
    let now = SystemTime::now();
    let created_at = Timestamp::now().isoformat();
    let closeout_id = format_closeout_id(now);
    let closeout_dir =
        match ensure_confined_dir(&resolved, &[".brigade", "work", "closeouts", &closeout_id]) {
            Ok(dir) => dir,
            Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
        };
    let json_path = closeout_dir.join("closeout.json");
    let md_path = closeout_dir.join("closeout.md");

    let verify_obj = match &verification.receipt {
        Some(r) => json!({
            "run_id": r.get("run_id").cloned().unwrap_or(JsonValue::Null),
            "status": r.get("status").cloned().unwrap_or(JsonValue::Null),
            "eligible": verification.eligible,
            "reason": verification.reason,
            "explanation": verification.explanation,
            "path": r.get("path").cloned().unwrap_or(JsonValue::Null),
        }),
        None => json!({
            "run_id": JsonValue::Null,
            "status": JsonValue::Null,
            "eligible": false,
            "reason": verification.reason,
            "explanation": verification.explanation,
            "path": JsonValue::Null,
        }),
    };

    let mut payload = JsonMap::new();
    payload.insert("schema_version".into(), json!(WORK_CLOSEOUT_SCHEMA_VERSION));
    payload.insert("closeout_id".into(), JsonValue::String(closeout_id.clone()));
    payload.insert("created_at".into(), JsonValue::String(created_at));
    payload.insert(
        "target".into(),
        JsonValue::String(resolved.display().to_string()),
    );
    payload.insert("status".into(), JsonValue::String(status.to_string()));
    payload.insert("ready".into(), JsonValue::Bool(ready));
    payload.insert(
        "session".into(),
        json!({
            "id": session_id,
            "status": session_status,
            "title": session.get("title").cloned().unwrap_or(JsonValue::Null),
            "started_at": session.get("started_at").cloned().unwrap_or(JsonValue::Null),
            "ended_at": session.get("ended_at").cloned().unwrap_or(JsonValue::Null),
            "path": session_path.display().to_string(),
        }),
    );
    payload.insert(
        "task".into(),
        session.get("task").cloned().unwrap_or(JsonValue::Null),
    );
    payload.insert("verification".into(), verify_obj.clone());
    payload.insert("ci".into(), JsonValue::Object(ci));
    payload.insert("ci_summary".into(), JsonValue::String(ci_line.clone()));
    payload.insert(
        "blockers".into(),
        JsonValue::Array(blockers.iter().cloned().map(JsonValue::String).collect()),
    );
    payload.insert(
        "path".into(),
        JsonValue::String(json_path.display().to_string()),
    );
    payload.insert(
        "markdown_path".into(),
        JsonValue::String(md_path.display().to_string()),
    );

    let json_text = json_pretty(&JsonValue::Object(payload.clone()));
    if let Err(err) = fs::write(&json_path, format!("{json_text}\n")) {
        return CommandOutcome::err(1, format!("error: failed to write closeout.json: {err}"));
    }
    let md_text = render_closeout_markdown(&payload);
    let _ = fs::write(&md_path, md_text);

    let exit_code = if blockers.is_empty() { 0 } else { 1 };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_text),
            stderr: None,
        };
    }

    let verify_line = match verification.receipt.as_ref() {
        Some(r) => format!(
            "verification: {} [{}]",
            r.get("run_id").and_then(JsonValue::as_str).unwrap_or("-"),
            r.get("status").and_then(JsonValue::as_str).unwrap_or("-")
        ),
        None => "verification: none".to_string(),
    };
    let mut lines = vec![
        format!("work closeout: {closeout_id} [{status}]"),
        format!("session: {session_id} ({session_status})"),
        verify_line,
        ci_line,
        format!("path: {}", json_path.display()),
    ];
    if !blockers.is_empty() {
        lines.push("blockers:".to_string());
        for b in &blockers {
            lines.push(format!("  - {b}"));
        }
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}
