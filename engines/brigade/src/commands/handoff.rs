//! `brigade handoff` CLI wiring over `brigade-memory::handoff`.
//!
//! Implemented subcommands: `list`, `show`, `draft` (including `--guard`),
//! `lint` (including `--content-guard`), `runs`, `run-show`, `doctor`, and
//! `issues`. Unported flags (`--causal-parent`) and mutating/unported
//! subcommands (including `sources init`) return `NotPorted` (exit 3).

use std::ffi::OsString;
use std::path::PathBuf;

use brigade_memory::Error as MemoryError;
use brigade_memory::handoff::queue::show_json;
use brigade_memory::handoff::{
    DEFAULT_DRAFT_DOCUMENT, DraftRequest, build_draft, collect_issues, format_doctor_text,
    format_issues_text, inspect, issues_payload, lint_handoffs, list_drafts, list_ingest_runs,
    show_draft, show_ingest_run,
};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::json;

use crate::CommandOutcome;
use crate::commands::handoff_guard::guard_handoff_path;
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

#[derive(Debug, Args)]
pub struct HandoffArgs {
    #[command(subcommand)]
    pub command: HandoffCommand,
}

#[derive(Debug, Subcommand)]
pub enum HandoffCommand {
    /// List local Memory Handoff drafts.
    List(HandoffListArgs),
    /// Show one local Memory Handoff draft.
    Show(HandoffShowArgs),
    /// Write a linted Memory Handoff draft in Brigade style.
    Draft(Box<HandoffDraftArgs>),
    /// Validate pending or explicit memory handoff files.
    Lint(HandoffLintArgs),
    /// List local handoff ingestion receipts.
    Runs(HandoffRunsArgs),
    /// Show one local handoff ingestion receipt.
    RunShow(HandoffRunShowArgs),
    /// Check local handoff inbox coverage, ingestor freshness, and pending lint health.
    Doctor(HandoffDoctorArgs),
    /// List deduplicated actionable issues from handoff health checks.
    Issues(HandoffIssuesArgs),
    /// Unported `handoff` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct HandoffListArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Override .brigade/handoff-sources.json.
    #[arg(long)]
    pub sources: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Maximum drafts to show.
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
}

#[derive(Debug, Args)]
pub struct HandoffShowArgs {
    /// Draft id, filename, path, or unique prefix.
    pub draft_id: String,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Override .brigade/handoff-sources.json.
    #[arg(long)]
    pub sources: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DraftAction {
    #[value(name = "create-card")]
    CreateCard,
    #[value(name = "update-card")]
    UpdateCard,
    #[value(name = "no-card")]
    NoCard,
}

impl DraftAction {
    fn as_str(self) -> &'static str {
        match self {
            DraftAction::CreateCard => "create-card",
            DraftAction::UpdateCard => "update-card",
            DraftAction::NoCard => "no-card",
        }
    }
}

#[derive(Debug, Args)]
pub struct HandoffDraftArgs {
    /// Repo or workspace to update.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Writer inbox path or alias (e.g. codex, claude, devin).
    #[arg(long, default_value = "codex")]
    pub inbox: String,
    /// Handoff type, such as workflow, decision, setup, or bugfix.
    #[arg(long = "type", default_value = "workflow")]
    pub handoff_type: String,
    /// Short handoff title.
    #[arg(long)]
    pub title: String,
    /// Short handoff summary.
    #[arg(long)]
    pub summary: String,
    /// Durable fact bullet. May be repeated.
    #[arg(long)]
    pub fact: Vec<String>,
    /// Evidence bullet. May be repeated.
    #[arg(long)]
    pub evidence: Vec<String>,
    /// Recommended memory action.
    #[arg(long, value_enum, default_value_t = DraftAction::NoCard)]
    pub action: DraftAction,
    /// Exact USER.md line proposed for replacement through review.
    #[arg(long)]
    pub superseded_preference: Option<String>,
    /// Target card filename for card handoffs.
    #[arg(long)]
    pub target_card: Option<String>,
    /// Target document for no-card handoffs.
    #[arg(long, default_value = DEFAULT_DRAFT_DOCUMENT)]
    pub target_document: String,
    /// Memory workspace holding memory/cards and bootstrap documents.
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// SHA-256 of the current card for update-card.
    #[arg(long)]
    pub expected_sha: Option<String>,
    /// Suggested card or document content.
    #[arg(long)]
    pub content: Option<String>,
    /// Read suggested content from a file.
    #[arg(long)]
    pub content_file: Option<PathBuf>,
    /// Bind a checked local causal parent (not ported yet).
    #[arg(long, value_name = "KIND:ID")]
    pub causal_parent: Option<String>,
    /// Stable id slug to use in the filename.
    #[arg(long = "id")]
    pub draft_id: Option<String>,
    /// Overwrite an existing generated draft path.
    #[arg(long)]
    pub force: bool,
    /// Scan the generated draft with content-guard before returning success.
    #[arg(long)]
    pub guard: bool,
    /// Content Guard policy name or path for --guard.
    #[arg(long, default_value = "personal")]
    pub guard_policy: String,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct HandoffLintArgs {
    /// Handoff files to validate. Defaults to pending inbox files.
    pub paths: Vec<PathBuf>,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Run content-guard leak scan plus handoff injection heuristics.
    #[arg(long)]
    pub content_guard: bool,
    /// Content Guard policy name or path for --content-guard.
    #[arg(long, default_value = "personal")]
    pub guard_policy: String,
    /// Memory workspace whose cards and bootstrap documents the ingester reads. Defaults to --target.
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Promote standalone-readability warnings to lint failures.
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Args)]
pub struct HandoffRunsArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Maximum runs to show.
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct HandoffRunShowArgs {
    /// Run id or unique prefix.
    pub run_id: String,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct HandoffDoctorArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Override .brigade/handoff-sources.json.
    #[arg(long)]
    pub sources: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct HandoffIssuesArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Override .brigade/handoff-sources.json.
    #[arg(long)]
    pub sources: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Maximum issues to print in text output.
    #[arg(long, default_value_t = 20)]
    pub limit: i64,
    /// Filter by issue category. May be repeated.
    #[arg(long)]
    pub category: Vec<String>,
}

pub fn dispatch(args: &HandoffArgs) -> CommandOutcome {
    match &args.command {
        HandoffCommand::List(a) => run_list(a),
        HandoffCommand::Show(a) => run_show(a),
        HandoffCommand::Draft(a) => run_draft(a),
        HandoffCommand::Lint(a) => run_lint(a),
        HandoffCommand::Runs(a) => run_runs(a),
        HandoffCommand::RunShow(a) => run_run_show(a),
        HandoffCommand::Doctor(a) => run_doctor(a),
        HandoffCommand::Issues(a) => run_issues(a),
        HandoffCommand::Unported(rest) => not_ported_subcommand("handoff", rest),
    }
}

fn run_doctor(args: &HandoffDoctorArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let sources = args.sources.as_ref().map(|p| expand_user(p));
    let health = match inspect(&target, sources.as_deref()) {
        Ok(h) => h,
        Err(err) => return emit_handoff_error(&err, false),
    };
    let stdout = if args.json {
        json_pretty(&health.as_json())
    } else {
        format_doctor_text(&health)
    };
    CommandOutcome {
        exit_code: if health.failures.is_empty() { 0 } else { 1 },
        stdout: Some(stdout),
        stderr: None,
    }
}

fn run_issues(args: &HandoffIssuesArgs) -> CommandOutcome {
    if args.limit < 1 {
        return CommandOutcome::err(2, "error: --limit must be a positive integer");
    }
    let target = expand_user(&args.target);
    let sources = args.sources.as_ref().map(|p| expand_user(p));
    let found = match collect_issues(&target, sources.as_deref(), &args.category) {
        Ok(f) => f,
        Err(err) => return emit_handoff_error(&err, false),
    };
    let stdout = if args.json {
        json_pretty(&issues_payload(&target, &found))
    } else {
        format_issues_text(&target, &found, args.limit as usize)
    };
    CommandOutcome::ok(stdout)
}

fn run_list(args: &HandoffListArgs) -> CommandOutcome {
    if args.limit < 1 {
        return CommandOutcome::err(2, "error: --limit must be a positive integer");
    }
    let target = expand_user(&args.target);
    let sources = args.sources.as_ref().map(|p| expand_user(p));
    let queue = match list_drafts(&target, sources.as_deref()) {
        Ok(q) => q,
        Err(err) => return emit_handoff_error(&err, args.json),
    };
    if args.json {
        CommandOutcome::ok(queue.to_json_text(args.limit))
    } else {
        CommandOutcome::ok(queue.to_text(args.limit))
    }
}

fn run_show(args: &HandoffShowArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let sources = args.sources.as_ref().map(|p| expand_user(p));
    let draft = match show_draft(&target, &args.draft_id, sources.as_deref()) {
        Ok(d) => d,
        Err(err) => return emit_handoff_error(&err, args.json),
    };
    if args.json {
        let resolved = brigade_memory::fsio::resolve(&target);
        CommandOutcome::ok(json_pretty(&show_json(&resolved, &draft)))
    } else {
        CommandOutcome::ok(draft.to_text())
    }
}

fn run_draft(args: &HandoffDraftArgs) -> CommandOutcome {
    if args.causal_parent.is_some() {
        return CommandOutcome::not_ported("handoff draft --causal-parent");
    }
    let target = expand_user(&args.target);
    let workspace = args.workspace.as_ref().map(|p| expand_user(p));
    let content_file = args.content_file.as_ref().map(|p| expand_user(p));
    let mut req = DraftRequest::new(&target, &args.title, &args.summary);
    req.content = args.content.as_deref();
    req.content_file = content_file.as_deref();
    req.handoff_type = &args.handoff_type;
    req.action = args.action.as_str();
    req.target_card = args.target_card.as_deref();
    req.target_document = Some(args.target_document.as_str());
    req.facts = &args.fact;
    req.evidence = &args.evidence;
    req.inbox = &args.inbox;
    req.draft_id = args.draft_id.as_deref();
    req.force = args.force;
    req.workspace = workspace.as_deref();
    req.expected_sha = args.expected_sha.as_deref();
    req.superseded_preference = args.superseded_preference.as_deref();

    let payload = match build_draft(&req) {
        Ok(p) => p,
        Err(err) => return emit_handoff_error(&err, args.json),
    };
    let guard_result = if args.guard {
        let resolved_target = brigade_memory::fsio::resolve(&target);
        Some(guard_handoff_path(
            &payload.path,
            &resolved_target,
            &args.guard_policy,
        ))
    } else {
        None
    };
    let guard_ok = guard_result.as_ref().is_none_or(|g| g.exit_code == 0);
    let valid = payload.valid && guard_ok;
    let exit_code = if valid { 0 } else { 1 };
    let stdout = if args.json {
        let mut value = payload.to_json();
        if let Some(obj) = value.as_object_mut() {
            if let Some(g) = &guard_result {
                obj.insert("content_guard".to_string(), g.to_json());
            }
            obj.insert("valid".to_string(), json!(valid));
        }
        json_pretty(&value)
    } else {
        let mut text = payload.to_text();
        if let Some(g) = &guard_result {
            text.push('\n');
            text.push_str(&format!(
                "content_guard: {} ({})",
                if guard_ok { "ok" } else { "fail" },
                args.guard_policy
            ));
            if !guard_ok {
                text.push('\n');
                text.push_str(&format!("content_guard_detail: {}", g.detail));
            }
        }
        text
    };
    CommandOutcome {
        exit_code,
        stdout: Some(stdout),
        stderr: None,
    }
}

fn injection_detail(warning_count: usize, unscanned: bool) -> String {
    if unscanned {
        "unscanned".to_string()
    } else if warning_count > 0 {
        let label = if warning_count == 1 {
            "warning"
        } else {
            "warnings"
        };
        format!("{warning_count} injection {label}")
    } else {
        "clean".to_string()
    }
}

fn run_lint(args: &HandoffLintArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let workspace = args.workspace.as_ref().map(|p| expand_user(p));
    let paths: Vec<PathBuf> = args.paths.iter().map(|p| expand_user(p)).collect();
    let report = match lint_handoffs(&target, &paths, workspace.as_deref(), args.strict) {
        Ok(r) => r,
        Err(err) => return emit_handoff_error(&err, args.json),
    };
    if !args.content_guard {
        let exit_code = if report.valid { 0 } else { 1 };
        let stdout = if args.json {
            report.to_json_text()
        } else {
            report.to_text()
        };
        return CommandOutcome {
            exit_code,
            stdout: Some(stdout),
            stderr: None,
        };
    }

    let resolved_target = brigade_memory::fsio::resolve(&target);
    let mut guard_items: Vec<serde_json::Value> = Vec::with_capacity(report.results.len());
    let mut all_egress_ok = true;
    let mut all_injection_ok = true;
    for row in &report.results {
        let base = guard_handoff_path(
            std::path::Path::new(&row.result.path),
            &resolved_target,
            &args.guard_policy,
        );
        let egress_verdict = if base.exit_code == 0 { "ok" } else { "fail" };
        if egress_verdict != "ok" {
            all_egress_ok = false;
        }
        let unscanned = row
            .result
            .errors
            .iter()
            .any(|e| e.starts_with("cannot read handoff file:"));
        let mut item = base.to_json();
        if let Some(obj) = item.as_object_mut() {
            obj.insert("egress_verdict".to_string(), json!(egress_verdict));
            if unscanned {
                obj.insert("injection_heuristics".to_string(), json!([]));
                obj.insert("injection_warning_count".to_string(), json!(0));
                obj.insert("injection_unscanned".to_string(), json!(true));
                obj.insert("injection_verdict".to_string(), json!("fail"));
                all_injection_ok = false;
            } else {
                let hits_json: Vec<serde_json::Value> = row
                    .injection_heuristics
                    .iter()
                    .map(|h| h.to_json())
                    .collect();
                let warning_count = row
                    .injection_heuristics
                    .iter()
                    .filter(|h| h.severity == "warning")
                    .count();
                let injection_verdict = if warning_count > 0 { "fail" } else { "ok" };
                if injection_verdict != "ok" {
                    all_injection_ok = false;
                }
                obj.insert("injection_heuristics".to_string(), json!(hits_json));
                obj.insert("injection_warning_count".to_string(), json!(warning_count));
                obj.insert("injection_verdict".to_string(), json!(injection_verdict));
            }
        }
        guard_items.push(item);
    }

    let egress_overall = if all_egress_ok { "ok" } else { "fail" };
    let injection_overall = if all_injection_ok { "ok" } else { "fail" };
    let valid = report.valid && all_egress_ok && all_injection_ok;
    let exit_code = if valid { 0 } else { 1 };
    let stdout = if args.json {
        let mut value = report.to_json();
        if let Some(obj) = value.as_object_mut() {
            obj.insert("valid".to_string(), json!(valid));
            obj.insert("content_guard".to_string(), json!(guard_items));
            obj.insert("content_guard_egress".to_string(), json!(egress_overall));
            obj.insert(
                "content_guard_injection".to_string(),
                json!(injection_overall),
            );
        }
        json_pretty(&value)
    } else {
        let mut lines = vec![report.to_text()];
        lines.push(format!(
            "content_guard_policy: {} (egress leak scan + injection heuristics)",
            args.guard_policy
        ));
        for item in &guard_items {
            let egress_status = item
                .get("egress_verdict")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("ok");
            let path = item
                .get("path")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let detail = item
                .get("detail")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            lines.push(format!(
                "[{egress_status}] content_guard egress: {path} {detail}"
            ));
            let injection_status = item
                .get("injection_verdict")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("ok");
            let warning_count = item
                .get("injection_warning_count")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0) as usize;
            let unscanned = item
                .get("injection_unscanned")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            lines.push(format!(
                "[{injection_status}] content_guard injection: {path} {}",
                injection_detail(warning_count, unscanned)
            ));
            if let Some(hits) = item
                .get("injection_heuristics")
                .and_then(serde_json::Value::as_array)
            {
                for hit in hits {
                    let severity = hit
                        .get("severity")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    if severity == "info" || severity == "warning" {
                        let line_no = hit
                            .get("line")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0);
                        let rule = hit
                            .get("rule")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        let excerpt = hit
                            .get("excerpt")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        lines.push(format!("  line {line_no}: {severity}: [{rule}] {excerpt}"));
                    }
                }
            }
        }
        lines.join("\n")
    };
    CommandOutcome {
        exit_code,
        stdout: Some(stdout),
        stderr: None,
    }
}

fn run_runs(args: &HandoffRunsArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let report = match list_ingest_runs(&target, args.limit) {
        Ok(r) => r,
        Err(err) => return emit_handoff_error(&err, args.json),
    };
    if args.json {
        CommandOutcome::ok(report.to_json_text())
    } else {
        CommandOutcome::ok(report.to_text())
    }
}

fn run_run_show(args: &HandoffRunShowArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let detail = match show_ingest_run(&target, &args.run_id) {
        Ok(d) => d,
        Err(err) => return emit_handoff_error(&err, args.json),
    };
    if args.json {
        CommandOutcome::ok(detail.to_json_text())
    } else {
        CommandOutcome::ok(detail.to_text())
    }
}

fn emit_handoff_error(err: &MemoryError, json_output: bool) -> CommandOutcome {
    match err {
        MemoryError::DraftRefused(problems) => {
            let stdout = if json_output {
                Some(json_pretty(&json!({
                    "valid": false,
                    "written": false,
                    "errors": problems,
                })))
            } else {
                None
            };
            let stderr = problems
                .iter()
                .map(|p| format!("error: draft refused, nothing written: {p}"))
                .collect::<Vec<_>>()
                .join("\n");
            CommandOutcome {
                exit_code: 2,
                stdout,
                stderr: Some(stderr),
            }
        }
        MemoryError::Invalid(msg) => CommandOutcome::err(2, format!("error: {msg}")),
        MemoryError::NotFound(msg) => CommandOutcome::err(1, format!("error: {msg}")),
        MemoryError::Io(io) => CommandOutcome::err(1, format!("error: {io}")),
    }
}
