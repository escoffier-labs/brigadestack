//! `brigade work` CLI wiring over `brigade-work` and `brigade-verify-engine`.
//!
//! Implemented subcommands: `start`, `note`, `end`, `show`, `list`, `latest`, `recap`, `tasks`,
//! `task` (`add`, `done`, `edge remove`), `ready`, `next`, `claim`, `release`, `reassign`, `brief`,
//! `status`, `resume`, `mode`, `rails`, `hooks`, and `verify` (`required`, `runs`, `show`, `push-check`).
//! Every other subcommand stays on the explicit `NotPorted` path (exit 3).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use brigade_work::brief::{BriefArgs, NextSource, build_brief, pending_tasks};
use brigade_work::claims::{
    ClaimArgs, ReassignArgs, ReleaseArgs, claim_task, reassign_task, release_tasks,
};
use brigade_work::error::{ErrorKind, WorkError};
use brigade_work::json::{Map, Value, object, shlex_quote};
use brigade_work::ledger::{Ledger, ReadyTask, resolve_readiness};
use brigade_work::workspace::Workspace;
use clap::{Args, Subcommand};

use crate::CommandOutcome;
use crate::commands::work_hooks::{self, WorkHooksArgs};
use crate::commands::work_mode::{self, WorkModeArgs};
use crate::commands::work_rails::{self, WorkRailsArgs};
use crate::commands::work_resume::{self, WorkResumeArgs};
use crate::commands::work_session::{
    self, WorkEndArgs, WorkLatestArgs, WorkListArgs, WorkNoteArgs, WorkRecapArgs, WorkShowArgs,
    WorkStartArgs,
};
use crate::commands::work_status::{self, WorkStatusArgs};
use crate::commands::work_task::{self, WorkTaskArgs};
use crate::commands::work_verify::{self, WorkVerifyArgs};
use crate::commands::{expand_user, not_ported_subcommand, short_text};
use crate::hooks::entry as hooks_entry;

#[path = "work_closeout.rs"]
mod closeout;
use closeout::{WorkCloseoutArgs, run_closeout};

#[derive(Debug, Args)]
pub struct WorkArgs {
    #[command(subcommand)]
    pub command: WorkCommand,
}

#[derive(Debug, Subcommand)]
pub enum WorkCommand {
    /// Start a local work session snapshot.
    Start(WorkStartArgs),
    /// Append a timestamped note to the active work session.
    Note(WorkNoteArgs),
    /// End the active work session and optionally emit a Memory Handoff.
    End(WorkEndArgs),
    /// Show details for one work session.
    Show(WorkShowArgs),
    /// List recorded work sessions.
    List(WorkListArgs),
    /// Show the most recent work session.
    Latest(WorkLatestArgs),
    /// Summarize recent work sessions for a target.
    Recap(WorkRecapArgs),
    /// List pending (or all) work tasks from the task ledger.
    Tasks(TasksArgs),
    /// Add, complete, or manage edges on work tasks (`add`, `done`, `edge remove`).
    Task(WorkTaskArgs),
    /// Show the ready set of work tasks (no open blockers).
    Ready(ReadyArgs),
    /// Show the next daily work task and suggested command.
    Next(NextArgs),
    /// Atomically claim a ready work task (pending -> in_progress with assignee).
    Claim(WorkClaimArgs),
    /// Release claimed work tasks. Empty filter values match nothing (fail closed).
    Release(WorkReleaseArgs),
    /// Move a live claim to another actor under a new claim id.
    Reassign(WorkReassignArgs),
    /// Show the daily work brief and suggested next command.
    Brief(WorkBriefArgs),
    /// Plan local checks and verify local receipts (`required`, `plan`, `run`, `runs`, `show`, `push-check`).
    Verify(WorkVerifyArgs),
    /// Write a work closeout packet for a work session.
    Closeout(WorkCloseoutArgs),
    /// Install, update, inspect, or uninstall managed Claude work-loop hooks.
    Hooks(WorkHooksArgs),
    /// Show or set the work-loop mode: strict, observe or off.
    Mode(WorkModeArgs),
    /// Show or switch safety rails (content guard and pre-push scanning); independent of the mode.
    Rails(WorkRailsArgs),
    /// Show current repo, task, session and dogfood work state.
    Status(WorkStatusArgs),
    /// Show the current work handoff point and next command.
    Resume(WorkResumeArgs),
    /// Run a managed Claude hook event (SessionStart, UserPromptSubmit, Stop; others NotPorted exit 3).
    #[command(name = "hook-run", disable_help_flag = true)]
    HookRun(WorkHookRunArgs),
    /// Unported `work` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct WorkHookRunArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<OsString>,
}

#[derive(Debug, Args)]
pub struct TasksArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Include completed and in-progress tasks.
    #[arg(long)]
    pub all: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ReadyArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Aggregate ready work across a named campaign lens (not ported yet).
    #[arg(long)]
    pub campaign: Option<String>,
    /// Include blocked tasks, blocker paths, and cycles.
    #[arg(long)]
    pub explain: bool,
    /// Partition the ready set into dispatch waves (not ported yet).
    #[arg(long)]
    pub parallel_safe: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct NextArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct WorkClaimArgs {
    /// Task id or unique prefix.
    pub task_id: Option<String>,
    /// Repo or workspace to update.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Human-readable actor / seat label.
    #[arg(long)]
    pub actor: String,
    /// Opaque claim request id (same id retries idempotently).
    #[arg(long)]
    pub claim_id: Option<String>,
    /// Claim the highest-priority ready task under one store lock.
    #[arg(long = "next")]
    pub claim_next: bool,
    /// CAS guard: require current assignee.
    #[arg(long)]
    pub if_actor: Option<String>,
    /// CAS guard: require current status.
    #[arg(long)]
    pub if_status: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct WorkReleaseArgs {
    /// Repo or workspace to update.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Task id filter. May be repeated. Empty values match nothing.
    #[arg(long)]
    pub task: Option<Vec<String>>,
    /// Actor filter. May be repeated. Empty values match nothing.
    #[arg(long)]
    pub actor: Option<Vec<String>>,
    /// Claim id filter. May be repeated. Empty values match nothing.
    #[arg(long)]
    pub claim_id: Option<Vec<String>>,
    /// Only release claims at least this many hours old.
    #[arg(long = "stale-after")]
    pub stale_after_hours: Option<f64>,
    /// CAS guard: require current assignee.
    #[arg(long)]
    pub if_actor: Option<String>,
    /// CAS guard: require current status.
    #[arg(long)]
    pub if_status: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct WorkReassignArgs {
    /// Task id or unique prefix.
    pub task_id: String,
    /// Repo or workspace to update.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// New actor / seat label.
    #[arg(long = "to-actor", alias = "actor")]
    pub to_actor: String,
    /// Refuse unless the live claim has this id.
    #[arg(long)]
    pub claim_id: Option<String>,
    /// Explicit id for the new claim; generated when absent.
    #[arg(long)]
    pub new_claim_id: Option<String>,
    /// CAS guard: require current assignee.
    #[arg(long)]
    pub if_actor: Option<String>,
    /// CAS guard: require current status.
    #[arg(long)]
    pub if_status: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct WorkBriefArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Maximum recent sessions to include.
    #[arg(long, default_value_t = 3)]
    pub limit: usize,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &WorkArgs) -> CommandOutcome {
    match &args.command {
        WorkCommand::Start(a) => work_session::run_start(a),
        WorkCommand::Note(a) => work_session::run_note(a),
        WorkCommand::End(a) => work_session::run_end(a),
        WorkCommand::Show(a) => work_session::run_show(a),
        WorkCommand::List(a) => work_session::run_list(a),
        WorkCommand::Latest(a) => work_session::run_latest(a),
        WorkCommand::Recap(a) => work_session::run_recap(a),
        WorkCommand::Tasks(a) => run_tasks(a),
        WorkCommand::Task(a) => work_task::dispatch(a),
        WorkCommand::Ready(a) => run_ready(a),
        WorkCommand::Next(a) => run_next(a),
        WorkCommand::Claim(a) => run_claim(a),
        WorkCommand::Release(a) => run_release(a),
        WorkCommand::Reassign(a) => run_reassign(a),
        WorkCommand::Brief(a) => run_brief(a),
        WorkCommand::Verify(a) => work_verify::dispatch(a),
        WorkCommand::Closeout(a) => run_closeout(a),
        WorkCommand::Hooks(a) => work_hooks::dispatch(a),
        WorkCommand::Mode(a) => work_mode::dispatch(a),
        WorkCommand::Rails(a) => work_rails::dispatch(a),
        WorkCommand::Status(a) => work_status::dispatch(a),
        WorkCommand::Resume(a) => work_resume::dispatch(a),
        WorkCommand::HookRun(raw) => hooks_entry::run_argv(&raw.args),
        WorkCommand::Unported(rest) => not_ported_subcommand("work", rest),
    }
}

fn open_workspace(target: &Path) -> Result<Workspace, WorkError> {
    Workspace::open(expand_user(target))
}

pub(super) fn emit_work_error(err: &WorkError, json_output: bool) -> CommandOutcome {
    let code = u8::try_from(err.exit_code).unwrap_or(1);
    if json_output && err.kind != ErrorKind::InvalidTarget {
        return CommandOutcome {
            exit_code: code,
            stdout: Some(err.to_json().to_pretty()),
            stderr: None,
        };
    }
    let mut lines = vec![format!("error: {}", err.message)];
    if err.kind == ErrorKind::Claim {
        if let Some(holder) = err.details.get("holder").and_then(Value::as_str) {
            lines.push(format!("holder: {holder}"));
        }
        if let Some(claim_id) = err.details.get("claim_id").and_then(Value::as_str) {
            lines.push(format!("claim_id: {claim_id}"));
        }
    }
    CommandOutcome::err(code, lines.join("\n"))
}

fn first_truthy_str(task: &Value, keys: &[&str]) -> String {
    for key in keys {
        if let Some(value) = task.get(key).and_then(Value::as_str) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

fn run_tasks(args: &TasksArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(err) => return emit_work_error(&err, args.json),
    };
    let ledger = match Ledger::read(&workspace) {
        Ok(l) => l,
        Err(err) => return emit_work_error(&err, args.json),
    };
    let mut task_items: Vec<Value> = ledger
        .tasks()
        .iter()
        .filter(|t| t.as_object().is_some())
        .cloned()
        .collect();
    task_items.sort_by_cached_key(|task| first_truthy_str(task, &["created_at", "id"]));
    if !args.all {
        task_items.retain(|task| {
            task.get("status")
                .and_then(Value::as_str)
                .unwrap_or("pending")
                == "pending"
        });
    }
    let readiness = resolve_readiness(&ledger);

    if args.json {
        let edges: Vec<Value> = ledger.edges().iter().map(|e| e.to_json()).collect();
        let payload = object([
            (
                "tasks_path",
                Value::str(workspace.tasks_path().display().to_string()),
            ),
            ("tasks", Value::Array(task_items)),
            ("edges", Value::Array(edges)),
            ("ready", readiness.to_json(false)),
        ]);
        return CommandOutcome::ok(payload.to_pretty());
    }

    let mut lines = vec![
        format!("work tasks: {}", workspace.root().display()),
        format!("tasks_path: {}", workspace.tasks_path().display()),
        format!("ready: {}", readiness.ready.len()),
    ];
    if task_items.is_empty() {
        lines.push("tasks: none".to_string());
        return CommandOutcome::ok(lines.join("\n"));
    }
    for task in &task_items {
        let id = task.get("id").map(Value::py_str).unwrap_or_default();
        let status = task
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        let ready_mark = if readiness.is_ready(&id) {
            " ready"
        } else {
            ""
        };
        let task_type = task.get("type").and_then(Value::as_str).unwrap_or("task");
        let priority = task
            .get("priority")
            .and_then(Value::as_str)
            .unwrap_or("normal");
        let acceptance_count = task
            .get("acceptance")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let text = task.get("text").map(Value::py_str).unwrap_or_default();
        lines.push(format!(
            "- {id} [{status}]{ready_mark} [{task_type} {priority} acceptance={acceptance_count}] {}",
            short_text(&text, 88)
        ));
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn run_ready(args: &ReadyArgs) -> CommandOutcome {
    if args.campaign.is_some() {
        return CommandOutcome::not_ported("work ready --campaign");
    }
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(err) => return emit_work_error(&err, args.json),
    };
    let ledger = match Ledger::read(&workspace) {
        Ok(l) => l,
        Err(err) => return emit_work_error(&err, args.json),
    };
    let target_str = workspace.root().display().to_string();
    let target_suffix = format!(" --target {}", shlex_quote(&target_str));
    let mut readiness = resolve_readiness(&ledger);
    for orphan in &mut readiness.orphans {
        for command in &mut orphan.repair_commands {
            command.push_str(&target_suffix);
        }
    }
    for blocked in &mut readiness.blocked {
        for dep in &mut blocked.missing_dependencies {
            for command in &mut dep.repair_commands {
                command.push_str(&target_suffix);
            }
        }
    }
    let explain = args.explain || args.json;
    let Value::Object(mut payload) = readiness.to_json(explain) else {
        unreachable!("Readiness::to_json always returns an object");
    };
    let edges: Vec<Value> = ledger.edges().iter().map(|e| e.to_json()).collect();
    payload.insert("target".into(), Value::str(target_str));
    payload.insert(
        "tasks_path".into(),
        Value::str(workspace.tasks_path().display().to_string()),
    );
    payload.insert("edges".into(), Value::Array(edges));
    payload.insert(
        "pending_count".into(),
        Value::int(pending_tasks(&ledger).len() as i64),
    );

    let waves_info = if args.parallel_safe {
        let waves = partition_ready_waves(&readiness.ready, ledger.tasks());
        let wave_values: Vec<Value> = waves
            .iter()
            .enumerate()
            .map(|(idx, (items, exclusive))| {
                let task_ids: Vec<Value> = items.iter().map(|i| Value::str(i.id.clone())).collect();
                let tasks_json: Vec<Value> = items
                    .iter()
                    .map(|i| {
                        let mut m = Map::new();
                        m.insert("id".into(), Value::str(i.id.clone()));
                        m.insert("text".into(), Value::str(i.text.clone()));
                        m.insert("status".into(), Value::str(i.status.clone()));
                        m.insert("source".into(), i.source.clone());
                        m.insert("type".into(), i.task_type.clone());
                        m.insert("priority".into(), i.priority.clone());
                        if let Some(ref seat) = i.seat_class {
                            m.insert("seat_class".into(), Value::str(seat.clone()));
                        }
                        if let Some(ref spend) = i.spend_by {
                            m.insert("spend_by".into(), Value::str(spend.clone()));
                        }
                        Value::Object(m)
                    })
                    .collect();
                object([
                    ("index", Value::int(idx as i64)),
                    ("task_ids", Value::Array(task_ids)),
                    ("tasks", Value::Array(tasks_json)),
                    ("exclusive", Value::Bool(*exclusive)),
                ])
            })
            .collect();
        payload.insert("parallel_safe".into(), Value::Bool(true));
        payload.insert("wave_count".into(), Value::int(wave_values.len() as i64));
        payload.insert("waves".into(), Value::Array(wave_values));
        payload.insert("partition_mode".into(), Value::str("file_overlap"));
        payload.insert("partition_degraded".into(), Value::Bool(true));
        payload.insert(
            "partition_degraded_reason".into(),
            Value::str("code-graph symbol impact unavailable"),
        );
        Some(waves)
    } else {
        None
    };

    if args.json {
        return CommandOutcome::ok(Value::Object(payload).to_pretty());
    }

    let mut lines = vec![
        format!("work ready: {}", workspace.root().display()),
        format!("ready: {}", readiness.ready.len()),
        format!("blocked: {}", readiness.blocked.len()),
        format!("cycles: {}", readiness.cycles.len()),
    ];
    if readiness.unknown_type_count > 0 {
        let suffix = if readiness.unknown_types.is_empty() {
            String::new()
        } else {
            format!(" ({})", readiness.unknown_types.join(","))
        };
        lines.push(format!(
            "unknown_type_count: {}{suffix}",
            readiness.unknown_type_count
        ));
    }
    if let Some(waves) = waves_info {
        lines.push(format!("waves: {}", waves.len()));
        lines.push("partition_mode: file_overlap".to_string());
        lines.push("partition_degraded: code-graph symbol impact unavailable".to_string());
        for (idx, (items, exclusive)) in waves.iter().enumerate() {
            let ex = if *exclusive { " exclusive" } else { "" };
            lines.push(format!("wave {idx}{ex}:"));
            for item in items {
                lines.push(format!(
                    "  - {} {}{}",
                    item.id,
                    short_text(&item.text, 88),
                    ready_annotations(item)
                ));
            }
        }
    } else {
        for item in &readiness.ready {
            lines.push(format!(
                "- {} {}{}",
                item.id,
                short_text(&item.text, 88),
                ready_annotations(item)
            ));
        }
    }
    if args.explain {
        for item in &readiness.blocked {
            lines.push(format!(
                "- blocked {} reason={} blockers={} {}",
                item.id,
                item.reason,
                item.blockers.len(),
                short_text(&item.title, 88)
            ));
            if item.has_dependency_lists {
                for blocker in &item.blocking_dependencies {
                    lines.push(format!(
                        "    blocking_dependency: {} [{}] via={}",
                        blocker.id,
                        blocker.status,
                        py_repr_list(&blocker.via)
                    ));
                }
                for dependency in &item.missing_dependencies {
                    lines.push(format!(
                        "    missing_dependency: {} via={}",
                        dependency.id,
                        py_repr_list(&dependency.via)
                    ));
                    for command in &dependency.repair_commands {
                        lines.push(format!("    repair: {command}"));
                    }
                }
            }
        }
        for cycle in &readiness.cycles {
            lines.push(format!(
                "- cycle reason=dependency_cycle nodes={}",
                cycle.nodes.join(",")
            ));
        }
        for orphan in &readiness.orphans {
            lines.push(format!(
                "- orphan {} via={}",
                orphan.id,
                py_repr_list(&orphan.via)
            ));
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

/// `_format_ready_annotations` from Python's text renderer.
fn ready_annotations(item: &ReadyTask) -> String {
    let mut parts = Vec::new();
    if let Some(seat_class) = item.seat_class.as_deref().filter(|value| !value.is_empty()) {
        parts.push(format!("seat_class={seat_class}"));
    }
    if let Some(spend_by) = item.spend_by.as_deref().filter(|value| !value.is_empty()) {
        parts.push(format!("spend_by={spend_by}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" [{}]", parts.join(", "))
    }
}

/// Render a string list the way Python's `repr(list[str])` prints it.
fn py_repr_list(items: &[String]) -> String {
    let rendered: Vec<String> = items
        .iter()
        .map(|item| format!("'{}'", item.replace('\\', "\\\\").replace('\'', "\\'")))
        .collect();
    format!("[{}]", rendered.join(", "))
}

fn run_next(args: &NextArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(err) => return emit_work_error(&err, args.json),
    };
    let brief = match build_brief(&workspace, &BriefArgs::default()) {
        Ok(b) => b,
        Err(err) => return emit_work_error(&err, args.json),
    };
    let has_active_session = brief
        .active_session
        .as_ref()
        .is_some_and(|session| matches!(session.get("valid"), Some(Value::Bool(true))));
    let suggested = if has_active_session || brief.next_source == NextSource::TaskLedgerBlocked {
        Some(brief.suggested_command.clone())
    } else {
        None
    };
    if args.json {
        let mut ready_map = match brief.readiness.to_json(false) {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        ready_map.insert("target".into(), Value::str(brief.target.clone()));
        ready_map.insert("tasks_path".into(), Value::str(brief.tasks_path.clone()));
        ready_map.insert(
            "pending_count".into(),
            Value::int(brief.pending_tasks.len() as i64),
        );
        let payload = object([
            ("target", Value::str(brief.target.clone())),
            (
                "active_session",
                brief.active_session.clone().unwrap_or(Value::Null),
            ),
            ("next", Value::str(brief.next.clone())),
            ("next_source", Value::str(brief.next_source.as_str())),
            ("task_id", brief.next_task_id.clone().unwrap_or(Value::Null)),
            ("suggested_command", suggested.clone().into()),
            ("ready", Value::Object(ready_map)),
        ]);
        return CommandOutcome::ok(payload.to_pretty());
    }

    let mut lines = vec![format!("work next: {}", brief.target)];
    match &brief.active_session {
        Some(active) => {
            let path = active.get("path").map(Value::py_str).unwrap_or_default();
            lines.push(format!("active_session: {path}"));
            if let Some(status) = active.get("status").and_then(Value::as_str) {
                lines.push(format!("active_session_status: {status}"));
            }
        }
        None => lines.push("active_session: none".to_string()),
    }
    lines.push(format!("next_source: {}", brief.next_source.as_str()));
    if let Some(task_id) = &brief.next_task_id {
        lines.push(format!("task_id: {}", task_id.py_str()));
    }
    lines.push(format!("next: {}", short_text(&brief.next, 120)));
    lines.push(match &suggested {
        Some(command) => format!("suggested_command: {command}"),
        None => "suggested_command: none".to_string(),
    });
    CommandOutcome::ok(lines.join("\n"))
}

fn run_claim(args: &WorkClaimArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(err) => return emit_work_error(&err, args.json),
    };
    if args.claim_next && args.task_id.is_some() {
        return CommandOutcome::err(2, "error: pass a task id or --next, not both");
    }
    if !args.claim_next && args.task_id.is_none() {
        return CommandOutcome::err(2, "error: claim requires a task id or --next");
    }
    if args.actor.trim().is_empty() {
        return CommandOutcome::err(2, "error: --actor is required");
    }
    let claim_args = ClaimArgs {
        task_id: args.task_id.clone(),
        actor: args.actor.clone(),
        claim_id: args.claim_id.clone(),
        claim_next: args.claim_next,
        if_actor: args.if_actor.clone(),
        if_status: args.if_status.clone(),
    };
    let outcome = match claim_task(&workspace, &claim_args) {
        Ok(o) => o,
        Err(err) => return emit_work_error(&err, args.json),
    };
    if args.json {
        return CommandOutcome::ok(outcome.to_json().to_pretty());
    }
    let mut lines = vec![
        format!("task: {}", outcome.task_id.py_str()),
        format!("status: {}", outcome.status.py_str()),
        format!("assignee: {}", outcome.assignee),
        format!("claim_id: {}", outcome.claim.claim_id),
        format!("claimed_at: {}", outcome.claim.claimed_at),
        format!(
            "created: {}",
            if outcome.created { "True" } else { "False" }
        ),
    ];
    if outcome.idempotent {
        lines.push("idempotent: true".to_string());
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn run_release(args: &WorkReleaseArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(err) => return emit_work_error(&err, args.json),
    };
    let release_args = ReleaseArgs {
        task_ids: args.task.clone(),
        actors: args.actor.clone(),
        claim_ids: args.claim_id.clone(),
        stale_after_hours: args.stale_after_hours,
        if_actor: args.if_actor.clone(),
        if_status: args.if_status.clone(),
    };
    let outcome = match release_tasks(&workspace, &release_args) {
        Ok(o) => o,
        Err(err) => return emit_work_error(&err, args.json),
    };
    if args.json {
        return CommandOutcome::ok(outcome.to_json().to_pretty());
    }
    let mut lines = vec![format!("released: {}", outcome.released.len())];
    for item in &outcome.released {
        lines.push(format!(
            "- {} was {} ({})",
            item.task_id.py_str(),
            item.released.actor,
            item.released.claim_id
        ));
    }
    if !outcome.skipped.is_empty() {
        lines.push(format!("skipped: {}", outcome.skipped.len()));
        for item in &outcome.skipped {
            lines.push(format!("- {}: {}", item.reason, item.message));
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn run_reassign(args: &WorkReassignArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(err) => return emit_work_error(&err, args.json),
    };
    let reassign_args = ReassignArgs {
        task_id: args.task_id.clone(),
        to_actor: args.to_actor.clone(),
        claim_id: args.claim_id.clone(),
        new_claim_id: args.new_claim_id.clone(),
        if_actor: args.if_actor.clone(),
        if_status: args.if_status.clone(),
    };
    let outcome = match reassign_task(&workspace, &reassign_args) {
        Ok(o) => o,
        Err(err) => return emit_work_error(&err, args.json),
    };
    if args.json {
        return CommandOutcome::ok(outcome.to_json().to_pretty());
    }
    let lines = [
        format!("task: {}", outcome.task_id.py_str()),
        "status: in_progress".to_string(),
        format!("assignee: {}", outcome.assignee),
        format!("previous_actor: {}", outcome.previous.actor),
        format!("previous_claim_id: {}", outcome.previous.claim_id),
        format!("claim_id: {}", outcome.claim.claim_id),
        format!("claimed_at: {}", outcome.claim.claimed_at),
    ];
    CommandOutcome::ok(lines.join("\n"))
}

fn run_brief(args: &WorkBriefArgs) -> CommandOutcome {
    if args.limit < 1 {
        return CommandOutcome::err(2, "error: --limit must be a positive integer");
    }
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(err) => return emit_work_error(&err, args.json),
    };
    let brief_args = BriefArgs {
        limit: args.limit,
        ..BriefArgs::default()
    };
    let brief = match build_brief(&workspace, &brief_args) {
        Ok(b) => b,
        Err(err) => return emit_work_error(&err, args.json),
    };
    if args.json {
        return CommandOutcome::ok(brief.to_json().to_pretty());
    }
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
    CommandOutcome::ok(lines.join("\n"))
}

fn normalize_footprint_path(raw: &str) -> Option<String> {
    let text = raw.trim();
    if text.is_empty()
        || text.starts_with('/')
        || text.starts_with('\\')
        || text.starts_with("\\\\")
        || text.starts_with("//")
    {
        return None;
    }
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return None;
    }
    let replaced = text.replace('\\', "/");
    let parts: Vec<&str> = replaced
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if parts.is_empty() || parts.contains(&"..") {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn task_footprint_files(task: &Value) -> std::collections::BTreeSet<String> {
    let mut files = std::collections::BTreeSet::new();
    let Some(meta) = task.get("metadata").and_then(Value::as_object) else {
        return files;
    };
    let sources = [
        meta.get("footprint")
            .and_then(Value::as_object)
            .and_then(|fp| fp.get("files"))
            .and_then(Value::as_array),
        meta.get("files").and_then(Value::as_array),
    ];
    for arr in sources.into_iter().flatten() {
        for item in arr {
            if let Some(s) = item.as_str() {
                if let Some(norm) = normalize_footprint_path(s) {
                    files.insert(norm);
                }
            }
        }
    }
    files
}

fn partition_ready_waves(ready: &[ReadyTask], tasks: &[Value]) -> Vec<(Vec<ReadyTask>, bool)> {
    let mut files_by_id: std::collections::HashMap<String, std::collections::BTreeSet<String>> =
        std::collections::HashMap::new();
    for task in tasks {
        if let Some(id) = task.get("id").and_then(Value::as_str) {
            files_by_id.insert(id.to_string(), task_footprint_files(task));
        }
    }

    let mut waves: Vec<(Vec<ReadyTask>, std::collections::BTreeSet<String>, bool)> = Vec::new();
    for item in ready {
        let item_files = files_by_id.get(&item.id).cloned().unwrap_or_default();
        let is_exclusive = item_files.is_empty();
        let mut placed = false;
        if !is_exclusive {
            for (wave_items, wave_files, wave_exclusive) in &mut waves {
                if *wave_exclusive {
                    continue;
                }
                if wave_files.is_disjoint(&item_files) {
                    wave_items.push(item.clone());
                    wave_files.extend(item_files.iter().cloned());
                    placed = true;
                    break;
                }
            }
        }
        if !placed {
            waves.push((vec![item.clone()], item_files, is_exclusive));
        }
    }
    waves
        .into_iter()
        .map(|(items, _, exclusive)| (items, exclusive))
        .collect()
}
