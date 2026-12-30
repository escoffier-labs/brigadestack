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
    /// Aggregate ready work across a named campaign lens.
    #[arg(long)]
    pub campaign: Option<String>,
    /// Include blocked tasks, blocker paths, and cycles.
    #[arg(long)]
    pub explain: bool,
    /// Partition the ready set into dispatch waves.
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
    if let Some(ref campaign) = args.campaign {
        return run_ready_campaign(args, campaign);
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

struct CampaignErr {
    message: String,
    reason: &'static str,
    details: Map,
    exit_code: u8,
}

impl CampaignErr {
    fn new(message: impl Into<String>, reason: &'static str, exit_code: u8) -> Self {
        Self {
            message: message.into(),
            reason,
            details: Map::new(),
            exit_code,
        }
    }

    fn with_detail(mut self, key: &str, value: Value) -> Self {
        self.details.insert(key.into(), value);
        self
    }

    fn emit(&self, json_output: bool) -> CommandOutcome {
        if json_output {
            let mut obj = self.details.clone();
            obj.insert("error".into(), Value::str(self.message.clone()));
            obj.insert("reason".into(), Value::str(self.reason));
            return CommandOutcome {
                exit_code: self.exit_code,
                stdout: Some(Value::Object(obj).to_pretty()),
                stderr: None,
            };
        }
        let mut lines = vec![format!("error: {}", self.message)];
        let member_errors = self
            .details
            .get("member_errors")
            .or_else(|| self.details.get("errors"))
            .and_then(Value::as_array);
        if let Some(errs) = member_errors.filter(|a| !a.is_empty()) {
            lines.push(format!("member_errors: {}", errs.len()));
        }
        if let Some(dangling) = self
            .details
            .get("dangling_endpoints")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            lines.push(format!("dangling_endpoints: {}", dangling.len()));
        }
        CommandOutcome::err(self.exit_code, lines.join("\n"))
    }
}

struct CampaignMember {
    id: String,
    path: String,
    label: Option<String>,
}

struct CampaignEdge {
    source: String,
    target: String,
    edge_type: String,
}

struct CampaignConfig {
    version: i64,
    name: String,
    members: Vec<CampaignMember>,
    edges: Vec<CampaignEdge>,
}

fn split_qualified_id(qualified: &str) -> Option<(&str, &str)> {
    let (member_id, local_id) = qualified.split_once(':')?;
    let m = member_id.trim();
    let l = local_id.trim();
    if m.is_empty() || l.is_empty() {
        None
    } else {
        Some((m, l))
    }
}

fn resolve_campaign_path(workspace: &Path, campaign: &str) -> Result<PathBuf, CampaignErr> {
    let value = campaign.trim();
    if value.is_empty() {
        return Err(
            CampaignErr::new("campaign name is required", "invalid_campaign", 2)
                .with_detail("campaign", Value::str(campaign)),
        );
    }
    let raw = expand_user(Path::new(value));
    let resolved = if raw.is_absolute() {
        brigade_memory::fsio::resolve(&raw)
    } else if value.contains('/') || value.contains('\\') || value.ends_with(".json") {
        brigade_memory::fsio::resolve(&workspace.join(raw))
    } else {
        brigade_memory::fsio::resolve(
            &workspace
                .join(".brigade")
                .join("campaigns")
                .join(format!("{value}.json")),
        )
    };
    Ok(resolved)
}

fn load_campaign(
    workspace: &Path,
    campaign: &str,
) -> Result<(CampaignConfig, PathBuf), CampaignErr> {
    let path = resolve_campaign_path(workspace, campaign)?;
    if !path.is_file() {
        return Err(CampaignErr::new(
            format!("campaign not found: {}", path.display()),
            "missing_campaign",
            1,
        )
        .with_detail("campaign_path", Value::str(path.display().to_string())));
    }
    let raw_text = std::fs::read_to_string(&path).map_err(|err| {
        CampaignErr::new(
            format!("could not read campaign: {err}"),
            "invalid_campaign",
            2,
        )
        .with_detail("campaign_path", Value::str(path.display().to_string()))
    })?;
    let raw = brigade_work::json::parse(&raw_text).map_err(|err| {
        CampaignErr::new(
            format!("could not read campaign: {err}"),
            "invalid_campaign",
            2,
        )
        .with_detail("campaign_path", Value::str(path.display().to_string()))
    })?;
    let name_hint = if path.extension().and_then(|e| e.to_str()) == Some("json") {
        path.file_stem().and_then(|s| s.to_str()).unwrap_or("")
    } else {
        path.file_name().and_then(|s| s.to_str()).unwrap_or("")
    };
    let config = normalize_campaign(&raw, name_hint)?;
    Ok((config, path))
}

fn normalize_campaign(raw: &Value, name_hint: &str) -> Result<CampaignConfig, CampaignErr> {
    let Some(obj) = raw.as_object() else {
        return Err(CampaignErr::new(
            "campaign config must be a JSON object",
            "invalid_campaign",
            2,
        ));
    };
    let version = match obj.get("version") {
        None | Some(Value::Null) => 1,
        Some(Value::Int(s)) if s == "1" => 1,
        Some(other) => {
            return Err(CampaignErr::new(
                format!(
                    "unsupported campaign version: {} (expected 1)",
                    other.py_str()
                ),
                "invalid_campaign",
                2,
            )
            .with_detail("version", other.clone()));
        }
    };
    let resolved_name = match obj.get("name") {
        None | Some(Value::Null) if !name_hint.trim().is_empty() => name_hint.trim().to_string(),
        Some(Value::Str(s)) if !s.trim().is_empty() => s.trim().to_string(),
        _ => {
            return Err(CampaignErr::new(
                "campaign: name must be a non-empty string",
                "invalid_campaign",
                2,
            )
            .with_detail("field", Value::str("name")));
        }
    };

    let Some(raw_members) = obj.get("members").and_then(Value::as_array) else {
        return Err(CampaignErr::new(
            "campaign members must be a non-empty list",
            "invalid_campaign",
            2,
        ));
    };
    if raw_members.is_empty() {
        return Err(CampaignErr::new(
            "campaign members must be a non-empty list",
            "invalid_campaign",
            2,
        ));
    }

    let mut members = Vec::with_capacity(raw_members.len());
    let mut seen_ids = std::collections::BTreeSet::new();
    for (idx, item) in raw_members.iter().enumerate() {
        let label = format!("members[{idx}]");
        let Some(m) = item.as_object() else {
            return Err(CampaignErr::new(
                format!("{label}: expected object"),
                "invalid_campaign",
                2,
            )
            .with_detail("index", Value::int(idx as i64)));
        };
        let member_id = match m.get("id").and_then(Value::as_str).map(str::trim) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => {
                return Err(CampaignErr::new(
                    format!("{label}: id must be a non-empty string"),
                    "invalid_campaign",
                    2,
                )
                .with_detail("field", Value::str("id")));
            }
        };
        if member_id.contains(':') {
            return Err(CampaignErr::new(
                format!("{label}: id cannot contain ':'"),
                "invalid_campaign",
                2,
            )
            .with_detail("id", Value::str(member_id)));
        }
        if !seen_ids.insert(member_id.clone()) {
            return Err(CampaignErr::new(
                format!("duplicate campaign member id: {member_id}"),
                "invalid_campaign",
                2,
            )
            .with_detail("id", Value::str(member_id)));
        }
        let path = match m.get("path").and_then(Value::as_str).map(str::trim) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => {
                return Err(CampaignErr::new(
                    format!("{label}: path must be a non-empty string"),
                    "invalid_campaign",
                    2,
                )
                .with_detail("field", Value::str("path")));
            }
        };
        let member_label = m
            .get("label")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        members.push(CampaignMember {
            id: member_id,
            path,
            label: member_label,
        });
    }

    let raw_edges = match obj.get("edges") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(arr)) => arr.as_slice(),
        Some(_) => {
            return Err(CampaignErr::new(
                "campaign edges must be a list when present",
                "invalid_campaign",
                2,
            ));
        }
    };
    let mut edges = Vec::new();
    let mut seen_edges = std::collections::BTreeSet::new();
    for (idx, item) in raw_edges.iter().enumerate() {
        let label = format!("edges[{idx}]");
        let Some(e) = item.as_object() else {
            return Err(CampaignErr::new(
                format!("{label}: expected object"),
                "invalid_campaign",
                2,
            )
            .with_detail("index", Value::int(idx as i64)));
        };
        let edge_type = match e.get("type") {
            None => "blocks".to_string(),
            Some(Value::Str(s)) if s.trim() == "blocks" => "blocks".to_string(),
            Some(other) => {
                return Err(CampaignErr::new(
                    format!(
                        "{label}: type must be one of: blocks (cross-repo campaign edges are blocks-only)"
                    ),
                    "invalid_campaign",
                    2,
                )
                .with_detail("type", other.clone())
                .with_detail("allowed", Value::Array(vec![Value::str("blocks")])));
            }
        };
        let source = match e.get("source").and_then(Value::as_str).map(str::trim) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => {
                return Err(CampaignErr::new(
                    format!("{label}: source must be a non-empty string"),
                    "invalid_campaign",
                    2,
                )
                .with_detail("field", Value::str("source")));
            }
        };
        let target = match e.get("target").and_then(Value::as_str).map(str::trim) {
            Some(s) if !s.is_empty() => s.to_string(),
            _ => {
                return Err(CampaignErr::new(
                    format!("{label}: target must be a non-empty string"),
                    "invalid_campaign",
                    2,
                )
                .with_detail("field", Value::str("target")));
            }
        };
        for (endpoint_name, endpoint) in [("source", &source), ("target", &target)] {
            let Some((member_id, _)) = split_qualified_id(endpoint) else {
                return Err(CampaignErr::new(
                    format!("{label}: {endpoint_name} must be repo-qualified as member_id:task_id"),
                    "invalid_campaign",
                    2,
                )
                .with_detail(endpoint_name, Value::str(endpoint.clone())));
            };
            if !seen_ids.contains(member_id) {
                return Err(CampaignErr::new(
                    format!("{label}: {endpoint_name} references unknown member '{member_id}'"),
                    "invalid_campaign",
                    2,
                )
                .with_detail(endpoint_name, Value::str(endpoint.clone()))
                .with_detail("member_id", Value::str(member_id)));
            }
        }
        let key = (source.clone(), target.clone(), edge_type.clone());
        if seen_edges.insert(key) {
            edges.push(CampaignEdge {
                source,
                target,
                edge_type,
            });
        }
    }

    Ok(CampaignConfig {
        version,
        name: resolved_name,
        members,
        edges,
    })
}

fn annotate_qualified_item(item: &mut Value) {
    if let Some(obj) = item.as_object_mut() {
        let qualified = obj
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_default();
        if let Some((repo, local_id)) = split_qualified_id(&qualified) {
            obj.insert("repo".into(), Value::str(repo));
            obj.insert("local_id".into(), Value::str(local_id));
        }
    }
}

fn run_ready_campaign(args: &ReadyArgs, campaign: &str) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(err) => return emit_work_error(&err, args.json),
    };
    let (config, campaign_path) = match load_campaign(workspace.root(), campaign) {
        Ok(pair) => pair,
        Err(err) => return err.emit(args.json),
    };

    let mut synthetic_tasks: Vec<Value> = Vec::new();
    let mut synthetic_edges: Vec<Value> = Vec::new();
    let mut members_info: Vec<Value> = Vec::new();
    let mut member_errors: Vec<Value> = Vec::new();
    let mut member_ids_ordered: Vec<String> = Vec::new();

    for member in &config.members {
        let raw_path = expand_user(Path::new(&member.path));
        let member_target = brigade_memory::fsio::resolve(&if raw_path.is_absolute() {
            raw_path
        } else {
            workspace.root().join(raw_path)
        });
        let mut info = Map::new();
        info.insert("id".into(), Value::str(member.id.clone()));
        info.insert("path".into(), Value::str(member.path.clone()));
        info.insert(
            "target".into(),
            Value::str(member_target.display().to_string()),
        );
        info.insert("ok".into(), Value::Bool(false));
        if let Some(ref lbl) = member.label {
            info.insert("label".into(), Value::str(lbl.clone()));
        }

        if !member_target.is_dir() {
            let msg = format!(
                "campaign member path is not a directory: {}",
                member_target.display()
            );
            let err_obj = object([
                ("reason", Value::str("missing_member")),
                ("member_id", Value::str(member.id.clone())),
                ("path", Value::str(member.path.clone())),
                ("target", Value::str(member_target.display().to_string())),
                ("error", Value::str(msg.clone())),
            ]);
            info.insert("error".into(), Value::str(msg));
            member_errors.push(err_obj);
            members_info.push(Value::Object(info));
            continue;
        }

        let tasks_path = member_target
            .join(".brigade")
            .join("work")
            .join("tasks.json");
        let ledger = if !tasks_path.exists() {
            Ledger::empty()
        } else {
            let raw_text = match std::fs::read_to_string(&tasks_path) {
                Ok(t) => t,
                Err(err) => {
                    let msg = format!(
                        "campaign member ledger unreadable: {}: {err}",
                        tasks_path.display()
                    );
                    let err_obj = object([
                        ("reason", Value::str("unreadable_member")),
                        ("member_id", Value::str(member.id.clone())),
                        ("path", Value::str(member.path.clone())),
                        ("target", Value::str(member_target.display().to_string())),
                        ("tasks_path", Value::str(tasks_path.display().to_string())),
                        ("error", Value::str(msg.clone())),
                    ]);
                    info.insert("error".into(), Value::str(msg));
                    member_errors.push(err_obj);
                    members_info.push(Value::Object(info));
                    continue;
                }
            };
            let parsed = match brigade_work::json::parse(&raw_text) {
                Ok(v) if v.as_object().is_some() => v,
                Ok(_) => {
                    let msg = format!(
                        "campaign member ledger must be a JSON object: {}",
                        tasks_path.display()
                    );
                    let err_obj = object([
                        ("reason", Value::str("unreadable_member")),
                        ("member_id", Value::str(member.id.clone())),
                        ("path", Value::str(member.path.clone())),
                        ("target", Value::str(member_target.display().to_string())),
                        ("tasks_path", Value::str(tasks_path.display().to_string())),
                        ("error", Value::str(msg.clone())),
                    ]);
                    info.insert("error".into(), Value::str(msg));
                    member_errors.push(err_obj);
                    members_info.push(Value::Object(info));
                    continue;
                }
                Err(err) => {
                    let msg = format!(
                        "campaign member ledger unreadable: {}: {err}",
                        tasks_path.display()
                    );
                    let err_obj = object([
                        ("reason", Value::str("unreadable_member")),
                        ("member_id", Value::str(member.id.clone())),
                        ("path", Value::str(member.path.clone())),
                        ("target", Value::str(member_target.display().to_string())),
                        ("tasks_path", Value::str(tasks_path.display().to_string())),
                        ("error", Value::str(msg.clone())),
                    ]);
                    info.insert("error".into(), Value::str(msg));
                    member_errors.push(err_obj);
                    members_info.push(Value::Object(info));
                    continue;
                }
            };
            match Ledger::from_value(parsed, &tasks_path.display().to_string()) {
                Ok(l) => l,
                Err(err) => {
                    let msg = format!(
                        "campaign member ledger unreadable: {}: {}",
                        tasks_path.display(),
                        err.message
                    );
                    let err_obj = object([
                        ("reason", Value::str("unreadable_member")),
                        ("member_id", Value::str(member.id.clone())),
                        ("path", Value::str(member.path.clone())),
                        ("target", Value::str(member_target.display().to_string())),
                        ("tasks_path", Value::str(tasks_path.display().to_string())),
                        ("error", Value::str(msg.clone())),
                    ]);
                    info.insert("error".into(), Value::str(msg));
                    member_errors.push(err_obj);
                    members_info.push(Value::Object(info));
                    continue;
                }
            }
        };

        let mut task_count = 0usize;
        for task in ledger.tasks() {
            if let Some(obj) = task.as_object() {
                task_count += 1;
                let mut qualified = obj.clone();
                if let Some(local_id) = obj
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    qualified.insert("id".into(), Value::str(format!("{}:{local_id}", member.id)));
                    qualified.insert("repo".into(), Value::str(member.id.clone()));
                    qualified.insert("local_id".into(), Value::str(local_id));
                    qualified.insert(
                        "target".into(),
                        Value::str(member_target.display().to_string()),
                    );
                }
                synthetic_tasks.push(Value::Object(qualified));
            }
        }
        let local_edges = ledger.edges();
        for edge in &local_edges {
            let mut e = Map::new();
            e.insert(
                "source".into(),
                Value::str(format!("{}:{}", member.id, edge.source)),
            );
            e.insert(
                "target".into(),
                Value::str(format!("{}:{}", member.id, edge.target)),
            );
            e.insert("type".into(), Value::str(edge.edge_type.clone()));
            if let Some(ref id) = edge.id {
                e.insert("id".into(), Value::str(id.clone()));
            }
            if let Some(ref created) = edge.created_at {
                e.insert("created_at".into(), Value::str(created.clone()));
            }
            e.insert("repo".into(), Value::str(member.id.clone()));
            synthetic_edges.push(Value::Object(e));
        }

        info.insert("ok".into(), Value::Bool(true));
        info.insert("task_count".into(), Value::int(task_count as i64));
        info.insert("edge_count".into(), Value::int(local_edges.len() as i64));
        info.insert(
            "tasks_path".into(),
            Value::str(tasks_path.display().to_string()),
        );
        members_info.push(Value::Object(info));
        member_ids_ordered.push(member.id.clone());
    }

    if !member_errors.is_empty() {
        let has_missing = member_errors
            .iter()
            .any(|e| e.get("reason").and_then(Value::as_str) == Some("missing_member"));
        let err = CampaignErr::new(
            "campaign members missing or unreadable",
            if has_missing {
                "missing_member"
            } else {
                "unreadable_member"
            },
            1,
        )
        .with_detail("members", Value::Array(members_info))
        .with_detail("member_errors", Value::Array(member_errors.clone()))
        .with_detail("errors", Value::Array(member_errors));
        return err.emit(args.json);
    }

    let mut known_task_ids = std::collections::BTreeSet::new();
    for task in &synthetic_tasks {
        if let Some(id) = task
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            known_task_ids.insert(id.to_string());
        }
    }
    let mut dangling = Vec::new();
    for (idx, edge) in config.edges.iter().enumerate() {
        for (ep_name, ep_val) in [("source", &edge.source), ("target", &edge.target)] {
            if !known_task_ids.contains(ep_val) {
                dangling.push(object([
                    ("index", Value::int(idx as i64)),
                    ("endpoint", Value::str(ep_name)),
                    ("id", Value::str(ep_val.clone())),
                    ("type", Value::str(edge.edge_type.clone())),
                ]));
            }
        }
    }
    if !dangling.is_empty() {
        let err = CampaignErr::new(
            "campaign edge endpoints must name existing member tasks",
            "dangling_campaign_edge",
            1,
        )
        .with_detail("dangling_endpoints", Value::Array(dangling));
        return err.emit(args.json);
    }

    let campaign_edges_json: Vec<Value> = config
        .edges
        .iter()
        .map(|e| {
            object([
                ("source", Value::str(e.source.clone())),
                ("target", Value::str(e.target.clone())),
                ("type", Value::str(e.edge_type.clone())),
            ])
        })
        .collect();
    for edge in &config.edges {
        synthetic_edges.push(object([
            ("source", Value::str(edge.source.clone())),
            ("target", Value::str(edge.target.clone())),
            ("type", Value::str(edge.edge_type.clone())),
            ("campaign", Value::Bool(true)),
        ]));
    }

    let synthetic_val = object([
        ("version", Value::int(2)),
        ("tasks", Value::Array(synthetic_tasks)),
        ("edges", Value::Array(synthetic_edges)),
    ]);
    let synthetic_ledger =
        match Ledger::from_value(synthetic_val, &campaign_path.display().to_string()) {
            Ok(l) => l,
            Err(err) => return emit_work_error(&err, args.json),
        };

    let mut readiness = resolve_readiness(&synthetic_ledger);
    for orphan in &mut readiness.orphans {
        orphan.repair_commands.clear();
    }
    let explain = args.explain || args.json;
    let Value::Object(mut payload) = readiness.to_json(explain) else {
        unreachable!("Readiness::to_json always returns an object");
    };
    if let Some(Value::Array(ready_arr)) = payload.get_mut("ready") {
        for item in ready_arr {
            annotate_qualified_item(item);
        }
    }
    if explain {
        if let Some(Value::Array(blocked_arr)) = payload.get_mut("blocked") {
            for item in blocked_arr {
                annotate_qualified_item(item);
            }
        }
    }
    if let Some(Value::Array(orphans_arr)) = payload.get_mut("orphans") {
        for item in orphans_arr {
            if let Some(obj) = item.as_object_mut() {
                obj.remove("repair_commands");
            }
        }
    }

    let edges_json: Vec<Value> = synthetic_ledger
        .edges()
        .iter()
        .map(|e| e.to_json())
        .collect();
    payload.insert(
        "target".into(),
        Value::str(workspace.root().display().to_string()),
    );
    payload.insert("campaign".into(), Value::str(config.name.clone()));
    payload.insert(
        "campaign_path".into(),
        Value::str(campaign_path.display().to_string()),
    );
    payload.insert("campaign_version".into(), Value::int(config.version));
    payload.insert("member_count".into(), Value::int(members_info.len() as i64));
    payload.insert("members".into(), Value::Array(members_info));
    payload.insert("campaign_edges".into(), Value::Array(campaign_edges_json));
    payload.insert("edges".into(), Value::Array(edges_json));
    payload.insert(
        "pending_count".into(),
        Value::int(pending_tasks(&synthetic_ledger).len() as i64),
    );
    payload.insert("member_errors".into(), Value::Array(Vec::new()));
    payload.insert("member_error_count".into(), Value::int(0));

    let waves_info = if args.parallel_safe {
        let mut composed_tasks: Vec<Vec<ReadyTask>> = Vec::new();
        let mut composed_exclusive: Vec<bool> = Vec::new();
        let mut member_partitions: Vec<Value> = Vec::new();
        let mut degrade_reasons: Vec<String> = Vec::new();

        for member_id in &member_ids_ordered {
            let member_ready: Vec<ReadyTask> = readiness
                .ready
                .iter()
                .filter(|item| {
                    split_qualified_id(&item.id).is_some_and(|(m, _)| m == member_id.as_str())
                })
                .cloned()
                .collect();
            if member_ready.is_empty() {
                continue;
            }
            let local_waves = partition_ready_waves(&member_ready, synthetic_ledger.tasks());
            member_partitions.push(object([
                ("member_id", Value::str(member_id.clone())),
                ("partition_mode", Value::str("file_overlap")),
                ("partition_degraded", Value::Bool(true)),
                (
                    "partition_degraded_reason",
                    Value::str("code-graph symbol impact unavailable"),
                ),
                ("wave_count", Value::int(local_waves.len() as i64)),
            ]));
            degrade_reasons.push(format!("{member_id}: code-graph symbol impact unavailable"));
            for (idx, (items, local_exclusive)) in local_waves.into_iter().enumerate() {
                if items.is_empty() {
                    continue;
                }
                while composed_tasks.len() <= idx {
                    composed_tasks.push(Vec::new());
                    composed_exclusive.push(false);
                }
                if composed_tasks[idx].is_empty() && local_exclusive && items.len() == 1 {
                    composed_exclusive[idx] = true;
                }
                composed_tasks[idx].extend(items);
                if composed_tasks[idx].len() > 1 {
                    composed_exclusive[idx] = false;
                }
            }
        }

        let waves_pairs: Vec<(Vec<ReadyTask>, bool)> =
            composed_tasks.into_iter().zip(composed_exclusive).collect();
        let wave_values: Vec<Value> = waves_pairs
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
                        if let Some((repo, local_id)) = split_qualified_id(&i.id) {
                            m.insert("repo".into(), Value::str(repo));
                            m.insert("local_id".into(), Value::str(local_id));
                        }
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
        payload.insert(
            "partition_degraded".into(),
            Value::Bool(!degrade_reasons.is_empty()),
        );
        if !degrade_reasons.is_empty() {
            payload.insert(
                "partition_degraded_reason".into(),
                Value::str(degrade_reasons.join("; ")),
            );
        }
        payload.insert("member_partitions".into(), Value::Array(member_partitions));
        Some((waves_pairs, degrade_reasons))
    } else {
        None
    };

    if args.json {
        return CommandOutcome::ok(Value::Object(payload).to_pretty());
    }

    let mut lines = vec![
        format!(
            "work ready campaign: {} ({})",
            config.name,
            workspace.root().display()
        ),
        format!("members: {}", config.members.len()),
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
    if let Some((waves, degrade_reasons)) = waves_info {
        lines.push(format!("waves: {}", waves.len()));
        lines.push("partition_mode: file_overlap".to_string());
        if !degrade_reasons.is_empty() {
            lines.push(format!(
                "partition_degraded: {}",
                degrade_reasons.join("; ")
            ));
        }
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
