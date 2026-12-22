//! `brigade work task` CLI wiring (`add`, `done`, `edge remove`).
//!
//! Mirrors `src/brigade/work_cmd/session/task_ops.py` and
//! `src/brigade/cli/work/registration.py`. Unported task subcommands (such as
//! `plan`) and `--from-issue` stay on the explicit `NotPorted` path (exit 3).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use brigade_work::error::{ErrorKind, WorkError};
use brigade_work::json::{self, Map, Value, object, py_strip};
use brigade_work::ledger::{EDGE_TYPES, REASON_OPEN_CHILDREN};
use brigade_work::tasks::{
    AddTaskArgs, RemoveEdgeArgs, TASK_TEMPLATE_NAMES, add_task, apply_graph_plan,
    combined_acceptance, complete_task, dispatch_annotations, lookup_template,
    normalize_seat_class, normalize_spend_by, parse_deps_spec, remove_edge, task_acceptance,
};
use brigade_work::workspace::{TASK_PRIORITIES, TASK_SEAT_CLASSES, TASK_TYPES, Workspace};
use clap::{Args, Subcommand};

use crate::CommandOutcome;
use crate::commands::{expand_user, not_ported_subcommand, short_text};
use crate::dogfood::Dogfood;

#[derive(Debug, Args)]
pub struct WorkTaskArgs {
    #[command(subcommand)]
    pub command: WorkTaskCommand,
}

#[derive(Debug, Subcommand)]
pub enum WorkTaskCommand {
    /// Add a task to the work task ledger, or apply a bulk graph plan.
    Add(Box<WorkTaskAddArgs>),
    /// Mark a work task done by id or unique prefix.
    Done(WorkTaskDoneArgs),
    /// Manage dependency edges between work tasks (`remove`).
    Edge(WorkTaskEdgeArgs),
    /// Unported `work task` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct WorkTaskAddArgs {
    /// Repo or workspace to update.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Import the latest extracted next step from dogfood runs.
    #[arg(long)]
    pub from_next: bool,
    /// Import a task from a GitHub issue (not yet ported; exit 3).
    #[arg(long)]
    pub from_issue: Option<String>,
    /// Task type.
    #[arg(long = "type", default_value = "task")]
    pub task_type: String,
    /// Task priority.
    #[arg(long, default_value = "normal")]
    pub priority: String,
    /// Acceptance criterion (repeatable).
    #[arg(long)]
    pub acceptance: Vec<String>,
    /// Built-in task template.
    #[arg(long)]
    pub template: Option<String>,
    /// Dependency edge spec `type:id` (repeatable).
    #[arg(long)]
    pub deps: Vec<String>,
    /// Predicted symbol name or id (repeatable).
    #[arg(long)]
    pub symbol: Vec<String>,
    /// Predicted file path (repeatable).
    #[arg(long)]
    pub file: Vec<String>,
    /// Optional quota seat-class hint: mechanical, judgment, or review.
    #[arg(long)]
    pub seat_class: Option<String>,
    /// Optional ISO-8601 date or datetime spend-by deadline.
    #[arg(long)]
    pub spend_by: Option<String>,
    /// Path to a graph plan JSON file for atomic bulk import.
    #[arg(long)]
    pub graph: Option<PathBuf>,
    /// Validate a --graph plan without mutating the ledger.
    #[arg(long)]
    pub dry_run: bool,
    /// Print machine-readable JSON where supported.
    #[arg(long)]
    pub json: bool,
    /// Task description text.
    pub text: Vec<String>,
}

#[derive(Debug, Args)]
pub struct WorkTaskDoneArgs {
    /// Task id or unique prefix to mark done.
    pub task_id: String,
    /// Repo or workspace to update.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Allow closing a parent task that still has open children.
    #[arg(long)]
    pub force: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct WorkTaskEdgeArgs {
    #[command(subcommand)]
    pub command: WorkTaskEdgeCommand,
}

#[derive(Debug, Subcommand)]
pub enum WorkTaskEdgeCommand {
    /// Remove a dependency edge by id or by type/source/target.
    Remove(WorkTaskEdgeRemoveArgs),
    /// Unported `work task edge` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct WorkTaskEdgeRemoveArgs {
    /// Repo or workspace to update.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Edge id to remove.
    #[arg(long)]
    pub id: Option<String>,
    /// Edge type: blocks, parent-child, or discovered-from.
    #[arg(long = "type")]
    pub edge_type: Option<String>,
    /// Source task id (or unique prefix).
    #[arg(long)]
    pub source: Option<String>,
    /// Target task id (or unique prefix).
    #[arg(long = "edge-target")]
    pub edge_target: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &WorkTaskArgs) -> CommandOutcome {
    match &args.command {
        WorkTaskCommand::Add(a) => run_add(a),
        WorkTaskCommand::Done(a) => run_done(a),
        WorkTaskCommand::Edge(a) => dispatch_edge(a),
        WorkTaskCommand::Unported(rest) => not_ported_subcommand("work task", rest),
    }
}

fn dispatch_edge(args: &WorkTaskEdgeArgs) -> CommandOutcome {
    match &args.command {
        WorkTaskEdgeCommand::Remove(a) => run_edge_remove(a),
        WorkTaskEdgeCommand::Unported(rest) => not_ported_subcommand("work task edge", rest),
    }
}

fn exit_code_u8(err: &WorkError) -> u8 {
    u8::try_from(err.exit_code).unwrap_or(1)
}

fn open_workspace(target: &Path) -> Result<Workspace, CommandOutcome> {
    let expanded = expand_user(target);
    Workspace::open(&expanded)
        .map_err(|err| CommandOutcome::err(exit_code_u8(&err), format!("error: {}", err.message)))
}

fn emit_edge_or_ledger_error(err: &WorkError, json_output: bool) -> CommandOutcome {
    let code = exit_code_u8(err);
    if json_output && err.kind == ErrorKind::Edge {
        let mut map = Map::new();
        map.insert("error".into(), Value::str(err.message.clone()));
        map.insert("reason".into(), Value::str(err.reason.clone()));
        for (k, v) in &err.details {
            map.insert(k.clone(), v.clone());
        }
        return CommandOutcome {
            exit_code: code,
            stdout: Some(Value::Object(map).to_pretty()),
            stderr: Some(format!("error: {}", err.message)),
        };
    }
    if json_output
        && matches!(
            err.kind,
            ErrorKind::Ledger | ErrorKind::Lock | ErrorKind::LockTimeout
        )
    {
        return CommandOutcome {
            exit_code: code,
            stdout: Some(err.to_json().to_pretty()),
            stderr: None,
        };
    }
    CommandOutcome::err(code, format!("error: {}", err.message))
}

fn py_bool(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

fn latest_run_next_metadata(workspace: &Workspace) -> (Option<String>, Map) {
    let mut metadata = Map::new();
    let Ok(dogfood) = Dogfood::read(workspace.root()) else {
        metadata.insert("dogfood_next_source".into(), Value::Null);
        return (None, metadata);
    };
    let latest = dogfood.latest_run();
    let next_source = latest.and_then(|r| r.next_source);
    metadata.insert(
        "dogfood_next_source".into(),
        next_source.map_or(Value::Null, Value::str),
    );
    if let Some(run) = latest {
        metadata.insert(
            "run_path".into(),
            Value::str(run.path.display().to_string()),
        );
        for (meta_key, run_key) in [
            ("run_started_at", "started_at"),
            ("run_status", "status"),
            ("run_task", "task"),
        ] {
            metadata.insert(
                meta_key.into(),
                run.meta.get(run_key).cloned().unwrap_or(Value::Null),
            );
        }
    }
    let next_step = latest
        .and_then(|r| r.next.as_deref())
        .map(py_strip)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (next_step, metadata)
}

fn run_add(args: &WorkTaskAddArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };

    if !TASK_TYPES.contains(&args.task_type.as_str()) {
        return CommandOutcome::err(
            2,
            format!("error: --type must be one of: {}", TASK_TYPES.join(", ")),
        );
    }
    if !TASK_PRIORITIES.contains(&args.priority.as_str()) {
        return CommandOutcome::err(
            2,
            format!(
                "error: --priority must be one of: {}",
                TASK_PRIORITIES.join(", ")
            ),
        );
    }
    if let Some(tpl) = args.template.as_deref() {
        if lookup_template(tpl).is_none() {
            return CommandOutcome::err(
                2,
                format!(
                    "error: --template must be one of: {}",
                    TASK_TEMPLATE_NAMES.join(", ")
                ),
            );
        }
    }

    let joined_text = if args.text.is_empty() {
        None
    } else {
        Some(args.text.join(" "))
    };

    if let Some(graph_path) = &args.graph {
        if joined_text.is_some()
            || args.from_next
            || args.from_issue.is_some()
            || !args.deps.is_empty()
            || args.seat_class.is_some()
            || args.spend_by.is_some()
        {
            return CommandOutcome::err(
                2,
                "error: --graph cannot be combined with task text, --from-next, --from-issue, --deps, --seat-class, or --spend-by",
            );
        }
        let expanded = expand_user(graph_path);
        let resolved_graph = brigade_memory::fsio::resolve(&expanded);
        if !resolved_graph.is_file() {
            return CommandOutcome::err(
                1,
                format!("error: graph plan not found: {}", resolved_graph.display()),
            );
        }
        let raw = match fs::read_to_string(&resolved_graph) {
            Ok(content) => content,
            Err(err) => {
                return CommandOutcome::err(2, format!("error: could not read graph plan: {err}"));
            }
        };
        let plan = match json::parse(&raw) {
            Ok(value) => value,
            Err(err) => {
                return CommandOutcome::err(2, format!("error: could not read graph plan: {err}"));
            }
        };
        let outcome = match apply_graph_plan(&workspace, &plan, args.dry_run) {
            Ok(res) => res,
            Err(err) => return emit_edge_or_ledger_error(&err, args.json),
        };
        if args.json {
            return CommandOutcome::ok(outcome.to_json().to_pretty());
        }
        let mut lines = Vec::new();
        lines.push(format!("graph: {}", resolved_graph.display()));
        lines.push(format!("dry_run: {}", py_bool(outcome.dry_run)));
        lines.push(format!("nodes: {}", outcome.key_map.len()));
        lines.push(format!("edges: {}", outcome.edges.len()));
        for warning in &outcome.warnings {
            lines.push(format!("warning: {warning}"));
        }
        for (key, maybe_id) in &outcome.key_map {
            let rendered = maybe_id.as_deref().unwrap_or("None");
            lines.push(format!("  {key} -> {rendered}"));
        }
        return CommandOutcome::ok(lines.join("\n"));
    }

    if args.from_issue.is_some() {
        return CommandOutcome::not_ported("work task add --from-issue");
    }

    if args.dry_run {
        return CommandOutcome::err(2, "error: --dry-run requires --graph");
    }

    if let Some(seat) = args.seat_class.as_deref() {
        if !TASK_SEAT_CLASSES.contains(&seat) {
            return CommandOutcome::err(
                2,
                format!(
                    "error: --seat-class must be one of: {}",
                    TASK_SEAT_CLASSES.join(", ")
                ),
            );
        }
    }
    let seat_val = args.seat_class.as_deref().map(Value::str);
    let normalized_seat = match normalize_seat_class(seat_val.as_ref()) {
        Ok(val) => val,
        Err(err) => return CommandOutcome::err(2, format!("error: {}", err.message)),
    };
    let spend_val = args.spend_by.as_deref().map(Value::str);
    let normalized_spend = match normalize_spend_by(spend_val.as_ref()) {
        Ok(val) => val,
        Err(err) => return CommandOutcome::err(2, format!("error: {}", err.message)),
    };

    let source_count = usize::from(joined_text.is_some()) + usize::from(args.from_next);
    if source_count > 1 {
        return CommandOutcome::err(
            2,
            "error: pass task text, --from-next, or --from-issue, not multiple",
        );
    }

    let (task_text, source, mut metadata) = if args.from_next {
        let (next_step, meta) = latest_run_next_metadata(&workspace);
        let Some(step) = next_step else {
            return CommandOutcome::err(1, "error: no extracted next step is available");
        };
        (step, "latest_dogfood_run".to_string(), meta)
    } else if let Some(raw) = joined_text {
        let stripped = py_strip(&raw);
        if stripped.is_empty() {
            return CommandOutcome::err(2, "error: pass task text, --from-next, or --from-issue");
        }
        (stripped.to_string(), "manual".to_string(), Map::new())
    } else {
        return CommandOutcome::err(2, "error: pass task text, --from-next, or --from-issue");
    };

    if !args.symbol.is_empty() {
        metadata.insert("symbol_ids".into(), json::string_array(args.symbol.clone()));
    }
    if !args.file.is_empty() {
        metadata.insert("files".into(), json::string_array(args.file.clone()));
    }
    if let Some(seat) = normalized_seat {
        metadata.insert("seat_class".into(), Value::str(seat));
    }
    if let Some(spend) = normalized_spend {
        metadata.insert("spend_by".into(), Value::str(spend));
    }

    let proposed_edges = if !args.deps.is_empty() {
        match parse_deps_spec(&args.deps, "self") {
            Ok(edges) => edges,
            Err(err) => {
                return CommandOutcome::err(exit_code_u8(&err), format!("error: {}", err.message));
            }
        }
    } else {
        Vec::new()
    };

    let add_args = AddTaskArgs {
        text: task_text,
        source,
        metadata: (!metadata.is_empty()).then_some(metadata),
        task_type: args.task_type.clone(),
        priority: args.priority.clone(),
        acceptance: combined_acceptance(args.template.as_deref(), &args.acceptance),
        template: args.template.clone(),
        dedupe: true,
        proposed_edges,
    };

    let outcome = match add_task(&workspace, &add_args) {
        Ok(res) => res,
        Err(err) => return emit_edge_or_ledger_error(&err, args.json),
    };

    let task = &outcome.task;
    let task_id = task.get("id").map(Value::py_str).unwrap_or_default();
    let status = task.get("status").map(Value::py_str).unwrap_or_default();
    let task_type = task.get("type").and_then(Value::as_str).unwrap_or("task");
    let priority = task
        .get("priority")
        .and_then(Value::as_str)
        .unwrap_or("normal");
    let text = task.get("text").map(Value::py_str).unwrap_or_default();

    let mut lines = Vec::new();
    lines.push(format!("task: {task_id}"));
    lines.push(format!("status: {status}"));
    lines.push(format!("created: {}", py_bool(outcome.created)));
    lines.push(format!("type: {task_type}"));
    lines.push(format!("priority: {priority}"));
    if let Some(tpl) = task
        .get("template")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        lines.push(format!("template: {tpl}"));
    }
    let acceptance = task_acceptance(task);
    lines.push(format!("acceptance: {}", acceptance.len()));
    let (seat, spend) = dispatch_annotations(task);
    if let Some(seat) = seat {
        lines.push(format!("seat_class: {seat}"));
    }
    if let Some(spend) = spend {
        lines.push(format!("spend_by: {spend}"));
    }
    if !outcome.edges.is_empty() {
        lines.push(format!("edges: {}", outcome.edges.len()));
        for edge in &outcome.edges {
            lines.push(format!(
                "  - {}: {} -> {}",
                edge.edge_type, edge.source, edge.target
            ));
        }
    }
    if let Some(fp) = task
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|m| m.get("footprint"))
        .and_then(Value::as_object)
    {
        let phase = fp.get("phase").map(Value::py_str).unwrap_or_default();
        let files_len = fp
            .get("files")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let symbols_len = fp
            .get("symbol_ids")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        lines.push(format!("footprint.phase: {phase}"));
        lines.push(format!("footprint.files: {files_len}"));
        lines.push(format!("footprint.symbol_ids: {symbols_len}"));
    }
    lines.push(format!("text: {text}"));
    CommandOutcome::ok(lines.join("\n"))
}

fn run_done(args: &WorkTaskDoneArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };

    let outcome = match complete_task(&workspace, &args.task_id, args.force) {
        Ok(res) => res,
        Err(err) => {
            if err.reason == REASON_OPEN_CHILDREN {
                if args.json {
                    let mut map = Map::new();
                    map.insert("error".into(), Value::str(err.message.clone()));
                    map.insert("reason".into(), Value::str(err.reason.clone()));
                    if let Some(tid) = err.details.get("task_id") {
                        map.insert("task_id".into(), tid.clone());
                    }
                    if let Some(children) = err.details.get("open_children") {
                        map.insert("open_children".into(), children.clone());
                    }
                    return CommandOutcome {
                        exit_code: 2,
                        stdout: Some(Value::Object(map).to_pretty()),
                        stderr: None,
                    };
                }
                let mut lines = vec![format!("error: {}", err.message)];
                if let Some(Value::Array(children)) = err.details.get("open_children") {
                    for child in children {
                        let cid = child.get("id").map(Value::py_str).unwrap_or_default();
                        let cstatus = child.get("status").map(Value::py_str).unwrap_or_default();
                        let ctitle = child.get("title").map(Value::py_str).unwrap_or_default();
                        lines.push(format!("  - {cid} [{cstatus}] {ctitle}"));
                    }
                }
                return CommandOutcome::err(2, lines.join("\n"));
            }
            return emit_edge_or_ledger_error(&err, args.json);
        }
    };

    if args.json {
        return CommandOutcome::ok(outcome.to_json().to_pretty());
    }

    let mut lines = Vec::new();
    lines.push(format!("task: {}", outcome.task_id));
    lines.push(format!("status: {}", outcome.status));
    if outcome.forced {
        lines.push("forced: true".to_string());
    }
    lines.push(format!(
        "newly_unblocked: {}",
        outcome.newly_unblocked.len()
    ));
    for item in &outcome.newly_unblocked {
        lines.push(format!("  - {} {}", item.id, short_text(&item.text, 96)));
    }
    lines.push(format!(
        "completable_parents: {}",
        outcome.completable_parents.len()
    ));
    for item in &outcome.completable_parents {
        lines.push(format!("  - {} {}", item.id, short_text(&item.title, 96)));
    }
    if let Some(fp) = outcome.footprint.as_ref().and_then(Value::as_object) {
        let phase = fp.get("phase").map(Value::py_str).unwrap_or_default();
        let files_len = fp
            .get("files")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        lines.push(format!("footprint.phase: {phase}"));
        lines.push(format!("footprint.files: {files_len}"));
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn run_edge_remove(args: &WorkTaskEdgeRemoveArgs) -> CommandOutcome {
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };

    if let Some(edge_type) = args.edge_type.as_deref() {
        if !EDGE_TYPES.contains(&edge_type) {
            return CommandOutcome::err(
                2,
                format!("error: --type must be one of: {}", EDGE_TYPES.join(", ")),
            );
        }
    }

    let req = RemoveEdgeArgs {
        edge_id: args.id.clone(),
        source: args.source.clone(),
        target: args.edge_target.clone(),
        edge_type: args.edge_type.clone(),
    };
    let removed = match remove_edge(&workspace, &req) {
        Ok(items) => items,
        Err(err) => {
            if err.kind == ErrorKind::Ledger
                || err.kind == ErrorKind::Lock
                || err.kind == ErrorKind::LockTimeout
            {
                return emit_edge_or_ledger_error(&err, args.json);
            }
            return CommandOutcome::err(exit_code_u8(&err), format!("error: {}", err.message));
        }
    };

    if args.json {
        let payload = object([(
            "removed",
            Value::Array(removed.iter().map(|e| e.to_json()).collect()),
        )]);
        return CommandOutcome::ok(payload.to_pretty());
    }

    let mut lines = Vec::new();
    lines.push(format!("removed: {}", removed.len()));
    for edge in &removed {
        let eid = edge.id.as_deref().unwrap_or("None");
        lines.push(format!(
            "- {} {}: {} -> {}",
            eid, edge.edge_type, edge.source, edge.target
        ));
    }
    CommandOutcome::ok(lines.join("\n"))
}
