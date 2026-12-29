//! `brigade work task` CLI wiring (`add`, `done`, `edge remove`).
//!
//! Mirrors `src/brigade/work_cmd/session/task_ops.py` and
//! `src/brigade/cli/work/registration.py`. Unported task subcommands (such as
//! `plan`) and `--from-issue` stay on the explicit `NotPorted` path (exit 3).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use brigade_work::error::{ErrorKind, WorkError};
use brigade_work::json::{self, Map, Value, object, py_strip};
use brigade_work::ledger::{EDGE_TYPES, Ledger, REASON_OPEN_CHILDREN};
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
    /// Inspect a work task's plan, guidance, acceptance criteria, and plan artifacts.
    Plan(WorkTaskPlanArgs),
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
    /// Import a task from a GitHub issue URL or number via `gh issue view`.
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
pub struct WorkTaskPlanArgs {
    /// Task id or unique prefix to inspect.
    pub task_id: String,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Write or update a plan artifact (not yet ported; exit 3).
    #[arg(long)]
    pub write: bool,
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
        WorkTaskCommand::Plan(a) => run_plan(a),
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

    let source_count = usize::from(joined_text.is_some())
        + usize::from(args.from_next)
        + usize::from(args.from_issue.is_some());
    if source_count > 1 {
        return CommandOutcome::err(
            2,
            "error: pass task text, --from-next, or --from-issue, not multiple",
        );
    }

    let mut issue_acceptance: Vec<String> = Vec::new();
    let mut dedupe = true;
    let (task_text, source, mut metadata) = if args.from_next {
        let (next_step, meta) = latest_run_next_metadata(&workspace);
        let Some(step) = next_step else {
            return CommandOutcome::err(1, "error: no extracted next step is available");
        };
        (step, "latest_dogfood_run".to_string(), meta)
    } else if let Some(ref raw_issue_ref) = args.from_issue {
        let issue_ref = py_strip(raw_issue_ref);
        if issue_ref.is_empty() {
            return CommandOutcome::err(2, "error: --from-issue requires an issue URL or number");
        }
        let (issue_val, extracted_acc) = match read_github_issue(workspace.root(), issue_ref) {
            Ok(res) => res,
            Err(err) => {
                return CommandOutcome::err(
                    1,
                    format!("error: could not read GitHub issue {issue_ref}: {err}"),
                );
            }
        };
        let title = issue_val
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        issue_acceptance = extracted_acc;
        dedupe = false;
        let mut meta = Map::new();
        meta.insert("github_issue".into(), issue_val);
        (title, "github_issue".to_string(), meta)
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

    let mut explicit_acceptance = issue_acceptance;
    explicit_acceptance.extend(args.acceptance.iter().cloned());

    let add_args = AddTaskArgs {
        text: task_text,
        source,
        metadata: (!metadata.is_empty()).then_some(metadata),
        task_type: args.task_type.clone(),
        priority: args.priority.clone(),
        acceptance: combined_acceptance(args.template.as_deref(), &explicit_acceptance),
        template: args.template.clone(),
        dedupe,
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
    if let Some(issue) = task
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|m| m.get("github_issue"))
        .and_then(Value::as_object)
    {
        let label = issue
            .get("url")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| issue.get("number").map(Value::py_str));
        if let Some(val) = label {
            lines.push(format!("issue: {val}"));
        }
    }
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

fn run_plan(args: &WorkTaskPlanArgs) -> CommandOutcome {
    if args.write {
        return CommandOutcome::not_ported("work task plan --write");
    }
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let ledger = match Ledger::read(&workspace) {
        Ok(l) => l,
        Err(err) => return emit_edge_or_ledger_error(&err, args.json),
    };
    let matches: Vec<&Value> = ledger
        .tasks()
        .iter()
        .filter(|t| {
            t.get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| id == args.task_id || id.starts_with(&args.task_id))
        })
        .collect();
    let task = match matches.as_slice() {
        [single] => *single,
        [] => return CommandOutcome::err(1, format!("error: task not found: {}", args.task_id)),
        _ => {
            return CommandOutcome::err(
                1,
                format!("error: ambiguous task id prefix: {}", args.task_id),
            );
        }
    };

    let resolved_id = task
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(&args.task_id)
        .to_string();
    let task_type = task.get("type").and_then(Value::as_str).unwrap_or("task");
    let priority = task
        .get("priority")
        .and_then(Value::as_str)
        .unwrap_or("normal");
    let status = task
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("pending");
    let source = task
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("manual");
    let text = task.get("text").map(Value::py_str).unwrap_or_default();
    let template = task
        .get("template")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let acceptance = task_acceptance(task);
    let guidance: Vec<String> = template
        .and_then(lookup_template)
        .map(|tpl| tpl.guidance.iter().map(|s| (*s).to_string()).collect())
        .unwrap_or_default();
    let issue_opt = task
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|m| m.get("github_issue"))
        .and_then(Value::as_object);

    let plan_artifact = read_plan_artifact_summary(workspace.root(), &resolved_id, "plan");
    let meta_artifact = read_plan_artifact_summary(workspace.root(), &resolved_id, "meta");
    let unresolved = match brigade_work::plans::unresolved_plan_decisions(&workspace, task) {
        Ok(ids) => ids,
        Err(err) => return CommandOutcome::err(2, format!("error: {}", err.message)),
    };
    let decisions = match read_plan_decisions(workspace.root(), &resolved_id) {
        Ok(d) => d,
        Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
    };
    let unresolved_count = unresolved.len();

    let mut payload = Map::new();
    payload.insert("id".into(), Value::str(resolved_id.clone()));
    payload.insert("type".into(), Value::str(task_type));
    payload.insert("priority".into(), Value::str(priority));
    if let Some(tpl) = template {
        payload.insert("template".into(), Value::str(tpl));
    }
    payload.insert("status".into(), Value::str(status));
    payload.insert("source".into(), Value::str(source));
    payload.insert("text".into(), Value::str(text.clone()));
    if let Some(issue) = issue_opt {
        payload.insert("issue".into(), Value::Object(issue.clone()));
    }
    if !guidance.is_empty() {
        payload.insert("guidance".into(), json::string_array(guidance.clone()));
    }
    payload.insert("acceptance".into(), json::string_array(acceptance.clone()));
    payload.insert(
        "acceptance_count".into(),
        Value::int(acceptance.len() as i64),
    );
    payload.insert("suggested_command".into(), Value::str("brigade work run"));
    payload.insert(
        "tasks_path".into(),
        Value::str(workspace.tasks_path().display().to_string()),
    );
    payload.insert(
        "plan_artifact".into(),
        plan_artifact.clone().unwrap_or(Value::Null),
    );
    payload.insert(
        "meta_artifact".into(),
        meta_artifact.clone().unwrap_or(Value::Null),
    );
    payload.insert("decisions".into(), Value::Array(decisions.clone()));
    payload.insert(
        "unresolved_decision_count".into(),
        Value::int(unresolved_count as i64),
    );

    if args.json {
        return CommandOutcome::ok(Value::Object(payload).to_pretty());
    }

    let mut lines = vec![
        format!("task: {resolved_id}"),
        format!("type: {task_type}"),
        format!("priority: {priority}"),
    ];
    if let Some(tpl) = template {
        lines.push(format!("template: {tpl}"));
    }
    lines.push(format!("status: {status}"));
    lines.push(format!("source: {source}"));
    lines.push(format!("text: {text}"));
    if let Some(issue) = issue_opt {
        lines.push("issue:".to_string());
        lines.push(format!(
            "  url: {}",
            issue.get("url").and_then(Value::as_str).unwrap_or("")
        ));
        lines.push(format!(
            "  number: {}",
            issue.get("number").map(Value::py_str).unwrap_or_default()
        ));
        lines.push(format!(
            "  title: {}",
            issue.get("title").and_then(Value::as_str).unwrap_or("")
        ));
        lines.push(format!(
            "  state: {}",
            issue.get("state").and_then(Value::as_str).unwrap_or("")
        ));
        if let Some(labels) = issue.get("labels").and_then(Value::as_array) {
            if !labels.is_empty() {
                let names: Vec<String> = labels.iter().map(Value::py_str).collect();
                lines.push(format!("  labels: {}", names.join(", ")));
            }
        }
    }
    if !guidance.is_empty() {
        lines.push("guidance:".to_string());
        for item in &guidance {
            lines.push(format!("  - {item}"));
        }
    }
    lines.push("acceptance:".to_string());
    if acceptance.is_empty() {
        lines.push("  missing".to_string());
    } else {
        for item in &acceptance {
            lines.push(format!("  - {item}"));
        }
    }
    lines.push("suggested_command: brigade work run".to_string());
    match plan_artifact.as_ref().and_then(Value::as_object) {
        Some(art) => lines.push(format!(
            "plan_artifact: {} ({})",
            art.get("status").and_then(Value::as_str).unwrap_or(""),
            art.get("path").and_then(Value::as_str).unwrap_or("")
        )),
        None => lines.push("plan_artifact: none".to_string()),
    }
    match meta_artifact.as_ref().and_then(Value::as_object) {
        Some(art) => lines.push(format!(
            "meta_artifact: {} ({})",
            art.get("status").and_then(Value::as_str).unwrap_or(""),
            art.get("path").and_then(Value::as_str).unwrap_or("")
        )),
        None => lines.push("meta_artifact: none".to_string()),
    }
    lines.push(format!("decision_checkpoints: {}", decisions.len()));
    for item in &decisions {
        let id = item.get("id").and_then(Value::as_str).unwrap_or("");
        let st = item.get("status").and_then(Value::as_str).unwrap_or("");
        let prompt = item.get("prompt").and_then(Value::as_str).unwrap_or("");
        lines.push(format!("  - {id} [{st}] {prompt}"));
    }
    if unresolved_count > 0 {
        lines.push(format!(
            "unresolved_decision_checkpoints: {unresolved_count}"
        ));
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn read_plan_artifact_summary(root: &Path, task_id: &str, kind: &str) -> Option<Value> {
    let plans_dir = root.join(".brigade").join("work").join("plans");
    let (json_name, md_name) = if kind == "meta" {
        (
            format!("{task_id}.meta.json"),
            format!("{task_id}.meta.plan.md"),
        )
    } else {
        (format!("{task_id}.json"), format!("{task_id}.plan.md"))
    };
    let json_path = plans_dir.join(json_name);
    let raw = fs::read_to_string(&json_path).ok()?;
    let val = json::parse(&raw).ok()?;
    let obj = val.as_object()?;
    let md_path = plans_dir.join(md_name);
    let rel = md_path
        .strip_prefix(root)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| md_path.display().to_string());
    let mut map = Map::new();
    map.insert(
        "status".into(),
        obj.get("status").cloned().unwrap_or(Value::Null),
    );
    map.insert("path".into(), Value::str(rel));
    map.insert(
        "updated_at".into(),
        obj.get("updated_at").cloned().unwrap_or(Value::Null),
    );
    Some(Value::Object(map))
}

fn read_plan_decisions(root: &Path, task_id: &str) -> Result<Vec<Value>, String> {
    let json_path = root
        .join(".brigade")
        .join("work")
        .join("plans")
        .join(format!("{task_id}.json"));
    let raw = match fs::read_to_string(&json_path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if fs::symlink_metadata(&json_path).is_ok() {
                return Err(format!(
                    "plan receipt is a broken symlink: {}",
                    json_path.display()
                ));
            }
            return Ok(Vec::new());
        }
        Err(err) => {
            return Err(format!(
                "cannot read plan receipt {}: {err}",
                json_path.display()
            ));
        }
    };
    let val = json::parse(&raw)
        .map_err(|e| format!("invalid plan receipt JSON {}: {e}", json_path.display()))?;
    let Some(obj) = val.as_object() else {
        return Err(format!(
            "plan receipt must be a JSON object: {}",
            json_path.display()
        ));
    };
    match obj.get("decisions") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items.clone()),
        Some(_) => Err(format!(
            "plan receipt decisions field must be a list: {}",
            json_path.display()
        )),
    }
}

fn read_github_issue(target: &Path, issue_ref: &str) -> Result<(Value, Vec<String>), String> {
    let trimmed_ref = issue_ref.trim();
    if trimmed_ref.is_empty()
        || trimmed_ref.starts_with('-')
        || trimmed_ref.chars().any(char::is_control)
    {
        return Err(format!("invalid GitHub issue reference: {issue_ref:?}"));
    }
    let mut child = Command::new("gh")
        .current_dir(target)
        .args([
            "issue",
            "view",
            trimmed_ref,
            "--json",
            "url,number,title,labels,state,body",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                "gh CLI is not available on PATH".to_string()
            } else {
                format!("failed to run gh issue view: {err}")
            }
        })?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err("gh issue view timed out after 30s".to_string());
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(format!("failed waiting for gh issue view: {err}"));
            }
        }
    };
    let output = std::process::Output {
        status,
        stdout: stdout_reader.join().unwrap_or_default(),
        stderr: stderr_reader.join().unwrap_or_default(),
    };
    if !output.status.success() {
        let stderr_str = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr_str.is_empty() {
            stderr_str
        } else if !stdout_str.is_empty() {
            stdout_str
        } else {
            format!("gh issue view exited {}", output.status.code().unwrap_or(1))
        };
        return Err(detail);
    }
    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let parsed = json::parse(&stdout_str)
        .map_err(|e| format!("gh issue view returned invalid JSON: {e}"))?;
    let Some(obj) = parsed.as_object() else {
        return Err("gh issue view returned invalid JSON object".to_string());
    };
    let title = obj
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "gh issue view did not return an issue title".to_string())?;

    let mut label_names = Vec::new();
    if let Some(labels) = obj.get("labels").and_then(Value::as_array) {
        for label in labels {
            if let Some(name) = label
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
            {
                label_names.push(name.to_string());
            } else if let Some(name) = label.as_str() {
                label_names.push(name.to_string());
            }
        }
    }

    let body = obj.get("body").and_then(Value::as_str).unwrap_or("");
    let acceptance = extract_issue_acceptance(body);

    let mut issue = Map::new();
    issue.insert("url".into(), obj.get("url").cloned().unwrap_or(Value::Null));
    issue.insert(
        "number".into(),
        obj.get("number").cloned().unwrap_or(Value::Null),
    );
    issue.insert("title".into(), Value::str(title));
    issue.insert("labels".into(), json::string_array(label_names));
    issue.insert(
        "state".into(),
        obj.get("state").cloned().unwrap_or(Value::Null),
    );
    issue.insert("source".into(), Value::str("gh"));
    issue.insert("ref".into(), Value::str(issue_ref));
    Ok((Value::Object(issue), acceptance))
}

fn extract_issue_acceptance(body: &str) -> Vec<String> {
    if body.trim().is_empty() {
        return Vec::new();
    }
    let mut extracted = Vec::new();
    let mut in_relevant = false;
    for line in body.lines() {
        if let Some(heading) = parse_issue_heading(line) {
            in_relevant = is_issue_acceptance_heading(&heading);
            continue;
        }
        if let Some((is_checkbox, item)) = parse_issue_list_item(line) {
            if (is_checkbox || in_relevant) && !extracted.iter().any(|existing| existing == &item) {
                extracted.push(item);
            }
        }
    }
    extracted
}

fn parse_issue_heading(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('#') {
        let hashes = trimmed.bytes().take_while(|b| *b == b'#').count();
        if (1..=6).contains(&hashes) {
            let rest = trimmed[hashes..].trim().trim_end_matches('#').trim();
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    if let Some(prefix) = trimmed.strip_suffix(':') {
        if !prefix.is_empty()
            && prefix.len() <= 80
            && prefix
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic())
            && prefix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '/' | '-'))
        {
            return Some(prefix.to_string());
        }
    }
    None
}

fn is_issue_acceptance_heading(heading: &str) -> bool {
    let cleaned: String = heading
        .trim()
        .trim_matches('#')
        .trim()
        .trim_end_matches(':')
        .chars()
        .filter(|c| !matches!(c, '*' | '_' | '`'))
        .collect();
    let normalized = cleaned
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "acceptance"
            | "acceptance criteria"
            | "requirements"
            | "definition of done"
            | "done when"
            | "checklist"
            | "exit criteria"
            | "success criteria"
            | "verification"
            | "test"
            | "tests"
            | "testing"
            | "test plan"
    ) || normalized.contains("acceptance")
        || normalized.starts_with("test ")
}

fn parse_issue_list_item(line: &str) -> Option<(bool, String)> {
    let trimmed = line.trim();
    for marker in ["- ", "* ", "+ "] {
        if let Some(rest) = trimmed.strip_prefix(marker) {
            let rest = rest.trim_start();
            for box_prefix in ["[ ] ", "[x] ", "[X] "] {
                if let Some(item) = rest.strip_prefix(box_prefix) {
                    let item = item.trim();
                    if !item.is_empty() {
                        return Some((true, item.to_string()));
                    }
                }
            }
            if !rest.is_empty() {
                return Some((false, rest.to_string()));
            }
        }
    }
    // Numbered list item: `1. foo` or `1) foo`
    let digit_count = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digit_count > 0 {
        let rest = &trimmed[digit_count..];
        if let Some(after) = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") ")) {
            let item = after.trim();
            if !item.is_empty() {
                return Some((false, item.to_string()));
            }
        }
    }
    None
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
