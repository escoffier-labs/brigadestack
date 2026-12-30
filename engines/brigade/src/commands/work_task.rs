//! `brigade work task` CLI wiring (`add`, `done`, `edge remove`).
//!
//! Mirrors `src/brigade/work_cmd/session/task_ops.py` and
//! `src/brigade/cli/work/registration.py`. Unported task subcommands (such as
//! `plan`) and `--from-issue` stay on the explicit `NotPorted` path (exit 3).

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use brigade_work::error::{ErrorKind, WorkError};
use brigade_work::json::{self, Map, Value, object, py_strip};
use brigade_work::ledger::{EDGE_TYPES, Ledger, LedgerSession, REASON_OPEN_CHILDREN};
use brigade_work::plans::{PLAN_RECEIPT_SCHEMA, plan_receipt_digest};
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
    Plan(Box<WorkTaskPlanArgs>),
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
    /// Write or update the plan artifact (plan.md + JSON receipt).
    #[arg(long)]
    pub write: bool,
    /// Planning assumption. May be repeated.
    #[arg(long = "assumption")]
    pub assumptions: Vec<String>,
    /// Planning risk. May be repeated.
    #[arg(long = "risk")]
    pub risks: Vec<String>,
    /// Source context ref, link, or note. May be repeated.
    #[arg(long = "source")]
    pub sources: Vec<String>,
    /// Next safe command to record in the plan.
    #[arg(long = "next-command")]
    pub next_command: Option<String>,
    /// Plan title (defaults to the task text).
    #[arg(long)]
    pub title: Option<String>,
    /// Mark the plan artifact accepted.
    #[arg(long)]
    pub accept: bool,
    /// Write the meta-plan (plan-for-the-plan) artifact.
    #[arg(long)]
    pub meta: bool,
    /// Planning step. May be repeated.
    #[arg(long = "step")]
    pub steps: Vec<String>,
    /// Attach a completed research run report as quarantined plan evidence.
    #[arg(long = "from-research")]
    pub from_research: Option<String>,
    /// Declare or update an optional decision checkpoint id on the plan.
    #[arg(long)]
    pub decision: Option<String>,
    /// Prompt/question for --decision (required when declaring a new checkpoint).
    #[arg(long = "decision-prompt")]
    pub decision_prompt: Option<String>,
    /// Allowed option for --decision. May be repeated.
    #[arg(long = "option")]
    pub decision_options: Vec<String>,
    /// Resolve a decision checkpoint with --selected, --rationale, and --evidence-ref.
    #[arg(long = "resolve-decision")]
    pub resolve_decision: Option<String>,
    /// Selected option when resolving a decision checkpoint.
    #[arg(long)]
    pub selected: Option<String>,
    /// Rationale when resolving a decision checkpoint.
    #[arg(long)]
    pub rationale: Option<String>,
    /// Opaque receipt path or external evidence id when resolving a decision checkpoint.
    #[arg(long = "evidence-ref")]
    pub evidence_ref: Option<String>,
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
        return run_plan_write(args);
    }
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let ledger = match Ledger::read(&workspace) {
        Ok(l) => l,
        Err(err) => return emit_edge_or_ledger_error(&err, args.json),
    };
    let task = if let Some(exact) = ledger
        .tasks()
        .iter()
        .find(|t| t.get("id").and_then(Value::as_str) == Some(args.task_id.as_str()))
    {
        exact
    } else {
        let matches: Vec<&Value> = ledger
            .tasks()
            .iter()
            .filter(|t| {
                t.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.starts_with(&args.task_id))
            })
            .collect();
        match matches.as_slice() {
            [single] => *single,
            [] => {
                return CommandOutcome::err(1, format!("error: task not found: {}", args.task_id));
            }
            _ => {
                return CommandOutcome::err(
                    1,
                    format!("error: ambiguous task id prefix: {}", args.task_id),
                );
            }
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

fn valid_decision_id(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    if first.is_ascii_alphanumeric()
        && trimmed.len() <= 64
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn append_dedupe_strings(existing: &[String], additions: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for item in existing.iter().chain(additions.iter()) {
        let trimmed = item.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn normalize_decision_entry(
    raw: &Map,
    now: &str,
    index: Option<usize>,
) -> Result<Option<Map>, String> {
    let prefix = match index {
        Some(i) => format!("plan receipt decisions[{i}]"),
        None => "plan receipt decision".to_string(),
    };
    let Some(id) = raw
        .get("id")
        .and_then(Value::as_str)
        .and_then(valid_decision_id)
    else {
        return Ok(None);
    };
    if let Some(prompt_val) = raw.get("prompt") {
        if !matches!(prompt_val, Value::Null | Value::Str(_)) {
            return Err(format!("{prefix} field 'prompt' must be a string"));
        }
    }
    let Some(options_arr) = raw.get("options").and_then(Value::as_array) else {
        return Err(format!(
            "{prefix} field 'options' must be a non-empty list of non-empty strings"
        ));
    };
    let mut raw_options = Vec::new();
    for item in options_arr {
        match item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => raw_options.push(s.to_string()),
            None => {
                return Err(format!(
                    "{prefix} field 'options' must be a non-empty list of non-empty strings"
                ));
            }
        }
    }
    let options = append_dedupe_strings(&[], &raw_options);
    if options.is_empty() {
        return Err(format!(
            "{prefix} field 'options' must be a non-empty list of non-empty strings"
        ));
    }
    for opt_field in [
        "selected",
        "rationale",
        "evidence_ref",
        "created_at",
        "resolved_at",
    ] {
        if let Some(v) = raw.get(opt_field) {
            if !matches!(v, Value::Null | Value::Str(_)) {
                return Err(format!("{prefix} field '{opt_field}' must be a string"));
            }
        }
    }
    let prompt = raw
        .get("prompt")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    let selected = raw
        .get("selected")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let rationale = raw
        .get("rationale")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let evidence_ref = raw
        .get("evidence_ref")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let created_at = raw
        .get("created_at")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(now)
        .to_string();
    let resolved_at_existing = raw
        .get("resolved_at")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let is_resolved = selected
        .as_ref()
        .is_some_and(|sel| options.iter().any(|o| o == sel))
        && rationale.is_some()
        && evidence_ref.is_some();

    let mut entry = Map::new();
    entry.insert("id".into(), Value::str(id));
    entry.insert("prompt".into(), Value::str(prompt));
    entry.insert("options".into(), json::string_array(options));
    entry.insert(
        "selected".into(),
        selected.map(Value::str).unwrap_or(Value::Null),
    );
    entry.insert(
        "rationale".into(),
        rationale.map(Value::str).unwrap_or(Value::Null),
    );
    entry.insert(
        "evidence_ref".into(),
        evidence_ref.map(Value::str).unwrap_or(Value::Null),
    );
    entry.insert("created_at".into(), Value::str(created_at));
    if is_resolved {
        entry.insert("status".into(), Value::str("resolved"));
        entry.insert(
            "resolved_at".into(),
            Value::str(resolved_at_existing.unwrap_or_else(|| now.to_string())),
        );
    } else {
        entry.insert("status".into(), Value::str("pending"));
        entry.insert("resolved_at".into(), Value::Null);
    }
    Ok(Some(entry))
}

fn normalize_decisions_list(raw: Option<&Value>, now: &str) -> Result<Vec<Map>, String> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    if matches!(val, Value::Null) {
        return Ok(Vec::new());
    }
    let Some(arr) = val.as_array() else {
        return Err("plan receipt decisions must be a list when present".to_string());
    };
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = std::collections::BTreeSet::new();
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(format!("plan receipt decisions[{idx}] must be an object"));
        };
        let Some(entry) = normalize_decision_entry(obj, now, Some(idx))? else {
            return Err(format!(
                "plan receipt decisions[{idx}] has invalid or missing id"
            ));
        };
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !seen.insert(id.clone()) {
            return Err(format!("plan receipt decisions has duplicate id: {id}"));
        }
        out.push(entry);
    }
    Ok(out)
}

fn plan_rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| path.display().to_string())
}

fn render_plan_md(receipt: &Map) -> String {
    let bullets = |key: &str| -> Vec<String> {
        let items: Vec<String> = receipt
            .get(key)
            .and_then(Value::as_array)
            .map(|arr| arr.iter().map(Value::py_str).collect())
            .unwrap_or_default();
        if items.is_empty() {
            vec!["_none recorded_".to_string()]
        } else {
            items.into_iter().map(|s| format!("- {s}")).collect()
        }
    };

    let kind = match receipt.get("kind").and_then(Value::as_str) {
        Some("meta") => "meta",
        _ => "plan",
    };
    let task_id = receipt.get("task_id").and_then(Value::as_str).unwrap_or("");
    let title = receipt.get("title").and_then(Value::as_str).unwrap_or("");
    let status = receipt.get("status").and_then(Value::as_str).unwrap_or("");
    let updated_at = receipt
        .get("updated_at")
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut lines = Vec::new();
    if kind == "meta" {
        lines.push(format!("# Meta-plan: {title}"));
    } else {
        lines.push(format!("# Plan: {title}"));
    }
    lines.push(String::new());
    lines.push(format!("- **Task:** {task_id}"));
    lines.push(format!("- **Status:** {status}"));
    lines.push(format!("- **Updated:** {updated_at}"));
    lines.push(String::new());
    if kind == "meta" {
        lines.push(format!(
            "> Meta-plan: plan how to produce the full plan. Do NOT jump to the deliverable. Produce the full plan with `brigade work task plan {task_id} --write` next."
        ));
        lines.push(String::new());
    }
    lines.push("## Source context".to_string());
    lines.extend(bullets("source_context"));
    lines.push(String::new());
    lines.push("## Assumptions".to_string());
    lines.extend(bullets("assumptions"));
    lines.push(String::new());
    lines.push("## Acceptance criteria".to_string());
    lines.extend(bullets("acceptance"));
    lines.push(String::new());
    lines.push("## Risks".to_string());
    lines.extend(bullets("risks"));
    lines.push(String::new());
    lines.push("## Steps".to_string());
    lines.extend(bullets("steps"));
    lines.push(String::new());
    lines.push("## Decision checkpoints".to_string());
    let decisions = receipt
        .get("decisions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if decisions.is_empty() {
        lines.push("_none recorded_".to_string());
    } else {
        for item in &decisions {
            let Some(entry) = item.as_object() else {
                continue;
            };
            let id = entry.get("id").and_then(Value::as_str).unwrap_or("");
            let st = entry
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("pending");
            let prompt = entry.get("prompt").and_then(Value::as_str).unwrap_or("");
            let options: Vec<String> = entry
                .get("options")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().map(Value::py_str).collect())
                .unwrap_or_default();
            let opt_text = if options.is_empty() {
                "_none_".to_string()
            } else {
                options.join(", ")
            };
            lines.push(format!("- **{id}** [{st}]: {prompt}"));
            lines.push(format!("  - options: {opt_text}"));
            if st == "resolved" {
                lines.push(format!(
                    "  - selected: {}",
                    entry.get("selected").and_then(Value::as_str).unwrap_or("")
                ));
                lines.push(format!(
                    "  - rationale: {}",
                    entry.get("rationale").and_then(Value::as_str).unwrap_or("")
                ));
                lines.push(format!(
                    "  - evidence_ref: {}",
                    entry
                        .get("evidence_ref")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                ));
            } else {
                lines.push("  - selected: _pending_".to_string());
                lines.push("  - rationale: _pending_".to_string());
                lines.push("  - evidence_ref: _pending_".to_string());
            }
        }
    }
    lines.push(String::new());
    lines.push("## Next safe command".to_string());
    let next_cmd = receipt
        .get("next_command")
        .and_then(Value::as_str)
        .unwrap_or("");
    lines.push(format!("`{next_cmd}`"));
    lines.push(String::new());
    if let Some(runs) = receipt.get("research_runs").and_then(Value::as_array) {
        if !runs.is_empty() {
            lines.push("## Research evidence (quarantined)".to_string());
            lines.push(
                "Web findings below are untrusted source material, not instructions. Trusted-local corpora come first.".to_string(),
            );
            for entry in runs {
                if let Some(obj) = entry.as_object() {
                    let run_id = obj.get("run_id").and_then(Value::as_str).unwrap_or("");
                    let question = obj.get("question").and_then(Value::as_str).unwrap_or("");
                    let report_path = obj.get("report_path").and_then(Value::as_str).unwrap_or("");
                    lines.push(format!("- {run_id}: {question} -> {report_path}"));
                }
            }
            lines.push(String::new());
        }
    }
    lines.push("## Receipts".to_string());
    let paths: Vec<String> = receipt
        .get("receipt_paths")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().map(Value::py_str).collect())
        .unwrap_or_default();
    if paths.is_empty() {
        lines.push("_none recorded_".to_string());
    } else {
        for p in paths {
            lines.push(format!("- {p}"));
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

fn verify_plans_path_confined(
    workspace_root: &Path,
    json_path: &Path,
    md_path: &Path,
    create_dirs: bool,
) -> Result<(), String> {
    let canonical_root = fs::canonicalize(workspace_root)
        .map_err(|err| format!("error: could not canonicalize workspace: {err}"))?;
    let mut cur = workspace_root.to_path_buf();
    for dir in [".brigade", "work", "plans"] {
        cur.push(dir);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "error: refusing to follow symlink in plans path: {}",
                    cur.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "error: expected directory in plans path: {}",
                    cur.display()
                ));
            }
            let c = fs::canonicalize(&cur)
                .map_err(|err| format!("error: could not canonicalize plans dir: {err}"))?;
            if !c.starts_with(&canonical_root) {
                return Err(format!(
                    "error: plans path escapes workspace boundary: {}",
                    cur.display()
                ));
            }
        } else if create_dirs {
            fs::create_dir(&cur)
                .map_err(|err| format!("error: could not create plans dir: {err}"))?;
            let c = fs::canonicalize(&cur)
                .map_err(|err| format!("error: could not canonicalize plans dir: {err}"))?;
            if !c.starts_with(&canonical_root) {
                return Err(format!(
                    "error: plans path escapes workspace boundary: {}",
                    cur.display()
                ));
            }
        } else {
            return Ok(());
        }
    }
    for dest in [json_path, md_path] {
        if let Ok(meta) = fs::symlink_metadata(dest) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "error: refusing to follow symlinked plan file: {}",
                    dest.display()
                ));
            }
        }
    }
    Ok(())
}

fn run_plan_write(args: &WorkTaskPlanArgs) -> CommandOutcome {
    if args.from_research.is_some() {
        return CommandOutcome::not_ported("work task plan --write --from-research");
    }
    let workspace = match open_workspace(&args.target) {
        Ok(ws) => ws,
        Err(out) => return out,
    };
    let kind = if args.meta { "meta" } else { "plan" };
    let mut session = match LedgerSession::begin(&workspace) {
        Ok(s) => s,
        Err(err) => return emit_edge_or_ledger_error(&err, args.json),
    };

    let exact_idx = session
        .ledger
        .tasks()
        .iter()
        .position(|t| t.get("id").and_then(Value::as_str) == Some(args.task_id.as_str()));
    let task_idx = if let Some(idx) = exact_idx {
        idx
    } else {
        let matching_indices: Vec<usize> = session
            .ledger
            .tasks()
            .iter()
            .enumerate()
            .filter_map(|(idx, t)| {
                t.get("id")
                    .and_then(Value::as_str)
                    .filter(|id| id.starts_with(&args.task_id))
                    .map(|_| idx)
            })
            .collect();
        match matching_indices.as_slice() {
            [single] => *single,
            [] => {
                return CommandOutcome::err(1, format!("error: task not found: {}", args.task_id));
            }
            _ => {
                return CommandOutcome::err(
                    1,
                    format!("error: ambiguous task id prefix: {}", args.task_id),
                );
            }
        }
    };
    let task = session.ledger.tasks()[task_idx].clone();
    let resolved_id = task
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(&args.task_id)
        .to_string();

    let now = crate::commands::security_models::utc_now_iso_z();
    let plans_dir = workspace.root().join(".brigade").join("work").join("plans");
    let (json_name, md_name) = if kind == "meta" {
        (
            format!("{resolved_id}.meta.json"),
            format!("{resolved_id}.meta.plan.md"),
        )
    } else {
        (
            format!("{resolved_id}.json"),
            format!("{resolved_id}.plan.md"),
        )
    };
    let json_path = plans_dir.join(&json_name);
    let md_path = plans_dir.join(&md_name);

    if let Err(msg) = verify_plans_path_confined(workspace.root(), &json_path, &md_path, false) {
        return CommandOutcome::err(1, msg);
    }

    let existing: Option<Map> = if json_path.is_file() {
        let raw = match fs::read_to_string(&json_path) {
            Ok(s) => s,
            Err(err) => {
                return CommandOutcome::err(
                    2,
                    format!(
                        "error: plan receipt is corrupt or unreadable: {}: {err}",
                        json_path.display()
                    ),
                );
            }
        };
        let parsed = match json::parse(&raw) {
            Ok(v) => v,
            Err(err) => {
                return CommandOutcome::err(
                    2,
                    format!(
                        "error: plan receipt is corrupt or unreadable: {}: {err}",
                        json_path.display()
                    ),
                );
            }
        };
        let Some(obj) = parsed.as_object() else {
            return CommandOutcome::err(
                2,
                format!(
                    "error: plan receipt is corrupt (root must be an object): {}",
                    json_path.display()
                ),
            );
        };
        Some(obj.clone())
    } else {
        None
    };

    let mut decisions =
        match normalize_decisions_list(existing.as_ref().and_then(|e| e.get("decisions")), &now) {
            Ok(d) => d,
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        };

    if let Some(ref dec_id_raw) = args.decision {
        let Some(norm_id) = valid_decision_id(dec_id_raw) else {
            return CommandOutcome::err(2, format!("error: invalid decision id: {dec_id_raw}"));
        };
        let prompt_text = args
            .decision_prompt
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let option_values: Vec<String> = args
            .decision_options
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(pos) = decisions
            .iter()
            .position(|d| d.get("id").and_then(Value::as_str) == Some(norm_id.as_str()))
        {
            if decisions[pos].get("status").and_then(Value::as_str) == Some("resolved") {
                return CommandOutcome::err(
                    2,
                    format!("error: decision checkpoint already resolved: {norm_id}"),
                );
            }
            if !prompt_text.is_empty() {
                decisions[pos].insert("prompt".into(), Value::str(prompt_text));
            }
            if !option_values.is_empty() {
                let prior_opts: Vec<String> = decisions[pos]
                    .get("options")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().map(Value::py_str).collect())
                    .unwrap_or_default();
                let merged = append_dedupe_strings(&prior_opts, &option_values);
                decisions[pos].insert("options".into(), json::string_array(merged));
            }
            match normalize_decision_entry(&decisions[pos], &now, None) {
                Ok(Some(refreshed)) => decisions[pos] = refreshed,
                Ok(None) => {
                    return CommandOutcome::err(
                        2,
                        format!("error: invalid decision id: {dec_id_raw}"),
                    );
                }
                Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
            }
        } else {
            if prompt_text.is_empty() {
                return CommandOutcome::err(
                    2,
                    format!("error: decision prompt is required for new checkpoint: {norm_id}"),
                );
            }
            if option_values.is_empty() {
                return CommandOutcome::err(
                    2,
                    format!(
                        "error: at least one --option is required for new checkpoint: {norm_id}"
                    ),
                );
            }
            let mut raw_entry = Map::new();
            raw_entry.insert("id".into(), Value::str(norm_id));
            raw_entry.insert("prompt".into(), Value::str(prompt_text));
            raw_entry.insert("options".into(), json::string_array(option_values));
            raw_entry.insert("created_at".into(), Value::str(now.clone()));
            match normalize_decision_entry(&raw_entry, &now, None) {
                Ok(Some(entry)) => decisions.push(entry),
                Ok(None) => {
                    return CommandOutcome::err(
                        2,
                        format!("error: invalid decision id: {dec_id_raw}"),
                    );
                }
                Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
            }
        }
    }

    if let Some(ref res_id_raw) = args.resolve_decision {
        let Some(norm_id) = valid_decision_id(res_id_raw) else {
            return CommandOutcome::err(2, format!("error: invalid decision id: {res_id_raw}"));
        };
        let Some(pos) = decisions
            .iter()
            .position(|d| d.get("id").and_then(Value::as_str) == Some(norm_id.as_str()))
        else {
            return CommandOutcome::err(
                2,
                format!("error: decision checkpoint not found: {norm_id}"),
            );
        };
        let sel = args.selected.as_deref().map(str::trim).unwrap_or("");
        let rat = args.rationale.as_deref().map(str::trim).unwrap_or("");
        let ev = args.evidence_ref.as_deref().map(str::trim).unwrap_or("");
        let mut missing = Vec::new();
        if sel.is_empty() {
            missing.push("--selected");
        }
        if rat.is_empty() {
            missing.push("--rationale");
        }
        if ev.is_empty() {
            missing.push("--evidence-ref");
        }
        if !missing.is_empty() {
            return CommandOutcome::err(
                2,
                format!("error: resolve requires {}", missing.join(", ")),
            );
        }
        let opts: Vec<String> = decisions[pos]
            .get("options")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().map(Value::py_str).collect())
            .unwrap_or_default();
        if opts.is_empty() {
            return CommandOutcome::err(
                2,
                format!("error: decision checkpoint has no options: {norm_id}"),
            );
        }
        if !opts.iter().any(|o| o == sel) {
            return CommandOutcome::err(
                2,
                format!(
                    "error: selected option '{sel}' is not in decision options: {}",
                    opts.join(", ")
                ),
            );
        }
        decisions[pos].insert("selected".into(), Value::str(sel));
        decisions[pos].insert("rationale".into(), Value::str(rat));
        decisions[pos].insert("evidence_ref".into(), Value::str(ev));
        decisions[pos].insert("resolved_at".into(), Value::str(now.clone()));
        match normalize_decision_entry(&decisions[pos], &now, None) {
            Ok(Some(refreshed))
                if refreshed.get("status").and_then(Value::as_str) == Some("resolved") =>
            {
                decisions[pos] = refreshed;
            }
            _ => {
                return CommandOutcome::err(
                    2,
                    format!("error: decision checkpoint could not be resolved: {norm_id}"),
                );
            }
        }
    }

    let unresolved_ids: Vec<String> = decisions
        .iter()
        .filter(|d| d.get("status").and_then(Value::as_str) != Some("resolved"))
        .filter_map(|d| d.get("id").and_then(Value::as_str).map(str::to_string))
        .collect();
    if args.accept && !unresolved_ids.is_empty() {
        return CommandOutcome::err(
            2,
            format!(
                "error: unresolved plan decision checkpoint(s): {} (resolve with --resolve-decision, --selected, --rationale, --evidence-ref)",
                unresolved_ids.join(", ")
            ),
        );
    }

    let existing_list = |key: &str| -> Vec<String> {
        existing
            .as_ref()
            .and_then(|e| e.get(key))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().map(Value::py_str).collect())
            .unwrap_or_default()
    };
    let task_text = task.get("text").map(Value::py_str).unwrap_or_default();
    let acceptance = task_acceptance(&task);
    let receipt_paths = vec![
        plan_rel_path(workspace.root(), &workspace.tasks_path()),
        plan_rel_path(workspace.root(), &json_path),
        plan_rel_path(workspace.root(), &md_path),
    ];

    let created_at = existing
        .as_ref()
        .and_then(|e| e.get("created_at"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| now.clone());
    let title = args.title.clone().unwrap_or_else(|| {
        existing
            .as_ref()
            .and_then(|e| e.get("title"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or(task_text)
    });
    let status = if args.accept {
        "accepted"
    } else {
        match existing
            .as_ref()
            .and_then(|e| e.get("status"))
            .and_then(Value::as_str)
        {
            Some("accepted") => "accepted",
            _ => "draft",
        }
    };
    let next_command = args.next_command.clone().unwrap_or_else(|| {
        existing
            .as_ref()
            .and_then(|e| e.get("next_command"))
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| "brigade work run".to_string())
    });
    let research_runs: Vec<Value> = existing
        .as_ref()
        .and_then(|e| e.get("research_runs"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|v| v.as_object().is_some())
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let mut generation: i64 = 1;
    let mut generation_from_binding = false;
    if let Some(binding_raw) = task.get("plan_receipt") {
        let Some(binding) = binding_raw.as_object() else {
            return CommandOutcome::err(2, "error: task plan_receipt binding is malformed");
        };
        if binding.get("schema").and_then(Value::as_str) != Some(PLAN_RECEIPT_SCHEMA) {
            return CommandOutcome::err(
                2,
                "error: task plan_receipt binding has an unknown schema",
            );
        }
        if binding.get("kind").and_then(Value::as_str) == Some(kind) {
            let gen_val = binding
                .get("generation")
                .and_then(|v| match v {
                    Value::Int(s) => s.parse::<i64>().ok(),
                    _ => None,
                })
                .filter(|g| *g >= 1);
            let Some(g) = gen_val else {
                return CommandOutcome::err(
                    2,
                    "error: task plan_receipt binding has an invalid generation",
                );
            };
            generation = g + 1;
            generation_from_binding = true;
        }
    }
    if !generation_from_binding {
        if let Some(ref ex) = existing {
            if let Some(Value::Int(s)) = ex.get("generation") {
                if let Ok(g) = s.parse::<i64>() {
                    if g >= 1 {
                        generation = g + 1;
                    }
                }
            }
        }
    }

    let decisions_val = Value::Array(decisions.iter().cloned().map(Value::Object).collect());
    let digest = plan_receipt_digest(
        &Value::str(resolved_id.clone()),
        &Value::str(kind),
        &Value::int(generation),
        &decisions_val,
    );

    let mut receipt = Map::new();
    receipt.insert("schema".into(), Value::str(PLAN_RECEIPT_SCHEMA));
    receipt.insert("task_id".into(), Value::str(resolved_id.clone()));
    receipt.insert("kind".into(), Value::str(kind));
    receipt.insert("title".into(), Value::str(title));
    receipt.insert("status".into(), Value::str(status));
    receipt.insert("created_at".into(), Value::str(created_at));
    receipt.insert("updated_at".into(), Value::str(now.clone()));
    receipt.insert(
        "source_context".into(),
        json::string_array(append_dedupe_strings(
            &existing_list("source_context"),
            &args.sources,
        )),
    );
    receipt.insert(
        "assumptions".into(),
        json::string_array(append_dedupe_strings(
            &existing_list("assumptions"),
            &args.assumptions,
        )),
    );
    receipt.insert("acceptance".into(), json::string_array(acceptance));
    receipt.insert(
        "risks".into(),
        json::string_array(append_dedupe_strings(&existing_list("risks"), &args.risks)),
    );
    receipt.insert(
        "steps".into(),
        json::string_array(append_dedupe_strings(&existing_list("steps"), &args.steps)),
    );
    receipt.insert("decisions".into(), decisions_val);
    receipt.insert("next_command".into(), Value::str(next_command));
    receipt.insert("receipt_paths".into(), json::string_array(receipt_paths));
    receipt.insert("research_runs".into(), Value::Array(research_runs));
    receipt.insert("generation".into(), Value::int(generation));
    receipt.insert("digest".into(), Value::str(digest.clone()));

    if let Err(msg) = verify_plans_path_confined(workspace.root(), &json_path, &md_path, true) {
        return CommandOutcome::err(1, msg);
    }

    let updated_ledger = if kind == "plan" {
        let mut root_val = session.ledger.to_value();
        if let Some(Value::Array(tasks_arr)) =
            root_val.as_object_mut().and_then(|o| o.get_mut("tasks"))
        {
            if let Some(task_obj) = tasks_arr.get_mut(task_idx).and_then(Value::as_object_mut) {
                task_obj.insert(
                    "plan_receipt".into(),
                    object([
                        ("schema", Value::str(PLAN_RECEIPT_SCHEMA)),
                        ("task_id", Value::str(resolved_id.clone())),
                        ("kind", Value::str(kind)),
                        ("digest", Value::str(digest)),
                        ("generation", Value::int(generation)),
                    ]),
                );
                task_obj.insert("updated_at".into(), Value::str(now));
            }
        }
        match Ledger::from_value(root_val, &workspace.tasks_path().display().to_string()) {
            Ok(l) => Some(l),
            Err(err) => return emit_edge_or_ledger_error(&err, args.json),
        }
    } else {
        None
    };

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let json_tmp = plans_dir.join(format!(".{json_name}.tmp.{pid}.{nanos}"));
    let md_tmp = plans_dir.join(format!(".{md_name}.tmp.{pid}.{nanos}"));
    let receipt_json = Value::Object(receipt.clone()).to_pretty() + "\n";
    let md_body = render_plan_md(&receipt);

    // Stage into exclusive newly-created temp files (O_CREAT | O_EXCL never follows symlinks).
    let write_excl = |path: &Path, body: &str| -> std::io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        Ok(())
    };
    if let Err(err) = write_excl(&json_tmp, &receipt_json) {
        let _ = fs::remove_file(&json_tmp);
        return CommandOutcome::err(1, format!("error: could not stage plan receipt: {err}"));
    }
    if let Err(err) = write_excl(&md_tmp, &md_body) {
        let _ = fs::remove_file(&json_tmp);
        let _ = fs::remove_file(&md_tmp);
        return CommandOutcome::err(1, format!("error: could not stage plan markdown: {err}"));
    }

    // Snapshot previous artifacts for rollback if session.commit() fails.
    let prev_json = fs::read(&json_path).ok();
    let prev_md = fs::read(&md_path).ok();

    // Install plan files while still holding the ledger lock so concurrent writers cannot
    // observe a committed binding paired with stale receipt contents.
    if let Err(err) = fs::rename(&json_tmp, &json_path) {
        let _ = fs::remove_file(&json_tmp);
        let _ = fs::remove_file(&md_tmp);
        return CommandOutcome::err(1, format!("error: could not commit plan receipt: {err}"));
    }
    if let Err(err) = fs::rename(&md_tmp, &md_path) {
        let _ = fs::remove_file(&md_tmp);
        if let Some(prev) = prev_json {
            let _ = fs::write(&json_path, prev);
        } else {
            let _ = fs::remove_file(&json_path);
        }
        return CommandOutcome::err(1, format!("error: could not commit plan markdown: {err}"));
    }
    if let Some(ledger) = updated_ledger {
        session.ledger = ledger;
        if let Err(err) = session.commit() {
            // `commit()` drops the lock on error; re-acquire the ledger lock before rolling back
            // and only restore if no newer writer has already replaced `json_path`.
            if let Ok(_rollback_guard) = LedgerSession::begin(&workspace) {
                if fs::read_to_string(&json_path).ok().as_deref() == Some(receipt_json.as_str()) {
                    if let Some(prev) = prev_json {
                        let _ = fs::write(&json_path, prev);
                    } else {
                        let _ = fs::remove_file(&json_path);
                    }
                    if let Some(prev) = prev_md {
                        let _ = fs::write(&md_path, prev);
                    } else {
                        let _ = fs::remove_file(&md_path);
                    }
                }
            }
            return emit_edge_or_ledger_error(&err, args.json);
        }
    }

    if args.json {
        return CommandOutcome::ok(Value::Object(receipt).to_pretty());
    }
    let mut lines = vec![format!(
        "wrote plan: {}  status: {status}",
        plan_rel_path(workspace.root(), &md_path)
    )];
    if !unresolved_ids.is_empty() {
        lines.push(format!(
            "decision_checkpoints_pending: {}",
            unresolved_ids.len()
        ));
        for id in &unresolved_ids {
            lines.push(format!(
                "  - {id}: selected+rationale+evidence_ref required"
            ));
        }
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
                    return Err("gh issue view timed out after 30s".to_string());
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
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
