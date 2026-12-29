//! `brigade run ...` — cloud dispatch registry and signed run approvals.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::search::resolve_target_dir;
use crate::commands::security_models::utc_now_iso_z;
use crate::commands::{json_pretty, not_ported_subcommand};

const REGISTRY_SCHEMA: &str = "brigade.run.cloud.registry.v1";
const STATUS_SCHEMA: &str = "brigade.run.cloud.status.v1";
const SWEEP_SCHEMA: &str = "brigade.run.cloud.sweep.v1";
const MAINTENANCE_SCHEMA: &str = "brigade.run.cloud.maintenance.v1";
const DEFAULT_TERMINAL_KEEP: usize = 50;
const DEFAULT_STALE_READY_HOURS: i64 = 6;

#[derive(Debug, Args)]
pub struct RunArgs {
    #[command(subcommand)]
    pub command: RunCommand,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ApprovalDecision {
    Allow,
    Deny,
    Hold,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ApprovalScope {
    Run,
    Merge,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ApprovalReasonCode {
    #[value(name = "reviewed-diff")]
    ReviewedDiff,
    #[value(name = "reviewed-tests")]
    ReviewedTests,
    #[value(name = "policy-exception")]
    PolicyException,
    #[value(name = "rejected-change")]
    RejectedChange,
    #[value(name = "needs-rework")]
    NeedsRework,
    Other,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CloudProvider {
    #[value(name = "cursor-cloud")]
    CursorCloud,
    #[value(name = "claude-cloud")]
    ClaudeCloud,
    #[value(name = "devin-cloud")]
    DevinCloud,
}

impl CloudProvider {
    fn as_str(self) -> &'static str {
        match self {
            Self::CursorCloud => "cursor-cloud",
            Self::ClaudeCloud => "claude-cloud",
            Self::DevinCloud => "devin-cloud",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CloudDiagnosticProvider {
    #[value(name = "cursor-cloud")]
    CursorCloud,
    #[value(name = "grokbot-cloud")]
    GrokbotCloud,
    #[value(name = "claude-cloud")]
    ClaudeCloud,
    #[value(name = "devin-cloud")]
    DevinCloud,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ArtifactKind {
    Diff,
    Branch,
}

impl ArtifactKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Diff => "diff",
            Self::Branch => "branch",
        }
    }
}

#[derive(Debug, Args)]
pub struct RunApproveArgs {
    /// Run id under .brigade/runs.
    pub run_id: String,
    #[arg(long, value_enum)]
    pub decision: ApprovalDecision,
    #[arg(long, value_enum, default_value_t = ApprovalScope::Run)]
    pub scope: ApprovalScope,
    #[arg(long, value_enum, default_value_t = ApprovalReasonCode::Other)]
    pub reason_code: ApprovalReasonCode,
    /// Plain-text decision reason, at most 500 characters.
    #[arg(long, default_value = "")]
    pub reason: String,
    /// Path to the approver's SSH private key.
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Expected allowed_signers principal.
    #[arg(long)]
    pub principal: Option<String>,
    #[arg(long, default_value = "24h", value_name = "DURATION")]
    pub expires_in: String,
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
}

#[derive(Debug, Args)]
pub struct RunCloudArgs {
    #[command(subcommand)]
    pub command: RunCloudCommand,
}

#[derive(Debug, Args)]
pub struct CloudStatusArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub stale_ready_hours: Option<i64>,
}

#[derive(Debug, Args)]
pub struct CloudSimpleArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CloudLaunchArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long, value_enum)]
    pub provider: CloudProvider,
    #[arg(long)]
    pub repo: String,
    #[arg(long)]
    pub branch: Option<String>,
    #[arg(long)]
    pub label: String,
    #[arg(long)]
    pub prompt_file: PathBuf,
    #[arg(long)]
    pub auto_create_pr: bool,
    #[arg(long)]
    pub devin_title: Option<String>,
    #[arg(long = "devin-tag")]
    pub devin_tags: Vec<String>,
    #[arg(long)]
    pub max_acu_limit: Option<i64>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CloudRegisterArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long, value_enum)]
    pub provider: CloudProvider,
    #[arg(long)]
    pub task_id: Option<String>,
    #[arg(long)]
    pub label: String,
    #[arg(long)]
    pub prompt_hash: Option<String>,
    #[arg(long)]
    pub session_id: Option<String>,
    #[arg(long)]
    pub branch: Option<String>,
    #[arg(long, value_enum, default_value_t = ArtifactKind::Diff)]
    pub artifact_kind: ArtifactKind,
    #[arg(long)]
    pub repo: Option<String>,
    #[arg(long)]
    pub commit: Option<String>,
    #[arg(long)]
    pub pr: Option<String>,
    #[arg(long)]
    pub routine_id: Option<String>,
    #[arg(long)]
    pub issue: Option<String>,
    #[arg(long)]
    pub session_url: Option<String>,
    #[arg(long)]
    pub observed_status: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CloudAdoptArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long, value_enum)]
    pub provider: CloudProvider,
    #[arg(long)]
    pub task_id: Option<String>,
    #[arg(long)]
    pub branch: Option<String>,
    #[arg(long)]
    pub label: Option<String>,
    #[arg(long)]
    pub prompt_hash: Option<String>,
    #[arg(long)]
    pub session_id: Option<String>,
    #[arg(long)]
    pub repo: Option<String>,
    #[arg(long)]
    pub commit: Option<String>,
    #[arg(long)]
    pub pr: Option<String>,
    #[arg(long)]
    pub routine_id: Option<String>,
    #[arg(long)]
    pub issue: Option<String>,
    #[arg(long)]
    pub session_url: Option<String>,
    #[arg(long)]
    pub observed_status: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct CloudCompactArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub json: bool,
    #[arg(long)]
    pub keep_terminal: Option<usize>,
    #[arg(long)]
    pub max_age_hours: Option<i64>,
}

#[derive(Debug, Args)]
pub struct CloudProviderProbeArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long, value_enum)]
    pub provider: CloudDiagnosticProvider,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct PassthroughRest {
    #[arg(
        value_name = "ARGS",
        trailing_var_arg = true,
        allow_hyphen_values = true,
        hide = true
    )]
    pub args: Vec<OsString>,
}

#[derive(Debug, Subcommand)]
pub enum RunCloudCommand {
    /// Classify registered cloud tasks against providers and GitHub.
    Status(CloudStatusArgs),
    /// Reconcile cloud observations with hub leases.
    Sync(CloudSimpleArgs),
    /// Launch a Cursor Cloud or Devin Cloud session from a private prompt file.
    Launch(CloudLaunchArgs),
    /// Register a dispatched cloud task.
    Register(CloudRegisterArgs),
    /// Back-register an already-running task or orphaned branch.
    Adopt(CloudAdoptArgs),
    /// Receipted orphan/ready sweep REPORT only; nothing is deleted.
    Sweep(CloudSimpleArgs),
    /// Explicit registry maintenance. Never runs as a side effect of status.
    Compact(CloudCompactArgs),
    /// Check one cloud provider without submitting a task.
    Doctor(CloudProviderProbeArgs),
    /// Bounded cloud inventory check. Never exec or apply.
    Canary(CloudProviderProbeArgs),
    /// Grok Bot connector packs and legacy subcommands.
    #[command(disable_help_flag = true)]
    Grokbot(PassthroughRest),
    /// Unported `run cloud` subcommand.
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Subcommand)]
pub enum RunCommand {
    /// Cloud dispatch registry.
    Cloud(RunCloudArgs),
    /// Record a signed human approval for a run.
    Approve(RunApproveArgs),
    /// Unported `run` subcommand.
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

pub fn dispatch(args: &RunArgs) -> CommandOutcome {
    match &args.command {
        RunCommand::Approve(_) => CommandOutcome::not_ported("run approve"),
        RunCommand::Cloud(cloud) => match &cloud.command {
            RunCloudCommand::Status(a) => cmd_cloud_status(a),
            RunCloudCommand::Register(a) => cmd_cloud_register(a),
            RunCloudCommand::Adopt(a) => cmd_cloud_adopt(a),
            RunCloudCommand::Sweep(a) => cmd_cloud_sweep(a),
            RunCloudCommand::Compact(a) => cmd_cloud_compact(a),
            RunCloudCommand::Sync(_) => CommandOutcome::not_ported("run cloud sync"),
            RunCloudCommand::Launch(_) => CommandOutcome::not_ported("run cloud launch"),
            RunCloudCommand::Doctor(_) => CommandOutcome::not_ported("run cloud doctor"),
            RunCloudCommand::Canary(_) => CommandOutcome::not_ported("run cloud canary"),
            RunCloudCommand::Grokbot(rest) => {
                not_ported_subcommand("run cloud grokbot", &rest.args)
            }
            RunCloudCommand::Unported(rest) => not_ported_subcommand("run cloud", rest),
        },
        RunCommand::Unported(rest) => not_ported_subcommand("run", rest),
    }
}

fn registry_path(target: &Path) -> PathBuf {
    target.join(".brigade").join("cloud").join("registry.json")
}

fn load_registry(target: &Path) -> Result<JsonValue, String> {
    let path = registry_path(target);
    if !path.is_file() {
        return Ok(json!({
            "schema": REGISTRY_SCHEMA,
            "stale_ready_hours": DEFAULT_STALE_READY_HOURS,
            "entries": [],
        }));
    }
    let raw = std::fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let mut val: JsonValue =
        serde_json::from_str(&raw).map_err(|err| format!("invalid cloud registry JSON: {err}"))?;
    let Some(obj) = val.as_object_mut() else {
        return Err("cloud registry must be a JSON object".into());
    };
    if !obj.get("entries").is_some_and(JsonValue::is_array) {
        let fallback = obj
            .remove("tasks")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        obj.insert("entries".into(), JsonValue::Array(fallback));
    }
    Ok(val)
}

fn save_registry(target: &Path, registry: &JsonValue) -> Result<PathBuf, String> {
    let path = registry_path(target);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    let rendered = format!("{}\n", json_pretty(registry));
    std::fs::write(&path, rendered)
        .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    Ok(path)
}

fn classify_task(task: &JsonValue) -> &'static str {
    if let Some(cls) = task.get("classification").and_then(JsonValue::as_str) {
        if !cls.is_empty() {
            return match cls {
                "pending" => "pending",
                "ready-to-land" => "ready-to-land",
                "landed" => "landed",
                "stale" => "stale",
                "orphaned" => "orphaned",
                _ => "needs-investigation",
            };
        }
    }
    let obs = task
        .get("observed_status")
        .or_else(|| task.get("last_observed_status"))
        .or_else(|| task.get("provider_status"))
        .or_else(|| task.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("pending")
        .to_ascii_lowercase();
    match obs.as_str() {
        "ready" | "completed" | "succeeded" | "applied" | "finished" => "ready-to-land",
        "landed" | "merged" => "landed",
        "failed" | "errored" | "error" | "cancelled" | "canceled" | "expired" | "interrupted"
        | "timed_out" | "timeout" => "needs-investigation",
        _ => "pending",
    }
}

fn cmd_cloud_status(args: &CloudStatusArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    let mut reg = match load_registry(&target) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    if let Some(hours) = args.stale_ready_hours {
        if hours < 1 {
            return CommandOutcome::err(2, "error: --stale-ready-hours must be >= 1");
        }
        if let Some(obj) = reg.as_object_mut() {
            obj.insert("stale_ready_hours".into(), json!(hours));
        }
        if let Err(err) = save_registry(&target, &reg) {
            return CommandOutcome::err(2, format!("error: {err}"));
        }
    }
    let tasks = reg
        .get("entries")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let mut counts = json!({
        "pending": 0,
        "ready-to-land": 0,
        "landed": 0,
        "stale": 0,
        "orphaned": 0,
        "needs-investigation": 0,
    });
    let mut rows = Vec::new();
    for task in &tasks {
        let cls = classify_task(task);
        if let Some(c) = counts.get(cls).and_then(JsonValue::as_u64) {
            counts[cls] = json!(c + 1);
        }
        let mut row = task.clone();
        if let Some(obj) = row.as_object_mut() {
            obj.insert("classification".into(), json!(cls));
        }
        rows.push(row);
    }
    let payload = json!({
        "schema": STATUS_SCHEMA,
        "target": target.display().to_string(),
        "stale_ready_hours": reg.get("stale_ready_hours").and_then(JsonValue::as_i64).unwrap_or(DEFAULT_STALE_READY_HOURS),
        "task_count": rows.len(),
        "counts": counts,
        "tasks": rows,
        "generated_at": utc_now_iso_z(),
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![format!("run cloud status: {} task(s)", rows.len())];
    for row in &rows {
        let id = row
            .get("task_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("-");
        let provider = row
            .get("provider")
            .and_then(JsonValue::as_str)
            .unwrap_or("-");
        let cls = row
            .get("classification")
            .and_then(JsonValue::as_str)
            .unwrap_or("pending");
        let label = row.get("label").and_then(JsonValue::as_str).unwrap_or("");
        lines.push(format!("- {id} [{provider}] {cls}: {label}"));
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn cmd_cloud_register(args: &CloudRegisterArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    if args.observed_status.is_some() && args.routine_id.is_none() {
        return CommandOutcome::err(2, "error: --observed-status requires --routine-id");
    }
    let mut reg = match load_registry(&target) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let now = utc_now_iso_z();
    let task_id = args
        .task_id
        .clone()
        .unwrap_or_else(|| format!("task-{}", now.replace(['-', ':', 'Z'], "")));
    let entry = json!({
        "task_id": task_id,
        "provider": args.provider.as_str(),
        "label": args.label,
        "prompt_hash": args.prompt_hash,
        "session_id": args.session_id,
        "branch": args.branch,
        "artifact_kind": args.artifact_kind.as_str(),
        "repo": args.repo,
        "commit": args.commit,
        "pr": args.pr,
        "routine_id": args.routine_id,
        "issue": args.issue,
        "session_url": args.session_url,
        "observed_status": args.observed_status.as_deref().unwrap_or("pending"),
        "registered_at": now,
    });
    if let Some(tasks) = reg.get_mut("entries").and_then(JsonValue::as_array_mut) {
        tasks.push(entry.clone());
    }
    let path = match save_registry(&target, &reg) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let out = json!({
        "target": target.display().to_string(),
        "registry_path": path.display().to_string(),
        "task": entry,
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&out));
    }
    CommandOutcome::ok(format!(
        "registered cloud task: {task_id} ({})",
        args.provider.as_str()
    ))
}

fn cmd_cloud_adopt(args: &CloudAdoptArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    if args.observed_status.is_some() && args.routine_id.is_none() {
        return CommandOutcome::err(2, "error: --observed-status requires --routine-id");
    }
    if args.task_id.is_none() && args.branch.is_none() && args.session_id.is_none() {
        return CommandOutcome::err(
            2,
            "error: adopt requires at least one of --task-id, --branch, or --session-id",
        );
    }
    let mut reg = match load_registry(&target) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let now = utc_now_iso_z();
    let task_id = args
        .task_id
        .clone()
        .or_else(|| args.session_id.clone())
        .unwrap_or_else(|| format!("adopt-{}", now.replace(['-', ':', 'Z'], "")));
    let label = args
        .label
        .clone()
        .or_else(|| args.branch.clone())
        .unwrap_or_else(|| task_id.clone());
    let entry = json!({
        "task_id": task_id,
        "provider": args.provider.as_str(),
        "label": label,
        "prompt_hash": args.prompt_hash,
        "session_id": args.session_id,
        "branch": args.branch,
        "repo": args.repo,
        "commit": args.commit,
        "pr": args.pr,
        "routine_id": args.routine_id,
        "issue": args.issue,
        "session_url": args.session_url,
        "observed_status": args.observed_status.as_deref().unwrap_or("pending"),
        "adopted": true,
        "registered_at": now,
    });
    if let Some(tasks) = reg.get_mut("entries").and_then(JsonValue::as_array_mut) {
        tasks.push(entry.clone());
    }
    let path = match save_registry(&target, &reg) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let out = json!({
        "target": target.display().to_string(),
        "registry_path": path.display().to_string(),
        "task": entry,
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&out));
    }
    CommandOutcome::ok(format!(
        "adopted cloud task: {task_id} ({})",
        args.provider.as_str()
    ))
}

fn cmd_cloud_sweep(args: &CloudSimpleArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    let reg = match load_registry(&target) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let tasks = reg
        .get("entries")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let ready: Vec<JsonValue> = tasks
        .iter()
        .filter(|t| classify_task(t) == "ready-to-land")
        .cloned()
        .collect();
    let orphaned: Vec<JsonValue> = tasks
        .iter()
        .filter(|t| classify_task(t) == "orphaned")
        .cloned()
        .collect();
    let payload = json!({
        "schema": SWEEP_SCHEMA,
        "target": target.display().to_string(),
        "deleted": false,
        "ready_to_land": ready,
        "orphaned": orphaned,
        "generated_at": utc_now_iso_z(),
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    CommandOutcome::ok(format!(
        "run cloud sweep (report only): {} ready-to-land, {} orphaned",
        payload["ready_to_land"].as_array().map_or(0, Vec::len),
        payload["orphaned"].as_array().map_or(0, Vec::len)
    ))
}

fn cmd_cloud_compact(args: &CloudCompactArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    let keep = args.keep_terminal.unwrap_or(DEFAULT_TERMINAL_KEEP);
    let mut reg = match load_registry(&target) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let tasks = reg
        .get("entries")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let before = tasks.len();
    let mut active = Vec::new();
    let mut terminal = Vec::new();
    for task in tasks {
        if matches!(classify_task(&task), "landed") {
            terminal.push(task);
        } else {
            active.push(task);
        }
    }
    let dropped = terminal.len().saturating_sub(keep);
    let kept_terminal: Vec<JsonValue> = terminal.into_iter().rev().take(keep).rev().collect();
    active.extend(kept_terminal);
    let after = active.len();
    if let Some(obj) = reg.as_object_mut() {
        obj.insert("entries".into(), JsonValue::Array(active));
    }
    let path = match save_registry(&target, &reg) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let payload = json!({
        "schema": MAINTENANCE_SCHEMA,
        "target": target.display().to_string(),
        "registry_path": path.display().to_string(),
        "before": before,
        "after": after,
        "dropped": dropped,
        "keep_terminal": keep,
        "generated_at": utc_now_iso_z(),
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    CommandOutcome::ok(format!(
        "run cloud compact: before={before} after={after} dropped={dropped}"
    ))
}
