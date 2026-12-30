//! `brigade run ...` — cloud dispatch registry and signed run approvals.

use std::ffi::OsString;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use brigade_verify_engine::sha256_hex;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::search::resolve_target_dir;
use crate::commands::security_models::utc_now_iso_z;
use crate::commands::{json_pretty, not_ported_subcommand};

mod approve;
mod cloud;

const REGISTRY_SCHEMA: &str = "brigade.run.cloud.registry.v1";
const STATUS_SCHEMA: &str = "brigade.run.cloud.status.v1";
const SWEEP_SCHEMA: &str = "brigade.run.cloud.sweep.v1";
const MAINTENANCE_SCHEMA: &str = "brigade.run.cloud.maintenance.v1";
const DEFAULT_TERMINAL_KEEP: usize = 50;
const DEFAULT_TERMINAL_MAX_AGE_HOURS: i64 = 168;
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
        RunCommand::Approve(a) => approve::run_approve(a),
        RunCommand::Cloud(cloud) => match &cloud.command {
            RunCloudCommand::Status(a) => cmd_cloud_status(a),
            RunCloudCommand::Register(a) => cmd_cloud_register(a),
            RunCloudCommand::Adopt(a) => cmd_cloud_adopt(a),
            RunCloudCommand::Sweep(a) => cmd_cloud_sweep(a),
            RunCloudCommand::Compact(a) => cmd_cloud_compact(a),
            RunCloudCommand::Sync(a) => cloud::run_cloud_sync(a),
            RunCloudCommand::Launch(a) => cloud::run_cloud_launch(a),
            RunCloudCommand::Doctor(a) => cloud::run_cloud_diagnostic(a, false),
            RunCloudCommand::Canary(a) => cloud::run_cloud_diagnostic(a, true),
            RunCloudCommand::Grokbot(rest) => cloud::run_cloud_grokbot(&rest.args),
            RunCloudCommand::Unported(rest) => not_ported_subcommand("run cloud", rest),
        },
        RunCommand::Unported(rest) => not_ported_subcommand("run", rest),
    }
}

fn cloud_root(target: &Path) -> PathBuf {
    target.join(".brigade").join("cloud")
}

fn registry_path(target: &Path) -> PathBuf {
    cloud_root(target).join("registry.json")
}

struct FileLockGuard {
    #[cfg(unix)]
    _file: std::fs::File,
    #[cfg(not(unix))]
    path: PathBuf,
}

#[cfg(not(unix))]
impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(unix)]
fn acquire_registry_lock(target: &Path) -> Result<FileLockGuard, String> {
    let dir =
        crate::hooks::unix_io::AnchoredDir::ensure_chain(target, &[".brigade", "cloud"], None)
            .map_err(|err| format!("failed to open cloud registry dir: {err}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match dir.lock_exclusive("registry.lock") {
            Ok(file) => return Ok(FileLockGuard { _file: file }),
            Err(err) if err.contains("busy") => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out waiting for cloud registry lock {}",
                        cloud_root(target).join("registry.lock").display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(format!("failed to acquire cloud registry lock: {err}")),
        }
    }
}

#[cfg(not(unix))]
fn acquire_registry_lock(target: &Path) -> Result<FileLockGuard, String> {
    let lock_path = cloud_root(target).join("registry.write.lock");
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(_) => return Ok(FileLockGuard { path: lock_path }),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out waiting for cloud registry lock {}",
                        lock_path.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                return Err(format!(
                    "failed to acquire lock {}: {err}",
                    lock_path.display()
                ));
            }
        }
    }
}

fn new_entry_id(seed: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let digest = sha256_hex(format!("{seed}\0{nanos}\0{pid}").as_bytes());
    format!("cloud-{}", &digest[..12])
}

fn parse_iso_utc_epoch_secs(ts: &str) -> Option<i64> {
    // Parse YYYY-MM-DDTHH:MM:SS...Z
    if ts.len() < 19 {
        return None;
    }
    let b = ts.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = ts.get(0..4)?.parse().ok()?;
    let month: i64 = ts.get(5..7)?.parse().ok()?;
    let day: i64 = ts.get(8..10)?.parse().ok()?;
    let hour: i64 = ts.get(11..13)?.parse().ok()?;
    let min: i64 = ts.get(14..16)?.parse().ok()?;
    let sec: i64 = ts.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

pub(super) fn load_registry(target: &Path) -> Result<JsonValue, String> {
    let path = registry_path(target);
    if !path.is_file() {
        return Ok(json!({
            "schema": REGISTRY_SCHEMA,
            "version": 1,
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
    obj.insert("schema".into(), json!(REGISTRY_SCHEMA));
    obj.insert("version".into(), json!(1));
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
    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid registry path: {}", path.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    let rendered = format!("{}\n", json_pretty(registry));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!("registry.json.tmp.{}.{nanos}", std::process::id()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|err| format!("failed to create {}: {err}", tmp_path.display()))?;
        f.write_all(rendered.as_bytes())
            .map_err(|err| format!("failed to write {}: {err}", tmp_path.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp_path, rendered)
            .map_err(|err| format!("failed to write {}: {err}", tmp_path.display()))?;
    }
    if let Err(err) = std::fs::rename(&tmp_path, &path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("failed to replace {}: {err}", path.display()));
    }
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
    let lifecycle_state = task.get("provider_lifecycle").and_then(|v| {
        v.as_str().or_else(|| {
            v.get("state")
                .or_else(|| v.get("observed_status"))
                .or_else(|| v.get("status"))
                .and_then(JsonValue::as_str)
        })
    });
    let obs = lifecycle_state
        .or_else(|| task.get("observed_status").and_then(JsonValue::as_str))
        .or_else(|| task.get("last_observed_status").and_then(JsonValue::as_str))
        .or_else(|| task.get("provider_status").and_then(JsonValue::as_str))
        .or_else(|| task.get("status").and_then(JsonValue::as_str))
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

pub(super) fn build_status_payload(target: &Path) -> Result<JsonValue, String> {
    let reg = load_registry(target)?;
    let entries = reg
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
    for entry in &entries {
        let cls = classify_task(entry);
        if let Some(c) = counts.get(cls).and_then(JsonValue::as_u64) {
            counts[cls] = json!(c + 1);
        }
        let mut row = entry.clone();
        if let Some(obj) = row.as_object_mut() {
            obj.remove("lease_holder");
            obj.insert("classification".into(), json!(cls));
        }
        rows.push(row);
    }
    let now = utc_now_iso_z();
    Ok(json!({
        "schema": STATUS_SCHEMA,
        "target": target.display().to_string(),
        "observed_at": now,
        "stale_ready_hours": reg.get("stale_ready_hours").and_then(JsonValue::as_i64).unwrap_or(DEFAULT_STALE_READY_HOURS),
        "sources": {
            "registry": {"wired": true, "authority": "local"},
        },
        "entry_count": rows.len(),
        "counts": counts,
        "entries": rows,
        "generated_at": now,
    }))
}

pub(super) fn preflight_registry(target: &Path) -> bool {
    let Ok(_lock) = acquire_registry_lock(target) else {
        return false;
    };
    load_registry(target).is_ok()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn register_launched_entry(
    target: &Path,
    provider: &str,
    task_id: &str,
    label: &str,
    prompt_hash: &str,
    repo: Option<&str>,
    session_url: Option<&str>,
    provider_run_id: Option<&str>,
    lease_holder: Option<&str>,
) -> Result<String, String> {
    let _lock = acquire_registry_lock(target)?;
    let mut reg = load_registry(target)?;
    let now = utc_now_iso_z();
    let entry_id = new_entry_id(task_id);
    let mut entry = json!({
        "id": entry_id,
        "provider": provider,
        "task_id": task_id,
        "label": label,
        "source": "launch",
        "registered_at": now,
        "updated_at": now,
        "prompt_hash": prompt_hash,
        "status": "pending",
        "artifact_kind": "diff",
    });
    if let Some(r) = repo {
        entry["repo"] = json!(r);
    }
    if let Some(u) = session_url {
        entry["session_url"] = json!(u);
    }
    if let Some(rid) = provider_run_id {
        entry["provider_run_id"] = json!(rid);
    }
    if let Some(holder) = lease_holder {
        entry["lease_holder"] = json!(holder);
    }
    if provider == "devin-cloud" {
        entry["session_id"] = json!(task_id);
    }
    if let Some(arr) = reg.get_mut("entries").and_then(JsonValue::as_array_mut) {
        arr.push(entry);
    }
    save_registry(target, &reg)?;
    Ok(entry_id)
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
        let _lock = match acquire_registry_lock(&target) {
            Ok(l) => l,
            Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
        };
        reg = match load_registry(&target) {
            Ok(r) => r,
            Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
        };
        if let Some(obj) = reg.as_object_mut() {
            obj.insert("stale_ready_hours".into(), json!(hours));
        }
        if let Err(err) = save_registry(&target, &reg) {
            return CommandOutcome::err(2, format!("error: {err}"));
        }
    }
    let entries = reg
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
    for entry in &entries {
        let cls = classify_task(entry);
        if let Some(c) = counts.get(cls).and_then(JsonValue::as_u64) {
            counts[cls] = json!(c + 1);
        }
        let mut row = entry.clone();
        if let Some(obj) = row.as_object_mut() {
            obj.remove("lease_holder");
            obj.insert("classification".into(), json!(cls));
        }
        rows.push(row);
    }
    let payload = json!({
        "schema": STATUS_SCHEMA,
        "target": target.display().to_string(),
        "stale_ready_hours": reg.get("stale_ready_hours").and_then(JsonValue::as_i64).unwrap_or(DEFAULT_STALE_READY_HOURS),
        "entry_count": rows.len(),
        "counts": counts,
        "entries": rows,
        "generated_at": utc_now_iso_z(),
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![format!("run cloud status: {} entry/entries", rows.len())];
    for row in &rows {
        let id = row
            .get("task_id")
            .or_else(|| row.get("id"))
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

#[allow(clippy::too_many_arguments)]
fn validate_provider_identity(
    provider: CloudProvider,
    task_id: Option<&str>,
    session_id: Option<&str>,
    repo: Option<&str>,
    commit: Option<&str>,
    pr: Option<&str>,
    routine_id: Option<&str>,
    issue: Option<&str>,
    session_url: Option<&str>,
    observed_status: Option<&str>,
) -> Result<(), String> {
    if observed_status.is_some() && routine_id.is_none() {
        return Err("--observed-status requires --routine-id".into());
    }
    match provider {
        CloudProvider::DevinCloud => {
            if commit.is_some()
                || pr.is_some()
                || routine_id.is_some()
                || issue.is_some()
                || session_url.is_some()
                || observed_status.is_some()
            {
                return Err(
                    "Devin registration accepts --task-id, --session-id, --repo, and --branch only"
                        .into(),
                );
            }
            if task_id.is_none() && session_id.is_none() {
                return Err("devin-cloud requires --task-id or --session-id".into());
            }
            if let (Some(tid), Some(sid)) = (task_id, session_id) {
                let c_tid = canonical_devin_session_id(Some(tid), None, None);
                let c_sid = canonical_devin_session_id(None, Some(sid), None);
                if c_tid != c_sid {
                    return Err(
                        "--task-id and --session-id refer to different Devin sessions".into(),
                    );
                }
            }
        }
        CloudProvider::ClaudeCloud => {
            let has_explicit_ref = repo.is_some()
                || commit.is_some()
                || pr.is_some()
                || routine_id.is_some()
                || issue.is_some()
                || session_url.is_some()
                || observed_status.is_some();
            if has_explicit_ref && repo.is_none() {
                return Err(
                    "Explicit Claude references require --provider claude-cloud and --repo".into(),
                );
            }
            if routine_id.is_some() && session_id.is_none() && task_id.is_none() {
                return Err(
                    "claude-cloud with --routine-id requires --session-id or --task-id".into(),
                );
            }
        }
        CloudProvider::CursorCloud => {
            if repo.is_some()
                || commit.is_some()
                || pr.is_some()
                || routine_id.is_some()
                || issue.is_some()
                || session_url.is_some()
                || observed_status.is_some()
            {
                return Err(
                    "Explicit Claude references require --provider claude-cloud and --repo".into(),
                );
            }
        }
    }
    Ok(())
}

fn canonical_devin_session_id(
    task_id: Option<&str>,
    session_id: Option<&str>,
    session_url: Option<&str>,
) -> Option<String> {
    let from_url = session_url.and_then(|u| {
        u.trim()
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
    });
    let raw = task_id.or(session_id).or(from_url)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let id = trimmed.strip_prefix("devin-").unwrap_or(trimmed);
    Some(id.to_ascii_lowercase())
}

fn entry_devin_canonical_id(row: &JsonValue) -> Option<String> {
    canonical_devin_session_id(
        row.get("task_id").and_then(JsonValue::as_str),
        row.get("session_id").and_then(JsonValue::as_str),
        row.get("session_url").and_then(JsonValue::as_str),
    )
}

fn build_provider_lifecycle(observed_status: Option<&str>, now: &str) -> JsonValue {
    match observed_status {
        Some(st) => json!({
            "state": st,
            "observed_status": st,
            "source": "conductor-reported",
            "observed_at": now,
            "last_confirmed_at": now,
        }),
        None => JsonValue::Null,
    }
}

fn upsert_claude_or_push(entries: &mut Vec<JsonValue>, entry: JsonValue) -> JsonValue {
    if entry.get("provider").and_then(JsonValue::as_str) == Some("claude-cloud") {
        if let Some(eid) = entry.get("id").and_then(JsonValue::as_str) {
            if let Some(existing) = entries
                .iter_mut()
                .find(|row| row.get("id").and_then(JsonValue::as_str) == Some(eid))
            {
                if let (Some(dst), Some(src)) = (existing.as_object_mut(), entry.as_object()) {
                    for key in [
                        "branch",
                        "commit",
                        "pr_url",
                        "routine_id",
                        "issue",
                        "session_url",
                        "provider_lifecycle",
                    ] {
                        if let Some(val) = src.get(key) {
                            if !val.is_null() {
                                dst.insert(key.to_string(), val.clone());
                            }
                        }
                    }
                }
                return existing.clone();
            }
        }
    }
    entries.push(entry.clone());
    entry
}

fn cmd_cloud_register(args: &CloudRegisterArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    if let Err(err) = validate_provider_identity(
        args.provider,
        args.task_id.as_deref(),
        args.session_id.as_deref(),
        args.repo.as_deref(),
        args.commit.as_deref(),
        args.pr.as_deref(),
        args.routine_id.as_deref(),
        args.issue.as_deref(),
        args.session_url.as_deref(),
        args.observed_status.as_deref(),
    ) {
        return CommandOutcome::err(2, format!("error: {err}"));
    }
    let _lock = match acquire_registry_lock(&target) {
        Ok(l) => l,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let mut reg = match load_registry(&target) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let now = utc_now_iso_z();
    let task_id = args
        .task_id
        .clone()
        .or_else(|| args.session_id.clone())
        .unwrap_or_else(|| {
            format!(
                "task-{}",
                now.get(..19).unwrap_or(&now).replace(['-', ':'], "")
            )
        });

    if matches!(args.provider, CloudProvider::DevinCloud) {
        let target_canon = canonical_devin_session_id(
            Some(task_id.as_str()),
            args.session_id.as_deref(),
            args.session_url.as_deref(),
        );
        if let Some(existing) = reg
            .get("entries")
            .and_then(JsonValue::as_array)
            .and_then(|arr| {
                arr.iter().find(|row| {
                    row.get("provider").and_then(JsonValue::as_str) == Some("devin-cloud")
                        && target_canon.is_some()
                        && entry_devin_canonical_id(row) == target_canon
                })
            })
            .cloned()
        {
            let out = json!({
                "target": target.display().to_string(),
                "registry_path": registry_path(&target).display().to_string(),
                "entry": existing,
                "idempotent": true,
            });
            if args.json {
                return CommandOutcome::ok(json_pretty(&out));
            }
            return CommandOutcome::ok(format!(
                "registered cloud task (existing): {task_id} ({})",
                args.provider.as_str()
            ));
        }
    }

    let entry_id = if matches!(args.provider, CloudProvider::ClaudeCloud) {
        if let Some(ref sid) = args.session_id {
            let digest = sha256_hex(format!("claude-cloud\0{sid}").as_bytes());
            format!("cloud-{}", &digest[..24])
        } else {
            new_entry_id(&task_id)
        }
    } else {
        new_entry_id(&task_id)
    };

    let mut entry = json!({
        "id": entry_id,
        "provider": args.provider.as_str(),
        "task_id": task_id,
        "label": args.label.trim(),
        "prompt_hash": args.prompt_hash,
        "session_id": args.session_id,
        "expected_artifact": { "kind": args.artifact_kind.as_str() },
        "branch": args.branch,
        "repo": args.repo,
        "commit": args.commit,
        "pr_url": args.pr,
        "routine_id": args.routine_id,
        "issue": args.issue,
        "session_url": args.session_url,
        "dispatched_at": now,
        "adopted_at": JsonValue::Null,
        "source": "register",
    });
    if args.observed_status.is_some() {
        entry["provider_lifecycle"] =
            build_provider_lifecycle(args.observed_status.as_deref(), &now);
    }
    let stored_entry =
        if let Some(entries) = reg.get_mut("entries").and_then(JsonValue::as_array_mut) {
            upsert_claude_or_push(entries, entry)
        } else {
            entry
        };
    let path = match save_registry(&target, &reg) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let out = json!({
        "target": target.display().to_string(),
        "registry_path": path.display().to_string(),
        "entry": stored_entry,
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
    if let Err(err) = validate_provider_identity(
        args.provider,
        args.task_id.as_deref(),
        args.session_id.as_deref(),
        args.repo.as_deref(),
        args.commit.as_deref(),
        args.pr.as_deref(),
        args.routine_id.as_deref(),
        args.issue.as_deref(),
        args.session_url.as_deref(),
        args.observed_status.as_deref(),
    ) {
        return CommandOutcome::err(2, format!("error: {err}"));
    }
    if args.task_id.is_none() && args.branch.is_none() && args.session_id.is_none() {
        return CommandOutcome::err(
            2,
            "error: adopt requires at least one of --task-id, --branch, or --session-id",
        );
    }
    let _lock = match acquire_registry_lock(&target) {
        Ok(l) => l,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let mut reg = match load_registry(&target) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let now = utc_now_iso_z();
    let task_id = args
        .task_id
        .clone()
        .or_else(|| args.session_id.clone())
        .unwrap_or_else(|| {
            format!(
                "adopt-{}",
                now.get(..19).unwrap_or(&now).replace(['-', ':'], "")
            )
        });

    if matches!(args.provider, CloudProvider::DevinCloud) {
        let target_canon = canonical_devin_session_id(
            Some(task_id.as_str()),
            args.session_id.as_deref(),
            args.session_url.as_deref(),
        );
        if let Some(existing) = reg
            .get("entries")
            .and_then(JsonValue::as_array)
            .and_then(|arr| {
                arr.iter().find(|row| {
                    row.get("provider").and_then(JsonValue::as_str) == Some("devin-cloud")
                        && target_canon.is_some()
                        && entry_devin_canonical_id(row) == target_canon
                })
            })
            .cloned()
        {
            let out = json!({
                "target": target.display().to_string(),
                "registry_path": registry_path(&target).display().to_string(),
                "entry": existing,
                "idempotent": true,
            });
            if args.json {
                return CommandOutcome::ok(json_pretty(&out));
            }
            return CommandOutcome::ok(format!(
                "adopted cloud task (existing): {task_id} ({})",
                args.provider.as_str()
            ));
        }
    }

    let label = args
        .label
        .clone()
        .or_else(|| args.branch.clone())
        .unwrap_or_else(|| task_id.clone());
    let entry_id = if matches!(args.provider, CloudProvider::ClaudeCloud) {
        if let Some(ref sid) = args.session_id {
            let digest = sha256_hex(format!("claude-cloud\0{sid}").as_bytes());
            format!("cloud-{}", &digest[..24])
        } else {
            new_entry_id(&task_id)
        }
    } else {
        new_entry_id(&task_id)
    };
    let mut entry = json!({
        "id": entry_id,
        "provider": args.provider.as_str(),
        "task_id": task_id,
        "label": label.trim(),
        "prompt_hash": args.prompt_hash,
        "session_id": args.session_id,
        "expected_artifact": { "kind": "diff" },
        "branch": args.branch,
        "repo": args.repo,
        "commit": args.commit,
        "pr_url": args.pr,
        "routine_id": args.routine_id,
        "issue": args.issue,
        "session_url": args.session_url,
        "dispatched_at": now,
        "adopted_at": now,
        "source": "adopt-manual",
    });
    if args.observed_status.is_some() {
        entry["provider_lifecycle"] =
            build_provider_lifecycle(args.observed_status.as_deref(), &now);
    }
    let stored_entry =
        if let Some(entries) = reg.get_mut("entries").and_then(JsonValue::as_array_mut) {
            upsert_claude_or_push(entries, entry)
        } else {
            entry
        };
    let path = match save_registry(&target, &reg) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let out = json!({
        "target": target.display().to_string(),
        "registry_path": path.display().to_string(),
        "entry": stored_entry,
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
    let entries = reg
        .get("entries")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let recoverable: Vec<JsonValue> = entries
        .iter()
        .filter(|t| matches!(classify_task(t), "ready-to-land" | "stale"))
        .map(|t| {
            let mut row = t.clone();
            if let Some(obj) = row.as_object_mut() {
                obj.remove("lease_holder");
            }
            row
        })
        .collect();
    let deletable: Vec<JsonValue> = entries
        .iter()
        .filter(|t| classify_task(t) == "orphaned")
        .map(|t| {
            let mut row = t.clone();
            if let Some(obj) = row.as_object_mut() {
                obj.remove("lease_holder");
            }
            row
        })
        .collect();
    let now = utc_now_iso_z();
    let stamp = now
        .get(..19)
        .unwrap_or(&now)
        .replace(['-', ':'], "")
        .replace('T', "-");
    let suffix = &sha256_hex(format!("sweep\0{now}\0{}", entries.len()).as_bytes())[..6];
    let sweep_id = format!("{stamp}-cloud-sweep-{suffix}");
    let receipt_dir = cloud_root(&target).join("sweeps").join(&sweep_id);
    if let Err(err) = std::fs::create_dir_all(&receipt_dir) {
        return CommandOutcome::err(
            2,
            format!("error: failed to create {}: {err}", receipt_dir.display()),
        );
    }
    let receipt_path = receipt_dir.join("sweep.json");
    let payload = json!({
        "schema": SWEEP_SCHEMA,
        "sweep_id": sweep_id,
        "target": target.display().to_string(),
        "observed_at": now,
        "deleted": false,
        "recoverable": recoverable,
        "deletable": deletable,
        "note": "Nothing was deleted. Review deletable branches, then remove them manually or via an authorized step.",
        "receipt_path": receipt_path.display().to_string(),
    });
    if let Err(err) = std::fs::write(&receipt_path, format!("{}\n", json_pretty(&payload))) {
        return CommandOutcome::err(
            2,
            format!("error: failed to write {}: {err}", receipt_path.display()),
        );
    }
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    CommandOutcome::ok(format!(
        "run cloud sweep (report only): {} recoverable, {} deletable (receipt: {})",
        payload["recoverable"].as_array().map_or(0, Vec::len),
        payload["deletable"].as_array().map_or(0, Vec::len),
        receipt_path.display()
    ))
}

fn cmd_cloud_compact(args: &CloudCompactArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    let keep = args.keep_terminal.unwrap_or(DEFAULT_TERMINAL_KEEP);
    let max_age_hours = args.max_age_hours.unwrap_or(DEFAULT_TERMINAL_MAX_AGE_HOURS);
    if max_age_hours < 1 {
        return CommandOutcome::err(2, "error: --max-age-hours must be >= 1");
    }
    let _lock = match acquire_registry_lock(&target) {
        Ok(l) => l,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let mut reg = match load_registry(&target) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let now = utc_now_iso_z();
    let now_epoch = parse_iso_utc_epoch_secs(&now).unwrap_or(0);
    let entries = reg
        .get("entries")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let before = entries.len();
    let mut preserved: Vec<JsonValue> = Vec::new();
    let mut eligible: Vec<(i64, String, JsonValue)> = Vec::new();
    for entry in entries {
        if matches!(classify_task(&entry), "landed") {
            let ts = entry
                .get("dispatched_at")
                .or_else(|| entry.get("registered_at"))
                .and_then(JsonValue::as_str)
                .and_then(parse_iso_utc_epoch_secs);
            if let Some(epoch) = ts {
                let id = entry
                    .get("id")
                    .or_else(|| entry.get("task_id"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                eligible.push((epoch, id, entry));
            } else {
                preserved.push(entry);
            }
        } else {
            preserved.push(entry);
        }
    }
    eligible.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let max_age_secs = max_age_hours.saturating_mul(3600);
    let mut kept_terminal: Vec<JsonValue> = Vec::new();
    let mut dropped_ids: Vec<JsonValue> = Vec::new();
    for (epoch, _id, entry) in eligible {
        let over_age = now_epoch.saturating_sub(epoch) >= max_age_secs;
        let over_count = kept_terminal.len() >= keep;
        if over_age || over_count {
            dropped_ids.push(
                entry
                    .get("id")
                    .or_else(|| entry.get("task_id"))
                    .cloned()
                    .unwrap_or(JsonValue::Null),
            );
        } else {
            kept_terminal.push(entry);
        }
    }
    let dropped = dropped_ids.len();
    preserved.extend(kept_terminal);
    let after = preserved.len();
    let policy = json!({
        "keep_terminal": keep,
        "max_age_hours": max_age_hours,
        "compacted_at": now,
    });
    if let Some(obj) = reg.as_object_mut() {
        obj.insert("entries".into(), JsonValue::Array(preserved));
        obj.insert("retention".into(), policy.clone());
    }
    let path = match save_registry(&target, &reg) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let stamp = now
        .get(..19)
        .unwrap_or(&now)
        .replace(['-', ':'], "")
        .replace('T', "-");
    let suffix = &sha256_hex(format!("compact\0{now}\0{after}").as_bytes())[..6];
    let maintenance_id = format!("{stamp}-cloud-compact-{suffix}");
    let maint_dir = cloud_root(&target)
        .join("maintenance")
        .join(&maintenance_id);
    if let Err(err) = std::fs::create_dir_all(&maint_dir) {
        return CommandOutcome::err(
            2,
            format!("error: failed to create {}: {err}", maint_dir.display()),
        );
    }
    let report_path = maint_dir.join("compact.json");
    let payload = json!({
        "schema": MAINTENANCE_SCHEMA,
        "maintenance_id": maintenance_id,
        "action": "compact",
        "target": target.display().to_string(),
        "registry_path": path.display().to_string(),
        "report_path": report_path.display().to_string(),
        "observed_at": now,
        "policy": policy,
        "before": before,
        "after": after,
        "kept": after,
        "dropped": dropped,
        "dropped_ids": dropped_ids,
    });
    if let Err(err) = std::fs::write(&report_path, format!("{}\n", json_pretty(&payload))) {
        return CommandOutcome::err(
            2,
            format!("error: failed to write {}: {err}", report_path.display()),
        );
    }
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    CommandOutcome::ok(format!(
        "run cloud compact: before={before} after={after} dropped={dropped}"
    ))
}
