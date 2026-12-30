//! `brigade operator` CLI subcommand group.
//!
//! Ports the operator guide, status, doctor, verify-harness, checkup, adopt
//! (`plan`, `capture`), surfaces (`capture`, `list`, `doctor`, `review`,
//! `reviews`), and migration (`status`, `doctor`) commands from
//! `src/brigade/cli/operator.py` and `src/brigade/operator_cmd/`.
//!
//! Native `sync-tools`, `sync-mcp`, and `quickstart --tool-pack/--skill-pack`
//! are ported in the `operator` submodules. Explicit residuals that still
//! require Python-only subsystems (`adopt import-issues`,
//! `surfaces import-issues`, `migration import-issues`, `migration consolidate`)
//! preserve their exact clap flags/help and return
//! `CommandOutcome::not_ported(...)` (exit 3).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use brigade_memory::fsio::resolve;
use brigade_memory::handoff::inspect as handoff_inspect;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::doctor::{DoctorArgs, DoctorHarness, dispatch as doctor_dispatch};
use crate::commands::init::{DepthChoice, KNOWN_HARNESSES, writer_inbox};
use crate::commands::operator_surfaces::{
    local_operator_config_paths, run_adopt_capture, run_adopt_import_issues, run_adopt_plan,
    run_migration_consolidate, run_migration_doctor, run_migration_import_issues,
    run_migration_status, run_surfaces_capture, run_surfaces_doctor, run_surfaces_import_issues,
    run_surfaces_list, run_surfaces_review, run_surfaces_reviews,
};
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

mod packs;
mod sync_mcp;
mod sync_tools;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OperatorProfile {
    #[value(name = "local-operator")]
    LocalOperator,
    #[value(name = "internal-dogfood")]
    InternalDogfood,
}

impl OperatorProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalOperator => "local-operator",
            Self::InternalDogfood => "internal-dogfood",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SurfaceReviewStatus {
    #[value(name = "brigade-runbook-candidate")]
    BrigadeRunbookCandidate,
    #[value(name = "external-ok")]
    ExternalOk,
    #[value(name = "needs-owner")]
    NeedsOwner,
    #[value(name = "retire-candidate")]
    RetireCandidate,
}

impl SurfaceReviewStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BrigadeRunbookCandidate => "brigade-runbook-candidate",
            Self::ExternalOk => "external-ok",
            Self::NeedsOwner => "needs-owner",
            Self::RetireCandidate => "retire-candidate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CheckupPreset {
    #[value(name = "evidence-loop")]
    EvidenceLoop,
}

impl CheckupPreset {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EvidenceLoop => "evidence-loop",
        }
    }
}

#[derive(Debug, Args)]
#[command(
    about = "Read-only operator guides, adoption/migration checks, and explicit sync/quickstart commands."
)]
pub struct OperatorArgs {
    #[command(subcommand)]
    pub command: OperatorCommand,
}

#[derive(Debug, Subcommand)]
pub enum OperatorCommand {
    /// Print the Brigade operator workflow guide for one profile.
    Guide(OperatorGuideArgs),
    /// Show the current Brigade operator posture for a workspace.
    Status(OperatorProfileTargetArgs),
    /// Run a read-only Brigade operator readiness check for a workspace.
    Doctor(OperatorProfileTargetArgs),
    /// Run a read-only verification of one harness's Brigade wiring.
    #[command(name = "verify-harness")]
    VerifyHarness(OperatorVerifyHarnessArgs),
    /// Run a single read-only operator checkup across workspace health surfaces.
    Checkup(OperatorCheckupArgs),
    /// Inspect an existing workspace before adopting Brigade as its operator control plane.
    Adopt(OperatorAdoptArgs),
    /// Capture and list redacted external scheduler/process surfaces without raw details.
    Surfaces(OperatorSurfacesArgs),
    /// Summarize remaining operator migration gaps across adoption, surfaces, reviews, and work.
    Migration(OperatorMigrationArgs),
    /// Explicitly install or upgrade missing local tools defined in .brigade/tools.toml.
    #[command(name = "sync-tools")]
    SyncTools(OperatorSyncToolsArgs),
    /// Reconcile Brigade-managed MCP servers into Claude Code, Codex, and Cursor configs.
    #[command(name = "sync-mcp")]
    SyncMcp(OperatorSyncMcpArgs),
    /// One-command operator bootstrap: init workspace, wire skills/tools, and capture initial evidence.
    Quickstart(OperatorQuickstartArgs),
    /// Unported `operator` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct OperatorGuideArgs {
    /// Operator profile to describe.
    #[arg(long, value_enum, default_value_t = OperatorProfile::InternalDogfood)]
    pub profile: OperatorProfile,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorProfileTargetArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Operator profile to inspect.
    #[arg(long, value_enum, default_value_t = OperatorProfile::InternalDogfood)]
    pub profile: OperatorProfile,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorVerifyHarnessArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Harness id to verify.
    #[arg(long, value_parser = KNOWN_HARNESSES)]
    pub harness: String,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorCheckupArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Operator profile to pass to `operator doctor`.
    #[arg(long, value_enum, default_value_t = OperatorProfile::InternalDogfood)]
    pub profile: OperatorProfile,
    /// Limit checkup to one or more named surfaces. Repeat to combine.
    #[arg(long = "surface")]
    pub surfaces: Vec<String>,
    /// Named checkup surface preset (cannot be combined with --surface).
    #[arg(long, value_enum)]
    pub preset: Option<CheckupPreset>,
    /// List available checkup surfaces and presets, then exit 0.
    #[arg(long = "list-surfaces")]
    pub list_surfaces: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorAdoptArgs {
    #[command(subcommand)]
    pub command: OperatorAdoptCommand,
}

#[derive(Debug, Subcommand)]
pub enum OperatorAdoptCommand {
    /// Inspect an existing workspace and external surfaces without changing files.
    Plan(OperatorTargetJsonArgs),
    /// Save a redacted local adoption capture under .brigade/operator/adoption/.
    Capture(OperatorTargetJsonArgs),
    /// Import deduplicated adoption issues into the local work inbox.
    #[command(name = "import-issues")]
    ImportIssues(OperatorImportIssuesArgs),
    /// Unported `operator adopt` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct OperatorSurfacesArgs {
    #[command(subcommand)]
    pub command: OperatorSurfacesCommand,
}

#[derive(Debug, Subcommand)]
pub enum OperatorSurfacesCommand {
    /// Capture redacted external scheduler/process surface records under .brigade/operator/surfaces/.
    Capture(OperatorTargetJsonArgs),
    /// List records from the latest local redacted surface capture.
    List(OperatorTargetJsonArgs),
    /// Verify redacted surface capture freshness, privacy flags, and count drift.
    Doctor(OperatorSurfaceFilterArgs),
    /// Record an operator ownership/migration decision for captured redacted surface records.
    Review(OperatorSurfacesReviewArgs),
    /// Summarize recorded redacted surface reviews against the latest surface capture.
    Reviews(OperatorSurfaceFilterArgs),
    /// Import deduplicated redacted external surface review items into the local work inbox.
    #[command(name = "import-issues")]
    ImportIssues(OperatorImportIssuesArgs),
    /// Unported `operator surfaces` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct OperatorMigrationArgs {
    #[command(subcommand)]
    pub command: OperatorMigrationCommand,
}

#[derive(Debug, Subcommand)]
pub enum OperatorMigrationCommand {
    /// Show the current redacted operator migration progress and remaining gaps.
    Status(OperatorTargetJsonArgs),
    /// Fail when blocking operator migration setup steps are still missing.
    Doctor(OperatorTargetJsonArgs),
    /// Import deduplicated operator migration gap items into the local work inbox.
    #[command(name = "import-issues")]
    ImportIssues(OperatorImportIssuesArgs),
    /// Dismiss redundant pending surface imports in favor of compact per-surface migration rollups.
    Consolidate(OperatorMigrationConsolidateArgs),
    /// Unported `operator migration` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct OperatorTargetJsonArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorSurfaceFilterArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Filter to one surface name, such as shell_crontab, openclaw_cron, or pm2.
    #[arg(long)]
    pub surface: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorSurfacesReviewArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Surface id from the latest capture (for example openclaw_cron, shell_crontab, or pm2).
    #[arg(long)]
    pub surface: String,
    /// Ownership/migration classification for the selected redacted records.
    #[arg(long, value_enum)]
    pub status: SurfaceReviewStatus,
    /// Apply this review classification to all captured records in --surface.
    #[arg(long)]
    pub all: bool,
    /// Specific redacted record_label to classify. Repeat to select multiple records.
    #[arg(long = "record")]
    pub records: Vec<String>,
    /// Short redacted review reason without paths or secrets.
    #[arg(long, default_value = "operator-review")]
    pub reason: String,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorImportIssuesArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Preview issues without modifying .brigade/work/imports.json.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorMigrationConsolidateArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Limit consolidation to one surface name.
    #[arg(long)]
    pub surface: Option<String>,
    /// Limit consolidation to one surface review status.
    #[arg(long = "review-status", value_enum)]
    pub review_status: Option<SurfaceReviewStatus>,
    /// Short dismissal reason for superseded per-record pending imports.
    #[arg(long, default_value = "superseded-by-migration-rollup")]
    pub reason: String,
    /// Preview consolidation without mutating .brigade/work/imports.json.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorSyncToolsArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Preview install commands without executing them.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Re-run installers even for tools already on PATH.
    #[arg(long)]
    pub force: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorSyncMcpArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Apply planned changes (default is dry-run).
    #[arg(long)]
    pub write: bool,
    /// Overwrite mismatched Brigade-managed entries.
    #[arg(long)]
    pub force: bool,
    /// Remove previously Brigade-managed entries that are no longer in the manifest.
    #[arg(long)]
    pub prune: bool,
    /// Mark pre-existing unmanaged entries with matching name as Brigade-managed.
    #[arg(long)]
    pub adopt: bool,
    /// Also manage ~/.claude.json user-scope MCP config.
    #[arg(long = "user-scope")]
    pub user_scope: bool,
    /// Allow syncing global/user-scope stdio MCP servers.
    #[arg(long = "allow-global-stdio")]
    pub allow_global_stdio: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct OperatorQuickstartArgs {
    /// Target workspace directory.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Install depth: 'repo' or 'workspace'.
    #[arg(long, value_enum, default_value_t = DepthChoice::Repo)]
    pub depth: DepthChoice,
    /// Comma-separated harness ids, or 'none'.
    #[arg(long, default_value = "codex")]
    pub harnesses: String,
    /// Override canonical memory owner.
    #[arg(long)]
    pub owner: Option<String>,
    /// Optional curated tool pack to initialize.
    #[arg(long = "tool-pack")]
    pub tool_pack: Option<PathBuf>,
    /// Optional curated skill pack to wire.
    #[arg(long = "skill-pack")]
    pub skill_pack: Option<PathBuf>,
    /// Preview actions without writing files.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Overwrite existing template files.
    #[arg(long)]
    pub force: bool,
    /// Repo depth: install the full kit.
    #[arg(long)]
    pub full: bool,
    /// Skip care schedule setup during init.
    #[arg(long = "no-care")]
    pub no_care: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &OperatorArgs) -> CommandOutcome {
    match &args.command {
        OperatorCommand::Guide(g) => run_guide(g.profile, g.json),
        OperatorCommand::Status(s) => run_status(&s.target, s.profile, s.json),
        OperatorCommand::Doctor(d) => run_doctor(&d.target, d.profile, d.json),
        OperatorCommand::VerifyHarness(v) => run_verify_harness(&v.target, &v.harness, v.json),
        OperatorCommand::Checkup(c) => run_checkup(c),
        OperatorCommand::Adopt(a) => match &a.command {
            OperatorAdoptCommand::Plan(p) => run_adopt_plan(&p.target, p.json),
            OperatorAdoptCommand::Capture(c) => run_adopt_capture(&c.target, c.json),
            OperatorAdoptCommand::ImportIssues(i) => {
                run_adopt_import_issues(&i.target, i.dry_run, i.json)
            }
            OperatorAdoptCommand::Unported(rest) => not_ported_subcommand("operator adopt", rest),
        },
        OperatorCommand::Surfaces(s) => match &s.command {
            OperatorSurfacesCommand::Capture(c) => run_surfaces_capture(&c.target, c.json),
            OperatorSurfacesCommand::List(l) => run_surfaces_list(&l.target, l.json),
            OperatorSurfacesCommand::Doctor(d) => {
                run_surfaces_doctor(&d.target, d.surface.as_deref(), d.json)
            }
            OperatorSurfacesCommand::Review(r) => run_surfaces_review(
                &r.target,
                &r.surface,
                r.status.as_str(),
                r.all,
                &r.records,
                &r.reason,
                r.json,
            ),
            OperatorSurfacesCommand::Reviews(r) => {
                run_surfaces_reviews(&r.target, r.surface.as_deref(), r.json)
            }
            OperatorSurfacesCommand::ImportIssues(i) => {
                run_surfaces_import_issues(&i.target, i.dry_run, i.json)
            }
            OperatorSurfacesCommand::Unported(rest) => {
                not_ported_subcommand("operator surfaces", rest)
            }
        },
        OperatorCommand::Migration(m) => match &m.command {
            OperatorMigrationCommand::Status(s) => run_migration_status(&s.target, s.json),
            OperatorMigrationCommand::Doctor(d) => run_migration_doctor(&d.target, d.json),
            OperatorMigrationCommand::ImportIssues(i) => {
                run_migration_import_issues(&i.target, i.dry_run, i.json)
            }
            OperatorMigrationCommand::Consolidate(c) => run_migration_consolidate(
                &c.target,
                c.surface.as_deref(),
                c.review_status.map(SurfaceReviewStatus::as_str),
                &c.reason,
                c.dry_run,
                c.json,
            ),
            OperatorMigrationCommand::Unported(rest) => {
                not_ported_subcommand("operator migration", rest)
            }
        },
        OperatorCommand::SyncTools(s) => {
            sync_tools::run_sync_tools(&s.target, s.dry_run, s.force, s.json)
        }
        OperatorCommand::SyncMcp(s) => sync_mcp::run_sync_mcp(s),
        OperatorCommand::Quickstart(q) => run_quickstart(q),
        OperatorCommand::Unported(rest) => not_ported_subcommand("operator", rest),
    }
}

fn resolve_target(raw: &Path) -> PathBuf {
    resolve(&expand_user(raw))
}

fn check_git_ignored(target: &Path, path: &Path) -> &'static str {
    let rel = path.strip_prefix(target).unwrap_or(path);
    match Command::new("git")
        .arg("-C")
        .arg(target)
        .arg("check-ignore")
        .arg("-q")
        .arg(rel)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(st) if st.code() == Some(0) => "yes",
        Ok(st) if st.code() == Some(1) => "no",
        _ => "unknown",
    }
}

fn guide_payload(profile: OperatorProfile) -> Value {
    let profile_str = profile.as_str();
    json!({
        "profile": profile_str,
        "purpose": "Use Brigade as an explicit repo-local operator loop before substantial work.",
        "startup_commands": [
            format!("brigade operator status --profile {profile_str} --target ."),
            "brigade work brief --target .",
        ],
        "onboarding_command": "brigade operator quickstart --target .",
        "tool_sync_command": "brigade operator sync-tools --target .",
        "handoff_expectations": [
            "Write a Memory Handoff only when the work produced durable knowledge, such as a root cause, a decision with its reason, or a new operational fact. Otherwise end with `Nothing durable: <reason>`.",
            "Include concrete commands, what changed, what remains manual, and any local-only setup assumption.",
            "Do not copy raw .brigade evidence into committed docs.",
        ],
        "boundaries": [
            "Brigade does not run automatically.",
            "Brigade does not start daemons. Templates may include an inactive hooks/pre-push file, but Brigade never activates hooks (git config core.hooksPath stays your call).",
            "Brigade does not send notifications unless a separate hook is explicitly configured.",
            "Brigade does not ingest handoffs into canonical memory from operator quickstart/status.",
            "Brigade does not publish, push, tag, or mutate remotes.",
        ],
    })
}

fn run_guide(profile: OperatorProfile, json_output: bool) -> CommandOutcome {
    let payload = guide_payload(profile);
    if json_output {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![
        "operator guide".to_string(),
        format!("profile: {}", profile.as_str()),
        payload
            .get("purpose")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "startup:".to_string(),
    ];
    if let Some(cmds) = payload.get("startup_commands").and_then(Value::as_array) {
        for cmd in cmds {
            if let Some(s) = cmd.as_str() {
                lines.push(format!("- {s}"));
            }
        }
    }
    lines.push(format!(
        "onboard: {}",
        payload
            .get("onboarding_command")
            .and_then(Value::as_str)
            .unwrap_or("")
    ));
    lines.push(format!(
        "sync_tools: {}",
        payload
            .get("tool_sync_command")
            .and_then(Value::as_str)
            .unwrap_or("")
    ));
    lines.push("handoffs:".to_string());
    if let Some(items) = payload
        .get("handoff_expectations")
        .and_then(Value::as_array)
    {
        for item in items {
            if let Some(s) = item.as_str() {
                lines.push(format!("- {s}"));
            }
        }
    }
    lines.push("boundaries:".to_string());
    if let Some(items) = payload.get("boundaries").and_then(Value::as_array) {
        for item in items {
            if let Some(s) = item.as_str() {
                lines.push(format!("- {s}"));
            }
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn git_config_get(target: &Path, key: &str, local_only: bool) -> Option<String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(target).arg("config");
    if local_only {
        cmd.arg("--local");
    }
    cmd.arg("--get")
        .arg(key)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn hook_runs_content_guard(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    text.contains("content-guard")
        || text.contains("content_guard")
        || text.contains("brigade scrub")
}

fn resolve_git_dir(target: &Path) -> Option<PathBuf> {
    let out = Command::new("git")
        .arg("-C")
        .arg(target)
        .args(["rev-parse", "--git-dir"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }
    let path = PathBuf::from(raw);
    Some(if path.is_absolute() {
        path
    } else {
        target.join(path)
    })
}

fn content_guard_hook_status(target: &Path) -> Value {
    let hooks_path = git_config_get(target, "core.hooksPath", false);
    let local_hooks_path = git_config_get(target, "core.hooksPath", true);
    let repo_hook = target.join("hooks/pre-push");
    let configured_hook_path = hooks_path.as_deref().map(|p| {
        let candidate = expand_user(Path::new(p));
        if candidate.is_absolute() {
            candidate.join("pre-push")
        } else {
            target.join(candidate).join("pre-push")
        }
    });
    let git_hook_path = resolve_git_dir(target)
        .unwrap_or_else(|| target.join(".git"))
        .join("hooks/pre-push");
    let active_hook_path = configured_hook_path
        .as_deref()
        .unwrap_or(git_hook_path.as_path());
    let managed_enabled = hooks_path.as_deref() == Some("hooks") && is_executable_file(&repo_hook);
    let active_enabled = is_executable_file(active_hook_path);
    let mut enabled = managed_enabled || active_enabled;
    let mut mode = if enabled && managed_enabled {
        "managed-hooks-path"
    } else if enabled && hooks_path.is_some() {
        "configured-hooks-path"
    } else if enabled {
        "git-hooks"
    } else {
        "not-enabled"
    };
    let hook_inherited = hooks_path.is_some() && local_hooks_path.is_none();
    if mode == "configured-hooks-path"
        && hook_inherited
        && !hook_runs_content_guard(active_hook_path)
    {
        mode = "external-hooks-path";
        enabled = false;
    }

    let mut checks = Vec::new();
    let mut suggested_commands = Vec::new();
    if mode == "external-hooks-path" {
        checks.push(json!({
            "status": "warn",
            "name": "content_guard_hook_unrelated",
            "detail": "the active pre-push comes from a global core.hooksPath outside this repo and does not run content-guard; the repo's hook is not active",
        }));
        if repo_hook.is_file() {
            suggested_commands.push("git config core.hooksPath hooks".to_string());
        }
    } else if !enabled {
        checks.push(json!({
            "status": "warn",
            "name": "content_guard_hook_not_enabled",
            "detail": "no executable pre-push hook found in the active Git hooks path",
        }));
        if repo_hook.is_file() {
            suggested_commands.push("git config core.hooksPath hooks".to_string());
        } else {
            suggested_commands.push("brigade init --target . --depth repo".to_string());
        }
    }
    json!({
        "available": true,
        "scanner_dir": Value::Null,
        "policy": "public-repo",
        "hooks_path": hooks_path,
        "configured_pre_push_hook_exists": configured_hook_path.as_deref().is_some_and(Path::is_file),
        "git_pre_push_hook_exists": git_hook_path.is_file(),
        "pre_push_hook_enabled": enabled,
        "pre_push_hook_mode": mode,
        "checks": checks,
        "suggested_commands": suggested_commands,
    })
}

fn security_health_summary(target: &Path) -> Value {
    let evidence_dir = target.join(".brigade/security/latest");
    let json_path = evidence_dir.join("security-report.json");
    let markdown_path = evidence_dir.join("security-report.md");
    let inspected: Result<usize, &'static str> = if !evidence_dir.is_dir() {
        Err("missing")
    } else if !json_path.is_file() || !markdown_path.is_file() {
        Err("missing security report bundle files")
    } else {
        match fs::read_to_string(&json_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        {
            Some(Value::Object(map)) => {
                let findings = map.get("findings").and_then(Value::as_array);
                let suppressed_ok = map.get("suppressed_findings").is_none_or(|v| {
                    v.as_array()
                        .is_some_and(|arr| arr.iter().all(Value::is_object))
                });
                match findings {
                    Some(list) if list.iter().all(Value::is_object) && suppressed_ok => {
                        let open = list
                            .iter()
                            .filter(|item| {
                                item.get("status").and_then(Value::as_str) != Some("suppressed")
                            })
                            .count();
                        Ok(open)
                    }
                    _ => Err("security-report.json findings or suppressed_findings are invalid"),
                }
            }
            _ => Err("security-report.json is invalid"),
        }
    };

    match inspected {
        Err(detail) => {
            let top = json!({
                "status": "warn",
                "name": "security_evidence",
                "detail": detail,
            });
            json!({
                "issue_count": 1,
                "top_issue": top,
                "evidence": {
                    "path": evidence_dir.to_string_lossy(),
                    "ready": false,
                    "reason": detail,
                },
            })
        }
        Ok(open_count) if open_count > 0 => {
            let detail = format!("{open_count} unresolved security finding(s)");
            let top = json!({
                "status": "warn",
                "name": "security_findings",
                "detail": detail,
            });
            json!({
                "issue_count": open_count,
                "top_issue": top,
                "evidence": {
                    "path": evidence_dir.to_string_lossy(),
                    "ready": true,
                },
            })
        }
        Ok(_) => json!({
            "issue_count": 0,
            "top_issue": Value::Null,
            "evidence": {
                "path": evidence_dir.to_string_lossy(),
                "ready": true,
            },
        }),
    }
}

fn status_payload(target: &Path, profile: OperatorProfile) -> Value {
    let include_dogfood = profile == OperatorProfile::InternalDogfood;
    let config_rows: Vec<Value> = local_operator_config_paths(target, include_dogfood)
        .into_iter()
        .map(|(id, path)| {
            let exists = path.exists();
            let gitignored = check_git_ignored(target, &path);
            json!({
                "id": id,
                "path": path.to_string_lossy(),
                "exists": exists,
                "gitignored": gitignored,
            })
        })
        .collect();
    let missing_config_count = config_rows
        .iter()
        .filter(|row| !row.get("exists").and_then(Value::as_bool).unwrap_or(false))
        .count();
    let not_gitignored_count = config_rows
        .iter()
        .filter(|row| {
            row.get("exists").and_then(Value::as_bool).unwrap_or(false)
                && row.get("gitignored").and_then(Value::as_str) == Some("no")
        })
        .count();

    let codex_path = find_on_path("codex").map(|p| p.to_string_lossy().into_owned());
    let brigade_path = find_on_path("brigade").map(|p| p.to_string_lossy().into_owned());
    let dogfood_config_path = target.join(".brigade/dogfood.toml");
    let dogfood_ready = dogfood_config_path.is_file() && codex_path.is_some();

    let security_health = security_health_summary(target);
    let content_guard_health = content_guard_hook_status(target);

    let mut issues: Vec<Value> = Vec::new();
    if profile == OperatorProfile::InternalDogfood && !dogfood_ready {
        let detail = match (dogfood_config_path.is_file(), codex_path.is_some()) {
            (false, false) => "dogfood config and codex binary missing",
            (false, true) => ".brigade/dogfood.toml is missing for internal-dogfood profile",
            (true, false) => "codex binary not found on PATH for internal-dogfood profile",
            (true, true) => unreachable!(),
        };
        issues.push(json!({
            "status": "warn",
            "name": "dogfood_not_ready",
            "detail": detail,
        }));
    }

    let security_issue_count = security_health
        .get("issue_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let security_missing_evidence = security_health
        .pointer("/top_issue/name")
        .and_then(Value::as_str)
        == Some("security_evidence")
        && security_health
            .pointer("/top_issue/detail")
            .and_then(Value::as_str)
            == Some("missing");
    if security_issue_count > 0
        && (profile == OperatorProfile::InternalDogfood || !security_missing_evidence)
    {
        let detail = security_health
            .pointer("/top_issue/detail")
            .and_then(Value::as_str)
            .unwrap_or("security health issue");
        issues.push(json!({
            "status": "warn",
            "name": "security_health",
            "detail": detail,
        }));
    }

    let cg_configured = content_guard_health
        .get("hooks_path")
        .is_some_and(|v| !v.is_null())
        || content_guard_health
            .get("configured_pre_push_hook_exists")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || content_guard_health
            .get("git_pre_push_hook_exists")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    if let Some(cg_checks) = content_guard_health.get("checks").and_then(Value::as_array) {
        let suggested = content_guard_health
            .get("suggested_commands")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .unwrap_or("brigade operator status --profile internal-dogfood --target .");
        for check in cg_checks {
            if check.get("status").and_then(Value::as_str) == Some("ok") {
                continue;
            }
            let name = check
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("content_guard");
            if (name == "content_guard_missing" || name == "content_guard_hook_not_enabled")
                && !cg_configured
            {
                continue;
            }
            if name == "content_guard_hook_not_enabled" && profile == OperatorProfile::LocalOperator
            {
                continue;
            }
            issues.push(json!({
                "status": check.get("status").and_then(Value::as_str).unwrap_or("warn"),
                "name": name,
                "detail": check.get("detail").and_then(Value::as_str).unwrap_or("content guard needs attention"),
                "suggested_next_command": suggested,
            }));
        }
    }

    let top_issue = issues.first().cloned().unwrap_or(Value::Null);
    json!({
        "target": target.to_string_lossy(),
        "profile": profile.as_str(),
        "brigade": {
            "version": crate::VERSION,
            "path": brigade_path,
        },
        "machine": {
            "codex_path": codex_path,
            "content_guard_installed": content_guard_health.get("available").cloned().unwrap_or(json!(true)),
            "content_guard_dir": content_guard_health.get("scanner_dir").cloned().unwrap_or(Value::Null),
        },
        "repo": {
            "configs": config_rows,
            "missing_config_count": missing_config_count,
            "not_gitignored_count": not_gitignored_count,
        },
        "dogfood": {
            "ready": dogfood_ready,
            "config_path": dogfood_config_path.to_string_lossy(),
        },
        "legacy_cloud_rows": [],
        "security": {
            "issue_count": security_health.get("issue_count").cloned().unwrap_or(json!(0)),
            "top_issue": security_health.get("top_issue").cloned().unwrap_or(Value::Null),
            "evidence": security_health.get("evidence").cloned().unwrap_or(Value::Null),
        },
        "content_guard": content_guard_health,
        "issue_count": issues.len(),
        "top_issue": top_issue,
        "checks": issues,
    })
}

fn run_status(target_raw: &Path, profile: OperatorProfile, json_output: bool) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let payload = status_payload(&target, profile);
    let issue_count = payload
        .get("issue_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let exit_code = if issue_count == 0 { 0 } else { 1 };
    if json_output {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let mut lines = vec![
        format!("operator status: {}", target.display()),
        format!("profile: {}", profile.as_str()),
        format!(
            "brigade: {} ({})",
            payload
                .pointer("/brigade/version")
                .and_then(Value::as_str)
                .unwrap_or(crate::VERSION),
            payload
                .pointer("/brigade/path")
                .and_then(Value::as_str)
                .unwrap_or("missing")
        ),
        format!(
            "codex: {}",
            payload
                .pointer("/machine/codex_path")
                .and_then(Value::as_str)
                .unwrap_or("missing")
        ),
        format!(
            "dogfood: {}",
            if payload
                .pointer("/dogfood/ready")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "ready"
            } else {
                "not-ready"
            }
        ),
        format!(
            "repo_configs_missing: {}",
            payload
                .pointer("/repo/missing_config_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "repo_configs_not_gitignored: {}",
            payload
                .pointer("/repo/not_gitignored_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "security_issues: {}",
            payload
                .pointer("/security/issue_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
    ];
    if let Some(cg) = payload.get("content_guard").and_then(Value::as_object) {
        let available = cg
            .get("available")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let hook_label = cg
            .get("pre_push_hook_mode")
            .and_then(Value::as_str)
            .unwrap_or("not-enabled");
        let policy = cg
            .get("policy")
            .and_then(Value::as_str)
            .unwrap_or("public-repo");
        lines.push(format!(
            "content_guard: {} hook={hook_label} policy={policy}",
            if available { "installed" } else { "missing" }
        ));
        if let Some(cmds) = cg.get("suggested_commands").and_then(Value::as_array) {
            for cmd in cmds {
                if let Some(s) = cmd.as_str() {
                    lines.push(format!("content_guard_next: {s}"));
                }
            }
        }
    }
    if let Some(top) = payload.get("top_issue").and_then(Value::as_object) {
        lines.push(format!(
            "top_issue: {} {}",
            top.get("name").and_then(Value::as_str).unwrap_or(""),
            top.get("detail").and_then(Value::as_str).unwrap_or("")
        ));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn doctor_payload(target: &Path, profile: OperatorProfile) -> (Value, u8) {
    let status = status_payload(target, profile);
    let blockers: Vec<Value> = status
        .get("checks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let tools_dir = target.join("tools");
    let tool_count = fs::read_dir(&tools_dir)
        .ok()
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("md"))
                .count()
        })
        .unwrap_or(0);
    let tool_health = json!({
        "issue_count": 0,
        "tool_count": tool_count,
        "top_issue": Value::Null,
    });

    let ready = blockers.is_empty();
    let next_command = if !ready {
        blockers
            .first()
            .and_then(|b| b.get("suggested_next_command").and_then(Value::as_str))
            .unwrap_or("brigade operator status --profile internal-dogfood --target .")
            .to_string()
    } else {
        "brigade work brief --target .".to_string()
    };

    let payload = json!({
        "target": status.get("target").cloned().unwrap_or_else(|| json!(target.to_string_lossy())),
        "profile": profile.as_str(),
        "ready": ready,
        "blocking_issue_count": blockers.len(),
        "blockers": blockers,
        "next_command": next_command,
        "operator_status": {
            "issue_count": status.get("issue_count").cloned().unwrap_or(json!(0)),
            "dogfood_ready": status.pointer("/dogfood/ready").cloned().unwrap_or(Value::Null),
            "missing_config_count": status.pointer("/repo/missing_config_count").cloned().unwrap_or(Value::Null),
            "not_gitignored_count": status.pointer("/repo/not_gitignored_count").cloned().unwrap_or(Value::Null),
            "security_issue_count": status.pointer("/security/issue_count").cloned().unwrap_or(Value::Null),
        },
        "content_guard": status.get("content_guard").cloned().unwrap_or(Value::Null),
        "tool_health": tool_health,
        "local_only_notes": [
            ".brigade/ stores local config, receipts, scans, reports, waivers, and run artifacts.",
            "Brigade does not run automatically, start daemons, activate hooks, send notifications, publish, push, tag, or mutate remotes.",
        ],
        "tracked_vs_generated": [
            "Track reviewed cross-harness source docs under tools/.",
            "Generated harness projections and session handoff files under .claude/, .codex/, .opencode/, .antigravity/, .pi/, .cursor/, .aider/, .goose/, .continue/, .copilot/, .qwen/, .kimi/, .adal/, .openhands/, .grok/, .amp/, .crush/, .hermes/, .devin/, .openclaw/, .mcp/, and scripts/ stay local; each selected writer inbox's managed TEMPLATE.md is deliberately un-ignored so the handoff format travels with the repo.",
            "Run brigade operator sync-tools --target . after changing tracked tool sources.",
        ],
    });
    (payload, if ready { 0 } else { 1 })
}

fn run_doctor(target_raw: &Path, profile: OperatorProfile, json_output: bool) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let (payload, exit_code) = doctor_payload(&target, profile);
    if json_output {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let ready = payload
        .get("ready")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut lines = vec![
        format!("operator doctor: {}", target.display()),
        format!("profile: {}", profile.as_str()),
        format!("ready: {}", if ready { "yes" } else { "no" }),
        format!(
            "blocking_issues: {}",
            payload
                .get("blocking_issue_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "next: {}",
            payload
                .get("next_command")
                .and_then(Value::as_str)
                .unwrap_or("")
        ),
    ];
    if let Some(blockers) = payload.get("blockers").and_then(Value::as_array) {
        if !blockers.is_empty() {
            lines.push("blockers:".to_string());
            for item in blockers {
                lines.push(format!(
                    "- {}: {}",
                    item.get("name").and_then(Value::as_str).unwrap_or(""),
                    item.get("detail").and_then(Value::as_str).unwrap_or("")
                ));
            }
        }
    }
    if let Some(cg) = payload.get("content_guard").and_then(Value::as_object) {
        let available = cg
            .get("available")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let hook_label = cg
            .get("pre_push_hook_mode")
            .and_then(Value::as_str)
            .unwrap_or("not-enabled");
        let policy = cg
            .get("policy")
            .and_then(Value::as_str)
            .unwrap_or("public-repo");
        lines.push(format!(
            "content_guard: {} hook={hook_label} policy={policy}",
            if available { "installed" } else { "missing" }
        ));
        if let Some(cmds) = cg.get("suggested_commands").and_then(Value::as_array) {
            for cmd in cmds {
                if let Some(s) = cmd.as_str() {
                    lines.push(format!("content_guard_next: {s}"));
                }
            }
        }
    }
    lines.push("local_only:".to_string());
    if let Some(notes) = payload.get("local_only_notes").and_then(Value::as_array) {
        for item in notes {
            if let Some(s) = item.as_str() {
                lines.push(format!("- {s}"));
            }
        }
    }
    lines.push("tracked_vs_generated:".to_string());
    if let Some(notes) = payload
        .get("tracked_vs_generated")
        .and_then(Value::as_array)
    {
        for item in notes {
            if let Some(s) = item.as_str() {
                lines.push(format!("- {s}"));
            }
        }
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn run_verify_harness(target_raw: &Path, harness: &str, json_output: bool) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }

    let Some(inbox_rel) = writer_inbox(harness) else {
        let payload = json!({
            "target": target.to_string_lossy(),
            "harness": harness,
            "supported": false,
            "handoff_inbox": Value::Null,
            "checks": [
                {
                    "status": "fail",
                    "name": "handoff_writer",
                    "detail": format!("{harness} is not configured as a handoff writer harness"),
                }
            ],
            "issue_count": 1,
            "ready": false,
            "next_command": "choose a writer harness: claude, codex, opencode, antigravity, pi, cursor, aider, goose, continue, copilot, qwen, kimi, adal, openhands, grok, amp, crush, hermes, devin",
        });
        if json_output {
            return CommandOutcome {
                exit_code: 1,
                stdout: Some(json_pretty(&payload)),
                stderr: None,
            };
        }
        let lines = [
            format!("operator verify-harness: {}", target.display()),
            format!("harness: {harness}"),
            "ready: no".to_string(),
            format!(
                "- [fail] handoff_writer: {harness} is not configured as a handoff writer harness"
            ),
            format!(
                "next: {}",
                payload
                    .get("next_command")
                    .and_then(Value::as_str)
                    .unwrap_or("")
            ),
        ];
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(lines.join("\n")),
            stderr: None,
        };
    };

    let mut checks = Vec::new();
    let mut push_check = |name: &str, status: &str, detail: String| {
        checks.push(json!({
            "status": status,
            "name": name,
            "detail": detail,
        }));
    };

    let inbox_path = target.join(inbox_rel);
    let mut inbox_exists = false;
    let mut inbox_watched = false;
    let mut inbox_pending = 0usize;
    let mut inbox_processed = 0usize;

    match handoff_inspect(&target, None) {
        Ok(health) => {
            let inbox_health = health.inboxes.iter().find(|item| item.inbox == inbox_rel);
            match inbox_health {
                None => push_check(
                    "handoff_inbox_known",
                    "fail",
                    format!("{inbox_rel} was not inspected"),
                ),
                Some(ih) if !ih.exists => push_check(
                    "handoff_inbox_exists",
                    "fail",
                    format!("{} does not exist", inbox_path.display()),
                ),
                Some(ih) => {
                    inbox_exists = true;
                    inbox_watched = ih.watched;
                    inbox_pending = ih.pending;
                    inbox_processed = ih.processed;
                    push_check(
                        "handoff_inbox_exists",
                        "ok",
                        format!(
                            "{} exists with {} pending handoff(s)",
                            inbox_path.display(),
                            ih.pending
                        ),
                    );
                    if ih.watched {
                        push_check(
                            "handoff_source_coverage",
                            "ok",
                            format!("{inbox_rel} is watched"),
                        );
                    } else {
                        push_check(
                            "handoff_source_coverage",
                            "fail",
                            format!("{inbox_rel} is not watched by .brigade/handoff-sources.json"),
                        );
                    }
                }
            }

            if harness == "hermes" {
                for item in hermes_adapter_checks(&target, inbox_rel) {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("hermes");
                    let status = item.get("status").and_then(Value::as_str).unwrap_or("warn");
                    let detail = item
                        .get("detail")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    push_check(name, status, detail);
                }
            }

            let gitignore_probe = inbox_path.join(".brigade-ignore-probe");
            let gitignored = check_git_ignored(&target, &gitignore_probe);
            if gitignored == "no" {
                push_check(
                    "handoff_inbox_gitignored",
                    "fail",
                    format!("{inbox_rel} is not ignored by git"),
                );
            } else if gitignored == "yes" || gitignored == "unknown" {
                push_check(
                    "handoff_inbox_gitignored",
                    "ok",
                    format!("gitignore status: {gitignored}"),
                );
            } else {
                push_check(
                    "handoff_inbox_gitignored",
                    "warn",
                    format!("gitignore status: {gitignored}"),
                );
            }

            let template_path = inbox_path.join("TEMPLATE.md");
            let mut template_shadowed = false;
            if template_path.is_file() {
                let template_ignored = check_git_ignored(&target, &template_path);
                if template_ignored == "yes" {
                    template_shadowed = true;
                    let inbox_root = inbox_rel.split('/').next().unwrap_or(inbox_rel);
                    let shadow_status = if harness == "claude" { "fail" } else { "warn" };
                    push_check(
                        "handoff_template_shadowed",
                        shadow_status,
                        format!(
                            "{inbox_rel}/TEMPLATE.md is gitignored despite the managed un-ignore rule; \
an external ignore source (often a global gitignore entry like `{inbox_root}/`) \
is shadowing it, so the template will not travel with the repo. \
Do not edit global Git config from Brigade; diagnose with \
`git check-ignore -v {inbox_rel}/TEMPLATE.md` and add narrow \
repo-local un-ignore rules (see docs/new-user-quickstart.md)."
                        ),
                    );
                } else {
                    push_check(
                        "handoff_template_shadowed",
                        "ok",
                        format!("{inbox_rel}/TEMPLATE.md is visible to git"),
                    );
                }
            }

            let resolved_inbox = resolve(&inbox_path);
            let lint_results: Vec<_> = health
                .lint
                .iter()
                .filter(|r| resolve(Path::new(&r.path)).starts_with(&resolved_inbox))
                .collect();
            let invalid_count = lint_results.iter().filter(|r| !r.valid).count();
            if invalid_count > 0 {
                push_check(
                    "handoff_lint",
                    "fail",
                    format!(
                        "{invalid_count} invalid of {} pending {harness} handoff(s)",
                        lint_results.len()
                    ),
                );
            } else if !lint_results.is_empty() {
                push_check(
                    "handoff_lint",
                    "ok",
                    format!(
                        "{} pending {harness} handoff(s) lint clean",
                        lint_results.len()
                    ),
                );
            } else {
                push_check(
                    "handoff_lint",
                    "ok",
                    format!("no pending {harness} handoffs"),
                );
            }

            let issue_count = checks
                .iter()
                .filter(|c| c.get("status").and_then(Value::as_str) == Some("fail"))
                .count();
            let warning_count = checks
                .iter()
                .filter(|c| c.get("status").and_then(Value::as_str) == Some("warn"))
                .count();
            let hermes_adapter_issues = checks.iter().any(|c| {
                c.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.starts_with("hermes_adapter_"))
                    && matches!(
                        c.get("status").and_then(Value::as_str),
                        Some("fail") | Some("warn")
                    )
            });
            let next_command = if issue_count > 0 {
                if harness == "claude" && template_shadowed {
                    format!("git check-ignore -v {inbox_rel}/TEMPLATE.md")
                } else if harness == "hermes" && hermes_adapter_issues && !inbox_exists {
                    "brigade init --target . --depth workspace --harnesses hermes".to_string()
                } else if harness == "hermes" && hermes_adapter_issues {
                    "brigade harness fragments --harness hermes --out .brigade/hermes".to_string()
                } else if !inbox_exists || !inbox_path.exists() {
                    format!(
                        "brigade handoff draft --inbox {harness} --target . --title <title> --summary <summary> --content <content>"
                    )
                } else if !inbox_watched {
                    "brigade handoff sources init --target .".to_string()
                } else if invalid_count > 0 {
                    format!("brigade handoff lint {inbox_rel} --target .")
                } else {
                    "brigade handoff doctor --target .".to_string()
                }
            } else {
                "brigade handoff list --target . --json".to_string()
            };

            let ready = issue_count == 0;
            let exit_code = if ready { 0 } else { 1 };
            let payload = json!({
                "target": target.to_string_lossy(),
                "harness": harness,
                "supported": true,
                "handoff_inbox": {
                    "path": inbox_path.to_string_lossy(),
                    "relative_path": inbox_rel,
                    "exists": inbox_exists,
                    "watched": inbox_watched,
                    "pending": inbox_pending,
                    "processed": inbox_processed,
                    "gitignored": gitignored,
                },
                "checks": checks,
                "issue_count": issue_count,
                "warning_count": warning_count,
                "ready": ready,
                "next_command": next_command,
                "local_only_notes": [
                    "This check only verifies Brigade's repo-local handoff writer wiring.",
                    "It does not start Hermes, call a live Hermes API, or ingest handoffs into canonical memory.",
                ],
            });
            if json_output {
                return CommandOutcome {
                    exit_code,
                    stdout: Some(json_pretty(&payload)),
                    stderr: None,
                };
            }
            let mut lines = vec![
                format!("operator verify-harness: {}", target.display()),
                format!("harness: {harness}"),
                format!("ready: {}", if ready { "yes" } else { "no" }),
                format!(
                    "handoff_inbox: {} exists={} watched={} pending={} gitignored={}",
                    inbox_rel,
                    if inbox_exists { "yes" } else { "no" },
                    if inbox_watched { "yes" } else { "no" },
                    inbox_pending,
                    gitignored
                ),
            ];
            for c in payload
                .get("checks")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                lines.push(format!(
                    "- [{}] {}: {}",
                    c.get("status").and_then(Value::as_str).unwrap_or(""),
                    c.get("name").and_then(Value::as_str).unwrap_or(""),
                    c.get("detail").and_then(Value::as_str).unwrap_or("")
                ));
            }
            lines.push(format!("next: {next_command}"));
            CommandOutcome {
                exit_code,
                stdout: Some(lines.join("\n")),
                stderr: None,
            }
        }
        Err(err) => {
            let payload = json!({
                "target": target.to_string_lossy(),
                "harness": harness,
                "supported": true,
                "handoff_inbox": {
                    "path": inbox_path.to_string_lossy(),
                    "relative_path": inbox_rel,
                    "exists": false,
                    "watched": false,
                    "pending": 0,
                    "processed": 0,
                    "gitignored": "unknown",
                },
                "checks": [
                    {
                        "status": "fail",
                        "name": "handoff_inbox_known",
                        "detail": format!("unable to inspect handoffs: {err}"),
                    }
                ],
                "issue_count": 1,
                "warning_count": 0,
                "ready": false,
                "next_command": "brigade handoff doctor --target .",
                "local_only_notes": [
                    "This check only verifies Brigade's repo-local handoff writer wiring.",
                    "It does not start Hermes, call a live Hermes API, or ingest handoffs into canonical memory.",
                ],
            });
            if json_output {
                return CommandOutcome {
                    exit_code: 1,
                    stdout: Some(json_pretty(&payload)),
                    stderr: None,
                };
            }
            CommandOutcome {
                exit_code: 1,
                stdout: Some(format!(
                    "operator verify-harness: {}\nharness: {harness}\nready: no\n- [fail] handoff_inbox_known: unable to inspect handoffs: {err}\nnext: brigade handoff doctor --target .",
                    target.display()
                )),
                stderr: None,
            }
        }
    }
}

const CHECKUP_DEFAULT_SURFACES: [&str; 6] = [
    "doctor", "operator", "handoff", "tools", "skills", "security",
];
const CHECKUP_EVIDENCE_SURFACES: [&str; 3] = ["work", "graph", "ledger"];
const CHECKUP_OPTIONAL_SURFACES: [&str; 4] = ["work", "graph", "ledger", "outcome"];
const CHECKUP_SURFACE_NAMES: [&str; 10] = [
    "doctor", "operator", "handoff", "tools", "skills", "security", "work", "graph", "ledger",
    "outcome",
];

fn preset_surfaces(preset: CheckupPreset) -> &'static [&'static str] {
    match preset {
        CheckupPreset::EvidenceLoop => &CHECKUP_EVIDENCE_SURFACES,
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_on_path(binary: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    #[cfg(windows)]
    let exts: Vec<String> = env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string())
        .split(';')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in &exts {
                let with_ext = dir.join(format!("{binary}{ext}"));
                if is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

fn loop_stations_payload(target: &Path) -> Value {
    let graph_bin = find_on_path("brigade-code-graph");
    let graph_db = target.join(".brigade/code-graph/code-graph.db");
    let graph = if graph_bin.is_some() && graph_db.is_file() {
        json!({
            "ok": true,
            "status": "ok",
            "detail": format!("brigade-code-graph on PATH and {} present", graph_db.display()),
        })
    } else if graph_bin.is_some() {
        json!({
            "ok": false,
            "status": "missing-db",
            "detail": format!("brigade-code-graph on PATH; run `brigade code sync` to build {}", graph_db.display()),
        })
    } else {
        json!({
            "ok": false,
            "status": "missing-bin",
            "detail": "brigade-code-graph not on PATH (run `brigade setup`)",
        })
    };

    let ledger_bin = find_on_path("brigade-evidence");
    let ledger = if ledger_bin.is_some() {
        json!({
            "ok": true,
            "status": "ok",
            "detail": "brigade-evidence on PATH",
        })
    } else {
        json!({
            "ok": false,
            "status": "missing-bin",
            "detail": "brigade-evidence not on PATH (run `brigade setup`)",
        })
    };

    let mut run_rows: Vec<(String, f64)> = Vec::new();
    let mut precisions: Vec<f64> = Vec::new();
    let runs_root = target.join(".brigade/runs");
    if let Ok(entries) = fs::read_dir(&runs_root) {
        for entry in entries.filter_map(Result::ok) {
            if !entry.path().is_dir() {
                continue;
            }
            let run_json = entry.path().join("run.json");
            let Ok(raw) = fs::read_to_string(&run_json) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            let Some(ce) = val.get("context_eval").and_then(Value::as_object) else {
                continue;
            };
            let Some(rate) = ce.get("brief_hit_rate").and_then(Value::as_f64) else {
                continue;
            };
            let stamp = val
                .get("started_at")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
            run_rows.push((stamp, rate));
            if let Some(pr) = ce.get("brief_precision").and_then(Value::as_f64) {
                precisions.push(pr);
            }
        }
    }
    run_rows.sort_by(|a, b| b.0.cmp(&a.0));
    let rates: Vec<f64> = run_rows.into_iter().map(|(_, r)| r).collect();
    let last_rate = rates.first().copied();
    let mean_rate = if rates.is_empty() {
        None
    } else {
        Some(((rates.iter().sum::<f64>() / rates.len() as f64) * 1000.0).round() / 1000.0)
    };
    let mean_precision = if precisions.is_empty() {
        None
    } else {
        Some(((precisions.iter().sum::<f64>() / precisions.len() as f64) * 1000.0).round() / 1000.0)
    };
    let precision_detail = mean_precision
        .map(|p| format!(" precision={p:.3} (n={})", precisions.len()))
        .unwrap_or_default();
    let detail = match (last_rate, mean_rate) {
        (Some(last), Some(mean)) => {
            format!(
                "last={last:.3} mean={mean:.3} (n={}){precision_detail}",
                rates.len()
            )
        }
        _ => "no context_eval on recent run receipts".to_string(),
    };
    json!({
        "graph": graph,
        "ledger": ledger,
        "context_eval": {
            "last_brief_hit_rate": last_rate,
            "mean_brief_hit_rate": mean_rate,
            "sample_count": rates.len(),
            "mean_brief_precision": mean_precision,
            "precision_sample_count": precisions.len(),
            "detail": detail,
            "ok": !rates.is_empty(),
            "status": if rates.is_empty() { "none" } else { "ok" },
        },
    })
}

fn run_single_checkup_surface(target: &Path, profile: OperatorProfile, surface: &str) -> Value {
    let started = Instant::now();
    let (command, ready, exit_code, issue_count, details): (
        &str,
        bool,
        u8,
        Option<usize>,
        Option<Value>,
    ) = match surface {
        "doctor" => {
            let out = doctor_dispatch(&DoctorArgs {
                target: Some(target.to_path_buf()),
                cwd: None,
                harness: DoctorHarness::Generic,
                operator: false,
                full: false,
                json: true,
                agent: false,
            });
            let ready = out.exit_code == 0;
            let issues = out
                .stdout
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .and_then(|v| v.get("checks").and_then(Value::as_array).cloned())
                .map(|arr| {
                    arr.iter()
                        .filter(|c| c.get("status").and_then(Value::as_str) != Some("ok"))
                        .count()
                });
            (
                "brigade doctor --target .",
                ready,
                out.exit_code,
                issues,
                None,
            )
        }
        "operator" => {
            let (payload, code) = doctor_payload(target, profile);
            let issues = payload
                .get("blocking_issue_count")
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            (
                "brigade operator doctor --target .",
                code == 0,
                code,
                issues,
                None,
            )
        }
        "handoff" => match handoff_inspect(target, None) {
            Ok(report) => {
                let fail_count = report.failures.len();
                let issue_count = report.failures.len() + report.warnings.len();
                (
                    "brigade handoff doctor --target .",
                    fail_count == 0,
                    if fail_count == 0 { 0 } else { 1 },
                    Some(issue_count),
                    None,
                )
            }
            Err(_) => ("brigade handoff doctor --target .", false, 1, Some(1), None),
        },
        "tools" => (
            "brigade tools doctor --target .",
            false,
            crate::EXIT_NOT_PORTED,
            Some(1),
            None,
        ),
        "skills" => (
            "brigade skills doctor --target .",
            false,
            crate::EXIT_NOT_PORTED,
            Some(1),
            None,
        ),
        "security" => checkup_security_surface(target),
        "work" => checkup_work_surface(target),
        "graph" => checkup_graph_surface(target),
        "ledger" => checkup_ledger_surface(target),
        "outcome" => checkup_outcome_surface(target),
        _ => ("unknown", false, 2, Some(1), None),
    };

    let elapsed = started.elapsed().as_secs_f64();
    let mut obj = Map::new();
    obj.insert("name".to_string(), json!(surface));
    obj.insert("command".to_string(), json!(command));
    obj.insert("ready".to_string(), json!(ready));
    obj.insert("exit_code".to_string(), json!(exit_code));
    obj.insert("issue_count".to_string(), json!(issue_count));
    obj.insert(
        "elapsed_seconds".to_string(),
        json!((elapsed * 1000.0).round() / 1000.0),
    );
    if CHECKUP_OPTIONAL_SURFACES.contains(&surface) {
        if let Some(d) = details {
            obj.insert("details".to_string(), d);
        }
    }
    Value::Object(obj)
}

fn run_checkup(args: &OperatorCheckupArgs) -> CommandOutcome {
    if args.list_surfaces && (!args.surfaces.is_empty() || args.preset.is_some()) {
        return CommandOutcome::err(
            2,
            "error: --list-surfaces cannot be combined with --surface or --preset",
        );
    }

    if args.list_surfaces {
        let mut presets = BTreeMap::new();
        presets.insert(
            CheckupPreset::EvidenceLoop.as_str(),
            preset_surfaces(CheckupPreset::EvidenceLoop),
        );
        let payload = json!({
            "surface_names": CHECKUP_SURFACE_NAMES,
            "default_surfaces": CHECKUP_DEFAULT_SURFACES,
            "optional_surfaces": CHECKUP_OPTIONAL_SURFACES,
            "presets": presets,
        });
        if args.json {
            return CommandOutcome::ok(json_pretty(&payload));
        }
        let mut lines = vec!["operator checkup surfaces:".to_string()];
        for name in CHECKUP_SURFACE_NAMES {
            lines.push(format!("- {name}"));
        }
        lines.push("presets:".to_string());
        for (name, list) in presets {
            lines.push(format!("- {name}: {}", list.join(", ")));
        }
        return CommandOutcome::ok(lines.join("\n"));
    }

    if args.preset.is_some() && !args.surfaces.is_empty() {
        return CommandOutcome::err(2, "error: --surface and --preset cannot be combined");
    }

    let valid_names: BTreeSet<&str> = CHECKUP_SURFACE_NAMES.iter().copied().collect();
    let (selected, scoped): (Vec<String>, bool) = if !args.surfaces.is_empty() {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for raw in &args.surfaces {
            for part in raw.split(',') {
                let name = part.trim();
                if name.is_empty() {
                    return CommandOutcome::err(
                        2,
                        "error: --surface contains an empty surface name",
                    );
                }
                if !valid_names.contains(name) {
                    return CommandOutcome::err(
                        2,
                        format!("error: unknown checkup surface: {name}"),
                    );
                }
                if seen.insert(name.to_string()) {
                    out.push(name.to_string());
                }
            }
        }
        if out.is_empty() {
            return CommandOutcome::err(2, "error: --surface requires at least one surface name");
        }
        (out, true)
    } else if let Some(preset) = args.preset {
        (
            preset_surfaces(preset)
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            true,
        )
    } else {
        (
            CHECKUP_DEFAULT_SURFACES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            false,
        )
    };

    let skipped: Vec<String> = CHECKUP_SURFACE_NAMES
        .iter()
        .filter(|name| !selected.iter().any(|s| s == **name))
        .map(|s| (*s).to_string())
        .collect();

    let target = resolve_target(&args.target);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }

    let results: Vec<Value> = selected
        .iter()
        .map(|s| run_single_checkup_surface(&target, args.profile, s))
        .collect();
    let blocking_surface_count = results
        .iter()
        .filter(|r| !r.get("ready").and_then(Value::as_bool).unwrap_or(false))
        .count();
    let selected_ready = blocking_surface_count == 0;
    let overall_ready = if scoped {
        Value::Null
    } else {
        json!(selected_ready)
    };
    let next_command = results
        .iter()
        .find(|r| !r.get("ready").and_then(Value::as_bool).unwrap_or(false))
        .and_then(|r| r.get("command").and_then(Value::as_str))
        .map(str::to_string);
    let loop_payload = if scoped {
        json!({})
    } else {
        loop_stations_payload(&target)
    };

    let payload = json!({
        "target": target.to_string_lossy(),
        "profile": args.profile.as_str(),
        "ready": selected_ready,
        "selected_ready": selected_ready,
        "overall_ready": overall_ready,
        "selected_surfaces": selected,
        "skipped_surfaces": skipped,
        "blocking_surface_count": blocking_surface_count,
        "surfaces": results,
        "next_command": next_command,
        "loop": loop_payload,
    });
    let exit_code = if selected_ready { 0 } else { 1 };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let mut lines = vec![
        format!("operator checkup: {}", target.display()),
        format!("profile: {}", args.profile.as_str()),
    ];
    for r in payload
        .get("surfaces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = r.get("name").and_then(Value::as_str).unwrap_or("");
        let mark = if r.get("ready").and_then(Value::as_bool).unwrap_or(false) {
            "ok"
        } else {
            "fail"
        };
        let count = r.get("issue_count").and_then(Value::as_u64);
        let suffix = match count {
            Some(n) if n > 0 => format!(" ({n} issue{})", if n == 1 { "" } else { "s" }),
            _ => String::new(),
        };
        lines.push(format!("  [{mark}] {name}{suffix}"));
    }
    if let Some(loop_obj) = payload.get("loop").and_then(Value::as_object) {
        if !loop_obj.is_empty() {
            lines.push("loop:".to_string());
            for key in ["graph", "ledger", "context_eval"] {
                if let Some(row) = loop_obj.get(key).and_then(Value::as_object) {
                    let mark = if row.get("ok").and_then(Value::as_bool).unwrap_or(false) {
                        "ok"
                    } else {
                        "warn"
                    };
                    let detail = row
                        .get("detail")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .or_else(|| row.get("status").and_then(Value::as_str))
                        .unwrap_or("");
                    let label = if key == "context_eval" {
                        "brief_hit_rate"
                    } else {
                        key
                    };
                    lines.push(format!("  [{mark}] {label}: {detail}"));
                }
            }
        }
    }
    if payload.get("overall_ready").is_none_or(Value::is_null) {
        lines.push(format!(
            "selected_ready: {}",
            if selected_ready { "yes" } else { "no" }
        ));
        lines.push("overall_ready: not evaluated".to_string());
    } else {
        lines.push(format!(
            "ready: {}",
            if selected_ready { "yes" } else { "no" }
        ));
    }
    let blocking_count = payload
        .get("blocking_surface_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    lines.push(format!("blocking_surfaces: {blocking_count}"));
    if let Some(next) = payload.get("next_command").and_then(Value::as_str) {
        lines.push(format!("next: {next}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

const HERMES_FRAGMENT_FILES: [&str; 4] = [
    "workspace.harness.json",
    "memory-handoff.harness.json",
    "model-lanes.harness.json",
    "README.md",
];

fn read_json_object_file(path: &Path) -> Result<Option<Map<String, Value>>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(path).map_err(|err| format!("unreadable: {err}"))?;
    let val: Value = serde_json::from_str(&raw).map_err(|err| format!("invalid JSON: {err}"))?;
    match val {
        Value::Object(map) => Ok(Some(map)),
        _ => Err("expected JSON object".to_string()),
    }
}

fn hermes_adapter_checks(target: &Path, inbox_rel: &str) -> Vec<Value> {
    let fragments_dir = target.join(".brigade").join("hermes");
    let mut checks = Vec::new();
    for name in HERMES_FRAGMENT_FILES {
        let path = fragments_dir.join(name);
        if path.is_file() {
            checks.push(json!({
                "status": "ok",
                "name": format!("hermes_adapter_{name}"),
                "detail": path.display().to_string(),
            }));
        } else {
            checks.push(json!({
                "status": "warn",
                "name": format!("hermes_adapter_{name}"),
                "detail": format!(
                    "missing at {}; run `brigade harness fragments --harness hermes --out .brigade/hermes`",
                    path.display()
                ),
            }));
        }
    }

    let processed_rel = format!("{inbox_rel}/processed");
    match read_json_object_file(&fragments_dir.join("workspace.harness.json")) {
        Ok(Some(ws_obj)) => {
            let handoff_inbox = ws_obj
                .get("workspace")
                .and_then(Value::as_object)
                .and_then(|w| w.get("handoff_inbox"));
            if handoff_inbox.and_then(Value::as_str) == Some(inbox_rel) {
                checks.push(json!({
                    "status": "ok",
                    "name": "hermes_adapter_workspace_handoff_inbox",
                    "detail": inbox_rel,
                }));
            } else {
                checks.push(json!({
                    "status": "fail",
                    "name": "hermes_adapter_workspace_handoff_inbox",
                    "detail": format!("expected {inbox_rel}, found {handoff_inbox:?}"),
                }));
            }
        }
        Ok(None) => {}
        Err(err) => {
            checks.push(json!({
                "status": "fail",
                "name": "hermes_adapter_workspace_json",
                "detail": err,
            }));
        }
    }

    match read_json_object_file(&fragments_dir.join("memory-handoff.harness.json")) {
        Ok(Some(mh_obj)) => {
            let mh = mh_obj.get("memory_handoff").and_then(Value::as_object);
            let configured_inbox = mh.and_then(|m| m.get("inbox_dir"));
            let configured_processed = mh.and_then(|m| m.get("processed_dir"));
            if configured_inbox.and_then(Value::as_str) == Some(inbox_rel) {
                checks.push(json!({
                    "status": "ok",
                    "name": "hermes_adapter_memory_handoff_inbox",
                    "detail": inbox_rel,
                }));
            } else {
                checks.push(json!({
                    "status": "fail",
                    "name": "hermes_adapter_memory_handoff_inbox",
                    "detail": format!("expected {inbox_rel}, found {configured_inbox:?}"),
                }));
            }
            if configured_processed.and_then(Value::as_str) == Some(processed_rel.as_str()) {
                checks.push(json!({
                    "status": "ok",
                    "name": "hermes_adapter_processed_handoff_inbox",
                    "detail": processed_rel,
                }));
            } else {
                checks.push(json!({
                    "status": "fail",
                    "name": "hermes_adapter_processed_handoff_inbox",
                    "detail": format!("expected {processed_rel}, found {configured_processed:?}"),
                }));
            }
        }
        Ok(None) => {}
        Err(err) => {
            checks.push(json!({
                "status": "fail",
                "name": "hermes_adapter_memory_handoff_json",
                "detail": err,
            }));
        }
    }
    checks
}

type CheckupSurfaceResult = (&'static str, bool, u8, Option<usize>, Option<Value>);

fn checkup_security_surface(target: &Path) -> CheckupSurfaceResult {
    use crate::commands::security::{SecurityArgs, SecurityCommand, SecurityTargetJsonArgs};
    let out = crate::commands::security::dispatch(&SecurityArgs {
        command: SecurityCommand::Doctor(SecurityTargetJsonArgs {
            target: target.to_path_buf(),
            json: true,
        }),
    });
    let issues = out
        .stdout
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| {
            v.get("issue_count")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .or_else(|| {
                    v.get("checks").and_then(Value::as_array).map(|arr| {
                        arr.iter()
                            .filter(|c| c.get("status").and_then(Value::as_str) != Some("ok"))
                            .count()
                    })
                })
        });
    (
        "brigade security doctor --target .",
        out.exit_code == 0,
        out.exit_code,
        issues,
        None,
    )
}

fn scan_verify_receipts(target: &Path) -> Vec<(String, PathBuf, Map<String, Value>)> {
    let dir = target.join(".brigade").join("work").join("verify-runs");
    let mut rows = Vec::new();
    let Ok(entries) = fs::read_dir(&dir) else {
        return rows;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let receipt_file = path.join("receipt.json");
        if let Ok(Some(obj)) = read_json_object_file(&receipt_file) {
            let stamp = obj
                .get("started_at")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| entry.file_name().to_string_lossy().to_string());
            rows.push((stamp, receipt_file, obj));
        }
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    rows
}

fn outcome_status_json(target: &Path) -> Value {
    use crate::commands::outcome::{OutcomeArgs, OutcomeCommand, OutcomeStatusArgs};
    let out = crate::commands::outcome::dispatch(&OutcomeArgs {
        command: OutcomeCommand::Status(OutcomeStatusArgs {
            target: target.to_path_buf(),
            json: true,
        }),
    });
    let mut base = out
        .stdout
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    let runs_root = target.join(".brigade").join("work").join("verify-runs");
    let verify_run_count = fs::read_dir(&runs_root)
        .map(|entries| entries.flatten().filter(|e| e.path().is_dir()).count())
        .unwrap_or(0);
    // Audit every receipt.json file under verify-runs, including malformed or unreadable ones,
    // matching Python `scorecard.audit_all_verify_receipts`.
    let mut audited: Vec<(String, String, String, bool)> = Vec::new();
    if let Ok(entries) = fs::read_dir(&runs_root) {
        for entry in entries.flatten() {
            let run_dir = entry.path();
            if !run_dir.is_dir() {
                continue;
            }
            let receipt_file = run_dir.join("receipt.json");
            if !receipt_file.exists() && fs::symlink_metadata(&receipt_file).is_err() {
                continue;
            }
            let run_id = entry.file_name().to_string_lossy().to_string();
            let path_key = receipt_file.display().to_string();
            let parsed = fs::read_to_string(&receipt_file)
                .ok()
                .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
                .and_then(|val| val.as_object().cloned());
            match parsed {
                Some(obj) => {
                    let started_at = obj
                        .get("started_at")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let rid = obj
                        .get("run_id")
                        .and_then(Value::as_str)
                        .unwrap_or(&run_id)
                        .to_string();
                    let eligible = crate::doctor::receipt_is_scorecard_eligible(
                        &Value::Object(obj),
                        Some(&run_dir),
                    );
                    audited.push((started_at, rid, path_key, eligible));
                }
                None => {
                    audited.push((String::new(), run_id, path_key, false));
                }
            }
        }
    }
    audited.sort_by(|a, b| (&b.0, &b.1, &b.2).cmp(&(&a.0, &a.1, &a.2)));
    let eligibility: Vec<bool> = audited.iter().map(|entry| entry.3).collect();
    let eligible_count = eligibility.iter().filter(|&&e| e).count();
    let total_receipts = eligibility.len();
    let ineligible_count = total_receipts.saturating_sub(eligible_count);
    let ineligibility_rate = if total_receipts > 0 {
        ineligible_count as f64 / total_receipts as f64
    } else {
        0.0
    };
    const LATEST_RECEIPT_WINDOW: usize = 50;
    let window = &eligibility[..total_receipts.min(LATEST_RECEIPT_WINDOW)];
    let window_count = window.len();
    let window_eligible = window.iter().filter(|&&e| e).count();
    let window_ineligible = window_count.saturating_sub(window_eligible);
    let window_rate = if window_count > 0 {
        window_ineligible as f64 / window_count as f64
    } else {
        0.0
    };
    let latest_receipt_window = json!({
        "limit": LATEST_RECEIPT_WINDOW,
        "count": window_count,
        "eligible": window_eligible,
        "ineligible": window_ineligible,
        "ineligibility_rate": window_rate,
        "leading_ineligibility_reason": if window_ineligible > 0 { json!("ineligible") } else { Value::Null },
        "sort": "started_at,run_id,receipt_path descending",
    });

    let mut issues: Vec<Value> = Vec::new();
    if base.get("chain_valid").and_then(Value::as_bool) == Some(false) {
        let detail = base
            .get("chain_error")
            .and_then(Value::as_str)
            .unwrap_or("outcome ledger hash chain invalid");
        issues.push(json!({
            "status": "fail",
            "name": "outcome_ledger_chain_invalid",
            "detail": detail,
        }));
    }
    if verify_run_count > 0 && eligible_count == 0 {
        issues.push(json!({
            "status": "warn",
            "name": "outcome_loop_half_fed",
            "detail": format!(
                "{verify_run_count} verify run(s) but 0 eligible receipt(s); ad-hoc --command/--argv-json receipts are audit-only and never score"
            ),
        }));
    } else if verify_run_count == 0 && total_receipts == 0 {
        issues.push(json!({
            "status": "warn",
            "name": "outcome_loop_dormant",
            "detail": "no verify runs yet; the receipt-only verified-learning loop is not running",
        }));
    }
    let top_issue = issues.first().cloned().unwrap_or(Value::Null);
    base.insert("verify_run_count".to_string(), json!(verify_run_count));
    base.insert("eligible_receipt_count".to_string(), json!(eligible_count));
    base.insert(
        "ineligible_receipt_count".to_string(),
        json!(ineligible_count),
    );
    base.insert("ineligibility_rate".to_string(), json!(ineligibility_rate));
    base.insert("latest_receipt_window".to_string(), latest_receipt_window);
    base.insert("issue_count".to_string(), json!(issues.len()));
    base.insert("top_issue".to_string(), top_issue);
    base.insert("issues".to_string(), Value::Array(issues));
    Value::Object(base)
}

fn checkup_work_surface(target: &Path) -> CheckupSurfaceResult {
    use crate::commands::receipts::{ReceiptsArgs, ReceiptsCommand, ReceiptsVerifyArgs};
    let verify_out = crate::commands::receipts::dispatch(&ReceiptsArgs {
        command: ReceiptsCommand::Verify(ReceiptsVerifyArgs {
            target: target.to_path_buf(),
            json: true,
            strict_approvals: false,
            commit: None,
        }),
    });
    let verify_json = verify_out
        .stdout
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or_else(|| json!({}));
    let artifacts: Vec<Value> = verify_json
        .get("artifacts")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter(|row| {
                    row.get("artifact_type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.starts_with("work-verify-"))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let integrity_failures = artifacts
        .iter()
        .filter(|row| {
            matches!(
                row.get("status").and_then(Value::as_str),
                Some(
                    crate::commands::receipts::STATUS_MISMATCH
                        | crate::commands::receipts::STATUS_MISSING
                        | crate::commands::receipts::STATUS_SIGNATURE_MISMATCH
                )
            )
        })
        .count();

    let receipts = scan_verify_receipts(target);
    let latest = receipts.first().map(|(_, _, obj)| obj);
    let outcomes = outcome_status_json(target);
    let outcome_issue_count = outcomes
        .get("issue_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let missing_receipt_issue = usize::from(latest.is_none() && outcome_issue_count == 0);
    let issue_count = integrity_failures + outcome_issue_count + missing_receipt_issue;
    let ready = issue_count == 0;
    let latest_receipt = latest.map(|r| {
        json!({
            "run_id": r.get("run_id").cloned().unwrap_or(Value::Null),
            "status": r.get("status").cloned().unwrap_or(Value::Null),
            "started_at": r.get("started_at").cloned().unwrap_or(Value::Null),
        })
    });
    let next_command = if integrity_failures > 0 {
        Some("brigade receipts verify --target .")
    } else if latest.is_none() || outcome_issue_count > 0 {
        Some("brigade work verify run --target . --manifest <verifier-manifest-id>")
    } else {
        None
    };
    let details = json!({
        "status": if ready { "ok" } else { "warn" },
        "ready": ready,
        "summary": if ready {
            "work receipts and outcome capture are healthy".to_string()
        } else {
            format!("work evidence loop has {issue_count} issue(s)")
        },
        "issue_count": issue_count,
        "receipt_count": receipts.len(),
        "latest_receipt": latest_receipt,
        "receipt_integrity": {
            "artifact_count": artifacts.len(),
            "failure_count": integrity_failures,
        },
        "outcome_capture": outcomes,
        "next_command": next_command,
    });
    (
        "brigade operator checkup --target . --surface work",
        ready,
        if ready { 0 } else { 1 },
        Some(issue_count),
        Some(details),
    )
}

fn checkup_graph_surface(target: &Path) -> CheckupSurfaceResult {
    use crate::commands::search::{SearchArgs, SearchCommand, SearchStatusArgs};
    let status_out = crate::commands::search::dispatch(&SearchArgs {
        command: SearchCommand::Status(SearchStatusArgs {
            target: target.to_path_buf(),
            json: true,
        }),
    });
    let station = status_out
        .stdout
        .as_deref()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or_else(|| json!({}));
    let tools = station.get("tools").and_then(Value::as_object);
    let gt = tools
        .and_then(|t| t.get("brigade-code-graph"))
        .and_then(Value::as_object);
    let gt_installed = gt.and_then(|g| g.get("installed")).and_then(Value::as_bool) == Some(true);
    let gt_db_present = gt
        .and_then(|g| g.get("db_present"))
        .and_then(Value::as_bool)
        == Some(true);
    let gt_health = gt.and_then(|g| g.get("health")).and_then(Value::as_str);
    let graph_ready = gt_installed && gt_db_present && gt_health == Some("ok");

    let receipts = scan_verify_receipts(target);
    let latest = receipts.first().map(|(_, _, obj)| obj);
    let delta = latest
        .and_then(|r| r.get("code_graph_delta"))
        .and_then(Value::as_object);
    let delta_ready = delta.is_some_and(|d| {
        d.get("status").and_then(Value::as_str) == Some("ok")
            && d.get("stale_graph_used").and_then(Value::as_bool) != Some(true)
    });
    let issue_count = usize::from(!graph_ready) + usize::from(!delta_ready);
    let ready = issue_count == 0;
    let cg_summary = json!({
        "installed": gt.and_then(|g| g.get("installed")).cloned().unwrap_or(Value::Null),
        "db_present": gt.and_then(|g| g.get("db_present")).cloned().unwrap_or(Value::Null),
        "health": gt.and_then(|g| g.get("health")).cloned().unwrap_or(Value::Null),
        "summary": gt.and_then(|g| g.get("summary")).cloned().unwrap_or(Value::Null),
    });
    let next_command = if ready {
        None
    } else if !graph_ready {
        Some("brigade search doctor --target .")
    } else {
        Some("brigade work verify run --target . --command '<check>' --capture auto")
    };
    let details = json!({
        "status": if ready { "ok" } else { "warn" },
        "ready": ready,
        "summary": if ready {
            "code-graph and the latest work receipt delta are healthy".to_string()
        } else {
            format!("code-graph evidence has {issue_count} issue(s)")
        },
        "issue_count": issue_count,
        "latest_receipt": latest.and_then(|r| r.get("run_id")).cloned().unwrap_or(Value::Null),
        "code_graph_delta": delta.map(|d| Value::Object(d.clone())).unwrap_or(Value::Null),
        "code_graph": cg_summary,
        "next_command": next_command,
    });
    (
        "brigade operator checkup --target . --surface graph",
        ready,
        if ready { 0 } else { 1 },
        Some(issue_count),
        Some(details),
    )
}

fn checkup_ledger_surface(target: &Path) -> CheckupSurfaceResult {
    let installed = crate::commands::search::which_bin("brigade-evidence").is_some();
    let health = if installed { "ok" } else { "missing" };
    let cursor_path = target.join(crate::commands::receipts::EVIDENCE_CURSOR_REL);
    let export_cursor_present = cursor_path.is_file();
    let cursor_hashes: BTreeSet<String> = read_json_object_file(&cursor_path)
        .ok()
        .flatten()
        .and_then(|obj| {
            obj.get("raw_hashes")
                .or_else(|| obj.get("exported_hashes"))
                .and_then(Value::as_array)
                .cloned()
        })
        .map(|arr| {
            arr.into_iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let receipts = scan_verify_receipts(target);
    let mut pending_count = 0usize;
    for (_, path, obj) in &receipts {
        let receipt_hash = obj
            .get("digests")
            .and_then(Value::as_object)
            .and_then(|d| d.get("receipt_sha256"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                if raw.starts_with("sha256:") {
                    raw.to_string()
                } else {
                    format!("sha256:{raw}")
                }
            })
            .or_else(|| {
                fs::read(path)
                    .ok()
                    .map(|bytes| format!("sha256:{}", brigade_verify_engine::sha256_hex(&bytes)))
            });
        if let Some(prefixed) = receipt_hash {
            let bare = prefixed.strip_prefix("sha256:").unwrap_or(&prefixed);
            if !cursor_hashes.contains(&prefixed) && !cursor_hashes.contains(bare) {
                pending_count += 1;
            }
        }
    }
    let station_ready = installed;
    let import_ready = receipts.is_empty() || (export_cursor_present && pending_count == 0);
    let issue_count = usize::from(!station_ready) + usize::from(!import_ready);
    let ready = issue_count == 0;
    let ev_summary = json!({
        "installed": installed,
        "health": health,
        "summary": if installed { "evidence binary on PATH" } else { "brigade-evidence not on PATH" },
        "export_cursor_present": export_cursor_present,
    });
    let next_command = if ready {
        None
    } else if !station_ready {
        Some("brigade evidence doctor --target .")
    } else {
        Some("brigade receipts export evidence --target . --new-only --import")
    };
    let details = json!({
        "status": if ready { "ok" } else { "warn" },
        "ready": ready,
        "summary": if ready {
            "evidence ledger is healthy and all work receipts are imported".to_string()
        } else {
            format!("evidence ledger import health has {issue_count} issue(s)")
        },
        "issue_count": issue_count,
        "work_receipt_count": receipts.len(),
        "pending_work_receipt_count": pending_count,
        "evidence": ev_summary,
        "next_command": next_command,
    });
    (
        "brigade operator checkup --target . --surface ledger",
        ready,
        if ready { 0 } else { 1 },
        Some(issue_count),
        Some(details),
    )
}

fn checkup_outcome_surface(target: &Path) -> CheckupSurfaceResult {
    let health = outcome_status_json(target);
    let mut issues: Vec<Value> = Vec::new();
    let top_issue = health.get("top_issue").and_then(Value::as_object);
    let is_half_fed = top_issue
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str)
        == Some("outcome_loop_half_fed");
    if is_half_fed {
        if let Some(ti) = top_issue {
            issues.push(Value::Object(ti.clone()));
        }
    }
    let latest_window = health
        .get("latest_receipt_window")
        .and_then(Value::as_object);
    let latest_count = latest_window
        .and_then(|w| w.get("count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let latest_rate = latest_window
        .and_then(|w| w.get("ineligibility_rate"))
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    if latest_count > 0 && latest_rate > 0.5 {
        let leading = latest_window
            .and_then(|w| w.get("leading_ineligibility_reason"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        issues.push(json!({
            "status": "warn",
            "name": "outcome_receipt_ineligibility_high",
            "detail": format!(">50% of the latest receipts are ineligible (leading reason: {leading})"),
        }));
    }
    let issue_count = issues.len();
    let ready = issue_count == 0;
    let next_command = if is_half_fed {
        Some("brigade work verify run --target . --manifest <verifier-manifest-id>")
    } else if issue_count > 0 {
        Some("brigade outcome backfill scorecard --target . --json")
    } else {
        None
    };
    let details = json!({
        "status": if ready { "ok" } else { "warn" },
        "ready": ready,
        "summary": if ready {
            "receipt-only outcome loop is healthy".to_string()
        } else {
            format!("receipt-only outcome loop has {issue_count} issue(s)")
        },
        "issue_count": issue_count,
        "issues": issues,
        "verify_run_count": health.get("verify_run_count").cloned().unwrap_or(Value::Null),
        "attributed_receipt_count": health.get("attributed_receipt_count").cloned().unwrap_or(Value::Null),
        "unattributed_receipt_count": health.get("unattributed_receipt_count").cloned().unwrap_or(Value::Null),
        "eligible_receipt_count": health.get("eligible_receipt_count").cloned().unwrap_or(Value::Null),
        "ineligible_receipt_count": health.get("ineligible_receipt_count").cloned().unwrap_or(Value::Null),
        "attributed_ineligible_receipt_count": health.get("attributed_ineligible_receipt_count").cloned().unwrap_or(Value::Null),
        "ineligibility_rate": health.get("ineligibility_rate").cloned().unwrap_or(Value::Null),
        "leading_ineligibility_reason": health.get("leading_ineligibility_reason").cloned().unwrap_or(Value::Null),
        "exploration_bands": health.get("exploration_bands").cloned().unwrap_or(Value::Null),
        "latest_receipt_window": latest_window.map(|w| Value::Object(w.clone())).unwrap_or_else(|| json!({})),
        "legacy_records_audit_only": health.get("legacy_records_audit_only").cloned().unwrap_or(Value::Null),
        "legacy_records_note": health.get("legacy_records_note").cloned().unwrap_or(Value::Null),
        "next_command": next_command,
    });
    (
        "brigade operator checkup --target . --surface outcome",
        ready,
        if ready { 0 } else { 1 },
        Some(issue_count),
        Some(details),
    )
}

fn write_confined_file(root: &Path, rel: &[&str], content: &str) -> Result<PathBuf, String> {
    let canonical_root = fs::canonicalize(root)
        .map_err(|err| format!("failed to canonicalize {}: {err}", root.display()))?;
    let mut cur = root.to_path_buf();
    if let Some((file_name, dirs)) = rel.split_last() {
        for dir in dirs {
            cur.push(dir);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing to follow symlink: {}", cur.display()));
                }
                if !meta.is_dir() {
                    return Err(format!("expected directory: {}", cur.display()));
                }
            } else {
                fs::create_dir(&cur)
                    .map_err(|err| format!("failed to create {}: {err}", cur.display()))?;
            }
            let canon = fs::canonicalize(&cur)
                .map_err(|err| format!("failed to canonicalize {}: {err}", cur.display()))?;
            if !canon.starts_with(&canonical_root) {
                return Err(format!(
                    "path escapes workspace boundary: {}",
                    cur.display()
                ));
            }
        }
        cur.push(file_name);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to overwrite symlink: {}", cur.display()));
            }
        }
        fs::write(&cur, content)
            .map_err(|err| format!("failed to write {}: {err}", cur.display()))?;
        Ok(cur)
    } else {
        Err("empty relative path".to_string())
    }
}

fn parse_quickstart_harnesses(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(vec!["codex".to_string()]);
    }
    if trimmed == "none" {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut unknown = Vec::new();
    for item in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if !KNOWN_HARNESSES.contains(&item) {
            unknown.push(item.to_string());
        } else if !out.iter().any(|existing| existing == item) {
            out.push(item.to_string());
        }
    }
    if !unknown.is_empty() {
        return Err(format!("unknown harness: {}", unknown.join(", ")));
    }
    Ok(out)
}

fn resolve_quickstart_owner(
    harnesses: &[String],
    override_owner: Option<&str>,
) -> Result<String, String> {
    if let Some(o) = override_owner {
        let trimmed = o.trim();
        if trimmed == "this-repo" || harnesses.iter().any(|h| h == trimmed) {
            return Ok(trimmed.to_string());
        }
        return Err(format!(
            "invalid --owner {trimmed:?}: must be 'this-repo' or one of --harnesses"
        ));
    }
    if harnesses.iter().any(|h| h == "openclaw") {
        return Ok("openclaw".to_string());
    }
    Ok("this-repo".to_string())
}

fn quickstart_local_notes() -> Vec<&'static str> {
    vec![
        ".brigade/ stores local config, receipts, scans, reports, waivers, and run artifacts.",
        "Generated harness projections and handoff inboxes are local ignored state.",
        "Brigade does not start daemons, activate hooks (the pre-push hook file ships inactive), publish, push, tag, or mutate remotes from quickstart.",
    ]
}

fn quickstart_next_commands(harnesses: &[String], dry_run: bool) -> Vec<String> {
    if dry_run {
        return vec!["rerun without --dry-run after reviewing planned writes".to_string()];
    }
    let mut commands = vec![
        "brigade operator doctor --target . --profile local-operator".to_string(),
        "brigade tools list --target .".to_string(),
        "brigade skills doctor --target .".to_string(),
        "brigade mcp init --target .".to_string(),
        "brigade mcp sync --write --target .".to_string(),
        "brigade security scan --target . --output-dir .brigade/security/latest".to_string(),
    ];
    for h in harnesses {
        if writer_inbox(h).is_some() {
            commands.push(format!(
                "brigade operator verify-harness --target . --harness {h}"
            ));
        }
    }
    if harnesses.iter().any(|h| h == "claude") {
        commands.push(
            "brigade work hooks install --scope user  # once per machine: every repo the agent opens self-wires"
                .to_string(),
        );
    }
    commands
}

fn quickstart_issue_report(payload: &Value) -> Value {
    let mut summaries = Vec::new();
    for step in payload
        .get("steps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let mut item = Map::new();
        item.insert(
            "id".to_string(),
            step.get("id").cloned().unwrap_or(Value::Null),
        );
        item.insert(
            "status".to_string(),
            step.get("status").cloned().unwrap_or(Value::Null),
        );
        item.insert(
            "return_code".to_string(),
            step.get("return_code").cloned().unwrap_or(Value::Null),
        );
        if let Some(po) = step.get("payload").and_then(Value::as_object) {
            let ps = po
                .get("status")
                .or_else(|| po.get("ready"))
                .cloned()
                .unwrap_or(Value::Null);
            item.insert("payload_status".to_string(), ps);
            if let Some(top) = po.get("top_issue").and_then(Value::as_object) {
                item.insert(
                    "top_issue".to_string(),
                    json!({
                        "name": top.get("name"),
                        "detail": top.get("detail"),
                    }),
                );
            }
        }
        summaries.push(Value::Object(item));
    }
    json!({
        "brigade_version": env!("CARGO_PKG_VERSION"),
        "status": payload.get("status"),
        "depth": payload.get("depth"),
        "harnesses": payload.get("harnesses"),
        "dry_run": payload.get("dry_run"),
        "steps": summaries,
    })
}

fn run_quickstart_care_step(target: &Path, enabled: bool, dry_run: bool) -> (Value, Vec<String>) {
    use crate::commands::care::{CareArgs, CareBackend, CareCommand, CareInstallArgs};
    let cmd = format!("brigade care install --target {}", target.display());
    if !enabled {
        return (
            json!({
                "id": "care-schedule",
                "status": "skipped",
                "return_code": 0,
                "care": {
                    "status": "skipped",
                    "reason": "--no-care",
                    "command": cmd,
                },
            }),
            vec![cmd],
        );
    }
    if dry_run {
        return (
            json!({
                "id": "care-schedule",
                "status": "planned",
                "return_code": 0,
                "care": {
                    "status": "dry-run",
                    "command": cmd,
                },
            }),
            Vec::new(),
        );
    }
    let out = crate::commands::care::dispatch(&CareArgs {
        command: CareCommand::Install(CareInstallArgs {
            target: target.to_path_buf(),
            backend: CareBackend::Auto,
            dry_run: false,
            no_enable: false,
            adopt: false,
            json: true,
            entry_ids: Vec::new(),
            schedule_specs: Vec::new(),
            reflect_auto_apply: false,
            scope: None,
        }),
    });
    if out.exit_code == 0 {
        (
            json!({
                "id": "care-schedule",
                "status": "ok",
                "return_code": 0,
                "care": {
                    "status": "installed",
                    "command": cmd,
                },
            }),
            Vec::new(),
        )
    } else {
        let reason = crate::commands::init::extract_care_install_error(
            &out,
            "care schedule install unavailable",
        );
        (
            json!({
                "id": "care-schedule",
                "status": "skipped",
                "return_code": 0,
                "note": format!("care schedule not installed ({reason}); run `{cmd}` later"),
                "follow_ups": [cmd.clone()],
                "care": {
                    "status": "skipped",
                    "reason": reason,
                    "command": cmd,
                },
            }),
            vec![cmd],
        )
    }
}

fn run_quickstart(args: &OperatorQuickstartArgs) -> CommandOutcome {
    let target = resolve(&expand_user(&args.target));
    let selected_harnesses = match parse_quickstart_harnesses(&args.harnesses) {
        Ok(h) => h,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let memory_owner = match resolve_quickstart_owner(&selected_harnesses, args.owner.as_deref()) {
        Ok(o) => o,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };

    let mut steps: Vec<Value> = Vec::new();
    let includes = if args.full && args.depth == DepthChoice::Repo {
        vec!["repo-extras".to_string()]
    } else {
        Vec::new()
    };

    let init_outcome = crate::commands::init::dispatch(&crate::commands::init::InitArgs {
        target: target.clone(),
        force: args.force,
        allow_home: false,
        no_gitignore: false,
        no_wire: false,
        git_exclude: false,
        dry_run: args.dry_run,
        no_care: true,
        json: false,
        profile: None,
        depth: Some(args.depth),
        harnesses: Some(if selected_harnesses.is_empty() {
            "none".to_string()
        } else {
            selected_harnesses.join(",")
        }),
        owner: Some(memory_owner.clone()),
        includes,
        full: args.full,
        off: false,
        strict: false,
        observe: false,
    });
    let init_lines: Vec<String> = init_outcome
        .stdout
        .as_deref()
        .unwrap_or("")
        .lines()
        .map(str::to_string)
        .collect();
    let install_status = if args.dry_run && init_outcome.exit_code == 0 {
        "planned"
    } else if init_outcome.exit_code == 0 {
        "ok"
    } else {
        "error"
    };
    steps.push(json!({
        "id": "brigade-init",
        "status": install_status,
        "return_code": init_outcome.exit_code,
        "output": init_lines,
    }));
    if init_outcome.exit_code != 0 {
        let mut payload = json!({
            "target": target.display().to_string(),
            "depth": args.depth.as_str(),
            "harnesses": selected_harnesses,
            "owner": memory_owner,
            "owner_override": args.owner.is_some(),
            "dry_run": args.dry_run,
            "force": args.force,
            "steps": steps,
            "status": "blocked",
            "next_commands": [format!("brigade doctor --target {}", target.display())],
            "local_only_notes": quickstart_local_notes(),
        });
        let report = quickstart_issue_report(&payload);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("issue_report".to_string(), report);
        }
        return format_quickstart_outcome(&payload, 1, args.json);
    }

    // operator-init: write .brigade/handoff-sources.json and .brigade/operator/config.json
    let selected_inboxes: Vec<(String, String)> = selected_harnesses
        .iter()
        .filter_map(|h| writer_inbox(h).map(|rel| (h.clone(), rel.to_string())))
        .collect();
    let handoff_sources_path = target.join(".brigade/handoff-sources.json");
    let operator_cfg_path = target.join(".brigade/operator/config.json");
    let mut operator_init_rc = 0u8;
    let mut planned_writes = Vec::new();
    let mut written_files = Vec::new();
    if args.dry_run {
        planned_writes.push(json!({
            "path": handoff_sources_path.display().to_string(),
            "action": if handoff_sources_path.exists() && !args.force { "skip" } else { "write" },
        }));
        planned_writes.push(json!({
            "path": operator_cfg_path.display().to_string(),
            "action": if operator_cfg_path.exists() && !args.force { "skip" } else { "write" },
        }));
    } else {
        if !handoff_sources_path.exists() || args.force {
            let sources: Vec<Value> = selected_inboxes
                .iter()
                .map(|(h, rel)| json!({"path": rel, "harness": h}))
                .collect();
            let hs = json!({"version": 1, "sources": sources});
            if write_confined_file(
                &target,
                &[".brigade", "handoff-sources.json"],
                &format!("{}\n", json_pretty(&hs)),
            )
            .is_ok()
            {
                written_files.push(handoff_sources_path.display().to_string());
            } else {
                operator_init_rc = 1;
            }
        }
        if !operator_cfg_path.exists() || args.force {
            let cfg = json!({"version": 1, "profile": "local-operator"});
            if write_confined_file(
                &target,
                &[".brigade", "operator", "config.json"],
                &format!("{}\n", json_pretty(&cfg)),
            )
            .is_ok()
            {
                written_files.push(operator_cfg_path.display().to_string());
            } else {
                operator_init_rc = 1;
            }
        }
    }
    steps.push(json!({
        "id": "operator-init",
        "status": if args.dry_run && operator_init_rc == 0 {
            "planned"
        } else if operator_init_rc == 0 {
            "ok"
        } else {
            "error"
        },
        "return_code": operator_init_rc,
        "payload": {
            "profile": "local-operator",
            "planned_writes": planned_writes,
            "written": written_files,
        },
    }));

    // portable-bootstrap
    let run_portable = args.full
        || args.depth == DepthChoice::Workspace
        || args.tool_pack.is_some()
        || args.skill_pack.is_some();
    let portable_rc = if run_portable {
        let (rc, portable_payload) = packs::bootstrap_portable(
            &target,
            args.tool_pack.as_deref(),
            args.skill_pack.as_deref(),
            args.dry_run,
            args.force,
        );
        let portable_status = if args.dry_run && rc == 0 {
            "planned"
        } else if rc == 0 {
            "ok"
        } else {
            "error"
        };
        steps.push(json!({
            "id": "portable-bootstrap",
            "status": portable_status,
            "return_code": rc,
            "payload": portable_payload,
        }));
        rc
    } else {
        steps.push(json!({
            "id": "portable-bootstrap",
            "status": "skipped",
            "return_code": 0,
            "reason": "minimal install; pass --full to project the default tool packs",
        }));
        0
    };

    // mcp-init
    let mcp_catalog = target.join(".brigade/mcp.json");
    if args.dry_run {
        steps.push(json!({
            "id": "mcp-init",
            "status": "planned",
            "return_code": 0,
            "planned_writes": [{
                "path": mcp_catalog.display().to_string(),
                "action": if mcp_catalog.exists() { "skip" } else { "write" },
            }],
            "next_command": "brigade mcp init --target .",
        }));
    } else if mcp_catalog.exists() && !args.force {
        steps.push(json!({
            "id": "mcp-init",
            "status": "skipped",
            "return_code": 0,
            "payload": {"path": mcp_catalog.display().to_string(), "status": "exists"},
        }));
    } else {
        let mcp_doc = json!({"version": 1, "servers": {}});
        let rc = if write_confined_file(
            &target,
            &[".brigade", "mcp.json"],
            &format!("{}\n", json_pretty(&mcp_doc)),
        )
        .is_ok()
        {
            0
        } else {
            1
        };
        steps.push(json!({
            "id": "mcp-init",
            "status": if rc == 0 { "ok" } else { "error" },
            "return_code": rc,
            "payload": {"path": mcp_catalog.display().to_string(), "status": if rc == 0 { "created" } else { "error" }},
        }));
    }

    // dogfood-init
    let dogfood_cfg = target.join(".brigade/dogfood.toml");
    if args.dry_run {
        steps.push(json!({
            "id": "dogfood-init",
            "status": "planned",
            "return_code": 0,
            "next_command": "brigade dogfood init --target .",
        }));
    } else if dogfood_cfg.exists() && !args.force {
        steps.push(json!({
            "id": "dogfood-init",
            "status": "skipped",
            "return_code": 0,
        }));
    } else {
        let artifacts_dir = target.join(".brigade").join("runs");
        let handoff_inbox = target.join(".codex").join("memory-handoffs");
        let mut dogfood_body = String::new();
        for (k, v) in [
            ("target", target.display().to_string()),
            ("artifacts_dir", artifacts_dir.display().to_string()),
            ("agent_cli", "codex".to_string()),
        ] {
            let escaped = serde_json::to_string(&v).unwrap_or_else(|_| format!("\"{v}\""));
            dogfood_body.push_str(&format!("{k} = {escaped}\n"));
        }
        dogfood_body.push_str("handoff = true\n");
        let inbox_str = handoff_inbox.display().to_string();
        let inbox_escaped =
            serde_json::to_string(&inbox_str).unwrap_or_else(|_| format!("\"{inbox_str}\""));
        dogfood_body.push_str(&format!("handoff_inbox = {inbox_escaped}\n"));
        dogfood_body.push_str("inspect = true\n");
        dogfood_body.push_str("native_read_only_sandbox = false\n");
        dogfood_body.push_str("timeout_seconds = 600.0\n");
        let rc =
            if write_confined_file(&target, &[".brigade", "dogfood.toml"], &dogfood_body).is_ok() {
                0
            } else {
                1
            };
        steps.push(json!({
            "id": "dogfood-init",
            "status": if rc == 0 { "ok" } else { "error" },
            "return_code": rc,
            "output": [format!("wrote {}", dogfood_cfg.display())],
        }));
    }

    // care-schedule
    let (care_step, care_follow_ups) =
        run_quickstart_care_step(&target, !args.no_care, args.dry_run);
    steps.push(care_step);

    // verify-<harness>
    let mut recoveries: Vec<String> = Vec::new();
    for harness in &selected_harnesses {
        if writer_inbox(harness).is_none() {
            if !args.dry_run {
                steps.push(json!({
                    "id": format!("verify-{harness}"),
                    "status": "skipped",
                    "reason": "no Brigade handoff writer inbox for this harness",
                }));
            }
            continue;
        }
        if args.dry_run {
            steps.push(json!({
                "id": format!("verify-{harness}"),
                "status": "planned",
                "return_code": 0,
                "next_command": format!(
                    "brigade operator verify-harness --harness {harness} --target {}",
                    target.display()
                ),
            }));
        } else {
            let v_out = run_verify_harness(&target, harness, true);
            let v_json: Value = v_out
                .stdout
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_else(|| json!({}));
            let mut step = Map::new();
            step.insert("id".to_string(), Value::String(format!("verify-{harness}")));
            step.insert(
                "status".to_string(),
                Value::String(if v_out.exit_code == 0 { "ok" } else { "warn" }.to_string()),
            );
            step.insert("return_code".to_string(), json!(v_out.exit_code));
            let warnings = v_json
                .get("warning_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if v_out.exit_code == 0 && warnings > 0 {
                step.insert("advisory_count".to_string(), json!(warnings));
                step.insert(
                    "advisory_next_command".to_string(),
                    Value::String(format!(
                        "brigade operator verify-harness --harness {harness} --target ."
                    )),
                );
            }
            if v_out.exit_code != 0 {
                if let Some(nc) = v_json
                    .get("next_command")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    step.insert(
                        "recovery_command".to_string(),
                        Value::String(nc.to_string()),
                    );
                    if !recoveries.iter().any(|r| r == nc) {
                        recoveries.push(nc.to_string());
                    }
                }
            }
            step.insert("payload".to_string(), v_json);
            steps.push(Value::Object(step));
        }
    }

    let ok = if args.dry_run {
        init_outcome.exit_code == 0 && operator_init_rc == 0 && portable_rc == 0
    } else {
        steps.iter().all(|s| {
            let st = s.get("status").and_then(Value::as_str).unwrap_or("");
            if matches!(st, "skipped" | "planned") {
                true
            } else {
                s.get("return_code").and_then(Value::as_u64).unwrap_or(0) == 0
            }
        })
    };

    let mut next_commands = Vec::new();
    if !args.dry_run && !ok {
        for r in recoveries {
            if !next_commands.contains(&r) {
                next_commands.push(r);
            }
        }
    }
    for c in quickstart_next_commands(&selected_harnesses, args.dry_run) {
        if !next_commands.contains(&c) {
            next_commands.push(c);
        }
    }
    if !args.dry_run {
        for f in care_follow_ups {
            if !next_commands.contains(&f) {
                next_commands.push(f);
            }
        }
    }

    let mut payload = json!({
        "target": target.display().to_string(),
        "depth": args.depth.as_str(),
        "harnesses": selected_harnesses,
        "owner": memory_owner,
        "owner_override": args.owner.is_some(),
        "dry_run": args.dry_run,
        "force": args.force,
        "steps": steps,
        "status": if ok { "ok" } else { "warn" },
        "next_commands": next_commands,
        "local_only_notes": quickstart_local_notes(),
    });
    if !args.dry_run {
        let mode = crate::work_mode::resolve_mode(&target);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "work_mode".to_string(),
                Value::String(mode.as_str().to_string()),
            );
        }
    }
    let report = quickstart_issue_report(&payload);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("issue_report".to_string(), report);
    }
    format_quickstart_outcome(&payload, if ok { 0 } else { 1 }, args.json)
}

fn format_quickstart_outcome(payload: &Value, exit_code: u8, json_output: bool) -> CommandOutcome {
    if json_output {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(payload)),
            stderr: None,
        };
    }
    let mut lines = vec![
        format!(
            "operator quickstart: {}",
            payload.get("target").and_then(Value::as_str).unwrap_or("")
        ),
        format!(
            "status: {}",
            payload.get("status").and_then(Value::as_str).unwrap_or("")
        ),
        format!(
            "depth: {}",
            payload.get("depth").and_then(Value::as_str).unwrap_or("")
        ),
    ];
    for step in payload
        .get("steps")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        lines.push(format!(
            "- {}: {}",
            step.get("id").and_then(Value::as_str).unwrap_or(""),
            step.get("status").and_then(Value::as_str).unwrap_or("")
        ));
    }
    if let Some(first_next) = payload
        .get("next_commands")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
    {
        lines.push(format!("next: {first_next}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}
