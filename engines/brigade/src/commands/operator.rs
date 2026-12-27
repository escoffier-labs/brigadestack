//! `brigade operator` CLI subcommand group.
//!
//! Ports the operator guide, status, doctor, verify-harness, checkup, adopt
//! (`plan`, `capture`), surfaces (`capture`, `list`, `doctor`, `review`,
//! `reviews`), and migration (`status`, `doctor`) commands from
//! `src/brigade/cli/operator.py` and `src/brigade/operator_cmd/`.
//!
//! Explicit residuals that still require Python-only subsystems (`sync-tools`,
//! `sync-mcp`, `quickstart`, `adopt import-issues`, `surfaces import-issues`,
//! `migration import-issues`, `migration consolidate`) preserve their exact
//! clap flags/help and return `CommandOutcome::not_ported(...)` (exit 3).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use brigade_memory::fsio::resolve;
use brigade_memory::handoff::inspect as handoff_inspect;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::doctor::{DoctorArgs, DoctorHarness, dispatch as doctor_dispatch};
use crate::commands::init::{DepthChoice, KNOWN_HARNESSES, harness_skill_base, writer_inbox};
use crate::commands::operator_surfaces::{
    local_operator_config_paths, read_work_inbox_imports, run_adopt_capture, run_adopt_plan,
    run_migration_doctor, run_migration_status, run_surfaces_capture, run_surfaces_doctor,
    run_surfaces_list, run_surfaces_review, run_surfaces_reviews,
};
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};
use crate::hooks::install::load_workspace_config;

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
    #[value(name = "fast")]
    Fast,
    #[value(name = "core")]
    Core,
    #[value(name = "full")]
    Full,
    #[value(name = "dogfood")]
    Dogfood,
    #[value(name = "loop")]
    Loop,
}

impl CheckupPreset {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EvidenceLoop => "evidence-loop",
            Self::Fast => "fast",
            Self::Core => "core",
            Self::Full => "full",
            Self::Dogfood => "dogfood",
            Self::Loop => "loop",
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
    #[arg(long, value_enum, default_value_t = DepthChoice::Workspace)]
    pub depth: DepthChoice,
    /// Comma-separated harness ids, or 'none'.
    #[arg(long)]
    pub harnesses: Option<String>,
    /// Override canonical memory owner.
    #[arg(long)]
    pub owner: Option<String>,
    /// Optional curated tool pack to initialize.
    #[arg(long = "tool-pack")]
    pub tool_pack: Option<String>,
    /// Optional curated skill pack to wire.
    #[arg(long = "skill-pack")]
    pub skill_pack: Option<String>,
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
            OperatorAdoptCommand::ImportIssues(_) => {
                CommandOutcome::not_ported("operator adopt import-issues")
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
            OperatorSurfacesCommand::ImportIssues(_) => {
                CommandOutcome::not_ported("operator surfaces import-issues")
            }
            OperatorSurfacesCommand::Unported(rest) => {
                not_ported_subcommand("operator surfaces", rest)
            }
        },
        OperatorCommand::Migration(m) => match &m.command {
            OperatorMigrationCommand::Status(s) => run_migration_status(&s.target, s.json),
            OperatorMigrationCommand::Doctor(d) => run_migration_doctor(&d.target, d.json),
            OperatorMigrationCommand::ImportIssues(_) => {
                CommandOutcome::not_ported("operator migration import-issues")
            }
            OperatorMigrationCommand::Consolidate(_) => {
                CommandOutcome::not_ported("operator migration consolidate")
            }
            OperatorMigrationCommand::Unported(rest) => {
                not_ported_subcommand("operator migration", rest)
            }
        },
        OperatorCommand::SyncTools(_) => CommandOutcome::not_ported("operator sync-tools"),
        OperatorCommand::SyncMcp(_) => CommandOutcome::not_ported("operator sync-mcp"),
        OperatorCommand::Quickstart(_) => CommandOutcome::not_ported("operator quickstart"),
        OperatorCommand::Unported(rest) => not_ported_subcommand("operator", rest),
    }
}

fn resolve_target(raw: &Path) -> PathBuf {
    resolve(&expand_user(raw))
}

fn guide_payload(profile: OperatorProfile) -> Value {
    match profile {
        OperatorProfile::LocalOperator => json!({
            "profile": "local-operator",
            "title": "Brigade Local Operator Guide",
            "summary": "General-purpose local operator posture: Brigade manages handoffs, work ledger, reviews, backups, security checks, and repo fleet health without private org or internal dogfood coupling.",
            "workflow": [
                {
                    "id": "init",
                    "title": "Initialize local workspace or repo",
                    "commands": [
                        "brigade init --target <workspace> --depth workspace --harnesses claude,codex",
                        "brigade handoff sources init --target <workspace>",
                        "brigade repos init --target <workspace>",
                        "brigade tools init --target <workspace>",
                        "brigade security init --target <workspace>",
                    ],
                },
                {
                    "id": "morning-loop",
                    "title": "Review pending work and health",
                    "commands": [
                        "brigade operator status --target <workspace> --profile local-operator",
                        "brigade handoff doctor --target <workspace>",
                        "brigade work brief --target <workspace>",
                        "brigade work review list --target <workspace>",
                        "brigade repos doctor --target <workspace>",
                    ],
                },
                {
                    "id": "maintenance",
                    "title": "Run read-only checks before mutating anything",
                    "commands": [
                        "brigade tools doctor --target <workspace>",
                        "brigade security doctor --target <workspace>",
                        "brigade work backup list --target <workspace>",
                        "brigade operator doctor --target <workspace> --profile local-operator",
                    ],
                },
            ],
            "boundaries": [
                "Read-only by default: status, guide, and doctor never install daemons, activate hooks, or mutate git remotes.",
                "Tool and skill installs require explicit opt-in commands.",
                "Private data stays in local workspace config under .brigade/ and out of tracked public files.",
            ],
        }),
        OperatorProfile::InternalDogfood => json!({
            "profile": "internal-dogfood",
            "title": "Brigade Internal Dogfood Operator Guide",
            "summary": "Internal dogfooding posture for an operator running Brigade alongside existing harnesses, local dogfood configs, handoff inboxes, work ledger, and fleet checks.",
            "workflow": [
                {
                    "id": "bootstrap",
                    "title": "Initialize operator workspace and dogfood config",
                    "commands": [
                        "brigade init --target <workspace> --depth workspace --harnesses claude,codex",
                        "brigade dogfood init --target <workspace>",
                        "brigade handoff sources init --target <workspace>",
                        "brigade tools init --target <workspace>",
                    ],
                },
                {
                    "id": "daily-check",
                    "title": "Inspect health, handoffs, and work queue",
                    "commands": [
                        "brigade operator status --target <workspace> --profile internal-dogfood",
                        "brigade operator doctor --target <workspace> --profile internal-dogfood",
                        "brigade handoff doctor --target <workspace>",
                        "brigade work brief --target <workspace>",
                    ],
                },
                {
                    "id": "adoption",
                    "title": "Track migration from external schedulers and process managers",
                    "commands": [
                        "brigade operator adopt plan --target <workspace> --json",
                        "brigade operator surfaces capture --target <workspace> --json",
                        "brigade operator migration status --target <workspace> --json",
                    ],
                },
            ],
            "boundaries": [
                "Read-only by default: status, guide, and doctor never install daemons, activate hooks, or mutate git remotes.",
                "Internal dogfood config lives in local .brigade/dogfood.toml and stays untracked.",
                "External scheduler and process surfaces are captured as redacted counts and fingerprints only.",
            ],
        }),
    }
}

fn run_guide(profile: OperatorProfile, json_output: bool) -> CommandOutcome {
    let payload = guide_payload(profile);
    if json_output {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![
        payload
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        format!("profile: {}", profile.as_str()),
        String::new(),
        payload
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        String::new(),
        "workflow:".to_string(),
    ];
    if let Some(steps) = payload.get("workflow").and_then(Value::as_array) {
        for step in steps {
            lines.push(format!(
                "- {} ({})",
                step.get("title").and_then(Value::as_str).unwrap_or(""),
                step.get("id").and_then(Value::as_str).unwrap_or("")
            ));
            if let Some(cmds) = step.get("commands").and_then(Value::as_array) {
                for cmd in cmds {
                    if let Some(s) = cmd.as_str() {
                        lines.push(format!("  - {s}"));
                    }
                }
            }
        }
    }
    lines.push(String::new());
    lines.push("boundaries:".to_string());
    if let Some(bounds) = payload.get("boundaries").and_then(Value::as_array) {
        for b in bounds {
            if let Some(s) = b.as_str() {
                lines.push(format!("- {s}"));
            }
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn count_work_tasks_and_imports(target: &Path) -> (usize, usize) {
    let tasks_path = target.join(".brigade/work/tasks.json");
    let pending_tasks = fs::read_to_string(&tasks_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|val| val.get("tasks").and_then(Value::as_array).cloned())
        .map(|arr| {
            arr.iter()
                .filter(|t| {
                    t.get("status").and_then(Value::as_str).unwrap_or("pending") == "pending"
                })
                .count()
        })
        .unwrap_or(0);

    let pending_imports = read_work_inbox_imports(target)
        .iter()
        .filter(|i| i.get("status").and_then(Value::as_str).unwrap_or("pending") == "pending")
        .count();

    (pending_tasks, pending_imports)
}

fn status_payload(target: &Path, profile: OperatorProfile) -> Value {
    let include_dogfood = profile == OperatorProfile::InternalDogfood;
    let config_rows: Vec<Value> = local_operator_config_paths(target, include_dogfood)
        .into_iter()
        .map(|(name, path)| {
            json!({
                "name": name,
                "path": path.to_string_lossy(),
                "exists": path.exists(),
            })
        })
        .collect();
    let present_configs = config_rows
        .iter()
        .filter(|r| r.get("exists").and_then(Value::as_bool).unwrap_or(false))
        .count();

    let (pending_tasks, pending_imports) = count_work_tasks_and_imports(target);
    let handoff_health = handoff_inspect(target, None);
    let (handoff_ready, handoff_pending, handoff_issues) = match handoff_health {
        Ok(report) => {
            let ready = report.failures.is_empty();
            let issues = report.failures.len() + report.warnings.len();
            let pending = report.lint.len();
            (ready, pending, issues)
        }
        Err(_) => (false, 0, 1),
    };

    let mut configured_harnesses: Vec<String> = Vec::new();
    let mut configured_depth: Option<String> = None;
    let mut configured_owner: Option<String> = None;
    if let Ok(Some(cfg)) = load_workspace_config(target) {
        if !cfg.depth.is_empty() {
            configured_depth = Some(cfg.depth);
        }
        if !cfg.owner.is_empty() {
            configured_owner = Some(cfg.owner);
        }
        configured_harnesses = cfg.harnesses;
    }

    let mut next_commands = Vec::new();
    if !target.join(".brigade/config.json").exists() {
        next_commands
            .push("brigade init --target . --depth workspace --harnesses claude,codex".to_string());
    }
    if include_dogfood && !target.join(".brigade/dogfood.toml").exists() {
        next_commands.push("brigade dogfood init --target .".to_string());
    }
    if !target.join(".brigade/handoff-sources.json").exists() {
        next_commands.push("brigade handoff sources init --target .".to_string());
    }
    if next_commands.is_empty() {
        next_commands.push(format!(
            "brigade operator doctor --target . --profile {}",
            profile.as_str()
        ));
    }

    json!({
        "target": target.to_string_lossy(),
        "profile": profile.as_str(),
        "workspace": {
            "brigade_root_exists": target.join(".brigade").exists(),
            "config_exists": target.join(".brigade/config.json").exists(),
            "depth": configured_depth,
            "owner": configured_owner,
            "harnesses": configured_harnesses,
        },
        "configs": {
            "present_count": present_configs,
            "total_count": config_rows.len(),
            "items": config_rows,
        },
        "work": {
            "pending_task_count": pending_tasks,
            "pending_import_count": pending_imports,
        },
        "handoff": {
            "ready": handoff_ready,
            "pending_count": handoff_pending,
            "issue_count": handoff_issues,
        },
        "next_commands": next_commands,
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
    if json_output {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![
        format!("operator status: {}", target.display()),
        format!("profile: {}", profile.as_str()),
        format!(
            "brigade_config: {}",
            if payload
                .pointer("/workspace/config_exists")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "present"
            } else {
                "missing"
            }
        ),
        format!(
            "configs: {}/{}",
            payload
                .pointer("/configs/present_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            payload
                .pointer("/configs/total_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "work: pending_tasks={} pending_imports={}",
            payload
                .pointer("/work/pending_task_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            payload
                .pointer("/work/pending_import_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "handoff: ready={} pending={} issues={}",
            if payload
                .pointer("/handoff/ready")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "yes"
            } else {
                "no"
            },
            payload
                .pointer("/handoff/pending_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            payload
                .pointer("/handoff/issue_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
    ];
    if let Some(cmds) = payload.get("next_commands").and_then(Value::as_array) {
        if !cmds.is_empty() {
            lines.push("next:".to_string());
            for cmd in cmds {
                if let Some(s) = cmd.as_str() {
                    lines.push(format!("- {s}"));
                }
            }
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn doctor_payload(target: &Path, profile: OperatorProfile) -> (Value, u8) {
    let mut checks = Vec::new();
    let mut fail_count = 0usize;
    let mut warn_count = 0usize;

    let mut push_check = |name: &str, status: &str, detail: String, next: Option<&str>| {
        if status == "fail" {
            fail_count += 1;
        } else if status == "warn" {
            warn_count += 1;
        }
        let mut obj = Map::new();
        obj.insert("name".to_string(), json!(name));
        obj.insert("status".to_string(), json!(status));
        obj.insert("detail".to_string(), json!(detail));
        if let Some(cmd) = next {
            obj.insert("suggested_next_command".to_string(), json!(cmd));
        }
        checks.push(Value::Object(obj));
    };

    let config_path = target.join(".brigade/config.json");
    if config_path.is_file() {
        match load_workspace_config(target) {
            Ok(Some(_)) => push_check(
                "brigade_config",
                "ok",
                ".brigade/config.json is present and valid JSON".to_string(),
                None,
            ),
            Ok(None) => push_check(
                "brigade_config",
                "fail",
                ".brigade/config.json is missing".to_string(),
                Some("brigade init --target . --depth workspace --harnesses claude,codex"),
            ),
            Err(err) => push_check(
                "brigade_config",
                "fail",
                format!(".brigade/config.json is invalid: {err}"),
                Some("brigade init --target . --depth workspace --harnesses claude,codex"),
            ),
        }
    } else {
        push_check(
            "brigade_config",
            "fail",
            ".brigade/config.json is missing".to_string(),
            Some("brigade init --target . --depth workspace --harnesses claude,codex"),
        );
    }

    if profile == OperatorProfile::InternalDogfood {
        let dogfood_present = target.join(".brigade/dogfood.toml").is_file();
        let codex_present = find_on_path("codex").is_some();
        if dogfood_present && codex_present {
            push_check(
                "dogfood_not_ready",
                "ok",
                ".brigade/dogfood.toml and codex binary are present".to_string(),
                None,
            );
        } else {
            let detail = match (dogfood_present, codex_present) {
                (false, false) => "dogfood config and codex binary missing",
                (false, true) => ".brigade/dogfood.toml is missing for internal-dogfood profile",
                (true, false) => "codex binary not found on PATH for internal-dogfood profile",
                (true, true) => unreachable!(),
            };
            push_check(
                "dogfood_not_ready",
                "fail",
                detail.to_string(),
                Some("brigade operator status --profile internal-dogfood --target ."),
            );
        }
    }

    let handoff_sources = target.join(".brigade/handoff-sources.json");
    if handoff_sources.is_file() {
        push_check(
            "handoff_sources",
            "ok",
            ".brigade/handoff-sources.json is present".to_string(),
            None,
        );
    } else {
        push_check(
            "handoff_sources",
            "warn",
            ".brigade/handoff-sources.json is missing".to_string(),
            Some("brigade handoff sources init --target ."),
        );
    }

    let surface_latest = target.join(".brigade/operator/surfaces/latest.json");
    if surface_latest.is_file() {
        push_check(
            "operator_surfaces_capture",
            "ok",
            ".brigade/operator/surfaces/latest.json is present".to_string(),
            None,
        );
    } else {
        push_check(
            "operator_surfaces_capture",
            "warn",
            "no redacted operator surface capture exists yet".to_string(),
            Some("brigade operator surfaces capture --target . --json"),
        );
    }

    let ready = fail_count == 0;
    let next_command = checks
        .iter()
        .find(|c| c.get("status").and_then(Value::as_str) != Some("ok"))
        .and_then(|c| c.get("suggested_next_command").and_then(Value::as_str))
        .unwrap_or("brigade operator status --target .")
        .to_string();

    let payload = json!({
        "target": target.to_string_lossy(),
        "profile": profile.as_str(),
        "ready": ready,
        "fail_count": fail_count,
        "warn_count": warn_count,
        "issue_count": fail_count + warn_count,
        "checks": checks,
        "next_command": next_command,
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
            "fails: {} warns: {}",
            payload
                .get("fail_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            payload
                .get("warn_count")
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
    if let Some(checks) = payload.get("checks").and_then(Value::as_array) {
        for c in checks {
            lines.push(format!(
                "- [{}] {}: {}",
                c.get("status").and_then(Value::as_str).unwrap_or(""),
                c.get("name").and_then(Value::as_str).unwrap_or(""),
                c.get("detail").and_then(Value::as_str).unwrap_or("")
            ));
        }
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn harness_skill_root(target: &Path, harness: &str) -> PathBuf {
    target.join(harness_skill_base(harness).unwrap_or(".agents/skills"))
}

fn run_verify_harness(target_raw: &Path, harness: &str, json_output: bool) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }

    let mut checks = Vec::new();
    let mut fail_count = 0usize;
    let mut warn_count = 0usize;
    let mut push_check = |name: &str, status: &str, detail: String| {
        if status == "fail" {
            fail_count += 1;
        } else if status == "warn" {
            warn_count += 1;
        }
        checks.push(json!({
            "name": name,
            "status": status,
            "detail": detail,
        }));
    };

    match load_workspace_config(&target) {
        Ok(Some(cfg)) => {
            if cfg.harnesses.iter().any(|h| h == harness) {
                push_check(
                    "workspace_config",
                    "ok",
                    format!("{harness} is listed in .brigade/config.json"),
                );
            } else {
                push_check(
                    "workspace_config",
                    "warn",
                    format!("{harness} is not listed in .brigade/config.json"),
                );
            }
        }
        Ok(None) => push_check(
            "workspace_config",
            "fail",
            ".brigade/config.json is missing".to_string(),
        ),
        Err(err) => push_check(
            "workspace_config",
            "fail",
            format!(".brigade/config.json is unreadable: {err}"),
        ),
    }

    let skill_root = harness_skill_root(&target, harness);
    let skill_count = fs::read_dir(&skill_root)
        .ok()
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| e.path().join("SKILL.md").is_file())
                .count()
        })
        .unwrap_or(0);
    if skill_count > 0 {
        push_check(
            "skills",
            "ok",
            format!(
                "{skill_count} SKILL.md file(s) wired under {}",
                skill_root.display()
            ),
        );
    } else {
        push_check(
            "skills",
            "warn",
            format!("no SKILL.md files found under {}", skill_root.display()),
        );
    }

    if let Some(inbox_rel) = writer_inbox(harness) {
        let inbox_path = target.join(inbox_rel);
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
                                format!(
                                    "{inbox_rel} is not watched by .brigade/handoff-sources.json"
                                ),
                            );
                        }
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
            }
            Err(err) => push_check(
                "handoff_inbox_known",
                "fail",
                format!("unable to inspect handoffs: {err}"),
            ),
        }
    }

    if harness == "claude" {
        let configured = fs::read_to_string(target.join(".claude/settings.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v.get("hooks").and_then(Value::as_object).cloned())
            .is_some_and(|hooks| !hooks.is_empty());
        if configured {
            push_check(
                "hooks",
                "ok",
                "Claude project hooks are configured in .claude/settings.json".to_string(),
            );
        } else {
            push_check(
                "hooks",
                "warn",
                "Claude project hooks are not configured in .claude/settings.json".to_string(),
            );
        }
    } else if harness == "cursor" {
        let configured = fs::read_to_string(target.join(".cursor/hooks.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|v| v.get("hooks").and_then(Value::as_object).cloned())
            .is_some_and(|hooks| !hooks.is_empty());
        if configured {
            push_check(
                "hooks",
                "ok",
                "Cursor project hooks are configured in .cursor/hooks.json".to_string(),
            );
        } else {
            push_check(
                "hooks",
                "warn",
                "Cursor project hooks are not configured in .cursor/hooks.json".to_string(),
            );
        }
    }

    let ready = fail_count == 0;
    let exit_code = if ready { 0 } else { 1 };
    let payload = json!({
        "target": target.to_string_lossy(),
        "harness": harness,
        "ready": ready,
        "fail_count": fail_count,
        "warn_count": warn_count,
        "checks": checks,
    });
    if json_output {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let mut lines = vec![
        format!("operator verify-harness: {} ({harness})", target.display()),
        format!("ready: {}", if ready { "yes" } else { "no" }),
        format!("fails: {fail_count} warns: {warn_count}"),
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
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

const CHECKUP_SURFACES: [(&str, &str); 10] = [
    ("doctor", "Workspace layout, hooks, and config checks"),
    ("operator", "Operator profile readiness checks"),
    ("handoff", "Handoff inbox coverage and pending lint health"),
    ("tools", "Local tool registry (.brigade/tools.toml) status"),
    ("skills", "Wired harness SKILL.md integrity"),
    ("security", "Local security baseline and latest receipt"),
    ("work", "Work ledger tasks and verification receipts"),
    ("graph", "Code graph engine and workspace index"),
    ("ledger", "Evidence ledger engine and run records"),
    ("outcome", "Recent run context-eval hit rate and precision"),
];

const CHECKUP_DEFAULT_SURFACES: [&str; 6] = [
    "doctor", "operator", "handoff", "tools", "skills", "security",
];
const CHECKUP_OPTIONAL_SURFACES: [&str; 4] = ["work", "graph", "ledger", "outcome"];

fn preset_surfaces(preset: CheckupPreset) -> &'static [&'static str] {
    match preset {
        CheckupPreset::EvidenceLoop => &["work", "graph", "ledger"],
        CheckupPreset::Fast => &["doctor", "operator"],
        CheckupPreset::Core => &["doctor", "operator", "handoff", "work"],
        CheckupPreset::Full => &[
            "doctor", "operator", "handoff", "tools", "skills", "security", "work", "graph",
            "ledger", "outcome",
        ],
        CheckupPreset::Dogfood => &["doctor", "operator", "handoff", "work", "graph", "ledger"],
        CheckupPreset::Loop => &["graph", "ledger", "outcome"],
    }
}

fn find_on_path(binary: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn run_single_checkup_surface(target: &Path, profile: OperatorProfile, surface: &str) -> Value {
    let started = Instant::now();
    let (command, ready, exit_code, issue_count, detail) = match surface {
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
                })
                .unwrap_or(if ready { 0 } else { 1 });
            (
                "brigade doctor --target <target> --json",
                ready,
                out.exit_code,
                issues,
                None,
            )
        }
        "operator" => {
            let (payload, code) = doctor_payload(target, profile);
            let issues = payload
                .get("issue_count")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize;
            (
                "brigade operator doctor --target <target> --json",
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
                    "brigade handoff doctor --target <target> --json",
                    fail_count == 0,
                    if fail_count == 0 { 0 } else { 1 },
                    issue_count,
                    None,
                )
            }
            Err(err) => (
                "brigade handoff doctor --target <target> --json",
                false,
                1,
                1,
                Some(err.to_string()),
            ),
        },
        "tools" | "skills" | "security" => (
            match surface {
                "tools" => "brigade tools doctor --target <target> --json",
                "skills" => "brigade skills doctor --target <target> --json",
                _ => "brigade security doctor --target <target> --json",
            },
            false,
            crate::EXIT_NOT_PORTED,
            1,
            Some(format!(
                "brigade {surface} doctor is not ported to the Rust CLI yet"
            )),
        ),
        "work" => {
            let verify_dir = target.join(".brigade/work/verify-runs");
            let receipt_count = fs::read_dir(&verify_dir)
                .ok()
                .map(|entries| {
                    entries
                        .filter_map(Result::ok)
                        .filter(|e| e.path().join("receipt.json").is_file())
                        .count()
                })
                .unwrap_or(0);
            let ready = receipt_count > 0;
            (
                "brigade receipts verify --target <target> --json",
                ready,
                if ready { 0 } else { 1 },
                usize::from(!ready),
                Some(if ready {
                    format!("verify_receipts={receipt_count}")
                } else {
                    "no work verify receipts found".to_string()
                }),
            )
        }
        "graph" => {
            let bin = find_on_path("brigade-code-graph").is_some();
            let db = target.join(".brigade/code-graph/code-graph.db").is_file();
            let issues = usize::from(!bin) + usize::from(!db);
            let ready = bin && db;
            (
                "brigade-code-graph status",
                ready,
                if ready { 0 } else { 1 },
                issues,
                Some(format!(
                    "binary={} index={}",
                    if bin { "present" } else { "missing" },
                    if db { "present" } else { "missing" }
                )),
            )
        }
        "ledger" => {
            let bin = find_on_path("brigade-evidence").is_some();
            let runs_dir = target.join(".brigade/runs");
            let run_count = fs::read_dir(&runs_dir)
                .ok()
                .map(|e| e.filter_map(Result::ok).count())
                .unwrap_or(0);
            (
                "brigade-evidence status",
                bin,
                if bin { 0 } else { 1 },
                usize::from(!bin),
                Some(format!(
                    "binary={} runs={run_count}",
                    if bin { "present" } else { "missing" }
                )),
            )
        }
        "outcome" => {
            let runs_dir = target.join(".brigade/runs");
            let mut hit_rates = Vec::new();
            let mut precisions = Vec::new();
            if let Ok(entries) = fs::read_dir(&runs_dir) {
                for entry in entries.filter_map(Result::ok) {
                    let run_json = entry.path().join("run.json");
                    if let Ok(raw) = fs::read_to_string(&run_json) {
                        if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                            if let Some(hr) = val
                                .pointer("/context_eval/brief_hit_rate")
                                .and_then(Value::as_f64)
                            {
                                hit_rates.push(hr);
                            }
                            if let Some(pr) = val
                                .pointer("/context_eval/brief_precision")
                                .and_then(Value::as_f64)
                            {
                                precisions.push(pr);
                            }
                        }
                    }
                }
            }
            let has_metrics = !hit_rates.is_empty() || !precisions.is_empty();
            let summary = if !has_metrics {
                "no context_eval run metrics yet".to_string()
            } else {
                let avg_hr = if hit_rates.is_empty() {
                    0.0
                } else {
                    hit_rates.iter().sum::<f64>() / hit_rates.len() as f64
                };
                let avg_pr = if precisions.is_empty() {
                    0.0
                } else {
                    precisions.iter().sum::<f64>() / precisions.len() as f64
                };
                format!(
                    "runs={} avg_brief_hit_rate={avg_hr:.2} avg_brief_precision={avg_pr:.2}",
                    hit_rates.len().max(precisions.len())
                )
            };
            (
                "brigade outcome summary",
                has_metrics,
                if has_metrics { 0 } else { 1 },
                usize::from(!has_metrics),
                Some(summary),
            )
        }
        _ => ("unknown", false, 2, 1, Some("unknown surface".to_string())),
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
    if let Some(d) = detail {
        obj.insert("detail".to_string(), json!(d));
    }
    Value::Object(obj)
}

fn run_checkup(args: &OperatorCheckupArgs) -> CommandOutcome {
    if args.list_surfaces {
        let surfaces: Vec<Value> = CHECKUP_SURFACES
            .iter()
            .map(|(name, desc)| json!({"name": name, "description": desc}))
            .collect();
        let mut presets = BTreeMap::new();
        for p in [
            CheckupPreset::EvidenceLoop,
            CheckupPreset::Fast,
            CheckupPreset::Core,
            CheckupPreset::Full,
            CheckupPreset::Dogfood,
            CheckupPreset::Loop,
        ] {
            presets.insert(p.as_str(), preset_surfaces(p));
        }
        let surface_names: Vec<&str> = CHECKUP_SURFACES.iter().map(|(n, _)| *n).collect();
        let payload = json!({
            "surface_names": surface_names,
            "default_surfaces": CHECKUP_DEFAULT_SURFACES,
            "optional_surfaces": CHECKUP_OPTIONAL_SURFACES,
            "surfaces": surfaces,
            "presets": presets,
        });
        if args.json {
            return CommandOutcome::ok(json_pretty(&payload));
        }
        let mut lines = vec!["checkup surfaces:".to_string()];
        for (name, desc) in CHECKUP_SURFACES {
            lines.push(format!("- {name}: {desc}"));
        }
        lines.push("presets:".to_string());
        for (name, list) in presets {
            lines.push(format!("- {name}: {}", list.join(", ")));
        }
        return CommandOutcome::ok(lines.join("\n"));
    }

    if args.preset.is_some() && !args.surfaces.is_empty() {
        return CommandOutcome::err(2, "error: --preset cannot be combined with --surface");
    }

    let valid_names: BTreeSet<&str> = CHECKUP_SURFACES.iter().map(|(n, _)| *n).collect();
    let selected: Vec<String> = if !args.surfaces.is_empty() {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for raw in &args.surfaces {
            for part in raw.split(',') {
                let name = part.trim();
                if name.is_empty() {
                    continue;
                }
                if !valid_names.contains(name) {
                    return CommandOutcome::err(
                        2,
                        format!(
                            "error: unknown checkup surface {name:?}; valid: {}",
                            CHECKUP_SURFACES
                                .iter()
                                .map(|(n, _)| *n)
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    );
                }
                if seen.insert(name.to_string()) {
                    out.push(name.to_string());
                }
            }
        }
        out
    } else if let Some(preset) = args.preset {
        preset_surfaces(preset)
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        CHECKUP_DEFAULT_SURFACES
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    };

    let target = resolve_target(&args.target);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }

    let started = Instant::now();
    let results: Vec<Value> = selected
        .iter()
        .map(|s| run_single_checkup_surface(&target, args.profile, s))
        .collect();
    let ready = results
        .iter()
        .all(|r| r.get("ready").and_then(Value::as_bool).unwrap_or(false));
    let total_issues: u64 = results
        .iter()
        .map(|r| r.get("issue_count").and_then(Value::as_u64).unwrap_or(0))
        .sum();
    let elapsed = (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    let payload = json!({
        "target": target.to_string_lossy(),
        "profile": args.profile.as_str(),
        "preset": args.preset.map(|p| p.as_str()),
        "ready": ready,
        "surface_count": results.len(),
        "issue_count": total_issues,
        "elapsed_seconds": elapsed,
        "surfaces": results,
    });
    let exit_code = if ready { 0 } else { 1 };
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
        format!("ready: {}", if ready { "yes" } else { "no" }),
        format!("surfaces: {} issues: {total_issues}", selected.len()),
    ];
    for r in payload
        .get("surfaces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = r.get("name").and_then(Value::as_str).unwrap_or("");
        let ok = r.get("ready").and_then(Value::as_bool).unwrap_or(false);
        let issues = r.get("issue_count").and_then(Value::as_u64).unwrap_or(0);
        let detail = r
            .get("detail")
            .and_then(Value::as_str)
            .map(|d| format!(" ({d})"))
            .unwrap_or_default();
        lines.push(format!(
            "- [{}] {name}: issues={issues}{detail}",
            if ok { "ok" } else { "fail" }
        ));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}
