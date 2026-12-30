//! Target-scoped and operator-scoped checks behind `brigade doctor`.
//!
//! Mirrors `src/brigade/doctor.py`, in Python's order. Every check is read-only and offline.
//! [`DEFERRED`] names what Python also checks and this CLI does not; the report always carries
//! that list, so a clean result is never read as full coverage.

mod agent;
mod memory;
mod report;
pub(crate) mod stations;
mod work_loop;

pub(crate) use work_loop::receipt_is_scorecard_eligible;
mod workspace;

use std::path::{Path, PathBuf};

use brigade_memory::fsio::{expand_user, resolve};

use crate::CommandOutcome;
use crate::commands::doctor::DoctorHarness;
use crate::hooks::doctor::{
    DoctorCheck, DoctorStatus, claude_work_loop_doctor_check, latch_doctor_check,
    recall_audience_doctor_check,
};
use crate::hooks::install::{WorkspaceConfig, load_workspace_config};
use crate::hooks::state::resolve_memory_recall_target;

use stations::{CheckScope, CheckStatus, ScopedCheck};

/// Python's checks that remain unported in the Rust CLI.
pub const DEFERRED: [&str; 14] = [
    "claude work loop dormancy and session integrity",
    "observed-check recording",
    "run recovery, lock, journal and lineage",
    "directory authority",
    "proof policy and toolchain",
    "memory care, schedule and read recorder",
    "fleet tokens",
    "bundled skill templates",
    "component versions",
    "openclaw jq and cron schedule checks",
    "mcp server entry validation and recovery records",
    "security scanner isolation and authority store checks",
    "instruction budget config overrides and loader totals",
    "codex user-base config project_doc_max_bytes cap parsing",
];

pub(crate) const DEFERRED_CHECK_NAME: &str = "not checked by the Rust CLI";

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub target: PathBuf,
    pub cwd: Option<PathBuf>,
    pub harness: DoctorHarness,
    pub operator: bool,
    pub full: bool,
    pub json: bool,
    pub agent: bool,
}

struct Context {
    target: PathBuf,
    cwd: Option<PathBuf>,
    config: Result<Option<WorkspaceConfig>, String>,
    harnesses: Vec<String>,
}

impl Context {
    fn build(target: PathBuf, cwd: Option<PathBuf>, harness: DoctorHarness) -> Self {
        let config = load_workspace_config(&target);
        let mut harnesses = match &config {
            Ok(Some(cfg)) => cfg.harnesses.clone(),
            _ => match harness {
                DoctorHarness::Openclaw => vec!["openclaw".to_string()],
                DoctorHarness::Hermes => vec!["hermes".to_string()],
                _ => Vec::new(),
            },
        };
        if harness == DoctorHarness::Codex && !harnesses.iter().any(|h| h == "codex") {
            harnesses.push("codex".to_string());
        }
        Self {
            target,
            cwd,
            config,
            harnesses,
        }
    }

    fn selection(&self) -> Option<&WorkspaceConfig> {
        self.config.as_ref().ok()?.as_ref()
    }

    fn harnesses(&self) -> &[String] {
        &self.harnesses
    }
}

fn gather(ctx: &Context, operator: bool) -> Vec<ScopedCheck> {
    let target = ctx.target.as_path();
    let mut checks = Vec::new();
    checks.extend(stations::legacy_config_key_checks(target));
    checks.push(ScopedCheck::from_doctor(workspace::config_check(ctx)));
    checks.extend(
        workspace::file_checks(target)
            .into_iter()
            .map(ScopedCheck::from_doctor),
    );
    checks.extend(
        workspace::agents_quality_check(target)
            .into_iter()
            .map(ScopedCheck::from_doctor),
    );
    checks.extend(
        workspace::default_skill_checks(target, ctx.harnesses())
            .into_iter()
            .map(ScopedCheck::from_doctor),
    );
    if let Some(work_loop) = claude_work_loop_doctor_check(target) {
        checks.push(ScopedCheck::from_doctor(work_loop));
        checks.push(ScopedCheck::from_doctor(recall_audience_doctor_check(
            resolve_memory_recall_target(target).is_some(),
        )));
    }
    if ctx.selection().is_some() {
        checks.extend(
            work_loop::mode_checks(target)
                .into_iter()
                .map(ScopedCheck::from_doctor),
        );
    }
    if operator && ctx.harnesses().iter().any(|h| h == "openclaw") {
        checks.extend(stations::openclaw_operator_checks());
    }
    if ctx.harnesses().iter().any(|h| h == "hermes") {
        checks.extend(stations::hermes_checks(target));
    }
    if ctx.harnesses().iter().any(|h| h == "codex") || ctx.cwd.is_some() {
        checks.extend(stations::codex_instruction_chain_checks(
            target,
            ctx.cwd.as_deref(),
        ));
    }
    checks.extend(stations::instruction_budget_checks(target));
    checks.extend(
        workspace::orphan_inbox_checks(target, ctx.harnesses())
            .into_iter()
            .map(ScopedCheck::from_doctor),
    );
    if ctx.selection().is_some() {
        checks.extend(
            work_loop::outcome_loop_checks(target)
                .into_iter()
                .map(ScopedCheck::from_doctor),
        );
    }
    checks.extend(
        work_loop::task_checks(target)
            .into_iter()
            .map(ScopedCheck::from_doctor),
    );
    checks.extend(
        memory::checks(target, ctx.harnesses())
            .into_iter()
            .map(ScopedCheck::from_doctor),
    );
    checks.extend(stations::handoff_source_checks(target));
    checks.extend(stations::mcp_station_checks(target));
    checks.extend(stations::security_station_checks(target));
    checks.extend(
        workspace::push_gate_checks(target)
            .into_iter()
            .map(ScopedCheck::from_doctor),
    );
    checks.extend(
        workspace::runtime_checks(target)
            .into_iter()
            .map(ScopedCheck::from_doctor),
    );
    checks.extend(
        latch_doctor_check(target)
            .into_iter()
            .map(ScopedCheck::from_doctor),
    );
    checks.push(stations::receipts_check(target));
    if operator {
        checks.extend(stations::operator_host_checks());
    }
    checks.push(ScopedCheck::target(
        CheckStatus::Info,
        DEFERRED_CHECK_NAME,
        format!("{}; run the Python CLI for these", DEFERRED.join(", ")),
    ));

    if !operator {
        checks.retain(|c| c.scope == CheckScope::Target);
    }
    checks
}

/// Run doctor with full options (`--target`, `--cwd`, `--harness`, `--operator`, `--full`, `--json`, `--agent`).
/// Exit 1 when any check fails, otherwise 0.
pub fn run_with_options(opts: &DoctorOptions) -> CommandOutcome {
    let target = resolve(&expand_user(&opts.target));
    let ctx = Context::build(target, opts.cwd.clone(), opts.harness);
    let checks = gather(&ctx, opts.operator);
    let stdout = if opts.agent {
        if opts.json {
            agent::report_agent_json(&ctx, &checks, opts.operator)
        } else {
            agent::report_agent_text(&ctx, &checks)
        }
    } else if opts.json {
        report::json(&ctx, &checks, opts.operator)
    } else {
        report::text(&ctx, &checks, opts.full, opts.operator)
    };
    CommandOutcome {
        exit_code: u8::from(checks.iter().any(|item| item.status == CheckStatus::Fail)),
        stdout: Some(stdout),
        stderr: None,
    }
}

/// Run generic target-scoped checks. Exit 1 when any check fails, otherwise 0.
pub fn run(target: &Path, json_output: bool, full: bool) -> CommandOutcome {
    run_with_options(&DoctorOptions {
        target: target.to_path_buf(),
        cwd: None,
        harness: DoctorHarness::Generic,
        operator: false,
        full,
        json: json_output,
        agent: false,
    })
}

/// Grouped station checks exposed for `brigade status` (read-only, offline).
pub(crate) struct StationChecks {
    pub(crate) target: PathBuf,
    pub(crate) wired: bool,
    pub(crate) core: Vec<DoctorCheck>,
    pub(crate) skills: Vec<DoctorCheck>,
    pub(crate) memory: Vec<DoctorCheck>,
    pub(crate) guard: Vec<DoctorCheck>,
}

/// Gather per-station read-only checks for `brigade status`.
pub(crate) fn gather_station_checks(target: &Path) -> StationChecks {
    let target = resolve(&expand_user(target));
    let ctx = Context::build(target, None, DoctorHarness::Generic);
    let root = ctx.target.as_path();
    let wired = ctx.selection().is_some();

    let mut core = vec![workspace::config_check(&ctx)];
    core.extend(workspace::file_checks(root));
    core.extend(workspace::agents_quality_check(root));
    if let Some(work_loop) = claude_work_loop_doctor_check(root) {
        core.push(work_loop);
        core.push(recall_audience_doctor_check(
            resolve_memory_recall_target(root).is_some(),
        ));
    }
    if wired {
        core.extend(work_loop::mode_checks(root));
        core.extend(work_loop::outcome_loop_checks(root));
    }
    core.extend(work_loop::task_checks(root));
    core.extend(workspace::runtime_checks(root));
    core.extend(latch_doctor_check(root));

    let skills = workspace::default_skill_checks(root, ctx.harnesses());

    let mut memory = workspace::orphan_inbox_checks(root, ctx.harnesses());
    memory.extend(memory::checks(root, ctx.harnesses()));

    let guard = workspace::push_gate_checks(root);

    StationChecks {
        target: ctx.target,
        wired,
        core,
        skills,
        memory,
        guard,
    }
}

fn check(status: DoctorStatus, name: impl Into<String>, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        status,
        name: name.into(),
        detail: detail.into(),
    }
}

/// `count` items by name, the first five and how many more there are.
fn preview(items: &[String]) -> String {
    let shown = items[..items.len().min(5)].join(", ");
    match items.len().checked_sub(5) {
        Some(more) if more > 0 => format!("{shown}, ... {more} more"),
        _ => shown,
    }
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}
