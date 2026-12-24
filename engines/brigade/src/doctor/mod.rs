//! Target-scoped checks behind `brigade doctor`.
//!
//! Mirrors the ported subset of `src/brigade/doctor.py`, in Python's order. Every check is
//! read-only and offline. [`DEFERRED`] names what Python also checks and this CLI does not;
//! the report always carries that list, so a clean result is never read as full coverage.

mod memory;
mod report;
mod work_loop;
mod workspace;

use std::path::{Path, PathBuf};

use brigade_memory::fsio::{expand_user, resolve};

use crate::CommandOutcome;
use crate::hooks::doctor::{
    DoctorCheck, DoctorStatus, claude_work_loop_doctor_check, latch_doctor_check,
    recall_audience_doctor_check,
};
use crate::hooks::install::{WorkspaceConfig, load_workspace_config};
use crate::hooks::state::resolve_memory_recall_target;

/// Python's target-scoped checks with no Rust port.
pub const DEFERRED: [&str; 18] = [
    "legacy code graph index and config key",
    "claude work loop dormancy and session integrity",
    "observed-check recording",
    "codex instruction chain",
    "instruction budgets",
    "hermes adapter",
    "run recovery, lock, journal and lineage",
    "outcome loop half-fed and dormant receipt audit",
    "directory authority",
    "proof policy and toolchain",
    "handoff sources",
    "memory care, schedule and read recorder",
    "fleet tokens",
    "security scanner",
    "mcp catalog",
    "receipt verification",
    "bundled skill templates",
    "component versions",
];

pub(crate) const DEFERRED_CHECK_NAME: &str = "not checked by the Rust CLI";

struct Context {
    target: PathBuf,
    config: Result<Option<WorkspaceConfig>, String>,
}

impl Context {
    fn selection(&self) -> Option<&WorkspaceConfig> {
        self.config.as_ref().ok()?.as_ref()
    }

    fn harnesses(&self) -> &[String] {
        self.selection().map_or(&[], |config| &config.harnesses)
    }
}

fn check(status: DoctorStatus, name: impl Into<String>, detail: impl Into<String>) -> DoctorCheck {
    DoctorCheck {
        status,
        name: name.into(),
        detail: detail.into(),
    }
}

fn gather(ctx: &Context) -> Vec<DoctorCheck> {
    let target = ctx.target.as_path();
    let mut checks = vec![workspace::config_check(ctx)];
    checks.extend(workspace::file_checks(target));
    checks.extend(workspace::agents_quality_check(target));
    checks.extend(workspace::default_skill_checks(target, ctx.harnesses()));
    if let Some(work_loop) = claude_work_loop_doctor_check(target) {
        checks.push(work_loop);
        checks.push(recall_audience_doctor_check(
            resolve_memory_recall_target(target).is_some(),
        ));
    }
    if ctx.selection().is_some() {
        checks.extend(work_loop::mode_checks(target));
    }
    checks.extend(workspace::orphan_inbox_checks(target, ctx.harnesses()));
    if ctx.selection().is_some() {
        checks.extend(work_loop::outcome_loop_checks(target));
    }
    checks.extend(work_loop::task_checks(target));
    checks.extend(memory::checks(target, ctx.harnesses()));
    checks.extend(workspace::push_gate_checks(target));
    checks.extend(workspace::runtime_checks(target));
    checks.extend(latch_doctor_check(target));
    checks.push(check(
        DoctorStatus::Info,
        DEFERRED_CHECK_NAME,
        format!("{}; run the Python CLI for these", DEFERRED.join(", ")),
    ));
    checks
}

/// Run every ported check. Exit 1 when any check fails, otherwise 0.
pub fn run(target: &Path, json_output: bool, full: bool) -> CommandOutcome {
    let target = resolve(&expand_user(target));
    let ctx = Context {
        config: load_workspace_config(&target),
        target,
    };
    let checks = gather(&ctx);
    let stdout = if json_output {
        report::json(&ctx, &checks)
    } else {
        report::text(&ctx, &checks, full)
    };
    CommandOutcome {
        exit_code: u8::from(checks.iter().any(|item| item.status == DoctorStatus::Fail)),
        stdout: Some(stdout),
        stderr: None,
    }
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
    let ctx = Context {
        config: load_workspace_config(&target),
        target,
    };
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
