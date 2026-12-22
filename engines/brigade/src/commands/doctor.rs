//! `brigade doctor`: argument contract and dispatch for the read-only workspace checks.
//!
//! Mirrors `src/brigade/cli/doctor.py`. Flags whose checks are not ported exit 3.

use std::path::PathBuf;

use clap::{Args, ValueEnum};

use crate::CommandOutcome;
use crate::doctor;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DoctorHarness {
    Generic,
    Openclaw,
    Hermes,
    Codex,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Workspace to check.
    #[arg(short = 't', long)]
    pub target: Option<PathBuf>,
    /// Not ported yet: inspect Codex instructions from this directory.
    #[arg(long)]
    pub cwd: Option<PathBuf>,
    /// Only `generic` is ported.
    #[arg(long, value_enum, default_value = "generic")]
    pub harness: DoctorHarness,
    /// Not ported yet: include host-global operator checks.
    #[arg(long)]
    pub operator: bool,
    /// Show every check instead of condensing long reports.
    #[arg(long)]
    pub full: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Not ported yet: agent-facing findings.
    #[arg(long)]
    pub agent: bool,
}

pub fn dispatch(args: &DoctorArgs) -> CommandOutcome {
    let unported = [
        (args.cwd.is_some(), "doctor --cwd"),
        (
            args.harness == DoctorHarness::Openclaw,
            "doctor --harness openclaw",
        ),
        (
            args.harness == DoctorHarness::Hermes,
            "doctor --harness hermes",
        ),
        (
            args.harness == DoctorHarness::Codex,
            "doctor --harness codex",
        ),
        (args.operator, "doctor --operator"),
        (args.agent, "doctor --agent"),
    ];
    if let Some((_, label)) = unported.iter().find(|(used, _)| *used) {
        return CommandOutcome::not_ported(*label);
    }
    let target = args.target.clone().unwrap_or_else(|| PathBuf::from("."));
    doctor::run(&target, args.json, args.full)
}
