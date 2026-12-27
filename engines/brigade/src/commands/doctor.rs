//! `brigade doctor`: argument contract and dispatch for read-only workspace and operator checks.
//!
//! Mirrors `src/brigade/cli/doctor.py`.

use std::path::PathBuf;

use clap::{Args, ValueEnum};

use crate::CommandOutcome;
use crate::doctor::{self, DoctorOptions};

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
    /// Working directory for Codex instruction-chain estimation.
    #[arg(long)]
    pub cwd: Option<PathBuf>,
    /// Harness profile to include (`generic`, `openclaw`, `hermes`, `codex`).
    #[arg(long, value_enum, default_value = "generic")]
    pub harness: DoctorHarness,
    /// Include host-global operator checks.
    #[arg(long)]
    pub operator: bool,
    /// Show every check instead of condensing long reports.
    #[arg(long)]
    pub full: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Emit agent-facing findings (text or `--json`).
    #[arg(long)]
    pub agent: bool,
}

pub fn dispatch(args: &DoctorArgs) -> CommandOutcome {
    let target = args
        .target
        .clone()
        .or_else(|| args.cwd.clone())
        .unwrap_or_else(|| PathBuf::from("."));
    doctor::run_with_options(&DoctorOptions {
        target,
        cwd: args.cwd.clone(),
        harness: args.harness,
        operator: args.operator,
        full: args.full,
        json: args.json,
        agent: args.agent,
    })
}
