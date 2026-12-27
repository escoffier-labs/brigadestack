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

fn find_project_root(start: &std::path::Path) -> PathBuf {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join(".brigade").join("config.json").is_file()
            || dir.join(".brigade").is_dir()
            || dir.join(".git").exists()
        {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    start.to_path_buf()
}

pub fn dispatch(args: &DoctorArgs) -> CommandOutcome {
    let target = match &args.target {
        Some(t) => t.clone(),
        None => {
            if args.cwd.is_some() {
                let launch = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                find_project_root(&launch)
            } else {
                PathBuf::from(".")
            }
        }
    };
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
