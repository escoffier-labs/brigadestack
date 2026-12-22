//! `brigade work rails show|on|off|check`.
//!
//! Mirrors `rails_command` in `src/brigade/work_mode_cmd.py`. No path here returns `NotPorted`:
//! its exit code is also [`RAILS_OFF_EXIT`], which tells `hooks/pre-push` to skip its scans.

use std::path::{Path, PathBuf};

use brigade_memory::pyjson::{self, Style};
use clap::{Args, Subcommand};
use serde_json::json;

use crate::CommandOutcome;
use crate::commands::work_mode::resolved_target;
use crate::work_mode::{
    RAILS_OFF_EXIT, hook_root_mismatch, ignored_repo_rails_note, pre_push_hook_gated,
    rails_enabled, rails_off_warning, rails_record_path, resolve_mode, set_rails,
};

#[derive(Debug, Args)]
pub struct WorkRailsArgs {
    #[command(subcommand)]
    pub command: WorkRailsCommand,
}

#[derive(Debug, Subcommand)]
pub enum WorkRailsCommand {
    /// Print the safety-rails state.
    Show(WorkRailsTargetArgs),
    /// Turn safety rails back on (the default).
    On(WorkRailsTargetArgs),
    /// Skip the pre-push content guard and secret scanning for this target.
    Off(WorkRailsTargetArgs),
    /// Exit 0 when rails are on, 3 when off (used by hooks/pre-push).
    Check(WorkRailsTargetArgs),
}

#[derive(Debug, Args)]
pub struct WorkRailsTargetArgs {
    /// Brigade-wired repo or workspace.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &WorkRailsArgs) -> CommandOutcome {
    match &args.command {
        WorkRailsCommand::Check(args) => {
            let on = rails_enabled(&resolved_target(&args.target));
            CommandOutcome {
                exit_code: if on { 0 } else { RAILS_OFF_EXIT },
                ..CommandOutcome::ok_empty()
            }
        }
        WorkRailsCommand::Show(args) => run(args, None),
        WorkRailsCommand::On(args) => run(args, Some(true)),
        WorkRailsCommand::Off(args) => run(args, Some(false)),
    }
}

fn run(args: &WorkRailsTargetArgs, change: Option<bool>) -> CommandOutcome {
    let target = resolved_target(&args.target);
    let mut stderr: Vec<String> = ignored_repo_rails_note(&target)
        .map(|note| format!("warning: {note}"))
        .into_iter()
        .collect();
    if let Some(on) = change {
        let was_on = rails_enabled(&target);
        if let Err(err) = set_rails(&target, on) {
            stderr.push(format!("error: {err}"));
            return CommandOutcome::err(2, stderr.join("\n"));
        }
        if !on {
            stderr.extend(off_warnings(&target, was_on));
        }
    }
    CommandOutcome {
        exit_code: 0,
        stdout: Some(render(&target, args.json)),
        stderr: (!stderr.is_empty()).then(|| stderr.join("\n")),
    }
}

fn off_warnings(target: &Path, was_on: bool) -> Vec<String> {
    let mut warnings = Vec::new();
    if was_on {
        warnings.push(rails_off_warning(target));
        if pre_push_hook_gated(target) == Some(false) {
            warnings.push(
                "warning: hooks/pre-push predates the rails switch and keeps scanning until it is refreshed from the current Brigade template"
                    .to_string(),
            );
        }
    }
    warnings.extend(hook_root_mismatch(target).map(|top| {
        format!(
            "warning: rails are off only for {}; the pre-push hook checks the repository root {top}, so run `brigade work rails off --target {top}` to skip its scans",
            target.display()
        )
    }));
    warnings
}

fn render(target: &Path, json_output: bool) -> String {
    let shown = target.display().to_string();
    let mode = resolve_mode(target);
    let rails = if rails_enabled(target) { "on" } else { "off" };
    if !json_output {
        return format!("work mode: {mode}; safety rails: {rails} ({shown})");
    }
    let mut payload = json!({"target": shown, "mode": mode, "rails": rails});
    if let Some(record) = rails_record_path() {
        payload["rails_record"] = json!(record.display().to_string());
    }
    pyjson::dumps(&payload, Style::Default)
}
