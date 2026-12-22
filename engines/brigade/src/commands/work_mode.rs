//! `brigade work mode show|set`.
//!
//! Mirrors `mode_command` in `src/brigade/work_mode_cmd.py`.

use std::path::{Path, PathBuf};

use brigade_memory::pyjson::{self, Style};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::CommandOutcome;
use crate::commands::expand_user;
use crate::hooks::codex_observe::{
    codex_observe_hooks_installed, install_codex_observe_hooks, remove_codex_observe_hooks,
};
use crate::hooks::install::{
    HooksScope, SIDECAR_REL_PATH, hooks_install, load_workspace_config, status_payload,
};
use crate::work_mode::{MODE_OBSERVE, rails_enabled, resolve_mode, set_mode};

#[derive(Debug, Args)]
pub struct WorkModeArgs {
    #[command(subcommand)]
    pub command: WorkModeCommand,
}

#[derive(Debug, Subcommand)]
pub enum WorkModeCommand {
    /// Print the work mode and safety-rails state.
    Show(WorkModeShowArgs),
    /// Persist the work mode and reconcile managed Claude and Codex hooks.
    Set(WorkModeSetArgs),
}

#[derive(Debug, Args)]
pub struct WorkModeShowArgs {
    /// Brigade-wired repo or workspace.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct WorkModeSetArgs {
    /// Aliases: engineer/enforced=strict, yolo=off.
    #[arg(value_name = "strict|observe|off")]
    pub mode: String,
    #[command(flatten)]
    pub common: WorkModeShowArgs,
}

pub fn dispatch(args: &WorkModeArgs) -> CommandOutcome {
    match &args.command {
        WorkModeCommand::Show(show) => {
            let target = resolved_target(&show.target);
            report(&target, show.json, Vec::new())
        }
        WorkModeCommand::Set(set) => {
            let target = resolved_target(&set.common.target);
            if let Err(err) = set_mode(&target, &set.mode) {
                return CommandOutcome::err(2, format!("error: {err}"));
            }
            report(&target, set.common.json, reconcile_hooks(&target))
        }
    }
}

pub(super) fn resolved_target(target: &Path) -> PathBuf {
    brigade_memory::fsio::resolve(&expand_user(target))
}

fn report(target: &Path, json_output: bool, warnings: Vec<String>) -> CommandOutcome {
    let shown = target.display().to_string();
    let mode = resolve_mode(target);
    let rails = if rails_enabled(target) { "on" } else { "off" };
    let stdout = if json_output {
        let payload = json!({
            "target": shown,
            "mode": mode,
            "rails": rails,
            "observe_hooks": {"codex": codex_observe_hooks_installed(target)},
        });
        pyjson::dumps(&payload, Style::Default)
    } else {
        format!("work mode: {mode}; safety rails: {rails} ({shown})")
    };
    CommandOutcome {
        exit_code: 0,
        stdout: Some(stdout),
        stderr: (!warnings.is_empty()).then(|| warnings.join("\n")),
    }
}

/// Bring the managed hooks in line with the persisted mode; returns warnings.
fn reconcile_hooks(target: &Path) -> Vec<String> {
    let harnesses = match load_workspace_config(target) {
        Ok(Some(config)) => config.harnesses,
        _ => Vec::new(),
    };
    let selected = |name: &str| harnesses.iter().any(|harness| harness == name);
    let mut warnings = Vec::new();
    if selected("claude") {
        warnings.extend(
            reconcile_claude_hooks(target)
                .map(|detail| format!("warning: unable to reconcile Claude hooks; {detail}")),
        );
    }
    let codex = if resolve_mode(target) != MODE_OBSERVE {
        remove_codex_observe_hooks(target)
    } else if selected("codex") {
        install_codex_observe_hooks(target)
    } else {
        None
    };
    warnings.extend(codex.map(|detail| format!("warning: {detail}")));
    warnings
}

/// Re-merge an existing project-scope Claude install; never installs hooks that were not there.
fn reconcile_claude_hooks(target: &Path) -> Option<String> {
    let install = format!(
        "run `brigade work hooks install --target {}`",
        target.display()
    );
    if !target.join(SIDECAR_REL_PATH).is_file() {
        let managed = status_payload(target, HooksScope::Project)
            .get("managed_events")
            .and_then(Value::as_array)
            .is_some_and(|events| !events.is_empty());
        return managed.then(|| {
            format!(
                "managed Claude hooks exist without {SIDECAR_REL_PATH}; {install} so every managed event is installed"
            )
        });
    }
    let outcome = hooks_install(target, HooksScope::Project, None);
    (outcome.exit_code != 0).then(|| format!("{install} after checking .claude/settings.json"))
}
