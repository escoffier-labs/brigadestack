//! Subcommand argument definitions and dispatch for ported verbs.

pub mod care;
pub mod code;
pub mod completions;
pub mod doctor;
pub mod engine_bin;
pub mod evidence;
pub mod fleet;
pub mod guard;
pub mod handoff;
pub(crate) mod handoff_guard;
pub mod handoff_template;
pub mod hub;
pub mod ingest;
pub mod init;
pub mod memory;
pub mod node;
pub mod operator;
pub(crate) mod operator_surfaces;
pub mod outcome;
pub mod proof;
pub mod receipts;
pub mod run;
pub mod runbook;
pub mod search;
pub mod security;
pub(crate) mod security_models;
pub(crate) mod security_scan;
pub mod setup;
pub mod status;
pub mod tokens;
pub mod update;
pub mod work;
pub mod work_hooks;
pub mod work_mode;
pub mod work_rails;
pub mod work_resume;
pub mod work_session;
pub mod work_status;
pub mod work_task;
pub mod work_verify;
pub mod work_verify_blood;
pub mod work_verify_ci;
pub(crate) mod work_verify_lifecycle;
pub(crate) mod work_verify_manifest;
pub mod work_verify_push_gate;
pub mod work_verify_push_gate_hook;
pub mod work_verify_push_gate_log;
pub(crate) mod work_verify_run;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use brigade_memory::pyjson::{self, Style};
use serde_json::Value as SerdeValue;

use crate::CommandOutcome;

/// Expand a leading `~` or `~/` using `HOME` / `USERPROFILE`, matching Python's `Path.expanduser()`.
pub fn expand_user(path: &Path) -> PathBuf {
    brigade_memory::fsio::expand_user(path)
}

/// Render a `serde_json::Value` matching Python's `json.dumps(v, indent=2, sort_keys=True)`.
pub fn json_pretty(value: &SerdeValue) -> String {
    pyjson::dumps(value, Style::Indent2)
}

/// Build a `NotPorted` outcome for an unported subcommand under a partially ported verb.
pub fn not_ported_subcommand(verb: &str, args: &[OsString]) -> CommandOutcome {
    let label = match args.first().and_then(|s| s.to_str()) {
        Some(sub) if !sub.starts_with('-') => format!("{verb} {sub}"),
        _ => verb.to_string(),
    };
    CommandOutcome::not_ported(label)
}

/// Truncate a string to a single line of at most `max_chars` characters, matching `helpers._short`.
pub fn short_text(text: &str, max_chars: usize) -> String {
    use brigade_memory::pytext::{py_space, py_split};
    let collapsed = py_split(text).join(" ");
    if collapsed.chars().count() <= max_chars {
        collapsed
    } else {
        let prefix: String = collapsed
            .chars()
            .take(max_chars.saturating_sub(3))
            .collect();
        format!("{}...", prefix.trim_end_matches(py_space))
    }
}
