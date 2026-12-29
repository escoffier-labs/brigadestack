//! `brigade handoff-template` — print the handoff TEMPLATE.md to stdout.

use std::path::{Path, PathBuf};

use clap::Args;

use crate::CommandOutcome;
use crate::commands::expand_user;

const PACKAGED_TEMPLATE: &str =
    include_str!("../../../../src/brigade/templates/claude/memory-handoffs/TEMPLATE.md");

#[derive(Debug, Args)]
pub struct HandoffTemplateArgs {
    /// Prefer the target's installed TEMPLATE.md when present.
    #[arg(short = 't', long)]
    pub target: Option<PathBuf>,
}

fn resolve_path(path: &Path) -> PathBuf {
    let expanded = expand_user(path);
    expanded.canonicalize().unwrap_or(expanded)
}

fn strip_single_trailing_newline(text: &str) -> String {
    text.strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text)
        .to_string()
}

pub fn dispatch(args: &HandoffTemplateArgs) -> CommandOutcome {
    if let Some(target) = &args.target {
        let local = resolve_path(target)
            .join(".claude")
            .join("memory-handoffs")
            .join("TEMPLATE.md");
        if local.is_file() {
            return match std::fs::read_to_string(&local) {
                Ok(content) => CommandOutcome::ok(strip_single_trailing_newline(&content)),
                Err(err) => CommandOutcome::err(
                    1,
                    format!("error: failed to read {}: {err}", local.display()),
                ),
            };
        }
    }
    CommandOutcome::ok(strip_single_trailing_newline(PACKAGED_TEMPLATE))
}
