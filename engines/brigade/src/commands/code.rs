//! `brigade code ...` — thin passthrough facade for `brigade-code-graph`.

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::CommandOutcome;
use crate::commands::engine_bin::{EXIT_MISSING_BINARY, resolve_engine_bin, run_passthrough};
use crate::commands::expand_user;

pub const CODE_GRAPH_BIN_NAME: &str = "brigade-code-graph";
pub const CODE_GRAPH_BIN_ENV: &str = "BRIGADE_CODE_GRAPH_BIN";

#[derive(Debug, Args)]
pub struct CodeArgs {
    #[command(subcommand)]
    pub command: CodeCommand,
}

#[derive(Debug, Args)]
pub struct PassthroughArgs {
    #[arg(
        value_name = "ARGS",
        trailing_var_arg = true,
        allow_hyphen_values = true,
        hide = true
    )]
    pub args: Vec<OsString>,
}

#[derive(Debug, Subcommand)]
pub enum CodeCommand {
    /// Index or refresh the repo's code graph.
    #[command(disable_help_flag = true)]
    Sync(PassthroughArgs),
    /// Hash the committed graph content without syncing.
    #[command(disable_help_flag = true)]
    Digest(PassthroughArgs),
    /// Search indexed symbols by name.
    #[command(disable_help_flag = true)]
    Search(PassthroughArgs),
    /// List a file's incoming and outgoing graph neighbors.
    #[command(disable_help_flag = true)]
    Neighbors(PassthroughArgs),
    /// List one file's symbols in source order.
    #[command(disable_help_flag = true)]
    Outline(PassthroughArgs),
    /// List callers of a symbol.
    #[command(disable_help_flag = true)]
    Callers(PassthroughArgs),
    /// List callees of a symbol.
    #[command(disable_help_flag = true)]
    Callees(PassthroughArgs),
    /// Show the blast radius of changing a symbol.
    #[command(disable_help_flag = true)]
    Impact(PassthroughArgs),
    /// Rank entry points and related files for a task.
    #[command(disable_help_flag = true)]
    Context(PassthroughArgs),
    /// List callables with no incoming call edges.
    #[command(name = "dead-code", disable_help_flag = true)]
    DeadCode(PassthroughArgs),
    /// List file-level dependency cycles.
    #[command(disable_help_flag = true)]
    Cycles(PassthroughArgs),
    /// List tests statically attributed to changed files.
    #[command(disable_help_flag = true)]
    Affected(PassthroughArgs),
    /// Dry-run extraction: print what a sync would store, writing nothing.
    #[command(disable_help_flag = true)]
    Evaluate(PassthroughArgs),
    /// Explain how call edges between two symbols resolved.
    #[command(disable_help_flag = true)]
    Explain(PassthroughArgs),
    /// Export the graph for visualization (dot, graphml, or jsonl).
    #[command(disable_help_flag = true)]
    Export(PassthroughArgs),
    /// Show code graph statistics.
    #[command(disable_help_flag = true)]
    Stats(PassthroughArgs),
    /// Check code graph engine health.
    #[command(disable_help_flag = true)]
    Doctor(PassthroughArgs),
    /// Diff two indexed graph databases.
    #[command(disable_help_flag = true)]
    Diff(PassthroughArgs),
}

impl CodeCommand {
    fn verb_and_args(&self) -> (&'static str, &[OsString]) {
        match self {
            Self::Sync(a) => ("sync", &a.args),
            Self::Digest(a) => ("digest", &a.args),
            Self::Search(a) => ("search", &a.args),
            Self::Neighbors(a) => ("neighbors", &a.args),
            Self::Outline(a) => ("outline", &a.args),
            Self::Callers(a) => ("callers", &a.args),
            Self::Callees(a) => ("callees", &a.args),
            Self::Impact(a) => ("impact", &a.args),
            Self::Context(a) => ("context", &a.args),
            Self::DeadCode(a) => ("dead-code", &a.args),
            Self::Cycles(a) => ("cycles", &a.args),
            Self::Affected(a) => ("affected", &a.args),
            Self::Evaluate(a) => ("evaluate", &a.args),
            Self::Explain(a) => ("explain", &a.args),
            Self::Export(a) => ("export", &a.args),
            Self::Stats(a) => ("stats", &a.args),
            Self::Doctor(a) => ("doctor", &a.args),
            Self::Diff(a) => ("diff", &a.args),
        }
    }
}

fn extract_target(args: &[OsString]) -> Result<(Option<PathBuf>, Vec<OsString>), &'static str> {
    let mut forwarded = Vec::with_capacity(args.len());
    let mut target = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let token = &args[idx];
        if token == "--" {
            forwarded.extend_from_slice(&args[idx..]);
            break;
        }
        if token == "--target" {
            if idx + 1 >= args.len() || args[idx + 1] == "--" {
                return Err("--target requires a directory");
            }
            target = Some(PathBuf::from(&args[idx + 1]));
            idx += 2;
            continue;
        }
        if let Some(text) = token.to_str() {
            if let Some(value) = text.strip_prefix("--target=") {
                if value.is_empty() {
                    return Err("--target requires a directory");
                }
                target = Some(PathBuf::from(value));
                idx += 1;
                continue;
            }
        }
        forwarded.push(token.clone());
        idx += 1;
    }
    Ok((target, forwarded))
}

fn has_flag_before_separator(args: &[OsString], flag: &str) -> bool {
    for token in args {
        if token == "--" {
            return false;
        }
        if token == flag {
            return true;
        }
    }
    false
}

fn rebrand_usage(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for chunk in text.split_inclusive('\n') {
        let trimmed = chunk.trim_start_matches([' ', '\t']);
        let indent_len = chunk.len() - trimmed.len();
        if let Some(rest) = trimmed.strip_prefix("Usage: brigade-code-graph") {
            let boundary = rest
                .chars()
                .next()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'));
            if boundary {
                out.push_str(&chunk[..indent_len]);
                out.push_str("Usage: brigade code");
                out.push_str(rest);
                continue;
            }
        }
        out.push_str(chunk);
    }
    out
}

pub fn dispatch(args: &CodeArgs) -> CommandOutcome {
    let (verb, raw_args) = args.command.verb_and_args();
    let (target, forwarded) = match extract_target(raw_args) {
        Ok(pair) => pair,
        Err(msg) => {
            return CommandOutcome::err(
                2,
                format!(
                    "error: {msg} (usage: brigade code {verb} --target <dir> [engine arguments])"
                ),
            );
        }
    };

    // Python's `brigade code export --json` runs a Python-only Center JSON exporter
    // that the native `brigade-code-graph export` command does not implement.
    if verb == "export" && has_flag_before_separator(&forwarded, "--json") {
        return CommandOutcome::not_ported("code export --json");
    }

    let cwd = match target {
        Some(path) => {
            let expanded = expand_user(&path);
            if !expanded.is_dir() {
                return CommandOutcome::err(
                    2,
                    format!("error: --target is not a directory: {}", path.display()),
                );
            }
            Some(expanded)
        }
        None => None,
    };

    let binary = match resolve_engine_bin(CODE_GRAPH_BIN_NAME, CODE_GRAPH_BIN_ENV, &[]) {
        Ok(bin) => bin,
        Err(msg) => return CommandOutcome::err(EXIT_MISSING_BINARY, msg),
    };

    let mut argv = Vec::with_capacity(forwarded.len() + 1);
    argv.push(OsString::from(verb));
    argv.extend(forwarded);

    run_passthrough(&binary, &argv, cwd.as_deref(), Some(rebrand_usage))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebrands_engine_usage_lines_only() {
        assert_eq!(
            rebrand_usage("Usage: brigade-code-graph search <QUERY>\n"),
            "Usage: brigade code search <QUERY>\n"
        );
        assert_eq!(
            rebrand_usage("Usage: brigade-code-graph-mcp\n"),
            "Usage: brigade-code-graph-mcp\n"
        );
        assert_eq!(rebrand_usage("plain output\n"), "plain output\n");
    }

    #[test]
    fn extracts_target_before_double_dash_only() {
        let raw: Vec<OsString> = ["--target", "/tmp", "foo", "--", "--target", "/ignored"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let (target, forwarded) = extract_target(&raw).unwrap();
        assert_eq!(target, Some(PathBuf::from("/tmp")));
        assert_eq!(forwarded, ["foo", "--", "--target", "/ignored"]);
    }
}
