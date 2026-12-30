//! `brigade search sync|context|impact`: compatibility aliases for `brigade code`.
//!
//! These bound the engine's run time the way Python's `code_cmd.run` does.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;

use super::process::{deadline_after, run_foreground};
use crate::CommandOutcome;
use crate::commands::code::{CODE_GRAPH_BIN_ENV, CODE_GRAPH_BIN_NAME};
use crate::commands::engine_bin::{EXIT_MISSING_BINARY, resolve_engine_bin};
use crate::commands::expand_user;

const SHORT_TIMEOUT_SECS: f64 = 30.0;
const SYNC_TIMEOUT_SECS: f64 = 900.0;
const SYNC_TIMEOUT_ENV: &str = "BRIGADE_CODE_SYNC_TIMEOUT_SECONDS";
const ENGINE_USAGE: &str = "Usage: brigade-code-graph";

fn extract_target(args: &[OsString]) -> Result<(Option<PathBuf>, Vec<OsString>), ()> {
    let mut forwarded = Vec::with_capacity(args.len());
    let mut target = None;
    let mut rest = args.iter();
    while let Some(token) = rest.next() {
        if token == "--" {
            forwarded.push(token.clone());
            forwarded.extend(rest.cloned());
            break;
        }
        let inline = token.to_str().and_then(|t| t.strip_prefix("--target="));
        if token == "--target" {
            target = Some(PathBuf::from(rest.next().filter(|v| *v != "--").ok_or(())?));
        } else if let Some(value) = inline {
            target = Some(PathBuf::from(
                Some(value).filter(|v| !v.is_empty()).ok_or(())?,
            ));
        } else {
            forwarded.push(token.clone());
        }
    }
    Ok((target, forwarded))
}

fn sync_timeout() -> Option<f64> {
    let Some(raw) = std::env::var_os(SYNC_TIMEOUT_ENV) else {
        return Some(SYNC_TIMEOUT_SECS);
    };
    raw.to_str()?
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|seconds| *seconds > 0.0 && deadline_after(*seconds).is_some())
}

fn rebrand(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let body = line.trim_start();
        match body.strip_prefix(ENGINE_USAGE) {
            Some(rest)
                if !rest.starts_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '-')) =>
            {
                out.push_str(&line[..line.len() - body.len()]);
                out.push_str("Usage: brigade code");
                out.push_str(rest);
            }
            _ => out.push_str(line),
        }
    }
    // The CLI prints the final newline.
    if out.ends_with('\n') {
        out.pop();
    }
    Some(out)
}

pub(super) fn run(verb: &str, args: &[OsString]) -> CommandOutcome {
    let Ok((target, forwarded)) = extract_target(args) else {
        return CommandOutcome::err(
            2,
            format!(
                "error: --target requires a directory (usage: brigade code {verb} --target <dir> [engine arguments])"
            ),
        );
    };
    let timeout = if verb == "sync" {
        let Some(seconds) = sync_timeout() else {
            return CommandOutcome::err(
                2,
                format!("error: {SYNC_TIMEOUT_ENV} must be a positive finite number of seconds"),
            );
        };
        seconds
    } else {
        SHORT_TIMEOUT_SECS
    };
    let cwd = target.as_deref().map(expand_user);
    if let (Some(cwd), Some(target)) = (&cwd, &target) {
        if !cwd.is_dir() {
            return CommandOutcome::err(
                2,
                format!("error: --target is not a directory: {}", target.display()),
            );
        }
    }
    let binary = match resolve_engine_bin(CODE_GRAPH_BIN_NAME, CODE_GRAPH_BIN_ENV, &[]) {
        Ok(binary) => binary,
        Err(message) => return CommandOutcome::err(EXIT_MISSING_BINARY, message),
    };
    let mut command = Command::new(binary);
    command.arg(verb).args(forwarded);
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    let result = run_foreground(command, timeout);
    CommandOutcome {
        // A signal is negative; the low byte is what Python's `sys.exit` reports.
        exit_code: result.code.to_le_bytes()[0],
        stdout: rebrand(&result.stdout),
        stderr: rebrand(&result.stderr),
    }
}
