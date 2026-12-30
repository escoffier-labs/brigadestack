//! Checker-neutral result of one proof target run.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{Map, Value as JsonValue, json};

use super::policy::{Allowance, Policy};
use super::util::{Completed, RunError, round3, write_file};

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Summary {
    pub total: i64,
    pub succeeded: i64,
    pub failed: i64,
    pub unreachable: i64,
    pub undetermined: i64,
}

impl Summary {
    pub fn to_json(self) -> JsonValue {
        json!({
            "total": self.total,
            "succeeded": self.succeeded,
            "failed": self.failed,
            "unreachable": self.unreachable,
            "undetermined": self.undetermined,
        })
    }
}

#[derive(Debug)]
pub(super) struct CheckResult {
    pub status: &'static str,
    pub summary: Summary,
    pub commands: Vec<JsonValue>,
    pub policy_violations: Vec<String>,
    /// Every checker-specific receipt field, including the ones above.
    pub fields: Map<String, JsonValue>,
}

/// One checker command and the logs it writes.
pub(super) struct Step<'a> {
    pub argv: &'a [String],
    pub cwd: &'a Path,
    pub log_dir: &'a Path,
    /// Log name stem, such as `01-cargo-kani`.
    pub prefix: &'a str,
    /// Stderr text when a timed-out command printed none.
    pub timeout_note: String,
}

pub(super) struct StepOutput {
    /// `None` after a timeout.
    pub code: Option<i64>,
    pub stdout: String,
    pub stderr: String,
}

impl Step<'_> {
    /// Turn a finished or timed-out command into output, logs and a receipt
    /// command entry. Start failures go to `on_start_error`.
    pub fn record(
        &self,
        started: Instant,
        result: Result<Completed, RunError>,
        commands: &mut Vec<JsonValue>,
        on_start_error: impl FnOnce(RunError) -> Result<StepOutput, String>,
    ) -> Result<StepOutput, String> {
        let output = match result {
            Ok(done) => StepOutput {
                code: Some(done.code),
                stdout: done.stdout,
                stderr: done.stderr,
            },
            Err(RunError::Timeout { stdout, stderr, .. }) => StepOutput {
                code: None,
                stdout,
                stderr: if stderr.is_empty() {
                    self.timeout_note.clone()
                } else {
                    stderr
                },
            },
            Err(RunError::Decode(message)) => return Err(message),
            Err(error) => on_start_error(error)?,
        };
        let stdout_log = format!("{}.stdout.log", self.prefix);
        let stderr_log = format!("{}.stderr.log", self.prefix);
        commands.push(json!({
            "argv": self.argv,
            "cwd": self.cwd.display().to_string(),
            "exit_code": output.code.unwrap_or(-1),
            "duration_seconds": round3(started.elapsed().as_secs_f64()),
            "stdout_log": stdout_log,
            "stderr_log": stderr_log,
        }));
        write_file(&self.log_dir.join(stdout_log), output.stdout.as_bytes())?;
        write_file(&self.log_dir.join(stderr_log), output.stderr.as_bytes())?;
        Ok(output)
    }
}

pub(super) fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_string()).collect()
}

pub(super) fn seconds(timeout: i64) -> Duration {
    Duration::from_secs(u64::try_from(timeout).unwrap_or(0))
}

/// A source-audit hit: recorded as applied when an allowance covers it.
pub(super) fn record_finding(
    policy: &Policy,
    rule: &str,
    rel: &str,
    line: usize,
    findings: &mut Vec<String>,
    applied: &mut Vec<JsonValue>,
) {
    let Some(Allowance { paths, reason, .. }) = policy.allowance(rule, rel) else {
        findings.push(format!("{rule}: {rel}:{line}"));
        return;
    };
    let mut entry = json!({
        "rule": rule,
        "path": rel,
        "location": format!("{rel}:{line}"),
        "matched_paths": paths,
    });
    if !reason.is_empty() {
        entry["reason"] = json!(reason);
    }
    applied.push(entry);
}

pub(super) fn is_forbidden(flag: &str, forbidden: &[&str]) -> bool {
    forbidden.iter().any(|bad| {
        flag == *bad
            || flag
                .strip_prefix(bad)
                .is_some_and(|rest| rest.starts_with('='))
    })
}
