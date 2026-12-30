//! `brigade runbook ...` — plan, pin, run, resume, and close out explicit local runbooks.

mod closeout_import;
mod verification_contract;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use brigade_verify_engine::sha256_hex;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Map, Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::search::{resolve_target_dir, which_bin};
use crate::commands::security_models::utc_now_iso_z;
use crate::commands::work_verify_lifecycle::{canonical_json_digest, hmac_sha256_hex, load_key};
use crate::commands::{json_pretty, not_ported_subcommand};
use verification_contract::CommandSpec;

const SHELL_INTERPRETERS: &[&str] = &["bash", "sh", "dash", "zsh", "ksh", "fish"];

#[derive(Debug, Args)]
pub struct RunbookArgs {
    #[command(subcommand)]
    pub command: RunbookCommand,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CloseoutStatus {
    Reviewed,
    Deferred,
    Blocked,
    Archived,
}

impl CloseoutStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Reviewed => "reviewed",
            Self::Deferred => "deferred",
            Self::Blocked => "blocked",
            Self::Archived => "archived",
        }
    }
}

#[derive(Debug, Args)]
pub struct RunbookPlanArgs {
    /// Runbook JSON file.
    pub runbook: PathBuf,
    /// Repo or workspace command target.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunbookPinArgs {
    /// Runbook JSON file.
    pub runbook: PathBuf,
    /// Repo or workspace command target.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Show pins without writing the runbook file.
    #[arg(long)]
    pub dry_run: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunbookRunArgs {
    /// Runbook JSON file.
    pub runbook: Option<PathBuf>,
    /// Repo or workspace command target.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Approve this explicit runbook execution.
    #[arg(long)]
    pub approved: bool,
    /// Validate and show steps without executing.
    #[arg(long)]
    pub dry_run: bool,
    /// Proceed when a configured runbook pin is missing or has a different sha256.
    #[arg(long)]
    pub allow_pin_mismatch: bool,
    /// Retry from the first failed step of a previous run.
    #[arg(long = "resume", value_name = "RUN_ID")]
    pub resume_run_id: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunbookResumeArgs {
    /// Run id, unique prefix, or latest.
    #[arg(default_value = "latest")]
    pub run_id: String,
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunbookCloseoutArgs {
    /// Run id, unique prefix, or latest.
    #[arg(default_value = "latest")]
    pub run_id: String,
    /// Repo or workspace to update.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Closeout status.
    #[arg(long, value_enum, default_value_t = CloseoutStatus::Reviewed)]
    pub status: CloseoutStatus,
    /// Closeout reason.
    #[arg(long)]
    pub reason: Option<String>,
    /// Route each failed step into the work import inbox for review.
    #[arg(long)]
    pub import_issues: bool,
    /// With --import-issues, report records without writing imports.
    #[arg(long)]
    pub dry_run: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum RunbookCommand {
    /// Inspect a runbook without executing it.
    Plan(RunbookPlanArgs),
    /// Write or refresh optional binary pins for a runbook.
    Pin(RunbookPinArgs),
    /// Run a reviewed runbook and write a receipt.
    Run(RunbookRunArgs),
    /// Show resume information for a runbook run.
    Resume(RunbookResumeArgs),
    /// Mark a runbook run reviewed or deferred.
    Closeout(RunbookCloseoutArgs),
    /// Unported `runbook` subcommand.
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

pub fn dispatch(args: &RunbookArgs) -> CommandOutcome {
    match &args.command {
        RunbookCommand::Plan(a) => cmd_plan(a),
        RunbookCommand::Pin(a) => cmd_pin(a),
        RunbookCommand::Run(a) => cmd_run(a),
        RunbookCommand::Resume(a) => cmd_resume(a),
        RunbookCommand::Closeout(a) => cmd_closeout(a),
        RunbookCommand::Unported(rest) => not_ported_subcommand("runbook", rest),
    }
}

fn runs_root(target: &Path) -> PathBuf {
    target.join(".brigade").join("runbooks").join("runs")
}

fn split_shell_tokens(command: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_token = false;

    for ch in command.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            has_token = true;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => current.push(ch),
            }
            has_token = true;
            continue;
        }
        match ch {
            '\\' => {
                escaped = true;
                has_token = true;
            }
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            c if c.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            _ => {
                current.push(ch);
                has_token = true;
            }
        }
    }
    if in_single || in_double || escaped {
        return None;
    }
    if has_token {
        tokens.push(current);
    }
    Some(tokens)
}

fn command_name(command: &str) -> String {
    let Some(tokens) = split_shell_tokens(command) else {
        return String::new();
    };
    let Some(first) = tokens.first() else {
        return String::new();
    };
    Path::new(first)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(first)
        .to_string()
}

fn is_dangerous_command(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    if lower.contains("git reset --hard")
        || lower.contains("git checkout --")
        || lower.contains("mkfs")
        || lower.contains(":(){")
        || lower.contains(": () {")
    {
        return true;
    }
    let tokens = split_shell_tokens(&lower).unwrap_or_default();
    for (idx, tok) in tokens.iter().enumerate() {
        let base = Path::new(tok)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(tok);
        if matches!(base, "shutdown" | "reboot") {
            return true;
        }
        if base == "rm" {
            for flag in tokens.iter().skip(idx + 1) {
                if flag == "--" {
                    break;
                }
                if flag.starts_with('-') && flag.contains('r') && flag.contains('f') {
                    return true;
                }
            }
        }
    }
    false
}

fn read_runbook(path: &Path, require_pin_hashes: bool) -> Result<Map<String, JsonValue>, String> {
    let raw =
        std::fs::read_to_string(path).map_err(|err| format!("invalid runbook JSON: {err}"))?;
    let val: JsonValue =
        serde_json::from_str(&raw).map_err(|err| format!("invalid runbook JSON: {err}"))?;
    let Some(obj) = val.as_object() else {
        return Err("runbook must be a JSON object".into());
    };
    let Some(steps) = obj.get("steps").and_then(JsonValue::as_array) else {
        return Err("runbook.steps must be a non-empty list".into());
    };
    if steps.is_empty() {
        return Err("runbook.steps must be a non-empty list".into());
    }
    for (idx, step) in steps.iter().enumerate() {
        let valid = step
            .as_object()
            .and_then(|s| s.get("run"))
            .and_then(JsonValue::as_str)
            .is_some_and(|r| !r.trim().is_empty());
        if !valid {
            return Err(format!(
                "runbook step {} must contain a non-empty run string",
                idx + 1
            ));
        }
    }
    if let Some(pins_val) = obj.get("pins") {
        let Some(pins) = pins_val.as_array() else {
            return Err("runbook.pins must be a list when configured".into());
        };
        for (idx, pin) in pins.iter().enumerate() {
            let Some(pobj) = pin.as_object() else {
                return Err(format!("runbook pin {} must be an object", idx + 1));
            };
            let cmd_ok = pobj
                .get("command")
                .and_then(JsonValue::as_str)
                .is_some_and(|c| !c.trim().is_empty());
            if !cmd_ok {
                return Err(format!(
                    "runbook pin {} must contain a non-empty command",
                    idx + 1
                ));
            }
            if require_pin_hashes {
                let sha_ok = pobj
                    .get("sha256")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !sha_ok {
                    return Err(format!(
                        "runbook pin {} must contain a non-empty sha256",
                        idx + 1
                    ));
                }
            }
            for field in ["path", "sha256", "version_cmd", "version"] {
                if let Some(fv) = pobj.get(field) {
                    if !fv.is_null() && !fv.is_string() {
                        return Err(format!(
                            "runbook pin {} field {field} must be a string",
                            idx + 1
                        ));
                    }
                }
            }
        }
    }
    Ok(obj.clone())
}

fn validate_safe_id(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains("..")
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
        || !value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.'))
    {
        return Err(format!(
            "unsafe {label} '{value}': must use only [A-Za-z0-9._-] without path separators or '..'"
        ));
    }
    Ok(())
}

fn resolve_step_cwd(target: &Path, step_cwd: Option<&str>) -> PathBuf {
    let base = target
        .canonicalize()
        .unwrap_or_else(|_| target.to_path_buf());
    let Some(raw) = step_cwd.map(str::trim).filter(|s| !s.is_empty()) else {
        return base;
    };
    let candidate = PathBuf::from(raw);
    let joined = if candidate.is_absolute() {
        candidate
    } else {
        base.join(candidate)
    };
    joined.canonicalize().unwrap_or(joined)
}

fn is_executable_file(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_step_argv0(argv0: &str, cwd: &Path) -> Option<PathBuf> {
    if argv0.is_empty() {
        return None;
    }
    let cwd_abs = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    let p = PathBuf::from(argv0);
    let has_sep = argv0.contains('/') || argv0.contains('\\') || p.is_absolute();
    if has_sep {
        let candidate = if p.is_absolute() { p } else { cwd_abs.join(p) };
        if is_executable_file(&candidate) {
            return Some(candidate.canonicalize().unwrap_or(candidate));
        }
        return None;
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let dir_abs = if dir.is_absolute() {
            dir
        } else {
            cwd_abs.join(dir)
        };
        let candidate = dir_abs.join(argv0);
        if is_executable_file(&candidate) {
            return Some(candidate.canonicalize().unwrap_or(candidate));
        }
    }
    None
}

fn run_command_with_timeout(
    spec: &CommandSpec,
    cwd: &Path,
    timeout_secs: Option<f64>,
    timeout_message: &str,
) -> (i32, bool, Vec<u8>, Vec<u8>) {
    let mut cmd = match spec {
        CommandSpec::Shell(run_str) => {
            if cfg!(windows) {
                let mut c = Command::new("cmd");
                c.args(["/C", run_str]);
                c
            } else {
                let mut c = Command::new("sh");
                c.args(["-c", run_str]);
                c
            }
        }
        CommandSpec::Argv(argv) => {
            let Some((prog, args)) = argv.split_first() else {
                return (127, false, Vec::new(), b"empty command argv\n".to_vec());
            };
            let mut c = Command::new(prog);
            c.args(args);
            c
        }
    };
    cmd.current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => return (127, false, Vec::new(), err.to_string().into_bytes()),
    };
    let stdout_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let stdout_handle = child.stdout.take().map(|mut pipe| {
        let dst = std::sync::Arc::clone(&stdout_buf);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = pipe.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if let Ok(mut guard) = dst.lock() {
                    guard.extend_from_slice(&chunk[..n]);
                }
            }
        })
    });
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        let dst = std::sync::Arc::clone(&stderr_buf);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = pipe.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if let Ok(mut guard) = dst.lock() {
                    guard.extend_from_slice(&chunk[..n]);
                }
            }
        })
    });
    let deadline = timeout_secs
        .filter(|s| s.is_finite() && *s > 0.0)
        .map(|s| Instant::now() + Duration::from_secs_f64(s));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        timed_out = true;
                        #[cfg(unix)]
                        {
                            let pgid = format!("-{}", child.id());
                            let _ = Command::new("kill")
                                .args(["-TERM", "--", &pgid])
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status();
                            let grace = Instant::now() + Duration::from_millis(100);
                            while Instant::now() < grace {
                                if matches!(child.try_wait(), Ok(Some(_))) {
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(10));
                            }
                            let _ = Command::new("kill")
                                .args(["-KILL", "--", &pgid])
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .status();
                        }
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break None,
        }
    };
    if timed_out {
        // Snapshot already-captured output without blocking on grandchildren holding pipes open.
        let stdout_bytes = stdout_buf.lock().map(|g| g.clone()).unwrap_or_default();
        let mut stderr_bytes = stderr_buf.lock().map(|g| g.clone()).unwrap_or_default();
        if !stderr_bytes.is_empty() && !stderr_bytes.ends_with(b"\n") {
            stderr_bytes.push(b'\n');
        }
        stderr_bytes.extend_from_slice(timeout_message.as_bytes());
        stderr_bytes.push(b'\n');
        return (124, true, stdout_bytes, stderr_bytes);
    }
    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
    let stdout_bytes = stdout_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let stderr_bytes = stderr_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let exit_code = status.and_then(|s| s.code()).unwrap_or(1);
    (exit_code, false, stdout_bytes, stderr_bytes)
}

fn run_shell_with_timeout(
    run_str: &str,
    cwd: &Path,
    timeout_secs: Option<u64>,
) -> (i32, bool, Vec<u8>, Vec<u8>) {
    run_command_with_timeout(
        &CommandSpec::Shell(run_str.to_string()),
        cwd,
        timeout_secs.map(|s| s as f64),
        "step timed out",
    )
}

fn build_plan_payload(target: &Path, runbook_path: &Path) -> Result<JsonValue, String> {
    let payload = read_runbook(runbook_path, true)?;
    let runbook_id = payload
        .get("id")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            runbook_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("runbook")
                .to_string()
        });
    validate_safe_id("runbook_id", &runbook_id)?;
    let description = payload
        .get("description")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let allowed: Option<Vec<String>> = payload
        .get("allowed_commands")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty());

    let mut policy_failures: Vec<String> = Vec::new();
    let mut steps_out: Vec<JsonValue> = Vec::new();
    let raw_steps = payload
        .get("steps")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();

    for (idx, step) in raw_steps.iter().enumerate() {
        let index = idx + 1;
        let sobj = step.as_object().unwrap();
        let step_id = sobj
            .get("id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("step-{index}"));
        validate_safe_id("step_id", &step_id)?;
        let run_str = sobj
            .get("run")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let step_cwd = resolve_step_cwd(target, sobj.get("cwd").and_then(JsonValue::as_str));
        let timeout_seconds = sobj.get("timeout_seconds").and_then(JsonValue::as_u64);
        let cmd = command_name(&run_str);
        if is_dangerous_command(&run_str) {
            policy_failures.push(format!(
                "step {index} ({step_id}) matched destructive pattern"
            ));
        }
        let step_allowed: Option<Vec<String>> = sobj
            .get("allowed_commands")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty());
        let effective_allowed = step_allowed.as_ref().or(allowed.as_ref());
        if let Some(allowed_list) = effective_allowed {
            if !allowed_list.iter().any(|a| a == &cmd) {
                policy_failures.push(format!(
                    "step {index} ({step_id}) command '{cmd}' is not in allowed_commands"
                ));
            }
            if SHELL_INTERPRETERS.contains(&cmd.as_str()) {
                if let Some(tokens) = split_shell_tokens(&run_str) {
                    if tokens.iter().skip(1).any(|t| t == "-c") {
                        policy_failures.push(format!(
                            "step {index} ({step_id}) shell inline script (-c) bypasses allowed_commands"
                        ));
                    }
                }
            }
        }
        steps_out.push(json!({
            "index": index,
            "id": step_id,
            "run": run_str,
            "command": cmd,
            "cwd": step_cwd.display().to_string(),
            "timeout_seconds": timeout_seconds,
        }));
    }

    let consequential = payload
        .get("consequential")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let contract_payload = verification_contract::extract_contract_payload(&payload);
    let contract_view =
        verification_contract::contract_plan_view(contract_payload, consequential, false);
    let has_verification_contract = contract_payload.is_some();
    let mut plan = json!({
        "target": target.display().to_string(),
        "runbook_path": runbook_path.display().to_string(),
        "runbook_id": runbook_id,
        "description": description,
        "file_approved": payload.get("approved").and_then(JsonValue::as_bool).unwrap_or(false),
        "consequential": consequential,
        "has_verification_contract": has_verification_contract,
        "verification_contract": contract_view,
        "policy_valid": policy_failures.is_empty(),
        "policy_failures": policy_failures,
        "step_count": steps_out.len(),
        "steps": steps_out,
        "boundaries": [
            "Runs only when the operator passes --approved on the command line; an approved=true baked into the runbook file is ignored.",
            "Executes arbitrary foreground shell commands from the runbook file, which is only as trustworthy as whoever wrote it. Review every step before approving.",
            "The destructive deny-list is advisory, not a security boundary; it is trivially bypassable.",
            "Writes stdout, stderr, and JSON receipts under .brigade/runbooks/runs/.",
        ],
    });
    if let Some(pins) = payload.get("pins").and_then(JsonValue::as_array) {
        if !pins.is_empty() {
            if let Some(obj) = plan.as_object_mut() {
                obj.insert("pins".into(), JsonValue::Array(pins.clone()));
            }
        }
    }
    Ok(plan)
}

fn cmd_plan(args: &RunbookPlanArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    let runbook = resolve_target_dir(&args.runbook);
    let plan = match build_plan_payload(&target, &runbook) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let policy_valid = plan
        .get("policy_valid")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let contract_blockers: Vec<String> = plan
        .get("verification_contract")
        .and_then(|vc| vc.get("blockers"))
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let exit_code = if policy_valid && contract_blockers.is_empty() {
        0
    } else {
        1
    };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&plan)),
            stderr: None,
        };
    }
    let mut lines = vec![
        format!(
            "runbook: {} ({} steps)",
            plan.get("runbook_id")
                .and_then(JsonValue::as_str)
                .unwrap_or(""),
            plan.get("step_count")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0)
        ),
        format!("policy_valid: {policy_valid}"),
    ];
    if let Some(vc) = plan
        .get("verification_contract")
        .and_then(JsonValue::as_object)
    {
        let present = vc
            .get("present")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let complete = vc
            .get("complete")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let consequential = vc
            .get("consequential")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        if present || consequential {
            lines.push(format!(
                "verification_contract: present={present} complete={complete} consequential={consequential}"
            ));
        }
    }
    if let Some(steps) = plan.get("steps").and_then(JsonValue::as_array) {
        for step in steps {
            let idx = step.get("index").and_then(JsonValue::as_u64).unwrap_or(0);
            let id = step.get("id").and_then(JsonValue::as_str).unwrap_or("");
            let run = step.get("run").and_then(JsonValue::as_str).unwrap_or("");
            lines.push(format!("  {idx}. [{id}] {run}"));
        }
    }
    if let Some(failures) = plan.get("policy_failures").and_then(JsonValue::as_array) {
        for failure in failures {
            if let Some(s) = failure.as_str() {
                lines.push(format!("policy_failure: {s}"));
            }
        }
    }
    for blocker in &contract_blockers {
        lines.push(format!("blocker: {blocker}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn file_sha256(path: &Path) -> Result<String, String> {
    let bytes =
        std::fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    Ok(sha256_hex(&bytes))
}

fn cmd_pin(args: &RunbookPinArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    let runbook_path = resolve_target_dir(&args.runbook);
    let mut payload = match read_runbook(&runbook_path, false) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };

    let mut targets: Vec<(String, String, PathBuf)> = Vec::new();
    if let Some(steps) = payload.get("steps").and_then(JsonValue::as_array) {
        for (idx, step) in steps.iter().enumerate() {
            if let Some(run_str) = step.get("run").and_then(JsonValue::as_str) {
                let argv0 = split_shell_tokens(run_str)
                    .and_then(|t| t.into_iter().next())
                    .unwrap_or_default();
                let step_id = step
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("step-{}", idx + 1));
                let step_cwd =
                    resolve_step_cwd(&target, step.get("cwd").and_then(JsonValue::as_str));
                if !argv0.is_empty() {
                    targets.push((step_id, argv0, step_cwd));
                }
            }
        }
    }

    let mut pins: Vec<JsonValue> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    for (step_id, argv0, step_cwd) in &targets {
        let Some(bin_path) = resolve_step_argv0(argv0, step_cwd) else {
            missing.push(argv0.clone());
            continue;
        };
        let sha = match file_sha256(&bin_path) {
            Ok(s) => s,
            Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
        };
        pins.push(json!({
            "step_id": step_id,
            "command": command_name(argv0),
            "path": bin_path.display().to_string(),
            "sha256": sha,
        }));
    }

    if !missing.is_empty() {
        return CommandOutcome::err(
            1,
            format!("error: missing commands for pin: {}", missing.join(", ")),
        );
    }

    if !args.dry_run {
        payload.insert("pins".into(), JsonValue::Array(pins.clone()));
        let rendered = format!("{}\n", json_pretty(&JsonValue::Object(payload)));
        if let Err(err) = std::fs::write(&runbook_path, rendered) {
            return CommandOutcome::err(
                2,
                format!("error: failed to write {}: {err}", runbook_path.display()),
            );
        }
    }

    let out = json!({
        "target": target.display().to_string(),
        "runbook_path": runbook_path.display().to_string(),
        "dry_run": args.dry_run,
        "pins": pins,
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&out));
    }
    let mut lines = vec![format!(
        "runbook_pin: {} ({} pin(s){})",
        runbook_path.display(),
        pins.len(),
        if args.dry_run { ", dry-run" } else { "" }
    )];
    for pin in &pins {
        let cmd = pin.get("command").and_then(JsonValue::as_str).unwrap_or("");
        let sha = pin.get("sha256").and_then(JsonValue::as_str).unwrap_or("");
        let short_sha: String = sha.chars().take(12).collect();
        lines.push(format!("  - {cmd}: {short_sha}..."));
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn verify_single_pin(pin: &JsonValue, resolved: Option<PathBuf>) -> JsonValue {
    let cmd = pin.get("command").and_then(JsonValue::as_str).unwrap_or("");
    let expected = pin.get("sha256").and_then(JsonValue::as_str).unwrap_or("");
    let expected_path_raw = pin
        .get("path")
        .and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let path_is_relative = expected_path_raw.is_some_and(|p| !Path::new(p).is_absolute());
    let expected_path = expected_path_raw.map(|p| {
        let pb = PathBuf::from(p);
        pb.canonicalize().unwrap_or(pb)
    });
    let (status, actual) = match (&resolved, path_is_relative) {
        (_, true) => ("mismatch", None),
        (None, false) => ("missing", None),
        (Some(p), false) => match file_sha256(p) {
            Ok(sha) => {
                let path_ok = expected_path.as_ref().is_none_or(|ep| ep == p);
                if sha == expected && path_ok {
                    ("ok", Some(sha))
                } else {
                    ("mismatch", Some(sha))
                }
            }
            Err(_) => ("missing", None),
        },
    };
    json!({
        "command": cmd,
        "expected_path": expected_path.map(|p| p.display().to_string()),
        "resolved_path": resolved.map(|p| p.display().to_string()),
        "expected_sha256": expected,
        "actual_sha256": actual,
        "status": status,
    })
}

fn check_pins(plan: &JsonValue) -> (Vec<JsonValue>, bool) {
    let mut checks = Vec::new();
    let mut all_ok = true;
    let Some(pins) = plan.get("pins").and_then(JsonValue::as_array) else {
        return (checks, true);
    };
    let steps = plan
        .get("steps")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();

    let mut matched_pin_indices = vec![false; pins.len()];
    for step in &steps {
        let run_str = step.get("run").and_then(JsonValue::as_str).unwrap_or("");
        let step_cwd = step
            .get("cwd")
            .and_then(JsonValue::as_str)
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let argv0 = split_shell_tokens(run_str)
            .and_then(|t| t.into_iter().next())
            .unwrap_or_default();
        let step_cmd = command_name(&argv0);
        let resolved = resolve_step_argv0(&argv0, &step_cwd);
        let step_id = step.get("id").and_then(JsonValue::as_str);
        let chosen_idx = pins
            .iter()
            .enumerate()
            .find(|(pi, pin)| {
                !matched_pin_indices[*pi]
                    && step_id.is_some()
                    && pin.get("step_id").and_then(JsonValue::as_str) == step_id
            })
            .map(|(pi, _)| pi)
            .or_else(|| {
                // Legacy pins without step_id apply to every step invoking that command.
                pins.iter()
                    .enumerate()
                    .find(|(_, pin)| {
                        pin.get("step_id").is_none() && {
                            let pcmd = pin.get("command").and_then(JsonValue::as_str).unwrap_or("");
                            pcmd == argv0 || pcmd == step_cmd
                        }
                    })
                    .map(|(pi, _)| pi)
            });
        if let Some(pi) = chosen_idx {
            matched_pin_indices[pi] = true;
            let check = verify_single_pin(&pins[pi], resolved);
            if check.get("status").and_then(JsonValue::as_str) != Some("ok") {
                all_ok = false;
            }
            checks.push(check);
        }
    }
    for (pi, pin) in pins.iter().enumerate() {
        if matched_pin_indices[pi] {
            continue;
        }
        let cmd = pin.get("command").and_then(JsonValue::as_str).unwrap_or("");
        let resolved = pin
            .get("path")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|p| {
                let pb = PathBuf::from(p);
                if pb.is_absolute() && pb.is_file() {
                    Some(pb.canonicalize().unwrap_or(pb))
                } else {
                    None
                }
            })
            .or_else(|| which_bin(cmd).map(|p| p.canonicalize().unwrap_or(p)));
        let check = verify_single_pin(pin, resolved);
        if check.get("status").and_then(JsonValue::as_str) != Some("ok") {
            all_ok = false;
        }
        checks.push(check);
    }
    (checks, all_ok)
}

fn unique_run_dir(target: &Path, run_id_base: &str) -> Result<(String, PathBuf), String> {
    let root = runs_root(target);
    std::fs::create_dir_all(&root)
        .map_err(|err| format!("failed to create {}: {err}", root.display()))?;
    for idx in 0..100 {
        let run_id = if idx == 0 {
            run_id_base.to_string()
        } else {
            format!("{run_id_base}-{}", idx + 1)
        };
        let dir = root.join(&run_id);
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok((run_id, dir)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("failed to create {}: {err}", dir.display())),
        }
    }
    Err(format!(
        "could not allocate unique runbook run id for {run_id_base}"
    ))
}

#[allow(clippy::too_many_arguments)]
fn execute_plan(
    target: &Path,
    runbook_path: &Path,
    plan: &JsonValue,
    approved: bool,
    dry_run: bool,
    allow_pin_mismatch: bool,
    start_index: usize,
    source_run_id: Option<&str>,
    json_output: bool,
) -> CommandOutcome {
    let policy_valid = plan
        .get("policy_valid")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if !policy_valid {
        return CommandOutcome::err(
            1,
            "error: runbook failed policy validation; run `brigade runbook plan`",
        );
    }
    let contract_view = plan
        .get("verification_contract")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let contract_blockers: Vec<String> = contract_view
        .get("blockers")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if !contract_blockers.is_empty() {
        let runbook_id = plan
            .get("runbook_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("runbook");
        if json_output {
            return CommandOutcome {
                exit_code: 2,
                stdout: Some(json_pretty(&json!({
                    "target": target.display().to_string(),
                    "status": "verification-contract-incomplete",
                    "runbook_id": runbook_id,
                    "verification_contract": contract_view,
                    "blockers": contract_blockers,
                }))),
                stderr: None,
            };
        }
        let mut msg = vec![
            "error: consequential runbook is incomplete without verification_contract".to_string(),
        ];
        for blocker in &contract_blockers {
            msg.push(format!("  blocker: {blocker}"));
        }
        return CommandOutcome::err(2, msg.join("\n"));
    }
    let active_contract = if contract_view
        .get("present")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false)
        && contract_view
            .get("complete")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
    {
        contract_view
            .get("contract")
            .and_then(JsonValue::as_object)
            .and_then(|m| verification_contract::contract_from_payload(m, false).ok())
    } else {
        None
    };
    if !approved {
        return CommandOutcome::err(
            2,
            "error: runbook execution requires explicit --approved (review steps with `brigade runbook plan` first)",
        );
    }
    let (pin_checks, pins_ok) = check_pins(plan);
    if !pins_ok && !allow_pin_mismatch {
        return CommandOutcome::err(
            1,
            "error: runbook pin mismatch; inspect the binary and re-pin with `brigade runbook pin`",
        );
    }
    if dry_run {
        let mut dry = plan.clone();
        if let Some(obj) = dry.as_object_mut() {
            obj.insert("dry_run".into(), json!(true));
            obj.insert("approved".into(), json!(approved));
            if !pin_checks.is_empty() {
                obj.insert("pin_checks".into(), JsonValue::Array(pin_checks));
            }
        }
        if json_output {
            return CommandOutcome::ok(json_pretty(&dry));
        }
        return CommandOutcome::ok(format!(
            "runbook_dry_run: {} ({} steps)",
            plan.get("runbook_id")
                .and_then(JsonValue::as_str)
                .unwrap_or(""),
            plan.get("step_count")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0)
        ));
    }

    if let Some(ref contract) = active_contract {
        if let Err(err) = verification_contract::resolve_verifier_command(contract) {
            return CommandOutcome::err(2, format!("error: {err}"));
        }
    }
    let signing_key = match load_key(target) {
        Ok(k) => k,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let started_at = utc_now_iso_z();
    let stamp = started_at
        .get(..19)
        .unwrap_or(&started_at)
        .replace(['-', ':'], "");
    let runbook_id = plan
        .get("runbook_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("runbook");
    if let Err(err) = validate_safe_id("runbook_id", runbook_id) {
        return CommandOutcome::err(2, format!("error: {err}"));
    }
    let run_id_base = format!("{stamp}-{runbook_id}");
    let (run_id, run_dir) = match unique_run_dir(target, &run_id_base) {
        Ok(pair) => pair,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };

    let raw_steps = plan
        .get("steps")
        .and_then(JsonValue::as_array)
        .cloned()
        .unwrap_or_default();
    let mut step_results: Vec<JsonValue> = Vec::new();
    let mut log_digests: BTreeMap<String, JsonValue> = BTreeMap::new();
    let mut overall_status = "completed";

    for step in &raw_steps {
        let idx = step.get("index").and_then(JsonValue::as_u64).unwrap_or(1) as usize;
        let step_id = step.get("id").and_then(JsonValue::as_str).unwrap_or("step");
        let run_str = step.get("run").and_then(JsonValue::as_str).unwrap_or("");
        if idx < start_index {
            step_results.push(json!({
                "index": idx,
                "id": step_id,
                "run": run_str,
                "status": "completed",
                "skipped_resumed": true,
            }));
            continue;
        }
        let step_cwd = step
            .get("cwd")
            .and_then(JsonValue::as_str)
            .map(PathBuf::from)
            .unwrap_or_else(|| target.to_path_buf());
        let timeout_seconds = step.get("timeout_seconds").and_then(JsonValue::as_u64);
        let step_started = utc_now_iso_z();
        let (exit_code, timed_out, stdout_bytes, stderr_bytes) =
            run_shell_with_timeout(run_str, &step_cwd, timeout_seconds);
        let step_completed = utc_now_iso_z();

        let stdout_name = format!("step-{idx:02}-{step_id}.stdout.log");
        let stderr_name = format!("step-{idx:02}-{step_id}.stderr.log");
        let stdout_path = run_dir.join(&stdout_name);
        let stderr_path = run_dir.join(&stderr_name);
        let _ = std::fs::write(&stdout_path, &stdout_bytes);
        let _ = std::fs::write(&stderr_path, &stderr_bytes);
        log_digests.insert(stdout_name, json!(sha256_hex(&stdout_bytes)));
        log_digests.insert(stderr_name, json!(sha256_hex(&stderr_bytes)));

        let step_status = if exit_code == 0 {
            "completed"
        } else {
            "failed"
        };
        step_results.push(json!({
            "index": idx,
            "id": step_id,
            "run": run_str,
            "cwd": step_cwd.display().to_string(),
            "status": step_status,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "started_at": step_started,
            "completed_at": step_completed,
            "stdout_log_path": stdout_path.display().to_string(),
            "stderr_log_path": stderr_path.display().to_string(),
        }));
        if exit_code != 0 {
            overall_status = "failed";
            break;
        }
    }

    let mut contract_fields: Map<String, JsonValue> = Map::new();
    if let Some(ref contract) = active_contract {
        contract_fields.insert("verification_contract".into(), contract.to_json());
        if overall_status == "completed" {
            contract_fields.insert(
                "model_completion".into(),
                verification_contract::model_completion_payload(
                    "completed",
                    Some("all runbook steps completed"),
                ),
            );
            let mut verification_passed = false;
            match verification_contract::resolve_verifier_command(contract) {
                Err(reason) => {
                    contract_fields.insert(
                        "verification".into(),
                        verification_contract::verification_outcome_payload(
                            "rejected",
                            Some(2),
                            Some(&reason),
                            None,
                        ),
                    );
                    contract_fields.insert(
                        "budget_use".into(),
                        verification_contract::budget_use_payload(contract, 0.0, None),
                    );
                    overall_status = "failed";
                }
                Ok(verifier_cmd) => {
                    let verifier_cwd = resolve_step_cwd(target, contract.verifier.cwd.as_deref());
                    let verifier_timeout = contract
                        .verifier
                        .timeout_seconds
                        .map(|t| t.min(contract.budget.latency_seconds))
                        .unwrap_or(contract.budget.latency_seconds);
                    let verify_start = Instant::now();
                    let (v_rc, v_timed_out, v_stdout, v_stderr) = run_command_with_timeout(
                        &verifier_cmd,
                        &verifier_cwd,
                        Some(verifier_timeout),
                        "verifier timed out",
                    );
                    let verify_elapsed = verify_start.elapsed().as_secs_f64();

                    let v_stdout_name = "verification.stdout.log".to_string();
                    let v_stderr_name = "verification.stderr.log".to_string();
                    let v_stdout_path = run_dir.join(&v_stdout_name);
                    let v_stderr_path = run_dir.join(&v_stderr_name);
                    let _ = std::fs::write(&v_stdout_path, &v_stdout);
                    let _ = std::fs::write(&v_stderr_path, &v_stderr);
                    log_digests.insert(v_stdout_name, json!(sha256_hex(&v_stdout)));
                    log_digests.insert(v_stderr_name, json!(sha256_hex(&v_stderr)));

                    let within_budget = verify_elapsed <= contract.budget.latency_seconds;
                    let (v_status, v_detail) = if v_timed_out {
                        ("failed", Some("verifier timed out"))
                    } else if v_rc == 0 && within_budget {
                        verification_passed = true;
                        ("passed", None)
                    } else if v_rc == 0 {
                        ("failed", Some("verifier exceeded budget latency_seconds"))
                    } else {
                        ("failed", Some("verifier exited with non-zero status"))
                    };

                    let mut v_outcome = verification_contract::verification_outcome_payload(
                        v_status,
                        Some(v_rc),
                        v_detail,
                        Some(verifier_cmd.display_value()),
                    );
                    if let Some(vobj) = v_outcome.as_object_mut() {
                        vobj.insert(
                            "stdout_log_path".into(),
                            json!(v_stdout_path.display().to_string()),
                        );
                        vobj.insert(
                            "stderr_log_path".into(),
                            json!(v_stderr_path.display().to_string()),
                        );
                    }
                    contract_fields.insert("verification".into(), v_outcome);
                    contract_fields.insert(
                        "budget_use".into(),
                        verification_contract::budget_use_payload(contract, verify_elapsed, None),
                    );
                    if !verification_passed {
                        overall_status = "failed";
                    }
                }
            }

            if !verification_passed {
                let policy = contract.rollback.policy.as_str();
                match verification_contract::resolve_rollback_command(contract) {
                    Ok(None) => {
                        let detail = if policy == "manual" {
                            "manual rollback required by verification_contract"
                        } else {
                            "rollback policy is none"
                        };
                        contract_fields.insert(
                            "rollback".into(),
                            verification_contract::rollback_outcome_payload(
                                "skipped",
                                policy,
                                None,
                                Some(detail),
                                None,
                            ),
                        );
                    }
                    Err(reason) => {
                        contract_fields.insert(
                            "rollback".into(),
                            verification_contract::rollback_outcome_payload(
                                "rejected",
                                policy,
                                None,
                                Some(&reason),
                                None,
                            ),
                        );
                    }
                    Ok(Some(rb_cmd)) => {
                        let rb_cwd = resolve_step_cwd(target, contract.rollback.cwd.as_deref());
                        let (rb_rc, rb_timed_out, rb_stdout, rb_stderr) = run_command_with_timeout(
                            &rb_cmd,
                            &rb_cwd,
                            contract.rollback.timeout_seconds,
                            "rollback timed out",
                        );
                        let rb_stdout_name = "rollback.stdout.log".to_string();
                        let rb_stderr_name = "rollback.stderr.log".to_string();
                        let rb_stdout_path = run_dir.join(&rb_stdout_name);
                        let rb_stderr_path = run_dir.join(&rb_stderr_name);
                        let _ = std::fs::write(&rb_stdout_path, &rb_stdout);
                        let _ = std::fs::write(&rb_stderr_path, &rb_stderr);
                        log_digests.insert(rb_stdout_name, json!(sha256_hex(&rb_stdout)));
                        log_digests.insert(rb_stderr_name, json!(sha256_hex(&rb_stderr)));

                        let (rb_status, rb_detail) = if rb_timed_out {
                            ("failed", Some("rollback timed out"))
                        } else if rb_rc == 0 {
                            ("completed", None)
                        } else {
                            (
                                "failed",
                                Some("rollback command exited with non-zero status"),
                            )
                        };
                        let mut rb_outcome = verification_contract::rollback_outcome_payload(
                            rb_status,
                            policy,
                            Some(rb_rc),
                            rb_detail,
                            Some(rb_cmd.display_value()),
                        );
                        if let Some(robj) = rb_outcome.as_object_mut() {
                            robj.insert(
                                "stdout_log_path".into(),
                                json!(rb_stdout_path.display().to_string()),
                            );
                            robj.insert(
                                "stderr_log_path".into(),
                                json!(rb_stderr_path.display().to_string()),
                            );
                        }
                        contract_fields.insert("rollback".into(), rb_outcome);
                    }
                }
            }
        } else {
            contract_fields.insert(
                "model_completion".into(),
                verification_contract::model_completion_payload(
                    "failed",
                    Some("one or more runbook steps failed"),
                ),
            );
            contract_fields.insert(
                "verification".into(),
                verification_contract::verification_outcome_payload(
                    "not_run",
                    None,
                    Some("skipped because runbook steps did not complete"),
                    None,
                ),
            );
            contract_fields.insert(
                "budget_use".into(),
                verification_contract::budget_use_payload(contract, 0.0, None),
            );
        }
    }

    let receipt_path = run_dir.join("receipt.json");
    let mut receipt = json!({
        "run_id": run_id,
        "runbook_id": runbook_id,
        "runbook_path": runbook_path.display().to_string(),
        "target": target.display().to_string(),
        "approved": true,
        "start_index": start_index,
        "status": overall_status,
        "started_at": started_at,
        "completed_at": utc_now_iso_z(),
        "steps": step_results,
        "receipt_path": receipt_path.display().to_string(),
    });
    if let Some(obj) = receipt.as_object_mut() {
        for (k, v) in contract_fields {
            obj.insert(k, v);
        }
    }
    if let Some(src) = source_run_id {
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("source_run_id".into(), json!(src));
        }
    }
    if !pin_checks.is_empty() {
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("pin_checks".into(), JsonValue::Array(pin_checks));
        }
    }
    let receipt_sha256 = receipt
        .as_object()
        .map(|obj| canonical_json_digest(obj, &["digests"]))
        .unwrap_or_default();
    let mut digests_obj = Map::new();
    digests_obj.insert("algorithm".into(), json!("sha256"));
    digests_obj.insert(
        "logs".into(),
        JsonValue::Object(log_digests.into_iter().collect()),
    );
    digests_obj.insert("receipt_sha256".into(), json!(receipt_sha256));
    if let Some((key_bytes, key_id)) = signing_key {
        let signature = hmac_sha256_hex(&key_bytes, receipt_sha256.as_bytes());
        digests_obj.insert("signature".into(), json!(signature));
        digests_obj.insert("key_id".into(), json!(key_id));
    }
    if let Some(obj) = receipt.as_object_mut() {
        obj.insert("digests".into(), JsonValue::Object(digests_obj));
    }

    let rendered = format!("{}\n", json_pretty(&receipt));
    if let Err(err) = std::fs::write(&receipt_path, rendered) {
        return CommandOutcome::err(
            2,
            format!("error: failed to write {}: {err}", receipt_path.display()),
        );
    }

    let exit_code = if overall_status == "completed" { 0 } else { 1 };
    if json_output {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&receipt)),
            stderr: None,
        };
    }
    CommandOutcome {
        exit_code,
        stdout: Some(format!(
            "runbook_run: {run_id}\nstatus: {overall_status}\nreceipt: {}",
            receipt_path.display()
        )),
        stderr: None,
    }
}

fn load_all_receipts(target: &Path) -> Vec<JsonValue> {
    let root = runs_root(target);
    let Ok(read_dir) = std::fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut receipts = Vec::new();
    for entry in read_dir.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let path = dir.join("receipt.json");
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<JsonValue>(&raw) else {
            continue;
        };
        if val.is_object() {
            receipts.push(val);
        }
    }
    receipts.sort_by(|a, b| {
        let ka = a
            .get("started_at")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let kb = b
            .get("started_at")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        kb.cmp(ka)
    });
    receipts
}

fn resolve_receipt(target: &Path, run_id: &str) -> Result<JsonValue, String> {
    let receipts = load_all_receipts(target);
    if run_id == "latest" {
        return receipts
            .into_iter()
            .next()
            .ok_or_else(|| "no runbook runs found".to_string());
    }
    let matches: Vec<JsonValue> = receipts
        .into_iter()
        .filter(|r| {
            r.get("run_id")
                .and_then(JsonValue::as_str)
                .is_some_and(|id| id.starts_with(run_id))
        })
        .collect();
    if matches.is_empty() {
        return Err(format!("runbook run not found: {run_id}"));
    }
    if matches.len() > 1 {
        return Err(format!("runbook run id is ambiguous: {run_id}"));
    }
    Ok(matches.into_iter().next().unwrap())
}

fn cmd_run(args: &RunbookRunArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    if let Some(ref resume_id) = args.resume_run_id {
        let receipt = match resolve_receipt(&target, resume_id) {
            Ok(r) => r,
            Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
        };
        let failed_step = receipt
            .get("steps")
            .and_then(JsonValue::as_array)
            .and_then(|steps| {
                steps
                    .iter()
                    .find(|s| s.get("status").and_then(JsonValue::as_str) != Some("completed"))
            });
        let run_id_str = receipt
            .get("run_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let Some(failed) = failed_step else {
            if args.json {
                return CommandOutcome::ok(json_pretty(&json!({
                    "target": target.display().to_string(),
                    "status": "no-failed-step",
                    "run_id": run_id_str,
                })));
            }
            return CommandOutcome::ok(format!(
                "runbook_retry: {run_id_str}\nstatus: no-failed-step"
            ));
        };
        let runbook_path = PathBuf::from(
            receipt
                .get("runbook_path")
                .and_then(JsonValue::as_str)
                .unwrap_or(""),
        );
        let plan = match build_plan_payload(&target, &runbook_path) {
            Ok(p) => p,
            Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
        };
        let start_idx = failed.get("index").and_then(JsonValue::as_u64).unwrap_or(1) as usize;
        return execute_plan(
            &target,
            &runbook_path,
            &plan,
            args.approved,
            args.dry_run,
            args.allow_pin_mismatch,
            start_idx,
            Some(run_id_str),
            args.json,
        );
    }

    let Some(ref rb) = args.runbook else {
        return CommandOutcome::err(
            2,
            "error: runbook run requires a runbook path unless --resume is used",
        );
    };
    let runbook_path = resolve_target_dir(rb);
    let plan = match build_plan_payload(&target, &runbook_path) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    execute_plan(
        &target,
        &runbook_path,
        &plan,
        args.approved,
        args.dry_run,
        args.allow_pin_mismatch,
        1,
        None,
        args.json,
    )
}

fn cmd_resume(args: &RunbookResumeArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    let receipt = match resolve_receipt(&target, &args.run_id) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let next = receipt
        .get("steps")
        .and_then(JsonValue::as_array)
        .and_then(|steps| {
            steps
                .iter()
                .find(|s| s.get("status").and_then(JsonValue::as_str) != Some("completed"))
                .cloned()
        });
    let run_id = receipt
        .get("run_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let runbook_path = receipt
        .get("runbook_path")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let suggested = format!(
        "brigade runbook run {runbook_path} --target {} --resume {run_id} --approved",
        target.display()
    );
    let payload = json!({
        "target": target.display().to_string(),
        "run": receipt,
        "next": next,
        "suggested_command": suggested,
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let next_id = next
        .as_ref()
        .and_then(|n| n.get("id"))
        .and_then(JsonValue::as_str)
        .unwrap_or("none");
    let status = payload
        .get("run")
        .and_then(|r| r.get("status"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    CommandOutcome::ok(format!(
        "runbook_resume: {run_id}\nstatus: {status}\nnext: {next_id}\nsuggested_command: {suggested}"
    ))
}

fn cmd_closeout(args: &RunbookCloseoutArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    let receipt = match resolve_receipt(&target, &args.run_id) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let resolved_run_id = receipt
        .get("run_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    if resolved_run_id.is_empty()
        || resolved_run_id.contains('/')
        || resolved_run_id.contains('\\')
        || resolved_run_id.contains('\0')
        || resolved_run_id == "."
        || resolved_run_id == ".."
    {
        return CommandOutcome::err(
            2,
            format!("error: invalid run_id in receipt: {resolved_run_id}"),
        );
    }
    let root = runs_root(&target);
    let run_dir = root.join(&resolved_run_id);
    if std::fs::symlink_metadata(&run_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return CommandOutcome::err(
            2,
            format!(
                "error: refusing to write closeout through symlink: {}",
                run_dir.display()
            ),
        );
    }
    let closeout_path = run_dir.join("closeout.json");
    if std::fs::symlink_metadata(&closeout_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return CommandOutcome::err(
            2,
            format!(
                "error: refusing to write closeout through symlink: {}",
                closeout_path.display()
            ),
        );
    }
    let mut payload = json!({
        "run_id": resolved_run_id,
        "runbook_id": receipt.get("runbook_id").cloned().unwrap_or(JsonValue::Null),
        "status": args.status.as_str(),
        "reason": args.reason.as_deref().unwrap_or(""),
        "created_at": utc_now_iso_z(),
    });
    let rendered = format!("{}\n", json_pretty(&payload));
    if let Err(err) = std::fs::write(&closeout_path, rendered) {
        return CommandOutcome::err(
            2,
            format!("error: failed to write {}: {err}", closeout_path.display()),
        );
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.insert(
            "closeout_path".into(),
            json!(closeout_path.display().to_string()),
        );
    }
    let mut import_line: Option<String> = None;
    if args.import_issues {
        let records = closeout_import::failed_step_import_records(&receipt, &resolved_run_id);
        let summary = match closeout_import::append_import_records(&target, &records, args.dry_run)
        {
            Ok(s) => s,
            Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
        };
        import_line = Some(format!(
            "import_issues: {} created from {} failed step(s)",
            summary.created, summary.failed_step_count
        ));
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("import_issues".into(), summary.to_json());
        }
    }
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![
        format!("runbook_closeout: {resolved_run_id}"),
        format!("status: {}", args.status.as_str()),
        format!("closeout: {}", closeout_path.display()),
    ];
    if let Some(line) = import_line {
        lines.push(line);
    }
    CommandOutcome::ok(lines.join("\n"))
}
