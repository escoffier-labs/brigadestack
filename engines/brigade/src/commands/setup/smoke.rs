//! Post-install smoke checks for managed native Brigade components.
//!
//! Mirrors `src/brigade/component_install.py` smoke checks.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

pub const SMOKE_TIMEOUT: Duration = Duration::from_secs(30);

const JSONRPC_INIT_REQUEST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"brigade-setup","version":"1"}}}"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmokeOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub trait SmokeRunner {
    fn run(
        &self,
        argv: &[String],
        stdin_data: Option<&str>,
        timeout: Duration,
    ) -> Result<SmokeOutput, String>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemSmokeRunner;

impl SmokeRunner for SystemSmokeRunner {
    fn run(
        &self,
        argv: &[String],
        stdin_data: Option<&str>,
        timeout: Duration,
    ) -> Result<SmokeOutput, String> {
        let Some((program, args)) = argv.split_first() else {
            return Err("empty smoke command".to_string());
        };
        let mut cmd = Command::new(program);
        cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to run {program}: {e}"))?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let stdout_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stdout_pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });
        let stderr_handle = std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = stderr_pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        });

        if let Some(input) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(input.as_bytes());
                let _ = stdin.flush();
                drop(stdin);
            }
        }

        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(format!("timed out after {}s", timeout.as_secs()));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("failed waiting on {program}: {e}"));
                }
            }
        };

        let stdout_bytes = stdout_handle.join().unwrap_or_default();
        let stderr_bytes = stderr_handle.join().unwrap_or_default();
        Ok(SmokeOutput {
            exit_code: status.code().unwrap_or(1),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        })
    }
}

fn validate_managed_paths(
    managed_paths: &BTreeMap<String, PathBuf>,
    expected_components: &[String],
) -> Result<BTreeMap<String, PathBuf>, String> {
    let keys: BTreeSet<&str> = managed_paths.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = expected_components.iter().map(String::as_str).collect();
    if keys != expected {
        let missing: Vec<&str> = expected.difference(&keys).copied().collect();
        let extra: Vec<&str> = keys.difference(&expected).copied().collect();
        let mut parts = Vec::new();
        if !missing.is_empty() {
            parts.push(format!("missing: {}", missing.join(", ")));
        }
        if !extra.is_empty() {
            parts.push(format!("unexpected: {}", extra.join(", ")));
        }
        return Err(format!(
            "post-install smoke requires exactly {} managed paths; {}",
            expected.len(),
            parts.join("; ")
        ));
    }

    let mut resolved = BTreeMap::new();
    for cid in expected_components {
        let path = &managed_paths[cid];
        if !path.is_absolute() {
            return Err(format!(
                "post-install smoke for {cid} requires absolute managed path, got '{}'",
                path.display()
            ));
        }
        if !path.is_file() {
            return Err(format!(
                "post-install smoke for {cid}: managed executable missing: {}",
                path.display()
            ));
        }
        resolved.insert(cid.clone(), path.clone());
    }
    Ok(resolved)
}

fn smoke_code_graph(path: &Path, runner: &dyn SmokeRunner) -> Result<(), String> {
    let argv = vec![path.display().to_string(), "--version".to_string()];
    let out = runner
        .run(&argv, None, SMOKE_TIMEOUT)
        .map_err(|e| format!("brigade-code-graph smoke failed: {e}"))?;
    if out.exit_code != 0 {
        return Err(format!(
            "brigade-code-graph smoke failed: {} --version exited {}",
            path.display(),
            out.exit_code
        ));
    }
    if out.stdout.trim().is_empty() {
        return Err(format!(
            "brigade-code-graph smoke failed: {} --version produced empty stdout",
            path.display()
        ));
    }
    Ok(())
}

fn smoke_code_graph_mcp(path: &Path, runner: &dyn SmokeRunner) -> Result<(), String> {
    let argv = vec![path.display().to_string()];
    let out = runner
        .run(&argv, Some(JSONRPC_INIT_REQUEST), SMOKE_TIMEOUT)
        .map_err(|e| format!("brigade-code-graph-mcp smoke failed: {e}"))?;
    if out.exit_code != 0 {
        return Err(format!(
            "brigade-code-graph-mcp smoke failed: {} exited {}",
            path.display(),
            out.exit_code
        ));
    }
    let stdout = out.stdout.trim();
    if stdout.is_empty() {
        return Err(format!(
            "brigade-code-graph-mcp smoke failed: {} produced empty stdout",
            path.display()
        ));
    }
    let resp: Value = serde_json::from_str(stdout).map_err(|_| {
        format!(
            "brigade-code-graph-mcp smoke failed: {} returned malformed JSON-RPC response",
            path.display()
        )
    })?;
    let Some(obj) = resp.as_object() else {
        return Err(format!(
            "brigade-code-graph-mcp smoke failed: {} returned malformed JSON-RPC response",
            path.display()
        ));
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(format!(
            "brigade-code-graph-mcp smoke failed: {} returned invalid JSON-RPC version",
            path.display()
        ));
    }
    if obj.get("id").and_then(Value::as_i64) != Some(1) {
        return Err(format!(
            "brigade-code-graph-mcp smoke failed: {} JSON-RPC response id mismatch",
            path.display()
        ));
    }
    if !obj.contains_key("result") {
        return Err(format!(
            "brigade-code-graph-mcp smoke failed: {} JSON-RPC response missing result",
            path.display()
        ));
    }
    Ok(())
}

fn smoke_evidence(path: &Path, runner: &dyn SmokeRunner) -> Result<(), String> {
    let argv = vec![path.display().to_string(), "version".to_string()];
    let out = runner
        .run(&argv, None, SMOKE_TIMEOUT)
        .map_err(|e| format!("brigade-evidence smoke failed: {e}"))?;
    if out.exit_code != 0 {
        return Err(format!(
            "brigade-evidence smoke failed: {} version exited {}",
            path.display(),
            out.exit_code
        ));
    }
    Ok(())
}

fn smoke_help(name: &str, path: &Path, runner: &dyn SmokeRunner) -> Result<(), String> {
    let argv = vec![path.display().to_string(), "--help".to_string()];
    let out = runner
        .run(&argv, None, SMOKE_TIMEOUT)
        .map_err(|e| format!("{name} smoke failed: {e}"))?;
    if out.exit_code != 0 {
        return Err(format!(
            "{name} smoke failed: {} --help exited {}, expected 0",
            path.display(),
            out.exit_code
        ));
    }
    let combined = format!("{}{}", out.stdout, out.stderr).to_ascii_lowercase();
    if !combined.contains("usage") {
        return Err(format!(
            "{name} smoke failed: {} --help produced no help text",
            path.display()
        ));
    }
    Ok(())
}

fn smoke_sessionfind(path: &Path, runner: &dyn SmokeRunner) -> Result<(), String> {
    let argv = vec![path.display().to_string(), "--help".to_string()];
    let out = runner
        .run(&argv, None, SMOKE_TIMEOUT)
        .map_err(|e| format!("sessionfind smoke failed: {e}"))?;
    if out.exit_code != 0 {
        return Err(format!(
            "sessionfind smoke failed: {} --help exited {}, expected 0",
            path.display(),
            out.exit_code
        ));
    }
    let combined = format!("{}{}", out.stdout, out.stderr).to_ascii_lowercase();
    let ok = combined.contains("usage")
        || out
            .stdout
            .lines()
            .any(|line| line.trim().starts_with("sessionfind "));
    if !ok {
        return Err(format!(
            "sessionfind smoke failed: {} --help produced no help text",
            path.display()
        ));
    }
    Ok(())
}

fn smoke_agent_notify(path: &Path, runner: &dyn SmokeRunner) -> Result<(), String> {
    let argv = vec![
        path.display().to_string(),
        "version".to_string(),
        "--json".to_string(),
    ];
    let out = runner
        .run(&argv, None, SMOKE_TIMEOUT)
        .map_err(|e| format!("agent-notify smoke failed: {e}"))?;
    if out.exit_code != 0 {
        return Err(format!(
            "agent-notify smoke failed: {} version --json exited {}",
            path.display(),
            out.exit_code
        ));
    }
    let stdout = out.stdout.trim();
    if stdout.is_empty() {
        return Err(format!(
            "agent-notify smoke failed: {} version --json produced empty stdout",
            path.display()
        ));
    }
    let payload: Value = serde_json::from_str(stdout).map_err(|_| {
        format!(
            "agent-notify smoke failed: {} returned malformed JSON",
            path.display()
        )
    })?;
    let has_version = payload
        .as_object()
        .and_then(|o| o.get("version"))
        .is_some_and(|v| !v.is_null() && v.as_str().map(|s| !s.is_empty()).unwrap_or(true));
    if !has_version {
        return Err(format!(
            "agent-notify smoke failed: {} JSON missing version field",
            path.display()
        ));
    }
    Ok(())
}

fn smoke_brigade_hub(path: &Path, runner: &dyn SmokeRunner) -> Result<(), String> {
    let argv = vec![path.display().to_string(), "--version".to_string()];
    let out = runner
        .run(&argv, None, SMOKE_TIMEOUT)
        .map_err(|e| format!("brigade-hub smoke failed: {e}"))?;
    if out.exit_code != 0 {
        return Err(format!(
            "brigade-hub smoke failed: {} --version exited {}",
            path.display(),
            out.exit_code
        ));
    }
    if !out.stdout.starts_with("brigade-hub ") {
        return Err(format!(
            "brigade-hub smoke failed: {} --version did not name brigade-hub",
            path.display()
        ));
    }
    Ok(())
}

pub fn run_post_install_smoke(
    managed_paths: &BTreeMap<String, PathBuf>,
    expected_components: &[String],
    runner: &dyn SmokeRunner,
) -> Result<(), String> {
    let resolved = validate_managed_paths(managed_paths, expected_components)?;
    for cid in expected_components {
        let path = &resolved[cid];
        match cid.as_str() {
            "agent-notify" => smoke_agent_notify(path, runner)?,
            "brigade-hub" => smoke_brigade_hub(path, runner)?,
            "brigade-code-graph" => smoke_code_graph(path, runner)?,
            "brigade-code-graph-mcp" => smoke_code_graph_mcp(path, runner)?,
            "brigade-evidence" => smoke_evidence(path, runner)?,
            "brigade-evidence-gitlog" => smoke_help("brigade-evidence-gitlog", path, runner)?,
            "brigade-verify" => smoke_help("brigade-verify", path, runner)?,
            "sessionfind" => smoke_sessionfind(path, runner)?,
            other => {
                return Err(format!("no post-install smoke check defined for '{other}'"));
            }
        }
    }
    Ok(())
}
