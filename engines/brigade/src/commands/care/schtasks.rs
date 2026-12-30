//! Windows Task Scheduler (`schtasks`) backend for `brigade care install/status/uninstall`.
//!
//! Matches Python `care_cmd._windows_*` behavior:
//! - `install`: prints Task Scheduler plan (never mutates scheduler), returns exit 3
//! - `status`: queries `schtasks /Query /TN <name> /FO LIST /V` (fails closed as `unreadable`
//!   when `schtasks` is absent or fails to spawn)
//! - `uninstall`: prints `schtasks /Delete` commands (never mutates scheduler), returns exit 3

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::json_pretty;

use super::schedules::schtasks_schedule_flags;
use super::{
    CareEntrySpec, CareInstallArgs, CareStatusArgs, CareUninstallArgs, REPEATED_FAILURE_THRESHOLD,
    entry_argv, latest_receipt_for_entry,
};

const SCHTASKS_S4U_FLAGS: &str = r#"/RU "%USERNAME%" /IT"#;
const SCHTASKS_TR_MAX_LEN: usize = 261;
const SCHTASKS_QUERY_TIMEOUT: Duration = Duration::from_secs(15);

pub fn task_name(entry_id: &str) -> String {
    format!("BrigadeCare-{entry_id}")
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.push_str(&"\\".repeat(backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            out.push_str(&"\\".repeat(backslashes));
            backslashes = 0;
            out.push(ch);
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
    out
}

fn windows_cmdline(argv: &[String]) -> String {
    argv.iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn create_command(
    entry: &CareEntrySpec,
    target: &Path,
    schedule: &str,
    reflect_auto_apply: bool,
    scope: Option<&str>,
) -> Result<(String, String), String> {
    let flags = schtasks_schedule_flags(schedule)?;
    let argv = entry_argv(target, entry, reflect_auto_apply, scope);
    let tr = windows_cmdline(&argv);
    if tr.contains('%') {
        return Err(format!(
            "schtasks /TR action for {} contains '%' which cmd.exe expands; use a target path without '%'",
            entry.entry_id
        ));
    }
    let tr_utf16_len = tr.encode_utf16().count();
    if tr_utf16_len > SCHTASKS_TR_MAX_LEN {
        return Err(format!(
            "schtasks /TR action for {} exceeds the {SCHTASKS_TR_MAX_LEN}-character Windows limit ({tr_utf16_len} UTF-16 code units)",
            entry.entry_id
        ));
    }
    let tr_arg = quote_windows_arg(&tr);
    let tn = task_name(entry.entry_id);
    let cmd =
        format!(r#"schtasks /Create /TN "{tn}" /TR {tr_arg} {flags} {SCHTASKS_S4U_FLAGS} /F"#);
    Ok((flags, cmd))
}

fn delete_command(entry_id: &str) -> String {
    format!(r#"schtasks /Delete /TN "{}" /F"#, task_name(entry_id))
}

pub fn parse_schtasks_list(text: &str) -> BTreeMap<String, String> {
    let mut parsed = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if !key.is_empty() {
            parsed.insert(key.to_string(), value.trim().to_string());
        }
    }
    parsed
}

fn query_schtasks(tn: &str) -> JsonValue {
    let mut child = match Command::new("schtasks")
        .args(["/Query", "/TN", tn, "/FO", "LIST", "/V"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return json!({
                "task_name": tn,
                "exists": false,
                "status": "unreadable",
                "last_run": JsonValue::Null,
                "next_run": JsonValue::Null,
                "error": "schtasks command not found",
            });
        }
        Err(err) => {
            return json!({
                "task_name": tn,
                "exists": false,
                "status": "unreadable",
                "last_run": JsonValue::Null,
                "next_run": JsonValue::Null,
                "error": format!("schtasks /Query failed: {err}"),
            });
        }
    };
    let stdout_handle = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + SCHTASKS_QUERY_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return json!({
                        "task_name": tn,
                        "exists": false,
                        "status": "unreadable",
                        "last_run": JsonValue::Null,
                        "next_run": JsonValue::Null,
                        "error": "schtasks /Query timed out",
                    });
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return json!({
                    "task_name": tn,
                    "exists": false,
                    "status": "unreadable",
                    "last_run": JsonValue::Null,
                    "next_run": JsonValue::Null,
                    "error": format!("schtasks /Query failed: {err}"),
                });
            }
        }
    };
    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let _ = stderr_handle.and_then(|h| h.join().ok());
    if !status.is_some_and(|s| s.success()) {
        return json!({
            "task_name": tn,
            "exists": false,
            "status": "missing",
            "last_run": JsonValue::Null,
            "next_run": JsonValue::Null,
            "error": JsonValue::Null,
        });
    }
    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let parsed = parse_schtasks_list(&stdout);
    let last_run = parsed
        .get("Last Run Time")
        .map(String::as_str)
        .filter(|s| !s.is_empty() && !matches!(*s, "N/A" | "Never"))
        .map(str::to_string);
    let next_run = parsed
        .get("Next Run Time")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let status = parsed
        .get("Status")
        .or_else(|| parsed.get("Scheduled Task State"))
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .unwrap_or("present");
    let logon_mode = parsed.get("Logon Mode").cloned();
    json!({
        "task_name": tn,
        "exists": true,
        "status": status,
        "last_run": last_run,
        "next_run": next_run,
        "logon_mode": logon_mode,
        "error": JsonValue::Null,
    })
}

pub fn cmd_install(
    args: &CareInstallArgs,
    target: &Path,
    entries: &[&CareEntrySpec],
    schedules: &BTreeMap<String, String>,
) -> CommandOutcome {
    let mut tasks = Vec::new();
    for entry in entries {
        let eff_schedule = schedules
            .get(entry.entry_id)
            .map(String::as_str)
            .unwrap_or(entry.schedule);
        let (schedule_flags, command) = match create_command(
            entry,
            target,
            eff_schedule,
            args.reflect_auto_apply,
            args.scope.as_deref(),
        ) {
            Ok(pair) => pair,
            Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
        };
        tasks.push(json!({
            "id": entry.entry_id,
            "task_name": task_name(entry.entry_id),
            "description": entry.description,
            "schedule": eff_schedule,
            "on_calendar": entry.on_calendar,
            "schedule_flags": schedule_flags,
            "command": command,
        }));
    }

    let payload = json!({
        "target": target.display().to_string(),
        "backend": "schtasks",
        "dry_run": args.dry_run,
        "mutates_scheduler": false,
        "status": "printed-plan",
        "tasks": tasks,
    });
    let stderr = Some(
        "error: care install does not mutate the Windows scheduler in this release".to_string(),
    );
    if args.json {
        return CommandOutcome {
            exit_code: 3,
            stdout: Some(json_pretty(&payload)),
            stderr,
        };
    }
    let mut lines = vec![
        "care install: Windows Task Scheduler is not written automatically.".to_string(),
        "Print the equivalent schtasks commands below, then create the tasks yourself.".to_string(),
        format!("workspace: {}", target.display()),
        String::new(),
    ];
    for task in &tasks {
        let desc = task
            .get("description")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let cmd = task
            .get("command")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let sched = task
            .get("schedule")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let cal = task
            .get("on_calendar")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        lines.push(format!(":: {desc}"));
        lines.push(cmd.to_string());
        lines.push(format!("schedule_hint: cron '{sched}' / OnCalendar={cal}"));
        lines.push(String::new());
    }
    lines.push(
        "next: create the tasks above in Task Scheduler, then re-run care status after the first fire."
            .to_string(),
    );
    CommandOutcome {
        exit_code: 3,
        stdout: Some(lines.join("\n")),
        stderr,
    }
}

pub fn cmd_status(
    args: &CareStatusArgs,
    target: &Path,
    entries: &[&CareEntrySpec],
) -> CommandOutcome {
    let mut tasks = Vec::new();
    let mut entry_payloads = Vec::new();
    let mut repeated_failures = Vec::new();

    for entry in entries {
        let schedule_flags = match schtasks_schedule_flags(entry.schedule) {
            Ok(f) => f,
            Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
        };
        let tn = task_name(entry.entry_id);
        let q = query_schtasks(&tn);
        tasks.push(json!({
            "id": entry.entry_id,
            "task_name": q.get("task_name").cloned().unwrap_or(JsonValue::Null),
            "schedule": entry.schedule,
            "schedule_flags": schedule_flags,
            "exists": q.get("exists").cloned().unwrap_or(json!(false)),
            "status": q.get("status").cloned().unwrap_or(json!("unreadable")),
            "last_run": q.get("last_run").cloned().unwrap_or(JsonValue::Null),
            "next_run": q.get("next_run").cloned().unwrap_or(JsonValue::Null),
            "error": q.get("error").cloned().unwrap_or(JsonValue::Null),
        }));

        let (latest_receipt, consecutive_failures) = latest_receipt_for_entry(target, entry);
        if consecutive_failures >= REPEATED_FAILURE_THRESHOLD {
            repeated_failures.push(json!({
                "entry_id": entry.entry_id,
                "consecutive_failures": consecutive_failures,
            }));
        }
        entry_payloads.push(json!({
            "entry_id": entry.entry_id,
            "task_name": tn,
            "status": q.get("status").cloned().unwrap_or(json!("unreadable")),
            "latest_receipt": latest_receipt,
            "consecutive_failures": consecutive_failures,
        }));
    }

    let all_unreadable = !tasks.is_empty()
        && tasks
            .iter()
            .all(|t| t.get("status").and_then(JsonValue::as_str) == Some("unreadable"));
    let all_exists = !tasks.is_empty()
        && tasks
            .iter()
            .all(|t| t.get("exists").and_then(JsonValue::as_bool) == Some(true));
    let any_exists = tasks
        .iter()
        .any(|t| t.get("exists").and_then(JsonValue::as_bool) == Some(true));

    let (state, enabled) = if all_unreadable {
        ("unreadable", false)
    } else if all_exists {
        ("current", true)
    } else if any_exists {
        ("partial", true)
    } else {
        ("missing", false)
    };
    let first_error = tasks.iter().find_map(|t| {
        t.get("error")
            .and_then(JsonValue::as_str)
            .map(str::to_string)
    });

    let payload = json!({
        "target": target.display().to_string(),
        "backend": "schtasks",
        "status": state,
        "enabled": enabled,
        "error": first_error,
        "tasks": tasks,
        "entries": entry_payloads,
        "repeated_failures": repeated_failures,
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![format!("care status (schtasks): {state}")];
    for t in &tasks {
        let id = t.get("id").and_then(JsonValue::as_str).unwrap_or("");
        let st = t.get("status").and_then(JsonValue::as_str).unwrap_or("");
        lines.push(format!("- {id}: {st}"));
    }
    if let Some(err) = first_error {
        lines.push(format!("error: {err}"));
    }
    CommandOutcome::ok(lines.join("\n"))
}

pub fn cmd_uninstall(
    args: &CareUninstallArgs,
    target: &Path,
    entries: &[&CareEntrySpec],
) -> CommandOutcome {
    let commands: Vec<String> = entries.iter().map(|e| delete_command(e.entry_id)).collect();
    let payload = json!({
        "target": target.display().to_string(),
        "backend": "schtasks",
        "dry_run": args.dry_run,
        "mutates_scheduler": false,
        "commands": commands,
    });
    let stderr = Some(
        "error: care uninstall does not mutate the Windows scheduler in this release".to_string(),
    );
    if args.json {
        return CommandOutcome {
            exit_code: 3,
            stdout: Some(json_pretty(&payload)),
            stderr,
        };
    }
    let mut lines = vec![
        "care uninstall: Windows Task Scheduler is not mutated automatically.".to_string(),
        "Remove BrigadeCare-* tasks with schtasks /Delete, or Task Scheduler UI.".to_string(),
    ];
    lines.extend(commands);
    CommandOutcome {
        exit_code: 3,
        stdout: Some(lines.join("\n")),
        stderr,
    }
}
