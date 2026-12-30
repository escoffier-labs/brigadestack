//! Redacted operator adoption, external surface, and migration commands.
//!
//! Mirrors `src/brigade/operator_cmd/adoption.py`, `surfaces.py`, and
//! `migration.py` while keeping all external surface outputs strictly redacted
//! to counts, statuses, and SHA-256 fingerprints.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use brigade_memory::fsio::{is_symlink, resolve};
use brigade_memory::pyjson::{self, Style};
use brigade_verify_engine::sha256::sha256_hex;
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::expand_user;
use crate::commands::init::{KNOWN_HARNESSES, writer_inbox};
use crate::commands::json_pretty;
use crate::commands::work_verify_run::format_utc_iso;
use crate::hooks::install::write_text_atomic;

pub(crate) const SURFACE_REVIEW_STATUSES: [&str; 4] = [
    "brigade-runbook-candidate",
    "external-ok",
    "needs-owner",
    "retire-candidate",
];

fn resolve_target(raw: &Path) -> PathBuf {
    resolve(&expand_user(raw))
}

fn stable_hash(value: &Value) -> String {
    let canonical = pyjson::dumps(value, Style::Compact);
    sha256_hex(canonical.as_bytes())[..16].to_string()
}

fn now_utc_iso() -> String {
    format_utc_iso(std::time::SystemTime::now())
}

fn has_symlink_under(root: &Path, rel: &Path) -> bool {
    let mut cur = root.to_path_buf();
    for component in rel.components() {
        if let std::path::Component::Normal(part) = component {
            cur.push(part);
            if is_symlink(&cur) {
                return true;
            }
        }
    }
    false
}

fn write_json_confined(target: &Path, rel: &Path, value: &Value) -> Result<PathBuf, String> {
    if has_symlink_under(target, rel) {
        return Err(format!(
            "refusing to write through symlink: {}",
            target.join(rel).display()
        ));
    }
    let path = target.join(rel);
    let rendered = format!("{}\n", pyjson::dumps(value, Style::Indent2));
    write_text_atomic(&path, &rendered)
        .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    Ok(path)
}

const PROBE_TIMEOUT_SECS: u64 = 8;

fn read_json_object_under(target: &Path, rel: &Path) -> Option<Map<String, Value>> {
    if has_symlink_under(target, rel) {
        return None;
    }
    let path = target.join(rel);
    if !path.is_file() || is_symlink(&path) {
        return None;
    }
    let raw = fs::read_to_string(&path).ok()?;
    match serde_json::from_str(&raw).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

struct CmdResult {
    ok: bool,
    stdout: String,
    error: Option<String>,
}

fn run_read_only_command(argv: &[&str]) -> CmdResult {
    let Some((program, args)) = argv.split_first() else {
        return CmdResult {
            ok: false,
            stdout: String::new(),
            error: Some("empty command".to_string()),
        };
    };
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => {
            return CmdResult {
                ok: false,
                stdout: String::new(),
                error: Some("command not found".to_string()),
            };
        }
    };
    let stdout_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(PROBE_TIMEOUT_SECS);
    let status: Result<std::process::ExitStatus, &'static str> = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("command timed out");
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err("command wait failed");
            }
        }
    };
    let st = match status {
        Ok(st) => st,
        Err(reason) => {
            return CmdResult {
                ok: false,
                stdout: String::new(),
                error: Some(reason.to_string()),
            };
        }
    };
    let stdout_bytes = reader.join().unwrap_or_default();
    if st.success() {
        CmdResult {
            ok: true,
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            error: None,
        }
    } else {
        CmdResult {
            ok: false,
            stdout: String::new(),
            error: Some(match st.code() {
                Some(code) => format!("exit {code}"),
                None => "terminated by signal".to_string(),
            }),
        }
    }
}

pub(crate) fn surface_privacy_flags() -> Value {
    json!({
        "raw_crontab_lines_included": false,
        "raw_openclaw_jobs_included": false,
        "raw_pm2_processes_included": false,
        "job_names_included": false,
        "process_names_included": false,
        "command_paths_included": false,
        "env_values_included": false,
        "host_details_included": false,
    })
}

fn surface_record(
    surface: &str,
    label: &str,
    status: &str,
    fingerprint_source: &Value,
    extras: &[(&str, Value)],
) -> Value {
    let mut obj = Map::new();
    obj.insert("surface".to_string(), json!(surface));
    obj.insert("record_label".to_string(), json!(label));
    obj.insert("status".to_string(), json!(status));
    obj.insert(
        "source_fingerprint".to_string(),
        json!(stable_hash(fingerprint_source)),
    );
    obj.insert("raw_included".to_string(), json!(false));
    obj.insert("command_included".to_string(), json!(false));
    obj.insert("path_included".to_string(), json!(false));
    obj.insert("env_included".to_string(), json!(false));
    for (k, v) in extras {
        if !v.is_null() {
            obj.insert((*k).to_string(), v.clone());
        }
    }
    Value::Object(obj)
}

fn shell_crontab_capture() -> (Value, Vec<Value>) {
    let res = run_read_only_command(&["crontab", "-l"]);
    if !res.ok {
        return (
            json!({
                "available": false,
                "count": 0,
                "active_count": 0,
                "comment_count": 0,
                "raw_lines_included": false,
                "error": res.error,
            }),
            Vec::new(),
        );
    }
    let lines: Vec<&str> = res.stdout.lines().collect();
    let active: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    let comments = lines
        .iter()
        .filter(|l| l.trim_start().starts_with('#'))
        .count();
    let records: Vec<Value> = active
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            surface_record(
                "shell_crontab",
                &format!("shell-crontab-{:03}", idx + 1),
                "present",
                &json!({"surface": "shell_crontab", "line": line}),
                &[("schedule_kind", json!("cron"))],
            )
        })
        .collect();
    (
        json!({
            "available": true,
            "count": active.len(),
            "active_count": active.len(),
            "comment_count": comments,
            "raw_lines_included": false,
        }),
        records,
    )
}

fn openclaw_cron_capture() -> (Value, Vec<Value>) {
    let status_res = run_read_only_command(&["openclaw", "--no-color", "cron", "status", "--json"]);
    let list_res = run_read_only_command(&["openclaw", "--no-color", "cron", "list", "--json"]);
    let status_val: Value = if status_res.ok {
        serde_json::from_str(&status_res.stdout).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    let list_val: Value = if list_res.ok {
        serde_json::from_str(&list_res.stdout).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    let jobs: Vec<Value> = list_val
        .get("jobs")
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| list_val.as_array().cloned())
        .unwrap_or_default();
    let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut records = Vec::new();
    for (idx, job) in jobs.iter().enumerate() {
        let job_obj = job
            .as_object()
            .cloned()
            .unwrap_or_else(|| Map::from_iter([("value".to_string(), job.clone())]));
        let status = job_obj
            .get("status")
            .or_else(|| job_obj.get("state"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        *status_counts.entry(status.clone()).or_insert(0) += 1;
        let enabled = job_obj.get("enabled").and_then(Value::as_bool);
        records.push(surface_record(
            "openclaw_cron",
            &format!("openclaw-cron-{:03}", idx + 1),
            &status,
            &json!({"surface": "openclaw_cron", "job": Value::Object(job_obj)}),
            &[
                ("schedule_kind", json!("openclaw-cron")),
                ("enabled", enabled.map(Value::Bool).unwrap_or(Value::Null)),
            ],
        ));
    }
    let mut job_count = jobs.len();
    if job_count == 0 {
        if let Some(obj) = status_val.as_object() {
            for key in ["job_count", "jobs_count", "jobs"] {
                if let Some(n) = obj.get(key).and_then(Value::as_u64) {
                    job_count = n as usize;
                    break;
                }
                if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                    job_count = arr.len();
                    break;
                }
            }
        }
    }
    let available = status_res.ok || list_res.ok;
    let enabled = status_val.get("enabled").and_then(Value::as_bool);
    let error = if available {
        None
    } else {
        status_res.error.or(list_res.error)
    };
    (
        json!({
            "available": available,
            "count": job_count,
            "enabled": enabled,
            "status_counts": status_counts,
            "raw_jobs_included": false,
            "error": error,
        }),
        records,
    )
}

fn pm2_capture() -> (Value, Vec<Value>) {
    let res = run_read_only_command(&["pm2", "jlist"]);
    let processes: Vec<Value> = if res.ok {
        serde_json::from_str::<Value>(&res.stdout)
            .ok()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut records = Vec::new();
    for (idx, proc_val) in processes.iter().enumerate() {
        let proc_obj = proc_val
            .as_object()
            .cloned()
            .unwrap_or_else(|| Map::from_iter([("value".to_string(), proc_val.clone())]));
        let status = proc_obj
            .get("pm2_env")
            .and_then(Value::as_object)
            .and_then(|e| e.get("status"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        *status_counts.entry(status.clone()).or_insert(0) += 1;
        records.push(surface_record(
            "pm2",
            &format!("pm2-{:03}", idx + 1),
            &status,
            &json!({"surface": "pm2", "process": Value::Object(proc_obj)}),
            &[("schedule_kind", json!("pm2-process"))],
        ));
    }
    (
        json!({
            "available": res.ok,
            "count": processes.len(),
            "status_counts": status_counts,
            "raw_processes_included": false,
            "error": if res.ok { None } else { res.error },
        }),
        records,
    )
}

fn operator_surface_capture() -> (Map<String, Value>, Vec<Value>) {
    let (cron_sum, cron_rec) = shell_crontab_capture();
    let (oc_sum, oc_rec) = openclaw_cron_capture();
    let (pm2_sum, pm2_rec) = pm2_capture();
    let mut surfaces = Map::new();
    surfaces.insert("shell_crontab".to_string(), cron_sum);
    surfaces.insert("openclaw_cron".to_string(), oc_sum);
    surfaces.insert("pm2".to_string(), pm2_sum);
    let mut records = Vec::new();
    records.extend(cron_rec);
    records.extend(oc_rec);
    records.extend(pm2_rec);
    (surfaces, records)
}

fn operator_surface_inventory() -> Map<String, Value> {
    operator_surface_capture().0
}

fn surface_total_count(surfaces: &Map<String, Value>) -> usize {
    surfaces
        .values()
        .map(|v| v.get("count").and_then(Value::as_u64).unwrap_or(0) as usize)
        .sum()
}

pub(crate) fn local_operator_config_paths(
    target: &Path,
    include_dogfood: bool,
) -> Vec<(&'static str, PathBuf)> {
    let mut rows = vec![(
        "handoff-sources",
        target.join(".brigade/handoff-sources.json"),
    )];
    if include_dogfood {
        rows.push(("dogfood", target.join(".brigade/dogfood.toml")));
    }
    rows.extend([
        ("work-backup", target.join(".brigade/backups.toml")),
        ("work-scanners", target.join(".brigade/scanners.toml")),
        ("work-review", target.join(".brigade/reviews.toml")),
        ("memory-care", target.join(".brigade/memory-care.toml")),
        ("repo-fleet", target.join(".brigade/repos.toml")),
        ("security", target.join(".brigade/security.toml")),
        ("tools", target.join(".brigade/tools.toml")),
    ]);
    rows
}

fn workspace_inventory(target: &Path) -> Value {
    let guidance_paths = [
        ("AGENTS.md", false),
        ("CLAUDE.md", false),
        ("MEMORY.md", false),
        ("TOOLS.md", false),
        ("USER.md", false),
        ("rules", true),
        (".learnings", true),
        ("memory/cards", true),
    ];
    let mut guidance = Vec::new();
    let mut present_files = 0usize;
    let mut present_dirs = 0usize;
    for (rel, expect_dir) in guidance_paths {
        let path = target.join(rel);
        if path.is_file() {
            present_files += 1;
            guidance.push(json!({"path": rel, "exists": true, "kind": "file"}));
        } else if path.is_dir() {
            present_dirs += 1;
            guidance.push(json!({"path": rel, "exists": true, "kind": "dir"}));
        } else {
            guidance.push(json!({
                "path": rel,
                "exists": false,
                "kind": if expect_dir { "dir" } else { "file" }
            }));
        }
    }

    let mut harness_rows = Vec::new();
    let mut root_count = 0usize;
    let mut inbox_count = 0usize;
    for harness in KNOWN_HARNESSES {
        let root_exists = target.join(format!(".{harness}")).exists();
        if root_exists {
            root_count += 1;
        }
        let inbox_rel = writer_inbox(harness);
        let inbox_exists = inbox_rel.is_some_and(|rel| target.join(rel).is_dir());
        if inbox_exists {
            inbox_count += 1;
        }
        harness_rows.push(json!({
            "id": harness,
            "root_exists": root_exists,
            "handoff_inbox": inbox_rel,
            "handoff_inbox_exists": inbox_exists,
        }));
    }

    let local_state_paths = [
        "scripts",
        "logs",
        "backups",
        "cron-fragments",
        "pipeline",
        "memory-handoffs",
    ];
    let mut local_state = Vec::new();
    let mut local_present = 0usize;
    for rel in local_state_paths {
        let exists = target.join(rel).is_dir();
        if exists {
            local_present += 1;
        }
        local_state.push(json!({"path": rel, "exists": exists}));
    }

    let brigade_root = target.join(".brigade");
    let local_config_count = local_operator_config_paths(target, false)
        .into_iter()
        .filter(|(_, p)| p.exists())
        .count();

    json!({
        "brigade": {
            "root_exists": brigade_root.exists(),
            "config_exists": brigade_root.join("config.json").exists(),
            "local_config_count": local_config_count,
        },
        "guidance": {
            "items": guidance,
            "present_count": present_files,
            "present_dir_count": present_dirs,
        },
        "harnesses": {
            "items": harness_rows,
            "root_count": root_count,
            "handoff_inbox_count": inbox_count,
        },
        "local_state": {
            "items": local_state,
            "present_count": local_present,
        },
    })
}

fn brigade_operator_config_present(workspace: &Value) -> bool {
    let config_exists = workspace
        .pointer("/brigade/config_exists")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let local_count = workspace
        .pointer("/brigade/local_config_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    config_exists || local_count > 0
}

pub(crate) fn adoption_plan_payload(target: &Path) -> Value {
    let workspace = workspace_inventory(target);
    let surfaces = operator_surface_inventory();
    let brigade_present = brigade_operator_config_present(&workspace);
    let surface_count = surface_total_count(&surfaces);
    let modeled_surface_count = surfaces
        .values()
        .filter(|v| v.get("count").and_then(Value::as_u64).unwrap_or(0) > 0)
        .count();
    let inbox_count = workspace
        .pointer("/harnesses/handoff_inbox_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let local_present = workspace
        .pointer("/local_state/present_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut issues = Vec::new();
    if !brigade_present {
        issues.push(json!({
            "severity": "warn",
            "name": "brigade_operator_config_missing",
            "detail": "target has no Brigade operator config, so Brigade is not the operator control plane for this workspace yet",
            "suggested_next_command": "brigade operator quickstart --target . --depth workspace --harnesses codex --dry-run",
        }));
    }
    if surface_count > 0 && !brigade_present {
        issues.push(json!({
            "severity": "warn",
            "name": "operator_surfaces_unmodeled",
            "detail": "machine scheduler or process surfaces exist, but Brigade only has an external count-level view",
            "suggested_next_command": "brigade operator adopt plan --target . --json",
        }));
    }
    if inbox_count > 0 && !brigade_present {
        issues.push(json!({
            "severity": "info",
            "name": "handoff_inboxes_unwatched_by_brigade",
            "detail": "handoff inboxes exist; add Brigade handoff source config before relying on Brigade work imports",
            "suggested_next_command": "brigade handoff sources init --target .",
        }));
    }
    if local_present > 0 && !brigade_present {
        issues.push(json!({
            "severity": "info",
            "name": "local_state_needs_mapping",
            "detail": "local scripts, logs, backups, or pipeline folders exist and should be mapped before replacing current workflows",
            "suggested_next_command": "brigade operator quickstart --target . --depth workspace --dry-run",
        }));
    }
    if brigade_present && surface_count > 0 {
        issues.push(json!({
            "severity": "info",
            "name": "external_surfaces_present",
            "detail": "external scheduler or process surfaces exist; Brigade is reporting counts but does not manage them",
            "suggested_next_command": "brigade operator surfaces capture --target . --json",
        }));
    }

    let status = if brigade_present && issues.is_empty() {
        "managed"
    } else if brigade_present {
        "partial"
    } else if modeled_surface_count > 0 {
        "needs-adoption"
    } else {
        "unmanaged"
    };

    let mut next_commands: Vec<String> = Vec::new();
    for issue in &issues {
        if let Some(cmd) = issue.get("suggested_next_command").and_then(Value::as_str) {
            if !next_commands.iter().any(|c| c == cmd) {
                next_commands.push(cmd.to_string());
            }
        }
    }
    if next_commands.is_empty() {
        next_commands
            .push("brigade operator doctor --target . --profile local-operator".to_string());
    }

    json!({
        "target": target.to_string_lossy(),
        "status": status,
        "privacy": {
            "raw_crontab_lines_included": false,
            "raw_openclaw_jobs_included": false,
            "raw_pm2_processes_included": false,
            "external_command_output_redacted_to_counts": true,
        },
        "workspace": workspace,
        "surfaces": Value::Object(surfaces),
        "issue_count": issues.len(),
        "issues": issues,
        "suggested_next_commands": next_commands,
        "boundaries": [
            "Read-only: does not write files.",
            "Does not start services, activate hooks, install schedulers, or mutate remotes.",
            "Does not include raw crontab lines, OpenClaw job names, PM2 process names, command paths, or environment values.",
        ],
    })
}

pub(crate) fn run_adopt_plan(target_raw: &Path, json_output: bool) -> CommandOutcome {
    let target = resolve_target(target_raw);
    let payload = adoption_plan_payload(&target);
    if json_output {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut out = vec![
        format!("operator adoption plan: {}", target.display()),
        format!(
            "status: {}",
            payload.get("status").and_then(Value::as_str).unwrap_or("")
        ),
        format!(
            "brigade_root: {}",
            if payload
                .pointer("/workspace/brigade/root_exists")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "yes"
            } else {
                "no"
            }
        ),
        format!(
            "guidance_files: {} (+{} dirs)",
            payload
                .pointer("/workspace/guidance/present_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            payload
                .pointer("/workspace/guidance/present_dir_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "handoff_inboxes: {}",
            payload
                .pointer("/workspace/harnesses/handoff_inbox_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "shell_crontab_active: {}",
            payload
                .pointer("/surfaces/shell_crontab/count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "openclaw_cron_jobs: {}",
            payload
                .pointer("/surfaces/openclaw_cron/count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "pm2_processes: {}",
            payload
                .pointer("/surfaces/pm2/count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "issues: {}",
            payload
                .get("issue_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
    ];
    if let Some(issues) = payload.get("issues").and_then(Value::as_array) {
        for issue in issues {
            out.push(format!(
                "- {} {}: {}",
                issue.get("severity").and_then(Value::as_str).unwrap_or(""),
                issue.get("name").and_then(Value::as_str).unwrap_or(""),
                issue.get("detail").and_then(Value::as_str).unwrap_or("")
            ));
        }
    }
    if let Some(cmds) = payload
        .get("suggested_next_commands")
        .and_then(Value::as_array)
        .filter(|arr| !arr.is_empty())
    {
        out.push("next:".to_string());
        for cmd in cmds {
            if let Some(s) = cmd.as_str() {
                out.push(format!("- {s}"));
            }
        }
    }
    out.push("privacy: raw scheduler and process details are omitted".to_string());
    CommandOutcome::ok(out.join("\n"))
}

pub(crate) fn run_adopt_capture(target_raw: &Path, json_output: bool) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let plan = adoption_plan_payload(&target);
    let fingerprint = stable_hash(&json!({
        "status": plan.get("status"),
        "workspace": plan.get("workspace"),
        "surfaces": plan.get("surfaces"),
        "issues": plan.get("issues"),
    }));
    let capture = json!({
        "schema_version": 1,
        "captured_at": now_utc_iso(),
        "target": plan.get("target"),
        "status": plan.get("status"),
        "privacy": plan.get("privacy"),
        "workspace": plan.get("workspace"),
        "surfaces": plan.get("surfaces"),
        "issue_count": plan.get("issue_count"),
        "issues": plan.get("issues"),
        "suggested_next_commands": plan.get("suggested_next_commands"),
        "source_fingerprint": fingerprint,
    });

    let latest_rel = PathBuf::from(".brigade/operator/adoption/latest.json");
    let snap_rel = PathBuf::from(format!(
        ".brigade/operator/adoption/snapshots/{fingerprint}.json"
    ));
    let latest_path = match write_json_confined(&target, &latest_rel, &capture) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let snapshot_path = match write_json_confined(&target, &snap_rel, &capture) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };

    let result = json!({
        "target": target.to_string_lossy(),
        "status": capture.get("status"),
        "issue_count": capture.get("issue_count"),
        "capture_path": latest_path.to_string_lossy(),
        "snapshot_path": snapshot_path.to_string_lossy(),
        "source_fingerprint": fingerprint,
        "privacy": capture.get("privacy"),
    });
    if json_output {
        return CommandOutcome::ok(json_pretty(&result));
    }
    CommandOutcome::ok(
        [
            format!("operator adoption capture: {}", target.display()),
            format!(
                "status: {}",
                capture.get("status").and_then(Value::as_str).unwrap_or("")
            ),
            format!(
                "issues: {}",
                capture
                    .get("issue_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
            ),
            format!("capture_path: {}", latest_path.display()),
            format!("snapshot_path: {}", snapshot_path.display()),
            "privacy: raw scheduler and process details are omitted".to_string(),
        ]
        .join("\n"),
    )
}

fn surfaces_latest_path(target: &Path) -> PathBuf {
    target.join(".brigade/operator/surfaces/latest.json")
}

fn read_latest_surfaces_capture(target: &Path) -> Option<Map<String, Value>> {
    read_json_object_under(target, Path::new(".brigade/operator/surfaces/latest.json"))
}

fn read_surface_review_state(target: &Path) -> BTreeMap<(String, String), Map<String, Value>> {
    let reviews_rel = Path::new(".brigade/operator/surfaces/reviews");
    let mut state: BTreeMap<(String, String), Map<String, Value>> = BTreeMap::new();
    if has_symlink_under(target, reviews_rel) {
        return state;
    }
    let reviews_dir = target.join(reviews_rel);
    let Ok(entries) = fs::read_dir(&reviews_dir) else {
        return state;
    };
    let mut file_names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.ends_with(".json").then_some(name)
        })
        .collect();
    file_names.sort();

    for name in file_names {
        let rel = reviews_rel.join(&name);
        let Some(review) = read_json_object_under(target, &rel) else {
            continue;
        };
        let reviewed_at = review
            .get("reviewed_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let status = review
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let reason = review
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let review_fp = review
            .get("review_fingerprint")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let Some(records) = review.get("records").and_then(Value::as_array) else {
            continue;
        };
        for rec in records {
            let Some(rec_obj) = rec.as_object() else {
                continue;
            };
            let Some(surface) = rec_obj.get("surface").and_then(Value::as_str) else {
                continue;
            };
            let Some(label) = rec_obj.get("record_label").and_then(Value::as_str) else {
                continue;
            };
            let key = (surface.to_string(), label.to_string());
            if let Some(existing) = state.get(&key) {
                let existing_at = existing
                    .get("reviewed_at")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if existing_at > reviewed_at.as_str() {
                    continue;
                }
            }
            let mut item = Map::new();
            item.insert("surface".to_string(), json!(surface));
            item.insert("record_label".to_string(), json!(label));
            item.insert("review_status".to_string(), json!(status));
            item.insert("reason".to_string(), json!(reason));
            item.insert("reviewed_at".to_string(), json!(reviewed_at));
            item.insert("review_fingerprint".to_string(), json!(review_fp));
            item.insert(
                "review_path".to_string(),
                json!(target.join(&rel).to_string_lossy()),
            );
            item.insert(
                "reviewed_source_fingerprint".to_string(),
                rec_obj
                    .get("source_fingerprint")
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            state.insert(key, item);
        }
    }
    state
}

fn surface_review_summary(
    target: &Path,
    capture: Option<&Map<String, Value>>,
    surface_filter: Option<&str>,
) -> Value {
    let filter = surface_filter.map(str::trim).filter(|s| !s.is_empty());
    let records = capture
        .and_then(|c| c.get("records"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let state = read_surface_review_state(target);
    let mut grouped: BTreeMap<String, Vec<Map<String, Value>>> = BTreeMap::new();
    for rec in records {
        let Some(rec_obj) = rec.as_object() else {
            continue;
        };
        let Some(surface_id) = rec_obj.get("surface").and_then(Value::as_str) else {
            continue;
        };
        if filter.is_some_and(|f| f != surface_id) {
            continue;
        }
        grouped
            .entry(surface_id.to_string())
            .or_default()
            .push(rec_obj.clone());
    }

    let mut rows = Vec::new();
    let mut total_records = 0usize;
    let mut total_reviewed = 0usize;
    let mut total_unreviewed = 0usize;
    let mut total_stale = 0usize;

    for (surface_id, surface_records) in grouped {
        let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut reviewed_count = 0usize;
        let mut unreviewed_count = 0usize;
        let mut stale_count = 0usize;
        let mut reviewed_records = Vec::new();
        for rec in &surface_records {
            let label = rec
                .get("record_label")
                .and_then(Value::as_str)
                .unwrap_or("");
            let key = (surface_id.clone(), label.to_string());
            let Some(review) = state.get(&key) else {
                unreviewed_count += 1;
                continue;
            };
            reviewed_count += 1;
            let status = review
                .get("review_status")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            *status_counts.entry(status.clone()).or_insert(0) += 1;
            let stale = review.get("reviewed_source_fingerprint") != rec.get("source_fingerprint");
            if stale {
                stale_count += 1;
            }
            reviewed_records.push(json!({
                "surface": surface_id,
                "record_label": label,
                "review_status": status,
                "reason": review.get("reason"),
                "reviewed_at": review.get("reviewed_at"),
                "stale": stale,
            }));
        }
        total_records += surface_records.len();
        total_reviewed += reviewed_count;
        total_unreviewed += unreviewed_count;
        total_stale += stale_count;
        rows.push(json!({
            "surface": surface_id,
            "record_count": surface_records.len(),
            "reviewed_count": reviewed_count,
            "unreviewed_count": unreviewed_count,
            "stale_review_count": stale_count,
            "status_counts": status_counts,
            "reviewed_records": reviewed_records,
        }));
    }

    json!({
        "surface_filter": filter,
        "capture_fingerprint": capture.and_then(|c| c.get("source_fingerprint")).cloned(),
        "surface_count": rows.len(),
        "record_count": total_records,
        "reviewed_count": total_reviewed,
        "unreviewed_count": total_unreviewed,
        "stale_review_count": total_stale,
        "surfaces": rows,
    })
}

pub(crate) fn run_surfaces_capture(target_raw: &Path, json_output: bool) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let (surfaces, records) = operator_surface_capture();
    let surface_count = surface_total_count(&surfaces);
    let record_summaries: Vec<Value> = records
        .iter()
        .map(|rec| {
            json!({
                "surface": rec.get("surface"),
                "record_label": rec.get("record_label"),
                "status": rec.get("status"),
                "source_fingerprint": rec.get("source_fingerprint"),
            })
        })
        .collect();
    let fingerprint = stable_hash(&json!({
        "surfaces": Value::Object(surfaces.clone()),
        "records": record_summaries,
    }));
    let privacy = surface_privacy_flags();
    let payload = json!({
        "schema_version": 1,
        "captured_at": now_utc_iso(),
        "target": target.to_string_lossy(),
        "privacy": privacy,
        "surfaces": Value::Object(surfaces),
        "records": records,
        "record_count": records.len(),
        "surface_count": surface_count,
        "source_fingerprint": fingerprint,
        "boundaries": [
            "Reads external scheduler and process surfaces only when the operator runs this command.",
            "Does not start services, activate hooks, install schedulers, kill processes, or mutate remotes.",
            "Does not include raw crontab lines, job names, process names, command paths, environment values, hostnames, or private paths.",
        ],
    });

    let latest_rel = PathBuf::from(".brigade/operator/surfaces/latest.json");
    let snap_rel = PathBuf::from(format!(
        ".brigade/operator/surfaces/snapshots/{fingerprint}.json"
    ));
    let latest_path = match write_json_confined(&target, &latest_rel, &payload) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let snapshot_path = match write_json_confined(&target, &snap_rel, &payload) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };

    let result = json!({
        "target": target.to_string_lossy(),
        "status": "captured",
        "surface_count": surface_count,
        "record_count": records.len(),
        "capture_path": latest_path.to_string_lossy(),
        "snapshot_path": snapshot_path.to_string_lossy(),
        "source_fingerprint": fingerprint,
        "privacy": payload.get("privacy"),
    });
    if json_output {
        return CommandOutcome::ok(json_pretty(&result));
    }
    CommandOutcome::ok(
        [
            format!("operator surfaces capture: {}", target.display()),
            format!("surfaces: {surface_count}"),
            format!("records: {}", records.len()),
            format!("capture_path: {}", latest_path.display()),
            format!("snapshot_path: {}", snapshot_path.display()),
            "privacy: raw scheduler and process details are omitted".to_string(),
        ]
        .join("\n"),
    )
}

pub(crate) fn run_surfaces_list(target_raw: &Path, json_output: bool) -> CommandOutcome {
    let target = resolve_target(target_raw);
    let capture = read_latest_surfaces_capture(&target);
    let result = match capture.as_ref() {
        None => json!({
            "target": target.to_string_lossy(),
            "status": "missing-capture",
            "surface_count": 0,
            "record_count": 0,
            "records": [],
            "next_command": "brigade operator surfaces capture --target . --json",
        }),
        Some(cap) => json!({
            "target": target.to_string_lossy(),
            "status": "captured",
            "captured_at": cap.get("captured_at"),
            "surface_count": cap.get("surface_count"),
            "record_count": cap.get("record_count"),
            "records": cap.get("records").and_then(Value::as_array).cloned().unwrap_or_default(),
            "review_summary": surface_review_summary(&target, Some(cap), None),
            "privacy": cap.get("privacy"),
            "source_fingerprint": cap.get("source_fingerprint"),
        }),
    };
    if json_output {
        return CommandOutcome::ok(json_pretty(&result));
    }
    let mut out = vec![
        format!("operator surfaces: {}", target.display()),
        format!(
            "status: {}",
            result.get("status").and_then(Value::as_str).unwrap_or("")
        ),
        format!(
            "surfaces: {}",
            result
                .get("surface_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "records: {}",
            result
                .get("record_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
    ];
    if let Some(records) = result.get("records").and_then(Value::as_array) {
        for rec in records {
            if let Some(obj) = rec.as_object() {
                out.push(format!(
                    "- {} {}: {}",
                    obj.get("surface").and_then(Value::as_str).unwrap_or(""),
                    obj.get("record_label")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    obj.get("status").and_then(Value::as_str).unwrap_or("")
                ));
            }
        }
    }
    if let Some(next) = result.get("next_command").and_then(Value::as_str) {
        out.push(format!("next: {next}"));
    }
    CommandOutcome::ok(out.join("\n"))
}

pub(crate) fn run_surfaces_doctor(
    target_raw: &Path,
    surface: Option<&str>,
    json_output: bool,
) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let filter = surface.map(str::trim).filter(|s| !s.is_empty());
    let capture = read_latest_surfaces_capture(&target);
    let live_surfaces = operator_surface_inventory();
    let mut blockers = Vec::new();
    let mut record_count = 0u64;
    let mut privacy = json!({});

    if let Some(cap) = capture.as_ref() {
        let captured_surfaces = cap
            .get("surfaces")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        record_count = cap.get("record_count").and_then(Value::as_u64).unwrap_or(0);
        privacy = cap.get("privacy").cloned().unwrap_or_else(|| json!({}));

        if let Some(s) = filter {
            if !captured_surfaces.contains_key(s) {
                blockers.push(json!({
                    "status": "warn",
                    "name": "surface_unknown",
                    "detail": format!("{s} is not present in the latest capture"),
                    "surface": s,
                    "suggested_next_command": "brigade operator surfaces capture --target . --json",
                }));
            }
        }
        if let Some(priv_obj) = privacy.as_object() {
            let unsafe_fields: Vec<String> = priv_obj
                .iter()
                .filter(|(k, v)| k.ends_with("_included") && v.as_bool() != Some(false))
                .map(|(k, _)| k.clone())
                .collect();
            if !unsafe_fields.is_empty() {
                blockers.push(json!({
                    "status": "fail",
                    "name": "surface_capture_privacy",
                    "detail": "surface capture reports raw or private fields as included",
                    "fields": unsafe_fields,
                    "suggested_next_command": "brigade operator surfaces capture --target . --json",
                }));
            }
        }
        for (surface_id, live_val) in &live_surfaces {
            if filter.is_some_and(|f| f != surface_id) {
                continue;
            }
            let live_count = live_val.get("count").and_then(Value::as_u64).unwrap_or(0);
            let captured_count = captured_surfaces
                .get(surface_id)
                .and_then(|v| v.get("count"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if live_count != captured_count {
                blockers.push(json!({
                    "status": "warn",
                    "name": "surfaces_changed",
                    "detail": format!("{surface_id} count changed since the latest capture"),
                    "surface": surface_id,
                    "captured_count": captured_count,
                    "live_count": live_count,
                    "suggested_next_command": "brigade operator surfaces capture --target . --json",
                }));
            }
        }
        let review_sum = surface_review_summary(&target, Some(cap), filter);
        if let Some(rows) = review_sum.get("surfaces").and_then(Value::as_array) {
            for row in rows {
                let s_name = row.get("surface").and_then(Value::as_str).unwrap_or("");
                let unrev = row
                    .get("unreviewed_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if unrev > 0 {
                    blockers.push(json!({
                        "status": "warn",
                        "name": "surface_reviews_missing",
                        "detail": format!("{s_name} has unreviewed redacted surface records"),
                        "surface": s_name,
                        "unreviewed_count": unrev,
                        "suggested_next_command": format!("brigade operator surfaces review --target . --surface {s_name} --status external-ok --all --reason reviewed-external-ownership"),
                    }));
                }
                let stale = row
                    .get("stale_review_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if stale > 0 {
                    blockers.push(json!({
                        "status": "warn",
                        "name": "surface_reviews_stale",
                        "detail": format!("{s_name} has review records whose fingerprints no longer match the latest capture"),
                        "surface": s_name,
                        "stale_review_count": stale,
                        "suggested_next_command": format!("brigade operator surfaces review --target . --surface {s_name} --status external-ok --all --reason refreshed-external-ownership"),
                    }));
                }
            }
        }
    } else {
        blockers.push(json!({
            "status": "warn",
            "name": "surfaces_capture_missing",
            "detail": "no redacted operator surface capture exists for this workspace",
            "suggested_next_command": "brigade operator surfaces capture --target . --json",
        }));
    }

    let review_summary = if let Some(cap) = capture.as_ref() {
        surface_review_summary(&target, Some(cap), filter)
    } else {
        json!({"surface_filter": filter, "surfaces": []})
    };
    let surface_count: u64 = review_summary
        .get("surfaces")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|r| r.get("record_count").and_then(Value::as_u64).unwrap_or(0))
                .sum()
        })
        .unwrap_or(0);
    let ready = blockers.is_empty();
    let next_command = if !ready {
        blockers[0]
            .get("suggested_next_command")
            .and_then(Value::as_str)
            .unwrap_or("brigade operator surfaces capture --target . --json")
            .to_string()
    } else if surface_count > 0 {
        "brigade operator surfaces import-issues --target . --json".to_string()
    } else {
        "brigade operator adopt plan --target . --json".to_string()
    };

    let payload = json!({
        "target": target.to_string_lossy(),
        "surface_filter": filter,
        "ready": ready,
        "issue_count": blockers.len(),
        "issues": blockers,
        "surface_count": surface_count,
        "record_count": record_count,
        "capture_path": capture.as_ref().map(|_| surfaces_latest_path(&target).to_string_lossy().into_owned()),
        "capture_fingerprint": capture.as_ref().and_then(|c| c.get("source_fingerprint")).cloned(),
        "privacy": privacy,
        "live_surfaces": Value::Object(live_surfaces),
        "review_summary": review_summary,
        "next_command": next_command,
        "boundaries": [
            "Doctor compares count-level live surfaces with the last redacted capture.",
            "Raw scheduler and process details are omitted from both captures and doctor output.",
        ],
    });
    let exit_code = if ready { 0 } else { 1 };
    if json_output {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let mut out = vec![format!("operator surfaces doctor: {}", target.display())];
    if let Some(s) = filter {
        out.push(format!("surface: {s}"));
    }
    out.push(format!("ready: {}", if ready { "yes" } else { "no" }));
    out.push(format!("issues: {}", blockers.len()));
    out.push(format!("surfaces: {surface_count}"));
    out.push(format!("records: {record_count}"));
    out.push(format!("next: {next_command}"));
    for issue in &blockers {
        out.push(format!(
            "- {}: {}",
            issue.get("name").and_then(Value::as_str).unwrap_or(""),
            issue.get("detail").and_then(Value::as_str).unwrap_or("")
        ));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(out.join("\n")),
        stderr: None,
    }
}

fn contains_secret_assignment(lower: &str) -> bool {
    let password_keys = ["password", "passwd", "pwd", "passphrase"];
    let secret_keys = [
        "api_key", "api-key", "apikey", "secret", "token", "password", "passwd", "pwd",
    ];
    for (idx, ch) in lower.char_indices() {
        if ch != ':' && ch != '=' {
            continue;
        }
        let left = lower[..idx].trim_end();
        let right = lower[idx + 1..].trim_start();
        let right_token = right
            .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
            .next()
            .unwrap_or("")
            .trim_matches(|c| c == '\'' || c == '"');
        if right_token.is_empty() {
            continue;
        }
        let key_token = left
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .next()
            .unwrap_or("");
        if password_keys.iter().any(|k| key_token.contains(k)) && right_token.len() >= 8 {
            return true;
        }
        if secret_keys
            .iter()
            .any(|k| key_token == *k || key_token.ends_with(k))
            && right_token.len() >= 16
        {
            return true;
        }
    }
    false
}

fn validate_safe_review_reason(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("--reason must not be empty".to_string());
    }
    if value.chars().count() > 120 {
        return Err("--reason must be 120 characters or fewer".to_string());
    }
    if value.contains(['\n', '\r', '\t']) {
        return Err("--reason must be a single line".to_string());
    }
    if value.contains('/') || value.contains('\\') {
        return Err("--reason must not include paths".to_string());
    }
    let lower = value.to_ascii_lowercase();
    if contains_secret_assignment(&lower)
        || lower.contains("sk-")
        || lower.contains("ghp_")
        || lower.contains("gho_")
        || lower.contains("github_pat_")
        || lower.contains("xoxb-")
        || lower.contains("xoxp-")
        || lower.contains("akia")
    {
        return Err("--reason must not include secret-looking values".to_string());
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | ',' | '_' | ':' | '-'))
    {
        return Err(
            "--reason may only use letters, numbers, spaces, dots, commas, underscores, colons, and hyphens"
                .to_string(),
        );
    }
    Ok(value.to_string())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_surfaces_review(
    target_raw: &Path,
    surface: &str,
    status: &str,
    all_records: bool,
    record_labels: &[String],
    reason_raw: &str,
    json_output: bool,
) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let Some(capture) = read_latest_surfaces_capture(&target) else {
        return CommandOutcome::err(
            2,
            "error: no surface capture exists; run `brigade operator surfaces capture --target . --json` first",
        );
    };
    if !SURFACE_REVIEW_STATUSES.contains(&status) {
        return CommandOutcome::err(
            2,
            format!(
                "error: --status must be one of: {}",
                SURFACE_REVIEW_STATUSES.join(", ")
            ),
        );
    }
    let reason = match validate_safe_review_reason(reason_raw) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let labels: Vec<String> = record_labels
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if all_records && !labels.is_empty() {
        return CommandOutcome::err(2, "error: use either --all or --record, not both");
    }
    if !all_records && labels.is_empty() {
        return CommandOutcome::err(2, "error: provide --all or at least one --record label");
    }

    let label_set: BTreeSet<&str> = labels.iter().map(String::as_str).collect();
    let matched: Vec<Map<String, Value>> = capture
        .get("records")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_object)
                .filter(|rec| {
                    rec.get("surface").and_then(Value::as_str) == Some(surface)
                        && (all_records
                            || rec
                                .get("record_label")
                                .and_then(Value::as_str)
                                .is_some_and(|l| label_set.contains(l)))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    if matched.is_empty() {
        return CommandOutcome::err(
            2,
            format!("error: no matching records for surface {surface}"),
        );
    }
    let found_labels: BTreeSet<&str> = matched
        .iter()
        .filter_map(|r| r.get("record_label").and_then(Value::as_str))
        .collect();
    let missing: Vec<&str> = labels
        .iter()
        .map(String::as_str)
        .filter(|l| !found_labels.contains(l))
        .collect();
    if !missing.is_empty() {
        return CommandOutcome::err(
            2,
            format!("error: unknown record label(s): {}", missing.join(", ")),
        );
    }

    let review_records: Vec<Value> = matched
        .iter()
        .map(|rec| {
            json!({
                "surface": rec.get("surface"),
                "record_label": rec.get("record_label"),
                "source_fingerprint": rec.get("source_fingerprint"),
                "review_status": status,
            })
        })
        .collect();
    let capture_fp = capture
        .get("source_fingerprint")
        .cloned()
        .unwrap_or(Value::Null);
    let review_fp = stable_hash(&json!({
        "surface": surface,
        "status": status,
        "reason": reason,
        "capture_fingerprint": capture_fp,
        "records": review_records,
    }));
    let payload = json!({
        "schema_version": 1,
        "reviewed_at": now_utc_iso(),
        "target": target.to_string_lossy(),
        "surface": surface,
        "status": status,
        "reason": reason,
        "capture_fingerprint": capture_fp,
        "reviewed_count": matched.len(),
        "records": review_records,
        "privacy": surface_privacy_flags(),
        "review_fingerprint": review_fp,
    });

    let rel = PathBuf::from(format!(
        ".brigade/operator/surfaces/reviews/{review_fp}.json"
    ));
    let review_path = match write_json_confined(&target, &rel, &payload) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let result = json!({
        "target": target.to_string_lossy(),
        "surface": surface,
        "status": status,
        "reason": reason,
        "reviewed_count": matched.len(),
        "review_path": review_path.to_string_lossy(),
        "review_fingerprint": review_fp,
        "capture_fingerprint": capture_fp,
    });
    if json_output {
        return CommandOutcome::ok(json_pretty(&result));
    }
    CommandOutcome::ok(
        [
            format!("operator surfaces review: {}", target.display()),
            format!("surface: {surface}"),
            format!("status: {status}"),
            format!("reviewed: {}", matched.len()),
            format!("review_path: {}", review_path.display()),
            "privacy: raw scheduler and process details are omitted".to_string(),
        ]
        .join("\n"),
    )
}

pub(crate) fn run_surfaces_reviews(
    target_raw: &Path,
    surface: Option<&str>,
    json_output: bool,
) -> CommandOutcome {
    let target = resolve_target(target_raw);
    let capture = read_latest_surfaces_capture(&target);
    let mut payload = surface_review_summary(&target, capture.as_ref(), surface);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("target".to_string(), json!(target.to_string_lossy()));
    }
    if json_output {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut out = vec![format!("operator surface reviews: {}", target.display())];
    if let Some(f) = payload.get("surface_filter").and_then(Value::as_str) {
        out.push(format!("surface: {f}"));
    }
    if let Some(rows) = payload.get("surfaces").and_then(Value::as_array) {
        for row in rows {
            out.push(format!(
                "- {}: records={} reviewed={} unreviewed={} stale={}",
                row.get("surface").and_then(Value::as_str).unwrap_or(""),
                row.get("record_count").and_then(Value::as_u64).unwrap_or(0),
                row.get("reviewed_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                row.get("unreviewed_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                row.get("stale_review_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
            ));
        }
    }
    CommandOutcome::ok(out.join("\n"))
}

fn read_work_inbox_imports_strict(target: &Path) -> Result<Vec<Value>, String> {
    let rel = Path::new(".brigade/work/imports/inbox.jsonl");
    if has_symlink_under(target, rel) {
        return Err(format!(
            "refusing to read symlinked inbox: {}",
            target.join(rel).display()
        ));
    }
    let imports_path = target.join(rel);
    let raw = match fs::read_to_string(&imports_path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!("failed to read {}: {err}", imports_path.display()));
        }
    };
    let mut items = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|err| {
            format!(
                "invalid JSON in {} line {}: {err}",
                imports_path.display(),
                idx + 1
            )
        })?;
        if val.is_object() {
            items.push(val);
        }
    }
    Ok(items)
}

pub(crate) fn read_work_inbox_imports(target: &Path) -> Vec<Value> {
    read_work_inbox_imports_strict(target).unwrap_or_default()
}

fn read_pending_operator_imports(target: &Path) -> Value {
    let sources = [
        "operator-adoption",
        "operator-surface",
        "operator-surface-review",
        "operator-migration",
    ];
    let items = read_work_inbox_imports(target);

    let mut pending_count = 0usize;
    let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_surface: BTreeMap<String, usize> = BTreeMap::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        let source = obj.get("source").and_then(Value::as_str).unwrap_or("");
        if status != "pending" || !sources.contains(&source) {
            continue;
        }
        pending_count += 1;
        *by_source.entry(source.to_string()).or_insert(0) += 1;
        if let Some(surface) = obj
            .get("metadata")
            .and_then(Value::as_object)
            .and_then(|m| m.get("surface"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            *by_surface.entry(surface.to_string()).or_insert(0) += 1;
        }
    }
    json!({
        "pending_count": pending_count,
        "pending_by_source": by_source,
        "pending_by_surface": by_surface,
    })
}

fn read_pending_operator_tasks(target: &Path) -> Value {
    let sources = [
        "operator-adoption",
        "operator-surface",
        "operator-surface-review",
        "operator-migration",
        "import:operator-adoption",
        "import:operator-surface",
        "import:operator-surface-review",
        "import:operator-migration",
    ];
    let tasks_rel = Path::new(".brigade/work/tasks.json");
    let tasks: Vec<Value> = if has_symlink_under(target, tasks_rel) {
        Vec::new()
    } else {
        fs::read_to_string(target.join(tasks_rel))
            .ok()
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
            .and_then(|val| val.get("tasks").and_then(Value::as_array).cloned())
            .unwrap_or_default()
    };

    let mut pending_count = 0usize;
    let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
    for task in tasks {
        let Some(obj) = task.as_object() else {
            continue;
        };
        if obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending")
            != "pending"
        {
            continue;
        }
        let source = obj
            .get("metadata")
            .and_then(Value::as_object)
            .and_then(|m| m.get("source"))
            .and_then(Value::as_str)
            .or_else(|| obj.get("source").and_then(Value::as_str))
            .unwrap_or("");
        let text_lower = obj
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let text_matches = text_lower.starts_with("bridge operator")
            || text_lower.starts_with("review external operator")
            || text_lower.starts_with("resolve operator surface");
        if sources.contains(&source) || text_matches {
            pending_count += 1;
            let key = if source.is_empty() {
                "operator-work".to_string()
            } else {
                source.to_string()
            };
            *by_source.entry(key).or_insert(0) += 1;
        }
    }
    json!({
        "pending_count": pending_count,
        "pending_by_source": by_source,
    })
}

fn migration_status_payload(target: &Path) -> Value {
    let adoption = adoption_plan_payload(target);
    let capture = read_latest_surfaces_capture(target);
    let review_summary = if let Some(cap) = capture.as_ref() {
        surface_review_summary(target, Some(cap), None)
    } else {
        json!({
            "surface_count": 0,
            "record_count": 0,
            "reviewed_count": 0,
            "unreviewed_count": 0,
            "stale_review_count": 0,
            "surfaces": [],
        })
    };
    let imports = read_pending_operator_imports(target);
    let tasks = read_pending_operator_tasks(target);

    let mut gaps = Vec::new();
    let adoption_status = adoption.get("status").and_then(Value::as_str).unwrap_or("");
    if matches!(adoption_status, "unmanaged" | "needs-adoption") {
        gaps.push(json!({
            "severity": "blocker",
            "name": "operator_config_not_adopted",
            "detail": "target does not have enough Brigade operator wiring to drive replacement work",
            "suggested_next_command": "brigade operator quickstart --target . --depth workspace --dry-run",
        }));
    }
    if capture.is_none() {
        gaps.push(json!({
            "severity": "blocker",
            "name": "surface_capture_missing",
            "detail": "external scheduler/process surfaces have not been captured as redacted local evidence",
            "suggested_next_command": "brigade operator surfaces capture --target . --json",
        }));
    }
    let unreviewed = review_summary
        .get("unreviewed_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if unreviewed > 0 {
        gaps.push(json!({
            "severity": "remaining",
            "name": "surface_reviews_missing",
            "detail": format!("{unreviewed} external surface record(s) still need redacted ownership review"),
            "suggested_next_command": "brigade operator surfaces reviews --target . --json",
        }));
    }
    let stale = review_summary
        .get("stale_review_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if stale > 0 {
        gaps.push(json!({
            "severity": "remaining",
            "name": "surface_reviews_stale",
            "detail": format!("{stale} surface review record(s) no longer match the latest capture"),
            "suggested_next_command": "brigade operator surfaces capture --target . --json",
        }));
    }
    let pending_imports = imports
        .get("pending_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if pending_imports > 0 {
        gaps.push(json!({
            "severity": "remaining",
            "name": "operator_migration_imports_pending",
            "detail": format!("{pending_imports} operator migration import(s) are pending promotion, dismissal, or deferral"),
            "suggested_next_command": "brigade work brief --target .",
        }));
    }
    let needs_owner: u64 = review_summary
        .get("surfaces")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .map(|r| {
                    r.pointer("/status_counts/needs-owner")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                })
                .sum()
        })
        .unwrap_or(0);
    if needs_owner > 0 {
        gaps.push(json!({
            "severity": "remaining",
            "name": "surface_records_need_owner",
            "detail": format!("{needs_owner} reviewed surface record(s) still need an owner or migration decision"),
            "suggested_next_command": "brigade operator surfaces import-issues --target . --json",
        }));
    }

    let blocking_count = gaps
        .iter()
        .filter(|g| g.get("severity").and_then(Value::as_str) == Some("blocker"))
        .count();
    let remaining_count = gaps.len() - blocking_count;
    let status = if blocking_count > 0 {
        "needs-setup"
    } else if remaining_count > 0 {
        "in-progress"
    } else {
        "ready"
    };

    let mut next_commands: Vec<String> = Vec::new();
    for gap in &gaps {
        if let Some(cmd) = gap.get("suggested_next_command").and_then(Value::as_str) {
            if !next_commands.iter().any(|c| c == cmd) {
                next_commands.push(cmd.to_string());
            }
        }
    }
    if next_commands.is_empty() {
        next_commands.push("brigade work brief --target .".to_string());
    }

    json!({
        "target": target.to_string_lossy(),
        "status": status,
        "ready": status == "ready",
        "adoption": {
            "status": adoption.get("status"),
            "issue_count": adoption.get("issue_count"),
            "issues": adoption.get("issues"),
        },
        "surfaces": {
            "capture_present": capture.is_some(),
            "capture_fingerprint": capture.as_ref().and_then(|c| c.get("source_fingerprint")).cloned(),
            "surface_count": review_summary.get("surface_count"),
            "record_count": review_summary.get("record_count"),
            "reviewed_count": review_summary.get("reviewed_count"),
            "unreviewed_count": review_summary.get("unreviewed_count"),
            "stale_review_count": review_summary.get("stale_review_count"),
            "surfaces": review_summary.get("surfaces"),
        },
        "work": {
            "pending_import_count": imports.get("pending_count"),
            "pending_imports_by_source": imports.get("pending_by_source"),
            "pending_imports_by_surface": imports.get("pending_by_surface"),
            "pending_task_count": tasks.get("pending_count"),
            "pending_tasks_by_source": tasks.get("pending_by_source"),
        },
        "gaps": {
            "blocking_count": blocking_count,
            "remaining_count": remaining_count,
            "items": gaps,
        },
        "next_commands": next_commands,
        "privacy": surface_privacy_flags(),
        "boundaries": [
            "Uses redacted adoption, surface capture, review, work import, and task metadata.",
            "Does not include raw scheduler lines, job names, process names, command paths, environment values, host details, or private paths.",
            "Does not start services, activate hooks, mutate schedulers, mutate remotes, ingest memory, migrate secrets, or rotate credentials.",
        ],
    })
}

pub(crate) fn run_migration_status(target_raw: &Path, json_output: bool) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let payload = migration_status_payload(&target);
    if json_output {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut out = vec![
        format!("operator migration status: {}", target.display()),
        format!(
            "status: {}",
            payload.get("status").and_then(Value::as_str).unwrap_or("")
        ),
        format!(
            "adoption: {} issues={}",
            payload
                .pointer("/adoption/status")
                .and_then(Value::as_str)
                .unwrap_or(""),
            payload
                .pointer("/adoption/issue_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "surfaces: records={} reviewed={} unreviewed={} stale={}",
            payload
                .pointer("/surfaces/record_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            payload
                .pointer("/surfaces/reviewed_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            payload
                .pointer("/surfaces/unreviewed_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            payload
                .pointer("/surfaces/stale_review_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        ),
        format!(
            "pending_imports: {}",
            payload
                .pointer("/work/pending_import_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "pending_tasks: {}",
            payload
                .pointer("/work/pending_task_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
        format!(
            "gaps: blocking={} remaining={}",
            payload
                .pointer("/gaps/blocking_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            payload
                .pointer("/gaps/remaining_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ),
    ];
    if let Some(items) = payload.pointer("/gaps/items").and_then(Value::as_array) {
        for gap in items {
            out.push(format!(
                "- {} {}: {}",
                gap.get("severity").and_then(Value::as_str).unwrap_or(""),
                gap.get("name").and_then(Value::as_str).unwrap_or(""),
                gap.get("detail").and_then(Value::as_str).unwrap_or("")
            ));
        }
    }
    if let Some(cmds) = payload.get("next_commands").and_then(Value::as_array) {
        if !cmds.is_empty() {
            out.push("next:".to_string());
            for cmd in cmds {
                if let Some(s) = cmd.as_str() {
                    out.push(format!("- {s}"));
                }
            }
        }
    }
    CommandOutcome::ok(out.join("\n"))
}

pub(crate) fn run_migration_doctor(target_raw: &Path, json_output: bool) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let payload = migration_status_payload(&target);
    let blocking = payload
        .pointer("/gaps/blocking_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let remaining = payload
        .pointer("/gaps/remaining_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let next_command = payload
        .pointer("/next_commands/0")
        .and_then(Value::as_str)
        .unwrap_or("brigade work brief --target .")
        .to_string();
    let result = json!({
        "target": payload.get("target"),
        "ready": payload.get("ready"),
        "status": payload.get("status"),
        "blocking_issue_count": blocking,
        "remaining_issue_count": remaining,
        "issues": payload.pointer("/gaps/items"),
        "next_command": next_command,
        "privacy": payload.get("privacy"),
        "summary": {
            "surface_record_count": payload.pointer("/surfaces/record_count"),
            "surface_reviewed_count": payload.pointer("/surfaces/reviewed_count"),
            "surface_unreviewed_count": payload.pointer("/surfaces/unreviewed_count"),
            "pending_operator_import_count": payload.pointer("/work/pending_import_count"),
            "pending_operator_task_count": payload.pointer("/work/pending_task_count"),
        },
    });
    let exit_code = if blocking == 0 { 0 } else { 1 };
    if json_output {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&result)),
            stderr: None,
        };
    }
    let ready = payload
        .get("ready")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut out = vec![
        format!("operator migration doctor: {}", target.display()),
        format!("ready: {}", if ready { "yes" } else { "no" }),
        format!(
            "status: {}",
            payload.get("status").and_then(Value::as_str).unwrap_or("")
        ),
        format!("blocking_issues: {blocking}"),
        format!("remaining_issues: {remaining}"),
        format!("next: {next_command}"),
    ];
    if let Some(items) = payload.pointer("/gaps/items").and_then(Value::as_array) {
        for issue in items {
            out.push(format!(
                "- {} {}: {}",
                issue.get("severity").and_then(Value::as_str).unwrap_or(""),
                issue.get("name").and_then(Value::as_str).unwrap_or(""),
                issue.get("detail").and_then(Value::as_str).unwrap_or("")
            ));
        }
    }
    CommandOutcome {
        exit_code,
        stdout: Some(out.join("\n")),
        stderr: None,
    }
}

#[cfg(unix)]
fn acquire_inbox_locks(target: &Path) -> Result<Vec<fs::File>, String> {
    let imports_dir = target.join(".brigade").join("work").join("imports");
    fs::create_dir_all(&imports_dir)
        .map_err(|e| format!("failed to create {}: {e}", imports_dir.display()))?;
    let anchored =
        crate::hooks::unix_io::AnchoredDir::open_chain(target, &[".brigade", "work", "imports"])
            .map_err(|e| format!("unsafe imports directory: {e}"))?
            .ok_or_else(|| "imports directory disappeared".to_string())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let acquire = |name: &str| -> Result<fs::File, String> {
        loop {
            match anchored.lock_exclusive(name) {
                Ok(file) => return Ok(file),
                Err(err) if err.contains("busy") && std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(err) => return Err(format!("failed to lock {name}: {err}")),
            }
        }
    };
    let mut held = Vec::new();
    let inside_run = std::env::var_os("BRIGADE_SCANNER_RUN_ID").is_some_and(|v| !v.is_empty());
    if !inside_run {
        held.push(acquire("inbox.jsonl.lock")?);
    }
    held.push(acquire("inbox.jsonl.writer.lock")?);
    Ok(held)
}

#[cfg(not(unix))]
fn acquire_inbox_locks(_target: &Path) -> Result<Vec<fs::File>, String> {
    Ok(Vec::new())
}

fn write_work_inbox_imports(target: &Path, items: &[Value]) -> Result<(), String> {
    let rel = Path::new(".brigade/work/imports/inbox.jsonl");
    if has_symlink_under(target, rel) {
        return Err("refusing to write through symlinked inbox path".to_string());
    }
    let path = target.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut rendered = String::new();
    for item in items {
        let line = pyjson::dumps(item, Style::Compact);
        rendered.push_str(&line);
        rendered.push('\n');
    }
    write_text_atomic(&path, &rendered).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn import_record_key(item: &Value) -> (String, String, String) {
    let kind = item
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("task")
        .trim()
        .to_lowercase();
    let source = item
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("external")
        .trim()
        .to_lowercase();
    let text = item
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    (kind, source, text)
}

fn import_source_identity(item: &Value) -> Option<(String, String, String)> {
    let kind = item
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("task")
        .trim()
        .to_lowercase();
    let source = item
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let key = item
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|m| m.get("source_item_key"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some((kind, source, key.to_string()))
}

fn import_fingerprint(item: &Value) -> Option<String> {
    item.get("metadata")
        .and_then(Value::as_object)
        .and_then(|m| m.get("source_fingerprint"))
        .and_then(Value::as_str)
        .map(str::to_string)
}

type InboxAppendResult = (Vec<Value>, Vec<Value>, Vec<Value>);

fn append_work_inbox_records(
    target: &Path,
    records: &[Value],
    dry_run: bool,
) -> Result<InboxAppendResult, String> {
    let _locks = if dry_run {
        Vec::new()
    } else {
        acquire_inbox_locks(target)?
    };
    let mut imports = read_work_inbox_imports_strict(target)?;
    let mut existing_keys: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut existing_by_source: BTreeMap<(String, String, String), Value> = BTreeMap::new();
    for item in &imports {
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        if matches!(status, "pending" | "promoted") {
            existing_keys.insert(import_record_key(item));
        }
        if let Some(id) = import_source_identity(item) {
            existing_by_source.insert(id, item.clone());
        }
    }

    let now = now_utc_iso();
    let mut imported = Vec::new();
    let mut skipped = Vec::new();
    let mut skipped_dismissed = Vec::new();

    for (idx, record) in records.iter().enumerate() {
        let key = import_record_key(record);
        let identity = import_source_identity(record);
        let fp = import_fingerprint(record);
        let mut fingerprint_changed = false;
        if let Some(ref id) = identity {
            if let Some(existing) = existing_by_source.get(id) {
                let existing_status = existing
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("pending");
                let existing_fp = import_fingerprint(existing);
                if existing_fp == fp {
                    if existing_status == "dismissed" {
                        skipped_dismissed.push(record.clone());
                    } else {
                        skipped.push(record.clone());
                    }
                    continue;
                }
                fingerprint_changed = true;
            }
        }
        if !fingerprint_changed && existing_keys.contains(&key) {
            skipped.push(record.clone());
            continue;
        }
        let mut row = record.as_object().cloned().unwrap_or_default();
        let id_seed = json!({
            "source": row.get("source"),
            "text": row.get("text"),
            "idx": idx,
            "at": now,
        });
        let id_hash = stable_hash(&id_seed);
        let short_id = format!("imp-{}", &id_hash[..12.min(id_hash.len())]);
        row.entry("id").or_insert_with(|| Value::String(short_id));
        row.entry("status")
            .or_insert_with(|| Value::String("pending".to_string()));
        row.entry("imported_at")
            .or_insert_with(|| Value::String(now.clone()));
        let row_val = Value::Object(row);
        existing_keys.insert(key);
        if let Some(id) = identity {
            existing_by_source.insert(id, row_val.clone());
        }
        imported.push(row_val.clone());
        imports.push(row_val);
    }

    if !dry_run && !imported.is_empty() {
        write_work_inbox_imports(target, &imports)?;
    }
    Ok((imported, skipped, skipped_dismissed))
}

fn adoption_workspace_counts(workspace: Option<&Value>) -> Value {
    let Some(ws) = workspace.and_then(Value::as_object) else {
        return json!({});
    };
    json!({
        "guidance_present": ws.get("guidance").and_then(|g| g.get("present_count")).cloned().unwrap_or(Value::Null),
        "harness_roots": ws.get("harnesses").and_then(|h| h.get("root_count")).cloned().unwrap_or(Value::Null),
        "handoff_inboxes": ws.get("harnesses").and_then(|h| h.get("handoff_inbox_count")).cloned().unwrap_or(Value::Null),
        "local_state": ws.get("local_state").and_then(|l| l.get("present_count")).cloned().unwrap_or(Value::Null),
    })
}

fn adoption_import_records(plan: &Value) -> Vec<Value> {
    let mut records = Vec::new();
    let surface_counts: Map<String, Value> = plan
        .get("surfaces")
        .and_then(Value::as_object)
        .map(|s| {
            s.iter()
                .filter_map(|(k, v)| {
                    v.as_object()
                        .map(|o| (k.clone(), o.get("count").cloned().unwrap_or(Value::Null)))
                })
                .collect()
        })
        .unwrap_or_default();
    let ws_counts = adoption_workspace_counts(plan.get("workspace"));
    let capture_path = plan.get("target").and_then(Value::as_str).map(|t| {
        Path::new(t)
            .join(".brigade/operator/adoption/latest.json")
            .display()
            .to_string()
    });
    for issue in plan
        .get("issues")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(obj) = issue.as_object() else {
            continue;
        };
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("operator_adoption_issue");
        let detail = obj.get("detail").and_then(Value::as_str).unwrap_or(name);
        let severity = obj
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("warn");
        let suggested = obj
            .get("suggested_next_command")
            .and_then(Value::as_str)
            .unwrap_or("brigade operator adopt plan --target . --json");
        let fingerprint = stable_hash(&json!({
            "source": "operator-adoption",
            "name": name,
            "detail": detail,
            "status": plan.get("status"),
            "surface_counts": surface_counts,
            "workspace_counts": ws_counts,
        }));
        records.push(json!({
            "text": format!("Bridge operator adoption gap: {detail}"),
            "kind": "task",
            "source": "operator-adoption",
            "type": "workflow",
            "priority": if severity == "warn" { "high" } else { "normal" },
            "template": "vertical-slice",
            "acceptance": [
                "The adoption gap is resolved, deferred, or documented with an explicit local reason.",
                "A fresh `brigade operator adopt plan --target . --json` no longer reports this issue unchanged.",
                "No raw scheduler lines, process names, private paths, hostnames, tokens, or environment values are committed or pasted into public docs.",
            ],
            "metadata": {
                "issue_type": name,
                "safe_summary": detail,
                "severity": severity,
                "adoption_status": plan.get("status"),
                "suggested_next_command": suggested,
                "source_item_key": format!("operator-adoption:{name}"),
                "source_fingerprint": fingerprint,
                "capture_fingerprint": plan.get("source_fingerprint"),
                "capture_path": capture_path,
            },
        }));
    }
    records
}

pub(crate) fn run_adopt_import_issues(
    target_raw: &Path,
    dry_run: bool,
    json_output: bool,
) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let latest_rel = Path::new(".brigade/operator/adoption/latest.json");
    let latest_path = target.join(latest_rel);
    let plan = read_json_object_under(&target, latest_rel)
        .map(Value::Object)
        .unwrap_or_else(|| adoption_plan_payload(&target));
    let records = adoption_import_records(&plan);
    let (imported, skipped, dismissed) = match append_work_inbox_records(&target, &records, dry_run)
    {
        Ok(res) => res,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let payload = json!({
        "target": target.display().to_string(),
        "source": "operator-adoption",
        "dry_run": dry_run,
        "status": plan.get("status"),
        "capture_path": if latest_path.exists() { Value::String(latest_path.display().to_string()) } else { Value::Null },
        "candidate_count": records.len(),
        "imported": imported.len(),
        "skipped": skipped.len(),
        "dismissed": dismissed.len(),
        "imports": imported,
    });
    if json_output {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![
        format!("operator adoption imports: {}", target.display()),
        format!(
            "status: {}",
            plan.get("status").and_then(Value::as_str).unwrap_or("")
        ),
        format!("dry_run: {dry_run}"),
        format!("candidates: {}", records.len()),
        format!("imported: {}", imported.len()),
        format!("skipped: {}", skipped.len()),
    ];
    if !dismissed.is_empty() {
        lines.push(format!("dismissed: {}", dismissed.len()));
    }
    for item in &imported {
        lines.push(format!(
            "- {}: {}",
            item.get("id").and_then(Value::as_str).unwrap_or(""),
            item.get("text").and_then(Value::as_str).unwrap_or("")
        ));
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn surface_import_records(target: &Path, capture: &Map<String, Value>) -> Vec<Value> {
    let mut records = Vec::new();
    let captured_records = capture
        .get("records")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut record_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut fps_by_surface: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for rec in &captured_records {
        if let Some(surf) = rec.get("surface").and_then(Value::as_str) {
            *record_counts.entry(surf.to_string()).or_insert(0) += 1;
            if let Some(fp) = rec.get("source_fingerprint").and_then(Value::as_str) {
                fps_by_surface
                    .entry(surf.to_string())
                    .or_default()
                    .push(fp.to_string());
            }
        }
    }
    let capture_fp = capture
        .get("source_fingerprint")
        .cloned()
        .unwrap_or(Value::Null);
    let capture_path = surfaces_latest_path(target).display().to_string();
    if let Some(surfaces) = capture.get("surfaces").and_then(Value::as_object) {
        let mut keys: Vec<&String> = surfaces.keys().collect();
        keys.sort();
        for surface_id in keys {
            let Some(summary) = surfaces.get(surface_id).and_then(Value::as_object) else {
                continue;
            };
            let count = summary.get("count").and_then(Value::as_u64).unwrap_or(0) as usize;
            if count == 0 {
                continue;
            }
            let label = surface_id.replace('_', " ");
            let mut fps = fps_by_surface.remove(surface_id).unwrap_or_default();
            fps.sort();
            let rec_count = record_counts.get(surface_id).copied().unwrap_or(0);
            let fingerprint = stable_hash(&json!({
                "source": "operator-surface",
                "surface": surface_id,
                "count": count,
                "record_count": rec_count,
                "record_fingerprints": fps,
                "capture_fingerprint": capture_fp,
            }));
            records.push(json!({
                "text": format!("Review external operator surface coverage: {label} has {count} item(s) outside Brigade management"),
                "kind": "task",
                "source": "operator-surface",
                "type": "workflow",
                "priority": "normal",
                "template": "vertical-slice",
                "acceptance": [
                    "The surface is documented as externally owned, migrated into a Brigade-managed runbook, or explicitly deferred.",
                    "A fresh `brigade operator surfaces doctor --target . --json` reports a current redacted capture.",
                    "No raw scheduler lines, process names, job names, command paths, hostnames, tokens, or environment values are committed or pasted into public docs.",
                ],
                "metadata": {
                    "surface": surface_id,
                    "surface_count": count,
                    "record_count": rec_count,
                    "capture_fingerprint": capture_fp,
                    "capture_path": capture_path,
                    "source_item_key": format!("operator-surface:{surface_id}"),
                    "source_fingerprint": fingerprint,
                    "private_fields_omitted": [
                        "raw_crontab_lines",
                        "job_names",
                        "process_names",
                        "command_paths",
                        "environment_values",
                        "host_details",
                    ],
                },
            }));
        }
    }

    let review_summary = surface_review_summary(target, Some(capture), None);
    let actionable = [
        "brigade-runbook-candidate",
        "retire-candidate",
        "needs-owner",
    ];
    for surface_row in review_summary
        .get("surfaces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let surf = surface_row
            .get("surface")
            .and_then(Value::as_str)
            .unwrap_or("");
        for rec in surface_row
            .get("reviewed_records")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let status = rec
                .get("review_status")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !actionable.contains(&status) {
                continue;
            }
            let label = rec
                .get("record_label")
                .and_then(Value::as_str)
                .unwrap_or("surface-record");
            let reason = rec.get("reason").cloned().unwrap_or(Value::Null);
            let fingerprint = stable_hash(&json!({
                "source": "operator-surface-review",
                "surface": surf,
                "record_label": label,
                "review_status": status,
                "reason": reason,
                "capture_fingerprint": capture_fp,
            }));
            records.push(json!({
                "text": format!("Resolve operator surface review: {surf} {label} is {status}"),
                "kind": "task",
                "source": "operator-surface-review",
                "type": "workflow",
                "priority": if status == "needs-owner" { "high" } else { "normal" },
                "template": "vertical-slice",
                "acceptance": [
                    "The reviewed redacted surface record is converted into a Brigade runbook candidate, retired with explicit operator approval, assigned an owner, or deferred with a local reason.",
                    "The follow-up uses only the redacted record label and surface fingerprint, not raw scheduler lines, process names, job names, command paths, hostnames, tokens, or environment values.",
                    "A fresh `brigade operator surfaces doctor --target . --json` reports the relevant surface review state accurately.",
                ],
                "metadata": {
                    "surface": surf,
                    "record_label": label,
                    "review_status": status,
                    "review_reason": reason,
                    "capture_fingerprint": capture_fp,
                    "source_item_key": format!("operator-surface-review:{surf}:{label}:{status}"),
                    "source_fingerprint": fingerprint,
                    "private_fields_omitted": [
                        "raw_crontab_lines",
                        "job_names",
                        "process_names",
                        "command_paths",
                        "environment_values",
                        "host_details",
                    ],
                },
            }));
        }
    }
    records
}

pub(crate) fn run_surfaces_import_issues(
    target_raw: &Path,
    dry_run: bool,
    json_output: bool,
) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let capture = read_latest_surfaces_capture(&target);
    let records = capture
        .as_ref()
        .map(|c| surface_import_records(&target, c))
        .unwrap_or_default();
    let (imported, skipped, dismissed) = match append_work_inbox_records(&target, &records, dry_run)
    {
        Ok(res) => res,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let status = if capture.is_some() {
        "captured"
    } else {
        "missing-capture"
    };
    let next_command = if capture.is_none() {
        "brigade operator surfaces capture --target . --json"
    } else {
        "brigade work imports --target ."
    };
    let payload = json!({
        "target": target.display().to_string(),
        "source": "operator-surface",
        "dry_run": dry_run,
        "status": status,
        "capture_path": capture.as_ref().map(|_| surfaces_latest_path(&target).display().to_string()),
        "candidate_count": records.len(),
        "imported": imported.len(),
        "skipped": skipped.len(),
        "dismissed": dismissed.len(),
        "imports": imported,
        "next_command": next_command,
    });
    if json_output {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![
        format!("operator surface imports: {}", target.display()),
        format!("status: {status}"),
        format!("dry_run: {dry_run}"),
        format!("candidates: {}", records.len()),
        format!("imported: {}", imported.len()),
        format!("skipped: {}", skipped.len()),
    ];
    if !dismissed.is_empty() {
        lines.push(format!("dismissed: {}", dismissed.len()));
    }
    for item in &imported {
        lines.push(format!(
            "- {}: {}",
            item.get("id").and_then(Value::as_str).unwrap_or(""),
            item.get("text").and_then(Value::as_str).unwrap_or("")
        ));
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn migration_import_records(payload: &Value) -> Vec<Value> {
    let mut records = Vec::new();
    for gap in payload
        .pointer("/gaps/items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(obj) = gap.as_object() else {
            continue;
        };
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("operator_migration_gap");
        if name == "operator_migration_imports_pending" {
            continue;
        }
        let priority = if obj.get("severity").and_then(Value::as_str) == Some("blocker") {
            "high"
        } else {
            "normal"
        };
        let detail = obj.get("detail").and_then(Value::as_str).unwrap_or(name);
        let fingerprint = stable_hash(&json!({
            "source": "operator-migration",
            "name": name,
            "detail": detail,
            "status": payload.get("status"),
            "surface_record_count": payload.pointer("/surfaces/record_count"),
            "surface_reviewed_count": payload.pointer("/surfaces/reviewed_count"),
            "surface_unreviewed_count": payload.pointer("/surfaces/unreviewed_count"),
        }));
        records.push(json!({
            "text": format!("Resolve operator migration gap: {detail}"),
            "kind": "task",
            "source": "operator-migration",
            "type": "workflow",
            "priority": priority,
            "template": "vertical-slice",
            "acceptance": [
                "A fresh `brigade operator migration status --target . --json` shows this gap resolved, reduced, explicitly deferred, or documented with a local reason.",
                "The resolution uses redacted adoption/surface/work metadata and does not expose raw scheduler lines, job names, process names, command paths, host details, tokens, or environment values.",
                "Daily status continues to select the next replacement follow-up without status-section issues.",
            ],
            "metadata": {
                "gap_name": name,
                "safe_summary": detail,
                "migration_status": payload.get("status"),
                "suggested_next_command": obj.get("suggested_next_command"),
                "source_item_key": format!("operator-migration:{name}"),
                "source_fingerprint": fingerprint,
                "private_fields_omitted": [
                    "raw_crontab_lines",
                    "job_names",
                    "process_names",
                    "command_paths",
                    "environment_values",
                    "host_details",
                ],
            },
        }));
    }
    records
}

fn supersede_stale_migration_imports(
    target: &Path,
    records: &[Value],
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let mut current_by_id: BTreeMap<(String, String, String), String> = BTreeMap::new();
    for rec in records {
        if let (Some(id), Some(fp)) = (import_source_identity(rec), import_fingerprint(rec)) {
            current_by_id.insert(id, fp);
        }
    }
    if current_by_id.is_empty() {
        return Ok(Vec::new());
    }
    let _locks = if dry_run {
        Vec::new()
    } else {
        acquire_inbox_locks(target)?
    };
    let mut imports = read_work_inbox_imports_strict(target)?;
    let mut superseded = Vec::new();
    let now = now_utc_iso();
    for item in &mut imports {
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        if status != "pending"
            || item.get("source").and_then(Value::as_str) != Some("operator-migration")
        {
            continue;
        }
        let Some(id) = import_source_identity(item) else {
            continue;
        };
        let Some(current) = current_by_id.get(&id) else {
            continue;
        };
        if import_fingerprint(item).as_deref() == Some(current.as_str()) {
            continue;
        }
        if let Some(item_id) = item.get("id").and_then(Value::as_str) {
            if !item_id.is_empty() {
                superseded.push(item_id.to_string());
            }
        }
        if !dry_run {
            if let Some(obj) = item.as_object_mut() {
                obj.insert("status".to_string(), Value::String("dismissed".to_string()));
                obj.insert("dismissed_at".to_string(), Value::String(now.clone()));
                obj.insert(
                    "dismiss_reason".to_string(),
                    Value::String("superseded-by-current-migration-rollup".to_string()),
                );
                let mut meta = obj
                    .get("metadata")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                meta.insert(
                    "superseded_by_source".to_string(),
                    Value::String("operator-migration".to_string()),
                );
                meta.insert(
                    "current_source_fingerprint".to_string(),
                    Value::String(current.clone()),
                );
                obj.insert("metadata".to_string(), Value::Object(meta));
            }
        }
    }
    if !superseded.is_empty() && !dry_run {
        write_work_inbox_imports(target, &imports)?;
    }
    Ok(superseded)
}

fn supersede_stale_source_imports(
    target: &Path,
    payload: &Value,
    dry_run: bool,
) -> Result<Vec<String>, String> {
    let current_adoption_keys: BTreeSet<String> = payload
        .pointer("/adoption/issues")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|i| i.get("name").and_then(Value::as_str))
        .map(|n| format!("operator-adoption:{n}"))
        .collect();
    let mut reviewed_surfaces: BTreeSet<String> = BTreeSet::new();
    for row in payload
        .pointer("/surfaces/surfaces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(surf) = row.get("surface").and_then(Value::as_str) {
            let rec_count = row.get("record_count").and_then(Value::as_u64).unwrap_or(0);
            let unrev = row
                .get("unreviewed_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let stale = row
                .get("stale_review_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if rec_count > 0 && unrev == 0 && stale == 0 {
                reviewed_surfaces.insert(surf.to_string());
            }
        }
    }
    let has_surface_rollup = payload
        .pointer("/gaps/items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|g| g.get("name").and_then(Value::as_str) == Some("surface_records_need_owner"));

    let _locks = if dry_run {
        Vec::new()
    } else {
        acquire_inbox_locks(target)?
    };
    let mut imports = read_work_inbox_imports_strict(target)?;
    let mut superseded = Vec::new();
    let now = now_utc_iso();
    for item in &mut imports {
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        if status != "pending" {
            continue;
        }
        let source = item.get("source").and_then(Value::as_str).unwrap_or("");
        let meta_ro = item.get("metadata").and_then(Value::as_object);
        let source_key = meta_ro
            .and_then(|m| m.get("source_item_key"))
            .and_then(Value::as_str);
        let mut should = false;
        let mut reason = "superseded-by-current-migration-status";
        if source == "operator-adoption" {
            if let Some(sk) = source_key {
                if !current_adoption_keys.contains(sk) {
                    should = true;
                }
            }
        } else if source == "operator-surface" && has_surface_rollup {
            if let Some(surf) = meta_ro
                .and_then(|m| m.get("surface"))
                .and_then(Value::as_str)
            {
                if reviewed_surfaces.contains(surf) {
                    should = true;
                    reason = "superseded-by-reviewed-surface-rollup";
                }
            }
        }
        if !should {
            continue;
        }
        if let Some(item_id) = item.get("id").and_then(Value::as_str) {
            if !item_id.is_empty() {
                superseded.push(item_id.to_string());
            }
        }
        if !dry_run {
            if let Some(obj) = item.as_object_mut() {
                obj.insert("status".to_string(), Value::String("dismissed".to_string()));
                obj.insert("dismissed_at".to_string(), Value::String(now.clone()));
                obj.insert(
                    "dismiss_reason".to_string(),
                    Value::String(reason.to_string()),
                );
                let mut meta = obj
                    .get("metadata")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                meta.insert(
                    "superseded_by_source".to_string(),
                    Value::String("operator-migration".to_string()),
                );
                obj.insert("metadata".to_string(), Value::Object(meta));
            }
        }
    }
    if !superseded.is_empty() && !dry_run {
        write_work_inbox_imports(target, &imports)?;
    }
    Ok(superseded)
}

pub(crate) fn run_migration_import_issues(
    target_raw: &Path,
    dry_run: bool,
    json_output: bool,
) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let payload = migration_status_payload(&target);
    let records = migration_import_records(&payload);
    let (imported, skipped, dismissed) = match append_work_inbox_records(&target, &records, dry_run)
    {
        Ok(res) => res,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let superseded = match supersede_stale_migration_imports(&target, &records, dry_run) {
        Ok(res) => res,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let superseded_sources = match supersede_stale_source_imports(&target, &payload, dry_run) {
        Ok(res) => res,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let result = json!({
        "target": target.display().to_string(),
        "source": "operator-migration",
        "status": payload.get("status"),
        "dry_run": dry_run,
        "candidate_count": records.len(),
        "imported": imported.len(),
        "skipped": skipped.len(),
        "dismissed": dismissed.len(),
        "superseded": superseded.len(),
        "superseded_import_ids": superseded,
        "superseded_source_imports": superseded_sources.len(),
        "superseded_source_import_ids": superseded_sources,
        "imports": imported,
    });
    if json_output {
        return CommandOutcome::ok(json_pretty(&result));
    }
    let mut lines = vec![
        format!("operator migration imports: {}", target.display()),
        format!(
            "status: {}",
            payload.get("status").and_then(Value::as_str).unwrap_or("")
        ),
        format!("candidates: {}", records.len()),
        format!("imported: {}", imported.len()),
        format!("skipped: {}", skipped.len()),
    ];
    if !dismissed.is_empty() {
        lines.push(format!("dismissed: {}", dismissed.len()));
    }
    if !superseded.is_empty() {
        lines.push(format!("superseded: {}", superseded.len()));
    }
    if !superseded_sources.is_empty() {
        lines.push(format!(
            "superseded_source_imports: {}",
            superseded_sources.len()
        ));
    }
    for item in &imported {
        lines.push(format!(
            "- {}: {}",
            item.get("id").and_then(Value::as_str).unwrap_or(""),
            item.get("text").and_then(Value::as_str).unwrap_or("")
        ));
    }
    CommandOutcome::ok(lines.join("\n"))
}

pub(crate) fn run_migration_consolidate(
    target_raw: &Path,
    surface: Option<&str>,
    review_status: Option<&str>,
    reason_raw: &str,
    dry_run: bool,
    json_output: bool,
) -> CommandOutcome {
    let target = resolve_target(target_raw);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let reason = match validate_safe_review_reason(reason_raw) {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let _locks = if dry_run {
        Vec::new()
    } else {
        match acquire_inbox_locks(&target) {
            Ok(l) => l,
            Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
        }
    };
    let mut imports = match read_work_inbox_imports_strict(&target) {
        Ok(items) => items,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    let rollup_ids: Vec<String> = imports
        .iter()
        .filter(|item| {
            item.get("status")
                .and_then(Value::as_str)
                .unwrap_or("pending")
                == "pending"
                && item.get("source").and_then(Value::as_str) == Some("operator-migration")
                && matches!(
                    item.pointer("/metadata/gap_name").and_then(Value::as_str),
                    Some("surface_reviews_missing") | Some("surface_records_need_owner")
                )
        })
        .filter_map(|item| item.get("id").and_then(Value::as_str).map(str::to_string))
        .collect();

    let now = now_utc_iso();
    let mut candidate_indices = Vec::new();
    for (idx, item) in imports.iter().enumerate() {
        if item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending")
            != "pending"
            || item.get("source").and_then(Value::as_str) != Some("operator-surface-review")
        {
            continue;
        }
        let meta = item.get("metadata").and_then(Value::as_object);
        if let Some(s) = surface {
            if meta.and_then(|m| m.get("surface")).and_then(Value::as_str) != Some(s) {
                continue;
            }
        }
        if let Some(rs) = review_status {
            if meta
                .and_then(|m| m.get("review_status"))
                .and_then(Value::as_str)
                != Some(rs)
            {
                continue;
            }
        }
        candidate_indices.push(idx);
    }

    let dismissed_count = if !rollup_ids.is_empty() && !dry_run {
        let rollup_id = rollup_ids[0].clone();
        for &idx in &candidate_indices {
            if let Some(obj) = imports[idx].as_object_mut() {
                obj.insert("status".to_string(), Value::String("dismissed".to_string()));
                obj.insert("dismissed_at".to_string(), Value::String(now.clone()));
                obj.insert("dismiss_reason".to_string(), Value::String(reason.clone()));
                let mut meta = obj
                    .get("metadata")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                meta.insert(
                    "superseded_by_import_id".to_string(),
                    Value::String(rollup_id.clone()),
                );
                meta.insert(
                    "superseded_by_source".to_string(),
                    Value::String("operator-migration".to_string()),
                );
                obj.insert("metadata".to_string(), Value::Object(meta));
            }
        }
        if !candidate_indices.is_empty() {
            if let Err(err) = write_work_inbox_imports(&target, &imports) {
                return CommandOutcome::err(1, format!("error: {err}"));
            }
        }
        candidate_indices.len()
    } else {
        0
    };

    let blocked = rollup_ids.is_empty();
    let blocker = if blocked {
        Some("no pending operator-migration rollup import found")
    } else {
        None
    };
    let result = json!({
        "target": target.display().to_string(),
        "surface": surface,
        "review_status": review_status,
        "dry_run": dry_run,
        "reason": reason,
        "rollup_import_count": rollup_ids.len(),
        "rollup_import_id": rollup_ids.first(),
        "candidate_count": candidate_indices.len(),
        "dismissed": dismissed_count,
        "blocked": blocked,
        "blocker": blocker,
    });
    let exit_code = if blocked { 1 } else { 0 };
    if json_output {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&result)),
            stderr: None,
        };
    }
    let mut lines = vec![
        format!("operator migration consolidate: {}", target.display()),
        format!("surface: {}", surface.unwrap_or("all")),
        format!("review_status: {}", review_status.unwrap_or("all")),
        format!("rollup_imports: {}", rollup_ids.len()),
        format!("candidates: {}", candidate_indices.len()),
        format!("dismissed: {dismissed_count}"),
    ];
    if let Some(b) = blocker {
        lines.push(format!("blocker: {b}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}
