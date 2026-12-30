//! macOS `launchd` backend for `brigade care install/status/uninstall`.
//!
//! Matches Python `care_cmd._launchd_*` behavior:
//! - Target-identity-namespaced plist files under `~/Library/LaunchAgents`:
//!   `dev.brigade.care.<identity>.<entry_id>.plist`
//! - Exact XML plist rendering (`EnvironmentVariables.PATH`, `Label`, `ProgramArguments`,
//!   `StartInterval` or `StartCalendarInterval`, `WorkingDirectory`)
//! - Symlink refusal on install, status (`tampered`), and uninstall (exit 2)
//! - Exact byte comparison for tamper detection (`current` / `missing` / `tampered`)
//! - Persisted schedule and reflect options across reinstalls

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::json_pretty;

use super::schedules::{launchd_calendar_fields, launchd_interval_seconds};
use super::{
    CareEntrySpec, CareInstallArgs, CareStatusArgs, CareUninstallArgs, REPEATED_FAILURE_THRESHOLD,
    default_care_runbook, default_path_prefix, entry_argv, latest_receipt_for_entry, target_slug,
    trusted_cwd, validate_no_control_chars,
};

pub fn launchd_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "HOME is not set".to_string())?;
    Ok(PathBuf::from(home).join("Library").join("LaunchAgents"))
}

pub fn plist_label(identity: &str, entry_id: &str) -> String {
    format!("dev.brigade.care.{identity}.{entry_id}")
}

pub fn plist_filename(identity: &str, entry_id: &str) -> String {
    format!("{}.plist", plist_label(identity, entry_id))
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Render a canonical Apple XML plist 1.0 document with sorted keys matching
/// Python `plistlib.dumps(payload, sort_keys=True)`.
pub fn render_plist(
    label: &str,
    argv: &[String],
    working_dir: &Path,
    env_path: &str,
    schedule: &str,
) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    out.push_str("<plist version=\"1.0\">\n");
    out.push_str("<dict>\n");

    // Keys sorted lexicographically:
    // EnvironmentVariables, Label, ProgramArguments, StartCalendarInterval|StartInterval, WorkingDirectory
    out.push_str("\t<key>EnvironmentVariables</key>\n");
    out.push_str("\t<dict>\n");
    out.push_str("\t\t<key>PATH</key>\n");
    out.push_str(&format!("\t\t<string>{}</string>\n", xml_escape(env_path)));
    out.push_str("\t</dict>\n");

    out.push_str("\t<key>Label</key>\n");
    out.push_str(&format!("\t<string>{}</string>\n", xml_escape(label)));

    out.push_str("\t<key>ProgramArguments</key>\n");
    out.push_str("\t<array>\n");
    for arg in argv {
        out.push_str(&format!("\t\t<string>{}</string>\n", xml_escape(arg)));
    }
    out.push_str("\t</array>\n");

    if let Some(interval) = launchd_interval_seconds(schedule) {
        out.push_str("\t<key>StartInterval</key>\n");
        out.push_str(&format!("\t<integer>{interval}</integer>\n"));
    } else {
        let (minute, hour, weekday) = launchd_calendar_fields(schedule)?;
        out.push_str("\t<key>StartCalendarInterval</key>\n");
        out.push_str("\t<dict>\n");
        out.push_str("\t\t<key>Hour</key>\n");
        out.push_str(&format!("\t\t<integer>{hour}</integer>\n"));
        out.push_str("\t\t<key>Minute</key>\n");
        out.push_str(&format!("\t\t<integer>{minute}</integer>\n"));
        if let Some(w) = weekday {
            out.push_str("\t\t<key>Weekday</key>\n");
            out.push_str(&format!("\t\t<integer>{w}</integer>\n"));
        }
        out.push_str("\t</dict>\n");
    }

    out.push_str("\t<key>WorkingDirectory</key>\n");
    out.push_str(&format!(
        "\t<string>{}</string>\n",
        xml_escape(&working_dir.display().to_string())
    ));

    out.push_str("</dict>\n");
    out.push_str("</plist>\n");
    Ok(out.into_bytes())
}

fn extract_tag_value<'a>(text: &'a str, key: &str, value_tag: &str) -> Option<&'a str> {
    let key_marker = format!("<key>{key}</key>");
    let pos = text.find(&key_marker)?;
    let after_key = &text[pos + key_marker.len()..];
    let open = format!("<{value_tag}>");
    let close = format!("</{value_tag}>");
    let start = after_key.find(&open)? + open.len();
    let rest = &after_key[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].trim())
}

pub fn persisted_launchd_schedule(path: &Path) -> Option<String> {
    if std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
        || !path.is_file()
    {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    if let Some(val) = extract_tag_value(&raw, "StartInterval", "integer") {
        if let Ok(secs) = val.parse::<u64>() {
            if secs > 0 && secs % 60 == 0 {
                return Some(format!("*/{} * * * *", secs / 60));
            }
        }
    }
    let cal_marker = "<key>StartCalendarInterval</key>";
    let cal_pos = raw.find(cal_marker)?;
    let after_cal = &raw[cal_pos + cal_marker.len()..];
    let dict_start = after_cal.find("<dict>")?;
    let dict_rest = &after_cal[dict_start + "<dict>".len()..];
    let dict_end = dict_rest.find("</dict>")?;
    let dict_body = &dict_rest[..dict_end];
    let minute: u32 = extract_tag_value(dict_body, "Minute", "integer")?
        .parse()
        .ok()?;
    let hour: u32 = extract_tag_value(dict_body, "Hour", "integer")?
        .parse()
        .ok()?;
    let weekday = extract_tag_value(dict_body, "Weekday", "integer")
        .and_then(|s| s.parse::<u32>().ok())
        .map(|w| w.to_string())
        .unwrap_or_else(|| "*".to_string());
    Some(format!("{minute} {hour} * * {weekday}"))
}

pub fn persisted_launchd_reflect_opts(path: &Path) -> (bool, Option<String>) {
    if std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
        || !path.is_file()
    {
        return (false, None);
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        return (false, None);
    };
    let Some(pos) = raw.find("<key>ProgramArguments</key>") else {
        return (false, None);
    };
    let after = &raw[pos..];
    let Some(arr_start) = after.find("<array>") else {
        return (false, None);
    };
    let arr_rest = &after[arr_start + "<array>".len()..];
    let Some(arr_end) = arr_rest.find("</array>") else {
        return (false, None);
    };
    let body = &arr_rest[..arr_end];
    let mut args = Vec::new();
    let mut cursor = body;
    while let Some(s) = cursor.find("<string>") {
        let rest = &cursor[s + "<string>".len()..];
        let Some(e) = rest.find("</string>") else {
            break;
        };
        args.push(xml_unescape(&rest[..e]));
        cursor = &rest[e + "</string>".len()..];
    }
    let auto_apply = args.iter().any(|a| a == "--auto-apply");
    let mut scope = None;
    for pair in args.windows(2) {
        if pair[0] == "--scope" {
            scope = Some(pair[1].clone());
            break;
        }
    }
    (auto_apply, scope)
}

pub fn cmd_install(
    args: &CareInstallArgs,
    target: &Path,
    entries: &[&CareEntrySpec],
    schedules: &BTreeMap<String, String>,
) -> CommandOutcome {
    let dir = match launchd_dir() {
        Ok(d) => d,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    if let Err(err) = validate_no_control_chars("HOME", &dir.display().to_string()) {
        return CommandOutcome::err(2, format!("error: {err}"));
    }
    let identity = target_slug(target);
    let working_dir = trusted_cwd();
    let env_path = default_path_prefix();

    let mut rendered: Vec<(&CareEntrySpec, PathBuf, Vec<u8>)> = Vec::new();
    for entry in entries {
        if let Some(rel) = entry.runbook_rel {
            let mut cur = target.to_path_buf();
            for comp in Path::new(rel).components() {
                cur.push(comp);
                if std::fs::symlink_metadata(&cur)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    return CommandOutcome::err(
                        2,
                        format!(
                            "error: refusing to write care runbook through symlink: {}",
                            cur.display()
                        ),
                    );
                }
            }
        }
        let label = plist_label(&identity, entry.entry_id);
        let path = dir.join(plist_filename(&identity, entry.entry_id));
        if std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return CommandOutcome::err(
                2,
                format!(
                    "error: refusing to follow symlink registration: {}",
                    path.display()
                ),
            );
        }
        let explicit_sched = schedules.get(entry.entry_id).map(String::as_str);
        let preserved_sched = if explicit_sched.is_none() {
            persisted_launchd_schedule(&path)
        } else {
            None
        };
        let eff_schedule = explicit_sched
            .or(preserved_sched.as_deref())
            .unwrap_or(entry.schedule);
        let (prev_auto, prev_scope) = if entry.entry_id == "memory-reflect" {
            persisted_launchd_reflect_opts(&path)
        } else {
            (false, None)
        };
        let eff_auto = args.reflect_auto_apply || prev_auto;
        let eff_scope = args.scope.as_deref().or(prev_scope.as_deref());
        let argv = entry_argv(target, entry, eff_auto, eff_scope);
        let bytes = match render_plist(&label, &argv, &working_dir, &env_path, eff_schedule) {
            Ok(b) => b,
            Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
        };
        rendered.push((*entry, path, bytes));
    }

    if !args.dry_run {
        if let Err(err) = std::fs::create_dir_all(&dir) {
            return CommandOutcome::err(
                2,
                format!("error: failed to create {}: {err}", dir.display()),
            );
        }
        for (entry, path, bytes) in &rendered {
            if let Some(rel) = entry.runbook_rel {
                let rb_path = target.join(rel);
                if std::fs::symlink_metadata(&rb_path).is_err() {
                    if let Some(parent) = rb_path.parent() {
                        if let Err(err) = std::fs::create_dir_all(parent) {
                            return CommandOutcome::err(
                                2,
                                format!("error: failed to create {}: {err}", parent.display()),
                            );
                        }
                    }
                    let rb_json = format!("{}\n", json_pretty(&default_care_runbook(entry)));
                    if let Err(err) = std::fs::write(&rb_path, rb_json) {
                        return CommandOutcome::err(
                            2,
                            format!("error: failed to write {}: {err}", rb_path.display()),
                        );
                    }
                }
            }
            if std::fs::symlink_metadata(path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return CommandOutcome::err(
                    2,
                    format!(
                        "error: refusing to follow symlink registration: {}",
                        path.display()
                    ),
                );
            }
            if let Err(err) = std::fs::write(path, bytes) {
                return CommandOutcome::err(
                    2,
                    format!("error: failed to write {}: {err}", path.display()),
                );
            }
        }
    }

    let registrations: Vec<String> = rendered
        .iter()
        .map(|(_, p, _)| p.display().to_string())
        .collect();
    let entry_rows: Vec<JsonValue> = rendered
        .iter()
        .map(|(entry, path, _)| {
            let (latest_receipt, consecutive_failures) = latest_receipt_for_entry(target, entry);
            json!({
                "entry_id": entry.entry_id,
                "plist_path": path.display().to_string(),
                "latest_receipt": latest_receipt,
                "consecutive_failures": consecutive_failures,
            })
        })
        .collect();

    let status_str = if args.dry_run { "dry-run" } else { "installed" };
    let payload = json!({
        "target": target.display().to_string(),
        "backend": "launchd",
        "status": status_str,
        "dry_run": args.dry_run,
        "registrations": registrations,
        "entries": entry_rows,
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![format!(
        "care install (launchd): {status_str} ({} entry/entries)",
        rendered.len()
    )];
    for (entry, path, _) in &rendered {
        lines.push(format!("- {}: {}", entry.entry_id, path.display()));
    }
    CommandOutcome::ok(lines.join("\n"))
}

pub fn cmd_status(
    args: &CareStatusArgs,
    target: &Path,
    entries: &[&CareEntrySpec],
) -> CommandOutcome {
    let dir = match launchd_dir() {
        Ok(d) => d,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let identity = target_slug(target);
    let working_dir = trusted_cwd();
    let env_path = default_path_prefix();

    let mut states: Vec<JsonValue> = Vec::new();
    let mut entry_payloads: Vec<JsonValue> = Vec::new();
    let mut repeated_failures: Vec<JsonValue> = Vec::new();
    let mut any_tampered = false;
    let mut any_missing = false;

    for entry in entries {
        let label = plist_label(&identity, entry.entry_id);
        let name = plist_filename(&identity, entry.entry_id);
        let path = dir.join(&name);

        let is_symlink = std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        let reg_status = if is_symlink {
            any_tampered = true;
            "tampered"
        } else if !path.is_file() {
            any_missing = true;
            "missing"
        } else {
            let eff_schedule =
                persisted_launchd_schedule(&path).unwrap_or_else(|| entry.schedule.to_string());
            let (eff_auto, eff_scope) = if entry.entry_id == "memory-reflect" {
                persisted_launchd_reflect_opts(&path)
            } else {
                (false, None)
            };
            let argv = entry_argv(target, entry, eff_auto, eff_scope.as_deref());
            match (
                render_plist(&label, &argv, &working_dir, &env_path, &eff_schedule),
                std::fs::read(&path),
            ) {
                (Ok(desired), Ok(actual)) if actual == desired => "current",
                _ => {
                    any_tampered = true;
                    "tampered"
                }
            }
        };

        states.push(json!({
            "name": name,
            "status": reg_status,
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
            "status": reg_status,
            "plist_path": path.display().to_string(),
            "latest_receipt": latest_receipt,
            "consecutive_failures": consecutive_failures,
        }));
    }

    let overall = if any_tampered {
        "tampered"
    } else if any_missing || states.is_empty() {
        "missing"
    } else {
        "current"
    };
    let exit_code = if overall == "tampered" { 1 } else { 0 };
    let payload = json!({
        "target": target.display().to_string(),
        "backend": "launchd",
        "status": overall,
        "registrations": states,
        "entries": entry_payloads,
        "repeated_failures": repeated_failures,
    });
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let mut lines = vec![format!("care status (launchd): {overall}")];
    for row in &entry_payloads {
        let id = row
            .get("entry_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let st = row.get("status").and_then(JsonValue::as_str).unwrap_or("");
        lines.push(format!("- {id}: {st}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

pub fn cmd_uninstall(
    args: &CareUninstallArgs,
    target: &Path,
    entries: &[&CareEntrySpec],
) -> CommandOutcome {
    let dir = match launchd_dir() {
        Ok(d) => d,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let identity = target_slug(target);
    let working_dir = trusted_cwd();
    let env_path = default_path_prefix();

    let mut removed: Vec<String> = Vec::new();
    let mut refused: Vec<String> = Vec::new();

    for entry in entries {
        let label = plist_label(&identity, entry.entry_id);
        let name = plist_filename(&identity, entry.entry_id);
        let path = dir.join(&name);

        if std::fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return CommandOutcome::err(
                2,
                format!(
                    "error: refusing to remove symlink registration: {}",
                    path.display()
                ),
            );
        }
        if !path.is_file() {
            continue;
        }
        let eff_schedule =
            persisted_launchd_schedule(&path).unwrap_or_else(|| entry.schedule.to_string());
        let (eff_auto, eff_scope) = if entry.entry_id == "memory-reflect" {
            persisted_launchd_reflect_opts(&path)
        } else {
            (false, None)
        };
        let argv = entry_argv(target, entry, eff_auto, eff_scope.as_deref());
        let expected_ok = match (
            render_plist(&label, &argv, &working_dir, &env_path, &eff_schedule),
            std::fs::read(&path),
        ) {
            (Ok(expected), Ok(actual)) => actual == expected,
            _ => false,
        };
        if !expected_ok {
            refused.push(name);
            continue;
        }
        removed.push(name);
        if !args.dry_run {
            if let Err(err) = std::fs::remove_file(&path) {
                return CommandOutcome::err(
                    2,
                    format!("error: failed to remove {}: {err}", path.display()),
                );
            }
        }
    }

    let payload = json!({
        "target": target.display().to_string(),
        "backend": "launchd",
        "dry_run": args.dry_run,
        "removed": removed,
        "refused": refused,
    });
    let exit_code = if refused.is_empty() { 0 } else { 1 };
    let stderr = if refused.is_empty() {
        None
    } else {
        Some(
            "error: one or more launchd registrations were modified; refusing to remove"
                .to_string(),
        )
    };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr,
        };
    }
    let mut lines = vec![format!(
        "care uninstall (launchd): {} ({} file(s))",
        if args.dry_run {
            "dry-run"
        } else if removed.is_empty() && refused.is_empty() {
            "missing"
        } else if !refused.is_empty() {
            "refused"
        } else {
            "removed"
        },
        removed.len()
    )];
    if removed.is_empty() && refused.is_empty() {
        lines.push(format!(
            "no scheduler registration found for target: {}",
            target.display()
        ));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr,
    }
}
