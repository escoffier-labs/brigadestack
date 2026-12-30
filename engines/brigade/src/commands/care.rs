//! `brigade care ...` — install, audit, and remove operator-owned scheduled care entries.

mod launchd;
mod schedules;
mod schtasks;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use brigade_verify_engine::sha256_hex;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::search::resolve_target_dir;
use crate::commands::{json_pretty, not_ported_subcommand};

const MANAGED_BEGIN_PREFIX: &str = "# BEGIN BRIGADE CARE v:1 profile:systemd hash:";
const MANAGED_END_MARKER: &str = "# END BRIGADE CARE";
const REPEATED_FAILURE_THRESHOLD: usize = 2;

#[derive(Debug, Clone, Copy)]
struct CareEntrySpec {
    entry_id: &'static str,
    schedule: &'static str,
    on_calendar: &'static str,
    description: &'static str,
    runbook_rel: Option<&'static str>,
    runbook_id: Option<&'static str>,
    default_set: bool,
    requires_existing_runbook: bool,
}

const CATALOG: &[CareEntrySpec] = &[
    CareEntrySpec {
        entry_id: "daily-care",
        schedule: "15 6 * * *",
        on_calendar: "*-*-* 06:15:00",
        description: "Brigade daily memory care pass",
        runbook_rel: Some(".brigade/memory-care/runbooks/daily-care-pass.json"),
        runbook_id: Some("daily-care-pass"),
        default_set: true,
        requires_existing_runbook: false,
    },
    CareEntrySpec {
        entry_id: "ingest-sweep",
        schedule: "*/30 * * * *",
        on_calendar: "*:0/30",
        description: "Brigade handoff ingest sweep",
        runbook_rel: Some(".brigade/memory-care/runbooks/ingest-sweep.json"),
        runbook_id: Some("ingest-sweep"),
        default_set: true,
        requires_existing_runbook: false,
    },
    CareEntrySpec {
        entry_id: "weekly-outcome-ratchet",
        schedule: "0 7 * * 1",
        on_calendar: "Mon *-*-* 07:00:00",
        description: "Brigade weekly outcome ratchet",
        runbook_rel: Some(".brigade/memory-care/runbooks/weekly-outcome-ratchet.json"),
        runbook_id: Some("weekly-outcome-ratchet"),
        default_set: true,
        requires_existing_runbook: false,
    },
    CareEntrySpec {
        entry_id: "daily-observability",
        schedule: "0 8 * * *",
        on_calendar: "*-*-* 08:00:00",
        description: "Brigade daily observability pass",
        runbook_rel: Some(".brigade/memory-care/runbooks/daily-observability.json"),
        runbook_id: Some("daily-observability"),
        default_set: true,
        requires_existing_runbook: false,
    },
    CareEntrySpec {
        entry_id: "nightly-ops",
        schedule: "0 4 * * *",
        on_calendar: "*-*-* 04:00:00",
        description: "Brigade nightly maintenance runbook",
        runbook_rel: Some(".brigade/runbooks/nightly-maintenance.json"),
        runbook_id: Some("nightly-maintenance"),
        default_set: true,
        requires_existing_runbook: false,
    },
    CareEntrySpec {
        entry_id: "memory-reflect",
        schedule: "0 10 * * *",
        on_calendar: "*-*-* 10:00:00",
        description: "Brigade policy-gated memory reflection",
        runbook_rel: None,
        runbook_id: None,
        default_set: true,
        requires_existing_runbook: false,
    },
    CareEntrySpec {
        entry_id: "handoff-ingest",
        schedule: "*/30 * * * *",
        on_calendar: "*:0/30",
        description: "Brigade handoff ingest",
        runbook_rel: Some(".brigade/memory-care/runbooks/ingest-sweep.json"),
        runbook_id: Some("ingest-sweep"),
        default_set: false,
        requires_existing_runbook: false,
    },
    CareEntrySpec {
        entry_id: "care-scan",
        schedule: "15 6 * * *",
        on_calendar: "*-*-* 06:15:00",
        description: "Brigade memory care scan",
        runbook_rel: Some(".brigade/memory-care/runbooks/daily-care-pass.json"),
        runbook_id: Some("daily-care-pass"),
        default_set: false,
        requires_existing_runbook: false,
    },
    CareEntrySpec {
        entry_id: "memory-refresh",
        schedule: "0 7 * * *",
        on_calendar: "*-*-* 07:00:00",
        description: "Brigade reviewed memory refresh",
        runbook_rel: Some(".brigade/memory-care/runbooks/memory-refresh.json"),
        runbook_id: Some("memory-refresh"),
        default_set: false,
        requires_existing_runbook: true,
    },
    CareEntrySpec {
        entry_id: "evidence-crawl",
        schedule: "0 8 * * *",
        on_calendar: "*-*-* 08:00:00",
        description: "Brigade local evidence crawl",
        runbook_rel: Some(".brigade/memory-care/runbooks/evidence-crawl.json"),
        runbook_id: Some("evidence-crawl"),
        default_set: false,
        requires_existing_runbook: true,
    },
    CareEntrySpec {
        entry_id: "memory-closeout",
        schedule: "0 9 * * *",
        on_calendar: "*-*-* 09:00:00",
        description: "Brigade memory care closeout",
        runbook_rel: Some(".brigade/memory-care/runbooks/memory-closeout.json"),
        runbook_id: Some("memory-closeout"),
        default_set: false,
        requires_existing_runbook: false,
    },
    CareEntrySpec {
        entry_id: "lesson-review",
        schedule: "*/5 * * * *",
        on_calendar: "*:0/5",
        description: "Brigade automatic work-session lesson review",
        runbook_rel: Some(".brigade/memory-care/runbooks/lesson-review.json"),
        runbook_id: Some("lesson-review"),
        default_set: false,
        requires_existing_runbook: false,
    },
];

#[derive(Debug, Args)]
pub struct CareArgs {
    #[command(subcommand)]
    pub command: CareCommand,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum CareBackend {
    Auto,
    Systemd,
    Launchd,
    Schtasks,
}

impl CareBackend {
    fn resolve(self) -> &'static str {
        match self {
            Self::Systemd => "systemd",
            Self::Launchd => "launchd",
            Self::Schtasks => "schtasks",
            Self::Auto => {
                if cfg!(target_os = "macos") {
                    "launchd"
                } else if cfg!(windows) {
                    "schtasks"
                } else {
                    "systemd"
                }
            }
        }
    }
}

#[derive(Debug, Args)]
pub struct CareInstallArgs {
    /// Repo or workspace to schedule against.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Scheduler backend (default: systemd on Linux, launchd on macOS, schtasks on Windows).
    #[arg(long, value_enum, default_value_t = CareBackend::Auto)]
    pub backend: CareBackend,
    /// Show the plan without writing.
    #[arg(long)]
    pub dry_run: bool,
    /// Write systemd unit files without linking the timers into timers.target.wants.
    #[arg(long)]
    pub no_enable: bool,
    /// Replace a hand-edited managed block instead of reporting a conflict.
    #[arg(long)]
    pub adopt: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Install one named care entry. Repeatable. Default: the atomic scheduled-care set.
    #[arg(long = "entry", value_name = "JOB_ID")]
    pub entry_ids: Vec<String>,
    /// Override one selected entry's schedule. Repeatable.
    #[arg(long = "schedule", value_name = "JOB_ID=VALUE")]
    pub schedule_specs: Vec<String>,
    /// Opt this workspace into gated Tier 0 automatic reflection.
    #[arg(long)]
    pub reflect_auto_apply: bool,
    /// One configured hub read scope for memory-reflect only.
    #[arg(long)]
    pub scope: Option<String>,
}

#[derive(Debug, Args)]
pub struct CareStatusArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Scheduler backend (default: systemd on Linux, launchd on macOS, schtasks on Windows).
    #[arg(long, value_enum, default_value_t = CareBackend::Auto)]
    pub backend: CareBackend,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Report one named care entry. Repeatable. Default: installed registrations for the target.
    #[arg(long = "entry", value_name = "JOB_ID")]
    pub entry_ids: Vec<String>,
}

#[derive(Debug, Args)]
pub struct CareUninstallArgs {
    /// Repo or workspace the entries reference.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Scheduler backend (default: systemd on Linux, launchd on macOS, schtasks on Windows).
    #[arg(long, value_enum, default_value_t = CareBackend::Auto)]
    pub backend: CareBackend,
    /// Show the plan without writing.
    #[arg(long)]
    pub dry_run: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Remove one named care entry. Repeatable. Default: the atomic scheduled-care set.
    #[arg(long = "entry", value_name = "JOB_ID")]
    pub entry_ids: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum CareCommand {
    /// Write managed scheduler entries for the scheduled-care recipes.
    Install(CareInstallArgs),
    /// List installed care entries and the latest receipt for each runbook recipe.
    Status(CareStatusArgs),
    /// Remove Brigade-managed care scheduler entries only.
    Uninstall(CareUninstallArgs),
    /// Unported `care` subcommand.
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

pub fn dispatch(args: &CareArgs) -> CommandOutcome {
    match &args.command {
        CareCommand::Install(a) => cmd_install(a),
        CareCommand::Status(a) => cmd_status(a),
        CareCommand::Uninstall(a) => cmd_uninstall(a),
        CareCommand::Unported(rest) => not_ported_subcommand("care", rest),
    }
}

fn select_entries(entry_ids: &[String]) -> Result<Vec<&'static CareEntrySpec>, String> {
    if entry_ids.is_empty() {
        return Ok(CATALOG.iter().filter(|e| e.default_set).collect());
    }
    let mut out = Vec::new();
    for id in entry_ids {
        let Some(spec) = CATALOG.iter().find(|e| e.entry_id == id) else {
            return Err(format!("unknown care entry: {id}"));
        };
        if !out.iter().any(|e: &&CareEntrySpec| e.entry_id == id) {
            out.push(spec);
        }
    }
    Ok(out)
}

fn systemd_user_dir() -> Result<PathBuf, String> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("systemd").join("user"));
        }
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "HOME is not set".to_string())?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("systemd")
        .join("user"))
}

fn target_slug(target: &Path) -> String {
    let digest = sha256_hex(target.display().to_string().as_bytes());
    digest.chars().take(16).collect()
}

fn unit_base(slug: &str, entry_id: &str) -> String {
    format!("brigade-care-{slug}-{entry_id}")
}

fn contains_control_chars(value: &str) -> bool {
    value.chars().any(|ch| ch.is_control())
}

fn validate_no_control_chars(label: &str, value: &str) -> Result<(), String> {
    if contains_control_chars(value) {
        return Err(format!("{label} contains control characters or newlines"));
    }
    Ok(())
}

fn systemd_quote_value(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    if !value.is_empty()
        && value
            .chars()
            .all(|ch| !matches!(ch, ' ' | '\t' | '\n' | '\r' | '"' | '\\' | '%'))
    {
        value.to_string()
    } else {
        format!("\"{escaped}\"")
    }
}

fn systemd_exec_arg(value: &str) -> String {
    let escaped_dollar = value.replace('$', "$$");
    systemd_quote_value(&escaped_dollar)
}

fn systemd_environment_path(path_value: &str) -> String {
    let inner = path_value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    if path_value
        .chars()
        .any(|ch| matches!(ch, ' ' | '\t' | '\n' | '\r' | '"' | '\\' | '%'))
    {
        format!("Environment=\"PATH={inner}\"")
    } else {
        format!("Environment=PATH={path_value}")
    }
}

fn trusted_cwd() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

fn default_path_prefix() -> String {
    let root = trusted_cwd();
    let local_bin = root.join(".local").join("bin");
    format!("{}:/usr/local/bin:/usr/bin:/bin", local_bin.display())
}

fn render_managed_block(body: &str) -> String {
    let digest = sha256_hex(body.as_bytes());
    format!("{MANAGED_BEGIN_PREFIX}{digest}\n{body}\n{MANAGED_END_MARKER}\n")
}

#[derive(Debug, PartialEq, Eq)]
enum ManagedUnitState {
    Clean(String),
    Tampered,
    Unmanaged,
}

fn inspect_managed_unit(path: &Path) -> ManagedUnitState {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return ManagedUnitState::Unmanaged;
    };
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = normalized.trim_end_matches('\n');
    let Some((first_line, rest)) = trimmed.split_once('\n') else {
        return ManagedUnitState::Unmanaged;
    };
    let Some(recorded) = first_line.strip_prefix(MANAGED_BEGIN_PREFIX) else {
        return ManagedUnitState::Unmanaged;
    };
    let recorded = recorded.trim();
    if recorded.len() != 64 || !recorded.bytes().all(|b| b.is_ascii_hexdigit()) {
        return ManagedUnitState::Tampered;
    }
    let Some((body, last_line)) = rest.rsplit_once('\n') else {
        return ManagedUnitState::Tampered;
    };
    if last_line.trim() != MANAGED_END_MARKER {
        return ManagedUnitState::Tampered;
    }
    let actual = sha256_hex(body.as_bytes());
    if actual.eq_ignore_ascii_case(recorded) {
        ManagedUnitState::Clean(body.to_string())
    } else {
        ManagedUnitState::Tampered
    }
}

fn is_managed_unit(path: &Path) -> bool {
    matches!(inspect_managed_unit(path), ManagedUnitState::Clean(_))
}

fn entry_argv(
    target: &Path,
    entry: &CareEntrySpec,
    reflect_auto_apply: bool,
    scope: Option<&str>,
) -> Vec<String> {
    let target_str = target.display().to_string();
    if let Some(rel) = entry.runbook_rel {
        vec![
            "brigade".to_string(),
            "runbook".to_string(),
            "run".to_string(),
            "--approved".to_string(),
            target.join(rel).display().to_string(),
            "--target".to_string(),
            target_str,
        ]
    } else {
        let mut args = vec![
            "brigade".to_string(),
            "memory".to_string(),
            "reflect".to_string(),
            "--target".to_string(),
            target_str,
        ];
        if reflect_auto_apply {
            args.push("--auto-apply".to_string());
        }
        if let Some(s) = scope {
            args.push("--scope".to_string());
            args.push(s.to_string());
        }
        args
    }
}

fn render_service_unit(
    target: &Path,
    entry: &CareEntrySpec,
    reflect_auto_apply: bool,
    scope: Option<&str>,
) -> String {
    let argv = entry_argv(target, entry, reflect_auto_apply, scope);
    let exec_start = format!(
        "ExecStart={}",
        argv.iter()
            .map(|a| systemd_exec_arg(a))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let cwd = trusted_cwd();
    let body = [
        "[Unit]".to_string(),
        format!("Description={}", entry.description),
        String::new(),
        "[Service]".to_string(),
        "Type=oneshot".to_string(),
        format!(
            "WorkingDirectory={}",
            systemd_quote_value(&cwd.display().to_string())
        ),
        systemd_environment_path(&default_path_prefix()),
        exec_start,
    ]
    .join("\n");
    render_managed_block(&body)
}

fn render_timer_unit(entry: &CareEntrySpec, on_calendar: &str) -> String {
    let mut lines = vec![
        "[Unit]".to_string(),
        format!("Description={} timer", entry.description),
        String::new(),
        "[Timer]".to_string(),
    ];
    for cal in on_calendar.lines() {
        let trimmed = cal.trim();
        if !trimmed.is_empty() {
            lines.push(format!("OnCalendar={trimmed}"));
        }
    }
    lines.push("Persistent=true".to_string());
    lines.push(String::new());
    lines.push("[Install]".to_string());
    lines.push("WantedBy=timers.target".to_string());
    render_managed_block(&lines.join("\n"))
}

fn systemd_unescape_arg(token: &str) -> String {
    let inner = if token.starts_with('"') && token.ends_with('"') && token.len() >= 2 {
        let mut out = String::with_capacity(token.len());
        let mut chars = token[1..token.len() - 1].chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        token.to_string()
    };
    inner.replace("%%", "%").replace("$$", "$")
}

fn split_systemd_exec_args(exec_line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for c in exec_line.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' && in_quotes {
            cur.push(c);
            escaped = true;
            continue;
        }
        if c == '"' {
            in_quotes = !in_quotes;
            cur.push(c);
            continue;
        }
        if c.is_whitespace() && !in_quotes {
            if !cur.is_empty() {
                args.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

fn existing_reflect_opts(path: &Path) -> (bool, Option<String>) {
    let ManagedUnitState::Clean(body) = inspect_managed_unit(path) else {
        return (false, None);
    };
    let Some(exec_line) = body.lines().find_map(|l| l.strip_prefix("ExecStart=")) else {
        return (false, None);
    };
    let tokens = split_systemd_exec_args(exec_line);
    let auto_apply = tokens.iter().any(|tok| tok == "--auto-apply");
    let mut scope = None;
    for pair in tokens.windows(2) {
        if pair[0] == "--scope" {
            scope = Some(systemd_unescape_arg(&pair[1]));
            break;
        }
    }
    (auto_apply, scope)
}

fn existing_on_calendar(path: &Path) -> Option<String> {
    let ManagedUnitState::Clean(body) = inspect_managed_unit(path) else {
        return None;
    };
    let vals: Vec<&str> = body
        .lines()
        .filter_map(|line| line.strip_prefix("OnCalendar="))
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .collect();
    if vals.is_empty() {
        None
    } else {
        Some(vals.join("\n"))
    }
}

fn required_runbook_error(target: &Path, entries: &[&CareEntrySpec]) -> Option<String> {
    for entry in entries {
        if !entry.requires_existing_runbook {
            continue;
        }
        let Some(rel) = entry.runbook_rel else {
            continue;
        };
        let path = target.join(rel);
        if !path.is_file() {
            return Some(format!(
                "care entry {} is not installable: missing operator-approved runbook {rel}",
                entry.entry_id
            ));
        }
        let raw = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                return Some(format!(
                    "care entry {} is not installable: invalid runbook {rel}: {err}",
                    entry.entry_id
                ));
            }
        };
        let payload: JsonValue = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                return Some(format!(
                    "care entry {} is not installable: invalid runbook {rel}: {err}",
                    entry.entry_id
                ));
            }
        };
        if !payload.is_object() {
            return Some(format!(
                "care entry {} is not installable: runbook {rel} is not a JSON object",
                entry.entry_id
            ));
        }
        let found_id = payload.get("id").and_then(JsonValue::as_str).unwrap_or("");
        if let Some(expected_id) = entry.runbook_id {
            if found_id != expected_id {
                return Some(format!(
                    "care entry {} is not installable: runbook id '{found_id}' does not match '{expected_id}'",
                    entry.entry_id
                ));
            }
        }
    }
    None
}

fn run_systemctl_user(args: &[&str]) -> bool {
    #[cfg(unix)]
    {
        std::process::Command::new("systemctl")
            .arg("--user")
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        false
    }
}

fn default_care_runbook(entry: &CareEntrySpec) -> JsonValue {
    let step_cmd = match entry.entry_id {
        "daily-care" | "care-scan" => "brigade memory care scan --target .",
        "ingest-sweep" | "handoff-ingest" => "brigade ingest --target .",
        "weekly-outcome-ratchet" => "brigade outcome ratchet --target .",
        "daily-observability" => "brigade handoff doctor --target .",
        "nightly-ops" => "brigade doctor --target .",
        "memory-refresh" => "brigade memory status --target .",
        "evidence-crawl" => "brigade evidence status --target .",
        "memory-closeout" => "brigade memory care closeout --target .",
        "lesson-review" => "brigade work session recap --target .",
        _ => "brigade status --target .",
    };
    json!({
        "id": entry.runbook_id.unwrap_or(entry.entry_id),
        "description": entry.description,
        "allowed_commands": ["brigade"],
        "steps": [
            {"id": entry.entry_id, "run": step_cmd}
        ],
    })
}

fn latest_receipt_for_entry(target: &Path, entry: &CareEntrySpec) -> (Option<JsonValue>, usize) {
    let Some(rb_id) = entry.runbook_id else {
        return (None, 0);
    };
    let root = target.join(".brigade").join("runbooks").join("runs");
    let Ok(read_dir) = std::fs::read_dir(&root) else {
        return (None, 0);
    };
    let mut receipts: Vec<JsonValue> = Vec::new();
    for item in read_dir.flatten() {
        let path = item.path().join("receipt.json");
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<JsonValue>(&raw) else {
            continue;
        };
        if val.get("runbook_id").and_then(JsonValue::as_str) == Some(rb_id) {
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
    let mut consecutive_failures = 0usize;
    for r in &receipts {
        if r.get("status").and_then(JsonValue::as_str) == Some("completed") {
            break;
        }
        consecutive_failures += 1;
    }
    let latest = receipts.into_iter().next().map(|r| {
        json!({
            "run_id": r.get("run_id").cloned().unwrap_or(JsonValue::Null),
            "status": r.get("status").cloned().unwrap_or(JsonValue::Null),
            "started_at": r.get("started_at").cloned().unwrap_or(JsonValue::Null),
            "completed_at": r.get("completed_at").cloned().unwrap_or(JsonValue::Null),
        })
    });
    (latest, consecutive_failures)
}

fn cmd_install(args: &CareInstallArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    if let Err(err) = validate_no_control_chars("--target", &target.display().to_string()) {
        return CommandOutcome::err(2, format!("error: {err}"));
    }
    if let Some(scope) = args.scope.as_deref() {
        if let Err(err) = validate_no_control_chars("--scope", scope) {
            return CommandOutcome::err(2, format!("error: {err}"));
        }
    }
    let backend = args.backend.resolve();
    let entries = match select_entries(&args.entry_ids) {
        Ok(e) => e,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let selected_ids: Vec<&str> = entries.iter().map(|e| e.entry_id).collect();
    let known_ids: Vec<&str> = CATALOG.iter().map(|e| e.entry_id).collect();
    let schedules = match schedules::parse_schedule_specs(
        &args.schedule_specs,
        &selected_ids,
        &known_ids,
        backend,
    ) {
        Ok(m) => m,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    for (id, sched) in &schedules {
        if let Err(err) = validate_no_control_chars(&format!("--schedule {id}"), sched) {
            return CommandOutcome::err(2, format!("error: {err}"));
        }
    }
    if let Some(err) = required_runbook_error(&target, &entries) {
        return CommandOutcome::err(2, format!("error: {err}"));
    }
    if backend == "launchd" {
        return launchd::cmd_install(args, &target, &entries, &schedules);
    }
    if backend == "schtasks" {
        return schtasks::cmd_install(args, &target, &entries, &schedules);
    }
    let unit_dir = match systemd_user_dir() {
        Ok(d) => d,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    if let Err(err) =
        validate_no_control_chars("HOME/XDG_CONFIG_HOME", &unit_dir.display().to_string())
    {
        return CommandOutcome::err(2, format!("error: {err}"));
    }
    let wants_dir = unit_dir.join("timers.target.wants");
    let slug = target_slug(&target);

    let mut actions = Vec::new();
    let mut conflicts = Vec::new();

    for entry in &entries {
        let base = unit_base(&slug, entry.entry_id);
        let svc_path = unit_dir.join(format!("{base}.service"));
        let tmr_path = unit_dir.join(format!("{base}.timer"));
        let want_link = wants_dir.join(format!("{base}.timer"));
        for unit_path in [&svc_path, &tmr_path] {
            if std::fs::symlink_metadata(unit_path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return CommandOutcome::err(
                    2,
                    format!(
                        "error: refusing to follow symlink unit: {}",
                        unit_path.display()
                    ),
                );
            }
        }
        let explicit_schedule = schedules.get(entry.entry_id).map(String::as_str);
        let preserved_schedule = if explicit_schedule.is_none() {
            existing_on_calendar(&tmr_path)
        } else {
            None
        };
        let on_cal = explicit_schedule
            .or(preserved_schedule.as_deref())
            .unwrap_or(entry.on_calendar);
        let (prev_auto_apply, prev_scope) = if entry.entry_id == "memory-reflect" {
            existing_reflect_opts(&svc_path)
        } else {
            (false, None)
        };
        let eff_auto_apply = args.reflect_auto_apply || prev_auto_apply;
        let eff_scope = args.scope.as_deref().or(prev_scope.as_deref());
        let svc_body = render_service_unit(&target, entry, eff_auto_apply, eff_scope);
        let tmr_body = render_timer_unit(entry, on_cal);

        for path in [&svc_path, &tmr_path] {
            if path.exists() && !args.adopt && !is_managed_unit(path) {
                conflicts.push(path.display().to_string());
            }
        }
        if let Some(rel) = entry.runbook_rel {
            let mut cur = target.clone();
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
        actions.push((*entry, svc_path, svc_body, tmr_path, tmr_body, want_link));
    }

    if !conflicts.is_empty() {
        let payload = json!({
            "target": target.display().to_string(),
            "backend": backend,
            "status": "conflict",
            "conflicts": conflicts,
        });
        if args.json {
            return CommandOutcome {
                exit_code: 1,
                stdout: Some(json_pretty(&payload)),
                stderr: None,
            };
        }
        return CommandOutcome::err(
            1,
            format!(
                "error: unit file conflict; inspect or remove conflicting files before installing: {}",
                conflicts.join(", ")
            ),
        );
    }

    let mut written_rows = Vec::new();
    if !args.dry_run {
        if let Err(err) = std::fs::create_dir_all(&unit_dir) {
            return CommandOutcome::err(
                2,
                format!("error: failed to create {}: {err}", unit_dir.display()),
            );
        }
        if !args.no_enable {
            if let Err(err) = std::fs::create_dir_all(&wants_dir) {
                return CommandOutcome::err(
                    2,
                    format!("error: failed to create {}: {err}", wants_dir.display()),
                );
            }
        }
    }

    let mut enabled_timers: Vec<(usize, String)> = Vec::new();
    for (entry, svc_path, svc_body, tmr_path, tmr_body, want_link) in &actions {
        if !args.dry_run {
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
            if let Err(err) = std::fs::write(svc_path, svc_body) {
                return CommandOutcome::err(
                    2,
                    format!("error: failed to write {}: {err}", svc_path.display()),
                );
            }
            if let Err(err) = std::fs::write(tmr_path, tmr_body) {
                return CommandOutcome::err(
                    2,
                    format!("error: failed to write {}: {err}", tmr_path.display()),
                );
            }
            if !args.no_enable {
                #[cfg(unix)]
                {
                    let _ = std::fs::remove_file(want_link);
                    let _ = std::os::unix::fs::symlink(tmr_path, want_link);
                }
                if let Some(name) = tmr_path.file_name().and_then(|n| n.to_str()) {
                    enabled_timers.push((written_rows.len(), name.to_string()));
                }
            }
        }
        written_rows.push(json!({
            "entry_id": entry.entry_id,
            "service_path": svc_path.display().to_string(),
            "timer_path": tmr_path.display().to_string(),
            "enabled": args.dry_run && !args.no_enable,
        }));
    }
    let mut systemctl_errors: Vec<String> = Vec::new();
    if !args.dry_run && !args.no_enable {
        if !run_systemctl_user(&["daemon-reload"]) {
            systemctl_errors.push("systemctl --user daemon-reload failed".to_string());
        }
        for (idx, timer_name) in &enabled_timers {
            let ok = run_systemctl_user(&["enable", "--now", timer_name]);
            if let Some(row) = written_rows.get_mut(*idx) {
                row["enabled"] = json!(ok);
            }
            if !ok {
                systemctl_errors.push(format!("systemctl --user enable --now {timer_name} failed"));
            }
        }
    }

    let status_str = if args.dry_run { "dry-run" } else { "installed" };
    let payload = json!({
        "target": target.display().to_string(),
        "backend": backend,
        "status": status_str,
        "dry_run": args.dry_run,
        "entries": written_rows,
        "systemctl_errors": systemctl_errors,
    });
    let exit_code = if systemctl_errors.is_empty() { 0 } else { 1 };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let mut lines = vec![format!(
        "care install ({backend}): {status_str} ({} entry/entries)",
        written_rows.len()
    )];
    for row in &written_rows {
        let id = row
            .get("entry_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let tmr = row
            .get("timer_path")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        lines.push(format!("- {id}: {tmr}"));
    }
    for err in &systemctl_errors {
        lines.push(format!("warning: {err}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn cmd_status(args: &CareStatusArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let backend = args.backend.resolve();
    let entries = match select_entries(&args.entry_ids) {
        Ok(e) => e,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    if backend == "launchd" {
        return launchd::cmd_status(args, &target, &entries);
    }
    if backend == "schtasks" {
        return schtasks::cmd_status(args, &target, &entries);
    }
    let unit_dir = match systemd_user_dir() {
        Ok(d) => d,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let wants_dir = unit_dir.join("timers.target.wants");
    let slug = target_slug(&target);

    let mut installed_count = 0usize;
    let mut conflict_count = 0usize;
    let mut entry_payloads = Vec::new();
    let mut repeated_failures = Vec::new();

    for entry in &entries {
        let base = unit_base(&slug, entry.entry_id);
        let svc_path = unit_dir.join(format!("{base}.service"));
        let tmr_path = unit_dir.join(format!("{base}.timer"));
        let want_link = wants_dir.join(format!("{base}.timer"));

        let svc_exists = svc_path.exists();
        let tmr_exists = tmr_path.exists();
        let unit_status = if !svc_exists && !tmr_exists {
            "missing"
        } else if svc_exists
            && tmr_exists
            && is_managed_unit(&svc_path)
            && is_managed_unit(&tmr_path)
        {
            installed_count += 1;
            "current"
        } else {
            conflict_count += 1;
            "conflict"
        };
        let enabled = std::fs::symlink_metadata(&want_link).is_ok();
        let (latest_receipt, consecutive_failures) = latest_receipt_for_entry(&target, entry);
        if consecutive_failures >= REPEATED_FAILURE_THRESHOLD {
            repeated_failures.push(json!({
                "entry_id": entry.entry_id,
                "consecutive_failures": consecutive_failures,
            }));
        }
        entry_payloads.push(json!({
            "entry_id": entry.entry_id,
            "status": unit_status,
            "enabled": enabled,
            "service_path": svc_path.display().to_string(),
            "timer_path": tmr_path.display().to_string(),
            "latest_receipt": latest_receipt,
            "consecutive_failures": consecutive_failures,
        }));
    }

    let overall = if conflict_count > 0 {
        "conflict"
    } else if installed_count == 0 {
        "missing"
    } else if installed_count == entries.len() {
        "current"
    } else {
        "partial"
    };
    let exit_code = if matches!(overall, "current" | "missing") {
        0
    } else {
        1
    };

    let payload = json!({
        "target": target.display().to_string(),
        "backend": backend,
        "status": overall,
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
    let mut lines = vec![format!("care status ({backend}): {overall}")];
    for row in &entry_payloads {
        let id = row
            .get("entry_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let st = row.get("status").and_then(JsonValue::as_str).unwrap_or("");
        let en = row
            .get("enabled")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        lines.push(format!("- {id}: {st} (enabled={en})"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn cmd_uninstall(args: &CareUninstallArgs) -> CommandOutcome {
    let target = resolve_target_dir(&args.target);
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    let backend = args.backend.resolve();
    let entries = match select_entries(&args.entry_ids) {
        Ok(e) => e,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    if backend == "launchd" {
        return launchd::cmd_uninstall(args, &target, &entries);
    }
    if backend == "schtasks" {
        return schtasks::cmd_uninstall(args, &target, &entries);
    }
    let unit_dir = match systemd_user_dir() {
        Ok(d) => d,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let wants_dir = unit_dir.join("timers.target.wants");
    let slug = target_slug(&target);

    let mut removed = Vec::new();
    let mut skipped_unmanaged = Vec::new();

    for entry in &entries {
        let base = unit_base(&slug, entry.entry_id);
        let svc_path = unit_dir.join(format!("{base}.service"));
        let tmr_path = unit_dir.join(format!("{base}.timer"));
        let want_link = wants_dir.join(format!("{base}.timer"));

        let timer_name = format!("{base}.timer");
        let managed_timer = tmr_path.exists() && is_managed_unit(&tmr_path);
        if !args.dry_run && managed_timer {
            let _ = run_systemctl_user(&["disable", "--now", &timer_name]);
        }
        for path in [&svc_path, &tmr_path] {
            if path.exists() {
                if is_managed_unit(path) {
                    if !args.dry_run {
                        let _ = std::fs::remove_file(path);
                    }
                    removed.push(path.display().to_string());
                } else {
                    skipped_unmanaged.push(path.display().to_string());
                }
            }
        }
        if managed_timer && std::fs::symlink_metadata(&want_link).is_ok() {
            if !args.dry_run {
                let _ = std::fs::remove_file(&want_link);
            }
            removed.push(want_link.display().to_string());
        }
    }
    if !args.dry_run && !removed.is_empty() {
        let _ = run_systemctl_user(&["daemon-reload"]);
    }

    let status_str = if args.dry_run {
        "dry-run"
    } else if removed.is_empty() {
        "missing"
    } else {
        "removed"
    };
    let payload = json!({
        "target": target.display().to_string(),
        "backend": backend,
        "status": status_str,
        "dry_run": args.dry_run,
        "removed": removed,
        "skipped_unmanaged": skipped_unmanaged,
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    CommandOutcome::ok(format!(
        "care uninstall ({backend}): {status_str} ({} file(s))",
        removed.len()
    ))
}
