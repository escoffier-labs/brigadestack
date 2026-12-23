//! `brigade work` session lifecycle (`start`, `note`, `end`) and session read
//! (`show`, `list`, `latest`, `recap`) commands.
//!
//! Mirrors `src/brigade/work_cmd/session/lifecycle.py` and
//! `src/brigade/cli/work/registration.py` while reusing `brigade-work`'s
//! confined session readers/writers and atomic owner-only file writes.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use brigade_work::brief::{collect_sessions, read_session};
use brigade_work::clock::Timestamp;
use brigade_work::json::{Map, Value, object, py_strip, string_array};
use brigade_work::session::{
    ActivePointer, EndSessionArgs, StartSessionArgs, append_note, claude_session_fingerprint,
    end_session, inspect_active_pointer, parse_since, resolve_session_dir, start_session,
};
use clap::Args;

use crate::CommandOutcome;
use crate::commands::work::emit_work_error;
use crate::commands::work_resume::{SHORT, field, open_target, truthy};
use crate::commands::work_verify_push_gate::git_read_only_with_timeout;
use crate::commands::{expand_user, short_text};
use crate::dogfood::{self, Dogfood};
use crate::session_resume::find_session_resume;

const STATUS_FORMAT: &str = "z1";
const DEFAULT_HANDOFF_INBOX_REL_PATH: &str = ".codex/memory-handoffs";

#[derive(Debug, Args)]
pub struct WorkStartArgs {
    /// Optional work session title.
    pub title: Vec<String>,
    /// Repo or workspace to track.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Start a new session even if one is already active.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct WorkNoteArgs {
    /// Note text to append.
    #[arg(required = true)]
    pub text: Vec<String>,
    /// Repo or workspace with an active work session.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
}

#[derive(Debug, Args)]
pub struct WorkEndArgs {
    /// Repo or workspace with an active work session.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Optional closing note.
    #[arg(long)]
    pub note: Option<String>,
    /// Also write a Memory Handoff file for the ended session.
    #[arg(long)]
    pub handoff: bool,
    /// Explicit Memory Handoff inbox directory.
    #[arg(long)]
    pub handoff_inbox: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct WorkShowArgs {
    /// Work session id, unique prefix, or path.
    pub session: String,
    /// Repo or workspace containing the work session.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
}

#[derive(Debug, Args)]
pub struct WorkListArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Maximum sessions to show.
    #[arg(long, default_value_t = 10, allow_negative_numbers = true)]
    pub limit: i64,
}

#[derive(Debug, Args)]
pub struct WorkLatestArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
}

#[derive(Debug, Args)]
pub struct WorkRecapArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Maximum sessions to include.
    #[arg(long, default_value_t = 5, allow_negative_numbers = true)]
    pub limit: i64,
    /// Include sessions on or after YYYY-MM-DD (UTC).
    #[arg(long)]
    pub since: Option<String>,
}

fn git_output_read_only(target: &Path, args: &[&str]) -> Option<String> {
    let output = git_read_only_with_timeout(target, args, Duration::from_secs(30)).ok()?;
    (output.status == 0).then_some(output.stdout)
}

fn git_value(target: &Path, args: &[&str]) -> Option<String> {
    let value = git_output_read_only(target, args)?.trim().to_string();
    (!value.is_empty()).then_some(value)
}

/// `git_status_snapshot.parse_status_z`: parse NUL-separated `git status --porcelain=v1 -z`.
fn parse_status_z(raw: &str) -> Option<Vec<String>> {
    let mut fields: Vec<&str> = raw.split('\0').collect();
    if fields.last().is_some_and(|last| last.is_empty()) {
        fields.pop();
    }
    let mut lines = Vec::new();
    let mut index = 0;
    while index < fields.len() {
        let entry = fields[index];
        index += 1;
        let bytes = entry.as_bytes();
        if bytes.len() < 4 || bytes[2] != b' ' {
            return None;
        }
        let status = &entry[..2];
        let path = &entry[3..];
        lines.push(format!("{status} {path}"));
        if status.contains('R') || status.contains('C') {
            if index >= fields.len() || fields[index].is_empty() {
                return None;
            }
            lines.push(format!("{status} {}", fields[index]));
            index += 1;
        }
    }
    Some(lines)
}

/// `helpers._git_snapshot` using NUL-separated porcelain v1 (`status_format = "z1"`).
fn git_snapshot(target: &Path) -> Value {
    let Some(repo_root) = git_value(target, &["rev-parse", "--show-toplevel"]) else {
        return object([
            ("available", Value::Bool(false)),
            ("dirty_files", Value::Array(Vec::new())),
        ]);
    };
    let branch = git_value(target, &["branch", "--show-current"]).unwrap_or_else(|| {
        let head = git_value(target, &["rev-parse", "--short", "HEAD"]);
        format!("detached:{}", head.as_deref().unwrap_or("unknown"))
    });
    let mut map = Map::new();
    map.insert("available".to_string(), Value::Bool(true));
    map.insert("repo".to_string(), Value::str(repo_root));
    map.insert("branch".to_string(), Value::str(branch));

    let status_args = [
        "--no-optional-locks",
        "-c",
        "core.fsmonitor=false",
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=normal",
    ];
    let prefix_args = ["--no-optional-locks", "rev-parse", "--show-prefix"];
    let parsed = git_output_read_only(target, &status_args)
        .and_then(|raw| parse_status_z(&raw))
        .zip(git_output_read_only(target, &prefix_args));
    if let Some((dirty_files, prefix_raw)) = parsed {
        map.insert("dirty_files".to_string(), string_array(dirty_files));
        map.insert("status_format".to_string(), Value::str(STATUS_FORMAT));
        map.insert("prefix".to_string(), Value::str(prefix_raw.trim()));
    } else {
        map.insert("dirty_files".to_string(), Value::Array(Vec::new()));
    }
    Value::Object(map)
}

fn dogfood_snapshot(target: &Path) -> Value {
    match Dogfood::read(target) {
        Ok(dogfood) => dogfood.to_json(),
        Err(error) => dogfood::error_json(&error),
    }
}

fn session_snapshot(target: &Path) -> Value {
    object([
        ("git", git_snapshot(target)),
        ("dogfood", dogfood_snapshot(target)),
    ])
}

/// `helpers._handoff_inbox`: explicit override, else end snapshot's dogfood inbox, else default.
fn resolve_handoff_inbox(
    target: &Path,
    end_snapshot: &Value,
    override_inbox: Option<&Path>,
) -> PathBuf {
    if let Some(inbox) = override_inbox {
        return expand_user(inbox);
    }
    if let Some(configured) = end_snapshot
        .get("dogfood")
        .and_then(|d| d.get("handoff_inbox"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return expand_user(Path::new(configured));
    }
    target.join(DEFAULT_HANDOFF_INBOX_REL_PATH)
}

fn dir_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn snapshot_of(payload: &Value) -> Option<&Value> {
    ["end", "start"]
        .into_iter()
        .filter_map(|key| payload.get(key))
        .find(|value| value.as_object().is_some_and(|map| !map.is_empty()))
}

fn dirty_count(snapshot: Option<&Value>) -> usize {
    snapshot
        .and_then(|s| s.get("git"))
        .and_then(|g| g.get("dirty_files"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len)
}

fn branch_of(snapshot: Option<&Value>) -> Option<String> {
    snapshot
        .and_then(|s| s.get("git"))
        .and_then(|g| g.get("branch"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn next_step_of(snapshot: Option<&Value>) -> Option<String> {
    snapshot
        .and_then(|s| s.get("dogfood"))
        .and_then(|d| d.get("next"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn skipped_notice(skipped: usize) -> Option<String> {
    if skipped == 0 {
        None
    } else {
        let suffix = if skipped == 1 { "" } else { "s" };
        Some(format!("skipped {skipped} invalid work session{suffix}"))
    }
}

/// `_display_session`: exact Python text rendering for `show` and `latest`.
fn format_session_detail(path: &Path, payload: &Value, target: &Path) -> Vec<String> {
    let fallback_name = dir_name(path);
    let mut lines = vec![
        format!("session: {}", path.display()),
        format!("id: {}", field(payload, "id", &fallback_name)),
        format!("status: {}", field(payload, "status", "unknown")),
    ];
    if let Some(title) = truthy(payload, "title") {
        lines.push(format!("title: {title}"));
    }
    lines.push(format!("target: {}", field(payload, "target", "")));
    lines.push(format!("started: {}", field(payload, "started_at", "")));
    if let Some(ended) = truthy(payload, "ended_at") {
        lines.push(format!("ended: {ended}"));
    }
    if let Some(note) = truthy(payload, "note") {
        lines.push(format!("note: {note}"));
    }
    if let Some(notes) = payload.get("notes").and_then(Value::as_array) {
        lines.push(format!("notes: {}", notes.len()));
        if let Some(latest_text) = notes.last().and_then(|item| truthy(item, "text")) {
            lines.push(format!("latest_note: {}", short_text(&latest_text, SHORT)));
        }
    }
    if let Some(handoff) = truthy(payload, "handoff") {
        lines.push(format!("handoff: {handoff}"));
    }
    if payload.get("status").and_then(Value::as_str) == Some("active") {
        if let Some(resume) = find_session_resume(target) {
            let resume_json = resume.to_json();
            lines.push("session_resume:".to_string());
            lines.push(format!("  harness: {}", field(&resume_json, "harness", "")));
            lines.push(format!(
                "  session_id: {}",
                field(&resume_json, "session_id", "")
            ));
            lines.push(format!("  command: {}", field(&resume_json, "command", "")));
            lines.push(format!(
                "  metadata: {}",
                field(&resume_json, "metadata", "")
            ));
        }
    }
    if let Some(task) = payload.get("task").filter(|v| v.as_object().is_some()) {
        lines.push("task:".to_string());
        lines.push(format!("  id: {}", field(task, "id", "")));
        lines.push(format!("  source: {}", field(task, "source", "")));
        lines.push(format!("  type: {}", field(task, "type", "")));
        lines.push(format!("  priority: {}", field(task, "priority", "")));
        if let Some(template) = truthy(task, "template") {
            lines.push(format!("  template: {template}"));
        }
        let acceptance_len = task
            .get("acceptance")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        lines.push(format!("  acceptance: {acceptance_len}"));
        if let Some(issue) = task
            .get("issue")
            .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
        {
            let label = truthy(issue, "url")
                .or_else(|| truthy(issue, "number"))
                .unwrap_or_else(|| "None".to_string());
            lines.push(format!("  issue: {label}"));
        }
    }

    let snapshot = snapshot_of(payload);
    if let Some(git) = snapshot
        .and_then(|s| s.get("git"))
        .filter(|g| g.as_object().is_some() && g.get("available").is_some_and(Value::is_truthy))
    {
        lines.push("git:".to_string());
        lines.push(format!("  branch: {}", field(git, "branch", "None")));
        let dirty = git
            .get("dirty_files")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        lines.push(format!("  dirty_files: {}", dirty.len()));
        for item in dirty.iter().take(20) {
            lines.push(format!("    {}", item.py_str()));
        }
    }
    if let Some(dogfood) = snapshot
        .and_then(|s| s.get("dogfood"))
        .filter(|d| d.as_object().is_some())
    {
        lines.push("dogfood:".to_string());
        lines.push(format!("  ready: {}", field(dogfood, "ready", "None")));
        if let Some(latest) = dogfood
            .get("latest_run")
            .filter(|v| v.as_object().is_some())
        {
            lines.push(format!(
                "  latest_run: {} [{}] {}",
                field(latest, "started_at", "None"),
                field(latest, "status", "None"),
                field(latest, "path", "None"),
            ));
            if let Some(task) = truthy(latest, "task") {
                lines.push(format!("  latest_task: {}", short_text(&task, SHORT)));
            }
        }
        if let Some(next) = truthy(dogfood, "next") {
            lines.push(format!("  next: {}", short_text(&next, SHORT)));
        }
    }
    lines
}

pub fn run_start(args: &WorkStartArgs) -> CommandOutcome {
    let (target, workspace) = match open_target(&args.target) {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let joined = args.title.join(" ");
    let trimmed = py_strip(&joined);
    let title = (!trimmed.is_empty()).then(|| trimmed.to_string());
    let harness_session = claude_session_fingerprint().map(|fingerprint| {
        object([
            ("harness", Value::str("claude")),
            ("fingerprint", Value::str(fingerprint)),
        ])
    });
    let start_snapshot = session_snapshot(&target);
    let started = match start_session(
        &workspace,
        StartSessionArgs {
            title,
            force: args.force,
            now: Timestamp::now(),
            start_snapshot,
            harness_session,
            task_snapshot: None,
        },
    ) {
        Ok(started) => started,
        Err(err) => return emit_work_error(&err, false),
    };
    CommandOutcome::ok(format!(
        "session: {}\nstatus: active",
        started.dir.display()
    ))
}

pub fn run_note(args: &WorkNoteArgs) -> CommandOutcome {
    let (_target, workspace) = match open_target(&args.target) {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let text = args.text.join(" ");
    let appended = match append_note(&workspace, &text, Timestamp::now()) {
        Ok(appended) => appended,
        Err(err) => return emit_work_error(&err, false),
    };
    CommandOutcome::ok(format!(
        "session: {}\nnote: {}",
        appended.dir.display(),
        short_text(&appended.text, SHORT)
    ))
}

pub fn run_end(args: &WorkEndArgs) -> CommandOutcome {
    let (target, workspace) = match open_target(&args.target) {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    match inspect_active_pointer(&workspace) {
        ActivePointer::None => {
            return CommandOutcome::err(
                1,
                format!(
                    "error: no active work session in {}",
                    workspace.work_root().display()
                ),
            );
        }
        ActivePointer::Invalid { reason, .. } => {
            return CommandOutcome::err(2, format!("error: invalid active work session: {reason}"));
        }
        ActivePointer::Valid { .. } => {}
    }
    let end_snapshot = session_snapshot(&target);
    let handoff_inbox = if args.handoff {
        Some(resolve_handoff_inbox(
            &target,
            &end_snapshot,
            args.handoff_inbox.as_deref(),
        ))
    } else {
        None
    };
    let ended = match end_session(
        &workspace,
        EndSessionArgs {
            note: args.note.clone(),
            now: Timestamp::now(),
            end_snapshot,
            handoff_inbox,
        },
    ) {
        Ok(ended) => ended,
        Err(err) => return emit_work_error(&err, false),
    };
    let mut lines = vec![format!("session: {}", ended.dir.display())];
    if let Some(handoff_path) = ended.handoff {
        lines.push(format!("handoff: {}", handoff_path.display()));
    }
    lines.push("status: ended".to_string());
    CommandOutcome::ok(lines.join("\n"))
}

pub fn run_list(args: &WorkListArgs) -> CommandOutcome {
    let limit = match usize::try_from(args.limit) {
        Ok(limit) if limit > 0 => limit,
        _ => return CommandOutcome::err(2, "error: --limit must be a positive integer"),
    };
    let (_target, workspace) = match open_target(&args.target) {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let (sessions, skipped) = collect_sessions(&workspace);
    let mut lines = Vec::new();
    for (path, payload) in sessions.iter().take(limit) {
        let fallback_name = dir_name(path);
        let snapshot = payload
            .get("end")
            .filter(|v| v.as_object().is_some())
            .or_else(|| payload.get("start").filter(|v| v.as_object().is_some()));
        let dirty = dirty_count(snapshot);
        let started = field(payload, "started_at", &fallback_name);
        let status = field(payload, "status", "unknown");
        let ended = truthy(payload, "ended_at").unwrap_or_else(|| "active".to_string());
        lines.push(format!(
            "{started} [{status}] dirty={dirty} ended={ended} {}",
            path.display()
        ));
        if let Some(title) = truthy(payload, "title") {
            let rendered = short_text(&title, SHORT);
            if !rendered.is_empty() {
                lines.push(format!("  {rendered}"));
            }
        }
    }
    if sessions.is_empty() {
        lines.push(format!(
            "no work sessions found in {}",
            workspace.work_root().display()
        ));
    }
    CommandOutcome {
        exit_code: 0,
        stdout: Some(lines.join("\n")),
        stderr: skipped_notice(skipped),
    }
}

pub fn run_latest(args: &WorkLatestArgs) -> CommandOutcome {
    let (target, workspace) = match open_target(&args.target) {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let (sessions, skipped) = collect_sessions(&workspace);
    let stderr_skipped = skipped_notice(skipped);
    let Some((path, payload)) = sessions.first() else {
        let error_line = format!(
            "error: no work sessions found in {}",
            workspace.work_root().display()
        );
        let stderr = match stderr_skipped {
            Some(notice) => format!("{notice}\n{error_line}"),
            None => error_line,
        };
        return CommandOutcome::err(1, stderr);
    };
    CommandOutcome {
        exit_code: 0,
        stdout: Some(format_session_detail(path, payload, &target).join("\n")),
        stderr: stderr_skipped,
    }
}

pub fn run_show(args: &WorkShowArgs) -> CommandOutcome {
    let (target, workspace) = match open_target(&args.target) {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let candidate = expand_user(Path::new(&args.session));
    let path = match resolve_session_dir(&workspace, &args.session, &candidate) {
        Ok(path) => path,
        Err(err) => return emit_work_error(&err, false),
    };
    let Some(payload) = read_session(&path) else {
        return CommandOutcome::err(
            2,
            format!(
                "error: session.json not found or invalid in {}",
                path.display()
            ),
        );
    };
    CommandOutcome::ok(format_session_detail(&path, &payload, &target).join("\n"))
}

pub fn run_recap(args: &WorkRecapArgs) -> CommandOutcome {
    let limit = match usize::try_from(args.limit) {
        Ok(limit) if limit > 0 => limit,
        _ => return CommandOutcome::err(2, "error: --limit must be a positive integer"),
    };
    let since_ts = match &args.since {
        Some(raw) => match parse_since(raw) {
            Ok(ts) => Some(ts),
            Err(err) => return emit_work_error(&err, false),
        },
        None => None,
    };
    let (target, workspace) = match open_target(&args.target) {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let (mut sessions, skipped) = collect_sessions(&workspace);
    if let Some(since_ts) = since_ts {
        sessions.retain(|(_, payload)| {
            let stamp = truthy(payload, "ended_at").or_else(|| truthy(payload, "started_at"));
            stamp
                .as_deref()
                .and_then(Timestamp::parse_iso)
                .is_some_and(|ts| ts >= since_ts)
        });
    }
    sessions.truncate(limit);

    let mut lines = vec![format!("work recap: {}", target.display())];
    if let Some(since) = &args.since {
        lines.push(format!("since: {since}"));
    }
    lines.push(format!("sessions: {}", sessions.len()));

    let stderr = (skipped > 0).then(|| format!("skipped: {skipped}"));
    if sessions.is_empty() {
        lines.push(format!(
            "no work sessions found in {}",
            workspace.work_root().display()
        ));
        return CommandOutcome {
            exit_code: 0,
            stdout: Some(lines.join("\n")),
            stderr,
        };
    }

    let branches: BTreeSet<String> = sessions
        .iter()
        .filter_map(|(_, payload)| branch_of(snapshot_of(payload)))
        .collect();
    if !branches.is_empty() {
        let joined: Vec<&str> = branches.iter().map(String::as_str).collect();
        lines.push(format!("branches: {}", joined.join(", ")));
    }
    let handoff_count = sessions
        .iter()
        .filter(|(_, payload)| truthy(payload, "handoff").is_some())
        .count();
    if handoff_count > 0 {
        lines.push(format!("handoffs: {handoff_count}"));
    }

    lines.push("items:".to_string());
    for (path, payload) in &sessions {
        let fallback_name = dir_name(path);
        let snapshot = snapshot_of(payload);
        let title = truthy(payload, "title")
            .or_else(|| truthy(payload, "id"))
            .unwrap_or_else(|| fallback_name.clone());
        lines.push(format!("- {title}"));
        lines.push(format!("  id: {}", field(payload, "id", &fallback_name)));
        lines.push(format!("  status: {}", field(payload, "status", "unknown")));
        lines.push(format!("  started: {}", field(payload, "started_at", "")));
        if let Some(ended) = truthy(payload, "ended_at") {
            lines.push(format!("  ended: {ended}"));
        }
        if let Some(branch) = branch_of(snapshot) {
            lines.push(format!("  branch: {branch}"));
        }
        lines.push(format!("  dirty_files: {}", dirty_count(snapshot)));
        if let Some(note) = truthy(payload, "note") {
            lines.push(format!("  note: {}", short_text(&note, SHORT)));
        }
        if let Some(handoff) = truthy(payload, "handoff") {
            lines.push(format!("  handoff: {handoff}"));
        }
        if let Some(next_text) = next_step_of(snapshot) {
            lines.push(format!("  next: {}", short_text(&next_text, SHORT)));
        }
    }

    CommandOutcome {
        exit_code: 0,
        stdout: Some(lines.join("\n")),
        stderr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_status_z_handles_renames_and_untracked() {
        let raw = " M src/app.py\0R  new name.py\0old name.py\0?? dir/\0";
        assert_eq!(
            parse_status_z(raw).unwrap(),
            vec![
                " M src/app.py".to_string(),
                "R  new name.py".to_string(),
                "R  old name.py".to_string(),
                "?? dir/".to_string(),
            ]
        );
        assert_eq!(parse_status_z(""), Some(Vec::new()));
        assert_eq!(parse_status_z("bad"), None);
        assert_eq!(parse_status_z("R  only-one\0"), None);
    }
}
