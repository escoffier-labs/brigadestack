//! `brigade work resume`: the current work handoff point and next command.
//!
//! The text output mirrors `resume` in `src/brigade/work_cmd/session/lifecycle.py`. `--json` is a
//! Rust addition; it also carries the task brief and the resumable harness session that Python
//! prints in `work show`.

use std::path::{Path, PathBuf};

use brigade_work::brief::{
    BriefArgs, active_session_dir, build_brief, collect_sessions, read_session, session_info,
};
use brigade_work::json::{Value, object, shlex_quote};
use brigade_work::workspace::Workspace;
use clap::Args;

use crate::CommandOutcome;
use crate::commands::short_text;
use crate::commands::work_mode::resolved_target;
use crate::dogfood::{self, Dogfood};
use crate::session_resume::find_session_resume;

/// `helpers._short`'s default limit.
pub(super) const SHORT: usize = 96;

#[derive(Debug, Args)]
pub struct WorkResumeArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON (not in the Python CLI).
    #[arg(long)]
    pub json: bool,
}

/// What `.brigade/work/current` points at.
pub(super) enum ActiveSession {
    None,
    /// The pointer or its `session.json` cannot be read.
    Invalid(PathBuf),
    Valid(PathBuf, Value),
}

impl ActiveSession {
    pub fn read(workspace: &Workspace) -> Self {
        match active_session_dir(workspace) {
            None => ActiveSession::None,
            Some(Err(dir)) => ActiveSession::Invalid(dir),
            Some(Ok(dir)) => match read_session(&dir) {
                Some(payload) => ActiveSession::Valid(dir, payload),
                None => ActiveSession::Invalid(dir),
            },
        }
    }

    pub fn payload(&self) -> Option<&Value> {
        match self {
            ActiveSession::Valid(_, payload) => Some(payload),
            _ => None,
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            ActiveSession::None => Value::Null,
            ActiveSession::Invalid(path) => object([
                ("path", Value::str(path.display().to_string())),
                ("valid", Value::Bool(false)),
            ]),
            ActiveSession::Valid(path, payload) => {
                let mut info = session_info(path, payload);
                if let Some(map) = info.as_object_mut() {
                    map.insert("valid".to_string(), Value::Bool(true));
                }
                info
            }
        }
    }
}

/// The resolved target when it is a directory, else Python's refusal.
pub(super) fn open_target(target: &Path) -> Result<(PathBuf, Workspace), CommandOutcome> {
    let resolved = resolved_target(target);
    match Workspace::open(&resolved) {
        Ok(workspace) => Ok((resolved, workspace)),
        Err(_) => Err(CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", resolved.display()),
        )),
    }
}

/// `str(value)` of `payload[key]`, or `default` when the key is absent.
pub(super) fn field(payload: &Value, key: &str, default: &str) -> String {
    payload
        .get(key)
        .map_or_else(|| default.to_string(), Value::py_str)
}

/// `str(value)` of `payload[key]` when it is truthy.
pub(super) fn truthy(payload: &Value, key: &str) -> Option<String> {
    payload
        .get(key)
        .filter(|value| value.is_truthy())
        .map(Value::py_str)
}

/// `_print_resume_session`.
fn session_lines(label: &str, path: &Path, payload: &Value) -> Vec<String> {
    let mut lines = vec![
        format!("{label}: {}", path.display()),
        format!("{label}_status: {}", field(payload, "status", "unknown")),
    ];
    let mut push = |name: &str, value: Option<String>| {
        lines.extend(value.map(|value| format!("{label}_{name}: {value}")));
    };
    let short = |text: String| short_text(&text, SHORT);
    push("title", truthy(payload, "title").map(short));
    push("started", Some(field(payload, "started_at", "")));
    push("ended", truthy(payload, "ended_at"));
    push("note", truthy(payload, "note").map(short));
    if let Some(notes) = payload.get("notes").and_then(Value::as_array) {
        push("notes", Some(notes.len().to_string()));
        let latest = notes.last().and_then(|note| truthy(note, "text"));
        push("latest_note", latest.map(short));
    }
    push("handoff", truthy(payload, "handoff"));
    lines
}

pub fn dispatch(args: &WorkResumeArgs) -> CommandOutcome {
    let (target, workspace) = match open_target(&args.target) {
        Ok(found) => found,
        Err(refusal) => return refusal,
    };
    let active = ActiveSession::read(&workspace);
    let (sessions, skipped) = collect_sessions(&workspace);
    let dogfood = Dogfood::read(&target);
    let run = dogfood.as_ref().ok().and_then(Dogfood::latest_run);
    let next = run.and_then(|run| run.next.as_deref());
    let target_arg = shlex_quote(&target.to_string_lossy());
    let suggested: Option<String> = match (active.payload(), next) {
        (Some(_), _) => Some(format!(
            "brigade work end --target {target_arg} --note \"...\" --handoff"
        )),
        (None, Some(_)) => None,
        (None, None) => Some(format!("brigade work next --target {target_arg}")),
    };

    if args.json {
        let brief = build_brief(&workspace, &BriefArgs::default());
        let brief_error = brief.as_ref().err().map(|err| err.message.clone());
        let brief = brief.ok().map(|brief| {
            object([
                ("next", Value::str(brief.next)),
                ("next_source", Value::str(brief.next_source.as_str())),
                ("task_id", brief.next_task_id.into()),
                ("suggested_command", Value::str(brief.suggested_command)),
            ])
        });
        // As in `work show`, only a session that is still open has a harness session to resume.
        let resumable = active
            .payload()
            .is_some_and(|session| field(session, "status", "") == "active");
        let harness_session = resumable
            .then(|| find_session_resume(&target))
            .flatten()
            .map(|found| found.to_json());
        let latest = sessions.first();
        let payload = object([
            ("target", Value::str(target.display().to_string())),
            ("active_session", active.to_json()),
            (
                "latest_session",
                latest
                    .map(|(path, payload)| session_info(path, payload))
                    .into(),
            ),
            ("skipped_sessions", skipped.into()),
            (
                "dogfood",
                match &dogfood {
                    Ok(dogfood) => dogfood.to_json(),
                    Err(error) => dogfood::error_json(error),
                },
            ),
            ("next", next.map(str::to_string).into()),
            ("suggested_command", suggested.clone().into()),
            ("session_resume", harness_session.into()),
            ("brief", brief.into()),
            ("brief_error", brief_error.into()),
        ]);
        return CommandOutcome::ok(payload.to_pretty());
    }

    let mut lines = vec![format!("work resume: {}", target.display())];
    match &active {
        ActiveSession::None => lines.push("active_session: none".to_string()),
        ActiveSession::Invalid(path) => {
            lines.push(format!("active_session: invalid ({})", path.display()));
        }
        ActiveSession::Valid(path, payload) => {
            lines.extend(session_lines("active_session", path, payload));
        }
    }
    match sessions.first() {
        None => lines.push(format!(
            "latest_session: none ({})",
            workspace.work_root().display()
        )),
        Some((path, payload)) => {
            let id = |payload: &Value| payload.get("id").cloned().unwrap_or(Value::Null);
            if active
                .payload()
                .is_none_or(|active| !id(active).py_eq(&id(payload)))
            {
                lines.extend(session_lines("latest_session", path, payload));
            }
        }
    }
    lines.extend(dogfood_lines(&dogfood));
    lines.push(match &suggested {
        Some(command) => format!("suggested_command: {command}"),
        None => "suggested_command: none".to_string(),
    });
    CommandOutcome {
        exit_code: 0,
        stdout: Some(lines.join("\n")),
        stderr: (skipped > 0).then(|| format!("skipped: {skipped}")),
    }
}

fn dogfood_lines(dogfood: &Result<Dogfood, String>) -> Vec<String> {
    let dogfood = match dogfood {
        Ok(dogfood) => dogfood,
        Err(error) => {
            return vec![
                "dogfood_ready: False".to_string(),
                format!("dogfood_error: {error}"),
                "latest_run: none".to_string(),
                "next: none".to_string(),
            ];
        }
    };
    let ready = if dogfood.ready() { "True" } else { "False" };
    let mut lines = vec![
        format!("dogfood_ready: {ready}"),
        format!("dogfood_target: {}", dogfood.target.display()),
        format!("dogfood_artifacts: {}", dogfood.artifacts_dir.display()),
    ];
    match &dogfood.latest {
        Err(error) => {
            lines.push(format!("latest_run: unknown ({error})"));
            lines.push("next: unknown".to_string());
        }
        Ok(None) => {
            lines.push("latest_run: none".to_string());
            lines.push("next: none".to_string());
        }
        Ok(Some(run)) => {
            lines.push(format!(
                "latest_run: {} [{}] {}",
                field(&run.meta, "started_at", "None"),
                field(&run.meta, "status", "None"),
                run.path.display()
            ));
            lines.extend(
                truthy(&run.meta, "task")
                    .map(|task| format!("latest_task: {}", short_text(&task, SHORT))),
            );
            let next = run.next.as_deref();
            let next = next.map_or_else(|| "none".to_string(), |next| short_text(next, SHORT));
            lines.push(format!("next: {next}"));
        }
    }
    lines
}
