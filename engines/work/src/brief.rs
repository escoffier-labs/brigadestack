//! Data assembly for the daily work brief (`brigade work brief --json`).
//!
//! This is the work-loop core of the Python payload: sessions, the task
//! ledger, readiness, the next task, claim health, and the outcome-ledger
//! summary. The Python brief also folds in health from many other subsystems;
//! those keys are not produced here (see the crate README).

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::claims::{ClaimRecord, StaleClaim, claim_record, list_claimed_tasks, list_stale_claims};
use crate::clock::Timestamp;
use crate::error::Result;
use crate::fsio::read_json_object;
use crate::json::{Map, Value, object, py_strip, shlex_quote};
use crate::ledger::{Ledger, Readiness, first_truthy_str, resolve_readiness};
use crate::outcome;
use crate::plans::unresolved_plan_decisions;
use crate::workspace::{CLAIM_STALE_HOURS, Workspace};

/// `dogfood_cmd.DEFAULT_TASK`.
pub const DEFAULT_TASK: &str = "Review this repo and recommend the next implementation slice.";

/// Inputs for [`build_brief`].
#[derive(Debug, Clone)]
pub struct BriefArgs {
    /// How many recent sessions to include.
    pub limit: usize,
    /// Claims at least this old are reported as stale.
    pub stale_after_hours: f64,
    /// The instant claim ages are measured against.
    pub now: Timestamp,
}

impl Default for BriefArgs {
    fn default() -> Self {
        BriefArgs {
            limit: 5,
            stale_after_hours: CLAIM_STALE_HOURS,
            now: Timestamp::now(),
        }
    }
}

/// Where the suggested next task came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextSource {
    /// A ready task that passes the plan-decision start gate.
    TaskLedger,
    /// Pending work exists but none of it can start.
    TaskLedgerBlocked,
    /// Nothing pending; the default review prompt.
    DefaultReview,
}

impl NextSource {
    pub fn as_str(self) -> &'static str {
        match self {
            NextSource::TaskLedger => "task_ledger",
            NextSource::TaskLedgerBlocked => "task_ledger_blocked",
            NextSource::DefaultReview => "default_review",
        }
    }
}

/// A held claim, for the brief's claim-health section.
#[derive(Debug, Clone, PartialEq)]
pub struct ActiveClaim {
    pub task_id: Value,
    pub text: String,
    pub claim: ClaimRecord,
    /// `None` when `claimed_at` is missing or unparseable.
    pub age_hours: Option<f64>,
}

impl ActiveClaim {
    pub fn to_json(&self) -> Value {
        object([
            ("task_id", self.task_id.clone()),
            ("text", Value::str(self.text.clone())),
            ("assignee", Value::str(self.claim.actor.clone())),
            ("claim_id", Value::str(self.claim.claim_id.clone())),
            ("claimed_at", Value::str(self.claim.claimed_at.clone())),
            ("age_hours", self.age_hours.into()),
        ])
    }
}

/// The outcome ledger as the brief reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct OutcomeSummary {
    pub records_path: String,
    /// Rows the lenient reader accepts.
    pub record_count: usize,
    /// Artifacts with an entry in `status.json`.
    pub status_artifact_count: usize,
    /// The last signed digest when the chain validates.
    pub last_digest: Option<String>,
    /// Why the next append would be refused, if it would be.
    pub chain_error: Option<String>,
}

impl OutcomeSummary {
    pub fn to_json(&self) -> Value {
        object([
            ("records_path", Value::str(self.records_path.clone())),
            ("record_count", self.record_count.into()),
            ("status_artifact_count", self.status_artifact_count.into()),
            ("last_digest", self.last_digest.clone().into()),
            ("chain_error", self.chain_error.clone().into()),
        ])
    }
}

/// The assembled brief.
#[derive(Debug, Clone, PartialEq)]
pub struct Brief {
    pub target: String,
    /// `_active_session_info`: `None` when no session is active.
    pub active_session: Option<Value>,
    pub latest_session: Option<Value>,
    pub recent_sessions: Vec<Value>,
    /// Session directories whose `session.json` could not be read.
    pub skipped_sessions: usize,
    pub tasks_path: String,
    /// Pending tasks with text, oldest first, as stored.
    pub pending_tasks: Vec<Value>,
    /// The pending tasks with no open readiness blocker.
    pub ready_tasks: Vec<Value>,
    pub readiness: Readiness,
    pub next: String,
    pub next_source: NextSource,
    pub next_task_id: Option<Value>,
    pub suggested_command: String,
    pub active_claims: Vec<ActiveClaim>,
    pub stale_after_hours: f64,
    pub stale_claims: Vec<StaleClaim>,
    pub outcome: OutcomeSummary,
    edges: Value,
}

impl Brief {
    /// The payload, using the Python brief's key names for the fields both
    /// produce. `claims` is this crate's addition.
    pub fn to_json(&self) -> Value {
        let mut ready = match self.readiness.to_json(false) {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        ready.insert("target".into(), Value::str(self.target.clone()));
        ready.insert("tasks_path".into(), Value::str(self.tasks_path.clone()));
        ready.insert("edges".into(), self.edges.clone());
        ready.insert("pending_count".into(), self.pending_tasks.len().into());
        object([
            ("target", Value::str(self.target.clone())),
            ("active_session", self.active_session.clone().into()),
            ("latest_session", self.latest_session.clone().into()),
            (
                "recent_sessions",
                Value::Array(self.recent_sessions.clone()),
            ),
            ("skipped_sessions", self.skipped_sessions.into()),
            ("tasks_path", Value::str(self.tasks_path.clone())),
            ("pending_tasks", Value::Array(self.pending_tasks.clone())),
            ("ready_tasks", Value::Array(self.ready_tasks.clone())),
            ("ready", Value::Object(ready)),
            ("next", Value::str(self.next.clone())),
            ("next_source", Value::str(self.next_source.as_str())),
            ("task_id", self.next_task_id.clone().into()),
            (
                "suggested_command",
                Value::str(self.suggested_command.clone()),
            ),
            (
                "claims",
                object([
                    (
                        "active",
                        Value::Array(
                            self.active_claims
                                .iter()
                                .map(ActiveClaim::to_json)
                                .collect(),
                        ),
                    ),
                    ("active_count", self.active_claims.len().into()),
                    ("stale_after_hours", Value::Float(self.stale_after_hours)),
                    ("stale_count", self.stale_claims.len().into()),
                    (
                        "stale",
                        Value::Array(self.stale_claims.iter().map(StaleClaim::to_json).collect()),
                    ),
                ]),
            ),
            ("outcome_loop", self.outcome.to_json()),
        ])
    }
}

/// `helpers._read_session`: the `session.json` object in `dir`, when readable.
/// Refuses symlinked or non-regular `session.json` files.
pub fn read_session(dir: &Path) -> Option<Value> {
    let path = dir.join("session.json");
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    read_json_object(&path)
}

/// `_snapshot`: the `end` snapshot, else `start`.
fn snapshot(payload: &Value) -> Option<&Value> {
    ["end", "start"]
        .into_iter()
        .filter_map(|key| payload.get(key))
        .find(|value| value.as_object().is_some())
}

fn or_null(value: Option<&Value>) -> Value {
    value.cloned().unwrap_or(Value::Null)
}

/// `helpers._session_info`.
pub fn session_info(path: &Path, payload: &Value) -> Value {
    let snapshot = snapshot(payload);
    let git = snapshot
        .and_then(|snapshot| snapshot.get("git"))
        .filter(|git| git.as_object().is_some());
    let branch = git
        .and_then(|git| git.get("branch"))
        .filter(|branch| branch.as_str().is_some());
    let dirty_files = git
        .and_then(|git| git.get("dirty_files"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let next = snapshot
        .and_then(|snapshot| snapshot.get("dogfood"))
        .and_then(|dogfood| dogfood.get("next"))
        .filter(|next| next.as_str().is_some());
    let latest_note = payload
        .get("notes")
        .and_then(Value::as_array)
        .and_then(|notes| notes.last())
        .filter(|note| note.as_object().is_some())
        .and_then(|note| note.get("text"))
        .filter(|text| text.is_truthy());
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    object([
        ("path", Value::str(path.display().to_string())),
        ("id", payload.get("id").cloned().unwrap_or(Value::str(name))),
        (
            "status",
            payload
                .get("status")
                .cloned()
                .unwrap_or_else(|| Value::str("unknown")),
        ),
        ("title", or_null(payload.get("title"))),
        ("started_at", or_null(payload.get("started_at"))),
        ("ended_at", or_null(payload.get("ended_at"))),
        ("note", or_null(payload.get("note"))),
        ("latest_note", or_null(latest_note)),
        ("handoff", or_null(payload.get("handoff"))),
        ("branch", or_null(branch)),
        ("dirty_files", dirty_files.into()),
        ("next", or_null(next)),
    ])
}

/// `helpers._collect_sessions`: readable sessions newest first, and how many
/// session directories were unreadable. A work root that cannot be listed counts as one.
pub fn collect_sessions(workspace: &Workspace) -> (Vec<(PathBuf, Value)>, usize) {
    let mut sessions: Vec<(String, PathBuf, Value)> = Vec::new();
    let root = workspace.work_root();
    if let Some(brigade_dir) = root.parent() {
        match fs::symlink_metadata(brigade_dir) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), 0),
            Err(_) => return (Vec::new(), 1),
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return (Vec::new(), 1);
            }
            Ok(_) => {}
        }
    }
    match fs::symlink_metadata(&root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (Vec::new(), 0),
        Err(_) => return (Vec::new(), 1),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return (Vec::new(), 1);
        }
        Ok(_) => {}
    }
    let Ok(root_real) = fs::canonicalize(&root) else {
        return (Vec::new(), 1);
    };
    if !root_real.starts_with(workspace.root()) || root_real == workspace.root() {
        return (Vec::new(), 1);
    }
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(_) => return (Vec::new(), 1),
    };
    let mut skipped = 0usize;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let file_type = match entry.file_type() {
            Ok(kind) => kind,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if entry.file_name() == "plans" {
            continue;
        }
        if file_type.is_symlink() {
            let path = entry.path();
            if fs::metadata(&path).is_ok_and(|meta| meta.is_dir()) {
                skipped += 1;
            }
            continue;
        }
        if !file_type.is_dir() {
            continue;
        }
        let path = entry.path();
        let Some(payload) = read_session(&path) else {
            skipped += 1;
            continue;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        let key = ["ended_at", "started_at"]
            .into_iter()
            .filter_map(|key| payload.get(key))
            .find(|value| value.is_truthy())
            .map_or(name, Value::py_str);
        sessions.push((key, path, payload));
    }
    // Python sorts on the key alone and directory order is arbitrary there; the
    // path tie-break only makes equal keys deterministic.
    sessions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    (
        sessions
            .into_iter()
            .map(|(_, path, payload)| (path, payload))
            .collect(),
        skipped,
    )
}

/// Resolve the `.brigade/work/current` pointer to a contained session directory.
///
/// `None` when no pointer exists; `Some(Ok(dir))` when it names one normal
/// directory directly under `.brigade/work/` that is not a symlink and resolves
/// inside the work root; `Some(Err(path))` when the pointer is dangling, a
/// symlink, or escapes the work root.
pub fn active_session_dir(workspace: &Workspace) -> Option<std::result::Result<PathBuf, PathBuf>> {
    let current = workspace.current_path();
    let work_root = workspace.work_root();
    if let Some(brigade_dir) = work_root.parent() {
        if let Ok(meta) = fs::symlink_metadata(brigade_dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Some(Err(current));
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&work_root) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Some(Err(current));
        }
    }
    let meta = match fs::symlink_metadata(&current) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => return Some(Err(current)),
        Ok(meta) => meta,
    };
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Some(Err(current));
    }
    let pointer = match fs::read_to_string(&current) {
        Ok(pointer) => pointer,
        Err(_) => return Some(Err(current)),
    };
    let name = py_strip(&pointer);
    let mut parts = Path::new(name).components();
    let Some(Component::Normal(part)) = parts.next() else {
        return Some(Err(current));
    };
    if parts.next().is_some() {
        return Some(Err(current));
    }
    let dir = workspace.work_root().join(part);
    let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
        return Some(Err(dir));
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Some(Err(dir));
    }
    let Ok(root_real) = fs::canonicalize(workspace.work_root()) else {
        return Some(Err(dir));
    };
    let Ok(dir_real) = fs::canonicalize(&dir) else {
        return Some(Err(dir));
    };
    if !dir_real.starts_with(&root_real) || dir_real == root_real {
        return Some(Err(dir));
    }
    Some(Ok(dir))
}

/// `helpers._active_session_info`.
fn active_session_info(workspace: &Workspace) -> Option<Value> {
    match active_session_dir(workspace)? {
        Err(path) => Some(object([
            ("path", Value::str(path.display().to_string())),
            ("valid", Value::Bool(false)),
        ])),
        Ok(dir) => {
            let path = Value::str(dir.display().to_string());
            Some(match read_session(&dir) {
                None => object([("path", path), ("valid", Value::Bool(false))]),
                Some(payload) => object([
                    ("path", path),
                    ("valid", Value::Bool(true)),
                    (
                        "status",
                        payload
                            .get("status")
                            .cloned()
                            .unwrap_or_else(|| Value::str("unknown")),
                    ),
                    ("title", or_null(payload.get("title"))),
                    ("started_at", or_null(payload.get("started_at"))),
                ]),
            })
        }
    }
}

/// `_pending_tasks`: pending tasks with non-blank text, by `created_at` then id.
pub fn pending_tasks(ledger: &Ledger) -> Vec<&Value> {
    let mut tasks: Vec<&Value> = ledger
        .tasks()
        .iter()
        .filter(|task| task.as_object().is_some())
        .filter(|task| {
            task.get("status")
                .is_none_or(|status| status.as_str() == Some("pending"))
        })
        .filter(
            |task| matches!(task.get("text"), Some(Value::Str(text)) if !py_strip(text).is_empty()),
        )
        .collect();
    tasks.sort_by_cached_key(|task| first_truthy_str(task, &["created_at", "id"]));
    tasks
}

fn is_ready(readiness: &Readiness, task: &Value) -> bool {
    matches!(task.get("id"), Some(Value::Str(id)) if readiness.is_ready(id))
}

/// `_startable_tasks`: ready tasks that also pass the plan-decision gate.
pub fn startable_tasks<'a>(workspace: &Workspace, ledger: &'a Ledger) -> Vec<&'a Value> {
    let readiness = resolve_readiness(ledger);
    pending_tasks(ledger)
        .into_iter()
        .filter(|task| is_ready(&readiness, task))
        .filter(|task| {
            unresolved_plan_decisions(workspace, task).is_ok_and(|unresolved| unresolved.is_empty())
        })
        .collect()
}

fn outcome_summary(workspace: &Workspace) -> OutcomeSummary {
    let (last_digest, chain_error) = match outcome::validate_ledger(workspace) {
        Ok(digest) => (digest, None),
        Err(err) => (None, Some(err.message)),
    };
    OutcomeSummary {
        records_path: workspace.outcome_records_path().display().to_string(),
        record_count: outcome::load_records(workspace).len(),
        status_artifact_count: outcome::load_status(workspace).len(),
        last_digest,
        chain_error,
    }
}

/// Assemble the brief from one read of the task ledger. Takes no lock: like the
/// Python brief it is a snapshot. A corrupt or unsupported ledger is an error
/// rather than an empty brief.
pub fn build_brief(workspace: &Workspace, args: &BriefArgs) -> Result<Brief> {
    let ledger = Ledger::read(workspace)?;
    let target = workspace.root().display().to_string();
    let mut readiness = resolve_readiness(&ledger);
    for orphan in &mut readiness.orphans {
        for command in &mut orphan.repair_commands {
            command.push_str(&format!(" --target {}", shlex_quote(&target)));
        }
    }
    let pending = pending_tasks(&ledger);
    let ready_tasks: Vec<Value> = pending
        .iter()
        .filter(|task| is_ready(&readiness, task))
        .map(|task| (*task).clone())
        .collect();
    let active_session = active_session_info(workspace);
    let has_active_session = active_session
        .as_ref()
        .is_some_and(|session| matches!(session.get("valid"), Some(Value::Bool(true))));
    let (sessions, skipped_sessions) = collect_sessions(workspace);

    let startable = startable_tasks(workspace, &ledger);
    let (next, next_source, next_task_id) = match (startable.first(), pending.first()) {
        (Some(task), _) => (
            task_text(task),
            NextSource::TaskLedger,
            task.get("id").cloned(),
        ),
        (None, Some(task)) => (
            task_text(task),
            NextSource::TaskLedgerBlocked,
            task.get("id").cloned(),
        ),
        (None, None) => (DEFAULT_TASK.to_string(), NextSource::DefaultReview, None),
    };
    let target_arg = shlex_quote(&target);
    let suggested_command = if has_active_session {
        format!("brigade work end --target {target_arg} --note \"...\" --handoff")
    } else if next_source == NextSource::TaskLedgerBlocked {
        format!("brigade work ready --explain --json --target {target_arg}")
    } else {
        format!("brigade work next --target {target_arg}")
    };

    let active_claims = list_claimed_tasks(&ledger)
        .into_iter()
        .filter_map(|task| {
            Some(ActiveClaim {
                task_id: or_null(task.get("id")),
                text: first_truthy_str(task, &["text"]),
                claim: claim_record(task)?,
                age_hours: crate::claims::claim_age_hours(task, args.now),
            })
        })
        .collect();
    Ok(Brief {
        target,
        active_session,
        latest_session: sessions
            .first()
            .map(|(path, payload)| session_info(path, payload)),
        recent_sessions: sessions
            .iter()
            .take(args.limit)
            .map(|(path, payload)| session_info(path, payload))
            .collect(),
        skipped_sessions,
        tasks_path: workspace.tasks_path().display().to_string(),
        pending_tasks: pending.into_iter().cloned().collect(),
        ready_tasks,
        next,
        next_source,
        next_task_id,
        suggested_command,
        active_claims,
        stale_after_hours: args.stale_after_hours,
        stale_claims: list_stale_claims(&ledger, args.stale_after_hours, args.now),
        outcome: outcome_summary(workspace),
        edges: or_null(ledger.as_map().get("edges")),
        readiness,
    })
}

/// `str(task.get("text", "")).strip()`.
fn task_text(task: &Value) -> String {
    let text = task.get("text").map(Value::py_str).unwrap_or_default();
    py_strip(&text).to_string()
}
