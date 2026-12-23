//! Daily work-session lifecycle writes and confined session resolution.
//!
//! Mirrors `start`, `note`, `end`, and session resolution/filtering in
//! `src/brigade/work_cmd/session/lifecycle.py` and `src/brigade/work_cmd/helpers.py`,
//! while preserving pointer confinement (no symlinks, no path traversal outside
//! `.brigade/work`) and atomic owner-only (`0600`) writes.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::clock::Timestamp;
use crate::error::{ErrorKind, Result, WorkError};
use crate::fsio::{fsync_directory, write_json, write_text_atomic};
use crate::ids::uuid4_hex;
use crate::json::{self, Map, Value, object, py_strip};
use crate::lock::{LedgerLock, acquire_lock_at_named};
use crate::workspace::Workspace;

fn acquire_session_lock(workspace: &Workspace) -> Result<LedgerLock> {
    let brigade_dir = workspace.root().join(".brigade");
    check_confined_dir(&brigade_dir, workspace.root(), ".brigade")?;
    let lock_path = brigade_dir.join(".work-session.lock");
    acquire_lock_at_named(
        &lock_path,
        workspace.ledger_lock_deadline(),
        "work_session_lock_timeout",
        "work session lock",
    )
}

fn session_err(reason: &str, message: impl Into<String>, exit_code: i32) -> WorkError {
    WorkError::new(ErrorKind::Session, reason, message, exit_code)
}

fn require_active_session(workspace: &Workspace) -> Result<()> {
    match inspect_active_pointer(workspace) {
        ActivePointer::None => Err(session_err(
            "no_active_session",
            format!(
                "no active work session in {}",
                workspace.work_root().display()
            ),
            1,
        )),
        ActivePointer::Invalid { reason, .. } => Err(session_err(
            "invalid_active_session",
            format!("invalid active work session: {reason}"),
            2,
        )),
        ActivePointer::Valid { .. } => Ok(()),
    }
}

/// `helpers._slug`: lowercase ASCII alphanumerics separated by `-`, max 48 chars,
/// falling back to `"work-session"`.
pub fn session_slug(text: &str) -> String {
    let mut slug = String::new();
    let mut pending_dash = false;
    for ch in text.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            if pending_dash && !slug.is_empty() {
                slug.push('-');
            }
            pending_dash = false;
            slug.push(lower);
        } else {
            pending_dash = true;
        }
    }
    let truncated = if slug.len() > 48 { &slug[..48] } else { &slug };
    let trimmed = truncated.trim_matches('-');
    if trimmed.is_empty() {
        "work-session".to_string()
    } else {
        trimmed.to_string()
    }
}

/// `helpers._parse_since`: parse a strict `YYYY-MM-DD` date into UTC midnight.
pub fn parse_since(value: &str) -> Result<Timestamp> {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(session_err(
            "invalid_since",
            "--since must use YYYY-MM-DD",
            2,
        ));
    }
    let is_digits = |slice: &[u8]| slice.iter().all(u8::is_ascii_digit);
    if !is_digits(&bytes[0..4]) || !is_digits(&bytes[5..7]) || !is_digits(&bytes[8..10]) {
        return Err(session_err(
            "invalid_since",
            "--since must use YYYY-MM-DD",
            2,
        ));
    }
    Timestamp::parse_iso(value)
        .ok_or_else(|| session_err("invalid_since", "--since must use YYYY-MM-DD", 2))
}

fn is_hex16(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn stable_hash_claude_session_id(native_id: &str) -> String {
    let payload = object([("claude_session_id", Value::str(native_id))]);
    let digest = Sha256::digest(payload.to_compact().as_bytes());
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// `agent_identity.claude_session_fingerprint` + `outcome_attribution.session_fingerprint_from_env`.
pub fn claude_session_fingerprint_from_env<F>(get_env: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let explicit = get_env("BRIGADE_CLAUDE_SESSION").unwrap_or_default();
    if !explicit.is_empty() {
        return is_hex16(&explicit).then_some(explicit);
    }
    if get_env("BRIGADE_RUN_ID").is_some_and(|v| !v.is_empty()) {
        return None;
    }
    let native_id = get_env("CLAUDE_CODE_SESSION_ID").unwrap_or_default();
    if native_id.is_empty() || native_id.len() > 4096 {
        return None;
    }
    let native = stable_hash_claude_session_id(&native_id);
    let ambient_raw = get_env("BRIGADE_AGENT_SESSION").unwrap_or_default();
    let ambient = if is_hex16(&ambient_raw) {
        ambient_raw
    } else {
        String::new()
    };
    if !ambient.is_empty() && ambient != native {
        return None;
    }
    Some(native)
}

/// Read `claude_session_fingerprint` from the current process environment.
pub fn claude_session_fingerprint() -> Option<String> {
    claude_session_fingerprint_from_env(|key| std::env::var(key).ok())
}

fn check_confined_dir(path: &Path, root: &Path, label: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(session_err(
            "invalid_work_root",
            format!("cannot inspect {label} {}: {err}", path.display()),
            2,
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(session_err(
                    "invalid_work_root",
                    format!("{label} must be a real directory: {}", path.display()),
                    2,
                ));
            }
            let real = fs::canonicalize(path).map_err(|err| {
                session_err(
                    "invalid_work_root",
                    format!("cannot resolve {label} {}: {err}", path.display()),
                    2,
                )
            })?;
            if !real.starts_with(root) || real == root {
                return Err(session_err(
                    "invalid_work_root",
                    format!("{label} escapes workspace root: {}", path.display()),
                    2,
                ));
            }
            Ok(true)
        }
    }
}

/// Ensure `.brigade` and `.brigade/work` exist as real non-symlink directories confined
/// within `workspace.root()`.
pub fn ensure_confined_work_root(workspace: &Workspace) -> Result<PathBuf> {
    let root = workspace.root();
    let brigade_dir = root.join(".brigade");
    if !check_confined_dir(&brigade_dir, root, ".brigade")? {
        match fs::create_dir(&brigade_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if !check_confined_dir(&brigade_dir, root, ".brigade")? {
                    return Err(WorkError::io("create", &brigade_dir, &err));
                }
            }
            Err(err) => return Err(WorkError::io("create", &brigade_dir, &err)),
        }
    }
    let work_root = workspace.work_root();
    if !check_confined_dir(&work_root, root, ".brigade/work")? {
        match fs::create_dir(&work_root) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if !check_confined_dir(&work_root, root, ".brigade/work")? {
                    return Err(WorkError::io("create", &work_root, &err));
                }
            }
            Err(err) => return Err(WorkError::io("create", &work_root, &err)),
        }
    }
    Ok(work_root)
}

fn check_not_symlink_if_exists(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(session_err(
            "invalid_session",
            format!("cannot inspect {}: {err}", path.display()),
            2,
        )),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                Err(session_err(
                    "invalid_session",
                    format!("refusing non-regular or symlinked file: {}", path.display()),
                    2,
                ))
            } else {
                Ok(())
            }
        }
    }
}

/// State of `.brigade/work/current`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivePointer {
    None,
    Valid { id: String, dir: PathBuf },
    Invalid { path: PathBuf, reason: String },
}

/// Inspect `.brigade/work/current` without following symlinks or escaping `.brigade/work`.
pub fn inspect_active_pointer(workspace: &Workspace) -> ActivePointer {
    let current = workspace.current_path();
    let work_root = workspace.work_root();
    if let Some(brigade_dir) = work_root.parent() {
        if let Ok(meta) = fs::symlink_metadata(brigade_dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return ActivePointer::Invalid {
                    path: current,
                    reason: format!("{} is not a real directory", brigade_dir.display()),
                };
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&work_root) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return ActivePointer::Invalid {
                path: current,
                reason: format!("{} is not a real directory", work_root.display()),
            };
        }
    }
    let meta = match fs::symlink_metadata(&current) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return ActivePointer::None,
        Err(err) => {
            return ActivePointer::Invalid {
                path: current,
                reason: err.to_string(),
            };
        }
        Ok(meta) => meta,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return ActivePointer::Invalid {
            path: current,
            reason: "current pointer must be a regular file".to_string(),
        };
    }
    let raw = match fs::read_to_string(&current) {
        Ok(text) => text,
        Err(err) => {
            return ActivePointer::Invalid {
                path: current,
                reason: err.to_string(),
            };
        }
    };
    let name = py_strip(&raw);
    let mut parts = Path::new(name).components();
    let Some(Component::Normal(part)) = parts.next() else {
        return ActivePointer::Invalid {
            path: current,
            reason: "current pointer must name a single session id".to_string(),
        };
    };
    if parts.next().is_some() {
        return ActivePointer::Invalid {
            path: current,
            reason: "current pointer must not contain path separators".to_string(),
        };
    }
    let dir = work_root.join(part);
    let dir_meta = match fs::symlink_metadata(&dir) {
        Ok(meta) => meta,
        Err(err) => {
            return ActivePointer::Invalid {
                path: dir,
                reason: err.to_string(),
            };
        }
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return ActivePointer::Invalid {
            path: dir,
            reason: "active session directory must be a real directory".to_string(),
        };
    }
    let Ok(root_real) = fs::canonicalize(&work_root) else {
        return ActivePointer::Invalid {
            path: dir,
            reason: "cannot resolve work root".to_string(),
        };
    };
    let Ok(dir_real) = fs::canonicalize(&dir) else {
        return ActivePointer::Invalid {
            path: dir,
            reason: "cannot resolve active session directory".to_string(),
        };
    };
    if !dir_real.starts_with(&root_real) || dir_real == root_real {
        return ActivePointer::Invalid {
            path: dir,
            reason: "active session directory escapes work root".to_string(),
        };
    }
    ActivePointer::Valid {
        id: name.to_string(),
        dir,
    }
}

/// Strictly read `session.json` inside `dir`, refusing symlinks and non-object JSON.
pub fn read_session_strict(dir: &Path) -> Result<Value> {
    let session_json = dir.join("session.json");
    let meta = fs::symlink_metadata(&session_json).map_err(|err| {
        session_err(
            "invalid_active_session",
            format!("invalid active work session: {err}"),
            2,
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(session_err(
            "invalid_active_session",
            format!(
                "invalid active work session: {} must be a regular file",
                session_json.display()
            ),
            2,
        ));
    }
    let bytes = fs::read(&session_json).map_err(|err| {
        session_err(
            "invalid_active_session",
            format!("invalid active work session: {err}"),
            2,
        )
    })?;
    let payload = json::parse_bytes(&bytes).map_err(|err| {
        session_err(
            "invalid_active_session",
            format!("invalid active work session: {err}"),
            2,
        )
    })?;
    if payload.as_object().is_none() {
        return Err(session_err(
            "invalid_active_session",
            "invalid active work session: session.json must contain an object",
            2,
        ));
    }
    Ok(payload)
}

/// Inputs for [`start_session`].
#[derive(Debug, Clone)]
pub struct StartSessionArgs {
    pub title: Option<String>,
    pub force: bool,
    pub now: Timestamp,
    pub start_snapshot: Value,
    pub harness_session: Option<Value>,
    pub task_snapshot: Option<Value>,
}

/// Result of [`start_session`].
#[derive(Debug, Clone)]
pub struct StartedSession {
    pub id: String,
    pub dir: PathBuf,
    pub payload: Value,
}

/// Start a new active work session under `.brigade/work/`.
pub fn start_session(workspace: &Workspace, args: StartSessionArgs) -> Result<StartedSession> {
    let work_root = ensure_confined_work_root(workspace)?;
    let _lock = acquire_session_lock(workspace)?;
    let current = workspace.current_path();
    match fs::symlink_metadata(&current) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(session_err(
                "invalid_pointer",
                format!("cannot inspect {}: {err}", current.display()),
                2,
            ));
        }
        Ok(meta) => {
            if !args.force {
                if !meta.file_type().is_symlink() && meta.file_type().is_file() {
                    if let Ok(text) = fs::read_to_string(&current) {
                        return Err(session_err(
                            "session_already_active",
                            format!("work session already active: {}", py_strip(&text)),
                            2,
                        ));
                    }
                }
                return Err(session_err(
                    "invalid_pointer",
                    format!(
                        "work session pointer already exists and is invalid: {}",
                        current.display()
                    ),
                    2,
                ));
            }
            if meta.is_dir() && !meta.file_type().is_symlink() {
                return Err(session_err(
                    "invalid_pointer",
                    format!(
                        "cannot replace directory at active session pointer: {}",
                        current.display()
                    ),
                    2,
                ));
            }
        }
    }

    let slug = session_slug(args.title.as_deref().unwrap_or("work-session"));
    let session_id = format!("{}-{slug}", args.now.compact());
    let session_dir = work_root.join(&session_id);
    fs::create_dir(&session_dir).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            session_err(
                "session_exists",
                format!(
                    "work session directory already exists: {}",
                    session_dir.display()
                ),
                2,
            )
        } else {
            WorkError::io("create", &session_dir, &err)
        }
    })?;
    struct RemoveCreatedDir {
        path: PathBuf,
        active: bool,
    }
    impl Drop for RemoveCreatedDir {
        fn drop(&mut self) {
            if self.active {
                let _ = fs::remove_dir_all(&self.path);
            }
        }
    }
    let mut created_dir = RemoveCreatedDir {
        path: session_dir.clone(),
        active: true,
    };

    let mut map = Map::new();
    map.insert("id".to_string(), Value::str(session_id.clone()));
    map.insert("title".to_string(), args.title.into());
    map.insert(
        "target".to_string(),
        Value::str(workspace.root().display().to_string()),
    );
    map.insert("status".to_string(), Value::str("active"));
    map.insert("started_at".to_string(), Value::str(args.now.isoformat()));
    map.insert("start".to_string(), args.start_snapshot);
    if let Some(harness) = args.harness_session {
        map.insert("harness_session".to_string(), harness);
    }
    if let Some(task) = args.task_snapshot {
        map.insert("task".to_string(), task);
    }
    let payload = Value::Object(map);

    let session_json = session_dir.join("session.json");
    write_json(&session_json, &payload)
        .map_err(|err| WorkError::io("write", &session_json, &err))?;
    let start_md = session_dir.join("start.md");
    let md_text = render_session_markdown("Brigade Work Session Start", &payload, "start");
    write_text_atomic(&start_md, &md_text)
        .map_err(|err| WorkError::io("write", &start_md, &err))?;
    write_text_atomic(&current, &format!("{session_id}\n"))
        .map_err(|err| WorkError::io("write", &current, &err))?;
    created_dir.active = false;

    Ok(StartedSession {
        id: session_id,
        dir: session_dir,
        payload,
    })
}

/// Result of [`append_note`].
#[derive(Debug, Clone)]
pub struct AppendedNote {
    pub dir: PathBuf,
    pub created_at: String,
    pub text: String,
}

/// Append a timestamped note to the active work session (`session.json` and `notes.md`).
pub fn append_note(workspace: &Workspace, text: &str, now: Timestamp) -> Result<AppendedNote> {
    let rendered = py_strip(text);
    if rendered.is_empty() {
        return Err(session_err("empty_note", "note text is required", 2));
    }
    // Check confinement before taking any lock so we never create `.brigade` on an empty/invalid workspace.
    require_active_session(workspace)?;
    let _lock = acquire_session_lock(workspace)?;
    let session_dir = match inspect_active_pointer(workspace) {
        ActivePointer::Valid { dir, .. } => dir,
        ActivePointer::None => {
            return Err(session_err(
                "no_active_session",
                format!(
                    "no active work session in {}",
                    workspace.work_root().display()
                ),
                1,
            ));
        }
        ActivePointer::Invalid { reason, .. } => {
            return Err(session_err(
                "invalid_active_session",
                format!("invalid active work session: {reason}"),
                2,
            ));
        }
    };

    let mut payload = read_session_strict(&session_dir)?;
    let notes_path = session_dir.join("notes.md");
    check_not_symlink_if_exists(&notes_path)?;
    let existing_notes = match fs::read_to_string(&notes_path) {
        Ok(content) => Some(content),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(WorkError::io("read", &notes_path, &err)),
    };

    let created_at = now.isoformat();
    let entry = object([
        ("created_at", Value::str(created_at.clone())),
        ("text", Value::str(rendered)),
    ]);

    let Some(map) = payload.as_object_mut() else {
        unreachable!("read_session_strict guarantees an object");
    };
    match map.get_mut("notes") {
        Some(Value::Array(notes)) => notes.push(entry),
        Some(_) => {
            return Err(session_err(
                "invalid_active_session",
                "invalid active work session: notes must be a list",
                2,
            ));
        }
        None => {
            map.insert("notes".to_string(), Value::Array(vec![entry]));
        }
    }

    let updated_notes = match &existing_notes {
        None => format!("# Brigade Work Session Notes\n\n## {created_at}\n\n{rendered}\n"),
        Some(existing) if existing.is_empty() => {
            format!("# Brigade Work Session Notes\n\n## {created_at}\n\n{rendered}\n")
        }
        Some(existing) => {
            let mut existing = existing.clone();
            if !existing.ends_with('\n') {
                existing.push('\n');
            }
            existing.push_str(&format!("\n## {created_at}\n\n{rendered}\n"));
            existing
        }
    };
    write_text_atomic(&notes_path, &updated_notes)
        .map_err(|err| WorkError::io("write", &notes_path, &err))?;

    let session_json = session_dir.join("session.json");
    if let Err(err) = write_json(&session_json, &payload) {
        match &existing_notes {
            Some(previous) => {
                let _ = write_text_atomic(&notes_path, previous);
            }
            None => {
                let _ = fs::remove_file(&notes_path);
            }
        }
        return Err(WorkError::io("write", &session_json, &err));
    }

    Ok(AppendedNote {
        dir: session_dir,
        created_at,
        text: rendered.to_string(),
    })
}

/// Inputs for [`end_session`].
#[derive(Debug, Clone)]
pub struct EndSessionArgs {
    pub note: Option<String>,
    pub now: Timestamp,
    pub end_snapshot: Value,
    /// When `Some(inbox)`, write a Memory Handoff file into `inbox` and record its path.
    pub handoff_inbox: Option<PathBuf>,
}

/// Result of [`end_session`].
#[derive(Debug, Clone)]
pub struct EndedSession {
    pub dir: PathBuf,
    pub payload: Value,
    pub handoff: Option<PathBuf>,
}

/// End the active work session, optionally write a handoff, and clear `.brigade/work/current`.
pub fn end_session(workspace: &Workspace, args: EndSessionArgs) -> Result<EndedSession> {
    require_active_session(workspace)?;
    let _lock = acquire_session_lock(workspace)?;
    let session_dir = match inspect_active_pointer(workspace) {
        ActivePointer::Valid { dir, .. } => dir,
        ActivePointer::None => {
            return Err(session_err(
                "no_active_session",
                format!(
                    "no active work session in {}",
                    workspace.work_root().display()
                ),
                1,
            ));
        }
        ActivePointer::Invalid { reason, .. } => {
            return Err(session_err(
                "invalid_active_session",
                format!("invalid active work session: {reason}"),
                2,
            ));
        }
    };

    let mut payload = read_session_strict(&session_dir)?;
    let end_md = session_dir.join("end.md");
    check_not_symlink_if_exists(&end_md)?;
    let end_md_previous = match fs::read(&end_md) {
        Ok(previous) => Some(previous),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(WorkError::io("read", &end_md, &err));
        }
    };
    let current = workspace.current_path();
    check_not_symlink_if_exists(&current)?;

    let Some(map) = payload.as_object_mut() else {
        unreachable!("read_session_strict guarantees an object");
    };
    map.insert("status".to_string(), Value::str("ended"));
    map.insert("ended_at".to_string(), Value::str(args.now.isoformat()));
    map.insert("note".to_string(), args.note.into());
    map.insert("end".to_string(), args.end_snapshot);

    let restore_end_md = || match &end_md_previous {
        Some(previous) => {
            let _ = fs::write(&end_md, previous);
        }
        None => {
            let _ = fs::remove_file(&end_md);
        }
    };

    // Render and write `end.md` first, then any handoff, then `session.json`.
    // Each later step rolls back earlier artifacts if it fails.
    let md_text = render_session_markdown("Brigade Work Session End", &payload, "end");
    if let Err(err) = write_text_atomic(&end_md, &md_text) {
        restore_end_md();
        return Err(WorkError::io("write", &end_md, &err));
    }

    let mut handoff_written = None;
    if let Some(inbox) = args.handoff_inbox {
        let (filename, body) =
            render_work_handoff(workspace.root(), &session_dir, &payload, args.now);
        let handoff_path = inbox.join(filename);
        if let Err(err) = write_text_atomic(&handoff_path, &body) {
            restore_end_md();
            return Err(WorkError::io("write", &handoff_path, &err));
        }
        if let Some(map) = payload.as_object_mut() {
            map.insert(
                "handoff".to_string(),
                Value::str(handoff_path.display().to_string()),
            );
        }
        handoff_written = Some(handoff_path);
    }

    let session_json = session_dir.join("session.json");
    if let Err(err) = write_json(&session_json, &payload) {
        if let Some(ref handoff_path) = handoff_written {
            let _ = fs::remove_file(handoff_path);
        }
        restore_end_md();
        return Err(WorkError::io("write", &session_json, &err));
    }
    fs::remove_file(&current).map_err(|err| WorkError::io("remove", &current, &err))?;
    let _ = fsync_directory(&workspace.work_root());

    Ok(EndedSession {
        dir: session_dir,
        payload,
        handoff: handoff_written,
    })
}

/// Resolve a `SESSION` argument (exact id, unique prefix under `.brigade/work`, or explicit
/// non-symlink directory path) while refusing `..` traversal and symlinks.
pub fn resolve_session_dir(
    workspace: &Workspace,
    session: &str,
    expanded_candidate: &Path,
) -> Result<PathBuf> {
    if session.is_empty() {
        return Err(session_err(
            "session_not_found",
            format!(
                "work session not found: {}",
                workspace.work_root().display()
            ),
            2,
        ));
    }
    if Path::new(session)
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(session_err(
            "invalid_session_path",
            format!("work session path must not traverse parent directories: {session}"),
            2,
        ));
    }

    let root = workspace.root();
    let brigade_dir = root.join(".brigade");
    let brigade_valid = check_confined_dir(&brigade_dir, root, ".brigade")?;
    let work_root = workspace.work_root();
    let work_root_valid = brigade_valid && check_confined_dir(&work_root, root, ".brigade/work")?;

    let mut raw_parts = Path::new(session).components();
    let is_single_normal =
        matches!(raw_parts.next(), Some(Component::Normal(_))) && raw_parts.next().is_none();

    if !is_single_normal {
        if let Ok(relative) = expanded_candidate.strip_prefix(root) {
            let mut cursor = root.to_path_buf();
            for component in relative.components() {
                cursor.push(component.as_os_str());
                let meta = fs::symlink_metadata(&cursor).map_err(|_| {
                    session_err(
                        "session_not_found",
                        format!("work session not found: {}", expanded_candidate.display()),
                        2,
                    )
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(session_err(
                        "session_not_found",
                        format!("work session not found: {}", expanded_candidate.display()),
                        2,
                    ));
                }
            }
        }
        let meta = fs::symlink_metadata(expanded_candidate).map_err(|_| {
            session_err(
                "session_not_found",
                format!("work session not found: {}", expanded_candidate.display()),
                2,
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(session_err(
                "session_not_found",
                format!("work session not found: {}", expanded_candidate.display()),
                2,
            ));
        }
        return Ok(expanded_candidate.to_path_buf());
    }

    // Single normal component: prefer confined `.brigade/work/<session>`, then unique prefix
    // under `.brigade/work`, then explicit existing local directory if present.
    if work_root_valid {
        let direct = work_root.join(session);
        match fs::symlink_metadata(&direct) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(session_err(
                        "session_not_found",
                        format!("work session not found: {}", direct.display()),
                        2,
                    ));
                }
                let root_real = fs::canonicalize(&work_root).map_err(|_| {
                    session_err(
                        "session_not_found",
                        format!("work session not found: {}", direct.display()),
                        2,
                    )
                })?;
                let dir_real = fs::canonicalize(&direct).map_err(|_| {
                    session_err(
                        "session_not_found",
                        format!("work session not found: {}", direct.display()),
                        2,
                    )
                })?;
                if !dir_real.starts_with(&root_real) || dir_real == root_real {
                    return Err(session_err(
                        "session_not_found",
                        format!("work session not found: {}", direct.display()),
                        2,
                    ));
                }
                return Ok(direct);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(session_err(
                    "session_not_found",
                    format!("work session not found: {}", direct.display()),
                    2,
                ));
            }
        }

        // Prefix fallback among confined non-symlink directories under `.brigade/work`.
        if let Ok(entries) = fs::read_dir(&work_root) {
            let mut matches: Vec<PathBuf> = entries
                .flatten()
                .filter(|entry| {
                    let name = entry.file_name();
                    let text = name.to_string_lossy();
                    text != "plans"
                        && text.starts_with(session)
                        && entry
                            .file_type()
                            .is_ok_and(|ft| ft.is_dir() && !ft.is_symlink())
                })
                .map(|entry| entry.path())
                .collect();
            matches.sort();
            if matches.len() == 1 {
                return Ok(matches.remove(0));
            }
            if matches.len() > 1 {
                return Err(session_err(
                    "ambiguous_session",
                    format!("ambiguous work session prefix: {session}"),
                    2,
                ));
            }
        }
    }

    if let Ok(meta) = fs::symlink_metadata(expanded_candidate) {
        if !meta.file_type().is_symlink() && meta.is_dir() {
            return Ok(expanded_candidate.to_path_buf());
        }
    }

    Err(session_err(
        "session_not_found",
        format!(
            "work session not found: {}",
            work_root.join(session).display()
        ),
        2,
    ))
}

fn truthy_str(value: &Value, key: &str) -> Option<String> {
    value.get(key).filter(|v| v.is_truthy()).map(Value::py_str)
}

fn field_or(value: &Value, key: &str, default: &str) -> String {
    value
        .get(key)
        .map_or_else(|| default.to_string(), Value::py_str)
}

fn render_task_markdown(task: Option<&Value>) -> Vec<String> {
    let Some(task) = task.filter(|v| v.as_object().is_some()) else {
        return Vec::new();
    };
    let mut lines = vec![String::new(), "## Task".to_string(), String::new()];
    lines.push(format!("- Task: `{}`", field_or(task, "id", "")));
    if let Some(text) = truthy_str(task, "text") {
        lines.push(format!("- Text: {text}"));
    }
    lines.push(format!("- Source: {}", field_or(task, "source", "")));
    lines.push(format!("- Type: {}", field_or(task, "type", "")));
    lines.push(format!("- Priority: {}", field_or(task, "priority", "")));
    if let Some(template) = truthy_str(task, "template") {
        lines.push(format!("- Template: {template}"));
    }
    if let Some(issue) = task
        .get("issue")
        .filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
    {
        let label = truthy_str(issue, "url")
            .or_else(|| truthy_str(issue, "number"))
            .unwrap_or_else(|| "None".to_string());
        lines.push(format!("- Issue: {label}"));
        if let Some(title) = truthy_str(issue, "title") {
            lines.push(format!("- Issue title: {title}"));
        }
        if let Some(state) = truthy_str(issue, "state") {
            lines.push(format!("- Issue state: {state}"));
        }
    }
    lines.push(String::new());
    lines.push("### Acceptance Criteria".to_string());
    lines.push(String::new());
    match task.get("acceptance").and_then(Value::as_array) {
        Some(items) if !items.is_empty() => {
            for item in items {
                lines.push(format!("- {}", item.py_str()));
            }
        }
        _ => lines.push("- none".to_string()),
    }
    lines
}

/// `_write_session_markdown`: render `start.md` or `end.md`.
pub fn render_session_markdown(title: &str, payload: &Value, key: &str) -> String {
    let snapshot = payload.get(key);
    let git = snapshot.and_then(|s| s.get("git"));
    let dogfood = snapshot.and_then(|s| s.get("dogfood"));

    let mut lines = vec![
        format!("# {title}"),
        String::new(),
        format!("- Session: {}", field_or(payload, "id", "")),
        format!("- Target: {}", field_or(payload, "target", "")),
        format!("- Started: {}", field_or(payload, "started_at", "")),
    ];
    if let Some(ended) = truthy_str(payload, "ended_at") {
        lines.push(format!("- Ended: {ended}"));
    }
    if let Some(session_title) = truthy_str(payload, "title") {
        lines.push(format!("- Title: {session_title}"));
    }
    if let Some(note) = truthy_str(payload, "note") {
        lines.push(format!("- Note: {note}"));
    }
    lines.extend(render_task_markdown(payload.get("task")));

    lines.push(String::new());
    lines.push("## Git".to_string());
    lines.push(String::new());
    if let Some(git_obj) = git.filter(|g| g.get("available").is_some_and(Value::is_truthy)) {
        lines.push(format!("- Branch: {}", field_or(git_obj, "branch", "None")));
        let dirty = git_obj
            .get("dirty_files")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        lines.push(format!("- Dirty files: {}", dirty.len()));
        for item in dirty.iter().take(20) {
            lines.push(format!("  - `{}`", item.py_str()));
        }
    } else {
        lines.push("- unavailable".to_string());
    }

    lines.push(String::new());
    lines.push("## Dogfood".to_string());
    lines.push(String::new());
    let ready = dogfood
        .and_then(|d| d.get("ready"))
        .map_or_else(|| "None".to_string(), Value::py_str);
    lines.push(format!("- Ready: {ready}"));
    if let Some(latest) = dogfood
        .and_then(|d| d.get("latest_run"))
        .filter(|v| v.as_object().is_some())
    {
        lines.push(format!(
            "- Latest run: {} [{}] {}",
            field_or(latest, "started_at", "None"),
            field_or(latest, "status", "None"),
            field_or(latest, "path", "None"),
        ));
    }
    if let Some(next) = dogfood.and_then(|d| truthy_str(d, "next")) {
        lines.push(format!("- Next: {next}"));
    }

    let mut rendered = lines.join("\n");
    rendered.push('\n');
    rendered
}

/// `_write_work_handoff`: build `(filename, markdown_body)` for an ended work session.
pub fn render_work_handoff(
    target: &Path,
    session_dir: &Path,
    payload: &Value,
    now: Timestamp,
) -> (String, String) {
    let ended = truthy_str(payload, "ended_at").unwrap_or_else(|| now.isoformat());
    let digits: String = ended
        .chars()
        .filter(char::is_ascii_digit)
        .take(12)
        .collect();
    let ended_slug = if digits.is_empty() {
        let compact = now.compact().replace('-', "");
        compact.chars().take(12).collect()
    } else {
        digits
    };
    let title = truthy_str(payload, "title")
        .or_else(|| truthy_str(payload, "id"))
        .unwrap_or_else(|| "work-session".to_string());
    let title_slug = session_slug(&title);
    let filename = format!(
        "{ended_slug}-brigade-work-{title_slug}-{}.md",
        &uuid4_hex()[..6]
    );

    let end_snapshot = payload.get("end");
    let git = end_snapshot
        .and_then(|s| s.get("git"))
        .filter(|v| v.as_object().is_some());
    let dogfood = end_snapshot
        .and_then(|s| s.get("dogfood"))
        .filter(|v| v.as_object().is_some());

    let dirty_array = git
        .and_then(|g| g.get("dirty_files"))
        .and_then(Value::as_array);
    let dirty_lines = match dirty_array {
        Some(items) => items
            .iter()
            .take(20)
            .map(|item| format!("  - `{}`", item.py_str()))
            .collect::<Vec<_>>()
            .join("\n"),
        None => "  - unavailable".to_string(),
    };
    let dirty_count = match dirty_array {
        Some(items) => items.len().to_string(),
        None => "unknown".to_string(),
    };
    let branch = match git {
        Some(g) => field_or(g, "branch", "None"),
        None => "unknown".to_string(),
    };

    let latest_line = match dogfood
        .and_then(|d| d.get("latest_run"))
        .filter(|v| v.as_object().is_some())
    {
        Some(latest) => format!(
            "- latest run: `{}` ({})",
            field_or(latest, "path", "None"),
            field_or(latest, "status", "None"),
        ),
        None => "- latest run: none".to_string(),
    };
    let next_line = match dogfood.and_then(|d| truthy_str(d, "next")) {
        Some(next_step) => format!("- next: {next_step}"),
        None => "- next: none extracted".to_string(),
    };

    let note = truthy_str(payload, "note").unwrap_or_default();
    let session_id = field_or(payload, "id", "None");
    let status = field_or(payload, "status", "None");
    let started_at = field_or(payload, "started_at", "None");
    let ended_at = field_or(payload, "ended_at", "None");

    let mut document_content = format!(
        "### Brigade work session: {session_id}\n\
         - target: `{}`\n\
         - session artifacts: `{}`\n\
         - branch: {branch}\n\
         - dirty files: {dirty_count}\n\
         {latest_line}\n\
         {next_line}\n",
        target.display(),
        session_dir.display(),
    );
    if !note.is_empty() {
        document_content.push_str(&format!("- note: {note}\n"));
    }

    let note_fact = if note.is_empty() { "none" } else { &note };
    let body = format!(
        "# Memory Handoff\n\n\
         ## Type\n\n\
         workflow\n\n\
         ## Title\n\n\
         Brigade work session ended: {title_slug}\n\n\
         ## Summary\n\n\
         A Brigade work session was ended and local session artifacts were written. \
         This handoff captures the session path, final git state, latest dogfood run, \
         and extracted next step so the memory owner can route durable workflow context.\n\n\
         ## Durable facts\n\n\
         - session: `{session_id}`\n\
         - target: `{}`\n\
         - session artifacts: `{}`\n\
         - status: {status}\n\
         - started: {started_at}\n\
         - ended: {ended_at}\n\
         - note: {note_fact}\n\
         - branch: {branch}\n\
         - dirty files:\n\
         {dirty_lines}\n\
         {latest_line}\n\
         {next_line}\n\n\
         ## Evidence\n\n\
         - session.json: `{}`\n\
         - start summary: `{}`\n\
         - end summary: `{}`\n\n\
         ## Recommended memory action\n\n\
         no-card\n\n\
         ## Target document\n\n\
         .learnings/LEARNINGS.md\n\n\
         ## Suggested document content\n\n\
         {}\n",
        target.display(),
        session_dir.display(),
        session_dir.join("session.json").display(),
        session_dir.join("start.md").display(),
        session_dir.join("end.md").display(),
        document_content.trim(),
    );

    (filename, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_slug_matches_python() {
        assert_eq!(session_slug("Build Work Loop"), "build-work-loop");
        assert_eq!(session_slug("  ---!!!  "), "work-session");
        assert_eq!(session_slug("A/B_C 123"), "a-b-c-123");
        let long = "a".repeat(60);
        assert_eq!(session_slug(&long).len(), 48);
        let boundary = format!("{} b", "a".repeat(47));
        assert_eq!(session_slug(&boundary), "a".repeat(47));
    }

    #[test]
    fn parse_since_matches_python() {
        let ts = parse_since("2026-05-26").unwrap();
        assert_eq!(ts.isoformat(), "2026-05-26T00:00:00+00:00");
        for bad in ["05-26-2026", "2026-5-6", "2026-02-30", "yesterday", ""] {
            let err = parse_since(bad).unwrap_err();
            assert_eq!(err.exit_code, 2, "{bad}");
            assert_eq!(err.message, "--since must use YYYY-MM-DD", "{bad}");
        }
    }

    #[test]
    fn claude_session_fingerprint_follows_precedence() {
        let explicit = claude_session_fingerprint_from_env(|key| match key {
            "BRIGADE_CLAUDE_SESSION" => Some("0123456789abcdef".to_string()),
            "BRIGADE_RUN_ID" => Some("run-1".to_string()),
            _ => None,
        });
        assert_eq!(explicit.as_deref(), Some("0123456789abcdef"));

        let bad_explicit = claude_session_fingerprint_from_env(|key| match key {
            "BRIGADE_CLAUDE_SESSION" => Some("not-hex".to_string()),
            "CLAUDE_CODE_SESSION_ID" => Some("sess-1".to_string()),
            _ => None,
        });
        assert_eq!(bad_explicit, None);

        let worker = claude_session_fingerprint_from_env(|key| match key {
            "BRIGADE_RUN_ID" => Some("run-1".to_string()),
            "CLAUDE_CODE_SESSION_ID" => Some("sess-1".to_string()),
            _ => None,
        });
        assert_eq!(worker, None);

        let native = claude_session_fingerprint_from_env(|key| match key {
            "CLAUDE_CODE_SESSION_ID" => Some("sess-1".to_string()),
            _ => None,
        });
        assert_eq!(native.as_deref().map(str::len), Some(16));

        let disagree = claude_session_fingerprint_from_env(|key| match key {
            "CLAUDE_CODE_SESSION_ID" => Some("sess-1".to_string()),
            "BRIGADE_AGENT_SESSION" => Some("ffffffffffffffff".to_string()),
            _ => None,
        });
        assert_eq!(disagree, None);

        let ambient_only = claude_session_fingerprint_from_env(|key| match key {
            "BRIGADE_AGENT_SESSION" => Some("0123456789abcdef".to_string()),
            _ => None,
        });
        assert_eq!(ambient_only, None);
    }
}
