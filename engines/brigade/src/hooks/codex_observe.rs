//! Project hook installation and removal for Codex observe mode.
//!
//! Mirrors `install_codex_observe_hooks`, `remove_codex_observe_hooks`, and
//! `codex_observe_hooks_installed` in `src/brigade/codex_observe_hooks.py`. A changed document is
//! rewritten as sorted, indented JSON, where Python splices the original text.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use brigade_memory::fsio::{expand_user, resolve};
use brigade_memory::pyjson::{self, Style};
use brigade_work::json::shlex_quote;
use serde_json::{Map, Value, json};

use crate::hooks::paths::{is_operator_home, operator_home, resolved_path};

pub const CODEX_HOOK_COMMAND: &str =
    "brigade work presence-hook --harness codex --stdin --context codex-observe";
pub const CODEX_POST_TOOL_MATCHER: &str = "^(Bash|apply_patch)$";

const OBSERVE_EVENTS: [&str; 3] = ["PostToolUse", "Stop", "UserPromptSubmit"];
const MAX_HOOKS_BYTES: u64 = 1_048_576;
const CODEX_RECONCILE_ERROR: &str =
    "unable to reconcile Codex observe hooks; check .codex/hooks.json";
const CODEX_USER_LEVEL_ERROR: &str = "refusing to install project hooks in the Codex user-level hooks file; choose a project directory";

/// `.codex/hooks.json` as read, or an empty document when it does not exist.
struct HooksFile {
    text: String,
    mode: u32,
    #[cfg(unix)]
    held_dir: Option<fs::File>,
}

impl HooksFile {
    fn missing() -> Self {
        Self {
            text: "{}".to_string(),
            mode: 0o600,
            #[cfg(unix)]
            held_dir: None,
        }
    }
}

fn pinned_handler(resolved: &Path) -> Value {
    let command = format!(
        "{CODEX_HOOK_COMMAND} --target {}",
        shlex_quote(&resolved.to_string_lossy())
    );
    json!({"type": "command", "command": command, "async": true})
}

fn expected_entry(event: &str, handler: &Value) -> Value {
    if event == "PostToolUse" {
        json!({"matcher": CODEX_POST_TOOL_MATCHER, "hooks": [handler]})
    } else {
        json!({"hooks": [handler]})
    }
}

/// Parse a hooks document, refusing any shape Codex would not accept.
fn parse_document(text: &str) -> Option<Map<String, Value>> {
    let Ok(Value::Object(doc)) = serde_json::from_str::<Value>(text) else {
        return None;
    };
    if let Some(hooks) = doc.get("hooks") {
        let valid = hooks.as_object()?.values().all(|groups| {
            groups
                .as_array()
                .is_some_and(|entries| entries.iter().all(Value::is_object))
        });
        if !valid {
            return None;
        }
    }
    Some(doc)
}

/// The document with Brigade's observe handlers added or removed, or `None` when unchanged.
fn reconciled_document(
    doc: &Map<String, Value>,
    resolved: &Path,
    install: bool,
) -> Option<Map<String, Value>> {
    let pinned = pinned_handler(resolved);
    let legacy = json!({"type": "command", "command": CODEX_HOOK_COMMAND, "async": true});
    let mut updated = doc.clone();
    if install {
        updated
            .entry("hooks")
            .or_insert_with(|| Value::Object(Map::new()));
    }
    let hooks = updated.get_mut("hooks").and_then(Value::as_object_mut)?;
    for event in OBSERVE_EVENTS {
        let expected = expected_entry(event, &pinned);
        let mut entries = Vec::new();
        for entry in hooks
            .get(event)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let handlers = entry.get("hooks").and_then(Value::as_array);
            let Some(handlers) = handlers.filter(|_| !(install && *entry == expected)) else {
                entries.push(entry.clone());
                continue;
            };
            let remaining: Vec<Value> = handlers
                .iter()
                .filter(|handler| **handler != pinned && **handler != legacy)
                .cloned()
                .collect();
            if remaining.len() == handlers.len() {
                entries.push(entry.clone());
            } else if !remaining.is_empty() {
                let mut next = entry.clone();
                next["hooks"] = Value::Array(remaining);
                entries.push(next);
            }
        }
        if install && !entries.contains(&expected) {
            entries.push(expected);
        }
        if hooks.contains_key(event) || !entries.is_empty() {
            hooks.insert(event.to_string(), Value::Array(entries));
        }
    }
    (updated != *doc).then_some(updated)
}

/// Read `.codex/hooks.json` through held no-follow descriptors, bounded to 1 MiB.
#[cfg(unix)]
fn read_hooks(resolved: &Path) -> io::Result<HooksFile> {
    use crate::hooks::unix_io::{
        O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, open_child, open_directory_nofollow,
    };
    use std::os::unix::fs::PermissionsExt;

    let dir = match open_directory_nofollow(&resolved.join(".codex")) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(HooksFile::missing()),
        Err(err) => return Err(err),
    };
    let file = match open_child(
        &dir,
        "hooks.json",
        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        0,
    ) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(HooksFile {
                text: "{}".to_string(),
                mode: 0o600,
                held_dir: Some(dir),
            });
        }
        Err(err) => return Err(err),
    };
    let mode = file.metadata()?.permissions().mode() & 0o777;
    let text = read_bounded_text(file)?;
    Ok(HooksFile {
        text,
        mode,
        held_dir: Some(dir),
    })
}

#[cfg(not(unix))]
fn read_hooks(resolved: &Path) -> io::Result<HooksFile> {
    let dir = resolved.join(".codex");
    match fs::symlink_metadata(&dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::other("symlinked or non-directory .codex"));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(HooksFile::missing()),
        Err(err) => return Err(err),
    }
    let path = dir.join("hooks.json");
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(HooksFile::missing()),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(io::Error::other("symlinked hooks"));
    }
    let file = fs::File::open(&path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(io::Error::other("not a regular hooks file"));
    }
    let text = read_bounded_text(file)?;
    Ok(HooksFile { text, mode: 0o600 })
}

fn read_bounded_text(file: fs::File) -> io::Result<String> {
    use std::io::Read;

    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_HOOKS_BYTES {
        return Err(io::Error::other("not a bounded regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_HOOKS_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_HOOKS_BYTES {
        return Err(io::Error::other("oversized hooks"));
    }
    String::from_utf8(bytes).map_err(io::Error::other)
}

/// Create `<target>/.codex` when absent. An existing entry is left for the no-follow open to judge.
fn ensure_codex_dir(resolved: &Path) -> io::Result<()> {
    let dir = resolved.join(".codex");
    #[cfg(unix)]
    let created = {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(dir)
    };
    #[cfg(not(unix))]
    let created = fs::create_dir(dir);
    match created {
        Err(err) if err.kind() != io::ErrorKind::AlreadyExists => Err(err),
        _ => Ok(()),
    }
}

#[cfg(unix)]
fn write_hooks(
    resolved: &Path,
    held_dir: Option<fs::File>,
    rendered: &str,
    mode: u32,
) -> io::Result<()> {
    use crate::hooks::unix_io::{open_directory_nofollow, replace_file_atomic};

    let dir = match held_dir {
        Some(dir) => dir,
        None => open_directory_nofollow(&resolved.join(".codex"))?,
    };
    replace_file_atomic(&dir, "hooks.json", rendered.as_bytes(), mode)
}

#[cfg(not(unix))]
fn write_hooks(
    resolved: &Path,
    _held_dir: Option<fs::File>,
    rendered: &str,
    _mode: u32,
) -> io::Result<()> {
    let dir = resolved.join(".codex");
    let dir_meta = fs::symlink_metadata(&dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(io::Error::other("symlinked or non-directory .codex"));
    }
    let path = dir.join("hooks.json");
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(io::Error::other("symlinked hooks"));
        }
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    crate::hooks::install::write_text_atomic(&path, rendered)
}

fn reconcile(target: &Path, install: bool) -> Option<String> {
    let resolved = resolved_path(target).unwrap_or_else(|| expand_user(target));
    let result = (|| -> io::Result<()> {
        #[allow(unused_mut)]
        let mut current = read_hooks(&resolved)?;
        let doc = parse_document(&current.text).ok_or(io::ErrorKind::InvalidData)?;
        let Some(updated) = reconciled_document(&doc, &resolved, install) else {
            return Ok(());
        };
        #[cfg(unix)]
        let need_create = install && current.held_dir.is_none();
        #[cfg(unix)]
        let held_dir = current.held_dir.take();
        #[cfg(not(unix))]
        let need_create = install;
        #[cfg(not(unix))]
        let held_dir: Option<fs::File> = None;
        if need_create {
            ensure_codex_dir(&resolved)?;
        }
        let rendered = pyjson::dumps(&Value::Object(updated), Style::Indent2) + "\n";
        write_hooks(&resolved, held_dir, &rendered, current.mode)
    })();
    result.err().map(|_| CODEX_RECONCILE_ERROR.to_string())
}

fn is_codex_user_level(target: &Path) -> bool {
    let codex_home = std::env::var_os("CODEX_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| operator_home().map(|home| home.join(".codex")));
    let is_codex_home = codex_home
        .is_some_and(|home| resolved_path(&home) == Some(resolve(&target.join(".codex"))));
    is_codex_home || is_operator_home(target)
}

/// Add Brigade's observe hooks to `<target>/.codex/hooks.json`; returns a warning on refusal.
pub fn install_codex_observe_hooks(target: &Path) -> Option<String> {
    if is_codex_user_level(target) {
        return Some(CODEX_USER_LEVEL_ERROR.to_string());
    }
    reconcile(target, true)
}

/// Remove Brigade-owned observe hooks from `<target>/.codex/hooks.json` if present.
pub fn remove_codex_observe_hooks(target: &Path) -> Option<String> {
    reconcile(target, false)
}

/// True when every observe event carries Brigade's exact pinned entry.
pub fn codex_observe_hooks_installed(target: &Path) -> bool {
    let Some(resolved) = resolved_path(target) else {
        return false;
    };
    let Some(doc) = read_hooks(&resolved)
        .ok()
        .and_then(|file| parse_document(&file.text))
    else {
        return false;
    };
    let pinned = pinned_handler(&resolved);
    OBSERVE_EVENTS.iter().all(|event| {
        doc.get("hooks")
            .and_then(|hooks| hooks.get(event))
            .and_then(Value::as_array)
            .is_some_and(|entries| entries.contains(&expected_entry(event, &pinned)))
    })
}
