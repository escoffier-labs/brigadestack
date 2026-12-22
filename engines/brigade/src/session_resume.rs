//! Pointers to resumable local harness sessions.
//!
//! Mirrors `src/brigade/work_cmd/session_resume.py`: only the bounded metadata record at the
//! start of a transcript is read. Conversation events are neither read nor reported.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use brigade_memory::fsio::{posix_relative, resolve};
use brigade_work::json::{self, Value, object, py_strip, shlex_quote};

use crate::commands::expand_user;

const MAX_HEADER_BYTES: u64 = 64 * 1024;

/// The newest local session that ran in one target.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SessionResume {
    pub harness: &'static str,
    pub session_id: String,
    /// The transcript, relative to the home directory.
    pub relative: String,
}

impl SessionResume {
    pub fn to_json(&self) -> Value {
        let session = shlex_quote(&self.session_id);
        let command = match self.harness {
            "claude" => format!("claude --resume {session}"),
            _ => format!("codex resume {session}"),
        };
        object([
            ("harness", Value::str(self.harness)),
            ("session_id", Value::str(self.session_id.clone())),
            ("command", Value::str(command)),
            ("metadata", Value::str(format!("~/{}", self.relative))),
        ])
    }
}

fn header(path: &Path) -> Option<Value> {
    let mut line = Vec::new();
    BufReader::new(File::open(path).ok()?.take(MAX_HEADER_BYTES + 1))
        .read_until(b'\n', &mut line)
        .ok()?;
    if line.is_empty() || line.len() as u64 > MAX_HEADER_BYTES {
        return None;
    }
    json::parse_bytes(&line).ok()
}

/// The session id and working directory a transcript header names.
fn metadata(harness: &str, header: &Value) -> Option<(String, String)> {
    let source = if harness == "codex" {
        if header.get("type")?.as_str() != Some("session_meta") {
            return None;
        }
        header.get("payload")?
    } else {
        header
    };
    let session_id = ["sessionId", "session_id", "id"]
        .into_iter()
        .filter_map(|key| source.get(key))
        .find(|value| value.is_truthy())?
        .as_str()?;
    let cwd = source.get("cwd")?.as_str()?;
    let session_id = py_strip(session_id);
    (!session_id.is_empty() && !py_strip(cwd).is_empty())
        .then(|| (session_id.to_string(), cwd.to_string()))
}

/// Every `*.jsonl` file under `root`. Linked directories below `root` are not entered.
fn transcripts(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(path);
            } else if path.extension().is_some_and(|ext| ext == "jsonl") && path.is_file() {
                found.push(path);
            }
        }
    }
    found
}

/// The newest matching session under the user's home for `target`, a resolved directory.
pub(crate) fn find_session_resume(target: &Path) -> Option<SessionResume> {
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|value| !value.is_empty()))?;
    let home = resolve(&expand_user(Path::new(&home)));
    find_in_home(target, &home)
}

fn find_in_home(target: &Path, home: &Path) -> Option<SessionResume> {
    let roots = [
        ("claude", ".claude/projects"),
        ("codex", ".codex/sessions"),
        ("codex", ".codex/archived_sessions"),
    ];
    let mut newest: Option<(SystemTime, SessionResume)> = None;
    for (harness, root) in roots {
        for path in transcripts(&home.join(root)) {
            let Some((session_id, cwd)) =
                header(&path).and_then(|header| metadata(harness, &header))
            else {
                continue;
            };
            if resolve(&expand_user(Path::new(&cwd))) != target {
                continue;
            }
            let modified = fs::metadata(&path).and_then(|meta| meta.modified());
            let (Ok(modified), Some(relative)) = (modified, posix_relative(&resolve(&path), home))
            else {
                continue;
            };
            if newest.as_ref().is_none_or(|(best, resume)| {
                (modified, relative.as_str()) > (*best, resume.relative.as_str())
            }) {
                let resume = SessionResume {
                    harness,
                    session_id,
                    relative,
                };
                newest = Some((modified, resume));
            }
        }
    }
    newest.map(|(_, resume)| resume)
}
