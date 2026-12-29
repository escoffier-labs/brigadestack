use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoveredSource {
    pub source_kind: String,
    pub root: String,
    pub exists: bool,
    pub count: usize,
    pub status: String,
}

fn non_empty_env(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.is_empty())
}

fn resolve_home() -> String {
    #[cfg(windows)]
    {
        non_empty_env("HOME")
            .or_else(|| non_empty_env("USERPROFILE"))
            .unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        non_empty_env("HOME").unwrap_or_default()
    }
}

fn cursor_default_root(
    home: &str,
    xdg_config_home: Option<&str>,
    app_data: Option<&str>,
) -> PathBuf {
    let home_path = Path::new(home);
    #[cfg(target_os = "macos")]
    {
        let _ = (xdg_config_home, app_data);
        home_path
            .join("Library")
            .join("Application Support")
            .join("Cursor")
            .join("User")
    }
    #[cfg(target_os = "windows")]
    {
        let _ = xdg_config_home;
        let base = match app_data.filter(|s| !s.trim().is_empty()) {
            Some(v) => PathBuf::from(v.trim()),
            None => home_path.join("AppData").join("Roaming"),
        };
        base.join("Cursor").join("User")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = app_data;
        match xdg_config_home.filter(|s| !s.trim().is_empty()) {
            Some(v) => PathBuf::from(v.trim()).join("Cursor").join("User"),
            None => home_path.join(".config").join("Cursor").join("User"),
        }
    }
}

pub fn discover_sources() -> Vec<DiscoveredSource> {
    let home = resolve_home();
    let xdg_config = non_empty_env("XDG_CONFIG_HOME");
    let app_data = non_empty_env("APPDATA");
    discover_sources_with(&home, xdg_config.as_deref(), app_data.as_deref())
}

pub fn discover_sources_with(
    home: &str,
    xdg_config_home: Option<&str>,
    app_data: Option<&str>,
) -> Vec<DiscoveredSource> {
    let home_path = Path::new(home);
    let candidates: [(&str, PathBuf, &str); 9] = [
        (
            "codex",
            home_path.join(".codex").join("sessions"),
            "native-jsonl",
        ),
        (
            "openclaw",
            home_path.join(".openclaw").join("agents"),
            "native-jsonl",
        ),
        (
            "claude",
            home_path.join(".claude").join("projects"),
            "native-jsonl",
        ),
        (
            "pi",
            home_path.join(".pi").join("agent").join("sessions"),
            "native-jsonl",
        ),
        (
            "hermes",
            home_path.join(".hermes").join("sessions"),
            "native-json",
        ),
        (
            "opencode",
            home_path.join(".local").join("share").join("opencode"),
            "native-json",
        ),
        (
            "cursor",
            cursor_default_root(home, xdg_config_home, app_data),
            "native-cursor",
        ),
        (
            "grok",
            home_path.join(".grok").join("sessions"),
            "native-jsonl",
        ),
        (
            "antigravity",
            home_path
                .join(".gemini")
                .join("antigravity-cli")
                .join("brain"),
            "native-jsonl",
        ),
    ];

    let mut out = Vec::with_capacity(candidates.len());
    for (kind, root_buf, status) in candidates {
        let root_str = root_buf.to_string_lossy().into_owned();
        let mut exists = false;
        let mut count = 0usize;
        if !root_str.is_empty() && fs::metadata(&root_buf).is_ok() {
            exists = true;
            count = match kind {
                "cursor" => count_cursor_sessions(&root_buf),
                "grok" => count_grok_sessions(&root_buf),
                "antigravity" => count_antigravity_sessions(&root_buf),
                "opencode" => count_opencode_exports(&root_buf),
                "codex" => list_jsonl_files(&root_buf, codex_include).len(),
                "hermes" => list_jsonl_files(&root_buf, hermes_include).len(),
                _ => list_jsonl_files(&root_buf, default_include).len(),
            };
        }
        out.push(DiscoveredSource {
            source_kind: kind.to_string(),
            root: root_str,
            exists,
            count,
            status: status.to_string(),
        });
    }
    out
}

fn logical_jsonl_path(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s.to_ascii_lowercase().ends_with(".jsonl.zst") {
        let trimmed = &s[..s.len() - ".zst".len()];
        PathBuf::from(trimmed)
    } else {
        path.to_path_buf()
    }
}

fn default_include(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    if !name.ends_with(".jsonl") {
        return false;
    }
    if name.contains("backup") || name.contains(".bak") || name.contains("deleted") {
        return false;
    }
    if name.ends_with(".metadata.jsonl") || name.ends_with(".sidecar.jsonl") {
        return false;
    }
    true
}

fn codex_include(path: &Path) -> bool {
    default_include(&logical_jsonl_path(path))
}

fn hermes_include(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    if name.contains("backup") || name.contains(".bak") || name.contains("deleted") {
        return false;
    }
    if name.starts_with("request_dump_") {
        return false;
    }
    if name.starts_with("session_") && name.ends_with(".json") {
        return true;
    }
    if name == "trajectory_samples.jsonl"
        || name == "failed_trajectories.jsonl"
        || (name.contains("trajectory") && name.ends_with(".jsonl"))
    {
        return true;
    }
    name.ends_with(".jsonl")
        && !name.ends_with(".metadata.jsonl")
        && !name.ends_with(".sidecar.jsonl")
}

fn walk_jsonl_dir(dir: &Path, include: fn(&Path) -> bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();
    for path in children {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "skills-prompts" | "deleted" | "backup" | "backups"
                ) {
                    continue;
                }
            }
            walk_jsonl_dir(&path, include, out);
        } else if include(&path) {
            out.push(path);
        }
    }
}

fn list_jsonl_files(root: &Path, include: fn(&Path) -> bool) -> Vec<PathBuf> {
    let Ok(meta) = fs::metadata(root) else {
        return Vec::new();
    };
    let mut raw = Vec::new();
    if !meta.is_dir() {
        if include(root) {
            raw.push(root.to_path_buf());
        }
    } else {
        walk_jsonl_dir(root, include, &mut raw);
    }

    let mut selected = HashSet::with_capacity(raw.len());
    for mut path in raw {
        let plain = logical_jsonl_path(&path);
        if plain != path && include(&plain) {
            if let Ok(plain_meta) = fs::metadata(&plain) {
                if !plain_meta.is_dir() {
                    path = plain;
                }
            }
        }
        selected.insert(path);
    }
    let mut files: Vec<PathBuf> = selected.into_iter().collect();
    files.sort();
    files
}

fn is_ignored_opencode_path(path: &Path) -> bool {
    path.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.eq_ignore_ascii_case("session_diff"))
    })
}

fn walk_opencode_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();
    for path in children {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "backup" | "backups" | "deleted" | "session_diff"
                ) {
                    continue;
                }
            }
            walk_opencode_dir(&path, out);
        } else {
            if is_ignored_opencode_path(&path) {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if lower.contains("backup") || lower.contains(".bak") || lower.contains("deleted") {
                continue;
            }
            if lower.ends_with(".json") || lower.ends_with(".jsonl") {
                out.push(path);
            }
        }
    }
}

fn count_opencode_exports(root: &Path) -> usize {
    let Ok(meta) = fs::metadata(root) else {
        return 0;
    };
    if !meta.is_dir() {
        return usize::from(!is_ignored_opencode_path(root));
    }
    let mut out = Vec::new();
    walk_opencode_dir(root, &mut out);
    out.len()
}

fn count_conversation_rows(db_path: &Path) -> usize {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = Connection::open_with_flags(db_path, flags) else {
        return 0;
    };
    let _ = conn.busy_timeout(std::time::Duration::from_millis(250));
    let _ = conn.execute_batch("PRAGMA query_only = ON;");
    let count: Result<i64, _> =
        conn.query_row("select count(*) from conversations", [], |row| row.get(0));
    count
        .ok()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0)
}

fn count_cursor_sessions(root: &Path) -> usize {
    let Ok(meta) = fs::metadata(root) else {
        return 0;
    };
    if !meta.is_dir() {
        if root.file_name().and_then(|n| n.to_str()) != Some("conversation-search.db") {
            return 0;
        }
        return count_conversation_rows(root);
    }

    let mut count = 0usize;
    let db_path = root.join("globalStorage").join("conversation-search.db");
    if db_path.exists() {
        count += count_conversation_rows(&db_path);
    }
    if root.join("prompt_history.json").exists() {
        count += 1;
    }
    for sub in ["chats", "acp-sessions"] {
        let Ok(entries) = fs::read_dir(root.join(sub)) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                count += 1;
            }
        }
    }
    count
}

fn walk_grok_dir(dir: &Path, session_dirs: &mut HashSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_grok_dir(&path, session_dirs);
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name == "summary.json" || name == "chat_history.jsonl" {
                if let Some(parent) = path.parent() {
                    session_dirs.insert(parent.to_path_buf());
                }
            }
        }
    }
}

fn count_grok_sessions(root: &Path) -> usize {
    let Ok(meta) = fs::metadata(root) else {
        return 0;
    };
    let mut dirs = HashSet::new();
    if !meta.is_dir() {
        if let Some(name) = root.file_name().and_then(|n| n.to_str()) {
            if name == "summary.json" || name == "chat_history.jsonl" {
                if let Some(parent) = root.parent() {
                    dirs.insert(parent.to_path_buf());
                }
            }
        }
    } else {
        walk_grok_dir(root, &mut dirs);
    }
    dirs.len()
}

fn is_uuid_v4_like_lowercase(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

fn no_symlinks_regular_file(root: &Path, parts: &[&str]) -> bool {
    let mut cur = root.to_path_buf();
    let mut last_meta = None;
    for part in parts {
        cur.push(part);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        last_meta = Some(meta);
    }
    last_meta.is_some_and(|m| m.file_type().is_file())
}

fn count_antigravity_sessions(root: &Path) -> usize {
    let Ok(root_meta) = fs::symlink_metadata(root) else {
        return 0;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(id) = name.to_str() else {
            continue;
        };
        if !is_uuid_v4_like_lowercase(id) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        if no_symlinks_regular_file(
            root,
            &[id, ".system_generated", "logs", "transcript_full.jsonl"],
        ) || no_symlinks_regular_file(
            root,
            &[id, ".system_generated", "logs", "transcript.jsonl"],
        ) {
            count += 1;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_matcher_checks_lowercase_hex_and_hyphens() {
        assert!(is_uuid_v4_like_lowercase(
            "00000000-0000-4000-8000-000000000001"
        ));
        assert!(!is_uuid_v4_like_lowercase(
            "00000000-0000-4000-8000-00000000000A"
        ));
        assert!(!is_uuid_v4_like_lowercase("not-a-uuid"));
    }

    #[test]
    fn default_and_hermes_include_filters_match_go() {
        assert!(default_include(Path::new("session.jsonl")));
        assert!(!default_include(Path::new("session.backup.jsonl")));
        assert!(!default_include(Path::new("session.metadata.jsonl")));
        assert!(!default_include(Path::new("session.sidecar.jsonl")));
        assert!(codex_include(Path::new("rollout.jsonl.zst")));
        assert!(hermes_include(Path::new("session_demo.json")));
        assert!(hermes_include(Path::new("trajectory_samples.jsonl")));
        assert!(!hermes_include(Path::new("request_dump_1.jsonl")));
    }
}
