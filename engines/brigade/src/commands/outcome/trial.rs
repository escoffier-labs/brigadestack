//! Shared fail-closed verify-receipt trial eligibility projection.
//!
//! Full Rust parity port of Python `src/brigade/verify_trial.py` (`project_trial`),
//! `src/brigade/verify_manifest.py` (`path_in_manifest_scope`),
//! `src/brigade/git_status_snapshot.py`, and `src/brigade/generated_patch_quarantine.py`.
//!
//! Used by `outcome backfill scorecard`, `outcome reconcile`, `doctor/work_loop.rs`,
//! and `operator.rs` (via `doctor::receipt_is_scorecard_eligible`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use brigade_memory::pyjson::{self, Style};
use brigade_verify_engine::sha256_hex;
use brigade_work::clock::Timestamp;
use serde_json::{Map, Value, json};

use crate::commands::work_verify_lifecycle::{canonical_json_digest, sha256_bytes_hex};
use crate::commands::work_verify_manifest::{
    VerifyManifest, manifest_payload_sha256, manifest_source_path, owned_delta_sha256,
    resolve_manifest, subject_hash_for_path,
};
use crate::commands::work_verify_run::PlannedInput;

const HOOK_PRODUCER_PREFIX: &str = "claude-hook:";
const HOOK_MAX_DIRTY_LINES: usize = 512;
const HOOK_MAX_DIRTY_LINE_CHARS: usize = 1024;
const HOOK_MAX_STATE_BYTES: u64 = 1024 * 1024;
const HOOK_BASH_MARKER_LIFETIME_MICROS: i64 = 3_600 * 1_000_000;
const HOOK_MTIME_SLACK_MICROS: i64 = 2 * 1_000_000;
const QUARANTINE_SCHEMA: &str = "brigade.generated_patch_quarantine.v1";
const QUARANTINE_SCHEMA_VERSION: i64 = 1;
const STATUS_FORMAT: &str = "z1";

const PATCH_HEADER_PATH_PREFIXES: &[&str] = &[
    "--- ",
    "+++ ",
    "rename from ",
    "rename to ",
    "copy from ",
    "copy to ",
];

const KNOWN_MANIFEST_ERROR_REASONS: &[&str] = &[
    "unresolved_default_branch",
    "no_merge_base",
    "manifest_not_on_default_branch",
    "manifest_not_regular_file",
    "manifest_too_large",
    "manifest_invalid_utf8_json",
    "manifest_invalid_json",
    "manifest_blob_unreadable",
    "manifest_base_unreadable",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrialProjection {
    pub eligible: bool,
    pub reason: String,
    pub attributed: bool,
    pub infrastructure_excluded: bool,
    pub attestation: &'static str,
}

impl TrialProjection {
    fn ineligible(reason: impl Into<String>, attributed: bool) -> Self {
        Self {
            eligible: false,
            reason: reason.into(),
            attributed,
            infrastructure_excluded: false,
            attestation: "local",
        }
    }

    fn infrastructure_ineligible() -> Self {
        Self {
            eligible: false,
            reason: "failure_taxonomy_infrastructure".to_string(),
            attributed: true,
            infrastructure_excluded: true,
            attestation: "local",
        }
    }

    fn ok() -> Self {
        Self {
            eligible: true,
            reason: "eligible".to_string(),
            attributed: true,
            infrastructure_excluded: false,
            attestation: "local",
        }
    }
}

fn non_empty_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Extract the 16-lowercase-hex fingerprint from `claude-hook:<fingerprint>`.
pub(crate) fn fingerprint_from_producer_id(session_id: &str) -> Option<&str> {
    let fp = session_id.strip_prefix(HOOK_PRODUCER_PREFIX)?;
    if fp.len() == 16
        && fp
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Some(fp)
    } else {
        None
    }
}

fn session_key(session_id: &str) -> &str {
    fingerprint_from_producer_id(session_id).unwrap_or(session_id)
}

fn same_session(producer_session: &str, verifier_session: &str) -> bool {
    if producer_session.is_empty() || verifier_session.is_empty() {
        return false;
    }
    session_key(producer_session) == session_key(verifier_session)
}

// ---------------------------------------------------------------------------
// Patch changed paths & manifest scope_globs evaluator
// ---------------------------------------------------------------------------

fn unquote_patch_path(token: &str) -> String {
    let token = token.trim_end_matches('\t');
    if !(token.len() >= 2 && token.starts_with('"') && token.ends_with('"')) {
        return token.to_string();
    }
    let body = &token[1..token.len() - 1];
    let bytes = body.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' || i + 1 >= bytes.len() {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        if i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val = ((bytes[i + 1] - b'0') as u16) * 64
                + ((bytes[i + 2] - b'0') as u16) * 8
                + ((bytes[i + 3] - b'0') as u16);
            out.push((val & 0xFF) as u8);
            i += 4;
            continue;
        }
        let escaped = match bytes[i + 1] {
            b'a' => Some(7u8),
            b'b' => Some(8u8),
            b't' => Some(9u8),
            b'n' => Some(10u8),
            b'v' => Some(11u8),
            b'f' => Some(12u8),
            b'r' => Some(13u8),
            b'"' => Some(34u8),
            b'\\' => Some(92u8),
            _ => None,
        };
        if let Some(b) = escaped {
            out.push(b);
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn header_path(line: &str, prefix: &str) -> Option<String> {
    let mut token = unquote_patch_path(&line[prefix.len()..]);
    if token == "/dev/null" {
        return None;
    }
    if (prefix == "--- " || prefix == "+++ ")
        && (token.starts_with("a/") || token.starts_with("b/"))
    {
        token = token[2..].to_string();
    }
    if token.is_empty() { None } else { Some(token) }
}

fn diff_git_symmetric_path(line: &str) -> Option<String> {
    let rest = line.strip_prefix("diff --git ")?.trim_end_matches('\n');
    let (left, right) = if rest.starts_with('"') {
        let (l, r) = rest.split_once("\" \"")?;
        (
            unquote_patch_path(&format!("{l}\"")),
            unquote_patch_path(&format!("\"{r}")),
        )
    } else {
        if rest.len() % 2 == 0 {
            return None;
        }
        let half = rest.len() / 2;
        if rest.as_bytes().get(half) != Some(&b' ') {
            return None;
        }
        (rest[..half].to_string(), rest[half + 1..].to_string())
    };
    let l_stripped = left.strip_prefix("a/")?;
    let r_stripped = right.strip_prefix("b/")?;
    if l_stripped != r_stripped || l_stripped.is_empty() {
        return None;
    }
    Some(l_stripped.to_string())
}

/// Return the repo-relative paths a git patch touches, or `None` when a file block is unparseable.
pub(crate) fn patch_changed_paths(patch_bytes: &[u8]) -> Option<Vec<String>> {
    let text = String::from_utf8_lossy(patch_bytes);
    let mut paths: Vec<String> = Vec::new();
    let mut block: Option<Vec<String>> = None;
    let mut header_line = String::new();
    let mut in_header = false;

    let close_block =
        |block: &mut Option<Vec<String>>, header_line: &str, paths: &mut Vec<String>| -> bool {
            let Some(blk) = block.take() else {
                return true;
            };
            let found: Vec<String> = if blk.is_empty() {
                diff_git_symmetric_path(header_line).into_iter().collect()
            } else {
                blk
            };
            if found.is_empty() {
                return false;
            }
            for path in found {
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
            true
        };

    for line in text.lines() {
        if line.starts_with("diff --git ") {
            if !close_block(&mut block, &header_line, &mut paths) {
                return None;
            }
            block = Some(Vec::new());
            header_line = line.to_string();
            in_header = true;
            continue;
        }
        if !in_header {
            continue;
        }
        if line.starts_with("@@")
            || line.starts_with("GIT binary patch")
            || line.starts_with("Binary files ")
        {
            in_header = false;
            continue;
        }
        if let Some(blk) = block.as_mut() {
            for prefix in PATCH_HEADER_PATH_PREFIXES {
                if line.starts_with(prefix) {
                    if let Some(path) = header_path(line, prefix) {
                        if !blk.contains(&path) {
                            blk.push(path);
                        }
                    }
                    break;
                }
            }
        }
    }
    if !close_block(&mut block, &header_line, &mut paths) {
        return None;
    }
    Some(paths)
}

fn normalize_repo_path(path: &str) -> String {
    let mut normalized = path.replace('\\', "/");
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.to_string();
    }
    normalized.trim_start_matches('/').to_string()
}

fn path_matches_subject(subject_path: Option<&str>, candidate: &str) -> bool {
    let Some(subject_raw) = subject_path else {
        return false;
    };
    if subject_raw.is_empty() {
        return false;
    }
    let subject = normalize_repo_path(subject_raw);
    let path = normalize_repo_path(candidate);
    if subject.is_empty() || path.is_empty() {
        return false;
    }
    if path == subject {
        return true;
    }
    let prefix = format!("{}/", subject.trim_end_matches('/'));
    path.starts_with(&prefix)
}

/// POSIX `fnmatch.fnmatch` matching (`*`, `?`, `[seq]`, `[!seq]`).
/// Matches Python's `fnmatch.fnmatchcase` where `*` matches any sequence including `/`.
fn fnmatch_posix(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    fnmatch_slice(&t, &p)
}

fn fnmatch_slice(t: &[char], p: &[char]) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == '?' {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(t[ti], p, pi) {
                if matched {
                    ti += 1;
                    pi = next_pi;
                    continue;
                }
            } else if t[ti] == '[' {
                ti += 1;
                pi += 1;
                continue;
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            ti += 1;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(ch: char, p: &[char], start: usize) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negate = p[i] == '!';
    if negate {
        i += 1;
    }
    if i < p.len() && p[i] == ']' {
        // Leading `]` is literal in POSIX fnmatch.
        i += 1;
    }
    let close = (i..p.len()).find(|&idx| p[idx] == ']')?;
    let body = &p[(start + 1 + usize::from(negate))..close];
    let mut matched = false;
    let mut k = 0;
    while k < body.len() {
        if k + 2 < body.len() && body[k + 1] == '-' {
            let (lo, hi) = (body[k], body[k + 2]);
            if lo <= ch && ch <= hi {
                matched = true;
            }
            k += 3;
        } else {
            if body[k] == ch {
                matched = true;
            }
            k += 1;
        }
    }
    Some((if negate { !matched } else { matched }, close + 1))
}

fn path_matches_scope_glob(pattern: &str, candidate: &str) -> bool {
    let path = normalize_repo_path(candidate);
    let glob = pattern.replace('\\', "/");
    if path.is_empty() || glob.is_empty() {
        return false;
    }
    if fnmatch_posix(&path, &glob) {
        return true;
    }
    if let Some(prefix_raw) = glob.strip_suffix("/**") {
        let prefix = prefix_raw.trim_end_matches('/');
        return !prefix.is_empty() && (path == prefix || path.starts_with(&format!("{prefix}/")));
    }
    false
}

pub(in crate::commands) fn path_in_manifest_scope(
    manifest: &VerifyManifest,
    candidate: &str,
) -> bool {
    path_matches_subject(manifest.subject_path.as_deref(), candidate)
        || manifest
            .scope_globs
            .iter()
            .any(|glob| path_matches_scope_glob(glob, candidate))
}

fn patch_outside_manifest_scope(patch_bytes: &[u8], manifest: &VerifyManifest) -> bool {
    let Some(changed) = patch_changed_paths(patch_bytes) else {
        return true;
    };
    changed
        .iter()
        .any(|path| path.contains('\\') || !path_in_manifest_scope(manifest, path))
}

// ---------------------------------------------------------------------------
// Git status snapshot (mirror of src/brigade/git_status_snapshot.py)
// ---------------------------------------------------------------------------

fn valid_git_snapshot(git: &Map<String, Value>) -> bool {
    if git.get("status_format").and_then(Value::as_str) != Some(STATUS_FORMAT) {
        return false;
    }
    if git.get("prefix").and_then(Value::as_str).is_none() {
        return false;
    }
    let Some(lines) = git.get("dirty_files").and_then(Value::as_array) else {
        return false;
    };
    lines.iter().all(|item| {
        item.as_str()
            .is_some_and(|line| line.len() >= 4 && line.as_bytes()[2] == b' ')
    })
}

pub(crate) fn git_snapshot_fingerprint(git: &Map<String, Value>) -> Option<String> {
    if !valid_git_snapshot(git) {
        return None;
    }
    let prefix = git.get("prefix")?.as_str()?;
    let mut dirty: Vec<String> = git
        .get("dirty_files")?
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect();
    dirty.sort();
    let payload = json!({
        "prefix": prefix,
        "dirty_files": dirty,
    });
    let body = pyjson::dumps(&payload, Style::Default);
    Some(sha256_bytes_hex(body.as_bytes()))
}

fn posix_normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let initial_slashes = if path.starts_with('/') {
        if path.starts_with("//") && !path.starts_with("///") {
            2
        } else {
            1
        }
    } else {
        0
    };
    let mut comps: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".." || (initial_slashes == 0 && comps.is_empty()) || comps.last() == Some(&"..")
        {
            comps.push(comp);
        } else if !comps.is_empty() {
            comps.pop();
        }
    }
    let mut out = "/".repeat(initial_slashes);
    out.push_str(&comps.join("/"));
    if out.is_empty() { ".".to_string() } else { out }
}

fn git_snapshot_subject_dirty(subject_path: &str, git: &Map<String, Value>) -> bool {
    if !valid_git_snapshot(git) {
        return true;
    }
    let prefix = git.get("prefix").and_then(Value::as_str).unwrap_or("");
    let Some(lines) = git.get("dirty_files").and_then(Value::as_array) else {
        return true;
    };
    let mut subjects = BTreeSet::new();
    for variant in [subject_path.to_string(), subject_path.replace('\\', "/")] {
        let joined = format!("{prefix}{}", variant.trim_start_matches('/'));
        subjects.insert(posix_normpath(&joined));
    }
    for item in lines {
        let Some(line) = item.as_str() else {
            return true;
        };
        let path = &line[3..];
        let candidate = posix_normpath(path);
        if candidate == "." || candidate.is_empty() {
            return true;
        }
        if path.ends_with('/') {
            let dir_prefix = format!("{candidate}/");
            if subjects
                .iter()
                .any(|s| s == &candidate || s.starts_with(&dir_prefix))
            {
                return true;
            }
        } else if subjects.contains(&candidate) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Producer binding validation
// ---------------------------------------------------------------------------

fn load_work_session_payload(target: &Path, session_id: &str) -> Option<Map<String, Value>> {
    let session_json = target
        .join(".brigade")
        .join("work")
        .join(session_id)
        .join("session.json");
    let raw = fs::read_to_string(session_json).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    val.as_object().cloned()
}

fn hook_sessions_dir(target: &Path) -> PathBuf {
    target
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("sessions")
}

fn hook_state_matches(state: &Map<String, Value>, fp: &str, _session_id: &str) -> bool {
    if state.get("session_fingerprint").and_then(Value::as_str) != Some(fp) {
        return false;
    }
    match state.get("session_id") {
        None | Some(Value::Null) => true,
        Some(Value::String(id)) => {
            let rendered = pyjson::dumps(&json!({"claude_session_id": id}), Style::Compact);
            sha256_bytes_hex(rendered.as_bytes())[..16] == *fp
        }
        Some(_) => false,
    }
}

fn valid_hook_start(val: Option<&Value>) -> Option<Map<String, Value>> {
    let obj = val?.as_object()?;
    let git = obj.get("git")?.as_object()?;
    let at = obj.get("at")?.as_str()?;
    Timestamp::parse_iso(at)?;
    let id = obj.get("id")?.as_str()?;
    let dirty_files = git.get("dirty_files")?.as_array()?;
    let prefix = git.get("prefix")?.as_str()?;
    if dirty_files.len() > HOOK_MAX_DIRTY_LINES || prefix.len() > HOOK_MAX_DIRTY_LINE_CHARS {
        return None;
    }
    for item in dirty_files {
        let line = item.as_str()?;
        if line.len() > HOOK_MAX_DIRTY_LINE_CHARS {
            return None;
        }
    }
    let git_fp = git_snapshot_fingerprint(git)?;
    let expected_id = &sha256_bytes_hex(format!("{at}\n{git_fp}").as_bytes())[..16];
    if id != expected_id {
        return None;
    }
    Some(obj.clone())
}

fn select_hook_start(
    state: &Map<String, Value>,
    start_id: Option<&str>,
) -> Option<Map<String, Value>> {
    let current = valid_hook_start(state.get("start"));
    let Some(wanted_id) = start_id else {
        return current;
    };
    if current
        .as_ref()
        .and_then(|v| v.get("id"))
        .and_then(Value::as_str)
        == Some(wanted_id)
    {
        return current;
    }
    state
        .get("start_history")
        .and_then(Value::as_array)
        .and_then(|hist| {
            hist.iter()
                .rev()
                .filter_map(|item| valid_hook_start(Some(item)))
                .find(|v| v.get("id").and_then(Value::as_str) == Some(wanted_id))
        })
}

fn load_own_hook_state(target: &Path, session_id: &str) -> Option<Map<String, Value>> {
    let fp = fingerprint_from_producer_id(session_id)?;
    let hooks_dir = hook_sessions_dir(target);
    let entries = fs::read_dir(&hooks_dir).ok()?;
    let resolved_target = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let mut matches: Vec<Map<String, Value>> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > HOOK_MAX_STATE_BYTES {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(Value::Object(state)) = serde_json::from_str(&raw) else {
            continue;
        };
        if hook_state_matches(&state, fp, session_id) {
            matches.push(state);
        }
    }
    if matches.len() != 1 {
        return None;
    }
    let state = matches.into_iter().next()?;
    if let Some(rec_target) = state
        .get("target")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let canon = fs::canonicalize(rec_target).ok()?;
        if canon != resolved_target {
            return None;
        }
    }
    Some(state)
}

fn load_hook_session_payload(
    target: &Path,
    session_id: &str,
    start_id: Option<&str>,
) -> Option<Map<String, Value>> {
    let state = load_own_hook_state(target, session_id)?;
    let selected = select_hook_start(&state, start_id)?;
    let mut payload = Map::new();
    payload.insert("id".to_string(), Value::String(session_id.to_string()));
    payload.insert("start".to_string(), Value::Object(selected));
    Some(payload)
}

fn hook_norm_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let leading_slash = replaced.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() && *parts.last().unwrap() != ".." {
                    parts.pop();
                } else if !leading_slash {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if leading_slash {
        format!("/{}", parts.join("/"))
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn hook_same_file(recorded: Option<&str>, subject_path: &str) -> bool {
    let Some(rec) = recorded.filter(|s| !s.is_empty()) else {
        return false;
    };
    hook_norm_path(rec) == hook_norm_path(subject_path)
}

fn hook_maybe_same_file(recorded: Option<&str>, subject_path: &str) -> bool {
    let Some(rec) = recorded.filter(|s| !s.is_empty()) else {
        return false;
    };
    let left = hook_norm_path(rec);
    let right = hook_norm_path(subject_path);
    left == right || left.ends_with(&format!("/{right}")) || right.ends_with(&format!("/{left}"))
}

fn hook_valid_events(val: Option<&Value>) -> Vec<(i64, String, Option<String>, bool)> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(_id) = obj.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(tool) = obj.get("tool").and_then(Value::as_str) else {
            continue;
        };
        let Some(at_str) = obj.get("at").and_then(Value::as_str) else {
            continue;
        };
        let Some(ts) = Timestamp::parse_iso(at_str) else {
            continue;
        };
        let path = match obj.get("path") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            _ => continue,
        };
        let outside = obj.get("outside").and_then(Value::as_bool) == Some(true);
        out.push((ts.0, tool.to_string(), path, outside));
    }
    out.sort_by_key(|(ts, _, _, _)| *ts);
    out
}

fn hook_clamp_start(val: Option<&Value>, now_micros: i64) -> i64 {
    match val.and_then(Value::as_str).and_then(Timestamp::parse_iso) {
        Some(ts) if ts.0 <= now_micros => ts.0,
        _ => now_micros,
    }
}

fn hook_bash_in_flight(state: &Map<String, Value>, now_micros: i64) -> bool {
    let mut starts: Vec<i64> = Vec::new();
    if let Some(commands) = state
        .get("pending_bash_commands")
        .and_then(Value::as_object)
    {
        for (key, value) in commands {
            if key.is_empty() {
                continue;
            }
            if let Some(arr) = value.as_array() {
                if arr.len() == 2 && arr[0].as_str().is_some_and(|s| !s.is_empty()) {
                    starts.push(hook_clamp_start(Some(&arr[1]), now_micros));
                }
            }
        }
    }
    let has_legacy_fp = state
        .get("pending_bash_fingerprint")
        .is_some_and(|v| !v.is_null());
    let has_legacy_started = state
        .get("pending_bash_started_at")
        .is_some_and(|v| !v.is_null());
    if has_legacy_fp || has_legacy_started {
        starts.push(hook_clamp_start(
            state.get("pending_bash_started_at"),
            now_micros,
        ));
    }
    starts
        .into_iter()
        .max()
        .is_some_and(|started| now_micros - started <= HOOK_BASH_MARKER_LIFETIME_MICROS)
}

fn hook_pre_write_checks(state: &Map<String, Value>) -> Vec<&Map<String, Value>> {
    let Some(arr) = state.get("dependency_checks").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if obj.get("phase").and_then(Value::as_str) != Some("pre_write") {
            continue;
        }
        if !obj.get("checked_at").is_some_and(Value::is_string) {
            continue;
        }
        if let Some(unseen) = obj.get("unseen_dependents") {
            if !unseen.is_null()
                && !unseen
                    .as_array()
                    .is_some_and(|a| a.iter().all(Value::is_string))
            {
                continue;
            }
        }
        out.push(obj);
    }
    out
}

fn hook_foreign_wrote(
    state: &Map<String, Value>,
    subject_path: &str,
    since_micros: i64,
    now_micros: i64,
) -> bool {
    if hook_bash_in_flight(state, now_micros) {
        return true;
    }
    let events = hook_valid_events(state.get("write_events"));
    if let Some(evicted_str) = state.get("write_events_evicted_at").and_then(Value::as_str) {
        if let Some(evicted) = Timestamp::parse_iso(evicted_str) {
            if evicted.0 >= since_micros {
                return true;
            }
        }
    }
    for (stamp, _tool, path, outside) in &events {
        if *stamp < since_micros || *outside {
            continue;
        }
        if path.is_none() || hook_maybe_same_file(path.as_deref(), subject_path) {
            return true;
        }
    }
    if state.get("write_observed").and_then(Value::as_bool) == Some(true) {
        if let Some(last_write) = state
            .get("last_write_at")
            .and_then(Value::as_str)
            .and_then(Timestamp::parse_iso)
        {
            if last_write.0 >= since_micros {
                let newest = events.iter().map(|(ts, _, _, _)| *ts).max();
                if newest.is_none_or(|n| n < last_write.0) {
                    return true;
                }
            }
        }
    }
    let pending_micros = state
        .get("pending_write_at")
        .and_then(Value::as_str)
        .and_then(Timestamp::parse_iso)
        .map(|t| t.0);
    let announced_since = pending_micros.map_or(since_micros, |p| since_micros.min(p));
    for check in hook_pre_write_checks(state) {
        if let Some(checked_at) = check
            .get("checked_at")
            .and_then(Value::as_str)
            .and_then(Timestamp::parse_iso)
        {
            if checked_at.0 >= announced_since
                && hook_maybe_same_file(
                    check.get("file_path").and_then(Value::as_str),
                    subject_path,
                )
            {
                return true;
            }
        }
    }
    false
}

fn hook_owns_subject(
    state: &Map<String, Value>,
    start: &Map<String, Value>,
    subject_path: &str,
) -> bool {
    let Some(started) = start
        .get("at")
        .and_then(Value::as_str)
        .and_then(Timestamp::parse_iso)
        .map(|t| t.0)
    else {
        return false;
    };
    for (stamp, tool, path, _outside) in hook_valid_events(state.get("write_events")) {
        if matches!(tool.as_str(), "Edit" | "Write" | "NotebookEdit")
            && stamp >= started
            && hook_same_file(path.as_deref(), subject_path)
        {
            return true;
        }
    }
    let current = valid_hook_start(state.get("start"));
    if current
        .as_ref()
        .and_then(|c| c.get("id"))
        .and_then(Value::as_str)
        == start.get("id").and_then(Value::as_str)
    {
        return hook_pre_write_checks(state).into_iter().any(|check| {
            check
                .get("tool_name")
                .and_then(Value::as_str)
                .is_some_and(|t| matches!(t, "Edit" | "Write" | "NotebookEdit"))
                && hook_same_file(check.get("file_path").and_then(Value::as_str), subject_path)
        });
    }
    false
}

fn hook_ownership_reason(
    target: &Path,
    session_id: &str,
    subject_path: &str,
    start_id: Option<&str>,
) -> Option<&'static str> {
    let fp = fingerprint_from_producer_id(session_id)?;
    let state = match load_own_hook_state(target, session_id) {
        Some(s) => s,
        None => return Some("producer_session_missing"),
    };
    let start = match select_hook_start(&state, start_id) {
        Some(s) => s,
        None => return Some("producer_session_missing"),
    };
    let started = match start
        .get("at")
        .and_then(Value::as_str)
        .and_then(Timestamp::parse_iso)
    {
        Some(ts) => ts.0,
        None => return Some("producer_session_missing"),
    };
    let now_micros = Timestamp::now().0;
    let mtime_cutoff =
        (started - HOOK_MTIME_SLACK_MICROS).min(now_micros - HOOK_BASH_MARKER_LIFETIME_MICROS);
    let hooks_dir = hook_sessions_dir(target);
    let entries = match fs::read_dir(&hooks_dir) {
        Ok(e) => e,
        Err(_) => return Some("concurrent_session_ownership"),
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            return Some("concurrent_session_ownership");
        };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return Some("concurrent_session_ownership");
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Some("concurrent_session_ownership");
        }
        let mtime_micros = meta
            .modified()
            .ok()
            .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
            .map(|d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
            .unwrap_or(now_micros);
        if mtime_micros < mtime_cutoff {
            continue;
        }
        if meta.len() > HOOK_MAX_STATE_BYTES {
            return Some("concurrent_session_ownership");
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            return Some("concurrent_session_ownership");
        };
        let Ok(Value::Object(other)) = serde_json::from_str(&raw) else {
            return Some("concurrent_session_ownership");
        };
        if !hook_state_matches(&other, fp, session_id)
            && hook_foreign_wrote(&other, subject_path, started, now_micros)
        {
            return Some("concurrent_session_ownership");
        }
    }
    if !hook_owns_subject(&state, &start, subject_path) {
        return Some("no_owned_work");
    }
    None
}

fn validate_producer_binding(
    producer: &Map<String, Value>,
    subject_path: &str,
    patch_bytes: &[u8],
    target: Option<&Path>,
) -> Option<&'static str> {
    let Some(session_id) = non_empty_str(producer, "work_session_id") else {
        return Some("producer_session_missing");
    };
    let Some(owned_delta) = non_empty_str(producer, "owned_delta_sha256") else {
        return Some("no_owned_work");
    };
    let expected_owned = owned_delta_sha256(patch_bytes, subject_path);
    if expected_owned.as_deref() != Some(owned_delta) {
        return Some("no_owned_work");
    }

    let subject_clean = producer
        .get("subject_clean_at_start")
        .and_then(Value::as_bool);
    if subject_clean == Some(false) {
        return Some("subject_pre_existing_dirty");
    }

    let hook_session = fingerprint_from_producer_id(session_id).is_some();
    if hook_session {
        let recorded = producer.get("hook_ownership").and_then(Value::as_str);
        if recorded != Some("owned") {
            return match recorded {
                Some("concurrent_session_ownership") => Some("concurrent_session_ownership"),
                Some("no_owned_work") => Some("no_owned_work"),
                _ => Some("producer_session_missing"),
            };
        }
    }

    let Some(target) = target else {
        if subject_clean != Some(true) {
            return Some("producer_session_missing");
        }
        let has_start_fp = producer
            .get("start_git")
            .and_then(Value::as_object)
            .and_then(|g| g.get("dirty_files_sha256"))
            .and_then(Value::as_str)
            .is_some();
        if !has_start_fp {
            return Some("producer_session_missing");
        }
        return None;
    };

    let hook_start_id = producer.get("hook_start_id").and_then(Value::as_str);
    if hook_session && hook_start_id.is_none() {
        return Some("producer_session_missing");
    }
    let session_payload = if hook_session {
        load_hook_session_payload(target, session_id, hook_start_id)
    } else {
        load_work_session_payload(target, session_id)
    };
    let Some(session_payload) = session_payload else {
        return Some("producer_session_missing");
    };
    if session_payload.get("id").and_then(Value::as_str) != Some(session_id) {
        return Some("producer_session_missing");
    }
    let Some(start) = session_payload.get("start").and_then(Value::as_object) else {
        return Some("producer_session_missing");
    };
    let Some(git) = start.get("git").and_then(Value::as_object) else {
        return Some("producer_session_missing");
    };
    let Some(computed_fp) = git_snapshot_fingerprint(git) else {
        return Some("producer_session_mismatch");
    };
    if git_snapshot_subject_dirty(subject_path, git) {
        return if subject_clean == Some(true) {
            Some("concurrent_session_ownership")
        } else {
            Some("subject_pre_existing_dirty")
        };
    }
    let Some(start_git) = producer.get("start_git").and_then(Value::as_object) else {
        return Some("producer_session_missing");
    };
    let Some(stored_fp) = non_empty_str(start_git, "dirty_files_sha256") else {
        return Some("producer_session_mismatch");
    };
    if stored_fp != computed_fp {
        return Some("producer_session_mismatch");
    }
    if subject_clean != Some(true) {
        return Some("producer_session_missing");
    }
    if hook_session {
        if let Some(reason) = hook_ownership_reason(target, session_id, subject_path, hook_start_id)
        {
            return Some(reason);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Generated patch quarantine
// ---------------------------------------------------------------------------

fn validate_quarantine(payload: Option<&Value>) -> Option<&'static str> {
    let Some(obj) = payload.and_then(Value::as_object) else {
        return Some("generated_patch_quarantine_incomplete");
    };
    if let Some(schema) = obj.get("schema") {
        if !schema.is_null() && schema.as_str() != Some(QUARANTINE_SCHEMA) {
            return Some("generated_patch_quarantine_incomplete");
        }
    }
    if let Some(sv) = obj.get("schema_version") {
        if !sv.is_null() && sv.as_i64() != Some(QUARANTINE_SCHEMA_VERSION) {
            return Some("generated_patch_quarantine_incomplete");
        }
    }
    let count = obj.get("candidate_count").and_then(Value::as_i64);
    if count.is_none_or(|c| c < 1) {
        return Some("generated_patch_quarantine_incomplete");
    }
    let model = obj
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let model_version = obj
        .get("model_version")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if model.is_empty() || model_version.is_empty() {
        return Some("generated_patch_quarantine_incomplete");
    }
    None
}

fn receipt_has_repository_tests(receipt: &Map<String, Value>) -> bool {
    receipt
        .get("commands")
        .and_then(Value::as_array)
        .is_some_and(|cmds| {
            cmds.iter().any(|cmd| {
                cmd.as_object().is_some_and(|obj| {
                    obj.get("check_role").and_then(Value::as_str) == Some("effectiveness")
                        && non_empty_str(obj, "check_id").is_some()
                })
            })
        })
}

fn generated_patch_eligibility_reason(
    binding: &Map<String, Value>,
    receipt: &Map<String, Value>,
) -> Option<&'static str> {
    if let Some(reason) = validate_quarantine(binding.get("generated_patch_quarantine")) {
        return Some(reason);
    }
    if !receipt_has_repository_tests(receipt) {
        return Some("generated_patch_missing_repository_tests");
    }
    None
}

// ---------------------------------------------------------------------------
// Command normalization & manifest contract validation
// ---------------------------------------------------------------------------

fn shlex_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let safe = s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
            )
    });
    if safe {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}

fn shlex_join(parts: &[String]) -> String {
    parts
        .iter()
        .map(|p| shlex_quote(p))
        .collect::<Vec<_>>()
        .join(" ")
}

fn split_posix_command(command: &str) -> Result<Vec<String>, ()> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = command.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_ascii_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(c);
                }
                if !closed {
                    return Err(());
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '"' {
                        closed = true;
                        break;
                    }
                    if c == '\\' {
                        if let Some(&next) = chars.peek() {
                            if matches!(next, '"' | '\\' | '$' | '`') {
                                current.push(chars.next().unwrap());
                                continue;
                            }
                        }
                    }
                    current.push(c);
                }
                if !closed {
                    return Err(());
                }
            }
            '\\' => {
                in_token = true;
                if let Some(next) = chars.next() {
                    current.push(next);
                } else {
                    return Err(());
                }
            }
            _ => {
                in_token = true;
                current.push(ch);
            }
        }
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

fn normalize_manifest_command(command: &PlannedInput) -> String {
    match command {
        PlannedInput::Argv(argv) => shlex_join(argv),
        PlannedInput::StringCommand(raw) => match split_posix_command(raw) {
            Ok(parts) => shlex_join(&parts),
            Err(()) => raw.clone(),
        },
    }
}

fn normalize_command_identity(command: &Map<String, Value>) -> Option<String> {
    if let Some(argv) = command.get("argv").and_then(Value::as_array) {
        if !argv.is_empty() {
            let parts: Vec<String> = argv
                .iter()
                .map(|item| match item {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect();
            return Some(shlex_join(&parts));
        }
    }
    let raw = non_empty_str(command, "command")?;
    Some(match split_posix_command(raw) {
        Ok(parts) => shlex_join(&parts),
        Err(()) => raw.to_string(),
    })
}

type PlanEntry = (String, String, Option<String>, String);

fn manifest_command_plan(manifest: &VerifyManifest) -> Vec<PlanEntry> {
    manifest
        .checks
        .iter()
        .map(|check| {
            (
                check.check_id.clone(),
                check.check_role.clone(),
                check.obligation_id.clone(),
                normalize_manifest_command(&check.command),
            )
        })
        .collect()
}

fn receipt_command_plan(receipt: &Map<String, Value>) -> Option<Vec<PlanEntry>> {
    let commands = receipt.get("commands")?.as_array()?;
    if commands.is_empty() {
        return None;
    }
    let mut plan = Vec::with_capacity(commands.len());
    for cmd in commands {
        let obj = cmd.as_object()?;
        let check_id = non_empty_str(obj, "check_id")?.to_string();
        let check_role = obj.get("check_role").and_then(Value::as_str)?;
        if !matches!(check_role, "effectiveness" | "utility_guardrail") {
            return None;
        }
        let normalized = normalize_command_identity(obj)?;
        let obligation_id = match obj.get("obligation_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => return None,
        };
        plan.push((check_id, check_role.to_string(), obligation_id, normalized));
    }
    Some(plan)
}

fn required_utility_ids_match(receipt: &Map<String, Value>, manifest: &VerifyManifest) -> bool {
    let receipt_req = receipt.get("required_utility_check_ids");
    if manifest.required_utility_check_ids.is_empty() {
        return match receipt_req {
            None | Some(Value::Null) => true,
            Some(Value::Array(arr)) => arr.is_empty(),
            _ => false,
        };
    }
    let Some(arr) = receipt_req.and_then(Value::as_array) else {
        return false;
    };
    let got: Vec<String> = arr
        .iter()
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .collect();
    got == manifest.required_utility_check_ids
}

fn manifest_binding_structure_complete(mb: &Map<String, Value>) -> bool {
    if let Some(bs) = mb.get("base_source") {
        if !bs.is_null() && !matches!(bs.as_str(), Some("default_branch") | Some("no_remote")) {
            return false;
        }
    }
    non_empty_str(mb, "manifest_id").is_some() && non_empty_str(mb, "payload_sha256").is_some()
}

fn verifier_identity_complete(binding: &Map<String, Value>) -> bool {
    let Some(v) = binding.get("verifier_identity").and_then(Value::as_object) else {
        return false;
    };
    non_empty_str(v, "verifier_id").is_some() && non_empty_str(v, "session_id").is_some()
}

fn manifest_binding_matches_resolved(
    target: &Path,
    mb: &Map<String, Value>,
    manifest: &VerifyManifest,
) -> bool {
    if mb.get("manifest_id").and_then(Value::as_str) != Some(manifest.manifest_id.as_str()) {
        return false;
    }
    let Some(expected_payload) = manifest_payload_sha256(manifest) else {
        return false;
    };
    if mb.get("payload_sha256").and_then(Value::as_str) != Some(expected_payload.as_str()) {
        return false;
    }
    if let Some(source_val) = mb.get("source_path") {
        if !source_val.is_null() {
            let expected_source = manifest_source_path(target, manifest);
            if source_val.as_str() != expected_source.as_deref() {
                return false;
            }
        }
    }
    true
}

fn binding_matches_manifest(binding: &Map<String, Value>, manifest: &VerifyManifest) -> bool {
    if binding.get("artifact_kind").and_then(Value::as_str) != Some(manifest.artifact_kind.as_str())
    {
        return false;
    }
    if binding.get("artifact_id").and_then(Value::as_str) != Some(manifest.artifact_id.as_str()) {
        return false;
    }
    let verifier_id = binding
        .get("verifier_identity")
        .and_then(Value::as_object)
        .and_then(|v| v.get("verifier_id"))
        .and_then(Value::as_str);
    if verifier_id != Some(manifest.verifier_id.as_str()) {
        return false;
    }
    if manifest.binding_mode == "patch_backed"
        && binding.get("patch_source").and_then(Value::as_str)
            != Some(manifest.patch_source.as_str())
    {
        return false;
    }
    if manifest.binding_mode == "fixture_eval" {
        let Some(fb) = binding.get("fixture_binding").and_then(Value::as_object) else {
            return false;
        };
        if fb.get("manifest_id").and_then(Value::as_str) != manifest.fixture_manifest_id.as_deref()
            || fb.get("case_id").and_then(Value::as_str) != manifest.fixture_case_id.as_deref()
            || fb.get("check_id").and_then(Value::as_str) != manifest.fixture_check_id.as_deref()
        {
            return false;
        }
    }
    true
}

fn validate_manifest_contract(
    receipt: &Map<String, Value>,
    binding: &Map<String, Value>,
    target: Option<&Path>,
    patch_bytes: &[u8],
) -> Option<String> {
    let Some(mb) = binding.get("manifest_binding").and_then(Value::as_object) else {
        return Some("verifier_manifest_missing".to_string());
    };
    if !manifest_binding_structure_complete(mb) {
        return Some("verifier_manifest_missing".to_string());
    }
    let binding_mode = binding.get("binding_mode").and_then(Value::as_str);
    if matches!(binding_mode, Some("patch_backed") | Some("fixture_eval"))
        && !verifier_identity_complete(binding)
    {
        return Some("verifier_identity_missing".to_string());
    }

    let target = target?;

    let Some(verify_manifest_id) = non_empty_str(receipt, "verify_manifest_id") else {
        return Some("verifier_manifest_missing".to_string());
    };
    if Some(verify_manifest_id) != mb.get("manifest_id").and_then(Value::as_str) {
        return Some("verifier_manifest_mismatch".to_string());
    }

    let manifest = match resolve_manifest(target, verify_manifest_id) {
        Ok(m) => m,
        Err(err) => {
            if err.contains("not found") {
                return Some("verifier_manifest_missing".to_string());
            }
            let prefix = err.split(':').next().unwrap_or("");
            if KNOWN_MANIFEST_ERROR_REASONS.contains(&prefix) {
                return Some(prefix.to_string());
            }
            return Some("verifier_manifest_mismatch".to_string());
        }
    };

    if !manifest_binding_matches_resolved(target, mb, &manifest) {
        return Some("verifier_manifest_mismatch".to_string());
    }
    if !binding_matches_manifest(binding, &manifest) {
        return Some("verifier_manifest_mismatch".to_string());
    }
    let Some(r_plan) = receipt_command_plan(receipt) else {
        return Some("verifier_manifest_mismatch".to_string());
    };
    if r_plan != manifest_command_plan(&manifest) {
        return Some("verifier_manifest_mismatch".to_string());
    }
    if !required_utility_ids_match(receipt, &manifest) {
        return Some("verifier_manifest_mismatch".to_string());
    }
    if manifest.binding_mode == "patch_backed"
        && !manifest.scope_globs.is_empty()
        && patch_outside_manifest_scope(patch_bytes, &manifest)
    {
        return Some("out_of_scope_changes".to_string());
    }
    None
}

// ---------------------------------------------------------------------------
// Check role, utility checks, failure taxonomy, canonical receipt digest
// ---------------------------------------------------------------------------

fn commands_missing_check_role(receipt: &Map<String, Value>) -> bool {
    let Some(commands) = receipt.get("commands").and_then(Value::as_array) else {
        return true;
    };
    if commands.is_empty() {
        return true;
    }
    for cmd in commands {
        let Some(obj) = cmd.as_object() else {
            return true;
        };
        let role_ok = matches!(
            obj.get("check_role").and_then(Value::as_str),
            Some("effectiveness") | Some("utility_guardrail")
        );
        if !role_ok || non_empty_str(obj, "check_id").is_none() {
            return true;
        }
    }
    false
}

fn missing_required_utility_checks(receipt: &Map<String, Value>) -> bool {
    let Some(required_val) = receipt.get("required_utility_check_ids") else {
        return false;
    };
    if required_val.is_null() {
        return false;
    }
    let Some(required) = required_val.as_array() else {
        return true;
    };
    if required.is_empty() {
        return false;
    }
    let Some(commands) = receipt.get("commands").and_then(Value::as_array) else {
        return true;
    };
    let utility_ids: BTreeSet<&str> = commands
        .iter()
        .filter_map(|cmd| {
            let obj = cmd.as_object()?;
            if obj.get("check_role").and_then(Value::as_str) == Some("utility_guardrail") {
                obj.get("check_id").and_then(Value::as_str)
            } else {
                None
            }
        })
        .collect();
    required
        .iter()
        .any(|item| item.as_str().is_none_or(|id| !utility_ids.contains(id)))
}

fn receipt_has_unclassified_failure(receipt: &Map<String, Value>) -> (bool, bool, bool) {
    let status = receipt.get("status").and_then(Value::as_str);
    let mut has_failure = !matches!(status, None | Some("completed") | Some("running"));
    let mut infrastructure = false;
    let mut missing_or_unknown = false;

    if has_failure {
        match receipt.get("failure_class").and_then(Value::as_str) {
            Some("infrastructure") => infrastructure = true,
            Some("verification") => {}
            _ => missing_or_unknown = true,
        }
    }
    if let Some(commands) = receipt.get("commands").and_then(Value::as_array) {
        for cmd in commands {
            let Some(obj) = cmd.as_object() else {
                continue;
            };
            let cmd_ok = obj.get("status").and_then(Value::as_str) == Some("completed")
                && obj.get("exit_code").and_then(Value::as_i64) == Some(0);
            if cmd_ok {
                continue;
            }
            has_failure = true;
            match obj.get("failure_class").and_then(Value::as_str) {
                Some("infrastructure") => infrastructure = true,
                Some("verification") => {}
                _ => missing_or_unknown = true,
            }
        }
    }
    (has_failure, infrastructure, missing_or_unknown)
}

fn receipt_digest_reason(receipt: &Map<String, Value>) -> Option<&'static str> {
    let Some(digests) = receipt.get("digests").and_then(Value::as_object) else {
        return Some("receipt_digest_missing");
    };
    let Some(expected) = non_empty_str(digests, "receipt_sha256") else {
        return Some("receipt_digest_missing");
    };
    let actual = canonical_json_digest(receipt, &["digests"]);
    if expected != actual {
        return Some("receipt_digest_mismatch");
    }
    None
}

fn patch_identity_complete(receipt: &Map<String, Value>) -> bool {
    [
        "baseline_commit",
        "tree_fingerprint",
        "changes_patch_sha256",
    ]
    .iter()
    .all(|key| non_empty_str(receipt, key).is_some())
}

/// Infer the workspace target root from a verify run directory
/// (`<target>/.brigade/work/verify-runs/<run_id>`).
pub(crate) fn infer_target_from_run_dir(run_dir: &Path) -> Option<PathBuf> {
    let verify_runs = run_dir.parent()?;
    if verify_runs.file_name().and_then(|s| s.to_str()) != Some("verify-runs") {
        return None;
    }
    let work = verify_runs.parent()?;
    if work.file_name().and_then(|s| s.to_str()) != Some("work") {
        return None;
    }
    let brigade = work.parent()?;
    if brigade.file_name().and_then(|s| s.to_str()) != Some(".brigade") {
        return None;
    }
    brigade.parent().map(Path::to_path_buf)
}

/// Full Rust port of Python `verify_trial.project_trial`.
pub(crate) fn project_trial(
    receipt: &Value,
    target: Option<&Path>,
    patch_path: Option<&Path>,
    require_live_subject: bool,
) -> TrialProjection {
    let Some(obj) = receipt.as_object() else {
        return TrialProjection::ineligible("unattributed", false);
    };
    let Some(binding) = obj.get("subject_binding").and_then(Value::as_object) else {
        return TrialProjection::ineligible("unattributed", false);
    };
    if commands_missing_check_role(obj) {
        return TrialProjection::ineligible("missing_check_role", true);
    }

    let binding_mode = binding.get("binding_mode").and_then(Value::as_str);
    let mut patch_bytes: Vec<u8> = Vec::new();
    match binding_mode {
        Some("patch_backed") => {
            let Some(patch_binding) = binding.get("patch_binding").and_then(Value::as_object)
            else {
                return TrialProjection::ineligible("patch_binding_incomplete", true);
            };
            let Some(subject_path) = non_empty_str(patch_binding, "subject_path") else {
                return TrialProjection::ineligible("patch_binding_incomplete", true);
            };
            let Some(subject_hash) = non_empty_str(patch_binding, "subject_hash") else {
                return TrialProjection::ineligible("patch_binding_incomplete", true);
            };
            if !patch_identity_complete(obj) {
                return TrialProjection::ineligible("incomplete_patch_identity", true);
            }
            let resolved_target: Option<PathBuf> = target
                .map(Path::to_path_buf)
                .or_else(|| non_empty_str(obj, "target").map(PathBuf::from));
            let patch_file: Option<PathBuf> = patch_path.map(Path::to_path_buf).or_else(|| {
                non_empty_str(obj, "path").map(|p| PathBuf::from(p).join("changes.patch"))
            });
            if let Some(pf) = patch_file {
                if pf.is_file() {
                    patch_bytes = fs::read(&pf).unwrap_or_default();
                }
            }
            if patch_bytes.iter().all(|b| b.is_ascii_whitespace()) {
                return TrialProjection::ineligible("empty_patch", true);
            }
            let Some(expected_patch_sha) = non_empty_str(obj, "changes_patch_sha256") else {
                return TrialProjection::ineligible("patch_digest_mismatch", true);
            };
            if sha256_hex(&patch_bytes) != expected_patch_sha {
                return TrialProjection::ineligible("patch_digest_mismatch", true);
            }
            let Some(producer) = binding.get("producer_binding").and_then(Value::as_object) else {
                return TrialProjection::ineligible("producer_session_missing", true);
            };
            if let Some(reason) = validate_producer_binding(
                producer,
                subject_path,
                &patch_bytes,
                resolved_target.as_deref(),
            ) {
                return TrialProjection::ineligible(reason, true);
            }
            if binding.get("patch_source").and_then(Value::as_str) == Some("generated") {
                let verifier_session = binding
                    .get("verifier_identity")
                    .and_then(Value::as_object)
                    .and_then(|v| non_empty_str(v, "session_id"));
                let producer_session = non_empty_str(producer, "work_session_id");
                match (verifier_session, producer_session) {
                    (Some(vs), Some(ps)) if !same_session(ps, vs) => {}
                    _ => return TrialProjection::ineligible("verifier_not_independent", true),
                }
                if let Some(reason) = generated_patch_eligibility_reason(binding, obj) {
                    return TrialProjection::ineligible(reason, true);
                }
            }
            if let Some(rt) = resolved_target.as_deref() {
                if !require_live_subject {
                    return TrialProjection::ineligible("subject_hash_mismatch", true);
                }
                let live_hash = subject_hash_for_path(rt, subject_path);
                if live_hash.as_deref() != Some(subject_hash) {
                    return TrialProjection::ineligible("subject_hash_mismatch", true);
                }
            }
            for key in [
                "baseline_commit",
                "tree_fingerprint",
                "changes_patch_sha256",
            ] {
                if patch_binding.get(key) != obj.get(key) {
                    return TrialProjection::ineligible("patch_binding_incomplete", true);
                }
            }
        }
        Some("fixture_eval") => {
            let Some(fixture_binding) = binding.get("fixture_binding").and_then(Value::as_object)
            else {
                return TrialProjection::ineligible("fixture_binding_incomplete", true);
            };
            for key in ["manifest_id", "case_id", "check_id"] {
                if non_empty_str(fixture_binding, key).is_none() {
                    return TrialProjection::ineligible("fixture_binding_incomplete", true);
                }
            }
            if non_empty_str(binding, "content_fingerprint").is_none() {
                return TrialProjection::ineligible("fixture_binding_incomplete", true);
            }
        }
        _ => return TrialProjection::ineligible("missing_subject_binding", true),
    }

    if let Some(reason) = validate_manifest_contract(obj, binding, target, &patch_bytes) {
        return TrialProjection::ineligible(reason, true);
    }

    for key in ["artifact_kind", "artifact_id", "content_fingerprint"] {
        if non_empty_str(binding, key).is_none() {
            return TrialProjection::ineligible("missing_subject_binding", true);
        }
    }

    if missing_required_utility_checks(obj) {
        return TrialProjection::ineligible("missing_required_utility_check", true);
    }

    let (has_failure, infrastructure, missing_or_unknown) = receipt_has_unclassified_failure(obj);
    if has_failure {
        if missing_or_unknown {
            return TrialProjection::ineligible("failure_taxonomy_missing", true);
        }
        if infrastructure {
            return TrialProjection::infrastructure_ineligible();
        }
    }

    if let Some(reason) = receipt_digest_reason(obj) {
        return TrialProjection::ineligible(reason, true);
    }

    TrialProjection::ok()
}

/// Convenience helper for `doctor/work_loop.rs` and `operator.rs`: resolves `target`
/// from `run_dir` when it sits under `<target>/.brigade/work/verify-runs/<id>` and
/// evaluates full `project_trial` eligibility.
pub(crate) fn receipt_is_scorecard_eligible(receipt: &Value, run_dir: Option<&Path>) -> bool {
    let target = run_dir.and_then(infer_target_from_run_dir);
    let patch_path = run_dir.map(|d| d.join("changes.patch"));
    // When target is None (unit-test structural check with no workspace root),
    // still enforce verify_manifest_id matching manifest_binding.manifest_id if present.
    if target.is_none() {
        if let Some(obj) = receipt.as_object() {
            let mb_id = obj
                .get("subject_binding")
                .and_then(Value::as_object)
                .and_then(|b| b.get("manifest_binding"))
                .and_then(Value::as_object)
                .and_then(|mb| non_empty_str(mb, "manifest_id"));
            if non_empty_str(obj, "verify_manifest_id") != mb_id {
                return false;
            }
        }
    }
    project_trial(receipt, target.as_deref(), patch_path.as_deref(), true).eligible
}
