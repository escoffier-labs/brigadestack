//! Cumulative card read-day ledger and signed read-coverage recorder
//! (`src/brigade/memory_card_reads.py`).
//!
//! Writes and verifies `.brigade/memory/card-reads.json` with HMAC-SHA256
//! signatures keyed by the fixed workspace key `.brigade/receipt-signing-key`,
//! manages `.brigade/memory/read-coverage/*.json` pending intents,
//! `.brigade/read-recorder-failures/*.json` coalesced failure markers, and
//! `.brigade-read-recorder-disabled` stop sentinels.
//!
//! Uses only safe Rust (`O_NOFOLLOW`, `O_DIRECTORY`, `/proc/self/fd`
//! verification on Linux, owner-only `0o600`/`0o700` permissions) so it stays
//! within the crate's `unsafe` allowlist (`fsio.rs` / `search_log.rs`).

use crate::fsio::{self, FileLock};
use crate::handoff::origin::{self, KEY_NAME, constant_time_eq, hmac_sha256_hex};
use crate::handoff::rules::sha256_hex;
use crate::identity::card_identity_from_text;
use crate::pyjson::{self, Style};
use crate::pytime::{format_iso_date, parse_iso_date, today_utc_days};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

pub const READS_REL: &str = ".brigade/memory/card-reads.json";
pub const READS_LOCK_REL: &str = ".brigade/memory/card-reads.lock";
pub const COVERAGE_REL: &str = ".brigade/memory/read-coverage";
pub const QUARANTINE_REL: &str = ".brigade/memory/read-coverage-quarantine";
pub const FAILURES_REL: &str = ".brigade/read-recorder-failures";
pub const DISABLED_REL: &str = ".brigade-read-recorder-disabled";
pub const CLEARED_REL: &str = ".brigade/memory/read-recorder-cleared.json";

/// Enough for a recorded cause, never the whole file.
pub const DISABLED_CAUSE_BYTES: usize = 256;
/// Matches `run_dirfd.MAX_READ_BYTES` (8 MiB).
pub const MAX_READ_BYTES: usize = 8 * 1024 * 1024;
const MAX_PENDING_INTENTS: usize = 10_000;
const MAX_FAILURE_MARKERS: usize = 10_000;
const MAX_FAILURE_MARKER_BYTES: usize = 4096;
const LOCK_DEADLINE: Duration = Duration::from_secs(5);

const MIN_STALE_AFTER_DAYS: i64 = 30;
const MIN_ARCHIVE_AFTER_DAYS: i64 = 90;

/// Last-resort in-process tracking when storage cannot accept a marker or
/// invalidate the ledger (mirrors Python `_FAILED_ROOTS`).
static FAILED_ROOTS: LazyLock<Mutex<HashSet<PathBuf>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Loaded and verified card read ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadLedger {
    pub tracking_since: i64,
    pub last_read: BTreeMap<String, i64>,
    pub healthy_since: Option<i64>,
    pub heartbeat: Option<i64>,
    pub recorder_error: bool,
}

/// Workspace-root disabled sentinel state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisabledSentinel {
    pub present: bool,
    pub cause: Option<String>,
}

/// Effective lifecycle coverage policy (`memory_lifecycle.policy`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoveragePolicy {
    pub enabled: bool,
    pub stale_after_days: i64,
    pub archive_after_days: i64,
    pub max_transitions_per_run: i64,
    pub heartbeat_gap_allowance_days: i64,
    pub pending_intent_max_age_days: i64,
}

impl Default for CoveragePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            stale_after_days: 30,
            archive_after_days: 90,
            max_transitions_per_run: 20,
            heartbeat_gap_allowance_days: 4,
            pending_intent_max_age_days: 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ClearedRecord {
    day: Option<i64>,
    trusted: bool,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MarkerFingerprint {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    count: i64,
}

#[cfg(not(unix))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MarkerFingerprint {
    size: u64,
    count: i64,
}

fn mark_failed_root(resolved_target: &Path) {
    if let Ok(mut roots) = FAILED_ROOTS.lock() {
        roots.insert(resolved_target.to_path_buf());
    }
}

fn discard_failed_root(resolved_target: &Path) {
    if let Ok(mut roots) = FAILED_ROOTS.lock() {
        roots.remove(resolved_target);
    }
}

fn is_failed_root(resolved_target: &Path) -> bool {
    FAILED_ROOTS
        .lock()
        .map(|roots| roots.contains(resolved_target))
        .unwrap_or(true)
}

/// Resolve `.brigade/memory-care.toml` `[lifecycle]` coverage policy with the
/// same defaults, strict validation, and floors as `memory_lifecycle.policy`.
pub fn coverage_policy(target: &Path) -> io::Result<CoveragePolicy> {
    let resolved = fsio::resolve(&fsio::expand_user(target));
    let mut policy = CoveragePolicy::default();

    let parts = [".brigade"];
    let parent = match verify_dir_chain(&resolved, &parts, false) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(policy),
        Err(err) => return Err(err),
    };
    let path = parent.join("memory-care.toml");
    let raw = match read_regular_file_confined(&resolved, &path, MAX_READ_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(policy),
        Err(err) => return Err(err),
    };
    let text = String::from_utf8(raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid utf-8 in memory-care.toml",
        )
    })?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let parsed: toml::Value = toml::from_str(text)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid memory-care.toml"))?;
    let Some(table) = parsed.get("lifecycle") else {
        return Ok(policy);
    };
    let Some(lifecycle) = table.as_table() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid lifecycle policy",
        ));
    };

    const ALLOWED_KEYS: [&str; 6] = [
        "enabled",
        "stale_after_days",
        "archive_after_days",
        "max_transitions_per_run",
        "heartbeat_gap_allowance_days",
        "pending_intent_max_age_days",
    ];
    for key in lifecycle.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid lifecycle policy",
            ));
        }
    }

    if let Some(val) = lifecycle.get("enabled") {
        let Some(b) = val.as_bool() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid lifecycle.enabled",
            ));
        };
        policy.enabled = b;
    }

    let parse_pos_int = |key: &str, default: i64| -> io::Result<i64> {
        let Some(val) = lifecycle.get(key) else {
            return Ok(default);
        };
        let Some(n) = val.as_integer() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid lifecycle.{key}"),
            ));
        };
        if n < 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid lifecycle.{key}"),
            ));
        }
        Ok(n)
    };

    policy.stale_after_days =
        parse_pos_int("stale_after_days", policy.stale_after_days)?.max(MIN_STALE_AFTER_DAYS);
    policy.archive_after_days =
        parse_pos_int("archive_after_days", policy.archive_after_days)?.max(MIN_ARCHIVE_AFTER_DAYS);
    policy.max_transitions_per_run =
        parse_pos_int("max_transitions_per_run", policy.max_transitions_per_run)?;
    policy.heartbeat_gap_allowance_days = parse_pos_int(
        "heartbeat_gap_allowance_days",
        policy.heartbeat_gap_allowance_days,
    )?;
    policy.pending_intent_max_age_days = parse_pos_int(
        "pending_intent_max_age_days",
        policy.pending_intent_max_age_days,
    )?;

    if policy.archive_after_days <= policy.stale_after_days {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "lifecycle archive window must exceed stale window",
        ));
    }
    Ok(policy)
}

/// Compute the HMAC-SHA256 hex digest for `["brigade.memory-use.v1", resolved_target, context, value]`.
fn compute_mac(resolved_target: &Path, context: &str, value: &Value, key: &[u8]) -> String {
    let envelope = json!([
        "brigade.memory-use.v1",
        resolved_target.to_string_lossy(),
        context,
        value,
    ]);
    let message = pyjson::dumps(&envelope, Style::Compact);
    hmac_sha256_hex(key, message.as_bytes())
}

/// Compute the workspace-authenticated MAC for `context` and `value`, or `None`
/// when the fixed workspace signing key is unavailable.
pub fn authenticate(target: &Path, context: &str, value: &Value) -> Option<String> {
    let resolved = fsio::resolve(&fsio::expand_user(target));
    let key = origin::workspace_key(&resolved)?;
    Some(compute_mac(&resolved, context, value, &key))
}

/// Verify a 64-character lowercase hex HMAC-SHA256 tag in constant time.
pub fn authenticated(target: &Path, context: &str, value: &Value, mac: Option<&str>) -> bool {
    let Some(mac) = mac else {
        return false;
    };
    if mac.len() != 64
        || !mac
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let Some(expected) = authenticate(target, context, value) else {
        return false;
    };
    constant_time_eq(mac.as_bytes(), expected.as_bytes())
}

fn validate_rel_parts(rel: &str) -> io::Result<Vec<&str>> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid relative path",
        ));
    }
    let mut parts = Vec::new();
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid relative path component",
            ));
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty relative path",
        ));
    }
    Ok(parts)
}

#[cfg(target_os = "linux")]
fn verify_open_fd_within(file: &File, path: &Path, canonical_root: &Path) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
    let resolved = match fs::read_link(&fd_path) {
        Ok(p) => p,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            fs::canonicalize(path)?
        }
        Err(err) => return Err(err),
    };
    if !resolved.starts_with(canonical_root) {
        return Err(io::Error::other("opened handle escapes workspace root"));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn verify_open_fd_within(_file: &File, path: &Path, canonical_root: &Path) -> io::Result<()> {
    let resolved = fs::canonicalize(path)?;
    if !resolved.starts_with(canonical_root) {
        return Err(io::Error::other("opened handle escapes workspace root"));
    }
    Ok(())
}

fn create_dir_private(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::other(
            "path component is a symlink or not a directory",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    let file = opts.open(path)?;
    if !file.metadata()?.is_dir() {
        return Err(io::Error::other("opened component is not a directory"));
    }
    Ok(file)
}

/// Walk `parts` under `resolved_target`, refusing symlinks at every step.
fn verify_dir_chain(
    resolved_target: &Path,
    parts: &[&str],
    create_dirs: bool,
) -> io::Result<PathBuf> {
    let root_handle = open_dir_nofollow(resolved_target)?;
    verify_open_fd_within(&root_handle, resolved_target, resolved_target)?;
    let mut cur = resolved_target.to_path_buf();
    for part in parts {
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(io::Error::other(
                        "path component is a symlink or not a directory",
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if !create_dirs {
                    return Err(err);
                }
                create_dir_private(&cur)?;
            }
            Err(err) => return Err(err),
        }
        let dir_handle = open_dir_nofollow(&cur)?;
        verify_open_fd_within(&dir_handle, &cur, resolved_target)?;
    }
    Ok(cur)
}

fn read_regular_file_confined(
    resolved_target: &Path,
    path: &Path,
    max_bytes: usize,
) -> io::Result<Option<Vec<u8>>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::other("expected a regular single-link file"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    verify_open_fd_within(&file, path, resolved_target)?;
    let opened = file.metadata()?;
    if !opened.file_type().is_file() {
        return Err(io::Error::other("expected a regular single-link file"));
    }
    #[cfg(unix)]
    if opened.nlink() != 1 {
        return Err(io::Error::other("expected a regular single-link file"));
    }
    let mut buf = Vec::new();
    (&mut file)
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "read coverage byte limit exceeded",
        ));
    }
    Ok(Some(buf))
}

fn read_json_confined(resolved_target: &Path, rel: &str) -> io::Result<Option<Value>> {
    let parts = validate_rel_parts(rel)?;
    let (dir_parts, name) = (&parts[..parts.len() - 1], parts[parts.len() - 1]);
    let parent = match verify_dir_chain(resolved_target, dir_parts, false) {
        Ok(p) => p,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let path = parent.join(name);
    let Some(raw) = read_regular_file_confined(resolved_target, &path, MAX_READ_BYTES)? else {
        return Ok(None);
    };
    let val: Value = serde_json::from_slice(&raw)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(Some(val))
}

fn sync_dir(path: &Path) {
    #[cfg(unix)]
    if let Ok(dir) = File::open(path) {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn write_text_atomic_confined(
    resolved_target: &Path,
    dir_parts: &[&str],
    name: &str,
    data: &str,
) -> io::Result<()> {
    let parent = verify_dir_chain(resolved_target, dir_parts, true)?;
    let dest = parent.join(name);
    // Refuse replacing an existing directory; symlinks at leaf are replaced atomically by rename.
    if let Ok(meta) = fs::symlink_metadata(&dest) {
        if meta.is_dir() {
            return Err(io::Error::other("destination is a directory"));
        }
    }
    let tmp = parent.join(format!(".{name}.{}.tmp", fsio::random_hex(8)?));
    let result = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp)?;
        file.write_all(data.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &dest)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    sync_dir(&parent);
    Ok(())
}

fn write_json_confined(resolved_target: &Path, rel: &str, value: &Value) -> io::Result<()> {
    let parts = validate_rel_parts(rel)?;
    let (dir_parts, name) = (&parts[..parts.len() - 1], parts[parts.len() - 1]);
    let text = format!("{}\n", pyjson::dumps(value, Style::Default));
    write_text_atomic_confined(resolved_target, dir_parts, name, &text)
}

fn unlink_confined(resolved_target: &Path, rel: &str) -> io::Result<()> {
    let parts = validate_rel_parts(rel)?;
    let (dir_parts, name) = (&parts[..parts.len() - 1], parts[parts.len() - 1]);
    let parent = verify_dir_chain(resolved_target, dir_parts, false)?;
    let path = parent.join(name);
    match fs::remove_file(&path) {
        Ok(()) => {
            sync_dir(&parent);
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn list_dir_names_confined(
    resolved_target: &Path,
    dir_rel: &str,
    limit: usize,
) -> io::Result<Vec<String>> {
    let parts = validate_rel_parts(dir_rel)?;
    let dir = match verify_dir_chain(resolved_target, &parts, false) {
        Ok(d) => d,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        names.push(name);
        if names.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "directory entry limit exceeded",
            ));
        }
    }
    names.sort();
    Ok(names)
}

fn list_pending(resolved_target: &Path) -> io::Result<Vec<String>> {
    let names = list_dir_names_confined(resolved_target, COVERAGE_REL, MAX_PENDING_INTENTS)?;
    Ok(names
        .into_iter()
        .filter(|name| name.ends_with(".json"))
        .map(|name| format!("{COVERAGE_REL}/{name}"))
        .collect())
}

fn marker_count(resolved_target: &Path, dir: &Path, name: &str) -> i64 {
    let path = dir.join(name);
    let Ok(Some(raw)) =
        read_regular_file_confined(resolved_target, &path, MAX_FAILURE_MARKER_BYTES)
    else {
        return 0;
    };
    let Ok(payload) = serde_json::from_slice::<Value>(&raw) else {
        return 0;
    };
    match payload.get("count").and_then(Value::as_i64) {
        Some(n) if n > 0 => n,
        _ => 0,
    }
}

fn fingerprint_for(meta: &fs::Metadata, count: i64) -> MarkerFingerprint {
    #[cfg(unix)]
    {
        MarkerFingerprint {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            count,
        }
    }
    #[cfg(not(unix))]
    {
        MarkerFingerprint {
            size: meta.len(),
            count,
        }
    }
}

fn list_failures(resolved_target: &Path) -> io::Result<HashMap<String, MarkerFingerprint>> {
    let parts = validate_rel_parts(FAILURES_REL)?;
    let dir = match verify_dir_chain(resolved_target, &parts, false) {
        Ok(d) => d,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(err) => return Err(err),
    };
    let names = list_dir_names_confined(resolved_target, FAILURES_REL, MAX_FAILURE_MARKERS)?;
    let mut markers = HashMap::new();
    for name in names {
        let path = dir.join(&name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let count = marker_count(resolved_target, &dir, &name);
        markers.insert(
            format!("{FAILURES_REL}/{name}"),
            fingerprint_for(&meta, count),
        );
    }
    Ok(markers)
}

fn unlink_if_unchanged(resolved_target: &Path, rel: &str, expected: MarkerFingerprint) {
    let Ok(parts) = validate_rel_parts(rel) else {
        return;
    };
    let (dir_parts, name) = (&parts[..parts.len() - 1], parts[parts.len() - 1]);
    let Ok(parent) = verify_dir_chain(resolved_target, dir_parts, false) else {
        return;
    };
    let path = parent.join(name);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return;
    };
    let count = marker_count(resolved_target, &parent, name);
    if fingerprint_for(&meta, count) != expected {
        return;
    }
    if fs::remove_file(&path).is_ok() {
        sync_dir(&parent);
    }
}

fn is_disabled(resolved_target: &Path) -> io::Result<bool> {
    let root = verify_dir_chain(resolved_target, &[], false)?;
    match fs::symlink_metadata(root.join(DISABLED_REL)) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

fn sentinel_problem(meta: &fs::Metadata) -> Option<&'static str> {
    if !meta.file_type().is_file() {
        return Some("not a regular file");
    }
    #[cfg(unix)]
    if meta.nlink() != 1 {
        return Some("multiple hard links");
    }
    None
}

/// Inspect the workspace-root disabled sentinel without following symlinks.
pub fn disabled_sentinel(target: &Path) -> DisabledSentinel {
    let resolved = fsio::resolve(&fsio::expand_user(target));
    let root = match verify_dir_chain(&resolved, &[], false) {
        Ok(r) => r,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return DisabledSentinel {
                present: false,
                cause: None,
            };
        }
        Err(_) => {
            return DisabledSentinel {
                present: true,
                cause: Some("unreadable".into()),
            };
        }
    };
    let path = root.join(DISABLED_REL);
    let entry = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return DisabledSentinel {
                present: false,
                cause: None,
            };
        }
        Err(_) => {
            return DisabledSentinel {
                present: true,
                cause: Some("unreadable".into()),
            };
        }
    };
    if let Some(problem) = sentinel_problem(&entry) {
        return DisabledSentinel {
            present: true,
            cause: Some(problem.into()),
        };
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = match opts.open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return DisabledSentinel {
                present: false,
                cause: None,
            };
        }
        Err(_) => {
            return DisabledSentinel {
                present: true,
                cause: Some("unreadable".into()),
            };
        }
    };
    if verify_open_fd_within(&file, &path, &resolved).is_err() {
        return DisabledSentinel {
            present: true,
            cause: Some("unreadable".into()),
        };
    }
    let Ok(opened) = file.metadata() else {
        return DisabledSentinel {
            present: true,
            cause: Some("unreadable".into()),
        };
    };
    #[cfg(unix)]
    if (opened.dev(), opened.ino()) != (entry.dev(), entry.ino()) {
        return DisabledSentinel {
            present: true,
            cause: Some("changed".into()),
        };
    }
    if let Some(problem) = sentinel_problem(&opened) {
        return DisabledSentinel {
            present: true,
            cause: Some(problem.into()),
        };
    }
    let mut data = Vec::with_capacity(DISABLED_CAUSE_BYTES + 1);
    if (&mut file)
        .take(DISABLED_CAUSE_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .is_err()
    {
        return DisabledSentinel {
            present: true,
            cause: Some("unreadable".into()),
        };
    }
    if data.len() > DISABLED_CAUSE_BYTES {
        data.truncate(DISABLED_CAUSE_BYTES);
    }
    let cause = String::from_utf8_lossy(&data).trim().to_string();
    DisabledSentinel {
        present: true,
        cause: Some(if cause.is_empty() {
            "empty".into()
        } else {
            cause
        }),
    }
}

fn record_failure(resolved_target: &Path, today: i64) {
    mark_failed_root(resolved_target);
    let today_str = format_iso_date(today);
    let name = format!("{today_str}.json");

    if let Ok(parts) = validate_rel_parts(FAILURES_REL) {
        let count = verify_dir_chain(resolved_target, &parts, false)
            .map(|dir| marker_count(resolved_target, &dir, &name))
            .unwrap_or(0)
            + 1;
        let body = format!(
            "{}\n",
            pyjson::dumps(&json!({"day": today_str, "count": count}), Style::Default)
        );
        if write_text_atomic_confined(resolved_target, &parts, &name, &body).is_ok() {
            return;
        }
    }

    if write_text_atomic_confined(resolved_target, &[], DISABLED_REL, "recorder-error\n").is_ok() {
        return;
    }

    let _ = unlink_confined(resolved_target, READS_REL);
}

fn stored_since(resolved_target: &Path) -> Option<i64> {
    let payload = read_json_confined(resolved_target, READS_REL).ok()??;
    let since_str = payload.get("healthy_since")?.as_str()?;
    parse_iso_date(since_str)
}

fn cleared_record(resolved_target: &Path, today: i64) -> ClearedRecord {
    let payload = match read_json_confined(resolved_target, CLEARED_REL) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return ClearedRecord {
                day: None,
                trusted: true,
            };
        }
        Err(_) => {
            return ClearedRecord {
                day: None,
                trusted: false,
            };
        }
    };
    let Some(obj) = payload.as_object() else {
        return ClearedRecord {
            day: None,
            trusted: false,
        };
    };
    let Some(day) = obj
        .get("day")
        .and_then(Value::as_str)
        .and_then(parse_iso_date)
    else {
        return ClearedRecord {
            day: None,
            trusted: false,
        };
    };
    if day <= today {
        ClearedRecord {
            day: Some(day),
            trusted: true,
        }
    } else {
        ClearedRecord {
            day: None,
            trusted: false,
        }
    }
}

/// Result of attempting to clear `.brigade-read-recorder-disabled`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClearDisabledResult {
    pub cleared: bool,
    pub recorded: bool,
    pub reason: Option<String>,
}

fn reset_coverage(resolved_target: &Path, today: i64) -> bool {
    let ledger = load_at(resolved_target, today);
    let today_str = format_iso_date(today);
    let tracking = ledger.tracking_since.min(today);
    let mut last_read = serde_json::Map::new();
    for (key, day) in ledger.last_read {
        if day <= today {
            last_read.insert(key, Value::String(format_iso_date(day)));
        }
    }
    let value = json!({
        "tracking_since": format_iso_date(tracking),
        "healthy_since": today_str,
        "heartbeat": today_str,
        "coverage_days": [today_str],
        "last_read": Value::Object(last_read),
    });
    let Some(mac) = authenticate(resolved_target, READS_REL, &value) else {
        return false;
    };
    let mut signed = value.as_object().cloned().unwrap_or_default();
    signed.insert("mac".to_string(), Value::String(mac));
    write_json_confined(resolved_target, READS_REL, &Value::Object(signed)).is_ok()
}

/// Clear a plain root sentinel after starting a fresh coverage window at UTC today.
pub fn clear_disabled(target: &Path) -> ClearDisabledResult {
    clear_disabled_at(target, today_utc_days())
}

/// Clear a plain root sentinel after starting a fresh coverage window at `today`.
pub fn clear_disabled_at(target: &Path, today: i64) -> ClearDisabledResult {
    let fail = |reason: &str| ClearDisabledResult {
        cleared: false,
        recorded: false,
        reason: Some(reason.to_string()),
    };
    let resolved = fsio::resolve(&fsio::expand_user(target));
    let root = match verify_dir_chain(&resolved, &[], false) {
        Ok(r) => r,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return fail("missing"),
        Err(_) => return fail("unreadable"),
    };
    let path = root.join(DISABLED_REL);
    let entry = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return fail("missing"),
        Err(_) => return fail("unreadable"),
    };
    if let Some(problem) = sentinel_problem(&entry) {
        return fail(problem);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = match opts.open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return fail("missing"),
        Err(_) => return fail("unreadable"),
    };
    if verify_open_fd_within(&file, &path, &resolved).is_err() {
        return fail("unreadable");
    }
    let Ok(opened) = file.metadata() else {
        return fail("unreadable");
    };
    #[cfg(unix)]
    if (opened.dev(), opened.ino()) != (entry.dev(), entry.ino()) {
        return fail("changed");
    }
    if let Some(problem) = sentinel_problem(&opened) {
        return fail(problem);
    }
    let mut cause = Vec::with_capacity(DISABLED_CAUSE_BYTES + 1);
    if (&mut file)
        .take(DISABLED_CAUSE_BYTES as u64 + 1)
        .read_to_end(&mut cause)
        .is_err()
    {
        return fail("unreadable");
    }
    if cause.len() > DISABLED_CAUSE_BYTES {
        cause.truncate(DISABLED_CAUSE_BYTES);
    }
    drop(file);

    if origin::workspace_key(&resolved).is_some() {
        let Ok(_guard) = acquire_ledger_lock(&resolved) else {
            return fail("coverage reset failed");
        };
        if !reset_coverage(&resolved, today) {
            return fail("coverage reset failed");
        }
    }

    let current = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return fail("missing"),
        Err(_) => return fail("unreadable"),
    };
    #[cfg(unix)]
    if (current.dev(), current.ino()) != (opened.dev(), opened.ino())
        || sentinel_problem(&current).is_some()
    {
        return fail("changed");
    }
    #[cfg(not(unix))]
    if sentinel_problem(&current).is_some() {
        return fail("changed");
    }
    if let Err(err) = fs::remove_file(&path) {
        if err.kind() == io::ErrorKind::NotFound {
            return fail("missing");
        }
        return fail("unreadable");
    }
    if let Ok(dir) = fs::File::open(&root) {
        let _ = dir.sync_all();
    }

    let recorded = write_json_confined(
        &resolved,
        CLEARED_REL,
        &json!({
            "sentinel": DISABLED_REL,
            "day": format_iso_date(today),
            "cause_sha256": sha256_hex(&cause),
        }),
    )
    .is_ok();
    ClearDisabledResult {
        cleared: true,
        recorded,
        reason: None,
    }
}

fn error_ledger(today: i64) -> ReadLedger {
    ReadLedger {
        tracking_since: today,
        last_read: BTreeMap::new(),
        healthy_since: None,
        heartbeat: None,
        recorder_error: true,
    }
}

/// Load and verify `.brigade/memory/card-reads.json` at UTC today.
pub fn load(target: &Path) -> ReadLedger {
    load_at(target, today_utc_days())
}

/// Load and verify `.brigade/memory/card-reads.json` for a specific UTC day.
pub fn load_at(target: &Path, today: i64) -> ReadLedger {
    let resolved = fsio::resolve(&fsio::expand_user(target));
    let Ok(Some(Value::Object(mut obj))) = read_json_confined(&resolved, READS_REL) else {
        return error_ledger(today);
    };
    let mac = obj.remove("mac");
    let mac_str = mac.as_ref().and_then(Value::as_str);
    let body_value = Value::Object(obj.clone());
    if !authenticated(&resolved, READS_REL, &body_value, mac_str) {
        return error_ledger(today);
    }

    let Some(since) = obj
        .get("healthy_since")
        .and_then(Value::as_str)
        .and_then(parse_iso_date)
    else {
        return error_ledger(today);
    };
    let Some(heartbeat) = obj
        .get("heartbeat")
        .and_then(Value::as_str)
        .and_then(parse_iso_date)
    else {
        return error_ledger(today);
    };
    let Some(tracking_since) = obj
        .get("tracking_since")
        .and_then(Value::as_str)
        .and_then(parse_iso_date)
    else {
        return error_ledger(today);
    };

    let Ok(policy) = coverage_policy(&resolved) else {
        return error_ledger(today);
    };
    let allowance = policy.heartbeat_gap_allowance_days;

    let Some(days_arr) = obj.get("coverage_days").and_then(Value::as_array) else {
        return error_ledger(today);
    };
    let mut history = Vec::with_capacity(days_arr.len());
    for item in days_arr {
        let Some(day) = item.as_str().and_then(parse_iso_date) else {
            return error_ledger(today);
        };
        history.push(day);
    }
    if history.is_empty()
        || history[0] != since
        || *history.last().unwrap() != heartbeat
        || tracking_since > since
        || history
            .windows(2)
            .any(|w| !(1..=allowance.saturating_add(1)).contains(&(w[1] - w[0])))
    {
        return error_ledger(today);
    }

    let cleared = cleared_record(&resolved, today);
    if !cleared.trusted {
        return error_ledger(today);
    }
    let effective_since = match cleared.day {
        Some(day) if day > since => day,
        _ => since,
    };

    let Some(last_read_obj) = obj.get("last_read").and_then(Value::as_object) else {
        return error_ledger(today);
    };
    let mut last_read = BTreeMap::new();
    for (k, v) in last_read_obj {
        let Some(day) = v.as_str().and_then(parse_iso_date) else {
            return error_ledger(today);
        };
        last_read.insert(k.clone(), day);
    }

    let has_pending = list_pending(&resolved)
        .map(|v| !v.is_empty())
        .unwrap_or(true);
    let has_failures = list_failures(&resolved)
        .map(|v| !v.is_empty())
        .unwrap_or(true);
    let disabled = is_disabled(&resolved).unwrap_or(true);
    let recorder_error = has_pending || has_failures || disabled || is_failed_root(&resolved);

    ReadLedger {
        tracking_since,
        last_read,
        healthy_since: Some(effective_since),
        heartbeat: Some(heartbeat),
        recorder_error,
    }
}

/// Whether `ledger` establishes uninterrupted read coverage for at least `days`
/// ending on `today`.
pub fn covered(ledger: &ReadLedger, today: i64, days: i64) -> bool {
    !ledger.recorder_error
        && ledger.heartbeat == Some(today)
        && ledger.healthy_since.is_some_and(|since| {
            let span = today - since;
            span >= 0 && span >= days
        })
}

/// Most recent read day for any of `keys` not after `today`.
pub fn last_read<I, S>(ledger: &ReadLedger, keys: I, today: Option<i64>) -> Option<i64>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let today = today.unwrap_or_else(today_utc_days);
    keys.into_iter()
        .filter_map(|k| ledger.last_read.get(k.as_ref()).copied())
        .filter(|&day| day <= today)
        .max()
}

/// Confined check proving whether `.brigade/receipt-signing-key` is genuinely absent.
/// Returns `Ok(true)` only when `.brigade` or the key file does not exist and no
/// parent component is a symlink. Returns `Ok(false)` when the key exists (even
/// as a dangling symlink or unreadable/bad-perms file), and `Err` on unsafe
/// parents or I/O errors.
fn workspace_key_is_absent(resolved_target: &Path) -> io::Result<bool> {
    let brigade_dir = match verify_dir_chain(resolved_target, &[".brigade"], false) {
        Ok(d) => d,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(err) => return Err(err),
    };
    match fs::symlink_metadata(brigade_dir.join(KEY_NAME)) {
        Ok(_) => Ok(false),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(err),
    }
}

fn acquire_ledger_lock(resolved_target: &Path) -> io::Result<FileLock> {
    let parent = verify_dir_chain(resolved_target, &[".brigade", "memory"], true)?;
    let lock_path = parent.join("card-reads.lock");
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(io::Error::other("lock path is a symlink or directory"));
        }
    }
    FileLock::acquire(&lock_path, LOCK_DEADLINE)
}

/// Record use and its pending intent under `.brigade/memory/card-reads.lock`.
pub fn record<I, S>(target: &Path, keys: I, today: Option<i64>) -> bool
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let resolved = fsio::resolve(&fsio::expand_user(target));
    let keys: Vec<String> = keys.into_iter().map(Into::into).collect();
    if origin::workspace_key(&resolved).is_none() {
        return record_locked(&resolved, &keys, today);
    }
    match acquire_ledger_lock(&resolved) {
        Ok(_guard) => record_locked(&resolved, &keys, today),
        Err(_) => {
            record_failure(&resolved, today.unwrap_or_else(today_utc_days));
            false
        }
    }
}

fn record_locked(resolved_target: &Path, keys: &[String], today: Option<i64>) -> bool {
    let today = today.unwrap_or_else(today_utc_days);
    let today_str = format_iso_date(today);
    let Ok(token) = fsio::random_hex(16) else {
        record_failure(resolved_target, today);
        return false;
    };
    let intent = format!("{COVERAGE_REL}/{token}.json");

    let attempt = (|| -> io::Result<bool> {
        // No authority means transitions are already disabled. Do not accumulate
        // an intent for every content open in an unconfigured workspace.
        if origin::workspace_key(resolved_target).is_none() {
            if workspace_key_is_absent(resolved_target)? {
                return Ok(false);
            }
            record_failure(resolved_target, today);
            return Ok(false);
        }
        if is_disabled(resolved_target)? {
            return Ok(false);
        }

        write_json_confined(
            resolved_target,
            &intent,
            &json!({"state": "pending", "day": today_str}),
        )?;

        let ledger = load_at(resolved_target, today);
        let cleared = cleared_record(resolved_target, today);
        let stored = stored_since(resolved_target);
        let clamped =
            !cleared.trusted || cleared.day.is_some_and(|cd| stored.is_none_or(|s| s < cd));
        let limits = coverage_policy(resolved_target)?;
        let failures = list_failures(resolved_target)?;

        let mut errors = Vec::new();
        for pending in list_pending(resolved_target)? {
            if pending == intent {
                continue;
            }
            let payload = match read_json_confined(resolved_target, &pending) {
                Ok(Some(payload)) => Some(payload),
                Ok(None) => continue,
                Err(err) if err.kind() == io::ErrorKind::InvalidData => None,
                Err(err) => return Err(err),
            };
            let parsed_intent = payload.and_then(|payload| {
                let obj = payload.as_object()?;
                let state = obj.get("state").and_then(Value::as_str)?;
                if state != "error" && state != "pending" {
                    return None;
                }
                let day = obj
                    .get("day")
                    .and_then(Value::as_str)
                    .and_then(parse_iso_date)?;
                if day > today {
                    return None;
                }
                Some((state.to_string(), day))
            });

            match parsed_intent {
                None => {
                    // Keep only a body-free reason. Do not copy attacker-controlled
                    // payloads or filenames into the quarantine receipt.
                    let quarantine = sha256_hex(pending.as_bytes());
                    write_json_confined(
                        resolved_target,
                        &format!("{QUARANTINE_REL}/{quarantine}.json"),
                        &json!({"reason": "malformed-intent", "day": today_str}),
                    )?;
                    errors.push(pending);
                }
                Some((state, day)) => {
                    if state == "error" || (today - day) >= limits.pending_intent_max_age_days {
                        errors.push(pending);
                    }
                }
            }
        }

        let gap_ok = ledger.heartbeat.is_some_and(|hb| {
            let gap = today - hb;
            gap >= 0 && gap <= limits.heartbeat_gap_allowance_days.saturating_add(1)
        });
        let since = if !errors.is_empty()
            || !failures.is_empty()
            || clamped
            || is_failed_root(resolved_target)
            || ledger.healthy_since.is_none()
            || !gap_ok
        {
            today
        } else {
            ledger.healthy_since.unwrap_or(today)
        };

        let mut days: BTreeMap<String, i64> = ledger
            .last_read
            .into_iter()
            .filter(|(_, day)| *day <= today)
            .collect();
        for key in keys {
            days.entry(key.clone())
                .and_modify(|existing| *existing = (*existing).max(today))
                .or_insert(today);
        }

        let mut history_set: BTreeSet<String> = BTreeSet::new();
        if since != today {
            let existing = read_json_confined(resolved_target, READS_REL)?
                .ok_or_else(|| io::Error::other("missing ledger during update"))?;
            let existing_days = existing
                .get("coverage_days")
                .and_then(Value::as_array)
                .ok_or_else(|| io::Error::other("missing coverage_days"))?;
            for item in existing_days {
                let s = item
                    .as_str()
                    .ok_or_else(|| io::Error::other("non-string coverage_day"))?;
                history_set.insert(s.to_string());
            }
        }
        history_set.insert(today_str.clone());
        let history: Vec<Value> = history_set.into_iter().map(Value::String).collect();

        let mut last_read_map = Map::new();
        for (k, v) in days {
            last_read_map.insert(k, Value::String(format_iso_date(v)));
        }

        let mut value_map = Map::new();
        value_map.insert(
            "tracking_since".into(),
            Value::String(format_iso_date(ledger.tracking_since.min(today))),
        );
        value_map.insert(
            "healthy_since".into(),
            Value::String(format_iso_date(since)),
        );
        value_map.insert("heartbeat".into(), Value::String(today_str.clone()));
        value_map.insert("coverage_days".into(), Value::Array(history));
        value_map.insert("last_read".into(), Value::Object(last_read_map));

        let value = Value::Object(value_map.clone());
        let mac = authenticate(resolved_target, READS_REL, &value)
            .ok_or_else(|| io::Error::other("workspace receipt signing key unavailable"))?;
        value_map.insert("mac".into(), Value::String(mac));
        write_json_confined(resolved_target, READS_REL, &Value::Object(value_map))?;

        for err_intent in &errors {
            unlink_confined(resolved_target, err_intent)?;
        }
        for (marker, fp) in &failures {
            unlink_if_unchanged(resolved_target, marker, *fp);
        }
        unlink_confined(resolved_target, &intent)?;
        discard_failed_root(resolved_target);
        Ok(true)
    })();

    match attempt {
        Ok(recorded) => recorded,
        Err(_) => {
            record_failure(resolved_target, today);
            let _ = write_json_confined(
                resolved_target,
                &intent,
                &json!({"state": "error", "day": today_str}),
            );
            false
        }
    }
}

/// Record already-delivered card content under both its workspace-relative path
/// and its canonical card identity (`memory_card_reads.record_content`).
pub fn record_content(target: &Path, text: &str, rel: &str) {
    record_content_at(target, text, rel, None);
}

/// Testable variant of [`record_content`] accepting an explicit UTC day.
pub fn record_content_at(target: &Path, text: &str, rel: &str, today: Option<i64>) {
    let normalized = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .replace("\r\n", "\n");
    let card_id = card_identity_from_text(&normalized, rel);
    let _ = record(target, [rel.to_string(), card_id], today);
}
