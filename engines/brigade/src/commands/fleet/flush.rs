//! Native `brigade fleet flush` spool flush with advisory flock, poisoned-batch
//! bisection, bounded dead-lettering, and stuck-head health tracking.
//!
//! Wire- and file-compatible with Python's `fleet_client_spool_lock.py`,
//! `fleet_client_spool_entry.py`, and `fleet_client_flush.py`.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use brigade_fleet_client::reads::events_batch_is_poison;
use brigade_fleet_client::{Env, FleetClient, FleetError};
use brigade_verify_engine::sha256::sha256_hex;
use serde_json::{Map, Value};

pub const SPOOL_DIRNAME: &str = "fleet-spool";
pub const DEAD_LETTER_SUFFIX: &str = ".rejected.jsonl";
pub const STUCK_SUFFIX: &str = ".stuck.jsonl";
pub const FLUSH_BATCH_SIZE: usize = 100;
pub const DEAD_LETTER_MAX_RECORDS: usize = 200;
pub const DEAD_LETTER_MAX_EVENT_BYTES: usize = 16 * 1024;
pub const REASON_MAX_CHARS: usize = 200;
pub const WHOLE_BATCH_REJECT_BUDGET: usize = 4;
const SPOOL_TEMP_ATTEMPTS: usize = 64;

const IDENTITY_FIELDS: [&str; 6] = ["node_id", "run_id", "sequence", "digest", "ts", "state"];

/// Python-compatible node ID sanitization: keeps Unicode alphanumerics, `-`, `_`;
/// replaces everything else (including `.`) with `_`; falls back to `"unknown"`.
pub fn sanitize_node_id(node_id: &str) -> String {
    let safe: String = node_id
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() {
        "unknown".to_string()
    } else {
        safe
    }
}

pub fn spool_path(home: &Path, node_id: &str) -> PathBuf {
    home.join(SPOOL_DIRNAME)
        .join(format!("{}.jsonl", sanitize_node_id(node_id)))
}

pub fn lock_path(spool: &Path) -> PathBuf {
    let name = spool
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown.jsonl".to_string());
    spool.with_file_name(format!("{name}.lock"))
}

pub fn dead_letter_path(spool: &Path) -> PathBuf {
    let stem = spool
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_string());
    spool.with_file_name(format!("{stem}{DEAD_LETTER_SUFFIX}"))
}

pub fn stuck_path(spool: &Path) -> PathBuf {
    let stem = spool
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "unknown".to_string());
    spool.with_file_name(format!("{stem}{STUCK_SUFFIX}"))
}

/// Encode a JSON value matching Python's `json.dumps(event, sort_keys=True)`:
/// sorted object keys, `", "` and `": "` separators, and `ensure_ascii=True`.
pub fn encode_python_json(value: &Value) -> String {
    let mut out = String::new();
    write_python_json(value, &mut out);
    out
}

fn write_python_json(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_python_json_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                write_python_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (idx, key) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                write_python_json_string(key, out);
                out.push_str(": ");
                write_python_json(&map[key], out);
            }
            out.push('}');
        }
    }
}

fn write_python_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c if (c as u32) <= 0xFFFF => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

fn sanitize_reason(reason: &str) -> String {
    reason
        .chars()
        .map(|ch| if ch.is_control() { '?' } else { ch })
        .take(REASON_MAX_CHARS)
        .collect()
}

fn format_utc_iso8601_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let micros = dur.subsec_micros();
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}+00:00")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Inspect a path without following symlinks.
/// Returns `Ok(true)` if it is a regular file, `Ok(false)` if absent or non-file directory,
/// and `Err` if it is a symlink (including dangling symlinks) or cannot be inspected.
fn check_regular_non_symlink(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("fleet spool path is a symlink: {}", path.display()));
            }
            Ok(meta.is_file())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("fleet spool could not be inspected: {err}")),
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "fleet spool directory is a symlink: {}",
                dir.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "fleet spool directory is not a directory: {}",
                dir.display()
            ));
        }
        return Ok(());
    }
    fs::create_dir_all(dir)
        .map_err(|err| format!("failed creating fleet spool directory: {err}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Persistent advisory flock guard on `<spool>.lock` (never unlinks on drop).
struct SpoolLockGuard {
    file: File,
}

impl SpoolLockGuard {
    fn acquire(spool: &Path) -> Result<Self, String> {
        let Some(parent) = spool.parent() else {
            return Err("fleet spool path has no parent directory".to_string());
        };
        ensure_private_dir(parent)?;
        let lp = lock_path(spool);
        if let Ok(meta) = fs::symlink_metadata(&lp) {
            if meta.file_type().is_symlink() {
                return Err(format!("fleet spool lock is a symlink: {}", lp.display()));
            }
            if !meta.is_file() {
                return Err(format!(
                    "fleet spool lock is not a regular file: {}",
                    lp.display()
                ));
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lp)
            .map_err(|err| format!("failed opening fleet spool lock: {err}"))?;
        let meta = file
            .metadata()
            .map_err(|err| format!("failed inspecting fleet spool lock: {err}"))?;
        if !meta.is_file() {
            return Err(format!(
                "fleet spool lock is not a regular file: {}",
                lp.display()
            ));
        }
        file.lock()
            .map_err(|err| format!("failed acquiring fleet spool lock: {err}"))?;
        Ok(Self { file })
    }
}

impl Drop for SpoolLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn read_spool(path: &Path) -> Result<Vec<Map<String, Value>>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("fleet spool path is a symlink: {}", path.display()));
            }
            if !meta.is_file() {
                return Err(format!(
                    "fleet spool is not a regular file: {}",
                    path.display()
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("fleet spool could not be read: {err}")),
    }
    let text =
        fs::read_to_string(path).map_err(|err| format!("fleet spool could not be read: {err}"))?;
    let mut records = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(line) {
            records.push(map);
        }
    }
    Ok(records)
}

fn write_spool_atomic(path: &Path, records: &[Map<String, Value>]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("fleet spool path is a symlink: {}", path.display()));
        }
    }
    if records.is_empty() {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("failed removing empty spool: {err}")),
        }
        return Ok(());
    }
    let Some(parent) = path.parent() else {
        return Err("fleet spool path has no parent directory".to_string());
    };
    let base_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "spool.jsonl".to_string());
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    let mut created: Option<(PathBuf, File)> = None;
    for attempt in 0..SPOOL_TEMP_ATTEMPTS {
        let candidate = parent.join(format!(".{base_name}.{pid}.{nanos}.{attempt}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                created = Some((candidate, f));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(format!("failed creating spool temp file: {err}")),
        }
    }
    let Some((tmp_path, mut tmp_file)) = created else {
        return Err("fleet spool exhausted private temp-name attempts".to_string());
    };

    let mut body = String::new();
    for rec in records {
        body.push_str(&encode_python_json(&Value::Object(rec.clone())));
        body.push('\n');
    }
    let write_res = tmp_file
        .write_all(body.as_bytes())
        .and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed writing fleet spool: {err}"));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed replacing fleet spool: {err}"));
    }
    Ok(())
}

/// Read the durable poison-head health marker for `spool`, matching
/// `fleet_client_flush.read_stuck`.
pub fn read_stuck(spool: &Path) -> Option<u64> {
    if !matches!(check_regular_non_symlink(spool), Ok(true)) {
        return None;
    }
    let marker = stuck_path(spool);
    let records = read_spool(&marker).ok()?;
    if !matches!(check_regular_non_symlink(spool), Ok(true)) {
        return None;
    }
    if records.len() != 1 {
        return None;
    }
    records[0].get("head_poison_count")?.as_u64()
}

fn record_stuck(spool: &Path, count: usize) {
    let mut rec = Map::new();
    rec.insert("head_poison_count".to_string(), Value::from(count as u64));
    let _ = write_spool_atomic(&stuck_path(spool), &[rec]);
}

fn clear_stuck(spool: &Path) {
    let marker = stuck_path(spool);
    if let Ok(meta) = fs::symlink_metadata(&marker) {
        if meta.file_type().is_symlink() {
            return;
        }
    }
    let _ = fs::remove_file(&marker);
}

#[derive(Default)]
struct Bisection {
    delivered: usize,
    dead: Vec<(Map<String, Value>, String)>,
    pending: Vec<(Map<String, Value>, String)>,
    proven: bool,
    consecutive_singles: usize,
    stopped: bool,
    aborted: bool,
}

impl Bisection {
    fn commit_pending(&mut self) {
        if !self.pending.is_empty() {
            self.dead.append(&mut self.pending);
        }
    }
}

enum PostOutcome {
    Ok,
    Poison(String),
    Transport,
}

fn post_batch(rt: &tokio::runtime::Runtime, client: &FleetClient, batch: &[Map<String, Value>]) -> PostOutcome {
    let body = Value::Array(batch.iter().cloned().map(Value::Object).collect());
    match rt.block_on(client.post_events(&body)) {
        Ok(()) => PostOutcome::Ok,
        Err(ref err) if events_batch_is_poison(err) => {
            let reason = match err {
                FleetError::Http { status, .. } => {
                    format!("hub rejected batch with HTTP {status}")
                }
                other => other.to_string(),
            };
            PostOutcome::Poison(reason)
        }
        Err(_) => PostOutcome::Transport,
    }
}

fn bisect(
    chunk: &[Map<String, Value>],
    error_reason: &str,
    rt: &tokio::runtime::Runtime,
    client: &FleetClient,
    result: &mut Bisection,
) {
    if chunk.len() == 1 {
        let reason = sanitize_reason(error_reason);
        if result.proven {
            result.dead.push((chunk[0].clone(), reason));
        } else {
            result.pending.push((chunk[0].clone(), reason));
            result.consecutive_singles += 1;
            if result.consecutive_singles >= WHOLE_BATCH_REJECT_BUDGET {
                result.aborted = true;
            }
        }
        return;
    }
    let middle = chunk.len() / 2;
    for half in [&chunk[..middle], &chunk[middle..]] {
        match post_batch(rt, client, half) {
            PostOutcome::Ok => {
                result.delivered += half.len();
                if !result.proven {
                    result.proven = true;
                    result.commit_pending();
                }
            }
            PostOutcome::Poison(reason) => {
                bisect(half, &reason, rt, client, result);
            }
            PostOutcome::Transport => {
                result.stopped = true;
            }
        }
        if result.stopped || result.aborted {
            return;
        }
    }
}

fn write_dead_letter(spool: &Path, rejected: &[(Map<String, Value>, String)]) -> bool {
    let target = dead_letter_path(spool);
    let mut records = match read_spool(&target) {
        Ok(r) => r,
        Err(_) => return false,
    };
    let mut known: HashSet<String> = records
        .iter()
        .filter_map(|r| r.get("fingerprint").and_then(Value::as_str).map(String::from))
        .collect();
    let rejected_at = format_utc_iso8601_now();

    for (event, reason) in rejected {
        let encoded = encode_python_json(&Value::Object(event.clone()));
        let fingerprint = sha256_hex(encoded.as_bytes());
        if !known.insert(fingerprint.clone()) {
            continue;
        }
        let mut record = Map::new();
        for key in IDENTITY_FIELDS {
            record.insert(
                key.to_string(),
                event.get(key).cloned().unwrap_or(Value::Null),
            );
        }
        record.insert("fingerprint".to_string(), Value::String(fingerprint));
        record.insert("reason".to_string(), Value::String(reason.clone()));
        record.insert("rejected_at".to_string(), Value::String(rejected_at.clone()));
        if encoded.len() <= DEAD_LETTER_MAX_EVENT_BYTES {
            record.insert("event".to_string(), Value::Object(event.clone()));
        } else {
            record.insert("event_omitted".to_string(), Value::Bool(true));
        }
        records.push(record);
    }

    let start = records.len().saturating_sub(DEAD_LETTER_MAX_RECORDS);
    write_spool_atomic(&target, &records[start..]).is_ok()
}

fn flush_locked(
    spool: &Path,
    rt: &tokio::runtime::Runtime,
    client: &FleetClient,
) -> Result<usize, String> {
    let events = read_spool(spool)?;
    if events.is_empty() {
        clear_stuck(spool);
        match fs::remove_file(spool) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("failed removing empty spool: {err}")),
        }
        return Ok(0);
    }

    let mut outcome = Bisection::default();
    let mut index = 0usize;
    while index < events.len() {
        let end = (index + FLUSH_BATCH_SIZE).min(events.len());
        let batch = &events[index..end];
        match post_batch(rt, client, batch) {
            PostOutcome::Ok => {
                outcome.delivered += batch.len();
                if !outcome.proven {
                    outcome.proven = true;
                    outcome.commit_pending();
                }
                index = end;
            }
            PostOutcome::Poison(reason) => {
                bisect(batch, &reason, rt, client, &mut outcome);
                if outcome.aborted {
                    record_stuck(spool, outcome.consecutive_singles);
                    break;
                }
                if outcome.stopped {
                    break;
                }
                index = end;
            }
            PostOutcome::Transport => {
                outcome.stopped = true;
                break;
            }
        }
    }

    if !outcome.aborted && !outcome.stopped {
        outcome.commit_pending();
    }
    if outcome.delivered > 0 {
        clear_stuck(spool);
    }
    if outcome.delivered == 0 && outcome.dead.is_empty() {
        return Ok(0);
    }

    let handled = outcome.delivered + outcome.dead.len();
    let mut remaining = events[handled..].to_vec();
    if !outcome.dead.is_empty() && !write_dead_letter(spool, &outcome.dead) {
        let mut requeued: Vec<Map<String, Value>> = outcome
            .dead
            .into_iter()
            .map(|(event, _)| event)
            .collect();
        requeued.append(&mut remaining);
        remaining = requeued;
    }
    write_spool_atomic(spool, &remaining)?;
    Ok(outcome.delivered)
}

/// Entry point for `brigade fleet flush`.
/// Returns `(node_id, delivered_events, event_error)`.
pub fn flush_events_from_env() -> (String, usize, Option<String>) {
    let env = Env::from_process();
    let client = match FleetClient::from_env(&env) {
        Ok(c) => c,
        Err(err) => {
            let node_id = brigade_fleet_client::node::resolve_node_id(&env);
            return (node_id, 0, Some(err.to_string()));
        }
    };
    let node_id = client.node_id().to_string();
    if client.hub_url().is_empty() {
        return (node_id, 0, None);
    }
    let Some(home) = env.absolute_brigade_home() else {
        return (
            node_id,
            0,
            Some("BRIGADE_HOME must be an absolute path".to_string()),
        );
    };
    let spool = spool_path(&home, &node_id);
    let has_spool = match check_regular_non_symlink(&spool) {
        Ok(v) => v,
        Err(err) => return (node_id, 0, Some(err)),
    };
    let has_stuck = match check_regular_non_symlink(&stuck_path(&spool)) {
        Ok(v) => v,
        Err(err) => return (node_id, 0, Some(err)),
    };
    if !has_spool && !has_stuck {
        return (node_id, 0, None);
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => return (node_id, 0, Some(format!("runtime init failed: {err}"))),
    };
    let _guard = match SpoolLockGuard::acquire(&spool) {
        Ok(g) => g,
        Err(err) => return (node_id, 0, Some(err)),
    };
    match flush_locked(&spool, &rt, &client) {
        Ok(delivered) => (node_id, delivered, None),
        Err(err) => (node_id, 0, Some(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_node_id_matches_python_rules() {
        assert_eq!(sanitize_node_id("node.alpha/1"), "node_alpha_1");
        assert_eq!(sanitize_node_id("abc-123_XYZ"), "abc-123_XYZ");
        assert_eq!(sanitize_node_id(""), "unknown");
        assert_eq!(sanitize_node_id("   "), "___");
    }

    #[test]
    fn dead_letter_and_stuck_paths_use_spool_stem() {
        let spool = spool_path(Path::new("/tmp/brigade-home"), "node.1");
        assert_eq!(
            spool,
            PathBuf::from("/tmp/brigade-home/fleet-spool/node_1.jsonl")
        );
        assert_eq!(
            lock_path(&spool),
            PathBuf::from("/tmp/brigade-home/fleet-spool/node_1.jsonl.lock")
        );
        assert_eq!(
            dead_letter_path(&spool),
            PathBuf::from("/tmp/brigade-home/fleet-spool/node_1.rejected.jsonl")
        );
        assert_eq!(
            stuck_path(&spool),
            PathBuf::from("/tmp/brigade-home/fleet-spool/node_1.stuck.jsonl")
        );
    }
}
