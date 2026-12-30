//! Private before-images and compare-and-swap decisions for memory care
//! (`src/brigade/memory_care_journal.py`).

use crate::care::has_symlink_component;
use crate::care::scan::is_read_only;
use crate::config::{self, relative_path};
use crate::fsio::{self, FileLock};
use crate::pyjson::{self, Style};
use crate::vault::kernel::{self, MutationKind, MutationSpec};
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const JOURNAL_REL: &str = ".brigade/memory-care/journal";
pub const FIX_JOURNAL_REL: &str = ".brigade/memory-care/fix-journal";
pub const CARE_LOCK_REL: &str = ".brigade/memory-care/care.lock";
const LOCK_DEADLINE: Duration = Duration::from_secs(2);

static DECISION_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[0-9]{8}T[0-9]{6}Z-[a-z]+-[0-9a-f]{8}|fix-[0-9a-f]{12})$")
        .expect("static regex")
});

static KIND_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z]+$").expect("static regex"));

#[derive(Debug, Clone)]
pub struct Change {
    pub path: String,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
    pub mode: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub decision_id: String,
    pub kind: String,
    pub reason: String,
    pub card_id: Option<String>,
    pub created_at: String,
    pub paths: Vec<String>,
    pub after_sha256: BTreeMap<String, Option<String>>,
    pub hub: Option<Value>,
    pub undoes: Option<String>,
    pub undone_by: Option<String>,
}

impl Decision {
    pub fn to_json(&self) -> Value {
        let mut after_map = Map::new();
        for (k, v) in &self.after_sha256 {
            after_map.insert(
                k.clone(),
                match v {
                    Some(s) => Value::String(s.clone()),
                    None => Value::Null,
                },
            );
        }
        json!({
            "decision_id": self.decision_id,
            "kind": self.kind,
            "reason": self.reason,
            "card_id": self.card_id,
            "created_at": self.created_at,
            "paths": self.paths,
            "after_sha256": Value::Object(after_map),
            "hub": self.hub,
            "undoes": self.undoes,
            "undone_by": self.undone_by,
        })
    }
}

pub fn acquire_care_lock(target: &Path) -> Result<FileLock, String> {
    let lock_path = safe_path(target, CARE_LOCK_REL)?;
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("memory care lock dir: {e}"))?;
    }
    FileLock::acquire(&lock_path, LOCK_DEADLINE).map_err(|_| "memory care busy".to_string())
}

pub fn safe_path(target: &Path, rel: &str) -> Result<PathBuf, String> {
    relative_path(rel, "path").map_err(|e| e.to_string())?;
    if rel.contains('\\') {
        return Err("path must use POSIX separators".to_string());
    }
    if has_symlink_component(target, rel) {
        if rel.starts_with(JOURNAL_REL) {
            return Err(format!(
                "symlink path: {rel}; the memory-care journal contains a symlink; inspect and remove it"
            ));
        }
        return Err(format!("symlink path: {rel}"));
    }
    Ok(target.join(rel))
}

fn journal_rel_for(decision_id: &str) -> &'static str {
    if decision_id.starts_with("fix-") {
        FIX_JOURNAL_REL
    } else {
        JOURNAL_REL
    }
}

pub fn decision_dir(target: &Path, decision_id: &str) -> Result<PathBuf, String> {
    if !DECISION_ID_RE.is_match(decision_id) {
        return Err("invalid decision id".to_string());
    }
    let root = journal_rel_for(decision_id);
    safe_path(target, &format!("{root}/{decision_id}"))
}

pub fn load_payload(target: &Path, decision_id: &str) -> Result<Map<String, Value>, String> {
    decision_dir(target, decision_id)?;
    let root = journal_rel_for(decision_id);
    let path = safe_path(target, &format!("{root}/{decision_id}/decision.json"))?;
    let raw = fs::read_to_string(&path).map_err(|_| "decision not found".to_string())?;
    let val: Value =
        serde_json::from_str(&raw).map_err(|_| "invalid decision record: json".to_string())?;
    let mut obj = val
        .as_object()
        .cloned()
        .ok_or_else(|| "decision not found".to_string())?;
    if decision_id.starts_with("fix-") && obj.get("paths").is_none() {
        let file = obj
            .get("file")
            .and_then(Value::as_str)
            .ok_or_else(|| "invalid decision record: file".to_string())?
            .to_string();
        let after_sha = obj
            .get("after_sha256")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let issue_type = obj
            .get("issue_type")
            .and_then(Value::as_str)
            .unwrap_or("fix")
            .to_string();
        let field = obj
            .get("field")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let created_at = obj
            .get("applied_at")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut after_map = Map::new();
        after_map.insert(
            file.clone(),
            after_sha.map(Value::String).unwrap_or(Value::Null),
        );
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("committed");
        let phase = if status == "undone" {
            "undone"
        } else {
            "committed"
        };
        obj.insert("kind".to_string(), json!("fix"));
        obj.insert("reason".to_string(), json!(format!("{issue_type}:{field}")));
        obj.insert("card_id".to_string(), Value::Null);
        obj.insert("created_at".to_string(), json!(created_at));
        obj.insert("phase".to_string(), json!(phase));
        obj.insert("paths".to_string(), json!([file]));
        obj.insert("after_sha256".to_string(), Value::Object(after_map));
        obj.insert("before_absent".to_string(), json!([false]));
        obj.insert("hub".to_string(), Value::Null);
        obj.entry("undoes".to_string()).or_insert(Value::Null);
        obj.entry("undone_by".to_string()).or_insert(Value::Null);
    }
    Ok(obj)
}

pub fn validate_record(p: &Map<String, Value>) -> Result<(), String> {
    for key in ["decision_id", "kind", "reason", "created_at", "phase"] {
        if !p.get(key).is_some_and(Value::is_string) {
            return Err(format!("invalid decision record: {key}"));
        }
    }
    for key in ["card_id", "undoes", "undone_by"] {
        match p.get(key) {
            Some(Value::String(_)) | Some(Value::Null) => {}
            _ => return Err(format!("invalid decision record: {key}")),
        }
    }
    match p.get("hub") {
        Some(Value::Object(_)) | Some(Value::Null) => {}
        _ => return Err("invalid decision record: hub".to_string()),
    }
    let paths = p
        .get("paths")
        .and_then(Value::as_array)
        .ok_or_else(|| "invalid decision record: paths".to_string())?;
    let mut path_strs = Vec::with_capacity(paths.len());
    for item in paths {
        let Some(s) = item.as_str() else {
            return Err("invalid decision record: paths".to_string());
        };
        path_strs.push(s.to_string());
    }
    let after = p
        .get("after_sha256")
        .and_then(Value::as_object)
        .ok_or_else(|| "invalid decision record: after_sha256".to_string())?;
    for (k, v) in after {
        if k.is_empty() || (!v.is_string() && !v.is_null()) {
            return Err("invalid decision record: after_sha256".to_string());
        }
    }
    for path in &path_strs {
        if !after.contains_key(path) {
            return Err("invalid decision record: after_sha256".to_string());
        }
    }
    let absent = p
        .get("before_absent")
        .and_then(Value::as_array)
        .ok_or_else(|| "invalid decision record: before_absent".to_string())?;
    if absent.len() != path_strs.len() || !absent.iter().all(Value::is_boolean) {
        return Err("invalid decision record: before_absent".to_string());
    }
    if p.get("phase").and_then(Value::as_str) == Some("prepared") {
        let prep = p
            .get("prepared_paths")
            .and_then(Value::as_array)
            .ok_or_else(|| "invalid decision record: prepared_paths".to_string())?;
        if !prep.iter().all(Value::is_string) {
            return Err("invalid decision record: prepared_paths".to_string());
        }
        let after_bytes = p
            .get("after_bytes")
            .and_then(Value::as_array)
            .ok_or_else(|| "invalid decision record: after_bytes".to_string())?;
        if after_bytes.len() != path_strs.len()
            || !after_bytes.iter().all(|v| v.is_string() || v.is_null())
        {
            return Err("invalid decision record: after_bytes".to_string());
        }
    }
    Ok(())
}

pub fn decision_from_payload(p: &Map<String, Value>) -> Result<Decision, String> {
    let paths: Vec<String> = p
        .get("paths")
        .and_then(Value::as_array)
        .ok_or_else(|| "invalid decision record: paths".to_string())?
        .iter()
        .map(|v| v.as_str().unwrap_or("").to_string())
        .collect();
    let mut after_sha256 = BTreeMap::new();
    if let Some(map) = p.get("after_sha256").and_then(Value::as_object) {
        for (k, v) in map {
            after_sha256.insert(k.clone(), v.as_str().map(ToString::to_string));
        }
    }
    Ok(Decision {
        decision_id: p
            .get("decision_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "invalid decision record: decision_id".to_string())?
            .to_string(),
        kind: p
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| "invalid decision record: kind".to_string())?
            .to_string(),
        reason: p
            .get("reason")
            .and_then(Value::as_str)
            .ok_or_else(|| "invalid decision record: reason".to_string())?
            .to_string(),
        card_id: p
            .get("card_id")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        created_at: p
            .get("created_at")
            .and_then(Value::as_str)
            .ok_or_else(|| "invalid decision record: created_at".to_string())?
            .to_string(),
        paths,
        after_sha256,
        hub: p
            .get("hub")
            .and_then(|v| if v.is_null() { None } else { Some(v.clone()) }),
        undoes: p
            .get("undoes")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        undone_by: p
            .get("undone_by")
            .and_then(Value::as_str)
            .map(ToString::to_string),
    })
}

pub fn load(target: &Path, decision_id: &str) -> Result<Decision, String> {
    let payload = load_payload(target, decision_id)?;
    decision_from_payload(&payload)
}

pub fn current(target: &Path, rel: &str) -> Result<Option<Vec<u8>>, String> {
    let path = safe_path(target, rel)?;
    if !path.exists() {
        return Ok(None);
    }
    fs::read(&path).map(Some).map_err(|e| format!("{rel}: {e}"))
}

pub fn before_bytes(
    target: &Path,
    decision: &Decision,
    path: &str,
) -> Result<Option<Vec<u8>>, String> {
    let index = decision
        .paths
        .iter()
        .position(|p| p == path)
        .ok_or_else(|| format!("path not in decision: {path}"))?;
    let p = load_payload(target, &decision.decision_id)?;
    let absent = p
        .get("before_absent")
        .and_then(Value::as_array)
        .and_then(|arr| arr.get(index))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if absent {
        return Ok(None);
    }
    let ddir = decision_dir(target, &decision.decision_id)?;
    let root = journal_rel_for(&decision.decision_id);
    let rel_bin = if decision.decision_id.starts_with("fix-") {
        format!("{root}/{}/before.md", decision.decision_id)
    } else {
        format!("{root}/{}/before/{index}.bin", decision.decision_id)
    };
    if has_symlink_component(target, &rel_bin) {
        return Err(format!("symlink path: {rel_bin}"));
    }
    let bin_path = if decision.decision_id.starts_with("fix-") {
        ddir.join("before.md")
    } else {
        ddir.join("before").join(format!("{index}.bin"))
    };
    let meta = fs::symlink_metadata(&bin_path)
        .map_err(|e| format!("missing before-image for {path}: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!("before-image is not a regular file: {rel_bin}"));
    }
    fs::read(&bin_path)
        .map(Some)
        .map_err(|e| format!("missing before-image for {path}: {e}"))
}

pub fn index_paths_from_payload(p: &Map<String, Value>) -> BTreeSet<String> {
    p.get("index_paths")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_extension(format!(
        "tmp.{}",
        fsio::random_hex(6).unwrap_or_else(|_| "000000".to_string())
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

fn utc_now_parts() -> (String, String) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = now.div_euclid(86_400);
    let secs = now.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;
    (
        format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z"),
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+00:00"),
    )
}

pub fn new_decision_id(kind: &str) -> (String, String) {
    let (stamp, iso) = utc_now_parts();
    let hex = fsio::random_hex(4).unwrap_or_else(|_| "00000000".to_string());
    (format!("{stamp}-{kind}-{hex}"), iso)
}

fn json_bytes(payload: &Map<String, Value>) -> Vec<u8> {
    let mut s = pyjson::dumps(&Value::Object(payload.clone()), Style::Indent2);
    s.push('\n');
    s.into_bytes()
}

fn file_mode(target: &Path, rel: &str) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = safe_path(target, rel).ok()?;
        let meta = fs::metadata(p).ok()?;
        Some(meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = (target, rel);
        None
    }
}

fn execute_phase(
    target: &Path,
    decision_id: &str,
    phase: &str,
    changes: &[Change],
) -> Result<(), String> {
    if changes.is_empty() {
        return Ok(());
    }
    let mut mutations = Vec::with_capacity(changes.len());
    for c in changes {
        let dest = safe_path(target, &c.path)?;
        let kind = match (&c.before, &c.after) {
            (None, Some(_)) => MutationKind::Create,
            (Some(_), Some(_)) => MutationKind::Replace,
            (Some(_), None) => MutationKind::Remove,
            (None, None) => continue,
        };
        let mode = if c.after.is_none() {
            None
        } else if c.path.starts_with(&format!("{JOURNAL_REL}/")) {
            Some(0o600)
        } else {
            c.mode.or_else(|| {
                if c.before.is_some() {
                    file_mode(target, &c.path)
                } else {
                    None
                }
            })
        };
        mutations.push(MutationSpec {
            destination: dest,
            display_path: c.path.clone(),
            mutation: kind,
            expected_before: kernel::content_digest(c.before.as_deref()),
            desired_after: kernel::content_digest(c.after.as_deref()),
            staged_bytes: c.after.clone(),
            mode,
            propagate_error: false,
            containment_root: Some(target.to_path_buf()),
        });
    }
    if mutations.is_empty() {
        return Ok(());
    }
    let base_op_id = format!("care-{decision_id}-{phase}");
    let mut operation_id = base_op_id.clone();
    let mut attempt: u32 = 2;
    while matches!(
        kernel::operation_status(target, &operation_id).as_deref(),
        Some("superseded")
    ) {
        operation_id = format!("{base_op_id}-{attempt}");
        attempt = attempt.saturating_add(1);
    }
    let plan = kernel::build_plan(
        operation_id,
        "memory-care".to_string(),
        decision_id.to_string(),
        mutations,
        target,
    )
    .map_err(|e| e.diagnostic)?;
    let receipt = kernel::execute(&plan, target).map_err(|e| e.diagnostic)?;
    if receipt.terminal_state != "committed" {
        return Err(format!("kernel {}", receipt.terminal_state));
    }
    Ok(())
}

fn b64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(b: u8) -> Result<u32, String> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64".to_string()),
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let pad1 = chunk[2] == b'=';
        let pad2 = chunk[3] == b'=';
        let c = if pad1 { 0 } else { val(chunk[2])? };
        let d = if pad2 { 0 } else { val(chunk[3])? };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xff) as u8);
        if !pad1 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !pad2 {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    b64_decode(input)
}

pub fn encode_base64(bytes: &[u8]) -> String {
    b64_encode(bytes)
}

fn check_writable_changes(target: &Path, changes: &[Change]) -> Result<(), String> {
    let cfg = config::config_or_default(target).map_err(|e| e.to_string())?;
    for c in changes {
        safe_path(target, &c.path)?;
        if is_read_only(&cfg, &c.path) {
            return Err(format!("read-only path: {}", c.path));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn commit(
    target: &Path,
    kind: &str,
    reason: &str,
    card_id: Option<&str>,
    changes: &[Change],
    hub: Option<Value>,
    undoes: Option<&str>,
    metadata: Option<Map<String, Value>>,
) -> Result<Decision, String> {
    if changes.is_empty() || !KIND_RE.is_match(kind) {
        return Err("empty changes or invalid kind".to_string());
    }
    check_writable_changes(target, changes)?;
    let (decision_id, created_at) = new_decision_id(kind);
    let dir = decision_dir(target, &decision_id)?;
    let before_dir = dir.join("before");
    fs::create_dir_all(&before_dir).map_err(|e| format!("create journal dir: {e}"))?;

    let mut paths = Vec::with_capacity(changes.len());
    let mut after_sha256 = Map::new();
    let mut before_absent = Vec::with_capacity(changes.len());
    let mut modes = Map::new();

    for (idx, c) in changes.iter().enumerate() {
        paths.push(Value::String(c.path.clone()));
        let digest = c
            .after
            .as_deref()
            .map(|b| Value::String(kernel::content_digest(Some(b))))
            .unwrap_or(Value::Null);
        after_sha256.insert(c.path.clone(), digest);
        if let Some(ref before) = c.before {
            before_absent.push(Value::Bool(false));
            write_bytes_atomic(&before_dir.join(format!("{idx}.bin")), before)
                .map_err(|e| format!("write before-image: {e}"))?;
            if let Some(m) = c.mode.or_else(|| file_mode(target, &c.path)) {
                modes.insert(c.path.clone(), json!(m));
            }
        } else {
            before_absent.push(Value::Bool(true));
        }
    }

    let mut payload = metadata.unwrap_or_default();
    payload.insert("decision_id".to_string(), json!(decision_id));
    payload.insert("kind".to_string(), json!(kind));
    payload.insert("reason".to_string(), json!(reason));
    payload.insert(
        "card_id".to_string(),
        card_id.map(|s| json!(s)).unwrap_or(Value::Null),
    );
    payload.insert("created_at".to_string(), json!(created_at));
    payload.insert("paths".to_string(), Value::Array(paths));
    payload.insert("after_sha256".to_string(), Value::Object(after_sha256));
    payload.insert("hub".to_string(), hub.unwrap_or(Value::Null));
    payload.insert(
        "undoes".to_string(),
        undoes.map(|s| json!(s)).unwrap_or(Value::Null),
    );
    payload.insert("undone_by".to_string(), Value::Null);
    payload.insert("phase".to_string(), json!("committed"));
    payload.insert("status".to_string(), json!("committed"));
    payload.insert("before_absent".to_string(), Value::Array(before_absent));
    payload.insert("modes".to_string(), Value::Object(modes));

    let res = execute_phase(target, &decision_id, "apply", changes);
    if let Err(err) = res {
        let op_exists = kernel::operation_dir(target, &format!("care-{decision_id}-apply"))
            .map(|p| p.exists())
            .unwrap_or(false);
        if !op_exists && !dir.join("decision.json").exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        return Err(err);
    }
    write_bytes_atomic(&dir.join("decision.json"), &json_bytes(&payload))
        .map_err(|e| format!("write decision.json: {e}"))?;
    load(target, &decision_id)
}

#[allow(clippy::too_many_arguments)]
pub fn commit_phased(
    target: &Path,
    kind: &str,
    reason: &str,
    card_id: Option<&str>,
    changes: &[Change],
    prepared_paths: &[String],
    hub: Option<Value>,
    undoes: Option<&str>,
    metadata: Option<Map<String, Value>>,
) -> Result<Decision, String> {
    if changes.is_empty() || !KIND_RE.is_match(kind) {
        return Err("empty changes or invalid kind".to_string());
    }
    check_writable_changes(target, changes)?;
    for c in changes {
        let live = current(target, &c.path)?;
        if live != c.before {
            return Err(format!("{} changed before prepare", c.path));
        }
    }
    let (decision_id, created_at) = new_decision_id(kind);
    let dir = decision_dir(target, &decision_id)?;
    let before_dir = dir.join("before");
    fs::create_dir_all(&before_dir).map_err(|e| format!("create journal dir: {e}"))?;

    let mut paths = Vec::with_capacity(changes.len());
    let mut after_sha256 = Map::new();
    let mut before_absent = Vec::with_capacity(changes.len());
    let mut after_bytes = Vec::with_capacity(changes.len());
    let mut modes = Map::new();

    for (idx, c) in changes.iter().enumerate() {
        paths.push(Value::String(c.path.clone()));
        let digest = c
            .after
            .as_deref()
            .map(|b| Value::String(kernel::content_digest(Some(b))))
            .unwrap_or(Value::Null);
        after_sha256.insert(c.path.clone(), digest);
        if let Some(ref before) = c.before {
            before_absent.push(Value::Bool(false));
            write_bytes_atomic(&before_dir.join(format!("{idx}.bin")), before)
                .map_err(|e| format!("write before-image: {e}"))?;
            if let Some(m) = c.mode.or_else(|| file_mode(target, &c.path)) {
                modes.insert(c.path.clone(), json!(m));
            }
        } else {
            before_absent.push(Value::Bool(true));
        }
        after_bytes.push(
            c.after
                .as_deref()
                .map(|b| Value::String(b64_encode(b)))
                .unwrap_or(Value::Null),
        );
    }

    let mut payload = metadata.unwrap_or_default();
    payload.insert("decision_id".to_string(), json!(decision_id));
    payload.insert("kind".to_string(), json!(kind));
    payload.insert("reason".to_string(), json!(reason));
    payload.insert(
        "card_id".to_string(),
        card_id.map(|s| json!(s)).unwrap_or(Value::Null),
    );
    payload.insert("created_at".to_string(), json!(created_at));
    payload.insert("paths".to_string(), Value::Array(paths));
    payload.insert("after_sha256".to_string(), Value::Object(after_sha256));
    payload.insert("hub".to_string(), hub.unwrap_or(Value::Null));
    payload.insert(
        "undoes".to_string(),
        undoes.map(|s| json!(s)).unwrap_or(Value::Null),
    );
    payload.insert("undone_by".to_string(), Value::Null);
    payload.insert("phase".to_string(), json!("prepared"));
    payload.insert("status".to_string(), json!("prepared"));
    payload.insert("before_absent".to_string(), Value::Array(before_absent));
    payload.insert("prepared_paths".to_string(), json!(prepared_paths));
    payload.insert("after_bytes".to_string(), Value::Array(after_bytes));
    payload.insert("modes".to_string(), Value::Object(modes));

    let decision_rel = format!("{JOURNAL_REL}/{decision_id}/decision.json");
    let prep_set: BTreeSet<&str> = prepared_paths.iter().map(String::as_str).collect();
    let mut prepare_changes: Vec<Change> = changes
        .iter()
        .filter(|c| prep_set.contains(c.path.as_str()))
        .cloned()
        .collect();
    prepare_changes.push(Change {
        path: decision_rel.clone(),
        before: None,
        after: Some(json_bytes(&payload)),
        mode: None,
    });
    if let Err(err) = execute_phase(target, &decision_id, "prepare", &prepare_changes) {
        let op_exists = kernel::operation_dir(target, &format!("care-{decision_id}-prepare"))
            .map(|p| p.exists())
            .unwrap_or(false);
        if !op_exists && !dir.join("decision.json").exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        return Err(err);
    }

    let mut finish_changes: Vec<Change> = changes
        .iter()
        .filter(|c| !prep_set.contains(c.path.as_str()))
        .cloned()
        .collect();
    if let Some(prev_id) = undoes {
        let mut prev = load_payload(target, prev_id)?;
        prev.insert("phase".to_string(), json!("undone"));
        prev.insert("undone_by".to_string(), json!(decision_id));
        let prev_rel = format!("{JOURNAL_REL}/{prev_id}/decision.json");
        let prev_before = current(target, &prev_rel)?;
        finish_changes.push(Change {
            path: prev_rel,
            before: prev_before,
            after: Some(json_bytes(&prev)),
            mode: None,
        });
    }
    let final_phase = if kind == "undo" {
        "undone"
    } else {
        "committed"
    };
    let mut final_payload = payload.clone();
    final_payload.insert("phase".to_string(), json!(final_phase));
    final_payload.insert("status".to_string(), json!("committed"));
    let dec_before = current(target, &decision_rel)?;
    finish_changes.push(Change {
        path: decision_rel,
        before: dec_before,
        after: Some(json_bytes(&final_payload)),
        mode: None,
    });

    execute_phase(target, &decision_id, "finish", &finish_changes)?;
    load(target, &decision_id)
}

pub fn annotate(
    target: &Path,
    decision_id: &str,
    updates: Map<String, Value>,
) -> Result<Decision, String> {
    let mut payload = load_payload(target, decision_id)?;
    for (k, v) in updates {
        payload.insert(k, v);
    }
    let path = decision_dir(target, decision_id)?.join("decision.json");
    write_bytes_atomic(&path, &json_bytes(&payload))
        .map_err(|e| format!("write decision.json: {e}"))?;
    load(target, decision_id)
}

pub fn mark_undone(target: &Path, decision_id: &str, undone_by: &str) -> Result<Decision, String> {
    let mut updates = Map::new();
    updates.insert("undone_by".to_string(), json!(undone_by));
    updates.insert("phase".to_string(), json!("undone"));
    if decision_id.starts_with("fix-") {
        updates.insert("status".to_string(), json!("undone"));
    }
    annotate(target, decision_id, updates)
}

pub fn revert(target: &Path, decision_id: &str, reason: &str) -> Result<Decision, String> {
    let d = load(target, decision_id)?;
    if d.kind == "undo" {
        return Err("cannot undo an undo decision".to_string());
    }
    if let Some(ref existing_undo) = d.undone_by {
        if load_payload(target, existing_undo)
            .ok()
            .and_then(|p| {
                p.get("phase")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
            })
            .as_deref()
            != Some("abandoned")
        {
            return Err("decision already undone".to_string());
        }
    }
    let payload = load_payload(target, decision_id)?;
    let modes = payload.get("modes").and_then(Value::as_object);
    let mut changes = Vec::with_capacity(d.paths.len());
    for path in &d.paths {
        let live = current(target, path)?;
        let live_digest = live.as_deref().map(|b| kernel::content_digest(Some(b)));
        let expected = d.after_sha256.get(path).cloned().flatten();
        if live_digest != expected {
            if d.kind == "inbox" && path.starts_with("memory/cards/") {
                return Err("card-changed-by-later-decision: card changed by a later decision. Undo the later decision first.".to_string());
            }
            return Err(format!("{path} changed after decision"));
        }
        let before = before_bytes(target, &d, path)?;
        let mode = modes
            .and_then(|m| m.get(path))
            .and_then(Value::as_u64)
            .map(|v| v as u32);
        changes.push(Change {
            path: path.clone(),
            before: live,
            after: before,
            mode,
        });
    }
    let undo_decision = commit(
        target,
        "undo",
        reason,
        d.card_id.as_deref(),
        &changes,
        None,
        Some(decision_id),
        None,
    )?;
    mark_undone(target, decision_id, &undo_decision.decision_id)?;
    Ok(undo_decision)
}

pub fn resolve_prepared(target: &Path, decision_id: Option<&str>) -> Result<Vec<Value>, String> {
    let root = target.join(JOURNAL_REL);
    if !root.exists() {
        return Ok(Vec::new());
    }
    if has_symlink_component(target, JOURNAL_REL) {
        return Err(format!(
            "symlink path: {JOURNAL_REL}; the memory-care journal contains a symlink; inspect and remove it"
        ));
    }

    let mut ids: Vec<String> = Vec::new();
    if let Some(id) = decision_id {
        if !DECISION_ID_RE.is_match(id) {
            return Err("invalid decision id".to_string());
        }
        ids.push(id.to_string());
    } else {
        let mut entries: Vec<String> = fs::read_dir(&root)
            .map_err(|e| format!("read journal dir: {e}"))?
            .filter_map(|res| res.ok())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        entries.sort();
        ids = entries;
    }

    let mut results = Vec::new();
    for id in ids {
        if !DECISION_ID_RE.is_match(&id) {
            continue;
        }
        let dir = safe_path(target, &format!("{JOURNAL_REL}/{id}"))?;
        let dec_path = dir.join("decision.json");
        if !dec_path.exists() {
            continue;
        }
        let payload = match load_payload(target, &id) {
            Ok(p) => p,
            Err(err) => {
                results.push(json!({
                    "decision_id": id,
                    "phase": "unreadable",
                    "reason": err,
                }));
                continue;
            }
        };
        if payload.get("phase").and_then(Value::as_str) != Some("prepared") {
            continue;
        }
        if let Err(err) = validate_record(&payload) {
            results.push(json!({
                "decision_id": id,
                "phase": "quarantined",
                "reason": err,
            }));
            continue;
        }
        let d = match decision_from_payload(&payload) {
            Ok(d) => d,
            Err(err) => {
                results.push(json!({
                    "decision_id": id,
                    "phase": "quarantined",
                    "reason": err,
                }));
                continue;
            }
        };
        let prep_set: BTreeSet<String> = payload
            .get("prepared_paths")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let after_bytes_arr = payload
            .get("after_bytes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let modes = payload.get("modes").and_then(Value::as_object);

        let mut changes = Vec::new();
        let mut drifted = false;
        let mut drift_reason = String::new();
        let mut prepared_load_error = false;

        for (idx, path) in d.paths.iter().enumerate() {
            let live = match current(target, path) {
                Ok(v) => Some(v),
                Err(err) => {
                    if !drifted {
                        drifted = true;
                        drift_reason = err;
                    }
                    None
                }
            };
            let before = match before_bytes(target, &d, path) {
                Ok(v) => Some(v),
                Err(err) => {
                    if !drifted {
                        drifted = true;
                        drift_reason = err;
                    }
                    None
                }
            };
            let after = match after_bytes_arr.get(idx) {
                Some(Value::String(encoded)) => match b64_decode(encoded) {
                    Ok(bytes) => Some(Some(bytes)),
                    Err(err) => {
                        if !drifted {
                            drifted = true;
                            drift_reason = err;
                        }
                        None
                    }
                },
                _ => Some(None),
            };
            if let (Some(live_val), Some(before_val), Some(after_val)) = (live, before, after) {
                if prep_set.contains(path) {
                    if live_val != after_val && !drifted {
                        drifted = true;
                        drift_reason = format!("{path} changed while prepared");
                    }
                } else if live_val != before_val && !drifted {
                    drifted = true;
                    drift_reason = format!("{path} changed while prepared");
                }
                let mode = modes
                    .and_then(|m| m.get(path))
                    .and_then(Value::as_u64)
                    .map(|v| v as u32);
                changes.push(Change {
                    path: path.clone(),
                    before: before_val,
                    after: after_val,
                    mode,
                });
            } else if prep_set.contains(path) {
                prepared_load_error = true;
            }
        }

        let decision_rel = format!("{JOURNAL_REL}/{id}/decision.json");
        let prefix = format!("care-{id}-");
        let matching_unfinished: Vec<(String, Value)> = kernel::unfinished_operations(target)
            .into_iter()
            .filter(|(op_id, _)| *op_id == id || op_id.starts_with(&prefix))
            .collect();
        let mut blocked_op: Option<String> = None;
        for (op_id, op_journal) in matching_unfinished {
            let can_supersede = op_journal
                .get("mutations")
                .and_then(Value::as_array)
                .map(|muts| {
                    !muts.is_empty()
                        && muts.iter().all(|m| {
                            let Some(p) = m.get("display_path").and_then(Value::as_str) else {
                                return false;
                            };
                            let Some(exp_before) = m.get("expected_before").and_then(Value::as_str)
                            else {
                                return false;
                            };
                            match current(target, p) {
                                Ok(live) => kernel::content_digest(live.as_deref()) == exp_before,
                                Err(_) => false,
                            }
                        })
                })
                .unwrap_or(false);
            if !(can_supersede && kernel::supersede(target, &op_id).is_ok()) {
                blocked_op = Some(op_id);
                break;
            }
        }
        if let Some(op_id) = blocked_op {
            results.push(json!({
                "decision_id": id,
                "phase": "operator_required",
                "reason": format!(
                    "unfinished kernel operation {op_id} under .brigade/projection/operations/{op_id} with partial state; inspect before-images before retrying"
                ),
            }));
            continue;
        }
        if drifted {
            let source_missing = d.paths.iter().enumerate().any(|(idx, path)| {
                if prep_set.contains(path) {
                    return false;
                }
                let scheduled_removal = !matches!(after_bytes_arr.get(idx), Some(Value::String(_)));
                scheduled_removal
                    && match current(target, path) {
                        Ok(None) | Err(_) => true,
                        Ok(Some(_)) => false,
                    }
            });
            let mut cleanup: Vec<Change> = Vec::new();
            let mut restorable = !source_missing && !prepared_load_error;
            if !source_missing {
                for c in &changes {
                    if !prep_set.contains(&c.path) {
                        continue;
                    }
                    match current(target, &c.path) {
                        Ok(live) if live == c.after => {
                            cleanup.push(Change {
                                path: c.path.clone(),
                                before: live,
                                after: c.before.clone(),
                                mode: c.mode,
                            });
                        }
                        Ok(live) if live == c.before => {}
                        _ => {
                            restorable = false;
                        }
                    }
                }
                if !cleanup.is_empty()
                    && (check_writable_changes(target, &cleanup).is_err()
                        || execute_phase(target, &id, "repair", &cleanup).is_err())
                {
                    restorable = false;
                }
            }
            let mut abandoned = payload.clone();
            abandoned.insert("phase".to_string(), json!("abandoned"));
            abandoned.insert("status".to_string(), json!("abandoned"));
            abandoned.insert("abandoned_reason".to_string(), json!(drift_reason));
            abandoned.insert("restorable".to_string(), json!(restorable));
            let _ = write_bytes_atomic(&dec_path, &json_bytes(&abandoned));
            results.push(json!({
                "decision_id": id,
                "phase": "abandoned",
                "reason": drift_reason,
                "restorable": restorable,
            }));
            continue;
        }

        let mut pending: Vec<Change> = changes
            .into_iter()
            .filter(|c| !prep_set.contains(&c.path))
            .collect();
        if let Some(ref prev_id) = d.undoes {
            let mut prev = match load_payload(target, prev_id) {
                Ok(p) => p,
                Err(err) => {
                    results.push(json!({
                        "decision_id": id,
                        "phase": "operator_required",
                        "reason": format!("cannot load undone decision {prev_id}: {err}"),
                    }));
                    continue;
                }
            };
            prev.insert("phase".to_string(), json!("undone"));
            prev.insert("undone_by".to_string(), json!(id));
            let prev_rel = format!("{JOURNAL_REL}/{prev_id}/decision.json");
            let prev_before = current(target, &prev_rel).ok().flatten();
            pending.push(Change {
                path: prev_rel,
                before: prev_before,
                after: Some(json_bytes(&prev)),
                mode: Some(0o600),
            });
        }
        if let Err(err) = check_writable_changes(target, &pending) {
            results.push(json!({
                "decision_id": id,
                "phase": "operator_required",
                "reason": err,
            }));
            continue;
        }
        let final_phase = if d.kind == "undo" {
            "undone"
        } else {
            "committed"
        };
        let mut final_payload = payload.clone();
        final_payload.insert("phase".to_string(), json!(final_phase));
        final_payload.insert("status".to_string(), json!("committed"));
        let dec_before = current(target, &decision_rel).ok().flatten();
        pending.push(Change {
            path: decision_rel,
            before: dec_before,
            after: Some(json_bytes(&final_payload)),
            mode: None,
        });

        match execute_phase(target, &id, "finish", &pending) {
            Ok(()) => {
                results.push(json!({
                    "decision_id": id,
                    "phase": final_phase,
                    "reason": "recovered prepared decision",
                }));
            }
            Err(err) => {
                results.push(json!({
                    "decision_id": id,
                    "phase": "operator_required",
                    "reason": err,
                }));
            }
        }
    }

    Ok(results)
}
