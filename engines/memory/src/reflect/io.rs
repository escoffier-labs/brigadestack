//! Safe bounded IO, canonical JSON hashing, and Crockford ULID event IDs for `memory reflect`.
//!
//! Zero `unsafe` code: uses `O_NOFOLLOW` + symlink-component checks + metadata verification.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use crate::proposals::ops::{canonical_json_bytes, sha256_hex};

pub const MAX_CARD_BYTES: usize = 256 * 1024;
pub const MAX_STATE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_INPUT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CORPUS_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_FILES: usize = 1024;
pub const MAX_LIST: usize = 64;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
static LAST_EVENT: Mutex<u128> = Mutex::new(0);

#[derive(Debug, Clone)]
pub enum ReflectIoError {
    NotFound(String),
    Invalid(String),
    Io(String),
}

impl std::fmt::Display for ReflectIoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(m) | Self::Invalid(m) | Self::Io(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ReflectIoError {}

pub fn sha256(data: &[u8]) -> String {
    sha256_hex(data)
}

pub fn json_bytes(value: &Value) -> Vec<u8> {
    canonical_json_bytes(value)
}

pub fn relative(value: &str) -> Result<String, ReflectIoError> {
    if value.is_empty() || value.len() > 1024 || value.contains('\\') || value == "." {
        return Err(ReflectIoError::Invalid("invalid relative path".into()));
    }
    if value.starts_with('/') || value.ends_with('/') {
        return Err(ReflectIoError::Invalid(
            "path must be canonical and relative without traversal".into(),
        ));
    }
    // Reject Windows drive prefix like C:...
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ReflectIoError::Invalid(
            "path must be canonical and relative without traversal".into(),
        ));
    }
    let parts: Vec<&str> = value.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err(ReflectIoError::Invalid(
            "path must be canonical and relative without traversal".into(),
        ));
    }
    Ok(value.to_string())
}

#[cfg(unix)]
pub fn current_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = fs::metadata("/proc/self") {
        return Some(meta.uid());
    }
    let out = std::process::Command::new("id").arg("-u").output().ok()?;
    if out.status.success() {
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    } else {
        None
    }
}

#[cfg(not(unix))]
pub fn current_uid() -> Option<u32> {
    None
}

pub fn has_symlink_in_path(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => return true,
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn check_directory(path: &Path, private: bool) -> Result<(), ReflectIoError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ReflectIoError::Io("unsafe directory traversal".into()));
    }
    if has_symlink_in_path(path) {
        return Err(ReflectIoError::Io("symlink directory refused".into()));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            ReflectIoError::NotFound(format!("directory not found: {}", path.display()))
        } else {
            ReflectIoError::Io(e.to_string())
        }
    })?;
    if !meta.file_type().is_dir() {
        return Err(ReflectIoError::Io("path is not a directory".into()));
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Some(uid) = current_uid() {
            if meta.uid() != uid {
                return Err(ReflectIoError::Io(
                    "state directory has another owner".into(),
                ));
            }
        }
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

pub fn ensure_private_dir(path: &Path) -> Result<(), ReflectIoError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ReflectIoError::Io("unsafe directory traversal".into()));
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ReflectIoError::Io("unsafe directory traversal".into()));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                            return Err(ReflectIoError::Io("unsafe directory component".into()));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&cur).map_err(|err| ReflectIoError::Io(err.to_string()))?;
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(0o700));
                        }
                    }
                    Err(e) => return Err(ReflectIoError::Io(e.to_string())),
                }
            }
        }
    }
    check_directory(path, true)
}

fn open_nofollow_readonly(path: &Path) -> Result<File, ReflectIoError> {
    if let Some(parent) = path.parent() {
        if has_symlink_in_path(parent) {
            return Err(ReflectIoError::Io("symlink directory refused".into()));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            ReflectIoError::NotFound(format!("missing path: {}", path.display()))
        } else {
            ReflectIoError::Io(e.to_string())
        }
    })
}

fn verify_regular_file(file: &File, private: bool) -> Result<fs::Metadata, ReflectIoError> {
    let meta = file
        .metadata()
        .map_err(|e| ReflectIoError::Io(e.to_string()))?;
    if !meta.file_type().is_file() {
        return Err(ReflectIoError::Io(
            "file must be regular and single-link".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(ReflectIoError::Io(
                "file must be regular and single-link".into(),
            ));
        }
        if private {
            if let Some(uid) = current_uid() {
                if meta.uid() != uid {
                    return Err(ReflectIoError::Io(
                        "state file must be private and operator-owned".into(),
                    ));
                }
            }
            if meta.mode() & 0o077 != 0 {
                return Err(ReflectIoError::Io(
                    "state file must be private and operator-owned".into(),
                ));
            }
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(meta)
}

pub fn read_bytes(
    path: &Path,
    limit: usize,
    absent: bool,
    private: bool,
) -> Result<Option<Vec<u8>>, ReflectIoError> {
    let mut file = match open_nofollow_readonly(path) {
        Ok(f) => f,
        Err(ReflectIoError::NotFound(_)) if absent => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = verify_regular_file(&file, private)?;
    if meta.len() as usize > limit {
        return Err(ReflectIoError::Invalid("file size limit exceeded".into()));
    }
    let mut buf = Vec::with_capacity(meta.len().min(limit as u64) as usize);
    let mut limited = (&mut file).take((limit + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| ReflectIoError::Io(e.to_string()))?;
    if buf.len() > limit {
        return Err(ReflectIoError::Invalid("file size limit exceeded".into()));
    }
    Ok(Some(buf))
}

pub fn read_text(
    path: &Path,
    limit: usize,
    absent: bool,
    private: bool,
) -> Result<Option<String>, ReflectIoError> {
    let Some(raw) = read_bytes(path, limit, absent, private)? else {
        return Ok(None);
    };
    let text = String::from_utf8(raw)
        .map_err(|_| ReflectIoError::Invalid("file is not valid UTF-8".into()))?;
    Ok(Some(text))
}

pub fn read_object(path: &Path, private: bool) -> Result<Map<String, Value>, ReflectIoError> {
    let raw = read_bytes(path, MAX_STATE_BYTES, false, private)?
        .ok_or_else(|| ReflectIoError::NotFound(format!("missing: {}", path.display())))?;
    let val: Value = serde_json::from_slice(&raw)
        .map_err(|_| ReflectIoError::Invalid("invalid JSON object".into()))?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(ReflectIoError::Invalid("expected JSON object".into())),
    }
}

pub fn file_mode_exists(path: &Path) -> Result<bool, ReflectIoError> {
    match open_nofollow_readonly(path) {
        Ok(file) => {
            verify_regular_file(&file, false)?;
            Ok(true)
        }
        Err(ReflectIoError::NotFound(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn write_exclusive(path: &Path, data: &[u8]) -> Result<(), ReflectIoError> {
    let parent = path
        .parent()
        .ok_or_else(|| ReflectIoError::Io("path has no parent directory".into()))?;
    ensure_private_dir(parent)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| ReflectIoError::Io(e.to_string()))?;
    file.write_all(data)
        .map_err(|e| ReflectIoError::Io(e.to_string()))?;
    file.sync_all()
        .map_err(|e| ReflectIoError::Io(e.to_string()))?;
    Ok(())
}

pub fn atomic_replace(path: &Path, data: &[u8]) -> Result<(), ReflectIoError> {
    let parent = path
        .parent()
        .ok_or_else(|| ReflectIoError::Io("path has no parent directory".into()))?;
    ensure_private_dir(parent)?;
    let tmp_name = format!(".tmp-{}-{}.json", std::process::id(), random_hex(16));
    let tmp_path = parent.join(tmp_name);
    write_exclusive(&tmp_path, data)?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ReflectIoError::Io(e.to_string()));
    }
    Ok(())
}

pub fn random_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    let _ = getrandom::fill(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn event_id() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let mut rand_bytes = [0u8; 10];
    let _ = getrandom::fill(&mut rand_bytes);
    let mut tail: u128 = 0;
    for b in rand_bytes {
        tail = (tail << 8) | (b as u128);
    }
    let mut guard = LAST_EVENT.lock().unwrap_or_else(|e| e.into_inner());
    let mut val = (ms << 80) | tail;
    if val <= *guard {
        val = *guard + 1;
    }
    *guard = val;
    drop(guard);

    let mut out = String::with_capacity(26);
    for i in (0..26).rev() {
        let idx = ((val >> (5 * i)) & 31) as usize;
        out.push(CROCKFORD[idx] as char);
    }
    out
}

pub fn event_id_ms(value: &str) -> Option<u64> {
    if value.len() != 26 {
        return None;
    }
    let mut num: u128 = 0;
    for b in value.bytes() {
        let pos = CROCKFORD.iter().position(|&c| c == b)?;
        num = (num << 5) | (pos as u128);
    }
    Some((num >> 80) as u64)
}

pub fn utc_now_components() -> (i64, u32, u32, u32, u32, u32, u32) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let micros = dur.subsec_micros();
    let days = total_secs.div_euclid(86_400);
    let secs = total_secs.rem_euclid(86_400) as u32;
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
    (y, m, d, hh, mm, ss, micros)
}

pub fn utc_now_iso() -> String {
    let (y, m, d, hh, mm, ss, micros) = utc_now_components();
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{micros:06}+00:00")
}

pub fn make_run_id() -> (String, String) {
    let (y, m, d, hh, mm, ss, micros) = utc_now_components();
    let run_id = format!(
        "{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}-{micros:06}-{}",
        random_hex(4)
    );
    let started_at = format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{micros:06}+00:00");
    (run_id, started_at)
}

pub fn terminal_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        let code = ch as u32;
        if (code < 32 || (127..=159).contains(&code)) && !matches!(ch, '\n' | '\r' | '\t') {
            out.push_str(&format!("\\x{code:02x}"));
        } else {
            out.push(ch);
        }
    }
    out
}
