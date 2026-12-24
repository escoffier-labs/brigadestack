use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::EvidenceError;
use crate::archive::ensure_private_parent;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Computes RFC 2104 HMAC-SHA256 over the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Computes lowercase hex-encoded HMAC-SHA256 over the concatenation of `parts`.
pub fn hmac_sha256_hex(key: &[u8], parts: &[&[u8]]) -> String {
    hex_encode(&hmac_sha256(key, parts))
}

/// Constant-time byte-slice equality (matching Go `hmac.Equal`).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

#[allow(clippy::manual_is_multiple_of)]
pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex string length".to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| "invalid hex character".to_string())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Serializes `value` into compact canonical JSON matching Go `encoding/json`.
///
/// `serde_json::Map` uses `BTreeMap` by default (sorted keys). When
/// `escape_html` is `true`, `<`, `>`, `&`, U+2028, and U+2029 are escaped
/// identically to Go `json.Marshal`; when `false`, it matches
/// `enc.SetEscapeHTML(false)`.
pub fn go_json_bytes(value: &Value, escape_html: bool) -> Result<Vec<u8>, String> {
    let raw = serde_json::to_string(value).map_err(|err| err.to_string())?;
    if !escape_html {
        return Ok(raw.into_bytes());
    }
    Ok(escape_go_json_html(&raw).into_bytes())
}

/// Escapes `<`, `>`, `&`, U+2028, and U+2029 in already-serialized JSON to match
/// Go `encoding/json.Marshal`. None of these characters are JSON structural
/// tokens, so replacing them on valid JSON only transforms string contents.
pub fn escape_go_json_html(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for ch in json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

/// Reports whether `path` exists and has no group/other permission bits on Unix.
pub fn check_private(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

/// Atomically writes `data` to `path` with private (`0o600` on Unix) permissions,
/// ensuring private parent directories (`0o700` on Unix).
pub fn write_private_file_atomic(path: &Path, data: &[u8]) -> Result<(), EvidenceError> {
    write_private_file_atomic_with(path, |file| {
        file.write_all(data).map_err(|err| {
            EvidenceError::Archive(format!("write temp file for {}: {err}", path.display()))
        })
    })
}

/// Atomically writes to `path` with private (`0o600` on Unix) permissions by invoking
/// `writer` with a newly created temp file in the destination directory, flushing,
/// and renaming on success (or removing the temp file on error).
pub fn write_private_file_atomic_with<T, F>(path: &Path, writer: F) -> Result<T, EvidenceError>
where
    F: FnOnce(&mut File) -> Result<T, EvidenceError>,
{
    ensure_private_parent(path)?;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let base = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let pid = std::process::id();
    let mut temp_path: Option<PathBuf> = None;
    let mut file: Option<File> = None;
    for _ in 0..64 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = dir.join(format!(".{base}.tmp-{pid}-{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                temp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(EvidenceError::Archive(format!(
                    "create temp file {}: {err}",
                    candidate.display()
                )));
            }
        }
    }
    let (Some(temp_path), Some(mut file)) = (temp_path, file) else {
        return Err(EvidenceError::Archive(format!(
            "failed to allocate temp file for {}",
            path.display()
        )));
    };
    let cleanup = |p: &Path| {
        let _ = fs::remove_file(p);
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(
            crate::archive::PRIVATE_FILE_MODE,
        )) {
            drop(file);
            cleanup(&temp_path);
            return Err(EvidenceError::Archive(format!(
                "fchmod temp file {}: {err}",
                temp_path.display()
            )));
        }
    }
    let out = match writer(&mut file) {
        Ok(val) => val,
        Err(err) => {
            drop(file);
            cleanup(&temp_path);
            return Err(err);
        }
    };
    if let Err(err) = file.flush() {
        drop(file);
        cleanup(&temp_path);
        return Err(EvidenceError::Archive(format!(
            "flush temp file {}: {err}",
            temp_path.display()
        )));
    }
    drop(file);
    if let Err(err) = fs::rename(&temp_path, path) {
        cleanup(&temp_path);
        return Err(EvidenceError::Archive(format!(
            "rename temp file to {}: {err}",
            path.display()
        )));
    }
    Ok(out)
}

/// Reads at most `limit` bytes from `reader`, returning an error if input exceeds `limit`.
pub fn read_all_bounded<R: Read>(reader: R, limit: usize) -> Result<Vec<u8>, EvidenceError> {
    let mut buf = Vec::new();
    let cap = (limit as u64).saturating_add(1);
    reader
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|err| EvidenceError::Archive(format!("read failed: {err}")))?;
    if buf.len() > limit {
        return Err(EvidenceError::InvalidInput(format!(
            "input exceeds the {limit} byte read limit"
        )));
    }
    Ok(buf)
}

/// Reads `path` after rejecting symlinks / non-regular files and checking its size against `limit` bytes.
/// On verified Unix targets, opens with `O_NOFOLLOW | O_NONBLOCK` so a concurrent symlink or FIFO swap
/// cannot redirect the read or block indefinitely.
pub fn read_file_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, EvidenceError> {
    let lmeta = fs::symlink_metadata(path)
        .map_err(|err| EvidenceError::Archive(format!("stat {}: {err}", path.display())))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(EvidenceError::InvalidInput(format!(
            "{} must be a regular file",
            path.display()
        )));
    }
    if lmeta.len() > limit {
        return Err(EvidenceError::InvalidInput(format!(
            "{} exceeds the {limit} byte read limit",
            path.display()
        )));
    }
    let file = open_regular_file_nofollow(path)?;
    let fmeta = file
        .metadata()
        .map_err(|err| EvidenceError::Archive(format!("fstat {}: {err}", path.display())))?;
    if !fmeta.is_file() {
        return Err(EvidenceError::InvalidInput(format!(
            "{} must be a regular file",
            path.display()
        )));
    }
    if fmeta.len() > limit {
        return Err(EvidenceError::InvalidInput(format!(
            "{} exceeds the {limit} byte read limit",
            path.display()
        )));
    }
    read_all_bounded(file, limit as usize)
}

fn open_regular_file_nofollow(path: &Path) -> Result<File, EvidenceError> {
    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ))]
        const FLAGS: i32 = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(all(target_os = "linux", any(target_arch = "arm", target_arch = "aarch64")))]
        const FLAGS: i32 = 0o100000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        const FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK

        OpenOptions::new()
            .read(true)
            .custom_flags(FLAGS)
            .open(path)
            .map_err(|err| EvidenceError::Archive(format!("open {}: {err}", path.display())))
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "arm",
                target_arch = "aarch64",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "loongarch64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    {
        File::open(path)
            .map_err(|err| EvidenceError::Archive(format!("open {}: {err}", path.display())))
    }
}

/// Reads 32 cryptographically random bytes from the OS CSPRNG on Unix.
#[cfg(unix)]
pub fn random_bytes_32() -> Result<[u8; 32], EvidenceError> {
    let mut f = File::open("/dev/urandom")
        .map_err(|err| EvidenceError::Archive(format!("open /dev/urandom: {err}")))?;
    let mut key = [0u8; 32];
    f.read_exact(&mut key)
        .map_err(|err| EvidenceError::Archive(format!("read /dev/urandom: {err}")))?;
    Ok(key)
}

#[cfg(not(unix))]
pub fn random_bytes_32() -> Result<[u8; 32], EvidenceError> {
    Err(EvidenceError::Archive(
        "OS CSPRNG random_bytes_32 is only supported on Unix".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_case_2() {
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        assert_eq!(
            hmac_sha256_hex(key, &[data]),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn hex_roundtrip_and_errors() {
        let bytes = [0x00, 0x0f, 0xa5, 0xff];
        let enc = hex_encode(&bytes);
        assert_eq!(enc, "000fa5ff");
        assert_eq!(hex_decode(&enc).unwrap(), bytes);
        assert_eq!(hex_decode("000FA5FF").unwrap(), bytes);
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn go_json_html_escaping() {
        let val = serde_json::json!({"b": "x<y>&z", "a": 1});
        let no_esc = String::from_utf8(go_json_bytes(&val, false).unwrap()).unwrap();
        assert_eq!(no_esc, r#"{"a":1,"b":"x<y>&z"}"#);
        let esc = String::from_utf8(go_json_bytes(&val, true).unwrap()).unwrap();
        assert_eq!(esc, r#"{"a":1,"b":"x\u003cy\u003e\u0026z"}"#);
    }
}
