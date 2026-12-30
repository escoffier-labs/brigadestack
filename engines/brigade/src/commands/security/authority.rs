//! HMAC authority-store downgrade for `brigade security authority downgrade --confirm`.
//!
//! Mirrors Python `security_cmd.commands.authority_downgrade`,
//! `work_cmd.ledger.authority_store.downgrade_external_directory_authority`,
//! `authority_marker`, `authority_key`, and `authority_broker`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};

use brigade_verify_engine::sha256_hex;
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::security_models::{config_path, utc_now_iso_z};
use crate::commands::work_verify_lifecycle::hmac_sha256_hex;

const EXIT_USAGE: u8 = 2;

const USER_DIR_ENV: &str = "BRIGADE_USER_DIR";
const KEY_ENV: &str = "BRIGADE_AUTHORITY_KEY_FILE";
const KEY_NAME: &str = "store-hmac.key";
const KEY_BYTES: usize = 32;
const SIGNED_MARKER_DIRNAME: &str = "authority-signed";
const ISOLATION_MARKER_DIRNAME: &str = "authority-isolation";
const AUDIT_NAME: &str = "audit.jsonl";
const ISOLATION_MARKER_SCHEMA_VERSION: i64 = 2;

const STORE_DOMAIN: &[u8] = b"brigade.authority.store.v1\0";
const SEQUENCE_DOMAIN: &[u8] = b"brigade.authority.sequence.v1\0";

pub(crate) fn run_authority_downgrade(target: &Path, confirm: bool) -> CommandOutcome {
    let workspace = match resolve_dir(target) {
        Ok(w) => w,
        Err(out) => return out,
    };
    if !confirm {
        return CommandOutcome::err(
            EXIT_USAGE,
            "error: authority downgrade requires --confirm (and an interactive y/N when stdin is a TTY)",
        );
    }
    if io::stdin().is_terminal() {
        print!(
            "Downgrade signed authority for {}? [y/N]: ",
            workspace.display()
        );
        let _ = io::stdout().flush();
        let mut answer = String::new();
        if io::stdin().read_line(&mut answer).is_err() {
            return CommandOutcome::err(EXIT_USAGE, "error: authority downgrade cancelled");
        }
        let normalized = answer.trim().to_ascii_lowercase();
        if normalized != "y" && normalized != "yes" {
            return CommandOutcome::err(EXIT_USAGE, "error: authority downgrade cancelled");
        }
    }

    let payload = match downgrade_external_directory_authority(&workspace) {
        Ok(p) => p,
        Err(err) => {
            return CommandOutcome::err(
                EXIT_USAGE,
                format!("error: authority downgrade failed: {err}"),
            );
        }
    };

    let removed = payload["removed"].as_bool().unwrap_or(false);
    let unwrapped = payload["store_unwrapped"].as_bool().unwrap_or(false);
    let posture_removed = payload["posture_marker_removed"].as_bool().unwrap_or(false);
    if !removed && !unwrapped && !posture_removed {
        return CommandOutcome::ok("authority downgrade: no sticky marker for this target");
    }

    let mut lines = vec![format!(
        "authority downgrade: removed sticky marker for {}",
        payload["target_fingerprint"].as_str().unwrap_or("")
    )];
    if posture_removed {
        lines.push("authority downgrade: removed isolation posture marker".to_string());
    }
    if unwrapped {
        lines.push("authority downgrade: converted signed store to an unsigned record".to_string());
    }
    lines.push(format!(
        "actor: {}",
        payload["actor"].as_str().unwrap_or("")
    ));
    lines.push(format!(
        "target: {}",
        payload["target"].as_str().unwrap_or("")
    ));
    lines.push(format!(
        "created_at: {}",
        payload["created_at"].as_str().unwrap_or("")
    ));
    if let Some(audit) = payload.get("audit_path").and_then(Value::as_str) {
        lines.push(format!("audit: {audit}"));
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn resolve_dir(target: &Path) -> Result<PathBuf, CommandOutcome> {
    let expanded = crate::commands::expand_user(target);
    let resolved = fs::canonicalize(&expanded).unwrap_or(expanded);
    if !resolved.is_dir() {
        return Err(CommandOutcome::err(
            EXIT_USAGE,
            format!("error: --target is not a directory: {}", resolved.display()),
        ));
    }
    Ok(resolved)
}

fn target_fingerprint(workspace: &Path) -> String {
    sha256_hex(workspace.to_string_lossy().as_bytes())
}

fn is_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn user_brigade_dir() -> Result<PathBuf, String> {
    if let Ok(configured) = std::env::var(USER_DIR_ENV) {
        if !configured.is_empty() {
            return Ok(crate::commands::expand_user(Path::new(&configured)));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home).join(".brigade"));
        }
    }
    Err("HOME is not set".to_string())
}

fn config_root() -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "external directory authority key is unavailable".to_string())?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return Ok(PathBuf::from(xdg));
            }
        }
        let home = std::env::var("HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "external directory authority key is unavailable".to_string())?;
        Ok(PathBuf::from(home).join(".config"))
    }
}

fn data_root() -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "external directory authority storage is unavailable".to_string())?;
        Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return Ok(PathBuf::from(xdg));
            }
        }
        let home = std::env::var("HOME")
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "external directory authority storage is unavailable".to_string())?;
        Ok(PathBuf::from(home).join(".local").join("share"))
    }
}

fn authority_dir() -> Result<PathBuf, String> {
    Ok(config_root()?.join("brigade").join("authority"))
}

fn key_path() -> Result<PathBuf, String> {
    if let Ok(configured) = std::env::var(KEY_ENV) {
        if !configured.is_empty() {
            return Ok(crate::commands::expand_user(Path::new(&configured)));
        }
    }
    Ok(authority_dir()?.join(KEY_NAME))
}

fn sequence_path() -> Result<PathBuf, String> {
    Ok(authority_dir()?.join("sequence.json"))
}

fn directory_authority_store_path(workspace: &Path) -> Result<PathBuf, String> {
    let digest = target_fingerprint(workspace);
    Ok(data_root()?
        .join("brigade")
        .join("directory-authority")
        .join(format!("{digest}.json")))
}

fn absolute_unresolved(path: &Path) -> PathBuf {
    let expanded = crate::commands::expand_user(path);
    if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(expanded)
    }
}

fn parts_prefix(path: &Path, tree: &Path) -> bool {
    let p_parts: Vec<_> = path.components().collect();
    let t_parts: Vec<_> = tree.components().collect();
    p_parts.len() >= t_parts.len() && p_parts[..t_parts.len()] == t_parts[..]
}

fn resolved_is_inside_tree(path: &Path, tree: &Path) -> bool {
    let Ok(resolved_tree) = fs::canonicalize(tree) else {
        return false;
    };
    let resolved_path = canonicalize_nearest(path);
    resolved_path.starts_with(&resolved_tree)
}

fn canonicalize_nearest(path: &Path) -> PathBuf {
    let abs = absolute_unresolved(path);
    if let Ok(real) = fs::canonicalize(&abs) {
        return real;
    }
    let mut cur = abs.as_path();
    let mut tail = Vec::new();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(real) = fs::canonicalize(parent) {
            let mut out = real;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        cur = parent;
    }
    abs
}

fn workspace_symlink_component(path: &Path, workspace: &Path) -> bool {
    let lexical = absolute_unresolved(path);
    let work = absolute_unresolved(workspace);
    let mut acc = PathBuf::new();
    for comp in lexical.components() {
        acc.push(comp.as_os_str());
        if !parts_prefix(&acc, &work) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&acc) {
            if meta.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

fn reject_scanner_reachable_key_path(path: &Path, workspace: &Path) -> Result<(), String> {
    let unresolved = absolute_unresolved(path);
    let has_dot_brigade = unresolved
        .components()
        .any(|c| matches!(c, Component::Normal(n) if n == ".brigade"));
    if has_dot_brigade
        || parts_prefix(&unresolved, &absolute_unresolved(workspace))
        || workspace_symlink_component(&unresolved, workspace)
        || resolved_is_inside_tree(path, workspace)
    {
        return Err(
            "authority store HMAC key must not be written inside the workspace or scanner-reachable tree"
                .to_string(),
        );
    }
    Ok(())
}

fn reject_unsafe_marker_path(path: &Path, workspace: &Path) -> Result<(), String> {
    let unresolved = absolute_unresolved(path);
    let work = absolute_unresolved(workspace);
    if parts_prefix(&unresolved, &work)
        || workspace_symlink_component(&unresolved, workspace)
        || resolved_is_inside_tree(path, workspace)
    {
        return Err("authority signed marker must not be written inside the workspace".to_string());
    }
    let user = user_brigade_dir()?;
    let user_unresolved = absolute_unresolved(&user);
    if !parts_prefix(&unresolved, &user_unresolved) {
        return Err(
            "authority signed marker must live under the user-level brigade directory".to_string(),
        );
    }
    if user.exists() && !resolved_is_inside_tree(path, &user) {
        return Err(
            "authority signed marker must live under the user-level brigade directory".to_string(),
        );
    }
    Ok(())
}

fn operator_identity() -> String {
    for key in ["USER", "USERNAME", "LOGNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "unknown".to_string()
}

fn canonical_dumps(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Number(n) => n.to_string(),
        Value::String(s) => canonical_json_string(s),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_dumps).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", canonical_json_string(k), canonical_dumps(&map[k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn canonical_json_string(s: &str) -> String {
    // Matches Python json.dumps(..., ensure_ascii=True)
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) <= 0x7f => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", unit));
                }
            }
        }
    }
    out.push('"');
    out
}

fn domain_mac(secret: &[u8], domain: &[u8], payload: &[u8]) -> String {
    let mut combined = Vec::with_capacity(domain.len() + payload.len());
    combined.extend_from_slice(domain);
    combined.extend_from_slice(payload);
    hmac_sha256_hex(secret, &combined)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_decode(raw: &str) -> Result<Vec<u8>, String> {
    if raw.len() % 2 != 0 {
        return Err("odd hex length".to_string());
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let bytes = raw.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let s = std::str::from_utf8(&bytes[i..i + 2]).map_err(|_| "invalid hex".to_string())?;
        let val = u8::from_str_radix(s, 16).map_err(|_| "invalid hex".to_string())?;
        out.push(val);
    }
    Ok(out)
}

#[cfg(unix)]
fn o_nofollow_flag() -> i32 {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    {
        0
    }
}

fn load_key(workspace: &Path) -> Result<(Vec<u8>, String), String> {
    let path = key_path()?;
    reject_scanner_reachable_key_path(&path, workspace)?;

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(o_nofollow_flag());
    }
    let mut file = opts
        .open(&path)
        .map_err(|_| "external directory authority key is unavailable".to_string())?;
    let meta = file
        .metadata()
        .map_err(|_| "external directory authority key is unavailable".to_string())?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "external directory authority key is not a regular file: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err(format!(
                "external directory authority key is not a single-link file: {}",
                path.display()
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "external directory authority key must not be group or world readable: {}",
                path.display()
            ));
        }
    }

    let mut buf = [0u8; 256];
    let n = file
        .read(&mut buf)
        .map_err(|_| "external directory authority key is unavailable".to_string())?;
    let raw = std::str::from_utf8(&buf[..n])
        .map_err(|_| "external directory authority key is malformed".to_string())?
        .trim();
    let key =
        hex_decode(raw).map_err(|_| "external directory authority key is malformed".to_string())?;
    if key.len() != KEY_BYTES {
        return Err("external directory authority key must be 32 bytes".to_string());
    }
    let key_id = sha256_hex(&key)[..8].to_string();
    Ok((key, key_id))
}

fn verify_store_envelope(
    secret: &[u8],
    envelope: &Map<String, Value>,
    expected_key_id: &str,
) -> Result<Map<String, Value>, String> {
    if envelope.get("envelope_version").and_then(Value::as_i64) != Some(1) {
        return Err("authority store envelope_version is not 1".to_string());
    }
    let signature = envelope
        .get("signature")
        .and_then(Value::as_object)
        .ok_or_else(|| "authority store envelope is malformed".to_string())?;
    let record = envelope
        .get("record")
        .and_then(Value::as_object)
        .ok_or_else(|| "authority store envelope is malformed".to_string())?;
    if signature.get("alg").and_then(Value::as_str) != Some("HMAC-SHA256") {
        return Err("authority store envelope uses an unknown MAC algorithm".to_string());
    }
    if signature.get("key_id").and_then(Value::as_str) != Some(expected_key_id) {
        return Err("authority store envelope key_id does not match the loaded key".to_string());
    }
    let sequence = signature
        .get("sequence")
        .and_then(Value::as_i64)
        .filter(|&s| s >= 1)
        .ok_or_else(|| "authority store envelope sequence is malformed".to_string())?;
    let expected_mac = signature
        .get("mac")
        .and_then(Value::as_str)
        .ok_or_else(|| "authority store envelope MAC is missing".to_string())?;

    let target = record
        .get("target")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "authority store record is missing target".to_string())?;
    let record_digest = sha256_hex(canonical_dumps(&Value::Object(record.clone())).as_bytes());
    let target_digest = sha256_hex(target.as_bytes());
    let payload = format!("{record_digest}\0{sequence}\0{target_digest}");
    let computed = domain_mac(secret, STORE_DOMAIN, payload.as_bytes());
    if !constant_time_eq(&computed, expected_mac) {
        return Err("authority store envelope MAC mismatch".to_string());
    }
    Ok(record.clone())
}

fn drop_sequence(target_digest: &str, secret: &[u8], key_id: &str) -> Result<bool, String> {
    let path = sequence_path()?;
    let raw = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("unable to read authority sequence file: {err}")),
    };
    let payload: Value = serde_json::from_str(&raw)
        .map_err(|_| "authority sequence file is malformed".to_string())?;
    let obj = payload
        .as_object()
        .ok_or_else(|| "authority sequence file is malformed".to_string())?;
    if obj.get("envelope_version").and_then(Value::as_i64) != Some(1) {
        return Err("authority sequence file is unsigned or malformed".to_string());
    }
    let sig = obj
        .get("signature")
        .and_then(Value::as_object)
        .ok_or_else(|| "authority sequence file is malformed".to_string())?;
    let records = obj
        .get("records")
        .and_then(Value::as_object)
        .ok_or_else(|| "authority sequence file is malformed".to_string())?;
    if sig.get("key_id").and_then(Value::as_str) != Some(key_id) {
        return Err("authority sequence file key_id does not match the loaded key".to_string());
    }
    let expected_mac = sig
        .get("mac")
        .and_then(Value::as_str)
        .ok_or_else(|| "authority sequence file MAC mismatch".to_string())?;
    let computed = domain_mac(
        secret,
        SEQUENCE_DOMAIN,
        canonical_dumps(&Value::Object(records.clone())).as_bytes(),
    );
    if !constant_time_eq(&computed, expected_mac) {
        return Err("authority sequence file MAC mismatch".to_string());
    }

    let mut next_records = Map::new();
    let mut found = false;
    for (k, v) in records {
        if k == target_digest {
            found = true;
            continue;
        }
        if let Some(n) = v.as_i64() {
            if n >= 1 {
                next_records.insert(k.clone(), Value::from(n));
            }
        }
    }
    if !found {
        return Ok(false);
    }

    let new_mac = domain_mac(
        secret,
        SEQUENCE_DOMAIN,
        canonical_dumps(&Value::Object(next_records.clone())).as_bytes(),
    );
    let updated = json!({
        "envelope_version": 1,
        "signature": {
            "alg": "HMAC-SHA256",
            "key_id": key_id,
            "mac": new_mac,
        },
        "records": next_records,
    });
    write_private_bytes(&path, canonical_dumps(&updated).as_bytes())?;
    Ok(true)
}

fn workspace_identity(workspace: &Path) -> Result<(u64, u64), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(workspace).map_err(|_| {
            "authority downgrade cannot identify the workspace posture markers".to_string()
        })?;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = workspace;
        Ok((0, 0))
    }
}

fn isolation_marker_payload_well_formed(payload: &Map<String, Value>, filename: &str) -> bool {
    let Some(version) = payload.get("schema_version").and_then(Value::as_i64) else {
        return false;
    };
    if version != 1 && version != ISOLATION_MARKER_SCHEMA_VERSION {
        return false;
    }
    if payload.get("kind").and_then(Value::as_str) != Some("isolation-posture") {
        return false;
    }
    let Some(target) = payload
        .get("target")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    if payload.get("target_fingerprint").and_then(Value::as_str) != Some(filename) {
        return false;
    }
    if payload.get("recorded_by").and_then(Value::as_str).is_none()
        || payload.get("created_at").and_then(Value::as_str).is_none()
    {
        return false;
    }
    if !Path::new(target).is_absolute() || sha256_hex(target.as_bytes()) != filename {
        return false;
    }
    if version == 1 && payload.contains_key("workspace_identity") {
        return false;
    }
    if let Some(bound) = payload.get("workspace_identity") {
        if !bound.is_null() {
            let Some(b) = bound.as_object() else {
                return false;
            };
            if b.get("device").and_then(Value::as_u64).is_none()
                || b.get("inode").and_then(Value::as_u64).is_none()
            {
                return false;
            }
        }
    }
    let carried_from = payload
        .get("carried_from_fingerprint")
        .filter(|v| !v.is_null());
    let transferred_at = payload.get("transferred_at").filter(|v| !v.is_null());
    if carried_from.is_some() != transferred_at.is_some() {
        return false;
    }
    if let (Some(cf), Some(ta)) = (carried_from, transferred_at) {
        let Some(cf_str) = cf.as_str() else {
            return false;
        };
        if version != ISOLATION_MARKER_SCHEMA_VERSION
            || cf_str.len() != 64
            || !cf_str
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || ta.as_str().is_none()
        {
            return false;
        }
    }
    true
}

fn governing_isolation_marker_paths(
    workspace: &Path,
    fingerprint: &str,
    live: (u64, u64),
) -> Result<Vec<PathBuf>, String> {
    let root = user_brigade_dir()?.join(ISOLATION_MARKER_DIRNAME);
    let root_meta = match fs::symlink_metadata(&root) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => {
            return Err("authority isolation posture marker store is unreadable".to_string());
        }
    };
    if !root_meta.file_type().is_dir() {
        return Err("authority isolation posture marker store is unreadable".to_string());
    }
    let mut names: Vec<String> = fs::read_dir(&root)
        .map_err(|_| "authority isolation posture marker store is unreadable".to_string())?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();

    let mut governing = Vec::new();
    for name in names {
        if !is_hex_64(&name) {
            return Err("authority isolation posture marker store is malformed".to_string());
        }
        let path = root.join(&name);
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| "authority isolation posture marker is unreadable".to_string())?;
        if !meta.file_type().is_file() {
            return Err("authority isolation posture marker is not a regular file".to_string());
        }
        let bytes = fs::read(&path)
            .map_err(|_| "authority isolation posture marker is unreadable".to_string())?;
        let parsed: Value = serde_json::from_slice(&bytes)
            .map_err(|_| "authority isolation posture marker is unreadable".to_string())?;
        let obj = parsed
            .as_object()
            .ok_or_else(|| "authority isolation posture marker is malformed".to_string())?;
        if !isolation_marker_payload_well_formed(obj, &name) {
            return Err(
                "authority isolation posture marker identity cannot be compared".to_string(),
            );
        }
        let governs = match obj.get("workspace_identity") {
            Some(Value::Object(bound)) => {
                let dev = bound.get("device").and_then(Value::as_u64);
                let ino = bound.get("inode").and_then(Value::as_u64);
                dev == Some(live.0) && ino == Some(live.1)
            }
            _ => name == fingerprint,
        };
        if governs {
            reject_unsafe_marker_path(&path, workspace)?;
            governing.push(path);
        }
    }
    Ok(governing)
}

fn write_private_bytes(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("unable to create dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = path.with_file_name(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("auth"),
        std::process::id()
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("unable to create temp file: {e}"))?;
    if let Err(e) = file.write_all(data).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("unable to write temp file: {e}"));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("unable to publish file: {e}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn append_audit(record: &Value) -> Result<PathBuf, String> {
    let path = user_brigade_dir()?
        .join(SIGNED_MARKER_DIRNAME)
        .join(AUDIT_NAME);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|_| "authority downgrade audit is unavailable".to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let line = format!("{}\n", canonical_dumps(record));
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(o_nofollow_flag());
    }
    let mut file = opts
        .open(&path)
        .map_err(|_| "authority downgrade audit is unavailable".to_string())?;
    let meta = file
        .metadata()
        .map_err(|_| "authority downgrade audit is unavailable".to_string())?;
    if !meta.file_type().is_file() {
        return Err("authority downgrade audit is not a regular file".to_string());
    }
    file.write_all(line.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|_| "authority downgrade audit append failed".to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

fn turn_off_authority_store_isolation(workspace: &Path) -> Result<Option<Vec<u8>>, String> {
    let path = config_path(workspace);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Ok(None);
    }
    let original = fs::read(&path).map_err(|e| format!("unable to read security.toml: {e}"))?;
    let Ok(text) = std::str::from_utf8(&original) else {
        return Ok(None);
    };

    let mut replaced = false;
    let mut out = String::with_capacity(text.len());
    for chunk in text.split_inclusive('\n') {
        if !replaced {
            let trimmed = chunk.trim_start();
            if let Some(rest) = trimmed.strip_prefix("isolation") {
                let after_ws = rest.trim_start();
                if let Some(after_eq) = after_ws.strip_prefix('=') {
                    let val_part = after_eq.trim_start();
                    if let Some(after_q) = val_part
                        .strip_prefix("\"external-key\"")
                        .map(|r| ("\"", r))
                        .or_else(|| val_part.strip_prefix("'external-key'").map(|r| ("'", r)))
                    {
                        let prefix_len = chunk.len() - val_part.len();
                        out.push_str(&chunk[..prefix_len]);
                        out.push_str(after_q.0);
                        out.push_str("off");
                        out.push_str(after_q.0);
                        out.push_str(after_q.1);
                        replaced = true;
                        continue;
                    }
                }
            }
        }
        out.push_str(chunk);
    }

    if !replaced {
        return Ok(None);
    }

    let tmp = path.with_file_name(format!(".security.toml.{}.tmp", std::process::id()));
    fs::write(&tmp, out.as_bytes()).map_err(|e| format!("unable to write security.toml: {e}"))?;
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("unable to replace security.toml: {e}"));
    }
    Ok(Some(original))
}

fn generate_transaction_id(fingerprint: &str, ts: &str) -> String {
    let seed = format!("{fingerprint}:{ts}:{}", std::process::id());
    sha256_hex(seed.as_bytes())[..32].to_string()
}

struct AuthorityLockGuard(PathBuf);

impl Drop for AuthorityLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn acquire_isolation_marker_lock() -> Result<AuthorityLockGuard, String> {
    let dir = user_brigade_dir()?;
    fs::create_dir_all(&dir)
        .map_err(|_| "authority isolation marker lock dir is unavailable".to_string())?;
    let lock_path = dir.join("authority-isolation.lock");
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(o_nofollow_flag());
    }
    let mut file = opts
        .open(&lock_path)
        .map_err(|e| format!("authority isolation marker lock is busy or unavailable: {e}"))?;
    let _ = writeln!(file, "{}", std::process::id());
    let _ = file.sync_all();
    Ok(AuthorityLockGuard(lock_path))
}

fn downgrade_external_directory_authority(workspace: &Path) -> Result<Value, String> {
    let _lock = acquire_isolation_marker_lock()?;
    let store_path = directory_authority_store_path(workspace)?;
    let fingerprint = target_fingerprint(workspace);
    let marker_path = user_brigade_dir()?
        .join(SIGNED_MARKER_DIRNAME)
        .join(&fingerprint);
    reject_unsafe_marker_path(&marker_path, workspace)?;

    let live_identity = workspace_identity(workspace)?;
    let governing_posture_paths =
        governing_isolation_marker_paths(workspace, &fingerprint, live_identity)?;

    let store_backup = match fs::read(&store_path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("authority store is unreadable: {e}")),
    };
    let raw_payload: Option<Map<String, Value>> = match &store_backup {
        Some(bytes) => match serde_json::from_slice::<Value>(bytes) {
            Ok(Value::Object(map)) => Some(map),
            _ => {
                return Err(
                    "authority store is malformed; refusing to downgrade or delete markers"
                        .to_string(),
                );
            }
        },
        None => None,
    };

    let mut unsigned_record: Option<Map<String, Value>> = None;
    let mut key_material: Option<(Vec<u8>, String)> = None;
    if let Some(ref payload) = raw_payload {
        if let Some(env_ver_val) = payload.get("envelope_version") {
            if env_ver_val.as_i64() != Some(1) {
                return Err(
                    "authority store has an unsupported envelope_version; refusing to downgrade"
                        .to_string(),
                );
            }
            let (secret, loaded_id) = load_key(workspace).map_err(|_| {
                "authority downgrade cannot unwrap the signed store because the external HMAC key is unavailable; restore the operator store-hmac.key (or BRIGADE_AUTHORITY_KEY_FILE) and retry. the store and marker were not changed".to_string()
            })?;
            let verified = verify_store_envelope(&secret, payload, &loaded_id).map_err(|_| {
                "authority downgrade cannot unwrap the signed store because the external HMAC key is unavailable; restore the operator store-hmac.key (or BRIGADE_AUTHORITY_KEY_FILE) and retry. the store and marker were not changed".to_string()
            })?;
            let inner_target = verified
                .get("target")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "authority downgrade refuses a store envelope bound to a different target"
                        .to_string()
                })?;
            if sha256_hex(inner_target.as_bytes()) != fingerprint {
                return Err(
                    "authority downgrade refuses a store envelope bound to a different target"
                        .to_string(),
                );
            }
            key_material = Some((secret, loaded_id));
            unsigned_record = Some(verified);
        }
    }

    let marker_bytes = match fs::read(&marker_path) {
        Ok(b) => Some(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err("authority signed marker is unreadable".to_string()),
    };
    let mut posture_backups: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
    for p in &governing_posture_paths {
        let bytes = fs::read(p)
            .map_err(|_| "authority isolation posture marker is unreadable".to_string())?;
        posture_backups.insert(p.clone(), bytes);
    }

    let actor_value = operator_identity();
    let resolved = workspace.display().to_string();
    if unsigned_record.is_none() && marker_bytes.is_none() && posture_backups.is_empty() {
        return Ok(json!({
            "action": "authority-downgrade",
            "actor": actor_value,
            "created_at": utc_now_iso_z(),
            "phase": "complete",
            "removed": false,
            "posture_marker_removed": false,
            "store_unwrapped": false,
            "target": resolved,
            "target_fingerprint": fingerprint,
        }));
    }

    let intent_ts = utc_now_iso_z();
    let transaction_id = generate_transaction_id(&fingerprint, &intent_ts);
    let intent = json!({
        "action": "authority-downgrade",
        "actor": actor_value,
        "created_at": intent_ts,
        "phase": "intent",
        "removed": false,
        "store_unwrapped": unsigned_record.is_some(),
        "target": resolved,
        "target_fingerprint": fingerprint,
        "transaction_id": transaction_id,
    });
    append_audit(&intent)
        .map_err(|_| "authority downgrade audit is unavailable; marker not removed".to_string())?;

    let seq_path = sequence_path().ok();
    let seq_backup = seq_path.as_ref().and_then(|p| fs::read(p).ok());
    let mut changed: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut marker_removed = false;
    let mut postures_removed: Vec<PathBuf> = Vec::new();

    let mutation_result: Result<(), String> = (|| {
        if let Some(ref record) = unsigned_record {
            let mut pretty = serde_json::to_string_pretty(&Value::Object(record.clone()))
                .map_err(|e| format!("unable to serialize authority store: {e}"))?;
            pretty.push('\n');
            write_private_bytes(&store_path, pretty.as_bytes())?;
            if let Some(ref backup) = store_backup {
                changed.push((store_path.clone(), backup.clone()));
            }
            if let Some((ref secret, ref loaded_id)) = key_material {
                if drop_sequence(&fingerprint, secret, loaded_id)? {
                    if let (Some(sp), Some(sb)) = (&seq_path, &seq_backup) {
                        changed.push((sp.clone(), sb.clone()));
                    }
                }
            }
        }
        if let Some(iso_backup) = turn_off_authority_store_isolation(workspace)? {
            changed.push((config_path(workspace), iso_backup));
        }
        if marker_bytes.is_some() {
            match fs::remove_file(&marker_path) {
                Ok(()) => marker_removed = true,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("unable to remove signed marker: {e}")),
            }
        }
        for p in &governing_posture_paths {
            match fs::remove_file(p) {
                Ok(()) => postures_removed.push(p.clone()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("unable to remove isolation marker: {e}")),
            }
        }
        Ok(())
    })();

    let restore_all = || -> Result<(), String> {
        for (path, backup) in changed.iter().rev() {
            write_private_bytes(path, backup)?;
        }
        if marker_removed {
            if let Some(ref backup) = marker_bytes {
                write_private_bytes(&marker_path, backup)?;
            }
        }
        for p in &postures_removed {
            if let Some(backup) = posture_backups.get(p) {
                write_private_bytes(p, backup)?;
            }
        }
        Ok(())
    };

    if let Err(err) = mutation_result {
        let rollback_res = restore_all();
        let phase = if rollback_res.is_ok() {
            "rolled-back"
        } else {
            "rollback-failed"
        };
        let _ = append_audit(&json!({
            "action": "authority-downgrade",
            "actor": actor_value,
            "created_at": utc_now_iso_z(),
            "phase": phase,
            "target": resolved,
            "target_fingerprint": fingerprint,
            "transaction_id": transaction_id,
        }));
        return match rollback_res {
            Ok(()) => Err(err),
            Err(rb_err) => Err(format!("{err}; rollback failed: {rb_err}")),
        };
    }

    let mut posture_fps: Vec<String> = postures_removed
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    posture_fps.sort();

    let mut completion = json!({
        "action": "authority-downgrade",
        "actor": actor_value,
        "created_at": utc_now_iso_z(),
        "phase": "complete",
        "removed": marker_removed,
        "posture_marker_removed": !postures_removed.is_empty(),
        "posture_marker_fingerprints_removed": posture_fps,
        "store_unwrapped": unsigned_record.is_some(),
        "target": resolved,
        "target_fingerprint": fingerprint,
        "transaction_id": transaction_id,
    });
    match append_audit(&completion) {
        Ok(audit_p) => {
            if let Some(obj) = completion.as_object_mut() {
                obj.insert(
                    "audit_path".to_string(),
                    Value::String(audit_p.display().to_string()),
                );
            }
            Ok(completion)
        }
        Err(_) => {
            let rollback_res = restore_all();
            let phase = if rollback_res.is_ok() {
                "rolled-back"
            } else {
                "rollback-failed"
            };
            let _ = append_audit(&json!({
                "action": "authority-downgrade",
                "actor": actor_value,
                "created_at": utc_now_iso_z(),
                "phase": phase,
                "target": resolved,
                "target_fingerprint": fingerprint,
                "transaction_id": transaction_id,
            }));
            match rollback_res {
                Ok(()) => Err("authority downgrade audit failed; marker restored".to_string()),
                Err(rb_err) => Err(format!(
                    "authority downgrade audit failed; rollback also failed: {rb_err}"
                )),
            }
        }
    }
}
