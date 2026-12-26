//! Native `POST /findings` handler matching `fleet_hub_findings_http.py`
//! and `fleet_hub_findings.py`.
//!
//! No findings key or canonical event key is ever logged.
use super::{ColdReply, ct_eq, hex_encode, hmac_sha256, sha256_hex};
use crate::{
    platform,
    policy::{PyValue, parse_json},
    wire,
    writer::{ApplyError, Command, WriteTx},
};
use base64::Engine;
use rusqlite::types::Value;
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const LEASE_SECONDS: f64 = 600.0;
pub const BODY_LIMIT: usize = 16 * 1024;
pub const KEY_FILE_ENV: &str = "BRIGADE_FLEET_FINDINGS_KEY_FILE";

const TRACKING: &[&str] = &[
    "gclid",
    "fbclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "ref",
    "source",
    "trk",
    "trackingid",
    "refid",
    "gh_src",
    "lever-source",
    "lever-origin",
];

#[derive(Clone, Debug)]
pub struct FindingError {
    pub message: String,
    pub code: &'static str,
    pub status: u16,
    pub report_ref: Option<String>,
}

impl FindingError {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            code: "finding_invalid",
            status: 400,
            report_ref: None,
        }
    }

    pub fn new(message: impl Into<String>, code: &'static str, status: u16) -> Self {
        Self {
            message: message.into(),
            code,
            status,
            report_ref: None,
        }
    }

    pub fn with_report_ref(
        message: impl Into<String>,
        code: &'static str,
        status: u16,
        report_ref: Option<String>,
    ) -> Self {
        Self {
            message: message.into(),
            code,
            status,
            report_ref,
        }
    }

    pub fn to_reply(&self) -> ColdReply {
        let mut fields = vec![
            ("error", wire::quote(&self.message)),
            ("code", wire::quote(self.code)),
        ];
        if let Some(ref r) = self.report_ref {
            fields.push(("report_ref", wire::quote(r)));
        }
        ColdReply::new(self.status, wire::object(&fields))
    }

    fn into_apply_error(self) -> ApplyError {
        let reply = self.to_reply();
        ApplyError::Refused(json!({
            "status": reply.status,
            "body": reply.body,
        }))
    }
}

/// Canonicalize a finding key matching `fleet_hub_findings.canonical_key`.
pub fn canonical_key(kind: &str, key: &str) -> Result<String, FindingError> {
    if kind == "email" {
        return Ok(wire::py_trim(key)
            .trim_matches(|c| c == '<' || c == '>')
            .to_lowercase());
    }
    if kind == "pull-request" || kind == "pr" {
        let Some((owner_repo, num_str)) = key.rsplit_once('#') else {
            return Err(FindingError::invalid("invalid pull request key"));
        };
        let Some((owner, repo)) = owner_repo.split_once('/') else {
            return Err(FindingError::invalid("invalid pull request key"));
        };
        if owner.is_empty()
            || repo.is_empty()
            || repo.contains('/')
            || num_str.is_empty()
            || !num_str.bytes().all(|b| b.is_ascii_digit())
            || !owner
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
            || !repo
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            return Err(FindingError::invalid("invalid pull request key"));
        }
        let trimmed_num = num_str.trim_start_matches('0');
        let num = if trimmed_num.is_empty() {
            "0"
        } else {
            trimmed_num
        };
        return Ok(format!(
            "{}/{}#{}",
            owner.to_lowercase(),
            repo.to_lowercase(),
            num
        ));
    }
    if kind == "job" && key.contains("://") {
        let parsed = url::Url::parse(key).map_err(|_| FindingError::invalid("invalid job URL"))?;
        let scheme = parsed.scheme();
        if (scheme != "http" && scheme != "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(FindingError::invalid("invalid job URL"));
        }
        let host = parsed.host_str().unwrap().to_ascii_lowercase();
        let host_port = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        let mut pairs: Vec<(String, String)> = Vec::new();
        if let Some(q) = parsed.query() {
            for pair in q.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (rk, rv) = match pair.split_once('=') {
                    Some((k, v)) => (k, v),
                    None => (pair, ""),
                };
                let k = decode_query_component(rk);
                let v = decode_query_component(rv);
                let kl = k.to_ascii_lowercase();
                if !kl.starts_with("utm_") && !TRACKING.contains(&kl.as_str()) {
                    pairs.push((k, v));
                }
            }
        }
        pairs.sort();
        let encoded_query: String = pairs
            .into_iter()
            .map(|(k, v)| format!("{}={}", urlencode_component(&k), urlencode_component(&v)))
            .collect::<Vec<_>>()
            .join("&");
        let raw_path = raw_url_path(key).replace(['\t', '\r', '\n'], "");
        let path = raw_path.trim_end_matches('/');
        let mut out = format!("https://{host_port}{path}");
        if !encoded_query.is_empty() {
            out.push('?');
            out.push_str(&encoded_query);
        }
        return Ok(out);
    }
    Ok(key.to_owned())
}

fn raw_url_path(url: &str) -> &str {
    let Some(idx) = url.find("://") else {
        return "";
    };
    let after_scheme = &url[idx + 3..];
    let end = after_scheme.find(['?', '#']).unwrap_or(after_scheme.len());
    let authority_and_path = &after_scheme[..end];
    match authority_and_path.find('/') {
        Some(slash) => &authority_and_path[slash..],
        None => "",
    }
}

fn decode_query_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (
                    super::hex_nibble(bytes[i + 1]),
                    super::hex_nibble(bytes[i + 2]),
                ) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn urlencode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" || raw.starts_with("~/") {
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return if raw == "~" {
                    PathBuf::from(home)
                } else {
                    PathBuf::from(home).join(&raw[2..])
                };
            }
        }
    }
    PathBuf::from(raw)
}

#[cfg(unix)]
fn read_secret_key_file(path: &Path) -> Result<[u8; 32], FindingError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                FindingError::new("findings key file missing", "finding_unavailable", 503)
            } else {
                FindingError::new("unsafe findings key file", "finding_unavailable", 503)
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|_| FindingError::new("unsafe findings key file", "finding_unavailable", 503))?;
    if !meta.file_type().is_file() || (meta.mode() & 0o022) != 0 {
        return Err(FindingError::new(
            "unsafe findings key file",
            "finding_unavailable",
            503,
        ));
    }
    let mut buf = Vec::with_capacity(33);
    std::io::Read::by_ref(&mut file)
        .take(33)
        .read_to_end(&mut buf)
        .map_err(|_| FindingError::new("invalid findings key file", "finding_unavailable", 503))?;
    if buf.len() != 32 {
        return Err(FindingError::new(
            "invalid findings key file",
            "finding_unavailable",
            503,
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&buf);
    Ok(key)
}

#[cfg(unix)]
fn load_or_create_key(tx: &dyn WriteTx) -> Result<[u8; 32], FindingError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if let Ok(explicit) = std::env::var(KEY_FILE_ENV) {
        if !explicit.trim().is_empty() {
            return read_secret_key_file(&expand_tilde(&explicit));
        }
    }
    let db_rows = tx
        .query("PRAGMA database_list", &[])
        .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
    let db_path = match db_rows.first().and_then(|r| r.get(2)) {
        Some(Value::Text(s)) if !s.is_empty() => s.clone(),
        _ => {
            return Err(FindingError::new(
                "findings require a persistent database",
                "finding_unavailable",
                503,
            ));
        }
    };
    let path = PathBuf::from(format!("{db_path}.findings-key"));
    let parent = path
        .parent()
        .ok_or_else(|| FindingError::new("unsafe findings key file", "finding_unavailable", 503))?;
    let key_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| std::ffi::CString::new(s).ok())
        .ok_or_else(|| FindingError::new("unsafe findings key file", "finding_unavailable", 503))?;
    let pending_name = std::ffi::CString::new(format!("{}.tmp", key_name.to_string_lossy()))
        .map_err(|_| FindingError::new("unsafe findings key file", "finding_unavailable", 503))?;

    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)
        .map_err(|_| FindingError::new("unsafe findings key file", "finding_unavailable", 503))?;
    let dirfd = std::os::unix::io::AsRawFd::as_raw_fd(&dir);

    let key_exists = |dfd: libc::c_int, name: &std::ffi::CStr| -> Result<bool, FindingError> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: dirfd is an open directory fd, name is NUL-terminated, st is valid.
        let rc = unsafe { libc::fstatat(dfd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc == 0 {
            Ok(true)
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                Ok(false)
            } else {
                Err(FindingError::new(
                    "unsafe findings key file",
                    "finding_unavailable",
                    503,
                ))
            }
        }
    };

    let mut exists = key_exists(dirfd, &key_name)?;
    if !exists {
        let has_rows = tx
            .query("SELECT 1 FROM fleet_findings LIMIT 1", &[])
            .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
        if !has_rows.is_empty() {
            return Err(FindingError::new(
                "findings key missing",
                "finding_unavailable",
                503,
            ));
        }
    }
    // SAFETY: dirfd is open and pending_name is NUL-terminated; ENOENT is harmless.
    unsafe {
        libc::unlinkat(dirfd, pending_name.as_ptr(), 0);
    }
    if !exists {
        let mut raw = [0u8; 32];
        platform::random_bytes(&mut raw)
            .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
        // SAFETY: dirfd is open, pending_name is NUL-terminated; O_CREAT passes mode 0o600.
        let pfd = unsafe {
            libc::openat(
                dirfd,
                pending_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if pfd < 0 {
            return Err(FindingError::new(
                "unsafe findings key file",
                "finding_unavailable",
                503,
            ));
        }
        // SAFETY: pfd is a freshly opened valid file descriptor.
        let mut file = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(pfd) };
        let write_res = std::io::Write::write_all(&mut file, &raw)
            .and_then(|()| std::fs::File::sync_all(&file));
        drop(file);
        if write_res.is_err() {
            unsafe {
                libc::unlinkat(dirfd, pending_name.as_ptr(), 0);
            }
            return Err(FindingError::new(
                "findings unavailable",
                "finding_unavailable",
                503,
            ));
        }
        // SAFETY: dirfd is open and both names are NUL-terminated.
        let link_rc =
            unsafe { libc::linkat(dirfd, pending_name.as_ptr(), dirfd, key_name.as_ptr(), 0) };
        if link_rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                unsafe {
                    libc::unlinkat(dirfd, pending_name.as_ptr(), 0);
                }
                return Err(FindingError::new(
                    "unsafe findings key file",
                    "finding_unavailable",
                    503,
                ));
            }
        }
        unsafe {
            libc::unlinkat(dirfd, pending_name.as_ptr(), 0);
        }
        exists = true;
    }
    let _ = exists;
    dir.sync_all()
        .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;

    // SAFETY: dirfd is open and key_name is NUL-terminated.
    let kfd = unsafe {
        libc::openat(
            dirfd,
            key_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if kfd < 0 {
        return Err(FindingError::new(
            "unsafe findings key file",
            "finding_unavailable",
            503,
        ));
    }
    // SAFETY: kfd is a freshly opened valid file descriptor.
    let mut file: std::fs::File = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(kfd) };
    let meta = file
        .metadata()
        .map_err(|_| FindingError::new("unsafe findings key file", "finding_unavailable", 503))?;
    // SAFETY: getuid() is always safe and has no preconditions.
    let uid = unsafe { libc::getuid() };
    if !meta.file_type().is_file()
        || (meta.mode() & 0o077) != 0
        || meta.nlink() != 1
        || meta.uid() != uid
    {
        return Err(FindingError::new(
            "unsafe findings key file",
            "finding_unavailable",
            503,
        ));
    }
    let mut buf = Vec::with_capacity(33);
    std::io::Read::by_ref(&mut file)
        .take(33)
        .read_to_end(&mut buf)
        .map_err(|_| FindingError::new("invalid findings key file", "finding_unavailable", 503))?;
    if buf.len() != 32 {
        return Err(FindingError::new(
            "invalid findings key file",
            "finding_unavailable",
            503,
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&buf);
    Ok(key)
}

#[cfg(not(unix))]
fn load_or_create_key(_tx: &dyn WriteTx) -> Result<[u8; 32], FindingError> {
    Err(FindingError::new(
        "findings unavailable",
        "finding_unavailable",
        503,
    ))
}

fn last_get<'a>(raw: &'a PyValue, name: &str) -> Option<&'a PyValue> {
    raw.as_object()?
        .iter()
        .rfind(|(k, _)| k == name)
        .map(|(_, v)| v)
}

fn require_text(raw: &PyValue, name: &str, limit: usize) -> Result<String, FindingError> {
    let Some(s) = last_get(raw, name).and_then(PyValue::as_str) else {
        return Err(FindingError::invalid(format!("invalid {name}")));
    };
    let trimmed = wire::py_trim(s);
    if trimmed.is_empty() || s.chars().count() > limit {
        return Err(FindingError::invalid(format!("invalid {name}")));
    }
    Ok(trimmed.to_owned())
}

fn is_valid_kind(kind: &str) -> bool {
    let bytes = kind.as_bytes();
    !bytes.is_empty()
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn owner_for(
    tx: &dyn WriteTx,
    kind: &str,
) -> Result<(Option<String>, BTreeSet<String>), FindingError> {
    let meta_rows = tx
        .query(
            "SELECT current_revision FROM fleet_policy_meta WHERE singleton=1",
            &[],
        )
        .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
    let Some(Value::Integer(current_rev)) = meta_rows.first().and_then(|r| r.first()) else {
        return Err(FindingError::new(
            "findings unavailable",
            "finding_unavailable",
            503,
        ));
    };
    let rows = tx
        .query(
            "SELECT document FROM fleet_policy_revisions WHERE revision=?1",
            &[Value::Integer(*current_rev)],
        )
        .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
    let Some(Value::Text(doc_str)) = rows.first().and_then(|r| r.first()) else {
        return Err(FindingError::new(
            "findings unavailable",
            "finding_unavailable",
            503,
        ));
    };
    let doc = parse_json(doc_str)
        .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
    let Some(owners) = doc.get("owners").and_then(PyValue::as_object) else {
        return Ok((None, BTreeSet::new()));
    };
    let mut matches: Vec<(&str, &PyValue)> = Vec::new();
    for (name, owner) in owners {
        let has_kind = owner
            .get("match")
            .and_then(|m| m.get("findings"))
            .and_then(PyValue::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(kind)));
        if has_kind {
            matches.push((name.as_str(), owner));
        }
    }
    if matches.len() != 1 {
        return Ok((None, BTreeSet::new()));
    }
    let (name, owner) = matches[0];
    let mut eligible = BTreeSet::new();
    if let Some(m) = owner.get("match") {
        if let Some(principals) = m.get("principals").and_then(PyValue::as_array) {
            for p in principals {
                if let Some(s) = p.as_str() {
                    if s.starts_with("agent:") {
                        eligible.insert(s.to_owned());
                    } else {
                        eligible.insert(format!("agent:{s}"));
                    }
                }
            }
        }
        if let Some(nodes) = m.get("nodes").and_then(PyValue::as_array) {
            for n in nodes {
                if let Some(s) = n.as_str() {
                    eligible.insert(s.to_owned());
                }
            }
        }
    }
    Ok((Some(name.to_owned()), eligible))
}

fn classify_principal(tx: &dyn WriteTx, id: &str) -> Result<Option<&'static str>, rusqlite::Error> {
    let node_rows = tx.query(
        "SELECT 1 FROM nodes WHERE node_id=?1 AND revoked_at IS NULL",
        &[Value::Text(id.to_owned())],
    )?;
    if !node_rows.is_empty() {
        return Ok(Some("node"));
    }
    let p_rows = tx.query(
        "SELECT role FROM fleet_message_principals WHERE principal_id=?1 AND revoked_at IS NULL",
        &[Value::Text(id.to_owned())],
    )?;
    match p_rows.first().and_then(|r| r.first()) {
        Some(Value::Text(r)) if r == "teammate" => Ok(Some("teammate")),
        Some(_) => Ok(Some("agent")),
        None => Ok(None),
    }
}

fn recheck_caller_auth(
    tx: &dyn WriteTx,
    admin: bool,
    caller: &str,
    bearer_digest: Option<&str>,
) -> Result<(), FindingError> {
    if admin {
        return Ok(());
    }
    if let Some(digest) = bearer_digest {
        let node_rows = tx
            .query(
                "SELECT node_id FROM nodes WHERE token_sha256=?1 AND revoked_at IS NULL",
                &[Value::Text(digest.to_owned())],
            )
            .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
        let authenticated = if let Some(Value::Text(n)) = node_rows.first().and_then(|r| r.first())
        {
            Some(n.clone())
        } else {
            let p_rows = tx
                .query(
                    "SELECT principal_id FROM fleet_message_principals WHERE token_hash=?1 AND revoked_at IS NULL",
                    &[Value::Text(digest.to_owned())],
                )
                .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
            match p_rows.first().and_then(|r| r.first()) {
                Some(Value::Text(p)) => Some(p.clone()),
                _ => None,
            }
        };
        if authenticated.as_deref() != Some(caller) {
            return Err(FindingError::new(
                "unauthorized",
                "finding_unauthorized",
                401,
            ));
        }
    }
    let role = classify_principal(tx, caller)
        .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
    let Some(role) = role else {
        return Err(FindingError::new(
            "unauthorized",
            "finding_unauthorized",
            401,
        ));
    };
    if role != "node" {
        let grant_rows = tx
            .query(
                "SELECT 1 FROM fleet_finding_grants g JOIN fleet_message_principals p USING(principal_id) \
                 WHERE g.principal_id=?1 AND g.enrollment_epoch=p.authorization_enrollment_epoch",
                &[Value::Text(caller.to_owned())],
            )
            .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
        if grant_rows.is_empty() {
            return Err(FindingError::new(
                "findings grant required",
                "finding_forbidden",
                403,
            ));
        }
    }
    Ok(())
}

/// Pre-body authentication lookup for `POST /findings` on the lookup pool.
pub fn authenticate_lookup(
    conn: &rusqlite::Connection,
    bearer: Option<&str>,
    admin_digest: &str,
) -> Result<(bool, String, Option<String>), FindingError> {
    let Some(token) = bearer.filter(|t| !t.is_empty()) else {
        return Err(FindingError::new(
            "unauthorized",
            "finding_unauthorized",
            401,
        ));
    };
    let digest = sha256_hex(token.as_bytes());
    if ct_eq(digest.as_bytes(), admin_digest.as_bytes()) {
        return Ok((true, "admin".into(), Some(digest)));
    }
    let node: Option<String> = match conn.query_row(
        "SELECT node_id FROM nodes WHERE token_sha256=?1 AND revoked_at IS NULL",
        [&digest],
        |r| r.get(0),
    ) {
        Ok(n) => Some(n),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(_) => {
            return Err(FindingError::new(
                "findings unavailable",
                "finding_unavailable",
                503,
            ));
        }
    };
    if let Some(n) = node {
        return Ok((false, n, Some(digest)));
    }
    let principal: Option<String> = match conn.query_row(
        "SELECT principal_id FROM fleet_message_principals WHERE token_hash=?1 AND revoked_at IS NULL",
        [&digest],
        |r| r.get(0),
    ) {
        Ok(p) => Some(p),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(_) => {
            return Err(FindingError::new(
                "findings unavailable",
                "finding_unavailable",
                503,
            ));
        }
    };
    let Some(principal) = principal else {
        return Err(FindingError::new(
            "unauthorized",
            "finding_unauthorized",
            401,
        ));
    };
    let granted: Option<i64> = match conn.query_row(
        "SELECT 1 FROM fleet_finding_grants g JOIN fleet_message_principals p USING(principal_id) \
         WHERE g.principal_id=?1 AND g.enrollment_epoch=p.authorization_enrollment_epoch",
        [&principal],
        |r| r.get(0),
    ) {
        Ok(v) => Some(v),
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(_) => {
            return Err(FindingError::new(
                "findings unavailable",
                "finding_unavailable",
                503,
            ));
        }
    };
    if granted.is_none() {
        return Err(FindingError::new(
            "findings grant required",
            "finding_forbidden",
            403,
        ));
    }
    Ok((false, principal, Some(digest)))
}

/// Shared-writer command for `POST /findings`.
pub struct FindingsCommand {
    pub raw: PyValue,
    pub admin: bool,
    pub caller: String,
    pub bearer_digest: Option<String>,
    pub clock: Option<String>,
}

impl Command for FindingsCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, ApplyError> {
        match self.run(tx) {
            Ok(body) => Ok(json!({ "status": 200, "body": body })),
            Err(err) => Err(err.into_apply_error()),
        }
    }
}

impl FindingsCommand {
    fn run(&self, tx: &dyn WriteTx) -> Result<String, FindingError> {
        if !self.raw.is_object() {
            return Err(FindingError::invalid("request must be an object"));
        }
        let now = wire::epoch(self.clock.as_deref());
        let action = last_get(&self.raw, "action").and_then(PyValue::as_str);
        if !matches!(action, Some("observe" | "reported" | "resolve" | "grant")) {
            return Err(FindingError::invalid("unknown findings action"));
        }
        let action = action.unwrap();
        recheck_caller_auth(tx, self.admin, &self.caller, self.bearer_digest.as_deref())?;

        if action == "grant" {
            if !self.admin {
                return Err(FindingError::new(
                    "admin token required",
                    "finding_forbidden",
                    403,
                ));
            }
            let principal = require_text(&self.raw, "principal_id", 128)?;
            let Some(enabled) = last_get(&self.raw, "enabled").and_then(PyValue::as_bool) else {
                return Err(FindingError::invalid("enabled must be boolean"));
            };
            if classify_principal(tx, &principal)
                .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?
                .is_none()
            {
                return Err(FindingError::invalid("principal is not active"));
            }
            if enabled {
                let epoch_rows = tx
                    .query(
                        "SELECT authorization_enrollment_epoch FROM fleet_message_principals WHERE principal_id=?1",
                        &[Value::Text(principal.clone())],
                    )
                    .map_err(|_| {
                        FindingError::new("findings unavailable", "finding_unavailable", 503)
                    })?;
                let Some(epoch_val) = epoch_rows.first().and_then(|r| r.first()).cloned() else {
                    return Err(FindingError::invalid(
                        "findings grants target message principals",
                    ));
                };
                tx.execute(
                    "INSERT OR REPLACE INTO fleet_finding_grants VALUES (?1,?2,?3)",
                    &[Value::Text(principal.clone()), Value::Real(now), epoch_val],
                )
                .map_err(|_| {
                    FindingError::new("findings unavailable", "finding_unavailable", 503)
                })?;
            } else {
                tx.execute(
                    "DELETE FROM fleet_finding_grants WHERE principal_id=?1",
                    &[Value::Text(principal.clone())],
                )
                .map_err(|_| {
                    FindingError::new("findings unavailable", "finding_unavailable", 503)
                })?;
            }
            return Ok(wire::object(&[
                ("principal_id", wire::quote(&principal)),
                ("findings", if enabled { "true" } else { "false" }.into()),
            ]));
        }

        let master = load_or_create_key(tx)?;
        let fp_key = hmac_sha256(&master, b"brigade.findings.fingerprint.v1");
        let report_key = hmac_sha256(&master, b"brigade.findings.report.v1");

        let rows = if action == "observe" {
            let raw_kind = require_text(&self.raw, "kind", 64)?;
            if !is_valid_kind(&raw_kind) {
                return Err(FindingError::invalid("invalid kind"));
            }
            let kind = if raw_kind == "pr" {
                "pull-request".to_owned()
            } else {
                raw_kind
            };
            let raw_key = require_text(&self.raw, "key", 2048)?;
            let canonical = canonical_key(&kind, &raw_key)?;
            if canonical.is_empty() {
                return Err(FindingError::invalid("empty canonical key"));
            }
            let fingerprint = hex_encode(&hmac_sha256(
                &fp_key,
                format!("{kind}:{canonical}").as_bytes(),
            ));
            let mut fid_bytes = [0u8; 24];
            platform::random_bytes(&mut fid_bytes).map_err(|_| {
                FindingError::new("findings unavailable", "finding_unavailable", 503)
            })?;
            let new_fid = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(fid_bytes);
            tx.execute(
                "INSERT OR IGNORE INTO fleet_findings(finding_id,fingerprint,kind,first_seen,state) \
                 VALUES (?1,?2,?3,?4,'open')",
                &[
                    Value::Text(new_fid),
                    Value::Text(fingerprint.clone()),
                    Value::Text(kind),
                    Value::Real(now),
                ],
            )
            .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
            tx.query(
                "SELECT finding_id, fingerprint, kind, first_seen, state, report_ref, reservation_id, generation, holder, expires_at \
                 FROM fleet_findings WHERE fingerprint=?1",
                &[Value::Text(fingerprint)],
            )
            .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?
        } else {
            let fid = require_text(&self.raw, "finding_id", 128)?;
            tx.query(
                "SELECT finding_id, fingerprint, kind, first_seen, state, report_ref, reservation_id, generation, holder, expires_at \
                 FROM fleet_findings WHERE finding_id=?1",
                &[Value::Text(fid)],
            )
            .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?
        };

        let Some(row) = rows.first() else {
            return Err(FindingError::new(
                "finding not found",
                "finding_not_found",
                404,
            ));
        };
        let finding_id = val_str(&row[0]);
        let kind = val_str(&row[2]);
        let first_seen = val_f64(&row[3]);
        let mut state = val_str(&row[4]);
        let mut report_ref = val_opt_str(&row[5]);
        let rid = val_opt_str(&row[6]);
        let generation = val_i64(&row[7]);
        let holder = val_opt_str(&row[8]);
        let mut expiry = val_opt_f64(&row[9]);

        let (owner, eligible) = owner_for(tx, &kind)?;
        let mut reservation_json = "null".to_owned();

        if action == "observe"
            && state == "open"
            && eligible.contains(&self.caller)
            && expiry.is_none_or(|e| e <= now)
        {
            let mut rid_bytes = [0u8; 24];
            platform::random_bytes(&mut rid_bytes).map_err(|_| {
                FindingError::new("findings unavailable", "finding_unavailable", 503)
            })?;
            let new_rid = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rid_bytes);
            let new_gen = generation + 1;
            let new_exp = now + LEASE_SECONDS;
            tx.execute(
                "UPDATE fleet_findings SET reservation_id=?1,generation=?2,holder=?3,expires_at=?4 WHERE finding_id=?5",
                &[
                    Value::Text(new_rid.clone()),
                    Value::Integer(new_gen),
                    Value::Text(self.caller.clone()),
                    Value::Real(new_exp),
                    Value::Text(finding_id.clone()),
                ],
            )
            .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
            expiry = Some(new_exp);
            let rkey = hex_encode(&hmac_sha256(
                &report_key,
                format!("report:{finding_id}").as_bytes(),
            ));
            reservation_json = wire::object(&[
                ("reservation_id", wire::quote(&new_rid)),
                ("generation", new_gen.to_string()),
                ("expires_at", wire::py_float(new_exp)),
                ("report_key", wire::quote(&rkey)),
            ]);
        } else if action == "reported" {
            if state == "resolved" {
                return Err(FindingError::with_report_ref(
                    "finding resolved before report was recorded",
                    "finding_resolved",
                    409,
                    report_ref,
                ));
            }
            if report_ref.is_some() {
                return Err(FindingError::with_report_ref(
                    "finding already reported",
                    "finding_already_reported",
                    409,
                    report_ref,
                ));
            }
            let supplied = require_text(&self.raw, "reservation_id", 128)?;
            let supplied_gen = match last_get(&self.raw, "generation") {
                Some(PyValue::Int(n)) => Some(*n),
                Some(PyValue::UInt(n)) => i64::try_from(*n).ok(),
                _ => None,
            };
            let matches_rid = rid
                .as_deref()
                .is_some_and(|r| !r.is_empty() && ct_eq(supplied.as_bytes(), r.as_bytes()));
            if !matches_rid
                || supplied_gen != Some(generation)
                || holder.as_deref() != Some(self.caller.as_str())
                || state != "open"
            {
                return Err(FindingError::new(
                    "reservation expired or replaced",
                    "finding_reservation_expired",
                    409,
                ));
            }
            let new_ref = require_text(&self.raw, "report_ref", 2048)?;
            tx.execute(
                "UPDATE fleet_findings SET report_ref=?1,state='reported' WHERE finding_id=?2",
                &[
                    Value::Text(new_ref.clone()),
                    Value::Text(finding_id.clone()),
                ],
            )
            .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
            report_ref = Some(new_ref);
            state = "reported".into();
        } else if action == "resolve" {
            let live = expiry.is_some_and(|e| e > now);
            if !self.admin && live && holder.as_deref() != Some(self.caller.as_str()) {
                return Err(FindingError::new(
                    "finding has a live reservation",
                    "finding_reserved",
                    409,
                ));
            }
            if !(self.admin
                || eligible.contains(&self.caller)
                || (holder.as_deref() == Some(self.caller.as_str()) && live))
            {
                return Err(FindingError::new(
                    "finding owner required",
                    "finding_forbidden",
                    403,
                ));
            }
            tx.execute(
                "UPDATE fleet_findings SET state='resolved' WHERE finding_id=?1",
                &[Value::Text(finding_id.clone())],
            )
            .map_err(|_| FindingError::new("findings unavailable", "finding_unavailable", 503))?;
            state = "resolved".into();
        }

        let res_expires = if state == "open" {
            expiry
                .filter(|&e| e > now)
                .map(wire::py_float)
                .unwrap_or_else(|| "null".into())
        } else {
            "null".into()
        };

        Ok(wire::object(&[
            ("finding_id", wire::quote(&finding_id)),
            ("first_seen", wire::py_float(first_seen)),
            (
                "owner",
                owner
                    .as_deref()
                    .map(wire::quote)
                    .unwrap_or_else(|| "null".into()),
            ),
            ("state", wire::quote(&state)),
            (
                "report_ref",
                report_ref
                    .as_deref()
                    .map(wire::quote)
                    .unwrap_or_else(|| "null".into()),
            ),
            ("reservation", reservation_json),
            ("reservation_expires_at", res_expires),
        ]))
    }
}

fn val_str(v: &Value) -> String {
    match v {
        Value::Text(s) => s.clone(),
        _ => String::new(),
    }
}

fn val_opt_str(v: &Value) -> Option<String> {
    match v {
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}

fn val_f64(v: &Value) -> f64 {
    match v {
        Value::Real(f) => *f,
        Value::Integer(i) => *i as f64,
        _ => 0.0,
    }
}

fn val_opt_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Real(f) => Some(*f),
        Value::Integer(i) => Some(*i as f64),
        _ => None,
    }
}

fn val_i64(v: &Value) -> i64 {
    match v {
        Value::Integer(i) => *i,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_key_matches_python_rules() {
        assert_eq!(
            canonical_key("email", " <User@Example.COM> ").unwrap(),
            "user@example.com"
        );
        assert_eq!(canonical_key("pr", "Org/Repo#0042").unwrap(), "org/repo#42");
        assert!(canonical_key("pull-request", "bad").is_err());
        assert_eq!(
            canonical_key(
                "job",
                "http://Example.COM:80/jobs/123/?utm_source=x&b=2&a=1&gclid=9#frag"
            )
            .unwrap(),
            "https://example.com/jobs/123?a=1&b=2"
        );
        assert_eq!(
            canonical_key("job", "https://example.com:80/jobs/1/").unwrap(),
            "https://example.com:80/jobs/1"
        );
        assert_eq!(
            canonical_key("job", "https://example.com/café/rôle/?utm_source=x").unwrap(),
            "https://example.com/café/rôle"
        );
        assert_eq!(
            canonical_key("job", "https://example.com/jobs/\n123\t/\r").unwrap(),
            "https://example.com/jobs/123"
        );
        assert!(canonical_key("job", "ftp://example.com/x").is_err());
        assert!(canonical_key("job", "https://user:pass@example.com/x").is_err());
        let dup = parse_json(r#"{"action":"observe","action":"resolve"}"#).unwrap();
        assert_eq!(
            last_get(&dup, "action").and_then(PyValue::as_str),
            Some("resolve")
        );
    }

    #[test]
    fn authenticate_lookup_maps_db_error_to_503() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        // Missing `nodes` table triggers a SQLite error rather than QueryReturnedNoRows.
        let err = authenticate_lookup(&conn, Some("some-node-token"), "admin-secret").unwrap_err();
        assert_eq!(err.status, 503);
        assert_eq!(err.code, "finding_unavailable");
        assert_eq!(err.message, "findings unavailable");
    }

    struct MockTx(rusqlite::Connection);

    impl crate::writer::ReadTx for MockTx {
        fn query(&self, sql: &str, params: &[Value]) -> rusqlite::Result<Vec<Vec<Value>>> {
            let mut stmt = self.0.prepare(sql)?;
            let cols = stmt.column_count();
            let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;
            let mut out = Vec::new();
            while let Some(row) = rows.next()? {
                let mut vals = Vec::with_capacity(cols);
                for i in 0..cols {
                    vals.push(row.get(i)?);
                }
                out.push(vals);
            }
            Ok(out)
        }
    }

    impl WriteTx for MockTx {
        fn execute(&self, _sql: &str, _params: &[Value]) -> rusqlite::Result<usize> {
            Ok(0)
        }
    }

    #[test]
    fn owner_for_fails_closed_when_policy_meta_or_revision_missing() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE fleet_policy_meta (singleton INTEGER PRIMARY KEY, current_revision INTEGER);
             CREATE TABLE fleet_policy_revisions (revision INTEGER PRIMARY KEY, document TEXT NOT NULL);
             INSERT INTO fleet_policy_revisions VALUES (1, '{\"owners\":{}}');",
        )
        .unwrap();
        let tx = MockTx(conn);
        // Missing fleet_policy_meta row -> 503 finding_unavailable (never falls back to ORDER BY DESC).
        let err = owner_for(&tx, "pull-request").unwrap_err();
        assert_eq!(err.status, 503);
        assert_eq!(err.code, "finding_unavailable");

        // Pointing at a nonexistent revision -> 503 finding_unavailable.
        tx.0.execute("INSERT INTO fleet_policy_meta VALUES (1, 99)", [])
            .unwrap();
        let err = owner_for(&tx, "pull-request").unwrap_err();
        assert_eq!(err.status, 503);
        assert_eq!(err.code, "finding_unavailable");
    }
}
