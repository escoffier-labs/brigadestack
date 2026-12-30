//! Native `GET /mesh/identity`, `POST /mesh/identity`, and `POST /mesh/statements`
//! handlers matching `fleet_hub_http._serve_mesh_identity` and `fleet_hub_identity`.
use super::{
    ColdReply, canonical_json, contains_oversized_int, dedup_pyvalue, py_int_i64,
    python_json_strict, sha256_hex,
};
use crate::{
    messages::Policy as StoragePolicy,
    policy::{PyValue, parse_json},
    wire,
    writer::{ApplyError, Command, WriteTx},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, types::Value};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

pub const MAX_STATEMENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_MIGRATION_BYTES: usize = 16 * 1024;
const MAX_IDENTITY_MARKS_BYTES: usize = 256 * 1024;
const MAX_SIGNERS: usize = 1024;
const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
const MAX_ENVELOPE_CAP: i64 = 96 * 1024;

const STATEMENT_KINDS: &[&str] = &["membership", "manifest", "revocation"];
const CAPABILITIES: &[&str] = &[
    "claims",
    "events",
    "invites",
    "messages",
    "presence",
    "questions",
    "runs",
];

/// Public (unauthenticated) read of `hub_meta` (`identity` and optional `migration`).
/// Returns `None` when a stored row contains an oversized integer or non-serde
/// JSON so the caller can hand off to Python for exact formatting/error parity.
pub fn handle_get_native(conn: &Connection) -> Option<ColdReply> {
    let mut stmt = match conn
        .prepare("SELECT key, value FROM hub_meta WHERE key IN ('identity', 'migration')")
    {
        Ok(s) => s,
        Err(_) => return Some(ColdReply::error(500, "hub database error")),
    };
    let mut rows = match stmt.query([]) {
        Ok(r) => r,
        Err(_) => return Some(ColdReply::error(500, "hub database error")),
    };
    let mut identity_raw: Option<String> = None;
    let mut migration_raw: Option<String> = None;
    loop {
        let row = match rows.next() {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => return Some(ColdReply::error(500, "hub database error")),
        };
        let key: String = match row.get(0) {
            Ok(v) => v,
            Err(_) => return Some(ColdReply::error(500, "hub database error")),
        };
        let val: String = match row.get(1) {
            Ok(v) => v,
            Err(_) => return Some(ColdReply::error(500, "hub database error")),
        };
        if key == "identity" {
            identity_raw = Some(val);
        } else if key == "migration" {
            migration_raw = Some(val);
        }
    }
    if identity_raw
        .as_deref()
        .is_some_and(|s| contains_oversized_int(s.as_bytes()) || parse_json(s).is_err())
        || migration_raw
            .as_deref()
            .is_some_and(|s| contains_oversized_int(s.as_bytes()) || parse_json(s).is_err())
    {
        return None;
    }
    Some(format_identity_reply(
        identity_raw.as_deref(),
        migration_raw.as_deref(),
    ))
}

#[cfg(test)]
pub fn handle_get(conn: &Connection) -> ColdReply {
    handle_get_native(conn).unwrap_or_else(|| ColdReply::error(500, "hub database error"))
}

fn format_identity_reply(identity_raw: Option<&str>, migration_raw: Option<&str>) -> ColdReply {
    let Some(identity_str) = identity_raw else {
        return ColdReply::error(404, "identity not found");
    };
    let Ok(identity_val) = parse_json(identity_str) else {
        return ColdReply::error(500, "hub database error");
    };
    if let Some(migration_str) = migration_raw {
        let Ok(migration_val) = parse_json(migration_str) else {
            return ColdReply::error(500, "hub database error");
        };
        ColdReply::new(
            200,
            wire::object(&[
                ("identity", identity_val.to_json()),
                ("migration", migration_val.to_json()),
            ]),
        )
    } else {
        ColdReply::new(200, identity_val.to_json())
    }
}

fn error_with_code(status: u16, message: &str, code: Option<&str>) -> ColdReply {
    match code {
        Some(c) => ColdReply::new(
            status,
            wire::object(&[("error", wire::quote(message)), ("code", wire::quote(c))]),
        ),
        None => ColdReply::error(status, message),
    }
}

fn obj_get<'a>(val: &'a PyValue, key: &str) -> Option<&'a PyValue> {
    val.as_object()?
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

fn blob_json(val: &PyValue) -> Result<String, ColdReply> {
    if !matches!(val, PyValue::Object(_)) {
        return Err(ColdReply::error(
            400,
            "mesh statement must be a bounded JSON object",
        ));
    }
    let text = python_json_strict(val)
        .map_err(|_| ColdReply::error(400, "mesh statement must be a bounded JSON object"))?;
    if text.len() > MAX_STATEMENT_BYTES {
        return Err(ColdReply::error(
            400,
            "mesh statement must be a bounded JSON object",
        ));
    }
    Ok(text)
}

fn canonical_bytes(val: &PyValue) -> Result<String, ColdReply> {
    let _ = blob_json(val)?;
    canonical_json(val)
        .map_err(|_| ColdReply::error(400, "mesh statement must be a bounded JSON object"))
}

pub fn decode_binary(val: Option<&PyValue>, size: usize) -> Result<Vec<u8>, ColdReply> {
    let Some(PyValue::Str(s)) = val else {
        return Err(ColdReply::error(400, "invalid mesh binary format"));
    };
    let expected_len = (size * 8).div_ceil(6);
    if s.len() != expected_len
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ColdReply::error(400, "invalid mesh binary format"));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|_| ColdReply::error(400, "invalid mesh binary format"))?;
    if raw.len() != size || URL_SAFE_NO_PAD.encode(&raw) != *s {
        return Err(ColdReply::error(400, "invalid mesh binary format"));
    }
    Ok(raw)
}

fn is_leap_year(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

pub fn validate_timestamp(val: Option<&PyValue>) -> Result<(), ColdReply> {
    let Some(PyValue::Str(s)) = val else {
        return Err(ColdReply::error(400, "invalid mesh timestamp"));
    };
    if s.len() > 32 || !s.is_ascii() {
        return Err(ColdReply::error(400, "invalid mesh timestamp"));
    }
    let b = s.as_bytes();
    if b.len() < 20 {
        return Err(ColdReply::error(400, "invalid mesh timestamp"));
    }
    // YYYY-MM-DDTHH:MM:SS
    let digits = |range: std::ops::Range<usize>| -> Result<u32, ColdReply> {
        let slice = &s[range];
        if !slice.bytes().all(|c| c.is_ascii_digit()) {
            return Err(ColdReply::error(400, "invalid mesh timestamp"));
        }
        slice
            .parse::<u32>()
            .map_err(|_| ColdReply::error(400, "invalid mesh timestamp"))
    };
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return Err(ColdReply::error(400, "invalid mesh timestamp"));
    }
    let year = digits(0..4)?;
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    let second = digits(17..19)?;
    if year == 0
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(ColdReply::error(400, "invalid mesh timestamp"));
    }
    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        // Exactly 3 or 6 fractional digits
        let frac_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
        if frac_len != 3 && frac_len != 6 {
            return Err(ColdReply::error(400, "invalid mesh timestamp"));
        }
        rest = &after_dot[frac_len..];
    }
    if rest == "Z" {
        return Ok(());
    }
    let rb = rest.as_bytes();
    if rb.len() == 6 && (rb[0] == b'+' || rb[0] == b'-') && rb[3] == b':' {
        let tz_h = rest[1..3]
            .parse::<u32>()
            .map_err(|_| ColdReply::error(400, "invalid mesh timestamp"))?;
        let tz_m = rest[4..6]
            .parse::<u32>()
            .map_err(|_| ColdReply::error(400, "invalid mesh timestamp"))?;
        if rest[1..3].bytes().all(|c| c.is_ascii_digit())
            && rest[4..6].bytes().all(|c| c.is_ascii_digit())
            && tz_h <= 23
            && tz_m <= 59
        {
            return Ok(());
        }
    }
    Err(ColdReply::error(400, "invalid mesh timestamp"))
}

fn valid_dns_label(label: &str) -> bool {
    let b = label.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    if !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-')
}

pub fn normalize_origin(value: &str) -> Result<String, &'static str> {
    if !value.is_ascii() || value.len() > 4096 {
        return Err("invalid origin");
    }
    if value
        .bytes()
        .any(|b| b <= 32 || b == 127 || matches!(b, b'%' | b'\\' | b'?' | b'#' | b'@'))
    {
        return Err("invalid origin");
    }
    let (scheme_raw, rest) = value.split_once("://").ok_or("invalid origin")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("invalid origin");
    }
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains('/') {
        return Err("invalid origin");
    }
    let (host, port): (String, Option<&str>) = if let Some(after_open) = authority.strip_prefix('[')
    {
        let (addr_str, after_close) = after_open.split_once(']').ok_or("invalid origin")?;
        if addr_str.contains('[') || addr_str.contains(']') {
            return Err("invalid origin");
        }
        let port = if after_close.is_empty() {
            None
        } else if let Some(p) = after_close.strip_prefix(':') {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("invalid origin");
            }
            Some(p)
        } else {
            return Err("invalid origin");
        };
        let ip = Ipv6Addr::from_str(addr_str).map_err(|_| "invalid origin")?;
        (format!("[{ip}]"), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err("invalid origin");
        }
        let (host_str, port) = match authority.split_once(':') {
            Some((h, p)) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid origin");
                }
                (h, Some(p))
            }
            None => (authority, None),
        };
        if host_str.is_empty() || host_str.len() > 253 {
            return Err("invalid origin");
        }
        let final_label = host_str.rsplit('.').next().unwrap_or("");
        let looks_numeric = (!final_label.is_empty()
            && final_label.bytes().all(|b| b.is_ascii_digit()))
            || final_label
                .strip_prefix("0x")
                .or_else(|| final_label.strip_prefix("0X"))
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
        let norm_host = if looks_numeric {
            let ip = Ipv4Addr::from_str(host_str).map_err(|_| "invalid origin")?;
            ip.to_string()
        } else {
            if !host_str.split('.').all(valid_dns_label) {
                return Err("invalid origin");
            }
            host_str.to_ascii_lowercase()
        };
        (norm_host, port)
    };
    let mut suffix = String::new();
    if let Some(p) = port {
        if p.len() > 5 || p.starts_with('0') {
            return Err("invalid origin");
        }
        let port_num: u32 = p.parse().map_err(|_| "invalid origin")?;
        if !(1..=65535).contains(&port_num) {
            return Err("invalid origin");
        }
        if !((scheme == "https" && p == "443") || (scheme == "http" && p == "80")) {
            suffix.push(':');
            suffix.push_str(p);
        }
    }
    let origin = format!("{scheme}://{host}{suffix}");
    if origin.len() > 2048 {
        return Err("invalid origin");
    }
    Ok(origin)
}

fn validate_storage_policy(
    value: &PyValue,
    policy: Option<&StoragePolicy>,
) -> Result<(), ColdReply> {
    if let Some(supplied) = obj_get(value, "require_sealed") {
        let PyValue::Bool(b) = supplied else {
            return Err(ColdReply::error(400, "invalid identity require_sealed"));
        };
        if let Some(p) = policy {
            if *b != p.require_sealed {
                return Err(ColdReply::error(
                    400,
                    "identity require_sealed disagrees with runtime storage policy; \
                     use compatible runtime configuration or upload a new admin-signed identity",
                ));
            }
        }
    }
    if let Some(supplied) = obj_get(value, "max_envelope_bytes") {
        let Some(n) = py_int_i64(supplied) else {
            return Err(ColdReply::error(400, "invalid identity max_envelope_bytes"));
        };
        if !(1..=MAX_ENVELOPE_CAP).contains(&n) {
            return Err(ColdReply::error(400, "invalid identity max_envelope_bytes"));
        }
        if let Some(p) = policy {
            let enforced = p.max_envelope_bytes.min(MAX_ENVELOPE_CAP);
            if n != enforced {
                return Err(ColdReply::error(
                    400,
                    "identity max_envelope_bytes disagrees with runtime storage policy; \
                     use compatible runtime configuration or upload a new admin-signed identity",
                ));
            }
        }
    }
    Ok(())
}

fn validate_identity(value: &PyValue) -> Result<(), ColdReply> {
    let _ = blob_json(value)?;
    validate_storage_policy(value, None)?;
    let public = decode_binary(obj_get(value, "hub_sig_pub"), 32)?;
    let mut hasher = Sha256::new();
    hasher.update(b"brigade-mesh/v1/hub-id\0");
    hasher.update(&public);
    let digest = hasher.finalize();
    let expected = format!("h_{}", URL_SAFE_NO_PAD.encode(&digest[..16]));
    if obj_get(value, "hub_id").and_then(|v| match v {
        PyValue::Str(s) => Some(s.as_str()),
        _ => None,
    }) != Some(expected.as_str())
    {
        return Err(ColdReply::error(400, "hub id does not match public key"));
    }
    let backend_ok = matches!(
        obj_get(value, "backend"),
        Some(PyValue::Str(s)) if s == "full" || s == "hub-lite"
    );
    if !backend_ok {
        return Err(ColdReply::error(400, "invalid hub backend"));
    }
    let Some(caps) = obj_get(value, "capabilities").and_then(PyValue::as_array) else {
        return Err(ColdReply::error(400, "invalid hub capabilities"));
    };
    let mut cap_strs: Vec<&str> = Vec::with_capacity(caps.len());
    for c in caps {
        let PyValue::Str(s) = c else {
            return Err(ColdReply::error(400, "invalid hub capabilities"));
        };
        if !CAPABILITIES.contains(&s.as_str()) {
            return Err(ColdReply::error(400, "invalid hub capabilities"));
        }
        cap_strs.push(s.as_str());
    }
    if cap_strs.windows(2).any(|w| w[0] >= w[1]) {
        return Err(ColdReply::error(400, "invalid hub capabilities"));
    }
    let Some(seq) = obj_get(value, "seq").and_then(py_int_i64) else {
        return Err(ColdReply::error(400, "invalid identity sequence"));
    };
    if seq < 0 {
        return Err(ColdReply::error(400, "invalid identity sequence"));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct IdentityMark {
    seq: i64,
    digest: String,
}

fn compute_mark(value: &PyValue) -> Result<(String, IdentityMark), ColdReply> {
    let pub_bytes = decode_binary(obj_get(value, "hub_sig_pub"), 32)?;
    let signer = sha256_hex(&pub_bytes);
    let seq = obj_get(value, "seq")
        .and_then(py_int_i64)
        .ok_or_else(|| ColdReply::error(400, "invalid identity sequence"))?;
    let canon = canonical_bytes(value)?;
    let digest = sha256_hex(canon.as_bytes());
    Ok((signer, IdentityMark { seq, digest }))
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_migration(
    raw: &PyValue,
    value: &PyValue,
    old: Option<&PyValue>,
) -> Result<String, ColdReply> {
    let fail = || {
        error_with_code(
            400,
            "Hub migration does not match identity",
            Some("hub_migration_invalid"),
        )
    };
    let blob = canonical_bytes(raw).map_err(|_| fail())?;
    if blob.len() > MAX_MIGRATION_BYTES {
        return Err(fail());
    }
    let Some(entries) = raw.as_object() else {
        return Err(fail());
    };
    const FIELDS: &[&str] = &[
        "v",
        "old_hub_id",
        "new_hub_id",
        "new_hub_sig_pub",
        "new_identity_seq",
        "new_identity_sha256",
        "endpoint",
        "created_at",
        "seq",
        "sig",
    ];
    if entries.len() != FIELDS.len() || !FIELDS.iter().all(|f| obj_get(raw, f).is_some()) {
        return Err(fail());
    }
    if obj_get(raw, "v").and_then(py_int_i64) != Some(1) {
        return Err(fail());
    }
    let seq = obj_get(raw, "seq").and_then(py_int_i64).ok_or_else(fail)?;
    let new_identity_seq = obj_get(raw, "new_identity_seq")
        .and_then(py_int_i64)
        .ok_or_else(fail)?;
    if !(0..=MAX_SAFE_INT).contains(&seq) || !(0..=MAX_SAFE_INT).contains(&new_identity_seq) {
        return Err(fail());
    }
    let Some(PyValue::Str(old_id)) = obj_get(raw, "old_hub_id") else {
        return Err(fail());
    };
    let Some(old_id_b64) = old_id.strip_prefix("h_") else {
        return Err(fail());
    };
    decode_binary(Some(&PyValue::Str(old_id_b64.to_owned())), 16).map_err(|_| fail())?;
    decode_binary(obj_get(raw, "new_hub_sig_pub"), 32).map_err(|_| fail())?;
    let migration_sha =
        decode_binary(obj_get(raw, "new_identity_sha256"), 32).map_err(|_| fail())?;
    decode_binary(obj_get(raw, "sig"), 64).map_err(|_| fail())?;
    validate_timestamp(obj_get(raw, "created_at")).map_err(|_| fail())?;

    let val_hub_id = match obj_get(value, "hub_id") {
        Some(PyValue::Str(s)) => s.as_str(),
        _ => return Err(fail()),
    };
    let val_pub = match obj_get(value, "hub_sig_pub") {
        Some(PyValue::Str(s)) => s.as_str(),
        _ => return Err(fail()),
    };
    let val_seq = obj_get(value, "seq")
        .and_then(py_int_i64)
        .ok_or_else(fail)?;
    let val_endpoint = match obj_get(value, "endpoint") {
        Some(PyValue::Str(s)) => s.as_str(),
        _ => return Err(fail()),
    };
    let new_hub_id = match obj_get(raw, "new_hub_id") {
        Some(PyValue::Str(s)) => s.as_str(),
        _ => return Err(fail()),
    };
    let new_pub = match obj_get(raw, "new_hub_sig_pub") {
        Some(PyValue::Str(s)) => s.as_str(),
        _ => return Err(fail()),
    };
    let mig_endpoint = match obj_get(raw, "endpoint") {
        Some(PyValue::Str(s)) => s.as_str(),
        _ => return Err(fail()),
    };
    let val_canon = canonical_bytes(value).map_err(|_| fail())?;
    let expected_sha = Sha256::digest(val_canon.as_bytes());
    let norm_ep = normalize_origin(mig_endpoint).map_err(|_| fail())?;
    if old_id == val_hub_id
        || new_hub_id != val_hub_id
        || new_pub != val_pub
        || new_identity_seq != val_seq
        || migration_sha.as_slice() != expected_sha.as_slice()
        || mig_endpoint != val_endpoint
        || norm_ep != mig_endpoint
    {
        return Err(fail());
    }
    if let Some(old_val) = old {
        let old_val_id = match obj_get(old_val, "hub_id") {
            Some(PyValue::Str(s)) => s.as_str(),
            _ => return Err(fail()),
        };
        if old_val_id != val_hub_id && old_id != old_val_id {
            return Err(fail());
        }
    }
    Ok(blob)
}

type InstalledIdentity = (Option<PyValue>, Vec<(String, IdentityMark)>);

/// Error outcomes for `require_current_hub`, shared by sealed sends and `keys_publish`.
pub enum HubIdentityError {
    InvalidIdentity,
    InvalidMigration,
    IdentityChanged,
    FallbackPython,
    Sql(rusqlite::Error),
}

/// Port of `fleet_hub_identity.require_current_hub`: validate installed hub identity
/// and migration metadata under the caller's writer transaction, and verify `hub` matches.
pub fn require_current_hub(tx: &dyn WriteTx, hub: &str) -> Result<bool, HubIdentityError> {
    let value = match load_installed(tx) {
        Ok((Some(v), _)) => v,
        Ok((None, _)) => return Ok(false),
        Err(ApplyError::Sqlite(e)) => return Err(HubIdentityError::Sql(e)),
        Err(ApplyError::Rejected(_)) => return Err(HubIdentityError::InvalidIdentity),
        Err(ApplyError::Refused(val)) => {
            if val.get("fallback_python").and_then(|v| v.as_bool()) == Some(true) {
                return Err(HubIdentityError::FallbackPython);
            }
            return Err(HubIdentityError::InvalidIdentity);
        }
    };
    let mig_rows = tx
        .query("SELECT value FROM hub_meta WHERE key = 'migration'", &[])
        .map_err(HubIdentityError::Sql)?;
    if let Some(row) = mig_rows.first() {
        let mig_str = wire::string(&row[0]);
        let mig_val = parse_json(mig_str)
            .map(|v| dedup_pyvalue(&v))
            .map_err(|_| HubIdentityError::InvalidMigration)?;
        validate_migration(&mig_val, &value, None)
            .map_err(|_| HubIdentityError::InvalidMigration)?;
    }
    let current_hub = match obj_get(&value, "hub_id") {
        Some(PyValue::Str(s)) => s.as_str(),
        _ => return Err(HubIdentityError::InvalidIdentity),
    };
    if current_hub != hub {
        return Err(HubIdentityError::IdentityChanged);
    }
    Ok(true)
}

fn load_installed(tx: &dyn WriteTx) -> Result<InstalledIdentity, ApplyError> {
    let invalid = || {
        ApplyError::Refused(json!({
            "status": 400,
            "body": error_with_code(
                400,
                "installed Hub identity metadata is invalid",
                Some("hub_identity_invalid"),
            ).body,
        }))
    };
    let rows = tx.query(
        "SELECT key, value FROM hub_meta WHERE key IN ('identity', 'identity_marks', 'migration')",
        &[],
    )?;
    let mut identity_raw: Option<String> = None;
    let mut marks_raw: Option<String> = None;
    let mut migration_raw: Option<String> = None;
    let mut has_other = false;
    for row in rows {
        if row.len() < 2 {
            return Err(invalid());
        }
        let k = wire::string(&row[0]);
        let v = wire::string(&row[1]);
        match k {
            "identity" => identity_raw = Some(v.to_owned()),
            "identity_marks" => {
                has_other = true;
                marks_raw = Some(v.to_owned());
            }
            "migration" => {
                has_other = true;
                migration_raw = Some(v.to_owned());
            }
            _ => {}
        }
    }
    let Some(id_str) = identity_raw else {
        if has_other {
            return Err(invalid());
        }
        return Ok((None, Vec::new()));
    };
    if contains_oversized_int(id_str.as_bytes())
        || parse_json(&id_str).is_err()
        || migration_raw
            .as_deref()
            .is_some_and(|s| contains_oversized_int(s.as_bytes()) || parse_json(s).is_err())
    {
        return Err(ApplyError::Refused(json!({ "fallback_python": true })));
    }
    let value = dedup_pyvalue(&parse_json(&id_str).map_err(|_| invalid())?);
    validate_identity(&value).map_err(|_| invalid())?;
    let (signer, mark) = compute_mark(&value).map_err(|_| invalid())?;
    let Some(marks_str) = marks_raw else {
        return Ok((Some(value), vec![(signer, mark)]));
    };
    if marks_str.len() > MAX_IDENTITY_MARKS_BYTES {
        return Err(invalid());
    }
    let history = dedup_pyvalue(&parse_json(&marks_str).map_err(|_| invalid())?);
    let Some(h_entries) = history.as_object() else {
        return Err(invalid());
    };
    if h_entries.len() != 2
        || obj_get(&history, "v").and_then(py_int_i64) != Some(1)
        || obj_get(&history, "signers").is_none()
    {
        return Err(invalid());
    }
    let Some(signers_entries) = obj_get(&history, "signers").and_then(PyValue::as_object) else {
        return Err(invalid());
    };
    if signers_entries.is_empty() || signers_entries.len() > MAX_SIGNERS {
        return Err(invalid());
    }
    let mut marks: Vec<(String, IdentityMark)> = Vec::with_capacity(signers_entries.len());
    for (k, item) in signers_entries {
        if !is_lower_hex_64(k) {
            return Err(invalid());
        }
        let Some(item_entries) = item.as_object() else {
            return Err(invalid());
        };
        if item_entries.len() != 2 {
            return Err(invalid());
        }
        let Some(seq) = obj_get(item, "seq").and_then(py_int_i64) else {
            return Err(invalid());
        };
        if seq < 0 {
            return Err(invalid());
        }
        let Some(PyValue::Str(dig)) = obj_get(item, "digest") else {
            return Err(invalid());
        };
        if !is_lower_hex_64(dig) {
            return Err(invalid());
        }
        marks.push((
            k.clone(),
            IdentityMark {
                seq,
                digest: dig.clone(),
            },
        ));
    }
    let matches_current = marks.iter().any(|(k, m)| k == &signer && m == &mark);
    if !matches_current {
        return Err(invalid());
    }
    Ok((Some(value), marks))
}

fn serialize_marks(marks: &[(String, IdentityMark)]) -> String {
    let mut signer_fields = Vec::with_capacity(marks.len());
    for (k, m) in marks {
        signer_fields.push((
            k.as_str(),
            wire::object(&[
                ("seq", m.seq.to_string()),
                ("digest", wire::quote(&m.digest)),
            ]),
        ));
    }
    let signers_obj = wire::object(&signer_fields);
    wire::object(&[("v", "1".into()), ("signers", signers_obj)])
}

/// Validated `POST /mesh/identity` request ready for the shared writer.
#[derive(Debug)]
pub struct UploadIdentityCommand {
    pub raw: PyValue,
    pub value: PyValue,
    pub supplied_migration: Option<PyValue>,
    pub initial_proof: Option<String>,
}

pub fn parse_upload_identity(
    raw_in: &PyValue,
    storage_policy: &StoragePolicy,
) -> Result<UploadIdentityCommand, ColdReply> {
    let raw = dedup_pyvalue(raw_in);
    let _ = blob_json(&raw)?;
    let value = match obj_get(&raw, "identity") {
        Some(v) => v.clone(),
        None => raw.clone(),
    };
    validate_identity(&value)?;
    validate_storage_policy(&value, Some(storage_policy))?;
    let supplied_migration =
        if obj_get(&raw, "identity").is_some() && obj_get(&raw, "migration").is_some() {
            obj_get(&raw, "migration").cloned()
        } else {
            None
        };
    let initial_proof = match &supplied_migration {
        Some(mig) => Some(validate_migration(mig, &value, None)?),
        None => None,
    };
    Ok(UploadIdentityCommand {
        raw,
        value,
        supplied_migration,
        initial_proof,
    })
}

impl Command for UploadIdentityCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, ApplyError> {
        let (current, mut marks) = load_installed(tx)?;
        let (signer, mark) = compute_mark(&self.value).map_err(|reply| {
            ApplyError::Refused(json!({ "status": reply.status, "body": reply.body }))
        })?;
        let previous = marks
            .iter()
            .find(|(k, _)| k == &signer)
            .map(|(_, m)| m.clone());
        if let Some(prev) = &previous {
            if mark.seq < prev.seq {
                let reply = error_with_code(
                    409,
                    "identity sequence decreased",
                    Some("signed_statement_rollback"),
                );
                return Err(ApplyError::Refused(
                    json!({ "status": reply.status, "body": reply.body }),
                ));
            }
            if mark.seq == prev.seq && mark != *prev {
                let reply = error_with_code(
                    409,
                    "identity sequence has different bytes",
                    Some("signed_statement_conflict"),
                );
                return Err(ApplyError::Refused(
                    json!({ "status": reply.status, "body": reply.body }),
                ));
            }
        }
        let val_hub_id = match obj_get(&self.value, "hub_id") {
            Some(PyValue::Str(s)) => s.as_str(),
            _ => "",
        };
        let cur_hub_id = current
            .as_ref()
            .and_then(|c| obj_get(c, "hub_id"))
            .and_then(|v| match v {
                PyValue::Str(s) => Some(s.as_str()),
                _ => None,
            });
        let historical =
            previous.as_ref() == Some(&mark) && cur_hub_id.is_some_and(|cid| cid != val_hub_id);
        let mut proof = self.initial_proof.clone();
        if let Some(mig) = &self.supplied_migration {
            let old_ref = if historical { None } else { current.as_ref() };
            proof = Some(
                validate_migration(mig, &self.value, old_ref).map_err(|reply| {
                    ApplyError::Refused(json!({ "status": reply.status, "body": reply.body }))
                })?,
            );
        }
        if !historical {
            let has_signer = marks.iter().any(|(k, _)| k == &signer);
            if !has_signer && marks.len() >= MAX_SIGNERS {
                let reply = error_with_code(
                    400,
                    "Hub identity history is full",
                    Some("hub_identity_history_full"),
                );
                return Err(ApplyError::Refused(
                    json!({ "status": reply.status, "body": reply.body }),
                ));
            }
            if self.supplied_migration.is_none() {
                let stored_rows =
                    tx.query("SELECT value FROM hub_meta WHERE key='migration'", &[])?;
                if let Some(stored_str) = stored_rows.first().and_then(|r| r.first()) {
                    let s = wire::string(stored_str);
                    proof = parse_json(s)
                        .ok()
                        .map(|v| dedup_pyvalue(&v))
                        .and_then(|v| validate_migration(&v, &self.value, None).ok());
                }
            }
            if let Some((_, existing)) = marks.iter_mut().find(|(k, _)| k == &signer) {
                *existing = mark;
            } else {
                marks.push((signer, mark));
            }
            let id_blob = blob_json(&self.value).map_err(|reply| {
                ApplyError::Refused(json!({ "status": reply.status, "body": reply.body }))
            })?;
            tx.execute(
                "INSERT INTO hub_meta VALUES('identity', ?1) \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                &[Value::Text(id_blob)],
            )?;
            tx.execute("DELETE FROM hub_meta WHERE key='migration'", &[])?;
            if let Some(p) = proof {
                tx.execute(
                    "INSERT INTO hub_meta VALUES('migration', ?1)",
                    &[Value::Text(p)],
                )?;
            }
        }
        let marks_json = serialize_marks(&marks);
        tx.execute(
            "INSERT INTO hub_meta VALUES('identity_marks', ?1) \
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            &[Value::Text(marks_json)],
        )?;
        let rows = tx.query(
            "SELECT key, value FROM hub_meta WHERE key IN ('identity', 'migration')",
            &[],
        )?;
        let mut id_out: Option<String> = None;
        let mut mig_out: Option<String> = None;
        for row in rows {
            if row.len() >= 2 {
                match wire::string(&row[0]) {
                    "identity" => id_out = Some(wire::string(&row[1]).to_owned()),
                    "migration" => mig_out = Some(wire::string(&row[1]).to_owned()),
                    _ => {}
                }
            }
        }
        let reply = format_identity_reply(id_out.as_deref(), mig_out.as_deref());
        Ok(json!({ "status": reply.status, "body": reply.body }))
    }
}

/// Validated `POST /mesh/statements` request ready for the shared writer.
#[derive(Debug)]
pub struct UploadStatementCommand {
    pub kind: String,
    pub seq: i64,
    pub blob: String,
    pub clock: Option<String>,
}

pub fn parse_upload_statement(
    raw_in: &PyValue,
    clock: Option<String>,
) -> Result<UploadStatementCommand, ColdReply> {
    let raw = dedup_pyvalue(raw_in);
    let Some(entries) = raw.as_object() else {
        return Err(ColdReply::error(400, "invalid mesh statement kind"));
    };
    if entries.len() != 2 {
        return Err(ColdReply::error(400, "invalid mesh statement kind"));
    }
    let Some(PyValue::Str(kind)) = obj_get(&raw, "kind") else {
        return Err(ColdReply::error(400, "invalid mesh statement kind"));
    };
    if !STATEMENT_KINDS.contains(&kind.as_str()) {
        return Err(ColdReply::error(400, "invalid mesh statement kind"));
    }
    let Some(statement) = obj_get(&raw, "statement") else {
        return Err(ColdReply::error(400, "invalid mesh statement kind"));
    };
    let blob = blob_json(statement)?;
    let Some(seq) = obj_get(statement, "seq").and_then(py_int_i64) else {
        return Err(ColdReply::error(400, "invalid statement sequence"));
    };
    if seq < 0 {
        return Err(ColdReply::error(400, "invalid statement sequence"));
    }
    Ok(UploadStatementCommand {
        kind: kind.clone(),
        seq,
        blob,
        clock,
    })
}

impl Command for UploadStatementCommand {
    fn apply(&self, tx: &dyn WriteTx) -> Result<serde_json::Value, ApplyError> {
        let now = wire::now(self.clock.as_deref());
        let changed = tx.execute(
            "INSERT INTO fleet_mesh_statements VALUES(?1, ?2, ?3, ?4) \
             ON CONFLICT(kind) DO UPDATE SET \
               seq=excluded.seq, statement=excluded.statement, uploaded_at=excluded.uploaded_at \
             WHERE excluded.seq > fleet_mesh_statements.seq",
            &[
                Value::Text(self.kind.clone()),
                Value::Integer(self.seq),
                Value::Text(self.blob.clone()),
                Value::Text(now),
            ],
        )?;
        if changed != 1 {
            let reply = error_with_code(
                409,
                "statement sequence must increase",
                Some("signed_statement_rollback"),
            );
            return Err(ApplyError::Refused(
                json!({ "status": reply.status, "body": reply.body }),
            ));
        }
        let rows = tx.query(
            "SELECT kind, statement FROM fleet_mesh_statements ORDER BY kind",
            &[],
        )?;
        let mut fields: Vec<(String, String)> = Vec::with_capacity(rows.len());
        for row in rows {
            if row.len() >= 2 {
                let k = wire::string(&row[0]).to_owned();
                let s = wire::string(&row[1]);
                if contains_oversized_int(s.as_bytes()) {
                    return Err(ApplyError::Refused(json!({ "fallback_python": true })));
                }
                let Ok(parsed) = parse_json(s) else {
                    return Err(ApplyError::Refused(json!({ "fallback_python": true })));
                };
                fields.push((k, dedup_pyvalue(&parsed).to_json()));
            }
        }
        let refs: Vec<(&str, String)> = fields
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        let manifests_json = wire::object(&[("statements", wire::object(&refs))]);
        if manifests_json.len() > MAX_STATEMENT_BYTES {
            let reply = ColdReply::error(400, "mesh statements exceed the response size limit");
            return Err(ApplyError::Refused(
                json!({ "status": reply.status, "body": reply.body }),
            ));
        }
        let body = wire::object(&[
            ("kind", wire::quote(&self.kind)),
            ("seq", self.seq.to_string()),
        ]);
        Ok(json!({ "status": 200, "body": body }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_missing_present_and_with_migration() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE hub_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);")
            .unwrap();
        let miss = handle_get(&conn);
        assert_eq!(miss.status, 404);
        assert_eq!(miss.body, r#"{"error": "identity not found"}"#);

        conn.execute(
            "INSERT INTO hub_meta(key, value) VALUES ('identity', ?)",
            [r#"{"hub_id":"h_abc","backend":"full"}"#],
        )
        .unwrap();
        let ok = handle_get(&conn);
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, r#"{"hub_id": "h_abc", "backend": "full"}"#);

        conn.execute(
            "INSERT INTO hub_meta(key, value) VALUES ('migration', ?)",
            [r#"{"from":"h_old"}"#],
        )
        .unwrap();
        let mig = handle_get(&conn);
        assert_eq!(mig.status, 200);
        assert_eq!(
            mig.body,
            r#"{"identity": {"hub_id": "h_abc", "backend": "full"}, "migration": {"from": "h_old"}}"#
        );
    }

    #[test]
    fn origin_normalization_matches_d4() {
        assert_eq!(
            normalize_origin("HTTPS://Example.COM:443/").unwrap(),
            "https://example.com"
        );
        assert_eq!(
            normalize_origin("http://127.0.0.1:80").unwrap(),
            "http://127.0.0.1"
        );
        assert_eq!(
            normalize_origin("https://[2001:0db8:0000:0000::1]:8443").unwrap(),
            "https://[2001:db8::1]:8443"
        );
        assert!(normalize_origin("http://example.com/path").is_err());
        assert!(normalize_origin("https://01.2.3.4").is_err());
        assert!(normalize_origin("https://example.com:080").is_err());
    }

    #[test]
    fn timestamp_validation() {
        assert!(validate_timestamp(Some(&PyValue::Str("2026-01-01T00:00:00Z".into()))).is_ok());
        assert!(
            validate_timestamp(Some(&PyValue::Str(
                "2024-02-29T12:34:56.123456+02:00".into()
            )))
            .is_ok()
        );
        assert!(validate_timestamp(Some(&PyValue::Str("2025-02-29T00:00:00Z".into()))).is_err());
        assert!(validate_timestamp(Some(&PyValue::Str("2026-01-01".into()))).is_err());
    }

    #[test]
    fn parse_statement_validation() {
        let valid = parse_json(r#"{"kind":"manifest","statement":{"seq":1,"x":"ok"}}"#).unwrap();
        let cmd = parse_upload_statement(&valid, None).unwrap();
        assert_eq!(cmd.kind, "manifest");
        assert_eq!(cmd.seq, 1);

        let bad_kind = parse_json(r#"{"kind":"other","statement":{"seq":1}}"#).unwrap();
        assert_eq!(
            parse_upload_statement(&bad_kind, None).unwrap_err().status,
            400
        );

        let bad_seq = parse_json(r#"{"kind":"manifest","statement":{"seq":true}}"#).unwrap();
        assert_eq!(
            parse_upload_statement(&bad_seq, None).unwrap_err().body,
            r#"{"error": "invalid statement sequence"}"#
        );
    }
}
