//! Native handlers for the `cold` API route family (opt-in via
//! `--route-mode cold=native`; `cold` stays `proxy` by default).
//!
//! Unported cold routes return `None` from `ColdRoute` and fall through to the
//! Python upstream unchanged.
pub mod audit;
pub mod enrollment;
pub mod events;
pub mod findings;
pub mod identity;
pub mod master_roster;
pub mod preference;

use crate::wire;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// An HTTP status and Python-exact JSON response body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdReply {
    pub status: u16,
    pub body: String,
}

impl ColdReply {
    pub fn new(status: u16, body: String) -> Self {
        Self { status, body }
    }

    pub fn error(status: u16, message: &str) -> Self {
        Self {
            status,
            body: wire::object(&[("error", wire::quote(message))]),
        }
    }
}

/// Constant-time equality for equal-length byte slices (e.g. hex digests or tokens).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Hex-encode bytes as lowercase ASCII.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Lowercase SHA-256 hex digest of UTF-8 text.
pub fn sha256_hex(input: &[u8]) -> String {
    hex_encode(&Sha256::digest(input))
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Parse a URL query string matching Python's `urllib.parse.parse_qs(..., keep_blank_values=True)`.
pub fn parse_qs_keep_blank(query: &str) -> Vec<(String, Vec<String>)> {
    let mut ordered: Vec<(String, Vec<String>)> = Vec::new();
    if query.is_empty() {
        return ordered;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode_lossy(raw_k);
        let val = percent_decode_lossy(raw_v);
        if let Some((_, values)) = ordered.iter_mut().find(|(k, _)| k == &key) {
            values.push(val);
        } else {
            ordered.push((key, vec![val]));
        }
    }
    ordered
}

fn percent_decode_lossy(raw: &str) -> String {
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
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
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

pub(crate) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_JSON_CONTAINER_ITEMS: usize = 1000;
pub const MAX_JSON_CONTAINERS: usize = 32768;
pub const MAX_JSON_ITEMS: usize = 131072;

/// Pre-parse structural JSON scanner matching `fleet_hub_event_bounds._scan_json`.
pub fn scan_json_bounds(raw: &[u8]) -> Result<(), String> {
    // Strip JSON string contents to a single scalar marker `0` so quoted
    // punctuation and escaped quotes cannot consume structural budgets.
    let mut structural = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'"' {
            structural.push(b'0');
            i += 1;
            while i < raw.len() {
                if raw[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if raw[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            structural.push(raw[i]);
            i += 1;
        }
    }
    let mut empty: Vec<bool> = Vec::new();
    let mut containers: usize = 0;
    let mut items: usize = 0;
    let mut position: usize = 0;
    for (idx, &byte) in structural.iter().enumerate() {
        if !matches!(byte, b'[' | b']' | b'{' | b'}' | b',' | b':') {
            continue;
        }
        if empty.last().copied() == Some(true)
            && structural[position..idx]
                .iter()
                .any(|b| !b.is_ascii_whitespace())
        {
            items += 1;
            if let Some(last) = empty.last_mut() {
                *last = false;
            }
        }
        match byte {
            b',' => {
                items += 1;
                if let Some(last) = empty.last_mut() {
                    *last = false;
                }
            }
            b'[' | b'{' => {
                if empty.last().copied() == Some(true) {
                    items += 1;
                    if let Some(last) = empty.last_mut() {
                        *last = false;
                    }
                }
                containers += 1;
                if containers > MAX_JSON_CONTAINERS {
                    return Err(format!("JSON containers exceed {MAX_JSON_CONTAINERS}"));
                }
                empty.push(true);
                if empty.len() > MAX_JSON_DEPTH {
                    return Err(format!("JSON nesting exceeds {MAX_JSON_DEPTH}"));
                }
            }
            b']' | b'}' if !empty.is_empty() => {
                empty.pop();
            }
            _ => {}
        }
        if items > MAX_JSON_ITEMS {
            return Err(format!("JSON aggregate items exceed {MAX_JSON_ITEMS}"));
        }
        position = idx + 1;
    }
    if empty.last().copied() == Some(true)
        && structural[position..]
            .iter()
            .any(|b| !b.is_ascii_whitespace())
    {
        items += 1;
    }
    if items > MAX_JSON_ITEMS {
        return Err(format!("JSON aggregate items exceed {MAX_JSON_ITEMS}"));
    }
    Ok(())
}

/// Post-parse container bounds check matching `fleet_hub_event_bounds.bounded_json_loads`.
pub fn check_decoded_json_bounds(val: &crate::policy::PyValue) -> Result<(), String> {
    let mut pending = vec![val];
    let mut containers: usize = 0;
    let mut items: usize = 0;
    while let Some(item) = pending.pop() {
        match item {
            crate::policy::PyValue::Array(arr) => {
                containers += 1;
                items += arr.len();
                if containers > MAX_JSON_CONTAINERS {
                    return Err(format!("JSON containers exceed {MAX_JSON_CONTAINERS}"));
                }
                if items > MAX_JSON_ITEMS {
                    return Err(format!("JSON aggregate items exceed {MAX_JSON_ITEMS}"));
                }
                if arr.len() > MAX_JSON_CONTAINER_ITEMS {
                    return Err(format!(
                        "JSON container exceeds {MAX_JSON_CONTAINER_ITEMS} items"
                    ));
                }
                pending.extend(arr.iter());
            }
            crate::policy::PyValue::Object(entries) => {
                // Count unique keys to match Python's dict len().
                let mut seen = std::collections::HashSet::with_capacity(entries.len());
                for (k, _) in entries {
                    seen.insert(k.as_str());
                }
                let unique_len = seen.len();
                containers += 1;
                items += unique_len;
                if containers > MAX_JSON_CONTAINERS {
                    return Err(format!("JSON containers exceed {MAX_JSON_CONTAINERS}"));
                }
                if items > MAX_JSON_ITEMS {
                    return Err(format!("JSON aggregate items exceed {MAX_JSON_ITEMS}"));
                }
                if unique_len > MAX_JSON_CONTAINER_ITEMS {
                    return Err(format!(
                        "JSON container exceeds {MAX_JSON_CONTAINER_ITEMS} items"
                    ));
                }
                pending.extend(entries.iter().map(|(_, v)| v));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Extract an exact JSON integer as `i64` (accepting `PyValue::Int` and `PyValue::UInt <= i64::MAX`,
/// rejecting booleans, floats, and out-of-range integers).
pub fn py_int_i64(val: &crate::policy::PyValue) -> Option<i64> {
    match val {
        crate::policy::PyValue::Int(n) => Some(*n),
        crate::policy::PyValue::UInt(u) => i64::try_from(*u).ok(),
        _ => None,
    }
}

/// Deduplicate object keys recursively with Python `dict` semantics:
/// first-seen key position is preserved, and the last value wins.
pub fn dedup_pyvalue(val: &crate::policy::PyValue) -> crate::policy::PyValue {
    use crate::policy::PyValue;
    match val {
        PyValue::Array(items) => PyValue::Array(items.iter().map(dedup_pyvalue).collect()),
        PyValue::Object(entries) => {
            let mut out: Vec<(String, PyValue)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let dv = dedup_pyvalue(v);
                if let Some((_, existing)) = out.iter_mut().find(|(ek, _)| ek == k) {
                    *existing = dv;
                } else {
                    out.push((k.clone(), dv));
                }
            }
            PyValue::Object(out)
        }
        other => other.clone(),
    }
}

/// Serialize a `PyValue` matching Python `json.dumps(val, allow_nan=False)` (default separators
/// `", "` and `": "`, `ensure_ascii=True`, deduplicated object keys).
pub fn python_json_strict(val: &crate::policy::PyValue) -> Result<String, &'static str> {
    let deduped = dedup_pyvalue(val);
    if has_non_finite_float(&deduped) {
        return Err("non-finite float");
    }
    Ok(deduped.to_json())
}

/// Serialize a `PyValue` matching Python
/// `json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)`.
pub fn canonical_json(val: &crate::policy::PyValue) -> Result<String, &'static str> {
    let deduped = dedup_pyvalue(val);
    if has_non_finite_float(&deduped) {
        return Err("non-finite float");
    }
    let mut out = String::new();
    write_canonical_json(&deduped, &mut out);
    Ok(out)
}

fn has_non_finite_float(val: &crate::policy::PyValue) -> bool {
    use crate::policy::PyValue;
    match val {
        PyValue::Float(f) => !f.is_finite(),
        PyValue::Array(items) => items.iter().any(has_non_finite_float),
        PyValue::Object(entries) => entries.iter().any(|(_, v)| has_non_finite_float(v)),
        _ => false,
    }
}

fn write_canonical_json(val: &crate::policy::PyValue, out: &mut String) {
    use crate::policy::PyValue;
    match val {
        PyValue::Null => out.push_str("null"),
        PyValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        PyValue::Int(v) => out.push_str(&v.to_string()),
        PyValue::UInt(v) => out.push_str(&v.to_string()),
        PyValue::BigInt(v) => out.push_str(v),
        PyValue::Float(v) => out.push_str(&wire::py_float(*v)),
        PyValue::Str(s) => out.push_str(&wire::quote(s)),
        PyValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out);
            }
            out.push(']');
        }
        PyValue::Object(entries) => {
            let mut sorted: Vec<&(String, PyValue)> = entries.iter().collect();
            sorted.sort_by(|(a, _), (b, _)| a.cmp(b));
            out.push('{');
            for (i, (k, v)) in sorted.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&wire::quote(k));
                out.push(':');
                write_canonical_json(v, out);
            }
            out.push('}');
        }
    }
}

/// Return true if a raw JSON payload contains any unquoted integer token
/// outside `[i64::MIN, u64::MAX]`, which `serde_json` would silently round to
/// `f64` instead of preserving exact Python arbitrary-precision digits.
pub fn contains_oversized_int(raw: &[u8]) -> bool {
    let mut i = 0;
    let n = raw.len();
    while i < n {
        match raw[i] {
            b'"' => {
                i += 1;
                while i < n {
                    if raw[i] == b'\\' {
                        i += 2;
                    } else if raw[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                if raw[i] == b'-' {
                    i += 1;
                }
                while i < n && raw[i].is_ascii_digit() {
                    i += 1;
                }
                let mut is_float = false;
                if i < n && raw[i] == b'.' {
                    is_float = true;
                    i += 1;
                    while i < n && raw[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < n && matches!(raw[i], b'e' | b'E') {
                    is_float = true;
                    i += 1;
                    if i < n && matches!(raw[i], b'+' | b'-') {
                        i += 1;
                    }
                    while i < n && raw[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if !is_float && i > start {
                    if let Ok(tok) = std::str::from_utf8(&raw[start..i]) {
                        if tok != "-" && tok.parse::<i64>().is_err() && tok.parse::<u64>().is_err()
                        {
                            return true;
                        }
                    }
                }
            }
            _ => i += 1,
        }
    }
    false
}

/// Bounded JSON body parse matching `fleet_hub_event_bounds.read_json_body`
/// (pre-parse structural bounds, UTF-8 + `parse_json`, post-parse container bounds,
/// and bare `null` rejection).
pub fn parse_api_json_body(body: &[u8]) -> Result<crate::policy::PyValue, String> {
    if body.is_empty() {
        return Err("missing body".into());
    }
    scan_json_bounds(body)?;
    let raw_str = std::str::from_utf8(body).map_err(|_| "body is not valid JSON".to_string())?;
    let parsed =
        crate::policy::parse_json(raw_str).map_err(|_| "body is not valid JSON".to_string())?;
    check_decoded_json_bounds(&parsed)?;
    if matches!(parsed, crate::policy::PyValue::Null) {
        return Err("body must be a JSON object or array".into());
    }
    Ok(parsed)
}

/// Check whether `GET /cloud` requests the fixed-size capabilities preflight.
pub fn is_cloud_capabilities(query: Option<&str>) -> bool {
    let Some(q) = query else {
        return false;
    };
    parse_qs_keep_blank(q)
        .into_iter()
        .find(|(k, _)| k == "view")
        .and_then(|(_, values)| values.into_iter().next())
        .is_some_and(|v| v == "capabilities")
}

/// Fixed-size response for `GET /cloud?view=capabilities`.
pub fn cloud_capabilities_reply() -> ColdReply {
    ColdReply::new(
        200,
        wire::object(&[("schema", wire::quote("brigade.fleet_cloud.v1"))]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_case_1() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        assert_eq!(
            hex_encode(&hmac_sha256(&key, data)),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn cloud_capabilities_query_matches_python() {
        assert!(is_cloud_capabilities(Some("view=capabilities")));
        assert!(is_cloud_capabilities(Some("all=1&view=capabilities")));
        assert!(!is_cloud_capabilities(Some("view=other")));
        assert!(!is_cloud_capabilities(None));
        assert_eq!(
            cloud_capabilities_reply().body,
            r#"{"schema": "brigade.fleet_cloud.v1"}"#
        );
    }

    #[test]
    fn oversized_int_detection_ignores_strings_and_floats() {
        assert!(!contains_oversized_int(br#"{"seq": 18446744073709551615}"#));
        assert!(!contains_oversized_int(br#"{"neg": -9223372036854775808}"#));
        assert!(!contains_oversized_int(
            br#"{"s": "999999999999999999999999999999", "f": 1e30}"#
        ));
        assert!(contains_oversized_int(br#"{"big": 18446744073709551616}"#));
        assert!(contains_oversized_int(br#"{"big": -9223372036854775809}"#));
    }
}
