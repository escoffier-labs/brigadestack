//! Cloud presence (`cloud_context`) validation for `POST /sessions`.
//!
//! Mirrors `brigade.fleet_dot.validate_cloud_context` and the linkage/privacy
//! checks from `brigade.fleet_dot.parse_report` + `brigade.fleet_hub_sessions`.

use brigade_hub::worklore;
use serde_json::{Map, Value as Json};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{Error, Reply, Result};

const MAX_REPORT_BYTES: usize = 16 * 1024;
const MAX_SUMMARY_CHARS: usize = 400;
const MAX_EVIDENCE_REFS: usize = 8;
const MAX_SAFE_INT: i64 = (1_i64 << 53) - 1;

const CLOUD_FIELDS_V1: &[&str] = &[
    "version",
    "provider",
    "agent_label",
    "parent_session_id",
    "work_id",
    "observed_at",
    "sequence",
    "source",
    "source_scope",
    "coverage",
];

const CLOUD_FIELDS_V2: &[&str] = &[
    "version",
    "provider",
    "agent_label",
    "parent_session_id",
    "observed_at",
    "sequence",
    "source",
    "source_scope",
    "coverage",
    "task",
    "reported_state",
    "progress",
    "blocker",
    "result",
    "evidence_refs",
];

const REPORTED_STATES: &[&str] = &[
    "unknown",
    "queued",
    "running",
    "blocked",
    "completed",
    "failed",
    "cancelled",
];

const CASEFOLD_HOSTS: &[&str] = &[
    "github.com",
    "gist.github.com",
    "gitlab.com",
    "bitbucket.org",
];

const PRIVATE_TLDS: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "test",
    "invalid",
    "home",
    "lan",
];

#[derive(Debug, Clone)]
pub(super) struct CloudContext {
    pub(super) value: Json,
    pub(super) sorted_json: String,
    pub(super) version: i64,
    pub(super) sequence: i64,
    pub(super) observed_at: String,
    pub(super) observed_epoch: f64,
    pub(super) parent_session_id: Option<String>,
    pub(super) work_id: Option<String>,
}

fn bad(msg: impl AsRef<str>) -> Error {
    Error::Refusal(Reply::error(400, msg.as_ref()))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn contains_controls(value: &str) -> bool {
    value
        .chars()
        .any(|ch| ch < '\u{20}' || ('\u{7f}'..='\u{9f}').contains(&ch))
}

fn contains_private_path(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    for marker in [
        "%userprofile%",
        "%homepath%",
        "%homedrive%",
        "%appdata%",
        "%localappdata%",
        "$env:userprofile",
    ] {
        if lowered.contains(marker) {
            return true;
        }
    }
    let bytes = value.as_bytes();
    let lookbehind_ok = |idx: usize| {
        idx == 0 || {
            let b = bytes[idx - 1];
            !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }
    };
    for (idx, _) in value.match_indices(['/', '\\']) {
        let has_drive = idx >= 2 && bytes[idx - 1] == b':' && bytes[idx - 2].is_ascii_alphabetic();
        if !((has_drive && lookbehind_ok(idx - 2)) || lookbehind_ok(idx)) {
            continue;
        }
        let rest = &lowered[idx + 1..];
        for kw in ["home", "users", "root"] {
            if let Some(after) = rest.strip_prefix(kw) {
                let next = after.as_bytes().first().copied();
                if next.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-')) {
                    return true;
                }
            }
        }
    }
    false
}

fn run_len(bytes: &[u8], start: usize, pred: impl Fn(u8) -> bool) -> usize {
    bytes[start..].iter().take_while(|b| pred(**b)).count()
}

fn contains_credential(value: &str) -> bool {
    let b = value.as_bytes();
    // Provider token prefixes and PEM / JWT / userinfo checks matching worklore_validate._CREDENTIAL_RES.
    for i in 0..b.len() {
        // gh[pousr]_[A-Za-z0-9]{16,}
        if i + 4 <= b.len()
            && b[i] == b'g'
            && b[i + 1] == b'h'
            && matches!(b[i + 2], b'p' | b'o' | b'u' | b's' | b'r')
            && b[i + 3] == b'_'
            && run_len(b, i + 4, |c| c.is_ascii_alphanumeric()) >= 16
        {
            return true;
        }
        // github_pat_[A-Za-z0-9_]{20,}
        if b[i..].starts_with(b"github_pat_")
            && run_len(b, i + 11, |c| c.is_ascii_alphanumeric() || c == b'_') >= 20
        {
            return true;
        }
        // xox[abopsr]-[A-Za-z0-9-]{10,}
        if i + 5 <= b.len()
            && b[i..i + 3] == *b"xox"
            && matches!(b[i + 3], b'a' | b'b' | b'o' | b'p' | b's' | b'r')
            && b[i + 4] == b'-'
            && run_len(b, i + 5, |c| c.is_ascii_alphanumeric() || c == b'-') >= 10
        {
            return true;
        }
        let word_start = i == 0 || !is_word_byte(b[i - 1]);
        if word_start {
            // \bsk-[A-Za-z0-9_-]{20,}
            if b[i..].starts_with(b"sk-")
                && run_len(b, i + 3, |c| {
                    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
                }) >= 20
            {
                return true;
            }
            // \b(AKIA|ASIA)[0-9A-Z]{16}\b
            if (b[i..].starts_with(b"AKIA") || b[i..].starts_with(b"ASIA"))
                && i + 20 <= b.len()
                && b[i + 4..i + 20]
                    .iter()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                && (i + 20 == b.len() || !is_word_byte(b[i + 20]))
            {
                return true;
            }
            // \bAIza[0-9A-Za-z_-]{30,}
            if b[i..].starts_with(b"AIza")
                && run_len(b, i + 4, |c| {
                    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
                }) >= 30
            {
                return true;
            }
            // \bglpat-[0-9A-Za-z_-]{16,}
            if b[i..].starts_with(b"glpat-")
                && run_len(b, i + 6, |c| {
                    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')
                }) >= 16
            {
                return true;
            }
            // \beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}
            if b[i..].starts_with(b"eyJ") {
                let is_b64 = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-');
                let n1 = run_len(b, i + 3, is_b64);
                if n1 >= 8 && b.get(i + 3 + n1) == Some(&b'.') {
                    let s2 = i + 4 + n1;
                    let n2 = run_len(b, s2, is_b64);
                    if n2 >= 8 && b.get(s2 + n2) == Some(&b'.') {
                        let s3 = s2 + 1 + n2;
                        if run_len(b, s3, is_b64) >= 8 {
                            return true;
                        }
                    }
                }
            }
        }
        // -----BEGIN [A-Z ]*PRIVATE KEY-----
        if b[i..].starts_with(b"-----BEGIN ") {
            let mut j = i + 11;
            while j < b.len() && (b[j].is_ascii_uppercase() || b[j] == b' ') {
                j += 1;
            }
            if b[i..j].ends_with(b"PRIVATE KEY") && b[j..].starts_with(b"-----") {
                return true;
            }
        }
        // //[^\s/@]+:[^\s/@]+@
        if b[i..].starts_with(b"//") {
            let is_part = |c: u8| !c.is_ascii_whitespace() && !matches!(c, b'/' | b'@');
            let mut j = i + 2;
            let mut colon = None;
            while j < b.len() && is_part(b[j]) {
                if b[j] == b':' && colon.is_none() && j > i + 2 {
                    colon = Some(j);
                }
                j += 1;
            }
            if let Some(cpos) = colon {
                if j > cpos + 1 && b.get(j) == Some(&b'@') {
                    return true;
                }
            }
        }
    }
    // Long secret assignment: (api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|token)["']?\s*[:=]\s*["']?[A-Za-z0-9_\-./+=]{16,}
    let lower = value.to_ascii_lowercase();
    for kw in [
        "api_key",
        "api-key",
        "apikey",
        "secret",
        "password",
        "passwd",
        "access_token",
        "access-token",
        "accesstoken",
        "auth_token",
        "auth-token",
        "authtoken",
        "token",
    ] {
        let mut start = 0;
        while let Some(pos) = lower[start..].find(kw) {
            let mut rest = &lower[start + pos + kw.len()..];
            if let Some(stripped) = rest.strip_prefix('"').or_else(|| rest.strip_prefix('\'')) {
                rest = stripped;
            }
            rest = rest.trim_start();
            if let Some(after_sep) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('=')) {
                let mut val = after_sep.trim_start();
                if let Some(stripped) = val.strip_prefix('"').or_else(|| val.strip_prefix('\'')) {
                    val = stripped;
                }
                let val_len = run_len(val.as_bytes(), 0, |c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
                });
                if val_len >= 16 {
                    return true;
                }
            }
            start += pos + 1;
        }
    }
    false
}

fn safe_text(value: &str, field: &str, limit: usize) -> Result<()> {
    let n = value.chars().count();
    if n < 1
        || n > limit
        || contains_controls(value)
        || contains_private_path(value)
        || contains_credential(value)
    {
        return Err(bad(format!("unsafe or oversized {field}")));
    }
    Ok(())
}

fn has_secret_assignment(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let keywords = [
        "token", "secret", "password", "api_key", "api-key", "apikey",
    ];
    for kw in keywords {
        let mut start = 0;
        while let Some(pos) = lower[start..].find(kw) {
            let rest = lower[start + pos + kw.len()..].trim_start();
            if rest.starts_with(':') || rest.starts_with('=') {
                return true;
            }
            start += pos + 1;
        }
    }
    false
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn has_auth_header_or_scheme(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for scheme in ["bearer", "basic"] {
        let mut start = 0;
        while let Some(pos) = lower[start..].find(scheme) {
            let abs = start + pos;
            let boundary_ok = lower[..abs]
                .chars()
                .next_back()
                .is_none_or(|c| !is_word_char(c));
            let after = &lower[abs + scheme.len()..];
            if boundary_ok
                && after.chars().next().is_some_and(char::is_whitespace)
                && !after.trim_start().is_empty()
            {
                return true;
            }
            start = abs + 1;
        }
    }
    for header in [
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
    ] {
        let mut start = 0;
        while let Some(pos) = lower[start..].find(header) {
            let abs = start + pos;
            let boundary_ok = lower[..abs]
                .chars()
                .next_back()
                .is_none_or(|c| !is_word_char(c));
            if boundary_ok && lower[abs + header.len()..].trim_start().starts_with(':') {
                return true;
            }
            start = abs + 1;
        }
    }
    false
}

fn is_path_prefix_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '.' | '/' | '-')
}

fn has_local_path_pattern(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    for i in 0..chars.len() {
        let prev_ok = i == 0 || !is_path_prefix_char(chars[i - 1]);
        if !prev_ok {
            continue;
        }
        let c = chars[i];
        if c == '/' {
            return true;
        }
        if c == '~' && i + 1 < chars.len() && matches!(chars[i + 1], '/' | '\\') {
            return true;
        }
        if c.is_ascii_alphabetic()
            && i + 2 < chars.len()
            && chars[i + 1] == ':'
            && matches!(chars[i + 2], '/' | '\\')
        {
            return true;
        }
        if c == '\\' && i + 1 < chars.len() && chars[i + 1] == '\\' {
            return true;
        }
    }
    false
}

fn check_text(
    raw: Option<&Json>,
    field: &str,
    limit: usize,
    https_reference: bool,
) -> Result<String> {
    let Some(value) = raw.and_then(Json::as_str) else {
        return Err(bad(format!("unsafe or oversized {field}")));
    };
    safe_text(value, field, limit)?;
    let decoded = percent_decode(value);
    safe_text(&decoded, field, limit)?;
    if value.contains('%')
        || value.trim().is_empty()
        || decoded
            .chars()
            .any(|c| matches!(c, '?' | '#' | '@' | '%' | '\\' | '\u{2028}' | '\u{2029}'))
    {
        return Err(bad(format!("unsafe {field}")));
    }
    if has_secret_assignment(&decoded) || has_auth_header_or_scheme(&decoded) {
        return Err(bad(format!("unsafe {field}")));
    }
    let path_text = if https_reference && decoded.starts_with("https://") && !decoded.contains('\\')
    {
        ""
    } else {
        decoded.as_str()
    };
    if has_local_path_pattern(path_text) {
        return Err(bad(format!("unsafe {field}")));
    }
    Ok(value.to_owned())
}

fn is_opaque(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn check_opaque(raw: Option<&Json>, field: &str) -> Result<String> {
    let value = check_text(raw, field, 128, false)?;
    if !is_opaque(&value) {
        return Err(bad(format!("invalid {field}")));
    }
    Ok(value)
}

fn check_integer(raw: Option<&Json>, field: &str, minimum: i64) -> Result<i64> {
    let Some(v) = raw else {
        return Err(bad(format!("invalid {field}")));
    };
    let Some(n) = v.as_i64() else {
        return Err(bad(format!("invalid {field}")));
    };
    if !(minimum..=MAX_SAFE_INT).contains(&n) {
        return Err(bad(format!("invalid {field}")));
    }
    Ok(n)
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // Python ipaddress._IPv4Constants._private_networks_exceptions.
    if o == [192, 0, 0, 9] || o == [192, 0, 0, 10] {
        return true;
    }
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // 192.0.2.0/24 TEST-NET-1
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmark
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // 198.51.100.0/24 TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // 203.0.113.0/24 TEST-NET-3
        || o[0] >= 240
    {
        return false;
    }
    true
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_global_v4(v4);
    }
    let s = ip.segments();
    // Python ipaddress._IPv6Constants._private_networks_exceptions.
    if s == [0x2001, 0x0001, 0, 0, 0, 0, 0, 1] // 2001:1::1/128
        || s == [0x2001, 0x0001, 0, 0, 0, 0, 0, 2] // 2001:1::2/128
        || (s[0] == 0x2001 && s[1] == 0x0003) // 2001:3::/32
        || (s[0] == 0x2001 && s[1] == 0x0004 && s[2] == 0x0112) // 2001:4:112::/48
        || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020) // 2001:20::/28
        || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0030)
    // 2001:30::/28
    {
        return true;
    }
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        || (s[0] & 0xfe00) == 0xfc00 // unique-local fc00::/7
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001) // 64:ff9b:1::/48 local-use NAT64
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // discard 100::/64
        || (s[0] == 0x2001 && s[1] < 0x0200) // 2001::/23 IETF protocol assignments
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation 2001:db8::/32
        || (s[0] == 0x2002) // 6to4 2002::/16
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000)
    // documentation 3fff::/20
    {
        return false;
    }
    true
}

fn check_public_evidence_host(host: &str) -> Result<()> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(addr) = bare.parse::<IpAddr>() {
        let ok = match addr {
            IpAddr::V4(v4) => is_global_v4(v4),
            IpAddr::V6(v6) => is_global_v6(v6),
        };
        if !ok {
            return Err(bad("evidence URL requires a global unicast address"));
        }
        return Ok(());
    }
    let lower = host.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    let valid_label = |part: &str| {
        let b = part.as_bytes();
        !b.is_empty()
            && b.len() <= 63
            && b[0].is_ascii_alphanumeric()
            && b[b.len() - 1].is_ascii_alphanumeric()
            && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
    };
    if labels.len() < 2
        || labels.iter().any(|part| !valid_label(part))
        || PRIVATE_TLDS.contains(&labels[labels.len() - 1])
        || labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit())
    {
        return Err(bad("evidence URL requires a syntactically public host"));
    }
    Ok(())
}

fn check_evidence_refs(raw: Option<&Json>) -> Result<Vec<String>> {
    let empty = Json::Array(Vec::new());
    let val = raw.unwrap_or(&empty);
    let Some(items) = val.as_array() else {
        return Err(bad("evidence_refs exceeds entry bound or is not an array"));
    };
    if items.len() > MAX_EVIDENCE_REFS {
        return Err(bad("evidence_refs exceeds entry bound or is not an array"));
    }
    let mut refs = Vec::with_capacity(items.len());
    for entry in items {
        let reference = check_text(Some(entry), "evidence_refs", 256, true)?;
        if reference.starts_with("https://") {
            let parsed =
                url::Url::parse(&reference).map_err(|_| bad("invalid evidence reference"))?;
            let Some(host) = parsed.host_str() else {
                return Err(bad("invalid evidence reference"));
            };
            if !parsed.username().is_empty()
                || parsed.password().is_some()
                || !matches!(parsed.port(), None | Some(443))
            {
                return Err(bad("invalid evidence reference"));
            }
            check_public_evidence_host(host)?;
        } else if !is_opaque(&reference) {
            return Err(bad(
                "evidence reference requires opaque ID or public HTTPS URL",
            ));
        }
        refs.push(reference);
    }
    Ok(refs)
}

fn format_utc_iso_from_us(epoch_us: i64) -> Option<String> {
    let secs = epoch_us.div_euclid(1_000_000);
    let micros = epoch_us.rem_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    if !(1..=9999).contains(&year) {
        return None;
    }
    if micros == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00"
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}+00:00"
        ))
    }
}

/// Measure UTF-8 byte length of `json.dumps(obj, ensure_ascii=False)` in Python
/// (standard `", "` and `": "` separators).
fn python_json_byte_len(val: &Json) -> usize {
    match val {
        Json::Null => 4,
        Json::Bool(true) => 4,
        Json::Bool(false) => 5,
        Json::Number(n) => n.to_string().len(),
        Json::String(s) => serde_json::to_string(s).map_or(0, |q| q.len()),
        Json::Array(items) => {
            if items.is_empty() {
                2
            } else {
                2 + items.iter().map(python_json_byte_len).sum::<usize>() + 2 * (items.len() - 1)
            }
        }
        Json::Object(map) => {
            if map.is_empty() {
                2
            } else {
                2 + map
                    .iter()
                    .map(|(k, v)| {
                        serde_json::to_string(k).map_or(0, |q| q.len())
                            + 2
                            + python_json_byte_len(v)
                    })
                    .sum::<usize>()
                    + 2 * (map.len() - 1)
            }
        }
    }
}

/// Serialize a `Json` value matching Python's `json.dumps(obj, sort_keys=True)`
/// (ASCII-escaped, `", "` / `": "` separators, sorted keys).
fn python_sorted_json(val: &Json) -> String {
    match val {
        Json::Null => "null".into(),
        Json::Bool(true) => "true".into(),
        Json::Bool(false) => "false".into(),
        Json::Number(n) => n.to_string(),
        Json::String(s) => super::quote(s),
        Json::Array(items) => {
            let inner: Vec<String> = items.iter().map(python_sorted_json).collect();
            format!("[{}]", inner.join(", "))
        }
        Json::Object(map) => {
            let sorted: BTreeMap<&String, &Json> = map.iter().collect();
            let inner: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| format!("{}: {}", super::quote(k), python_sorted_json(v)))
                .collect();
            format!("{{{}}}", inner.join(", "))
        }
    }
}

pub(super) fn validate_cloud_context(raw: &Json) -> Result<CloudContext> {
    let Some(map) = raw.as_object() else {
        return Err(bad("unsupported cloud context fields"));
    };
    let version = map.get("version").and_then(Json::as_i64);
    let allowed = if version == Some(2) {
        CLOUD_FIELDS_V2
    } else {
        CLOUD_FIELDS_V1
    };
    if map.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(bad("unsupported cloud context fields"));
    }
    let Some(ver) = version.filter(|v| matches!(v, 1 | 2)) else {
        return Err(bad("unsupported cloud context version or provider"));
    };
    if map.get("provider").and_then(Json::as_str) != Some("dot") {
        return Err(bad("unsupported cloud context version or provider"));
    }
    let agent_label = check_opaque(map.get("agent_label"), "agent_label")?;
    let sequence = check_integer(map.get("sequence"), "sequence", 0)?;
    if ver == 2 && (!map.contains_key("source") || !map.contains_key("source_scope")) {
        return Err(bad("v2 requires explicit source and source_scope"));
    }
    let source = match map.get("source") {
        None => "explicit-metadata",
        Some(v) => v
            .as_str()
            .ok_or_else(|| bad("unsupported metadata source or visibility scope"))?,
    };
    let scope = match map.get("source_scope") {
        None => "explicit-session",
        Some(v) => v
            .as_str()
            .ok_or_else(|| bad("unsupported metadata source or visibility scope"))?,
    };
    let valid_scope = match source {
        "explicit-metadata" => scope == "explicit-session",
        "cloud_threads" => {
            matches!(scope, "caller-created-tasks" | "authorized-visible-threads")
        }
        _ => false,
    };
    if !valid_scope {
        return Err(bad("unsupported metadata source or visibility scope"));
    }
    if let Some(cov) = map.get("coverage") {
        if cov.as_str() != Some("explicitly-reported-sessions") {
            return Err(bad("unsupported inventory coverage"));
        }
    }
    let stamp = check_text(map.get("observed_at"), "observed_at", 64, false)?;
    let normalized = if stamp.contains('Z') {
        stamp.replace('Z', "+00:00")
    } else {
        stamp.clone()
    };
    let Some((observed_us, true)) = worklore::parse_datetime_with_tz(&normalized) else {
        return Err(bad("observed_at requires a timezone-aware ISO timestamp"));
    };
    let Some(observed_at) = format_utc_iso_from_us(observed_us) else {
        return Err(bad("observed_at requires a timezone-aware ISO timestamp"));
    };
    let observed_epoch = observed_us as f64 / 1_000_000.0;

    let mut ctx = Map::new();
    ctx.insert("version".into(), Json::from(ver));
    ctx.insert("provider".into(), Json::from("dot"));
    ctx.insert("agent_label".into(), Json::from(agent_label));
    ctx.insert("sequence".into(), Json::from(sequence));
    ctx.insert("source".into(), Json::from(source));
    ctx.insert("source_scope".into(), Json::from(scope));
    ctx.insert(
        "coverage".into(),
        Json::from("explicitly-reported-sessions"),
    );
    ctx.insert("observed_at".into(), Json::from(observed_at.clone()));

    let mut parent_session_id = None;
    let mut work_id = None;
    if let Some(raw_parent) = map.get("parent_session_id") {
        let p = check_opaque(Some(raw_parent), "parent_session_id")?;
        ctx.insert("parent_session_id".into(), Json::from(p.clone()));
        parent_session_id = Some(p);
    }
    if let Some(raw_work) = map.get("work_id") {
        let w = check_opaque(Some(raw_work), "work_id")?;
        ctx.insert("work_id".into(), Json::from(w.clone()));
        work_id = Some(w);
    }
    if ver == 2 {
        let Some(state) = map.get("reported_state").and_then(Json::as_str) else {
            return Err(bad("unsupported reported_state"));
        };
        if !REPORTED_STATES.contains(&state) {
            return Err(bad("unsupported reported_state"));
        }
        ctx.insert("reported_state".into(), Json::from(state));
        let task = check_text(map.get("task"), "task", MAX_SUMMARY_CHARS, false)?;
        ctx.insert("task".into(), Json::from(task));
        for field in ["progress", "blocker", "result"] {
            if let Some(val) = map.get(field) {
                let s = check_text(Some(val), field, MAX_SUMMARY_CHARS, false)?;
                ctx.insert(field.into(), Json::from(s));
            }
        }
        let refs = check_evidence_refs(map.get("evidence_refs"))?;
        ctx.insert(
            "evidence_refs".into(),
            Json::Array(refs.into_iter().map(Json::from).collect()),
        );
        let obj = Json::Object(ctx.clone());
        if python_json_byte_len(&obj) > MAX_REPORT_BYTES {
            return Err(bad("cloud context exceeds byte bound"));
        }
    }

    let value = Json::Object(ctx);
    let sorted_json = python_sorted_json(&value);
    Ok(CloudContext {
        value,
        sorted_json,
        version: ver,
        sequence,
        observed_at,
        observed_epoch,
        parent_session_id,
        work_id,
    })
}

fn is_canonical_repo_identity(repo: &str) -> bool {
    let parts: Vec<&str> = repo.split('/').collect();
    if parts.len() != 3 {
        return false;
    }
    let host_ok = !parts[0].is_empty()
        && parts[0]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    let seg_ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    if !host_ok || !seg_ok(parts[1]) || !seg_ok(parts[2]) {
        return false;
    }
    // Match `_parse_remote("https://" + repo) == repo`:
    // host must be lowercase; casefold hosts must have lowercase path; no `.git` suffix;
    // path cannot start with `.`.
    let lower_host = parts[0].to_ascii_lowercase();
    if parts[0] != lower_host {
        return false;
    }
    let path = format!("{}/{}", parts[1], parts[2]);
    if path.to_ascii_lowercase().ends_with(".git")
        || path.starts_with('.')
        || parts[1] == ".."
        || parts[2] == ".."
    {
        return false;
    }
    if CASEFOLD_HOSTS.contains(&lower_host.as_str()) && path != path.to_ascii_lowercase() {
        return false;
    }
    true
}

pub(super) struct SessionLinkage<'a> {
    pub(super) harness: &'a str,
    pub(super) session_id: &'a str,
    pub(super) repo_identity: &'a str,
    pub(super) identity_scope: &'a str,
    pub(super) repo_label: &'a str,
    pub(super) checkout_path: Option<&'a str>,
    pub(super) branch: Option<&'a str>,
    pub(super) dirty_paths: &'a [String],
    pub(super) dirty_truncated: bool,
}

/// Mirror `parse_report(metadata)` + local-checkout-state check in `fleet_hub_sessions.py`.
pub(super) fn validate_session_linkage(
    cloud: &CloudContext,
    linkage: &SessionLinkage<'_>,
) -> Result<()> {
    let &SessionLinkage {
        harness,
        session_id,
        repo_identity,
        identity_scope,
        repo_label,
        checkout_path,
        branch,
        dirty_paths,
        dirty_truncated,
    } = linkage;
    // Check report byte bound on the synthesized metadata dict.
    let mut meta = match &cloud.value {
        Json::Object(m) => m.clone(),
        _ => unreachable!(),
    };
    meta.remove("provider");
    if cloud.version == 2 {
        meta.remove("coverage");
    }
    meta.insert("session_id".into(), Json::from(session_id));
    if !repo_identity.is_empty() {
        meta.insert("repo_identity".into(), Json::from(repo_identity));
    }
    if cloud.work_id.is_some() {
        meta.insert("ownership_revision".into(), Json::from(0));
        meta.insert("generation".into(), Json::from(1));
    }
    if python_json_byte_len(&Json::Object(meta)) > MAX_REPORT_BYTES {
        return Err(bad("report exceeds byte bound"));
    }

    // `session_id` must satisfy `_opaque` inside `parse_report`.
    check_opaque(Some(&Json::from(session_id)), "session_id")?;

    if cloud.parent_session_id.as_deref() == Some(session_id) {
        return Err(bad("session cannot parent itself"));
    }

    if !repo_identity.is_empty() {
        check_text(
            Some(&Json::from(repo_identity)),
            "repo_identity",
            512,
            false,
        )?;
        if !is_canonical_repo_identity(repo_identity) {
            return Err(bad(
                "repo_identity requires canonical host/owner/repository",
            ));
        }
        if repo_identity.split('/').any(|p| p == "." || p == "..") {
            return Err(bad("invalid repo_identity"));
        }
    }

    let expected_scope = if repo_identity.is_empty() {
        "node"
    } else {
        "fleet"
    };
    let expected_label = repo_identity.rsplit('/').next().unwrap_or("");
    if harness != "dot"
        || checkout_path.is_some()
        || branch.is_some()
        || !dirty_paths.is_empty()
        || dirty_truncated
        || identity_scope != expected_scope
        || repo_label != expected_label
    {
        return Err(bad("cloud presence must not contain local checkout state"));
    }
    Ok(())
}
