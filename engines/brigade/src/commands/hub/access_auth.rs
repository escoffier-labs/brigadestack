//! Cloudflare Access RS256/JWKS authentication for `brigade hub connector serve`.
//!
//! Matches Python's `src/brigade/dot/access_auth.py`:
//! - Bounded JWKS cache (300s TTL, 30s refresh throttle including failures, no stale fallback)
//! - Strict JWKS & JWT header/payload validation with duplicate-key rejection
//! - Pure-Rust RS256 (RSA PKCS#1 v1.5 SHA-256, 2048..=8192-bit keys) verification
//! - Fixed diagnostics only (no tokens, keys, or upstream error text leaked)

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use brigade_verify_engine::sha256::sha256_hex;
use serde_json::Value;

pub const ACCESS_METADATA_PATH: &str = "/.well-known/oauth-protected-resource/mcp";
const MAX_ASSERTION_BYTES: usize = 16_384;
const MAX_JWKS_BYTES: usize = 65_536;
const MAX_JWKS_WIRE_BYTES: usize = 98_304;
const MAX_JWKS_HEADER_BYTES: usize = 32_768;
const MAX_JWKS_HEADERS: usize = 64;
const CACHE_TTL: Duration = Duration::from_secs(300);
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const CLOCK_LEEWAY_SECS: i64 = 30;
const MAX_TIMESTAMP: i64 = 253_402_300_799;

/// ASN.1 DER DigestInfo prefix for SHA-256 (RFC 8017 §9.2).
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

#[derive(Debug, Clone)]
pub struct AccessAuthConfig {
    pub team_domain: String,
    pub issuer: String,
    pub audience: String,
    pub approved_email: String,
    pub resource: String,
    /// Optional loopback-only HTTP JWKS endpoint override for deterministic local tests.
    pub jwks_url_override: Option<String>,
}

impl AccessAuthConfig {
    pub fn authorization_server(&self) -> Option<String> {
        let rest = self.resource.strip_prefix("https://")?;
        let authority = rest.split('/').next()?;
        if authority.is_empty() {
            return None;
        }
        Some(format!("https://{authority}"))
    }

    pub fn metadata_url(&self) -> Option<String> {
        Some(format!(
            "{}{ACCESS_METADATA_PATH}",
            self.authorization_server()?
        ))
    }
}

#[derive(Debug, Clone)]
struct RsaPublicKey {
    n: BigUint,
    e: BigUint,
    modulus_bytes: usize,
}

struct JwksCache {
    keys: HashMap<String, RsaPublicKey>,
    expires: Option<Instant>,
    last_attempt: Option<Instant>,
}

pub struct AccessVerifier {
    config: AccessAuthConfig,
    cache: Mutex<JwksCache>,
}

impl AccessVerifier {
    pub fn new(config: AccessAuthConfig) -> Self {
        Self {
            config,
            cache: Mutex::new(JwksCache {
                keys: HashMap::new(),
                expires: None,
                last_attempt: None,
            }),
        }
    }

    pub fn verify_headers(&self, headers: &[(String, String)]) -> Result<(), ()> {
        let assertions: Vec<&str> = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("cf-access-jwt-assertion"))
            .map(|(_, v)| v.trim())
            .collect();
        if assertions.len() != 1 {
            return Err(());
        }
        let token = assertions[0];
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .map_err(|_| ())?;
        self.verify_token_at(token, now_unix)
    }

    pub fn verify_token_at(&self, token: &str, now_unix: i64) -> Result<(), ()> {
        if token.is_empty() || token.len() > MAX_ASSERTION_BYTES || !token.is_ascii() {
            return Err(());
        }
        let mut parts = token.split('.');
        let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(());
        };
        if !is_b64url_segment(header_b64)
            || !is_b64url_segment(payload_b64)
            || !is_b64url_segment(sig_b64)
        {
            return Err(());
        }

        let header_bytes = base64url_decode(header_b64)?;
        let payload_bytes = base64url_decode(payload_b64)?;
        let sig_bytes = base64url_decode(sig_b64)?;

        let header_str = std::str::from_utf8(&header_bytes).map_err(|_| ())?;
        let payload_str = std::str::from_utf8(&payload_bytes).map_err(|_| ())?;
        if has_duplicate_json_keys(header_str)? || has_duplicate_json_keys(payload_str)? {
            return Err(());
        }

        let header_val: Value = serde_json::from_str(header_str).map_err(|_| ())?;
        let header = header_val.as_object().ok_or(())?;
        for k in header.keys() {
            if !matches!(k.as_str(), "alg" | "kid" | "typ") {
                return Err(());
            }
        }
        if header.get("alg").and_then(Value::as_str) != Some("RS256") {
            return Err(());
        }
        if let Some(typ) = header.get("typ") {
            if typ.as_str() != Some("JWT") {
                return Err(());
            }
        }
        let kid = header.get("kid").and_then(Value::as_str).ok_or(())?;
        if !valid_kid(kid) {
            return Err(());
        }

        let payload_val: Value = serde_json::from_str(payload_str).map_err(|_| ())?;
        let claims = payload_val.as_object().ok_or(())?;

        let key = self.signing_key(kid)?;
        let signing_input = format!("{header_b64}.{payload_b64}");
        verify_rs256(&key, signing_input.as_bytes(), &sig_bytes)?;

        // Validate claims matching Python access_auth.py lines 266-302.
        if claims.get("iss").and_then(Value::as_str) != Some(self.config.issuer.as_str()) {
            return Err(());
        }
        let aud_ok = match claims.get("aud") {
            Some(Value::String(s)) => s == &self.config.audience,
            Some(Value::Array(arr)) => {
                arr.len() == 1 && arr[0].as_str() == Some(self.config.audience.as_str())
            }
            _ => false,
        };
        if !aud_ok {
            return Err(());
        }
        if claims.get("email").and_then(Value::as_str) != Some(self.config.approved_email.as_str())
        {
            return Err(());
        }
        if claims.get("type").and_then(Value::as_str) != Some("app") {
            return Err(());
        }
        if claims.contains_key("common_name") {
            return Err(());
        }
        let sub = claims.get("sub").and_then(Value::as_str).ok_or(())?;
        if sub.is_empty()
            || sub.len() > 256
            || !sub.chars().all(|c| {
                let code = c as u32;
                code > 32 && code < 127
            })
        {
            return Err(());
        }
        let exp = exact_int_claim(claims.get("exp"))?;
        let nbf = exact_int_claim(claims.get("nbf"))?;
        let iat = exact_int_claim(claims.get("iat"))?;
        if iat > exp || nbf > exp {
            return Err(());
        }
        if now_unix - CLOCK_LEEWAY_SECS > exp {
            return Err(());
        }
        if nbf > now_unix + CLOCK_LEEWAY_SECS {
            return Err(());
        }
        if iat > now_unix + CLOCK_LEEWAY_SECS {
            return Err(());
        }

        Ok(())
    }

    fn signing_key(&self, kid: &str) -> Result<RsaPublicKey, ()> {
        let mut cache = match self.cache.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        if let Some(exp) = cache.expires {
            if now < exp {
                if let Some(key) = cache.keys.get(kid) {
                    return Ok(key.clone());
                }
            }
        }
        if let Some(last) = cache.last_attempt {
            if now.saturating_duration_since(last) < REFRESH_INTERVAL {
                return Err(());
            }
        }
        cache.last_attempt = Some(now);
        let data = fetch_jwks(&self.config)?;
        let keys = parse_jwks(&data)?;
        let chosen = keys.get(kid).cloned().ok_or(())?;
        cache.keys = keys;
        cache.expires = Some(Instant::now() + CACHE_TTL);
        Ok(chosen)
    }
}

fn exact_int_claim(val: Option<&Value>) -> Result<i64, ()> {
    let Some(Value::Number(num)) = val else {
        return Err(());
    };
    let Some(i) = num.as_i64() else {
        return Err(());
    };
    // Reject float numbers like 1234.0 that serde_json might parse as f64.
    if num.is_f64() {
        return Err(());
    }
    if !(0..=MAX_TIMESTAMP).contains(&i) {
        return Err(());
    }
    Ok(i)
}

fn is_b64url_segment(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn valid_kid(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= 128
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn parse_jwks(data: &[u8]) -> Result<HashMap<String, RsaPublicKey>, ()> {
    if data.is_empty() || data.len() > MAX_JWKS_BYTES {
        return Err(());
    }
    let text = std::str::from_utf8(data).map_err(|_| ())?;
    if has_duplicate_json_keys(text)? {
        return Err(());
    }
    let val: Value = serde_json::from_str(text).map_err(|_| ())?;
    let obj = val.as_object().ok_or(())?;
    let items = obj.get("keys").and_then(Value::as_array).ok_or(())?;
    if items.is_empty() || items.len() > 8 {
        return Err(());
    }
    let mut keys = HashMap::new();
    for item in items {
        let map = item.as_object().ok_or(())?;
        for k in map.keys() {
            if !matches!(k.as_str(), "kid" | "kty" | "alg" | "use" | "n" | "e") {
                return Err(());
            }
        }
        let kid = map.get("kid").and_then(Value::as_str).ok_or(())?;
        if !valid_kid(kid) || keys.contains_key(kid) {
            return Err(());
        }
        if map.get("kty").and_then(Value::as_str) != Some("RSA") {
            return Err(());
        }
        if let Some(alg) = map.get("alg") {
            if alg.as_str() != Some("RS256") {
                return Err(());
            }
        }
        if let Some(u) = map.get("use") {
            if u.as_str() != Some("sig") {
                return Err(());
            }
        }
        let n_b64 = map.get("n").and_then(Value::as_str).ok_or(())?;
        let e_b64 = map.get("e").and_then(Value::as_str).ok_or(())?;
        if n_b64.is_empty()
            || n_b64.len() > 1400
            || !is_b64url_segment(n_b64)
            || e_b64.is_empty()
            || e_b64.len() > 8
            || !is_b64url_segment(e_b64)
        {
            return Err(());
        }
        let n_bytes = base64url_decode(n_b64)?;
        let e_bytes = base64url_decode(e_b64)?;
        let n = BigUint::from_be_bytes(&n_bytes);
        let e = BigUint::from_be_bytes(&e_bytes);
        let bits = n.bit_len();
        if !(2048..=8192).contains(&bits) {
            return Err(());
        }
        // Public exponent must be odd and >= 3.
        if e.is_zero() || e.is_even() || e == BigUint::from_u32(1) {
            return Err(());
        }
        keys.insert(
            kid.to_string(),
            RsaPublicKey {
                modulus_bytes: bits.div_ceil(8),
                n,
                e,
            },
        );
    }
    Ok(keys)
}

fn fetch_jwks(config: &AccessAuthConfig) -> Result<Vec<u8>, ()> {
    if let Some(ref url) = config.jwks_url_override {
        return fetch_loopback_http_jwks(url);
    }
    fetch_https_jwks(&config.team_domain)
}

/// Parse a strictly loopback HTTP URL (`http://127.0.0.1:<port>/...` or `http://localhost:<port>/...` or `http://[::1]:<port>/...`).
pub fn validate_loopback_jwks_override(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || path.contains('\r') || path.contains('\n') || path.contains(' ') {
        return None;
    }
    let host = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let h = &authority[1..end];
        let port_str = authority[end + 1..].strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        h
    } else {
        let (h, port_str) = authority.rsplit_once(':')?;
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        h
    };
    if !matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return None;
    }
    Some(url.to_string())
}

fn fetch_loopback_http_jwks(url: &str) -> Result<Vec<u8>, ()> {
    let rest = url.strip_prefix("http://").ok_or(())?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let mut addrs = authority.to_socket_addrs().map_err(|_| ())?;
    let addr = addrs.next().ok_or(())?;
    if !addr.ip().is_loopback() {
        return Err(());
    }
    let deadline = Instant::now() + FETCH_TIMEOUT;
    let mut stream = TcpStream::connect_timeout(&addr, FETCH_TIMEOUT).map_err(|_| ())?;
    let _ = stream.set_read_timeout(Some(FETCH_TIMEOUT));
    let _ = stream.set_write_timeout(Some(FETCH_TIMEOUT));

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|_| ())?;
    stream.flush().map_err(|_| ())?;

    let mut wire = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(());
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if wire.len() + n > MAX_JWKS_WIRE_BYTES {
                    return Err(());
                }
                wire.extend_from_slice(&buf[..n]);
            }
            Err(_) => return Err(()),
        }
    }

    let header_end = wire.windows(4).position(|w| w == b"\r\n\r\n").ok_or(())?;
    if header_end + 4 > MAX_JWKS_HEADER_BYTES {
        return Err(());
    }
    let head = std::str::from_utf8(&wire[..header_end]).map_err(|_| ())?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(())?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().ok_or(())?;
    let status: u16 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
    if !version.starts_with("HTTP/1.") || status != 200 {
        return Err(());
    }
    let mut count = 0usize;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        count += 1;
        if count > MAX_JWKS_HEADERS {
            return Err(());
        }
        let (k, v) = line.split_once(':').ok_or(())?;
        let val = v.trim();
        if k.eq_ignore_ascii_case("content-encoding") {
            if !val.eq_ignore_ascii_case("identity") {
                return Err(());
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            let len: usize = val.parse().map_err(|_| ())?;
            if len > MAX_JWKS_BYTES {
                return Err(());
            }
            content_length = Some(len);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            if !val.eq_ignore_ascii_case("chunked") {
                return Err(());
            }
            chunked = true;
        }
    }
    if content_length.is_some() && chunked {
        return Err(());
    }
    let raw_body = &wire[header_end + 4..];
    let body = if chunked {
        decode_chunked_bounded(raw_body, MAX_JWKS_BYTES)?
    } else {
        if let Some(expected) = content_length {
            if raw_body.len() != expected {
                return Err(());
            }
        }
        if raw_body.len() > MAX_JWKS_BYTES {
            return Err(());
        }
        raw_body.to_vec()
    };
    Ok(body)
}

fn decode_chunked_bounded(mut data: &[u8], limit: usize) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    loop {
        let pos = data.windows(2).position(|w| w == b"\r\n").ok_or(())?;
        let size_str = std::str::from_utf8(&data[..pos]).map_err(|_| ())?.trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| ())?;
        data = &data[pos + 2..];
        if size == 0 {
            if data != b"\r\n" {
                return Err(());
            }
            return Ok(out);
        }
        if out.len() + size > limit || data.len() < size + 2 || &data[size..size + 2] != b"\r\n" {
            return Err(());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

/// Fetch `https://<team_domain>/cdn-cgi/access/certs` over verified TLS 1.2+
/// without redirects, proxies, or compression, under a 5s deadline and 64 KiB cap.
fn fetch_https_jwks(team_domain: &str) -> Result<Vec<u8>, ()> {
    let url = format!("https://{team_domain}/cdn-cgi/access/certs");
    let mut child = Command::new("curl")
        .args([
            "-q",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "5",
            "--max-filesize",
            "65536",
            "--noproxy",
            "*",
            "-fsS",
            "-H",
            "Accept: application/json",
            "-H",
            "Accept-Encoding: identity",
            &url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ())?;

    let mut stdout = child.stdout.take().ok_or(())?;
    let mut body = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stdout.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if body.len() + n > MAX_JWKS_BYTES {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(());
                }
                body.extend_from_slice(&buf[..n]);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(());
            }
        }
    }
    let status = child.wait().map_err(|_| ())?;
    if !status.success() {
        return Err(());
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// Strict JSON duplicate-key scanner (matches Python object_pairs_hook=unique_object)
// ---------------------------------------------------------------------------

const MAX_JSON_DEPTH: usize = 64;

fn has_duplicate_json_keys(input: &str) -> Result<bool, ()> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let dup = scan_json_value(bytes, &mut pos, 0)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(());
    }
    Ok(dup)
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && matches!(b[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn scan_json_string(b: &[u8], pos: &mut usize) -> Result<String, ()> {
    if *pos >= b.len() || b[*pos] != b'"' {
        return Err(());
    }
    let start = *pos;
    *pos += 1;
    while *pos < b.len() {
        match b[*pos] {
            b'\\' => {
                *pos += 2;
                if *pos > b.len() {
                    return Err(());
                }
            }
            b'"' => {
                *pos += 1;
                let slice = std::str::from_utf8(&b[start..*pos]).map_err(|_| ())?;
                return serde_json::from_str::<String>(slice).map_err(|_| ());
            }
            _ => *pos += 1,
        }
    }
    Err(())
}

fn scan_json_value(b: &[u8], pos: &mut usize, depth: usize) -> Result<bool, ()> {
    if depth > MAX_JSON_DEPTH {
        return Err(());
    }
    skip_ws(b, pos);
    if *pos >= b.len() {
        return Err(());
    }
    match b[*pos] {
        b'{' => {
            *pos += 1;
            skip_ws(b, pos);
            let mut seen = HashSet::new();
            if *pos < b.len() && b[*pos] == b'}' {
                *pos += 1;
                return Ok(false);
            }
            loop {
                skip_ws(b, pos);
                let key = scan_json_string(b, pos)?;
                if !seen.insert(key) {
                    return Ok(true);
                }
                skip_ws(b, pos);
                if *pos >= b.len() || b[*pos] != b':' {
                    return Err(());
                }
                *pos += 1;
                if scan_json_value(b, pos, depth + 1)? {
                    return Ok(true);
                }
                skip_ws(b, pos);
                if *pos >= b.len() {
                    return Err(());
                }
                match b[*pos] {
                    b',' => *pos += 1,
                    b'}' => {
                        *pos += 1;
                        return Ok(false);
                    }
                    _ => return Err(()),
                }
            }
        }
        b'[' => {
            *pos += 1;
            skip_ws(b, pos);
            if *pos < b.len() && b[*pos] == b']' {
                *pos += 1;
                return Ok(false);
            }
            loop {
                if scan_json_value(b, pos, depth + 1)? {
                    return Ok(true);
                }
                skip_ws(b, pos);
                if *pos >= b.len() {
                    return Err(());
                }
                match b[*pos] {
                    b',' => *pos += 1,
                    b']' => {
                        *pos += 1;
                        return Ok(false);
                    }
                    _ => return Err(()),
                }
            }
        }
        b'"' => {
            let _ = scan_json_string(b, pos)?;
            Ok(false)
        }
        _ => {
            while *pos < b.len()
                && !matches!(b[*pos], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
            {
                *pos += 1;
            }
            Ok(false)
        }
    }
}

// ---------------------------------------------------------------------------
// Base64url decoding (RFC 4648 §5, unpadded)
// ---------------------------------------------------------------------------

fn b64url_val(b: u8) -> Result<u8, ()> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(()),
    }
}

fn base64url_decode(s: &str) -> Result<Vec<u8>, ()> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(());
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        let a = b64url_val(bytes[i])?;
        let b = b64url_val(bytes[i + 1])?;
        let c = b64url_val(bytes[i + 2])?;
        let d = b64url_val(bytes[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match bytes.len() - i {
        0 => {}
        2 => {
            let a = b64url_val(bytes[i])?;
            let b = b64url_val(bytes[i + 1])?;
            if (b & 0x0f) != 0 {
                return Err(());
            }
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = b64url_val(bytes[i])?;
            let b = b64url_val(bytes[i + 1])?;
            let c = b64url_val(bytes[i + 2])?;
            if (c & 0x03) != 0 {
                return Err(());
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return Err(()),
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pure-Rust RS256 (RSA PKCS#1 v1.5 SHA-256) verification
// ---------------------------------------------------------------------------

fn sha256_raw(data: &[u8]) -> Result<[u8; 32], ()> {
    let hex = sha256_hex(data);
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return Err(());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

fn verify_rs256(key: &RsaPublicKey, signing_input: &[u8], signature: &[u8]) -> Result<(), ()> {
    if signature.len() != key.modulus_bytes {
        return Err(());
    }
    let s = BigUint::from_be_bytes(signature);
    if s.cmp_val(&key.n) != Ordering::Less {
        return Err(());
    }
    let m = BigUint::modpow(&s, &key.e, &key.n);
    let em = m.to_be_bytes_padded(key.modulus_bytes)?;
    let digest = sha256_raw(signing_input)?;

    let t_len = SHA256_DIGEST_INFO.len() + digest.len();
    if key.modulus_bytes < t_len + 11 {
        return Err(());
    }
    let ps_len = key.modulus_bytes - t_len - 3;
    let mut expected = Vec::with_capacity(key.modulus_bytes);
    expected.push(0x00);
    expected.push(0x01);
    expected.resize(2 + ps_len, 0xff);
    expected.push(0x00);
    expected.extend_from_slice(&SHA256_DIGEST_INFO);
    expected.extend_from_slice(&digest);

    if em.len() != expected.len() {
        return Err(());
    }
    let mut diff = 0u8;
    for (a, b) in em.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff == 0 { Ok(()) } else { Err(()) }
}

/// Minimal unsigned big integer (little-endian `u32` limbs) for RS256 verification.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn from_u32(v: u32) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            Self { limbs: vec![v] }
        }
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(4));
        let mut i = bytes.len();
        while i > 0 {
            let start = i.saturating_sub(4);
            let mut v = 0u32;
            for &b in &bytes[start..i] {
                v = (v << 8) | u32::from(b);
            }
            limbs.push(v);
            i = start;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn to_be_bytes_padded(&self, len: usize) -> Result<Vec<u8>, ()> {
        let mut out = vec![0u8; len];
        let mut pos = len;
        for &limb in &self.limbs {
            for shift in [0u32, 8, 16, 24] {
                let byte = ((limb >> shift) & 0xff) as u8;
                if pos == 0 {
                    if byte != 0 {
                        return Err(());
                    }
                } else {
                    pos -= 1;
                    out[pos] = byte;
                }
            }
        }
        Ok(out)
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn is_even(&self) -> bool {
        self.limbs.first().map(|&l| (l & 1) == 0).unwrap_or(true)
    }

    fn bit_len(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    fn bit(&self, idx: usize) -> bool {
        let limb = idx / 32;
        let bit = idx % 32;
        if limb >= self.limbs.len() {
            false
        } else {
            ((self.limbs[limb] >> bit) & 1) != 0
        }
    }

    fn cmp_val(&self, other: &Self) -> Ordering {
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {
                for (&a, &b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                    match a.cmp(&b) {
                        Ordering::Equal => continue,
                        ord => return ord,
                    }
                }
                Ordering::Equal
            }
            ord => ord,
        }
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut res = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            let a64 = u64::from(a);
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = a64 * u64::from(b) + u64::from(res[i + j]) + carry;
                res[i + j] = prod as u32;
                carry = prod >> 32;
            }
            res[i + other.limbs.len()] = carry as u32;
        }
        let mut out = Self { limbs: res };
        out.trim();
        out
    }

    fn shl1_set_lsb(&mut self, bit: bool) {
        let mut carry = u32::from(bit);
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
    }

    fn sub_assign(&mut self, other: &Self) {
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = i64::from(self.limbs[i]);
            let b = i64::from(other.limbs.get(i).copied().unwrap_or(0));
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            self.limbs[i] = diff as u32;
        }
        self.trim();
    }

    fn rem(&self, modulus: &Self) -> Self {
        if self.cmp_val(modulus) == Ordering::Less {
            return self.clone();
        }
        let mut r = Self::zero();
        let bits = self.bit_len();
        for i in (0..bits).rev() {
            r.shl1_set_lsb(self.bit(i));
            if r.cmp_val(modulus) != Ordering::Less {
                r.sub_assign(modulus);
            }
        }
        r
    }

    fn modpow(base: &Self, exp: &Self, modulus: &Self) -> Self {
        if modulus.is_zero() || modulus == &Self::from_u32(1) {
            return Self::zero();
        }
        let mut result = Self::from_u32(1);
        let mut b = base.rem(modulus);
        let bits = exp.bit_len();
        for i in 0..bits {
            if exp.bit(i) {
                result = result.mul(&b).rem(modulus);
            }
            if i + 1 < bits {
                b = b.mul(&b).rem(modulus);
            }
        }
        result
    }
}
