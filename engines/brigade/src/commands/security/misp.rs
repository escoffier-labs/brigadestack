//! Outbound MISP enrichment provider for `brigade security enrich --provider misp`.
//!
//! Mirrors `src/brigade/security_cmd/enrichment.py`:
//! - Requires `enrichment.misp_url` and the configured API key env var.
//! - Uses a bounded timeout and bounded response size; never leaks the API key.
//! - Pure-Rust HTTP/1.1 client for `http://` (including deterministic local test
//!   fixtures); uses `curl --config -` (stdin config, never argv) for `https://`.
//! - Persists per-indicator results in the configured local cache file.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::commands::security_models::{SecurityEnrichmentConfig, write_json_atomic};

const MAX_MISP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MIN_TIMEOUT_SECS: u64 = 1;
const MAX_TIMEOUT_SECS: u64 = 300;

pub(crate) fn misp_enrich(
    target: &Path,
    config: &SecurityEnrichmentConfig,
    indicators: &[Value],
) -> Result<Vec<Value>, String> {
    let base_url = config
        .misp_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "enrichment.misp_url is required when provider is misp".to_string())?;

    let api_key = std::env::var(&config.misp_api_key_env)
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "environment variable {} is required when provider is misp",
                config.misp_api_key_env
            )
        })?;

    let timeout_secs = (config.timeout_seconds.max(MIN_TIMEOUT_SECS as i64) as u64)
        .clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS);
    let cache_path = resolve_cache_path(target, &config.cache_path)?;
    let mut cache = read_enrichment_cache(&cache_path);

    let mut results = Vec::with_capacity(indicators.len());
    let mut changed = false;

    for indicator in indicators {
        let ind_type = indicator.get("type").and_then(Value::as_str).unwrap_or("");
        let ind_value = indicator.get("value").and_then(Value::as_str).unwrap_or("");
        let cache_key = format!("misp:{}:{}", ind_type, ind_value.to_ascii_lowercase());

        if let Some(Value::Object(cached_obj)) = cache.get(&cache_key) {
            let mut hit = cached_obj.clone();
            hit.insert("cache_hit".to_string(), Value::Bool(true));
            results.push(Value::Object(hit));
            continue;
        }

        let result = match misp_query_indicator(base_url, &api_key, timeout_secs, indicator) {
            Ok(res) => res,
            Err(err) => {
                let safe_err = redact_secret(&err, &api_key);
                json!({
                    "provider": "misp",
                    "type": ind_type,
                    "value": ind_value,
                    "status": "error",
                    "match_count": 0,
                    "cache_hit": false,
                    "summary": format!("MISP lookup failed: {safe_err}"),
                    "source_fingerprints": extract_source_fingerprints(indicator),
                })
            }
        };

        if result.get("status").and_then(Value::as_str) != Some("error") {
            cache.insert(cache_key, result.clone());
            changed = true;
        }
        results.push(result);
    }

    if changed {
        write_json_atomic(&cache_path, &Value::Object(cache))?;
    }

    Ok(results)
}

fn resolve_cache_path(target: &Path, cache_rel: &str) -> Result<PathBuf, String> {
    let raw = Path::new(cache_rel);
    if raw.is_absolute() {
        return Err("enrichment.cache_path must be relative to --target".to_string());
    }
    let joined = target.join(raw);
    for component in raw.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err("enrichment.cache_path must not escape --target".to_string());
        }
    }
    Ok(joined)
}

fn read_enrichment_cache(path: &Path) -> Map<String, Value> {
    if !path.is_file() {
        return Map::new();
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return Map::new();
    };
    match serde_json::from_str::<Value>(&raw) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn extract_source_fingerprints(indicator: &Value) -> Vec<Value> {
    indicator
        .get("sources")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.get("fingerprint").and_then(Value::as_str))
                .filter(|fp| !fp.is_empty())
                .map(|fp| Value::String(fp.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn redact_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        return text.to_string();
    }
    text.replace(secret, "[REDACTED]")
}

fn misp_attributes(payload: &Value) -> Vec<&Map<String, Value>> {
    let Some(obj) = payload.as_object() else {
        return Vec::new();
    };
    let response = obj.get("response").unwrap_or(payload);
    if let Some(resp_obj) = response.as_object() {
        if let Some(attrs) = resp_obj.get("Attribute").and_then(Value::as_array) {
            return attrs.iter().filter_map(Value::as_object).collect();
        }
    } else if let Some(resp_arr) = response.as_array() {
        return resp_arr.iter().filter_map(Value::as_object).collect();
    }
    Vec::new()
}

fn misp_query_indicator(
    base_url: &str,
    api_key: &str,
    timeout_secs: u64,
    indicator: &Value,
) -> Result<Value, String> {
    let ind_type = indicator.get("type").and_then(Value::as_str).unwrap_or("");
    let ind_value = indicator.get("value").and_then(Value::as_str).unwrap_or("");

    let endpoint = format!("{}/attributes/restSearch", base_url.trim_end_matches('/'));
    let body = serde_json::to_vec(&json!({
        "returnFormat": "json",
        "value": ind_value,
    }))
    .map_err(|e| format!("failed to encode request body: {e}"))?;

    let raw = http_post_json(&endpoint, api_key, &body, Duration::from_secs(timeout_secs))?;
    let payload: Value = if raw.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&raw).map_err(|e| format!("invalid JSON response: {e}"))?
    };

    let attributes = misp_attributes(&payload);
    let mut tag_set = BTreeSet::new();
    for attr in &attributes {
        if let Some(tags) = attr.get("Tag").and_then(Value::as_array) {
            for tag in tags {
                if let Some(name) = tag.get("name").and_then(Value::as_str) {
                    if !name.is_empty() {
                        tag_set.insert(name.to_string());
                    }
                }
            }
        }
    }
    let tags: Vec<Value> = tag_set.into_iter().take(10).map(Value::String).collect();
    let match_count = attributes.len();
    let status = if match_count > 0 { "hit" } else { "miss" };

    Ok(json!({
        "provider": "misp",
        "type": ind_type,
        "value": ind_value,
        "status": status,
        "match_count": match_count,
        "tags": tags,
        "cache_hit": false,
        "summary": format!("MISP returned {match_count} attribute match(es)."),
        "source_fingerprints": extract_source_fingerprints(indicator),
    }))
}

fn http_post_json(
    endpoint: &str,
    api_key: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<String, String> {
    if api_key.contains('\r') || api_key.contains('\n') {
        return Err("MISP API key contains invalid header characters".to_string());
    }
    if let Some(rest) = endpoint.strip_prefix("http://") {
        http_post_plain(rest, api_key, body, timeout)
    } else if endpoint.starts_with("https://") {
        https_post_via_curl(endpoint, api_key, body, timeout)
    } else {
        Err("enrichment.misp_url must start with http:// or https://".to_string())
    }
}

fn parse_http_authority_and_path(rest: &str) -> Result<(String, u16, String, String), String> {
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid HTTP URL authority".to_string());
    }
    let (host, port) =
        if let Some(bracket_end) = authority.strip_prefix('[').and_then(|s| s.find(']')) {
            let host_part = &authority[1..1 + bracket_end];
            let after = &authority[2 + bracket_end..];
            let port = if let Some(p) = after.strip_prefix(':') {
                p.parse::<u16>()
                    .map_err(|_| "invalid HTTP port".to_string())?
            } else if after.is_empty() {
                80
            } else {
                return Err("invalid IPv6 URL authority".to_string());
            };
            (host_part.to_string(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            let port = p
                .parse::<u16>()
                .map_err(|_| "invalid HTTP port".to_string())?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), 80)
        };
    if host.is_empty() {
        return Err("empty HTTP host".to_string());
    }
    Ok((host, port, authority.to_string(), path.to_string()))
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn http_post_plain(
    rest: &str,
    api_key: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<String, String> {
    let (host, port, host_header, path) = parse_http_authority_and_path(rest)?;
    if !is_loopback_host(&host) {
        return Err(
            "plaintext http:// MISP endpoint is only allowed for loopback hosts; use https://"
                .to_string(),
        );
    }
    let addrs: Vec<_> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("unable to resolve host: {e}"))?
        .collect();
    let Some(addr) = addrs.first() else {
        return Err("no socket address resolved for MISP host".to_string());
    };

    let mut stream =
        TcpStream::connect_timeout(addr, timeout).map_err(|e| format!("connection error: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: {api_key}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("request write failed: {e}"))?;

    let mut raw = Vec::new();
    let mut limited = stream.take((MAX_MISP_RESPONSE_BYTES + 65536) as u64);
    limited
        .read_to_end(&mut raw)
        .map_err(|e| format!("response read failed: {e}"))?;
    if raw.len() > MAX_MISP_RESPONSE_BYTES + 65535 {
        return Err("response exceeded maximum allowed size".to_string());
    }

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response (missing header terminator)".to_string())?;
    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "malformed HTTP status line".to_string())?;

    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let body_bytes = &raw[header_end + 4..];
    let decoded = if chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    if decoded.len() > MAX_MISP_RESPONSE_BYTES {
        return Err("response body exceeded maximum allowed size".to_string());
    }
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTP Error {status_code}"));
    }
    Ok(String::from_utf8_lossy(&decoded).into_owned())
}

fn decode_chunked_body(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(rel_end) = input[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err("malformed chunked HTTP body".to_string());
        };
        let size_line = std::str::from_utf8(&input[pos..pos + rel_end])
            .map_err(|_| "invalid chunk size encoding".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(size_hex, 16).map_err(|_| "invalid chunk size".to_string())?;
        pos += rel_end + 2;
        if size == 0 {
            break;
        }
        if pos + size > input.len() || out.len() + size > MAX_MISP_RESPONSE_BYTES {
            return Err("truncated or oversized chunked HTTP body".to_string());
        }
        out.extend_from_slice(&input[pos..pos + size]);
        pos += size;
        if input.get(pos..pos + 2) != Some(b"\r\n") {
            return Err("missing CRLF after HTTP chunk".to_string());
        }
        pos += 2;
    }
    Ok(out)
}

fn escape_curl_config_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn https_post_via_curl(
    endpoint: &str,
    api_key: &str,
    body: &[u8],
    timeout: Duration,
) -> Result<String, String> {
    let body_text =
        std::str::from_utf8(body).map_err(|_| "invalid UTF-8 request body".to_string())?;
    let mut child = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--max-time",
            &timeout.as_secs().to_string(),
            "--max-filesize",
            &MAX_MISP_RESPONSE_BYTES.to_string(),
            "--request",
            "POST",
            "--write-out",
            "\n%{http_code}",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("unable to invoke curl for HTTPS MISP lookup: {e}"))?;

    let config_payload = format!(
        "url = \"{}\"\nheader = \"Authorization: {}\"\nheader = \"Accept: application/json\"\nheader = \"Content-Type: application/json\"\ndata-raw = \"{}\"\n",
        escape_curl_config_value(endpoint),
        escape_curl_config_value(api_key),
        escape_curl_config_value(body_text),
    );
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(config_payload.as_bytes())
            .map_err(|e| format!("failed to write curl config: {e}"))?;
    }

    let max_stdout_cap = (MAX_MISP_RESPONSE_BYTES + 17) as u64;
    let stderr_handle = child.stderr.take().map(|err_pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err_pipe.take(16 * 1024).read_to_end(&mut buf);
            buf
        })
    });

    let mut stdout_buf = Vec::new();
    if let Some(out_pipe) = child.stdout.take() {
        out_pipe
            .take(max_stdout_cap)
            .read_to_end(&mut stdout_buf)
            .map_err(|e| format!("failed to read curl response: {e}"))?;
    }
    if stdout_buf.len() > MAX_MISP_RESPONSE_BYTES + 16 {
        let _ = child.kill();
        let _ = child.wait();
        if let Some(h) = stderr_handle {
            let _ = h.join();
        }
        return Err("response body exceeded maximum allowed size".to_string());
    }

    let status = child
        .wait()
        .map_err(|e| format!("curl execution failed: {e}"))?;
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("curl exited with status {status}")
        } else {
            stderr
        });
    }
    let text = String::from_utf8_lossy(&stdout_buf);
    let (resp_body, code_str) = text
        .rsplit_once('\n')
        .ok_or_else(|| "malformed HTTPS response".to_string())?;
    let status_code = code_str
        .trim()
        .parse::<u16>()
        .map_err(|_| "malformed HTTPS status code".to_string())?;
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTP Error {status_code}"));
    }
    Ok(resp_body.to_string())
}
