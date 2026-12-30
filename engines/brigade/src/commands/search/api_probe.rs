//! Health probe for the operator's code-search-api service.
//!
//! Only `search status` and `search doctor` run it, and only when the
//! code-search-api executable is installed.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use brigade_fleet_client::error::FleetError;
use brigade_fleet_client::home::Secret;
use brigade_fleet_client::transport::{HubRequest, Transport};
use serde_json::Value as JsonValue;

use super::display_scalar;
use super::redact::{redact_text, redact_url_credentials};

const DEFAULT_URL: &str = "http://localhost:5204"; // <!-- content-guard: allow localhost-port -->
const TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RESPONSE_BYTES: usize = 1_048_576;

pub(super) struct ApiHealth {
    pub health: &'static str,
    pub status: &'static str,
    pub summary: String,
}

fn warn(summary: String) -> ApiHealth {
    ApiHealth {
        health: "warn",
        status: "WARN",
        summary,
    }
}

fn url_error(err: &std::io::Error) -> String {
    use std::io::ErrorKind::{TimedOut, WouldBlock};
    if matches!(err.kind(), TimedOut | WouldBlock) {
        return "timed out".to_string();
    }
    let text = err.to_string();
    let reason = text.split(" (os error").next().unwrap_or(&text);
    match err.raw_os_error() {
        Some(code) => format!("<urlopen error [Errno {code}] {reason}>"),
        None => format!("<urlopen error {reason}>"),
    }
}

fn header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn content_length(head: &str) -> Option<usize> {
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())?
    })
}

/// Resolve on a helper thread, because the system resolver has no deadline.
fn resolve(host_port: String, timeout: Duration) -> Result<Vec<SocketAddr>, String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let found = host_port
            .to_socket_addrs()
            .map(Iterator::collect)
            .map_err(|err| url_error(&err));
        let _ = sender.send(found);
    });
    receiver
        .recv_timeout(timeout)
        .unwrap_or_else(|_| Err("timed out".to_string()))
}

fn authority_end(rest: &str) -> usize {
    rest.find(['/', '?', '#']).unwrap_or(rest.len())
}

/// GET over cleartext HTTP. The key goes to a loopback address only.
fn get_http(rest: &str, key: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let (authority, tail) = rest.split_at(authority_end(rest));
    // As in Python, the health path follows whatever the configured URL ends with.
    let target = format!("{tail}/api/health");
    let target = target.split('#').next().unwrap_or_default();
    let root = if target.starts_with('/') { "" } else { "/" };
    let has_port = authority
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.contains(']'));
    let host_port = if has_port {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let deadline = Instant::now() + TIMEOUT;
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| "timed out".to_string())
    };
    let mut failure = "<urlopen error no address found>".to_string();
    let addresses = resolve(host_port, remaining()?)?;
    let mut connected = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, remaining()?) {
            Ok(stream) => {
                connected = Some((stream, address));
                break;
            }
            Err(err) => failure = url_error(&err),
        }
    }
    let (mut stream, address) = connected.ok_or(failure)?;
    // HTTP/1.0 rules out a chunked response.
    let mut request = format!(
        "GET {root}{target} HTTP/1.0\r\nHost: {authority}\r\nAccept: */*\r\nConnection: close\r\n"
    );
    if let Some(key) = key.filter(|_| address.ip().is_loopback()) {
        request.push_str(&format!("X-API-Key: {key}\r\n"));
    }
    request.push_str("\r\n");
    let io = |err: std::io::Error| url_error(&err);
    stream.set_write_timeout(Some(remaining()?)).map_err(io)?;
    stream.write_all(request.as_bytes()).map_err(io)?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(start) = header_end(&raw) {
            let head = String::from_utf8_lossy(&raw[..start]).into_owned();
            if content_length(&head).is_some_and(|length| raw.len() - start >= length) {
                break;
            }
        }
        if raw.len() > MAX_RESPONSE_BYTES {
            return Err("response too large".to_string());
        }
        stream.set_read_timeout(Some(remaining()?)).map_err(io)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => raw.extend_from_slice(&chunk[..read]),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(io(err)),
        }
    }
    let start = header_end(&raw).ok_or("incomplete HTTP response")?;
    let status = String::from_utf8_lossy(&raw[..start])
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or("invalid HTTP status line")?;
    Ok((status, raw.split_off(start)))
}

fn get_https(url: &str, key: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "HTTPS client unavailable".to_string())?;
    // The transport always sends `Authorization`; this service reads `X-API-Key`.
    let token = Secret::default();
    let mut request = HubRequest::new(Default::default(), url.to_string(), &token, TIMEOUT)
        .limit(MAX_RESPONSE_BYTES);
    if let Some(key) = key {
        request = request.header("x-api-key", key.to_string());
    }
    let result = runtime.block_on(async { Transport::new().send(request).await });
    // A name lookup still in progress must not outlive the deadline.
    runtime.shutdown_background();
    match result {
        Ok(response) => Ok((response.status, response.body)),
        Err(FleetError::Timeout { .. }) => Err("timed out".to_string()),
        Err(FleetError::Connect(_)) => Err("connection failed".to_string()),
        Err(_) => Err("request failed".to_string()),
    }
}

fn describe(body: &[u8]) -> ApiHealth {
    let Ok(data) = serde_json::from_slice::<JsonValue>(body) else {
        return warn("installed; service returned non-JSON health".to_string());
    };
    let Some(data) = data.as_object() else {
        return warn("installed; service returned unexpected health payload".to_string());
    };
    let count = |name: &str| {
        data.get(name)
            .map_or_else(|| "0".to_string(), display_scalar)
    };
    let version = data
        .get("version")
        .filter(|value| super::is_truthy(value))
        .map_or_else(|| "?".to_string(), display_scalar);
    let summary = redact_text(&format!(
        "version={version}, chunks={}, embedded={}, summarized={}",
        count("chunks"),
        count("embedded"),
        count("summarized")
    ));
    if data.get("status").and_then(JsonValue::as_str) == Some("ok") {
        ApiHealth {
            health: "ok",
            status: "OK",
            summary,
        }
    } else {
        warn(summary)
    }
}

pub(super) fn probe() -> ApiHealth {
    let base = std::env::var("CODE_SEARCH_API_URL")
        .ok()
        .filter(|url| !url.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_URL.to_string());
    let base = base.trim().trim_end_matches('/');
    let key = std::env::var("CODE_SEARCH_API_KEY")
        .ok()
        .map(|key| key.trim().to_string())
        .filter(|key| !key.is_empty() && !key.contains(char::is_control));
    let url = format!("{base}/api/health");
    let result = if base.contains(|c: char| c.is_whitespace() || c.is_control()) {
        Err("invalid URL".to_string())
    } else if let Some(rest) = base.strip_prefix("http://") {
        // Drop any user info: it is not a credential this service accepts.
        let authority = &rest[..authority_end(rest)];
        let start = authority.rfind('@').map_or(0, |at| at + 1);
        get_http(&rest[start..], key.as_deref())
    } else if base.starts_with("https://") {
        get_https(&url, key.as_deref())
    } else {
        Err("unsupported URL scheme".to_string())
    };
    let reason = match result {
        Ok((200..=299, body)) => return describe(&body),
        Ok((status, _)) => format!("HTTP Error {status}"),
        Err(reason) => reason,
    };
    warn(redact_text(&format!(
        "installed; service health unavailable at {} ({reason})",
        redact_url_credentials(&url)
    )))
}
