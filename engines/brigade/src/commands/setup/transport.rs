//! HTTPS transport abstraction with strict redirect validation, bounded reads,
//! and secret-safe request handling (no secrets in argv or error output).

use std::fmt;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

pub const DOWNLOAD_USER_AGENT: &str = "brigade-update/1";
const MAX_REDIRECT_HOPS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectPolicy {
    RejectAll,
    ExactUrl {
        expected: String,
        allow_rename_redirect: bool,
    },
    GitHubReleaseAsset {
        original: String,
        allow_github_web: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    RepositoryRenamed {
        original: String,
        target: String,
    },
    HttpStatus {
        url: String,
        status: u16,
        detail: String,
    },
    RedirectRefused {
        url: String,
        status: u16,
        detail: String,
    },
    SizeExceeded {
        limit: u64,
    },
    InvalidJson(String),
    Io(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RepositoryRenamed { original, target } => {
                write!(
                    f,
                    "GitHub reports the repository was renamed: {original} -> {target}"
                )
            }
            Self::HttpStatus {
                url,
                status,
                detail,
            } => write!(f, "{url} HTTP {status}: {detail}"),
            Self::RedirectRefused {
                url,
                status,
                detail,
            } => write!(f, "{url} HTTP {status}: {detail}"),
            Self::SizeExceeded { limit } => write!(f, "download exceeded byte_size {limit}"),
            Self::InvalidJson(msg) | Self::Io(msg) => f.write_str(msg),
        }
    }
}

pub trait HttpTransport {
    fn get_bytes(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        bearer_token: Option<&str>,
        max_bytes: Option<u64>,
        timeout_secs: u64,
        policy: &RedirectPolicy,
    ) -> Result<Vec<u8>, TransportError>;

    fn get_json(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        bearer_token: Option<&str>,
        timeout_secs: u64,
        policy: &RedirectPolicy,
    ) -> Result<Value, TransportError> {
        let bytes = self.get_bytes(url, headers, bearer_token, None, timeout_secs, policy)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| TransportError::InvalidJson(format!("invalid UTF-8 JSON from {url}")))?;
        serde_json::from_str(text)
            .map_err(|_| TransportError::InvalidJson(format!("invalid JSON from {url}")))
    }
}

pub fn is_release_asset_redirect_with(
    final_url: &str,
    original: &str,
    allow_github_web: bool,
) -> bool {
    if final_url == original {
        return true;
    }
    if !final_url.is_ascii()
        || final_url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    // Allow exact release-asset redirects across the known repository rename
    // (escoffier-labs/brigade <-> escoffier-labs/brigadestack) with identical
    // tag and filename, without opening arbitrary github.com paths.
    if let (Some(orig_suffix), Some(final_suffix)) = (
        original
            .strip_prefix("https://github.com/escoffier-labs/brigade/releases/download/")
            .or_else(|| {
                original.strip_prefix(
                    "https://github.com/escoffier-labs/brigadestack/releases/download/",
                )
            }),
        final_url
            .strip_prefix("https://github.com/escoffier-labs/brigade/releases/download/")
            .or_else(|| {
                final_url.strip_prefix(
                    "https://github.com/escoffier-labs/brigadestack/releases/download/",
                )
            }),
    ) {
        if orig_suffix == final_suffix && !orig_suffix.contains(['?', '#', '\\']) {
            return true;
        }
    }
    let Some(rest) = final_url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host_raw = match authority.split_once(':') {
        Some((h, port)) => {
            if port != "443" {
                return false;
            }
            h
        }
        None => authority,
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host == "release-assets.githubusercontent.com"
        || host == "objects.githubusercontent.com"
        || host.ends_with(".githubusercontent.com")
        || (allow_github_web && host == "github.com")
}

pub fn is_release_asset_redirect(final_url: &str, original: &str) -> bool {
    is_release_asset_redirect_with(final_url, original, false)
}

pub fn is_verified_rename_redirect(original: &str, final_url: &str) -> bool {
    const REPOS: [&str; 2] = ["escoffier-labs/brigade", "escoffier-labs/brigadestack"];
    const REPO_ID: u64 = 1238165856;
    let Some(orig_rest) = original.strip_prefix("https://api.github.com") else {
        return false;
    };
    if orig_rest.contains('?') || orig_rest.contains('#') {
        return false;
    }
    let mut suffix = None;
    for repo in REPOS {
        let prefix = format!("/repos/{repo}/");
        if let Some(rest) = orig_rest.strip_prefix(&prefix) {
            if !rest.is_empty() {
                suffix = Some(rest);
                break;
            }
        }
    }
    let Some(suffix) = suffix else {
        return false;
    };
    let expected = format!("https://api.github.com/repositories/{REPO_ID}/{suffix}");
    final_url == expected
}

/// Default HTTPS transport backed by `curl` with strict TLS 1.2+, manual
/// redirect enforcement, and stdin config (`-K -`) so bearer tokens never
/// appear in command-line arguments or error messages.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultCurlTransport;

struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn parse_curl_headers(raw: &str) -> (u16, Vec<(String, String)>) {
    let mut status = 0u16;
    let mut headers = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.starts_with("HTTP/") {
            if let Some(code_str) = trimmed.split_whitespace().nth(1) {
                if let Ok(code) = code_str.parse::<u16>() {
                    status = code;
                    headers.clear();
                }
            }
        } else if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    (status, headers)
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let lower = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(k, _)| *k == lower)
        .map(|(_, v)| v.as_str())
}

fn quote_curl_config(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' => {}
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn create_private_temp_file(prefix: &str) -> Result<std::path::PathBuf, TransportError> {
    let tmp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let base_nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for attempt in 0u64..128 {
        let candidate = tmp_dir.join(format!("{prefix}-{pid}-{base_nonce}-{attempt}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(_) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(TransportError::Io(format!(
                    "failed to create private temp file: {e}"
                )));
            }
        }
    }
    Err(TransportError::Io(
        "failed to allocate private temp file".to_string(),
    ))
}

struct TempFileGuard(std::path::PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl DefaultCurlTransport {
    fn fetch_once(
        url: &str,
        headers: &[(&str, &str)],
        bearer_token: Option<&str>,
        max_bytes: Option<u64>,
        timeout_secs: u64,
    ) -> Result<RawHttpResponse, TransportError> {
        let hdr_guard = TempFileGuard(create_private_temp_file("brigade-http-hdr")?);
        let body_guard = TempFileGuard(create_private_temp_file("brigade-http-body")?);
        let hdr_path = &hdr_guard.0;
        let body_path = &body_guard.0;

        let mut cfg = String::new();
        cfg.push_str("proto = \"=https\"\n");
        cfg.push_str("tlsv1.2\n");
        cfg.push_str("silent\n");
        cfg.push_str("show-error\n");
        cfg.push_str(&format!("connect-timeout = {timeout_secs}\n"));
        cfg.push_str(&format!("max-time = {timeout_secs}\n"));
        cfg.push_str("max-redirs = 0\n");
        cfg.push_str(&format!(
            "dump-header = {}\n",
            quote_curl_config(&hdr_path.display().to_string())
        ));
        cfg.push_str(&format!(
            "output = {}\n",
            quote_curl_config(&body_path.display().to_string())
        ));
        if let Some(limit) = max_bytes {
            cfg.push_str(&format!("max-filesize = {limit}\n"));
        }
        let mut has_ua = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            cfg.push_str(&format!(
                "header = {}\n",
                quote_curl_config(&format!("{k}: {v}"))
            ));
        }
        if !has_ua {
            cfg.push_str(&format!(
                "header = {}\n",
                quote_curl_config(&format!("User-Agent: {DOWNLOAD_USER_AGENT}"))
            ));
        }
        if let Some(token) = bearer_token {
            cfg.push_str(&format!(
                "header = {}\n",
                quote_curl_config(&format!("Authorization: Bearer {token}"))
            ));
        }
        cfg.push_str(&format!("url = {}\n", quote_curl_config(url)));

        let mut child = Command::new("curl")
            .args(["-q", "-K", "-"])
            .env_remove("CURL_HOME")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| TransportError::Io(format!("{url}: failed to invoke curl: {e}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cfg.as_bytes());
        }
        let output = child
            .wait_with_output()
            .map_err(|e| TransportError::Io(format!("{url}: curl failed: {e}")))?;

        if !output.status.success() {
            if output.status.code() == Some(63) {
                if let Some(limit) = max_bytes {
                    return Err(TransportError::SizeExceeded { limit });
                }
            }
            let err_text = String::from_utf8_lossy(&output.stderr);
            let clean = err_text.trim();
            return Err(TransportError::Io(format!("{url}: {clean}")));
        }

        if let Some(limit) = max_bytes {
            let meta = fs::metadata(body_path).map_err(|e| {
                TransportError::Io(format!("{url}: failed to stat response body: {e}"))
            })?;
            if meta.len() > limit {
                return Err(TransportError::SizeExceeded { limit });
            }
        }

        let raw_hdrs = fs::read_to_string(hdr_path).unwrap_or_default();
        let body = fs::read(body_path).unwrap_or_default();

        if let Some(limit) = max_bytes {
            if body.len() as u64 > limit {
                return Err(TransportError::SizeExceeded { limit });
            }
        }

        let (status, parsed_headers) = parse_curl_headers(&raw_hdrs);
        Ok(RawHttpResponse {
            status,
            headers: parsed_headers,
            body,
        })
    }
}

impl HttpTransport for DefaultCurlTransport {
    fn get_bytes(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        bearer_token: Option<&str>,
        max_bytes: Option<u64>,
        timeout_secs: u64,
        policy: &RedirectPolicy,
    ) -> Result<Vec<u8>, TransportError> {
        let mut current_url = url.to_string();
        let mut current_token = bearer_token;
        for _hop in 0..=MAX_REDIRECT_HOPS {
            let resp = Self::fetch_once(
                &current_url,
                headers,
                current_token,
                max_bytes,
                timeout_secs,
            )?;
            if (300..400).contains(&resp.status) {
                let Some(location) = header_value(&resp.headers, "location") else {
                    return Err(TransportError::RedirectRefused {
                        url: url.to_string(),
                        status: resp.status,
                        detail: "redirect refused".to_string(),
                    });
                };
                match policy {
                    RedirectPolicy::RejectAll => {
                        return Err(TransportError::RedirectRefused {
                            url: url.to_string(),
                            status: resp.status,
                            detail: "redirect refused".to_string(),
                        });
                    }
                    RedirectPolicy::ExactUrl {
                        expected,
                        allow_rename_redirect,
                    } => {
                        if *allow_rename_redirect && is_verified_rename_redirect(expected, location)
                        {
                            return Err(TransportError::RepositoryRenamed {
                                original: expected.clone(),
                                target: location.to_string(),
                            });
                        }
                        return Err(TransportError::RedirectRefused {
                            url: url.to_string(),
                            status: resp.status,
                            detail: "request redirected outside its exact expected URL".to_string(),
                        });
                    }
                    RedirectPolicy::GitHubReleaseAsset {
                        original,
                        allow_github_web,
                    } => {
                        if !is_release_asset_redirect_with(location, original, *allow_github_web) {
                            return Err(TransportError::RedirectRefused {
                                url: url.to_string(),
                                status: resp.status,
                                detail: "download redirected outside the allowed HTTPS asset hosts"
                                    .to_string(),
                            });
                        }
                        // Never replay a GitHub bearer token onto a CDN host.
                        current_token = None;
                        current_url = location.to_string();
                        continue;
                    }
                }
            }
            if resp.status == 200 {
                return Ok(resp.body);
            }
            let is_github_api = url.starts_with("https://api.github.com/");
            let detail = if is_github_api
                && (resp.status == 429
                    || (resp.status == 403
                        && (header_value(&resp.headers, "x-ratelimit-remaining") == Some("0")
                            || header_value(&resp.headers, "retry-after").is_some())))
            {
                "GitHub API rate limit exceeded".to_string()
            } else {
                "request failed".to_string()
            };
            return Err(TransportError::HttpStatus {
                url: url.to_string(),
                status: resp.status,
                detail,
            });
        }
        Err(TransportError::RedirectRefused {
            url: url.to_string(),
            status: 310,
            detail: "too many redirects".to_string(),
        })
    }
}
