//! Redaction helpers for vault projection and read/propose outputs.
//!
//! `brigade-cli` injects the full `brigade-guard` PCRE2 redactor; direct
//! library callers of `brigade-memory` get a built-in fallback redactor that
//! scrubs authorization headers, bearer tokens, private key blocks, and common
//! API token prefixes.

use regex::Regex;
use std::sync::LazyLock;

/// Pluggable text redactor (e.g., `brigade.guard.redact_text` in Python or
/// `brigade-guard` PCRE2 in `brigade-cli`).
pub type Redactor<'a> = &'a dyn Fn(&str) -> String;

static AUTHORIZATION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(\bauthorization\s*:\s*)[^\r\n]*").expect("static regex"));
static BEARER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]+").expect("static regex"));
static GITHUB_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")
        .expect("static regex")
});
static OPENAI_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b").expect("static regex"));
static AWS_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bAKIA[0-9A-Z]{16}\b").expect("static regex"));
static SLACK_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b").expect("static regex"));
static PRIVATE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
        .expect("static regex")
});
static GENERIC_SECRET_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password)\s*[:=]\s*["']?)[^\s"']{8,}(["']?)"#)
        .expect("static regex")
});

/// Built-in fallback redactor used when no external `brigade-guard` redactor is passed.
pub fn default_redact(text: &str) -> String {
    let mut out = PRIVATE_KEY_RE
        .replace_all(text, "<REDACTED:PRIVATE_KEY>")
        .into_owned();
    out = GITHUB_TOKEN_RE
        .replace_all(&out, "<REDACTED:GITHUB_TOKEN>")
        .into_owned();
    out = OPENAI_KEY_RE
        .replace_all(&out, "<REDACTED:OPENAI_API_KEY>")
        .into_owned();
    out = AWS_KEY_RE
        .replace_all(&out, "<REDACTED:AWS_ACCESS_KEY>")
        .into_owned();
    out = SLACK_TOKEN_RE
        .replace_all(&out, "<REDACTED:SLACK_TOKEN>")
        .into_owned();
    out = GENERIC_SECRET_KV_RE
        .replace_all(&out, "${1}<REDACTED:SECRET>${2}")
        .into_owned();
    redact_auth_headers(&out)
}

/// Remove credentials from `Authorization:` headers and `Bearer` tokens
/// (`obsidian_vault._redact`).
pub fn redact_auth_headers(text: &str) -> String {
    let out = AUTHORIZATION_RE.replace_all(text, "${1}[redacted]");
    BEARER_RE.replace_all(&out, "${1} [redacted]").into_owned()
}

/// Apply an injected redactor followed by authorization/bearer header scrubbing.
pub fn redact_projection_text(text: &str, redactor: Redactor<'_>) -> String {
    redact_auth_headers(&redactor(text))
}
