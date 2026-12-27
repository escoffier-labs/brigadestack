//! Security scan engine, document detectors, fingerprinting, SARIF/Markdown reports,
//! template audit, and suppression health for `brigade security`.
//!
//! Mirrors `src/brigade/security_cmd/scan_engine.py`, `scan_detectors.py`,
//! `template_audit_ops.py`, and `suppression.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use brigade_memory::untrusted::{
    fold_whitespace, scan_handoff_injection_heuristics, signal_from_hits,
};
use brigade_verify_engine::sha256_hex;
use serde_json::{Map, Value, json};

use crate::commands::security_models::{
    EffectivePolicy, FileClassification, GITHUB_ACTION_FLOATING_REFS, HARNESS_COMMAND_KEYS,
    HARNESS_PATH_KEYS, HARNESS_ROOTS, HARNESS_URL_KEYS, HARNESS_WIRING_LOCKFILE_NAMES,
    MCP_BROAD_PATHS, MCP_HIGH_RISK_COMMANDS, MCP_SERVER_COUNT_WARN, SECURITY_CHECKS,
    SESSION_CHAT_PARTS, SKIP_DIRS, SKIP_PREFIXES, SUPPRESSION_HEALTH_CACHE_VERSION,
    TEMPLATE_AUDIT_ROOTS, TEXT_SUFFIXES, WRITER_INBOXES, effective_policy, escape_finding_markdown,
    expand_suppression_fingerprints, load_config, load_config_or_default,
    merge_fingerprint_migration_map, read_fingerprint_migration_map, resolve_target,
    sanitize_finding_for_output, sanitize_finding_text, severity_rank,
    starts_with_ignore_ascii_case, suppression_health_cache_path, utc_now_iso_z,
    workspace_state_path_is_safe, write_json_atomic, write_text_atomic,
};

#[derive(Debug, Clone)]
pub struct Finding {
    pub category: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub path: String,
    pub line: Option<usize>,
    pub recommendation: String,
    pub surface: String,
    pub confidence: String,
    pub fingerprint: String,
    pub legacy_fingerprints: Vec<String>,
    pub extra: Map<String, Value>,
}

impl Finding {
    fn to_json(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("category".to_string(), json!(self.category));
        obj.insert("severity".to_string(), json!(self.severity));
        obj.insert("title".to_string(), json!(self.title));
        obj.insert("detail".to_string(), json!(self.detail));
        obj.insert("path".to_string(), json!(self.path));
        obj.insert(
            "line".to_string(),
            match self.line {
                Some(n) => json!(n),
                None => Value::Null,
            },
        );
        obj.insert("recommendation".to_string(), json!(self.recommendation));
        obj.insert("surface".to_string(), json!(self.surface));
        obj.insert("confidence".to_string(), json!(self.confidence));
        obj.insert("fingerprint".to_string(), json!(self.fingerprint));
        if !self.legacy_fingerprints.is_empty() {
            obj.insert(
                "legacy_fingerprints".to_string(),
                json!(self.legacy_fingerprints),
            );
        }
        for (k, v) in &self.extra {
            obj.insert(k.clone(), v.clone());
        }
        Value::Object(obj)
    }
}

pub fn git_head_commit(target: &Path) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(target)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let commit = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if commit.is_empty() {
        None
    } else {
        Some(commit)
    }
}

pub fn rel_posix(target: &Path, path: &Path) -> String {
    path.strip_prefix(target)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pat = pattern.trim_start_matches("./");
    let txt = text.trim_start_matches("./");
    if let Some(prefix) = pat.strip_suffix("/**") {
        if txt == prefix || txt.starts_with(&format!("{prefix}/")) {
            return true;
        }
    }
    glob_match_inner(pat.as_bytes(), txt.as_bytes())
}

fn glob_match_inner(pat: &[u8], txt: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    while ti < txt.len() {
        if pi < pat.len() && pat[pi] == b'*' {
            while pi < pat.len() && pat[pi] == b'*' {
                pi += 1;
            }
            star_pi = Some(pi);
            star_ti = ti;
        } else if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

pub fn path_matches_any(rel_path: &str, patterns: &[String]) -> bool {
    let normalized = rel_path.replace('\\', "/");
    for pattern in patterns {
        let clean = pattern.trim().replace('\\', "/");
        let clean = clean.trim_matches('/');
        if clean.is_empty() {
            continue;
        }
        if let Some(prefix) = clean.strip_suffix("/**") {
            let prefix = prefix.trim_end_matches('/');
            if normalized == prefix || normalized.starts_with(&format!("{prefix}/")) {
                return true;
            }
            continue;
        }
        if normalized == clean || normalized.starts_with(&format!("{clean}/")) {
            return true;
        }
        if glob_match(clean, &normalized) {
            return true;
        }
    }
    false
}

fn is_template_or_doc(parts: &[&str]) -> bool {
    let Some(first) = parts.first().copied() else {
        return false;
    };
    if matches!(first, "docs" | "templates") {
        return true;
    }
    if parts.len() >= 3 && parts[0] == "src" && parts[1] == "brigade" && parts[2] == "templates" {
        return true;
    }
    if first == "tests" {
        return true;
    }
    false
}

fn surface_for(rel_path: &str) -> &'static str {
    let parts: Vec<&str> = rel_path.split('/').collect();
    let lower = rel_path.to_ascii_lowercase();
    if is_template_or_doc(&parts) {
        return "template-or-doc";
    }
    if parts
        .first()
        .is_some_and(|p| HARNESS_ROOTS.contains(p) || *p == ".github")
    {
        return "harness-config";
    }
    if lower.ends_with(".env") || lower.contains(".env.") || parts.last() == Some(&"mcp.json") {
        return "runtime-config";
    }
    if parts.last().is_some_and(|name| {
        matches!(
            *name,
            "package.json" | "pyproject.toml" | "requirements.txt" | "Cargo.toml"
        )
    }) {
        return "supply-chain";
    }
    "workspace-file"
}

fn confidence_for(surface: &str, rel_path: &str) -> &'static str {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.first() == Some(&"tests") {
        return "low";
    }
    match surface {
        "template-or-doc" => "medium",
        _ => "high",
    }
}

pub fn classify_file(rel_path: &str) -> FileClassification {
    let surface = surface_for(rel_path);
    FileClassification {
        surface,
        confidence: confidence_for(surface, rel_path),
    }
}

fn should_skip_dir(rel_parts: &[String]) -> bool {
    if let Some(last) = rel_parts.last() {
        if SKIP_DIRS.contains(&last.as_str()) {
            return true;
        }
    }
    if rel_parts.len() >= 2 {
        let pair = (rel_parts[0].as_str(), rel_parts[1].as_str());
        if SKIP_PREFIXES.contains(&pair) {
            return true;
        }
    }
    false
}

fn has_text_suffix(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.starts_with(".env") {
        return true;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();
    TEXT_SUFFIXES.contains(&ext.as_str())
}

fn walk_dir_files(
    root: &Path,
    target: &Path,
    out: &mut Vec<PathBuf>,
    include_templates: bool,
    include_paths: &[String],
    exclude_paths: &[String],
) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();
    for path in children {
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = rel_posix(target, &path);
        let parts: Vec<String> = rel.split('/').map(String::from).collect();
        if meta.is_dir() {
            if should_skip_dir(&parts) {
                continue;
            }
            if !include_templates {
                let part_refs: Vec<&str> = parts.iter().map(String::as_str).collect();
                if is_template_or_doc(&part_refs) {
                    continue;
                }
            }
            walk_dir_files(
                &path,
                target,
                out,
                include_templates,
                include_paths,
                exclude_paths,
            );
        } else if meta.is_file() {
            if meta.len() > 2 * 1024 * 1024 {
                continue;
            }
            if !has_text_suffix(&path) {
                continue;
            }
            let part_refs: Vec<&str> = parts.iter().map(String::as_str).collect();
            if !include_templates && is_template_or_doc(&part_refs) {
                continue;
            }
            if !include_paths.is_empty() && !path_matches_any(&rel, include_paths) {
                continue;
            }
            if !exclude_paths.is_empty() && path_matches_any(&rel, exclude_paths) {
                let explicitly_excluded = exclude_paths.iter().any(|pat| {
                    let trimmed = pat.trim();
                    trimmed != ".brigade/**" && path_matches_any(&rel, &[trimmed.to_string()])
                });
                if rel != ".brigade/mcp.json" || explicitly_excluded {
                    continue;
                }
            }
            out.push(path);
        }
    }
}

fn iter_scan_files(
    target: &Path,
    include_templates: bool,
    include_paths: &[String],
    exclude_paths: &[String],
) -> Vec<PathBuf> {
    let mut files = Vec::new();
    walk_dir_files(
        target,
        target,
        &mut files,
        include_templates,
        include_paths,
        exclude_paths,
    );
    files.sort();
    files
}

fn make_finding(
    category: &str,
    severity: &str,
    title: &str,
    detail: &str,
    rel_path: &str,
    line: Option<usize>,
    recommendation: &str,
) -> Finding {
    let cls = classify_file(rel_path);
    Finding {
        category: category.to_string(),
        severity: severity.to_string(),
        title: title.to_string(),
        detail: detail.to_string(),
        path: rel_path.to_string(),
        line,
        recommendation: recommendation.to_string(),
        surface: cls.surface.to_string(),
        confidence: cls.confidence.to_string(),
        fingerprint: String::new(),
        legacy_fingerprints: Vec::new(),
        extra: Map::new(),
    }
}

fn rule_id_for(category: &str, title: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = true;
    for ch in title.to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "finding" } else { slug };
    format!("{category}.{slug}")
}

fn short_excerpt(value: &str, limit: usize) -> String {
    let collapsed = fold_whitespace(value);
    if collapsed.chars().count() <= limit {
        collapsed
    } else {
        let mut out: String = collapsed.chars().take(limit.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

fn fingerprint_for(
    rule_id: &str,
    rel_path: &str,
    matched_content: &str,
    occurrence: usize,
    duplicate_count: usize,
) -> String {
    let stable = if duplicate_count > 1 {
        format!("{rule_id}\n{rel_path}\n{matched_content}\n{duplicate_count}\n{occurrence}")
    } else {
        format!("{rule_id}\n{rel_path}\n{matched_content}\n{occurrence}")
    };
    sha256_hex(stable.as_bytes())[..16].to_string()
}

fn legacy_fingerprint_for(
    category: &str,
    title: &str,
    rel_path: &str,
    line: usize,
    evidence: &str,
) -> String {
    let stable = format!(
        "{category}\n{title}\n{rel_path}\n{line}\n{}",
        short_excerpt(evidence, 96)
    );
    sha256_hex(stable.as_bytes())[..16].to_string()
}

fn strip_line_prefix(detail: &str) -> &str {
    let trimmed = detail.trim_start();
    if let Some(rest) = trimmed.strip_prefix("Line ") {
        if let Some(colon_idx) = rest.find(':') {
            let digits = &rest[..colon_idx];
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                return rest[colon_idx + 1..].trim_start();
            }
        }
    }
    trimmed
}

fn assign_fingerprints(findings: &mut [Finding]) {
    let mut groups: BTreeMap<(String, String, String), Vec<usize>> = BTreeMap::new();
    for (idx, f) in findings.iter().enumerate() {
        let rule_id = rule_id_for(&f.category, &f.title);
        let matched_content = fold_whitespace(strip_line_prefix(&f.detail));
        groups
            .entry((rule_id, f.path.clone(), matched_content))
            .or_default()
            .push(idx);
    }
    for ((rule_id, rel_path, matched_content), mut indices) in groups {
        indices.sort_by_key(|&i| findings[i].line.unwrap_or(0));
        let duplicate_count = indices.len();
        for (occurrence, idx) in indices.into_iter().enumerate() {
            let fp = fingerprint_for(
                &rule_id,
                &rel_path,
                &matched_content,
                occurrence,
                duplicate_count,
            );
            let f = &mut findings[idx];
            let legacy = legacy_fingerprint_for(
                &f.category,
                &f.title,
                &f.path,
                f.line.unwrap_or(0),
                &f.detail,
            );
            f.fingerprint = fp.clone();
            if legacy != fp {
                f.legacy_fingerprints = vec![legacy.clone()];
            }
            f.extra
                .insert("id".to_string(), json!(format!("security-{fp}")));
            f.extra.insert("rule_id".to_string(), json!(rule_id));
            f.extra.insert("occurrence".to_string(), json!(occurrence));
            f.extra
                .insert("duplicate_count".to_string(), json!(duplicate_count));
            f.extra
                .insert("legacy_fingerprint".to_string(), json!(legacy));
        }
    }
}

fn is_loopback_http_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let local_name = ["local", "host"].concat();
    let local_v4 = ["127", "0", "0", "1"].join(".");
    lower.contains(&local_name) || lower.contains(&local_v4) || lower.contains("[::1]")
}

// ---------------------------------------------------------------------------
// Line-level detectors (secrets, permissions, automation, supply-chain, mcp, prompt-injection)
// ---------------------------------------------------------------------------

fn is_placeholder_value(val: &str) -> bool {
    let lower = val
        .trim()
        .trim_matches(&['"', '\'', '`'][..])
        .to_ascii_lowercase();
    if lower.is_empty() || lower.len() < 8 {
        return true;
    }
    if lower.starts_with("${") || lower.starts_with('$') || lower.starts_with("<") {
        return true;
    }
    let markers = [
        "example",
        "placeholder",
        "changeme",
        "change_me",
        "your_",
        "your-",
        "replace_me",
        "replace-me",
        "dummy",
        "sample",
        "fake",
        "redacted",
        "xxx",
        "00000000",
        "test_token",
        "test-token",
    ];
    markers.iter().any(|m| lower.contains(m))
}

fn iter_assignments(line: &str) -> Vec<(&str, &str)> {
    // Extract all KEY=VALUE and YAML/JSON/TOML KEY: VALUE pairs outside quotes (skipping `://`).
    let bytes = line.as_bytes();
    let mut pairs = Vec::new();
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            if b == b'\'' {
                let mut w_start = i;
                while w_start > 0 && bytes[w_start - 1].is_ascii_alphanumeric() {
                    w_start -= 1;
                }
                let word = &line[w_start..i];
                let is_py_str_prefix = matches!(
                    word.to_ascii_lowercase().as_str(),
                    "r" | "b" | "f" | "u" | "rb" | "br" | "rf" | "fr"
                );
                let next_is_alpha = bytes.get(i + 1).is_some_and(u8::is_ascii_alphabetic);
                if !word.is_empty() && !is_py_str_prefix && next_is_alpha {
                    i += 1;
                    continue;
                }
            }
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'#' {
            // Do not stop scanning commented-out secrets (matches Python);
            // inline `#` comments on RHS are still stripped by `extract_assignment_value`.
            seg_start = i + 1;
            i += 1;
            continue;
        }
        if b == b',' || b == b';' || b == b'{' {
            seg_start = i + 1;
            i += 1;
            continue;
        }
        if b == b'=' {
            // Skip `==`, `!=`, `<=`, `>=`
            let prev = i.checked_sub(1).and_then(|p| bytes.get(p)).copied();
            let next = bytes.get(i + 1).copied();
            if matches!(prev, Some(b'=' | b'!' | b'<' | b'>')) || next == Some(b'=') {
                i += 1;
                continue;
            }
            pairs.push((&line[seg_start..i], &line[i + 1..]));
            seg_start = i + 1;
            i += 1;
            continue;
        }
        if b == b':' {
            // Skip URL schemes like http:// or https://
            if bytes.get(i + 1) == Some(&b'/') && bytes.get(i + 2) == Some(&b'/') {
                i += 3;
                continue;
            }
            let rhs_start = if bytes.get(i + 1) == Some(&b'=') {
                i + 2
            } else {
                i + 1
            };
            pairs.push((&line[seg_start..i], &line[rhs_start..]));
            seg_start = rhs_start;
            i = rhs_start;
            continue;
        }
        i += 1;
    }
    pairs
}

fn extract_assignment_key(lhs: &str) -> &str {
    let trimmed = lhs.trim().trim_end_matches(&['"', '\''][..]);
    let token = trimmed
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '.' | '{' | '[' | '(' | ',' | ';'))
        .next()
        .unwrap_or("");
    token.trim_matches(&['"', '\'', '{', '}', '[', ']'][..])
}

fn extract_assignment_value(rhs: &str) -> (&str, bool) {
    let s = rhs.trim_start();
    let bytes = s.as_bytes();
    if let Some(&q @ (b'"' | b'\'')) = bytes.first() {
        let mut escaped = false;
        for (idx, &b) in bytes.iter().enumerate().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            if b == q {
                return (&s[1..idx], true);
            }
        }
        return (&s[1..], false);
    }
    let end = s
        .find(|c: char| c.is_whitespace() || matches!(c, '#' | ',' | ';' | '}' | ']'))
        .unwrap_or(s.len());
    (&s[..end], false)
}

fn looks_like_runtime_secret_expr(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    lower.starts_with("os.environ")
        || lower.starts_with("os.getenv")
        || lower.starts_with("std::env")
        || lower.starts_with("process.env")
        || lower.starts_with("secrets.")
        || lower.contains("_from_env")
}

fn detect_secret_on_line(line: &str) -> Option<&'static str> {
    if line.contains("BEGIN RSA PRIVATE KEY")
        || line.contains("BEGIN EC PRIVATE KEY")
        || line.contains("BEGIN OPENSSH PRIVATE KEY")
        || line.contains("BEGIN PRIVATE KEY")
        || line.contains("BEGIN PGP PRIVATE KEY BLOCK")
    {
        return Some("Private key material committed in workspace");
    }
    let token_prefixes = [
        ("github_pat_", 20),
        ("ghp_", 20),
        ("gho_", 20),
        ("ghu_", 20),
        ("ghs_", 20),
        ("xoxb-", 16),
        ("xoxp-", 16),
        ("xoxa-", 16),
        ("sk-live-", 16),
        ("sk-proj-", 16),
        ("AKIA", 16),
    ];
    for (pfx, min_tail) in token_prefixes {
        if let Some(idx) = line.find(pfx) {
            let tail = &line[idx + pfx.len()..];
            let token_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count();
            if token_len >= min_tail && !is_placeholder_value(&tail[..token_len]) {
                return Some("Hardcoded API token or credential detected");
            }
        }
    }
    // Check all KEY=VALUE and KEY: VALUE assignments on the line for secret/password names
    for (lhs, rhs) in iter_assignments(line) {
        let key = extract_assignment_key(lhs);
        let (val, is_quoted) = extract_assignment_value(rhs);
        if !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            let key_lower = key.to_ascii_lowercase();
            // Skip *_file / *_path / *_filepath variable names (#1025).
            if key_lower.ends_with("_file")
                || key_lower.ends_with("_path")
                || key_lower.ends_with("_filepath")
            {
                continue;
            }
            let is_password_key = key_lower.contains("password")
                || key_lower.contains("passwd")
                || key_lower.contains("passphrase")
                || key_lower == "pwd"
                || key_lower.ends_with("_pwd")
                || key_lower.ends_with("-pwd");
            let is_env_name_key = key_lower.ends_with("_env")
                || key_lower.ends_with("_env_var")
                || key_lower.ends_with("_var")
                || key_lower.ends_with("_name");
            if is_env_name_key && !is_password_key {
                continue;
            }
            let is_secret_key = is_password_key
                || key_lower == "secret"
                || key_lower == "token"
                || key_lower == "api_key"
                || key_lower == "api-key"
                || key_lower == "apikey"
                || key_lower.contains("api_key")
                || key_lower.contains("api-key")
                || key_lower.contains("secret")
                || key_lower.contains("token")
                || key_lower.contains("private_key");
            let min_len = if is_password_key { 8 } else { 12 };
            // For unquoted non-password values, trim trailing `)` from call sites such as
            // `connect(api_key=...)` and match Python SECRET_VALUE_RE token characters
            // ([A-Za-z0-9_./+=:-]) so runtime calls (`current_listener_token(...)`,
            // `config.get("token", "")`) are skipped while call-site literals stay flagged.
            let check_val = if !is_password_key && !is_quoted {
                val.trim_end_matches(')')
            } else {
                val
            };
            let valid_unquoted_token = is_password_key
                || is_quoted
                || check_val.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'.' | b'/' | b'+' | b'=' | b':' | b'-')
                });
            if is_secret_key
                && check_val.len() >= min_len
                && !check_val.contains(' ')
                && valid_unquoted_token
                && (is_quoted || !looks_like_runtime_secret_expr(check_val))
                && !is_placeholder_value(check_val)
            {
                return Some(if is_password_key {
                    "Plaintext password"
                } else {
                    "Plaintext secret assignment detected"
                });
            }
        }
    }
    None
}

fn is_env_dump_line(lower: &str) -> bool {
    let has_env_cmd = lower.starts_with("env ")
        || lower.starts_with("printenv")
        || lower.contains(" env ")
        || lower.contains(";env ")
        || lower.contains("|env ")
        || lower.contains(" printenv");
    has_env_cmd && (lower.contains('>') || lower.contains('|'))
}

fn scan_lines(rel_path: &str, content: &str, enabled: &BTreeSet<String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        if enabled.contains("secrets") {
            if let Some(title) = detect_secret_on_line(line) {
                findings.push(make_finding(
                    "secrets",
                    "critical",
                    title,
                    &format!("Secret-like credential pattern found in {rel_path}:{line_no}"),
                    rel_path,
                    Some(line_no),
                    "Rotate the credential immediately, remove it from tracked files, and load it from an environment variable or secret manager.",
                ));
            }
            if is_env_dump_line(&lower) {
                findings.push(make_finding(
                    "secrets",
                    "high",
                    "Environment dump or exfiltration pattern",
                    &format!("Environment dump/redirection pattern found in {rel_path}:{line_no}"),
                    rel_path,
                    Some(line_no),
                    "Avoid dumping environment variables near file redirection or network commands.",
                ));
            }
        }

        if enabled.contains("permissions") {
            if lower.contains("danger-full-access") {
                findings.push(make_finding(
                    "permissions",
                    "high",
                    "Unrestricted sandbox policy (danger-full-access)",
                    &format!("Found danger-full-access in {rel_path}:{line_no}"),
                    rel_path,
                    Some(line_no),
                    "Use workspace-write or read-only sandbox modes instead of danger-full-access.",
                ));
            } else if lower.contains("sandbox_permissions") && lower.contains("require_escalated") {
                findings.push(make_finding(
                    "permissions",
                    "medium",
                    "Escalated sandbox permission requested",
                    &format!("Found require_escalated sandbox permission in {rel_path}:{line_no}"),
                    rel_path,
                    Some(line_no),
                    "Scope escalated commands tightly and require operator review.",
                ));
            }
        }

        if enabled.contains("automation") {
            if (lower.contains("curl ") || lower.contains("wget "))
                && (lower.contains("| sh")
                    || lower.contains("| bash")
                    || lower.contains("|sh")
                    || lower.contains("|bash"))
            {
                findings.push(make_finding(
                    "automation",
                    "high",
                    "Remote script piped directly to shell",
                    &format!("Remote download piped to shell in {rel_path}:{line_no}"),
                    rel_path,
                    Some(line_no),
                    "Download, verify checksum or signature, and inspect scripts before executing.",
                ));
            }
            if lower.contains("rm -rf /")
                || lower.contains("rm -rf ~")
                || lower.contains("rm -rf $home")
                || lower.contains("git reset --hard")
                || lower.contains("git clean -fdx")
                || lower.contains("chmod 777")
            {
                findings.push(make_finding(
                    "automation",
                    "medium",
                    "Destructive command pattern",
                    &format!("Destructive command pattern in {rel_path}:{line_no}"),
                    rel_path,
                    Some(line_no),
                    "Gate destructive commands behind explicit operator approval and document recovery steps.",
                ));
            }
        }

        if enabled.contains("supply-chain")
            && (lower.contains("npx -y ") || lower.contains("npx --yes "))
            && !lower.contains('@')
        {
            findings.push(make_finding(
                "supply-chain",
                "medium",
                "Unpinned npx -y package execution",
                &format!("Unpinned npx execution in {rel_path}:{line_no}"),
                rel_path,
                Some(line_no),
                "Pin npx packages to an exact version or install them via a lockfile.",
            ));
        }

        if enabled.contains("mcp")
            && (lower.contains("autoapprove") || lower.contains("auto_approve"))
            && (lower.contains("true") || lower.contains("\"*\""))
        {
            findings.push(make_finding(
                "mcp",
                "high",
                "MCP auto-approve enabled",
                &format!("Auto-approve configuration found in {rel_path}:{line_no}"),
                rel_path,
                Some(line_no),
                "Disable blanket auto-approval for MCP tools and approve sensitive actions explicitly.",
            ));
        }
    }

    if enabled.contains("prompt-injection") {
        let hits = scan_handoff_injection_heuristics(content);
        let signal = signal_from_hits(&hits);
        if signal.flagged {
            let first_warn = hits.iter().find(|h| h.severity == "warning");
            let line = first_warn.map(|h| h.line);
            let pattern = first_warn.map_or("prompt-injection", |h| h.rule);
            findings.push(make_finding(
                "prompt-injection",
                "high",
                "Prompt-injection instruction pattern detected",
                &format!("Matched untrusted instruction pattern ({pattern}) in {rel_path}"),
                rel_path,
                line,
                "Review and quarantine untrusted instruction text before feeding it into agent prompts.",
            ));
        }
    }

    findings
}

// ---------------------------------------------------------------------------
// Document detectors (MCP JSON, package.json, GitHub Actions, Python deps, harness wiring)
// ---------------------------------------------------------------------------

fn scan_mcp_document(rel_path: &str, content: &str) -> Vec<Finding> {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let servers = root
        .get("mcpServers")
        .or_else(|| root.get("servers"))
        .and_then(Value::as_object);
    let Some(servers) = servers else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    if servers.len() >= MCP_SERVER_COUNT_WARN {
        findings.push(make_finding(
            "mcp",
            "low",
            "High number of configured MCP servers",
            &format!(
                "{rel_path} configures {} MCP servers (threshold {MCP_SERVER_COUNT_WARN})",
                servers.len()
            ),
            rel_path,
            None,
            "Trim unused MCP servers to reduce tool surface area.",
        ));
    }
    for (name, cfg) in servers {
        let Some(obj) = cfg.as_object() else {
            continue;
        };
        if let Some(url) = obj.get("url").and_then(Value::as_str) {
            if starts_with_ignore_ascii_case(url, "http://") && !is_loopback_http_url(url) {
                findings.push(make_finding(
                    "mcp",
                    "high",
                    "Plaintext HTTP MCP server endpoint",
                    &format!("MCP server '{name}' uses non-TLS HTTP endpoint"),
                    rel_path,
                    None,
                    "Use HTTPS for remote MCP server endpoints.",
                ));
            }
        }
        if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
            let base = Path::new(cmd)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(cmd);
            if MCP_HIGH_RISK_COMMANDS.contains(&base) {
                findings.push(make_finding(
                    "mcp",
                    "medium",
                    "High-risk shell/container command configured as MCP server",
                    &format!("MCP server '{name}' invokes '{base}' directly"),
                    rel_path,
                    None,
                    "Wrap MCP server execution in a narrow, pinned launcher rather than invoking a shell directly.",
                ));
            }
        }
        if let Some(args) = obj.get("args").and_then(Value::as_array) {
            for arg in args.iter().filter_map(Value::as_str) {
                if MCP_BROAD_PATHS.contains(&arg) {
                    findings.push(make_finding(
                        "mcp",
                        "high",
                        "MCP server granted broad filesystem path",
                        &format!("MCP server '{name}' argument exposes broad path '{arg}'"),
                        rel_path,
                        None,
                        "Restrict MCP filesystem arguments to the workspace directory.",
                    ));
                }
            }
        }
    }
    findings
}

fn scan_package_json(rel_path: &str, content: &str) -> Vec<Finding> {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    if let Some(scripts) = root.get("scripts").and_then(Value::as_object) {
        for hook in ["preinstall", "install", "postinstall", "prepare"] {
            if let Some(cmd) = scripts.get(hook).and_then(Value::as_str) {
                let lower = cmd.to_ascii_lowercase();
                if lower.contains("curl ") || lower.contains("wget ") || lower.contains("bash -c") {
                    findings.push(make_finding(
                        "supply-chain",
                        "high",
                        "Suspicious npm lifecycle install script",
                        &format!("package.json script '{hook}' executes remote/shell command"),
                        rel_path,
                        None,
                        "Remove remote fetches from npm lifecycle hooks and use pinned local tooling.",
                    ));
                }
            }
        }
    }
    for section in ["dependencies", "devDependencies"] {
        if let Some(deps) = root.get(section).and_then(Value::as_object) {
            for (pkg, ver) in deps {
                let Some(ver_str) = ver.as_str() else {
                    continue;
                };
                if ver_str == "*" || ver_str == "latest" {
                    findings.push(make_finding(
                        "supply-chain",
                        "medium",
                        "Unpinned npm dependency version",
                        &format!("Dependency '{pkg}' uses floating version '{ver_str}'"),
                        rel_path,
                        None,
                        "Pin dependencies to a specific version range and commit a lockfile.",
                    ));
                }
            }
        }
    }
    findings
}

fn scan_github_actions(rel_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        let line_no = idx + 1;
        if let Some(rest) = trimmed
            .strip_prefix("uses:")
            .or_else(|| trimmed.strip_prefix("- uses:"))
        {
            let rest_trimmed = rest.trim();
            let spec = if let Some(inner) = rest_trimmed.strip_prefix('"') {
                inner.split('"').next().unwrap_or(inner).trim()
            } else if let Some(inner) = rest_trimmed.strip_prefix('\'') {
                inner.split('\'').next().unwrap_or(inner).trim()
            } else {
                rest_trimmed
                    .split('#')
                    .next()
                    .unwrap_or(rest_trimmed)
                    .trim()
            };
            if !spec.is_empty() && !spec.starts_with("./") && !spec.starts_with("docker://") {
                match spec.split_once('@') {
                    None => {
                        findings.push(make_finding(
                            "supply-chain",
                            "high",
                            "GitHub Action without version pin",
                            &format!(
                                "Workflow uses unpinned action '{spec}' in {rel_path}:{line_no}"
                            ),
                            rel_path,
                            Some(line_no),
                            "Pin third-party GitHub Actions to a full 40-character commit SHA.",
                        ));
                    }
                    Some((action_name, ref_part)) => {
                        let ref_clean = ref_part
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .trim_matches(&['"', '\''][..]);
                        let ref_lower = ref_clean.to_ascii_lowercase();
                        let is_full_sha = ref_clean.len() == 40
                            && ref_clean.bytes().all(|b| b.is_ascii_hexdigit());
                        if GITHUB_ACTION_FLOATING_REFS.contains(&ref_lower.as_str()) || !is_full_sha
                        {
                            findings.push(make_finding(
                                "supply-chain",
                                "high",
                                "GitHub Action pinned to floating branch/tag",
                                &format!(
                                    "Workflow uses mutable ref '{action_name}@{ref_clean}' in {rel_path}:{line_no}"
                                ),
                                rel_path,
                                Some(line_no),
                                "Pin third-party GitHub Actions to a full 40-character commit SHA.",
                            ));
                        }
                    }
                }
            }
        }
        if trimmed.contains("write-all") {
            findings.push(make_finding(
                "permissions",
                "high",
                "Overly broad GitHub Actions permissions (write-all)",
                &format!("Workflow grants write-all permissions in {rel_path}:{line_no}"),
                rel_path,
                Some(line_no),
                "Grant least-privilege per-scope permissions instead of write-all.",
            ));
        }
    }
    findings
}

fn scan_python_project(rel_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("git+http://") {
            findings.push(make_finding(
                "supply-chain",
                "high",
                "Insecure plaintext git+http Python dependency",
                &format!("Plaintext git+http dependency in {rel_path}:{}", idx + 1),
                rel_path,
                Some(idx + 1),
                "Use HTTPS or a pinned registry package with hashes.",
            ));
        }
    }
    findings
}

fn scan_handoff_inboxes(
    target: &Path,
    enabled: &BTreeSet<String>,
    include_paths: &[String],
    exclude_paths: &[String],
) -> Vec<Finding> {
    if !enabled.contains("handoff-injection") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for inbox_rel in WRITER_INBOXES {
        let inbox = target.join(inbox_rel);
        if !inbox.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&inbox) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        files.sort();
        for path in files {
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            if path.file_name().and_then(|n| n.to_str()) == Some("TEMPLATE.md") {
                continue;
            }
            let rel = rel_posix(target, &path);
            if !include_paths.is_empty() && !path_matches_any(&rel, include_paths) {
                continue;
            }
            if !exclude_paths.is_empty() && path_matches_any(&rel, exclude_paths) {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            let hits = scan_handoff_injection_heuristics(&content);
            let signal = signal_from_hits(&hits);
            if signal.flagged {
                let line = hits
                    .iter()
                    .find(|h| h.severity == "warning")
                    .map(|h| h.line);
                findings.push(make_finding(
                    "handoff-injection",
                    "high",
                    "Suspicious prompt-injection pattern in memory handoff inbox",
                    &format!("Untrusted handoff file {rel} triggered injection detector"),
                    &rel,
                    line,
                    "Quarantine the handoff file before ingesting it into durable memory.",
                ));
            }
        }
    }
    findings
}

fn scan_harness_wiring_document(rel_path: &str, content: &str) -> Vec<Finding> {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    fn visit(rel_path: &str, val: &Value, out: &mut Vec<Finding>) {
        match val {
            Value::Object(map) => {
                for (k, v) in map {
                    if HARNESS_PATH_KEYS.contains(&k.as_str()) {
                        if let Some(s) = v.as_str() {
                            if s.starts_with("/home/") || s.starts_with("/Users/") {
                                out.push(make_finding(
                                    "permissions",
                                    "medium",
                                    "Host-specific absolute path in harness wiring",
                                    &format!("Key '{k}' in {rel_path} embeds a host-private path"),
                                    rel_path,
                                    None,
                                    "Use workspace-relative paths or environment variables instead of host-private paths.",
                                ));
                            }
                        }
                    } else if HARNESS_URL_KEYS.contains(&k.as_str()) {
                        if let Some(s) = v.as_str() {
                            if starts_with_ignore_ascii_case(s, "http://")
                                && !is_loopback_http_url(s)
                            {
                                out.push(make_finding(
                                    "mcp",
                                    "medium",
                                    "Plaintext HTTP URL in harness wiring",
                                    &format!("Key '{k}' in {rel_path} uses plaintext HTTP"),
                                    rel_path,
                                    None,
                                    "Switch harness endpoint URLs to HTTPS.",
                                ));
                            }
                        }
                    } else if HARNESS_COMMAND_KEYS.contains(&k.as_str()) {
                        if let Some(s) = v.as_str() {
                            let lower = fold_whitespace(s).to_ascii_lowercase();
                            if lower.contains("curl ") && lower.contains("| sh") {
                                out.push(make_finding(
                                    "automation",
                                    "high",
                                    "Remote shell pipe in harness command wiring",
                                    &format!("Key '{k}' in {rel_path} pipes remote content to sh"),
                                    rel_path,
                                    None,
                                    "Replace remote shell pipes with pinned local scripts.",
                                ));
                            }
                        }
                    }
                    visit(rel_path, v, out);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    visit(rel_path, item, out);
                }
            }
            _ => {}
        }
    }
    visit(rel_path, &val, &mut findings);
    findings
}

// ---------------------------------------------------------------------------
// Template audit & harness wiring payloads
// ---------------------------------------------------------------------------

fn is_template_allowlisted(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("example.com")
        || lower.contains("example.org")
        || lower.contains("example.net")
        || (line.contains('<') && line.contains('>'))
        || (line.contains("{{") && line.contains("}}"))
        || line.contains("$ENV")
        || line.contains("${")
}

fn has_private_template_url(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    for scheme in ["http://", "https://"] {
        let mut rest = lower.as_str();
        while let Some(idx) = rest.find(scheme) {
            let after = &rest[idx + scheme.len()..];
            let host = after
                .split(&['/', ':', ' ', '\t', '"', '\'', ')', ']'][..])
                .next()
                .unwrap_or("");
            if host.ends_with(".lan")
                || host.ends_with(".local")
                || host.ends_with(".internal")
                || host.ends_with(".private")
            {
                return true;
            }
            rest = after;
        }
    }
    false
}

pub fn template_privacy_payload(target: &Path) -> Value {
    let target = resolve_target(target);
    let mut scanned_file_count = 0usize;
    let mut findings: Vec<Value> = Vec::new();
    let mut roots: Vec<String> = Vec::new();
    let private_prefixes = ["/home/", "/Users/", "/Volumes/", "/mnt/"];

    for root_rel in TEMPLATE_AUDIT_ROOTS {
        let root = target.join(root_rel);
        if !root.is_dir() {
            continue;
        }
        roots.push((*root_rel).to_string());
        let mut files = Vec::new();
        walk_dir_files(&root, &target, &mut files, true, &[], &[]);
        for path in files {
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            scanned_file_count += 1;
            let rel = rel_posix(&target, &path);
            for (idx, line) in content.lines().enumerate() {
                if is_template_allowlisted(line) {
                    continue;
                }
                let mut flagged = false;
                for pfx in private_prefixes {
                    if line.contains(pfx) {
                        findings.push(json!({
                            "path": rel,
                            "line": idx + 1,
                            "kind": "private-path",
                            "detail": sanitize_finding_text(&format!("Host-private path prefix ({pfx}) in template/doc")),
                        }));
                        flagged = true;
                        break;
                    }
                }
                if !flagged && has_private_template_url(line) {
                    findings.push(json!({
                        "path": rel,
                        "line": idx + 1,
                        "kind": "private-url",
                        "detail": sanitize_finding_text("Private/local network URL in template/doc"),
                    }));
                }
                if let Some(title) = detect_secret_on_line(line) {
                    findings.push(json!({
                        "path": rel,
                        "line": idx + 1,
                        "kind": "secret",
                        "detail": sanitize_finding_text(title),
                    }));
                }
            }
        }
    }

    let ok = findings.is_empty();
    let status = if ok { "ok" } else { "findings" };
    let top_finding = findings.first().cloned().unwrap_or(Value::Null);
    json!({
        "target": target.display().to_string(),
        "roots": roots,
        "scanned_file_count": scanned_file_count,
        "finding_count": findings.len(),
        "findings": findings,
        "status": status,
        "top_finding": top_finding,
        "ok": ok,
    })
}

pub fn harness_wiring_payload(target: &Path) -> Value {
    let target = resolve_target(target);
    let mut roots_present = Vec::new();
    for root in HARNESS_ROOTS {
        if target.join(root).is_dir() {
            roots_present.push(*root);
        }
    }
    let mut lockfiles_present = Vec::new();
    for lockfile in HARNESS_WIRING_LOCKFILE_NAMES {
        if target.join(lockfile).is_file() {
            lockfiles_present.push(*lockfile);
        }
    }
    let mut session_dirs_present = Vec::new();
    for part in SESSION_CHAT_PARTS {
        if target.join(part).is_dir() {
            session_dirs_present.push(*part);
        }
    }
    json!({
        "harness_roots": roots_present,
        "lockfiles": lockfiles_present,
        "session_dirs": session_dirs_present,
    })
}

// ---------------------------------------------------------------------------
// Scan execution + report rendering + evidence bundle
// ---------------------------------------------------------------------------

pub struct ScanOptions<'a> {
    pub policy: Option<&'a str>,
    pub fail_on: Option<&'a str>,
    pub include_templates: Option<bool>,
    pub output_dir: Option<&'a Path>,
    pub import_findings: bool,
    pub readonly: bool,
}

fn filter_findings(
    all_findings: Vec<Finding>,
    effective: &EffectivePolicy,
    migration_map: &BTreeMap<String, String>,
) -> (Vec<Finding>, Vec<Finding>, Vec<(String, String)>) {
    let raw_suppressions: BTreeSet<String> = effective.suppressions.iter().cloned().collect();
    let expanded = expand_suppression_fingerprints(&raw_suppressions, migration_map);
    let enabled: BTreeSet<String> = effective.enabled_checks.iter().cloned().collect();
    let min_rank = severity_rank(&effective.severity_threshold);

    let mut active = Vec::new();
    let mut suppressed = Vec::new();
    let mut new_migrations = Vec::new();

    for f in all_findings {
        if !enabled.is_empty() && !enabled.contains(&f.category) {
            continue;
        }
        if severity_rank(&f.severity) < min_rank {
            continue;
        }
        let mut is_suppressed = expanded.contains(&f.fingerprint);
        if !is_suppressed {
            for legacy in &f.legacy_fingerprints {
                if expanded.contains(legacy) {
                    is_suppressed = true;
                    new_migrations.push((legacy.clone(), f.fingerprint.clone()));
                    break;
                }
            }
        }
        if is_suppressed {
            suppressed.push(f);
        } else {
            active.push(f);
        }
    }
    (active, suppressed, new_migrations)
}

pub fn run_scan(target: &Path, opts: &ScanOptions<'_>) -> Result<Value, String> {
    let target = resolve_target(target);
    let effective = effective_policy(&target, opts.policy, opts.fail_on, opts.include_templates)?;
    let enabled: BTreeSet<String> = effective.enabled_checks.iter().cloned().collect();
    let files = iter_scan_files(
        &target,
        effective.include_templates,
        &effective.include_paths,
        &effective.exclude_paths,
    );

    let mut all_findings = Vec::new();
    for path in &files {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        let rel = rel_posix(&target, path);
        all_findings.extend(scan_lines(&rel, &content, &enabled));

        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if enabled.contains("mcp")
            && (name == "mcp.json" || name == ".mcp.json" || rel.ends_with("/mcp.json"))
        {
            all_findings.extend(scan_mcp_document(&rel, &content));
        }
        if enabled.contains("supply-chain") && name == "package.json" {
            all_findings.extend(scan_package_json(&rel, &content));
        }
        if rel.starts_with(".github/workflows/")
            && (rel.ends_with(".yml") || rel.ends_with(".yaml"))
        {
            all_findings.extend(scan_github_actions(&rel, &content));
        }
        if enabled.contains("supply-chain")
            && (name == "requirements.txt" || name == "pyproject.toml")
        {
            all_findings.extend(scan_python_project(&rel, &content));
        }
        if rel.ends_with(".harness.json") {
            all_findings.extend(scan_harness_wiring_document(&rel, &content));
        }
    }

    all_findings.extend(scan_handoff_inboxes(
        &target,
        &enabled,
        &effective.include_paths,
        &effective.exclude_paths,
    ));
    assign_fingerprints(&mut all_findings);

    let migration_map = read_fingerprint_migration_map(&target);
    let (active, suppressed, new_migrations) =
        filter_findings(all_findings, &effective, &migration_map);
    if !opts.readonly && !new_migrations.is_empty() {
        let _ = merge_fingerprint_migration_map(&target, &new_migrations);
    }

    let mut severity_counts = BTreeMap::new();
    for sev in ["critical", "high", "medium", "low", "info"] {
        severity_counts.insert(sev.to_string(), 0usize);
    }
    let mut category_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut surface_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut confidence_counts: BTreeMap<String, usize> = BTreeMap::new();
    for f in &active {
        *severity_counts.entry(f.severity.clone()).or_insert(0) += 1;
        *category_counts.entry(f.category.clone()).or_insert(0) += 1;
        *surface_counts.entry(f.surface.clone()).or_insert(0) += 1;
        *confidence_counts.entry(f.confidence.clone()).or_insert(0) += 1;
    }

    let mut check_results = Map::new();
    for check in SECURITY_CHECKS {
        if enabled.contains(*check) {
            let count = category_counts.get(*check).copied().unwrap_or(0);
            check_results.insert(
                (*check).to_string(),
                json!({"enabled": true, "findings": count}),
            );
        } else {
            check_results.insert(
                (*check).to_string(),
                json!({"enabled": false, "findings": 0}),
            );
        }
    }

    let threshold_exceeded = if effective.fail_on == "none" {
        false
    } else {
        let fail_rank = severity_rank(&effective.fail_on);
        active
            .iter()
            .any(|f| severity_rank(&f.severity) >= fail_rank)
    };

    let active_json: Vec<Value> = active
        .iter()
        .map(|f| sanitize_finding_for_output(&f.to_json()))
        .collect();
    let suppressed_json: Vec<Value> = suppressed
        .iter()
        .map(|f| sanitize_finding_for_output(&f.to_json()))
        .collect();

    let generated_at = utc_now_iso_z();
    let commit = git_head_commit(&target);
    let template_privacy = template_privacy_payload(&target);
    let harness_wiring = harness_wiring_payload(&target);

    let mut report = json!({
        "schema_version": 2,
        "target": target.display().to_string(),
        "generated_at": generated_at,
        "candidate_commit": commit,
        "policy": effective.policy,
        "scan_profile": effective.scan_profile,
        "fail_on": effective.fail_on,
        "include_templates": effective.include_templates,
        "enabled_checks": effective.enabled_checks,
        "severity_threshold": effective.severity_threshold,
        "output_path": effective.output_path,
        "config_path": effective.config_path.display().to_string(),
        "config_loaded": effective.config_loaded,
        "files_scanned": files.len(),
        "finding_count": active_json.len(),
        "suppressed_count": suppressed_json.len(),
        "severity_counts": severity_counts,
        "category_counts": category_counts,
        "surface_counts": surface_counts,
        "confidence_counts": confidence_counts,
        "check_results": check_results,
        "findings": active_json,
        "suppressed_findings": suppressed_json,
        "threshold_exceeded": threshold_exceeded,
        "passed": !threshold_exceeded,
        "template_privacy": template_privacy,
        "harness_wiring": harness_wiring,
    });

    let requested_output_dir = match opts.output_dir {
        Some(dir) => Some(dir.to_path_buf()),
        None if !opts.readonly && (opts.import_findings || effective.config_loaded) => {
            Some(target.join(&effective.output_path))
        }
        None => None,
    };

    if let Some(ref out_dir) = requested_output_dir {
        let artifacts = write_evidence_bundle(&target, out_dir, &report)?;
        if let Some(obj) = report.as_object_mut() {
            obj.insert("artifacts".to_string(), artifacts);
        }
    }

    if !opts.readonly && opts.import_findings {
        let imported = import_findings_to_work(&target, &report)?;
        if let Some(obj) = report.as_object_mut() {
            obj.insert("import_summary".to_string(), imported);
        }
        if let Some(ref out_dir) = requested_output_dir {
            let artifacts = write_evidence_bundle(&target, out_dir, &report)?;
            if let Some(obj) = report.as_object_mut() {
                obj.insert("artifacts".to_string(), artifacts);
            }
        }
    }

    if !opts.readonly {
        let _ = write_suppression_health_cache_from_report(&target, &report);
    }

    Ok(report)
}

fn import_findings_to_work(target: &Path, report: &Value) -> Result<Value, String> {
    let imports_dir = target.join(".brigade").join("work").join("imports");
    let inbox_path = imports_dir.join("inbox.jsonl");
    if !workspace_state_path_is_safe(target, &inbox_path) {
        return Err(format!("unsafe imports path: {}", inbox_path.display()));
    }
    fs::create_dir_all(&imports_dir)
        .map_err(|e| format!("failed to create {}: {e}", imports_dir.display()))?;

    // Hold canonical inbox locks across read-modify-write matching src/brigade/inbox_lock.py:
    // outside a scanner run take run lock (`inbox.jsonl.lock`) then writer lock
    // (`inbox.jsonl.writer.lock`); inside a run take only the writer lock.
    // Retry lock contention up to 30 seconds to match Python inbox_lock.py's deadline.
    #[cfg(unix)]
    let _inbox_locks = {
        let anchored = crate::hooks::unix_io::AnchoredDir::open_chain(
            target,
            &[".brigade", "work", "imports"],
        )?
        .ok_or_else(|| format!("missing imports directory: {}", imports_dir.display()))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let acquire = |name: &str| -> Result<fs::File, String> {
            loop {
                match anchored.lock_exclusive(name) {
                    Ok(file) => return Ok(file),
                    Err(err) if err.contains("busy") && std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                    Err(err) => return Err(err),
                }
            }
        };
        let mut held = Vec::new();
        let inside_run = std::env::var_os("BRIGADE_SCANNER_RUN_ID").is_some_and(|v| !v.is_empty());
        if !inside_run {
            held.push(acquire("inbox.jsonl.lock")?);
        }
        held.push(acquire("inbox.jsonl.writer.lock")?);
        held
    };

    let mut existing_lines: Vec<String> = Vec::new();
    let mut existing_keys: BTreeSet<(String, String)> = BTreeSet::new();
    if inbox_path.is_file() {
        let raw = fs::read_to_string(&inbox_path)
            .map_err(|e| format!("failed to read {}: {e}", inbox_path.display()))?;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            existing_lines.push(trimmed.to_string());
            if let Ok(item) = serde_json::from_str::<Value>(trimmed) {
                if item.get("source").and_then(Value::as_str) == Some("security-scan") {
                    if let Some(meta) = item.get("metadata").and_then(Value::as_object) {
                        let fp = meta
                            .get("fingerprint")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let sev = meta
                            .get("severity")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if !fp.is_empty() {
                            existing_keys.insert((fp, sev));
                        }
                    }
                }
            }
        }
    }

    let mut added = 0usize;
    let mut skipped = 0usize;
    let empty = Vec::new();
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let evidence_path = report
        .get("artifacts")
        .and_then(|a| a.get("json"))
        .and_then(Value::as_str)
        .map(String::from);

    for finding in findings {
        let fp = finding
            .get("fingerprint")
            .and_then(Value::as_str)
            .unwrap_or("");
        let severity = finding
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("medium");
        if fp.is_empty() {
            continue;
        }
        let key = (fp.to_string(), severity.to_string());
        if existing_keys.contains(&key) {
            skipped += 1;
            continue;
        }
        let path = finding.get("path").and_then(Value::as_str).unwrap_or("");
        let line = finding.get("line").and_then(Value::as_u64).unwrap_or(0);
        let title = finding
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("Security finding");
        let category = finding
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("security");
        let finding_id = finding
            .get("id")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| format!("security-{fp}"));
        let kind = if severity_rank(severity) >= severity_rank("high") {
            "incident"
        } else {
            "finding"
        };
        let created_at = utc_now_iso_z();
        let record_id = format!(
            "imp-{}",
            &sha256_hex(format!("{finding_id}|{created_at}|{added}").as_bytes())[..12]
        );
        let record = json!({
            "id": record_id,
            "status": "pending",
            "created_at": created_at,
            "text": format!("Review security finding [{severity}] {category} in {path}:{line}: {title} [{fp}]"),
            "kind": kind,
            "source": "security-scan",
            "type": "security",
            "priority": if kind == "incident" { "high" } else { "normal" },
            "template": "security-follow-up",
            "acceptance": [
                format!("`brigade security findings` no longer reports {finding_id}."),
                "The mitigation or suppression reason is documented without exposing secret values.",
            ],
            "metadata": {
                "finding_id": finding_id,
                "rule_id": finding.get("rule_id").cloned().unwrap_or(Value::Null),
                "issue_type": category,
                "fingerprint": fp,
                "legacy_fingerprint": finding.get("legacy_fingerprint").cloned().unwrap_or(Value::Null),
                "occurrence": finding.get("occurrence").cloned().unwrap_or(json!(0)),
                "duplicate_count": finding.get("duplicate_count").cloned().unwrap_or(json!(1)),
                "severity": severity,
                "path": path,
                "line": line,
                "evidence_path": evidence_path,
            }
        });
        let encoded = serde_json::to_string(&record)
            .map_err(|e| format!("failed to encode work import record: {e}"))?;
        existing_lines.push(encoded);
        existing_keys.insert(key);
        added += 1;
    }

    if added > 0 || !inbox_path.exists() {
        let mut content = existing_lines.join("\n");
        if !content.is_empty() {
            content.push('\n');
        }
        write_text_atomic(&inbox_path, &content)?;
    }

    Ok(json!({
        "imports_path": inbox_path.display().to_string(),
        "imported": added,
        "skipped": skipped,
        "total_findings": findings.len(),
    }))
}

pub fn render_markdown_report(report: &Value) -> String {
    let target = report.get("target").and_then(Value::as_str).unwrap_or("");
    let generated_at = report
        .get("generated_at")
        .and_then(Value::as_str)
        .unwrap_or("");
    let policy = report
        .get("policy")
        .and_then(Value::as_str)
        .unwrap_or("personal");
    let fail_on = report
        .get("fail_on")
        .and_then(Value::as_str)
        .unwrap_or("critical");
    let files_scanned = report
        .get("files_scanned")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let finding_count = report
        .get("finding_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let suppressed_count = report
        .get("suppressed_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut lines = vec![
        "# Brigade Security Report".to_string(),
        String::new(),
        format!("- Target: `{target}`"),
        format!("- Generated: `{generated_at}`"),
        format!("- Policy: `{policy}` (fail_on=`{fail_on}`)"),
        format!("- Files scanned: `{files_scanned}`"),
        format!("- Findings: `{finding_count}` (suppressed: `{suppressed_count}`)"),
        String::new(),
        "## Findings".to_string(),
        String::new(),
    ];

    let empty = Vec::new();
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    if findings.is_empty() {
        lines.push("No findings.".to_string());
    } else {
        for f in findings {
            let sev = f.get("severity").and_then(Value::as_str).unwrap_or("info");
            let cat = f.get("category").and_then(Value::as_str).unwrap_or("");
            let title =
                escape_finding_markdown(f.get("title").and_then(Value::as_str).unwrap_or(""));
            let path = escape_finding_markdown(f.get("path").and_then(Value::as_str).unwrap_or(""));
            let line = f
                .get("line")
                .and_then(Value::as_u64)
                .map(|n| format!(":{n}"))
                .unwrap_or_default();
            let fp = f.get("fingerprint").and_then(Value::as_str).unwrap_or("");
            let rec = escape_finding_markdown(
                f.get("recommendation")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            );
            lines.push(format!(
                "- [{sev}] ({cat}) {title} — `{path}{line}` (fingerprint: `{fp}`)"
            ));
            if !rec.is_empty() {
                lines.push(format!("  - Recommendation: {rec}"));
            }
        }
    }
    lines.push(String::new());
    lines.join("\n")
}

pub fn sarif_report(report: &Value) -> Value {
    let empty = Vec::new();
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();

    for raw_f in findings {
        let f = sanitize_finding_for_output(raw_f);
        let category = f
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("general");
        let title = f.get("title").and_then(Value::as_str).unwrap_or("Finding");
        let rule_id = format!(
            "brigade.security.{category}.{}",
            &sha256_hex(title.as_bytes())[..8]
        );
        let sev = f.get("severity").and_then(Value::as_str).unwrap_or("low");
        let level = match sev {
            "critical" | "high" => "error",
            "medium" => "warning",
            _ => "note",
        };
        let help_text = f
            .get("recommendation")
            .or_else(|| f.get("suggestion"))
            .and_then(Value::as_str)
            .unwrap_or("");
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "help": {"text": help_text},
                "properties": {"category": category, "severity": sev},
            })
        });
        let path = f.get("path").and_then(Value::as_str).unwrap_or("");
        let line = f.get("line").and_then(Value::as_u64).unwrap_or(1).max(1);
        let fp = f.get("fingerprint").and_then(Value::as_str).unwrap_or("");
        let msg_text = f
            .get("detail")
            .or_else(|| f.get("evidence"))
            .and_then(Value::as_str)
            .unwrap_or(title);
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": msg_text},
            "partialFingerprints": {"brigadeFingerprint": fp},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": path},
                    "region": {"startLine": line},
                }
            }],
        }));
    }

    let rules: Vec<Value> = rules_map.into_values().collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "brigade-security",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules,
                }
            },
            "results": results,
        }],
    })
}

pub fn write_evidence_bundle(
    target: &Path,
    output_dir: &Path,
    report: &Value,
) -> Result<Value, String> {
    let resolved_target = resolve_target(target);
    let candidate = if output_dir.is_absolute() {
        output_dir.to_path_buf()
    } else {
        resolved_target.join(output_dir)
    };
    // If the requested output directory is lexically inside the workspace,
    // enforce workspace symlink & confinement safety before creating or writing.
    if candidate.starts_with(&resolved_target)
        && !workspace_state_path_is_safe(&resolved_target, &candidate)
    {
        return Err(format!(
            "unsafe output directory (symlink or workspace escape rejected): {}",
            candidate.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to write evidence bundle into symlinked directory: {}",
                candidate.display()
            ));
        }
    }
    fs::create_dir_all(&candidate).map_err(|e| {
        format!(
            "failed to create output directory {}: {e}",
            candidate.display()
        )
    })?;
    let out = resolve_target(&candidate);
    if candidate.starts_with(&resolved_target) && !out.starts_with(&resolved_target) {
        return Err(format!(
            "output directory escapes workspace: {}",
            candidate.display()
        ));
    }
    let json_path = out.join("security-report.json");
    let md_path = out.join("security-report.md");
    let sarif_path = out.join("security-report.sarif");

    write_json_atomic(&json_path, report)?;
    write_text_atomic(&md_path, &render_markdown_report(report))?;
    write_json_atomic(&sarif_path, &sarif_report(report))?;

    Ok(json!({
        "output_dir": out.display().to_string(),
        "json": json_path.display().to_string(),
        "markdown": md_path.display().to_string(),
        "sarif": sarif_path.display().to_string(),
    }))
}

// ---------------------------------------------------------------------------
// Suppression health & cache
// ---------------------------------------------------------------------------

pub fn suppression_health_from_report(target: &Path, report: &Value) -> Result<Value, String> {
    let target = resolve_target(target);
    let config = load_config_or_default(&target)?;
    let migration_map = read_fingerprint_migration_map(&target);
    let mut active_or_suppressed: BTreeSet<String> = BTreeSet::new();
    for key in ["findings", "suppressed_findings"] {
        if let Some(arr) = report.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(fp) = item.get("fingerprint").and_then(Value::as_str) {
                    active_or_suppressed.insert(fp.to_string());
                }
                if let Some(legs) = item.get("legacy_fingerprints").and_then(Value::as_array) {
                    for l in legs.iter().filter_map(Value::as_str) {
                        active_or_suppressed.insert(l.to_string());
                    }
                }
            }
        }
    }
    let expanded_present = expand_suppression_fingerprints(&active_or_suppressed, &migration_map);

    let mut stale = Vec::new();
    let mut missing_reasons = Vec::new();
    for fp in &config.suppressions {
        if !expanded_present.contains(fp) {
            stale.push(fp.clone());
        }
        if config
            .suppression_reasons
            .get(fp)
            .map(|r| r.trim().is_empty())
            .unwrap_or(true)
        {
            missing_reasons.push(fp.clone());
        }
    }

    Ok(json!({
        "suppression_count": config.suppressions.len(),
        "stale": stale,
        "missing_reasons": missing_reasons,
    }))
}

fn write_suppression_health_cache_from_report(target: &Path, report: &Value) -> Result<(), String> {
    let target = resolve_target(target);
    let cache_path = suppression_health_cache_path(&target);
    if !workspace_state_path_is_safe(&target, &cache_path) {
        return Ok(());
    }
    let health = suppression_health_from_report(&target, report)?;
    write_json_atomic(
        &cache_path,
        &json!({
            "version": SUPPRESSION_HEALTH_CACHE_VERSION,
            "generated_at": utc_now_iso_z(),
            "health": health,
        }),
    )
}

pub fn suppression_health(target: &Path) -> Result<Value, String> {
    let target = resolve_target(target);
    let config = load_config(&target)?;
    let Some(cfg) = config else {
        return Ok(json!({
            "suppression_count": 0,
            "stale": [],
            "missing_reasons": [],
        }));
    };
    if cfg.suppressions.is_empty() {
        return Ok(json!({
            "suppression_count": 0,
            "stale": [],
            "missing_reasons": [],
        }));
    }
    let report = run_scan(
        &target,
        &ScanOptions {
            policy: None,
            fail_on: None,
            include_templates: None,
            output_dir: None,
            import_findings: false,
            readonly: true,
        },
    )?;
    suppression_health_from_report(&target, &report)
}
