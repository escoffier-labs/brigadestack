//! `brigade memory care scan` (`memory_cmd.scan`, `_scan_payload`, `_queue_payload`,
//! `_write_scan_outputs`, `EvidenceLog`).

use crate::care::dates::{
    FRESHNESS_KEYS, derive_freshness, first_review_date, format_iso_date, frontmatter_str,
    has_malformed_review_date, parse_date, past_due_freshness, today_utc_days,
};
use crate::care::frontmatter::{care_frontmatter, identity_collision_aliases};
use crate::care::{dumps_pretty, has_symlink_component, normalize_lexical};
use crate::config::{DEFAULT_OUTPUT_PATH, MemoryCareConfig, config_or_default};
use crate::frontmatter::Frontmatter;
use crate::fsio::{is_symlink, posix_relative, resolve, write_text_atomic};
use crate::identity::{CardIdentity, card_identity, valid_card_id};
use crate::pytext::{py_lower, py_trim};
use crate::pytime::utc_now_iso_z;
use regex::Regex;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const LEGACY_OUTPUT_PATH: &str = "memory/cards/decay";
pub const EVIDENCE_LOG_PATH: &str = ".brigade/memory/reflect/evidence-log.jsonl";
const EVIDENCE_MAX_SCAN_BYTES: u64 = 4 * 1024 * 1024;
const EVIDENCE_MAX_LINE_BYTES: usize = 4096;

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn output_dir(target: &Path, config: &MemoryCareConfig) -> PathBuf {
    resolve(target).join(&config.output_path)
}

pub fn read_output_dir(target: &Path, config: &MemoryCareConfig) -> PathBuf {
    let out = output_dir(target, config);
    if config.output_path == DEFAULT_OUTPUT_PATH && !out.join("scan-latest.json").is_file() {
        let legacy = resolve(target).join(LEGACY_OUTPUT_PATH);
        if legacy.join("scan-latest.json").is_file() || legacy.join("refresh-queue.json").is_file()
        {
            return legacy;
        }
    }
    out
}

pub fn scan_path(target: &Path, config: &MemoryCareConfig) -> PathBuf {
    read_output_dir(target, config).join("scan-latest.json")
}

pub fn queue_path(target: &Path, config: &MemoryCareConfig) -> PathBuf {
    read_output_dir(target, config).join("refresh-queue.json")
}

fn stable_hash(value: &Value) -> String {
    let canonical = serde_json::to_string(value).unwrap_or_default();
    let digest = Sha256::digest(canonical.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    hex[..16].to_string()
}

fn clean_relative(value: &str) -> String {
    let mut clean = value.replace('\\', "/").trim().to_string();
    while let Some(rest) = clean.strip_prefix("./") {
        clean = rest.to_string();
    }
    clean.trim_end_matches('/').to_string()
}

/// Match `memory_paths.read_only_pattern` / `memory_cmd._path_matches`.
pub fn path_matches(path: &str, patterns: &[String]) -> bool {
    let clean_path = clean_relative(path);
    if clean_path.is_empty() {
        return false;
    }
    let parts: Vec<&str> = clean_path.split('/').collect();
    let candidates: Vec<String> = (1..=parts.len()).map(|n| parts[..n].join("/")).collect();
    for pattern in patterns {
        let pat = clean_relative(pattern);
        if pat.is_empty() {
            continue;
        }
        if has_glob_magic(&pat) {
            if candidates.iter().any(|cand| glob_match(&pat, cand)) {
                return true;
            }
        } else if clean_path == pat || clean_path.starts_with(&format!("{pat}/")) {
            return true;
        }
    }
    false
}

fn has_glob_magic(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[')
}

/// Match POSIX-style glob patterns (including `**`).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p_parts: Vec<&str> = pattern.split('/').collect();
    let t_parts: Vec<&str> = text.split('/').collect();
    glob_parts(&p_parts, &t_parts)
}

fn glob_parts(pat: &[&str], txt: &[&str]) -> bool {
    if pat.is_empty() {
        return txt.is_empty();
    }
    if pat[0] == "**" {
        if glob_parts(&pat[1..], txt) {
            return true;
        }
        if !txt.is_empty() && glob_parts(pat, &txt[1..]) {
            return true;
        }
        return false;
    }
    if txt.is_empty() {
        return false;
    }
    if fnmatch_segment(pat[0], txt[0]) {
        return glob_parts(&pat[1..], &txt[1..]);
    }
    false
}

fn fnmatch_segment(pat: &str, txt: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = txt.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p[pi..], t[ti]) {
                if matched {
                    pi += next_pi;
                    ti += 1;
                    continue;
                }
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], c: char) -> Option<(bool, usize)> {
    if p.len() < 3 || p[0] != '[' {
        return None;
    }
    let mut i = 1;
    let negate = p[i] == '!' || p[i] == '^';
    if negate {
        i += 1;
    }
    let first = i;
    let mut matched = false;
    while i < p.len() {
        if p[i] == ']' && i > first {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if c >= p[i] && c <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if c == p[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

pub fn is_read_only(config: &MemoryCareConfig, rel: &str) -> bool {
    !config.read_only_paths.is_empty() && path_matches(rel, &config.read_only_paths)
}

/// Discover all eligible cards under `config.card_roots`, sorted by path.
pub fn card_paths(target: &Path, config: &MemoryCareConfig) -> Vec<(PathBuf, String)> {
    let target = resolve(target);
    let mut found: BTreeMap<PathBuf, String> = BTreeMap::new();
    for root_rel in &config.card_roots {
        if crate::care::has_symlink_component(&target, root_rel) {
            continue;
        }
        let root_path = target.join(root_rel);
        if !root_path.exists() || is_symlink(&root_path) {
            continue;
        }
        let Ok(resolved_root) = root_path.canonicalize() else {
            continue;
        };
        if !resolved_root.starts_with(&target) {
            continue;
        }
        walk_cards(&target, &root_path, config, &mut found);
    }
    found.into_iter().collect()
}

fn walk_cards(
    target: &Path,
    dir: &Path,
    config: &MemoryCareConfig,
    found: &mut BTreeMap<PathBuf, String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if is_symlink(&path) {
            continue;
        }
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("archive") {
                continue;
            }
            walk_cards(target, &path, config, found);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let Ok(resolved) = path.canonicalize() else {
            continue;
        };
        if !resolved.starts_with(target) {
            continue;
        }
        let Some(rel) = posix_relative(&path, target) else {
            continue;
        };
        let parts: Vec<&str> = rel.split('/').collect();
        if parts.contains(&"archive") {
            continue;
        }
        if path_matches(&rel, &config.exclude_paths) {
            continue;
        }
        if !config.include_paths.is_empty() && !path_matches(&rel, &config.include_paths) {
            continue;
        }
        found.insert(path, rel);
    }
}

/// Extract normalized markdown links from configured `index_paths`.
pub fn index_links(target: &Path, config: &MemoryCareConfig) -> HashSet<String> {
    static LINK_RE: OnceLock<Regex> = OnceLock::new();
    let link_re = LINK_RE.get_or_init(|| Regex::new(r"\[[^\]]+\]\(([^)]+)\)").expect("link regex"));

    let target = resolve(target);
    let mut links = HashSet::new();
    for rel in &config.index_paths {
        let path = target.join(rel);
        if !path.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let base = path.parent().unwrap_or(&target);
        for caps in link_re.captures_iter(&text) {
            let raw = caps.get(1).map_or("", |m| m.as_str()).trim();
            if raw.is_empty()
                || raw.starts_with("http://")
                || raw.starts_with("https://")
                || raw.starts_with('#')
            {
                continue;
            }
            let raw = raw.split('#').next().unwrap_or("").trim();
            if raw.is_empty() {
                continue;
            }
            let joined = base.join(raw);
            let normalized = normalize_lexical(&joined);
            if let Some(rel_link) = posix_relative(&normalized, &target) {
                links.insert(rel_link);
            }
            links.insert(raw.trim_start_matches("./").to_string());
        }
    }
    links
}

fn moved_instructions(meta: &Frontmatter) -> bool {
    let Some(val) = meta.str("moved_instructions") else {
        return false;
    };
    matches!(py_lower(py_trim(val)).as_str(), "true" | "1" | "yes")
}

fn has_evidence(meta: &Frontmatter) -> bool {
    for key in ["evidence", "sources", "source", "source_ref", "source_refs"] {
        if let Some(val) = meta.get(key) {
            match val {
                crate::frontmatter::Value::Str(s) => {
                    if !py_trim(s).is_empty() {
                        return true;
                    }
                }
                crate::frontmatter::Value::Lit(crate::frontmatter::Lit::Str(s)) => {
                    if !py_trim(&s.text).is_empty() {
                        return true;
                    }
                }
                crate::frontmatter::Value::Lit(crate::frontmatter::Lit::List(items))
                    if !items.is_empty() =>
                {
                    return true;
                }
                _ => {}
            }
        }
    }
    false
}

fn evidence_refs(meta: &Frontmatter) -> Vec<String> {
    let mut refs = Vec::new();
    for key in ["evidence", "sources", "source", "source_ref", "source_refs"] {
        let Some(val) = meta.get(key) else {
            continue;
        };
        match val {
            crate::frontmatter::Value::Str(s) => {
                let s = py_trim(s);
                if !s.is_empty() {
                    refs.push(s.to_string());
                }
            }
            crate::frontmatter::Value::Lit(crate::frontmatter::Lit::Str(s)) => {
                let s = py_trim(&s.text);
                if !s.is_empty() {
                    refs.push(s.to_string());
                }
            }
            crate::frontmatter::Value::Lit(crate::frontmatter::Lit::List(items)) => {
                for item in items {
                    if let crate::frontmatter::Lit::Str(ps) = item {
                        let s = py_trim(&ps.text);
                        if !s.is_empty() {
                            refs.push(s.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    refs
}

fn tracked_evidence_ref_missing(target: &Path, ref_str: &str) -> Option<String> {
    let cleaned = ref_str.trim();
    if cleaned.is_empty()
        || cleaned.starts_with("http://")
        || cleaned.starts_with("https://")
        || cleaned.starts_with("git:")
        || cleaned.starts_with("commit:")
        || cleaned.starts_with("pr:")
        || cleaned.starts_with("issue:")
    {
        return None;
    }
    if let Some(rest) = cleaned.strip_prefix("evidence:") {
        let ev_id = rest.trim();
        if ev_id.is_empty() {
            return Some(format!("missing evidence ref: {cleaned}"));
        }
        return None;
    }
    if cleaned.starts_with("file:") || cleaned.starts_with("./") || cleaned.starts_with("memory/") {
        let raw_path = cleaned.strip_prefix("file:").unwrap_or(cleaned).trim();
        let trimmed = raw_path.trim_start_matches("./");
        if raw_path.starts_with('/')
            || raw_path.starts_with('\\')
            || trimmed.is_empty()
            || Path::new(trimmed).is_absolute()
            || Path::new(trimmed).components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                )
            })
            || crate::care::has_symlink_component(target, trimmed)
        {
            return Some(format!("missing evidence path: {cleaned}"));
        }
        let candidate = target.join(trimmed);
        let Ok(resolved_target) = target.canonicalize() else {
            return Some(format!("missing evidence path: {cleaned}"));
        };
        let Ok(resolved_candidate) = candidate.canonicalize() else {
            return Some(format!("missing evidence path: {cleaned}"));
        };
        if !resolved_candidate.starts_with(&resolved_target) {
            return Some(format!("missing evidence path: {cleaned}"));
        }
    }
    None
}

fn confidence_rank(label: &str) -> i32 {
    match label {
        "unknown" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        _ => 0,
    }
}

fn safe_summary(text: &str) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= 200 {
        collapsed
    } else {
        let prefix: String = collapsed.chars().take(197).collect();
        format!("{prefix}...")
    }
}

fn priority(issue_type: &str, severity: &str) -> &'static str {
    if severity == "high" || issue_type == "expired" || issue_type == "missing-index-link" {
        "high"
    } else {
        "normal"
    }
}

#[allow(clippy::too_many_arguments)]
fn build_issue(
    card_path: &str,
    card_id: &str,
    card_aliases: &[String],
    issue_type: &str,
    severity: &str,
    summary: &str,
    evidence: Vec<String>,
    action: &str,
) -> Value {
    let summary = safe_summary(summary);
    let source_item_key = format!("memory-care:{card_path}:{issue_type}");
    let fp_payload = json!({
        "card_path": card_path,
        "issue_type": issue_type,
        "summary": summary,
    });
    let source_fingerprint = stable_hash(&fp_payload);
    let prio = priority(issue_type, severity);
    let evidence_summary = if evidence.is_empty() {
        String::new()
    } else {
        evidence.join("; ")
    };
    json!({
        "id": format!("memory-care-{source_fingerprint}"),
        "file": card_path,
        "path": card_path,
        "card_file": card_path,
        "card_id": card_id,
        "card_aliases": card_aliases,
        "issue_type": issue_type,
        "refresh_reason": issue_type,
        "reason": summary,
        "severity": severity,
        "priority": prio,
        "type": "memory-refresh",
        "template": "memory-refresh",
        "safe_summary": summary,
        "evidence_references": evidence,
        "evidence_summary": evidence_summary,
        "suggested_refresh_action": action,
        "acceptance": format!("Review {card_path}, resolve `{issue_type}`, and re-run `brigade memory care scan`."),
        "source_fingerprint": source_fingerprint,
        "source_item_key": source_item_key,
    })
}

struct EvidenceLog {
    summary: Value,
    by_identity: HashMap<String, Vec<Value>>,
    warning_stderr: Option<String>,
}

fn is_retraction_row(val: &Value) -> Option<&str> {
    let obj = val.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let sha = obj.get("retract_sha256")?.as_str()?;
    if sha.len() == 64 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Some(sha)
    } else {
        None
    }
}

fn local_utc_offset_micros() -> i64 {
    let Ok(out) = std::process::Command::new("date").arg("+%z").output() else {
        return 0;
    };
    if !out.status.success() {
        return 0;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let trimmed = s.trim();
    if trimmed.len() != 5 {
        return 0;
    }
    let sign: i64 = match trimmed.as_bytes()[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return 0,
    };
    let Ok(hours) = trimmed[1..3].parse::<i64>() else {
        return 0;
    };
    let Ok(mins) = trimmed[3..5].parse::<i64>() else {
        return 0;
    };
    sign * (hours * 3600 + mins * 60) * 1_000_000
}

impl EvidenceLog {
    fn load(target: &Path) -> Self {
        use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

        let log_path = target.join(EVIDENCE_LOG_PATH);
        let mut parsed_rows: Vec<(Value, Vec<u8>)> = Vec::new();
        let mut warning_count = 0usize;
        let mut unsupported = false;
        if log_path.exists() {
            if is_symlink(&log_path)
                || has_symlink_component(target, EVIDENCE_LOG_PATH)
                || !log_path.is_file()
            {
                warning_count += 1;
                unsupported = true;
            } else if let Ok(mut file) = fs::File::open(&log_path) {
                let mut remaining = file.metadata().map(|m| m.len()).unwrap_or(0);
                let mut drop_partial_first_line = false;
                if remaining > EVIDENCE_MAX_SCAN_BYTES {
                    warning_count += 1;
                    let seek_pos = remaining - EVIDENCE_MAX_SCAN_BYTES - 1;
                    if file.seek(SeekFrom::Start(seek_pos)).is_ok() {
                        let mut b = [0u8; 1];
                        let boundary = file.read_exact(&mut b).is_ok() && b[0] == b'\n';
                        remaining = EVIDENCE_MAX_SCAN_BYTES;
                        drop_partial_first_line = !boundary;
                    }
                }
                let mut reader = BufReader::new(file.take(remaining));
                if drop_partial_first_line {
                    let mut skip = Vec::new();
                    let _ = reader.read_until(b'\n', &mut skip);
                }
                loop {
                    let mut raw_line = Vec::new();
                    let n = match reader.read_until(b'\n', &mut raw_line) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(_) => {
                            warning_count += 1;
                            break;
                        }
                    };
                    if n > EVIDENCE_MAX_LINE_BYTES || !raw_line.ends_with(b"\n") {
                        warning_count += 1;
                        continue;
                    }
                    let Ok(line_str) = std::str::from_utf8(&raw_line) else {
                        warning_count += 1;
                        continue;
                    };
                    let trimmed = line_str.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<Value>(trimmed) {
                        Ok(val) if is_retraction_row(&val).is_some() => {
                            parsed_rows.push((val, raw_line));
                        }
                        Ok(val)
                            if val.is_object()
                                && val.get("evidence_id").and_then(Value::as_str).is_some()
                                && val.get("ts").and_then(Value::as_str).is_some()
                                && val.get("kind").and_then(Value::as_str).is_some()
                                && (val.get("card_id").and_then(Value::as_str).is_some()
                                    || val.get("card_path").and_then(Value::as_str).is_some()) =>
                        {
                            parsed_rows.push((val, raw_line));
                        }
                        _ => warning_count += 1,
                    }
                }
            } else {
                warning_count += 1;
            }
        }
        let retracted: HashSet<String> = parsed_rows
            .iter()
            .filter_map(|(val, _)| is_retraction_row(val).map(str::to_string))
            .collect();
        let rows: Vec<Value> = parsed_rows
            .into_iter()
            .filter_map(|(val, raw)| {
                if is_retraction_row(&val).is_some() {
                    return None;
                }
                let digest = Sha256::digest(&raw);
                let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                if retracted.contains(&hex) {
                    None
                } else {
                    Some(val)
                }
            })
            .collect();
        let mut by_identity: HashMap<String, Vec<Value>> = HashMap::new();
        for row in &rows {
            let key = row
                .get("card_id")
                .and_then(Value::as_str)
                .and_then(valid_card_id)
                .or_else(|| {
                    row.get("card_path")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_default();
            if !key.is_empty() {
                by_identity.entry(key).or_default().push(row.clone());
            }
        }
        let summary = json!({
            "path": EVIDENCE_LOG_PATH,
            "row_count": rows.len(),
            "warning_count": warning_count,
            "unsupported": unsupported,
        });
        let warning_stderr = if warning_count > 0 {
            Some(format!(
                "warning: evidence log reported {warning_count} warning(s): invalid line(s), unreadable file(s), or scan limit exceeded\n"
            ))
        } else {
            None
        };
        Self {
            summary,
            by_identity,
            warning_stderr,
        }
    }

    fn findings(
        &self,
        config: &MemoryCareConfig,
        rel: &str,
        identity: &CardIdentity,
        meta: &Frontmatter,
    ) -> Vec<Value> {
        if !config
            .enabled_checks
            .iter()
            .any(|c| c == "unconsolidated-evidence")
        {
            return Vec::new();
        }
        let mut reference_str = meta.str("last_consolidated");
        let mut consolidated = reference_str
            .and_then(crate::pytime::parse_timestamp_micros)
            .is_some();
        if !consolidated {
            reference_str =
                frontmatter_str(meta, &["last_reviewed", "last_reviewed_at", "reviewed_at"]);
            consolidated = false;
        }
        let Some(ref_str) = reference_str else {
            return Vec::new();
        };
        let Some(ref_micros) = crate::pytime::parse_timestamp_micros(ref_str) else {
            return Vec::new();
        };
        let date_only = crate::pytime::parse_iso_date(ref_str).is_some();
        let ref_days = parse_date(ref_str);

        let mut matching_rows: Vec<(&Value, i64)> = Vec::new();
        for key in std::iter::once(identity.card_id.as_str())
            .chain(identity.aliases.iter().map(String::as_str))
        {
            if let Some(rows) = self.by_identity.get(key) {
                for row in rows {
                    if let Some(ts) = row
                        .get("ts")
                        .and_then(Value::as_str)
                        .and_then(crate::pytime::parse_timestamp_micros)
                    {
                        matching_rows.push((row, ts));
                    }
                }
            }
        }
        let local_offset = if date_only
            && !consolidated
            && matching_rows
                .iter()
                .any(|(r, _)| r.get("kind").and_then(Value::as_str) == Some("reinforced"))
        {
            local_utc_offset_micros()
        } else {
            0
        };
        let machine_review = !consolidated
            && matching_rows.iter().any(|(row, ts)| {
                if row.get("kind").and_then(Value::as_str) != Some("reinforced") {
                    return false;
                }
                if date_only {
                    let row_local_days = ts.saturating_add(local_offset).div_euclid(86_400_000_000);
                    ref_days.is_some_and(|rd| row_local_days >= rd)
                } else {
                    *ts >= ref_micros
                }
            });
        let mut references: BTreeSet<String> = BTreeSet::new();
        for (row, ts) in matching_rows {
            if row.get("kind").and_then(Value::as_str) == Some("reinforced") {
                continue;
            }
            let newer = if machine_review {
                true
            } else if date_only {
                let row_days = ts.div_euclid(86_400_000_000);
                ref_days.is_some_and(|rd| row_days > rd)
            } else {
                ts > ref_micros
            };
            if newer {
                if let Some(ev_id) = row.get("evidence_id").and_then(Value::as_str) {
                    references.insert(ev_id.to_string());
                }
            }
        }
        if references.is_empty() {
            return Vec::new();
        }
        vec![build_issue(
            rel,
            &identity.card_id,
            &identity.aliases,
            "unconsolidated-evidence",
            "medium",
            &format!("{rel} has matched evidence newer than its last consolidation or review."),
            references.into_iter().collect(),
            "Review the matched evidence and consolidate the card through the reviewed memory workflow.",
        )]
    }
}

/// Build the full `scan-latest.json` payload without writing files.
pub fn scan_payload(target: &Path, config: &MemoryCareConfig) -> (Value, String) {
    let target = resolve(target);
    let today_days = today_utc_days();
    let scan_date = format_iso_date(today_days);
    let generated_at = utc_now_iso_z();
    let linked = index_links(&target, config);
    let evidence_log = EvidenceLog::load(&target);
    let stderr = evidence_log.warning_stderr.clone().unwrap_or_default();

    let cards = card_paths(&target, config);
    let enabled: HashSet<&str> = config.enabled_checks.iter().map(String::as_str).collect();
    let min_rank = confidence_rank(&config.minimum_confidence);

    let mut issues: Vec<Value> = Vec::new();
    let mut card_rows: Vec<Value> = Vec::new();
    let mut identities: Vec<(String, CardIdentity)> = Vec::new();
    let mut topics: HashMap<String, Vec<String>> = HashMap::new();

    let mut with_frontmatter = 0usize;
    let mut with_reviewed = 0usize;
    let mut with_freshness = 0usize;
    let mut with_evidence = 0usize;
    let mut read_only_count = 0usize;

    for (path, rel) in &cards {
        let Ok(raw_bytes) = fs::read(path) else {
            continue;
        };
        let byte_size = raw_bytes.len();
        let text = String::from_utf8_lossy(&raw_bytes);
        let (meta, has_fm) = care_frontmatter(&text);
        let identity = card_identity(&meta, rel);
        identities.push((rel.clone(), identity.clone()));

        let read_only = is_read_only(config, rel);
        if read_only {
            read_only_count += 1;
        }
        if has_fm {
            with_frontmatter += 1;
        }

        let reviewed_days = first_review_date(&meta);
        let malformed_reviewed = has_malformed_review_date(&meta);
        let fresh_raw = frontmatter_str(&meta, &FRESHNESS_KEYS);
        let fresh_days = fresh_raw.and_then(parse_date);
        let has_freshness_key = FRESHNESS_KEYS.iter().any(|k| meta.get(k).is_some());
        let (derived_fresh, freshness_derivation) = if !has_freshness_key {
            derive_freshness(&meta, config, None, true)
        } else {
            (None, None)
        };
        let card_has_evidence = has_evidence(&meta);

        if reviewed_days.is_some() {
            with_reviewed += 1;
        }
        if fresh_days.is_some() {
            with_freshness += 1;
        }
        if card_has_evidence {
            with_evidence += 1;
        }

        let topic = meta
            .str("topic")
            .or_else(|| meta.str("title"))
            .map(|s| py_lower(py_trim(s)))
            .unwrap_or_default();
        if !topic.is_empty() {
            topics.entry(topic).or_default().push(rel.clone());
        }

        let confidence = meta
            .str("confidence")
            .map(|s| py_lower(py_trim(s)))
            .unwrap_or_else(|| "unknown".to_string());

        if read_only {
            continue;
        }

        card_rows.push(json!({
            "file": rel,
            "card_id": identity.card_id,
            "card_aliases": identity.aliases,
            "explicit_id": identity.explicit,
            "has_frontmatter": has_fm,
            "read_only": read_only,
            "bytes": byte_size,
            "last_reviewed": reviewed_days.map(format_iso_date),
            "fresh_until": fresh_days.map(format_iso_date),
            "derived_fresh_until": derived_fresh,
            "freshness_derivation": freshness_derivation,
            "confidence": confidence,
            "has_evidence": card_has_evidence,
            "indexed": linked.contains(rel),
        }));

        if !has_fm {
            if enabled.contains("missing-frontmatter") {
                issues.push(build_issue(
                    rel,
                    &identity.card_id,
                    &identity.aliases,
                    "missing-frontmatter",
                    "medium",
                    &format!("{rel} is missing YAML frontmatter."),
                    vec![rel.clone()],
                    "Add YAML frontmatter with id, last_reviewed, fresh_until, confidence, and evidence.",
                ));
            }
        } else {
            if reviewed_days.is_none() {
                if enabled.contains("missing-reviewed") {
                    let detail = if malformed_reviewed {
                        format!("{rel} has a malformed review date in frontmatter.")
                    } else {
                        format!("{rel} is missing a last_reviewed date.")
                    };
                    issues.push(build_issue(
                        rel,
                        &identity.card_id,
                        &identity.aliases,
                        "missing-reviewed",
                        "medium",
                        &detail,
                        vec![rel.clone()],
                        "Verify the card against current evidence and record last_reviewed.",
                    ));
                }
            } else if let Some(rd) = reviewed_days {
                if enabled.contains("stale") && (today_days - rd) > config.stale_after_days {
                    let age = today_days - rd;
                    issues.push(build_issue(
                        rel,
                        &identity.card_id,
                        &identity.aliases,
                        "stale",
                        "medium",
                        &format!(
                            "{rel} was last reviewed {age} days ago (threshold: {} days).",
                            config.stale_after_days
                        ),
                        vec![format!("last_reviewed={}", format_iso_date(rd))],
                        "Re-verify the card's claims and update last_reviewed and fresh_until.",
                    ));
                }
            }

            if fresh_days.is_none() {
                if enabled.contains("missing-freshness") {
                    issues.push(build_issue(
                        rel,
                        &identity.card_id,
                        &identity.aliases,
                        "missing-freshness",
                        "low",
                        &format!("{rel} is missing a fresh_until date."),
                        vec![rel.clone()],
                        "Set fresh_until based on the card's review date and shelf life.",
                    ));
                }
            } else if let Some(fd) = fresh_days {
                if enabled.contains("expired") && fd <= (today_days + config.expiry_warning_days) {
                    issues.push(build_issue(
                        rel,
                        &identity.card_id,
                        &identity.aliases,
                        "expired",
                        "high",
                        &format!(
                            "{rel} expired on {} (scan date: {scan_date}).",
                            format_iso_date(fd)
                        ),
                        vec![format!("fresh_until={}", format_iso_date(fd))],
                        "Re-verify or archive the expired card and update fresh_until.",
                    ));
                }
            }

            if enabled.contains("undersourced") {
                let rank = confidence_rank(&confidence);
                if rank < min_rank || (config.require_evidence && !card_has_evidence) {
                    issues.push(build_issue(
                        rel,
                        &identity.card_id,
                        &identity.aliases,
                        "undersourced",
                        "medium",
                        &format!("{rel} has low confidence ({confidence}) or missing evidence references."),
                        vec![format!("confidence={confidence}")],
                        "Attach concrete evidence references and confirm the confidence level.",
                    ));
                }
            }

            if enabled.contains("missing-evidence-ref") {
                let missing: Vec<String> = evidence_refs(&meta)
                    .into_iter()
                    .filter_map(|r| tracked_evidence_ref_missing(&target, &r))
                    .collect();
                if !missing.is_empty() {
                    issues.push(build_issue(
                        rel,
                        &identity.card_id,
                        &identity.aliases,
                        "missing-evidence-ref",
                        "medium",
                        &format!("{rel} references missing evidence: {}", missing.join(", ")),
                        missing,
                        "Repair or replace broken evidence references in frontmatter.",
                    ));
                }
            }

            for ev_issue in evidence_log.findings(config, rel, &identity, &meta) {
                issues.push(ev_issue);
            }
        }

        if enabled.contains("oversized-card") && byte_size > config.max_card_bytes as usize {
            issues.push(build_issue(
                rel,
                &identity.card_id,
                &identity.aliases,
                "oversized-card",
                "medium",
                &format!(
                    "{rel} is {byte_size} bytes (budget: {} bytes).",
                    config.max_card_bytes
                ),
                vec![format!("bytes={byte_size}")],
                "Split or tighten the card so it fits within max_card_bytes.",
            ));
        }

        if !linked.contains(rel) && !moved_instructions(&meta) {
            if enabled.contains("missing-index-link") && !config.index_paths.is_empty() {
                issues.push(build_issue(
                    rel,
                    &identity.card_id,
                    &identity.aliases,
                    "missing-index-link",
                    "medium",
                    &format!("{rel} is not linked from any configured index path."),
                    config.index_paths.clone(),
                    "Add a one-line link to the card in MEMORY.md or archive it.",
                ));
            }
            if enabled.contains("orphaned-card") {
                issues.push(build_issue(
                    rel,
                    &identity.card_id,
                    &identity.aliases,
                    "orphaned-card",
                    "low",
                    &format!("{rel} is orphaned (unlinked from index paths)."),
                    vec![rel.clone()],
                    "Link the card from MEMORY.md or retire it if no longer needed.",
                ));
            }
        }
    }

    let collisions = identity_collision_aliases(&identities);
    if enabled.contains("contradictory") {
        let mut sorted_topics: Vec<(&String, &Vec<String>)> =
            topics.iter().filter(|(_, paths)| paths.len() > 1).collect();
        sorted_topics.sort_by_key(|(k, _)| *k);
        for (topic, paths) in sorted_topics {
            for rel in paths {
                if is_read_only(config, rel) {
                    continue;
                }
                let id = identities
                    .iter()
                    .find(|(p, _)| p == rel)
                    .map(|(_, id)| id.clone())
                    .unwrap_or_else(|| CardIdentity {
                        card_id: format!("path:{rel}"),
                        aliases: Vec::new(),
                        explicit: false,
                    });
                issues.push(build_issue(
                    rel,
                    &id.card_id,
                    &id.aliases,
                    "contradictory",
                    "medium",
                    &format!(
                        "{rel} shares topic `{topic}` with other cards: {}",
                        paths.join(", ")
                    ),
                    paths.clone(),
                    "Merge or disambiguate overlapping cards on the same topic.",
                ));
            }
        }
        for (alias, paths) in &collisions {
            for rel in paths {
                if is_read_only(config, rel) {
                    continue;
                }
                let id = identities
                    .iter()
                    .find(|(p, _)| p == rel)
                    .map(|(_, id)| id.clone())
                    .unwrap_or_else(|| CardIdentity {
                        card_id: format!("path:{rel}"),
                        aliases: Vec::new(),
                        explicit: false,
                    });
                issues.push(build_issue(
                    rel,
                    &id.card_id,
                    &id.aliases,
                    "contradictory",
                    "high",
                    &format!(
                        "{rel} collides on card identity `{alias}` with: {}",
                        paths.join(", ")
                    ),
                    paths.clone(),
                    "Resolve duplicate card identity aliases before further automation.",
                ));
            }
        }
    }

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for issue in &issues {
        if let Some(t) = issue.get("issue_type").and_then(Value::as_str) {
            *counts.entry(t.to_string()).or_insert(0) += 1;
        }
    }

    let collision_map: Map<String, Value> =
        collisions.into_iter().map(|(k, v)| (k, json!(v))).collect();

    let writable_rows: Vec<Value> = card_rows
        .iter()
        .filter(|r| !r.get("read_only").and_then(Value::as_bool).unwrap_or(false))
        .cloned()
        .collect();
    let past_due = past_due_freshness(&writable_rows, today_days);
    let payload = json!({
        "version": 1,
        "target": target.display().to_string(),
        "scan_date": scan_date,
        "generated_at": generated_at,
        "card_count": cards.len(),
        "read_only_count": read_only_count,
        "issue_count": issues.len(),
        "counts": counts,
        "enabled_checks": config.enabled_checks,
        "read_only_paths": config.read_only_paths,
        "metadata": {
            "cards_total": cards.len(),
            "with_frontmatter": with_frontmatter,
            "with_reviewed": with_reviewed,
            "with_freshness": with_freshness,
            "with_evidence": with_evidence,
            "read_only": read_only_count,
        },
        "identity_collisions": Value::Object(collision_map),
        "evidence_log": evidence_log.summary,
        "past_due_freshness": past_due,
        "cards": card_rows,
        "issues": issues,
    });
    (payload, stderr)
}

pub fn queue_payload(scan: &Value) -> Value {
    json!({
        "version": 1,
        "scan_date": scan.get("scan_date").cloned().unwrap_or(Value::Null),
        "generated_at": scan.get("generated_at").cloned().unwrap_or(Value::Null),
        "source": "memory-care",
        "cards": scan.get("issues").cloned().unwrap_or_else(|| json!([])),
    })
}

pub fn write_scan_outputs(
    target: &Path,
    config: &MemoryCareConfig,
    payload: &Value,
) -> std::io::Result<(PathBuf, PathBuf)> {
    let resolved_target = resolve(target);
    if has_symlink_component(&resolved_target, &config.output_path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "refusing symlink component in output_path: {}",
                config.output_path
            ),
        ));
    }
    let out = resolved_target.join(&config.output_path);
    fs::create_dir_all(&out)?;
    let sp = out.join("scan-latest.json");
    let qp = out.join("refresh-queue.json");
    if is_symlink(&sp) || is_symlink(&qp) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing symlink scan output target",
        ));
    }
    write_text_atomic(&sp, &format!("{}\n", dumps_pretty(payload)))?;
    let queue = queue_payload(payload);
    write_text_atomic(&qp, &format!("{}\n", dumps_pretty(&queue)))?;
    Ok((sp, qp))
}

pub fn format_scan_summary(payload: &Value) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "memory care scan: {} cards, {} issues",
        payload
            .get("card_count")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        payload
            .get("issue_count")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    ));
    if let Some(sp) = payload.get("scan_path").and_then(Value::as_str) {
        lines.push(format!("scan_path: {sp}"));
    }
    if let Some(qp) = payload.get("queue_path").and_then(Value::as_str) {
        lines.push(format!("queue_path: {qp}"));
    }
    if let Some(counts) = payload.get("counts").and_then(Value::as_object) {
        if !counts.is_empty() {
            let parts: Vec<String> = counts
                .iter()
                .map(|(k, v)| format!("{k}={}", v.as_u64().unwrap_or(0)))
                .collect();
            lines.push(format!("counts: {}", parts.join(", ")));
        }
    }
    format!("{}\n", lines.join("\n"))
}

pub fn scan(target: &Path, json_output: bool) -> ScanResult {
    let target = resolve(target);
    if !target.is_dir() {
        return ScanResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("error: --target is not a directory: {}\n", target.display()),
        };
    }
    let config = match config_or_default(&target) {
        Ok(c) => c,
        Err(e) => {
            return ScanResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: invalid memory-care config: {e}\n"),
            };
        }
    };
    let (mut payload, stderr) = scan_payload(&target, &config);
    let (sp, qp) = match write_scan_outputs(&target, &config, &payload) {
        Ok(paths) => paths,
        Err(e) => {
            return ScanResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("{stderr}error: {e}\n"),
            };
        }
    };
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("scan_path".into(), json!(sp.display().to_string()));
        obj.insert("queue_path".into(), json!(qp.display().to_string()));
    }
    let stdout = if json_output {
        format!("{}\n", dumps_pretty(&payload))
    } else {
        format_scan_summary(&payload)
    };
    ScanResult {
        exit_code: 0,
        stdout,
        stderr,
    }
}
