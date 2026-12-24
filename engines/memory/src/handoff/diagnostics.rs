//! Read-only handoff diagnostics: `handoff doctor` and `handoff issues`
//! (`handoff_cmd/{models,sources,inspect_ops,issue_ops}.py`).

use super::lint::{LintResult, lint_paths};
use super::queue::{WatchedInbox, load_sources, pending_handoff_paths};
use super::{CARD_ACTIONS, NO_CARD_ACTION, SOURCES_REL, WRITER_INBOXES};
use crate::{Error, Result, fsio, pytime};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const OK: &str = "ok";
pub const WARN: &str = "warn";
pub const FAIL: &str = "fail";

pub const DEFAULT_STALE_AFTER_MINUTES: i64 = 90;
pub const BACKLOG_STALE_SECONDS: i64 = 3 * 24 * 60 * 60;
pub const MAX_INGESTOR_WARNING_SIGNALS: usize = 5;

pub const DEFAULT_WARNING_PATTERNS: &[&str] = &[
    "Warnings:",
    "SKIP ",
    "PROMOTE-SKIP",
    "ROUTE-SKIP",
    "NO_REPLY",
    "NO_UPDATES",
    "PARTIAL",
    "unreachable",
    "timeout",
    "timed out",
    "no route",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestorConfig {
    pub log_path: PathBuf,
    pub stale_after_minutes: i64,
    pub warning_patterns: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SourceConfig {
    pub watched: Vec<WatchedInbox>,
    pub ingestor: Option<IngestorConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboxHealth {
    pub inbox: String,
    pub path: PathBuf,
    pub exists: bool,
    pub pending: usize,
    pub processed: usize,
    pub watched: bool,
    pub oldest_pending_age_seconds: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestorHealth {
    pub configured: bool,
    pub log_path: Option<PathBuf>,
    pub exists: bool,
    pub age_seconds: Option<i64>,
    pub stale_after_seconds: Option<i64>,
    pub stale: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HandoffHealth {
    pub target: PathBuf,
    pub sources_path: Option<PathBuf>,
    pub sources_loaded: bool,
    pub inboxes: Vec<InboxHealth>,
    pub ingestor: IngestorHealth,
    pub lint: Vec<LintResult>,
    pub warnings: Vec<String>,
    pub failures: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HandoffIssue {
    pub id: String,
    pub category: String,
    pub kind: String,
    pub text: String,
    pub repair: String,
    pub evidence: String,
    pub metadata: serde_json::Map<String, serde_json::Value>,
}

impl InboxHealth {
    pub fn as_json(&self) -> serde_json::Value {
        serde_json::json!({
            "inbox": self.inbox,
            "path": self.path.to_string_lossy(),
            "exists": self.exists,
            "pending": self.pending,
            "processed": self.processed,
            "watched": self.watched,
            "oldest_pending_age_seconds": self.oldest_pending_age_seconds,
        })
    }
}

impl IngestorHealth {
    pub fn as_json(&self) -> serde_json::Value {
        serde_json::json!({
            "configured": self.configured,
            "log_path": self.log_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "exists": self.exists,
            "age_seconds": self.age_seconds,
            "stale_after_seconds": self.stale_after_seconds,
            "stale": self.stale,
            "warnings": self.warnings,
        })
    }
}

impl HandoffHealth {
    pub fn as_json(&self) -> serde_json::Value {
        let inboxes: Vec<serde_json::Value> =
            self.inboxes.iter().map(InboxHealth::as_json).collect();
        let lint: Vec<serde_json::Value> = self.lint.iter().map(LintResult::to_json).collect();
        serde_json::json!({
            "target": self.target.to_string_lossy(),
            "sources_path": self.sources_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
            "sources_loaded": self.sources_loaded,
            "inboxes": inboxes,
            "ingestor": self.ingestor.as_json(),
            "lint": lint,
            "warnings": self.warnings,
            "failures": self.failures,
        })
    }
}

impl HandoffIssue {
    pub fn as_json(&self) -> serde_json::Value {
        serde_json::json!({
            "id": self.id,
            "category": self.category,
            "kind": self.kind,
            "text": self.text,
            "repair": self.repair,
            "evidence": self.evidence,
            "metadata": serde_json::Value::Object(self.metadata.clone()),
        })
    }
}

fn sha1_hex(data: &[u8]) -> String {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    format!("{h0:08x}{h1:08x}{h2:08x}{h3:08x}{h4:08x}")
}

fn make_issue(
    category: &str,
    kind: &str,
    text: String,
    repair: String,
    evidence: String,
    metadata: serde_json::Map<String, serde_json::Value>,
) -> HandoffIssue {
    let raw_id = format!("{category}|{text}|{evidence}");
    let digest = &sha1_hex(raw_id.as_bytes())[..10];
    HandoffIssue {
        id: format!("handoff-{category}-{digest}"),
        category: category.to_string(),
        kind: kind.to_string(),
        text,
        repair,
        evidence,
        metadata,
    }
}

fn resolve_path_relative(target: &Path, raw: &str) -> PathBuf {
    let expanded = fsio::expand_user(Path::new(raw));
    let joined = if expanded.is_absolute() {
        expanded
    } else {
        target.join(expanded)
    };
    fsio::resolve(&joined)
}

fn load_full_sources(target: &Path, sources_path: &Path) -> Result<SourceConfig> {
    // Reuse queue::load_sources for watched inbox + schema validation.
    let watched = load_sources(target, sources_path).map_err(Error::Invalid)?;
    let raw = match fsio::read_bounded(sources_path, fsio::MAX_STATE_BYTES) {
        Ok(b) => b,
        Err(fsio::ReadError::TooLarge) => {
            return Err(Error::Invalid("source config exceeds size limit".into()));
        }
        Err(fsio::ReadError::Io(e)) => return Err(Error::Invalid(e.to_string())),
    };
    let val: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| Error::Invalid(e.to_string()))?;
    let ingestor = match val.get("ingestor") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Object(obj)) => {
            let log_val = obj
                .get("last_run_log")
                .filter(|v| !matches!(v, serde_json::Value::Null) && v.as_str() != Some(""))
                .or_else(|| {
                    obj.get("log_path")
                        .filter(|v| !matches!(v, serde_json::Value::Null) && v.as_str() != Some(""))
                })
                .or_else(|| {
                    obj.get("latest_log")
                        .filter(|v| !matches!(v, serde_json::Value::Null) && v.as_str() != Some(""))
                });
            match log_val {
                None => None,
                Some(v) => {
                    let Some(raw_path) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                        return Err(Error::Invalid(
                            "ingestor.last_run_log must be a non-empty string".into(),
                        ));
                    };
                    let stale_after_minutes = match obj.get("stale_after_minutes") {
                        None => DEFAULT_STALE_AFTER_MINUTES,
                        Some(sv) => match sv.as_i64() {
                            Some(n) if n >= 1 => n,
                            _ => {
                                return Err(Error::Invalid(
                                    "ingestor.stale_after_minutes must be a positive integer"
                                        .into(),
                                ));
                            }
                        },
                    };
                    let warning_patterns = match obj.get("warning_patterns") {
                        None => DEFAULT_WARNING_PATTERNS
                            .iter()
                            .map(|s| (*s).to_string())
                            .collect(),
                        Some(serde_json::Value::Array(arr)) => {
                            let mut out = Vec::new();
                            for item in arr {
                                let Some(s) = item.as_str() else {
                                    return Err(Error::Invalid(
                                        "ingestor.warning_patterns must be a list of strings"
                                            .into(),
                                    ));
                                };
                                if !s.is_empty() {
                                    out.push(s.to_string());
                                }
                            }
                            out
                        }
                        Some(_) => {
                            return Err(Error::Invalid(
                                "ingestor.warning_patterns must be a list of strings".into(),
                            ));
                        }
                    };
                    Some(IngestorConfig {
                        log_path: resolve_path_relative(target, raw_path),
                        stale_after_minutes,
                        warning_patterns,
                    })
                }
            }
        }
        Some(_) => return Err(Error::Invalid("ingestor must be an object".into())),
    };
    Ok(SourceConfig { watched, ingestor })
}

fn format_seconds(value: Option<i64>) -> String {
    let Some(v) = value else {
        return "unknown".to_string();
    };
    let minutes = v / 60;
    let seconds = v % 60;
    if minutes < 1 {
        return format!("{seconds}s");
    }
    let hours = minutes / 60;
    let rem_min = minutes % 60;
    if hours < 1 {
        return format!("{rem_min}m");
    }
    let days = hours / 24;
    let rem_hr = hours % 24;
    if days < 1 {
        return format!("{rem_hr}h{rem_min:02}m");
    }
    format!("{days}d{rem_hr:02}h")
}

fn short(text: &str, limit: usize) -> String {
    let rendered = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if rendered.chars().count() <= limit {
        return rendered;
    }
    let cut: String = rendered.chars().take(limit.saturating_sub(3)).collect();
    format!("{}...", cut.trim_end())
}

fn pending_files(inbox: &Path) -> Vec<PathBuf> {
    if !inbox.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(inbox) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.ends_with(".md") && s != "TEMPLATE.md" {
            let p = entry.path();
            if p.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn processed_count(inbox: &Path) -> usize {
    let proc_dir = inbox.join("processed");
    if !proc_dir.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(&proc_dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            let name = e.file_name();
            name.to_string_lossy().ends_with(".md") && e.path().is_file()
        })
        .count()
}

fn oldest_age_seconds(files: &[PathBuf]) -> Option<i64> {
    if files.is_empty() {
        return None;
    }
    let now = pytime::now_seconds();
    files
        .iter()
        .filter_map(|p| {
            std::fs::metadata(p)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs_f64())
        })
        .reduce(f64::min)
        .map(|oldest| ((now - oldest).max(0.0)) as i64)
}

fn collect_inbox_health(target: &Path, watched: &[WatchedInbox]) -> Vec<InboxHealth> {
    let watched_paths: HashSet<PathBuf> = watched
        .iter()
        .map(|w| fsio::resolve(&w.root.join(&w.inbox)))
        .collect();
    let mut items = Vec::new();
    let mut seen_paths = HashSet::new();

    for &(_, rel) in &WRITER_INBOXES {
        let path = target.join(rel);
        let resolved = fsio::resolve(&path);
        seen_paths.insert(resolved.clone());
        let exists = path.is_dir();
        let pending = pending_files(&path);
        let oldest = oldest_age_seconds(&pending);
        let processed = processed_count(&path);
        let is_watched = watched_paths.contains(&resolved);
        items.push(InboxHealth {
            inbox: rel.to_string(),
            path,
            exists,
            pending: pending.len(),
            processed,
            watched: is_watched,
            oldest_pending_age_seconds: oldest,
        });
    }

    for w in watched {
        let path = w.root.join(&w.inbox);
        let resolved = fsio::resolve(&path);
        if !seen_paths.insert(resolved) {
            continue;
        }
        let exists = path.is_dir();
        let pending = pending_files(&path);
        let oldest = oldest_age_seconds(&pending);
        let processed = processed_count(&path);
        items.push(InboxHealth {
            inbox: w.inbox.clone(),
            path,
            exists,
            pending: pending.len(),
            processed,
            watched: true,
            oldest_pending_age_seconds: oldest,
        });
    }

    items
}

fn inspect_ingestor(config: Option<&IngestorConfig>) -> IngestorHealth {
    let Some(cfg) = config else {
        return IngestorHealth {
            configured: false,
            log_path: None,
            exists: false,
            age_seconds: None,
            stale_after_seconds: None,
            stale: false,
            warnings: Vec::new(),
        };
    };
    let stale_after_seconds = cfg.stale_after_minutes * 60;
    if !cfg.log_path.is_file() {
        return IngestorHealth {
            configured: true,
            log_path: Some(cfg.log_path.clone()),
            exists: false,
            age_seconds: None,
            stale_after_seconds: Some(stale_after_seconds),
            stale: false,
            warnings: vec![format!(
                "ingestor log not found: {}",
                cfg.log_path.display()
            )],
        };
    }
    let age_seconds = std::fs::metadata(&cfg.log_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| ((pytime::now_seconds() - d.as_secs_f64()).max(0.0)) as i64);
    let stale = age_seconds.is_some_and(|a| a > stale_after_seconds);
    let mut warnings = Vec::new();
    if stale {
        warnings.push(format!(
            "ingestor log {} is stale (age={}, stale_after={})",
            cfg.log_path.display(),
            format_seconds(age_seconds),
            format_seconds(Some(stale_after_seconds))
        ));
    }
    if let Ok(raw) = fsio::read_bounded(&cfg.log_path, fsio::MAX_CARD_BYTES) {
        let text = String::from_utf8_lossy(&raw);
        let mut matched = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if cfg
                .warning_patterns
                .iter()
                .any(|pat| trimmed.to_lowercase().contains(&pat.to_lowercase()))
            {
                warnings.push(format!("ingestor log warning: {}", short(trimmed, 120)));
                matched += 1;
                if matched >= MAX_INGESTOR_WARNING_SIGNALS {
                    break;
                }
            }
        }
    }
    IngestorHealth {
        configured: true,
        log_path: Some(cfg.log_path.clone()),
        exists: true,
        age_seconds,
        stale_after_seconds: Some(stale_after_seconds),
        stale,
        warnings,
    }
}

/// Inspect handoff health for `target` (`inspect_ops.inspect`).
pub fn inspect(target: &Path, sources: Option<&Path>) -> Result<HandoffHealth> {
    let target = fsio::resolve(&fsio::expand_user(target));
    if !target.exists() {
        return Err(Error::Invalid(format!(
            "target does not exist: {}",
            target.display()
        )));
    }
    let configured_path = match sources {
        Some(p) => fsio::resolve(&fsio::expand_user(p)),
        None => target.join(SOURCES_REL),
    };
    let mut sources_path = Some(configured_path.clone());
    let mut source_config = SourceConfig {
        watched: Vec::new(),
        ingestor: None,
    };
    let mut failures = Vec::new();
    let mut sources_loaded = false;

    if configured_path.is_file() {
        match load_full_sources(&target, &configured_path) {
            Ok(cfg) => {
                source_config = cfg;
                sources_loaded = true;
            }
            Err(e) => {
                failures.push(format!(
                    "invalid handoff source config {}: {e}",
                    configured_path.display()
                ));
            }
        }
    } else if sources.is_some() {
        failures.push(format!(
            "handoff source config not found: {}",
            configured_path.display()
        ));
    } else {
        sources_path = None;
    }

    let inboxes = collect_inbox_health(&target, &source_config.watched);
    let ingestor = inspect_ingestor(source_config.ingestor.as_ref());
    let pending = pending_handoff_paths(&target, sources);
    let lint = lint_paths(&target, &pending, None);

    let mut warnings = Vec::new();
    let pending_total: usize = inboxes.iter().map(|i| i.pending).sum();
    if pending_total > 0 && !sources_loaded && failures.is_empty() {
        warnings.push(
            "pending handoffs exist but no .brigade/handoff-sources.json is configured".into(),
        );
    }
    for inbox in &inboxes {
        if inbox.pending > 0 && !inbox.watched {
            let plural = if inbox.pending != 1 { "s" } else { "" };
            warnings.push(format!(
                "{} has {} pending handoff{plural} but is not watched by the source config",
                inbox.inbox, inbox.pending
            ));
        }
    }
    for w in &source_config.watched {
        let p = w.root.join(&w.inbox);
        if !p.exists() {
            warnings.push(format!(
                "configured handoff source inbox is missing: {}",
                p.display()
            ));
        }
    }
    for res in &lint {
        if !res.valid {
            let first = res
                .errors
                .first()
                .map(String::as_str)
                .unwrap_or("invalid handoff");
            warnings.push(format!("handoff lint failed for {}: {first}", res.path));
        }
    }
    warnings.extend(ingestor.warnings.iter().cloned());

    Ok(HandoffHealth {
        target,
        sources_path,
        sources_loaded,
        inboxes,
        ingestor,
        lint,
        warnings,
        failures,
    })
}

/// Build doctor check tuples `(status, name, detail)` (`inspect_ops.doctor_checks`).
pub fn doctor_checks(health: &HandoffHealth) -> Vec<(String, String, String)> {
    let mut checks: Vec<(String, String, String)> = Vec::new();
    if !health.failures.is_empty() {
        for f in &health.failures {
            checks.push((FAIL.into(), "handoff_sources".into(), f.clone()));
        }
    } else if health.sources_loaded {
        let detail = health
            .sources_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        checks.push((OK.into(), "handoff_sources".into(), detail));
    } else {
        let pending_total: usize = health.inboxes.iter().map(|i| i.pending).sum();
        let level = if pending_total > 0 { WARN } else { OK };
        let detail = if pending_total == 0 {
            "not configured; no pending handoffs"
        } else {
            "not configured"
        };
        checks.push((level.into(), "handoff_sources".into(), detail.into()));
    }

    let mut quiet_count = 0usize;
    for inbox in &health.inboxes {
        if !inbox.exists && !inbox.watched && inbox.pending == 0 && inbox.processed == 0 {
            quiet_count += 1;
            continue;
        }
        let level = if inbox.pending > 0 && !inbox.watched {
            WARN
        } else {
            OK
        };
        let watched = if inbox.watched { "yes" } else { "no" };
        let exists = if inbox.exists { "yes" } else { "no" };
        let detail = format!(
            "{} (exists={exists}, pending={}, processed={}, watched={watched})",
            inbox.path.display(),
            inbox.pending,
            inbox.processed
        );
        checks.push((
            level.into(),
            format!("handoff_watch: {}", inbox.inbox),
            detail,
        ));
    }
    if quiet_count > 0 {
        checks.push((
            OK.into(),
            "handoff_watch: other inboxes".into(),
            format!("{quiet_count} writer inbox(es) absent and unwatched"),
        ));
    }

    let stale: Vec<&InboxHealth> = health
        .inboxes
        .iter()
        .filter(|i| {
            i.pending > 0
                && i.oldest_pending_age_seconds
                    .is_some_and(|a| a >= BACKLOG_STALE_SECONDS)
        })
        .collect();
    if !stale.is_empty() {
        let pending_total: usize = stale.iter().map(|i| i.pending).sum();
        let oldest = stale
            .iter()
            .filter_map(|i| i.oldest_pending_age_seconds)
            .max()
            .unwrap_or(0);
        let oldest_days = oldest / (24 * 60 * 60);
        let names = stale
            .iter()
            .map(|i| i.inbox.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        checks.push((
            WARN.into(),
            "handoff_backlog".into(),
            format!(
                "{pending_total} pending handoff(s) not ingested, oldest {oldest_days}d old ({names}); ingester is not reaching this inbox"
            ),
        ));
    }

    if health.ingestor.configured {
        let log = health
            .ingestor
            .log_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (level, detail) = if !health.ingestor.exists {
            (WARN, format!("missing at {log}"))
        } else if health.ingestor.stale {
            (
                WARN,
                format!(
                    "{log} (age={}, stale_after={})",
                    format_seconds(health.ingestor.age_seconds),
                    format_seconds(health.ingestor.stale_after_seconds)
                ),
            )
        } else if !health.ingestor.warnings.is_empty() {
            let n = health.ingestor.warnings.len();
            let s = if n != 1 { "s" } else { "" };
            (WARN, format!("{log} ({n} warning signal{s})"))
        } else {
            (
                OK,
                format!(
                    "{log} (age={})",
                    format_seconds(health.ingestor.age_seconds)
                ),
            )
        };
        checks.push((level.into(), "handoff_ingestor".into(), detail));
    } else {
        checks.push((
            OK.into(),
            "handoff_ingestor".into(),
            "log not configured".into(),
        ));
    }

    let invalid: Vec<&LintResult> = health.lint.iter().filter(|r| !r.valid).collect();
    if health.lint.is_empty() {
        checks.push((
            OK.into(),
            "handoff_lint".into(),
            "no pending handoffs".into(),
        ));
    } else if !invalid.is_empty() {
        checks.push((
            WARN.into(),
            "handoff_lint".into(),
            format!(
                "{} invalid of {} pending handoff files",
                invalid.len(),
                health.lint.len()
            ),
        ));
        for res in invalid {
            let first = res
                .errors
                .first()
                .map(String::as_str)
                .unwrap_or("invalid handoff");
            checks.push((
                WARN.into(),
                "handoff_lint".into(),
                format!("{}: {first}", res.path),
            ));
        }
    } else {
        let n = health.lint.len();
        let s = if n != 1 { "s" } else { "" };
        checks.push((
            OK.into(),
            "handoff_lint".into(),
            format!("{n} pending handoff file{s} valid"),
        ));
    }

    for w in &health.warnings {
        checks.push((WARN.into(), "handoff_warning".into(), w.clone()));
    }

    checks
}

/// Format `handoff doctor` text output matching Python.
pub fn format_doctor_text(health: &HandoffHealth) -> String {
    let mut lines = vec![
        format!("handoff doctor: {}", health.target.display()),
        format!(
            "sources: {}",
            health
                .sources_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "(not configured)".into())
        ),
    ];
    for (status, name, detail) in doctor_checks(health) {
        lines.push(format!("[{status}] {name}: {detail}"));
    }
    lines.join("\n")
}

/// Action-specific repair hint for a failed handoff lint result
/// (`issue_ops._lint_repair_for_result`).
pub fn lint_repair_for_result(action: &str) -> String {
    if CARD_ACTIONS.contains(&action) {
        return format!(
            "Keep only the card branch in the handoff: Recommended memory action {action}, Target card, and Suggested card content. Delete Target document and Suggested document content sections entirely."
        );
    }
    if action == NO_CARD_ACTION {
        return "Keep only the document branch in the handoff: Recommended memory action no-card, Target document, and Suggested document content. Delete Target card and Suggested card content sections entirely.".to_string();
    }
    "Rewrite the handoff with exactly one valid action branch before rerunning the ingestor."
        .to_string()
}

/// Collect and deduplicate actionable handoff issues (`inspect_ops.collect_issues`).
pub fn collect_issues(
    target: &Path,
    sources: Option<&Path>,
    categories: &[String],
) -> Result<Vec<HandoffIssue>> {
    let target = fsio::resolve(&fsio::expand_user(target));
    if !target.is_dir() {
        return Err(Error::Invalid(format!(
            "--target is not a directory: {}",
            target.display()
        )));
    }
    let health = inspect(&target, sources)?;
    let wanted: HashSet<&str> = categories
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    let mut issues = Vec::new();

    for failure in &health.failures {
        let mut meta = serde_json::Map::new();
        meta.insert(
            "source_item_key".into(),
            serde_json::json!("handoff-ingest:source-config"),
        );
        meta.insert(
            "source_path".into(),
            serde_json::json!(
                health
                    .sources_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ),
        );
        issues.push(make_issue(
            "source-config-invalid",
            "task",
            format!("Repair handoff source config: {failure}"),
            "Fix .brigade/handoff-sources.json so Brigade can compare local writer inboxes against canonical ingestor coverage.".into(),
            failure.clone(),
            meta,
        ));
    }

    let pending_total: usize = health.inboxes.iter().map(|i| i.pending).sum();
    if pending_total > 0 && !health.sources_loaded && health.failures.is_empty() {
        let mut meta = serde_json::Map::new();
        meta.insert(
            "source_item_key".into(),
            serde_json::json!("handoff-ingest:source-config"),
        );
        meta.insert("pending_handoffs".into(), serde_json::json!(pending_total));
        issues.push(make_issue(
            "source-config-missing",
            "task",
            "Configure handoff source coverage for pending writer inboxes".into(),
            "Create .brigade/handoff-sources.json with every local handoff writer inbox that the canonical ingestor scans.".into(),
            format!("pending_handoffs={pending_total}"),
            meta,
        ));
    }

    if let Some(cfg) = wanted
        .contains("source-inbox-missing")
        .then_some(health.sources_path.as_ref())
        .flatten()
        .and_then(|sp| load_full_sources(&health.target, sp).ok())
    {
        for w in &cfg.watched {
            let wp = w.root.join(&w.inbox);
            if wp.exists() {
                continue;
            }
            let mut meta = serde_json::Map::new();
            meta.insert(
                "source_item_key".into(),
                serde_json::json!(format!("handoff-ingest:source-inbox:{}", w.inbox)),
            );
            meta.insert("inbox".into(), serde_json::json!(w.inbox));
            meta.insert("path".into(), serde_json::json!(wp.to_string_lossy()));
            issues.push(make_issue(
                "source-inbox-missing",
                "task",
                format!("Repair missing configured handoff inbox {}", w.inbox),
                "Create the local handoff inbox, remove stale coverage from .brigade/handoff-sources.json, or correct the configured root/inbox pair.".into(),
                wp.to_string_lossy().into_owned(),
                meta,
            ));
        }
    }

    for inbox in &health.inboxes {
        if inbox.pending > 0 && !inbox.watched {
            let plural = if inbox.pending != 1 { "s" } else { "" };
            let mut meta = serde_json::Map::new();
            meta.insert(
                "source_item_key".into(),
                serde_json::json!(format!("handoff-ingest:untracked-inbox:{}", inbox.inbox)),
            );
            meta.insert("inbox".into(), serde_json::json!(inbox.inbox));
            meta.insert(
                "path".into(),
                serde_json::json!(inbox.path.to_string_lossy()),
            );
            meta.insert("pending".into(), serde_json::json!(inbox.pending));
            issues.push(make_issue(
                "untracked-inbox",
                "task",
                format!(
                    "Add {} to handoff source config or move {} pending handoff{plural}",
                    inbox.inbox, inbox.pending
                ),
                "Add the repo root and inbox path to .brigade/handoff-sources.json, or move the pending files into an inbox the canonical ingestor scans.".into(),
                inbox.path.to_string_lossy().into_owned(),
                meta,
            ));
        }
    }

    for res in &health.lint {
        if res.valid {
            continue;
        }
        let first = res
            .errors
            .first()
            .map(String::as_str)
            .unwrap_or("invalid handoff");
        let name = Path::new(&res.path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("handoff.md");
        let mut meta = serde_json::Map::new();
        meta.insert("path".into(), serde_json::json!(res.path));
        meta.insert("action".into(), serde_json::json!(res.action));
        meta.insert("errors".into(), serde_json::json!(res.errors));
        issues.push(make_issue(
            "lint",
            "task",
            format!("Fix pending handoff lint error in {name}: {first}"),
            lint_repair_for_result(res.action.as_deref().unwrap_or("")),
            res.path.clone(),
            meta,
        ));
    }

    if health.ingestor.configured {
        let log_str = health
            .ingestor
            .log_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !health.ingestor.exists {
            let mut meta = serde_json::Map::new();
            meta.insert("log_path".into(), serde_json::json!(log_str));
            issues.push(make_issue(
                "missing-log",
                "incident",
                format!("Restore handoff ingestor latest-run log at {log_str}"),
                "Update ingestor.last_run_log to the actual latest-run log path, or adjust the ingestor wrapper to write that log after each run.".into(),
                log_str,
                meta,
            ));
        } else if health.ingestor.stale {
            let mut meta = serde_json::Map::new();
            meta.insert("log_path".into(), serde_json::json!(log_str));
            meta.insert(
                "age_seconds".into(),
                serde_json::json!(health.ingestor.age_seconds),
            );
            meta.insert(
                "stale_after_seconds".into(),
                serde_json::json!(health.ingestor.stale_after_seconds),
            );
            issues.push(make_issue(
                "stale-log",
                "incident",
                format!("Investigate stale handoff ingestor run log at {log_str}"),
                "Run the handoff ingestor, then fix the scheduler or wrapper if the log does not refresh.".into(),
                format!(
                    "age={}, stale_after={}",
                    format_seconds(health.ingestor.age_seconds),
                    format_seconds(health.ingestor.stale_after_seconds)
                ),
                meta,
            ));
        }
    }

    // Deduplicate by ID preserving first occurrence.
    let mut seen = HashSet::new();
    let mut deduped = Vec::new();
    for issue in issues {
        if seen.insert(issue.id.clone()) {
            deduped.push(issue);
        }
    }

    // Category filter.
    if !wanted.is_empty() {
        deduped.retain(|i| wanted.contains(i.category.as_str()));
    }
    Ok(deduped)
}

/// Build the `handoff issues --json` payload (`issue_ops._issues_payload`).
pub fn issues_payload(target: &Path, found: &[HandoffIssue]) -> serde_json::Value {
    let target = fsio::resolve(&fsio::expand_user(target));
    let mut by_category: BTreeMap<String, usize> = BTreeMap::new();
    for issue in found {
        *by_category.entry(issue.category.clone()).or_insert(0) += 1;
    }
    let items: Vec<serde_json::Value> = found.iter().map(HandoffIssue::as_json).collect();
    serde_json::json!({
        "target": target.to_string_lossy(),
        "count": found.len(),
        "by_category": by_category,
        "issues": items,
    })
}

/// Format `handoff issues` text output matching Python.
pub fn format_issues_text(target: &Path, found: &[HandoffIssue], limit: usize) -> String {
    let target = fsio::resolve(&fsio::expand_user(target));
    let mut lines = vec![
        format!("handoff issues: {}", target.display()),
        format!("issues: {}", found.len()),
    ];
    if found.is_empty() {
        return lines.join("\n");
    }
    let mut by_category: BTreeMap<&str, usize> = BTreeMap::new();
    for issue in found {
        *by_category.entry(issue.category.as_str()).or_insert(0) += 1;
    }
    lines.push("groups:".to_string());
    for (cat, count) in by_category {
        lines.push(format!("- {cat}: {count}"));
    }
    lines.push("items:".to_string());
    for issue in found.iter().take(limit) {
        lines.push(format!(
            "- {} [{}] {}: {}",
            issue.id,
            issue.category,
            issue.kind,
            short(&issue.text, 96)
        ));
        lines.push(format!("  repair: {}", short(&issue.repair, 140)));
        lines.push(format!("  evidence: {}", short(&issue.evidence, 160)));
    }
    if found.len() > limit {
        lines.push(format!("... {} more", found.len() - limit));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn sha1_matches_rfc3174_vector() {
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn doctor_and_issues_on_untracked_pending_handoff() {
        let dir = tempdir().unwrap();
        let inbox = dir.path().join(".claude/memory-handoffs");
        std::fs::create_dir_all(&inbox).unwrap();
        std::fs::write(inbox.join("2026-01-01-bad.md"), "not a valid handoff\n").unwrap();

        let health = inspect(dir.path(), None).unwrap();
        assert!(health.failures.is_empty());
        assert!(!health.warnings.is_empty());
        assert!(format_doctor_text(&health).contains("handoff doctor:"));

        let found = collect_issues(dir.path(), None, &[]).unwrap();
        let cats: Vec<&str> = found.iter().map(|i| i.category.as_str()).collect();
        assert!(cats.contains(&"source-config-missing"));
        assert!(cats.contains(&"untracked-inbox"));
        assert!(cats.contains(&"lint"));
    }

    #[test]
    fn doctor_fails_closed_on_malformed_sources_config() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".brigade")).unwrap();
        std::fs::write(dir.path().join(".brigade/handoff-sources.json"), "{bad").unwrap();

        let health = inspect(dir.path(), None).unwrap();
        assert_eq!(health.failures.len(), 1);
        let found = collect_issues(dir.path(), None, &[]).unwrap();
        assert!(found.iter().any(|i| i.category == "source-config-invalid"));
    }

    #[test]
    fn lint_repair_for_result_matches_python_actions() {
        assert_eq!(
            lint_repair_for_result("create-card"),
            "Keep only the card branch in the handoff: Recommended memory action create-card, Target card, and Suggested card content. Delete Target document and Suggested document content sections entirely."
        );
        assert_eq!(
            lint_repair_for_result("update-card"),
            "Keep only the card branch in the handoff: Recommended memory action update-card, Target card, and Suggested card content. Delete Target document and Suggested document content sections entirely."
        );
        assert_eq!(
            lint_repair_for_result("no-card"),
            "Keep only the document branch in the handoff: Recommended memory action no-card, Target document, and Suggested document content. Delete Target card and Suggested card content sections entirely."
        );
        assert_eq!(
            lint_repair_for_result(""),
            "Rewrite the handoff with exactly one valid action branch before rerunning the ingestor."
        );
        assert_eq!(
            lint_repair_for_result("archive-card"),
            "Rewrite the handoff with exactly one valid action branch before rerunning the ingestor."
        );
    }

    #[test]
    fn collect_issues_lint_repair_matches_action_branches() {
        let dir = tempdir().unwrap();
        let inbox = dir.path().join(".claude/memory-handoffs");
        std::fs::create_dir_all(&inbox).unwrap();

        std::fs::write(
            inbox.join("2026-01-01-create-card.md"),
            "## Type\nworkflow\n## Title\nT\n## Summary\nS\n## Recommended memory action\ncreate-card\n## Target document\nUSER.md\n",
        )
        .unwrap();
        std::fs::write(
            inbox.join("2026-01-02-update-card.md"),
            "## Type\nworkflow\n## Title\nT\n## Summary\nS\n## Recommended memory action\nupdate-card\n## Target document\nUSER.md\n",
        )
        .unwrap();
        std::fs::write(
            inbox.join("2026-01-03-no-card.md"),
            "## Type\nworkflow\n## Title\nT\n## Summary\nS\n## Recommended memory action\nno-card\n## Target card\ncard.md\n",
        )
        .unwrap();
        std::fs::write(
            inbox.join("2026-01-04-invalid-action.md"),
            "## Type\nworkflow\n## Title\nT\n## Summary\nS\n## Recommended memory action\nunknown-action\n",
        )
        .unwrap();

        let found = collect_issues(dir.path(), None, &["lint".into()]).unwrap();
        assert_eq!(found.len(), 4);

        let payload = issues_payload(dir.path(), &found);
        let items = payload["issues"].as_array().unwrap();
        let repair_for = |suffix: &str| -> String {
            items
                .iter()
                .find(|item| {
                    item["evidence"]
                        .as_str()
                        .is_some_and(|e| e.ends_with(suffix))
                })
                .unwrap_or_else(|| panic!("missing issue for {suffix}"))["repair"]
                .as_str()
                .unwrap()
                .to_string()
        };

        let expected_create = "Keep only the card branch in the handoff: Recommended memory action create-card, Target card, and Suggested card content. Delete Target document and Suggested document content sections entirely.";
        let expected_update = "Keep only the card branch in the handoff: Recommended memory action update-card, Target card, and Suggested card content. Delete Target document and Suggested document content sections entirely.";
        let expected_no_card = "Keep only the document branch in the handoff: Recommended memory action no-card, Target document, and Suggested document content. Delete Target card and Suggested card content sections entirely.";
        let expected_fallback = "Rewrite the handoff with exactly one valid action branch before rerunning the ingestor.";

        assert_eq!(repair_for("2026-01-01-create-card.md"), expected_create);
        assert_eq!(repair_for("2026-01-02-update-card.md"), expected_update);
        assert_eq!(repair_for("2026-01-03-no-card.md"), expected_no_card);
        assert_eq!(
            repair_for("2026-01-04-invalid-action.md"),
            expected_fallback
        );

        let text = format_issues_text(dir.path(), &found, 20);
        assert!(text.contains(&format!("  repair: {}", short(expected_create, 140))));
        assert!(text.contains(&format!("  repair: {}", short(expected_update, 140))));
        assert!(text.contains(&format!("  repair: {}", short(expected_no_card, 140))));
        assert!(text.contains(&format!("  repair: {}", short(expected_fallback, 140))));
    }
}
