//! Read-only memory-doctor verbs: `memory status` and `memory lint`
//! (`memory_doctor_cmd.py`, `memory_doctor/{paths,status,lint,parsing}.py`).

use crate::frontmatter::Frontmatter;
use crate::identity::{CardIdentity, card_identity};
use crate::pytext::py_lower;
use crate::{Error, Result, fsio, pytime};
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

/// `brigade.budgets.MEMORY_INDEX_MAX_LINES`.
pub const DEFAULT_MAX_LINES: i64 = 180;
/// `memory_doctor.paths.DEFAULT_MAX_BYTES`.
pub const DEFAULT_MAX_BYTES: i64 = 24_000;
/// `memory_doctor.paths.DEFAULT_HANDOFFS_DIR`.
pub const DEFAULT_HANDOFFS_DIR: &str = "~/.openclaw/workspace/.claude/memory-handoffs";

/// Resolved memory-doctor path and threshold configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathConfig {
    pub memory_dir: PathBuf,
    pub handoffs_dir: PathBuf,
    pub max_lines: i64,
    pub max_bytes: i64,
}

/// Parameters accepted by `memory status` and `memory lint`.
#[derive(Clone, Debug, Default)]
pub struct DoctorOptions<'a> {
    pub memory_dir: Option<&'a str>,
    pub handoffs_dir: Option<&'a str>,
    pub max_lines: Option<i64>,
    pub max_bytes: Option<i64>,
    pub target: Option<&'a Path>,
    pub require_handoffs: bool,
}

/// Read-only memory health summary (`memory_doctor.status.Status`).
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct MemoryStatus {
    pub memory_dir: String,
    pub handoffs_dir: String,
    pub cards: usize,
    pub memory_index_lines: usize,
    pub memory_index_bytes: usize,
    pub pending_handoffs: usize,
    pub processed_handoffs: usize,
    pub dead_links: usize,
    pub oldest_pending_age_days: Option<f64>,
    pub over_threshold: bool,
    pub max_lines: i64,
    pub over_bytes: bool,
    pub max_bytes: i64,
}

/// One dead `[[wiki-link]]` finding (`memory_doctor.lint.DeadLink`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadLink {
    pub source: PathBuf,
    pub link: String,
    pub suggestion: Option<String>,
}

/// Result of `memory lint`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryLintReport {
    pub findings: Vec<DeadLink>,
}

fn default_memory_dir() -> String {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_else(|_| "~".to_string());
    let slug = home.replace('/', "-");
    format!("~/.claude/projects/{slug}/memory")
}

fn resolve_dir(flag: Option<&str>, env_key: &str, default: &str, label: &str) -> Result<PathBuf> {
    let env_val = std::env::var(env_key).ok().filter(|s| !s.is_empty());
    let raw = flag
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(env_val)
        .unwrap_or_else(|| default.to_string());
    let path = fsio::resolve(&fsio::expand_user(Path::new(&raw)));
    if !path.exists() {
        return Err(Error::Invalid(format!(
            "{label} dir not found: {}",
            path.display()
        )));
    }
    if !path.is_dir() {
        return Err(Error::Invalid(format!(
            "{label} path is not a directory: {}",
            path.display()
        )));
    }
    Ok(path)
}

/// Resolve memory and handoffs directories and line/byte thresholds
/// (`memory_doctor_cmd._paths` + `memory_doctor.paths.resolve_paths`).
pub fn resolve_paths(opts: &DoctorOptions<'_>) -> Result<PathConfig> {
    let mut md = opts.memory_dir.map(str::to_string);
    let mut hd = opts.handoffs_dir.map(str::to_string);

    if let Some(raw_target) = opts.target {
        let target = fsio::resolve(&fsio::expand_user(raw_target));
        if md.is_none() {
            let candidate = target.join("memory");
            if candidate.is_dir() || target.join("memory").join("cards").is_dir() {
                md = Some(candidate.to_string_lossy().into_owned());
            }
        }
        if hd.is_none() {
            for rel in [
                ".claude/memory-handoffs",
                ".codex/memory-handoffs",
                ".brigade/memory-handoffs",
            ] {
                let candidate = target.join(rel);
                if candidate.is_dir() {
                    hd = Some(candidate.to_string_lossy().into_owned());
                    break;
                }
            }
        }
    }

    let default_md = default_memory_dir();
    let memory_dir = resolve_dir(
        md.as_deref(),
        "MEMORY_DOCTOR_MEMORY_DIR",
        &default_md,
        "memory",
    )?;
    let handoffs_dir = if opts.require_handoffs {
        resolve_dir(
            hd.as_deref(),
            "MEMORY_DOCTOR_HANDOFFS_DIR",
            DEFAULT_HANDOFFS_DIR,
            "handoffs",
        )?
    } else {
        let env_val = std::env::var("MEMORY_DOCTOR_HANDOFFS_DIR")
            .ok()
            .filter(|s| !s.is_empty());
        let raw = hd
            .filter(|s| !s.is_empty())
            .or(env_val)
            .unwrap_or_else(|| DEFAULT_HANDOFFS_DIR.to_string());
        fsio::resolve(&fsio::expand_user(Path::new(&raw)))
    };

    let max_lines = match opts.max_lines {
        Some(n) => n,
        None => match std::env::var("MEMORY_DOCTOR_MAX_LINES")
            .ok()
            .filter(|s| !s.is_empty())
        {
            Some(env) => env.parse::<i64>().map_err(|_| {
                Error::Invalid(format!(
                    "MEMORY_DOCTOR_MAX_LINES must be an integer, got: '{env}'"
                ))
            })?,
            None => DEFAULT_MAX_LINES,
        },
    };
    if max_lines <= 0 {
        return Err(Error::Invalid(format!(
            "max lines must be greater than 0, got: {max_lines}"
        )));
    }

    let max_bytes = match opts.max_bytes {
        Some(n) => n,
        None => match std::env::var("MEMORY_DOCTOR_MAX_BYTES")
            .ok()
            .filter(|s| !s.is_empty())
        {
            Some(env) => env.parse::<i64>().map_err(|_| {
                Error::Invalid(format!(
                    "MEMORY_DOCTOR_MAX_BYTES must be an integer, got: '{env}'"
                ))
            })?,
            None => DEFAULT_MAX_BYTES,
        },
    };
    if max_bytes <= 0 {
        return Err(Error::Invalid(format!(
            "max bytes must be greater than 0, got: {max_bytes}"
        )));
    }

    Ok(PathConfig {
        memory_dir,
        handoffs_dir,
        max_lines,
        max_bytes,
    })
}

fn wiki_link_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[\[([^\[\]\n]+?)\]\]").expect("valid wiki link regex"))
}

/// Extract `[[wiki-links]]` from card text (`memory_doctor.parsing.extract_wiki_links`).
pub fn extract_wiki_links(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for cap in wiki_link_re().captures_iter(text) {
        let mut raw = cap[1].trim();
        if let Some(stripped) = raw.strip_prefix("cards/") {
            raw = stripped;
        }
        out.push(raw.to_string());
    }
    out
}

fn wiki_key(value: &str) -> String {
    let lower = py_lower(value);
    let no_md = lower.strip_suffix(".md").unwrap_or(&lower);
    let no_cards = no_md.strip_prefix("cards/").unwrap_or(no_md);
    no_cards.to_string()
}

/// Card files under `memory_dir`, including `memory/cards/*.md` and
/// `memory/*.md` (excluding `MEMORY.md`), sorted deterministically.
fn doctor_card_paths(memory_dir: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let cards_dir = memory_dir.join("cards");
    if cards_dir.is_dir() {
        let mut nested = read_md_files(&cards_dir, None);
        nested.sort();
        paths.extend(nested);
    }
    let mut top = read_md_files(memory_dir, Some("MEMORY.md"));
    top.sort();
    paths.extend(top);
    paths
}

fn read_md_files(dir: &Path, exclude_name: Option<&str>) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.ends_with(".md") {
            continue;
        }
        if exclude_name.is_some_and(|ex| name_str == ex) {
            continue;
        }
        let path = entry.path();
        if path.is_file() {
            out.push(path);
        }
    }
    out
}

struct IdentityIndex {
    by_key: HashMap<String, Option<usize>>,
}

impl IdentityIndex {
    fn new() -> Self {
        Self {
            by_key: HashMap::new(),
        }
    }

    fn claim(&mut self, key: String, record: usize) {
        match self.by_key.get(&key) {
            None => {
                self.by_key.insert(key, Some(record));
            }
            Some(Some(existing)) if *existing != record => {
                self.by_key.insert(key, None);
            }
            _ => {}
        }
    }

    fn claim_identity(&mut self, identity: &CardIdentity, record: usize) {
        self.claim(identity.card_id.clone(), record);
        for alias in &identity.aliases {
            self.claim(alias.clone(), record);
        }
    }

    fn resolve(&self, key: &str) -> Option<usize> {
        self.by_key.get(key).copied().flatten()
    }
}

fn read_card_lossy(path: &Path) -> Result<String> {
    match fsio::read_bounded(path, fsio::MAX_CARD_BYTES) {
        Ok(bytes) => Ok(fsio::decode_replace(&bytes)),
        Err(fsio::ReadError::TooLarge) => Err(Error::Invalid(format!(
            "card exceeds size limit: {}",
            path.display()
        ))),
        Err(fsio::ReadError::Io(e)) => Err(Error::Io(e)),
    }
}

fn levenshtein(a: &str, b: &str) -> usize {
    if a == b {
        return 0;
    }
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    for (i, &ca) in a_chars.iter().enumerate() {
        let mut curr = Vec::with_capacity(b_chars.len() + 1);
        curr.push(i + 1);
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let best = (curr[j] + 1).min(prev[j + 1] + 1).min(prev[j] + cost);
            curr.push(best);
        }
        prev = curr;
    }
    prev[b_chars.len()]
}

/// Closest candidate within `max_distance` Levenshtein edits (`suggest_closest`).
pub fn suggest_closest(needle: &str, pool: &[String], max_distance: usize) -> Option<String> {
    let n = py_lower(needle);
    let mut best: Option<(usize, &str)> = None;
    for cand in pool {
        let d = levenshtein(&n, &py_lower(cand));
        if d <= max_distance && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, cand.as_str()));
        }
    }
    best.map(|(_, s)| s.to_string())
}

/// Scan cards under `memory_dir` for dead `[[wiki-links]]` (`scan_dead_links`).
pub fn scan_dead_links(memory_dir: &Path) -> Result<Vec<DeadLink>> {
    let paths = doctor_card_paths(memory_dir);
    let parent = memory_dir.parent().unwrap_or(memory_dir);
    let mut index = IdentityIndex::new();
    let mut texts = Vec::with_capacity(paths.len());

    for (idx, path) in paths.iter().enumerate() {
        let text = read_card_lossy(path)?;
        let fm = Frontmatter::parse(&text);
        let rel = fsio::posix_relative(path, parent)
            .unwrap_or_else(|| path.to_string_lossy().replace('\\', "/"));
        let identity = card_identity(&fm, &rel);
        index.claim_identity(&identity, idx);
        index.claim(wiki_key(&identity.card_id), idx);
        for alias in &identity.aliases {
            index.claim(wiki_key(alias), idx);
        }
        texts.push(text);
    }

    let pool: Vec<String> = paths
        .iter()
        .filter_map(|p| p.file_stem().and_then(|s| s.to_str()))
        .map(py_lower)
        .filter(|stem| index.resolve(stem).is_some())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut out = Vec::new();
    for (path, text) in paths.iter().zip(texts.iter()) {
        for raw_link in extract_wiki_links(text) {
            let slug = wiki_key(&raw_link);
            if index.resolve(&slug).is_some() {
                continue;
            }
            let suggestion = suggest_closest(&slug, &pool, 3);
            out.push(DeadLink {
                source: path.clone(),
                link: raw_link,
                suggestion,
            });
        }
    }
    Ok(out)
}

fn index_stats(memory_dir: &Path) -> Result<(usize, usize)> {
    let candidates = [
        memory_dir.join("MEMORY.md"),
        memory_dir.parent().unwrap_or(memory_dir).join("MEMORY.md"),
    ];
    let Some(path) = candidates.into_iter().find(|c| c.is_file()) else {
        return Ok((0, 0));
    };
    let raw = match fsio::read_bounded(&path, fsio::MAX_CARD_BYTES) {
        Ok(b) => b,
        Err(fsio::ReadError::TooLarge) => {
            return Err(Error::Invalid(format!(
                "MEMORY.md exceeds size limit: {}",
                path.display()
            )));
        }
        Err(fsio::ReadError::Io(e)) => return Err(Error::Io(e)),
    };
    let text = String::from_utf8_lossy(&raw);
    let mut lines = text.bytes().filter(|&b| b == b'\n').count();
    if !text.is_empty() && !text.ends_with('\n') {
        lines += 1;
    }
    Ok((lines, raw.len()))
}

fn handoff_counts(handoffs_dir: &Path) -> (usize, usize, Option<f64>) {
    if !handoffs_dir.is_dir() {
        return (0, 0, None);
    }
    let mut pending = Vec::new();
    if let Ok(entries) = std::fs::read_dir(handoffs_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.ends_with(".md") && !name_str.starts_with('.') && name_str != "TEMPLATE.md"
            {
                let p = entry.path();
                if p.is_file() {
                    pending.push(p);
                }
            }
        }
    }
    let processed_dir = handoffs_dir.join("processed");
    let processed = if processed_dir.is_dir() {
        read_md_files(&processed_dir, None).len()
    } else {
        0
    };
    let oldest_age = if pending.is_empty() {
        None
    } else {
        let now = pytime::now_seconds();
        pending
            .iter()
            .filter_map(|p| {
                std::fs::metadata(p)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs_f64())
            })
            .reduce(f64::min)
            .map(|oldest_mtime| (now - oldest_mtime) / 86_400.0)
    };
    (pending.len(), processed, oldest_age)
}

/// Collect read-only `memory status` metrics.
pub fn collect_status(cfg: &PathConfig) -> Result<MemoryStatus> {
    let cards = doctor_card_paths(&cfg.memory_dir).len();
    let (memory_index_lines, memory_index_bytes) = index_stats(&cfg.memory_dir)?;
    let (pending_handoffs, processed_handoffs, oldest_pending_age_days) =
        handoff_counts(&cfg.handoffs_dir);
    let dead_links = scan_dead_links(&cfg.memory_dir)?.len();
    Ok(MemoryStatus {
        memory_dir: cfg.memory_dir.to_string_lossy().into_owned(),
        handoffs_dir: cfg.handoffs_dir.to_string_lossy().into_owned(),
        cards,
        memory_index_lines,
        memory_index_bytes,
        pending_handoffs,
        processed_handoffs,
        dead_links,
        oldest_pending_age_days,
        over_threshold: (memory_index_lines as i64) > cfg.max_lines,
        max_lines: cfg.max_lines,
        over_bytes: (memory_index_bytes as i64) > cfg.max_bytes,
        max_bytes: cfg.max_bytes,
    })
}

/// Run `memory lint` on a resolved `PathConfig`.
pub fn lint(cfg: &PathConfig) -> Result<MemoryLintReport> {
    Ok(MemoryLintReport {
        findings: scan_dead_links(&cfg.memory_dir)?,
    })
}

impl MemoryStatus {
    pub fn to_json(&self) -> Value {
        json!(self)
    }

    pub fn to_json_text(&self) -> String {
        serde_json::to_string_pretty(&self.to_json()).unwrap_or_else(|_| "{}".into())
    }

    pub fn to_text(&self) -> String {
        let mut lines = vec![
            format!("memory dir:       {}", self.memory_dir),
            format!("  cards:          {}", self.cards),
            format!(
                "  MEMORY.md:      {} lines, {} bytes",
                self.memory_index_lines, self.memory_index_bytes
            ),
            format!(
                "  lines:          {} / {} ({})",
                self.memory_index_lines,
                self.max_lines,
                if self.over_threshold { "OVER" } else { "ok" }
            ),
            format!(
                "  bytes:          {} / {} ({})",
                self.memory_index_bytes,
                self.max_bytes,
                if self.over_bytes { "OVER" } else { "ok" }
            ),
            format!("  dead links:     {}", self.dead_links),
            String::new(),
            format!("handoffs dir:     {}", self.handoffs_dir),
            format!("  pending:        {}", self.pending_handoffs),
            format!("  processed:      {}", self.processed_handoffs),
        ];
        if let Some(age) = self.oldest_pending_age_days {
            lines.push(format!("  oldest pending: {age:.1} days"));
        }
        lines.join("\n")
    }
}

impl MemoryLintReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn to_text(&self) -> String {
        if self.findings.is_empty() {
            return "brigade memory lint: 0 dead links".to_string();
        }
        let mut lines = Vec::new();
        let mut current: Option<&Path> = None;
        for f in &self.findings {
            if current != Some(f.source.as_path()) {
                let name = f
                    .source
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default();
                lines.push(format!("\n{name}"));
                current = Some(f.source.as_path());
            }
            let sug = f
                .suggestion
                .as_deref()
                .map(|s| format!("  (did you mean {s}?)"))
                .unwrap_or_default();
            lines.push(format!("  [[{}]] - no card found{sug}", f.link));
        }
        lines.push(format!(
            "\nbrigade memory lint: {} dead link(s)",
            self.findings.len()
        ));
        lines.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn wiki_link_extraction_and_levenshtein() {
        assert_eq!(
            extract_wiki_links("See [[cards/Alpha]] and [[beta.md]]\n[[not\nvalid]]"),
            vec!["Alpha".to_string(), "beta.md".to_string()]
        );
        let pool = vec!["restic".to_string(), "backup".to_string()];
        assert_eq!(
            suggest_closest("restik", &pool, 3).as_deref(),
            Some("restic")
        );
        assert_eq!(suggest_closest("completely-different", &pool, 3), None);
    }

    #[test]
    fn status_and_lint_on_temp_workspace() {
        let dir = tempdir().unwrap();
        let mem = dir.path().join("memory");
        let cards = mem.join("cards");
        let handoffs = dir.path().join(".claude").join("memory-handoffs");
        std::fs::create_dir_all(&cards).unwrap();
        std::fs::create_dir_all(&handoffs).unwrap();
        std::fs::write(mem.join("MEMORY.md"), "# Index\n- alpha\n").unwrap();
        std::fs::write(
            cards.join("alpha.md"),
            "---\ntitle: Alpha\n---\nLinks to [[beta]] and [[betx]].\n",
        )
        .unwrap();
        std::fs::write(cards.join("beta.md"), "---\ntitle: Beta\n---\nBody.\n").unwrap();

        let cfg = resolve_paths(&DoctorOptions {
            target: Some(dir.path()),
            max_lines: Some(DEFAULT_MAX_LINES),
            max_bytes: Some(DEFAULT_MAX_BYTES),
            ..Default::default()
        })
        .unwrap();
        let resolved_root = fsio::resolve(dir.path());
        assert!(cfg.memory_dir.starts_with(&resolved_root));
        assert!(cfg.handoffs_dir.starts_with(&resolved_root));
        let st = collect_status(&cfg).unwrap();
        assert_eq!(st.cards, 2);
        assert_eq!(st.memory_index_lines, 2);
        assert_eq!(st.dead_links, 1);
        assert!(!st.over_threshold);
        assert!(!st.over_bytes);

        let report = lint(&cfg).unwrap();
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].link, "betx");
        assert_eq!(report.findings[0].suggestion.as_deref(), Some("beta"));
        assert!(report.to_text().contains("(did you mean beta?)"));
    }
}
