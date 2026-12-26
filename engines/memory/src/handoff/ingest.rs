//! Top-level `brigade ingest` engine (`src/brigade/ingest.py`,
//! `ingest_content_policy.py`, `handoff_worktrees.py`, `handoff_quarantine.py`,
//! `instruction_overflow.py`).

use super::origin::{
    self, ReadHandoffError, ReviewDraft, VerifiedOrigin, own_inbox_paths,
    selection_writer_inbox_rels,
};
use super::queue::load_sources;
use super::rules::{
    CARDS_RELATIVE, CardIdIndex, EXPECTED_SHA_SECTION, card_frontmatter_structure_problems,
    card_id_collision_problem, derive_card_id, document_destination_problem,
    expected_sha_format_problem, frontmatter_card_id, read_card_bytes, safe_card_name,
    safe_document_target, sha_matches, sha256_hex, strip_frontmatter,
};
use super::sections::{normalize_suggested_card_content, parse_sections};
use super::{SOURCES_REL, is_handoff_filename};
use crate::pyjson::{self, Style};
use crate::pytext::{py_splitlines, py_trim};
use crate::untrusted::scan_untrusted;
use crate::{fsio, pytime};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;
use unicode_normalization::UnicodeNormalization;

use regex::Regex;

pub const NO_HANDOFF_INBOX: i32 = 2;
pub const INVALID_SOURCE_CONFIG: i32 = 3;
pub const INSPECTION_CEILING: usize = fsio::MAX_HANDOFF_BYTES as usize;
const TRACKED_SKIP_CODE: &str = "tracked-or-unverifiable";
const MAX_DRAFT_SUFFIX: usize = 1000;
const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

const KNOWN_SECTIONS: [&str; 13] = [
    "type",
    "title",
    "summary",
    "durable facts",
    "evidence",
    "recommended memory action",
    "target card",
    "target document",
    "suggested card content",
    "suggested document content",
    "expected card sha256",
    "superseded preference",
    "memory proposal notification",
];

const IDENTITY_MIGRATION_KEYS: [&str; 5] = [
    "aliases",
    "merged_from",
    "supersedes",
    "memory_proposal",
    "memory_proposal_sources",
];

const REPLACED_POLICY_METADATA: [&str; 7] = [
    "trust",
    "author",
    "author_type",
    "pinned",
    "archive",
    "auto_filed",
    "fingerprint",
];

const HANDOFF_TYPES: [&str; 8] = [
    "setup",
    "workflow",
    "bugfix",
    "decision",
    "security",
    "preference",
    "research",
    "project-context",
];

const OVERFLOW_CARDS_REL: &str = "memory/cards/instructions";
const OVERFLOW_MARKER_TAG: &str = "moved-instructions";
const DEFAULT_ACT_AT_BYTES: usize = 12_288;
const DEFAULT_OVERFLOW_CARD_BYTES: usize = 16_384;

#[derive(Clone, Debug)]
pub struct IngestRequest<'a> {
    pub target: &'a Path,
    pub owner: Option<&'a Path>,
    pub dry_run: bool,
    pub promote_cards: bool,
    pub route_documents: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestStats {
    pub processed: usize,
    pub promoted: usize,
    pub reinforced: usize,
    pub routed: usize,
    pub inboxed: usize,
    pub skipped: usize,
    pub failed: usize,
    pub actions: Vec<String>,
}

impl IngestStats {
    pub fn status(&self) -> &'static str {
        if self.failed > 0 { "partial" } else { "ok" }
    }
}

#[derive(Clone, Debug)]
pub struct IngestRunResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stats: IngestStats,
}

#[derive(Clone, Debug)]
enum DecisionKind {
    Promoted {
        dest: PathBuf,
        card_name: String,
        content: String,
        action: String,
    },
    Reinforced {
        dest: PathBuf,
        card_name: String,
    },
    Routed {
        dest: PathBuf,
        content: String,
        overflow_card: Option<OverflowTarget>,
    },
    Inboxed {
        code: String,
        reason: String,
    },
}

#[derive(Clone, Debug)]
struct OverflowTarget {
    card_rel: String,
    card_path: PathBuf,
    source_doc: String,
    handoff_type: String,
    card_limit: usize,
}

// ---------------------------------------------------------------------------
// Sanitized git helpers (worktree sweep + fail-closed tracked-file check)
// ---------------------------------------------------------------------------

fn git_command(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(dir);
    cmd.args(["-c", "core.fsmonitor=false"]);
    for key in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
    ] {
        cmd.env_remove(key);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

fn git_toplevel(dir: &Path) -> Option<PathBuf> {
    let out = git_command(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| fsio::resolve(Path::new(trimmed)))
}

fn linked_worktrees(root: &Path) -> Vec<PathBuf> {
    let Some(top) = git_toplevel(root) else {
        return Vec::new();
    };
    let Ok(out) = git_command(&top)
        .args(["worktree", "list", "--porcelain", "-z"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut results = Vec::new();
    for record in out.stdout.split(|&b| b == 0) {
        if let Some(rest) = record.strip_prefix(b"worktree ") {
            if let Ok(path_str) = std::str::from_utf8(rest) {
                let candidate = fsio::resolve(Path::new(path_str));
                if candidate != top && candidate.is_dir() && !results.contains(&candidate) {
                    results.push(candidate);
                }
            }
        }
    }
    results
}

fn contained_inbox(worktree: &Path, rel: &str) -> Option<PathBuf> {
    let mut cur = worktree.to_path_buf();
    for part in rel.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if part == ".." {
            return None;
        }
        cur.push(part);
        if fsio::is_symlink(&cur) {
            return None;
        }
    }
    cur.is_dir().then(|| fsio::resolve(&cur))
}

fn git_ancestors(dir: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut cur = Some(dir);
    while let Some(p) = cur {
        let dot_git = p.join(".git");
        if dot_git.exists() || fsio::is_symlink(&dot_git) {
            roots.push(p.to_path_buf());
        }
        cur = p.parent();
    }
    roots
}

struct TrackedIndex {
    names: BTreeSet<String>,
    lower_names: BTreeSet<String>,
    #[cfg(unix)]
    inodes: BTreeSet<(u64, u64)>,
}

impl TrackedIndex {
    fn new() -> Self {
        Self {
            names: BTreeSet::new(),
            lower_names: BTreeSet::new(),
            #[cfg(unix)]
            inodes: BTreeSet::new(),
        }
    }

    fn contains(&self, path: &Path) -> bool {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return true;
        };
        if self.names.contains(name) || self.lower_names.contains(&name.to_ascii_lowercase()) {
            return true;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = fs::symlink_metadata(path) {
                if self.inodes.contains(&(meta.dev(), meta.ino())) {
                    return true;
                }
            }
        }
        false
    }
}

/// Return tracked file identities inside `directory` across every enclosing Git
/// repository (including nested repos), `Some(empty)` if not in any git repo,
/// or `None` if inside a git repo and git cannot verify tracking (fail-closed!).
fn git_tracked_names(directory: &Path) -> Option<TrackedIndex> {
    let resolved_dir = fsio::resolve(directory);
    let ancestors = git_ancestors(&resolved_dir);
    if ancestors.is_empty() {
        return Some(TrackedIndex::new());
    }
    let mut tracked = TrackedIndex::new();
    for ancestor in ancestors {
        let top = git_toplevel(&ancestor)?;
        let rel_dir = resolved_dir.strip_prefix(&top).ok()?;
        let rel_arg = if rel_dir.as_os_str().is_empty() {
            ".".to_string()
        } else {
            rel_dir.to_string_lossy().replace('\\', "/")
        };
        let out = git_command(&top)
            .args(["ls-files", "-z", "--", &rel_arg])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        for entry in out.stdout.split(|&b| b == 0) {
            if entry.is_empty() {
                continue;
            }
            let Ok(rel_str) = std::str::from_utf8(entry) else {
                return None;
            };
            let full = top.join(rel_str);
            if full.parent() == Some(resolved_dir.as_path()) {
                if let Some(name) = full.file_name().and_then(|n| n.to_str()) {
                    tracked.names.insert(name.to_string());
                    tracked.lower_names.insert(name.to_ascii_lowercase());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(meta) = fs::symlink_metadata(&full) {
                        tracked.inodes.insert((meta.dev(), meta.ino()));
                    }
                }
            }
        }
    }
    Some(tracked)
}

fn is_file_tracked(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return true;
    };
    match git_tracked_names(parent) {
        Some(index) => index.contains(path),
        None => true, // fail closed
    }
}

// ---------------------------------------------------------------------------
// Inbox resolution
// ---------------------------------------------------------------------------

fn handoff_source_inboxes(target: &Path) -> std::result::Result<Vec<(PathBuf, String)>, String> {
    let sources_path = target.join(SOURCES_REL);
    if !sources_path.is_file() {
        if fsio::is_symlink(&sources_path) || sources_path.exists() {
            return Err(format!(
                "invalid handoff source config {}: not a regular file",
                sources_path.display()
            ));
        }
        return Ok(Vec::new());
    }
    let watched = load_sources(target, &sources_path).map_err(|e| {
        format!(
            "invalid handoff source config {}: {e}",
            sources_path.display()
        )
    })?;
    Ok(watched.into_iter().map(|w| (w.root, w.inbox)).collect())
}

fn resolve_inbox_paths(target: &Path) -> std::result::Result<Vec<PathBuf>, String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut declared: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();

    let mut add_path = |path: PathBuf| {
        if !path.is_dir() {
            return;
        }
        let resolved = fsio::resolve(&path);
        let key = resolved.to_string_lossy().into_owned();
        if seen.insert(key) {
            paths.push(resolved);
        }
    };

    let selected = selection_writer_inbox_rels(target).map_err(|e| e.to_string())?;
    for rel in selected {
        declared
            .entry(target.to_path_buf())
            .or_default()
            .push(rel.clone());
        add_path(target.join(&rel));
    }
    for (root, rel) in handoff_source_inboxes(target)? {
        declared.entry(root.clone()).or_default().push(rel.clone());
        add_path(root.join(&rel));
    }

    for (root, rels) in &declared {
        let Some(top) = git_toplevel(root) else {
            continue;
        };
        let prefix = root
            .strip_prefix(&top)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        for worktree in linked_worktrees(root) {
            let mut unique_rels = Vec::new();
            for rel in rels {
                if !unique_rels.contains(rel) {
                    unique_rels.push(rel.clone());
                }
            }
            for rel in unique_rels {
                let combined = if prefix.is_empty() {
                    rel
                } else {
                    format!("{prefix}/{rel}")
                };
                if let Some(inbox) = contained_inbox(&worktree, &combined) {
                    add_path(inbox);
                }
            }
        }
    }
    Ok(paths)
}

fn list_handoffs(handoffs_dir: &Path) -> std::io::Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let tracked = git_tracked_names(handoffs_dir);
    let mut entries: Vec<PathBuf> = fs::read_dir(handoffs_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_handoff_filename)
                && (p.is_file() || fsio::is_symlink(p))
        })
        .collect();
    entries.sort();
    let mut runnable = Vec::new();
    let mut skipped_tracked = Vec::new();
    for path in entries {
        let is_tracked = match &tracked {
            Some(index) => index.contains(&path),
            None => true,
        };
        if is_tracked {
            skipped_tracked.push(path);
        } else {
            runnable.push(path);
        }
    }
    Ok((runnable, skipped_tracked))
}

// ---------------------------------------------------------------------------
// Text / frontmatter / fingerprint / overflow helpers
// ---------------------------------------------------------------------------

fn safe_text(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_control() {
                format!("\\x{:02x}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn summary_line(verb: &str, name: &str, code: &str, meta: &str) -> String {
    let c = if code.is_empty() {
        "unclassified"
    } else {
        code
    };
    format!("{verb:<10} {}  [{c}]{meta}", safe_text(name))
}

fn normalize_for_dedupe(text: &str) -> String {
    py_splitlines(text)
        .into_iter()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn first_meaningful_line(text: &str) -> Option<String> {
    py_splitlines(text)
        .into_iter()
        .map(|l| py_trim(l).to_string())
        .find(|l| !l.is_empty())
}

fn content_fingerprint(card_text: &str) -> String {
    let body = strip_frontmatter(card_text);
    let normalized = normalize_for_dedupe(&body).to_ascii_lowercase();
    sha256_hex(normalized.as_bytes())[..16].to_string()
}

fn identity_migration_fields(text: &str) -> Vec<String> {
    let Some(fields) = super::rules::frontmatter_lines(text.trim_start()) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for (k, _) in fields {
        let lower = k.trim_matches(['"', '\'']).to_ascii_lowercase();
        if IDENTITY_MIGRATION_KEYS.contains(&lower.as_str()) && !found.contains(&lower) {
            found.push(lower);
        }
    }
    found
}

fn insert_frontmatter_fields(card: &str, fields: &[(&str, String)]) -> String {
    let lines: Vec<&str> = card.split_inclusive('\n').collect();
    if lines.is_empty() || py_trim(lines[0]) != "---" {
        return card.to_string();
    }
    let Some(close_idx) = (1..lines.len()).find(|&i| py_trim(lines[i]) == "---") else {
        return card.to_string();
    };
    let mut existing_keys = BTreeSet::new();
    for line in &lines[1..close_idx] {
        if let Some((k, _)) = line.split_once(':') {
            existing_keys.insert(py_trim(k).to_ascii_lowercase());
        }
    }
    let mut out = String::with_capacity(card.len() + 128);
    for line in &lines[..close_idx] {
        out.push_str(line);
    }
    for (k, v) in fields {
        if !existing_keys.contains(&k.to_ascii_lowercase()) {
            out.push_str(&format!("{k}: {v}\n"));
        }
    }
    for line in &lines[close_idx..] {
        out.push_str(line);
    }
    out
}

fn mark_unreviewed(card: &str, unstamped: bool) -> String {
    let lines: Vec<&str> = card.split_inclusive('\n').collect();
    if lines.is_empty() || py_trim(lines[0]) != "---" {
        return card.to_string();
    }
    let Some(close_idx) = (1..lines.len()).find(|&i| py_trim(lines[i]) == "---") else {
        return card.to_string();
    };
    let mut kept = vec![lines[0]];
    let mut dropped_indent: Option<usize> = None;
    for &line in &lines[1..close_idx] {
        let indent = line.len() - line.trim_start().len();
        if let Some((k, _)) = line.split_once(':') {
            let name = py_trim(k).trim_matches(['"', '\'']).to_ascii_lowercase();
            let replaced = REPLACED_POLICY_METADATA.contains(&name.as_str())
                || (name == "origin" && indent == 0);
            if replaced {
                dropped_indent = Some(indent);
                continue;
            }
        }
        if let Some(di) = dropped_indent {
            if indent > di || line.trim_start().starts_with("- ") {
                continue;
            }
        }
        if !py_trim(line).is_empty() && !line.trim_start().starts_with('#') {
            dropped_indent = None;
        }
        kept.push(line);
    }
    let mut rebuilt = String::new();
    for line in kept {
        rebuilt.push_str(line);
    }
    for line in &lines[close_idx..] {
        rebuilt.push_str(line);
    }
    let today = pytime::iso_offset_from_seconds(pytime::now_seconds())[..10].to_string();
    let mut fields = vec![
        ("trust", "agent-unreviewed".to_string()),
        ("auto_filed", today),
    ];
    if unstamped {
        fields.push(("origin", "unstamped".to_string()));
    }
    insert_frontmatter_fields(&rebuilt, &fields)
}

fn replace_frontmatter_field(text: &str, key: &str, value: &str) -> String {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let Some(first) = lines.first() else {
        return text.to_string();
    };
    if first.trim_end_matches(&['\r', '\n'][..]) != "---" {
        return text.to_string();
    }
    let Some(close_idx) = lines
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, l)| l.trim_end_matches(&['\r', '\n'][..]) == "---")
        .map(|(i, _)| i)
    else {
        return text.to_string();
    };
    let mut out = String::with_capacity(text.len() + value.len() + 8);
    let mut replaced = false;
    out.push_str(lines[0]);
    for line in &lines[1..close_idx] {
        if !replaced
            && !line.starts_with(' ')
            && !line.starts_with('\t')
            && line
                .split_once(':')
                .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(key))
        {
            out.push_str(&format!("{key}: {value}\n"));
            replaced = true;
        } else {
            out.push_str(line);
        }
    }
    if !replaced {
        out.push_str(&format!("{key}: {value}\n"));
    }
    for line in &lines[close_idx..] {
        out.push_str(line);
    }
    out
}

fn build_promoted_card(card_rel: &str, content: &str, existing: Option<&str>) -> String {
    let mut text = format!("{}\n", content.trim());
    let preserved_id = existing.and_then(frontmatter_card_id);
    let card_id = preserved_id
        .clone()
        .or_else(|| frontmatter_card_id(&text))
        .unwrap_or_else(|| derive_card_id(card_rel));
    if preserved_id.is_some() {
        text = replace_frontmatter_field(&text, "id", &card_id);
    }
    let fp = content_fingerprint(&text);
    text = insert_frontmatter_fields(&text, &[("id", card_id), ("fingerprint", fp)]);
    text
}

fn tokenize_words(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .map(|w| w.to_ascii_lowercase())
        .filter(|w| w.len() >= 3)
        .collect()
}

fn collect_card_markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        if fsio::is_symlink(&path) {
            continue;
        }
        if path.is_dir() {
            collect_card_markdown_files(&path, out);
        } else if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("md") {
            out.push(path);
        }
    }
}

/// Check existing cards under `<owner>/memory/cards/` (recursively) for exact
/// fingerprint match (reinforcement) or high word-overlap near-duplicate (review hold).
fn find_existing_card_match(owner: &Path, candidate_content: &str) -> Option<(PathBuf, bool)> {
    let cards_dir = owner.join(CARDS_RELATIVE);
    if !cards_dir.is_dir() || fsio::is_symlink(&cards_dir) {
        return None;
    }
    let cand_fp = content_fingerprint(candidate_content);
    let cand_words = tokenize_words(&strip_frontmatter(candidate_content));
    let mut files = Vec::new();
    collect_card_markdown_files(&cards_dir, &mut files);
    let mut near_match: Option<PathBuf> = None;
    for path in files {
        let Ok(raw) = fsio::read_bounded(&path, fsio::MAX_CARD_BYTES) else {
            continue;
        };
        let text = fsio::decode_replace(&raw);
        if content_fingerprint(&text) == cand_fp {
            return Some((path, true)); // exact match
        }
        if near_match.is_none() && cand_words.len() >= 5 {
            let existing_words = tokenize_words(&strip_frontmatter(&text));
            if existing_words.len() >= 5 {
                let shared = cand_words.intersection(&existing_words).count();
                let union = cand_words.union(&existing_words).count();
                if union > 0 && (shared as f64 / union as f64) >= 0.72 {
                    near_match = Some(path);
                }
            }
        }
    }
    near_match.map(|p| (p, false))
}

// ---------------------------------------------------------------------------
// Instruction-overflow routing check
// ---------------------------------------------------------------------------

fn load_instructions_act_at(owner: &Path) -> (usize, usize, bool) {
    let cfg_path = owner.join(".brigade").join("memory-care.toml");
    if !cfg_path.is_file() {
        return (DEFAULT_ACT_AT_BYTES, DEFAULT_OVERFLOW_CARD_BYTES, false);
    }
    let Ok(raw) = fs::read_to_string(&cfg_path) else {
        return (DEFAULT_ACT_AT_BYTES, DEFAULT_OVERFLOW_CARD_BYTES, true);
    };
    let Ok(doc) = toml::from_str::<toml::Value>(raw.strip_prefix('\u{feff}').unwrap_or(&raw))
    else {
        return (DEFAULT_ACT_AT_BYTES, DEFAULT_OVERFLOW_CARD_BYTES, true);
    };
    let Some(inst) = doc.get("instructions") else {
        return (DEFAULT_ACT_AT_BYTES, DEFAULT_OVERFLOW_CARD_BYTES, false);
    };
    let Some(tbl) = inst.as_table() else {
        return (DEFAULT_ACT_AT_BYTES, DEFAULT_OVERFLOW_CARD_BYTES, true);
    };
    let act_at = tbl
        .get("act_at_bytes")
        .and_then(toml::Value::as_integer)
        .filter(|&n| n > 0)
        .map(|n| n as usize)
        .unwrap_or(DEFAULT_ACT_AT_BYTES);
    let max_card = tbl
        .get("max_card_bytes")
        .and_then(toml::Value::as_integer)
        .filter(|&n| n > 0)
        .map(|n| (n as usize).min(INSPECTION_CEILING))
        .unwrap_or(DEFAULT_OVERFLOW_CARD_BYTES);
    (act_at, max_card, false)
}

fn is_instruction_file(document: &str) -> bool {
    matches!(document, "USER.md" | "TOOLS.md" | "AGENTS.md" | "CLAUDE.md")
}

fn handoff_type_from_sections(sections: &BTreeMap<String, String>) -> String {
    let raw = sections.get("type").map(String::as_str).unwrap_or("");
    let first = py_splitlines(raw)
        .first()
        .map(|l| py_trim(l).to_ascii_lowercase())
        .unwrap_or_default();
    if HANDOFF_TYPES.contains(&first.as_str()) {
        first
    } else {
        "project-context".to_string()
    }
}

fn instruction_file_key(document: &str) -> String {
    document
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

fn check_instruction_overflow(
    owner: &Path,
    document: &str,
    content: &str,
    sections: &BTreeMap<String, String>,
) -> Option<OverflowTarget> {
    if !is_instruction_file(document) {
        return None;
    }
    let (act_at, max_card, config_invalid) = load_instructions_act_at(owner);
    let dest = owner.join(document);
    let symlinked = fsio::is_symlink(&dest);
    let current_size = fs::metadata(&dest).map(|m| m.len() as usize).unwrap_or(0);
    let add_bytes = content.trim().len() + 3;
    let over_act_at = current_size + add_bytes > act_at;
    if !symlinked && !config_invalid && !over_act_at {
        return None;
    }
    let htype = handoff_type_from_sections(sections);
    let fkey = instruction_file_key(document);
    let card_name = format!("{fkey}--overflow-{htype}.md");
    let card_rel = format!("{OVERFLOW_CARDS_REL}/{card_name}");
    let card_path = owner.join(&card_rel);
    Some(OverflowTarget {
        card_rel,
        card_path,
        source_doc: document.to_string(),
        handoff_type: htype,
        card_limit: max_card,
    })
}

// ---------------------------------------------------------------------------
// Decision logic
// ---------------------------------------------------------------------------

fn decide(
    sections: &BTreeMap<String, String>,
    owner: &Path,
    promote_cards: bool,
    route_documents: bool,
    card_ids: &mut CardIdIndex,
) -> DecisionKind {
    if sections.contains_key("memory proposal notification") {
        return DecisionKind::Inboxed {
            code: "proposal-notification".into(),
            reason: "memory proposal notification requires explicit digest-bound review/apply"
                .into(),
        };
    }
    if sections.contains_key("superseded preference") {
        return DecisionKind::Inboxed {
            code: "preference-replacement-review".into(),
            reason: "preference replacement requires explicit memory proposal review and apply"
                .into(),
        };
    }
    let stray: Vec<&String> = sections
        .keys()
        .filter(|k| !KNOWN_SECTIONS.contains(&k.as_str()))
        .collect();
    if !stray.is_empty() {
        return DecisionKind::Inboxed {
            code: "unknown-sections".into(),
            reason: format!(
                "unknown sections present ({}); the parser may have split content",
                stray.len()
            ),
        };
    }

    let action = sections
        .get("recommended memory action")
        .map(|s| py_trim(s).to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(action.as_str(), "create-card" | "update-card") && promote_cards {
        let card = sections
            .get("target card")
            .map(|s| py_trim(s))
            .unwrap_or("");
        let raw_content = sections
            .get("suggested card content")
            .map(String::as_str)
            .unwrap_or("");
        if !safe_card_name(card) {
            return DecisionKind::Inboxed {
                code: "unsafe-card-name".into(),
                reason: "target card name unsafe".into(),
            };
        }
        let content = match normalize_suggested_card_content(raw_content) {
            Ok(c) => c,
            Err(err) => {
                return DecisionKind::Inboxed {
                    code: "card-fence-error".into(),
                    reason: err.to_string(),
                };
            }
        };
        let structure = card_frontmatter_structure_problems(&content);
        if !structure.is_empty() {
            return DecisionKind::Inboxed {
                code: "card-frontmatter-invalid".into(),
                reason: structure.join("; "),
            };
        }
        let reserved = identity_migration_fields(&content);
        if !reserved.is_empty() {
            return DecisionKind::Inboxed {
                code: "identity-migration-fields".into(),
                reason: format!(
                    "identity migration metadata requires review: {}",
                    reserved.join(", ")
                ),
            };
        }
        let dest = owner.join(CARDS_RELATIVE).join(card);
        if [
            owner,
            &owner.join("memory"),
            &owner.join(CARDS_RELATIVE),
            &dest,
        ]
        .iter()
        .any(|p| fsio::is_symlink(p))
        {
            return DecisionKind::Inboxed {
                code: "card-destination-symlinked".into(),
                reason: "card destination is symlinked; requires review".into(),
            };
        }
        if dest.exists() {
            if !dest.is_file() {
                return DecisionKind::Inboxed {
                    code: "card-destination-not-regular".into(),
                    reason: "card destination is not a regular file; requires review".into(),
                };
            }
            match fsio::read_bounded(&dest, fsio::MAX_CARD_BYTES) {
                Ok(raw) => {
                    let existing_text = fsio::decode_replace(&raw);
                    let governed = identity_migration_fields(&existing_text);
                    if !governed.is_empty() {
                        return DecisionKind::Inboxed {
                            code: "governed-card-migration".into(),
                            reason: format!(
                                "governed card identity migration requires review: {}",
                                governed.join(", ")
                            ),
                        };
                    }
                }
                Err(_) => {
                    return DecisionKind::Inboxed {
                        code: "card-destination-unreadable".into(),
                        reason: "cannot safely inspect card destination; requires review".into(),
                    };
                }
            }
        }
        let expected_key = EXPECTED_SHA_SECTION.to_ascii_lowercase();
        let expected = sections
            .get(&expected_key)
            .map(|s| py_trim(s).to_ascii_lowercase())
            .unwrap_or_default();
        if action == "update-card" && !expected.is_empty() {
            if let Some(err) = expected_sha_format_problem(&expected) {
                return DecisionKind::Inboxed {
                    code: "expected-sha-invalid".into(),
                    reason: err,
                };
            }
            match read_card_bytes(owner, card) {
                Some(current) if sha_matches(&current, &expected) => {}
                _ => {
                    return DecisionKind::Inboxed {
                        code: "expected-sha-mismatch".into(),
                        reason: format!(
                            "update-card {EXPECTED_SHA_SECTION} does not match the current card"
                        ),
                    };
                }
            }
        }
        let sig = scan_untrusted(&content);
        if sig.flagged {
            return DecisionKind::Inboxed {
                code: "card-injection-signal".into(),
                reason: format!("injection signal in card content ({} marker(s))", sig.count),
            };
        }
        if action == "create-card" {
            if let Some((matched_path, is_exact)) = find_existing_card_match(owner, &content) {
                if is_exact {
                    let matched_name = matched_path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| card.to_string());
                    return DecisionKind::Reinforced {
                        dest: matched_path,
                        card_name: matched_name,
                    };
                }
                return DecisionKind::Inboxed {
                    code: "near-duplicate-card".into(),
                    reason: format!(
                        "matches existing card {}; requires review",
                        matched_path.display()
                    ),
                };
            }
            if !dest.exists() {
                let candidate_rel = format!("{CARDS_RELATIVE}/{card}");
                let built = build_promoted_card(&candidate_rel, &content, None);
                if let Some(collision) = card_id_collision_problem(card_ids, &built, card) {
                    return DecisionKind::Inboxed {
                        code: "card-id-collision".into(),
                        reason: collision,
                    };
                }
            }
        }
        return DecisionKind::Promoted {
            dest,
            card_name: card.to_string(),
            content,
            action,
        };
    }

    if action == "no-card" && route_documents {
        let document = sections
            .get("target document")
            .map(|s| py_trim(s))
            .unwrap_or("");
        let content = sections
            .get("suggested document content")
            .map(String::as_str)
            .unwrap_or("");
        if document.is_empty() {
            return DecisionKind::Inboxed {
                code: "missing-target-document".into(),
                reason: "no-card handoff missing target document".into(),
            };
        }
        if !safe_document_target(document) {
            return DecisionKind::Inboxed {
                code: "unsafe-target-document".into(),
                reason: "target document not in safe list".into(),
            };
        }
        let overflow = check_instruction_overflow(owner, document, content, sections);
        if overflow.is_none() {
            if let Some(problem) = document_destination_problem(document, Some(owner)) {
                return DecisionKind::Inboxed {
                    code: "document-destination-unsafe".into(),
                    reason: problem,
                };
            }
        }
        if py_trim(content).is_empty() {
            return DecisionKind::Inboxed {
                code: "empty-document-content".into(),
                reason: "empty document content".into(),
            };
        }
        if format!("\n{content}").contains("\n## ") {
            return DecisionKind::Inboxed {
                code: "document-has-headings".into(),
                reason: "document content contains `##` headings (would parse as new section)"
                    .into(),
            };
        }
        let dest = owner.join(document);
        let existing = if dest.is_file() && !fsio::is_symlink(&dest) {
            fsio::read_bounded(&dest, INSPECTION_CEILING as u64)
                .map(|b| fsio::decode_replace(&b))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let norm_suggested = normalize_for_dedupe(content);
        let dedupe_ov = overflow.clone().or_else(|| {
            if is_instruction_file(document) {
                let (_, max_card, _) = load_instructions_act_at(owner);
                let htype = handoff_type_from_sections(sections);
                let fkey = instruction_file_key(document);
                let card_name = format!("{fkey}--overflow-{htype}.md");
                let card_rel = format!("{OVERFLOW_CARDS_REL}/{card_name}");
                Some(OverflowTarget {
                    card_path: owner.join(&card_rel),
                    card_rel,
                    source_doc: document.to_string(),
                    handoff_type: htype,
                    card_limit: max_card,
                })
            } else {
                None
            }
        });
        if !norm_suggested.is_empty()
            && (normalize_for_dedupe(&existing).contains(&norm_suggested)
                || dedupe_ov
                    .as_ref()
                    .is_some_and(|ov| overflow_chain_contains(ov, &norm_suggested)))
        {
            return DecisionKind::Inboxed {
                code: "document-content-present".into(),
                reason: "document content already present in the target document".into(),
            };
        }
        if let Some(anchor) = first_meaningful_line(content) {
            if existing.contains(&anchor) {
                return DecisionKind::Inboxed {
                    code: "document-anchor-present".into(),
                    reason: "document anchor already present in the target document".into(),
                };
            }
        }
        let sig = scan_untrusted(content);
        if sig.flagged {
            return DecisionKind::Inboxed {
                code: "document-injection-signal".into(),
                reason: format!(
                    "injection signal in document content ({} marker(s))",
                    sig.count
                ),
            };
        }
        if let Some(ov) = &overflow {
            if let Some(problem) = document_destination_problem(&ov.card_rel, Some(owner)) {
                return DecisionKind::Inboxed {
                    code: "document-destination-unsafe".into(),
                    reason: problem,
                };
            }
            if ov.card_path.is_file() && !fsio::is_symlink(&ov.card_path) {
                if let Ok(raw) = fsio::read_bounded(&ov.card_path, INSPECTION_CEILING as u64) {
                    let existing_ov = fsio::decode_replace(&raw);
                    if !is_trusted_overflow_card(&existing_ov) {
                        return DecisionKind::Inboxed {
                            code: "overflow-card-untrusted".into(),
                            reason: "existing overflow card lacks required trust metadata".into(),
                        };
                    }
                }
            }
            let effective_limit = ov.card_limit.min(INSPECTION_CEILING);
            let rendered_len =
                new_overflow_card_text(ov, &ov.card_rel, "2000-01-01", content.trim()).len();
            if rendered_len > effective_limit {
                return DecisionKind::Inboxed {
                    code: "overflow-block-too-large".into(),
                    reason: "overflow block exceeds configured card limit".into(),
                };
            }
        }
        return DecisionKind::Routed {
            dest,
            content: content.to_string(),
            overflow_card: overflow,
        };
    }

    if action.is_empty() {
        DecisionKind::Inboxed {
            code: "missing-action".into(),
            reason: "handoff missing Recommended memory action".into(),
        }
    } else if matches!(action.as_str(), "create-card" | "update-card") {
        DecisionKind::Inboxed {
            code: "promote-cards-disabled".into(),
            reason: "card promotion not enabled (pass --promote-cards)".into(),
        }
    } else if action == "no-card" {
        DecisionKind::Inboxed {
            code: "route-documents-disabled".into(),
            reason: "document routing not enabled (pass --route-documents)".into(),
        }
    } else {
        DecisionKind::Inboxed {
            code: "unknown-action".into(),
            reason: format!("unrecognized memory action: {action}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Content policy gate for unknown/unstamped origins
// ---------------------------------------------------------------------------

fn is_emoji_base(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x00A9
            | 0x00AE
            | 0x203C
            | 0x2049
            | 0x2122
            | 0x2139
            | 0x2190..=0x21FF
            | 0x2300..=0x23FF
            | 0x24C2
            | 0x25A0..=0x25FF
            | 0x2600..=0x27BF
            | 0x2934..=0x2935
            | 0x2B00..=0x2BFF
            | 0x3030
            | 0x303D
            | 0x3297
            | 0x3299
            | 0x1F000..=0x1FAFF
    )
}

fn has_invisible_or_bidi_char(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    for (idx, &c) in chars.iter().enumerate() {
        if c == '\u{feff}' && idx == 0 {
            continue;
        }
        if matches!(c, '\u{fe0e}' | '\u{fe0f}') && idx > 0 {
            let prev = chars[idx - 1];
            if is_emoji_base(prev) {
                continue;
            }
            if c == '\u{fe0f}'
                && matches!(prev, '#' | '*' | '0'..='9')
                && chars.get(idx + 1) == Some(&'\u{20e3}')
            {
                continue;
            }
        }
        let cp = c as u32;
        if matches!(
            cp,
            0x00AD
                | 0x034F
                | 0x061C
                | 0x115F..=0x1160
                | 0x17B4..=0x17B5
                | 0x180B..=0x180F
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x206F
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF0..=0xFFFB
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0000..=0xE0FFF
        ) {
            return true;
        }
    }
    false
}

fn memory_rules_regexes() -> &'static Vec<Regex> {
    static RULES: OnceLock<Vec<Regex>> = OnceLock::new();
    RULES.get_or_init(|| {
        let mut compiled = Vec::new();
        let raw = include_str!("../../../../src/brigade/guard/memory-rules.json");
        if let Ok(bundle) = serde_json::from_str::<Value>(raw) {
            for group in ["injections", "rules"] {
                if let Some(items) = bundle.get(group).and_then(|v| v.as_array()) {
                    for item in items {
                        let Some(pat) = item.get("pattern").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        let flags = item.get("flags").and_then(|v| v.as_u64()).unwrap_or(0);
                        let mut prefix = String::new();
                        if flags & 2 != 0 {
                            prefix.push_str("(?i)");
                        }
                        if flags & 8 != 0 {
                            prefix.push_str("(?m)");
                        }
                        if flags & 32 != 0 {
                            prefix.push_str("(?s)");
                        }
                        if let Ok(re) = Regex::new(&format!("{prefix}{pat}")) {
                            compiled.push(re);
                        }
                    }
                }
            }
        }
        // Lookaround-free equivalents for bundle rules the `regex` crate cannot compile.
        for pat in [
            r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
            r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-(?:live|test|proj|ant)-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}\b|(?-i:ASIA[A-Z0-9]{16}\b)|xox[baprs]-[A-Za-z0-9-]{8,}|(?-i:AIza[0-9A-Za-z_-]{30,})|glpat-[A-Za-z0-9_-]{16,})",
            r"(?i)(?:^|[^\w.-])localhost(?:$|[^\w.-])",
            r"(?i)(?:^|[^\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:local|internal|lan|corp|home|intranet|localdomain)(?:$|[^\w.-])",
            r"(?:^|[^\w.-])/(?:home|Users)/[A-Za-z0-9_-][A-Za-z0-9._-]*",
            r"(?:^|[^\w.-])/root/[A-Za-z0-9._@+-]+",
            r"(?i)\b[A-Z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)[A-Za-z0-9._-]+",
            r"(?i)\b[A-Z0-9._%+-]{1,256}@[A-Z0-9.-]{1,256}\.[A-Z]{2,63}\b",
            r"(?i)(?:^|\W)(?:\+1[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|\(\d{3}\)\s*\d{3}[\s.-]?\d{4}|\d{3}[\s.-]\d{3}[\s.-]\d{4}|(?:phone|tel|call)[\s:]+\+?1?[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4})(?:$|\W)",
            r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}",
        ] {
            if let Ok(re) = Regex::new(pat) {
                compiled.push(re);
            }
        }
        compiled
    })
}

fn has_api_key_assignment(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:api[_-]?key|token|secret)\s*[:=]\s*(['\x22]?)([A-Za-z0-9._~+/=-]{20,})(['\x22]?)",
        )
        .expect("api key assignment regex")
    });
    for cap in re.captures_iter(text) {
        let open_q = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let close_q = cap.get(3).map(|m| m.as_str()).unwrap_or("");
        let Some(raw_val) = cap.get(2).map(|m| m.as_str()) else {
            continue;
        };
        if !open_q.is_empty() {
            if close_q == open_q || raw_val.len() >= 4097 {
                return true;
            }
            continue;
        }
        let val = raw_val.to_ascii_lowercase();
        let is_unquoted_lookup = val == "process.env"
            || val == "undefined"
            || val == "null"
            || val == "none"
            || val.starts_with("process.env.")
            || val.starts_with("os.environ")
            || val.starts_with("os.getenv")
            || val.starts_with("config.")
            || val.starts_with("cfg.")
            || val.starts_with("settings.")
            || val.starts_with("env.");
        if is_unquoted_lookup
            && val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
        {
            continue;
        }
        if raw_val.len() >= 4097 || raw_val.bytes().any(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    false
}

fn fold_fullwidth(text: &str) -> String {
    text.chars()
        .map(|c| match c as u32 {
            0xFF01..=0xFF5E => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
            0x3000 => ' ',
            _ => c,
        })
        .collect()
}

fn content_policy_part_flagged(part: &str) -> bool {
    if has_invisible_or_bidi_char(part) || scan_untrusted(part).flagged {
        return true;
    }
    let folded = fold_fullwidth(part);
    let nfkc: String = part.nfkc().collect();
    let rules = memory_rules_regexes();
    for candidate in [part, folded.as_str(), nfkc.as_str()] {
        if rules.iter().any(|re| re.is_match(candidate)) || has_api_key_assignment(candidate) {
            return true;
        }
    }
    scan_untrusted(&folded).flagged || scan_untrusted(&nfkc).flagged
}

fn content_policy_check(
    sections: &BTreeMap<String, String>,
    snapshot: &[u8],
    owner: &Path,
    promote_cards: bool,
    unstamped: bool,
    card_ids: &mut CardIdIndex,
) -> DecisionKind {
    let Ok(raw_text) = std::str::from_utf8(snapshot) else {
        return DecisionKind::Inboxed {
            code: "content-policy-error".into(),
            reason: "handoff is not valid UTF-8".into(),
        };
    };
    let text = raw_text.replace("\r\n", "\n");
    if text.chars().any(|c| {
        matches!(
            c,
            '\r' | '\x0b' | '\x0c' | '\x1c'..='\x1e' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        )
    }) {
        return DecisionKind::Inboxed {
            code: "handoff-line-boundary".into(),
            reason: "unsupported line boundary character".into(),
        };
    }
    let decision = decide(sections, owner, promote_cards, false, card_ids);
    match &decision {
        DecisionKind::Promoted {
            card_name, action, ..
        } => {
            let existing = read_card_bytes(owner, card_name);
            if action == "create-card" && existing.is_some() {
                return DecisionKind::Inboxed {
                    code: "card-name-occupied".into(),
                    reason: "target card already exists".into(),
                };
            }
            if action == "update-card" {
                let expected = sections
                    .get(&EXPECTED_SHA_SECTION.to_ascii_lowercase())
                    .map(|s| py_trim(s).to_ascii_lowercase())
                    .unwrap_or_default();
                if expected.is_empty() {
                    return DecisionKind::Inboxed {
                        code: "expected-sha-required".into(),
                        reason: "update-card requires Expected card SHA256".into(),
                    };
                }
                if expected_sha_format_problem(&expected).is_some() {
                    return DecisionKind::Inboxed {
                        code: "expected-sha-invalid".into(),
                        reason: "Expected card SHA256 is invalid".into(),
                    };
                }
                if existing
                    .as_deref()
                    .is_none_or(|b| !sha_matches(b, &expected))
                {
                    return DecisionKind::Inboxed {
                        code: "expected-sha-mismatch".into(),
                        reason: "Expected card SHA256 does not match current card".into(),
                    };
                }
            }
            if content_policy_part_flagged(&text)
                || sections
                    .values()
                    .any(|body| content_policy_part_flagged(body))
            {
                return DecisionKind::Inboxed {
                    code: "handoff-content-signal".into(),
                    reason: "handoff carries sensitive or untrusted content signals".into(),
                };
            }
            if let DecisionKind::Promoted { content, .. } = &decision {
                let card_rel = format!("{CARDS_RELATIVE}/{card_name}");
                let existing_str = existing.as_deref().map(fsio::decode_replace);
                let built = mark_unreviewed(
                    &build_promoted_card(&card_rel, content, existing_str.as_deref()),
                    unstamped,
                );
                let max_card_bytes = load_max_card_bytes(owner);
                if built.len() > max_card_bytes {
                    return DecisionKind::Inboxed {
                        code: "card-budget-exceeded".into(),
                        reason: format!(
                            "card exceeds max_card_bytes ({} > {max_card_bytes})",
                            built.len()
                        ),
                    };
                }
            }
            decision
        }
        DecisionKind::Reinforced { .. } => {
            if content_policy_part_flagged(&text)
                || sections
                    .values()
                    .any(|body| content_policy_part_flagged(body))
            {
                return DecisionKind::Inboxed {
                    code: "handoff-content-signal".into(),
                    reason: "handoff carries sensitive or untrusted content signals".into(),
                };
            }
            DecisionKind::Inboxed {
                code: "duplicate-card-content".into(),
                reason: "duplicate card content held for review".into(),
            }
        }
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------
// Publication & archiving helpers
// ---------------------------------------------------------------------------

fn utc_compact_stamp() -> String {
    let iso = pytime::iso_offset_from_seconds(pytime::now_seconds());
    // "YYYY-MM-DDTHH:MM:SS+00:00" -> "YYYYMMDDTHHMMSSZ" (no fractional seconds)
    let base = iso.strip_suffix("+00:00").unwrap_or(&iso);
    let mut compact: String = base.chars().filter(|c| *c != '-' && *c != ':').collect();
    compact.push('Z');
    compact
}

fn write_review_draft(inbox_dir: &Path, base: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    fs::create_dir_all(inbox_dir)?;
    for index in 0..MAX_DRAFT_SUFFIX {
        let name = if index == 0 {
            format!("{base}.md")
        } else {
            format!("{base}-{index}.md")
        };
        let dest = inbox_dir.join(&name);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&dest) {
            Ok(mut file) => {
                file.write_all(bytes)?;
                file.sync_all()?;
                return Ok(dest);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::other(format!(
        "no free review draft name for {base}"
    )))
}

fn has_symlinked_ancestors(anchor: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(anchor) else {
        return false;
    };
    let mut cur = anchor.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if fsio::is_symlink(&cur) {
            return true;
        }
    }
    false
}

fn safe_move_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    if fsio::is_symlink(src) || fsio::is_symlink(dst) {
        return Err(std::io::Error::other("refusing to move symlinked file"));
    }
    #[cfg(unix)]
    let move_res = match fs::hard_link(src, dst) {
        Ok(()) => match fs::remove_file(src) {
            Ok(()) => Ok(()),
            Err(err) => {
                let _ = fs::remove_file(dst);
                Err(err)
            }
        },
        Err(err) => Err(err),
    };
    #[cfg(not(unix))]
    let move_res = if dst.exists() {
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "destination already exists",
        ))
    } else {
        fs::rename(src, dst)
    };
    match move_res {
        Ok(()) => Ok(()),
        Err(err) => {
            #[cfg(unix)]
            let is_exdev = err.raw_os_error() == Some(libc::EXDEV);
            #[cfg(not(unix))]
            let is_exdev = false;
            if !is_exdev {
                return Err(err);
            }
            let mut src_opts = OpenOptions::new();
            src_opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                src_opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut reader = src_opts.open(src)?;
            if !reader.metadata()?.file_type().is_file() {
                return Err(std::io::Error::other("source is not a regular file"));
            }
            let mut dst_opts = OpenOptions::new();
            dst_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                dst_opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
            }
            let mut writer = dst_opts.open(dst)?;
            if let Err(copy_err) = std::io::copy(&mut reader, &mut writer) {
                let _ = fs::remove_file(dst);
                return Err(copy_err);
            }
            writer.sync_all()?;
            drop(writer);
            fs::remove_file(src)?;
            Ok(())
        }
    }
}

fn write_raw_atomic_preserving_mode(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    let existing_mode = fs::symlink_metadata(path).ok().map(|m| {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o777
    });
    let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let tmp = parent.join(format!(".{stem}.tmp.{}", fsio::random_hex(6)?));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Let the OS apply the process umask when creating a brand-new file;
        // preserve the previous file's mode only when updating an existing file.
        opts.mode(existing_mode.unwrap_or(0o666));
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        if let Some(mode) = existing_mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn write_text_atomic_preserving_mode(path: &Path, text: &str) -> std::io::Result<()> {
    write_raw_atomic_preserving_mode(path, text.as_bytes())
}

fn archive_handoff(
    src: &Path,
    processed_dir: &Path,
    expected_sha: &str,
) -> std::io::Result<PathBuf> {
    if is_file_tracked(src) {
        return Err(std::io::Error::other("handoff became git-tracked"));
    }
    if fsio::is_symlink(processed_dir) {
        return Err(std::io::Error::other("processed directory is a symlink"));
    }
    let current = origin::read_handoff(src, INSPECTION_CEILING, false)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    if sha256_hex(&current) != expected_sha {
        return Err(std::io::Error::other("handoff changed before archive"));
    }
    fs::create_dir_all(processed_dir)?;
    if fsio::is_symlink(processed_dir) {
        return Err(std::io::Error::other("processed directory is a symlink"));
    }
    let fname = src
        .file_name()
        .ok_or_else(|| std::io::Error::other("missing handoff filename"))?;
    let mut dest = processed_dir.join(fname);
    if dest.exists() || fsio::is_symlink(&dest) {
        let stem = src
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stamp = pytime::compact_stamp_from_seconds(pytime::now_seconds());
        let mut candidate = processed_dir.join(format!("{stem}-{stamp}.md"));
        let mut idx = 2usize;
        while candidate.exists() || fsio::is_symlink(&candidate) {
            candidate = processed_dir.join(format!("{stem}-{stamp}-{idx}.md"));
            idx += 1;
        }
        dest = candidate;
    }
    safe_move_file(src, &dest)?;
    Ok(dest)
}

enum QuarantineOutcome {
    Quarantined,
    Tracked,
}

fn quarantine_oversized(
    owner: &Path,
    source: &Path,
    inbox_dir: &Path,
    src: &Path,
    size: u64,
    promote_cards: bool,
    route_documents: bool,
) -> std::io::Result<QuarantineOutcome> {
    if is_file_tracked(src) {
        return Ok(QuarantineOutcome::Tracked);
    }
    let held_parent = owner.join(".brigade").join("handoffs").join("held");
    if has_symlinked_ancestors(owner, &held_parent) {
        return Err(std::io::Error::other(
            "held directory ancestor is a symlink",
        ));
    }
    let token = fsio::random_hex(8)?;
    let held_dir = held_parent.join(&token);
    fs::create_dir_all(&held_dir)?;
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "handoff.md".to_string());
    let held_path = held_dir.join(&name);
    safe_move_file(src, &held_path)?;
    origin::remove_stamp(&origin::stamp_path(source, src));
    let meta = json!({
        "reason": "handoff-too-large",
        "size": size,
        "limit": INSPECTION_CEILING,
        "held_path": held_path.to_string_lossy(),
        "original_name": name,
    });
    let routed_at = utc_compact_stamp();
    let note = format!(
        "<!-- routed from {}\n     reason: handoff-too-large\n     routed-at: {routed_at}\n     retry-flags: promote={promote_cards} route={route_documents} -->\n\n\
         This handoff exceeded the automatic inspection limit ({size} > {INSPECTION_CEILING} bytes) \
         and was quarantined for manual review.\n\n```json\n{}\n```\n",
        safe_text(&name),
        pyjson::dumps(&meta, Style::Indent2)
    );
    let stamp = pytime::compact_stamp_from_seconds(pytime::now_seconds());
    let stem = src
        .file_stem()
        .map(|s| super::draft::slugify(&s.to_string_lossy()))
        .unwrap_or_else(|| "oversized".into());
    write_review_draft(inbox_dir, &format!("{stamp}-{stem}"), note.as_bytes())?;
    Ok(QuarantineOutcome::Quarantined)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn prepare_policy_undo_journal(
    owner: &Path,
    dest: &Path,
    card_rel: &str,
    before: Option<&[u8]>,
    after: &[u8],
    unstamped: bool,
) -> std::io::Result<(PathBuf, Value)> {
    let journal_root = owner.join(".brigade").join("memory-care").join("journal");
    if has_symlinked_ancestors(owner, &journal_root) {
        return Err(std::io::Error::other(
            "memory-care journal path is a symlink",
        ));
    }
    let decision_id = format!("{}-inbox-{}", utc_compact_stamp(), fsio::random_hex(4)?);
    let decision_dir = journal_root.join(&decision_id);
    let before_dir = decision_dir.join("before");
    fs::create_dir_all(&before_dir)?;
    if let Some(prev) = before {
        write_private_bytes(&before_dir.join("0.bin"), prev)?;
    }
    let mut after_map = serde_json::Map::new();
    after_map.insert(card_rel.to_string(), Value::String(sha256_hex(after)));
    #[cfg(unix)]
    let mode: u32 = if before.is_some() {
        fs::symlink_metadata(dest)
            .ok()
            .map(|m| {
                use std::os::unix::fs::PermissionsExt;
                m.permissions().mode() & 0o777
            })
            .unwrap_or(0o644)
    } else {
        0o644
    };
    #[cfg(not(unix))]
    let mode: u32 = 0o644;
    let mut modes_map = serde_json::Map::new();
    modes_map.insert(card_rel.to_string(), Value::from(mode));
    let pending = json!({
        "decision": "content-policy",
        "unstamped": unstamped,
        "decision_id": decision_id,
        "kind": "inbox",
        "reason": "card-promoted",
        "card_id": Value::Null,
        "created_at": pytime::utc_now_iso_z(),
        "paths": [card_rel],
        "after_sha256": Value::Object(after_map),
        "hub": Value::Null,
        "undoes": Value::Null,
        "undone_by": Value::Null,
        "status": "prepared",
        "phase": "prepared",
        "before_absent": [before.is_none()],
        "prepared_paths": [card_rel],
        "modes": Value::Object(modes_map),
        "after_bytes": [base64_encode(after)],
    });
    let pending_json = format!("{}\n", pyjson::dumps(&pending, Style::Indent2));
    write_private_bytes(&decision_dir.join("decision.json"), pending_json.as_bytes())?;
    let mut committed = pending;
    committed["status"] = Value::String("committed".into());
    committed["phase"] = Value::String("committed".into());
    Ok((decision_dir, committed))
}

fn commit_policy_undo_journal(decision_dir: &Path, record: &Value) -> std::io::Result<()> {
    let decision_json = format!("{}\n", pyjson::dumps(record, Style::Indent2));
    write_private_bytes(
        &decision_dir.join("decision.json"),
        decision_json.as_bytes(),
    )
}

fn write_private_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let tmp = parent.join(format!(".{stem}.tmp.{}", fsio::random_hex(6)?));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

enum LockedWriteError {
    ClaimRefused,
    Io,
}

impl From<std::io::Error> for LockedWriteError {
    fn from(_err: std::io::Error) -> Self {
        Self::Io
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_promoted_card(
    owner: &Path,
    dest: &Path,
    card_name: &str,
    content: &str,
    action: &str,
    expected_sha: Option<&str>,
    mark_policy: Option<bool>,
    stamp: Option<&origin::VerifiedStamp>,
    card_ids: &mut CardIdIndex,
) -> std::result::Result<(), LockedWriteError> {
    let lock_path = owner
        .join(".brigade")
        .join("memory")
        .join("proposals")
        .join("proposal.lock");
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _lock = fsio::FileLock::acquire(&lock_path, LOCK_TIMEOUT)?;
    if fsio::is_symlink(dest) || has_symlinked_ancestors(owner, dest) {
        return Err(std::io::Error::other("card destination is a symlink").into());
    }
    let existing_bytes = if dest.is_file() {
        Some(
            fsio::read_bounded(dest, fsio::MAX_CARD_BYTES)
                .map_err(|_| std::io::Error::other("existing card exceeds size limit"))?,
        )
    } else {
        None
    };
    if action == "update-card" {
        let Some(ref raw) = existing_bytes else {
            return Err(std::io::Error::other("target card disappeared before update").into());
        };
        if let Some(sha) = expected_sha {
            if !sha_matches(raw, sha) {
                return Err(std::io::Error::other("target card changed before update").into());
            }
        }
    } else if action == "create-card" && existing_bytes.is_some() {
        return Err(std::io::Error::other("target card already exists").into());
    }
    let existing = existing_bytes.as_deref().map(fsio::decode_replace);
    let card_rel = format!("{CARDS_RELATIVE}/{card_name}");
    let mut built = build_promoted_card(&card_rel, content, existing.as_deref());
    let prepared_journal = if let Some(unstamped) = mark_policy {
        built = mark_unreviewed(&built, unstamped);
        let max_card_bytes = load_max_card_bytes(owner);
        if built.len() > max_card_bytes {
            return Err(std::io::Error::other("card exceeds max_card_bytes").into());
        }
        Some(prepare_policy_undo_journal(
            owner,
            dest,
            &card_rel,
            existing_bytes.as_deref(),
            built.as_bytes(),
            unstamped,
        )?)
    } else {
        None
    };
    if !stamp.is_some_and(|s| s.claim()) {
        if let Some((ref dir, _)) = prepared_journal {
            let _ = fs::remove_dir_all(dir);
        }
        return Err(LockedWriteError::ClaimRefused);
    }
    if let Err(err) = write_text_atomic_preserving_mode(dest, &built) {
        if let Some((ref dir, _)) = prepared_journal {
            let _ = fs::remove_dir_all(dir);
        }
        return Err(err.into());
    }
    if let Some((ref dir, ref record)) = prepared_journal {
        if let Err(err) = commit_policy_undo_journal(dir, record) {
            if let Some(ref prev) = existing_bytes {
                let _ = write_raw_atomic_preserving_mode(dest, prev);
            } else {
                let _ = fs::remove_file(dest);
            }
            let _ = fs::remove_dir_all(dir);
            return Err(err.into());
        }
    }
    card_ids.register(&card_rel, &built);
    Ok(())
}

fn reinforce_card_metadata(
    owner: &Path,
    dest: &Path,
    evidence_val: &str,
    stamp: Option<&origin::VerifiedStamp>,
) -> std::result::Result<(), LockedWriteError> {
    let lock_path = owner
        .join(".brigade")
        .join("memory")
        .join("proposals")
        .join("proposal.lock");
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _lock = fsio::FileLock::acquire(&lock_path, LOCK_TIMEOUT)?;
    if fsio::is_symlink(dest) || has_symlinked_ancestors(owner, dest) || !dest.is_file() {
        return Err(std::io::Error::other("matched card is not a regular file").into());
    }
    let raw = fsio::read_bounded(dest, fsio::MAX_CARD_BYTES)
        .map_err(|_| std::io::Error::other("matched card exceeds size limit"))?;
    let existing = fsio::decode_replace(&raw);
    let today = pytime::iso_offset_from_seconds(pytime::now_seconds())[..10].to_string();
    let current_count: u64 = frontmatter_scalar(&existing, "reinforcements")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let next_count = current_count.saturating_add(1).to_string();
    let mut updated = replace_frontmatter_field(&existing, "last_reviewed", &today);
    updated = replace_frontmatter_field(&updated, "reinforcements", &next_count);
    updated = replace_frontmatter_field(&updated, "last_reinforced", &today);
    if !evidence_val.is_empty() && !has_frontmatter_key(&updated, "evidence") {
        updated = replace_frontmatter_field(&updated, "evidence", evidence_val);
    }
    if !stamp.is_some_and(|s| s.claim()) {
        return Err(LockedWriteError::ClaimRefused);
    }
    write_text_atomic_preserving_mode(dest, &updated)?;
    Ok(())
}

fn has_frontmatter_key(text: &str, key: &str) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    if lines.first().map(|l| l.trim()) != Some("---") {
        return false;
    }
    for line in lines.iter().skip(1) {
        if line.trim() == "---" {
            break;
        }
        if let Some((k, _)) = line.split_once(':') {
            if !line.starts_with(' ')
                && !line.starts_with('\t')
                && k.trim().eq_ignore_ascii_case(key)
            {
                return true;
            }
        }
    }
    false
}

fn frontmatter_scalar(text: &str, key: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.first().map(|l| l.trim()) != Some("---") {
        return None;
    }
    for line in lines.iter().skip(1) {
        if line.trim() == "---" {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(key) {
                let val = v.trim().trim_matches('"').trim_matches('\'');
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn load_max_card_bytes(owner: &Path) -> usize {
    const DEFAULT_MAX_CARD_BYTES: usize = 12_000;
    match crate::config::load_config(owner) {
        Ok(Some(cfg)) if cfg.max_card_bytes > 0 => {
            (cfg.max_card_bytes as usize).min(fsio::MAX_CARD_BYTES as usize)
        }
        _ => DEFAULT_MAX_CARD_BYTES,
    }
}

fn frontmatter_has_tag(text: &str, expected: &str) -> bool {
    if frontmatter_scalar(text, "tags").is_some_and(|raw| {
        let inner = raw.trim_start_matches('[').trim_end_matches(']');
        inner
            .split(',')
            .map(|t| t.trim().trim_matches('"').trim_matches('\''))
            .any(|t| t == expected)
    }) {
        return true;
    }
    let lines: Vec<&str> = text.lines().collect();
    if lines.first().map(|l| py_trim(l)) != Some("---") {
        return false;
    }
    let Some(end) = (1..lines.len()).find(|&i| py_trim(lines[i]) == "---") else {
        return false;
    };
    let mut in_tags = false;
    for line in &lines[1..end] {
        let trimmed = line.trim();
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_tags = trimmed
                .strip_prefix("tags:")
                .is_some_and(|rest| rest.trim().is_empty());
            continue;
        }
        if in_tags {
            if let Some(item) = trimmed.strip_prefix('-') {
                let val = item.trim().trim_matches('"').trim_matches('\'');
                if val == expected {
                    return true;
                }
            } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                in_tags = false;
            }
        }
    }
    false
}

fn is_trusted_overflow_card(text: &str) -> bool {
    let visibility_ok = frontmatter_scalar(text, "visibility").as_deref() == Some("private");
    let archive_ok = frontmatter_scalar(text, "archive").as_deref() == Some("never");
    let source_ok = frontmatter_scalar(text, "source_file").is_some();
    let tags_ok = frontmatter_has_tag(text, OVERFLOW_MARKER_TAG);
    visibility_ok && archive_ok && source_ok && tags_ok
}

struct DocumentAppendOutcome {
    code: &'static str,
    target_label: String,
}

fn append_document(
    owner: &Path,
    dest: &Path,
    content: &str,
    sections: &BTreeMap<String, String>,
    stamp: Option<&origin::VerifiedStamp>,
) -> std::result::Result<DocumentAppendOutcome, LockedWriteError> {
    let lock_path = owner
        .join(".brigade")
        .join("memory-care")
        .join("document.lock");
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _lock = fsio::FileLock::acquire(&lock_path, LOCK_TIMEOUT)?;
    let rel = dest
        .strip_prefix(owner)
        .unwrap_or(dest)
        .to_string_lossy()
        .replace('\\', "/");
    if let Some(problem) = document_destination_problem(&rel, Some(owner)) {
        return Err(std::io::Error::other(problem).into());
    }
    if fsio::is_symlink(dest) || has_symlinked_ancestors(owner, dest) {
        return Err(std::io::Error::other("document destination is a symlink").into());
    }
    if let Some(ov) = check_instruction_overflow(owner, &rel, content, sections) {
        let target_label = append_overflow_card_unlocked(owner, &ov, content, stamp)?;
        return Ok(DocumentAppendOutcome {
            code: "overflow-card-appended",
            target_label,
        });
    }
    let mut existing_len = 0usize;
    let mut ends_with_nl = true;
    let mut existed = false;
    if dest.exists() {
        use std::io::Read;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(dest)?;
        let meta = f.metadata()?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::other("document destination is not a regular file").into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 {
                return Err(std::io::Error::other("document destination is hardlinked").into());
            }
        }
        if meta.len() as usize > INSPECTION_CEILING {
            return Err(std::io::Error::other("document exceeds size limit").into());
        }
        let mut raw = Vec::new();
        std::io::Read::by_ref(&mut f)
            .take((INSPECTION_CEILING + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > INSPECTION_CEILING {
            return Err(std::io::Error::other("document exceeds size limit").into());
        }
        existed = true;
        existing_len = raw.len();
        ends_with_nl = raw.is_empty() || raw.last() == Some(&b'\n');
    }
    let mut chunk = String::new();
    if existing_len > 0 {
        if !ends_with_nl {
            chunk.push('\n');
        }
        chunk.push('\n');
    }
    chunk.push_str(content.trim());
    chunk.push('\n');
    if existing_len + chunk.len() > INSPECTION_CEILING {
        return Err(std::io::Error::other("document exceeds inspection ceiling").into());
    }
    if !stamp.is_some_and(|s| s.claim()) {
        return Err(LockedWriteError::ClaimRefused);
    }
    if existed {
        let mut opts = OpenOptions::new();
        opts.write(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(dest)?;
        let meta = f.metadata()?;
        if !meta.file_type().is_file() {
            return Err(std::io::Error::other("document destination is not a regular file").into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 {
                return Err(std::io::Error::other("document destination is hardlinked").into());
            }
        }
        f.write_all(chunk.as_bytes())?;
        f.sync_all()?;
    } else {
        write_raw_atomic_preserving_mode(dest, chunk.as_bytes())?;
    }
    Ok(DocumentAppendOutcome {
        code: "document-appended",
        target_label: rel,
    })
}

fn overflow_card_path_for_index(ov: &OverflowTarget, index: usize) -> (String, PathBuf) {
    if index <= 1 {
        return (ov.card_rel.clone(), ov.card_path.clone());
    }
    let rel_base = ov.card_rel.strip_suffix(".md").unwrap_or(&ov.card_rel);
    let next_rel = format!("{rel_base}-{index}.md");
    let next_path = ov
        .card_path
        .parent()
        .map(|p| {
            let stem = ov
                .card_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("overflow");
            p.join(format!("{stem}-{index}.md"))
        })
        .unwrap_or_else(|| ov.card_path.clone());
    (next_rel, next_path)
}

fn overflow_chain_contains(ov: &OverflowTarget, norm_suggested: &str) -> bool {
    const MAX_OVERFLOW_CARDS: usize = 1000;
    for index in 1..=MAX_OVERFLOW_CARDS {
        let (_, card_path) = overflow_card_path_for_index(ov, index);
        if !card_path.exists() {
            break;
        }
        if !card_path.is_file() || fsio::is_symlink(&card_path) {
            continue;
        }
        if let Ok(raw) = fsio::read_bounded(&card_path, INSPECTION_CEILING as u64) {
            let text = fsio::decode_replace(&raw);
            if normalize_for_dedupe(&text).contains(norm_suggested) {
                return true;
            }
        }
    }
    false
}

fn new_overflow_card_text(ov: &OverflowTarget, card_rel: &str, today: &str, body: &str) -> String {
    let card_id = derive_card_id(card_rel);
    format!(
        "---\nid: {card_id}\ntitle: \"Overflow from {} ({})\"\ncategory: instructions\nvisibility: private\narchive: never\ntags: [{OVERFLOW_MARKER_TAG}, {}]\ncreated: {today}\nupdated: {today}\nsource_file: {}\nsource_instruction: {}\n---\n\n{}\n",
        ov.source_doc,
        ov.handoff_type,
        ov.handoff_type,
        ov.source_doc,
        ov.source_doc,
        body.trim()
    )
}

fn append_overflow_card(
    owner: &Path,
    ov: &OverflowTarget,
    content: &str,
    stamp: Option<&origin::VerifiedStamp>,
) -> std::result::Result<String, LockedWriteError> {
    let lock_path = owner
        .join(".brigade")
        .join("memory-care")
        .join("document.lock");
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _lock = fsio::FileLock::acquire(&lock_path, LOCK_TIMEOUT)?;
    append_overflow_card_unlocked(owner, ov, content, stamp)
}

fn append_overflow_card_unlocked(
    owner: &Path,
    ov: &OverflowTarget,
    content: &str,
    stamp: Option<&origin::VerifiedStamp>,
) -> std::result::Result<String, LockedWriteError> {
    const MAX_OVERFLOW_CARDS: usize = 1000;
    let today = pytime::iso_offset_from_seconds(pytime::now_seconds())[..10].to_string();
    let effective_limit = ov.card_limit.min(INSPECTION_CEILING);
    let trimmed = content.trim();

    for index in 1..=MAX_OVERFLOW_CARDS {
        let (card_rel, card_path) = overflow_card_path_for_index(ov, index);
        if fsio::is_symlink(&card_path) || has_symlinked_ancestors(owner, &card_path) {
            return Err(std::io::Error::other("overflow card is a symlink").into());
        }
        if card_path.is_file() {
            let raw = fsio::read_bounded(&card_path, INSPECTION_CEILING as u64)
                .map_err(|_| std::io::Error::other("overflow card exceeds size limit"))?;
            let mut text = fsio::decode_replace(&raw);
            if !is_trusted_overflow_card(&text) {
                return Err(std::io::Error::other(
                    "existing overflow card lacks required trust metadata",
                )
                .into());
            }
            if !text.ends_with('\n') {
                text.push('\n');
            }
            text.push('\n');
            text.push_str(trimmed);
            text.push('\n');
            if text.len() <= effective_limit {
                if !stamp.is_some_and(|s| s.claim()) {
                    return Err(LockedWriteError::ClaimRefused);
                }
                write_text_atomic_preserving_mode(&card_path, &text)?;
                return Ok(card_rel);
            }
            continue;
        }
        let fresh = new_overflow_card_text(ov, &card_rel, &today, trimmed);
        if fresh.len() > effective_limit {
            return Err(std::io::Error::other("overflow block exceeds card limit").into());
        }
        if !stamp.is_some_and(|s| s.claim()) {
            return Err(LockedWriteError::ClaimRefused);
        }
        write_text_atomic_preserving_mode(&card_path, &fresh)?;
        return Ok(card_rel);
    }
    Err(std::io::Error::other("overflow card chain limit exceeded").into())
}

// ---------------------------------------------------------------------------
// Formatting & top-level entry point
// ---------------------------------------------------------------------------

fn format_report(stats: &IngestStats, dry_run: bool) -> String {
    let tag = if dry_run { "[dry-run] " } else { "" };
    let mut lines = Vec::new();
    for action in &stats.actions {
        lines.push(format!("  {tag}{action}"));
    }
    lines.push(String::new());
    lines.push(format!(
        "{tag}Processed {}  Promoted {}  Reinforced {}  Routed {}  Inboxed {}  Skipped {}  Failed {}",
        stats.processed,
        stats.promoted,
        stats.reinforced,
        stats.routed,
        stats.inboxed,
        stats.skipped,
        stats.failed
    ));
    if stats.failed > 0 {
        lines.push(format!(
            "{tag}PARTIAL: {} handoff(s) encountered processing errors",
            stats.failed
        ));
    } else if stats.processed == 0 {
        lines.push(format!("{tag}NO_UPDATES"));
    }
    lines.push(format!("{tag}Status {}", stats.status()));
    lines.join("\n") + "\n"
}

fn canonicalize_sections_lowercase(raw_text: &str) -> BTreeMap<String, String> {
    let parsed = parse_sections(raw_text);
    let mut map = BTreeMap::new();
    for (name, body) in parsed.0 {
        map.insert(py_trim(&name).to_ascii_lowercase(), body);
    }
    map
}

fn first_evidence_for_reinforcement(
    sections: &BTreeMap<String, String>,
    source: &Path,
    handoff_path: &Path,
) -> String {
    if let (Ok(resolved_path), Ok(resolved_source)) =
        (fs::canonicalize(handoff_path), fs::canonicalize(source))
    {
        if let Ok(rel) = resolved_path.strip_prefix(&resolved_source) {
            return rel.to_string_lossy().replace('\\', "/");
        }
    }
    if let Ok(rel) = handoff_path.strip_prefix(source) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    if let Some(body) = sections.get("evidence") {
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let bullet = trimmed
                .strip_prefix("- ")
                .or_else(|| trimmed.strip_prefix("* "))
                .unwrap_or(trimmed)
                .trim();
            if !bullet.is_empty() {
                return bullet.to_string();
            }
        }
    }
    handoff_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| handoff_path.to_string_lossy().replace('\\', "/"))
}

fn record_pending_review(
    inbox_dir: &Path,
    handoff_path: &Path,
    name: &str,
    reason: &str,
    req: &IngestRequest<'_>,
) {
    let digest = &sha256_hex(handoff_path.to_string_lossy().as_bytes())[..12];
    let stem = Path::new(name)
        .file_stem()
        .map(|s| super::draft::slugify(&s.to_string_lossy()))
        .unwrap_or_else(|| "unreadable".into());
    let dest = inbox_dir.join(format!("pending-{digest}-{stem}.md"));
    if dest.exists() || fsio::is_symlink(&dest) {
        return;
    }
    if fs::create_dir_all(inbox_dir).is_err() || fsio::is_symlink(inbox_dir) {
        return;
    }
    let routed_at = utc_compact_stamp();
    let note = format!(
        "<!-- routed from {}\n     reason: {}\n     routed-at: {routed_at}\n     retry-flags: promote={} route={} -->\n\n\
         This handoff could not be read during ingest ({reason}) and requires manual review.\n",
        safe_text(name),
        safe_text(reason),
        req.promote_cards,
        req.route_documents,
    );
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut file) = opts.open(&dest) {
        let _ = file.write_all(note.as_bytes());
        let _ = file.sync_all();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum OriginLane {
    Interactive,
    Policy,
    Review,
}

fn origin_lane(verified: Option<&VerifiedOrigin>) -> OriginLane {
    match verified {
        Some(v) if v.allows_automatic_filing() => OriginLane::Interactive,
        Some(v) if v.origin.session_kind == "unknown" && v.origin.untrusted_tools != Some(true) => {
            OriginLane::Policy
        }
        _ => OriginLane::Review,
    }
}

pub fn run(req: &IngestRequest<'_>) -> IngestRunResult {
    let source = fsio::resolve(&fsio::expand_user(req.target));
    let owner = req
        .owner
        .map(|o| fsio::resolve(&fsio::expand_user(o)))
        .unwrap_or_else(|| source.clone());
    let mut stats = IngestStats::default();
    let inbox_dir = owner.join("memory").join("handoff-inbox");

    let handoff_dirs = match resolve_inbox_paths(&source) {
        Ok(dirs) => dirs,
        Err(msg) => {
            return IngestRunResult {
                exit_code: INVALID_SOURCE_CONFIG,
                stdout: String::new(),
                stderr: format!("brigade ingest: {msg}\n"),
                stats,
            };
        }
    };
    if handoff_dirs.is_empty() {
        let legacy = source.join(".claude").join("memory-handoffs");
        return IngestRunResult {
            exit_code: NO_HANDOFF_INBOX,
            stdout: String::new(),
            stderr: format!("brigade ingest: no handoff inbox at {}\n", legacy.display()),
            stats,
        };
    }

    let mut card_ids = CardIdIndex::new(&owner);
    let own_inboxes = own_inbox_paths(&source);
    let mut seen_digests: BTreeSet<(String, OriginLane)> = BTreeSet::new();

    for handoffs_dir in &handoff_dirs {
        let processed_dir = handoffs_dir.join("processed");
        let (handoffs, tracked) = match list_handoffs(handoffs_dir) {
            Ok(pair) => pair,
            Err(_) => {
                stats.failed += 1;
                let name = handoffs_dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "inbox".into());
                stats.actions.push(format!(
                    "{}  in={}",
                    summary_line("fail", &name, "inbox-unreadable", ""),
                    safe_text(&handoffs_dir.to_string_lossy())
                ));
                continue;
            }
        };

        for path in tracked {
            stats.skipped += 1;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            stats
                .actions
                .push(summary_line("skip", &name, TRACKED_SKIP_CODE, ""));
        }

        for path in handoffs {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();

            let snapshot = match origin::read_handoff(&path, INSPECTION_CEILING, false) {
                Ok(data) => data,
                Err(ReadHandoffError::Linked) => {
                    stats.failed += 1;
                    stats.actions.push(format!(
                        "{}  in={}",
                        summary_line("fail", &name, "handoff-linked", ""),
                        safe_text(&handoffs_dir.to_string_lossy())
                    ));
                    continue;
                }
                Err(ReadHandoffError::TooLarge(size)) => {
                    if !req.dry_run {
                        match quarantine_oversized(
                            &owner,
                            &source,
                            &inbox_dir,
                            &path,
                            size,
                            req.promote_cards,
                            req.route_documents,
                        ) {
                            Ok(QuarantineOutcome::Tracked) => {
                                stats.skipped += 1;
                                stats.actions.push(summary_line(
                                    "skip",
                                    &name,
                                    TRACKED_SKIP_CODE,
                                    "",
                                ));
                                continue;
                            }
                            Ok(QuarantineOutcome::Quarantined) => {}
                            Err(_) => {
                                stats.failed += 1;
                                stats.actions.push(format!(
                                    "{}  in={}",
                                    summary_line("fail", &name, "quarantine-failed", ""),
                                    safe_text(&handoffs_dir.to_string_lossy())
                                ));
                                continue;
                            }
                        }
                    } else if is_file_tracked(&path) {
                        stats.skipped += 1;
                        stats
                            .actions
                            .push(summary_line("skip", &name, TRACKED_SKIP_CODE, ""));
                        continue;
                    }
                    stats.processed += 1;
                    stats.inboxed += 1;
                    stats
                        .actions
                        .push(summary_line("inbox", &name, "handoff-too-large", ""));
                    continue;
                }
                Err(ReadHandoffError::Io(_)) => {
                    if !req.dry_run {
                        record_pending_review(&inbox_dir, &path, &name, "io-error", req);
                    }
                    stats.failed += 1;
                    stats.actions.push(format!(
                        "{}  in={}",
                        summary_line("fail", &name, "io-error", ""),
                        safe_text(&handoffs_dir.to_string_lossy())
                    ));
                    continue;
                }
            };

            let snap_sha = sha256_hex(&snapshot);
            let sidecar_to_remove = origin::stamp_path(&source, &path);

            // Origin verification:
            // 1. Signed sidecar verified under source -> interactive + untrusted_tools=false gets
            //    full authority; unknown + untrusted_tools!=true gets content-policy lane; all
            //    other signed origins (worker, cron, subagent, untrusted_tools=true) are held with
            //    origin-review-required.
            // 2. No sidecar at all in source's own inbox (when source == owner) -> unstamped
            //    content-policy lane.
            // 3. Present but invalid/tampered/consumed sidecar -> held for human review.
            let verified: Option<VerifiedOrigin> =
                origin::verify_handoff(&source, &path, &snapshot).or_else(|| {
                    if source == owner {
                        origin::unstamped_origin(&source, &path, &snapshot, &own_inboxes)
                    } else {
                        None
                    }
                });

            let lane = origin_lane(verified.as_ref());
            let filing_eligible = matches!(lane, OriginLane::Interactive | OriginLane::Policy);
            if filing_eligible && seen_digests.contains(&(snap_sha.clone(), lane)) {
                if !req.dry_run {
                    if let Some(ref v) = verified {
                        let _ = v.stamp.claim();
                    }
                    if archive_handoff(&path, &processed_dir, &snap_sha).is_err() {
                        stats.failed += 1;
                        stats.actions.push(format!(
                            "{}  in={}",
                            summary_line("fail", &name, "archive-failed", ""),
                            safe_text(&handoffs_dir.to_string_lossy())
                        ));
                        continue;
                    }
                    origin::remove_stamp(&sidecar_to_remove);
                }
                stats.skipped += 1;
                stats
                    .actions
                    .push(summary_line("skip", &name, "duplicate-content", ""));
                continue;
            }

            let text = match std::str::from_utf8(&snapshot) {
                Ok(t) => t,
                Err(_) => {
                    if !req.dry_run {
                        record_pending_review(&inbox_dir, &path, &name, "invalid-encoding", req);
                    }
                    stats.failed += 1;
                    stats.actions.push(format!(
                        "{}  in={}",
                        summary_line("fail", &name, "invalid-encoding", ""),
                        safe_text(&handoffs_dir.to_string_lossy())
                    ));
                    continue;
                }
            };

            let sections = canonicalize_sections_lowercase(text);

            let (decision, via_policy) = match lane {
                OriginLane::Interactive => (
                    decide(
                        &sections,
                        &owner,
                        req.promote_cards,
                        req.route_documents,
                        &mut card_ids,
                    ),
                    false,
                ),
                OriginLane::Policy => (
                    content_policy_check(
                        &sections,
                        &snapshot,
                        &owner,
                        req.promote_cards,
                        verified.as_ref().is_some_and(|v| v.unstamped),
                        &mut card_ids,
                    ),
                    true,
                ),
                OriginLane::Review if verified.is_some() => (
                    DecisionKind::Inboxed {
                        code: "origin-review-required".into(),
                        reason: "non-interactive or untrusted-tools origin requires review".into(),
                    },
                    false,
                ),
                OriginLane::Review => (
                    DecisionKind::Inboxed {
                        code: "unverified-origin".into(),
                        reason: "handoff origin sidecar missing or unverified; requires review"
                            .into(),
                    },
                    false,
                ),
            };

            let verified_stamp = verified.as_ref().map(|v| &v.stamp);

            match decision {
                DecisionKind::Promoted {
                    dest,
                    card_name,
                    content,
                    action,
                } => {
                    if !req.dry_run {
                        let expected_sha = sections
                            .get(&EXPECTED_SHA_SECTION.to_ascii_lowercase())
                            .and_then(|s| first_meaningful_line(s));
                        let policy_flag =
                            via_policy.then(|| verified.as_ref().is_some_and(|v| v.unstamped));
                        match publish_promoted_card(
                            &owner,
                            &dest,
                            &card_name,
                            &content,
                            &action,
                            expected_sha.as_deref(),
                            policy_flag,
                            verified_stamp,
                            &mut card_ids,
                        ) {
                            Ok(()) => {}
                            Err(LockedWriteError::ClaimRefused) => {
                                stats.failed += 1;
                                stats.actions.push(format!(
                                    "{}  in={}",
                                    summary_line("fail", &name, "origin-claim-refused", ""),
                                    safe_text(&handoffs_dir.to_string_lossy())
                                ));
                                continue;
                            }
                            Err(LockedWriteError::Io) => {
                                stats.failed += 1;
                                stats.actions.push(format!(
                                    "{}  in={}",
                                    summary_line("fail", &name, "card-write-failed", ""),
                                    safe_text(&handoffs_dir.to_string_lossy())
                                ));
                                continue;
                            }
                        }
                        if archive_handoff(&path, &processed_dir, &snap_sha).is_err() {
                            stats.failed += 1;
                            stats.actions.push(format!(
                                "{}  in={}",
                                summary_line("fail", &name, "archive-failed", ""),
                                safe_text(&handoffs_dir.to_string_lossy())
                            ));
                            continue;
                        }
                        origin::remove_stamp(&sidecar_to_remove);
                    }
                    seen_digests.insert((snap_sha, lane));
                    stats.processed += 1;
                    stats.promoted += 1;
                    stats.actions.push(summary_line(
                        "promote",
                        &name,
                        "card-promoted",
                        &format!("  -> {card_name}"),
                    ));
                }
                DecisionKind::Reinforced { dest, card_name } => {
                    if !req.dry_run {
                        let routed_at = utc_compact_stamp();
                        let receipt_header = format!(
                            "<!-- routed from {}\n     reason: card-reinforced -> {}\n     routed-at: {routed_at}\n     retry-flags: promote={} route={} -->\n\n\
                             <!-- reinforcement receipt: card-reinforced -> {} -->\n\n\
                             ## Memory proposal notification\nExact match already reinforced. Retained for review.\n\n",
                            safe_text(&name),
                            safe_text(&card_name),
                            req.promote_cards,
                            req.route_documents,
                            safe_text(&card_name),
                        );
                        let mut receipt_bytes = receipt_header.into_bytes();
                        receipt_bytes.extend_from_slice(&snapshot);
                        let stamp = pytime::compact_stamp_from_seconds(pytime::now_seconds());
                        let stem = path
                            .file_stem()
                            .map(|s| super::draft::slugify(&s.to_string_lossy()))
                            .unwrap_or_else(|| "reinforce".into());
                        let receipt_path = match write_review_draft(
                            &inbox_dir,
                            &format!("{stamp}-{stem}"),
                            &receipt_bytes,
                        ) {
                            Ok(p) => p,
                            Err(_) => {
                                stats.failed += 1;
                                stats.actions.push(format!(
                                    "{}  in={}",
                                    summary_line("fail", &name, "reinforce-receipt-failed", ""),
                                    safe_text(&handoffs_dir.to_string_lossy())
                                ));
                                continue;
                            }
                        };
                        let _ = origin::stamp_review_draft(
                            &owner,
                            &receipt_path,
                            &receipt_bytes,
                            &ReviewDraft {
                                code: "card-reinforced".into(),
                                promote_cards: req.promote_cards,
                                route_documents: req.route_documents,
                            },
                        );
                        let evidence_val =
                            first_evidence_for_reinforcement(&sections, &source, &path);
                        match reinforce_card_metadata(&owner, &dest, &evidence_val, verified_stamp)
                        {
                            Ok(()) => {}
                            Err(LockedWriteError::ClaimRefused) => {
                                let _ = fs::remove_file(&receipt_path);
                                origin::remove_stamp(&origin::stamp_path(&owner, &receipt_path));
                                stats.failed += 1;
                                stats.actions.push(format!(
                                    "{}  in={}",
                                    summary_line("fail", &name, "origin-claim-refused", ""),
                                    safe_text(&handoffs_dir.to_string_lossy())
                                ));
                                continue;
                            }
                            Err(LockedWriteError::Io) => {
                                let _ = fs::remove_file(&receipt_path);
                                origin::remove_stamp(&origin::stamp_path(&owner, &receipt_path));
                                stats.failed += 1;
                                stats.actions.push(format!(
                                    "{}  in={}",
                                    summary_line("fail", &name, "reinforce-write-failed", ""),
                                    safe_text(&handoffs_dir.to_string_lossy())
                                ));
                                continue;
                            }
                        }
                        if archive_handoff(&path, &processed_dir, &snap_sha).is_err() {
                            let _ = fs::remove_file(&receipt_path);
                            origin::remove_stamp(&origin::stamp_path(&owner, &receipt_path));
                            stats.failed += 1;
                            stats.actions.push(format!(
                                "{}  in={}",
                                summary_line("fail", &name, "archive-failed", ""),
                                safe_text(&handoffs_dir.to_string_lossy())
                            ));
                            continue;
                        }
                        origin::remove_stamp(&sidecar_to_remove);
                    }
                    seen_digests.insert((snap_sha, lane));
                    stats.processed += 1;
                    stats.reinforced += 1;
                    stats.actions.push(summary_line(
                        "reinforce",
                        &name,
                        "card-reinforced",
                        &format!("  -> {card_name}"),
                    ));
                }
                DecisionKind::Routed {
                    dest,
                    content,
                    overflow_card,
                } => {
                    let (mut code, mut target_label) = match &overflow_card {
                        Some(ov) => ("overflow-card-appended", ov.card_rel.clone()),
                        None => (
                            "document-appended",
                            dest.strip_prefix(&owner)
                                .unwrap_or(&dest)
                                .to_string_lossy()
                                .into_owned(),
                        ),
                    };
                    if !req.dry_run {
                        let write_res = match &overflow_card {
                            Some(ov) => append_overflow_card(&owner, ov, &content, verified_stamp)
                                .map(|target_label| DocumentAppendOutcome {
                                    code: "overflow-card-appended",
                                    target_label,
                                }),
                            None => {
                                append_document(&owner, &dest, &content, &sections, verified_stamp)
                            }
                        };
                        match write_res {
                            Ok(outcome) => {
                                code = outcome.code;
                                target_label = outcome.target_label;
                            }
                            Err(LockedWriteError::ClaimRefused) => {
                                stats.failed += 1;
                                stats.actions.push(format!(
                                    "{}  in={}",
                                    summary_line("fail", &name, "origin-claim-refused", ""),
                                    safe_text(&handoffs_dir.to_string_lossy())
                                ));
                                continue;
                            }
                            Err(LockedWriteError::Io) => {
                                stats.failed += 1;
                                stats.actions.push(format!(
                                    "{}  in={}",
                                    summary_line("fail", &name, "document-write-failed", ""),
                                    safe_text(&handoffs_dir.to_string_lossy())
                                ));
                                continue;
                            }
                        }
                        if archive_handoff(&path, &processed_dir, &snap_sha).is_err() {
                            stats.failed += 1;
                            stats.actions.push(format!(
                                "{}  in={}",
                                summary_line("fail", &name, "archive-failed", ""),
                                safe_text(&handoffs_dir.to_string_lossy())
                            ));
                            continue;
                        }
                        origin::remove_stamp(&sidecar_to_remove);
                    }
                    if filing_eligible {
                        seen_digests.insert((snap_sha, lane));
                    }
                    stats.processed += 1;
                    stats.routed += 1;
                    stats.actions.push(summary_line(
                        "route",
                        &name,
                        code,
                        &format!("  -> {target_label}"),
                    ));
                }
                DecisionKind::Inboxed {
                    mut code,
                    mut reason,
                } => {
                    if !req.dry_run {
                        if let Some(stamp) = verified_stamp {
                            if !stamp.claim() {
                                code = "origin-review-required".into();
                                reason = "origin-review-required".into();
                            }
                        }
                        let routed_at = utc_compact_stamp();
                        let header = format!(
                            "<!-- routed from {}\n     reason: {}\n     routed-at: {routed_at}\n     retry-flags: promote={} route={} -->\n\n",
                            safe_text(&name),
                            safe_text(&reason),
                            req.promote_cards,
                            req.route_documents,
                        );
                        let mut draft_bytes = header.into_bytes();
                        draft_bytes.extend_from_slice(&snapshot);
                        let stamp = pytime::compact_stamp_from_seconds(pytime::now_seconds());
                        let stem = path
                            .file_stem()
                            .map(|s| super::draft::slugify(&s.to_string_lossy()))
                            .unwrap_or_else(|| "handoff".into());
                        let draft_path = match write_review_draft(
                            &inbox_dir,
                            &format!("{stamp}-{stem}"),
                            &draft_bytes,
                        ) {
                            Ok(p) => p,
                            Err(_) => {
                                stats.failed += 1;
                                stats.actions.push(format!(
                                    "{}  in={}",
                                    summary_line("fail", &name, "review-draft-failed", ""),
                                    safe_text(&handoffs_dir.to_string_lossy())
                                ));
                                continue;
                            }
                        };
                        let _ = origin::stamp_review_draft(
                            &owner,
                            &draft_path,
                            &draft_bytes,
                            &ReviewDraft {
                                code: code.clone(),
                                promote_cards: req.promote_cards,
                                route_documents: req.route_documents,
                            },
                        );
                        if archive_handoff(&path, &processed_dir, &snap_sha).is_err() {
                            let _ = fs::remove_file(&draft_path);
                            origin::remove_stamp(&origin::stamp_path(&owner, &draft_path));
                            stats.failed += 1;
                            stats.actions.push(format!(
                                "{}  in={}",
                                summary_line("fail", &name, "archive-failed", ""),
                                safe_text(&handoffs_dir.to_string_lossy())
                            ));
                            continue;
                        }
                        origin::remove_stamp(&sidecar_to_remove);
                    }
                    if filing_eligible {
                        seen_digests.insert((snap_sha, lane));
                    }
                    stats.processed += 1;
                    stats.inboxed += 1;
                    stats.actions.push(summary_line("inbox", &name, &code, ""));
                }
            }
        }
    }

    let stdout = format_report(&stats, req.dry_run);
    IngestRunResult {
        exit_code: 0,
        stdout,
        stderr: String::new(),
        stats,
    }
}
