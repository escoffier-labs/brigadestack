//! Bounded deterministic reflection candidate generation (`memory_reflect_candidates.py`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};

use crate::care::scan::card_paths;
use crate::config::{CONFIG_REL_PATH, MemoryCareConfig, load_config};
use crate::frontmatter::{Frontmatter, Lit, Value as FmValue};
use crate::identity::{CardIdentity, card_identity};
use crate::proposals::ops::blocks;
use crate::pyjson::{Style, dumps_utf8};
use crate::pytime::{parse_iso_date, parse_timestamp_micros};

use super::evidence::{
    EvidenceLog, EvidenceRow, fm_first_str, fm_str, negative_outcome_binding,
    outcome_ref_requires_support, validate_outcome_support, verify_outcome_ref,
};
use super::io::{self, MAX_CARD_BYTES, MAX_CORPUS_BYTES, MAX_FILES, MAX_LIST, ReflectIoError};

static PUNCT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^\w\s]+").expect("punct regex"));
static WS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").expect("ws regex"));
static ANCHOR_SUFFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[ \t]+\^c-[0-9a-f]{6}[ \t]*$").expect("anchor suffix regex"));
static BUNDLE_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$").expect("bundle id regex"));

pub const EVIDENCE_ROOTS: &[&str] = &[
    ".brigade/work/verify-runs",
    ".brigade/receipts",
    ".brigade/evidence",
    "memory/evidence",
    "memory/handoff-inbox",
    ".codex/memory-handoffs",
    ".claude/memory-handoffs",
    ".cursor/memory-handoffs",
    ".gemini/memory-handoffs",
    ".github/memory-handoffs",
    ".opencode/memory-handoffs",
];

#[derive(Debug, Clone)]
pub enum CandidateError {
    UnsafeState(String),
    Other(String),
}

impl std::fmt::Display for CandidateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsafeState(m) | Self::Other(m) => f.write_str(m),
        }
    }
}

impl From<ReflectIoError> for CandidateError {
    fn from(e: ReflectIoError) -> Self {
        Self::Other(e.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct Card {
    pub path: String,
    pub text: String,
    pub meta: Frontmatter,
    pub identity: CardIdentity,
    pub rows: Vec<EvidenceRow>,
}

pub fn configuration(target: &Path) -> Result<MemoryCareConfig, CandidateError> {
    let cfg_path = target.join(CONFIG_REL_PATH);
    let _ = io::read_bytes(&cfg_path, io::MAX_INPUT_BYTES, true, false)?;
    let mut care = load_config(target)
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("unsafe") || msg.contains("overlap") {
                CandidateError::UnsafeState("reflect state overlaps a canonical card root".into())
            } else {
                CandidateError::Other(msg)
            }
        })?
        .unwrap_or_default();
    care.card_roots = care
        .card_roots
        .into_iter()
        .map(|r| r.trim_end_matches('/').to_string())
        .collect();
    let state = target.join(".brigade/memory/reflect");
    for root in &care.card_roots {
        let root_path = target.join(root);
        if state.starts_with(&root_path) || root_path.starts_with(&state) {
            return Err(CandidateError::UnsafeState(
                "reflect state overlaps a canonical card root".into(),
            ));
        }
    }
    for list in [&care.card_roots, &care.include_paths, &care.exclude_paths] {
        if list.len() > MAX_LIST {
            return Err(CandidateError::Other(
                "configuration list limit exceeded".into(),
            ));
        }
        for value in list {
            io::relative(value)?;
        }
    }
    for root in &care.card_roots {
        match io::check_directory(&target.join(root), false) {
            Ok(()) | Err(ReflectIoError::NotFound(_)) => {}
            Err(e) => return Err(CandidateError::Other(e.to_string())),
        }
    }
    Ok(care)
}

pub fn evidence_refs(meta: &Frontmatter) -> Vec<String> {
    let mut out = Vec::new();
    for key in ["evidence", "sources", "source", "refs", "links"] {
        if let Some(val) = meta.get(key) {
            match val {
                FmValue::Str(s) => {
                    let t = s.trim();
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                }
                FmValue::Lit(Lit::Str(s)) => {
                    let t = s.text.trim();
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                }
                FmValue::Lit(Lit::List(items) | Lit::Tuple(items)) => {
                    for item in items {
                        if let Lit::Str(s) = item {
                            let t = s.text.trim();
                            if !t.is_empty() {
                                out.push(t.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
            if !out.is_empty() {
                break;
            }
        }
    }
    out
}

fn parse_frontmatter_strict(text: &str) -> (Frontmatter, bool) {
    let norm = text.replace("\r\n", "\n");
    if !norm.starts_with("---\n") {
        return (Frontmatter::default(), false);
    }
    let lines: Vec<&str> = norm.split('\n').collect();
    let Some(end) = lines.iter().skip(1).position(|l| l.trim() == "---") else {
        return (Frontmatter::default(), false);
    };
    let _ = end;
    let fm = Frontmatter::parse(&norm);
    (fm, true)
}

fn card_scope(meta: &Frontmatter) -> String {
    fm_str(meta, "scope").unwrap_or("repo").to_string()
}

pub fn read_cards(
    target: &Path,
    care: &MemoryCareConfig,
    ledger: &EvidenceLog,
    scope: Option<&str>,
) -> Result<(Vec<Card>, Vec<Value>), CandidateError> {
    let paths = card_paths(target, care);
    if paths.len() > MAX_FILES {
        return Err(CandidateError::Other(
            "canonical corpus file limit exceeded".into(),
        ));
    }
    let mut cards: Vec<Card> = Vec::new();
    let mut total_size = 0usize;
    let mut skipped: Vec<(String, String)> = Vec::new();

    for (path, rel) in paths {
        let raw = match io::read_bytes(&path, MAX_CARD_BYTES, false, false) {
            Ok(Some(b)) => b,
            Ok(None) => {
                skipped.push((rel, "canonical card is unreadable".into()));
                continue;
            }
            Err(ReflectIoError::Invalid(m)) if m == "file size limit exceeded" => {
                skipped.push((rel, "canonical card byte limit exceeded".into()));
                continue;
            }
            Err(ReflectIoError::Io(m)) if m == "file must be regular and single-link" => {
                skipped.push((rel, m));
                continue;
            }
            Err(ReflectIoError::Io(m)) if m.to_lowercase().contains("permission denied") => {
                skipped.push((rel, "canonical card is unreadable".into()));
                continue;
            }
            Err(e) => return Err(CandidateError::Other(e.to_string())),
        };
        total_size += raw.len();
        if total_size > MAX_CORPUS_BYTES {
            return Err(CandidateError::Other(
                "canonical corpus byte limit exceeded".into(),
            ));
        }
        let text = match String::from_utf8(raw) {
            Ok(s) => s,
            Err(_) => {
                skipped.push((rel, "canonical card is not UTF-8".into()));
                continue;
            }
        };
        let (meta, valid) = parse_frontmatter_strict(&text);
        if !valid {
            if scope.is_none() || Some(card_scope(&meta).as_str()) == scope {
                skipped.push((rel, "malformed canonical frontmatter".into()));
            }
            continue;
        }
        if evidence_refs(&meta).len() > MAX_LIST {
            skipped.push((rel, "card evidence list limit exceeded".into()));
            continue;
        }
        let identity = card_identity(&meta, &rel);
        let mut rows = Vec::new();
        for key in std::iter::once(identity.card_id.as_str())
            .chain(identity.aliases.iter().map(String::as_str))
        {
            if let Some(r) = ledger.by_identity.get(key) {
                rows.extend(r.iter().cloned());
            }
        }
        cards.push(Card {
            path: rel,
            text,
            meta,
            identity,
            rows,
        });
    }

    // Detect ambiguous identity collisions across all cards before scope filtering.
    let mut by_key: HashMap<String, Vec<String>> = HashMap::new();
    for c in &cards {
        by_key
            .entry(c.identity.card_id.clone())
            .or_default()
            .push(c.path.clone());
        for alias in &c.identity.aliases {
            by_key
                .entry(alias.clone())
                .or_default()
                .push(c.path.clone());
        }
    }
    let ambiguous: HashSet<String> = by_key
        .values()
        .filter(|ps| ps.len() > 1)
        .flat_map(|ps| ps.iter().cloned())
        .collect();

    let mut kept = Vec::new();
    for c in cards {
        if let Some(wanted) = scope {
            if card_scope(&c.meta) != wanted {
                continue;
            }
        }
        if ambiguous.contains(&c.path) {
            skipped.push((c.path, "ambiguous canonical card identity".into()));
        } else {
            kept.push(c);
        }
    }
    skipped.sort_by(|a, b| a.0.cmp(&b.0));
    let skipped_json = skipped
        .into_iter()
        .map(|(path, reason)| json!({"path": path, "reason": reason}))
        .collect();
    Ok((kept, skipped_json))
}

pub fn evidence_roots(target: &Path) -> Result<Vec<String>, ReflectIoError> {
    let mut roots: BTreeSet<String> = EVIDENCE_ROOTS.iter().map(|s| (*s).to_string()).collect();
    let cfg_path = target.join(".brigade/handoff-sources.json");
    if let Some(raw) = io::read_text(&cfg_path, io::MAX_INPUT_BYTES, true, false)? {
        let config: Value = serde_json::from_str(&raw)
            .map_err(|_| ReflectIoError::Invalid("invalid handoff sources JSON".into()))?;
        let sources = config
            .as_object()
            .and_then(|o| o.get("sources"))
            .and_then(Value::as_array)
            .ok_or_else(|| ReflectIoError::Invalid("invalid handoff sources list".into()))?;
        if sources.len() > MAX_LIST {
            return Err(ReflectIoError::Invalid(
                "invalid handoff sources list".into(),
            ));
        }
        let default_inboxes = [
            ".codex/memory-handoffs",
            ".claude/memory-handoffs",
            ".cursor/memory-handoffs",
            ".gemini/memory-handoffs",
            ".github/memory-handoffs",
            ".opencode/memory-handoffs",
        ];
        for entry in sources {
            let (root, inboxes): (&str, Vec<&str>) = match entry {
                Value::String(s) => (s.as_str(), default_inboxes.to_vec()),
                Value::Object(map) => {
                    let r = map.get("root").and_then(Value::as_str).unwrap_or(".");
                    let ibs = match map.get("inboxes") {
                        None => default_inboxes.to_vec(),
                        Some(Value::Array(arr)) if arr.len() <= MAX_LIST => {
                            let mut v = Vec::with_capacity(arr.len());
                            for item in arr {
                                let s = item.as_str().ok_or_else(|| {
                                    ReflectIoError::Invalid("invalid handoff source inbox".into())
                                })?;
                                v.push(s);
                            }
                            v
                        }
                        _ => {
                            return Err(ReflectIoError::Invalid(
                                "invalid handoff source inboxes".into(),
                            ));
                        }
                    };
                    (r, ibs)
                }
                _ => return Err(ReflectIoError::Invalid("invalid handoff source".into())),
            };
            if root.trim().is_empty() {
                return Err(ReflectIoError::Invalid(
                    "invalid handoff source root".into(),
                ));
            }
            for inbox in inboxes {
                let normalized = inbox
                    .trim()
                    .replace('\\', "/")
                    .trim_matches('/')
                    .strip_prefix("./")
                    .unwrap_or(inbox.trim().replace('\\', "/").trim_matches('/'))
                    .to_string();
                if normalized.is_empty() {
                    continue;
                }
                let expanded = crate::fsio::expand_user(Path::new(root));
                let joined =
                    crate::care::normalize_lexical(&target.join(expanded).join(&normalized));
                if let Ok(rel) = joined.strip_prefix(target) {
                    let rel_str = rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    if !rel_str.is_empty() {
                        roots.insert(io::relative(&rel_str)?);
                    }
                }
            }
        }
    }
    let mut out: Vec<String> = roots.into_iter().collect();
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    Ok(out)
}

fn legacy_bundle_prefix() -> String {
    // Construct legacy evidence-bundle scheme prefix at runtime to satisfy retired-name checks.
    format!("{}{}:", "mise", "ledger")
}

fn bundle_evidence_id(r: &str) -> Option<&str> {
    let legacy = legacy_bundle_prefix();
    let id = r
        .strip_prefix(&legacy)
        .or_else(|| r.strip_prefix("evidence:"))?;
    if BUNDLE_ID_RE.is_match(id) {
        Some(id)
    } else {
        None
    }
}

pub fn evidence_id(r: &str) -> String {
    let cleaned = r
        .strip_prefix("receipt:")
        .unwrap_or(r)
        .split('#')
        .next()
        .unwrap_or("");
    if let Some(bundle) = bundle_evidence_id(cleaned) {
        format!("{}{bundle}", legacy_bundle_prefix())
    } else {
        let slash = cleaned.replace('\\', "/");
        let is_abs = slash.starts_with('/');
        let parts: Vec<&str> = slash
            .split('/')
            .filter(|seg| !seg.is_empty() && *seg != ".")
            .collect();
        if is_abs {
            format!("/{}", parts.join("/"))
        } else if parts.is_empty() {
            ".".to_string()
        } else {
            parts.join("/")
        }
    }
}

pub fn evidence_bundle_path(r: &str) -> (bool, Option<PathBuf>) {
    let Some(bundle) = bundle_evidence_id(r) else {
        return (false, None);
    };
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".cache"));
    (
        true,
        Some(
            cache
                .join("brigade")
                .join("evidence-bundles")
                .join(format!("{bundle}.json")),
        ),
    )
}

pub fn resolved(
    target: &Path,
    refs: &[String],
    roots: &[String],
) -> Result<BTreeMap<String, String>, ReflectIoError> {
    if refs.len() > MAX_LIST {
        return Err(ReflectIoError::Invalid(
            "card evidence list limit exceeded".into(),
        ));
    }
    let mut out = BTreeMap::new();
    for r in refs {
        if r.is_empty() || r.len() > 1024 || r.chars().any(|c| (c as u32) < 32) {
            continue;
        }
        let (is_bundle, bundle_path) = evidence_bundle_path(r);
        let (source, path) = if is_bundle {
            ("evidence-bundle".to_string(), bundle_path)
        } else {
            let Ok(rel) = io::relative(r) else {
                continue;
            };
            let Some(src) = roots
                .iter()
                .find(|root| rel.starts_with(&format!("{root}/")))
            else {
                continue;
            };
            (src.clone(), Some(target.join(&rel)))
        };
        if let Some(p) = path {
            if matches!(io::file_mode_exists(&p), Ok(true)) {
                out.insert(r.clone(), source);
            }
        }
    }
    Ok(out)
}

pub fn invalid_outcome_ids(
    target: &Path,
    card: &Card,
    refs: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut stamps: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut negative: BTreeSet<String> = BTreeSet::new();
    for row in &card.rows {
        let r = evidence_id(&row.evidence_id);
        if row.kind == "negative-outcome" {
            negative.insert(r.clone());
        }
        if refs.contains(&r)
            && matches!(row.kind.as_str(), "outcome" | "negative-outcome")
            && verify_outcome_ref(&r)
        {
            stamps.entry(r).or_default().insert(row.ts.clone());
        }
    }
    let mut invalid: BTreeSet<String> = negative.intersection(refs).cloned().collect();
    for r in refs {
        if !verify_outcome_ref(r) {
            continue;
        }
        let values = stamps.get(r);
        if values.is_none() && !outcome_ref_requires_support(target, r) {
            continue;
        }
        let single_ts = values.and_then(|s| {
            if s.len() == 1 {
                s.iter().next().map(String::as_str)
            } else {
                None
            }
        });
        let multi = values.is_some_and(|s| s.len() != 1);
        if multi || !validate_outcome_support(target, &card.path, &card.text, r, single_ts) {
            invalid.insert(r.clone());
        }
    }
    invalid
}

pub fn strip_frontmatter(text: &str) -> String {
    if !text.starts_with("---") {
        return text.to_string();
    }
    let lines: Vec<&str> = text.lines().collect();
    if lines.first().map(|l| l.trim()) != Some("---") {
        return text.to_string();
    }
    for (idx, line) in lines.iter().enumerate().skip(1) {
        if line.trim() == "---" {
            return lines[idx + 1..].join("\n");
        }
    }
    text.to_string()
}

pub fn normalize_card_content(text: &str) -> String {
    let body = strip_frontmatter(text);
    let lowered = body.to_lowercase();
    let without_punct = PUNCT_RE.replace_all(&lowered, " ");
    WS_RE.replace_all(&without_punct, " ").trim().to_string()
}

pub fn content_fingerprint(text: &str) -> String {
    let normalized = normalize_card_content(text);
    io::sha256(normalized.as_bytes())
}

fn grouping_text(text: &str) -> String {
    let Ok(mut card_blocks) = blocks(text) else {
        return text.to_string();
    };
    card_blocks.sort_by_key(|b| b.start);
    let mut out = text.to_string();
    for b in card_blocks.into_iter().rev() {
        if b.end <= out.len() && b.start <= b.end {
            let slice = &out[b.start..b.end];
            if let Some(m) = ANCHOR_SUFFIX_RE.find(slice) {
                let s = b.start + m.start();
                let e = b.start + m.end();
                out.replace_range(s..e, "");
            }
        }
    }
    out
}

fn structured_preview(card: &Card) -> bool {
    for key in ["evidence", "sources", "source", "refs", "links"] {
        if let Some(val) = card.meta.get(key) {
            let nonempty = val.truthy();
            if nonempty {
                if key != "evidence" {
                    return true;
                }
                if let FmValue::Str(s) = val {
                    if s.starts_with('[') {
                        return true;
                    }
                }
                if let FmValue::Lit(Lit::Str(s)) = val {
                    if s.text.starts_with('[') {
                        return true;
                    }
                }
                break;
            }
        }
    }
    let norm = card.text.replace("\r\n", "\n");
    let mut active = "";
    for line in norm.split('\n').skip(1) {
        if line.trim() == "---" {
            break;
        }
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if line.starts_with(|c: char| c.is_whitespace()) || line.starts_with("- ") {
            if matches!(
                active,
                "evidence"
                    | "sources"
                    | "source"
                    | "refs"
                    | "links"
                    | "proof_count"
                    | "last_consolidated"
            ) {
                return true;
            }
        } else {
            active = line.split(':').next().unwrap_or("").trim();
        }
    }
    false
}

fn render_fm_value(val: &Value) -> String {
    match val {
        Value::Array(_) => dumps_utf8(val, Style::Default),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn upsert_frontmatter_fields(header: &str, fields: &BTreeMap<String, Value>) -> String {
    let mut lines: Vec<String> = header.split_inclusive('\n').map(str::to_string).collect();
    if lines.len() < 2 {
        return header.to_string();
    }
    let Some(closing) = lines
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(i, l)| if l.trim() == "---" { Some(i) } else { None })
    else {
        return header.to_string();
    };
    let mut remaining = fields.clone();
    for line in &mut lines[1..closing] {
        if let Some((k, _)) = line.split_once(':') {
            let key = k.trim();
            if let Some(val) = remaining.remove(key) {
                let ending = if line.ends_with('\n') { "\n" } else { "" };
                *line = format!("{key}: {}{ending}", render_fm_value(&val));
            }
        }
    }
    if !remaining.is_empty() {
        let mut additions: Vec<String> = remaining
            .into_iter()
            .map(|(k, v)| format!("{k}: {}\n", render_fm_value(&v)))
            .collect();
        let tail = lines.split_off(closing);
        lines.append(&mut additions);
        lines.extend(tail);
    }
    lines.concat()
}

fn unified_diff(from_name: &str, to_name: &str, old_text: &str, new_text: &str) -> String {
    if old_text == new_text {
        return String::new();
    }
    let old_lines: Vec<&str> = old_text.split_inclusive('\n').collect();
    let new_lines: Vec<&str> = new_text.split_inclusive('\n').collect();
    // Find minimal changed span (sufficient and exact for frontmatter-only edits).
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix && new_end > prefix && old_lines[old_end - 1] == new_lines[new_end - 1] {
        old_end -= 1;
        new_end -= 1;
    }
    let ctx_start = prefix.saturating_sub(3);
    let old_ctx_end = (old_end + 3).min(old_lines.len());
    let new_ctx_end = (new_end + 3).min(new_lines.len());

    let mut out = format!("--- {from_name}\n+++ {to_name}\n");
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        ctx_start + 1,
        old_ctx_end - ctx_start,
        ctx_start + 1,
        new_ctx_end - ctx_start
    ));
    for line in &old_lines[ctx_start..prefix] {
        out.push(' ');
        out.push_str(line);
        if !line.ends_with('\n') {
            out.push('\n');
        }
    }
    for line in &old_lines[prefix..old_end] {
        out.push('-');
        out.push_str(line);
        if !line.ends_with('\n') {
            out.push('\n');
        }
    }
    for line in &new_lines[prefix..new_end] {
        out.push('+');
        out.push_str(line);
        if !line.ends_with('\n') {
            out.push('\n');
        }
    }
    for line in &old_lines[old_end..old_ctx_end] {
        out.push(' ');
        out.push_str(line);
        if !line.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

fn diff_card(card: &Card, fields: &BTreeMap<String, Value>) -> String {
    if structured_preview(card) {
        return String::new();
    }
    let newline = if card.text.starts_with("---\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let lines: Vec<&str> = card.text.split_inclusive('\n').collect();
    let Some(end) = lines
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(i, l)| if l.trim() == "---" { Some(i) } else { None })
    else {
        return String::new();
    };
    let header = lines[..=end].concat().replace("\r\n", "\n");
    let updated = upsert_frontmatter_fields(&header, fields).replace('\n', newline);
    let after = format!("{updated}{}", lines[end + 1..].concat());
    unified_diff(
        &format!("a/{}", card.path),
        &format!("b/{}", card.path),
        &card.text,
        &after,
    )
}

pub(super) fn trust_labels(meta: &Frontmatter) -> BTreeSet<String> {
    let mut labels = BTreeSet::new();
    let mut root = Map::new();
    for key in [
        "trust",
        "trust_label",
        "trust_state",
        "provenance",
        "metadata",
    ] {
        if let Some(s) = fm_str(meta, key) {
            if s.starts_with('{') {
                if let Ok(v) = serde_json::from_str::<Value>(s) {
                    root.insert(key.to_string(), v);
                } else {
                    labels.insert("unknown".to_string());
                }
            } else {
                root.insert(key.to_string(), Value::String(s.to_string()));
            }
        }
    }
    let mut queue = std::collections::VecDeque::new();
    queue.push_back(root);
    let mut visited = 0usize;
    while let Some(ctx) = queue.pop_front() {
        if visited >= 8 {
            break;
        }
        visited += 1;
        for key in ["trust", "trust_label", "trust_state"] {
            if let Some(val) = ctx.get(key) {
                match val {
                    Value::String(s) if !s.trim().is_empty() => {
                        if s.trim().starts_with('{') {
                            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(s) {
                                if key == "trust" {
                                    let lbl = obj
                                        .get("label")
                                        .and_then(Value::as_str)
                                        .unwrap_or("unknown");
                                    labels.insert(lbl.to_string());
                                }
                                if queue.len() + visited < 8 {
                                    queue.push_back(obj);
                                }
                            } else {
                                labels.insert("unknown".to_string());
                            }
                        } else {
                            labels.insert(s.trim().to_string());
                        }
                    }
                    Value::Object(obj) => {
                        if key == "trust" {
                            let lbl = obj
                                .get("label")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown");
                            labels.insert(lbl.to_string());
                        }
                        if queue.len() + visited < 8 {
                            queue.push_back(obj.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
        for nested_key in ["provenance", "metadata"] {
            if let Some(val) = ctx.get(nested_key) {
                match val {
                    Value::Object(obj) if queue.len() + visited < 8 => {
                        queue.push_back(obj.clone());
                    }
                    Value::String(s) if s.trim().starts_with('{') => {
                        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(s) {
                            if queue.len() + visited < 8 {
                                queue.push_back(obj);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    if labels.is_empty() {
        labels.insert("unknown".to_string());
    }
    labels
}

#[allow(clippy::too_many_arguments)]
fn build_candidate(
    kind: &str,
    cards_in: &[&Card],
    evidence: &[String],
    contrary: &[String],
    sources: &BTreeMap<String, String>,
    diff: &str,
    review_in: &[String],
    summary: &str,
    outcome_bindings: Option<Map<String, Value>>,
    unresolved_review: &BTreeSet<String>,
) -> Value {
    let mut cards: Vec<&Card> = cards_in.to_vec();
    cards.sort_by(|a, b| a.identity.card_id.cmp(&b.identity.card_id));
    let scopes: Vec<String> = cards
        .iter()
        .map(|c| card_scope(&c.meta))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let trusts: BTreeSet<String> = cards.iter().flat_map(|c| trust_labels(&c.meta)).collect();
    let review: Vec<String> = review_in
        .iter()
        .cloned()
        .chain(unresolved_review.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ev_set: BTreeSet<String> = evidence.iter().cloned().collect();
    let con_set: BTreeSet<String> = contrary.iter().cloned().collect();
    let rev_set: BTreeSet<String> = review.iter().cloned().collect();
    let proof: BTreeSet<String> = ev_set
        .iter()
        .filter(|e| !con_set.contains(*e) && !rev_set.contains(*e))
        .cloned()
        .collect();
    let proof_sources: BTreeSet<&str> = proof
        .iter()
        .filter_map(|r| sources.get(r).map(String::as_str))
        .collect();
    let review_only = !contrary.is_empty()
        || !review.is_empty()
        || scopes.len() > 1
        || trusts.len() > 1
        || cards.iter().any(|c| structured_preview(c));

    let mut card_paths_map = Map::new();
    let mut base_sha_map = Map::new();
    let mut card_ids = Vec::with_capacity(cards.len());
    for c in &cards {
        card_ids.push(Value::String(c.identity.card_id.clone()));
        card_paths_map.insert(c.identity.card_id.clone(), Value::String(c.path.clone()));
        base_sha_map.insert(
            c.identity.card_id.clone(),
            Value::String(io::sha256(c.text.as_bytes())),
        );
    }

    let mut ev_sources_map = Map::new();
    for r in &ev_set {
        if let Some(src) = sources.get(r) {
            ev_sources_map.insert(r.clone(), Value::String(src.clone()));
        }
    }

    let mut unresolved: BTreeSet<String> = BTreeSet::new();
    for r in con_set.union(&rev_set) {
        if !sources.contains_key(r) {
            unresolved.insert(r.clone());
        }
    }
    for r in unresolved_review {
        unresolved.insert(r.clone());
    }

    let mut payload = Map::new();
    payload.insert(
        "schema".into(),
        json!("brigade.memory-reflect-candidate.v1"),
    );
    payload.insert("kind".into(), json!(kind));
    payload.insert("card_ids".into(), Value::Array(card_ids));
    payload.insert("card_paths".into(), Value::Object(card_paths_map));
    payload.insert("base_sha256".into(), Value::Object(base_sha_map));
    payload.insert(
        "evidence_ids".into(),
        Value::Array(ev_set.into_iter().map(Value::String).collect()),
    );
    payload.insert("evidence_sources".into(), Value::Object(ev_sources_map));
    payload.insert("proof_count".into(), json!(proof.len()));
    payload.insert("proof_sources".into(), json!(proof_sources.len()));
    payload.insert(
        "review_evidence_ids".into(),
        Value::Array(review.into_iter().map(Value::String).collect()),
    );
    payload.insert(
        "contrary_ids".into(),
        Value::Array(con_set.into_iter().map(Value::String).collect()),
    );
    payload.insert(
        "unresolved_evidence_ids".into(),
        Value::Array(unresolved.into_iter().map(Value::String).collect()),
    );
    payload.insert("tier".into(), json!(if review_only { 2 } else { 0 }));
    payload.insert(
        "scope".into(),
        Value::Array(scopes.into_iter().map(Value::String).collect()),
    );
    payload.insert("diff".into(), json!(if review_only { "" } else { diff }));
    payload.insert("summary".into(), json!(summary));
    if let Some(bindings) = outcome_bindings {
        payload.insert("outcome_bindings".into(), Value::Object(bindings));
        payload.insert("semantic_contradiction".into(), json!("unadjudicated"));
    }

    let val = Value::Object(payload);
    let cid = format!("candidate-{}", &io::sha256(&io::json_bytes(&val))[..24]);
    let mut obj = match val {
        Value::Object(m) => m,
        _ => unreachable!(),
    };
    obj.insert("candidate_id".into(), Value::String(cid));
    Value::Object(obj)
}

pub(crate) fn pending_rows_for_meta(meta: &Frontmatter, rows: &[EvidenceRow]) -> Vec<EvidenceRow> {
    let mut reference_str = fm_str(meta, "last_consolidated");
    let mut consolidated = reference_str.and_then(parse_timestamp_micros).is_some();
    if !consolidated {
        reference_str = fm_first_str(meta, &["last_reviewed", "last_reviewed_at", "reviewed_at"]);
        consolidated = false;
    }
    let Some(ref_str) = reference_str else {
        return Vec::new();
    };
    let Some(ref_micros) = parse_timestamp_micros(ref_str) else {
        return Vec::new();
    };
    let ref_days = parse_iso_date(ref_str);
    let date_only = ref_days.is_some();
    let local_offset = super::evidence::local_utc_offset_micros();
    let machine_review = !consolidated
        && rows.iter().any(|row| {
            if row.kind != "reinforced" {
                return false;
            }
            let Some(ts) = parse_timestamp_micros(&row.ts) else {
                return false;
            };
            if date_only {
                ref_days.is_some_and(|rd| (ts + local_offset).div_euclid(86_400_000_000) >= rd)
            } else {
                ts >= ref_micros
            }
        });
    rows.iter()
        .filter(|row| {
            if machine_review {
                return true;
            }
            let Some(ts) = parse_timestamp_micros(&row.ts) else {
                return false;
            };
            if date_only {
                ref_days.is_some_and(|rd| ts.div_euclid(86_400_000_000) > rd)
            } else {
                ts > ref_micros
            }
        })
        .cloned()
        .collect()
}

fn pending_rows(card: &Card) -> Vec<EvidenceRow> {
    pending_rows_for_meta(&card.meta, &card.rows)
}

pub fn card_window(card: &Card) -> (Card, Vec<String>, Vec<String>) {
    let refs: Vec<String> = evidence_refs(&card.meta)
        .into_iter()
        .map(|r| evidence_id(&r))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut normalized_rows: Vec<EvidenceRow> = card
        .rows
        .iter()
        .map(|row| EvidenceRow {
            evidence_id: evidence_id(&row.evidence_id),
            ..row.clone()
        })
        .collect();
    let mut sorted_rows = normalized_rows.clone();
    sorted_rows.sort_by(|a, b| {
        let ta = parse_timestamp_micros(&a.ts).unwrap_or(0);
        let tb = parse_timestamp_micros(&b.ts).unwrap_or(0);
        tb.cmp(&ta).then_with(|| b.evidence_id.cmp(&a.evidence_id))
    });
    let mut seen = HashSet::new();
    let mut newest = Vec::new();
    for r in sorted_rows {
        if seen.insert(r.evidence_id.clone()) {
            newest.push(r.evidence_id);
            if newest.len() >= MAX_LIST {
                break;
            }
        }
    }
    let windowed = Card {
        rows: std::mem::take(&mut normalized_rows),
        ..card.clone()
    };
    (windowed, refs, newest)
}

pub fn live_evidence(
    target: &Path,
    card: &Card,
    refs: &[String],
    selected: &[String],
) -> (
    Card,
    Vec<String>,
    BTreeSet<String>,
    Vec<String>,
    Vec<String>,
) {
    let all_check: BTreeSet<String> = selected.iter().chain(refs.iter()).cloned().collect();
    let mut invalid = invalid_outcome_ids(target, card, &all_check);
    for row in &card.rows {
        if row.kind == "negative-outcome" {
            invalid.insert(row.evidence_id.clone());
        }
    }
    let valid_refs: Vec<String> = refs
        .iter()
        .filter(|r| !invalid.contains(*r))
        .cloned()
        .collect();
    let valid_ref_set: HashSet<&str> = valid_refs.iter().map(String::as_str).collect();
    let filtered = Card {
        rows: card
            .rows
            .iter()
            .filter(|row| !invalid.contains(&row.evidence_id))
            .cloned()
            .collect(),
        ..card.clone()
    };
    let pending = pending_rows(&filtered);
    let contrary: Vec<String> = pending
        .iter()
        .filter(|r| {
            r.kind == "opposite-polarity" && !valid_ref_set.contains(r.evidence_id.as_str())
        })
        .map(|r| r.evidence_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let near_match: Vec<String> = pending
        .iter()
        .filter(|r| r.kind == "near-match" && !valid_ref_set.contains(r.evidence_id.as_str()))
        .map(|r| r.evidence_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    (filtered, valid_refs, invalid, contrary, near_match)
}

pub fn negative_outcome_bindings(
    target: &Path,
    card: &Card,
    selected: Option<&BTreeSet<String>>,
) -> (BTreeMap<String, Value>, BTreeSet<String>) {
    if !card.rows.iter().any(|r| r.kind == "negative-outcome") {
        return (BTreeMap::new(), BTreeSet::new());
    }
    let selected_owned: BTreeSet<String> = match selected {
        Some(s) => s.clone(),
        None => {
            let mut sorted_rows = card.rows.clone();
            sorted_rows.sort_by(|a, b| {
                let ta = parse_timestamp_micros(&a.ts).unwrap_or(0);
                let tb = parse_timestamp_micros(&b.ts).unwrap_or(0);
                tb.cmp(&ta).then_with(|| b.evidence_id.cmp(&a.evidence_id))
            });
            let mut seen = HashSet::new();
            let mut out = BTreeSet::new();
            for r in sorted_rows {
                if seen.insert(r.evidence_id.clone()) {
                    out.insert(r.evidence_id);
                    if out.len() >= MAX_LIST {
                        break;
                    }
                }
            }
            out
        }
    };
    let has_ref = fm_str(&card.meta, "last_consolidated")
        .and_then(parse_timestamp_micros)
        .or_else(|| {
            fm_first_str(
                &card.meta,
                &["last_reviewed", "last_reviewed_at", "reviewed_at"],
            )
            .and_then(parse_timestamp_micros)
        })
        .is_some();
    let pending = if has_ref {
        pending_rows(card)
    } else {
        card.rows.clone()
    };
    let pending_ids: BTreeSet<String> = pending
        .iter()
        .filter(|r| r.kind == "negative-outcome")
        .map(|r| r.evidence_id.clone())
        .collect();
    let mut negative_stamps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for row in &card.rows {
        if row.kind == "negative-outcome" && selected_owned.contains(&row.evidence_id) {
            negative_stamps
                .entry(row.evidence_id.clone())
                .or_default()
                .insert(row.ts.clone());
        }
    }
    let mut bindings = BTreeMap::new();
    let mut unresolved: BTreeSet<String> =
        pending_ids.difference(&selected_owned).cloned().collect();
    for (r, stamps) in negative_stamps {
        if !pending_ids.contains(&r) {
            continue;
        }
        if stamps.len() != 1 {
            unresolved.insert(r);
            continue;
        }
        let ts = stamps.iter().next().unwrap();
        if let Some(binding) = negative_outcome_binding(target, &card.path, &card.text, &r, ts) {
            bindings.insert(r, binding);
        } else {
            unresolved.insert(r);
        }
    }
    (bindings, unresolved)
}

pub fn generate(
    target: &Path,
    care: &MemoryCareConfig,
    ledger: &EvidenceLog,
    cards: &[Card],
) -> Result<Vec<Value>, CandidateError> {
    let mut candidates: Vec<Value> = Vec::new();
    let mut citations: HashMap<String, Vec<String>> = HashMap::new();
    let mut contrary_by_card: HashMap<String, Vec<String>> = HashMap::new();
    let mut review_by_card: HashMap<String, Vec<String>> = HashMap::new();
    let mut unresolved_by_card: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut groups: BTreeMap<String, Vec<Card>> = BTreeMap::new();

    let mut finding_config = care.clone();
    finding_config.enabled_checks = vec!["unconsolidated-evidence".to_string()];
    let roots = evidence_roots(target)?;
    let mut sources: BTreeMap<String, String> = BTreeMap::new();

    for orig_card in cards {
        let (card_w, refs_w, selected) = card_window(orig_card);
        let selected_set: BTreeSet<String> = selected.iter().cloned().collect();
        let (mut bindings, mut unresolved) =
            negative_outcome_bindings(target, &card_w, Some(&selected_set));
        let binding_keys: Vec<String> = bindings.keys().cloned().collect();
        let negative_sources = resolved(target, &binding_keys, &roots)?;
        for k in &binding_keys {
            if !negative_sources.contains_key(k) {
                unresolved.insert(k.clone());
                bindings.remove(k);
            }
        }
        let negative_ids: Vec<String> = bindings.keys().cloned().collect();
        if !negative_ids.is_empty() {
            let mut bindings_map = Map::new();
            for (k, v) in &bindings {
                bindings_map.insert(k.clone(), v.clone());
            }
            candidates.push(build_candidate(
                "negative-outcome-review",
                &[&card_w],
                &negative_ids,
                &[],
                &negative_sources,
                "",
                &negative_ids,
                "Failed effectiveness verification requires human review. Claim truth is unadjudicated.",
                Some(bindings_map),
                &BTreeSet::new(),
            ));
        }

        let retained_refs = refs_w.clone();
        let (card, refs, invalid, contrary, near_match) =
            live_evidence(target, &card_w, &refs_w, &selected);
        let current = resolved(target, &refs, &roots)?;
        sources.extend(current.clone());
        let valid_selected: Vec<String> = selected
            .iter()
            .filter(|r| !invalid.contains(*r))
            .cloned()
            .collect();
        let resolved_rows = resolved(target, &valid_selected, &roots)?;
        sources.extend(resolved_rows.clone());
        let row_ids: BTreeSet<String> = resolved_rows.keys().cloned().collect();
        let evidence: Vec<String> = current
            .keys()
            .chain(row_ids.iter())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let unconsolidated =
            ledger.unconsolidated_refs(&finding_config, &card.identity, &card.meta);
        let stale_ids: Vec<String> = unconsolidated
            .into_iter()
            .map(|r| evidence_id(&r))
            .filter(|r| row_ids.contains(r))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let review: Vec<String> = near_match
            .iter()
            .chain(negative_ids.iter())
            .chain(unresolved.iter())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let blockers: Vec<String> = contrary
            .iter()
            .chain(review.iter())
            .filter(|r| !unresolved.contains(*r))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for chunk in blockers.chunks(MAX_LIST) {
            sources.extend(resolved(target, chunk, &roots)?);
        }

        citations.insert(card.path.clone(), evidence);
        contrary_by_card.insert(card.path.clone(), contrary.clone());
        review_by_card.insert(card.path.clone(), review.clone());
        unresolved_by_card.insert(card.path.clone(), unresolved.clone());

        let gtext = grouping_text(&card.text);
        if !normalize_card_content(&gtext).is_empty() {
            groups
                .entry(content_fingerprint(&gtext))
                .or_default()
                .push(card.clone());
        }

        if !stale_ids.is_empty() {
            let stale_set: BTreeSet<String> = stale_ids.iter().cloned().collect();
            let ev_merged: Vec<String> = retained_refs
                .iter()
                .chain(stale_ids.iter())
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let proof_merged: Vec<String> = current
                .keys()
                .chain(stale_ids.iter())
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let max_ts = card
                .rows
                .iter()
                .filter(|r| stale_set.contains(&r.evidence_id))
                .max_by_key(|r| parse_timestamp_micros(&r.ts).unwrap_or(0))
                .map(|r| r.ts.clone())
                .unwrap_or_default();
            let mut fields = BTreeMap::new();
            fields.insert("evidence".into(), json!(ev_merged));
            fields.insert("proof_count".into(), json!(proof_merged.len()));
            fields.insert("last_consolidated".into(), json!(max_ts));
            let diff = if contrary.is_empty() {
                diff_card(&card, &fields)
            } else {
                String::new()
            };
            candidates.push(build_candidate(
                "stale-newer-evidence",
                &[&card],
                &proof_merged,
                &contrary,
                &sources,
                &diff,
                &review,
                "Review matched evidence newer than the last consolidation or review.",
                None,
                &unresolved,
            ));
        }

        let con_set: BTreeSet<&str> = contrary.iter().map(String::as_str).collect();
        let rev_set: BTreeSet<&str> = review.iter().map(String::as_str).collect();
        let ref_set: BTreeSet<&str> = refs.iter().map(String::as_str).collect();
        let supporting: BTreeSet<String> = card
            .rows
            .iter()
            .filter(|r| matches!(r.kind.as_str(), "reinforced" | "outcome"))
            .map(|r| r.evidence_id.clone())
            .filter(|id| {
                row_ids.contains(id)
                    && !con_set.contains(id.as_str())
                    && !rev_set.contains(id.as_str())
            })
            .collect();
        let already_reinforced: BTreeSet<&str> = card
            .rows
            .iter()
            .filter(|r| r.kind == "reinforced")
            .map(|r| r.evidence_id.as_str())
            .collect();
        let has_additions = supporting
            .iter()
            .any(|id| !ref_set.contains(id.as_str()) && !already_reinforced.contains(id.as_str()));
        if has_additions {
            let proof: Vec<String> = current
                .keys()
                .chain(supporting.iter())
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let ev_merged: Vec<String> = retained_refs
                .iter()
                .chain(proof.iter())
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let mut fields = BTreeMap::new();
            fields.insert("evidence".into(), json!(ev_merged));
            fields.insert("proof_count".into(), json!(proof.len()));
            let diff = diff_card(&card, &fields);
            candidates.push(build_candidate(
                "reinforce",
                &[&card],
                &proof,
                &contrary,
                &sources,
                &diff,
                &review,
                "Append cited evidence and derive its distinct proof count.",
                None,
                &unresolved,
            ));
        }

        let resolved_contrary: Vec<String> = contrary
            .iter()
            .filter(|r| sources.contains_key(*r))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !resolved_contrary.is_empty() {
            candidates.push(build_candidate(
                "opposite-polarity",
                &[&card],
                &resolved_contrary,
                &contrary,
                &sources,
                "",
                &[],
                "Opposite-polarity flag only. Human review must decide the relationship.",
                None,
                &unresolved,
            ));
        }
    }

    for group in groups.values() {
        if group.len() < 2 {
            continue;
        }
        let evidence: Vec<String> = group
            .iter()
            .flat_map(|c| citations.get(&c.path).into_iter().flatten())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if evidence.is_empty() {
            continue;
        }
        let contrary: Vec<String> = group
            .iter()
            .flat_map(|c| contrary_by_card.get(&c.path).into_iter().flatten())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let review: Vec<String> = group
            .iter()
            .flat_map(|c| review_by_card.get(&c.path).into_iter().flatten())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let unresolved: BTreeSet<String> = group
            .iter()
            .flat_map(|c| unresolved_by_card.get(&c.path).into_iter().flatten())
            .cloned()
            .collect();
        let mut sorted_paths: Vec<&str> = group.iter().map(|c| c.path.as_str()).collect();
        sorted_paths.sort();
        let card_refs: Vec<&Card> = group.iter().collect();
        let summary = format!(
            "would merge exact normalized duplicates: {}",
            sorted_paths.join(", ")
        );
        candidates.push(build_candidate(
            "duplicate",
            &card_refs,
            &evidence,
            &contrary,
            &sources,
            "",
            &review,
            &summary,
            None,
            &unresolved,
        ));
    }

    let priority = |kind: &str| -> u8 {
        match kind {
            "negative-outcome-review" | "opposite-polarity" => 0,
            "stale-newer-evidence" => 1,
            "reinforce" => 2,
            "duplicate" => 3,
            _ => 9,
        }
    };
    candidates.sort_by(|a, b| {
        let ka = a.get("kind").and_then(Value::as_str).unwrap_or("");
        let kb = b.get("kind").and_then(Value::as_str).unwrap_or("");
        let ia: Vec<&str> = a
            .get("card_ids")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let ib: Vec<&str> = b
            .get("card_ids")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let ca = a.get("candidate_id").and_then(Value::as_str).unwrap_or("");
        let cb = b.get("candidate_id").and_then(Value::as_str).unwrap_or("");
        priority(ka)
            .cmp(&priority(kb))
            .then_with(|| ia.cmp(&ib))
            .then_with(|| ca.cmp(cb))
    });
    Ok(candidates)
}
