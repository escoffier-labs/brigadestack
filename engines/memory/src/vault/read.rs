//! Operator-vault read path: `vault-index`, `vault-search`, `vault-show`,
//! and `vault-doctor` (`memory_vault.py`).

use crate::card_reads;
use crate::cards;
use crate::config as memory_config;
use crate::identity::{
    card_identity_from_text, normalized_relative_path, posix_stem, valid_card_id,
};
use crate::pyjson::{self, Style};
use crate::vault::config::{
    CONFIG_REL_PATH, DOCTOR_SCHEMA, INDEX_REL_PATH, INDEX_SCHEMA, PROJECTION_FOLDER,
    RECEIPT_SCHEMA, SCHEMA_VERSION, SEARCH_SCHEMA, SHOW_SCHEMA, TRUST_UNTRUSTED_VAULT,
    VAULT_REDACTED, VaultConfig, index_path, load_config, require_config, resolve_scope,
    vault_fingerprint,
};
use crate::vault::fs as vfs;
use crate::vault::redact::Redactor;
use crate::{Error, Result, fsio, pytime};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

pub const DEFAULT_LIMIT: usize = 10;
pub const MIN_LIMIT: usize = 1;
pub const MAX_LIMIT: usize = 100;
pub const SNIPPET_CHARS: usize = 240;
pub const SHOW_BODY_CHARS: usize = 32_768;
pub const INDEX_BODY_CHARS: usize = 512_000;
pub const TITLE_EXACT_SCORE: i64 = 1000;
pub const TITLE_TOKEN_SCORE: i64 = 50;
pub const TAG_TOKEN_SCORE: i64 = 30;
pub const PATH_TOKEN_SCORE: i64 = 10;

static WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_]+").expect("static regex"));
static FRONTMATTER_LIST_ITEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[\t ]+-\s+(.*)$").expect("static regex"));
static TAG_SPLIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\s/_-]+").expect("static regex"));
static PATH_SPLIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\s._-]+").expect("static regex"));

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FmVal {
    Str(String),
    Bool(bool),
    Null,
    List(Vec<String>),
}

/// Validate `--limit` for `vault-search` (1..=100).
pub fn validate_limit(limit: i64) -> Result<usize> {
    if !(MIN_LIMIT as i64..=MAX_LIMIT as i64).contains(&limit) {
        return Err(Error::Invalid(format!(
            "--limit must be between {MIN_LIMIT} and {MAX_LIMIT}"
        )));
    }
    Ok(limit as usize)
}

/// Walk allowlisted roots and write the derived index. Never writes to the vault.
pub fn build_index(target: &Path) -> Result<Value> {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    let config = require_config(&target_resolved)?;
    let (notes, skipped) = collect_notes(&config)?;
    let built_at = pytime::utc_now_iso_z();
    let index_notes: Vec<Value> = notes.iter().map(index_record).collect();
    let document = json!({
        "schema": INDEX_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "built_at": built_at,
        "vault_fingerprint": vault_fingerprint(&config),
        "notes": index_notes,
        "skipped": skipped,
    });
    let path = index_path(&target_resolved);
    let serialized = format!("{}\n", pyjson::dumps(&document, Style::Indent2));
    vfs::write_owner_only(&path, &serialized)?;
    Ok(json!({
        "schema": RECEIPT_SCHEMA,
        "built_at": built_at,
        "indexed": notes.len(),
        "skipped": skipped,
        "scopes": scope_counts(&notes, &config),
        "index_path": INDEX_REL_PATH,
        "vault": VAULT_REDACTED,
    }))
}

/// Search allowlisted operator-vault roots and return ranked untrusted hits.
pub fn search_payload(
    target: &Path,
    query: &str,
    scope: Option<&str>,
    limit: i64,
    include_archived: bool,
    redactor: Redactor<'_>,
) -> Result<Value> {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    let limit_usize = validate_limit(limit)?;
    let normalized_query = normalize(query);
    if normalized_query.is_empty() {
        return Err(Error::Invalid("query must not be empty".into()));
    }
    let config = require_config(&target_resolved)?;
    let selected = resolve_scope(&config, scope)?;
    let notes = notes_for_search(&target_resolved, &config)?;
    let query_tokens = query_tokens(&normalized_query);
    let mut hits: Vec<Value> = Vec::new();
    for note in &notes {
        if let Some(ref want_scope) = selected {
            if note.get("scope").and_then(Value::as_str) != Some(want_scope.as_str()) {
                continue;
            }
        }
        if note
            .get("archived")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && !include_archived
        {
            continue;
        }
        let score = score_note(note, &normalized_query, &query_tokens);
        if score <= 0 {
            continue;
        }
        hits.push(build_hit(note, score, &query_tokens, redactor));
    }
    hits.sort_by(|a, b| {
        let sa = a.get("score").and_then(Value::as_i64).unwrap_or(0);
        let sb = b.get("score").and_then(Value::as_i64).unwrap_or(0);
        let pa = a.get("relative_path").and_then(Value::as_str).unwrap_or("");
        let pb = b.get("relative_path").and_then(Value::as_str).unwrap_or("");
        let ia = a.get("id").and_then(Value::as_str).unwrap_or("");
        let ib = b.get("id").and_then(Value::as_str).unwrap_or("");
        sb.cmp(&sa)
            .then_with(|| pa.cmp(pb))
            .then_with(|| ia.cmp(ib))
    });
    let match_count = hits.len();
    hits.truncate(limit_usize);
    Ok(json!({
        "schema": SEARCH_SCHEMA,
        "query": query,
        "scope": selected,
        "limit": limit_usize,
        "include_archived": include_archived,
        "match_count": match_count,
        "hits": hits,
        "vault": VAULT_REDACTED,
        "trust": TRUST_UNTRUSTED_VAULT,
    }))
}

/// Protect identifiable projected cards. Ordinary notes and maps have no card to protect.
fn record_projected_reads(target: &Path, notes: &[&Value]) {
    let ids: HashSet<String> = notes
        .iter()
        .filter_map(|note| {
            let rel = note
                .get("relative_path")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !rel.split(['/', '\\']).any(|part| part == PROJECTION_FOLDER) {
                return None;
            }
            let id = note.get("id").and_then(Value::as_str)?;
            (!id.is_empty()).then(|| id.to_string())
        })
        .collect();
    if ids.is_empty() {
        return;
    }
    let Ok(cfg) = memory_config::config_or_default(target) else {
        return;
    };
    let Ok(discovered) = cards::discover(target, &cfg) else {
        return;
    };
    let mut opened: Vec<(String, String)> = Vec::new();
    for card in discovered {
        let Ok(bytes) = fsio::read_bounded(&card.path, fsio::MAX_CARD_BYTES) else {
            continue;
        };
        let Ok(raw) = String::from_utf8(bytes) else {
            continue;
        };
        let text = fsio::universal_newlines(&raw);
        if ids.contains(&card_identity_from_text(&text, &card.rel)) {
            opened.push((text, card.rel));
        }
    }
    for (text, rel) in opened {
        card_reads::record_content(target, &text, &rel);
    }
}

/// Show one vault note by stable id, alias, or vault-relative path.
pub fn show_payload(target: &Path, note_id: &str, redactor: Redactor<'_>) -> Result<Value> {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    if note_id.trim().is_empty() {
        return Err(Error::Invalid("note-id must not be empty".into()));
    }
    let config = require_config(&target_resolved)?;
    let notes = notes_for_search(&target_resolved, &config)?;
    let note = resolve_note(&notes, note_id.trim())?;
    let live = reread_note(&config, note);
    let source = live.as_ref().unwrap_or(note);
    record_projected_reads(&target_resolved, &[source]);

    let raw_body = source.get("body").and_then(Value::as_str).unwrap_or("");
    let redacted_body = redactor(&collapse(raw_body));
    let mut body = redacted_body;
    let mut truncated = false;
    if body.chars().count() > SHOW_BODY_CHARS {
        body = body.chars().take(SHOW_BODY_CHARS).collect();
        truncated = true;
    }
    let tags: Vec<String> = source
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|v| redactor(v.as_str().unwrap_or("")))
                .collect()
        })
        .unwrap_or_default();
    let aliases: Vec<String> = source
        .get("aliases")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|v| redactor(v.as_str().unwrap_or("")))
                .collect()
        })
        .unwrap_or_default();

    Ok(json!({
        "schema": SHOW_SCHEMA,
        "id": source.get("id").and_then(Value::as_str).unwrap_or(""),
        "title": redactor(source.get("title").and_then(Value::as_str).unwrap_or("")),
        "scope": source.get("scope").and_then(Value::as_str).unwrap_or(""),
        "relative_path": source.get("relative_path").and_then(Value::as_str).unwrap_or(""),
        "content_hash": source.get("content_hash").and_then(Value::as_str).unwrap_or(""),
        "updated_at": source.get("updated_at").and_then(Value::as_str).unwrap_or(""),
        "tags": tags,
        "snippet": build_snippet(raw_body, &[], redactor),
        "trust": TRUST_UNTRUSTED_VAULT,
        "aliases": aliases,
        "archived": source.get("archived").and_then(Value::as_bool).unwrap_or(false),
        "body": body,
        "truncated": truncated,
        "vault": VAULT_REDACTED,
    }))
}

/// Check operator-vault read-path config, roots, and derived index.
pub fn doctor_payload(target: &Path) -> Value {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    let mut checks: Vec<Value> = Vec::new();
    let mut config: Option<VaultConfig> = None;

    match load_config(&target_resolved) {
        Err(exc) => {
            checks.push(json!({
                "status": "fail",
                "name": "vault_config",
                "detail": exc.to_string(),
            }));
        }
        Ok(None) => {
            checks.push(json!({
                "status": "warn",
                "name": "vault_config",
                "detail": "missing .brigade/vault.toml; vault-search is inert until configured",
            }));
        }
        Ok(Some(cfg)) => {
            checks.push(json!({
                "status": "ok",
                "name": "vault_config",
                "detail": CONFIG_REL_PATH,
            }));
            if !cfg.vault.is_dir() {
                checks.push(json!({
                    "status": "fail",
                    "name": "vault_path",
                    "detail": "configured vault is not a directory",
                }));
            } else {
                checks.push(json!({
                    "status": "ok",
                    "name": "vault_path",
                    "detail": VAULT_REDACTED,
                }));
            }
            if cfg.roots.is_empty() {
                checks.push(json!({
                    "status": "warn",
                    "name": "vault_roots",
                    "detail": "no roots configured; vault-search is inert",
                }));
            } else {
                for root in &cfg.roots {
                    if vfs::verify_contained_dir(&cfg.vault, &root.path).is_err() {
                        let status = if root.optional { "warn" } else { "fail" };
                        let detail = if root.optional {
                            format!("optional root missing: {}", root.scope)
                        } else {
                            format!("required root missing or escapes the vault: {}", root.scope)
                        };
                        checks.push(json!({
                            "status": status,
                            "name": format!("root:{}", root.scope),
                            "detail": detail,
                        }));
                    } else {
                        checks.push(json!({
                            "status": "ok",
                            "name": format!("root:{}", root.scope),
                            "detail": root.path,
                        }));
                    }
                }
            }
            config = Some(cfg);
        }
    }

    let index_file = index_path(&target_resolved);
    let index_doc = read_index(&target_resolved);
    if !index_file.is_file() {
        checks.push(json!({
            "status": "warn",
            "name": "vault_index",
            "detail": format!("missing {INDEX_REL_PATH}; run brigade memory vault-index"),
        }));
    } else if index_doc.is_none() {
        checks.push(json!({
            "status": "fail",
            "name": "vault_index",
            "detail": "index is unreadable or unsupported",
        }));
    } else if let Some(ref doc) = index_doc {
        let mode = vfs::file_mode(&index_file);
        if let Some(m) = mode {
            if m & 0o077 != 0 {
                checks.push(json!({
                    "status": "fail",
                    "name": "vault_index_permissions",
                    "detail": format!("index must be owner-readable only (got {m:04o})"),
                }));
            } else {
                checks.push(json!({
                    "status": "ok",
                    "name": "vault_index_permissions",
                    "detail": format!("{m:04o}"),
                }));
            }
        } else {
            checks.push(json!({
                "status": "ok",
                "name": "vault_index_permissions",
                "detail": "ok",
            }));
        }
        let note_count = doc
            .get("notes")
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        let built_at = doc
            .get("built_at")
            .and_then(Value::as_str)
            .unwrap_or("None");
        checks.push(json!({
            "status": "ok",
            "name": "vault_index",
            "detail": format!("{INDEX_REL_PATH} notes={note_count} built_at={built_at}"),
        }));
        if let Some(ref cfg) = config {
            if doc.get("vault_fingerprint").and_then(Value::as_str)
                != Some(vault_fingerprint(cfg).as_str())
            {
                checks.push(json!({
                    "status": "warn",
                    "name": "vault_index_stale",
                    "detail": "index was built for a different vault or root allowlist; run brigade memory vault-index",
                }));
            }
            let extra_scopes = index_root_drift(doc, cfg);
            if !extra_scopes.is_empty() {
                checks.push(json!({
                    "status": "warn",
                    "name": "vault_index_roots",
                    "detail": format!(
                        "index still contains revoked scope(s): {}; run brigade memory vault-index",
                        extra_scopes.join(", ")
                    ),
                }));
            }
            let empty = Vec::new();
            let notes_arr = doc.get("notes").and_then(Value::as_array).unwrap_or(&empty);
            let collisions = id_collisions(notes_arr);
            if !collisions.is_empty() {
                checks.push(json!({
                    "status": "warn",
                    "name": "vault_identity_collisions",
                    "detail": format!("{} duplicate note id(s)", collisions.len()),
                }));
            }
        }
    }

    let valid = !checks
        .iter()
        .any(|c| c.get("status").and_then(Value::as_str) == Some("fail"));
    let next_action = if valid && config.as_ref().is_some_and(|c| !c.roots.is_empty()) {
        Value::Null
    } else {
        Value::String(
            "write .brigade/vault.toml with vault, [[roots]] {scope, path, optional}, and schema_version = 1"
                .into(),
        )
    };

    json!({
        "schema": DOCTOR_SCHEMA,
        "valid": valid,
        "config_path": CONFIG_REL_PATH,
        "index_path": INDEX_REL_PATH,
        "vault": VAULT_REDACTED,
        "checks": checks,
        "next_action": next_action,
    })
}

/// Rank one note using the settled vault-search weights.
pub fn score_note(note: &Value, normalized_query: &str, query_tokens: &[String]) -> i64 {
    let title = normalize(note.get("title").and_then(Value::as_str).unwrap_or(""));
    let mut score = if !title.is_empty() && title == normalized_query {
        TITLE_EXACT_SCORE
    } else {
        0
    };
    let title_tokens: HashSet<&str> = if title.is_empty() {
        HashSet::new()
    } else {
        title.split_whitespace().collect()
    };
    let tag_tokens = tag_tokens(note.get("tags"));
    let path_tokens = path_tokens(
        note.get("relative_path")
            .and_then(Value::as_str)
            .unwrap_or(""),
    );
    let body_counts = token_counts(note.get("body").and_then(Value::as_str).unwrap_or(""));
    for token in query_tokens {
        if title_tokens.contains(token.as_str()) {
            score += TITLE_TOKEN_SCORE;
        }
        if tag_tokens.contains(token.as_str()) {
            score += TAG_TOKEN_SCORE;
        }
        if path_tokens.contains(token.as_str()) {
            score += PATH_TOKEN_SCORE;
        }
        score += body_counts.get(token.as_str()).copied().unwrap_or(0);
    }
    score
}

/// Parse the lightweight YAML-like frontmatter block used by Obsidian notes.
pub fn parse_frontmatter(text: &str) -> BTreeMap<String, FmVal> {
    if !text.starts_with("---\n") && !text.starts_with("---\r\n") {
        return BTreeMap::new();
    }
    let lines: Vec<&str> = text.lines().collect();
    let Some(end) = (1..lines.len()).find(|&idx| lines[idx].trim() == "---") else {
        return BTreeMap::new();
    };
    let mut data: BTreeMap<String, FmVal> = BTreeMap::new();
    let mut current_key: Option<String> = None;
    let mut current_list: Option<Vec<String>> = None;

    for &raw in &lines[1..end] {
        if let Some(caps) = FRONTMATTER_LIST_ITEM.captures(raw) {
            if let Some(ref mut list) = current_list {
                let item = caps.get(1).map(|m| m.as_str()).unwrap_or("").trim();
                list.push(unquote(item));
                continue;
            }
        }
        if !raw.contains(':') || raw.chars().next().is_some_and(char::is_whitespace) {
            continue;
        }
        if let (Some(k), Some(l)) = (current_key.take(), current_list.take()) {
            data.insert(k, FmVal::List(l));
        }
        let Some((k_raw, v_raw)) = raw.split_once(':') else {
            continue;
        };
        let key = k_raw.trim();
        let value = v_raw.trim();
        if key.is_empty() {
            continue;
        }
        if value.is_empty() || value == "|" {
            current_key = Some(key.to_string());
            current_list = Some(Vec::new());
            continue;
        }
        if value.starts_with('[') && value.ends_with(']') {
            data.insert(key.to_string(), FmVal::List(parse_inline_list(value)));
            continue;
        }
        data.insert(key.to_string(), coerce_scalar(value));
    }
    if let (Some(k), Some(l)) = (current_key, current_list) {
        data.insert(k, FmVal::List(l));
    }
    data
}

pub fn format_index_text(payload: &Value) -> String {
    let indexed = payload.get("indexed").and_then(Value::as_u64).unwrap_or(0);
    let scopes = payload
        .get("scopes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut lines = vec![format!(
        "memory vault-index: indexed={indexed} scopes={}",
        scopes.len()
    )];
    for scope in scopes {
        let name = scope.get("scope").and_then(Value::as_str).unwrap_or("");
        let count = scope.get("indexed").and_then(Value::as_u64).unwrap_or(0);
        lines.push(format!("- {name}  {count} note(s)"));
    }
    lines.join("\n")
}

pub fn format_search_text(payload: &Value) -> String {
    let query = payload.get("query").and_then(Value::as_str).unwrap_or("");
    let match_count = payload
        .get("match_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut lines = vec![format!(
        "memory vault-search: {query} ({match_count} hit(s))"
    )];
    if let Some(hits) = payload.get("hits").and_then(Value::as_array) {
        for hit in hits {
            let scope = hit.get("scope").and_then(Value::as_str).unwrap_or("");
            let rel = hit
                .get("relative_path")
                .and_then(Value::as_str)
                .unwrap_or("");
            let score = hit.get("score").and_then(Value::as_i64).unwrap_or(0);
            let title = hit.get("title").and_then(Value::as_str).unwrap_or("");
            lines.push(format!("- [{scope}] {rel}  [{score}]  {title}"));
            if let Some(snippet) = hit.get("snippet").and_then(Value::as_str) {
                if !snippet.is_empty() {
                    lines.push(format!("  {snippet}"));
                }
            }
        }
    }
    lines.join("\n")
}

pub fn format_show_text(payload: &Value) -> String {
    let id = payload.get("id").and_then(Value::as_str).unwrap_or("");
    let title = payload.get("title").and_then(Value::as_str).unwrap_or("");
    let scope = payload.get("scope").and_then(Value::as_str).unwrap_or("");
    let rel = payload
        .get("relative_path")
        .and_then(Value::as_str)
        .unwrap_or("");
    let hash = payload
        .get("content_hash")
        .and_then(Value::as_str)
        .unwrap_or("");
    let trust = payload.get("trust").and_then(Value::as_str).unwrap_or("");
    let body = payload.get("body").and_then(Value::as_str).unwrap_or("");
    [
        format!("memory vault-show: {id}"),
        format!("title: {title}"),
        format!("scope: {scope}"),
        format!("relative_path: {rel}"),
        format!("content_hash: {hash}"),
        format!("trust: {trust}"),
        body.to_string(),
    ]
    .join("\n")
}

pub fn format_doctor_text(payload: &Value) -> String {
    let mut lines = vec!["memory vault-doctor".to_string()];
    if let Some(checks) = payload.get("checks").and_then(Value::as_array) {
        for check in checks {
            let status = check.get("status").and_then(Value::as_str).unwrap_or("");
            let name = check.get("name").and_then(Value::as_str).unwrap_or("");
            let detail = check.get("detail").and_then(Value::as_str).unwrap_or("");
            lines.push(format!("[{status}] {name}: {detail}"));
        }
    }
    lines.join("\n")
}

fn notes_for_search(target: &Path, config: &VaultConfig) -> Result<Vec<Value>> {
    let mut document = read_index(target);
    let expected_fp = vault_fingerprint(config);
    if document
        .as_ref()
        .and_then(|d| d.get("vault_fingerprint"))
        .and_then(Value::as_str)
        != Some(expected_fp.as_str())
    {
        let _ = build_index(target)?;
        document = read_index(target);
        if document.is_none() {
            return Err(Error::Invalid("failed to build vault index".into()));
        }
    }
    let notes = document
        .as_ref()
        .and_then(|d| d.get("notes"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter(|v| v.is_object()).cloned().collect())
        .unwrap_or_default();
    Ok(notes)
}

fn collect_notes(config: &VaultConfig) -> Result<(Vec<Value>, Vec<Value>)> {
    let mut notes: Vec<Value> = Vec::new();
    let mut skipped: Vec<Value> = Vec::new();
    for root in &config.roots {
        match vfs::iter_contained_markdown(&config.vault, &root.path) {
            Err(_) => {
                skipped.push(json!({
                    "scope": root.scope,
                    "reason": if root.optional { "optional-missing" } else { "missing-or-escaped" },
                }));
                if root.optional {
                    continue;
                }
                return Err(Error::Invalid(format!(
                    "required root missing or escapes the vault: {}",
                    root.scope
                )));
            }
            Ok(files) => {
                for (relative, data, mtime) in files {
                    let stem = posix_stem(&relative).to_string();
                    notes.push(note_from_bytes(&data, &root.scope, &relative, &stem, mtime));
                }
            }
        }
    }
    notes.sort_by(|a, b| {
        let sa = a.get("scope").and_then(Value::as_str).unwrap_or("");
        let sb = b.get("scope").and_then(Value::as_str).unwrap_or("");
        let pa = a.get("relative_path").and_then(Value::as_str).unwrap_or("");
        let pb = b.get("relative_path").and_then(Value::as_str).unwrap_or("");
        let ia = a.get("id").and_then(Value::as_str).unwrap_or("");
        let ib = b.get("id").and_then(Value::as_str).unwrap_or("");
        sa.cmp(sb).then_with(|| pa.cmp(pb)).then_with(|| ia.cmp(ib))
    });
    Ok((notes, skipped))
}

fn note_from_bytes(data: &[u8], scope: &str, relative_path: &str, stem: &str, mtime: f64) -> Value {
    let text = String::from_utf8_lossy(data);
    let frontmatter = parse_frontmatter(&text);
    let body = without_frontmatter(&text);
    let title = note_title(&frontmatter, body, stem);
    let tags = fm_string_list(frontmatter.get("tags"));
    let aliases = note_aliases(&frontmatter, relative_path);
    let id = note_id(&frontmatter, relative_path);
    let body_capped: String = body.chars().take(INDEX_BODY_CHARS).collect();
    let updated_at = pytime::iso_z_from_micros((mtime * 1_000_000.0).round() as i64);
    json!({
        "id": id,
        "title": title,
        "scope": scope,
        "relative_path": relative_path,
        "content_hash": format!("sha256:{}", vfs::sha256_hex(data)),
        "updated_at": updated_at,
        "tags": tags,
        "archived": is_archived(&frontmatter, relative_path),
        "aliases": aliases,
        "body": body_capped,
    })
}

fn reread_note(config: &VaultConfig, note: &Value) -> Option<Value> {
    let relative = note.get("relative_path").and_then(Value::as_str)?;
    if relative.is_empty() {
        return None;
    }
    let (data, mtime) = vfs::read_contained_file(&config.vault, relative).ok()?;
    let scope = note.get("scope").and_then(Value::as_str).unwrap_or("");
    let norm = relative.replace('\\', "/");
    let stem = posix_stem(&norm);
    Some(note_from_bytes(&data, scope, relative, stem, mtime))
}

fn note_id(frontmatter: &BTreeMap<String, FmVal>, relative_path: &str) -> String {
    if let Some(FmVal::Str(canonical)) = frontmatter.get("canonical_id") {
        let trimmed = canonical.trim();
        if !trimmed.is_empty() {
            return valid_card_id(trimmed).unwrap_or_else(|| trimmed.to_string());
        }
    }
    for key in ["id", "card_id"] {
        if let Some(FmVal::Str(raw)) = frontmatter.get(key) {
            if let Some(valid) = valid_card_id(raw) {
                return valid;
            }
        }
    }
    normalized_relative_path(relative_path)
}

fn note_aliases(frontmatter: &BTreeMap<String, FmVal>, relative_path: &str) -> Vec<String> {
    let mut aliases = fm_string_list(frontmatter.get("aliases"));
    for key in ["canonical_id", "id", "card_id"] {
        if let Some(FmVal::Str(raw)) = frontmatter.get(key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                aliases.push(trimmed.to_string());
                if let Some(valid) = valid_card_id(trimmed) {
                    aliases.push(valid);
                }
            }
        }
    }
    aliases.push(relative_path.to_string());
    aliases.push(posix_stem(relative_path).to_string());
    let mut deduped = Vec::new();
    let mut seen = HashSet::new();
    for item in aliases {
        if !item.is_empty() && seen.insert(item.clone()) {
            deduped.push(item);
        }
    }
    deduped
}

fn note_title(frontmatter: &BTreeMap<String, FmVal>, body: &str, stem: &str) -> String {
    if let Some(FmVal::Str(raw)) = frontmatter.get("title") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    for line in body.lines() {
        let stripped = line.trim();
        if let Some(rest) = stripped.strip_prefix("# ") {
            return rest.trim().to_string();
        }
    }
    stem.to_string()
}

fn is_archived(frontmatter: &BTreeMap<String, FmVal>, relative_path: &str) -> bool {
    match frontmatter.get("archived") {
        Some(FmVal::Bool(true)) => return true,
        Some(FmVal::Str(s)) if matches!(s.trim().to_lowercase().as_str(), "true" | "yes" | "1") => {
            return true;
        }
        _ => {}
    }
    if let Some(FmVal::Str(status)) = frontmatter.get("status") {
        if status.trim().eq_ignore_ascii_case("archived") {
            return true;
        }
    }
    relative_path
        .replace('\\', "/")
        .to_lowercase()
        .split('/')
        .any(|part| part == "archive" || part == "archived")
}

fn without_frontmatter(text: &str) -> &str {
    let rest = if let Some(r) = text.strip_prefix("---\n") {
        r
    } else if let Some(r) = text.strip_prefix("---\r\n") {
        r
    } else {
        return text;
    };
    let mut offset = 0;
    for chunk in rest.split_inclusive('\n') {
        if chunk.trim() == "---" {
            return &rest[offset + chunk.len()..];
        }
        offset += chunk.len();
    }
    if rest[offset..].trim() == "---" {
        return "";
    }
    text
}

fn parse_inline_list(value: &str) -> Vec<String> {
    let inner = value[1..value.len() - 1].trim();
    if inner.is_empty() {
        return Vec::new();
    }
    inner
        .split(',')
        .map(|part| unquote(part.trim()))
        .filter(|s| !s.is_empty())
        .collect()
}

fn coerce_scalar(value: &str) -> FmVal {
    match value.to_lowercase().as_str() {
        "true" => FmVal::Bool(true),
        "false" => FmVal::Bool(false),
        "null" => FmVal::Null,
        _ => FmVal::Str(unquote(value)),
    }
}

fn unquote(value: &str) -> String {
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && bytes[0] == bytes[bytes.len() - 1]
        && (bytes[0] == b'\'' || bytes[0] == b'"')
    {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    }
}

fn fm_string_list(value: Option<&FmVal>) -> Vec<String> {
    match value {
        Some(FmVal::List(items)) => items
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(FmVal::Str(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => Vec::new(),
    }
}

fn index_record(note: &Value) -> Value {
    json!({
        "id": note.get("id").cloned().unwrap_or(Value::Null),
        "title": note.get("title").cloned().unwrap_or(Value::Null),
        "scope": note.get("scope").cloned().unwrap_or(Value::Null),
        "relative_path": note.get("relative_path").cloned().unwrap_or(Value::Null),
        "content_hash": note.get("content_hash").cloned().unwrap_or(Value::Null),
        "updated_at": note.get("updated_at").cloned().unwrap_or(Value::Null),
        "tags": note.get("tags").cloned().unwrap_or_else(|| json!([])),
        "archived": note.get("archived").and_then(Value::as_bool).unwrap_or(false),
        "aliases": note.get("aliases").cloned().unwrap_or_else(|| json!([])),
        "body": note.get("body").and_then(Value::as_str).unwrap_or(""),
    })
}

fn build_hit(note: &Value, score: i64, query_tokens: &[String], redactor: Redactor<'_>) -> Value {
    let tags: Vec<String> = note
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|v| redactor(v.as_str().unwrap_or("")))
                .collect()
        })
        .unwrap_or_default();
    let body = note.get("body").and_then(Value::as_str).unwrap_or("");
    json!({
        "id": note.get("id").and_then(Value::as_str).unwrap_or(""),
        "title": redactor(note.get("title").and_then(Value::as_str).unwrap_or("")),
        "scope": note.get("scope").and_then(Value::as_str).unwrap_or(""),
        "relative_path": note.get("relative_path").and_then(Value::as_str).unwrap_or(""),
        "content_hash": note.get("content_hash").and_then(Value::as_str).unwrap_or(""),
        "updated_at": note.get("updated_at").and_then(Value::as_str).unwrap_or(""),
        "tags": tags,
        "snippet": build_snippet(body, query_tokens, redactor),
        "trust": TRUST_UNTRUSTED_VAULT,
        "score": score,
    })
}

fn build_snippet(body: &str, query_tokens: &[String], redactor: Redactor<'_>) -> String {
    let collapsed = collapse(body);
    if collapsed.is_empty() {
        return String::new();
    }
    let lower = collapsed.to_lowercase();
    let mut best_char_pos: Option<usize> = None;
    for token in query_tokens {
        if token.is_empty() {
            continue;
        }
        if let Some(byte_idx) = lower.find(token.as_str()) {
            let char_idx = lower[..byte_idx].chars().count();
            best_char_pos = Some(match best_char_pos {
                Some(prev) => prev.min(char_idx),
                None => char_idx,
            });
        }
    }
    let chars: Vec<char> = collapsed.chars().collect();
    let excerpt: String = match best_char_pos {
        None => chars.iter().take(SNIPPET_CHARS).collect(),
        Some(pos) => {
            let start = pos.saturating_sub(SNIPPET_CHARS / 4);
            chars.iter().skip(start).take(SNIPPET_CHARS).collect()
        }
    };
    redactor(&excerpt)
}

pub fn normalize(value: &str) -> String {
    value
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn collapse(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn query_tokens(normalized_query: &str) -> Vec<String> {
    normalized_query
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn tag_tokens(tags: Option<&Value>) -> HashSet<String> {
    let mut tokens = HashSet::new();
    let Some(arr) = tags.and_then(Value::as_array) else {
        return tokens;
    };
    for tag in arr {
        let raw = tag.as_str().unwrap_or("");
        let text = normalize(raw);
        if text.is_empty() {
            continue;
        }
        for part in TAG_SPLIT_RE.split(&text) {
            if !part.is_empty() {
                tokens.insert(part.to_string());
            }
        }
        tokens.insert(text);
    }
    tokens
}

fn path_tokens(relative_path: &str) -> HashSet<String> {
    let mut tokens = HashSet::new();
    let posix = relative_path.replace('\\', "/");
    for mut part in posix.split('/') {
        if let Some(stripped) = part.strip_suffix(".md") {
            part = stripped;
        }
        let lowered = part.to_lowercase();
        if lowered.is_empty() {
            continue;
        }
        for piece in PATH_SPLIT_RE.split(&lowered) {
            if !piece.is_empty() {
                tokens.insert(piece.to_string());
            }
        }
        tokens.insert(lowered);
    }
    tokens
}

fn token_counts(text: &str) -> HashMap<String, i64> {
    let mut counts = HashMap::new();
    let lowered = text.to_lowercase();
    for m in WORD_RE.find_iter(&lowered) {
        *counts.entry(m.as_str().to_string()).or_insert(0) += 1;
    }
    counts
}

fn resolve_note<'a>(notes: &'a [Value], note_id: &str) -> Result<&'a Value> {
    let wanted = note_id.trim();
    let wanted_folded = wanted.to_lowercase();
    let mut matches: Vec<&Value> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    for note in notes {
        let mut keys: Vec<&str> = Vec::new();
        if let Some(id) = note.get("id").and_then(Value::as_str) {
            keys.push(id);
        }
        if let Some(rel) = note.get("relative_path").and_then(Value::as_str) {
            keys.push(rel);
        }
        if let Some(aliases) = note.get("aliases").and_then(Value::as_array) {
            for alias in aliases {
                if let Some(s) = alias.as_str() {
                    keys.push(s);
                }
            }
        }
        let hit = keys
            .iter()
            .any(|&k| !k.is_empty() && (k == wanted || k.to_lowercase() == wanted_folded));
        if hit {
            let raw_path = note
                .get("relative_path")
                .and_then(Value::as_str)
                .unwrap_or("");
            let path = vfs::relative_parts(raw_path)
                .map(|parts| parts.join("/"))
                .unwrap_or_else(|| raw_path.to_string());
            if seen_paths.insert(path) {
                matches.push(note);
            }
        }
    }
    if matches.is_empty() {
        return Err(Error::Invalid(format!("unknown note-id: {note_id}")));
    }
    if matches.len() > 1 {
        return Err(Error::Invalid(format!("ambiguous note-id: {note_id}")));
    }
    Ok(matches[0])
}

fn id_collisions(notes: &[Value]) -> Vec<String> {
    let mut owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for note in notes {
        let Some(id) = note.get("id").and_then(Value::as_str) else {
            continue;
        };
        if id.is_empty() {
            continue;
        }
        let path = note
            .get("relative_path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        owners.entry(id.to_string()).or_default().insert(path);
    }
    owners
        .into_iter()
        .filter_map(|(id, paths)| (paths.len() > 1).then_some(id))
        .collect()
}

fn scope_counts(notes: &[Value], config: &VaultConfig) -> Vec<Value> {
    let mut counts: HashMap<&str, usize> = config
        .roots
        .iter()
        .map(|r| (r.scope.as_str(), 0usize))
        .collect();
    for note in notes {
        if let Some(scope) = note.get("scope").and_then(Value::as_str) {
            if let Some(count) = counts.get_mut(scope) {
                *count += 1;
            }
        }
    }
    config
        .roots
        .iter()
        .map(|root| {
            json!({
                "scope": root.scope,
                "path": root.path,
                "optional": root.optional,
                "indexed": counts.get(root.scope.as_str()).copied().unwrap_or(0),
            })
        })
        .collect()
}

fn read_index(target: &Path) -> Option<Value> {
    let path = index_path(target);
    let raw = fs::read_to_string(&path).ok()?;
    let payload: Value = serde_json::from_str(&raw).ok()?;
    let obj = payload.as_object()?;
    if obj.get("schema").and_then(Value::as_str) != Some(INDEX_SCHEMA) {
        return None;
    }
    if obj.get("schema_version").and_then(Value::as_i64) != Some(SCHEMA_VERSION) {
        return None;
    }
    Some(payload)
}

fn index_root_drift(index_doc: &Value, config: &VaultConfig) -> Vec<String> {
    let configured: HashSet<&str> = config.roots.iter().map(|r| r.scope.as_str()).collect();
    let Some(notes) = index_doc.get("notes").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut extra: BTreeSet<String> = BTreeSet::new();
    for note in notes {
        if let Some(scope) = note.get("scope").and_then(Value::as_str) {
            if !scope.is_empty() && !configured.contains(scope) {
                extra.insert(scope.to_string());
            }
        }
    }
    extra.into_iter().collect()
}
