//! `brigade memory care import-issues` (`memory_cmd.import_issues` -> `work_cmd.import_memory_care`).

use crate::care::frontmatter::care_frontmatter;
use crate::care::has_symlink_component;
use crate::care::scan::card_paths;
use crate::config::{self, DEFAULT_OUTPUT_PATH, MemoryCareConfig};
use crate::fsio::{self, FileLock};
use crate::identity::{card_identity, valid_card_id};
use crate::pyjson::{self, Style};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LEGACY_OUTPUT_PATH: &str = "memory/cards/decay";
const LOCK_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct ImportIssuesResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn stable_hash(value: &Value) -> String {
    sha256_hex(pyjson::dumps(value, Style::Compact).as_bytes())[..16].to_string()
}

fn string_field(value: Option<&Value>) -> Option<String> {
    let s = value?.as_str()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn normalize_acceptance(value: Option<&Value>) -> Vec<String> {
    let Some(val) = value else {
        return Vec::new();
    };
    match val {
        Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(ToString::to_string)
            .collect(),
        Value::String(s) => s
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToString::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

fn slug(text: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 36 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

fn short_text(text: &str) -> String {
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= 96 {
        collapsed
    } else {
        let prefix: String = collapsed.chars().take(93).collect();
        format!("{prefix}...")
    }
}

fn queue_path(target: &Path, cfg: &MemoryCareConfig) -> PathBuf {
    let primary = target.join(&cfg.output_path).join("refresh-queue.json");
    if primary.is_file() || cfg.output_path != DEFAULT_OUTPUT_PATH {
        return primary;
    }
    let legacy = target.join(LEGACY_OUTPUT_PATH).join("refresh-queue.json");
    if legacy.is_file() { legacy } else { primary }
}

fn imports_path(target: &Path) -> PathBuf {
    target
        .join(".brigade")
        .join("work")
        .join("imports")
        .join("inbox.jsonl")
}

struct LocalIdentityIndex {
    entries: BTreeMap<String, Option<String>>,
}

impl LocalIdentityIndex {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    fn claim(&mut self, key: &str, value: &str) {
        if key.is_empty() {
            return;
        }
        match self.entries.get(key) {
            None => {
                self.entries
                    .insert(key.to_string(), Some(value.to_string()));
            }
            Some(Some(existing)) if existing == value => {}
            Some(_) => {
                self.entries.insert(key.to_string(), None);
            }
        }
    }

    fn is_collision(&self, key: &str) -> bool {
        matches!(self.entries.get(key), Some(None))
    }

    fn resolve(&self, key: &str) -> Option<&String> {
        self.entries.get(key).and_then(Option::as_ref)
    }
}

fn build_identity_index(target: &Path) -> LocalIdentityIndex {
    let mut index = LocalIdentityIndex::new();
    let cfg = config::config_or_default(target).unwrap_or_default();
    for (path, rel) in card_paths(target, &cfg) {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let (meta, _) = care_frontmatter(&text);
        let ident = card_identity(&meta, &rel);
        index.claim(&ident.card_id, &rel);
        for alias in &ident.aliases {
            index.claim(alias, &rel);
        }
        index.claim(&rel, &rel);
    }
    index
}

fn parse_refresh_cards(
    payload: &Map<String, Value>,
    qpath: &Path,
    target: &Path,
) -> (Vec<Map<String, Value>>, Vec<String>) {
    let raw_cards = payload
        .get("cards")
        .or_else(|| payload.get("candidates"))
        .or_else(|| payload.get("refresh_candidates"));
    let cards_list = match raw_cards {
        None => Vec::new(),
        Some(Value::Array(arr)) => arr.clone(),
        Some(_) => {
            return (
                Vec::new(),
                vec![format!(
                    "memory-refresh queue `cards` must be a list: {}",
                    qpath.display()
                )],
            );
        }
    };

    let mut records = Vec::new();
    let mut errors = Vec::new();
    let identities = build_identity_index(target);

    for (idx, card_val) in cards_list.iter().enumerate() {
        let label = format!("memory-refresh card entry {}", idx + 1);
        let Some(card) = card_val.as_object() else {
            errors.push(format!("{label} must be an object"));
            continue;
        };
        let mut card_file = string_field(card.get("file"))
            .or_else(|| string_field(card.get("path")))
            .or_else(|| string_field(card.get("card_file")));
        let raw_id = string_field(card.get("id")).or_else(|| string_field(card.get("card_id")));
        let alias_keys: Vec<String> = card
            .get("card_aliases")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| match v {
                        Value::String(s) if !s.is_empty() => Some(s.clone()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut lookup_keys = Vec::new();
        if let Some(ref id) = raw_id {
            lookup_keys.push(id.clone());
        }
        if let Some(ref f) = card_file {
            lookup_keys.push(f.clone());
        }
        lookup_keys.extend(alias_keys.iter().cloned());

        if let Some(collided) = lookup_keys.iter().find(|k| identities.is_collision(k)) {
            errors.push(format!(
                "{label} identity '{collided}' collides and is unresolvable"
            ));
            continue;
        }
        let mut resolved: Option<String> = None;
        for key in &lookup_keys {
            if let Some(r) = identities.resolve(key) {
                resolved = Some(r.clone());
                break;
            }
        }
        if card_file.is_none() {
            card_file = resolved;
        }
        let explicit = raw_id.as_deref().and_then(valid_card_id);
        let Some(card_file_str) = card_file else {
            errors.push(format!("{label} requires file"));
            continue;
        };
        let card_id = explicit.or(raw_id).unwrap_or_else(|| card_file_str.clone());
        let reason = string_field(card.get("refresh_reason"))
            .or_else(|| string_field(card.get("reason")))
            .or_else(|| string_field(card.get("category")))
            .unwrap_or_else(|| "stale memory card".to_string());
        let mut acceptance = normalize_acceptance(card.get("acceptance"));
        if acceptance.is_empty() {
            acceptance = vec![
                format!("Review {card_file_str} against current source evidence."),
                "Update the memory card or document why no change is needed.".to_string(),
            ];
        }

        let mut metadata = Map::new();
        metadata.insert("card_file".to_string(), json!(card_file_str));
        metadata.insert("card_id".to_string(), json!(card_id));
        metadata.insert("refresh_reason".to_string(), json!(reason));
        metadata.insert("reason".to_string(), json!(reason));
        metadata.insert("queue_path".to_string(), json!(qpath.display().to_string()));
        if !alias_keys.is_empty() {
            metadata.insert("card_aliases".to_string(), json!(alias_keys));
        }
        for key in [
            "confidence",
            "evidence_references",
            "evidence_summary",
            "issue_type",
            "review_after",
            "last_reviewed_at",
            "freshness",
            "safe_summary",
            "source",
            "suggested_refresh_action",
            "safe_autofix_plan",
        ] {
            if let Some(val) = card.get(key) {
                let empty = val.is_null() || val.as_str() == Some("");
                if !empty {
                    metadata.insert(key.to_string(), val.clone());
                }
            }
        }
        let raw_item_key = string_field(card.get("source_item_key"))
            .unwrap_or_else(|| format!("memory-refresh:{card_id}"));
        let source_item_key = if let Some(rest) = raw_item_key.strip_prefix("memory-refresh:") {
            format!("memory-care:{rest}")
        } else {
            raw_item_key
        };
        let fingerprint = string_field(card.get("source_fingerprint")).unwrap_or_else(|| {
            stable_hash(&json!({
                "card_id": card_id,
                "card_file": card_file_str,
                "reason": reason,
                "acceptance": acceptance,
                "evidence_summary": metadata.get("evidence_summary").cloned().unwrap_or(Value::Null),
                "issue_type": metadata.get("issue_type").cloned().unwrap_or(Value::Null),
            }))
        });
        metadata.insert("source_item_key".to_string(), json!(source_item_key));
        metadata.insert("source_fingerprint".to_string(), json!(fingerprint));

        let mut record = Map::new();
        record.insert(
            "text".to_string(),
            json!(format!("Refresh memory card {card_file_str}: {reason}")),
        );
        record.insert("kind".to_string(), json!("task"));
        record.insert("source".to_string(), json!("memory-care"));
        record.insert(
            "type".to_string(),
            json!(card.get("type").and_then(Value::as_str).unwrap_or("docs")),
        );
        record.insert(
            "priority".to_string(),
            json!(
                card.get("priority")
                    .and_then(Value::as_str)
                    .unwrap_or("normal")
            ),
        );
        record.insert(
            "template".to_string(),
            json!(
                card.get("template")
                    .and_then(Value::as_str)
                    .unwrap_or("docs")
            ),
        );
        record.insert("acceptance".to_string(), json!(acceptance));
        record.insert("metadata".to_string(), Value::Object(metadata));
        records.push(record);
    }

    (records, errors)
}

fn read_existing_imports(path: &Path) -> (Vec<Map<String, Value>>, Vec<String>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (Vec::new(), Vec::new());
    };
    let mut items = Vec::new();
    let mut raw_lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        raw_lines.push(line.to_string());
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) {
            items.push(obj);
        }
    }
    (items, raw_lines)
}

fn dedupe_key(item: &Map<String, Value>) -> Option<(String, String)> {
    let meta = item.get("metadata").and_then(Value::as_object)?;
    let key = meta.get("source_item_key").and_then(Value::as_str)?;
    let fp = meta.get("source_fingerprint").and_then(Value::as_str)?;
    Some((key.to_string(), fp.to_string()))
}

fn fallback_key(item: &Map<String, Value>) -> (String, String, String) {
    (
        item.get("source")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        item.get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        item.get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    )
}

fn utc_now_iso_and_stamp() -> (String, String) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = now.div_euclid(86_400);
    let secs = now.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    let hh = secs / 3600;
    let mm = (secs % 3600) / 60;
    let ss = secs % 60;
    (
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+00:00"),
        format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}"),
    )
}

pub fn import_issues(target: &Path, dry_run: bool, json_output: bool) -> ImportIssuesResult {
    let resolved = fsio::resolve(&fsio::expand_user(target));
    if !resolved.is_dir() {
        return ImportIssuesResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!(
                "error: --target is not a directory: {}\n",
                resolved.display()
            ),
        };
    }
    let cfg = match config::load_config(&resolved) {
        Ok(Some(c)) => c,
        Ok(None) => MemoryCareConfig::default(),
        Err(err) => {
            return ImportIssuesResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: invalid memory-care config: {err}\n"),
            };
        }
    };
    let qpath = queue_path(&resolved, &cfg);
    if !qpath.is_file() {
        return ImportIssuesResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!(
                "error: memory-care refresh queue not found: {}\n",
                qpath.display()
            ),
        };
    }
    let raw = match fs::read_to_string(&qpath) {
        Ok(s) => s,
        Err(err) => {
            return ImportIssuesResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: cannot read memory-care refresh queue: {err}\n"),
            };
        }
    };
    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(err) => {
            return ImportIssuesResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: invalid memory-care refresh queue JSON: {err}\n"),
            };
        }
    };
    let Some(payload) = parsed.as_object() else {
        return ImportIssuesResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!(
                "error: memory-care refresh queue must be an object: {}\n",
                qpath.display()
            ),
        };
    };

    let inbox = imports_path(&resolved);
    let (records, errors) = parse_refresh_cards(payload, &qpath, &resolved);
    if !errors.is_empty() {
        if json_output {
            let out = json!({
                "queue": qpath.display().to_string(),
                "imports_path": inbox.display().to_string(),
                "valid": false,
                "errors": errors,
                "created": 0,
                "skipped": 0,
                "dismissed": 0,
                "invalid": errors.len(),
            });
            return ImportIssuesResult {
                exit_code: 2,
                stdout: format!("{}\n", pyjson::dumps(&out, Style::Indent2)),
                stderr: String::new(),
            };
        }
        let mut stderr = String::new();
        for err in errors {
            stderr.push_str(&format!("error: {err}\n"));
        }
        return ImportIssuesResult {
            exit_code: 2,
            stdout: String::new(),
            stderr,
        };
    }

    let inbox_rel = ".brigade/work/imports/inbox.jsonl";
    if has_symlink_component(target, inbox_rel) {
        return ImportIssuesResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: refusing symlinked import inbox path: {inbox_rel}\n"),
        };
    }

    let _locks = if !dry_run {
        if let Some(parent) = inbox.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                return ImportIssuesResult {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: format!("error: import inbox persistence failed: {err}\n"),
                };
            }
            if has_symlink_component(target, inbox_rel) {
                return ImportIssuesResult {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: format!("error: refusing symlinked import inbox path: {inbox_rel}\n"),
                };
            }
            let in_scanner_run = std::env::var("BRIGADE_SCANNER_RUN_ID")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            let run_lock = if in_scanner_run {
                None
            } else {
                match FileLock::acquire(&parent.join("inbox.jsonl.lock"), LOCK_DEADLINE) {
                    Ok(guard) => Some(guard),
                    Err(err) => {
                        return ImportIssuesResult {
                            exit_code: 1,
                            stdout: String::new(),
                            stderr: format!("error: import inbox lock failed: {err}\n"),
                        };
                    }
                }
            };
            let writer_lock =
                match FileLock::acquire(&parent.join("inbox.jsonl.writer.lock"), LOCK_DEADLINE) {
                    Ok(guard) => guard,
                    Err(err) => {
                        return ImportIssuesResult {
                            exit_code: 1,
                            stdout: String::new(),
                            stderr: format!("error: import inbox lock failed: {err}\n"),
                        };
                    }
                };
            Some((run_lock, writer_lock))
        } else {
            None
        }
    } else {
        None
    };

    let (mut existing, raw_existing_lines) = read_existing_imports(&inbox);
    let mut active_keys: BTreeSet<(String, String)> = BTreeSet::new();
    let mut dismissed_keys: BTreeSet<(String, String)> = BTreeSet::new();
    let mut fallback_keys: BTreeSet<(String, String, String)> = BTreeSet::new();
    for item in &existing {
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("pending");
        if let Some(dk) = dedupe_key(item) {
            if status == "dismissed" {
                dismissed_keys.insert(dk);
            } else {
                active_keys.insert(dk);
            }
        } else {
            fallback_keys.insert(fallback_key(item));
        }
    }

    let mut imported: Vec<Value> = Vec::new();
    let mut skipped_duplicates: Vec<Map<String, Value>> = Vec::new();
    let mut skipped_dismissed: Vec<Map<String, Value>> = Vec::new();
    let (now_iso, now_stamp) = utc_now_iso_and_stamp();

    for record in &records {
        if let Some(dk) = dedupe_key(record) {
            if dismissed_keys.contains(&dk) {
                skipped_dismissed.push(record.clone());
                continue;
            }
            if active_keys.contains(&dk) {
                skipped_duplicates.push(record.clone());
                continue;
            }
            active_keys.insert(dk);
        } else {
            let fk = fallback_key(record);
            if fallback_keys.contains(&fk) {
                skipped_duplicates.push(record.clone());
                continue;
            }
            fallback_keys.insert(fk);
        }

        let text = record
            .get("text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let kind = record
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("task")
            .to_string();
        let suffix = fsio::random_hex(3).unwrap_or_else(|_| "000000".to_string());
        let id = format!("{now_stamp}-{kind}-{}-{suffix}", slug(&text));
        let mut item = Map::new();
        item.insert("id".to_string(), json!(id));
        item.insert("kind".to_string(), json!(kind));
        item.insert(
            "source".to_string(),
            record
                .get("source")
                .cloned()
                .unwrap_or_else(|| json!("memory-care")),
        );
        item.insert("text".to_string(), json!(text));
        item.insert("status".to_string(), json!("pending"));
        item.insert("created_at".to_string(), json!(now_iso));
        item.insert("updated_at".to_string(), json!(now_iso));
        for opt in ["type", "priority", "template", "acceptance", "metadata"] {
            if let Some(val) = record.get(opt) {
                item.insert(opt.to_string(), val.clone());
            }
        }
        imported.push(Value::Object(item.clone()));
        existing.push(item);
    }

    if !dry_run && !imported.is_empty() {
        let mut rendered = String::new();
        for line in &raw_existing_lines {
            rendered.push_str(line);
            rendered.push('\n');
        }
        for item in &imported {
            rendered.push_str(&pyjson::dumps(item, Style::Compact));
            rendered.push('\n');
        }
        if let Err(err) = fsio::write_text_atomic(&inbox, &rendered) {
            return ImportIssuesResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("error: import inbox persistence failed: {err}\n"),
            };
        }
    }

    if json_output {
        let out = json!({
            "queue": qpath.display().to_string(),
            "imports_path": inbox.display().to_string(),
            "dry_run": dry_run,
            "valid": true,
            "queued_cards": records.len(),
            "created": imported.len(),
            "imported": imported.len(),
            "skipped": skipped_duplicates.len(),
            "skipped_duplicates": skipped_duplicates.len(),
            "dismissed": skipped_dismissed.len(),
            "skipped_dismissed": skipped_dismissed.len(),
            "invalid": 0,
            "imports": imported,
        });
        return ImportIssuesResult {
            exit_code: 0,
            stdout: format!("{}\n", pyjson::dumps(&out, Style::Indent2)),
            stderr: String::new(),
        };
    }

    let mut stdout = String::new();
    stdout.push_str(&format!("memory-care queue: {}\n", qpath.display()));
    stdout.push_str(&format!("imports_path: {}\n", inbox.display()));
    stdout.push_str(&format!(
        "dry_run: {}\n",
        if dry_run { "True" } else { "False" }
    ));
    stdout.push_str(&format!("queued_cards: {}\n", records.len()));
    stdout.push_str(&format!("imported: {}\n", imported.len()));
    stdout.push_str(&format!(
        "skipped_duplicates: {}\n",
        skipped_duplicates.len()
    ));
    if !skipped_dismissed.is_empty() {
        stdout.push_str(&format!("skipped_dismissed: {}\n", skipped_dismissed.len()));
    }
    for item in &imported {
        let id = item.get("id").and_then(Value::as_str).unwrap_or("");
        let text = item.get("text").and_then(Value::as_str).unwrap_or("");
        stdout.push_str(&format!("- {id} {}\n", short_text(text)));
    }
    ImportIssuesResult {
        exit_code: 0,
        stdout,
        stderr: String::new(),
    }
}
