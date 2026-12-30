//! `brigade runbook closeout --import-issues` failed-step inbox import helper.
//!
//! Matches Python `runbook_cmd._failed_step_import_records` and appends records
//! to `<target>/.brigade/work/imports/inbox.jsonl` with deduplication, dismissed
//! tracking, symlink refusal, and canonical writer locking.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use brigade_verify_engine::sha256_hex;
use serde_json::{Map, Value as JsonValue, json};

use crate::commands::pyjson::{self, Style};
use crate::commands::security_models::utc_now_iso_z;

#[derive(Debug, Clone)]
pub struct CloseoutImportSummary {
    pub failed_step_count: usize,
    pub created: usize,
    pub skipped: usize,
    pub skipped_dismissed: usize,
    pub dry_run: bool,
}

impl CloseoutImportSummary {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "failed_step_count": self.failed_step_count,
            "created": self.created,
            "skipped": self.skipped,
            "skipped_dismissed": self.skipped_dismissed,
            "dry_run": self.dry_run,
        })
    }
}

fn stable_hash(value: &JsonValue) -> String {
    let rendered = pyjson::dumps(value, Style::Compact);
    let digest = sha256_hex(rendered.as_bytes());
    digest.chars().take(16).collect()
}

fn slugify(value: &str, fallback: &str) -> String {
    let mut out = String::new();
    let mut prev_hyphen = false;
    for ch in value.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
            prev_hyphen = false;
        } else if !prev_hyphen && !out.is_empty() {
            out.push('-');
            prev_hyphen = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn normalize_text_key(text: &str) -> String {
    text.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn import_record_key(item: &JsonValue) -> (String, String, String) {
    let source = item
        .get("source")
        .and_then(JsonValue::as_str)
        .unwrap_or("manual")
        .to_string();
    let kind = item
        .get("kind")
        .and_then(JsonValue::as_str)
        .unwrap_or("task")
        .to_string();
    let text = item.get("text").and_then(JsonValue::as_str).unwrap_or("");
    (source, kind, normalize_text_key(text))
}

fn import_source_key(item: &JsonValue) -> Option<String> {
    let meta = item.get("metadata").and_then(JsonValue::as_object)?;
    for key in [
        "source_item_key",
        "source_item_id",
        "scanner_item_id",
        "sweep_issue_id",
        "issue_id",
        "card_id",
        "card_file",
    ] {
        if let Some(val) = meta.get(key) {
            if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(s.to_string());
            }
            if val.is_number() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn import_source_identity(item: &JsonValue) -> Option<(String, String, String)> {
    let key = import_source_key(item)?;
    let source = item
        .get("source")
        .and_then(JsonValue::as_str)
        .unwrap_or("manual")
        .to_string();
    let kind = item
        .get("kind")
        .and_then(JsonValue::as_str)
        .unwrap_or("task")
        .to_string();
    Some((source, kind, key))
}

pub fn failed_step_import_records(receipt: &JsonValue, run_id: &str) -> Vec<JsonValue> {
    let Some(steps) = receipt.get("steps").and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for (idx, step) in steps.iter().enumerate() {
        let Some(obj) = step.as_object() else {
            continue;
        };
        if obj.get("status").and_then(JsonValue::as_str) == Some("completed") {
            continue;
        }
        let step_id = obj
            .get("id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("step-{}", idx + 1));
        let fingerprint = stable_hash(&json!({
            "run_id": run_id,
            "step_id": step_id,
        }));
        records.push(json!({
            "text": format!("Resolve failed runbook step '{step_id}' in run {run_id}"),
            "kind": "task",
            "source": "runbook",
            "type": "docs",
            "priority": "normal",
            "template": "docs",
            "acceptance": [
                "The failed runbook step is fixed or explicitly deferred.",
                "No private contents or paths are copied into public artifacts.",
            ],
            "metadata": {
                "run_id": run_id,
                "step_id": step_id,
                "safe_summary": format!("runbook step {step_id} failed"),
                "source_item_key": format!("{run_id}:{step_id}"),
                "source_fingerprint": fingerprint,
            },
        }));
    }
    records
}

fn check_no_symlink_components(target: &Path) -> Result<PathBuf, String> {
    let mut cur = target.to_path_buf();
    for seg in [".brigade", "work", "imports", "inbox.jsonl"] {
        cur.push(seg);
        if std::fs::symlink_metadata(&cur)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!(
                "refusing to follow symlink in import inbox path: {}",
                cur.display()
            ));
        }
    }
    Ok(cur)
}

fn parse_inbox_jsonl(raw: &str, label: &str) -> Result<Vec<JsonValue>, String> {
    let mut items = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: JsonValue = serde_json::from_str(trimmed)
            .map_err(|err| format!("invalid JSONL in {label}: {err}"))?;
        if val.is_object() {
            items.push(val);
        }
    }
    Ok(items)
}

#[cfg(not(unix))]
fn read_inbox_items(inbox_path: &Path) -> Result<Vec<JsonValue>, String> {
    if !inbox_path.exists() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read_to_string(inbox_path)
        .map_err(|err| format!("failed to read {}: {err}", inbox_path.display()))?;
    parse_inbox_jsonl(&raw, &inbox_path.display().to_string())
}

fn build_persisted_item(record: &JsonValue, idx: usize) -> JsonValue {
    let now = utc_now_iso_z();
    let stamp = now
        .get(..19)
        .unwrap_or(&now)
        .replace(['-', ':'], "")
        .replace('T', "-");
    let text = record
        .get("text")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let kind = record
        .get("kind")
        .and_then(JsonValue::as_str)
        .unwrap_or("task")
        .to_string();
    let source = record
        .get("source")
        .and_then(JsonValue::as_str)
        .unwrap_or("runbook")
        .to_string();
    let suffix_seed = json!({
        "now": now,
        "text": text,
        "idx": idx,
        "metadata": record.get("metadata").cloned().unwrap_or(JsonValue::Null),
    });
    let suffix = &stable_hash(&suffix_seed)[..6];
    let id = format!("{stamp}-{kind}-{}-{suffix}", slugify(&text, "item"));

    let mut item = Map::new();
    item.insert("id".into(), json!(id));
    item.insert("kind".into(), json!(kind));
    item.insert("source".into(), json!(source));
    item.insert("text".into(), json!(text));
    item.insert("status".into(), json!("pending"));
    item.insert("created_at".into(), json!(now));
    item.insert("updated_at".into(), json!(now));
    if let Some(t) = record.get("type").and_then(JsonValue::as_str) {
        item.insert("type".into(), json!(t));
    }
    if let Some(p) = record.get("priority").and_then(JsonValue::as_str) {
        item.insert("priority".into(), json!(p));
    }
    if let Some(tpl) = record.get("template").and_then(JsonValue::as_str) {
        item.insert("template".into(), json!(tpl));
    }
    if let Some(acc) = record.get("acceptance").and_then(JsonValue::as_array) {
        item.insert("acceptance".into(), JsonValue::Array(acc.clone()));
    }
    if let Some(meta) = record.get("metadata").and_then(JsonValue::as_object) {
        item.insert("metadata".into(), JsonValue::Object(meta.clone()));
    }
    JsonValue::Object(item)
}

pub fn append_import_records(
    target: &Path,
    records: &[JsonValue],
    dry_run: bool,
) -> Result<CloseoutImportSummary, String> {
    let inbox_path = check_no_symlink_components(target)?;
    if records.is_empty() {
        return Ok(CloseoutImportSummary {
            failed_step_count: 0,
            created: 0,
            skipped: 0,
            skipped_dismissed: 0,
            dry_run,
        });
    }

    #[cfg(unix)]
    let (anchored_dir, _locks) = if !dry_run {
        let dir = crate::hooks::unix_io::AnchoredDir::ensure_chain(
            target,
            &[".brigade", "work", "imports"],
            None,
        )
        .map_err(|err| format!("failed to prepare import inbox directory: {err}"))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let acquire = |name: &str| -> Result<std::fs::File, String> {
            loop {
                match dir.lock_exclusive(name) {
                    Ok(file) => return Ok(file),
                    Err(err) if err.contains("busy") && std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(25));
                    }
                    Err(err) => return Err(err),
                }
            }
        };
        let inside_scanner_run =
            std::env::var_os("BRIGADE_SCANNER_RUN_ID").is_some_and(|v| !v.is_empty());
        let run_lock = if !inside_scanner_run {
            Some(
                acquire("inbox.jsonl.lock")
                    .map_err(|err| format!("failed to lock import inbox: {err}"))?,
            )
        } else {
            None
        };
        let writer_lock = acquire("inbox.jsonl.writer.lock")
            .map_err(|err| format!("failed to lock import inbox writer: {err}"))?;
        (Some(dir), Some((run_lock, writer_lock)))
    } else {
        let dir = crate::hooks::unix_io::AnchoredDir::open_chain(
            target,
            &[".brigade", "work", "imports"],
        )
        .map_err(|err| format!("failed to open import inbox directory: {err}"))?;
        (dir, None)
    };

    #[cfg(unix)]
    let mut existing_items = {
        const MAX_INBOX_BYTES: usize = 64 * 1024 * 1024;
        match anchored_dir.as_ref() {
            Some(dir) => match dir.read_regular("inbox.jsonl", MAX_INBOX_BYTES + 1)? {
                Some(bytes) => {
                    if bytes.len() > MAX_INBOX_BYTES {
                        return Err(format!(
                            "import inbox {} exceeds maximum supported size ({MAX_INBOX_BYTES} bytes)",
                            inbox_path.display()
                        ));
                    }
                    let raw = String::from_utf8(bytes).map_err(|err| {
                        format!(
                            "import inbox {} is not valid UTF-8: {err}",
                            inbox_path.display()
                        )
                    })?;
                    parse_inbox_jsonl(&raw, &inbox_path.display().to_string())?
                }
                None => Vec::new(),
            },
            None => Vec::new(),
        }
    };
    #[cfg(not(unix))]
    let mut existing_items = read_inbox_items(&inbox_path)?;

    let mut existing_keys: HashSet<(String, String, String)> = HashSet::new();
    let mut existing_by_source: HashMap<(String, String, String), String> = HashMap::new();

    for item in &existing_items {
        let status = item
            .get("status")
            .and_then(JsonValue::as_str)
            .unwrap_or("pending")
            .to_string();
        if matches!(status.as_str(), "pending" | "promoted") {
            existing_keys.insert(import_record_key(item));
        }
        if let Some(identity) = import_source_identity(item) {
            existing_by_source.insert(identity, status);
        }
    }

    let mut imported: Vec<JsonValue> = Vec::new();
    let mut skipped = 0usize;
    let mut skipped_dismissed = 0usize;

    for (idx, record) in records.iter().enumerate() {
        let identity = import_source_identity(record);
        if let Some(ref id_key) = identity {
            if let Some(prev_status) = existing_by_source.get(id_key) {
                if prev_status == "dismissed" {
                    skipped_dismissed += 1;
                    continue;
                }
                if matches!(prev_status.as_str(), "pending" | "promoted") {
                    skipped += 1;
                    continue;
                }
            }
        }
        let rec_key = import_record_key(record);
        if !rec_key.2.is_empty() && existing_keys.contains(&rec_key) {
            skipped += 1;
            continue;
        }
        let persisted = build_persisted_item(record, idx);
        existing_keys.insert(rec_key);
        if let Some(id_key) = identity {
            existing_by_source.insert(id_key, "pending".to_string());
        }
        imported.push(persisted);
    }

    if !dry_run && !imported.is_empty() {
        existing_items.extend(imported.iter().cloned());
        let mut rendered = String::new();
        for item in &existing_items {
            rendered.push_str(&pyjson::dumps(item, Style::Compact));
            rendered.push('\n');
        }
        #[cfg(unix)]
        {
            let dir = anchored_dir
                .as_ref()
                .ok_or_else(|| "import inbox directory missing during write".to_string())?;
            dir.write_file_atomic("inbox.jsonl", rendered.as_bytes(), 0o600)?;
        }
        #[cfg(not(unix))]
        {
            use std::io::Write;
            if let Some(parent) = inbox_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
            }
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let tmp_path =
                inbox_path.with_extension(format!("jsonl.tmp.{}.{nonce}", std::process::id()));
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|err| format!("failed to create {}: {err}", tmp_path.display()))?;
            file.write_all(rendered.as_bytes())
                .map_err(|err| format!("failed to write {}: {err}", tmp_path.display()))?;
            drop(file);
            std::fs::rename(&tmp_path, &inbox_path).map_err(|err| {
                let _ = std::fs::remove_file(&tmp_path);
                format!("failed to replace {}: {err}", inbox_path.display())
            })?;
        }
    }

    Ok(CloseoutImportSummary {
        failed_step_count: records.len(),
        created: imported.len(),
        skipped,
        skipped_dismissed,
        dry_run,
    })
}
