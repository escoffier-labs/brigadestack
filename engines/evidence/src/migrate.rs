use std::collections::HashMap;

use rusqlite::{Connection, TransactionBehavior, params};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::EvidenceError;
use crate::archive::map_sqlite_error;
use crate::provenance::{HASH_ALGORITHM, RAW_SCOPE, content_sha256, normalize_text, sha256_bytes};
use crate::security::{go_json_bytes, hex_encode};

pub const DEFAULT_TEXT_CAP: usize = 4000;
pub const TRUNCATION_MARKER: &str = "\n[truncated]";
pub const DEFAULT_MIGRATE_BATCH_SIZE: usize = 1000;

#[derive(Debug, Clone, Serialize)]
pub struct MigrateCodexArgumentsReport {
    pub bytes_saved: i64,
    pub dry_run: bool,
    pub fts_missing: i64,
    pub matched: i64,
}

struct ItemCandidate {
    id: String,
    text: String,
    raw: String,
    meta: String,
}

struct UpdateRow {
    id: String,
    raw_json: String,
    metadata_json: String,
    text: String,
    fts_updated: bool,
    fts_row_id: i64,
    fts_body: String,
}

pub fn truncate_text(s: &str, max_chars: usize) -> String {
    let cap = if max_chars == 0 {
        DEFAULT_TEXT_CAP
    } else {
        max_chars
    };
    let trimmed = s.trim();
    if trimmed.chars().count() > cap {
        let prefix: String = trimmed.chars().take(cap).collect();
        format!("{prefix}{TRUNCATION_MARKER}")
    } else {
        trimmed.to_string()
    }
}

fn is_already_truncated(args_str: &str, meta_obj: &Map<String, Value>) -> bool {
    if args_str.ends_with(TRUNCATION_MARKER) {
        return true;
    }
    if meta_obj.contains_key("arguments_digest") && args_str.ends_with("[truncated]") {
        return true;
    }
    false
}

pub fn migrate_codex_arguments(
    conn: &mut Connection,
    dry_run: bool,
) -> Result<MigrateCodexArgumentsReport, EvidenceError> {
    migrate_codex_arguments_with_batch_size(conn, dry_run, DEFAULT_MIGRATE_BATCH_SIZE)
}

pub fn migrate_codex_arguments_with_batch_size(
    conn: &mut Connection,
    dry_run: bool,
    batch_size: usize,
) -> Result<MigrateCodexArgumentsReport, EvidenceError> {
    let batch_size = batch_size.max(1) as i64;

    // Prepass: load item_id -> fts rowid for all codex rows in one scan.
    let fts_row_ids: HashMap<String, i64> = {
        let mut stmt = conn
            .prepare("SELECT rowid, item_id FROM item_fts WHERE source_kind = 'codex'")
            .map_err(|err| map_sqlite_error(err, "migrate codex-arguments fts prepass query"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| map_sqlite_error(err, "migrate codex-arguments fts prepass query"))?;
        let mut map = HashMap::new();
        for item in rows {
            let (rid, item_id) =
                item.map_err(|err| map_sqlite_error(err, "migrate codex-arguments fts prepass"))?;
            if !item_id.is_empty() {
                map.insert(item_id, rid);
            }
        }
        map
    };

    let mut matched_rows = 0i64;
    let mut bytes_saved = 0i64;
    let mut fts_missing = 0i64;
    let mut last_id = String::new();

    loop {
        let candidates: Vec<ItemCandidate> = {
            let mut stmt = conn
                .prepare(
                    "SELECT i.id, coalesce(i.text, ''), i.raw_json, i.metadata_json
                     FROM items i
                     JOIN sources s ON i.source_id = s.id
                     WHERE s.kind = 'codex' AND i.metadata_json LIKE '%\"arguments\"%' AND i.id > ?1
                     ORDER BY i.id
                     LIMIT ?2",
                )
                .map_err(|err| map_sqlite_error(err, "migrate codex-arguments query"))?;
            let rows = stmt
                .query_map(params![&last_id, batch_size], |row| {
                    Ok(ItemCandidate {
                        id: row.get(0)?,
                        text: row.get(1)?,
                        raw: row.get(2)?,
                        meta: row.get(3)?,
                    })
                })
                .map_err(|err| map_sqlite_error(err, "migrate codex-arguments query"))?;
            let mut out = Vec::new();
            for item in rows {
                let c =
                    item.map_err(|err| map_sqlite_error(err, "migrate codex-arguments scan"))?;
                last_id = c.id.clone();
                out.push(c);
            }
            out
        };

        if candidates.is_empty() {
            break;
        }

        let mut batch_updates = Vec::new();
        for c in candidates {
            let Ok(Value::Object(mut meta_obj)) = serde_json::from_str::<Value>(&c.meta) else {
                continue;
            };
            let Some(args_str) = meta_obj
                .get("arguments")
                .and_then(Value::as_str)
                .map(str::to_string)
            else {
                continue;
            };

            if args_str.chars().count() <= DEFAULT_TEXT_CAP
                || is_already_truncated(&args_str, &meta_obj)
            {
                continue;
            }

            let truncated_args = truncate_text(&args_str, DEFAULT_TEXT_CAP);
            let digest = hex_encode(&Sha256::digest(args_str.as_bytes()));

            let Ok(Value::Object(mut raw_obj)) = serde_json::from_str::<Value>(&c.raw) else {
                continue;
            };

            if let Some(Value::Object(item_obj)) = raw_obj.get_mut("item") {
                if let Some(Value::Object(item_meta)) = item_obj.get_mut("metadata") {
                    item_meta.insert(
                        "arguments".to_string(),
                        Value::String(truncated_args.clone()),
                    );
                    item_meta.insert(
                        "arguments_digest".to_string(),
                        Value::String(digest.clone()),
                    );
                    item_meta.remove("provenance");
                }
                if let Some(item_text) = item_obj.get("text").and_then(Value::as_str) {
                    if item_text.contains(&args_str) {
                        let replaced = item_text.replacen(&args_str, &truncated_args, 1);
                        item_obj.insert("text".to_string(), Value::String(replaced));
                    }
                }
            }

            let new_raw_bytes = go_json_bytes(&Value::Object(raw_obj), true).map_err(|err| {
                EvidenceError::InvalidInput(format!("migrate codex-arguments marshal raw: {err}"))
            })?;
            let new_raw = String::from_utf8(new_raw_bytes).map_err(|err| {
                EvidenceError::InvalidInput(format!("migrate codex-arguments utf8 raw: {err}"))
            })?;

            let new_text = if c.text.contains(&args_str) {
                c.text.replacen(&args_str, &truncated_args, 1)
            } else {
                c.text.clone()
            };

            meta_obj.insert(
                "arguments".to_string(),
                Value::String(truncated_args.clone()),
            );
            meta_obj.insert("arguments_digest".to_string(), Value::String(digest));

            if let Some(Value::Object(prov)) = meta_obj.get_mut("provenance") {
                if !matches!(prov.get("hashes"), Some(Value::Object(_))) {
                    prov.insert("hashes".to_string(), Value::Object(Map::new()));
                }
                if let Some(Value::Object(hashes)) = prov.get_mut("hashes") {
                    hashes.insert(
                        "content".to_string(),
                        Value::String(content_sha256(&new_text)),
                    );
                    hashes
                        .entry("content_scope".to_string())
                        .or_insert_with(|| Value::String("item.text.utf8.v1".to_string()));
                    hashes
                        .entry("content_algorithm".to_string())
                        .or_insert_with(|| Value::String(HASH_ALGORITHM.to_string()));
                    hashes.insert(
                        "raw".to_string(),
                        Value::String(sha256_bytes(new_raw.as_bytes())),
                    );
                    hashes
                        .entry("raw_scope".to_string())
                        .or_insert_with(|| Value::String(RAW_SCOPE.to_string()));
                    hashes
                        .entry("raw_algorithm".to_string())
                        .or_insert_with(|| Value::String(HASH_ALGORITHM.to_string()));
                }
            }

            let new_meta_bytes = go_json_bytes(&Value::Object(meta_obj), true).map_err(|err| {
                EvidenceError::InvalidInput(format!(
                    "migrate codex-arguments marshal metadata: {err}"
                ))
            })?;
            let new_meta = String::from_utf8(new_meta_bytes).map_err(|err| {
                EvidenceError::InvalidInput(format!("migrate codex-arguments utf8 metadata: {err}"))
            })?;

            let mut fts_updated = false;
            let mut fts_row_id = 0i64;
            let mut new_fts_body = String::new();
            match fts_row_ids.get(&c.id).copied() {
                None => {
                    fts_missing += 1;
                }
                Some(rid) => {
                    fts_row_id = rid;
                    match conn.query_row(
                        "SELECT body FROM item_fts WHERE rowid = ?1",
                        [rid],
                        |row| row.get::<_, String>(0),
                    ) {
                        Ok(fts_body) => {
                            let norm_old_text = normalize_text(&c.text);
                            let norm_new_text = normalize_text(&new_text);
                            let norm_old_args = normalize_text(&args_str);
                            let norm_new_args = normalize_text(&truncated_args);

                            new_fts_body = if !norm_old_text.is_empty()
                                && fts_body.contains(&norm_old_text)
                            {
                                fts_body.replacen(&norm_old_text, &norm_new_text, 1)
                            } else if !norm_old_args.is_empty() && fts_body.contains(&norm_old_args)
                            {
                                fts_body.replacen(&norm_old_args, &norm_new_args, 1)
                            } else if fts_body.contains(&args_str) {
                                fts_body.replacen(&args_str, &truncated_args, 1)
                            } else {
                                fts_body.clone()
                            };
                            if new_fts_body != fts_body {
                                fts_updated = true;
                            }
                        }
                        Err(rusqlite::Error::QueryReturnedNoRows) => {
                            fts_missing += 1;
                        }
                        Err(err) => {
                            return Err(map_sqlite_error(
                                err,
                                "migrate codex-arguments fts query by rowid",
                            ));
                        }
                    }
                }
            }

            let old_len = (c.raw.len() + c.meta.len() + c.text.len()) as i64;
            let new_len = (new_raw.len() + new_meta.len() + new_text.len()) as i64;
            bytes_saved += old_len - new_len;
            matched_rows += 1;

            batch_updates.push(UpdateRow {
                id: c.id,
                raw_json: new_raw,
                metadata_json: new_meta,
                text: new_text,
                fts_updated,
                fts_row_id,
                fts_body: new_fts_body,
            });
        }

        if !dry_run && !batch_updates.is_empty() {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|err| map_sqlite_error(err, "migrate codex-arguments tx begin"))?;
            {
                let mut stmt_items = tx
                    .prepare("UPDATE items SET raw_json = ?1, metadata_json = ?2, text = ?3 WHERE id = ?4")
                    .map_err(|err| map_sqlite_error(err, "migrate codex-arguments stmt prepare"))?;
                let mut stmt_fts = tx
                    .prepare("UPDATE item_fts SET body = ?1 WHERE rowid = ?2")
                    .map_err(|err| {
                        map_sqlite_error(err, "migrate codex-arguments fts stmt prepare")
                    })?;
                for upd in &batch_updates {
                    stmt_items
                        .execute(params![upd.raw_json, upd.metadata_json, upd.text, upd.id])
                        .map_err(|err| {
                            map_sqlite_error(err, "migrate codex-arguments stmt exec")
                        })?;
                    if upd.fts_updated && upd.fts_row_id > 0 {
                        stmt_fts
                            .execute(params![upd.fts_body, upd.fts_row_id])
                            .map_err(|err| {
                                map_sqlite_error(err, "migrate codex-arguments fts stmt exec")
                            })?;
                    }
                }
            }
            tx.commit()
                .map_err(|err| map_sqlite_error(err, "migrate codex-arguments tx commit"))?;
        }
    }

    Ok(MigrateCodexArgumentsReport {
        bytes_saved,
        dry_run,
        fts_missing,
        matched: matched_rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_text_respects_unicode_scalar_boundaries() {
        let cjk = "世界".repeat(2050);
        let out = truncate_text(&cjk, DEFAULT_TEXT_CAP);
        assert!(out.ends_with(TRUNCATION_MARKER));
        assert!(!out.contains('\u{fffd}'));
        assert_eq!(
            out.strip_suffix(TRUNCATION_MARKER).unwrap().chars().count(),
            DEFAULT_TEXT_CAP
        );
    }
}
