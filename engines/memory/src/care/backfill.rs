//! `brigade memory care backfill` (`memory_care_backfill.py`, `memory_cmd.backfill`).

use crate::care::dates::{
    FRESHNESS_KEYS, derive_freshness, first_review_date, format_iso_date, frontmatter_str,
    has_malformed_review_date, parse_date,
};
use crate::care::dumps_pretty;
use crate::care::frontmatter::{
    care_frontmatter, content_fingerprint, fields_still_needed, identity_collision_aliases,
    mapping_old_id, mint_claimed_card_id, rewrite_card,
};
use crate::care::scan::{card_paths, is_read_only};
use crate::config::{MemoryCareConfig, config_or_default};
use crate::fsio::{resolve, write_text_atomic};
use crate::identity::{CardIdentity, card_identity, valid_card_id};
use crate::pytext::py_trim;
use crate::pytime::utc_now_iso_z;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone)]
pub struct BackfillResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone)]
struct Candidate {
    file: String,
    old_id: String,
    new_id: Option<String>,
    fields: Vec<(String, String)>,
}

fn git_last_commit_date(target: &Path, rel: &str) -> Option<i64> {
    let output = Command::new("git")
        .args(["log", "-1", "--format=%cs", "--", rel])
        .current_dir(target)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let date_str = String::from_utf8_lossy(&output.stdout);
    parse_date(date_str.trim())
}

fn collect_candidates(
    target: &Path,
    config: &MemoryCareConfig,
) -> (Vec<Candidate>, usize, usize, BTreeMap<String, Vec<String>>) {
    let cards = card_paths(target, config);
    let mut identities: Vec<(String, CardIdentity)> = Vec::new();
    let mut claimed: HashSet<String> = HashSet::new();
    let mut parsed: Vec<(
        String,
        String,
        crate::frontmatter::Frontmatter,
        bool,
        CardIdentity,
    )> = Vec::new();

    for (path, rel) in &cards {
        let Ok(raw_bytes) = fs::read(path) else {
            continue;
        };
        let Ok(text) = String::from_utf8(raw_bytes) else {
            continue;
        };
        let (meta, has_fm) = care_frontmatter(&text);
        let id = card_identity(&meta, rel);
        if id.explicit {
            claimed.insert(id.card_id.clone());
        }
        identities.push((rel.clone(), id.clone()));
        parsed.push((rel.clone(), text, meta, has_fm, id));
    }

    let collisions = identity_collision_aliases(&identities);
    let mut candidates = Vec::new();
    let mut skipped_no_frontmatter = 0usize;
    let mut skipped_read_only = 0usize;

    for (rel, text, meta, has_fm, id) in parsed {
        if is_read_only(config, &rel) {
            skipped_read_only += 1;
            continue;
        }
        if !has_fm {
            skipped_no_frontmatter += 1;
            continue;
        }

        let mut fields: Vec<(String, String)> = Vec::new();
        let mut minted_id: Option<String> = None;

        if !id.explicit {
            let new_id = mint_claimed_card_id(&mut claimed, &format!("path:{rel}"));
            minted_id = Some(new_id.clone());
            fields.push(("id".to_string(), new_id));
        }

        let has_fp = meta
            .str("fingerprint")
            .is_some_and(|s| !py_trim(s).is_empty());
        if !has_fp {
            fields.push(("fingerprint".to_string(), content_fingerprint(&text)));
        }

        let mut fallback_reviewed: Option<i64> = None;
        if first_review_date(&meta).is_none() && !has_malformed_review_date(&meta) {
            if let Some(git_date) = git_last_commit_date(target, &rel) {
                fallback_reviewed = Some(git_date);
                fields.push(("last_reviewed".to_string(), format_iso_date(git_date)));
            }
        }

        if frontmatter_str(&meta, &FRESHNESS_KEYS)
            .and_then(parse_date)
            .is_none()
        {
            let (fresh, _) = derive_freshness(&meta, config, fallback_reviewed, true);
            if let Some(f) = fresh {
                fields.push(("fresh_until".to_string(), f));
            }
        }

        if !fields.is_empty() {
            candidates.push(Candidate {
                old_id: mapping_old_id(&id, &rel),
                new_id: minted_id,
                file: rel,
                fields,
            });
        }
    }

    (
        candidates,
        skipped_no_frontmatter,
        skipped_read_only,
        collisions,
    )
}

fn apply_candidate(target: &Path, cand: &Candidate) -> bool {
    let path = target.join(&cand.file);
    let Ok(raw_bytes) = fs::read(&path) else {
        return false;
    };
    let Ok(text) = String::from_utf8(raw_bytes) else {
        return false;
    };
    let (meta, has_fm) = care_frontmatter(&text);
    if !has_fm {
        return false;
    }
    let needed = fields_still_needed(&meta, &cand.file, &cand.fields, &text);
    if needed.is_empty() {
        return false;
    }
    let Some(updated) = rewrite_card(&text, true, &needed) else {
        return false;
    };
    write_text_atomic(&path, &updated).is_ok()
}

pub fn backfill(target: &Path, apply: bool, json_output: bool) -> BackfillResult {
    let target = resolve(target);
    if !target.is_dir() {
        return BackfillResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("error: --target is not a directory: {}\n", target.display()),
        };
    }
    let config = match config_or_default(&target) {
        Ok(c) => c,
        Err(e) => {
            return BackfillResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: invalid memory-care config: {e}\n"),
            };
        }
    };

    let (candidates, skipped_no_fm, skipped_ro, collisions) = collect_candidates(&target, &config);
    let mut updated_files: Vec<String> = Vec::new();
    let mut failed_files: Vec<String> = Vec::new();
    let mut id_mappings: Vec<Value> = Vec::new();

    if apply {
        for cand in &candidates {
            if apply_candidate(&target, cand) {
                updated_files.push(cand.file.clone());
                if let Some(new_id) = &cand.new_id {
                    id_mappings.push(json!({
                        "file": cand.file,
                        "old_id": cand.old_id,
                        "new_id": new_id,
                    }));
                }
            } else {
                failed_files.push(cand.file.clone());
            }
        }
    }

    let receipt_path = if apply && !id_mappings.is_empty() {
        let dir = target.join(".brigade/memory-care/backfill");
        let _ = fs::create_dir_all(&dir);
        let rp = dir.join("identity-mapping.json");
        let receipt = json!({
            "version": 1,
            "generated_at": utc_now_iso_z(),
            "mappings": id_mappings,
        });
        let _ = write_text_atomic(&rp, &format!("{}\n", dumps_pretty(&receipt)));
        Some(rp.display().to_string())
    } else {
        None
    };

    // Recompute identity coverage after optional apply.
    let mut explicit_ids = 0usize;
    let mut fallback_ids = 0usize;
    for (path, rel) in card_paths(&target, &config) {
        if let Ok(text) = fs::read_to_string(&path) {
            let (meta, has_fm) = care_frontmatter(&text);
            if !has_fm {
                continue;
            }
            let id = card_identity(&meta, &rel);
            if valid_card_id(&id.card_id).is_some() {
                explicit_ids += 1;
            } else {
                fallback_ids += 1;
            }
        }
    }

    let candidate_rows: Vec<Value> = candidates
        .iter()
        .map(|c| {
            let fields_obj: Map<String, Value> = c
                .fields
                .iter()
                .map(|(k, v)| (k.clone(), json!(v)))
                .collect();
            json!({
                "file": c.file,
                "fields": Value::Object(fields_obj),
            })
        })
        .collect();

    let payload = json!({
        "target": target.display().to_string(),
        "apply": apply,
        "candidate_count": candidates.len(),
        "updated_count": updated_files.len(),
        "failed_count": failed_files.len(),
        "skipped_no_frontmatter": skipped_no_fm,
        "skipped_read_only": skipped_ro,
        "identity_collision_count": collisions.len(),
        "identity_coverage": {
            "explicit_ids": explicit_ids,
            "fallback_ids": fallback_ids,
            "collisions": collisions.len(),
        },
        "identity_mapping_path": receipt_path,
        "candidates": candidate_rows,
        "updated": updated_files,
        "failed": failed_files,
    });

    let stdout = if json_output {
        format!("{}\n", dumps_pretty(&payload))
    } else {
        let mode = if apply { "apply" } else { "dry-run" };
        let mut out = format!(
            "memory care backfill ({mode}): candidates={} updated={} skipped_no_frontmatter={} skipped_read_only={}\n",
            candidates.len(),
            updated_files.len(),
            skipped_no_fm,
            skipped_ro,
        );
        if !apply && !candidates.is_empty() {
            out.push_str("next_command: brigade memory care backfill --apply\n");
        }
        out
    };
    BackfillResult {
        exit_code: if failed_files.is_empty() { 0 } else { 1 },
        stdout,
        stderr: String::new(),
    }
}
