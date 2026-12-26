//! `brigade memory care backfill` (`memory_care_backfill.py`, `memory_cmd.backfill`).

use crate::care::dates::{
    FRESHNESS_KEYS, derive_freshness, first_review_date, format_iso_date, frontmatter_str,
    has_malformed_review_date, parse_date,
};
use crate::care::frontmatter::{
    care_frontmatter, content_fingerprint, fields_still_needed, identity_collision_aliases,
    mapping_old_id, mint_claimed_card_id, rewrite_card,
};
use crate::care::scan::{card_paths, is_read_only};
use crate::care::{dumps_pretty, has_symlink_component};
use crate::config::{MemoryCareConfig, config_or_default};
use crate::fsio::{is_symlink, resolve, write_text_atomic};
use crate::identity::{CardIdentity, card_identity, valid_card_id};
use crate::pytext::py_trim;
use crate::pytime::utc_now_iso_z;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::UNIX_EPOCH;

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

struct CollectedBackfill {
    candidates: Vec<Candidate>,
    skipped_no_frontmatter: usize,
    skipped_read_only: usize,
    skipped_unsafe_frontmatter: usize,
    duplicate_explicit_ids: usize,
    collisions: BTreeMap<String, Vec<String>>,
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

fn file_mtime_date(path: &Path) -> Option<i64> {
    let modified = fs::metadata(path).ok()?.modified().ok()?;
    let secs = match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    };
    Some(secs.div_euclid(86_400))
}

fn collect_candidates(target: &Path, config: &MemoryCareConfig) -> CollectedBackfill {
    let cards = card_paths(target, config);
    let mut identities: Vec<(String, CardIdentity)> = Vec::new();
    let mut claimed: HashSet<String> = HashSet::new();
    let mut duplicate_explicit_ids = 0usize;
    let mut parsed: Vec<(
        std::path::PathBuf,
        String,
        String,
        crate::frontmatter::Frontmatter,
        bool,
        CardIdentity,
    )> = Vec::new();

    for (path, rel) in &cards {
        if has_symlink_component(target, rel) {
            continue;
        }
        let Ok(raw_bytes) = fs::read(path) else {
            continue;
        };
        let Ok(text) = String::from_utf8(raw_bytes) else {
            continue;
        };
        let (meta, has_fm) = care_frontmatter(&text);
        let id = card_identity(&meta, rel);
        if id.explicit && !claimed.insert(id.card_id.clone()) {
            duplicate_explicit_ids += 1;
        }
        identities.push((rel.clone(), id.clone()));
        parsed.push((path.clone(), rel.clone(), text, meta, has_fm, id));
    }

    let collisions = identity_collision_aliases(&identities);
    let mut candidates = Vec::new();
    let mut skipped_no_frontmatter = 0usize;
    let mut skipped_read_only = 0usize;
    let mut skipped_unsafe_frontmatter = 0usize;

    for (path, rel, text, meta, has_fm, id) in parsed {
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
            if let Some(derived) =
                git_last_commit_date(target, &rel).or_else(|| file_mtime_date(&path))
            {
                fallback_reviewed = Some(derived);
                fields.push(("last_reviewed".to_string(), format_iso_date(derived)));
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
            if rewrite_card(&text, true, &fields).is_none() {
                skipped_unsafe_frontmatter += 1;
                continue;
            }
            candidates.push(Candidate {
                old_id: mapping_old_id(&id, &rel),
                new_id: minted_id,
                file: rel,
                fields,
            });
        }
    }

    CollectedBackfill {
        candidates,
        skipped_no_frontmatter,
        skipped_read_only,
        skipped_unsafe_frontmatter,
        duplicate_explicit_ids,
        collisions,
    }
}

fn apply_candidate(target: &Path, cand: &Candidate) -> Option<Vec<(String, String)>> {
    if has_symlink_component(target, &cand.file) {
        return None;
    }
    let path = target.join(&cand.file);
    let raw_bytes = fs::read(&path).ok()?;
    let text = String::from_utf8(raw_bytes).ok()?;
    let (meta, has_fm) = care_frontmatter(&text);
    if !has_fm {
        return None;
    }
    let needed = fields_still_needed(&meta, &cand.file, &cand.fields, &text);
    if needed.is_empty() {
        return None;
    }
    let updated = rewrite_card(&text, true, &needed)?;
    write_text_atomic(&path, &updated).ok()?;
    Some(needed)
}

fn receipt_stamp() -> String {
    let iso = utc_now_iso_z();
    let whole_secs = iso.split('.').next().unwrap_or(&iso);
    whole_secs
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .trim_end_matches('Z')
        .to_string()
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

    let collected = collect_candidates(&target, &config);
    let blocking = !collected.collisions.is_empty() || collected.duplicate_explicit_ids > 0;
    if apply && blocking {
        let error_msg = "identity alias collisions must be resolved before reviewed backfill";
        let payload = json!({
            "target": target.display().to_string(),
            "apply": apply,
            "written_count": 0,
            "identity_collisions": collected.collisions,
            "duplicate_explicit_ids": collected.duplicate_explicit_ids,
            "error": error_msg,
        });
        return if json_output {
            BackfillResult {
                exit_code: 2,
                stdout: format!("{}\n", dumps_pretty(&payload)),
                stderr: String::new(),
            }
        } else {
            BackfillResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: {error_msg}\n"),
            }
        };
    }

    let mut updated_files: Vec<String> = Vec::new();
    let mut failed_files: Vec<String> = Vec::new();
    let mut id_mappings: Vec<Value> = Vec::new();

    if apply {
        for cand in &collected.candidates {
            if let Some(written_fields) = apply_candidate(&target, cand) {
                updated_files.push(cand.file.clone());
                if written_fields.iter().any(|(k, _)| k == "id") {
                    if let Some(new_id) = &cand.new_id {
                        id_mappings.push(json!({
                            "path": cand.file,
                            "file": cand.file,
                            "old_id": cand.old_id,
                            "new_id": new_id,
                        }));
                    }
                }
            } else {
                failed_files.push(cand.file.clone());
            }
        }
    } else {
        for cand in &collected.candidates {
            if let Some(new_id) = &cand.new_id {
                id_mappings.push(json!({
                    "path": cand.file,
                    "file": cand.file,
                    "old_id": cand.old_id,
                    "new_id": new_id,
                }));
            }
        }
    }

    let mut receipt_error: Option<String> = None;
    let should_write_receipt = (apply
        && (!collected.candidates.is_empty() || collected.skipped_unsafe_frontmatter > 0))
        || (!apply && !collected.candidates.is_empty());
    let receipt_path = if should_write_receipt {
        let dir_rel = ".brigade/memory-care/backfills";
        let dir = target.join(dir_rel);
        let filename = if apply {
            format!("{}.json", receipt_stamp())
        } else {
            "dry-run-mapping.json".to_string()
        };
        let rp = dir.join(&filename);
        if has_symlink_component(&target, dir_rel) || is_symlink(&rp) {
            receipt_error = Some(format!(
                "refusing symlink in backfill receipt path: {}",
                rp.display()
            ));
            None
        } else {
            let receipt = json!({
                "schema": "brigade.memory-identity-mapping.v1",
                "dry_run": !apply,
                "generated_at": utc_now_iso_z(),
                "written_count": updated_files.len(),
                "refused_count": failed_files.len(),
                "skipped_no_frontmatter": collected.skipped_no_frontmatter,
                "skipped_unsafe_frontmatter": collected.skipped_unsafe_frontmatter,
                "stale_after_days": config.stale_after_days,
                "mappings": id_mappings,
            });
            match fs::create_dir_all(&dir)
                .and_then(|()| write_text_atomic(&rp, &format!("{}\n", dumps_pretty(&receipt))))
            {
                Ok(()) => Some(rp.display().to_string()),
                Err(e) => {
                    receipt_error = Some(format!("failed to write backfill receipt: {e}"));
                    None
                }
            }
        }
    } else {
        None
    };

    // Recompute identity coverage after optional apply.
    let mut explicit_ids = 0usize;
    let mut fallback_ids = 0usize;
    for (path, rel) in card_paths(&target, &config) {
        if has_symlink_component(&target, &rel) {
            continue;
        }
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

    let candidate_rows: Vec<Value> = collected
        .candidates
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
        "candidate_count": collected.candidates.len(),
        "updated_count": updated_files.len(),
        "failed_count": failed_files.len(),
        "skipped_no_frontmatter": collected.skipped_no_frontmatter,
        "skipped_read_only": collected.skipped_read_only,
        "skipped_unsafe_frontmatter": collected.skipped_unsafe_frontmatter,
        "identity_collision_count": collected.collisions.len(),
        "identity_collisions": collected.collisions,
        "identity_coverage": {
            "explicit_ids": explicit_ids,
            "fallback_ids": fallback_ids,
        },
        "identity_mapping_path": receipt_path,
        "candidates": candidate_rows,
        "updated_files": updated_files,
        "failed_files": failed_files,
    });

    let stderr = receipt_error
        .as_ref()
        .map(|e| format!("error: {e}\n"))
        .unwrap_or_default();
    let exit_code = if failed_files.is_empty() && receipt_error.is_none() {
        0
    } else {
        1
    };

    let stdout = if json_output {
        format!("{}\n", dumps_pretty(&payload))
    } else {
        let mode = if apply { "apply" } else { "dry-run" };
        format!(
            "memory care backfill ({mode}): candidates={} updated={} failed={} skipped_no_frontmatter={} skipped_unsafe_frontmatter={} skipped_read_only={}\n",
            collected.candidates.len(),
            updated_files.len(),
            failed_files.len(),
            collected.skipped_no_frontmatter,
            collected.skipped_unsafe_frontmatter,
            collected.skipped_read_only,
        )
    };

    BackfillResult {
        exit_code,
        stdout,
        stderr,
    }
}
