//! `brigade memory care plan-fixes` and fail-closed metadata auto-fixes
//! (`memory_care_plan.py` and `memory_care_fixes.py`).

use crate::care::closeout::load_json_object;
use crate::care::dates::{
    FRESHNESS_KEYS, derive_freshness_map, first_review_date_map, format_iso_date,
    freshness_blocker, has_malformed_review_date_map, map_str, parse_date, today_utc_days,
};
use crate::care::frontmatter::{plain_frontmatter, rewrite_preserving_eol};
use crate::care::scan::{is_read_only, path_matches, queue_path, scan_path};
use crate::care::tend::load_tend_config;
use crate::care::{dumps_pretty, has_symlink_component};
use crate::config::{MemoryCareConfig, config_or_default};
use crate::fsio::{FileLock, is_symlink, resolve, write_text_atomic};
use crate::pytime::utc_now_iso_z;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const PLANABLE_METADATA_FIXES: [&str; 2] = ["missing-freshness", "missing-reviewed"];

#[derive(Debug, Clone)]
pub struct PlanFixesResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn write_owner_only_snapshot(
    decision_dir: &Path,
    before_file: &Path,
    raw_bytes: &[u8],
) -> std::io::Result<()> {
    use std::io::Write;
    if is_symlink(decision_dir) || is_symlink(before_file) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing symlink in fix-journal snapshot path",
        ));
    }
    fs::create_dir_all(decision_dir)?;
    if is_symlink(decision_dir) || is_symlink(before_file) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing symlink in fix-journal snapshot path",
        ));
    }
    if before_file.exists() {
        let existing = fs::read(before_file)?;
        if existing == raw_bytes {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(decision_dir, fs::Permissions::from_mode(0o700));
                let _ = fs::set_permissions(before_file, fs::Permissions::from_mode(0o600));
            }
            return Ok(());
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "existing fix-journal snapshot has different bytes",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let _ = fs::set_permissions(decision_dir, fs::Permissions::from_mode(0o700));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(before_file)?;
        f.write_all(raw_bytes)?;
        f.sync_all()?;
        let _ = fs::set_permissions(before_file, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(before_file)?;
        f.write_all(raw_bytes)?;
        f.sync_all()?;
    }
    Ok(())
}

fn frontmatter_archive_refusal(text: &str) -> Option<&'static str> {
    let normalized = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .replace("\r\n", "\n");
    let trimmed = normalized.trim_start_matches('\n');
    if !trimmed.trim_start().starts_with("---") {
        return None;
    }
    let lines: Vec<&str> = trimmed.lines().collect();
    if lines.first().copied() != Some("---") {
        return Some("malformed-frontmatter");
    }
    let end = (1..lines.len()).find(|&i| lines[i].trim() == "---")?;
    for line in &lines[1..end] {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        if let Some((key, val)) = line.split_once(':') {
            if key.trim().eq_ignore_ascii_case("archive") {
                let pin = val
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_ascii_lowercase();
                if pin.starts_with("never")
                    || matches!(pin.as_str(), "" | "|" | ">" | "|-" | ">-" | "|+" | ">+")
                {
                    return Some("archive-never");
                }
            }
        }
    }
    None
}

fn path_confined_without_symlinks(target: &Path, rel: &str) -> bool {
    if has_symlink_component(target, rel) {
        return false;
    }
    let path = target.join(rel);
    let Ok(canon_target) = fs::canonicalize(target) else {
        return false;
    };
    let Ok(canon_path) = fs::canonicalize(&path) else {
        return false;
    };
    canon_path.starts_with(&canon_target)
}

fn card_within_roots(target: &Path, config: &MemoryCareConfig, rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.contains(&"archive") || parts.contains(&"..") {
        return false;
    }
    if path_matches(rel, &config.exclude_paths) {
        return false;
    }
    if !config.include_paths.is_empty() && !path_matches(rel, &config.include_paths) {
        return false;
    }
    config
        .card_roots
        .iter()
        .any(|root| rel == root || rel.starts_with(&format!("{root}/")))
        && target.join(rel).is_file()
}

/// Check whether an operator previously undid a fix for `(rel, issue_type)` and the card
/// is still at the bytes restored by that undo (matching Python `UndoneFixIndex` across
/// both `.brigade/memory-care/journal` and `.brigade/memory-care/fix-journal`).
/// Fails closed (returns `true`) if a journal directory, decision directory, or
/// `decision.json` is symlinked, unreadable, or malformed JSON.
fn is_undone_fix(target: &Path, rel: &str, issue_type: &str, current_bytes: &[u8]) -> bool {
    let expected_field = match issue_type {
        "missing-freshness" => "fresh_until",
        "missing-reviewed" => "last_reviewed",
        _ => "",
    };
    let reason_tag = format!("{issue_type}:");
    for journal_rel in [
        ".brigade/memory-care/journal",
        ".brigade/memory-care/fix-journal",
    ] {
        if has_symlink_component(target, journal_rel) {
            return true;
        }
        let journal_dir = target.join(journal_rel);
        let entries = match fs::read_dir(&journal_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return true,
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                return true;
            };
            let dir = entry.path();
            if is_symlink(&dir) {
                return true;
            }
            if !dir.is_dir() {
                continue;
            }
            let decision_path = dir.join("decision.json");
            if is_symlink(&decision_path) {
                return true;
            }
            if !decision_path.exists() {
                continue;
            }
            let Ok(Some(doc)) = load_json_object(&decision_path) else {
                return true;
            };
            let is_undone = doc
                .get("status")
                .and_then(Value::as_str)
                .is_some_and(|s| s == "undone")
                || doc
                    .get("undone_by")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
            if !is_undone {
                continue;
            }
            let path_index = doc
                .get("paths")
                .and_then(Value::as_array)
                .and_then(|arr| arr.iter().position(|v| v.as_str() == Some(rel)));
            let matches_file = doc
                .get("file")
                .or_else(|| doc.get("card_file"))
                .and_then(Value::as_str)
                .is_some_and(|f| f == rel)
                || path_index.is_some();
            if !matches_file {
                continue;
            }
            let matches_kind = doc
                .get("issue_type")
                .and_then(Value::as_str)
                .is_some_and(|k| k == issue_type)
                || (!expected_field.is_empty()
                    && doc
                        .get("field")
                        .and_then(Value::as_str)
                        .is_some_and(|f| f == expected_field))
                || (doc.get("kind").and_then(Value::as_str) == Some("fix")
                    && doc
                        .get("reason")
                        .and_then(Value::as_str)
                        .is_some_and(|r| r.contains(&reason_tag)));
            if !matches_kind {
                continue;
            }
            let before_file = dir.join("before.md");
            if before_file.exists() || is_symlink(&before_file) {
                if is_symlink(&before_file) {
                    return true;
                }
                match fs::read(&before_file) {
                    Ok(restored) if restored == current_bytes => return true,
                    Err(_) => return true,
                    Ok(_) => continue,
                }
            }
            // Python `memory_care_journal` stores indexed snapshots at `before/{index}.bin`.
            if let Some(idx) = path_index {
                let was_absent = doc
                    .get("before_absent")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.get(idx))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if was_absent {
                    continue;
                }
                let before_dir = dir.join("before");
                if is_symlink(&before_dir) {
                    return true;
                }
                let indexed = before_dir.join(format!("{idx}.bin"));
                if is_symlink(&indexed) {
                    return true;
                }
                match fs::read(&indexed) {
                    Ok(restored) if restored == current_bytes => return true,
                    Err(_) => return true,
                    Ok(_) => continue,
                }
            }
            // Fail closed when an undone decision's before-bytes cannot be read.
            return true;
        }
    }
    false
}

fn metadata_plan_blockers(
    target: &Path,
    config: &MemoryCareConfig,
    issue: &Value,
) -> (Option<(String, String)>, Vec<String>) {
    let issue_type = issue
        .get("issue_type")
        .and_then(Value::as_str)
        .unwrap_or("");
    let rel = issue.get("file").and_then(Value::as_str).unwrap_or("");
    if !PLANABLE_METADATA_FIXES.contains(&issue_type) {
        return (None, vec!["not-auto-fixable".to_string()]);
    }
    if is_read_only(config, rel) || config.index_paths.iter().any(|p| p == rel) {
        return (None, vec!["protected".to_string()]);
    }
    if !card_within_roots(target, config, rel) {
        return (None, vec!["outside-card-roots".to_string()]);
    }
    let path = target.join(rel);
    if is_symlink(&path) || !path_confined_without_symlinks(target, rel) {
        return (None, vec!["symlink-refused".to_string()]);
    }
    let Ok(raw_bytes) = fs::read(&path) else {
        return (None, vec!["unreadable-card".to_string()]);
    };
    if raw_bytes.len() > config.max_card_bytes as usize {
        return (None, vec!["oversized-card".to_string()]);
    }
    if is_undone_fix(target, rel, issue_type, &raw_bytes) {
        return (None, vec!["undone".to_string()]);
    }
    let Ok(text) = std::str::from_utf8(&raw_bytes) else {
        return (None, vec!["invalid-utf8".to_string()]);
    };
    if let Some(reason) = frontmatter_archive_refusal(text) {
        return (None, vec![reason.to_string()]);
    }
    let meta = match plain_frontmatter(text) {
        Ok(m) => m,
        Err(reason) => return (None, vec![reason.to_string()]),
    };

    match issue_type {
        "missing-reviewed" => {
            if has_malformed_review_date_map(&meta) {
                return (None, vec!["malformed-review-date".to_string()]);
            }
            if first_review_date_map(&meta).is_some() {
                return (None, vec!["already-has-reviewed".to_string()]);
            }
            // Requires current evidence review — fail closed unless operator supplies date.
            (None, vec!["requires-current-evidence-review".to_string()])
        }
        "missing-freshness" => {
            if let Some(present) = map_str(&meta, &FRESHNESS_KEYS) {
                return if parse_date(present).is_some() {
                    (None, vec!["already-has-freshness".to_string()])
                } else {
                    (None, vec!["requires-operator-freshness-date".to_string()])
                };
            }
            let (fresh, source) = derive_freshness_map(&meta, config, None, true);
            if let Some(blocker) = freshness_blocker(fresh.as_deref(), source) {
                return (None, vec![blocker.to_string()]);
            }
            let fresh_val = fresh.unwrap_or_default();
            (Some(("fresh_until".to_string(), fresh_val)), Vec::new())
        }
        _ => (None, vec!["not-auto-fixable".to_string()]),
    }
}

/// Build the plan payload from a loaded `scan-latest.json` payload.
pub fn plan_payload(target: &Path, config: &MemoryCareConfig, scan: &Value) -> Value {
    let target = resolve(target);
    let sp = scan_path(&target, config);
    let qp = queue_path(&target, config);
    let issues = scan
        .get("issues")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut items: Vec<Value> = Vec::new();
    let mut block_reasons: BTreeSet<String> = BTreeSet::new();
    let mut blocked_count = 0usize;

    for issue in &issues {
        let issue_type = issue
            .get("issue_type")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !PLANABLE_METADATA_FIXES.contains(&issue_type) {
            continue;
        }
        let rel = issue.get("file").and_then(Value::as_str).unwrap_or("");
        let (planned, blockers) = metadata_plan_blockers(&target, config, issue);
        if let Some((field, value)) = planned {
            let path = target.join(rel);
            let digest = fs::read(&path).map(|b| sha256_hex(&b)).unwrap_or_default();
            items.push(json!({
                "file": rel,
                "issue_type": issue_type,
                "field": field,
                "value": value,
                "content_sha256": digest,
                "source_fingerprint": issue.get("source_fingerprint").cloned().unwrap_or(Value::Null),
            }));
        } else {
            blocked_count += 1;
            for b in blockers {
                block_reasons.insert(b);
            }
        }
    }

    let plan_count = items.len();
    let reasons_vec: Vec<String> = block_reasons.into_iter().collect();
    json!({
        "target": target.display().to_string(),
        "scan_path": sp.display().to_string(),
        "queue_path": qp.display().to_string(),
        "generated_at": utc_now_iso_z(),
        "valid": true,
        "would_write": false,
        "plan_count": plan_count,
        "blocked_count": blocked_count,
        "block_reasons": reasons_vec,
        "items": items,
        "suggested_next_command": if plan_count > 0 {
            Value::String("brigade memory care plan-fixes --apply".to_string())
        } else {
            Value::Null
        },
    })
}

/// Apply all planable metadata fixes atomically with digest verification.
pub fn apply_fixes(target: &Path, config: &MemoryCareConfig, scan: &Value) -> Value {
    let target = resolve(target);
    let tend_cfg = load_tend_config(&target).unwrap_or_default();
    if !tend_cfg.enabled {
        return json!({
            "target": target.display().to_string(),
            "disabled": true,
            "reason": "disabled",
            "applied_count": 0,
            "skipped_count": 0,
            "blocked_count": 0,
            "block_reasons": ["disabled"],
            "decision_ids": [],
            "applied": [],
            "skipped": [],
            "generated_at": utc_now_iso_z(),
        });
    }
    let plan = plan_payload(&target, config, scan);
    let items = plan
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut applied: Vec<Value> = Vec::new();
    let mut skipped: Vec<Value> = Vec::new();
    let mut decision_ids: Vec<String> = Vec::new();

    // Prepare journal directory and shared cross-runtime care lock.
    let journal_rel = ".brigade/memory-care/fix-journal";
    let care_lock_rel = ".brigade/memory-care/care.lock";
    if has_symlink_component(&target, journal_rel) || has_symlink_component(&target, care_lock_rel)
    {
        return json!({
            "target": target.display().to_string(),
            "applied_count": 0,
            "skipped_count": items.len(),
            "blocked_count": plan.get("blocked_count").and_then(Value::as_u64).unwrap_or(0),
            "block_reasons": ["symlink-refused"],
            "decision_ids": [],
            "applied": [],
            "skipped": items.iter().map(|it| json!({"file": it.get("file").and_then(Value::as_str).unwrap_or(""), "reason": "journal-symlink-refused"})).collect::<Vec<_>>(),
            "journal_errors": ["refusing symlink in memory-care journal/lock path"],
            "generated_at": utc_now_iso_z(),
        });
    }
    let journal_dir: PathBuf = target.join(journal_rel);
    if let Err(e) = fs::create_dir_all(&journal_dir) {
        return json!({
            "target": target.display().to_string(),
            "applied_count": 0,
            "skipped_count": items.len(),
            "blocked_count": plan.get("blocked_count").and_then(Value::as_u64).unwrap_or(0),
            "block_reasons": plan.get("block_reasons").cloned().unwrap_or_else(|| json!([])),
            "decision_ids": [],
            "applied": [],
            "skipped": items.iter().map(|it| json!({"file": it.get("file").and_then(Value::as_str).unwrap_or(""), "reason": "journal-create-failed"})).collect::<Vec<_>>(),
            "journal_errors": [format!("failed to create fix-journal directory: {e}")],
            "generated_at": utc_now_iso_z(),
        });
    }
    let _care_lock = match FileLock::acquire(&target.join(care_lock_rel), Duration::from_secs(5)) {
        Ok(lock) => lock,
        Err(e) => {
            return json!({
                "target": target.display().to_string(),
                "applied_count": 0,
                "skipped_count": items.len(),
                "blocked_count": plan.get("blocked_count").and_then(Value::as_u64).unwrap_or(0),
                "block_reasons": plan.get("block_reasons").cloned().unwrap_or_else(|| json!([])),
                "decision_ids": [],
                "applied": [],
                "skipped": items.iter().map(|it| json!({"file": it.get("file").and_then(Value::as_str).unwrap_or(""), "reason": "journal-lock-failed"})).collect::<Vec<_>>(),
                "journal_errors": [format!("failed to acquire memory-care lock: {e}")],
                "generated_at": utc_now_iso_z(),
            });
        }
    };
    let mut journal_errors: Vec<String> = Vec::new();

    for item in items {
        let rel = item.get("file").and_then(Value::as_str).unwrap_or("");
        let issue_type = item.get("issue_type").and_then(Value::as_str).unwrap_or("");
        let field = item.get("field").and_then(Value::as_str).unwrap_or("");
        let value = item.get("value").and_then(Value::as_str).unwrap_or("");
        let expected_sha = item
            .get("content_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        let path = target.join(rel);
        if is_symlink(&path) || !path_confined_without_symlinks(&target, rel) {
            skipped.push(json!({"file": rel, "reason": "symlink-refused"}));
            continue;
        }
        let Ok(raw_bytes) = fs::read(&path) else {
            skipped.push(json!({"file": rel, "reason": "unreadable-card"}));
            continue;
        };
        let before_sha = sha256_hex(&raw_bytes);
        if before_sha != expected_sha {
            skipped.push(json!({"file": rel, "reason": "content-changed"}));
            continue;
        }
        if is_undone_fix(&target, rel, issue_type, &raw_bytes) {
            skipped.push(json!({"file": rel, "reason": "undone"}));
            continue;
        }
        let Ok(text) = std::str::from_utf8(&raw_bytes) else {
            skipped.push(json!({"file": rel, "reason": "invalid-utf8"}));
            continue;
        };
        let Some(updated) = rewrite_preserving_eol(text, &[(field.to_string(), value.to_string())])
        else {
            skipped.push(json!({"file": rel, "reason": "rewrite-refused"}));
            continue;
        };
        let after_sha = sha256_hex(updated.as_bytes());
        let decision_seed = format!("{rel}:{field}:{value}:{before_sha}");
        let decision_id = format!("fix-{}", &sha256_hex(decision_seed.as_bytes())[..12]);
        let decision_dir = journal_dir.join(&decision_id);
        let before_file = decision_dir.join("before.md");
        if write_owner_only_snapshot(&decision_dir, &before_file, &raw_bytes).is_err() {
            skipped.push(json!({"file": rel, "reason": "journal-write-failed"}));
            journal_errors.push(format!("failed to write before snapshot for {decision_id}"));
            continue;
        }
        let applied_at = format_iso_date(today_utc_days());
        let decision_path = decision_dir.join("decision.json");
        let pending_record = json!({
            "decision_id": decision_id,
            "status": "pending",
            "file": rel,
            "issue_type": issue_type,
            "field": field,
            "value": value,
            "before_sha256": before_sha,
            "after_sha256": after_sha,
            "before_path": format!("{journal_rel}/{decision_id}/before.md"),
            "applied_at": applied_at,
        });
        if let Err(e) = write_text_atomic(
            &decision_path,
            &format!("{}\n", dumps_pretty(&pending_record)),
        ) {
            skipped.push(json!({"file": rel, "reason": "journal-write-failed"}));
            journal_errors.push(format!(
                "failed to write pending decision.json for {decision_id}: {e}"
            ));
            continue;
        }
        if let Err(e) = write_text_atomic(&path, &updated) {
            skipped.push(json!({"file": rel, "reason": format!("write-failed: {e}")}));
            journal_errors.push(format!("failed to write card {rel}: {e}"));
            continue;
        }
        let committed_record = json!({
            "decision_id": decision_id,
            "status": "committed",
            "file": rel,
            "issue_type": issue_type,
            "field": field,
            "value": value,
            "before_sha256": before_sha,
            "after_sha256": after_sha,
            "before_path": format!("{journal_rel}/{decision_id}/before.md"),
            "applied_at": applied_at,
        });
        if let Err(e) = write_text_atomic(
            &decision_path,
            &format!("{}\n", dumps_pretty(&committed_record)),
        ) {
            journal_errors.push(format!(
                "failed to commit decision.json for {decision_id}: {e}"
            ));
        }
        decision_ids.push(decision_id.clone());
        applied.push(json!({
            "decision_id": decision_id,
            "file": rel,
            "field": field,
            "value": value,
            "before_sha256": before_sha,
            "after_sha256": after_sha,
            "applied_at": format_iso_date(today_utc_days()),
        }));
    }

    let mut result = json!({
        "target": target.display().to_string(),
        "applied_count": applied.len(),
        "skipped_count": skipped.len(),
        "blocked_count": plan.get("blocked_count").and_then(Value::as_u64).unwrap_or(0),
        "block_reasons": plan.get("block_reasons").cloned().unwrap_or_else(|| json!([])),
        "decision_ids": decision_ids,
        "applied": applied,
        "skipped": skipped,
        "generated_at": utc_now_iso_z(),
    });
    if let Err(e) = write_text_atomic(
        &journal_dir.join("latest.json"),
        &format!("{}\n", dumps_pretty(&result)),
    ) {
        journal_errors.push(format!("failed to write fix-journal latest.json: {e}"));
    }
    if !journal_errors.is_empty() {
        if let Some(obj) = result.as_object_mut() {
            obj.insert("journal_errors".into(), json!(journal_errors));
        }
    }
    result
}

pub fn plan_fixes(target: &Path, json_output: bool, apply: bool) -> PlanFixesResult {
    let target = resolve(target);
    if !target.is_dir() {
        return PlanFixesResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("error: --target is not a directory: {}\n", target.display()),
        };
    }
    let config = match config_or_default(&target) {
        Ok(c) => c,
        Err(e) => {
            return PlanFixesResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: invalid memory-care config: {e}\n"),
            };
        }
    };
    let sp = scan_path(&target, &config);
    let scan_val = match load_json_object(&sp) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return PlanFixesResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!(
                    "error: scan output not found at {}; run `brigade memory care scan` first\n",
                    sp.display()
                ),
            };
        }
        Err(e) => {
            return PlanFixesResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: invalid scan output at {}: {e}\n", sp.display()),
            };
        }
    };

    if apply {
        let applied = apply_fixes(&target, &config, &scan_val);
        let has_journal_errors = applied
            .get("journal_errors")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
        let stderr = if has_journal_errors {
            applied
                .get("journal_errors")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| format!("error: {s}\n"))
                        .collect::<String>()
                })
                .unwrap_or_default()
        } else {
            String::new()
        };
        let stdout = if json_output {
            format!("{}\n", dumps_pretty(&applied))
        } else {
            format!(
                "memory care plan-fixes --apply: applied={} skipped={} blocked={}\n",
                applied
                    .get("applied_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                applied
                    .get("skipped_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                applied
                    .get("blocked_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
            )
        };
        return PlanFixesResult {
            exit_code: if has_journal_errors { 1 } else { 0 },
            stdout,
            stderr,
        };
    }

    let plan = plan_payload(&target, &config, &scan_val);
    let stdout = if json_output {
        format!("{}\n", dumps_pretty(&plan))
    } else {
        let mut out = format!(
            "memory care plan-fixes: planned={} blocked={}\n",
            plan.get("plan_count").and_then(Value::as_u64).unwrap_or(0),
            plan.get("blocked_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
        if let Some(items) = plan.get("items").and_then(Value::as_array) {
            for item in items {
                out.push_str(&format!(
                    "  {} -> {}: {}\n",
                    item.get("file").and_then(Value::as_str).unwrap_or(""),
                    item.get("field").and_then(Value::as_str).unwrap_or(""),
                    item.get("value").and_then(Value::as_str).unwrap_or(""),
                ));
            }
        }
        if let Some(cmd) = plan.get("suggested_next_command").and_then(Value::as_str) {
            out.push_str(&format!("next_command: {cmd}\n"));
        }
        out
    };
    PlanFixesResult {
        exit_code: 0,
        stdout,
        stderr: String::new(),
    }
}
