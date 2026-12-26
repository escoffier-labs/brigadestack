//! `brigade memory care closeout` (`memory_care_closeout.py`, `memory_cmd._latest_closeout`,
//! `memory_cmd._closeout_quiet_set`, `memory_cmd._validate_queue`).

use crate::care::dumps_pretty;
use crate::care::scan::queue_path;
use crate::config::{CHECKS, MemoryCareConfig, config_or_default};
use crate::fsio::{resolve, write_text_atomic};
use crate::pytime::utc_now_iso_z;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct CloseoutResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn closeouts_root(target: &Path) -> PathBuf {
    resolve(target).join(".brigade/memory-care/closeouts")
}

pub fn load_json_object(path: &Path) -> Result<Option<Value>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let val: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    if !val.is_object() {
        return Err(format!("expected JSON object: {}", path.display()));
    }
    Ok(Some(val))
}

pub fn validate_queue(payload: &Value, path: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(cards) = payload.get("cards").and_then(Value::as_array) else {
        return vec![format!("`cards` must be a list: {}", path.display())];
    };
    for (idx, card) in cards.iter().enumerate() {
        let label = format!("cards[{}]", idx + 1);
        let Some(obj) = card.as_object() else {
            errors.push(format!("{label} must be an object"));
            continue;
        };
        for field in ["file", "issue_type", "safe_summary", "source_fingerprint"] {
            let valid = obj
                .get(field)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty());
            if !valid {
                errors.push(format!("{label}.{field} must be a non-empty string"));
            }
        }
        let issue_type = obj.get("issue_type").and_then(Value::as_str).unwrap_or("");
        if !CHECKS.contains(&issue_type) {
            errors.push(format!(
                "{label}.issue_type must be one of: {}",
                CHECKS.join(", ")
            ));
        }
    }
    errors
}

pub fn latest_closeout(target: &Path) -> Option<Value> {
    if crate::care::has_symlink_component(target, ".brigade/memory-care/closeouts") {
        return None;
    }
    let root = closeouts_root(target);
    if !root.is_dir() || crate::fsio::is_symlink(&root) {
        return None;
    }
    let mut receipts: Vec<(String, String, Value)> = Vec::new();
    for entry in fs::read_dir(&root).ok()?.flatten() {
        let dir = entry.path();
        if !dir.is_dir() || crate::fsio::is_symlink(&dir) {
            continue;
        }
        let path = dir.join("closeout.json");
        if crate::fsio::is_symlink(&path) {
            continue;
        }
        if let Ok(Some(val)) = load_json_object(&path) {
            let created = val
                .get("created_at")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let name = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            receipts.push((created, name, val));
        }
    }
    receipts.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    receipts.pop().map(|(_, _, val)| val)
}

/// Returns `(quiet_fingerprints, ignored_reason)`.
pub fn closeout_quiet_set(closeout: Option<&Value>) -> (HashSet<String>, Option<String>) {
    let Some(c) = closeout else {
        return (HashSet::new(), None);
    };
    let status = c.get("status").and_then(Value::as_str).unwrap_or("");
    let reason = c.get("reason").and_then(Value::as_str).unwrap_or("").trim();
    let fingerprints: HashSet<String> = c
        .get("source_fingerprints")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    if status == "deferred" {
        if reason.is_empty() {
            return (
                HashSet::new(),
                Some("latest deferred closeout has blank reason".to_string()),
            );
        }
        return (fingerprints, None);
    }
    if status == "reviewed" {
        let count = c
            .get("candidate_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if count > 0 || !fingerprints.is_empty() {
            return (
                HashSet::new(),
                Some(
                    "legacy reviewed closeout with unresolved candidates is ignored; use --defer --reason to defer open issues"
                        .to_string(),
                ),
            );
        }
    }
    (HashSet::new(), None)
}

fn closeout_id(now_iso: &str, _status: &str, _fingerprints: &[String]) -> String {
    format!(
        "{}-memory-care-closeout",
        now_iso.replace(':', "").replace('+', "Z")
    )
}

pub fn closeout(
    target: &Path,
    reason: &str,
    defer: bool,
    dry_run: bool,
    json_output: bool,
) -> CloseoutResult {
    let target = resolve(target);
    if !target.is_dir() {
        return CloseoutResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("error: --target is not a directory: {}\n", target.display()),
        };
    }
    let config: MemoryCareConfig = match config_or_default(&target) {
        Ok(c) => c,
        Err(e) => {
            return CloseoutResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: invalid memory-care config: {e}\n"),
            };
        }
    };
    let blocked_queue = |msg: String| -> CloseoutResult {
        if json_output {
            let payload = json!({
                "status": "blocked",
                "error": msg,
                "candidate_count": 0,
            });
            CloseoutResult {
                exit_code: 1,
                stdout: format!("{}\n", dumps_pretty(&payload)),
                stderr: String::new(),
            }
        } else {
            CloseoutResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("error: {msg}\n"),
            }
        }
    };
    let qp = queue_path(&target, &config);
    let queue_val = match load_json_object(&qp) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return blocked_queue(format!(
                "refresh queue not found at {}; run `brigade memory care scan` first",
                qp.display()
            ));
        }
        Err(e) => {
            return blocked_queue(format!("invalid refresh queue at {}: {e}", qp.display()));
        }
    };
    let errors = validate_queue(&queue_val, &qp);
    if !errors.is_empty() {
        return blocked_queue(format!(
            "invalid refresh queue at {}: {}",
            qp.display(),
            errors.join("; ")
        ));
    }

    let cards = queue_val
        .get("cards")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let candidate_count = cards.len();
    let mut by_issue_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut fingerprints: Vec<String> = Vec::new();
    let mut candidates: Vec<Value> = Vec::new();
    for card in &cards {
        let issue_type = card
            .get("issue_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let file = card
            .get("file")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let summary = card
            .get("safe_summary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let fp = card
            .get("source_fingerprint")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        *by_issue_type.entry(issue_type.clone()).or_insert(0) += 1;
        fingerprints.push(fp.clone());
        candidates.push(json!({
            "file": file,
            "issue_type": issue_type,
            "safe_summary": summary,
            "source_fingerprint": fp,
        }));
    }

    let trimmed_reason = reason.trim();
    let intended_status = if defer { "deferred" } else { "reviewed" };
    let block_reason: Option<String> = if defer {
        if trimmed_reason.is_empty() {
            Some("deferred closeout requires a non-blank --reason".to_string())
        } else {
            None
        }
    } else if candidate_count > 0 {
        Some(format!(
            "cannot record clean reviewed closeout with {candidate_count} unresolved candidate(s); resolve issues and re-scan, or pass --defer --reason"
        ))
    } else {
        None
    };

    if dry_run {
        let by_type_obj: Map<String, Value> = by_issue_type
            .into_iter()
            .map(|(k, v)| (k, json!(v)))
            .collect();
        let payload = json!({
            "status": "dry-run",
            "dry_run": true,
            "would_write": false,
            "intended_status": intended_status,
            "would_block": block_reason.is_some(),
            "block_reason": block_reason,
            "reason": trimmed_reason,
            "candidate_count": candidate_count,
            "by_issue_type": Value::Object(by_type_obj),
            "candidates": candidates,
        });
        let stdout = if json_output {
            format!("{}\n", dumps_pretty(&payload))
        } else {
            let mut out = format!(
                "memory care closeout (dry-run): intended_status={intended_status} candidates={candidate_count}\n"
            );
            if let Some(br) = &block_reason {
                out.push_str(&format!("would_block: {br}\n"));
            }
            out
        };
        return CloseoutResult {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        };
    }

    if let Some(br) = block_reason {
        let msg = format!("error: {br}");
        return if json_output {
            let blocked_payload = json!({
                "status": "blocked",
                "error": msg,
                "candidate_count": candidate_count,
            });
            CloseoutResult {
                exit_code: 1,
                stdout: format!("{}\n", dumps_pretty(&blocked_payload)),
                stderr: String::new(),
            }
        } else {
            CloseoutResult {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("{msg}\n"),
            }
        };
    }

    let now_iso = utc_now_iso_z();
    let cid = closeout_id(&now_iso, intended_status, &fingerprints);
    let safe_summary = if defer {
        format!("Deferred {candidate_count} memory-care candidate(s): {trimmed_reason}")
    } else {
        "Reviewed memory-care queue with 0 unresolved candidates.".to_string()
    };
    let receipt = json!({
        "closeout_id": cid,
        "created_at": now_iso,
        "status": intended_status,
        "reason": trimmed_reason,
        "candidate_count": candidate_count,
        "source_fingerprints": fingerprints,
        "safe_summary": safe_summary,
    });

    let closeouts_rel = ".brigade/memory-care/closeouts";
    let dir = closeouts_root(&target).join(&cid);
    let receipt_path = dir.join("closeout.json");
    if crate::care::has_symlink_component(&target, closeouts_rel)
        || crate::fsio::is_symlink(&dir)
        || crate::fsio::is_symlink(&receipt_path)
    {
        return CloseoutResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!(
                "error: refusing symlink in closeout receipt path: {}\n",
                receipt_path.display()
            ),
        };
    }
    if let Err(e) = fs::create_dir_all(&dir) {
        return CloseoutResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {e}\n"),
        };
    }
    if let Err(e) = write_text_atomic(&receipt_path, &format!("{}\n", dumps_pretty(&receipt))) {
        return CloseoutResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("error: {e}\n"),
        };
    }

    let mut out_payload = receipt;
    if let Some(obj) = out_payload.as_object_mut() {
        obj.insert(
            "closeout_path".into(),
            json!(receipt_path.display().to_string()),
        );
    }

    let stdout = if json_output {
        format!("{}\n", dumps_pretty(&out_payload))
    } else {
        format!(
            "memory care closeout: status={intended_status} candidates={candidate_count}\ncloseout_path: {}\n",
            receipt_path.display()
        )
    };
    CloseoutResult {
        exit_code: 0,
        stdout,
        stderr: String::new(),
    }
}
