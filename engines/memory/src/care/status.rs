//! `brigade memory care status` and `brigade memory care doctor`
//! (`memory_cmd.health`, `memory_cmd.doctor`, `memory_care_status.status`).

use crate::care::closeout::{
    closeout_quiet_set, latest_closeout, load_json_object, validate_queue,
};
use crate::care::dumps_pretty;
use crate::care::plan_fixes::plan_payload;
use crate::care::scan::{queue_path, scan_path};
use crate::config::{CONFIG_REL_PATH, MemoryCareConfig, config_or_default};
use crate::fsio::resolve;
use crate::identity::valid_card_id;
use crate::search_log::search_recall_status;
use serde_json::{Value, json};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct StatusResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Build the `memory_cmd.health` JSON payload.
pub fn health(target: &Path) -> Value {
    let target = resolve(target);
    let mut checks: Vec<Value> = Vec::new();
    let cfg_path = target.join(CONFIG_REL_PATH);

    let config = match config_or_default(&target) {
        Ok(c) => {
            if cfg_path.is_file() {
                checks.push(json!({
                    "status": "ok",
                    "name": "memory_care_config",
                    "detail": cfg_path.display().to_string(),
                }));
            } else {
                checks.push(json!({
                    "status": "warn",
                    "name": "memory_care_config",
                    "detail": format!("missing, run `brigade memory care init --target {}`", target.display()),
                }));
            }
            c
        }
        Err(e) => {
            checks.push(json!({
                "status": "fail",
                "name": "memory_care_config",
                "detail": e.to_string(),
            }));
            MemoryCareConfig::default()
        }
    };

    if !config.read_only_paths.is_empty() {
        checks.push(json!({
            "status": "ok",
            "name": "memory_read_only_paths",
            "detail": format!(
                "{} active: {}",
                config.read_only_paths.len(),
                config.read_only_paths.join(", ")
            ),
        }));
    }

    let sp = scan_path(&target, &config);
    let qp = queue_path(&target, &config);

    let scan_payload = match load_json_object(&sp) {
        Ok(Some(v)) => {
            checks.push(json!({
                "status": "ok",
                "name": "memory_care_scan",
                "detail": format!(
                    "{} issues={}",
                    sp.display(),
                    v.get("issue_count").and_then(Value::as_u64).unwrap_or(0)
                ),
            }));
            Some(v)
        }
        Ok(None) => {
            checks.push(json!({
                "status": "warn",
                "name": "memory_care_scan",
                "detail": format!("missing at {}", sp.display()),
            }));
            None
        }
        Err(e) => {
            checks.push(json!({
                "status": "fail",
                "name": "memory_care_scan",
                "detail": e,
            }));
            None
        }
    };

    let queue_payload = match load_json_object(&qp) {
        Ok(Some(v)) => {
            let errors = validate_queue(&v, &qp);
            if !errors.is_empty() {
                let preview: Vec<&str> = errors.iter().take(5).map(String::as_str).collect();
                checks.push(json!({
                    "status": "fail",
                    "name": "memory_care_queue",
                    "detail": preview.join("; "),
                }));
            } else {
                let queued = v.get("cards").and_then(Value::as_array).map_or(0, Vec::len);
                checks.push(json!({
                    "status": "ok",
                    "name": "memory_care_queue",
                    "detail": format!("{} queued={queued}", qp.display()),
                }));
            }
            Some(v)
        }
        Ok(None) => {
            checks.push(json!({
                "status": "warn",
                "name": "memory_care_queue",
                "detail": format!("missing at {}", qp.display()),
            }));
            None
        }
        Err(e) => {
            checks.push(json!({
                "status": "fail",
                "name": "memory_care_queue",
                "detail": e,
            }));
            None
        }
    };

    let closeout = latest_closeout(&target);
    let (closed, closeout_ignored_reason) = closeout_quiet_set(closeout.as_ref());
    let mut top_issue: Option<Value> = None;
    let mut queue_count = 0usize;

    if let Some(cards) = queue_payload
        .as_ref()
        .and_then(|q| q.get("cards"))
        .and_then(Value::as_array)
    {
        if !cards.is_empty() {
            let open_cards: Vec<&Value> = cards
                .iter()
                .filter(|c| {
                    let fp = c
                        .get("source_fingerprint")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    !closed.contains(fp)
                })
                .collect();
            queue_count = open_cards.len();
            if let Some(first) = open_cards.first() {
                top_issue = Some((*first).clone());
                checks.push(json!({
                    "status": "warn",
                    "name": "memory_care_open_issues",
                    "detail": format!(
                        "{} queued, top={}:{}",
                        open_cards.len(),
                        first.get("issue_type").and_then(Value::as_str).unwrap_or(""),
                        first.get("file").and_then(Value::as_str).unwrap_or(""),
                    ),
                }));
            } else {
                checks.push(json!({
                    "status": "ok",
                    "name": "memory_care_open_issues",
                    "detail": "queued issues reviewed or deferred",
                }));
            }
        } else {
            checks.push(json!({
                "status": "ok",
                "name": "memory_care_open_issues",
                "detail": "none",
            }));
        }
    } else {
        checks.push(json!({
            "status": "ok",
            "name": "memory_care_open_issues",
            "detail": "none",
        }));
    }

    if let Some(scan_cards) = scan_payload
        .as_ref()
        .and_then(|s| s.get("cards"))
        .and_then(Value::as_array)
    {
        let mut explicit_ids = 0usize;
        let mut fallback_ids = 0usize;
        for row in scan_cards {
            if !row
                .get("has_frontmatter")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                continue;
            }
            if row
                .get("card_id")
                .and_then(Value::as_str)
                .and_then(valid_card_id)
                .is_some()
            {
                explicit_ids += 1;
            } else {
                fallback_ids += 1;
            }
        }
        if fallback_ids > 0 {
            checks.push(json!({
                "status": "warn",
                "name": "memory_card_ids",
                "detail": format!(
                    "{fallback_ids} cards use path-fallback identity; missing IDs stay a warning until audited coverage is 100 percent"
                ),
            }));
        } else {
            checks.push(json!({
                "status": "ok",
                "name": "memory_card_ids",
                "detail": if explicit_ids > 0 {
                    format!("{explicit_ids} cards have explicit IDs")
                } else {
                    "no cards".to_string()
                },
            }));
        }
    }

    if !target.join(".brigade/receipt-signing-key").is_file() {
        checks.push(json!({
            "status": "warn",
            "name": "memory_lifecycle_authority",
            "detail": "workspace key unavailable, lifecycle and expiry disabled",
        }));
    }

    let issues: Vec<&Value> = checks
        .iter()
        .filter(|c| c.get("status").and_then(Value::as_str) != Some("ok"))
        .collect();
    let valid = !checks
        .iter()
        .any(|c| c.get("status").and_then(Value::as_str) == Some("fail"));

    let metadata = scan_payload
        .as_ref()
        .and_then(|s| s.get("metadata"))
        .filter(|m| m.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));

    let scan_issue_count = scan_payload.as_ref().and_then(|s| {
        s.get("issue_count").and_then(Value::as_u64).or_else(|| {
            s.get("issues")
                .and_then(Value::as_array)
                .map(|a| a.len() as u64)
        })
    });

    let autofix_plan = if let Some(sp_val) = scan_payload.as_ref() {
        plan_payload(&target, &config, sp_val)
    } else {
        json!({
            "plan_count": 0,
            "blocked_count": 0,
            "block_reasons": [],
            "items": [],
            "would_write": false,
        })
    };
    let plan_count = autofix_plan
        .get("plan_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let top_item = autofix_plan
        .get("items")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .cloned()
        .unwrap_or(Value::Null);

    let counts = scan_payload
        .as_ref()
        .and_then(|s| s.get("counts"))
        .filter(|c| c.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));

    let recall = search_recall_status(&target);
    let search_recall = recall.to_json();

    json!({
        "target": target.display().to_string(),
        "config_path": cfg_path.display().to_string(),
        "scan_path": sp.display().to_string(),
        "queue_path": qp.display().to_string(),
        "valid": valid,
        "issue_count": issues.len(),
        "scan_issue_count": scan_issue_count,
        "enabled_checks": config.enabled_checks,
        "read_only_paths": config.read_only_paths,
        "counts": counts,
        "queue_count": queue_count,
        "top_issue": top_issue.or_else(|| issues.first().map(|v| (*v).clone())),
        "checks": checks,
        "metadata": metadata,
        "autofix_plan": {
            "plan_count": plan_count,
            "blocked_count": autofix_plan.get("blocked_count").and_then(Value::as_u64).unwrap_or(0),
            "block_reasons": autofix_plan.get("block_reasons").cloned().unwrap_or_else(|| json!([])),
            "top_item": top_item,
            "suggested_next_command": if plan_count > 0 {
                Value::String("brigade memory care plan-fixes".to_string())
            } else {
                Value::Null
            },
            "would_write": false,
        },
        "archive_candidates": {
            "pending_count": 0,
            "due_count": 0,
            "items": [],
        },
        "latest_closeout": closeout,
        "latest_closeout_ignored_reason": closeout_ignored_reason,
        "search_recall": search_recall,
    })
}

pub fn status(target: &Path, json_output: bool) -> StatusResult {
    let target = resolve(target);
    let payload = health(&target);
    let valid = payload
        .get("valid")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let exit_code = if valid { 0 } else { 1 };
    if json_output {
        return StatusResult {
            exit_code,
            stdout: format!("{}\n", dumps_pretty(&payload)),
            stderr: String::new(),
        };
    }
    let mut lines = vec![format!("memory care status: {}", target.display())];
    lines.push(format!(
        "valid: {} | queue_count: {} | scan_issue_count: {}",
        valid,
        payload
            .get("queue_count")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        payload
            .get("scan_issue_count")
            .and_then(Value::as_u64)
            .map_or_else(|| "none".to_string(), |n| n.to_string()),
    ));
    if let Some(checks) = payload.get("checks").and_then(Value::as_array) {
        for check in checks {
            lines.push(format!(
                "[{}] {}: {}",
                check.get("status").and_then(Value::as_str).unwrap_or(""),
                check.get("name").and_then(Value::as_str).unwrap_or(""),
                check.get("detail").and_then(Value::as_str).unwrap_or(""),
            ));
        }
    }
    if let Some(reason) = payload
        .get("latest_closeout_ignored_reason")
        .and_then(Value::as_str)
    {
        lines.push(format!("closeout_ignored: {reason}"));
    }
    StatusResult {
        exit_code,
        stdout: format!("{}\n", lines.join("\n")),
        stderr: String::new(),
    }
}

pub fn doctor(target: &Path, json_output: bool) -> StatusResult {
    let target = resolve(target);
    let payload = health(&target);
    let valid = payload
        .get("valid")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let exit_code = if valid { 0 } else { 1 };
    if json_output {
        return StatusResult {
            exit_code,
            stdout: format!("{}\n", dumps_pretty(&payload)),
            stderr: String::new(),
        };
    }
    let mut lines = vec![format!("memory care doctor: {}", target.display())];
    if let Some(checks) = payload.get("checks").and_then(Value::as_array) {
        for check in checks {
            lines.push(format!(
                "[{}] {}: {}",
                check.get("status").and_then(Value::as_str).unwrap_or(""),
                check.get("name").and_then(Value::as_str).unwrap_or(""),
                check.get("detail").and_then(Value::as_str).unwrap_or(""),
            ));
        }
    }
    StatusResult {
        exit_code,
        stdout: format!("{}\n", lines.join("\n")),
        stderr: String::new(),
    }
}
