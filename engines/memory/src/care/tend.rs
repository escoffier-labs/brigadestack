//! `brigade memory care tend` (`memory_care_tend.py`).

use crate::care::dumps_pretty;
use crate::care::plan_fixes::{apply_fixes, plan_payload};
use crate::care::scan::{scan_payload, write_scan_outputs};
use crate::config::{CONFIG_REL_PATH, config_or_default};
use crate::fsio::{resolve, write_text_atomic};
use crate::pytime::utc_now_iso_z;
use serde_json::{Map, Value, json};
use std::fs;
use std::path::Path;

pub const TEND_STAGES: [&str; 6] = [
    "hub",
    "fixes",
    "lifecycle",
    "retire",
    "inbox",
    "instructions",
];

#[derive(Debug, Clone)]
pub struct TendConfig {
    pub enabled: bool,
    pub unused_after_days: i64,
    pub deadline_days: i64,
    pub max_archives_per_run: i64,
}

impl Default for TendConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            unused_after_days: 120,
            deadline_days: 14,
            max_archives_per_run: 20,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TendResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Load `[tend]` section from `.brigade/memory-care.toml`.
pub fn load_tend_config(target: &Path) -> Result<TendConfig, String> {
    let path = resolve(target).join(CONFIG_REL_PATH);
    if !path.is_file() {
        return Ok(TendConfig::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("invalid memory-care config: {e}"))?;
    let stripped = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let doc: toml::Value =
        toml::from_str(stripped).map_err(|e| format!("invalid memory-care config: {e}"))?;
    let Some(tend) = doc.get("tend") else {
        return Ok(TendConfig::default());
    };
    let Some(tbl) = tend.as_table() else {
        return Err("tend config must be a table".to_string());
    };
    let mut cfg = TendConfig::default();
    if let Some(v) = tbl.get("enabled") {
        cfg.enabled = v
            .as_bool()
            .ok_or_else(|| "tend.enabled must be true or false".to_string())?;
    }
    if let Some(v) = tbl.get("unused_after_days") {
        let n = v
            .as_integer()
            .ok_or_else(|| "tend.unused_after_days must be an integer >= 1".to_string())?;
        if n < 1 {
            return Err("tend.unused_after_days must be an integer >= 1".to_string());
        }
        cfg.unused_after_days = n;
    }
    if let Some(v) = tbl.get("deadline_days") {
        let n = v
            .as_integer()
            .ok_or_else(|| "tend.deadline_days must be an integer >= 1".to_string())?;
        if n < 1 {
            return Err("tend.deadline_days must be an integer >= 1".to_string());
        }
        cfg.deadline_days = n;
    }
    if let Some(v) = tbl.get("max_archives_per_run") {
        let n = v
            .as_integer()
            .ok_or_else(|| "tend.max_archives_per_run must be an integer >= 1".to_string())?;
        if n < 1 {
            return Err("tend.max_archives_per_run must be an integer >= 1".to_string());
        }
        cfg.max_archives_per_run = n;
    }
    Ok(cfg)
}

pub fn tend(target: &Path, stages: &[String], dry_run: bool, json_output: bool) -> TendResult {
    let target = resolve(target);
    if !target.is_dir() {
        return TendResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: format!("error: --target is not a directory: {}\n", target.display()),
        };
    }

    let selected: Vec<String> = if stages.is_empty() {
        TEND_STAGES.iter().map(|s| (*s).to_string()).collect()
    } else {
        for s in stages {
            if !TEND_STAGES.contains(&s.as_str()) {
                return TendResult {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: format!("error: unknown tend stage: {s}\n"),
                };
            }
        }
        stages.to_vec()
    };

    let care_cfg = match config_or_default(&target) {
        Ok(c) => c,
        Err(e) => {
            return TendResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: invalid memory-care config: {e}\n"),
            };
        }
    };
    let tend_cfg = match load_tend_config(&target) {
        Ok(c) => c,
        Err(e) => {
            return TendResult {
                exit_code: 2,
                stdout: String::new(),
                stderr: format!("error: {e}\n"),
            };
        }
    };

    if !tend_cfg.enabled {
        let payload = json!({
            "enabled": false,
            "dry_run": dry_run,
            "stages": selected,
            "recovery": { "pending": 0, "recovered": 0 },
            "results": {},
            "failed": 0,
            "failed_stages": [],
            "generated_at": utc_now_iso_z(),
        });
        let stdout = if json_output {
            format!("{}\n", dumps_pretty(&payload))
        } else {
            "memory care tend: disabled in config\n".to_string()
        };
        return TendResult {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        };
    }

    let mut results = Map::new();
    let failed_stages: Vec<String> = Vec::new();
    let mut stderr = String::new();

    for stage in &selected {
        match stage.as_str() {
            "fixes" => {
                let (scan, warn) = scan_payload(&target, &care_cfg);
                stderr.push_str(&warn);
                if dry_run {
                    let plan = plan_payload(&target, &care_cfg, &scan);
                    results.insert(
                        "fixes".into(),
                        json!({
                            "status": "ok",
                            "dry_run": true,
                            "plan_count": plan.get("plan_count").and_then(Value::as_u64).unwrap_or(0),
                            "blocked_count": plan.get("blocked_count").and_then(Value::as_u64).unwrap_or(0),
                        }),
                    );
                } else {
                    let applied = apply_fixes(&target, &care_cfg, &scan);
                    let (rescanned, warn2) = scan_payload(&target, &care_cfg);
                    stderr.push_str(&warn2);
                    if let Err(e) = write_scan_outputs(&target, &care_cfg, &rescanned) {
                        stderr.push_str(&format!(
                            "error: failed to publish post-repair scan outputs: {e}\n"
                        ));
                        results.insert(
                            "fixes".into(),
                            json!({
                                "status": "error",
                                "dry_run": false,
                                "error": format!("failed to publish post-repair scan outputs: {e}"),
                                "applied_count": applied.get("applied_count").and_then(Value::as_u64).unwrap_or(0),
                                "skipped_count": applied.get("skipped_count").and_then(Value::as_u64).unwrap_or(0),
                                "blocked_count": applied.get("blocked_count").and_then(Value::as_u64).unwrap_or(0),
                            }),
                        );
                        let payload = json!({
                            "enabled": true,
                            "dry_run": dry_run,
                            "stages": selected,
                            "results": results,
                            "generated_at": utc_now_iso_z(),
                        });
                        let stdout = if json_output {
                            format!("{}\n", dumps_pretty(&payload))
                        } else {
                            format!("memory care tend: failed publishing scan outputs ({e})\n")
                        };
                        return TendResult {
                            exit_code: 1,
                            stdout,
                            stderr,
                        };
                    }
                    results.insert(
                        "fixes".into(),
                        json!({
                            "status": "ok",
                            "dry_run": false,
                            "applied_count": applied.get("applied_count").and_then(Value::as_u64).unwrap_or(0),
                            "skipped_count": applied.get("skipped_count").and_then(Value::as_u64).unwrap_or(0),
                            "blocked_count": applied.get("blocked_count").and_then(Value::as_u64).unwrap_or(0),
                        }),
                    );
                }
            }
            // External Python-owned stages (hub sync, signed lifecycle receipts, retire, inbox,
            // instruction-hygiene): report explicit residual status without mutating state.
            other => {
                results.insert(
                    other.into(),
                    json!({
                        "status": "skipped",
                        "residual": true,
                        "reason": format!("stage `{other}` is a Python-only external surface (not ported to Rust)"),
                    }),
                );
            }
        }
    }

    let payload = json!({
        "enabled": true,
        "dry_run": dry_run,
        "stages": selected,
        "config": {
            "unused_after_days": tend_cfg.unused_after_days,
            "deadline_days": tend_cfg.deadline_days,
            "max_archives_per_run": tend_cfg.max_archives_per_run,
        },
        "recovery": { "pending": 0, "recovered": 0 },
        "results": Value::Object(results),
        "failed": failed_stages.len(),
        "failed_stages": failed_stages,
        "generated_at": utc_now_iso_z(),
    });

    if !dry_run {
        let state_dir = target.join(".brigade/memory-care/tend");
        let _ = fs::create_dir_all(&state_dir);
        let _ = write_text_atomic(
            &state_dir.join("latest.json"),
            &format!("{}\n", dumps_pretty(&payload)),
        );
    }

    let stdout = if json_output {
        format!("{}\n", dumps_pretty(&payload))
    } else {
        let mode = if dry_run { "dry-run" } else { "apply" };
        format!(
            "memory care tend ({mode}): stages={} failed={}\n",
            selected.join(","),
            failed_stages.len()
        )
    };
    TendResult {
        exit_code: if failed_stages.is_empty() { 0 } else { 1 },
        stdout,
        stderr,
    }
}
