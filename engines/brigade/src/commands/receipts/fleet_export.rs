//! Fleet-wide receipt export for `brigade receipts export evidence --fleet`.
//!
//! Mirrors fleet evidence export in
//! `src/brigade/receipts_cmd.py` and `src/brigade/repo_fleet_config.py`.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::{
    ExportCandidate, ReceiptsExportEvidenceArgs, advance_cursor, build_adapter_record,
    collect_export_receipts, create_export_file, import_evidence_file, read_cursor_hashes, resolve,
    single_repo_export_status, temp_export_path,
};
use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty};
use brigade_memory::pyjson::{self, Style};

fn fleet_export_result_schema() -> String {
    super::EVIDENCE_EXPORT_RESULT_SCHEMA.replace("_export_result", "_fleet_export_result")
}
const FLEET_STATUS_PRECEDENCE: &[&str] = &["failed", "exported", "nothing-new", "empty"];

struct RepoEntry {
    repo_id: String,
    label: String,
    path: PathBuf,
    enabled: bool,
}

struct RepoExportResult {
    repo_id: String,
    repo_label: String,
    status: String,
    candidate_count: usize,
    exported_count: usize,
    skipped_count: usize,
    error_count: usize,
    errors: Vec<String>,
    lines: Vec<(String, String)>,
    cursor_hashes: BTreeSet<String>,
    target: PathBuf,
}

fn load_fleet_config(target: &Path) -> (Vec<RepoEntry>, Vec<String>, bool) {
    let path = target.join(".brigade").join("repos.toml");
    if !path.is_file() {
        return (
            Vec::new(),
            vec![format!("missing config: {}", path.display())],
            false,
        );
    }
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => return (Vec::new(), vec![format!("invalid config: {e}")], true),
    };
    let parsed: toml::Value = match toml::from_str(&raw) {
        Ok(v) => v,
        Err(e) => return (Vec::new(), vec![format!("invalid config: {e}")], true),
    };
    let Some(raw_entries) = parsed.get("repo").and_then(toml::Value::as_array) else {
        return (
            Vec::new(),
            vec!["missing [[repo]] entries".to_string()],
            true,
        );
    };

    let mut entries = Vec::new();
    let mut errors = Vec::new();
    let mut seen = BTreeSet::new();

    for (idx, raw_entry) in raw_entries.iter().enumerate() {
        let ordinal = idx + 1;
        let Some(table) = raw_entry.as_table() else {
            errors.push(format!("repo {ordinal}: entry must be a table"));
            continue;
        };
        let repo_id = table
            .get("id")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        if repo_id.is_empty() {
            errors.push(format!("repo {ordinal}: id is required"));
            continue;
        }
        if !seen.insert(repo_id.clone()) {
            errors.push(format!("repo {ordinal}: duplicate id {repo_id}"));
            continue;
        }
        let label = table
            .get("label")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&repo_id)
            .to_string();
        let path_val = table
            .get("path")
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if path_val.is_empty() {
            errors.push(format!("repo {repo_id}: path is required"));
            continue;
        }
        let enabled = table
            .get("enabled")
            .and_then(toml::Value::as_bool)
            .unwrap_or(true);
        let expanded = expand_user(Path::new(path_val));
        let repo_path = if expanded.is_absolute() {
            resolve(&expanded)
        } else {
            resolve(&target.join(expanded))
        };
        entries.push(RepoEntry {
            repo_id,
            label,
            path: repo_path,
            enabled,
        });
    }

    (entries, errors, true)
}

fn fleet_export_status(repo_statuses: &[&str]) -> &'static str {
    for &status in FLEET_STATUS_PRECEDENCE {
        if repo_statuses.contains(&status) {
            return status;
        }
    }
    "empty"
}

fn fleet_export_payload(
    repo_results: &[RepoExportResult],
    status: &str,
    import_error_count: usize,
) -> Value {
    let mut empty_count = 0usize;
    let mut nothing_new_count = 0usize;
    let mut failed_count = 0usize;
    let mut exported_count = 0usize;
    let mut skipped_count = 0usize;

    let mut repos = Vec::with_capacity(repo_results.len());
    for res in repo_results {
        match res.status.as_str() {
            "empty" => empty_count += 1,
            "nothing-new" => nothing_new_count += 1,
            "failed" => failed_count += 1,
            _ => {}
        }
        exported_count += res.exported_count;
        skipped_count += res.skipped_count;
        repos.push(json!({
            "repo_id": res.repo_id,
            "repo_label": res.repo_label,
            "status": res.status,
            "candidate_count": res.candidate_count,
            "exported_count": res.exported_count,
            "skipped_count": res.skipped_count,
            "error_count": res.error_count,
            "errors": res.errors,
        }));
    }

    let final_status = if import_error_count > 0 {
        "failed"
    } else {
        status
    };

    json!({
        "schema": fleet_export_result_schema(),
        "status": final_status,
        "target_label": "repository-fleet",
        "config_path_label": ".brigade/repos.toml",
        "repo_count": repos.len(),
        "exported_count": exported_count,
        "skipped_count": skipped_count,
        "empty_count": empty_count,
        "nothing_new_count": nothing_new_count,
        "failed_count": failed_count,
        "repos": repos,
    })
}

fn repo_error_summaries(repo_id: &str, error_kinds: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for kind in ["malformed", "unreadable"] {
        let count = error_kinds.iter().filter(|k| k.as_str() == kind).count();
        if count > 0 {
            out.push(format!("{repo_id}: skipped {count} {kind} receipt(s)"));
        }
    }
    out
}

pub(super) fn run_export_evidence_fleet(
    target: &Path,
    args: &ReceiptsExportEvidenceArgs,
) -> CommandOutcome {
    let (entries, config_errors, config_loaded) = load_fleet_config(target);
    if !config_loaded {
        return CommandOutcome::err(
            2,
            format!(
                "error: no repo fleet config at {}",
                target.join(".brigade").join("repos.toml").display()
            ),
        );
    }
    if !config_errors.is_empty() {
        let stderr = config_errors
            .iter()
            .map(|e| format!("error: repo fleet config: {e}"))
            .collect::<Vec<_>>()
            .join("\n");
        let payload = fleet_export_payload(&[], "failed", 0);
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(json_pretty(&payload)),
            stderr: Some(stderr),
        };
    }

    let enabled_entries: Vec<RepoEntry> = entries.into_iter().filter(|e| e.enabled).collect();
    let mut repo_results = Vec::with_capacity(enabled_entries.len());
    let mut aggregate_lines: Vec<(String, String)> = Vec::new();
    let mut stderr_lines: Vec<String> = Vec::new();

    for entry in enabled_entries {
        if !entry.path.is_dir() {
            stderr_lines.push(format!(
                "error: enabled repo path is missing: {}",
                entry.repo_id
            ));
            repo_results.push(RepoExportResult {
                repo_id: entry.repo_id.clone(),
                repo_label: entry.label,
                status: "failed".to_string(),
                candidate_count: 0,
                exported_count: 0,
                skipped_count: 0,
                error_count: 1,
                errors: vec![format!("{}: enabled repo path is missing", entry.repo_id)],
                lines: Vec::new(),
                cursor_hashes: BTreeSet::new(),
                target: entry.path,
            });
            continue;
        }

        let (receipts, candidate_count, error_kinds, mut repo_stderr) =
            collect_export_receipts(&entry.path);
        stderr_lines.append(&mut repo_stderr);
        let selected: &[ExportCandidate] = if args.limit > 0 {
            let cap = usize::try_from(args.limit).unwrap_or(usize::MAX);
            &receipts[..receipts.len().min(cap)]
        } else {
            &receipts[..]
        };

        let cursor_hashes = if args.new_only {
            read_cursor_hashes(&entry.path)
        } else {
            BTreeSet::new()
        };

        let mut skipped_count = 0usize;
        let mut lines = Vec::new();
        for (idx, candidate) in selected.iter().enumerate() {
            let record = build_adapter_record(candidate, &entry.path, idx + 1);
            let Some(raw_hash) = record
                .get("raw")
                .and_then(|r| r.get("hash"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
            else {
                continue;
            };
            if args.new_only && cursor_hashes.contains(&raw_hash) {
                skipped_count += 1;
                continue;
            }
            let line = format!("{}\n", pyjson::dumps(&record, Style::Compact));
            lines.push((line, raw_hash));
        }

        let exported_count = lines.len();
        let error_count = error_kinds.len();
        let status =
            single_repo_export_status(candidate_count, exported_count, skipped_count, error_count);
        let errors = repo_error_summaries(&entry.repo_id, &error_kinds);
        aggregate_lines.extend(lines.iter().cloned());

        repo_results.push(RepoExportResult {
            repo_id: entry.repo_id,
            repo_label: entry.label,
            status: status.to_string(),
            candidate_count,
            exported_count,
            skipped_count,
            error_count,
            errors,
            lines,
            cursor_hashes,
            target: entry.path,
        });
    }

    let auto_temp = args.out == "-";
    let output_path = if auto_temp {
        match temp_export_path(target) {
            Ok(p) => p,
            Err(err) => {
                stderr_lines.push(err);
                let payload = fleet_export_payload(&repo_results, "failed", 0);
                return CommandOutcome {
                    exit_code: 1,
                    stdout: Some(json_pretty(&payload)),
                    stderr: Some(stderr_lines.join("\n")),
                };
            }
        }
    } else {
        expand_user(Path::new(&args.out))
    };

    let write_res = (|| -> std::io::Result<()> {
        if let Some(parent) = output_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut file = create_export_file(&output_path, auto_temp)?;
        for (line, _) in &aggregate_lines {
            file.write_all(line.as_bytes())?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        stderr_lines.push(format!(
            "error: unable to write {}: {err}",
            output_path.display()
        ));
        let payload = fleet_export_payload(&repo_results, "failed", 0);
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(json_pretty(&payload)),
            stderr: Some(stderr_lines.join("\n")),
        };
    }

    let mut import_error_count = 0usize;
    if args.import_evidence && !aggregate_lines.is_empty() {
        match import_evidence_file(&output_path, true) {
            Ok((err_count, _)) => {
                if err_count > 0 {
                    import_error_count = err_count as usize;
                }
            }
            Err(err) => {
                stderr_lines.push(err);
                import_error_count = 1;
            }
        }
    }
    if auto_temp {
        let _ = fs::remove_file(&output_path);
    }

    if args.new_only && import_error_count == 0 {
        for res in &repo_results {
            if res.lines.is_empty() {
                continue;
            }
            let hashes: Vec<String> = res.lines.iter().map(|(_, h)| h.clone()).collect();
            if let Err(err) = advance_cursor(&res.target, &res.cursor_hashes, &hashes) {
                stderr_lines.push(err);
                let payload = fleet_export_payload(&repo_results, "failed", 0);
                return CommandOutcome {
                    exit_code: 1,
                    stdout: Some(json_pretty(&payload)),
                    stderr: Some(stderr_lines.join("\n")),
                };
            }
        }
    }

    let statuses: Vec<&str> = repo_results.iter().map(|r| r.status.as_str()).collect();
    let status = fleet_export_status(&statuses);
    let payload = fleet_export_payload(&repo_results, status, import_error_count);
    let exit_code = u8::from(payload["status"].as_str() == Some("failed"));
    CommandOutcome {
        exit_code,
        stdout: Some(json_pretty(&payload)),
        stderr: (!stderr_lines.is_empty()).then(|| stderr_lines.join("\n")),
    }
}
