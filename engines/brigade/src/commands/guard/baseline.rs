//! Baseline management (`brigade guard baseline init` and `--baseline` filtering).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use brigade_verify_engine::sha256_hex;
use serde_json::{Value, json};

use crate::CommandOutcome;
use crate::commands::expand_user;
use crate::commands::guard::audit::{enumerate_files, read_scan_file};
use crate::commands::guard::git_ops::load_repo_policy;
use crate::commands::guard::{DEFAULT_EXCLUDE_DIR_NAMES, normalize_newlines};
use crate::commands::handoff_guard::{Policy, ScanFinding, ScanOptions, ScanResult, scan_text};

pub const BASELINE_SCHEMA_VERSION: u64 = 1;
pub const DEFAULT_BASELINE_FILENAME: &str = ".content-guard-baseline.json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineEntry {
    pub path: String,
    pub rule_id: String,
    pub matched: String,
    pub line: usize,
    pub fingerprint: String,
}

#[derive(Clone, Debug)]
pub struct Baseline {
    pub entries: Vec<BaselineEntry>,
    pub created_at: String,
    pub version: u64,
}

impl Baseline {
    pub fn index(&self) -> HashSet<(String, String, String)> {
        self.entries
            .iter()
            .map(|e| (e.path.clone(), e.rule_id.clone(), e.fingerprint.clone()))
            .collect()
    }
}

pub fn fingerprint_for(rule_id: &str, matched: &str) -> String {
    let seed = format!("{rule_id}::{matched}");
    sha256_hex(seed.as_bytes())[..16].to_string()
}

pub fn now_iso_utc() -> String {
    // Format current UNIX timestamp as RFC3339 UTC without external chrono crate.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_utc(secs)
}

fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}+00:00")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Howard Hinnant's algorithm for civil date from days since 1970-01-01.
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

pub fn load_baseline(path: &Path) -> Result<Baseline, String> {
    let raw_text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read baseline {}: {e}", path.display()))?;
    let raw: Value = serde_json::from_str(&raw_text)
        .map_err(|e| format!("baseline file is not valid JSON: {e}"))?;
    let obj = raw
        .as_object()
        .ok_or_else(|| "baseline root must be a JSON object".to_string())?;

    let version = obj
        .get("version")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "baseline 'version' must be an integer".to_string())?;
    if version != BASELINE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported baseline version {version}; expected {BASELINE_SCHEMA_VERSION}"
        ));
    }

    let created_at = match obj.get("created_at") {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err("baseline 'created_at' must be a string".to_string()),
    };

    let raw_entries = obj
        .get("entries")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "baseline 'entries' must be a list".to_string())?;

    let mut entries = Vec::with_capacity(raw_entries.len());
    for (idx, item) in raw_entries.iter().enumerate() {
        let map = item
            .as_object()
            .ok_or_else(|| format!("baseline entries[{idx}] must be an object"))?;
        let req_str = |k: &str| -> Result<String, String> {
            match map.get(k) {
                Some(Value::String(s)) => Ok(s.clone()),
                Some(other) => Ok(other.to_string()),
                None => Err(format!(
                    "baseline entries[{idx}] missing required field '{k}'"
                )),
            }
        };
        let path_val = req_str("path")?;
        let rule_id = req_str("rule_id")?;
        let matched = req_str("match")?;
        let fingerprint = req_str("fingerprint")?;
        let line = match map.get("line") {
            Some(Value::Number(n)) => n
                .as_u64()
                .ok_or_else(|| format!("baseline entries[{idx}] has invalid value for 'line'"))?
                as usize,
            Some(_) => {
                return Err(format!(
                    "baseline entries[{idx}] has invalid value for 'line'"
                ));
            }
            None => {
                return Err(format!(
                    "baseline entries[{idx}] missing required field 'line'"
                ));
            }
        };
        entries.push(BaselineEntry {
            path: path_val,
            rule_id,
            matched,
            line,
            fingerprint,
        });
    }

    Ok(Baseline {
        entries,
        created_at,
        version,
    })
}

pub fn save_baseline(baseline: &Baseline, path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create directory {}: {e}", parent.display()))?;
        }
    }
    let entries_val: Vec<Value> = baseline
        .entries
        .iter()
        .map(|e| {
            json!({
                "fingerprint": e.fingerprint,
                "line": e.line,
                "match": e.matched,
                "path": e.path,
                "rule_id": e.rule_id,
            })
        })
        .collect();
    let payload = json!({
        "created_at": if baseline.created_at.is_empty() { now_iso_utc() } else { baseline.created_at.clone() },
        "entries": entries_val,
        "version": if baseline.version == 0 { BASELINE_SCHEMA_VERSION } else { baseline.version },
    });
    let rendered = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize baseline: {e}"))?;
    std::fs::write(path, format!("{rendered}\n"))
        .map_err(|e| format!("cannot write baseline {}: {e}", path.display()))
}

pub fn filter_findings(
    findings: &[ScanFinding],
    index: &HashSet<(String, String, String)>,
    file_path: &str,
) -> Vec<ScanFinding> {
    findings
        .iter()
        .filter(|f| {
            let key = (
                file_path.to_string(),
                f.rule_id.clone(),
                fingerprint_for(&f.rule_id, &f.matched),
            );
            !index.contains(&key)
        })
        .cloned()
        .collect()
}

pub fn apply_baseline(
    result: &ScanResult,
    index: &HashSet<(String, String, String)>,
    rel_path: &str,
) -> ScanResult {
    let findings = filter_findings(&result.findings, index, rel_path);
    let blocked = findings.iter().any(|f| f.action == "block");
    let changed = findings
        .iter()
        .any(|f| matches!(f.action, "redact" | "block") && f.matched != f.replacement);
    ScanResult {
        blocked,
        changed,
        findings,
    }
}

pub fn relative_path_str(file_path: &Path, target_dir: &Path) -> String {
    if target_dir.is_file() {
        return file_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| file_path.to_string_lossy().into_owned());
    }
    file_path
        .strip_prefix(target_dir)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| file_path.to_string_lossy().into_owned())
}

pub fn init_baseline(
    target_dir: &Path,
    policy: &Policy,
    scope: &str,
) -> Result<Baseline, (u8, String)> {
    let files = enumerate_files(target_dir, scope, DEFAULT_EXCLUDE_DIR_NAMES)?;
    let options = ScanOptions {
        scan_frontmatter: false,
        scan_code_blocks: true,
        honor_allow_comments: true,
    };
    let mut entries = Vec::new();
    for file in files {
        let Some(text) = read_scan_file(&file)? else {
            continue;
        };
        let normalized = normalize_newlines(&text);
        let result = scan_text(&normalized, policy, &options).map_err(|e| (2u8, e))?;
        let rel = relative_path_str(&file.path, target_dir);
        for finding in result.findings {
            if finding.action == "allow" {
                continue;
            }
            entries.push(BaselineEntry {
                path: rel.clone(),
                fingerprint: fingerprint_for(&finding.rule_id, &finding.matched),
                rule_id: finding.rule_id,
                matched: finding.matched,
                line: finding.line,
            });
        }
    }
    Ok(Baseline {
        entries,
        created_at: now_iso_utc(),
        version: BASELINE_SCHEMA_VERSION,
    })
}

pub fn run_baseline_init(
    target_raw: &str,
    policy_arg: Option<&str>,
    scope: &str,
    output_arg: Option<&str>,
) -> CommandOutcome {
    let target = expand_user(Path::new(target_raw));
    if !target.exists() {
        return CommandOutcome::err(
            2,
            format!("baseline target does not exist: {}", target.display()),
        );
    }
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("baseline target must be a directory: {}", target.display()),
        );
    }
    if scope != "tracked" && scope != "tree" {
        return CommandOutcome::err(
            2,
            format!("unknown baseline scope: '{scope}' (expected 'tracked' or 'tree')"),
        );
    }

    let policy = match load_repo_policy(&target, policy_arg) {
        Ok(p) => p,
        Err((code, msg)) => return CommandOutcome::err(code, format!("error: {msg}")),
    };

    let baseline = match init_baseline(&target, &policy, scope) {
        Ok(b) => b,
        Err((code, msg)) => return CommandOutcome::err(code, msg),
    };

    let out_path: PathBuf = match output_arg {
        Some(p) => expand_user(Path::new(p)),
        None => target.join(DEFAULT_BASELINE_FILENAME),
    };
    if let Err(msg) = save_baseline(&baseline, &out_path) {
        return CommandOutcome::err(2, msg);
    }

    CommandOutcome::ok(format!(
        "Baseline written: {} ({} entry(ies) captured)",
        out_path.display(),
        baseline.entries.len()
    ))
}
