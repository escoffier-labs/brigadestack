//! `brigade guard git`, `brigade guard commits`, and `brigade guard publish-check`.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::guard::audit::{ScanFile, read_scan_file};
use crate::commands::guard::pr_n8n::prepare_pr_body;
use crate::commands::guard::{
    apply_redactions, counts_by_action, counts_by_category, normalize_newlines, result_to_text,
};
use crate::commands::handoff_guard::{Policy, ScanOptions, ScanResult, load_cli_policy, scan_text};
use crate::commands::{expand_user, json_pretty};

const PUBLIC_REPO_POLICY_JSON: &str =
    include_str!("../../../../../src/brigade/guard/policies/public-repo.json");
const PR_DRAFT_POLICY_JSON: &str =
    include_str!("../../../../../src/brigade/guard/policies/pr-draft.json");
const PUBLIC_CONTENT_POLICY_JSON: &str =
    include_str!("../../../../../src/brigade/guard/policies/public-content.json");
const IN_HOUSE_REPO_POLICY_JSON: &str =
    include_str!("../../../../../src/brigade/guard/policies/in-house-repo.json");
const OPENCLAW_MESSAGE_POLICY_JSON: &str =
    include_str!("../../../../../src/brigade/guard/policies/openclaw-message.json");
const PERSONAL_POLICY_JSON: &str =
    include_str!("../../../../../src/brigade/templates/policies/personal.json");

const DEFAULT_COMMIT_POLICY_JSON: &str = r#"{
  "name": "public-commit-default",
  "defaults": {
    "infrastructure": "block",
    "secret": "block",
    "pii": "block",
    "personal": "block",
    "business": "block",
    "attribution": "block",
    "tooling": "warn"
  },
  "rules": {
    "opf-pii": "warn"
  }
}"#;

const MAX_OPERAND_BYTES: usize = 65_536;

pub fn load_repo_policy(base: &Path, policy_arg: Option<&str>) -> Result<Policy, (u8, String)> {
    match policy_arg {
        None => load_cli_policy(base, Some("public-repo")),
        Some(raw) => load_cli_policy(base, Some(raw)),
    }
}

pub fn load_policy_from_json_value(base: &Path, value: &Value) -> Result<Policy, (u8, String)> {
    let serialized =
        serde_json::to_string(value).map_err(|e| (2u8, format!("invalid policy JSON: {e}")))?;
    let uniq = format!(
        "brigade-guard-policy-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_path = std::env::temp_dir().join(uniq);
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| (2u8, format!("cannot create temporary policy: {e}")))?;
        if let Err(e) = file.write_all(serialized.as_bytes()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err((2u8, format!("cannot write temporary policy: {e}")));
        }
    }
    let loaded = load_cli_policy(base, tmp_path.to_str());
    let _ = std::fs::remove_file(&tmp_path);
    loaded
}

fn read_policy_json_value(policy_arg: Option<&str>) -> Result<Value, (u8, String)> {
    let raw = match policy_arg {
        None => PUBLIC_REPO_POLICY_JSON.to_string(),
        Some(spec) => {
            let p = expand_user(Path::new(spec));
            if p.is_file() {
                std::fs::read_to_string(&p)
                    .map_err(|e| (2u8, format!("cannot read policy {}: {e}", p.display())))?
            } else {
                let normalized = spec.strip_suffix(".json").unwrap_or(spec);
                match normalized {
                    "public-repo" => PUBLIC_REPO_POLICY_JSON.to_string(),
                    "public-content" => PUBLIC_CONTENT_POLICY_JSON.to_string(),
                    "in-house-repo" => IN_HOUSE_REPO_POLICY_JSON.to_string(),
                    "openclaw-message" => OPENCLAW_MESSAGE_POLICY_JSON.to_string(),
                    "pr-draft" => PR_DRAFT_POLICY_JSON.to_string(),
                    "personal" => PERSONAL_POLICY_JSON.to_string(),
                    _ => return Err((2, format!("policy file not found: {spec}"))),
                }
            }
        }
    };
    serde_json::from_str(&raw).map_err(|e| (2u8, format!("invalid policy JSON: {e}")))
}

fn load_repo_policy_with_allow_values(
    base: &Path,
    policy_arg: Option<&str>,
    allow_values_from: &[String],
) -> Result<(Policy, Vec<String>), (u8, String)> {
    if allow_values_from.is_empty() {
        return Ok((load_repo_policy(base, policy_arg)?, Vec::new()));
    }
    let mut base_val = read_policy_json_value(policy_arg)?;
    let Some(base_obj) = base_val.as_object_mut() else {
        return Err((2, "policy root must be a JSON object".to_string()));
    };
    let arr_val = base_obj
        .entry("allow_values".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if arr_val.is_null() {
        *arr_val = Value::Array(Vec::new());
    }
    let Some(base_allow) = arr_val.as_array() else {
        return Err((2, "policy allow_values must be a list".to_string()));
    };
    if base_allow.iter().any(|item| !item.is_string()) {
        return Err((2, "policy allow_values entries must be strings".to_string()));
    }
    let mut warnings = Vec::new();
    for raw_path in allow_values_from {
        let path = expand_user(Path::new(raw_path));
        if !path.is_file() {
            warnings.push(format!(
                "content-guard: allow-values file not found, skipping: {}",
                path.display()
            ));
            continue;
        }
        let extra_text = std::fs::read_to_string(&path)
            .map_err(|e| (2u8, format!("cannot read {}: {e}", path.display())))?;
        let extra_val: Value = serde_json::from_str(&extra_text).map_err(|e| {
            (
                2u8,
                format!("invalid policy JSON in {}: {e}", path.display()),
            )
        })?;
        let Some(extra_obj) = extra_val.as_object() else {
            return Err((
                2,
                format!("policy root in {} must be a JSON object", path.display()),
            ));
        };
        if let Some(extra_allow) = extra_obj.get("allow_values") {
            if extra_allow.is_null() {
                continue;
            }
            let Some(extra_list) = extra_allow.as_array() else {
                return Err((
                    2,
                    format!("allow_values in {} must be a list", path.display()),
                ));
            };
            if let Some(dest) = base_obj
                .get_mut("allow_values")
                .and_then(Value::as_array_mut)
            {
                for item in extra_list {
                    let Some(s) = item.as_str() else {
                        return Err((
                            2,
                            format!("allow_values entries in {} must be strings", path.display()),
                        ));
                    };
                    if !dest.iter().any(|v| v.as_str() == Some(s)) {
                        dest.push(Value::String(s.to_string()));
                    }
                }
            }
        }
    }
    let policy = load_policy_from_json_value(base, &base_val)?;
    Ok((policy, warnings))
}

fn load_commit_policy(base: &Path, policy_arg: Option<&str>) -> Result<Policy, (u8, String)> {
    if let Some(spec) = policy_arg {
        return load_cli_policy(base, Some(spec));
    }
    let val: Value = serde_json::from_str(DEFAULT_COMMIT_POLICY_JSON)
        .map_err(|e| (2u8, format!("invalid default commit policy: {e}")))?;
    load_policy_from_json_value(base, &val)
}

pub fn validate_rev_range_operand(operand: &str) -> Result<(), (u8, String)> {
    if operand.is_empty()
        || operand.trim().is_empty()
        || operand.starts_with('-')
        || operand.len() > MAX_OPERAND_BYTES
        || operand
            .chars()
            .any(|c| (c as u32) < 32 || (c as u32) == 127)
    {
        return Err((2, "invalid revision range operand".to_string()));
    }
    Ok(())
}

pub fn git_has_head(cwd: Option<&Path>) -> Result<bool, (u8, String)> {
    let mut head_cmd = Command::new("git");
    head_cmd.args(["rev-parse", "--verify", "HEAD"]);
    if let Some(dir) = cwd {
        head_cmd.current_dir(dir);
    }
    let head = head_cmd
        .output()
        .map_err(|_| (2u8, "git command failed".to_string()))?;
    if head.status.success() {
        return Ok(true);
    }

    let mut sym_cmd = Command::new("git");
    sym_cmd.args(["symbolic-ref", "-q", "HEAD"]);
    if let Some(dir) = cwd {
        sym_cmd.current_dir(dir);
    }
    let sym = sym_cmd
        .output()
        .map_err(|_| (2u8, "git command failed".to_string()))?;
    let branch_ref = String::from_utf8_lossy(&sym.stdout).trim().to_string();
    if sym.status.success() && !branch_ref.is_empty() {
        let mut ref_cmd = Command::new("git");
        ref_cmd.args(["show-ref", "--verify", "--quiet", &branch_ref]);
        if let Some(dir) = cwd {
            ref_cmd.current_dir(dir);
        }
        let branch = ref_cmd
            .output()
            .map_err(|_| (2u8, "git command failed".to_string()))?;
        if branch.status.code() == Some(1) && branch_ref.starts_with("refs/heads/") {
            return Ok(false);
        }
    }

    let msg = String::from_utf8_lossy(&head.stderr).trim().to_string();
    let fallback = String::from_utf8_lossy(&sym.stderr).trim().to_string();
    let detail = if !msg.is_empty() {
        msg
    } else if !fallback.is_empty() {
        fallback
    } else {
        "git rev-parse failed".to_string()
    };
    Err((2, detail))
}

pub fn tracked_files(all_tracked: bool, cwd: Option<&Path>) -> Result<Vec<ScanFile>, (u8, String)> {
    let run_git_bytes = |args: &[&str]| -> Result<Vec<u8>, (u8, String)> {
        let mut cmd = Command::new("git");
        cmd.args(args);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let out = cmd.output().map_err(|_| {
            (
                2u8,
                "content-guard: Git path enumeration failed".to_string(),
            )
        })?;
        if !out.status.success() {
            return Err((2, "content-guard: Git path enumeration failed".to_string()));
        }
        Ok(out.stdout)
    };

    let stage_out = run_git_bytes(&["ls-files", "--stage", "-z"])?;
    let root = match cwd {
        Some(dir) => dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf()),
        None => std::env::current_dir()
            .ok()
            .and_then(|d| d.canonicalize().ok())
            .unwrap_or_else(|| PathBuf::from(".")),
    };

    let mut files = Vec::new();
    for record in stage_out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let Some(tab_pos) = record.iter().position(|b| *b == b'\t') else {
            return Err((2, "content-guard: Git path cannot be decoded".to_string()));
        };
        let meta = &record[..tab_pos];
        let name_bytes = &record[tab_pos + 1..];
        let meta_str = std::str::from_utf8(meta)
            .map_err(|_| (2u8, "content-guard: Git path cannot be decoded".to_string()))?;
        let mut parts = meta_str.split(' ');
        let Some(mode) = parts.next() else {
            return Err((2, "content-guard: Git path cannot be decoded".to_string()));
        };
        let Some(oid) = parts.next() else {
            return Err((2, "content-guard: Git path cannot be decoded".to_string()));
        };
        if mode == "160000" {
            continue;
        }
        if !matches!(mode, "100644" | "100755" | "120000") {
            return Err((2, "content-guard: unsupported-index-mode".to_string()));
        }
        if !(oid.len() == 40 || oid.len() == 64)
            || !oid
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err((2, "content-guard: Git path cannot be decoded".to_string()));
        }
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| (2u8, "content-guard: Git path cannot be decoded".to_string()))?;
        files.push(ScanFile {
            path: PathBuf::from(name),
            mode: Some(mode.to_string()),
            object_id: Some(oid.to_string()),
            root: Some(root.clone()),
        });
    }

    if all_tracked {
        return Ok(files);
    }

    let staged_out = run_git_bytes(&[
        "diff",
        "--cached",
        "--relative",
        "--name-only",
        "--diff-filter=ACMR",
        "-z",
    ])?;
    let mut staged = HashSet::new();
    for raw_name in staged_out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let name = std::str::from_utf8(raw_name)
            .map_err(|_| (2u8, "content-guard: Git path cannot be decoded".to_string()))?;
        staged.insert(PathBuf::from(name));
    }
    Ok(files
        .into_iter()
        .filter(|f| staged.contains(&f.path))
        .collect())
}

fn default_scan_options() -> ScanOptions {
    ScanOptions {
        scan_frontmatter: false,
        scan_code_blocks: true,
        honor_allow_comments: true,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_git(
    policy_arg: Option<&str>,
    allow_values_from: &[String],
    all_tracked: bool,
    include_git_config: bool,
    history: bool,
    rev_range: Option<&str>,
    all: bool,
    revs_stdin: bool,
    as_json: bool,
) -> CommandOutcome {
    if rev_range.is_some() && !history {
        return CommandOutcome::err(2, "--range requires --history");
    }
    if all && !history {
        return CommandOutcome::err(2, "--all requires --history");
    }
    if revs_stdin && !history {
        return CommandOutcome::err(2, "--revs-stdin requires --history");
    }
    let mode_count = usize::from(rev_range.is_some()) + usize::from(all) + usize::from(revs_stdin);
    if mode_count > 1 {
        return CommandOutcome::err(2, "--range, --all, and --revs-stdin are mutually exclusive");
    }

    let (policy, warnings) =
        match load_repo_policy_with_allow_values(Path::new("."), policy_arg, allow_values_from) {
            Ok(v) => v,
            Err((code, msg)) => return CommandOutcome::err(code, msg),
        };
    let warn_stderr = if warnings.is_empty() {
        None
    } else {
        Some(warnings.join("\n"))
    };

    if history {
        let mut out = run_git_history(&policy, rev_range, all, revs_stdin, as_json);
        if let Some(w) = warn_stderr {
            out.stderr = Some(match out.stderr {
                Some(prev) => format!("{w}\n{prev}"),
                None => w,
            });
        }
        return out;
    }

    let mut paths = match tracked_files(all_tracked, None) {
        Ok(p) => p,
        Err((code, msg)) => return CommandOutcome::err(code, msg),
    };
    let git_cfg = PathBuf::from(".git/config");
    if include_git_config && git_cfg.is_file() {
        paths.push(ScanFile {
            path: git_cfg,
            mode: None,
            object_id: None,
            root: None,
        });
    }

    let options = default_scan_options();
    let mut results: Vec<(PathBuf, ScanResult)> = Vec::new();
    let mut blocked = false;
    for file in &paths {
        let text = match read_scan_file(file) {
            Ok(Some(t)) => t,
            Ok(None) => continue,
            Err((code, msg)) => return CommandOutcome::err(code, msg),
        };
        let normalized = normalize_newlines(&text);
        let res = match scan_text(&normalized, &policy, &options) {
            Ok(r) => r,
            Err(msg) => return CommandOutcome::err(2, msg),
        };
        if !res.findings.is_empty() {
            blocked = blocked || res.blocked;
            results.push((file.path.clone(), res));
        }
    }

    let rendered = if as_json {
        let file_entries: Vec<Value> = results
            .iter()
            .map(|(path, res)| {
                json!({
                    "blocked": res.blocked,
                    "changed": res.changed,
                    "counts_by_action": counts_by_action(res),
                    "counts_by_category": counts_by_category(res),
                    "path": path.to_string_lossy(),
                })
            })
            .collect();
        json_pretty(&json!({
            "blocked": blocked,
            "files": file_entries,
            "files_with_findings": results.len(),
            "ok": !blocked,
        }))
    } else if results.is_empty() {
        format!("Clean. {} Git file(s) checked.", paths.len())
    } else {
        results
            .iter()
            .map(|(path, res)| result_to_text(res, &path.to_string_lossy()))
            .collect::<Vec<_>>()
            .join("\n")
    };

    CommandOutcome {
        exit_code: if blocked { 1 } else { 0 },
        stdout: Some(rendered),
        stderr: warn_stderr,
    }
}

fn run_git_history(
    policy: &Policy,
    rev_range: Option<&str>,
    all: bool,
    revs_stdin: bool,
    as_json: bool,
) -> CommandOutcome {
    let revs = match history_revs(rev_range, all, revs_stdin) {
        Ok(r) => r,
        Err((code, msg)) => return CommandOutcome::err(code, msg),
    };
    let options = default_scan_options();
    let mut results: Vec<(String, ScanResult)> = Vec::new();
    let mut blocked = false;
    for rev in &revs {
        let text = match added_lines(rev) {
            Ok(t) => t,
            Err((code, msg)) => return CommandOutcome::err(code, msg),
        };
        if text.is_empty() {
            continue;
        }
        let normalized = normalize_newlines(&text);
        let res = match scan_text(&normalized, policy, &options) {
            Ok(r) => r,
            Err(msg) => return CommandOutcome::err(2, msg),
        };
        if !res.findings.is_empty() {
            blocked = blocked || res.blocked;
            results.push((rev.clone(), res));
        }
    }

    let rendered = if as_json {
        let commit_entries: Vec<Value> = results
            .iter()
            .map(|(rev, res)| {
                json!({
                    "blocked": res.blocked,
                    "commit": rev,
                    "counts_by_action": counts_by_action(res),
                    "counts_by_category": counts_by_category(res),
                })
            })
            .collect();
        json_pretty(&json!({
            "blocked": blocked,
            "commits": commit_entries,
            "commits_scanned": revs.len(),
            "commits_with_findings": results.len(),
            "ok": !blocked,
        }))
    } else if results.is_empty() {
        format!(
            "Clean. introduced content of {} commit(s) checked.",
            revs.len()
        )
    } else {
        results
            .iter()
            .map(|(rev, res)| {
                let short = &rev[..rev.len().min(12)];
                result_to_text(res, &format!("commit {short} (introduced content)"))
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    CommandOutcome {
        exit_code: if blocked { 1 } else { 0 },
        stdout: Some(rendered),
        stderr: None,
    }
}

fn history_revs(
    rev_range: Option<&str>,
    all: bool,
    revs_stdin: bool,
) -> Result<Vec<String>, (u8, String)> {
    if revs_stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| (2u8, format!("cannot read stdin: {e}")))?;
        let mut revs = Vec::new();
        for (idx, raw) in buf.lines().enumerate() {
            let rev = raw.trim();
            if rev.is_empty() {
                continue;
            }
            if !(rev.len() == 40 || rev.len() == 64) || !rev.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err((
                    2,
                    format!(
                        "invalid revision on stdin line {}: expected a full 40- or 64-character hex SHA",
                        idx + 1
                    ),
                ));
            }
            revs.push(rev.to_ascii_lowercase());
        }
        return Ok(revs);
    }

    let args: Vec<&str> = if all {
        vec!["rev-list", "--all"]
    } else if let Some(range) = rev_range {
        validate_rev_range_operand(range)?;
        vec!["rev-list", range]
    } else {
        if !git_has_head(None)? {
            return Ok(Vec::new());
        }
        vec!["rev-list", "HEAD"]
    };

    let out = Command::new("git")
        .args(&args)
        .output()
        .map_err(|_| (2u8, "git rev-list failed".to_string()))?;
    if !out.status.success() {
        if rev_range.is_some() {
            return Err((2, "git rev-list failed".to_string()));
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err((
            2,
            if err.is_empty() {
                "git rev-list failed".to_string()
            } else {
                err
            },
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

fn added_lines(rev: &str) -> Result<String, (u8, String)> {
    let out = Command::new("git")
        .args([
            "show",
            "--no-color",
            "--no-textconv",
            "--no-ext-diff",
            "--first-parent",
            "--format=",
            "--unified=0",
            rev,
        ])
        .output()
        .map_err(|_| (2u8, format!("cannot read commit {rev}: git show failed")))?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err((
            2,
            format!(
                "cannot read commit {rev}: {}",
                if detail.is_empty() {
                    "git show failed"
                } else {
                    &detail
                }
            ),
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout
        .lines()
        .filter_map(|line| {
            if line.starts_with('+') && !line.starts_with("+++") {
                Some(&line[1..])
            } else {
                None
            }
        })
        .collect();
    Ok(lines.join("\n"))
}

fn run_git_text(args: &[&str], bounded_error: Option<&str>) -> Result<String, (u8, String)> {
    let out = Command::new("git")
        .args(args)
        .output()
        .map_err(|_| (2u8, "git command failed".to_string()))?;
    if !out.status.success() {
        if let Some(msg) = bounded_error {
            return Err((2, msg.to_string()));
        }
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let fallback = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !err.is_empty() {
            err
        } else if !fallback.is_empty() {
            fallback
        } else {
            "git command failed".to_string()
        };
        return Err((2, detail));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn default_commit_range() -> Result<String, (u8, String)> {
    let upstream = Command::new("git")
        .args(["rev-parse", "--symbolic-full-name", "@{upstream}"])
        .output()
        .map_err(|_| (2u8, "git command failed".to_string()))?;
    if !upstream.status.success() || String::from_utf8_lossy(&upstream.stdout).trim().is_empty() {
        return Ok("HEAD".to_string());
    }
    let resolved = Command::new("git")
        .args(["rev-parse", "--verify", "@{upstream}^{commit}"])
        .output()
        .map_err(|_| (2u8, "git command failed".to_string()))?;
    let commit = String::from_utf8_lossy(&resolved.stdout).trim().to_string();
    if !resolved.status.success() || commit.is_empty() {
        return Err((2, "git rev-parse failed".to_string()));
    }
    Ok(format!("{commit}..HEAD"))
}

fn commit_revs(rev_range: Option<&str>, all: bool) -> Result<Vec<String>, (u8, String)> {
    if let Some(range) = rev_range {
        validate_rev_range_operand(range)?;
    }
    let args: Vec<String> = if all {
        vec![
            "rev-list".to_string(),
            "--reverse".to_string(),
            "--all".to_string(),
        ]
    } else if let Some(range) = rev_range {
        vec![
            "rev-list".to_string(),
            "--reverse".to_string(),
            range.to_string(),
        ]
    } else {
        if !git_has_head(None)? {
            return Ok(Vec::new());
        }
        let range = default_commit_range()?;
        vec!["rev-list".to_string(), "--reverse".to_string(), range]
    };
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let bounded = rev_range.map(|_| "git rev-list failed");
    let output = run_git_text(&arg_refs, bounded)?;
    Ok(output
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

fn commit_subject(message: &str) -> String {
    for line in message.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "(empty subject)".to_string()
}

pub fn run_commits(
    policy_arg: Option<&str>,
    rev_range: Option<&str>,
    all: bool,
    as_json: bool,
) -> CommandOutcome {
    if rev_range.is_some() && all {
        return CommandOutcome::err(2, "--range and --all are mutually exclusive");
    }
    let policy = match load_commit_policy(Path::new("."), policy_arg) {
        Ok(p) => p,
        Err((code, msg)) => return CommandOutcome::err(code, msg),
    };
    let revs = match commit_revs(rev_range, all) {
        Ok(r) => r,
        Err((code, msg)) => return CommandOutcome::err(code, msg),
    };

    let options = default_scan_options();
    let mut results: Vec<(String, String, ScanResult)> = Vec::new();
    let mut blocked = false;
    for rev in &revs {
        let message = match run_git_text(&["log", "-1", "--format=%B", rev], None) {
            Ok(m) => m,
            Err((code, msg)) => return CommandOutcome::err(code, msg),
        };
        let normalized = normalize_newlines(&message);
        let res = match scan_text(&normalized, &policy, &options) {
            Ok(r) => r,
            Err(msg) => return CommandOutcome::err(2, msg),
        };
        if !res.findings.is_empty() {
            blocked = blocked || res.blocked;
            let redacted = apply_redactions(&normalized, &res.findings);
            results.push((rev.clone(), commit_subject(&redacted), res));
        }
    }

    let rendered = if as_json {
        let commit_entries: Vec<Value> = results
            .iter()
            .map(|(rev, subject, res)| {
                let findings: Vec<Value> = res
                    .findings
                    .iter()
                    .map(|f| {
                        json!({
                            "action": f.action,
                            "category": f.category,
                            "column": f.column,
                            "line": f.line,
                            "message": f.message,
                            "rule_id": f.rule_id,
                            "source": f.source,
                        })
                    })
                    .collect();
                json!({
                    "blocked": res.blocked,
                    "changed": res.changed,
                    "commit": rev,
                    "counts_by_action": counts_by_action(res),
                    "counts_by_category": counts_by_category(res),
                    "findings": findings,
                    "subject": subject,
                })
            })
            .collect();
        json_pretty(&json!({
            "blocked": blocked,
            "commits": commit_entries,
            "commits_scanned": revs.len(),
            "commits_with_findings": results.len(),
            "ok": !blocked,
        }))
    } else if results.is_empty() {
        format!("Clean. {} commit message(s) checked.", revs.len())
    } else {
        results
            .iter()
            .map(|(rev, subject, res)| {
                let short = &rev[..rev.len().min(12)];
                let label = format!("commit {short} {subject}").trim().to_string();
                result_to_text(res, &label)
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    CommandOutcome {
        exit_code: if blocked { 1 } else { 0 },
        stdout: Some(rendered),
        stderr: None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn run_publish_check(
    pr_body: Option<&str>,
    pr_policy: Option<&str>,
    repo_policy_arg: Option<&str>,
    out_dir: Option<&str>,
    name: Option<&str>,
    rev_range: Option<&str>,
    all_commits: bool,
    all_tracked: bool,
    include_git_config: bool,
    advisory_only: bool,
    as_json: bool,
    opf_requested: bool,
) -> CommandOutcome {
    if opf_requested {
        return CommandOutcome::not_ported("guard publish-check --opf");
    }
    if rev_range.is_some() && all_commits {
        return CommandOutcome::err(2, "--commit-range and --all-commits are mutually exclusive");
    }

    let repo_policy = match load_repo_policy(Path::new("."), repo_policy_arg) {
        Ok(p) => p,
        Err((code, msg)) => return CommandOutcome::err(code, msg),
    };

    let mut checks = Map::new();
    let mut lines = vec!["Content Guard publish check".to_string()];
    let mut publish_body_file: Option<String> = None;

    let pr_blocked = if let Some(pr_body_raw) = pr_body {
        let source = expand_user(Path::new(pr_body_raw));
        let text = match std::fs::read_to_string(&source) {
            Ok(t) => t,
            Err(err) => {
                return CommandOutcome::err(
                    2,
                    format!("error: cannot read {}: {err}", source.display()),
                );
            }
        };
        let out_dir_path = match out_dir {
            Some(d) => expand_user(Path::new(d)),
            None => PathBuf::from(".content-guard").join("pr-drafts"),
        };
        let stem = source
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("pr-body");
        let (mut payload, result) = match prepare_pr_body(
            &text,
            Some(&source),
            pr_policy.unwrap_or("pr-draft"),
            &out_dir_path,
            name.unwrap_or(stem),
            false,
        ) {
            Ok(v) => v,
            Err((code, msg)) => return CommandOutcome::err(code, msg),
        };
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("enabled".to_string(), json!(true));
        }
        let pbf = payload
            .get("publish_body_file")
            .and_then(Value::as_str)
            .map(str::to_string);
        publish_body_file = pbf.clone();
        let is_blocked = result.blocked;
        checks.insert("pr_body".to_string(), payload);
        lines.push(String::new());
        lines.push(if is_blocked {
            "PR body: advisory".to_string()
        } else {
            "PR body: clean".to_string()
        });
        lines.push(result_to_text(&result, pr_body_raw));
        if let Some(f) = pbf {
            lines.push(format!("publish_body_file={f}"));
        }
        is_blocked
    } else {
        checks.insert("pr_body".to_string(), json!({ "enabled": false }));
        lines.push(String::new());
        lines.push("PR body: skipped".to_string());
        false
    };

    let (staged_payload, staged_lines, staged_blocked) =
        match scan_file_check(&repo_policy, false, include_git_config) {
            Ok(v) => v,
            Err((code, msg)) => return CommandOutcome::err(code, msg),
        };
    checks.insert("staged_files".to_string(), staged_payload);
    lines.push(String::new());
    lines.push(summary_line("Staged files", staged_blocked));
    lines.extend(staged_lines);

    let (commit_payload, commit_lines, commit_blocked) =
        match scan_commit_check(&repo_policy, rev_range, all_commits) {
            Ok(v) => v,
            Err((code, msg)) => return CommandOutcome::err(code, msg),
        };
    checks.insert("commit_messages".to_string(), commit_payload);
    lines.push(String::new());
    lines.push(summary_line("Commit messages", commit_blocked));
    lines.extend(commit_lines);

    let all_tracked_blocked = if all_tracked {
        let (all_payload, all_lines, is_blocked) =
            match scan_file_check(&repo_policy, true, include_git_config) {
                Ok(v) => v,
                Err((code, msg)) => return CommandOutcome::err(code, msg),
            };
        checks.insert("all_tracked_files".to_string(), all_payload);
        lines.push(String::new());
        lines.push(summary_line("All tracked files", is_blocked));
        lines.extend(all_lines);
        is_blocked
    } else {
        checks.insert("all_tracked_files".to_string(), json!({ "enabled": false }));
        lines.push(String::new());
        lines.push("All tracked files: skipped".to_string());
        false
    };

    let would_fail = staged_blocked || commit_blocked || all_tracked_blocked;
    let blocked = would_fail || pr_blocked;
    let ok = !would_fail || advisory_only;

    let mut payload = Map::new();
    payload.insert("advisory_only".to_string(), json!(advisory_only));
    payload.insert("blocked".to_string(), json!(blocked));
    payload.insert("checks".to_string(), Value::Object(checks));
    payload.insert("ok".to_string(), json!(ok));
    payload.insert("would_fail".to_string(), json!(would_fail));
    if let Some(f) = publish_body_file {
        payload.insert("publish_body_file".to_string(), json!(f));
    }

    lines.push(String::new());
    if advisory_only && would_fail {
        lines.push("Result: advisory-only, publish blockers found".to_string());
    } else if ok {
        lines.push("Result: pass".to_string());
    } else {
        lines.push("Result: fail".to_string());
    }

    let rendered = if as_json {
        json_pretty(&Value::Object(payload))
    } else {
        lines.join("\n")
    };
    CommandOutcome {
        exit_code: if advisory_only || ok { 0 } else { 1 },
        stdout: Some(rendered),
        stderr: None,
    }
}

fn summary_line(label: &str, blocked: bool) -> String {
    if blocked {
        format!("{label}: blocked")
    } else {
        format!("{label}: clean")
    }
}

fn scan_file_check(
    policy: &Policy,
    all_tracked: bool,
    include_git_config: bool,
) -> Result<(Value, Vec<String>, bool), (u8, String)> {
    let mut paths = tracked_files(all_tracked, None)?;
    let git_cfg = PathBuf::from(".git/config");
    if include_git_config && git_cfg.is_file() {
        paths.push(ScanFile {
            path: git_cfg,
            mode: None,
            object_id: None,
            root: None,
        });
    }
    let options = default_scan_options();
    let mut files = Vec::new();
    let mut lines = Vec::new();
    let mut blocked = false;
    for file in &paths {
        let Some(text) = read_scan_file(file)? else {
            continue;
        };
        let normalized = normalize_newlines(&text);
        let res = scan_text(&normalized, policy, &options).map_err(|e| (2u8, e))?;
        if res.findings.is_empty() {
            continue;
        }
        blocked = blocked || res.blocked;
        files.push(json!({
            "blocked": res.blocked,
            "changed": res.changed,
            "counts_by_action": counts_by_action(&res),
            "counts_by_category": counts_by_category(&res),
            "path": file.path.to_string_lossy(),
        }));
        lines.push(result_to_text(&res, &file.path.to_string_lossy()));
    }
    if lines.is_empty() {
        lines.push(format!("Clean. {} Git file(s) checked.", paths.len()));
    }
    let payload = json!({
        "blocked": blocked,
        "enabled": true,
        "files": files,
        "files_scanned": paths.len(),
        "files_with_findings": files.len(),
        "mode": if all_tracked { "all-tracked" } else { "staged" },
        "ok": !blocked,
    });
    Ok((payload, lines, blocked))
}

fn scan_commit_check(
    policy: &Policy,
    rev_range: Option<&str>,
    all_commits: bool,
) -> Result<(Value, Vec<String>, bool), (u8, String)> {
    let revs = commit_revs(rev_range, all_commits)?;
    let options = default_scan_options();
    let mut commits = Vec::new();
    let mut lines = Vec::new();
    let mut blocked = false;
    for rev in &revs {
        let message = run_git_text(&["log", "-1", "--format=%B", rev], None)?;
        let normalized = normalize_newlines(&message);
        let res = scan_text(&normalized, policy, &options).map_err(|e| (2u8, e))?;
        if res.findings.is_empty() {
            continue;
        }
        blocked = blocked || res.blocked;
        let redacted = apply_redactions(&normalized, &res.findings);
        let subject = commit_subject(&redacted);
        let findings: Vec<Value> = res
            .findings
            .iter()
            .map(|f| {
                json!({
                    "action": f.action,
                    "category": f.category,
                    "column": f.column,
                    "line": f.line,
                    "message": f.message,
                    "rule_id": f.rule_id,
                    "source": f.source,
                })
            })
            .collect();
        commits.push(json!({
            "blocked": res.blocked,
            "changed": res.changed,
            "commit": rev,
            "counts_by_action": counts_by_action(&res),
            "counts_by_category": counts_by_category(&res),
            "findings": findings,
            "subject": subject,
        }));
        let short = &rev[..rev.len().min(12)];
        let label = format!("commit {short} {subject}").trim().to_string();
        lines.push(result_to_text(&res, &label));
    }
    if lines.is_empty() {
        lines.push(format!("Clean. {} commit message(s) checked.", revs.len()));
    }
    let payload = json!({
        "blocked": blocked,
        "commits": commits,
        "commits_scanned": revs.len(),
        "commits_with_findings": commits.len(),
        "enabled": true,
        "ok": !blocked,
    });
    Ok((payload, lines, blocked))
}
