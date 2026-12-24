//! `brigade guard ...` — in-process content-guard scanning backed by `brigade-guard` (PCRE2 JIT).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::CommandOutcome;
use crate::commands::handoff_guard::{Policy, ScanOptions, ScanResult, load_cli_policy, scan_text};
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

const DEFAULT_EXCLUDE_DIR_NAMES: &[&str] = &[
    "node_modules",
    ".git",
    "dist",
    "build",
    "coverage",
    ".next",
    ".cache",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    "out",
    ".turbo",
    ".parcel-cache",
    "vendor",
    ".claude",
];

#[derive(Debug, Args)]
pub struct GuardArgs {
    #[command(subcommand)]
    pub command: GuardCommand,
}

#[derive(Debug, Subcommand)]
pub enum GuardCommand {
    /// Scan a file, directory of markdown files, or stdin against a policy.
    Scan(GuardScanArgs),
    /// Alias for `scan`: check a file, directory of markdown files, or stdin against a policy.
    Check(GuardScanArgs),
    /// Unported `brigade guard` subcommands (`redact`, `diff`, `audit`, `baseline`, `allow`, `git`, ...).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct GuardScanArgs {
    /// File or directory to scan, or `-` / omitted for stdin.
    pub target: Option<String>,
    /// Policy name (`public-repo`, `personal`, `in-house-repo`, ...) or path to JSON policy file.
    #[arg(long)]
    pub policy: Option<String>,
    /// Emit machine-readable JSON report.
    #[arg(long)]
    pub json: bool,
    /// Scan YAML frontmatter instead of skipping it.
    #[arg(long)]
    pub scan_frontmatter: bool,
    /// Ignore fenced code blocks.
    #[arg(long)]
    pub skip_code_blocks: bool,
    /// Ignore `content-guard: allow` comments.
    #[arg(long)]
    pub no_allow_comments: bool,
    /// Unported Python-only OPF backend flag (fails closed with exit 3).
    #[arg(long, hide = true)]
    pub opf: bool,
    /// Unported Python-only OPF binary flag (fails closed with exit 3).
    #[arg(long, hide = true)]
    pub opf_bin: Option<String>,
    /// Unported Python-only OPF device flag (fails closed with exit 3).
    #[arg(long, hide = true)]
    pub opf_device: Option<String>,
    /// Unported Python-only baseline flag (fails closed with exit 3).
    #[arg(long, hide = true)]
    pub baseline: Option<String>,
}

pub fn dispatch(args: &GuardArgs) -> CommandOutcome {
    match &args.command {
        GuardCommand::Scan(scan_args) => run_scan(scan_args, "guard scan"),
        GuardCommand::Check(scan_args) => run_scan(scan_args, "guard check"),
        GuardCommand::Unported(rest) => not_ported_subcommand("guard", rest),
    }
}

fn run_scan(args: &GuardScanArgs, label: &'static str) -> CommandOutcome {
    if args.opf || args.opf_bin.is_some() || args.opf_device.is_some() {
        return CommandOutcome::not_ported(format!("{label} --opf"));
    }
    if args.baseline.is_some() {
        return CommandOutcome::not_ported(format!("{label} --baseline"));
    }

    let options = ScanOptions {
        scan_frontmatter: args.scan_frontmatter,
        scan_code_blocks: !args.skip_code_blocks,
        honor_allow_comments: !args.no_allow_comments,
    };

    let target_path = args
        .target
        .as_deref()
        .filter(|t| !t.is_empty() && *t != "-")
        .map(|t| expand_user(Path::new(t)));

    let policy_base = target_path
        .as_deref()
        .map(|p| {
            if p.is_dir() {
                p
            } else {
                p.parent().unwrap_or_else(|| Path::new("."))
            }
        })
        .unwrap_or_else(|| Path::new("."));

    let policy = match load_cli_policy(policy_base, args.policy.as_deref()) {
        Ok(p) => p,
        Err((code, msg)) => return CommandOutcome::err(code, format!("error: {msg}")),
    };

    if let Some(dir) = target_path.as_deref().filter(|p| p.is_dir()) {
        return scan_directory(dir, &policy, &options, args.json);
    }

    let (text, display_path) = match target_path {
        Some(path) => match std::fs::read_to_string(&path) {
            Ok(content) => (content, path.to_string_lossy().into_owned()),
            Err(err) => {
                return CommandOutcome::err(
                    2,
                    format!("error: cannot read {}: {err}", path.display()),
                );
            }
        },
        None => {
            let mut buf = String::new();
            if let Err(err) = std::io::stdin().read_to_string(&mut buf) {
                return CommandOutcome::err(2, format!("error: cannot read stdin: {err}"));
            }
            (buf, "<stdin>".to_string())
        }
    };

    let normalized = normalize_newlines(&text);
    let result = match scan_text(&normalized, &policy, &options) {
        Ok(res) => res,
        Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
    };

    let rendered = if args.json {
        json_pretty(&result_to_payload(&result))
    } else {
        result_to_text(&result, &display_path)
    };
    CommandOutcome {
        exit_code: if result.blocked { 1 } else { 0 },
        stdout: Some(rendered),
        stderr: None,
    }
}

fn scan_directory(
    dir: &Path,
    policy: &Policy,
    options: &ScanOptions,
    as_json: bool,
) -> CommandOutcome {
    let mut files = Vec::new();
    if let Err(err) = collect_markdown_files(dir, &mut files) {
        return CommandOutcome::err(
            2,
            format!("error: cannot walk directory {}: {err}", dir.display()),
        );
    }
    files.sort();

    let mut results: Vec<(PathBuf, ScanResult)> = Vec::with_capacity(files.len());
    for file in files {
        let content = match std::fs::read_to_string(&file) {
            Ok(c) => c,
            Err(err) => {
                return CommandOutcome::err(
                    2,
                    format!("error: cannot read {}: {err}", file.display()),
                );
            }
        };
        let normalized = normalize_newlines(&content);
        let res = match scan_text(&normalized, policy, options) {
            Ok(r) => r,
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        };
        results.push((file, res));
    }

    let blocked = results.iter().any(|(_, r)| r.blocked);
    let rendered = if as_json {
        let mut file_entries = Vec::new();
        for (path, res) in &results {
            if !res.findings.is_empty() {
                let mut map = match result_to_payload(res) {
                    Value::Object(m) => m,
                    _ => unreachable!(),
                };
                map.insert("path".to_string(), json!(path.to_string_lossy()));
                file_entries.push(Value::Object(map));
            }
        }
        json_pretty(&json!({
            "ok": !blocked,
            "blocked": blocked,
            "files_scanned": results.len(),
            "files": file_entries,
        }))
    } else if results.iter().all(|(_, r)| r.findings.is_empty()) {
        format!("Clean. {} file(s) checked.", results.len())
    } else {
        let mut blocks = Vec::new();
        for (path, res) in &results {
            if !res.findings.is_empty() {
                blocks.push(result_to_text(res, &path.to_string_lossy()));
            }
        }
        blocks.join("\n")
    };

    CommandOutcome {
        exit_code: if blocked { 1 } else { 0 },
        stdout: Some(rendered),
        stderr: None,
    }
}

fn normalize_newlines(text: &str) -> Cow<'_, str> {
    if text.contains('\r') {
        Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Cow::Borrowed(text)
    }
}

fn collect_markdown_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|n| DEFAULT_EXCLUDE_DIR_NAMES.contains(&n))
            {
                continue;
            }
            collect_markdown_files(&path, out)?;
        } else if (file_type.is_file() || (file_type.is_symlink() && path.is_file()))
            && path.extension().and_then(|e| e.to_str()) == Some("md")
        {
            out.push(path);
        }
    }
    Ok(())
}

fn result_to_payload(result: &ScanResult) -> Value {
    let mut counts_by_action: BTreeMap<&str, usize> = BTreeMap::new();
    let mut counts_by_category: BTreeMap<&str, usize> = BTreeMap::new();
    let mut findings = Vec::with_capacity(result.findings.len());
    for finding in &result.findings {
        *counts_by_action.entry(finding.action).or_insert(0) += 1;
        *counts_by_category
            .entry(finding.category.as_str())
            .or_insert(0) += 1;
        findings.push(json!({
            "action": finding.action,
            "allowed_by": finding.allowed_by,
            "category": finding.category,
            "column": finding.column,
            "end": finding.end,
            "line": finding.line,
            "match": finding.matched,
            "message": finding.message,
            "replacement": finding.replacement,
            "rule_id": finding.rule_id,
            "source": finding.source,
            "start": finding.start,
        }));
    }
    json!({
        "ok": !result.blocked,
        "blocked": result.blocked,
        "changed": result.changed,
        "counts_by_action": counts_by_action,
        "counts_by_category": counts_by_category,
        "findings": findings,
    })
}

fn result_to_text(result: &ScanResult, path: &str) -> String {
    if result.findings.is_empty() {
        return format!("Clean. {path}: no findings.");
    }
    let mut lines = vec![format!(
        "{path}: {} finding(s), blocked={}, changed={}",
        result.findings.len(),
        result.blocked,
        result.changed
    )];
    for finding in &result.findings {
        let allow_note = match &finding.allowed_by {
            Some(by) => format!(" allowed_by={by}"),
            None => String::new(),
        };
        lines.push(format!(
            "  L{}:{} {} {}/{} source={}{}: {:?}",
            finding.line,
            finding.column,
            finding.action.to_ascii_uppercase(),
            finding.category,
            finding.rule_id,
            finding.source,
            allow_note,
            finding.matched
        ));
        if !finding.message.is_empty() {
            lines.push(format!("    {}", finding.message));
        }
    }
    lines.join("\n")
}
