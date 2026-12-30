//! `brigade guard ...` — in-process content-guard scanning, redaction, auditing,
//! baseline/allowlist management, Git/PR/n8n checks backed by `brigade-guard` (PCRE2 JIT).

mod allowlist;
mod audit;
mod baseline;
mod git_ops;
mod opf;
mod pr_n8n;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::CommandOutcome;
use crate::commands::handoff_guard::{
    Policy, ScanFinding, ScanOptions, ScanResult, load_cli_policy,
};
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

pub(crate) const DEFAULT_EXCLUDE_DIR_NAMES: &[&str] = &[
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
    /// Redact findings from a file, directory of markdown files (`--in-place`), or stdin.
    Redact(GuardRedactArgs),
    /// Show a unified diff of what redaction would change.
    Diff(GuardDiffArgs),
    /// Aggregate scan results across a directory (`tracked` or `tree` scope).
    Audit(GuardAuditArgs),
    /// Manage the accepted-findings baseline.
    Baseline(GuardBaselineArgs),
    /// Manage `allow_values` in a private policy file.
    Allow(GuardAllowArgs),
    /// Scan staged files, all tracked files, or commit history in a Git repo.
    Git(GuardGitArgs),
    /// Scan Git commit messages before publishing or pushing.
    Commits(GuardCommitsArgs),
    /// Run local publish guards for PR bodies, staged files, and commit messages.
    #[command(name = "publish-check")]
    PublishCheck(GuardPublishCheckArgs),
    /// Advisory PR draft guard that writes sanitized copy and JSON report files.
    Pr(GuardPrArgs),
    /// Prepare a guarded PR body bundle for later publishing.
    #[command(name = "pr-prepare")]
    PrPrepare(GuardPrPrepareArgs),
    /// Scan one n8n text payload from stdin and return JSON for advisory workflow branching.
    #[command(name = "n8n-advisory")]
    N8nAdvisory(GuardN8nAdvisoryArgs),
    /// Run synthetic n8n advisory fixtures and verify expected Content Guard results.
    #[command(name = "n8n-validate")]
    N8nValidate(GuardN8nValidateArgs),
    /// Any unknown/unported `brigade guard` subcommand.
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
    /// Path to a baseline JSON file; findings already in the baseline are suppressed.
    #[arg(long)]
    pub baseline: Option<String>,
    /// Run optional OPF (Open PII Filter) backend.
    #[arg(long)]
    pub opf: bool,
    /// Path to the `opf` binary.
    #[arg(long)]
    pub opf_bin: Option<String>,
    /// OPF device (`cpu`, `cuda`, etc.; defaults to policy or `cpu`).
    #[arg(long)]
    pub opf_device: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardRedactArgs {
    /// File or directory to redact, or `-` / omitted for stdin.
    pub target: Option<String>,
    /// Policy name or path to JSON policy file.
    #[arg(long)]
    pub policy: Option<String>,
    /// Rewrite the target file(s) in place.
    #[arg(long)]
    pub in_place: bool,
    /// Scan YAML frontmatter instead of skipping it.
    #[arg(long)]
    pub scan_frontmatter: bool,
    /// Ignore fenced code blocks.
    #[arg(long)]
    pub skip_code_blocks: bool,
    /// Ignore `content-guard: allow` comments.
    #[arg(long)]
    pub no_allow_comments: bool,
    /// Run optional OPF (Open PII Filter) backend.
    #[arg(long)]
    pub opf: bool,
    /// Path to the `opf` binary.
    #[arg(long)]
    pub opf_bin: Option<String>,
    /// OPF device (`cpu`, `cuda`, etc.; defaults to policy or `cpu`).
    #[arg(long)]
    pub opf_device: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardDiffArgs {
    /// File or directory to diff, or `-` / omitted for stdin.
    pub target: Option<String>,
    /// Policy name or path to JSON policy file.
    #[arg(long)]
    pub policy: Option<String>,
    /// Scan YAML frontmatter instead of skipping it.
    #[arg(long)]
    pub scan_frontmatter: bool,
    /// Ignore fenced code blocks.
    #[arg(long)]
    pub skip_code_blocks: bool,
    /// Ignore `content-guard: allow` comments.
    #[arg(long)]
    pub no_allow_comments: bool,
    /// Run optional OPF (Open PII Filter) backend.
    #[arg(long)]
    pub opf: bool,
    /// Path to the `opf` binary.
    #[arg(long)]
    pub opf_bin: Option<String>,
    /// OPF device (`cpu`, `cuda`, etc.; defaults to policy or `cpu`).
    #[arg(long)]
    pub opf_device: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardAuditArgs {
    /// Directory to audit.
    pub target: String,
    /// JSON policy file or bundled policy name (default: public-repo).
    #[arg(long)]
    pub policy: Option<String>,
    /// Path to a baseline JSON file; findings already in the baseline are suppressed.
    #[arg(long)]
    pub baseline: Option<String>,
    /// Enumerate via `git ls-files` (`tracked`, default) or filesystem walk (`tree`).
    #[arg(long, default_value = "tracked")]
    pub scope: String,
    /// Emit machine-readable JSON report.
    #[arg(long)]
    pub json: bool,
    /// Exit non-zero if any blocking findings (default exits 0).
    #[arg(long)]
    pub strict: bool,
    /// Scan YAML frontmatter instead of skipping it.
    #[arg(long)]
    pub scan_frontmatter: bool,
    /// Ignore fenced code blocks.
    #[arg(long)]
    pub skip_code_blocks: bool,
    /// Ignore `content-guard: allow` comments.
    #[arg(long)]
    pub no_allow_comments: bool,
    /// Run optional OPF (Open PII Filter) backend.
    #[arg(long)]
    pub opf: bool,
    /// Path to the `opf` binary.
    #[arg(long)]
    pub opf_bin: Option<String>,
    /// OPF device (`cpu`, `cuda`, etc.; defaults to policy or `cpu`).
    #[arg(long)]
    pub opf_device: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardBaselineArgs {
    #[command(subcommand)]
    pub command: GuardBaselineCommand,
}

#[derive(Debug, Subcommand)]
pub enum GuardBaselineCommand {
    /// Scan a directory and record current findings as an accepted baseline.
    Init(GuardBaselineInitArgs),
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct GuardBaselineInitArgs {
    /// Directory to scan.
    pub target: String,
    /// JSON policy file or bundled policy name.
    #[arg(long)]
    pub policy: Option<String>,
    /// Enumerate via `git ls-files` (`tracked`) or filesystem walk (`tree`, default).
    #[arg(long, default_value = "tree")]
    pub scope: String,
    /// Output path for the baseline file (default: `<target>/.content-guard-baseline.json`).
    #[arg(long)]
    pub output: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardAllowArgs {
    #[command(subcommand)]
    pub command: GuardAllowCommand,
}

#[derive(Debug, Subcommand)]
pub enum GuardAllowCommand {
    /// Append exact literal strings to `allow_values`, skipping duplicates.
    Add(GuardAllowAddArgs),
    /// Print current `allow_values`.
    List(GuardAllowListArgs),
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct GuardAllowAddArgs {
    /// Exact matched string(s) to allow.
    #[arg(required = true)]
    pub values: Vec<String>,
    /// Policy file to edit (default: `$CONTENT_GUARD_PRIVATE_POLICY` or `~/.config/content-guard/internal.json`).
    #[arg(long)]
    pub policy: Option<String>,
    /// Provenance note recorded next to the values.
    #[arg(long)]
    pub note: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardAllowListArgs {
    /// Policy file to read (same default as `allow add`).
    #[arg(long)]
    pub policy: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardGitArgs {
    /// JSON policy file or bundled policy name.
    #[arg(long)]
    pub policy: Option<String>,
    /// Merge `allow_values` from another JSON policy file (repeatable).
    #[arg(long = "allow-values-from")]
    pub allow_values_from: Vec<String>,
    /// Scan all tracked files.
    #[arg(long)]
    pub all_tracked: bool,
    /// Scan staged files (default mode).
    #[arg(long)]
    pub staged: bool,
    /// Also scan `.git/config` when present.
    #[arg(long)]
    pub include_git_config: bool,
    /// Scan content introduced across commit history (added lines).
    #[arg(long)]
    pub history: bool,
    /// Revision range for `--history`, e.g. `origin/main..HEAD`.
    #[arg(long = "range")]
    pub rev_range: Option<String>,
    /// With `--history`, scan all reachable commits.
    #[arg(long)]
    pub all: bool,
    /// With `--history`, read commit SHAs from stdin (one per line).
    #[arg(long)]
    pub revs_stdin: bool,
    /// Emit machine-readable JSON report.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct GuardCommitsArgs {
    /// JSON policy file or bundled policy name.
    #[arg(long)]
    pub policy: Option<String>,
    /// Revision range to scan, e.g. `origin/main..HEAD`.
    #[arg(long = "range")]
    pub rev_range: Option<String>,
    /// Scan all reachable commits.
    #[arg(long)]
    pub all: bool,
    /// Emit machine-readable JSON report.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct GuardPublishCheckArgs {
    /// PR body markdown file to prepare for publishing.
    #[arg(long)]
    pub pr_body: Option<String>,
    /// PR policy file (default: `pr-draft`).
    #[arg(long)]
    pub pr_policy: Option<String>,
    /// Repo policy file (default: `public-repo`).
    #[arg(long)]
    pub repo_policy: Option<String>,
    /// PR body output directory (default: `.content-guard/pr-drafts`).
    #[arg(long)]
    pub out_dir: Option<String>,
    /// PR body output basename (default: PR body stem).
    #[arg(long)]
    pub name: Option<String>,
    /// Commit revision range to scan.
    #[arg(long = "commit-range")]
    pub rev_range: Option<String>,
    /// Scan all reachable commit messages.
    #[arg(long)]
    pub all_commits: bool,
    /// Also scan all tracked files.
    #[arg(long)]
    pub all_tracked: bool,
    /// Include `.git/config` in file scans when present.
    #[arg(long)]
    pub include_git_config: bool,
    /// Always exit zero while reporting would-fail checks.
    #[arg(long)]
    pub advisory_only: bool,
    /// Emit machine-readable combined report.
    #[arg(long)]
    pub json: bool,
    /// Run optional OPF (Open PII Filter) backend.
    #[arg(long)]
    pub opf: bool,
    /// Path to the `opf` binary.
    #[arg(long)]
    pub opf_bin: Option<String>,
    /// OPF device (`cpu`, `cuda`, etc.; defaults to policy or `cpu`).
    #[arg(long)]
    pub opf_device: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardPrArgs {
    /// PR body markdown file.
    pub target: String,
    /// Policy file (default: `pr-draft`).
    #[arg(long)]
    pub policy: Option<String>,
    /// Sanitized output path (default: `<target>.public.md`).
    #[arg(long)]
    pub output: Option<String>,
    /// JSON report path (default: `<target>.content-guard.json`).
    #[arg(long)]
    pub report: Option<String>,
    /// Return nonzero when blocked findings exist.
    #[arg(long)]
    pub strict: bool,
    /// Run optional OPF (Open PII Filter) backend.
    #[arg(long)]
    pub opf: bool,
    /// Path to the `opf` binary.
    #[arg(long)]
    pub opf_bin: Option<String>,
    /// OPF device (`cpu`, `cuda`, etc.; defaults to policy or `cpu`).
    #[arg(long)]
    pub opf_device: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardPrPrepareArgs {
    /// PR body markdown file, or stdin when omitted.
    pub target: Option<String>,
    /// Policy file (default: `pr-draft`).
    #[arg(long)]
    pub policy: Option<String>,
    /// Output directory (default: `.content-guard/pr-drafts`).
    #[arg(long)]
    pub out_dir: Option<String>,
    /// Output basename (default: target stem or `pr-body`).
    #[arg(long)]
    pub name: Option<String>,
    /// Return nonzero when blocked findings exist.
    #[arg(long)]
    pub strict: bool,
    /// Emit machine-readable publish handoff.
    #[arg(long)]
    pub json: bool,
    /// Run optional OPF (Open PII Filter) backend.
    #[arg(long)]
    pub opf: bool,
    /// Path to the `opf` binary.
    #[arg(long)]
    pub opf_bin: Option<String>,
    /// OPF device (`cpu`, `cuda`, etc.; defaults to policy or `cpu`).
    #[arg(long)]
    pub opf_device: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardN8nAdvisoryArgs {
    /// Policy alias or JSON path (default: `public-content`).
    #[arg(long)]
    pub policy: Option<String>,
    /// Return nonzero when blocked findings exist.
    #[arg(long)]
    pub strict: bool,
    /// Run optional OPF (Open PII Filter) backend.
    #[arg(long)]
    pub opf: bool,
    /// Path to the `opf` binary.
    #[arg(long)]
    pub opf_bin: Option<String>,
    /// OPF device (`cpu`, `cuda`, etc.; defaults to policy or `cpu`).
    #[arg(long)]
    pub opf_device: Option<String>,
}

#[derive(Debug, Args)]
pub struct GuardN8nValidateArgs {
    /// Directory of JSON fixtures (default: bundled `examples/n8n-validation`).
    pub fixtures_dir: Option<String>,
    /// Default policy alias or JSON path when a fixture omits policy.
    #[arg(long)]
    pub policy: Option<String>,
    /// Emit machine-readable validation results.
    #[arg(long)]
    pub json: bool,
    /// Run optional OPF (Open PII Filter) backend.
    #[arg(long)]
    pub opf: bool,
    /// Path to the `opf` binary.
    #[arg(long)]
    pub opf_bin: Option<String>,
    /// OPF device (`cpu`, `cuda`, etc.; defaults to policy or `cpu`).
    #[arg(long)]
    pub opf_device: Option<String>,
}

pub fn dispatch(args: &GuardArgs) -> CommandOutcome {
    match &args.command {
        GuardCommand::Scan(scan_args) => run_scan(scan_args, "guard scan"),
        GuardCommand::Check(scan_args) => run_scan(scan_args, "guard check"),
        GuardCommand::Redact(redact_args) => run_redact(redact_args),
        GuardCommand::Diff(diff_args) => run_diff(diff_args),
        GuardCommand::Audit(audit_args) => audit::run_audit_cmd(
            &audit_args.target,
            audit_args.policy.as_deref(),
            audit_args.baseline.as_deref(),
            &audit_args.scope,
            audit_args.json,
            audit_args.strict,
            &ScanOptions {
                scan_frontmatter: audit_args.scan_frontmatter,
                scan_code_blocks: !audit_args.skip_code_blocks,
                honor_allow_comments: !audit_args.no_allow_comments,
            },
            &opf::OpfArgs {
                enabled: audit_args.opf,
                bin: audit_args.opf_bin.clone(),
                device: audit_args.opf_device.clone(),
            },
        ),
        GuardCommand::Baseline(b) => match &b.command {
            GuardBaselineCommand::Init(init_args) => baseline::run_baseline_init(
                &init_args.target,
                init_args.policy.as_deref(),
                &init_args.scope,
                init_args.output.as_deref(),
            ),
            GuardBaselineCommand::Unported(rest) => not_ported_subcommand("guard baseline", rest),
        },
        GuardCommand::Allow(a) => match &a.command {
            GuardAllowCommand::Add(add_args) => allowlist::run_allow_add(
                add_args.policy.as_deref(),
                &add_args.values,
                add_args.note.as_deref(),
            ),
            GuardAllowCommand::List(list_args) => {
                allowlist::run_allow_list(list_args.policy.as_deref())
            }
            GuardAllowCommand::Unported(rest) => not_ported_subcommand("guard allow", rest),
        },
        GuardCommand::Git(g) => git_ops::run_git(
            g.policy.as_deref(),
            &g.allow_values_from,
            g.all_tracked,
            g.include_git_config,
            g.history,
            g.rev_range.as_deref(),
            g.all,
            g.revs_stdin,
            g.json,
        ),
        GuardCommand::Commits(c) => {
            git_ops::run_commits(c.policy.as_deref(), c.rev_range.as_deref(), c.all, c.json)
        }
        GuardCommand::PublishCheck(p) => git_ops::run_publish_check(
            p.pr_body.as_deref(),
            p.pr_policy.as_deref(),
            p.repo_policy.as_deref(),
            p.out_dir.as_deref(),
            p.name.as_deref(),
            p.rev_range.as_deref(),
            p.all_commits,
            p.all_tracked,
            p.include_git_config,
            p.advisory_only,
            p.json,
            &opf::OpfArgs {
                enabled: p.opf,
                bin: p.opf_bin.clone(),
                device: p.opf_device.clone(),
            },
        ),
        GuardCommand::Pr(p) => pr_n8n::run_pr_draft(
            &p.target,
            p.policy.as_deref(),
            p.output.as_deref(),
            p.report.as_deref(),
            p.strict,
            &opf::OpfArgs {
                enabled: p.opf,
                bin: p.opf_bin.clone(),
                device: p.opf_device.clone(),
            },
        ),
        GuardCommand::PrPrepare(p) => pr_n8n::run_pr_prepare(
            p.target.as_deref(),
            p.policy.as_deref(),
            p.out_dir.as_deref(),
            p.name.as_deref(),
            p.strict,
            p.json,
            &opf::OpfArgs {
                enabled: p.opf,
                bin: p.opf_bin.clone(),
                device: p.opf_device.clone(),
            },
        ),
        GuardCommand::N8nAdvisory(n) => pr_n8n::run_n8n_advisory(
            n.policy.as_deref(),
            n.strict,
            &opf::OpfArgs {
                enabled: n.opf,
                bin: n.opf_bin.clone(),
                device: n.opf_device.clone(),
            },
        ),
        GuardCommand::N8nValidate(n) => pr_n8n::run_n8n_validate(
            n.fixtures_dir.as_deref(),
            n.policy.as_deref(),
            n.json,
            &opf::OpfArgs {
                enabled: n.opf,
                bin: n.opf_bin.clone(),
                device: n.opf_device.clone(),
            },
        ),
        GuardCommand::Unported(rest) => not_ported_subcommand("guard", rest),
    }
}

fn run_scan(args: &GuardScanArgs, _label: &'static str) -> CommandOutcome {
    let opf_args = opf::OpfArgs {
        enabled: args.opf,
        bin: args.opf_bin.clone(),
        device: args.opf_device.clone(),
    };

    let baseline_index = match &args.baseline {
        Some(raw) => {
            let p = expand_user(Path::new(raw));
            match baseline::load_baseline(&p) {
                Ok(b) => Some(b.index()),
                Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
            }
        }
        None => None,
    };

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
    let effective_opf =
        match opf::resolve_effective_opf(policy_base, args.policy.as_deref(), &opf_args) {
            Ok(v) => v,
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        };

    if let Some(dir) = target_path.as_deref().filter(|p| p.is_dir()) {
        return scan_directory(
            dir,
            &policy,
            &options,
            &effective_opf,
            args.json,
            baseline_index.as_ref(),
        );
    }

    let (text, display_path, rel_path) = match target_path {
        Some(path) => match std::fs::read_to_string(&path) {
            Ok(content) => {
                let rel = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                (content, path.to_string_lossy().into_owned(), rel)
            }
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
            (buf, "<stdin>".to_string(), String::new())
        }
    };

    let normalized = normalize_newlines(&text);
    let (mut result, _) =
        match opf::scan_text_with_opf(&normalized, &policy, &options, &effective_opf) {
            Ok(res) => res,
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        };
    if let Some(idx) = baseline_index.as_ref() {
        result = baseline::apply_baseline(&result, idx, &rel_path);
    }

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

fn run_redact(args: &GuardRedactArgs) -> CommandOutcome {
    let opf_args = opf::OpfArgs {
        enabled: args.opf,
        bin: args.opf_bin.clone(),
        device: args.opf_device.clone(),
    };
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
    let effective_opf =
        match opf::resolve_effective_opf(policy_base, args.policy.as_deref(), &opf_args) {
            Ok(v) => v,
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        };

    if let Some(dir) = target_path.as_deref().filter(|p| p.is_dir()) {
        if !args.in_place {
            return CommandOutcome::err(2, "directory redact requires --in-place");
        }
        let mut files = Vec::new();
        let dir_canon = match dir.canonicalize() {
            Ok(c) => c,
            Err(err) => {
                return CommandOutcome::err(
                    2,
                    format!("error: cannot resolve {}: {err}", dir.display()),
                );
            }
        };
        if let Err(err) = collect_markdown_files(dir, &mut files) {
            return CommandOutcome::err(
                2,
                format!("error: cannot walk directory {}: {err}", dir.display()),
            );
        }
        files.sort();
        for file in &files {
            if std::fs::symlink_metadata(file)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true)
            {
                return CommandOutcome::err(
                    2,
                    format!("error: refusing to redact symlink {}", file.display()),
                );
            }
            let file_canon = match file.canonicalize() {
                Ok(c) => c,
                Err(err) => {
                    return CommandOutcome::err(
                        2,
                        format!("error: cannot resolve {}: {err}", file.display()),
                    );
                }
            };
            if !file_canon.starts_with(&dir_canon) {
                return CommandOutcome::err(
                    2,
                    format!(
                        "error: refusing to redact path outside target directory: {}",
                        file.display()
                    ),
                );
            }
        }
        let mut blocked = false;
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
            let (res, redacted) =
                match opf::scan_text_with_opf(&normalized, &policy, &options, &effective_opf) {
                    Ok(r) => r,
                    Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
                };
            if res.changed {
                if let Err(err) = std::fs::write(&file, redacted) {
                    return CommandOutcome::err(
                        2,
                        format!("error: cannot write {}: {err}", file.display()),
                    );
                }
            }
            blocked = blocked || res.blocked;
        }
        return CommandOutcome {
            exit_code: if blocked { 1 } else { 0 },
            stdout: None,
            stderr: None,
        };
    }

    let (text, file_path) = match target_path {
        Some(path) => match std::fs::read_to_string(&path) {
            Ok(content) => (content, Some(path)),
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
            (buf, None)
        }
    };

    let normalized = normalize_newlines(&text);
    let (result, redacted) =
        match opf::scan_text_with_opf(&normalized, &policy, &options, &effective_opf) {
            Ok(res) => res,
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        };

    if args.in_place {
        let Some(path) = file_path else {
            return CommandOutcome::err(2, "--in-place requires a file target");
        };
        if let Err(err) = std::fs::write(&path, redacted) {
            return CommandOutcome::err(
                2,
                format!("error: cannot write {}: {err}", path.display()),
            );
        }
        return CommandOutcome {
            exit_code: if result.blocked { 1 } else { 0 },
            stdout: None,
            stderr: None,
        };
    }

    // Preserve exact redacted output (note: main.rs uses println! for Some(stdout), so trim one
    // trailing newline only if present to avoid doubling it).
    let out = redacted.strip_suffix('\n').unwrap_or(&redacted).to_string();
    CommandOutcome {
        exit_code: if result.blocked { 1 } else { 0 },
        stdout: Some(out),
        stderr: None,
    }
}

fn run_diff(args: &GuardDiffArgs) -> CommandOutcome {
    let opf_args = opf::OpfArgs {
        enabled: args.opf,
        bin: args.opf_bin.clone(),
        device: args.opf_device.clone(),
    };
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
    let effective_opf =
        match opf::resolve_effective_opf(policy_base, args.policy.as_deref(), &opf_args) {
            Ok(v) => v,
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        };

    if let Some(dir) = target_path.as_deref().filter(|p| p.is_dir()) {
        let mut files = Vec::new();
        if let Err(err) = collect_markdown_files(dir, &mut files) {
            return CommandOutcome::err(
                2,
                format!("error: cannot walk directory {}: {err}", dir.display()),
            );
        }
        files.sort();
        let mut blocked = false;
        let mut diffs = Vec::new();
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
            let (res, redacted) =
                match opf::scan_text_with_opf(&normalized, &policy, &options, &effective_opf) {
                    Ok(r) => r,
                    Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
                };
            blocked = blocked || res.blocked;
            if res.changed {
                let d = unified_diff(&normalized, &redacted, &file.to_string_lossy());
                if !d.is_empty() {
                    diffs.push(d);
                }
            }
        }
        let stdout = if diffs.is_empty() {
            None
        } else {
            let joined = diffs.join("\n");
            Some(joined.trim_end_matches('\n').to_string())
        };
        return CommandOutcome {
            exit_code: if blocked { 1 } else { 0 },
            stdout,
            stderr: None,
        };
    }

    let (text, source_name) = match target_path {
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
    let (result, redacted) =
        match opf::scan_text_with_opf(&normalized, &policy, &options, &effective_opf) {
            Ok(res) => res,
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        };
    let diff = unified_diff(&normalized, &redacted, &source_name);
    let stdout = if diff.is_empty() {
        None
    } else {
        Some(diff.trim_end_matches('\n').to_string())
    };
    CommandOutcome {
        exit_code: if result.blocked { 1 } else { 0 },
        stdout,
        stderr: None,
    }
}

fn scan_directory(
    dir: &Path,
    policy: &Policy,
    options: &ScanOptions,
    effective_opf: &opf::EffectiveOpf,
    as_json: bool,
    baseline_index: Option<&HashSet<(String, String, String)>>,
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
        let (mut res, _) =
            match opf::scan_text_with_opf(&normalized, policy, options, effective_opf) {
                Ok(r) => r,
                Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
            };
        if let Some(idx) = baseline_index {
            let rel = baseline::relative_path_str(&file, dir);
            res = baseline::apply_baseline(&res, idx, &rel);
        }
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

pub(crate) fn normalize_newlines(text: &str) -> Cow<'_, str> {
    if text.contains('\r') {
        Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Cow::Borrowed(text)
    }
}

pub(crate) fn apply_redactions(text: &str, findings: &[ScanFinding]) -> String {
    let mut spans: Vec<(usize, usize, &str)> = findings
        .iter()
        .filter(|f| matches!(f.action, "redact" | "block") && f.start < f.end)
        .map(|f| (f.start, f.end, f.replacement.as_str()))
        .collect();
    if spans.is_empty() {
        return text.to_string();
    }
    spans.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));

    let mut char_to_byte: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    char_to_byte.push(text.len());
    let max_char = char_to_byte.len().saturating_sub(1);

    let mut merged: Vec<(usize, usize, &str)> = Vec::with_capacity(spans.len());
    for (start, end, replacement) in spans {
        if end > max_char {
            continue;
        }
        if let Some(last) = merged.last_mut() {
            if start < last.1 {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        merged.push((start, end, replacement));
    }

    let mut out = String::with_capacity(text.len());
    let mut cursor_char = 0usize;
    for (start, end, replacement) in merged {
        out.push_str(&text[char_to_byte[cursor_char]..char_to_byte[start]]);
        out.push_str(replacement);
        cursor_char = end;
    }
    out.push_str(&text[char_to_byte[cursor_char]..]);
    out
}

#[derive(Clone, Copy)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn lcs_line_ops<'a>(old_lines: &[&'a str], new_lines: &[&'a str]) -> Vec<DiffOp<'a>> {
    let n = old_lines.len();
    let m = new_lines.len();
    // Trim common prefix and suffix to keep DP table small on large files.
    let mut prefix = 0usize;
    while prefix < n && prefix < m && old_lines[prefix] == new_lines[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (n - prefix)
        && suffix < (m - prefix)
        && old_lines[n - 1 - suffix] == new_lines[m - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old_lines[prefix..(n - suffix)];
    let new_mid = &new_lines[prefix..(m - suffix)];
    let om = old_mid.len();
    let nm = new_mid.len();

    let mut ops = Vec::with_capacity(n + m);
    for &line in &old_lines[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    // Standard bottom-up LCS DP on the changed middle region, bounded to 4M cells (~16 MiB).
    let cols = nm + 1;
    let cells = (om + 1).saturating_mul(cols);
    if cells > 4_000_000 {
        for &line in old_mid {
            ops.push(DiffOp::Delete(line));
        }
        for &line in new_mid {
            ops.push(DiffOp::Insert(line));
        }
    } else {
        let mut dp = vec![0u32; cells];
        for i in (0..om).rev() {
            for j in (0..nm).rev() {
                dp[i * cols + j] = if old_mid[i] == new_mid[j] {
                    dp[(i + 1) * cols + (j + 1)] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < om && j < nm {
            if old_mid[i] == new_mid[j] {
                ops.push(DiffOp::Equal(old_mid[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                ops.push(DiffOp::Delete(old_mid[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(new_mid[j]));
                j += 1;
            }
        }
        while i < om {
            ops.push(DiffOp::Delete(old_mid[i]));
            i += 1;
        }
        while j < nm {
            ops.push(DiffOp::Insert(new_mid[j]));
            j += 1;
        }
    }

    for &line in &old_lines[(n - suffix)..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

pub(crate) fn unified_diff(original: &str, redacted: &str, source_name: &str) -> String {
    if original == redacted {
        return String::new();
    }
    let old_lines: Vec<&str> = original.lines().collect();
    let new_lines: Vec<&str> = redacted.lines().collect();
    let ops = lcs_line_ops(&old_lines, &new_lines);

    // Record 1-based old/new line numbers before each op.
    let mut old_pos = Vec::with_capacity(ops.len() + 1);
    let mut new_pos = Vec::with_capacity(ops.len() + 1);
    let (mut o, mut n) = (1usize, 1usize);
    for op in &ops {
        old_pos.push(o);
        new_pos.push(n);
        match op {
            DiffOp::Equal(_) => {
                o += 1;
                n += 1;
            }
            DiffOp::Delete(_) => o += 1,
            DiffOp::Insert(_) => n += 1,
        }
    }
    old_pos.push(o);
    new_pos.push(n);

    let mut out = vec![
        format!("--- {source_name}"),
        format!("+++ {source_name} (redacted)"),
    ];
    let context = 3usize;
    let mut idx = 0usize;
    while idx < ops.len() {
        if matches!(ops[idx], DiffOp::Equal(_)) {
            idx += 1;
            continue;
        }
        let hunk_start = idx.saturating_sub(context);
        let mut end = idx;
        let mut equal_run = 0usize;
        while end < ops.len() {
            if matches!(ops[end], DiffOp::Equal(_)) {
                equal_run += 1;
                if equal_run > context * 2 {
                    break;
                }
            } else {
                equal_run = 0;
            }
            end += 1;
        }
        let hunk_end = if equal_run > context * 2 {
            end - equal_run + context
        } else {
            ops.len()
        };
        let old_count = old_pos[hunk_end] - old_pos[hunk_start];
        let new_count = new_pos[hunk_end] - new_pos[hunk_start];
        let old_start = if old_count == 0 {
            old_pos[hunk_start].saturating_sub(1)
        } else {
            old_pos[hunk_start]
        };
        let new_start = if new_count == 0 {
            new_pos[hunk_start].saturating_sub(1)
        } else {
            new_pos[hunk_start]
        };
        out.push(format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        ));
        for op in &ops[hunk_start..hunk_end] {
            match op {
                DiffOp::Equal(line) => out.push(format!(" {line}")),
                DiffOp::Delete(line) => out.push(format!("-{line}")),
                DiffOp::Insert(line) => out.push(format!("+{line}")),
            }
        }
        idx = hunk_end;
    }
    out.join("\n")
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

pub(crate) fn counts_by_action(result: &ScanResult) -> BTreeMap<&'static str, usize> {
    let mut map = BTreeMap::new();
    for finding in &result.findings {
        *map.entry(finding.action).or_insert(0) += 1;
    }
    map
}

pub(crate) fn counts_by_category(result: &ScanResult) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for finding in &result.findings {
        *map.entry(finding.category.clone()).or_insert(0) += 1;
    }
    map
}

pub(crate) fn result_to_payload(result: &ScanResult) -> Value {
    let counts_action = counts_by_action(result);
    let counts_category = counts_by_category(result);
    let mut findings = Vec::with_capacity(result.findings.len());
    for finding in &result.findings {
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
        "counts_by_action": counts_action,
        "counts_by_category": counts_category,
        "findings": findings,
    })
}

pub(crate) fn result_to_text(result: &ScanResult, path: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_redactions_merges_partially_overlapping_spans() {
        let text = "prefix 0123456789ABCDEF suffix";
        let findings = vec![
            ScanFinding {
                rule_id: "rule-a".to_string(),
                category: "pii".to_string(),
                action: "redact",
                start: 7,
                end: 15,
                line: 1,
                column: 8,
                matched: "01234567".to_string(),
                replacement: "<REDACTED:a>".to_string(),
                message: String::new(),
                source: "regex",
                allowed_by: None,
            },
            ScanFinding {
                rule_id: "rule-b".to_string(),
                category: "secret".to_string(),
                action: "block",
                start: 12,
                end: 23,
                line: 1,
                column: 13,
                matched: "56789ABCDEF".to_string(),
                replacement: "<REDACTED:b>".to_string(),
                message: String::new(),
                source: "regex",
                allowed_by: None,
            },
        ];
        let redacted = apply_redactions(text, &findings);
        assert_eq!(redacted, "prefix <REDACTED:a> suffix");
        assert!(!redacted.contains("ABCDEF"));
    }

    #[test]
    fn unified_diff_keeps_alignment_when_multiline_block_collapses() {
        let orig = "a\nb\nsec1\nsec2\nsec3\nc\nd\ne\nf\ng\n";
        let red = "a\nb\n<REDACTED>\nc\nd\ne\nf\ng\n";
        let diff = unified_diff(orig, red, "test.md");
        assert!(diff.contains("-sec1\n-sec2\n-sec3\n+<REDACTED>"), "{diff}");
        assert!(diff.contains(" c\n d\n e"), "{diff}");
        assert!(!diff.contains("-f") && !diff.contains("+f"), "{diff}");
    }
}
