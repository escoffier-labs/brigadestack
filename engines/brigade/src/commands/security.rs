//! `brigade security` command group.
//!
//! Mirrors `src/brigade/cli/security.py` and `src/brigade/security_cmd/`.

#[path = "security/authority.rs"]
mod authority;
#[path = "security/misp.rs"]
mod misp;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::json_pretty;
use crate::commands::security_models::{
    ENRICHMENT_MARKDOWN_END, ENRICHMENT_MARKDOWN_START, check_git_ignored, clean_reason,
    closeouts_root, config_path, config_payload, default_artifacts_dir, enrichment_health,
    inspect_evidence_bundle, is_valid_fingerprint, load_config, load_config_or_default,
    read_closeouts, read_fingerprint_migration_map, redact_tokens, resolve_target,
    sanitize_finding_for_output, sanitize_finding_text, severity_rank, utc_now_iso_z,
    workspace_state_path_is_safe, write_config, write_default_config, write_json_atomic,
    write_text_atomic,
};
use crate::commands::security_scan::{
    ScanOptions, run_scan, sarif_report, suppression_health, template_privacy_payload,
};

const EXIT_USAGE: u8 = 2;

#[derive(Debug, Args)]
pub struct SecurityArgs {
    #[command(subcommand)]
    pub command: SecurityCommand,
}

#[derive(Debug, Subcommand)]
pub enum SecurityCommand {
    /// Create `.brigade/security.toml` with defaults.
    Init(SecurityInitArgs),
    /// Show the effective security configuration.
    Config(SecurityTargetJsonArgs),
    /// Report security station health (config, suppressions, evidence bundle, enrichment).
    Doctor(SecurityTargetJsonArgs),
    /// Check templates and docs for private paths or secrets.
    #[command(name = "template-audit")]
    TemplateAudit(SecurityTargetJsonArgs),
    /// Apply safe local security hygiene fixes (artifacts dir and .gitignore).
    Fix(SecurityFixArgs),
    /// Summarize the latest security evidence bundle.
    Review(SecurityBundleArgs),
    /// List findings from the latest security evidence bundle.
    Findings(SecurityBundleArgs),
    /// Compare findings between two security reports.
    Diff(SecurityDiffArgs),
    /// Export SARIF from the latest security evidence bundle.
    Sarif(SecuritySarifArgs),
    /// Show full details for a single finding by fingerprint or ID.
    Show(SecurityShowArgs),
    /// Enrich findings in a security evidence bundle (local or MISP provider).
    Enrich(SecurityEnrichArgs),
    /// Add a finding fingerprint to `.brigade/security.toml` suppressions.
    Suppress(SecuritySuppressArgs),
    /// Remove a finding fingerprint from `.brigade/security.toml` suppressions.
    Unsuppress(SecurityUnsuppressArgs),
    /// Write a security closeout receipt for the latest evidence bundle.
    Closeout(SecurityCloseoutArgs),
    /// Scan a workspace for security issues.
    Scan(SecurityScanArgs),
    /// Manage authority-store signing posture.
    Authority(SecurityAuthorityArgs),
}

#[derive(Debug, Args)]
pub struct SecurityInitArgs {
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Overwrite an existing `.brigade/security.toml`.
    #[arg(long = "force")]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct SecurityTargetJsonArgs {
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SecurityFixArgs {
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Show planned changes without writing files.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct SecurityBundleArgs {
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Evidence bundle directory (defaults to `.brigade/security/latest`).
    #[arg(long = "output-dir")]
    pub output_dir: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SecurityDiffArgs {
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Base report JSON file or evidence bundle directory.
    #[arg(long = "base")]
    pub base: PathBuf,
    /// Comparison report JSON file or evidence bundle directory (defaults to latest bundle).
    #[arg(long = "against")]
    pub against: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SecuritySarifArgs {
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Evidence bundle directory (defaults to `.brigade/security/latest`).
    #[arg(long = "output-dir")]
    pub output_dir: Option<PathBuf>,
    /// Write SARIF output to this path.
    #[arg(long = "output-path")]
    pub output_path: Option<PathBuf>,
    /// Emit SARIF JSON to stdout.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SecurityShowArgs {
    /// Finding fingerprint (or unique prefix / 1-based index).
    pub finding_id: String,
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Evidence bundle directory (defaults to `.brigade/security/latest`).
    #[arg(long = "output-dir")]
    pub output_dir: Option<PathBuf>,
    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EnrichmentProvider {
    Local,
    Misp,
}

impl EnrichmentProvider {
    fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Misp => "misp",
        }
    }
}

#[derive(Debug, Args)]
pub struct SecurityEnrichArgs {
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Evidence bundle directory (defaults to `.brigade/security/latest`).
    #[arg(long = "output-dir")]
    pub output_dir: Option<PathBuf>,
    /// Explicit path to a `security-report.json` file.
    #[arg(long = "report")]
    pub report: Option<PathBuf>,
    /// Enrichment provider (`local` or `misp`).
    #[arg(long = "provider", value_enum)]
    pub provider: Option<EnrichmentProvider>,
    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SecuritySuppressArgs {
    /// 16-hex-char finding fingerprint.
    pub fingerprint: String,
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Reason for suppressing this finding.
    #[arg(long = "reason")]
    pub reason: String,
    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SecurityUnsuppressArgs {
    /// 16-hex-char finding fingerprint.
    pub fingerprint: String,
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct SecurityCloseoutArgs {
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Evidence bundle directory (defaults to `.brigade/security/latest`).
    #[arg(long = "output-dir")]
    pub output_dir: Option<PathBuf>,
    /// Closeout rationale.
    #[arg(long = "reason")]
    pub reason: Option<String>,
    /// Explicitly accept remaining open findings above fail_on threshold.
    #[arg(long = "accept-risk")]
    pub accept_risk: bool,
    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanPolicy {
    Personal,
    #[value(name = "public-repo")]
    PublicRepo,
    Ci,
    Strict,
}

impl ScanPolicy {
    fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::PublicRepo => "public-repo",
            Self::Ci => "ci",
            Self::Strict => "strict",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanFailOn {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl ScanFailOn {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Args)]
pub struct SecurityScanArgs {
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Emit machine-readable JSON.
    #[arg(long = "json")]
    pub json: bool,
    /// Write evidence bundle (JSON, Markdown, SARIF) to this directory.
    #[arg(long = "output-dir")]
    pub output_dir: Option<PathBuf>,
    /// Policy preset (`personal`, `public-repo`, `ci`, `strict`).
    #[arg(long = "policy", value_enum)]
    pub policy: Option<ScanPolicy>,
    /// Exit non-zero if any finding meets or exceeds this severity.
    #[arg(long = "fail-on", value_enum)]
    pub fail_on: Option<ScanFailOn>,
    /// Include templates and docs in scan.
    #[arg(long = "include-templates", overrides_with = "no_include_templates")]
    pub include_templates: bool,
    /// Exclude templates and docs from scan.
    #[arg(long = "no-include-templates", overrides_with = "include_templates")]
    pub no_include_templates: bool,
    /// Import findings into `.brigade/work/imports.json`.
    #[arg(long = "import-findings")]
    pub import_findings: bool,
}

#[derive(Debug, Args)]
pub struct SecurityAuthorityArgs {
    #[command(subcommand)]
    pub command: SecurityAuthorityCommand,
}

#[derive(Debug, Subcommand)]
pub enum SecurityAuthorityCommand {
    /// Clear the sticky HMAC-signed authority marker for a target workspace.
    Downgrade(SecurityAuthorityDowngradeArgs),
}

#[derive(Debug, Args)]
pub struct SecurityAuthorityDowngradeArgs {
    /// Target workspace directory.
    #[arg(short = 't', long = "target", default_value = ".")]
    pub target: PathBuf,
    /// Confirm the downgrade explicitly (required).
    #[arg(long = "confirm")]
    pub confirm: bool,
}

pub fn dispatch(args: &SecurityArgs) -> CommandOutcome {
    match &args.command {
        SecurityCommand::Init(a) => cmd_init(a),
        SecurityCommand::Config(a) => cmd_config(a),
        SecurityCommand::Doctor(a) => cmd_doctor(a),
        SecurityCommand::TemplateAudit(a) => cmd_template_audit(a),
        SecurityCommand::Fix(a) => cmd_fix(a),
        SecurityCommand::Review(a) => cmd_review(a),
        SecurityCommand::Findings(a) => cmd_findings(a),
        SecurityCommand::Diff(a) => cmd_diff(a),
        SecurityCommand::Sarif(a) => cmd_sarif(a),
        SecurityCommand::Show(a) => cmd_show(a),
        SecurityCommand::Enrich(a) => cmd_enrich(a),
        SecurityCommand::Suppress(a) => cmd_suppress(a),
        SecurityCommand::Unsuppress(a) => cmd_unsuppress(a),
        SecurityCommand::Closeout(a) => cmd_closeout(a),
        SecurityCommand::Scan(a) => cmd_scan(a),
        SecurityCommand::Authority(a) => match &a.command {
            SecurityAuthorityCommand::Downgrade(d) => cmd_authority_downgrade(d),
        },
    }
}

fn require_dir_target(target: &Path) -> Result<PathBuf, CommandOutcome> {
    let resolved = resolve_target(target);
    if !resolved.is_dir() {
        return Err(CommandOutcome::err(
            EXIT_USAGE,
            format!("error: target is not a directory: {}", resolved.display()),
        ));
    }
    Ok(resolved)
}

fn validate_safe_workspace_path(
    target: &Path,
    raw: &Path,
    label: &str,
) -> Result<PathBuf, CommandOutcome> {
    let candidate = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        target.join(raw)
    };
    if candidate.starts_with(target) && !workspace_state_path_is_safe(target, &candidate) {
        return Err(CommandOutcome::err(
            EXIT_USAGE,
            format!("error: unsafe {label} path (symlink or workspace escape rejected)"),
        ));
    }
    Ok(candidate)
}

fn resolve_bundle_dir_safe(
    target: &Path,
    output_dir: Option<&Path>,
) -> Result<PathBuf, CommandOutcome> {
    let raw = match output_dir {
        Some(dir) => dir.to_path_buf(),
        None => default_artifacts_dir(target),
    };
    validate_safe_workspace_path(target, &raw, "output directory")
}

fn resolve_bundle_dir(target: &Path, output_dir: Option<&Path>) -> PathBuf {
    match output_dir {
        Some(dir) => {
            if dir.is_absolute() {
                resolve_target(dir)
            } else {
                resolve_target(&target.join(dir))
            }
        }
        None => default_artifacts_dir(target),
    }
}

fn load_report_from_path(path: &Path) -> Result<(PathBuf, Value), String> {
    let report_path = if path.is_dir() {
        path.join("security-report.json")
    } else {
        path.to_path_buf()
    };
    if !report_path.is_file() {
        return Err(format!(
            "security report not found at {}",
            report_path.display()
        ));
    }
    let raw = fs::read_to_string(&report_path)
        .map_err(|e| format!("unable to read {}: {e}", report_path.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", report_path.display()))?;
    if !val.is_object() {
        return Err(format!(
            "security report at {} must be a JSON object",
            report_path.display()
        ));
    }
    Ok((report_path, val))
}

// ---------------------------------------------------------------------------
// Subcommand implementations
// ---------------------------------------------------------------------------

fn cmd_init(args: &SecurityInitArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    match write_default_config(&target, args.force) {
        Ok(path) => CommandOutcome::ok(format!("wrote {}", path.display())),
        Err((true, existing)) => CommandOutcome::err(
            1,
            format!("error: security config already exists: {existing}"),
        ),
        Err((false, err)) => CommandOutcome::err(EXIT_USAGE, format!("error: {err}")),
    }
}

fn cmd_config(args: &SecurityTargetJsonArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let payload = match config_payload(&target) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(EXIT_USAGE, format!("error: {err}")),
    };
    let configured = payload
        .get("configured")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let exit_code = if configured { 0 } else { 1 };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let cfg_path = payload
        .get("config_path")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !configured {
        let target_str = target.display().to_string();
        let needs_quoting = target_str.is_empty()
            || !target_str.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'-')
            });
        let quoted_target = if needs_quoting {
            format!("'{}'", target_str.replace('\'', "'\"'\"'"))
        } else {
            target_str
        };
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(format!(
                "security config: {cfg_path}\nstatus: missing\nnext_command: brigade security init --target {quoted_target}",
            )),
            stderr: None,
        };
    }
    let cfg = &payload["config"];
    let lines = [
        format!("security config: {cfg_path}"),
        format!(
            "  policy: {} (scan_profile={}, fail_on={})",
            cfg["policy"].as_str().unwrap_or("personal"),
            cfg["scan_profile"].as_str().unwrap_or("local-only-audit"),
            cfg["fail_on"].as_str().unwrap_or("critical"),
        ),
        format!(
            "  include_templates: {}",
            cfg["include_templates"].as_bool().unwrap_or(false)
        ),
        format!(
            "  severity_threshold: {}",
            cfg["severity_threshold"].as_str().unwrap_or("low")
        ),
        format!(
            "  output_path: {}",
            cfg["output_path"].as_str().unwrap_or("")
        ),
        format!(
            "  suppressions: {}",
            cfg["suppressions"].as_array().map_or(0, Vec::len)
        ),
    ];
    CommandOutcome::ok(lines.join("\n"))
}

pub fn security_health_payload(target: &Path) -> Value {
    let target = resolve_target(target);
    let cfg_path = config_path(&target);
    let mut config_valid = true;
    let mut config_error: Option<String> = None;
    let mut loaded_policy: Option<String> = None;
    let config_present = cfg_path.is_file();

    if config_present {
        match load_config(&target) {
            Ok(Some(c)) => loaded_policy = Some(c.policy),
            Ok(None) => {}
            Err(e) => {
                config_valid = false;
                config_error = Some(e);
            }
        }
    }

    let enrichment = if config_present && config_valid {
        enrichment_health(&target)
            .unwrap_or_else(|e| json!({"configured": false, "provider": Value::Null, "status": e}))
    } else {
        json!({"configured": false, "provider": Value::Null, "status": "missing config"})
    };

    let suppressions = if config_valid {
        match suppression_health(&target) {
            Ok(v) => v,
            Err(e) => {
                json!({"error": e, "suppression_count": 0, "stale": [], "missing_reasons": []})
            }
        }
    } else {
        json!({"suppression_count": 0, "stale": [], "missing_reasons": []})
    };

    let artifacts_dir = default_artifacts_dir(&target);
    let bundle = inspect_evidence_bundle(&artifacts_dir);
    let ignored = check_git_ignored(&target, &artifacts_dir);
    let closeouts = read_closeouts(&target);
    let ready = config_valid
        && suppressions.get("error").is_none()
        && bundle
            .get("ready")
            .and_then(Value::as_bool)
            .unwrap_or(false);

    json!({
        "target": target.display().to_string(),
        "scanner": "available",
        "config": {
            "path": cfg_path.display().to_string(),
            "present": config_present,
            "valid": config_valid,
            "policy": loaded_policy,
            "error": config_error,
        },
        "enrichment": enrichment,
        "suppressions": suppressions,
        "evidence_bundle": bundle,
        "evidence_ignored": ignored,
        "closeout_count": closeouts.len(),
        "ready": ready,
    })
}

fn cmd_doctor(args: &SecurityTargetJsonArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let payload = security_health_payload(&target);
    let exit_code = if payload["config"]["valid"].as_bool().unwrap_or(true)
        && payload["suppressions"].get("error").is_none()
    {
        0
    } else {
        1
    };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let mut lines = vec![
        format!("brigade security doctor: target {}", target.display()),
        "  [ok] built-in scanner: available".to_string(),
    ];
    let cfg = &payload["config"];
    if !cfg["present"].as_bool().unwrap_or(false) {
        lines.push(format!(
            "  [warn] config: missing at {}; run `brigade security init --target .`",
            cfg["path"].as_str().unwrap_or("")
        ));
    } else if !cfg["valid"].as_bool().unwrap_or(false) {
        lines.push(format!(
            "  [fail] config: invalid: {}",
            cfg["error"].as_str().unwrap_or("invalid config")
        ));
    } else {
        lines.push(format!(
            "  [ok] config: {} (policy={})",
            cfg["path"].as_str().unwrap_or(""),
            cfg["policy"].as_str().unwrap_or("personal")
        ));
    }
    let bundle = &payload["evidence_bundle"];
    if bundle["ready"].as_bool().unwrap_or(false) {
        lines.push(format!(
            "  [ok] evidence bundle: {} (findings={})",
            bundle["path"].as_str().unwrap_or(""),
            bundle["finding_count"].as_u64().unwrap_or(0)
        ));
    } else {
        lines.push(format!(
            "  [warn] evidence bundle: {} at {}",
            bundle["reason"].as_str().unwrap_or("missing"),
            bundle["path"].as_str().unwrap_or("")
        ));
    }
    lines.push(format!(
        "  evidence ignored: {}",
        payload["evidence_ignored"].as_str().unwrap_or("unknown")
    ));
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn cmd_template_audit(args: &SecurityTargetJsonArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let payload = template_privacy_payload(&target);
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![format!(
        "security template-audit: {} file(s) scanned, {} finding(s)",
        payload["scanned_file_count"].as_u64().unwrap_or(0),
        payload["finding_count"].as_u64().unwrap_or(0)
    )];
    if let Some(findings) = payload["findings"].as_array() {
        for item in findings {
            lines.push(format!(
                "  - {}:{} [{}] {}",
                item["path"].as_str().unwrap_or(""),
                item["line"].as_u64().unwrap_or(0),
                item["kind"].as_str().unwrap_or(""),
                item["detail"].as_str().unwrap_or("")
            ));
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn cmd_fix(args: &SecurityFixArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let security_dir = target.join(".brigade").join("security");
    let gitignore_path = target.join(".gitignore");
    if !workspace_state_path_is_safe(&target, &security_dir)
        || !workspace_state_path_is_safe(&target, &gitignore_path)
    {
        return CommandOutcome::err(EXIT_USAGE, "error: unsafe target path (symlink rejected)");
    }

    let mut actions = Vec::new();
    if !security_dir.is_dir() {
        if args.dry_run {
            actions.push(format!("would create {}", security_dir.display()));
        } else if let Err(e) = fs::create_dir_all(&security_dir) {
            return CommandOutcome::err(
                1,
                format!("error: failed to create {}: {e}", security_dir.display()),
            );
        } else {
            actions.push(format!("created {}", security_dir.display()));
        }
    }

    let existing_gitignore = fs::read_to_string(&gitignore_path).unwrap_or_default();
    let entry = ".brigade/security/";
    let already_listed = existing_gitignore
        .lines()
        .any(|l| l.trim() == entry || l.trim() == ".brigade/security");
    if !already_listed {
        if args.dry_run {
            actions.push(format!(
                "would add `{entry}` to {}",
                gitignore_path.display()
            ));
        } else {
            let mut updated = existing_gitignore;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str("# >>> brigade-security >>>\n");
            updated.push_str(entry);
            updated.push('\n');
            updated.push_str("# <<< brigade-security <<<\n");
            if let Err(e) = write_text_atomic(&gitignore_path, &updated) {
                return CommandOutcome::err(1, format!("error: {e}"));
            }
            actions.push(format!("added `{entry}` to {}", gitignore_path.display()));
        }
    }

    if actions.is_empty() {
        return CommandOutcome::ok("security fix: nothing to do");
    }
    CommandOutcome::ok(actions.join("\n"))
}

fn cmd_review(args: &SecurityBundleArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let bundle_dir = resolve_bundle_dir(&target, args.output_dir.as_deref());
    let (report_path, report) = match load_report_from_path(&bundle_dir) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };
    let closeouts = read_closeouts(&target);
    let payload = json!({
        "target": target.display().to_string(),
        "report_path": report_path.display().to_string(),
        "generated_at": report.get("generated_at").cloned().unwrap_or(Value::Null),
        "policy": report.get("policy").cloned().unwrap_or(json!("personal")),
        "fail_on": report.get("fail_on").cloned().unwrap_or(json!("critical")),
        "finding_count": report.get("finding_count").cloned().unwrap_or(json!(0)),
        "suppressed_count": report.get("suppressed_count").cloned().unwrap_or(json!(0)),
        "severity_counts": report.get("severity_counts").cloned().unwrap_or(json!({})),
        "passed": report.get("passed").cloned().unwrap_or(json!(true)),
        "closeout_count": closeouts.len(),
        "latest_closeout": closeouts.first().cloned().unwrap_or(Value::Null),
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let lines = [
        format!("security review: {}", report_path.display()),
        format!(
            "  policy: {} (fail_on={}, passed={})",
            payload["policy"].as_str().unwrap_or("personal"),
            payload["fail_on"].as_str().unwrap_or("critical"),
            payload["passed"].as_bool().unwrap_or(true),
        ),
        format!(
            "  findings: {} active, {} suppressed",
            payload["finding_count"].as_u64().unwrap_or(0),
            payload["suppressed_count"].as_u64().unwrap_or(0),
        ),
        format!("  closeouts: {}", closeouts.len()),
    ];
    CommandOutcome::ok(lines.join("\n"))
}

fn cmd_findings(args: &SecurityBundleArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let bundle_dir = resolve_bundle_dir(&target, args.output_dir.as_deref());
    let (report_path, report) = match load_report_from_path(&bundle_dir) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };
    let findings: Vec<Value> = report
        .get("findings")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().map(sanitize_finding_for_output).collect())
        .unwrap_or_default();
    let payload = json!({
        "report_path": report_path.display().to_string(),
        "finding_count": findings.len(),
        "findings": findings,
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    if payload["finding_count"].as_u64().unwrap_or(0) == 0 {
        return CommandOutcome::ok("No findings.");
    }
    let mut lines = Vec::new();
    if let Some(arr) = payload["findings"].as_array() {
        for f in arr {
            let line_suffix = f
                .get("line")
                .and_then(Value::as_u64)
                .map(|n| format!(":{n}"))
                .unwrap_or_default();
            lines.push(format!(
                "[{}] {} {} ({}{}) fp={}",
                f["severity"].as_str().unwrap_or("info"),
                f["category"].as_str().unwrap_or(""),
                f["title"].as_str().unwrap_or(""),
                f["path"].as_str().unwrap_or(""),
                line_suffix,
                f["fingerprint"].as_str().unwrap_or(""),
            ));
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn cmd_diff(args: &SecurityDiffArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let base_path = if args.base.is_absolute() {
        resolve_target(&args.base)
    } else {
        resolve_target(&target.join(&args.base))
    };
    let against_path = match &args.against {
        Some(p) if p.is_absolute() => resolve_target(p),
        Some(p) => resolve_target(&target.join(p)),
        None => default_artifacts_dir(&target),
    };
    let (base_report_path, base_report) = match load_report_from_path(&base_path) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };
    let (against_report_path, against_report) = match load_report_from_path(&against_path) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };

    let empty = Vec::new();
    let base_findings = base_report
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let against_findings = against_report
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let migration_map = read_fingerprint_migration_map(&target);

    let all_keys = |f: &Value| -> Vec<String> {
        let mut keys = Vec::new();
        if let Some(fp) = f
            .get("fingerprint")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            keys.push(fp.to_string());
            if let Some(mapped) = migration_map.get(fp) {
                keys.push(mapped.clone());
            }
        }
        if let Some(lfp) = f
            .get("legacy_fingerprint")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            keys.push(lfp.to_string());
            if let Some(mapped) = migration_map.get(lfp) {
                keys.push(mapped.clone());
            }
        }
        if let Some(arr) = f.get("legacy_fingerprints").and_then(Value::as_array) {
            for item in arr
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                keys.push(item.to_string());
                if let Some(mapped) = migration_map.get(item) {
                    keys.push(mapped.clone());
                }
            }
        }
        if keys.is_empty() {
            if let Some(id) = f
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                keys.push(id.to_string());
            } else {
                keys.push(format!(
                    "{}:{}:{}",
                    f.get("path").and_then(Value::as_str).unwrap_or(""),
                    f.get("line").and_then(Value::as_u64).unwrap_or(0),
                    f.get("title").and_then(Value::as_str).unwrap_or("")
                ));
            }
        }
        keys
    };

    let base_key_sets: Vec<BTreeSet<String>> = base_findings
        .iter()
        .map(|f| all_keys(f).into_iter().collect())
        .collect();
    let mut matched_base = vec![false; base_findings.len()];
    let mut matched_against = vec![false; against_findings.len()];
    // Pass 1: exact primary fingerprint matches first so legacy aliases cannot steal them.
    for (ai, f) in against_findings.iter().enumerate() {
        if let Some(fp) = f["fingerprint"].as_str().filter(|s| !s.is_empty()) {
            if let Some(bi) = base_findings.iter().enumerate().find_map(|(idx, bf)| {
                (!matched_base[idx] && bf["fingerprint"].as_str() == Some(fp)).then_some(idx)
            }) {
                matched_base[bi] = true;
                matched_against[ai] = true;
            }
        }
    }
    // Pass 2: 1-to-1 alias/legacy key matching for remaining findings.
    for (ai, f) in against_findings.iter().enumerate() {
        if matched_against[ai] {
            continue;
        }
        let f_keys = all_keys(f);
        if let Some(bi) = base_key_sets
            .iter()
            .enumerate()
            .find(|(idx, bkeys)| !matched_base[*idx] && f_keys.iter().any(|k| bkeys.contains(k)))
            .map(|(idx, _)| idx)
        {
            matched_base[bi] = true;
            matched_against[ai] = true;
        }
    }
    let mut new_findings = Vec::new();
    let mut persisting = Vec::new();
    for (ai, f) in against_findings.iter().enumerate() {
        if matched_against[ai] {
            persisting.push(sanitize_finding_for_output(f));
        } else {
            new_findings.push(sanitize_finding_for_output(f));
        }
    }
    let resolved_findings: Vec<Value> = base_findings
        .iter()
        .enumerate()
        .filter(|(idx, _)| !matched_base[*idx])
        .map(|(_, f)| sanitize_finding_for_output(f))
        .collect();
    let persisting_count = persisting.len();

    let exit_code = if new_findings.is_empty() { 0 } else { 1 };
    let payload = json!({
        "base": base_report_path.display().to_string(),
        "against": against_report_path.display().to_string(),
        "new_count": new_findings.len(),
        "resolved_count": resolved_findings.len(),
        "persisting_count": persisting_count,
        "new": new_findings,
        "resolved": resolved_findings,
        "persisting": persisting,
    });
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let mut lines = vec![format!(
        "security diff: +{} new, -{} resolved, {} persisting",
        payload["new_count"].as_u64().unwrap_or(0),
        payload["resolved_count"].as_u64().unwrap_or(0),
        persisting_count,
    )];
    if let Some(arr) = payload["new"].as_array() {
        for f in arr {
            lines.push(format!(
                "  + [{}] {} ({})",
                f["severity"].as_str().unwrap_or("info"),
                f["title"].as_str().unwrap_or(""),
                f["path"].as_str().unwrap_or(""),
            ));
        }
    }
    if let Some(arr) = payload["resolved"].as_array() {
        for f in arr {
            lines.push(format!(
                "  - [{}] {} ({})",
                f["severity"].as_str().unwrap_or("info"),
                f["title"].as_str().unwrap_or(""),
                f["path"].as_str().unwrap_or(""),
            ));
        }
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn cmd_sarif(args: &SecuritySarifArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let bundle_dir = match resolve_bundle_dir_safe(&target, args.output_dir.as_deref()) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let (_, report) = match load_report_from_path(&bundle_dir) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };
    let sarif = sarif_report(&report);
    let raw_dest = args
        .output_path
        .clone()
        .unwrap_or_else(|| bundle_dir.join("security-report.sarif"));
    let dest = match validate_safe_workspace_path(&target, &raw_dest, "SARIF output") {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = write_json_atomic(&dest, &sarif) {
        return CommandOutcome::err(1, format!("error: {e}"));
    }
    let result_count = sarif["runs"][0]["results"].as_array().map_or(0, Vec::len);
    if args.json {
        let output = json!({
            "target": target.display().to_string(),
            "path": dest.display().to_string(),
            "result_count": result_count,
            "sarif": sarif,
        });
        return CommandOutcome::ok(json_pretty(&output));
    }
    CommandOutcome::ok(format!(
        "security sarif: {}\nresults: {result_count}",
        dest.display()
    ))
}

fn cmd_show(args: &SecurityShowArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let bundle_dir = resolve_bundle_dir(&target, args.output_dir.as_deref());
    let (_, report) = match load_report_from_path(&bundle_dir) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };
    let empty = Vec::new();
    let active = report
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let suppressed = report
        .get("suppressed_findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let all_records: Vec<&Value> = active.iter().chain(suppressed.iter()).collect();
    let migration_map = read_fingerprint_migration_map(&target);
    let query = args.finding_id.trim();
    let normalized_query = query.strip_prefix("security-").unwrap_or(query);
    let migrated_query = migration_map
        .get(normalized_query)
        .map(String::as_str)
        .unwrap_or(normalized_query);

    let exact = all_records.iter().copied().find(|f| {
        f.get("id").and_then(Value::as_str) == Some(query)
            || f.get("fingerprint")
                .and_then(Value::as_str)
                .is_some_and(|fp| fp == query || fp == normalized_query || fp == migrated_query)
            || f.get("legacy_fingerprint")
                .and_then(Value::as_str)
                .is_some_and(|fp| fp == query || fp == normalized_query)
            || f.get("legacy_fingerprints")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .any(|fp| fp == query || fp == normalized_query)
                })
    });

    // Treat short non-zero-padded decimal numbers (e.g. `1`, `2`, `12`) as 1-based indexes
    // only when they don't look like zero-padded hex prefixes (e.g. `0001`).
    let is_short_index = !query.is_empty()
        && !query.starts_with('0')
        && query.len() <= 3
        && query.bytes().all(|b| b.is_ascii_digit());
    let by_index = if is_short_index {
        query
            .parse::<usize>()
            .ok()
            .and_then(|idx| idx.checked_sub(1).and_then(|i| active.get(i)))
    } else {
        None
    };

    let found = if let Some(hit) = exact {
        Some(hit)
    } else {
        let prefix_matches: Vec<&Value> = all_records
            .iter()
            .copied()
            .filter(|f| {
                f.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.starts_with(query))
                    || f.get("fingerprint")
                        .and_then(Value::as_str)
                        .is_some_and(|fp| {
                            fp.starts_with(query)
                                || fp.starts_with(normalized_query)
                                || fp.starts_with(migrated_query)
                        })
                    || f.get("legacy_fingerprint")
                        .and_then(Value::as_str)
                        .is_some_and(|fp| fp.starts_with(query) || fp.starts_with(normalized_query))
                    || f.get("legacy_fingerprints")
                        .and_then(Value::as_array)
                        .is_some_and(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .any(|fp| fp.starts_with(query) || fp.starts_with(normalized_query))
                        })
            })
            .collect();
        if prefix_matches.len() == 1 {
            Some(prefix_matches[0])
        } else if let Some(idx_hit) = by_index {
            Some(idx_hit)
        } else if prefix_matches.len() > 1 {
            return CommandOutcome::err(
                EXIT_USAGE,
                format!("error: ambiguous finding id: {query}"),
            );
        } else {
            prefix_matches.into_iter().next()
        }
    };

    let Some(finding) = found else {
        return CommandOutcome::err(1, format!("error: finding not found: {query}"));
    };
    let sanitized = sanitize_finding_for_output(finding);
    if args.json {
        return CommandOutcome::ok(json_pretty(&json!({"finding": sanitized})));
    }
    let lines = [
        format!(
            "finding: {} [{}]",
            sanitized["fingerprint"].as_str().unwrap_or(""),
            sanitized["severity"].as_str().unwrap_or("info")
        ),
        format!(
            "  category: {}",
            sanitized["category"].as_str().unwrap_or("")
        ),
        format!("  title: {}", sanitized["title"].as_str().unwrap_or("")),
        format!(
            "  location: {}{}",
            sanitized["path"].as_str().unwrap_or(""),
            sanitized
                .get("line")
                .and_then(Value::as_u64)
                .map(|n| format!(":{n}"))
                .unwrap_or_default()
        ),
        format!("  detail: {}", sanitized["detail"].as_str().unwrap_or("")),
        format!(
            "  recommendation: {}",
            sanitized["recommendation"].as_str().unwrap_or("")
        ),
    ];
    CommandOutcome::ok(lines.join("\n"))
}

fn extract_enrichment_indicators(report: &Value) -> Vec<Value> {
    let empty = Vec::new();
    let findings = report
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let suppressed = report
        .get("suppressed_findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty);

    let mut indicators: Vec<Value> = Vec::new();
    let mut seen: BTreeMap<(String, String), usize> = BTreeMap::new();

    let add_indicator = |indicators: &mut Vec<Value>,
                         seen: &mut BTreeMap<(String, String), usize>,
                         kind: &str,
                         raw_value: &str,
                         sanitized_finding: &Value| {
        let value = raw_value
            .trim()
            .trim_matches(&['.', ',', ')', ';', ']', '"', '\'', '`'][..])
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>();
        if value.is_empty() {
            return;
        }
        let source = json!({
            "fingerprint": sanitized_finding.get("fingerprint").cloned().unwrap_or(Value::Null),
            "title": sanitized_finding.get("title").cloned().unwrap_or(Value::Null),
            "path": sanitized_finding.get("path").cloned().unwrap_or(Value::Null),
            "line": sanitized_finding.get("line").cloned().unwrap_or(Value::Null),
            "category": sanitized_finding.get("category").cloned().unwrap_or(Value::Null),
        });
        let key = (kind.to_string(), value.to_ascii_lowercase());
        if let Some(&idx) = seen.get(&key) {
            if let Some(arr) = indicators[idx]
                .get_mut("sources")
                .and_then(Value::as_array_mut)
            {
                arr.push(source);
            }
            return;
        }
        let idx = indicators.len();
        seen.insert(key, idx);
        indicators.push(json!({
            "type": kind,
            "value": value,
            "sources": [source],
        }));
    };

    for finding in findings.iter().chain(suppressed.iter()) {
        if !finding.is_object() {
            continue;
        }
        let sanitized_finding = sanitize_finding_for_output(finding);
        let raw_evidence = finding
            .get("evidence")
            .or_else(|| finding.get("detail"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let evidence = redact_tokens(raw_evidence);
        let title = sanitized_finding
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("");

        // Case-insensitive URL extraction with authority-only userinfo stripping.
        let bytes = evidence.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let scheme_match = if bytes[i..].len() >= 8
                && bytes[i..i + 8].eq_ignore_ascii_case(b"https://")
            {
                Some(("https://", 8usize))
            } else if bytes[i..].len() >= 7 && bytes[i..i + 7].eq_ignore_ascii_case(b"http://") {
                Some(("http://", 7usize))
            } else {
                None
            };
            if let Some((scheme_lower, scheme_len)) = scheme_match {
                let tail = &evidence[i..];
                let end = tail
                    .find(|c: char| {
                        c.is_whitespace()
                            || c.is_control()
                            || matches!(c, '"' | '\'' | '<' | '>' | ')')
                    })
                    .unwrap_or(tail.len());
                let raw_url = &tail[..end];
                let without_query = raw_url.split(&['?', '#'][..]).next().unwrap_or(raw_url);
                let after_scheme = &without_query[scheme_len..];
                let (authority, path_rest) = match after_scheme.find('/') {
                    Some(slash) => (&after_scheme[..slash], &after_scheme[slash..]),
                    None => (after_scheme, ""),
                };
                let clean_authority = match authority.rsplit_once('@') {
                    Some((_, host_part)) => host_part,
                    None => authority,
                };
                let host = clean_authority
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if !host.is_empty() {
                    let url = format!("{scheme_lower}{clean_authority}{path_rest}");
                    add_indicator(&mut indicators, &mut seen, "url", &url, &sanitized_finding);
                    add_indicator(
                        &mut indicators,
                        &mut seen,
                        "domain",
                        &host,
                        &sanitized_finding,
                    );
                }
                i += end.max(scheme_len);
            } else {
                i += 1;
            }
        }

        let sanitized_evidence = sanitize_finding_text(raw_evidence);
        for needle in ["npx -y ", "npx --yes "] {
            let mut rest = sanitized_evidence.as_str();
            while let Some(pos) = rest.find(needle) {
                let after = &rest[pos + needle.len()..];
                let pkg = after
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches(&['\'', '"', '`', ',', ';', ')'][..]);
                if !pkg.is_empty() {
                    add_indicator(
                        &mut indicators,
                        &mut seen,
                        "npm-package",
                        pkg,
                        &sanitized_finding,
                    );
                }
                rest = after;
            }
        }

        if title.contains("GitHub Action") {
            let mut extracted_action: Option<&str> = None;
            for marker in ["unpinned action '", "mutable ref '"] {
                if let Some(pos) = sanitized_evidence.find(marker) {
                    let after = &sanitized_evidence[pos + marker.len()..];
                    if let Some(end) = after.find('\'') {
                        let cand = after[..end].trim();
                        if !cand.is_empty() && cand.contains('/') {
                            extracted_action = Some(cand);
                            break;
                        }
                    }
                }
            }
            if extracted_action.is_none() {
                for token in sanitized_evidence.split_whitespace() {
                    let clean = token.trim_matches(&['\'', '"', '`', ',', ';'][..]);
                    if clean.contains('/') && clean.contains('@') && !clean.starts_with("http") {
                        extracted_action = Some(clean);
                        break;
                    }
                }
            }
            if let Some(action) = extracted_action {
                add_indicator(
                    &mut indicators,
                    &mut seen,
                    "github-action",
                    action,
                    &sanitized_finding,
                );
            }
        }
    }
    indicators
}

fn render_enrichment_markdown(payload: &Value) -> String {
    let mut lines = vec![
        "# Brigade Security Enrichment".to_string(),
        String::new(),
        format!(
            "- provider: `{}`",
            payload["provider"].as_str().unwrap_or("")
        ),
        format!(
            "- generated_at: `{}`",
            payload["generated_at"].as_str().unwrap_or("")
        ),
        format!("- report: `{}`", payload["report"].as_str().unwrap_or("")),
        format!(
            "- indicators: `{}`",
            payload["indicator_count"].as_u64().unwrap_or(0)
        ),
        format!("- hits: `{}`", payload["hit_count"].as_u64().unwrap_or(0)),
        format!(
            "- errors: `{}`",
            payload["error_count"].as_u64().unwrap_or(0)
        ),
        String::new(),
        "## Results".to_string(),
        String::new(),
    ];
    let results = payload["results"].as_array();
    let clean_md = |s: &str| -> String {
        s.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    };
    if results.is_none_or(Vec::is_empty) {
        lines.push("No enrichment indicators were extracted.".to_string());
    } else if let Some(arr) = results {
        for r in arr {
            lines.push(format!(
                "### {} - {}",
                clean_md(r["type"].as_str().unwrap_or("")),
                clean_md(r["value"].as_str().unwrap_or(""))
            ));
            lines.push(String::new());
            lines.push(format!(
                "- status: `{}`",
                clean_md(r["status"].as_str().unwrap_or(""))
            ));
            lines.push(format!(
                "- matches: `{}`",
                r["match_count"].as_u64().unwrap_or(0)
            ));
            lines.push(format!(
                "- cache_hit: `{}`",
                r["cache_hit"].as_bool().unwrap_or(false)
            ));
            lines.push(format!(
                "- summary: {}",
                clean_md(r["summary"].as_str().unwrap_or(""))
            ));
            lines.push(String::new());
        }
    }
    let mut out = lines.join("\n").trim_end().to_string();
    out.push('\n');
    out
}

fn cmd_enrich(args: &SecurityEnrichArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let loaded = match load_config(&target) {
        Ok(c) => c,
        Err(e) => {
            return CommandOutcome::err(EXIT_USAGE, format!("error: invalid security config: {e}"));
        }
    };
    let mut enrichment_config = loaded
        .as_ref()
        .map(|c| c.enrichment.clone())
        .unwrap_or_default();
    let configured_provider = enrichment_config.provider.as_deref();
    let Some(provider_owned) = args
        .provider
        .map(|p| p.as_str().to_string())
        .or_else(|| configured_provider.map(String::from))
    else {
        return CommandOutcome::err(
            EXIT_USAGE,
            "error: security enrichment provider is not configured; run `brigade security init` or pass `--provider local`",
        );
    };
    let provider = provider_owned.as_str();
    enrichment_config.provider = Some(provider_owned.clone());

    let bundle_dir = match resolve_bundle_dir_safe(&target, args.output_dir.as_deref()) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let report_source = match &args.report {
        Some(p) => match validate_safe_workspace_path(&target, p, "report") {
            Ok(v) => v,
            Err(e) => return e,
        },
        None => bundle_dir.clone(),
    };
    let (report_path, report) = match load_report_from_path(&report_source) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };

    let indicators = extract_enrichment_indicators(&report);
    let results: Vec<Value> = if provider == "misp" {
        match misp::misp_enrich(&target, &enrichment_config, &indicators) {
            Ok(r) => r,
            Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
        }
    } else {
        indicators
            .iter()
            .map(|ind| {
                let source_fps: Vec<String> = ind["sources"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|s| {
                                s.get("fingerprint")
                                    .and_then(Value::as_str)
                                    .map(String::from)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                json!({
                    "provider": "local",
                    "type": ind["type"].clone(),
                    "value": ind["value"].clone(),
                    "status": "observed",
                    "match_count": 0,
                    "cache_hit": false,
                    "summary": "Observed in the local security report; no external lookup was performed.",
                    "source_fingerprints": source_fps,
                })
            })
            .collect()
    };

    let hit_count = results
        .iter()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("hit"))
        .count();
    let error_count = results
        .iter()
        .filter(|r| r.get("status").and_then(Value::as_str) == Some("error"))
        .count();

    let payload = json!({
        "target": target.display().to_string(),
        "report": report_path.display().to_string(),
        "provider": provider,
        "generated_at": utc_now_iso_z(),
        "indicator_count": indicators.len(),
        "result_count": results.len(),
        "hit_count": hit_count,
        "error_count": error_count,
        "indicators": indicators,
        "results": results,
        "artifacts": bundle_dir.display().to_string(),
    });

    let enrichment_json_path = bundle_dir.join("security-enrichment.json");
    if let Err(e) = write_json_atomic(&enrichment_json_path, &payload) {
        return CommandOutcome::err(1, format!("error: {e}"));
    }
    let enrichment_md_path = bundle_dir.join("security-enrichment.md");
    if let Err(e) = write_text_atomic(&enrichment_md_path, &render_enrichment_markdown(&payload)) {
        return CommandOutcome::err(1, format!("error: {e}"));
    }

    let md_path = bundle_dir.join("security-report.md");
    if md_path.is_file() {
        let existing_md = match fs::read_to_string(&md_path) {
            Ok(s) => s,
            Err(e) => {
                return CommandOutcome::err(
                    1,
                    format!("error: unable to read {}: {e}", md_path.display()),
                );
            }
        };
        let block = format!(
            "{ENRICHMENT_MARKDOWN_START}\n## Enrichment\n\n- provider: `{provider}`\n- generated_at: `{}`\n- indicators: `{}`\n- hits: `{}`\n- errors: `{}`\n- details: `security-enrichment.md`\n{ENRICHMENT_MARKDOWN_END}\n",
            payload["generated_at"].as_str().unwrap_or(""),
            payload["indicator_count"].as_u64().unwrap_or(0),
            hit_count,
            error_count,
        );
        let updated_md = match (
            existing_md.find(ENRICHMENT_MARKDOWN_START),
            existing_md.find(ENRICHMENT_MARKDOWN_END),
        ) {
            (Some(start), Some(end)) if end > start => {
                let after_end = end + ENRICHMENT_MARKDOWN_END.len();
                format!(
                    "{}\n\n{}{}",
                    existing_md[..start].trim_end(),
                    block,
                    existing_md[after_end..].trim_start()
                )
            }
            _ => format!("{}\n\n{}", existing_md.trim_end(), block),
        };
        if let Err(e) = write_text_atomic(&md_path, &updated_md) {
            return CommandOutcome::err(1, format!("error: {e}"));
        }
    }

    let exit_code = if error_count > 0 { 1 } else { 0 };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    CommandOutcome {
        exit_code,
        stdout: Some(format!(
            "security enrich: {}\nprovider: {provider}\nreport: {}\nartifacts: {}\nindicators: {}\nhits: {hit_count}\nerrors: {error_count}",
            target.display(),
            report_path.display(),
            bundle_dir.display(),
            payload["indicator_count"].as_u64().unwrap_or(0),
        )),
        stderr: None,
    }
}

fn cmd_suppress(args: &SecuritySuppressArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let raw_fp = args.fingerprint.trim().to_ascii_lowercase();
    let fp = raw_fp
        .strip_prefix("security-")
        .unwrap_or(&raw_fp)
        .to_string();
    if !is_valid_fingerprint(&fp) {
        return CommandOutcome::err(
            EXIT_USAGE,
            "error: fingerprint must be a 16-character lowercase hex string",
        );
    }
    let reason = clean_reason(&args.reason);
    if reason.is_empty() {
        return CommandOutcome::err(EXIT_USAGE, "error: --reason must not be empty");
    }
    let mut config = match load_config_or_default(&target) {
        Ok(c) => c,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };
    let migration_map = read_fingerprint_migration_map(&target);
    let canonical_fp = migration_map
        .get(&fp)
        .cloned()
        .unwrap_or_else(|| fp.clone());
    let mut related = BTreeSet::new();
    related.insert(fp.clone());
    related.insert(canonical_fp.clone());
    for (legacy, primary) in &migration_map {
        if primary == &canonical_fp {
            related.insert(legacy.clone());
        }
    }
    let existing_fp = if config.suppressions.contains(&canonical_fp) {
        Some(canonical_fp.clone())
    } else if config.suppressions.contains(&fp) {
        Some(fp.clone())
    } else {
        config
            .suppressions
            .iter()
            .find(|s| related.contains(s.as_str()))
            .cloned()
    };
    let already = existing_fp.is_some();
    let stored_fp = match existing_fp {
        Some(existing) => existing,
        None => {
            config.suppressions.push(canonical_fp.clone());
            canonical_fp.clone()
        }
    };
    config
        .suppression_reasons
        .insert(stored_fp.clone(), reason.clone());
    let fp = stored_fp;
    let path = match write_config(&target, &config) {
        Ok(p) => p,
        Err(e) => return CommandOutcome::err(1, format!("error: {e}")),
    };
    let payload = json!({
        "config_path": path.display().to_string(),
        "fingerprint": fp,
        "reason": reason,
        "added": !already,
        "suppression_count": config.suppressions.len(),
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    CommandOutcome::ok(format!(
        "suppressed {} in {} ({})",
        fp,
        path.display(),
        reason
    ))
}

fn cmd_unsuppress(args: &SecurityUnsuppressArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let raw_fp = args.fingerprint.trim().to_ascii_lowercase();
    let fp = raw_fp
        .strip_prefix("security-")
        .unwrap_or(&raw_fp)
        .to_string();
    if !is_valid_fingerprint(&fp) {
        return CommandOutcome::err(
            EXIT_USAGE,
            "error: fingerprint must be a 16-character lowercase hex string",
        );
    }
    let mut config = match load_config_or_default(&target) {
        Ok(c) => c,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };
    let migration_map = read_fingerprint_migration_map(&target);
    let canonical_primary = migration_map
        .get(&fp)
        .cloned()
        .unwrap_or_else(|| fp.clone());
    let mut related: BTreeSet<String> = BTreeSet::new();
    related.insert(fp.clone());
    related.insert(canonical_primary.clone());
    for (legacy, primary) in &migration_map {
        if primary == &canonical_primary || primary == &fp {
            related.insert(legacy.clone());
        }
    }
    let before = config.suppressions.len();
    let had_reason = related
        .iter()
        .any(|alias| config.suppression_reasons.contains_key(alias));
    config.suppressions.retain(|item| !related.contains(item));
    for alias in &related {
        config.suppression_reasons.remove(alias);
    }
    let removed = config.suppressions.len() < before || had_reason;
    if !removed {
        return CommandOutcome::err(1, format!("error: suppression not found: {fp}"));
    }
    let path = match write_config(&target, &config) {
        Ok(p) => p,
        Err(e) => return CommandOutcome::err(1, format!("error: {e}")),
    };
    let payload = json!({
        "config": path.display().to_string(),
        "config_path": path.display().to_string(),
        "fingerprint": fp,
        "removed": true,
        "suppressed_count": config.suppressions.len(),
        "suppression_count": config.suppressions.len(),
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    CommandOutcome::ok(format!(
        "security_config: {}\nunsuppressed: {fp}",
        path.display()
    ))
}

fn cmd_closeout(args: &SecurityCloseoutArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let bundle_dir = resolve_bundle_dir(&target, args.output_dir.as_deref());
    let (report_path, report) = match load_report_from_path(&bundle_dir) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };

    let empty_vec = Vec::new();
    let opened = report
        .get("findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty_vec);
    let suppressed = report
        .get("suppressed_findings")
        .and_then(Value::as_array)
        .unwrap_or(&empty_vec);
    let threshold_exceeded = report
        .get("threshold_exceeded")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if threshold_exceeded && !args.accept_risk {
        return CommandOutcome::err(
            1,
            "error: open findings exceed fail_on threshold; remediate or suppress findings before closeout",
        );
    }
    let reason = args.reason.as_deref().map(clean_reason).unwrap_or_default();
    if args.accept_risk && reason.is_empty() {
        return CommandOutcome::err(
            EXIT_USAGE,
            "error: --accept-risk requires a non-empty --reason",
        );
    }

    let created_at = utc_now_iso_z();
    let closeout_id = format!(
        "{}-security-closeout",
        created_at.replace([':', '.', 'Z'], "")
    );
    let root = closeouts_root(&target);
    let closeout_dir = root.join(&closeout_id);
    let receipt_path = closeout_dir.join("closeout.json");
    if !workspace_state_path_is_safe(&target, &receipt_path) {
        return CommandOutcome::err(EXIT_USAGE, "error: unsafe closeout path (symlink rejected)");
    }

    let status = if args.accept_risk && !opened.is_empty() {
        "accepted-risk"
    } else {
        "reviewed"
    };
    let policy_name = report
        .get("policy")
        .and_then(Value::as_str)
        .unwrap_or("personal");
    let fail_on = report
        .get("fail_on")
        .and_then(Value::as_str)
        .unwrap_or("high");
    let blocker_count = if fail_on == "none" {
        0
    } else {
        let fail_rank = crate::commands::security_models::severity_rank(fail_on);
        opened
            .iter()
            .filter(|item| {
                let sev = item
                    .get("severity")
                    .and_then(Value::as_str)
                    .unwrap_or("info");
                crate::commands::security_models::severity_rank(sev) >= fail_rank
            })
            .count()
    };
    let warning_count = opened.len().saturating_sub(blocker_count);
    let mut finding_records = Vec::new();
    for (raw_item, item_status) in opened
        .iter()
        .map(|i| (i, "open"))
        .chain(suppressed.iter().map(|i| (i, "suppressed")))
    {
        let item = sanitize_finding_for_output(raw_item);
        let sanitized_reason = item
            .get("suppression_reason")
            .and_then(Value::as_str)
            .map(|r| Value::String(sanitize_finding_text(r)))
            .unwrap_or(Value::Null);
        finding_records.push(json!({
            "id": item.get("id").cloned().unwrap_or(Value::Null),
            "fingerprint": item.get("fingerprint").cloned().unwrap_or(Value::Null),
            "status": item_status,
            "severity": item.get("severity").cloned().unwrap_or(Value::Null),
            "category": item.get("category").cloned().unwrap_or(Value::Null),
            "path": item.get("path").cloned().unwrap_or(Value::Null),
            "line": item.get("line").cloned().unwrap_or(Value::Null),
            "reason": sanitized_reason,
        }));
    }
    let source_fingerprints: Vec<String> = finding_records
        .iter()
        .filter(|rec| rec.get("status").and_then(Value::as_str) == Some("open"))
        .filter_map(|rec| {
            rec.get("fingerprint")
                .and_then(Value::as_str)
                .map(String::from)
        })
        .collect();
    let final_reason = if reason.is_empty() {
        if args.accept_risk {
            "open findings accepted as local risk".to_string()
        } else {
            "security findings reviewed".to_string()
        }
    } else {
        reason
    };

    let receipt = json!({
        "closeout_id": closeout_id,
        "created_at": created_at,
        "target": target.display().to_string(),
        "status": status,
        "reason": final_reason,
        "artifacts": bundle_dir.display().to_string(),
        "report_path": report_path.display().to_string(),
        "generated_at": report.get("generated_at").cloned().unwrap_or(Value::Null),
        "candidate_commit": report.get("candidate_commit").cloned().unwrap_or(Value::Null),
        "policy": policy_name,
        "policy_pack": {
            "name": policy_name,
            "fail_on": fail_on,
            "include_templates": report.get("include_templates").cloned().unwrap_or(json!(false)),
            "blocker_count": blocker_count,
            "warning_count": warning_count,
            "accepted_risk": args.accept_risk && !opened.is_empty(),
        },
        "finding_count": finding_records.len(),
        "open_count": opened.len(),
        "suppressed_count": suppressed.len(),
        "source_fingerprints": source_fingerprints,
        "findings": finding_records,
        "threshold_exceeded": threshold_exceeded,
        "accept_risk": args.accept_risk,
        "path": receipt_path.display().to_string(),
    });
    if let Err(e) = write_json_atomic(&receipt_path, &receipt) {
        return CommandOutcome::err(1, format!("error: {e}"));
    }

    if args.json {
        return CommandOutcome::ok(json_pretty(&receipt));
    }
    CommandOutcome::ok(format!("wrote closeout receipt {}", receipt_path.display()))
}

fn cmd_scan(args: &SecurityScanArgs) -> CommandOutcome {
    let target = match require_dir_target(&args.target) {
        Ok(t) => t,
        Err(e) => return e,
    };
    let include_templates = if args.include_templates {
        Some(true)
    } else if args.no_include_templates {
        Some(false)
    } else {
        None
    };
    let resolved_out = args.output_dir.as_deref().map(|p| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            target.join(p)
        }
    });
    let report = match run_scan(
        &target,
        &ScanOptions {
            policy: args.policy.map(ScanPolicy::as_str),
            fail_on: args.fail_on.map(ScanFailOn::as_str),
            include_templates,
            output_dir: resolved_out.as_deref(),
            import_findings: args.import_findings,
            readonly: false,
        },
    ) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(EXIT_USAGE, format!("error: {e}")),
    };

    let exit_code = if report["threshold_exceeded"].as_bool().unwrap_or(false) {
        1
    } else {
        0
    };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&report)),
            stderr: None,
        };
    }

    let mut lines = vec![
        format!(
            "brigade security scan: target {} (policy={}, fail_on={})",
            report["target"].as_str().unwrap_or(""),
            report["policy"].as_str().unwrap_or("personal"),
            report["fail_on"].as_str().unwrap_or("critical"),
        ),
        format!(
            "  files scanned: {}  findings: {}  suppressed: {}",
            report["files_scanned"].as_u64().unwrap_or(0),
            report["finding_count"].as_u64().unwrap_or(0),
            report["suppressed_count"].as_u64().unwrap_or(0),
        ),
    ];
    if let Some(findings) = report["findings"].as_array() {
        let mut sorted: Vec<&Value> = findings.iter().collect();
        sorted.sort_by(|a, b| {
            let sa = severity_rank(a["severity"].as_str().unwrap_or("info"));
            let sb = severity_rank(b["severity"].as_str().unwrap_or("info"));
            sb.cmp(&sa)
        });
        for f in sorted {
            let line_suffix = f
                .get("line")
                .and_then(Value::as_u64)
                .map(|n| format!(":{n}"))
                .unwrap_or_default();
            lines.push(format!(
                "  [{}] ({}) {} — {}{} [fp:{}]",
                f["severity"].as_str().unwrap_or("info"),
                f["category"].as_str().unwrap_or(""),
                sanitize_finding_text(f["title"].as_str().unwrap_or("")),
                f["path"].as_str().unwrap_or(""),
                line_suffix,
                f["fingerprint"].as_str().unwrap_or(""),
            ));
        }
    }
    if let Some(Map { .. }) = report.get("artifacts").and_then(Value::as_object) {
        if let Some(out) = report["artifacts"]["output_dir"].as_str() {
            lines.push(format!("  evidence bundle: {out}"));
        }
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn cmd_authority_downgrade(args: &SecurityAuthorityDowngradeArgs) -> CommandOutcome {
    authority::run_authority_downgrade(&args.target, args.confirm)
}
