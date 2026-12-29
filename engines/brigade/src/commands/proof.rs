//! `brigade proof ...` — run and gate proof-engineering checks (Kani and Lean 4).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::search::resolve_target_dir;
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

const PROOF_GATE_WORKFLOW_TEMPLATE: &str =
    include_str!("../../../../src/brigade/templates/proof/proof-gate.yml");

#[derive(Debug, Args)]
pub struct ProofArgs {
    #[command(subcommand)]
    pub command: ProofCommand,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ProofGateFormat {
    Text,
    Markdown,
}

#[derive(Debug, Args)]
pub struct ProofCheckArgs {
    /// Required target/harness id. Omit to check all targets.
    pub target_id: Option<String>,
    /// Repository/workspace path.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Git base ref for locked spec/config comparison.
    #[arg(long)]
    pub policy_base: Option<String>,
    /// Allow first-time policy bootstrap when base ref lacks .brigade/proof-policy.json.
    #[arg(long)]
    pub allow_bootstrap: bool,
    /// Explicitly allow intentional human re-pin of locked policy/spec/config files.
    #[arg(long)]
    pub allow_repin: bool,
    /// Per-target timeout in seconds.
    #[arg(long)]
    pub timeout: Option<i64>,
    /// Run clean build (cargo clean / lake clean) before checking.
    #[arg(long)]
    pub clean: bool,
    /// Append outcome signal for this skill/card id.
    #[arg(long)]
    pub capture: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProofGateArgs {
    /// Repository/workspace path.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Git base ref for locked spec/config comparison.
    #[arg(long)]
    pub policy_base: Option<String>,
    /// Allow first-time policy bootstrap when base ref lacks .brigade/proof-policy.json.
    #[arg(long)]
    pub allow_bootstrap: bool,
    /// Explicitly allow intentional human re-pin of locked policy/spec/config files.
    #[arg(long)]
    pub allow_repin: bool,
    /// Run checks for all required targets before gating.
    #[arg(long)]
    pub verify_fresh: bool,
    /// Allow a dirty worktree (local dry runs only).
    #[arg(long)]
    pub allow_dirty: bool,
    /// Output format.
    #[arg(long, value_enum, default_value_t = ProofGateFormat::Text)]
    pub format: ProofGateFormat,
    /// Atomically write the markdown trust summary to PATH (e.g. GITHUB_STEP_SUMMARY).
    #[arg(long)]
    pub summary_out: Option<PathBuf>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProofShowArgs {
    /// Run id, prefix, or 'latest'.
    #[arg(default_value = "latest")]
    pub run_id: String,
    /// Repository/workspace path.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProofRunsArgs {
    /// Repository/workspace path.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Maximum receipts to show.
    #[arg(long, default_value_t = 20)]
    pub limit: i64,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProofChallengeArgs {
    /// Required target id being challenged.
    pub target_id: String,
    /// Concise challenge summary / proposed spec issue.
    #[arg(long)]
    pub summary: String,
    /// Reproducible witness command (run with shell=False).
    #[arg(long)]
    pub witness_cmd: String,
    /// Repository/workspace path.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Witness command timeout in seconds.
    #[arg(long, default_value_t = 120)]
    pub timeout: i64,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProofDoctorArgs {
    /// Repository/workspace path.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Git base ref for locked spec/config comparison.
    #[arg(long)]
    pub policy_base: Option<String>,
    /// Validate first-time policy bootstrap when base ref lacks .brigade/proof-policy.json.
    #[arg(long)]
    pub allow_bootstrap: bool,
    /// Validate intentional human re-pin of locked policy/spec/config files.
    #[arg(long)]
    pub allow_repin: bool,
    /// Skip checker toolchain version probes (static toolchain check only).
    #[arg(long)]
    pub offline: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProofCiInitArgs {
    /// Repository/workspace path.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Workflow destination relative to target (default .github/workflows/proof-gate.yml).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Overwrite an existing workflow file.
    #[arg(long)]
    pub force: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ProofSanityArgs {
    /// Required target/harness id. Omit to check all targets.
    pub target_id: Option<String>,
    /// Repository/workspace path.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Override target.sanity.body_target for a single target run.
    #[arg(long, value_name = "REL_PATH::FN")]
    pub body_target: Option<String>,
    /// Per-command timeout in seconds.
    #[arg(long)]
    pub timeout: Option<i64>,
    /// Fail with SANITY_FAIL if body_target is missing for any target.
    #[arg(long)]
    pub strict: bool,
    /// Keep the isolated temp workspace and print its path to stderr.
    #[arg(long)]
    pub keep_temp: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum ProofCommand {
    /// Run one proof target (or all required targets) and write a receipt.
    Check(ProofCheckArgs),
    /// Fail closed unless every required harness has a fresh PROVED receipt.
    Gate(ProofGateArgs),
    /// Show one proof receipt.
    Show(ProofShowArgs),
    /// List local proof receipts.
    Runs(ProofRunsArgs),
    /// Record a SPEC_CHALLENGE receipt + handoff without editing locked harnesses.
    Challenge(ProofChallengeArgs),
    /// Check proof policy, locks, toolchain pins, and receipt freshness.
    Doctor(ProofDoctorArgs),
    /// Install the proof-gate GitHub Actions workflow template.
    #[command(name = "ci-init")]
    CiInit(ProofCiInitArgs),
    /// Run isolated reachability, false-control, and body-break sanity checks.
    Sanity(ProofSanityArgs),
    /// Unported `proof` subcommand.
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

pub fn dispatch(args: &ProofArgs) -> CommandOutcome {
    match &args.command {
        ProofCommand::Show(a) => cmd_show(a),
        ProofCommand::Runs(a) => cmd_runs(a),
        ProofCommand::CiInit(a) => cmd_ci_init(a),
        ProofCommand::Doctor(a) => cmd_doctor(a),
        ProofCommand::Check(_) => CommandOutcome::not_ported("proof check"),
        ProofCommand::Gate(_) => CommandOutcome::not_ported("proof gate"),
        ProofCommand::Challenge(_) => CommandOutcome::not_ported("proof challenge"),
        ProofCommand::Sanity(_) => CommandOutcome::not_ported("proof sanity"),
        ProofCommand::Unported(rest) => not_ported_subcommand("proof", rest),
    }
}

fn require_target_dir(raw: &Path) -> Result<PathBuf, CommandOutcome> {
    let resolved = resolve_target_dir(raw);
    if !resolved.is_dir() {
        return Err(CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", resolved.display()),
        ));
    }
    Ok(resolved)
}

fn runs_root(target: &Path) -> PathBuf {
    target.join(".brigade").join("proof").join("runs")
}

fn valid_run_id(run_id: &str) -> bool {
    if run_id.is_empty() || run_id.len() > 128 {
        return false;
    }
    let mut chars = run_id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn list_receipt_entries(target: &Path) -> Vec<(String, PathBuf, JsonValue)> {
    let root = runs_root(target);
    let Ok(read_dir) = std::fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for entry in read_dir.flatten() {
        let dir = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !valid_run_id(name) {
            continue;
        }
        let receipt_path = dir.join("receipt.json");
        let Ok(rmeta) = std::fs::symlink_metadata(&receipt_path) else {
            continue;
        };
        if rmeta.file_type().is_symlink() || !rmeta.is_file() {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&receipt_path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<JsonValue>(&raw) else {
            continue;
        };
        if val.is_object() {
            entries.push((name.to_string(), receipt_path, val));
        }
    }
    entries.sort_by(|a, b| {
        let ka =
            a.2.get("started_at")
                .and_then(JsonValue::as_str)
                .unwrap_or(&a.0);
        let kb =
            b.2.get("started_at")
                .and_then(JsonValue::as_str)
                .unwrap_or(&b.0);
        kb.cmp(ka).then_with(|| b.0.cmp(&a.0))
    });
    entries
}

fn format_list_or_none(val: Option<&JsonValue>) -> String {
    match val.and_then(JsonValue::as_array) {
        Some(arr) if !arr.is_empty() => serde_json::to_string(arr).unwrap_or_else(|_| "[]".into()),
        _ => "none".to_string(),
    }
}

fn assumption_summary(doc: &JsonValue) -> String {
    let checker = doc.get("checker").and_then(JsonValue::as_object);
    let checker_name = checker
        .and_then(|c| c.get("name"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let axioms = format_list_or_none(doc.get("observed_axioms"));
    let assumptions = format_list_or_none(doc.get("observed_assumptions"));
    let violations = format_list_or_none(doc.get("disallowed_flags"));
    let allowances = doc
        .get("applied_audit_allowances")
        .and_then(JsonValue::as_array)
        .filter(|a| !a.is_empty());

    let mut parts = if checker_name == "lean4" {
        let kr_status = checker
            .and_then(|c| c.get("kernel_recheck"))
            .and_then(JsonValue::as_object)
            .and_then(|k| k.get("status"))
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown");
        let disallowed_ax = format_list_or_none(doc.get("disallowed_axioms"));
        vec![
            format!("axioms={axioms}"),
            format!("assumptions={assumptions}"),
            format!("kernel_recheck={kr_status}"),
            format!("disallowed_axioms={disallowed_ax}"),
            format!("violations={violations}"),
        ]
    } else {
        let bounds = format_list_or_none(doc.get("observed_bounds"));
        let stubs = format_list_or_none(doc.get("observed_stubs"));
        let solver = checker
            .and_then(|c| c.get("solver"))
            .filter(|v| !v.is_null())
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "unknown".into()))
            .unwrap_or_else(|| "unknown".into());
        let unwinding = checker
            .and_then(|c| c.get("unwinding_assertions_enabled"))
            .map(|v| v.to_string())
            .unwrap_or_else(|| "None".into());
        let reach = checker
            .and_then(|c| c.get("assertion_reach_checks_enabled"))
            .map(|v| v.to_string())
            .unwrap_or_else(|| "None".into());
        vec![
            format!("bounds={bounds}"),
            format!("stubs={stubs}"),
            format!("assumptions={assumptions}"),
            format!("axioms={axioms}"),
            format!("solver={solver}"),
            format!("unwinding_assertions={unwinding}"),
            format!("reach_checks={reach}"),
            format!("violations={violations}"),
        ]
    };
    if let Some(arr) = allowances {
        parts.push(format!(
            "audit_allowances={}",
            serde_json::to_string(arr).unwrap_or_else(|_| "[]".into())
        ));
    }
    parts.join("; ")
}

fn cmd_runs(args: &ProofRunsArgs) -> CommandOutcome {
    let target = match require_target_dir(&args.target) {
        Ok(t) => t,
        Err(out) => return out,
    };
    if args.limit < 1 {
        return CommandOutcome::err(2, "error: --limit must be >= 1");
    }
    let entries = list_receipt_entries(&target);
    let rows: Vec<JsonValue> = entries
        .into_iter()
        .take(args.limit as usize)
        .map(|(dir_id, _path, doc)| {
            json!({
                "run_id": doc.get("run_id").cloned().unwrap_or_else(|| json!(dir_id)),
                "target_id": doc.get("target_id").cloned().unwrap_or(JsonValue::Null),
                "status": doc.get("status").cloned().unwrap_or(JsonValue::Null),
                "trust_boundary": doc.get("trust_boundary").cloned().unwrap_or(JsonValue::Null),
                "started_at": doc.get("started_at").cloned().unwrap_or(JsonValue::Null),
                "completed_at": doc.get("completed_at").cloned().unwrap_or(JsonValue::Null),
            })
        })
        .collect();
    if args.json {
        return CommandOutcome::ok(json_pretty(&json!({
            "target": target.display().to_string(),
            "runs": rows,
        })));
    }
    if rows.is_empty() {
        return CommandOutcome::ok("proof runs: none");
    }
    let lines: Vec<String> = rows
        .iter()
        .map(|row| {
            let run_id = row.get("run_id").and_then(JsonValue::as_str).unwrap_or("");
            let target_id = row
                .get("target_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("None");
            let status = row
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or("None");
            let boundary = row
                .get("trust_boundary")
                .and_then(JsonValue::as_str)
                .unwrap_or("None");
            format!("{run_id}  {target_id}  {status}  boundary={boundary}")
        })
        .collect();
    CommandOutcome::ok(lines.join("\n"))
}

fn cmd_show(args: &ProofShowArgs) -> CommandOutcome {
    let target = match require_target_dir(&args.target) {
        Ok(t) => t,
        Err(out) => return out,
    };
    let entries = list_receipt_entries(&target);
    let found = if args.run_id == "latest" {
        entries.into_iter().next()
    } else if let Some(exact) = entries.iter().position(|(id, _, _)| id == &args.run_id) {
        Some(entries.into_iter().nth(exact).unwrap())
    } else {
        let mut matches: Vec<_> = entries
            .into_iter()
            .filter(|(id, _, _)| id.starts_with(&args.run_id))
            .collect();
        if matches.len() == 1 {
            matches.pop()
        } else {
            None
        }
    };
    let Some((_run_id, receipt_path, payload)) = found else {
        return CommandOutcome::err(
            1,
            format!("error: proof receipt not found: {}", args.run_id),
        );
    };
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let rel = receipt_path
        .strip_prefix(&target)
        .unwrap_or(&receipt_path)
        .display();
    let lines = [
        format!(
            "proof run: {}",
            payload
                .get("run_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("None")
        ),
        format!(
            "TRUST BOUNDARY: {}",
            payload
                .get("trust_boundary")
                .and_then(JsonValue::as_str)
                .unwrap_or("None")
        ),
        format!("ASSUMPTIONS: {}", assumption_summary(&payload)),
        format!(
            "STATUS: {}",
            payload
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or("None")
        ),
        format!(
            "target: {}",
            payload
                .get("target_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("None")
        ),
        format!(
            "harness_result: {}",
            payload
                .get("harness_result")
                .and_then(JsonValue::as_str)
                .unwrap_or("None")
        ),
        format!("receipt: {rel}"),
    ];
    CommandOutcome::ok(lines.join("\n"))
}

fn cmd_ci_init(args: &ProofCiInitArgs) -> CommandOutcome {
    let target = match require_target_dir(&args.target) {
        Ok(t) => t,
        Err(out) => return out,
    };
    let destination = match &args.out {
        None => target
            .join(".github")
            .join("workflows")
            .join("proof-gate.yml"),
        Some(raw) => {
            let expanded = expand_user(raw);
            if expanded.is_absolute() {
                expanded
            } else {
                target.join(expanded)
            }
        }
    };
    // Reject path traversal outside target.
    let mut normalized = PathBuf::new();
    for comp in destination.components() {
        match comp {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::CurDir => {}
            other => normalized.push(other),
        }
    }
    if !normalized.starts_with(&target) {
        return CommandOutcome::err(
            2,
            format!(
                "error: workflow destination must be inside target: {}",
                normalized.display()
            ),
        );
    }
    let rel_dest = match normalized.strip_prefix(&target) {
        Ok(r) => r,
        Err(_) => {
            return CommandOutcome::err(
                2,
                format!(
                    "error: workflow destination must be inside target: {}",
                    normalized.display()
                ),
            );
        }
    };
    let mut cur = target.clone();
    for comp in rel_dest.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return CommandOutcome::err(
                    2,
                    format!(
                        "error: refusing to write through symlink: {}",
                        cur.display()
                    ),
                );
            }
        }
    }

    let existed = normalized.exists();
    if existed && !args.force {
        let result = json!({
            "path": normalized.display().to_string(),
            "status": "exists",
            "written": false,
        });
        if args.json {
            return CommandOutcome {
                exit_code: 1,
                stdout: Some(json_pretty(&result)),
                stderr: None,
            };
        }
        let shown = normalized.strip_prefix(&target).unwrap_or(&normalized);
        return CommandOutcome::err(
            1,
            format!("error: workflow already exists: {}", shown.display()),
        );
    }

    if let Some(parent) = normalized.parent() {
        if let Err(err) = std::fs::create_dir_all(parent) {
            return CommandOutcome::err(
                2,
                format!("error: failed to create {}: {err}", parent.display()),
            );
        }
    }
    let normalized_text = PROOF_GATE_WORKFLOW_TEMPLATE
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let final_text = if normalized_text.ends_with('\n') {
        normalized_text
    } else {
        format!("{normalized_text}\n")
    };
    if let Err(err) = std::fs::write(&normalized, final_text) {
        return CommandOutcome::err(
            2,
            format!("error: failed to write {}: {err}", normalized.display()),
        );
    }
    let status = if existed { "overwritten" } else { "created" };
    let result = json!({
        "path": normalized.display().to_string(),
        "status": status,
        "written": true,
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&result));
    }
    let shown = normalized.strip_prefix(&target).unwrap_or(&normalized);
    CommandOutcome::ok(format!("workflow: {} ({status})", shown.display()))
}

fn cmd_doctor(args: &ProofDoctorArgs) -> CommandOutcome {
    if args.allow_bootstrap && args.allow_repin {
        return CommandOutcome::err(
            2,
            "error: --allow-bootstrap and --allow-repin are mutually exclusive",
        );
    }
    if let Some(ref explicit) = args.policy_base {
        if explicit.starts_with('-') {
            return CommandOutcome::err(
                2,
                format!("error: --policy-base must not start with '-': {explicit}"),
            );
        }
    }
    CommandOutcome::not_ported("proof doctor")
}
