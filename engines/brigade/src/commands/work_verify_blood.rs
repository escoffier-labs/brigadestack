//! `brigade work verify blood` CLI wiring over `brigade-verify-engine::blood`.
//!
//! Provides a bounded entry point for Blood (v0.0.19 pre-alpha) test
//! discovery, TIA planning, and fail-closed test execution without changing
//! existing Python/JS/Rust/Go `work verify` policy or receipt semantics.

use std::fs;
use std::path::{Path, PathBuf};

use brigade_verify_engine::{
    BloodEngine, BloodPlanRequest, BloodRunOptions, CanaryConfig, DEFAULT_COMMAND_TIMEOUT_SECS,
    Plan, VerdictKind, discover_blood_tests, plan_blood, run_blood_tests,
};
use clap::{Args, Subcommand};

use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty};

#[derive(Debug, Args)]
pub struct WorkVerifyBloodArgs {
    #[command(subcommand)]
    pub action: WorkVerifyBloodAction,
}

#[derive(Debug, Subcommand)]
pub enum WorkVerifyBloodAction {
    /// Discover Blood test files and canonical nodeids in the repository.
    Discover {
        /// Repository root to inspect.
        #[arg(short = 't', long, default_value = ".")]
        target: PathBuf,
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Compute a language-isolated Blood TIA plan from changed files and
    /// optional code-graph `affected` JSON.
    Plan {
        /// Repository root to inspect.
        #[arg(short = 't', long, default_value = ".")]
        target: PathBuf,
        /// Changed repository-relative file path. Repeatable.
        #[arg(long = "changed")]
        changed: Vec<String>,
        /// Optional path to `brigade-code-graph affected --json` output.
        #[arg(long)]
        static_affected: Option<PathBuf>,
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Execute Blood tests with explicit argv, scrubbed env, disposable
    /// `--db`, timeout, and fail-closed RFC 3.3 evaluation.
    Run {
        /// Repository root to execute from.
        #[arg(short = 't', long, default_value = ".")]
        target: PathBuf,
        /// Path or program name of the `blood` binary.
        #[arg(long, default_value = "blood")]
        blood_bin: PathBuf,
        /// Blood test execution engine: auto, vm, or native.
        #[arg(long, default_value = "auto", value_parser = clap::builder::PossibleValuesParser::new(["auto", "vm", "native"]))]
        engine: String,
        /// Repo-relative `.blood` target file path. Repeatable.
        #[arg(long = "file")]
        files: Vec<String>,
        /// Selected Blood nodeid (`<file>::<name>` or `<file>`). Repeatable.
        #[arg(long = "nodeid")]
        nodeids: Vec<String>,
        /// Optional Blood plan JSON file (output of `blood plan`).
        #[arg(long)]
        plan: Option<PathBuf>,
        /// Optional path to write emitted RFC 3.3 JSONL events.
        #[arg(long)]
        events_out: Option<PathBuf>,
        /// Timeout in seconds (must be positive).
        #[arg(long, default_value_t = DEFAULT_COMMAND_TIMEOUT_SECS)]
        timeout_s: u64,
        /// Optional explicit Clang binary path forwarded as BLOOD_CC.
        #[arg(long)]
        blood_cc: Option<PathBuf>,
        /// Print machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
}

pub fn dispatch(args: &WorkVerifyBloodArgs) -> CommandOutcome {
    match &args.action {
        WorkVerifyBloodAction::Discover { target, json } => run_discover(target, *json),
        WorkVerifyBloodAction::Plan {
            target,
            changed,
            static_affected,
            json,
        } => run_plan(target, changed, static_affected.as_deref(), *json),
        WorkVerifyBloodAction::Run {
            target,
            blood_bin,
            engine,
            files,
            nodeids,
            plan,
            events_out,
            timeout_s,
            blood_cc,
            json,
        } => run_execute(
            target,
            blood_bin,
            engine,
            files,
            nodeids,
            plan.as_deref(),
            events_out.as_deref(),
            *timeout_s,
            blood_cc.as_deref(),
            *json,
        ),
    }
}

fn resolve_target(target: &Path) -> PathBuf {
    let expanded = expand_user(target);
    if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&expanded))
            .unwrap_or(expanded)
    }
}

fn run_discover(target: &Path, json: bool) -> CommandOutcome {
    let root = resolve_target(target);
    let discovery = match discover_blood_tests(&root) {
        Ok(d) => d,
        Err(e) => return CommandOutcome::err(1, format!("blood discover failed: {e}")),
    };
    if json {
        let val = match serde_json::to_value(&discovery) {
            Ok(v) => v,
            Err(e) => return CommandOutcome::err(1, format!("serializing blood discovery: {e}")),
        };
        return CommandOutcome::ok(json_pretty(&val));
    }
    let mut lines = vec![format!(
        "Blood test files: {}, nodeids: {}",
        discovery.test_files.len(),
        discovery.known_nodeids.len()
    )];
    for n in &discovery.known_nodeids {
        lines.push(format!("  {n}"));
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn read_affected_report(path: &Path) -> Result<(Vec<String>, Vec<String>, bool), String> {
    let text = fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let val: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("parsing {}: {e}", path.display()))?;
    let tests = val
        .get("affected_tests")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("{}: expected an \"affected_tests\" array", path.display()))?;
    let mut affected = Vec::new();
    for entry in tests {
        let fp = entry
            .get("file_path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                format!(
                    "{}: affected_tests entry without a file_path string",
                    path.display()
                )
            })?;
        affected.push(fp.to_string());
    }
    let missing = match val.get("missing_files") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(serde_json::Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    format!("{}: missing_files[{idx}] must be a string", path.display())
                })?;
                out.push(s.to_string());
            }
            out
        }
        Some(_) => {
            return Err(format!(
                "{}: \"missing_files\" must be an array",
                path.display()
            ));
        }
    };
    let truncated = match val.get("truncated") {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(_) => {
            return Err(format!(
                "{}: \"truncated\" must be a boolean",
                path.display()
            ));
        }
    };
    Ok((affected, missing, truncated))
}

fn run_plan(
    target: &Path,
    changed: &[String],
    static_affected: Option<&Path>,
    json: bool,
) -> CommandOutcome {
    let root = resolve_target(target);
    let (affected_files, missing_files, truncated) = match static_affected {
        Some(p) => match read_affected_report(p) {
            Ok(triple) => triple,
            Err(e) => return CommandOutcome::err(1, e),
        },
        None => (Vec::new(), Vec::new(), false),
    };
    let req = BloodPlanRequest {
        root,
        changed_files: changed.to_vec(),
        static_affected_files: affected_files,
        // `work verify blood --static-affected` is the legacy file-level
        // triple reader; the richer fallback/gap fields are supplied by the
        // standalone `brigade-verify blood plan` CLI path.
        static_file_level_fallbacks: Vec::new(),
        static_affected_gaps: Vec::new(),
        has_static_affected_report: static_affected.is_some(),
        code_graph_missing_files: missing_files,
        code_graph_truncated: truncated,
        dynamic_edges: Vec::new(),
        static_edges: Vec::new(),
        ownership: Vec::new(),
        known_nodeids: Vec::new(),
        canary: CanaryConfig { bps: 0, seed: None },
    };
    let report = match plan_blood(&req) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(1, format!("blood plan failed: {e}")),
    };
    if json {
        let val = match serde_json::to_value(&report) {
            Ok(v) => v,
            Err(e) => return CommandOutcome::err(1, format!("serializing blood plan: {e}")),
        };
        return CommandOutcome::ok(json_pretty(&val));
    }
    let mut lines = vec![format!(
        "Blood TIA plan: {} selected nodeid(s), {} target file(s), {} gap(s)",
        report.plan.selected.len(),
        report.selected_files.len(),
        report.gaps.len()
    )];
    for s in &report.plan.selected {
        lines.push(format!("  {} ({:?})", s.nodeid, s.sources));
    }
    for g in &report.gaps {
        lines.push(format!("  gap: {g}"));
    }
    CommandOutcome::ok(lines.join("\n"))
}

#[allow(clippy::too_many_arguments)]
fn run_execute(
    target: &Path,
    blood_bin: &Path,
    engine: &str,
    files: &[String],
    nodeids: &[String],
    plan_path: Option<&Path>,
    events_out: Option<&Path>,
    timeout_s: u64,
    blood_cc: Option<&Path>,
    json: bool,
) -> CommandOutcome {
    let root = resolve_target(target);
    let parsed_engine = match engine {
        "auto" => BloodEngine::Auto,
        "vm" => BloodEngine::Vm,
        "native" => BloodEngine::Native,
        other => return CommandOutcome::err(1, format!("unknown --engine {other:?}")),
    };
    let mut opts = BloodRunOptions::new(root);
    opts.blood_bin = blood_bin.to_path_buf();
    opts.engine = parsed_engine;
    opts.targets = files.to_vec();
    opts.nodeids = nodeids.to_vec();
    opts.events_out = events_out.map(Path::to_path_buf);
    opts.timeout_s = timeout_s;
    opts.blood_cc = blood_cc.map(Path::to_path_buf);

    if let Some(p) = plan_path {
        let text = match fs::read_to_string(p) {
            Ok(t) => t,
            Err(e) => return CommandOutcome::err(1, format!("reading {}: {e}", p.display())),
        };
        let val: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => return CommandOutcome::err(1, format!("parsing {}: {e}", p.display())),
        };
        let loaded_plan: Plan = if val.get("plan").is_some() {
            match serde_json::from_value(val["plan"].clone()) {
                Ok(pl) => pl,
                Err(e) => {
                    return CommandOutcome::err(
                        1,
                        format!("decoding plan in {}: {e}", p.display()),
                    );
                }
            }
        } else {
            match serde_json::from_value(val) {
                Ok(pl) => pl,
                Err(e) => {
                    return CommandOutcome::err(
                        1,
                        format!("decoding plan in {}: {e}", p.display()),
                    );
                }
            }
        };
        if opts.nodeids.is_empty() && opts.targets.is_empty() {
            opts.nodeids = loaded_plan
                .selected
                .iter()
                .map(|s| s.nodeid.clone())
                .collect();
        }
        opts.plan = Some(loaded_plan);
    }

    let report = match run_blood_tests(&opts) {
        Ok(r) => r,
        Err(e) => return CommandOutcome::err(1, format!("blood run failed: {e}")),
    };

    let exit_code = match report.verdict.verdict {
        VerdictKind::Pass => 0,
        VerdictKind::Fail => 4,
        VerdictKind::Indeterminate => 5,
    };

    let rendered = if json {
        let val = match serde_json::to_value(&report) {
            Ok(v) => v,
            Err(e) => return CommandOutcome::err(1, format!("serializing blood run report: {e}")),
        };
        json_pretty(&val)
    } else {
        let mut lines = vec![format!(
            "Blood verify verdict: {} (status={:?}, events={}, duration={}ms)",
            report.verdict.verdict.label(),
            report.status,
            report.event_count,
            report.duration_ms
        )];
        for reason in &report.verdict.reasons {
            lines.push(format!("  reason: {reason}"));
        }
        if let Some(err) = &report.error {
            lines.push(format!("  error: {err}"));
        }
        lines.join("\n")
    };

    if exit_code == 0 {
        CommandOutcome::ok(rendered)
    } else {
        CommandOutcome {
            exit_code,
            stdout: Some(rendered),
            stderr: None,
        }
    }
}
