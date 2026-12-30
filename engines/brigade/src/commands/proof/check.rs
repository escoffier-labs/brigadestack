//! `brigade proof check`: run targets under policy and write sealed receipts.

use std::path::{Path, PathBuf};

use brigade_memory::pytime::utc_now_iso_z;
use brigade_work::outcome::{OutcomeRecord, append_records};
use brigade_work::workspace::Workspace;
use serde_json::{Value as JsonValue, json};

use super::adapter::CheckResult;
use super::lock::{self, LockCheck, LockFlags, Mode};
use super::policy::{self, CheckerName, Policy, Target};
use super::receipt::{self, Envelope, Payload};
use super::summary::truthy;
use super::util::{Report, py_str, random_hex6, rel_posix, repr, run_stamp, timestamp_micros};
use super::{ProofCheckArgs, kani, lean4, require_target_dir};
use crate::CommandOutcome;
use crate::commands::json_pretty;

/// One-line evidence summary. `build_order` renders a receipt that was just
/// built, whose dicts Python prints in construction order.
pub(super) fn assumption_summary(doc: &Payload, build_order: bool) -> String {
    let or_text = |value: Option<&JsonValue>, fallback: &str| match value {
        Some(value) if truthy(Some(value)) => repr(value, build_order),
        _ => fallback.to_string(),
    };
    let list = |key: &str| or_text(doc.get(key), "none");
    let empty = Payload::new();
    let checker = doc
        .get("checker")
        .and_then(JsonValue::as_object)
        .unwrap_or(&empty);
    let mut parts = if checker.get("name").and_then(JsonValue::as_str) == Some("lean4") {
        let recheck = checker.get("kernel_recheck").and_then(JsonValue::as_object);
        let status = recheck.map_or_else(|| "unknown".into(), |map| py_str(map.get("status")));
        vec![
            format!("axioms={}", list("observed_axioms")),
            format!("assumptions={}", list("observed_assumptions")),
            format!("kernel_recheck={status}"),
            format!("disallowed_axioms={}", list("disallowed_axioms")),
            format!("violations={}", list("disallowed_flags")),
        ]
    } else {
        let solver = checker.get("solver").filter(|solver| solver.is_object());
        vec![
            format!("bounds={}", list("observed_bounds")),
            format!("stubs={}", list("observed_stubs")),
            format!("assumptions={}", list("observed_assumptions")),
            format!("axioms={}", list("observed_axioms")),
            format!("solver={}", or_text(solver, "unknown")),
            format!(
                "unwinding_assertions={}",
                py_str(checker.get("unwinding_assertions_enabled"))
            ),
            format!(
                "reach_checks={}",
                py_str(checker.get("assertion_reach_checks_enabled"))
            ),
            format!("violations={}", list("disallowed_flags")),
        ]
    };
    if truthy(doc.get("applied_audit_allowances")) {
        parts.push(format!(
            "audit_allowances={}",
            list("applied_audit_allowances")
        ));
    }
    parts.join("; ")
}

pub(super) fn banner(doc: &Payload, build_order: bool, report: &mut Report) {
    report.out(format!(
        "TRUST BOUNDARY: {}",
        doc.get("trust_boundary")
            .map_or_else(|| "bounded_code".into(), |value| py_str(Some(value)))
    ));
    report.out(format!(
        "ASSUMPTIONS: {}",
        assumption_summary(doc, build_order)
    ));
    report.out(format!("STATUS: {}", py_str(doc.get("status"))));
}

/// The policy targets a command covers: one by id, or all of them.
pub(super) fn select_targets<'a>(
    policy: &'a Policy,
    id: Option<&str>,
) -> Result<Vec<&'a Target>, String> {
    let targets = match id.filter(|id| !id.is_empty()) {
        Some(id) => vec![policy.target(id)?],
        None => policy.targets.iter().collect(),
    };
    if targets.is_empty() {
        return Err("policy has no required_targets".into());
    }
    Ok(targets)
}

pub(super) struct RunOptions<'a> {
    pub timeout: Option<i64>,
    pub clean: bool,
    pub policy_base: Option<&'a str>,
    pub flags: LockFlags,
}

fn check_lock(root: &Path, policy: &Policy, options: &RunOptions) -> Result<LockCheck, String> {
    let base = lock::resolve_base(root, options.policy_base)?;
    lock::check(root, policy, &base, options.flags)
}

fn repro_command(target: &Target, options: &RunOptions) -> Vec<String> {
    let mut command = ["brigade", "proof", "check", &target.id, "--target", "."]
        .map(String::from)
        .to_vec();
    if let Some(base) = options.policy_base.filter(|base| !base.is_empty()) {
        command.extend(["--policy-base".to_string(), base.to_string()]);
    }
    if options.flags.allow_bootstrap {
        command.push("--allow-bootstrap".into());
    } else if options.flags.allow_repin {
        command.push("--allow-repin".into());
    }
    command
}

fn append_violations(payload: &mut Payload, key: &str, extra: Vec<String>) -> bool {
    let list = payload.entry(key).or_insert_with(|| json!([]));
    if let Some(list) = list.as_array_mut() {
        list.extend(extra.into_iter().map(JsonValue::String));
    }
    truthy(Some(list))
}

/// Run one target and write its receipt. The run is proved only when the
/// returned receipt has status `PROVED`.
pub(super) fn run_target(
    root: &Path,
    policy: &Policy,
    target: &Target,
    options: &RunOptions,
) -> Result<(Payload, PathBuf), String> {
    let started_at = timestamp_micros();
    let checker = policy.checker.name;
    let run_id = format!(
        "{}-proof-{}-{}",
        run_stamp(),
        checker.as_str(),
        random_hex6()?
    );
    let run_dir = receipt::run_dir(root, &run_id);
    std::fs::create_dir_all(&run_dir)
        .map_err(|err| super::util::os_error(&err, &run_dir.display().to_string()))?;
    let digests_before = policy::digests(root, policy)?;
    let git_before = policy::git_identity(root);
    let timeout = options.timeout.unwrap_or(policy.timeout_seconds);
    let CheckResult {
        mut status,
        fields: mut payload,
        ..
    } = match checker {
        CheckerName::Kani => {
            let runner = kani::runner();
            kani::check_target(
                root,
                policy,
                target,
                timeout,
                options.clean,
                &runner,
                &run_dir,
            )?
        }
        CheckerName::Lean4 => {
            let runner = lean4::runner();
            lean4::check_target(
                root,
                policy,
                target,
                timeout,
                options.clean,
                &runner,
                &run_dir,
            )?
        }
    };
    let (mut spec, mut build_config, mut policy_issues) = (Vec::new(), Vec::new(), Vec::new());
    match check_lock(root, policy, options) {
        Ok(lock) => {
            if lock.mode != Mode::Strict {
                payload.insert(lock.mode.as_str().into(), json!(true));
                payload.insert("lock_mode".into(), json!(lock.mode.as_str()));
                if !lock.changed.is_empty() {
                    payload.insert("changed_locked_files".into(), lock.changed_json());
                }
            }
            (spec, build_config, policy_issues) = (lock.spec, lock.build_config, lock.policy);
        }
        Err(err) => policy_issues.push(format!("lock_check_failed: {err}")),
    }
    policy_issues.extend(lock::coverage_violations(root, policy));
    for (key, value) in [
        ("started_at", json!(started_at)),
        ("completed_at", json!(timestamp_micros())),
        ("package", json!(target.package)),
        ("trust_boundary", json!(policy.trust_boundary)),
        ("trust_boundary_note", json!(policy.trust_boundary_note)),
        ("repro_cmd", json!(repro_command(target, options))),
    ] {
        payload.insert(key.into(), value);
    }
    if checker == CheckerName::Kani {
        payload.insert("harness".into(), json!(target.harness));
    }
    let digests = policy::digests(root, policy)?;
    let git = policy::git_identity(root);
    if !policy::same_tree(&git_before, &git, &digests_before, &digests) {
        policy_issues.push("tree_changed_during_check".into());
    }
    let mut violated = append_violations(&mut payload, "spec_lock_violations", spec);
    violated |= append_violations(&mut payload, "build_config_violations", build_config);
    violated |= append_violations(&mut payload, "policy_violations", policy_issues);
    if violated {
        status = "POLICY_VIOLATION";
    }
    let doc = receipt::build(
        payload,
        Envelope {
            run_id: &run_id,
            target_id: &target.id,
            status,
            digests,
            git,
        },
    )?;
    let path = receipt::write(root, &doc)?;
    Ok((doc, path))
}

pub(super) fn is_proved(doc: &Payload) -> bool {
    doc.get("status").and_then(JsonValue::as_str) == Some("PROVED")
}

fn capture_outcome(
    root: &Path,
    artifact_id: &str,
    doc: &Payload,
    receipt: &str,
) -> Result<(), String> {
    let workspace = Workspace::open(root).map_err(|err| err.message)?;
    let record = OutcomeRecord {
        artifact_id: artifact_id.to_string(),
        artifact_kind: "skill".into(),
        task_id: py_str(doc.get("target_id")),
        source: "proof".into(),
        signal_value: if is_proved(doc) { 1 } else { -1 },
        evidence_ref: receipt.to_string(),
        ts: utc_now_iso_z(),
        ..OutcomeRecord::default()
    };
    append_records(&workspace, &[record])
        .map(|_| ())
        .map_err(|err| err.message)
}

fn view(doc: &Payload, receipt: &str) -> JsonValue {
    let mut view = json!({"receipt": receipt, "applied_audit_allowances": []});
    for key in [
        "run_id",
        "target_id",
        "status",
        "harness_result",
        "trust_boundary",
        "observed_bounds",
        "observed_stubs",
        "observed_assumptions",
        "observed_axioms",
        "policy_violations",
    ] {
        view[key] = doc.get(key).cloned().unwrap_or_default();
    }
    for key in [
        "applied_audit_allowances",
        "bootstrap",
        "repin",
        "lock_mode",
    ] {
        if let Some(value) = doc.get(key) {
            view[key] = value.clone();
        }
    }
    view
}

fn print_run(doc: &Payload, receipt: &str, report: &mut Report) {
    banner(doc, true, report);
    if truthy(doc.get("bootstrap")) {
        report.out("lock_mode: bootstrap");
    } else if truthy(doc.get("repin")) {
        report.out("lock_mode: repin (human review required)");
    }
    report.out(format!("proof run: {}", py_str(doc.get("run_id"))));
    let label = doc
        .get("harness")
        .filter(|value| truthy(Some(value)))
        .or(doc.get("module"));
    report.out(format!(
        "target: {} ({})",
        py_str(doc.get("target_id")),
        py_str(label)
    ));
    report.out(format!("receipt: {receipt}"));
    let items = |key: &str| doc.get(key).and_then(JsonValue::as_array);
    if let Some(failed) = items("failed_checks").filter(|failed| !failed.is_empty()) {
        report.out(format!("failed checks: {}", failed.len()));
    }
    for key in [
        "spec_lock_violations",
        "build_config_violations",
        "policy_violations",
    ] {
        for violation in items(key).into_iter().flatten() {
            report.out(format!("violation: {}", py_str(Some(violation))));
        }
    }
}

pub(super) fn run(args: &ProofCheckArgs) -> CommandOutcome {
    let root = match require_target_dir(&args.target) {
        Ok(root) => root,
        Err(outcome) => return outcome,
    };
    let mut report = Report::default();
    if args.allow_bootstrap && args.allow_repin {
        return report.fail("--allow-bootstrap and --allow-repin are mutually exclusive");
    }
    let policy = match policy::load(&root) {
        Ok(policy) => policy,
        Err(err) => return report.fail(&err),
    };
    if args.timeout.is_some_and(|timeout| timeout < 1) {
        return report.fail("--timeout must be >= 1");
    }
    let targets = match select_targets(&policy, args.target_id.as_deref()) {
        Ok(targets) => targets,
        Err(err) => return report.fail(&err),
    };
    let options = RunOptions {
        timeout: args.timeout,
        clean: args.clean,
        policy_base: args.policy_base.as_deref(),
        flags: LockFlags {
            allow_bootstrap: args.allow_bootstrap,
            allow_repin: args.allow_repin,
        },
    };
    let mut results = Vec::new();
    let mut exit_code = 0;
    for target in targets {
        let (doc, path) = match run_target(&root, &policy, target, &options) {
            Ok(done) => done,
            Err(err) => return report.fail(&err),
        };
        let receipt = rel_posix(&path, &root);
        if !is_proved(&doc) {
            exit_code = 1;
        }
        if let Some(artifact) = args.capture.as_deref().filter(|id| !id.is_empty()) {
            if let Err(err) = capture_outcome(&root, artifact, &doc, &receipt) {
                report.err(format!("warning: outcome capture failed: {err}"));
            }
        }
        if args.json {
            results.push(view(&doc, &receipt));
        } else {
            print_run(&doc, &receipt, &mut report);
        }
    }
    if args.json {
        report.out(json_pretty(&json!({
            "target": root.display().to_string(),
            "results": results,
        })));
    }
    report.finish(exit_code)
}
