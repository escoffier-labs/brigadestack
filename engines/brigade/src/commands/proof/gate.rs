//! `brigade proof gate`: fail closed unless every target has a fresh proof.

use std::path::Path;

use serde_json::{Value as JsonValue, json};

use super::check::{RunOptions, assumption_summary, is_proved, run_target};
use super::lock::{self, LockCheck, LockFlags, Mode};
use super::policy::{self, CheckerName, POLICY_PATH_REL, Policy, Target};
use super::receipt::{self, Payload};
use super::util::{Report, py_str};
use super::{ProofGateArgs, ProofGateFormat, require_target_dir, summary};
use crate::CommandOutcome;
use crate::commands::json_pretty;

/// True when the policy needs a kernel recheck that the receipt did not pass.
pub(super) fn recheck_missing(policy: &Policy, payload: &Payload) -> bool {
    let checker = &policy.checker;
    let status = payload
        .get("checker")
        .and_then(|checker| checker.get("kernel_recheck"))
        .and_then(|recheck| recheck.get("status"));
    checker.name == CheckerName::Lean4 && checker.recheck_required && status != Some(&json!("pass"))
}

fn judge_target(
    root: &Path,
    policy: &Policy,
    target: &Target,
    digests: &JsonValue,
    git: &JsonValue,
    failures: &mut Vec<String>,
) -> JsonValue {
    let id = &target.id;
    let absent = |status: &str| json!({"target_id": id, "status": status, "fresh": false, "harness_result": null});
    let payload = match receipt::latest(root, id) {
        Ok(Some(payload)) => payload,
        Ok(None) => {
            failures.push(format!("missing_receipt: {id}"));
            return absent("MISSING");
        }
        Err(err) => {
            failures.push(format!("receipt_invalid: {id}: {err}"));
            return absent("INVALID");
        }
    };
    let get = |key: &str| payload.get(key).cloned().unwrap_or_default();
    let status = py_str(payload.get("status"));
    if status == "SPEC_CHALLENGE" {
        failures.push(format!(
            "spec_challenge: {id} is in SPEC_CHALLENGE; human must review and re-pin the harness/policy"
        ));
    } else if !is_proved(&payload) {
        failures.push(format!("not_proved: {id} status={status}"));
    }
    let stale = receipt::stale_fields(root, &payload, digests, git);
    if !stale.is_empty() {
        failures.push(format!("stale_receipt: {id}: {}", stale.join(", ")));
    }
    let cache_mode = get("cache_mode");
    if policy.clean_build_for_gate && cache_mode != "clean" {
        failures.push(format!(
            "clean_build_required: {id} receipt cache_mode={}",
            py_str(Some(&cache_mode))
        ));
    }
    if recheck_missing(policy, &payload) {
        failures.push(format!("kernel_recheck_required: {id}"));
    }
    let list = |key: &str| {
        let value = get(key);
        if value.is_null() { json!([]) } else { value }
    };
    let checker = get("checker");
    let checker_field = |key: &str| checker.get(key).cloned().unwrap_or_default();
    let recheck = checker_field("kernel_recheck");
    json!({
        "target_id": id,
        "status": get("status"),
        "fresh": stale.is_empty(),
        "harness_result": get("harness_result"),
        "run_id": get("run_id"),
        "stale_fields": stale,
        "cache_mode": cache_mode,
        "observed_bounds": list("observed_bounds"),
        "observed_stubs": list("observed_stubs"),
        "observed_assumptions": list("observed_assumptions"),
        "observed_axioms": list("observed_axioms"),
        "applied_audit_allowances": list("applied_audit_allowances"),
        "unwinding_assertions_enabled": checker_field("unwinding_assertions_enabled"),
        "assertion_reach_checks_enabled": checker_field("assertion_reach_checks_enabled"),
        "kernel_recheck": if recheck.is_object() { recheck } else { JsonValue::Null },
    })
}

fn checker_json(policy: &Policy) -> JsonValue {
    let checker = &policy.checker;
    match checker.name {
        CheckerName::Lean4 => json!({
            "name": "lean4",
            "pinned_version": checker.pinned_version,
            "toolchain_file": checker.toolchain_file,
            "kernel_recheck": {
                "tool": checker.recheck_tool,
                "required_for_gate": checker.recheck_required,
            },
        }),
        CheckerName::Kani => json!({
            "name": "kani",
            "pinned_version": checker.pinned_version,
            "rust_toolchain_version": checker.rust_toolchain_version,
            "solver": checker.solver,
        }),
    }
}

fn target_lines(policy: &Policy, item: &JsonValue, report: &mut Report) {
    report.out(format!(
        "- {}: {} fresh={}",
        py_str(item.get("target_id")),
        py_str(item.get("status")),
        py_str(item.get("fresh"))
    ));
    let mut doc = Payload::new();
    for key in [
        "observed_bounds",
        "observed_stubs",
        "observed_assumptions",
        "observed_axioms",
        "applied_audit_allowances",
    ] {
        doc.insert(key.into(), item.get(key).cloned().unwrap_or_default());
    }
    let field = |key: &str| item.get(key).cloned().unwrap_or_default();
    doc.insert(
        "checker".into(),
        json!({
            "name": policy.checker.name.as_str(),
            "unwinding_assertions_enabled": field("unwinding_assertions_enabled"),
            "assertion_reach_checks_enabled": field("assertion_reach_checks_enabled"),
            "kernel_recheck": field("kernel_recheck"),
        }),
    );
    report.out(format!("  {}", assumption_summary(&doc, false)));
}

fn mode_lines(lock: Option<&LockCheck>, base: &str, report: &mut Report) {
    let Some(lock) = lock else { return };
    match lock.mode {
        Mode::Strict => {}
        Mode::Bootstrap => report.out(format!(
            "LOCK MODE: bootstrap (base ref {base} lacks {POLICY_PATH_REL}; {} newly added locked file(s))",
            lock.changed.len()
        )),
        Mode::Repin => {
            report.out(format!(
                "LOCK MODE: repin (intentional re-pin against {base}; human review required)"
            ));
            for item in &lock.changed {
                let (change, kind, path) = (item.change(), item.kind(), item.path());
                report.out(format!("  locked {change} ({kind}): {path}"));
            }
        }
    }
}

pub(super) fn run(args: &ProofGateArgs) -> CommandOutcome {
    let root = match require_target_dir(&args.target) {
        Ok(root) => root,
        Err(outcome) => return outcome,
    };
    let mut report = Report::default();
    if args.allow_bootstrap && args.allow_repin {
        return report.fail("--allow-bootstrap and --allow-repin are mutually exclusive");
    }
    if args.allow_bootstrap && args.allow_dirty {
        return report.fail(
            "--allow-bootstrap requires a clean committed worktree (cannot combine with --allow-dirty)",
        );
    }
    let policy = match policy::load(&root) {
        Ok(policy) => policy,
        Err(err) => return report.fail(&err),
    };
    let mut failures = policy::tracked_violations(&root, &policy);
    let base = match lock::resolve_base(&root, args.policy_base.as_deref()) {
        Ok(base) => base,
        Err(err) => return report.fail(&err),
    };
    let flags = LockFlags {
        allow_bootstrap: args.allow_bootstrap,
        allow_repin: args.allow_repin,
    };
    let lock = match lock::check(&root, &policy, &base, flags) {
        Ok(lock) => {
            failures.extend(lock.violations());
            Some(lock)
        }
        Err(err) => {
            failures.push(format!("lock_check_failed: {err}"));
            None
        }
    };
    failures.extend(lock::coverage_violations(&root, &policy));
    let git = policy::git_identity(&root);
    let dirty: Vec<&str> = git["dirty_paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(JsonValue::as_str)
        .filter(|path| !path.starts_with(".brigade/"))
        .collect();
    let dirty_blocks = !dirty.is_empty() && !args.allow_dirty;
    let dry_run = args.allow_dirty && policy.require_clean_worktree && !dirty.is_empty();
    if (policy.require_clean_worktree || args.allow_bootstrap) && dirty_blocks {
        failures.push(format!("dirty_worktree: {}", dirty.join(", ")));
    }
    if args.verify_fresh && dirty_blocks {
        failures.push("verify_fresh_requires_clean_worktree".into());
    } else if args.verify_fresh {
        let options = RunOptions {
            timeout: None,
            clean: policy.clean_build_for_gate,
            policy_base: Some(&base),
            flags,
        };
        for target in &policy.targets {
            match run_target(&root, &policy, target, &options) {
                Ok((doc, _)) if is_proved(&doc) => {}
                Ok(_) => failures.push(format!("fresh_check_failed: {}", target.id)),
                Err(err) => return report.fail(&err),
            }
        }
    }
    let digests = match policy::digests(&root, &policy) {
        Ok(digests) => digests,
        Err(err) => return report.fail(&err),
    };
    let git = policy::git_identity(&root);
    let targets: Vec<JsonValue> = policy
        .targets
        .iter()
        .map(|target| judge_target(&root, &policy, target, &digests, &git, &mut failures))
        .collect();
    let status = match (failures.is_empty(), dry_run) {
        (false, _) => "FAIL",
        (true, true) => "DRY_RUN_PASS",
        (true, false) => "PASS",
    };
    let exit_code = u8::from(status != "PASS");
    let mode = lock.as_ref().map_or(Mode::Strict, |lock| lock.mode);
    let document = json!({
        "target": root.display().to_string(),
        "trust_boundary": policy.trust_boundary,
        "trust_boundary_note": policy.trust_boundary_note,
        "checker": checker_json(&policy),
        "status": status,
        "failures": failures,
        "targets": targets,
        "policy_base": base,
        "lock_mode": mode.as_str(),
        "bootstrap": mode == Mode::Bootstrap,
        "repin": mode == Mode::Repin,
        "changed_locked_files": lock.as_ref().map_or_else(|| json!([]), LockCheck::changed_json),
        "configured_audit_allowances": policy.allowances_json(),
    });
    if let Some(path) = &args.summary_out {
        if let Err(err) = summary::write(path, &document) {
            return report.fail(&format!("failed to write proof summary: {err}"));
        }
    }
    if args.json {
        report.out(json_pretty(&document));
        return report.finish(exit_code);
    }
    if matches!(args.format, ProofGateFormat::Markdown) {
        report.out(summary::render(&document));
        return report.finish(exit_code);
    }
    report.out(format!("TRUST BOUNDARY: {}", policy.trust_boundary));
    report.out(format!(
        "ASSUMPTIONS: policy={}",
        policy.trust_boundary_note
    ));
    mode_lines(lock.as_ref(), &base, &mut report);
    let allowances: Vec<String> = policy
        .assumptions
        .audit_allowances
        .iter()
        .map(|entry| format!("{} -> {}", entry.rule, entry.paths.join(", ")))
        .collect();
    if !allowances.is_empty() {
        report.out(format!("AUDIT ALLOWANCES: {}", allowances.join("; ")));
    }
    for item in &targets {
        target_lines(&policy, item, &mut report);
    }
    if !failures.is_empty() {
        report.out("GATE: FAIL");
        for failure in &failures {
            report.out(format!("  {failure}"));
        }
    } else if dry_run {
        report.out("GATE: DRY-RUN PASS (not mergeable; dirty worktree)");
    } else {
        report.out("STATUS: PROVED");
        report.out("GATE: PASS");
    }
    report.finish(exit_code)
}
