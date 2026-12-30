//! `brigade proof sanity`: reachability, false-control and body-break checks.
//! Mutations only touch a filtered temp copy, never the repository.

use std::path::{Path, PathBuf};
use std::time::Instant;

use brigade_memory::fsio;
use brigade_memory::pytime::utc_now_iso_z;
use serde_json::{Value as JsonValue, json};

use super::adapter::{Step, StepOutput, seconds};
use super::check::{banner, select_targets};
use super::policy::{self, CheckerName, Policy, Target, any_glob};
use super::receipt::{self, Envelope, Payload};
use super::rust_source::{body_candidates, harness_span, strip_comments};
use super::util::{
    Report, Runner, TempDir, decode_error, find_all, is_match, os_error, py_str, random_hex6,
    rel_posix, round3, run_stamp, write_file,
};
use super::validate::{is_harness, is_safe_rel_path, normalize_glob};
use super::{ProofSanityArgs, kani, require_target_dir};
use crate::CommandOutcome;
use crate::commands::json_pretty;
use crate::commands::work_verify_push_gate_hook::py_repr;

const SKIP_TOP_LEVEL_DIRS: &[&str] = &[".git", "target", "node_modules", ".venv"];

/// Split a `rel_path::fn_name` body target (`Type::method` is allowed).
fn parse_body_target(value: &str) -> Result<(String, String), String> {
    if value.trim().is_empty() {
        return Err("sanity.body_target must be a non-empty 'rel_path::fn_name' string".into());
    }
    let shown = py_repr(value);
    if value.chars().any(char::is_whitespace) {
        return Err(format!(
            "sanity.body_target must not contain whitespace: {shown}"
        ));
    }
    let Some((raw, name)) = value
        .split_once("::")
        .filter(|(raw, name)| !raw.is_empty() && !name.is_empty())
    else {
        return Err(format!(
            "sanity.body_target must use 'rel_path::fn_name' format: {shown}"
        ));
    };
    let path = normalize_glob(raw);
    if path.contains(['*', '?', '[']) {
        return Err(format!(
            "sanity.body_target path must not contain glob wildcards: {}",
            py_repr(&path)
        ));
    }
    if path.ends_with('/') || !is_safe_rel_path(&path) {
        return Err(format!(
            "sanity.body_target path must be a safe relative path: {}",
            py_repr(raw)
        ));
    }
    if !is_harness(name) {
        return Err(format!(
            "sanity.body_target function name is invalid: {}",
            py_repr(name)
        ));
    }
    Ok((path, name.to_string()))
}

struct Spec {
    body_target: Option<(String, String)>,
    require_false_control: bool,
    require_body_break: bool,
}

fn parse_spec(target: &Target) -> Result<Spec, String> {
    let empty = Payload::new();
    let raw = target.sanity.as_ref().unwrap_or(&empty);
    let id = py_repr(&target.id);
    let known = ["body_target", "require_false_control", "require_body_break"];
    let mut unknown: Vec<&str> = raw
        .keys()
        .map(String::as_str)
        .filter(|key| !known.contains(key))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        return Err(format!(
            "target {id} sanity has unknown field(s): {}",
            unknown.join(", ")
        ));
    }
    let flag = |key: &str| match raw.get(key) {
        None => Ok(true),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("target {id} sanity.{key} must be a boolean")),
    };
    Ok(Spec {
        body_target: match raw.get("body_target") {
            None | Some(JsonValue::Null) => None,
            Some(value) => Some(parse_body_target(value.as_str().unwrap_or_default())?),
        },
        require_false_control: flag("require_false_control")?,
        require_body_break: flag("require_body_break")?,
    })
}

fn io_error<'a>(path: &'a Path) -> impl Fn(std::io::Error) -> String + 'a {
    move |err| os_error(&err, &path.display().to_string())
}

/// Copy regular files into `dest`. Links are followed only for files inside
/// `root`; one that leaves the repository is refused.
fn copy_workspace(root: &Path, dest: &Path) -> Result<(), String> {
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            let rel = rel_posix(&path, root);
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let is_dir = path.is_dir();
            if is_dir && (SKIP_TOP_LEVEL_DIRS.contains(&rel.as_str()) || rel == ".brigade/proof") {
                continue;
            }
            if kind.is_symlink() {
                if !fsio::resolve(&path).starts_with(root) {
                    return Err(format!("symlink escapes target root: {rel}"));
                }
                if !path.is_file() {
                    continue;
                }
            } else if kind.is_dir() {
                pending.push(path);
                continue;
            } else if !kind.is_file() {
                continue;
            }
            let copy = dest.join(&rel);
            write_file(&copy, &std::fs::read(&path).map_err(io_error(&path))?)?;
            if let Ok(meta) = std::fs::metadata(&path) {
                let _ = std::fs::set_permissions(&copy, meta.permissions());
            }
        }
    }
    Ok(())
}

fn has_should_panic(text: &str, harness: &str) -> bool {
    let cleaned = strip_comments(text);
    harness_span(&cleaned, harness)
        .is_some_and(|span| is_match(kani::SHOULD_PANIC, &cleaned[span.item..span.start]))
}

/// Run the harness body in a closure, then assert false. `should_panic` is
/// blanked so the assertion counts as a failure.
fn inject_false_control(text: &str, harness: &str) -> Result<String, String> {
    let cleaned = strip_comments(text);
    let span = harness_span(&cleaned, harness)
        .ok_or_else(|| format!("false_control_harness_not_found: {harness}"))?;
    let mut header = text[span.item..span.start].to_string();
    for (start, end) in find_all(kani::SHOULD_PANIC, &cleaned[span.item..span.start]) {
        let blank: String = header[start..end]
            .bytes()
            .map(|byte| if byte == b'\n' { '\n' } else { ' ' })
            .collect();
        header.replace_range(start..end, &blank);
    }
    Ok(format!(
        "{}{header}{}{{\n    let _brigade_sanity_res = (|| {{\n{}\n    }})();\n    assert!(false, \"brigade_sanity_false_control\");\n    _brigade_sanity_res\n}}{}",
        &text[..span.item],
        &text[span.start..span.open],
        &text[span.open + 1..span.close],
        &text[span.close + 1..]
    ))
}

/// Replace one function body with a panic, or a loop for panicking harnesses.
fn break_body(
    text: &str,
    name: &str,
    should_panic: bool,
) -> Result<(String, &'static str), String> {
    let cleaned = strip_comments(text);
    let candidates = body_candidates(&cleaned, name);
    let (open, close) = match candidates.as_slice() {
        [] => return Err(format!("body_break_target_not_found: {name}")),
        [span] => *span,
        many => {
            return Err(format!(
                "body_break_target_ambiguous: {name} ({} matches)",
                many.len()
            ));
        }
    };
    let (mutation, body) = if should_panic {
        ("loop {}", "{ loop {} }")
    } else {
        (
            "panic!(\"brigade_sanity_body_break\")",
            "{ panic!(\"brigade_sanity_body_break\"); }",
        )
    };
    let mutated = format!("{}{body}{}", &text[..open], &text[close + 1..]);
    Ok((mutated, mutation))
}

fn body_target_error(path: &str, policy: &Policy) -> Option<String> {
    if !any_glob(&policy.impl_globs, path) {
        Some(format!("body_target_outside_impl_globs: {path}"))
    } else if any_glob(&policy.spec_globs, path) {
        Some(format!("body_target_in_spec_globs: {path}"))
    } else if any_glob(&policy.build_config_globs, path) {
        Some(format!("body_target_in_build_config_globs: {path}"))
    } else {
        None
    }
}

/// One mutation probe as it appears in the receipt.
struct Probe {
    status: &'static str,
    observed: Option<&'static str>,
    stdout_log: Option<String>,
    mutation: Option<&'static str>,
}

const SKIPPED: Probe = Probe {
    status: "skipped",
    observed: None,
    stdout_log: None,
    mutation: None,
};

/// The isolated copy and what its checks have found so far.
struct Lab<'a> {
    repo: &'a Path,
    runner: &'a Runner,
    argv: Vec<String>,
    timeout: i64,
    run_dir: &'a Path,
    failures: Vec<String>,
    violations: Vec<String>,
    commands: Vec<JsonValue>,
    timed_out: bool,
}

impl Lab<'_> {
    fn fail(&mut self, failure: impl Into<String>) -> Probe {
        self.failures.push(failure.into());
        Probe {
            status: "fail",
            ..SKIPPED
        }
    }

    /// Run the harness with `file` replaced by `mutated`, then restore it.
    fn run_mutated(
        &mut self,
        file: &Path,
        original: &[u8],
        mutated: &str,
        prefix: &str,
    ) -> Result<StepOutput, String> {
        write_file(file, mutated.as_bytes())?;
        let step = Step {
            argv: &self.argv,
            cwd: self.repo,
            log_dir: self.run_dir,
            prefix,
            timeout_note: format!("verification timed out after {}s", self.timeout),
        };
        let started = Instant::now();
        let result = self
            .runner
            .run_owned(&self.argv, seconds(self.timeout), self.repo);
        let output = step.record(started, result, &mut self.commands, kani::start_error);
        write_file(file, original)?;
        output
    }

    /// A probe passes only when Kani itself reports the verification failed.
    fn judge(
        &mut self,
        label: &str,
        survived: &str,
        prefix: &str,
        output: &StepOutput,
        reject_unreachable: bool,
    ) -> Probe {
        let parsed = kani::parse_output(&output.stdout, &output.stderr);
        let unreachable = reject_unreachable && parsed.summary.unreachable > 0;
        let failed = parsed.result == "failed" && kani::verdict(&output.stdout, "FAILED");
        let failure = if output.code.is_none() {
            self.timed_out = true;
            Some(format!("{label}_timeout"))
        } else if failed && !unreachable {
            None
        } else if parsed.result == "successful"
            || unreachable
            || kani::verdict(&output.stdout, "SUCCESSFUL")
        {
            Some(survived.to_string())
        } else {
            Some(format!("{label}_compile_error"))
        };
        let status = if failure.is_some() { "fail" } else { "pass" };
        self.failures.extend(failure);
        Probe {
            status,
            observed: Some(parsed.result),
            stdout_log: Some(format!("{prefix}.stdout.log")),
            mutation: None,
        }
    }

    fn false_control(&mut self, target: &Target, spec: Option<&[u8]>) -> Result<Probe, String> {
        let Some(original) = spec else {
            return Ok(self.fail(format!("false_control_spec_missing: {}", target.spec_file)));
        };
        let mutated = match inject_false_control(decode(original)?, &target.harness) {
            Ok(mutated) => mutated,
            Err(failure) => return Ok(self.fail(failure)),
        };
        let prefix = "02-false-control";
        let file = self.repo.join(&target.spec_file);
        let output = self.run_mutated(&file, original, &mutated, prefix)?;
        let survived = "vacuous_assumptions_or_unreachable_control";
        Ok(self.judge("false_control", survived, prefix, &output, true))
    }

    fn body_break(
        &mut self,
        policy: &Policy,
        (path, name): &(String, String),
        should_panic: bool,
    ) -> Result<Probe, String> {
        if let Some(violation) = body_target_error(path, policy) {
            self.violations.push(violation.clone());
            return Ok(self.fail(violation));
        }
        let file = self.repo.join(path);
        let inside = fsio::resolve(&file).starts_with(self.repo);
        if !inside || !file.is_file() || file.is_symlink() {
            return Ok(self.fail(format!("body_break_file_missing: {path}")));
        }
        let original = std::fs::read(&file).map_err(io_error(&file))?;
        let (mutated, mutation) = match break_body(decode(&original)?, name, should_panic) {
            Ok(done) => done,
            Err(failure) => return Ok(self.fail(failure)),
        };
        let prefix = "03-body-break";
        let output = self.run_mutated(&file, &original, &mutated, prefix)?;
        let survived = "body_break_mutation_survived";
        let probe = self.judge("body_break", survived, prefix, &output, false);
        Ok(Probe {
            mutation: Some(mutation),
            ..probe
        })
    }
}

fn decode(bytes: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(bytes).map_err(|err| decode_error(bytes, err))
}

struct Outcome {
    doc: Payload,
    receipt: String,
    failures: Vec<String>,
    kept: Option<PathBuf>,
}

fn run_target(
    root: &Path,
    policy: &Policy,
    target: &Target,
    args: &ProofSanityArgs,
) -> Result<Outcome, String> {
    let spec = parse_spec(target)?;
    let body_target = match &args.body_target {
        Some(value) => Some(parse_body_target(value)?),
        None => spec.body_target,
    };
    let timeout = args.timeout.unwrap_or(policy.timeout_seconds);
    let mut runner = kani::runner();
    kani::probe_kani(root, &runner)?;
    kani::probe_rustc(root, &runner)?;
    let digests_before = policy::digests(root, policy)?;
    let git_before = policy::git_identity(root);
    let started_at = utc_now_iso_z();
    let started = Instant::now();
    let run_id = format!("{}-proof-sanity-{}", run_stamp(), random_hex6()?);
    let run_dir = receipt::run_dir(root, &run_id);

    let mut temp = TempDir::new("brigade-proof-sanity-")?;
    temp.keep = args.keep_temp;
    let temp_root = fsio::resolve(&temp.path);
    let repo = temp_root.join("repo");
    let cargo_target = temp_root.join("cargo-target");
    for dir in [&repo, &cargo_target, &run_dir] {
        std::fs::create_dir_all(dir).map_err(io_error(dir))?;
    }
    copy_workspace(root, &repo)?;
    runner
        .extra
        .push(("CARGO_TARGET_DIR".into(), cargo_target.into_os_string()));

    let baseline = kani::check_target(&repo, policy, target, timeout, false, &runner, &run_dir)?;
    let mut lab = Lab {
        repo: &repo,
        runner: &runner,
        argv: kani::build_argv(policy, target),
        timeout,
        run_dir: &run_dir,
        failures: Vec::new(),
        violations: baseline.policy_violations,
        commands: baseline.commands,
        timed_out: baseline.status == "TIMEOUT",
    };
    let summary = baseline.summary;
    let mut payload = baseline.fields;
    let reach_enabled = payload
        .get("checker")
        .is_some_and(|checker| checker["assertion_reach_checks_enabled"] == true);
    let reach_failure = match baseline.status {
        "TIMEOUT" => Some("baseline_timeout".to_string()),
        "POLICY_VIOLATION" => Some("baseline_policy_violation".into()),
        "PROVED" if summary.total <= 0 => Some("baseline_zero_checks".into()),
        "PROVED" if summary.unreachable > 0 => Some(format!(
            "baseline_unreachable_checks: {}",
            summary.unreachable
        )),
        "PROVED" if !reach_enabled => Some("assertion_reach_checks_disabled".into()),
        "PROVED" => None,
        status => Some(format!("baseline_not_proved: {status}")),
    };
    let reach_status = if reach_failure.is_some() {
        "fail"
    } else {
        "pass"
    };
    lab.failures.extend(reach_failure);

    let spec_file = repo.join(&target.spec_file);
    let spec_bytes = (spec_file.is_file() && !spec_file.is_symlink())
        .then(|| std::fs::read(&spec_file).map_err(io_error(&spec_file)))
        .transpose()?;
    let should_panic = spec_bytes
        .as_deref()
        .is_some_and(|bytes| has_should_panic(&String::from_utf8_lossy(bytes), &target.harness));
    let can_mutate = !matches!(baseline.status, "POLICY_VIOLATION" | "TIMEOUT");
    let false_control = if can_mutate && spec.require_false_control {
        lab.false_control(target, spec_bytes.as_deref())?
    } else {
        SKIPPED
    };
    let body_break = match &body_target {
        None if args.strict => lab.fail("missing_body_target"),
        Some(body) if can_mutate && (args.body_target.is_some() || spec.require_body_break) => {
            lab.body_break(policy, body, should_panic)?
        }
        _ => SKIPPED,
    };

    let digests = policy::digests(root, policy)?;
    let git = policy::git_identity(root);
    let unchanged = policy::same_tree(&git_before, &git, &digests_before, &digests);
    if !unchanged {
        lab.violations
            .push("real_repo_mutated_during_sanity".into());
        lab.fail("real_repo_mutated_during_sanity");
    }
    let status = if !lab.violations.is_empty() {
        "POLICY_VIOLATION"
    } else if lab.timed_out {
        "TIMEOUT"
    } else if !lab.failures.is_empty() {
        "SANITY_FAIL"
    } else {
        "SANITY_PASS"
    };
    let mut repro = ["brigade", "proof", "sanity", &target.id, "--target", "."]
        .map(String::from)
        .to_vec();
    if let Some(body) = &args.body_target {
        repro.extend(["--body-target".to_string(), body.clone()]);
    }
    if args.strict {
        repro.push("--strict".into());
    }
    payload.remove("applied_audit_allowances");
    for (key, value) in [
        ("receipt_kind", json!("sanity")),
        ("started_at", json!(started_at)),
        ("completed_at", json!(utc_now_iso_z())),
        (
            "duration_seconds",
            json!(round3(started.elapsed().as_secs_f64())),
        ),
        ("harness", json!(target.harness)),
        ("package", json!(target.package)),
        ("trust_boundary_note", json!(policy.trust_boundary_note)),
        ("policy_violations", json!(lab.violations)),
        ("commands", json!(lab.commands)),
        ("repro_cmd", json!(repro)),
        ("sanity_failures", json!(lab.failures)),
        (
            "sanity",
            json!({
                "isolated_workspace": true,
                "isolation_mode": "filtered_temp_copy",
                "real_repo_tree_unchanged": unchanged,
                "reachability": {
                    "status": reach_status,
                    "total_checks": summary.total,
                    "unreachable": summary.unreachable,
                    "assertion_reach_checks_enabled": reach_enabled,
                },
                "false_control": {
                    "status": false_control.status,
                    "expected": "failed",
                    "observed_harness_result": false_control.observed,
                    "stdout_log": false_control.stdout_log,
                },
                "body_break": {
                    "status": body_break.status,
                    "body_target": body_target.map(|(path, name)| format!("{path}::{name}")),
                    "mutation": body_break.mutation,
                    "expected": "failed",
                    "observed_harness_result": body_break.observed,
                    "stdout_log": body_break.stdout_log,
                },
            }),
        ),
    ] {
        payload.insert(key.into(), value);
    }
    let failures = lab.failures;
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
    Ok(Outcome {
        doc,
        receipt: rel_posix(&path, root),
        failures,
        kept: temp.keep.then(|| temp.path.clone()),
    })
}

fn print_run(outcome: &Outcome, report: &mut Report) {
    let doc = &outcome.doc;
    let text = |key: &str| py_str(doc.get(key));
    banner(doc, true, report);
    report.out(format!("proof run: {}", text("run_id")));
    report.out(format!(
        "target: {} ({})",
        text("target_id"),
        text("harness")
    ));
    report.out(format!("receipt: {}", outcome.receipt));
    let probe = |section: &str, key: &str| {
        let value = doc.get("sanity").and_then(|sanity| sanity.get(section));
        py_str(value.and_then(|value| value.get(key)))
    };
    report.out(format!(
        "reachability: {} (total={}, unreachable={})",
        probe("reachability", "status"),
        probe("reachability", "total_checks"),
        probe("reachability", "unreachable")
    ));
    report.out(format!(
        "false_control: {} (observed={})",
        probe("false_control", "status"),
        probe("false_control", "observed_harness_result")
    ));
    report.out(format!(
        "body_break: {} (target={}, observed={})",
        probe("body_break", "status"),
        probe("body_break", "body_target"),
        probe("body_break", "observed_harness_result")
    ));
    for failure in &outcome.failures {
        report.out(format!("sanity_failure: {failure}"));
    }
    let violations = doc.get("policy_violations").and_then(JsonValue::as_array);
    for violation in violations.into_iter().flatten() {
        report.out(format!("violation: {}", py_str(Some(violation))));
    }
}

pub(super) fn run(args: &ProofSanityArgs) -> CommandOutcome {
    let root = match require_target_dir(&args.target) {
        Ok(root) => root,
        Err(outcome) => return outcome,
    };
    let mut report = Report::default();
    let policy = match policy::load(&root) {
        Ok(policy) => policy,
        Err(err) => return report.fail(&err),
    };
    if policy.checker.name != CheckerName::Kani {
        return report.fail(&format!(
            "brigade proof sanity is currently supported for 'kani' policies only (policy checker is {})",
            py_repr(policy.checker.name.as_str())
        ));
    }
    if args.timeout.is_some_and(|timeout| timeout < 1) {
        return report.fail("--timeout must be >= 1");
    }
    if let Some(body) = &args.body_target {
        if args.target_id.as_deref().unwrap_or_default().is_empty() {
            return report.fail("--body-target requires an explicit target_id");
        }
        if let Err(err) = parse_body_target(body) {
            return report.fail(&err);
        }
    }
    let targets = match select_targets(&policy, args.target_id.as_deref()) {
        Ok(targets) => targets,
        Err(err) => return report.fail(&err),
    };
    let (mut views, mut failures, mut receipts) = (Vec::new(), Vec::new(), Vec::new());
    for target in targets {
        let outcome = match run_target(&root, &policy, target, args) {
            Ok(outcome) => outcome,
            Err(err) => return report.fail(&err),
        };
        if let Some(path) = &outcome.kept {
            report.err(format!("kept temp workspace: {}", path.display()));
        }
        if !args.json {
            print_run(&outcome, &mut report);
        }
        let get = |key: &str| outcome.doc.get(key).cloned().unwrap_or_default();
        views.push(json!({
            "run_id": get("run_id"),
            "target_id": get("target_id"),
            "status": get("status"),
            "receipt_kind": get("receipt_kind"),
            "trust_boundary": get("trust_boundary"),
            "receipt": outcome.receipt,
            "sanity_failures": outcome.failures,
            "sanity": get("sanity"),
        }));
        failures.extend(outcome.failures);
        receipts.push(outcome.receipt);
    }
    let any = |status: &str| views.iter().any(|view| view["status"] == status);
    let passed = views.iter().all(|view| view["status"] == "SANITY_PASS");
    let status = if any("POLICY_VIOLATION") {
        "POLICY_VIOLATION"
    } else if any("TIMEOUT") {
        "TIMEOUT"
    } else if passed {
        "SANITY_PASS"
    } else {
        "SANITY_FAIL"
    };
    if args.json {
        report.out(json_pretty(&json!({
            "target": root.display().to_string(),
            "status": status,
            "targets": views,
            "sanity_failures": failures,
            "receipts": receipts,
        })));
    }
    report.finish(u8::from(!passed))
}
