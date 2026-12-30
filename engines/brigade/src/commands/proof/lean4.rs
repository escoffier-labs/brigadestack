//! Lean 4 checker adapter: `lake build`, a kernel audit script, and an
//! optional `lean4checker` replay.

use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{Map, Value as JsonValue, json};

use super::adapter::{
    CheckResult, Step, StepOutput, Summary, argv, is_forbidden, record_finding, seconds,
};
use super::kani::{Version, is_plain_rel};
use super::policy::{Policy, Target, first_text, impl_files};
use super::util::{
    Completed, RunError, Runner, captures, collapse, first_group, line_of, os_error, rel_posix,
    repr_opt, round3, search, write_file,
};
use super::validate::{is_lean_declaration, is_lean_module};
use crate::commands::work_verify_lifecycle::sha256_bytes_hex;
use crate::commands::work_verify_push_gate_hook::py_repr;

const AUDIT_TEMPLATE: &str = include_str!("audit.lean.tmpl");
const AUDIT_SENTINEL: &str = "BRIGADE_LEAN_AUDIT_JSON:";
const DANGEROUS_FLAGS: &[&str] = &["--trust", "-t", "--plugin", "--load-dynlib", "--root"];
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const AUDIT_RULES: &[(&str, &str)] = &[
    (
        r"@\[\s*(?:[^\]\n]*,\s*)?implemented_by\b",
        "implemented_by_in_impl",
    ),
    (r"@\[\s*(?:[^\]\n]*,\s*)?extern\b", "extern_in_impl"),
];

pub(super) fn runner() -> Runner {
    Runner {
        blocked: |key| {
            matches!(
                key,
                "LEAN_PATH"
                    | "LEAN_SRC_PATH"
                    | "LEAN_SYSROOT"
                    | "LEAN_OPTS"
                    | "LAKE_OPTS"
                    | "LAKE_OVERRIDE_LEAN"
                    | "ELAN_TOOLCHAIN"
                    | "LEAN_AR"
                    | "LEAN_CC"
            )
        },
        extra: Vec::new(),
    }
}

fn version_core(value: &str) -> Option<String> {
    first_group(r"(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", value)
        .or_else(|| super::kani::version_core(value))
}

fn norm_pin(value: &str) -> String {
    version_core(value).unwrap_or_else(|| value.trim().trim_start_matches('v').to_string())
}

fn version_of(done: &Completed) -> Version {
    let text = if done.stdout.is_empty() {
        &done.stderr
    } else {
        &done.stdout
    };
    let observed = text.trim().lines().next().unwrap_or_default().trim();
    Version {
        observed: observed.to_string(),
        version: version_core(observed),
    }
}

pub(super) fn read_toolchain(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
}

pub(super) fn probe_lean(root: &Path, runner: &Runner) -> Result<Version, String> {
    let done = runner
        .run(&["lake", "env", "lean", "--version"], PROBE_TIMEOUT, root)
        .map_err(|err| format!("lean unavailable: {}", err.message()))?;
    if done.code == 0 {
        return Ok(version_of(&done));
    }
    // A broken lakefile fails `lake env` even when Lean itself is installed.
    let fallback = runner
        .run(&["lean", "--version"], PROBE_TIMEOUT, root)
        .map_err(|err| {
            let detail = first_text(&[&done.stderr, &done.stdout, err.message()]);
            format!("lean unavailable: {detail}")
        })?;
    if fallback.code != 0 {
        let detail = first_text(&[
            &fallback.stderr,
            &fallback.stdout,
            &done.stderr,
            &done.stdout,
            "non-zero exit",
        ]);
        return Err(format!("lean unavailable: {detail}"));
    }
    Ok(version_of(&fallback))
}

pub(super) fn probe_lake(root: &Path, runner: &Runner) -> Result<Version, String> {
    let done = runner
        .run(&["lake", "--version"], PROBE_TIMEOUT, root)
        .map_err(|err| format!("lake unavailable: {}", err.message()))?;
    if done.code != 0 {
        let detail = first_text(&[&done.stderr, &done.stdout, "non-zero exit"]);
        return Err(format!("lake unavailable: {detail}"));
    }
    Ok(version_of(&done))
}

fn looks_unavailable(done: &Completed) -> bool {
    let combined = format!("{}\n{}", done.stdout, done.stderr).to_lowercase();
    done.code == 127
        || [
            "no such file or directory",
            "command not found",
            "unknown executable",
            "failed to execute",
            "could not execute external process",
            "execvp",
            "is not recognized as an internal or external command",
            "the system cannot find the file specified",
            "os error 2",
        ]
        .iter()
        .any(|needle| combined.contains(needle))
}

/// Whether `lean4checker` can run, with a detail line either way.
pub(super) fn probe_recheck(root: &Path, runner: &Runner) -> (bool, String) {
    let command = ["lake", "env", "lean4checker", "--help"];
    let done = match runner.run(&command, PROBE_TIMEOUT, root) {
        Ok(done) => done,
        Err(err) => return (false, err.message().to_string()),
    };
    let (out, err) = (done.stdout.as_str(), done.stderr.as_str());
    let present = format!("lean4checker present (exit {})", done.code);
    let (available, detail) = if done.code == 0 {
        (true, first_text(&[out, err, "lean4checker available"]))
    } else if looks_unavailable(&done) {
        (false, first_text(&[err, out, "lean4checker not found"]))
    } else {
        // Some releases reject --help, which still proves the binary runs.
        (true, first_text(&[err, out, &present]))
    };
    let line = detail.lines().next().unwrap_or_default();
    (available, line.to_string())
}

fn name_literal(name: &str) -> String {
    name.split('.')
        .fold("Name.anonymous".to_string(), |expr, segment| {
            format!("Name.str ({expr}) \"{segment}\"")
        })
}

/// The deterministic kernel introspection script. Both inputs are checked
/// identifiers, so neither can carry Lean syntax.
fn audit_script(target: &Target) -> Result<String, String> {
    if let Some(bad) = target
        .declarations
        .iter()
        .find(|name| !is_lean_declaration(name))
    {
        return Err(format!(
            "invalid Lean declaration identifier: {}",
            py_repr(bad)
        ));
    }
    let names: Vec<String> = target
        .declarations
        .iter()
        .map(|name| name_literal(name))
        .collect();
    Ok(AUDIT_TEMPLATE
        .replace("@@MODULE@@", &target.module)
        .replace("@@DECLARATIONS@@", &names.join(", ")))
}

fn parse_audit(stdout: &str, stderr: &str) -> Result<Vec<JsonValue>, String> {
    let line = stdout
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix(AUDIT_SENTINEL));
    let Some(raw) = line else {
        let detail = first_text(&[stderr, stdout, "no audit output"]);
        let detail: String = detail.chars().take(300).collect();
        return Err(format!(
            "audit.lean did not emit {AUDIT_SENTINEL} payload ({detail})"
        ));
    };
    let parsed: JsonValue = serde_json::from_str(raw.trim())
        .map_err(|err| format!("malformed audit.lean JSON output: {err}"))?;
    parsed
        .get("declarations")
        .and_then(JsonValue::as_array)
        .cloned()
        .ok_or_else(|| "audit.lean JSON output missing 'declarations' array".to_string())
}

fn build_failures(output: &StepOutput, spec_file: &str) -> Vec<JsonValue> {
    let combined = format!("{}\n{}", output.stdout, output.stderr);
    let failed: Vec<JsonValue> = combined
        .lines()
        .flat_map(|line| {
            captures(
                r"^([^\s:][^:\n]*):(\d+):(\d+):\s*error:\s*(.+)$",
                line.trim(),
            )
        })
        .map(|(_, groups)| {
            let part = |index: usize| groups[index].clone().unwrap_or_default();
            json!({
                "id": format!("lean_error:{}:{}", part(1), part(2)),
                "status": "failed",
                "file": part(1),
                "line": part(2).parse::<i64>().unwrap_or(0),
                "description": part(4).trim(),
            })
        })
        .collect();
    if !failed.is_empty() {
        return failed;
    }
    let fallback = format!("lake build exited {}", output.code.unwrap_or(-1));
    let detail = first_text(&[&output.stderr, &output.stdout, &fallback]);
    vec![json!({
        "id": "lake_build_failed",
        "status": "failed",
        "file": spec_file,
        "line": 0,
        "description": detail.chars().take(400).collect::<String>(),
    })]
}

/// Mask Lean comments and strings; byte offsets and newlines are kept.
fn strip_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let mut quoted = false;
        match bytes.get(i..i + 2) {
            Some(b"--") => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            Some(b"/-") => {
                let mut depth = 1;
                i += 2;
                while i < bytes.len() && depth > 0 {
                    match bytes.get(i..i + 2) {
                        Some(b"/-") => (depth, i) = (depth + 1, i + 2),
                        Some(b"-/") => (depth, i) = (depth - 1, i + 2),
                        _ => i += 1,
                    }
                }
            }
            _ if bytes[i] == b'"' => {
                quoted = true;
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(bytes.len());
            }
            _ => {
                i += 1;
                continue;
            }
        }
        for byte in &mut out[start..i] {
            if *byte != b'\n' && !(quoted && *byte == b'"') {
                *byte = b' ';
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn audit_impl(root: &Path, policy: &Policy) -> Result<(Vec<String>, Vec<JsonValue>), String> {
    let (mut findings, mut applied) = (Vec::new(), Vec::new());
    for path in impl_files(root, policy)? {
        if path.extension().is_none_or(|extension| extension != "lean") {
            continue;
        }
        let rel = rel_posix(&path, root);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) => {
                let detail = os_error(&err, &path.display().to_string());
                findings.push(format!("impl_unreadable: {rel}: {detail}"));
                continue;
            }
        };
        let cleaned = strip_comments(&text);
        for (pattern, rule) in AUDIT_RULES {
            if let Some((start, _)) = search(pattern, &cleaned) {
                let line = line_of(&cleaned, start);
                record_finding(policy, rule, &rel, line, &mut findings, &mut applied);
            }
        }
    }
    Ok((findings, applied))
}

fn string_items(entry: &JsonValue, key: &str) -> Vec<String> {
    entry
        .get(key)
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
        .filter_map(JsonValue::as_str)
        .map(str::to_string)
        .collect()
}

fn push_unique(items: &mut Vec<String>, item: &str) {
    if !items.iter().any(|known| known == item) {
        items.push(item.to_string());
    }
}

/// State one Lean check accumulates across its steps.
#[derive(Default)]
struct Run {
    violations: Vec<String>,
    commands: Vec<JsonValue>,
    failed_checks: Vec<JsonValue>,
    impl_findings: Vec<String>,
    disallowed_axioms: Vec<String>,
    missing: Vec<String>,
    axioms: Vec<String>,
    observed: Vec<JsonValue>,
    timed_out: bool,
    build_ok: bool,
    audit_ok: bool,
}

impl Run {
    fn active(&self) -> bool {
        self.violations.is_empty() && !self.timed_out
    }

    fn axiom_allowed(axiom: &str, policy: &Policy, target: &Target) -> bool {
        match axiom {
            "sorryAx" => false,
            "Lean.ofReduceBool" | "Lean.trustCompiler" => policy.assumptions.allow_native_decide,
            _ => policy
                .assumptions
                .allowed_axioms
                .iter()
                .chain(&target.allowed_axioms)
                .any(|allowed| allowed == axiom),
        }
    }

    /// Check existence, type digest, axioms and backdoors per declaration.
    fn evaluate(&mut self, declarations: &[JsonValue], policy: &Policy, target: &Target) {
        for name in &target.declarations {
            let entry = declarations
                .iter()
                .rfind(|entry| entry.get("name").and_then(JsonValue::as_str) == Some(name))
                .filter(|entry| entry.get("found") == Some(&json!(true)));
            let Some(entry) = entry else {
                self.missing.push(name.clone());
                self.violations
                    .push(format!("missing_required_declaration: {name}"));
                self.observed.push(json!({"name": name, "found": false}));
                continue;
            };
            let text = |key: &str| entry.get(key).and_then(JsonValue::as_str);
            let signature = collapse(text("type_expr").unwrap_or_default());
            let digest = format!("sha256:{}", sha256_bytes_hex(signature.as_bytes()));
            let expected = target
                .expected_type_digests
                .get(name)
                .and_then(JsonValue::as_str);
            let matches = expected == Some(digest.as_str());
            if !matches {
                self.violations.push(format!(
                    "declaration_type_digest_mismatch: {name} observed={digest} expected={}",
                    expected.unwrap_or("None")
                ));
            }
            let mut axioms = string_items(entry, "axioms");
            for axiom in &axioms {
                push_unique(&mut self.axioms, axiom);
                if !Self::axiom_allowed(axiom, policy, target) {
                    push_unique(&mut self.disallowed_axioms, axiom);
                    self.violations
                        .push(format!("disallowed_axiom: {axiom} ({name})"));
                }
            }
            for (key, label) in [
                ("implemented_by", "implemented_by"),
                ("extern_decls", "extern"),
            ] {
                for item in string_items(entry, key) {
                    push_unique(
                        &mut self.impl_findings,
                        &format!("{label}: {item} ({name})"),
                    );
                    self.violations
                        .push(format!("disallowed_{label}: {item} ({name})"));
                }
            }
            axioms.sort();
            axioms.dedup();
            self.observed.push(json!({
                "name": name,
                "found": true,
                "kind": text("kind").filter(|kind| !kind.is_empty()).unwrap_or("unknown"),
                "type_digest": digest,
                "expected_type_digest": expected,
                "type_digest_match": matches,
                "axioms": axioms,
                "implemented_by": string_items(entry, "implemented_by"),
                "extern_decls": string_items(entry, "extern_decls"),
            }));
        }
    }

    fn verdict(&self, total: usize) -> (&'static str, &'static str, Summary) {
        let total = total as i64;
        let empty = Summary {
            total,
            ..Summary::default()
        };
        if self.timed_out {
            let undetermined = total;
            return (
                "TIMEOUT",
                "undetermined",
                Summary {
                    undetermined,
                    ..empty
                },
            );
        }
        if !self.violations.is_empty() {
            let succeeded = self
                .observed
                .iter()
                .filter(|item| item["type_digest_match"] == true)
                .count() as i64;
            let failed = (total - succeeded).max(0);
            return (
                "POLICY_VIOLATION",
                "failed",
                Summary {
                    succeeded,
                    failed,
                    ..empty
                },
            );
        }
        if self.build_ok && self.audit_ok && self.observed.len() as i64 == total {
            let succeeded = total;
            return ("PROVED", "successful", Summary { succeeded, ..empty });
        }
        let failed = total;
        ("UNPROVED", "failed", Summary { failed, ..empty })
    }
}

/// Runs Lean steps under one shared deadline.
struct Session<'a> {
    root: &'a Path,
    log_dir: &'a Path,
    runner: &'a Runner,
    started: Instant,
    timeout: i64,
}

impl Session<'_> {
    fn expired(&self) -> bool {
        self.started.elapsed() > seconds(self.timeout)
    }

    fn step(
        &self,
        args: &[String],
        prefix: &str,
        label: &str,
        commands: &mut Vec<JsonValue>,
        on_start_error: impl FnOnce(RunError) -> Result<StepOutput, String>,
    ) -> Result<StepOutput, String> {
        let started = Instant::now();
        let remaining = seconds(self.timeout).saturating_sub(self.started.elapsed());
        let result = if remaining.is_zero() {
            Err(RunError::Timeout {
                stdout: String::new(),
                stderr: format!("target timeout exceeded ({}s)", self.timeout),
                message: String::new(),
            })
        } else {
            self.runner.run_owned(args, remaining, self.root)
        };
        Step {
            argv: args,
            cwd: self.root,
            log_dir: self.log_dir,
            prefix,
            timeout_note: format!("{label} timed out after {}s", self.timeout),
        }
        .record(started, result, commands, on_start_error)
    }
}

fn unavailable(label: &str, start_label: &str, error: &RunError) -> String {
    match error {
        RunError::NotFound(text) => format!("{label} unavailable: {text}"),
        other => format!("{start_label} failed to start: {}", other.message()),
    }
}

fn recheck(
    session: &Session,
    policy: &Policy,
    target: &Target,
    run: &mut Run,
) -> Result<JsonValue, String> {
    let tool = &policy.checker.recheck_tool;
    let required = policy.checker.recheck_required;
    let info =
        |status: &str| json!({"tool": tool, "required_for_gate": required, "status": status});
    if !required {
        let (available, detail) = probe_recheck(session.root, session.runner);
        if !available {
            let mut result = info("unavailable");
            result["detail"] = json!(detail);
            return Ok(result);
        }
    }
    let args = argv(&["lake", "env", tool, &target.module]);
    let mut start_failed = false;
    let output = session.step(
        &args,
        "03-lean4checker",
        "lean4checker",
        &mut run.commands,
        |error| {
            start_failed = true;
            Ok(StepOutput {
                code: Some(127),
                stdout: String::new(),
                stderr: error.message().to_string(),
            })
        },
    )?;
    let Some(code) = output.code else {
        run.timed_out = true;
        let mut result = info("timeout");
        result["exit_code"] = JsonValue::Null;
        return Ok(result);
    };
    let done = Completed {
        code,
        stdout: output.stdout,
        stderr: output.stderr,
    };
    let missing = start_failed || (code != 0 && looks_unavailable(&done));
    let (status, fallback) = if missing {
        ("unavailable", "lean4checker not found".to_string())
    } else if code == 0 {
        ("pass", String::new())
    } else {
        ("fail", format!("exit {code}"))
    };
    let mut result = info(status);
    result["exit_code"] = json!(code);
    if status != "pass" {
        let detail = first_text(&[&done.stderr, &done.stdout, &fallback]);
        result["detail"] = json!(detail.chars().take(200).collect::<String>());
    }
    if status == "fail" {
        run.violations
            .push(format!("kernel_recheck_failed: {tool} exit={code}"));
    } else if missing && required {
        run.violations
            .push(format!("kernel_recheck_unavailable: {tool} not found"));
    }
    Ok(result)
}

fn preflight(
    root: &Path,
    policy: &Policy,
    target: &Target,
    lean: &Version,
    toolchain: Option<&str>,
    violations: &mut Vec<String>,
) {
    let checker = &policy.checker;
    let pinned = &checker.pinned_version;
    if lean.version.as_deref() != Some(norm_pin(pinned).as_str()) {
        violations.push(format!(
            "lean_version_mismatch: observed {} version {}, pinned {}",
            py_repr(&lean.observed),
            repr_opt(lean.version.as_deref()),
            py_repr(pinned)
        ));
    }
    let rel = &checker.toolchain_file;
    if !root.join(rel).is_file() {
        violations.push(format!("toolchain_file_missing: {rel}"));
    } else {
        match toolchain {
            None => violations.push(format!("toolchain_channel_missing: {rel}")),
            Some(channel) if norm_pin(channel) != norm_pin(pinned) => violations.push(format!(
                "toolchain_pin_mismatch: {rel} channel {}, pinned {}",
                py_repr(channel),
                py_repr(pinned)
            )),
            Some(_) => {}
        }
    }
    let spec = &target.spec_file;
    if !is_plain_rel(spec) {
        violations.push(format!("invalid_spec_file: {spec}"));
    } else if !root.join(spec).is_file() {
        violations.push(format!("spec_file_missing: {spec}"));
    }
}

/// Build and audit one Lean 4 target under policy.
pub(super) fn check_target(
    root: &Path,
    policy: &Policy,
    target: &Target,
    timeout: i64,
    clean: bool,
    runner: &Runner,
    log_dir: &Path,
) -> Result<CheckResult, String> {
    let session = Session {
        root,
        log_dir,
        runner,
        started: Instant::now(),
        timeout,
    };
    if !is_lean_module(&target.module) {
        return Err(format!(
            "invalid Lean module identifier: {}",
            py_repr(&target.module)
        ));
    }
    let checker = &policy.checker;
    let mut build_args = argv(&["lake", "build", &target.module]);
    for required in &checker.required_flags {
        if !build_args.contains(required) {
            build_args.push(required.clone());
        }
    }
    let flags = build_args[2..].to_vec();
    let forbidden: Vec<&str> = checker
        .forbidden_flags
        .iter()
        .map(String::as_str)
        .chain(DANGEROUS_FLAGS.iter().copied())
        .collect();
    let missing_flags = checker
        .required_flags
        .iter()
        .filter(|required| !flags.contains(required))
        .map(|required| format!("missing_required_flag: {required}"));
    let disallowed_flags: Vec<String> = flags
        .iter()
        .filter(|flag| is_forbidden(flag, &forbidden))
        .map(|flag| format!("forbidden_flag: {flag}"))
        .collect();
    let mut run = Run {
        violations: missing_flags
            .chain(disallowed_flags.iter().cloned())
            .collect(),
        ..Run::default()
    };
    let lean = probe_lean(root, runner)?;
    let lake = probe_lake(root, runner)?;
    let toolchain = read_toolchain(&root.join(&checker.toolchain_file));
    preflight(
        root,
        policy,
        target,
        &lean,
        toolchain.as_deref(),
        &mut run.violations,
    );
    let (findings, applied) = audit_impl(root, policy)?;
    run.violations.extend(
        findings
            .iter()
            .map(|finding| format!("impl_backdoor_finding: {finding}")),
    );
    run.impl_findings = findings;

    if clean && run.active() {
        let args = argv(&["lake", "clean"]);
        let output = session.step(
            &args,
            "00-lake-clean",
            "lake clean",
            &mut run.commands,
            |error| {
                Ok(StepOutput {
                    code: Some(1),
                    stdout: String::new(),
                    stderr: error.message().to_string(),
                })
            },
        )?;
        match output.code {
            None => run.timed_out = true,
            Some(0) => {}
            Some(code) => run
                .violations
                .push(format!("lake_clean_failed: exit_code={code}")),
        }
    }
    if run.active() {
        let output = session.step(
            &build_args,
            "01-lake-build",
            "lake build",
            &mut run.commands,
            |error| Err(unavailable("lake", "lake", &error)),
        )?;
        run.timed_out = output.code.is_none();
        run.build_ok = output.code == Some(0);
        if !run.timed_out && !run.build_ok {
            run.failed_checks = build_failures(&output, &target.spec_file);
        }
    }
    if run.active() && run.build_ok {
        let script = log_dir.join("audit.lean");
        write_file(&script, audit_script(target)?.as_bytes())?;
        let args = argv(&["lake", "env", "lean", &script.display().to_string()]);
        let output = session.step(
            &args,
            "02-lean-audit",
            "audit.lean",
            &mut run.commands,
            |error| Err(unavailable("lake/lean", "lake env lean", &error)),
        )?;
        run.timed_out = output.code.is_none();
        run.audit_ok = output.code == Some(0);
        match output.code {
            None => {}
            Some(0) => match parse_audit(&output.stdout, &output.stderr) {
                Ok(declarations) => run.evaluate(&declarations, policy, target),
                Err(err) => run
                    .violations
                    .push(format!("lean_audit_parse_error: {err}")),
            },
            Some(code) => run
                .violations
                .push(format!("lean_audit_failed: exit_code={code}")),
        }
    }
    let mut kernel_recheck = json!({
        "tool": checker.recheck_tool,
        "required_for_gate": checker.recheck_required,
        "status": "not_run",
    });
    if run.active() && run.build_ok && run.audit_ok {
        kernel_recheck = recheck(&session, policy, target, &mut run)?;
    }
    run.timed_out |= session.expired();
    let (status, result, summary) = run.verdict(target.declarations.len());
    run.axioms.sort();
    let mut fields = json!({
        "harness_result": result,
        "trust_boundary": policy.trust_boundary,
        "checker": {
            "name": "lean4",
            "pinned_version": checker.pinned_version,
            "observed_version": lean.observed,
            "observed_lean_version": lean.version,
            "observed_lake_version": lake.observed,
            "toolchain_file": checker.toolchain_file,
            "toolchain_spec": toolchain,
            "solver": {"name": checker.solver},
            "flags": flags,
            "kernel_recheck": kernel_recheck,
            "introspection_method": "lean4.lake_build_and_kernel_audit.v1",
        },
        "duration_seconds": round3(session.started.elapsed().as_secs_f64()),
        "cache_mode": if clean { "clean" } else { "incremental" },
        "checks_summary": summary.to_json(),
        "observed_bounds": [],
        "observed_stubs": [],
        "observed_assumptions": [],
        "observed_axioms": run.axioms,
        "failed_checks": run.failed_checks,
        "counterexamples": [],
        "disallowed_bounds": [],
        "disallowed_stubs": [],
        "disallowed_assumptions": [],
        "disallowed_flags": disallowed_flags,
        "impl_backdoor_findings": run.impl_findings,
        "missing_targets": run.missing,
        "spec_lock_violations": [],
        "build_config_violations": [],
        "policy_violations": run.violations,
        "commands": run.commands,
        "module": target.module,
        "declarations": target.declarations,
        "observed_declarations": run.observed,
        "disallowed_axioms": run.disallowed_axioms,
    });
    if !applied.is_empty() {
        fields["applied_audit_allowances"] = json!(applied);
    }
    Ok(CheckResult {
        status,
        summary,
        commands: run.commands,
        policy_violations: run.violations,
        fields: match fields {
            JsonValue::Object(map) => map,
            _ => Map::new(),
        },
    })
}
