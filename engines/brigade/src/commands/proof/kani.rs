//! Rust + Kani checker adapter: source audits, version pins, and output parsing.

use std::path::{Component, Path};
use std::time::{Duration, Instant};

use serde_json::{Map, Value as JsonValue, json};

use super::adapter::{
    CheckResult, Step, StepOutput, Summary, argv, is_forbidden, record_finding, seconds,
};
use super::policy::{Policy, Stub, Target, first_text, impl_files};
use super::rust_source::{assumes, harness_region, strip_comments};
use super::util::{
    Completed, RunError, Runner, captures, collapse, first_group, is_match, line_of, os_error,
    rel_posix, repr_list, repr_opt, round3, search,
};
use crate::commands::work_verify_push_gate_hook::py_repr;

const DANGEROUS_FLAGS: &[&str] = &[
    "--no-unwinding-checks",
    "--no-unwinding-assertions",
    "--no-default-checks",
    "--no-assertion-reach-checks",
    "--no-overflow-checks",
    "--no-memory-safety-checks",
    "--no-undefined-function-checks",
    "--cbmc-args",
];
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) const SHOULD_PANIC: &str = r"#\[\s*kani\s*::\s*should_panic(?:\s*\([^\]]*\))?\s*\]";
const UNWIND: &str = r"#\[\s*kani\s*::\s*unwind\(\s*([0-9][0-9_]*)\s*\)\s*\]";
const STUB: &str =
    r"#\[\s*kani\s*::\s*(stub|stub_verified)\(\s*([^,\]]+?)\s*,\s*([^)\]]+?)\s*,?\s*\)\s*\]";
const PATH_OR_INCLUDE: &str = r"#!?\s*\[\s*path\s*=|\binclude\s*!\s*[\(\[\{]";
const CFG_KANI: &str = r"(#!?\s*\[\s*cfg(?:_attr)?\s*\([^\[\]]*?\bkani\b[^\[\]]*?\)\s*\]|cfg\s*!\s*[\(\[\{][^)\]\}]*\bkani\b[^)\]\}]*[\)\]\}])";
const IMPL_RULES: &[(&str, &str)] = &[
    (r"\bkani\s*::\s*any\s*[:(]", "kani_any_in_impl"),
    (
        r"#\[\s*kani\s*::\s*(?:stub|stub_verified)\b",
        "kani_stub_in_impl",
    ),
    (r"#\[\s*kani\s*::\s*unwind\b", "kani_unwind_in_impl"),
    (
        r"#\[\s*kani\s*::\s*should_panic\b",
        "kani_should_panic_in_impl",
    ),
    (r"\buse\s+(?:::)?\s*kani\b", "kani_import_in_impl"),
];

pub(super) fn blocked_env(key: &str) -> bool {
    matches!(
        key,
        "KANIFLAGS"
            | "RUSTFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "RUSTC"
            | "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "RUSTUP_TOOLCHAIN"
            | "CARGO_HOME"
            | "CARGO_BUILD_RUSTFLAGS"
    ) || (key.starts_with("CARGO_TARGET_") && key.ends_with("_RUSTFLAGS"))
}

pub(super) fn runner() -> Runner {
    Runner {
        blocked: blocked_env,
        extra: Vec::new(),
    }
}

pub(super) struct Version {
    pub observed: String,
    pub version: Option<String>,
}

pub(super) fn version_core(value: &str) -> Option<String> {
    first_group(r"(\d+\.\d+(?:\.\d+)?)", value)
}

fn norm_pin(value: &str) -> String {
    version_core(value).unwrap_or_else(|| value.trim().trim_start_matches('v').to_string())
}

fn probe(
    result: Result<Completed, RunError>,
    label: &str,
    stderr_fallback: bool,
) -> Result<Version, String> {
    let done = match result {
        Ok(done) => done,
        Err(RunError::Decode(message)) => return Err(message),
        Err(err) => return Err(format!("{label} unavailable: {}", err.message())),
    };
    if done.code != 0 {
        let detail = first_text(&[&done.stderr, &done.stdout, "non-zero exit"]);
        return Err(format!("{label} unavailable: {detail}"));
    }
    let text = if done.stdout.is_empty() && stderr_fallback {
        &done.stderr
    } else {
        &done.stdout
    };
    let observed = text.trim().lines().next().unwrap_or_default().trim();
    Ok(Version {
        observed: observed.to_string(),
        version: version_core(observed),
    })
}

pub(super) fn probe_kani(root: &Path, runner: &Runner) -> Result<Version, String> {
    probe(
        runner.run(&["cargo", "kani", "--version"], PROBE_TIMEOUT, root),
        "cargo kani",
        true,
    )
}

pub(super) fn probe_rustc(root: &Path, runner: &Runner) -> Result<Version, String> {
    probe(
        runner.run(&["rustc", "--version"], PROBE_TIMEOUT, root),
        "rustc",
        false,
    )
}

pub(super) fn toolchain_channel(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let parsed = text.parse::<toml::Table>().ok().and_then(|table| {
        let channel = table.get("toolchain")?.get("channel")?.as_str()?.trim();
        (!channel.is_empty()).then(|| channel.to_string())
    });
    parsed.or_else(|| {
        first_group(r#"(?m)^\s*channel\s*=\s*["']([^"']+)["']"#, &text)
            .map(|channel| channel.trim().to_string())
    })
}

pub(super) fn build_argv(policy: &Policy, target: &Target) -> Vec<String> {
    let mut args = argv(&[
        "cargo",
        "kani",
        "--exact",
        "--harness",
        &target.harness,
        "--package",
        &target.package,
        "--solver",
        &policy.checker.solver,
    ]);
    if let Some(unwind) = policy.checker.default_unwind {
        args.extend(["--default-unwind".to_string(), unwind.to_string()]);
    }
    for required in &policy.checker.required_flags {
        if !args.contains(required) {
            args.push(required.clone());
        }
    }
    args
}

fn flag_violations(flags: &[String], policy: &Policy) -> Vec<String> {
    let checker = &policy.checker;
    let mut violations: Vec<String> = std::iter::once("--exact")
        .chain(checker.required_flags.iter().map(String::as_str))
        .filter(|required| !flags.iter().any(|flag| flag == required))
        .map(|required| format!("missing_required_flag: {required}"))
        .collect();
    let forbidden: Vec<&str> = checker
        .forbidden_flags
        .iter()
        .map(String::as_str)
        .chain(DANGEROUS_FLAGS.iter().copied())
        .collect();
    for flag in flags {
        if is_forbidden(flag, &forbidden) {
            violations.push(format!("forbidden_flag: {flag}"));
        } else if flag.starts_with("-Z") && !checker.allowed_unstable_flags.contains(flag) {
            violations.push(format!("unapproved_unstable_flag: {flag}"));
        }
    }
    if let Some(index) = flags.iter().position(|flag| flag == "--cbmc-args") {
        violations.push("forbidden_flag: --cbmc-args".into());
        let next = flags.get(index + 1).map_or("", String::as_str);
        violations.push(format!("forbidden_flag: --cbmc-args {next}").trim().into());
    }
    violations
}

#[derive(Default)]
struct HarnessAudit {
    bad_bounds: Vec<String>,
    bad_stubs: Vec<String>,
    bad_assumptions: Vec<String>,
    should_panic: Vec<String>,
    bounds: Vec<JsonValue>,
    stubs: Vec<JsonValue>,
    assumptions: Vec<JsonValue>,
}

fn stub_allowed(original: &str, replacement: &str, policy: &Policy, target: &Target) -> bool {
    let text_allows = |entry: &str| {
        let entry = entry.trim();
        ["->", " -> ", ",", ":"]
            .iter()
            .any(|separator| entry == format!("{original}{separator}{replacement}"))
    };
    target.allowed_stubs.iter().any(|entry| match entry {
        Stub::Pair {
            original: from,
            replacement: to,
        } => from == original && to == replacement,
        Stub::Text(entry) => text_allows(entry),
    }) || policy
        .assumptions
        .allowed_stubs
        .iter()
        .any(|entry| text_allows(entry))
}

fn assumption_allowed(expression: &str, rel: &str, line: usize, allowed: &[String]) -> bool {
    allowed.iter().any(|entry| {
        let entry = collapse(entry);
        entry == expression
            || entry == format!("{rel}:{expression}")
            || entry == format!("{rel}:{line}:{expression}")
            || entry
                .split_once(':')
                .is_some_and(|(prefix, tail)| prefix == rel && collapse(tail) == expression)
    })
}

fn audit_harness(path: &Path, rel: &str, policy: &Policy, target: &Target) -> HarnessAudit {
    let mut audit = HarnessAudit::default();
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            audit.bad_assumptions.push(format!(
                "harness_unreadable: {rel}: {}",
                os_error(&err, &path.display().to_string())
            ));
            return audit;
        }
    };
    let cleaned = harness_region(&strip_comments(&text), &target.harness);
    let group = |groups: &[Option<String>], index: usize| {
        collapse(
            groups
                .get(index)
                .and_then(Option::as_deref)
                .unwrap_or_default(),
        )
    };
    for (offset, groups) in captures(UNWIND, &cleaned) {
        let digits = group(&groups, 1).replace('_', "");
        let value = digits.parse::<i64>().unwrap_or(i64::MAX);
        let location = format!("{rel}:{}", line_of(&cleaned, offset));
        let allowed = target
            .explicit_unwind
            .is_some_and(|(min, max)| (min..=max).contains(&value));
        audit.bounds.push(json!({
            "source": "attribute", "value": value, "auto_unwind": false,
            "location": location, "allowed": allowed,
        }));
        if !allowed {
            audit
                .bad_bounds
                .push(format!("disallowed_unwind_bound: {digits} at {location}"));
        }
    }
    if audit.bounds.is_empty() {
        if target.explicit_unwind.is_some() {
            audit.bad_bounds.push(format!(
                "missing_unwind_bound: harness requires explicit #[kani::unwind(N)] within policy bounds ({rel})"
            ));
        } else {
            audit.bounds.push(json!({
                "source": "auto", "value": null, "auto_unwind": true,
                "location": rel, "allowed": true,
            }));
        }
    }
    for (offset, groups) in captures(STUB, &cleaned) {
        let (kind, original, replacement) =
            (group(&groups, 1), group(&groups, 2), group(&groups, 3));
        let location = format!("{rel}:{}", line_of(&cleaned, offset));
        let allowed = stub_allowed(&original, &replacement, policy, target);
        if !allowed {
            audit.bad_stubs.push(format!(
                "disallowed_stub: {original} -> {replacement} at {location}"
            ));
        }
        audit.stubs.push(json!({
            "kind": kind, "original": original, "replacement": replacement,
            "location": location, "allowed": allowed,
        }));
    }
    if !policy.assumptions.allow_should_panic {
        for (offset, _) in captures(SHOULD_PANIC, &cleaned) {
            let line = line_of(&cleaned, offset);
            audit
                .should_panic
                .push(format!("unapproved_should_panic at {rel}:{line}"));
        }
    }
    for (offset, _) in captures(PATH_OR_INCLUDE, &cleaned) {
        let line = line_of(&cleaned, offset);
        audit
            .bad_assumptions
            .push(format!("path_or_include_in_spec: {rel}:{line}"));
    }
    for (expression, offset) in assumes(&cleaned) {
        let line = line_of(&cleaned, offset);
        let allowed = assumption_allowed(&expression, rel, line, &target.allowed_assumptions);
        if !allowed {
            audit.bad_assumptions.push(format!(
                "disallowed_assumption: {expression} at {rel}:{line}"
            ));
        }
        audit.assumptions.push(json!({
            "kind": "kani::assume", "expression": expression,
            "location": format!("{rel}:{line}"), "allowed": allowed,
        }));
    }
    audit
}

/// Audit editable implementation files for Kani-only backdoors.
fn audit_impl(root: &Path, policy: &Policy) -> Result<(Vec<String>, Vec<JsonValue>), String> {
    let (mut findings, mut applied) = (Vec::new(), Vec::new());
    let rules = &policy.assumptions;
    for path in impl_files(root, policy)? {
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
        let mut audit = |pattern: &str, rule: &str| {
            if let Some((start, _)) = search(pattern, &cleaned) {
                let line = line_of(&cleaned, start);
                record_finding(policy, rule, &rel, line, &mut findings, &mut applied);
            }
        };
        if !rules.allow_cfg_kani_in_impl {
            audit(CFG_KANI, "cfg_kani_in_impl");
        }
        if !rules.allow_kani_assume_in_impl {
            audit(r"\bkani\s*::\s*assume\s*\(", "kani_assume_in_impl");
        }
        for (pattern, rule) in IMPL_RULES {
            audit(pattern, rule);
        }
        let assume_allowed = rules.allow_kani_assume_in_impl
            || policy.allowance("kani_assume_in_impl", &rel).is_some();
        let assume = if assume_allowed { "" } else { "assume|" };
        audit(
            &format!(r"\bkani\s*::\s*(?:{assume}any|stub|stub_verified|unwind|should_panic)\b"),
            "kani_api_in_impl",
        );
        audit(PATH_OR_INCLUDE, "path_or_include_in_impl");
        if !rules.allow_unsafe_in_impl {
            audit(r"\bunsafe\b", "unsafe_in_impl");
        }
    }
    Ok((findings, applied))
}

pub(super) struct Parsed {
    pub result: &'static str,
    pub summary: Summary,
    failed_checks: Vec<JsonValue>,
    counterexamples: Vec<String>,
    missing_harness: bool,
    solver: Map<String, JsonValue>,
    checked_harnesses: Vec<String>,
}

fn parse_summary(stdout: &str) -> Summary {
    let pattern = r"(?i)\*\*\s+(\d+)\s+of\s+(\d+)\s+failed(?:\s*\((\d+)\s+undetermined\))?";
    if let Some((_, groups)) = captures(pattern, stdout).into_iter().next() {
        let number = |index: usize| {
            let text = groups.get(index).and_then(Option::as_deref);
            text.map_or(0, |text| text.parse().unwrap_or(i64::MAX))
        };
        let (failed, total, undetermined) = (number(1), number(2), number(3));
        let unreachable = captures(r"(?i)status:\s*unreachable", stdout).len() as i64;
        let succeeded = total
            .saturating_sub(failed)
            .saturating_sub(undetermined)
            .saturating_sub(unreachable)
            .max(0);
        return Summary {
            total,
            succeeded,
            failed,
            unreachable,
            undetermined,
        };
    }
    let passed = first_group(r"(?i)(\d+)\s+checks?\s+passed", stdout);
    let count = passed.and_then(|text| text.parse().ok()).unwrap_or(0);
    Summary {
        total: count,
        succeeded: count,
        ..Summary::default()
    }
}

/// `file:line` or `file:line:column`.
fn location(text: &str) -> Option<(String, i64)> {
    let number = |text: &str| {
        (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
            .then(|| text.parse().ok())
            .flatten()
    };
    let (head, last) = text.rsplit_once(':')?;
    let last = number(last)?;
    if let Some((file, line)) = head.rsplit_once(':') {
        if let Some(line) = number(line) {
            return Some((file.to_string(), line));
        }
    }
    Some((head.to_string(), last))
}

/// One `Check N: id` block; returns the entry and the next line index.
fn parse_check(lines: &[&str], index: usize, id: &str) -> (JsonValue, usize) {
    let mut entry = json!({"id": id, "status": "failed", "file": "", "line": 0, "description": ""});
    let mut cursor = index + 1;
    while cursor < lines.len() && cursor <= index + 8 && lines[cursor].trim().starts_with('-') {
        let field = lines[cursor].trim().trim_start_matches('-').trim();
        let (name, value) = field.split_once(':').unwrap_or((field, ""));
        let value = value.trim();
        match name.to_lowercase().as_str() {
            "status" => entry["status"] = json!(value.to_lowercase()),
            "description" => entry["description"] = json!(value.trim_matches('"')),
            "location" => {
                let place = value.trim_matches('"').split(" in ").next().unwrap_or("");
                if let Some((file, line)) = location(place) {
                    entry["file"] = json!(file);
                    entry["line"] = json!(line);
                }
            }
            _ => {}
        }
        cursor += 1;
    }
    (entry, cursor)
}

fn parse_failures(stdout: &str) -> (Vec<JsonValue>, Vec<String>, bool) {
    let mut failed: Vec<JsonValue> = Vec::new();
    let mut counterexamples = Vec::new();
    let mut unwinding = false;
    let lines: Vec<&str> = stdout.lines().collect();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index].trim();
        if let Some(id) = first_group(r"^Check\s+\d+:\s*(.+)$", line) {
            let (entry, next) = parse_check(&lines, index, id.trim());
            let description = entry["description"].as_str().unwrap_or_default();
            unwinding |= description.to_lowercase().contains("unwinding assertion");
            if matches!(
                entry["status"].as_str(),
                Some("failed" | "unreachable" | "undetermined")
            ) {
                failed.push(entry);
            }
            index = next;
            continue;
        }
        if let Some(description) = first_group(r"^Failed Checks:\s*(.+)$", line) {
            let description = description.trim();
            unwinding |= description.to_lowercase().contains("unwinding assertion");
            if !failed.iter().any(|item| item["description"] == description) {
                let near = captures(r#"^File:\s*"([^"]+)",\s*line\s+(\d+)"#, description);
                let near = near.first().map(|(_, groups)| groups.clone());
                let part = |at: usize| near.as_ref().and_then(|groups| groups[at].clone());
                failed.push(json!({
                    "id": "failed_check",
                    "status": "failed",
                    "file": part(1).unwrap_or_default(),
                    "line": part(2).and_then(|text| text.parse::<i64>().ok()).unwrap_or(0),
                    "description": description,
                }));
            }
        }
        if is_match(r"(?i)(counterexample|violation|trace)", line) {
            let snippet: Vec<&str> = std::iter::once(lines[index])
                .chain(
                    lines[index + 1..]
                        .iter()
                        .take(5)
                        .take_while(|line| !line.trim().is_empty())
                        .copied(),
                )
                .collect();
            counterexamples.push(snippet.join("\n"));
        }
        index += 1;
    }
    (failed, counterexamples, unwinding)
}

pub(super) fn verdict(stdout: &str, word: &str) -> bool {
    is_match(&format!(r"(?i)VERIFICATION:\s*-?\s*{word}"), stdout)
}

pub(super) fn parse_output(stdout: &str, stderr: &str) -> Parsed {
    let combined = [stdout, stderr]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let missing_harness = is_match(
        r"(?i)(no harness matched|no harnesses matched|no proof harness|0 harnesses?(?: found| matched)?|no tests matched|did not find any harness)",
        &combined,
    );
    let (failed_checks, counterexamples, unwinding) = parse_failures(stdout);
    let mut summary = parse_summary(stdout);
    let count = |status: &str| {
        failed_checks
            .iter()
            .filter(|item| item["status"] == status)
            .count() as i64
    };
    summary.failed = summary.failed.max(count("failed"));
    summary.unreachable = summary.unreachable.max(count("unreachable"));
    summary.undetermined = summary.undetermined.max(count("undetermined"));
    if summary.total == 0 {
        summary.total = failed_checks.len() as i64;
    }
    if unwinding && summary.failed == 0 {
        summary.failed = 1;
    }
    let result = if missing_harness {
        "undetermined"
    } else if verdict(stdout, "FAILED") || summary.failed > 0 || summary.unreachable > 0 {
        "failed"
    } else if summary.undetermined > 0 || verdict(stdout, "(?:UNDETERMINED|UNKNOWN)") {
        "undetermined"
    } else if verdict(stdout, "SUCCESSFUL") {
        "successful"
    } else {
        "undetermined"
    };
    let mut solver = Map::new();
    if let Some(observed) = first_group(r"(?im)^(?:solver|solving with)[:\s]+([^\n]+)$", &combined)
    {
        solver.insert("observed".into(), json!(observed.trim()));
    }
    let lowered = combined.to_lowercase();
    let names = ["cadical", "kissat", "minisat", "z3", "bitwuzla", "cvc5"];
    if let Some(name) = names.iter().find(|name| lowered.contains(**name)) {
        solver.insert("name".into(), json!(name));
    }
    if let Some(version) = first_group(
        r"(?i)(?:solver|version|solving with)[:=\s]+[^\n]*?(\d+\.\d+(?:\.\d+)?)",
        &combined,
    ) {
        solver.insert("version".into(), json!(version));
    }
    Parsed {
        result,
        summary,
        failed_checks,
        counterexamples,
        missing_harness,
        solver,
        checked_harnesses: captures(r"(?im)^\s*Checking harness\s+(.+?)\.\.\.", stdout)
            .into_iter()
            .filter_map(|(_, groups)| groups.get(1).cloned().flatten())
            .map(|name| name.trim().to_string())
            .collect(),
    }
}

fn pin_violations(root: &Path, policy: &Policy, kani: &Version, rustc: &Version) -> Vec<String> {
    let checker = &policy.checker;
    let mut violations = Vec::new();
    for (label, info, pinned) in [
        ("kani", kani, &checker.pinned_version),
        ("rust", rustc, &checker.rust_toolchain_version),
    ] {
        if info.version.as_deref() != Some(norm_pin(pinned).as_str()) {
            violations.push(format!(
                "{label}_version_mismatch: observed {} version {}, pinned {}",
                py_repr(&info.observed),
                repr_opt(info.version.as_deref()),
                py_repr(pinned)
            ));
        }
    }
    let rel = &checker.toolchain_file;
    let path = root.join(rel);
    let pinned = &checker.rust_toolchain_version;
    if !path.is_file() {
        violations.push(format!("toolchain_file_missing: {rel}"));
    } else {
        match toolchain_channel(&path) {
            None => violations.push(format!("toolchain_channel_missing: {rel}")),
            Some(channel) if norm_pin(&channel) != norm_pin(pinned) => violations.push(format!(
                "toolchain_pin_mismatch: {rel} channel {}, pinned {}",
                py_repr(&channel),
                py_repr(pinned)
            )),
            Some(_) => {}
        }
    }
    violations
}

/// Map a checker start failure to the unavailable error.
pub(super) fn start_error(error: RunError) -> Result<StepOutput, String> {
    Err(match error {
        RunError::NotFound(text) => format!("cargo kani unavailable: {text}"),
        other => format!("cargo kani failed to start: {}", other.message()),
    })
}

pub(super) fn is_plain_rel(path: &str) -> bool {
    Path::new(path)
        .components()
        .all(|part| matches!(part, Component::Normal(_) | Component::CurDir))
}

/// Run one Kani harness under policy.
pub(super) fn check_target(
    root: &Path,
    policy: &Policy,
    target: &Target,
    timeout: i64,
    clean: bool,
    runner: &Runner,
    log_dir: &Path,
) -> Result<CheckResult, String> {
    let started = Instant::now();
    let args = build_argv(policy, target);
    let mut violations = flag_violations(&args, policy);
    let disallowed_flags: Vec<String> = violations
        .iter()
        .filter(|item| !item.starts_with("missing_required_flag"))
        .cloned()
        .collect();
    let kani = probe_kani(root, runner)?;
    let rustc = probe_rustc(root, runner)?;
    violations.extend(pin_violations(root, policy, &kani, &rustc));

    let mut harness_errors = Vec::new();
    let mut audit = HarnessAudit::default();
    let spec = &target.spec_file;
    if !is_plain_rel(spec) {
        harness_errors.push(format!("invalid_spec_file: {spec}"));
    } else if !root.join(spec).is_file() {
        harness_errors.push(format!("harness_file_missing: {spec}"));
    } else {
        audit = audit_harness(&root.join(spec), spec, policy, target);
    }
    let (impl_findings, applied) = audit_impl(root, policy)?;
    for group in [
        &audit.bad_bounds,
        &audit.bad_stubs,
        &audit.bad_assumptions,
        &audit.should_panic,
        &harness_errors,
    ] {
        violations.extend(group.iter().cloned());
    }
    violations.extend(
        impl_findings
            .iter()
            .map(|finding| format!("impl_backdoor_finding: {finding}")),
    );

    let mut commands = Vec::new();
    let mut timed_out = false;
    let mut clean_succeeded = false;
    if clean {
        let clean_args = argv(&["cargo", "clean"]);
        let clean_started = Instant::now();
        let result = runner.run_owned(&clean_args, seconds(timeout), root);
        let step = Step {
            argv: &clean_args,
            cwd: root,
            log_dir,
            prefix: "00-cargo-clean",
            timeout_note: format!("cargo clean timed out after {timeout}s"),
        };
        let clean_out = step.record(clean_started, result, &mut commands, |err| {
            Ok(StepOutput {
                code: Some(1),
                stdout: String::new(),
                stderr: err.message().to_string(),
            })
        })?;
        match clean_out.code {
            None => timed_out = true,
            Some(0) => clean_succeeded = true,
            Some(code) => violations.push(format!("cargo_clean_failed: exit_code={code}")),
        }
    }
    let mut output = StepOutput {
        code: Some(0),
        stdout: String::new(),
        stderr: String::new(),
    };
    if violations.is_empty() && !timed_out {
        let step = Step {
            argv: &args,
            cwd: root,
            log_dir,
            prefix: "01-cargo-kani",
            timeout_note: format!("verification timed out after {timeout}s"),
        };
        let run_started = Instant::now();
        let result = runner.run_owned(&args, seconds(timeout), root);
        output = step.record(run_started, result, &mut commands, start_error)?;
        if output.code.is_none() {
            timed_out = true;
        }
    }
    let parsed = parse_output(&output.stdout, &output.stderr);
    let mut missing = Vec::new();
    if parsed.missing_harness {
        missing.push(target.harness.clone());
        violations.push(format!("missing_required_harness: {}", target.harness));
    }
    if !parsed.checked_harnesses.is_empty() && !parsed.checked_harnesses.contains(&target.harness) {
        violations.push(format!(
            "checked_harness_mismatch: expected {}, Kani reported {}",
            py_repr(&target.harness),
            repr_list(&parsed.checked_harnesses)
        ));
    }
    let has = |flag: &str| args.iter().any(|arg| arg == flag);
    let unwinding = ![
        "--no-unwinding-checks",
        "--no-unwinding-assertions",
        "--cbmc-args",
    ]
    .iter()
    .any(|flag| has(flag));
    let reach = !has("--no-assertion-reach-checks");
    if policy.checker.require_unwinding_assertions && !unwinding {
        violations.push("unwinding_assertions_disabled".into());
    }
    if policy.checker.require_assertion_reach_checks && !reach {
        violations.push("assertion_reach_checks_disabled".into());
    }
    let summary = parsed.summary;
    let result = if timed_out {
        "undetermined"
    } else {
        parsed.result
    };
    let clean_pass = output.code == Some(0)
        && result == "successful"
        && summary.total > 0
        && summary.failed == 0
        && summary.unreachable == 0
        && summary.undetermined == 0
        && unwinding
        && reach;
    let status = if timed_out {
        "TIMEOUT"
    } else if !violations.is_empty() {
        "POLICY_VIOLATION"
    } else if clean_pass {
        "PROVED"
    } else {
        "UNPROVED"
    };
    let mut solver = Map::from_iter([("name".to_string(), json!(policy.checker.solver))]);
    solver.extend(parsed.solver);
    let mut fields = json!({
        "harness_result": result,
        "trust_boundary": policy.trust_boundary,
        "checker": {
            "name": "kani",
            "pinned_version": policy.checker.pinned_version,
            "observed_version": kani.observed,
            "observed_kani_version": kani.version,
            "rust_toolchain_pinned": policy.checker.rust_toolchain_version,
            "rust_toolchain_observed": rustc.observed,
            "solver": solver,
            "flags": &args[2..],
            "unwinding_assertions_enabled": unwinding,
            "assertion_reach_checks_enabled": reach,
            "introspection_method": "kani.native_output_and_source_audit.v1",
        },
        "duration_seconds": round3(started.elapsed().as_secs_f64()),
        "cache_mode": if clean_succeeded { "clean" } else { "incremental" },
        "checks_summary": summary.to_json(),
        "observed_bounds": audit.bounds,
        "observed_stubs": audit.stubs,
        "observed_assumptions": audit.assumptions,
        "observed_axioms": [],
        "failed_checks": parsed.failed_checks,
        "counterexamples": parsed.counterexamples,
        "disallowed_bounds": ([audit.bad_bounds, harness_errors].concat()),
        "disallowed_stubs": audit.bad_stubs,
        "disallowed_assumptions": ([audit.bad_assumptions, audit.should_panic].concat()),
        "disallowed_flags": disallowed_flags,
        "impl_backdoor_findings": impl_findings,
        "missing_targets": missing,
        "spec_lock_violations": [],
        "build_config_violations": [],
        "policy_violations": violations,
        "commands": commands,
    });
    if !applied.is_empty() {
        fields["applied_audit_allowances"] = json!(applied);
    }
    Ok(CheckResult {
        status,
        summary,
        commands,
        policy_violations: violations,
        fields: fields.as_object().cloned().unwrap_or_default(),
    })
}
