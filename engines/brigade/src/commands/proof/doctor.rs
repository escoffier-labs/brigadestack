//! `brigade proof doctor`: policy, lock, toolchain and receipt checks.

use std::path::Path;

use serde_json::json;

use super::lock::{self, LockFlags, Mode};
use super::policy::{self, CheckerName, POLICY_PATH_REL, Policy, policy_path};
use super::util::{Report, py_str};
use super::{ProofDoctorArgs, kani, lean4, receipt, require_target_dir};
use crate::CommandOutcome;
use crate::commands::json_pretty;
use crate::commands::security_models::check_git_ignored;

/// Ordered from best to worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Ok,
    Warn,
    Manual,
    Fail,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::Ok => "OK",
            Level::Warn => "WARN",
            Level::Manual => "MANUAL",
            Level::Fail => "FAIL",
        }
    }
}

struct Check {
    level: Level,
    name: &'static str,
    detail: String,
}

fn check(level: Level, name: &'static str, detail: impl Into<String>) -> Check {
    Check {
        level,
        name,
        detail: detail.into(),
    }
}

/// Joined findings whose level is the worst one added.
struct Findings {
    level: Level,
    parts: Vec<String>,
}

impl Findings {
    fn new() -> Findings {
        Findings {
            level: Level::Ok,
            parts: Vec::new(),
        }
    }

    fn add(&mut self, level: Level, part: impl Into<String>) {
        self.level = self.level.max(level);
        self.parts.push(part.into());
    }

    fn into_check(self, name: &'static str) -> Check {
        check(self.level, name, self.parts.join("; "))
    }
}

fn tracked_check(root: &Path, policy: &Policy) -> Check {
    let name = "proof: policy tracked";
    let shown = policy_path(root).display().to_string();
    if policy::is_tracked(root, POLICY_PATH_REL) {
        check(Level::Ok, name, shown)
    } else if policy.require_tracked_policy {
        check(
            Level::Fail,
            name,
            format!("policy file is not git-tracked: {shown}"),
        )
    } else {
        check(
            Level::Warn,
            name,
            format!("policy file is not git-tracked (require_tracked_policy is off): {shown}"),
        )
    }
}

fn gitignore_check(root: &Path) -> Check {
    let name = "proof: gitignore";
    if check_git_ignored(root, &policy_path(root)) == "yes" {
        return check(
            Level::Fail,
            name,
            format!("{POLICY_PATH_REL} is git-ignored; the policy must be tracked, not ignored"),
        );
    }
    let state = check_git_ignored(root, &root.join(".brigade").join("proof"));
    if matches!(state.as_str(), "yes" | "outside-target") {
        check(
            Level::Ok,
            name,
            format!(".brigade/proof is ignored ({state})"),
        )
    } else {
        check(
            Level::Warn,
            name,
            format!(".brigade/proof is not git-ignored ({state}); receipt logs may be committed"),
        )
    }
}

fn lock_check(root: &Path, policy: &Policy, explicit: Option<&str>, flags: LockFlags) -> Check {
    let name = "proof: lock";
    let checked = lock::resolve_base(root, explicit)
        .and_then(|base| lock::check(root, policy, &base, flags).map(|lock| (base, lock)));
    let (base, lock) = match checked {
        Ok(done) => done,
        Err(err) => return check(Level::Fail, name, format!("lock check failed: {err}")),
    };
    let violations = lock.violations();
    if !violations.is_empty() {
        return check(Level::Fail, name, violations.join("; "));
    }
    match lock.mode {
        Mode::Strict => check(
            Level::Ok,
            name,
            format!("locked spec/config/policy unchanged against {base}"),
        ),
        Mode::Bootstrap => match policy::dirty_paths(root) {
            Err(err) => check(
                Level::Fail,
                name,
                format!("bootstrap clean-worktree check failed: {err}"),
            ),
            Ok(dirty) if !dirty.is_empty() => check(
                Level::Fail,
                name,
                format!(
                    "bootstrap requires a clean committed worktree ({} dirty path(s))",
                    dirty.len()
                ),
            ),
            Ok(_) => check(
                Level::Ok,
                name,
                format!(
                    "bootstrap against {base} ({} newly added locked file(s))",
                    lock.changed.len()
                ),
            ),
        },
        Mode::Repin if lock.changed.is_empty() => check(
            Level::Ok,
            name,
            format!("re-pin mode against {base} (no locked files changed)"),
        ),
        Mode::Repin => {
            let changed: Vec<String> = lock
                .changed
                .iter()
                .map(|item| format!("{}:{}", item.change(), item.path()))
                .collect();
            check(
                Level::Manual,
                name,
                format!(
                    "intentional re-pin against {base} (human review required): {}",
                    changed.join(", ")
                ),
            )
        }
    }
}

fn compare_file(
    found: &mut Findings,
    label: &str,
    file: &str,
    value: Option<String>,
    tool: &str,
    pinned: &str,
) {
    let Some(value) = value else {
        found.add(
            Level::Warn,
            format!("toolchain file missing or unreadable: {file}"),
        );
        return;
    };
    let expected = kani::version_core(pinned);
    match kani::version_core(&value) {
        None => found.add(
            Level::Warn,
            format!("{label} {value} (cannot compare to pinned {tool} {pinned})"),
        ),
        Some(core) if expected.is_some_and(|expected| expected != core) => found.add(
            Level::Fail,
            format!("{label} {value} != pinned {tool} {pinned}"),
        ),
        Some(_) => found.add(Level::Ok, format!("{label} {value}")),
    }
}

fn compare_probe(
    found: &mut Findings,
    tool: &str,
    probe: Result<kani::Version, String>,
    pinned: &str,
) {
    let info = match probe {
        Ok(info) => info,
        Err(err) => return found.add(Level::Manual, err),
    };
    let observed = &info.observed;
    let version = info.version.as_deref().unwrap_or(observed);
    match (kani::version_core(version), kani::version_core(pinned)) {
        (Some(version), Some(expected)) if version == expected => {
            found.add(Level::Ok, format!("{tool} {observed}"));
        }
        (Some(_), Some(_)) => {
            found.add(Level::Fail, format!("{tool} {observed} != pinned {pinned}"))
        }
        _ => found.add(
            Level::Warn,
            format!("{tool} {observed} (cannot compare to pinned {pinned})"),
        ),
    }
}

fn toolchain_check(root: &Path, policy: &Policy, probe: bool) -> Check {
    let checker = &policy.checker;
    let (file, pinned) = (&checker.toolchain_file, &checker.pinned_version);
    let mut found = Findings::new();
    if checker.name == CheckerName::Lean4 {
        let value = lean4::read_toolchain(&root.join(file));
        compare_file(&mut found, "toolchain", file, value, "lean", pinned);
        found.add(Level::Ok, format!("lean pin {pinned}"));
        if probe {
            let runner = lean4::runner();
            compare_probe(&mut found, "lean", lean4::probe_lean(root, &runner), pinned);
            match lean4::probe_lake(root, &runner) {
                Ok(info) => found.add(Level::Ok, format!("lake {}", info.observed)),
                Err(err) => found.add(Level::Manual, err),
            }
        }
    } else {
        let rust = &checker.rust_toolchain_version;
        let value = kani::toolchain_channel(&root.join(file));
        compare_file(&mut found, "toolchain channel", file, value, "rust", rust);
        found.add(Level::Ok, format!("kani pin {pinned}; rust pin {rust}"));
        if probe {
            let runner = kani::runner();
            compare_probe(&mut found, "kani", kani::probe_kani(root, &runner), pinned);
            compare_probe(&mut found, "rustc", kani::probe_rustc(root, &runner), rust);
        }
    }
    found.into_check("proof: toolchain")
}

fn recheck_check(root: &Path, policy: &Policy, probe: bool) -> Check {
    let name = "proof: kernel-recheck";
    let tool = &policy.checker.recheck_tool;
    let required = policy.checker.recheck_required;
    if !probe {
        return if required {
            check(
                Level::Warn,
                name,
                format!("{tool} required for gate (offline; not probed)"),
            )
        } else {
            check(
                Level::Ok,
                name,
                format!("{tool} optional (offline; not probed)"),
            )
        };
    }
    let (available, detail) = lean4::probe_recheck(root, &lean4::runner());
    if available {
        check(Level::Ok, name, format!("{tool} available ({detail})"))
    } else if required {
        check(
            Level::Fail,
            name,
            format!("{tool} required for gate but unavailable: {detail}"),
        )
    } else {
        check(
            Level::Warn,
            name,
            format!(
                "{tool} unavailable (optional; kernel_recheck.required_for_gate is false): {detail}"
            ),
        )
    }
}

fn allowances_check(policy: &Policy) -> Option<Check> {
    let entries = &policy.assumptions.audit_allowances;
    let parts: Vec<String> = entries
        .iter()
        .map(|entry| {
            let text = format!("{} -> [{}]", entry.rule, entry.paths.join(", "));
            if entry.reason.is_empty() {
                text
            } else {
                format!("{text} ({})", entry.reason)
            }
        })
        .collect();
    (!parts.is_empty()).then(|| check(Level::Ok, "proof: audit-allowances", parts.join("; ")))
}

fn receipts_check(root: &Path, policy: &Policy) -> Check {
    let name = "proof: receipts";
    let digests = match policy::digests(root, policy) {
        Ok(digests) => digests,
        Err(err) => {
            return check(
                Level::Fail,
                name,
                format!("cannot compute freshness inputs: {err}"),
            );
        }
    };
    let git = policy::git_identity(root);
    let mut found = Findings::new();
    for target in &policy.targets {
        let id = &target.id;
        let payload = match receipt::latest(root, id) {
            Ok(Some(payload)) => payload,
            Ok(None) => {
                found.add(Level::Warn, format!("{id}: missing receipt"));
                continue;
            }
            Err(err) => {
                found.add(Level::Fail, format!("{id}: corrupt receipt: {err}"));
                continue;
            }
        };
        let stale = receipt::stale_fields(root, &payload, &digests, &git);
        match py_str(payload.get("status")).as_str() {
            "SPEC_CHALLENGE" => found.add(
                Level::Manual,
                format!("{id}: SPEC_CHALLENGE (human review required)"),
            ),
            "PROVED" if stale.is_empty() => found.add(Level::Ok, format!("{id}: PROVED fresh")),
            "PROVED" => found.add(
                Level::Warn,
                format!("{id}: stale PROVED ({})", stale.join(", ")),
            ),
            status => found.add(Level::Fail, format!("{id}: {status}")),
        }
    }
    if policy.targets.is_empty() {
        found.add(Level::Ok, "no required targets");
    }
    found.into_check(name)
}

fn checks(root: &Path, args: &ProofDoctorArgs) -> Vec<Check> {
    let policy = match policy::load(root) {
        Ok(policy) => policy,
        Err(err) => return vec![check(Level::Fail, "proof: policy", err)],
    };
    let probe = !args.offline;
    let flags = LockFlags {
        allow_bootstrap: args.allow_bootstrap,
        allow_repin: args.allow_repin,
    };
    let mut checks = vec![
        check(
            Level::Ok,
            "proof: policy",
            format!(
                "{} ({} required target(s))",
                policy_path(root).display(),
                policy.targets.len()
            ),
        ),
        tracked_check(root, &policy),
        gitignore_check(root),
        lock_check(root, &policy, args.policy_base.as_deref(), flags),
        toolchain_check(root, &policy, probe),
    ];
    if policy.checker.name == CheckerName::Lean4 {
        checks.push(recheck_check(root, &policy, probe));
    }
    checks.extend(allowances_check(&policy));
    checks.push(receipts_check(root, &policy));
    checks
}

pub(super) fn run(args: &ProofDoctorArgs) -> CommandOutcome {
    let root = match require_target_dir(&args.target) {
        Ok(root) => root,
        Err(outcome) => return outcome,
    };
    let mut report = Report::default();
    if args.allow_bootstrap && args.allow_repin {
        return report.fail("--allow-bootstrap and --allow-repin are mutually exclusive");
    }
    if let Some(base) = args
        .policy_base
        .as_deref()
        .filter(|base| base.starts_with('-'))
    {
        return report.fail(&format!("--policy-base must not start with '-': {base}"));
    }
    let checks = checks(&root, args);
    let count = |level: Level| checks.iter().filter(|check| check.level == level).count();
    let failed = count(Level::Fail);
    if args.json {
        let rows: Vec<_> = checks
            .iter()
            .map(|check| {
                json!({
                    "status": check.level.as_str(),
                    "name": check.name,
                    "detail": check.detail,
                })
            })
            .collect();
        report.out(json_pretty(&json!({
            "target": root.display().to_string(),
            "policy_present": policy::policy_present(&root),
            "checks": rows,
            "summary": {
                "total": checks.len(),
                "ok": count(Level::Ok),
                "warn": count(Level::Warn),
                "manual": count(Level::Manual),
                "failed": failed,
            },
            "ready": failed == 0,
        })));
    } else {
        for check in &checks {
            report.out(format!(
                "[{}] {}: {}",
                check.level.as_str(),
                check.name,
                check.detail
            ));
        }
        report.out(format!(
            "proof doctor: {} checks, {failed} failed",
            checks.len()
        ));
    }
    report.finish(u8::from(failed > 0))
}
