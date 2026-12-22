//! Config, bootstrap file, skill, inbox, push-gate and runtime checks.

use std::path::Path;
use std::time::Duration;

use brigade_verify_engine::work_push::RECEIPT_LIMIT;
use serde_json::Value;

use super::{Context, check};
use crate::commands::work_verify_push_gate::{Repository, describe, git_with_timeout, status};
use crate::hooks::doctor::DoctorCheck;
use crate::hooks::doctor::DoctorStatus::{Fail, Info, Ok as Pass, Warn};
use crate::work_mode::{existing_config_path, supported_config};

const DEFAULT_WIRED_SKILLS: [&str; 2] = ["brigade-work", "ultra-work-scout"];
const LEGACY_TIMEOUT_KEY: &str = "graphtrail_delta_timeout_seconds";
const TIMEOUT_KEY: &str = "code_graph_delta_timeout_seconds";
const DEFAULT_VERIFY_RUNS_KEEP: u64 = 50;
const GIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Harnesses with a handoff inbox at `.<name>/memory-handoffs` (`selection.WRITER_INBOXES`).
pub(super) const WRITER_HARNESSES: [&str; 19] = [
    "claude",
    "codex",
    "opencode",
    "antigravity",
    "pi",
    "cursor",
    "aider",
    "goose",
    "continue",
    "copilot",
    "qwen",
    "kimi",
    "adal",
    "openhands",
    "grok",
    "amp",
    "crush",
    "hermes",
    "devin",
];

/// Whether the workspace config loads. Python treats a broken config as an unwired target.
pub(super) fn config_check(ctx: &Context) -> DoctorCheck {
    let name = "config: .brigade/config.json";
    match &ctx.config {
        Err(error) => check(Fail, name, format!("invalid: {error}")),
        Ok(None) => check(
            Warn,
            name,
            "missing; run `brigade init` to wire this target",
        ),
        Ok(Some(config)) => {
            let list = |items: &[String]| match items {
                [] => "(none)".to_string(),
                items => items.join(","),
            };
            let path = existing_config_path(&ctx.target).unwrap_or_else(|| ctx.target.clone());
            check(
                Pass,
                name,
                format!(
                    "{} (depth={}, harnesses={}, owner={}, includes={}, work.mode={})",
                    path.display(),
                    config.depth,
                    list(&config.harnesses),
                    config.owner,
                    list(&config.includes),
                    config.work_mode
                ),
            )
        }
    }
}

pub(super) fn legacy_checks(target: &Path) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    if !target.join(".brigade/code-graph/code-graph.db").is_file()
        && target.join(".graphtrail/graphtrail.db").is_file()
    {
        checks.push(check(
            Info,
            "code graph index layout",
            "legacy index ignored. Run `brigade code sync`",
        ));
    }
    if supported_config(target).is_some_and(|config| config.contains_key(LEGACY_TIMEOUT_KEY)) {
        checks.push(check(
            Warn,
            "unknown config key",
            format!(
                "{LEGACY_TIMEOUT_KEY} is ignored. If needed, set {TIMEOUT_KEY} and remove {LEGACY_TIMEOUT_KEY}."
            ),
        ));
    }
    checks
}

pub(super) fn file_checks(target: &Path) -> Vec<DoctorCheck> {
    [
        ("AGENTS.md", true),
        ("CLAUDE.md", false),
        ("MEMORY.md", false),
        ("TOOLS.md", false),
        ("USER.md", false),
        ("SAFETY_RULES.md", false),
        ("INSTALL_FOR_AGENTS.md", false),
    ]
    .into_iter()
    .map(|(name, required)| {
        let path = target.join(name);
        let shown = path.display();
        let (status, detail) = if path.is_file() {
            (Pass, shown.to_string())
        } else if required {
            (Fail, format!("missing at {shown}"))
        } else {
            (Warn, format!("not present at {shown}"))
        };
        check(status, format!("bootstrap: {name}"), detail)
    })
    .collect()
}

pub(super) fn agents_quality_check(target: &Path) -> Option<DoctorCheck> {
    let raw = std::fs::read(target.join("AGENTS.md")).ok()?;
    let text = String::from_utf8_lossy(&raw).to_lowercase();
    let missing: Vec<&str> = [
        ("definition of done", "a 'Definition of Done' section"),
        ("handoff", "a memory-handoff section"),
    ]
    .into_iter()
    .filter(|(needle, _)| !text.contains(needle))
    .map(|(_, label)| label)
    .collect();
    let name = "agents-quality: AGENTS.md";
    Some(if missing.is_empty() {
        check(Pass, name, "states a definition of done and a handoff path")
    } else {
        check(
            Warn,
            name,
            format!(
                "missing {}; agents work better with explicit done criteria and a handoff footer",
                missing.join(", ")
            ),
        )
    })
}

pub(super) fn default_skill_checks(target: &Path, harnesses: &[String]) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    for harness in harnesses {
        // Antigravity reads the shared `.agents/` workspace root.
        let root = match harness.as_str() {
            "antigravity" => "agents",
            name => name,
        };
        let name = format!("adapter: skills: {harness} default wired");
        let dirs = DEFAULT_WIRED_SKILLS.map(|skill| (skill, format!(".{root}/skills/{skill}")));
        let missing: Vec<_> = dirs
            .iter()
            .filter(|(_, dir)| !target.join(dir).join("SKILL.md").is_file())
            .collect();
        if missing.is_empty() {
            checks.push(check(
                Pass,
                name,
                format!(
                    "{} skill(s): {}",
                    dirs.len(),
                    dirs.each_ref().map(|(_, dir)| dir.as_str()).join(", ")
                ),
            ));
            continue;
        }
        for (skill, dir) in missing {
            checks.push(check(
                Warn,
                format!("{name}: {skill}"),
                format!(
                    "harness={harness} skill={skill} missing {dir}/SKILL.md; fix: brigade skills install {skill} --workspace {} --target {harness}",
                    target.display()
                ),
            ));
        }
    }
    checks
}

pub(super) fn orphan_inbox_checks(target: &Path, harnesses: &[String]) -> Vec<DoctorCheck> {
    WRITER_HARNESSES
        .into_iter()
        .filter(|name| !harnesses.iter().any(|selected| selected == name))
        .filter_map(|name| {
            let inbox = target.join(format!(".{name}/memory-handoffs"));
            inbox.is_dir().then(|| {
                check(
                    Warn,
                    format!("adapter: orphan: {name} inbox"),
                    format!(
                        "{} exists but {name} is not in config; remove or add to config (unselected harness)",
                        inbox.display()
                    ),
                )
            })
        })
        .collect()
}

/// `publish_doctor.push_gate_checks` and the target rows of `_check_publish_gate`.
pub(super) fn push_gate_checks(target: &Path) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    match Repository::locate(target)
        .and_then(|repo| repo.map(|repo| Ok((status(&repo)?, repo))).transpose())
    {
        Err(_) => checks.push(check(
            Warn,
            "verify push gate",
            "could not inspect the hook or its log",
        )),
        Ok(None) => {}
        Ok(Some((info, repo))) => {
            let flag = |key: &str| info.get(key).and_then(Value::as_bool) == Some(true);
            let mode = info.get("mode").and_then(Value::as_str);
            let severity = if mode == Some("enforce") && !flag("enforce_effective") {
                Fail
            } else if flag("invalid_mode")
                || info.get("ignored_mode").is_some_and(|mode| !mode.is_null())
                || (mode == Some("warn") && (!flag("will_run") || !flag("current")))
            {
                Warn
            } else {
                Info
            };
            checks.push(check(severity, "verify push gate", describe(&info, true)));
            let keep = supported_config(&repo.root)
                .and_then(|config| config.get("verify_runs_keep")?.as_u64())
                .unwrap_or(DEFAULT_VERIFY_RUNS_KEEP);
            if keep > RECEIPT_LIMIT as u64 {
                checks.push(check(
                    Warn,
                    "verify run retention",
                    format!(
                        "verify_runs_keep is {keep} in .brigade/config.json; the push gate can scan at most {RECEIPT_LIMIT}."
                    ),
                ));
            }
        }
    }

    let hook = target.join("hooks").join("pre-push");
    let name = "publish: hooks/pre-push";
    if hook.is_file() {
        checks.push(check(Pass, name, hook.display().to_string()));
        if !is_executable(&hook) {
            checks.push(check(
                Warn,
                name,
                "exists but is not executable for this process; mark hooks/pre-push executable for your Git hook host",
            ));
        }
    } else {
        checks.push(check(Warn, name, format!("missing at {}", hook.display())));
    }
    checks
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// The CLI version and the Git work tree, which Python's doctor does not report.
pub(super) fn runtime_checks(target: &Path) -> Vec<DoctorCheck> {
    let version = check(
        Info,
        "cli: version",
        format!("brigade {} (Rust CLI)", env!("CARGO_PKG_VERSION")),
    );
    let name = "git: worktree";
    let args = [
        "rev-parse",
        "--path-format=absolute",
        "--show-toplevel",
        "--git-dir",
        "--git-common-dir",
    ];
    let worktree = match git_with_timeout(target, &args, GIT_TIMEOUT) {
        Err(error) => check(Warn, name, error),
        Ok(output) if output.status != 0 => {
            check(Info, name, "target is not inside a Git work tree")
        }
        Ok(output) => {
            let lines: Vec<&str> = output.stdout.lines().collect();
            match lines[..] {
                [root, git_dir, common] => {
                    let kind = if git_dir == common { "main" } else { "linked" };
                    check(Pass, name, format!("{kind} work tree at {root}"))
                }
                _ => check(Warn, name, "unexpected `git rev-parse` output"),
            }
        }
    };
    vec![version, worktree]
}
