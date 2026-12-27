//! Agent-facing doctor output (`--agent`), mirroring `src/brigade/doctor_agent.py`.

use std::path::Path;

use serde_json::{Value, json};

use super::stations::{CheckScope, CheckStatus, ScopedCheck};
use super::{Context, DEFERRED};
use crate::commands::json_pretty;

fn severity_for(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Fail => "error",
        CheckStatus::Warn => "warn",
        CheckStatus::Manual => "manual",
        CheckStatus::Info => "info",
        CheckStatus::Ok => "ok",
    }
}

fn harness_for_check_name(name: &str) -> Option<&'static str> {
    let prefixes = [
        ("openclaw:", "openclaw"),
        ("hermes:", "hermes"),
        ("claude work loop", "claude"),
        ("adapter: skills: claude", "claude"),
        ("adapter: skills: codex", "codex"),
        ("adapter: skills: cursor", "cursor"),
        ("adapter: skills: openclaw", "openclaw"),
        ("adapter: skills: hermes", "hermes"),
        ("adapter: skills: gemini", "gemini"),
    ];
    prefixes
        .iter()
        .find_map(|(pfx, harness)| name.starts_with(pfx).then_some(*harness))
}

fn harness_artifacts_present(target: &Path, harness: &str) -> bool {
    match harness {
        "openclaw" => {
            target.join(".openclaw").exists() || target.join(".brigade/openclaw").exists()
        }
        "hermes" => target.join(".hermes").exists() || target.join(".brigade/hermes").exists(),
        "claude" => target.join(".claude").exists() || target.join("CLAUDE.md").exists(),
        "codex" => target.join(".codex").exists() || target.join("AGENTS.md").exists(),
        "cursor" => target.join(".cursor").exists() || target.join(".cursorrules").exists(),
        "gemini" => target.join(".gemini").exists() || target.join("GEMINI.md").exists(),
        _ => true,
    }
}

fn explanation_for(name: &str) -> &'static str {
    let table = [
        (
            "security:",
            "Local security scan config and evidence so health and release checks have something truthful to read.",
        ),
        (
            "openclaw:",
            "OpenClaw host wiring Brigade expects for memory handoffs and care schedules.",
        ),
        (
            "hermes:",
            "Hermes harness adapter files and handoff inboxes Brigade projects into.",
        ),
        (
            "instruction-chain:",
            "Estimated harness instruction chain and consumer truncation cap, kept separate from Brigade's advisory per-file bootstrap budgets.",
        ),
        (
            "bootstrap-budget:",
            "Startup files agents load every session; missing or overgrown files truncate context or leave the agent without Brigade guidance.",
        ),
        (
            "bootstrap:",
            "Startup files agents load every session; missing or overgrown files truncate context or leave the agent without Brigade guidance.",
        ),
        (
            "agents-quality:",
            "AGENTS.md quality so agents see an explicit definition of done and a memory-handoff path.",
        ),
        (
            "receipts:",
            "Receipt digest integrity for verify runs and outcomes so drift is visible.",
        ),
        (
            "mcp:",
            "MCP catalog and adapter projection health for the selected harnesses.",
        ),
        (
            "outcome loop:",
            "Verify-and-capture outcome loop health so verified learning can promote and rank skills.",
        ),
        (
            "claude work loop",
            "Keeps Claude Code hooked into Brigade's verify-and-capture work loop.",
        ),
    ];
    table
        .iter()
        .find_map(|(pfx, exp)| name.starts_with(pfx).then_some(*exp))
        .unwrap_or("Workspace doctor check requires attention.")
}

fn is_safe_remediation_command(snippet: &str) -> bool {
    if !snippet.starts_with("brigade ") && !snippet.starts_with("git ") {
        return false;
    }
    // Reject shell metacharacters, newlines, or control characters so untrusted
    // diagnostic text can never inject arbitrary commands into remediation lists.
    !snippet.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '|' | '&' | '$' | '`' | '>' | '<' | '(' | ')' | '\n' | '\r'
            )
    })
}

fn extract_backtick_commands(detail: &str) -> Vec<String> {
    let mut commands = Vec::new();
    let mut rest = detail;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else {
            break;
        };
        let snippet = after[..end].trim();
        if is_safe_remediation_command(snippet) {
            commands.push(snippet.to_string());
        }
        rest = &after[end + 1..];
    }
    commands
}

fn is_actionable_agent_check(c: &ScopedCheck, target: &Path) -> bool {
    if !matches!(
        c.status,
        CheckStatus::Fail | CheckStatus::Warn | CheckStatus::Manual
    ) {
        return false;
    }
    if c.scope == super::CheckScope::Operator {
        return true;
    }
    if let Some(harness) = harness_for_check_name(&c.name) {
        if !harness_artifacts_present(target, harness) {
            return false;
        }
    }
    true
}

fn actionable_checks<'a>(checks: &'a [ScopedCheck], target: &Path) -> Vec<&'a ScopedCheck> {
    checks
        .iter()
        .filter(|c| is_actionable_agent_check(c, target))
        .collect()
}

fn count_status(checks: &[ScopedCheck], status: CheckStatus) -> usize {
    checks.iter().filter(|c| c.status == status).count()
}

fn summary_line_counts(passed: usize, findings: usize) -> String {
    let check_word = if passed == 1 { "check" } else { "checks" };
    let finding_word = if findings == 1 { "finding" } else { "findings" };
    format!("{passed} {check_word} passed, {findings} {finding_word}")
}

pub(super) fn report_agent_json(ctx: &Context, checks: &[ScopedCheck], operator: bool) -> String {
    let target = ctx.target.display().to_string();
    let ok = count_status(checks, CheckStatus::Ok);
    let info = count_status(checks, CheckStatus::Info);
    let total_actionable = checks
        .iter()
        .filter(|c| {
            matches!(
                c.status,
                CheckStatus::Fail | CheckStatus::Warn | CheckStatus::Manual
            )
        })
        .count();
    let actionable = actionable_checks(checks, &ctx.target);
    let suppressed = total_actionable.saturating_sub(actionable.len());
    let passed = ok + info + suppressed;

    let surfaced_failed = actionable
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    let surfaced_warn = actionable
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    let surfaced_manual = actionable
        .iter()
        .filter(|c| c.status == CheckStatus::Manual)
        .count();

    let findings: Vec<Value> = actionable
        .iter()
        .map(|c| {
            let commands = extract_backtick_commands(&c.detail);
            json!({
                "severity": severity_for(c.status),
                "name": c.name,
                "explanation": explanation_for(&c.name),
                "observed": c.detail,
                "expected": if c.status == CheckStatus::Fail { "check passes" } else { "clean workspace state" },
                "commands": commands,
                "scope": c.scope.as_str(),
            })
        })
        .collect();

    json_pretty(&json!({
        "mode": "agent",
        "target": target,
        "harnesses": ctx.harnesses(),
        "owner": ctx.selection().map(|c| &c.owner),
        "depth": ctx.selection().map(|c| &c.depth),
        "operator": operator,
        "ready": surfaced_failed == 0,
        "summary": {
            "total": checks.len(),
            "passed": passed,
            "findings": findings.len(),
            "ok": ok,
            "warn": surfaced_warn,
            "manual": surfaced_manual,
            "failed": surfaced_failed,
            "suppressed": suppressed,
            "info": info,
            "line": summary_line_counts(passed, findings.len()),
        },
        "findings": findings,
        "not_ported": DEFERRED,
    }))
}

pub(super) fn report_agent_text(ctx: &Context, checks: &[ScopedCheck]) -> String {
    let target = ctx.target.display().to_string();
    let ok = count_status(checks, CheckStatus::Ok);
    let info = count_status(checks, CheckStatus::Info);
    let total_actionable = checks
        .iter()
        .filter(|c| {
            matches!(
                c.status,
                CheckStatus::Fail | CheckStatus::Warn | CheckStatus::Manual
            )
        })
        .count();
    let actionable = actionable_checks(checks, &ctx.target);
    let suppressed = total_actionable.saturating_sub(actionable.len());
    let passed = ok + info + suppressed;
    let mut lines = vec![
        format!("brigade doctor --agent: target {target}"),
        format!("summary: {}", summary_line_counts(passed, actionable.len())),
    ];
    if actionable.is_empty() {
        return lines.join("\n");
    }
    lines.push(String::new());
    for item in actionable {
        let scope_tag = if item.scope == CheckScope::Operator {
            " [operator]"
        } else {
            ""
        };
        lines.push(format!(
            "- [{}]{scope_tag} {}: {}",
            severity_for(item.status),
            item.name,
            item.detail
        ));
        for cmd in extract_backtick_commands(&item.detail) {
            lines.push(format!("    fix: `{cmd}`"));
        }
    }
    lines.join("\n")
}
