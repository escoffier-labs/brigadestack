//! Agent-facing doctor output (`--agent`), mirroring `src/brigade/doctor_agent.py`.

use serde_json::{Value, json};

use super::stations::{CheckScope, CheckStatus, ScopedCheck};
use super::{Context, DEFERRED};
use crate::commands::json_pretty;

fn severity_for(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Fail => "fail",
        CheckStatus::Warn => "warn",
        CheckStatus::Manual => "manual",
        CheckStatus::Info => "info",
        CheckStatus::Ok => "ok",
    }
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

fn actionable_checks(checks: &[ScopedCheck]) -> Vec<&ScopedCheck> {
    checks
        .iter()
        .filter(|c| {
            matches!(
                c.status,
                CheckStatus::Fail | CheckStatus::Warn | CheckStatus::Manual
            )
        })
        .collect()
}

fn count_status(checks: &[ScopedCheck], status: CheckStatus) -> usize {
    checks.iter().filter(|c| c.status == status).count()
}

fn summary_line(checks: &[ScopedCheck]) -> String {
    let failed = count_status(checks, CheckStatus::Fail);
    let warn = count_status(checks, CheckStatus::Warn);
    let manual = count_status(checks, CheckStatus::Manual);
    let ok = count_status(checks, CheckStatus::Ok);
    if failed == 0 && warn == 0 && manual == 0 {
        format!("Workspace healthy ({ok} ok, 0 actionable findings).")
    } else {
        format!(
            "{} actionable finding(s): {failed} failed, {warn} warn, {manual} manual ({ok} ok).",
            failed + warn + manual
        )
    }
}

pub(super) fn report_agent_json(ctx: &Context, checks: &[ScopedCheck], operator: bool) -> String {
    let target = ctx.target.display().to_string();
    let failed = count_status(checks, CheckStatus::Fail);
    let warn = count_status(checks, CheckStatus::Warn);
    let manual = count_status(checks, CheckStatus::Manual);
    let ok = count_status(checks, CheckStatus::Ok);
    let actionable = actionable_checks(checks);

    let findings: Vec<Value> = actionable
        .iter()
        .map(|c| {
            let commands = extract_backtick_commands(&c.detail);
            json!({
                "severity": severity_for(c.status),
                "name": c.name,
                "explanation": c.detail,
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
        "ready": failed == 0,
        "summary": {
            "total": checks.len(),
            "ok": ok,
            "warn": warn,
            "manual": manual,
            "failed": failed,
            "actionable": findings.len(),
            "line": summary_line(checks),
        },
        "findings": findings,
        "not_ported": DEFERRED,
    }))
}

pub(super) fn report_agent_text(ctx: &Context, checks: &[ScopedCheck]) -> String {
    let target = ctx.target.display().to_string();
    let actionable = actionable_checks(checks);
    let mut lines = vec![
        format!("brigade doctor --agent: target {target}"),
        format!("summary: {}", summary_line(checks)),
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
