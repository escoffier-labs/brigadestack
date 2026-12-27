//! Text and JSON rendering of a doctor run (`_report` and `_report_json` in `doctor.py`).

use serde_json::{Value, json};

use super::stations::{CheckScope, CheckStatus, ScopedCheck};
use super::{Context, DEFERRED, DEFERRED_CHECK_NAME};
use crate::commands::json_pretty;

const SEVERITY_ORDER: [(CheckStatus, &str, &str); 5] = [
    (CheckStatus::Fail, "failures:", "  [fail]"),
    (CheckStatus::Warn, "warnings:", "  [warn]"),
    (CheckStatus::Manual, "manual:", "  [todo]"),
    (CheckStatus::Info, "info:", "  [info]"),
    (CheckStatus::Ok, "ok:", "  [ok]  "),
];

fn count(checks: &[ScopedCheck], status: CheckStatus) -> usize {
    checks.iter().filter(|item| item.status == status).count()
}

fn is_actionable(item: &ScopedCheck) -> bool {
    matches!(
        item.status,
        CheckStatus::Fail | CheckStatus::Warn | CheckStatus::Manual
    )
}

/// Name the target in every target-scoped detail that does not already start with it.
fn annotated_detail(target: &str, item: &ScopedCheck) -> String {
    if item.scope == CheckScope::Operator {
        return item.detail.clone();
    }
    let prefix = format!("target={target}: ");
    if item.detail.starts_with(&prefix) || item.detail.starts_with(target) {
        item.detail.clone()
    } else {
        format!("{prefix}{}", item.detail)
    }
}

pub(super) fn text(ctx: &Context, checks: &[ScopedCheck], full: bool, operator: bool) -> String {
    let target = ctx.target.display().to_string();
    let harnesses = match ctx.selection() {
        Some(config) => {
            let names = if ctx.harnesses().is_empty() {
                "(none)".to_string()
            } else {
                ctx.harnesses().join(", ")
            };
            format!("{names} (owner={}, depth={})", config.owner, config.depth)
        }
        None if !ctx.harnesses().is_empty() => {
            format!(
                "(legacy target, no config; declared {})",
                ctx.harnesses().join(", ")
            )
        }
        None => "(unspecified; no Brigade config and no explicit --harness)".to_string(),
    };
    let failed = count(checks, CheckStatus::Fail);
    let manual = count(checks, CheckStatus::Manual);
    let mut lines = vec![
        format!("brigade doctor: target {target}"),
        format!("  harnesses: {harnesses}"),
    ];
    if !operator {
        lines.push(
            "  scope: target workspace only (pass --operator for host-global checks)".to_string(),
        );
    }
    lines.push(format!(
        "triage: {} checks, {} ok, {} warn, {failed} failed, {manual} manual, {} info",
        checks.len(),
        count(checks, CheckStatus::Ok),
        count(checks, CheckStatus::Warn),
        count(checks, CheckStatus::Info),
    ));
    lines.push(String::new());

    let visible: Vec<&ScopedCheck> = checks
        .iter()
        .filter(|item| full || is_actionable(item) || item.name == DEFERRED_CHECK_NAME)
        .collect();
    let width = checks
        .iter()
        .map(|item| item.name.chars().count())
        .max()
        .unwrap_or(20);

    let target_visible: Vec<&ScopedCheck> = visible
        .iter()
        .copied()
        .filter(|item| item.scope == CheckScope::Target)
        .collect();
    let operator_visible: Vec<&ScopedCheck> = visible
        .iter()
        .copied()
        .filter(|item| item.scope == CheckScope::Operator)
        .collect();

    for (status, label, marker) in SEVERITY_ORDER {
        let mut group = target_visible
            .iter()
            .filter(|item| item.status == status)
            .peekable();
        if group.peek().is_some() {
            lines.push(label.to_string());
        }
        for item in group {
            lines.push(format!(
                "{marker} {:<width$}  {}",
                item.name,
                annotated_detail(&target, item)
            ));
        }
    }

    if !operator_visible.is_empty() {
        lines.push(String::new());
        lines.push("operator/host (not specific to this target):".to_string());
        for (status, _label, marker) in SEVERITY_ORDER {
            for item in operator_visible.iter().filter(|item| item.status == status) {
                lines.push(format!(
                    "{marker} {:<width$}  {}",
                    item.name,
                    annotated_detail(&target, item)
                ));
            }
        }
    }

    if visible.len() < checks.len() {
        let actionable = visible.iter().filter(|item| is_actionable(item)).count();
        lines.push(String::new());
        lines.push(format!(
            "showing {actionable} actionable checks; run `brigade doctor --full` to show all checks"
        ));
    }
    lines.push(String::new());
    lines.push(format!(
        "summary: {} checks, {failed} failed, {manual} manual",
        checks.len()
    ));
    lines.join("\n")
}

pub(super) fn json(ctx: &Context, checks: &[ScopedCheck], operator: bool) -> String {
    let target = ctx.target.display().to_string();
    let failed = count(checks, CheckStatus::Fail);
    let manual = count(checks, CheckStatus::Manual);
    let rows: Vec<Value> = checks
        .iter()
        .map(|item| {
            json!({
                "status": item.status.as_str(),
                "name": item.name,
                "detail": annotated_detail(&target, item),
                "scope": item.scope.as_str(),
            })
        })
        .collect();
    json_pretty(&json!({
        "target": target,
        "harnesses": ctx.harnesses(),
        "owner": ctx.selection().map(|config| &config.owner),
        "depth": ctx.selection().map(|config| &config.depth),
        "operator": operator,
        "checks": rows,
        "summary": {
            "total": checks.len(),
            "ok": count(checks, CheckStatus::Ok),
            "warn": count(checks, CheckStatus::Warn),
            "manual": manual,
            "failed": failed,
        },
        "ready": failed == 0,
        "not_ported": DEFERRED,
    }))
}
