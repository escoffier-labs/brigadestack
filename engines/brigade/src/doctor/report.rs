//! Text and JSON rendering of a doctor run (`_report` and `_report_json` in `doctor.py`).

use serde_json::{Value, json};

use super::{Context, DEFERRED, DEFERRED_CHECK_NAME};
use crate::commands::json_pretty;
use crate::hooks::doctor::{DoctorCheck, DoctorStatus};

const SEVERITY_ORDER: [(DoctorStatus, &str, &str); 4] = [
    (DoctorStatus::Fail, "failures:", "  [fail]"),
    (DoctorStatus::Warn, "warnings:", "  [warn]"),
    (DoctorStatus::Info, "info:", "  [info]"),
    (DoctorStatus::Ok, "ok:", "  [ok]  "),
];

fn count(checks: &[DoctorCheck], status: DoctorStatus) -> usize {
    checks.iter().filter(|item| item.status == status).count()
}

fn is_actionable(item: &DoctorCheck) -> bool {
    matches!(item.status, DoctorStatus::Fail | DoctorStatus::Warn)
}

/// Name the target in every detail that does not already start with it.
fn annotated_detail(target: &str, detail: &str) -> String {
    let prefix = format!("target={target}: ");
    if detail.starts_with(&prefix) || detail.starts_with(target) {
        detail.to_string()
    } else {
        format!("{prefix}{detail}")
    }
}

pub(super) fn text(ctx: &Context, checks: &[DoctorCheck], full: bool) -> String {
    let target = ctx.target.display().to_string();
    let harnesses = match ctx.selection() {
        Some(config) => {
            let names = if config.harnesses.is_empty() {
                "(none)".to_string()
            } else {
                config.harnesses.join(", ")
            };
            format!("{names} (owner={}, depth={})", config.owner, config.depth)
        }
        None => "(unspecified; no Brigade config and no explicit --harness)".to_string(),
    };
    let failed = count(checks, DoctorStatus::Fail);
    let mut lines = vec![
        format!("brigade doctor: target {target}"),
        format!("  harnesses: {harnesses}"),
        "  scope: target workspace only (host-global --operator checks are not ported)".to_string(),
        format!(
            "triage: {} checks, {} ok, {} warn, {failed} failed, 0 manual, {} info",
            checks.len(),
            count(checks, DoctorStatus::Ok),
            count(checks, DoctorStatus::Warn),
            count(checks, DoctorStatus::Info),
        ),
        String::new(),
    ];

    let visible: Vec<&DoctorCheck> = checks
        .iter()
        .filter(|item| full || is_actionable(item) || item.name == DEFERRED_CHECK_NAME)
        .collect();
    let width = checks
        .iter()
        .map(|item| item.name.chars().count())
        .max()
        .unwrap_or(20);
    for (status, label, marker) in SEVERITY_ORDER {
        let mut group = visible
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
                annotated_detail(&target, &item.detail)
            ));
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
        "summary: {} checks, {failed} failed, 0 manual",
        checks.len()
    ));
    lines.join("\n")
}

pub(super) fn json(ctx: &Context, checks: &[DoctorCheck]) -> String {
    let target = ctx.target.display().to_string();
    let failed = count(checks, DoctorStatus::Fail);
    let rows: Vec<Value> = checks
        .iter()
        .map(|item| {
            json!({
                "status": item.status.as_str(),
                "name": item.name,
                "detail": annotated_detail(&target, &item.detail),
                "scope": "target",
            })
        })
        .collect();
    json_pretty(&json!({
        "target": target,
        "harnesses": ctx.harnesses(),
        "owner": ctx.selection().map(|config| &config.owner),
        "depth": ctx.selection().map(|config| &config.depth),
        "operator": false,
        "checks": rows,
        "summary": {
            "total": checks.len(),
            "ok": count(checks, DoctorStatus::Ok),
            "warn": count(checks, DoctorStatus::Warn),
            "manual": 0,
            "failed": failed,
        },
        "ready": failed == 0,
        "not_ported": DEFERRED,
    }))
}
