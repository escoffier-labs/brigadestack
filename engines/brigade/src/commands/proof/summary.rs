//! Markdown trust summary of a proof gate report.

use std::path::Path;

use brigade_memory::fsio;
use serde_json::{Map, Value as JsonValue};

use super::util::{os_error, py_str};
use crate::commands::expand_user;

/// Display order for evidence mappings; other keys follow sorted.
const KEY_ORDER: &[&str] = &[
    "kind",
    "source",
    "value",
    "auto_unwind",
    "original",
    "replacement",
    "expression",
    "location",
    "allowed",
];

/// Python truthiness of an optional JSON value.
pub(super) fn truthy(value: Option<&JsonValue>) -> bool {
    match value {
        None | Some(JsonValue::Null) => false,
        Some(JsonValue::Bool(flag)) => *flag,
        Some(JsonValue::Number(number)) => number.as_f64() != Some(0.0),
        Some(JsonValue::String(text)) => !text.is_empty(),
        Some(JsonValue::Array(items)) => !items.is_empty(),
        Some(JsonValue::Object(map)) => !map.is_empty(),
    }
}

fn scalar(value: Option<&JsonValue>) -> String {
    let or_dash = |text: String| if text.is_empty() { "-".into() } else { text };
    match value {
        None | Some(JsonValue::Null) => "-".into(),
        Some(JsonValue::Bool(flag)) => if *flag { "yes" } else { "no" }.into(),
        Some(JsonValue::Number(_)) => py_str(value),
        Some(JsonValue::String(text)) => or_dash(text.clone()),
        Some(JsonValue::Object(map)) => mapping(map),
        Some(JsonValue::Array(items)) => {
            let items: Vec<String> = items.iter().map(|item| scalar(Some(item))).collect();
            or_dash(items.join(", "))
        }
    }
}

/// `scalar(value or fallback)`.
fn scalar_or(value: Option<&JsonValue>, fallback: &str) -> String {
    if truthy(value) {
        scalar(value)
    } else {
        fallback.to_string()
    }
}

fn mapping(item: &Map<String, JsonValue>) -> String {
    let mut keys: Vec<&str> = KEY_ORDER
        .iter()
        .copied()
        .filter(|key| item.contains_key(*key))
        .collect();
    let mut rest: Vec<&str> = item
        .keys()
        .map(String::as_str)
        .filter(|key| !KEY_ORDER.contains(key))
        .collect();
    rest.sort_unstable();
    keys.extend(rest);
    let parts: Vec<String> = keys
        .into_iter()
        .map(|key| format!("{key}={}", scalar(item.get(key))))
        .collect();
    parts.join(", ")
}

fn nonempty_str(value: Option<&JsonValue>) -> Option<&str> {
    value
        .and_then(JsonValue::as_str)
        .filter(|text| !text.is_empty())
}

fn evidence_entry(kind: &str, entry: &JsonValue) -> String {
    let JsonValue::Object(entry) = entry else {
        return match entry {
            JsonValue::String(text) => text.clone(),
            other => scalar(Some(other)),
        };
    };
    let get = |key: &str| entry.get(key);
    let mut suffix = nonempty_str(get("location"))
        .map(|location| format!(" at {location}"))
        .unwrap_or_default();
    if get("allowed") == Some(&JsonValue::Bool(false)) {
        suffix.push_str(" (not allowed)");
    }
    match kind {
        "bounds" => {
            let head = if truthy(get("auto_unwind")) {
                "auto unwind".to_string()
            } else {
                format!("unwind {}", scalar(get("value")))
            };
            if truthy(get("source")) {
                format!("{head} [{}]{suffix}", scalar(get("source")))
            } else {
                head + &suffix
            }
        }
        "stubs" => format!(
            "{}({} -> {}){suffix}",
            scalar_or(get("kind"), "stub"),
            scalar(get("original")),
            scalar(get("replacement"))
        ),
        "assumptions" => format!(
            "{}({}){suffix}",
            scalar_or(get("kind"), "assume"),
            scalar(get("expression"))
        ),
        "audit_allowances" => {
            let mut text = scalar(get("rule"));
            let place = [get("location"), get("path")]
                .into_iter()
                .find(|value| truthy(*value));
            if let Some(place) = place {
                text.push_str(&format!(" at {}", py_str(place)));
            }
            if let Some(reason) = nonempty_str(get("reason")) {
                text.push_str(&format!(" ({reason})"));
            }
            text
        }
        _ => mapping(entry),
    }
}

fn evidence(kind: &str, entries: Option<&JsonValue>) -> String {
    let items: &[JsonValue] = match entries {
        None | Some(JsonValue::Null) => &[],
        Some(JsonValue::Array(items)) => items,
        Some(other) => std::slice::from_ref(other),
    };
    if items.is_empty() {
        return format!("{kind}: none");
    }
    let items: Vec<String> = items
        .iter()
        .map(|item| evidence_entry(kind, item))
        .collect();
    format!("{kind}: {}", items.join("; "))
}

fn target_evidence(item: &Map<String, JsonValue>, kinds: &[&str]) -> String {
    let mut parts: Vec<String> = kinds
        .iter()
        .map(|kind| evidence(kind, item.get(&format!("observed_{kind}"))))
        .collect();
    let applied = item.get("applied_audit_allowances");
    if applied.is_some_and(JsonValue::is_array) && truthy(applied) {
        parts.push(evidence("audit_allowances", applied));
    }
    parts.join("<br>")
}

fn cell(text: &str) -> String {
    let text = if text.is_empty() { "-" } else { text };
    text.replace('|', "\\|")
        .replace('\r', " ")
        .replace('\n', "<br>")
}

fn yes_no(value: Option<&JsonValue>) -> String {
    match value {
        None | Some(JsonValue::Null) => "-",
        value if truthy(value) => "yes",
        _ => "no",
    }
    .into()
}

fn fresh_cell(item: &Map<String, JsonValue>) -> String {
    let stale = item.get("stale_fields");
    match yes_no(item.get("fresh")).as_str() {
        "no" if stale.is_some_and(JsonValue::is_array) && truthy(stale) => {
            format!("no ({})", scalar(stale))
        }
        other => other.to_string(),
    }
}

fn recheck_cell(item: &Map<String, JsonValue>) -> String {
    let status = item
        .get("kernel_recheck")
        .and_then(|value| value.get("status"));
    scalar_or(status, "-")
}

fn checker_line(checker: &Map<String, JsonValue>) -> String {
    let name = scalar_or(checker.get("name"), "kani");
    let mut parts = vec![format!("`{name}`")];
    let mut add = |label: &str, key: &str| {
        if truthy(checker.get(key)) {
            parts.push(format!("{label} `{}`", scalar(checker.get(key))));
        }
    };
    add("pinned", "pinned_version");
    add("Rust", "rust_toolchain_version");
    if name != "lean4" {
        add("solver", "solver");
    }
    if let Some(recheck) = checker.get("kernel_recheck").and_then(JsonValue::as_object) {
        let required = if truthy(recheck.get("required_for_gate")) {
            "required"
        } else {
            "optional"
        };
        parts.push(format!(
            "kernel_recheck `{}` ({required})",
            scalar_or(recheck.get("tool"), "lean4checker")
        ));
    }
    parts.join(" \u{b7} ")
}

fn objects(value: Option<&JsonValue>) -> impl Iterator<Item = &Map<String, JsonValue>> {
    value
        .and_then(JsonValue::as_array)
        .into_iter()
        .flatten()
        .filter_map(JsonValue::as_object)
}

fn failure_lines(report: &JsonValue, lines: &mut Vec<String>) {
    let failures = report.get("failures").and_then(JsonValue::as_array);
    let Some(failures) = failures.filter(|items| !items.is_empty()) else {
        return;
    };
    lines.extend(["", "### Failures", ""].map(String::from));
    for failure in failures {
        let text = scalar(Some(failure));
        let repro = objects(report.get("targets"))
            .filter_map(|item| nonempty_str(item.get("target_id")))
            .find(|id| text.contains(id));
        lines.push(match repro {
            Some(id) => format!("- {text} (repro: `brigade proof check {id} --target .`)"),
            None => format!("- {text}"),
        });
    }
    lines.push(String::new());
    lines.push(
        "Reproduce the full gate: `brigade proof gate --target . --verify-fresh --format markdown`"
            .into(),
    );
}

/// Render a gate report. The result ends with a newline.
pub(super) fn render(report: &JsonValue) -> String {
    let empty = Map::new();
    let checker = report
        .get("checker")
        .and_then(JsonValue::as_object)
        .unwrap_or(&empty);
    let lean = checker.get("name").and_then(JsonValue::as_str) == Some("lean4");
    let columns: &[&str] = if lean {
        &[
            "Target",
            "Status",
            "Fresh",
            "Cache Mode",
            "Result",
            "Kernel Recheck",
            "Axioms / Assumptions",
        ]
    } else {
        &[
            "Target",
            "Status",
            "Fresh",
            "Cache Mode",
            "Harness Result",
            "Unwinding",
            "Reachability",
            "Bounds / Stubs / Assumptions / Axioms",
        ]
    };
    let row = |cells: &[String]| format!("| {} |", cells.join(" | "));
    let base = nonempty_str(report.get("policy_base"))
        .map_or_else(|| "_not recorded_".to_string(), |base| format!("`{base}`"));
    let mut lines = vec![
        "## Proof Gate".to_string(),
        String::new(),
        format!("**Gate Status:** {}", scalar(report.get("status"))),
        String::new(),
        format!(
            "**Trust Boundary:** `{}`",
            scalar_or(report.get("trust_boundary"), "unknown")
        ),
        String::new(),
        format!(
            "**Trust Boundary Note:** {}",
            scalar_or(report.get("trust_boundary_note"), "not recorded")
        ),
        String::new(),
        format!("**Checker:** {}", checker_line(checker)),
        String::new(),
        format!("**Policy Base:** {base}"),
        String::new(),
    ];
    if truthy(report.get("bootstrap")) {
        lines.push("**Lock Mode:** `bootstrap` (base ref lacks `.brigade/proof-policy.json`; all locked files newly added and verified)".into());
        lines.push(String::new());
    } else if truthy(report.get("repin")) {
        lines.push("**Lock Mode:** `repin` (intentional re-pin; human review required for changed locked files)".into());
        lines.push(String::new());
    }
    let allowances: Vec<String> = objects(report.get("configured_audit_allowances"))
        .map(|entry| {
            let reason = nonempty_str(entry.get("reason"))
                .map(|reason| format!(" ({reason})"))
                .unwrap_or_default();
            let (rule, paths) = (scalar(entry.get("rule")), scalar(entry.get("paths")));
            format!("`{rule}` on `{paths}`{reason}")
        })
        .collect();
    if !allowances.is_empty() {
        lines.push(format!("**Audit Allowances:** {}", allowances.join("; ")));
        lines.push(String::new());
    }
    lines.push(row(&columns
        .iter()
        .map(|c| (*c).to_string())
        .collect::<Vec<_>>()));
    lines.push(row(&vec!["---".to_string(); columns.len()]));
    let before = lines.len();
    for item in objects(report.get("targets")) {
        let mut cells = vec![
            scalar_or(item.get("target_id"), "unknown"),
            scalar_or(item.get("status"), "MISSING"),
            fresh_cell(item),
            scalar(item.get("cache_mode")),
            scalar(item.get("harness_result")),
        ];
        if lean {
            cells.push(recheck_cell(item));
            cells.push(target_evidence(item, &["axioms", "assumptions"]));
        } else {
            cells.push(yes_no(item.get("unwinding_assertions_enabled")));
            cells.push(yes_no(item.get("assertion_reach_checks_enabled")));
            cells.push(target_evidence(
                item,
                &["bounds", "stubs", "assumptions", "axioms"],
            ));
        }
        let cells: Vec<String> = cells.iter().map(|text| cell(text)).collect();
        lines.push(row(&cells));
    }
    if lines.len() == before {
        let mut cells = vec!["-".to_string(); columns.len()];
        cells[0] = "_none_".into();
        lines.push(row(&cells));
    }
    let changed = report.get("changed_locked_files");
    if truthy(changed) {
        lines.extend(["", "### Changed Locked Files", ""].map(String::from));
        for item in objects(changed) {
            let text = |key: &str| scalar(item.get(key));
            lines.push(format!(
                "- `{}` (`{}`): `{}`",
                text("change"),
                text("kind"),
                text("path")
            ));
        }
    }
    failure_lines(report, &mut lines);
    lines.join("\n") + "\n"
}

/// Atomically write the rendered report, creating parent directories.
pub(super) fn write(path: &Path, report: &JsonValue) -> Result<(), String> {
    let path = expand_user(path);
    fsio::write_text_atomic(&path, &render(report))
        .map_err(|err| os_error(&err, &path.display().to_string()))
}
