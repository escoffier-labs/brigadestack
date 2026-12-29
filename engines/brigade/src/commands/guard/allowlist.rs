//! `brigade guard allow add|list` — manage `allow_values` in a private policy JSON file.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::CommandOutcome;
use crate::commands::expand_user;

const NOTES_KEY: &str = "_allow_values_notes";

pub fn resolve_policy_path(arg: Option<&str>) -> PathBuf {
    if let Some(raw) = arg {
        return expand_user(Path::new(raw));
    }
    if let Ok(env_path) = std::env::var("CONTENT_GUARD_PRIVATE_POLICY") {
        if !env_path.trim().is_empty() {
            return expand_user(Path::new(&env_path));
        }
    }
    expand_user(Path::new("~/.config/content-guard/internal.json"))
}

pub fn run_allow_add(
    policy_arg: Option<&str>,
    values: &[String],
    note: Option<&str>,
) -> CommandOutcome {
    let policy_path = resolve_policy_path(policy_arg);
    let raw_text = match std::fs::read_to_string(&policy_path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return CommandOutcome::err(
                2,
                format!(
                    "allow add: policy file not found: {}",
                    policy_path.display()
                ),
            );
        }
        Err(err) => {
            return CommandOutcome::err(
                2,
                format!("allow add: cannot read {}: {err}", policy_path.display()),
            );
        }
    };

    let mut raw: Value = match serde_json::from_str(&raw_text) {
        Ok(v) => v,
        Err(err) => return CommandOutcome::err(2, format!("allow add: {err}")),
    };
    let Some(obj) = raw.as_object_mut() else {
        return CommandOutcome::err(
            2,
            format!(
                "allow add: {}: policy root must be a JSON object",
                policy_path.display()
            ),
        );
    };

    if !obj.contains_key("allow_values") || obj.get("allow_values").is_some_and(Value::is_null) {
        obj.insert("allow_values".to_string(), Value::Array(Vec::new()));
    }
    let Some(existing_arr) = obj.get_mut("allow_values").and_then(Value::as_array_mut) else {
        return CommandOutcome::err(
            2,
            format!(
                "allow add: {}: allow_values must be a list",
                policy_path.display()
            ),
        );
    };

    let mut added = Vec::new();
    let mut skipped = Vec::new();
    for value in values {
        let already = existing_arr
            .iter()
            .any(|v| v.as_str() == Some(value.as_str()));
        if already {
            skipped.push(value.clone());
        } else {
            existing_arr.push(Value::String(value.clone()));
            added.push(value.clone());
        }
    }
    let total_count = existing_arr.len();

    if let Some(note_text) = note {
        if !added.is_empty() {
            let notes_val = obj
                .entry(NOTES_KEY.to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if !notes_val.is_object() {
                *notes_val = Value::Object(Map::new());
            }
            if let Some(notes_map) = notes_val.as_object_mut() {
                for value in &added {
                    notes_map.insert(value.clone(), Value::String(note_text.to_string()));
                }
            }
        }
    }

    if !added.is_empty() || (note.is_some() && skipped.is_empty()) {
        let rendered = match serde_json::to_string_pretty(&raw) {
            Ok(s) => s,
            Err(err) => return CommandOutcome::err(2, format!("allow add: {err}")),
        };
        if let Err(err) = std::fs::write(&policy_path, format!("{rendered}\n")) {
            return CommandOutcome::err(
                2,
                format!("allow add: cannot write {}: {err}", policy_path.display()),
            );
        }
    }

    let mut lines = Vec::new();
    for value in &added {
        lines.push(format!("added: {value}"));
    }
    for value in &skipped {
        lines.push(format!("already allowed: {value}"));
    }
    lines.push(format!(
        "policy: {} ({total_count} allow_values)",
        policy_path.display()
    ));
    CommandOutcome::ok(lines.join("\n"))
}

pub fn run_allow_list(policy_arg: Option<&str>) -> CommandOutcome {
    let policy_path = resolve_policy_path(policy_arg);
    let raw_text = match std::fs::read_to_string(&policy_path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return CommandOutcome::err(
                2,
                format!(
                    "allow list: policy file not found: {}",
                    policy_path.display()
                ),
            );
        }
        Err(err) => {
            return CommandOutcome::err(
                2,
                format!("allow list: cannot read {}: {err}", policy_path.display()),
            );
        }
    };

    let raw: Value = match serde_json::from_str(&raw_text) {
        Ok(v) => v,
        Err(err) => return CommandOutcome::err(2, format!("allow list: {err}")),
    };
    let Some(obj) = raw.as_object() else {
        return CommandOutcome::err(
            2,
            format!(
                "allow list: {}: policy root must be a JSON object",
                policy_path.display()
            ),
        );
    };

    let values = match obj.get("allow_values") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect(),
        Some(_) => {
            return CommandOutcome::err(
                2,
                format!(
                    "allow list: {}: allow_values must be a list",
                    policy_path.display()
                ),
            );
        }
    };

    if values.is_empty() {
        CommandOutcome::ok_empty()
    } else {
        CommandOutcome::ok(values.join("\n"))
    }
}
