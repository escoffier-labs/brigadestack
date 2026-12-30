//! `brigade.proof_policy.v1` payload validation. Mirrors the error text and
//! order of Python `proof/policy.py`.

use brigade_memory::pytext::{py_space, py_trim};
use serde_json::{Map, Value as JsonValue};

use super::policy::glob_matches;
use super::util::{repr, repr_list};
use crate::commands::work_verify_manifest::validate_scope_globs;
use crate::commands::work_verify_push_gate_hook::py_repr;

pub(super) const SCHEMA: &str = "brigade.proof_policy.v1";
type Object = Map<String, JsonValue>;

const SCHEMA_FIELDS: &[&str] = &[
    "schema",
    "schema_version",
    "checker",
    "trust_boundary",
    "trust_boundary_note",
    "spec_globs",
    "build_config_globs",
    "impl_globs",
    "required_targets",
    "assumptions",
    "gate",
    "budgets",
];
const CHECKER_FIELDS: &[&str] = &[
    "name",
    "pinned_version",
    "rust_toolchain_version",
    "toolchain_file",
    "solver",
    "default_unwind",
    "require_unwinding_assertions",
    "require_assertion_reach_checks",
    "required_flags",
    "forbidden_flags",
    "allowed_unstable_flags",
];
const LEAN4_CHECKER_REQUIRED: &[&str] = &["name", "pinned_version", "toolchain_file"];
const LEAN4_CHECKER_OPTIONAL: &[&str] = &[
    "kernel_recheck",
    "required_flags",
    "forbidden_flags",
    "solver",
];
const TARGET_FIELDS: &[&str] = &[
    "id",
    "harness",
    "package",
    "spec_file",
    "unwind_bound",
    "allowed_stubs",
    "allowed_assumptions",
];
const LEAN4_TARGET_REQUIRED: &[&str] = &[
    "id",
    "module",
    "package",
    "spec_file",
    "declarations",
    "expected_type_digests",
];
const LEAN4_TARGET_OPTIONAL: &[&str] = &["allowed_axioms", "allowed_assumptions"];
const ASSUMPTION_FLAGS: &[&str] = &[
    "allow_cfg_kani_in_impl",
    "allow_kani_assume_in_impl",
    "allow_unsafe_in_impl",
    "allow_should_panic",
];
const ASSUMPTION_LISTS: &[&str] = &["allowed_stubs", "allowed_axioms"];
const KANI_ALLOWANCE_RULES: &[&str] = &[
    "cfg_kani_in_impl",
    "kani_assume_in_impl",
    "path_or_include_in_impl",
    "unsafe_in_impl",
];
const LEAN4_ALLOWANCE_RULES: &[&str] = &["extern_in_impl", "implemented_by_in_impl"];
const GATE_FIELDS: &[&str] = &[
    "require_clean_worktree",
    "clean_build_for_gate",
    "require_tracked_policy",
    "require_spec_lock_against_base",
];
const BUDGET_FIELDS: &[&str] = &[
    "per_target_timeout_seconds",
    "max_agent_attempts",
    "max_agent_steps",
    "max_wall_clock_seconds",
];
const TRUST_BOUNDARIES: &[&str] = &[
    "abstract_model",
    "bounded_code",
    "deductive_code",
    "verified_binary",
];

pub(super) fn normalize_glob(value: &str) -> String {
    value.replace('\\', "/")
}

fn text(value: &JsonValue) -> Option<&str> {
    value.as_str().filter(|text| !py_trim(text).is_empty())
}

fn unsafe_glob(glob: &str) -> bool {
    validate_scope_globs(&[glob.to_string()]).is_some()
}

pub(super) fn is_safe_rel_path(value: &str) -> bool {
    !py_trim(value).is_empty() && !unsafe_glob(&normalize_glob(value))
}

fn is_ident(segment: &str, extra: &str) -> bool {
    let mut chars = segment.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || extra.contains(c))
}

pub(super) fn is_closed_identifier(value: &str) -> bool {
    value.len() <= 128
        && value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub(super) fn is_harness(value: &str) -> bool {
    value.split("::").all(|segment| is_ident(segment, ""))
}

pub(super) fn is_lean_module(value: &str) -> bool {
    value.split('.').all(|segment| is_ident(segment, ""))
}

pub(super) fn is_lean_declaration(value: &str) -> bool {
    value.split('.').all(|segment| is_ident(segment, "'"))
}

pub(super) fn is_sha256_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn required(map: &Object, fields: &[&str], prefix: &str, errors: &mut Vec<String>) {
    for key in fields.iter().filter(|key| !map.contains_key(**key)) {
        errors.push(format!("{prefix}{key} is required"));
    }
}

fn unknown(map: &Object, allowed: &[&[&str]], label: &str, errors: &mut Vec<String>) {
    for key in map.keys() {
        if !allowed.iter().any(|fields| fields.contains(&key.as_str())) {
            errors.push(format!("unknown {label}field: {key}"));
        }
    }
}

fn non_empty(map: &Object, fields: &[&str], prefix: &str, errors: &mut Vec<String>) {
    for key in fields {
        if map.get(*key).is_some_and(|value| text(value).is_none()) {
            errors.push(format!("{prefix}{key} must be a non-empty string"));
        }
    }
}

fn booleans(map: &Object, fields: &[&str], prefix: &str, errors: &mut Vec<String>) {
    for key in fields {
        if map.get(*key).is_some_and(|value| !value.is_boolean()) {
            errors.push(format!("{prefix}{key} must be a boolean"));
        }
    }
}

fn string_lists(map: &Object, fields: &[&str], prefix: &str, errors: &mut Vec<String>) {
    for key in fields {
        let valid = map.get(*key).is_none_or(|value| {
            value
                .as_array()
                .is_some_and(|items| items.iter().all(|item| text(item).is_some()))
        });
        if !valid {
            errors.push(format!(
                "{prefix}{key} must be an array of non-empty strings"
            ));
        }
    }
}

fn positive_int(value: &JsonValue) -> bool {
    value.as_i64().is_some_and(|number| number > 0)
}

fn identifier(value: &JsonValue, label: &str, errors: &mut Vec<String>) {
    let Some(value) = text(value) else {
        errors.push(format!("{label} must be a non-empty string"));
        return;
    };
    if value.chars().any(py_space) {
        errors.push(format!("{label} must not contain whitespace"));
    }
    if value.starts_with('-') {
        errors.push(format!("{label} must not start with '-'"));
    }
    if value.contains("..") {
        errors.push(format!("{label} must not contain '..'"));
    }
    let closed = if label.ends_with(".harness") {
        is_harness(value)
    } else {
        is_closed_identifier(value)
    };
    if !closed {
        errors.push(format!(
            "{label} must be a closed identifier: {}",
            py_repr(value)
        ));
    }
}

fn rel_path(map: &Object, key: &str, prefix: &str, errors: &mut Vec<String>) {
    if map
        .get(key)
        .is_some_and(|value| !value.as_str().is_some_and(is_safe_rel_path))
    {
        errors.push(format!(
            "{prefix}{key} must be a relative, non-traversing path"
        ));
    }
}

fn flag_overlap(checker: &Object, errors: &mut Vec<String>) {
    let list = |key: &str| checker.get(key).and_then(JsonValue::as_array);
    if let (Some(required), Some(forbidden)) = (list("required_flags"), list("forbidden_flags")) {
        let mut overlap: Vec<&str> = required
            .iter()
            .filter(|flag| forbidden.contains(flag))
            .filter_map(JsonValue::as_str)
            .collect();
        overlap.sort_unstable();
        overlap.dedup();
        if !overlap.is_empty() {
            errors.push(format!(
                "checker.required_flags and forbidden_flags overlap: {}",
                repr_list(&overlap)
            ));
        }
    }
}

fn checker_lean4(checker: &Object, errors: &mut Vec<String>) {
    required(checker, LEAN4_CHECKER_REQUIRED, "checker.", errors);
    unknown(
        checker,
        &[LEAN4_CHECKER_REQUIRED, LEAN4_CHECKER_OPTIONAL],
        "checker ",
        errors,
    );
    non_empty(checker, &["name", "pinned_version"], "checker.", errors);
    for key in ["name", "solver"] {
        if let Some(value) = checker.get(key) {
            identifier(value, &format!("checker.{key}"), errors);
        }
    }
    rel_path(checker, "toolchain_file", "checker.", errors);
    match checker.get("kernel_recheck") {
        None => {}
        Some(JsonValue::Object(recheck)) => {
            unknown(
                recheck,
                &[&["tool", "required_for_gate"]],
                "checker.kernel_recheck ",
                errors,
            );
            if recheck
                .get("tool")
                .is_some_and(|tool| tool.as_str() != Some("lean4checker"))
            {
                errors.push("checker.kernel_recheck.tool must be one of ['lean4checker']".into());
            }
            booleans(
                recheck,
                &["required_for_gate"],
                "checker.kernel_recheck.",
                errors,
            );
        }
        Some(_) => errors.push("checker.kernel_recheck must be an object".into()),
    }
    string_lists(
        checker,
        &["required_flags", "forbidden_flags"],
        "checker.",
        errors,
    );
    flag_overlap(checker, errors);
}

fn checker_kani(checker: &Object, errors: &mut Vec<String>) {
    required(checker, CHECKER_FIELDS, "checker.", errors);
    unknown(checker, &[CHECKER_FIELDS], "checker ", errors);
    non_empty(
        checker,
        &["name", "pinned_version", "rust_toolchain_version", "solver"],
        "checker.",
        errors,
    );
    for key in ["name", "solver"] {
        if let Some(value) = checker.get(key) {
            identifier(value, &format!("checker.{key}"), errors);
        }
    }
    rel_path(checker, "toolchain_file", "checker.", errors);
    if checker
        .get("default_unwind")
        .is_some_and(|value| !value.is_null() && !positive_int(value))
    {
        errors.push("checker.default_unwind must be null or a positive integer".into());
    }
    booleans(
        checker,
        &[
            "require_unwinding_assertions",
            "require_assertion_reach_checks",
        ],
        "checker.",
        errors,
    );
    string_lists(
        checker,
        &[
            "required_flags",
            "forbidden_flags",
            "allowed_unstable_flags",
        ],
        "checker.",
        errors,
    );
    if checker
        .get("required_flags")
        .and_then(JsonValue::as_array)
        .is_some_and(|flags| !flags.iter().any(|flag| flag == "--exact"))
    {
        errors.push("checker.required_flags must contain '--exact'".into());
    }
    flag_overlap(checker, errors);
}

fn unwind_bound(raw: &JsonValue, label: &str, errors: &mut Vec<String>) {
    let Some(raw) = raw.as_object() else {
        errors.push(format!("{label} must be an object"));
        return;
    };
    required(raw, &["mode"], &format!("{label}."), errors);
    unknown(
        raw,
        &[&["mode", "min", "max"]],
        &format!("{label} "),
        errors,
    );
    let mode = raw.get("mode").and_then(JsonValue::as_str);
    match mode {
        Some("explicit") => {
            for key in ["min", "max"] {
                if !raw.get(key).is_some_and(positive_int) {
                    errors.push(format!("{label}.{key} must be a positive integer"));
                }
            }
            let bound = |key: &str| raw.get(key).and_then(JsonValue::as_i64);
            if let (Some(min), Some(max)) = (bound("min"), bound("max")) {
                if min > max {
                    errors.push(format!("{label}.min must not exceed max"));
                }
            }
        }
        Some("auto") => {
            if raw.contains_key("min") || raw.contains_key("max") {
                errors.push(format!(
                    "{label}.min/max are not allowed when mode is 'auto'"
                ));
            }
        }
        _ => errors.push(format!("{label}.mode must be one of ['auto', 'explicit']")),
    }
}

fn stub(entry: &JsonValue, label: &str, errors: &mut Vec<String>) {
    match entry {
        JsonValue::String(value) => {
            if py_trim(value).is_empty() {
                errors.push(format!("{label} must be a non-empty string"));
            }
        }
        JsonValue::Object(entry) => {
            for key in ["original", "replacement"] {
                if entry.get(key).and_then(text).is_none() {
                    errors.push(format!("{label}.{key} must be a non-empty string"));
                }
            }
            unknown(
                entry,
                &[&["original", "replacement"]],
                &format!("{label} "),
                errors,
            );
        }
        _ => errors.push(format!(
            "{label} must be a non-empty string or an object with original/replacement"
        )),
    }
}

fn spec_file_covered(item: &Object, spec_globs: &[String], prefix: &str, errors: &mut Vec<String>) {
    if let Some(spec_file) = item.get("spec_file").and_then(JsonValue::as_str) {
        let spec_file = normalize_glob(spec_file);
        if !spec_globs.is_empty() && !spec_globs.iter().any(|glob| glob_matches(glob, &spec_file)) {
            errors.push(format!("{prefix}spec_file is not covered by any spec glob"));
        }
    }
}

fn target_identifiers(item: &Object, keys: &[&str], prefix: &str, errors: &mut Vec<String>) {
    for key in keys {
        if let Some(value) = item.get(*key) {
            identifier(value, &format!("{prefix}{key}"), errors);
        }
    }
}

fn target_kani(item: &Object, label: &str, spec_globs: &[String], errors: &mut Vec<String>) {
    let prefix = format!("{label}.");
    required(item, TARGET_FIELDS, &prefix, errors);
    unknown(
        item,
        &[TARGET_FIELDS, &["sanity"]],
        &format!("{label} "),
        errors,
    );
    if item.get("sanity").is_some_and(|value| !value.is_object()) {
        errors.push(format!("{label}.sanity must be an object"));
    }
    target_identifiers(item, &["id", "harness", "package"], &prefix, errors);
    rel_path(item, "spec_file", &prefix, errors);
    if let Some(raw) = item.get("unwind_bound") {
        unwind_bound(raw, &format!("{label}.unwind_bound"), errors);
    }
    match item.get("allowed_stubs") {
        None => {}
        Some(JsonValue::Array(stubs)) => {
            for (index, entry) in stubs.iter().enumerate() {
                stub(entry, &format!("{label}.allowed_stubs[{index}]"), errors);
            }
        }
        Some(_) => errors.push(format!("{label}.allowed_stubs must be an array")),
    }
    string_lists(item, &["allowed_assumptions"], &prefix, errors);
    spec_file_covered(item, spec_globs, &prefix, errors);
}

fn lean_declarations<'a>(item: &'a Object, label: &str, errors: &mut Vec<String>) -> Vec<&'a str> {
    let mut valid: Vec<&str> = Vec::new();
    let Some(raw) = item.get("declarations") else {
        return valid;
    };
    let Some(declarations) = raw.as_array().filter(|items| !items.is_empty()) else {
        errors.push(format!(
            "{label}.declarations must be a non-empty array of Lean declaration names"
        ));
        return valid;
    };
    for (index, declaration) in declarations.iter().enumerate() {
        match declaration
            .as_str()
            .filter(|name| is_lean_declaration(name))
        {
            None => errors.push(format!(
                "{label}.declarations[{index}] must be a valid Lean declaration name: {}",
                repr(declaration, false)
            )),
            Some(name) => {
                if valid.contains(&name) {
                    errors.push(format!(
                        "{label}.declarations[{index}] is duplicated: {}",
                        py_repr(name)
                    ));
                }
                valid.push(name);
            }
        }
    }
    valid
}

fn type_digests(raw: &JsonValue, label: &str, declarations: &[&str], errors: &mut Vec<String>) {
    let label = format!("{label}.expected_type_digests");
    let Some(digests) = raw.as_object().filter(|map| !map.is_empty()) else {
        errors.push(format!("{label} must be a non-empty object"));
        return;
    };
    for (name, digest) in digests {
        if py_trim(name).is_empty() {
            errors.push(format!("{label} keys must be non-empty strings"));
        } else if !digest.as_str().is_some_and(is_sha256_digest) {
            errors.push(format!(
                "{label}[{}] must be a sha256:<64-hex> digest string",
                py_repr(name)
            ));
        }
    }
    if declarations.is_empty() {
        return;
    }
    let missing: Vec<&&str> = declarations
        .iter()
        .filter(|name| !digests.contains_key(**name))
        .collect();
    if !missing.is_empty() {
        errors.push(format!(
            "{label} missing digest(s) for declaration(s): {}",
            repr_list(&missing)
        ));
    }
    let extra: Vec<&String> = digests
        .keys()
        .filter(|name| !declarations.contains(&name.as_str()))
        .collect();
    if !extra.is_empty() {
        errors.push(format!(
            "{label} has unknown declaration(s): {}",
            repr_list(&extra)
        ));
    }
}

fn target_lean4(item: &Object, label: &str, spec_globs: &[String], errors: &mut Vec<String>) {
    let prefix = format!("{label}.");
    required(item, LEAN4_TARGET_REQUIRED, &prefix, errors);
    unknown(
        item,
        &[LEAN4_TARGET_REQUIRED, LEAN4_TARGET_OPTIONAL],
        &format!("{label} "),
        errors,
    );
    target_identifiers(item, &["id", "package"], &prefix, errors);
    if let Some(module) = item.get("module") {
        if !module.as_str().is_some_and(is_lean_module) {
            errors.push(format!(
                "{label}.module must be a valid Lean module identifier: {}",
                repr(module, false)
            ));
        }
    }
    rel_path(item, "spec_file", &prefix, errors);
    spec_file_covered(item, spec_globs, &prefix, errors);
    let declarations = lean_declarations(item, label, errors);
    if let Some(raw) = item.get("expected_type_digests") {
        type_digests(raw, label, &declarations, errors);
    }
    string_lists(item, LEAN4_TARGET_OPTIONAL, &prefix, errors);
}

fn targets(items: &[JsonValue], spec_globs: &[String], lean4: bool, errors: &mut Vec<String>) {
    let mut seen: Vec<&str> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let label = format!("required_targets[{index}]");
        let Some(item) = item.as_object() else {
            errors.push(format!("{label} must be an object"));
            continue;
        };
        if lean4 {
            target_lean4(item, &label, spec_globs, errors);
        } else {
            target_kani(item, &label, spec_globs, errors);
        }
        if let Some(id) = item.get("id").and_then(text) {
            if seen.contains(&id) {
                errors.push(format!("{label}.id must be unique: {id}"));
            }
            seen.push(id);
        }
    }
}

/// Check one glob entry; returns the normalized glob when it is usable.
fn glob_entry(item: &JsonValue, label: &str, errors: &mut Vec<String>) -> Option<String> {
    let Some(item) = text(item) else {
        errors.push(format!("{label} must be a non-empty string"));
        return None;
    };
    let glob = normalize_glob(item);
    if unsafe_glob(&glob) {
        errors.push(format!("{label} must be a relative, non-traversing glob"));
        return None;
    }
    if glob.split('/').next() == Some("**") {
        errors.push(format!("{label} must not match the whole repository"));
        return None;
    }
    Some(glob)
}

fn glob_list(payload: &Object, key: &str, errors: &mut Vec<String>) -> Vec<String> {
    let items = payload.get(key).and_then(JsonValue::as_array);
    let Some(items) = items.filter(|items| !items.is_empty()) else {
        errors.push(format!("{key} must be a non-empty array"));
        return Vec::new();
    };
    items
        .iter()
        .enumerate()
        .filter_map(|(index, item)| glob_entry(item, &format!("{key}[{index}]"), errors))
        .collect()
}

fn audit_allowances(raw: &JsonValue, lean4: bool, errors: &mut Vec<String>) {
    let Some(entries) = raw.as_array() else {
        errors.push("assumptions.audit_allowances must be an array".into());
        return;
    };
    let rules = if lean4 {
        LEAN4_ALLOWANCE_RULES
    } else {
        KANI_ALLOWANCE_RULES
    };
    for (index, entry) in entries.iter().enumerate() {
        let label = format!("assumptions.audit_allowances[{index}]");
        let Some(entry) = entry.as_object() else {
            errors.push(format!("{label} must be an object"));
            continue;
        };
        required(entry, &["rule", "paths"], &format!("{label}."), errors);
        unknown(
            entry,
            &[&["rule", "paths", "reason"]],
            &format!("{label} "),
            errors,
        );
        if entry
            .get("rule")
            .is_some_and(|rule| !rule.as_str().is_some_and(|rule| rules.contains(&rule)))
        {
            errors.push(format!("{label}.rule must be one of {}", repr_list(rules)));
        }
        if let Some(paths) = entry.get("paths") {
            match paths.as_array().filter(|paths| !paths.is_empty()) {
                None => errors.push(format!("{label}.paths must be a non-empty array")),
                Some(paths) => {
                    for (path_index, path) in paths.iter().enumerate() {
                        glob_entry(path, &format!("{label}.paths[{path_index}]"), errors);
                    }
                }
            }
        }
        non_empty(entry, &["reason"], &format!("{label}."), errors);
    }
}

fn assumptions(raw: &Object, lean4: bool, errors: &mut Vec<String>) {
    let prefix = "assumptions.";
    if lean4 {
        required(raw, &["allowed_axioms"], prefix, errors);
        unknown(
            raw,
            &[&["allowed_axioms", "allow_native_decide", "audit_allowances"]],
            "assumptions ",
            errors,
        );
        string_lists(raw, &["allowed_axioms"], prefix, errors);
        booleans(raw, &["allow_native_decide"], prefix, errors);
    } else {
        required(raw, ASSUMPTION_FLAGS, prefix, errors);
        required(raw, ASSUMPTION_LISTS, prefix, errors);
        unknown(
            raw,
            &[ASSUMPTION_FLAGS, ASSUMPTION_LISTS, &["audit_allowances"]],
            "assumptions ",
            errors,
        );
        booleans(raw, ASSUMPTION_FLAGS, prefix, errors);
        string_lists(raw, ASSUMPTION_LISTS, prefix, errors);
    }
    if let Some(raw) = raw.get("audit_allowances") {
        audit_allowances(raw, lean4, errors);
    }
}

fn trust_boundary(payload: &Object, checker_name: Option<&str>, errors: &mut Vec<String>) {
    let boundary = payload.get("trust_boundary").and_then(JsonValue::as_str);
    let Some(boundary) = boundary.filter(|value| TRUST_BOUNDARIES.contains(value)) else {
        errors.push(format!(
            "trust_boundary must be one of {}",
            repr_list(TRUST_BOUNDARIES)
        ));
        return;
    };
    let allowed: &[&str] = match checker_name {
        Some("kani") => &["bounded_code"],
        Some("lean4") => &["abstract_model", "deductive_code"],
        _ => return,
    };
    if !allowed.contains(&boundary) {
        errors.push(format!(
            "trust_boundary {} is incompatible with checker {} (allowed: {})",
            py_repr(boundary),
            py_repr(checker_name.unwrap_or_default()),
            repr_list(allowed)
        ));
    }
}

fn section<'a>(payload: &'a Object, key: &str, errors: &mut Vec<String>) -> Option<&'a Object> {
    let section = payload.get(key).and_then(JsonValue::as_object);
    if section.is_none() {
        errors.push(format!("{key} must be an object"));
    }
    section
}

/// Every validation error; empty means the payload is valid.
pub(super) fn policy_errors(payload: &Object) -> Vec<String> {
    let mut errors = Vec::new();
    for key in SCHEMA_FIELDS
        .iter()
        .filter(|key| !payload.contains_key(**key))
    {
        errors.push(format!("missing required field: {key}"));
    }
    unknown(payload, &[SCHEMA_FIELDS], "", &mut errors);
    if payload.get("schema").and_then(JsonValue::as_str) != Some(SCHEMA) {
        errors.push(format!("schema must be '{SCHEMA}'"));
    }
    if payload.get("schema_version").and_then(JsonValue::as_i64) != Some(1) {
        errors.push("schema_version must be 1".into());
    }
    let mut checker_name = None;
    if let Some(checker) = section(payload, "checker", &mut errors) {
        checker_name = checker.get("name").and_then(JsonValue::as_str);
        if checker_name == Some("lean4") {
            checker_lean4(checker, &mut errors);
        } else {
            checker_kani(checker, &mut errors);
        }
        if !matches!(checker_name, Some("kani" | "lean4")) {
            errors.push("checker.name must be one of ['kani', 'lean4']".into());
        }
    }
    let lean4 = checker_name == Some("lean4");
    trust_boundary(payload, checker_name, &mut errors);
    if payload.get("trust_boundary_note").and_then(text).is_none() {
        errors.push("trust_boundary_note must be a non-empty string".into());
    }
    let spec_globs = glob_list(payload, "spec_globs", &mut errors);
    glob_list(payload, "build_config_globs", &mut errors);
    glob_list(payload, "impl_globs", &mut errors);
    let items = payload
        .get("required_targets")
        .and_then(JsonValue::as_array);
    match items.filter(|items| !items.is_empty()) {
        None => errors.push("required_targets must be a non-empty array".into()),
        Some(items) => targets(items, &spec_globs, lean4, &mut errors),
    }
    if let Some(raw) = section(payload, "assumptions", &mut errors) {
        assumptions(raw, lean4, &mut errors);
    }
    if let Some(gate) = section(payload, "gate", &mut errors) {
        required(gate, GATE_FIELDS, "gate.", &mut errors);
        unknown(gate, &[GATE_FIELDS], "gate ", &mut errors);
        booleans(gate, GATE_FIELDS, "gate.", &mut errors);
    }
    if let Some(budgets) = section(payload, "budgets", &mut errors) {
        required(budgets, BUDGET_FIELDS, "budgets.", &mut errors);
        unknown(budgets, &[BUDGET_FIELDS], "budgets ", &mut errors);
        for key in BUDGET_FIELDS {
            if budgets.get(*key).is_some_and(|value| !positive_int(value)) {
                errors.push(format!("budgets.{key} must be a positive integer"));
            }
        }
    }
    errors
}
