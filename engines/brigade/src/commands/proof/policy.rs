//! Proof policy loading, glob collection, digests, and live git identity.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value as JsonValue, json};

use super::util::{TempDir, git, os_error, posix, rel_posix};
use super::validate::{self, normalize_glob};
use crate::commands::work_verify_lifecycle as lifecycle;
use crate::commands::work_verify_push_gate_hook::py_repr;
use crate::commands::work_verify_run::read_worktree_identity;

pub(super) const POLICY_PATH_REL: &str = ".brigade/proof-policy.json";
pub(super) const DIGEST_INPUT_KEYS: [&str; 4] = [
    "policy_digest",
    "spec_digest",
    "build_config_digest",
    "impl_digest",
];

/// Directory names that never contribute files when they sit at the root.
pub(super) const PRUNE_DIR_NAMES: &[&str] = &[
    ".git",
    ".lake",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".tox",
    ".idea",
    ".vscode",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CheckerName {
    Kani,
    Lean4,
}

impl CheckerName {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckerName::Kani => "kani",
            CheckerName::Lean4 => "lean4",
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct Checker {
    pub name: CheckerName,
    pub pinned_version: String,
    pub rust_toolchain_version: String,
    pub toolchain_file: String,
    pub solver: String,
    pub default_unwind: Option<i64>,
    pub require_unwinding_assertions: bool,
    pub require_assertion_reach_checks: bool,
    pub required_flags: Vec<String>,
    pub forbidden_flags: Vec<String>,
    pub allowed_unstable_flags: Vec<String>,
    pub recheck_tool: String,
    pub recheck_required: bool,
}

#[derive(Debug, Clone)]
pub(super) enum Stub {
    Pair {
        original: String,
        replacement: String,
    },
    Text(String),
}

#[derive(Debug, Clone, Default)]
pub(super) struct Target {
    pub id: String,
    pub harness: String,
    pub package: String,
    pub spec_file: String,
    /// `(min, max)` for an explicit unwind bound; `None` for `auto`.
    pub explicit_unwind: Option<(i64, i64)>,
    pub allowed_stubs: Vec<Stub>,
    pub allowed_assumptions: Vec<String>,
    pub sanity: Option<Map<String, JsonValue>>,
    pub module: String,
    pub declarations: Vec<String>,
    pub expected_type_digests: Map<String, JsonValue>,
    pub allowed_axioms: Vec<String>,
}

#[derive(Debug, Clone)]
pub(super) struct Allowance {
    pub rule: String,
    pub paths: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Assumptions {
    pub allow_cfg_kani_in_impl: bool,
    pub allow_kani_assume_in_impl: bool,
    pub allow_unsafe_in_impl: bool,
    pub allow_should_panic: bool,
    pub allow_native_decide: bool,
    pub allowed_stubs: Vec<String>,
    pub allowed_axioms: Vec<String>,
    pub audit_allowances: Vec<Allowance>,
}

#[derive(Debug, Clone)]
pub(super) struct Policy {
    pub checker: Checker,
    pub trust_boundary: String,
    pub trust_boundary_note: String,
    pub spec_globs: Vec<String>,
    pub build_config_globs: Vec<String>,
    pub impl_globs: Vec<String>,
    pub targets: Vec<Target>,
    pub assumptions: Assumptions,
    pub require_clean_worktree: bool,
    pub clean_build_for_gate: bool,
    pub require_tracked_policy: bool,
    pub timeout_seconds: i64,
}

// ---------------------------------------------------------------------------
// Globs
// ---------------------------------------------------------------------------

/// One `[...]` class at the start of `pattern`: whether it matches `c`, and
/// its length. `None` when the bracket is a literal.
fn char_class(pattern: &[char], c: char) -> Option<(bool, usize)> {
    let mut index = 1;
    let negated = pattern.get(index) == Some(&'!');
    if negated {
        index += 1;
    }
    let first = index;
    let mut end = index;
    while end < pattern.len() && (pattern[end] != ']' || end == first) {
        end += 1;
    }
    if end >= pattern.len() {
        return None;
    }
    let mut matched = false;
    while index < end {
        if index + 2 < end && pattern[index + 1] == '-' {
            matched |= (pattern[index]..=pattern[index + 2]).contains(&c);
            index += 3;
        } else {
            matched |= pattern[index] == c;
            index += 1;
        }
    }
    Some((matched != negated, end + 1))
}

fn segment_matches(pattern: &[char], text: &[char]) -> bool {
    let Some(first) = pattern.first() else {
        return text.is_empty();
    };
    match (first, text.first()) {
        ('*', _) => {
            let rest = &pattern[pattern.iter().take_while(|c| **c == '*').count()..];
            (0..=text.len()).any(|skip| segment_matches(rest, &text[skip..]))
        }
        (_, None) => false,
        ('?', Some(_)) => segment_matches(&pattern[1..], &text[1..]),
        ('[', Some(c)) => match char_class(pattern, *c) {
            Some((matched, length)) => matched && segment_matches(&pattern[length..], &text[1..]),
            None => *c == '[' && segment_matches(&pattern[1..], &text[1..]),
        },
        (literal, Some(c)) => literal == c && segment_matches(&pattern[1..], &text[1..]),
    }
}

fn parts_match(pattern: &[&str], parts: &[&str]) -> bool {
    match pattern.first() {
        None => parts.is_empty(),
        Some(&"**") => (0..=parts.len()).any(|skip| parts_match(&pattern[1..], &parts[skip..])),
        Some(segment) => parts.first().is_some_and(|part| {
            let segment: Vec<char> = segment.chars().collect();
            let part: Vec<char> = part.chars().collect();
            segment_matches(&segment, &part) && parts_match(&pattern[1..], &parts[1..])
        }),
    }
}

/// True when a relative posix path matches `glob` segment by segment.
pub(super) fn glob_matches(glob: &str, rel_path: &str) -> bool {
    let pattern: Vec<&str> = glob.split('/').collect();
    let parts: Vec<&str> = if rel_path.is_empty() {
        Vec::new()
    } else {
        rel_path.split('/').collect()
    };
    parts_match(&pattern, &parts)
}

pub(super) fn any_glob(globs: &[String], rel_path: &str) -> bool {
    globs.iter().any(|glob| glob_matches(glob, rel_path))
}

/// Every repository file below `root`. A symlinked directory is refused.
pub(super) fn repo_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(current) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                files.push(path);
                continue;
            }
            if path.is_symlink() {
                return Err(format!(
                    "symlinked directory in repository tree: {}",
                    rel_posix(&path, root)
                ));
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let pruned = (current == root && PRUNE_DIR_NAMES.contains(&name.as_ref()))
                || (current == root.join(".brigade") && name == "proof");
            if !pruned {
                pending.push(path);
            }
        }
    }
    files.sort_by_key(|path| posix(path));
    Ok(files)
}

/// Sorted files matched by `globs`; a match that resolves outside is refused.
pub(super) fn glob_files(globs: &[String], root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut matched = repo_files(root)?;
    matched.retain(|path| any_glob(globs, &rel_posix(path, root)));
    for path in &matched {
        if !brigade_memory::fsio::resolve(path).starts_with(root) {
            return Err(format!(
                "glob matched path resolves outside target root: {}",
                path.display()
            ));
        }
    }
    Ok(matched)
}

// ---------------------------------------------------------------------------
// Parsing and loading
// ---------------------------------------------------------------------------

fn string(map: &Map<String, JsonValue>, key: &str) -> String {
    map.get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_string()
}

fn boolean(map: &Map<String, JsonValue>, key: &str) -> bool {
    map.get(key).and_then(JsonValue::as_bool).unwrap_or(false)
}

fn strings(map: &Map<String, JsonValue>, key: &str) -> Vec<String> {
    map.get(key)
        .and_then(JsonValue::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(JsonValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn globs(map: &Map<String, JsonValue>, key: &str) -> Vec<String> {
    strings(map, key)
        .iter()
        .map(|glob| normalize_glob(glob))
        .collect()
}

fn build_target(item: &Map<String, JsonValue>) -> Target {
    let unwind = item.get("unwind_bound");
    let bound = |key: &str| {
        unwind
            .and_then(|raw| raw.get(key))
            .and_then(JsonValue::as_i64)
    };
    let stubs = item.get("allowed_stubs").and_then(JsonValue::as_array);
    Target {
        id: string(item, "id"),
        harness: string(item, "harness"),
        package: string(item, "package"),
        spec_file: string(item, "spec_file"),
        explicit_unwind: bound("min").zip(bound("max")),
        allowed_stubs: stubs
            .into_iter()
            .flatten()
            .filter_map(|entry| match entry {
                JsonValue::String(text) => Some(Stub::Text(text.clone())),
                JsonValue::Object(pair) => Some(Stub::Pair {
                    original: string(pair, "original"),
                    replacement: string(pair, "replacement"),
                }),
                _ => None,
            })
            .collect(),
        allowed_assumptions: strings(item, "allowed_assumptions"),
        sanity: item.get("sanity").and_then(JsonValue::as_object).cloned(),
        module: string(item, "module"),
        declarations: strings(item, "declarations"),
        expected_type_digests: item
            .get("expected_type_digests")
            .and_then(JsonValue::as_object)
            .cloned()
            .unwrap_or_default(),
        allowed_axioms: strings(item, "allowed_axioms"),
    }
}

/// Validate and build a policy; every problem is reported in one error.
pub(super) fn parse(payload: &Map<String, JsonValue>) -> Result<Policy, String> {
    let errors = validate::policy_errors(payload);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    let empty = Map::new();
    let section = |key: &str| {
        payload
            .get(key)
            .and_then(JsonValue::as_object)
            .unwrap_or(&empty)
    };
    let checker = section("checker");
    let lean4 = string(checker, "name") == "lean4";
    let recheck = checker
        .get("kernel_recheck")
        .and_then(JsonValue::as_object)
        .unwrap_or(&empty);
    let assumptions = section("assumptions");
    let gate = section("gate");
    let solver = string(checker, "solver");
    let allowances = assumptions
        .get("audit_allowances")
        .and_then(JsonValue::as_array);
    Ok(Policy {
        checker: Checker {
            name: if lean4 {
                CheckerName::Lean4
            } else {
                CheckerName::Kani
            },
            pinned_version: string(checker, "pinned_version"),
            rust_toolchain_version: string(checker, "rust_toolchain_version"),
            toolchain_file: string(checker, "toolchain_file"),
            solver: if lean4 && solver.is_empty() {
                "lean4-kernel".into()
            } else {
                solver
            },
            default_unwind: checker.get("default_unwind").and_then(JsonValue::as_i64),
            require_unwinding_assertions: lean4 || boolean(checker, "require_unwinding_assertions"),
            require_assertion_reach_checks: lean4
                || boolean(checker, "require_assertion_reach_checks"),
            required_flags: strings(checker, "required_flags"),
            forbidden_flags: strings(checker, "forbidden_flags"),
            allowed_unstable_flags: strings(checker, "allowed_unstable_flags"),
            recheck_tool: "lean4checker".into(),
            recheck_required: boolean(recheck, "required_for_gate"),
        },
        trust_boundary: string(payload, "trust_boundary"),
        trust_boundary_note: string(payload, "trust_boundary_note"),
        spec_globs: globs(payload, "spec_globs"),
        build_config_globs: globs(payload, "build_config_globs"),
        impl_globs: globs(payload, "impl_globs"),
        targets: payload
            .get("required_targets")
            .and_then(JsonValue::as_array)
            .into_iter()
            .flatten()
            .filter_map(JsonValue::as_object)
            .map(build_target)
            .collect(),
        assumptions: Assumptions {
            allow_cfg_kani_in_impl: boolean(assumptions, "allow_cfg_kani_in_impl"),
            allow_kani_assume_in_impl: boolean(assumptions, "allow_kani_assume_in_impl"),
            allow_unsafe_in_impl: boolean(assumptions, "allow_unsafe_in_impl"),
            allow_should_panic: boolean(assumptions, "allow_should_panic"),
            allow_native_decide: boolean(assumptions, "allow_native_decide"),
            allowed_stubs: strings(assumptions, "allowed_stubs"),
            allowed_axioms: strings(assumptions, "allowed_axioms"),
            audit_allowances: allowances
                .into_iter()
                .flatten()
                .filter_map(JsonValue::as_object)
                .map(|entry| Allowance {
                    rule: string(entry, "rule"),
                    paths: globs(entry, "paths"),
                    reason: brigade_memory::pytext::py_trim(&string(entry, "reason")).to_string(),
                })
                .collect(),
        },
        require_clean_worktree: boolean(gate, "require_clean_worktree"),
        clean_build_for_gate: boolean(gate, "clean_build_for_gate"),
        require_tracked_policy: boolean(gate, "require_tracked_policy"),
        timeout_seconds: section("budgets")
            .get("per_target_timeout_seconds")
            .and_then(JsonValue::as_i64)
            .unwrap_or(1),
    })
}

pub(super) fn policy_path(target: &Path) -> PathBuf {
    target.join(".brigade").join("proof-policy.json")
}

pub(super) fn policy_present(target: &Path) -> bool {
    let path = policy_path(target);
    path.exists() || path.is_symlink()
}

/// Load the tracked policy. Symlinks, bad JSON and escaping globs are refused.
pub(super) fn load(target: &Path) -> Result<Policy, String> {
    let path = policy_path(target);
    let shown = path.display();
    if target.join(".brigade").is_symlink() || path.is_symlink() {
        return Err(format!("policy file must not be a symlink: {shown}"));
    }
    if !path.is_file() {
        return Err(format!("policy file not found: {shown}"));
    }
    let payload = std::fs::read(&path)
        .ok()
        .and_then(|raw| serde_json::from_slice::<JsonValue>(&raw).ok());
    let Some(JsonValue::Object(payload)) = payload else {
        return Err(format!("policy file is not a JSON object: {shown}"));
    };
    let policy = parse(&payload)?;
    for globs in [
        &policy.spec_globs,
        &policy.build_config_globs,
        &policy.impl_globs,
    ] {
        glob_files(globs, target)?;
    }
    Ok(policy)
}

impl Policy {
    pub fn target(&self, id: &str) -> Result<&Target, String> {
        self.targets
            .iter()
            .find(|target| target.id == id)
            .ok_or_else(|| format!("unknown required target id: {}", py_repr(id)))
    }

    /// The first audit allowance for `rule` that covers `rel_path`.
    pub fn allowance(&self, rule: &str, rel_path: &str) -> Option<&Allowance> {
        self.assumptions
            .audit_allowances
            .iter()
            .find(|entry| entry.rule == rule && any_glob(&entry.paths, rel_path))
    }

    pub fn allowances_json(&self) -> Vec<JsonValue> {
        self.assumptions
            .audit_allowances
            .iter()
            .map(|entry| {
                let mut item = json!({"rule": entry.rule, "paths": entry.paths});
                if !entry.reason.is_empty() {
                    item["reason"] = json!(entry.reason);
                }
                item
            })
            .collect()
    }
}

pub(super) fn is_tracked(target: &Path, rel_path: &str) -> bool {
    git(target, &["ls-files", "--error-unmatch", "--", rel_path]).code == 0
}

pub(super) fn tracked_violations(target: &Path, policy: &Policy) -> Vec<String> {
    if policy.require_tracked_policy && !is_tracked(target, POLICY_PATH_REL) {
        return vec![format!(
            "policy file is not git-tracked: {}",
            policy_path(target).display()
        )];
    }
    Vec::new()
}

// ---------------------------------------------------------------------------
// Digests and git identity
// ---------------------------------------------------------------------------

fn hash_file(path: &Path) -> Result<String, String> {
    lifecycle::file_sha256(path).map_err(|err| format!("cannot hash {}: {err}", path.display()))
}

fn digest_paths(root: &Path, paths: &[PathBuf]) -> Result<String, String> {
    let mut entries = Vec::new();
    for path in paths {
        entries.push((rel_posix(path, root), hash_file(path)?));
    }
    entries.sort();
    let mut data = Vec::new();
    for (rel, hash) in entries {
        data.extend_from_slice(rel.as_bytes());
        data.push(0);
        data.extend_from_slice(hash.as_bytes());
        data.push(0);
    }
    Ok(lifecycle::sha256_bytes_hex(&data))
}

/// Files matched by `impl_globs` that no locked glob also matches.
pub(super) fn impl_files(root: &Path, policy: &Policy) -> Result<Vec<PathBuf>, String> {
    let mut files = glob_files(&policy.impl_globs, root)?;
    files.retain(|path| {
        let rel = rel_posix(path, root);
        !any_glob(&policy.spec_globs, &rel) && !any_glob(&policy.build_config_globs, &rel)
    });
    Ok(files)
}

/// The four `sha256:` digests a receipt must match to be fresh.
pub(super) fn digests(root: &Path, policy: &Policy) -> Result<JsonValue, String> {
    let path = policy_path(root);
    if !path.is_file() {
        return Err(format!("policy file not found: {}", path.display()));
    }
    let values = [
        hash_file(&path)?,
        digest_paths(root, &glob_files(&policy.spec_globs, root)?)?,
        digest_paths(root, &glob_files(&policy.build_config_globs, root)?)?,
        digest_paths(root, &impl_files(root, policy)?)?,
    ];
    Ok(DIGEST_INPUT_KEYS
        .iter()
        .zip(values)
        .map(|(key, value)| ((*key).to_string(), json!(format!("sha256:{value}"))))
        .collect::<Map<String, JsonValue>>()
        .into())
}

/// Dirty paths from `git status`, sorted.
pub(super) fn dirty_paths(target: &Path) -> Result<Vec<String>, String> {
    let status = git(target, &["status", "--porcelain=v1"]);
    if status.code != 0 {
        let detail = first_text(&[&status.stderr, &status.stdout]);
        let suffix = if detail.is_empty() {
            String::new()
        } else {
            format!(": {detail}")
        };
        return Err(format!("not a git worktree: {}{suffix}", target.display()));
    }
    let mut paths: Vec<String> = status
        .stdout
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let path = line.get(3..).unwrap_or_default();
            path.split_once(" -> ")
                .map_or(path, |(_, new)| new)
                .to_string()
        })
        .collect();
    paths.sort();
    Ok(paths)
}

/// The first non-blank text, trimmed.
pub(super) fn first_text(texts: &[&str]) -> String {
    texts
        .iter()
        .map(|text| text.trim())
        .find(|text| !text.is_empty())
        .unwrap_or_default()
        .to_string()
}

fn patch_digest(target: &Path) -> Result<String, String> {
    let temp = TempDir::new("brigade-proof-patch-")?;
    let patch = temp.path.join("changes.patch");
    lifecycle::collect_changes_patch(target, &patch)?;
    let bytes =
        std::fs::read(&patch).map_err(|err| os_error(&err, &patch.display().to_string()))?;
    Ok(format!("sha256:{}", lifecycle::sha256_bytes_hex(&bytes)))
}

/// The live git identity. Values that cannot be determined are null, which a
/// receipt refuses and a freshness check counts as stale.
pub(super) fn git_identity(target: &Path) -> JsonValue {
    let value = |args: &[&str]| {
        let result = git(target, args);
        let text = result.stdout.trim().to_string();
        (result.code == 0 && !text.is_empty()).then_some(text)
    };
    let head = value(&["rev-parse", "HEAD"]);
    let tree = read_worktree_identity(target).0;
    json!({
        "head": head,
        "branch": value(&["branch", "--show-current"]),
        "baseline_commit": head,
        "tree_fingerprint": tree
            .map(|oid| format!("sha256:{}", lifecycle::sha256_bytes_hex(oid.as_bytes()))),
        "changes_patch_sha256": patch_digest(target).ok(),
        "dirty_paths": dirty_paths(target).unwrap_or_default(),
    })
}

/// True when the head, tree and policy digests are all unchanged.
pub(super) fn same_tree(
    git_before: &JsonValue,
    git_after: &JsonValue,
    digests_before: &JsonValue,
    digests_after: &JsonValue,
) -> bool {
    git_before["head"] == git_after["head"]
        && git_before["tree_fingerprint"] == git_after["tree_fingerprint"]
        && digests_before == digests_after
}
