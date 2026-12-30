//! Locked policy/spec/build-config comparison against a trusted git base.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{Value as JsonValue, json};

use super::policy::{
    self, CheckerName, POLICY_PATH_REL, PRUNE_DIR_NAMES, Policy, any_glob, first_text,
    glob_matches, is_tracked, repo_files,
};
use super::util::{git, rel_posix};
use crate::commands::work_verify_push_gate_hook::py_repr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Policy,
    Spec,
    BuildConfig,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Policy => "policy",
            Kind::Spec => "spec",
            Kind::BuildConfig => "build_config",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Kind::Policy => "the policy file",
            Kind::Spec => "spec_globs",
            Kind::BuildConfig => "build_config_globs",
        }
    }

    fn covers(self, policy: &Policy, path: &str) -> bool {
        match self {
            Kind::Policy => path == POLICY_PATH_REL,
            Kind::Spec => any_glob(&policy.spec_globs, path),
            Kind::BuildConfig => any_glob(&policy.build_config_globs, path),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChangeKind {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Clone)]
pub(super) struct Change {
    kind: Kind,
    path: String,
    change: ChangeKind,
}

impl Change {
    pub fn change(&self) -> &'static str {
        match self.change {
            ChangeKind::Added => "added",
            ChangeKind::Modified => "modified",
            ChangeKind::Deleted => "deleted",
        }
    }

    pub fn kind(&self) -> &'static str {
        self.kind.as_str()
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn to_json(&self) -> JsonValue {
        json!({"kind": self.kind(), "path": self.path, "change": self.change()})
    }

    fn violation(&self, detail: &str) -> String {
        format!("{}_lock_violation: {} {detail}", self.kind(), self.path)
    }

    fn strict_violation(&self) -> String {
        if self.change == ChangeKind::Deleted {
            self.violation("missing from worktree")
        } else {
            self.violation(&format!("changed in {}", self.kind.description()))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Strict,
    Bootstrap,
    Repin,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Strict => "strict",
            Mode::Bootstrap => "bootstrap",
            Mode::Repin => "repin",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct LockFlags {
    pub allow_bootstrap: bool,
    pub allow_repin: bool,
}

#[derive(Debug)]
pub(super) struct LockCheck {
    pub mode: Mode,
    pub spec: Vec<String>,
    pub build_config: Vec<String>,
    pub policy: Vec<String>,
    pub changed: Vec<Change>,
}

impl LockCheck {
    pub fn violations(&self) -> Vec<String> {
        [&self.spec[..], &self.build_config, &self.policy].concat()
    }

    pub fn changed_json(&self) -> JsonValue {
        self.changed.iter().map(Change::to_json).collect()
    }
}

/// The trusted base ref for lock comparisons.
pub(super) fn resolve_base(target: &Path, explicit: Option<&str>) -> Result<String, String> {
    if let Some(explicit) = explicit.filter(|text| !text.is_empty()) {
        if matches!(explicit, "HEAD" | "@") {
            return Err("refusing --policy-base HEAD; use a trusted base branch/commit".into());
        }
        return Ok(explicit.to_string());
    }
    let mut candidates = Vec::new();
    let symbolic = git(
        target,
        &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
    );
    let symbolic_ref = symbolic.stdout.trim();
    if symbolic.code == 0 && !symbolic_ref.is_empty() {
        let name = symbolic_ref
            .strip_prefix("refs/remotes/")
            .unwrap_or(symbolic_ref);
        candidates.push(name.to_string());
    }
    candidates.extend(["origin/main".to_string(), "origin/master".to_string()]);
    let current = git(target, &["branch", "--show-current"]).stdout;
    for local in ["main", "master"] {
        if local != current.trim() {
            candidates.push(local.to_string());
        }
    }
    candidates
        .into_iter()
        .find(|name| git(target, &["rev-parse", "--verify", "--quiet", name]).code == 0)
        .ok_or_else(|| "no trusted policy base ref found; pass --policy-base <ref>".to_string())
}

fn blob_map(target: &Path, base: &str) -> Result<BTreeMap<String, String>, String> {
    let output = std::process::Command::new("git")
        .args(["ls-tree", "-rz", base])
        .current_dir(target)
        .output()
        .map_err(|err| format!("git ls-tree failed: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "git ls-tree failed: {}",
            first_text(&[stderr.as_ref(), stdout.as_ref()])
        ));
    }
    Ok(output
        .stdout
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let tab = entry.iter().position(|byte| *byte == b'\t')?;
            let meta = std::str::from_utf8(&entry[..tab]).ok()?;
            let fields: Vec<&str> = meta.split_whitespace().collect();
            if fields.len() < 3 || fields[1] != "blob" {
                return None;
            }
            let path = std::str::from_utf8(&entry[tab + 1..]).ok()?;
            Some((path.to_string(), fields[2].to_string()))
        })
        .collect())
}

fn worktree_blob(target: &Path, rel_path: &str) -> Option<String> {
    let result = git(target, &["hash-object", "--", rel_path]);
    let oid = result.stdout.trim();
    (result.code == 0 && !oid.is_empty()).then(|| oid.to_string())
}

fn base_policy(target: &Path, base: &str) -> Option<Policy> {
    let result = git(target, &["show", &format!("{base}:{POLICY_PATH_REL}")]);
    if result.code != 0 {
        return None;
    }
    let payload: JsonValue = serde_json::from_str(&result.stdout).ok()?;
    policy::parse(payload.as_object()?).ok()
}

struct Comparison<'a> {
    target: &'a Path,
    policy: &'a Policy,
    base_policy: Option<Policy>,
    base_blobs: BTreeMap<String, String>,
    worktree: Vec<String>,
}

impl Comparison<'_> {
    /// Changed locked files of one kind. Files the base policy locked stay
    /// locked even when the edited policy no longer names them.
    fn changes(&self, kind: Kind) -> Vec<Change> {
        let locked: BTreeSet<&String> = self
            .base_blobs
            .keys()
            .filter(|path| {
                kind.covers(self.policy, path)
                    || self
                        .base_policy
                        .as_ref()
                        .is_some_and(|base| kind.covers(base, path))
            })
            .chain(
                self.worktree
                    .iter()
                    .filter(|path| kind.covers(self.policy, path)),
            )
            .collect();
        locked
            .into_iter()
            .filter_map(|path| {
                let change = if !self.target.join(path).is_file() {
                    ChangeKind::Deleted
                } else {
                    match self.base_blobs.get(path) {
                        None => ChangeKind::Added,
                        Some(base) if worktree_blob(self.target, path).as_ref() == Some(base) => {
                            return None;
                        }
                        Some(_) => ChangeKind::Modified,
                    }
                };
                Some(Change {
                    kind,
                    path: path.clone(),
                    change,
                })
            })
            .collect()
    }
}

fn bootstrap_violation(
    target: &Path,
    head_blobs: &BTreeMap<String, String>,
    change: &Change,
) -> Option<String> {
    match change.change {
        ChangeKind::Deleted => Some(change.violation("missing from worktree")),
        ChangeKind::Modified => Some(change.violation(&format!(
            "modified in {} (bootstrap only allows newly added locked files)",
            change.kind.description()
        ))),
        ChangeKind::Added if !is_tracked(target, &change.path) => Some(
            change.violation("is untracked (bootstrap requires tracked committed locked files)"),
        ),
        ChangeKind::Added => {
            let head = head_blobs.get(&change.path);
            let committed = head.is_some() && worktree_blob(target, &change.path).as_ref() == head;
            (!committed).then(|| {
                change.violation(
                    "is not committed cleanly in HEAD (bootstrap requires a clean committed worktree)",
                )
            })
        }
    }
}

/// Compare every locked file with `base` under the requested lock mode.
pub(super) fn check(
    target: &Path,
    policy: &Policy,
    base: &str,
    flags: LockFlags,
) -> Result<LockCheck, String> {
    if flags.allow_bootstrap && flags.allow_repin {
        return Err("allow_bootstrap and allow_repin are mutually exclusive".into());
    }
    if base.starts_with('-') {
        return Err(format!("invalid base ref: {}", py_repr(base)));
    }
    let base_blobs = blob_map(target, base)?;
    let has_policy = base_blobs.contains_key(POLICY_PATH_REL);
    let comparison = Comparison {
        target,
        policy,
        base_policy: has_policy.then(|| base_policy(target, base)).flatten(),
        base_blobs,
        worktree: repo_files(target)?
            .iter()
            .map(|path| rel_posix(path, target))
            .collect(),
    };
    let spec = comparison.changes(Kind::Spec);
    let build_config = comparison.changes(Kind::BuildConfig);
    let policy_changes = comparison.changes(Kind::Policy);
    let changed = [&policy_changes[..], &spec, &build_config].concat();
    let strict = |changes: &[Change]| -> Vec<String> {
        changes.iter().map(Change::strict_violation).collect()
    };

    if flags.allow_repin {
        return Ok(LockCheck {
            mode: Mode::Repin,
            spec: Vec::new(),
            build_config: Vec::new(),
            policy: policy_changes
                .iter()
                .filter(|change| change.change == ChangeKind::Deleted)
                .map(Change::strict_violation)
                .collect(),
            changed,
        });
    }
    if flags.allow_bootstrap && !has_policy {
        let head_blobs = blob_map(target, "HEAD")?;
        let bootstrap = |changes: &[Change]| -> Vec<String> {
            changes
                .iter()
                .filter_map(|change| bootstrap_violation(target, &head_blobs, change))
                .collect()
        };
        let mut policy_issues = bootstrap(&policy_changes);
        let dirty = policy::dirty_paths(target).unwrap_or_default();
        if !dirty.is_empty() {
            let sample = dirty[..dirty.len().min(5)].join(", ");
            policy_issues.push(format!(
                "policy_lock_violation: dirty_worktree ({sample}) \u{2014} bootstrap requires a clean committed worktree"
            ));
        }
        return Ok(LockCheck {
            mode: Mode::Bootstrap,
            spec: bootstrap(&spec),
            build_config: bootstrap(&build_config),
            policy: policy_issues,
            changed,
        });
    }
    let mut policy_issues = strict(&policy_changes);
    if flags.allow_bootstrap {
        policy_issues.insert(
            0,
            format!(
                "bootstrap_not_allowed: base ref {} already has {POLICY_PATH_REL}; intentional policy updates require maintainer review",
                py_repr(base)
            ),
        );
    }
    Ok(LockCheck {
        mode: Mode::Strict,
        spec: strict(&spec),
        build_config: strict(&build_config),
        policy: policy_issues,
        changed,
    })
}

fn cargo_manifests(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in std::fs::read_dir(&current).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if name == "Cargo.toml" {
                found.push(rel_posix(&path, root));
            }
            let pruned = PRUNE_DIR_NAMES.contains(&name.to_string_lossy().as_ref());
            if path.is_dir() && !path.is_symlink() && !pruned {
                pending.push(path);
            }
        }
    }
    found.sort_by(|a, b| a.split('/').cmp(b.split('/')));
    found
}

/// Build and toolchain files that are present but escape `build_config_globs`.
pub(super) fn coverage_violations(target: &Path, policy: &Policy) -> Vec<String> {
    let kani = policy.checker.name == CheckerName::Kani;
    let names: &[&str] = if kani {
        &[
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            "rust-toolchain",
            ".cargo/config.toml",
            ".cargo/config",
            "build.rs",
        ]
    } else {
        &[
            "lean-toolchain",
            "lakefile.lean",
            "lakefile.toml",
            "lake-manifest.json",
        ]
    };
    let toolchain = policy.checker.toolchain_file.as_str();
    let mut violations: Vec<String> = std::iter::once(toolchain)
        .chain(names.iter().copied().filter(|name| *name != toolchain))
        .filter(|rel| {
            target.join(rel).is_file()
                && !policy
                    .build_config_globs
                    .iter()
                    .any(|glob| glob_matches(glob, rel))
        })
        .map(|rel| {
            format!(
                "build_config_uncovered: {rel} is present but not matched by build_config_globs"
            )
        })
        .collect();
    if kani {
        violations.extend(
            cargo_manifests(target)
                .into_iter()
                .filter(|rel| {
                    std::fs::read_to_string(target.join(rel))
                        .is_ok_and(|text| text.contains("metadata.kani.flags"))
                })
                .map(|rel| format!("kani_metadata_flags_present: {rel}")),
        );
    }
    violations
}
