//! Transactional multi-file projection kernel (`src/brigade/projection/kernel.py`).
//!
//! Prepares before-images and staged bytes under `.brigade/projection/operations/<id>/`,
//! commits all mutations or restores every committed destination on error, and writes
//! `journal.json` and `receipt.json` matching the Python kernel schema.

use crate::fsio;
use crate::pyjson::{self, Style};
use crate::vault::fs as vfs;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const SCHEMA_VERSION: i64 = 1;
pub const ABSENT: &str = "absent";
pub const JOURNAL_SCHEMA: &str = "brigade.projection.journal.v1";
pub const RECEIPT_SCHEMA: &str = "brigade.projection.receipt.v1";
const UNFINISHED_STATUSES: &[&str] = &["prepared", "committing", "restoring", "recovery-required"];

static HOME_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(Authorization\s*:\s*(?:(?:Bearer|Basic|Token)\s+)?[^\s]+)|(\bBearer\s+[A-Za-z0-9._\-+=/]+)",
    )
    .expect("static regex")
});

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutationKind {
    Create,
    Replace,
    Remove,
}

impl MutationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MutationKind::Create => "create",
            MutationKind::Replace => "replace",
            MutationKind::Remove => "remove",
        }
    }
}

#[derive(Clone, Debug)]
pub struct MutationSpec {
    pub destination: PathBuf,
    pub display_path: String,
    pub mutation: MutationKind,
    pub expected_before: String,
    pub desired_after: String,
    pub staged_bytes: Option<Vec<u8>>,
    pub mode: Option<u32>,
    pub propagate_error: bool,
    pub containment_root: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub operation_id: String,
    pub projector: String,
    pub source_fingerprint: String,
    pub mutations: Vec<MutationSpec>,
}

#[derive(Clone, Debug)]
pub struct Receipt {
    pub schema_version: i64,
    pub operation_id: String,
    pub projector: String,
    pub source_digest: String,
    pub destinations: Vec<Value>,
    pub validator_results: Vec<Value>,
    pub mutation_counts: BTreeMap<String, usize>,
    pub terminal_state: String,
    pub recovery_command: Option<String>,
}

impl Receipt {
    pub fn to_json(&self) -> Value {
        let mut counts = serde_json::Map::new();
        for (k, v) in &self.mutation_counts {
            counts.insert(k.clone(), json!(*v));
        }
        let payload = json!({
            "schema": RECEIPT_SCHEMA,
            "schema_version": self.schema_version,
            "operation_id": self.operation_id,
            "projector": self.projector,
            "source_digest": self.source_digest,
            "destinations": self.destinations,
            "validator_results": self.validator_results,
            "mutation_counts": Value::Object(counts),
            "terminal_state": self.terminal_state,
            "recovery_command": self.recovery_command,
        });
        redact_json_value(payload)
    }
}

fn redact_json_value(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(redact_kernel_text(&s)),
        Value::Array(items) => Value::Array(items.into_iter().map(redact_json_value).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, redact_json_value(v)))
                .collect(),
        ),
        other => other,
    }
}

#[derive(Clone, Debug)]
pub struct ProjectionError {
    pub diagnostic: String,
}

impl ProjectionError {
    pub fn new(diagnostic: impl Into<String>) -> Self {
        Self {
            diagnostic: diagnostic.into(),
        }
    }
}

impl std::fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.diagnostic)
    }
}

pub fn content_digest(data: Option<&[u8]>) -> String {
    match data {
        None => ABSENT.to_string(),
        Some(bytes) => vfs::sha256_hex(bytes),
    }
}

pub fn operations_root(target: &Path) -> PathBuf {
    fsio::resolve(&fsio::expand_user(target))
        .join(".brigade")
        .join("projection")
        .join("operations")
}

pub fn operation_dir(target: &Path, operation_id: &str) -> Result<PathBuf, ProjectionError> {
    if operation_id.is_empty()
        || operation_id.contains('/')
        || operation_id.contains('\\')
        || operation_id.contains("..")
    {
        return Err(ProjectionError::new("unsafe operation id"));
    }
    Ok(operations_root(target).join(operation_id))
}

pub fn safe_display_path(path: &Path, target: &Path, suggested: &str) -> String {
    let resolved = physical_path(path);
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    if let Some(rel) = fsio::posix_relative(&resolved, &target_resolved) {
        return rel;
    }
    let mut text = if !suggested.is_empty() {
        suggested.to_string()
    } else {
        resolved.to_string_lossy().into_owned()
    };
    if let Some(home_os) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let home = fsio::resolve(Path::new(&home_os))
            .to_string_lossy()
            .into_owned();
        if !home.is_empty() {
            if text.starts_with(&home) {
                text = format!("~{}", &text[home.len()..]);
            }
            text = text.replace(&home, "~");
        }
    }
    text
}

pub fn build_plan(
    operation_id: String,
    projector: String,
    source_fingerprint: String,
    mutations: Vec<MutationSpec>,
    target: &Path,
) -> Result<Plan, ProjectionError> {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    if mutations.is_empty() {
        return Err(ProjectionError::new("plan has no mutations"));
    }
    let mut seen: Vec<(String, PathBuf)> = Vec::with_capacity(mutations.len());
    let mut physical = Vec::with_capacity(mutations.len());
    for spec in mutations {
        let requested = if spec.destination.is_absolute() {
            spec.destination.clone()
        } else {
            target_resolved.join(&spec.destination)
        };
        reject_parent_symlink(&requested)?;
        let dest = physical_path(&requested);
        let key = posix_path(&dest);
        if seen.iter().any(|(k, _)| k == &key) {
            return Err(ProjectionError::new("duplicate destination"));
        }
        for (_, existing) in &seen {
            if is_parent_child(existing, &dest) {
                return Err(ProjectionError::new("parent-child destination collision"));
            }
        }
        seen.push((key, dest.clone()));
        physical.push((spec, dest));
    }
    let mut normalized = Vec::with_capacity(physical.len());
    for (spec, dest) in physical {
        if let Some(ref root) = spec.containment_root {
            if !is_within_canonical_root(&dest, root) {
                return Err(ProjectionError::new(
                    "destination escapes vault containment",
                ));
            }
        }
        reject_symlink_and_type(&dest, spec.mutation)?;
        validate_mutation_bytes(&spec)?;
        let live = live_digest(&dest)?;
        if live != spec.expected_before {
            return Err(ProjectionError::new(
                "live state does not match expected before-state",
            ));
        }
        let display = safe_display_path(&dest, &target_resolved, &spec.display_path);
        normalized.push(MutationSpec {
            destination: dest,
            display_path: display,
            ..spec
        });
    }
    Ok(Plan {
        operation_id,
        projector,
        source_fingerprint,
        mutations: normalized,
    })
}

pub fn execute(plan: &Plan, target: &Path) -> Result<Receipt, ProjectionError> {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    for spec in &plan.mutations {
        reject_parent_symlink(&spec.destination)?;
        if let Some(ref root) = spec.containment_root {
            if !is_within_canonical_root(&spec.destination, root) {
                return Err(ProjectionError::new(
                    "destination escapes vault containment",
                ));
            }
        }
        if live_digest(&spec.destination)? != spec.expected_before {
            return Err(ProjectionError::new(
                "destination drift between plan and prepare",
            ));
        }
    }
    let dest_set: HashSet<PathBuf> = plan
        .mutations
        .iter()
        .map(|s| physical_path(&s.destination))
        .collect();
    assert_no_overlap(&target_resolved, &dest_set, &plan.operation_id)?;

    let op_dir = operation_dir(&target_resolved, &plan.operation_id)?;
    if op_dir.exists() {
        if let Some(j) = read_journal(&op_dir) {
            if j.get("status").and_then(Value::as_str) == Some("superseded") {
                return Err(ProjectionError::new(
                    "cannot reuse a superseded operation id",
                ));
            }
        }
        let _ = fs::remove_dir_all(&op_dir);
    }
    fs::create_dir_all(&op_dir)
        .map_err(|e| ProjectionError::new(format!("could not create operation dir: {e}")))?;
    let _ = vfs::set_mode(&op_dir, 0o700);

    let mut committed_any = false;
    match prepare_and_commit(plan, &op_dir, &mut committed_any) {
        Ok(receipt) => Ok(receipt),
        Err(err) => {
            if !committed_any {
                let _ = fs::remove_dir_all(&op_dir);
            }
            Err(err)
        }
    }
}

fn prepare_and_commit(
    plan: &Plan,
    op_dir: &Path,
    committed_any: &mut bool,
) -> Result<Receipt, ProjectionError> {
    let before_dir = op_dir.join("before");
    let staged_dir = op_dir.join("staged");
    fs::create_dir_all(&before_dir)
        .map_err(|e| ProjectionError::new(format!("prepare before dir failed: {e}")))?;
    fs::create_dir_all(&staged_dir)
        .map_err(|e| ProjectionError::new(format!("prepare staged dir failed: {e}")))?;

    let mut ordered = plan.mutations.clone();
    ordered.sort_by_key(|a| posix_path(&a.destination));

    for (index, spec) in ordered.iter().enumerate() {
        capture_before(&before_dir, index, spec)?;
        stage_bytes(&staged_dir, index, spec)?;
    }

    let mut journal = journal_payload(plan, &ordered, "prepared", &[]);
    write_journal(op_dir, &journal)?;

    let mut committed: Vec<usize> = Vec::new();
    set_journal_status(&mut journal, "committing", &committed);
    write_journal(op_dir, &journal)?;

    let mut commit_err: Option<ProjectionError> = None;
    for (index, spec) in ordered.iter().enumerate() {
        match apply_one(spec) {
            Ok(()) => {
                *committed_any = true;
                committed.push(index);
                set_journal_status(&mut journal, "committing", &committed);
                if let Err(e) = write_journal(op_dir, &journal) {
                    commit_err = Some(e);
                    break;
                }
            }
            Err(e) => {
                commit_err = Some(e);
                break;
            }
        }
    }

    if let Some(error) = commit_err {
        let receipt = restore_after_failure(plan, op_dir, &ordered, &committed, &mut journal)?;
        if receipt.terminal_state == "restored" && ordered.iter().any(|s| s.propagate_error) {
            return Err(error);
        }
        return Ok(receipt);
    }

    let receipt = build_receipt(plan, "committed");
    set_journal_status(&mut journal, "committed", &committed);
    if let Err(err) = persist_receipt(op_dir, &receipt, &journal, false) {
        let rollback_receipt =
            restore_after_failure(plan, op_dir, &ordered, &committed, &mut journal)?;
        if rollback_receipt.terminal_state == "restored"
            && ordered.iter().any(|s| s.propagate_error)
        {
            return Err(err);
        }
        return Ok(rollback_receipt);
    }
    Ok(receipt)
}

fn apply_one(spec: &MutationSpec) -> Result<(), ProjectionError> {
    reject_parent_symlink(&spec.destination)?;
    if let Some(ref root) = spec.containment_root {
        if !is_within_canonical_root(&spec.destination, root) {
            return Err(ProjectionError::new(
                "destination escapes vault containment",
            ));
        }
    }
    reject_symlink_and_type(&spec.destination, spec.mutation)?;
    let live = live_digest(&spec.destination)?;
    if live != spec.expected_before {
        return Err(ProjectionError::new("destination drift before commit"));
    }
    match spec.mutation {
        MutationKind::Remove => {
            if live_digest(&spec.destination)? != spec.expected_before {
                return Err(ProjectionError::new("destination drift before remove"));
            }
            fs::remove_file(&spec.destination)
                .map_err(|e| ProjectionError::new(format!("remove failed: {e}")))?;
        }
        MutationKind::Create => {
            let bytes = spec.staged_bytes.as_deref().unwrap_or(&[]);
            if let Some(parent) = spec.destination.parent() {
                create_dirs_nofollow(parent)?;
            }
            vfs::create_new_nofollow(&spec.destination, bytes, spec.mode.unwrap_or(0o644))
                .map_err(|e| ProjectionError::new(format!("create failed: {e}")))?;
            if let Some(ref root) = spec.containment_root {
                let opened = vfs::open_file_nofollow(&spec.destination).map_err(|e| {
                    let _ = fs::remove_file(&spec.destination);
                    ProjectionError::new(format!("create verification failed: {e}"))
                })?;
                if let Err(e) = vfs::verify_open_file_within(&opened, &spec.destination, root) {
                    drop(opened);
                    let _ = fs::remove_file(&spec.destination);
                    return Err(ProjectionError::new(format!(
                        "destination escaped vault containment: {e}"
                    )));
                }
            }
        }
        MutationKind::Replace => {
            let bytes = spec.staged_bytes.as_deref().unwrap_or(&[]);
            if let Some(parent) = spec.destination.parent() {
                create_dirs_nofollow(parent)?;
            }
            if live_digest(&spec.destination)? != spec.expected_before {
                return Err(ProjectionError::new("destination drift before replace"));
            }
            write_bytes_atomic(&spec.destination, bytes, spec.mode)
                .map_err(|e| ProjectionError::new(format!("replace failed: {e}")))?;
        }
    }
    Ok(())
}

fn restore_after_failure(
    plan: &Plan,
    op_dir: &Path,
    ordered: &[MutationSpec],
    committed: &[usize],
    journal: &mut Value,
) -> Result<Receipt, ProjectionError> {
    set_journal_status(journal, "restoring", committed);
    let _ = write_journal(op_dir, journal);
    let before_dir = op_dir.join("before");
    for &index in committed.iter().rev() {
        let spec = &ordered[index];
        if restore_one(&before_dir, index, spec).is_err() {
            let receipt = build_receipt(plan, "recovery-required");
            set_journal_status(journal, "recovery-required", committed);
            let _ = persist_receipt(op_dir, &receipt, journal, true);
            return Ok(receipt);
        }
    }
    let receipt = build_receipt(plan, "restored");
    set_journal_status(journal, "restored", &[]);
    let _ = persist_receipt(op_dir, &receipt, journal, true);
    Ok(receipt)
}

fn restore_one(before_dir: &Path, index: usize, spec: &MutationSpec) -> io::Result<()> {
    reject_parent_symlink(&spec.destination).map_err(|e| io::Error::other(e.diagnostic))?;
    let before_path = before_dir.join(format!("{index}.bin"));
    let absent_path = before_dir.join(format!("{index}.absent"));
    if absent_path.exists() || spec.expected_before == ABSENT {
        if spec.destination.exists() && !fsio::is_symlink(&spec.destination) {
            fs::remove_file(&spec.destination)?;
        }
        return Ok(());
    }
    let data = fs::read(&before_path)?;
    let meta_path = before_dir.join(format!("{index}.meta.json"));
    let saved_mode = fs::read_to_string(&meta_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("mode").and_then(Value::as_u64))
        .map(|m| m as u32)
        .or(spec.mode);
    if let Some(parent) = spec.destination.parent() {
        create_dirs_nofollow(parent).map_err(|e| io::Error::other(e.diagnostic))?;
    }
    write_bytes_atomic(&spec.destination, &data, saved_mode)
}

fn capture_before(
    before_dir: &Path,
    index: usize,
    spec: &MutationSpec,
) -> Result<(), ProjectionError> {
    reject_parent_symlink(&spec.destination)?;
    let meta_path = before_dir.join(format!("{index}.meta.json"));
    if spec.expected_before == ABSENT {
        if live_digest(&spec.destination)? != ABSENT {
            return Err(ProjectionError::new(
                "destination appeared during capture_before",
            ));
        }
        let absent_path = before_dir.join(format!("{index}.absent"));
        fs::write(&absent_path, b"absent\n")
            .map_err(|e| ProjectionError::new(format!("write before absent marker failed: {e}")))?;
        let _ = vfs::set_mode(&absent_path, 0o600);
        let meta = pyjson::dumps(
            &json!({"absent": true, "mode": Value::Null}),
            Style::Indent2,
        );
        fs::write(&meta_path, format!("{meta}\n"))
            .map_err(|e| ProjectionError::new(format!("write before meta failed: {e}")))?;
        let _ = vfs::set_mode(&meta_path, 0o600);
        return Ok(());
    }
    let mut file = open_regular_for_kernel(&spec.destination)
        .map_err(|e| ProjectionError::new(format!("capture before failed: {e}")))?;
    let saved_mode = vfs::open_file_mode(&file).map(|m| m & 0o777);
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|e| ProjectionError::new(format!("capture before read failed: {e}")))?;
    if content_digest(Some(&data)) != spec.expected_before {
        return Err(ProjectionError::new(
            "destination drift during capture_before",
        ));
    }
    let path = before_dir.join(format!("{index}.bin"));
    fs::write(&path, data)
        .map_err(|e| ProjectionError::new(format!("write before image failed: {e}")))?;
    let _ = vfs::set_mode(&path, 0o600);
    let meta = pyjson::dumps(
        &json!({"absent": false, "mode": saved_mode}),
        Style::Indent2,
    );
    fs::write(&meta_path, format!("{meta}\n"))
        .map_err(|e| ProjectionError::new(format!("write before meta failed: {e}")))?;
    let _ = vfs::set_mode(&meta_path, 0o600);
    Ok(())
}

fn stage_bytes(
    staged_dir: &Path,
    index: usize,
    spec: &MutationSpec,
) -> Result<(), ProjectionError> {
    let Some(bytes) = &spec.staged_bytes else {
        return Ok(());
    };
    let path = staged_dir.join(format!("{index}.bin"));
    fs::write(&path, bytes)
        .map_err(|e| ProjectionError::new(format!("write staged bytes failed: {e}")))?;
    let _ = vfs::set_mode(&path, 0o600);
    Ok(())
}

fn journal_payload(
    plan: &Plan,
    ordered: &[MutationSpec],
    status: &str,
    committed_indexes: &[usize],
) -> Value {
    let mutations: Vec<Value> = ordered
        .iter()
        .enumerate()
        .map(|(index, spec)| {
            json!({
                "index": index,
                "destination": posix_path(&spec.destination),
                "display_path": spec.display_path,
                "mutation": spec.mutation.as_str(),
                "expected_before": spec.expected_before,
                "desired_after": spec.desired_after,
                "mode": spec.mode,
            })
        })
        .collect();
    json!({
        "schema": JOURNAL_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "operation_id": plan.operation_id,
        "projector": plan.projector,
        "source_fingerprint": plan.source_fingerprint,
        "status": status,
        "committed_indexes": committed_indexes,
        "mutations": mutations,
    })
}

fn set_journal_status(journal: &mut Value, status: &str, committed: &[usize]) {
    if let Some(obj) = journal.as_object_mut() {
        obj.insert("status".into(), json!(status));
        obj.insert("committed_indexes".into(), json!(committed));
    }
}

fn write_journal(op_dir: &Path, payload: &Value) -> Result<(), ProjectionError> {
    let path = op_dir.join("journal.json");
    let text = format!("{}\n", pyjson::dumps(payload, Style::Indent2));
    vfs::write_owner_only(&path, &text)
        .map_err(|e| ProjectionError::new(format!("write journal failed: {e}")))
}

fn read_journal(op_dir: &Path) -> Option<Value> {
    let text = fs::read_to_string(op_dir.join("journal.json")).ok()?;
    serde_json::from_str(&text).ok()
}

fn build_receipt(plan: &Plan, terminal_state: &str) -> Receipt {
    let mut counts: BTreeMap<String, usize> = BTreeMap::from([
        ("create".to_string(), 0),
        ("replace".to_string(), 0),
        ("remove".to_string(), 0),
    ]);
    let mut destinations = Vec::with_capacity(plan.mutations.len());
    for spec in &plan.mutations {
        let key = spec.mutation.as_str().to_string();
        *counts.entry(key).or_insert(0) += 1;
        destinations.push(json!({
            "display_path": spec.display_path,
            "mutation": spec.mutation.as_str(),
            "before_digest": spec.expected_before,
            "after_digest": spec.desired_after,
        }));
    }
    let recovery_command = if terminal_state == "recovery-required" {
        Some(format!("brigade projection recover {}", plan.operation_id))
    } else {
        None
    };
    Receipt {
        schema_version: SCHEMA_VERSION,
        operation_id: plan.operation_id.clone(),
        projector: plan.projector.clone(),
        source_digest: plan.source_fingerprint.clone(),
        destinations,
        validator_results: Vec::new(),
        mutation_counts: counts,
        terminal_state: terminal_state.to_string(),
        recovery_command,
    }
}

fn persist_receipt(
    op_dir: &Path,
    receipt: &Receipt,
    journal_update: &Value,
    keep_before: bool,
) -> Result<(), ProjectionError> {
    let payload = receipt.to_json();
    let text = format!("{}\n", pyjson::dumps(&payload, Style::Indent2));
    vfs::write_owner_only(&op_dir.join("receipt.json"), &text)
        .map_err(|e| ProjectionError::new(format!("write receipt failed: {e}")))?;
    write_journal(op_dir, journal_update)?;
    if receipt.terminal_state == "committed" && !keep_before {
        let _ = fs::remove_dir_all(op_dir.join("before"));
        let _ = fs::remove_dir_all(op_dir.join("staged"));
    }
    Ok(())
}

pub fn unfinished_operations(target: &Path) -> Vec<(String, Value)> {
    let root = operations_root(target);
    if !root.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();
    let mut out = Vec::new();
    for child in children {
        let op_id = child
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        if op_id.is_empty() {
            continue;
        }
        let Some(journal) = read_journal(&child) else {
            continue;
        };
        let status = journal.get("status").and_then(Value::as_str).unwrap_or("");
        if UNFINISHED_STATUSES.contains(&status) {
            out.push((op_id, journal));
        }
    }
    out
}

pub fn operation_status(target: &Path, operation_id: &str) -> Option<String> {
    let op_dir = operation_dir(target, operation_id).ok()?;
    let journal = read_journal(&op_dir)?;
    journal
        .get("status")
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

pub fn unfinished_overlap(target: &Path, rel_paths: &[String]) -> Option<String> {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    let incoming: HashSet<PathBuf> = rel_paths
        .iter()
        .map(|p| physical_path(&target_resolved.join(p)))
        .collect();
    let rel_set: HashSet<&str> = rel_paths.iter().map(String::as_str).collect();
    for (op_id, op_journal) in unfinished_operations(target) {
        let overlaps = op_journal
            .get("mutations")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.is_empty()
                    || arr.iter().any(|m| {
                        let dest_match = match m.get("destination").and_then(Value::as_str) {
                            Some(dest) => incoming.contains(&physical_path(Path::new(dest))),
                            None => true,
                        };
                        let display_match = m
                            .get("display_path")
                            .and_then(Value::as_str)
                            .is_some_and(|p| rel_set.contains(p));
                        dest_match || display_match
                    })
            })
            .unwrap_or(true);
        if overlaps {
            return Some(op_id);
        }
    }
    None
}

pub fn supersede(target: &Path, operation_id: &str) -> Result<(), ProjectionError> {
    let op_dir = operation_dir(target, operation_id)?;
    let Some(mut journal) = read_journal(&op_dir) else {
        return Err(ProjectionError::new(format!(
            "operation {operation_id} has no readable journal.json"
        )));
    };
    let status = journal.get("status").and_then(Value::as_str).unwrap_or("");
    if !UNFINISHED_STATUSES.contains(&status) {
        return Err(ProjectionError::new(format!(
            "operation {operation_id} is not unfinished (status={status})"
        )));
    }
    let projector = journal
        .get("projector")
        .and_then(Value::as_str)
        .unwrap_or("memory-care")
        .to_string();
    let source_digest = journal
        .get("source_fingerprint")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut counts: BTreeMap<String, usize> = BTreeMap::from([
        ("create".to_string(), 0),
        ("replace".to_string(), 0),
        ("remove".to_string(), 0),
    ]);
    let mut destinations = Vec::new();
    if let Some(muts) = journal.get("mutations").and_then(Value::as_array) {
        for m in muts {
            let mut_kind = m
                .get("mutation")
                .and_then(Value::as_str)
                .unwrap_or("replace");
            *counts.entry(mut_kind.to_string()).or_insert(0) += 1;
            destinations.push(json!({
                "display_path": m.get("display_path").and_then(Value::as_str).unwrap_or(""),
                "mutation": mut_kind,
                "before_digest": m.get("expected_before").and_then(Value::as_str).unwrap_or(""),
                "after_digest": m.get("desired_after").and_then(Value::as_str).unwrap_or(""),
            }));
        }
    }
    let receipt = Receipt {
        schema_version: SCHEMA_VERSION,
        operation_id: operation_id.to_string(),
        projector,
        source_digest,
        destinations,
        validator_results: Vec::new(),
        mutation_counts: counts,
        terminal_state: "superseded".to_string(),
        recovery_command: None,
    };
    if let Some(obj) = journal.as_object_mut() {
        obj.insert("status".into(), json!("superseded"));
    }
    persist_receipt(&op_dir, &receipt, &journal, true)?;
    Ok(())
}

fn assert_no_overlap(
    target: &Path,
    incoming: &HashSet<PathBuf>,
    exclude: &str,
) -> Result<(), ProjectionError> {
    let root = operations_root(target);
    if !root.is_dir() {
        return Ok(());
    }
    let Ok(entries) = fs::read_dir(&root) else {
        return Ok(());
    };
    let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let op_id = child
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        if op_id == exclude {
            continue;
        }
        let Some(journal) = read_journal(&child) else {
            continue;
        };
        let status = journal.get("status").and_then(Value::as_str).unwrap_or("");
        if !UNFINISHED_STATUSES.contains(&status) {
            continue;
        }
        let Some(muts) = journal.get("mutations").and_then(Value::as_array) else {
            continue;
        };
        for item in muts {
            if let Some(dest) = item.get("destination").and_then(Value::as_str) {
                let p = physical_path(Path::new(dest));
                if incoming.contains(&p) {
                    return Err(ProjectionError::new(format!(
                        "unfinished projection {op_id} overlaps the planned destination set"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn reject_parent_symlink(path: &Path) -> Result<(), ProjectionError> {
    let mut cur = PathBuf::new();
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    for comp in parent.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(ProjectionError::new("unsafe symlink destination"));
            }
        }
    }
    Ok(())
}

fn reject_symlink_and_type(path: &Path, kind: MutationKind) -> Result<(), ProjectionError> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        return Err(ProjectionError::new("unsafe symlink destination"));
    }
    if !meta.is_file() {
        return Err(ProjectionError::new(format!(
            "destination is not a regular file for {}",
            kind.as_str()
        )));
    }
    Ok(())
}

fn validate_mutation_bytes(spec: &MutationSpec) -> Result<(), ProjectionError> {
    match spec.mutation {
        MutationKind::Remove => {
            if spec.desired_after != ABSENT {
                return Err(ProjectionError::new(
                    "remove must expect absent after-state",
                ));
            }
        }
        MutationKind::Create | MutationKind::Replace => {
            let Some(bytes) = &spec.staged_bytes else {
                return Err(ProjectionError::new("mutation missing staged bytes"));
            };
            if content_digest(Some(bytes)) != spec.desired_after {
                return Err(ProjectionError::new("staged bytes digest mismatch"));
            }
        }
    }
    Ok(())
}

fn live_digest(path: &Path) -> Result<String, ProjectionError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(ABSENT.to_string()),
        Err(e) => Err(ProjectionError::new(format!("stat failed: {e}"))),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ProjectionError::new("unsafe symlink destination"));
            }
            let mut file = open_regular_for_kernel(path)
                .map_err(|e| ProjectionError::new(format!("read failed: {e}")))?;
            let mut data = Vec::new();
            file.read_to_end(&mut data)
                .map_err(|e| ProjectionError::new(format!("read failed: {e}")))?;
            Ok(content_digest(Some(&data)))
        }
    }
}

fn create_dirs_nofollow(dir: &Path) -> Result<(), ProjectionError> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(ProjectionError::new("unsafe symlink destination"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|err| ProjectionError::new(format!("mkdir failed: {err}")))?;
            }
            Err(e) => {
                return Err(ProjectionError::new(format!("stat failed: {e}")));
            }
        }
    }
    Ok(())
}

fn write_bytes_atomic(path: &Path, data: &[u8], mode: Option<u32>) -> io::Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = parent.join(format!(".{name}.{}.tmp", fsio::random_hex(4)?));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode.unwrap_or(0o644))
            .custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let res = (|| {
        let mut file = opts.open(&tmp)?;
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(m))?;
        }
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res?;
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn open_regular_for_kernel(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        vfs::open_file_nofollow(path)
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::other("unsafe symlink destination"));
        }
        File::open(path)
    }
}

/// Resolve only `path.parent()` and re-attach `path.file_name()`, keeping any
/// leaf symlink unresolved so `reject_symlink_and_type` always catches it.
fn physical_path(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            fsio::resolve(parent).join(name)
        }
        (Some(_), Some(name)) => {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            fsio::resolve(&cwd).join(name)
        }
        _ => fsio::resolve(path),
    }
}

fn posix_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn is_parent_child(a: &Path, b: &Path) -> bool {
    a != b && (a.starts_with(b) || b.starts_with(a))
}

fn is_within_canonical_root(path: &Path, canonical_root: &Path) -> bool {
    fsio::resolve(path).starts_with(canonical_root)
}

fn redact_kernel_text(text: &str) -> String {
    let mut out = HOME_TOKEN_RE.replace_all(text, "[redacted]").into_owned();
    if let Some(home_os) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let raw_home = Path::new(&home_os).to_string_lossy().into_owned();
        let resolved_home = fsio::resolve(Path::new(&home_os))
            .to_string_lossy()
            .into_owned();
        let mut homes: Vec<String> = Vec::new();
        for h in [resolved_home, raw_home] {
            if !h.is_empty() && h != "/" && !homes.contains(&h) {
                homes.push(h);
            }
        }
        homes.sort_by_key(|h| std::cmp::Reverse(h.len()));
        for h in homes {
            out = out.replace(&h, "~");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_after_failure_transitions_to_recovery_required_and_preserves_before_images() {
        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("target");
        let work_dir = target.join("notes");
        fs::create_dir_all(&work_dir).unwrap();
        let a_path = work_dir.join("a.md");
        fs::write(&a_path, b"before-bytes\n").unwrap();

        let op_id = "op-recovery-req-real";
        let plan = build_plan(
            op_id.to_string(),
            "test".to_string(),
            "src".to_string(),
            vec![MutationSpec {
                destination: a_path.clone(),
                display_path: "notes/a.md".to_string(),
                mutation: MutationKind::Replace,
                expected_before: content_digest(Some(b"before-bytes\n")),
                desired_after: content_digest(Some(b"after-bytes\n")),
                staged_bytes: Some(b"after-bytes\n".to_vec()),
                mode: Some(0o600),
                propagate_error: false,
                containment_root: None,
            }],
            &target,
        )
        .unwrap();

        let op_dir = operation_dir(&target, op_id).unwrap();
        let before_dir = op_dir.join("before");
        fs::create_dir_all(&before_dir).unwrap();
        capture_before(&before_dir, 0, &plan.mutations[0]).unwrap();
        apply_one(&plan.mutations[0]).unwrap();

        // Force restore_one to fail by making the destination's parent directory read-only
        // (or removing before/0.bin on non-Unix).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&work_dir, fs::Permissions::from_mode(0o500)).unwrap();
        }
        #[cfg(not(unix))]
        {
            fs::remove_file(before_dir.join("0.bin")).unwrap();
        }

        let mut journal = json!({
            "schema": JOURNAL_SCHEMA,
            "schema_version": SCHEMA_VERSION,
            "operation_id": op_id,
            "projector": "test",
            "status": "committing",
            "committed_indices": [0],
            "destinations": [{"destination": posix_path(&a_path), "mutation": "replace"}],
        });
        let receipt =
            restore_after_failure(&plan, &op_dir, &plan.mutations, &[0], &mut journal).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&work_dir, fs::Permissions::from_mode(0o700));
        }

        assert_eq!(receipt.terminal_state, "recovery-required");
        assert_eq!(
            receipt.recovery_command.as_deref(),
            Some("brigade projection recover op-recovery-req-real")
        );
        let saved_journal: Value =
            serde_json::from_str(&fs::read_to_string(op_dir.join("journal.json")).unwrap())
                .unwrap();
        assert_eq!(saved_journal["status"], "recovery-required");
        assert!(before_dir.join("0.meta.json").is_file());
        #[cfg(unix)]
        assert_eq!(
            fs::read(before_dir.join("0.bin")).unwrap(),
            b"before-bytes\n"
        );
    }
}
