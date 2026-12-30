//! `brigade receipts` CLI wiring: `verify` and `export evidence`.
//!
//! Ports `src/brigade/receipts_cmd.py` receipt digest/signature/ledger
//! verification and evidence adapter JSONL export with cursor semantics.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use brigade_memory::fsio::resolve;
use brigade_memory::pyjson::{self, Style};
use clap::{Args, Subcommand};
use serde_json::{Map, Value, json};

use crate::commands::engine_bin::resolve_engine_bin;
use crate::commands::handoff_guard::{Policy, ScanOptions, scan_text};
use crate::commands::work_verify_lifecycle::{
    canonical_json_digest, file_sha256, hmac_sha256_hex, load_key,
};
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};
use crate::hooks::install::write_text_atomic;
use crate::{CommandOutcome, VERSION};

mod approvals;
mod fleet_export;

// Frozen persisted/wire schema and cursor contract identifiers matching
// `src/brigade/receipts_cmd.py` (see docs/phase-engine-rename.md).
pub const EVIDENCE_ADAPTER_SCHEMA: &str = "miseledger.adapter.v1";
pub const EVIDENCE_CURSOR_REL: &str = ".brigade/work/miseledger-export-cursor.json";
pub const EVIDENCE_CURSOR_SCHEMA: &str = "brigade.miseledger_export_cursor.v1";
pub const EVIDENCE_EXPORT_RESULT_SCHEMA: &str = "brigade.miseledger_export_result.v1";

pub const STATUS_OK: &str = "OK";
pub const STATUS_MISMATCH: &str = "MISMATCH";
pub const STATUS_MISSING: &str = "MISSING";
pub const STATUS_LEGACY: &str = "LEGACY";
pub const STATUS_SIGNED_OK: &str = "SIGNED-OK";
pub const STATUS_SIGNATURE_MISMATCH: &str = "SIGNATURE-MISMATCH";
pub const STATUS_UNVERIFIABLE_SIGNATURE: &str = "UNVERIFIABLE-SIGNATURE";

const MAX_JSON_NESTING: usize = 128;

#[derive(Debug, Args)]
pub struct ReceiptsArgs {
    #[command(subcommand)]
    pub command: ReceiptsCommand,
}

#[derive(Debug, Subcommand)]
pub enum ReceiptsCommand {
    /// Verify receipt and outcome digest chains.
    Verify(ReceiptsVerifyArgs),
    /// Emit `Brigade-Run` and `Brigade-Receipt` commit trailers for a run.
    Trailer(ReceiptsTrailerArgs),
    /// Export receipts for external ingest.
    Export(ReceiptsExportArgs),
    /// Unported `receipts` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct ReceiptsTrailerArgs {
    /// Run id under `.brigade/runs/<run_id>/run.json`.
    #[arg(long = "run")]
    pub run: String,
    /// Repo or workspace containing `.brigade/runs`.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
}

#[derive(Debug, Args)]
pub struct ReceiptsVerifyArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Also return nonzero for stale, expired, indeterminate, or unapproved runs.
    #[arg(long)]
    pub strict_approvals: bool,
    /// Verify receipt trailers from a commit message.
    #[arg(long)]
    pub commit: Option<String>,
}

#[derive(Debug, Args)]
pub struct ReceiptsExportArgs {
    #[command(subcommand)]
    pub command: ReceiptsExportCommand,
}

#[derive(Debug, Subcommand)]
pub enum ReceiptsExportCommand {
    /// Export receipts as evidence adapter JSONL.
    Evidence(ReceiptsExportEvidenceArgs),
    /// Unported `receipts export` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct ReceiptsExportEvidenceArgs {
    /// Repo or workspace to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Output path, or '-' for stdout.
    #[arg(long, default_value = "-")]
    pub out: String,
    /// Maximum records to export; 0 means all.
    #[arg(long, default_value_t = 0)]
    pub limit: i64,
    /// Export only receipt items not in the cursor.
    #[arg(long)]
    pub new_only: bool,
    /// Import the JSONL with the evidence engine.
    #[arg(long = "import")]
    pub import_evidence: bool,
    /// Print an export result summary to stdout.
    #[arg(long)]
    pub json: bool,
    /// Export from enabled [[repo]] entries in fleet config (not ported yet).
    #[arg(long)]
    pub fleet: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct VerifySummary {
    pub total: usize,
    pub ok: usize,
    pub mismatch: usize,
    pub missing: usize,
    pub legacy: usize,
}

impl VerifySummary {
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "total": self.total,
            "ok": self.ok,
            "mismatch": self.mismatch,
            "missing": self.missing,
            "legacy": self.legacy,
        })
    }

    pub(crate) fn detail(&self) -> String {
        format!(
            "checked={} ok={} mismatch={} missing={} legacy={}",
            self.total, self.ok, self.mismatch, self.missing, self.legacy
        )
    }

    pub(crate) fn failed_count(&self) -> usize {
        self.mismatch + self.missing
    }
}

#[derive(Debug, Clone)]
pub(crate) struct VerifyReport {
    pub target: PathBuf,
    pub summary: VerifySummary,
    pub artifacts: Vec<Value>,
}

impl VerifyReport {
    pub(crate) fn to_json_map(&self) -> Map<String, Value> {
        let mut map = Map::new();
        map.insert(
            "target".into(),
            Value::String(self.target.display().to_string()),
        );
        map.insert("summary".into(), self.summary.to_json());
        map.insert("artifacts".into(), Value::Array(self.artifacts.clone()));
        map.insert("trust_upgrades".into(), Value::Array(Vec::new()));
        map
    }
}

pub fn dispatch(args: &ReceiptsArgs) -> CommandOutcome {
    match &args.command {
        ReceiptsCommand::Verify(a) => run_verify(a),
        ReceiptsCommand::Trailer(a) => run_trailer(a),
        ReceiptsCommand::Export(export_args) => match &export_args.command {
            ReceiptsExportCommand::Evidence(a) => run_export_evidence(a),
            ReceiptsExportCommand::Unported(rest) => not_ported_subcommand("receipts export", rest),
        },
        ReceiptsCommand::Unported(rest) => not_ported_subcommand("receipts", rest),
    }
}

fn rel_path(path: &Path, target: &Path) -> String {
    match path.strip_prefix(target) {
        Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
        Err(_) => path.display().to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn make_item(
    artifact_type: &str,
    artifact_id: String,
    status: &str,
    check: &str,
    detail: impl Into<String>,
    path: &Path,
    target: &Path,
    expected: Option<String>,
    actual: Option<String>,
) -> Value {
    let mut obj = Map::new();
    obj.insert("artifact_type".into(), Value::String(artifact_type.into()));
    obj.insert("artifact_id".into(), Value::String(artifact_id));
    obj.insert("status".into(), Value::String(status.into()));
    obj.insert("check".into(), Value::String(check.into()));
    obj.insert("detail".into(), Value::String(detail.into()));
    obj.insert("path".into(), Value::String(rel_path(path, target)));
    if let Some(exp) = expected {
        obj.insert("expected".into(), Value::String(exp));
    }
    if let Some(act) = actual {
        obj.insert("actual".into(), Value::String(act));
    }
    Value::Object(obj)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn has_local_key(target: &Path) -> bool {
    if let Ok(configured) = std::env::var("BRIGADE_RECEIPT_SIGNING_KEY_FILE") {
        if !configured.is_empty() {
            return expand_user(Path::new(&configured)).is_file();
        }
    }
    target
        .join(".brigade")
        .join("receipt-signing-key")
        .is_file()
}

fn verify_digest_signature(
    digests: &Map<String, Value>,
    receipt_digest: Option<&str>,
    artifact_type: &str,
    artifact_id: &str,
    path: &Path,
    target: &Path,
) -> Option<Value> {
    let sig_val = digests.get("signature");
    let key_id_val = digests.get("key_id");

    let sig_none = sig_val.is_none() || sig_val == Some(&Value::Null);
    let key_id_none = key_id_val.is_none() || key_id_val == Some(&Value::Null);

    if sig_none && key_id_none {
        if has_local_key(target) {
            return Some(make_item(
                artifact_type,
                artifact_id.to_string(),
                STATUS_SIGNATURE_MISMATCH,
                "digest_signature",
                "SIGNATURE-MISMATCH: unsigned receipt with local signing key configured",
                path,
                target,
                None,
                None,
            ));
        }
        return None;
    }

    let signature = sig_val.and_then(Value::as_str).filter(|s| !s.is_empty());
    let key_id = key_id_val.and_then(Value::as_str).filter(|s| !s.is_empty());
    let (Some(signature), Some(key_id)) = (signature, key_id) else {
        return Some(make_item(
            artifact_type,
            artifact_id.to_string(),
            STATUS_UNVERIFIABLE_SIGNATURE,
            "digest_signature",
            "unverifiable-signature: signature or key_id is missing",
            path,
            target,
            None,
            None,
        ));
    };

    let Some(receipt_digest) = receipt_digest.filter(|s| !s.is_empty()) else {
        return Some(make_item(
            artifact_type,
            artifact_id.to_string(),
            STATUS_UNVERIFIABLE_SIGNATURE,
            "digest_signature",
            "unverifiable-signature: receipt_sha256 is missing",
            path,
            target,
            None,
            None,
        ));
    };

    let loaded = match load_key(target) {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            return Some(make_item(
                artifact_type,
                artifact_id.to_string(),
                STATUS_UNVERIFIABLE_SIGNATURE,
                "digest_signature",
                "unverifiable-signature: no local receipt signing key",
                path,
                target,
                Some(key_id.to_string()),
                None,
            ));
        }
        Err(err) => {
            return Some(make_item(
                artifact_type,
                artifact_id.to_string(),
                STATUS_UNVERIFIABLE_SIGNATURE,
                "digest_signature",
                format!("unverifiable-signature: local key unavailable: {err}"),
                path,
                target,
                Some(key_id.to_string()),
                None,
            ));
        }
    };

    let (key, local_key_id) = loaded;
    if local_key_id != key_id {
        return Some(make_item(
            artifact_type,
            artifact_id.to_string(),
            STATUS_UNVERIFIABLE_SIGNATURE,
            "digest_signature",
            format!("unverifiable-signature: foreign key_id {key_id}"),
            path,
            target,
            Some(key_id.to_string()),
            Some(local_key_id),
        ));
    }

    let actual_sig = hmac_sha256_hex(&key, receipt_digest.as_bytes());
    if !constant_time_eq(signature, &actual_sig) {
        return Some(make_item(
            artifact_type,
            artifact_id.to_string(),
            STATUS_SIGNATURE_MISMATCH,
            "digest_signature",
            "SIGNATURE-MISMATCH: receipt digest signature does not match local key",
            path,
            target,
            Some(signature.to_string()),
            Some(actual_sig),
        ));
    }

    Some(make_item(
        artifact_type,
        artifact_id.to_string(),
        STATUS_SIGNED_OK,
        "digest_signature",
        "receipt digest signature matches local key",
        path,
        target,
        Some(signature.to_string()),
        Some(actual_sig),
    ))
}

fn has_parent_or_absolute(rel: &Path) -> bool {
    if rel.is_absolute() {
        return true;
    }
    rel.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

fn verify_single_receipt(
    path: &Path,
    artifact_type: &str,
    log_type: &str,
    target: &Path,
    strict_proof: bool,
) -> Vec<Value> {
    let artifact_id = rel_path(path, target);
    let raw = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            return vec![make_item(
                artifact_type,
                artifact_id,
                STATUS_MISSING,
                "receipt",
                format!("receipt unreadable: {err}"),
                path,
                target,
                None,
                None,
            )];
        }
    };
    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(val) => val,
        Err(err) => {
            return vec![make_item(
                artifact_type,
                artifact_id,
                STATUS_MISMATCH,
                "receipt",
                format!("receipt is not valid JSON: {err}"),
                path,
                target,
                None,
                None,
            )];
        }
    };
    let Some(payload) = parsed.as_object() else {
        return vec![make_item(
            artifact_type,
            artifact_id,
            STATUS_MISMATCH,
            "receipt",
            "receipt JSON is not an object",
            path,
            target,
            None,
            None,
        )];
    };

    let Some(digests) = payload.get("digests").and_then(Value::as_object) else {
        return vec![make_item(
            artifact_type,
            artifact_id,
            if strict_proof {
                STATUS_MISMATCH
            } else {
                STATUS_LEGACY
            },
            "digests",
            if strict_proof {
                "proof receipt has no digests block"
            } else {
                "receipt has no digests block"
            },
            path,
            target,
            None,
            None,
        )];
    };

    let mut items = Vec::new();
    let algo = digests.get("algorithm");
    if algo.and_then(Value::as_str) != Some("sha256") {
        let actual = match algo {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) | None => "None".to_string(),
            Some(other) => other.to_string(),
        };
        items.push(make_item(
            artifact_type,
            artifact_id.clone(),
            STATUS_MISSING,
            "algorithm",
            "digests.algorithm is missing or not sha256",
            path,
            target,
            Some("sha256".to_string()),
            Some(actual),
        ));
    }

    let expected_receipt = digests
        .get("receipt_sha256")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let actual_receipt = canonical_json_digest(payload, &["digests"]);

    match expected_receipt {
        None => {
            items.push(make_item(
                artifact_type,
                artifact_id.clone(),
                STATUS_MISSING,
                "receipt_sha256",
                "digests.receipt_sha256 is missing",
                path,
                target,
                None,
                None,
            ));
        }
        Some(expected) if expected != actual_receipt => {
            items.push(make_item(
                artifact_type,
                artifact_id.clone(),
                STATUS_MISMATCH,
                "receipt_sha256",
                "receipt digest does not match canonical receipt payload",
                path,
                target,
                Some(expected.to_string()),
                Some(actual_receipt),
            ));
        }
        Some(expected) => {
            items.push(make_item(
                artifact_type,
                artifact_id.clone(),
                STATUS_OK,
                "receipt_sha256",
                "receipt digest matches",
                path,
                target,
                Some(expected.to_string()),
                Some(actual_receipt),
            ));
        }
    }

    if let Some(sig_item) = verify_digest_signature(
        digests,
        expected_receipt,
        artifact_type,
        &artifact_id,
        path,
        target,
    ) {
        items.push(sig_item);
    }

    let Some(logs) = digests.get("logs").and_then(Value::as_object) else {
        items.push(make_item(
            artifact_type,
            artifact_id,
            STATUS_MISSING,
            "logs",
            "digests.logs is missing or not an object",
            path,
            target,
            None,
            None,
        ));
        return items;
    };

    let mut sorted_logs: Vec<(&String, &Value)> = logs.iter().collect();
    sorted_logs.sort_by(|a, b| a.0.cmp(b.0));

    let parent_dir = path.parent().unwrap_or(target);
    for (name, expected_val) in sorted_logs {
        let log_rel = Path::new(name);
        let log_path = parent_dir.join(log_rel);
        let log_id = format!("{artifact_id}:{name}");

        if has_parent_or_absolute(log_rel) {
            items.push(make_item(
                log_type,
                log_id,
                STATUS_MISSING,
                "log_path",
                "referenced log path is outside the receipt directory",
                parent_dir,
                target,
                None,
                None,
            ));
            continue;
        }

        let Some(expected_digest) = expected_val.as_str().filter(|s| !s.is_empty()) else {
            items.push(make_item(
                log_type,
                log_id,
                STATUS_MISSING,
                "log_sha256",
                "log digest is missing",
                &log_path,
                target,
                None,
                None,
            ));
            continue;
        };

        if strict_proof
            && fs::symlink_metadata(&log_path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
        {
            items.push(make_item(
                log_type,
                log_id,
                STATUS_MISSING,
                "log_path",
                "log path is a symlink",
                &log_path,
                target,
                None,
                None,
            ));
            continue;
        }

        if !log_path.is_file() {
            items.push(make_item(
                log_type,
                log_id,
                STATUS_MISSING,
                "log_sha256",
                "referenced log file is missing",
                &log_path,
                target,
                Some(expected_digest.to_string()),
                None,
            ));
            continue;
        }

        match file_sha256(&log_path) {
            Ok(actual_digest) if actual_digest != expected_digest => {
                items.push(make_item(
                    log_type,
                    log_id,
                    STATUS_MISMATCH,
                    "log_sha256",
                    "log digest does not match file bytes",
                    &log_path,
                    target,
                    Some(expected_digest.to_string()),
                    Some(actual_digest),
                ));
            }
            Ok(actual_digest) => {
                items.push(make_item(
                    log_type,
                    log_id,
                    STATUS_OK,
                    "log_sha256",
                    "log digest matches",
                    &log_path,
                    target,
                    Some(expected_digest.to_string()),
                    Some(actual_digest),
                ));
            }
            Err(err) => {
                items.push(make_item(
                    log_type,
                    log_id,
                    STATUS_MISSING,
                    "log_sha256",
                    format!("referenced log file unreadable: {err}"),
                    &log_path,
                    target,
                    Some(expected_digest.to_string()),
                    None,
                ));
            }
        }
    }

    items
}

fn sorted_child_files(root: &Path, filename: &str) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        let candidate = entry.path().join(filename);
        if candidate.is_file() {
            paths.push(candidate);
        }
    }
    paths.sort();
    paths
}

fn verify_receipt_tree(target: &Path) -> Vec<Value> {
    let mut items = Vec::new();
    for path in sorted_child_files(
        &target.join(".brigade").join("work").join("verify-runs"),
        "receipt.json",
    ) {
        items.extend(verify_single_receipt(
            &path,
            "work-verify-receipt",
            "work-verify-log",
            target,
            false,
        ));
    }
    for path in sorted_child_files(
        &target.join(".brigade").join("runbooks").join("runs"),
        "receipt.json",
    ) {
        items.extend(verify_single_receipt(
            &path,
            "runbook-receipt",
            "runbook-log",
            target,
            false,
        ));
    }
    for path in sorted_child_files(
        &target.join(".brigade").join("proof").join("runs"),
        "receipt.json",
    ) {
        items.extend(verify_single_receipt(
            &path,
            "proof-receipt",
            "proof-log",
            target,
            true,
        ));
    }
    items
}

#[allow(clippy::too_many_arguments)]
fn ledger_item(
    path: &Path,
    target: &Path,
    line_no: usize,
    status: &str,
    check: &str,
    detail: impl Into<String>,
    expected: Option<String>,
    actual: Option<String>,
) -> Value {
    make_item(
        "outcome-ledger-record",
        format!("{}:{line_no}", rel_path(path, target)),
        status,
        check,
        detail,
        path,
        target,
        expected,
        actual,
    )
}

fn verify_outcome_ledger(target: &Path) -> Vec<Value> {
    let path = target.join("memory").join("outcome").join("records.jsonl");
    if !path.exists() {
        return Vec::new();
    }
    let raw = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) => {
            return vec![ledger_item(
                &path,
                target,
                0,
                STATUS_MISSING,
                "records.jsonl",
                format!("outcome ledger unreadable: {err}"),
                None,
                None,
            )];
        }
    };

    let mut items = Vec::new();
    let mut previous_digest: Option<String> = None;

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(err) => {
                items.push(ledger_item(
                    &path,
                    target,
                    line_no,
                    STATUS_MISMATCH,
                    "json",
                    format!("ledger line is not valid JSON: {err}"),
                    None,
                    None,
                ));
                continue;
            }
        };
        let Some(row) = parsed.as_object() else {
            items.push(ledger_item(
                &path,
                target,
                line_no,
                STATUS_MISMATCH,
                "json",
                "ledger line is not an object",
                None,
                None,
            ));
            continue;
        };

        let Some(recorded_digest) = row
            .get("digest")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            items.push(ledger_item(
                &path,
                target,
                line_no,
                STATUS_LEGACY,
                "digest",
                "ledger record has no digest",
                None,
                None,
            ));
            continue;
        };

        if !row.contains_key("prev_digest") {
            items.push(ledger_item(
                &path,
                target,
                line_no,
                STATUS_MISSING,
                "prev_digest",
                "ledger record has no prev_digest",
                None,
                None,
            ));
            previous_digest = Some(recorded_digest.to_string());
            continue;
        }

        let actual_prev_val = row.get("prev_digest");
        let prev_matches = match (&previous_digest, actual_prev_val) {
            (None, Some(Value::Null)) => true,
            (Some(exp), Some(Value::String(act))) => exp == act,
            _ => false,
        };

        if !prev_matches {
            let actual_str = match actual_prev_val {
                Some(Value::Null) | None => "None".to_string(),
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
            };
            items.push(ledger_item(
                &path,
                target,
                line_no,
                STATUS_MISMATCH,
                "prev_digest",
                "ledger chain link does not point to the previous digest",
                previous_digest.clone(),
                Some(actual_str),
            ));
            previous_digest = Some(recorded_digest.to_string());
            continue;
        }

        let recomputed = canonical_json_digest(row, &["digest"]);
        if recomputed != recorded_digest {
            items.push(ledger_item(
                &path,
                target,
                line_no,
                STATUS_MISMATCH,
                "digest",
                "ledger record digest does not match canonical record payload",
                Some(recorded_digest.to_string()),
                Some(recomputed),
            ));
        } else {
            items.push(ledger_item(
                &path,
                target,
                line_no,
                STATUS_OK,
                "digest",
                "ledger record digest matches",
                Some(recorded_digest.to_string()),
                Some(recomputed),
            ));
        }
        previous_digest = Some(recorded_digest.to_string());
    }

    items
}

fn summarize_items(items: &[Value]) -> VerifySummary {
    let mut ok = 0usize;
    let mut mismatch = 0usize;
    let mut missing = 0usize;
    let mut legacy = 0usize;
    for item in items {
        let status = item.get("status").and_then(Value::as_str).unwrap_or("");
        match status {
            STATUS_OK | STATUS_SIGNED_OK => ok += 1,
            STATUS_MISMATCH | STATUS_SIGNATURE_MISMATCH => mismatch += 1,
            STATUS_MISSING => missing += 1,
            STATUS_LEGACY => legacy += 1,
            _ => {}
        }
    }
    VerifySummary {
        total: items.len(),
        ok,
        mismatch,
        missing,
        legacy,
    }
}

pub(crate) fn verify_payload(target: &Path) -> VerifyReport {
    let resolved = resolve(&expand_user(target));
    let mut artifacts = verify_receipt_tree(&resolved);
    artifacts.extend(verify_outcome_ledger(&resolved));
    let summary = summarize_items(&artifacts);
    VerifyReport {
        target: resolved,
        summary,
        artifacts,
    }
}

fn is_bare_run_id(run_id: &str) -> bool {
    if run_id.is_empty() || run_id == "." || run_id == ".." {
        return false;
    }
    if run_id.contains('/') || run_id.contains('\\') {
        return false;
    }
    run_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn sort_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            let mut sorted = Map::with_capacity(entries.len());
            for (k, v) in entries {
                sorted.insert(k.clone(), sort_json_value(v));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

fn causal_receipt_digest(value: &Value) -> String {
    let sorted = sort_json_value(value);
    let compact =
        serde_json::to_string(&sorted).unwrap_or_else(|_| pyjson::dumps(value, Style::Compact));
    brigade_verify_engine::sha256_hex(compact.as_bytes())
}

fn run_trailer(args: &ReceiptsTrailerArgs) -> CommandOutcome {
    let target = resolve(&expand_user(&args.target));
    if !is_bare_run_id(&args.run) {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("unknown run".to_string()),
            stderr: None,
        };
    }
    let run_json = target
        .join(".brigade")
        .join("runs")
        .join(&args.run)
        .join("run.json");
    let Ok(raw) = fs::read_to_string(&run_json) else {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("unknown run".to_string()),
            stderr: None,
        };
    };
    let Ok(receipt) = serde_json::from_str::<Value>(&raw) else {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("unknown run".to_string()),
            stderr: None,
        };
    };
    let digest = causal_receipt_digest(&receipt);
    CommandOutcome::ok(format!(
        "Brigade-Run: {}\nBrigade-Receipt: sha256:{digest}",
        args.run
    ))
}

fn parse_commit_trailers(message: &str) -> (Option<String>, Option<String>) {
    let mut run_id = None;
    let mut expected_digest = None;
    for line in message.lines() {
        if let Some(rest) = line.strip_prefix("Brigade-Run: ") {
            run_id = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("Brigade-Receipt: sha256:") {
            expected_digest = Some(rest.trim().to_string());
        }
    }
    (run_id, expected_digest)
}

fn verify_commit_trailer(commit_sha: &str, target: &Path) -> CommandOutcome {
    let trimmed = commit_sha.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("missing trailer".to_string()),
            stderr: None,
        };
    }
    let out = Command::new("git")
        .current_dir(target)
        .args(["log", "-1", "--format=%B", trimmed, "--"])
        .output();
    let Ok(output) = out else {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("missing trailer".to_string()),
            stderr: None,
        };
    };
    if !output.status.success() {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("missing trailer".to_string()),
            stderr: None,
        };
    }
    let msg = String::from_utf8_lossy(&output.stdout);
    let (Some(run_id), Some(expected_digest)) = parse_commit_trailers(&msg) else {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("missing trailer".to_string()),
            stderr: None,
        };
    };
    if run_id.is_empty() || expected_digest.is_empty() {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("missing trailer".to_string()),
            stderr: None,
        };
    }
    if !is_bare_run_id(&run_id) {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("unknown run".to_string()),
            stderr: None,
        };
    }
    let run_json = target
        .join(".brigade")
        .join("runs")
        .join(&run_id)
        .join("run.json");
    let Ok(raw) = fs::read_to_string(&run_json) else {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("unknown run".to_string()),
            stderr: None,
        };
    };
    let Ok(receipt) = serde_json::from_str::<Value>(&raw) else {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("unknown run".to_string()),
            stderr: None,
        };
    };
    let actual_digest = causal_receipt_digest(&receipt);
    if actual_digest != expected_digest {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some("digest mismatch".to_string()),
            stderr: None,
        };
    }
    CommandOutcome::ok("ok")
}

fn run_verify(args: &ReceiptsVerifyArgs) -> CommandOutcome {
    if let Some(ref commit_sha) = args.commit {
        let resolved = resolve(&expand_user(&args.target));
        if !resolved.is_dir() {
            return CommandOutcome::err(
                2,
                format!("error: --target is not a directory: {}", resolved.display()),
            );
        }
        return verify_commit_trailer(commit_sha, &resolved);
    }
    let resolved = resolve(&expand_user(&args.target));
    if !resolved.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", resolved.display()),
        );
    }
    if args.strict_approvals {
        return approvals::run_verify_with_approvals(&resolved, args.json, true);
    }

    let report = verify_payload(&resolved);
    let failed = report.summary.failed_count() > 0;
    let exit_code = u8::from(failed);

    if args.json {
        let payload = Value::Object(report.to_json_map());
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }

    let mut lines = vec![
        format!("receipts verify: {}", report.target.display()),
        format!("summary: {}", report.summary.detail()),
    ];
    for item in &report.artifacts {
        let status = item.get("status").and_then(Value::as_str).unwrap_or("");
        if matches!(
            status,
            STATUS_MISMATCH
                | STATUS_MISSING
                | STATUS_LEGACY
                | STATUS_SIGNATURE_MISMATCH
                | STATUS_UNVERIFIABLE_SIGNATURE
        ) {
            let id = item
                .get("artifact_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let check = item.get("check").and_then(Value::as_str).unwrap_or("");
            let detail = item.get("detail").and_then(Value::as_str).unwrap_or("");
            lines.push(format!("- {status} {id} [{check}] {detail}"));
        }
    }

    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

// ---------------------------------------------------------------------------
// `brigade receipts export evidence`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiptKind {
    WorkVerify,
    Run,
}

struct ExportCandidate {
    kind: ReceiptKind,
    path: PathBuf,
    payload: Map<String, Value>,
    sort_key: (String, String),
}

fn check_nesting(value: &Value, depth: usize) -> bool {
    if depth > MAX_JSON_NESTING {
        return false;
    }
    match value {
        Value::Array(items) => items.iter().all(|v| check_nesting(v, depth + 1)),
        Value::Object(map) => map.values().all(|v| check_nesting(v, depth + 1)),
        _ => true,
    }
}

fn timestamp_for_sort(payload: &Map<String, Value>, path: &Path) -> String {
    for key in ["started_at", "completed_at", "finished_at", "created_at"] {
        if let Some(s) = payload.get(key).and_then(Value::as_str) {
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    path.parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn collect_export_receipts(
    target: &Path,
) -> (Vec<ExportCandidate>, usize, Vec<String>, Vec<String>) {
    let sources: [(ReceiptKind, PathBuf, &str); 2] = [
        (
            ReceiptKind::WorkVerify,
            target.join(".brigade").join("work").join("verify-runs"),
            "receipt.json",
        ),
        (
            ReceiptKind::Run,
            target.join(".brigade").join("runs"),
            "run.json",
        ),
    ];

    let mut receipts = Vec::new();
    let mut candidate_count = 0usize;
    let mut error_kinds = Vec::new();
    let mut warnings = Vec::new();

    for (kind, root, filename) in sources {
        if !root.is_dir() {
            continue;
        }
        for path in sorted_child_files(&root, filename) {
            candidate_count += 1;
            let label = rel_path(&path, target);
            let raw = match fs::read_to_string(&path) {
                Ok(text) => text,
                Err(err) => {
                    warnings.push(format!(
                        "warning: skipped unreadable receipt {label}: {err}"
                    ));
                    error_kinds.push("unreadable".to_string());
                    continue;
                }
            };
            let parsed: Value = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(err) => {
                    warnings.push(format!("warning: skipped malformed receipt {label}: {err}"));
                    error_kinds.push("malformed".to_string());
                    continue;
                }
            };
            if !check_nesting(&parsed, 0) {
                warnings.push(format!(
                    "warning: skipped malformed receipt {label}: invalid JSON encoding, number, or nesting"
                ));
                error_kinds.push("malformed".to_string());
                continue;
            }
            let Value::Object(payload) = parsed else {
                warnings.push(format!(
                    "warning: skipped malformed receipt {label}: JSON is not an object"
                ));
                error_kinds.push("malformed".to_string());
                continue;
            };
            let sort_key = (
                timestamp_for_sort(&payload, &path),
                path.display().to_string(),
            );
            receipts.push(ExportCandidate {
                kind,
                path,
                payload,
                sort_key,
            });
        }
    }

    receipts.sort_by(|a, b| b.sort_key.cmp(&a.sort_key));
    (receipts, candidate_count, error_kinds, warnings)
}

fn hash_value(raw: &str) -> String {
    if raw.starts_with("sha256:") {
        raw.to_string()
    } else {
        format!("sha256:{raw}")
    }
}

fn receipt_hash(payload: &Map<String, Value>, path: &Path) -> (String, &'static str) {
    if let Some(digest) = payload
        .get("digests")
        .and_then(Value::as_object)
        .and_then(|d| d.get("receipt_sha256"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return (hash_value(digest), "receipt_digest");
    }
    if let Ok(digest) = file_sha256(path) {
        return (hash_value(&digest), "file_sha256");
    }
    (
        hash_value(&canonical_json_digest(payload, &[])),
        "canonical_json_digest",
    )
}

fn one_line(text: &str, limit: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= limit {
        collapsed
    } else {
        let prefix: String = collapsed.chars().take(limit.saturating_sub(3)).collect();
        format!("{}...", prefix.trim_end())
    }
}

fn mime_for(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("json") => "application/json",
        Some("log") => "text/plain",
        _ => "application/octet-stream",
    }
}

fn short_commands(payload: &Map<String, Value>) -> Vec<Value> {
    let Some(cmds) = payload.get("commands").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for cmd in cmds {
        let Some(obj) = cmd.as_object() else {
            continue;
        };
        let mut item = Map::new();
        for key in ["command", "status", "exit_code"] {
            if let Some(v) = obj.get(key) {
                item.insert(key.into(), v.clone());
            }
        }
        if !item.is_empty() {
            out.push(Value::Object(item));
        }
    }
    out
}

fn verify_log_artifacts(
    item_external_id: &str,
    payload: &Map<String, Value>,
    path: &Path,
    target: &Path,
) -> Vec<Value> {
    let run_dir = path.parent().unwrap_or(target);
    let mut artifacts = Vec::new();
    if let Some(logs) = payload
        .get("digests")
        .and_then(Value::as_object)
        .and_then(|d| d.get("logs"))
        .and_then(Value::as_object)
    {
        let mut sorted: Vec<(&String, &Value)> = logs.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        for (name, val) in sorted {
            let rel = Path::new(name);
            if name.is_empty() || has_parent_or_absolute(rel) {
                continue;
            }
            let Some(digest) = val.as_str().filter(|s| !s.is_empty()) else {
                continue;
            };
            let log_path = run_dir.join(rel);
            let kind = if rel.file_name().and_then(|n| n.to_str()) == Some("graph-delta.json") {
                "code_graph_delta"
            } else {
                "log"
            };
            artifacts.push(json!({
                "external_id": format!("{item_external_id}:artifact:{name}"),
                "kind": kind,
                "path": rel_path(&log_path, target),
                "mime_type": mime_for(&log_path),
                "hash": hash_value(digest),
            }));
        }
        return artifacts;
    }
    artifacts
}

const REDACTION_SCHEMA: &str = "brigade.evidence-redaction.v1";
const REDACTION_FAILED_PLACEHOLDER: &str = "[ingestion-redaction-failed]";
const REDACTION_MAX_DETECTORS: usize = 32;

fn redaction_error_record() -> Value {
    json!({
        "schema": REDACTION_SCHEMA,
        "schema_version": 1,
        "policy_version": REDACTION_SCHEMA,
        "origin": "workspace",
        "status": "error",
        "count": 0,
        "detectors": [],
    })
}

fn redact_receipt_text(text: &str) -> (String, Value) {
    let options = ScanOptions {
        scan_frontmatter: false,
        scan_code_blocks: true,
        honor_allow_comments: false,
    };
    let Ok(result) = scan_text(text, &Policy::default(), &options) else {
        return (
            REDACTION_FAILED_PLACEHOLDER.to_string(),
            redaction_error_record(),
        );
    };
    let mut redacting: Vec<_> = result
        .findings
        .iter()
        .filter(|f| {
            f.category == "secret"
                && matches!(f.action, "redact" | "block")
                && f.start < f.end
                && !f.rule_id.starts_with("example-")
        })
        .collect();
    if redacting.is_empty() {
        return (
            text.to_string(),
            json!({
                "schema": REDACTION_SCHEMA,
                "schema_version": 1,
                "policy_version": REDACTION_SCHEMA,
                "origin": "workspace",
                "status": "clean",
                "count": 0,
                "detectors": [],
            }),
        );
    }

    redacting.sort_by_key(|f| (f.start, f.end));
    let chars: Vec<char> = text.chars().collect();
    let mut persisted = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut count = 0usize;
    let mut detector_set = BTreeSet::new();
    for finding in redacting {
        if finding.start < cursor || finding.end > chars.len() {
            continue;
        }
        persisted.extend(&chars[cursor..finding.start]);
        persisted.push_str(&finding.replacement);
        cursor = finding.end;
        count += 1;
        detector_set.insert(finding.rule_id.clone());
    }
    persisted.extend(&chars[cursor..]);

    if count > 0 && persisted == text {
        return (
            REDACTION_FAILED_PLACEHOLDER.to_string(),
            redaction_error_record(),
        );
    }
    let detectors: Vec<String> = detector_set
        .into_iter()
        .take(REDACTION_MAX_DETECTORS)
        .collect();
    (
        persisted,
        json!({
            "schema": REDACTION_SCHEMA,
            "schema_version": 1,
            "policy_version": REDACTION_SCHEMA,
            "origin": "workspace",
            "status": "redacted",
            "count": count,
            "detectors": detectors,
        }),
    )
}

fn build_adapter_record(candidate: &ExportCandidate, target: &Path, ordinal: usize) -> Value {
    let payload = &candidate.payload;
    let path = &candidate.path;
    let (receipt_hash, digest_source) = receipt_hash(payload, path);
    let project = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "workspace".to_string());
    let rel = rel_path(path, target);

    let source = json!({
        "kind": "brigade",
        "name": "Brigade",
        "version": VERSION,
    });
    let actor = json!({
        "external_id": "brigade:system",
        "type": "system",
        "name": "Brigade",
    });

    match candidate.kind {
        ReceiptKind::WorkVerify => {
            let run_id = payload
                .get("run_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| {
                    path.parent()
                        .and_then(|p| p.file_name())
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                });
            let item_external_id = format!("brigade:work-verify:{run_id}");
            let raw_commands = short_commands(payload);
            let status_str = payload
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");

            let mut text = format!(
                "Brigade work verify run {run_id} status={status_str} commands={}.",
                raw_commands.len()
            );
            let cmd_joined = raw_commands
                .iter()
                .filter_map(|c| c.get("command").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join(" ; ");
            let cmd_text = one_line(&cmd_joined, 240);
            if !cmd_text.is_empty() {
                text.push_str(&format!(" Commands: {cmd_text}."));
            }
            let (text, redaction_record) = redact_receipt_text(&text);
            let commands: Vec<Value> = raw_commands
                .into_iter()
                .map(|mut item| {
                    if let Some(obj) = item.as_object_mut() {
                        if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
                            let (redacted, _) = redact_receipt_text(cmd);
                            obj.insert("command".into(), Value::String(redacted));
                        }
                    }
                    item
                })
                .collect();

            let mut metadata = Map::new();
            metadata.insert("redaction".into(), redaction_record);
            metadata.insert("receipt_type".into(), Value::String("work_verify".into()));
            metadata.insert("run_id".into(), Value::String(run_id));
            metadata.insert(
                "status".into(),
                payload.get("status").cloned().unwrap_or(Value::Null),
            );
            metadata.insert(
                "target".into(),
                payload.get("target").cloned().unwrap_or(Value::Null),
            );
            metadata.insert("project".into(), Value::String(project));
            metadata.insert(
                "workspace_dir".into(),
                Value::String(target.display().to_string()),
            );
            metadata.insert("path".into(), Value::String(rel.clone()));
            metadata.insert("digest".into(), Value::String(receipt_hash.clone()));
            metadata.insert("digest_source".into(), Value::String(digest_source.into()));
            metadata.insert(
                "command_count".into(),
                Value::Number((commands.len() as u64).into()),
            );
            metadata.insert("commands".into(), Value::Array(commands));

            if let Some(digests) = payload.get("digests").and_then(Value::as_object) {
                if let (Some(sig), Some(kid)) = (
                    digests
                        .get("signature")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty()),
                    digests
                        .get("key_id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty()),
                ) {
                    metadata.insert(
                        "digest_signature".into(),
                        json!({ "signature": sig, "key_id": kid }),
                    );
                }
            }

            let mut artifacts = vec![json!({
                "external_id": format!("{item_external_id}:receipt"),
                "kind": "receipt",
                "path": rel,
                "mime_type": mime_for(path),
                "hash": receipt_hash,
            })];
            artifacts.extend(verify_log_artifacts(
                &item_external_id,
                payload,
                path,
                target,
            ));

            json!({
                "schema": EVIDENCE_ADAPTER_SCHEMA,
                "source": source,
                "collection": {
                    "external_id": "brigade:work:verify-runs",
                    "kind": "brigade_work_verify_runs",
                    "name": "Brigade work verify runs",
                },
                "item": {
                    "external_id": item_external_id,
                    "kind": "brigade_work_verify_receipt",
                    "created_at": payload.get("started_at").and_then(Value::as_str).unwrap_or(""),
                    "updated_at": payload.get("completed_at").and_then(Value::as_str).unwrap_or(""),
                    "text": text,
                    "tags": ["brigade", "receipt", "work-verify"],
                    "metadata": Value::Object(metadata),
                },
                "actor": actor,
                "artifacts": artifacts,
                "links": [],
                "relations": [],
                "raw": {
                    "format": "json",
                    "hash": receipt_hash,
                    "path": rel,
                    "ordinal": ordinal,
                },
            })
        }
        ReceiptKind::Run => {
            let run_id = path
                .parent()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let item_external_id = format!("brigade:run:{run_id}");
            let status_str = payload
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let task_text = payload
                .get("task")
                .and_then(Value::as_str)
                .map(|t| one_line(t, 300))
                .unwrap_or_default();
            let mut text = format!("Brigade run {run_id} status={status_str}.");
            if !task_text.is_empty() {
                text.push_str(&format!(" Task: {task_text}."));
            }
            let (text, redaction_record) = redact_receipt_text(&text);

            let mut metadata = Map::new();
            metadata.insert("redaction".into(), redaction_record);
            metadata.insert("receipt_type".into(), Value::String("run".into()));
            metadata.insert("run_id".into(), Value::String(run_id));
            metadata.insert(
                "status".into(),
                payload.get("status").cloned().unwrap_or(Value::Null),
            );
            metadata.insert(
                "cwd".into(),
                payload.get("cwd").cloned().unwrap_or(Value::Null),
            );
            metadata.insert("project".into(), Value::String(project));
            metadata.insert(
                "workspace_dir".into(),
                Value::String(target.display().to_string()),
            );
            metadata.insert("path".into(), Value::String(rel.clone()));
            metadata.insert("digest".into(), Value::String(receipt_hash.clone()));
            metadata.insert("digest_source".into(), Value::String(digest_source.into()));
            metadata.insert(
                "task".into(),
                match payload.get("task").and_then(Value::as_str) {
                    Some(raw_task) => Value::String(redact_receipt_text(raw_task).0),
                    None => payload.get("task").cloned().unwrap_or(Value::Null),
                },
            );
            metadata.insert(
                "orchestrator".into(),
                payload.get("orchestrator").cloned().unwrap_or(Value::Null),
            );
            metadata.insert(
                "dry_run".into(),
                payload.get("dry_run").cloned().unwrap_or(Value::Null),
            );
            metadata.insert(
                "read_only".into(),
                payload.get("read_only").cloned().unwrap_or(Value::Null),
            );

            let mut artifacts = vec![json!({
                "external_id": format!("{item_external_id}:receipt"),
                "kind": "receipt",
                "path": rel,
                "mime_type": mime_for(path),
                "hash": receipt_hash,
            })];
            if let Some(out_dir) = payload
                .get("artifacts")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                artifacts.push(json!({
                    "external_id": format!("{item_external_id}:artifacts"),
                    "kind": "directory",
                    "path": rel_path(Path::new(out_dir), target),
                    "mime_type": "inode/directory",
                }));
            }

            json!({
                "schema": EVIDENCE_ADAPTER_SCHEMA,
                "source": source,
                "collection": {
                    "external_id": "brigade:runs",
                    "kind": "brigade_runs",
                    "name": "Brigade runs",
                },
                "item": {
                    "external_id": item_external_id,
                    "kind": "brigade_run_receipt",
                    "created_at": payload.get("started_at").and_then(Value::as_str).unwrap_or(""),
                    "updated_at": payload.get("finished_at").and_then(Value::as_str).unwrap_or(""),
                    "text": text,
                    "tags": ["brigade", "receipt", "run"],
                    "metadata": Value::Object(metadata),
                },
                "actor": actor,
                "artifacts": artifacts,
                "links": [],
                "relations": [],
                "raw": {
                    "format": "json",
                    "hash": receipt_hash,
                    "path": rel,
                    "ordinal": ordinal,
                },
            })
        }
    }
}

fn cursor_path(target: &Path) -> PathBuf {
    target.join(EVIDENCE_CURSOR_REL)
}

fn read_cursor_hashes(target: &Path) -> BTreeSet<String> {
    let path = cursor_path(target);
    let Ok(raw) = fs::read_to_string(&path) else {
        return BTreeSet::new();
    };
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&raw) else {
        return BTreeSet::new();
    };
    let Some(hashes) = obj.get("raw_hashes").and_then(Value::as_array) else {
        return BTreeSet::new();
    };
    hashes
        .iter()
        .filter_map(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn advance_cursor(
    target: &Path,
    prior: &BTreeSet<String>,
    written: &[String],
) -> Result<(), String> {
    if written.is_empty() {
        return Ok(());
    }
    let path = cursor_path(target);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("error: could not write cursor {}: {err}", path.display()))?;
    }
    let mut merged = read_cursor_hashes(target);
    merged.extend(prior.iter().cloned());
    merged.extend(written.iter().cloned());
    let sorted_hashes: Vec<Value> = merged.into_iter().map(Value::String).collect();
    let body = json!({
        "schema": EVIDENCE_CURSOR_SCHEMA,
        "source": "brigade",
        "raw_hashes": sorted_hashes,
    });
    let text = format!("{}\n", json_pretty(&body));
    write_text_atomic(&path, &text)
        .map_err(|err| format!("error: could not write cursor {}: {err}", path.display()))
}

fn single_repo_export_status(
    candidate_count: usize,
    exported_count: usize,
    skipped_count: usize,
    error_count: usize,
) -> &'static str {
    if error_count > 0 {
        "failed"
    } else if exported_count > 0 {
        "exported"
    } else if skipped_count > 0 && candidate_count > 0 {
        "nothing-new"
    } else {
        "empty"
    }
}

fn parse_known_flag(val: &Value) -> Option<(bool, String)> {
    match val {
        Value::Bool(b) => Some((*b, b.to_string())),
        Value::Number(n) => match n.as_u64() {
            Some(0) => Some((false, "0".to_string())),
            Some(1) => Some((true, "1".to_string())),
            _ => None,
        },
        _ => None,
    }
}

fn import_evidence_file(path: &Path, strict: bool) -> Result<(u64, String), String> {
    let bin =
        resolve_engine_bin("brigade-evidence", "BRIGADE_EVIDENCE_BIN", &[]).map_err(|_| {
            let prefix = if strict { "error" } else { "warning" };
            format!(
                "{prefix}: evidence import failed; export kept at {}: binary not found",
                path.display()
            )
        })?;

    let output = Command::new(&bin)
        .args([
            "import",
            "adapter",
            &path.display().to_string(),
            "--source",
            "brigade",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|err| {
            let prefix = if strict { "error" } else { "warning" };
            format!(
                "{prefix}: evidence import failed; export kept at {}: {err}",
                path.display()
            )
        })?;

    if !output.status.success() {
        let stderr_str = String::from_utf8_lossy(&output.stderr);
        let stdout_str = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr_str.trim().is_empty() {
            one_line(&stderr_str, 500)
        } else if !stdout_str.trim().is_empty() {
            one_line(&stdout_str, 500)
        } else {
            format!("exit {}", output.status.code().unwrap_or(1))
        };
        let prefix = if strict { "error" } else { "warning" };
        return Err(format!(
            "{prefix}: evidence import failed; export kept at {}: {detail}",
            path.display()
        ));
    }

    let parsed: Value = serde_json::from_slice(&output.stdout).map_err(|err| {
        let prefix = if strict { "error" } else { "warning" };
        format!(
            "{prefix}: evidence import failed; export kept at {}: invalid JSON acknowledgement: {err}",
            path.display()
        )
    })?;
    let prefix = if strict { "error" } else { "warning" };
    let Some(obj) = parsed.as_object() else {
        return Err(format!(
            "{prefix}: evidence import failed; export kept at {}: import summary must be an object",
            path.display()
        ));
    };
    let inserted = obj
        .get("inserted_items")
        .or_else(|| obj.get("inserted"))
        .and_then(Value::as_u64);
    let known = obj
        .get("already_known")
        .or_else(|| obj.get("known_items"))
        .and_then(parse_known_flag);

    let (Some(inserted), Some((known_bool, known_display))) = (inserted, known) else {
        return Err(format!(
            "{prefix}: evidence import failed; export kept at {}: missing import acknowledgement counts",
            path.display()
        ));
    };
    for field in ["inserted_items", "inserted"] {
        if let Some(v) = obj.get(field) {
            if v.as_u64() != Some(inserted) {
                return Err(format!(
                    "{prefix}: evidence import failed; export kept at {}: inconsistent inserted count aliases",
                    path.display()
                ));
            }
        }
    }
    for field in ["already_known", "known_items"] {
        if let Some(v) = obj.get(field) {
            let Some((flag, _)) = parse_known_flag(v) else {
                return Err(format!(
                    "{prefix}: evidence import failed; export kept at {}: invalid known flag",
                    path.display()
                ));
            };
            if flag != known_bool {
                return Err(format!(
                    "{prefix}: evidence import failed; export kept at {}: inconsistent known flag aliases",
                    path.display()
                ));
            }
        }
    }
    Ok((inserted, known_display))
}

fn temp_export_path(target: &Path) -> Result<PathBuf, String> {
    let work_dir = target.join(".brigade").join("work");
    fs::create_dir_all(&work_dir)
        .map_err(|err| format!("error: could not create {}: {err}", work_dir.display()))?;
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Ok(work_dir.join(format!("evidence-export-{pid}-{nanos}.jsonl")))
}

fn create_export_file(path: &Path, private_temp: bool) -> std::io::Result<fs::File> {
    if private_temp {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        return opts.open(path);
    }
    fs::File::create(path)
}

fn run_export_evidence(args: &ReceiptsExportEvidenceArgs) -> CommandOutcome {
    if args.limit < 0 {
        return CommandOutcome::err(2, "error: --limit must be zero or a positive integer");
    }
    let target = resolve(&expand_user(&args.target));
    if !target.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", target.display()),
        );
    }
    if args.fleet {
        if !args.json {
            return CommandOutcome::err(2, "error: --fleet requires --json");
        }
        if args.out == "-" && !args.import_evidence {
            return CommandOutcome::err(
                2,
                "error: --fleet requires --out to name a file unless --import is set",
            );
        }
        return fleet_export::run_export_evidence_fleet(&target, args);
    }
    if args.json && args.out == "-" {
        return CommandOutcome::err(2, "error: --json requires --out to name a file");
    }

    let (receipts, candidate_count, error_kinds, mut stderr_lines) =
        collect_export_receipts(&target);
    let selected: &[ExportCandidate] = if args.limit > 0 {
        let cap = usize::try_from(args.limit).unwrap_or(usize::MAX);
        &receipts[..receipts.len().min(cap)]
    } else {
        &receipts[..]
    };

    let cursor_hashes = if args.new_only {
        read_cursor_hashes(&target)
    } else {
        BTreeSet::new()
    };

    let mut skipped_count = 0usize;
    let mut lines: Vec<(String, String)> = Vec::new();
    for (idx, candidate) in selected.iter().enumerate() {
        let record = build_adapter_record(candidate, &target, idx + 1);
        let Some(raw_hash) = record
            .get("raw")
            .and_then(|r| r.get("hash"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            continue;
        };
        if args.new_only && cursor_hashes.contains(&raw_hash) {
            skipped_count += 1;
            continue;
        }
        let line = format!("{}\n", pyjson::dumps(&record, Style::Compact));
        lines.push((line, raw_hash));
    }

    let exported_count = lines.len();
    let mut error_count = error_kinds.len();

    if !args.json && candidate_count == 0 {
        return CommandOutcome {
            exit_code: 0,
            stdout: None,
            stderr: (!stderr_lines.is_empty()).then(|| stderr_lines.join("\n")),
        };
    }

    let auto_temp_export = args.out == "-" && args.import_evidence && !lines.is_empty();
    let output_path: Option<PathBuf> = if args.out != "-" {
        Some(expand_user(Path::new(&args.out)))
    } else if auto_temp_export {
        match temp_export_path(&target) {
            Ok(p) => Some(p),
            Err(err) => {
                stderr_lines.push(err);
                return CommandOutcome {
                    exit_code: 1,
                    stdout: None,
                    stderr: Some(stderr_lines.join("\n")),
                };
            }
        }
    } else {
        None
    };

    let mut write_failed = false;
    let mut written_hashes: Vec<String> = Vec::new();
    let mut stdout_buf: Option<String> = None;

    if let Some(ref path) = output_path {
        let res = (|| -> Result<(), std::io::Error> {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let mut file = create_export_file(path, auto_temp_export)?;
            for (line, hash) in &lines {
                file.write_all(line.as_bytes())?;
                written_hashes.push(hash.clone());
            }
            Ok(())
        })();
        if let Err(err) = res {
            stderr_lines.push(format!(
                "error: could not write output {}: {err}",
                path.display()
            ));
            write_failed = true;
        }
    } else if !args.import_evidence {
        let mut combined = String::new();
        for (line, hash) in &lines {
            combined.push_str(line);
            written_hashes.push(hash.clone());
        }
        if !combined.is_empty() {
            // CommandOutcome prints with println!, so strip the single trailing newline.
            if combined.ends_with('\n') {
                combined.pop();
            }
            stdout_buf = Some(combined);
        }
    }

    let mut op_failed = write_failed;
    if !write_failed {
        if args.import_evidence {
            if !lines.is_empty() {
                if let Some(ref path) = output_path {
                    match import_evidence_file(path, args.json) {
                        Ok((inserted, known)) => {
                            if !args.json {
                                stdout_buf = Some(format!(
                                    "evidence import: inserted_items={inserted} already_known={known}"
                                ));
                            }
                            if args.new_only {
                                if let Err(err) =
                                    advance_cursor(&target, &cursor_hashes, &written_hashes)
                                {
                                    stderr_lines.push(err);
                                    op_failed = true;
                                }
                            }
                        }
                        Err(err) => {
                            stderr_lines.push(err);
                            op_failed = true;
                        }
                    }
                }
            } else if !args.json && error_count == 0 {
                stdout_buf = Some("nothing new; import skipped".to_string());
            }
        } else if args.new_only {
            if let Err(err) = advance_cursor(&target, &cursor_hashes, &written_hashes) {
                stderr_lines.push(err);
                op_failed = true;
            }
        }
    }

    if op_failed {
        error_count += 1;
    }

    let status =
        single_repo_export_status(candidate_count, exported_count, skipped_count, error_count);
    let exit_code = u8::from(status == "failed");

    if args.json {
        let mut summary = BTreeMap::new();
        summary.insert(
            "schema",
            Value::String(EVIDENCE_EXPORT_RESULT_SCHEMA.into()),
        );
        summary.insert("status", Value::String(status.into()));
        summary.insert("target_label", Value::String("repository".into()));
        summary.insert(
            "candidate_count",
            Value::Number((candidate_count as u64).into()),
        );
        summary.insert(
            "exported_count",
            Value::Number((exported_count as u64).into()),
        );
        summary.insert(
            "skipped_count",
            Value::Number((skipped_count as u64).into()),
        );
        summary.insert("error_count", Value::Number((error_count as u64).into()));
        let obj: Map<String, Value> = summary
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        stdout_buf = Some(pyjson::dumps(&Value::Object(obj), Style::Compact));
    }

    CommandOutcome {
        exit_code,
        stdout: stdout_buf,
        stderr: (!stderr_lines.is_empty()).then(|| stderr_lines.join("\n")),
    }
}
