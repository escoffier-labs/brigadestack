//! `brigade.proof_receipt.v1` storage, sealing, validation, and freshness.

use std::path::{Path, PathBuf};

use brigade_memory::fsio;
use brigade_memory::handoff::origin::constant_time_eq;
use brigade_memory::pytext::py_trim;
use serde_json::{Map, Value as JsonValue, json};

use super::policy::DIGEST_INPUT_KEYS;
use super::util::{os_error, posix, py_str, rel_posix, repr, repr_list, timestamp_seconds};
use super::validate::is_sha256_digest;
use crate::commands::json_pretty;
use crate::commands::work_verify_lifecycle as lifecycle;
use crate::commands::work_verify_push_gate_hook::py_repr;

pub(super) type Payload = Map<String, JsonValue>;

const SCHEMA: &str = "brigade.proof_receipt.v1";
const GIT_FRESHNESS_KEYS: [&str; 2] = ["head", "tree_fingerprint"];
const TRUST_BOUNDARIES: &[&str] = &[
    "bounded_code",
    "abstract_model",
    "deductive_code",
    "verified_binary",
];
const STATUSES: &[&str] = &[
    "PROVED",
    "UNPROVED",
    "TIMEOUT",
    "POLICY_VIOLATION",
    "SPEC_CHALLENGE",
    "SANITY_PASS",
    "SANITY_FAIL",
];
/// List fields that must be empty on a passing receipt.
const ENFORCEMENT_FIELDS: &[&str] = &[
    "failed_checks",
    "counterexamples",
    "disallowed_bounds",
    "disallowed_stubs",
    "disallowed_assumptions",
    "disallowed_axioms",
    "disallowed_flags",
    "impl_backdoor_findings",
    "missing_targets",
    "spec_lock_violations",
    "build_config_violations",
    "policy_violations",
    "sanity_failures",
];

pub(super) fn runs_root(target: &Path) -> PathBuf {
    target.join(".brigade").join("proof").join("runs")
}

pub(super) fn run_dir(target: &Path, run_id: &str) -> PathBuf {
    runs_root(target).join(run_id)
}

fn receipt_repr(value: Option<&JsonValue>) -> String {
    value.map_or_else(|| "None".into(), |value| repr(value, false))
}

fn text<'a>(map: &'a Payload, key: &str) -> Option<&'a str> {
    map.get(key).and_then(JsonValue::as_str)
}

fn check_run_id(run_id: Option<&JsonValue>) -> Result<(), String> {
    match run_id.and_then(JsonValue::as_str) {
        Some(id) if super::validate::is_closed_identifier(id) => Ok(()),
        _ => Err(format!("invalid proof run id: {}", receipt_repr(run_id))),
    }
}

fn require_str<'a>(map: &'a Payload, key: &str, label: &str) -> Result<&'a str, String> {
    text(map, key)
        .filter(|value| !py_trim(value).is_empty())
        .ok_or_else(|| format!("{label}.{key} must be a non-empty string"))
}

fn ensure(condition: bool, message: impl FnOnce() -> String) -> Result<(), String> {
    if condition { Ok(()) } else { Err(message()) }
}

fn is_zero(value: Option<&JsonValue>) -> bool {
    value.is_none_or(|value| value.as_f64() == Some(0.0) || value == &json!(false))
}

fn check_enforcement(payload: &Payload, status: &str) -> Result<(), String> {
    for field in ENFORCEMENT_FIELDS {
        let Some(value) = payload.get(*field) else {
            continue;
        };
        let items = value
            .as_array()
            .ok_or_else(|| format!("proof receipt {field} must be an array"))?;
        ensure(
            *field != "sanity_failures" || items.iter().all(JsonValue::is_string),
            || "proof receipt sanity_failures entries must be strings".into(),
        )?;
        ensure(
            items.is_empty() || !matches!(status, "PROVED" | "SANITY_PASS"),
            || format!("proof receipt {field} must be empty when status is {status}"),
        )?;
    }
    if let Some(summary) = payload.get("checks_summary") {
        let summary = summary
            .as_object()
            .ok_or("proof receipt checks_summary must be an object")?;
        let unreachable = summary.get("unreachable").filter(|value| !value.is_null());
        ensure(status != "PROVED" || is_zero(unreachable), || {
            "proof receipt checks_summary.unreachable must be 0 when status is PROVED".into()
        })?;
    }
    Ok(())
}

fn check_sanity_pass(sanity: &Payload) -> Result<(), String> {
    for key in ["isolated_workspace", "real_repo_tree_unchanged"] {
        ensure(sanity.get(key) == Some(&json!(true)), || {
            format!("status SANITY_PASS requires sanity.{key} to be true")
        })?;
    }
    let status = |key: &str| {
        sanity
            .get(key)
            .and_then(|section| section.get("status"))
            .and_then(JsonValue::as_str)
    };
    ensure(status("reachability") == Some("pass"), || {
        "status SANITY_PASS requires sanity.reachability.status 'pass'".into()
    })?;
    for key in ["false_control", "body_break"] {
        ensure(matches!(status(key), Some("pass" | "skipped")), || {
            format!("status SANITY_PASS requires sanity.{key}.status 'pass' or 'skipped'")
        })?;
    }
    Ok(())
}

fn check_sanity(payload: &Payload, status: &str) -> Result<(), String> {
    if let Some(kind) = payload.get("receipt_kind").filter(|kind| !kind.is_null()) {
        ensure(
            matches!(kind.as_str(), Some("check" | "challenge" | "sanity")),
            || {
                format!(
                    "unsupported proof receipt receipt_kind: {}",
                    repr(kind, false)
                )
            },
        )?;
        ensure(
            !matches!(status, "SANITY_PASS" | "SANITY_FAIL") || kind == "sanity",
            || {
                format!(
                    "status {status} requires receipt_kind 'sanity', got {}",
                    repr(kind, false)
                )
            },
        )?;
    }
    let Some(sanity) = payload.get("sanity") else {
        return ensure(status != "SANITY_PASS", || {
            "status SANITY_PASS requires sanity object".into()
        });
    };
    let sanity = sanity
        .as_object()
        .ok_or("proof receipt sanity must be an object")?;
    for key in ["isolated_workspace", "real_repo_tree_unchanged"] {
        ensure(sanity.get(key).is_none_or(JsonValue::is_boolean), || {
            format!("proof receipt sanity.{key} must be a boolean")
        })?;
    }
    if sanity.contains_key("isolation_mode") {
        require_str(sanity, "isolation_mode", "proof receipt sanity")?;
    }
    for key in ["reachability", "false_control", "body_break"] {
        let Some(section) = sanity.get(key) else {
            continue;
        };
        let section = section
            .as_object()
            .ok_or_else(|| format!("proof receipt sanity.{key} must be an object"))?;
        if let Some(value) = section.get("status") {
            let known = matches!(value.as_str(), Some("pass" | "fail"))
                || (key != "reachability" && value == "skipped");
            ensure(known, || {
                format!(
                    "unsupported proof receipt sanity.{key}.status: {}",
                    repr(value, false)
                )
            })?;
        }
    }
    if status == "SANITY_PASS" {
        check_sanity_pass(sanity)?;
    }
    Ok(())
}

fn check_git(git: &Payload) -> Result<(), String> {
    for key in GIT_FRESHNESS_KEYS {
        require_str(git, key, "proof receipt git")?;
    }
    let present = |key: &str| git.get(key).filter(|value| !value.is_null());
    for key in ["branch", "baseline_commit"] {
        ensure(present(key).is_none_or(JsonValue::is_string), || {
            format!("proof receipt git.{key} must be a string or null")
        })?;
    }
    ensure(
        present("changes_patch_sha256")
            .is_none_or(|value| value.as_str().is_some_and(is_sha256_digest)),
        || {
            "proof receipt git.changes_patch_sha256 must be a sha256:<hex> digest string or null"
                .into()
        },
    )?;
    ensure(
        present("dirty_paths").is_none_or(|value| {
            value.as_array().is_some_and(|items| {
                items
                    .iter()
                    .all(|item| item.as_str().is_some_and(|path| !py_trim(path).is_empty()))
            })
        }),
        || "proof receipt git.dirty_paths must be an array of non-empty strings".into(),
    )
}

fn check_proved(payload: &Payload) -> Result<(), String> {
    ensure(
        text(payload, "harness_result") == Some("successful"),
        || {
            format!(
                "status PROVED requires harness_result 'successful', got {}",
                receipt_repr(payload.get("harness_result"))
            )
        },
    )?;
    let summary = payload
        .get("checks_summary")
        .and_then(JsonValue::as_object)
        .ok_or("status PROVED requires checks_summary object")?;
    let total = summary.get("total").and_then(JsonValue::as_i64);
    ensure(total.is_some_and(|total| total > 0), || {
        "status PROVED requires checks_summary.total > 0".into()
    })?;
    for key in ["failed", "unreachable", "undetermined"] {
        ensure(is_zero(summary.get(key)), || {
            format!("status PROVED requires checks_summary.{key} == 0")
        })?;
    }
    Ok(())
}

/// Envelope validation without the `digests` seal.
pub(super) fn validate(payload: &Payload) -> Result<(), String> {
    ensure(text(payload, "schema") == Some(SCHEMA), || {
        format!(
            "unexpected proof receipt schema: {}",
            receipt_repr(payload.get("schema"))
        )
    })?;
    let version = payload.get("schema_version");
    ensure(version.and_then(JsonValue::as_i64) == Some(1), || {
        format!(
            "unsupported proof receipt schema_version: {}",
            receipt_repr(version)
        )
    })?;
    check_run_id(payload.get("run_id"))?;
    require_str(payload, "target_id", "proof receipt")?;
    let status = text(payload, "status")
        .filter(|status| STATUSES.contains(status))
        .ok_or_else(|| {
            format!(
                "unsupported proof receipt status: {}",
                receipt_repr(payload.get("status"))
            )
        })?;
    require_str(payload, "started_at", "proof receipt")?;
    require_str(payload, "completed_at", "proof receipt")?;
    let boundary = require_str(payload, "trust_boundary", "proof receipt")?;
    ensure(TRUST_BOUNDARIES.contains(&boundary), || {
        format!("unsupported trust_boundary: {}", py_repr(boundary))
    })?;
    let result = payload.get("harness_result").filter(|v| !v.is_null());
    ensure(
        result.is_none_or(|value| {
            matches!(
                value.as_str(),
                Some("successful" | "failed" | "undetermined")
            )
        }),
        || format!("unsupported harness_result: {}", receipt_repr(result)),
    )?;
    if status == "PROVED" {
        check_proved(payload)?;
    }
    check_enforcement(payload, status)?;
    check_sanity(payload, status)?;
    let digests = payload
        .get("digests_input")
        .and_then(JsonValue::as_object)
        .ok_or("proof receipt digests_input must be an object")?;
    ensure(
        digests.len() == DIGEST_INPUT_KEYS.len()
            && DIGEST_INPUT_KEYS
                .iter()
                .all(|key| digests.contains_key(*key)),
        || {
            format!(
                "proof receipt digests_input keys must be exactly {}",
                repr_list(&DIGEST_INPUT_KEYS)
            )
        },
    )?;
    for key in DIGEST_INPUT_KEYS {
        ensure(text(digests, key).is_some_and(is_sha256_digest), || {
            format!("digests_input.{key} must be a sha256:<hex> digest string")
        })?;
    }
    let git = payload
        .get("git")
        .and_then(JsonValue::as_object)
        .ok_or("proof receipt git must be an object")?;
    check_git(git)
}

fn canonical_digest(payload: &Payload) -> String {
    lifecycle::canonical_json_digest(payload, &["digests"])
}

fn check_seal(payload: &Payload) -> Result<(), String> {
    let digests = payload
        .get("digests")
        .ok_or("proof receipt digests block is required for sealed receipts")?
        .as_object()
        .ok_or("proof receipt digests must be an object")?;
    let filled = |value: &JsonValue| value.as_str().is_some_and(|text| !text.is_empty());
    ensure(text(digests, "algorithm") == Some("sha256"), || {
        "proof receipt digests.algorithm must be 'sha256'".into()
    })?;
    let recorded = text(digests, "receipt_sha256")
        .filter(|digest| !digest.is_empty())
        .ok_or("proof receipt digests.receipt_sha256 must be a non-empty string")?;
    let logs = digests
        .get("logs")
        .and_then(JsonValue::as_object)
        .ok_or("proof receipt digests.logs must be an object")?;
    for (name, digest) in logs {
        ensure(!name.is_empty(), || {
            "proof receipt digests.logs keys must be non-empty strings".into()
        })?;
        ensure(filled(digest), || {
            format!(
                "proof receipt digests.logs[{}] must be a non-empty string",
                py_repr(name)
            )
        })?;
    }
    let present = |key: &str| digests.get(key).filter(|value| !value.is_null());
    ensure(
        present("signature").is_some() == present("key_id").is_some(),
        || "proof receipt signature and key_id must be set together".into(),
    )?;
    for key in ["signature", "key_id"] {
        ensure(present(key).is_none_or(filled), || {
            format!("proof receipt digests.{key} must be a non-empty string")
        })?;
    }
    ensure(recorded == canonical_digest(payload), || {
        "proof receipt receipt_sha256 does not match the canonical payload".into()
    })
}

fn sealed_logs(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(current) = pending.pop() {
        for entry in std::fs::read_dir(&current).into_iter().flatten().flatten() {
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".log") || name == "audit.lean" {
                found.push(path.clone());
            }
            if path.is_dir() && !path.is_symlink() {
                pending.push(path);
            }
        }
    }
    found.sort_by_key(|path| posix(path));
    found
}

fn log_digests(directory: &Path) -> Result<Payload, String> {
    let mut digests = Map::new();
    for path in sealed_logs(directory) {
        if path.is_symlink() {
            return Err(format!("log path is a symlink: {}", path.display()));
        }
        if path.is_file() {
            digests.insert(
                rel_posix(&path, directory),
                json!(lifecycle::file_sha256(&path)?),
            );
        }
    }
    Ok(digests)
}

/// Verify the log hashes on disk and the optional HMAC signature.
fn check_integrity(target: &Path, payload: &Payload) -> Result<(), String> {
    let run_id = text(payload, "run_id").unwrap_or_default();
    let digests = payload.get("digests").unwrap_or(&JsonValue::Null);
    let logs = JsonValue::Object(log_digests(&run_dir(target, run_id))?);
    ensure(digests.get("logs") == Some(&logs), || {
        "proof receipt digests.logs does not match the log files on disk".into()
    })?;
    let field = |key: &str| digests.get(key).and_then(JsonValue::as_str);
    let key = lifecycle::load_key(target)
        .map_err(|err| format!("local receipt signing key unavailable: {err}"))?;
    let (Some(signature), Some(key_id)) = (field("signature"), field("key_id")) else {
        return ensure(key.is_none(), || {
            "proof receipt is unsigned but a local receipt signing key is configured".into()
        });
    };
    let (key, local_id) =
        key.ok_or("proof receipt is signed but no local receipt signing key is configured")?;
    ensure(local_id == key_id, || {
        format!(
            "proof receipt key_id {} does not match local key {}",
            py_repr(key_id),
            py_repr(&local_id)
        )
    })?;
    let digest = field("receipt_sha256").unwrap_or_default();
    let expected = lifecycle::hmac_sha256_hex(&key, digest.as_bytes());
    ensure(
        constant_time_eq(signature.as_bytes(), expected.as_bytes()),
        || "proof receipt signature does not match the local key".into(),
    )
}

pub(super) struct Envelope<'a> {
    pub run_id: &'a str,
    pub target_id: &'a str,
    pub status: &'a str,
    pub digests: JsonValue,
    pub git: JsonValue,
}

/// Stamp the envelope onto checker fields and validate the result.
pub(super) fn build(mut payload: Payload, envelope: Envelope) -> Result<Payload, String> {
    for (key, value) in [
        ("schema", json!(SCHEMA)),
        ("schema_version", json!(1)),
        ("run_id", json!(envelope.run_id)),
        ("target_id", json!(envelope.target_id)),
        ("status", json!(envelope.status)),
        ("digests_input", envelope.digests),
        ("git", envelope.git),
    ] {
        payload.insert(key.into(), value);
    }
    for key in ["started_at", "completed_at"] {
        payload
            .entry(key)
            .or_insert_with(|| json!(timestamp_seconds()));
    }
    if let Ok(producer) = std::env::var("BRIGADE_RUN_ID") {
        if !producer.trim().is_empty() {
            payload.insert("producer_run_id".into(), json!(producer.trim()));
        }
    }
    validate(&payload)?;
    Ok(payload)
}

/// Seal, fully validate, and atomically write a receipt.
pub(super) fn write(target: &Path, payload: &Payload) -> Result<PathBuf, String> {
    validate(payload)?;
    let directory = run_dir(target, text(payload, "run_id").unwrap_or_default());
    std::fs::create_dir_all(&directory)
        .map_err(|err| os_error(&err, &directory.display().to_string()))?;
    let digest = canonical_digest(payload);
    let mut digests = json!({
        "algorithm": "sha256",
        "logs": log_digests(&directory)?,
        "receipt_sha256": digest,
    });
    if let Some((key, key_id)) = lifecycle::load_key(target)? {
        digests["signature"] = json!(lifecycle::hmac_sha256_hex(&key, digest.as_bytes()));
        digests["key_id"] = json!(key_id);
    }
    let mut sealed = payload.clone();
    sealed.insert("digests".into(), digests);
    check_seal(&sealed)?;
    check_integrity(target, &sealed)?;
    let path = directory.join("receipt.json");
    fsio::write_text_atomic(&path, &format!("{}\n", json_pretty(&sealed.into())))
        .map_err(|err| os_error(&err, &path.display().to_string()))?;
    Ok(path)
}

/// Read and strictly validate one receipt.
pub(super) fn load(target: &Path, run_id: &str) -> Result<Payload, String> {
    check_run_id(Some(&json!(run_id)))?;
    let path = run_dir(target, run_id).join("receipt.json");
    let shown = path.display().to_string();
    ensure(!path.is_symlink(), || {
        format!("proof receipt is a symlink: {shown}")
    })?;
    let raw = std::fs::read(&path).map_err(|err| {
        format!(
            "proof receipt unreadable: {shown}: {}",
            os_error(&err, &shown)
        )
    })?;
    let payload: JsonValue = serde_json::from_slice(&raw)
        .map_err(|_| format!("proof receipt is not valid JSON: {shown}"))?;
    let JsonValue::Object(payload) = payload else {
        return Err("proof receipt JSON is not an object".into());
    };
    validate(&payload)?;
    check_seal(&payload)?;
    ensure(text(&payload, "run_id") == Some(run_id), || {
        format!(
            "proof receipt run_id {} does not match directory {}",
            receipt_repr(payload.get("run_id")),
            py_repr(run_id)
        )
    })?;
    check_integrity(target, &payload)?;
    Ok(payload)
}

/// The recorded fields that no longer match the live repository.
pub(super) fn stale_fields(
    target: &Path,
    payload: &Payload,
    digests: &JsonValue,
    git: &JsonValue,
) -> Vec<String> {
    let mut stale = Vec::new();
    let groups: [(&str, &[&str], &JsonValue); 2] = [
        ("digests_input", &DIGEST_INPUT_KEYS, digests),
        ("git", &GIT_FRESHNESS_KEYS, git),
    ];
    for (group, keys, current) in groups {
        for key in keys {
            let recorded = payload.get(group).and_then(|map| map.get(*key));
            let same = recorded.is_some_and(|value| {
                value.as_str().is_some_and(|text| !text.is_empty())
                    && current.get(*key) == Some(value)
            });
            if !same {
                stale.push(format!("{group}.{key}"));
            }
        }
    }
    let sealed = payload
        .get("digests")
        .and_then(|digests| digests.get("receipt_sha256"));
    if sealed != Some(&json!(canonical_digest(payload))) {
        stale.push("digests.receipt_sha256".into());
    }
    if check_integrity(target, payload).is_err() {
        stale.push("digests.integrity".into());
    }
    stale
}

const LOCKED_DIGEST_KEYS: [&str; 3] = ["policy_digest", "spec_digest", "build_config_digest"];

fn parse_utc_bounds(stamp: &str) -> Option<(String, String)> {
    let body = stamp
        .strip_suffix("+00:00")
        .or_else(|| stamp.strip_suffix('Z'))?;
    if let Some((prefix, frac)) = body.split_once('.') {
        if prefix.len() == 19 && !frac.is_empty() && frac.bytes().all(|b| b.is_ascii_digit()) {
            let truncated = &frac[..frac.len().min(9)];
            let mut padded = truncated.to_string();
            while padded.len() < 9 {
                padded.push('0');
            }
            let norm = format!("{prefix}.{padded}Z");
            return Some((norm.clone(), norm));
        }
        return None;
    }
    if body.len() == 19 {
        return Some((format!("{body}.000000000Z"), format!("{body}.999999999Z")));
    }
    None
}

fn normalize_sort_stamp(stamp: &str) -> String {
    parse_utc_bounds(stamp)
        .map(|(lower, _)| lower)
        .unwrap_or_else(|| stamp.to_string())
}

fn raw_stamp(payload: &Payload) -> &str {
    ["started_at", "completed_at", "finished_at", "created_at"]
        .iter()
        .find_map(|key| text(payload, key).filter(|value| !value.is_empty()))
        .unwrap_or("0000")
}

fn is_strictly_after(candidate_stamp: &str, challenge_stamp: &str) -> bool {
    match (
        parse_utc_bounds(candidate_stamp),
        parse_utc_bounds(challenge_stamp),
    ) {
        (Some((cand_lower, _)), Some((_, ch_upper))) => cand_lower > ch_upper,
        _ => candidate_stamp > challenge_stamp,
    }
}

fn is_sanity(payload: &Payload) -> bool {
    text(payload, "receipt_kind") == Some("sanity")
        || matches!(text(payload, "status"), Some("SANITY_PASS" | "SANITY_FAIL"))
}

fn resolves_challenge(challenge: &Payload, candidate: &Payload) -> bool {
    if text(candidate, "status") != Some("PROVED") {
        return false;
    }
    if candidate.get("repin") == Some(&json!(true)) || text(candidate, "lock_mode") == Some("repin")
    {
        return true;
    }
    let (Some(ch_digests), Some(cand_digests)) = (
        challenge
            .get("digests_input")
            .and_then(JsonValue::as_object),
        candidate
            .get("digests_input")
            .and_then(JsonValue::as_object),
    ) else {
        return false;
    };
    LOCKED_DIGEST_KEYS.iter().any(
        |key| match (text(ch_digests, key), text(cand_digests, key)) {
            (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => a != b,
            _ => false,
        },
    )
}

/// Load the newest check or challenge receipt for one target. A corrupt
/// receipt takes part in the ordering by run id, so it fails closed on load.
/// An unresolved `SPEC_CHALLENGE` stays active until a newer valid `PROVED`
/// receipt records a re-pin (`--allow-repin`) or changed locked digests.
pub(super) fn latest(target: &Path, target_id: &str) -> Result<Option<Payload>, String> {
    let mut entries: Vec<((String, String), Option<Payload>)> = Vec::new();
    for entry in std::fs::read_dir(runs_root(target))
        .into_iter()
        .flatten()
        .flatten()
    {
        let path = entry.path().join("receipt.json");
        if !path.exists() && !path.is_symlink() {
            continue;
        }
        let run_id = entry.file_name().to_string_lossy().into_owned();
        let payload = std::fs::read(&path)
            .ok()
            .and_then(|raw| serde_json::from_slice::<JsonValue>(&raw).ok())
            .and_then(|value| match value {
                JsonValue::Object(map) => Some(map),
                _ => None,
            });
        let stamp = match payload.as_ref() {
            None => run_id.clone(),
            Some(payload) => {
                if py_str(payload.get("target_id")) != target_id || is_sanity(payload) {
                    continue;
                }
                let raw = raw_stamp(payload);
                normalize_sort_stamp(raw)
            }
        };
        entries.push(((stamp, run_id), payload));
    }
    if entries.is_empty() {
        return Ok(None);
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0));
    if entries[0].1.is_none() {
        return load(target, &entries[0].0.1).map(Some);
    }
    for ((_, challenge_run_id), payload) in &entries {
        let Some(challenge_payload) = payload.as_ref() else {
            continue;
        };
        if text(challenge_payload, "status") != Some("SPEC_CHALLENGE") {
            continue;
        }
        let challenge_stamp = raw_stamp(challenge_payload);
        let resolved = entries.iter().any(|((_, run_id), payload)| {
            if run_id == challenge_run_id {
                return false;
            }
            let Some(cand) = payload.as_ref() else {
                return false;
            };
            if !is_strictly_after(raw_stamp(cand), challenge_stamp) {
                return false;
            }
            if !resolves_challenge(challenge_payload, cand) {
                return false;
            }
            load(target, run_id).is_ok_and(|verified| {
                is_strictly_after(raw_stamp(&verified), challenge_stamp)
                    && resolves_challenge(challenge_payload, &verified)
            })
        });
        if !resolved {
            return load(target, challenge_run_id).map(Some);
        }
    }
    load(target, &entries[0].0.1).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_timestamp_comparison_fails_closed_on_same_second_ambiguity() {
        // Legacy whole-second challenge vs same-second fractional repin -> fail closed.
        assert!(!is_strictly_after(
            "2026-12-30T12:00:00.500000Z",
            "2026-12-30T12:00:00Z"
        ));
        // Identical whole-second tie -> fail closed.
        assert!(!is_strictly_after(
            "2026-12-30T12:01:00Z",
            "2026-12-30T12:01:00Z"
        ));
        // Exact microsecond tie -> fail closed.
        assert!(!is_strictly_after(
            "2026-12-30T12:00:00.500000Z",
            "2026-12-30T12:00:00.500000Z"
        ));
        // Strictly later microsecond in the same second -> allowed.
        assert!(is_strictly_after(
            "2026-12-30T12:00:00.500000Z",
            "2026-12-30T12:00:00.100000Z"
        ));
        // Earlier microsecond repin followed by later microsecond challenge -> fail closed.
        assert!(!is_strictly_after(
            "2026-12-30T12:00:00.500000Z",
            "2026-12-30T12:00:00.800000Z"
        ));
        // Next second after whole-second challenge -> allowed.
        assert!(is_strictly_after(
            "2026-12-30T12:00:01.000000Z",
            "2026-12-30T12:00:00Z"
        ));
        // Sub-microsecond (>6 fractional digits) strictly later -> allowed.
        assert!(is_strictly_after(
            "2026-12-30T12:00:00.1234567Z",
            "2026-12-30T12:00:00.123456Z"
        ));
    }
}
