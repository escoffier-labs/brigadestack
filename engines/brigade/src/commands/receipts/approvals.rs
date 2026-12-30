//! Signed human approval verification for `brigade receipts verify --strict-approvals`.
//!
//! Mirrors `src/brigade/approval.py` (`verify_approvals`, `verify_run_approval`,
//! `verify_receipts_with_approvals`) and `src/brigade/approval_verification.py`.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use brigade_verify_engine::sha256_hex;
use brigade_work::clock::Timestamp;
use serde_json::{Map, Value, json};

use super::verify_payload;
use crate::CommandOutcome;
use crate::commands::json_pretty;

const HUMAN_APPROVAL_V1_PREDICATE_TYPE: &str = "https://brigade.dev/attestation/human-approval/v1";
const HUMAN_APPROVAL_V2_PREDICATE_TYPE: &str = "https://brigade.dev/attestation/human-approval/v2";
const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const SSHSIG_NAMESPACE: &str = "brigade-attestation-v1";

const SOD_POLICY_V1_NAME: &str = "brigade.sod.v1";
const SOD_POLICY_V1_TEXT: &str = "brigade.sod.v1\napprover.kind must be human.\napprover keyid must differ from every verify receipt signing key.\napprover principal and keyid must differ from the requester when known.\napprover keyid must differ from the workspace attestation key when present.\napproval must precede every merge or ship stage event.\nan allow decision must be unexpired at verification time.\n";

const APPROVAL_STATUSES: &[&str] = &[
    "APPROVED",
    "APPROVAL-EXPIRED",
    "APPROVAL-INVALID",
    "APPROVAL-STALE",
    "DENIED",
    "HELD",
    "SOD-INDETERMINATE",
    "SOD-VIOLATION",
    "UNAPPROVED",
];

const REASON_CODES: &[&str] = &[
    "reviewed-diff",
    "reviewed-tests",
    "policy-exception",
    "rejected-change",
    "needs-rework",
    "other",
];

pub(super) fn run_verify_with_approvals(
    target: &Path,
    json_output: bool,
    strict_approvals: bool,
) -> CommandOutcome {
    let report = verify_payload(target);
    let approvals = verify_approvals(target);

    let approval_failed = approvals
        .get("runs")
        .and_then(Value::as_array)
        .map(|runs| {
            runs.iter().any(|item| {
                let status = item.get("status").and_then(Value::as_str).unwrap_or("");
                if matches!(status, "SOD-VIOLATION" | "APPROVAL-INVALID") {
                    return true;
                }
                if strict_approvals
                    && matches!(
                        status,
                        "APPROVAL-STALE" | "APPROVAL-EXPIRED" | "SOD-INDETERMINATE" | "UNAPPROVED"
                    )
                {
                    return true;
                }
                false
            })
        })
        .unwrap_or(false);

    let receipts_failed = report.summary.failed_count() > 0;
    let exit_code = u8::from(receipts_failed || approval_failed);

    if json_output {
        let mut map = report.to_json_map();
        map.insert("approvals".to_string(), approvals);
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&Value::Object(map))),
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
            "MISMATCH" | "MISSING" | "LEGACY" | "SIGNATURE-MISMATCH" | "UNVERIFIABLE-SIGNATURE"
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
    lines.push("approvals:".to_string());
    if let Some(runs) = approvals.get("runs").and_then(Value::as_array) {
        for item in runs {
            let status = item.get("status").and_then(Value::as_str).unwrap_or("");
            let run_id = item.get("run_id").and_then(Value::as_str).unwrap_or("");
            let decision_note = if status == "APPROVAL-STALE" {
                item.get("decision")
                    .and_then(Value::as_str)
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let detail_note = if status != "APPROVAL-STALE" {
                item.get("detail")
                    .and_then(Value::as_str)
                    .map(|d| format!(" [{d}]"))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            lines.push(format!("- {status}{decision_note} {run_id}{detail_note}"));
            if let Some(priors) = item.get("prior_approvals").and_then(Value::as_array) {
                for prior in priors {
                    if let Some(p) = prior.as_object() {
                        let d = p.get("decision").and_then(Value::as_str).unwrap_or("None");
                        let pr = p.get("principal").and_then(Value::as_str).unwrap_or("None");
                        let at = p
                            .get("decided_at")
                            .and_then(Value::as_str)
                            .unwrap_or("None");
                        lines.push(format!("  prior: {d} {pr} {at}"));
                    }
                }
            }
        }
    }

    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn verify_approvals(target: &Path) -> Value {
    let runs_root = target.join(".brigade").join("runs");
    let live_tree = git_live_tree(target);
    let workspace_keyid = load_workspace_attestation_keyid(target);
    let mut results = Vec::new();

    if runs_root.is_dir() {
        let mut dirs: Vec<PathBuf> = fs::read_dir(&runs_root)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                fs::symlink_metadata(p)
                    .map(|m| m.file_type().is_dir())
                    .unwrap_or(false)
                    && p.join("run.json").is_file()
            })
            .collect();
        dirs.sort();
        for run_dir in dirs {
            results.push(verify_run_approval(
                target,
                &run_dir,
                live_tree.as_deref(),
                workspace_keyid.as_deref(),
            ));
        }
    }

    let mut counts = Map::new();
    for status in APPROVAL_STATUSES {
        counts.insert((*status).to_string(), Value::from(0u64));
    }
    for item in &results {
        if let Some(status) = item.get("status").and_then(Value::as_str) {
            let entry = counts
                .entry(status.to_string())
                .or_insert_with(|| Value::from(0u64));
            *entry = Value::from(entry.as_u64().unwrap_or(0) + 1);
        }
    }

    json!({
        "runs": results,
        "summary": counts,
    })
}

struct JournalEvent {
    sequence: i64,
    event_type: String,
    previous_digest: Option<String>,
    payload: Map<String, Value>,
}

struct JournalReport {
    events: Vec<JournalEvent>,
    partial_tail: bool,
    chain_errors: bool,
}

fn sort_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                sorted.insert(k.clone(), sort_json_value(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

fn canonical_utf8_digest(obj: &Map<String, Value>, exclude: &[&str]) -> String {
    let mut filtered = serde_json::Map::new();
    let mut keys: Vec<&String> = obj.keys().collect();
    keys.sort();
    for k in keys {
        if exclude.contains(&k.as_str()) {
            continue;
        }
        filtered.insert(k.clone(), sort_json_value(&obj[k]));
    }
    let bytes = serde_json::to_vec(&Value::Object(filtered)).unwrap_or_default();
    sha256_hex(&bytes)
}

fn read_journal_report(run_dir: &Path) -> Result<JournalReport, String> {
    let path = run_dir.join("events").join("lifecycle.jsonl");
    if !path.exists() {
        return Ok(JournalReport {
            events: Vec::new(),
            partial_tail: false,
            chain_errors: false,
        });
    }
    let meta = fs::symlink_metadata(&path).map_err(|_| "journal unreadable".to_string())?;
    if !meta.file_type().is_file() {
        return Err("journal is not a regular file".to_string());
    }
    let raw = fs::read_to_string(&path).map_err(|_| "journal unreadable".to_string())?;
    if raw.is_empty() {
        return Ok(JournalReport {
            events: Vec::new(),
            partial_tail: false,
            chain_errors: false,
        });
    }

    let has_trailing_nl = raw.ends_with('\n');
    let raw_lines: Vec<&str> = raw.split('\n').collect();
    let count = if has_trailing_nl {
        raw_lines.len().saturating_sub(1)
    } else {
        raw_lines.len()
    };

    let mut events = Vec::new();
    let mut partial_tail = false;
    let mut chain_errors = false;
    let mut expected_prev: Option<String> = None;

    for (idx, line) in raw_lines[..count].iter().enumerate() {
        let expected_seq = (idx as i64) + 1;
        let is_last = idx + 1 == count;
        let line_clean = line.strip_suffix('\r').unwrap_or(line);
        let parsed: Value = match serde_json::from_str(line_clean) {
            Ok(v) => v,
            Err(_) => {
                if is_last && !has_trailing_nl {
                    partial_tail = true;
                    break;
                }
                chain_errors = true;
                break;
            }
        };
        let Some(obj) = parsed.as_object() else {
            chain_errors = true;
            break;
        };
        let seq = obj.get("sequence").and_then(Value::as_i64).unwrap_or(-1);
        let prev = obj
            .get("previous_digest")
            .and_then(Value::as_str)
            .map(String::from);
        let digest = obj
            .get("event_digest")
            .or_else(|| obj.get("digest"))
            .and_then(Value::as_str)
            .map(String::from);
        let digest_matches = match &digest {
            Some(recorded) if obj.contains_key("event_digest") => {
                let expected = canonical_utf8_digest(obj, &["event_digest", "event_id"]);
                recorded == &expected
            }
            Some(recorded) => {
                let expected = canonical_utf8_digest(obj, &["digest"]);
                recorded == &expected
            }
            None => false,
        };
        if seq != expected_seq || prev != expected_prev || !digest_matches {
            chain_errors = true;
        }
        expected_prev = digest;

        let event_type = obj
            .get("event_type")
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let payload = obj
            .get("payload")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        events.push(JournalEvent {
            sequence: seq,
            event_type,
            previous_digest: prev,
            payload,
        });
    }

    Ok(JournalReport {
        events,
        partial_tail,
        chain_errors,
    })
}

#[allow(clippy::too_many_arguments)]
fn approval_result(
    run_id: &str,
    status: &str,
    decision: Option<&str>,
    sod: Option<Value>,
    live_tree: Option<&str>,
    prior_approvals: &[Value],
    detail: Option<&str>,
    binding: Option<&str>,
) -> Value {
    json!({
        "run_id": run_id,
        "status": status,
        "decision": decision,
        "sod": sod,
        "live_tree": live_tree.unwrap_or("unavailable"),
        "prior_approvals": prior_approvals,
        "detail": detail,
        "binding": binding,
    })
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verify_run_approval(
    target: &Path,
    run_dir: &Path,
    live_tree: Option<&str>,
    workspace_keyid: Option<&str>,
) -> Value {
    let run_id = run_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let report = match read_journal_report(run_dir) {
        Ok(r) => r,
        Err(_) => {
            return approval_result(
                &run_id,
                "APPROVAL-INVALID",
                None,
                None,
                live_tree,
                &[],
                None,
                None,
            );
        }
    };

    let approval_events: Vec<&JournalEvent> = report
        .events
        .iter()
        .filter(|e| e.event_type == "approval")
        .collect();
    let Some(&latest) = approval_events.last() else {
        return approval_result(
            &run_id,
            "UNAPPROVED",
            None,
            None,
            live_tree,
            &[],
            None,
            None,
        );
    };

    let decision_value = latest.payload.get("decision").and_then(Value::as_str);
    let prior_approvals: Vec<Value> = approval_events
        .iter()
        .take(approval_events.len().saturating_sub(1))
        .map(|ev| {
            json!({
                "decision": ev.payload.get("decision").and_then(Value::as_str),
                "principal": ev.payload.get("approver_principal").and_then(Value::as_str),
                "decided_at": ev.payload.get("decided_at").and_then(Value::as_str),
            })
        })
        .collect();

    if report.partial_tail || report.chain_errors {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            None,
        );
    }

    let Ok(run_meta_raw) = fs::read_to_string(run_dir.join("run.json")) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            None,
        );
    };
    let Ok(Value::Object(run_meta)) = serde_json::from_str::<Value>(&run_meta_raw) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            None,
        );
    };

    let Some(nonce) = latest
        .payload
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|s| is_hex(s, 32))
    else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            None,
        );
    };
    let expected_rel = format!("approvals/{nonce}.json");
    if latest
        .payload
        .get("attestation_path")
        .and_then(Value::as_str)
        != Some(expected_rel.as_str())
    {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            None,
        );
    }

    let env_path = run_dir.join(&expected_rel);
    let Ok(env_raw) = fs::read_to_string(&env_path) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            None,
        );
    };
    let Ok(Value::Object(envelope)) = serde_json::from_str::<Value>(&env_raw) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            None,
        );
    };

    let Some((statement, statement_bytes)) = decode_dsse_statement(&envelope) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            None,
        );
    };

    let predicate_type = statement
        .get("predicateType")
        .and_then(Value::as_str)
        .unwrap_or("");
    let is_v2 = predicate_type == HUMAN_APPROVAL_V2_PREDICATE_TYPE;
    if !is_v2 && predicate_type != HUMAN_APPROVAL_V1_PREDICATE_TYPE {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            None,
        );
    }
    let binding = if is_v2 { "test-result" } else { "receipt" };

    let Some(predicate) = statement.get("predicate").and_then(Value::as_object) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    };
    let Some(approver) = predicate.get("approver").and_then(Value::as_object) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    };
    let Some(run_ref) = predicate.get("run").and_then(Value::as_object) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    };
    let Some(policy) = predicate.get("policy").and_then(Value::as_object) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    };

    let Some(principal) = approver.get("principal").and_then(Value::as_str) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    };
    let Some(approver_keyid) = approver.get("keyid").and_then(Value::as_str) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    };

    // Verify SSHSIG DSSE signature against allowed_signers
    let allowed_signers = target
        .join(".brigade")
        .join("attestation")
        .join("allowed_signers");
    if !verify_dsse_sshsig(
        &envelope,
        &statement_bytes,
        &allowed_signers,
        principal,
        approver_keyid,
    ) {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    }

    // Validate statement & event bindings
    let expected_schema_ver = if is_v2 { 2 } else { 1 };
    let statement_sha = sha256_hex(&statement_bytes);
    let chain_head_sha = run_ref
        .get("journalChainHead")
        .and_then(|c| c.get("sha256"))
        .and_then(Value::as_str);
    let decided_at = predicate.get("decidedAt").and_then(Value::as_str);
    let expires_at = predicate.get("expiresAt").and_then(Value::as_str);
    let reason_code = predicate
        .get("reasonCode")
        .and_then(Value::as_str)
        .unwrap_or("");

    let bindings_ok = statement.get("_type").and_then(Value::as_str)
        == Some(IN_TOTO_STATEMENT_TYPE)
        && run_ref.get("id").and_then(Value::as_str) == Some(run_id.as_str())
        && chain_head_sha == latest.previous_digest.as_deref()
        && predicate.get("schemaVersion").and_then(Value::as_i64) == Some(expected_schema_ver)
        && predicate.get("decision").and_then(Value::as_str) == decision_value
        && predicate.get("scope").and_then(Value::as_str)
            == latest.payload.get("scope").and_then(Value::as_str)
        && Some(principal)
            == latest
                .payload
                .get("approver_principal")
                .and_then(Value::as_str)
        && Some(approver_keyid) == latest.payload.get("approver_keyid").and_then(Value::as_str)
        && predicate.get("nonce").and_then(Value::as_str) == Some(nonce)
        && expires_at == latest.payload.get("expires_at").and_then(Value::as_str)
        && Some(statement_sha.as_str())
            == latest
                .payload
                .get("statement_sha256")
                .and_then(Value::as_str)
        && REASON_CODES.contains(&reason_code)
        && decided_at.and_then(Timestamp::parse_iso).is_some()
        && expires_at.and_then(Timestamp::parse_iso).is_some();

    let policy_ok = if is_v2 {
        policy.get("name").and_then(Value::as_str).is_some()
    } else {
        let expected_sha = sha256_hex(SOD_POLICY_V1_TEXT.as_bytes());
        policy.get("name").and_then(Value::as_str) == Some(SOD_POLICY_V1_NAME)
            && policy
                .get("digest")
                .and_then(|d| d.get("sha256"))
                .and_then(Value::as_str)
                == Some(expected_sha.as_str())
    };

    if !bindings_ok || !policy_ok {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    }

    let Some(tree_fingerprint) = extract_git_tree_subject(&statement) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    };
    if latest.payload.get("subject_tree").and_then(Value::as_str) != Some(tree_fingerprint.as_str())
    {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    }

    let comparison_tree =
        live_tree.or_else(|| run_meta.get("tree_fingerprint").and_then(Value::as_str));
    let Some(comparison_tree) = comparison_tree.filter(|s| !s.is_empty()) else {
        return approval_result(
            &run_id,
            "APPROVAL-INVALID",
            decision_value,
            None,
            live_tree,
            &prior_approvals,
            None,
            Some(binding),
        );
    };

    // Evaluate SoD checks
    let now_ts = Timestamp::now();
    let exp_ts = expires_at.and_then(Timestamp::parse_iso);
    let not_expired = match (decision_value, exp_ts) {
        (Some("allow"), Some(exp)) => exp > now_ts,
        _ => true,
    };

    let approver_is_human = approver.get("kind").and_then(Value::as_str) == Some("human");
    let mut producer_keyids: BTreeSet<String> = BTreeSet::new();
    if let Some(arr) = latest
        .payload
        .get("producer_keyids")
        .and_then(Value::as_array)
    {
        for k in arr {
            if let Some(s) = k.as_str() {
                producer_keyids.insert(s.to_string());
            }
        }
    }
    let keyid_differs_from_producers = !producer_keyids.contains(approver_keyid);
    let keyid_differs_from_workspace = workspace_keyid != Some(approver_keyid);

    let requester_principal = run_meta
        .get("requester")
        .and_then(|r| r.get("principal"))
        .and_then(Value::as_str);
    let requester_keyid = run_meta
        .get("requester")
        .and_then(|r| r.get("keyid"))
        .and_then(Value::as_str);
    let differs_from_requester =
        requester_principal != Some(principal) && requester_keyid != Some(approver_keyid);

    let precedes_merge_or_ship = !report.events.iter().any(|ev| {
        ev.sequence < latest.sequence && matches!(ev.event_type.as_str(), "merge" | "ship")
    });

    let checks = vec![
        json!({"id": "approver-is-human", "status": if approver_is_human { "passed" } else { "failed" }}),
        json!({"id": "approver-not-producer", "status": if keyid_differs_from_producers { "passed" } else { "failed" }}),
        json!({"id": "approver-not-requester", "status": if differs_from_requester { "passed" } else { "failed" }}),
        json!({"id": "approver-not-workspace-key", "status": if keyid_differs_from_workspace { "passed" } else { "failed" }}),
        json!({"id": "approval-precedes-merge", "status": if precedes_merge_or_ship { "passed" } else { "failed" }}),
        json!({"id": "approval-not-expired", "status": if not_expired { "passed" } else { "failed" }}),
    ];
    let sod_violation = !approver_is_human
        || !keyid_differs_from_producers
        || !differs_from_requester
        || !keyid_differs_from_workspace
        || !precedes_merge_or_ship;
    let sod_result = if sod_violation || !not_expired {
        "FAIL"
    } else {
        "PASS"
    };
    let sod = json!({
        "policy": policy.get("name").and_then(Value::as_str).unwrap_or(SOD_POLICY_V1_NAME),
        "result": sod_result,
        "checks": checks,
    });

    let stale = comparison_tree != tree_fingerprint;
    let detail = if stale { Some("APPROVAL-STALE") } else { None };
    let status = if sod_violation {
        "SOD-VIOLATION"
    } else if decision_value == Some("allow") && !not_expired {
        "APPROVAL-EXPIRED"
    } else if decision_value == Some("allow") && stale {
        "APPROVAL-STALE"
    } else if decision_value == Some("allow") {
        "APPROVED"
    } else if decision_value == Some("deny") {
        "DENIED"
    } else if decision_value == Some("hold") {
        "HELD"
    } else {
        "APPROVAL-INVALID"
    };

    approval_result(
        &run_id,
        status,
        decision_value,
        Some(sod),
        live_tree,
        &prior_approvals,
        detail,
        Some(binding),
    )
}

fn decode_dsse_statement(envelope: &Map<String, Value>) -> Option<(Map<String, Value>, Vec<u8>)> {
    if envelope.get("payloadType").and_then(Value::as_str) != Some(IN_TOTO_PAYLOAD_TYPE) {
        return None;
    }
    let b64 = envelope.get("payload").and_then(Value::as_str)?;
    let bytes = base64_decode(b64)?;
    let parsed: Value = serde_json::from_slice(&bytes).ok()?;
    let obj = parsed.as_object()?.clone();
    Some((obj, bytes))
}

fn extract_git_tree_subject(statement: &Map<String, Value>) -> Option<String> {
    let subjects = statement.get("subject").and_then(Value::as_array)?;
    for subj in subjects {
        if subj.get("name").and_then(Value::as_str) == Some("git:tree") {
            if let Some(tree) = subj
                .get("digest")
                .and_then(|d| d.get("gitTree"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                return Some(tree.to_string());
            }
        }
    }
    None
}

fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn verify_dsse_sshsig(
    envelope: &Map<String, Value>,
    statement_bytes: &[u8],
    allowed_signers: &Path,
    principal: &str,
    expected_keyid: &str,
) -> bool {
    if !allowed_signers.is_file() {
        return false;
    }
    let Some(sigs) = envelope.get("signatures").and_then(Value::as_array) else {
        return false;
    };
    let pae = dsse_pae(IN_TOTO_PAYLOAD_TYPE, statement_bytes);

    for sig_entry in sigs {
        let Some(sig_obj) = sig_entry.as_object() else {
            continue;
        };
        if let Some(kid) = sig_obj.get("keyid").and_then(Value::as_str) {
            if !kid.is_empty() && kid != expected_keyid {
                continue;
            }
        }
        let Some(sig_b64) = sig_obj.get("sig").and_then(Value::as_str) else {
            continue;
        };
        let Some(sig_bytes) = base64_decode(sig_b64) else {
            continue;
        };

        let tmp_dir = std::env::temp_dir().join(format!(
            "brigade-sshsig-verify-{}-{}",
            std::process::id(),
            &sha256_hex(&sig_bytes)[..12]
        ));
        if fs::create_dir_all(&tmp_dir).is_err() {
            continue;
        }
        let sig_file = tmp_dir.join("sig.sshsig");
        let write_ok = fs::write(&sig_file, &sig_bytes).is_ok();
        let verified = if write_ok {
            let mut cmd = Command::new("ssh-keygen");
            cmd.args([
                "-Y",
                "verify",
                "-f",
                &allowed_signers.to_string_lossy(),
                "-I",
                principal,
                "-n",
                SSHSIG_NAMESPACE,
                "-s",
                &sig_file.to_string_lossy(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            if let Ok(mut child) = cmd.spawn() {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(&pae);
                }
                child.wait().map(|s| s.success()).unwrap_or(false)
            } else {
                false
            }
        } else {
            false
        };
        let _ = fs::remove_dir_all(&tmp_dir);
        if verified {
            return true;
        }
    }
    false
}

fn git_live_tree(target: &Path) -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "HEAD^{tree}"])
        .current_dir(target)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let tree = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!tree.is_empty()).then_some(tree)
}

fn load_workspace_attestation_keyid(target: &Path) -> Option<String> {
    let pub_path = target
        .join(".brigade")
        .join("attestation")
        .join("signing_key.pub");
    if !pub_path.is_file() {
        return None;
    }
    let out = Command::new("ssh-keygen")
        .args(["-lf", &pub_path.to_string_lossy()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    line.split_whitespace().nth(1).map(String::from)
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if i < 2 {
                    return None;
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return None;
                }
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return None,
                };
            }
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | (vals[3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad < 1 {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}
