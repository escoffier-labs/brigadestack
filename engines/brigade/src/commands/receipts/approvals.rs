//! Signed human approval verification for `brigade receipts verify --strict-approvals`.
//!
//! Mirrors `src/brigade/approval.py` (`verify_approvals`, `verify_run_approval`,
//! `verify_receipts_with_approvals`) and `src/brigade/approval_verification.py`.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use brigade_verify_engine::sha256_hex;
use brigade_work::clock::Timestamp;
use serde_json::{Map, Value, json};

use super::verify_payload;
use crate::CommandOutcome;
use crate::commands::json_pretty;

const HUMAN_APPROVAL_V1_PREDICATE_TYPE: &str = "https://brigade.dev/attestation/human-approval/v1";
const HUMAN_APPROVAL_V2_PREDICATE_TYPE: &str = "https://brigade.dev/attestation/human-approval/v2";
const IN_TOTO_TEST_RESULT_PREDICATE_TYPE: &str = "https://in-toto.io/attestation/test-result/v0.1";
const AGENT_REQUEST_PREDICATE_TYPE: &str = "https://brigade.dev/attestation/agent-request/v1";
const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const ATTESTATION_PROFILE: &str = "brigade.sshsig-dsse.v1";
const SSHSIG_NAMESPACE: &str = "brigade-attestation";

const SOD_POLICY_V1_NAME: &str = "brigade.sod.v1";
const SOD_POLICY_V1_TEXT: &str = "brigade.sod.v1\napprover.kind must be human.\napprover keyid must differ from every verify receipt signing key.\napprover principal and keyid must differ from the requester when known.\napprover keyid must differ from the workspace attestation key when present.\napproval must precede every merge or ship stage event.\nan allow decision must be unexpired at verification time.\n";

const SOD_POLICY_V2_NAME: &str = "brigade.sod.v2";
const SOD_POLICY_V2_TEXT: &str = "brigade.sod.v2\napprover.kind must be human.\napprover keyid must differ from every verified Test Result producer key.\nrequester identity must be verified from the signed request evidence.\napprover principal and keyid must differ from the verified requester.\napprover keyid must differ from the workspace attestation key when present.\napproval journal sequence must precede every merge or ship stage event.\nan allow decision must be unexpired at verification time.\n";

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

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
    recorded_at: Option<String>,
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
        let recorded_at = obj
            .get("recorded_at")
            .and_then(Value::as_str)
            .map(String::from);
        let payload = obj
            .get("payload")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        events.push(JournalEvent {
            sequence: seq,
            event_type,
            previous_digest: prev,
            recorded_at,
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

    // Verify SSHSIG DSSE signature against allowed_signers and revoked_keys KRL
    let expected_predicate_type = if is_v2 {
        HUMAN_APPROVAL_V2_PREDICATE_TYPE
    } else {
        HUMAN_APPROVAL_V1_PREDICATE_TYPE
    };
    let Some(verified_sig) = verify_attestation_envelope(
        target,
        &envelope,
        &statement,
        &statement_bytes,
        Some(principal),
        expected_predicate_type,
    ) else {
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
    if verified_sig.principal != principal || verified_sig.keyid != approver_keyid {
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

    let event_producer_keyids: Option<Vec<String>> = latest
        .payload
        .get("producer_keyids")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .map(|v| v.as_str().map(String::from))
                .collect::<Option<Vec<String>>>()
        });

    let common_bindings_ok = statement.get("_type").and_then(Value::as_str)
        == Some(IN_TOTO_STATEMENT_TYPE)
        && statement.get("predicateType").and_then(Value::as_str) == Some(expected_predicate_type)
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

    if !common_bindings_ok {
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

    let now_ts = Timestamp::now();
    let exp_ts = expires_at.and_then(Timestamp::parse_iso);
    let not_expired = match (decision_value, exp_ts) {
        (Some("allow"), Some(exp)) => exp > now_ts,
        _ => true,
    };
    let approver_is_human = approver.get("kind").and_then(Value::as_str) == Some("human");
    let keyid_differs_from_workspace = workspace_keyid != Some(approver_keyid);
    let precedes_merge_or_ship = approval_precedes_merge_ship(&report.events, latest.sequence);

    if !is_v2 {
        // v1 validation and SoD
        let expected_sha = sha256_hex(SOD_POLICY_V1_TEXT.as_bytes());
        let policy_ok = policy.get("name").and_then(Value::as_str) == Some(SOD_POLICY_V1_NAME)
            && policy
                .get("digest")
                .and_then(|d| d.get("sha256"))
                .and_then(Value::as_str)
                == Some(expected_sha.as_str());
        let reason_ok = predicate
            .get("reason")
            .and_then(Value::as_str)
            .is_some_and(|r| r.chars().count() <= 500);
        let Some(recorded_producer_keyids) = parse_v1_recorded_producer_keyids(predicate) else {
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
        let Some((tree_fingerprint, receipt_subjects)) = parse_v1_signed_subjects(&statement)
        else {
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
        let sorted_recorded: Vec<String> = recorded_producer_keyids.iter().cloned().collect();
        if !policy_ok
            || !reason_ok
            || event_producer_keyids.as_ref() != Some(&sorted_recorded)
            || latest.payload.get("subject_tree").and_then(Value::as_str)
                != Some(tree_fingerprint.as_str())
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

        let Ok(receipts) = collect_v1_verify_receipts(target, &run_id, &tree_fingerprint) else {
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
        let current_subjects: BTreeSet<(String, String)> = receipts
            .iter()
            .map(|r| (format!("verify:{}", r.run_id), r.receipt_sha256.clone()))
            .collect();
        let missing_subjects = receipt_subjects
            .difference(&current_subjects)
            .next()
            .is_some();
        let signed_receipts: Vec<&VerifyReceiptEvidence> = receipts
            .iter()
            .filter(|r| {
                receipt_subjects
                    .contains(&(format!("verify:{}", r.run_id), r.receipt_sha256.clone()))
            })
            .collect();

        let mut producer_keyids = recorded_producer_keyids;
        let mut unavailable_receipts: Vec<&str> = Vec::new();
        for r in &signed_receipts {
            for k in &r.signing_keyids {
                producer_keyids.insert(k.clone());
            }
            if r.producer_keyid_unavailable {
                unavailable_receipts.push(&r.run_id);
            }
        }
        let keyid_differs_from_producers =
            !producer_keyids.contains(approver_keyid) && unavailable_receipts.is_empty();

        let mut checks = vec![json!({
            "id": "approver-is-human",
            "status": if approver_is_human { "passed" } else { "failed" },
            "detail": "declared",
        })];
        if let Some(first_unavail) = unavailable_receipts.first() {
            checks.push(json!({
                "id": "producer-identity-unverifiable",
                "status": "failed",
                "detail": format!("receipt {first_unavail}"),
            }));
        }
        checks.push(json!({
            "id": "approver-not-producer",
            "status": if keyid_differs_from_producers { "passed" } else { "failed" },
        }));

        // v1 reads top-level requester_principal / requester_keyid from run.json
        let requester_principal = run_meta
            .get("requester_principal")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let requester_keyid = run_meta
            .get("requester_keyid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        if let Some(req_p) = requester_principal {
            let differs = principal != req_p && requester_keyid != Some(approver_keyid);
            checks.push(json!({
                "id": "approver-not-requester",
                "status": if differs { "passed" } else { "failed" },
            }));
        } else {
            checks.push(json!({
                "id": "requester-unknown",
                "status": "passed",
            }));
        }

        checks.push(json!({
            "id": "approver-key-not-workspace-key",
            "status": if keyid_differs_from_workspace { "passed" } else { "failed" },
        }));
        checks.push(json!({
            "id": "approval-before-merge-ship",
            "status": if precedes_merge_or_ship { "passed" } else { "failed" },
        }));
        checks.push(json!({
            "id": "approval-not-expired",
            "status": if not_expired { "passed" } else { "failed" },
        }));

        let all_passed = checks
            .iter()
            .all(|c| c.get("status").and_then(Value::as_str) == Some("passed"));
        let sod_violation = checks.iter().any(|c| {
            c.get("status").and_then(Value::as_str) == Some("failed")
                && c.get("id").and_then(Value::as_str) != Some("approval-not-expired")
        });
        let sod_result = if all_passed { "PASSED" } else { "FAILED" };
        let sod = json!({
            "result": sod_result,
            "checks": checks,
        });

        let stale = comparison_tree != tree_fingerprint || missing_subjects;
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

        return approval_result(
            &run_id,
            status,
            decision_value,
            Some(sod),
            live_tree,
            &prior_approvals,
            detail,
            Some(binding),
        );
    }

    // v2 validation and SoD
    let expected_v2_sha = sha256_hex(SOD_POLICY_V2_TEXT.as_bytes());
    let policy_ok = policy.get("name").and_then(Value::as_str) == Some(SOD_POLICY_V2_NAME)
        && policy
            .get("digest")
            .and_then(|d| d.get("sha256"))
            .and_then(Value::as_str)
            == Some(expected_v2_sha.as_str());
    let decided_at_matches = decided_at.is_some()
        && decided_at == latest.payload.get("decided_at").and_then(Value::as_str)
        && decided_at == latest.recorded_at.as_deref();
    let reason_sha = predicate
        .get("reasonSha256")
        .and_then(Value::as_str)
        .filter(|s| is_hex(s, 64));

    let Some(v2_bindings) = parse_v2_signed_bindings(&statement) else {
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
    let sorted_v2_producers: Vec<String> =
        v2_bindings.evidence.producer_keyids().into_iter().collect();
    if !policy_ok
        || !decided_at_matches
        || reason_sha.is_none()
        || event_producer_keyids.as_ref() != Some(&sorted_v2_producers)
        || latest.payload.get("subject_tree").and_then(Value::as_str)
            != Some(v2_bindings.tree_fingerprint.as_str())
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

    let Ok(current_requester) = verify_recorded_request(target, run_dir, &report.events) else {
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

    let mut evidence_stale = false;
    if !v2_bindings.evidence.test_results.is_empty() {
        match collect_v2_test_result_evidence(target, &run_id, &v2_bindings.tree_fingerprint) {
            Ok(current_evidence) => {
                if current_evidence != v2_bindings.evidence {
                    evidence_stale = true;
                }
            }
            Err(_) => {
                evidence_stale = true;
            }
        }
    } else if decision_value == Some("allow") {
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

    let requester_stale = current_requester != v2_bindings.requester;
    let local_reason = run_meta
        .get("approval")
        .and_then(|a| a.get("reason"))
        .and_then(Value::as_str);
    let reason_stale = match (local_reason, reason_sha) {
        (Some(reason), Some(expected_hash)) => {
            let mut msg = Vec::with_capacity(nonce.len() + 1 + reason.len());
            msg.extend_from_slice(nonce.as_bytes());
            msg.push(0);
            msg.extend_from_slice(reason.as_bytes());
            sha256_hex(&msg) != expected_hash
        }
        _ => true,
    };

    let v2_producers = v2_bindings.evidence.producer_keyids();
    let keyid_differs_from_producers = !v2_producers.contains(approver_keyid);

    let mut checks = vec![
        json!({
            "id": "approver-is-human",
            "status": if approver_is_human { "passed" } else { "failed" },
            "detail": "declared",
        }),
        json!({
            "id": "approver-not-producer",
            "status": if keyid_differs_from_producers { "passed" } else { "failed" },
        }),
    ];
    match &v2_bindings.requester {
        None => {
            checks.push(json!({
                "id": "approver-not-requester",
                "status": "indeterminate",
                "detail": "requester identity unavailable",
            }));
        }
        Some(req) => {
            let differs = principal != req.principal && approver_keyid != req.keyid;
            checks.push(json!({
                "id": "approver-not-requester",
                "status": if differs { "passed" } else { "failed" },
            }));
        }
    }
    checks.push(json!({
        "id": "approver-key-not-workspace-key",
        "status": if keyid_differs_from_workspace { "passed" } else { "failed" },
    }));
    checks.push(json!({
        "id": "approval-before-merge-ship",
        "status": if precedes_merge_or_ship { "passed" } else { "failed" },
    }));
    checks.push(json!({
        "id": "approval-not-expired",
        "status": if not_expired { "passed" } else { "failed" },
    }));

    let has_failed = checks
        .iter()
        .any(|c| c.get("status").and_then(Value::as_str) == Some("failed"));
    let has_indeterminate = checks
        .iter()
        .any(|c| c.get("status").and_then(Value::as_str) == Some("indeterminate"));
    let sod_violation = checks.iter().any(|c| {
        c.get("status").and_then(Value::as_str) == Some("failed")
            && c.get("id").and_then(Value::as_str) != Some("approval-not-expired")
    });
    let sod_result = if has_failed {
        "FAILED"
    } else if has_indeterminate {
        "INDETERMINATE"
    } else {
        "PASSED"
    };
    let sod = json!({
        "result": sod_result,
        "checks": checks,
    });

    let stale = comparison_tree != v2_bindings.tree_fingerprint
        || evidence_stale
        || requester_stale
        || reason_stale;
    let detail = if stale { Some("APPROVAL-STALE") } else { None };
    let status = if sod_violation {
        "SOD-VIOLATION"
    } else if decision_value == Some("allow") && !not_expired {
        "APPROVAL-EXPIRED"
    } else if reason_stale || (decision_value == Some("allow") && stale) {
        "APPROVAL-STALE"
    } else if sod_result == "INDETERMINATE" {
        "SOD-INDETERMINATE"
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

struct VerifiedAttestation {
    principal: String,
    keyid: String,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_exclusive_temp_dir(prefix: &str) -> Option<TempDirGuard> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = base.join(format!("{prefix}-{pid}-{nanos}-{seq}"));
        if fs::create_dir(&candidate).is_ok() {
            return Some(TempDirGuard(candidate));
        }
    }
    None
}

fn is_valid_run_id(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_hex40_or_64(s: &str) -> bool {
    is_hex(s, 40) || is_hex(s, 64)
}

fn is_valid_keyid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'+' | b'/' | b'=' | b'.' | b'_' | b'-')
        })
}

fn is_merge_or_ship_event(ev: &JournalEvent) -> bool {
    let et = ev.event_type.to_ascii_lowercase();
    if matches!(et.as_str(), "merge" | "ship" | "run.merge" | "run.ship")
        || et.starts_with("merge.")
        || et.starts_with("ship.")
        || et.starts_with("run.merge.")
        || et.starts_with("run.ship.")
    {
        return true;
    }
    ev.payload
        .get("stage")
        .and_then(Value::as_str)
        .is_some_and(|s| matches!(s.to_ascii_lowercase().as_str(), "merge" | "ship"))
}

fn approval_precedes_merge_ship(events: &[JournalEvent], approval_sequence: i64) -> bool {
    if approval_sequence < 1 {
        return false;
    }
    !events
        .iter()
        .any(|ev| is_merge_or_ship_event(ev) && ev.sequence < approval_sequence)
}

fn decode_sig_armored(sig_value: &str) -> Option<String> {
    if sig_value.contains("-----BEGIN SSH SIGNATURE-----") {
        return Some(sig_value.to_string());
    }
    let bytes = base64_decode(sig_value)?;
    let text = String::from_utf8(bytes).ok()?;
    if text.contains("-----BEGIN SSH SIGNATURE-----") {
        Some(text)
    } else {
        None
    }
}

fn extract_sha256_fingerprint_from_text(text: &str) -> Option<String> {
    let idx = text.find("SHA256:")?;
    let rest = &text[idx..];
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, ':' | '+' | '/' | '=')))
        .unwrap_or(rest.len());
    let candidate = &rest[..end];
    if candidate.len() > "SHA256:".len() {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn extract_keyid_from_sshsig(armored_sig: &str) -> Option<String> {
    let body: String = armored_sig
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    let raw = base64_decode(&body)?;
    if raw.len() < 14 || &raw[..6] != b"SSHSIG" {
        return None;
    }
    let pk_len = u32::from_be_bytes([raw[10], raw[11], raw[12], raw[13]]) as usize;
    if raw.len() < 14 + pk_len || pk_len < 4 {
        return None;
    }
    let pubkey = &raw[14..14 + pk_len];
    let kt_len = u32::from_be_bytes([pubkey[0], pubkey[1], pubkey[2], pubkey[3]]) as usize;
    if pubkey.len() < 4 + kt_len {
        return None;
    }
    let key_type = std::str::from_utf8(&pubkey[4..4 + kt_len]).ok()?;
    let pk_b64 = base64_encode(pubkey);
    let pubkey_line = format!("{key_type} {pk_b64}\n");

    let mut child = Command::new("ssh-keygen")
        .args(["-lf", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(pubkey_line.as_bytes());
    }
    let out = child.wait_with_output().ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout);
    line.split_whitespace().nth(1).map(String::from)
}

fn find_principals(sig_file: &Path, allowed_signers: &Path) -> Vec<String> {
    let Ok(out) = Command::new("ssh-keygen")
        .args([
            "-Y",
            "find-principals",
            "-s",
            &sig_file.to_string_lossy(),
            "-f",
            &allowed_signers.to_string_lossy(),
        ])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != "No principal matched.")
        .map(String::from)
        .collect()
}

fn run_ssh_keygen_verify(
    allowed_signers: &Path,
    revoked_keys: Option<&Path>,
    principal: &str,
    sig_file: &Path,
    pae: &[u8],
) -> bool {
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
    ]);
    if let Some(krl) = revoked_keys {
        cmd.args(["-r", &krl.to_string_lossy()]);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(pae);
    }
    child.wait().map(|s| s.success()).unwrap_or(false)
}

fn verify_attestation_envelope(
    target: &Path,
    envelope: &Map<String, Value>,
    statement: &Map<String, Value>,
    statement_bytes: &[u8],
    principal: Option<&str>,
    expected_predicate_type: &str,
) -> Option<VerifiedAttestation> {
    if envelope.get("payloadType").and_then(Value::as_str) != Some(IN_TOTO_PAYLOAD_TYPE) {
        return None;
    }
    let brigade_meta = envelope.get("brigade").and_then(Value::as_object)?;
    if brigade_meta.get("profile").and_then(Value::as_str) != Some(ATTESTATION_PROFILE)
        || brigade_meta.get("namespace").and_then(Value::as_str) != Some(SSHSIG_NAMESPACE)
    {
        return None;
    }
    if statement.get("_type").and_then(Value::as_str) != Some(IN_TOTO_STATEMENT_TYPE)
        || statement.get("predicateType").and_then(Value::as_str) != Some(expected_predicate_type)
    {
        return None;
    }

    let sigs = envelope.get("signatures").and_then(Value::as_array)?;
    if sigs.len() != 1 {
        return None;
    }
    let sig_obj = sigs[0].as_object()?;
    let keyid_hint = sig_obj.get("keyid").and_then(Value::as_str);
    let sig_raw = sig_obj.get("sig").and_then(Value::as_str)?;
    let armored_sig = decode_sig_armored(sig_raw)?;

    let allowed_signers = target
        .join(".brigade")
        .join("attestation")
        .join("allowed_signers");
    if !allowed_signers.is_file() {
        return None;
    }
    let revoked_keys_path = target
        .join(".brigade")
        .join("attestation")
        .join("revoked_keys");
    let effective_krl = revoked_keys_path
        .is_file()
        .then_some(revoked_keys_path.as_path());

    let pae = dsse_pae(IN_TOTO_PAYLOAD_TYPE, statement_bytes);
    let tmp_guard = create_exclusive_temp_dir("brigade-sshsig-verify")?;
    let sig_file = tmp_guard.0.join("signature.sig");
    fs::write(&sig_file, armored_sig.as_bytes()).ok()?;

    // Step 1: ssh-keygen -Y check-novalidate to verify signature math and extract actual keyid
    let mut check_cmd = Command::new("ssh-keygen");
    check_cmd
        .args([
            "-Y",
            "check-novalidate",
            "-n",
            SSHSIG_NAMESPACE,
            "-s",
            &sig_file.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut check_child = check_cmd.spawn().ok()?;
    if let Some(mut stdin) = check_child.stdin.take() {
        let _ = stdin.write_all(&pae);
    }
    let check_out = check_child.wait_with_output().ok()?;
    if !check_out.status.success() {
        return None;
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );
    let actual_keyid = extract_sha256_fingerprint_from_text(&combined)
        .or_else(|| extract_keyid_from_sshsig(&armored_sig))?;

    if let Some(hint) = keyid_hint {
        if hint != actual_keyid {
            return None;
        }
    }

    // Step 2: ssh-keygen -Y verify against allowed_signers and optional KRL (-r)
    if let Some(p) = principal {
        if run_ssh_keygen_verify(&allowed_signers, effective_krl, p, &sig_file, &pae) {
            return Some(VerifiedAttestation {
                principal: p.to_string(),
                keyid: actual_keyid,
            });
        }
        return None;
    }

    let principals = find_principals(&sig_file, &allowed_signers);
    for p in principals {
        if run_ssh_keygen_verify(&allowed_signers, effective_krl, &p, &sig_file, &pae) {
            return Some(VerifiedAttestation {
                principal: p,
                keyid: actual_keyid,
            });
        }
    }
    None
}

struct VerifyReceiptEvidence {
    run_id: String,
    receipt_sha256: String,
    signing_keyids: BTreeSet<String>,
    producer_keyid_unavailable: bool,
}

fn snapshot_stored_receipt(receipt: &Map<String, Value>) -> Result<String, String> {
    let digests = receipt
        .get("digests")
        .and_then(Value::as_object)
        .ok_or_else(|| "receipt has no stored digest".to_string())?;
    if digests.get("algorithm").and_then(Value::as_str) != Some("sha256") {
        return Err("receipt digest algorithm must be sha256".to_string());
    }
    let stored = digests
        .get("receipt_sha256")
        .and_then(Value::as_str)
        .filter(|s| is_hex(s, 64))
        .ok_or_else(|| "receipt has no valid receipt_sha256".to_string())?;
    let expected = canonical_utf8_digest(receipt, &["digests"]);
    if stored != expected {
        return Err("receipt digest does not match receipt content".to_string());
    }
    Ok(stored.to_string())
}

fn parse_v1_recorded_producer_keyids(predicate: &Map<String, Value>) -> Option<BTreeSet<String>> {
    let Some(producers_val) = predicate.get("producers") else {
        return Some(BTreeSet::new());
    };
    let Some(producers) = producers_val.as_array() else {
        return Some(BTreeSet::new());
    };
    let mut keyids = BTreeSet::new();
    for entry in producers {
        let obj = entry.as_object()?;
        let receipt = obj.get("receipt").and_then(Value::as_str)?;
        let keyid = obj.get("keyid").and_then(Value::as_str)?;
        if !is_valid_run_id(receipt) || keyid.is_empty() {
            return None;
        }
        keyids.insert(keyid.to_string());
    }
    Some(keyids)
}

fn parse_v1_signed_subjects(
    statement: &Map<String, Value>,
) -> Option<(String, BTreeSet<(String, String)>)> {
    let subjects = statement.get("subject").and_then(Value::as_array)?;
    let mut tree: Option<String> = None;
    let mut receipts: BTreeSet<(String, String)> = BTreeSet::new();
    for subj in subjects {
        let obj = subj.as_object()?;
        let name = obj.get("name").and_then(Value::as_str)?;
        let digest = obj.get("digest").and_then(Value::as_object)?;
        if name == "git:tree" {
            let val = digest.get("gitTree").and_then(Value::as_str)?;
            if tree.is_some() || val.is_empty() {
                return None;
            }
            tree = Some(val.to_string());
        } else if name.starts_with("verify:") {
            let val = digest.get("sha256").and_then(Value::as_str)?;
            if !is_hex(val, 64) {
                return None;
            }
            if !receipts.insert((name.to_string(), val.to_string())) {
                return None;
            }
        } else {
            return None;
        }
    }
    Some((tree?, receipts))
}

fn is_env_assignment_token(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn derive_test_name(cmd: &Map<String, Value>) -> String {
    if let Some(check_id) = cmd.get("check_id") {
        let s = match check_id {
            Value::String(v) => v.trim().to_string(),
            Value::Null => String::new(),
            other => other.to_string().trim().to_string(),
        };
        if !s.is_empty() {
            return s;
        }
    }
    let tokens: Vec<String> = if let Some(arr) = cmd.get("argv").and_then(Value::as_array) {
        if !arr.is_empty() {
            arr.iter()
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect()
        } else {
            Vec::new()
        }
    } else {
        let raw = cmd
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or_default();
        raw.split_whitespace().map(String::from).collect()
    };

    let mut cleaned: Vec<String> = tokens
        .into_iter()
        .filter(|t| !is_env_assignment_token(t))
        .collect();
    if cleaned.is_empty() {
        return "command".to_string();
    }
    cleaned[0] = Path::new(&cleaned[0])
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&cleaned[0])
        .to_string();
    for tok in cleaned.iter_mut().skip(1) {
        if tok.contains('/') || tok.contains(std::path::MAIN_SEPARATOR) {
            *tok = Path::new(tok.as_str())
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(tok.as_str())
                .to_string();
        }
    }
    cleaned.join(" ")
}

fn extract_statement_run_id(statement: &Map<String, Value>) -> Option<String> {
    let pred = statement.get("predicate").and_then(Value::as_object)?;
    if let Some(url) = pred.get("url").and_then(Value::as_str) {
        if let Some(candidate) = url.strip_prefix("urn:brigade:verify:") {
            if is_valid_run_id(candidate) {
                return Some(candidate.to_string());
            }
        }
    }
    if let Some(run_ref) = pred.get("run").and_then(Value::as_object) {
        if let Some(candidate) = run_ref.get("id").and_then(Value::as_str) {
            if is_valid_run_id(candidate) {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

fn build_test_result_statement(
    receipt: &Map<String, Value>,
    receipt_sha256: &str,
) -> Option<Value> {
    let tree_fingerprint = receipt.get("tree_fingerprint").filter(|v| !v.is_null())?;
    let changes_patch_sha256 = receipt
        .get("changes_patch_sha256")
        .filter(|v| !v.is_null())?;
    let run_id = match receipt.get("run_id") {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string().trim().to_string(),
    };

    let mut passed_tests = Vec::new();
    let mut failed_tests = Vec::new();
    if let Some(commands) = receipt.get("commands").and_then(Value::as_array) {
        for cmd_val in commands {
            let Some(cmd) = cmd_val.as_object() else {
                continue;
            };
            let test_name = derive_test_name(cmd);
            if cmd.get("exit_code").and_then(Value::as_i64) == Some(0) {
                passed_tests.push(Value::String(test_name));
            } else {
                failed_tests.push(Value::String(test_name));
            }
        }
    }

    let result_passed = receipt.get("status").and_then(Value::as_str) == Some("completed")
        && failed_tests.is_empty();
    let predicate_result = if result_passed { "PASSED" } else { "FAILED" };

    let mut brigade_annotations = Map::new();
    for key in ["run_id", "baseline_commit", "producer_run_id"] {
        if let Some(v) = receipt.get(key).filter(|v| !v.is_null()) {
            brigade_annotations.insert(key.to_string(), v.clone());
        }
    }

    let mut config_descriptor = Map::new();
    config_descriptor.insert(
        "name".to_string(),
        Value::String("receipt.json".to_string()),
    );
    config_descriptor.insert(
        "uri".to_string(),
        Value::String(format!("urn:brigade:verify:{run_id}:receipt")),
    );
    config_descriptor.insert("digest".to_string(), json!({ "sha256": receipt_sha256 }));
    config_descriptor.insert(
        "mediaType".to_string(),
        Value::String("application/json".to_string()),
    );
    if !brigade_annotations.is_empty() {
        config_descriptor.insert(
            "annotations".to_string(),
            json!({ "brigade": Value::Object(brigade_annotations) }),
        );
    }

    Some(json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [
            { "name": "git:tree", "digest": { "gitTree": tree_fingerprint } },
            { "name": "changes.patch", "digest": { "sha256": changes_patch_sha256 } },
        ],
        "predicateType": IN_TOTO_TEST_RESULT_PREDICATE_TYPE,
        "predicate": {
            "result": predicate_result,
            "configuration": [Value::Object(config_descriptor)],
            "url": format!("urn:brigade:verify:{run_id}"),
            "passedTests": Value::Array(passed_tests),
            "warnedTests": [],
            "failedTests": Value::Array(failed_tests),
        },
    }))
}

fn canonical_statement_bytes(statement: &Value) -> Vec<u8> {
    fn sort_val(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                let mut out = Map::new();
                for k in keys {
                    out.insert(k.clone(), sort_val(&map[k]));
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(sort_val).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_vec(&sort_val(statement)).unwrap_or_default()
}

fn verify_test_result_rederivation(
    receipt: &Map<String, Value>,
    receipt_sha256: &str,
    verify_run_id: &str,
    statement: &Map<String, Value>,
    payload_bytes: &[u8],
) -> bool {
    if extract_statement_run_id(statement).as_deref() != Some(verify_run_id) {
        return false;
    }
    let Some(rederived) = build_test_result_statement(receipt, receipt_sha256) else {
        return false;
    };
    canonical_statement_bytes(&rederived) == payload_bytes
}

fn collect_v1_verify_receipts(
    target: &Path,
    producer_run_id: &str,
    tree_fingerprint: &str,
) -> Result<Vec<VerifyReceiptEvidence>, String> {
    let root = target.join(".brigade").join("work").join("verify-runs");
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(&root)
        .map_err(|_| "verify-runs unreadable".to_string())?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    dirs.sort();

    let mut evidence = Vec::new();
    for dir in dirs {
        if fs::symlink_metadata(&dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
        {
            continue;
        }
        let receipt_path = dir.join("receipt.json");
        if !receipt_path.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&receipt_path) else {
            continue;
        };
        let Ok(Value::Object(receipt)) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if receipt.get("producer_run_id").and_then(Value::as_str) != Some(producer_run_id) {
            continue;
        }
        let receipt_sha256 = snapshot_stored_receipt(&receipt)?;
        if receipt.get("tree_fingerprint").and_then(Value::as_str) != Some(tree_fingerprint) {
            continue;
        }
        let verify_run_id = receipt
            .get("run_id")
            .and_then(Value::as_str)
            .filter(|s| is_valid_run_id(s))
            .ok_or_else(|| "matching verify receipt has an invalid run_id".to_string())?
            .to_string();

        let mut keyids = BTreeSet::new();
        if let Some(hmac_kid) = receipt
            .get("digests")
            .and_then(|d| d.get("key_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            keyids.insert(hmac_kid.to_string());
        }
        let att_path = dir.join("attestation.json");
        let mut unavailable = false;
        if att_path.exists() {
            let verified_att = fs::read_to_string(&att_path)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| v.as_object().cloned())
                .and_then(|env| {
                    let (stmt, stmt_bytes) = decode_dsse_statement(&env)?;
                    let verified = verify_attestation_envelope(
                        target,
                        &env,
                        &stmt,
                        &stmt_bytes,
                        None,
                        IN_TOTO_TEST_RESULT_PREDICATE_TYPE,
                    )?;
                    if !verify_test_result_rederivation(
                        &receipt,
                        &receipt_sha256,
                        &verify_run_id,
                        &stmt,
                        &stmt_bytes,
                    ) {
                        return None;
                    }
                    Some(verified)
                });
            if let Some(v) = verified_att {
                keyids.insert(v.keyid);
            } else {
                unavailable = true;
            }
        }
        evidence.push(VerifyReceiptEvidence {
            run_id: verify_run_id,
            receipt_sha256,
            signing_keyids: keyids,
            producer_keyid_unavailable: unavailable,
        });
    }
    Ok(evidence)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct V2TestResultEvidence {
    verify_run_id: String,
    payload_sha256: String,
    envelope_sha256: String,
    profile: String,
    signer_keyid: String,
    producer_keyids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct V2ApprovalEvidence {
    baseline_commit: Option<String>,
    changes_patch_sha256: Option<String>,
    test_results: Vec<V2TestResultEvidence>,
}

impl V2ApprovalEvidence {
    fn producer_keyids(&self) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        for tr in &self.test_results {
            for k in &tr.producer_keyids {
                set.insert(k.clone());
            }
        }
        set
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct V2RequesterIdentity {
    principal: String,
    keyid: String,
    baseline_commit: String,
    statement_sha256: String,
    envelope_sha256: String,
}

struct V2SignedBindings {
    tree_fingerprint: String,
    evidence: V2ApprovalEvidence,
    requester: Option<V2RequesterIdentity>,
}

fn parse_v2_requester(val: &Value) -> Option<Option<V2RequesterIdentity>> {
    let obj = val.as_object()?;
    if obj.len() == 1 && obj.get("status").and_then(Value::as_str) == Some("unknown") {
        return Some(None);
    }
    if obj.len() != 6 || obj.get("status").and_then(Value::as_str) != Some("verified") {
        return None;
    }
    let principal = obj.get("principal").and_then(Value::as_str)?;
    let keyid = obj.get("keyid").and_then(Value::as_str)?;
    let baseline_commit = obj.get("baselineCommit").and_then(Value::as_str)?;
    let statement_sha256 = obj.get("statementSha256").and_then(Value::as_str)?;
    let envelope_sha256 = obj.get("envelopeSha256").and_then(Value::as_str)?;
    if principal.is_empty()
        || !is_valid_keyid(keyid)
        || !is_hex40_or_64(baseline_commit)
        || !is_hex(statement_sha256, 64)
        || !is_hex(envelope_sha256, 64)
    {
        return None;
    }
    Some(Some(V2RequesterIdentity {
        principal: principal.to_string(),
        keyid: keyid.to_string(),
        baseline_commit: baseline_commit.to_string(),
        statement_sha256: statement_sha256.to_string(),
        envelope_sha256: envelope_sha256.to_string(),
    }))
}

fn parse_v2_signed_bindings(statement: &Map<String, Value>) -> Option<V2SignedBindings> {
    const PREDICATE_KEYS: &[&str] = &[
        "schemaVersion",
        "run",
        "decision",
        "scope",
        "approver",
        "requester",
        "decidedAt",
        "expiresAt",
        "nonce",
        "reasonCode",
        "reasonSha256",
        "evidence",
        "policy",
    ];
    let predicate = statement.get("predicate").and_then(Value::as_object)?;
    let subjects = statement.get("subject").and_then(Value::as_array)?;
    if predicate.len() != PREDICATE_KEYS.len()
        || !PREDICATE_KEYS.iter().all(|k| predicate.contains_key(*k))
    {
        return None;
    }
    let first_subj = subjects.first()?.as_object()?;
    if first_subj.get("name").and_then(Value::as_str) != Some("git:tree") {
        return None;
    }
    let tree = first_subj
        .get("digest")
        .and_then(|d| d.get("gitTree"))
        .and_then(Value::as_str)
        .filter(|s| is_hex40_or_64(s))?
        .to_string();

    let evidence_raw = predicate.get("evidence").and_then(Value::as_object)?;
    let payload_digests = evidence_raw
        .get("testResultPayloadSha256")
        .and_then(Value::as_array)?;
    let envelopes = evidence_raw.get("envelopes").and_then(Value::as_array)?;

    let mut results = Vec::new();
    for raw in envelopes {
        let obj = raw.as_object()?;
        if obj.len() != 6 {
            return None;
        }
        let verify_run_id = obj.get("verifyRunId").and_then(Value::as_str)?;
        let payload_sha256 = obj.get("payloadSha256").and_then(Value::as_str)?;
        let envelope_sha256 = obj.get("envelopeSha256").and_then(Value::as_str)?;
        let profile = obj.get("profile").and_then(Value::as_str)?;
        let signer_keyid = obj.get("signerKeyid").and_then(Value::as_str)?;
        let prod_arr = obj.get("producerKeyids").and_then(Value::as_array)?;
        let mut prod_vec = Vec::with_capacity(prod_arr.len());
        for item in prod_arr {
            let s = item.as_str()?;
            if !is_valid_keyid(s) {
                return None;
            }
            prod_vec.push(s.to_string());
        }
        if !is_valid_run_id(verify_run_id)
            || !is_hex(payload_sha256, 64)
            || !is_hex(envelope_sha256, 64)
            || profile != ATTESTATION_PROFILE
            || !is_valid_keyid(signer_keyid)
            || prod_vec != vec![signer_keyid.to_string()]
        {
            return None;
        }
        results.push(V2TestResultEvidence {
            verify_run_id: verify_run_id.to_string(),
            payload_sha256: payload_sha256.to_string(),
            envelope_sha256: envelope_sha256.to_string(),
            profile: profile.to_string(),
            signer_keyid: signer_keyid.to_string(),
            producer_keyids: prod_vec,
        });
    }

    let mut ordered = results.clone();
    ordered.sort_by(|a, b| {
        a.payload_sha256
            .cmp(&b.payload_sha256)
            .then_with(|| a.verify_run_id.cmp(&b.verify_run_id))
    });
    if results != ordered {
        return None;
    }
    let digest_strs: Vec<String> = payload_digests
        .iter()
        .map(|v| v.as_str().map(String::from))
        .collect::<Option<Vec<String>>>()?;
    let expected_digests: Vec<String> = ordered.iter().map(|i| i.payload_sha256.clone()).collect();
    if digest_strs != expected_digests {
        return None;
    }
    let unique_digests: BTreeSet<&str> = digest_strs.iter().map(String::as_str).collect();
    if unique_digests.len() != digest_strs.len() {
        return None;
    }

    let evidence = if !ordered.is_empty() {
        if evidence_raw.len() != 4 {
            return None;
        }
        let baseline = evidence_raw
            .get("baselineCommit")
            .and_then(Value::as_str)
            .filter(|s| is_hex40_or_64(s))?
            .to_string();
        let patch = evidence_raw
            .get("changesPatchSha256")
            .and_then(Value::as_str)
            .filter(|s| is_hex(s, 64))?
            .to_string();
        V2ApprovalEvidence {
            baseline_commit: Some(baseline),
            changes_patch_sha256: Some(patch),
            test_results: ordered,
        }
    } else {
        if evidence_raw.len() != 2 {
            return None;
        }
        V2ApprovalEvidence {
            baseline_commit: None,
            changes_patch_sha256: None,
            test_results: Vec::new(),
        }
    };

    // Reproduce expected subjects and compare exactly
    let mut expected_subjects = vec![json!({"name": "git:tree", "digest": {"gitTree": tree}})];
    if let Some(patch) = &evidence.changes_patch_sha256 {
        expected_subjects.push(json!({"name": "changes.patch", "digest": {"sha256": patch}}));
    }
    for tr in &evidence.test_results {
        expected_subjects.push(json!({
            "name": format!("test-result:{}", tr.verify_run_id),
            "digest": {"sha256": tr.payload_sha256},
        }));
    }
    if subjects != &expected_subjects {
        return None;
    }

    let requester = parse_v2_requester(predicate.get("requester")?)?;
    Some(V2SignedBindings {
        tree_fingerprint: tree,
        evidence,
        requester,
    })
}

fn verify_recorded_request(
    target: &Path,
    run_dir: &Path,
    events: &[JournalEvent],
) -> Result<Option<V2RequesterIdentity>, String> {
    let req_events: Vec<&JournalEvent> = events
        .iter()
        .filter(|e| e.event_type == "request.signed")
        .collect();
    if req_events.is_empty() {
        return Ok(None);
    }
    if req_events.len() != 1 {
        return Err("signed request evidence is ambiguous".to_string());
    }
    let ev = req_events[0];
    let nonce = ev
        .payload
        .get("nonce")
        .and_then(Value::as_str)
        .filter(|s| is_hex(s, 32))
        .ok_or_else(|| "signed request nonce invalid".to_string())?;
    let rel_path = ev
        .payload
        .get("attestation_path")
        .and_then(Value::as_str)
        .ok_or_else(|| "signed request path invalid".to_string())?;
    let expected_rel = format!("requests/{nonce}.json");
    if rel_path != expected_rel {
        return Err("signed request path invalid".to_string());
    }
    let req_path = run_dir.join(rel_path);
    if fs::symlink_metadata(&req_path)
        .map(|m| m.file_type().is_symlink() || !m.file_type().is_file())
        .unwrap_or(true)
    {
        return Err("signed request file missing".to_string());
    }
    let raw = fs::read_to_string(&req_path).map_err(|_| "signed request unreadable".to_string())?;
    let Value::Object(envelope) = serde_json::from_str::<Value>(&raw)
        .map_err(|_| "signed request invalid json".to_string())?
    else {
        return Err("signed request not an object".to_string());
    };
    let (statement, stmt_bytes) = decode_dsse_statement(&envelope)
        .ok_or_else(|| "signed request payload invalid".to_string())?;

    let principal = ev
        .payload
        .get("requester_principal")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "requester principal invalid".to_string())?;
    let keyid = ev
        .payload
        .get("requester_keyid")
        .and_then(Value::as_str)
        .filter(|s| is_valid_keyid(s))
        .ok_or_else(|| "requester keyid invalid".to_string())?;
    let baseline_commit = ev
        .payload
        .get("baseline_commit")
        .and_then(Value::as_str)
        .filter(|s| is_hex40_or_64(s))
        .ok_or_else(|| "requester baseline invalid".to_string())?;
    let statement_sha256 = ev
        .payload
        .get("statement_sha256")
        .and_then(Value::as_str)
        .filter(|s| is_hex(s, 64))
        .ok_or_else(|| "requester statement sha invalid".to_string())?;

    let verified = verify_attestation_envelope(
        target,
        &envelope,
        &statement,
        &stmt_bytes,
        Some(principal),
        AGENT_REQUEST_PREDICATE_TYPE,
    )
    .ok_or_else(|| "signed request signature failed".to_string())?;
    let predicate = statement
        .get("predicate")
        .and_then(Value::as_object)
        .ok_or_else(|| "signed request predicate invalid".to_string())?;
    let run_id = run_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let expected_subject = vec![json!({
        "name": "git:baseline",
        "digest": {"gitCommit": baseline_commit}
    })];
    let valid = verified.principal == principal
        && verified.keyid == keyid
        && statement.get("subject").and_then(Value::as_array) == Some(&expected_subject)
        && predicate.get("schemaVersion").and_then(Value::as_i64) == Some(1)
        && predicate.get("run") == Some(&json!({"id": run_id}))
        && predicate.get("taskSha256") == ev.payload.get("task_sha256")
        && predicate
            .get("requestedAt")
            .and_then(Value::as_str)
            .and_then(Timestamp::parse_iso)
            .is_some()
        && predicate.get("nonce").and_then(Value::as_str) == Some(nonce)
        && sha256_hex(&stmt_bytes) == statement_sha256;
    if !valid {
        return Err("signed request bindings invalid".to_string());
    }
    Ok(Some(V2RequesterIdentity {
        principal: principal.to_string(),
        keyid: keyid.to_string(),
        baseline_commit: baseline_commit.to_string(),
        statement_sha256: statement_sha256.to_string(),
        envelope_sha256: canonical_utf8_digest(&envelope, &[]),
    }))
}

fn collect_v2_test_result_evidence(
    target: &Path,
    producer_run_id: &str,
    final_tree: &str,
) -> Result<V2ApprovalEvidence, String> {
    if !is_hex40_or_64(final_tree) {
        return Err("run final tree fingerprint is invalid".to_string());
    }
    let root = target.join(".brigade").join("work").join("verify-runs");
    if !root.exists() {
        return Err("no verify receipts found".to_string());
    }
    if fs::symlink_metadata(&root)
        .map(|m| m.file_type().is_symlink() || !m.file_type().is_dir())
        .unwrap_or(true)
    {
        return Err("verify receipt root is not a regular directory".to_string());
    }
    let mut dirs: Vec<PathBuf> = fs::read_dir(&root)
        .map_err(|_| "verify-runs unreadable".to_string())?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    dirs.sort();

    let mut results = Vec::new();
    let mut baselines: BTreeSet<String> = BTreeSet::new();
    let mut patch_digests: BTreeSet<String> = BTreeSet::new();
    for dir in dirs {
        if fs::symlink_metadata(&dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
        {
            return Err("verify receipt directory must not be a symlink".to_string());
        }
        let receipt_path = dir.join("receipt.json");
        if !receipt_path.exists() {
            continue;
        }
        let raw =
            fs::read_to_string(&receipt_path).map_err(|_| "receipt unreadable".to_string())?;
        let Value::Object(receipt) =
            serde_json::from_str::<Value>(&raw).map_err(|_| "receipt invalid".to_string())?
        else {
            return Err("receipt not an object".to_string());
        };
        if receipt.get("producer_run_id").and_then(Value::as_str) != Some(producer_run_id) {
            continue;
        }
        let receipt_sha256 = snapshot_stored_receipt(&receipt)?;
        let tree_fp = receipt
            .get("tree_fingerprint")
            .and_then(Value::as_str)
            .filter(|s| is_hex40_or_64(s))
            .ok_or_else(|| "receipt tree fingerprint invalid".to_string())?;
        if tree_fp != final_tree {
            continue;
        }
        let verify_run_id = receipt
            .get("run_id")
            .and_then(Value::as_str)
            .filter(|s| is_valid_run_id(s))
            .ok_or_else(|| "receipt run_id invalid".to_string())?;
        let dir_name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if verify_run_id != dir_name {
            return Err("receipt run_id mismatch".to_string());
        }
        let baseline_commit = receipt
            .get("baseline_commit")
            .and_then(Value::as_str)
            .filter(|s| is_hex40_or_64(s))
            .ok_or_else(|| "receipt baseline_commit invalid".to_string())?;
        let patch_sha256 = receipt
            .get("changes_patch_sha256")
            .and_then(Value::as_str)
            .filter(|s| is_hex(s, 64))
            .ok_or_else(|| "receipt changes_patch_sha256 invalid".to_string())?;
        let patch_path = dir.join("changes.patch");
        if fs::symlink_metadata(&patch_path)
            .map(|m| m.file_type().is_symlink() || !m.file_type().is_file())
            .unwrap_or(true)
        {
            return Err("changes.patch missing".to_string());
        }
        let patch_bytes =
            fs::read(&patch_path).map_err(|_| "changes.patch unreadable".to_string())?;
        if sha256_hex(&patch_bytes) != patch_sha256 {
            return Err("changes.patch digest mismatch".to_string());
        }

        let att_path = dir.join("attestation.json");
        let att_raw =
            fs::read_to_string(&att_path).map_err(|_| "attestation unreadable".to_string())?;
        let Value::Object(envelope) = serde_json::from_str::<Value>(&att_raw)
            .map_err(|_| "attestation invalid".to_string())?
        else {
            return Err("attestation not an object".to_string());
        };
        let (statement, payload_bytes) = decode_dsse_statement(&envelope)
            .ok_or_else(|| "attestation payload invalid".to_string())?;
        let verified = verify_attestation_envelope(
            target,
            &envelope,
            &statement,
            &payload_bytes,
            None,
            IN_TOTO_TEST_RESULT_PREDICATE_TYPE,
        )
        .ok_or_else(|| "Test Result attestation failed verification".to_string())?;
        if !verify_test_result_rederivation(
            &receipt,
            &receipt_sha256,
            verify_run_id,
            &statement,
            &payload_bytes,
        ) {
            return Err(
                "Test Result attestation failed receipt re-derivation or run_id binding"
                    .to_string(),
            );
        }
        let predicate = statement
            .get("predicate")
            .and_then(Value::as_object)
            .ok_or_else(|| "Test Result predicate invalid".to_string())?;
        if predicate.get("result").and_then(Value::as_str) != Some("PASSED")
            || !is_valid_keyid(&verified.keyid)
        {
            return Err("Test Result is not PASSED".to_string());
        }
        results.push(V2TestResultEvidence {
            verify_run_id: verify_run_id.to_string(),
            payload_sha256: sha256_hex(&payload_bytes),
            envelope_sha256: canonical_utf8_digest(&envelope, &[]),
            profile: ATTESTATION_PROFILE.to_string(),
            signer_keyid: verified.keyid.clone(),
            producer_keyids: vec![verified.keyid],
        });
        baselines.insert(baseline_commit.to_string());
        patch_digests.insert(patch_sha256.to_string());
    }

    if results.is_empty() || baselines.len() != 1 || patch_digests.len() != 1 {
        return Err("matching verify receipts invalid or missing".to_string());
    }
    results.sort_by(|a, b| {
        a.payload_sha256
            .cmp(&b.payload_sha256)
            .then_with(|| a.verify_run_id.cmp(&b.verify_run_id))
    });
    let unique_payloads: BTreeSet<&str> =
        results.iter().map(|r| r.payload_sha256.as_str()).collect();
    if unique_payloads.len() != results.len() {
        return Err("duplicate Test Result payloads".to_string());
    }
    Ok(V2ApprovalEvidence {
        baseline_commit: baselines.into_iter().next(),
        changes_patch_sha256: patch_digests.into_iter().next(),
        test_results: results,
    })
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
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
    let key_base = if let Ok(env_path) = std::env::var("BRIGADE_ATTESTATION_KEY_FILE") {
        if !env_path.is_empty() {
            PathBuf::from(env_path)
        } else {
            target
                .join(".brigade")
                .join("attestation")
                .join("signing-key")
        }
    } else {
        target
            .join(".brigade")
            .join("attestation")
            .join("signing-key")
    };
    let pub_from_base = PathBuf::from(format!("{}.pub", key_base.display()));
    let candidate = if pub_from_base.is_file() {
        pub_from_base
    } else if key_base.is_file() {
        key_base
    } else {
        let legacy = target
            .join(".brigade")
            .join("attestation")
            .join("signing_key.pub");
        if legacy.is_file() {
            legacy
        } else {
            return None;
        }
    };
    let out = Command::new("ssh-keygen")
        .args(["-lf", &candidate.to_string_lossy()])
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
