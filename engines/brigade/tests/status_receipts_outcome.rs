//! Integration tests for `brigade status`, `brigade receipts`, and
//! `brigade outcome {doctor,capture,score}`.
//!
//! All tests run strictly offline against temporary target directories and
//! never touch real user homes, credentials, or archives.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use brigade_cli::EXIT_NOT_PORTED;
use brigade_cli::commands::receipts::{
    EVIDENCE_ADAPTER_SCHEMA, EVIDENCE_CURSOR_REL, EVIDENCE_CURSOR_SCHEMA,
    EVIDENCE_EXPORT_RESULT_SCHEMA,
};
use brigade_work::outcome::{AttributionSource, OutcomeRecord, append_records};
use brigade_work::workspace::Workspace;
use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade_with_env(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_brigade"));
    cmd.args(args);
    cmd.env_remove("BRIGADE_RECEIPT_SIGNING_KEY_FILE");
    cmd.env_remove("BRIGADE_EVIDENCE_BIN");
    cmd.env_remove("BRIGADE_CODE_GRAPH_BIN");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run brigade")
}

fn brigade(args: &[&str]) -> Output {
    brigade_with_env(args, &[])
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn sha256_hex(bytes: &[u8]) -> String {
    brigade_verify_engine::sha256_hex(bytes)
}

fn write_verify_receipt(
    target: &Path,
    run_id: &str,
    status: &str,
    started_at: &str,
    log_body: Option<&str>,
) -> std::path::PathBuf {
    let run_dir = target
        .join(".brigade")
        .join("work")
        .join("verify-runs")
        .join(run_id);
    fs::create_dir_all(&run_dir).unwrap();

    let mut logs = serde_json::Map::new();
    if let Some(body) = log_body {
        let log_path = run_dir.join("step-01.log");
        fs::write(&log_path, body).unwrap();
        logs.insert(
            "step-01.log".into(),
            Value::String(sha256_hex(body.as_bytes())),
        );
    }

    let base = json!({
        "commands": [{"command": "echo ok", "exit_code": 0, "status": status}],
        "completed_at": started_at,
        "run_id": run_id,
        "started_at": started_at,
        "status": status,
        "target": target.display().to_string(),
    });
    let canonical = brigade_memory::pyjson::dumps(&base, brigade_memory::pyjson::Style::Compact);
    let receipt_sha = sha256_hex(canonical.as_bytes());

    let mut obj = base.as_object().unwrap().clone();
    obj.insert(
        "digests".into(),
        json!({
            "algorithm": "sha256",
            "logs": Value::Object(logs),
            "receipt_sha256": receipt_sha,
        }),
    );

    let receipt_path = run_dir.join("receipt.json");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&Value::Object(obj)).unwrap(),
    )
    .unwrap();
    receipt_path
}

fn write_run_receipt(
    target: &Path,
    run_id: &str,
    status: &str,
    started_at: &str,
) -> std::path::PathBuf {
    let run_dir = target.join(".brigade").join("runs").join(run_id);
    fs::create_dir_all(&run_dir).unwrap();
    let receipt_path = run_dir.join("run.json");
    let payload = json!({
        "cwd": target.display().to_string(),
        "dry_run": false,
        "finished_at": started_at,
        "orchestrator": "claude",
        "read_only": false,
        "started_at": started_at,
        "status": status,
        "task": "verify c2 port",
    });
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&payload).unwrap(),
    )
    .unwrap();
    receipt_path
}

// ---------------------------------------------------------------------------
// `brigade status`
// ---------------------------------------------------------------------------

#[test]
fn status_text_and_json_on_temp_targets() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Unwired empty temp directory: read-only, exit 0, no files created.
    let out_json = brigade(&["status", "--target", target, "--json"]);
    assert_eq!(
        out_json.status.code(),
        Some(0),
        "stderr={}",
        stderr(&out_json)
    );
    let payload: Value = serde_json::from_str(&stdout(&out_json)).unwrap();
    assert_eq!(payload["update"], Value::Null);
    assert!(payload.get("work").is_none());
    let stations = payload["stations"].as_array().unwrap();
    assert_eq!(stations.len(), 11);
    let keys: Vec<&str> = stations
        .iter()
        .map(|s| s["station"].as_str().unwrap())
        .collect();
    assert_eq!(
        keys,
        vec![
            "core",
            "skills",
            "memory",
            "guard",
            "tokens",
            "search",
            "security",
            "pantry",
            "notifications",
            "evidence",
            "mcp",
        ]
    );
    // Read-only guarantee: directory remains empty.
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);

    // Wired target with `.brigade/config.json`: includes `work` summary and text output.
    fs::create_dir_all(tmp.path().join(".brigade")).unwrap();
    fs::write(
        tmp.path().join(".brigade").join("config.json"),
        r#"{"version": 1, "depth": "repo", "harnesses": ["claude"], "owner": "claude", "includes": [], "work": {}}"#,
    )
    .unwrap();

    let wired_json = brigade(&["status", "-t", target, "--json"]);
    assert_eq!(wired_json.status.code(), Some(0));
    let wired: Value = serde_json::from_str(&stdout(&wired_json)).unwrap();
    assert!(wired["work"].is_object());
    assert!(wired["work"]["mode"].is_string());

    let wired_text = brigade(&["status", "-t", target]);
    assert_eq!(wired_text.status.code(), Some(0));
    let text = stdout(&wired_text);
    assert!(text.contains("brigade status:"));
    assert!(text.contains("work mode:"));
    assert!(text.contains("core"));
    assert!(text.contains("memory"));
}

// ---------------------------------------------------------------------------
// `brigade receipts verify`
// ---------------------------------------------------------------------------

#[test]
fn receipts_verify_valid_tampered_missing_legacy_and_ledger() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Empty workspace -> exit 0, total 0.
    let empty = brigade(&["receipts", "verify", "--target", target, "--json"]);
    assert_eq!(empty.status.code(), Some(0));
    let empty_json: Value = serde_json::from_str(&stdout(&empty)).unwrap();
    assert_eq!(empty_json["summary"]["total"], 0);

    // Valid receipt + log -> exit 0.
    let receipt_path = write_verify_receipt(
        tmp.path(),
        "run-001",
        "completed",
        "2026-04-01T10:00:00Z",
        Some("all green\n"),
    );
    let ok = brigade(&["receipts", "verify", "--target", target, "--json"]);
    assert_eq!(ok.status.code(), Some(0), "stdout={}", stdout(&ok));
    let ok_json: Value = serde_json::from_str(&stdout(&ok)).unwrap();
    assert_eq!(ok_json["summary"]["ok"], 2);
    assert_eq!(ok_json["summary"]["mismatch"], 0);
    assert_eq!(ok_json["summary"]["missing"], 0);

    // Tamper log file -> MISMATCH, exit 1.
    let log_path = receipt_path.parent().unwrap().join("step-01.log");
    fs::write(&log_path, "tampered!\n").unwrap();
    let bad_log = brigade(&["receipts", "verify", "--target", target, "--json"]);
    assert_eq!(bad_log.status.code(), Some(1));
    let bad_log_json: Value = serde_json::from_str(&stdout(&bad_log)).unwrap();
    assert_eq!(bad_log_json["summary"]["mismatch"], 1);

    // Remove log file -> MISSING, exit 1.
    fs::remove_file(&log_path).unwrap();
    let missing_log = brigade(&["receipts", "verify", "--target", target]);
    assert_eq!(missing_log.status.code(), Some(1));
    assert!(stdout(&missing_log).contains("MISSING"));

    // Restore log, tamper receipt payload -> MISMATCH, exit 1.
    fs::write(&log_path, "all green\n").unwrap();
    let raw = fs::read_to_string(&receipt_path).unwrap();
    fs::write(&receipt_path, raw.replace("completed", "failed")).unwrap();
    let tampered_receipt = brigade(&["receipts", "verify", "--target", target, "--json"]);
    assert_eq!(tampered_receipt.status.code(), Some(1));
    let tampered_json: Value = serde_json::from_str(&stdout(&tampered_receipt)).unwrap();
    assert_eq!(tampered_json["summary"]["mismatch"], 1);

    // Legacy receipt (no digests) -> LEGACY (still exit 0 by itself).
    fs::remove_dir_all(tmp.path().join(".brigade")).unwrap();
    let legacy_dir = tmp
        .path()
        .join(".brigade")
        .join("work")
        .join("verify-runs")
        .join("run-legacy");
    fs::create_dir_all(&legacy_dir).unwrap();
    fs::write(legacy_dir.join("receipt.json"), r#"{"status":"completed"}"#).unwrap();
    let legacy = brigade(&["receipts", "verify", "--target", target, "--json"]);
    assert_eq!(legacy.status.code(), Some(0));
    let legacy_json: Value = serde_json::from_str(&stdout(&legacy)).unwrap();
    assert_eq!(legacy_json["summary"]["legacy"], 1);

    // Unported `--commit` -> exit 3.
    let commit = brigade(&["receipts", "verify", "--target", target, "--commit", "HEAD"]);
    assert_eq!(commit.status.code(), Some(i32::from(EXIT_NOT_PORTED)));

    // Missing target dir -> exit 2.
    let missing_dir = tmp.path().join("does-not-exist");
    let bad_target = brigade(&[
        "receipts",
        "verify",
        "--target",
        missing_dir.to_str().unwrap(),
    ]);
    assert_eq!(bad_target.status.code(), Some(2));
}

#[test]
fn receipts_verify_unsigned_fails_closed_when_local_key_present() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();
    write_verify_receipt(
        tmp.path(),
        "run-unsigned",
        "completed",
        "2026-04-01T10:00:00Z",
        None,
    );
    // Write a 32-byte hex signing key under `.brigade/receipt-signing-key`.
    let key_hex = "ab".repeat(32);
    fs::write(
        tmp.path().join(".brigade").join("receipt-signing-key"),
        format!("{key_hex}\n"),
    )
    .unwrap();

    let out = brigade(&["receipts", "verify", "--target", target, "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let payload: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(
        payload["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["status"] == "SIGNATURE-MISMATCH")
    );
}

// ---------------------------------------------------------------------------
// `brigade receipts export evidence`
// ---------------------------------------------------------------------------

#[test]
fn receipts_export_evidence_jsonl_ordering_cursor_and_idempotence() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    write_verify_receipt(
        tmp.path(),
        "run-older",
        "completed",
        "2026-04-01T08:00:00Z",
        Some("log1\n"),
    );
    write_run_receipt(tmp.path(), "run-newer", "ok", "2026-04-02T09:00:00Z");

    let out_file = tmp.path().join("export.jsonl");
    let out_str = out_file.to_str().unwrap();

    // First export with `--new-only --json`: exports both in descending timestamp order.
    let first = brigade(&[
        "receipts",
        "export",
        "evidence",
        "--target",
        target,
        "--out",
        out_str,
        "--new-only",
        "--json",
    ]);
    assert_eq!(first.status.code(), Some(0), "stderr={}", stderr(&first));
    let summary1: Value = serde_json::from_str(&stdout(&first)).unwrap();
    assert_eq!(summary1["schema"], EVIDENCE_EXPORT_RESULT_SCHEMA);
    assert_eq!(summary1["status"], "exported");
    assert_eq!(summary1["candidate_count"], 2);
    assert_eq!(summary1["exported_count"], 2);
    assert_eq!(summary1["skipped_count"], 0);
    assert_eq!(summary1["error_count"], 0);

    let jsonl = fs::read_to_string(&out_file).unwrap();
    let lines: Vec<Value> = jsonl
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["schema"], EVIDENCE_ADAPTER_SCHEMA);
    assert_eq!(lines[0]["item"]["external_id"], "brigade:run:run-newer");
    assert_eq!(
        lines[1]["item"]["external_id"],
        "brigade:work-verify:run-older"
    );

    // Cursor file written at the frozen compatibility path and schema.
    let cursor_path = tmp.path().join(EVIDENCE_CURSOR_REL);
    assert!(cursor_path.is_file());
    let cursor: Value = serde_json::from_str(&fs::read_to_string(&cursor_path).unwrap()).unwrap();
    assert_eq!(cursor["schema"], EVIDENCE_CURSOR_SCHEMA);
    assert_eq!(cursor["raw_hashes"].as_array().unwrap().len(), 2);

    // Second export with `--new-only`: idempotent `nothing-new`.
    let second = brigade(&[
        "receipts",
        "export",
        "evidence",
        "--target",
        target,
        "--out",
        out_str,
        "--new-only",
        "--json",
    ]);
    assert_eq!(second.status.code(), Some(0));
    let summary2: Value = serde_json::from_str(&stdout(&second)).unwrap();
    assert_eq!(summary2["status"], "nothing-new");
    assert_eq!(summary2["exported_count"], 0);
    assert_eq!(summary2["skipped_count"], 2);

    // `--limit 1` without `--new-only` exports only the newest record to stdout.
    let limited = brigade(&[
        "receipts", "export", "evidence", "--target", target, "--limit", "1",
    ]);
    assert_eq!(limited.status.code(), Some(0));
    let limited_out = stdout(&limited);
    let stdout_lines: Vec<&str> = limited_out.lines().collect();
    assert_eq!(stdout_lines.len(), 1);
    let rec: Value = serde_json::from_str(stdout_lines[0]).unwrap();
    assert_eq!(rec["item"]["external_id"], "brigade:run:run-newer");
}

#[test]
fn receipts_export_evidence_malformed_and_usage_errors_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Malformed receipt causes fail-closed exit 1 with status `failed`.
    let bad_dir = tmp
        .path()
        .join(".brigade")
        .join("work")
        .join("verify-runs")
        .join("run-corrupt");
    fs::create_dir_all(&bad_dir).unwrap();
    fs::write(bad_dir.join("receipt.json"), "{not-valid-json").unwrap();

    let out_file = tmp.path().join("out.jsonl");
    let failed = brigade(&[
        "receipts",
        "export",
        "evidence",
        "--target",
        target,
        "--out",
        out_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(failed.status.code(), Some(1));
    let summary: Value = serde_json::from_str(&stdout(&failed)).unwrap();
    assert_eq!(summary["status"], "failed");
    assert_eq!(summary["error_count"], 1);
    assert!(stderr(&failed).contains("warning: skipped malformed receipt"));

    // Usage errors -> exit 2.
    let neg_limit = brigade(&[
        "receipts", "export", "evidence", "--target", target, "--limit", "-1",
    ]);
    assert_eq!(neg_limit.status.code(), Some(2));

    let json_stdout = brigade(&[
        "receipts", "export", "evidence", "--target", target, "--json",
    ]);
    assert_eq!(json_stdout.status.code(), Some(2));

    // `--fleet` -> exit 3 (NotPorted).
    let fleet = brigade(&[
        "receipts",
        "export",
        "evidence",
        "--target",
        target,
        "--out",
        out_file.to_str().unwrap(),
        "--json",
        "--fleet",
    ]);
    assert_eq!(fleet.status.code(), Some(i32::from(EXIT_NOT_PORTED)));

    // `--import` with missing binary fails closed (exit 1) and does not advance cursor.
    fs::remove_dir_all(&bad_dir).unwrap();
    write_run_receipt(tmp.path(), "run-import", "ok", "2026-04-03T10:00:00Z");
    let import_fail = brigade_with_env(
        &[
            "receipts",
            "export",
            "evidence",
            "--target",
            target,
            "--out",
            out_file.to_str().unwrap(),
            "--new-only",
            "--import",
            "--json",
        ],
        &[("BRIGADE_EVIDENCE_BIN", "/nonexistent/brigade-evidence")],
    );
    assert_eq!(import_fail.status.code(), Some(1));
    assert!(!tmp.path().join(EVIDENCE_CURSOR_REL).exists());
}

// ---------------------------------------------------------------------------
// `brigade outcome {doctor,capture,score}`
// ---------------------------------------------------------------------------

#[test]
fn outcome_capture_score_and_doctor_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Empty score -> exit 0, empty list.
    let empty_score = brigade(&["outcome", "score", "--target", target, "--json"]);
    assert_eq!(empty_score.status.code(), Some(0));
    let es_json: Value = serde_json::from_str(&stdout(&empty_score)).unwrap();
    assert_eq!(es_json["scores"].as_array().unwrap().len(), 0);

    // Create skill file + verify & run receipts.
    let skill_dir = tmp
        .path()
        .join(".claude")
        .join("skills")
        .join("brigade-work");
    fs::create_dir_all(&skill_dir).unwrap();
    fs::write(skill_dir.join("SKILL.md"), "# brigade-work\n").unwrap();

    write_verify_receipt(
        tmp.path(),
        "v-001",
        "completed",
        "2026-04-01T10:00:00Z",
        Some("ok\n"),
    );
    write_verify_receipt(
        tmp.path(),
        "v-002",
        "failed",
        "2026-04-01T11:00:00Z",
        Some("fail\n"),
    );
    write_run_receipt(tmp.path(), "r-001", "ok", "2026-04-01T12:00:00Z");

    // Capture from v-001 (+1), v-002 (-1), and r-001 (+1).
    let cap1 = brigade(&[
        "outcome",
        "capture",
        "brigade-work",
        "--run-id",
        "v-001",
        "--task-id",
        "t-1",
        "--target",
        target,
        "--json",
    ]);
    assert_eq!(cap1.status.code(), Some(0), "stderr={}", stderr(&cap1));
    let c1: Value = serde_json::from_str(&stdout(&cap1)).unwrap();
    assert_eq!(c1["record"]["signal_value"], 1);
    assert_eq!(c1["record"]["source"], "verify");
    assert!(
        c1["record"]["content_fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );

    let cap2 = brigade(&[
        "outcome",
        "capture",
        "brigade-work",
        "--run-id",
        "v-002",
        "--task-id",
        "t-2",
        "--target",
        target,
    ]);
    assert_eq!(cap2.status.code(), Some(0), "stderr={}", stderr(&cap2));
    assert!(stdout(&cap2).contains("signal=-1"));

    let cap3 = brigade(&[
        "outcome",
        "capture",
        "brigade-work",
        "--run-receipt",
        "r-001",
        "--task-id",
        "t-3",
        "--target",
        target,
        "--json",
    ]);
    assert_eq!(cap3.status.code(), Some(0), "stderr={}", stderr(&cap3));
    let c3: Value = serde_json::from_str(&stdout(&cap3)).unwrap();
    assert_eq!(c3["record"]["signal_value"], 1);
    assert_eq!(c3["record"]["source"], "run");

    // Score `brigade-work`: 2 helped, 1 hurt -> positive Wilson lower bound.
    let scored = brigade(&[
        "outcome",
        "score",
        "brigade-work",
        "--target",
        target,
        "--json",
    ]);
    assert_eq!(scored.status.code(), Some(0));
    let sc: Value = serde_json::from_str(&stdout(&scored)).unwrap();
    let entries = sc["scores"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["artifact_id"], "brigade-work");
    assert_eq!(entries[0]["helped"], 2);
    assert_eq!(entries[0]["hurt"], 1);
    assert!(entries[0]["score"].as_f64().unwrap() > 0.2);

    // Doctor reports healthy receipts, healthy completed ledger, and reproducible projection.
    let doc = brigade(&["outcome", "doctor", "--target", target, "--json"]);
    assert_eq!(doc.status.code(), Some(0));
    let doc_json: Value = serde_json::from_str(&stdout(&doc)).unwrap();
    assert_eq!(doc_json["completed_ledger"]["status"], "ok");
    assert_eq!(doc_json["status_projection"]["reproducible"], true);
    assert_eq!(doc_json["summary"]["mismatch"], 0);
}

#[test]
fn outcome_capture_error_and_unported_cases() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // `auto` -> NotPorted (exit 3).
    let auto = brigade(&["outcome", "capture", "auto", "--target", target]);
    assert_eq!(auto.status.code(), Some(i32::from(EXIT_NOT_PORTED)));

    // Conflicting `--run-id` and `--run-receipt` -> exit 1.
    let conflict = brigade(&[
        "outcome",
        "capture",
        "my-skill",
        "--run-id",
        "v1",
        "--run-receipt",
        "r1",
        "--target",
        target,
    ]);
    assert_eq!(conflict.status.code(), Some(1));

    // Path traversal in `--run-id` -> exit 1.
    let traversal = brigade(&[
        "outcome",
        "capture",
        "my-skill",
        "--run-id",
        "../escape",
        "--target",
        target,
    ]);
    assert_eq!(traversal.status.code(), Some(1));

    // Missing receipts -> exit 1.
    let missing = brigade(&["outcome", "capture", "my-skill", "--target", target]);
    assert_eq!(missing.status.code(), Some(1));

    // Control char in artifact_id -> exit 1.
    let ctrl = brigade(&["outcome", "capture", "bad\nid", "--target", target]);
    assert_eq!(ctrl.status.code(), Some(1));
}

#[test]
fn outcome_doctor_detects_corrupt_ledger_and_projection_drift() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Write valid chained ledger, then corrupt it.
    let ws = Workspace::open(tmp.path()).unwrap();
    append_records(
        &ws,
        &[OutcomeRecord {
            artifact_id: "card-a".into(),
            artifact_kind: "card".into(),
            task_id: "t1".into(),
            source: "verify".into(),
            signal_value: 1,
            evidence_ref: "ev-1".into(),
            ts: "2026-04-01T00:00:00Z".into(),
            attribution_source: AttributionSource::CallerTyped,
            ..OutcomeRecord::default()
        }],
    )
    .unwrap();
    let records_path = ws.outcome_records_path();
    let tampered = fs::read_to_string(&records_path)
        .unwrap()
        .replace("card-a", "card-tampered");
    fs::write(&records_path, tampered).unwrap();

    // Create decision receipt + drifting status.json + 1 malformed decision receipt.
    let outcome_dir = tmp.path().join("memory").join("outcome");
    let decisions_dir = outcome_dir.join("decisions");
    fs::create_dir_all(&decisions_dir).unwrap();
    fs::write(
        decisions_dir.join("001.json"),
        r#"{"artifact_id":"card-a","new_status":"promoted","created_at":"2026-04-01T00:00:00Z"}"#,
    )
    .unwrap();
    fs::write(decisions_dir.join("002-bad.json"), "{broken").unwrap();
    fs::write(
        outcome_dir.join("status.json"),
        r#"{"artifacts":{"card-a":{"status":"active","last_action_ts":"2026-04-01T00:00:00Z"}}}"#,
    )
    .unwrap();

    let doc = brigade(&["outcome", "doctor", "--target", target, "--json"]);
    assert_eq!(doc.status.code(), Some(0));
    let payload: Value = serde_json::from_str(&stdout(&doc)).unwrap();
    assert_eq!(payload["completed_ledger"]["status"], "corrupt");
    assert_eq!(payload["completed_ledger"]["kind"], "digest_mismatch");
    assert_eq!(payload["status_projection"]["reproducible"], false);
    assert_eq!(payload["status_projection"]["drift_count"], 1);
    assert_eq!(payload["status_projection"]["skipped_receipts"], 1);

    let doc_text = brigade(&["outcome", "doctor", "--target", target]);
    assert_eq!(doc_text.status.code(), Some(0));
    let txt = stdout(&doc_text);
    assert!(txt.contains("completed ledger: CORRUPT"));
    assert!(txt.contains("status projection: DRIFT"));
}

#[test]
fn cli_help_exposes_c2_commands() {
    for args in [
        &["status", "--help"][..],
        &["receipts", "--help"],
        &["receipts", "verify", "--help"],
        &["receipts", "export", "evidence", "--help"],
        &["outcome", "doctor", "--help"],
        &["outcome", "capture", "--help"],
        &["outcome", "score", "--help"],
    ] {
        let out = brigade(args);
        assert!(out.status.success(), "{args:?}: {}", stderr(&out));
    }
}
