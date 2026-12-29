//! V2b end-to-end tests: Phase 3B changed-line coverage wired into
//! `brigade-verify gate run` reports and receipts (shadow mode default,
//! opt-in `--enforce-changed-lines`, waivers, threshold overrides, stdin diff,
//! fail-closed invalid-input handling before command execution, CAS-served
//! coverage union, and unchanged defaults when no diff is supplied).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use brigade_verify_engine::receipt_index::ReceiptIndex;
use brigade_verify_engine::{
    CHANGED_LINES_POLICY_SCHEMA, CHANGED_LINES_SCHEMA, ChangedLinesStatus, GateReport,
};
use serde_json::{Value, json};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_brigade-verify"))
}

fn python_exe() -> Option<String> {
    for candidate in ["python3", "python"] {
        let Ok(out) = Command::new(candidate)
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
        else {
            continue;
        };
        if out.status.success() {
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(path);
            }
        }
    }
    None
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, text).unwrap();
}

fn run(args: &[String]) -> Output {
    Command::new(binary()).args(args).output().unwrap()
}

fn run_stdin(args: &[String], stdin: &[u8]) -> Output {
    let mut child = Command::new(binary())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}); status={:?}; stderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

// src/app.py gains executable lines 10, 11, 12 plus a comment at 13;
// engines/gen/out.rs gains executable lines 1 and 2; old.py is deleted.
const DIFF: &str = concat!(
    "diff --git a/src/app.py b/src/app.py\n",
    "index 1111111..2222222 100644\n",
    "--- a/src/app.py\n",
    "+++ b/src/app.py\n",
    "@@ -10 +10,4 @@ def run():\n",
    "-    return 0\n",
    "+    a = 1\n",
    "+    b = 2\n",
    "+    return a + b\n",
    "+    # done\n",
    "diff --git a/engines/gen/out.rs b/engines/gen/out.rs\n",
    "new file mode 100644\n",
    "--- /dev/null\n",
    "+++ b/engines/gen/out.rs\n",
    "@@ -0,0 +1,2 @@\n",
    "+pub fn gen() {}\n",
    "+pub fn more() {}\n",
    "diff --git a/old.py b/old.py\n",
    "deleted file mode 100644\n",
    "--- a/old.py\n",
    "+++ /dev/null\n",
    "@@ -1 +0,0 @@\n",
    "-x = 1\n",
);

const SINGLE_FILE_DIFF: &str = concat!(
    "diff --git a/src/app.py b/src/app.py\n",
    "index 1111111..2222222 100644\n",
    "--- a/src/app.py\n",
    "+++ b/src/app.py\n",
    "@@ -10 +10,4 @@ def run():\n",
    "-    return 0\n",
    "+    a = 1\n",
    "+    b = 2\n",
    "+    return a + b\n",
    "+    # done\n",
);

const EMIT_SCRIPT: &str = r#"
import pathlib, sys
out = pathlib.Path(sys.argv[1])
payload = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
out.write_text(payload, encoding="utf-8")
"#;

#[test]
fn no_diff_preserves_existing_gate_report_and_receipt_compatibility() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let helper = tmp.path().join("emit.py");
    let events_src = tmp.path().join("events.jsonl");
    let plan_path = tmp.path().join("plan.json");
    let db_path = tmp.path().join("receipts.db");
    write(&helper, EMIT_SCRIPT);
    write(
        &events_src,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::t\",\"duration_s\":0.1,\"retry\":0,\"covered\":[[\"src/app.py\",10,12]]}\n",
    );
    write(
        &plan_path,
        &json!({
            "changed_files": ["src/app.py"],
            "selected": ["tests/test_app.py::t"],
            "source_counts": {"dynamic": 1},
        })
        .to_string(),
    );
    let cmd_spec = json!({
        "id": "pytest",
        "argv": [py, helper.to_string_lossy(), "{events}", events_src.to_string_lossy()],
        "nodeids": ["tests/test_app.py::t"],
    })
    .to_string();

    let out = run(&[
        "gate".into(),
        "run".into(),
        "--plan".into(),
        plan_path.to_string_lossy().into_owned(),
        "--root".into(),
        repo.to_string_lossy().into_owned(),
        "--command-json".into(),
        cmd_spec,
        "--db".into(),
        db_path.to_string_lossy().into_owned(),
        "--id".into(),
        "gate-no-diff".into(),
        "--head".into(),
        "abc123".into(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = json(&out);
    assert_eq!(report["verdict"], "pass");
    assert!(
        report.get("changed_lines").is_none(),
        "changed_lines must be omitted when no diff is supplied"
    );

    // Receipt payload also omits changed_lines and deserializes into GateReport.
    let index = ReceiptIndex::open_read_only(&db_path).unwrap();
    let receipt = index.get("gate-no-diff").unwrap().expect("stored receipt");
    assert_eq!(receipt.status, "gate_pass");
    let raw_payload: Value = serde_json::from_str(&receipt.payload_json).unwrap();
    assert!(raw_payload.get("changed_lines").is_none());
    let decoded: GateReport = serde_json::from_str(&receipt.payload_json).unwrap();
    assert!(decoded.changed_lines.is_none());
}

#[test]
fn covered_changed_lines_attach_to_report_and_receipt_and_support_stdin() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let helper = tmp.path().join("emit.py");
    let shard0 = tmp.path().join("shard0.jsonl");
    let shard1 = tmp.path().join("shard1.jsonl");
    let diff_path = tmp.path().join("change.diff");
    let plan_path = tmp.path().join("plan.json");
    let db_path = tmp.path().join("receipts.db");
    write(&helper, EMIT_SCRIPT);
    write(
        &shard0,
        concat!(
            "{\"event\":\"fail\",\"nodeid\":\"tests/test_app.py::t\",\"duration_s\":0.1,\"retry\":0,\"covered\":[[\"src/app.py\",10,10]]}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::t\",\"duration_s\":0.1,\"retry\":1,\"covered\":[[\"src/app.py\",10,11]]}\n",
        ),
    );
    write(
        &shard1,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::u\",\"duration_s\":0.1,\"retry\":0,\"covered\":[[\"src/app.py\",11,12]]}\n",
    );
    write(&diff_path, SINGLE_FILE_DIFF);
    write(
        &plan_path,
        &json!({
            "changed_files": ["src/app.py"],
            "selected": ["tests/test_app.py::t", "tests/test_app.py::u"],
            "source_counts": {"dynamic": 2},
        })
        .to_string(),
    );
    let cmd0 = json!({
        "id": "shard-0",
        "argv": [&py, helper.to_string_lossy(), "{events}", shard0.to_string_lossy()],
        "nodeids": ["tests/test_app.py::t"],
    })
    .to_string();
    let cmd1 = json!({
        "id": "shard-1",
        "argv": [&py, helper.to_string_lossy(), "{events}", shard1.to_string_lossy()],
        "nodeids": ["tests/test_app.py::u"],
    })
    .to_string();

    let out = run(&[
        "gate".into(),
        "run".into(),
        "--plan".into(),
        plan_path.to_string_lossy().into_owned(),
        "--root".into(),
        repo.to_string_lossy().into_owned(),
        "--command-json".into(),
        cmd0.clone(),
        "--command-json".into(),
        cmd1.clone(),
        "--changed-lines-diff".into(),
        diff_path.to_string_lossy().into_owned(),
        "--changed-lines-base".into(),
        "base111".into(),
        "--db".into(),
        db_path.to_string_lossy().into_owned(),
        "--id".into(),
        "gate-covered".into(),
        "--head".into(),
        "head222".into(),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = json(&out);
    assert_eq!(report["verdict"], "pass");
    let cl = &report["changed_lines"];
    assert_eq!(cl["schema"], CHANGED_LINES_SCHEMA);
    assert_eq!(cl["mode"], "shadow");
    assert_eq!(cl["status"], "pass");
    assert_eq!(cl["gated"]["executable_lines"], 3);
    assert_eq!(cl["gated"]["covered_lines"], 3);
    assert_eq!(cl["gated"]["rate_bps"], 10_000);
    assert_eq!(cl["coverage"]["event_streams"], 2);
    assert_eq!(cl["diff"]["base"], "base111");
    assert_eq!(cl["diff"]["head"], "head222");
    assert_eq!(cl["diff"]["sha256"].as_str().unwrap().len(), 64);

    // Receipt persists the exact changed_lines report and round-trips into GateReport.
    let index = ReceiptIndex::open_read_only(&db_path).unwrap();
    let receipt = index.get("gate-covered").unwrap().expect("stored receipt");
    assert_eq!(receipt.status, "gate_pass");
    let decoded: GateReport = serde_json::from_str(&receipt.payload_json).unwrap();
    let decoded_cl = decoded.changed_lines.expect("changed_lines in receipt");
    assert_eq!(decoded_cl.status, ChangedLinesStatus::Pass);
    assert_eq!(decoded_cl.gated.rate_bps, Some(10_000));
    assert_eq!(decoded_cl.diff.unwrap().head.as_deref(), Some("head222"));

    // Stdin diff produces the same changed_lines report.
    let stdin_out = run_stdin(
        &[
            "gate".into(),
            "run".into(),
            "--plan".into(),
            plan_path.to_string_lossy().into_owned(),
            "--root".into(),
            repo.to_string_lossy().into_owned(),
            "--command-json".into(),
            cmd0,
            "--command-json".into(),
            cmd1,
            "--changed-lines-diff".into(),
            "-".into(),
            "--changed-lines-base".into(),
            "base111".into(),
            "--changed-lines-head".into(),
            "head222".into(),
        ],
        SINGLE_FILE_DIFF.as_bytes(),
    );
    assert_eq!(stdin_out.status.code(), Some(0));
    assert_eq!(json(&stdin_out)["changed_lines"], *cl);
}

#[test]
fn uncovered_changed_lines_shadow_vs_enforced_and_waivers() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let helper = tmp.path().join("emit.py");
    let events_src = tmp.path().join("events.jsonl");
    let diff_path = tmp.path().join("change.diff");
    let empty_diff_path = tmp.path().join("empty.diff");
    let partial_policy_path = tmp.path().join("partial-policy.json");
    let all_waived_policy_path = tmp.path().join("all-waived-policy.json");
    let plan_path = tmp.path().join("plan.json");
    let db_path = tmp.path().join("receipts.db");
    write(&helper, EMIT_SCRIPT);
    // Covers src/app.py lines 10..=12 (3 of 5 executable lines across src/app.py + engines/gen/out.rs = 6000 bps).
    write(
        &events_src,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::t\",\"duration_s\":0.1,\"retry\":0,\"covered\":[[\"src/app.py\",10,12]]}\n",
    );
    write(&diff_path, DIFF);
    write(&empty_diff_path, "");
    write(
        &partial_policy_path,
        &format!(
            "{{\"schema\":\"{CHANGED_LINES_POLICY_SCHEMA}\",\"waivers\":[{{\"prefix\":\"engines/gen/\",\"reason\":\"generated code\"}}]}}"
        ),
    );
    write(
        &all_waived_policy_path,
        &format!(
            "{{\"schema\":\"{CHANGED_LINES_POLICY_SCHEMA}\",\"waivers\":[{{\"prefix\":\"engines/gen/\",\"reason\":\"generated\"}},{{\"path\":\"src/app.py\",\"reason\":\"legacy\"}}]}}"
        ),
    );
    write(
        &plan_path,
        &json!({
            "changed_files": ["src/app.py", "engines/gen/out.rs"],
            "selected": ["tests/test_app.py::t"],
            "source_counts": {"dynamic": 1},
        })
        .to_string(),
    );
    let cmd_spec = json!({
        "id": "pytest",
        "argv": [&py, helper.to_string_lossy(), "{events}", events_src.to_string_lossy()],
        "nodeids": ["tests/test_app.py::t"],
    })
    .to_string();

    // 1. Default shadow mode: below_threshold is recorded, gate still passes (exit 0).
    let shadow_out = run(&[
        "gate".into(),
        "run".into(),
        "--plan".into(),
        plan_path.to_string_lossy().into_owned(),
        "--root".into(),
        repo.to_string_lossy().into_owned(),
        "--command-json".into(),
        cmd_spec.clone(),
        "--changed-lines-diff".into(),
        diff_path.to_string_lossy().into_owned(),
        "--db".into(),
        db_path.to_string_lossy().into_owned(),
        "--id".into(),
        "gate-shadow-uncovered".into(),
        "--head".into(),
        "head-1".into(),
    ]);
    assert_eq!(shadow_out.status.code(), Some(0));
    let shadow_report = json(&shadow_out);
    assert_eq!(shadow_report["verdict"], "pass");
    assert_eq!(shadow_report["changed_lines"]["mode"], "shadow");
    assert_eq!(shadow_report["changed_lines"]["status"], "below_threshold");
    assert_eq!(shadow_report["changed_lines"]["gated"]["rate_bps"], 6000);

    // 2. Enforced mode without waiver: below_threshold fails the gate (exit 4) and writes gate_fail receipt.
    let enforced_out = run(&[
        "gate".into(),
        "run".into(),
        "--plan".into(),
        plan_path.to_string_lossy().into_owned(),
        "--root".into(),
        repo.to_string_lossy().into_owned(),
        "--command-json".into(),
        cmd_spec.clone(),
        "--changed-lines-diff".into(),
        diff_path.to_string_lossy().into_owned(),
        "--enforce-changed-lines".into(),
        "--db".into(),
        db_path.to_string_lossy().into_owned(),
        "--id".into(),
        "gate-enforced-fail".into(),
        "--head".into(),
        "head-1".into(),
    ]);
    assert_eq!(enforced_out.status.code(), Some(4));
    let enforced_report = json(&enforced_out);
    assert_eq!(enforced_report["verdict"], "fail");
    assert_eq!(enforced_report["changed_lines"]["mode"], "gate");
    assert_eq!(
        enforced_report["changed_lines"]["status"],
        "below_threshold"
    );
    assert!(
        enforced_report["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "changed_lines_below_threshold:rate_bps=6000:threshold_bps=8000")
    );
    let index = ReceiptIndex::open_read_only(&db_path).unwrap();
    assert_eq!(
        index
            .get("gate-enforced-fail")
            .unwrap()
            .expect("receipt")
            .status,
        "gate_fail"
    );

    // 3. Enforced mode with threshold override at 6000 bps: passes.
    let override_out = run(&[
        "gate".into(),
        "run".into(),
        "--plan".into(),
        plan_path.to_string_lossy().into_owned(),
        "--root".into(),
        repo.to_string_lossy().into_owned(),
        "--command-json".into(),
        cmd_spec.clone(),
        "--changed-lines-diff".into(),
        diff_path.to_string_lossy().into_owned(),
        "--changed-lines-threshold-bps".into(),
        "6000".into(),
        "--enforce-changed-lines".into(),
    ]);
    assert_eq!(override_out.status.code(), Some(0));
    let override_report = json(&override_out);
    assert_eq!(override_report["verdict"], "pass");
    assert_eq!(override_report["changed_lines"]["threshold_source"], "cli");
    assert_eq!(override_report["changed_lines"]["status"], "pass");

    // 4. Enforced mode with waiver on engines/gen/: gated passes (10000 bps), waived lines stay visible.
    let waived_out = run(&[
        "gate".into(),
        "run".into(),
        "--plan".into(),
        plan_path.to_string_lossy().into_owned(),
        "--root".into(),
        repo.to_string_lossy().into_owned(),
        "--command-json".into(),
        cmd_spec.clone(),
        "--changed-lines-diff".into(),
        diff_path.to_string_lossy().into_owned(),
        "--changed-lines-policy".into(),
        partial_policy_path.to_string_lossy().into_owned(),
        "--enforce-changed-lines".into(),
    ]);
    assert_eq!(waived_out.status.code(), Some(0));
    let waived_report = json(&waived_out);
    assert_eq!(waived_report["verdict"], "pass");
    assert_eq!(waived_report["changed_lines"]["mode"], "gate");
    assert_eq!(waived_report["changed_lines"]["status"], "pass");
    assert_eq!(waived_report["changed_lines"]["gated"]["rate_bps"], 10_000);
    assert_eq!(
        waived_report["changed_lines"]["all_measured"]["uncovered_lines"],
        2
    );
    assert_eq!(
        waived_report["changed_lines"]["policy"]["authority"],
        "caller_supplied"
    );
    assert_eq!(waived_report["changed_lines"]["policy"]["waivers"], 1);
    let gen_file = waived_report["changed_lines"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == "engines/gen/out.rs")
        .expect("waived file kept in report");
    assert_eq!(gen_file["uncovered_lines"], json!([1, 2]));
    assert_eq!(gen_file["waiver"]["pattern"], "engines/gen/");

    // 5. Enforced mode with all_waived and no_changed_lines: both pass without failing the gate.
    let all_waived_out = run(&[
        "gate".into(),
        "run".into(),
        "--plan".into(),
        plan_path.to_string_lossy().into_owned(),
        "--root".into(),
        repo.to_string_lossy().into_owned(),
        "--command-json".into(),
        cmd_spec.clone(),
        "--changed-lines-diff".into(),
        diff_path.to_string_lossy().into_owned(),
        "--changed-lines-policy".into(),
        all_waived_policy_path.to_string_lossy().into_owned(),
        "--enforce-changed-lines".into(),
    ]);
    assert_eq!(all_waived_out.status.code(), Some(0));
    let all_waived_report = json(&all_waived_out);
    assert_eq!(all_waived_report["changed_lines"]["mode"], "gate");
    assert_eq!(all_waived_report["changed_lines"]["status"], "all_waived");

    let empty_out = run(&[
        "gate".into(),
        "run".into(),
        "--plan".into(),
        plan_path.to_string_lossy().into_owned(),
        "--root".into(),
        repo.to_string_lossy().into_owned(),
        "--command-json".into(),
        cmd_spec,
        "--changed-lines-diff".into(),
        empty_diff_path.to_string_lossy().into_owned(),
        "--enforce-changed-lines".into(),
    ]);
    assert_eq!(empty_out.status.code(), Some(0));
    let empty_report = json(&empty_out);
    assert_eq!(empty_report["changed_lines"]["mode"], "gate");
    assert_eq!(empty_report["changed_lines"]["status"], "no_changed_lines");
}

#[test]
fn invalid_changed_lines_inputs_fail_closed_before_running_commands() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let marker = tmp.path().join("should-not-exist.txt");
    let diff_path = tmp.path().join("good.diff");
    let bad_diff_path = tmp.path().join("bad.diff");
    let bad_policy_glob = tmp.path().join("bad-policy-glob.json");
    let bad_policy_schema = tmp.path().join("bad-policy-schema.json");
    let bad_policy_unknown = tmp.path().join("bad-policy-unknown.json");
    let plan_path = tmp.path().join("plan.json");

    write(&diff_path, SINGLE_FILE_DIFF);
    write(
        &bad_diff_path,
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1,3 @@\n-a\n+b\n",
    );
    write(
        &bad_policy_glob,
        &format!(
            "{{\"schema\":\"{CHANGED_LINES_POLICY_SCHEMA}\",\"waivers\":[{{\"path\":\"src/*.py\",\"reason\":\"glob\"}}]}}"
        ),
    );
    write(&bad_policy_schema, "{\"schema\":\"wrong.v1\"}");
    write(
        &bad_policy_unknown,
        &format!("{{\"schema\":\"{CHANGED_LINES_POLICY_SCHEMA}\",\"extra\":true}}"),
    );
    write(
        &plan_path,
        &json!({
            "changed_files": ["src/app.py"],
            "selected": ["tests/test_app.py::t"],
            "source_counts": {"dynamic": 1},
        })
        .to_string(),
    );

    let cmd_spec = json!({
        "id": "marker-writer",
        "argv": [
            &py,
            "-c",
            "import pathlib, sys; pathlib.Path(sys.argv[1]).write_text('ran')",
            marker.to_string_lossy(),
        ],
    })
    .to_string();

    let base_args = || -> Vec<String> {
        vec![
            "gate".into(),
            "run".into(),
            "--plan".into(),
            plan_path.to_string_lossy().into_owned(),
            "--root".into(),
            repo.to_string_lossy().into_owned(),
            "--command-json".into(),
            cmd_spec.clone(),
        ]
    };

    let missing_diff = tmp.path().join("does-not-exist.diff");
    let cases: Vec<(&str, Vec<String>)> = vec![
        (
            "malformed diff",
            vec![
                "--changed-lines-diff".into(),
                bad_diff_path.to_string_lossy().into_owned(),
            ],
        ),
        (
            "missing diff file",
            vec![
                "--changed-lines-diff".into(),
                missing_diff.to_string_lossy().into_owned(),
            ],
        ),
        (
            "glob waiver policy",
            vec![
                "--changed-lines-diff".into(),
                diff_path.to_string_lossy().into_owned(),
                "--changed-lines-policy".into(),
                bad_policy_glob.to_string_lossy().into_owned(),
            ],
        ),
        (
            "wrong policy schema",
            vec![
                "--changed-lines-diff".into(),
                diff_path.to_string_lossy().into_owned(),
                "--changed-lines-policy".into(),
                bad_policy_schema.to_string_lossy().into_owned(),
            ],
        ),
        (
            "unknown policy field",
            vec![
                "--changed-lines-diff".into(),
                diff_path.to_string_lossy().into_owned(),
                "--changed-lines-policy".into(),
                bad_policy_unknown.to_string_lossy().into_owned(),
            ],
        ),
        (
            "threshold out of range",
            vec![
                "--changed-lines-diff".into(),
                diff_path.to_string_lossy().into_owned(),
                "--changed-lines-threshold-bps".into(),
                "10001".into(),
            ],
        ),
        (
            "policy without diff",
            vec![
                "--changed-lines-policy".into(),
                bad_policy_glob.to_string_lossy().into_owned(),
            ],
        ),
        (
            "threshold without diff",
            vec!["--changed-lines-threshold-bps".into(), "8000".into()],
        ),
        (
            "enforce without diff",
            vec!["--enforce-changed-lines".into()],
        ),
        (
            "base label without diff",
            vec!["--changed-lines-base".into(), "abc".into()],
        ),
        (
            "head label without diff",
            vec!["--changed-lines-head".into(), "def".into()],
        ),
        (
            "double stdin diff and env-file",
            vec![
                "--changed-lines-diff".into(),
                "-".into(),
                "--env-file".into(),
                "-".into(),
            ],
        ),
    ];

    for (label, extra) in cases {
        let mut args = base_args();
        args.extend(extra);
        let out = run(&args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "case {label} should fail with exit 1; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "case {label} must not print a report"
        );
        assert!(
            !marker.exists(),
            "case {label} must fail closed before executing commands"
        );
    }
}

#[test]
fn cas_served_command_contributes_covered_ranges_to_changed_lines() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();

    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.email", "test@example.com"]);
    git(&repo, &["config", "user.name", "Test"]);
    write(
        &repo.join("verify/required-check.json"),
        &json!({
            "schema": "brigade.verify_required_check.v1",
            "argv_prefix": [&py],
            "needs_arguments": false,
            "needs_passed_tests": false,
        })
        .to_string(),
    );
    write(&repo.join("src/app.py"), "def run():\n    return 0\n");
    write(
        &repo.join("tests/test_app.py"),
        "def test_ok():\n    assert True\n",
    );
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "base"]);
    let base_sha = git(&repo, &["rev-parse", "HEAD"]);
    git(
        &repo,
        &["update-ref", "refs/remotes/origin/main", &base_sha],
    );

    let helper = tmp.path().join("emit.py");
    let events_src = tmp.path().join("events.jsonl");
    let diff_path = tmp.path().join("change.diff");
    let plan_path = tmp.path().join("plan.json");
    let cas_db = tmp.path().join("cas.db");
    write(&helper, EMIT_SCRIPT);
    write(
        &events_src,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::test_ok\",\"duration_s\":0.1,\"retry\":0,\"touched\":[\"src/app.py\"],\"covered\":[[\"src/app.py\",10,12]]}\n",
    );
    write(&diff_path, SINGLE_FILE_DIFF);
    write(
        &plan_path,
        &json!({
            "changed_files": ["src/app.py"],
            "selected": ["tests/test_app.py::test_ok"],
            "source_counts": {"dynamic": 1},
        })
        .to_string(),
    );
    let cmd_spec = json!({
        "id": "pytest",
        "argv": [&py, helper.to_string_lossy(), "{events}", events_src.to_string_lossy()],
        "nodeids": ["tests/test_app.py::test_ok"],
    })
    .to_string();

    // First run populates local CAS.
    let write_out = run(&[
        "gate".into(),
        "run".into(),
        "--plan".into(),
        plan_path.to_string_lossy().into_owned(),
        "--root".into(),
        repo.to_string_lossy().into_owned(),
        "--command-json".into(),
        cmd_spec.clone(),
        "--hermetic".into(),
        "--default-ref".into(),
        "refs/remotes/origin/main".into(),
        "--require-base-pinned".into(),
        "--cas-db".into(),
        cas_db.to_string_lossy().into_owned(),
        "--cas-write".into(),
    ]);
    assert_eq!(
        write_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&write_out.stderr)
    );
    assert_eq!(
        json(&write_out)["cas"]["written"].as_array().unwrap().len(),
        1
    );

    // Second run serves from CAS and enforces changed-line coverage using the cached covered ranges.
    let serve_out = run(&[
        "gate".into(),
        "run".into(),
        "--plan".into(),
        plan_path.to_string_lossy().into_owned(),
        "--root".into(),
        repo.to_string_lossy().into_owned(),
        "--command-json".into(),
        cmd_spec,
        "--hermetic".into(),
        "--default-ref".into(),
        "refs/remotes/origin/main".into(),
        "--require-base-pinned".into(),
        "--cas-db".into(),
        cas_db.to_string_lossy().into_owned(),
        "--cas-serve".into(),
        "--changed-lines-diff".into(),
        diff_path.to_string_lossy().into_owned(),
        "--enforce-changed-lines".into(),
    ]);
    assert_eq!(
        serve_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&serve_out.stderr)
    );
    let served_report = json(&serve_out);
    assert_eq!(served_report["verdict"], "pass");
    assert_eq!(served_report["commands"][0]["cas_hit"], true);
    assert_eq!(served_report["changed_lines"]["mode"], "gate");
    assert_eq!(served_report["changed_lines"]["status"], "pass");
    assert_eq!(served_report["changed_lines"]["gated"]["rate_bps"], 10_000);
    assert_eq!(
        served_report["changed_lines"]["coverage"]["event_streams"],
        1
    );
}
