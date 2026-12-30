//! V2c end-to-end tests: Phase 3B changed-line coverage wired into
//! `work_gate::work_run` and `brigade-verify gate work run`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use brigade_verify_engine::{
    BLOOD_POLICY_PATH, BLOOD_POLICY_SCHEMA, BloodPolicyMode, CHANGED_LINES_POLICY_SCHEMA,
    CHANGED_LINES_SCHEMA, ChangedLinesStatus, GateChangedLinesConfig, WorkCommand, WorkRunReport,
    WorkRunRequest, work_run,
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

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(root: &Path) -> String {
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "test@example.invalid"]);
    git(root, &["config", "user.name", "Verify Test"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    write(&root.join("README.md"), "hi\n");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "base"]);
    let head = git(root, &["rev-parse", "HEAD"]);
    git(root, &["remote", "add", "origin", root.to_str().unwrap()]);
    git(root, &["update-ref", "refs/remotes/origin/main", &head]);
    head
}

// src/app.py gains executable lines 10, 11, 12 plus a comment at 13;
// engines/gen/out.rs gains executable lines 1 and 2.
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

fn emit_command(py: &str, emit_py: &Path, payload: &Path) -> WorkCommand {
    let argv = vec![
        py.to_string(),
        emit_py.display().to_string(),
        "{events}".to_string(),
        payload.display().to_string(),
    ];
    WorkCommand {
        display: argv.join(" "),
        argv,
        env: BTreeMap::new(),
        nodeids: Vec::new(),
    }
}

#[test]
fn work_run_default_without_changed_lines_omits_field_and_preserves_legacy_json() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    init_repo(tmp.path());

    // Legacy JSON request without changed_lines must deserialize cleanly.
    let legacy_json = json!({
        "root": tmp.path(),
        "commands": [{
            "display": format!("{py} -c \"print('ok')\""),
            "argv": [py, "-c", "print('ok')"],
            "env": {},
            "nodeids": []
        }],
        "timeout_s": 30
    });
    let req: WorkRunRequest = serde_json::from_value(legacy_json).unwrap();
    assert!(req.changed_lines.is_none());

    let report = work_run(&req).unwrap();
    assert_eq!(report.rc, 0);
    assert_eq!(report.receipt_status, "completed");
    assert!(report.changed_lines.is_none());

    let serialized = serde_json::to_value(&report).unwrap();
    assert!(serialized.get("changed_lines").is_none());
    let round_trip: WorkRunReport = serde_json::from_value(serialized).unwrap();
    assert!(round_trip.changed_lines.is_none());
}

#[test]
fn work_run_passing_changed_lines_and_round_trip() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    init_repo(tmp.path());
    let emit_py = tmp.path().join("emit.py");
    let events_file = tmp.path().join("events.jsonl");
    let diff_file = tmp.path().join("change.diff");
    write(&emit_py, EMIT_SCRIPT);
    write(
        &events_file,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::test_all\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",10,12]]}\n",
    );
    write(&diff_file, SINGLE_FILE_DIFF);

    let req = WorkRunRequest {
        root: tmp.path().to_path_buf(),
        commands: vec![emit_command(&py, &emit_py, &events_file)],
        timeout_s: Some(30),
        env: Some(brigade_verify_engine::process_env()),
        blood_policy_mode: BloodPolicyMode::Off,
        changed_lines: Some(GateChangedLinesConfig {
            diff_path: Some(diff_file),
            diff_bytes: None,
            policy_path: None,
            threshold_bps: None,
            base: Some("base123".to_string()),
            head: Some("head456".to_string()),
            enforce: true,
        }),
        ..Default::default()
    };

    let report = work_run(&req).unwrap();
    assert_eq!(report.rc, 0);
    assert_eq!(report.receipt_status, "completed");
    let cl = report
        .changed_lines
        .as_ref()
        .expect("changed_lines attached");
    assert_eq!(cl.schema, CHANGED_LINES_SCHEMA);
    assert_eq!(cl.mode, "gate");
    assert_eq!(cl.status, ChangedLinesStatus::Pass);
    assert_eq!(cl.gated.executable_lines, 3);
    assert_eq!(cl.gated.covered_lines, 3);
    assert_eq!(cl.gated.rate_bps, Some(10_000));
    let diff_prov = cl.diff.as_ref().expect("diff provenance");
    assert_eq!(diff_prov.base.as_deref(), Some("base123"));
    assert_eq!(diff_prov.head.as_deref(), Some("head456"));

    // Receipt / WorkRunReport serde round-trip preserves changed_lines.
    let encoded = serde_json::to_string(&report).unwrap();
    let decoded: WorkRunReport = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded.changed_lines.as_ref(), Some(cl));
}

#[test]
fn work_run_shadow_vs_enforced_below_threshold_and_gating() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    init_repo(tmp.path());
    let emit_py = tmp.path().join("emit.py");
    let events_file = tmp.path().join("events.jsonl");
    let diff_file = tmp.path().join("change.diff");
    write(&emit_py, EMIT_SCRIPT);
    // Covers only 1 of 3 executable lines (3333 bps < 8000 bps).
    write(
        &events_file,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::test_one\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",10,10]]}\n",
    );
    write(&diff_file, SINGLE_FILE_DIFF);

    // Shadow mode (enforce = false): attaches report, keeps passing status.
    let shadow_req = WorkRunRequest {
        root: tmp.path().to_path_buf(),
        commands: vec![emit_command(&py, &emit_py, &events_file)],
        timeout_s: Some(30),
        env: Some(brigade_verify_engine::process_env()),
        blood_policy_mode: BloodPolicyMode::Off,
        reuse_enabled: true,
        changed_lines: Some(GateChangedLinesConfig {
            diff_path: Some(diff_file.clone()),
            enforce: false,
            ..Default::default()
        }),
        ..Default::default()
    };
    let shadow = work_run(&shadow_req).unwrap();
    assert_eq!(shadow.rc, 0);
    assert_eq!(shadow.receipt_status, "completed");
    assert_eq!(
        shadow.reuse_reason.as_deref(),
        Some("changed_lines_disables_reuse")
    );
    let cl = shadow.changed_lines.as_ref().unwrap();
    assert_eq!(cl.mode, "shadow");
    assert_eq!(cl.status, ChangedLinesStatus::BelowThreshold);

    // Enforced mode (enforce = true): fails with rc=4, status="failed", non-gating.
    let enforced_req = WorkRunRequest {
        root: tmp.path().to_path_buf(),
        commands: vec![emit_command(&py, &emit_py, &events_file)],
        timeout_s: Some(30),
        env: Some(brigade_verify_engine::process_env()),
        blood_policy_mode: BloodPolicyMode::Off,
        changed_lines: Some(GateChangedLinesConfig {
            diff_path: Some(diff_file),
            enforce: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let enforced = work_run(&enforced_req).unwrap();
    assert_eq!(enforced.rc, 4);
    assert_eq!(enforced.receipt_status, "failed");
    assert_eq!(
        enforced
            .gating
            .as_ref()
            .and_then(|g| g.get("eligible"))
            .and_then(Value::as_bool),
        Some(false)
    );
    let cl = enforced.changed_lines.as_ref().unwrap();
    assert_eq!(cl.mode, "gate");
    assert_eq!(cl.status, ChangedLinesStatus::BelowThreshold);
}

#[test]
fn work_run_waiver_policy_allows_enforced_pass() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    init_repo(tmp.path());
    let emit_py = tmp.path().join("emit.py");
    let events_file = tmp.path().join("events.jsonl");
    let diff_file = tmp.path().join("change.diff");
    let policy_file = tmp.path().join("policy.json");
    write(&emit_py, EMIT_SCRIPT);
    write(
        &events_file,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::test_app\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",10,12]]}\n",
    );
    write(&diff_file, DIFF);
    write(
        &policy_file,
        &json!({
            "schema": CHANGED_LINES_POLICY_SCHEMA,
            "threshold_bps": 8000,
            "waivers": [{
                "prefix": "engines/gen/",
                "reason": "generated output"
            }]
        })
        .to_string(),
    );

    let req = WorkRunRequest {
        root: tmp.path().to_path_buf(),
        commands: vec![emit_command(&py, &emit_py, &events_file)],
        timeout_s: Some(30),
        env: Some(brigade_verify_engine::process_env()),
        blood_policy_mode: BloodPolicyMode::Off,
        changed_lines: Some(GateChangedLinesConfig {
            diff_path: Some(diff_file),
            policy_path: Some(policy_file),
            enforce: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let report = work_run(&req).unwrap();
    assert_eq!(report.rc, 0);
    assert_eq!(report.receipt_status, "completed");
    let cl = report.changed_lines.as_ref().unwrap();
    assert_eq!(cl.status, ChangedLinesStatus::Pass);
    assert_eq!(cl.gated.executable_lines, 3);
    assert_eq!(cl.all_measured.executable_lines, 5);
    assert_eq!(cl.policy.as_ref().map(|p| p.waivers), Some(1));
}

#[test]
fn work_run_invalid_changed_lines_fails_closed_before_executing_commands() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    init_repo(tmp.path());
    let sentinel = tmp.path().join("ran.txt");
    let cmd = WorkCommand {
        display: "write sentinel".to_string(),
        argv: vec![
            py,
            "-c".to_string(),
            format!(
                "import pathlib; pathlib.Path({:?}).write_text('ran')",
                sentinel.display().to_string()
            ),
        ],
        env: BTreeMap::new(),
        nodeids: Vec::new(),
    };

    // 1. Threshold > 10000
    let diff_file = tmp.path().join("valid.diff");
    write(&diff_file, SINGLE_FILE_DIFF);
    let bad_threshold = WorkRunRequest {
        root: tmp.path().to_path_buf(),
        commands: vec![cmd.clone()],
        timeout_s: Some(30),
        env: Some(brigade_verify_engine::process_env()),
        blood_policy_mode: BloodPolicyMode::Off,
        changed_lines: Some(GateChangedLinesConfig {
            diff_path: Some(diff_file),
            threshold_bps: Some(10_001),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(work_run(&bad_threshold).is_err());
    assert!(!sentinel.exists(), "command must not run on bad threshold");

    // 2. Malformed diff
    let bad_diff = tmp.path().join("bad.diff");
    write(&bad_diff, "not a unified diff\n@@ bogus @@\n");
    let bad_diff_req = WorkRunRequest {
        root: tmp.path().to_path_buf(),
        commands: vec![cmd.clone()],
        timeout_s: Some(30),
        env: Some(brigade_verify_engine::process_env()),
        blood_policy_mode: BloodPolicyMode::Off,
        changed_lines: Some(GateChangedLinesConfig {
            diff_path: Some(bad_diff),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(work_run(&bad_diff_req).is_err());
    assert!(!sentinel.exists(), "command must not run on malformed diff");

    // 3. Missing diff_path and diff_bytes
    let missing_diff_req = WorkRunRequest {
        root: tmp.path().to_path_buf(),
        commands: vec![cmd],
        timeout_s: Some(30),
        env: Some(brigade_verify_engine::process_env()),
        blood_policy_mode: BloodPolicyMode::Off,
        changed_lines: Some(GateChangedLinesConfig::default()),
        ..Default::default()
    };
    assert!(work_run(&missing_diff_req).is_err());
    assert!(!sentinel.exists(), "command must not run on missing diff");
}

#[test]
fn work_run_hermetic_base_pinned_with_changed_lines() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    init_repo(tmp.path());
    write(
        &tmp.path().join("verify/required-check.json"),
        &json!({
            "schema": "brigade.verify_required_check.v1",
            "argv_prefix": [py],
            "needs_arguments": true,
            "needs_passed_tests": false,
            "needs_plan_coverage": false
        })
        .to_string(),
    );
    write(&tmp.path().join("emit.py"), EMIT_SCRIPT);
    write(
        &tmp.path().join("events.jsonl"),
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::test_h\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",10,12]]}\n",
    );
    git(tmp.path(), &["add", "-A"]);
    git(tmp.path(), &["commit", "-q", "-m", "add control and emit"]);
    let head = git(tmp.path(), &["rev-parse", "HEAD"]);
    git(
        tmp.path(),
        &["update-ref", "refs/remotes/origin/main", &head],
    );

    let diff_file = tmp.path().join("change.diff");
    write(&diff_file, SINGLE_FILE_DIFF);

    let req = WorkRunRequest {
        root: tmp.path().to_path_buf(),
        commands: vec![WorkCommand {
            display: format!("{py} emit.py {{events}} events.jsonl"),
            argv: vec![
                py,
                "emit.py".to_string(),
                "{events}".to_string(),
                "events.jsonl".to_string(),
            ],
            env: BTreeMap::new(),
            nodeids: Vec::new(),
        }],
        timeout_s: Some(30),
        hermetic: true,
        require_base_pinned: true,
        blood_policy_mode: BloodPolicyMode::Off,
        changed_lines: Some(GateChangedLinesConfig {
            diff_path: Some(diff_file),
            enforce: true,
            ..Default::default()
        }),
        ..Default::default()
    };

    let report = work_run(&req).unwrap();
    assert_eq!(report.rc, 0);
    assert_eq!(report.receipt_status, "completed");
    let cl = report.changed_lines.as_ref().unwrap();
    assert_eq!(cl.status, ChangedLinesStatus::Pass);
    assert_eq!(cl.mode, "gate");
    assert!(
        report
            .gate
            .as_ref()
            .and_then(|g| g.hermetic.as_ref())
            .is_some(),
        "hermetic summary should be populated"
    );
}

#[test]
fn gate_work_run_cli_thin_caller_json_with_changed_lines() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    init_repo(tmp.path());
    let emit_py = tmp.path().join("emit.py");
    let events_file = tmp.path().join("events.jsonl");
    let diff_file = tmp.path().join("change.diff");
    write(&emit_py, EMIT_SCRIPT);
    write(
        &events_file,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::test_cli\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",10,10]]}\n",
    );
    write(&diff_file, SINGLE_FILE_DIFF);

    let request_json = json!({
        "root": tmp.path(),
        "commands": [{
            "display": "emit",
            "argv": [py, emit_py, "{events}", events_file],
            "env": {},
            "nodeids": []
        }],
        "timeout_s": 30,
        "blood_policy_mode": "off",
        "changed_lines": {
            "diff_path": diff_file,
            "enforce": true
        }
    });

    let mut child = Command::new(binary())
        .args(["gate", "work", "run", "--request", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(request_json.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(4));
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["rc"], 4);
    assert_eq!(payload["receipt_status"], "failed");
    assert_eq!(payload["changed_lines"]["status"], "below_threshold");
    assert_eq!(payload["changed_lines"]["mode"], "gate");
}

#[test]
fn work_run_busy_exit_75_preserves_busy_status_under_enforce() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    init_repo(tmp.path());
    let diff_file = tmp.path().join("change.diff");
    write(&diff_file, SINGLE_FILE_DIFF);

    let req = WorkRunRequest {
        root: tmp.path().to_path_buf(),
        commands: vec![WorkCommand {
            display: "busy-slot".to_string(),
            argv: vec![
                py,
                "-c".to_string(),
                "import sys; print('brigade-verify: busy', file=sys.stderr); sys.exit(75)"
                    .to_string(),
            ],
            env: BTreeMap::new(),
            nodeids: Vec::new(),
        }],
        timeout_s: Some(30),
        blood_policy_mode: BloodPolicyMode::Off,
        changed_lines: Some(GateChangedLinesConfig {
            diff_path: Some(diff_file),
            enforce: true,
            ..Default::default()
        }),
        ..Default::default()
    };

    let report = work_run(&req).unwrap();
    assert_eq!(report.rc, 75);
    assert_eq!(report.receipt_status, "busy");
    let cl = report.changed_lines.as_ref().unwrap();
    assert_eq!(cl.status, ChangedLinesStatus::BelowThreshold);
    assert_eq!(cl.mode, "gate");
}

#[cfg(unix)]
#[test]
fn work_run_blood_failure_exit_takes_precedence_over_enforced_changed_lines() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    init_repo(tmp.path());

    let fake_blood = tmp.path().join("fake-blood-fail");
    write(
        &fake_blood,
        concat!(
            "#!/bin/sh\n",
            "printf '{\"schema\":\"blood.test-report.v1\",\"engine\":\"vm\",\"passed\":0,\"failed\":1,\"tests\":[{\"name\":\"probe.math_tests.adds\",\"status\":\"failed\"}]}\\n'\n",
            "exit 1\n",
        ),
    );
    let mut perms = std::fs::metadata(&fake_blood).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_blood, perms).unwrap();

    write(
        &tmp.path().join("src/math_tests.blood"),
        "namespace probe.math_tests;\n\ntest \"adds\" {\n    assert(1 == 2);\n}\n",
    );
    write(
        &tmp.path().join(BLOOD_POLICY_PATH),
        &serde_json::to_string_pretty(&json!({
            "schema": BLOOD_POLICY_SCHEMA,
            "enabled": true,
            "blood_bin": fake_blood.to_str().unwrap(),
            "engine": "vm"
        }))
        .unwrap(),
    );
    git(tmp.path(), &["add", "-A"]);
    git(tmp.path(), &["commit", "-q", "-m", "add blood policy"]);
    let head = git(tmp.path(), &["rev-parse", "HEAD"]);
    git(
        tmp.path(),
        &["update-ref", "refs/remotes/origin/main", &head],
    );

    let diff_file = tmp.path().join("change.diff");
    write(&diff_file, SINGLE_FILE_DIFF);

    let req = WorkRunRequest {
        root: tmp.path().to_path_buf(),
        commands: Vec::new(),
        timeout_s: Some(30),
        blood_policy_mode: BloodPolicyMode::Require,
        changed_lines: Some(GateChangedLinesConfig {
            diff_path: Some(diff_file),
            enforce: true,
            ..Default::default()
        }),
        ..Default::default()
    };

    let report = work_run(&req).unwrap();
    assert_eq!(
        report.rc, 1,
        "Blood failure exit 1 must take precedence over changed-lines exit 4"
    );
    assert_eq!(report.receipt_status, "failed");
    assert!(report.blood_run.is_some());
    let cl = report.changed_lines.as_ref().unwrap();
    assert_eq!(cl.status, ChangedLinesStatus::BelowThreshold);
    assert_eq!(cl.mode, "gate");
}
