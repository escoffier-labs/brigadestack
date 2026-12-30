//! Wave 6 V2c integration tests: Phase 3B changed-line coverage wired into
//! `brigade work verify run` (passing, shadow vs enforced failure, waiver
//! policy, threshold override, stdin diff, multi-command coverage union,
//! receipt round-trip via `show --json`, default unchanged, and fail-closed
//! invalid flags before command execution).

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use brigade_verify_engine::{
    CHANGED_LINES_POLICY_SCHEMA, CHANGED_LINES_SCHEMA, ChangedLinesReport, ChangedLinesStatus,
    ReceiptView,
};
use serde_json::{Value, json};
use tempfile::TempDir;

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

fn brigade_isolated(home: &Path, args: &[String], stdin: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_brigade"));
    cmd.args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn brigade");
    if let Some(bytes) = stdin {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(bytes)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait brigade")
}

fn git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn init_repo(root: &Path) -> String {
    git(root, &["init", "-b", "main"]);
    git(root, &["config", "user.name", "Test"]);
    git(root, &["config", "user.email", "test@example.invalid"]);
    git(root, &["config", "commit.gpgsign", "false"]);
    git(
        root,
        &[
            "remote",
            "add",
            "origin",
            &root.join("unused-remote").display().to_string(),
        ],
    );
    fs::write(root.join(".gitignore"), ".brigade/\n").unwrap();
    fs::write(root.join("src.py"), "value = 1\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "initial"]);
    let base = git(root, &["rev-parse", "HEAD"]);
    git(root, &["update-ref", "refs/remotes/origin/main", &base]);
    base
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn parse_stdout_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "stdout is not valid JSON ({err}); exit={:?}\nstdout: {}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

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

#[test]
fn default_without_changed_lines_flags_omits_changed_lines_from_receipt() {
    let Some(py) = python_exe() else {
        return;
    };
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    init_repo(repo.path());

    let argv_json = json!([py, "-c", "print('ok')"]).to_string();
    let args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json,
        "--json".into(),
    ];
    let out = brigade_isolated(home.path(), &args, None);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt = parse_stdout_json(&out);
    assert_eq!(receipt["status"], "completed");
    assert!(
        receipt.get("changed_lines").is_none(),
        "changed_lines must be omitted when flags are absent"
    );
    let _view = ReceiptView::from_json(&receipt).expect("ReceiptView round-trip");
}

#[test]
fn passing_changed_lines_attaches_report_and_round_trips_via_show() {
    let Some(py) = python_exe() else {
        return;
    };
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let aux = TempDir::new().unwrap();
    init_repo(repo.path());

    let emit_py = aux.path().join("emit.py");
    let events_file = aux.path().join("events.jsonl");
    let diff_file = aux.path().join("change.diff");
    write_file(&emit_py, EMIT_SCRIPT);
    write_file(
        &events_file,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::test_all\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",10,12]]}\n",
    );
    write_file(&diff_file, SINGLE_FILE_DIFF);

    let argv_json = json!([py, emit_py, "{events}", events_file]).to_string();
    let args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json,
        "--changed-lines-diff".into(),
        diff_file.display().to_string(),
        "--changed-lines-base".into(),
        "base111".into(),
        "--changed-lines-head".into(),
        "head222".into(),
        "--enforce-changed-lines".into(),
        "--json".into(),
    ];
    let out = brigade_isolated(home.path(), &args, None);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt = parse_stdout_json(&out);
    assert_eq!(receipt["status"], "completed");
    let cl: ChangedLinesReport =
        serde_json::from_value(receipt["changed_lines"].clone()).expect("decode changed_lines");
    assert_eq!(cl.schema, CHANGED_LINES_SCHEMA);
    assert_eq!(cl.mode, "gate");
    assert_eq!(cl.status, ChangedLinesStatus::Pass);
    assert_eq!(cl.gated.covered_lines, 3);
    assert_eq!(cl.gated.executable_lines, 3);
    assert_eq!(cl.diff.as_ref().unwrap().base.as_deref(), Some("base111"));
    assert_eq!(cl.diff.as_ref().unwrap().head.as_deref(), Some("head222"));

    // Round-trip through `brigade work verify show <run_id> --json`.
    let run_id = receipt["run_id"].as_str().unwrap().to_string();
    let show_args = vec![
        "work".into(),
        "verify".into(),
        "show".into(),
        run_id,
        "--target".into(),
        repo.path().display().to_string(),
        "--json".into(),
    ];
    let show_out = brigade_isolated(home.path(), &show_args, None);
    assert_eq!(show_out.status.code(), Some(0));
    let shown = parse_stdout_json(&show_out);
    let shown_cl: ChangedLinesReport =
        serde_json::from_value(shown["changed_lines"].clone()).expect("decode shown changed_lines");
    assert_eq!(shown_cl, cl);
    let _view = ReceiptView::from_json(&shown).expect("ReceiptView round-trip");
}

#[test]
fn enforced_below_threshold_fails_with_exit_4_while_shadow_passes() {
    let Some(py) = python_exe() else {
        return;
    };
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let aux = TempDir::new().unwrap();
    init_repo(repo.path());

    let emit_py = aux.path().join("emit.py");
    let events_file = aux.path().join("events.jsonl");
    let diff_file = aux.path().join("change.diff");
    write_file(&emit_py, EMIT_SCRIPT);
    write_file(
        &events_file,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::test_one\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",10,10]]}\n",
    );
    write_file(&diff_file, SINGLE_FILE_DIFF);

    let argv_json = json!([py, emit_py, "{events}", events_file]).to_string();

    // Shadow mode (default without --enforce-changed-lines): exit 0, completed.
    let shadow_args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json.clone(),
        "--changed-lines-diff".into(),
        diff_file.display().to_string(),
        "--json".into(),
    ];
    let shadow_out = brigade_isolated(home.path(), &shadow_args, None);
    assert_eq!(
        shadow_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&shadow_out.stderr)
    );
    let shadow_receipt = parse_stdout_json(&shadow_out);
    assert_eq!(shadow_receipt["status"], "completed");
    assert_eq!(shadow_receipt["changed_lines"]["mode"], "shadow");
    assert_eq!(shadow_receipt["changed_lines"]["status"], "below_threshold");
    assert_eq!(
        shadow_receipt["reuse_skipped"],
        "changed_lines_disables_reuse"
    );

    // Enforced mode (--enforce-changed-lines): exit 4, status failed, gating.eligible=false.
    let enforced_args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json,
        "--changed-lines-diff".into(),
        diff_file.display().to_string(),
        "--enforce-changed-lines".into(),
        "--json".into(),
    ];
    let enforced_out = brigade_isolated(home.path(), &enforced_args, None);
    assert_eq!(enforced_out.status.code(), Some(4));
    let enforced_receipt = parse_stdout_json(&enforced_out);
    assert_eq!(enforced_receipt["status"], "failed");
    assert_eq!(enforced_receipt["gating"]["eligible"], false);
    assert_eq!(enforced_receipt["changed_lines"]["mode"], "gate");
    assert_eq!(
        enforced_receipt["changed_lines"]["status"],
        "below_threshold"
    );
}

#[test]
fn waiver_policy_and_threshold_override_and_stdin_diff() {
    let Some(py) = python_exe() else {
        return;
    };
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let aux = TempDir::new().unwrap();
    init_repo(repo.path());

    let emit_py = aux.path().join("emit.py");
    let events_file = aux.path().join("events.jsonl");
    let policy_file = aux.path().join("policy.json");
    write_file(&emit_py, EMIT_SCRIPT);
    // Covers 2 of 3 lines in src/app.py (6666 bps) and 0 of 2 in engines/gen/out.rs.
    write_file(
        &events_file,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::test_two\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",10,11]]}\n",
    );
    write_file(
        &policy_file,
        &json!({
            "schema": CHANGED_LINES_POLICY_SCHEMA,
            "threshold_bps": 9000,
            "waivers": [{
                "prefix": "engines/gen/",
                "reason": "generated output"
            }]
        })
        .to_string(),
    );

    let argv_json = json!([py, emit_py, "{events}", events_file]).to_string();
    // Stdin diff `-`, waiver exempts engines/gen/, CLI threshold 6000 overrides policy 9000 -> pass!
    let args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json,
        "--changed-lines-diff".into(),
        "-".into(),
        "--changed-lines-policy".into(),
        policy_file.display().to_string(),
        "--changed-lines-threshold-bps".into(),
        "6000".into(),
        "--enforce-changed-lines".into(),
        "--json".into(),
    ];
    let out = brigade_isolated(home.path(), &args, Some(DIFF.as_bytes()));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt = parse_stdout_json(&out);
    assert_eq!(receipt["status"], "completed");
    let cl: ChangedLinesReport = serde_json::from_value(receipt["changed_lines"].clone()).unwrap();
    assert_eq!(cl.status, ChangedLinesStatus::Pass);
    assert_eq!(cl.threshold_bps, 6000);
    assert_eq!(cl.gated.executable_lines, 3);
    assert_eq!(cl.gated.covered_lines, 2);
    assert_eq!(cl.all_measured.executable_lines, 5);
    assert_eq!(cl.policy.as_ref().map(|p| p.waivers), Some(1));
}

#[test]
fn multi_command_run_unions_coverage_across_commands() {
    let Some(py) = python_exe() else {
        return;
    };
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let aux = TempDir::new().unwrap();
    init_repo(repo.path());

    let emit_py = aux.path().join("emit.py");
    let ev1 = aux.path().join("ev1.jsonl");
    let ev2 = aux.path().join("ev2.jsonl");
    let diff_file = aux.path().join("change.diff");
    write_file(&emit_py, EMIT_SCRIPT);
    write_file(
        &ev1,
        "{\"event\":\"pass\",\"nodeid\":\"tests/t1.py::t1\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",10,10]]}\n",
    );
    write_file(
        &ev2,
        "{\"event\":\"pass\",\"nodeid\":\"tests/t2.py::t2\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",11,12]]}\n",
    );
    write_file(&diff_file, SINGLE_FILE_DIFF);

    let cmd1 = format!("{py} {} {{events}} {}", emit_py.display(), ev1.display());
    let cmd2 = format!("{py} {} {{events}} {}", emit_py.display(), ev2.display());
    let args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--command".into(),
        cmd1,
        "--command".into(),
        cmd2,
        "--changed-lines-diff".into(),
        diff_file.display().to_string(),
        "--enforce-changed-lines".into(),
        "--json".into(),
    ];
    let out = brigade_isolated(home.path(), &args, None);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt = parse_stdout_json(&out);
    assert_eq!(receipt["status"], "completed");
    let cl: ChangedLinesReport = serde_json::from_value(receipt["changed_lines"].clone()).unwrap();
    assert_eq!(cl.status, ChangedLinesStatus::Pass);
    assert_eq!(cl.gated.covered_lines, 3);
    assert_eq!(cl.gated.executable_lines, 3);
    assert_eq!(cl.coverage.event_streams, 2);
}

#[test]
fn invalid_changed_lines_flags_fail_closed_before_running_commands_or_creating_runs() {
    let Some(py) = python_exe() else {
        return;
    };
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let aux = TempDir::new().unwrap();
    init_repo(repo.path());

    let sentinel = aux.path().join("sentinel.txt");
    let argv_json = json!([
        py,
        "-c",
        format!(
            "import pathlib; pathlib.Path({:?}).write_text('ran')",
            sentinel.display().to_string()
        )
    ])
    .to_string();

    // 1. --enforce-changed-lines without --changed-lines-diff
    let args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json.clone(),
        "--enforce-changed-lines".into(),
    ];
    let out = brigade_isolated(home.path(), &args, None);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("require --changed-lines-diff"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!sentinel.exists());
    assert!(!repo.path().join(".brigade/work/verify-runs").exists());

    // 2. --changed-lines-threshold-bps > 10000
    let diff_file = aux.path().join("valid.diff");
    write_file(&diff_file, SINGLE_FILE_DIFF);
    let args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json.clone(),
        "--changed-lines-diff".into(),
        diff_file.display().to_string(),
        "--changed-lines-threshold-bps".into(),
        "10001".into(),
    ];
    let out = brigade_isolated(home.path(), &args, None);
    assert_eq!(out.status.code(), Some(2));
    assert!(!sentinel.exists());
    assert!(!repo.path().join(".brigade/work/verify-runs").exists());

    // 3. Malformed diff file
    let bad_diff = aux.path().join("bad.diff");
    write_file(&bad_diff, "garbage\n@@ nope @@\n");
    let args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json.clone(),
        "--changed-lines-diff".into(),
        bad_diff.display().to_string(),
    ];
    let out = brigade_isolated(home.path(), &args, None);
    assert_eq!(out.status.code(), Some(2));
    assert!(!sentinel.exists());
    assert!(!repo.path().join(".brigade/work/verify-runs").exists());

    // 4. Invalid policy JSON
    let bad_policy = aux.path().join("bad-policy.json");
    write_file(&bad_policy, "{\"schema\":\"wrong.v1\"}\n");
    let args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json,
        "--changed-lines-diff".into(),
        diff_file.display().to_string(),
        "--changed-lines-policy".into(),
        bad_policy.display().to_string(),
    ];
    let out = brigade_isolated(home.path(), &args, None);
    assert_eq!(out.status.code(), Some(2));
    assert!(!sentinel.exists());
    assert!(!repo.path().join(".brigade/work/verify-runs").exists());
}

#[cfg(unix)]
#[test]
fn streamed_fifo_diff_enforces_changed_lines_without_rereading() {
    let Some(py) = python_exe() else {
        return;
    };
    let repo = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let aux = TempDir::new().unwrap();
    init_repo(repo.path());

    let fifo = aux.path().join("streamed.diff");
    let mkfifo = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(mkfifo.success(), "mkfifo failed");

    // Feed the FIFO exactly once in a background thread (like process substitution <(git diff ...)).
    let fifo_writer = fifo.clone();
    let writer = std::thread::spawn(move || {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(&fifo_writer)
            .expect("open fifo for write");
        f.write_all(SINGLE_FILE_DIFF.as_bytes())
            .expect("write diff to fifo");
    });

    // Cover only 1 of 3 executable lines -> 3333 bps < 8000 bps -> must fail with exit 4.
    let script = aux.path().join("emit.py");
    write_file(&script, EMIT_SCRIPT);
    let payload = aux.path().join("events.jsonl");
    write_file(
        &payload,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::test_one\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/app.py\",10,10]]}\n",
    );
    let argv_json = json!([
        py,
        script.display().to_string(),
        "{events}",
        payload.display().to_string(),
    ])
    .to_string();

    let args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json,
        "--changed-lines-diff".into(),
        fifo.display().to_string(),
        "--enforce-changed-lines".into(),
        "--json".into(),
    ];
    let out = brigade_isolated(home.path(), &args, None);
    writer.join().expect("fifo writer thread");
    assert_eq!(
        out.status.code(),
        Some(4),
        "streamed FIFO diff must not be reread as empty; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let receipt = parse_stdout_json(&out);
    assert_eq!(receipt["status"], "failed");
    assert_eq!(receipt["changed_lines"]["status"], "below_threshold");
    assert_eq!(receipt["changed_lines"]["gated"]["executable_lines"], 3);
    assert_eq!(receipt["changed_lines"]["gated"]["covered_lines"], 1);
}

#[test]
fn busy_exit_75_preserves_busy_status_and_infrastructure_taxonomy_under_enforce() {
    let Some(py) = python_exe() else {
        return;
    };
    let repo = TempDir::new().unwrap();
    let home = TempDir::new().unwrap();
    let aux = TempDir::new().unwrap();
    init_repo(repo.path());

    let diff_file = aux.path().join("change.diff");
    write_file(&diff_file, SINGLE_FILE_DIFF);
    let argv_json = json!([
        py,
        "-c",
        "import sys; print('brigade-verify: busy', file=sys.stderr); sys.exit(75)"
    ])
    .to_string();

    let args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json,
        "--changed-lines-diff".into(),
        diff_file.display().to_string(),
        "--enforce-changed-lines".into(),
        "--json".into(),
    ];
    let out = brigade_isolated(home.path(), &args, None);
    assert_eq!(
        out.status.code(),
        Some(75),
        "busy exit 75 must not be overwritten; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let receipt = parse_stdout_json(&out);
    assert_eq!(receipt["status"], "busy");
    assert_eq!(receipt["failure_class"], "infrastructure");
    assert_eq!(receipt["failure_kind"], "busy");
    assert_eq!(receipt["changed_lines"]["status"], "below_threshold");
    assert_eq!(receipt["changed_lines"]["mode"], "gate");
}
