//! Wave 7 Verify-V3 integration tests (#3804): bounding `changed_lines` detail
//! in `receipt.json` via an owner-only, symlink-safe, sha256-verified sidecar
//! (`changed-lines.json`) so large-diff passing runs stay under the Stop hook's
//! 1 MiB `MAX_VERIFY_RECEIPT_BYTES` limit while full detail round-trips via
//! `brigade work verify show` and fails closed on missing/tampered/unsafe
//! sidecars without losing the verdict.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use brigade_cli::hooks::package::PACKAGE_REF;
use brigade_cli::hooks::state::{session_fingerprint, state_filename};
use brigade_verify_engine::{
    CHANGED_LINES_SCHEMA, CHANGED_LINES_SIDECAR_FILENAME, ChangedLinesDetailStorage,
    ChangedLinesReport, ChangedLinesStatus, ReceiptView,
};
use serde_json::{Value, json};
use tempfile::TempDir;

const MAX_STOP_HOOK_RECEIPT_BYTES: u64 = 1_048_576;

const EMIT_SCRIPT: &str = r#"
import pathlib, sys
out = pathlib.Path(sys.argv[1])
payload = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
out.write_text(payload, encoding="utf-8")
"#;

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

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn brigade_hook_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-hook")
}

fn isolated_cmd(bin: &str, home: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("LOCALAPPDATA", home.join(".cache"))
        .env("BRIGADE_HOME", home.join(".brigade"))
        .env("CLAUDE_CONFIG_DIR", home.join(".claude"))
        .env_remove("BRIGADE_RECALL_AUDIENCE")
        .env_remove("CLAUDE_CODE_REMOTE")
        .env_remove("BRIGADE_WORK_MODE")
        .env_remove("BRIGADE_HOOK_PIN_TARGET")
        .env_remove("BRIGADE_CLAUDE_SESSION")
        .env_remove("BRIGADE_AGENT_SESSION")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    cmd
}

fn run_brigade(home: &Path, args: &[String], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = isolated_cmd(brigade_bin(), home);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run brigade")
}

fn run_stop_hook(home: &Path, repo: &Path, session_id: &str) -> Value {
    let payload = json!({ "session_id": session_id, "cwd": repo });
    let mut cmd = isolated_cmd(brigade_hook_bin(), home);
    cmd.args(["--event", "Stop", "--package", PACKAGE_REF])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn brigade-hook");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .expect("write hook stdin");
    let out = child.wait_with_output().expect("wait brigade-hook");
    assert_eq!(
        out.status.code(),
        Some(0),
        "Stop hook failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected one JSON line from Stop hook, got: {stdout:?}"
    );
    serde_json::from_str(lines[0]).expect("parse Stop hook JSON")
}

fn git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(root)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn init_strict_repo(root: &Path) {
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

    let brigade_dir = root.join(".brigade");
    fs::create_dir_all(&brigade_dir).unwrap();
    let cfg = json!({
        "version": 1,
        "depth": "repo",
        "harnesses": ["claude"],
        "includes": [],
        "work": { "mode": "strict" }
    });
    fs::write(
        brigade_dir.join("config.json"),
        serde_json::to_string_pretty(&cfg).unwrap(),
    )
    .unwrap();
}

fn write_strict_session_state(repo: &Path, sid: &str) -> String {
    let fp = session_fingerprint(sid);
    let sessions_dir = repo
        .join(".brigade")
        .join("work")
        .join("claude-hooks")
        .join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    let path = sessions_dir.join(state_filename(sid).unwrap());
    let state = json!({
        "session_id": sid,
        "session_fingerprint": fp,
        "started_at": "2026-01-01T00:00:00Z",
        "write_observed": true,
        "last_write_at": "2026-01-01T00:01:00Z",
        "briefed": true
    });
    fs::write(&path, serde_json::to_string_pretty(&state).unwrap()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fp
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

/// Build a synthetic unified diff large enough that the full `ChangedLinesReport`
/// exceeds `MAX_STOP_HOOK_RECEIPT_BYTES` (1 MiB) even in compact JSON.
///
/// Each of `num_files` Python files gets `lines_per_file` added lines:
/// - when `comment_only_tail` is true, lines 1..=10 are executable and the rest
///   are `# comment` lines (non-executable), so covering lines 1..=10 achieves
///   100% executable coverage while still producing >1 MiB of `non_executable_lines`.
/// - when `comment_only_tail` is false, all added lines are executable so
///   uncovered lines exceed 1 MiB.
fn build_large_diff(num_files: usize, lines_per_file: usize, comment_only_tail: bool) -> String {
    let mut out = String::with_capacity(num_files * lines_per_file * 16);
    for f in 0..num_files {
        let path = format!("src/pkg_{f:03}/mod_{f:03}.py");
        out.push_str(&format!("diff --git a/{path} b/{path}\n"));
        out.push_str("new file mode 100644\n");
        out.push_str("--- /dev/null\n");
        out.push_str(&format!("+++ b/{path}\n"));
        out.push_str(&format!("@@ -0,0 +1,{lines_per_file} @@\n"));
        for line in 1..=lines_per_file {
            if comment_only_tail && line > 10 {
                out.push_str(&format!("+# pad {line}\n"));
            } else {
                out.push_str(&format!("+x_{line} = {line}\n"));
            }
        }
    }
    out
}

#[test]
fn large_diff_shadow_mode_spills_to_sidecar_visible_to_stop_hook_and_round_trips() {
    let Some(py) = python_exe() else {
        return;
    };
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let aux = TempDir::new().unwrap();
    init_strict_repo(repo.path());

    let sid = "sess-large-shadow";
    let fp = write_strict_session_state(repo.path(), sid);

    // 45 files * 5000 lines = 225,000 uncovered line numbers -> >1.2 MiB compact JSON.
    let diff_text = build_large_diff(45, 5_000, false);
    let diff_file = aux.path().join("large.diff");
    let emit_py = aux.path().join("emit.py");
    let events_file = aux.path().join("events.jsonl");
    fs::write(&diff_file, &diff_text).unwrap();
    fs::write(&emit_py, EMIT_SCRIPT).unwrap();
    fs::write(
        &events_file,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_big.py::test_ok\",\"duration_s\":0.01,\"retry\":0,\"covered\":[[\"src/pkg_000/mod_000.py\",1,10]]}\n",
    )
    .unwrap();

    let argv_json = json!([py, emit_py, "{events}", events_file]).to_string();
    let run_args = vec![
        "work".into(),
        "verify".into(),
        "run".into(),
        "--target".into(),
        repo.path().display().to_string(),
        "--argv-json".into(),
        argv_json,
        "--changed-lines-diff".into(),
        diff_file.display().to_string(),
        "--json".into(),
    ];
    let run_out = run_brigade(home.path(), &run_args, &[("BRIGADE_CLAUDE_SESSION", &fp)]);
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "shadow mode must pass even below threshold; stderr={}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let receipt = parse_stdout_json(&run_out);
    assert_eq!(receipt["status"], "completed");

    let run_id = receipt["run_id"].as_str().unwrap().to_string();
    let run_dir = repo
        .path()
        .join(".brigade")
        .join("work")
        .join("verify-runs")
        .join(&run_id);
    let receipt_path = run_dir.join("receipt.json");
    let receipt_size = fs::metadata(&receipt_path).unwrap().len();
    assert!(
        receipt_size < MAX_STOP_HOOK_RECEIPT_BYTES,
        "receipt.json ({receipt_size} bytes) must stay well below 1 MiB Stop hook limit"
    );

    // Sidecar exists, is not a symlink, and is owner-only (0600) on Unix.
    let sidecar_path = run_dir.join(CHANGED_LINES_SIDECAR_FILENAME);
    let sidecar_meta = fs::symlink_metadata(&sidecar_path).unwrap();
    assert!(!sidecar_meta.file_type().is_symlink());
    assert!(sidecar_meta.is_file());
    assert!(
        sidecar_meta.len() > MAX_STOP_HOOK_RECEIPT_BYTES,
        "test fixture sidecar ({} bytes) must exceed 1 MiB to exercise the #3804 bug",
        sidecar_meta.len()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = sidecar_meta.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "sidecar must be owner-only (0600), got {mode:04o}"
        );
    }

    // Receipt summary holds verdict/totals and sidecar reference.
    let summary_cl: ChangedLinesReport =
        serde_json::from_value(receipt["changed_lines"].clone()).expect("decode summary");
    assert_eq!(summary_cl.schema, CHANGED_LINES_SCHEMA);
    assert_eq!(summary_cl.mode, "shadow");
    assert_eq!(summary_cl.status, ChangedLinesStatus::BelowThreshold);
    assert_eq!(summary_cl.gated.executable_lines, 225_000);
    assert_eq!(summary_cl.gated.covered_lines, 10);
    assert!(
        summary_cl.files.is_empty(),
        "on-disk receipt must not inline huge detail"
    );
    let detail = summary_cl.detail.as_ref().expect("detail metadata");
    assert_eq!(detail.storage, ChangedLinesDetailStorage::Sidecar);
    assert_eq!(detail.path.as_deref(), Some(CHANGED_LINES_SIDECAR_FILENAME));
    assert_eq!(detail.files_count, 45);
    assert_eq!(detail.bytes, Some(sidecar_meta.len()));
    assert_eq!(detail.sha256.as_deref().map(str::len), Some(64));

    // Strict Stop hook MUST load the passing large-diff receipt and allow stop!
    let stop_response = run_stop_hook(home.path(), repo.path(), sid);
    assert_eq!(
        stop_response,
        json!({}),
        "strict Stop hook must accept passing large-diff shadow receipt instead of dropping it"
    );

    // `work verify runs --json` lists the run consistently with bounded summary.
    let runs_out = run_brigade(
        home.path(),
        &[
            "work".into(),
            "verify".into(),
            "runs".into(),
            "--target".into(),
            repo.path().display().to_string(),
            "--json".into(),
        ],
        &[],
    );
    assert_eq!(runs_out.status.code(), Some(0));
    let runs_json = parse_stdout_json(&runs_out);
    let listed = runs_json["runs"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["run_id"], run_id);
    assert_eq!(
        listed[0]["changed_lines"]["detail"]["storage"],
        json!("sidecar")
    );
    assert_eq!(listed[0]["changed_lines"]["files"], json!([]));

    // `work verify show <run_id> --json` hydrates full detail arrays from the sidecar.
    let show_out = run_brigade(
        home.path(),
        &[
            "work".into(),
            "verify".into(),
            "show".into(),
            run_id.clone(),
            "--target".into(),
            repo.path().display().to_string(),
            "--json".into(),
        ],
        &[],
    );
    assert_eq!(show_out.status.code(), Some(0));
    let shown = parse_stdout_json(&show_out);
    let shown_cl: ChangedLinesReport =
        serde_json::from_value(shown["changed_lines"].clone()).expect("decode hydrated report");
    assert_eq!(shown_cl.files.len(), 45);
    assert_eq!(shown_cl.files[0].covered_lines, 10);
    assert_eq!(shown_cl.files[0].uncovered_lines.len(), 4_990);
    assert!(shown_cl.matches_summary(&summary_cl));
    assert_eq!(
        shown_cl.detail.as_ref().unwrap().storage,
        ChangedLinesDetailStorage::Sidecar
    );
    let _view = ReceiptView::from_json(&shown).expect("ReceiptView round-trip");

    // Human `work verify show` mentions summary and sidecar detail.
    let show_human = run_brigade(
        home.path(),
        &[
            "work".into(),
            "verify".into(),
            "show".into(),
            run_id,
            "--target".into(),
            repo.path().display().to_string(),
        ],
        &[],
    );
    assert_eq!(show_human.status.code(), Some(0));
    let human_text = String::from_utf8_lossy(&show_human.stdout);
    assert!(human_text.contains("changed_lines: below_threshold (mode=shadow"));
    assert!(human_text.contains("changed_lines detail: sidecar (changed-lines.json)"));
}

#[test]
fn large_diff_enforce_mode_pass_allows_stop_and_fail_blocks_stop() {
    let Some(py) = python_exe() else {
        return;
    };
    let home = TempDir::new().unwrap();
    let repo_pass = TempDir::new().unwrap();
    let repo_fail = TempDir::new().unwrap();
    let aux = TempDir::new().unwrap();
    init_strict_repo(repo_pass.path());
    init_strict_repo(repo_fail.path());

    let emit_py = aux.path().join("emit.py");
    fs::write(&emit_py, EMIT_SCRIPT).unwrap();

    // 1. Passing enforced run (>1 MiB sidecar via non_executable_lines, 100% executable covered).
    let sid_pass = "sess-large-enforce-pass";
    let fp_pass = write_strict_session_state(repo_pass.path(), sid_pass);
    let diff_pass = build_large_diff(45, 5_000, true);
    let diff_pass_file = aux.path().join("large_pass.diff");
    fs::write(&diff_pass_file, &diff_pass).unwrap();
    let covered_ranges: Vec<Value> = (0..45)
        .map(|f| json!([format!("src/pkg_{f:03}/mod_{f:03}.py"), 1, 10]))
        .collect();
    let pass_event = json!({
        "event": "pass",
        "nodeid": "tests/test_big.py::test_pass",
        "duration_s": 0.01,
        "retry": 0,
        "covered": covered_ranges
    });
    let events_pass = aux.path().join("events_pass.jsonl");
    fs::write(&events_pass, format!("{pass_event}\n")).unwrap();

    let out_pass = run_brigade(
        home.path(),
        &[
            "work".into(),
            "verify".into(),
            "run".into(),
            "--target".into(),
            repo_pass.path().display().to_string(),
            "--argv-json".into(),
            json!([&py, &emit_py, "{events}", &events_pass]).to_string(),
            "--changed-lines-diff".into(),
            diff_pass_file.display().to_string(),
            "--enforce-changed-lines".into(),
            "--json".into(),
        ],
        &[("BRIGADE_CLAUDE_SESSION", &fp_pass)],
    );
    assert_eq!(
        out_pass.status.code(),
        Some(0),
        "enforced passing large diff must exit 0; stderr={}",
        String::from_utf8_lossy(&out_pass.stderr)
    );
    let pass_receipt = parse_stdout_json(&out_pass);
    assert_eq!(pass_receipt["status"], "completed");
    assert_eq!(pass_receipt["changed_lines"]["mode"], "gate");
    assert_eq!(pass_receipt["changed_lines"]["status"], "pass");
    let pass_run_id = pass_receipt["run_id"].as_str().unwrap();
    let pass_run_dir = repo_pass
        .path()
        .join(".brigade/work/verify-runs")
        .join(pass_run_id);
    assert!(
        fs::metadata(pass_run_dir.join("receipt.json"))
            .unwrap()
            .len()
            < MAX_STOP_HOOK_RECEIPT_BYTES
    );
    assert!(
        fs::metadata(pass_run_dir.join(CHANGED_LINES_SIDECAR_FILENAME))
            .unwrap()
            .len()
            > MAX_STOP_HOOK_RECEIPT_BYTES
    );

    // Stop hook accepts the passing enforced large-diff receipt!
    assert_eq!(
        run_stop_hook(home.path(), repo_pass.path(), sid_pass),
        json!({})
    );

    // Detail round-trips via show --json.
    let show_pass = run_brigade(
        home.path(),
        &[
            "work".into(),
            "verify".into(),
            "show".into(),
            pass_run_id.to_string(),
            "--target".into(),
            repo_pass.path().display().to_string(),
            "--json".into(),
        ],
        &[],
    );
    assert_eq!(show_pass.status.code(), Some(0));
    let shown_pass = parse_stdout_json(&show_pass);
    let shown_pass_cl: ChangedLinesReport =
        serde_json::from_value(shown_pass["changed_lines"].clone()).unwrap();
    assert_eq!(shown_pass_cl.files.len(), 45);
    assert_eq!(shown_pass_cl.files[0].non_executable_lines.len(), 4_990);
    assert!(shown_pass_cl.files[0].uncovered_lines.is_empty());

    // 2. Failing enforced run (>1 MiB sidecar, 0% covered) -> exits 4, Stop hook blocks.
    let sid_fail = "sess-large-enforce-fail";
    let fp_fail = write_strict_session_state(repo_fail.path(), sid_fail);
    let events_fail = aux.path().join("events_fail.jsonl");
    fs::write(
        &events_fail,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_big.py::test_none\",\"duration_s\":0.01,\"retry\":0,\"covered\":[]}\n",
    )
    .unwrap();
    let out_fail = run_brigade(
        home.path(),
        &[
            "work".into(),
            "verify".into(),
            "run".into(),
            "--target".into(),
            repo_fail.path().display().to_string(),
            "--argv-json".into(),
            json!([&py, &emit_py, "{events}", &events_fail]).to_string(),
            "--changed-lines-diff".into(),
            diff_pass_file.display().to_string(),
            "--enforce-changed-lines".into(),
            "--json".into(),
        ],
        &[("BRIGADE_CLAUDE_SESSION", &fp_fail)],
    );
    assert_eq!(out_fail.status.code(), Some(4));
    let fail_receipt = parse_stdout_json(&out_fail);
    assert_eq!(fail_receipt["status"], "failed");
    assert_eq!(fail_receipt["changed_lines"]["mode"], "gate");
    assert_eq!(fail_receipt["changed_lines"]["status"], "below_threshold");
    let stop_fail = run_stop_hook(home.path(), repo_fail.path(), sid_fail);
    assert_eq!(
        stop_fail["decision"], "block",
        "strict Stop hook must still block on a failed enforced large-diff run"
    );
}

#[test]
fn sidecar_read_failures_fail_closed_without_losing_verdict() {
    let Some(py) = python_exe() else {
        return;
    };
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let aux = TempDir::new().unwrap();
    init_strict_repo(repo.path());

    let diff_file = aux.path().join("large.diff");
    let emit_py = aux.path().join("emit.py");
    let events_file = aux.path().join("events.jsonl");
    fs::write(&diff_file, build_large_diff(45, 5_000, false)).unwrap();
    fs::write(&emit_py, EMIT_SCRIPT).unwrap();
    fs::write(
        &events_file,
        "{\"event\":\"pass\",\"nodeid\":\"tests/test_big.py::test_ok\",\"duration_s\":0.01,\"retry\":0,\"covered\":[]}\n",
    )
    .unwrap();

    let run_out = run_brigade(
        home.path(),
        &[
            "work".into(),
            "verify".into(),
            "run".into(),
            "--target".into(),
            repo.path().display().to_string(),
            "--argv-json".into(),
            json!([py, emit_py, "{events}", events_file]).to_string(),
            "--changed-lines-diff".into(),
            diff_file.display().to_string(),
            "--json".into(),
        ],
        &[],
    );
    assert_eq!(run_out.status.code(), Some(0));
    let receipt = parse_stdout_json(&run_out);
    let run_id = receipt["run_id"].as_str().unwrap().to_string();
    let run_dir = repo.path().join(".brigade/work/verify-runs").join(&run_id);
    let sidecar_path = run_dir.join(CHANGED_LINES_SIDECAR_FILENAME);
    let original_sidecar = fs::read(&sidecar_path).unwrap();
    let original_receipt = fs::read(run_dir.join("receipt.json")).unwrap();

    let show = || {
        let out = run_brigade(
            home.path(),
            &[
                "work".into(),
                "verify".into(),
                "show".into(),
                run_id.clone(),
                "--target".into(),
                repo.path().display().to_string(),
                "--json".into(),
            ],
            &[],
        );
        assert_eq!(out.status.code(), Some(0));
        parse_stdout_json(&out)
    };

    // 1. Tampered sidecar (sha256 mismatch) -> fails closed, verdict preserved.
    let mut tampered = original_sidecar.clone();
    tampered[0] = b' ';
    fs::write(&sidecar_path, &tampered).unwrap();
    let shown = show();
    assert_eq!(shown["status"], "completed");
    assert_eq!(shown["changed_lines"]["status"], "below_threshold");
    assert_eq!(shown["changed_lines"]["files"], json!([]));
    assert_eq!(shown["changed_lines"]["detail"]["storage"], "unavailable");
    assert!(
        shown["changed_lines"]["detail"]["error"]
            .as_str()
            .unwrap()
            .contains("sha256"),
        "expected sha256 error, got: {:?}",
        shown["changed_lines"]["detail"]["error"]
    );

    // 2. Non-owner-only permissions (0644 on Unix) -> fails closed, verdict preserved.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(&sidecar_path, &original_sidecar).unwrap();
        fs::set_permissions(&sidecar_path, fs::Permissions::from_mode(0o644)).unwrap();
        let shown = show();
        assert_eq!(shown["status"], "completed");
        assert_eq!(shown["changed_lines"]["files"], json!([]));
        assert_eq!(shown["changed_lines"]["detail"]["storage"], "unavailable");
        assert!(
            shown["changed_lines"]["detail"]["error"]
                .as_str()
                .unwrap()
                .contains("owner-only")
        );
    }

    // 3. Symlinked sidecar (Unix) -> fails closed, verdict preserved.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let outside = aux.path().join("outside-sidecar.json");
        fs::write(&outside, &original_sidecar).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&sidecar_path).unwrap();
        symlink(&outside, &sidecar_path).unwrap();
        let shown = show();
        assert_eq!(shown["status"], "completed");
        assert_eq!(shown["changed_lines"]["files"], json!([]));
        assert_eq!(shown["changed_lines"]["detail"]["storage"], "unavailable");
        assert!(shown["changed_lines"]["detail"]["error"].as_str().is_some());
    }

    // 4. Missing sidecar -> fails closed, verdict preserved.
    let _ = fs::remove_file(&sidecar_path);
    let shown = show();
    assert_eq!(shown["status"], "completed");
    assert_eq!(shown["changed_lines"]["status"], "below_threshold");
    assert_eq!(shown["changed_lines"]["files"], json!([]));
    assert_eq!(shown["changed_lines"]["detail"]["storage"], "unavailable");

    // 5. Path traversal in receipt's detail.path -> fails closed, verdict preserved.
    let mut edited: Value = serde_json::from_slice(&original_receipt).unwrap();
    edited["changed_lines"]["detail"]["path"] = json!("../escaped.json");
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string_pretty(&edited).unwrap(),
    )
    .unwrap();
    let shown = show();
    assert_eq!(shown["status"], "completed");
    assert_eq!(shown["changed_lines"]["files"], json!([]));
    assert_eq!(shown["changed_lines"]["detail"]["storage"], "unavailable");
    assert!(
        shown["changed_lines"]["detail"]["error"]
            .as_str()
            .unwrap()
            .contains("unsafe")
    );

    // 6. Sidecar summary mismatch (valid sha256/bytes/mode, but totals altered) -> fails closed.
    let mut altered_cl: ChangedLinesReport = serde_json::from_slice(&original_sidecar).unwrap();
    altered_cl.gated.covered_lines = 999_999;
    let altered_bytes = serde_json::to_vec(&altered_cl).unwrap();
    fs::write(&sidecar_path, &altered_bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sidecar_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut edited_hash: Value = serde_json::from_slice(&original_receipt).unwrap();
    // Compute matching sha256/bytes so only the summary-mismatch check trips.
    let altered_hash = brigade_verify_engine::sha256_hex(&altered_bytes);
    edited_hash["changed_lines"]["detail"]["sha256"] = json!(altered_hash);
    edited_hash["changed_lines"]["detail"]["bytes"] = json!(altered_bytes.len());
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string_pretty(&edited_hash).unwrap(),
    )
    .unwrap();
    let shown = show();
    assert_eq!(shown["status"], "completed");
    assert_eq!(shown["changed_lines"]["files"], json!([]));
    assert_eq!(shown["changed_lines"]["detail"]["storage"], "unavailable");
    assert!(
        shown["changed_lines"]["detail"]["error"]
            .as_str()
            .unwrap()
            .contains("summary mismatch"),
        "expected summary mismatch error, got: {:?}",
        shown["changed_lines"]["detail"]["error"]
    );

    // Restore valid sidecar (0600) for remaining metadata and hardlink checks.
    fs::write(&sidecar_path, &original_sidecar).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sidecar_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 7. Missing detail.bytes -> fails closed, verdict preserved.
    let mut missing_bytes: Value = serde_json::from_slice(&original_receipt).unwrap();
    missing_bytes["changed_lines"]["detail"]
        .as_object_mut()
        .unwrap()
        .remove("bytes");
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string_pretty(&missing_bytes).unwrap(),
    )
    .unwrap();
    let shown = show();
    assert_eq!(shown["status"], "completed");
    assert_eq!(shown["changed_lines"]["files"], json!([]));
    assert_eq!(shown["changed_lines"]["detail"]["storage"], "unavailable");
    assert!(
        shown["changed_lines"]["detail"]["error"]
            .as_str()
            .unwrap()
            .contains("byte length"),
        "expected missing byte length error, got: {:?}",
        shown["changed_lines"]["detail"]["error"]
    );

    // 8. Mismatched detail.bytes -> fails closed, verdict preserved.
    let mut wrong_bytes: Value = serde_json::from_slice(&original_receipt).unwrap();
    wrong_bytes["changed_lines"]["detail"]["bytes"] = json!(original_sidecar.len() + 1);
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string_pretty(&wrong_bytes).unwrap(),
    )
    .unwrap();
    let shown = show();
    assert_eq!(shown["status"], "completed");
    assert_eq!(shown["changed_lines"]["files"], json!([]));
    assert_eq!(shown["changed_lines"]["detail"]["storage"], "unavailable");
    assert!(
        shown["changed_lines"]["detail"]["error"]
            .as_str()
            .unwrap()
            .contains("size mismatch"),
        "expected size mismatch error, got: {:?}",
        shown["changed_lines"]["detail"]["error"]
    );

    // 9. Mismatched detail.*_count (valid sha256/bytes/summary, inconsistent files_count) -> fails closed.
    let mut wrong_count: Value = serde_json::from_slice(&original_receipt).unwrap();
    wrong_count["changed_lines"]["detail"]["files_count"] = json!(999);
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string_pretty(&wrong_count).unwrap(),
    )
    .unwrap();
    let shown = show();
    assert_eq!(shown["status"], "completed");
    assert_eq!(shown["changed_lines"]["files"], json!([]));
    assert_eq!(shown["changed_lines"]["detail"]["storage"], "unavailable");
    assert!(
        shown["changed_lines"]["detail"]["error"]
            .as_str()
            .unwrap()
            .contains("detail count mismatch"),
        "expected detail count mismatch error, got: {:?}",
        shown["changed_lines"]["detail"]["error"]
    );

    // 10. Hardlinked sidecar (nlink > 1 on Unix) -> fails closed, verdict preserved.
    #[cfg(unix)]
    {
        fs::write(run_dir.join("receipt.json"), &original_receipt).unwrap();
        let hardlink_path = run_dir.join("hardlink-changed-lines.json");
        fs::hard_link(&sidecar_path, &hardlink_path).unwrap();
        let shown = show();
        let _ = fs::remove_file(&hardlink_path);
        assert_eq!(shown["status"], "completed");
        assert_eq!(shown["changed_lines"]["files"], json!([]));
        assert_eq!(shown["changed_lines"]["detail"]["storage"], "unavailable");
        assert!(
            shown["changed_lines"]["detail"]["error"]
                .as_str()
                .unwrap()
                .contains("single-link"),
            "expected single-link hardlink error, got: {:?}",
            shown["changed_lines"]["detail"]["error"]
        );
    }
}

#[test]
fn legacy_receipt_without_detail_field_still_parses_in_runs_show_and_stop_hook() {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    init_strict_repo(repo.path());

    let sid = "sess-legacy-receipt";
    let fp = write_strict_session_state(repo.path(), sid);
    let run_id = "20260101-000200-work-verify-legacy";
    let run_dir = repo.path().join(".brigade/work/verify-runs").join(run_id);
    fs::create_dir_all(&run_dir).unwrap();

    let tree_fp = git(repo.path(), &["rev-parse", "HEAD^{tree}"]);
    // Legacy receipt shape: inline `changed_lines` with NO `detail` key.
    let legacy_receipt = json!({
        "schema_version": 2,
        "run_id": run_id,
        "target": repo.path().canonicalize().unwrap().display().to_string(),
        "status": "completed",
        "returncode": 0,
        "tree_fingerprint": tree_fp,
        "started_at": "2026-01-01T00:02:00+00:00",
        "completed_at": "2026-01-01T00:02:05+00:00",
        "commands": [],
        "harness_session": {
            "harness": "claude",
            "fingerprint": fp
        },
        "changed_lines": {
            "schema": CHANGED_LINES_SCHEMA,
            "mode": "shadow",
            "status": "pass",
            "threshold_bps": 8000,
            "threshold_source": "default",
            "executable_rule": "v1: measured .py/.rs/.go; excludes blank, line-comment, and punctuation-only lines",
            "gated": {
                "files": 1,
                "executable_lines": 2,
                "covered_lines": 2,
                "uncovered_lines": 0,
                "rate_bps": 10000
            },
            "all_measured": {
                "files": 1,
                "executable_lines": 2,
                "covered_lines": 2,
                "uncovered_lines": 0,
                "rate_bps": 10000
            },
            "files": [{
                "path": "src.py",
                "change": "modified",
                "language": "python",
                "changed_lines": 2,
                "executable_lines": 2,
                "covered_lines": 2,
                "rate_bps": 10000,
                "coverage_observed": true,
                "uncovered_lines": [],
                "non_executable_lines": [],
                "waiver": null
            }],
            "unmeasured_files": [],
            "binary_files": [],
            "deleted_files": [],
            "unused_waivers": [],
            "coverage": {
                "event_streams": 1,
                "covered_ranges": 1,
                "merged_ranges": 1,
                "covered_paths": 1
            },
            "diff": null,
            "policy": null
        }
    });
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string_pretty(&legacy_receipt).unwrap(),
    )
    .unwrap();

    // Strict Stop hook still accepts legacy receipt without `detail`.
    assert_eq!(
        run_stop_hook(home.path(), repo.path(), sid),
        json!({}),
        "strict Stop hook must still accept legacy receipt without `detail`"
    );

    // `work verify runs --json` parses legacy receipt.
    let runs_out = run_brigade(
        home.path(),
        &[
            "work".into(),
            "verify".into(),
            "runs".into(),
            "--target".into(),
            repo.path().display().to_string(),
            "--json".into(),
        ],
        &[],
    );
    assert_eq!(runs_out.status.code(), Some(0));
    let runs_json = parse_stdout_json(&runs_out);
    assert_eq!(runs_json["runs"][0]["run_id"], run_id);

    // `work verify show --json` preserves inline files and detail == None.
    let show_out = run_brigade(
        home.path(),
        &[
            "work".into(),
            "verify".into(),
            "show".into(),
            run_id.into(),
            "--target".into(),
            repo.path().display().to_string(),
            "--json".into(),
        ],
        &[],
    );
    assert_eq!(show_out.status.code(), Some(0));
    let shown = parse_stdout_json(&show_out);
    let cl: ChangedLinesReport =
        serde_json::from_value(shown["changed_lines"].clone()).expect("decode legacy report");
    assert_eq!(cl.detail, None);
    assert_eq!(cl.files.len(), 1);
    assert_eq!(cl.files[0].path, "src.py");
    let _view = ReceiptView::from_json(&shown).expect("ReceiptView round-trip");
}

#[test]
fn omitted_detail_receipt_preserves_verdict_in_show_runs_and_stop_hook() {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    init_strict_repo(repo.path());

    let sid = "sess-omitted-detail";
    let fp = write_strict_session_state(repo.path(), sid);
    let run_id = "20260101-000200-work-verify-omitted";
    let run_dir = repo.path().join(".brigade/work/verify-runs").join(run_id);
    fs::create_dir_all(&run_dir).unwrap();

    let tree_fp = git(repo.path(), &["rev-parse", "HEAD^{tree}"]);
    let omitted_receipt = json!({
        "schema_version": 2,
        "run_id": run_id,
        "target": repo.path().canonicalize().unwrap().display().to_string(),
        "status": "completed",
        "returncode": 0,
        "tree_fingerprint": tree_fp,
        "started_at": "2026-01-01T00:02:00+00:00",
        "completed_at": "2026-01-01T00:02:05+00:00",
        "commands": [],
        "harness_session": {
            "harness": "claude",
            "fingerprint": fp
        },
        "changed_lines": {
            "schema": CHANGED_LINES_SCHEMA,
            "mode": "gate",
            "status": "pass",
            "threshold_bps": 8000,
            "threshold_source": "default",
            "executable_rule": "v1: measured .py/.rs/.go; excludes blank, line-comment, and punctuation-only lines",
            "gated": {
                "files": 100,
                "executable_lines": 5000,
                "covered_lines": 5000,
                "uncovered_lines": 0,
                "rate_bps": 10000
            },
            "all_measured": {
                "files": 100,
                "executable_lines": 5000,
                "covered_lines": 5000,
                "uncovered_lines": 0,
                "rate_bps": 10000
            },
            "files": [],
            "unmeasured_files": [],
            "binary_files": [],
            "deleted_files": [],
            "unused_waivers": [],
            "coverage": {
                "event_streams": 1,
                "covered_ranges": 100,
                "merged_ranges": 100,
                "covered_paths": 100
            },
            "diff": null,
            "policy": null,
            "detail": {
                "storage": "omitted",
                "bytes": 40000000,
                "files_count": 100,
                "unmeasured_files_count": 0,
                "binary_files_count": 0,
                "deleted_files_count": 0,
                "unused_waivers_count": 0,
                "error": "changed_lines detail (40000000 bytes) exceeds sidecar limit (33554432 bytes); detail omitted"
            }
        }
    });
    fs::write(
        run_dir.join("receipt.json"),
        serde_json::to_string_pretty(&omitted_receipt).unwrap(),
    )
    .unwrap();

    // Stop hook accepts passing verdict even when detail was omitted.
    assert_eq!(run_stop_hook(home.path(), repo.path(), sid), json!({}));

    // `work verify show --json` keeps storage="omitted" and verdict="pass".
    let show_out = run_brigade(
        home.path(),
        &[
            "work".into(),
            "verify".into(),
            "show".into(),
            run_id.into(),
            "--target".into(),
            repo.path().display().to_string(),
            "--json".into(),
        ],
        &[],
    );
    assert_eq!(show_out.status.code(), Some(0));
    let shown = parse_stdout_json(&show_out);
    let cl: ChangedLinesReport = serde_json::from_value(shown["changed_lines"].clone()).unwrap();
    assert_eq!(cl.status, ChangedLinesStatus::Pass);
    assert!(cl.files.is_empty());
    let detail = cl.detail.as_ref().unwrap();
    assert_eq!(detail.storage, ChangedLinesDetailStorage::Omitted);
    assert!(
        detail
            .error
            .as_deref()
            .unwrap()
            .contains("exceeds sidecar limit")
    );
}
