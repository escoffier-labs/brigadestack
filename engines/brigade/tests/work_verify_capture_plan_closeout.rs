//! Focused integration tests for `brigade work verify run --capture`,
//! `--capture-kind`, `--code-graph-timeout`, `work verify plan`, and `work closeout`.
//!
//! All tests use isolated temporary directories and temp HOME/XDG env vars.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn run_brigade(home: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(brigade_bin());
    cmd.args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env_remove("BRIGADE_CLAUDE_SESSION")
        .env_remove("BRIGADE_AGENT_SESSION")
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .env_remove("BRIGADE_RUN_ID")
        .env_remove("BRIGADE_CODE_GRAPH_BIN")
        .env_remove("BRIGADE_CODE_GRAPH_DB");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn brigade")
}

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    fs::write(dir.join("README.md"), "hello\n").unwrap();
    run(&["add", "README.md"]);
    run(&["commit", "-m", "initial"]);
}

#[test]
fn work_verify_run_capture_stamps_receipt_and_appends_outcome() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    // Start a work session so producer_work_session_id is stamped.
    let start = run_brigade(
        &home,
        &[
            "work",
            "start",
            "capture test",
            "--target",
            repo.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(
        start.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&start.stderr)
    );
    let session_id = fs::read_to_string(repo.join(".brigade/work/current"))
        .unwrap()
        .trim()
        .to_string();

    let out = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
            "--capture",
            "brigade-work",
            "--capture-kind",
            "card",
            "--code-graph-timeout",
            "2.5",
            "--json",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(receipt["status"], "completed");
    assert_eq!(receipt["producer_work_session_id"], session_id);
    assert_eq!(receipt["outcome_capture"]["artifact_id"], "brigade-work");
    assert_eq!(receipt["outcome_capture"]["artifact_kind"], "card");
    assert!(receipt["outcome_scoreability"].is_object());

    // Verify outcome ledger record was written.
    let records_path = repo.join("memory/outcome/records.jsonl");
    assert!(records_path.is_file(), "outcome records.jsonl must exist");
    let raw = fs::read_to_string(&records_path).unwrap();
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1);
    let rec: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(rec["artifact_id"], "brigade-work");
    assert_eq!(rec["artifact_kind"], "card");
    assert_eq!(rec["signal_value"], 1);
}

#[test]
fn work_verify_run_capture_auto_observes_session_skills_and_falls_back() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    // Without observed skills, --capture auto falls back to brigade-work.
    let fallback = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
            "--capture",
            "auto",
            "--json",
        ],
        &[],
    );
    assert_eq!(fallback.status.code(), Some(0));
    let fb_json: Value = serde_json::from_slice(&fallback.stdout).unwrap();
    assert_eq!(fb_json["outcome_capture"]["artifact_id"], "brigade-work");
    assert!(
        fb_json["outcome_capture"]
            .get("attribution_source")
            .is_none()
    );

    // Register demo-skill on disk and seed an observed skill in hook state.
    let skill_dir = repo.join(".claude/skills/demo-skill");
    fs::create_dir_all(&skill_dir).unwrap();
    fs::write(skill_dir.join("SKILL.md"), "# demo-skill\n").unwrap();

    let fp = "0123456789abcdef";
    let hook_dir = repo.join(".brigade/work/claude-hooks/sessions");
    fs::create_dir_all(&hook_dir).unwrap();
    let state = json!({
        "session_fingerprint": fp,
        "skill_invocations": [{"skill": "demo-skill"}]
    });
    fs::write(hook_dir.join(format!("{fp}.json")), state.to_string()).unwrap();

    let observed = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
            "--no-reuse",
            "--capture",
            "auto",
            "--json",
        ],
        &[("BRIGADE_CLAUDE_SESSION", fp)],
    );
    assert_eq!(
        observed.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&observed.stderr)
    );
    let obs_json: Value = serde_json::from_slice(&observed.stdout).unwrap();
    assert_eq!(obs_json["outcome_capture"]["artifact_id"], "demo-skill");
    assert_eq!(
        obs_json["outcome_capture"]["attribution_source"],
        "session_observed"
    );
    assert_eq!(
        obs_json["outcome_capture"]["observed_artifact_ids"],
        json!(["demo-skill"])
    );
}

#[test]
fn work_verify_run_code_graph_timeout_and_capture_before_retry_validation() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    // Non-positive --code-graph-timeout exits 2.
    let bad_timeout = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
            "--code-graph-timeout",
            "0",
        ],
        &[],
    );
    assert_eq!(bad_timeout.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_timeout.stderr)
            .contains("--code-graph-timeout must be a positive number")
    );

    // Failing run without capture, then retry with capture_before_retry = block -> exit 1.
    let fail_run = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "false",
        ],
        &[],
    );
    assert_eq!(fail_run.status.code(), Some(1));

    fs::create_dir_all(repo.join(".brigade")).unwrap();
    fs::write(
        repo.join(".brigade/config.json"),
        json!({"capture_before_retry": "block"}).to_string(),
    )
    .unwrap();

    let blocked = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "false",
        ],
        &[],
    );
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&blocked.stderr).contains("brigade outcome capture brigade-work")
    );
}

#[test]
fn work_verify_plan_handles_commands_blockers_and_mutual_exclusion() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    // Mutual exclusion -> exit 2.
    let conflict = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "plan",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
            "--manifest",
            "demo",
        ],
        &[],
    );
    assert_eq!(conflict.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&conflict.stderr)
            .contains("--manifest and --command are mutually exclusive")
    );

    // No command and no graph index -> blocker, exit 1.
    let empty = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "plan",
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(empty.status.code(), Some(1));
    let empty_json: Value = serde_json::from_slice(&empty.stdout).unwrap();
    assert_eq!(empty_json["commands"], json!([]));
    assert!(!empty_json["blockers"].as_array().unwrap().is_empty());
    assert_eq!(empty_json["graph_impact"]["degraded"], true);

    // Valid --command -> exit 0, text output contains expected headers.
    let planned = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "plan",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
        ],
        &[],
    );
    assert_eq!(
        planned.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&planned.stderr)
    );
    let text = String::from_utf8_lossy(&planned.stdout);
    assert!(text.contains("work verify plan:"));
    assert!(text.contains("commands: 1"));
    assert!(text.contains("- true"));
    assert!(text.contains("run (POSIX shell):"));
}

#[test]
fn work_closeout_evaluates_session_and_writes_packet() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);

    // No sessions -> exit 1.
    let none = run_brigade(
        &home,
        &["work", "closeout", "--target", repo.to_str().unwrap()],
        &[],
    );
    assert_eq!(none.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&none.stderr).contains("no work sessions found"));

    // Start a session, run a passing verification receipt while active, then end session.
    let start = run_brigade(
        &home,
        &[
            "work",
            "start",
            "closeout test",
            "--target",
            repo.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(
        start.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&start.stderr)
    );
    let session_id = fs::read_to_string(repo.join(".brigade/work/current"))
        .unwrap()
        .trim()
        .to_string();

    // Active session without verify receipt -> incomplete, exit 1.
    let early = run_brigade(
        &home,
        &[
            "work",
            "closeout",
            &session_id,
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(early.status.code(), Some(1));
    let early_json: Value = serde_json::from_slice(&early.stdout).unwrap();
    assert_eq!(early_json["status"], "incomplete");
    assert!(Path::new(early_json["path"].as_str().unwrap()).is_file());
    assert!(Path::new(early_json["markdown_path"].as_str().unwrap()).is_file());

    // Record passing verification receipt tied to the active session.
    let verify = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
            "--json",
        ],
        &[],
    );
    assert_eq!(verify.status.code(), Some(0));

    // End the session.
    let end = run_brigade(
        &home,
        &["work", "end", "--target", repo.to_str().unwrap()],
        &[],
    );
    assert_eq!(
        end.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&end.stderr)
    );

    // Closeout now succeeds with status = ready, exit 0.
    let ready = run_brigade(
        &home,
        &[
            "work",
            "closeout",
            &session_id,
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        ready.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&ready.stdout),
        String::from_utf8_lossy(&ready.stderr)
    );
    let ready_json: Value = serde_json::from_slice(&ready.stdout).unwrap();
    assert_eq!(ready_json["status"], "ready");
    assert_eq!(ready_json["ready"], true);
    assert_eq!(ready_json["blockers"], json!([]));
    assert_eq!(ready_json["verification"]["eligible"], true);
    assert!(Path::new(ready_json["path"].as_str().unwrap()).is_file());
    assert!(Path::new(ready_json["markdown_path"].as_str().unwrap()).is_file());

    // Editing a tracked file after verification must make closeout incomplete (stale tree).
    fs::write(repo.join("README.md"), "modified after verify\n").unwrap();
    let stale = run_brigade(
        &home,
        &[
            "work",
            "closeout",
            &session_id,
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(stale.status.code(), Some(1));
    let stale_json: Value = serde_json::from_slice(&stale.stdout).unwrap();
    assert_eq!(stale_json["status"], "incomplete");
    assert_eq!(stale_json["ready"], false);
    assert_eq!(stale_json["verification"]["reason"], "tree_changed");
}
