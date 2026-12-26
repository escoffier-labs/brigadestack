//! Focused integration tests for `brigade work verify run --capture`,
//! `--capture-kind`, `--code-graph-timeout`, `work verify plan`, and `work closeout`.
//!
//! All tests use isolated temporary directories and temp HOME/XDG env vars.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

fn make_repo() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo);
    (tmp, home, repo)
}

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

    // Active session without verify receipt -> blocked, exit 1.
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
    assert_eq!(early_json["status"], "blocked");
    assert!(early_json["ci_verification"].is_object());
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
    // session.json should be updated with the closeout summary.
    let session_json_path =
        Path::new(ready_json["session"]["path"].as_str().unwrap()).join("session.json");
    let updated_session: Value =
        serde_json::from_str(&fs::read_to_string(&session_json_path).unwrap()).unwrap();
    assert_eq!(updated_session["closeout"]["ready"], true);
    assert_eq!(
        updated_session["closeout"]["closeout_id"],
        ready_json["closeout_id"]
    );

    // Editing a tracked file after verification must make closeout blocked (stale tree).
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
    assert_eq!(stale_json["status"], "blocked");
    assert_eq!(stale_json["ready"], false);
    assert_eq!(stale_json["verification"]["reason"], "tree_changed");
}

#[test]
fn work_verify_run_capture_fingerprints_bundles_cards_and_uses_receipt_ts() {
    let (_tmp, home, repo) = make_repo();
    let skill_dir = repo.join(".claude/skills/bundle-skill");
    fs::create_dir_all(&skill_dir).unwrap();
    fs::write(skill_dir.join("SKILL.md"), "# bundle skill\n").unwrap();

    let run1 = run_brigade(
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
            "bundle-skill",
            "--json",
        ],
        &[],
    );
    assert_eq!(run1.status.code(), Some(0));
    let receipt1: Value = serde_json::from_slice(&run1.stdout).unwrap();

    // Add a helper file to the skill bundle and re-capture; fingerprint must change and be bare 64-char hex.
    fs::write(skill_dir.join("helper.sh"), "#!/bin/sh\necho hi\n").unwrap();
    let run2 = run_brigade(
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
            "bundle-skill",
            "--json",
        ],
        &[],
    );
    assert_eq!(run2.status.code(), Some(0));

    // Card with [[linked]] closure.
    let cards_dir = repo.join("memory/cards");
    fs::create_dir_all(&cards_dir).unwrap();
    fs::write(cards_dir.join("root-card.md"), "See [[helper-card]]\n").unwrap();
    fs::write(cards_dir.join("helper-card.md"), "v1\n").unwrap();
    let run3 = run_brigade(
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
            "root-card",
            "--capture-kind",
            "card",
            "--json",
        ],
        &[],
    );
    assert_eq!(run3.status.code(), Some(0));

    fs::write(cards_dir.join("helper-card.md"), "v2\n").unwrap();
    let run4 = run_brigade(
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
            "root-card",
            "--capture-kind",
            "card",
            "--json",
        ],
        &[],
    );
    assert_eq!(run4.status.code(), Some(0));

    let ledger_raw = fs::read_to_string(repo.join("memory/outcome/records.jsonl")).unwrap();
    let recs: Vec<Value> = ledger_raw
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(recs.len(), 4);

    let fp1 = recs[0]["content_fingerprint"].as_str().unwrap();
    let fp2 = recs[1]["content_fingerprint"].as_str().unwrap();
    let fp3 = recs[2]["content_fingerprint"].as_str().unwrap();
    let fp4 = recs[3]["content_fingerprint"].as_str().unwrap();
    for fp in [fp1, fp2, fp3, fp4] {
        assert_eq!(fp.len(), 64, "expected bare 64-char hex, got {fp}");
        assert!(fp.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    assert_ne!(
        fp1, fp2,
        "adding bundle helper must change skill fingerprint"
    );
    assert_ne!(
        fp3, fp4,
        "editing linked card must change referrer card fingerprint"
    );
    assert_eq!(
        recs[0]["ts"], receipt1["completed_at"],
        "OutcomeRecord.ts must match receipt completed_at"
    );
}

#[test]
fn work_verify_run_capture_before_retry_quoting_and_config_validation() {
    let (_tmp, home, repo) = make_repo();
    fs::create_dir_all(repo.join(".brigade")).unwrap();

    // Boolean code_graph_delta_timeout_seconds must be rejected.
    fs::write(
        repo.join(".brigade/config.json"),
        r#"{"code_graph_delta_timeout_seconds": true}"#,
    )
    .unwrap();
    let bad_bool = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
        ],
        &[],
    );
    assert_eq!(bad_bool.status.code(), Some(2));

    // Quoted command normalization: `echo 'foo'` must match `echo foo` under block mode.
    fs::write(
        repo.join(".brigade/config.json"),
        r#"{"capture_before_retry": "block", "code_graph_delta_timeout_seconds": 1.5}"#,
    )
    .unwrap();
    let fail_quoted = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "false 'foo'",
        ],
        &[],
    );
    assert_ne!(fail_quoted.status.code(), Some(0));

    let blocked_unquoted = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "false foo",
        ],
        &[],
    );
    let blocked_stderr = String::from_utf8_lossy(&blocked_unquoted.stderr);
    assert_eq!(
        blocked_unquoted.status.code(),
        Some(1),
        "quote normalization must block retry; stderr={blocked_stderr}"
    );
    assert!(
        blocked_stderr.contains("brigade outcome capture"),
        "expected capture_before_retry block message; stderr={blocked_stderr}"
    );

    // Off mode allows retry without blocking.
    fs::write(
        repo.join(".brigade/config.json"),
        r#"{"capture_before_retry": "off"}"#,
    )
    .unwrap();
    let off_retry = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "false foo",
        ],
        &[],
    );
    assert_eq!(off_retry.status.code(), Some(1));

    // --capture --json must emit stderr and return non-zero if ledger write fails.
    fs::create_dir_all(repo.join("memory/outcome/records.jsonl")).unwrap();
    let ledger_err = run_brigade(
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
            "--json",
        ],
        &[],
    );
    assert_ne!(ledger_err.status.code(), Some(0));
    assert!(
        !ledger_err.stderr.is_empty(),
        "expected error on stderr in --json mode"
    );
}

#[test]
fn work_verify_run_capture_auto_handles_dot_slash_and_rejects_absolute_paths() {
    let (_tmp, home, repo) = make_repo();
    for skill in ["rel-skill", "abs-skill"] {
        let dir = repo.join(".claude/skills").join(skill);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("SKILL.md"), format!("# {skill}\n")).unwrap();
    }
    let fp = "abcdef0123456789";
    let hook_dir = repo.join(".brigade/work/claude-hooks/sessions");
    fs::create_dir_all(&hook_dir).unwrap();
    fs::write(
        hook_dir.join(format!("{fp}.json")),
        serde_json::to_string_pretty(&json!({
            "session_fingerprint": fp,
            "skills_used": [],
            "read_files": [
                "./.claude/skills/rel-skill/SKILL.md",
                "/.claude/skills/abs-skill/SKILL.md"
            ]
        }))
        .unwrap(),
    )
    .unwrap();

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
            "auto",
            "--json",
        ],
        &[("BRIGADE_CLAUDE_SESSION", fp)],
    );
    assert_eq!(out.status.code(), Some(0));
    let receipt: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(receipt["outcome_capture"]["artifact_id"], "rel-skill");
    let ledger_raw = fs::read_to_string(repo.join("memory/outcome/records.jsonl")).unwrap();
    let ids: Vec<String> = ledger_raw
        .lines()
        .map(|l| {
            serde_json::from_str::<Value>(l).unwrap()["artifact_id"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(ids, vec!["rel-skill".to_string()]);
}

#[test]
fn work_closeout_parity_edge_cases() {
    let (_tmp, home, repo) = make_repo();

    // Create two sessions with a shared prefix to verify ambiguous prefix exits with code 2.
    let s1 = run_brigade(
        &home,
        &["work", "start", "alpha", "--target", repo.to_str().unwrap()],
        &[],
    );
    assert_eq!(s1.status.code(), Some(0));
    let _ = run_brigade(
        &home,
        &["work", "end", "--target", repo.to_str().unwrap()],
        &[],
    );
    let s2 = run_brigade(
        &home,
        &["work", "start", "beta", "--target", repo.to_str().unwrap()],
        &[],
    );
    assert_eq!(s2.status.code(), Some(0));
    let _ = run_brigade(
        &home,
        &["work", "end", "--target", repo.to_str().unwrap()],
        &[],
    );

    let ambig = run_brigade(
        &home,
        &[
            "work",
            "closeout",
            "20",
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        ambig.status.code(),
        Some(2),
        "ambiguous prefix must exit 2; stderr={}",
        String::from_utf8_lossy(&ambig.stderr)
    );

    // Non-Git directory must fail closed with reason `tree_unreadable`.
    let non_git = TempDir::new().unwrap();
    let ng_start = run_brigade(
        &home,
        &[
            "work",
            "start",
            "nongit",
            "--target",
            non_git.path().to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(ng_start.status.code(), Some(0));
    let _ = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            non_git.path().to_str().unwrap(),
            "--command",
            "true",
        ],
        &[],
    );
    let _ = run_brigade(
        &home,
        &["work", "end", "--target", non_git.path().to_str().unwrap()],
        &[],
    );
    let ng_closeout = run_brigade(
        &home,
        &[
            "work",
            "closeout",
            "--target",
            non_git.path().to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(ng_closeout.status.code(), Some(1));
    let ng_json: Value = serde_json::from_slice(&ng_closeout.stdout).unwrap();
    assert_eq!(ng_json["status"], "blocked");
    assert_eq!(ng_json["ready"], false);
    assert_eq!(ng_json["verification"]["reason"], "tree_unreadable");
}

#[test]
fn work_closeout_harness_fallback_timestamps_and_canceled_skip() {
    let (_tmp, home, repo) = make_repo();
    let start = run_brigade(
        &home,
        &[
            "work",
            "start",
            "legacy-harness",
            "--target",
            repo.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(start.status.code(), Some(0));
    let session_id = fs::read_to_string(repo.join(".brigade/work/current"))
        .unwrap()
        .trim()
        .to_string();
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
    let verify_json: Value = serde_json::from_slice(&verify.stdout).unwrap();
    let run_dir = PathBuf::from(verify_json["path"].as_str().unwrap());
    let _ = run_brigade(
        &home,
        &["work", "end", "--target", repo.to_str().unwrap()],
        &[],
    );

    // Rewrite session & receipt to test legacy harness_session fallback with Z vs +00:00 timestamps.
    let session_json_path = repo
        .join(".brigade/work")
        .join(&session_id)
        .join("session.json");
    let mut sess: Value =
        serde_json::from_str(&fs::read_to_string(&session_json_path).unwrap()).unwrap();
    sess["started_at"] = json!("2026-01-01T10:00:00+00:00");
    sess["ended_at"] = json!("2026-01-01T11:00:00+00:00");
    sess["harness_session"] = json!({"harness": "claude", "fingerprint": "1122334455667788"});
    fs::write(
        &session_json_path,
        serde_json::to_string_pretty(&sess).unwrap(),
    )
    .unwrap();

    let receipt_path = run_dir.join("receipt.json");
    let mut rec: Value = serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    rec.as_object_mut()
        .unwrap()
        .remove("producer_work_session_id");
    rec["harness_session"] = json!({"harness": "claude", "fingerprint": "1122334455667788"});
    rec["started_at"] = json!("2026-01-01T10:15:00Z");
    rec["completed_at"] = json!("2026-01-01T10:20:00Z");
    fs::write(&receipt_path, serde_json::to_string_pretty(&rec).unwrap()).unwrap();

    // Add a newer canceled receipt that must be skipped in favor of the passing receipt.
    let canceled_dir = repo.join(".brigade/work/verify-runs/20991231-235959-work-verify-cccccc");
    fs::create_dir_all(&canceled_dir).unwrap();
    let mut canceled = rec.clone();
    canceled["run_id"] = json!("20991231-235959-work-verify-cccccc");
    canceled["status"] = json!("canceled");
    canceled["started_at"] = json!("2026-01-01T10:30:00Z");
    canceled["completed_at"] = json!("2026-01-01T10:31:00Z");
    fs::write(
        canceled_dir.join("receipt.json"),
        serde_json::to_string_pretty(&canceled).unwrap(),
    )
    .unwrap();

    let ok_closeout = run_brigade(
        &home,
        &[
            "work",
            "closeout",
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        ok_closeout.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&ok_closeout.stdout),
        String::from_utf8_lossy(&ok_closeout.stderr)
    );
    let ok_json: Value = serde_json::from_slice(&ok_closeout.stdout).unwrap();
    assert_eq!(ok_json["status"], "ready");
    assert_eq!(ok_json["ready"], true);

    // Move receipt completed_at past session ended_at -> must NOT match.
    rec["completed_at"] = json!("2026-01-01T11:05:00Z");
    fs::write(&receipt_path, serde_json::to_string_pretty(&rec).unwrap()).unwrap();
    let late_closeout = run_brigade(
        &home,
        &[
            "work",
            "closeout",
            "--target",
            repo.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(late_closeout.status.code(), Some(1));
    let late_json: Value = serde_json::from_slice(&late_closeout.stdout).unwrap();
    assert_eq!(late_json["status"], "blocked");
    assert_eq!(late_json["ready"], false);
}

#[test]
fn work_verify_plan_stub_code_graph_and_warn_retry_config() {
    let (_tmp, home, repo) = make_repo();
    fs::create_dir_all(repo.join(".brigade")).unwrap();

    // Negative code_graph_delta_timeout_seconds must exit 2.
    fs::write(
        repo.join(".brigade/config.json"),
        r#"{"code_graph_delta_timeout_seconds": -2.0}"#,
    )
    .unwrap();
    let neg_cfg = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "true",
        ],
        &[],
    );
    assert_eq!(neg_cfg.status.code(), Some(2));

    // capture_before_retry = warn emits warning on retry but does not block.
    fs::write(
        repo.join(".brigade/config.json"),
        r#"{"capture_before_retry": "warn"}"#,
    )
    .unwrap();
    let _ = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "false warn-case",
        ],
        &[],
    );
    let warn_retry = run_brigade(
        &home,
        &[
            "work",
            "verify",
            "run",
            "--target",
            repo.to_str().unwrap(),
            "--command",
            "false warn-case",
        ],
        &[],
    );
    assert_eq!(warn_retry.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&warn_retry.stderr).contains("warning: brigade outcome capture"),
        "expected warn guidance on stderr; got: {}",
        String::from_utf8_lossy(&warn_retry.stderr)
    );

    // work verify plan with stub brigade-code-graph binary + db produces ranked tests.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let db_path = repo.join(".brigade/code-graph.db");
        fs::write(&db_path, b"stub-db").unwrap();
        let stub_bin = repo.join("stub-code-graph.sh");
        fs::write(
            &stub_bin,
            "#!/bin/sh\necho '{\"changed_files\":[\"src/app.py\"],\"affected_tests\":[{\"file_path\":\"tests/test_app.py\",\"min_hops\":1,\"via\":[\"app\"]}]}'\n",
        )
        .unwrap();
        let mut perms = fs::metadata(&stub_bin).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&stub_bin, perms).unwrap();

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
                "--file",
                "src/app.py",
                "--json",
            ],
            &[
                ("BRIGADE_CODE_GRAPH_BIN", stub_bin.to_str().unwrap()),
                ("BRIGADE_CODE_GRAPH_DB", db_path.to_str().unwrap()),
            ],
        );
        assert_eq!(
            planned.status.code(),
            Some(0),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&planned.stdout),
            String::from_utf8_lossy(&planned.stderr)
        );
        let plan_json: Value = serde_json::from_slice(&planned.stdout).unwrap();
        assert_eq!(plan_json["graph_impact"]["degraded"], false);
        assert_eq!(
            plan_json["graph_impact"]["candidates"][0]["test_path"],
            "tests/test_app.py"
        );
    }
}
