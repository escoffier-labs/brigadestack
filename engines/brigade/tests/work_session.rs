//! End-to-end integration tests for `brigade work start|note|end|show|list|latest|recap`.
//!
//! All tests use temporary targets and temporary HOMEs with isolated Git config.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

fn brigade(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env_remove("BRIGADE_CLAUDE_SESSION")
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .env_remove("BRIGADE_AGENT_SESSION")
        .env_remove("BRIGADE_RUN_ID")
        .output()
        .expect("run brigade")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn extract_field<'a>(text: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}: ");
    text.lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("missing `{key}:` in:\n{text}"))
}

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.name", "Brigade Test"]);
    run(&["config", "user.email", "test@example.invalid"]);
    fs::write(dir.join("README.md"), "hello\n").unwrap();
    run(&["add", "README.md"]);
    run(&["commit", "-m", "init"]);
}

#[test]
fn start_note_end_round_trip_and_force_and_handoff_inboxes() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    init_git_repo(ws.path());
    fs::write(ws.path().join("README.md"), "changed\n").unwrap();
    let target = ws.path().to_str().unwrap();

    // Start first session
    let start = brigade(
        home.path(),
        &["work", "start", "-t", target, "Build", "Work", "Loop"],
    );
    assert!(start.status.success(), "{}", stderr(&start));
    let start_out = stdout(&start);
    let session_dir = Path::new(extract_field(&start_out, "session")).to_path_buf();
    assert_eq!(extract_field(&start_out, "status"), "active");
    assert!(session_dir.join("session.json").is_file());
    assert!(session_dir.join("start.md").is_file());
    assert!(ws.path().join(".brigade/work/current").is_file());

    let payload: Value =
        serde_json::from_str(&fs::read_to_string(session_dir.join("session.json")).unwrap())
            .unwrap();
    assert_eq!(payload["status"], "active");
    assert_eq!(payload["title"], "Build Work Loop");
    assert_eq!(payload["start"]["git"]["available"], true);
    assert_eq!(payload["start"]["git"]["branch"], "main");
    assert_eq!(payload["start"]["git"]["status_format"], "z1");
    assert_eq!(payload["start"]["git"]["dirty_files"][0], " M README.md");

    // Second start without --force is refused with exit 2
    let refused = brigade(home.path(), &["work", "start", "-t", target, "Second"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(stderr(&refused).contains("error: work session already active:"));

    // Append note
    let note = brigade(
        home.path(),
        &["work", "note", "-t", target, "wired", "parser"],
    );
    assert!(note.status.success(), "{}", stderr(&note));
    let note_out = stdout(&note);
    assert_eq!(extract_field(&note_out, "note"), "wired parser");
    let notes_md = fs::read_to_string(session_dir.join("notes.md")).unwrap();
    assert!(notes_md.contains("# Brigade Work Session Notes"));
    assert!(notes_md.contains("wired parser"));

    // End without handoff
    let end = brigade(
        home.path(),
        &["work", "end", "-t", target, "--note", "done first"],
    );
    assert!(end.status.success(), "{}", stderr(&end));
    let end_out = stdout(&end);
    assert_eq!(extract_field(&end_out, "status"), "ended");
    assert!(!end_out.contains("handoff:"));
    assert!(!ws.path().join(".brigade/work/current").exists());
    assert!(session_dir.join("end.md").is_file());

    let ended_payload: Value =
        serde_json::from_str(&fs::read_to_string(session_dir.join("session.json")).unwrap())
            .unwrap();
    assert_eq!(ended_payload["status"], "ended");
    assert_eq!(ended_payload["note"], "done first");
    assert_eq!(ended_payload["notes"][0]["text"], "wired parser");
    assert!(ended_payload["ended_at"].as_str().is_some());

    // Start + force + end with --handoff using configured dogfood inbox
    let configured_inbox = ws.path().join("custom-dogfood-inbox");
    fs::create_dir_all(ws.path().join(".brigade")).unwrap();
    fs::write(
        ws.path().join(".brigade/dogfood.toml"),
        format!(
            "handoff = true\nhandoff_inbox = \"{}\"\n",
            configured_inbox.display()
        ),
    )
    .unwrap();
    let s2 = brigade(home.path(), &["work", "start", "-t", target, "Second"]);
    assert!(s2.status.success(), "{}", stderr(&s2));
    let s3 = brigade(
        home.path(),
        &["work", "start", "-t", target, "--force", "Forced"],
    );
    assert!(s3.status.success(), "{}", stderr(&s3));
    let end_cfg = brigade(
        home.path(),
        &[
            "work",
            "end",
            "-t",
            target,
            "--note",
            "handoff configured",
            "--handoff",
        ],
    );
    assert!(end_cfg.status.success(), "{}", stderr(&end_cfg));
    let cfg_handoff = Path::new(extract_field(&stdout(&end_cfg), "handoff")).to_path_buf();
    assert!(cfg_handoff.starts_with(&configured_inbox));
    assert!(cfg_handoff.is_file());
    let handoff_body = fs::read_to_string(&cfg_handoff).unwrap();
    assert!(handoff_body.contains("# Memory Handoff"));
    assert!(handoff_body.contains("- note: handoff configured"));

    // Explicit --handoff-inbox overrides configured inbox
    let explicit_inbox = ws.path().join("explicit-inbox");
    let s4 = brigade(home.path(), &["work", "start", "-t", target, "Explicit"]);
    assert!(s4.status.success(), "{}", stderr(&s4));
    let end_explicit = brigade(
        home.path(),
        &[
            "work",
            "end",
            "-t",
            target,
            "--handoff",
            "--handoff-inbox",
            explicit_inbox.to_str().unwrap(),
        ],
    );
    assert!(end_explicit.status.success(), "{}", stderr(&end_explicit));
    let explicit_handoff =
        Path::new(extract_field(&stdout(&end_explicit), "handoff")).to_path_buf();
    assert!(explicit_handoff.starts_with(&explicit_inbox));
    assert!(explicit_handoff.is_file());

    // Default inbox (.codex/memory-handoffs) when dogfood.toml is absent
    fs::remove_file(ws.path().join(".brigade/dogfood.toml")).unwrap();
    let s5 = brigade(home.path(), &["work", "start", "-t", target, "Default"]);
    assert!(s5.status.success(), "{}", stderr(&s5));
    let end_default = brigade(home.path(), &["work", "end", "-t", target, "--handoff"]);
    assert!(end_default.status.success(), "{}", stderr(&end_default));
    let default_handoff = Path::new(extract_field(&stdout(&end_default), "handoff")).to_path_buf();
    assert!(default_handoff.starts_with(ws.path().join(".codex/memory-handoffs")));
    assert!(default_handoff.is_file());
}

#[cfg(unix)]
#[test]
fn lifecycle_writes_are_owner_only_independent_of_umask() {
    use std::os::unix::fs::PermissionsExt;

    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();

    let run_umask0 = |args: &[&str]| -> Output {
        Command::new("sh")
            .args([
                "-c",
                r#"umask 0000 && exec "$@""#,
                "sh",
                env!("CARGO_BIN_EXE_brigade"),
            ])
            .args(args)
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .expect("run brigade with umask 0")
    };

    let start = run_umask0(&["work", "start", "-t", target, "Umask", "Check"]);
    assert!(start.status.success(), "{}", stderr(&start));
    let session_dir = Path::new(extract_field(&stdout(&start), "session")).to_path_buf();

    let current_mode = fs::metadata(ws.path().join(".brigade/work/current"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(current_mode, 0o600);

    let note = run_umask0(&["work", "note", "-t", target, "umask note"]);
    assert!(note.status.success(), "{}", stderr(&note));

    let inbox = ws.path().join("umask-inbox");
    let end = run_umask0(&[
        "work",
        "end",
        "-t",
        target,
        "--note",
        "umask end",
        "--handoff",
        "--handoff-inbox",
        inbox.to_str().unwrap(),
    ]);
    assert!(end.status.success(), "{}", stderr(&end));
    let handoff_path = Path::new(extract_field(&stdout(&end), "handoff")).to_path_buf();

    for file in [
        session_dir.join("session.json"),
        session_dir.join("start.md"),
        session_dir.join("notes.md"),
        session_dir.join("end.md"),
        handoff_path,
    ] {
        let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 on {}", file.display());
    }
}

#[test]
fn show_list_latest_recap_python_fixture_parity_ordering_filtering_and_corrupt() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();

    // Empty workspace behavior
    let list_empty = brigade(home.path(), &["work", "list", "-t", target]);
    assert!(list_empty.status.success());
    assert!(stdout(&list_empty).contains("no work sessions found in"));

    let latest_empty = brigade(home.path(), &["work", "latest", "-t", target]);
    assert_eq!(latest_empty.status.code(), Some(1));
    assert!(stderr(&latest_empty).contains("error: no work sessions found in"));

    let recap_empty = brigade(home.path(), &["work", "recap", "-t", target]);
    assert!(recap_empty.status.success());
    assert!(stdout(&recap_empty).contains("sessions: 0"));
    assert!(stdout(&recap_empty).contains("no work sessions found in"));

    // Validation errors -> exit 2
    let bad_list_limit = brigade(home.path(), &["work", "list", "-t", target, "--limit", "0"]);
    assert_eq!(bad_list_limit.status.code(), Some(2));
    assert!(stderr(&bad_list_limit).contains("error: --limit must be a positive integer"));

    let bad_recap_limit = brigade(
        home.path(),
        &["work", "recap", "-t", target, "--limit", "-3"],
    );
    assert_eq!(bad_recap_limit.status.code(), Some(2));
    assert!(stderr(&bad_recap_limit).contains("error: --limit must be a positive integer"));

    let bad_since = brigade(
        home.path(),
        &["work", "recap", "-t", target, "--since", "05-26-2026"],
    );
    assert_eq!(bad_since.status.code(), Some(2));
    assert!(stderr(&bad_since).contains("error: --since must use YYYY-MM-DD"));

    // Create Python-fixture sessions: older ended, newer active, plus one corrupt session.
    let work_root = ws.path().join(".brigade/work");
    let older = work_root.join("20260520-090000-older-session");
    let newer = work_root.join("20260526-120000-newer-session");
    let corrupt = work_root.join("20260525-000000-corrupt");
    fs::create_dir_all(&older).unwrap();
    fs::create_dir_all(&newer).unwrap();
    fs::create_dir_all(&corrupt).unwrap();
    fs::write(corrupt.join("session.json"), "{broken").unwrap();

    fs::write(
        older.join("session.json"),
        serde_json::json!({
            "id": "20260520-090000-older-session",
            "title": "Older fixture",
            "target": target,
            "status": "ended",
            "started_at": "2026-05-20T09:00:00+00:00",
            "ended_at": "2026-05-20T10:00:00+00:00",
            "note": "Wrapped older fixture",
            "handoff": "/tmp/older-handoff.md",
            "end": {
                "git": {
                    "available": true,
                    "branch": "feat/old",
                    "dirty_files": [" M a.py"]
                },
                "dogfood": {
                    "ready": true,
                    "next": "Follow up on older slice"
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    fs::write(
        newer.join("session.json"),
        serde_json::json!({
            "id": "20260526-120000-newer-session",
            "title": "Newer active fixture",
            "target": target,
            "status": "active",
            "started_at": "2026-05-26T12:00:00+00:00",
            "notes": [
                {"created_at": "2026-05-26T12:15:00+00:00", "text": "first note"},
                {"created_at": "2026-05-26T12:30:00+00:00", "text": "second note"}
            ],
            "task": {
                "id": "20260526-task-1",
                "source": "manual",
                "type": "feature",
                "priority": "high",
                "template": "vertical-slice",
                "acceptance": ["passes tests"],
                "issue": {"url": "https://example.invalid/issues/42"}
            },
            "start": {
                "git": {
                    "available": true,
                    "branch": "main",
                    "dirty_files": [" M b.py", "?? c.py"]
                },
                "dogfood": {
                    "ready": false,
                    "latest_run": {
                        "started_at": "2026-05-26T11:00:00+00:00",
                        "status": "ok",
                        "path": "/tmp/run-1",
                        "task": "Review work loop"
                    },
                    "next": "Ship session views"
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    // Add a temp-HOME Claude transcript matching `ws` to test `session_resume:` in `show` & `latest`
    let claude_dir = home.path().join(".claude/projects/test-proj");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::write(
        claude_dir.join("transcript.jsonl"),
        format!(
            "{}\n",
            serde_json::json!({"sessionId": "claude-sess-99", "cwd": fs::canonicalize(ws.path()).unwrap().to_string_lossy()})
        ),
    )
    .unwrap();

    // list: newest first, reports skipped on stderr, honors --limit
    let list = brigade(home.path(), &["work", "list", "-t", target]);
    assert!(list.status.success());
    let list_out = stdout(&list);
    let newer_pos = list_out
        .find("2026-05-26T12:00:00+00:00 [active] dirty=2 ended=active")
        .unwrap();
    let older_pos = list_out
        .find("2026-05-20T09:00:00+00:00 [ended] dirty=1 ended=2026-05-20T10:00:00+00:00")
        .unwrap();
    assert!(newer_pos < older_pos, "expected newest first:\n{list_out}");
    assert_eq!(stderr(&list).trim(), "skipped 1 invalid work session");

    let list_one = brigade(home.path(), &["work", "list", "-t", target, "--limit", "1"]);
    assert!(list_one.status.success());
    assert!(stdout(&list_one).contains("Newer active fixture"));
    assert!(!stdout(&list_one).contains("Older fixture"));

    // latest: shows newer active session including notes, task, git, dogfood, session_resume
    let latest = brigade(home.path(), &["work", "latest", "-t", target]);
    assert!(latest.status.success());
    let latest_out = stdout(&latest);
    assert!(latest_out.contains("id: 20260526-120000-newer-session"));
    assert!(latest_out.contains("notes: 2"));
    assert!(latest_out.contains("latest_note: second note"));
    assert!(latest_out.contains("session_resume:"));
    assert!(latest_out.contains("  harness: claude"));
    assert!(latest_out.contains("  session_id: claude-sess-99"));
    assert!(latest_out.contains("  command: claude --resume claude-sess-99"));
    assert!(latest_out.contains("task:"));
    assert!(latest_out.contains("  issue: https://example.invalid/issues/42"));
    assert!(latest_out.contains("  branch: main"));
    assert!(latest_out.contains("  dirty_files: 2"));
    assert!(latest_out.contains("  next: Ship session views"));
    assert_eq!(stderr(&latest).trim(), "skipped 1 invalid work session");

    // show: exact id, unique prefix, explicit path, corrupt, and traversal refusal
    let show_id = brigade(
        home.path(),
        &[
            "work",
            "show",
            "-t",
            target,
            "20260520-090000-older-session",
        ],
    );
    assert!(show_id.status.success(), "{}", stderr(&show_id));
    assert!(stdout(&show_id).contains("handoff: /tmp/older-handoff.md"));
    assert!(!stdout(&show_id).contains("session_resume:"));

    let show_prefix = brigade(home.path(), &["work", "show", "-t", target, "20260520-"]);
    assert!(show_prefix.status.success(), "{}", stderr(&show_prefix));
    assert!(stdout(&show_prefix).contains("id: 20260520-090000-older-session"));

    let show_path = brigade(
        home.path(),
        &["work", "show", "-t", target, older.to_str().unwrap()],
    );
    assert!(show_path.status.success(), "{}", stderr(&show_path));
    assert!(stdout(&show_path).contains("id: 20260520-090000-older-session"));

    let show_corrupt = brigade(
        home.path(),
        &["work", "show", "-t", target, "20260525-000000-corrupt"],
    );
    assert_eq!(show_corrupt.status.code(), Some(2));
    assert!(stderr(&show_corrupt).contains("session.json not found or invalid"));

    let show_trav = brigade(home.path(), &["work", "show", "-t", target, "../outside"]);
    assert_eq!(show_trav.status.code(), Some(2));

    // recap: both sessions, branches, handoffs, and --since filtering
    let recap_all = brigade(home.path(), &["work", "recap", "-t", target]);
    assert!(recap_all.status.success());
    let recap_out = stdout(&recap_all);
    assert!(recap_out.contains("sessions: 2"));
    assert!(recap_out.contains("branches: feat/old, main"));
    assert!(recap_out.contains("handoffs: 1"));
    assert!(recap_out.contains("- Newer active fixture"));
    assert!(recap_out.contains("- Older fixture"));
    assert_eq!(stderr(&recap_all).trim(), "skipped: 1");

    let recap_since = brigade(
        home.path(),
        &["work", "recap", "-t", target, "--since", "2026-05-25"],
    );
    assert!(recap_since.status.success());
    let since_out = stdout(&recap_since);
    assert!(since_out.contains("since: 2026-05-25"));
    assert!(since_out.contains("sessions: 1"));
    assert!(since_out.contains("- Newer active fixture"));
    assert!(!since_out.contains("- Older fixture"));
}

#[test]
fn note_end_and_target_error_exit_codes() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();

    // No active session -> exit 1
    let note_none = brigade(home.path(), &["work", "note", "-t", target, "hello"]);
    assert_eq!(note_none.status.code(), Some(1));
    assert!(stderr(&note_none).contains("error: no active work session in"));

    let end_none = brigade(home.path(), &["work", "end", "-t", target]);
    assert_eq!(end_none.status.code(), Some(1));
    assert!(stderr(&end_none).contains("error: no active work session in"));

    // Invalid target -> exit 2 across all 7 commands
    let missing = ws.path().join("does-not-exist");
    let missing_s = missing.to_str().unwrap();
    for args in [
        vec!["work", "start", "-t", missing_s],
        vec!["work", "note", "-t", missing_s, "hi"],
        vec!["work", "end", "-t", missing_s],
        vec!["work", "show", "-t", missing_s, "abc"],
        vec!["work", "list", "-t", missing_s],
        vec!["work", "latest", "-t", missing_s],
        vec!["work", "recap", "-t", missing_s],
    ] {
        let out = brigade(home.path(), &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(
            stderr(&out).contains("error: --target is not a directory:"),
            "{args:?}: {}",
            stderr(&out)
        );
    }

    // Dangling pointer -> exit 2
    let work_root = ws.path().join(".brigade/work");
    fs::create_dir_all(&work_root).unwrap();
    fs::write(work_root.join("current"), "missing-session\n").unwrap();
    let end_dangling = brigade(home.path(), &["work", "end", "-t", target]);
    assert_eq!(end_dangling.status.code(), Some(2));
    assert!(stderr(&end_dangling).contains("error: invalid active work session:"));
}
