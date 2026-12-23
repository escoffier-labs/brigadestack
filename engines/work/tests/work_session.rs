//! Core tests for `brigade_work::session`: start/note/end lifecycle,
//! active-session refusal and `--force`, pointer/symlink confinement,
//! session resolution, and Python schema parity.

use std::fs;
use std::path::Path;

use brigade_work::brief::{active_session_dir, collect_sessions, read_session};
use brigade_work::clock::Timestamp;
use brigade_work::json::{self, Value, object, string_array};
use brigade_work::session::{
    ActivePointer, EndSessionArgs, StartSessionArgs, append_note, end_session,
    inspect_active_pointer, resolve_session_dir, start_session,
};
use brigade_work::workspace::Workspace;
use tempfile::TempDir;

fn workspace() -> (TempDir, Workspace) {
    let dir = tempfile::tempdir().unwrap();
    let ws = Workspace::open(dir.path()).unwrap();
    (dir, ws)
}

fn sample_snapshot(branch: &str, dirty: &[&str], next: Option<&str>) -> Value {
    object([
        (
            "git",
            object([
                ("available", Value::Bool(true)),
                ("branch", Value::str(branch)),
                (
                    "dirty_files",
                    string_array(dirty.iter().map(|s| (*s).to_string())),
                ),
                ("status_format", Value::str("z1")),
                ("prefix", Value::str("")),
            ]),
        ),
        (
            "dogfood",
            object([
                ("ready", Value::Bool(true)),
                ("next", next.map(str::to_string).into()),
            ]),
        ),
    ])
}

#[test]
fn start_note_end_round_trip_preserves_python_schema_and_artifacts() {
    let (_dir, ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    let t1 = Timestamp::parse_iso("2026-05-26T12:30:00+00:00").unwrap();
    let t2 = Timestamp::parse_iso("2026-05-26T13:00:00+00:00").unwrap();

    let started = start_session(
        &ws,
        StartSessionArgs {
            title: Some("Build Work Loop".to_string()),
            force: false,
            now: t0,
            start_snapshot: sample_snapshot("main", &[" M src/app.py"], None),
            harness_session: Some(object([
                ("harness", Value::str("claude")),
                ("fingerprint", Value::str("0123456789abcdef")),
            ])),
            task_snapshot: None,
        },
    )
    .unwrap();
    assert_eq!(started.id, "20260526-120000-build-work-loop");
    assert_eq!(
        fs::read_to_string(ws.current_path()).unwrap(),
        "20260526-120000-build-work-loop\n"
    );
    assert!(started.dir.join("start.md").is_file());
    assert!(started.dir.join("session.json").is_file());
    assert_eq!(
        inspect_active_pointer(&ws),
        ActivePointer::Valid {
            id: started.id.clone(),
            dir: started.dir.clone()
        }
    );

    let note1 = append_note(&ws, "  wired parser  ", t1).unwrap();
    assert_eq!(note1.created_at, "2026-05-26T12:30:00+00:00");
    assert_eq!(note1.text, "wired parser");
    let notes_md = fs::read_to_string(started.dir.join("notes.md")).unwrap();
    assert!(notes_md.starts_with(
        "# Brigade Work Session Notes\n\n## 2026-05-26T12:30:00+00:00\n\nwired parser\n"
    ));

    let inbox = ws.root().join("handoffs");
    let ended = end_session(
        &ws,
        EndSessionArgs {
            note: Some("ready for PR".to_string()),
            now: t2,
            end_snapshot: sample_snapshot("main", &[], Some("Ship work session views")),
            handoff_inbox: Some(inbox.clone()),
        },
    )
    .unwrap();
    assert!(!ws.current_path().exists());
    assert!(ended.dir.join("end.md").is_file());
    let handoff_path = ended.handoff.expect("handoff written");
    assert!(handoff_path.starts_with(&inbox));
    assert!(handoff_path.is_file());
    let handoff_text = fs::read_to_string(&handoff_path).unwrap();
    assert!(handoff_text.contains("# Memory Handoff"));
    assert!(handoff_text.contains("- note: ready for PR"));
    assert!(handoff_text.contains("- next: Ship work session views"));

    let stored = read_session(&ended.dir).unwrap();
    assert_eq!(stored.get("status").and_then(Value::as_str), Some("ended"));
    assert_eq!(
        stored.get("ended_at").and_then(Value::as_str),
        Some("2026-05-26T13:00:00+00:00")
    );
    assert_eq!(
        stored.get("note").and_then(Value::as_str),
        Some("ready for PR")
    );
    assert_eq!(
        stored.get("handoff").and_then(Value::as_str),
        Some(handoff_path.to_str().unwrap())
    );
    let notes = stored.get("notes").and_then(Value::as_array).unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(
        notes[0].get("text").and_then(Value::as_str),
        Some("wired parser")
    );
}

#[test]
fn start_refuses_active_session_unless_forced() {
    let (_dir, ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    let t1 = Timestamp::parse_iso("2026-05-26T12:01:00+00:00").unwrap();

    let first = start_session(
        &ws,
        StartSessionArgs {
            title: Some("first".to_string()),
            force: false,
            now: t0,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap();

    let err = start_session(
        &ws,
        StartSessionArgs {
            title: Some("second".to_string()),
            force: false,
            now: t1,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap_err();
    assert_eq!(err.exit_code, 2);
    assert!(err.message.contains("work session already active"));
    assert!(err.message.contains(&first.id));

    let second = start_session(
        &ws,
        StartSessionArgs {
            title: Some("second".to_string()),
            force: true,
            now: t1,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(ws.current_path()).unwrap().trim(),
        second.id
    );
}

#[test]
fn no_active_session_and_corrupt_session_fail_with_python_exit_codes() {
    let (_dir, ws) = workspace();
    let now = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();

    let note_err = append_note(&ws, "hello", now).unwrap_err();
    assert_eq!(note_err.exit_code, 1);
    assert!(note_err.message.contains("no active work session"));

    let end_err = end_session(
        &ws,
        EndSessionArgs {
            note: None,
            now,
            end_snapshot: sample_snapshot("main", &[], None),
            handoff_inbox: None,
        },
    )
    .unwrap_err();
    assert_eq!(end_err.exit_code, 1);
    assert!(end_err.message.contains("no active work session"));

    // Corrupt active session JSON -> exit 2
    let session_dir = ws.work_root().join("20260526-120000-corrupt");
    fs::create_dir_all(&session_dir).unwrap();
    fs::write(session_dir.join("session.json"), "{not-json").unwrap();
    fs::write(ws.current_path(), "20260526-120000-corrupt\n").unwrap();

    let note_corrupt = append_note(&ws, "hello", now).unwrap_err();
    assert_eq!(note_corrupt.exit_code, 2);
    assert!(note_corrupt.message.contains("invalid active work session"));

    let end_corrupt = end_session(
        &ws,
        EndSessionArgs {
            note: None,
            now,
            end_snapshot: sample_snapshot("main", &[], None),
            handoff_inbox: None,
        },
    )
    .unwrap_err();
    assert_eq!(end_corrupt.exit_code, 2);
    assert!(end_corrupt.message.contains("invalid active work session"));

    // Non-object JSON -> exit 2
    fs::write(session_dir.join("session.json"), "[1, 2, 3]").unwrap();
    let end_non_obj = end_session(
        &ws,
        EndSessionArgs {
            note: None,
            now,
            end_snapshot: sample_snapshot("main", &[], None),
            handoff_inbox: None,
        },
    )
    .unwrap_err();
    assert_eq!(end_non_obj.exit_code, 2);
    assert!(end_non_obj.message.contains("must contain an object"));
}

#[test]
fn pointer_confinement_rejects_traversal_dangling_and_symlinks() {
    let (_dir, ws) = workspace();
    let outside = tempfile::tempdir().unwrap();
    let outside_session = outside.path().join("escaped");
    fs::create_dir_all(&outside_session).unwrap();
    fs::write(
        outside_session.join("session.json"),
        r#"{"id":"escaped","status":"active"}"#,
    )
    .unwrap();
    fs::create_dir_all(ws.work_root()).unwrap();
    let now = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();

    // Parent traversal in current pointer
    fs::write(ws.current_path(), "../escaped\n").unwrap();
    assert!(matches!(
        inspect_active_pointer(&ws),
        ActivePointer::Invalid { .. }
    ));
    assert!(matches!(active_session_dir(&ws), Some(Err(_))));
    assert_eq!(append_note(&ws, "nope", now).unwrap_err().exit_code, 2);
    assert_eq!(
        end_session(
            &ws,
            EndSessionArgs {
                note: None,
                now,
                end_snapshot: sample_snapshot("main", &[], None),
                handoff_inbox: None,
            },
        )
        .unwrap_err()
        .exit_code,
        2
    );

    // Dangling pointer
    fs::write(ws.current_path(), "does-not-exist\n").unwrap();
    assert!(matches!(
        inspect_active_pointer(&ws),
        ActivePointer::Invalid { .. }
    ));
    assert_eq!(append_note(&ws, "nope", now).unwrap_err().exit_code, 2);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlinked session directory under `.brigade/work/`
        let linked_dir = ws.work_root().join("linked-session");
        symlink(&outside_session, &linked_dir).unwrap();
        fs::write(ws.current_path(), "linked-session\n").unwrap();
        assert!(matches!(
            inspect_active_pointer(&ws),
            ActivePointer::Invalid { .. }
        ));
        assert_eq!(append_note(&ws, "nope", now).unwrap_err().exit_code, 2);
        // resolve_session_dir also refuses symlinked session dirs
        assert_eq!(
            resolve_session_dir(&ws, "linked-session", Path::new("linked-session"))
                .unwrap_err()
                .exit_code,
            2
        );
        fs::remove_file(&linked_dir).unwrap();

        // Symlinked `current` pointer
        let decoy_ptr = outside.path().join("ptr");
        fs::write(&decoy_ptr, "20260526-120000-real\n").unwrap();
        fs::remove_file(ws.current_path()).unwrap();
        symlink(&decoy_ptr, ws.current_path()).unwrap();
        assert!(matches!(
            inspect_active_pointer(&ws),
            ActivePointer::Invalid { .. }
        ));
        assert_eq!(append_note(&ws, "nope", now).unwrap_err().exit_code, 2);
        // Refused by start without --force
        assert_eq!(
            start_session(
                &ws,
                StartSessionArgs {
                    title: Some("x".to_string()),
                    force: false,
                    now,
                    start_snapshot: sample_snapshot("main", &[], None),
                    harness_session: None,
                    task_snapshot: None,
                },
            )
            .unwrap_err()
            .exit_code,
            2
        );
        fs::remove_file(ws.current_path()).unwrap();

        // Symlinked `session.json` inside a real session directory
        let real_dir = ws.work_root().join("real-session");
        fs::create_dir_all(&real_dir).unwrap();
        symlink(
            outside_session.join("session.json"),
            real_dir.join("session.json"),
        )
        .unwrap();
        fs::write(ws.current_path(), "real-session\n").unwrap();
        assert!(read_session(&real_dir).is_none());
        assert_eq!(append_note(&ws, "nope", now).unwrap_err().exit_code, 2);
        let (sessions, skipped) = collect_sessions(&ws);
        assert!(sessions.is_empty());
        assert_eq!(skipped, 1);
    }
}

#[test]
fn resolve_session_dir_supports_exact_unique_prefix_and_rejects_ambiguous_or_traversal() {
    let (_dir, ws) = workspace();
    let s1 = ws.work_root().join("20260526-120000-alpha");
    let s2 = ws.work_root().join("20260526-130000-beta");
    fs::create_dir_all(&s1).unwrap();
    fs::create_dir_all(&s2).unwrap();

    assert_eq!(
        resolve_session_dir(
            &ws,
            "20260526-120000-alpha",
            Path::new("20260526-120000-alpha")
        )
        .unwrap(),
        s1
    );
    assert_eq!(
        resolve_session_dir(&ws, "20260526-13", Path::new("20260526-13")).unwrap(),
        s2
    );
    let ambig = resolve_session_dir(&ws, "20260526-", Path::new("20260526-")).unwrap_err();
    assert_eq!(ambig.exit_code, 2);
    assert!(ambig.message.contains("ambiguous"));

    let trav = resolve_session_dir(&ws, "../outside", Path::new("../outside")).unwrap_err();
    assert_eq!(trav.exit_code, 2);
    assert!(trav.message.contains("traverse"));

    // Explicit path works for a real directory
    assert_eq!(
        resolve_session_dir(&ws, s1.to_str().unwrap(), &s1).unwrap(),
        s1
    );
}

#[cfg(unix)]
#[test]
fn session_writes_produce_owner_only_file_modes() {
    use std::os::unix::fs::PermissionsExt;

    let (_dir, ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    let started = start_session(
        &ws,
        StartSessionArgs {
            title: Some("perms".to_string()),
            force: false,
            now: t0,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap();
    append_note(&ws, "check mode", t0).unwrap();
    let inbox = ws.root().join("inbox");
    let ended = end_session(
        &ws,
        EndSessionArgs {
            note: Some("done".to_string()),
            now: t0,
            end_snapshot: sample_snapshot("main", &[], None),
            handoff_inbox: Some(inbox),
        },
    )
    .unwrap();

    for path in [
        started.dir.join("session.json"),
        started.dir.join("start.md"),
        started.dir.join("notes.md"),
        started.dir.join("end.md"),
        ended.handoff.unwrap(),
    ] {
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 on {}", path.display());
    }
    let parsed = json::parse_bytes(&fs::read(started.dir.join("session.json")).unwrap()).unwrap();
    assert_eq!(parsed.get("status").and_then(Value::as_str), Some("ended"));
}

#[test]
fn concurrent_append_note_preserves_every_note() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let (_dir, ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    let started = start_session(
        &ws,
        StartSessionArgs {
            title: Some("concurrent".to_string()),
            force: false,
            now: t0,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap();

    let threads = 6;
    let barrier = Arc::new(Barrier::new(threads));
    let root = ws.root().to_path_buf();
    let mut handles = Vec::new();
    for i in 0..threads {
        let barrier = Arc::clone(&barrier);
        let root = root.clone();
        handles.push(thread::spawn(move || {
            let ws = Workspace::open(&root).unwrap();
            barrier.wait();
            append_note(&ws, &format!("note-{i}"), t0).unwrap();
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let payload = read_session(&started.dir).unwrap();
    let notes = payload.get("notes").and_then(Value::as_array).unwrap();
    assert_eq!(notes.len(), threads);
    let notes_md = fs::read_to_string(started.dir.join("notes.md")).unwrap();
    for i in 0..threads {
        let expected = format!("note-{i}");
        assert!(
            notes
                .iter()
                .any(|item| item.get("text").and_then(Value::as_str) == Some(expected.as_str())),
            "missing {expected} in session.json"
        );
        assert!(
            notes_md.contains(&expected),
            "missing {expected} in notes.md"
        );
    }
}

#[test]
fn failed_handoff_leaves_active_session_untouched() {
    let (_dir, ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    let t1 = Timestamp::parse_iso("2026-05-26T12:30:00+00:00").unwrap();
    let started = start_session(
        &ws,
        StartSessionArgs {
            title: Some("keep-active".to_string()),
            force: false,
            now: t0,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap();

    // Point handoff_inbox at an existing regular file so writing the handoff fails.
    let bad_inbox = ws.root().join("not-a-directory");
    fs::write(&bad_inbox, "file").unwrap();

    let err = end_session(
        &ws,
        EndSessionArgs {
            note: Some("should not persist".to_string()),
            now: t1,
            end_snapshot: sample_snapshot("main", &[], None),
            handoff_inbox: Some(bad_inbox),
        },
    )
    .unwrap_err();
    assert_eq!(err.exit_code, 1);
    assert!(ws.current_path().is_file());
    assert!(!started.dir.join("end.md").exists());
    let stored = read_session(&started.dir).unwrap();
    assert_eq!(stored.get("status").and_then(Value::as_str), Some("active"));
    assert!(stored.get("ended_at").is_none());
}

#[cfg(unix)]
#[test]
fn collect_sessions_refuses_symlinked_brigade_dir() {
    use std::os::unix::fs::symlink;

    let (_other_dir, other_ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    start_session(
        &other_ws,
        StartSessionArgs {
            title: Some("foreign-session".to_string()),
            force: false,
            now: t0,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap();

    let (_dir, ws) = workspace();
    symlink(other_ws.root().join(".brigade"), ws.root().join(".brigade")).unwrap();

    let (sessions, skipped) = collect_sessions(&ws);
    assert!(
        sessions.is_empty(),
        "must not read foreign workspace sessions"
    );
    assert_eq!(skipped, 1);
}

#[test]
fn failed_note_read_leaves_session_json_unchanged() {
    let (_dir, ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    let t1 = Timestamp::parse_iso("2026-05-26T12:30:00+00:00").unwrap();
    let started = start_session(
        &ws,
        StartSessionArgs {
            title: Some("notes-read".to_string()),
            force: false,
            now: t0,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap();
    let session_json = started.dir.join("session.json");
    fs::write(started.dir.join("notes.md"), [0xff, 0xfe]).unwrap();
    let before = fs::read(&session_json).unwrap();
    let err = append_note(&ws, "must not be recorded", t1).unwrap_err();
    assert_eq!(err.exit_code, 1);
    assert_eq!(fs::read(&session_json).unwrap(), before);
    assert_eq!(
        read_session(&started.dir).unwrap().get("notes"),
        None,
        "failed notes.md read must not append to session.json"
    );

    // A directory at notes.md is refused before mutating the session too.
    fs::remove_file(started.dir.join("notes.md")).unwrap();
    fs::create_dir(started.dir.join("notes.md")).unwrap();
    let err = append_note(&ws, "still must not be recorded", t1).unwrap_err();
    assert_eq!(err.exit_code, 2);
    assert_eq!(fs::read(&session_json).unwrap(), before);
}

#[test]
fn end_refuses_invalid_end_md_before_handoff_or_session_mutation() {
    let (_dir, ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    let t1 = Timestamp::parse_iso("2026-05-26T13:00:00+00:00").unwrap();
    let started = start_session(
        &ws,
        StartSessionArgs {
            title: Some("end-md".to_string()),
            force: false,
            now: t0,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap();
    fs::create_dir(started.dir.join("end.md")).unwrap();
    let inbox = ws.root().join("inbox");
    let session_before = fs::read(started.dir.join("session.json")).unwrap();
    let err = end_session(
        &ws,
        EndSessionArgs {
            note: Some("should not persist".to_string()),
            now: t1,
            end_snapshot: sample_snapshot("main", &[], None),
            handoff_inbox: Some(inbox.clone()),
        },
    )
    .unwrap_err();
    assert_eq!(err.exit_code, 2);
    assert!(ws.current_path().is_file());
    assert_eq!(
        fs::read(started.dir.join("session.json")).unwrap(),
        session_before
    );
    assert!(!inbox.exists());
}

#[test]
fn concurrent_start_on_fresh_workspace_leaves_no_orphan_dirs() {
    use std::sync::{Arc, Barrier};
    use std::thread;

    let (_dir, ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    let threads = 2;
    let barrier = Arc::new(Barrier::new(threads));
    let root = ws.root().to_path_buf();
    let mut handles = Vec::new();
    for i in 0..threads {
        let barrier = Arc::clone(&barrier);
        let root = root.clone();
        handles.push(thread::spawn(move || {
            let ws = Workspace::open(&root).unwrap();
            barrier.wait();
            start_session(
                &ws,
                StartSessionArgs {
                    title: Some("fresh-race".to_string()),
                    force: false,
                    now: t0,
                    start_snapshot: sample_snapshot("main", &[], None),
                    harness_session: None,
                    task_snapshot: Some({
                        let mut map = json::Map::new();
                        map.insert("id".to_string(), Value::str(format!("task-{i}")));
                        Value::Object(map)
                    }),
                },
            )
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let errs: Vec<_> = results.iter().filter_map(|r| r.as_ref().err()).collect();
    assert_eq!(ok_count, 1, "exactly one fresh start should win");
    assert_eq!(errs.len(), 1);
    assert_eq!(
        errs[0].exit_code, 2,
        "loser must be a domain refusal, not io_error: {errs:?}"
    );
    assert_ne!(errs[0].kind, brigade_work::error::ErrorKind::Io);

    let sessions = fs::read_dir(ws.work_root())
        .unwrap()
        .flatten()
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .collect::<Vec<_>>();
    assert_eq!(sessions.len(), 1, "no orphan session directories");
    let (collected, skipped) = collect_sessions(&ws);
    assert_eq!(skipped, 0);
    assert_eq!(collected.len(), 1);
    assert!(matches!(
        inspect_active_pointer(&ws),
        ActivePointer::Valid { .. }
    ));
}

#[cfg(unix)]
#[test]
fn resolve_session_dir_refuses_symlinked_brigade_dir() {
    use std::os::unix::fs::symlink;

    let (_other_dir, other_ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    let started = start_session(
        &other_ws,
        StartSessionArgs {
            title: Some("foreign".to_string()),
            force: false,
            now: t0,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap();
    let (_dir, ws) = workspace();
    symlink(other_ws.root().join(".brigade"), ws.root().join(".brigade")).unwrap();
    let err = resolve_session_dir(&ws, &started.id, Path::new(&started.id)).unwrap_err();
    assert_eq!(err.exit_code, 2);
    assert!(err.message.contains(".brigade"), "{}", err.message);
}

#[cfg(unix)]
#[test]
fn collect_sessions_counts_symlinked_session_dirs_as_skipped() {
    use std::os::unix::fs::symlink;

    let (_outside_dir, outside_ws) = workspace();
    let t0 = Timestamp::parse_iso("2026-05-26T12:00:00+00:00").unwrap();
    let started = start_session(
        &outside_ws,
        StartSessionArgs {
            title: Some("outside".to_string()),
            force: false,
            now: t0,
            start_snapshot: sample_snapshot("main", &[], None),
            harness_session: None,
            task_snapshot: None,
        },
    )
    .unwrap();
    let (_dir, ws) = workspace();
    fs::create_dir_all(ws.work_root()).unwrap();
    symlink(&started.dir, ws.work_root().join("linked-session")).unwrap();
    let (sessions, skipped) = collect_sessions(&ws);
    assert!(sessions.is_empty());
    assert_eq!(
        skipped, 1,
        "symlinked session directory must be reported as skipped"
    );
}
