//! Integration tests for `brigade work task add`, `brigade work task done`,
//! and `brigade work task edge remove`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use brigade_cli::EXIT_NOT_PORTED;
use serde_json::Value;
use tempfile::TempDir;

fn brigade(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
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

fn read_ledger(target: &Path) -> Value {
    let raw = fs::read_to_string(target.join(".brigade/work/tasks.json")).unwrap();
    serde_json::from_str(&raw).unwrap()
}

#[test]
fn work_task_add_text_flags_templates_and_validation() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();

    // Multi-word positional text + type + priority + template + acceptance + annotations + symbols/files.
    let add = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--type",
            "bug",
            "--priority",
            "urgent",
            "--template",
            "bugfix",
            "--acceptance",
            "Extra criterion",
            "--seat-class",
            "judgment",
            "--spend-by",
            "2026-12-31",
            "--symbol",
            "run_add",
            "--file",
            "engines/brigade/src/commands/work_task.rs",
            "Fix",
            "multi",
            "word",
            "task",
        ],
    );
    assert!(add.status.success(), "{}", stderr(&add));
    let out = stdout(&add);
    let task_id = extract_field(&out, "task");
    assert_eq!(extract_field(&out, "status"), "pending");
    assert_eq!(extract_field(&out, "created"), "True");
    assert_eq!(extract_field(&out, "type"), "bug");
    assert_eq!(extract_field(&out, "priority"), "urgent");
    assert_eq!(extract_field(&out, "template"), "bugfix");
    assert_eq!(extract_field(&out, "acceptance"), "4");
    assert_eq!(extract_field(&out, "seat_class"), "judgment");
    assert_eq!(extract_field(&out, "spend_by"), "2026-12-31");
    assert_eq!(extract_field(&out, "text"), "Fix multi word task");

    let ledger = read_ledger(ws.path());
    assert_eq!(ledger["version"], 2);
    assert_eq!(ledger["tasks"][0]["id"], task_id);
    assert_eq!(ledger["tasks"][0]["metadata"]["seat_class"], "judgment");
    assert_eq!(ledger["tasks"][0]["metadata"]["spend_by"], "2026-12-31");
    assert_eq!(ledger["tasks"][0]["metadata"]["symbols"][0], "run_add");
    assert_eq!(
        ledger["tasks"][0]["metadata"]["files"][0],
        "engines/brigade/src/commands/work_task.rs"
    );

    // Validation errors exit 2 and do not add tasks.
    for bad_args in [
        vec!["work", "task", "add", "-t", target],
        vec!["work", "task", "add", "-t", target, "--dry-run", "No graph"],
        vec!["work", "task", "add", "-t", target, "--type", "bogus", "X"],
        vec![
            "work",
            "task",
            "add",
            "-t",
            target,
            "--priority",
            "bogus",
            "X",
        ],
        vec![
            "work",
            "task",
            "add",
            "-t",
            target,
            "--template",
            "bogus",
            "X",
        ],
        vec![
            "work",
            "task",
            "add",
            "-t",
            target,
            "--seat-class",
            "frontier",
            "X",
        ],
        vec![
            "work",
            "task",
            "add",
            "-t",
            target,
            "--spend-by",
            "tomorrow",
            "X",
        ],
    ] {
        let res = brigade(home.path(), &bad_args);
        assert_eq!(
            res.status.code(),
            Some(2),
            "args={bad_args:?} err={}",
            stderr(&res)
        );
    }
    assert_eq!(read_ledger(ws.path())["tasks"].as_array().unwrap().len(), 1);

    // --from-issue is explicit NotPorted (exit 3).
    let issue = brigade(
        home.path(),
        &["work", "task", "add", "-t", target, "--from-issue", "123"],
    );
    assert_eq!(issue.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
    assert!(stderr(&issue).contains("not ported yet"));
}

#[test]
fn work_task_add_from_next_imports_latest_dogfood_next_step() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();

    // Without any dogfood run, --from-next exits 1.
    let missing = brigade(
        home.path(),
        &["work", "task", "add", "-t", target, "--from-next"],
    );
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("no extracted next step is available"));

    // Seed a dogfood run under .brigade/runs/<run>/ with final.txt + run.json.
    let run_dir = ws.path().join(".brigade/runs/20261222-120000-sample");
    fs::create_dir_all(&run_dir).unwrap();
    fs::write(
        run_dir.join("run.json"),
        r#"{"started_at":"2026-12-22T12:00:00+00:00","status":"completed","task":"Seed run"}"#,
    )
    .unwrap();
    fs::write(
        run_dir.join("final.txt"),
        "Done.\n\nNext step: Port work task mutations\n",
    )
    .unwrap();

    let added = brigade(
        home.path(),
        &["work", "task", "add", "-t", target, "--from-next"],
    );
    assert!(added.status.success(), "{}", stderr(&added));
    let out = stdout(&added);
    assert_eq!(extract_field(&out, "text"), "Port work task mutations");
    let ledger = read_ledger(ws.path());
    assert_eq!(ledger["tasks"][0]["source"], "latest_dogfood_run");
    assert_eq!(
        ledger["tasks"][0]["metadata"]["dogfood_next_source"],
        "final"
    );
    assert_eq!(ledger["tasks"][0]["metadata"]["run_status"], "completed");
}

#[test]
fn work_task_add_deps_graph_dry_run_and_apply() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();

    let up = brigade(
        home.path(),
        &["work", "task", "add", "-t", target, "Upstream"],
    );
    assert!(up.status.success(), "{}", stderr(&up));
    let up_out = stdout(&up);
    let up_id = extract_field(&up_out, "task").to_string();

    let dep1 = format!("blocks:{up_id}");
    let dep2 = format!("discovered-from:{up_id}");
    let down = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--deps",
            &dep1,
            "--deps",
            &dep2,
            "Downstream",
        ],
    );
    assert!(down.status.success(), "{}", stderr(&down));
    assert_eq!(extract_field(&stdout(&down), "edges"), "2");

    // Graph plan: dry-run then apply, then cycle rejection.
    let plan_path = ws.path().join("plan.json");
    fs::write(
        &plan_path,
        r#"{
            "nodes": [
                {"key": "one", "text": "Graph one", "extra_ignored": true},
                {"key": "two", "text": "Graph two"}
            ],
            "edges": [{"source": "one", "target": "two", "type": "blocks"}]
        }"#,
    )
    .unwrap();
    let plan_str = plan_path.to_str().unwrap();

    let dry = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--graph",
            plan_str,
            "--dry-run",
            "--json",
        ],
    );
    assert!(dry.status.success(), "{}", stderr(&dry));
    let dry_json: Value = serde_json::from_str(&stdout(&dry)).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert!(dry_json["key_map"]["one"].is_null());
    assert_eq!(dry_json["warnings"][0], "unknown node field: extra_ignored");
    assert_eq!(read_ledger(ws.path())["tasks"].as_array().unwrap().len(), 2);

    let applied = brigade(
        home.path(),
        &[
            "work", "task", "add", "-t", target, "--graph", plan_str, "--json",
        ],
    );
    assert!(applied.status.success(), "{}", stderr(&applied));
    let applied_json: Value = serde_json::from_str(&stdout(&applied)).unwrap();
    assert_eq!(applied_json["dry_run"], false);
    assert!(applied_json["key_map"]["one"].is_string());
    assert_eq!(applied_json["edges"].as_array().unwrap().len(), 1);
    assert_eq!(read_ledger(ws.path())["tasks"].as_array().unwrap().len(), 4);

    // Cycle plan rejected with exit 2 and JSON reason.
    let bad_path = ws.path().join("bad.json");
    fs::write(
        &bad_path,
        r#"{
            "nodes": [{"key": "a", "text": "A"}, {"key": "b", "text": "B"}],
            "edges": [
                {"source": "a", "target": "b", "type": "blocks"},
                {"source": "b", "target": "a", "type": "blocks"}
            ]
        }"#,
    )
    .unwrap();
    let bad = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--graph",
            bad_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(bad.status.code(), Some(2));
    let bad_json: Value = serde_json::from_str(&stdout(&bad)).unwrap();
    assert_eq!(bad_json["reason"], "dependency_cycle");
    assert_eq!(read_ledger(ws.path())["tasks"].as_array().unwrap().len(), 4);

    // --graph combined with positional text or invalid --type/--priority/--template rejected with exit 2.
    let combo = brigade(
        home.path(),
        &[
            "work", "task", "add", "-t", target, "--graph", plan_str, "Extra",
        ],
    );
    assert_eq!(combo.status.code(), Some(2));
    for bad_flag in [
        [
            "work", "task", "add", "-t", target, "--graph", plan_str, "--type", "bogus",
        ],
        [
            "work",
            "task",
            "add",
            "-t",
            target,
            "--graph",
            plan_str,
            "--priority",
            "bogus",
        ],
        [
            "work",
            "task",
            "add",
            "-t",
            target,
            "--graph",
            plan_str,
            "--template",
            "bogus",
        ],
    ] {
        let res = brigade(home.path(), &bad_flag);
        assert_eq!(res.status.code(), Some(2));
    }
    assert_eq!(read_ledger(ws.path())["tasks"].as_array().unwrap().len(), 4);

    // Missing graph plan exits 1 (matching Python task_add), invalid JSON exits 2.
    let missing_plan = ws.path().join("does-not-exist.json");
    let missing_res = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--graph",
            missing_plan.to_str().unwrap(),
        ],
    );
    assert_eq!(missing_res.status.code(), Some(1));
    assert!(stderr(&missing_res).contains("graph plan not found"));

    let invalid_json_plan = ws.path().join("broken.json");
    fs::write(&invalid_json_plan, "{not json").unwrap();
    let invalid_json_res = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--graph",
            invalid_json_plan.to_str().unwrap(),
        ],
    );
    assert_eq!(invalid_json_res.status.code(), Some(2));
    assert!(stderr(&invalid_json_res).contains("could not read graph plan"));
}

#[test]
fn work_task_done_and_edge_remove_end_to_end() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();

    // Seed a Python-format v2 ledger with parent-child and blocks edges.
    let work_dir = ws.path().join(".brigade/work");
    fs::create_dir_all(&work_dir).unwrap();
    fs::write(
        work_dir.join("tasks.json"),
        r#"{
            "version": 2,
            "tasks": [
                {"id": "20260809-140000-parent-aaa111", "text": "Parent epic", "status": "pending", "source": "manual", "type": "task", "priority": "normal", "acceptance": [], "created_at": "2026-08-09T14:00:00+00:00", "updated_at": "2026-08-09T14:00:00+00:00"},
                {"id": "20260809-140001-child-bbb222", "text": "Open child", "status": "pending", "source": "manual", "type": "task", "priority": "normal", "acceptance": [], "created_at": "2026-08-09T14:00:01+00:00", "updated_at": "2026-08-09T14:00:01+00:00"},
                {"id": "20260809-140002-down-ccc333", "text": "Blocked downstream", "status": "pending", "source": "manual", "type": "task", "priority": "normal", "acceptance": [], "created_at": "2026-08-09T14:00:02+00:00", "updated_at": "2026-08-09T14:00:02+00:00"}
            ],
            "edges": [
                {"id": "edge-pc11111111", "source": "20260809-140000-parent-aaa111", "target": "20260809-140001-child-bbb222", "type": "parent-child"},
                {"id": "edge-bl22222222", "source": "20260809-140001-child-bbb222", "target": "20260809-140002-down-ccc333", "type": "blocks"}
            ]
        }"#,
    )
    .unwrap();

    // Ambiguous prefix -> exit 1.
    let ambig = brigade(
        home.path(),
        &["work", "task", "done", "-t", target, "20260809-14000"],
    );
    assert_eq!(ambig.status.code(), Some(1));

    // Parent with open children without --force -> exit 2 + JSON payload.
    let refused = brigade(
        home.path(),
        &[
            "work",
            "task",
            "done",
            "-t",
            target,
            "20260809-140000-parent",
            "--json",
        ],
    );
    assert_eq!(refused.status.code(), Some(2));
    let refused_json: Value = serde_json::from_str(&stdout(&refused)).unwrap();
    assert_eq!(refused_json["reason"], "open_children");
    assert_eq!(refused_json["error"], "parent has open children");

    // Force close parent -> exit 0, forced: true.
    let forced = brigade(
        home.path(),
        &[
            "work",
            "task",
            "done",
            "-t",
            target,
            "20260809-140000-parent",
            "--force",
            "--json",
        ],
    );
    assert!(forced.status.success(), "{}", stderr(&forced));
    let forced_json: Value = serde_json::from_str(&stdout(&forced)).unwrap();
    assert_eq!(forced_json["status"], "done");
    assert_eq!(forced_json["forced"], true);

    // Close child -> unblocks downstream.
    let child_done = brigade(
        home.path(),
        &[
            "work",
            "task",
            "done",
            "-t",
            target,
            "20260809-140001-child",
            "--json",
        ],
    );
    assert!(child_done.status.success(), "{}", stderr(&child_done));
    let child_json: Value = serde_json::from_str(&stdout(&child_done)).unwrap();
    assert_eq!(
        child_json["newly_unblocked"][0]["id"],
        "20260809-140002-down-ccc333"
    );

    // Edge remove: missing selector -> exit 2.
    let bad_sel = brigade(
        home.path(),
        &["work", "task", "edge", "remove", "-t", target],
    );
    assert_eq!(bad_sel.status.code(), Some(2));

    // Edge remove by id (JSON).
    let rem_id = brigade(
        home.path(),
        &[
            "work",
            "task",
            "edge",
            "remove",
            "-t",
            target,
            "--id",
            "edge-pc11111111",
            "--json",
        ],
    );
    assert!(rem_id.status.success(), "{}", stderr(&rem_id));
    let rem_id_json: Value = serde_json::from_str(&stdout(&rem_id)).unwrap();
    assert_eq!(rem_id_json["removed"].as_array().unwrap().len(), 1);
    assert_eq!(rem_id_json["removed"][0]["id"], "edge-pc11111111");

    // Unrelated edge still preserved.
    assert_eq!(read_ledger(ws.path())["edges"].as_array().unwrap().len(), 1);

    // Edge remove by endpoints + type using unique prefixes (text).
    let rem_ep = brigade(
        home.path(),
        &[
            "work",
            "task",
            "edge",
            "remove",
            "-t",
            target,
            "--type",
            "blocks",
            "--source",
            "20260809-140001-child",
            "--edge-target",
            "20260809-140002-down",
        ],
    );
    assert!(rem_ep.status.success(), "{}", stderr(&rem_ep));
    assert!(stdout(&rem_ep).contains("removed: 1"));
    assert!(stdout(&rem_ep).contains("--[blocks]-->"));
    assert_eq!(read_ledger(ws.path())["edges"].as_array().unwrap().len(), 0);

    // Unported subcommands under work task / work task edge exit 3.
    let unported_task = brigade(home.path(), &["work", "task", "plan", "-t", target]);
    assert_eq!(
        unported_task.status.code(),
        Some(i32::from(EXIT_NOT_PORTED))
    );
    let unported_edge = brigade(home.path(), &["work", "task", "edge", "add", "-t", target]);
    assert_eq!(
        unported_edge.status.code(),
        Some(i32::from(EXIT_NOT_PORTED))
    );
}

#[cfg(unix)]
#[test]
fn work_task_add_writes_owner_only_ledger_mode_independent_of_umask() {
    use std::os::unix::fs::PermissionsExt;

    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();

    let out = Command::new("sh")
        .args([
            "-c",
            r#"umask 0000 && exec "$@""#,
            "_",
            env!("CARGO_BIN_EXE_brigade"),
            "work",
            "task",
            "add",
            "-t",
            target,
            "Umask mode test",
        ])
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .output()
        .expect("run brigade with umask 0");
    assert!(out.status.success(), "{}", stderr(&out));

    let mode = fs::metadata(ws.path().join(".brigade/work/tasks.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "expected 0600, got {:04o}", mode);
}
