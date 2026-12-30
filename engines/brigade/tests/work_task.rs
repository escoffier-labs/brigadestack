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
    assert_eq!(ledger["tasks"][0]["metadata"]["symbol_ids"][0], "run_add");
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
        vec!["work", "task", "add", "-t", target, "--seat-class", "", "X"],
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

    // --from-issue with empty ref exits 2.
    let issue = brigade(
        home.path(),
        &["work", "task", "add", "-t", target, "--from-issue", "   "],
    );
    assert_eq!(issue.status.code(), Some(2));
    assert!(stderr(&issue).contains("--from-issue requires"));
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
    assert!(
        stderr(&bad).contains("dependency cycle rejected"),
        "{}",
        stderr(&bad)
    );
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
    let rem_ep_out = stdout(&rem_ep);
    assert!(
        rem_ep_out.contains("blocks: 20260809-140001-child-bbb222 -> 20260809-140002-down-ccc333")
    );
    assert!(!rem_ep_out.contains("--["));
    assert_eq!(read_ledger(ws.path())["edges"].as_array().unwrap().len(), 0);

    // Unported subcommands under work task / work task edge exit 3.
    let unported_task = brigade(home.path(), &["work", "task", "bogus-subcmd", "-t", target]);
    assert_eq!(
        unported_task.status.code(),
        Some(i32::from(EXIT_NOT_PORTED))
    );
    let plan_write = brigade(
        home.path(),
        &[
            "work",
            "task",
            "plan",
            "20260809-140000-parent-aaa111",
            "-t",
            target,
            "--write",
        ],
    );
    assert_eq!(plan_write.status.code(), Some(0));
    assert!(stdout(&plan_write).contains("wrote plan:"));
    let unported_plan_research = brigade(
        home.path(),
        &[
            "work",
            "task",
            "plan",
            "20260809-140000-parent-aaa111",
            "-t",
            target,
            "--write",
            "--from-research",
            "run-1",
        ],
    );
    assert_eq!(
        unported_plan_research.status.code(),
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
fn work_task_add_from_issue_and_plan_and_ready_parallel_safe() {
    use std::os::unix::fs::PermissionsExt;

    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();

    // Fake `gh` shim returning a GitHub issue JSON payload.
    let bin_dir = TempDir::new().unwrap();
    let gh_path = bin_dir.path().join("gh");
    fs::write(
        &gh_path,
        r#"#!/bin/sh
cat <<'EOF'
{
  "url": "https://github.com/example/repo/issues/42",
  "number": 42,
  "title": "Close wave 5 parity gap",
  "labels": [{"name": "cli"}, {"name": "rust"}],
  "state": "OPEN",
  "body": "Context here.\n\n## Acceptance Criteria\n- Add parity test\n- [ ] Keep exit 3 for unported paths\n"
}
EOF
"#,
    )
    .unwrap();
    let mut perms = fs::metadata(&gh_path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&gh_path, perms).unwrap();

    let path_env = format!(
        "{}:{}",
        bin_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new(env!("CARGO_BIN_EXE_brigade"))
        .env("HOME", home.path())
        .env("PATH", &path_env)
        .args([
            "work",
            "task",
            "add",
            "-t",
            target,
            "--from-issue",
            "42",
            "--file",
            "src/a.rs",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out_str = stdout(&out);
    let task_id = extract_field(&out_str, "task").to_string();
    assert!(out_str.contains("issue: https://github.com/example/repo/issues/42"));
    assert_eq!(extract_field(&out_str, "acceptance"), "2");
    let ledger = read_ledger(ws.path());
    assert_eq!(ledger["tasks"][0]["source"], "github_issue");
    assert_eq!(ledger["tasks"][0]["text"], "Close wave 5 parity gap");
    assert_eq!(ledger["tasks"][0]["metadata"]["github_issue"]["number"], 42);
    let acc = ledger["tasks"][0]["acceptance"].as_array().unwrap();
    assert_eq!(acc.len(), 2);

    // `work task plan <id> --json` and text output.
    let plan_json_out = brigade(
        home.path(),
        &["work", "task", "plan", &task_id, "-t", target, "--json"],
    );
    assert!(
        plan_json_out.status.success(),
        "stderr: {}",
        stderr(&plan_json_out)
    );
    let plan_json: Value = serde_json::from_slice(&plan_json_out.stdout).unwrap();
    assert_eq!(plan_json["id"], task_id);
    assert_eq!(plan_json["source"], "github_issue");
    assert_eq!(plan_json["acceptance_count"], 2);
    assert_eq!(plan_json["unresolved_decision_count"], 0);

    let plan_txt_out = brigade(
        home.path(),
        &["work", "task", "plan", &task_id, "-t", target],
    );
    assert!(plan_txt_out.status.success());
    let plan_txt = stdout(&plan_txt_out);
    assert!(plan_txt.contains(&format!("task: {task_id}")));
    assert!(plan_txt.contains("Add parity test"));
    assert!(plan_txt.contains("plan_artifact: none"));

    // Add two more tasks: one disjoint file, one overlapping file, one empty footprint.
    let t2 = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--file",
            "src/b.rs",
            "Disjoint task B",
        ],
    );
    assert!(t2.status.success());
    let t3 = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--file",
            "src/a.rs",
            "Overlapping task C",
        ],
    );
    assert!(t3.status.success());
    let t4 = brigade(
        home.path(),
        &["work", "task", "add", "-t", target, "Exclusive task D"],
    );
    assert!(t4.status.success());

    // `work ready --parallel-safe --json`:
    // Wave 0 has task 1 (src/a.rs) + task 2 (src/b.rs) (disjoint, non-exclusive).
    // Wave 1 has task 3 (src/a.rs, conflicts with wave 0).
    // Wave 2 has task 4 (empty footprint => exclusive).
    let ready_out = brigade(
        home.path(),
        &["work", "ready", "-t", target, "--parallel-safe", "--json"],
    );
    assert!(ready_out.status.success(), "stderr: {}", stderr(&ready_out));
    let ready_json: Value = serde_json::from_slice(&ready_out.stdout).unwrap();
    assert_eq!(ready_json["parallel_safe"], true);
    assert_eq!(ready_json["partition_mode"], "file_overlap");
    assert_eq!(ready_json["wave_count"], 3);
    let waves = ready_json["waves"].as_array().unwrap();
    assert_eq!(waves[0]["task_ids"].as_array().unwrap().len(), 2);
    assert_eq!(waves[0]["exclusive"], false);
    assert_eq!(waves[1]["task_ids"].as_array().unwrap().len(), 1);
    assert_eq!(waves[1]["exclusive"], false);
    assert_eq!(waves[2]["task_ids"].as_array().unwrap().len(), 1);
    assert_eq!(waves[2]["exclusive"], true);

    let ready_txt = brigade(
        home.path(),
        &["work", "ready", "-t", target, "--parallel-safe"],
    );
    assert!(ready_txt.status.success());
    assert!(stdout(&ready_txt).contains("waves: 3"));
    assert!(stdout(&ready_txt).contains("wave 2 exclusive:"));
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

#[test]
fn work_task_add_text_outputs_graph_errors_and_validation_match_python() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();

    // Basic add prints acceptance: 0 with no template/criteria.
    let basic = brigade(
        home.path(),
        &["work", "task", "add", "-t", target, "Simple task"],
    );
    assert!(basic.status.success(), "{}", stderr(&basic));
    assert_eq!(extract_field(&stdout(&basic), "acceptance"), "0");
    assert!(!stdout(&basic).contains("edges:"));

    // Deps print each edge line in Python's type: source -> target format.
    let up = brigade(
        home.path(),
        &["work", "task", "add", "-t", target, "Upstream"],
    );
    assert!(up.status.success(), "{}", stderr(&up));
    let up_id = extract_field(&stdout(&up), "task").to_string();
    let dep = format!("blocks:{up_id}");
    let down = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--deps",
            &dep,
            "Downstream",
        ],
    );
    assert!(down.status.success(), "{}", stderr(&down));
    let down_out = stdout(&down);
    let down_id = extract_field(&down_out, "task").to_string();
    assert!(
        down_out.contains(&format!("  - blocks: {up_id} -> {down_id}")),
        "{down_out}"
    );

    // Invalid --deps with --json writes plain stderr and no stdout JSON.
    let bad_dep = brigade(
        home.path(),
        &[
            "work", "task", "add", "-t", target, "--deps", "bad-spec", "--json", "X",
        ],
    );
    assert_eq!(bad_dep.status.code(), Some(2));
    assert!(stdout(&bad_dep).is_empty());
    assert!(
        stderr(&bad_dep).contains("invalid --deps entry"),
        "{}",
        stderr(&bad_dep)
    );

    // Graph text output matches Python: warning before keys, nodes count, None for dry-run ids.
    let plan_path = ws.path().join("plan-output.json");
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
    let resolved_plan = fs::canonicalize(&plan_path).unwrap();
    let dry = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--graph",
            plan_path.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert!(dry.status.success(), "{}", stderr(&dry));
    let dry_text = stdout(&dry);
    let lines: Vec<&str> = dry_text.lines().collect();
    assert_eq!(lines[0], format!("graph: {}", resolved_plan.display()));
    assert_eq!(lines[1], "dry_run: True");
    assert_eq!(lines[2], "nodes: 2");
    assert_eq!(lines[3], "edges: 1");
    assert_eq!(lines[4], "warning: unknown node field: extra_ignored");
    assert_eq!(lines[5], "  one -> None");
    assert_eq!(lines[6], "  two -> None");
    assert!(!dry_text.contains("tasks:"));

    // Missing graph path exits 1 with Python's not-found message.
    let missing = ws.path().join("missing-plan.json");
    let missing_out = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--graph",
            missing.to_str().unwrap(),
        ],
    );
    assert_eq!(missing_out.status.code(), Some(1));
    assert!(
        stderr(&missing_out).contains("error: graph plan not found: "),
        "{}",
        stderr(&missing_out)
    );
    let missing_resolved = brigade_memory::fsio::resolve(&missing);
    assert!(
        stderr(&missing_out).contains(&missing_resolved.display().to_string()),
        "{}",
        stderr(&missing_out)
    );

    // A directory is not a graph file: exit 1, not 2.
    let dir_graph = brigade(
        home.path(),
        &["work", "task", "add", "-t", target, "--graph", target],
    );
    assert_eq!(dir_graph.status.code(), Some(1));

    // Corrupt JSON exits 2 with read error wording.
    let bad_plan = ws.path().join("corrupt-plan.json");
    fs::write(&bad_plan, "{not-json").unwrap();
    let corrupt = brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "-t",
            target,
            "--graph",
            bad_plan.to_str().unwrap(),
        ],
    );
    assert_eq!(corrupt.status.code(), Some(2));
    assert!(
        stderr(&corrupt).contains("error: could not read graph plan:"),
        "{}",
        stderr(&corrupt)
    );
}

#[test]
fn work_task_done_text_reports_zero_counts_and_shortens_items() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let target = ws.path().to_str().unwrap();
    let work_dir = ws.path().join(".brigade/work");
    fs::create_dir_all(&work_dir).unwrap();
    let long_text = "A very long downstream task text that should be shortened when task done prints the newly unblocked item and must fit within the short text limit of ninety six characters total";
    fs::write(
        work_dir.join("tasks.json"),
        format!(
            r#"{{
                "version": 2,
                "tasks": [
                    {{"id": "child-1", "text": "Child", "status": "pending", "source": "manual", "type": "task", "priority": "normal", "acceptance": [], "created_at": "2026-01-01T00:00:00+00:00", "updated_at": "2026-01-01T00:00:00+00:00"}},
                    {{"id": "down-1", "text": "{long_text}", "status": "pending", "source": "manual", "type": "task", "priority": "normal", "acceptance": [], "created_at": "2026-01-01T00:00:01+00:00", "updated_at": "2026-01-01T00:00:01+00:00"}}
                ],
                "edges": [
                    {{"id": "edge-blocks-1", "source": "child-1", "target": "down-1", "type": "blocks"}}
                ]
            }}"#
        ),
    )
    .unwrap();

    let done = brigade(
        home.path(),
        &["work", "task", "done", "-t", target, "child-1"],
    );
    assert!(done.status.success(), "{}", stderr(&done));
    let out = stdout(&done);
    assert!(out.contains("newly_unblocked: 1\n"), "{out}");
    assert!(out.contains("completable_parents: 0\n"), "{out}");
    let item = out
        .lines()
        .find(|line| line.starts_with("  - down-1 "))
        .unwrap();
    let rendered = item.strip_prefix("  - down-1 ").unwrap();
    assert!(rendered.ends_with("..."), "{rendered}");
    assert!(rendered.chars().count() <= 96, "{rendered}");

    // Finish the standalone task: both counts print as 0.
    let second = brigade(
        home.path(),
        &["work", "task", "done", "-t", target, "down-1"],
    );
    assert!(second.status.success(), "{}", stderr(&second));
    let second_out = stdout(&second);
    assert!(second_out.contains("newly_unblocked: 0\n"), "{second_out}");
    assert!(
        second_out.contains("completable_parents: 0\n"),
        "{second_out}"
    );
    assert!(
        second_out.contains("footprint.phase: reconciled\n"),
        "{second_out}"
    );
}

#[test]
fn work_task_plan_fails_closed_on_plan_receipt_and_rejects_unsafe_footprints_and_issue_flags() {
    let home = tempfile::tempdir().unwrap();
    let repo = tempfile::tempdir().unwrap();
    let target = repo.path().to_str().unwrap();

    // Seed tasks with:
    // - t-bound: has a plan_receipt binding whose receipt file is missing
    // - t-unsafe: only has unsafe/escaping footprint paths -> must be exclusive
    // - t-norm-a / t-norm-b: equivalent normalized footprint paths -> separate waves
    let work_dir = repo.path().join(".brigade").join("work");
    fs::create_dir_all(&work_dir).unwrap();
    fs::write(
        work_dir.join("tasks.json"),
        r#"{
  "schema_version": 1,
  "tasks": [
    {
      "id": "t-bound",
      "text": "Bound task",
      "status": "pending",
      "priority": "medium",
      "type": "chore",
      "source": "manual",
      "plan_receipt": {
        "schema": "brigade.plan-receipt.v1",
        "task_id": "t-bound",
        "kind": "plan",
        "digest": "0000000000000000000000000000000000000000000000000000000000000000",
        "generation": 1
      }
    },
    {
      "id": "t-unsafe",
      "text": "Unsafe footprint task",
      "status": "pending",
      "priority": "high",
      "type": "chore",
      "source": "manual",
      "metadata": {
        "footprint": { "files": ["/etc/passwd", "a/../../outside.rs", "C:\\temp\\x.rs"] }
      }
    },
    {
      "id": "t-norm-a",
      "text": "Norm A",
      "status": "pending",
      "priority": "medium",
      "type": "chore",
      "source": "manual",
      "metadata": {
        "footprint": { "files": ["src/lib.rs"] }
      }
    },
    {
      "id": "t-norm-b",
      "text": "Norm B",
      "status": "pending",
      "priority": "medium",
      "type": "chore",
      "source": "manual",
      "metadata": {
        "footprint": { "files": ["src/./lib.rs"] }
      }
    }
  ]
}
"#,
    )
    .unwrap();

    // Missing bound plan receipt must fail closed with exit 2.
    let plan_missing = brigade(
        home.path(),
        &["work", "task", "plan", "t-bound", "-t", target],
    );
    assert_eq!(
        plan_missing.status.code(),
        Some(2),
        "stdout: {}\nstderr: {}",
        stdout(&plan_missing),
        stderr(&plan_missing)
    );
    assert!(
        stderr(&plan_missing).contains("missing"),
        "expected missing receipt error, got: {}",
        stderr(&plan_missing)
    );

    // Tampered plan receipt (wrong digest) must also fail closed with exit 2.
    let plans_dir = work_dir.join("plans");
    fs::create_dir_all(&plans_dir).unwrap();
    fs::write(
        plans_dir.join("t-bound.json"),
        r#"{"schema":"brigade.plan-receipt.v1","task_id":"t-bound","kind":"plan","status":"draft","generation":1,"decisions":[]}"#,
    )
    .unwrap();
    let plan_tampered = brigade(
        home.path(),
        &["work", "task", "plan", "t-bound", "-t", target],
    );
    assert_eq!(
        plan_tampered.status.code(),
        Some(2),
        "stdout: {}\nstderr: {}",
        stdout(&plan_tampered),
        stderr(&plan_tampered)
    );
    assert!(
        stderr(&plan_tampered).contains("digest") || stderr(&plan_tampered).contains("match"),
        "expected digest mismatch error, got: {}",
        stderr(&plan_tampered)
    );

    // Unsafe footprint paths must yield an exclusive wave; normalized equivalent paths must not share a wave.
    let ready = brigade(
        home.path(),
        &["work", "ready", "-t", target, "--parallel-safe", "--json"],
    );
    assert!(ready.status.success(), "stderr: {}", stderr(&ready));
    let ready_json: serde_json::Value = serde_json::from_str(&stdout(&ready)).unwrap();
    let waves = ready_json["waves"].as_array().unwrap();
    let unsafe_wave = waves
        .iter()
        .find(|w| {
            w["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == "t-unsafe")
        })
        .expect("t-unsafe wave");
    assert_eq!(unsafe_wave["exclusive"], true);
    let norm_a_wave = waves
        .iter()
        .position(|w| {
            w["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == "t-norm-a")
        })
        .unwrap();
    let norm_b_wave = waves
        .iter()
        .position(|w| {
            w["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["id"] == "t-norm-b")
        })
        .unwrap();
    assert_ne!(norm_a_wave, norm_b_wave);

    // Leading '-' in --from-issue must be rejected before invoking gh.
    let bad_issue = brigade(
        home.path(),
        &["work", "task", "add", "-t", target, "--from-issue=--help"],
    );
    assert_eq!(bad_issue.status.code(), Some(1));
    assert!(
        stderr(&bad_issue).contains("invalid GitHub issue reference"),
        "{}",
        stderr(&bad_issue)
    );
}
