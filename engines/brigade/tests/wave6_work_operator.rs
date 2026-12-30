//! Wave 6 parity tests for `work`, `operator`, `init`, and `doctor`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn run_brigade(home: &Path, args: &[&str]) -> Output {
    let xdg_config = home.join(".config");
    let xdg_state = home.join(".local/state");
    let xdg_cache = home.join(".cache");
    let _ = fs::create_dir_all(&xdg_config);
    let _ = fs::create_dir_all(&xdg_state);
    let _ = fs::create_dir_all(&xdg_cache);
    Command::new(bin())
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .env("BRIGADE_HOME", home.join(".brigade-home"))
        .output()
        .expect("spawn brigade")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn extract_task_id(text: &str) -> String {
    text.lines()
        .find_map(|line| line.strip_prefix("task: ").map(|v| v.trim().to_string()))
        .unwrap_or_else(|| panic!("no `task: <id>` line in:\n{text}"))
}

#[test]
fn work_ready_campaign_resolves_cross_repo_blocks_and_fails_closed_on_missing_member() {
    let home = TempDir::new().unwrap();
    let root = TempDir::new().unwrap();
    let repo_a = root.path().join("repo-a");
    let repo_b = root.path().join("repo-b");
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();

    // Add one task in repo-a and one in repo-b.
    let add_a = run_brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "Build API",
            "-t",
            repo_a.to_str().unwrap(),
        ],
    );
    assert_eq!(add_a.status.code(), Some(0), "stderr={}", stderr(&add_a));
    let id_a = extract_task_id(&stdout(&add_a));

    let add_b = run_brigade(
        home.path(),
        &[
            "work",
            "task",
            "add",
            "Consume API",
            "-t",
            repo_b.to_str().unwrap(),
        ],
    );
    assert_eq!(add_b.status.code(), Some(0), "stderr={}", stderr(&add_b));
    let id_b = extract_task_id(&stdout(&add_b));

    let campaigns_dir = root.path().join(".brigade/campaigns");
    fs::create_dir_all(&campaigns_dir).unwrap();
    fs::write(
        campaigns_dir.join("release.json"),
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "name": "release",
            "members": [
                {"id": "api", "path": "repo-a"},
                {"id": "web", "path": "repo-b"}
            ],
            "edges": [
                {"source": format!("api:{id_a}"), "target": format!("web:{id_b}"), "type": "blocks"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let ready = run_brigade(
        home.path(),
        &[
            "work",
            "ready",
            "-t",
            root.path().to_str().unwrap(),
            "--campaign",
            "release",
            "--parallel-safe",
            "--json",
        ],
    );
    assert_eq!(
        ready.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&ready),
        stderr(&ready)
    );
    let payload: Value = serde_json::from_str(&stdout(&ready)).unwrap();
    assert_eq!(payload["campaign"], "release");
    assert_eq!(payload["pending_count"], 2);
    let ready_ids: Vec<&str> = payload["ready"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(ready_ids, vec![format!("api:{id_a}")]);
    let blocked_ids: Vec<&str> = payload["blocked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(blocked_ids, vec![format!("web:{id_b}")]);
    assert!(payload["waves"].is_array());

    // Missing member directory fails closed with exit 1.
    fs::write(
        campaigns_dir.join("broken.json"),
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "name": "broken",
            "members": [
                {"id": "missing", "path": "does-not-exist"}
            ],
            "edges": []
        }))
        .unwrap(),
    )
    .unwrap();
    let broken = run_brigade(
        home.path(),
        &[
            "work",
            "ready",
            "-t",
            root.path().to_str().unwrap(),
            "--campaign",
            "broken",
            "--json",
        ],
    );
    assert_eq!(broken.status.code(), Some(1));
}

#[test]
fn work_task_plan_write_decisions_accept_and_receipt_binding() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    let add = run_brigade(
        home.path(),
        &["work", "task", "add", "Plan parity", "-t", t],
    );
    assert_eq!(add.status.code(), Some(0));
    let task_id = extract_task_id(&stdout(&add));

    // Declare a decision checkpoint.
    let write_dec = run_brigade(
        home.path(),
        &[
            "work",
            "task",
            "plan",
            &task_id,
            "-t",
            t,
            "--write",
            "--step",
            "Implement handler",
            "--decision",
            "auth-mode",
            "--decision-prompt",
            "Choose auth mode",
            "--option",
            "oauth",
            "--option",
            "mtls",
            "--json",
        ],
    );
    assert_eq!(
        write_dec.status.code(),
        Some(0),
        "stderr={}",
        stderr(&write_dec)
    );
    let dec_payload: Value = serde_json::from_str(&stdout(&write_dec)).unwrap();
    assert_eq!(dec_payload["schema"], "brigade.plan-receipt.v1");
    assert_eq!(dec_payload["status"], "draft");
    assert!(dec_payload["digest"].as_str().unwrap().len() >= 16);

    // --accept fails closed while a decision is unresolved.
    let accept_blocked = run_brigade(
        home.path(),
        &[
            "work", "task", "plan", &task_id, "-t", t, "--write", "--accept", "--json",
        ],
    );
    assert_eq!(accept_blocked.status.code(), Some(2));
    assert!(stderr(&accept_blocked).contains("unresolved plan decision"));

    // Resolve the decision and accept.
    let resolve_accept = run_brigade(
        home.path(),
        &[
            "work",
            "task",
            "plan",
            &task_id,
            "-t",
            t,
            "--write",
            "--resolve-decision",
            "auth-mode",
            "--selected",
            "oauth",
            "--rationale",
            "Matches existing SSO",
            "--evidence-ref",
            "ADR-001",
            "--accept",
            "--json",
        ],
    );
    assert_eq!(
        resolve_accept.status.code(),
        Some(0),
        "stderr={}",
        stderr(&resolve_accept)
    );
    let accepted_payload: Value = serde_json::from_str(&stdout(&resolve_accept)).unwrap();
    assert_eq!(accepted_payload["status"], "accepted");
    assert_eq!(accepted_payload["generation"], 2);
}

#[test]
fn operator_verify_harness_hermes_and_checkup_surfaces() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    let init = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t,
            "--depth",
            "workspace",
            "--harnesses",
            "hermes",
            "--no-care",
        ],
    );
    assert_eq!(init.status.code(), Some(0), "stderr={}", stderr(&init));

    // Set up watched inbox and valid Hermes fragment files.
    let inbox_rel = ".hermes/memory-handoffs";
    fs::create_dir_all(target.path().join(inbox_rel)).unwrap();
    fs::write(
        target.path().join(".brigade/handoff-sources.json"),
        json!({
            "version": 1,
            "sources": [{"path": inbox_rel, "harness": "hermes"}]
        })
        .to_string(),
    )
    .unwrap();
    let hermes_dir = target.path().join(".brigade/hermes");
    fs::create_dir_all(&hermes_dir).unwrap();
    fs::write(
        hermes_dir.join("workspace.harness.json"),
        json!({"workspace": {"handoff_inbox": inbox_rel}}).to_string(),
    )
    .unwrap();
    fs::write(
        hermes_dir.join("memory-handoff.harness.json"),
        json!({
            "memory_handoff": {
                "inbox_dir": inbox_rel,
                "processed_dir": format!("{inbox_rel}/processed"),
            }
        })
        .to_string(),
    )
    .unwrap();
    fs::write(hermes_dir.join("model-lanes.harness.json"), "{}\n").unwrap();
    fs::write(hermes_dir.join("README.md"), "# Hermes\n").unwrap();

    let vh = run_brigade(
        home.path(),
        &[
            "operator",
            "verify-harness",
            "--target",
            t,
            "--harness",
            "hermes",
            "--json",
        ],
    );
    assert_eq!(vh.status.code(), Some(0), "stdout={}", stdout(&vh));
    let vh_json: Value = serde_json::from_str(&stdout(&vh)).unwrap();
    assert_eq!(vh_json["ready"], true);

    // Newly ported checkup surfaces return real status (never exit 3).
    for surface in [
        "tools", "skills", "security", "work", "graph", "ledger", "outcome",
    ] {
        let out = run_brigade(
            home.path(),
            &[
                "operator",
                "checkup",
                "--target",
                t,
                "--surface",
                surface,
                "--json",
            ],
        );
        assert!(
            matches!(out.status.code(), Some(0) | Some(1)),
            "surface={surface} code={:?} stderr={}",
            out.status.code(),
            stderr(&out)
        );
        let parsed: Value = serde_json::from_str(&stdout(&out)).unwrap();
        assert_ne!(
            parsed["surfaces"][0]["exit_code"], 3,
            "surface {surface} should not be NotPorted"
        );
    }
}

#[test]
fn operator_import_issues_migration_consolidate_and_quickstart() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Quickstart dry-run plans all steps without mutating workspace.
    let qs_dry = run_brigade(
        home.path(),
        &[
            "operator",
            "quickstart",
            "--target",
            t,
            "--harnesses",
            "codex",
            "--dry-run",
            "--no-care",
            "--json",
        ],
    );
    assert_eq!(
        qs_dry.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout(&qs_dry),
        stderr(&qs_dry)
    );
    let qs_dry_json: Value = serde_json::from_str(&stdout(&qs_dry)).unwrap();
    assert_eq!(qs_dry_json["dry_run"], true);
    assert!(!target.path().join(".brigade/mcp.json").exists());

    // Quickstart real run initializes workspace, operator config, mcp.json, dogfood.toml.
    let qs = run_brigade(
        home.path(),
        &[
            "operator",
            "quickstart",
            "--target",
            t,
            "--harnesses",
            "codex",
            "--no-care",
            "--json",
        ],
    );
    assert!(
        matches!(qs.status.code(), Some(0) | Some(1)),
        "code={:?} stderr={}",
        qs.status.code(),
        stderr(&qs)
    );
    assert!(
        target
            .path()
            .join(".brigade/handoff-sources.json")
            .is_file()
    );
    assert!(
        target
            .path()
            .join(".brigade/operator/config.json")
            .is_file()
    );
    assert!(target.path().join(".brigade/mcp.json").is_file());
    assert!(target.path().join(".brigade/dogfood.toml").is_file());

    // Quickstart with --tool-pack stays fail-closed exit 3.
    let qs_pack = run_brigade(
        home.path(),
        &[
            "operator",
            "quickstart",
            "--target",
            t,
            "--tool-pack",
            "pack.json",
        ],
    );
    assert_eq!(qs_pack.status.code(), Some(3));

    // Adopt, surfaces, and migration import-issues all succeed and write/dedupe inbox.jsonl.
    let adopt_imp = run_brigade(
        home.path(),
        &[
            "operator",
            "adopt",
            "import-issues",
            "--target",
            t,
            "--json",
        ],
    );
    assert_eq!(
        adopt_imp.status.code(),
        Some(0),
        "stderr={}",
        stderr(&adopt_imp)
    );

    let surf_imp = run_brigade(
        home.path(),
        &[
            "operator",
            "surfaces",
            "import-issues",
            "--target",
            t,
            "--json",
        ],
    );
    assert_eq!(
        surf_imp.status.code(),
        Some(0),
        "stderr={}",
        stderr(&surf_imp)
    );
    let surf_json: Value = serde_json::from_str(&stdout(&surf_imp)).unwrap();
    assert_eq!(surf_json["status"], "missing-capture");

    let mig_imp = run_brigade(
        home.path(),
        &[
            "operator",
            "migration",
            "import-issues",
            "--target",
            t,
            "--json",
        ],
    );
    assert_eq!(
        mig_imp.status.code(),
        Some(0),
        "stderr={}",
        stderr(&mig_imp)
    );

    // Consolidation without a pending rollup import returns exit 1 (blocked).
    let cons_blocked = run_brigade(
        home.path(),
        &[
            "operator",
            "migration",
            "consolidate",
            "--target",
            t,
            "--json",
        ],
    );
    assert_eq!(cons_blocked.status.code(), Some(1));
    let cons_json: Value = serde_json::from_str(&stdout(&cons_blocked)).unwrap();
    assert_eq!(cons_json["blocked"], true);
}

#[test]
fn doctor_deferred_no_longer_lists_outcome_loop_audit() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    let out = run_brigade(home.path(), &["doctor", "--target", t, "--json"]);
    let payload: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let not_ported: Vec<&str> = payload["not_ported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(!not_ported.contains(&"outcome loop half-fed and dormant receipt audit"));
}
