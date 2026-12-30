//! Wave 6 parity tests for `work`, `operator`, `init`, and `doctor`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use brigade_memory::pyjson::{self, Style};
use brigade_verify_engine::sha256_hex;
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

    // Ported checkup surfaces return real status (never exit 3).
    for surface in ["security", "work", "graph", "ledger", "outcome"] {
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

    // Unported tools/skills checkup surfaces stay fail-closed exit 3 instead of false pass.
    for surface in ["tools", "skills"] {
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
        assert_eq!(out.status.code(), Some(1));
        let parsed: Value = serde_json::from_str(&stdout(&out)).unwrap();
        assert_eq!(parsed["surfaces"][0]["ready"], false);
        assert_eq!(parsed["surfaces"][0]["exit_code"], 3);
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
    let dogfood_path = target.path().join(".brigade/dogfood.toml");
    assert!(dogfood_path.is_file());
    let dogfood_raw = fs::read_to_string(&dogfood_path).unwrap();
    assert!(!dogfood_raw.contains("version = 1"));
    assert!(dogfood_raw.contains("agent_cli = \"codex\""));
    assert!(dogfood_raw.contains("handoff = true"));
    assert!(dogfood_raw.contains("inspect = true"));
    assert!(dogfood_raw.contains("native_read_only_sandbox = false"));
    assert!(dogfood_raw.contains("timeout_seconds = 600.0"));

    // Quickstart with an invalid --tool-pack path now runs portable-bootstrap and fails closed (exit 1).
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
    assert_eq!(qs_pack.status.code(), Some(1));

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

#[test]
fn checkup_and_doctor_scan_verify_runs_and_enforce_strict_eligibility() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Initialize workspace in strict mode so doctor runs outcome_loop_checks.
    let init_out = run_brigade(
        home.path(),
        &[
            "init",
            "--target",
            t,
            "--depth",
            "repo",
            "--harnesses",
            "codex",
            "--strict",
            "--no-care",
        ],
    );
    assert_eq!(
        init_out.status.code(),
        Some(0),
        "stderr={}",
        stderr(&init_out)
    );

    // Write an ad-hoc / partially-attributed receipt under .brigade/work/verify-runs/run-adhoc/
    // (has top-level check_role and one command missing check_id -> must NOT count as eligible).
    let run1_dir = target.path().join(".brigade/work/verify-runs/run-adhoc");
    fs::create_dir_all(&run1_dir).unwrap();
    fs::write(
        run1_dir.join("receipt.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "run_id": "run-adhoc",
            "status": "completed",
            "started_at": "2026-12-29T00:00:00Z",
            "check_role": "effectiveness",
            "subject_binding": {"binding_mode": "patch_backed"},
            "commands": [
                {"check_role": "effectiveness", "check_id": "c1", "status": "completed", "exit_code": 0},
                {"command": "echo hi", "status": "completed", "exit_code": 0}
            ],
            "code_graph_delta": {"status": "ok", "stale_graph_used": false},
            "digests": {"receipt_sha256": "sha256:aaaa"}
        }))
        .unwrap(),
    )
    .unwrap();

    // Doctor must emit `outcome loop: half-fed`.
    let doc_half = run_brigade(home.path(), &["doctor", "--target", t, "--json"]);
    let doc_half_json: Value = serde_json::from_str(&stdout(&doc_half)).unwrap();
    let check_names: Vec<&str> = doc_half_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert!(
        check_names.contains(&"outcome loop: half-fed"),
        "expected outcome loop: half-fed in {check_names:?}"
    );

    // Checkup work/graph/ledger/outcome must all SEE the receipt in verify-runs/.
    let work_out = run_brigade(
        home.path(),
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--surface",
            "work",
            "--json",
        ],
    );
    let work_json: Value = serde_json::from_str(&stdout(&work_out)).unwrap();
    assert_eq!(work_json["surfaces"][0]["details"]["receipt_count"], 1);
    assert_eq!(
        work_json["surfaces"][0]["details"]["latest_receipt"]["run_id"],
        "run-adhoc"
    );

    let graph_out = run_brigade(
        home.path(),
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--surface",
            "graph",
            "--json",
        ],
    );
    let graph_json: Value = serde_json::from_str(&stdout(&graph_out)).unwrap();
    assert_eq!(
        graph_json["surfaces"][0]["details"]["latest_receipt"],
        "run-adhoc"
    );
    assert_eq!(
        graph_json["surfaces"][0]["details"]["code_graph_delta"]["status"],
        "ok"
    );

    let ledger_out = run_brigade(
        home.path(),
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--surface",
            "ledger",
            "--json",
        ],
    );
    let ledger_json: Value = serde_json::from_str(&stdout(&ledger_out)).unwrap();
    assert_eq!(
        ledger_json["surfaces"][0]["details"]["pending_work_receipt_count"],
        1
    );

    let outcome_out = run_brigade(
        home.path(),
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--surface",
            "outcome",
            "--json",
        ],
    );
    let outcome_json: Value = serde_json::from_str(&stdout(&outcome_out)).unwrap();
    assert_eq!(
        outcome_json["surfaces"][0]["details"]["verify_run_count"],
        1
    );
    assert_eq!(
        outcome_json["surfaces"][0]["details"]["eligible_receipt_count"],
        0
    );

    // Now add a genuinely eligible fixture_eval receipt backed by a committed verify manifest
    // and canonical receipt digest -> eligible_receipt_count becomes 1 and doctor no longer flags
    // `outcome loop: half-fed`.
    let manifest_dir = target.path().join("verify/manifests");
    fs::create_dir_all(&manifest_dir).unwrap();
    let manifest_bytes = serde_json::to_vec_pretty(&json!({
        "schema": "brigade.verify_manifest.v1",
        "schema_version": 1,
        "manifest_id": "eval-suite",
        "binding_mode": "fixture_eval",
        "verifier_id": "ver-1",
        "subject": {
            "artifact_kind": "skill",
            "artifact_id": "brigade-work",
            "content_fingerprint": "sha256:1234"
        },
        "fixture": {
            "manifest_id": "eval-suite",
            "case_id": "case-1",
            "check_id": "chk-1"
        },
        "checks": [
            {
                "check_id": "chk-1",
                "check_role": "effectiveness",
                "command": ["true"]
            }
        ]
    }))
    .unwrap();
    fs::write(manifest_dir.join("eval-suite.json"), &manifest_bytes).unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test"][..],
        &["add", "verify/manifests/eval-suite.json"][..],
        &["commit", "-q", "-m", "add eval-suite verify manifest"][..],
    ] {
        let st = Command::new("git")
            .args(args)
            .current_dir(target.path())
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    }
    let manifest_sha = format!("sha256:{}", sha256_hex(&manifest_bytes));

    let run2_dir = target.path().join(".brigade/work/verify-runs/run-eligible");
    fs::create_dir_all(&run2_dir).unwrap();
    let mut receipt_val = json!({
        "run_id": "run-eligible",
        "status": "completed",
        "started_at": "2026-12-29T01:00:00Z",
        "verify_manifest_id": "eval-suite",
        "required_utility_check_ids": [],
        "subject_binding": {
            "binding_mode": "fixture_eval",
            "artifact_kind": "skill",
            "artifact_id": "brigade-work",
            "content_fingerprint": "sha256:1234",
            "fixture_binding": {
                "manifest_id": "eval-suite",
                "case_id": "case-1",
                "check_id": "chk-1"
            },
            "manifest_binding": {
                "manifest_id": "eval-suite",
                "source_path": "verify/manifests/eval-suite.json",
                "payload_sha256": manifest_sha
            },
            "verifier_identity": {
                "verifier_id": "ver-1",
                "session_id": "sess-1"
            }
        },
        "commands": [
            {
                "check_role": "effectiveness",
                "check_id": "chk-1",
                "argv": ["true"],
                "status": "completed",
                "exit_code": 0
            }
        ]
    });
    let canon = pyjson::dumps(&receipt_val, Style::Compact);
    let receipt_sha = sha256_hex(canon.as_bytes());
    receipt_val
        .as_object_mut()
        .unwrap()
        .insert("digests".into(), json!({"receipt_sha256": receipt_sha}));
    fs::write(
        run2_dir.join("receipt.json"),
        serde_json::to_string_pretty(&receipt_val).unwrap(),
    )
    .unwrap();

    let outcome_after = run_brigade(
        home.path(),
        &[
            "operator",
            "checkup",
            "--target",
            t,
            "--surface",
            "outcome",
            "--json",
        ],
    );
    let outcome_after_json: Value = serde_json::from_str(&stdout(&outcome_after)).unwrap();
    let outcome_details = &outcome_after_json["surfaces"][0]["details"];
    assert_eq!(outcome_details["verify_run_count"], 2);
    assert_eq!(
        outcome_details["eligible_receipt_count"], 1,
        "outcome_details={outcome_details}"
    );
    let window = &outcome_details["latest_receipt_window"];
    assert_eq!(window["limit"], 50);
    assert_eq!(window["count"], 2);
    assert_eq!(window["eligible"], 1);
    assert_eq!(window["ineligible"], 1);
    assert_eq!(window["sort"], "started_at,run_id,receipt_path descending");
    assert!(window.get("eligible_count").is_none());
    assert!(window.get("ineligible_count").is_none());

    let doc_ok = run_brigade(home.path(), &["doctor", "--target", t, "--json"]);
    let doc_ok_json: Value = serde_json::from_str(&stdout(&doc_ok)).unwrap();
    let names_ok: Vec<&str> = doc_ok_json["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert!(!names_ok.contains(&"outcome loop: half-fed"));
}

#[test]
fn work_task_plan_exact_id_prefix_and_repeated_meta_generation() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Seed tasks.json with two tasks sharing a prefix: "t-1" and "t-10".
    let work_dir = target.path().join(".brigade/work");
    fs::create_dir_all(&work_dir).unwrap();
    fs::write(
        work_dir.join("tasks.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "tasks": [
                {"id": "t-1", "title": "First", "status": "open", "priority": 2, "files": []},
                {"id": "t-10", "title": "Tenth", "status": "open", "priority": 2, "files": []}
            ],
            "edges": []
        }))
        .unwrap(),
    )
    .unwrap();

    // Exact match "t-1" succeeds even though "t-10" shares its prefix.
    let plan1 = run_brigade(
        home.path(),
        &[
            "work", "task", "plan", "t-1", "--target", t, "--write", "--step", "Step 1", "--json",
        ],
    );
    assert_eq!(plan1.status.code(), Some(0), "stderr={}", stderr(&plan1));
    let p1_json: Value = serde_json::from_str(&stdout(&plan1)).unwrap();
    assert_eq!(p1_json["task_id"], "t-1");
    assert_eq!(p1_json["generation"], 1);

    // Inspecting exact match "t-1" also succeeds when "t-10" exists.
    let inspect1 = run_brigade(
        home.path(),
        &["work", "task", "plan", "t-1", "--target", t, "--json"],
    );
    assert_eq!(
        inspect1.status.code(),
        Some(0),
        "stderr={}",
        stderr(&inspect1)
    );
    let i1_json: Value = serde_json::from_str(&stdout(&inspect1)).unwrap();
    assert_eq!(i1_json["id"], "t-1");

    // Repeated --meta writes while a `plan` binding exists must increment generation 1 -> 2.
    let meta1 = run_brigade(
        home.path(),
        &[
            "work", "task", "plan", "t-1", "--target", t, "--write", "--meta", "--step", "Meta 1",
            "--json",
        ],
    );
    assert_eq!(meta1.status.code(), Some(0), "stderr={}", stderr(&meta1));
    let m1_json: Value = serde_json::from_str(&stdout(&meta1)).unwrap();
    assert_eq!(m1_json["generation"], 1);

    let meta2 = run_brigade(
        home.path(),
        &[
            "work", "task", "plan", "t-1", "--target", t, "--write", "--meta", "--step", "Meta 2",
            "--json",
        ],
    );
    assert_eq!(meta2.status.code(), Some(0), "stderr={}", stderr(&meta2));
    let m2_json: Value = serde_json::from_str(&stdout(&meta2)).unwrap();
    assert_eq!(m2_json["generation"], 2);
}

#[test]
fn operator_migration_consolidate_happy_path_and_corrupt_inbox() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    let imports_dir = target.path().join(".brigade/work/imports");
    fs::create_dir_all(&imports_dir).unwrap();
    let inbox_path = imports_dir.join("inbox.jsonl");

    // Happy path: pending rollup + pending surface review -> dismisses surface review.
    let lines = [
        serde_json::json!({
            "id": "imp-rollup-1",
            "status": "pending",
            "source": "operator-migration",
            "metadata": {"gap_name": "surface_reviews_missing"}
        })
        .to_string(),
        serde_json::json!({
            "id": "imp-surf-1",
            "status": "pending",
            "source": "operator-surface-review",
            "metadata": {"surface": "codex", "review_status": "needs-review"}
        })
        .to_string(),
    ];
    fs::write(&inbox_path, format!("{}\n", lines.join("\n"))).unwrap();

    let ok = run_brigade(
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
    assert_eq!(ok.status.code(), Some(0), "stderr={}", stderr(&ok));
    let ok_json: Value = serde_json::from_str(&stdout(&ok)).unwrap();
    assert_eq!(ok_json["blocked"], false);
    assert_eq!(ok_json["dismissed"], 1);

    // Corrupt inbox must fail closed with exit 1 (not silently report blocked: true).
    fs::write(&inbox_path, "{not valid json\n").unwrap();
    let corrupt = run_brigade(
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
    assert_eq!(corrupt.status.code(), Some(1));
    assert!(
        stderr(&corrupt).contains("error:"),
        "expected error on stderr, got stdout={} stderr={}",
        stdout(&corrupt),
        stderr(&corrupt)
    );
}

#[test]
fn work_ready_campaign_dangling_edge_and_corrupt_member_fail_closed() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let member_a = ws.path().join("repo-a");
    fs::create_dir_all(member_a.join(".brigade/work")).unwrap();
    fs::write(
        member_a.join(".brigade/work/tasks.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "tasks": [{"id": "t-1", "title": "A", "status": "open", "priority": 2, "files": []}],
            "edges": []
        }))
        .unwrap(),
    )
    .unwrap();

    let campaigns_dir = ws.path().join(".brigade/campaigns");
    fs::create_dir_all(&campaigns_dir).unwrap();
    fs::write(
        campaigns_dir.join("dangling.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "name": "dangling",
            "members": [{"id": "a", "path": "repo-a"}],
            "edges": [{"kind": "blocks", "source": "a:t-1", "target": "a:does-not-exist"}]
        }))
        .unwrap(),
    )
    .unwrap();

    let out_dangling = run_brigade(
        home.path(),
        &[
            "work",
            "ready",
            "--target",
            ws.path().to_str().unwrap(),
            "--campaign",
            "dangling",
            "--json",
        ],
    );
    assert_eq!(out_dangling.status.code(), Some(1));

    // Corrupt member ledger must also fail closed.
    fs::write(member_a.join(".brigade/work/tasks.json"), "{corrupt").unwrap();
    fs::write(
        campaigns_dir.join("corrupt.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 1,
            "name": "corrupt",
            "members": [{"id": "a", "path": "repo-a"}],
            "edges": []
        }))
        .unwrap(),
    )
    .unwrap();
    let out_corrupt = run_brigade(
        home.path(),
        &[
            "work",
            "ready",
            "--target",
            ws.path().to_str().unwrap(),
            "--campaign",
            "corrupt",
            "--json",
        ],
    );
    assert_ne!(out_corrupt.status.code(), Some(0));
}
