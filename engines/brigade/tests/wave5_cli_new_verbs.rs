//! Integration tests for Wave 5 CLI new top-level verbs:
//! `handoff-template`, `search`, `tokens`, `proof`, `care`, `runbook`, `run`, `setup`, `update`.

use std::process::Command;

use serde_json::{Value as JsonValue, json};
use tempfile::TempDir;

fn brigade() -> Command {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
}

#[test]
fn handoff_template_uses_packaged_fallback_and_prefers_local() {
    let tmp = TempDir::new().unwrap();
    let out = brigade()
        .args(["handoff-template", "--target"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let packaged = String::from_utf8_lossy(&out.stdout);
    assert!(
        packaged.contains("Handoff") || packaged.contains("#"),
        "unexpected template: {packaged}"
    );

    let local_dir = tmp.path().join(".claude").join("memory-handoffs");
    std::fs::create_dir_all(&local_dir).unwrap();
    std::fs::write(local_dir.join("TEMPLATE.md"), "# Custom Local Template\n").unwrap();

    let out2 = brigade()
        .args(["handoff-template", "-t"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out2.stdout),
        "# Custom Local Template\n"
    );
}

#[test]
fn search_status_doctor_and_sync_plan_work() {
    let tmp = TempDir::new().unwrap();

    let status_out = brigade()
        .args(["search", "status", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let payload: JsonValue = serde_json::from_slice(&status_out.stdout).unwrap();
    assert!(payload["health"].is_string());
    assert!(payload["tools"].is_object());

    let plan_out = brigade()
        .args(["search", "sync", "plan", "--target"])
        .arg(tmp.path())
        .args(["--write", "--json"])
        .output()
        .unwrap();
    assert!(plan_out.status.success());
    let plan: JsonValue = serde_json::from_slice(&plan_out.stdout).unwrap();
    let plan_path = plan["plan_path"].as_str().unwrap();
    assert!(std::path::Path::new(plan_path).is_file());

    let unported = brigade()
        .args(["search", "unknown-subcmd"])
        .output()
        .unwrap();
    assert_eq!(unported.status.code(), Some(3));
}

#[test]
fn tokens_status_doctor_and_wire_plan_work() {
    let tmp = TempDir::new().unwrap();

    let status_out = brigade()
        .args(["tokens", "status", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let payload: JsonValue = serde_json::from_slice(&status_out.stdout).unwrap();
    assert!(payload["health"].is_string());
    assert!(payload["tools"].is_object());

    let plan_out = brigade()
        .args(["tokens", "wire", "plan", "--target"])
        .arg(tmp.path())
        .args(["--write", "--json"])
        .output()
        .unwrap();
    assert!(plan_out.status.success());
    let plan: JsonValue = serde_json::from_slice(&plan_out.stdout).unwrap();
    let plan_path = plan["plan_path"].as_str().unwrap();
    assert!(std::path::Path::new(plan_path).is_file());

    let unported = brigade()
        .args(["tokens", "unknown-subcmd"])
        .output()
        .unwrap();
    assert_eq!(unported.status.code(), Some(3));
}

#[test]
fn proof_runs_show_doctor_ci_init_and_unported() {
    let tmp = TempDir::new().unwrap();

    let empty_runs = brigade()
        .args(["proof", "runs", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(empty_runs.status.success());
    let runs_val: JsonValue = serde_json::from_slice(&empty_runs.stdout).unwrap();
    assert_eq!(runs_val["runs"].as_array().unwrap().len(), 0);

    // Seed a synthetic proof receipt.
    let receipt_dir = tmp
        .path()
        .join(".brigade")
        .join("proof")
        .join("runs")
        .join("run-abc12345");
    std::fs::create_dir_all(&receipt_dir).unwrap();
    std::fs::write(
        receipt_dir.join("receipt.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "run-abc12345",
            "status": "pass",
            "created_at": "2026-12-28T00:00:00Z",
            "obligations": []
        }))
        .unwrap(),
    )
    .unwrap();

    let show_out = brigade()
        .args(["proof", "show", "run-abc", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        show_out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    let shown: JsonValue = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(shown["run_id"], "run-abc12345");

    let doc_out = brigade()
        .args(["proof", "doctor", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    let doc: JsonValue = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert!(doc["checks"].is_array());
    assert!(doc["summary"]["ok"].is_u64());
    assert!(doc["ready"].is_boolean());

    let ci_out = brigade()
        .args(["proof", "ci-init", "--target"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(ci_out.status.success());
    assert!(
        tmp.path()
            .join(".github/workflows/proof-gate.yml")
            .is_file()
    );

    let ci_dup = brigade()
        .args(["proof", "ci-init", "--target"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(ci_dup.status.code(), Some(1));

    let ci_force = brigade()
        .args(["proof", "ci-init", "--target"])
        .arg(tmp.path())
        .arg("--force")
        .output()
        .unwrap();
    assert!(ci_force.status.success());

    for sub in ["check", "gate", "sanity"] {
        let res = brigade().args(["proof", sub]).output().unwrap();
        assert_eq!(
            res.status.code(),
            Some(3),
            "expected exit 3 for proof {sub}"
        );
    }
    let ch = brigade()
        .args([
            "proof",
            "challenge",
            "kani:harness",
            "--summary",
            "counterexample",
            "--witness-cmd",
            "echo witness",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ch.status.code(),
        Some(3),
        "expected exit 3 for proof challenge"
    );
}

#[test]
fn care_install_status_uninstall_isolated_in_temp_dir() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("repo");
    let xdg = tmp.path().join("xdg");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir_all(&xdg).unwrap();

    let dry = brigade()
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["care", "install", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "systemd",
            "--entry",
            "daily-care",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: JsonValue = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);

    let inst = brigade()
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["care", "install", "--target"])
        .arg(&target)
        .args(["--backend", "systemd", "--entry", "daily-care", "--json"])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&inst.stderr)
    );

    let st = brigade()
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["care", "status", "--target"])
        .arg(&target)
        .args(["--backend", "systemd", "--entry", "daily-care", "--json"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_json: JsonValue = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_json["backend"], "systemd");
    assert_eq!(st_json["status"], "current");

    let uninst = brigade()
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["care", "uninstall", "--target"])
        .arg(&target)
        .args(["--backend", "systemd", "--entry", "daily-care", "--json"])
        .output()
        .unwrap();
    assert!(uninst.status.success());

    let launchd = brigade()
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["care", "status", "--target"])
        .arg(&target)
        .args(["--backend", "launchd"])
        .output()
        .unwrap();
    assert_eq!(launchd.status.code(), Some(3));
}

#[test]
fn runbook_plan_pin_run_and_closeout() {
    let tmp = TempDir::new().unwrap();
    let rb_path = tmp.path().join("demo.json");
    std::fs::write(
        &rb_path,
        serde_json::to_string_pretty(&json!({
            "name": "demo",
            "allowed_commands": ["echo"],
            "steps": [
                {"id": "hello", "run": "echo wave5-ok"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let plan = brigade()
        .args(["runbook", "plan"])
        .arg(&rb_path)
        .arg("--target")
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        plan.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let plan_val: JsonValue = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(plan_val["step_count"], 1);
    assert!(plan_val["runbook_id"].is_string());

    let pin = brigade()
        .args(["runbook", "pin"])
        .arg(&rb_path)
        .arg("--target")
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        pin.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&pin.stderr)
    );

    // Unapproved execution must be refused.
    let unapproved = brigade()
        .args(["runbook", "run"])
        .arg(&rb_path)
        .arg("--target")
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(!unapproved.status.success());

    let run = brigade()
        .args(["runbook", "run"])
        .arg(&rb_path)
        .arg("--target")
        .arg(tmp.path())
        .args(["--approved", "--json"])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&run.stderr)
    );
    let run_val: JsonValue = serde_json::from_slice(&run.stdout).unwrap();
    let run_id = run_val["run_id"].as_str().unwrap().to_string();
    assert_eq!(run_val["status"], "completed");

    let close = brigade()
        .args(["runbook", "closeout", &run_id, "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        close.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&close.stderr)
    );

    let import_unported = brigade()
        .args(["runbook", "closeout", &run_id, "--target"])
        .arg(tmp.path())
        .arg("--import-issues")
        .output()
        .unwrap();
    assert_eq!(import_unported.status.code(), Some(3));
}

#[test]
fn run_cloud_registry_and_unported_subcommands() {
    let tmp = TempDir::new().unwrap();

    let reg = brigade()
        .args(["run", "cloud", "register", "--target"])
        .arg(tmp.path())
        .args([
            "--provider",
            "cursor-cloud",
            "--task-id",
            "t-001",
            "--label",
            "wave5 test",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        reg.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&reg.stderr)
    );

    let st = brigade()
        .args(["run", "cloud", "status", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(st.status.success());
    let st_val: JsonValue = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_val["task_count"], 1);

    let adopt = brigade()
        .args(["run", "cloud", "adopt", "--target"])
        .arg(tmp.path())
        .args([
            "--provider",
            "devin-cloud",
            "--branch",
            "devin/test-branch",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(adopt.status.success());

    let sweep = brigade()
        .args(["run", "cloud", "sweep", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(sweep.status.success());
    let sw_val: JsonValue = serde_json::from_slice(&sweep.stdout).unwrap();
    assert_eq!(sw_val["deleted"], false);

    let compact = brigade()
        .args(["run", "cloud", "compact", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(compact.status.success());

    let approve = brigade()
        .args(["run", "approve", "run-1", "--decision", "allow"])
        .output()
        .unwrap();
    assert_eq!(approve.status.code(), Some(3));

    let sync = brigade().args(["run", "cloud", "sync"]).output().unwrap();
    assert_eq!(sync.status.code(), Some(3));
}

#[test]
fn setup_and_update_cli_contract() {
    let tmp = TempDir::new().unwrap();

    // --allow-compatible-stable-manifest without --manifest => exit 2
    let bad = brigade()
        .args(["setup", "--allow-compatible-stable-manifest", "0.1.0"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));

    // --dry-run --manifest <file> => exit 0
    let manifest_path = tmp.path().join("manifest.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&json!({
            "version": "0.1.0",
            "components": {
                "brigade-hub": {"sha256": "abc", "byte_size": 123}
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let dry = brigade()
        .args(["setup", "--dry-run", "--manifest"])
        .arg(&manifest_path)
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(String::from_utf8_lossy(&dry.stdout).contains("brigade-hub"));

    let setup_live = brigade().arg("setup").output().unwrap();
    assert_eq!(setup_live.status.code(), Some(3));

    let upd = brigade()
        .args(["update", "--channel", "stable", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(upd.status.code(), Some(3));

    let upd_notify = brigade()
        .args(["update", "--notify-refresh"])
        .output()
        .unwrap();
    assert_eq!(upd_notify.status.code(), Some(3));
}
