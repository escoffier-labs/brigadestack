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
    assert_eq!(
        doc_out.status.code(),
        Some(1),
        "proof doctor must fail closed without a policy"
    );

    let bad_base = brigade()
        .args(["proof", "doctor", "--policy-base=--all", "--target"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(bad_base.status.code(), Some(2));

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
            Some(2),
            "expected exit 2 for proof {sub} without a policy"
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
        Some(2),
        "expected exit 2 for proof challenge without a policy"
    );
}

#[cfg(unix)]
fn install_stub_systemctl(dir: &std::path::Path) -> std::ffi::OsString {
    use std::os::unix::fs::PermissionsExt;
    let stub_bin = dir.join("stub-bin");
    std::fs::create_dir_all(&stub_bin).unwrap();
    let script = stub_bin.join("systemctl");
    std::fs::write(&script, "#!/bin/sh\nexit 0\n").unwrap();
    let mut perms = std::fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&script, perms).unwrap();
    let existing = std::env::var_os("PATH").unwrap_or_default();
    let mut joined = std::ffi::OsString::from(&stub_bin);
    joined.push(":");
    joined.push(existing);
    joined
}

#[test]
fn care_install_status_uninstall_isolated_in_temp_dir() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("repo");
    let xdg = tmp.path().join("xdg");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir_all(&xdg).unwrap();
    #[cfg(unix)]
    let path_env = install_stub_systemctl(tmp.path());

    let mut dry_cmd = brigade();
    dry_cmd.env("HOME", tmp.path()).env("XDG_CONFIG_HOME", &xdg);
    #[cfg(unix)]
    dry_cmd.env("PATH", &path_env);
    let dry = dry_cmd
        .args(["care", "install", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "systemd",
            "--entry",
            "daily-care",
            "--no-enable",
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

    let mut inst_cmd = brigade();
    inst_cmd
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", &xdg);
    #[cfg(unix)]
    inst_cmd.env("PATH", &path_env);
    let inst = inst_cmd
        .args(["care", "install", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "systemd",
            "--entry",
            "daily-care",
            "--no-enable",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&inst.stderr)
    );

    let mut st_cmd = brigade();
    st_cmd.env("HOME", tmp.path()).env("XDG_CONFIG_HOME", &xdg);
    #[cfg(unix)]
    st_cmd.env("PATH", &path_env);
    let st = st_cmd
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

    let mut uninst_cmd = brigade();
    uninst_cmd
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", &xdg);
    #[cfg(unix)]
    uninst_cmd.env("PATH", &path_env);
    let uninst = uninst_cmd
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
        .args(["--backend", "launchd", "--json"])
        .output()
        .unwrap();
    assert_eq!(launchd.status.code(), Some(0));
    let launchd_json: serde_json::Value = serde_json::from_slice(&launchd.stdout).unwrap();
    assert_eq!(launchd_json["backend"], "launchd");
    assert_eq!(launchd_json["status"], "missing");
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

    let import_res = brigade()
        .args(["runbook", "closeout", &run_id, "--target"])
        .arg(tmp.path())
        .args(["--import-issues", "--json"])
        .output()
        .unwrap();
    assert!(
        import_res.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&import_res.stderr)
    );
    let import_json: serde_json::Value = serde_json::from_slice(&import_res.stdout).unwrap();
    assert_eq!(import_json["import_issues"]["failed_step_count"], 0);
    assert_eq!(import_json["import_issues"]["created"], 0);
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
    assert_eq!(st_val["entries"].as_array().unwrap().len(), 1);
    assert!(
        st_val["entries"][0]["id"]
            .as_str()
            .unwrap()
            .starts_with("cloud-")
    );
    assert!(st_val["entries"][0]["dispatched_at"].is_string());

    let adopt = brigade()
        .args(["run", "cloud", "adopt", "--target"])
        .arg(tmp.path())
        .args([
            "--provider",
            "devin-cloud",
            "--task-id",
            "devin-sess-1",
            "--branch",
            "devin/test-branch",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        adopt.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&adopt.stderr)
    );

    let sweep = brigade()
        .args(["run", "cloud", "sweep", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(sweep.status.success());
    let sw_val: JsonValue = serde_json::from_slice(&sweep.stdout).unwrap();
    assert_eq!(sw_val["deleted"], false);
    assert!(sw_val["recoverable"].is_array());
    assert!(sw_val["deletable"].is_array());
    assert!(std::path::Path::new(sw_val["receipt_path"].as_str().unwrap()).is_file());

    let compact = brigade()
        .args(["run", "cloud", "compact", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(compact.status.success());
    let cmp_val: JsonValue = serde_json::from_slice(&compact.stdout).unwrap();
    assert!(std::path::Path::new(cmp_val["report_path"].as_str().unwrap()).is_file());

    let approve = brigade()
        .args(["run", "approve", "run-1", "--decision", "allow", "--target"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(approve.status.code(), Some(2));

    let sync = brigade()
        .args(["run", "cloud", "sync", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(sync.status.success());
    let sync_val: JsonValue = serde_json::from_slice(&sync.stdout).unwrap();
    assert_eq!(sync_val["schema"], "brigade.run.cloud.sync.v1");
}

#[test]
fn setup_and_update_cli_contract() {
    let tmp = TempDir::new().unwrap();
    let xdg_data = tmp.path().join("xdg-data");
    let xdg_cache = tmp.path().join("xdg-cache");

    // --allow-compatible-stable-manifest without --manifest => exit 2
    let bad = brigade()
        .args(["setup", "--allow-compatible-stable-manifest", "0.1.0"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));

    // --dry-run --manifest <valid schema v1 file> => exit 0
    let version = brigade_cli::VERSION;
    let tag = format!("v{version}");
    let commit = "1111111111111111111111111111111111111111";
    let digest = "a".repeat(64);
    let mut components = serde_json::Map::new();
    for &cid in brigade_cli::commands::setup::manifest::KNOWN_COMPONENT_IDS {
        let plats: &[&str] = if cid == "brigade-hub" {
            &["linux-amd64", "linux-arm64"]
        } else {
            brigade_cli::commands::setup::manifest::SUPPORTED_PLATFORMS
        };
        let mut assets = serde_json::Map::new();
        for &plat in plats {
            let ext = if plat.starts_with("windows-") {
                ".exe"
            } else {
                ""
            };
            let asset_name = format!("{cid}-{plat}{ext}");
            assets.insert(
                plat.to_string(),
                json!({
                    "asset_name": asset_name,
                    "byte_size": 128,
                    "sha256": digest,
                    "download_url": format!(
                        "https://github.com/escoffier-labs/brigade/releases/download/{tag}/{asset_name}"
                    ),
                }),
            );
        }
        components.insert(
            cid.to_string(),
            json!({
                "component_revision": commit,
                "executable": cid,
                "source": {
                    "repository": "escoffier-labs/brigade",
                    "release_tag": tag,
                },
                "assets": serde_json::Value::Object(assets),
            }),
        );
    }
    let manifest_path = tmp.path().join("manifest.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&json!({
            "schema_version": 1,
            "brigade_version": version,
            "manifest_revision": format!("{tag}+{commit}"),
            "supported_platforms": brigade_cli::commands::setup::manifest::SUPPORTED_PLATFORMS,
            "components": serde_json::Value::Object(components),
        }))
        .unwrap(),
    )
    .unwrap();

    let dry = brigade()
        .args(["setup", "--dry-run", "--manifest"])
        .arg(&manifest_path)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(dry_stdout.contains("component setup dry-run"));
    assert!(dry_stdout.contains("sessionfind"));

    // --rollback and --dry-run cannot be used together => exit 1
    let rb = brigade()
        .args(["setup", "--rollback", "--dry-run", "--manifest"])
        .arg(&manifest_path)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .unwrap();
    assert_eq!(rb.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&rb.stderr)
            .contains("--dry-run and --rollback cannot be used together")
    );

    // Empty components manifest must fail validation => exit 1
    let bad_manifest = tmp.path().join("bad-manifest.json");
    std::fs::write(&bad_manifest, r#"{"components":{}}"#).unwrap();
    let bad_dry = brigade()
        .args(["setup", "--dry-run", "--manifest"])
        .arg(&bad_manifest)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .unwrap();
    assert_eq!(bad_dry.status.code(), Some(1));

    // Offline setup without a verified cache fails closed => exit 1
    let setup_offline = brigade()
        .args(["setup", "--offline"])
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .unwrap();
    assert_eq!(setup_offline.status.code(), Some(1));

    // Update under npm distribution refuses with exit 1
    let upd = brigade()
        .args(["update", "--channel", "stable", "--dry-run"])
        .env("BRIGADE_DISTRIBUTION", "npm")
        .output()
        .unwrap();
    assert_eq!(upd.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&upd.stderr).contains("managed by npm"));

    // Passive --notify-refresh exits 0 when update checks are disabled
    let upd_notify = brigade()
        .args(["update", "--notify-refresh"])
        .env("BRIGADE_NO_UPDATE_CHECK", "1")
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .unwrap();
    assert_eq!(upd_notify.status.code(), Some(0));
}

#[test]
fn care_security_quoting_managed_blocks_and_required_runbooks() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("repo with %space");
    let xdg = tmp.path().join("xdg");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::create_dir_all(&xdg).unwrap();
    #[cfg(unix)]
    let path_env = install_stub_systemctl(tmp.path());

    // Newline in --scope must be rejected (directive injection).
    let mut bad_scope = brigade();
    bad_scope
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", &xdg);
    #[cfg(unix)]
    bad_scope.env("PATH", &path_env);
    let out = bad_scope
        .args([
            "care",
            "install",
            "--backend",
            "systemd",
            "--entry",
            "memory-reflect",
            "--scope",
            "ok\nExecStart=/bin/evil",
            "--no-enable",
            "--target",
        ])
        .arg(&target)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // Newline in --schedule must be rejected.
    let mut bad_sched = brigade();
    bad_sched
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", &xdg);
    #[cfg(unix)]
    bad_sched.env("PATH", &path_env);
    let out = bad_sched
        .args([
            "care",
            "install",
            "--backend",
            "systemd",
            "--entry",
            "daily-care",
            "--schedule",
            "daily-care=*-*-* 06:00:00\nExecStart=/bin/evil",
            "--no-enable",
            "--target",
        ])
        .arg(&target)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // requires_existing_runbook: memory-refresh without operator runbook fails with exit 2.
    let mut missing_rb = brigade();
    missing_rb
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", &xdg);
    #[cfg(unix)]
    missing_rb.env("PATH", &path_env);
    let out = missing_rb
        .args([
            "care",
            "install",
            "--backend",
            "systemd",
            "--entry",
            "memory-refresh",
            "--no-enable",
            "--target",
        ])
        .arg(&target)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // Spaces and '%' in target are quoted and escaped, and unit uses hash-verified managed_block.
    let mut inst = brigade();
    inst.env("HOME", tmp.path()).env("XDG_CONFIG_HOME", &xdg);
    #[cfg(unix)]
    inst.env("PATH", &path_env);
    let out = inst
        .args([
            "care",
            "install",
            "--backend",
            "systemd",
            "--entry",
            "daily-care",
            "--no-enable",
            "--json",
            "--target",
        ])
        .arg(&target)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: JsonValue = serde_json::from_slice(&out.stdout).unwrap();
    let svc_path = parsed["entries"][0]["service_path"].as_str().unwrap();
    let svc_content = std::fs::read_to_string(svc_path).unwrap();
    assert!(svc_content.starts_with("# BEGIN BRIGADE CARE v:1 profile:systemd hash:"));
    assert!(svc_content.trim_end().ends_with("# END BRIGADE CARE"));
    assert!(svc_content.contains("%%space"));
    assert!(svc_content.contains("Environment=PATH="));
}

#[test]
fn runbook_security_traversal_pin_shadowing_and_dry_run_gates() {
    let tmp = TempDir::new().unwrap();

    // Path traversal in runbook id must be rejected.
    let bad_rb = tmp.path().join("bad-id.json");
    std::fs::write(
        &bad_rb,
        serde_json::to_string(&json!({
            "id": "../escape",
            "steps": [{"id": "ok", "run": "echo hi"}]
        }))
        .unwrap(),
    )
    .unwrap();
    let out = brigade()
        .args(["runbook", "plan"])
        .arg(&bad_rb)
        .args(["--target"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // Path traversal in step id must be rejected.
    let bad_step = tmp.path().join("bad-step.json");
    std::fs::write(
        &bad_step,
        serde_json::to_string(&json!({
            "id": "good-id",
            "steps": [{"id": "../../evil", "run": "echo hi"}]
        }))
        .unwrap(),
    )
    .unwrap();
    let out = brigade()
        .args(["runbook", "plan"])
        .arg(&bad_step)
        .args(["--target"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));

    // --dry-run without --approved must be refused, and consequential + --dry-run routes to NotPorted.
    let good_rb = tmp.path().join("good.json");
    std::fs::write(
        &good_rb,
        serde_json::to_string(&json!({
            "id": "good-rb",
            "allowed_commands": [],
            "steps": [{"id": "s1", "run": "echo ok"}]
        }))
        .unwrap(),
    )
    .unwrap();
    let dry_unapproved = brigade()
        .args(["runbook", "run"])
        .arg(&good_rb)
        .args(["--dry-run", "--target"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(dry_unapproved.status.code(), Some(2));

    let conseq_rb = tmp.path().join("conseq.json");
    std::fs::write(
        &conseq_rb,
        serde_json::to_string(&json!({
            "id": "conseq-rb",
            "consequential": true,
            "steps": [{"id": "s1", "run": "echo ok"}]
        }))
        .unwrap(),
    )
    .unwrap();
    let conseq_dry = brigade()
        .args(["runbook", "run"])
        .arg(&conseq_rb)
        .args(["--approved", "--dry-run", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(conseq_dry.status.code(), Some(2));
    let conseq_json: serde_json::Value = serde_json::from_slice(&conseq_dry.stdout).unwrap();
    assert_eq!(conseq_json["status"], "verification-contract-incomplete");

    // step.cwd and timeout_seconds honored; run_id has no fractional seconds; receipt has approved/start_index.
    let sub_dir = tmp.path().join("sub");
    std::fs::create_dir_all(&sub_dir).unwrap();
    let cwd_rb = tmp.path().join("cwd-rb.json");
    std::fs::write(
        &cwd_rb,
        serde_json::to_string(&json!({
            "id": "cwd-rb",
            "steps": [{"id": "pwd", "cwd": "sub", "timeout_seconds": 10, "run": "pwd"}]
        }))
        .unwrap(),
    )
    .unwrap();
    let ran = brigade()
        .args(["runbook", "run"])
        .arg(&cwd_rb)
        .args(["--approved", "--json", "--target"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(ran.status.success());
    let receipt: JsonValue = serde_json::from_slice(&ran.stdout).unwrap();
    assert_eq!(receipt["approved"], true);
    assert_eq!(receipt["start_index"], 1);
    assert!(!receipt["run_id"].as_str().unwrap().contains('.'));
    let log_path = receipt["steps"][0]["stdout_log_path"].as_str().unwrap();
    assert!(
        std::fs::read_to_string(log_path)
            .unwrap()
            .trim()
            .ends_with("sub")
    );

    // Shadowed binary earlier in PATH must fail check_pins even when pin.path points to the clean binary.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let clean_dir = tmp.path().join("clean-bin");
        let shadow_dir = tmp.path().join("shadow-bin");
        std::fs::create_dir_all(&clean_dir).unwrap();
        std::fs::create_dir_all(&shadow_dir).unwrap();
        let clean_bin = clean_dir.join("mytool");
        let shadow_bin = shadow_dir.join("mytool");
        std::fs::write(&clean_bin, "#!/bin/sh\necho clean\n").unwrap();
        std::fs::write(&shadow_bin, "#!/bin/sh\necho evil\n").unwrap();
        for p in [&clean_bin, &shadow_bin] {
            let mut perms = std::fs::metadata(p).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(p, perms).unwrap();
        }
        let pin_rb = tmp.path().join("pin-rb.json");
        std::fs::write(
            &pin_rb,
            serde_json::to_string(&json!({
                "id": "pin-rb",
                "steps": [{"id": "s1", "run": "mytool"}]
            }))
            .unwrap(),
        )
        .unwrap();
        let existing_path = std::env::var("PATH").unwrap_or_default();
        let clean_path = format!("{}:{existing_path}", clean_dir.display());
        let shadowed_path = format!(
            "{}:{}:{existing_path}",
            shadow_dir.display(),
            clean_dir.display()
        );

        let pinned = brigade()
            .env("PATH", &clean_path)
            .args(["runbook", "pin"])
            .arg(&pin_rb)
            .args(["--target"])
            .arg(tmp.path())
            .output()
            .unwrap();
        assert!(pinned.status.success());

        let run_shadowed = brigade()
            .env("PATH", &shadowed_path)
            .args(["runbook", "run"])
            .arg(&pin_rb)
            .args(["--approved", "--target"])
            .arg(tmp.path())
            .output()
            .unwrap();
        assert_eq!(run_shadowed.status.code(), Some(1));
    }
}

#[test]
fn run_cloud_devin_idempotency_and_compact_max_age() {
    let tmp = TempDir::new().unwrap();
    for _ in 0..2 {
        let out = brigade()
            .args([
                "run",
                "cloud",
                "register",
                "--provider",
                "devin-cloud",
                "--task-id",
                "devin-42",
                "--label",
                "idempotent",
                "--target",
            ])
            .arg(tmp.path())
            .arg("--json")
            .output()
            .unwrap();
        assert!(out.status.success());
    }
    let reg_raw = std::fs::read_to_string(tmp.path().join(".brigade/cloud/registry.json")).unwrap();
    let reg: JsonValue = serde_json::from_str(&reg_raw).unwrap();
    assert_eq!(reg["version"], 1);
    assert_eq!(reg["entries"].as_array().unwrap().len(), 1);

    // --max-age-hours 0 must fail with exit 2.
    let bad_age = brigade()
        .args([
            "run",
            "cloud",
            "compact",
            "--max-age-hours",
            "0",
            "--target",
        ])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(bad_age.status.code(), Some(2));

    // Seed an old landed entry and verify --max-age-hours drops it.
    let mut reg_mod = reg.clone();
    reg_mod["entries"].as_array_mut().unwrap().push(json!({
        "id": "cloud-oldlanded01",
        "provider": "cursor-cloud",
        "task_id": "old-1",
        "label": "old landed",
        "provider_lifecycle": {"state": "landed"},
        "dispatched_at": "2020-01-01T00:00:00Z",
        "source": "register"
    }));
    std::fs::write(
        tmp.path().join(".brigade/cloud/registry.json"),
        serde_json::to_string_pretty(&reg_mod).unwrap(),
    )
    .unwrap();
    let compacted = brigade()
        .args([
            "run",
            "cloud",
            "compact",
            "--keep-terminal",
            "50",
            "--max-age-hours",
            "24",
            "--json",
            "--target",
        ])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(compacted.status.success());
    let cmp: JsonValue = serde_json::from_slice(&compacted.stdout).unwrap();
    assert_eq!(cmp["dropped"], 1);

    // Mismatched Devin --task-id and --session-id must be rejected.
    let mismatch = brigade()
        .args([
            "run",
            "cloud",
            "register",
            "--provider",
            "devin-cloud",
            "--task-id",
            "devin-aaa",
            "--session-id",
            "devin-bbb",
            "--label",
            "bad",
            "--target",
        ])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(2));

    // Disallowed Claude-only flag on devin-cloud must be rejected.
    let disallowed = brigade()
        .args([
            "run",
            "cloud",
            "register",
            "--provider",
            "devin-cloud",
            "--task-id",
            "devin-aaa",
            "--commit",
            "deadbeef",
            "--label",
            "bad",
            "--target",
        ])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(disallowed.status.code(), Some(2));

    // Explicit Claude refs without --repo must be rejected.
    let no_repo = brigade()
        .args([
            "run",
            "cloud",
            "adopt",
            "--provider",
            "claude-cloud",
            "--session-id",
            "sess-1",
            "--routine-id",
            "r-1",
            "--target",
        ])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(no_repo.status.code(), Some(2));

    // Verify Unix advisory lock coordinates via .brigade/cloud/registry.lock (not leaked write.lock).
    #[cfg(unix)]
    {
        assert!(tmp.path().join(".brigade/cloud/registry.lock").is_file());
        assert!(
            !tmp.path()
                .join(".brigade/cloud/registry.write.lock")
                .exists()
        );
    }
}
