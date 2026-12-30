//! Wave 6 lane CLI-C2 tests: `brigade runbook` (verification_contract, receipt_signing,
//! closeout --import-issues) and `brigade care` (launchd, schtasks, schedule validation).
//!
//! All tests use temp directories and deterministic stubs; never touch real launchd,
//! systemd, or schtasks.

use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade() -> Command {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
}

#[cfg(unix)]
fn write_executable(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn runbook_verification_contract_plan_and_incomplete_blockers() {
    let tmp = TempDir::new().unwrap();
    let rb = tmp.path().join("conseq-missing.json");
    std::fs::write(
        &rb,
        serde_json::to_string_pretty(&json!({
            "id": "conseq-missing",
            "consequential": true,
            "steps": [{"id": "s1", "run": "echo hi"}]
        }))
        .unwrap(),
    )
    .unwrap();

    let plan = brigade()
        .args(["runbook", "plan"])
        .arg(&rb)
        .args(["--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(plan.status.code(), Some(1));
    let plan_json: Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(plan_json["verification_contract"]["present"], false);
    assert_eq!(plan_json["verification_contract"]["complete"], false);
    assert!(
        !plan_json["verification_contract"]["blockers"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let run = brigade()
        .args(["runbook", "run"])
        .arg(&rb)
        .args(["--approved", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(2));
    let run_json: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(run_json["status"], "verification-contract-incomplete");
}

#[test]
fn runbook_verification_contract_passing_command_and_argv() {
    let tmp = TempDir::new().unwrap();
    let rb = tmp.path().join("verified-cmd.json");
    std::fs::write(
        &rb,
        serde_json::to_string_pretty(&json!({
            "id": "verified-cmd",
            "consequential": true,
            "steps": [{"id": "s1", "run": "echo step-ok"}],
            "verification_contract": {
                "verifier": {
                    "source": "command",
                    "command": "echo verifier-ok"
                },
                "rollback": {
                    "policy": "none"
                },
                "budget": {
                    "latency_seconds": 30
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let plan = brigade()
        .args(["runbook", "plan"])
        .arg(&rb)
        .args(["--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(plan.status.success());
    let plan_json: Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(plan_json["verification_contract"]["complete"], true);

    let run = brigade()
        .args(["runbook", "run"])
        .arg(&rb)
        .args(["--approved", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&run.stderr)
    );
    let receipt: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(receipt["status"], "completed");
    assert_eq!(receipt["model_completion"]["status"], "completed");
    assert_eq!(receipt["verification"]["status"], "passed");
    assert_eq!(receipt["verification"]["exit_code"], 0);
    assert_eq!(receipt["budget_use"]["latency_seconds_budget"], 30);
    assert_eq!(receipt["budget_use"]["exhausted"], false);
    assert!(receipt["digests"]["logs"]["verification.stdout.log"].is_string());
    assert!(receipt["digests"]["logs"]["verification.stderr.log"].is_string());

    // Also test argv verifier source.
    let rb_argv = tmp.path().join("verified-argv.json");
    std::fs::write(
        &rb_argv,
        serde_json::to_string_pretty(&json!({
            "id": "verified-argv",
            "consequential": true,
            "steps": [{"id": "s1", "run": "echo argv-step"}],
            "verification_contract": {
                "verifier": {
                    "source": "argv",
                    "argv": ["sh", "-c", "echo argv-verified"]
                },
                "rollback": {
                    "policy": "manual"
                },
                "budget": {
                    "latency_seconds": 30
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let run_argv = brigade()
        .args(["runbook", "run"])
        .arg(&rb_argv)
        .args(["--approved", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(run_argv.status.success());
    let receipt_argv: Value = serde_json::from_slice(&run_argv.stdout).unwrap();
    assert_eq!(receipt_argv["verification"]["status"], "passed");
}

#[test]
fn runbook_verification_contract_failure_triggers_rollback_and_timeout() {
    let tmp = TempDir::new().unwrap();
    let marker = tmp.path().join("created-by-step.txt");
    let rb = tmp.path().join("rollback-cmd.json");
    std::fs::write(
        &rb,
        serde_json::to_string_pretty(&json!({
            "id": "rollback-cmd",
            "consequential": true,
            "steps": [{"id": "create", "run": "echo dirty > created-by-step.txt"}],
            "verification_contract": {
                "verifier": {
                    "source": "command",
                    "command": "exit 1"
                },
                "rollback": {
                    "policy": "command",
                    "command": "rm created-by-step.txt"
                },
                "budget": {
                    "latency_seconds": 30
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let run = brigade()
        .args(["runbook", "run"])
        .arg(&rb)
        .args(["--approved", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(1));
    let receipt: Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(receipt["status"], "failed");
    assert_eq!(receipt["model_completion"]["status"], "completed");
    assert_eq!(receipt["verification"]["status"], "failed");
    assert_eq!(receipt["rollback"]["status"], "succeeded");
    assert_eq!(receipt["rollback"]["policy"], "command");
    assert!(receipt["digests"]["logs"]["rollback.stdout.log"].is_string());
    assert!(
        !marker.exists(),
        "rollback command must remove marker file created by step"
    );

    // Timeout verifier with manual rollback.
    let rb_timeout = tmp.path().join("timeout-verifier.json");
    std::fs::write(
        &rb_timeout,
        serde_json::to_string_pretty(&json!({
            "id": "timeout-verifier",
            "consequential": true,
            "steps": [{"id": "s1", "run": "echo ok"}],
            "verification_contract": {
                "verifier": {
                    "source": "command",
                    "command": "sleep 5",
                    "timeout_seconds": 0.2
                },
                "rollback": {
                    "policy": "manual"
                },
                "budget": {
                    "latency_seconds": 30
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let run_to = brigade()
        .args(["runbook", "run"])
        .arg(&rb_timeout)
        .args(["--approved", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(run_to.status.code(), Some(1));
    let to_receipt: Value = serde_json::from_slice(&run_to.stdout).unwrap();
    assert_eq!(to_receipt["verification"]["status"], "timed_out");
    assert_eq!(to_receipt["rollback"]["status"], "skipped");
    assert_eq!(to_receipt["rollback"]["policy"], "manual");
}

#[test]
fn runbook_receipt_signing_configured_absent_and_malformed() {
    let tmp = TempDir::new().unwrap();
    let rb = tmp.path().join("sign-demo.json");
    std::fs::write(
        &rb,
        serde_json::to_string_pretty(&json!({
            "id": "sign-demo",
            "steps": [{"id": "s1", "run": "echo signed"}]
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. No key configured -> unsigned receipt.
    let unsigned = brigade()
        .env_remove("BRIGADE_RECEIPT_SIGNING_KEY_FILE")
        .args(["runbook", "run"])
        .arg(&rb)
        .args(["--approved", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(unsigned.status.success());
    let unsigned_json: Value = serde_json::from_slice(&unsigned.stdout).unwrap();
    assert!(unsigned_json["digests"].get("signature").is_none());
    assert!(unsigned_json["digests"].get("key_id").is_none());

    // 2. Valid 32-byte hex key at .brigade/receipt-signing-key -> signed receipt.
    let key_dir = tmp.path().join(".brigade");
    std::fs::create_dir_all(&key_dir).unwrap();
    let key_path = key_dir.join("receipt-signing-key");
    let test_key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    std::fs::write(&key_path, format!("{test_key_hex}\n")).unwrap();

    let signed = brigade()
        .env_remove("BRIGADE_RECEIPT_SIGNING_KEY_FILE")
        .args(["runbook", "run"])
        .arg(&rb)
        .args(["--approved", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        signed.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let signed_json: Value = serde_json::from_slice(&signed.stdout).unwrap();
    let sig = signed_json["digests"]["signature"].as_str().unwrap();
    let key_id = signed_json["digests"]["key_id"].as_str().unwrap();
    assert_eq!(sig.len(), 64);
    assert_eq!(key_id.len(), 8);

    // 3. Malformed key -> fail closed with exit 2 and never leak key material.
    let bad_key = tmp.path().join("bad-key");
    std::fs::write(&bad_key, "not-valid-hex-secret-token\n").unwrap();
    let failed = brigade()
        .env("BRIGADE_RECEIPT_SIGNING_KEY_FILE", &bad_key)
        .args(["runbook", "run"])
        .arg(&rb)
        .args(["--approved", "--target"])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(!stderr.contains("not-valid-hex-secret-token"));
}

#[test]
fn runbook_closeout_import_issues_dry_run_dedup_and_dismissed() {
    let tmp = TempDir::new().unwrap();
    let rb = tmp.path().join("fail-demo.json");
    std::fs::write(
        &rb,
        serde_json::to_string_pretty(&json!({
            "id": "fail-demo",
            "steps": [
                {"id": "ok-step", "run": "echo ok"},
                {"id": "boom", "run": "exit 2"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let run = brigade()
        .env_remove("BRIGADE_RECEIPT_SIGNING_KEY_FILE")
        .args(["runbook", "run"])
        .arg(&rb)
        .args(["--approved", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(run.status.code(), Some(1));
    let receipt: Value = serde_json::from_slice(&run.stdout).unwrap();
    let run_id = receipt["run_id"].as_str().unwrap().to_string();

    // Verify resume suggested_command includes --approved.
    let resume = brigade()
        .args(["runbook", "resume", &run_id, "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(resume.status.success());
    let resume_json: Value = serde_json::from_slice(&resume.stdout).unwrap();
    assert!(
        resume_json["suggested_command"]
            .as_str()
            .unwrap()
            .contains("--approved")
    );

    let inbox_path = tmp
        .path()
        .join(".brigade")
        .join("work")
        .join("imports")
        .join("inbox.jsonl");

    // 1. Dry-run reports 1 created without writing inbox.jsonl.
    let dry = brigade()
        .args(["runbook", "closeout", &run_id, "--target"])
        .arg(tmp.path())
        .args(["--import-issues", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["import_issues"]["failed_step_count"], 1);
    assert_eq!(dry_json["import_issues"]["created"], 1);
    assert_eq!(dry_json["import_issues"]["dry_run"], true);
    assert!(!inbox_path.exists());

    // 2. Real import writes one record to inbox.jsonl.
    let real = brigade()
        .args(["runbook", "closeout", &run_id, "--target"])
        .arg(tmp.path())
        .args(["--import-issues", "--json"])
        .output()
        .unwrap();
    assert!(real.status.success());
    let real_json: Value = serde_json::from_slice(&real.stdout).unwrap();
    assert_eq!(real_json["import_issues"]["created"], 1);
    assert_eq!(real_json["import_issues"]["skipped"], 0);
    assert!(inbox_path.is_file());
    let raw_lines: Vec<String> = std::fs::read_to_string(&inbox_path)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(raw_lines.len(), 1);
    let item: Value = serde_json::from_str(&raw_lines[0]).unwrap();
    assert_eq!(item["kind"], "task");
    assert_eq!(item["source"], "runbook");
    assert_eq!(item["type"], "docs");
    assert_eq!(item["priority"], "normal");
    assert_eq!(
        item["text"],
        format!("Resolve failed runbook step 'boom' in run {run_id}")
    );
    assert_eq!(item["metadata"]["run_id"], run_id);
    assert_eq!(item["metadata"]["step_id"], "boom");
    assert_eq!(
        item["metadata"]["source_item_key"],
        format!("{run_id}:boom")
    );
    assert_eq!(
        item["metadata"]["source_fingerprint"]
            .as_str()
            .unwrap()
            .len(),
        16
    );

    // 3. Re-running import skips duplicate.
    let dup = brigade()
        .args(["runbook", "closeout", &run_id, "--target"])
        .arg(tmp.path())
        .args(["--import-issues", "--json"])
        .output()
        .unwrap();
    assert!(dup.status.success());
    let dup_json: Value = serde_json::from_slice(&dup.stdout).unwrap();
    assert_eq!(dup_json["import_issues"]["created"], 0);
    assert_eq!(dup_json["import_issues"]["skipped"], 1);

    // 4. Marking the item dismissed causes skipped_dismissed == 1.
    let mut dismissed_item = item;
    dismissed_item["status"] = json!("dismissed");
    std::fs::write(
        &inbox_path,
        format!("{}\n", serde_json::to_string(&dismissed_item).unwrap()),
    )
    .unwrap();
    let dis = brigade()
        .args(["runbook", "closeout", &run_id, "--target"])
        .arg(tmp.path())
        .args(["--import-issues", "--json"])
        .output()
        .unwrap();
    assert!(dis.status.success());
    let dis_json: Value = serde_json::from_slice(&dis.stdout).unwrap();
    assert_eq!(dis_json["import_issues"]["created"], 0);
    assert_eq!(dis_json["import_issues"]["skipped_dismissed"], 1);
}

#[test]
fn care_launchd_install_status_tamper_symlink_and_uninstall() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let target = tmp.path().join("workspace");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&target).unwrap();

    // Missing before install.
    let pre = brigade()
        .env("HOME", &home)
        .args(["care", "status", "--target"])
        .arg(&target)
        .args(["--backend", "launchd", "--entry", "daily-care", "--json"])
        .output()
        .unwrap();
    assert!(pre.status.success());
    let pre_json: Value = serde_json::from_slice(&pre.stdout).unwrap();
    assert_eq!(pre_json["status"], "missing");

    // Invalid launchd schedule rejected.
    let bad_sched = brigade()
        .env("HOME", &home)
        .args(["care", "install", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "launchd",
            "--entry",
            "daily-care",
            "--schedule",
            "daily-care=not-a-cron",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_sched.status.code(), Some(2));

    // Install daily-care (custom schedule), ingest-sweep (StartInterval), memory-reflect (scope).
    let inst = brigade()
        .env("HOME", &home)
        .args(["care", "install", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "launchd",
            "--entry",
            "daily-care",
            "--entry",
            "ingest-sweep",
            "--entry",
            "memory-reflect",
            "--scope",
            "team-alpha",
            "--schedule",
            "daily-care=30 7 * * *",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&inst.stderr)
    );
    let inst_json: Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert_eq!(inst_json["backend"], "launchd");
    let regs = inst_json["registrations"].as_array().unwrap();
    assert_eq!(regs.len(), 3);

    let daily_plist = Path::new(regs[0].as_str().unwrap());
    let ingest_plist = Path::new(regs[1].as_str().unwrap());
    let reflect_plist = Path::new(regs[2].as_str().unwrap());

    let daily_xml = std::fs::read_to_string(daily_plist).unwrap();
    assert!(daily_xml.contains("<key>StartCalendarInterval</key>"));
    assert!(daily_xml.contains("<key>Hour</key>\n\t\t<integer>7</integer>"));
    assert!(daily_xml.contains("<key>Minute</key>\n\t\t<integer>30</integer>"));
    assert!(daily_xml.contains("<key>ProgramArguments</key>"));
    assert!(daily_xml.contains("<key>WorkingDirectory</key>"));
    assert!(daily_xml.contains("<key>EnvironmentVariables</key>"));

    let ingest_xml = std::fs::read_to_string(ingest_plist).unwrap();
    assert!(ingest_xml.contains("<key>StartInterval</key>\n\t<integer>1800</integer>"));

    let reflect_xml = std::fs::read_to_string(reflect_plist).unwrap();
    assert!(reflect_xml.contains("<string>--scope</string>"));
    assert!(reflect_xml.contains("<string>team-alpha</string>"));

    // Status reports current (preserving custom schedule & scope).
    let st = brigade()
        .env("HOME", &home)
        .args(["care", "status", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "launchd",
            "--entry",
            "daily-care",
            "--entry",
            "ingest-sweep",
            "--entry",
            "memory-reflect",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(st.status.success());
    let st_json: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_json["status"], "current");

    // Tamper with daily-care plist -> status tampered (exit 1), uninstall refuses (exit 1).
    std::fs::write(daily_plist, "<plist>tampered</plist>\n").unwrap();
    let st_tampered = brigade()
        .env("HOME", &home)
        .args(["care", "status", "--target"])
        .arg(&target)
        .args(["--backend", "launchd", "--entry", "daily-care", "--json"])
        .output()
        .unwrap();
    assert_eq!(st_tampered.status.code(), Some(1));
    let tampered_json: Value = serde_json::from_slice(&st_tampered.stdout).unwrap();
    assert_eq!(tampered_json["status"], "tampered");

    let uninst_refused = brigade()
        .env("HOME", &home)
        .args(["care", "uninstall", "--target"])
        .arg(&target)
        .args(["--backend", "launchd", "--entry", "daily-care", "--json"])
        .output()
        .unwrap();
    assert_eq!(uninst_refused.status.code(), Some(1));
    assert!(daily_plist.exists());

    // Clean uninstall of untouched ingest-sweep removes plist (dry-run keeps it).
    let uninst_dry = brigade()
        .env("HOME", &home)
        .args(["care", "uninstall", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "launchd",
            "--entry",
            "ingest-sweep",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(uninst_dry.status.success());
    assert!(ingest_plist.exists());

    let uninst = brigade()
        .env("HOME", &home)
        .args(["care", "uninstall", "--target"])
        .arg(&target)
        .args(["--backend", "launchd", "--entry", "ingest-sweep", "--json"])
        .output()
        .unwrap();
    assert!(uninst.status.success());
    assert!(!ingest_plist.exists());

    // Symlink refusal on install, status, uninstall.
    #[cfg(unix)]
    {
        let decoy = tmp.path().join("decoy.plist");
        std::fs::write(&decoy, "decoy").unwrap();
        std::os::unix::fs::symlink(&decoy, ingest_plist).unwrap();

        let sym_inst = brigade()
            .env("HOME", &home)
            .args(["care", "install", "--target"])
            .arg(&target)
            .args(["--backend", "launchd", "--entry", "ingest-sweep"])
            .output()
            .unwrap();
        assert_eq!(sym_inst.status.code(), Some(2));

        let sym_st = brigade()
            .env("HOME", &home)
            .args(["care", "status", "--target"])
            .arg(&target)
            .args(["--backend", "launchd", "--entry", "ingest-sweep", "--json"])
            .output()
            .unwrap();
        assert_eq!(sym_st.status.code(), Some(1));
        let sym_st_json: Value = serde_json::from_slice(&sym_st.stdout).unwrap();
        assert_eq!(sym_st_json["status"], "tampered");

        let sym_uninst = brigade()
            .env("HOME", &home)
            .args(["care", "uninstall", "--target"])
            .arg(&target)
            .args(["--backend", "launchd", "--entry", "ingest-sweep"])
            .output()
            .unwrap();
        assert_eq!(sym_uninst.status.code(), Some(2));
        assert!(decoy.exists());
    }
}

#[test]
fn care_schtasks_printed_plan_status_stubs_and_missing_tool() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    std::fs::create_dir_all(&target).unwrap();

    // 1. Install prints plan and returns exit 3 (never mutates Windows scheduler).
    let inst = brigade()
        .args(["care", "install", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "schtasks",
            "--entry",
            "daily-care",
            "--entry",
            "ingest-sweep",
            "--entry",
            "weekly-outcome-ratchet",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(inst.status.code(), Some(3));
    let inst_json: Value = serde_json::from_slice(&inst.stdout).unwrap();
    assert_eq!(inst_json["backend"], "schtasks");
    assert_eq!(inst_json["status"], "printed-plan");
    assert_eq!(inst_json["mutates_scheduler"], false);
    let tasks = inst_json["tasks"].as_array().unwrap();
    assert_eq!(tasks[0]["schedule_flags"], "/SC DAILY /ST 06:15");
    assert_eq!(tasks[1]["schedule_flags"], "/SC MINUTE /MO 30");
    assert_eq!(tasks[2]["schedule_flags"], "/SC WEEKLY /D MON /ST 07:00");

    // 2. Unsupported schedule fails closed with exit 2.
    let bad = brigade()
        .args(["care", "install", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "schtasks",
            "--entry",
            "daily-care",
            "--schedule",
            "daily-care=0 6 1 * *",
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));

    // 3. Uninstall prints delete commands and returns exit 3.
    let uninst = brigade()
        .args(["care", "uninstall", "--target"])
        .arg(&target)
        .args(["--backend", "schtasks", "--entry", "daily-care", "--json"])
        .output()
        .unwrap();
    assert_eq!(uninst.status.code(), Some(3));
    let uninst_json: Value = serde_json::from_slice(&uninst.stdout).unwrap();
    assert_eq!(uninst_json["mutates_scheduler"], false);
    assert_eq!(
        uninst_json["commands"][0],
        r#"schtasks /Delete /TN "BrigadeCare-daily-care" /F"#
    );

    // 4. Status fails closed as unreadable when schtasks binary is absent.
    let missing_tool = brigade()
        .env("PATH", tmp.path())
        .args(["care", "status", "--target"])
        .arg(&target)
        .args(["--backend", "schtasks", "--entry", "daily-care", "--json"])
        .output()
        .unwrap();
    assert!(missing_tool.status.success());
    let miss_json: Value = serde_json::from_slice(&missing_tool.stdout).unwrap();
    assert_eq!(miss_json["status"], "unreadable");
    assert_eq!(miss_json["enabled"], false);
    assert!(
        miss_json["error"]
            .as_str()
            .unwrap()
            .contains("schtasks command not found")
    );

    // 5. Status parses stubbed schtasks /Query output cleanly.
    #[cfg(unix)]
    {
        let bin_dir = tmp.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let stub = bin_dir.join("schtasks");
        write_executable(
            &stub,
            "#!/bin/sh\n\
             if [ \"$3\" = \"BrigadeCare-daily-care\" ]; then\n\
               echo 'TaskName: \\BrigadeCare-daily-care'\n\
               echo 'Status: Ready'\n\
               echo 'Last Run Time: 2026-12-29 06:15:00'\n\
               echo 'Next Run Time: 2026-12-30 06:15:00'\n\
               exit 0\n\
             fi\n\
             exit 1\n",
        );
        let stub_st = brigade()
            .env("PATH", &bin_dir)
            .args(["care", "status", "--target"])
            .arg(&target)
            .args([
                "--backend",
                "schtasks",
                "--entry",
                "daily-care",
                "--entry",
                "ingest-sweep",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(stub_st.status.success());
        let stub_json: Value = serde_json::from_slice(&stub_st.stdout).unwrap();
        assert_eq!(stub_json["status"], "partial");
        assert_eq!(stub_json["enabled"], true);
        assert_eq!(stub_json["tasks"][0]["exists"], true);
        assert_eq!(stub_json["tasks"][0]["status"], "Ready");
        assert_eq!(stub_json["tasks"][0]["last_run"], "2026-12-29 06:15:00");
        assert_eq!(stub_json["tasks"][1]["exists"], false);
        assert_eq!(stub_json["tasks"][1]["status"], "missing");
    }
}
