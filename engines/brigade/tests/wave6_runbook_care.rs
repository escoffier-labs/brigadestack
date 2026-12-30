//! Wave 6 lane CLI-C2 tests: `brigade runbook` (verification_contract, receipt_signing,
//! closeout --import-issues) and `brigade care` (launchd, schtasks, schedule validation).
//!
//! All tests use temp directories and deterministic stubs; never touch real launchd,
//! systemd, or schtasks.

use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

/// Independent FIPS 180-4 SHA-256 for verifying receipt_signing output without sharing CLI code.
fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256_bytes(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256_bytes(&inner);

    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha256_bytes(&outer)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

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
    assert_eq!(
        receipt["verification"]["independent_of_model_completion"],
        true
    );
    assert_eq!(receipt["rollback"]["status"], "completed");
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
    assert_eq!(to_receipt["verification"]["status"], "failed");
    assert_eq!(to_receipt["verification"]["detail"], "verifier timed out");
    assert_eq!(
        to_receipt["verification"]["independent_of_model_completion"],
        true
    );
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
    let receipt_sha256 = signed_json["digests"]["receipt_sha256"].as_str().unwrap();
    let key_bytes: Vec<u8> = (0..test_key_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&test_key_hex[i..i + 2], 16).unwrap())
        .collect();
    let expected_key_id: String = sha256_bytes(&key_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        .chars()
        .take(8)
        .collect();
    let expected_sig = hmac_sha256_hex(&key_bytes, receipt_sha256.as_bytes());
    assert_eq!(key_id, expected_key_id);
    assert_eq!(sig, expected_sig);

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
            "collection:team-alpha",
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
    assert!(reflect_xml.contains("<string>collection:team-alpha</string>"));

    // Reinstall daily-care with default schedule so status matches expected baseline.
    let inst_default = brigade()
        .env("HOME", &home)
        .args(["care", "install", "--target"])
        .arg(&target)
        .args(["--backend", "launchd", "--entry", "daily-care", "--json"])
        .output()
        .unwrap();
    assert!(inst_default.status.success());

    // Status reports current (preserving validated scope).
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

    // Tampering StartInterval (e.g. 1800 -> 60) must be detected as tampered, not self-validate.
    let orig_ingest = std::fs::read_to_string(ingest_plist).unwrap();
    std::fs::write(
        ingest_plist,
        orig_ingest.replace("<integer>1800</integer>", "<integer>60</integer>"),
    )
    .unwrap();
    let st_sched_tamper = brigade()
        .env("HOME", &home)
        .args(["care", "status", "--target"])
        .arg(&target)
        .args(["--backend", "launchd", "--entry", "ingest-sweep", "--json"])
        .output()
        .unwrap();
    assert_eq!(st_sched_tamper.status.code(), Some(1));
    let sched_tamper_json: Value = serde_json::from_slice(&st_sched_tamper.stdout).unwrap();
    assert_eq!(sched_tamper_json["status"], "tampered");
    std::fs::write(ingest_plist, &orig_ingest).unwrap();

    // Injecting --auto-apply or an invalid --scope into memory-reflect must report tampered.
    let orig_reflect = std::fs::read_to_string(reflect_plist).unwrap();
    std::fs::write(
        reflect_plist,
        orig_reflect.replace(
            "<string>--scope</string>",
            "<string>--auto-apply</string>\n\t\t<string>--scope</string>",
        ),
    )
    .unwrap();
    let st_auto_tamper = brigade()
        .env("HOME", &home)
        .args(["care", "status", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "launchd",
            "--entry",
            "memory-reflect",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(st_auto_tamper.status.code(), Some(1));
    let auto_tamper_json: Value = serde_json::from_slice(&st_auto_tamper.stdout).unwrap();
    assert_eq!(auto_tamper_json["status"], "tampered");

    std::fs::write(
        reflect_plist,
        orig_reflect.replace(
            "<string>collection:team-alpha</string>",
            "<string>invalid*scope</string>",
        ),
    )
    .unwrap();
    let st_scope_tamper = brigade()
        .env("HOME", &home)
        .args(["care", "status", "--target"])
        .arg(&target)
        .args([
            "--backend",
            "launchd",
            "--entry",
            "memory-reflect",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(st_scope_tamper.status.code(), Some(1));
    let scope_tamper_json: Value = serde_json::from_slice(&st_scope_tamper.stdout).unwrap();
    assert_eq!(scope_tamper_json["status"], "tampered");
    std::fs::write(reflect_plist, &orig_reflect).unwrap();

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

#[cfg(unix)]
#[test]
fn runbook_closeout_refuses_inbox_symlink() {
    let tmp = TempDir::new().unwrap();
    let rb = tmp.path().join("fail-sym.json");
    std::fs::write(
        &rb,
        serde_json::to_string_pretty(&json!({
            "id": "fail-sym",
            "steps": [{"id": "s1", "run": "exit 1"}]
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
    let run_id = receipt["run_id"].as_str().unwrap();

    let imports_dir = tmp.path().join(".brigade/work/imports");
    std::fs::create_dir_all(&imports_dir).unwrap();
    let decoy = tmp.path().join("decoy-inbox.jsonl");
    std::fs::write(&decoy, "untouched\n").unwrap();
    std::os::unix::fs::symlink(&decoy, imports_dir.join("inbox.jsonl")).unwrap();

    let closeout = brigade()
        .args(["runbook", "closeout", run_id, "--target"])
        .arg(tmp.path())
        .args(["--import-issues", "--json"])
        .output()
        .unwrap();
    assert_eq!(closeout.status.code(), Some(2));
    assert_eq!(std::fs::read_to_string(&decoy).unwrap(), "untouched\n");
}

#[test]
fn runbook_verification_contract_source_inference_array_cmd_and_non_consequential() {
    let tmp = TempDir::new().unwrap();

    // 1. Omitted verifier.source + list[str] for verifier.command and rollback.command.
    let rb_infer = tmp.path().join("infer-array.json");
    std::fs::write(
        &rb_infer,
        serde_json::to_string_pretty(&json!({
            "id": "infer-array",
            "consequential": true,
            "steps": [{"id": "s1", "run": "echo step"}],
            "verification_contract": {
                "verifier": {
                    "command": ["sh", "-c", "exit 0"]
                },
                "rollback": {
                    "policy": "command",
                    "command": ["sh", "-c", "exit 0"]
                },
                "budget": {
                    "latency_seconds": 30
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let run_infer = brigade()
        .args(["runbook", "run"])
        .arg(&rb_infer)
        .args(["--approved", "--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        run_infer.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&run_infer.stderr)
    );
    let infer_json: Value = serde_json::from_slice(&run_infer.stdout).unwrap();
    assert_eq!(infer_json["verification"]["status"], "passed");
    assert_eq!(
        infer_json["verification"]["independent_of_model_completion"],
        true
    );

    // 2. Non-consequential runbook with incomplete contract must NOT populate blockers.
    let rb_nonconseq = tmp.path().join("nonconseq-partial.json");
    std::fs::write(
        &rb_nonconseq,
        serde_json::to_string_pretty(&json!({
            "id": "nonconseq-partial",
            "consequential": false,
            "steps": [{"id": "s1", "run": "echo ok"}],
            "verification_contract": {
                "verifier": {}
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let plan = brigade()
        .args(["runbook", "plan"])
        .arg(&rb_nonconseq)
        .args(["--target"])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        plan.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let plan_json: Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(plan_json["verification_contract"]["complete"], false);
    assert_eq!(
        plan_json["verification_contract"]["blockers"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn care_schtasks_rejects_percent_and_overlong_tr() {
    let tmp = TempDir::new().unwrap();

    // Target path containing '%' must fail closed (exit 2).
    let pct_target = tmp.path().join("repo%TEMP%dir");
    std::fs::create_dir_all(&pct_target).unwrap();
    let pct_out = brigade()
        .args(["care", "install", "--target"])
        .arg(&pct_target)
        .args(["--backend", "schtasks", "--entry", "daily-care"])
        .output()
        .unwrap();
    assert_eq!(pct_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&pct_out.stderr).contains('%'));

    // Overlong target path (> 261-char /TR) must fail closed (exit 2).
    let long_seg = "a".repeat(120);
    let long_target = tmp.path().join(&long_seg).join(&long_seg);
    std::fs::create_dir_all(&long_target).unwrap();
    let long_out = brigade()
        .args(["care", "install", "--target"])
        .arg(&long_target)
        .args(["--backend", "schtasks", "--entry", "daily-care"])
        .output()
        .unwrap();
    assert_eq!(long_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&long_out.stderr).contains("261"));
}
