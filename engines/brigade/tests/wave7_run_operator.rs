use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::thread;

use brigade_verify_engine::sha256_hex;
use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn run_brigade(home: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(brigade_bin());
    cmd.args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("CURSOR_API_KEY")
        .env_remove("CURSOR_CLOUD_API_KEY")
        .env_remove("CURSOR_API_BASE")
        .env_remove("DEVIN_API_KEY")
        .env_remove("DEVIN_ORG_ID")
        .env_remove("DEVIN_API_BASE")
        .env_remove("BRIGADE_FLEET_HUB_URL")
        .env_remove("BRIGADE_FLEET_TOKEN")
        .env_remove("BRIGADE_FLEET_NODE_TOKEN")
        .env_remove("BRIGADE_HOME")
        .env_remove("BRIGADE_ATTESTATION_KEY_FILE");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn brigade")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn parse_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}):\nstdout:\n{}\nstderr:\n{}",
            stdout_str(out),
            stderr_str(out)
        )
    })
}

fn init_workspace(home: &Path, target: &Path) {
    let out = run_brigade(
        home,
        &[
            "init",
            "--target",
            target.to_str().unwrap(),
            "--harnesses",
            "claude,codex,cursor",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "init failed: {}",
        stderr_str(&out)
    );
}

fn spawn_scripted_http(
    max_requests: usize,
    handler: impl Fn(&str, &str, &str) -> (&'static str, String) + Send + 'static,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind scripted stub");
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_bg = seen.clone();
    thread::spawn(move || {
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    }
                }
            };
            let Some(head_end) = header_end else {
                continue;
            };
            let head_str = String::from_utf8_lossy(&raw[..head_end]).to_string();
            let content_len: usize = head_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while raw.len() < head_end + content_len {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => raw.extend_from_slice(&buf[..n]),
                }
            }
            let first_line = head_str.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");
            let body =
                String::from_utf8_lossy(&raw[head_end..raw.len().min(head_end + content_len)])
                    .to_string();
            seen_bg
                .lock()
                .unwrap()
                .push(format!("{method} {path} {body}"));
            let (status_line, resp_body) = handler(method, path, &body);
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    (format!("http://{addr}"), seen)
}

fn spawn_one_shot_http(status_line: &'static str, body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local stub");
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    format!("http://{addr}")
}

#[test]
fn operator_sync_tools_dry_run_apply_conflict_and_force() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    init_workspace(home.path(), target.path());
    let t = target.path().to_str().unwrap();

    // Dry run plans defaults and projections without writing .brigade/tools.toml.
    let dry = run_brigade(
        home.path(),
        &[
            "operator",
            "sync-tools",
            "--target",
            t,
            "--dry-run",
            "--json",
        ],
        &[],
    );
    let dry_doc = parse_json(&dry);
    assert_eq!(dry_doc["defaults"]["valid"], json!(true));
    assert!(!target.path().join(".brigade/tools.toml").exists());

    // Apply writes catalog, default source files, and projections.
    let apply = run_brigade(
        home.path(),
        &["operator", "sync-tools", "--target", t, "--json"],
        &[],
    );
    assert_eq!(
        apply.status.code(),
        Some(0),
        "stdout={}",
        stdout_str(&apply)
    );
    let apply_doc = parse_json(&apply);
    assert_eq!(apply_doc["status"], json!("ok"));
    assert!(target.path().join(".brigade/tools.toml").is_file());
    assert!(target.path().join("tools/simplify.md").is_file());
    assert!(target.path().join(".claude/commands/simplify.md").is_file());

    // Re-running is idempotent (unchanged).
    let again = run_brigade(
        home.path(),
        &["operator", "sync-tools", "--target", t, "--json"],
        &[],
    );
    assert_eq!(again.status.code(), Some(0));
    let again_doc = parse_json(&again);
    assert_eq!(again_doc["apply"]["applied_count"], json!(0));
    assert_eq!(again_doc["apply"]["conflict_count"], json!(0));

    // Hand-editing a managed projection causes a fail-closed conflict (exit 1).
    let proj = target.path().join(".claude/commands/simplify.md");
    let mut raw = fs::read_to_string(&proj).unwrap();
    raw.push_str("\nmanual drift\n");
    fs::write(&proj, raw).unwrap();

    let conflict = run_brigade(
        home.path(),
        &["operator", "sync-tools", "--target", t, "--json"],
        &[],
    );
    assert_eq!(conflict.status.code(), Some(1));
    let conflict_doc = parse_json(&conflict);
    assert_eq!(conflict_doc["status"], json!("warn"));
    assert!(conflict_doc["apply"]["conflict_count"].as_u64().unwrap() >= 1);

    // --force resolves the conflict.
    let forced = run_brigade(
        home.path(),
        &["operator", "sync-tools", "--target", t, "--force", "--json"],
        &[],
    );
    assert_eq!(forced.status.code(), Some(0));
    assert_eq!(parse_json(&forced)["status"], json!("ok"));
}

#[test]
fn operator_sync_mcp_doctor_write_conflict_prune_and_user_scope_gate() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    init_workspace(home.path(), target.path());
    let t = target.path().to_str().unwrap();

    // Missing .brigade/mcp.json fails closed (exit 1).
    let missing = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--json"],
        &[],
    );
    assert_eq!(missing.status.code(), Some(1));
    assert_eq!(parse_json(&missing)["doctor"]["valid"], json!(false));

    // Write canonical .brigade/mcp.json using env ref (never raw secret literal).
    let mcp_cfg = json!({
        "version": 1,
        "servers": {
            "docs": {
                "transport": "stdio",
                "command": "npx",
                "args": ["-y", "@example/docs-mcp"],
                "env": {
                    "DOCS_API_KEY": {"ref": "DOCS_API_KEY"}
                },
                "timeout": 30
            }
        }
    });
    fs::write(
        target.path().join(".brigade/mcp.json"),
        serde_json::to_string_pretty(&mcp_cfg).unwrap(),
    )
    .unwrap();

    // Default is dry-run: plans without writing native files.
    let dry = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--json"],
        &[],
    );
    assert_eq!(dry.status.code(), Some(0));
    let dry_doc = parse_json(&dry);
    assert_eq!(dry_doc["write"], json!(false));
    assert_eq!(dry_doc["sync"]["wrote"], json!(false));
    assert!(!target.path().join(".mcp.json").exists());

    // --write projects to .mcp.json, .cursor/mcp.json, .codex/config.toml and state.
    let write_out = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--write", "--json"],
        &[],
    );
    assert_eq!(
        write_out.status.code(),
        Some(0),
        "stdout={}",
        stdout_str(&write_out)
    );
    let write_doc = parse_json(&write_out);
    assert_eq!(write_doc["sync"]["wrote"], json!(true));
    assert!(target.path().join(".mcp.json").is_file());
    assert!(target.path().join(".cursor/mcp.json").is_file());
    assert!(target.path().join(".codex/config.toml").is_file());
    assert!(target.path().join(".brigade/mcp/state.json").is_file());

    // External edit conflict fails closed without --force.
    fs::write(
        target.path().join(".mcp.json"),
        r#"{"mcpServers": {"docs": {"command": "tampered"}}}"#,
    )
    .unwrap();
    let conflict = run_brigade(
        home.path(),
        &["operator", "sync-mcp", "--target", t, "--write", "--json"],
        &[],
    );
    assert_eq!(conflict.status.code(), Some(1));
    assert!(
        parse_json(&conflict)["sync"]["counts"]["conflict"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // --force overwrites conflict.
    let forced = run_brigade(
        home.path(),
        &[
            "operator", "sync-mcp", "--target", t, "--write", "--force", "--json",
        ],
        &[],
    );
    assert_eq!(forced.status.code(), Some(0));

    // --user-scope refuses stdio server without --allow-global-stdio.
    let gated = run_brigade(
        home.path(),
        &[
            "operator",
            "sync-mcp",
            "--target",
            t,
            "--user-scope",
            "--write",
            "--json",
        ],
        &[],
    );
    assert_eq!(gated.status.code(), Some(1));
    let gated_doc = parse_json(&gated);
    assert!(
        gated_doc["sync"]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("user-scoped"))
    );

    // Removing server from canonical and passing --prune removes orphan.
    fs::write(
        target.path().join(".brigade/mcp.json"),
        r#"{"version": 1, "servers": {}}"#,
    )
    .unwrap();
    let pruned = run_brigade(
        home.path(),
        &[
            "operator", "sync-mcp", "--target", t, "--write", "--prune", "--json",
        ],
        &[],
    );
    assert_eq!(pruned.status.code(), Some(0));
    assert!(
        parse_json(&pruned)["sync"]["counts"]["remove"]
            .as_u64()
            .unwrap()
            >= 1
    );
}

#[test]
fn operator_quickstart_imports_tool_and_skill_packs_and_full_bootstrap() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let tool_pack = TempDir::new().unwrap();
    let skill_pack = TempDir::new().unwrap();

    // Build a valid tool pack fixture.
    fs::create_dir_all(tool_pack.path().join("source-files/tools")).unwrap();
    fs::write(
        tool_pack.path().join("source-files/tools/custom-lint.md"),
        "# custom-lint\n\nRun custom lint.\n",
    )
    .unwrap();
    fs::write(
        tool_pack.path().join("tool-pack.json"),
        serde_json::to_string_pretty(&json!({
            "pack_id": "test-tools",
            "portable_catalog": {
                "entries": [{
                    "id": "custom-lint",
                    "description": "Custom lint tool",
                    "source_path": "tools/custom-lint.md",
                    "supported_harnesses": ["claude"],
                    "projections": {
                        "claude": ".claude/commands/custom-lint.md"
                    },
                    "enabled": true
                }]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // Build a valid skill pack fixture.
    fs::create_dir_all(skill_pack.path().join("skills/my-skill")).unwrap();
    fs::write(
        skill_pack.path().join("skill-pack.json"),
        serde_json::to_string_pretty(&json!({"pack_id": "test-skills"})).unwrap(),
    )
    .unwrap();
    fs::write(
        skill_pack.path().join("skills/my-skill/skill.json"),
        serde_json::to_string_pretty(&json!({"id": "my-skill", "name": "My Skill"})).unwrap(),
    )
    .unwrap();
    fs::write(
        skill_pack.path().join("skills/my-skill/SKILL.md"),
        "# My Skill\n",
    )
    .unwrap();

    let t = target.path().to_str().unwrap();
    let tp = tool_pack.path().to_str().unwrap();
    let sp = skill_pack.path().to_str().unwrap();

    // Dry-run plans without mutating.
    let dry = run_brigade(
        home.path(),
        &[
            "operator",
            "quickstart",
            "--target",
            t,
            "--harnesses",
            "claude",
            "--tool-pack",
            tp,
            "--skill-pack",
            sp,
            "--dry-run",
            "--json",
        ],
        &[],
    );
    assert_eq!(dry.status.code(), Some(0), "stdout={}", stdout_str(&dry));
    assert!(!target.path().join("tools/custom-lint.md").exists());

    // Live run imports both packs and projects tools.
    let live = run_brigade(
        home.path(),
        &[
            "operator",
            "quickstart",
            "--target",
            t,
            "--harnesses",
            "claude",
            "--tool-pack",
            tp,
            "--skill-pack",
            sp,
            "--json",
        ],
        &[],
    );
    assert_eq!(live.status.code(), Some(0), "stdout={}", stdout_str(&live));
    assert!(target.path().join("tools/custom-lint.md").is_file());
    assert!(
        target
            .path()
            .join(".claude/commands/custom-lint.md")
            .is_file()
    );
    assert!(
        target
            .path()
            .join(".brigade/skills/registry/my-skill/SKILL.md")
            .is_file()
    );
}

#[test]
fn run_approve_signs_verifies_chains_journal_and_enforces_sod() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let keys_dir = TempDir::new().unwrap();
    let att_dir = target.path().join(".brigade/attestation");
    let run_dir = target.path().join(".brigade/runs/run-001");
    fs::create_dir_all(&att_dir).unwrap();
    fs::create_dir_all(run_dir.join("events")).unwrap();

    // Generate two distinct Ed25519 keys: workspace key and approver key.
    let ws_key = att_dir.join("signing-key");
    let approver_key = keys_dir.path().join("approver-key");
    for k in [&ws_key, &approver_key] {
        let status = Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-N", "", "-f", k.to_str().unwrap()])
            .status()
            .expect("ssh-keygen");
        assert!(status.success(), "ssh-keygen failed for {}", k.display());
    }
    let ws_pub = fs::read_to_string(format!("{}.pub", ws_key.display())).unwrap();
    let app_pub = fs::read_to_string(format!("{}.pub", approver_key.display())).unwrap();
    fs::write(
        att_dir.join("allowed_signers"),
        format!(
            "workspace@example.com {}\napprover@example.com {}\n",
            ws_pub.trim(),
            app_pub.trim()
        ),
    )
    .unwrap();

    // Write run.json and a valid 1-event lifecycle.jsonl chain.
    let tree_fp = "a".repeat(40);
    fs::write(
        run_dir.join("run.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "run-001",
            "tree_fingerprint": tree_fp,
        }))
        .unwrap(),
    )
    .unwrap();

    let payload = json!({"status": "created"});
    let req = json!({
        "event_type": "run.created",
        "idempotency_key": "run:created",
        "payload": payload,
    });
    let req_digest = sha256_hex(serde_json::to_string(&req).unwrap().as_bytes());
    let pre = json!({
        "event_type": "run.created",
        "idempotency_key": "run:created",
        "payload": {"status": "created"},
        "previous_digest": Value::Null,
        "recorded_at": "2026-01-01T00:00:00.000000Z",
        "request_digest": req_digest,
        "run_id": "run-001",
        "schema": "brigade.run_event.v1",
        "schema_version": 2,
        "sequence": 1,
    });
    let ev_digest = sha256_hex(serde_json::to_string(&pre).unwrap().as_bytes());
    let mut full = pre.as_object().cloned().unwrap();
    full.insert("event_digest".into(), json!(ev_digest));
    full.insert(
        "event_id".into(),
        json!(format!("run-001-000001-{}", &ev_digest[..12])),
    );
    fs::write(
        run_dir.join("events/lifecycle.jsonl"),
        format!("{}\n", serde_json::to_string(&Value::Object(full)).unwrap()),
    )
    .unwrap();

    let t = target.path().to_str().unwrap();

    // 1. Invalid reason with absolute path fails closed (exit 2).
    let bad_reason = run_brigade(
        home.path(),
        &[
            "run",
            "approve",
            "run-001",
            "--target",
            t,
            "--decision",
            "deny",
            "--reason",
            "see /etc/passwd",
            "--key",
            approver_key.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(bad_reason.status.code(), Some(2));
    assert!(stderr_str(&bad_reason).contains("absolute paths"));

    // 2. Allow without matching Test Result evidence fails closed (exit 2).
    let no_evidence = run_brigade(
        home.path(),
        &[
            "run",
            "approve",
            "run-001",
            "--target",
            t,
            "--decision",
            "allow",
            "--key",
            approver_key.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(no_evidence.status.code(), Some(2));
    assert!(stderr_str(&no_evidence).contains("Test Result"));

    // 3. Signing with workspace key triggers SoD FAILED (exit 3) while recording signed envelope & journal event.
    let ws_sod = run_brigade(
        home.path(),
        &[
            "run",
            "approve",
            "run-001",
            "--target",
            t,
            "--decision",
            "deny",
            "--reason-code",
            "rejected-change",
            "--reason",
            "needs rework",
            "--key",
            ws_key.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(
        ws_sod.status.code(),
        Some(3),
        "stdout={} stderr={}",
        stdout_str(&ws_sod),
        stderr_str(&ws_sod)
    );
    assert!(stdout_str(&ws_sod).contains("sod: FAILED"));
    assert!(stdout_str(&ws_sod).contains("approver-key-not-workspace-key: failed"));

    // 4. Signing with distinct approver key passes workspace check (INDETERMINATE because no request.signed -> exit 3).
    let app_sod = run_brigade(
        home.path(),
        &[
            "run",
            "approve",
            "run-001",
            "--target",
            t,
            "--decision",
            "hold",
            "--reason-code",
            "needs-rework",
            "--key",
            approver_key.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(
        app_sod.status.code(),
        Some(3),
        "stdout={} stderr={}",
        stdout_str(&app_sod),
        stderr_str(&app_sod)
    );
    assert!(stdout_str(&app_sod).contains("sod: INDETERMINATE"));
    assert!(stdout_str(&app_sod).contains("approver-key-not-workspace-key: passed"));

    // Journal now has 3 valid chained events and run.json has projected approval.
    let journal_lines: Vec<String> = fs::read_to_string(run_dir.join("events/lifecycle.jsonl"))
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(journal_lines.len(), 3);
    let projected: Value =
        serde_json::from_str(&fs::read_to_string(run_dir.join("run.json")).unwrap()).unwrap();
    assert_eq!(projected["approval"]["decision"], json!("hold"));
    assert_eq!(
        projected["approval"]["approver_principal"],
        json!("approver@example.com")
    );
    let att_rel = projected["approval"]["attestation_path"].as_str().unwrap();
    assert!(run_dir.join(att_rel).is_file());
}

#[test]
fn run_cloud_sync_doctor_canary_launch_and_grokbot_contracts() {
    let home = TempDir::new().unwrap();
    let target = TempDir::new().unwrap();
    let t = target.path().to_str().unwrap();

    // Register a claude-cloud entry then verify `run cloud sync --json`.
    let reg = run_brigade(
        home.path(),
        &[
            "run",
            "cloud",
            "register",
            "--target",
            t,
            "--provider",
            "claude-cloud",
            "--session-id",
            "session_01ABCDEF1234567890",
            "--repo",
            "owner/repo",
            "--label",
            "wave7-sync-test",
            "--json",
        ],
        &[],
    );
    assert_eq!(reg.status.code(), Some(0), "stderr={}", stderr_str(&reg));

    let sync = run_brigade(
        home.path(),
        &["run", "cloud", "sync", "--target", t, "--json"],
        &[],
    );
    assert_eq!(sync.status.code(), Some(0), "stderr={}", stderr_str(&sync));
    let sync_doc = parse_json(&sync);
    assert_eq!(sync_doc["schema"], json!("brigade.run.cloud.sync.v1"));
    assert_eq!(sync_doc["action"], json!("observe-only"));
    assert_eq!(sync_doc["hub_reconciled"], json!(false));

    // Claude doctor passes offline (exit 0), canary fails (exit 1).
    let claude_doc = run_brigade(
        home.path(),
        &[
            "run",
            "cloud",
            "doctor",
            "--target",
            t,
            "--provider",
            "claude-cloud",
            "--json",
        ],
        &[],
    );
    assert_eq!(claude_doc.status.code(), Some(0));
    assert_eq!(parse_json(&claude_doc)["ok"], json!(true));
    assert_eq!(parse_json(&claude_doc)["reason"], json!("conductor-routed"));

    let claude_can = run_brigade(
        home.path(),
        &[
            "run",
            "cloud",
            "canary",
            "--target",
            t,
            "--provider",
            "claude-cloud",
            "--json",
        ],
        &[],
    );
    assert_eq!(claude_can.status.code(), Some(1));
    assert_eq!(parse_json(&claude_can)["ok"], json!(false));

    // Unconfigured cursor/devin/grokbot doctors fail closed (exit 1).
    for provider in ["cursor-cloud", "devin-cloud", "grokbot-cloud"] {
        let out = run_brigade(
            home.path(),
            &[
                "run",
                "cloud",
                "doctor",
                "--target",
                t,
                "--provider",
                provider,
                "--json",
            ],
            &[],
        );
        assert_eq!(out.status.code(), Some(1), "provider={provider}");
        assert_eq!(parse_json(&out)["reason"], json!("unconfigured"));
    }

    // Devin doctor against local HTTP stub: 200 OK passes, 401 fails closed without leaking secret.
    let secret_marker = "sk-devin-super-secret-do-not-leak";
    let ok_url = spawn_one_shot_http("200 OK", r#"{"ok":true}"#);
    let devin_ok = run_brigade(
        home.path(),
        &[
            "run",
            "cloud",
            "doctor",
            "--target",
            t,
            "--provider",
            "devin-cloud",
            "--json",
        ],
        &[
            ("DEVIN_API_KEY", secret_marker),
            ("DEVIN_ORG_ID", "org-test-123"),
            ("DEVIN_API_BASE", &ok_url),
        ],
    );
    assert_eq!(
        devin_ok.status.code(),
        Some(0),
        "stdout={}",
        stdout_str(&devin_ok)
    );
    assert!(!stdout_str(&devin_ok).contains(secret_marker));
    assert!(!stderr_str(&devin_ok).contains(secret_marker));

    let auth_fail_url = spawn_one_shot_http("401 Unauthorized", r#"{"error":"nope"}"#);
    let devin_401 = run_brigade(
        home.path(),
        &[
            "run",
            "cloud",
            "doctor",
            "--target",
            t,
            "--provider",
            "devin-cloud",
            "--json",
        ],
        &[
            ("DEVIN_API_KEY", secret_marker),
            ("DEVIN_ORG_ID", "org-test-123"),
            ("DEVIN_API_BASE", &auth_fail_url),
        ],
    );
    assert_eq!(devin_401.status.code(), Some(1));
    assert_eq!(parse_json(&devin_401)["reason"], json!("auth-failure"));
    assert!(!stdout_str(&devin_401).contains(secret_marker));

    // Claude launch refuses before touching prompt file (exit 2).
    let claude_launch = run_brigade(
        home.path(),
        &[
            "run",
            "cloud",
            "launch",
            "--target",
            t,
            "--provider",
            "claude-cloud",
            "--repo",
            "owner/repo",
            "--label",
            "test",
            "--prompt-file",
            "/nonexistent-prompt.txt",
            "--json",
        ],
        &[],
    );
    assert_eq!(claude_launch.status.code(), Some(2));
    assert_eq!(
        parse_json(&claude_launch)["reason"],
        json!("conductor-routed-launch")
    );

    // Devin launch without hub fails closed (no-hub) and never touches provider.
    let prompt_file = target.path().join("private-prompt.txt");
    let prompt_secret = "PRIVATE_PROMPT_SENTINEL_998877";
    fs::write(&prompt_file, format!("Fix the bug with {prompt_secret}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&prompt_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (untouched_provider_url, untouched_seen) = spawn_scripted_http(1, |_, _, _| {
        ("200 OK", r#"{"session_id":"should-not-hit"}"#.into())
    });
    let no_hub_launch = run_brigade(
        home.path(),
        &[
            "run",
            "cloud",
            "launch",
            "--target",
            t,
            "--provider",
            "devin-cloud",
            "--repo",
            "owner/repo",
            "--label",
            "wave7-no-hub",
            "--prompt-file",
            prompt_file.to_str().unwrap(),
            "--json",
        ],
        &[
            ("DEVIN_API_KEY", secret_marker),
            ("DEVIN_ORG_ID", "org-test-123"),
            ("DEVIN_API_BASE", &untouched_provider_url),
        ],
    );
    assert_eq!(no_hub_launch.status.code(), Some(1));
    assert_eq!(parse_json(&no_hub_launch)["reason"], json!("no-hub"));
    assert!(
        untouched_seen.lock().unwrap().is_empty(),
        "provider must not be contacted when hub admission is unavailable"
    );

    // Seed per-user node identity so fleet hub admission can claim leases.
    fs::create_dir_all(home.path().join(".brigade")).unwrap();
    fs::write(
        home.path().join(".brigade/node.toml"),
        "node_id = \"3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b\"\nhostname = \"test-node\"\nroles = [\"conductor\"]\nplatform = \"linux\"\n",
    )
    .unwrap();

    // Hub refusal (409) blocks provider launch completely.
    let (refuse_hub_url, _) = spawn_scripted_http(1, |_, _, _| {
        (
            "409 Conflict",
            r#"{"admitted":false,"reason":"limit-reached"}"#.into(),
        )
    });
    let refused_launch = run_brigade(
        home.path(),
        &[
            "run",
            "cloud",
            "launch",
            "--target",
            t,
            "--provider",
            "devin-cloud",
            "--repo",
            "owner/repo",
            "--label",
            "wave7-refused",
            "--prompt-file",
            prompt_file.to_str().unwrap(),
            "--json",
        ],
        &[
            ("DEVIN_API_KEY", secret_marker),
            ("DEVIN_ORG_ID", "org-test-123"),
            ("DEVIN_API_BASE", &untouched_provider_url),
            ("BRIGADE_FLEET_HUB_URL", &refuse_hub_url),
            ("BRIGADE_FLEET_TOKEN", "fleet-test-tok"),
        ],
    );
    assert_eq!(refused_launch.status.code(), Some(1));
    assert_eq!(parse_json(&refused_launch)["reason"], json!("refused"));
    assert!(
        untouched_seen.lock().unwrap().is_empty(),
        "provider must not be contacted when hub refuses admission"
    );

    // Hub admits -> provider HTTP 500 -> launch releases lease with state=submit-failed.
    let (fail_hub_url, fail_hub_seen) = spawn_scripted_http(2, |_, _, body| {
        let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        let lid = v["lease_id"].as_str().unwrap_or("l-fail");
        match v["action"].as_str() {
            Some("admit") => (
                "200 OK",
                json!({"admitted": true, "lease": {"lease_id": lid, "state": "admitted"}})
                    .to_string(),
            ),
            Some("release") => (
                "200 OK",
                json!({"released": true, "lease": {"lease_id": lid, "state": v["state"]}})
                    .to_string(),
            ),
            _ => ("400 Bad Request", r#"{"error":"unexpected"}"#.into()),
        }
    });
    let err_provider_url = spawn_one_shot_http("500 Internal Server Error", r#"{"error":"boom"}"#);
    let submit_failed = run_brigade(
        home.path(),
        &[
            "run",
            "cloud",
            "launch",
            "--target",
            t,
            "--provider",
            "devin-cloud",
            "--repo",
            "owner/repo",
            "--label",
            "wave7-submit-fail",
            "--prompt-file",
            prompt_file.to_str().unwrap(),
            "--json",
        ],
        &[
            ("DEVIN_API_KEY", secret_marker),
            ("DEVIN_ORG_ID", "org-test-123"),
            ("DEVIN_API_BASE", &err_provider_url),
            ("BRIGADE_FLEET_HUB_URL", &fail_hub_url),
            ("BRIGADE_FLEET_TOKEN", "fleet-test-tok"),
        ],
    );
    assert_eq!(submit_failed.status.code(), Some(1));
    assert_eq!(parse_json(&submit_failed)["reason"], json!("submit-failed"));
    let fail_reqs = fail_hub_seen.lock().unwrap().clone();
    assert_eq!(
        fail_reqs.len(),
        2,
        "expected admit + release: {fail_reqs:?}"
    );
    assert!(fail_reqs[1].contains("\"action\":\"release\""));
    assert!(fail_reqs[1].contains("\"state\":\"submit-failed\""));

    // Devin launch with mock hub: admit -> provider 200 -> bind -> register with lease_holder; never leaks prompt or key.
    let (ok_hub_url, ok_hub_seen) = spawn_scripted_http(2, |_, _, body| {
        let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        let lid = v["lease_id"].as_str().unwrap_or("l-ok");
        match v["action"].as_str() {
            Some("admit") => (
                "200 OK",
                json!({"admitted": true, "lease": {"lease_id": lid, "state": "admitted"}})
                    .to_string(),
            ),
            Some("bind") => (
                "200 OK",
                json!({"bound": true, "lease": {"lease_id": lid, "state": "bound"}}).to_string(),
            ),
            _ => ("400 Bad Request", r#"{"error":"unexpected"}"#.into()),
        }
    });
    let launch_url = spawn_one_shot_http(
        "200 OK",
        r#"{"session_id":"devin-abc123def456","url":"https://app.devin.ai/sessions/abc123def456"}"#,
    );
    let launched = run_brigade(
        home.path(),
        &[
            "run",
            "cloud",
            "launch",
            "--target",
            t,
            "--provider",
            "devin-cloud",
            "--repo",
            "owner/repo",
            "--label",
            "wave7-launch",
            "--prompt-file",
            prompt_file.to_str().unwrap(),
            "--json",
        ],
        &[
            ("DEVIN_API_KEY", secret_marker),
            ("DEVIN_ORG_ID", "org-test-123"),
            ("DEVIN_API_BASE", &launch_url),
            ("BRIGADE_FLEET_HUB_URL", &ok_hub_url),
            ("BRIGADE_FLEET_TOKEN", "fleet-test-tok"),
        ],
    );
    assert_eq!(
        launched.status.code(),
        Some(0),
        "stdout={} stderr={}",
        stdout_str(&launched),
        stderr_str(&launched)
    );
    let launch_doc = parse_json(&launched);
    assert_eq!(launch_doc["ok"], json!(true));
    assert_eq!(launch_doc["task_id"], json!("devin-abc123def456"));
    assert!(!stdout_str(&launched).contains(prompt_secret));
    assert!(!stdout_str(&launched).contains(secret_marker));
    let ok_reqs = ok_hub_seen.lock().unwrap().clone();
    assert_eq!(ok_reqs.len(), 2, "expected admit + bind: {ok_reqs:?}");
    assert!(ok_reqs[0].contains("\"action\":\"admit\""));
    assert!(ok_reqs[1].contains("\"action\":\"bind\""));

    // Sync without hub clearly reports observe-only fallback (not reconcile).
    let sync_no_hub = run_brigade(
        home.path(),
        &["run", "cloud", "sync", "--target", t, "--json"],
        &[],
    );
    assert_eq!(sync_no_hub.status.code(), Some(0));
    let sync_no_hub_doc = parse_json(&sync_no_hub);
    assert_eq!(sync_no_hub_doc["action"], json!("observe-only"));
    assert_eq!(sync_no_hub_doc["hub_reconciled"], json!(false));

    // Sync with mock Devin provider (active + completed) and mock hub renews active lease and releases terminal lease.
    let reg_path = target.path().join(".brigade/cloud/registry.json");
    let mut reg_doc: Value = serde_json::from_str(&fs::read_to_string(&reg_path).unwrap()).unwrap();
    reg_doc["entries"].as_array_mut().unwrap().push(json!({
        "id": "devin-done-entry",
        "provider": "devin-cloud",
        "task_id": "devin-done999",
        "label": "wave7-done",
        "source": "launch",
        "registered_at": "2026-12-30T10:00:00Z",
        "updated_at": "2026-12-30T10:00:00Z",
        "prompt_hash": "deadbeef",
        "status": "pending",
        "lease_holder": "holder-done-999",
        "artifact_kind": "diff"
    }));
    fs::write(&reg_path, serde_json::to_string_pretty(&reg_doc).unwrap()).unwrap();

    let (sync_provider_url, _) = spawn_scripted_http(1, |_, _, _| {
        (
            "200 OK",
            json!({
                "items": [
                    {"session_id": "devin-abc123def456", "status": "running"},
                    {"session_id": "devin-done999", "status": "completed"}
                ]
            })
            .to_string(),
        )
    });
    let (sync_hub_url, sync_hub_seen) = spawn_scripted_http(3, |method, path, body| {
        if method == "GET" && path == "/cloud" {
            return (
                "200 OK",
                json!({
                    "leases": [
                        {"lease_id": "lease-active", "provider": "devin-cloud", "provider_task_id": "devin-abc123def456", "state": "bound"},
                        {"lease_id": "lease-done", "provider": "devin-cloud", "provider_task_id": "devin-done999", "state": "bound"}
                    ],
                    "policy": {"global_limit": 4}
                })
                .to_string(),
            );
        }
        let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
        let lid = v["lease_id"].as_str().unwrap_or("");
        match v["action"].as_str() {
            Some("renew") => (
                "200 OK",
                json!({"renewed": true, "lease": {"lease_id": lid, "state": "bound"}}).to_string(),
            ),
            Some("release") => (
                "200 OK",
                json!({"released": true, "lease": {"lease_id": lid, "state": v["state"]}})
                    .to_string(),
            ),
            _ => ("400 Bad Request", r#"{"error":"unexpected"}"#.into()),
        }
    });
    let sync_reconciled = run_brigade(
        home.path(),
        &["run", "cloud", "sync", "--target", t, "--json"],
        &[
            ("DEVIN_API_KEY", secret_marker),
            ("DEVIN_ORG_ID", "org-test-123"),
            ("DEVIN_API_BASE", &sync_provider_url),
            ("BRIGADE_FLEET_HUB_URL", &sync_hub_url),
            ("BRIGADE_FLEET_TOKEN", "fleet-test-tok"),
        ],
    );
    assert_eq!(sync_reconciled.status.code(), Some(0));
    let sync_rec_doc = parse_json(&sync_reconciled);
    assert_eq!(sync_rec_doc["action"], json!("reconcile"));
    assert_eq!(sync_rec_doc["hub_reconciled"], json!(true));
    assert_eq!(sync_rec_doc["counts"]["renewed"], json!(1));
    assert_eq!(sync_rec_doc["counts"]["released"], json!(1));
    assert_eq!(
        sync_rec_doc["renewed"][0]["lease_id"],
        json!("lease-active")
    );
    assert_eq!(sync_rec_doc["released"][0]["lease_id"], json!("lease-done"));
    assert_eq!(sync_hub_seen.lock().unwrap().len(), 3);
    assert!(
        !stdout_str(&sync_reconciled).contains("lease_holder"),
        "sync JSON must never expose lease_holder capabilities"
    );
    assert!(
        !stdout_str(&sync_reconciled).contains("holder-done-999"),
        "sync JSON must never expose holder token values"
    );
    for key in [
        "pending",
        "ready-to-land",
        "landed",
        "stale",
        "orphaned",
        "needs-investigation",
    ] {
        assert!(
            sync_rec_doc["classification_counts"][key].is_u64(),
            "missing classification_counts.{key} in sync JSON"
        );
    }

    // Grokbot retired subcommands return exit 2 with removal notice; pack list/show succeed.
    let retired = run_brigade(home.path(), &["run", "cloud", "grokbot", "status"], &[]);
    assert_eq!(retired.status.code(), Some(2));
    assert!(stderr_str(&retired).contains("removed in 0.32.0"));

    let pack_list = run_brigade(
        home.path(),
        &["run", "cloud", "grokbot", "pack", "list", "--target", t],
        &[],
    );
    assert_eq!(pack_list.status.code(), Some(0));
    assert!(stdout_str(&pack_list).contains("\"dot\""));

    let pack_doc = run_brigade(
        home.path(),
        &[
            "run", "cloud", "grokbot", "pack", "doctor", "--id", "dot", "--target", t, "--json",
        ],
        &[],
    );
    assert_eq!(pack_doc.status.code(), Some(1));
}
