//! Integration tests for `brigade hub connector ...` (temp targets & mock HTTP only).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::thread;

use brigade_cli::EXIT_NOT_PORTED;
use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade_with_env(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_brigade"));
    cmd.args(args);
    cmd.env_remove("BRIGADE_FLEET_HUB_URL");
    cmd.env_remove("BRIGADE_FLEET_TOKEN");
    cmd.env_remove("BRIGADE_FLEET_NODE_TOKEN");
    cmd.env_remove("BRIGADE_FLEET_MESSAGE_TOKEN_FILE");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run brigade")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn mkdir_private(path: &Path) {
    fs::create_dir_all(path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

fn write_private(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        mkdir_private(parent);
    }
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn spawn_single_server(
    status_line: &'static str,
    body: String,
    expected: usize,
) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for _ in 0..expected {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (addr.to_string(), handle)
}

#[test]
fn hub_connector_list_show_retired_and_unported() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    let list = brigade_with_env(&["hub", "connector", "list", "--target", target], &[]);
    assert!(list.status.success(), "{}", stderr(&list));
    let packs: Value = serde_json::from_str(&stdout(&list)).unwrap();
    let arr = packs.as_array().unwrap();
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["id"], "dot");
    assert_eq!(arr[1]["id"], "duet");
    assert_eq!(arr[2]["id"], "cloud-agent");
    assert_eq!(
        arr[2]["tools"],
        json!(["handoff_write", "memory_card", "memory_search"])
    );
    assert!(arr[2]["installed_bind"].is_null());

    let show = brigade_with_env(
        &[
            "hub",
            "connector",
            "show",
            "--id",
            "cloud-agent",
            "--target",
            target,
        ],
        &[],
    );
    assert!(show.status.success(), "{}", stderr(&show));
    let pack: Value = serde_json::from_str(&stdout(&show)).unwrap();
    assert_eq!(pack["id"], "cloud-agent");
    assert_eq!(pack["default_bind"], "127.0.0.1:8783");

    // Unknown ID returns exit 2
    let unknown = brigade_with_env(
        &[
            "hub",
            "connector",
            "show",
            "--id",
            "nope",
            "--target",
            target,
        ],
        &[],
    );
    assert_eq!(unknown.status.code(), Some(2));
    assert!(stderr(&unknown).contains("refused"));

    // Retired profile/pack returns exit 2 with systemctl guidance
    let retired = brigade_with_env(
        &[
            "hub",
            "connector",
            "show",
            "--id",
            "grokbot-memory",
            "--target",
            target,
        ],
        &[],
    );
    assert_eq!(retired.status.code(), Some(2));
    assert!(stderr(&retired).contains("systemctl --user disable --now"));
    assert!(stderr(&retired).contains("brigade-grokbot-memory.service"));

    // `serve` refuses an unconfigured pack with exit 2; unknown subcommands exit 3 (NotPorted)
    let serve = brigade_with_env(
        &[
            "hub",
            "connector",
            "serve",
            "--id",
            "cloud-agent",
            "--target",
            target,
        ],
        &[],
    );
    assert_eq!(serve.status.code(), Some(2), "stderr={}", stderr(&serve));
    assert!(stderr(&serve).contains("refused"));

    let unported = brigade_with_env(&["hub", "unknown-cmd"], &[]);
    assert_eq!(unported.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
}

#[test]
fn hub_connector_setup_update_install_service_doctor_canary_and_remove() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    let secrets_dir = tmp.path().join("secrets");
    let units_dir = tmp.path().join("units");
    let home = tmp.path().join("home");
    fs::create_dir_all(target.join(".brigade")).unwrap();
    fs::write(
        target.join(".brigade/memory-care.toml"),
        "[hub]\nmode = \"sync\"\n",
    )
    .unwrap();
    mkdir_private(&state_dir);
    mkdir_private(&secrets_dir);
    fs::create_dir_all(&units_dir).unwrap();
    fs::create_dir_all(&home).unwrap();

    // Start mock /mcp listener returning 401 (expected by doctor + canary = 2 requests)
    let (mcp_bind, mcp_handle) =
        spawn_single_server("401 Unauthorized", r#"{"error":"unauthorized"}"#.into(), 2);

    // Start mock Fleet Hub returning principal identity for POST /messages
    let (hub_bind, hub_handle) =
        spawn_single_server("200 OK", r#"{"principal":"agent:cloud-agent"}"#.into(), 1);
    let hub_url = format!("http://{hub_bind}");

    // Private message token (never printed)
    let msg_token_secret = "msg_token_secret_0123456789abcdefghijklmnopqrstuvwxyz";
    let msg_token_path = secrets_dir.join("hub-message-token");
    write_private(&msg_token_path, msg_token_secret);

    let listener_token_path = secrets_dir.join("listener-token");
    let runtime_path = secrets_dir.join("cloud-agent-runtime.json");
    // Omit explicit `auth.mode` to verify cloud-agent defaults to "token".
    let runtime_json = json!({
        "schema": "brigade.cloud-agent.runtime.v1",
        "auth": {
            "token_file": listener_token_path.to_str().unwrap(),
        },
        "paths": {
            "state_dir": state_dir.to_str().unwrap(),
            "workspace": target.to_str().unwrap(),
            "bin": {
                "brigade": "/usr/local/bin/brigade",
                "git": "/usr/bin/git",
                "gh": "/usr/bin/gh",
            },
        },
        "hub": {
            "principal": "agent:cloud-agent",
            "node_id": "11111111-2222-4333-8444-555555555555",
            "message_token_file": msg_token_path.to_str().unwrap(),
            "poll_seconds": 30,
            "recipients": {},
        }
    });
    write_private(&runtime_path, &runtime_json.to_string());

    // Hosted runtime missing `paths.bin` must be rejected by setup (exit 2).
    let bad_runtime_path = secrets_dir.join("bad-runtime.json");
    let bad_runtime_json = json!({
        "schema": "brigade.cloud-agent.runtime.v1",
        "auth": {
            "token_file": listener_token_path.to_str().unwrap(),
        },
        "paths": {
            "state_dir": state_dir.to_str().unwrap(),
            "workspace": target.to_str().unwrap(),
        },
        "hub": {
            "principal": "agent:cloud-agent",
            "node_id": "11111111-2222-4333-8444-555555555555",
            "message_token_file": msg_token_path.to_str().unwrap(),
        }
    });
    write_private(&bad_runtime_path, &bad_runtime_json.to_string());
    let missing_bin = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            &mcp_bind,
            "--runtime-path",
            bad_runtime_path.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(missing_bin.status.code(), Some(2));

    let target_s = target.to_str().unwrap();
    let rt_s = runtime_path.to_str().unwrap();
    let units_s = units_dir.to_str().unwrap();
    let env = [
        ("BRIGADE_HOME", home.to_str().unwrap()),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
    ];

    // 1. Setup preview (does not write config or token)
    let preview = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--bind",
            &mcp_bind,
            "--runtime-path",
            rt_s,
        ],
        &env,
    );
    assert!(preview.status.success(), "{}", stderr(&preview));
    let p_json: Value = serde_json::from_str(&stdout(&preview)).unwrap();
    assert_eq!(p_json["action"], "setup");
    assert_eq!(p_json["apply"], false);
    assert!(!listener_token_path.exists());
    assert!(
        !target
            .join(".brigade/connectors/cloud-agent/instance.json")
            .exists()
    );

    // Non-loopback bind refused (exit 2)
    let bad_bind = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--bind",
            "0.0.0.0:8783",
            "--runtime-path",
            rt_s,
        ],
        &env,
    );
    assert_eq!(bad_bind.status.code(), Some(2));

    // 2. Setup --apply (writes config and creates private listener token without printing secret)
    let applied = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--bind",
            &mcp_bind,
            "--runtime-path",
            rt_s,
            "--apply",
        ],
        &env,
    );
    assert!(applied.status.success(), "{}", stderr(&applied));
    assert!(listener_token_path.is_file());
    let created_secret = fs::read_to_string(&listener_token_path).unwrap();
    assert!(created_secret.len() >= 43);
    assert!(!stdout(&applied).contains(&created_secret));
    assert!(!stderr(&applied).contains(&created_secret));

    // 3. Update preview & apply
    let upd = brigade_with_env(
        &[
            "hub",
            "connector",
            "update",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--apply",
        ],
        &env,
    );
    assert!(upd.status.success(), "{}", stderr(&upd));
    let u_json: Value = serde_json::from_str(&stdout(&upd)).unwrap();
    assert_eq!(u_json["from_version"], "1.0.0");
    assert_eq!(u_json["to_version"], "1.0.0");
    assert_eq!(u_json["apply"], true);

    // 4. install-service preview & apply
    let svc_preview = brigade_with_env(
        &[
            "hub",
            "connector",
            "install-service",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
        ],
        &env,
    );
    assert!(svc_preview.status.success(), "{}", stderr(&svc_preview));
    assert!(stdout(&svc_preview).contains("Unit: brigade-cloud-agent.service"));
    assert!(stdout(&svc_preview).contains("hub connector serve --id cloud-agent"));

    let svc_apply = brigade_with_env(
        &[
            "hub",
            "connector",
            "install-service",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--apply",
            "--out-dir",
            units_s,
        ],
        &env,
    );
    assert!(svc_apply.status.success(), "{}", stderr(&svc_apply));
    let unit_file = units_dir.join("brigade-cloud-agent.service");
    assert!(unit_file.is_file());

    // Without --force, overwrite is refused (exit 2)
    let svc_dup = brigade_with_env(
        &[
            "hub",
            "connector",
            "install-service",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--apply",
            "--out-dir",
            units_s,
        ],
        &env,
    );
    assert_eq!(svc_dup.status.code(), Some(2));

    // 5. doctor (talks to mock Fleet Hub + mock /mcp endpoint, no secrets printed)
    let doc = brigade_with_env(
        &[
            "hub",
            "connector",
            "doctor",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
        ],
        &env,
    );
    assert!(
        doc.status.success(),
        "stdout={} stderr={}",
        stdout(&doc),
        stderr(&doc)
    );
    assert!(!stdout(&doc).contains(msg_token_secret));
    assert!(!stdout(&doc).contains(&created_secret));
    let doc_json: Value = serde_json::from_str(&stdout(&doc)).unwrap();
    let checks = doc_json.as_array().unwrap();
    assert!(
        checks.iter().all(
            |c| c["status"] == "ok" || (c["check"] == "dependency" && c["status"] == "skipped")
        ),
        "{checks:?}"
    );
    assert!(
        checks
            .iter()
            .any(|c| c["check"] == "hub-memory" && c["status"] == "ok"),
        "{checks:?}"
    );

    // 6. canary (probes mock /mcp endpoint)
    let can = brigade_with_env(
        &[
            "hub",
            "connector",
            "canary",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
        ],
        &env,
    );
    assert!(
        can.status.success(),
        "stdout={} stderr={}",
        stdout(&can),
        stderr(&can)
    );
    let can_json: Value = serde_json::from_str(&stdout(&can)).unwrap();
    assert_eq!(can_json["ok"], true);
    assert_eq!(can_json["pack_id"], "cloud-agent");

    mcp_handle.join().unwrap();
    hub_handle.join().unwrap();

    // 7. remove preview & apply
    let rem_preview = brigade_with_env(
        &[
            "hub",
            "connector",
            "remove",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--unit-dir",
            units_s,
        ],
        &env,
    );
    assert!(rem_preview.status.success(), "{}", stderr(&rem_preview));
    assert!(unit_file.is_file());

    let rem_apply = brigade_with_env(
        &[
            "hub",
            "connector",
            "remove",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--unit-dir",
            units_s,
            "--apply",
        ],
        &env,
    );
    assert!(rem_apply.status.success(), "{}", stderr(&rem_apply));
    assert!(!unit_file.exists());
    assert!(
        !target
            .join(".brigade/connectors/cloud-agent/instance.json")
            .exists()
    );
}

#[test]
fn hub_connector_runtime_safety_schema_and_host_rejections() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    let secrets_dir = tmp.path().join("secrets");
    let home = tmp.path().join("home");
    fs::create_dir_all(&target).unwrap();
    mkdir_private(&state_dir);
    mkdir_private(&secrets_dir);
    fs::create_dir_all(&home).unwrap();

    let msg_token = secrets_dir.join("msg-token");
    write_private(
        &msg_token,
        "msg_token_secret_abcdefghijklmnopqrstuvwxyz0123456789",
    );
    let listener_token = secrets_dir.join("listener-token");

    let valid_runtime = json!({
        "schema": "brigade.cloud-agent.runtime.v1",
        "auth": { "mode": "token", "token_file": listener_token.to_str().unwrap() },
        "paths": {
            "state_dir": state_dir.to_str().unwrap(),
            "workspace": target.to_str().unwrap(),
            "bin": { "brigade": "/usr/local/bin/brigade", "git": "/usr/bin/git", "gh": "/usr/bin/gh" }
        },
        "hub": {
            "principal": "agent:cloud-agent",
            "node_id": "11111111-2222-4333-8444-555555555555",
            "message_token_file": msg_token.to_str().unwrap(),
            "poll_seconds": 30,
            "recipients": {}
        }
    });
    let env = [("BRIGADE_HOME", home.to_str().unwrap())];
    let target_s = target.to_str().unwrap();

    // 1. Relative --runtime-path rejected before reading
    let rel = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--runtime-path",
            "relative/runtime.json",
        ],
        &env,
    );
    assert_eq!(rel.status.code(), Some(2));

    // 2. Non-0600 runtime file rejected (Unix)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bad_mode = secrets_dir.join("bad-mode.json");
        write_private(&bad_mode, &valid_runtime.to_string());
        fs::set_permissions(&bad_mode, fs::Permissions::from_mode(0o644)).unwrap();
        let out = brigade_with_env(
            &[
                "hub",
                "connector",
                "setup",
                "--id",
                "cloud-agent",
                "--target",
                target_s,
                "--runtime-path",
                bad_mode.to_str().unwrap(),
            ],
            &env,
        );
        assert_eq!(out.status.code(), Some(2), "0644 runtime must be rejected");

        // 3. Hardlinked (nlink > 1) runtime file rejected
        let hl_src = secrets_dir.join("hardlink-src.json");
        let hl_dst = secrets_dir.join("hardlink-dst.json");
        write_private(&hl_src, &valid_runtime.to_string());
        fs::hard_link(&hl_src, &hl_dst).unwrap();
        let out = brigade_with_env(
            &[
                "hub",
                "connector",
                "setup",
                "--id",
                "cloud-agent",
                "--target",
                target_s,
                "--runtime-path",
                hl_src.to_str().unwrap(),
            ],
            &env,
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "hardlinked runtime must be rejected"
        );

        // 4. Symlink runtime file rejected
        let sym_target = secrets_dir.join("sym-target.json");
        let sym_link = secrets_dir.join("sym-link.json");
        write_private(&sym_target, &valid_runtime.to_string());
        std::os::unix::fs::symlink(&sym_target, &sym_link).unwrap();
        let out = brigade_with_env(
            &[
                "hub",
                "connector",
                "setup",
                "--id",
                "cloud-agent",
                "--target",
                target_s,
                "--runtime-path",
                sym_link.to_str().unwrap(),
            ],
            &env,
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "symlink runtime must be rejected"
        );
    }

    // 5. Duplicate JSON keys rejected
    let dup_rt = secrets_dir.join("dup-keys.json");
    let dup_text = format!(
        r#"{{"schema":"brigade.cloud-agent.runtime.v1","schema":"brigade.cloud-agent.runtime.v1","auth":{{"mode":"token","token_file":{}}},"paths":{{"state_dir":{},"workspace":{},"bin":{{"brigade":"/usr/local/bin/brigade","git":"/usr/bin/git","gh":"/usr/bin/gh"}}}},"hub":{{"principal":"agent:cloud-agent","node_id":"11111111-2222-4333-8444-555555555555","message_token_file":{},"poll_seconds":30,"recipients":{{}}}}}}"#,
        json!(listener_token.to_str().unwrap()),
        json!(state_dir.to_str().unwrap()),
        json!(target.to_str().unwrap()),
        json!(msg_token.to_str().unwrap()),
    );
    write_private(&dup_rt, &dup_text);
    let out = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--runtime-path",
            dup_rt.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "duplicate JSON keys must be rejected"
    );

    // 6. Unknown top-level key rejected (closed schema)
    let mut extra = valid_runtime.clone();
    extra["unexpected_key"] = json!(true);
    let extra_rt = secrets_dir.join("extra-key.json");
    write_private(&extra_rt, &extra.to_string());
    let out = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--runtime-path",
            extra_rt.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "unknown schema key must be rejected"
    );

    // 7. Non-canonical principal ("agent:cloud") rejected for cloud-agent
    let mut bad_princ = valid_runtime.clone();
    bad_princ["hub"]["principal"] = json!("agent:cloud");
    let princ_rt = secrets_dir.join("bad-princ.json");
    write_private(&princ_rt, &bad_princ.to_string());
    let out = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--runtime-path",
            princ_rt.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "non-canonical principal must be rejected"
    );

    // 8. Unsafe --allow-host values rejected
    let good_rt = secrets_dir.join("good.json");
    write_private(&good_rt, &valid_runtime.to_string());
    for bad_host in [
        "evil host",
        "a/b",
        "user@example.com",
        "host$name",
        "example.com:0",
    ] {
        let out = brigade_with_env(
            &[
                "hub",
                "connector",
                "setup",
                "--id",
                "cloud-agent",
                "--target",
                target_s,
                "--runtime-path",
                good_rt.to_str().unwrap(),
                "--allow-host",
                bad_host,
            ],
            &env,
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "unsafe host {bad_host:?} must be rejected"
        );
    }

    // 9. Documented tool_grants classes ("messaging", "memory_write") accepted; bogus "write" rejected
    let mut grants_ok = valid_runtime.clone();
    grants_ok["tool_grants"] = json!({
        "classes": ["read", "messaging", "memory_write"],
        "deny": ["handoff_write"]
    });
    let grants_ok_rt = secrets_dir.join("grants-ok.json");
    write_private(&grants_ok_rt, &grants_ok.to_string());
    let out = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--runtime-path",
            grants_ok_rt.to_str().unwrap(),
        ],
        &env,
    );
    assert!(out.status.success(), "{}", stderr(&out));

    let mut grants_bad = valid_runtime.clone();
    grants_bad["tool_grants"] = json!({
        "classes": ["write"],
        "deny": []
    });
    let grants_bad_rt = secrets_dir.join("grants-bad.json");
    write_private(&grants_bad_rt, &grants_bad.to_string());
    let out = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--runtime-path",
            grants_bad_rt.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn hub_connector_isolation_duet_retired_copied_tokens_and_fleet() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let duet_state = tmp.path().join("duet-state");
    let cloud_state = tmp.path().join("cloud-state");
    let secrets_dir = tmp.path().join("secrets");
    let home = tmp.path().join("home");
    fs::create_dir_all(&target).unwrap();
    mkdir_private(&duet_state);
    mkdir_private(&cloud_state);
    mkdir_private(&secrets_dir);
    mkdir_private(&home);

    let target_s = target.to_str().unwrap();
    let env = [("BRIGADE_HOME", home.to_str().unwrap())];

    let duet_msg_token = secrets_dir.join("duet-msg-token");
    write_private(
        &duet_msg_token,
        "shared_secret_value_0123456789abcdefghijklmnopqrstuvwxyz",
    );
    let duet_rt = secrets_dir.join("duet-runtime.json");
    let audience = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let duet_json = json!({
        "schema": "brigade.duet.runtime.v1",
        "messaging_enabled": true,
        "digest_pr_repo": "acme/demo",
        "tool_grants": {
            "classes": ["read", "messaging", "dispatch"],
            "deny": ["fleet_submit"]
        },
        "auth": {
            "team_domain": "team.cloudflareaccess.com",
            "issuer": "https://team.cloudflareaccess.com",
            "audience": audience,
            "resource": "https://duet.example.com/mcp",
            "approved_email": "owner@example.com"
        },
        "paths": {
            "state_dir": duet_state.to_str().unwrap(),
            "workspace": target_s,
            "bin": { "brigade": "/usr/local/bin/brigade", "git": "/usr/bin/git", "gh": "/usr/bin/gh" }
        },
        "hub": {
            "principal": "agent:duet",
            "node_id": "22222222-3333-4444-8555-666666666666",
            "message_token_file": duet_msg_token.to_str().unwrap(),
            "poll_seconds": 30,
            "recipients": {}
        }
    });
    write_private(&duet_rt, &duet_json.to_string());

    // Duet setup succeeds with valid access auth
    let duet_apply = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "duet",
            "--target",
            target_s,
            "--runtime-path",
            duet_rt.to_str().unwrap(),
            "--apply",
        ],
        &env,
    );
    assert!(duet_apply.status.success(), "{}", stderr(&duet_apply));

    // Cloud-agent with a DIFFERENT file path that holds the SAME token content as duet must be rejected
    let copied_msg_token = secrets_dir.join("cloud-msg-token-copy");
    write_private(
        &copied_msg_token,
        "shared_secret_value_0123456789abcdefghijklmnopqrstuvwxyz",
    );
    let cloud_listener = secrets_dir.join("cloud-listener-token");
    write_private(
        &cloud_listener,
        "distinct_listener_secret_abcdefghijklmnopqrstuvwxyz012345",
    );
    let cloud_rt = secrets_dir.join("cloud-runtime.json");
    let cloud_json = json!({
        "schema": "brigade.cloud-agent.runtime.v1",
        "auth": { "mode": "token", "token_file": cloud_listener.to_str().unwrap() },
        "paths": {
            "state_dir": cloud_state.to_str().unwrap(),
            "workspace": target_s,
            "bin": { "brigade": "/usr/local/bin/brigade", "git": "/usr/bin/git", "gh": "/usr/bin/gh" }
        },
        "hub": {
            "principal": "agent:cloud-agent",
            "node_id": "33333333-4444-4555-8666-777777777777",
            "message_token_file": copied_msg_token.to_str().unwrap(),
            "poll_seconds": 30,
            "recipients": {}
        }
    });
    write_private(&cloud_rt, &cloud_json.to_string());
    let copied_rej = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--runtime-path",
            cloud_rt.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(
        copied_rej.status.code(),
        Some(2),
        "copied neighbor token content must be rejected"
    );

    // Distinct message token, but listener token collides with fleet.toml node_token_file -> rejected
    write_private(
        &copied_msg_token,
        "distinct_cloud_msg_token_abcdefghijklmnopqrstuvwxyz012345",
    );
    let fleet_node_token = home.join("node.token");
    write_private(
        &fleet_node_token,
        "distinct_listener_secret_abcdefghijklmnopqrstuvwxyz012345",
    );
    let fleet_toml = home.join("fleet.toml");
    write_private(&fleet_toml, "[fleet]\nnode_token_file = \"node.token\"\n");
    let fleet_rej = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--runtime-path",
            cloud_rt.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(
        fleet_rej.status.code(),
        Some(2),
        "listener token colliding with fleet.toml must be rejected"
    );
    fs::remove_file(&fleet_toml).unwrap();
    fs::remove_file(&fleet_node_token).unwrap();

    // Symlinked fleet.toml node_token_file pointing to a distinct 0600 token must succeed
    #[cfg(unix)]
    {
        let real_fleet_token = secrets_dir.join("real-fleet-node.token");
        write_private(
            &real_fleet_token,
            "distinct_fleet_node_secret_0123456789abcdefghijklmnopqrstuvwxyz",
        );
        let sym_fleet_token = home.join("node-link.token");
        std::os::unix::fs::symlink(&real_fleet_token, &sym_fleet_token).unwrap();
        write_private(
            &fleet_toml,
            "[fleet]\nnode_token_file = \"node-link.token\"\n",
        );
        let fleet_sym_ok = brigade_with_env(
            &[
                "hub",
                "connector",
                "setup",
                "--id",
                "cloud-agent",
                "--target",
                target_s,
                "--runtime-path",
                cloud_rt.to_str().unwrap(),
            ],
            &env,
        );
        assert!(
            fleet_sym_ok.status.success(),
            "symlinked distinct fleet token must succeed: {}",
            stderr(&fleet_sym_ok)
        );
        fs::remove_file(&fleet_toml).unwrap();
        fs::remove_file(&sym_fleet_token).unwrap();

        // Symlinked hub message_token_file must still be rejected by setup
        let sym_hub_token = secrets_dir.join("hub-msg-link.token");
        std::os::unix::fs::symlink(&copied_msg_token, &sym_hub_token).unwrap();
        let mut sym_cloud = cloud_json.clone();
        sym_cloud["hub"]["message_token_file"] = json!(sym_hub_token.to_str().unwrap());
        let sym_cloud_rt = secrets_dir.join("cloud-sym-hub-rt.json");
        write_private(&sym_cloud_rt, &sym_cloud.to_string());
        let sym_hub_rej = brigade_with_env(
            &[
                "hub",
                "connector",
                "setup",
                "--id",
                "cloud-agent",
                "--target",
                target_s,
                "--runtime-path",
                sym_cloud_rt.to_str().unwrap(),
            ],
            &env,
        );
        assert_eq!(
            sym_hub_rej.status.code(),
            Some(2),
            "symlinked hub message_token_file must be rejected"
        );
    }

    // Retired instance (grokbot-memory) sharing state_dir -> rejected
    let retired_packs_dir = target.join(".brigade/grokbot/packs");
    fs::create_dir_all(&retired_packs_dir).unwrap();
    let retired_msg_token = secrets_dir.join("retired-msg-token");
    write_private(
        &retired_msg_token,
        "retired_secret_0123456789abcdefghijklmnopqrstuvwxyz012345",
    );
    let retired_rt = secrets_dir.join("retired-rt.json");
    write_private(
        &retired_rt,
        &json!({
            "schema": "brigade.grokbot-memory.runtime.v1",
            "auth": {
                "audience": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                "resource": "https://retired.example.com/mcp"
            },
            "paths": { "state_dir": cloud_state.to_str().unwrap() },
            "hub": {
                "principal": "agent:grokbot-memory",
                "message_token_file": retired_msg_token.to_str().unwrap()
            }
        })
        .to_string(),
    );
    fs::write(
        retired_packs_dir.join("grokbot-memory.json"),
        json!({
            "schema": "brigade.dot.instance.v1",
            "pack_id": "grokbot-memory",
            "runtime_path": retired_rt.to_str().unwrap()
        })
        .to_string(),
    )
    .unwrap();
    let retired_rej = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--runtime-path",
            cloud_rt.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(
        retired_rej.status.code(),
        Some(2),
        "collision with retired grokbot-memory must be rejected"
    );
}

#[test]
fn hub_connector_doctor_state_dir_and_install_service_self_refusal() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    let secrets_dir = tmp.path().join("secrets");
    let units_dir = tmp.path().join("units");
    let home = tmp.path().join("home");
    fs::create_dir_all(target.join(".brigade")).unwrap();
    fs::write(
        target.join(".brigade/config.toml"),
        "[memory]\nhub_mode = \"dual\"\n",
    )
    .unwrap();
    mkdir_private(&state_dir);
    mkdir_private(&secrets_dir);
    fs::create_dir_all(&units_dir).unwrap();
    mkdir_private(&home);

    let msg_token = secrets_dir.join("msg-token");
    write_private(
        &msg_token,
        "msg_secret_0123456789abcdefghijklmnopqrstuvwxyz0123456789",
    );
    let listener_token = secrets_dir.join("listener-token");
    // Point paths.bin.brigade at the Rust test binary itself
    let rust_bin = env!("CARGO_BIN_EXE_brigade");
    let rt_path = secrets_dir.join("rt.json");
    write_private(
        &rt_path,
        &json!({
            "schema": "brigade.cloud-agent.runtime.v1",
            "auth": { "mode": "token", "token_file": listener_token.to_str().unwrap() },
            "paths": {
                "state_dir": state_dir.to_str().unwrap(),
                "workspace": target.to_str().unwrap(),
                "bin": { "brigade": rust_bin, "git": "/usr/bin/git", "gh": "/usr/bin/gh" }
            },
            "hub": {
                "principal": "agent:cloud-agent",
                "node_id": "44444444-5555-4666-8777-888888888888",
                "message_token_file": msg_token.to_str().unwrap(),
                "poll_seconds": 30,
                "recipients": {}
            }
        })
        .to_string(),
    );

    let env = [("BRIGADE_HOME", home.to_str().unwrap())];
    let target_s = target.to_str().unwrap();
    let setup = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--runtime-path",
            rt_path.to_str().unwrap(),
            "--apply",
        ],
        &env,
    );
    assert!(setup.status.success(), "{}", stderr(&setup));

    // install-service --apply must refuse when bin.brigade resolves to the unported Rust binary
    let svc = brigade_with_env(
        &[
            "hub",
            "connector",
            "install-service",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--apply",
            "--out-dir",
            units_dir.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(
        svc.status.code(),
        Some(2),
        "install-service --apply must refuse self Rust binary"
    );

    // World-writable state_dir (0777) must fail doctor's state check
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let doc = brigade_with_env(
            &[
                "hub",
                "connector",
                "doctor",
                "--id",
                "cloud-agent",
                "--target",
                target_s,
            ],
            &env,
        );
        assert_eq!(doc.status.code(), Some(1));
        let checks: Value = serde_json::from_str(&stdout(&doc)).unwrap();
        let state_check = checks
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["check"] == "state")
            .unwrap();
        assert_eq!(
            state_check["status"], "fail",
            "0777 state_dir must fail state check"
        );
    }
}

#[test]
fn hub_connector_loopback_probe_chunked_utf8_post_body_and_oversize() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    let secrets_dir = tmp.path().join("secrets");
    let home = tmp.path().join("home");
    fs::create_dir_all(&target).unwrap();
    mkdir_private(&state_dir);
    mkdir_private(&secrets_dir);
    mkdir_private(&home);

    // Server 1: verifies POST /mcp sends `{}` with Content-Type: application/json
    // and replies with a chunked response splitting a 4-byte UTF-8 emoji across chunks.
    let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let bind1 = listener1.local_addr().unwrap().to_string();
    let h1 = thread::spawn(move || {
        let (mut stream, _) = listener1.accept().unwrap();
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap();
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.contains("POST /mcp "), "req={req}");
        assert!(
            req.to_ascii_lowercase()
                .contains("content-type: application/json"),
            "req={req}"
        );
        assert!(
            req.ends_with("\r\n\r\n{}"),
            "POST /mcp must send {{}}, got req={req:?}"
        );
        // Split "🚀" (F0 9F 9A 80) across two chunks inside JSON body {"msg":"🚀"}
        let mut resp =
            b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                .to_vec();
        let part1 = b"{\"msg\":\"\xF0\x9F";
        let part2 = b"\x9A\x80\"}";
        resp.extend_from_slice(format!("{:x}\r\n", part1.len()).as_bytes());
        resp.extend_from_slice(part1);
        resp.extend_from_slice(b"\r\n");
        resp.extend_from_slice(format!("{:x}\r\n", part2.len()).as_bytes());
        resp.extend_from_slice(part2);
        resp.extend_from_slice(b"\r\n0\r\n\r\n");
        let _ = stream.write_all(&resp);
    });

    let msg_token = secrets_dir.join("msg-token");
    write_private(
        &msg_token,
        "msg_secret_0123456789abcdefghijklmnopqrstuvwxyz0123456789",
    );
    let listener_token = secrets_dir.join("listener-token");
    let rt_path = secrets_dir.join("rt.json");
    write_private(
        &rt_path,
        &json!({
            "schema": "brigade.cloud-agent.runtime.v1",
            "auth": { "mode": "token", "token_file": listener_token.to_str().unwrap() },
            "paths": {
                "state_dir": state_dir.to_str().unwrap(),
                "workspace": target.to_str().unwrap(),
                "bin": { "brigade": "/usr/local/bin/brigade", "git": "/usr/bin/git", "gh": "/usr/bin/gh" }
            },
            "hub": {
                "principal": "agent:cloud-agent",
                "node_id": "55555555-6666-4777-8888-999999999999",
                "message_token_file": msg_token.to_str().unwrap(),
                "poll_seconds": 30,
                "recipients": {}
            }
        })
        .to_string(),
    );

    let env = [("BRIGADE_HOME", home.to_str().unwrap())];
    let target_s = target.to_str().unwrap();
    let setup1 = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--bind",
            &bind1,
            "--runtime-path",
            rt_path.to_str().unwrap(),
            "--apply",
        ],
        &env,
    );
    assert!(setup1.status.success(), "{}", stderr(&setup1));

    let can1 = brigade_with_env(
        &[
            "hub",
            "connector",
            "canary",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
        ],
        &env,
    );
    assert!(
        can1.status.success(),
        "stdout={} stderr={}",
        stdout(&can1),
        stderr(&can1)
    );
    h1.join().unwrap();

    // Server 2: sends >65,536-byte body -> canary must fail closed (not truncate silently)
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let bind2 = listener2.local_addr().unwrap().to_string();
    let h2 = thread::spawn(move || {
        let (mut stream, _) = listener2.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let big = "a".repeat(70_000);
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big}",
            big.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    });

    let setup2 = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
            "--bind",
            &bind2,
            "--runtime-path",
            rt_path.to_str().unwrap(),
            "--apply",
        ],
        &env,
    );
    assert!(setup2.status.success(), "{}", stderr(&setup2));

    let can2 = brigade_with_env(
        &[
            "hub",
            "connector",
            "canary",
            "--id",
            "cloud-agent",
            "--target",
            target_s,
        ],
        &env,
    );
    assert_eq!(
        can2.status.code(),
        Some(1),
        "oversized >64KiB body must fail closed"
    );
    h2.join().unwrap();
}

#[cfg(unix)]
#[test]
fn hub_connector_pass2_fleet_strict_duet_dot_isolation_and_planned_token_checks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let target = root.join("target");
    let home = root.join("home");
    let rt_dir = root.join("rt");
    mkdir_private(&target);
    mkdir_private(&home);
    mkdir_private(&rt_dir);

    let msg_tok = rt_dir.join("msg.token");
    write_private(
        &msg_tok,
        "msg_token_pass2_unique_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    let planned_listener = rt_dir.join("planned-listener.token");
    let state_dir = rt_dir.join("state");
    mkdir_private(&state_dir);

    let make_cloud_rt = |deny: Value, token_file: &Path| {
        json!({
            "schema": "brigade.cloud-agent.runtime.v1",
            "auth": {"mode": "token", "token_file": token_file.to_str().unwrap()},
            "paths": {
                "state_dir": state_dir.to_str().unwrap(),
                "workspace": target.to_str().unwrap(),
                "bin": {"brigade": "/usr/local/bin/brigade", "git": "/usr/bin/git", "gh": "/usr/bin/gh"}
            },
            "hub": {
                "principal": "agent:cloud-agent",
                "node_id": "11111111-1111-4111-8111-111111111111",
                "message_token_file": msg_tok.to_str().unwrap(),
                "poll_seconds": 30,
                "recipients": {}
            },
            "tool_grants": {
                "classes": ["read", "messaging"],
                "deny": deny
            }
        })
    };

    // Finding #6: cloud-agent rejects "message_status" in tool_grants.deny, accepts "message_send"
    let bad_deny_rt = rt_dir.join("bad-deny.json");
    write_private(
        &bad_deny_rt,
        &serde_json::to_string_pretty(&make_cloud_rt(json!(["message_status"]), &planned_listener))
            .unwrap(),
    );
    let env_clean = [("BRIGADE_HOME", home.to_str().unwrap())];
    let bad_deny = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            "127.0.0.1:8783",
            "--runtime-path",
            bad_deny_rt.to_str().unwrap(),
        ],
        &env_clean,
    );
    assert_eq!(
        bad_deny.status.code(),
        Some(2),
        "message_status must be rejected in cloud-agent tool_grants.deny"
    );

    let ok_rt = rt_dir.join("ok-cloud.json");
    write_private(
        &ok_rt,
        &serde_json::to_string_pretty(&make_cloud_rt(json!(["message_send"]), &planned_listener))
            .unwrap(),
    );
    let ok_preview = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            "127.0.0.1:8783",
            "--runtime-path",
            ok_rt.to_str().unwrap(),
        ],
        &env_clean,
    );
    assert!(ok_preview.status.success(), "{}", stderr(&ok_preview));

    // Finding #1: all 3 fleet env vars set + malformed fleet.toml must still fail closed
    write_private(&home.join("fleet.toml"), "[fleet\nbroken = true\n");
    let env_all_three = [
        ("BRIGADE_HOME", home.to_str().unwrap()),
        ("BRIGADE_FLEET_HUB_URL", "http://127.0.0.1:1"),
        (
            "BRIGADE_FLEET_TOKEN",
            "admin_tok_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (
            "BRIGADE_FLEET_NODE_TOKEN",
            "node_tok_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
    ];
    let bad_toml = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            "127.0.0.1:8783",
            "--runtime-path",
            ok_rt.to_str().unwrap(),
        ],
        &env_all_three,
    );
    assert_eq!(
        bad_toml.status.code(),
        Some(2),
        "malformed fleet.toml must fail closed even when all 3 fleet env vars are set"
    );

    // Relative BRIGADE_HOME with all 3 fleet env vars set must also fail closed
    let env_rel_home = [
        ("BRIGADE_HOME", "relative/brigade-home"),
        ("BRIGADE_FLEET_HUB_URL", "http://127.0.0.1:1"),
        (
            "BRIGADE_FLEET_TOKEN",
            "admin_tok_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (
            "BRIGADE_FLEET_NODE_TOKEN",
            "node_tok_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ),
    ];
    let rel_home = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            "127.0.0.1:8783",
            "--runtime-path",
            ok_rt.to_str().unwrap(),
        ],
        &env_rel_home,
    );
    assert_eq!(
        rel_home.status.code(),
        Some(2),
        "relative BRIGADE_HOME must fail closed even when all 3 fleet env vars are set"
    );

    // Finding #4a: dangling fleet token symlink pointing at not-yet-created planned listener path
    let dangling_link = home.join("dangling-node.token");
    symlink(&planned_listener, &dangling_link).unwrap();
    write_private(
        &home.join("fleet.toml"),
        &format!(
            "[fleet]\nnode_token_file = \"{}\"\n",
            dangling_link.to_str().unwrap()
        ),
    );
    let dangling_collision = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            "127.0.0.1:8783",
            "--runtime-path",
            ok_rt.to_str().unwrap(),
        ],
        &env_clean,
    );
    assert_eq!(
        dangling_collision.status.code(),
        Some(2),
        "dangling fleet token symlink to planned listener path must be rejected in dry-run"
    );
    let _ = fs::remove_file(home.join("fleet.toml"));

    // Finding #4b: non-NotFound symlink_metadata error (EACCES) on planned token_file fails closed
    let locked_dir = root.join("locked-dir");
    mkdir_private(&locked_dir);
    let unreadable_tok = locked_dir.join("listener.token");
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let eacces_rt = rt_dir.join("eacces.json");
    write_private(
        &eacces_rt,
        &serde_json::to_string_pretty(&make_cloud_rt(json!([]), &unreadable_tok)).unwrap(),
    );
    let eacces_res = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            "127.0.0.1:8783",
            "--runtime-path",
            eacces_rt.to_str().unwrap(),
        ],
        &env_clean,
    );
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        eacces_res.status.code(),
        Some(2),
        "EACCES on planned token_file must fail closed instead of treating as missing"
    );

    // Finding #2: dispatch-enabled duet sharing paths.fleet_config with dot must fail isolation
    let shared_fleet_cfg = rt_dir.join("shared-fleet.toml");
    write_private(&shared_fleet_cfg, "[fleet]\n");
    let dot_msg = rt_dir.join("dot-msg.token");
    let duet_msg = rt_dir.join("duet-msg.token");
    write_private(
        &dot_msg,
        "dot_msg_token_unique_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    write_private(
        &duet_msg,
        "duet_msg_token_unique_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let dot_state = rt_dir.join("dot-state");
    let duet_state = rt_dir.join("duet-state");
    mkdir_private(&dot_state);
    mkdir_private(&duet_state);

    let dot_rt = rt_dir.join("dot.json");
    write_private(
        &dot_rt,
        &serde_json::to_string_pretty(&json!({
            "schema": "brigade.dot.runtime.v1",
            "dispatch_enabled": true,
            "events_enabled": false,
            "messaging_enabled": true,
            "digest_pr_repo": "escoffier-labs/brigadestack",
            "callback_hosts": ["dot.example.test"],
            "owner_authorization": {"version": "1", "text": "approved"},
            "auth": {
                "team_domain": "dot.cloudflareaccess.com",
                "issuer": "https://dot.cloudflareaccess.com",
                "audience": "a".repeat(64),
                "resource": "https://dot.example.test/mcp",
                "approved_email": "dot@example.test"
            },
            "paths": {
                "state_dir": dot_state.to_str().unwrap(),
                "workspace": target.to_str().unwrap(),
                "fleet_config": shared_fleet_cfg.to_str().unwrap(),
                "bin": {
                    "t3_fleet": "/usr/local/bin/t3-fleet",
                    "brigade": "/usr/local/bin/brigade",
                    "git": "/usr/bin/git",
                    "gh": "/usr/bin/gh"
                }
            },
            "hub": {
                "principal": "agent:dot",
                "node_id": "22222222-2222-4222-8222-222222222222",
                "message_token_file": dot_msg.to_str().unwrap(),
                "poll_seconds": 30,
                "recipients": {}
            }
        }))
        .unwrap(),
    );
    let dot_setup = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "dot",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            "127.0.0.1:8779",
            "--runtime-path",
            dot_rt.to_str().unwrap(),
            "--apply",
        ],
        &env_clean,
    );
    assert!(dot_setup.status.success(), "{}", stderr(&dot_setup));

    let duet_rt = rt_dir.join("duet.json");
    write_private(
        &duet_rt,
        &serde_json::to_string_pretty(&json!({
            "schema": "brigade.duet.runtime.v1",
            "messaging_enabled": true,
            "digest_pr_repo": "escoffier-labs/brigadestack",
            "dispatch_enabled": true,
            "owner_authorization": {"version": "1", "text": "approved"},
            "auth": {
                "team_domain": "duet.cloudflareaccess.com",
                "issuer": "https://duet.cloudflareaccess.com",
                "audience": "b".repeat(64),
                "resource": "https://duet.example.test/mcp",
                "approved_email": "duet@example.test"
            },
            "paths": {
                "state_dir": duet_state.to_str().unwrap(),
                "workspace": target.to_str().unwrap(),
                "fleet_config": shared_fleet_cfg.to_str().unwrap(),
                "bin": {
                    "t3_fleet": "/usr/local/bin/t3-fleet",
                    "brigade": "/usr/local/bin/brigade",
                    "git": "/usr/bin/git",
                    "gh": "/usr/bin/gh"
                }
            },
            "hub": {
                "principal": "agent:duet",
                "node_id": "33333333-3333-4333-8333-333333333333",
                "message_token_file": duet_msg.to_str().unwrap(),
                "poll_seconds": 30,
                "recipients": {}
            }
        }))
        .unwrap(),
    );
    let duet_shared = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "duet",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            "127.0.0.1:8780",
            "--runtime-path",
            duet_rt.to_str().unwrap(),
        ],
        &env_clean,
    );
    assert_eq!(
        duet_shared.status.code(),
        Some(2),
        "dispatch-enabled duet sharing paths.fleet_config with dot must be rejected"
    );
}

#[cfg(unix)]
#[test]
fn hub_connector_pass2_install_service_binary_wrapper_and_doctor_cards_ancestors() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let target = root.join("target");
    let home = root.join("home");
    let rt_dir = root.join("rt");
    let bin_dir = root.join("bin");
    mkdir_private(&target);
    mkdir_private(&home);
    mkdir_private(&rt_dir);
    mkdir_private(&bin_dir);

    let msg_tok = rt_dir.join("msg.token");
    write_private(
        &msg_tok,
        "msg_token_pass2_svc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    let listener_tok = rt_dir.join("listener.token");
    write_private(
        &listener_tok,
        "listener_tok_pass2_svc_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    );
    let unsafe_parent = root.join("unsafe-parent");
    fs::create_dir_all(&unsafe_parent).unwrap();
    fs::set_permissions(&unsafe_parent, fs::Permissions::from_mode(0o777)).unwrap();
    let absent_state = unsafe_parent.join("state-not-yet-created");

    let copied_bin = bin_dir.join("brigade-copy");
    fs::copy(env!("CARGO_BIN_EXE_brigade"), &copied_bin).unwrap();
    let sh_wrapper = bin_dir.join("brigade-wrap");
    fs::write(
        &sh_wrapper,
        "#!/bin/sh\nexec /usr/local/bin/brigade \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&sh_wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    let py_script = bin_dir.join("brigade-py");
    fs::write(&py_script, "#!/opt/venv/bin/python3\nimport sys\n").unwrap();
    fs::set_permissions(&py_script, fs::Permissions::from_mode(0o755)).unwrap();

    let rt_path = rt_dir.join("cloud.json");
    let write_rt = |bin_brigade: &Path| {
        write_private(
            &rt_path,
            &serde_json::to_string_pretty(&json!({
                "schema": "brigade.cloud-agent.runtime.v1",
                "auth": {"mode": "token", "token_file": listener_tok.to_str().unwrap()},
                "paths": {
                    "state_dir": absent_state.to_str().unwrap(),
                    "workspace": target.to_str().unwrap(),
                    "bin": {
                        "brigade": bin_brigade.to_str().unwrap(),
                        "git": "/usr/bin/git",
                        "gh": "/usr/bin/gh"
                    }
                },
                "hub": {
                    "principal": "agent:cloud-agent",
                    "node_id": "44444444-4444-4444-8444-444444444444",
                    "message_token_file": msg_tok.to_str().unwrap(),
                    "poll_seconds": 30,
                    "recipients": {}
                }
            }))
            .unwrap(),
        );
    };

    let env = [("BRIGADE_HOME", home.to_str().unwrap())];
    write_rt(&copied_bin);
    let setup = brigade_with_env(
        &[
            "hub",
            "connector",
            "setup",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            "127.0.0.1:8783",
            "--runtime-path",
            rt_path.to_str().unwrap(),
            "--apply",
        ],
        &env,
    );
    assert!(setup.status.success(), "{}", stderr(&setup));

    // Finding #3a: copied Rust ELF binary refused in both preview and --apply
    let svc_copy = brigade_with_env(
        &[
            "hub",
            "connector",
            "install-service",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(
        svc_copy.status.code(),
        Some(2),
        "copied Rust binary must be refused by install-service"
    );

    // Finding #3b: shell wrapper refused
    write_rt(&sh_wrapper);
    let svc_wrap = brigade_with_env(
        &[
            "hub",
            "connector",
            "install-service",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
        ],
        &env,
    );
    assert_eq!(
        svc_wrap.status.code(),
        Some(2),
        "non-Python shell wrapper must be refused by install-service"
    );

    // Finding #3c: Python console script emits `<python> -m brigade hub connector serve ...`
    write_rt(&py_script);
    let svc_py = brigade_with_env(
        &[
            "hub",
            "connector",
            "install-service",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
        ],
        &env,
    );
    assert!(svc_py.status.success(), "{}", stderr(&svc_py));
    assert!(
        stdout(&svc_py).contains("ExecStart=/opt/venv/bin/python3 -m brigade hub connector serve"),
        "expected python module_argv ExecStart, got:\n{}",
        stdout(&svc_py)
    );

    // Node-shebang npm launcher is also supported and invokes the launcher directly
    let node_launcher = bin_dir.join("brigade-node");
    fs::write(&node_launcher, "#!/usr/bin/env node\nconsole.log('npm');\n").unwrap();
    fs::set_permissions(&node_launcher, fs::Permissions::from_mode(0o755)).unwrap();
    write_rt(&node_launcher);
    let svc_node = brigade_with_env(
        &[
            "hub",
            "connector",
            "install-service",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
        ],
        &env,
    );
    assert!(svc_node.status.success(), "{}", stderr(&svc_node));
    assert!(
        stdout(&svc_node).contains(&format!(
            "ExecStart={} hub connector serve",
            node_launcher.display()
        )),
        "expected node launcher ExecStart, got:\n{}",
        stdout(&svc_node)
    );
    write_rt(&py_script);

    // Finding #7 + #5a: absent state_dir under 0777 parent fails `state`,
    // and unreadable memory/cards fails `local-cards`
    let cards_dir = target.join("memory").join("cards");
    fs::create_dir_all(&cards_dir).unwrap();
    fs::set_permissions(&cards_dir, fs::Permissions::from_mode(0o000)).unwrap();
    let doc1 = brigade_with_env(
        &[
            "hub",
            "connector",
            "doctor",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
        ],
        &env,
    );
    fs::set_permissions(&cards_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(doc1.status.code(), Some(1));
    let rows1: Vec<Value> = serde_json::from_str(&stdout(&doc1)).unwrap();
    let state_row = rows1.iter().find(|r| r["check"] == "state").unwrap();
    assert_eq!(
        state_row["status"], "fail",
        "absent state_dir under 0777 parent must fail state check"
    );
    let cards_row = rows1.iter().find(|r| r["check"] == "local-cards").unwrap();
    assert_eq!(
        cards_row["status"], "fail",
        "unreadable memory/cards must fail closed"
    );

    // Finding #5b: symlink cycle inside memory/cards does not hang and reports ok
    symlink(&cards_dir, cards_dir.join("self-loop")).unwrap();
    fs::set_permissions(&unsafe_parent, fs::Permissions::from_mode(0o700)).unwrap();
    let doc2 = brigade_with_env(
        &[
            "hub",
            "connector",
            "doctor",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
        ],
        &env,
    );
    let rows2: Vec<Value> = serde_json::from_str(&stdout(&doc2)).unwrap();
    let state_row2 = rows2.iter().find(|r| r["check"] == "state").unwrap();
    assert_eq!(state_row2["status"], "ok");
    let cards_row2 = rows2.iter().find(|r| r["check"] == "local-cards").unwrap();
    assert_eq!(cards_row2["status"], "ok");

    // Symlinked .md card inside memory/cards must fail `local-cards`
    let linked_target = root.join("external-card.md");
    fs::write(&linked_target, "# linked card\n").unwrap();
    symlink(&linked_target, cards_dir.join("linked.md")).unwrap();
    let doc3 = brigade_with_env(
        &[
            "hub",
            "connector",
            "doctor",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
        ],
        &env,
    );
    let rows3: Vec<Value> = serde_json::from_str(&stdout(&doc3)).unwrap();
    let cards_row3 = rows3.iter().find(|r| r["check"] == "local-cards").unwrap();
    assert_eq!(
        cards_row3["status"], "fail",
        "symlinked .md card must fail local-cards check"
    );
}
