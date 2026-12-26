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

fn write_private(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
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

    // `serve` and unknown subcommands exit 3 (NotPorted)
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
    assert_eq!(serve.status.code(), Some(i32::from(EXIT_NOT_PORTED)));

    let unported = brigade_with_env(&["hub", "unknown-cmd"], &[]);
    assert_eq!(unported.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
}

#[test]
fn hub_connector_setup_update_install_service_doctor_canary_and_remove() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    let units_dir = tmp.path().join("units");
    let home = tmp.path().join("home");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&units_dir).unwrap();
    fs::create_dir_all(&home).unwrap();

    // Start mock /mcp listener returning 401 (expected by doctor + canary = 2 requests)
    let (mcp_bind, mcp_handle) =
        spawn_single_server("401 Unauthorized", r#"{"error":"unauthorized"}"#.into(), 2);

    // Start mock Fleet Hub returning principal identity for POST /messages
    let (hub_bind, hub_handle) =
        spawn_single_server("200 OK", r#"{"principal":"agent:cloud"}"#.into(), 1);
    let hub_url = format!("http://{hub_bind}");

    // Private message token (never printed)
    let msg_token_secret = "msg_token_secret_0123456789abcdefghijklmnopqrstuvwxyz";
    let msg_token_path = tmp.path().join("hub-message-token");
    write_private(&msg_token_path, msg_token_secret);

    let listener_token_path = tmp.path().join("listener-token");
    let runtime_path = tmp.path().join("cloud-agent-runtime.json");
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
            "principal": "agent:cloud",
            "node_id": "node-test-1234",
            "message_token_file": msg_token_path.to_str().unwrap(),
            "poll_seconds": 30,
            "recipients": {},
        }
    });
    write_private(&runtime_path, &runtime_json.to_string());

    // Hosted runtime missing `paths.bin` must be rejected by setup (exit 2).
    let bad_runtime_path = tmp.path().join("bad-runtime.json");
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
            "principal": "agent:cloud",
            "node_id": "node-test-1234",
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
    assert!(checks.iter().all(|c| c["status"] == "ok"), "{checks:?}");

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
