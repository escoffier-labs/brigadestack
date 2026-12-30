//! Wave 7 parity tests for `fleet flush` / `fleet nodes revoke`,
//! `hub connector serve` access/JWKS auth mode, and `evidence controls` v2.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use brigade_verify_engine::sha256::sha256_hex;
use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn brigade_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(brigade_bin());
    cmd.env("HOME", home)
        .env("BRIGADE_HOME", home.join(".brigade"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env_remove("BRIGADE_FLEET_HUB_URL")
        .env_remove("BRIGADE_FLEET_TOKEN")
        .env_remove("BRIGADE_FLEET_NODE_TOKEN")
        .env_remove("BRIGADE_FLEET_NODE_ID");
    cmd
}

struct MockServer {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn spawn<F>(handler: F) -> Self
    where
        F: Fn(&str, &str, &str) -> (u16, String, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://127.0.0.1:{}", addr.port());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let mut header_end = None;
                        let mut content_len = 0usize;
                        while let Ok(n) = stream.read(&mut chunk) {
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = Some(pos + 4);
                                    let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                                    for line in hdr_str.lines() {
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.eq_ignore_ascii_case("content-length") {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(he) = header_end {
                                if buf.len() >= he + content_len {
                                    break;
                                }
                            }
                        }
                        let he = header_end.unwrap_or(buf.len());
                        let hdr_str = String::from_utf8_lossy(&buf[..he]);
                        let first_line = hdr_str.lines().next().unwrap_or("");
                        let mut parts = first_line.split_whitespace();
                        let method = parts.next().unwrap_or("GET");
                        let path = parts.next().unwrap_or("/");
                        let body =
                            String::from_utf8_lossy(&buf[he..buf.len().min(he + content_len)])
                                .into_owned();
                        let (status, content_type, resp_body) = handler(method, path, &body);
                        let reason = match status {
                            200 => "OK",
                            400 => "Bad Request",
                            401 => "Unauthorized",
                            _ => "Error",
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn write_node_toml(home: &Path, node_id: &str) {
    let dir = home.join(".brigade");
    std::fs::create_dir_all(&dir).unwrap();
    let content = format!(
        "node_id = \"{node_id}\"\nhostname = \"test-host\"\nplatform = \"linux\"\nroles = []\n"
    );
    std::fs::write(dir.join("node.toml"), content).unwrap();
}

#[test]
fn fleet_flush_drains_spool_keeps_persistent_lock_and_sanitizes_node_id() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_clone = Arc::clone(&received);

    let srv = MockServer::spawn(move |method, path, body| {
        assert_eq!(method, "POST");
        assert!(path.ends_with("/events"), "unexpected path={path}");
        let parsed: Value = serde_json::from_str(body).unwrap();
        recv_clone.lock().unwrap().push(parsed);
        (200, "application/json".into(), r#"{"ok":true}"#.into())
    });

    let node_id = "11111111-2222-4333-8444-555555555555";
    write_node_toml(home, node_id);
    let spool_dir = home.join(".brigade/fleet-spool");
    std::fs::create_dir_all(&spool_dir).unwrap();
    let spool = spool_dir.join(format!("{node_id}.jsonl"));
    std::fs::write(
        &spool,
        format!(
            "{{\"node_id\":\"{node_id}\",\"run_id\":\"r1\",\"sequence\":1,\"state\":\"ok\"}}\n\
             {{\"node_id\":\"{node_id}\",\"run_id\":\"r1\",\"sequence\":2,\"state\":\"ok\"}}\n"
        ),
    )
    .unwrap();

    let out = brigade_cmd(home)
        .env("BRIGADE_FLEET_HUB_URL", &srv.url)
        .env("BRIGADE_FLEET_TOKEN", "test-fleet-token")
        .args(["fleet", "flush"])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("flushed 2 spooled event(s) for node {node_id}")),
        "stdout={stdout}"
    );

    // Spool is drained, persistent <spool>.lock file is NOT unlinked on drop.
    assert!(!spool.exists(), "spool should be removed after full drain");
    let lock_file = spool_dir.join(format!("{node_id}.jsonl.lock"));
    assert!(
        lock_file.exists(),
        "persistent <spool>.lock must remain after flush"
    );

    let batches = received.lock().unwrap();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].as_array().unwrap().len(), 2);
}

#[test]
fn fleet_flush_bisects_poison_writes_dead_letter_with_event_omitted_and_matches_python_digest() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let srv = MockServer::spawn(move |_method, _path, body| {
        let parsed: Value = serde_json::from_str(body).unwrap();
        let events = parsed.as_array().unwrap();
        let has_poison = events.iter().any(|e| e.get("poison").is_some());
        if has_poison {
            (
                400,
                "application/json".into(),
                r#"{"error":"bad event"}"#.into(),
            )
        } else {
            (200, "application/json".into(), r#"{"ok":true}"#.into())
        }
    });

    let node_id = "22222222-3333-4444-8555-666666666666";
    write_node_toml(home, node_id);
    let spool_dir = home.join(".brigade/fleet-spool");
    std::fs::create_dir_all(&spool_dir).unwrap();
    let spool = spool_dir.join(format!("{node_id}.jsonl"));

    // One oversized (>16 KiB) poison event + one valid event.
    let big_pad = "x".repeat(17_000);
    let poison_event = json!({
        "node_id": node_id,
        "run_id": "run-poison",
        "sequence": 1,
        "poison": true,
        "blob": big_pad,
    });
    let good_event = json!({
        "node_id": node_id,
        "run_id": "run-good",
        "sequence": 2,
        "state": "completed",
    });
    std::fs::write(&spool, format!("{}\n{}\n", poison_event, good_event)).unwrap();

    let out = brigade_cmd(home)
        .env("BRIGADE_FLEET_HUB_URL", &srv.url)
        .env("BRIGADE_FLEET_TOKEN", "test-fleet-token")
        .args(["fleet", "flush"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("flushed 1 spooled event(s) for node {node_id}")),
        "stdout={stdout}"
    );

    // Dead-letter path uses spool.stem -> <node_id>.rejected.jsonl
    let dead_letter = spool_dir.join(format!("{node_id}.rejected.jsonl"));
    assert!(
        dead_letter.exists(),
        "dead-letter file should exist at spool.stem.rejected.jsonl"
    );
    let dl_text = std::fs::read_to_string(&dead_letter).unwrap();
    let dl_rec: Value = serde_json::from_str(dl_text.lines().next().unwrap()).unwrap();
    assert_eq!(dl_rec["event_omitted"].as_bool(), Some(true));
    assert!(
        dl_rec.get("event").is_none(),
        "oversized event body must be omitted"
    );
    assert_eq!(dl_rec["run_id"].as_str(), Some("run-poison"));
    assert_eq!(dl_rec["node_id"].as_str(), Some(node_id));
    assert!(dl_rec["rejected_at"].as_str().is_some());
    assert_eq!(dl_rec["fingerprint"].as_str().unwrap().len(), 64);

    // Python interop verification: ensure SHA-256 over json.dumps(ev, sort_keys=True) matches!
    if let Ok(py_out) = Command::new("python3")
        .args([
            "-c",
            "import hashlib, json, sys; ev=json.loads(sys.stdin.read()); print(hashlib.sha256(json.dumps(ev, sort_keys=True).encode()).hexdigest())",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(poison_event.to_string().as_bytes())?;
            child.wait_with_output()
        })
    {
        if py_out.status.success() {
            let py_digest = String::from_utf8_lossy(&py_out.stdout).trim().to_string();
            assert_eq!(
                dl_rec["fingerprint"].as_str().unwrap(),
                py_digest,
                "Rust dead-letter fingerprint must match Python json.dumps(sort_keys=True) SHA-256"
            );
        }
    }
}

#[test]
fn fleet_flush_refuses_dangling_symlink_and_status_reports_stuck_warning() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let node_id = "33333333-4444-4555-8666-777777777777";
    write_node_toml(home, node_id);
    let spool_dir = home.join(".brigade/fleet-spool");
    std::fs::create_dir_all(&spool_dir).unwrap();

    let srv = MockServer::spawn(|_m, path, _b| {
        if path.contains("/runs") || path.contains("/status") {
            (200, "application/json".into(), r#"{"runs":[]}"#.into())
        } else {
            (200, "application/json".into(), r#"{"ok":true}"#.into())
        }
    });

    #[cfg(unix)]
    {
        let dangling = spool_dir.join(format!("{node_id}.jsonl"));
        std::os::unix::fs::symlink(home.join("does-not-exist.jsonl"), &dangling).unwrap();
        let out = brigade_cmd(home)
            .env("BRIGADE_FLEET_HUB_URL", &srv.url)
            .env("BRIGADE_FLEET_TOKEN", "test-fleet-token")
            .args(["fleet", "flush"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "dangling symlink spool must fail closed; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("symlink"), "stderr={stderr}");
        let _ = std::fs::remove_file(&dangling);
    }

    // Stuck marker uses spool.stem -> <node_id>.stuck.jsonl with head_poison_count
    // alongside a regular spool file.
    std::fs::write(
        spool_dir.join(format!("{node_id}.jsonl")),
        "{\"run_id\":\"stuck-1\"}\n",
    )
    .unwrap();
    std::fs::write(
        spool_dir.join(format!("{node_id}.stuck.jsonl")),
        "{\"head_poison_count\":3}\n",
    )
    .unwrap();
    let st_out = brigade_cmd(home)
        .env("BRIGADE_FLEET_HUB_URL", &srv.url)
        .env("BRIGADE_FLEET_TOKEN", "test-fleet-token")
        .args(["fleet", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        st_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&st_out.stderr)
    );
    let st_json: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    let warn = st_json["warning"].as_str().unwrap_or("");
    assert!(
        warn.contains("3 consecutive rejections"),
        "expected stuck warning in fleet status JSON, got: {st_json}"
    );
}

#[test]
fn fleet_nodes_revoke_calls_hub_and_returns_json() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let srv = MockServer::spawn(|method, path, body| {
        assert_eq!(method, "POST");
        assert_eq!(path, "/nodes");
        let v: Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["action"].as_str(), Some("revoke"));
        assert_eq!(v["node_id"].as_str(), Some("worker-9"));
        (
            200,
            "application/json".into(),
            r#"{"node_id":"worker-9","revoked_at":"2026-01-01T00:00:00Z"}"#.into(),
        )
    });
    let out = brigade_cmd(home)
        .env("BRIGADE_FLEET_HUB_URL", &srv.url)
        .env("BRIGADE_FLEET_TOKEN", "test-fleet-token")
        .args(["fleet", "nodes", "revoke", "worker-9", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["node_id"].as_str(), Some("worker-9"));

    // Without a configured hub, `fleet nodes revoke` exits 1 (not exit 3 NotPorted).
    let no_hub = brigade_cmd(home)
        .env_remove("BRIGADE_FLEET_HUB_URL")
        .env_remove("BRIGADE_FLEET_TOKEN")
        .args(["fleet", "nodes", "revoke", "n1"])
        .output()
        .unwrap();
    assert_eq!(no_hub.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&no_hub.stderr).contains("no fleet hub configured"),
        "stderr={}",
        String::from_utf8_lossy(&no_hub.stderr)
    );

    // Without a configured connector, `hub connector serve --id dot` exits 2 (not exit 3 NotPorted).
    let no_dot = brigade_cmd(home)
        .args(["hub", "connector", "serve", "--id", "dot"])
        .output()
        .unwrap();
    assert_eq!(no_dot.status.code(), Some(2));
    assert!(
        !String::from_utf8_lossy(&no_dot.stderr).contains("not ported yet"),
        "stderr={}",
        String::from_utf8_lossy(&no_dot.stderr)
    );
}

#[test]
fn hub_connector_serve_access_jwks_metadata_and_auth_rejection() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let jwks_body = json!({
        "keys": [{
            "kty": "RSA",
            "kid": "test-kid-1",
            "alg": "RS256",
            "use": "sig",
            "n": "AQAB",
            "e": "AQAB"
        }]
    })
    .to_string();
    let jwks_srv = MockServer::spawn(move |_method, _path, _body| {
        (200, "application/json".into(), jwks_body.clone())
    });
    let jwks_url = format!("{}/cdn-cgi/access/certs", jwks_srv.url);

    // Pick a free loopback port for the connector listener.
    let probe_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let conn_port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);

    let workspace = tmp.path().join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    let state_dir = tmp.path().join("duet-state");
    let secrets_dir = tmp.path().join("secrets");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&secrets_dir).unwrap();
    let bhome = home.join(".brigade");
    std::fs::create_dir_all(&bhome).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::set_permissions(&secrets_dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::set_permissions(&bhome, std::fs::Permissions::from_mode(0o700));
    }
    let msg_token = secrets_dir.join("duet-msg-token");
    std::fs::write(
        &msg_token,
        "duet_msg_secret_value_0123456789abcdefghijklmnopqrstuvwxyz\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&msg_token, std::fs::Permissions::from_mode(0o600));
    }

    let audience = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let rt_path = secrets_dir.join("duet-runtime.json");
    let rt_json = json!({
        "schema": "brigade.duet.runtime.v1",
        "messaging_enabled": true,
        "digest_pr_repo": "acme/demo",
        "tool_grants": {
            "classes": ["read"],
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
            "state_dir": state_dir.to_str().unwrap(),
            "workspace": workspace.to_str().unwrap(),
            "bin": { "brigade": "/usr/local/bin/brigade", "git": "/usr/bin/git", "gh": "/usr/bin/gh" }
        },
        "hub": {
            "principal": "agent:duet",
            "node_id": "22222222-3333-4444-8555-666666666666",
            "message_token_file": msg_token.to_str().unwrap(),
            "poll_seconds": 30,
            "recipients": {}
        }
    });
    std::fs::write(&rt_path, rt_json.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&rt_path, std::fs::Permissions::from_mode(0o600));
    }

    let bind_arg = format!("127.0.0.1:{conn_port}");
    let setup_out = brigade_cmd(home)
        .args([
            "hub",
            "connector",
            "setup",
            "--id",
            "duet",
            "--target",
            workspace.to_str().unwrap(),
            "--runtime-path",
            rt_path.to_str().unwrap(),
            "--bind",
            &bind_arg,
            "--apply",
        ])
        .output()
        .unwrap();
    assert_eq!(
        setup_out.status.code(),
        Some(0),
        "setup stderr={}",
        String::from_utf8_lossy(&setup_out.stderr)
    );

    let mut child = brigade_cmd(home)
        .env("BRIGADE_CONNECTOR_JWKS_URL", &jwks_url)
        .args([
            "hub",
            "connector",
            "serve",
            "--id",
            "duet",
            "--target",
            workspace.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for listener readiness (up to 3s).
    let mut connected = None;
    for _ in 0..60 {
        if let Ok(s) = std::net::TcpStream::connect(("127.0.0.1", conn_port)) {
            connected = Some(s);
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let mut s1 = match connected {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            panic!(
                "connector access-mode server should listen; stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    };

    // 1. Metadata endpoint returns 200 with RFC 9728 fields.
    write!(
        s1,
        "GET /.well-known/oauth-protected-resource/mcp HTTP/1.1\r\nHost: 127.0.0.1:{conn_port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut resp1 = String::new();
    s1.read_to_string(&mut resp1).unwrap();
    assert!(resp1.starts_with("HTTP/1.1 200"), "resp1={resp1}");
    assert!(
        resp1.contains("\"authorization_servers\"")
            && resp1.contains("\"resource\":\"https://duet.example.com/mcp\""),
        "resp1={resp1}"
    );

    // 2. Unauthenticated POST /mcp returns 401 + WWW-Authenticate + authentication_required.
    let mut s2 = std::net::TcpStream::connect(("127.0.0.1", conn_port)).unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#;
    write!(
        s2,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{conn_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut resp2 = String::new();
    s2.read_to_string(&mut resp2).unwrap();
    assert!(resp2.starts_with("HTTP/1.1 401"), "resp2={resp2}");
    assert!(
        resp2.contains("WWW-Authenticate: Bearer resource_metadata="),
        "resp2={resp2}"
    );
    assert!(resp2.contains("request_denied"), "resp2={resp2}");

    // 3. Forged CF-Access-JWT-Assertion returns 401 without leaking details.
    let mut s3 = std::net::TcpStream::connect(("127.0.0.1", conn_port)).unwrap();
    write!(
        s3,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{conn_port}\r\nContent-Type: application/json\r\nCF-Access-JWT-Assertion: not.a.jwt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut resp3 = String::new();
    s3.read_to_string(&mut resp3).unwrap();
    assert!(resp3.starts_with("HTTP/1.1 401"), "resp3={resp3}");
    assert!(resp3.contains("request_denied"), "resp3={resp3}");

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn evidence_controls_v2_evaluates_honestly_and_never_emits_false_evidenced_passed() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();
    let target = tmp.path().join("repo");
    std::fs::create_dir_all(&target).unwrap();

    // 1. Empty workspace: all 12 claims present, zero false evidenced_passed.
    let empty_out = brigade_cmd(home)
        .args(["evidence", "controls", "--target"])
        .arg(&target)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(empty_out.status.code(), Some(0));
    let empty_json: Value = serde_json::from_slice(&empty_out.stdout).unwrap();
    assert_eq!(
        empty_json["schema"].as_str(),
        Some("brigade.evidence_controls.v2")
    );
    assert_eq!(
        empty_json["readiness_contract"].as_str(),
        Some("brigade.claim_readiness.v1")
    );
    let readiness = empty_json["evidence_readiness"].as_object().unwrap();
    for i in 1..=12 {
        let key = format!("EC-{i:02}");
        assert!(readiness.contains_key(&key), "missing {key}");
        assert_ne!(
            readiness[&key]["legacy_state"].as_str(),
            Some("evidenced_passed"),
            "{key} must never be evidenced_passed on empty workspace"
        );
    }

    // 2. EC-01 valid receipt WITH verified `digests.receipt_sha256` at producer path
    //    `.brigade/work/verify-runs/<run_id>/receipt.json` -> validated / evidenced_passed.
    let run_dir = target.join(".brigade/work/verify-runs/run-ok");
    std::fs::create_dir_all(&run_dir).unwrap();
    let mut receipt = serde_json::Map::new();
    receipt.insert("run_id".into(), json!("run-ok"));
    receipt.insert("status".into(), json!("completed"));
    receipt.insert("planned_commands".into(), json!(["cargo test"]));
    receipt.insert(
        "commands".into(),
        json!([{"command": "cargo test", "status": "completed", "exit_code": 0}]),
    );
    let canonical = serde_json::to_string(&Value::Object(receipt.clone())).unwrap();
    let digest = sha256_hex(canonical.as_bytes());
    receipt.insert(
        "digests".into(),
        json!({"algorithm": "sha256", "receipt_sha256": digest}),
    );
    let receipt_bytes = serde_json::to_string_pretty(&Value::Object(receipt)).unwrap();
    std::fs::write(run_dir.join("receipt.json"), &receipt_bytes).unwrap();

    // 3. EC-02 attestation present -> MUST report unavailable/untested, never false evidenced_passed!
    std::fs::write(
        run_dir.join("attestation.json"),
        r#"{"run_id":"run-ok","signature":"fake"}"#,
    )
    .unwrap();

    // 4. EC-06 valid lifecycle journal hash chain at `.brigade/runs/<run>/events/lifecycle.jsonl`.
    let events_dir = target.join(".brigade/runs/run-ok/events");
    std::fs::create_dir_all(&events_dir).unwrap();
    let mut ev1 = serde_json::Map::new();
    ev1.insert("event_type".into(), json!("run.started"));
    ev1.insert("previous_digest".into(), Value::Null);
    ev1.insert("recorded_at".into(), json!("2026-01-01T00:00:00Z"));
    ev1.insert("run_id".into(), json!("run-ok"));
    ev1.insert("schema_version".into(), json!(1));
    ev1.insert("sequence".into(), json!(1));
    let ev1_digest = sha256_hex(
        serde_json::to_string(&Value::Object(ev1.clone()))
            .unwrap()
            .as_bytes(),
    );
    let ev1_id = format!("run-ok-000001-{}", &ev1_digest[..12]);
    ev1.insert("event_digest".into(), json!(ev1_digest));
    ev1.insert("event_id".into(), json!(ev1_id));
    let ev1_line = format!("{}\n", serde_json::to_string(&Value::Object(ev1)).unwrap());
    std::fs::write(events_dir.join("lifecycle.jsonl"), ev1_line).unwrap();

    // 5. EC-09 guard audit blocked under `summary.blocked` -> failed / evidenced_failed.
    let guard_dir = target.join(".brigade/work/guard");
    std::fs::create_dir_all(&guard_dir).unwrap();
    std::fs::write(
        guard_dir.join("audit.json"),
        r#"{"summary":{"blocked":true}}"#,
    )
    .unwrap();

    // 6. EC-11 verify archive index at `.brigade/work/verify-archive/index.jsonl`.
    let archive_dir = target.join(".brigade/work/verify-archive");
    std::fs::create_dir_all(&archive_dir).unwrap();
    std::fs::write(
        archive_dir.join("index.jsonl"),
        "{\"run_id\":\"run-ok\",\"archived_at\":\"2026-01-01T00:00:00Z\"}\n",
    )
    .unwrap();

    // 7. EC-12 valid evidence package with nested `source.verify_run_id` -> validated / evidenced_passed.
    let pkg_dir = target.join(".brigade/evidence-packages/pkg-ok");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(pkg_dir.join("receipt.json"), &receipt_bytes).unwrap();
    let rec_file_sha = sha256_hex(receipt_bytes.as_bytes());
    let entries = vec![json!({
        "bytes": receipt_bytes.len(),
        "kind": "verify_receipt",
        "media_type": "application/json",
        "path": "receipt.json",
        "sha256": rec_file_sha,
    })];
    let entries_sha = sha256_hex(
        serde_json::to_string(&Value::Array(entries.clone()))
            .unwrap()
            .as_bytes(),
    );
    let manifest = json!({
        "schema": "brigade.evidence_package.v1",
        "schema_version": 1,
        "source": {
            "verify_run_id": "run-ok",
            "receipt_sha256": digest,
        },
        "entries": entries,
        "entries_sha256": entries_sha,
    });
    std::fs::write(
        pkg_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let pop_out = brigade_cmd(home)
        .args(["evidence", "controls", "--target"])
        .arg(&target)
        .args(["--run-id", "run-ok", "--json"])
        .output()
        .unwrap();
    assert_eq!(pop_out.status.code(), Some(0));
    let pop_json: Value = serde_json::from_slice(&pop_out.stdout).unwrap();
    assert_eq!(pop_json["scope"].as_str(), Some("run:run-ok"));
    assert_eq!(
        pop_json["evidence_readiness"]["EC-01"]["outcome"].as_str(),
        Some("validated")
    );
    assert_eq!(
        pop_json["evidence_readiness"]["EC-01"]["legacy_state"].as_str(),
        Some("evidenced_passed")
    );
    assert_eq!(
        pop_json["evidence_readiness"]["EC-02"]["outcome"].as_str(),
        Some("unavailable")
    );
    assert_eq!(
        pop_json["evidence_readiness"]["EC-02"]["legacy_state"].as_str(),
        Some("untested")
    );
    assert_eq!(
        pop_json["evidence_readiness"]["EC-06"]["outcome"].as_str(),
        Some("validated")
    );
    assert_eq!(
        pop_json["evidence_readiness"]["EC-12"]["outcome"].as_str(),
        Some("validated")
    );
    assert_eq!(
        pop_json["evidence_readiness"]["EC-12"]["legacy_state"].as_str(),
        Some("evidenced_passed")
    );

    // Workspace-scoped run confirms EC-09 blocked and EC-11 archive index observed.
    let ws_out = brigade_cmd(home)
        .args(["evidence", "controls", "--target"])
        .arg(&target)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(ws_out.status.code(), Some(0));
    let ws_json: Value = serde_json::from_slice(&ws_out.stdout).unwrap();
    assert_eq!(
        ws_json["evidence_readiness"]["EC-09"]["outcome"].as_str(),
        Some("failed")
    );
    assert_eq!(
        ws_json["evidence_readiness"]["EC-11"]["outcome"].as_str(),
        Some("structure_observed")
    );

    // 8. Tampered EC-01 `digests.receipt_sha256` -> rejected / evidenced_failed.
    std::fs::write(
        run_dir.join("receipt.json"),
        r#"{"run_id":"run-ok","status":"completed","planned_commands":["cargo test"],"commands":[{"command":"cargo test","status":"completed","exit_code":0}],"digests":{"algorithm":"sha256","receipt_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}}"#,
    )
    .unwrap();
    let bad_out = brigade_cmd(home)
        .args(["evidence", "controls", "--target"])
        .arg(&target)
        .args(["--run-id", "run-ok", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(0));
    let bad_json: Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(
        bad_json["evidence_readiness"]["EC-01"]["outcome"].as_str(),
        Some("rejected")
    );
    assert_eq!(
        bad_json["evidence_readiness"]["EC-01"]["legacy_state"].as_str(),
        Some("evidenced_failed")
    );

    // 6. --render-doc writes Markdown document; invalid --run-id exits 2.
    let doc_path = tmp.path().join("crosswalk.md");
    let doc_out = brigade_cmd(home)
        .args(["evidence", "controls", "--target"])
        .arg(&target)
        .arg("--render-doc")
        .arg(&doc_path)
        .output()
        .unwrap();
    assert_eq!(doc_out.status.code(), Some(0));
    let doc_text = std::fs::read_to_string(&doc_path).unwrap();
    assert!(doc_text.contains("# Brigade Control Crosswalk"));
    assert!(doc_text.contains("brigade.control_crosswalk.v1"));

    let bad_run = brigade_cmd(home)
        .args(["evidence", "controls", "--target"])
        .arg(&target)
        .args(["--run-id", "../escape"])
        .output()
        .unwrap();
    assert_eq!(bad_run.status.code(), Some(2));

    let _ = SystemTime::now().duration_since(UNIX_EPOCH);
}
