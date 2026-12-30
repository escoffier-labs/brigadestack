//! Wave 7 parity tests for `fleet flush` and `fleet nodes revoke`.
//! (Hub connector access/JWKS and evidence controls remain NotPorted.)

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

    // Access/JWKS connector profiles remain explicitly NotPorted.
    let no_dot = brigade_cmd(home)
        .args(["hub", "connector", "serve", "--id", "dot"])
        .output()
        .unwrap();
    assert_eq!(no_dot.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&no_dot.stderr).contains("not ported yet"),
        "stderr={}",
        String::from_utf8_lossy(&no_dot.stderr)
    );
}
