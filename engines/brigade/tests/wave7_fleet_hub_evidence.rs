//! Wave 7 parity test for `fleet nodes revoke`.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::Value;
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

#[test]
fn fleet_nodes_revoke_calls_hub_and_returns_json_and_text() {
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
            r#"{"revoked":true,"node":{"node_id":"worker-9","revoked_at":"2026-01-01T00:00:00Z"}}"#
                .into(),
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
    assert_eq!(parsed["revoked"].as_bool(), Some(true));
    assert_eq!(parsed["node"]["node_id"].as_str(), Some("worker-9"));

    // Text mode uses the revoked node id from the hub payload.
    let text = brigade_cmd(home)
        .env("BRIGADE_FLEET_HUB_URL", &srv.url)
        .env("BRIGADE_FLEET_TOKEN", "test-fleet-token")
        .args(["fleet", "nodes", "revoke", "worker-9"])
        .output()
        .unwrap();
    assert_eq!(
        text.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&text.stderr)
    );
    let rendered = String::from_utf8_lossy(&text.stdout);
    assert!(
        rendered.contains("revoked node worker-9"),
        "stdout={rendered}"
    );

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
}
