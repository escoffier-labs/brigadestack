//! Wave 6 lane CLI-D3 integration tests for `fleet`, `hub connector serve`,
//! and `guard --opf*` parity (isolated temp dirs and loopback mock servers only).

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use brigade_cli::EXIT_NOT_PORTED;
use serde_json::Value;
use tempfile::TempDir;

fn brigade_with_env(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_brigade"));
    cmd.args(args);
    cmd.env_remove("BRIGADE_FLEET_HUB_URL");
    cmd.env_remove("BRIGADE_FLEET_TOKEN");
    cmd.env_remove("BRIGADE_FLEET_NODE_TOKEN");
    cmd.env_remove("CONTENT_GUARD_OPF_BIN");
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

fn read_http_request(stream: &mut TcpStream) -> (String, String, String) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    while header_end.is_none() {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
        }
    }
    let split = header_end.unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..split]).to_string();
    let mut content_len = 0usize;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = if split + 4 <= buf.len() {
        buf[split + 4..].to_vec()
    } else {
        Vec::new()
    };
    while body.len() < content_len {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    let first = head.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    (method, target, String::from_utf8_lossy(&body).to_string())
}

fn write_http_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

// ---------------------------------------------------------------------------
// 1. guard --opf* parity tests
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn guard_opf_flags_scan_redact_diff_audit_and_unavailable() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let doc = tmp.path().join("note.md");
    fs::write(&doc, "Contact Alice Example for the deploy.\n").unwrap();

    // Missing OPF binary -> emits opf-unavailable warning, does not block clean file.
    let missing_bin = tmp.path().join("no-such-opf");
    let unavail = brigade_with_env(
        &[
            "guard",
            "scan",
            doc.to_str().unwrap(),
            "--opf",
            "--opf-bin",
            missing_bin.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        unavail.status.code(),
        Some(0),
        "stderr={}",
        stderr(&unavail)
    );
    let u_json: Value = serde_json::from_str(&stdout(&unavail)).unwrap();
    assert_eq!(u_json["blocked"], false);
    assert!(
        u_json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "opf-unavailable"),
        "expected opf-unavailable finding: {u_json}"
    );

    // Mock OPF binary that redacts "Alice Example" -> "[PERSON]" and verifies `--device cpu -f <path>`.
    let mock_opf = tmp.path().join("mock-opf");
    fs::write(
        &mock_opf,
        r#"#!/bin/sh
if [ "$1" != "--device" ] || [ "$3" != "-f" ]; then
  echo "bad args" >&2
  exit 2
fi
sed 's/Alice Example/[PERSON]/g' "$4"
"#,
    )
    .unwrap();
    fs::set_permissions(&mock_opf, fs::Permissions::from_mode(0o755)).unwrap();

    // Scan with mock OPF binary -> emits opf-pii finding.
    let scan = brigade_with_env(
        &[
            "guard",
            "scan",
            doc.to_str().unwrap(),
            "--opf",
            "--opf-bin",
            mock_opf.to_str().unwrap(),
            "--opf-device",
            "cpu",
            "--json",
        ],
        &[],
    );
    let s_json: Value = serde_json::from_str(&stdout(&scan)).unwrap();
    assert!(
        s_json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "opf-pii"),
        "expected opf-pii finding: {s_json}"
    );

    // Custom policy with `"opf-pii": "redact"` so OPF applies redaction in redact/diff.
    let redact_policy = tmp.path().join("opf-redact-policy.json");
    fs::write(
        &redact_policy,
        r#"{"extends":"public-content","rules":{"opf-pii":"redact"}}"#,
    )
    .unwrap();

    // Redact with mock OPF binary -> stdout contains [PERSON] and omits "Alice Example".
    let redact = brigade_with_env(
        &[
            "guard",
            "redact",
            doc.to_str().unwrap(),
            "--policy",
            redact_policy.to_str().unwrap(),
            "--opf",
            "--opf-bin",
            mock_opf.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        stdout(&redact).contains("[PERSON]"),
        "stdout={} stderr={}",
        stdout(&redact),
        stderr(&redact)
    );
    assert!(!stdout(&redact).contains("Alice Example"));

    // Diff with mock OPF binary -> unified diff shows replacement.
    let diff = brigade_with_env(
        &[
            "guard",
            "diff",
            doc.to_str().unwrap(),
            "--policy",
            redact_policy.to_str().unwrap(),
            "--opf",
            "--opf-bin",
            mock_opf.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        stdout(&diff).contains("+Contact [PERSON] for the deploy."),
        "diff stdout={}",
        stdout(&diff)
    );

    // Audit with mock OPF binary -> reports opf-pii finding in JSON.
    let audit = brigade_with_env(
        &[
            "guard",
            "audit",
            tmp.path().to_str().unwrap(),
            "--scope",
            "tree",
            "--opf",
            "--opf-bin",
            mock_opf.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    let a_json: Value = serde_json::from_str(&stdout(&audit)).unwrap();
    assert!(
        a_json["by_rule"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "opf-pii"),
        "expected opf-pii in audit: {a_json}"
    );

    // Failing OPF binary -> emits opf-error finding.
    let fail_opf = tmp.path().join("fail-opf");
    fs::write(&fail_opf, "#!/bin/sh\necho 'boom' >&2\nexit 1\n").unwrap();
    fs::set_permissions(&fail_opf, fs::Permissions::from_mode(0o755)).unwrap();
    let err_scan = brigade_with_env(
        &[
            "guard",
            "scan",
            doc.to_str().unwrap(),
            "--opf",
            "--opf-bin",
            fail_opf.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    let e_json: Value = serde_json::from_str(&stdout(&err_scan)).unwrap();
    assert!(
        e_json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "opf-error"),
        "expected opf-error finding: {e_json}"
    );

    // Policy-enabled backends.opf triggers OPF scan & redaction even without --opf on CLI.
    let backend_policy = tmp.path().join("opf-backend-policy.json");
    let backend_policy_json = serde_json::json!({
        "extends": "public-content",
        "backends": {
            "opf": {
                "enabled": true,
                "bin": mock_opf.to_str().unwrap(),
                "device": "cpu",
                "action": "redact"
            }
        }
    });
    fs::write(
        &backend_policy,
        serde_json::to_string(&backend_policy_json).unwrap(),
    )
    .unwrap();
    let policy_redact = brigade_with_env(
        &[
            "guard",
            "redact",
            doc.to_str().unwrap(),
            "--policy",
            backend_policy.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        policy_redact.status.success(),
        "stderr={}",
        stderr(&policy_redact)
    );
    assert_eq!(stdout(&policy_redact), "Contact [PERSON] for the deploy.\n");

    // backends.opf.action takes precedence over rules["opf-pii"] on the same policy.
    let warn_policy = tmp.path().join("opf-warn-policy.json");
    let warn_policy_json = serde_json::json!({
        "extends": "public-content",
        "rules": {
            "opf-pii": "redact"
        },
        "backends": {
            "opf": {
                "enabled": true,
                "bin": mock_opf.to_str().unwrap(),
                "device": "cpu",
                "action": "warn"
            }
        }
    });
    fs::write(
        &warn_policy,
        serde_json::to_string(&warn_policy_json).unwrap(),
    )
    .unwrap();
    let warn_redact = brigade_with_env(
        &[
            "guard",
            "redact",
            doc.to_str().unwrap(),
            "--policy",
            warn_policy.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        warn_redact.status.success(),
        "stderr={}",
        stderr(&warn_redact)
    );
    assert_eq!(
        stdout(&warn_redact),
        "Contact Alice Example for the deploy.\n"
    );
}

// ---------------------------------------------------------------------------
// 2. fleet dashboard sessions, enroll, nodes add/revoke, preference, flush
// ---------------------------------------------------------------------------

#[test]
fn fleet_dashboard_sessions_enroll_nodes_and_preference_end_to_end() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_url = format!("http://{addr}");

    let handle = thread::spawn(move || {
        for _ in 0..8 {
            let (mut stream, _) = listener.accept().unwrap();
            let (method, target, body) = read_http_request(&mut stream);
            match (method.as_str(), target.as_str()) {
                ("GET", "/dashboard/sessions") => {
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        r#"{"sessions":[{"session_id":"sess_12345678","label":"laptop","scope":"read-only","created_at":"2026-12-29T00:00:00Z","expires_at":"2027-01-01T00:00:00Z","revoked_at":null}],"next_after":"sess_12345678"}"#,
                    );
                }
                ("POST", "/dashboard/sessions") => {
                    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                    assert_eq!(parsed["action"], "revoke", "body={body}");
                    assert_eq!(parsed["session_id"], "sess_12345678", "body={body}");
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        r#"{"session_id":"sess_12345678","revoked":true}"#,
                    );
                }
                ("POST", "/dashboard/enrollment") => {
                    assert!(body.contains("tablet"), "body={body}");
                    write_http_json(&mut stream, "201 Created", r#"{"code":"enroll_abcdefgh"}"#);
                }
                ("POST", "/nodes") => {
                    write_http_json(
                        &mut stream,
                        "201 Created",
                        r#"{"node":{"node_id":"node-new-1","label":"workstation"},"token":"node-secret-once"}"#,
                    );
                }
                ("POST", "/nodes/node-new-1/revoke") => {
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        r#"{"node":{"node_id":"node-new-1","revoked_at":"2026-12-29T00:00:00Z"}}"#,
                    );
                }
                ("PUT", "/preference") => {
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        r#"{"preference":{"impl":"codex","orchestrator":"claude"}}"#,
                    );
                }
                ("GET", "/preference") => {
                    write_http_json(
                        &mut stream,
                        "200 OK",
                        r#"{"preference":{"impl":"codex","orchestrator":"claude"}}"#,
                    );
                }
                other => {
                    write_http_json(
                        &mut stream,
                        "404 Not Found",
                        &format!(r#"{{"error":"unexpected {other:?}"}}"#),
                    );
                }
            }
        }
    });

    let home = TempDir::new().unwrap();
    let env = [
        ("BRIGADE_HOME", home.path().to_str().unwrap()),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
        ("BRIGADE_FLEET_TOKEN", "admin-secret-token"),
    ];

    // Validation errors (exit 2) before contacting hub.
    let bad1 = brigade_with_env(&["fleet", "sessions", "--revoke", "sess_12345678"], &env);
    assert_eq!(bad1.status.code(), Some(2));
    let bad2 = brigade_with_env(
        &[
            "fleet",
            "sessions",
            "--dashboard",
            "--revoke",
            "sess_12345678",
            "--all",
        ],
        &env,
    );
    assert_eq!(bad2.status.code(), Some(2));

    // HTTPS hub fails closed with EXIT_NOT_PORTED (3) for dashboard sessions.
    let https_dash = brigade_with_env(
        &["fleet", "sessions", "--dashboard"],
        &[
            ("BRIGADE_HOME", home.path().to_str().unwrap()),
            ("BRIGADE_FLEET_HUB_URL", "https://hub.example.com"),
            ("BRIGADE_FLEET_TOKEN", "admin-secret-token"),
        ],
    );
    assert_eq!(https_dash.status.code(), Some(i32::from(EXIT_NOT_PORTED)));

    // 1. fleet sessions --dashboard (text with pagination hint) and --json (with created_at)
    let dash = brigade_with_env(&["fleet", "sessions", "--dashboard"], &env);
    assert!(dash.status.success(), "stderr={}", stderr(&dash));
    assert!(stdout(&dash).contains("sess_12345678"));
    assert!(
        stdout(&dash)
            .contains("next page: brigade fleet sessions --dashboard --after sess_12345678")
    );
    let dash_json = brigade_with_env(&["fleet", "sessions", "--dashboard", "--json"], &env);
    assert!(dash_json.status.success(), "stderr={}", stderr(&dash_json));
    let parsed_dash: Value = serde_json::from_str(&stdout(&dash_json)).unwrap();
    assert_eq!(
        parsed_dash["sessions"][0]["created_at"],
        "2026-12-29T00:00:00Z"
    );

    // 2. fleet sessions --dashboard --revoke
    let rev = brigade_with_env(
        &[
            "fleet",
            "sessions",
            "--dashboard",
            "--revoke",
            "sess_12345678",
        ],
        &env,
    );
    assert!(rev.status.success(), "stderr={}", stderr(&rev));
    assert!(stdout(&rev).contains("revoked browser session sess_12345678"));

    // 3. fleet enroll
    let enroll = brigade_with_env(
        &[
            "fleet",
            "enroll",
            "--label",
            "tablet",
            "--base-url",
            "https://dash.example.com",
        ],
        &env,
    );
    assert!(enroll.status.success(), "stderr={}", stderr(&enroll));
    assert_eq!(
        stdout(&enroll).trim(),
        "https://dash.example.com/enroll?code=enroll_abcdefgh"
    );

    // 4. fleet nodes add
    let add = brigade_with_env(
        &[
            "fleet",
            "nodes",
            "add",
            "node-new-1",
            "--label",
            "workstation",
        ],
        &env,
    );
    assert!(add.status.success(), "stderr={}", stderr(&add));
    assert!(stdout(&add).contains("enrolled node node-new-1 (label workstation)"));
    assert!(stdout(&add).contains("node-secret-once"));

    // 5. fleet preference set (with deprecated --chef warning)
    let pset = brigade_with_env(
        &[
            "fleet",
            "preference",
            "set",
            "--impl",
            "codex",
            "--chef",
            "claude",
            "--json",
        ],
        &env,
    );
    assert!(pset.status.success(), "stderr={}", stderr(&pset));
    assert!(stderr(&pset).contains("--chef is deprecated"));
    let pset_json: Value = serde_json::from_str(&stdout(&pset)).unwrap();
    assert_eq!(pset_json["source"], "hub");
    assert_eq!(pset_json["preference"]["impl"], "codex");
    let cache_path = home.path().join("run-preference.toml");
    assert!(cache_path.is_file());
    let cache_text = fs::read_to_string(&cache_path).unwrap();
    assert!(
        !cache_text.contains("[preference]") && !cache_text.contains("schema ="),
        "cache must match Python top-level TOML format: {cache_text}"
    );
    assert!(
        cache_text.contains("impl = \"codex\""),
        "cache={cache_text}"
    );

    // 7. fleet preference get (from hub)
    let pget = brigade_with_env(&["fleet", "preference", "get", "--json"], &env);
    assert!(pget.status.success(), "stderr={}", stderr(&pget));
    let pget_json: Value = serde_json::from_str(&stdout(&pget)).unwrap();
    assert_eq!(pget_json["source"], "hub");

    // 8. fleet preference pull (exits 0 with source "cached")
    let ppull = brigade_with_env(&["fleet", "preference", "pull", "--json"], &env);
    assert!(ppull.status.success(), "stderr={}", stderr(&ppull));
    let ppull_json: Value = serde_json::from_str(&stdout(&ppull)).unwrap();
    assert_eq!(ppull_json["source"], "cached");

    handle.join().unwrap();

    // Preference fallback to cache when hub is down.
    let cached = brigade_with_env(
        &["fleet", "preference", "get", "--json"],
        &[("BRIGADE_HOME", home.path().to_str().unwrap())],
    );
    assert!(cached.status.success());
    let cached_json: Value = serde_json::from_str(&stdout(&cached)).unwrap();
    assert_eq!(cached_json["source"], "cached");
    assert_eq!(cached_json["preference"]["impl"], "codex");

    // Preference validation rejects secret-like values with exit 2.
    let bad_pref = brigade_with_env(
        &["fleet", "preference", "set", "--notes", "keepass://vault"],
        &env,
    );
    assert_eq!(bad_pref.status.code(), Some(2));
}

#[test]
fn fleet_flush_bisects_poison_events_and_preserves_stuck_spools() {
    let home = TempDir::new().unwrap();
    let home_str = home.path().to_str().unwrap();

    // Resolve the machine node_id for this isolated BRIGADE_HOME.
    let node_out = brigade_with_env(
        &["node", "--machine", "--json"],
        &[("BRIGADE_HOME", home_str)],
    );
    assert!(node_out.status.success());
    let node_json: Value = serde_json::from_str(&stdout(&node_out)).unwrap();
    let node_id = node_json["node_id"].as_str().unwrap().to_string();

    let spool_dir = home.path().join("fleet-spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let spool = spool_dir.join(format!("{node_id}.jsonl"));
    fs::write(
        &spool,
        "{\"type\":\"good\",\"id\":1}\n{\"type\":\"poison\",\"id\":2}\n{\"type\":\"good\",\"id\":3}\n",
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hub_url = format!("http://{addr}");
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_clone = Arc::clone(&accepted);

    let handle = thread::spawn(move || {
        // Bisection will send a few POST /events requests until all 3 records are resolved.
        for _ in 0..10 {
            let _ = listener.set_nonblocking(false);
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let (_method, _target, body) = read_http_request(&mut stream);
            let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let Some(arr) = parsed.as_array() else {
                write_http_json(
                    &mut stream,
                    "400 Bad Request",
                    r#"{"error":"expected JSON array of events"}"#,
                );
                continue;
            };
            if body.contains("\"poison\"") {
                write_http_json(
                    &mut stream,
                    "400 Bad Request",
                    r#"{"error":"invalid event schema"}"#,
                );
            } else {
                let count = arr.len();
                accepted_clone.fetch_add(count, Ordering::SeqCst);
                write_http_json(&mut stream, "200 OK", r#"{"ok":true}"#);
                if accepted_clone.load(Ordering::SeqCst) >= 2 {
                    break;
                }
            }
        }
    });

    let env = [
        ("BRIGADE_HOME", home_str),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
        ("BRIGADE_FLEET_TOKEN", "flush-token"),
    ];

    let flush = brigade_with_env(&["fleet", "flush"], &env);
    assert!(
        flush.status.success(),
        "stdout={} stderr={}",
        stdout(&flush),
        stderr(&flush)
    );
    assert!(stdout(&flush).contains("flushed 2 spooled event(s)"));
    assert!(!spool.exists(), "spool should be cleared after flush");
    let dl = spool_dir.join(format!("{node_id}.jsonl.rejected.jsonl"));
    assert!(dl.is_file(), "poison event must be written to dead-letter");
    let dl_text = fs::read_to_string(&dl).unwrap();
    assert!(dl_text.contains("poison"));

    handle.join().unwrap();

    // Pending message spool fails closed with exit 1 (no fake success).
    let msg_spool = spool_dir.join("messages-v1-abc.jsonl");
    fs::write(&msg_spool, "{\"body\":\"hi\"}\n").unwrap();
    let msg_flush = brigade_with_env(&["fleet", "flush"], &env);
    assert_eq!(msg_flush.status.code(), Some(1));
    assert!(stderr(&msg_flush).contains("could not flush fleet messages"));
}

// ---------------------------------------------------------------------------
// 3. hub connector serve (loopback authenticated MCP listener)
// ---------------------------------------------------------------------------

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn send_raw_http(addr: &str, request: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to connector");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    stream.write_all(request.as_bytes()).unwrap();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

#[cfg(unix)]
fn write_private(path: &Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(unix)]
#[test]
fn hub_connector_serve_enforces_auth_transport_and_serves_mcp() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let target = tmp.path().join("workspace");
    let state_dir = tmp.path().join("state");
    let agent_ws = tmp.path().join("agent-ws");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&agent_ws).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Pick a free loopback port.
    let probe_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);
    let bind = format!("127.0.0.1:{port}");

    let listener_token = "listener-secret-token-0123456789abcdef0123456789";
    let hub_token = "hub-msg-secret-token-fedcba9876543210fedcba9876";
    let listener_token_path = tmp.path().join("listener.token");
    let hub_token_path = tmp.path().join("hub-msg.token");
    write_private(&listener_token_path, listener_token);
    write_private(&hub_token_path, hub_token);

    let bin_brigade = Path::new(env!("CARGO_BIN_EXE_brigade"));
    let runtime_path = tmp.path().join("cloud-agent.runtime.json");
    let runtime_json = serde_json::json!({
        "schema": "brigade.cloud-agent.runtime.v1",
        "auth": {
            "mode": "token",
            "token_file": listener_token_path.to_str().unwrap(),
        },
        "paths": {
            "state_dir": state_dir.to_str().unwrap(),
            "workspace": agent_ws.to_str().unwrap(),
            "bin": {
                "brigade": bin_brigade.to_str().unwrap(),
                "git": "/usr/bin/git",
                "gh": "/usr/bin/gh",
            },
        },
        "hub": {
            "principal": "agent:cloud-agent",
            "node_id": "11111111-2222-4333-8444-555555555555",
            "message_token_file": hub_token_path.to_str().unwrap(),
            "poll_seconds": 30,
            "recipients": {},
        },
    });
    write_private(
        &runtime_path,
        &serde_json::to_string_pretty(&runtime_json).unwrap(),
    );

    let home = TempDir::new().unwrap();
    let env = [("BRIGADE_HOME", home.path().to_str().unwrap())];

    // Setup cloud-agent connector profile.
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
            &bind,
            "--runtime-path",
            runtime_path.to_str().unwrap(),
            "--apply",
        ],
        &env,
    );
    assert!(setup.status.success(), "stderr={}", stderr(&setup));

    // Non-loopback bind must be refused with exit 2.
    let bad_bind = brigade_with_env(
        &[
            "hub",
            "connector",
            "serve",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
            "--bind",
            "0.0.0.0:8783",
        ],
        &env,
    );
    assert_eq!(bad_bind.status.code(), Some(2));

    // Start live Rust MCP connector listener.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_brigade"));
    cmd.args([
        "hub",
        "connector",
        "serve",
        "--id",
        "cloud-agent",
        "--target",
        target.to_str().unwrap(),
        "--bind",
        &bind,
    ])
    .env("BRIGADE_HOME", home.path())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    let _child = ChildGuard(cmd.spawn().expect("spawn connector serve"));

    // Wait for listener to accept connections.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect(&bind).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }

    // 1. Unauthenticated POST /mcp -> 401
    let (status, body) = send_raw_http(
        &bind,
        &format!("POST /mcp HTTP/1.1\r\nHost: {bind}\r\nContent-Length: 2\r\n\r\n{{}}"),
    );
    assert_eq!(status, 401, "body={body}");

    // 2. Wrong path / metadata in token mode -> 404
    let (status, _) = send_raw_http(
        &bind,
        &format!("GET /.well-known/oauth-protected-resource HTTP/1.1\r\nHost: {bind}\r\n\r\n"),
    );
    assert_eq!(status, 404);

    // 3. Disallowed Host -> 403
    let (status, _) = send_raw_http(
        &bind,
        "POST /mcp HTTP/1.1\r\nHost: evil.example.com\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert_eq!(status, 403);

    // 4. An idle unauthenticated TCP connection must not stall authenticated requests.
    let _staller = TcpStream::connect(&bind).expect("open idle unauthenticated socket");

    // 5. Authenticated initialize -> 200 JSON-RPC result
    let init_req = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let (status, body) = send_raw_http(
        &bind,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {bind}\r\nAuthorization: Bearer {listener_token}\r\nContent-Length: {}\r\n\r\n{init_req}",
            init_req.len()
        ),
    );
    assert_eq!(status, 200, "body={body}");
    let init_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(init_json["result"]["serverInfo"]["name"], "cloud-agent");

    // 5. Authenticated tools/list -> returns cloud-agent tools
    let list_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
    let (status, body) = send_raw_http(
        &bind,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {bind}\r\nAuthorization: Bearer {listener_token}\r\nContent-Length: {}\r\n\r\n{list_req}",
            list_req.len()
        ),
    );
    assert_eq!(status, 200, "body={body}");
    let list_json: Value = serde_json::from_str(&body).unwrap();
    assert!(
        list_json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "memory_search")
    );

    // 6. Unpermitted tool call -> 400 tool_not_permitted
    let bad_tool = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell_exec","arguments":{}}}"#;
    let (status, body) = send_raw_http(
        &bind,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {bind}\r\nAuthorization: Bearer {listener_token}\r\nContent-Length: {}\r\n\r\n{bad_tool}",
            bad_tool.len()
        ),
    );
    assert_eq!(status, 400, "body={body}");
    assert!(body.contains("tool_not_permitted"));

    // 7. `hub connector canary` against the live Rust listener -> ok: true
    let canary = brigade_with_env(
        &[
            "hub",
            "connector",
            "canary",
            "--id",
            "cloud-agent",
            "--target",
            target.to_str().unwrap(),
        ],
        &env,
    );
    assert!(
        canary.status.success(),
        "stdout={} stderr={}",
        stdout(&canary),
        stderr(&canary)
    );
    let c_json: Value = serde_json::from_str(&stdout(&canary)).unwrap();
    assert_eq!(c_json["ok"], true);
}
