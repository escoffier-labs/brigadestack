//! End-to-end CLI integration tests for `brigade memory search` in hub mode
//! (`[hub] mode = read|sync` over `brigade-fleet-client`) and with
//! `--repair-citations`.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use brigade_memory::hub_search::{content_hash, hub_identity};
use serde_json::{Value, json};
use tempfile::TempDir;

const TEST_FLEET_TOKEN: &str = "fleet_token_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TEST_MEM_TOKEN: &str = "memhub_token_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn run_brigade(args: &[&str], home: &Path, extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env_remove("BRIGADE_MEMORY_HUB_URL")
        .env_remove("BRIGADE_MEMORY_HUB_TOKEN_FILE")
        .env_remove("BRIGADE_HUB_URL")
        .env_remove("BRIGADE_NODE_TOKEN")
        .env_remove("BRIGADE_ADMIN_TOKEN")
        .env_remove("BRIGADE_SESSION_ID")
        .env_remove("BRIGADE_INTERACTIVE")
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("BRIGADE_HOME", home.join(".brigade-home"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn brigade binary")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write_private_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn seed_card(root: &Path, name: &str, text: &str) {
    let dir = root.join("memory/cards");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), text).unwrap();
}

fn seed_hub_config(root: &Path, mode: &str, scope: &str, read_scopes: &[&str]) {
    let dir = root.join(".brigade");
    fs::create_dir_all(&dir).unwrap();
    let mut text = format!("[hub]\nmode = \"{mode}\"\nscope = \"{scope}\"\n");
    if !read_scopes.is_empty() {
        let scopes_toml: Vec<String> = read_scopes.iter().map(|s| format!("\"{s}\"")).collect();
        text.push_str(&format!("read_scopes = [{}]\n", scopes_toml.join(", ")));
    }
    fs::write(dir.join("memory-care.toml"), text).unwrap();
}

fn seed_fleet_toml(home: &Path, hub_url: &str, extra: &str) {
    let brigade_home = home.join(".brigade-home");
    let token_path = brigade_home.join("node.token");
    write_private_file(&token_path, TEST_FLEET_TOKEN);
    let toml = format!(
        "[fleet]\nhub_url = \"{hub_url}\"\nnode_token_file = \"{}\"\n{extra}",
        token_path.display()
    );
    write_private_file(&brigade_home.join("fleet.toml"), &toml);
}

#[derive(Clone, Debug)]
struct CapturedRequest {
    path: String,
    auth: Option<String>,
    body: String,
}

fn start_mock_hub(
    status: u16,
    response_body: String,
    delay: Duration,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedRequest>>>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let handle = thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&buf[..pos]);
                            for line in hdr.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if buf.len() >= end + content_len {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let end = header_end.unwrap_or(buf.len());
        let hdr_str = String::from_utf8_lossy(&buf[..end]).into_owned();
        let mut lines = hdr_str.lines();
        let first = lines.next().unwrap_or("");
        let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
        let auth = lines.find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("authorization") {
                Some(v.trim().to_string())
            } else {
                None
            }
        });
        let body = String::from_utf8_lossy(&buf[end..]).into_owned();
        cap_clone
            .lock()
            .unwrap()
            .push(CapturedRequest { path, auth, body });

        if !delay.is_zero() {
            thread::sleep(delay);
        }
        let resp = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            response_body.len(),
            response_body
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    });
    (addr, captured, handle)
}

#[test]
fn cli_hub_search_fuses_mock_hub_keeps_query_private_and_never_leaks_token() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let local_text = "---\nid: shared-card\ntitle: Shared Auth\nsummary: secretphrase runbook\n---\n\nsecretphrase body.\n";
    seed_card(&ws, "shared.md", local_text);
    seed_hub_config(&ws, "read", "repo:org/app", &["repo:org/app", "fleet"]);

    let resp = json!({
        "matches": [
            {
                "scope": "repo:org/app",
                "card_id": "shared-card",
                "content_hash": content_hash(local_text),
                "title": "Shared Auth",
                "summary": "secretphrase runbook",
                "score": 8.0
            },
            {
                "scope": "fleet",
                "card_id": "fleet-note",
                "content_hash": "cafebabe",
                "title": "Fleet Note",
                "summary": "secretphrase fleet",
                "score": 6.0
            }
        ]
    })
    .to_string();
    let (addr, captured, handle) = start_mock_hub(200, resp, Duration::ZERO);
    let hub_url = format!("http://{addr}");
    seed_fleet_toml(&home, &hub_url, "");

    let out = run_brigade(
        &[
            "memory",
            "search",
            "secretphrase",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[],
    );
    handle.join().unwrap();

    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let out_str = stdout(&out);
    let err_str = stderr(&out);
    assert!(!out_str.contains(TEST_FLEET_TOKEN));
    assert!(!err_str.contains(TEST_FLEET_TOKEN));

    let payload: Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(payload["retrieval"]["hub"], "ok", "payload: {payload}");
    assert_eq!(
        payload["retrieval"]["degraded"], false,
        "payload: {payload}"
    );
    assert_eq!(payload["match_count"], 2, "payload: {payload}");
    assert_eq!(
        payload["matches"][0]["card_id"], "shared-card",
        "payload: {payload}"
    );
    assert_eq!(payload["matches"][0]["source"], "hub");
    assert_eq!(
        payload["matches"][0]["ranks"],
        json!({"hub": 1, "local": 1})
    );
    assert_eq!(payload["matches"][1]["card_id"], "fleet-note");
    assert_eq!(payload["matches"][1]["path"], "cards/fleet-note.md");
    assert_eq!(payload["matches"][1]["scope"], "fleet");

    // Verify HTTP request hit POST /memory (op = "search") with Bearer token
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].path, "/memory");
    assert_eq!(
        reqs[0].auth.as_deref(),
        Some(format!("Bearer {TEST_FLEET_TOKEN}").as_str())
    );
    let req_body: Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(req_body["action"], "search");
    assert_eq!(req_body["query"], "secretphrase");
    assert_eq!(req_body["scopes"], json!(["repo:org/app", "fleet"]));

    // Search log must exist with HMAC digest and MUST NOT contain the plaintext query!
    let log_path = brigade_memory::search_log::search_log_path(&ws);
    assert!(
        log_path.exists(),
        "expected private recall log at {}",
        log_path.display()
    );
    let log_text = fs::read_to_string(&log_path).unwrap();
    assert!(
        log_text.contains("\"query_hmac\""),
        "expected query_hmac in search-log.jsonl: {log_text}"
    );
    assert!(
        !log_text.contains("secretphrase"),
        "plaintext query leaked to search-log.jsonl: {log_text}"
    );
}

#[test]
fn cli_hub_search_timeout_and_refusal_and_replica_fallback() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    seed_card(
        &ws,
        "local.md",
        "---\nid: local-card\ntitle: Local\nsummary: failover\n---\n\nfailover local\n",
    );
    seed_hub_config(&ws, "sync", "repo:org/app", &["fleet"]);

    // 1. Timeout (> 800ms budget) degrades cleanly to local with exit 0
    let (addr_slow, _, h_slow) = start_mock_hub(200, "{}".into(), Duration::from_millis(1200));
    seed_fleet_toml(&home, &format!("http://{addr_slow}"), "");

    let out_slow = run_brigade(
        &[
            "memory",
            "search",
            "failover",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[],
    );
    assert!(out_slow.status.success(), "stderr: {}", stderr(&out_slow));
    let slow_json: Value = serde_json::from_str(&stdout(&out_slow)).unwrap();
    assert_eq!(slow_json["retrieval"]["hub"], "unavailable");
    assert_eq!(slow_json["retrieval"]["degraded"], true);
    assert_eq!(slow_json["retrieval"]["fallback"], json!(["local"]));
    assert_eq!(slow_json["match_count"], 1);
    let _ = h_slow.join();

    // 2. 401 refusal with a replica present -> NEVER uses replica
    let (addr_401, _, h_401) = start_mock_hub(
        401,
        json!({"code": "unauthorized", "error": "bad token"}).to_string(),
        Duration::ZERO,
    );
    let hub_url_401 = format!("http://{addr_401}");
    seed_fleet_toml(&home, &hub_url_401, "");
    let replica_dir = ws.join(".brigade/memory/hub/replica");
    write_private_file(
        &replica_dir.join("meta.json"),
        &json!({
            "hub": hub_identity(&hub_url_401),
            "seq": 1,
            "principal": "node-test",
            "read_scopes": ["repo:org/app", "fleet"]
        })
        .to_string(),
    );
    write_private_file(
        &replica_dir.join("heads.json"),
        &json!({
            "fleet/replica-only": {
                "scope": "fleet",
                "card_id": "replica-only",
                "content_hash": "999",
                "text": "---\nid: replica-only\ntitle: Replica\nsummary: failover\n---\n\nfailover replica\n"
            }
        })
        .to_string(),
    );

    let out_401 = run_brigade(
        &[
            "memory",
            "search",
            "failover",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[],
    );
    h_401.join().unwrap();
    assert!(out_401.status.success(), "stderr: {}", stderr(&out_401));
    let json_401: Value = serde_json::from_str(&stdout(&out_401)).unwrap();
    assert_eq!(json_401["retrieval"]["hub"], "refused");
    assert_eq!(json_401["retrieval"]["fallback"], json!(["local"]));
    assert_eq!(json_401["match_count"], 1);
    assert_eq!(json_401["matches"][0]["card_id"], "local-card");

    // 3. 503 unavailable with matching replica -> CLI degrades to local + replica and returns replica card
    let (addr_503, _, h_503) =
        start_mock_hub(503, json!({"error": "busy"}).to_string(), Duration::ZERO);
    let hub_url_503 = format!("http://{addr_503}");
    seed_fleet_toml(&home, &hub_url_503, "");
    write_private_file(
        &replica_dir.join("meta.json"),
        &json!({
            "hub": hub_identity(&hub_url_503),
            "seq": 1,
            "principal": "node-test",
            "read_scopes": ["repo:org/app", "fleet"]
        })
        .to_string(),
    );
    let out_503 = run_brigade(
        &[
            "memory",
            "search",
            "failover",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[],
    );
    h_503.join().unwrap();
    assert!(out_503.status.success(), "stderr: {}", stderr(&out_503));
    let json_503: Value = serde_json::from_str(&stdout(&out_503)).unwrap();
    assert_eq!(json_503["retrieval"]["hub"], "unavailable");
    assert_eq!(
        json_503["retrieval"]["fallback"],
        json!(["local", "replica"])
    );
    let ids: Vec<&str> = json_503["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["card_id"].as_str())
        .collect();
    assert!(ids.contains(&"local-card"));
    assert!(ids.contains(&"replica-only"));
}

#[test]
fn cli_hub_search_env_override_refuses_fleet_credential_and_supports_dedicated_token() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    seed_card(
        &ws,
        "c.md",
        "---\nid: c1\ntitle: Card\nsummary: token test\n---\n\ntoken test\n",
    );
    seed_hub_config(&ws, "read", "repo:org/app", &[]);

    let (addr, captured, handle) =
        start_mock_hub(200, json!({"matches": []}).to_string(), Duration::ZERO);
    let hub_url = format!("http://{addr}");
    seed_fleet_toml(&home, "http://127.0.0.1:1", "");

    // Reusing the fleet token file fails closed with exit 2
    let fleet_token_path = home.join(".brigade-home/node.token");
    let reused = run_brigade(
        &[
            "memory",
            "search",
            "token",
            "--target",
            ws.to_str().unwrap(),
        ],
        &home,
        &[
            ("BRIGADE_MEMORY_HUB_URL", &hub_url),
            (
                "BRIGADE_MEMORY_HUB_TOKEN_FILE",
                fleet_token_path.to_str().unwrap(),
            ),
        ],
    );
    assert_eq!(reused.status.code(), Some(2), "stderr: {}", stderr(&reused));
    assert!(
        stderr(&reused).contains("must not reuse"),
        "stderr: {}",
        stderr(&reused)
    );
    assert!(!stderr(&reused).contains(TEST_FLEET_TOKEN));

    // Dedicated token file succeeds and sends dedicated Bearer token
    let dedicated_path = home.join(".brigade-home/memory-hub.token");
    write_private_file(&dedicated_path, TEST_MEM_TOKEN);
    let ok = run_brigade(
        &[
            "memory",
            "search",
            "token",
            "--target",
            ws.to_str().unwrap(),
            "--repair-citations",
            "ignored.json",
            "--json",
        ],
        &home,
        &[
            ("BRIGADE_MEMORY_HUB_URL", &hub_url),
            (
                "BRIGADE_MEMORY_HUB_TOKEN_FILE",
                dedicated_path.to_str().unwrap(),
            ),
        ],
    );
    handle.join().unwrap();
    assert!(ok.status.success(), "stderr: {}", stderr(&ok));
    assert!(
        stderr(&ok).contains("--repair-citations applies to local search only"),
        "stderr: {}",
        stderr(&ok)
    );
    assert!(!stdout(&ok).contains(TEST_MEM_TOKEN));
    assert!(!stderr(&ok).contains(TEST_MEM_TOKEN));
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(
        reqs[0].auth.as_deref(),
        Some(format!("Bearer {TEST_MEM_TOKEN}").as_str())
    );
}

#[test]
fn cli_repair_citations_attaches_pinned_git_citation_in_local_mode() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let run_git = |args: &[&str]| -> String {
        let o = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .arg("-C")
            .arg(&ws)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success());
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };

    run_git(&["init", "-q"]);
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(
        ws.join("src/widget.py"),
        "class Widget:\n    def build(self):\n        return 1\n",
    )
    .unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "init"]);
    let rev = run_git(&["rev-parse", "HEAD"]);

    seed_card(
        &ws,
        "widget.md",
        "---\nid: widget-card\ntitle: Widget build\nsummary: widget builder\n---\n\nwidget build\n",
    );
    let manifest = tmp.path().join("citations.json");
    fs::write(
        &manifest,
        json!({
            "revision": rev,
            "paths": ["src/widget.py"],
            "hints": [
                {"card_id": "widget-card", "path": "src/widget.py", "symbol": "Widget.build"}
            ]
        })
        .to_string(),
    )
    .unwrap();

    let out = run_brigade(
        &[
            "memory",
            "search",
            "widget",
            "--target",
            ws.to_str().unwrap(),
            "--repair-citations",
            manifest.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[],
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let payload: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(payload["matches"][0]["citation"]["path"], "src/widget.py");
    assert_eq!(payload["matches"][0]["citation"]["symbol"], "Widget.build");
    assert_eq!(payload["matches"][0]["citation"]["line"], 2);
    assert_eq!(payload["matches"][0]["citation"]["revision"], rev);
}

#[test]
fn cli_hub_search_and_repair_citations_match_python_parity() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let py_src = repo_root.join("src");
    let python = std::env::var_os("BRIGADE_PARITY_PYTHON")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| {
            let venv = repo_root.join(".venv/bin/python");
            venv.is_file().then_some(venv)
        });
    let Some(python) = python else {
        return;
    };

    // 1. Citation repair parity
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    let run_git = |args: &[&str]| -> String {
        let o = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .arg("-C")
            .arg(&ws)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success());
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };
    run_git(&["init", "-q"]);
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(
        ws.join("src/parity.py"),
        "class Service:\n    def handle(self):\n        return 42\n",
    )
    .unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "-m", "init"]);
    let rev = run_git(&["rev-parse", "HEAD"]);

    let card_text = "---\nid: parity-card\ntitle: Parity Service\nsummary: parity handle\n---\n\nparity handle\n";
    seed_card(&ws, "parity.md", card_text);
    let manifest = tmp.path().join("manifest.json");
    fs::write(
        &manifest,
        json!({
            "revision": rev,
            "paths": ["src/parity.py"],
            "hints": [{"card_id": "parity-card", "path": "src/parity.py", "symbol": "Service.handle"}]
        })
        .to_string(),
    )
    .unwrap();

    let rs_cite = run_brigade(
        &[
            "memory",
            "search",
            "parity",
            "--target",
            ws.to_str().unwrap(),
            "--repair-citations",
            manifest.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[],
    );
    let py_cite = Command::new(&python)
        .env("PYTHONPATH", &py_src)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("BRIGADE_HOME", home.join(".brigade-home"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-m",
            "brigade",
            "memory",
            "search",
            "parity",
            "--target",
            ws.to_str().unwrap(),
            "--repair-citations",
            manifest.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(rs_cite.status.success(), "rs: {}", stderr(&rs_cite));
    assert!(py_cite.status.success(), "py: {}", stderr(&py_cite));
    let rs_val: Value = serde_json::from_str(&stdout(&rs_cite)).unwrap();
    let py_val: Value = serde_json::from_str(&stdout(&py_cite)).unwrap();
    assert_eq!(rs_val, py_val);

    // 2. Hub-mode fused search parity (2-request mock server: one for Rust, one for Python)
    seed_hub_config(&ws, "read", "repo:org/app", &["repo:org/app", "fleet"]);
    let hub_resp = json!({
        "matches": [
            {
                "scope": "repo:org/app",
                "card_id": "parity-card",
                "content_hash": content_hash(card_text),
                "title": "Parity Service",
                "summary": "parity handle",
                "score": 8.0
            },
            {
                "scope": "fleet",
                "card_id": "fleet-parity",
                "content_hash": "010203",
                "title": "Fleet Parity",
                "summary": "parity fleet",
                "score": 5.0
            }
        ],
        "retrieval": {"mode": "lexical", "stale": false}
    })
    .to_string();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let resp_clone = hub_resp.clone();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end: Option<usize> = None;
            let mut content_len: usize = 0;
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&chunk[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = Some(pos + 4);
                                let hdr_str = String::from_utf8_lossy(&raw[..pos]);
                                for line in hdr_str.lines().skip(1) {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(he) = header_end {
                            if raw.len() >= he + content_len {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_clone.len(),
                resp_clone
            );
            let _ = stream.write_all(http.as_bytes());
            let _ = stream.flush();
        }
    });
    seed_fleet_toml(&home, &format!("http://{addr}"), "");

    let rs_hub = run_brigade(
        &[
            "memory",
            "search",
            "parity",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[],
    );
    let py_hub = Command::new(&python)
        .env("PYTHONPATH", &py_src)
        .env_remove("BRIGADE_MEMORY_HUB_URL")
        .env_remove("BRIGADE_MEMORY_HUB_TOKEN_FILE")
        .env_remove("BRIGADE_HUB_URL")
        .env_remove("BRIGADE_NODE_TOKEN")
        .env_remove("BRIGADE_ADMIN_TOKEN")
        .env_remove("BRIGADE_SESSION_ID")
        .env_remove("BRIGADE_INTERACTIVE")
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("BRIGADE_HOME", home.join(".brigade-home"))
        .args([
            "-m",
            "brigade",
            "memory",
            "search",
            "parity",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    server.join().unwrap();

    assert!(rs_hub.status.success(), "rs: {}", stderr(&rs_hub));
    assert!(py_hub.status.success(), "py: {}", stderr(&py_hub));
    let rs_hub_val: Value = serde_json::from_str(&stdout(&rs_hub)).unwrap();
    let py_hub_val: Value = serde_json::from_str(&stdout(&py_hub)).unwrap();
    assert_eq!(rs_hub_val, py_hub_val);
}

#[test]
fn unusable_admin_token_file_preserves_node_search_and_reuse_guard() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    seed_card(
        &ws,
        "local.md",
        "---\nid: local-1\ntitle: Local Card\nsummary: widget note\n---\n\nwidget body\n",
    );
    seed_hub_config(&ws, "read", "repo:org/app", &["repo:org/app"]);

    let hub_resp = json!({
        "matches": [
            {
                "scope": "repo:org/app",
                "card_id": "hub-1",
                "content_hash": "deadbeef",
                "title": "Hub Card",
                "summary": "widget from hub",
                "score": 9.0
            }
        ],
        "retrieval": {"mode": "lexical", "stale": false}
    })
    .to_string();
    let (addr, _rx, handle) = start_mock_hub(200, hub_resp, Duration::ZERO);
    let url = format!("http://{addr}");

    let bhome = home.join(".brigade-home");
    fs::create_dir_all(&bhome).unwrap();
    let node_token_file = bhome.join("node.token");
    write_private_file(&node_token_file, TEST_FLEET_TOKEN);
    let missing_admin_file = bhome.join("does-not-exist-admin.token");
    let fleet_toml = format!(
        "[fleet]\nhub_url = \"{url}\"\nnode_token_file = \"{}\"\ntoken_file = \"{}\"\n",
        node_token_file.display(),
        missing_admin_file.display(),
    );
    fs::write(bhome.join("fleet.toml"), fleet_toml).unwrap();

    // 1. Unusable admin token_file must NOT disable [fleet] node search.
    let out = run_brigade(
        &[
            "memory",
            "search",
            "widget",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[],
    );
    handle.join().unwrap();
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let val: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(val["retrieval"]["hub"], "ok");
    assert_eq!(val["retrieval"]["degraded"], false);

    // 2. Unusable admin token_file must NOT bypass refusal when a dedicated memory-hub
    //    token file contains a copy of the fleet node token.
    let copied_file = bhome.join("copied-fleet.token");
    write_private_file(&copied_file, TEST_FLEET_TOKEN);
    let reuse = run_brigade(
        &[
            "memory",
            "search",
            "widget",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[
            ("BRIGADE_MEMORY_HUB_URL", &url),
            (
                "BRIGADE_MEMORY_HUB_TOKEN_FILE",
                copied_file.to_str().unwrap(),
            ),
        ],
    );
    assert_eq!(reuse.status.code(), Some(2));
    assert!(
        stderr(&reuse).contains("must not reuse the fleet credential"),
        "stderr: {}",
        stderr(&reuse)
    );
}

#[test]
fn cli_hub_search_fail_closed_invalid_node_token_hardlink_tilde_and_url_query_at() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&ws).unwrap();

    seed_card(
        &ws,
        "local.md",
        "---\nid: local-1\ntitle: Local\nsummary: guard check\n---\n\nguard check\n",
    );
    seed_hub_config(&ws, "read", "repo:org/app", &["repo:org/app"]);

    let bhome = home.join(".brigade-home");
    fs::create_dir_all(&bhome).unwrap();
    let node_token_file = bhome.join("node.token");
    write_private_file(&node_token_file, TEST_FLEET_TOKEN);

    // 1. BRIGADE_MEMORY_HUB_TOKEN_FILE with `~/` must be rejected as non-absolute (unlike [memory_hub]).
    let tilde_out = run_brigade(
        &[
            "memory",
            "search",
            "guard",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[
            ("BRIGADE_MEMORY_HUB_URL", "https://hub.example"),
            ("BRIGADE_MEMORY_HUB_TOKEN_FILE", "~/.brigade-home/mem.token"),
        ],
    );
    assert_eq!(tilde_out.status.code(), Some(2));
    assert!(
        stderr(&tilde_out).contains("must be an absolute path"),
        "stderr: {}",
        stderr(&tilde_out)
    );

    // 2. Hardlinked fleet node_token_file must be refused by refuse_fleet_credential.
    let hardlink_path = bhome.join("hardlinked-fleet.token");
    fs::hard_link(&node_token_file, &hardlink_path).unwrap();
    fs::write(
        bhome.join("fleet.toml"),
        format!(
            "[fleet]\nhub_url = \"https://fleet.example\"\nnode_token_file = \"{}\"\n",
            node_token_file.display()
        ),
    )
    .unwrap();
    let hardlink_out = run_brigade(
        &[
            "memory",
            "search",
            "guard",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[
            ("BRIGADE_MEMORY_HUB_URL", "https://mem.example"),
            (
                "BRIGADE_MEMORY_HUB_TOKEN_FILE",
                hardlink_path.to_str().unwrap(),
            ),
        ],
    );
    assert_eq!(hardlink_out.status.code(), Some(2));
    assert!(
        stderr(&hardlink_out).contains("must not reuse the fleet"),
        "stderr: {}",
        stderr(&hardlink_out)
    );

    // 3. Invalid [fleet] node_token_file (mode 0644) must fail closed (exit 2) in BOTH
    //    [fleet] mode and override mode.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&node_token_file, fs::Permissions::from_mode(0o644)).unwrap();

        let bad_fleet_out = run_brigade(
            &[
                "memory",
                "search",
                "guard",
                "--target",
                ws.to_str().unwrap(),
                "--json",
            ],
            &home,
            &[],
        );
        assert_eq!(
            bad_fleet_out.status.code(),
            Some(2),
            "stdout: {} stderr: {}",
            stdout(&bad_fleet_out),
            stderr(&bad_fleet_out)
        );

        let dedicated_file = bhome.join("dedicated.token");
        write_private_file(&dedicated_file, TEST_MEM_TOKEN);
        let bad_override_out = run_brigade(
            &[
                "memory",
                "search",
                "guard",
                "--target",
                ws.to_str().unwrap(),
                "--json",
            ],
            &home,
            &[
                ("BRIGADE_MEMORY_HUB_URL", "https://mem.example"),
                (
                    "BRIGADE_MEMORY_HUB_TOKEN_FILE",
                    dedicated_file.to_str().unwrap(),
                ),
            ],
        );
        assert_eq!(
            bad_override_out.status.code(),
            Some(2),
            "stderr: {}",
            stderr(&bad_override_out)
        );

        // Restore 0600 on node_token_file for test 4.
        fs::set_permissions(&node_token_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 4. URL with `@` only in query string (`http://127.0.0.1:<port>?a=b@c`) must NOT be
    //    falsely rejected as embedded credentials.
    let dedicated_file = bhome.join("dedicated2.token");
    write_private_file(&dedicated_file, TEST_MEM_TOKEN);
    let (addr, _rx, handle) = start_mock_hub(
        200,
        json!({"matches": [], "retrieval": {"mode": "lexical", "stale": false}}).to_string(),
        Duration::ZERO,
    );
    let query_at_url = format!("http://{addr}?a=b@c");
    let url_out = run_brigade(
        &[
            "memory",
            "search",
            "guard",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[
            ("BRIGADE_MEMORY_HUB_URL", &query_at_url),
            (
                "BRIGADE_MEMORY_HUB_TOKEN_FILE",
                dedicated_file.to_str().unwrap(),
            ),
        ],
    );
    let _ = handle.join();
    assert!(
        url_out.status.success(),
        "URL with @ in query was rejected: {}",
        stderr(&url_out)
    );

    // 5. Symlinked fleet.toml with [memory_hub] must remain readable through read_fleet_toml_bounded.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_fleet = tmp.path().join("real-fleet.toml");
        let (addr2, _rx2, handle2) = start_mock_hub(
            200,
            json!({"matches": [], "retrieval": {"mode": "lexical", "stale": false}}).to_string(),
            Duration::ZERO,
        );
        fs::write(
            &real_fleet,
            format!(
                "[fleet]\nhub_url = \"http://127.0.0.1:1\"\nnode_token_file = \"{}\"\n\n\
                 [memory_hub]\nhub_url = \"http://{addr2}\"\nnode_token_file = \"{}\"\n",
                node_token_file.display(),
                dedicated_file.display()
            ),
        )
        .unwrap();
        let fleet_path = bhome.join("fleet.toml");
        let _ = fs::remove_file(&fleet_path);
        symlink(&real_fleet, &fleet_path).unwrap();

        let sym_out = run_brigade(
            &[
                "memory",
                "search",
                "guard",
                "--target",
                ws.to_str().unwrap(),
                "--json",
            ],
            &home,
            &[("BRIGADE_HOME", bhome.to_str().unwrap())],
        );
        let _ = handle2.join();
        assert!(
            sym_out.status.success(),
            "symlinked fleet.toml with [memory_hub] should work: {}",
            stderr(&sym_out)
        );
    }

    // 6. Malformed fleet.toml must fail closed (exit 2) during env-override fleet reuse check.
    let bad_fleet_path = bhome.join("fleet.toml");
    let _ = fs::remove_file(&bad_fleet_path);
    fs::write(&bad_fleet_path, "not = [valid toml\n").unwrap();
    let bad_fleet_out = run_brigade(
        &[
            "memory",
            "search",
            "guard",
            "--target",
            ws.to_str().unwrap(),
            "--json",
        ],
        &home,
        &[
            ("BRIGADE_HOME", bhome.to_str().unwrap()),
            ("BRIGADE_MEMORY_HUB_URL", "https://hub.example"),
            (
                "BRIGADE_MEMORY_HUB_TOKEN_FILE",
                dedicated_file.to_str().unwrap(),
            ),
        ],
    );
    assert_eq!(
        bad_fleet_out.status.code(),
        Some(2),
        "malformed fleet.toml should fail closed: {}",
        stderr(&bad_fleet_out)
    );
}
