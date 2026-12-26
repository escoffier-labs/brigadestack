//! Integration tests for `brigade node` and `brigade fleet` (mock HTTP hub only).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::Arc;
use std::thread;

use brigade_cli::EXIT_NOT_PORTED;
use serde_json::Value;
use tempfile::TempDir;

fn brigade_with_env(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_brigade"));
    cmd.args(args);
    cmd.env_remove("BRIGADE_FLEET_HUB_URL");
    cmd.env_remove("BRIGADE_FLEET_TOKEN");
    cmd.env_remove("BRIGADE_FLEET_NODE_TOKEN");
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

/// Minimal single-threaded mock Fleet Hub bound to 127.0.0.1:0.
fn spawn_mock_hub(
    routes: HashMap<String, String>,
    expected_requests: usize,
) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock hub");
    let addr = listener.local_addr().unwrap();
    let routes = Arc::new(routes);
    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let raw_path = req
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            let path = raw_path.split('?').next().unwrap_or(raw_path);
            let (status, body) = match routes.get(path) {
                Some(b) => ("200 OK", b.as_str()),
                None => ("404 Not Found", r#"{"error":"not found"}"#),
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn node_initializes_and_reuses_workspace_and_machine_identity() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Workspace target identity
    let first = brigade_with_env(&["node", "--target", target, "--json"], &[]);
    assert!(first.status.success(), "{}", stderr(&first));
    let id1: Value = serde_json::from_str(&stdout(&first)).unwrap();
    assert!(id1["node_id"].as_str().unwrap().len() >= 12);
    assert!(tmp.path().join(".brigade").join("node.toml").is_file());

    // Second invocation returns identical node_id
    let second = brigade_with_env(&["node", "--target", target, "--json"], &[]);
    assert!(second.status.success());
    let id2: Value = serde_json::from_str(&stdout(&second)).unwrap();
    assert_eq!(id1["node_id"], id2["node_id"]);
    assert_eq!(id1["short_id"], id2["short_id"]);

    // `--machine` uses isolated BRIGADE_HOME so real user home is never touched
    let home = TempDir::new().unwrap();
    let machine = brigade_with_env(
        &["node", "--machine", "--json"],
        &[("BRIGADE_HOME", home.path().to_str().unwrap())],
    );
    assert!(machine.status.success(), "{}", stderr(&machine));
    let m_json: Value = serde_json::from_str(&stdout(&machine)).unwrap();
    assert!(m_json["node_id"].as_str().is_some());
    assert!(home.path().join(".brigade").join("node.toml").is_file());
}

#[test]
fn fleet_read_only_commands_against_mock_hub() {
    let mut routes = HashMap::new();
    routes.insert(
        "/status".to_string(),
        r#"{"runs":[{"node_id":"node-abcdef123456","repo":"brigadestack","run_id":"r1","seat":"dev","harness":"codex","state":"running","exit_status":null,"ts":"2026-01-01T00:00:00Z"}]}"#.to_string(),
    );
    routes.insert(
        "/preference".to_string(),
        r#"{"preference":{"mode":"auto"}}"#.to_string(),
    );
    routes.insert(
        "/claims".to_string(),
        r#"{"claims":[{"target":"brigadestack","owner_node":"node-abcdef123456","owner_conductor":"c1","harness":"codex","session":"s1","acquired_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T01:00:00Z","expired":false}]}"#.to_string(),
    );
    routes.insert(
        "/sessions".to_string(),
        r#"{"sessions":[{"node_id":"node-abcdef123456","harness":"codex","session_id":"s1","repo_identity":"brigadestack","branch":"main","dirty_paths":["a.rs"],"dirty_truncated":false,"heartbeat_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T01:00:00Z"}],"nodes_unknown":["node-offline"]}"#.to_string(),
    );
    routes.insert(
        "/nodes".to_string(),
        r#"{"nodes":[{"node_id":"node-abcdef123456","label":"laptop","created_at":"2026-01-01T00:00:00Z","revoked_at":null}]}"#.to_string(),
    );

    // 2 requests for status (+preferences), 1 for claims, 1 for sessions, 1 for nodes list = 5
    let (hub_url, handle) = spawn_mock_hub(routes, 5);
    let isolated_home = TempDir::new().unwrap();
    let env = [
        ("BRIGADE_HOME", isolated_home.path().to_str().unwrap()),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
        ("BRIGADE_FLEET_TOKEN", "test-token"),
    ];

    // `fleet status --json`
    let status = brigade_with_env(&["fleet", "status", "--json"], &env);
    assert!(status.status.success(), "{}", stderr(&status));
    let s_json: Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(s_json["runs"][0]["run_id"], "r1");
    assert_eq!(s_json["preference"]["mode"], "auto");

    // `fleet claims --json`
    let claims = brigade_with_env(&["fleet", "claims", "--json"], &env);
    assert!(claims.status.success(), "{}", stderr(&claims));
    let c_json: Value = serde_json::from_str(&stdout(&claims)).unwrap();
    assert_eq!(c_json["claims"][0]["target"], "brigadestack");

    // `fleet sessions --json` (emits nodes_unknown warning on stderr)
    let sessions = brigade_with_env(&["fleet", "sessions", "--json"], &env);
    assert!(sessions.status.success(), "{}", stderr(&sessions));
    let sess_json: Value = serde_json::from_str(&stdout(&sessions)).unwrap();
    assert_eq!(sess_json[0]["session_id"], "s1");
    assert!(stderr(&sessions).contains("node-offline"));

    // `fleet nodes list --json`
    let nodes = brigade_with_env(&["fleet", "nodes", "list", "--json"], &env);
    assert!(nodes.status.success(), "{}", stderr(&nodes));
    let n_json: Value = serde_json::from_str(&stdout(&nodes)).unwrap();
    assert_eq!(n_json["nodes"][0]["label"], "laptop");

    handle.join().unwrap();

    // Unported dashboard flag on `fleet sessions` exits 3 without contacting any hub
    let dash = brigade_with_env(&["fleet", "sessions", "--dashboard"], &[]);
    assert_eq!(dash.status.code(), Some(i32::from(EXIT_NOT_PORTED)));

    // Missing hub URL returns clean error exit 1
    let no_hub = brigade_with_env(
        &["fleet", "status"],
        &[("BRIGADE_HOME", isolated_home.path().to_str().unwrap())],
    );
    assert_eq!(no_hub.status.code(), Some(1));
    assert!(stderr(&no_hub).contains("error:"));
}

type CapturedRequest = (String, String, String);

/// Scripted mock Fleet Hub returning sequential (status, body) responses and capturing
/// `(method, path, body)` for each request.
fn spawn_scripted_hub(
    responses: Vec<(&'static str, String)>,
) -> (String, thread::JoinHandle<Vec<CapturedRequest>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind scripted hub");
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut captured = Vec::with_capacity(responses.len());
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end;
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    header_end = raw.len();
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            let headers = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            let content_length: usize = headers
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while raw.len() < header_end + content_length {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let first_line = headers.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("/").to_string();
            let req_body = String::from_utf8_lossy(&raw[header_end..]).into_owned();
            captured.push((method, path, req_body));

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        captured
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn fleet_claims_write_flag_validation_exits_2() {
    let cases: &[&[&str]] = &[
        &["fleet", "claims", "--acquire", "r", "--release", "r"],
        &["fleet", "claims", "--acquire", "r"],
        &["fleet", "claims", "--acquire", "r", "--harness", "codex"],
        &["fleet", "claims", "--heartbeat", "r"],
        &["fleet", "claims", "--force"],
        &["fleet", "claims", "--path"],
        &["fleet", "claims", "--node", "node-1"],
        &[
            "fleet",
            "claims",
            "--release",
            "r",
            "--holder",
            "tok",
            "--force",
        ],
        &[
            "fleet",
            "claims",
            "--release",
            "r",
            "--outcome",
            "external.completed",
        ],
        &["fleet", "claims", "--outcome", "external.completed"],
        &[
            "fleet",
            "claims",
            "--release",
            "r",
            "--holder",
            "tok",
            "--outcome",
            "bogus",
        ],
    ];
    for args in cases {
        let out = brigade_with_env(args, &[]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} stderr={}",
            stderr(&out)
        );
    }
}

#[test]
fn fleet_claims_acquire_heartbeat_release_and_events() {
    let holder_secret = "holder_secret_token_9876543210abcdef";
    let bearer_secret = "fleet_bearer_secret_0123456789abcdef";

    let responses = vec![
        // 1. acquire (JSON)
        (
            "200 OK",
            format!(
                r#"{{"granted":true,"claim":{{"target":"demo/repo","owner_node":"node-1","harness":"codex","session":"s1","acquired_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:15:00Z"}},"holder":"{holder_secret}"}}"#
            ),
        ),
        // 2. acquire conflict (409 held)
        (
            "409 Conflict",
            r#"{"granted":false,"error":"claim held","owner":{"target":"demo/repo","owner_node":"node-other","harness":"claude","session":"s2","expires_at":"2026-01-01T00:15:00Z"}}"#.to_string(),
        ),
        // 3. acquire quota (409 claim-cardinality-exceeded)
        (
            "409 Conflict",
            r#"{"granted":false,"reason":"claim-cardinality-exceeded","error":"limit reached"}"#.to_string(),
        ),
        // 4. heartbeat (200)
        (
            "200 OK",
            r#"{"renewed":true,"claim":{"target":"demo/repo","owner_node":"node-1","harness":"codex","session":"s1","acquired_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T00:30:00Z"}}"#.to_string(),
        ),
        // 5. release with holder (200)
        (
            "200 OK",
            r#"{"released":true,"claim":{"target":"demo/repo","owner_node":"node-1","harness":"codex","session":"s1"}}"#.to_string(),
        ),
        // 6. post_events for --outcome external.completed (200)
        ("200 OK", r#"{"accepted":1}"#.to_string()),
        // 7. auth failure (401)
        ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string()),
    ];

    let (hub_url, handle) = spawn_scripted_hub(responses);
    let home = TempDir::new().unwrap();
    let home_s = home.path().to_str().unwrap();

    // Initialize isolated machine identity first
    let init = brigade_with_env(
        &["node", "--machine", "--json"],
        &[("BRIGADE_HOME", home_s)],
    );
    assert!(init.status.success(), "{}", stderr(&init));

    let env = [
        ("BRIGADE_HOME", home_s),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
        ("BRIGADE_FLEET_TOKEN", bearer_secret),
    ];

    // 1. Acquire
    let acq = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--acquire",
            "demo/repo",
            "--harness",
            "codex",
            "--session",
            "s1",
            "--role",
            "impl",
            "--job",
            "j1",
            "--ttl",
            "300",
            "--json",
        ],
        &env,
    );
    assert!(acq.status.success(), "{}", stderr(&acq));
    let acq_json: Value = serde_json::from_str(&stdout(&acq)).unwrap();
    assert_eq!(acq_json["granted"], true);
    let issued_holder = acq_json["holder"]
        .as_str()
        .expect("holder token")
        .to_string();
    assert!(!issued_holder.is_empty());
    assert!(!stdout(&acq).contains(bearer_secret));

    // 2. Acquire conflict -> exit 1
    let held = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--acquire",
            "demo/repo",
            "--harness",
            "codex",
            "--session",
            "s1",
            "--json",
        ],
        &env,
    );
    assert_eq!(held.status.code(), Some(1));
    let held_json: Value = serde_json::from_str(&stdout(&held)).unwrap();
    assert_eq!(held_json["granted"], false);
    assert_eq!(held_json["reason"], "held");

    // 3. Acquire quota -> exit 1
    let quota = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--acquire",
            "demo/repo",
            "--harness",
            "codex",
            "--session",
            "s1",
            "--json",
        ],
        &env,
    );
    assert_eq!(quota.status.code(), Some(1));
    let quota_json: Value = serde_json::from_str(&stdout(&quota)).unwrap();
    assert_eq!(quota_json["reason"], "quota");

    // 4. Heartbeat -> exit 0
    let hb = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--heartbeat",
            "demo/repo",
            "--holder",
            holder_secret,
            "--ttl",
            "600",
            "--json",
        ],
        &env,
    );
    assert!(hb.status.success(), "{}", stderr(&hb));
    let hb_json: Value = serde_json::from_str(&stdout(&hb)).unwrap();
    assert_eq!(hb_json["renewed"], true);
    assert!(!stdout(&hb).contains(holder_secret));

    // 5+6. Release with --holder and --outcome external.completed -> exit 0 + POST /events
    let rel = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--release",
            "demo/repo",
            "--holder",
            holder_secret,
            "--outcome",
            "external.completed",
            "--harness",
            "codex",
            "--session",
            "s1",
            "--json",
        ],
        &env,
    );
    assert!(rel.status.success(), "{}", stderr(&rel));
    let rel_json: Value = serde_json::from_str(&stdout(&rel)).unwrap();
    assert_eq!(rel_json["released"], true);
    assert_eq!(rel_json["outcome"], "external.completed");
    assert!(!stdout(&rel).contains(holder_secret));

    // 7. Auth failure -> exit 1, bearer secret never leaked
    let unauth = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--heartbeat",
            "demo/repo",
            "--holder",
            holder_secret,
        ],
        &env,
    );
    assert_eq!(unauth.status.code(), Some(1));
    assert!(!stderr(&unauth).contains(bearer_secret));
    assert!(!stderr(&unauth).contains(holder_secret));

    let captured = handle.join().unwrap();
    assert_eq!(captured.len(), 7);
    assert_eq!(captured[0].0, "POST");
    assert_eq!(captured[0].1, "/claims");
    assert_eq!(captured[5].0, "POST");
    assert_eq!(captured[5].1, "/events");
    let ev: Value = serde_json::from_str(&captured[5].2).unwrap();
    assert_eq!(ev["state"], "external.completed");
    assert_eq!(ev["repo"], "demo/repo");
    assert_eq!(ev["harness"], "codex");
    assert!(ev.get("session").is_none());
    assert!(ev["digest"].as_str().is_some_and(|d| d.len() == 64));
}

#[test]
fn fleet_claims_operator_release_force_and_live_lock_refusal() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    std::fs::create_dir_all(ws.path().join(".brigade")).unwrap();
    std::fs::write(ws.path().join(".brigade/config.json"), "{}").unwrap();

    // Initialize machine node identity so we know our node_id
    let node_out = brigade_with_env(
        &["node", "--machine", "--json"],
        &[("BRIGADE_HOME", home.path().to_str().unwrap())],
    );
    assert!(node_out.status.success());
    let node_id = serde_json::from_str::<Value>(&stdout(&node_out)).unwrap()["node_id"]
        .as_str()
        .unwrap()
        .to_string();

    let run_dir = ws.path().join(".brigade/runs/r1");
    std::fs::create_dir_all(&run_dir).unwrap();
    // Write a live run.lock/owner.json (runguard directory format) with our own PID
    let live_pid = std::process::id();
    std::fs::create_dir_all(ws.path().join(".brigade/run.lock")).unwrap();
    std::fs::write(
        ws.path().join(".brigade/run.lock/owner.json"),
        format!(r#"{{"pid":{live_pid},"run_id":"r1"}}"#),
    )
    .unwrap();

    let claim_json = serde_json::json!({
        "inspected": true,
        "generation": 7,
        "lock_run_dir": run_dir.to_str().unwrap(),
        "claim": {
            "target": "demo/repo",
            "owner_node": node_id,
            "owner_conductor": "c1",
            "acquired_at": "2026-01-01T00:00:00Z",
            "expires_at": "2026-01-01T01:00:00Z"
        }
    })
    .to_string();

    let responses = vec![
        // 1. inspect_claim for live-lock refusal (no release sent!)
        ("200 OK", claim_json.clone()),
        // 2. inspect_claim performed inside release_claim(force=true) for generation fencing
        ("200 OK", claim_json),
        // 3. POST /claims release with scope=force and generation=7
        (
            "200 OK",
            r#"{"released":true,"claim":{"target":"demo/repo"}}"#.to_string(),
        ),
    ];

    let (hub_url, handle) = spawn_scripted_hub(responses);
    let env = [
        ("BRIGADE_HOME", home.path().to_str().unwrap()),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
        ("BRIGADE_FLEET_TOKEN", "test-token"),
    ];

    // Live run.lock refuses non-forced operator release
    let refused = brigade_with_env(
        &["fleet", "claims", "--release", "demo/repo", "--json"],
        &env,
    );
    assert_eq!(refused.status.code(), Some(1));
    assert!(stderr(&refused).contains("run owner is still alive"));

    // --force releases with scope=force and fenced generation
    let forced = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--release",
            "demo/repo",
            "--force",
            "--json",
        ],
        &env,
    );
    assert!(forced.status.success(), "{}", stderr(&forced));
    let f_json: Value = serde_json::from_str(&stdout(&forced)).unwrap();
    assert_eq!(f_json["released"], true);
    assert_eq!(f_json["forced"], true);

    let captured = handle.join().unwrap();
    assert_eq!(captured.len(), 3);
    let rel_body: Value = serde_json::from_str(&captured[2].2).unwrap();
    assert_eq!(rel_body["action"], "release");
    assert_eq!(rel_body["scope"], "force");
    assert_eq!(rel_body["generation"], 7);
}

#[test]
fn fleet_claims_operator_release_legacy_file_lock_is_invalid() {
    let home = TempDir::new().unwrap();
    let ws = TempDir::new().unwrap();
    let node_out = brigade_with_env(
        &["node", "--machine", "--json"],
        &[("BRIGADE_HOME", home.path().to_str().unwrap())],
    );
    assert!(node_out.status.success());
    let node_id = serde_json::from_str::<Value>(&stdout(&node_out)).unwrap()["node_id"]
        .as_str()
        .unwrap()
        .to_string();
    let run_dir = ws.path().join(".brigade/runs/r1");
    std::fs::create_dir_all(&run_dir).unwrap();
    // A regular-file run.lock is not the runguard format: fail closed.
    std::fs::write(ws.path().join(".brigade/run.lock"), r#"{"pid":1}"#).unwrap();
    let claim_json = serde_json::json!({
        "inspected": true,
        "generation": 3,
        "lock_run_dir": run_dir.to_str().unwrap(),
        "claim": {"target": "demo/repo", "owner_node": node_id, "owner_conductor": "c1",
                   "acquired_at": "2026-01-01T00:00:00Z", "expires_at": "2026-01-01T01:00:00Z"}
    })
    .to_string();
    let (hub_url, handle) = spawn_scripted_hub(vec![("200 OK", claim_json)]);
    let env = [
        ("BRIGADE_HOME", home.path().to_str().unwrap()),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
        ("BRIGADE_FLEET_TOKEN", "test-token"),
    ];
    let refused = brigade_with_env(&["fleet", "claims", "--release", "demo/repo"], &env);
    assert_eq!(refused.status.code(), Some(1), "{}", stderr(&refused));
    assert_eq!(handle.join().unwrap().len(), 1);
}

#[test]
fn fleet_claims_release_path_uses_github_owner_repo_key() {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(repo.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["remote", "add", "origin", "git@github.com:Acme/Demo.git"]);
    let node_out = brigade_with_env(
        &["node", "--machine", "--json"],
        &[("BRIGADE_HOME", home.path().to_str().unwrap())],
    );
    assert!(node_out.status.success());
    let (hub_url, handle) = spawn_scripted_hub(vec![(
        "200 OK",
        r#"{"inspected":true,"claim":null}"#.to_string(),
    )]);
    let env = [
        ("BRIGADE_HOME", home.path().to_str().unwrap()),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
        ("BRIGADE_FLEET_TOKEN", "test-token"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_CONFIG_SYSTEM", "/dev/null"),
    ];
    let _ = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--release",
            repo.path().to_str().unwrap(),
            "--path",
            "--json",
        ],
        &env,
    );
    let captured = handle.join().unwrap();
    assert_eq!(captured.len(), 1);
    let body: Value = serde_json::from_str(&captured[0].2).unwrap();
    assert_eq!(body["target"], "acme/demo");
}

#[test]
fn fleet_claims_release_path_fails_closed_on_broken_git_repo() {
    let home = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    // A `.git` file pointing nowhere: git fails with something other than "not a git repository".
    std::fs::write(
        repo.path().join(".git"),
        "gitdir: /nonexistent/brigade-test-gitdir\n",
    )
    .unwrap();
    let node_out = brigade_with_env(
        &["node", "--machine", "--json"],
        &[("BRIGADE_HOME", home.path().to_str().unwrap())],
    );
    assert!(node_out.status.success());
    let out = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--release",
            repo.path().to_str().unwrap(),
            "--path",
        ],
        &[
            ("BRIGADE_HOME", home.path().to_str().unwrap()),
            ("BRIGADE_FLEET_HUB_URL", "http://127.0.0.1:9"),
            ("BRIGADE_FLEET_TOKEN", "test-token"),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("cannot determine the claim target"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn fleet_claims_stale_holder_and_non_force_race() {
    let home = TempDir::new().unwrap();
    let node_out = brigade_with_env(
        &["node", "--machine", "--json"],
        &[("BRIGADE_HOME", home.path().to_str().unwrap())],
    );
    assert!(node_out.status.success());
    let node_id = serde_json::from_str::<Value>(&stdout(&node_out)).unwrap()["node_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ws = TempDir::new().unwrap();
    let run_dir = ws.path().join(".brigade/runs/r-race");
    std::fs::create_dir_all(&run_dir).unwrap();
    let responses = vec![
        // 1. release stale-holder (JSON)
        (
            "409 Conflict",
            r#"{"released":false,"reason":"stale-holder","error":"holder mismatch"}"#.to_string(),
        ),
        // 2. release stale-holder (text)
        (
            "409 Conflict",
            r#"{"released":false,"reason":"stale-holder","error":"holder mismatch"}"#.to_string(),
        ),
        // 3. operator release inspect -> owned by us, dead/absent run lock
        (
            "200 OK",
            serde_json::json!({
                "inspected": true,
                "generation": 4,
                "lock_run_dir": run_dir.to_str().unwrap(),
                "claim": {
                    "target": "demo/repo",
                    "owner_node": node_id,
                    "owner_conductor": "c1",
                    "acquired_at": "2026-01-01T00:00:00Z",
                    "expires_at": "2026-01-01T01:00:00Z"
                }
            })
            .to_string(),
        ),
        // 4. operator release races with a newer holder on same node (409 held)
        (
            "409 Conflict",
            serde_json::json!({
                "released": false,
                "reason": "held",
                "error": "claim reacquired",
                "owner": {
                    "target": "demo/repo",
                    "owner_node": node_id,
                    "owner_conductor": "c2",
                    "acquired_at": "2026-01-01T00:05:00Z",
                    "expires_at": "2026-01-01T01:05:00Z"
                }
            })
            .to_string(),
        ),
    ];
    let (hub_url, handle) = spawn_scripted_hub(responses);
    let env = [
        ("BRIGADE_HOME", home.path().to_str().unwrap()),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
        ("BRIGADE_FLEET_TOKEN", "test-token"),
    ];

    let stale_json = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--release",
            "demo/repo",
            "--holder",
            "old-holder",
            "--json",
        ],
        &env,
    );
    assert_eq!(stale_json.status.code(), Some(1));
    let sj: Value = serde_json::from_str(&stdout(&stale_json)).unwrap();
    assert_eq!(sj["reason"], "stale-holder");

    let stale_text = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--release",
            "demo/repo",
            "--holder",
            "old-holder",
        ],
        &env,
    );
    assert_eq!(stale_text.status.code(), Some(1));
    assert!(
        stderr(&stale_text).contains("stale") || stdout(&stale_text).contains("stale"),
        "out={} err={}",
        stdout(&stale_text),
        stderr(&stale_text)
    );

    let race = brigade_with_env(&["fleet", "claims", "--release", "demo/repo"], &env);
    assert_eq!(race.status.code(), Some(1));
    assert_eq!(handle.join().unwrap().len(), 4);
}

#[test]
fn fleet_claims_release_outcome_non_ascii_digest_matches_python() {
    let home = TempDir::new().unwrap();
    let node_out = brigade_with_env(
        &["node", "--machine", "--json"],
        &[("BRIGADE_HOME", home.path().to_str().unwrap())],
    );
    assert!(node_out.status.success());

    let responses = vec![
        (
            "200 OK",
            r#"{"released":true,"claim":{"target":"café/🚀","owner_node":"node-1","harness":"codex","session":"s1"}}"#.to_string(),
        ),
        ("200 OK", r#"{"accepted":1}"#.to_string()),
    ];
    let (hub_url, handle) = spawn_scripted_hub(responses);
    let env = [
        ("BRIGADE_HOME", home.path().to_str().unwrap()),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
        ("BRIGADE_FLEET_TOKEN", "test-token"),
    ];
    let out = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--release",
            "café/🚀",
            "--holder",
            "h1",
            "--harness",
            "codex",
            "--session",
            "s1",
            "--outcome",
            "external.completed",
            "--json",
        ],
        &env,
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let captured = handle.join().unwrap();
    assert_eq!(captured.len(), 2);
    let ev: Value = serde_json::from_str(&captured[1].2).unwrap();
    let expected = brigade_fleet_client::reads::external_event_digest(
        ev["harness"].as_str().unwrap(),
        ev["repo"].as_str().unwrap(),
        ev["run_id"].as_str().unwrap(),
        ev["seat"].as_str(),
        ev["sequence"].as_u64().unwrap(),
        "s1",
        ev["state"].as_str().unwrap(),
        ev["ts"].as_str().unwrap(),
    );
    assert_eq!(ev["digest"].as_str().unwrap(), expected);
    // Also cross-check against the exact Python json.dumps(..., ensure_ascii=True) vector.
    assert_eq!(
        brigade_fleet_client::reads::external_event_digest(
            "codex",
            "café/🚀",
            "r1",
            None,
            0,
            "s1",
            "external.completed",
            "2026-01-01T00:00:00Z",
        ),
        "da51397e53459d10468872a053a05149aa6d399ac7bed50f86dade1c28558f2d"
    );
}
