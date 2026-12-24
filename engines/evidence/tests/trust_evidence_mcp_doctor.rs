use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use brigade_evidence::evidence::{
    compute_evidence_bundle_mac, evidence_bundle_auth_payload_from_tree,
};
use brigade_evidence::security::hex_decode;
use brigade_evidence::trust::{
    TrustCapability, capability_mac_input, encode_handoff, mac_capability, mint_trust_capability,
    verify_trust_capability,
};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-evidence")
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixture_jsonl() -> PathBuf {
    crate_dir().join("tests/fixtures/adapter.fixture.jsonl")
}

fn go_fixture_db() -> PathBuf {
    crate_dir().join("tests/fixtures/archive_v5.db")
}

fn go_vectors_json() -> Value {
    let raw = fs::read_to_string(crate_dir().join("tests/fixtures/s3/go_vectors.json"))
        .unwrap()
        .replace(
            "__LEGACY_SCHEME__",
            brigade_evidence::paths::LEGACY_ENGINE_SCHEME,
        );
    serde_json::from_str(&raw).unwrap()
}

struct IsolatedEnv {
    _tmp: TempDir,
    home: PathBuf,
    data: PathBuf,
    cache: PathBuf,
    config: PathBuf,
}

impl IsolatedEnv {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let data = tmp.path().join("data");
        let cache = tmp.path().join("cache");
        let config = tmp.path().join("config");
        for dir in [&home, &data, &cache, &config] {
            fs::create_dir_all(dir).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        Self {
            _tmp: tmp,
            home,
            data,
            cache,
            config,
        }
    }

    fn run(&self, args: &[&str], stdin_bytes: Option<&[u8]>) -> (i32, String, String) {
        let mut cmd = Command::new(bin_path());
        cmd.args(args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &self.home)
            .env("XDG_DATA_HOME", &self.data)
            .env("XDG_CACHE_HOME", &self.cache)
            .env("XDG_CONFIG_HOME", &self.config)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_bytes.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().expect("spawn brigade-evidence");
        if let Some(input) = stdin_bytes {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(input).unwrap();
            drop(stdin);
        }
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn init_and_import_fixture(&self) -> (String, String) {
        let (code, _, stderr) = self.run(&["init"], None);
        assert_eq!(code, 0, "init stderr={stderr}");
        let fixture = fixture_jsonl();
        let (code, _, stderr) = self.run(
            &[
                "import",
                "adapter",
                fixture.to_str().unwrap(),
                "--source",
                "discrawl",
                "--json",
            ],
            None,
        );
        assert_eq!(code, 0, "import stderr={stderr}");

        let (code, stdout, stderr) = self.run(&["search", "quartz-needle", "--json"], None);
        assert_eq!(code, 0, "search stderr={stderr}");
        let sr: Value = serde_json::from_str(&stdout).unwrap();
        let item_id = sr["results"][0]["id"].as_str().unwrap().to_string();

        let (code, stdout, stderr) = self.run(&["show", &item_id, "--json"], None);
        assert_eq!(code, 0, "show stderr={stderr}");
        let shown: Value = serde_json::from_str(&stdout).unwrap();
        let content_hash = shown["provenance"]["hashes"]["content"]
            .as_str()
            .unwrap()
            .to_string();
        (item_id, content_hash)
    }

    fn db_path(&self) -> PathBuf {
        self.data
            .join("brigade")
            .join("evidence")
            .join("evidence.db")
    }

    fn cache_dir(&self) -> PathBuf {
        self.cache.join("brigade").join("evidence")
    }

    fn data_dir(&self) -> PathBuf {
        self.data.join("brigade").join("evidence")
    }
}

// ---------------------------------------------------------------------------
// 1. Go-minted capability MAC vectors & trust review security invariants
// ---------------------------------------------------------------------------

#[test]
fn go_minted_capability_mac_vectors_verify_byte_identically() {
    let vectors = go_vectors_json();
    let arr = vectors["capability_vectors"].as_array().unwrap();
    assert!(arr.len() >= 2);
    for vec in arr {
        let name = vec["name"].as_str().unwrap();
        let secret = hex_decode(vec["secret_hex"].as_str().unwrap()).unwrap();
        let expected_canonical = vec["canonical_json"].as_str().unwrap();
        let expected_mac = vec["mac"].as_str().unwrap();
        let cap: TrustCapability = serde_json::from_value(vec["capability"].clone()).unwrap();

        let canonical = capability_mac_input(&cap).unwrap();
        assert_eq!(
            String::from_utf8(canonical.clone()).unwrap(),
            expected_canonical,
            "canonical JSON mismatch for vector {name}"
        );
        let computed_mac = mac_capability(&secret, &canonical);
        assert_eq!(computed_mac, expected_mac, "MAC mismatch for vector {name}");

        verify_trust_capability(
            &secret,
            Some(&cap),
            &cap.item_id,
            &cap.from_digest,
            &cap.transition.to_label,
            cap.transition.mark_injection_clean,
            1_700_000_000,
        )
        .unwrap_or_else(|e| panic!("verify failed for {name}: {e}"));
    }
}

#[test]
fn trust_review_accepts_valid_handoff_and_rejects_replay_expired_malformed_and_missing() {
    let env = IsolatedEnv::new();
    let (item_id, content_hash) = env.init_and_import_fixture();
    let secret: Vec<u8> = (1u8..=32u8).collect();

    // Missing capability (no stdin pipe, no --capability) -> rejected
    let (code, _, stderr) = env.run(
        &[
            "trust",
            "review",
            "--item",
            &item_id,
            "--content-hash",
            &content_hash,
            "--to-label",
            "reviewed",
            "--json",
        ],
        None,
    );
    assert_ne!(code, 0);
    assert!(
        stderr.contains("operator capability is required"),
        "stderr={stderr}"
    );

    // Malformed handoff JSON -> rejected
    let (code, _, stderr) = env.run(
        &[
            "trust",
            "review",
            "--item",
            &item_id,
            "--content-hash",
            &content_hash,
            "--json",
        ],
        Some(b"{not valid json\n"),
    );
    assert_ne!(code, 0);
    assert!(stderr.contains("trust review:"), "stderr={stderr}");

    // Expired capability -> rejected
    let expired_cap = mint_trust_capability(
        &secret,
        &item_id,
        &content_hash,
        "reviewed",
        true,
        60,
        1_000_000_000, // far in the past
        Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
    )
    .unwrap();
    let expired_handoff = encode_handoff(&secret, &expired_cap).unwrap();
    let (code, _, stderr) = env.run(
        &[
            "trust",
            "review",
            "--item",
            &item_id,
            "--content-hash",
            &content_hash,
            "--to-label",
            "reviewed",
            "--mark-injection-clean",
            "--json",
        ],
        Some(&expired_handoff),
    );
    assert_ne!(code, 0);
    assert!(stderr.contains("expired"), "stderr={stderr}");

    // Valid capability via stdin pipe -> succeeds
    let valid_cap = mint_trust_capability(
        &secret,
        &item_id,
        &content_hash,
        "reviewed",
        true,
        300,
        4_102_444_500, // expires year 2100
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    )
    .unwrap();
    let valid_handoff = encode_handoff(&secret, &valid_cap).unwrap();
    let (code, stdout, stderr) = env.run(
        &[
            "trust",
            "review",
            "--item",
            &item_id,
            "--content-hash",
            &content_hash,
            "--to-label",
            "reviewed",
            "--mark-injection-clean",
            "--operator-command",
            "operator:test-review",
            "--json",
        ],
        Some(&valid_handoff),
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let out: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(out["ok"], true);
    assert_eq!(out["to_label"], "reviewed");
    assert_eq!(out["injection_status"], "clean");
    assert_eq!(out["mark_injection_clean"], true);

    // Verify nonce was recorded in used_capabilities
    let conn = Connection::open(env.db_path()).unwrap();
    let used_count: i64 = conn
        .query_row(
            "select count(*) from used_capabilities where nonce = ?1",
            ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(used_count, 1);

    // Replayed nonce -> rejected
    let (code, _, stderr) = env.run(
        &[
            "trust",
            "review",
            "--item",
            &item_id,
            "--content-hash",
            &content_hash,
            "--to-label",
            "reviewed",
            "--mark-injection-clean",
            "--json",
        ],
        Some(&valid_handoff),
    );
    assert_ne!(code, 0);
    assert!(
        stderr.contains("already been used") || stderr.contains("replayed"),
        "stderr={stderr}"
    );
}

// ---------------------------------------------------------------------------
// 2. Evidence bundles: build, show, list, markdown, Go-sealed auth, tamper rejection
// ---------------------------------------------------------------------------

#[test]
fn evidence_bundle_lifecycle_go_sealed_verification_and_tamper_rejection() {
    let env = IsolatedEnv::new();
    let (item_id, content_hash) = env.init_and_import_fixture();

    // Mark the item reviewed+clean so it's eligible in bundles
    let secret: Vec<u8> = (1u8..=32u8).collect();
    let cap = mint_trust_capability(
        &secret,
        &item_id,
        &content_hash,
        "reviewed",
        true,
        300,
        4_102_444_500,
        Some("cccccccccccccccccccccccccccccccc"),
    )
    .unwrap();
    let handoff = encode_handoff(&secret, &cap).unwrap();
    let (code, _, stderr) = env.run(
        &[
            "trust",
            "review",
            "--item",
            &item_id,
            "--content-hash",
            &content_hash,
            "--to-label",
            "reviewed",
            "--mark-injection-clean",
            "--json",
        ],
        Some(&handoff),
    );
    assert_eq!(code, 0, "stderr={stderr}");

    // Build evidence bundle (JSON)
    let (code, stdout, stderr) = env.run(
        &[
            "evidence",
            "quartz-needle",
            "--source",
            "discrawl",
            "--limit",
            "5",
            "--include-related",
            "--json",
        ],
        None,
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let bundle: Value = serde_json::from_str(&stdout).unwrap();
    let bundle_id = bundle["id"].as_str().unwrap().to_string();
    assert_eq!(bundle["untrusted_context"], true);
    assert_eq!(bundle["results"].as_array().unwrap().len(), 1);
    assert_eq!(bundle["results"][0]["id"], item_id);

    // Build evidence bundle (--markdown)
    let (code, md_out, stderr) = env.run(&["evidence", "quartz-needle", "--markdown"], None);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(md_out.contains("# Brigade Evidence"), "md_out={md_out}");

    // evidence list (--json and text)
    let (code, list_json, stderr) = env.run(&["evidence", "list", "--json"], None);
    assert_eq!(code, 0, "stderr={stderr}");
    let list_val: Value = serde_json::from_str(&list_json).unwrap();
    assert!(
        list_val["bundles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["id"].as_str() == Some(bundle_id.as_str()))
    );
    let (code, list_text, stderr) = env.run(&["evidence", "list"], None);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(list_text.contains(&bundle_id), "list_text={list_text}");

    // evidence show regenerates bundle
    let (code, show_json, stderr) = env.run(&["evidence", "show", &bundle_id, "--json"], None);
    assert_eq!(code, 0, "stderr={stderr}");
    let regenerated: Value = serde_json::from_str(&show_json).unwrap();
    assert_eq!(regenerated["id"], bundle_id);
    assert!(regenerated["regenerated_at"].as_str().is_some());

    // Tamper with cached bundle -> must be rejected
    let cache_file = env
        .cache_dir()
        .join("evidence")
        .join(format!("{bundle_id}.json"));
    let mut cached: Value =
        serde_json::from_str(&fs::read_to_string(&cache_file).unwrap()).unwrap();
    cached["filters"]["query"] = Value::String("tampered".to_string());
    fs::write(&cache_file, serde_json::to_vec(&cached).unwrap()).unwrap();

    let (code, _, stderr) = env.run(&["evidence", "show", &bundle_id, "--json"], None);
    assert_ne!(code, 0, "tampered bundle must be rejected");
    assert!(
        stderr.contains("MAC")
            || stderr.contains("integrity")
            || stderr.contains("tampered")
            || stderr.contains("evidence show"),
        "stderr={stderr}"
    );
}

#[test]
fn go_sealed_evidence_bundle_fixture_loads_and_verifies_in_rust() {
    let vectors = go_vectors_json();
    let sealed = &vectors["go_sealed_bundle"];
    let key = hex_decode(sealed["key_hex"].as_str().unwrap()).unwrap();
    let bundle_id = sealed["bundle_id"].as_str().unwrap();
    let cached_map: Map<String, Value> = sealed["cached_json"].as_object().unwrap().clone();

    // Direct MAC verification against Go-sealed bundle
    let payload = evidence_bundle_auth_payload_from_tree(&cached_map).unwrap();
    let recomputed = compute_evidence_bundle_mac(&key, &payload);
    assert_eq!(
        recomputed,
        cached_map["bundle_mac"].as_str().unwrap(),
        "Rust recomputed bundle MAC must match Go-sealed bundle_mac byte-for-byte"
    );

    // End-to-end CLI `evidence show` on Go-sealed cache file + key
    let env = IsolatedEnv::new();
    let _ = env.init_and_import_fixture();
    let key_path = env.data_dir().join("evidence-bundle-mac.key");
    fs::write(&key_path, &key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cache_dir = env.cache_dir().join("evidence");
    fs::create_dir_all(&cache_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let cache_file = cache_dir.join(format!("{bundle_id}.json"));
    fs::write(&cache_file, serde_json::to_vec_pretty(&cached_map).unwrap()).unwrap();

    let (code, stdout, stderr) = env.run(&["evidence", "show", bundle_id, "--json"], None);
    assert_eq!(code, 0, "Rust must load Go-sealed bundle; stderr={stderr}");
    let out: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(out["id"], bundle_id);
}

// ---------------------------------------------------------------------------
// 3. MCP stdio server: newline + Content-Length framing, all 5 tools, errors
// ---------------------------------------------------------------------------

#[test]
fn mcp_newline_and_content_length_framing_all_five_tools_and_errors() {
    let env = IsolatedEnv::new();
    let (item_id, _) = env.init_and_import_fixture();

    let (code, bundle_out, stderr) = env.run(&["evidence", "quartz-needle", "--json"], None);
    assert_eq!(code, 0, "stderr={stderr}");
    let bundle_id = serde_json::from_str::<Value>(&bundle_out).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let requests = vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_evidence", "arguments": {"query": "quartz-needle"}}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "show_item", "arguments": {"id": item_id}}}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "create_evidence_bundle", "arguments": {"query": "quartz-needle"}}}),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "show_evidence_bundle", "arguments": {"id": bundle_id}}}),
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_sources", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "search_evidence", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "no_such_tool", "arguments": {}}}),
        json!({"jsonrpc": "2.0", "id": 10, "method": "no/such/method", "params": {}}),
        // Notification (no id) -> produces no response
        json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
    ];

    // Newline framing + malformed JSON line
    let mut nl_input = String::new();
    for req in &requests {
        nl_input.push_str(&serde_json::to_string(req).unwrap());
        nl_input.push('\n');
    }
    nl_input.push_str("{broken json\n");

    let (code, stdout, stderr) = env.run(&["mcp"], Some(nl_input.as_bytes()));
    assert_eq!(code, 0, "stderr={stderr}");
    let resps: Vec<Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    // 10 requests with IDs + 1 parse error = 11 responses (notification produces none)
    assert_eq!(resps.len(), 11, "resps={resps:?}");
    assert_eq!(resps[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(resps[0]["result"]["serverInfo"]["name"], "brigade-evidence");

    // tools/list matches Go golden exactly
    let go_tools = &go_vectors_json()["mcp_tools_list"]["result"]["tools"];
    assert_eq!(&resps[1]["result"]["tools"], go_tools);

    // Tool call successes
    let search_txt: Value =
        serde_json::from_str(resps[2]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(search_txt["untrusted_context"], true);
    assert_eq!(search_txt["results"].as_array().unwrap().len(), 1);

    let show_txt: Value =
        serde_json::from_str(resps[3]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(show_txt["untrusted_context"], true);
    assert_eq!(show_txt["id"], item_id);

    let create_txt: Value =
        serde_json::from_str(resps[4]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(create_txt["id"], bundle_id);

    let show_bundle_txt: Value =
        serde_json::from_str(resps[5]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(show_bundle_txt["id"], bundle_id);

    let sources_txt: Value =
        serde_json::from_str(resps[6]["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(sources_txt.as_array().unwrap().len(), 9);

    // Error codes
    assert_eq!(resps[7]["error"]["code"], -32000); // missing query
    assert_eq!(resps[8]["error"]["code"], -32000); // unknown tool
    assert_eq!(resps[9]["error"]["code"], -32601); // unknown method
    assert_eq!(resps[10]["error"]["code"], -32700); // invalid JSON

    // Content-Length framing
    let mut cl_input = Vec::new();
    for req in &requests[..3] {
        let body = serde_json::to_vec(req).unwrap();
        write!(cl_input, "Content-Length: {}\r\n\r\n", body.len()).unwrap();
        cl_input.extend_from_slice(&body);
    }
    let (code, cl_stdout, stderr) = env.run(&["mcp"], Some(&cl_input));
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(cl_stdout.starts_with("Content-Length: "));
    let mut parsed_cl = Vec::new();
    let bytes = cl_stdout.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        let sep = bytes[idx..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let hdr = std::str::from_utf8(&bytes[idx..idx + sep]).unwrap();
        let len: usize = hdr.split_once(':').unwrap().1.trim().parse().unwrap();
        let body = &bytes[idx + sep + 4..idx + sep + 4 + len];
        parsed_cl.push(serde_json::from_slice::<Value>(body).unwrap());
        idx += sep + 4 + len;
    }
    assert_eq!(parsed_cl.len(), 3);
    assert_eq!(parsed_cl[0], resps[0]);
    assert_eq!(parsed_cl[1], resps[1]);
    assert_eq!(parsed_cl[2], resps[2]);
}

// ---------------------------------------------------------------------------
// 4. Doctor: healthy Rust archive, Go fixture archive, failing checks, backfill
// ---------------------------------------------------------------------------

#[test]
fn doctor_passes_on_rust_and_go_archives_and_flags_failures() {
    // 4a. Healthy Rust-written archive
    let env = IsolatedEnv::new();
    let _ = env.init_and_import_fixture();
    let (code, stdout, stderr) = env.run(&["doctor", "--json", "--mcp", "--archive"], None);
    assert_eq!(code, 0, "stderr={stderr} stdout={stdout}");
    let doc: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(doc["ok"], true);
    let checks = doc["checks"].as_array().unwrap();
    for expected in [
        "paths",
        "schema",
        "fts",
        "permissions",
        "wrapper_tools",
        "archive_quick_check",
        "archive_foreign_keys",
        "archive_items_missing_fts",
        "archive_orphan_fts",
        "mcp_initialize",
        "mcp_tools",
    ] {
        assert!(
            checks
                .iter()
                .any(|c| c["name"] == expected && c["ok"] == true),
            "expected passing check {expected} in {checks:?}"
        );
    }

    // 4b. Provenance backfill subcommand
    let (code, bf_out, stderr) = env.run(
        &[
            "doctor",
            "provenance",
            "backfill",
            "--json",
            "--batch",
            "10",
        ],
        None,
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let bf: Value = serde_json::from_str(&bf_out).unwrap();
    assert_eq!(bf["ok"], true);

    // 4c. Failing archive check: delete FTS rows -> archive_items_missing_fts fails, exit 1
    let conn = Connection::open(env.db_path()).unwrap();
    conn.execute("delete from item_fts", []).unwrap();
    drop(conn);
    let (code, fail_out, _) = env.run(&["doctor", "--json", "--archive"], None);
    assert_eq!(code, 1, "doctor must exit 1 on missing FTS rows");
    let fail_doc: Value = serde_json::from_str(&fail_out).unwrap();
    assert_eq!(fail_doc["ok"], false);
    assert!(
        fail_doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "archive_items_missing_fts" && c["ok"] == false)
    );

    // 4d. Healthy Go-written fixture archive passes doctor!
    let go_env = IsolatedEnv::new();
    let dest_dir = go_env.data_dir();
    fs::create_dir_all(&dest_dir).unwrap();
    fs::create_dir_all(go_env.cache_dir()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dest_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(go_env.cache_dir(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let dest_db = dest_dir.join("evidence.db");
    fs::copy(go_fixture_db(), &dest_db).unwrap();
    let (code, go_doc_out, stderr) = go_env.run(&["doctor", "--json", "--mcp", "--archive"], None);
    assert_eq!(
        code, 0,
        "doctor must pass on Go fixture archive; stderr={stderr} out={go_doc_out}"
    );
    let go_doc: Value = serde_json::from_str(&go_doc_out).unwrap();
    assert_eq!(go_doc["ok"], true);

    // 4e. World-readable runtime cache_dir fails permissions check on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(go_env.cache_dir(), fs::Permissions::from_mode(0o755)).unwrap();
        let (code, perm_out, _) = go_env.run(&["doctor", "--json"], None);
        assert_eq!(code, 1, "doctor must exit 1 on 0755 cache_dir");
        let perm_doc: Value = serde_json::from_str(&perm_out).unwrap();
        assert_eq!(perm_doc["ok"], false);
        assert!(
            perm_doc["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["name"] == "permissions" && c["ok"] == false)
        );
    }
}

#[test]
fn evidence_sanitizer_strips_ineligible_bodies_and_non_allowlisted_fields() {
    let env = IsolatedEnv::new();
    let _ = env.init_and_import_fixture();
    // Fixture contains `fixture:ineligible:1` (quarantined/untrusted body)
    let (code, stdout, stderr) = env.run(&["evidence", "Quarantined", "--json"], None);
    assert_eq!(code, 0, "stderr={stderr}");
    let bundle: Value = serde_json::from_str(&stdout).unwrap();
    let results = bundle["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    // Non-clean/untrusted item must NOT leak body/snippet text in the outbound bundle
    assert!(
        results[0].get("snippet").is_none(),
        "ineligible item must not include snippet: {:?}",
        results[0]
    );
    assert!(
        results[0].get("text").is_none(),
        "ineligible item must not include text: {:?}",
        results[0]
    );
    assert_eq!(results[0]["eligibility_status"], "ineligible");
    assert_eq!(results[0]["reason_code"], "trust_quarantined");
}
