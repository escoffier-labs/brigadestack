use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use rusqlite::{Connection, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-evidence")
}

fn fixture_adapter_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/adapter.fixture.jsonl")
}

fn run_bin(home: &Path, args: &[&str]) -> (i32, String, String) {
    run_bin_in_dir(home, None, args)
}

fn run_bin_in_dir(home: &Path, cwd: Option<&Path>, args: &[&str]) -> (i32, String, String) {
    let mut cmd = Command::new(bin_path());
    cmd.args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"));
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let output = cmd.output().expect("run brigade-evidence");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8(output.stdout).expect("utf8 stdout"),
        String::from_utf8(output.stderr).expect("utf8 stderr"),
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_file_hex(path: &Path) -> String {
    let bytes = fs::read(path).expect("read file for sha256");
    sha256_hex(&bytes)
}

fn canonical_db_path(home: &Path) -> PathBuf {
    home.join(".local/share/brigade/evidence/evidence.db")
}

#[test]
fn sources_discover_reports_all_nine_harnesses_and_counts() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // 1) codex: plain .jsonl + matching .jsonl.zst (deduped to 1) + standalone .jsonl.zst (1) + ignored backup/sidecar/deleted
    let codex_dir = home.join(".codex/sessions/2026/07");
    fs::create_dir_all(&codex_dir).unwrap();
    fs::write(codex_dir.join("rollout-a.jsonl"), "{}\n").unwrap();
    fs::write(codex_dir.join("rollout-a.jsonl.zst"), b"zst").unwrap();
    fs::write(codex_dir.join("rollout-b.jsonl.zst"), b"zst").unwrap();
    fs::write(codex_dir.join("rollout-c.backup.jsonl"), "{}\n").unwrap();
    fs::write(codex_dir.join("rollout-d.metadata.jsonl"), "{}\n").unwrap();
    fs::create_dir_all(codex_dir.join("deleted")).unwrap();
    fs::write(codex_dir.join("deleted/old.jsonl"), "{}\n").unwrap();

    // 2) claude: 1 valid session
    let claude_dir = home.join(".claude/projects/demo");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::write(claude_dir.join("session.jsonl"), "{}\n").unwrap();

    // 3) hermes: session_*.json + trajectory_samples.jsonl, ignore request_dump_*
    let hermes_dir = home.join(".hermes/sessions");
    fs::create_dir_all(&hermes_dir).unwrap();
    fs::write(hermes_dir.join("session_demo.json"), "{}\n").unwrap();
    fs::write(hermes_dir.join("trajectory_samples.jsonl"), "{}\n").unwrap();
    fs::write(hermes_dir.join("request_dump_1.jsonl"), "{}\n").unwrap();

    // 4) opencode: 1 export json, ignore session_diff subdir
    let opencode_dir = home.join(".local/share/opencode");
    fs::create_dir_all(opencode_dir.join("session_diff")).unwrap();
    fs::write(opencode_dir.join("export.json"), "{}\n").unwrap();
    fs::write(opencode_dir.join("session_diff/diff.json"), "{}\n").unwrap();

    // 5) cursor: conversation-search.db (2 rows) + prompt_history.json (1) + chats/c1 (1) + acp-sessions/a1 (1) = 5
    let cursor_root = home.join(".config/Cursor/User");
    fs::create_dir_all(cursor_root.join("globalStorage")).unwrap();
    let cursor_db = cursor_root.join("globalStorage/conversation-search.db");
    {
        let conn = Connection::open(&cursor_db).unwrap();
        conn.execute_batch(
            "create table conversations(id text primary key); \
             insert into conversations(id) values ('c1'), ('c2');",
        )
        .unwrap();
    }
    fs::write(cursor_root.join("prompt_history.json"), "[]").unwrap();
    fs::create_dir_all(cursor_root.join("chats/chat-1")).unwrap();
    fs::create_dir_all(cursor_root.join("acp-sessions/acp-1")).unwrap();

    // 6) grok: 1 session dir with both summary.json and chat_history.jsonl counts as 1
    let grok_session = home.join(".grok/sessions/proj/sess-1");
    fs::create_dir_all(&grok_session).unwrap();
    fs::write(grok_session.join("summary.json"), "{}").unwrap();
    fs::write(grok_session.join("chat_history.jsonl"), "{}\n").unwrap();

    // 7) antigravity: 1 valid UUID session with transcript_full.jsonl, 1 non-UUID dir ignored
    let ag_brain = home.join(".gemini/antigravity-cli/brain");
    let ag_logs = ag_brain.join("00000000-0000-4000-8000-000000000001/.system_generated/logs");
    fs::create_dir_all(&ag_logs).unwrap();
    fs::write(ag_logs.join("transcript_full.jsonl"), "{}\n").unwrap();
    fs::create_dir_all(ag_brain.join("not-a-uuid/.system_generated/logs")).unwrap();
    fs::write(
        ag_brain.join("not-a-uuid/.system_generated/logs/transcript.jsonl"),
        "{}\n",
    )
    .unwrap();

    let (code, stdout, stderr) = run_bin(home, &["sources", "discover", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let entries: Vec<Value> = serde_json::from_str(&stdout).expect("valid json array");
    assert_eq!(entries.len(), 9);

    let by_kind = |kind: &str| -> &Value {
        entries
            .iter()
            .find(|v| v["source_kind"] == kind)
            .unwrap_or_else(|| panic!("missing source_kind {kind}"))
    };
    assert_eq!(by_kind("codex")["exists"], true);
    assert_eq!(by_kind("codex")["count"], 2);
    assert_eq!(by_kind("codex")["status"], "native-jsonl");

    assert_eq!(by_kind("openclaw")["exists"], false);
    assert_eq!(by_kind("openclaw")["count"], 0);

    assert_eq!(by_kind("claude")["exists"], true);
    assert_eq!(by_kind("claude")["count"], 1);

    assert_eq!(by_kind("pi")["exists"], false);
    assert_eq!(by_kind("pi")["count"], 0);

    assert_eq!(by_kind("hermes")["exists"], true);
    assert_eq!(by_kind("hermes")["count"], 2);
    assert_eq!(by_kind("hermes")["status"], "native-json");

    assert_eq!(by_kind("opencode")["exists"], true);
    assert_eq!(by_kind("opencode")["count"], 1);

    assert_eq!(by_kind("cursor")["exists"], true);
    assert_eq!(by_kind("cursor")["count"], 5);
    assert_eq!(by_kind("cursor")["status"], "native-cursor");

    assert_eq!(by_kind("grok")["exists"], true);
    assert_eq!(by_kind("grok")["count"], 1);

    assert_eq!(by_kind("antigravity")["exists"], true);
    assert_eq!(by_kind("antigravity")["count"], 1);

    // Text mode
    let (code, text_out, stderr) = run_bin(home, &["sources", "discover"]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(text_out.contains("codex "));
    assert!(text_out.contains("count=2 status=native-jsonl"));

    // Usage error on missing or unknown subcommand
    let (code, _, stderr) = run_bin(home, &["sources"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("usage: brigade-evidence sources discover --json"));
}

#[test]
fn scans_list_show_diff_changed_are_readonly_and_match_contract() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let (code, _, stderr) = run_bin(home, &["init"]);
    assert_eq!(code, 0, "stderr={stderr}");

    let file_unchanged = tmp.path().join("unchanged.jsonl");
    let file_modified = tmp.path().join("modified.jsonl");
    let file_missing = tmp.path().join("missing.jsonl");
    let file_unseen = tmp.path().join("unseen.jsonl");
    fs::write(&file_unchanged, b"{\"line\":1}\n").unwrap();
    fs::write(&file_modified, b"{\"line\":2}\n").unwrap();
    fs::write(&file_unseen, b"{\"line\":3}\n").unwrap();

    let unchanged_hash = format!("sha256:{}", sha256_file_hex(&file_unchanged));
    let unchanged_size = fs::metadata(&file_unchanged).unwrap().len() as i64;
    let modified_old_hash = format!("sha256:{}", sha256_hex(b"old content\n"));

    let db_path = canonical_db_path(home);
    {
        let conn = Connection::open(&db_path).unwrap();
        // Switch to DELETE journal so read-only commands cannot touch sidecars or db bytes.
        conn.execute_batch("PRAGMA journal_mode = DELETE;").unwrap();
        conn.execute(
            "insert into source_scans(\
                id, source_kind, path, size, mtime, content_hash, generated_hash, \
                first_seen_at, last_seen_at, last_imported_at, records_generated, warnings\
             ) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                "scan-1",
                "codex",
                file_unchanged.to_str().unwrap(),
                unchanged_size,
                "2026-07-01T00:00:00Z",
                unchanged_hash,
                "sha256:gen1",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                4i64,
                0i64
            ],
        )
        .unwrap();
        conn.execute(
            "insert into source_scans(\
                id, source_kind, path, size, mtime, content_hash, generated_hash, \
                first_seen_at, last_seen_at, last_imported_at, records_generated, warnings\
             ) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                "scan-2",
                "codex",
                file_modified.to_str().unwrap(),
                12i64,
                "2026-07-01T00:00:00Z",
                modified_old_hash,
                "sha256:gen2",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                Option::<String>::None,
                7i64,
                1i64
            ],
        )
        .unwrap();
        conn.execute(
            "insert into source_scans(\
                id, source_kind, path, size, mtime, content_hash, generated_hash, \
                first_seen_at, last_seen_at, last_imported_at, records_generated, warnings\
             ) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                "scan-3",
                "claude",
                file_missing.to_str().unwrap(),
                50i64,
                "2026-07-01T00:00:00Z",
                "sha256:missing",
                "sha256:gen3",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                2i64,
                0i64
            ],
        )
        .unwrap();
    }
    let before_db_hash = sha256_file_hex(&db_path);

    // scans list --json
    let (code, stdout, stderr) = run_bin(home, &["scans", "list", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let listed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(listed["scans"].as_array().unwrap().len(), 3);

    // scans list --source codex --json
    let (code, stdout, stderr) = run_bin(home, &["scans", "list", "--source", "codex", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let codex_listed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(codex_listed["scans"].as_array().unwrap().len(), 2);

    // scans list text
    let (code, text_out, stderr) = run_bin(home, &["scans", "list", "--source", "claude"]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(text_out.contains("claude "));
    assert!(text_out.contains("records=2 warnings=0"));

    // scans show by id and by path
    let (code, stdout, stderr) = run_bin(home, &["scans", "show", "scan-1", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let shown: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(shown["id"], "scan-1");
    assert_eq!(shown["records_generated"], 4);

    let (code, stdout, stderr) = run_bin(
        home,
        &["scans", "show", file_modified.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let shown_path: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(shown_path["id"], "scan-2");
    assert!(shown_path["last_imported_at"].is_null());

    // scans show not found
    let (code, _, stderr) = run_bin(home, &["scans", "show", "no-such-scan", "--json"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("scans show: not found"));

    // scans diff: unchanged
    let (code, stdout, stderr) = run_bin(
        home,
        &["scans", "diff", file_unchanged.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let d_unchanged: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(d_unchanged["known"], true);
    assert_eq!(d_unchanged["exists"], true);
    assert_eq!(d_unchanged["changed"], false);
    assert_eq!(d_unchanged["status"], "unchanged");

    // scans diff: changed
    let (code, stdout, stderr) = run_bin(
        home,
        &["scans", "diff", file_modified.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let d_changed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(d_changed["known"], true);
    assert_eq!(d_changed["exists"], true);
    assert_eq!(d_changed["changed"], true);
    assert_eq!(d_changed["status"], "changed");

    // scans diff: missing
    let (code, stdout, stderr) = run_bin(
        home,
        &["scans", "diff", file_missing.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let d_missing: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(d_missing["known"], true);
    assert_eq!(d_missing["exists"], false);
    assert_eq!(d_missing["changed"], true);
    assert_eq!(d_missing["status"], "missing");

    // scans diff: unseen
    let (code, stdout, stderr) = run_bin(
        home,
        &["scans", "diff", file_unseen.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let d_unseen: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(d_unseen["known"], false);
    assert_eq!(d_unseen["exists"], true);
    assert_eq!(d_unseen["changed"], true);
    assert_eq!(d_unseen["status"], "unseen");

    // scans changed --json (all sources -> scan-2 changed + scan-3 missing)
    let (code, stdout, stderr) = run_bin(home, &["scans", "changed", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let changed_all: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(changed_all["changed"].as_array().unwrap().len(), 2);

    // scans changed --source codex (only scan-2)
    let (code, text_out, stderr) = run_bin(home, &["scans", "changed", "--source", "codex"]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(text_out.contains("changed=true status=changed"));
    assert!(!text_out.contains("status=missing"));

    // Verify archive DB bytes were not modified by any scans command
    assert_eq!(sha256_file_hex(&db_path), before_db_hash);
}

#[test]
fn scans_diff_normalizes_dot_and_parent_path_segments() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let (code, _, stderr) = run_bin(home, &["init"]);
    assert_eq!(code, 0, "stderr={stderr}");

    let work_dir = tmp.path().join("sessions");
    fs::create_dir_all(&work_dir).unwrap();
    let file = work_dir.join("session.jsonl");
    let body = b"{\"ok\":true}\n";
    fs::write(&file, body).unwrap();
    let hash = format!("sha256:{}", sha256_hex(body));
    let canonical_str = file.to_str().unwrap();

    let db_path = canonical_db_path(home);
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "insert into source_scans(
                id, source_kind, path, size, mtime, content_hash, generated_hash,
                first_seen_at, last_seen_at, last_imported_at, records_generated, warnings
            ) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                "scan-norm",
                "codex",
                canonical_str,
                body.len() as i64,
                "2026-07-01T00:00:00Z",
                hash,
                "sha256:gennorm",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                1i64,
                0i64,
            ],
        )
        .unwrap();
    }

    // Relative path with leading ./ resolves to the stored absolute path
    let (code, stdout, stderr) = run_bin_in_dir(
        home,
        Some(&work_dir),
        &["scans", "diff", "./session.jsonl", "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let diff_rel: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(diff_rel["known"], true);
    assert_eq!(diff_rel["changed"], false);
    assert_eq!(diff_rel["status"], "unchanged");

    // Path with parent segment (../sessions/session.jsonl) also resolves cleanly
    let parent_form = format!("{}/../sessions/session.jsonl", work_dir.display());
    let (code, stdout, stderr) = run_bin(home, &["scans", "diff", &parent_form, "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let diff_parent: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(diff_parent["known"], true);
    assert_eq!(diff_parent["changed"], false);
    assert_eq!(diff_parent["status"], "unchanged");
}

#[test]
fn scans_changed_compares_each_source_independently_for_shared_path() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let (code, _, stderr) = run_bin(home, &["init"]);
    assert_eq!(code, 0, "stderr={stderr}");

    let shared = tmp.path().join("shared.jsonl");
    let body = b"{\"v\":2}\n";
    fs::write(&shared, body).unwrap();
    let current_hash = format!("sha256:{}", sha256_hex(body));
    let shared_str = shared.to_str().unwrap();

    let db_path = canonical_db_path(home);
    {
        let conn = Connection::open(&db_path).unwrap();
        // codex has an older, stale hash for shared.jsonl (changed)
        conn.execute(
            "insert into source_scans(
                id, source_kind, path, size, mtime, content_hash, generated_hash,
                first_seen_at, last_seen_at, last_imported_at, records_generated, warnings
            ) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                "scan-codex",
                "codex",
                shared_str,
                body.len() as i64,
                "2026-07-01T00:00:00Z",
                "sha256:stale",
                "sha256:gencodex",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                1i64,
                0i64,
            ],
        )
        .unwrap();
        // claude has a newer, up-to-date hash for the same path (unchanged)
        conn.execute(
            "insert into source_scans(
                id, source_kind, path, size, mtime, content_hash, generated_hash,
                first_seen_at, last_seen_at, last_imported_at, records_generated, warnings
            ) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                "scan-claude",
                "claude",
                shared_str,
                body.len() as i64,
                "2026-07-02T00:00:00Z",
                current_hash,
                "sha256:genclaude",
                "2026-07-02T00:00:00Z",
                "2026-07-02T00:00:00Z",
                "2026-07-02T00:00:00Z",
                1i64,
                0i64,
            ],
        )
        .unwrap();
    }

    let (code, stdout, stderr) =
        run_bin(home, &["scans", "changed", "--source", "codex", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let codex_changed: Value = serde_json::from_str(&stdout).unwrap();
    let arr = codex_changed["changed"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], "scan-codex");
    assert_eq!(arr[0]["source_kind"], "codex");

    let (code, stdout, stderr) =
        run_bin(home, &["scans", "changed", "--source", "claude", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let claude_changed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(claude_changed["changed"].as_array().unwrap().len(), 0);
}

#[test]
fn scans_changed_handles_legacy_directory_scan_rows() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let (code, _, stderr) = run_bin(home, &["init"]);
    assert_eq!(code, 0, "stderr={stderr}");

    let legacy_dir = tmp.path().join("opencode-root");
    fs::create_dir_all(&legacy_dir).unwrap();
    let file = tmp.path().join("normal.jsonl");
    let body = b"{\"line\":1}\n";
    fs::write(&file, body).unwrap();
    let file_hash = format!("sha256:{}", sha256_hex(body));

    let db_path = canonical_db_path(home);
    {
        let conn = Connection::open(&db_path).unwrap();
        // Legacy opencode directory row (size 0, empty hash)
        conn.execute(
            "insert into source_scans(
                id, source_kind, path, size, mtime, content_hash, generated_hash,
                first_seen_at, last_seen_at, last_imported_at, records_generated, warnings
            ) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                "scan-dir",
                "opencode",
                legacy_dir.to_str().unwrap(),
                0i64,
                "",
                "",
                "sha256:gendir",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                2i64,
                0i64,
            ],
        )
        .unwrap();
        // Normal unchanged file row
        conn.execute(
            "insert into source_scans(
                id, source_kind, path, size, mtime, content_hash, generated_hash,
                first_seen_at, last_seen_at, last_imported_at, records_generated, warnings
            ) values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                "scan-file",
                "codex",
                file.to_str().unwrap(),
                body.len() as i64,
                "2026-07-01T00:00:00Z",
                file_hash,
                "sha256:genfile",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                "2026-07-01T00:00:00Z",
                1i64,
                0i64,
            ],
        )
        .unwrap();
    }

    let (code, stdout, stderr) = run_bin(home, &["scans", "changed", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let changed: Value = serde_json::from_str(&stdout).unwrap();
    let arr = changed["changed"].as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], "scan-dir");
    assert_eq!(arr[0]["exists"], true);
    assert_eq!(arr[0]["changed"], true);
    assert_eq!(arr[0]["status"], "changed");
    assert!(arr[0].get("current_hash").is_none());
}

#[test]
fn diff_compares_items_and_relations_in_both_directions_readonly() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    // Initialize live archive and import fixture
    let (code, _, stderr) = run_bin(home, &["init"]);
    assert_eq!(code, 0, "stderr={stderr}");

    let branch_a = tmp.path().join("branch_a.db");
    let db_path = canonical_db_path(home);
    {
        let conn = Connection::open(&db_path).unwrap();
        let escaped = branch_a.to_str().unwrap().replace('\'', "''");
        conn.execute_batch(&format!("VACUUM INTO '{escaped}';"))
            .unwrap();
    }

    // Import fixture into live archive so live diverges from branch_a
    let fixture = fixture_adapter_path();
    let (code, _, stderr) = run_bin(
        home,
        &["import", "adapter", fixture.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");

    let (code, status_out, stderr) = run_bin(home, &["status", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let status_val: Value = serde_json::from_str(&status_out).unwrap();
    let total_items = status_val["items"].as_u64().unwrap();
    assert!(total_items > 0);

    let branch_b = tmp.path().join("branch_b.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        let escaped = branch_b.to_str().unwrap().replace('\'', "''");
        conn.execute_batch(&format!("VACUUM INTO '{escaped}';"))
            .unwrap();
    }

    let hash_a_before = sha256_file_hex(&branch_a);
    let hash_b_before = sha256_file_hex(&branch_b);

    // 2-arg diff: A -> B reports all imported items as added
    let (code, stdout, stderr) = run_bin(
        home,
        &[
            "diff",
            branch_a.to_str().unwrap(),
            branch_b.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let d_ab: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(d_ab["items"]["added"], total_items);
    assert_eq!(d_ab["items"]["changed"], 0);
    assert_eq!(d_ab["items"]["removed"], 0);
    assert!(
        d_ab["items"]["added_ids"].as_array().unwrap().len() <= 20,
        "added_ids must be capped at 20"
    );
    assert!(
        d_ab["items"]["added_ids"][0]
            .as_str()
            .unwrap()
            .contains('/'),
        "display idents use / separator"
    );

    // Reverse direction: B -> A reports all items as removed
    let (code, stdout, stderr) = run_bin(
        home,
        &[
            "diff",
            branch_b.to_str().unwrap(),
            branch_a.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let d_ba: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(d_ba["items"]["removed"], total_items);
    assert_eq!(d_ba["items"]["added"], 0);
    assert_eq!(d_ba["items"]["changed"], 0);

    // 1-arg diff: live (B state) vs branch_b -> identical
    let (code, stdout, stderr) = run_bin(home, &["diff", branch_b.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let d_same: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(d_same["items"]["added"], 0);
    assert_eq!(d_same["items"]["changed"], 0);
    assert_eq!(d_same["items"]["removed"], 0);
    assert_eq!(d_same["relations"]["added"], 0);
    assert_eq!(d_same["relations"]["removed"], 0);

    // Text output format
    let (code, text_out, stderr) = run_bin(
        home,
        &[
            "diff",
            branch_a.to_str().unwrap(),
            branch_b.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(text_out.starts_with(&format!("items: +{total_items} ~0 -0  relations: +")));

    // Missing file fails cleanly without creating it
    let missing = tmp.path().join("nope.db");
    let (code, _, stderr) = run_bin(home, &["diff", missing.to_str().unwrap(), "--json"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("not found:"));
    assert!(!missing.exists());

    // Neither branch DB was mutated
    assert_eq!(sha256_file_hex(&branch_a), hash_a_before);
    assert_eq!(sha256_file_hex(&branch_b), hash_b_before);
}

#[test]
fn diff_detects_changed_items_and_relation_deltas() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let (code, _, stderr) = run_bin(home, &["init"]);
    assert_eq!(code, 0, "stderr={stderr}");

    let fixture = fixture_adapter_path();
    let (code, _, stderr) = run_bin(
        home,
        &["import", "adapter", fixture.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");

    let db_path = canonical_db_path(home);
    let base_db = tmp.path().join("base.db");
    let fork_db = tmp.path().join("fork.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        let e1 = base_db.to_str().unwrap().replace('\'', "''");
        let e2 = fork_db.to_str().unwrap().replace('\'', "''");
        conn.execute_batch(&format!("VACUUM INTO '{e1}'; VACUUM INTO '{e2}';"))
            .unwrap();
    }

    // Mutate fork_db: change one item's content_hash and add/remove a relation
    {
        let conn = Connection::open(&fork_db).unwrap();
        let first_item_id: String = conn
            .query_row("select id from items order by id limit 1", [], |r| r.get(0))
            .unwrap();
        conn.execute(
            "update items set content_hash = 'sha256:edited' where id = ?1",
            params![&first_item_id],
        )
        .unwrap();
        conn.execute(
            "insert into relations(id, source_item_id, relation_type, target_external_id, metadata_json) \
             values ('rel-added', ?1, 'references', 'ext-target-new', '{}')",
            params![&first_item_id],
        )
        .unwrap();
    }

    let (code, stdout, stderr) = run_bin(
        home,
        &[
            "diff",
            base_db.to_str().unwrap(),
            fork_db.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let d: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(d["items"]["added"], 0);
    assert_eq!(d["items"]["changed"], 1);
    assert_eq!(d["items"]["removed"], 0);
    assert_eq!(d["items"]["changed_ids"].as_array().unwrap().len(), 1);
    assert_eq!(d["relations"]["added"], 1);
    assert_eq!(d["relations"]["removed"], 0);
    assert!(
        d["relations"]["added_keys"][0]
            .as_str()
            .unwrap()
            .contains("/references//ext-target-new")
    );
}

#[test]
fn diff_truncates_samples_at_20_sorted_and_tracks_removed_relations() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path();

    let (code, _, stderr) = run_bin(home, &["init"]);
    assert_eq!(code, 0, "stderr={stderr}");

    let db_path = canonical_db_path(home);
    let base_db = tmp.path().join("base.db");
    let fork_db = tmp.path().join("fork.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "insert into sources(id, kind, name, created_at, updated_at) \
             values ('src-1', 'codex', 'codex', '2026-07-01T00:00:00Z', '2026-07-01T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "insert into collections(id, source_id, external_id, kind, name, metadata_json) \
             values ('col-1', 'src-1', 'c1', 'session', 's1', '{}')",
            [],
        )
        .unwrap();
        let e1 = base_db.to_str().unwrap().replace('\'', "''");
        let e2 = fork_db.to_str().unwrap().replace('\'', "''");
        conn.execute_batch(&format!("VACUUM INTO '{e1}'; VACUUM INTO '{e2}';"))
            .unwrap();
    }

    let insert_item = |conn: &Connection, id: &str, ext: &str, hash: &str| {
        conn.execute(
            "insert into items(id, source_id, collection_id, external_id, kind, content_hash, raw_json) \
             values (?1, 'src-1', 'col-1', ?2, 'message', ?3, '{}')",
            params![id, ext, hash],
        )
        .unwrap();
    };

    // Populate base_db: 25 removed items (rem-24..rem-00), 25 changed items (chg-24..chg-00),
    // 1 shared anchor item for relations, and 1 relation only in base_db.
    {
        let conn = Connection::open(&base_db).unwrap();
        insert_item(&conn, "anchor", "anchor", "sha256:anchor");
        for i in (0..25).rev() {
            let ext_rem = format!("rem-{i:02}");
            insert_item(&conn, &ext_rem, &ext_rem, "sha256:r");
            let ext_chg = format!("chg-{i:02}");
            insert_item(&conn, &ext_chg, &ext_chg, "sha256:v1");
        }
        conn.execute(
            "insert into relations(id, source_item_id, relation_type, target_external_id, metadata_json) \
             values ('rel-removed', 'anchor', 'references', 'gone-target', '{}')",
            [],
        )
        .unwrap();
    }

    // Populate fork_db: 25 added items (add-24..add-00), 25 changed items with new hash,
    // shared anchor item, and 25 added relations (rel-24..rel-00).
    {
        let conn = Connection::open(&fork_db).unwrap();
        insert_item(&conn, "anchor", "anchor", "sha256:anchor");
        for i in (0..25).rev() {
            let ext_add = format!("add-{i:02}");
            insert_item(&conn, &ext_add, &ext_add, "sha256:a");
            let ext_chg = format!("chg-{i:02}");
            insert_item(&conn, &ext_chg, &ext_chg, "sha256:v2");
            let rel_id = format!("rel-add-{i:02}");
            let target = format!("tgt-{i:02}");
            conn.execute(
                "insert into relations(id, source_item_id, relation_type, target_external_id, metadata_json) \
                 values (?1, 'anchor', 'references', ?2, '{}')",
                params![rel_id, target],
            )
            .unwrap();
        }
    }

    let (code, stdout, stderr) = run_bin(
        home,
        &[
            "diff",
            base_db.to_str().unwrap(),
            fork_db.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let d: Value = serde_json::from_str(&stdout).unwrap();

    assert_eq!(d["items"]["added"], 25);
    assert_eq!(d["items"]["removed"], 25);
    assert_eq!(d["items"]["changed"], 25);

    let added_ids: Vec<&str> = d["items"]["added_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let removed_ids: Vec<&str> = d["items"]["removed_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let changed_ids: Vec<&str> = d["items"]["changed_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();

    assert_eq!(added_ids.len(), 20);
    assert_eq!(removed_ids.len(), 20);
    assert_eq!(changed_ids.len(), 20);
    assert_eq!(added_ids[0], "src-1/col-1/add-00");
    assert_eq!(added_ids[19], "src-1/col-1/add-19");
    assert_eq!(removed_ids[0], "src-1/col-1/rem-00");
    assert_eq!(removed_ids[19], "src-1/col-1/rem-19");
    assert_eq!(changed_ids[0], "src-1/col-1/chg-00");
    assert_eq!(changed_ids[19], "src-1/col-1/chg-19");

    assert_eq!(d["relations"]["added"], 25);
    assert_eq!(d["relations"]["removed"], 1);
    let added_keys: Vec<&str> = d["relations"]["added_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let removed_keys: Vec<&str> = d["relations"]["removed_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(added_keys.len(), 20);
    assert_eq!(added_keys[0], "anchor/references//tgt-00");
    assert_eq!(added_keys[19], "anchor/references//tgt-19");
    assert_eq!(removed_keys, vec!["anchor/references//gone-target"]);
}

#[test]
fn scans_bare_usage_lists_all_four_subcommands() {
    let tmp = TempDir::new().unwrap();
    let (code, _, stderr) = run_bin(tmp.path(), &["scans"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("scans list|show|diff|changed"),
        "stderr={stderr}"
    );
}
