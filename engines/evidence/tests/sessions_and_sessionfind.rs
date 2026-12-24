use std::path::Path;
use std::process::Command;

use brigade_evidence::adapter::schema_v1;
use brigade_evidence::archive::open_migrated;
use brigade_evidence::ingest::import_adapter_reader;
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

const BRIGADE_EVIDENCE_BIN: &str = env!("CARGO_BIN_EXE_brigade-evidence");
const SESSIONFIND_BIN: &str = env!("CARGO_BIN_EXE_sessionfind");

fn run_bin(bin: &str, home: &Path, args: &[&str]) -> (i32, String, String) {
    let data = home.join("data");
    let cache = home.join("cache");
    let _ = std::fs::create_dir_all(&data);
    let _ = std::fs::create_dir_all(&cache);
    let output = Command::new(bin)
        .args(args)
        .env("HOME", home)
        .env("XDG_DATA_HOME", &data)
        .env("XDG_CACHE_HOME", &cache)
        .env_remove("BRIGADE_EVIDENCE_HOME")
        .env_remove("BRIGADE_EVIDENCE_DATA_DIR")
        .env_remove("BRIGADE_EVIDENCE_CACHE_DIR")
        .env_remove("BRIGADE_EVIDENCE_DB")
        .output()
        .expect("spawn binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn init_and_db_path(home: &Path) -> std::path::PathBuf {
    let (code, stdout, stderr) = run_bin(BRIGADE_EVIDENCE_BIN, home, &["init"]);
    assert_eq!(code, 0, "init failed: {stderr}");
    let payload: Value = serde_json::from_str(&stdout).expect("parse init json");
    std::path::PathBuf::from(payload["paths"]["db_path"].as_str().expect("db_path"))
}

fn adapter_line(record: Value) -> String {
    let mut obj = record;
    obj["schema"] = Value::String(schema_v1());
    format!("{}\n", serde_json::to_string(&obj).unwrap())
}

fn seed_sessions_archive(home: &Path) {
    let db_path = init_and_db_path(home);
    let mut conn = open_migrated(&db_path).expect("open migrated");

    // Import a codex agent_session with two items (one human, one assistant),
    // a claude agent_session, a chatgpt conversation, and a non-session collection
    // (which must be excluded by sessions list/search).
    let codex_jsonl = format!(
        "{}{}",
        adapter_line(json!({
            "source": {"kind": "codex", "name": "Codex Sessions"},
            "collection": {"external_id": "codex:session:s1", "kind": "agent_session", "name": "codex-s1"},
            "item": {
                "external_id": "c1",
                "kind": "message",
                "created_at": "2026-06-03T15:00:00Z",
                "text": "Please run exec_command to inspect the release audit",
                "metadata": {"workspace": "/workspace/alpha", "model": "gpt-5", "harness": "codex"}
            },
            "actor": {"external_id": "op1", "type": "human", "name": "operator"},
            "raw": {"path": "/tmp/codex-s1.jsonl", "ordinal": 1}
        })),
        adapter_line(json!({
            "source": {"kind": "codex", "name": "Codex Sessions"},
            "collection": {"external_id": "codex:session:s1", "kind": "agent_session", "name": "codex-s1"},
            "item": {
                "external_id": "c2",
                "kind": "tool_call",
                "created_at": "2026-06-03T15:07:00Z",
                "text": "exec_command completed cleanly for release audit",
                "metadata": {"workspace": "/workspace/alpha", "model": "gpt-5", "harness": "codex"}
            },
            "actor": {"external_id": "codex-bot", "type": "assistant", "name": "codex"},
            "raw": {"path": "/tmp/codex-s1.jsonl", "ordinal": 2}
        }))
    );
    let (rep, res) =
        import_adapter_reader(&mut conn, codex_jsonl.as_bytes(), "fixture://codex", "");
    res.expect("import codex");
    assert_eq!(rep.inserted_items, 2);

    let claude_jsonl = adapter_line(json!({
        "source": {"kind": "claude", "name": "Claude Project Logs"},
        "collection": {"external_id": "claude:session:s2", "kind": "agent_session", "name": "claude-s2"},
        "item": {
            "external_id": "cl1",
            "kind": "message",
            "created_at": "2026-06-03T19:00:00Z",
            "text": "Claude native import verification for alpha",
            "metadata": {"project": "alpha-proj", "workspace": "/workspace/alpha", "model": "claude-sonnet", "harness": "claude"}
        },
        "actor": {"external_id": "op1", "type": "human", "name": "operator"},
        "raw": {"path": "/tmp/claude-s2.jsonl", "ordinal": 1}
    }));
    let (rep, res) =
        import_adapter_reader(&mut conn, claude_jsonl.as_bytes(), "fixture://claude", "");
    res.expect("import claude");
    assert_eq!(rep.inserted_items, 1);

    let chatgpt_jsonl = adapter_line(json!({
        "source": {"kind": "chatgpt", "name": "ChatGPT Export"},
        "collection": {"external_id": "chatgpt:conversation:conv1", "kind": "conversation", "name": "Archive planning"},
        "item": {
            "external_id": "cg1",
            "kind": "message",
            "created_at": "2026-06-17T09:53:21Z",
            "text": "Discuss archive crawler design for release audit",
            "metadata": {"model": "gpt-4o"}
        },
        "actor": {"external_id": "op1", "type": "human", "name": "operator"},
        "raw": {"path": "/tmp/chatgpt.json", "ordinal": 1}
    }));
    let (rep, res) =
        import_adapter_reader(&mut conn, chatgpt_jsonl.as_bytes(), "fixture://chatgpt", "");
    res.expect("import chatgpt");
    assert_eq!(rep.inserted_items, 1);

    // Non-session collection should not appear in sessions list or sessions search.
    let doc_jsonl = adapter_line(json!({
        "source": {"kind": "docs", "name": "Docs"},
        "collection": {"external_id": "docs:repo:notes", "kind": "document", "name": "notes"},
        "item": {
            "external_id": "d1",
            "kind": "document",
            "created_at": "2026-06-18T10:00:00Z",
            "text": "release audit notes document"
        },
        "actor": {"external_id": "a1", "type": "human", "name": "author"},
        "raw": {"path": "/tmp/notes.md", "ordinal": 1}
    }));
    let (rep, res) = import_adapter_reader(&mut conn, doc_jsonl.as_bytes(), "fixture://docs", "");
    res.expect("import docs");
    assert_eq!(rep.inserted_items, 1);

    // Mark all seeded items injection-clean and reviewed so snippets/previews are eligible.
    mark_items_clean(&conn, &["c1", "c2", "cl1", "cg1", "d1"]);
}

fn mark_items_clean(conn: &Connection, external_ids: &[&str]) {
    for ext_id in external_ids {
        let mut stmt = conn
            .prepare("select id, metadata_json from items where external_id = ?")
            .unwrap();
        let rows: Vec<(String, String)> = stmt
            .query_map([ext_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        for (id, meta_raw) in rows {
            let mut meta: Value = serde_json::from_str(&meta_raw).unwrap();
            if let Some(env) = meta.get_mut("provenance").and_then(|v| v.as_object_mut()) {
                if let Some(trust) = env.get_mut("trust").and_then(|v| v.as_object_mut()) {
                    trust.insert("label".to_string(), Value::String("reviewed".to_string()));
                    if let Some(inj) = trust.get_mut("injection").and_then(|v| v.as_object_mut()) {
                        inj.insert("status".to_string(), Value::String("clean".to_string()));
                    }
                }
            }
            let updated = serde_json::to_string(&meta).unwrap();
            conn.execute(
                "update items set metadata_json = ? where id = ?",
                rusqlite::params![updated, id],
            )
            .unwrap();
        }
    }
}

#[test]
fn sessions_list_and_search_filters_limits_and_shapes() {
    let tmp = TempDir::new().unwrap();
    seed_sessions_archive(tmp.path());

    // List all sessions (3 session collections, excluding document collection).
    let (code, stdout, stderr) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &["sessions", "list", "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let listed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(listed["timed_out"], false);
    let sessions = listed["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 3);
    // Ordered by last_seen desc: chatgpt (2026-06-17), claude (2026-06-03T19), codex (2026-06-03T15).
    assert_eq!(sessions[0]["source_kind"], "chatgpt");
    assert_eq!(sessions[1]["source_kind"], "claude");
    assert_eq!(sessions[2]["source_kind"], "codex");
    assert_eq!(sessions[2]["item_count"], 2);
    assert_eq!(sessions[2]["workspace"], "/workspace/alpha");
    assert_eq!(sessions[2]["model"], "gpt-5");
    assert_eq!(sessions[2]["harness"], "codex");
    assert!(
        sessions[2]["preview"]
            .as_str()
            .unwrap()
            .contains("Please run exec_command")
    );

    // Text output shape.
    let (code, stdout, stderr) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &["sessions", "list", "--source", "codex"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(stdout.contains("codex codex:session:s1 items=2 matches=0 last=2026-06-03T15:07:00Z path=/tmp/codex-s1.jsonl"));

    // Filters: --project and --model.
    let (code, stdout, stderr) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &[
            "sessions",
            "list",
            "--project",
            "alpha",
            "--model",
            "claude-sonnet",
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let filtered: Value = serde_json::from_str(&stdout).unwrap();
    let rows = filtered["sessions"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["source_kind"], "claude");
    assert_eq!(rows[0]["project"], "alpha-proj");
    assert_eq!(rows[0]["workspace"], "/workspace/alpha");

    // --limit 1.
    let (code, stdout, _) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &["sessions", "list", "--limit", "1", "--json"],
    );
    assert_eq!(code, 0);
    let limited: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(limited["sessions"].as_array().unwrap().len(), 1);

    // Complete listing with no matches reports sessions: null (Go parity).
    let (code, stdout, _) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &["sessions", "list", "--source", "no-match", "--json"],
    );
    assert_eq!(code, 0);
    let empty: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(empty["timed_out"], false);
    assert!(empty["sessions"].is_null());

    // sessions search groups hits by collection, reports match_count and snippet.
    let (code, stdout, stderr) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &["sessions", "search", "release audit", "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let searched: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(searched["query"], "release audit");
    let rows = searched["sessions"].as_array().unwrap();
    // Only codex and chatgpt match (docs collection is excluded).
    assert_eq!(rows.len(), 2);
    let codex_hit = rows
        .iter()
        .find(|r| r["source_kind"] == "codex")
        .expect("codex hit");
    assert_eq!(codex_hit["match_count"], 2);
    assert!(codex_hit["snippet"].as_str().unwrap().contains("[release]"));

    // sessions search text output includes indented snippet.
    let (code, stdout, stderr) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &["sessions", "search", "exec_command", "--source", "codex"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(stdout.contains("codex codex:session:s1 items=2 matches=2"));
    assert!(stdout.contains("  "));

    // sessions search with no matches returns empty array [].
    let (code, stdout, _) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &["sessions", "search", "zzz_no_such_term_zzz", "--json"],
    );
    assert_eq!(code, 0);
    let none: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(none["sessions"].as_array().unwrap().len(), 0);
}

#[test]
fn sessions_empty_db_errors_and_budget_timeout() {
    let tmp = TempDir::new().unwrap();
    let db_path = init_and_db_path(tmp.path());

    // Empty DB: sessions list --json -> sessions: null, timed_out: false.
    let (code, stdout, _) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &["sessions", "list", "--json"],
    );
    assert_eq!(code, 0);
    let payload: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(payload["timed_out"], false);
    assert!(payload["sessions"].is_null());

    // Error cases: missing subcmd, unknown subcmd, unknown flag, bad limit, missing query.
    for (args, expected_err) in [
        (
            vec!["sessions"],
            "usage: brigade-evidence sessions list|search",
        ),
        (
            vec!["sessions", "bogus"],
            "usage: brigade-evidence sessions list|search",
        ),
        (
            vec!["sessions", "list", "--unknown"],
            "sessions list: unknown flag --unknown",
        ),
        (
            vec!["sessions", "list", "extra-pos"],
            "usage: brigade-evidence sessions list",
        ),
        (
            vec!["sessions", "list", "--limit", "abc"],
            "sessions list: invalid --limit",
        ),
        (
            vec!["sessions", "search"],
            "usage: brigade-evidence sessions search <query>",
        ),
        (
            vec!["sessions", "search", "foo", "--unknown"],
            "sessions search: unknown flag --unknown",
        ),
        (
            vec!["sessions", "search", "foo", "--limit", "-1"],
            "sessions search: invalid --limit",
        ),
    ] {
        let (code, _, stderr) = run_bin(BRIGADE_EVIDENCE_BIN, tmp.path(), &args);
        assert_eq!(code, 1, "args={args:?}");
        assert!(
            stderr.contains(expected_err),
            "args={args:?} stderr={stderr}"
        );
    }

    // Exclusive lock startup timeout returns timed_out: true with sessions: [] (not null).
    let holder = Connection::open(&db_path).unwrap();
    holder
        .execute_batch("pragma journal_mode=delete; begin exclusive;")
        .unwrap();
    let (code, stdout, stderr) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &["sessions", "list", "--budget=40ms", "--json"],
    );
    holder.execute_batch("rollback;").unwrap();
    assert_eq!(code, 0, "stderr={stderr}");
    let timed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(timed["timed_out"], true);
    assert!(timed["sessions"].is_array());
    assert_eq!(timed["sessions"].as_array().unwrap().len(), 0);
}

#[test]
fn sessions_hides_ineligible_preview_and_snippet() {
    let tmp = TempDir::new().unwrap();
    let db_path = init_and_db_path(tmp.path());
    let mut conn = open_migrated(&db_path).expect("open migrated");

    // Adapter-imported items default to untrusted / pending injection_status -> content ineligible.
    let jsonl = adapter_line(json!({
        "source": {"kind": "synthetic", "name": "Synthetic"},
        "collection": {"external_id": "syn:s1", "kind": "agent_session", "name": "syn-s1"},
        "item": {
            "external_id": "q1",
            "kind": "message",
            "created_at": "2026-06-03T15:00:00Z",
            "text": "UNIQUE_Q991_TOKEN SECRET_BODY_SHOULD_NOT_LEAK"
        },
        "actor": {"external_id": "u1", "type": "human", "name": "u"},
        "raw": {"path": "/tmp/syn.jsonl", "ordinal": 1}
    }));
    let (rep, res) = import_adapter_reader(&mut conn, jsonl.as_bytes(), "fixture://syn", "");
    res.expect("import syn");
    assert_eq!(rep.inserted_items, 1);
    drop(conn);

    let (code, stdout, _) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &["sessions", "list", "--source", "synthetic", "--json"],
    );
    assert_eq!(code, 0);
    assert!(!stdout.contains("SECRET_BODY_SHOULD_NOT_LEAK"));

    let (code, stdout, _) = run_bin(
        BRIGADE_EVIDENCE_BIN,
        tmp.path(),
        &[
            "sessions",
            "search",
            "UNIQUE_Q991_TOKEN",
            "--source",
            "synthetic",
            "--json",
        ],
    );
    assert_eq!(code, 0);
    let payload: Value = serde_json::from_str(&stdout).unwrap();
    let rows = payload["sessions"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].get("snippet").is_none());
    assert!(rows[0].get("preview").is_none());
}

#[test]
fn sessionfind_shim_matches_go_contract() {
    let tmp = TempDir::new().unwrap();
    seed_sessions_archive(tmp.path());

    // Help / no-args -> usage on stdout, exit 0.
    let expected_usage = concat!(
        "sessionfind list [--source KIND] [--project NAME] [--model NAME] [--limit N] [--json]\n",
        "sessionfind search <query> [--source KIND] [--project NAME] [--model NAME] [--limit N] [--json]\n",
        "sessionfind <query> [--source KIND] [--project NAME] [--model NAME] [--limit N] [--json]\n",
    );
    for args in [vec![], vec!["--help"], vec!["-h"], vec!["help"]] {
        let (code, stdout, stderr) = run_bin(SESSIONFIND_BIN, tmp.path(), &args);
        assert_eq!(code, 0, "args={args:?}");
        assert_eq!(stdout, expected_usage, "args={args:?}");
        assert!(stderr.is_empty(), "args={args:?}");
    }

    // version -> brigade-evidence 0.6.0
    let (code, stdout, stderr) = run_bin(SESSIONFIND_BIN, tmp.path(), &["version"]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(stdout.trim(), "brigade-evidence 0.6.0");

    // list -> forwards to sessions list
    let (code, stdout, stderr) = run_bin(SESSIONFIND_BIN, tmp.path(), &["list", "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let listed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(listed["sessions"].as_array().unwrap().len(), 3);

    // search -> forwards to sessions search
    let (code, stdout, stderr) = run_bin(
        SESSIONFIND_BIN,
        tmp.path(),
        &["search", "exec_command", "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let searched: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(searched["query"], "exec_command");
    assert_eq!(searched["sessions"].as_array().unwrap().len(), 1);

    // bare query -> forwards to sessions search <query>
    let (code, stdout, stderr) = run_bin(
        SESSIONFIND_BIN,
        tmp.path(),
        &["Claude", "native", "import", "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let bare: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(bare["query"], "Claude native import");
    assert_eq!(bare["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(bare["sessions"][0]["source_kind"], "claude");

    // unknown flag passed as first arg -> forwarded to sessions search -> exit 1
    let (code, _, stderr) = run_bin(SESSIONFIND_BIN, tmp.path(), &["--bogus"]);
    assert_eq!(code, 1);
    assert!(stderr.contains("sessions search: unknown flag --bogus"));
}
