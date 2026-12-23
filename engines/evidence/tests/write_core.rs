use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use brigade_evidence::EvidenceError;
use brigade_evidence::adapter::schema_v1;
use brigade_evidence::archive::{checkpoint_truncate, open_migrated};
use brigade_evidence::ingest::import_adapter_reader;
use brigade_evidence::paths::LEGACY_ENGINE_SCHEME;
use brigade_evidence::provenance::{PROVENANCE_SCHEMA, sha256_bytes};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-evidence")
}

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn run_bin(home: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(bin_path())
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .output()
        .expect("spawn brigade-evidence");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn run_bin_with_stdin(home: &Path, args: &[&str], stdin_data: &[u8]) -> (i32, String, String) {
    let mut child = Command::new(bin_path())
        .args(args)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn brigade-evidence");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_data).expect("write stdin");
    }
    let output = child.wait_with_output().expect("wait brigade-evidence");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn db_path(home: &Path) -> PathBuf {
    home.join("data/brigade/evidence/evidence.db")
}

fn is_iso_utc_ts(s: &str) -> bool {
    s.len() >= 20
        && s.ends_with('Z')
        && s.as_bytes().get(4) == Some(&b'-')
        && s.as_bytes().get(7) == Some(&b'-')
        && s.as_bytes().get(10) == Some(&b'T')
}

fn normalize_json_value(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            let mut keys: Vec<String> = map.keys().cloned().collect();
            keys.sort();
            for k in keys {
                let v = map.get(&k).cloned().unwrap_or(Value::Null);
                let normalized = match (&k[..], &v) {
                    ("assigned_at" | "ingested_at" | "at", Value::String(s))
                        if is_iso_utc_ts(s) =>
                    {
                        Value::String("<TS>".to_string())
                    }
                    _ => normalize_json_value(v),
                };
                out.insert(k, normalized);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(normalize_json_value).collect()),
        other => other,
    }
}

fn dump_table_rows(
    conn: &Connection,
    sql: &str,
    fixture_path: &str,
    normalize_import_id: bool,
) -> Vec<Value> {
    let mut stmt = conn.prepare(sql).expect("prepare dump query");
    let col_names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let rows = stmt
        .query_map([], |row| {
            let mut obj = Map::new();
            for (i, col) in col_names.iter().enumerate() {
                let val_ref = row.get_ref(i)?;
                let mut val = match val_ref {
                    rusqlite::types::ValueRef::Null => Value::Null,
                    rusqlite::types::ValueRef::Integer(n) => json!(n),
                    rusqlite::types::ValueRef::Real(f) => json!(f),
                    rusqlite::types::ValueRef::Text(b) => {
                        Value::String(String::from_utf8_lossy(b).into_owned())
                    }
                    rusqlite::types::ValueRef::Blob(b) => json!(b),
                };
                if matches!(
                    col.as_str(),
                    "metadata_json" | "evidence_json" | "event_json"
                ) {
                    if let Value::String(s) = &val {
                        let parsed: Value = serde_json::from_str(s).expect("parse json column");
                        val = normalize_json_value(parsed);
                    }
                } else if matches!(col.as_str(), "raw_path" | "source_path") {
                    if let Value::String(s) = &val {
                        val = Value::String(s.replace(fixture_path, "<FIXTURE>"));
                    }
                } else if normalize_import_id && col == "id" {
                    val = Value::String("<IMPORT_ID>".to_string());
                }
                obj.insert(col.clone(), val);
            }
            Ok(Value::Object(obj))
        })
        .expect("query dump");
    rows.map(|r| r.expect("row")).collect()
}

#[test]
fn init_creates_v5_wal_archive_with_private_permissions_and_is_idempotent() {
    let tmp = TempDir::new().unwrap();
    let (code, stdout, stderr) = run_bin(tmp.path(), &["init"]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(stderr.is_empty(), "stderr={stderr}");

    let payload: Value = serde_json::from_str(&stdout).expect("parse init json");
    assert_eq!(payload["ok"], json!(true));
    assert_eq!(payload["schema_version"], json!(5));
    let db = db_path(tmp.path());
    assert_eq!(
        payload["paths"]["db_path"],
        json!(db.to_string_lossy().as_ref())
    );
    assert!(db.exists());

    let conn = Connection::open(&db).unwrap();
    let uv: u32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(uv, 5);
    let mode: String = conn
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let data_mode = fs::metadata(db.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(data_mode, 0o700);
        let db_mode = fs::metadata(&db).unwrap().permissions().mode() & 0o777;
        assert_eq!(db_mode, 0o600);
    }

    // Re-running init is idempotent.
    let (code2, stdout2, stderr2) = run_bin(tmp.path(), &["init"]);
    assert_eq!(code2, 0, "stderr={stderr2}");
    assert_eq!(stdout, stdout2);
}

#[test]
fn migrations_upgrade_populated_v1_archive_to_v5_and_refuse_future_version() {
    let tmp = TempDir::new().unwrap();
    let v1_db = tmp.path().join("v1.db");
    {
        let conn = Connection::open(&v1_db).unwrap();
        conn.execute_batch(
            "
            create table sources(
              id text primary key, kind text not null, name text not null,
              version text, created_at text not null, updated_at text not null
            );
            create table collections(
              id text primary key, source_id text not null, external_id text not null,
              kind text not null, name text, metadata_json text not null default '{}',
              created_at text not null, updated_at text not null,
              unique(source_id, external_id)
            );
            create table items(
              id text primary key, source_id text not null, collection_id text not null,
              actor_id text, external_id text not null, kind text not null,
              created_at text, updated_at text not null, text text not null,
              summary text, content_hash text not null, raw_json text not null,
              raw_hash text not null, raw_path text, raw_ordinal integer,
              metadata_json text not null default '{}'
            );
            create table relations(
              id text primary key, source_item_id text not null, target_item_id text,
              target_external_id text, relation_type text not null,
              confidence real not null default 1.0, metadata_json text not null default '{}'
            );
            insert into sources values('s1','codex','Codex','1','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z');
            insert into collections values('c1','s1','col1','session','Col','{}','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z');
            insert into items values('item_b','s1','c1',null,'ext_b','message','2026-01-02T00:00:00Z','2026-01-02T00:00:00Z','second','','sha256:b','{}','sha256:rb','',2,'{}');
            insert into items values('item_a','s1','c1',null,'ext_a','message','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','first','','sha256:a','{}','sha256:ra','',1,'{}');
            pragma user_version = 1;
            ",
        )
        .unwrap();
    }

    let conn = open_migrated(&v1_db).expect("migrate v1 -> v5");
    let uv: u32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(uv, 5);

    // ingest_seq must be deterministically backfilled in updated_at ASC, id ASC order.
    let seq_a: i64 = conn
        .query_row(
            "select ingest_seq from items where id = 'item_a'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let seq_b: i64 = conn
        .query_row(
            "select ingest_seq from items where id = 'item_b'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(seq_a, 1);
    assert_eq!(seq_b, 2);

    // v2, v4, v5 tables and columns exist.
    for sql in [
        "select tombstoned_at from items limit 1",
        "select target_source_kind, target_collection_external_id from relations limit 1",
        "select count(*) from source_scan_runs",
        "select count(*) from source_scan_observed",
        "select count(*) from provenance_events",
        "select count(*) from used_capabilities",
    ] {
        conn.execute_batch(sql)
            .unwrap_or_else(|e| panic!("failed {sql}: {e}"));
    }

    // user_version > 5 must be refused.
    let future_home = TempDir::new().unwrap();
    let future_db = db_path(future_home.path());
    fs::create_dir_all(future_db.parent().unwrap()).unwrap();
    {
        let c = Connection::open(&future_db).unwrap();
        c.execute_batch("pragma user_version = 6;").unwrap();
    }
    assert!(matches!(
        open_migrated(&future_db),
        Err(EvidenceError::UnsupportedSchema { found: 6, .. })
    ));
    let (code, _out, stderr) = run_bin(future_home.path(), &["init"]);
    assert_eq!(code, 1);
    assert!(
        stderr.contains("unsupported archive schema version 6"),
        "stderr={stderr}"
    );
    let check_conn = Connection::open(&future_db).unwrap();
    let mode: String = check_conn
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(
        mode.to_ascii_lowercase(),
        "delete",
        "rejected future archive must not be switched to WAL"
    );
}

#[test]
fn import_adapter_matches_go_golden_table_dumps_and_reimport_is_noop() {
    let tmp = TempDir::new().unwrap();
    let fixture = crate_dir().join("tests/fixtures/adapter.fixture.jsonl");
    let fixture_str = fixture.to_string_lossy().into_owned();

    let (code, stdout, stderr) =
        run_bin(tmp.path(), &["import", "adapter", &fixture_str, "--json"]);
    assert_eq!(code, 0, "stderr={stderr}");
    let res: Value = serde_json::from_str(&stdout).expect("parse import json");
    assert_eq!(res["status"], json!("complete"));
    assert_eq!(res["inserted_items"], json!(6));
    assert_eq!(res["already_known"], json!(false));
    assert_eq!(res["warnings"], Value::Null);
    assert_eq!(res["source_kind"], json!("discrawl"));

    // Compare all 17 schema v5 tables + sqlite_master objects against Go's golden dump.
    let golden_raw =
        fs::read_to_string(crate_dir().join("tests/fixtures/goldens/write_parity_tables.json"))
            .expect("read write_parity_tables.json")
            .replace("<LEGACY_SCHEME>", LEGACY_ENGINE_SCHEME);
    let golden: Value = serde_json::from_str(&golden_raw).expect("parse golden");

    let conn = Connection::open(db_path(tmp.path())).unwrap();
    let uv: u32 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(uv, golden["user_version"].as_u64().unwrap() as u32);

    let objects: Vec<Value> = {
        let mut stmt = conn
            .prepare(
                "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND name NOT LIKE 'item_fts_%' ORDER BY type, name",
            )
            .unwrap();
        stmt.query_map([], |r| {
            Ok(json!({
                "type": r.get::<_, String>(0)?,
                "name": r.get::<_, String>(1)?,
            }))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
    };
    assert_eq!(Value::Array(objects), golden["schema_objects"]);

    let queries: &[(&str, &str, bool)] = &[
        (
            "sources",
            "SELECT id, kind, name, version FROM sources ORDER BY id",
            false,
        ),
        (
            "collections",
            "SELECT id, source_id, external_id, kind, name, metadata_json FROM collections ORDER BY id",
            false,
        ),
        (
            "actors",
            "SELECT id, source_id, external_id, type, name, metadata_json FROM actors ORDER BY id",
            false,
        ),
        (
            "items",
            "SELECT id, source_id, collection_id, actor_id, external_id, kind, created_at, text, summary, content_hash, raw_json, raw_hash, raw_path, raw_ordinal, metadata_json, tombstoned_at, ingest_seq FROM items ORDER BY ingest_seq, id",
            false,
        ),
        (
            "events",
            "SELECT id, source_id, collection_id, actor_id, item_id, kind, occurred_at FROM events ORDER BY id",
            false,
        ),
        (
            "artifacts",
            "SELECT id, source_id, item_id, external_id, kind, path, url, mime_type, text, content_hash, metadata_json FROM artifacts ORDER BY id",
            false,
        ),
        (
            "relations",
            "SELECT id, source_item_id, target_item_id, target_external_id, target_source_kind, target_collection_external_id, relation_type, confidence, metadata_json FROM relations ORDER BY id",
            false,
        ),
        (
            "imports",
            "SELECT id, source_kind, source_path, source_hash, item_count, warning_count FROM imports ORDER BY id",
            true,
        ),
        (
            "import_warnings",
            "SELECT import_id, ordinal, warning FROM import_warnings ORDER BY import_id, ordinal",
            false,
        ),
        (
            "item_tags",
            "SELECT item_id, tag FROM item_tags ORDER BY item_id, tag",
            false,
        ),
        (
            "item_metadata",
            "SELECT item_id, key, value FROM item_metadata ORDER BY item_id, key, value",
            false,
        ),
        (
            "source_scans",
            "SELECT id, source_kind, path, size, mtime, content_hash, generated_hash, records_generated, warnings FROM source_scans ORDER BY id",
            false,
        ),
        (
            "source_scan_runs",
            "SELECT id, source_kind, source_path, status, stale, created_count, updated_count, unchanged_count, removed_count FROM source_scan_runs ORDER BY id",
            false,
        ),
        (
            "source_scan_observed",
            "SELECT scan_id, external_id, content_hash, raw_path FROM source_scan_observed ORDER BY scan_id, external_id",
            false,
        ),
        (
            "provenance_events",
            "SELECT id, item_id, from_label, to_label, envelope_content_hash, content_scope, operator_command, evidence_json, event_json FROM provenance_events ORDER BY id",
            false,
        ),
        (
            "used_capabilities",
            "SELECT nonce, seen_at, item_id, from_digest FROM used_capabilities ORDER BY nonce",
            false,
        ),
        (
            "item_fts",
            "SELECT item_id, source_kind, collection_kind, item_kind, actor_type, body FROM item_fts ORDER BY item_id",
            false,
        ),
    ];

    for (name, sql, norm_import_id) in queries {
        let actual = Value::Array(dump_table_rows(&conn, sql, &fixture_str, *norm_import_id));
        let expected = Value::Array(
            golden["tables"][*name]
                .as_array()
                .expect("golden table array")
                .iter()
                .map(|row| {
                    let mut obj = row.as_object().unwrap().clone();
                    for col in ["metadata_json", "evidence_json", "event_json"] {
                        if let Some(Value::String(s)) = obj.get(col).cloned() {
                            let parsed: Value =
                                serde_json::from_str(&s).expect("parse golden json col");
                            obj.insert(col.to_string(), normalize_json_value(parsed));
                        }
                    }
                    Value::Object(obj)
                })
                .collect(),
        );
        assert_eq!(actual, expected, "table mismatch: {name}");
    }

    // Re-import must be an idempotent no-op.
    let (code2, stdout2, stderr2) =
        run_bin(tmp.path(), &["import", "adapter", &fixture_str, "--json"]);
    assert_eq!(code2, 0, "stderr={stderr2}");
    let res2: Value = serde_json::from_str(&stdout2).unwrap();
    assert_eq!(res2["status"], json!("already_known"));
    assert_eq!(res2["already_known"], json!(true));
    assert_eq!(res2["inserted_items"], json!(0));
    assert_eq!(res2["import_id"], res["import_id"]);
    assert_eq!(res2["source_hash"], res["source_hash"]);
}

fn make_record(
    source_kind: &str,
    collection_id: &str,
    item_id: &str,
    text: &str,
    extra_item: Value,
    extra_top: Value,
) -> String {
    let mut item = json!({
        "external_id": item_id,
        "kind": "message",
        "created_at": "2026-06-08T10:00:00Z",
        "text": text,
    });
    if let (Some(dst), Some(src)) = (item.as_object_mut(), extra_item.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    let mut top = json!({
        "schema": schema_v1(),
        "source": { "kind": source_kind, "name": source_kind, "version": "1.0" },
        "collection": { "external_id": collection_id, "kind": "channel", "name": collection_id },
        "item": item,
    });
    if let (Some(dst), Some(src)) = (top.as_object_mut(), extra_top.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    serde_json::to_string(&top).unwrap()
}

#[test]
fn import_adapter_handles_invalid_records_warnings_source_override_stdin_and_errors() {
    let tmp = TempDir::new().unwrap();
    let mixed = tmp.path().join("mixed.jsonl");
    let valid1 = make_record("alpha", "c1", "m1", "hello alpha", json!({}), json!({}));
    let valid2 = make_record("beta", "c1", "m2", "hello beta", json!({}), json!({}));
    let missing_id = json!({
        "schema": schema_v1(),
        "source": { "kind": "alpha" },
        "collection": { "external_id": "c1", "kind": "channel" },
        "item": { "kind": "message", "text": "missing external id" }
    })
    .to_string();
    // Includes blank lines, malformed JSON, invalid record, and valid final record without newline.
    let content = format!("\n{valid1}\n{{not json\n{missing_id}\n   \n{valid2}");
    fs::write(&mixed, &content).unwrap();

    let (code, stdout, stderr) = run_bin(
        tmp.path(),
        &[
            "import",
            "adapter",
            mixed.to_str().unwrap(),
            "--source",
            "overridden",
            "--json",
        ],
    );
    assert_eq!(code, 0, "stderr={stderr}");
    let res: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(res["status"], json!("complete"));
    assert_eq!(res["inserted_items"], json!(2));
    assert_eq!(res["source_kind"], json!("overridden"));
    let warnings = res["warnings"].as_array().unwrap();
    // 2 override warnings (alpha, beta) + 1 malformed JSON + 1 missing external_id = 4
    assert_eq!(warnings.len(), 4, "warnings={warnings:?}");

    let conn = Connection::open(db_path(tmp.path())).unwrap();
    let warn_rows: i64 = conn
        .query_row("select count(*) from import_warnings", [], |r| r.get(0))
        .unwrap();
    assert_eq!(warn_rows, 4);

    // Truncated final record fails with exit 1 and structured failure JSON.
    let truncated = tmp.path().join("truncated.jsonl");
    fs::write(&truncated, format!("{valid1}\n{{\"schema\":\"cut")).unwrap();
    let (code, stdout, stderr) = run_bin(
        tmp.path(),
        &["import", "adapter", truncated.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 1);
    assert!(stderr.contains("truncated final record"), "stderr={stderr}");
    let err_res: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(err_res["status"], json!("failed"));
    assert!(!err_res["errors"].as_array().unwrap().is_empty());

    // Stdin import (`-`) in text mode.
    let stdin_rec = make_record("gamma", "c2", "m3", "from stdin", json!({}), json!({}));
    let (code, stdout, stderr) = run_bin_with_stdin(
        tmp.path(),
        &["import", "adapter", "-"],
        format!("{stdin_rec}\n").as_bytes(),
    );
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(
        stdout.trim(),
        "imported=1 warnings=0 already_known=false source=gamma"
    );

    // Error cases: missing file, missing arg, .gz file, unknown flag.
    let (code, _, _) = run_bin(
        tmp.path(),
        &["import", "adapter", "/nonexistent/file.jsonl"],
    );
    assert_eq!(code, 1);
    let (code, _, _) = run_bin(tmp.path(), &["import", "adapter"]);
    assert_eq!(code, 1);
    let gz = tmp.path().join("sample.jsonl.gz");
    fs::write(&gz, b"not-gzip").unwrap();
    let (code, _, stderr) = run_bin(tmp.path(), &["import", "adapter", gz.to_str().unwrap()]);
    assert_eq!(code, 1);
    assert!(stderr.contains(".gz"), "stderr={stderr}");
    let (code, _, _) = run_bin(tmp.path(), &["import", "adapter", "--bogus", "x.jsonl"]);
    assert_eq!(code, 1);
}

#[test]
fn import_adapter_versions_tombstones_revival_and_ingest_seq() {
    let tmp = TempDir::new().unwrap();
    let mut conn = open_migrated(&db_path(tmp.path())).unwrap();

    // Import target v1 + a source item relating to target.
    let target_v1 = make_record(
        "src",
        "col",
        "target-1",
        "version one text",
        json!({}),
        json!({}),
    );
    let referrer = make_record(
        "src",
        "col",
        "ref-1",
        "refers to target",
        json!({}),
        json!({
            "relations": [{
                "target_external_id": "target-1",
                "type": "replies_to"
            }]
        }),
    );
    let (r1, res1) = import_adapter_reader(
        &mut conn,
        format!("{target_v1}\n{referrer}\n").as_bytes(),
        "batch1.jsonl",
        "",
    );
    res1.unwrap();
    assert_eq!(r1.inserted_items, 2);

    let (v1_id, v1_seq): (String, i64) = conn
        .query_row(
            "select id, ingest_seq from items where external_id = 'target-1' and tombstoned_at is null",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(v1_seq, 1);

    // Import target v2 (new content_hash, same external_id) -> v1 tombstoned, relation retargeted to v2.
    let target_v2 = make_record(
        "src",
        "col",
        "target-1",
        "version two text",
        json!({}),
        json!({}),
    );
    let (r2, res2) = import_adapter_reader(
        &mut conn,
        format!("{target_v2}\n").as_bytes(),
        "batch2.jsonl",
        "",
    );
    res2.unwrap();
    assert_eq!(r2.inserted_items, 1);

    let (v2_id, v2_seq): (String, i64) = conn
        .query_row(
            "select id, ingest_seq from items where external_id = 'target-1' and tombstoned_at is null",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_ne!(v1_id, v2_id);
    assert!(v2_seq > v1_seq);

    let v1_tomb: Option<String> = conn
        .query_row(
            "select tombstoned_at from items where id = ?1",
            [&v1_id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(v1_tomb.is_some());

    let v1_fts: i64 = conn
        .query_row(
            "select count(*) from item_fts where item_id = ?1",
            [&v1_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(v1_fts, 0);

    let rel_target: String = conn
        .query_row(
            "select target_item_id from relations where target_external_id = 'target-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rel_target, v2_id);

    // Revive v1 by re-importing v1 -> v1 becomes active again with higher ingest_seq, v2 tombstoned.
    let (r3, res3) = import_adapter_reader(
        &mut conn,
        format!("{target_v1}\n").as_bytes(),
        "batch3.jsonl",
        "",
    );
    res3.unwrap();
    assert_eq!(r3.inserted_items, 0);

    let (active_id, active_seq): (String, i64) = conn
        .query_row(
            "select id, ingest_seq from items where external_id = 'target-1' and tombstoned_at is null",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(active_id, v1_id);
    assert!(active_seq > v2_seq);
    let rel_target_after: String = conn
        .query_row(
            "select target_item_id from relations where target_external_id = 'target-1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(rel_target_after, v1_id);
}

#[test]
fn import_adapter_writes_artifacts_links_relations_metadata_tags_provenance_and_fts() {
    let tmp = TempDir::new().unwrap();
    let target = make_record(
        "codex",
        "sess-1",
        "turn-1",
        "Cross source target turn",
        json!({}),
        json!({}),
    );
    let rich = make_record(
        "discrawl",
        "chan-9",
        "msg-9",
        "Main evidence body for Rust S2",
        json!({
            "summary": "Brief summary",
            "tags": ["rust", " s2 ", ""],
            "metadata": {
                "project": "brigadestack",
                "harness": "codex",
                "file_path": "engines/evidence/src/ingest.rs",
                "provenance": { "trust": { "label": "trusted" } }
            }
        }),
        json!({
            "actor": { "external_id": "u1", "type": "human", "name": "Alice" },
            "artifacts": [{
                "external_id": "art-1",
                "kind": "diff",
                "path": "src/lib.rs",
                "mime_type": "text/x-diff",
                "text": "unique_artifact_token_99"
            }],
            "links": [{
                "url": "https://example.invalid/doc/42",
                "text": "unique_link_label_77"
            }],
            "relations": [{
                "target": {
                    "source": "codex",
                    "collection": "sess-1",
                    "external_id": "turn-1"
                },
                "type": "cites",
                "confidence": 0.95
            }]
        }),
    );

    let file = tmp.path().join("rich.jsonl");
    fs::write(&file, format!("{target}\n{rich}\n")).unwrap();
    let (code, _out, stderr) = run_bin(
        tmp.path(),
        &["import", "adapter", file.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");

    let conn = Connection::open(db_path(tmp.path())).unwrap();

    // Verify artifacts (1 file artifact + 1 link artifact).
    let art_count: i64 = conn
        .query_row("select count(*) from artifacts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(art_count, 2);

    // Verify qualified cross-source relation resolved.
    let (rel_target, rel_conf): (Option<String>, f64) = conn
        .query_row(
            "select target_item_id, confidence from relations where relation_type = 'cites'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(rel_target.is_some());
    assert!((rel_conf - 0.95).abs() < 1e-9);

    // Verify spoofed inbound provenance was overwritten by local quarantined envelope.
    let (rich_id, meta_str): (String, String) = conn
        .query_row(
            "select id, metadata_json from items where external_id = 'msg-9'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let meta: Value = serde_json::from_str(&meta_str).unwrap();
    assert_eq!(meta["provenance"]["schema"], json!(PROVENANCE_SCHEMA));
    assert_eq!(meta["provenance"]["trust"]["label"], json!("quarantined"));
    let expected_digest = sha256_bytes(b"Main evidence body for Rust S2");
    assert_eq!(
        meta["provenance"]["hashes"]["content"],
        json!(expected_digest)
    );

    // Verify provenance_events row.
    let (from_label, to_label, digest): (Option<String>, String, String) = conn
        .query_row(
            "select from_label, to_label, envelope_content_hash from provenance_events where item_id = ?1",
            [&rich_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(from_label.is_none());
    assert_eq!(to_label, "quarantined");
    assert_eq!(digest, expected_digest);

    // Verify tags + indexed metadata + provenance projections.
    let tags: Vec<String> = {
        let mut s = conn
            .prepare("select tag from item_tags where item_id = ?1 order by tag")
            .unwrap();
        s.query_map([&rich_id], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
    };
    assert_eq!(tags, vec!["rust", "s2"]);

    let trust_proj: String = conn
        .query_row(
            "select value from item_metadata where item_id = ?1 and key = 'provenance.trust_label'",
            [&rich_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(trust_proj, "quarantined");

    // Verify FTS searchability across item body, artifact text, and link text via CLI.
    for token in ["Main", "unique_artifact_token_99", "unique_link_label_77"] {
        let (code, stdout, stderr) = run_bin(tmp.path(), &["search", token, "--json"]);
        assert_eq!(code, 0, "search {token} stderr={stderr}");
        let hits: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(
            hits["results"].as_array().unwrap().len(),
            1,
            "token={token}"
        );
    }
}

#[test]
fn s1_readonly_commands_never_mutate_rust_written_archive() {
    let tmp = TempDir::new().unwrap();
    let fixture = crate_dir().join("tests/fixtures/adapter.fixture.jsonl");
    let (code, _, stderr) = run_bin(
        tmp.path(),
        &["import", "adapter", fixture.to_str().unwrap(), "--json"],
    );
    assert_eq!(code, 0, "stderr={stderr}");

    // Checkpoint and truncate WAL so DB is quiesced before read-only checks.
    let db = db_path(tmp.path());
    {
        let conn = open_migrated(&db).unwrap();
        checkpoint_truncate(&conn, &db).unwrap();
    }
    let before_bytes = fs::read(&db).unwrap();
    let before_mtime = fs::metadata(&db).unwrap().modified().unwrap();

    for args in [
        &["status", "--json"][..],
        &["search", "Rust", "--json"][..],
        &["explain", "Rust", "--json"][..],
        &["stats", "--json"][..],
        &["sql", "SELECT count(*) AS n FROM items", "--json"][..],
    ] {
        let (code, _, stderr) = run_bin(tmp.path(), args);
        assert_eq!(code, 0, "args={args:?} stderr={stderr}");
    }

    assert_eq!(fs::read(&db).unwrap(), before_bytes);
    assert_eq!(fs::metadata(&db).unwrap().modified().unwrap(), before_mtime);
}
