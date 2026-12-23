use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use brigade_evidence::archive::open_readonly;
use brigade_evidence::query::collect_stats_until;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tempfile::TempDir;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn load_manifest() -> BTreeMap<String, String> {
    let raw = fs::read_to_string(fixtures_dir().join("manifest.json")).expect("read manifest.json");
    serde_json::from_str(&raw).expect("parse manifest.json")
}

fn setup_home() -> (TempDir, PathBuf) {
    let tmp = TempDir::new().expect("tempdir");
    let data_dir = tmp.path().join(".local/share/brigade/evidence");
    let config_dir = tmp.path().join(".config/brigade/evidence");
    let cache_dir = tmp.path().join(".cache/brigade/evidence");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&config_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let db_path = data_dir.join("evidence.db");
    fs::copy(fixtures_dir().join("archive_v5.db"), &db_path).expect("copy fixture db");
    (tmp, db_path)
}

fn run_bin(home: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_brigade-evidence"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .output()
        .expect("run brigade-evidence");
    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (code, stdout, stderr)
}

fn run_json(home: &Path, args: &[&str]) -> Value {
    let (code, stdout, stderr) = run_bin(home, args);
    assert_eq!(code, 0, "args={args:?} stderr={stderr}");
    serde_json::from_str(&stdout)
        .unwrap_or_else(|err| panic!("parse JSON for {args:?}: {err}\nstdout={stdout}"))
}

fn update_metadata(db: &Path, item_id: &str, mutate: impl FnOnce(&mut Value)) {
    let conn = Connection::open(db).unwrap();
    let raw: String = conn
        .query_row(
            "select metadata_json from items where id = ?1",
            [item_id],
            |row| row.get(0),
        )
        .unwrap();
    let mut metadata: Value = serde_json::from_str(&raw).expect("parse metadata_json");
    mutate(&mut metadata);
    conn.execute(
        "update items set metadata_json = ?1 where id = ?2",
        params![metadata.to_string(), item_id],
    )
    .unwrap();
}

fn code_reference(change_kind: &str) -> Value {
    json!({
        "schema": "brigade.code-reference.v1",
        "repository": "escoffier-labs/brigadestack",
        "revision": {"commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        "file_path": "src/lib.rs",
        "qualified_name": "crate::foo",
        "symbol_kind": "function",
        "source_span": {"start_line": 1, "line_count": 1},
        "change_kind": change_kind,
    })
}

#[test]
fn code_reference_search_explain_fallback_and_validation() {
    let (tmp, db_path) = setup_home();
    let manifest = load_manifest();
    let eligible_id = manifest["fixture:eligible:1"].clone();
    let reference = code_reference("changed");
    update_metadata(&db_path, &eligible_id, |metadata| {
        metadata["code_references"] = json!([reference.clone()]);
    });

    let reference_arg = reference.to_string();
    let exact = run_json(
        tmp.path(),
        &["search", "--code-reference", &reference_arg, "--json"],
    );
    let results = exact["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["id"], eligible_id.as_str());
    assert_eq!(results[0]["score"], "0.000000");
    assert_eq!(
        results[0]["snippet"],
        "Exact code reference: escoffier-labs/brigadestack:src/lib.rs#crate::foo"
    );

    let combined = run_json(
        tmp.path(),
        &[
            "search",
            "quartz-needle",
            "--code-reference",
            &reference_arg,
            "--json",
        ],
    );
    let results = combined["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["id"], eligible_id.as_str());

    let explained = run_json(
        tmp.path(),
        &[
            "explain",
            "quartz-needle",
            "--code-reference",
            &reference_arg,
            "--json",
        ],
    );
    assert_eq!(explained["result_count"], 1);
    assert_eq!(explained["filters"]["code_reference"], reference);
    assert_eq!(explained["top_results"][0]["id"], eligible_id.as_str());

    let missing = code_reference("removed");
    let missing_arg = missing.to_string();
    let miss_only = run_json(
        tmp.path(),
        &["search", "--code-reference", &missing_arg, "--json"],
    );
    assert!(miss_only["results"].as_array().unwrap().is_empty());
    let fallback = run_json(
        tmp.path(),
        &[
            "search",
            "quartz-needle",
            "--code-reference",
            &missing_arg,
            "--json",
        ],
    );
    let results = fallback["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["id"], eligible_id.as_str());
    let snippet = results[0]["snippet"].as_str().unwrap();
    assert!(snippet.contains("[quartz-needle]"), "snippet={snippet}");
    assert!(
        !snippet.contains("Exact code reference"),
        "snippet={snippet}"
    );

    let precision_ref = r#"{"schema":"brigade.code-reference.v1","repository":"escoffier-labs/brigadestack","revision":{"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"file_path":"src/lib.rs","qualified_name":"crate::foo","symbol_kind":"function","source_span":{"start_line":1.0000000000000000001,"line_count":1},"change_kind":"changed"}"#;
    let escaped_precision_ref = r#"{"schema":"brigade.code-reference.v1","repository":"escoffier-labs/brigadestack","revision":{"commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"file_path":"src/lib.rs","qualified_name":"crate::foo","symbol_kind":"function","source_span":{"\u0073tart_line":1.0000000000000000001,"line_count":1},"change_kind":"changed"}"#;
    for bad in ["{}", precision_ref, escaped_precision_ref] {
        let args = ["search", "quartz-needle", "--code-reference", bad, "--json"];
        let (code, stdout, stderr) = run_bin(tmp.path(), &args);
        assert_eq!(code, 1, "bad={bad} stderr={stderr}");
        assert!(stdout.is_empty(), "bad={bad} stdout={stdout}");
        assert!(
            stderr.contains("invalid code reference"),
            "bad={bad} stderr={stderr}"
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn insert_search_item(
    stmt: &mut rusqlite::Statement<'_>,
    id: &str,
    external_id: &str,
    text: &str,
    content_hash: &str,
    ingest_seq: i64,
    tombstoned_at: Option<&str>,
) {
    stmt.execute(params![
        id,
        "pool-src",
        "pool-col",
        "pool-actor",
        external_id,
        "message",
        "2026-01-01T00:00:00Z",
        "2026-01-01T00:00:00Z",
        text,
        content_hash,
        "{}",
        "{}",
        ingest_seq,
        tombstoned_at,
    ])
    .unwrap();
}

#[test]
fn search_candidate_pool_excludes_superseded_and_tombstoned_rows() {
    let (tmp, db_path) = setup_home();
    let token = "e2pooltoken";
    let stale_count = 1001i64;
    {
        let mut conn = Connection::open(&db_path).unwrap();
        let tx = conn.transaction().unwrap();
        tx.execute(
            "insert into sources(id, kind, name, version, created_at, updated_at)
values('pool-src','codex','Codex Pool','1','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        tx.execute(
            "insert into collections(id, source_id, external_id, kind, name, created_at, updated_at)
values('pool-col','pool-src','session:pool','agent_session','Pool','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        tx.execute(
            "insert into actors(id, source_id, external_id, type, name)
values('pool-actor','pool-src','actor:pool','human','Human')",
            [],
        )
        .unwrap();

        let mut item_stmt = tx
            .prepare(
                "insert into items(id, source_id, collection_id, actor_id, external_id, kind,
  created_at, updated_at, text, content_hash, raw_json, metadata_json, ingest_seq, tombstoned_at)
values(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            )
            .unwrap();
        let mut fts_stmt = tx
            .prepare(
                "insert into item_fts(item_id, source_kind, collection_kind, item_kind, actor_type, body)
values(?1,'codex','agent_session','message','human',?2)",
            )
            .unwrap();
        for i in 0..stale_count {
            let external_id = format!("msg:pool-{i:04}");
            let stale_id = format!("item-pool-stale-{i:04}");
            let live_id = format!("item-pool-live-{i:04}");
            let stale_hash = format!("sha256:stale-{i:04}");
            let live_hash = format!("sha256:curr-{i:04}");
            let live_text = format!("current body without shared token {i:04}");
            insert_search_item(
                &mut item_stmt,
                &stale_id,
                &external_id,
                token,
                &stale_hash,
                i * 2 + 1,
                None,
            );
            fts_stmt.execute(params![&stale_id, token]).unwrap();
            insert_search_item(
                &mut item_stmt,
                &live_id,
                &external_id,
                &live_text,
                &live_hash,
                i * 2 + 2,
                None,
            );
            fts_stmt.execute(params![&live_id, &live_text]).unwrap();
        }
        let live_seq = stale_count * 2 + 10;
        insert_search_item(
            &mut item_stmt,
            "item-pool-hit",
            "msg:pool-hit",
            token,
            "sha256:pool-hit",
            live_seq,
            None,
        );
        fts_stmt.execute(params!["item-pool-hit", token]).unwrap();
        insert_search_item(
            &mut item_stmt,
            "item-pool-tomb",
            "msg:pool-tomb",
            token,
            "sha256:pool-tomb",
            live_seq + 1,
            Some("2026-01-02T00:00:00Z"),
        );
        fts_stmt.execute(params!["item-pool-tomb", token]).unwrap();
        drop(fts_stmt);
        drop(item_stmt);
        tx.commit().unwrap();
    }

    let payload = run_json(tmp.path(), &["search", token, "--limit", "20", "--json"]);
    let results = payload["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "results={payload}");
    assert_eq!(results[0]["id"], "item-pool-hit");
}

#[test]
fn search_adds_untrusted_hint_only_for_unknown_codex_items() {
    let (tmp, db_path) = setup_home();
    let manifest = load_manifest();
    let codex_id = manifest["fixture:codex:reasoning:1"].clone();
    let legacy_id = manifest["fixture:legacy:1"].clone();
    update_metadata(&db_path, &codex_id, |metadata| {
        *metadata = json!({
            "payload_type": "custom_tool_call",
            "name": "apply_patch",
            "arguments": "fixture-private-arguments",
            "call_id": "fixture-private-id",
        });
    });
    update_metadata(&db_path, &legacy_id, |metadata| {
        *metadata = json!({
            "payload_type": "message",
            "name": "exec_command",
            "arguments": "fixture-private-arguments",
        });
    });

    let payload = run_json(
        tmp.path(),
        &["search", "Encrypted reasoning", "--limit", "20", "--json"],
    );
    let results = payload["results"].as_array().unwrap();
    let hit = results
        .iter()
        .find(|r| r["id"] == codex_id.as_str())
        .unwrap_or_else(|| panic!("codex hit missing: {payload}"));
    assert_eq!(hit["trust_label"], "unknown");
    assert_eq!(hit["snippet"], "");
    assert_eq!(
        hit["untrusted_hint"],
        json!({"tool_kind": "file_edit", "payload_kind": "tool_call"})
    );
    let serialized = hit.to_string();
    for marker in [
        "apply_patch",
        "custom_tool_call",
        "fixture-private-arguments",
        "fixture-private-id",
    ] {
        assert!(
            !serialized.contains(marker),
            "leaked {marker}: {serialized}"
        );
    }

    let legacy_payload = run_json(
        tmp.path(),
        &["search", "Legacy evidence parity item", "--json"],
    );
    let legacy_hit = legacy_payload["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == legacy_id.as_str())
        .unwrap_or_else(|| panic!("legacy hit missing: {legacy_payload}"));
    assert!(legacy_hit.get("untrusted_hint").is_none());
    assert_eq!(legacy_hit["snippet"], "");
}

#[test]
fn show_malformed_provenance_never_reveals_body() {
    let (tmp, db_path) = setup_home();
    let manifest = load_manifest();
    let eligible_id = manifest["fixture:eligible:1"].clone();
    update_metadata(&db_path, &eligible_id, |metadata| {
        metadata["provenance"]["origin"] = json!("not-a-real-origin");
    });

    let shown = run_json(tmp.path(), &["show", &eligible_id, "--json"]);
    let warning = shown["provenance_warning"].as_str().unwrap_or("");
    assert!(
        warning.contains("malformed provenance"),
        "warning={warning}"
    );
    assert!(shown.get("provenance_display").is_none());
    assert_eq!(shown["integrity_body_omitted"], true);
    assert!(shown.get("text").is_none());
    assert!(shown.get("summary").is_none());
    assert!(shown.get("raw").is_none());
    assert_eq!(
        shown["metadata"]["provenance"]["origin"],
        "not-a-real-origin"
    );

    let forensic = run_json(
        tmp.path(),
        &["show", &eligible_id, "--forensic-content", "--json"],
    );
    assert_eq!(forensic["integrity_body_omitted"], true);
    assert!(forensic.get("text").is_none());

    let (code, stdout, stderr) = run_bin(tmp.path(), &["show", &eligible_id]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(
        stdout.contains("integrity_body_omitted=true"),
        "stdout={stdout}"
    );
    assert!(
        !stdout.contains("Deterministic quartz-needle"),
        "stdout={stdout}"
    );
}

#[test]
fn show_blocks_flagged_forensic_and_reveals_legacy_body() {
    let (tmp, db_path) = setup_home();
    let manifest = load_manifest();
    let mismatch_id = manifest["fixture:mismatch:1"].clone();
    let legacy_id = manifest["fixture:legacy:1"].clone();
    update_metadata(&db_path, &mismatch_id, |metadata| {
        metadata["provenance"]["trust"]["label"] = json!("quarantined");
        metadata["provenance"]["trust"]["injection"]["status"] = json!("flagged");
    });

    let hidden = run_json(tmp.path(), &["show", &mismatch_id, "--json"]);
    assert_eq!(hidden["integrity_mismatch"], true);
    assert_eq!(hidden["trust_label"], "quarantined");
    assert_eq!(hidden["integrity_body_omitted"], true);
    assert!(hidden.get("text").is_none());

    let forensic = run_json(
        tmp.path(),
        &["show", &mismatch_id, "--forensic-content", "--json"],
    );
    assert_eq!(forensic["integrity_mismatch"], true);
    assert_eq!(forensic["integrity_body_omitted"], true);
    assert!(forensic.get("text").is_none());
    assert!(forensic.get("integrity_warning").is_none());

    let legacy_reveal = run_json(
        tmp.path(),
        &["show", &legacy_id, "--forensic-content", "--json"],
    );
    assert_eq!(
        legacy_reveal["provenance_display"],
        "UNKNOWN PROVENANCE - legacy item"
    );
    assert_eq!(legacy_reveal["trust_label"], "unknown");
    assert_eq!(
        legacy_reveal["text"],
        "Legacy evidence parity item imported without a provenance envelope."
    );
    assert!(legacy_reveal.get("integrity_body_omitted").is_none());
    assert!(legacy_reveal.get("untrusted_body_omitted").is_none());

    let (code, stdout, stderr) = run_bin(tmp.path(), &["show", &legacy_id, "--forensic-content"]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(stdout.contains("UNKNOWN PROVENANCE - legacy item"));
    assert!(stdout.contains("Legacy evidence parity item imported without a provenance envelope."));
}

#[test]
fn show_reports_dangling_and_tombstoned_relation_targets_and_missing_ids() {
    let (tmp, db_path) = setup_home();
    let manifest = load_manifest();
    let eligible_id = manifest["fixture:eligible:1"].clone();
    let target_id = manifest["fixture:eligible:2"].clone();
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "update items set tombstoned_at = '2026-06-08T00:00:00Z' where id = ?1",
            [&target_id],
        )
        .unwrap();
        conn.execute(
            "insert into relations(id, source_item_id, target_item_id, target_external_id, relation_type, confidence, metadata_json)
values('rel-tomb-test', ?1, ?2, 'fixture:eligible:2', 'references', 1.0, '{}')",
            params![&eligible_id, &target_id],
        )
        .unwrap();
        conn.execute(
            "insert into relations(id, source_item_id, target_item_id, target_external_id, relation_type, confidence, metadata_json)
values('rel-dangling-test', ?1, 'ghost-target', 'ghost:external', 'references', 1.0, '{}')",
            [&eligible_id],
        )
        .unwrap();
    }

    let shown = run_json(tmp.path(), &["show", &eligible_id, "--json"]);
    let relations = shown["relations"].as_array().unwrap();
    let tomb = relations
        .iter()
        .find(|rel| rel["id"] == "rel-tomb-test")
        .unwrap_or_else(|| panic!("tombstone relation missing: {shown}"));
    assert_eq!(tomb["target_live"], false);
    assert_eq!(tomb["target_tombstoned"], true);
    assert_eq!(tomb["target_external_id"], "fixture:eligible:2");

    let dangling = relations
        .iter()
        .find(|rel| rel["id"] == "rel-dangling-test")
        .unwrap_or_else(|| panic!("dangling relation missing: {shown}"));
    assert!(dangling["target_live"].is_null());
    assert!(dangling["target_tombstoned"].is_null());
    assert_eq!(dangling["target_external_id"], "ghost:external");

    let (code, stdout, stderr) = run_bin(tmp.path(), &["show", "missing-item-id", "--json"]);
    assert_eq!(code, 1);
    assert!(stdout.is_empty());
    assert!(
        stderr.contains("show:") && stderr.contains("no rows"),
        "stderr={stderr}"
    );
}

#[test]
fn status_memory_health_aggregates_completed_scans() {
    let (tmp, db_path) = setup_home();
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        conn.execute(
            "insert into sources(id, kind, name, version, created_at, updated_at)
values('mem-src','brigade-memory','Memory','1','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        for (id, external_id, name) in [
            ("mem-col-a", "memory:ns-a", "Namespace A"),
            ("mem-col-b", "memory:ns-b", "Namespace B"),
        ] {
            conn.execute(
                "insert into collections(id, source_id, external_id, kind, name, metadata_json, created_at, updated_at)
values(?1,'mem-src',?2,'memory_cards',?3,'{}','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                params![id, external_id, name],
            )
            .unwrap();
        }
        conn.execute(
            "insert into items(id, source_id, collection_id, external_id, kind, created_at, updated_at, text, summary, content_hash, raw_json, metadata_json, ingest_seq)
values('mem-item-a','mem-src','mem-col-a','card-a','memory_card','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','card a','','sha256:mem-a','{}','{}',1)",
            [],
        )
        .unwrap();
        conn.execute(
            "insert into relations(id, source_item_id, target_item_id, target_external_id, relation_type, confidence, metadata_json)
values('mem-rel-a','mem-item-a',NULL,'missing:card','supported_by',1.0,'{}')",
            [],
        )
        .unwrap();
        for (
            id,
            namespace,
            started,
            completed,
            canonical,
            live,
            divergence,
            unresolved,
            malformed,
        ) in [
            (
                "scan-a",
                "memory:ns-a",
                "2026-01-01T00:00:00Z",
                "2026-01-01T00:01:00Z",
                4,
                2,
                1,
                2,
                3,
            ),
            (
                "scan-b",
                "memory:ns-b",
                "2026-01-02T00:00:00Z",
                "2026-01-02T00:01:00Z",
                7,
                3,
                5,
                1,
                6,
            ),
        ] {
            conn.execute(
                "insert into source_scan_runs(id, source_kind, started_at, completed_at, status, stale,
  canonical_count, live_count, hash_divergence_count, unresolved_relation_count, malformed_skipped_count, metadata_json)
values(?1,'brigade-memory',?2,?3,'completed',0,?4,?5,?6,?7,?8,?9)",
                params![
                    id,
                    started,
                    completed,
                    canonical,
                    live,
                    divergence,
                    unresolved,
                    malformed,
                    json!({"memory_namespace": namespace}).to_string(),
                ],
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT;").unwrap();
    }

    let status = run_json(tmp.path(), &["status", "--json"]);
    let health = &status["memory_health"];
    assert_eq!(health["status"], "completed");
    assert_eq!(health["stale"], false);
    assert_eq!(health["partial"], false);
    assert_eq!(health["canonical_count"], 11);
    assert_eq!(health["live_count"], 5);
    assert_eq!(health["hash_divergence"], 6);
    assert_eq!(health["unresolved_relations"], 3);
    assert_eq!(health["malformed_skipped"], 9);
    assert_eq!(health["last_completed_scan_id"], "scan-b");
    assert_eq!(health["last_completed_at"], "2026-01-02T00:01:00Z");
}

#[test]
fn status_memory_health_unscanned_legacy_cards_and_failed_scans() {
    let (tmp, db_path) = setup_home();
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        conn.execute(
            "insert into sources(id, kind, name, version, created_at, updated_at)
values('mem-src','brigade-memory','Memory','1','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "insert into collections(id, source_id, external_id, kind, name, metadata_json, created_at, updated_at)
values('mem-col-legacy','mem-src','memory:cards','memory_cards','Legacy cards','{}','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        for (id, external_id, ingest_seq, tombstoned_at) in [
            ("mem-old", "card-legacy", 1, None),
            ("mem-live", "card-legacy", 2, None),
            ("mem-other", "card-other", 3, None),
            ("mem-tomb", "card-tomb", 4, Some("2026-01-05T00:00:00Z")),
        ] {
            conn.execute(
                "insert into items(id, source_id, collection_id, external_id, kind, created_at, updated_at, text, summary, content_hash, raw_json, metadata_json, ingest_seq, tombstoned_at)
values(?1,'mem-src','mem-col-legacy',?2,'memory_card','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',?2,'',?3,'{}','{}',?4,?5)",
                params![id, external_id, format!("sha256:{id}"), ingest_seq, tombstoned_at],
            )
            .unwrap();
        }
        for (id, source_item) in [
            ("rel-old", "mem-old"),
            ("rel-live", "mem-live"),
            ("rel-other", "mem-other"),
            ("rel-tomb", "mem-tomb"),
        ] {
            conn.execute(
                "insert into relations(id, source_item_id, target_item_id, target_external_id, relation_type, confidence, metadata_json)
values(?1,?2,NULL,?3,'supported_by',1.0,'{}')",
                params![id, source_item, format!("missing:{id}")],
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT;").unwrap();
    }

    let present = run_json(tmp.path(), &["status", "--json"]);
    let health = &present["memory_health"];
    assert_eq!(health["status"], "present");
    assert_eq!(health["stale"], false);
    assert_eq!(health["partial"], false);
    assert_eq!(health["live_count"], 2);
    assert_eq!(health["unresolved_relations"], 2);
    assert_eq!(health["canonical_count"], 0);

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
        for (id, started, status, namespace) in [
            (
                "scan-failed",
                "2026-01-03T00:00:00Z",
                "failed",
                "memory:ns-failed",
            ),
            (
                "scan-interrupted",
                "2026-01-04T00:00:00Z",
                "interrupted",
                "memory:ns-interrupted",
            ),
        ] {
            conn.execute(
                "insert into source_scan_runs(id, source_kind, started_at, status, stale, metadata_json)
values(?1,'brigade-memory',?2,?3,0,?4)",
                params![
                    id,
                    started,
                    status,
                    json!({"memory_namespace": namespace}).to_string(),
                ],
            )
            .unwrap();
        }
        conn.execute_batch("COMMIT;").unwrap();
    }

    let failed = run_json(tmp.path(), &["status", "--json"]);
    let health = &failed["memory_health"];
    assert_eq!(health["status"], "failed");
    assert_eq!(health["stale"], true);
    assert_eq!(health["partial"], true);
    assert_eq!(health["live_count"], 2);
    assert_eq!(health["unresolved_relations"], 2);
    assert_eq!(health["canonical_count"], 0);
    assert_eq!(health["last_completed_scan_id"], "");
    assert!(health["last_completed_at"].is_null());
}

#[test]
fn stats_mid_query_deadline_interrupts_and_times_out() {
    let (_tmp, db_path) = setup_home();
    let conn = open_readonly(&db_path).unwrap();
    let locker = Connection::open(&db_path).unwrap();
    locker.execute_batch("BEGIN EXCLUSIVE;").unwrap();

    let started = Instant::now();
    let stats = collect_stats_until(&conn, &db_path, started + Duration::from_millis(50))
        .expect("collect stats");
    let elapsed = started.elapsed();
    let _ = locker.execute_batch("ROLLBACK;");

    assert_eq!(stats.get("timed_out"), Some(&Value::Bool(true)));
    assert!(stats.contains_key("db_size_bytes"));
    assert!(
        elapsed < Duration::from_secs(2),
        "mid-query deadline interrupt took {elapsed:?}"
    );
}

#[test]
fn sql_csv_neutralizes_formula_cells_and_headers_but_json_preserves_values() {
    let (tmp, _db_path) = setup_home();
    let query = r#"select '=formula' as "=header", '-42' as text_value, -7 as negative_int, 3.5 as positive_float"#;
    let (code, stdout, stderr) = run_bin(tmp.path(), &["sql", query]);
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(
        stdout,
        "'=header,negative_int,positive_float,text_value\n'=formula,-7,3.5,'-42\n"
    );

    let payload = run_json(tmp.path(), &["sql", query, "--json"]);
    let rows = payload["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["=header"], "=formula");
    assert_eq!(rows[0]["text_value"], "-42");
    assert_eq!(rows[0]["negative_int"], -7);
    assert_eq!(rows[0]["positive_float"], 3.5);
}
