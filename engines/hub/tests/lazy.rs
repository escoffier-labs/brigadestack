use brigade_hub::schema::{
    self,
    lazy::{self, LazyEnsured},
    ownership,
};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hub-lazy-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fresh(path: &Path) {
    assert_eq!(
        ownership::ensure(path, None).unwrap(),
        ownership::Ensured::Created
    );
}

fn copy_db(source: &Path, target: &Path) {
    let _ = std::fs::remove_file(target);
    for suffix in ["", "-wal", "-shm"] {
        let from = PathBuf::from(format!("{}{suffix}", source.display()));
        let to = PathBuf::from(format!("{}{suffix}", target.display()));
        if from.exists() {
            std::fs::copy(&from, &to).unwrap();
        }
    }
}

fn python_ensure(path: &Path, family: &str) {
    let module = match family {
        "work_edges" => "worklore_edges",
        "fleet_mcp_reports" => "fleet_mcp_inventory",
        "fleet_model_inventory" => "fleet_model_inventory",
        "fleet_skills_review" => "fleet_skills_review",
        "fleet_project_boards" => "fleet_project_board",
        "fleet_node_projects" => "fleet_node_projects",
        "fleet_t3_observations" => "fleet_t3_health",
        "fleet_policy_migration" => "fleet_policy_migration",
        "worker_memory_grants" => "fleet_hub_worker_grants",
        other => panic!("unknown family in test mapping: {other}"),
    };
    let status = Command::new("python3")
        .env(
            "PYTHONPATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../src"),
        )
        .args([
            "-c",
            &format!(
                "import sqlite3, sys; from brigade import {module}; \
                 conn = sqlite3.connect(sys.argv[1]); {module}.ensure_schema(conn); conn.commit(); conn.close()"
            ),
        ])
        .arg(path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "python ensure_schema {module} failed for {}",
        path.display()
    );
}

fn object_exists(path: &Path, kind: &str, name: &str) -> bool {
    let conn = Connection::open(path).unwrap();
    conn.query_row(
        "SELECT 1 FROM sqlite_schema WHERE type=? AND name=?",
        rusqlite::params![kind, name],
        |row| row.get::<_, i64>(0),
    )
    .is_ok()
}

#[test]
fn lazy_ensure_matches_python_for_every_family_and_is_idempotent() {
    let dir = temp_dir("parity");
    let base = dir.join("base.db");
    fresh(&base);
    let python_path = dir.join("python.db");
    let rust_path = dir.join("rust.db");
    copy_db(&base, &python_path);
    copy_db(&base, &rust_path);
    for family in lazy::family_names() {
        assert_eq!(
            lazy::ensure_path(&rust_path, family).unwrap(),
            LazyEnsured::Created,
            "{family}"
        );
        python_ensure(&python_path, family);
        let python_conn = Connection::open(&python_path).unwrap();
        let rust_conn = Connection::open(&rust_path).unwrap();
        assert_eq!(
            schema::snapshot(&rust_conn).unwrap(),
            schema::snapshot(&python_conn).unwrap(),
            "{family}: Rust lazy DDL differs from Python ensure_schema"
        );
        schema::check(&rust_conn).unwrap();
        lazy::validate(&rust_conn, family).unwrap();
    }
    let before = {
        let conn = Connection::open(&rust_path).unwrap();
        schema::cookie(&conn).unwrap()
    };
    for family in lazy::family_names() {
        assert_eq!(
            lazy::ensure_path(&rust_path, family).unwrap(),
            LazyEnsured::Present,
            "{family}"
        );
    }
    let after = {
        let conn = Connection::open(&rust_path).unwrap();
        schema::cookie(&conn).unwrap()
    };
    assert_eq!(before, after, "idempotent lazy ensure changed schema");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_families_stay_absent_until_first_use() {
    let dir = temp_dir("absence");
    let path = dir.join("hub.db");
    fresh(&path);
    for (kind, name) in [
        ("table", "work_edges"),
        ("table", "fleet_mcp_reports"),
        ("table", "fleet_model_inventory_observations"),
        ("table", "fleet_t3_observations"),
        ("table", "fleet_policy_migration"),
        ("trigger", "fleet_policy_guard_model_policy_insert"),
        ("table", "worker_memory_grants"),
    ] {
        assert!(!object_exists(&path, kind, name), "{name}");
    }
    assert_eq!(
        lazy::ensure_path(&path, "work_edges").unwrap(),
        LazyEnsured::Created
    );
    assert!(object_exists(&path, "table", "work_edges"));
    assert!(object_exists(&path, "index", "work_edges_target"));
    for (kind, name) in [
        ("table", "fleet_mcp_reports"),
        ("table", "fleet_model_inventory_observations"),
        ("table", "fleet_t3_observations"),
        ("table", "fleet_policy_migration"),
        ("trigger", "fleet_policy_guard_model_policy_insert"),
        ("table", "worker_memory_grants"),
    ] {
        assert!(!object_exists(&path, kind, name), "unexpected {name}");
    }
    let conn = Connection::open(&path).unwrap();
    schema::check(&conn).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_t3_legacy_table_upgrades_in_place() {
    let dir = temp_dir("t3-upgrade");
    let path = dir.join("hub.db");
    fresh(&path);
    assert_eq!(
        lazy::ensure_path(&path, "fleet_t3_observations").unwrap(),
        LazyEnsured::Created
    );
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("ALTER TABLE fleet_t3_observations DROP COLUMN memory_used")
            .unwrap();
    }
    assert_eq!(
        lazy::ensure_path(&path, "fleet_t3_observations").unwrap(),
        LazyEnsured::Upgraded
    );
    let conn = Connection::open(&path).unwrap();
    let columns: Vec<String> = conn
        .prepare("PRAGMA table_info(fleet_t3_observations)")
        .unwrap()
        .query_map([], |row| row.get(1))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert!(columns.contains(&"memory_used".to_string()), "{columns:?}");
    schema::check(&conn).unwrap();
    lazy::validate(&conn, "fleet_t3_observations").unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_ensure_rolls_back_partial_ddl_on_validation_failure() {
    let dir = temp_dir("rollback");
    let path = dir.join("hub.db");
    fresh(&path);
    assert_eq!(
        lazy::ensure_path(&path, "work_edges").unwrap(),
        LazyEnsured::Created
    );
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "DROP TABLE work_edges; \
             CREATE TABLE work_edges (edge_id TEXT PRIMARY KEY, source_work_id TEXT NOT NULL, \
             target_work_id TEXT NOT NULL, edge_type TEXT NOT NULL, created_at TEXT NOT NULL, \
             UNIQUE (source_work_id, target_work_id, edge_type))",
        )
        .unwrap();
    }
    let before = {
        let conn = Connection::open(&path).unwrap();
        schema::cookie(&conn).unwrap()
    };
    let error = lazy::ensure_path(&path, "work_edges").unwrap_err();
    assert!(
        error.contains("table work_edges has an unsupported definition"),
        "{error}"
    );
    let after = {
        let conn = Connection::open(&path).unwrap();
        assert!(
            conn.query_row(
                "SELECT 1 FROM sqlite_schema WHERE type='index' AND name='work_edges_target'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .is_err(),
            "failed lazy ensure left the created index behind"
        );
        schema::cookie(&conn).unwrap()
    };
    assert_eq!(before, after, "failed lazy ensure changed schema");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_validation_repairs_missing_index_and_refuses_corrupt_table() {
    let dir = temp_dir("validate");
    let path = dir.join("hub.db");
    fresh(&path);
    assert_eq!(
        lazy::ensure_path(&path, "work_edges").unwrap(),
        LazyEnsured::Created
    );
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("DROP INDEX work_edges_target").unwrap();
    }
    let conn = Connection::open(&path).unwrap();
    assert!(lazy::validate(&conn, "work_edges").is_err());
    drop(conn);
    assert_eq!(
        lazy::ensure_path(&path, "work_edges").unwrap(),
        LazyEnsured::Created
    );
    {
        let conn = Connection::open(&path).unwrap();
        lazy::validate(&conn, "work_edges").unwrap();
        conn.execute_batch("ALTER TABLE work_edges ADD COLUMN unexpected TEXT")
            .unwrap();
    }
    let before = {
        let conn = Connection::open(&path).unwrap();
        schema::cookie(&conn).unwrap()
    };
    let error = lazy::ensure_path(&path, "work_edges").unwrap_err();
    assert!(
        error.contains("table work_edges has an unsupported definition"),
        "{error}"
    );
    let after = {
        let conn = Connection::open(&path).unwrap();
        assert!(lazy::validate(&conn, "work_edges").is_err());
        schema::cookie(&conn).unwrap()
    };
    assert_eq!(before, after, "failed validation changed schema");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_ensure_refuses_newer_schema_and_leaves_legacy_untouched() {
    let dir = temp_dir("versions");
    let newer = dir.join("newer.db");
    fresh(&newer);
    {
        let conn = Connection::open(&newer).unwrap();
        conn.pragma_update(None, "user_version", 52_i64).unwrap();
    }
    let before = schema::snapshot(&Connection::open(&newer).unwrap()).unwrap();
    let error = lazy::ensure_path(&newer, "work_edges").unwrap_err();
    assert!(error.contains(schema::NEWER_SCHEMA), "{error}");
    assert!(error.contains("schema version 52"), "{error}");
    let after_conn = Connection::open(&newer).unwrap();
    assert_eq!(
        schema::snapshot(&after_conn).unwrap(),
        before,
        "newer schema file was modified"
    );
    drop(after_conn);

    let legacy = dir.join("legacy.db");
    fresh(&legacy);
    {
        let conn = Connection::open(&legacy).unwrap();
        conn.pragma_update(None, "user_version", 50_i64).unwrap();
    }
    let before = schema::snapshot(&Connection::open(&legacy).unwrap()).unwrap();
    assert_eq!(
        lazy::ensure_path(&legacy, "work_edges").unwrap(),
        LazyEnsured::Legacy(50)
    );
    let conn = Connection::open(&legacy).unwrap();
    assert_eq!(schema::snapshot(&conn).unwrap(), before);
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap(),
        50
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn shared_writer_ensure_command_creates_validates_and_refuses_corrupt_family() {
    use brigade_hub::writer;
    use std::sync::Arc;

    let dir = temp_dir("writer-command");
    let path = dir.join("hub.db");
    fresh(&path);
    let writer = writer::Writer::start(
        writer::Config::new(path.clone()),
        Arc::new(writer::Arbiter::default()),
    )
    .unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let ensure = || {
        let writer = writer.clone();
        runtime.block_on(async {
            let budget = writer::Budget {
                events: 0,
                bytes: 64 * 1024,
                durable: true,
                deadline: std::time::Instant::now() + std::time::Duration::from_secs(10),
            };
            let rx = writer
                .submit(
                    lazy::EnsureCommand {
                        family: "fleet_mcp_reports",
                    },
                    budget,
                )
                .await
                .unwrap();
            rx.await.unwrap()
        })
    };
    assert!(ensure().is_ok());
    assert!(object_exists(&path, "table", "fleet_mcp_reports"));
    assert!(ensure().is_ok(), "repeated ensure must be idempotent");
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "DROP TABLE fleet_mcp_reports; CREATE TABLE fleet_mcp_reports (bad TEXT)",
        )
        .unwrap();
    }
    let before = {
        let conn = Connection::open(&path).unwrap();
        schema::snapshot(&conn).unwrap()
    };
    let error = ensure().unwrap_err();
    assert_eq!(error.status, 503);
    assert_eq!(error.reason, "schema-changed");
    let after = {
        let conn = Connection::open(&path).unwrap();
        schema::snapshot(&conn).unwrap()
    };
    assert_eq!(before, after, "failed ensure left partial schema");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lazy_ensure_audit_records_writes_locks_and_route() {
    let dir = temp_dir("audit");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("configured.db");
    fresh(&db);
    let route = dir.join("routed.db");
    std::fs::copy(&db, &route).unwrap();
    let log = dir.join("audit.jsonl");
    assert!(
        Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "lazy_audit_child"])
            .env("HUB_AUDIT_FILE", &log)
            .env("HUB_AUDIT_DB", &db)
            .env("HUB_AUDIT_DB_ROUTE", &route)
            .status()
            .unwrap()
            .success()
    );
    let records: Vec<serde_json::Value> = std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(records.iter().any(|record| record["kind"] == "ready"));
    assert!(
        records
            .iter()
            .filter(|record| record["kind"] == "write")
            .count()
            >= 2
    );
    assert!(records.iter().any(|record| record["kind"] == "begin"));
    assert!(object_exists(&route, "table", "work_edges"));
    assert!(!object_exists(&db, "table", "work_edges"));
    let routed_conn = Connection::open(&route).unwrap();
    schema::check(&routed_conn).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn worker_memory_grants_schema_constraints_and_python_rollback_parity() {
    let dir = temp_dir("worker-grants");
    let path = dir.join("hub.db");
    fresh(&path);
    assert!(!object_exists(&path, "table", "worker_memory_grants"));
    assert_eq!(
        lazy::ensure_path(&path, "worker_memory_grants").unwrap(),
        LazyEnsured::Created
    );
    assert!(object_exists(&path, "table", "worker_memory_grants"));
    for index in [
        "worker_memory_grants_decision_attempt",
        "worker_memory_grants_node_state",
        "worker_memory_grants_run_node",
        "worker_memory_grants_sweep",
    ] {
        assert!(object_exists(&path, "index", index), "{index}");
    }
    {
        let conn = Connection::open(&path).unwrap();
        // Valid admitted grant with NULL decision_id.
        conn.execute(
            "INSERT INTO worker_memory_grants (
                grant_id, state, decision_id, reservation_id, run_id, session_id,
                seat, attempt_id, node_id, enrolled_at, node_generation, repo,
                policy_version, created_ms, deadline_ms
            ) VALUES (
                'wmg-1', 'admitted', NULL, NULL, 'run-1', NULL,
                'builder', 'builder:1', 'node-a', '2026-01-01T00:00:00+00:00',
                'gen-1', 'escoffier-labs/brigadestack', 1, 1000, 2000
            )",
            [],
        )
        .unwrap();
        // Multiple NULL decision_id rows with same attempt_id are allowed by partial unique index.
        conn.execute(
            "INSERT INTO worker_memory_grants (
                grant_id, state, decision_id, reservation_id, run_id, session_id,
                seat, attempt_id, node_id, enrolled_at, node_generation, repo,
                policy_version, created_ms, deadline_ms
            ) VALUES (
                'wmg-2', 'admitted', NULL, NULL, 'run-2', NULL,
                'builder', 'builder:1', 'node-a', '2026-01-01T00:00:00+00:00',
                'gen-1', 'escoffier-labs/brigadestack', 1, 1000, 2000
            )",
            [],
        )
        .unwrap();
        // Valid admitted grant with non-NULL decision_id.
        conn.execute(
            "INSERT INTO worker_memory_grants (
                grant_id, state, decision_id, reservation_id, run_id, session_id,
                seat, attempt_id, node_id, enrolled_at, node_generation, repo,
                policy_version, created_ms, deadline_ms
            ) VALUES (
                'wmg-3', 'admitted', 'dec-1', 'res-1', 'run-3', NULL,
                'builder', 'builder:1', 'node-a', '2026-01-01T00:00:00+00:00',
                'gen-1', 'escoffier-labs/brigadestack', 1, 1000, 2000
            )",
            [],
        )
        .unwrap();
        // Valid transition from admitted -> active -> revoked.
        conn.execute(
            "UPDATE worker_memory_grants
             SET state='active', grant_digest='deadbeef', issued_ms=1100, expires_ms=2000
             WHERE grant_id='wmg-1'",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE worker_memory_grants
             SET state='revoked', ended_ms=1500, ended_reason='attempt_completed', ended_by_class='node'
             WHERE grant_id='wmg-1'",
            [],
        )
        .unwrap();
        // Negative assertions covering every CHECK and UNIQUE constraint boundary.
        let invalid_statements = [
            // Duplicate non-NULL (decision_id, attempt_id) rejected by partial unique index.
            (
                "duplicate non-NULL (decision_id, attempt_id)",
                "INSERT INTO worker_memory_grants (
                    grant_id, state, decision_id, run_id, seat, attempt_id, node_id,
                    enrolled_at, node_generation, repo, policy_version, created_ms, deadline_ms
                ) VALUES (
                    'wmg-dup-dec', 'admitted', 'dec-1', 'run-99', 'builder', 'builder:1', 'node-b',
                    '2026-01-01T00:00:00+00:00', 'gen-1', 'escoffier-labs/brigadestack', 1, 1000, 2000
                )",
            ),
            // Duplicate (node_id, run_id, seat, attempt_id) rejected by UNIQUE constraint.
            (
                "duplicate (node_id, run_id, seat, attempt_id)",
                "INSERT INTO worker_memory_grants (
                    grant_id, state, run_id, seat, attempt_id, node_id,
                    enrolled_at, node_generation, repo, policy_version, created_ms, deadline_ms
                ) VALUES (
                    'wmg-dup-tuple', 'admitted', 'run-2', 'builder', 'builder:1', 'node-a',
                    '2026-01-01T00:00:00+00:00', 'gen-1', 'escoffier-labs/brigadestack', 1, 1000, 2000
                )",
            ),
            // Duplicate grant_digest rejected by UNIQUE constraint.
            (
                "duplicate grant_digest",
                "UPDATE worker_memory_grants
                 SET state='active', grant_digest='deadbeef', issued_ms=1100, expires_ms=2000
                 WHERE grant_id='wmg-2'",
            ),
            // Invalid state value.
            (
                "invalid state",
                "INSERT INTO worker_memory_grants (
                    grant_id, state, run_id, seat, attempt_id, node_id,
                    enrolled_at, node_generation, repo, policy_version, created_ms, deadline_ms
                ) VALUES (
                    'wmg-bad-state', 'pending', 'run-10', 'builder', 'builder:1', 'node-a',
                    '2026-01-01T00:00:00+00:00', 'gen-1', 'escoffier-labs/brigadestack', 1, 1000, 2000
                )",
            ),
            // deadline_ms < created_ms.
            (
                "deadline_ms < created_ms",
                "INSERT INTO worker_memory_grants (
                    grant_id, state, run_id, seat, attempt_id, node_id,
                    enrolled_at, node_generation, repo, policy_version, created_ms, deadline_ms
                ) VALUES (
                    'wmg-bad-deadline', 'admitted', 'run-11', 'builder', 'builder:1', 'node-a',
                    '2026-01-01T00:00:00+00:00', 'gen-1', 'escoffier-labs/brigadestack', 1, 2000, 1999
                )",
            ),
            // expires_ms > deadline_ms.
            (
                "expires_ms > deadline_ms",
                "UPDATE worker_memory_grants
                 SET state='active', grant_digest='cafebabe', issued_ms=1100, expires_ms=2001
                 WHERE grant_id='wmg-2'",
            ),
            // Active state requires grant_digest, issued_ms, expires_ms.
            (
                "active missing issued fields",
                "INSERT INTO worker_memory_grants (
                    grant_id, state, run_id, seat, attempt_id, node_id,
                    enrolled_at, node_generation, repo, policy_version, created_ms, deadline_ms
                ) VALUES (
                    'wmg-bad-active', 'active', 'run-12', 'builder', 'builder:1', 'node-a',
                    '2026-01-01T00:00:00+00:00', 'gen-1', 'escoffier-labs/brigadestack', 1, 1000, 2000
                )",
            ),
            // Admitted state rejects non-NULL issued/ended columns.
            (
                "admitted with issued_ms",
                "INSERT INTO worker_memory_grants (
                    grant_id, state, run_id, seat, attempt_id, node_id,
                    enrolled_at, node_generation, repo, policy_version, created_ms, deadline_ms,
                    issued_ms
                ) VALUES (
                    'wmg-bad-admitted-issued', 'admitted', 'run-13', 'builder', 'builder:1', 'node-a',
                    '2026-01-01T00:00:00+00:00', 'gen-1', 'escoffier-labs/brigadestack', 1, 1000, 2000,
                    1100
                )",
            ),
            (
                "admitted with ended_ms",
                "INSERT INTO worker_memory_grants (
                    grant_id, state, run_id, seat, attempt_id, node_id,
                    enrolled_at, node_generation, repo, policy_version, created_ms, deadline_ms,
                    ended_ms
                ) VALUES (
                    'wmg-bad-admitted-ended', 'admitted', 'run-14', 'builder', 'builder:1', 'node-a',
                    '2026-01-01T00:00:00+00:00', 'gen-1', 'escoffier-labs/brigadestack', 1, 1000, 2000,
                    1500
                )",
            ),
            // ended_ms must be > 0 (reject negative sign bit encoding and 0).
            (
                "ended_ms = -1",
                "UPDATE worker_memory_grants
                 SET state='revoked', ended_ms=-1, ended_reason='test', ended_by_class='admin'
                 WHERE grant_id='wmg-2'",
            ),
            (
                "ended_ms = 0",
                "UPDATE worker_memory_grants
                 SET state='revoked', ended_ms=0, ended_reason='test', ended_by_class='admin'
                 WHERE grant_id='wmg-2'",
            ),
            // Invalid ended_by_class.
            (
                "invalid ended_by_class",
                "UPDATE worker_memory_grants
                 SET state='revoked', ended_ms=1500, ended_reason='test', ended_by_class='worker'
                 WHERE grant_id='wmg-2'",
            ),
            // Revoked/expired rejects partially populated (grant_digest, issued_ms, expires_ms).
            (
                "revoked with partial issued fields",
                "UPDATE worker_memory_grants
                 SET state='revoked', grant_digest='partial1', issued_ms=1100, expires_ms=NULL,
                     ended_ms=1500, ended_reason='test', ended_by_class='admin'
                 WHERE grant_id='wmg-2'",
            ),
            (
                "expired with partial issued fields",
                "UPDATE worker_memory_grants
                 SET state='expired', grant_digest=NULL, issued_ms=1100, expires_ms=2000,
                     ended_ms=2000, ended_reason='ttl_expired', ended_by_class='sweep'
                 WHERE grant_id='wmg-2'",
            ),
        ];
        for (label, sql) in invalid_statements {
            assert!(
                conn.execute(sql, []).is_err(),
                "expected constraint failure for {label}"
            );
        }
        schema::check(&conn).unwrap();
        lazy::validate(&conn, "worker_memory_grants").unwrap();
    }
    // Python rollback: fleet_hub.init_db opens the Rust-created database with zero writes/DDL
    // and unchanged PRAGMA schema_version, and ensure_schema is idempotent on top of it.
    let status = Command::new("python3")
        .env(
            "PYTHONPATH",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../src"),
        )
        .args([
            "-c",
            r#"import re, sqlite3, sys
from brigade import fleet_hub, fleet_hub_worker_grants
path = sys.argv[1]
probe = sqlite3.connect(path)
before_schema = probe.execute('PRAGMA schema_version').fetchone()[0]
probe.close()
statements = []
real_connect = fleet_hub.sqlite3.connect
def traced_connect(*a, **kw):
    c = real_connect(*a, **kw)
    c.set_trace_callback(statements.append)
    return c
fleet_hub.sqlite3.connect = traced_connect
conn = fleet_hub.init_db(path)
fleet_hub.sqlite3.connect = real_connect
writes = [s for s in statements if re.match(r'\s*(CREATE|ALTER|DROP|BEGIN|INSERT|UPDATE|DELETE)\b', s, re.I)]
assert writes == [], writes
assert conn.execute('PRAGMA schema_version').fetchone()[0] == before_schema
conn.set_trace_callback(None)
fleet_hub_worker_grants.ensure_schema(conn)
assert conn.execute('PRAGMA schema_version').fetchone()[0] == before_schema
rows = conn.execute('SELECT grant_id, state FROM worker_memory_grants ORDER BY grant_id').fetchall()
assert rows == [('wmg-1', 'revoked'), ('wmg-2', 'admitted'), ('wmg-3', 'admitted')], rows
conn.close()
"#,
        ])
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success(), "python rollback parity check failed");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "subprocess entry for lazy_ensure_audit_records_writes_locks_and_route"]
fn lazy_audit_child() {
    let db = std::env::var_os("HUB_AUDIT_DB").unwrap();
    let outcome = lazy::ensure_path(std::path::Path::new(&db), "work_edges").unwrap();
    assert_eq!(outcome, LazyEnsured::Created);
}
