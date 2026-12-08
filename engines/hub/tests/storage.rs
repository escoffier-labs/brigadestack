use brigade_hub::{read::ReaderPool, schema};
use rusqlite::Connection;
use std::{process::Command, time::Duration};

#[test]
fn python_lockstep_and_both_sqlite_builds() {
    let dir = std::env::temp_dir().join(format!("hub-schema-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let status = Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/schema/lockstep.py"))
        .arg(&dir)
        .status()
        .unwrap();
    assert!(status.success());
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy();
        if name.ends_with(".db") && !name.ends_with(".raw.db") {
            schema::check(&Connection::open(&path).unwrap())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
    for name in ["fresh.db", "status-before-active-index-removal.db"] {
        let conn = Connection::open(dir.join(name)).unwrap();
        assert!(
            schema::status_projection_ready(&brigade_hub::claims::ReadConnection(&conn)).unwrap(),
            "{name}: status projection should be ready"
        );
    }
    assert_projection_trigger_plans(&Connection::open(dir.join("fresh.db")).unwrap());
    let lazy = Connection::open(dir.join("lazy.db")).unwrap();
    // Python's lazy fixture exercises the current package. Add the future v51
    // shape here so the optional-object checks below cover every accepted table.
    lazy.execute_batch(include_str!("../schema/roster-compat-v51.sql"))
        .unwrap();
    let required: serde_json::Value = serde_json::from_str(schema::REQUIRED).unwrap();
    let legacy = Connection::open(dir.join("ci-before-local-gates.db")).unwrap();
    for event in ["insert", "update", "delete"] {
        legacy
            .execute_batch(&format!("DROP TRIGGER fleet_latest_status_{event}"))
            .unwrap();
    }
    legacy
        .execute_batch("DROP TABLE fleet_latest_status; DROP TABLE fleet_master_roster_revisions")
        .unwrap();
    for table in required["optional"]["tables"].as_object().unwrap().keys() {
        legacy.execute_batch("BEGIN").unwrap();
        let mut statements = lazy.prepare("SELECT sql FROM sqlite_schema WHERE tbl_name=? AND type IN ('table','index') AND sql IS NOT NULL ORDER BY type DESC").unwrap();
        for sql in statements
            .query_map([table], |row| row.get::<_, String>(0))
            .unwrap()
        {
            legacy.execute_batch(&sql.unwrap()).unwrap();
        }
        schema::check(&legacy).unwrap();
        legacy.execute_batch("ROLLBACK").unwrap();
    }
    for sql in required["optional"]["triggers"]
        .as_object()
        .unwrap()
        .values()
    {
        legacy.execute_batch("BEGIN").unwrap();
        legacy.execute_batch(sql.as_str().unwrap()).unwrap();
        schema::check(&legacy).unwrap();
        legacy.execute_batch("ROLLBACK").unwrap();
    }
    drop(legacy);
    drop(lazy);
    for name in ["fresh", "user-version-22", "user-version-34"] {
        if name != "fresh" {
            let raw = Connection::open(dir.join(format!("{name}.raw.db"))).unwrap();
            assert_eq!(
                raw.query_row("PRAGMA quick_check", [], |r| r.get::<_, String>(0))
                    .unwrap(),
                "ok"
            );
        }
        let path = dir.join(format!("{name}.db"));
        let conn = Connection::open(&path).unwrap();
        schema::check(&conn).unwrap();
        conn.execute_batch("DROP TRIGGER fleet_questions_reply")
            .unwrap();
        assert!(schema::check(&conn).is_err());
    }
    let conn = Connection::open(dir.join("lazy.db")).unwrap();
    schema::check(&conn).unwrap();
    let required: serde_json::Value = serde_json::from_str(schema::REQUIRED).unwrap();
    for (table, structure) in required["optional"]["tables"].as_object().unwrap() {
        // Every optional table is present in the test database.
        conn.execute_batch(&format!(
            "BEGIN; ALTER TABLE {table} ADD COLUMN unexpected TEXT"
        ))
        .unwrap();
        assert!(schema::check(&conn).is_err(), "accepted altered {table}");
        conn.execute_batch("ROLLBACK").unwrap();
        for (index, value) in structure["indexes"].as_object().unwrap() {
            if value["origin"] == "c" {
                conn.execute_batch(&format!("BEGIN; DROP INDEX {index}"))
                    .unwrap();
                if table == "fleet_latest_status" {
                    schema::check(&conn).unwrap();
                    assert!(
                        !schema::status_projection_ready(&brigade_hub::claims::ReadConnection(
                            &conn
                        ))
                        .unwrap()
                    );
                } else {
                    assert!(schema::check(&conn).is_err(), "accepted missing {index}");
                }
                conn.execute_batch("ROLLBACK").unwrap();
            }
        }
    }
    for trigger in required["optional"]["triggers"].as_object().unwrap().keys() {
        conn.execute_batch(&format!("BEGIN; DROP TRIGGER {trigger}; CREATE TRIGGER {trigger} BEFORE INSERT ON events BEGIN SELECT 1; END")).unwrap();
        assert!(schema::check(&conn).is_err(), "accepted changed {trigger}");
        conn.execute_batch("ROLLBACK").unwrap();
    }
    conn.execute_batch("CREATE TABLE unknown_feature (value TEXT)")
        .unwrap();
    assert!(schema::check(&conn).is_err());
    drop(conn);
    std::fs::remove_dir_all(dir).unwrap();
}

fn assert_projection_trigger_plans(conn: &Connection) {
    conn.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_TRIGGER_EQP,
        true,
    )
    .unwrap();
    for (label, sql, winner_searches) in [
        (
            "insert",
            "INSERT OR IGNORE INTO events(node_id, run_id, sequence, digest, state, ts, received_at)
             VALUES ('sample', 'run', 1, 'digest', 'run.created', '2026-01-01', '2026-01-01')",
            0,
        ),
        (
            "update",
            "UPDATE events SET received_at='2026-01-02'
             WHERE (node_id,run_id,sequence,digest)=('sample','run',1,'digest')",
            1,
        ),
        (
            "delete",
            "DELETE FROM events WHERE (node_id,run_id,sequence,digest)=('sample','run',1,'digest')",
            1,
        ),
    ] {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let plan: Vec<_> = stmt
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        println!("{label}: {}", plan.join(" | "));
        assert!(
            plan.iter().all(|step| step.starts_with("-- TRIGGER") || step.starts_with("SEARCH ")),
            "{label} planned a scan or sort: {plan:?}",
        );
        assert!(plan.iter().any(|step| step.contains("scope_key=? AND run_id=?")));
        assert_eq!(
            plan.iter().filter(|step| step.contains("SEARCH events USING INDEX events_status_winner")).count(),
            winner_searches,
            "{label}: {plan:?}",
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reader_interrupts_expensive_sql_and_recovers_slot() {
    let path = std::env::temp_dir().join(format!("hub-read-{}.db", std::process::id()));
    Connection::open(&path).unwrap();
    let pool = std::sync::Arc::new(
        ReaderPool::open_unchecked(&path, 2, 4, Duration::from_millis(500)).unwrap(),
    );
    let (started, starting) = std::sync::mpsc::channel();
    let p = pool.clone();
    let slow = tokio::spawn(async move {
        p.submit(move |c| {
        started.send(()).unwrap();
        c.query_row("WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<100000000) SELECT sum(x) FROM n", [], |r|r.get::<_,i64>(0))
    }).await
    });
    starting.recv_timeout(Duration::from_secs(2)).unwrap();
    let fast = tokio::time::timeout(
        Duration::from_millis(250),
        pool.submit(|c| c.query_row("SELECT 42", [], |r| r.get::<_, i64>(0))),
    )
    .await
    .unwrap();
    assert_eq!(fast.unwrap(), 42);
    assert!(!slow.is_finished(), "fast reader waited for slow reader");
    assert!(slow.await.unwrap().is_err());
    assert_eq!(
        pool.submit(|c| c.query_row("SELECT 7", [], |r| r.get::<_, i64>(0)))
            .await
            .unwrap(),
        7
    );
    drop(pool);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cpu_queue_is_bounded_and_worker_recovers() {
    use brigade_hub::read::CpuPool;
    use std::sync::{Arc, mpsc};
    let pool = Arc::new(CpuPool::new(1, 1));
    let (started, starting) = mpsc::channel();
    let (release, waiting) = mpsc::channel();
    let p = pool.clone();
    let first = tokio::spawn(async move {
        p.submit(move || {
            started.send(()).unwrap();
            waiting.recv().unwrap();
            1
        })
        .await
    });
    starting.recv_timeout(Duration::from_secs(2)).unwrap();
    let second = pool.submit(|| 2);
    tokio::pin!(second);
    tokio::select! { biased; result=&mut second => panic!("queued job ran early: {result:?}"), _=tokio::task::yield_now()=>{} }
    assert_eq!(pool.submit(|| 3).await, Err("cpu-queue-full"));
    release.send(()).unwrap();
    assert_eq!(first.await.unwrap(), Ok(1));
    assert_eq!(second.await, Ok(2));
}
