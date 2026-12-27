from __future__ import annotations

import random
from contextlib import closing
from types import SimpleNamespace

import pytest

from brigade import fleet_hub, fleet_hub_api_http, fleet_hub_events, fleet_hub_status


def _event(node: str, run: str, sequence: int, digest: str, *, harness: str | None = None) -> dict:
    return {
        "node_id": node,
        "run_id": run,
        "state": "run.started",
        "ts": "2099-01-01T00:00:00Z",
        "sequence": sequence,
        "digest": digest,
        "harness": harness,
    }


def _assert_projection(conn):
    projected = conn.execute(
        "SELECT node_id,run_id,sequence,digest,received_at FROM fleet_latest_status ORDER BY node_id,run_id,digest"
    ).fetchall()
    ranked = conn.execute(
        "SELECT node_id,run_id,sequence,digest,received_at FROM ("
        "SELECT e.*,ROW_NUMBER() OVER ("
        "PARTITION BY CASE WHEN harness = 'grokbot' THEN 'grokbot' ELSE 'node:' || node_id END,run_id "
        "ORDER BY sequence DESC,received_at DESC,digest DESC) rn FROM events e"
        ") WHERE rn=1 ORDER BY node_id,run_id,digest"
    ).fetchall()
    assert projected == ranked


@pytest.mark.parametrize("seed", range(10))
def test_projection_matches_ranked_event_histories(tmp_path, seed):
    with closing(fleet_hub.init_db(tmp_path / "hub.db")) as conn:
        rng = random.Random(seed)
        for index in range(160):
            node = f"node-{rng.randrange(5)}"
            run = f"run-{rng.randrange(12)}"
            sequence = rng.randrange(8)
            harness = rng.choice([None, "claude", "grokbot"])
            receipt = f"2026-01-01T00:00:0{rng.randrange(3)}+00:00"
            conn.execute(
                "INSERT INTO events (node_id, run_id, sequence, digest, harness, ts, state, received_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'run.started', ?)",
                (node, run, sequence, f"digest-{index:03d}", harness, receipt, receipt),
            )
        conn.commit()
        _assert_projection(conn)

        conn.execute("UPDATE events SET harness = 'grokbot', received_at = '2026-01-02' WHERE sequence = 4")
        _assert_projection(conn)
        conn.execute("DELETE FROM events WHERE sequence >= 6")
        _assert_projection(conn)
        conn.rollback()
        _assert_projection(conn)


def test_status_projection_indexes_do_not_compute_dates(tmp_path):
    import json
    import re
    from pathlib import Path

    required_path = Path(__file__).resolve().parents[1] / "engines/hub/schema/required.json"
    required = json.loads(required_path.read_text(encoding="utf-8"))
    # The legacy rollout variant describes an existing index, not one we create.
    declared = required["optional"]["tables"]["fleet_latest_status"]["indexes"]
    ddl = {f"required.json: {name}": index["sql"] for name, index in declared.items()}
    ddl["required.json: events_status_winner"] = required["tables"]["events"]["indexes"]["events_status_winner"]["sql"]
    with closing(fleet_hub.init_db(tmp_path / "hub.db")) as conn:
        ddl.update(
            conn.execute(
                "SELECT name, sql FROM sqlite_schema WHERE type = 'index' AND sql IS NOT NULL "
                "AND (tbl_name = 'fleet_latest_status' OR name = 'events_status_winner')"
            )
        )
    date_function = re.compile(r"\b(?:date|time|datetime|julianday|unixepoch|strftime|timediff)\s*\(", re.IGNORECASE)
    assert [name for name, sql in ddl.items() if date_function.search(sql)] == []


@pytest.mark.parametrize(
    ("cutoff", "expected"),
    [
        ("47.500000", {"late-offset", "at-cutoff-z", "next-second-z"}),
        ("47", {"late-offset", "whole-offset", "early-offset", "early-z", "whole-z", "at-cutoff-z", "next-second-z"}),
    ],
)
def test_limited_active_status_preserves_receipt_cutoff(tmp_path, cutoff, expected):
    from datetime import datetime

    receipts = {
        "late-offset": "10:53:47.999563+00:00",
        "whole-offset": "10:53:47+00:00",
        "early-offset": "10:53:47.000001+00:00",
        "old-z": "10:52:00.000000Z",
        "early-z": "10:53:47.000001Z",
        "whole-z": "10:53:47Z",
        "at-cutoff-z": "10:53:47.500000Z",
        "next-second-z": "10:53:48Z",
    }
    rows = [(run, f"2026-12-04T{stamp}") for run, stamp in receipts.items()]
    rows.append(("special", "now"))
    with closing(fleet_hub.init_db(tmp_path / "hub.db")) as conn:
        conn.executemany(
            "INSERT INTO events (node_id, run_id, sequence, digest, state, ts, received_at) "
            "VALUES ('node-a', ?, 1, 'digest', 'run.started', '2026-12-04T10:53:47Z', ?)",
            rows,
        )
        now = datetime.fromisoformat(f"2026-12-04T10:53:{cutoff}+00:00")
        result = fleet_hub_status.latest_status(conn, limit=20, now=now, active_ttl_seconds=0)
        assert {row["run_id"] for row in result} == expected


def test_init_drops_legacy_active_index_without_changing_version(tmp_path):
    path = tmp_path / "hub.db"
    with closing(fleet_hub.init_db(path)) as conn:
        fleet_hub.store_events(conn, _event("node-a", "run-a", 1, "digest-a"))
        conn.execute(
            "CREATE INDEX IF NOT EXISTS fleet_latest_status_active ON fleet_latest_status "
            "(CASE WHEN lower(trim(received_at)) NOT IN ('now', 'subsec', 'subsecond') THEN julianday(received_at) END)"
        )
        version = conn.execute("PRAGMA user_version").fetchone()
    for _ in range(2):
        with closing(fleet_hub.init_db(path)) as conn:
            assert (
                conn.execute("SELECT 1 FROM sqlite_schema WHERE name = 'fleet_latest_status_active'").fetchone() is None
            )
            assert conn.execute("PRAGMA user_version").fetchone() == version
            _assert_projection(conn)


def test_current_schema_database_backfills_projection(tmp_path):
    path = tmp_path / "hub.db"
    conn = fleet_hub.init_db(path)
    fleet_hub.store_events(conn, _event("node-a", "run-a", 1, "digest-a"))
    for event in ("insert", "update", "delete"):
        conn.execute(f"DROP TRIGGER fleet_latest_status_{event}")
    conn.execute("DROP TABLE fleet_latest_status")
    conn.commit()
    conn.close()

    repaired = fleet_hub.init_db(path)
    try:
        assert repaired.execute("SELECT node_id,run_id,sequence,digest FROM fleet_latest_status").fetchall() == [
            ("node-a", "run-a", 1, "digest-a")
        ]
        assert repaired.execute("PRAGMA user_version").fetchone() == (fleet_hub.SCHEMA_VERSION,)
    finally:
        repaired.close()


@pytest.mark.parametrize("progress_opcodes", [1, 100_000])
def test_python_read_budget_fails_closed(tmp_path, monkeypatch, progress_opcodes):
    path = tmp_path / "hub.db"
    with closing(fleet_hub.init_db(path)) as conn:
        fleet_hub.store_events(conn, _event("node-a", "run-a", 1, "digest-a"))

    replies = []

    class Request:
        def _bearer(self):
            return "fake-token"

        def _caller(self, _conn):
            return True, None

        def _send_json(self, status, payload):
            replies.append((status, payload))

    hub = SimpleNamespace(
        open_db=fleet_hub.open_db,
        db_path=path,
        token="fake-token",
        deck=SimpleNamespace(stale_history_after_seconds=60),
    )
    ticks = iter((0.0, 3.0, 3.0, 3.0))
    monkeypatch.setattr(fleet_hub_api_http, "time", SimpleNamespace(monotonic=lambda: next(ticks, 3.0)))
    monkeypatch.setattr(fleet_hub_api_http, "READ_PROGRESS_OPCODES", progress_opcodes)

    fleet_hub_api_http.serve_get(Request(), hub, "/status", "")

    assert replies == [(503, {"error": "hub busy", "reason": "reader-timeout"})]


def test_initialized_status_read_uses_projection_not_window_ranking(tmp_path):
    conn = fleet_hub.init_db(tmp_path / "hub.db")
    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    try:
        assert fleet_hub_status.latest_status(conn, include_all=True) == []
    finally:
        conn.set_trace_callback(None)
        conn.close()
    assert any("fleet_latest_status" in statement for statement in statements)
    assert not any("ROW_NUMBER" in statement for statement in statements)


def test_repair_rebuilds_a_projection_after_a_missing_trigger(tmp_path):
    path = tmp_path / "hub.db"
    with closing(fleet_hub.init_db(path)) as conn:
        fleet_hub.store_events(conn, _event("node-a", "run-a", 1, "digest-a"))
        conn.execute("DROP TRIGGER fleet_latest_status_delete")
        conn.execute("DELETE FROM events")
        conn.commit()
    with closing(fleet_hub.init_db(path)) as conn:
        assert fleet_hub_status.latest_status(conn, include_all=True) == []
        _assert_projection(conn)


@pytest.mark.parametrize("projected", [False, True])
def test_board_window_is_applied_after_ranking(tmp_path, projected):
    with closing(fleet_hub.init_db(tmp_path / "hub.db")) as conn:
        conn.executemany(
            "INSERT INTO events (node_id, run_id, sequence, digest, state, ts, received_at) "
            "VALUES ('node-a', 'run-a', ?, ?, 'run.started', ?, ?)",
            [(2, "winner", "2026-01-01", "2026-01-01"), (1, "late", "2026-01-01", "2026-01-03")],
        )
        sql = fleet_hub_status.board_latest_sql(windowed=True, projected=projected)
        assert conn.execute(sql, ("2026-01-02", 10, 0)).fetchall() == []
        if projected:
            plan = conn.execute("EXPLAIN QUERY PLAN " + sql, ("2026-01-02", 10, 0)).fetchall()
            assert any("SEARCH fleet_latest_status USING INDEX fleet_latest_status_received" in row[3] for row in plan)


def test_rust_first_upgrade_and_rollback_preserve_the_previous_contract(tmp_path):
    import hashlib
    import json
    import runpy
    import sqlite3
    from pathlib import Path

    schema = Path(__file__).resolve().parents[1] / "engines/hub/schema"
    snapshot = runpy.run_path(str(schema / "lockstep.py"))["snapshot"]
    drop = (schema / "drop-status-projection.sql").read_text(encoding="utf-8")
    pre_rex = (schema / "upgrade-fixtures/schema-51-before-rex.sql").read_text(encoding="utf-8")
    # Fresh v51 snapshot from c41ddb361, checked against its Rust required.json.
    previous = "8a787ca7102244b2f6a406f2f8912f777aa2950143b2435800c577c99c573159"

    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript(pre_rex)
        reference.executescript(drop)
        encoded = json.dumps(snapshot(reference), sort_keys=True, separators=(",", ":")).encode()
        assert hashlib.sha256(encoded).hexdigest() == previous
        # Rolling back the projection preserves the Rex column and the roster table.
        reference.execute("ALTER TABLE interactive_sessions ADD COLUMN rex_metadata_json TEXT")
        reference.executescript((schema / "roster-compat-v51.sql").read_text(encoding="utf-8"))
        # Each event delivery's own webhook message id, added at v51 after this fixture (#3752).
        reference.execute(fleet_hub_events.MESSAGE_ID_COLUMN_DDL)
        expected_without_projection = snapshot(reference)

    path = tmp_path / "hub.db"
    with closing(fleet_hub.init_db(path)) as conn:
        conn.executescript(drop)
        assert snapshot(conn) == expected_without_projection
        fleet_hub.store_events(conn, _event("node-a", "run-a", 1, "before-upgrade"))

    with closing(fleet_hub.init_db(path)) as conn:
        _assert_projection(conn)
        fleet_hub.store_events(conn, _event("node-a", "run-a", 2, "after-upgrade"))
        conn.executescript(drop)
        conn.executescript(drop)
        assert snapshot(conn) == expected_without_projection
        assert conn.execute("SELECT digest FROM events ORDER BY sequence").fetchall() == [
            ("before-upgrade",),
            ("after-upgrade",),
        ]


def test_missing_insert_trigger_falls_back_then_backfills(tmp_path):
    path = tmp_path / "hub.db"
    with closing(fleet_hub.init_db(path)) as conn:
        fleet_hub.store_events(conn, _event("node-a", "run-a", 1, "original"))
        conn.execute("DROP TRIGGER fleet_latest_status_insert")
        fleet_hub.store_events(conn, _event("node-a", "run-a", 2, "missed"))
        assert conn.execute("SELECT digest FROM fleet_latest_status").fetchone() == ("original",)
        statements = []
        conn.set_trace_callback(statements.append)
        assert [r["digest"] for r in fleet_hub_status.latest_status(conn, include_all=True)] == ["missed"]
        assert any("ROW_NUMBER" in sql for sql in statements)
    with closing(fleet_hub.init_db(path)) as conn:
        _assert_projection(conn)
        assert conn.execute("SELECT digest FROM fleet_latest_status").fetchone() == ("missed",)
        fleet_hub.store_events(conn, _event("node-a", "run-a", 3, "new"))
        _assert_projection(conn)


def _sqlite_work(conn, operation):
    calls = 0

    def progress():
        nonlocal calls
        calls += 1
        return 0

    conn.set_progress_handler(progress, 100)
    try:
        operation()
    finally:
        conn.set_progress_handler(None, 0)
    return calls


def test_retention_delete_scales_with_tied_events(tmp_path):
    def prune(size):
        with closing(fleet_hub.init_db(tmp_path / f"hub-{size}.db")) as conn:
            # Equal receipt and sequence. Descending digest insertion visits
            # each successive winner in receipt-index order during DELETE.
            conn.executemany(
                "INSERT INTO events (node_id, run_id, sequence, digest, state, ts, received_at) "
                "VALUES ('node-a', 'run-a', 1, ?, 'run.started', '2026-01-01', '2026-01-01')",
                ((f"{i:05}",) for i in reversed(range(size))),
            )
            work = _sqlite_work(conn, lambda: conn.execute("DELETE FROM events WHERE received_at < ?", ("2026-01-02",)))
            _assert_projection(conn)
            assert conn.execute("SELECT count(*) FROM events").fetchone() == (0,)
            return work

    assert 0 < prune(9000) <= 4 * prune(3000)


def test_active_status_work_does_not_scale_with_old_winners(tmp_path):
    from datetime import datetime, timezone

    with closing(fleet_hub.init_db(tmp_path / "hub.db")) as conn:
        now = datetime(2026, 1, 1, 1, tzinfo=timezone.utc)

        def read_empty_page():
            assert fleet_hub_status.latest_status(conn, limit=101, now=now) == []

        def seed(start, end):
            conn.executemany(
                "INSERT INTO events (node_id, run_id, sequence, digest, state, ts, received_at) "
                "VALUES ('node-a', ?, 1, 'digest', 'run.started', '2026-01-01', '2026-01-01')",
                ((str(i),) for i in range(start, end)),
            )
            conn.commit()

        seed(0, 100)
        baseline = _sqlite_work(conn, read_empty_page)
        seed(100, 100_000)
        assert _sqlite_work(conn, read_empty_page) <= max(4, 2 * baseline)


def test_repair_replaces_stale_insert_trigger_and_backfills(tmp_path):
    path = tmp_path / "hub.db"
    with closing(fleet_hub.init_db(path)) as conn:
        fleet_hub.store_events(conn, _event("node-a", "run-a", 1, "original"))
        conn.execute("DROP TRIGGER fleet_latest_status_insert")
        conn.execute("CREATE TRIGGER fleet_latest_status_insert AFTER INSERT ON events BEGIN SELECT 1; END")
        fleet_hub.store_events(conn, _event("node-a", "run-a", 2, "missed"))
    with closing(fleet_hub.init_db(path)) as conn:
        assert conn.execute("SELECT digest FROM fleet_latest_status").fetchone() == ("missed",)
        fleet_hub.store_events(conn, _event("node-a", "run-a", 3, "new"))
        _assert_projection(conn)


def test_losing_insert_only_changes_the_event_journal(tmp_path):
    with closing(fleet_hub.init_db(tmp_path / "hub.db")) as conn:
        fleet_hub.store_events(conn, _event("node-a", "run-a", 2, "winner"))
        before = conn.total_changes
        fleet_hub.store_events(conn, _event("node-a", "run-a", 1, "loser"))
        assert conn.total_changes - before == 1
        _assert_projection(conn)
