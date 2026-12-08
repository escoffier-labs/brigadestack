"""CPU, RAM, disk and diagnostics cards: freshness, scope, privacy and edge cases (synthetic fixtures)."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from brigade import fleet_hub
from brigade import fleet_machine_resources as resources
from brigade.fleet_machine_resources import FRESH, STALE, UNKNOWN

NOW = datetime(2026, 3, 1, 12, 0, 0, tzinfo=timezone.utc)
NODE_FRESH = "node-fresh"
NODE_STALE = "node-stale"
NODE_OTHER = "node-other"


def stamp(seconds_ago: float) -> str:
    return (NOW - timedelta(seconds=seconds_ago)).isoformat()


def seed(conn, node, *, seconds_ago=10, ttl=120, status="available", cpu=0.25, memory=0.5, swap=0.1, observed=None):
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO fleet_machine_telemetry (node_id, machine, observed_at, ttl_seconds, status, load, "
            "running, active_claims, usable_seats, credential_state, observed_id, updated_at, memory_pressure, "
            "swap_pressure) VALUES (?, 'private-machine-name', ?, ?, ?, ?, ?, ?, ?, 'ok', 'obs-private', ?, ?, ?)",
            (
                node,
                observed if observed is not None else stamp(seconds_ago),
                ttl,
                status,
                cpu,
                '{"session_ids": ["private-session"], "run_ids": ["private-run"]}',
                '["private/claim"]',
                '["private-seat"]',
                stamp(0),
                memory,
                swap,
            ),
        )


@pytest.fixture()
def conn(tmp_path):
    connection = fleet_hub.init_db(tmp_path / "hub.db")
    yield connection
    connection.close()


def classify(**overrides):
    base = dict(observed_at=stamp(10), ttl_seconds=120, status="available", cpu=0.25, memory=0.5, swap=0.1)
    base.update(overrides)
    return resources.classify(
        base["observed_at"], base["ttl_seconds"], base["status"], base["cpu"], base["memory"], base["swap"], now=NOW
    )


def test_fresh_snapshot_keeps_its_numbers_and_age():
    reading = classify()
    assert reading.state == FRESH
    assert (reading.cpu, reading.memory, reading.swap) == (0.25, 0.5, 0.1)
    assert reading.age_seconds == 10
    assert reading.ttl_seconds == 120
    assert not reading.gaps


def test_a_real_zero_is_shown_as_zero_but_a_missing_value_is_not():
    zero = classify(cpu=0.0, memory=0.0, swap=0.0)
    html = resources.render_panel(zero)
    assert zero.state == FRESH and zero.cpu == 0.0
    cpu = html.split('data-metric="cpu"')[1].split("</div>")[0]
    assert html.count(f"<b>{resources.ZERO_CPU_LABEL}</b>") == 1 and html.count("<b>0% unavailable</b>") == 1
    assert "<b>0%</b>" not in html and "<progress" not in cpu  # a 0 is kept but never drawn as a measured meter

    missing = classify(cpu=None, memory=None, swap=None)
    html = resources.render_panel(missing)
    assert missing.cpu is None and missing.gaps == {
        "cpu": "not reported",
        "memory": "not reported",
        "swap": "not reported",
    }
    assert "0%" not in html
    assert html.count("<b>No reading</b>") == 2  # CPU and RAM, never 0%


def test_ttl_boundary_and_stale_withholds_numbers():
    assert classify(observed_at=stamp(119.9)).state == FRESH
    stale = classify(observed_at=stamp(120))
    assert stale.state == STALE
    assert stale.cpu is stale.memory is stale.swap is None
    html = resources.render_panel(stale)
    assert "25%" not in html and "50%" not in html
    assert "Withheld: last report 2m ago" in html
    assert "<b>Stale</b>" in html
    assert 'data-state="stale"' in html


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"observed_at": None}, "unreadable timestamp"),
        ({"observed_at": "yesterday"}, "unreadable timestamp"),
        ({"observed_at": "2026-03-01T11:59:50"}, "unreadable timestamp"),  # no timezone
        ({"observed_at": stamp(-301)}, "timestamp ahead of the Hub clock"),
        ({"ttl_seconds": 0}, "invalid TTL"),
        ({"ttl_seconds": True}, "invalid TTL"),
        ({"ttl_seconds": "120"}, "invalid TTL"),
        ({"ttl_seconds": 86401}, "invalid TTL"),
    ],
)
def test_unusable_timestamp_or_ttl_is_unknown_not_healthy(overrides, reason):
    reading = classify(**overrides)
    assert reading.state == UNKNOWN and reading.reason == reason
    assert reading.cpu is reading.memory is reading.swap is None
    html = resources.render_panel(reading)
    assert "<b>Unknown</b>" in html and reason[:1].upper() + reason[1:] in html
    assert "%" not in html.replace("0 to 100%", "")


def test_small_clock_skew_is_fresh_and_never_negative_age():
    reading = classify(observed_at=stamp(-299))
    assert reading.state == FRESH and reading.age_seconds == 0.0


@pytest.mark.parametrize("bad", [True, False, "0.5", float("nan"), float("inf"), -0.1, 1.01, [0.5], {"v": 1}])
def test_invalid_fractions_are_ignored_not_rendered(bad):
    reading = classify(cpu=bad, memory=bad, swap=bad)
    assert reading.state == FRESH
    assert reading.cpu is reading.memory is reading.swap is None
    assert set(reading.gaps) == {"cpu", "memory", "swap"}
    assert all(value == "invalid value ignored" for value in reading.gaps.values())
    assert "invalid value ignored" in resources.render_panel(reading)


def test_status_is_enumerated_and_escaped():
    assert classify(status="busy").status == "busy"
    hostile = classify(status="<img src=x onerror=alert(1)>")
    assert hostile.status == UNKNOWN
    assert "<img" not in resources.render_panel(hostile)


def test_disk_card_is_always_unavailable_even_with_full_telemetry():
    for reading in (classify(), classify(observed_at=stamp(999)), None):
        html = resources.render_panel(reading)
        card = html.split('data-metric="disk"')[1].split("</div>")[0]
        assert "Unavailable" in card and "No node reports disk space to the Hub." in card
        assert "<progress" not in card


def test_labels_do_not_call_pressure_or_load_usage():
    html = resources.render_panel(classify())
    assert "Reported CPU load" in html and "RAM unavailable to allocate" in html and "63%" not in html
    assert "not process use" in html
    assert "CPU usage" not in html and "RAM usage" not in html and "Memory used" not in html
    assert "Swap in use 10%" in html


def test_missing_row_renders_unknown_everywhere():
    html = resources.render_panel(None)
    assert html.count("<b>No reading</b>") == 2 and html.count("<b>Unknown</b>") == 1  # CPU, RAM, diagnostics
    assert "no telemetry snapshot" in html
    assert "<progress" not in html


def test_loader_classifies_fresh_stale_and_missing_nodes(conn):
    seed(conn, NODE_FRESH)
    seed(conn, NODE_STALE, seconds_ago=3600)
    loaded = resources.load_resources(conn, [NODE_FRESH, NODE_STALE, "node-absent"], now=NOW)
    assert set(loaded) == {NODE_FRESH, NODE_STALE}
    assert loaded[NODE_FRESH].state == FRESH and loaded[NODE_STALE].state == STALE
    counts = resources.summarize(loaded, [NODE_FRESH, NODE_STALE, "node-absent"])
    assert counts == {FRESH: 1, STALE: 1, UNKNOWN: 1}
    assert "1 fresh · 1 stale · 1 unknown of 3 machines shown" in resources.render_summary(counts)


def test_summary_counts_only_the_nodes_shown(conn):
    seed(conn, NODE_FRESH)
    seed(conn, NODE_OTHER, seconds_ago=3600)
    loaded = resources.load_resources(conn, [NODE_FRESH, NODE_OTHER], now=NOW)
    assert resources.summarize(loaded, [NODE_FRESH]) == {FRESH: 1, STALE: 0, UNKNOWN: 0}
    assert resources.summarize(loaded, []) == {FRESH: 0, STALE: 0, UNKNOWN: 0}
    assert resources.summarize(loaded, [NODE_FRESH, NODE_FRESH]) == {FRESH: 1, STALE: 0, UNKNOWN: 0}
    assert "of 1 machine shown" in resources.render_summary({FRESH: 1, STALE: 0, UNKNOWN: 0})


def test_loader_reads_only_the_requested_nodes_in_one_statement(conn):
    seed(conn, NODE_FRESH)
    seed(conn, NODE_OTHER, cpu=0.99)
    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    loaded = resources.load_resources(conn, [NODE_FRESH], now=NOW)
    conn.set_trace_callback(None)
    assert set(loaded) == {NODE_FRESH}
    selects = [s for s in statements if s.lstrip().upper().startswith("SELECT")]
    assert len(selects) == 1
    assert NODE_FRESH in selects[0] and NODE_OTHER not in selects[0]
    assert not [s for s in statements if s.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))]
    assert "99%" not in resources.render_panel(loaded.get(NODE_OTHER))


def test_loader_bounds_the_node_list_and_ignores_junk_ids(conn):
    ids = [f"node-{index:04d}" for index in range(resources.MAX_NODES + 25)]
    for node in ids:
        seed(conn, node)
    loaded = resources.load_resources(conn, [*ids, "", None, 7], now=NOW)  # type: ignore[list-item]
    assert len(loaded) == resources.MAX_NODES
    assert set(loaded) == set(sorted(ids)[: resources.MAX_NODES])
    assert resources.load_resources(conn, [], now=NOW) == {}
    assert resources.load_resources(conn, ["", None], now=NOW) == {}  # type: ignore[list-item]


def test_stored_garbage_values_classify_as_unknown_or_ignored():
    conn = sqlite3.connect(":memory:")
    with conn:
        conn.execute(
            "CREATE TABLE fleet_machine_telemetry (node_id TEXT, observed_at, ttl_seconds, status, load, memory_pressure, swap_pressure)"
        )
        conn.execute(
            "INSERT INTO fleet_machine_telemetry VALUES ('node-text', ?, 120, 'busy', 'high', 7, NULL)", (stamp(5),)
        )
        conn.execute(
            "INSERT INTO fleet_machine_telemetry VALUES ('node-ttl', ?, '120', 'busy', 0.1, 0.1, 0.1)", (stamp(5),)
        )
    loaded = resources.load_resources(conn, ["node-text", "node-ttl"], now=NOW)
    assert loaded["node-text"].state == FRESH and loaded["node-text"].cpu is None
    assert loaded["node-text"].gaps == {
        "cpu": "invalid value ignored",
        "memory": "invalid value ignored",
        "swap": "not reported",
    }
    assert loaded["node-ttl"].state == UNKNOWN and loaded["node-ttl"].reason == "invalid TTL"


def test_older_hub_schema_reads_as_unknown_instead_of_failing(tmp_path):
    old = sqlite3.connect(tmp_path / "old.db")
    assert resources.load_resources(old, [NODE_FRESH], now=NOW) == {}  # no table
    old.execute("CREATE TABLE fleet_machine_telemetry (node_id TEXT, observed_at TEXT)")
    assert resources.load_resources(old, [NODE_FRESH], now=NOW) == {}  # no value columns
    old.close()


def test_other_database_errors_propagate(tmp_path):
    closed = sqlite3.connect(tmp_path / "x.db")
    closed.close()
    with pytest.raises(sqlite3.ProgrammingError):
        resources.load_resources(closed, [NODE_FRESH], now=NOW)


def test_panel_and_loader_never_expose_identifying_diagnostics(conn):
    seed(conn, NODE_FRESH)
    loaded = resources.load_resources(conn, [NODE_FRESH], now=NOW)
    html = resources.render_panel(loaded[NODE_FRESH]) + resources.render_summary(
        resources.summarize(loaded, [NODE_FRESH])
    )
    for private in (
        "private-machine-name",
        "private-session",
        "private-run",
        "private/claim",
        "private-seat",
        "obs-private",
        NODE_FRESH,
    ):
        assert private not in html
    assert not any(
        hasattr(loaded[NODE_FRESH], name) for name in ("machine", "running", "active_claims", "credential_state")
    )


def test_panel_is_complete_for_a_busy_fresh_node():
    html = resources.render_panel(classify(status="busy", cpu=0.97, memory=0.88, swap=0.4))
    for expected in (
        "97%",
        "88% unavailable",
        "Swap in use 40%",
        "Node status: busy",
        "Observed 10s ago, TTL 120s",
        "<b>Fresh</b>",
    ):
        assert expected in html
    assert html.count('class="resource-card"') == 4
    assert html.count("<progress") == 2
    # The static source line is boilerplate: the Capacity search must not index it.
    assert 'class="resource-source" data-search-exclude' in html


def test_ram_percentage_says_unavailable_and_an_absent_reading_says_no_reading():
    shown = resources.render_panel(classify(memory=0.63))
    assert "<b>63% unavailable</b>" in shown and "not available to allocate" in shown
    missing = resources.render_panel(classify(memory=None))
    ram = missing.split('data-metric="memory"')[1].split("</div>")[0]
    assert "<b>No reading</b>" in ram and "not reported" in ram and "%" not in ram.split("<small>")[0]


@pytest.mark.parametrize("status", ["offline", "stale"])
def test_reconcile_withholds_a_fresh_snapshot_the_capacity_page_calls_not_current(status):
    fresh = classify()
    held = resources.reconcile(fresh, status=status, has_machine=True)
    assert held.state == STALE and held.cpu is held.memory is held.swap is None
    assert held.age_seconds == fresh.age_seconds and held.ttl_seconds == fresh.ttl_seconds
    html = resources.render_panel(held)
    assert "25%" not in html and "50%" not in html and f"Capacity status is {status}." in html


def test_reconcile_keeps_current_stale_and_unknown_snapshots_and_missing_machines():
    fresh, stale = classify(), classify(observed_at=stamp(999))
    assert resources.reconcile(fresh, status="working", has_machine=True) is fresh
    assert resources.reconcile(fresh, status="idle", has_machine=True) is fresh
    assert resources.reconcile(stale, status="stale", has_machine=True) is stale
    none = resources.reconcile(fresh, status="working", has_machine=False)
    assert none.state == UNKNOWN and none.cpu is None and "no telemetry record" in none.reason
    assert resources.reconcile(None, status="idle", has_machine=True).state == UNKNOWN


def _card(panel, metric):
    return panel.split(f'data-metric="{metric}"')[1].split("</div>")[0]


def test_reported_zero_cpu_is_labeled_as_idle_or_an_unavailable_fallback():
    panel = resources.render_panel(classify(cpu=0.0))
    cpu = _card(panel, "cpu")
    assert "<b>0% · may be idle or unavailable</b>" in cpu and 'data-tone="unknown"' in cpu
    assert resources.ZERO_CPU_LABEL == "0% · may be idle or unavailable"
    assert "may be an idle machine or a fallback when the node could not measure load" in cpu
    assert "the Hub cannot tell which" in cpu
    assert "<progress" not in cpu
    # A non-zero reading keeps its plain headline and meter, and carries no caveat.
    other = _card(resources.render_panel(classify(cpu=0.01)), "cpu")
    assert "<b>1%</b>" in other and "<progress" in other and "cannot tell" not in other


def test_a_genuine_idle_row_and_the_publisher_fallback_row_are_the_same_record(conn):
    # The publisher reports load 0.0 both for an idle host and when os.getloadavg() fails
    # (ops/fleet-telemetry/fleet-telemetry-publish `_load`). The Hub stores only load, memory and swap,
    # so nothing in a stored row tells the two apart and the panel renders them identically.
    seed(conn, "node-idle", cpu=0.0, memory=0.4, swap=0.0)
    seed(conn, "node-fallback", cpu=0.0, memory=0.4, swap=0.0)
    columns = "load, memory_pressure, swap_pressure, status, ttl_seconds"
    rows = [
        conn.execute(f"SELECT {columns} FROM fleet_machine_telemetry WHERE node_id=?", (n,)).fetchone()
        for n in ("node-idle", "node-fallback")
    ]
    assert tuple(rows[0]) == tuple(rows[1])
    loaded = resources.load_resources(conn, ["node-idle", "node-fallback"], now=NOW)
    assert loaded["node-idle"] == loaded["node-fallback"]
    assert resources.render_panel(loaded["node-idle"]) == resources.render_panel(loaded["node-fallback"])


def test_fresh_swap_is_shown_when_the_ram_reading_is_absent():
    # MemAvailable missing means no RAM figure, but swap comes from the same file and is independent.
    panel = resources.render_panel(classify(memory=None, swap=0.8))
    ram = _card(panel, "memory")
    assert "<b>No reading</b>" in ram and "RAM: not reported." in ram
    assert "Swap in use 80%." in ram and "<progress" not in ram
    # An absent swap reading says so instead of reading as 0%.
    none = _card(resources.render_panel(classify(memory=None, swap=None)), "memory")
    assert "Swap: not reported." in none and "0%" not in none


def test_stale_snapshot_withholds_swap_and_every_number():
    stale = classify(observed_at=stamp(500), ttl_seconds=120, cpu=0.9, memory=0.95, swap=0.8)
    assert stale.state == STALE
    panel = resources.render_panel(stale)
    assert "80%" not in panel and "90%" not in panel and "95%" not in panel and "Swap in use" not in panel
    assert "Withheld: last report" in _card(panel, "memory")


def test_diagnostics_fresh_means_snapshot_age_only():
    diagnostics = _card(resources.render_panel(classify()), "diagnostics")
    assert "<b>Fresh</b>" in diagnostics and "Fresh means the snapshot age is under its TTL." in diagnostics
    stale = _card(resources.render_panel(classify(observed_at=stamp(500), ttl_seconds=120)), "diagnostics")
    assert "Fresh means" not in stale
