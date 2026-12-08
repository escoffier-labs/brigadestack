"""Capacity Machines keeps CPU, placement session load, sessions and managed runs apart."""

from __future__ import annotations

import json
import re
import threading
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from brigade import fleet_admin_explorer as explorer
from brigade import fleet_admin_pages as pages
from brigade import fleet_deck_overview as overview
from brigade import fleet_deck_pages_http as http
from brigade import fleet_hub, fleet_hub_policy, fleet_hub_routing, fleet_hub_sessions
from brigade.fleet_t3_unknown import T3_UNKNOWN_LABELS
from tests.test_fleet_dashboard import _bearer, _request
from tests.test_fleet_routing import (
    NODE_CLOUD,
    NODE_LINUX,
    NODE_LINUX_2,
    CONTROLLER,
    NODE_WINDOWS,
    _document,
    _observe,
    _t3_health,
)
from tests.test_fleet_deck_overview import NODE_A, NODE_B, NODE_C, NOW, _machine, _plane, _station, _stamp, _view

NODE_IDLE = "44444444-4444-4444-8444-444444444444"


def _fixture():
    """linux-a: CPU 42%, placement 110%, 18 sessions, no managed runs, 10 configured slots."""
    stations = (
        replace(_station(NODE_A, "linux-a", 10), sessions=18),
        _station(NODE_B, "linux-stale", 8),
        _station(NODE_C, "linux-unknown", 4),
        _station(NODE_IDLE, "linux-idle", 6),
    )
    machines = (
        _machine("linux-a", NODE_A, load="0.42"),
        _machine(
            "linux-stale",
            NODE_B,
            state="unknown",
            last_observed_at=_stamp(7200),
            available_slots="unknown",
            unused_reason="stale-telemetry",
            load="0.91",
        ),
        _machine("linux-unknown", NODE_C, load="unknown"),
        _machine("linux-idle", NODE_IDLE, load="0.03"),
    )
    view = _view(stations, plane=_plane(machines))
    return replace(view, machine_pressure={NODE_A: (None, 1.10), NODE_B: (None, 0.95), NODE_IDLE: (None, 0.0)})


def _capacity(selected: str) -> str:
    return http.render(
        "/deck/capacity",
        _fixture(),
        NOW,
        nonce="n",
        worklore_enabled=False,
        extras=http.AdminExtras(),
        board_options=None,
        query=f"selected={selected}",
    )


def _row(page: str, label: str) -> str:
    """The list row for one machine, as text."""
    start = page.index(f'<strong title="{label}">')
    return re.sub(r"<[^>]+>", " | ", page[start : page.index("</a>", start)])


def _bars(page: str, label: str) -> list[str]:
    start = page.index(f'<strong title="{label}">')
    return re.findall(r"<progress[^>]*>", page[start : page.index("</a>", start)])


def test_overview_and_capacity_report_the_same_cpu_and_placement_load():
    view = _fixture()
    home = overview.render_overview(view, NOW, worklore_enabled=False)
    capacity = _capacity(NODE_A)

    # Overview: its existing busy reason names the placement signal. CPU 42% is below the busy threshold.
    assert "Busy because: placement session load 110% of policy concurrency 10" in home
    assert "reported CPU load 42%" not in home
    # Capacity: separate named signals on both the list row and the selected machine.
    for page_text in (_row(capacity, "linux-a"), capacity):
        assert "Reported CPU load: 42%" in page_text or "Reported CPU load</dt><dd>42%" in page_text
    assert "Placement session load</dt><dd>110% of policy concurrency 10 (at or over)</dd>" in capacity
    assert "Agent sessions</dt><dd>18</dd>" in capacity
    assert "Managed runs</dt><dd>0 of 10 configured slots</dd>" in capacity
    assert "Configured slots</dt><dd>10</dd>" in capacity
    assert "<dt>Load</dt>" not in capacity


def test_configured_slots_no_longer_render_a_full_idle_bar():
    capacity = _capacity(NODE_A)
    assert "capacity-bar" not in capacity and 'aria-label="Configured slots"' not in capacity
    bars = _bars(capacity, "linux-a")
    assert 'value="42" max="100" aria-label="Reported CPU load 42%"' in bars[0]
    # 110% saturates the track but says so in text, in the label and with the warning class.
    assert 'class="load-bar load-bar--high" value="100" max="100" aria-label="Placement session load 110%"' in bars[1]
    assert 'value="0" max="10" aria-label="Managed runs"' in bars[2]
    assert len(bars) == 3


def test_stale_telemetry_is_unknown_not_a_last_known_reading():
    capacity = _capacity(NODE_B)
    row = _row(capacity, "linux-stale")
    assert "Reported CPU load: not current (stale telemetry)" in re.sub(r"\s*\|\s*", "", row)
    assert "91%" not in capacity and "95%" not in capacity
    assert "Reported CPU load</dt><dd>not current (stale telemetry)</dd>" in capacity
    assert "Placement session load</dt><dd>not current (stale telemetry)</dd>" in capacity
    assert _bars(capacity, "linux-stale") == ['<progress value="0" max="8" aria-label="Managed runs">']


def test_unknown_readings_stay_unknown_and_idle_machine_shows_real_low_load():
    unknown = _capacity(NODE_C)
    assert "Reported CPU load</dt><dd>unknown</dd>" in unknown
    assert "Placement session load</dt><dd>unknown (no session count)</dd>" in unknown
    assert len(_bars(unknown, "linux-unknown")) == 1  # Managed runs only: nothing measured, nothing drawn.

    idle = _capacity(NODE_IDLE)
    assert "Reported CPU load</dt><dd>3%</dd>" in idle
    assert "Placement session load</dt><dd>0% of policy concurrency 10</dd>" in idle
    assert "load-bar--high" not in _row(idle, "linux-idle") and "<dt>Load</dt>" not in idle


def test_session_observer_gap_reads_unknown_not_zero_sessions():
    view = _fixture()
    reason = next(iter(T3_UNKNOWN_LABELS))
    machines = tuple(
        replace(m, unused_reason=reason) if m.node_id == NODE_IDLE else m for m in view.control_plane.machines
    )
    view = replace(view, control_plane=replace(view.control_plane, machines=machines))
    page = pages.render_capacity(view, NOW, nonce="n", worklore_enabled=False, query=f"selected={NODE_IDLE}")
    assert "Agent sessions</dt><dd>unknown (session observer not reporting)</dd>" in page


# --- Paired authenticated GETs against a seeded Hub ---------------------------------------------------
# The Deck view, including machine_pressure and the session observers, comes from the live projection.

TOKEN = "test-token-12345"
NODE_OBSERVER_STALE = "66666666-6666-4666-8666-666666666666"
NODE_NO_MACHINE = "77777777-7777-4777-8777-777777777777"
STALE_OBSERVER_AGE = 3600


def _session(conn, node: str, session_id: str, harness: str) -> None:
    status, payload = fleet_hub_sessions.handle_session(
        conn,
        {
            "action": "upsert",
            "node_id": node,
            "harness": harness,
            "session_id": session_id,
            "repo_identity": "github.com/example/project",
            "identity_scope": "fleet",
            "repo_label": "project",
            "checkout_path": "/repos/project",
            "branch": "main",
            "dirty_paths": [],
            "dirty_truncated": False,
            "ttl_seconds": 900,
        },
        caller_node=None,
    )
    assert status == 200, payload


@pytest.fixture()
def seeded_hub(tmp_path):
    yield from serve_seeded_hub(tmp_path)


def serve_seeded_hub(tmp_path, *, deck_slots: int = 10, weight: float = 0.5, observer_stale: bool = True):
    """A disposable Hub with the paired-read fixture seeded through its own write paths."""
    stations = [
        {"node_id": NODE_LINUX, "name": "linux-a", "capacity": deck_slots},
        {"node_id": NODE_LINUX_2, "name": "linux-stale", "capacity": 8},
        {"node_id": NODE_NO_MACHINE, "name": "linux-unknown", "capacity": 4},
        {"node_id": NODE_CLOUD, "name": "linux-idle", "capacity": 6},
        {"node_id": NODE_OBSERVER_STALE, "name": "linux-observer", "capacity": 5},
    ]
    config = tmp_path / "deck.json"
    config.write_text(json.dumps({"stations": stations}), encoding="utf-8")
    db = tmp_path / "hub" / "fleet.db"
    server = fleet_hub.make_server("127.0.0.1", 0, db, TOKEN, allow_admin_writes=True, deck_config_path=config)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        with closing(fleet_hub.open_db(db)) as conn:
            document = _document()
            document["routing"]["agent_session_weight"] = weight
            machines = document["machines"]
            machines["worker-linux-1"]["concurrency"] = 10
            machines["worker-linux-2"]["concurrency"] = 8
            machines["worker-cloud-1"]["concurrency"] = 6
            machines["worker-linux-3"] = {
                "os": "linux",
                "capabilities": ["general"],
                "priority": 5,
                "concurrency": 5,
                "node_id": NODE_OBSERVER_STALE,
            }
            fleet_hub_policy.save_policy(conn, document, expected_version=1, actor="operator", reason="load cues")
            for node, label in ((s["node_id"], s["name"]) for s in stations):
                fleet_hub.add_node(conn, node, label)
            now = datetime.now(timezone.utc)
            _observe(conn, NODE_LINUX, load=0.42)
            _observe(conn, NODE_LINUX_2, load=0.91, observed_at=(now - timedelta(hours=2)).isoformat())
            _observe(conn, NODE_CLOUD, load=0.03)
            _observe(conn, NODE_OBSERVER_STALE, load=0.10)
            # Two policy-only machines: fresh telemetry, no observer row, and no Deck station.
            _observe(conn, NODE_WINDOWS, load=0.20)
            _observe(conn, CONTROLLER, load=0.20)
            for node in (NODE_LINUX, NODE_LINUX_2, NODE_CLOUD):
                _t3_health(conn, node, 0)
            _t3_health(conn, NODE_OBSERVER_STALE, STALE_OBSERVER_AGE if observer_stale else 0)
            # 4 T3 threads and 14 standalone reports: (4 + 0.5 * 14) / 10 slots = 110% placement session load.
            for index in range(4):
                _session(conn, NODE_LINUX, f"thread-{index}", "t3")
            for index in range(14):
                _session(conn, NODE_LINUX, f"standalone-{index}", "claude")
            for index in range(3):
                _session(conn, NODE_OBSERVER_STALE, f"orphan-{index}", "claude")
            observer_stamp = conn.execute(
                "SELECT last_success_at FROM fleet_t3_observations WHERE node_id = ?", (NODE_OBSERVER_STALE,)
            ).fetchone()[0]
        yield ("127.0.0.1", server.server_address[1], db), observer_stamp
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _get(hub, path: str) -> str:
    status, _headers, text = _request(hub, "GET", path, headers=_bearer())
    assert status == 200, text
    return text


def _overview_row(page: str, label: str) -> str:
    chunks = page.split('<div class="overview-machine-row">')[1:]
    row = next(chunk for chunk in chunks if f">{label}</a>" in chunk)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", row.split('<div class="overview-machine-row">')[0])).strip()


def _detail(page: str, label: str, node: str) -> str | None:
    """A field of the machine's own detail article; every machine's article is in the page."""
    start = page.index(f'id="{explorer.anchor(node)}"')
    article = page[start : page.index("</article>", start)]
    match = re.search(rf"<dt>{re.escape(label)}</dt><dd>([^<]*)</dd>", article)
    return match.group(1) if match else None


def test_paired_overview_and_capacity_gets_agree_on_the_seeded_machine(seeded_hub):
    hub, _ = seeded_hub
    overview_page = _get(hub, "/deck")
    capacity = _get(hub, "/deck/capacity")
    selected = _get(hub, f"/deck/capacity?selected={NODE_LINUX}")

    # The real projection, not a substituted DeckView, supplied the placement signal.
    reason = "Busy because: placement session load 110% of policy concurrency 10"
    assert reason in _overview_row(overview_page, "linux-a")
    assert reason in re.sub(r"\s+", " ", _row(capacity, "linux-a"))
    assert _detail(selected, "Busy reason", NODE_LINUX) == "placement session load 110% of policy concurrency 10"
    assert _detail(selected, "Reported CPU load", NODE_LINUX) == "42%"
    assert _detail(selected, "Placement session load", NODE_LINUX) == "110% of policy concurrency 10 (at or over)"
    assert _detail(selected, "Agent sessions", NODE_LINUX) == "18"
    assert _detail(selected, "Managed runs", NODE_LINUX) == "0 of 10 configured slots"
    assert _detail(selected, "Configured slots", NODE_LINUX) == "10"
    assert (
        "reported CPU load 42%" not in overview_page
    )  # Below the busy threshold: the Overview does not call it a cause.

    # Green and amber cues: blue CPU bar at 42, amber placement bar pinned at 100 with its true value in the label,
    # an honest 0/10 managed bar, and no bar drawn from configured slots.
    bars = _bars(capacity, "linux-a")
    assert 'value="42" max="100" aria-label="Reported CPU load 42%"' in bars[0]
    assert 'class="load-bar load-bar--high" value="100" max="100" aria-label="Placement session load 110%"' in bars[1]
    assert 'value="0" max="10" aria-label="Managed runs"' in bars[2]
    assert "capacity-bar" not in capacity


def test_paired_gets_report_stale_unknown_and_idle_machines(seeded_hub):
    hub, _ = seeded_hub
    overview_page = _get(hub, "/deck")
    capacity = _get(hub, "/deck/capacity")

    stale = _get(hub, f"/deck/capacity?selected={NODE_LINUX_2}")
    assert _detail(stale, "Reported CPU load", NODE_LINUX_2) == "not current (stale telemetry)"
    assert "91%" not in stale and "Busy because" not in _overview_row(overview_page, "linux-stale")
    assert _bars(capacity, "linux-stale") == ['<progress value="0" max="8" aria-label="Managed runs">']

    unknown = _get(hub, f"/deck/capacity?selected={NODE_NO_MACHINE}")
    assert _detail(unknown, "Reported CPU load", NODE_NO_MACHINE) == "unknown (no telemetry)"
    assert _detail(unknown, "Placement session load", NODE_NO_MACHINE) == "unknown (no telemetry)"
    assert len(_bars(capacity, "linux-unknown")) == 1

    idle = _get(hub, f"/deck/capacity?selected={NODE_CLOUD}")
    assert _detail(idle, "Reported CPU load", NODE_CLOUD) == "3%"
    assert _detail(idle, "Placement session load", NODE_CLOUD) == "0% of policy concurrency 6"
    assert _detail(idle, "Busy reason", NODE_CLOUD) is None
    assert "Busy because" not in _overview_row(overview_page, "linux-idle")
    assert "load-bar--high" not in _row(capacity, "linux-idle")


def test_session_count_from_a_stale_observer_is_guarded_with_its_source(seeded_hub):
    hub, stamp = seeded_hub
    selected = _get(hub, f"/deck/capacity?selected={NODE_OBSERVER_STALE}")
    text = f"unknown (T3 observer last succeeded {stamp}; 3 unexpired reports not trusted)"
    assert _detail(selected, "Agent sessions", NODE_OBSERVER_STALE) == text
    assert _detail(selected, "Placement session load", NODE_OBSERVER_STALE) == "unknown (no session count)"
    assert f"hub session reports; T3 observer last succeeded {stamp}" in selected
    # The Overview applies the same guard rather than showing the three unexpired rows as a count.
    row = _overview_row(_get(hub, "/deck"), "linux-observer")
    assert "Agent sessions unknown" in row and stamp in row
    assert "Agent sessions 3" not in row


def test_placement_denominator_is_policy_concurrency_not_deck_slots(tmp_path):
    # Policy concurrency 10 against 20 Deck slots: 110% is of 10, and the Deck's 20 is named apart.
    for hub, _ in serve_seeded_hub(tmp_path, deck_slots=20):
        capacity = _get(hub, "/deck/capacity")
        selected = _get(hub, f"/deck/capacity?selected={NODE_LINUX}")
        home = _get(hub, "/deck")
        assert _detail(selected, "Policy concurrency", NODE_LINUX) == "10"
        assert _detail(selected, "Configured slots", NODE_LINUX) == "20"
        assert _detail(selected, "Managed runs", NODE_LINUX) == "0 of 20 configured slots"
        assert _detail(selected, "Placement session load", NODE_LINUX) == "110% of policy concurrency 10 (at or over)"
        assert "20 configured Deck slots" in _overview_row(home, "linux-a")
        # The same shared reason on both authenticated routes names policy concurrency, not the 20 Deck slots.
        reason = "Busy because: placement session load 110% of policy concurrency 10"
        assert reason in _overview_row(home, "linux-a")
        assert reason in re.sub(r"\s+", " ", _row(capacity, "linux-a"))
        assert _detail(selected, "Busy reason", NODE_LINUX) == reason.removeprefix("Busy because: ")


def test_valid_finite_huge_session_weight_renders_with_bounded_text(tmp_path):
    for hub, _ in serve_seeded_hub(tmp_path, weight=1.7e308):
        capacity = _get(hub, "/deck/capacity")
        selected = _get(hub, f"/deck/capacity?selected={NODE_LINUX}")
        home = _get(hub, "/deck")
        assert (
            _detail(selected, "Placement session load", NODE_LINUX) == "&gt;999% of policy concurrency 10 (at or over)"
        )
        assert (
            'class="load-bar load-bar--high" value="100" max="100" aria-label="Placement session load &gt;999%"'
            in (_bars(capacity, "linux-a")[1])
        )
        assert "Busy because: placement session load &gt;999% of policy concurrency 10" in _overview_row(
            home, "linux-a"
        )
        assert "e+" not in capacity and not re.search(r"\d{12,}", _overview_row(home, "linux-a"))


def test_busy_cue_ignores_an_untrusted_session_count_but_keeps_independent_load():
    stamp = "2026-10-18T11:00:00+00:00"
    base = replace(_fixture(), session_observers={NODE_A: (stamp, "sessions-unknown")})
    plane = base.control_plane
    hot = replace(plane.machines[0], load="0.96")
    # High reported CPU load alone, with only an untrusted session count as "work": calm, but still shown.
    quiet = replace(base, control_plane=replace(plane, machines=(hot, *plane.machines[1:])), machine_pressure={})
    assert "Busy because" not in pages.render_overview_machines(quiet, NOW)
    assert "reported CPU load 96%" in pages.render_overview_machines(quiet, NOW)
    # The same count with a trusted observer is work.
    trusted = replace(quiet, session_observers={NODE_A: (stamp, None)})
    assert "Busy because: reported CPU load 96%" in pages.render_overview_machines(trusted, NOW)
    # A node that reports itself busy stays busy whatever the count's trust.
    busy_node = replace(hot, state="busy")
    node = replace(quiet, control_plane=replace(plane, machines=(busy_node, *plane.machines[1:])))
    assert "Busy because: reported CPU load 96%, node reports busy" in pages.render_overview_machines(node, NOW)


def _station_config(*nodes: str) -> http.fleet_command_deck.DeckConfig:
    return http.fleet_command_deck.DeckConfig(
        stations=tuple(http.fleet_command_deck.StationConfig(node, node[:4], 5) for node in nodes)
    )


NODE_UNRELATED = "88888888-8888-4888-8888-888888888888"


def _snapshot_scenario(tmp_path, monkeypatch, *, snapshot: bool):
    """build_view with a writer committing after the session breakdown and before every observer read.

    Returns (view, next view, stale observer stamp, observer SQL, configured visible nodes).
    """
    from contextlib import nullcontext

    from brigade import fleet_hub_placement

    real_breakdown = fleet_hub_sessions.live_breakdown_by_node

    def breakdown(conn, **kwargs):
        result = real_breakdown(conn, **kwargs)
        # The observer recovers and five more reports arrive, after the counts were read.
        with closing(fleet_hub.open_db(db)) as writer:
            _t3_health(writer, NODE_OBSERVER_STALE, 0)
            for index in range(5):
                _session(writer, NODE_OBSERVER_STALE, f"late-{index}", "claude")
        return result

    if not snapshot:
        monkeypatch.setattr(fleet_hub_placement, "_read_snapshot", lambda _conn: nullcontext())
    for hub, stamp in serve_seeded_hub(tmp_path):
        db = hub[2]
        with closing(fleet_hub.open_db(db)) as conn:
            _t3_health(conn, NODE_UNRELATED, 0)  # A health row for a node nothing here configures.
            _session(conn, NODE_WINDOWS, "not-visible", "claude")
            monkeypatch.setattr(fleet_hub_sessions, "live_breakdown_by_node", breakdown)
            statements: list[str] = []
            conn.set_trace_callback(statements.append)
            config = _station_config(NODE_LINUX, NODE_OBSERVER_STALE)
            view, _, _ = http.build_view(conn, config, datetime.now(timezone.utc))
            conn.set_trace_callback(None)
            monkeypatch.setattr(fleet_hub_sessions, "live_breakdown_by_node", real_breakdown)
            later, _, _ = http.build_view(conn, config, datetime.now(timezone.utc))
            sql = [text for text in statements if "fleet_t3_observations" in text]
            return view, later, stamp, sql, frozenset({NODE_LINUX, NODE_OBSERVER_STALE})
    raise AssertionError("fixture did not yield")


def _assert_one_snapshot(view, stamp: str) -> None:
    """The count, its trust and the pressure all describe the state before the writer committed."""
    assert view.session_observers[NODE_OBSERVER_STALE] == (stamp, "sessions-unknown")
    assert view.machine_pressure[NODE_OBSERVER_STALE][1] is None
    assert next(s for s in view.stations if s.station.node_id == NODE_OBSERVER_STALE).sessions == 3


def test_session_counts_trust_and_pressure_come_from_one_snapshot(tmp_path, monkeypatch):
    view, later, stamp, _, visible = _snapshot_scenario(tmp_path, monkeypatch, snapshot=True)
    _assert_one_snapshot(view, stamp)
    assert set(view.session_breakdown) <= visible and set(view.machine_pressure) <= visible
    assert set(view.session_observers) == visible
    # The next read sees the writer's commit, consistently: trusted, counted and loaded.
    assert later.session_observers[NODE_OBSERVER_STALE][1] is None
    assert next(s for s in later.stations if s.station.node_id == NODE_OBSERVER_STALE).sessions == 8
    assert later.machine_pressure[NODE_OBSERVER_STALE][1] == pytest.approx(8 * 0.5 / 5)


def test_disabling_the_outer_snapshot_breaks_the_stale_observer_contradiction(tmp_path, monkeypatch):
    view, _, stamp, _, _ = _snapshot_scenario(tmp_path, monkeypatch, snapshot=False)
    with pytest.raises(AssertionError):
        _assert_one_snapshot(view, stamp)


def test_observer_sql_names_only_the_configured_stations(tmp_path, monkeypatch):
    _, _, _, sql, visible = _snapshot_scenario(tmp_path, monkeypatch, snapshot=True)
    selects = [text for text in sql if text.lstrip().upper().startswith("SELECT")]
    assert len(selects) == 1, sql
    assert re.search(r"WHERE node_id IN \(", selects[0]), selects[0]
    assert set(re.findall(r"'([0-9a-f-]{36})'", selects[0])) == visible
    assert NODE_UNRELATED not in selects[0]


DISPLAYED = (NODE_LINUX, NODE_LINUX_2, NODE_NO_MACHINE, NODE_CLOUD, NODE_OBSERVER_STALE)
POLICY_ONLY = (NODE_WINDOWS, CONTROLLER)


def _observer_selects(statements: list[str]) -> list[list[str]]:
    return [
        re.findall(r"'([0-9a-f-]{36})'", text)
        for text in statements
        if "fleet_t3_observations" in text and text.lstrip().upper().startswith("SELECT")
    ]


def test_every_authenticated_route_reads_observers_for_exactly_the_five_displayed_stations(tmp_path, monkeypatch):
    from brigade import fleet_hub_http

    statements: list[str] = []
    real_open = fleet_hub_http.open_db

    def traced(path):
        conn = real_open(path)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(fleet_hub_http, "open_db", traced)
    routes = ["/deck", "/deck/capacity", *(f"/deck/capacity?selected={node}" for node in DISPLAYED)]
    for hub, _ in serve_seeded_hub(tmp_path):
        recorded = {}
        for route in routes:
            statements.clear()
            _get(hub, route)
            recorded[route] = _observer_selects(statements)
        for route, selects in recorded.items():
            # One observer read per request, naming the five displayed stations and neither policy-only machine.
            assert len(selects) == 1, (route, selects)
            assert sorted(selects[0]) == sorted(DISPLAYED), (route, selects[0])
            assert not set(selects[0]) & set(POLICY_ONLY), route


def test_policy_only_machine_does_not_become_a_displayed_coverage_gap(tmp_path):
    gap = "machine sessions (T3 observer)"
    # Every displayed observer current: the two policy-only machines have telemetry but were never observed.
    (tmp_path / "quiet").mkdir()
    (tmp_path / "stale").mkdir()
    for hub, _ in serve_seeded_hub(tmp_path / "quiet", observer_stale=False):
        for route in ("/deck", "/deck/alerts", "/deck/capacity"):
            assert gap not in _get(hub, route), route
        with closing(fleet_hub.open_db(hub[2])) as conn:
            view, _, _ = http.build_view(conn, _station_config(*DISPLAYED), datetime.now(timezone.utc))
            reasons = {m.node_id: m.unused_reason for m in view.control_plane.machines}
            assert {reasons[node] for node in POLICY_ONLY} == {http.OUTSIDE_DECK_VIEW}
            # The ordinary routing projection still reads every observer and still says what it always said.
            ordinary = {m["node_id"]: m["unused_reason"] for m in fleet_hub_routing.snapshot(conn)["machines"]}
            assert {ordinary[node] for node in POLICY_ONLY} == {"t3-health-missing"}
    # A displayed machine whose observer is stale is still a real gap.
    for hub, _ in serve_seeded_hub(tmp_path / "stale"):
        assert gap in _get(hub, "/deck/alerts")


def test_capacity_evidence_explains_a_zero_when_neither_cpu_source_can_be_read(seeded_hub):
    hub, _ = seeded_hub
    selected = _get(hub, f"/deck/capacity?selected={NODE_LINUX}")
    assert "When it can read neither it reports 0, which shows here as 0%" in selected
