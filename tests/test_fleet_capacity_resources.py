"""Capacity > Machines shows the resource panel for loaded, displayed machines only (synthetic fixtures)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest

from brigade import fleet_admin_pages, fleet_command_deck as deck, fleet_deck_pages_http, fleet_hub, fleet_hub_http
from brigade import fleet_hub_policy, fleet_hub_routing
from brigade import fleet_machine_resources as resources
from tests.test_fleet_command_deck import _bearer, _login_cookie, _request, _start_hub
from tests.test_fleet_deck_overview import NODE_A, NODE_B, NODE_C, NOW, _mixed_view
from tests.test_fleet_routing import NODE_CLOUD, NODE_LINUX, NODE_LINUX_2, NODE_WINDOWS, _document, _observe

CONFIG = {
    "stations": [
        {"node_id": NODE_LINUX, "name": "linux-a", "capacity": 10},
        {"node_id": NODE_LINUX_2, "name": "linux-b", "capacity": 8},
        {"node_id": NODE_CLOUD, "name": "cloud-c", "capacity": 4},
    ]
}


def _stamp(seconds_ago):
    return (NOW - timedelta(seconds=seconds_ago)).isoformat()


def _seed(db):
    """linux-a fresh, linux-b reported 2h ago, cloud-c never reported, windows reports but is not a station."""
    conn = fleet_hub.open_db(db)
    try:
        fleet_hub_policy.save_policy(conn, _document(), expected_version=1, actor="operator", reason="capacity")
        for node in (NODE_LINUX, NODE_LINUX_2, NODE_CLOUD):
            fleet_hub.add_node(conn, node)  # enrolled, so the page does not call them offline for that reason
        now = datetime.now(timezone.utc)
        fresh = (now - timedelta(seconds=10)).isoformat()
        old = (now - timedelta(hours=2)).isoformat()
        _observe(conn, NODE_LINUX, load=0.42, observed_at=fresh, memory_pressure=0.63, swap_pressure=0.05)
        _observe(conn, NODE_LINUX_2, load=0.91, observed_at=old, memory_pressure=0.97, swap_pressure=0.88)
        _observe(conn, NODE_WINDOWS, load=0.99, observed_at=fresh, memory_pressure=0.99, swap_pressure=0.99)
    finally:
        conn.close()


def _details(page):
    """Each machine's detail pane keyed by its display name, with whether it is the shown one."""
    found = {}
    for block in re.findall(r'<article id="[^"]+"[^>]*data-record-detail.*?</article>', page, re.S):
        name = re.search(r"<h2[^>]*>([^<]+)</h2>", block).group(1)
        found[name] = (" hidden" not in block.split(">", 1)[0], block)
    return found


def _panel(body):
    return body[body.index('<section class="resource-panel"') :].split("</section>")[0]


def _card(panel, metric):
    return panel.split(f'data-metric="{metric}"')[1].split("</div>")[0]


def test_authenticated_get_shows_fresh_stale_and_unknown_machines_with_scoped_fields(tmp_path):
    with _start_hub(tmp_path, CONFIG) as (hub, db):
        _seed(db)
        assert _request(hub, "GET", "/deck/capacity")[0] == 401
        cookie = _login_cookie(hub, "/deck/capacity")
        status, _headers, page = _request(
            hub, "GET", f"/deck/capacity?selected={NODE_LINUX}", headers={"Cookie": cookie}
        )
    assert status == 200
    assert "Resource telemetry: 1 fresh · 1 stale · 1 unknown of 3 machines shown" in page
    details = _details(page)
    assert {name: shown for name, (shown, _body) in details.items()} == {
        "linux-a": True,
        "linux-b": False,
        "cloud-c": False,
    }

    fresh, stale, unknown = (_panel(details[name][1]) for name in ("linux-a", "linux-b", "cloud-c"))
    assert 'data-state="fresh"' in fresh
    assert "<b>42%</b>" in _card(fresh, "cpu") and "Reported CPU load" in _card(fresh, "cpu")
    assert "<b>63% unavailable</b>" in _card(fresh, "memory") and "Swap in use 5%" in _card(fresh, "memory")
    assert "<b>Fresh</b>" in _card(fresh, "diagnostics")

    assert 'data-state="stale"' in stale
    for metric in ("cpu", "memory"):
        assert "<b>No reading</b>" in _card(stale, metric)
    assert "<b>Stale</b>" in _card(stale, "diagnostics")
    assert 'data-state="unknown"' in unknown and "No telemetry snapshot" in _card(unknown, "diagnostics")
    for metric in ("cpu", "memory"):
        assert "<b>No reading</b>" in _card(unknown, metric)

    # Fields stay with their own machine: another machine's values never appear in a panel.
    assert not re.search(r"9[179]%|88%|99%", stale + unknown)
    assert not re.search(r"\b(42|63|5)%", stale + unknown)
    assert not re.search(r"9[179]%|88%|99%", fresh)
    # A machine outside the configured stations is neither read nor shown, and nothing leaks into the page.
    assert "99%" not in page and "97%" not in page and "88%" not in page


def test_selected_machine_changes_the_shown_pane_and_disk_is_never_substituted(tmp_path):
    with _start_hub(tmp_path, CONFIG) as (hub, db):
        _seed(db)
        headers = {"Cookie": _login_cookie(hub, "/deck/capacity")}
        pages = {
            node: _request(hub, "GET", f"/deck/capacity?selected={node}", headers=headers)[2]
            for node in (NODE_LINUX, NODE_LINUX_2, NODE_CLOUD)
        }
    shown = {}
    for node, page in pages.items():
        details = _details(page)
        shown[node] = [name for name, (visible, _body) in details.items() if visible]
    assert shown == {NODE_LINUX: ["linux-a"], NODE_LINUX_2: ["linux-b"], NODE_CLOUD: ["cloud-c"]}
    disks = set()
    for page in pages.values():
        for _visible, body in _details(page).values():
            disk = _card(_panel(body), "disk")
            assert "<b>Unavailable</b>" in disk and "No node reports disk space to the Hub." in disk
            assert not re.search(r"\d", re.sub(r"<[^>]+>", " ", disk))  # text only: no figure on any machine's card
            disks.add(disk)
    assert len(disks) == 1  # every machine's disk card is identical: no value moves between machines


def test_bearer_and_cookie_reads_match_and_stay_read_only(tmp_path):
    with _start_hub(tmp_path, CONFIG) as (hub, db):
        _seed(db)
        by_bearer = _request(hub, "GET", f"/deck/capacity?selected={NODE_LINUX}", headers=_bearer())[2]
        by_cookie = _request(
            hub, "GET", f"/deck/capacity?selected={NODE_LINUX}", headers={"Cookie": _login_cookie(hub)}
        )[2]
    strip = lambda text: re.sub(r"Observed \d+s ago", "Observed Ns ago", text)  # noqa: E731
    assert strip(_panel(_details(by_bearer)["linux-a"][1])) == strip(_panel(_details(by_cookie)["linux-a"][1]))


def test_capacity_extras_issue_one_bounded_read_for_the_displayed_stations(tmp_path):
    conn = fleet_hub.init_db(tmp_path / "hub.db")
    _seed(tmp_path / "hub.db")
    stations = [NODE_LINUX, NODE_CLOUD]
    statements: list[str] = []
    conn.set_trace_callback(statements.append)
    extras = fleet_deck_pages_http.load_extras(
        conn,
        "/deck/capacity",
        operator=False,
        worklore_enabled=False,
        selected_project=None,
        station_ids=stations,
        now=datetime.now(timezone.utc),
    )
    other = fleet_deck_pages_http.load_extras(
        conn,
        "/deck/activity",
        operator=False,
        worklore_enabled=False,
        selected_project=None,
        station_ids=stations,
        now=datetime.now(timezone.utc),
    )
    conn.set_trace_callback(None)
    assert other.machine_resources is None  # no other tab reads telemetry
    reads = [s for s in statements if "ids.value" in s and "t.memory_pressure" in s]
    assert len(reads) == 1
    assert NODE_LINUX in reads[0] and NODE_CLOUD in reads[0]
    assert NODE_LINUX_2 not in reads[0] and NODE_WINDOWS not in reads[0]
    assert not [s for s in reads if s.lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE"))]
    assert set(extras.machine_resources) == {NODE_LINUX}  # cloud-c has no row, so it is absent (unknown)
    assert extras.machine_resources[NODE_LINUX].state == resources.FRESH
    conn.close()


LABEL = resources.ZERO_CPU_LABEL  # "0% · may be idle or unavailable"
METER = 'aria-label="Reported CPU load'


def _cpu_places(page, node=NODE_LINUX, name="linux-a"):
    """The CPU reading in the machine list, the selected machine's detail row and its resource card."""
    entry = re.search(rf'<a href="\?selected={node}".*?</a>', page, re.S).group(0)
    listed = re.search(r"Reported CPU load: (.*?)</span>", entry).group(1)
    block = _details(page)[name][1]
    row = re.search(r"<dt>Reported CPU load</dt><dd>(.*?)</dd>", block).group(1)
    card = _card(_panel(block), "cpu")
    return entry, listed, row, card, re.search(r"<b>(.*?)</b>", card).group(1)


def _frozen_request_clock(monkeypatch):
    """Pin the Hub handler's request clock 3s behind the wall clock, so any read that took the wall clock
    instead of the request time would see every snapshot 3s older than the request judged it."""
    moment = datetime.now(timezone.utc) - timedelta(seconds=3)

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment if tz is None else moment.astimezone(tz)

    monkeypatch.setattr(fleet_hub_http, "datetime", Frozen)
    return moment


def _capacity_get(tmp_path, monkeypatch, *, load, age, **pressure):
    """GET /deck/capacity with linux-a last reported ``age`` seconds before the request clock."""
    with _start_hub(tmp_path, CONFIG) as (hub, db):
        _seed(db)
        headers = {"Cookie": _login_cookie(hub, "/deck/capacity")}
        moment = _frozen_request_clock(monkeypatch)
        conn = fleet_hub.open_db(db)
        try:
            stamp = (moment - timedelta(seconds=age)).isoformat()
            with conn:  # the seeded row is newer than this report, and the Hub keeps the newest, so clear it
                conn.execute("DELETE FROM fleet_machine_telemetry WHERE node_id=?", (NODE_LINUX,))
            _observe(conn, NODE_LINUX, load=load, observed_at=stamp, **pressure)
        finally:
            conn.close()
        return _request(hub, "GET", f"/deck/capacity?selected={NODE_LINUX}", headers=headers)[2]


def test_stored_zero_reads_the_same_in_list_detail_and_card_just_below_the_ttl(tmp_path, monkeypatch):
    # 299s old against a 300s TTL on the request clock; the wall clock is 3s later, so a projection that
    # used it would already call the report expired.
    page = _capacity_get(tmp_path, monkeypatch, load=0.0, age=299, memory_pressure=0.2, swap_pressure=0.0)
    entry, listed, row, card, headline = _cpu_places(page)
    assert (listed, row, headline) == (LABEL, LABEL, LABEL)
    assert LABEL == "0% · may be idle or unavailable"
    assert METER not in entry and "<progress" not in card  # no zero meter in the list, or the card
    assert "<b>Fresh</b>" in _card(_panel(_details(page)["linux-a"][1]), "diagnostics")


def test_a_positive_reading_agrees_in_all_three_places_just_below_the_ttl(tmp_path, monkeypatch):
    page = _capacity_get(tmp_path, monkeypatch, load=0.42, age=299, memory_pressure=0.63, swap_pressure=0.05)
    entry, listed, row, card, headline = _cpu_places(page)
    assert (listed, row, headline) == ("42%", "42%", "42%")
    assert f'{METER} 42%"' in entry and 'value="42"' in entry and 'value="42"' in card  # meters stay for a real value
    assert LABEL not in page


@pytest.mark.parametrize("load", [0.0, 0.42])
@pytest.mark.parametrize("age", [300, 301])
def test_readings_are_withheld_everywhere_at_and_after_expiry(tmp_path, monkeypatch, load, age):
    page = _capacity_get(tmp_path, monkeypatch, load=load, age=age, memory_pressure=0.63, swap_pressure=0.05)
    entry, listed, row, card, headline = _cpu_places(page)
    assert listed == row == "not current (stale telemetry)"
    assert headline == "No reading" and "Withheld: last report" in card
    assert METER not in entry and "<progress" not in card
    assert LABEL not in page and "42%" not in page and "63%" not in _panel(_details(page)["linux-a"][1])
    assert "<b>Stale</b>" in _card(_panel(_details(page)["linux-a"][1]), "diagnostics")


def _fresh_stamp():
    return (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()


def _first_get_with_a_writer_between_the_reads(tmp_path, monkeypatch, write, seed_before=None):
    """GET Capacity twice; a writer commits through its own connection between the page's two reads.

    The writer runs right before the resource rows are read, after the machine projection was built,
    which is the window where the list and the cards could disagree.
    """
    real = resources.load_resources
    fired: list[bool] = []
    with _start_hub(tmp_path, CONFIG) as (hub, db):
        _seed(db)
        if seed_before is not None:
            seed_before(db)

        def racing(conn, node_ids, *, now):
            if not fired:
                fired.append(True)
                writer = fleet_hub.open_db(db)
                try:
                    write(writer)
                finally:
                    writer.close()
            return real(conn, node_ids, now=now)

        monkeypatch.setattr(resources, "load_resources", racing)
        headers = {"Cookie": _login_cookie(hub, "/deck/capacity")}
        url = f"/deck/capacity?selected={NODE_LINUX}"
        first = _request(hub, "GET", url, headers=headers)[2]
        second = _request(hub, "GET", url, headers=headers)[2]
    assert fired == [True]
    return first, second


@pytest.mark.parametrize(
    ("before", "after", "shown_before", "shown_after"),
    [(0.42, 0.84, "42%", "84%"), (0.42, 0.0, "42%", LABEL), (0.0, 0.84, LABEL, "84%")],
)
def test_concurrent_writer_cannot_split_the_list_detail_and_card(
    tmp_path, monkeypatch, before, after, shown_before, shown_after
):
    def write(conn):
        _observe(conn, NODE_LINUX, load=after, observed_at=_fresh_stamp(), memory_pressure=0.63, swap_pressure=0.05)

    def seed_before(db):
        conn = fleet_hub.open_db(db)
        try:
            _observe(
                conn, NODE_LINUX, load=before, observed_at=_fresh_stamp(), memory_pressure=0.63, swap_pressure=0.05
            )
        finally:
            conn.close()

    first, second = _first_get_with_a_writer_between_the_reads(tmp_path, monkeypatch, write, seed_before)
    # One snapshot: the list, the detail row and the card all show the load committed before the request.
    assert _cpu_places(first)[1:3] + _cpu_places(first)[4:] == (shown_before, shown_before, shown_before)
    assert shown_after not in first  # the writer's value (84% in the original case) appears nowhere in the response
    # The next response sees the writer's commit, again in all three.
    assert _cpu_places(second)[1:3] + _cpu_places(second)[4:] == (shown_after, shown_after, shown_after)
    assert shown_before not in second  # and the earlier value (42% in the original case) is gone everywhere


def test_only_the_capacity_machines_route_holds_a_read_snapshot(tmp_path):
    conn = fleet_hub.init_db(tmp_path / "hub.db")
    for path in ("/deck/capacity/cloud", "/deck/capacity/github", "/deck/activity", "/deck", "/deck/projects"):
        with fleet_deck_pages_http.capacity_snapshot(conn, path):
            assert not conn.in_transaction, path
    with fleet_deck_pages_http.capacity_snapshot(conn, "/deck/capacity"):
        assert conn.in_transaction
        assert conn.execute("PRAGMA query_only").fetchone()[0] == 1
    assert not conn.in_transaction and conn.execute("PRAGMA query_only").fetchone()[0] == 0
    conn.execute("BEGIN")  # a caller's own transaction is never taken over or rolled back
    with fleet_deck_pages_http.capacity_snapshot(conn, "/deck/capacity"):
        pass
    assert conn.in_transaction
    conn.close()


def test_fresh_swap_stays_visible_when_the_ram_reading_is_absent(tmp_path):
    with _start_hub(tmp_path, CONFIG) as (hub, db):
        _seed(db)
        conn = fleet_hub.open_db(db)
        try:
            _observe(conn, NODE_LINUX, load=0.42, observed_at=_fresh_stamp(), swap_pressure=0.8)
        finally:
            conn.close()
        headers = {"Cookie": _login_cookie(hub, "/deck/capacity")}
        page = _request(hub, "GET", f"/deck/capacity?selected={NODE_LINUX}", headers=headers)[2]
    ram = _card(_panel(page), "memory")
    assert "<b>No reading</b>" in ram and "RAM: not reported." in ram and "Swap in use 80%." in ram
    # linux-b is stale with swap 88%: its swap stays withheld.
    stale = _panel(_details(page)["linux-b"][1])
    assert "88%" not in stale and "Swap in use" not in stale


def _page(view, loaded=None):
    return fleet_admin_pages.render_capacity(
        view, NOW, nonce="n", worklore_enabled=False, tab="capacity", query=f"selected={NODE_A}", resources=loaded
    )


def test_panel_is_absent_until_readings_are_loaded():
    page = _page(_mixed_view())
    assert 'class="resource-panel"' not in page and "Resource telemetry:" not in page


def test_capacity_status_overrides_a_snapshot_that_is_fresh_by_its_own_ttl():
    # The fixture's linux-b and win-a are stale or offline on the page. A fresh-looking report must not
    # contradict that: the panel withholds it and says why, matching the page's own "not current" cue.
    fresh = resources.classify(_stamp(5), 300, "available", 0.77, 0.66, 0.1, now=NOW)
    page = _page(_mixed_view(), {NODE_A: fresh, NODE_B: fresh, NODE_C: fresh})
    assert page.count('class="resource-panel"') == 3
    assert "Resource telemetry: 1 fresh · 2 stale · 0 unknown of 3 machines shown" in page
    assert page.count("<b>77%</b>") == 1 and page.count("<b>66% unavailable</b>") == 1  # only linux-a
    assert "Capacity status is stale." in page and "Capacity status is offline." in page


def _routing_conn(tmp_path, observed_age):
    """A Hub with linux-a reporting ``observed_age`` seconds before the real wall clock, policy TTL 300s."""
    db = tmp_path / "hub.db"
    fleet_hub.init_db(db).close()
    conn = fleet_hub.open_db(db)
    fleet_hub_policy.save_policy(conn, _document(), expected_version=1, actor="operator", reason="clock")
    stamp = (datetime.now(timezone.utc) - timedelta(seconds=observed_age)).isoformat()
    _observe(conn, NODE_LINUX, load=0.42, observed_at=stamp)
    return conn


def _raw_reason(raw):
    return next(m for m in raw["machines"] if m.get("node_id") == NODE_LINUX)["unused_reason"]


def _deck_reason(plane):
    return next(m for m in plane.machines if m.node_id == NODE_LINUX).unused_reason


def test_routing_callers_keep_the_wall_clock_unless_they_pass_a_clock(tmp_path):
    conn = _routing_conn(tmp_path, observed_age=250)
    later = datetime.now(timezone.utc) + timedelta(seconds=100)  # 350s after the report, past the 300s TTL
    # Ordinary callers (status clients, the other Deck pages) pass nothing and read the wall clock as before.
    assert _raw_reason(fleet_hub_routing.control_plane_status(conn)) != "stale-telemetry"
    assert [m for m in fleet_hub_routing.snapshot(conn)["machines"] if m.get("node_id") == NODE_LINUX]
    assert _deck_reason(fleet_deck_pages_http.control_plane_from_hub(conn)) != "stale-telemetry"
    # A caller that passes a clock has every freshness check judged at that instant.
    assert _raw_reason(fleet_hub_routing.control_plane_status(conn, now=later)) == "stale-telemetry"
    assert _deck_reason(fleet_deck_pages_http.control_plane_from_hub(conn, now=later)) == "stale-telemetry"
    config = deck.DeckConfig(stations=(deck.StationConfig(NODE_LINUX, "linux-a", 4),))
    default_view, _runs, _sessions = fleet_deck_pages_http.build_view(conn, config, later)
    clocked_view, _runs, _sessions = fleet_deck_pages_http.build_view(conn, config, later, projection_now=later)
    assert _deck_reason(default_view.control_plane) != "stale-telemetry"  # build_view without it is unchanged
    assert _deck_reason(clocked_view.control_plane) == "stale-telemetry"
    conn.close()


def test_default_routing_snapshot_samples_the_clock_after_reading_policy(tmp_path, monkeypatch):
    # /policy/status and every other caller without a clock sample it once, after the policy read. Only a
    # caller-supplied clock replaces that sample.
    conn = _routing_conn(tmp_path, observed_age=10)
    events: list[str] = []
    real_policy, real_now = fleet_hub_policy.current_policy, fleet_hub_routing._now
    monkeypatch.setattr(fleet_hub_policy, "current_policy", lambda c: (events.append("policy"), real_policy(c))[1])
    monkeypatch.setattr(fleet_hub_routing, "_now", lambda: (events.append("now"), real_now())[1])
    fleet_hub_routing.control_plane_status(conn)
    assert events.index("policy") < events.index("now")
    events.clear()
    fleet_hub_routing.control_plane_status(conn, now=datetime.now(timezone.utc))
    assert "policy" in events and "now" not in events
    conn.close()
