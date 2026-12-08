"""Data loading and rendering for the Fleet Hub admin deck tabs."""

from __future__ import annotations

import sqlite3
from collections.abc import Collection, Iterable, Mapping
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from . import fleet_command_deck, fleet_hub as _hub, fleet_hub_routing, fleet_hub_sessions
from . import fleet_hub_placement, fleet_hub_policy, fleet_machine_resources, fleet_policy, fleet_t3_health
from .fleet_hub import FleetHubError
from .fleet_t3_unknown import T3_UNKNOWN_LABELS

CAPACITY_TABS = {
    "/deck/capacity": "capacity",
    "/deck/capacity/cloud": "cloud-details",
    "/deck/capacity/github": "github-reads",
}
ADMIN_PAGES = frozenset({*CAPACITY_TABS, "/deck/activity", "/deck/projects", "/deck/pulls", "/deck/reporting"})
DECK_PATHS = frozenset({"/", "/deck", "/deck/repos", "/deck/alerts", *ADMIN_PAGES})


def claims_from_rows(rows: Iterable[Mapping[str, Any]], now: datetime) -> list[fleet_command_deck.Claim]:
    claims = []
    for row in rows:
        expires = datetime.fromisoformat(str(row["expires_at"]))
        claims.append(
            fleet_command_deck.Claim(
                target=str(row["target"]),
                owner_node=str(row["owner_node"]),
                owner_conductor=str(row["owner_conductor"] or ""),
                ttl_remaining=max(0, int((expires - now).total_seconds())),
            )
        )
    return claims


def control_plane_from_hub(conn: Any, **routing: Any) -> Any:
    """Adapt the live routing snapshot for the Deck.

    Missing or unreadable projection stays unknown. This helper does not
    recompute routing or quota precedence.
    """
    try:
        raw = fleet_hub_routing.control_plane_status(conn, include_center_links=True, **routing)
    except (FleetHubError, sqlite3.Error, KeyError, ValueError, TypeError):
        return None
    return fleet_command_deck.control_plane_from_snapshot(raw)


_UNREAD: Any = object()


OUTSIDE_DECK_VIEW = "outside-deck-view"


def _mark_outside_view(plane: Any, visible: Collection[str]) -> Any:
    """Keep a policy machine the Deck does not show from reading as a T3 observer gap.

    Its observer was intentionally not read, so the shared projection's "no observer row" reason for it says
    nothing about the machine. Only that T3-derived reason is replaced; every other field and reason stays,
    and the routing projection itself is unchanged for every other caller.
    """
    if plane is None:
        return None
    machines = tuple(
        replace(machine, unused_reason=OUTSIDE_DECK_VIEW)
        if machine.node_id not in visible and machine.unused_reason in T3_UNKNOWN_LABELS
        else machine
        for machine in plane.machines
    )
    return replace(plane, machines=machines)


def _machine_pressure(
    conn: sqlite3.Connection,
    plane: fleet_command_deck.ControlPlane,
    counts: Mapping[str, int],
    now: datetime,
    *,
    node_ids: Collection[str] | None = None,
    observers: Mapping[str, fleet_t3_health.ObserverReport] | None = None,
    standalone: Mapping[str, int] | None = _UNREAD,
) -> dict[str, tuple[float | None, float | None]]:
    """Memory and placement session load per machine, from the caller's snapshot reads when given.

    ``node_ids`` limits the result to the configured visible nodes. ``observers`` and ``standalone`` are the
    reads the caller already made on the same snapshot (``standalone`` None means that read failed);
    without them this reads its own scoped copies.
    """
    try:
        document = fleet_hub_policy.current_policy(conn)["document"]
    except (FleetHubError, sqlite3.Error, KeyError, ValueError, TypeError):
        return {}
    routing = document.get("routing") or {}
    weight = routing.get("agent_session_weight", fleet_policy.DEFAULT_AGENT_SESSION_WEIGHT)
    machines = [machine for machine in plane.machines if node_ids is None or machine.node_id in node_ids]
    scope = None if node_ids is None else {machine.node_id for machine in machines}
    if standalone is _UNREAD:
        try:
            standalone = fleet_hub_sessions.count_standalone_by_node(conn, now_epoch=now.timestamp(), node_ids=scope)
        except Exception:
            standalone = None
    if observers is None:
        observers = fleet_t3_health.observer_reports(conn, {machine.node_id for machine in machines}, now)
    pressure = {}
    for machine in machines:
        node = machine.node_id
        report = observers.get(node)
        trusted = report is not None and report.unknown_reason is None
        sessions = counts.get(node, 0) if trusted else None
        capacity = int(machine.capacity) if machine.capacity.isdigit() else 0
        ratio = (
            fleet_hub_placement.session_load_ratio(sessions, standalone.get(node, 0), capacity, weight)
            if capacity > 0 and standalone is not None
            else None
        )
        pressure[node] = (report.memory if report is not None else None, ratio)
    return pressure


def build_view(
    conn: sqlite3.Connection,
    config: fleet_command_deck.DeckConfig,
    now: datetime,
    *,
    projection_now: datetime | None = None,
) -> tuple[fleet_command_deck.DeckView, Any, Any]:
    """The deck view plus the live runs and interactive sessions it was built from.

    ``projection_now`` is the clock for the routing projection's freshness checks. Left out, that projection
    keeps its own wall clock, as it does for every other caller; Capacity passes its request time so the
    list, the detail row and the resource cards judge one snapshot against one instant.
    """
    deck = fleet_command_deck
    nodes = _hub.list_nodes(conn)
    revoked_node_ids = tuple(node["node_id"] for node in nodes if node.get("revoked_at") is not None)
    live_runs = deck.fetch_live_runs(
        conn, now=now, stale_after_seconds=config.stale_after_seconds, revoked_node_ids=revoked_node_ids
    )
    station_ids = [station.node_id for station in config.stations]
    interactive_sessions = deck.fetch_interactive_sessions(conn, now=now)
    now_epoch = now.timestamp()
    visible = frozenset(station_ids)
    clock = {} if projection_now is None else {"now": projection_now}
    # One read snapshot for the session counts, the observer evidence they depend on and the pressure
    # derived from both, all limited to the configured visible nodes: a writer between reads cannot make a
    # count and its trust disagree, and nothing fleet-wide is scanned.
    with nullcontext() if conn.in_transaction else fleet_hub_placement._read_snapshot(conn):
        breakdown = fleet_hub_sessions.live_breakdown_by_node(conn, now_epoch=now_epoch, node_ids=visible)
        session_counts = {node: sum(group[1] for group in groups) for node, groups in breakdown.items()}
        # One observer read for exactly the stations the Deck delivers, handed to the routing projection so it
        # does not scan the table again. Policy machines the Deck does not show are never read.
        observers = fleet_t3_health.observer_reports(conn, visible, now)
        plane = _mark_outside_view(
            control_plane_from_hub(conn, t3_health=fleet_t3_health.health_from_reports(observers), **clock), visible
        )
        try:
            standalone: dict[str, int] | None = fleet_hub_sessions.count_standalone_by_node(
                conn, now_epoch=now_epoch, node_ids=visible
            )
        except Exception:
            standalone = None
        machine_pressure = (
            _machine_pressure(
                conn, plane, session_counts, now, node_ids=visible, observers=observers, standalone=standalone
            )
            if plane is not None
            else {}
        )
    view = deck.build_view(
        config,
        live_runs=live_runs,
        claims=claims_from_rows(_hub.list_claims(conn), now),
        # Only unrevoked enrollments feed the label/enrolled mapping.
        enrolled_labels={node["node_id"]: str(node["label"] or "") for node in nodes if node.get("revoked_at") is None},
        last_heard=deck.fetch_last_heard(conn, station_ids),
        outcomes=deck.fetch_outcomes(conn, outcome_window=config.outcome_window),
        failed_outcomes=deck.fetch_failed_outcomes(
            conn,
            now=now,
            lookback_seconds=config.failed_lookback_seconds,
            stale_after_seconds=config.stale_after_seconds,
            revoked_node_ids=revoked_node_ids,
        ),
        observers=deck.fetch_observers(conn, frozenset(station_ids)),
        now=now,
        cloud_workers=deck.cloud_workers_from_snapshot(_hub.cloud_snapshot(conn, config)),
        interactive_sessions=interactive_sessions,
        control_plane=plane,
        # Uncapped per-node counts: the Activity list above stops at a row limit.
        session_counts=session_counts,
        revoked_node_ids=revoked_node_ids,
    )
    view = replace(
        view,
        session_breakdown=breakdown,
        machine_pressure=machine_pressure,
        session_observers={node: (observers[node].last_success_at, observers[node].unknown_reason) for node in visible},
    )
    return view, live_runs, interactive_sessions


def capacity_snapshot(conn: sqlite3.Connection, path: str) -> AbstractContextManager[None]:
    """One read snapshot across the Capacity page's machine projection and its resource rows.

    Only ``/deck/capacity`` reads telemetry twice (the projection in ``build_view``, then the resource
    cards), so only it is held on one snapshot, with the caller's single ``now``. A writer committing
    between the two reads cannot make the list and the cards disagree; the next request sees it.
    Every other route is unchanged.
    """
    if path != "/deck/capacity" or conn.in_transaction:
        return nullcontext()
    return fleet_hub_placement._read_snapshot(conn)


@dataclass
class AdminExtras:
    reporting: Any = None
    ci_view: Any = None
    project_page: Any = None
    board: Any = None
    # Capacity Machines only: node id to its telemetry snapshot reading. None means never loaded.
    machine_resources: Any = None


def load_extras(
    conn: sqlite3.Connection,
    path: str,
    *,
    operator: bool,
    worklore_enabled: bool,
    selected_project: Any,
    station_ids: Collection[str] = (),
    now: datetime,
) -> AdminExtras:
    """Per-tab data on the deck's connection. Raises ValueError for an unknown project."""
    extras = AdminExtras()
    if path == "/deck/capacity":
        # One bounded read for exactly the stations the Deck shows, never the whole fleet.
        extras.machine_resources = fleet_machine_resources.load_resources(conn, station_ids, now=now)
    if path == "/deck/reporting":
        from . import fleet_admin_stats

        try:
            extras.reporting = fleet_admin_stats.load_view(conn)
        except (sqlite3.Error, ValueError):
            extras.reporting = {"unavailable": True}
    if path in ("/deck/pulls", "/deck/projects"):
        try:
            from . import fleet_ci_board

            # Same visibility rule as /deck/ci: private repositories only for the admin bearer.
            extras.ci_view = fleet_ci_board.load_view(conn, operator=operator)
        except (sqlite3.Error, ValueError, KeyError, TypeError):
            extras.ci_view = None
    if path == "/deck/projects":
        from . import fleet_admin_pages, fleet_project_board

        extras.project_page = fleet_admin_pages.load_projects(conn, enabled=worklore_enabled, selected=selected_project)
        extras.board = fleet_project_board.load_board(conn)
    return extras


def render(
    path: str,
    view: fleet_command_deck.DeckView,
    now: datetime,
    *,
    nonce: str,
    worklore_enabled: bool,
    extras: AdminExtras,
    board_options: Any,
    query: str = "",
) -> str:
    from . import fleet_admin_pages

    if path in CAPACITY_TABS:
        return fleet_admin_pages.render_capacity(
            view,
            now,
            nonce=nonce,
            worklore_enabled=worklore_enabled,
            tab=CAPACITY_TABS[path],
            query=query,
            resources=extras.machine_resources,
        )
    if path == "/deck/reporting":
        return fleet_admin_pages.render_reporting(
            extras.reporting or {}, view, now, nonce=nonce, worklore_enabled=worklore_enabled
        )
    if path == "/deck/activity":
        return fleet_admin_pages.render_activity(view, now, nonce=nonce, worklore_enabled=worklore_enabled)
    if path == "/deck/projects":
        return fleet_admin_pages.render_projects(
            extras.project_page or {},
            view,
            now,
            nonce=nonce,
            worklore_enabled=worklore_enabled,
            board=extras.board,
            board_options=board_options,
            ci_view=extras.ci_view,
        )
    return fleet_admin_pages.render_pulls(extras.ci_view, view, now, nonce=nonce, worklore_enabled=worklore_enabled)
