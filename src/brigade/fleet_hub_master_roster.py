"""Hub routes and append-only publication for the fleet master roster."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from . import fleet_hub, fleet_master_roster
from .fleet_hub_routes import HubContext, RouteTable

PATH = fleet_master_roster.HUB_PATH
_COLUMNS = "revision, document, digest, published_by, published_at"


def register_routes(routes: RouteTable, hub: HubContext) -> None:
    routes.add("GET", lambda request, _path, _query: read(request, hub), paths=(PATH,))


def _metadata(row: tuple[Any, ...]) -> dict[str, Any]:
    revision, _, digest, published_by, published_at = row
    return {"revision": revision, "sha256": digest, "published_by": published_by, "published_at": published_at}


def publish(conn: sqlite3.Connection, body: Any, *, db_path: Path) -> tuple[int, dict[str, Any]]:
    """Publish after the shared POST admission has authenticated an admin."""
    if not isinstance(body, dict) or set(body) != {"expected_revision", "document"}:
        return 400, {"error": "publication requires expected_revision and document"}
    expected, raw = body["expected_revision"], body["document"]
    if type(expected) is not int or not 0 <= expected <= fleet_master_roster.MAX_REVISION:
        return 400, {"error": "expected_revision must be a bounded nonnegative integer"}
    if type(raw) is not str:
        return 400, {"error": "document must be a JSON string"}
    try:
        parsed = fleet_master_roster.parse(raw)
    except fleet_master_roster.MasterRosterError:
        return 400, {"error": "invalid master roster document"}
    revision, digest = parsed["revision"], parsed["sha256"]
    canonical = fleet_master_roster.canonical_document(parsed)
    conn.execute("BEGIN IMMEDIATE")
    with conn:
        fleet_hub._refuse_newer_schema(conn, db_path)
        current = conn.execute("SELECT MAX(revision) FROM fleet_master_roster_revisions").fetchone()[0] or 0
        if revision <= current:
            existing = conn.execute(
                f"SELECT {_COLUMNS} FROM fleet_master_roster_revisions WHERE revision = ?", (revision,)
            ).fetchone()
            previous = (
                conn.execute(
                    "SELECT MAX(revision) FROM fleet_master_roster_revisions WHERE revision < ?", (revision,)
                ).fetchone()[0]
                or 0
            )
            if existing is not None and expected == previous and existing[1:3] == (canonical, digest):
                return 200, _metadata(existing)
        elif expected == current:
            stored = (revision, canonical, digest, "admin", fleet_hub._utc_now().replace("+00:00", "Z"))
            conn.execute(f"INSERT INTO fleet_master_roster_revisions ({_COLUMNS}) VALUES (?, ?, ?, ?, ?)", stored)
            return 200, _metadata(stored)
        return 409, {"error": "master roster revision conflict", "current_revision": current}


def read(request: Any, hub: HubContext) -> None:
    # Reuse the shared non-migrating, time-bounded read machinery. Auth and
    # roster selection share one SQLite snapshot, including during revocation.
    from . import fleet_hub_api_http as api

    if api.refuse_missing_bearer(request, PATH):
        return
    deadline = api.read_deadline()
    conn = api.open_conn(request, hub, bounded_read=True)
    if conn is None:
        return
    api.install_read_budget(conn, deadline)
    try:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
        caller = request._caller(conn)
        if caller is None:
            return
        is_admin, node_id = caller
        if is_admin or node_id is None or request.headers.get_all(fleet_master_roster.NODE_HEADER) != [node_id]:
            request._send_json(403, {"error": "a matching enrolled node identity is required"})
            return
        row = conn.execute(
            f"SELECT {_COLUMNS} FROM fleet_master_roster_revisions ORDER BY revision DESC LIMIT 1"
        ).fetchone()
    except sqlite3.Error as exc:
        if api.sqlite_read_refused(exc):
            api.send_read_timeout(request)
        else:
            request._send_json(500, {"error": "master roster database error"})
        return
    finally:
        conn.close()
    if api.read_expired(deadline):
        api.send_read_timeout(request)
    elif row is None:
        request._send_json(404, {"error": "no master roster published"})
    else:
        try:
            document = json.loads(row[1])
        except (ValueError, TypeError, RecursionError):
            request._send_json(500, {"error": "invalid stored master roster"})
            return
        request._send_json(200, {**_metadata(row), "node_id": node_id, "document": document})
