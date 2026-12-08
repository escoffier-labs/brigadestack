"""Bearer JSON API routes on the Fleet Hub.

The node and admin reads (``GET /status`` and friends), the ``PUT
/preference`` write, and the per-path checks and dispatch behind the JSON
``POST`` routes. ``fleet_hub_http`` keeps the ``POST`` error ladder and the
body read between :func:`admit_post` and :func:`post`, so an unauthenticated
or refused caller never gets the hub to read its body.
"""

from __future__ import annotations

import sqlite3
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs

from . import fleet_claim_display, fleet_hub as _hub, fleet_hub_grokbot, fleet_hub_identity, fleet_hub_messages
from . import fleet_hub_model_roster, fleet_hub_policy_api, fleet_hub_sessions, fleet_model_inventory, fleet_owners
from . import fleet_hub_master_roster, fleet_hub_read_paging, fleet_t3_health
from .fleet_hub import FleetHubError, FleetHubUnsupportedSchema
from .fleet_hub_claims import ClaimFenceError, status as claim_fencing_status
from .fleet_hub_routes import HubContext, RouteTable

GET_PATHS = (
    "/status",
    "/claims",
    "/nodes",
    "/cloud",
    "/models",
    "/models/usage",
    "/preference",
    "/sessions",
    "/owners",
    "/policy",
    "/policy/status",
    "/policy/inventory",
)
READ_LIMIT_SECONDS = 2.0
READ_PROGRESS_OPCODES = 1_000
POST_PATHS = (
    "/events",
    "/claims",
    "/nodes",
    "/cloud",
    "/models",
    "/grokbot",
    "/sessions",
    "/policy",
    "/messages",
    "/message-principals",
    "/mesh/identity",
    "/mesh/statements",
    fleet_hub_master_roster.PATH,
)
_POLICY_PATHS = frozenset({"/policy", "/policy/status", "/policy/inventory"})
_ADMIN_POST_REFUSALS = {
    fleet_hub_master_roster.PATH: "the admin token is required to publish the master roster",
    "/mesh/identity": "the admin token is required for mesh uploads",
    "/mesh/statements": "the admin token is required for mesh uploads",
    "/nodes": "the admin token is required to manage nodes",
    "/message-principals": "the admin token is required to enroll message principals",
}
_ADMIN_WRITE_HINT = (
    "enroll this node with 'brigade fleet nodes add' and configure its node token, or start the hub with "
    "--allow-admin-writes"
)
_GROKBOT_ADMIN_READS = frozenset({"list", "status", "report-metadata", "enroll-actor"})


def register_routes(routes: RouteTable, hub: HubContext) -> None:
    """Add the JSON reads and ``PUT /preference``; ``fleet_hub_http`` adds ``POST``."""
    routes.add("GET", lambda request, path, query: serve_get(request, hub, path, query), paths=GET_PATHS)
    routes.add("PUT", lambda request, _path, _query: put_preference(request, hub), paths=("/preference",))
    fleet_hub_master_roster.register_routes(routes, hub)


def refuse_missing_bearer(request: Any, path: str) -> bool:
    """Send the 401 for a request without a bearer and return ``True``."""
    if request._bearer() is not None:
        return False
    if path in _POLICY_PATHS:
        request._send_json(401, {"error": {"code": "auth-failed", "message": "unauthorized"}})
    else:
        request._send_json(401, {"error": "unauthorized"})
    return True


def send_read_timeout(request: Any) -> None:
    request._send_json(503, {"error": "hub busy", "reason": "reader-timeout"})


def sqlite_read_refused(exc: sqlite3.Error) -> bool:
    # Extended codes preserve the primary result code in the low byte.
    return getattr(exc, "sqlite_errorcode", 0) & 0xFF in (
        sqlite3.SQLITE_INTERRUPT,
        sqlite3.SQLITE_BUSY,
        sqlite3.SQLITE_LOCKED,
    )


def read_deadline() -> float:
    return time.monotonic() + READ_LIMIT_SECONDS


def read_expired(deadline: float) -> bool:
    return time.monotonic() >= deadline


def install_read_budget(conn: sqlite3.Connection, deadline: float) -> None:
    conn.set_progress_handler(lambda: int(read_expired(deadline)), READ_PROGRESS_OPCODES)


def open_conn(request: Any, hub: HubContext, *, bounded_read: bool = False) -> sqlite3.Connection | None:
    """A non-migrating hub connection, or ``None`` after sending the 503 or 500."""
    try:
        # SQLite's busy wait can outlast the progress handler deadline.
        if bounded_read:
            return hub.open_db(hub.db_path, busy_timeout_ms=0)
        return hub.open_db(hub.db_path)
    except FleetHubUnsupportedSchema:
        request._send_json(503, {"error": FleetHubUnsupportedSchema.public_message})
    except (FleetHubError, sqlite3.Error) as exc:
        if bounded_read and isinstance(exc, sqlite3.Error) and sqlite_read_refused(exc):
            send_read_timeout(request)
        else:
            request._send_json(500, {"error": f"hub database error: {exc}"})
    return None


def serve_get(request: Any, hub: HubContext, path: str, query: str) -> None:
    if refuse_missing_bearer(request, path):
        return
    deadline = read_deadline()
    conn = open_conn(request, hub, bounded_read=True)
    if conn is None:
        return
    payload: dict[str, Any]
    install_read_budget(conn, deadline)
    try:
        caller = request._caller(conn)
        if caller is None:
            return
        is_admin, _node = caller
        presented = request._bearer()
        params = parse_qs(query, keep_blank_values=True)
        include_all = params.get("all", [""])[0].lower() in ("1", "true", "yes")
        paging_path = path in {"/status", "/claims", "/sessions"}
        limit = fleet_hub_read_paging.page_size(params) if paging_path else 0
        key_parts = {"/status": 4, "/claims": 3, "/sessions": 4}.get(path, 0)
        after = (
            fleet_hub_read_paging.decode_cursor(params, hub.token, path, include_all, key_parts=key_parts)
            if paging_path
            else None
        )
        if path == "/nodes":
            if not is_admin:
                request._send_json(403, {"error": "the admin token is required to manage nodes"})
                return
            payload = {"nodes": _hub.list_nodes(conn)}
        elif path == "/status":
            conn.execute("BEGIN")
            runs, next_cursor = fleet_hub_read_paging.page_rows(
                _hub.latest_status(
                    conn,
                    include_all=include_all,
                    stale_history_after_seconds=hub.deck.stale_history_after_seconds,
                    limit=limit + 1,
                    after_key=(after[0], after[1], after[2], after[3]) if after is not None else None,
                ),
                key=lambda row: (
                    str(row["node_id"]),
                    str(row["run_id"]),
                    "grokbot" if row.get("harness") == "grokbot" else "node",
                    str(row["digest"]),
                ),
                after=after,
                limit=limit,
                secret=hub.token,
                endpoint=path,
                include_all=include_all,
            )
            payload = {"claim_fencing": claim_fencing_status(conn), "runs": runs}
            if next_cursor is not None:
                payload["next_cursor"] = next_cursor
        elif path == "/cloud":
            if parse_qs(query).get("view", [""])[0] == "capabilities":
                # Fixed-size preflight, independent of leases and provider policy rows.
                payload = {"schema": "brigade.fleet_cloud.v1"}
            else:
                payload = _hub.cloud_snapshot(conn, hub.deck, include_all=include_all, include_grokbot=is_admin)
        elif path == "/models":
            payload = fleet_hub_model_roster.project_roster(
                conn,
                audience_node_id=None if is_admin else _node,
                raw_node_bearer=None if is_admin else presented,
            )
        elif path == "/models/usage":
            # Occupancy reads alone: never admit, extend, or release a seat.
            conn.execute("PRAGMA query_only=ON")
            # One read snapshot, so the counts and the revision and digest
            # they are reported against cannot straddle a concurrent write.
            conn.execute("BEGIN")
            try:
                try:
                    payload = fleet_hub_model_roster.seat_usage(conn)
                except FleetHubError as exc:
                    request._send_json(400, {"error": str(exc)})
                    return
            finally:
                conn.rollback()
        elif path == "/preference":
            pref = _hub.get_run_preference(conn)
            payload = {"preference": {key: value for key, value in pref.items() if value is not None}}
        elif path == "/sessions":
            # One read snapshot, so the rows and the unknown nodes cannot straddle a concurrent write.
            prior_query_only = conn.execute("PRAGMA query_only").fetchone()[0]
            conn.execute("PRAGMA query_only=ON")
            conn.execute("BEGIN")
            try:
                sessions = fleet_hub_sessions.list_sessions(
                    conn,
                    include_all=include_all,
                    limit=limit + 1,
                    after_key=(after[0], after[1], after[2], after[3]) if after is not None else None,
                    key_order=True,
                    page_probe=True,
                )
                more = len(sessions) > limit
                sessions = sessions[:limit]
                next_cursor = (
                    fleet_hub_read_paging.encode_cursor(
                        hub.token,
                        path,
                        include_all,
                        tuple(
                            str(sessions[-1][field]) for field in ("node_id", "harness", "session_id", "repo_identity")
                        ),
                    )
                    if more and sessions
                    else None
                )
                payload = {
                    "sessions": sessions,
                    # Nodes whose native T3 observer stopped reporting: absent sessions are unknown, not zero.
                    **fleet_t3_health.unknown_view(conn, datetime.fromtimestamp(_hub._now_epoch(), timezone.utc)),
                }
                if next_cursor is not None:
                    payload["next_cursor"] = next_cursor
            finally:
                conn.rollback()
                conn.execute("PRAGMA query_only=ON" if prior_query_only else "PRAGMA query_only=OFF")
        elif path == "/owners":
            conn.execute("PRAGMA query_only=ON")
            view = fleet_owners.load_view(conn, now_epoch=_hub._now_epoch(), include_grokbot=is_admin)
            payload = fleet_owners.view_payload(view)
        elif path == "/policy/status":
            payload = fleet_hub_policy_api.read_status(conn)
        elif path == "/policy/inventory":
            fleet_model_inventory.ensure_schema(conn)
            payload = fleet_hub_policy_api.read_inventory(conn)
        elif path == "/policy":
            params = parse_qs(query)
            history = params.get("history", [""])[0].lower() in ("1", "true", "yes")
            limit_raw = params.get("limit", ["50"])[0]
            try:
                limit = int(limit_raw)
            except ValueError:
                request._send_json(
                    400,
                    fleet_hub_policy_api.FleetPolicyApiError("invalid-request", "limit must be an integer").payload(),
                )
                return
            payload = fleet_hub_policy_api.read_policy(conn, history=history, limit=limit)
        else:
            candidates = fleet_claim_display.list_display_claims_page(
                conn,
                include_all=include_all,
                after_key=(after[0], after[1], after[2]) if after is not None else None,
                limit=limit,
            )
            selected, next_cursor = fleet_hub_read_paging.page_rows(
                candidates,
                key=lambda candidate: candidate[0],
                after=None,
                limit=limit,
                secret=hub.token,
                endpoint=path,
                include_all=include_all,
            )
            payload = {"claims": [claim for _key, claim in selected]}
            if next_cursor is not None:
                payload["next_cursor"] = next_cursor
    except fleet_hub_read_paging.PagingError as exc:
        request._send_json(400, {"error": str(exc)})
        return
    except ClaimFenceError as exc:
        request._send_json(503, {"error": str(exc), "reason": exc.reason})
        return
    except fleet_claim_display.DisplayScanLimitError as exc:
        request._send_json(503, {"error": str(exc)})
        return
    except sqlite3.Error as exc:
        if sqlite_read_refused(exc):
            send_read_timeout(request)
        else:
            request._send_json(500, {"error": f"hub database error: {exc}"})
        return
    finally:
        conn.set_progress_handler(None, 0)
        conn.close()
    if read_expired(deadline):
        send_read_timeout(request)
        return
    request._send_json(200, payload)


def put_preference(request: Any, hub: HubContext) -> None:
    if request._bearer() is None:
        request._send_json(401, {"error": "unauthorized"})
        return
    conn = open_conn(request, hub)
    if conn is None:
        return
    try:
        caller = request._caller(conn)
        if caller is None:
            return
        is_admin, _node = caller
        if not is_admin:
            request._send_json(403, {"error": "the admin token is required to set run preference"})
            return
        parsed = request._read_api_body()
        if parsed is None:
            return
        body = parsed.get("preference") if isinstance(parsed, dict) and "preference" in parsed else parsed
        stored = _hub.set_run_preference(conn, body, updated_by="admin")
        payload = {"preference": {key: value for key, value in stored.items() if value is not None}}
    except FleetHubError as exc:
        request._send_json(400, {"error": str(exc)})
        return
    except sqlite3.Error as exc:
        request._send_json(500, {"error": f"hub database error: {exc}"})
        return
    finally:
        conn.close()
    request._send_json(200, payload)


def admit_post(request: Any, hub: HubContext, path: str, *, is_admin: bool) -> bool:
    """The per-path refusals that run before the body is read; ``False`` once refused."""
    # ``/policy``, ``/cloud`` and ``/grokbot`` decide admin writes per action, after the body.
    refusal = _ADMIN_POST_REFUSALS.get(path)
    if refusal is not None:
        if not is_admin:
            request._send_json(403, {"error": refusal})
            return False
    elif path in ("/events", "/claims", "/sessions", "/messages") and is_admin and not hub.allow_admin_writes:
        request._send_json(403, {"error": "the admin token may not post events or claims: " + _ADMIN_WRITE_HINT})
        return False
    return True


def post(
    request: Any,
    conn: sqlite3.Connection,
    hub: HubContext,
    path: str,
    parsed: Any,
    *,
    is_admin: bool,
    caller_node: str | None,
) -> tuple[int, dict[str, Any]] | None:
    """Dispatch an admitted ``POST``; ``None`` once a refusal has been sent."""
    if path == fleet_hub_master_roster.PATH:
        return fleet_hub_master_roster.publish(conn, parsed, db_path=hub.db_path)
    if path == "/mesh/identity":
        return 200, fleet_hub_identity.upload_identity(conn, parsed, storage_policy=hub.storage_policy)
    if path == "/mesh/statements":
        return 200, fleet_hub_identity.upload_statement(conn, parsed)
    if path == "/events":
        return 200, dict(_hub.store_events(conn, parsed, caller_node=caller_node))
    if path == "/claims":
        return _hub.handle_claim(conn, parsed, caller_node=caller_node)
    if path == "/sessions":
        return fleet_hub_sessions.handle_session(conn, parsed, caller_node=caller_node)
    if path == "/messages":
        return fleet_hub_messages.handle(
            conn,
            parsed,
            caller=caller_node,
            open_conn=lambda: hub.open_db(hub.db_path),
            source_ip=getattr(request, "upstream_client_address", request.client_address[0]),
            storage_policy=hub.storage_policy,
            authenticated_generation=_hub.hash_node_token(request._bearer() or ""),
        )
    if path == "/message-principals":
        return fleet_hub_messages.handle_principal_admin(conn, parsed)
    if path == "/cloud":
        if (
            is_admin
            and not hub.allow_admin_writes
            and (not isinstance(parsed, dict) or parsed.get("action") != "policy")
        ):
            request._send_json(
                403,
                {"error": "the admin token may not admit, bind, renew, or release cloud leases: " + _ADMIN_WRITE_HINT},
            )
            return None
        return _hub.handle_cloud(conn, parsed, caller_node=caller_node, config=hub.deck)
    if path == "/models":
        return _hub.handle_model_policy(conn, parsed, caller_node=caller_node)
    if path == "/policy":
        return _post_policy(request, conn, hub, parsed, is_admin=is_admin, caller_node=caller_node)
    if path == "/grokbot":
        if (
            is_admin
            and not hub.allow_admin_writes
            and (not isinstance(parsed, dict) or parsed.get("action") not in _GROKBOT_ADMIN_READS)
        ):
            request._send_json(
                403, {"error": "the admin token may not mutate the Grok Bot queue: " + _ADMIN_WRITE_HINT}
            )
            return None
        return fleet_hub_grokbot.handle_grokbot(conn, parsed, caller_node=caller_node, config=hub.deck)
    return _hub.handle_node_request(conn, parsed)


def _post_policy(
    request: Any,
    conn: sqlite3.Connection,
    hub: HubContext,
    parsed: Any,
    *,
    is_admin: bool,
    caller_node: str | None,
) -> tuple[int, dict[str, Any]] | None:
    if not isinstance(parsed, dict):
        request._send_json(400, {"error": {"code": "invalid-request", "message": "body is not valid JSON"}})
        return None
    action = parsed.get("action")
    if action in fleet_hub_policy_api.ADMIN_ACTIONS and not is_admin:
        message = "the admin token is required for policy document writes"
        request._send_json(403, {"error": {"code": "auth-failed", "message": message}})
        return None
    if action in fleet_hub_policy_api.NODE_ACTIONS and is_admin and not hub.allow_admin_writes:
        message = "the admin token may not resolve or prepare policy: " + _ADMIN_WRITE_HINT
        request._send_json(403, {"error": {"code": "auth-failed", "message": message}})
        return None
    return fleet_hub_policy_api.handle_policy(conn, parsed, caller_node=caller_node, is_admin=is_admin)
