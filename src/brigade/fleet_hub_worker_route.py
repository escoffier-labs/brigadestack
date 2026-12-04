"""Authorization and recovery lookup for local worker memory dispatch."""

from __future__ import annotations

from datetime import datetime
import hashlib
import re
import sqlite3
from typing import Any, Callable, Mapping

from .fleet_hub import FleetHubForbidden
from .fleet_model_roster import canonical_json


def request_digest(request: Mapping[str, Any]) -> str:
    material = {
        "consumer": request.get("consumer"),
        "repo_identity": request.get("repo_identity"),
        "session_id": request.get("session_id"),
        "origin": request.get("origin"),
        "workload": request.get("workload"),
        "machine": request.get("machine"),
        "seat": request.get("seat"),
        "override_reason": request.get("override_reason"),
        "work_id": request.get("work_id"),
    }
    if request.get("worker_memory"):
        material["worker_memory"] = True
    return "sha256:" + hashlib.sha256(canonical_json(material).encode("ascii")).hexdigest()


def _worker_enrollment(conn: sqlite3.Connection, node: str, generation: str | None) -> str:
    row = conn.execute(
        "SELECT created_at FROM nodes WHERE node_id=? AND token_sha256=? AND revoked_at IS NULL",
        (node, generation),
    ).fetchone()
    if row is None:
        raise FleetHubForbidden("worker memory authority is unavailable")
    return str(row[0])


def _worker_route_attempt(session: object) -> tuple[str, str, str]:
    if not isinstance(session, str):
        raise FleetHubForbidden("worker memory authority is unavailable")
    match = re.fullmatch(r"([A-Za-z0-9._-]{1,128}):([A-Za-z0-9._-]{1,128}):([1-9][0-9]{0,17})", session)
    if match is None:
        raise FleetHubForbidden("worker memory authority is unavailable")
    return match[1], match[2], match[3]


def worker_route_proof(
    conn: sqlite3.Connection, body: Mapping[str, Any], node: str, generation: str | None
) -> dict[str, Any]:
    session = body.get("session_id")
    _worker_route_attempt(session)
    _worker_enrollment(conn, node, generation)
    rows = conn.execute(
        """SELECT d.decision_id,d.selected_seat,a.attempt_id,a.enrolled_at
           FROM fleet_route_decisions d
           JOIN worker_memory_admissions a ON a.decision_id=d.decision_id AND a.node_id=d.origin_node
           WHERE d.origin_node=? AND d.consumer='brigade-run' AND d.session_id=?""",
        (node, session),
    ).fetchall()
    if len(rows) != 1:
        raise FleetHubForbidden("worker memory authority is unavailable")
    decision, seat, qualified_attempt, enrolled = rows[0]
    return {"decision_id": decision, "seat": seat, "qualified_attempt": qualified_attempt, "enrolled_at": enrolled}


def authorize_attempt(
    conn: sqlite3.Connection, parsed: Mapping[str, Any], caller: str, node_generation: str | None
) -> tuple[str | None, tuple[str, str, str] | None]:
    enrollment = None
    worker_attempt = None
    if parsed.get("worker_memory"):
        if parsed["consumer"] != "brigade-run" or parsed["decision_id"]:
            raise FleetHubForbidden("worker memory authority is unavailable")
        enrollment = _worker_enrollment(conn, caller, node_generation)
        worker_attempt = _worker_route_attempt(parsed["session_id"])
    return enrollment, worker_attempt


def prebind(
    conn: sqlite3.Connection,
    parsed: Mapping[str, Any],
    document: Mapping[str, Any],
    caller: str,
    worker_attempt: tuple[str, str, str],
    selected_row: Mapping[str, Any],
    decision_id: str,
    enrollment: str | None,
    node_generation: str | None,
    now: datetime,
    expires_at: str,
    parse_stamp: Callable[[str], datetime | None],
    mint: Callable[[str], str],
) -> None:
    run, _requested, attempt = worker_attempt
    repo = parsed["repo_identity"]
    memory = document.get("memory", {}).get("local_worker_reads", {})
    if repo is None or repo not in memory.get(caller, {}).get("repositories", []):
        raise FleetHubForbidden("worker memory authority is unavailable")
    selected_seat = selected_row["seat"]
    qualified = f"{selected_seat}:{attempt}"
    pending = conn.execute(
        """SELECT EXISTS(SELECT 1 FROM worker_memory_admissions a
           JOIN fleet_route_decisions d ON d.decision_id=a.decision_id
           WHERE a.run_id=? AND a.node_id=?
             AND (a.ended_ms IS NULL OR a.attempt_id=? OR d.session_id=?))""",
        (run, caller, qualified, parsed["session_id"]),
    ).fetchone()[0]
    if pending or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", selected_seat):
        raise FleetHubForbidden("worker memory authority is unavailable")
    deadline = parse_stamp(expires_at)
    assert deadline is not None and enrollment is not None and node_generation is not None
    conn.execute(
        """INSERT INTO worker_memory_admissions
           (admission_id,decision_id,run_id,attempt_id,node_id,enrolled_at,generation,repo,deadline_ms,created_ms)
           VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (
            mint("adm-"),
            decision_id,
            run,
            qualified,
            caller,
            enrollment,
            node_generation,
            repo,
            int(deadline.timestamp() * 1000),
            int(now.timestamp() * 1000),
        ),
    )
