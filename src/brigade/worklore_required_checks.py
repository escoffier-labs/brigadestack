"""Accept and project trusted required-check observations using Worklore events."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime
from typing import Any

from . import worklore_edges as edges
from . import worklore_ownership as ownership
from . import worklore_store as store
from .claude_actions_evidence import _provider_id, _repository, _timestamp
from .worklore_check_observer import (
    BRANCH,
    MAX_AGE_SECONDS,
    MAX_CHECKS,
    MAX_PREDECESSORS,
    WAIT_REASONS,
    WORKFLOW_PATH,
)
from .worklore_validate import TERMINAL_STATUSES

EVENT = "required-checks-observed"
MAX_EVENTS = 200
_PR = re.compile(r"https://github\.com/([^/]+/[^/]+)/pull/([1-9][0-9]{0,18})")


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _pr_link(conn: sqlite3.Connection, work_id: str) -> tuple[str, dict[str, Any]] | None:
    matches = []
    for link in store.list_links(conn, work_id):
        if link["link_type"] not in {"url", "github"} or not isinstance(link["url"], str):
            continue
        match = _PR.fullmatch(link["url"])
        if match:
            repo, number = _repository(match[1]), _provider_id(int(match[2]))
            if repo is not None and number is not None:
                matches.append((link, {"repository": repo, "pr_number": number}))
    if len(matches) != 1 or matches[0][0]["stale_at"] is not None:
        return None
    link, ref = matches[0]
    return link["link_id"], ref


def _predecessors(conn: sqlite3.Connection, work_id: str) -> tuple[Any, list[dict[str, Any]] | None]:
    """Group inherited and direct blockers, retaining identities of all binding edges."""
    if not edges._has_edges_table(conn):
        return [], []
    pending = [work_id]
    visited: set[str] = set()
    bindings: list[tuple[str, str, str, str]] = []
    blockers: set[str] = set()
    while pending:
        target = pending.pop()
        if target in visited:
            continue
        visited.add(target)
        rows = conn.execute(
            "SELECT edge_id, source_work_id, target_work_id, edge_type FROM work_edges "
            "WHERE target_work_id=? ORDER BY edge_id LIMIT ?",
            (target, 2 * MAX_PREDECESSORS + 1),
        ).fetchall()
        if len(bindings) + len(rows) > 2 * MAX_PREDECESSORS:
            return None, None
        for edge_id, source, child, kind in rows:
            bindings.append((edge_id, source, child, kind))
            if kind == "blocks":
                blockers.add(source)
            elif kind == "parent-child":
                pending.append(source)
            else:
                return None, None
    if len(blockers) > MAX_PREDECESSORS:
        return None, None
    refs = []
    versions = []
    missing = False
    for predecessor in sorted(blockers):
        item = store.get_item(conn, predecessor)
        link = _pr_link(conn, predecessor)
        versions.append((predecessor, item["version"], link))
        if link is None:
            missing = True
        else:
            refs.append({"work_id": predecessor, **link[1]})
    return [sorted(bindings), versions], None if missing else refs


def _latest(conn: sqlite3.Connection, work_id: str) -> tuple[str | None, dict[str, Any]]:
    row = conn.execute(
        "SELECT event_id, detail_json FROM work_events WHERE work_id=? AND event_type=? ORDER BY seq DESC LIMIT 1",
        (work_id, EVENT),
    ).fetchone()
    return (row[0], json.loads(row[1])) if row else (None, {})


def _snapshot(conn: sqlite3.Connection, work_id: str, now: str) -> tuple[str, bool, dict[str, Any]]:
    item = store.get_item(conn, work_id)
    holder = ownership._current(conn, work_id)
    link = _pr_link(conn, work_id)
    graph, predecessors = _predecessors(conn, work_id)
    active = (
        item["status"] not in TERMINAL_STATUSES
        and holder["state"] == "owned"
        and not ownership.expired(holder, now)
        and conn.execute(
            "SELECT 1 FROM nodes WHERE node_id=? AND revoked_at IS NULL", (holder["owner_node"],)
        ).fetchone()
        is not None
    )
    identity = {
        "work_id": work_id,
        "version": item["version"],
        "ownership_revision": holder["revision"],
        "ownership_generation": holder["generation"],
    }
    state = _digest([identity, active, link, graph])
    return state, active, {**identity, "link": link[1] if link else None, "predecessors": predecessors}


def _fresh(observed_at: object, now: str) -> bool:
    if not isinstance(observed_at, str):
        return False
    try:
        age = (datetime.fromisoformat(now) - datetime.fromisoformat(observed_at)).total_seconds()
    except (TypeError, ValueError):
        return False
    return 0 <= age <= MAX_AGE_SECONDS


def _view(conn: sqlite3.Connection, work_id: str, now: str) -> dict[str, Any]:
    state, active, binding = _snapshot(conn, work_id, now)
    latest_id, latest = _latest(conn, work_id)
    matching = active and latest.get("state") == state and _fresh(latest.get("observed_at"), now)
    recorded = matching and latest.get("waiting_reason") is None and bool(latest.get("checks"))
    reason = "observation-required"
    if matching:
        reason = latest.get("waiting_reason") or "current-comparison-required"
    return {
        "binding": {**binding, "token": _digest([state, latest_id])},
        "evidence_binding": _digest([state, latest_id, latest.get("fingerprint")]) if recorded else None,
        # Ordinary readback is advisory evidence. Only compare() can make a
        # call-local verdict after fresh GitHub reads.
        "state": "waiting",
        "subject": latest["subject"] if matching else None,
        "checks": latest["checks"] if matching else [],
        "waiting_reason": reason,
        "observed_at": latest["observed_at"] if matching else None,
    }


def read(conn: sqlite3.Connection, work_id: str) -> dict[str, Any]:
    with store._read_snapshot(conn):
        return _view(conn, work_id, store._utc_now())


def compare(
    conn: sqlite3.Connection,
    work_id: str,
    raw: object,
    *,
    actor_id: str,
    is_admin: bool,
    is_operator: bool,
) -> dict[str, Any]:
    """Return a call-local verdict for fresh identities supplied by a trusted observer.

    The Hub performs no GitHub I/O. Its read fence only makes the Worklore
    item, ownership, links, evidence revision, and comparison mutually
    consistent; it cannot make the independently read GitHub state atomic.
    """
    if not (is_admin or is_operator):
        raise store.WorkloreForbidden("operator token required", code="forbidden")
    body = ownership._object(raw, {"evidence_binding", "observed_at", "subject"})
    evidence_binding = body["evidence_binding"]
    if evidence_binding is not None and (
        not isinstance(evidence_binding, str) or not re.fullmatch(r"[0-9a-f]{64}", evidence_binding)
    ):
        raise ownership._invalid("invalid evidence binding")
    stamp = _timestamp(body["observed_at"])
    subject = _subject(body["subject"])
    if stamp is None:
        raise ownership._invalid("invalid current comparison timestamp")
    with store._read_snapshot(conn):
        if not is_admin:
            ownership._enrolled(conn, actor_id)
        now = store._utc_now()
        state, active, binding = _snapshot(conn, work_id, now)
        latest_id, latest = _latest(conn, work_id)
        recorded_binding = _digest([state, latest_id, latest.get("fingerprint")])
        valid = (
            active
            and binding["link"] is not None
            and latest.get("state") == state
            and latest.get("waiting_reason") is None
            and bool(latest.get("checks"))
            and _fresh(latest.get("observed_at"), now)
            and _fresh(stamp, now)
            and evidence_binding == recorded_binding
            and subject is not None
            and subject["predecessors"] is not None
            and subject == latest.get("subject")
        )
        if valid:
            _assert_subject(subject, binding)
        return {
            "state": "green" if valid else "waiting",
            "waiting_reason": None if valid else "current-comparison-mismatch",
            "subject": subject if valid else None,
            "checks": latest["checks"] if valid else [],
            "observed_at": stamp,
        }


def _ref(raw: Any) -> dict[str, Any]:
    repo = _repository(raw["repository"])
    if repo is None or repo != raw["repository"] or _provider_id(raw["pr_number"]) is None:
        raise ownership._invalid("invalid pull request reference")
    return {"repository": raw["repository"], "pr_number": raw["pr_number"]}


def _subject(raw: object) -> dict[str, Any] | None:
    if raw is None:
        return None
    subject = ownership._object(
        raw,
        {"repository", "pr_number", "target_branch", "target_base_sha", "head_sha", "pr_head_tree_sha", "predecessors"},
    )
    _ref(subject)
    branch = ownership._text(subject["target_branch"], "target_branch", 255)
    if not BRANCH.fullmatch(branch):
        raise ownership._invalid("invalid target branch")
    for key in ("target_base_sha", "head_sha", "pr_head_tree_sha"):
        subject[key] = ownership._source_revision(subject[key])
    if subject["predecessors"] is not None:
        for row in ownership._array(subject["predecessors"], MAX_PREDECESSORS):
            ref = ownership._object(row, {"work_id", "repository", "pr_number", "merge_sha"})
            _ref(ref)
            ownership._reference(ref["work_id"])
            ownership._source_revision(ref["merge_sha"])
    return subject


def _proofs(raw: object) -> list[dict[str, Any]]:
    result = []
    contexts: set[str] = set()
    check_ids: set[int] = set()
    fields = {"app_id", "workflow_id", "check_run_id", "run_id", "run_attempt", "job_id"}
    for row in ownership._array(raw, MAX_CHECKS):
        proof = ownership._object(
            row,
            fields | {"context", "workflow_path", "workflow_blob", "actions_commit_sha", "actions_tree_sha"},
        )
        context = ownership._text(proof["context"], "context", 255)
        if any(_provider_id(proof[field]) is None for field in fields):
            raise ownership._invalid("invalid check provenance identity")
        if not WORKFLOW_PATH.fullmatch(ownership._text(proof["workflow_path"], "workflow_path", 128)):
            raise ownership._invalid("invalid check workflow path")
        ownership._source_revision(proof["workflow_blob"])
        ownership._source_revision(proof["actions_commit_sha"])
        ownership._source_revision(proof["actions_tree_sha"])
        if context in contexts or proof["check_run_id"] in check_ids:
            raise ownership._invalid("duplicate required check provenance")
        contexts.add(context)
        check_ids.add(proof["check_run_id"])
        result.append(proof)
    return result


def _parse(raw: object) -> dict[str, Any]:
    body = ownership._object(raw, {"binding", "observed_at", "subject", "checks", "waiting_reason"})
    token = body["binding"]
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{64}", token):
        raise ownership._invalid("invalid observation binding")
    stamp = _timestamp(body["observed_at"])
    if stamp is None:
        raise ownership._invalid("invalid observation timestamp")
    body["observed_at"] = stamp
    body["subject"] = _subject(body["subject"])
    body["checks"] = _proofs(body["checks"])
    reason = body["waiting_reason"]
    if reason is None:
        if body["subject"] is None or body["subject"]["predecessors"] is None or not body["checks"]:
            raise ownership._invalid("complete observation requires candidate and check provenance")
    elif not isinstance(reason, str) or reason not in WAIT_REASONS or body["checks"]:
        raise ownership._invalid("invalid waiting observation")
    return body


def _assert_subject(subject: dict[str, Any] | None, binding: dict[str, Any]) -> None:
    if subject is None:
        return
    predecessors = subject["predecessors"]
    if _ref(subject) != binding["link"] or (
        predecessors is not None
        and [{key: value for key, value in ref.items() if key != "merge_sha"} for ref in predecessors]
        != binding["predecessors"]
    ):
        raise store.WorkloreConflict("observation subject differs from current links", code="version-conflict")


def accept(
    conn: sqlite3.Connection,
    work_id: str,
    raw: object,
    *,
    idempotency_key: object,
    actor_id: str,
    is_admin: bool,
    is_operator: bool,
) -> dict[str, Any]:
    """Accept only from the existing operator trust boundary and recheck the snapshot under CAS."""
    if not (is_admin or is_operator):
        raise store.WorkloreForbidden("operator token required", code="forbidden")
    if not idempotency_key:
        raise ownership._invalid("Idempotency-Key is required", code="idempotency-key-required")
    key = ownership._reference(idempotency_key)
    body = _parse(raw)
    principal = "admin" if is_admin else "operator"
    event_id = "checks-" + _digest([principal, actor_id, key])
    fingerprint = _digest(body)

    def write() -> dict[str, Any]:
        if not is_admin:
            ownership._enrolled(conn, actor_id)
        now = store._utc_now()
        state, active, binding = _snapshot(conn, work_id, now)
        replay = conn.execute(
            "SELECT detail_json FROM work_events WHERE work_id=? AND event_id=? AND event_type=?",
            (work_id, event_id, EVENT),
        ).fetchone()
        if replay is not None:
            if json.loads(replay[0])["fingerprint"] != fingerprint:
                raise store.WorkloreConflict(
                    "observation key conflicts with recorded request", code="idempotency-conflict"
                )
            return _view(conn, work_id, now)
        latest_id, _ = _latest(conn, work_id)
        if (
            not active
            or binding["link"] is None
            or body["binding"] != _digest([state, latest_id])
            or not _fresh(body["observed_at"], now)
        ):
            raise store.WorkloreConflict("check observation binding is stale", code="version-conflict")
        _assert_subject(body["subject"], binding)
        # Bound immutable history per item while reserving regular ownership and lifecycle writes.
        count = conn.execute(
            "SELECT COUNT(*) FROM work_events WHERE work_id=? AND event_type=?", (work_id, EVENT)
        ).fetchone()[0]
        if count >= MAX_EVENTS:
            raise store.WorkloreConflict("check observation capacity exhausted", code="ownership-capacity-exhausted")
        detail = {
            **body,
            "state": state,
            "fingerprint": fingerprint,
            "item_version": binding["version"],
            "ownership_revision": binding["ownership_revision"],
            "ownership_generation": binding["ownership_generation"],
        }
        conn.execute(
            "INSERT INTO work_events "
            "(work_id, event_id, event_type, actor_type, actor_id, node_id, detail_json, occurred_at, received_at, seq) "
            f"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, {store._EVENT_SEQ_SQL})",
            (
                work_id,
                event_id,
                EVENT,
                "operator",
                actor_id,
                None if is_admin else actor_id,
                json.dumps(detail),
                body["observed_at"],
                now,
            ),
        )
        return _view(conn, work_id, now)

    return store._in_transaction(conn, write)
