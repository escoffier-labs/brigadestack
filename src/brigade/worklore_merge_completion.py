"""Atomically accept actual-merge evidence and complete a Worklore item."""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from . import worklore_ownership as ownership
from . import worklore_required_checks as checks
from . import worklore_store as store
from .claude_actions_evidence import _timestamp
from .worklore_merge_observer import WAIT_REASONS
from .worklore_store_operations import _completion_evidence
from .worklore_validate import TERMINAL_STATUSES, completion_path

EVENT = "github-merge-observed"


SUBJECT_FIELDS = {
    "repository",
    "pr_number",
    "target_branch",
    "target_base_sha",
    "head_sha",
    "pr_head_tree_sha",
    "predecessors",
}
MERGE_FIELDS = {"merge_sha", "merge_tree_sha", "merged_at", "target_tip_sha", "parents"}


def _checks_current(state: str, active: bool, latest: dict[str, Any], now: str) -> bool:
    subject = latest.get("subject")
    return (
        active
        and latest.get("state") == state
        and latest.get("waiting_reason") is None
        and bool(latest.get("checks"))
        and checks._fresh(latest.get("observed_at"), now)
        and isinstance(subject, dict)
        and isinstance(subject.get("predecessors"), list)
    )


def read(conn: sqlite3.Connection, work_id: str) -> dict[str, Any]:
    """Return the revision-fenced input needed by the trusted GitHub observer."""
    with store._read_snapshot(conn):
        now = store._utc_now()
        state, active, binding = checks._snapshot(conn, work_id, now)
        latest_id, latest = checks._latest(conn, work_id)
        usable = _checks_current(state, active, latest, now)
        return {
            "state": "waiting",
            "waiting_reason": "merge-observation-required" if usable else "required-checks-not-current",
            "binding": {
                **binding,
                "token": checks._digest([state, latest_id, latest.get("fingerprint")]),
                "check_subject": latest.get("subject") if usable else None,
                "actions_commit_shas": [row["actions_commit_sha"] for row in latest.get("checks", [])]
                if usable
                else [],
            },
        }


def _parse(raw: object) -> dict[str, Any]:
    body = ownership._object(raw, {"binding", "observed_at", "merge", "waiting_reason"})
    if not isinstance(body["binding"], str) or not re.fullmatch(r"[0-9a-f]{64}", body["binding"]):
        raise ownership._invalid("invalid merge binding")
    stamp = _timestamp(body["observed_at"])
    if stamp is None:
        raise ownership._invalid("invalid merge timestamp")
    reason = body["waiting_reason"]
    if reason is not None:
        if not isinstance(reason, str) or reason not in WAIT_REASONS or body["merge"] is not None:
            raise ownership._invalid("invalid waiting merge observation")
        return {**body, "observed_at": stamp}
    merge = ownership._object(body["merge"], SUBJECT_FIELDS | MERGE_FIELDS)
    checks._subject({field: merge[field] for field in SUBJECT_FIELDS})
    for field in ("merge_sha", "merge_tree_sha", "target_tip_sha"):
        ownership._source_revision(merge[field])
    merged_at = _timestamp(merge["merged_at"])
    if merged_at is None:
        raise ownership._invalid("invalid GitHub merge timestamp")
    merge["merged_at"] = merged_at
    parents = ownership._array(merge["parents"], 2)
    if not parents:
        raise ownership._invalid("merge commit requires one or two parents")
    for parent in parents:
        ownership._source_revision(parent)
    return {**body, "observed_at": stamp, "merge": merge}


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
    """Commit exactly one merge-backed completion after all fences are rechecked."""
    if not (is_admin or is_operator):
        raise store.WorkloreForbidden("operator token required", code="forbidden")
    key = ownership._reference(idempotency_key)
    body = _parse(raw)
    event_id = "merge-" + checks._digest(["admin" if is_admin else "operator", actor_id, key])
    fingerprint = checks._digest(body)

    def write() -> dict[str, Any]:
        if not is_admin:
            ownership._enrolled(conn, actor_id)
        replay = conn.execute(
            "SELECT detail_json FROM work_events WHERE work_id=? AND event_id=? AND event_type=?",
            (work_id, event_id, EVENT),
        ).fetchone()
        if replay:
            if json.loads(replay[0])["fingerprint"] != fingerprint:
                raise store.WorkloreConflict("merge key conflicts with recorded request", code="idempotency-conflict")
            return store.get_item(conn, work_id)
        now = store._utc_now()
        state, active, binding = checks._snapshot(conn, work_id, now)
        latest_id, latest = checks._latest(conn, work_id)
        expected = checks._digest([state, latest_id, latest.get("fingerprint")])
        if body["waiting_reason"] is not None:
            raise store.WorkloreConflict(body["waiting_reason"], code="version-conflict")
        if (
            not _checks_current(state, active, latest, now)
            or body["binding"] != expected
            or not checks._fresh(body["observed_at"], now)
        ):
            raise store.WorkloreConflict("merge observation binding is stale", code="version-conflict")
        subject, merge = latest["subject"], body["merge"]
        checks._assert_subject(subject, binding)
        base, head = subject["target_base_sha"], subject["head_sha"]
        if (
            {field: merge[field] for field in SUBJECT_FIELDS} != subject
            or merge["parents"] not in ([base], [base, head])
            or merge["merge_tree_sha"] != subject["pr_head_tree_sha"]
            or merge["merge_sha"] in {base, head, *(row["actions_commit_sha"] for row in latest["checks"])}
        ):
            raise store.WorkloreConflict("merge differs from required-check subject", code="version-conflict")
        for predecessor in subject["predecessors"]:
            if store.get_item(conn, predecessor["work_id"])["status"] not in TERMINAL_STATUSES:
                raise store.WorkloreConflict("merge dependency is not terminal", code="open-blockers")
        current = store.get_item(conn, work_id)
        path = completion_path(current["status"])
        if path is None:
            raise store.WorkloreConflict("item cannot be completed", code="invalid-transition")
        refs = _completion_evidence([f"github-merge-{merge['merge_sha']}"])
        version = current["version"]
        for step in path:
            store._transition_locked(
                conn,
                work_id,
                to_status=step,
                expected_version=version,
                actor_id=actor_id,
                actor_type="operator",
                node_id=None if is_admin else actor_id,
                now=now,
            )
            version += 1
        store._append_event(
            conn,
            work_id=work_id,
            event_type="completion-recorded",
            from_status=current["status"],
            to_status=path[-1],
            actor_type="operator",
            actor_id=actor_id,
            now=now,
            node_id=None if is_admin else actor_id,
            detail={"path": path, "evidence_refs": refs},
        )
        conn.execute(
            "INSERT INTO work_events (work_id,event_id,event_type,from_status,to_status,actor_type,actor_id,node_id,run_id,detail_json,occurred_at,received_at,seq) "
            f"VALUES (?,?,?,?,?,?,?,?,?,?,?,?,{store._EVENT_SEQ_SQL})",
            (
                work_id,
                event_id,
                EVENT,
                current["status"],
                path[-1],
                "operator",
                actor_id,
                None if is_admin else actor_id,
                None,
                json.dumps({"fingerprint": fingerprint, "merge": merge}),
                body["observed_at"],
                now,
            ),
        )
        return store.get_item(conn, work_id)

    return store._in_transaction(conn, write)
