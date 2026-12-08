"""Read-only impact preview for checked, journaled local handoff writes."""

from __future__ import annotations

import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime
from functools import cache
from pathlib import Path, PurePosixPath
from typing import Any, TypeGuard

from . import causal_receipt, dirfd, handoff_origin, memory_care_journal as journal
from . import receipts_lineage, run_journal, run_lifecycle, runs_cmd
from .projection.kernel import content_digest

SCHEMA = "brigade.memory_rollback_preview.v1"
MAX_DECISIONS = 500
MAX_PATHS_PER_DECISION = 64
MAX_BRANCH_DEPTH = 16
MAX_BRANCH_LOOKUPS = 64
SHA256 = re.compile(r"[0-9a-f]{64}")


def _records(target: Path, gaps: set[str]) -> list[dict[str, Any]]:
    root = target / journal.JOURNAL_REL
    try:
        parent = dirfd.open_directory_chain(root, writable=False)
        try:
            names = dirfd.child_names(parent, MAX_DECISIONS + 1)
        finally:
            os.close(parent)
    except FileNotFoundError:
        gaps.add("journal_missing")
        return []
    except OSError:
        gaps.add("journal_unreadable")
        return []
    if len(names) > MAX_DECISIONS:
        # A partial directory enumeration has no reliable chronological boundary.
        gaps.add("journal_truncated")
        return []

    records = []
    for name in names:
        if not re.fullmatch(journal.DECISION_ID, name):
            continue
        row = receipts_lineage.read_local_json(root / name / "decision.json")
        if row is None:
            gaps.add("journal_record_unavailable")
            continue
        status = row.get("status")
        if status != "committed":
            if status in ("pending", "prepared"):
                gaps.add("journal_write_in_progress")
            elif status != "abandoned":
                gaps.add("legacy_journal_record")
            continue
        try:
            _validate_row(row, name)
            records.append(row)
        except (TypeError, ValueError):
            gaps.add("journal_record_unavailable")
    if not records:
        gaps.add("no_committed_decisions")
    return sorted(records, key=lambda row: (datetime.fromisoformat(row["created_at"]), row["decision_id"]))


def _validate_row(row: dict[str, Any], name: str) -> None:
    paths = row.get("paths")
    after = row.get("after_sha256")
    absent = row.get("before_absent")
    stamp = row.get("created_at")
    if (
        row.get("decision_id") != name
        or not isinstance(stamp, str)
        or datetime.fromisoformat(stamp).utcoffset() is None
        or not isinstance(paths, list)
        or not 0 < len(paths) <= MAX_PATHS_PER_DECISION
        or not isinstance(after, dict)
        or not isinstance(absent, list)
        or len(absent) != len(paths)
        or not all(type(missing) is bool for missing in absent)
    ):
        raise ValueError("invalid journal row")
    for path in paths:
        if (
            not isinstance(path, str)
            or len(path.encode("utf-8")) > 4096
            or path != PurePosixPath(path).as_posix()
            or path not in after
            or (after[path] is not None and not (isinstance(after[path], str) and SHA256.fullmatch(after[path])))
        ):
            raise ValueError("invalid journal path or digest")
        for part in path.split("/"):
            try:
                dirfd.validate_component(part)
            except OSError as exc:
                raise ValueError("invalid journal path") from exc
    if len(set(paths)) != len(paths):
        raise ValueError("repeated path within one decision")


def _branch_parent(target: Path, run_id: str) -> tuple[str | None, bool]:
    """Check the explicit branch point and the child's recorded creation event."""
    root = target / ".brigade" / "runs"
    run = root / run_id
    metadata = receipts_lineage.read_local_json(run / "run.json")
    if metadata is None:
        return None, False
    lineage = runs_cmd._lineage(metadata)
    if lineage is None or lineage.get("kind") != "child":
        return None, metadata.get("lineage") is None
    parent = lineage.get("parent_run_id")
    point = lineage.get("branch_point_event_id")
    prefix = lineage.get("shared_prefix")
    if (
        not isinstance(parent, str)
        or not receipts_lineage.safe_local_id(parent)
        or not runs_cmd._is_bare_run_id(parent)
        or parent == run_id
    ):
        return None, False
    if not receipts_lineage.safe_local_id(point) or not isinstance(prefix, dict):
        return None, False
    try:
        child = run_journal.read_journal_bounded(run_lifecycle._journal_path(run), no_follow_chain=True)
        ancestor = run_journal.read_journal_bounded(run_lifecycle._journal_path(root / parent), no_follow_chain=True)
    except (OSError, ValueError, RecursionError, run_journal.RunJournalError):
        return None, False
    if child.partial_tail is not None or child.chain_errors or not child.events:
        return None, False
    if ancestor.partial_tail is not None or ancestor.chain_errors:
        return None, False
    created = next((entry for entry in child.events if entry.event_type == "run.created"), None)
    if created is None or created.run_id != run_id or created.idempotency_key != f"runs-child:{parent}:{point}":
        return None, False
    event = next((entry for entry in ancestor.events if entry.event_id == point and entry.run_id == parent), None)
    if event is None or prefix != {
        "event_sequence": event.sequence,
        "event_digest": event.event_digest,
        "previous_digest": event.previous_digest,
    }:
        return None, False
    return parent, True


def _decisions(
    target: Path, records: list[dict[str, Any]], subject: tuple[str, str], gaps: set[str]
) -> list[tuple[dict[str, Any], str]]:
    resolution: dict[str, Any] = {}
    local_resolve = receipts_lineage.local_resolver(target, report=resolution)

    @cache
    def resolve(kind: str, artifact_id: str):
        if resolve.cache_info().misses > receipts_lineage.MAX_RESOLUTIONS:
            gaps.add("lineage_truncated")
            return None
        return local_resolve(kind, artifact_id)

    @cache
    def branch_parent(run_id: str) -> tuple[str | None, bool]:
        if branch_parent.cache_info().misses > MAX_BRANCH_LOOKUPS:
            gaps.add("lineage_truncated")
            return None, False
        return _branch_parent(target, run_id)

    def branches(run_ids: set[str]) -> tuple[set[str], bool]:
        parents = set()
        complete = True
        for run_id in run_ids:
            seen = {run_id}
            for _ in range(MAX_BRANCH_DEPTH):
                parent, checked = branch_parent(run_id)
                if not checked or parent in seen:
                    complete = False
                    break
                if parent is None:
                    break
                parents.add(parent)
                seen.add(parent)
                run_id = parent
            else:
                gaps.add("lineage_truncated")
                complete = False
        return parents, complete

    query_runs = {subject[1]} if subject[0] == "run" else set()
    query_parents, query_complete = branches(query_runs)
    if not query_complete or (not query_parents and resolve(*subject) is None and subject[0] != "handoff"):
        gaps.add("subject_lineage_unavailable")

    result = []
    for row in records:
        receipt = row.get("handoff_receipt")
        if row.get("kind") != "inbox" or row.get("decision") != "content-policy":
            status = "outside_coverage"
        elif not _checked_handoff_shape(receipt):
            status = "unknown"
            gaps.add("unbound_or_legacy_decisions")
        else:
            hops = causal_receipt.walk_ancestors(receipt, resolve, require_recorded_digest=True)
            available = {(hop["kind"], hop["id"]) for hop in hops if hop["status"] == "ok"}
            available.add(("handoff", receipt["subject"]["id"]))
            missing_ancestor = any(hop["status"] != "ok" for hop in hops)
            if missing_ancestor:
                gaps.add("ancestor_unavailable")
            if subject in available:
                status = "attributable"
            else:
                run_ids = {artifact_id for kind, artifact_id in available if kind == "run"}
                parent_ids, branches_complete = branches(run_ids) if query_runs else (set(), True)
                shared = bool((query_runs | query_parents) & (run_ids | parent_ids))
                if shared:
                    status = "shared_derivation"
                elif not branches_complete or not query_complete or missing_ancestor:
                    status = "unknown"
                    gaps.add("ancestor_unavailable")
                else:
                    status = "unrelated"
        result.append((row, status))
    if resolution.get("truncated"):
        gaps.add("lineage_truncated")
    return result


def _checked_handoff_shape(receipt: Any) -> TypeGuard[dict[str, Any]]:
    try:
        if causal_receipt.validate_receipt(receipt) or receipt["subject"]["kind"] != "handoff":
            return False
        parents = receipt["parents"]
        return (
            receipts_lineage.safe_local_id(receipt["subject"]["id"])
            and isinstance(parents, list)
            and len(parents) == 1
            and "parent_manifest" not in receipt
            and parents[0]["relation"] == "handed_off_from"
            and parents[0]["kind"] != "handoff"
            and parents[0]["link"] == "recorded"
            and SHA256.fullmatch(parents[0].get("digest") or "") is not None
        )
    except (KeyError, ValueError, TypeError, RecursionError):
        return False


def _revision(target: Path, gaps: set[str], path: str, row: dict[str, Any], status: str) -> dict[str, Any]:
    index = row["paths"].index(path)
    before: dict[str, Any] = {"before_sha256": None}
    if not row["before_absent"][index]:
        try:
            image = target / journal.JOURNAL_REL / row["decision_id"] / "before" / f"{index}.bin"
            before["before_sha256"] = content_digest(
                handoff_origin.read_handoff(image, max_bytes=receipts_lineage.MAX_ARTIFACT_BYTES)
            )
        except (OSError, ValueError):
            before = {"before_unknown": True}
            gaps.add("before_image_unavailable")
    return {
        "decision_id": row["decision_id"],
        "created_at": datetime.fromisoformat(row["created_at"]).isoformat(),
        "attribution": status,
        **before,
        "after_sha256": row["after_sha256"][path],
    }


def _paths(target: Path, records: list[tuple[dict[str, Any], str]], gaps: set[str]) -> list[dict[str, Any]]:
    matched_paths = {
        path for row, status in records if status in {"attributable", "shared_derivation"} for path in row["paths"]
    }
    timeline: dict[str, list[tuple[dict[str, Any], str]]] = defaultdict(list)
    for row, status in records:
        for path in matched_paths.intersection(row["paths"]):
            timeline[path].append((row, status))

    reports = []
    for path, history in timeline.items():
        writes = [(row, status) for row, status in history if status in {"attributable", "shared_derivation"}]
        first = datetime.fromisoformat(writes[0][0]["created_at"])
        later = [
            (row, status)
            for row, status in history
            if status not in {"attributable", "shared_derivation"} and datetime.fromisoformat(row["created_at"]) > first
        ]
        report: dict[str, Any] = {
            "path_id": content_digest(path.encode("utf-8")),
            "writes": [_revision(target, gaps, path, row, status) for row, status in writes],
            "later_writes": [_revision(target, gaps, path, row, status) for row, status in later],
        }
        try:
            raw = handoff_origin.read_handoff(target / path, max_bytes=receipts_lineage.MAX_ARTIFACT_BYTES)
            live = content_digest(raw)
        except FileNotFoundError:
            live = None
        except (OSError, ValueError):
            reports.append({**report, "live": "unknown"})
            gaps.add("live_revision_unavailable")
            continue
        latest_stamp = datetime.fromisoformat(history[-1][0]["created_at"])
        latest = {
            row["after_sha256"][path] for row, _ in history if datetime.fromisoformat(row["created_at"]) == latest_stamp
        }
        if len(latest) != 1:
            gaps.add("journal_order_unknown")
        reports.append(
            {
                **report,
                "live_sha256": live,
                "live": "unknown" if len(latest) != 1 else ("matches_journal" if live in latest else "drift"),
            }
        )
    return sorted(reports, key=lambda report: report["path_id"])


def preview(*, target: Path, subject: str) -> dict[str, Any]:
    identity = receipts_lineage.local_subject(subject)
    target = target.expanduser().absolute()
    gaps = {"limited_producer_coverage"}
    records = _decisions(target, _records(target, gaps), identity, gaps)
    paths = _paths(target, records, gaps)
    return {
        "schema": SCHEMA,
        "schema_version": 1,
        "subject_kind": identity[0],
        "subject_id_sha256": content_digest(identity[1].encode("ascii")),
        "paths": paths,
        "coverage": {
            "status": "partial",
            "gaps": sorted(gaps),
            "unknown_decisions": sum(status == "unknown" for _, status in records),
        },
    }


def command(*, target: Path, subject: str, json_output: bool) -> int:
    try:
        result = preview(target=target, subject=subject)
    except ValueError:
        print("error: subject must use a known artifact kind and safe id", file=sys.stderr)
        return 2
    if json_output:
        print(json.dumps(result, sort_keys=True))
        return 0
    print(f"Rollback preview for {result['subject_kind']} receipt")
    print(f"Coverage: partial ({', '.join(result['coverage']['gaps'])})")
    print(f"Decisions with unknown attribution: {result['coverage']['unknown_decisions']}")
    for path in result["paths"]:
        print(f"Path SHA256 {path['path_id']} (live: {path['live']})")
        writes = sorted(
            [*path["writes"], *path["later_writes"]],
            key=lambda write: (datetime.fromisoformat(write["created_at"]), write["decision_id"]),
        )
        for write in writes:
            before = write.get("before_sha256") or ("unknown" if write.get("before_unknown") else "absent")
            after = write["after_sha256"] or "absent"
            print(f"  {write['decision_id']} {write['attribution']}: {before} -> {after}")
    return 0
