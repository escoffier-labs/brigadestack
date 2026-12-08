"""Explicit instruction moves and exact undo through the memory-care journal."""

from __future__ import annotations

import base64
import re
import stat
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from . import instruction_moved_cards, instruction_overflow, instruction_reconcile as repair, instruction_trim as trim
from . import memory_care_journal as journal
from .bounded_read import read_regular_file
from .card_identity import mint_card_id
from .inbox_lock import InboxLockTimeout
from .instruction_inventory import INSPECTION_CEILING, REPORT_MARKER, InstructionFile, InstructionsConfig, discover
from .instruction_inventory import _MARKER_LINES, load_instructions_config
from .instruction_sections import FILE_KEY, POINTER_LINE, parse, pointer_spans
from .memory_care_plan import derived_fresh_until
from .memory_cmd import MemoryCareConfig, _config_or_default
from .memory_paths import read_only_pattern
from .projection import kernel

_CARD_FOLDER = trim.CARD_DIR.rstrip("/")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_PHASE = re.compile(rf"care-({journal.DECISION_ID})-(?:prepare|finish|repair)")


def _now() -> datetime:
    return datetime.now(timezone.utc)


class _Refused(journal.JournalConflict):
    """A stable reason code, safe to include in a stage row."""


def card_folder(target: Path) -> Path:
    try:
        folder = journal.safe_path(target, _CARD_FOLDER)
        for parent in (folder, folder.parent, folder.parent.parent):
            if parent.exists() and not parent.is_dir():
                raise _Refused("card-folder-unsafe")
    except journal.SymlinkPath as exc:
        raise _Refused("card-folder-unsafe") from exc
    return folder


def _document_path(file: InstructionFile, target: Path, care: MemoryCareConfig, repository_depth: bool) -> str:
    if repository_depth or file.excluded or file.file_class != "append" or file.level not in ("workspace", "config"):
        raise _Refused("report-only")
    try:
        rel = file.real_path.relative_to(target).as_posix()
    except ValueError:
        raise _Refused("outside-target") from None
    # The journal and the card tree are transaction destinations, not sources.
    if Path(rel).parts[0] in (".brigade", ".git") or rel.startswith(trim.CARD_DIR):
        raise _Refused("report-only")
    if any(read_only_pattern(path, care.read_only_paths) for path in (rel, *file.paths)):
        raise _Refused("read-only")
    if not file.exists or not file.size_known or file.skip_reason:
        raise _Refused(file.skip_reason or "file-unavailable")
    path = journal.safe_path(target, rel)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise _Refused("file-unsafe")
    if info.st_nlink != 1:
        raise _Refused("hard-linked")
    return rel


def _read(target: Path, rel: str, *, reason: str, missing: bool = False) -> bytes | None:
    try:
        path = journal.safe_path(target, rel)
    except journal.SymlinkPath as exc:
        raise _Refused(reason) from exc
    result = read_regular_file(path, max_bytes=INSPECTION_CEILING, require_stable=True, no_follow=True)
    if result.data is None and not (missing and result.reason == "missing"):
        raise _Refused(reason)
    return result.data


def _document_bytes(target: Path, rel: str) -> bytes:
    data = _read(target, rel, reason="file-unsafe")
    assert data is not None
    if any(REPORT_MARKER.encode() in line for line in data.splitlines()[:_MARKER_LINES]):
        raise _Refused("report-only")
    return data


def _base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _recorded(
    target: Path, decision_id: str, payload: dict[str, Any], rel: str, key: str
) -> tuple[list[repair.RecordedRun], list[repair.RecordedPointer]]:
    metadata = payload["instructions"]
    try:
        before = _read(target, f"{journal.JOURNAL_REL}/{decision_id}/before/0.bin", reason="record-unsafe")
        assert before is not None
        runs = []
        pointers = []
        for row in metadata["runs"]:
            start, end = row["start"], row["end"]
            digest = row["section_sha256"]
            if (
                type(start) is not int
                or type(end) is not int
                or not 0 <= start < end <= INSPECTION_CEILING
                or not _DIGEST.fullmatch(digest)
            ):
                raise ValueError
            runs.append(
                repair.RecordedRun(
                    decision_id, row["card"], base64.b64decode(row["pointer"], validate=True), before[start:end], digest
                )
            )
        for row in metadata["pointers"]:
            separator = row.get("separator", False)
            if type(separator) is not bool:
                raise ValueError
            pointers.append(
                repair.RecordedPointer(
                    decision_id, row["card"], base64.b64decode(row["data"], validate=True), separator
                )
            )
        valid_runs, valid_pointers = repair._trusted(key, runs, pointers)
        overflow_prefix = f"{trim.CARD_DIR}{key}--overflow-"
        if (
            any(run.card_rel.startswith(overflow_prefix) for run in runs)
            or any(not pointer.card_rel.startswith(overflow_prefix) for pointer in pointers)
            or len(valid_runs) != len(runs)
            or len(valid_pointers) != len(pointers)
            or payload.get("paths") != [rel, *(run.card_rel for run in runs)]
            or len(set(payload["paths"])) != len(payload["paths"])
        ):
            raise ValueError
    except (KeyError, ValueError, TypeError, AttributeError) as exc:
        raise _Refused("record-invalid") from exc
    return runs, pointers


def _decisions(
    target: Path, *, kinds: tuple[str, ...] = ("instructions", "undo", "inbox")
) -> dict[str, dict[str, Any]]:
    root = journal.safe_path(target, journal.JOURNAL_REL)
    if not root.exists():
        return {}
    decisions = {}
    for directory in sorted(root.iterdir()):
        decision_id = directory.name
        if not re.fullmatch(journal.DECISION_ID, decision_id):
            continue
        if not any(f"-{kind}-" in decision_id for kind in kinds):
            continue
        record = journal.safe_path(target, f"{journal.JOURNAL_REL}/{decision_id}/decision.json")
        if not record.exists():
            continue  # A crash before publication may leave a before-image without a decision.
        payload = journal._payload(target, decision_id)
        if payload.get("decision_id") != decision_id:
            raise _Refused("record-invalid")
        decisions[decision_id] = payload
    return decisions


@dataclass
class _History:
    runs: list[repair.RecordedRun]
    pointers: list[repair.RecordedPointer]
    reserved_names: set[str]
    held: set[str]
    held_cards: set[str]
    last_rewrite: datetime | None
    keys: set[str]


def _hold(entries: Any, key: str, today: date) -> set[str]:
    return {
        item[key]
        for item in entries
        if isinstance(item, dict) and isinstance(item.get(key), str) and date.fromisoformat(item["until"]) >= today
    }


def _history(
    target: Path,
    decisions: dict[str, dict[str, Any]],
    file: bytes,
    rel: str,
    key: str,
    today: date,
    *,
    live_decisions: set[bytes],
) -> _History:
    history = _History([], [], set(), set(), set(), None, {key})
    relevant = {}
    completed: set[str] = set()
    for decision_id, payload in decisions.items():
        meta = payload.get("instructions")
        if not isinstance(meta, dict) or meta.get("file") != rel:
            continue
        phase = payload.get("phase")
        if phase == "prepared":
            raise _Refused("recovery-required")
        if phase not in ("committed", "undone", "abandoned"):
            continue
        relevant[decision_id] = payload
        role = meta.get("role")
        try:
            if role == "restore" and payload.get("kind") == "undo":
                history.held.update(_hold(meta["held"], "sha256", today))
                history.held_cards.update(_hold(meta["held_cards"], "card", today))
            if role == "reconcile" and phase == "committed" and payload.get("kind") == "instructions":
                completed.update(item for item in meta["completed"] if isinstance(item, str))
            # A move abandoned before replacing the file never imposed its rewrite interval.
            if rel in payload["paths"] and (
                phase != "abandoned" or role == "restore" or decision_id.encode() in live_decisions
            ):
                stamp = datetime.fromisoformat(payload["created_at"])
                if stamp.tzinfo is None:
                    raise ValueError
                history.last_rewrite = max(history.last_rewrite or stamp, stamp)
        except (KeyError, TypeError, ValueError) as exc:
            raise _Refused("record-invalid") from exc

    for decision_id, payload in relevant.items():
        meta = payload["instructions"]
        if meta.get("role") != "move" or payload.get("kind") != "instructions":
            continue
        recorded_key = meta.get("file_key")
        if not isinstance(recorded_key, str) or FILE_KEY.fullmatch(recorded_key) is None or "--" in recorded_key:
            raise _Refused("record-invalid")
        history.keys.add(recorded_key)
        if payload["phase"] == "undone":
            continue
        # A swept abandoned move left its original document in place. Any
        # later pointer bearing its ID still requires the original evidence.
        before_image = f"{journal.JOURNAL_REL}/{decision_id}/before/0.bin"
        swept = payload.get("swept_images")
        if (
            payload["phase"] == "abandoned"
            and decision_id.encode() not in live_decisions
            and isinstance(swept, list)
            and any(
                isinstance(image, dict) and image.get("path") == before_image and image.get("live_path") == rel
                for image in swept
            )
        ):
            continue
        runs, pointers = _recorded(target, decision_id, payload, rel, recorded_key)
        history.reserved_names.update(Path(run.card_rel).name for run in runs)
        if decision_id in completed and not any(
            value in file for value in [*(run.pointer[:-1] for run in runs), *(p.data for p in pointers)]
        ):
            continue
        history.runs.extend(runs)
        history.pointers.extend(pointers)
    return history


def _cards(
    target: Path, runs: list[repair.RecordedRun], pointers: list[repair.RecordedPointer]
) -> dict[str, bytes | None]:
    return {
        path: _read(target, path, reason="card-unsafe", missing=True)
        for path in dict.fromkeys([*(run.card_rel for run in runs), *(pointer.card_rel for pointer in pointers)])
    }


def _overflow_cards(target: Path, decisions: dict[str, dict[str, Any]], key: str, taken: set[str]) -> dict[str, str]:
    pattern = re.compile(rf"{re.escape(key)}--overflow-[a-z0-9-]+\.md")
    cards = {}
    for decision_id, payload in decisions.items():
        if (
            payload.get("kind") != "inbox"
            or payload.get("phase") != "committed"
            or payload.get("undone_by")
            or not payload.get("appends_complete")
            or payload.get("append_refused")
        ):
            continue
        appends = payload.get("appends")
        if not isinstance(appends, list):
            continue
        for append in appends:
            if not isinstance(append, dict) or append.get("writer") != "card-append":
                continue
            rel = append.get("path")
            if not isinstance(rel, str) or not rel.startswith(trim.CARD_DIR):
                continue
            name = rel.removeprefix(trim.CARD_DIR)
            if name not in taken or not pattern.fullmatch(name) or rel in cards:
                continue
            try:
                body = _read(target, rel, reason="card-unsafe", missing=True)
                if body is None or journal.safe_path(target, rel).lstat().st_nlink != 1:
                    continue
                block = base64.b64decode(append["data"], validate=True)
                if (
                    block
                    and body.count(block) == 1
                    and kernel.content_digest(block) == append.get("sha256")
                    and instruction_overflow.untrusted_bytes(body) is None
                ):
                    cards[rel] = decision_id
            except (KeyError, ValueError, TypeError, OSError):
                continue
    return cards


def _unfinished(target: Path, decisions: dict[str, dict[str, Any]]) -> set[str]:
    pending = set()
    for operation in kernel.unfinished_operations(target):
        match = _PHASE.fullmatch(operation.operation_id)
        if match and (
            "-instructions-" in match[1]
            or ("-undo-" in match[1] and decisions.get(match[1], {}).get("document_undo", True))
        ):
            pending.add(match[1])
    return pending


def _metadata(role: str, rel: str, key: str, **fields: Any) -> dict[str, Any]:
    return {"document_undo": True, "instructions": {"role": role, "file": rel, "file_key": key, **fields}}


def _removals(cards: dict[str, bytes | None], paths: tuple[str, ...]) -> list[journal.Change]:
    return [journal.Change(path, cards[path], None) for path in paths]


def _commit(
    target: Path,
    *,
    role: str,
    rel: str,
    before: bytes,
    after: bytes,
    cards: list[journal.Change],
    metadata: dict[str, Any],
    decision_id: str,
    undoes: str | None = None,
) -> journal.Decision:
    if len(after) > INSPECTION_CEILING:
        raise _Refused("file-too-large")
    document = [journal.Change(rel, before, after)] if before != after else []
    if not document:
        metadata["append_guards"] = {rel: kernel.content_digest(before)}
    decision = journal.commit_phased(
        target,
        kind="undo" if undoes is not None else "instructions",
        reason="undo" if undoes is not None else role,
        card_id=None,
        changes=[*document, *cards],
        prepared_paths=[rel] if undoes is not None and document else [c.path for c in cards if c.before is None],
        hub={},
        undoes=undoes,
        metadata=metadata,
        decision_id=decision_id,
    )
    if journal._payload(target, decision.decision_id).get("phase") == "abandoned":
        raise _Refused("changed-during-restore" if undoes is not None else "changed-during-commit")
    return decision


def tend_file(
    target: Path,
    file: InstructionFile,
    config: InstructionsConfig,
    *,
    repository_depth: bool,
    today: date,
    dry_run: bool,
) -> dict[str, Any]:
    """Preview or execute one file's transaction. The caller already holds the care lock for writes."""
    from contextlib import nullcontext

    from .ingest import _document_lock

    try:
        with nullcontext() if dry_run or config.mode == "observe" else _document_lock(target):
            return _tend_locked(target, file, config, repository_depth=repository_depth, today=today, dry_run=dry_run)
    except InboxLockTimeout:
        return {"action": "deferred", "reason": "document-lock-busy"}
    except _Refused as exc:
        return {"action": "reported" if str(exc) == "report-only" else "deferred", "reason": str(exc)}
    except journal.ReadOnlyPath:
        return {"action": "deferred", "reason": "read-only"}
    except journal.SymlinkPath:
        return {"action": "deferred", "reason": "file-unsafe"}
    except (journal.JournalConflict, kernel.ProjectionError):
        return {"action": "deferred", "reason": "changed-during-commit"}
    except OSError:
        return {"action": "deferred", "reason": "io-error"}


def _tend_locked(
    target: Path,
    file: InstructionFile,
    config: InstructionsConfig,
    *,
    repository_depth: bool,
    today: date,
    dry_run: bool,
) -> dict[str, Any]:
    care = _config_or_default(target)
    rel = _document_path(file, target, care, repository_depth)
    before = _document_bytes(target, rel)
    folder = card_folder(target)
    now = _now()
    decisions = _decisions(target)
    if _unfinished(target, decisions):
        raise _Refused("recovery-required")
    live_pointers = [
        match
        for span in pointer_spans(before)
        if not span.in_block and (match := POINTER_LINE.fullmatch(before[span.start : span.end].rstrip(b"\r\n")))
    ]
    history = _history(
        target, decisions, before, rel, file.key, today, live_decisions={match["undo"] for match in live_pointers}
    )
    sources = {(key, rel) for key in history.keys}
    live_count = min(trim.MAX_MOVED_CARDS_PER_FILE, sum(instruction_moved_cards.counts(target, sources).values()))
    taken = {path.name for path in folder.iterdir()} if folder.exists() else set()
    overflow = _overflow_cards(target, decisions, file.key, taken)
    named = {match["path"].decode("ascii") for match in live_pointers}
    due = sorted(overflow.keys() - named - history.held_cards)
    limits = trim.Limits(file.limit, file.act_at, file.trim_to)
    decision_id = journal.new_decision_id("instructions", now=now)
    doc = parse(before)
    preview = config.mode == "observe" or dry_run
    if live_count < trim.MAX_MOVED_CARDS_PER_FILE:
        cards = _cards(target, history.runs, history.pointers)
        reconciled = repair.reconcile(before, history.runs, history.pointers, cards, file_key=frozenset(history.keys))
        lost = {path for path, reason in reconciled.kept if reason == "lost"}
        if lost:
            return {
                "action": "reported",
                "reason": "lost",
                "lost_decisions": sorted({run.decision_id for run in history.runs if run.card_rel in lost}),
            }
        if reconciled.after != before or reconciled.remove_cards:
            if len(reconciled.after) > INSPECTION_CEILING:
                raise _Refused("file-too-large")
            if (
                reconciled.after != before
                and now.timestamp() - file.real_path.stat().st_mtime < config.quiet_minutes * 60
            ):
                raise _Refused("recently-edited")
            if preview:
                return {"action": "observed" if config.mode == "observe" else "would-reconcile"}
            _commit(
                target,
                role="reconcile",
                rel=rel,
                before=before,
                after=reconciled.after,
                cards=_removals(cards, reconciled.remove_cards),
                decision_id=decision_id,
                metadata=_metadata("reconcile", rel, file.key, completed=list(reconciled.completed)),
            )
            return {
                "action": "reconciled",
                "decision_id": decision_id,
                "moved_cards": sum(instruction_moved_cards.counts(target, sources).values()),
            }
    plan = trim.plan_append(
        doc,
        file_key=file.key,
        limits=limits,
        today=today,
        decision_id=decision_id,
        taken=frozenset(taken | history.reserved_names),
        held=frozenset(history.held),
        config_pins=file.pin_headings,
        overflow=due,
        max_moves=config.max_moves_per_file,
        max_card_bytes=min(care.max_card_bytes, INSPECTION_CEILING),
        moved_cards=live_count,
    )
    outcome: dict[str, Any] = {
        "action": "none" if plan.reason == "within" else "reported",
        "reason": plan.reason,
        "moved_cards": live_count,
    }
    if plan.after == before:
        return outcome
    if now.timestamp() - file.real_path.stat().st_mtime < config.quiet_minutes * 60:
        raise _Refused("recently-edited")
    if history.last_rewrite and (now - history.last_rewrite).total_seconds() < config.min_hours_between_rewrites * 3600:
        raise _Refused("recently-rewritten")
    built = {
        run.card_rel: trim.card_bytes(
            file_key=file.key,
            slug=run.slug,
            section=before[run.start : run.end],
            source_name=rel,
            decision_id=decision_id,
            today=today,
            fresh_until=derived_fresh_until(today, care.stale_after_days),
            card_id=mint_card_id(),
        )
        for run in plan.runs
    }
    if trim.check(plan, built, config_pins=file.pin_headings, today=today, limits=limits):
        raise _Refused("checks-failed")
    if any(read_only_pattern(path, care.read_only_paths) for path in built):
        raise _Refused("read-only")
    outcome.update(
        action="observed" if config.mode == "observe" else "would-move",
        moved={
            "cards": len(plan.runs),
            "sections": sum(len(run.units) for run in plan.runs),
            "bytes": sum(run.end - run.start for run in plan.runs),
        },
        bytes_after=len(plan.after),
    )
    if preview:
        return outcome
    _commit(
        target,
        role="move",
        rel=rel,
        before=before,
        after=plan.after,
        cards=[journal.Change(path, None, data, mode=0o600) for path, data in built.items()],
        decision_id=decision_id,
        metadata=_metadata(
            "move",
            rel,
            file.key,
            date=today.isoformat(),
            runs=[
                {
                    "card": run.card_rel,
                    "pointer": _base64(run.pointer[:-1]),
                    "start": run.start,
                    "end": run.end,
                    "section_sha256": kernel.content_digest(before[run.start : run.end]),
                }
                for run in plan.runs
            ],
            pointers=[{"card": p.card_rel, "data": _base64(p.data), "separator": p.separator} for p in plan.added],
        ),
    )
    return {
        **outcome,
        "action": "moved",
        "decision_id": decision_id,
        "moved_cards": min(trim.MAX_MOVED_CARDS_PER_FILE, live_count + len(plan.runs)),
    }


def restore(target: Path, decision: journal.Decision) -> journal.Decision:
    """Undo only the original move's live pointers and exact card bodies."""
    from .ingest import _document_lock
    from .memory_care_instructions import encode_value

    try:
        with _document_lock(target):
            payload = journal._payload(target, decision.decision_id)
            meta = payload.get("instructions")
            if (
                not isinstance(meta, dict)
                or meta.get("role") != "move"
                or payload.get("phase") not in ("committed", "abandoned")
            ):
                raise _Refused("nothing-to-restore")
            rel, key = meta.get("file"), meta.get("file_key")
            if not isinstance(rel, str) or not isinstance(key, str):
                raise _Refused("record-invalid")
            config = load_instructions_config(target)
            inventory = discover(target, config)
            file = next((item for item in inventory.files if item.real_path == target / rel), None)
            if (
                file is None
                or _document_path(file, target, _config_or_default(target), inventory.repository_depth) != rel
            ):
                raise _Refused("file-not-tended")
            card_folder(target)
            before = _document_bytes(target, rel)
            undo_records = _decisions(target, kinds=("undo",))
            unfinished = _unfinished(target, undo_records)
            for undo_id, record in undo_records.items():
                if record.get("undoes") == decision.decision_id and (
                    record.get("phase") == "prepared" or undo_id in unfinished
                ):
                    raise _Refused(f"recovery-required: {undo_id}")
            runs, pointers = _recorded(target, decision.decision_id, payload, rel, key)
            cards = _cards(target, runs, pointers)
            plan = repair.plan_restore(before, runs, pointers, cards, file_key=key)
            if isinstance(plan, repair.Refusal):
                detail = f": {encode_value(plan.card_rel)}" if plan.card_rel else ""
                raise journal.JournalConflict(f"{plan.reason}{detail}")
            now = _now()
            today = now.date()
            until = date.fromordinal(min(date.max.toordinal(), today.toordinal() + config.undo_pin_days)).isoformat()
            return _commit(
                target,
                role="restore",
                rel=rel,
                before=before,
                after=plan.after,
                cards=_removals(cards, plan.remove_cards),
                decision_id=journal.new_decision_id("undo", now=now),
                undoes=decision.decision_id,
                metadata=_metadata(
                    "restore",
                    rel,
                    key,
                    held=[{"sha256": digest, "until": until} for digest in plan.held],
                    held_cards=[{"card": path, "until": until} for path in plan.held_cards],
                ),
            )
    except InboxLockTimeout as exc:
        raise _Refused("document-lock-busy") from exc
