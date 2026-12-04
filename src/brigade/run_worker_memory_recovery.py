"""Private cleanup obligations for local worker memory grants."""

from __future__ import annotations

from dataclasses import dataclass
import os
import stat
from pathlib import Path
from typing import Any

from . import runguard, run_journal, run_lifecycle


EVENT = "run.worker-memory.cleanup"


class RecoveryError(Exception):
    """The supervisor cannot establish exclusive, consistent recovery state."""


@dataclass
class Journal:
    run_dir: Path
    workspace: Path
    run_id: str

    def _read(self) -> run_journal.JournalReport:
        if self.run_dir.name != self.run_id or not runguard.is_active_run_owner(self.workspace, self.run_dir):
            raise RecoveryError
        journal = run_lifecycle._journal_path(self.run_dir)
        for path, mode in ((journal.parent, stat.S_IFDIR | 0o700), (journal, stat.S_IFREG | 0o600)):
            info = run_journal.bound_lstat(path, strict=True)
            if info is None or info.st_uid != os.geteuid() or info.st_mode != mode:
                raise RecoveryError
        report = run_journal.read_journal_bounded(journal)
        if report.partial_tail is not None or report.chain_errors or not report.events:
            raise RecoveryError
        if any(event.run_id != self.run_id for event in report.events):
            raise RecoveryError
        return report

    def pending(self) -> dict[str, Any] | None:
        current: dict[str, Any] | None = None
        for event in self._read().events:
            if event.event_type != EVENT:
                continue
            payload = dict(event.payload)
            phase = payload.pop("phase", None)
            if phase == "opened":
                if current is not None or set(payload) != {"hub", "node_id", "enrolled_at", "seat", "attempt"}:
                    raise RecoveryError
                if not all(
                    isinstance(payload[key], str) and payload[key] for key in ("hub", "node_id", "enrolled_at", "seat")
                ):
                    raise RecoveryError
                if not isinstance(payload["attempt"], int) or payload["attempt"] < 1:
                    raise RecoveryError
                current = payload
                continue
            if (
                current is None
                or payload.pop("seat", None) != current["seat"]
                or payload.pop("attempt", None) != current["attempt"]
            ):
                raise RecoveryError
            if phase == "closed" and not payload:
                if current.get("ended_ms") is None and "dispatch_skipped" not in current:
                    raise RecoveryError
                if "delivery_name" in current and "local_removed" not in current:
                    raise RecoveryError
                current = None
                continue
            fields = {
                "routed": {"decision_id", "selected_seat"},
                "admitted": {"admission_id"},
                "staging": {"delivery_name"},
                "hub-ended": {"ended_ms"},
                "no-dispatch": set(),
                "spawning": set(),
                "stopped": set(),
                "local-removed": set(),
            }.get(phase)
            if fields is None or set(payload) != fields or any(key in current for key in fields):
                raise RecoveryError
            if phase == "hub-ended" and (not isinstance(payload["ended_ms"], int) or payload["ended_ms"] <= 0):
                raise RecoveryError
            if phase != "hub-ended" and any(not isinstance(value, str) or not value for value in payload.values()):
                raise RecoveryError
            prerequisite = {
                "admitted": "decision_id",
                "staging": "admission_id",
                "spawning": "delivery_name",
                "stopped": "spawning",
                "local-removed": "delivery_name",
                "hub-ended": "decision_id",
            }.get(phase)
            if prerequisite is not None and prerequisite not in current:
                raise RecoveryError
            marker = {
                "no-dispatch": "dispatch_skipped",
                "spawning": "spawning",
                "stopped": "stopped",
                "local-removed": "local_removed",
            }.get(phase)
            if marker is not None:
                if marker in current:
                    raise RecoveryError
                current[marker] = True
            current.update(payload)
        return current

    def record(self, phase: str, seat: str, attempt: int, **fields: str | int) -> None:
        journal = run_lifecycle._journal_path(self.run_dir)
        with run_lifecycle.checkpoint_event_pair():
            report = self._read()
            if phase == "opened":
                if (seat, attempt) not in run_lifecycle.pending_dispatch_requests(report.events):
                    raise RecoveryError
                if any(
                    event.event_type == EVENT
                    and event.payload.get("phase") == "opened"
                    and event.payload.get("seat") == seat
                    and event.payload.get("attempt") == attempt
                    for event in report.events
                ):
                    raise RecoveryError
            run_journal.append_event(
                journal,
                run_id=self.run_id,
                event_type=EVENT,
                payload={"phase": phase, "seat": seat, "attempt": attempt, **fields},
                idempotency_key=f"worker-memory:{report.events[-1].sequence + 1}",
                expected_previous_sequence=report.events[-1].sequence,
                workspace=self.workspace,
            )
