"""Bridge a live holder's exact full-gate receipt to a bounded Worklore checkpoint."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from contextlib import suppress
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path
from typing import Any

from .. import localio, receipt_json, worklore_client as client, worklore_ownership as ownership
from ..worklore_campaigns import canonical_identity
from ..dot.transport import ConfigurationError, load_hub_token_file
from ..worklore_validate import WorkloreValidationError, safe_text
from . import helpers, verification, verify_argv_files, verify_ci, verify_gate, verify_receipt_details

_GATE = "./scripts/verify"
_VERIFY = {"kind": "verify", "resume_condition": ""}
_WAIT = {
    "kind": "blocked",
    "resume_condition": "Retry the local full verification gate when a local verification slot is available.",
}
_RUN_ID = r"[0-9]{8}-[0-9]{6}-work-verify-[0-9a-f]{6}"
_RUN_ID_PATTERN = re.compile(_RUN_ID)
_COUNTER = r"[1-9][0-9]{0,9}"
_OBSERVATION = rf"({_COUNTER})\.([0-9]{{20}})\.(busy|observed)\.({_RUN_ID})"
_LEGACY_REF = re.compile(rf"verify-full\.v1\.{_OBSERVATION}")
_REF = re.compile(rf"verify-full\.v2\.{_OBSERVATION}\.({_COUNTER})\.({_COUNTER})")
_MAX_PUBLISH_ATTEMPTS = 3
_BINDING = "owned_publication"
_PUBLICATION_STATE = "owned-publication.json"
_PENDING_MESSAGE = "verification checkpoint not published or could not be confirmed; see local receipt"
_PUBLICATION_ERRORS = (
    client.FleetClientError,
    WorkloreValidationError,
    ValueError,
    OSError,
    OverflowError,
    KeyError,
    TypeError,
    RecursionError,
    HTTPException,
)


def _clean(target: Path) -> bool:
    status = helpers._git(target, "status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none")
    return status.returncode == 0 and not status.stdout


def _matches_origin(target: Path, repo_identity: str) -> bool:
    origin = canonical_identity(verify_ci._github_repository(target) or "")
    return origin is not None and origin == canonical_identity(repo_identity)


def _gate_subject(receipt: dict[str, Any]) -> tuple[str, str, str] | None:
    """Identify an executed full gate that observed one stable candidate."""
    target = receipt.get("target")
    source = receipt.get("baseline_commit")
    tree = receipt.get("tree_fingerprint")
    git = receipt.get("git")
    commands = receipt.get("commands")
    if (
        not isinstance(target, str)
        or not isinstance(source, str)
        or not isinstance(tree, str)
        or not isinstance(git, dict)
        or git.get("head") != source
        or receipt.get("tree_fingerprint_after") != tree
        or receipt.get("tree_stable") is False
        or receipt.get("bookkeeping_error")
        or receipt.get("reused_from")
        or receipt.get("planned_commands") != [_GATE]
        or not isinstance(commands, list)
        or len(commands) != 1
        or not isinstance(commands[0], dict)
        or commands[0].get("argv") != [_GATE]
        or commands[0].get("env") != []
    ):
        return None
    return target, source, tree


def _gate_order(receipt: dict[str, Any]) -> tuple[str, str]:
    command = receipt["commands"][0]
    completed = datetime.fromisoformat(command["completed_at"])
    started = datetime.fromisoformat(command["started_at"])
    run_id = receipt.get("run_id")
    if (
        completed.tzinfo is None
        or started.tzinfo is None
        or completed < started
        or not isinstance(run_id, str)
        or not _RUN_ID_PATTERN.fullmatch(run_id)
    ):
        raise ValueError("invalid full-gate ordering")
    return completed.astimezone(timezone.utc).strftime("%Y%m%d%H%M%S%f"), run_id


def _local_gate_observations(
    receipts: list[dict[str, Any]],
) -> Iterator[tuple[tuple[str, str, str], tuple[str, str], dict[str, Any]]]:
    for receipt in receipts:
        subject = _gate_subject(receipt)
        if subject is None or receipt.get("status") not in ("completed", "failed"):
            continue
        try:
            order = _gate_order(receipt)
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
        yield subject, order, receipt


def _publication_state(run_dir: Path, receipt: dict[str, Any]) -> bool | None:
    try:
        state = receipt_json.read(run_dir / _PUBLICATION_STATE)
    except FileNotFoundError:
        return None
    if (
        not isinstance(state, dict)
        or state.get("receipt_digest") != localio.canonical_json_digest(receipt)
        or type(state.get("confirmed")) is not bool
    ):
        raise ValueError("publication state does not match its receipt")
    return state["confirmed"]


def retained_pending_runs(target: Path, run_dirs: list[Path]) -> set[Path]:
    """Retain the latest gate while any matching owned receipt is outstanding."""
    receipts = [receipt for path in run_dirs if (receipt := verification._verify_read_receipt(path)) is not None]
    pending_subjects = set()
    latest: dict[tuple[str, str, str], tuple[tuple[str, str], Path]] = {}
    for subject, order, receipt in _local_gate_observations(receipts):
        run_dir = helpers._verify_runs_root(target) / order[1]
        if str(run_dir) != receipt.get("path"):
            continue
        if subject not in latest or order > latest[subject][0]:
            latest[subject] = order, run_dir
        if receipt.get("status") != "completed" or not isinstance(receipt.get(_BINDING), dict):
            continue
        try:
            if _publication_state(run_dir, receipt) is True:
                continue
        except _PUBLICATION_ERRORS:
            pass  # Leave suspect local evidence available for diagnosis.
        pending_subjects.add(subject)
    # Keep a newer failure even when the older pass could not be archived.
    return {latest[subject][1] for subject in pending_subjects}


@dataclass(frozen=True)
class ObservationRef:
    generation: int
    stamp: str
    outcome: str
    ref: str
    run_id: str
    anchor: int = 0
    applied: int = 0

    @classmethod
    def parse(cls, ref: str) -> ObservationRef | None:
        if match := _REF.fullmatch(ref):
            generation, stamp, outcome, run_id, anchor, applied = match.groups()
            if int(anchor) < int(applied):
                return cls(int(generation), stamp, outcome, ref, run_id, int(anchor), int(applied))
        if match := _LEGACY_REF.fullmatch(ref):
            generation, stamp, outcome, run_id = match.groups()
            return cls(int(generation), stamp, outcome, ref, run_id)
        return None


@dataclass(frozen=True)
class Checkpoint:
    generation: int
    revision: int
    repo_identity: str
    source_revision: str
    write_scope: list[str]
    next_action: dict[str, str]
    evidence_refs: list[dict[str, str]]

    @classmethod
    def read(cls, work_id: str, nonce: str) -> Checkpoint:
        return cls.from_response(client.get_ownership(work_id, holder_nonce=nonce))

    @classmethod
    def from_response(cls, response: dict[str, Any]) -> Checkpoint:
        raw = response["ownership"]
        if raw["state"] != "owned":
            raise ValueError("ownership is not active")
        parsed = ownership._parse(
            {
                "action": "checkpoint",
                **{key: raw[key] for key in ownership._FIELDS["checkpoint"] - {"action"}},
            }
        )
        return cls(
            generation=parsed["generation"],
            revision=ownership._integer(raw["revision"], minimum=1),
            repo_identity=parsed["repo_identity"],
            source_revision=parsed["source_revision"],
            write_scope=parsed["write_scope"],
            next_action=parsed["next_action"],
            evidence_refs=parsed["evidence_refs"],
        )

    def wait_record(self) -> ObservationRef | None:
        records = []
        for evidence in self.evidence_refs:
            if evidence["kind"] != "receipt" or evidence["source_revision"] != self.source_revision:
                continue
            if record := ObservationRef.parse(evidence["ref"]):
                records.append(record)
        if len(records) > 1:
            raise ValueError("ambiguous full-gate evidence")
        return records[0] if records else None

    def allows_observation(self, record: ObservationRef | None) -> bool:
        return self.next_action == _VERIFY or (
            self.next_action == _WAIT
            and record is not None
            and record.outcome == "busy"
            and record.generation <= self.generation
        )

    def same_subject(self, other: Checkpoint) -> bool:
        return (
            self.generation == other.generation
            and canonical_identity(self.repo_identity) == canonical_identity(other.repo_identity)
            and self.source_revision == other.source_revision
            and self.write_scope == other.write_scope
        )

    def observation_anchor(self, record: ObservationRef | None) -> int:
        # A manual event advances the revision even when it copies a ref.
        if record and record.generation == self.generation and record.applied == self.revision:
            return record.anchor
        return self.revision


@dataclass(frozen=True)
class OwnedVerification:
    work_id: str
    nonce: str = field(repr=False)
    target: Path
    before: Checkpoint
    tree: str
    anchor: int

    @classmethod
    def bind(cls, work_id: str, holder_file: Path, target: Path) -> OwnedVerification:
        work_id = safe_text(work_id, "work_id", max_len=128)
        nonce = load_hub_token_file(holder_file)
        ownership.nonce_hash(nonce)
        before = Checkpoint.read(work_id, nonce)
        record = before.wait_record()
        if not before.allows_observation(record):
            raise ValueError("checkpoint has another next action")
        git = verify_ci._head_identity(target)
        if (
            git is None
            or git[0] != before.source_revision
            or helpers._git_value(target, "rev-parse", "--show-toplevel") != str(target)
            or not _matches_origin(target, before.repo_identity)
            or not _clean(target)
            or not (helpers._git_value(target, "ls-tree", git[0], "--", "scripts/verify") or "").startswith(
                "100755 blob "
            )
        ):
            raise ValueError("checkpoint does not match the verification target")
        return cls(work_id, nonce, target, before, git[1], before.observation_anchor(record))

    @property
    def gate_subject(self) -> tuple[str, str, str]:
        return str(self.target), self.before.source_revision, self.tree

    def observation(self, receipt: dict[str, Any], rc: int) -> tuple[str, str, str]:
        if _gate_subject(receipt) != self.gate_subject:
            raise ValueError("no receipt for the bound candidate")
        stamp, run_id = _gate_order(receipt)
        run_dir = helpers._verify_runs_root(self.target) / run_id
        if (
            receipt["digests"]["receipt_sha256"] != localio.canonical_json_digest(receipt, exclude_keys={"digests"})
            or receipt["path"] != str(run_dir)
            or receipt_json.read(run_dir / "receipt.json") != receipt
            or verify_ci._head_identity(self.target) != (self.before.source_revision, self.tree)
            or not _matches_origin(self.target, self.before.repo_identity)
            or not _clean(self.target)
        ):
            raise ValueError("no committed receipt for the bound candidate")
        (command,) = receipt["commands"]
        status = receipt["status"]
        if status == "busy" and command["status"] == "busy" and rc == command["exit_code"] == 75:
            with (run_dir / "command-1-stderr.log").open("rb") as log:
                if verify_receipt_details.BUSY_MARKER.encode() not in log.read(4096).splitlines():
                    raise ValueError("missing full-gate contention marker")
            return stamp, "busy", run_id
        if (status, command["status"], rc, command["exit_code"]) == ("completed", "completed", 0, 0):
            return stamp, "observed", run_id
        raise ValueError("no applicable terminal full-gate observation")

    def binding(self) -> dict[str, Any]:
        subject = localio.canonical_json_digest(
            {
                "version": 1,
                "work_id": self.work_id,
                "generation": self.before.generation,
                "repo_identity": canonical_identity(self.before.repo_identity),
                "source_revision": self.before.source_revision,
                "write_scope": self.before.write_scope,
                "tree": self.tree,
                "anchor": self.anchor,
            }
        )
        return {"subject": subject, "revision": self.before.revision}

    def original_binding(self, receipt: dict[str, Any]) -> OwnedVerification | None:
        binding = receipt.get(_BINDING)
        expected = self.binding()
        if not isinstance(binding, dict) or binding.get("subject") != expected["subject"]:
            return None
        revision = ownership._integer(binding["revision"], minimum=1)
        if not self.anchor <= revision <= self.before.revision:
            return None
        return replace(self, before=replace(self.before, revision=revision))

    def latest_gate(self) -> dict[str, Any] | None:
        return max(
            (
                (order, receipt)
                for subject, order, receipt in _local_gate_observations(verification._verify_receipts(self.target))
                if subject == self.gate_subject
            ),
            key=lambda item: item[0],
            default=(("", ""), None),
        )[1]

    def recover(self, *, json_output: bool) -> bool:
        receipt = self.latest_gate()
        if receipt is None or receipt.get("status") != "completed":
            return False
        bound = self.original_binding(receipt)
        if bound is None:
            return False
        stamp, _, run_id = bound.observation(receipt, 0)
        if not bound._deliver(receipt, stamp, run_id):
            return False
        if json_output:
            print(json.dumps(receipt, indent=2, sort_keys=True))
        else:
            print(f"verification checkpoint confirmed for original run: {run_id}")
            print(f"receipt: {Path(receipt['path']) / 'receipt.json'}")
        return True

    def reusable(self, receipt: dict[str, Any]) -> bool:
        reusable, _ = verify_argv_files.reusable_receipt(self.target, [[_GATE]], [_GATE], self.tree, receipt)
        return reusable and verify_gate.reuse_gating(self.target, receipt, current_tree=self.tree) is not None

    def _deliver(self, receipt: dict[str, Any], stamp: str, run_id: str) -> bool:
        run_dir = helpers._verify_runs_root(self.target) / run_id
        state = _publication_state(run_dir, receipt)
        digest = localio.canonical_json_digest(receipt)
        # Record the first attempt before touching the Hub. This also preserves
        # a second integrity check after the first publication attempt.
        if state is None:
            with suppress(FileExistsError):
                localio.write_json_exclusive(
                    run_dir / _PUBLICATION_STATE, {"receipt_digest": digest, "confirmed": False}
                )
            state = _publication_state(run_dir, receipt)
        if not self._publish(stamp, "observed", run_id, receipt=receipt):
            return False
        if state is not True:
            localio.write_json(run_dir / _PUBLICATION_STATE, {"receipt_digest": digest, "confirmed": True})
        return True

    def publish(self, receipt: dict[str, Any], rc: int, executed: bool) -> int:
        try:
            if not executed:
                if rc == 0:
                    raise ValueError("reused receipt has no confirmed ownership publication")
                return rc
            stamp, outcome, run_id = self.observation(receipt, rc)
            if outcome == "busy":
                self._publish(stamp, outcome, run_id)
                return rc
            if receipt.get(_BINDING) != self.binding():
                raise ValueError("receipt lacks its original ownership binding")
            if not self._deliver(receipt, stamp, run_id):
                raise ValueError("passing receipt is ineligible or has been superseded")
        except _PUBLICATION_ERRORS:
            # Refusals can contain untrusted server text.
            print(_PENDING_MESSAGE, file=sys.stderr)
            return rc or 2
        return rc

    def _confirmed(self, current: Checkpoint, stamp: str, run_id: str) -> bool:
        record = current.wait_record()
        return (
            self.before.same_subject(current)
            and record is not None
            and record.generation == current.generation
            and self.anchor == record.anchor <= self.before.revision < record.applied == current.revision
            and (record.stamp, record.outcome, record.run_id) == (stamp, "observed", run_id)
            and current.next_action == _VERIFY
        )

    def _publish(self, stamp: str, outcome: str, run_id: str, *, receipt: dict[str, Any] | None = None) -> bool:
        for attempt in range(_MAX_PUBLISH_ATTEMPTS):
            current = Checkpoint.read(self.work_id, self.nonce)
            if not self.before.same_subject(current):
                raise ValueError("checkpoint subject changed")
            if receipt is not None:
                if self.latest_gate() != receipt:
                    return False
                if self._confirmed(current, stamp, run_id):
                    return True
                if not self.reusable(receipt):
                    return False
            record = current.wait_record()
            if not current.allows_observation(record):
                raise ValueError("checkpoint changed during verification")
            anchor = current.observation_anchor(record)
            if not self.anchor == anchor <= self.before.revision <= current.revision:
                raise ValueError("checkpoint changed during verification")
            if record and (current.generation, stamp) <= (record.generation, record.stamp):
                return False
            if current.revision == ownership.COUNTER_MAX:
                raise ValueError("checkpoint revision exhausted")
            ref = f"verify-full.v2.{current.generation}.{stamp}.{outcome}.{run_id}.{anchor}.{current.revision + 1}"
            try:
                self._write_checkpoint(current, record, outcome, ref)
            except client.WorkloreClientError as exc:
                if exc.code != "version-conflict" or attempt + 1 == _MAX_PUBLISH_ATTEMPTS:
                    raise
                continue
            if outcome == "observed" and not self._confirmed(Checkpoint.read(self.work_id, self.nonce), stamp, run_id):
                raise ValueError("current checkpoint did not confirm receipt")
            return True
        return False

    def _write_checkpoint(self, current: Checkpoint, record: ObservationRef | None, outcome: str, ref: str) -> None:
        evidence = [
            entry
            for entry in current.evidence_refs
            if record is None
            or entry["ref"] != record.ref
            or entry["kind"] != "receipt"
            or entry["source_revision"] != current.source_revision
        ]
        if len(evidence) >= ownership.EVIDENCE_MAX_ITEMS:
            raise ValueError("no checkpoint evidence capacity")
        evidence.append({"kind": "receipt", "ref": ref, "source_revision": current.source_revision})
        response = client.ownership_action(
            self.work_id,
            {
                "action": "checkpoint",
                "generation": current.generation,
                "repo_identity": current.repo_identity,
                "source_revision": current.source_revision,
                "write_scope": current.write_scope,
                "next_action": _WAIT if outcome == "busy" else _VERIFY,
                "evidence_refs": evidence,
            },
            if_match=current.revision,
            idempotency_key=ref,
            holder_nonce=self.nonce,
        )
        expected = replace(
            current,
            revision=current.revision + 1,
            next_action=_WAIT if outcome == "busy" else _VERIFY,
            evidence_refs=evidence,
        )
        if Checkpoint.from_response(response) != expected:
            raise ValueError("checkpoint response did not confirm receipt")


def run(work_id: str, holder_file: Path, target: Path, *, timeout: int, json_output: bool) -> int:
    target = target.expanduser().resolve()
    try:
        bound = OwnedVerification.bind(work_id, holder_file, target)
    except (*_PUBLICATION_ERRORS, ConfigurationError) as exc:
        unavailable = isinstance(exc, (client.FleetClientError, HTTPException)) and not isinstance(
            exc, client.WorkloreClientError
        )
        message = (
            _PENDING_MESSAGE if unavailable else "verification checkpoint not published: no matching holder checkpoint"
        )
        print(message, file=sys.stderr)
        return 2
    try:
        if timeout >= 1 and bound.recover(json_output=json_output):
            return 0
    except _PUBLICATION_ERRORS:
        print(_PENDING_MESSAGE, file=sys.stderr)
        return 2

    publication_rc = 0

    def publish(receipt: dict[str, Any], rc: int, executed: bool) -> None:
        nonlocal publication_rc
        publication_rc = bound.publish(receipt, rc, executed) or 0

    result = verification.verify_run(
        target=target,
        commands=[[_GATE]],
        timeout=timeout,
        json_output=json_output,
        reuse=False,
        owned_publication=bound.binding(),
        on_receipt=publish,
    )
    return result or publication_rc
