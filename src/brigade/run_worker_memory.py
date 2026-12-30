"""Per-run Hub worker memory grant supervisor, recovery journal, and env scrubbing (H4 PR3).

Coordinates single-attempt ``brw.*`` worker grants between the Hub
(``POST /memory`` ``worker_grant_*`` actions) and the OS delivery backend
(:mod:`brigade.run_grant_delivery`).

Security invariants:
- The raw ``brw.*`` bearer is never written to argv, environment variables,
  run journals, or error details.
- ``BRIGADE_FLEET_*``, ``BRIGADE_MEMORY_*``, and ``BRIGADE_MESSAGES_*`` are
  scrubbed from worker child environments so workers cannot inherit node,
  replica-principal, verify-eval, or admin credentials.
- Local delivery cleanup always executes in a ``finally`` block even if Hub
  revocation fails.
- Per-slot locking is keyed by ``(run_dir, seat, attempt_id)`` so parallel
  worker waves in the same run do not serialize against each other.
"""

from __future__ import annotations

import json
import os
import re
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import memory_hub_client
from .run_grant_delivery import (
    DELIVERY_REFUSED_CODE,
    GRANTS_SUBDIR_NAME,
    UNSUPPORTED_PLATFORM_CODE,
    WORKER_GRANT_PATH_ENV,
    DeliveryHandle,
    DeliveryRefusal,
    GrantDeliveryBackend,
    LinuxTmpfsDeliveryBackend,
    generate_grant_handle_name,
    is_platform_supported,
    normalize_hub_url,
    valid_worker_bearer,
)

JOURNAL_SCHEMA = "brigade.run_worker_memory_grant.v1"
JOURNAL_EVENT_TYPE = "run.worker-memory.grant"
JOURNAL_REL_PATH = Path("events") / "worker-memory-grants.jsonl"
SCRUBBED_ENV_PREFIXES = ("BRIGADE_FLEET_", "BRIGADE_MEMORY_", "BRIGADE_MESSAGES_")
BRIGADE_RUN_ID_ENV = "BRIGADE_RUN_ID"

JOURNAL_PHASES = (
    "opened",
    "admitted",
    "staging",
    "spawning",
    "stopped",
    "hub-ended",
    "local-removed",
    "closed",
)

_DIR_MODE = 0o700
_FILE_MODE = 0o600
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_ATTEMPT_INT_RE = re.compile(r"^[1-9][0-9]*$")
_REASON_RE = re.compile(r"^[a-z_]{1,64}$")
_RESERVED_REVOKE_REASONS = frozenset({"ttl_expired", "unissued_expired", "node_generation_rotated"})

_SLOT_LOCKS_GUARD = threading.Lock()
_SLOT_LOCKS: dict[tuple[str, str, str], threading.Lock] = {}
_JOURNAL_LOCKS_GUARD = threading.Lock()
_JOURNAL_LOCKS: dict[str, threading.Lock] = {}


def _slot_lock(run_dir: Path, seat: str, attempt_id: str) -> threading.Lock:
    key = (str(run_dir.resolve()), seat, attempt_id)
    with _SLOT_LOCKS_GUARD:
        lock = _SLOT_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _SLOT_LOCKS[key] = lock
        return lock


def _journal_lock(journal_path: Path) -> threading.Lock:
    key = str(journal_path.resolve())
    with _JOURNAL_LOCKS_GUARD:
        lock = _JOURNAL_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _JOURNAL_LOCKS[key] = lock
        return lock


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class WorkerMemoryError(RuntimeError):
    """Fail-closed worker memory lifecycle error (never includes raw bearer)."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


class SingleDisclosureViolation(WorkerMemoryError):
    """Raised when `worker_grant_issue` returns `already_issued` without a bearer."""

    def __init__(self, detail: str = "worker grant already issued without bearer disclosure") -> None:
        super().__init__("worker_memory_already_issued", detail)


class SlotBusyError(WorkerMemoryError):
    """Raised when a prior worker process for `(seat, attempt_id)` is not confirmed dead."""

    def __init__(self, seat: str, attempt_id: str) -> None:
        super().__init__(
            "worker_memory_slot_busy",
            f"slot ({seat}, {attempt_id}) has an unstopped worker process; refuse reuse until reaped",
        )


class SlotConflictError(WorkerMemoryError):
    """Raised when a caller tries to reuse an attempt slot that already held a grant."""

    def __init__(self, seat: str, attempt_id: str) -> None:
        super().__init__(
            "worker_memory_slot_conflict",
            f"slot ({seat}, {attempt_id}) already used a grant; allocate a fresh attempt_id",
        )


def is_scrubbed_env_key(key: str) -> bool:
    """True for `BRIGADE_FLEET_*`, `BRIGADE_MEMORY_*`, and `BRIGADE_MESSAGES_*`."""
    upper = key.upper()
    return any(upper.startswith(prefix) for prefix in SCRUBBED_ENV_PREFIXES)


def _is_scrubbed_override_key(key: str) -> bool:
    if is_scrubbed_env_key(key):
        return True
    if key.endswith("_REF"):
        return is_scrubbed_env_key(key[: -len("_REF")])
    return False


def has_scrubbed_env_keys(env: Mapping[str, str] | None) -> bool:
    """True if `env` contains any key that must be scrubbed from worker children."""
    if not env:
        return False
    return any(_is_scrubbed_override_key(key) for key in env)


def scrub_worker_env(env: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of `env` with `BRIGADE_FLEET_*`, `BRIGADE_MEMORY_*`, and `BRIGADE_MESSAGES_*` removed."""
    return {key: value for key, value in env.items() if not is_scrubbed_env_key(key)}


def build_worker_env_overrides(
    seat_env: Mapping[str, str] | None = None,
    *,
    base_env: Mapping[str, str] | None = None,
    grant_path: Path | str | None = None,
    run_id: str | None = None,
) -> dict[str, str] | None:
    """Build per-worker env overrides compatible with `agents.run_agent`.

    Strips any `BRIGADE_FLEET_*`, `BRIGADE_MEMORY_*`, or `BRIGADE_MESSAGES_*`
    entries (including `*_REF` targets) from `seat_env`, blanks any matching
    keys inherited from `base_env` (default `os.environ`) so `agents.run_agent`
    never passes host Hub/fleet/message credentials to worker children, and
    injects `BRIGADE_RUN_ID` and `BRIGADE_WORKER_GRANT_PATH` when provided.
    """
    inherited = os.environ if base_env is None else base_env
    overrides: dict[str, str] = {}

    if seat_env is not None:
        for key, value in seat_env.items():
            if not _is_scrubbed_override_key(key):
                overrides[key] = value

    for key in inherited:
        if is_scrubbed_env_key(key):
            overrides[key] = ""

    if run_id is not None and run_id.strip():
        overrides[BRIGADE_RUN_ID_ENV] = run_id.strip()

    if grant_path is not None:
        overrides[WORKER_GRANT_PATH_ENV] = os.fspath(grant_path)

    if seat_env is None and not overrides:
        return None
    return overrides


def worker_memory_prompt_hint(*, repo: str, grant_path: Path | str) -> str:
    """Bearer-free CLI handoff hint appended to an opted-in worker's prompt."""
    return (
        "Hub memory (read-only): a scoped worker grant for "
        f"`repo:{repo}` is available via `{WORKER_GRANT_PATH_ENV}` "
        f"(file `{Path(grant_path).name}`). "
        "Use `brigade memory search` or `brigade memory hub card` to query repository memory. "
        "Do not print or expose the grant file contents."
    )


def format_attempt_id(seat: str, attempt: int | str) -> str:
    """Normalize an attempt identifier to the Hub's `<seat>:<positive-integer>` contract."""
    if not isinstance(seat, str) or not seat.strip():
        raise WorkerMemoryError("worker_memory_invalid_attempt", "seat must be a non-empty string")
    clean_seat = seat.strip()
    if isinstance(attempt, int) and not isinstance(attempt, bool):
        if attempt < 1:
            raise WorkerMemoryError("worker_memory_invalid_attempt", "attempt number must be >= 1")
        return f"{clean_seat}:{attempt}"
    if isinstance(attempt, str):
        raw = attempt.strip()
        prefix = f"{clean_seat}:"
        if raw.startswith(prefix):
            suffix = raw[len(prefix) :]
            if _ATTEMPT_INT_RE.fullmatch(suffix):
                return raw
        if _ATTEMPT_INT_RE.fullmatch(raw):
            return f"{clean_seat}:{raw}"
    raise WorkerMemoryError("worker_memory_invalid_attempt", "attempt_id must be <seat>:<positive-integer>")


@dataclass(frozen=True)
class AdmittedGrant:
    grant_id: str
    deadline_ms: int
    policy_version: int
    enrolled_at: str
    status: str = "admitted"


@dataclass(frozen=True)
class IssuedGrant:
    grant_id: str
    expires_ms: int
    bearer: str
    status: str = "issued"

    def __repr__(self) -> str:
        return f"IssuedGrant(grant_id={self.grant_id!r}, expires_ms={self.expires_ms!r}, status={self.status!r})"


@dataclass(frozen=True)
class RevokedGrant:
    grant_id: str
    state: str
    ended_ms: int | None
    ended_reason: str | None


@dataclass(frozen=True)
class GrantStatus:
    grant_id: str
    state: str
    live: bool
    ended_ms: int | None
    ended_reason: str | None
    enrolled_at: str | None = None


class HubGrantClient:
    """Typed client for Hub `POST /memory` `worker_grant_*` actions."""

    def __init__(self, client: memory_hub_client.MemoryHubClient) -> None:
        self._client = client
        self.hub_url = normalize_hub_url(client.hub_url)

    def admit(
        self,
        *,
        repo: str,
        run_id: str,
        seat: str,
        attempt_id: str,
        harness: str = "",
        session_id: str | None = None,
        decision_id: str | None = None,
        reservation_id: str | None = None,
        ttl_ms: int | None = None,
    ) -> AdmittedGrant:
        fields: dict[str, Any] = {
            "repo": repo,
            "run_id": run_id,
            "seat": seat,
            "attempt_id": attempt_id,
        }
        if harness:
            fields["harness"] = harness
        if session_id is not None:
            fields["session_id"] = session_id
        if decision_id is not None:
            fields["decision_id"] = decision_id
        if reservation_id is not None:
            fields["reservation_id"] = reservation_id
        if ttl_ms is not None:
            fields["ttl_ms"] = ttl_ms
        body = self._call("worker_grant_admit", **fields)
        grant_id = body.get("grant_id")
        deadline_ms = body.get("deadline_ms")
        policy_version = body.get("policy_version")
        enrolled_at = body.get("enrolled_at")
        status = str(body.get("status") or "")
        if (
            status not in {"admitted", "already_admitted"}
            or not isinstance(grant_id, str)
            or not grant_id
            or type(deadline_ms) is not int
            or type(policy_version) is not int
            or not isinstance(enrolled_at, str)
        ):
            raise WorkerMemoryError("worker_memory_malformed_reply", "malformed worker_grant_admit reply")
        return AdmittedGrant(
            grant_id=grant_id,
            deadline_ms=deadline_ms,
            policy_version=policy_version,
            enrolled_at=enrolled_at,
            status=status,
        )

    def issue(self, grant_id: str) -> IssuedGrant:
        body = self._call("worker_grant_issue", grant_id=grant_id)
        status = str(body.get("status") or "")
        if status == "already_issued":
            raise SingleDisclosureViolation()
        returned_id = body.get("grant_id")
        expires_ms = body.get("expires_ms")
        bearer = body.get("bearer")
        if (
            status != "issued"
            or returned_id != grant_id
            or type(expires_ms) is not int
            or not valid_worker_bearer(bearer)
        ):
            raise WorkerMemoryError("worker_memory_malformed_reply", "malformed worker_grant_issue reply")
        assert isinstance(bearer, str)
        return IssuedGrant(grant_id=grant_id, expires_ms=expires_ms, bearer=bearer, status=status)

    def revoke(
        self,
        *,
        grant_id: str | None = None,
        run_id: str | None = None,
        seat: str | None = None,
        attempt_id: str | None = None,
        reason: str = "attempt_completed",
    ) -> RevokedGrant:
        if not _REASON_RE.fullmatch(reason) or reason in _RESERVED_REVOKE_REASONS:
            raise WorkerMemoryError("worker_memory_invalid_reason", f"invalid revoke reason: {reason!r}")
        fields: dict[str, Any] = {"reason": reason}
        if grant_id is not None:
            fields["grant_id"] = grant_id
        else:
            if not (run_id and seat and attempt_id):
                raise WorkerMemoryError("worker_memory_invalid_selector", "revoke needs grant_id or slot tuple")
            fields["run_id"] = run_id
            fields["seat"] = seat
            fields["attempt_id"] = attempt_id
        body = self._call("worker_grant_revoke", **fields)
        returned_id = body.get("grant_id")
        state = str(body.get("status") or "")
        ended_ms = body.get("ended_ms")
        ended_reason = body.get("ended_reason")
        if not isinstance(returned_id, str) or state not in {"revoked", "expired"}:
            raise WorkerMemoryError("worker_memory_malformed_reply", "malformed worker_grant_revoke reply")
        return RevokedGrant(
            grant_id=returned_id,
            state=state,
            ended_ms=ended_ms if type(ended_ms) is int else None,
            ended_reason=ended_reason if isinstance(ended_reason, str) else None,
        )

    def status(
        self,
        *,
        grant_id: str | None = None,
        run_id: str | None = None,
        seat: str | None = None,
        attempt_id: str | None = None,
    ) -> GrantStatus:
        fields: dict[str, Any] = {}
        if grant_id is not None:
            fields["grant_id"] = grant_id
        else:
            if not (run_id and seat and attempt_id):
                raise WorkerMemoryError("worker_memory_invalid_selector", "status needs grant_id or slot tuple")
            fields["run_id"] = run_id
            fields["seat"] = seat
            fields["attempt_id"] = attempt_id
        body = self._call("worker_grant_status", **fields)
        grant = body.get("grant")
        if not isinstance(grant, dict):
            raise WorkerMemoryError("worker_memory_malformed_reply", "malformed worker_grant_status reply")
        returned_id = grant.get("grant_id")
        state = grant.get("state")
        live = grant.get("live")
        if not isinstance(returned_id, str) or not isinstance(state, str) or not isinstance(live, bool):
            raise WorkerMemoryError("worker_memory_malformed_reply", "malformed worker_grant_status reply")
        ended_ms = grant.get("ended_ms")
        ended_reason = grant.get("ended_reason")
        enrolled_at = grant.get("enrolled_at")
        return GrantStatus(
            grant_id=returned_id,
            state=state,
            live=live,
            ended_ms=ended_ms if type(ended_ms) is int else None,
            ended_reason=ended_reason if isinstance(ended_reason, str) else None,
            enrolled_at=enrolled_at if isinstance(enrolled_at, str) else None,
        )

    def _call(self, action: str, **fields: Any) -> dict[str, Any]:
        try:
            return self._client.call(action, **fields)
        except memory_hub_client.HubRefusal as exc:
            reason = exc.body.get("reason")
            code = exc.code or "worker_memory_refused"
            detail = f"{action} refused ({exc.status}, {reason or exc.error or code})"
            err = WorkerMemoryError(code, detail)
            err.hub_status = exc.status  # type: ignore[attr-defined]
            err.hub_reason = reason if isinstance(reason, str) else ""  # type: ignore[attr-defined]
            raise err from exc
        except memory_hub_client.HubUnavailable as exc:
            raise WorkerMemoryError("worker_memory_hub_unavailable", f"{action} unavailable: {exc.reason}") from exc


@dataclass(frozen=True)
class SlotJournalState:
    """Folded lifecycle state for one `(seat, attempt_id)` slot in a run journal."""

    run_id: str
    seat: str
    attempt_id: str
    phases: tuple[str, ...] = ()
    hub: str | None = None
    grant_id: str | None = None
    handle_name: str | None = None
    mount_id: int | None = None
    decision_id: str | None = None
    pid: int | None = None
    ended_ms: int | None = None
    ended_reason: str | None = None

    @property
    def closed(self) -> bool:
        return "closed" in self.phases

    @property
    def needs_stop_confirmation(self) -> bool:
        return "spawning" in self.phases and "stopped" not in self.phases

    @property
    def needs_hub_revoke(self) -> bool:
        return ("opened" in self.phases or "admitted" in self.phases) and "hub-ended" not in self.phases

    @property
    def needs_local_removal(self) -> bool:
        return "staging" in self.phases and "local-removed" not in self.phases


class WorkerGrantJournal:
    """Append-only recovery journal for worker memory grants under `<run_dir>/events/`."""

    def __init__(self, run_dir: Path) -> None:
        self.run_dir = Path(run_dir)
        self.path = self.run_dir / JOURNAL_REL_PATH

    def append(
        self,
        *,
        run_id: str,
        seat: str,
        attempt_id: str,
        phase: str,
        fields: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if phase not in JOURNAL_PHASES:
            raise WorkerMemoryError("worker_memory_invalid_phase", f"unknown journal phase: {phase!r}")
        record: dict[str, Any] = {
            "schema": JOURNAL_SCHEMA,
            "event_type": JOURNAL_EVENT_TYPE,
            "phase": phase,
            "recorded_at": _utc_now(),
            "run_id": run_id,
            "seat": seat,
            "attempt_id": attempt_id,
        }
        if fields:
            for key, value in fields.items():
                if key == "bearer":
                    raise WorkerMemoryError("worker_memory_secret_leak", "refusing to journal bearer field")
                if value is not None:
                    record[key] = value
        encoded_text = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if "brw." in encoded_text:
            raise WorkerMemoryError("worker_memory_secret_leak", "refusing to journal worker bearer token")
        line = (encoded_text + "\n").encode("utf-8")

        with _journal_lock(self.path):
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                os.chmod(self.path.parent, _DIR_MODE)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_CLOEXEC
            fd = os.open(os.fspath(self.path), flags, _FILE_MODE)
            try:
                if hasattr(os, "fchmod") and os.name == "posix":
                    os.fchmod(fd, _FILE_MODE)
                prior_size = os.fstat(fd).st_size
                try:
                    written = os.write(fd, line)
                    if written != len(line):
                        raise OSError("short write appending worker grant journal")
                    os.fsync(fd)
                except OSError:
                    try:
                        os.ftruncate(fd, prior_size)
                    except OSError:
                        pass
                    raise
            finally:
                os.close(fd)
        return record

    def read_events(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        raw = self.path.read_text(encoding="utf-8")
        events: list[dict[str, Any]] = []
        for idx, line in enumerate(raw.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except ValueError as exc:
                raise WorkerMemoryError("worker_memory_journal_corrupt", f"corrupt journal line {idx}") from exc
            if not isinstance(item, dict) or item.get("event_type") != JOURNAL_EVENT_TYPE:
                raise WorkerMemoryError("worker_memory_journal_corrupt", f"unexpected journal entry at line {idx}")
            events.append(item)
        return events

    def slot_states(self) -> dict[tuple[str, str], SlotJournalState]:
        grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for event in self.read_events():
            seat = str(event.get("seat") or "")
            attempt_id = str(event.get("attempt_id") or "")
            grouped.setdefault((seat, attempt_id), []).append(event)
        states: dict[tuple[str, str], SlotJournalState] = {}
        for key, items in grouped.items():
            phases: list[str] = []
            run_id = ""
            hub: str | None = None
            grant_id: str | None = None
            handle_name: str | None = None
            mount_id: int | None = None
            decision_id: str | None = None
            pid: int | None = None
            ended_ms: int | None = None
            ended_reason: str | None = None
            for ev in items:
                phase = str(ev.get("phase") or "")
                phases.append(phase)
                run_id = str(ev.get("run_id") or run_id)
                if isinstance(ev.get("hub"), str):
                    hub = ev["hub"]
                if isinstance(ev.get("grant_id"), str):
                    grant_id = ev["grant_id"]
                if isinstance(ev.get("handle_name"), str):
                    handle_name = ev["handle_name"]
                if type(ev.get("mount_id")) is int:
                    mount_id = ev["mount_id"]
                if isinstance(ev.get("decision_id"), str):
                    decision_id = ev["decision_id"]
                if type(ev.get("pid")) is int:
                    pid = ev["pid"]
                if type(ev.get("ended_ms")) is int:
                    ended_ms = ev["ended_ms"]
                if isinstance(ev.get("ended_reason"), str):
                    ended_reason = ev["ended_reason"]
            states[key] = SlotJournalState(
                run_id=run_id,
                seat=key[0],
                attempt_id=key[1],
                phases=tuple(phases),
                hub=hub,
                grant_id=grant_id,
                handle_name=handle_name,
                mount_id=mount_id,
                decision_id=decision_id,
                pid=pid,
                ended_ms=ended_ms,
                ended_reason=ended_reason,
            )
        return states


@dataclass
class WorkerGrantLease:
    """Active grant lease yielded to a single direct worker attempt (never holds bearer)."""

    grant_id: str
    repo: str
    hub_url: str
    grant_path: Path
    handle_name: str
    expires_ms: int
    seat: str
    attempt_id: str
    succeeded: bool = False
    exit_code: int | None = None


@dataclass(frozen=True)
class SlotRecoveryResult:
    seat: str
    attempt_id: str
    status: str  # "already_closed" | "recovered" | "blocked_alive" | "blocked_hub" | "blocked_local"
    detail: str = ""
    grant_id: str | None = None


class WorkerGrantSession:
    """Supervises per-attempt worker memory grants and crash recovery for a run."""

    def __init__(
        self,
        hub: HubGrantClient,
        delivery: GrantDeliveryBackend,
        *,
        run_dir: Path,
        run_id: str,
        repo: str,
        node_id: str | None = None,
    ) -> None:
        self.hub = hub
        self.delivery = delivery
        self.run_dir = Path(run_dir)
        self.run_id = run_id
        self.repo = repo
        self.node_id = node_id
        self.journal = WorkerGrantJournal(self.run_dir)

    def _preflight_platform(self) -> None:
        if isinstance(self.delivery, LinuxTmpfsDeliveryBackend):
            if not is_platform_supported(self.delivery._platform):
                raise DeliveryRefusal(
                    UNSUPPORTED_PLATFORM_CODE,
                    f"worker memory grant delivery is not supported on {self.delivery._platform}",
                )

    @contextmanager
    def acquire(
        self,
        *,
        seat: str,
        attempt_id: str,
        harness: str = "",
        session_id: str | None = None,
        decision_id: str | None = None,
        reservation_id: str | None = None,
        ttl_ms: int | None = None,
        confirm_dead: Callable[[int | None], bool] | None = None,
    ) -> Iterator[WorkerGrantLease]:
        normalized_attempt = format_attempt_id(seat, attempt_id)
        self._preflight_platform()

        with _slot_lock(self.run_dir, seat, normalized_attempt):
            existing = self.journal.slot_states().get((seat, normalized_attempt))
            if existing is not None:
                if existing.needs_stop_confirmation and not (confirm_dead is not None and confirm_dead(existing.pid)):
                    raise SlotBusyError(seat, normalized_attempt)
                if not existing.closed:
                    self._recover_slot_locked(existing, confirm_dead=confirm_dead)
                raise SlotConflictError(seat, normalized_attempt)

            self.journal.append(
                run_id=self.run_id,
                seat=seat,
                attempt_id=normalized_attempt,
                phase="opened",
                fields={
                    "hub": self.hub.hub_url,
                    "node_id": self.node_id,
                    "repo": self.repo,
                    "decision_id": decision_id,
                    "reservation_id": reservation_id,
                },
            )

            admitted: AdmittedGrant | None = None
            admit_ambiguous = False
            staging_journaled = False
            handle: DeliveryHandle | None = None
            spawned = False
            lease: WorkerGrantLease | None = None
            hub_ended = False
            local_removed = False

            try:
                try:
                    admitted = self.hub.admit(
                        repo=self.repo,
                        run_id=self.run_id,
                        seat=seat,
                        attempt_id=normalized_attempt,
                        harness=harness,
                        session_id=session_id,
                        decision_id=decision_id,
                        reservation_id=reservation_id,
                        ttl_ms=ttl_ms,
                    )
                except WorkerMemoryError as exc:
                    status = getattr(exc, "hub_status", None)
                    if not isinstance(status, int) or status >= 500:
                        admit_ambiguous = True
                    raise
                except BaseException:
                    admit_ambiguous = True
                    raise
                self.journal.append(
                    run_id=self.run_id,
                    seat=seat,
                    attempt_id=normalized_attempt,
                    phase="admitted",
                    fields={
                        "grant_id": admitted.grant_id,
                        "policy_version": admitted.policy_version,
                        "deadline_ms": admitted.deadline_ms,
                        "enrolled_at": admitted.enrolled_at,
                        "decision_id": decision_id,
                    },
                )

                issued = self.hub.issue(admitted.grant_id)
                expires_ms = issued.expires_ms
                staged_handle_name = generate_grant_handle_name()
                self.journal.append(
                    run_id=self.run_id,
                    seat=seat,
                    attempt_id=normalized_attempt,
                    phase="staging",
                    fields={
                        "grant_id": admitted.grant_id,
                        "handle_name": staged_handle_name,
                    },
                )
                staging_journaled = True
                try:
                    handle = self.delivery.stage(
                        hub_url=self.hub.hub_url,
                        bearer=issued.bearer,
                        grant_id=admitted.grant_id,
                        repo=self.repo,
                        expires_ms=expires_ms,
                        handle_name=staged_handle_name,
                    )
                finally:
                    # Drop the raw bearer reference immediately after staging.
                    del issued

                self.journal.append(
                    run_id=self.run_id,
                    seat=seat,
                    attempt_id=normalized_attempt,
                    phase="spawning",
                    fields={
                        "grant_id": admitted.grant_id,
                        "handle_name": handle.handle_name,
                        "mount_id": handle.mount_id,
                    },
                )
                spawned = True

                lease = WorkerGrantLease(
                    grant_id=admitted.grant_id,
                    repo=self.repo,
                    hub_url=self.hub.hub_url,
                    grant_path=handle.path,
                    handle_name=handle.handle_name,
                    expires_ms=expires_ms,
                    seat=seat,
                    attempt_id=normalized_attempt,
                )
                yield lease
            finally:
                try:
                    if spawned:
                        try:
                            self.journal.append(
                                run_id=self.run_id,
                                seat=seat,
                                attempt_id=normalized_attempt,
                                phase="stopped",
                                fields={
                                    "grant_id": admitted.grant_id if admitted else None,
                                    "exit_code": lease.exit_code if lease else None,
                                },
                            )
                        except (OSError, WorkerMemoryError):
                            pass

                    if admitted is not None:
                        revoke_reason = (
                            "attempt_completed"
                            if (lease is not None and lease.succeeded)
                            else ("attempt_failed" if spawned else "launch_failed")
                        )
                        try:
                            revoked = self.hub.revoke(grant_id=admitted.grant_id, reason=revoke_reason)
                            self.journal.append(
                                run_id=self.run_id,
                                seat=seat,
                                attempt_id=normalized_attempt,
                                phase="hub-ended",
                                fields={
                                    "grant_id": revoked.grant_id,
                                    "ended_ms": revoked.ended_ms,
                                    "ended_reason": revoked.ended_reason,
                                    "hub_state": revoked.state,
                                },
                            )
                            hub_ended = True
                        except (OSError, WorkerMemoryError):
                            hub_ended = False
                    elif admit_ambiguous:
                        try:
                            revoked = self.hub.revoke(
                                run_id=self.run_id,
                                seat=seat,
                                attempt_id=normalized_attempt,
                                reason="launch_failed",
                            )
                            self.journal.append(
                                run_id=self.run_id,
                                seat=seat,
                                attempt_id=normalized_attempt,
                                phase="hub-ended",
                                fields={
                                    "grant_id": revoked.grant_id,
                                    "ended_ms": revoked.ended_ms,
                                    "ended_reason": revoked.ended_reason,
                                    "hub_state": revoked.state,
                                },
                            )
                            hub_ended = True
                        except WorkerMemoryError as exc:
                            if getattr(exc, "hub_status", None) == 404:
                                try:
                                    self.journal.append(
                                        run_id=self.run_id,
                                        seat=seat,
                                        attempt_id=normalized_attempt,
                                        phase="hub-ended",
                                        fields={
                                            "ended_reason": "not_admitted",
                                            "hub_state": "not_admitted",
                                        },
                                    )
                                    hub_ended = True
                                except (OSError, WorkerMemoryError):
                                    hub_ended = False
                            else:
                                hub_ended = False
                        except OSError:
                            hub_ended = False
                    else:
                        hub_ended = True
                finally:
                    if handle is not None:
                        try:
                            self.delivery.remove(handle)
                            self.journal.append(
                                run_id=self.run_id,
                                seat=seat,
                                attempt_id=normalized_attempt,
                                phase="local-removed",
                                fields={
                                    "grant_id": admitted.grant_id if admitted else None,
                                    "handle_name": handle.handle_name,
                                },
                            )
                            local_removed = True
                        except (DeliveryRefusal, OSError, WorkerMemoryError):
                            local_removed = False
                    else:
                        local_removed = not staging_journaled

                    if hub_ended and local_removed:
                        try:
                            self.journal.append(
                                run_id=self.run_id,
                                seat=seat,
                                attempt_id=normalized_attempt,
                                phase="closed",
                                fields={
                                    "grant_id": admitted.grant_id if admitted else None,
                                    "outcome": (
                                        "completed"
                                        if (lease is not None and lease.succeeded)
                                        else ("failed" if spawned else "aborted")
                                    ),
                                },
                            )
                        except (OSError, WorkerMemoryError):
                            pass

    def recover_slot(
        self,
        seat: str,
        attempt_id: str,
        *,
        confirm_dead: Callable[[int | None], bool] | None = None,
        grants_dir: Path | None = None,
    ) -> SlotRecoveryResult:
        normalized_attempt = format_attempt_id(seat, attempt_id)
        with _slot_lock(self.run_dir, seat, normalized_attempt):
            state = self.journal.slot_states().get((seat, normalized_attempt))
            if state is None:
                return SlotRecoveryResult(seat=seat, attempt_id=normalized_attempt, status="already_closed")
            return self._recover_slot_locked(state, confirm_dead=confirm_dead, grants_dir=grants_dir)

    def recover_run(
        self,
        *,
        confirm_dead: Callable[[int | None], bool] | None = None,
        grants_dir: Path | None = None,
    ) -> list[SlotRecoveryResult]:
        results: list[SlotRecoveryResult] = []
        for seat, attempt_id in sorted(self.journal.slot_states()):
            results.append(self.recover_slot(seat, attempt_id, confirm_dead=confirm_dead, grants_dir=grants_dir))
        return results

    def _recover_slot_locked(
        self,
        state: SlotJournalState,
        *,
        confirm_dead: Callable[[int | None], bool] | None = None,
        grants_dir: Path | None = None,
    ) -> SlotRecoveryResult:
        if state.closed:
            return SlotRecoveryResult(
                seat=state.seat,
                attempt_id=state.attempt_id,
                status="already_closed",
                grant_id=state.grant_id,
            )

        if state.needs_stop_confirmation:
            if confirm_dead is None or not confirm_dead(state.pid):
                return SlotRecoveryResult(
                    seat=state.seat,
                    attempt_id=state.attempt_id,
                    status="blocked_alive",
                    detail="worker process not confirmed dead/reaped",
                    grant_id=state.grant_id,
                )
            self.journal.append(
                run_id=state.run_id or self.run_id,
                seat=state.seat,
                attempt_id=state.attempt_id,
                phase="stopped",
                fields={"grant_id": state.grant_id, "recovered": True},
            )

        local_ok = True
        if state.needs_local_removal and state.handle_name is not None:
            resolved_dir = grants_dir
            if resolved_dir is None and isinstance(self.delivery, LinuxTmpfsDeliveryBackend):
                euid = self.delivery._require_linux()
                resolved_dir = self.delivery._resolve_runtime_root(euid) / GRANTS_SUBDIR_NAME
            if resolved_dir is not None:
                handle = DeliveryHandle(
                    handle_name=state.handle_name,
                    path=resolved_dir / state.handle_name,
                    dir_path=resolved_dir,
                    mount_id=state.mount_id,
                )
                try:
                    self.delivery.remove(handle)
                except (DeliveryRefusal, OSError) as exc:
                    local_ok = False
                    local_detail = str(exc)
                else:
                    self.journal.append(
                        run_id=state.run_id or self.run_id,
                        seat=state.seat,
                        attempt_id=state.attempt_id,
                        phase="local-removed",
                        fields={"grant_id": state.grant_id, "handle_name": state.handle_name},
                    )
            else:
                local_ok = False
                local_detail = "grants directory unknown for recovery"

        hub_ok = True
        hub_detail = ""
        if state.needs_hub_revoke:
            hub_ok, hub_detail = self._recover_hub_end(state)

        if local_ok and hub_ok:
            self.journal.append(
                run_id=state.run_id or self.run_id,
                seat=state.seat,
                attempt_id=state.attempt_id,
                phase="closed",
                fields={"grant_id": state.grant_id, "outcome": "recovered"},
            )
            return SlotRecoveryResult(
                seat=state.seat,
                attempt_id=state.attempt_id,
                status="recovered",
                grant_id=state.grant_id,
            )

        return SlotRecoveryResult(
            seat=state.seat,
            attempt_id=state.attempt_id,
            status="blocked_hub" if not hub_ok else "blocked_local",
            detail=hub_detail if not hub_ok else local_detail,
            grant_id=state.grant_id,
        )

    def _recover_hub_end(self, state: SlotJournalState) -> tuple[bool, str]:
        run_id = state.run_id or self.run_id
        try:
            if state.grant_id is not None:
                revoked = self.hub.revoke(grant_id=state.grant_id, reason="supervisor_recovery")
            else:
                revoked = self.hub.revoke(
                    run_id=run_id,
                    seat=state.seat,
                    attempt_id=state.attempt_id,
                    reason="supervisor_recovery",
                )
            self.journal.append(
                run_id=run_id,
                seat=state.seat,
                attempt_id=state.attempt_id,
                phase="hub-ended",
                fields={
                    "grant_id": revoked.grant_id,
                    "ended_ms": revoked.ended_ms,
                    "ended_reason": revoked.ended_reason,
                    "hub_state": revoked.state,
                },
            )
            return True, ""
        except WorkerMemoryError as exc:
            hub_status = getattr(exc, "hub_status", None)
            hub_reason = getattr(exc, "hub_reason", "")
            # Crash happened after `opened` before the Hub ever inserted a row.
            if hub_status == 404 and state.grant_id is None:
                self.journal.append(
                    run_id=run_id,
                    seat=state.seat,
                    attempt_id=state.attempt_id,
                    phase="hub-ended",
                    fields={"ended_reason": "not_admitted", "hub_state": "absent"},
                )
                return True, ""
            # Node was fully re-enrolled: check if admin/sweep already ended the grant.
            if hub_status == 403 and hub_reason == "node_reenrolled":
                try:
                    status = (
                        self.hub.status(grant_id=state.grant_id)
                        if state.grant_id is not None
                        else self.hub.status(run_id=run_id, seat=state.seat, attempt_id=state.attempt_id)
                    )
                except WorkerMemoryError as status_exc:
                    return False, str(status_exc)
                if status.state in {"revoked", "expired"}:
                    self.journal.append(
                        run_id=run_id,
                        seat=state.seat,
                        attempt_id=state.attempt_id,
                        phase="hub-ended",
                        fields={
                            "grant_id": status.grant_id,
                            "ended_ms": status.ended_ms,
                            "ended_reason": status.ended_reason,
                            "hub_state": status.state,
                        },
                    )
                    return True, ""
                return False, "grant belongs to a prior enrollment and is still active; requires admin or TTL sweep"
            return False, str(exc)


def _resolve_repo_from_settings(settings: memory_hub_client.HubSettings) -> str:
    if isinstance(settings.scope, str) and settings.scope.startswith("repo:"):
        repo = settings.scope[len("repo:") :].strip()
        if repo:
            return repo
    repo_scopes = [s[len("repo:") :].strip() for s in settings.read_scopes if s.startswith("repo:")]
    repo_scopes = [r for r in repo_scopes if r]
    if len(repo_scopes) == 1:
        return repo_scopes[0]
    raise WorkerMemoryError(
        "worker_memory_repo_unconfigured",
        "worker_memory='hub-read' requires a single repo:<identity> scope in .brigade/memory-care.toml",
    )


def resolve_session_for_workspace(
    *,
    workspace: Path,
    run_dir: Path,
    run_id: str,
    delivery_backend: GrantDeliveryBackend | None = None,
    transport: memory_hub_client.Transport | None = None,
) -> WorkerGrantSession:
    """Resolve Hub settings and build a `WorkerGrantSession` for `workspace`.

    Fails closed when the platform is unsupported, hub memory is unconfigured,
    or no single repository scope can be determined.
    """
    backend: GrantDeliveryBackend = delivery_backend or LinuxTmpfsDeliveryBackend()
    if isinstance(backend, LinuxTmpfsDeliveryBackend) and not is_platform_supported(backend._platform):
        raise DeliveryRefusal(
            UNSUPPORTED_PLATFORM_CODE,
            f"worker memory grant delivery is not supported on {backend._platform}",
        )
    try:
        settings = memory_hub_client.load_settings(workspace)
    except memory_hub_client.HubConfigError as exc:
        raise WorkerMemoryError("worker_memory_hub_config", str(exc)) from exc
    if not settings.enabled:
        raise WorkerMemoryError(
            "worker_memory_hub_disabled",
            "worker_memory='hub-read' requires [hub] mode = 'read' or 'sync' in .brigade/memory-care.toml",
        )
    repo = _resolve_repo_from_settings(settings)
    try:
        client = memory_hub_client.client_for(settings, transport=transport)
    except (memory_hub_client.HubConfigError, memory_hub_client.HubUnavailable) as exc:
        raise WorkerMemoryError(DELIVERY_REFUSED_CODE, str(exc)) from exc
    return WorkerGrantSession(
        HubGrantClient(client),
        backend,
        run_dir=run_dir,
        run_id=run_id,
        repo=repo,
    )
