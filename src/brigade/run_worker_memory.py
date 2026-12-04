"""Supervisor and worker entry points for local direct Hub reads."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from http.client import HTTPException
import json
import os
from pathlib import Path
import sys
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

from . import fleet_client, fleet_client_policy, memory_hub_client as hubc, run_grant_delivery as delivery
from . import run_journal, run_worker_memory_recovery as recovery

REFUSAL = "worker memory authority is unavailable"
route_context: ContextVar[Dispatch | None] = ContextVar("worker_memory_dispatch", default=None)
active_path: ContextVar[Path | None] = ContextVar("worker_memory_active_path", default=None)
_active: set[Path] = set()
_active_lock = Lock()


class LaunchRefusal(Exception):
    """The supervisor cannot prove the worker has usable memory authority."""


def _hub_endpoint(endpoint: str) -> str:
    parts = urlsplit(endpoint)
    if not parts.hostname or parts.username is not None or parts.query or parts.fragment:
        raise delivery.DeliveryRefusal("invalid worker grant Hub identity")
    return endpoint.rstrip("/")


_RECOVERY_ERRORS = (
    OSError,
    HTTPException,
    ValueError,
    fleet_client.FleetClientError,
    fleet_client_policy.FleetPolicyClientError,
    delivery.DeliveryRefusal,
    hubc.HubConfigError,
    hubc.HubRefusal,
    hubc.HubUnavailable,
    run_journal.RunJournalError,
    recovery.RecoveryError,
)


def _credentials() -> tuple[str, str]:
    settings = fleet_client.load_fleet_settings(strict=True, include_admin=False)
    return _hub_endpoint(settings["hub_url"]), settings["node_token"]


@dataclass(repr=False)
class Dispatch:
    journal: recovery.Journal
    seat: str
    attempt: int
    route_authority: tuple[str, str]
    client: hubc.MemoryHubClient
    decision: str | None = None
    selected_seat: str | None = None

    def mark(self, phase: str, **fields: str | int) -> None:
        self.journal.record(phase, self.seat, self.attempt, **fields)

    def routed(self, decision: str | None, selected_seat: str, *, local: bool) -> None:
        if decision is None:
            raise LaunchRefusal(REFUSAL)
        if not local:
            self.mark("no-dispatch")
            self.mark("closed")
            return
        self.mark("routed", decision_id=decision, selected_seat=selected_seat)
        self.decision = decision
        self.selected_seat = selected_seat


def _confirm_hub(journal: recovery.Journal, state: dict[str, Any], hub: str, token: str) -> None:
    client = hubc.MemoryHubClient(hub, token)
    seat, attempt = state["seat"], state["attempt"]
    if "decision_id" not in state:
        lookup = fleet_client_policy._checked(
            *fleet_client_policy._request(
                "POST",
                "/policy",
                hub_url=hub,
                token=token,
                body={"action": "worker-route-proof", "session_id": f"{journal.run_id}:{seat}:{attempt}"},
            )
        )
        decision, selected = lookup.get("decision_id"), lookup.get("seat")
        if not isinstance(decision, str) or not decision or not isinstance(selected, str) or not selected:
            raise LaunchRefusal(REFUSAL)
        if (
            lookup.get("qualified_attempt") != f"{selected}:{attempt}"
            or lookup.get("enrolled_at") != state["enrolled_at"]
        ):
            raise LaunchRefusal(REFUSAL)
        journal.record("routed", seat, attempt, decision_id=decision, selected_seat=selected)
        state.update(decision_id=decision, selected_seat=selected)
    fields = {
        "decision_id": state["decision_id"],
        "run_id": journal.run_id,
        "seat": state["selected_seat"],
        "attempt_id": str(attempt),
    }
    request = {"admission_id": state["admission_id"]} if "admission_id" in state else fields
    try:
        report = client.call("worker_cleanup", timeout=None, **request)
    except hubc.HubRefusal as exc:
        if exc.status != 403:
            raise
        report = client.call("worker_cleanup_proof", timeout=None, **request)
    if (
        report.get("status") != "invalidated"
        or report.get("node_id") != state["node_id"]
        or report.get("enrolled_at") != state["enrolled_at"]
        or any(report.get(key) != value for key, value in fields.items())
        or ("admission_id" in state and report.get("admission_id") != state["admission_id"])
        or type(report.get("ended_ms")) is not int
        or report["ended_ms"] <= 0
    ):
        raise LaunchRefusal(REFUSAL)
    recorded_end = state.get("ended_ms")
    if recorded_end is None:
        journal.record("hub-ended", seat, attempt, ended_ms=report["ended_ms"])
    elif recorded_end != report["ended_ms"]:
        raise LaunchRefusal(REFUSAL)


def _confirm_local(journal: recovery.Journal, state: dict[str, Any]) -> None:
    seat, attempt = state["seat"], state["attempt"]
    if "delivery_name" not in state:
        with delivery._open_runtime():
            pass
    if "delivery_name" in state and "local_removed" not in state:
        delivery.cleanup_name(state["delivery_name"])
        journal.record("local-removed", seat, attempt)


def _cleanup(journal: recovery.Journal, authority: tuple[str, str]) -> None:
    state = journal.pending()
    if state is None:
        return
    hub, token = authority
    if state["hub"] != hub or ("spawning" in state and "stopped" not in state):
        raise LaunchRefusal(REFUSAL)
    if "dispatch_skipped" not in state:
        try:
            _confirm_hub(journal, state, hub, token)
        finally:
            _confirm_local(journal, state)
    journal.record("closed", state["seat"], state["attempt"])


def finish_previous(run_dir: Path, workspace: Path, run_id: str) -> None:
    """Recover under the ownership lock before allocating another attempt."""
    run_dir = run_journal.normalize_run_dir(run_dir)
    with _active_lock:
        if run_dir in _active:
            raise LaunchRefusal(REFUSAL)
        _active.add(run_dir)
    journal = recovery.Journal(run_dir, workspace, run_id)
    try:
        if journal.pending() is not None:
            _cleanup(journal, _credentials())
    except _RECOVERY_ERRORS:
        raise LaunchRefusal(REFUSAL) from None
    finally:
        with _active_lock:
            _active.remove(run_dir)


@contextmanager
def dispatch_authority(
    run_dir: Path | None,
    workspace: Path | None,
    run_id: str | None,
    seat: str,
    attempt: int | None,
) -> Iterator[None]:
    if run_dir is None or workspace is None or not run_id or attempt is None or attempt < 1:
        raise LaunchRefusal(REFUSAL)
    run_dir = run_journal.normalize_run_dir(run_dir)
    with _active_lock:
        if run_dir in _active:
            raise LaunchRefusal(REFUSAL)
        _active.add(run_dir)
    try:
        journal = recovery.Journal(run_dir, workspace, run_id)
        authority = _credentials()
        _cleanup(journal, authority)
        with delivery._open_runtime():
            pass
        client = hubc.MemoryHubClient(*authority)
        identity = client.call("worker_identity", timeout=None)
        node, enrolled = identity.get("node_id"), identity.get("enrolled_at")
        if not isinstance(node, str) or not node or not isinstance(enrolled, str) or not enrolled:
            raise LaunchRefusal(REFUSAL)
        grant = Dispatch(journal, seat, attempt, authority, client)
        grant.mark("opened", hub=client.hub_url, node_id=node, enrolled_at=enrolled)
        context = route_context.set(grant)
        try:
            yield
        finally:
            route_context.reset(context)
            _cleanup(journal, authority)
    except _RECOVERY_ERRORS:
        raise LaunchRefusal(REFUSAL) from None
    finally:
        with _active_lock:
            _active.remove(run_dir)


@contextmanager
def authorize() -> Iterator[None]:
    """Admit, issue and deliver the Hub-selected worker attempt."""
    grant = route_context.get()
    if grant is None or not grant.decision or grant.selected_seat != grant.seat:
        raise LaunchRefusal(REFUSAL)
    admitted = grant.client.call(
        "worker_admit",
        timeout=None,
        decision_id=grant.decision,
        run_id=grant.journal.run_id,
        seat=grant.seat,
        attempt_id=str(grant.attempt),
    )
    admission = admitted.get("admission_id")
    if not isinstance(admission, str) or not admission:
        raise LaunchRefusal(REFUSAL)
    grant.mark("admitted", admission_id=admission)
    reply = grant.client.call("worker_issue", admission_id=admission)
    bearer = reply.pop("bearer", None)
    if reply.get("status") != "issued" or reply.get("admission_id") != admission or not isinstance(bearer, str):
        raise LaunchRefusal(REFUSAL)
    with delivery.stage(
        bearer, hub=grant.client.hub_url, remember=lambda name: grant.mark("staging", delivery_name=name)
    ) as path:
        state = active_path.set(path)
        try:
            grant.mark("spawning")
            yield
            grant.mark("stopped")
        finally:
            active_path.reset(state)


def environment(environ: dict[str, str], path: Path) -> dict[str, str]:
    """Drop credential sources from both inherited and seat-specific variables."""
    return {
        **{
            key: value
            for key, value in environ.items()
            if not key.startswith(("BRIGADE_FLEET_", "BRIGADE_MEMORY_HUB_", "BRIGADE_MESSAGES_"))
        },
        delivery.PATH_ENV: str(path),
    }


def worker_mode() -> bool:
    return delivery.PATH_ENV in os.environ


def worker_client(*, transport: hubc.Transport | None = None) -> hubc.MemoryHubClient:
    path = Path(os.environ.get(delivery.PATH_ENV, ""))
    try:
        bearer = delivery.resolve(path)
        return hubc.MemoryHubClient(_hub_endpoint(delivery.bound_hub(path)), bearer, transport=transport)
    except (ValueError, delivery.DeliveryRefusal, hubc.HubConfigError, hubc.HubUnavailable):
        raise hubc.HubRefusal(403, {"code": "worker_memory_refused", "error": REFUSAL}) from None


def refuse(args) -> int:
    message = {"code": "worker_memory_refused", "error": REFUSAL}
    print(json.dumps(message) if getattr(args, "json", False) else REFUSAL, file=sys.stderr)
    return 1


def dispatch(args, *, transport: hubc.Transport | None = None) -> int:
    try:
        client = worker_client(transport=transport)
        if args.memory_command == "search" and not args.include_archived:
            body = client.call("search", query=args.query, limit=min(args.limit, 20))
        elif args.memory_command == "hub" and args.memory_hub_command == "card":
            fields = {"card_id": args.card_id, "offset": args.offset}
            if args.scope is not None:
                fields["scope"] = args.scope
            body = client.call("card", **fields)
        else:
            raise hubc.HubRefusal(403, {"code": "worker_memory_refused", "error": REFUSAL})
    except (HTTPException, hubc.HubRefusal, hubc.HubUnavailable):
        return refuse(args)
    if getattr(args, "json", False):
        print(json.dumps(body))
    elif args.memory_command == "search":
        for match in body.get("matches", []):
            print(f"{match.get('card_id', '')} {match.get('title', '')}".rstrip())
    else:
        print(body.get("card", {}).get("text", ""), end="")
    return 0
