"""Cross-platform worker memory grant supervisor, journal, env scrubbing, roster, and transport tests (H4 PR3).

Runs on Linux, macOS, and Windows CI using temp directories and an in-memory
delivery backend + fake Hub transport.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from pathlib import Path
from typing import Any

import pytest

from brigade import agents, memory_hub_client, run_transport
from brigade.roster import Agent, Roster, load_roster, worker_memory_for
from brigade.run_grant_delivery import (
    UNSUPPORTED_PLATFORM_CODE,
    WORKER_GRANT_PATH_ENV,
    DeliveryHandle,
    LinuxTmpfsDeliveryBackend,
    normalize_hub_url,
    read_grant_file,
)
from brigade.run_transport import Assignment
from brigade.run_worker_memory import (
    HubGrantClient,
    SingleDisclosureViolation,
    SlotBusyError,
    SlotConflictError,
    WorkerGrantJournal,
    WorkerGrantSession,
    WorkerMemoryError,
    build_worker_env_overrides,
    scrub_worker_env,
)


def _mint_bearer() -> str:
    return "brw." + ("B" * 43)


class _TempDeliveryBackend:
    """Cross-platform temp-dir delivery backend for supervisor contract tests."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir / "staged-grants"
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.staged: list[DeliveryHandle] = []
        self.removed: list[str] = []

    def stage(
        self,
        *,
        hub_url: str,
        bearer: str,
        grant_id: str,
        repo: str,
        expires_ms: int,
        handle_name: str | None = None,
    ) -> DeliveryHandle:
        name = handle_name if handle_name is not None else f"grant-{secrets.token_hex(16)}.json"
        path = self.base_dir / name
        payload = {
            "schema": "brigade.worker_memory_grant.v1",
            "hub_url": normalize_hub_url(hub_url),
            "bearer": bearer,
            "grant_id": grant_id,
            "repo": repo,
            "scope": f"repo:{repo}",
            "expires_ms": expires_ms,
        }
        path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        if os.name == "posix":
            os.chmod(path, 0o600)
        handle = DeliveryHandle(handle_name=name, path=path, dir_path=self.base_dir, mount_id=None)
        self.staged.append(handle)
        return handle

    def remove(self, handle: DeliveryHandle) -> None:
        self.removed.append(handle.handle_name)
        try:
            handle.path.unlink()
        except FileNotFoundError:
            pass


class _FakeHub:
    """Stateful fake Hub `/memory` worker_grant_* responder matching engines/hub/src/memory/worker_grant.rs."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.grants: dict[str, dict[str, Any]] = {}
        self.counter = 0
        self.fail_revoke_status: int | None = None
        self.fail_revoke_reason: str | None = None
        self.issue_already_issued: bool = False
        self.admit_refusal: tuple[int, dict[str, Any]] | None = None
        self.status_override: dict[str, Any] | None = None
        self.rotated_generation: bool = False
        self._lock = threading.Lock()

    def transport(self, url: str, token: str, body: dict[str, Any], timeout: float) -> tuple[int, Any]:
        del url, token, timeout
        with self._lock:
            self.calls.append(dict(body))
            action = body.get("action")
            if action == "worker_grant_admit":
                if self.admit_refusal is not None:
                    return self.admit_refusal
                self.counter += 1
                grant_id = f"wmg-test-{self.counter}"
                row = {
                    "grant_id": grant_id,
                    "state": "admitted",
                    "run_id": body["run_id"],
                    "seat": body["seat"],
                    "attempt_id": body["attempt_id"],
                    "repo": body["repo"],
                    "deadline_ms": 1_900_000_000_000,
                    "policy_version": 7,
                    "enrolled_at": "2026-12-30T00:00:00Z",
                    "ended_ms": None,
                    "ended_reason": None,
                }
                self.grants[grant_id] = row
                return 201, {
                    "status": "admitted",
                    "grant_id": grant_id,
                    "deadline_ms": row["deadline_ms"],
                    "policy_version": row["policy_version"],
                    "enrolled_at": row["enrolled_at"],
                }
            if action == "worker_grant_issue":
                grant_id = body["grant_id"]
                row = self.grants.get(grant_id)
                if row is None:
                    return 403, {"code": "worker_memory_refused", "reason": "unknown_grant", "error": "refused"}
                if self.issue_already_issued or row["state"] == "active":
                    return 200, {
                        "status": "already_issued",
                        "grant_id": grant_id,
                        "expires_ms": row["deadline_ms"],
                    }
                row["state"] = "active"
                return 201, {
                    "status": "issued",
                    "grant_id": grant_id,
                    "expires_ms": row["deadline_ms"],
                    "bearer": _mint_bearer(),
                }
            if action == "worker_grant_revoke":
                if self.fail_revoke_status is not None:
                    return self.fail_revoke_status, {
                        "code": "worker_memory_refused",
                        "reason": self.fail_revoke_reason or "hub_error",
                        "error": "revoke refused",
                    }
                row = self._find_grant(body)
                if row is None:
                    return 404, {"code": "worker_memory_grant_not_found", "error": "no such worker memory grant"}
                if row["state"] not in {"revoked", "expired"}:
                    row["state"] = "revoked"
                    row["ended_ms"] = 1_900_000_001_000
                    row["ended_reason"] = (
                        "node_generation_rotated" if self.rotated_generation else body.get("reason", "node_revoked")
                    )
                return 200, {
                    "status": row["state"],
                    "grant_id": row["grant_id"],
                    "ended_ms": row["ended_ms"],
                    "ended_reason": row["ended_reason"],
                }
            if action == "worker_grant_status":
                if self.status_override is not None:
                    return 200, {"grant": dict(self.status_override)}
                row = self._find_grant(body)
                if row is None:
                    return 404, {"code": "worker_memory_grant_not_found", "error": "not found"}
                return 200, {
                    "grant": {
                        "grant_id": row["grant_id"],
                        "state": row["state"],
                        "live": row["state"] == "active",
                        "ended_ms": row["ended_ms"],
                        "ended_reason": row["ended_reason"],
                        "enrolled_at": row["enrolled_at"],
                    }
                }
            return 400, {"code": "memory_request_invalid", "error": "unknown action"}

    def _find_grant(self, body: dict[str, Any]) -> dict[str, Any] | None:
        if "grant_id" in body:
            return self.grants.get(body["grant_id"])
        for row in self.grants.values():
            if (
                row["run_id"] == body.get("run_id")
                and row["seat"] == body.get("seat")
                and row["attempt_id"] == body.get("attempt_id")
            ):
                return row
        return None


def _make_session(
    tmp_path: Path,
    hub: _FakeHub,
    delivery: Any | None = None,
    *,
    run_id: str = "run-001",
    repo: str = "escoffier-labs/brigadestack",
) -> tuple[WorkerGrantSession, Any]:
    backend = delivery if delivery is not None else _TempDeliveryBackend(tmp_path)
    client = memory_hub_client.MemoryHubClient(
        "http://127.0.0.1:8787",
        "node-secret-token-for-unit-test-only",
        transport=hub.transport,
    )
    session = WorkerGrantSession(
        HubGrantClient(client),
        backend,
        run_dir=tmp_path / "run",
        run_id=run_id,
        repo=repo,
    )
    return session, backend


def test_grant_lifecycle_happy_path_and_no_secret_leaks(tmp_path: Path) -> None:
    hub = _FakeHub()
    session, backend = _make_session(tmp_path, hub)

    with session.acquire(seat="coder", attempt_id="coder:1", harness="codex") as lease:
        assert lease.grant_path.is_file()
        payload = read_grant_file(lease.grant_path)
        assert payload.bearer == _mint_bearer()
        assert _mint_bearer() not in repr(lease)
        lease.succeeded = True
        lease.exit_code = 0

    assert not lease.grant_path.exists()
    assert len(backend.removed) == 1
    assert [c["action"] for c in hub.calls] == [
        "worker_grant_admit",
        "worker_grant_issue",
        "worker_grant_revoke",
    ]
    assert hub.calls[2]["reason"] == "attempt_completed"

    journal_text = session.journal.path.read_text(encoding="utf-8")
    assert "brw." not in journal_text
    assert _mint_bearer() not in journal_text
    assert "node-secret-token" not in journal_text

    state = session.journal.slot_states()[("coder", "coder:1")]
    assert state.phases == (
        "opened",
        "admitted",
        "staging",
        "spawning",
        "stopped",
        "hub-ended",
        "local-removed",
        "closed",
    )
    assert state.closed


def test_single_disclosure_already_issued_revokes_and_fails_closed(tmp_path: Path) -> None:
    hub = _FakeHub()
    hub.issue_already_issued = True
    session, backend = _make_session(tmp_path, hub)

    with pytest.raises(SingleDisclosureViolation):
        with session.acquire(seat="coder", attempt_id="coder:1"):
            pytest.fail("must not yield when already_issued")

    assert not backend.staged
    assert [c["action"] for c in hub.calls] == [
        "worker_grant_admit",
        "worker_grant_issue",
        "worker_grant_revoke",
    ]
    assert hub.calls[2]["reason"] == "launch_failed"
    state = session.journal.slot_states()[("coder", "coder:1")]
    assert state.closed


def test_local_cleanup_runs_even_when_hub_revoke_fails(tmp_path: Path) -> None:
    hub = _FakeHub()
    session, backend = _make_session(tmp_path, hub)

    with session.acquire(seat="coder", attempt_id="coder:1") as lease:
        staged_path = lease.grant_path
        assert staged_path.is_file()
        hub.fail_revoke_status = 503
        lease.succeeded = True

    # Local bearer file MUST still be deleted even though Hub revocation failed.
    assert not staged_path.exists()
    assert len(backend.removed) == 1
    state = session.journal.slot_states()[("coder", "coder:1")]
    assert "local-removed" in state.phases
    assert "hub-ended" not in state.phases
    assert not state.closed

    # Later recovery finishes Hub revocation and closes the slot.
    hub.fail_revoke_status = None
    results = session.recover_run(grants_dir=backend.base_dir)
    assert len(results) == 1
    assert results[0].status == "recovered"
    assert session.journal.slot_states()[("coder", "coder:1")].closed


def test_recovery_across_every_crash_phase(tmp_path: Path) -> None:
    hub = _FakeHub()
    session, backend = _make_session(tmp_path, hub)

    # 1) Crash after `opened` (Hub never admitted -> 404 on revoke).
    session.journal.append(
        run_id="run-001",
        seat="s1",
        attempt_id="s1:1",
        phase="opened",
        fields={"hub": "http://127.0.0.1:8787", "repo": "escoffier-labs/brigadestack"},
    )
    res1 = session.recover_slot("s1", "s1:1", grants_dir=backend.base_dir)
    assert res1.status == "recovered"
    assert session.journal.slot_states()[("s1", "s1:1")].closed

    # 2) Crash after `spawning` without `stopped`: blocked until confirm_dead=True.
    admitted = session.hub.admit(repo="escoffier-labs/brigadestack", run_id="run-001", seat="s2", attempt_id="s2:1")
    issued = session.hub.issue(admitted.grant_id)
    handle = backend.stage(
        hub_url="http://127.0.0.1:8787",
        bearer=issued.bearer,
        grant_id=admitted.grant_id,
        repo="escoffier-labs/brigadestack",
        expires_ms=issued.expires_ms,
    )
    session.journal.append(run_id="run-001", seat="s2", attempt_id="s2:1", phase="opened")
    session.journal.append(
        run_id="run-001", seat="s2", attempt_id="s2:1", phase="admitted", fields={"grant_id": admitted.grant_id}
    )
    session.journal.append(
        run_id="run-001",
        seat="s2",
        attempt_id="s2:1",
        phase="staging",
        fields={"grant_id": admitted.grant_id, "handle_name": handle.handle_name},
    )
    session.journal.append(
        run_id="run-001", seat="s2", attempt_id="s2:1", phase="spawning", fields={"grant_id": admitted.grant_id}
    )

    blocked = session.recover_slot("s2", "s2:1", confirm_dead=lambda _pid: False, grants_dir=backend.base_dir)
    assert blocked.status == "blocked_alive"
    assert handle.path.is_file()

    # Refuses slot reuse while unstopped.
    with pytest.raises(SlotBusyError):
        with session.acquire(seat="s2", attempt_id="s2:1"):
            pass

    recovered = session.recover_slot("s2", "s2:1", confirm_dead=lambda _pid: True, grants_dir=backend.base_dir)
    assert recovered.status == "recovered"
    assert not handle.path.exists()
    assert session.journal.slot_states()[("s2", "s2:1")].closed

    # Closed slot cannot be reused; must allocate a fresh attempt_id.
    with pytest.raises(SlotConflictError):
        with session.acquire(seat="s2", attempt_id="s2:1"):
            pass


def test_recovery_handles_rotated_generation_and_reenrolled_node(tmp_path: Path) -> None:
    hub = _FakeHub()
    session, backend = _make_session(tmp_path, hub)

    # Rotated node generation: Hub revokes with node_generation_rotated.
    admitted = session.hub.admit(repo="escoffier-labs/brigadestack", run_id="run-001", seat="rot", attempt_id="rot:1")
    session.journal.append(run_id="run-001", seat="rot", attempt_id="rot:1", phase="opened")
    session.journal.append(
        run_id="run-001", seat="rot", attempt_id="rot:1", phase="admitted", fields={"grant_id": admitted.grant_id}
    )
    hub.rotated_generation = True
    res_rot = session.recover_slot("rot", "rot:1", grants_dir=backend.base_dir)
    assert res_rot.status == "recovered"
    assert session.journal.slot_states()[("rot", "rot:1")].ended_reason == "node_generation_rotated"

    # Full re-enrollment: revoke returns 403 node_reenrolled; status confirms expired -> closes.
    hub.rotated_generation = False
    admitted2 = session.hub.admit(repo="escoffier-labs/brigadestack", run_id="run-001", seat="re", attempt_id="re:1")
    session.journal.append(run_id="run-001", seat="re", attempt_id="re:1", phase="opened")
    session.journal.append(
        run_id="run-001", seat="re", attempt_id="re:1", phase="admitted", fields={"grant_id": admitted2.grant_id}
    )
    hub.fail_revoke_status = 403
    hub.fail_revoke_reason = "node_reenrolled"
    hub.status_override = {
        "grant_id": admitted2.grant_id,
        "state": "active",
        "live": False,
        "ended_ms": None,
        "ended_reason": None,
    }
    res_blocked = session.recover_slot("re", "re:1", grants_dir=backend.base_dir)
    assert res_blocked.status == "blocked_hub"

    hub.status_override = {
        "grant_id": admitted2.grant_id,
        "state": "expired",
        "live": False,
        "ended_ms": 1_900_000_002_000,
        "ended_reason": "ttl_expired",
    }
    res_done = session.recover_slot("re", "re:1", grants_dir=backend.base_dir)
    assert res_done.status == "recovered"
    assert session.journal.slot_states()[("re", "re:1")].closed


def test_parallel_wave_isolation_allows_concurrent_seats(tmp_path: Path) -> None:
    hub = _FakeHub()
    session, _backend = _make_session(tmp_path, hub)
    barrier = threading.Barrier(2, timeout=5)
    errors: list[BaseException] = []

    def run_seat(seat: str) -> None:
        try:
            with session.acquire(seat=seat, attempt_id=f"{seat}:1") as lease:
                barrier.wait()
                assert lease.grant_path.is_file()
                lease.succeeded = True
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    t1 = threading.Thread(target=run_seat, args=("seat-a",))
    t2 = threading.Thread(target=run_seat, args=("seat-b",))
    t1.start()
    t2.start()
    t1.join(timeout=5)
    t2.join(timeout=5)
    assert not errors
    states = session.journal.slot_states()
    assert states[("seat-a", "seat-a:1")].closed
    assert states[("seat-b", "seat-b:1")].closed


def test_journal_refuses_secret_bearer(tmp_path: Path) -> None:
    journal = WorkerGrantJournal(tmp_path / "run")
    with pytest.raises(WorkerMemoryError) as exc1:
        journal.append(run_id="r1", seat="s1", attempt_id="s1:1", phase="staging", fields={"bearer": _mint_bearer()})
    assert exc1.value.code == "worker_memory_secret_leak"

    with pytest.raises(WorkerMemoryError) as exc2:
        journal.append(
            run_id="r1", seat="s1", attempt_id="s1:1", phase="staging", fields={"handle_name": _mint_bearer()}
        )
    assert exc2.value.code == "worker_memory_secret_leak"


def test_env_scrubbing_strips_fleet_memory_messages_prefixes() -> None:
    parent = {
        "PATH": "/usr/bin",
        "BRIGADE_HOME": "/tmp/brigade",
        "BRIGADE_FLEET_TOKEN": "admin-secret",
        "BRIGADE_FLEET_NODE_TOKEN": "node-secret",
        "BRIGADE_MEMORY_HUB_URL": "https://hub.example.test",
        "BRIGADE_MEMORY_HUB_TOKEN_FILE": "/tmp/token",
        "BRIGADE_MEMORY_REPLICA_PRINCIPAL": "bot",
        "BRIGADE_MESSAGES_TOKEN": "msg-secret",
    }
    scrubbed = scrub_worker_env(parent)
    assert scrubbed == {"PATH": "/usr/bin", "BRIGADE_HOME": "/tmp/brigade"}

    seat_env = {
        "ANTHROPIC_BASE_URL": "https://api.example.test",
        "BRIGADE_FLEET_NODE_TOKEN": "leaked",
        "BRIGADE_MEMORY_HUB_TOKEN_FILE_REF": "SOME_VAR",
        "BRIGADE_MESSAGES_HUB_URL": "https://msg.example.test",
    }
    overrides = build_worker_env_overrides(
        seat_env,
        base_env=parent,
        grant_path=Path("/tmp/grant-abc.json"),
        run_id="run-123",
    )
    assert overrides is not None
    assert overrides["ANTHROPIC_BASE_URL"] == "https://api.example.test"
    assert overrides["BRIGADE_RUN_ID"] == "run-123"
    assert overrides[WORKER_GRANT_PATH_ENV] == str(Path("/tmp/grant-abc.json"))
    assert overrides["BRIGADE_FLEET_TOKEN"] == ""
    assert overrides["BRIGADE_FLEET_NODE_TOKEN"] == ""
    assert overrides["BRIGADE_MEMORY_HUB_URL"] == ""
    assert overrides["BRIGADE_MEMORY_HUB_TOKEN_FILE"] == ""
    assert overrides["BRIGADE_MESSAGES_TOKEN"] == ""
    assert "BRIGADE_MEMORY_HUB_TOKEN_FILE_REF" not in overrides
    assert "BRIGADE_MESSAGES_HUB_URL" not in overrides


def test_roster_worker_memory_opt_in_default_off_and_validation(tmp_path: Path) -> None:
    toml_default = """
orchestrator = "chef"
[agents.chef]
cli = "codex"
role = "orchestrator"
[agents.coder]
cli = "claude"
role = "worker"
"""
    r_default = load_roster(tmp_path / "r1.toml", text=toml_default)
    assert r_default.worker_memory == "off"
    assert worker_memory_for(r_default.agents["coder"], r_default) == "off"

    toml_optin = """
orchestrator = "chef"
worker_memory = "hub-read"
[agents.chef]
cli = "codex"
role = "orchestrator"
[agents.coder]
cli = "claude"
role = "worker"
[agents.isolated]
cli = "claude"
role = "worker"
worker_memory = "off"
"""
    r_optin = load_roster(tmp_path / "r2.toml", text=toml_optin)
    assert r_optin.worker_memory == "hub-read"
    assert worker_memory_for(r_optin.agents["coder"], r_optin) == "hub-read"
    assert worker_memory_for(r_optin.agents["isolated"], r_optin) == "off"

    toml_bad = """
orchestrator = "chef"
worker_memory = "write"
[agents.chef]
cli = "codex"
role = "orchestrator"
"""
    with pytest.raises(ValueError, match="worker_memory"):
        load_roster(tmp_path / "r3.toml", text=toml_bad)


def test_dispatch_default_off_makes_zero_hub_calls_and_scrubs_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("BRIGADE_FLEET_NODE_TOKEN", "host-node-secret")
    monkeypatch.setenv("BRIGADE_MEMORY_HUB_TOKEN_FILE", str(tmp_path / "tok"))
    monkeypatch.setenv("BRIGADE_MESSAGES_TOKEN", "host-msg-secret")

    hub = _FakeHub()
    session, backend = _make_session(tmp_path, hub)
    captured: dict[str, Any] = {}

    def fake_proc_run(argv: list[str], **kw: Any) -> agents.proc.Result:
        captured["argv"] = argv
        captured["env"] = kw.get("env")
        return agents.proc.Result(0, "done", "")

    monkeypatch.setattr(agents.proc, "which", lambda c: f"/x/{c}.exe" if os.name == "nt" else f"/x/{c}")
    monkeypatch.setattr(agents.proc, "run", fake_proc_run)

    r = Roster(
        orchestrator="chef",
        agents={
            "chef": Agent(name="chef", cli="codex", role="plan"),
            "coder": Agent(name="coder", cli="claude", role="worker"),
        },
    )
    results = run_transport.dispatch(
        [Assignment(worker="coder", task="check code")],
        r,
        build_prompt=lambda agent, assignment, **kw: assignment.task,
        run_appserver_worker=lambda *a, **kw: agents.AgentResult(text="", ok=False),
        event_writer=lambda *a, **kw: None,
        read_only=True,
        output_dir=tmp_path / "run",
        worker_memory_session=session,
    )
    assert results[0].ok
    assert hub.calls == []
    assert backend.staged == []
    assert captured["env"]["BRIGADE_FLEET_NODE_TOKEN"] == ""
    assert captured["env"]["BRIGADE_MEMORY_HUB_TOKEN_FILE"] == ""
    assert captured["env"]["BRIGADE_MESSAGES_TOKEN"] == ""
    assert WORKER_GRANT_PATH_ENV not in captured["env"]


def test_dispatch_hub_read_delivers_grant_scrubs_env_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("BRIGADE_FLEET_TOKEN", "admin-secret")
    monkeypatch.setenv("BRIGADE_MEMORY_HUB_URL", "https://hub.example.test")
    hub = _FakeHub()
    session, backend = _make_session(tmp_path, hub)
    captured: dict[str, Any] = {}

    def fake_proc_run(argv: list[str], **kw: Any) -> agents.proc.Result:
        env = kw.get("env") or {}
        grant_path = Path(env[WORKER_GRANT_PATH_ENV])
        assert grant_path.is_file()
        captured["argv"] = list(argv)
        captured["env"] = dict(env)
        captured["grant_path"] = grant_path
        captured["payload"] = read_grant_file(grant_path)
        return agents.proc.Result(0, "worker result", "")

    monkeypatch.setattr(agents.proc, "which", lambda c: f"/x/{c}.exe" if os.name == "nt" else f"/x/{c}")
    monkeypatch.setattr(agents.proc, "run", fake_proc_run)

    r = Roster(
        orchestrator="chef",
        agents={
            "chef": Agent(name="chef", cli="codex", role="plan"),
            "coder": Agent(name="coder", cli="claude", role="worker", worker_memory="hub-read"),
        },
    )
    results = run_transport.dispatch(
        [Assignment(worker="coder", task="investigate bug")],
        r,
        build_prompt=lambda agent, assignment, **kw: assignment.task,
        run_appserver_worker=lambda *a, **kw: agents.AgentResult(text="", ok=False),
        event_writer=lambda *a, **kw: None,
        read_only=True,
        output_dir=tmp_path / "run",
        worker_memory_session=session,
    )
    assert results[0].ok
    assert captured["payload"].bearer == _mint_bearer()
    # Bearer never leaked into argv, env, result, or journal.
    assert _mint_bearer() not in " ".join(captured["argv"])
    assert _mint_bearer() not in json.dumps(captured["env"])
    assert _mint_bearer() not in str(results[0])
    assert _mint_bearer() not in session.journal.path.read_text(encoding="utf-8")
    # Prompt received bearer-free CLI hint.
    assert WORKER_GRANT_PATH_ENV in " ".join(captured["argv"])
    # Host credentials scrubbed.
    assert captured["env"]["BRIGADE_FLEET_TOKEN"] == ""
    assert captured["env"]["BRIGADE_MEMORY_HUB_URL"] == ""
    # Staged grant file deleted and Hub grant revoked on exit.
    assert not captured["grant_path"].exists()
    assert [c["action"] for c in hub.calls] == [
        "worker_grant_admit",
        "worker_grant_issue",
        "worker_grant_revoke",
    ]


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_dispatch_non_linux_fails_closed_without_invoking_worker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, platform: str
) -> None:
    hub = _FakeHub()
    unsupported_backend = LinuxTmpfsDeliveryBackend(platform=platform)
    session, _ = _make_session(tmp_path, hub, delivery=unsupported_backend)
    invoked = {"count": 0}

    def fake_run_agent(*args: Any, **kwargs: Any) -> agents.AgentResult:
        invoked["count"] += 1
        return agents.AgentResult(text="should not run", ok=True)

    monkeypatch.setattr(agents, "run_agent", fake_run_agent)

    r = Roster(
        orchestrator="chef",
        agents={
            "chef": Agent(name="chef", cli="codex", role="plan"),
            "coder": Agent(name="coder", cli="claude", role="worker", worker_memory="hub-read"),
        },
    )
    results = run_transport.dispatch(
        [Assignment(worker="coder", task="investigate bug")],
        r,
        build_prompt=lambda agent, assignment, **kw: assignment.task,
        run_appserver_worker=lambda *a, **kw: agents.AgentResult(text="", ok=False),
        event_writer=lambda *a, **kw: None,
        read_only=True,
        output_dir=tmp_path / "run",
        worker_memory_session=session,
    )
    assert not results[0].ok
    assert results[0].failure_phase == "preflight"
    assert results[0].failure_kind == UNSUPPORTED_PLATFORM_CODE
    assert invoked["count"] == 0
    assert hub.calls == []


def test_hub_status_requires_wrapped_grant_object() -> None:
    def flat_transport(_url: str, _token: str, _body: dict[str, Any], _timeout: float) -> tuple[int, Any]:
        return 200, {"grant_id": "wmg-1", "state": "expired", "live": False}

    client = memory_hub_client.MemoryHubClient(
        "http://127.0.0.1:8787",
        "node-secret-token-for-unit-test-only",
        transport=flat_transport,
    )
    with pytest.raises(WorkerMemoryError) as exc_info:
        HubGrantClient(client).status(grant_id="wmg-1")
    assert exc_info.value.code == "worker_memory_malformed_reply"


def test_dispatch_repeated_calls_and_explicit_attempt_ids_do_not_collide(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hub = _FakeHub()
    session, _backend = _make_session(tmp_path, hub)

    def fake_proc_run(argv: list[str], **kw: Any) -> agents.proc.Result:
        out = json.dumps({"type": "result", "result": "ok"}) if "json" in argv else "ok"
        return agents.proc.Result(0, out, "")

    monkeypatch.setattr(agents.proc, "which", lambda c: f"/x/{c}.exe" if os.name == "nt" else f"/x/{c}")
    monkeypatch.setattr(agents.proc, "run", fake_proc_run)

    r = Roster(
        orchestrator="chef",
        agents={
            "chef": Agent(name="chef", cli="codex", role="plan"),
            "coder": Agent(name="coder", cli="claude", role="worker", worker_memory="hub-read"),
        },
    )
    # First dispatch call uses explicit attempt_id="2" then None in same dispatch.
    res1 = run_transport.dispatch(
        [
            Assignment(worker="coder", task="t1", stage=1, attempt_id="2"),
            Assignment(worker="coder", task="t2", stage=2, attempt_id=None),
        ],
        r,
        build_prompt=lambda agent, assignment, **kw: assignment.task,
        run_appserver_worker=lambda *a, **kw: agents.AgentResult(text="", ok=False),
        event_writer=lambda *a, **kw: None,
        read_only=True,
        output_dir=tmp_path / "run",
        worker_memory_session=session,
    )
    assert [x.ok for x in res1] == [True, True]

    # Second dispatch call against the same output_dir/session must not collide on coder:1.
    res2 = run_transport.dispatch(
        [Assignment(worker="coder", task="t3")],
        r,
        build_prompt=lambda agent, assignment, **kw: assignment.task,
        run_appserver_worker=lambda *a, **kw: agents.AgentResult(text="", ok=False),
        event_writer=lambda *a, **kw: None,
        read_only=True,
        output_dir=tmp_path / "run",
        worker_memory_session=session,
    )
    assert res2[0].ok
    admit_attempts = [c["attempt_id"] for c in hub.calls if c["action"] == "worker_grant_admit"]
    assert len(admit_attempts) == 3
    assert len(set(admit_attempts)) == 3
    assert "coder:2" in admit_attempts


def test_ambiguous_admit_failure_revokes_or_leaves_open_for_recovery(tmp_path: Path) -> None:
    hub = _FakeHub()
    # Hub commits the row on admit, then returns 503 (ambiguous failure).
    orig_transport = hub.transport

    def ambiguous_transport(url: str, token: str, body: dict[str, Any], timeout: float) -> tuple[int, Any]:
        if body.get("action") == "worker_grant_admit":
            orig_transport(url, token, body, timeout)
            return 503, {"code": "worker_memory_unavailable", "error": "timeout after commit"}
        return orig_transport(url, token, body, timeout)

    backend = _TempDeliveryBackend(tmp_path)
    client = memory_hub_client.MemoryHubClient(
        "http://127.0.0.1:8787",
        "node-secret-token-for-unit-test-only",
        transport=ambiguous_transport,
    )
    session = WorkerGrantSession(
        HubGrantClient(client),
        backend,
        run_dir=tmp_path / "run",
        run_id="run-ambig",
        repo="escoffier-labs/brigadestack",
    )

    # Case 1: revoke also fails -> slot must NOT be marked closed so recover_run() reconciles it.
    hub.fail_revoke_status = 503
    with pytest.raises(WorkerMemoryError):
        with session.acquire(seat="coder", attempt_id="coder:1"):
            pass
    assert not session.journal.slot_states()[("coder", "coder:1")].closed

    hub.fail_revoke_status = None
    recovered = session.recover_run(grants_dir=backend.base_dir)
    assert len(recovered) == 1
    assert recovered[0].status == "recovered"
    assert session.journal.slot_states()[("coder", "coder:1")].closed


def test_staging_journaled_before_file_creation_prevents_orphan_on_crash(tmp_path: Path) -> None:
    hub = _FakeHub()
    session_box: dict[str, WorkerGrantSession] = {}
    saw_staging_before_write = {"ok": False}

    class _CrashingBackend(_TempDeliveryBackend):
        def stage(
            self,
            *,
            hub_url: str,
            bearer: str,
            grant_id: str,
            repo: str,
            expires_ms: int,
            handle_name: str | None = None,
        ) -> DeliveryHandle:
            state = session_box["s"].journal.slot_states()[("coder", "coder:1")]
            saw_staging_before_write["ok"] = "staging" in state.phases and state.handle_name == handle_name
            super().stage(
                hub_url=hub_url,
                bearer=bearer,
                grant_id=grant_id,
                repo=repo,
                expires_ms=expires_ms,
                handle_name=handle_name,
            )
            raise RuntimeError("simulated crash right after file creation")

    backend = _CrashingBackend(tmp_path)
    session, _ = _make_session(tmp_path, hub, delivery=backend)
    session_box["s"] = session

    with pytest.raises(RuntimeError, match="simulated crash"):
        with session.acquire(seat="coder", attempt_id="coder:1"):
            pass

    assert saw_staging_before_write["ok"]
    # File was created before the crash; recover_slot finds handle_name in journal and deletes it.
    staged_files = list(backend.base_dir.glob("grant-*.json"))
    assert len(staged_files) == 1
    res = session.recover_slot("coder", "coder:1", grants_dir=backend.base_dir)
    assert res.status == "recovered"
    assert not staged_files[0].exists()


def test_dispatch_non_direct_transports_fail_closed_for_hub_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hub = _FakeHub()
    session, _ = _make_session(tmp_path, hub)
    appserver_called = {"count": 0}

    def fake_appserver(*args: Any, **kwargs: Any) -> agents.AgentResult:
        appserver_called["count"] += 1
        return agents.AgentResult(text="should not run", ok=True)

    r_acpx = Roster(
        orchestrator="chef",
        agents={
            "chef": Agent(name="chef", cli="codex", role="plan"),
            "cur": Agent(
                name="cur",
                cli="cursor",
                role="worker",
                transport="acpx",
                transport_version="0.12.0",
                worker_memory="hub-read",
            ),
        },
    )
    res_acpx = run_transport.dispatch(
        [Assignment(worker="cur", task="check")],
        r_acpx,
        build_prompt=lambda agent, assignment, **kw: assignment.task,
        run_appserver_worker=fake_appserver,
        event_writer=lambda *a, **kw: None,
        read_only=True,
        output_dir=tmp_path / "run-acpx",
        worker_memory_session=session,
    )
    assert not res_acpx[0].ok
    assert res_acpx[0].failure_phase == "preflight"
    assert res_acpx[0].failure_kind == "worker_memory_unsupported_transport"

    r_app = Roster(
        orchestrator="chef",
        agents={
            "chef": Agent(name="chef", cli="codex", role="plan"),
            "cx": Agent(name="cx", cli="codex", role="worker", worker_memory="hub-read"),
        },
    )
    res_app = run_transport.dispatch(
        [Assignment(worker="cx", task="check")],
        r_app,
        build_prompt=lambda agent, assignment, **kw: assignment.task,
        run_appserver_worker=fake_appserver,
        event_writer=lambda *a, **kw: None,
        read_only=True,
        appserver=object(),
        output_dir=tmp_path / "run-app",
        worker_memory_session=session,
    )
    assert not res_app[0].ok
    assert res_app[0].failure_phase == "preflight"
    assert res_app[0].failure_kind == "worker_memory_unsupported_transport"
    assert appserver_called["count"] == 0
    assert hub.calls == []


def test_cleanup_revokes_when_stopped_journal_fails_and_recovery_reports_blocked_local(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hub = _FakeHub()
    session, backend = _make_session(tmp_path, hub)
    orig_append = session.journal.append

    def fail_on_stopped(*args: Any, **kwargs: Any) -> dict[str, Any]:
        if kwargs.get("phase") == "stopped":
            raise OSError("disk full")
        return orig_append(*args, **kwargs)

    monkeypatch.setattr(session.journal, "append", fail_on_stopped)
    with session.acquire(seat="coder", attempt_id="coder:1") as lease:
        staged = lease.grant_path
        lease.succeeded = True

    # Even though phase="stopped" failed to write, Hub revoke AND local unlink both ran.
    assert [c["action"] for c in hub.calls] == [
        "worker_grant_admit",
        "worker_grant_issue",
        "worker_grant_revoke",
    ]
    assert not staged.exists()

    # Recovery with unknown grants_dir reports "blocked_local" (not "blocked_alive").
    monkeypatch.setattr(session.journal, "append", orig_append)
    session.journal.append(run_id="run-001", seat="loc", attempt_id="loc:1", phase="opened")
    session.journal.append(
        run_id="run-001",
        seat="loc",
        attempt_id="loc:1",
        phase="staging",
        fields={"handle_name": "grant-" + ("0" * 32) + ".json"},
    )
    res_local = session.recover_slot("loc", "loc:1", grants_dir=None)
    assert res_local.status == "blocked_local"


def test_journal_append_rolls_back_partial_write(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    journal = WorkerGrantJournal(tmp_path / "run")
    journal.append(run_id="r1", seat="s1", attempt_id="s1:1", phase="opened")

    real_write = os.write

    def short_write(fd: int, data: bytes) -> int:
        return real_write(fd, data[:10])

    monkeypatch.setattr(os, "write", short_write)
    with pytest.raises(OSError, match="short write"):
        journal.append(run_id="r1", seat="s1", attempt_id="s1:1", phase="closed")

    monkeypatch.setattr(os, "write", real_write)
    events = journal.read_events()
    assert len(events) == 1
    assert events[0]["phase"] == "opened"
