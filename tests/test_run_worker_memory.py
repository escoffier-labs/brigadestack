"""Local direct launch and read-only resolver against a disposable native Hub."""

from contextlib import closing, contextmanager
import os
from pathlib import Path
import sqlite3
import sys
import tempfile

import pytest

from brigade import (
    agents,
    fleet_client_policy,
    fleet_hub,
    fleet_hub_policy,
    fleet_policy,
    fleet_t3_transport,
    fleet_session_bootstrap,
    memory_hub_client as hubc,
    proc,
    run_grant_delivery,
    run_transport,
)
from brigade import run_worker_memory as worker
from brigade.roster import Agent, Roster, load_roster
from brigade.run_transport import Assignment
from tests.test_fleet_routing import _observe, _t3_health

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux direct worker grants")
SCOPE = "repo:example.test/project/repo"


@pytest.fixture
def disposable(monkeypatch, tmp_path):
    binary = os.environ.get("BRIGADE_2615_HUB_BINARY")
    if not binary:
        pytest.skip("set BRIGADE_2615_HUB_BINARY to the disposable native Hub executable")
    from importlib import import_module

    helper = Path(__file__).resolve().parents[1] / "registry/skills/verify-brigade"
    monkeypatch.syspath_prepend(str(helper))
    contract = import_module("hub_contract")
    monkeypatch.setattr(contract.Hub, "__repr__", lambda self: "<disposable Hub>")
    state = tmp_path / "hub"
    state.mkdir()
    with closing(fleet_hub.init_db(state / "hub.db")) as db:
        _, token = fleet_hub.add_node(db, "node-test")
        document = {
            "schema": fleet_policy.POLICY_SCHEMA,
            "defaults": {"roles": {"impl": "coder"}},
            "consumers": {"brigade-run": {}},
            "routing": {
                "enabled": True,
                "workload_requirements": {"development": {"os": "linux"}},
            },
            "machines": {"machine": {"os": "linux", "node_id": "node-test", "concurrency": 1}},
            "seats": {"coder": {"provider": "openai", "model": "synthetic"}},
            "memory": {"local_worker_reads": {"node-test": {"repositories": [SCOPE[5:]]}}},
        }
        fleet_hub_policy.save_policy(db, document, expected_version=1, actor="operator", reason="test")
        _observe(db, "node-test", load=0.0, usable_seats=["coder"])
        _t3_health(db, "node-test")
    hub = contract.launch_hub(
        f"{binary} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}} --route-mode memory=native",
        brigade=[sys.executable, "-m", "brigade"],
        state_dir=state,
        startup_timeout=30,
        env_overrides={"BRIGADE_HUB_PYTHON": sys.executable},
    )
    try:
        monkeypatch.setenv("BRIGADE_FLEET_HUB_URL", hub.url)
        monkeypatch.setenv("BRIGADE_FLEET_NODE_TOKEN", token)
        with tempfile.TemporaryDirectory(dir="/dev/shm") as entry:
            runtime = Path(entry)
            monkeypatch.setattr(run_grant_delivery, "_runtime_path", lambda: runtime)
            route = fleet_t3_transport.SourceTransport(
                cwd=tmp_path,
                run_id="run",
                repo_identity=SCOPE[5:],
                node_id="node-test",
                document=document,
                policy_client=fleet_client_policy,
                client=fleet_t3_transport.T3FleetClient(),
            )
            yield hub, runtime, state, route
    finally:
        contract.stop_hub(hub)


@contextmanager
def _supervisor(tmp_path):
    from brigade import run_journal, runguard

    run_dir = tmp_path / "run"
    run_dir.mkdir(exist_ok=True)
    with runguard.run_lock(tmp_path, run_dir=run_dir, stale_action="claim"):
        journal = run_dir / "events" / "lifecycle.jsonl"
        if not journal.exists():
            run_journal.append_event(
                journal,
                run_id="run",
                event_type="run.created",
                payload={},
                idempotency_key="fixture-run",
                expected_previous_sequence=0,
                workspace=tmp_path,
            )
        yield run_dir


def _record_request(run_dir, workspace, seat, attempt):
    from brigade import run_journal

    journal = run_dir / "events" / "lifecycle.jsonl"
    report = run_journal.read_journal_bounded(journal)
    run_journal.append_event(
        journal,
        run_id="run",
        event_type="run.dispatch.requested",
        payload={"seat": seat, "attempt": attempt, "detail": "requested"},
        idempotency_key=f"fixture-dispatch:{seat}:{attempt}",
        expected_previous_sequence=report.events[-1].sequence,
        workspace=workspace,
    )
    return attempt


@contextmanager
def _grant_supervisor(workspace):
    with _supervisor(workspace) as run_dir:
        _record_request(run_dir, workspace, "coder", 1)
        with worker.dispatch_authority(run_dir, workspace, "run", "coder", 1):
            yield


def _launch(
    monkeypatch,
    tmp_path,
    *,
    route=None,
    runtime=None,
    body=None,
    grant_enabled=True,
    attempt=1,
    seat="coder",
    expect_spawn=True,
):

    if body is None:
        body = f"""
import os
from pathlib import Path
from brigade import run_grant_delivery, run_worker_memory as worker
run_grant_delivery._runtime_path = lambda: Path({str(runtime)!r})
assert not any(k.startswith(("BRIGADE_FLEET_", "BRIGADE_MEMORY_HUB_")) for k in os.environ)
client = worker.worker_client()
if "matches" not in client.call("search", query="needle"):
    raise SystemExit(1)
print("worker-ran")
"""
    # Model selection is independent of the grant. This fixture supplies an
    # already-resolved prompt while the real grant client and spawn run below.
    monkeypatch.setattr(fleet_session_bootstrap, "ensure_prompt", lambda prompt, **kwargs: prompt)
    marker = tmp_path / f"spawn-{attempt}"
    launched_body = f"from pathlib import Path\nPath({str(marker)!r}).touch()\n" + body
    monkeypatch.setattr(agents, "build_argv", lambda *args, **kwargs: [sys.executable, "-c", launched_body])
    monkeypatch.setattr(
        agents,
        "resolve_agent_executable",
        lambda *args, **kwargs: proc.ExecutableIdentity(
            command="python", path=sys.executable, kind="native", runnable=True, detail="synthetic worker"
        ),
    )
    roster = Roster(
        orchestrator="chef",
        agents={
            "chef": Agent(name="chef", cli="codex", role="plan"),
            seat: Agent(name=seat, cli="codex", role="write"),
        },
        max_workers=1,
        local_worker_memory_grant=grant_enabled,
    )
    with _supervisor(tmp_path) as run_dir:
        result = run_transport.dispatch(
            [Assignment(worker=seat, task="synthetic request")],
            roster,
            build_prompt=lambda agent, assignment, **kwargs: assignment.task,
            run_appserver_worker=lambda *args, **kwargs: pytest.fail("unexpected app server"),
            event_writer=lambda *args, **kwargs: None,
            cwd=tmp_path,
            read_only=True,
            direct=True,
            run_id="run",
            output_dir=run_dir,
            remote_transport=route,
            on_dispatch_requested=lambda agent: _record_request(run_dir, tmp_path, agent.name, attempt),
        )[0]
    if marker.exists() is not expect_spawn:
        pytest.fail(f"worker spawn disagreed with expectation on attempt {attempt} (expected {expect_spawn})")
    return result


def test_direct_worker_uses_path_only_and_cleans_up(disposable, monkeypatch, tmp_path):
    _, runtime, _, route = disposable
    result = _launch(monkeypatch, tmp_path, runtime=runtime, route=route)
    if not result.ok:
        pytest.fail(f"worker outcome: {result.failure_phase}/{result.failure_kind}")
    if "worker-ran" not in result.text:
        pytest.fail("worker completion marker absent")
    if any(runtime.iterdir()):
        pytest.fail("private runtime directory was not cleaned")


def test_direct_worker_refuses_missing_route(monkeypatch, tmp_path):
    result = _launch(monkeypatch, tmp_path, expect_spawn=False, body="raise SystemExit(4)")
    if result.failure_kind != "worker-memory-refused":
        pytest.fail("worker memory refusal was not reported")


@pytest.mark.parametrize("lost_action", ["worker_admit", "worker_issue"])
def test_direct_worker_waits_for_fenced_cleanup(disposable, monkeypatch, tmp_path, lost_action):
    _, runtime, _, route = disposable
    original = hubc.urllib_transport
    lost = {"issue": True, "cleanup": True}

    def fault(url, token, request, timeout):
        action = request.get("action")
        if action == lost_action and lost["issue"]:
            status, _ = original(url, token, request, timeout)
            if status != (200 if lost_action == "worker_admit" else 201):
                pytest.fail("Hub did not commit the operation before reply loss")
            lost["issue"] = False
            from http.client import IncompleteRead

            raise IncompleteRead(b"")
        if action == "worker_cleanup" and lost["cleanup"]:
            raise TimeoutError
        return original(url, token, request, timeout)

    monkeypatch.setattr(hubc, "urllib_transport", fault)
    for attempt in (1, 2):
        result = _launch(
            monkeypatch, tmp_path, route=route, attempt=attempt, expect_spawn=False, body="raise SystemExit(4)"
        )
        if result.failure_kind != "worker-memory-refused":
            pytest.fail("worker memory refusal was not reported")
        if any(runtime.iterdir()):
            pytest.fail("private runtime directory was not cleaned")
    lost["cleanup"] = False
    result = _launch(monkeypatch, tmp_path, runtime=runtime, route=route, attempt=3)
    if not result.ok:
        pytest.fail("fresh authenticated dispatch did not run")


def test_worker_refusal_never_resolves_interactive_credentials(disposable, monkeypatch):
    _, runtime, state, route = disposable
    with _grant_supervisor(route.cwd):
        route("coder", "fixture", "fixture")
        with worker.authorize():
            path = worker.active_path.get()
            assert path is not None
            monkeypatch.setenv(run_grant_delivery.PATH_ENV, str(path))
            if "matches" not in worker.worker_client().call("search", query="needle"):
                pytest.fail("worker search did not return a match list")
            with closing(sqlite3.connect(state / "hub.db")) as db, db:
                db.execute("UPDATE worker_memory_admissions SET expires_ms=0")
            with pytest.raises(hubc.HubRefusal):
                worker.worker_client().call("search", query="needle")
    with pytest.raises(hubc.HubRefusal):
        worker.worker_client()
    if any(runtime.iterdir()):
        pytest.fail("private runtime directory was not cleaned")


def test_direct_worker_stays_closed_when_hub_is_unavailable(disposable, monkeypatch, tmp_path):
    _, runtime, _, route = disposable

    def unavailable(*args, **kwargs):
        raise OSError("disposable endpoint unavailable")

    monkeypatch.setattr(hubc, "urllib_transport", unavailable)
    result = _launch(monkeypatch, tmp_path, route=route, expect_spawn=False, body="raise SystemExit(4)")
    if result.failure_kind != "worker-memory-refused":
        pytest.fail("worker memory refusal was not reported")
    if any(runtime.iterdir()):
        pytest.fail("private runtime directory was not cleaned")


def test_worker_credential_is_denied_before_other_hub_routes(disposable):
    from importlib import import_module

    hub, _, _, route = disposable
    contract = import_module("hub_contract")
    with _grant_supervisor(route.cwd):
        route("coder", "fixture", "fixture")
        with worker.authorize():
            path = worker.active_path.get()
            assert path is not None
            for route in ("/health", "/status", "/claims", "/messages", "/policy", "/events", "/nodes"):
                response = contract.request(hub.url, "GET", route, token=run_grant_delivery.resolve(path))
                assert response.status == 403


def test_direct_worker_off_never_enters_grant_path(monkeypatch, tmp_path):
    def unexpected(*args):
        pytest.fail("disabled grant path was entered")

    monkeypatch.setattr(worker, "authorize", unexpected)
    result = _launch(monkeypatch, tmp_path, grant_enabled=False, body="print('standalone-worker')")
    assert result.ok
    if result.text.strip() != "standalone-worker":
        pytest.fail("standalone worker completion marker absent")


@pytest.mark.parametrize(("setting", "expected"), [("", False), ("false", False), ("true", True), ('"true"', None)])
def test_roster_validates_local_worker_memory_grant(tmp_path, setting, expected):
    roster = tmp_path / "roster.toml"
    opt_in = f"local_worker_memory_grant = {setting}\n" if setting else ""
    roster.write_text(f'{opt_in}orchestrator = "chef"\n[agents.chef]\ncli = "codex"\nrole = "plan"\n')
    if expected is None:
        with pytest.raises(ValueError, match="local_worker_memory_grant must be a boolean"):
            load_roster(roster)
    else:
        assert load_roster(roster).local_worker_memory_grant is expected


def test_local_route_refuses_hub_selected_seat_substitution(disposable, monkeypatch, tmp_path):
    _, runtime, _, route = disposable
    result = _launch(monkeypatch, tmp_path, route=route, runtime=runtime, seat="other", expect_spawn=False)
    if result.failure_kind != "worker-memory-refused":
        pytest.fail("worker memory refusal was not reported")


def test_delivery_cleanup_failure_fences_fresh_dispatch(disposable, monkeypatch, tmp_path):
    _, runtime, state, route = disposable
    unlink = os.unlink
    refuse_once = True

    def fail_grant_unlink(path, *args, **kwargs):
        if refuse_once and path == "grant":
            raise PermissionError("synthetic grant cleanup failure")
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", fail_grant_unlink)
    result = _launch(monkeypatch, tmp_path, route=route, body="print('first-worker')")
    if result.failure_kind != "worker-memory-refused":
        pytest.fail("worker memory refusal was not reported")
    result = _launch(monkeypatch, tmp_path, route=route, attempt=2, expect_spawn=False, body="raise SystemExit(4)")
    if result.failure_kind != "worker-memory-refused":
        pytest.fail("worker memory refusal was not reported")
    with closing(sqlite3.connect(state / "hub.db")) as db:
        outstanding, total = db.execute(
            "SELECT count(*) FILTER (WHERE ended_ms IS NULL), count(*) FROM worker_memory_admissions"
        ).fetchone()
        assert outstanding == 0
        assert total == 1
    refuse_once = False
    result = _launch(monkeypatch, tmp_path, route=route, attempt=3, runtime=runtime)
    if not result.ok:
        pytest.fail("authenticated dispatch remained blocked after cleanup")
    if any(runtime.iterdir()):
        pytest.fail("private runtime directory was not cleaned")


@pytest.mark.parametrize("boundary", ["route", "admit", "issue", "local-cleanup", "hub-cleanup"])
def test_fresh_supervisor_recovers_exact_interrupted_dispatch(disposable, monkeypatch, tmp_path, boundary):
    _, runtime, state, route = disposable
    request = fleet_client_policy._request
    transport = hubc.urllib_transport
    remove = run_grant_delivery._remove_attempt

    def interrupt_route(*args, **kwargs):
        status, payload = request(*args, **kwargs)
        if boundary == "route" and kwargs.get("body", {}).get("action") == "route":
            os._exit(21 if status == 200 else 22)
        return status, payload

    def interrupt_memory(url, token, body, timeout):
        action = body.get("action")
        if boundary == "admit" and action == "worker_admit":
            os._exit(21)
        status, payload = transport(url, token, body, timeout)
        if boundary == "issue" and action == "worker_issue":
            os._exit(21 if status == 201 else 22)
        if boundary == "hub-cleanup" and action == "worker_cleanup":
            os._exit(21 if status == 200 else 22)
        return status, payload

    def interrupt_local(fd, name):
        if boundary == "local-cleanup":
            os._exit(21)
        remove(fd, name)

    pid = os.fork()
    if pid == 0:
        try:
            monkeypatch.setattr(fleet_client_policy, "_request", interrupt_route)
            monkeypatch.setattr(hubc, "urllib_transport", interrupt_memory)
            monkeypatch.setattr(run_grant_delivery, "_remove_attempt", interrupt_local)
            with _grant_supervisor(tmp_path):
                route("coder", "fixture", "fixture")
                with worker.authorize():
                    pass
        except BaseException:
            os._exit(23)
        os._exit(24)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 21, "supervisor did not reach interruption boundary"

    def offline(*args, **kwargs):
        raise TimeoutError

    if boundary == "local-cleanup":

        def offline_local(*args):
            raise OSError

        with monkeypatch.context() as saved:
            saved.setattr(run_grant_delivery, "_remove_attempt", offline_local)
            result = _launch(monkeypatch, tmp_path, route=route, attempt=2, expect_spawn=False, body="pass")
            if result.failure_kind != "worker-memory-refused":
                pytest.fail("worker memory refusal was not reported")
    else:
        with monkeypatch.context() as saved:
            saved.setattr(hubc, "urllib_transport", offline)
            result = _launch(monkeypatch, tmp_path, route=route, attempt=2, expect_spawn=False, body="pass")
            if result.failure_kind != "worker-memory-refused":
                pytest.fail("worker memory refusal was not reported")
    with closing(sqlite3.connect(state / "hub.db")) as db:
        assert db.execute("SELECT count(*) FROM worker_memory_admissions").fetchone()[0] == 1
    if not _launch(monkeypatch, tmp_path, route=route, runtime=runtime, attempt=3).ok:
        pytest.fail("fresh admitted worker did not complete")
    if any(runtime.iterdir()):
        pytest.fail("private runtime directory was not cleaned")
    with closing(sqlite3.connect(state / "hub.db")) as db:
        assert db.execute("SELECT count(*) FROM worker_memory_admissions WHERE ended_ms IS NOT NULL").fetchone()[0] == 2


@pytest.mark.parametrize("reenroll", [False, True])
def test_replacement_generation_requires_exact_trusted_cleanup(disposable, monkeypatch, tmp_path, reenroll):
    from secrets import token_urlsafe

    hub, runtime, state, route = disposable
    token = os.environ["BRIGADE_FLEET_NODE_TOKEN"]
    replacement = token_urlsafe(32)
    original_client = hubc.MemoryHubClient(hub.url, token)
    replacement_client = hubc.MemoryHubClient(hub.url, replacement)
    transport = hubc.urllib_transport

    def interrupted_cleanup(url, credential, body, timeout):
        if body.get("action") == "worker_cleanup":
            raise TimeoutError
        return transport(url, credential, body, timeout)

    with monkeypatch.context() as saved:
        saved.setattr(hubc, "urllib_transport", interrupted_cleanup)
        result = _launch(monkeypatch, tmp_path, route=route, runtime=runtime, attempt=1)
        if result.failure_kind != "worker-memory-refused":
            pytest.fail("worker memory refusal was not reported")
    with closing(sqlite3.connect(state / "hub.db")) as db, db:
        if reenroll:
            db.execute("UPDATE nodes SET revoked_at=created_at WHERE node_id='node-test'")
        db.execute(
            "UPDATE nodes SET token_sha256=?,revoked_at=NULL WHERE node_id='node-test'",
            (fleet_hub.hash_node_token(replacement),),
        )
        admission, decision = db.execute("SELECT admission_id,decision_id FROM worker_memory_admissions").fetchone()
    monkeypatch.setenv("BRIGADE_FLEET_NODE_TOKEN", replacement)
    decision_fields = {"decision_id": decision, "run_id": "run", "seat": "coder", "attempt_id": "1"}
    for fields in (decision_fields, {"admission_id": admission}):
        with pytest.raises(hubc.HubRefusal):
            replacement_client.call("worker_cleanup", **fields)
    with pytest.raises(hubc.HubRefusal):
        replacement_client.call("worker_admit", **decision_fields)
    with pytest.raises(hubc.HubRefusal):
        replacement_client.call("worker_cleanup_proof", admission_id=admission)
    with pytest.raises(hubc.HubRefusal):
        original_client.call("worker_cleanup", admission_id=admission)
    guarded = _launch(monkeypatch, tmp_path, route=route, attempt=2, expect_spawn=False, body="pass")
    if guarded.failure_kind != "worker-memory-refused":
        pytest.fail("worker memory refusal was not reported")
    admin = hubc.MemoryHubClient(hub.url, hub.admin_token)
    proof = admin.call("worker_cleanup", **decision_fields)
    replay = replacement_client.call("worker_cleanup_proof", admission_id=admission)
    if proof != replay:
        pytest.fail("trusted cleanup proof changed on replay")
    if not _launch(monkeypatch, tmp_path, route=route, runtime=runtime, attempt=3).ok:
        pytest.fail("fresh admitted worker did not complete")


@pytest.mark.parametrize("damage", ["journal", "tombstone"])
def test_recovery_refuses_unprovable_state(disposable, monkeypatch, tmp_path, damage):
    _, runtime, state, route = disposable
    transport = hubc.urllib_transport

    def lose_acknowledgement(url, token, body, timeout):
        status, result = transport(url, token, body, timeout)
        if body.get("action") == "worker_cleanup":
            if status != 200:
                pytest.fail("cleanup did not commit")
            raise TimeoutError
        return status, result

    with monkeypatch.context() as saved:
        saved.setattr(hubc, "urllib_transport", lose_acknowledgement)
        result = _launch(monkeypatch, tmp_path, route=route, runtime=runtime)
        if result.failure_kind != "worker-memory-refused":
            pytest.fail("worker memory refusal was not reported")
    if damage == "journal":
        with (tmp_path / "run/events/lifecycle.jsonl").open("ab") as log:
            log.write(b"{")
    else:
        with closing(sqlite3.connect(state / "hub.db")) as db, db:
            db.execute("UPDATE worker_memory_admissions SET ended_ms=NULL")
    result = _launch(monkeypatch, tmp_path, route=route, attempt=2, expect_spawn=False, body="pass")
    if result.failure_kind != "worker-memory-refused":
        pytest.fail("worker memory refusal was not reported")
    with closing(sqlite3.connect(state / "hub.db")) as db:
        assert db.execute("SELECT count(*) FROM worker_memory_admissions").fetchone()[0] == 1


def test_recovery_refuses_live_owner_and_unobserved_worker(disposable, tmp_path):
    import signal
    import subprocess

    from brigade import runguard

    _, _, state, route = disposable
    with _supervisor(tmp_path) as run_dir:
        pid = os.fork()
        if pid == 0:
            try:
                with runguard.run_lock(tmp_path, run_dir=run_dir, stale_action="claim"):
                    pass
            except runguard.RunLockError:
                os._exit(21)
            os._exit(22)
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 21, "competing supervisor obtained custody"

    pid = os.fork()
    if pid == 0:
        try:
            with _grant_supervisor(tmp_path):
                route("coder", "fixture", "fixture")
                with worker.authorize():
                    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"], env={})
                    (tmp_path / "fixture-worker-pid").write_text(str(process.pid), encoding="ascii")
                    os._exit(21)
        except BaseException:
            os._exit(22)
        os._exit(23)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 21, "spawn boundary was not marked"
    worker_pid = int((tmp_path / "fixture-worker-pid").read_text(encoding="ascii"))
    try:
        os.kill(worker_pid, 0)
        with _supervisor(tmp_path) as run_dir, pytest.raises(worker.LaunchRefusal):
            worker.finish_previous(run_dir, tmp_path, "run")
        with closing(sqlite3.connect(state / "hub.db")) as db:
            assert db.execute("SELECT count(*) FROM worker_memory_admissions WHERE ended_ms IS NULL").fetchone()[0] == 1
    finally:
        os.kill(worker_pid, signal.SIGTERM)


def test_prebound_route_is_atomic_and_legacy_decision_cannot_admit(disposable):
    hub, _, state, route = disposable
    authority = (hub.url, os.environ["BRIGADE_FLEET_NODE_TOKEN"])
    client = hubc.MemoryHubClient(*authority)
    previous = route.resolve("coder", dispatch_attempt=1)
    with pytest.raises(hubc.HubRefusal):
        client.call("worker_admit", decision_id=previous.decision_id, run_id="run", seat="coder", attempt_id="1")
    from brigade import fleet_hub_policy_api

    with closing(sqlite3.connect(state / "hub.db")) as db, db:
        db.execute("UPDATE fleet_reservations SET state='released'")

    class FaultConnection(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            if "INSERT INTO worker_memory_admissions" in sql:
                raise sqlite3.OperationalError("fixture transaction abort")
            return super().execute(sql, parameters)

    with closing(sqlite3.connect(state / "hub.db", factory=FaultConnection)) as db:
        with pytest.raises(sqlite3.OperationalError, match="fixture transaction abort"):
            fleet_hub_policy_api.handle_policy(
                db,
                {
                    "action": "route",
                    "consumer": "brigade-run",
                    "repo_identity": SCOPE[5:],
                    "session_id": "run:coder:2",
                    "origin": "machine",
                    "workload": "development",
                    "worker_memory": True,
                },
                caller_node="node-test",
                is_admin=False,
                node_generation=fleet_hub.hash_node_token(authority[1]),
            )
        for table in ("fleet_route_decisions", "fleet_reservations", "fleet_dispatch_intents"):
            assert db.execute(f"SELECT count(*) FROM {table} WHERE session_id='run:coder:2'").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM worker_memory_admissions").fetchone()[0] == 0
        assert db.execute("PRAGMA user_version").fetchone()[0] == 51
    ready = route.resolve("coder", dispatch_attempt=3, worker_authority=authority)
    with pytest.raises(hubc.HubRefusal):
        client.call("worker_admit", decision_id=ready.decision_id, run_id="run", seat="substitute", attempt_id="3")
    admitted = client.call("worker_admit", decision_id=ready.decision_id, run_id="run", seat="coder", attempt_id="3")
    if not admitted.get("admission_id"):
        pytest.fail("authenticated route did not prebind the selected seat")


def test_worker_grant_audit_uses_safe_run_and_attempt_correlations(disposable):
    import re
    from pathlib import Path

    hub, _, _, route = disposable
    original = os.environ["BRIGADE_FLEET_NODE_TOKEN"]
    authority = (hub.url, original)
    client = hubc.MemoryHubClient(*authority)
    secrets = [original, hub.admin_token]
    for run_id, serial in (("fixture-x", 1), ("fixture-x", 2), ("fixture-y", 1)):
        route.run_id = run_id
        decision = route.resolve("coder", dispatch_attempt=serial, worker_authority=authority)
        admitted = client.call(
            "worker_admit", decision_id=decision.decision_id, run_id=run_id, seat="coder", attempt_id=str(serial)
        )
        admission_id = admitted["admission_id"]
        issued = client.call("worker_issue", admission_id=admission_id)
        secrets.append(issued["bearer"])
        client.call("worker_cleanup", admission_id=admission_id)
    log = Path(hub.log).read_text(encoding="utf-8")
    audit = [line for line in log.splitlines() if line.startswith("worker_memory ")]
    pattern = re.compile(
        r"worker_memory grant=adm-[0-9a-f]+ run=([0-9a-f]{24}) attempt=([0-9a-f]{24}) time_ms=\d+ reason=(issued|ended)"
    )
    parsed = [pattern.fullmatch(line) for line in audit]
    if len(parsed) != 6 or any(match is None for match in parsed):
        pytest.fail("worker audit shape or count differed")
    identities = [match.groups()[:2] for match in parsed if match is not None]
    if len(set(run for run, _ in identities)) != 2 or len(set(identities)) != 3:
        pytest.fail("worker audit failed to correlate runs and attempts")
    if any(value in log or fleet_hub.hash_node_token(value) in log for value in secrets) or "brigade-run-grant-" in log:
        pytest.fail("disposable Hub log contained private grant material")
