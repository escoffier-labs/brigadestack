"""Per-task worktrees wired into explicit batch execution and the transport."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from unittest.mock import Mock

import pytest

from tests._home import set_home

from brigade import aboyeur, agents, cli, runguard, run_cassette, run_tasks
from brigade import run_batch_workspace as workspace
from brigade import runs_cmd_worktrees
from brigade.run_batch import SCHEMA

_GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
    # Fixed dates keep a worktree commit equal to the same content elsewhere.
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+00:00",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+00:00",
}


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, check=False, env={**os.environ, **_GIT_ENV}
    )
    if result.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def _files(root: Path) -> dict[str, bytes]:
    """Every working-tree file under root, excluding Git metadata and Brigade run state."""
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and path.relative_to(root).parts[0] not in {".git", ".brigade"}
    }


@dataclass
class Site:
    repo: Path
    base_sha: str
    home: Path
    cache: Path
    notes: dict[str, object] = field(default_factory=dict)

    def task(self, name: str, **kwargs: object) -> dict[str, object]:
        return {"task_id": name, "seat": "coder", "text": f"Do the work for {name}", **kwargs}

    def run_dir(self) -> Path:
        return next((self.repo / ".brigade" / "runs").glob("batch-*"))

    def path_for(self, task_id: str) -> Path:
        return workspace.expected_path(self.repo, self.run_dir().name, task_id)


@pytest.fixture
def site(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    set_home(monkeypatch, home)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("base\n")
    source = repo / "src"
    source.mkdir()
    (source / "app.py").write_text("print('base')\n")
    (repo / ".brigade").mkdir()
    (repo / ".brigade" / "roster.toml").write_text(
        """orchestrator = "chef"
[limits]
max_workers = 2
[agents.chef]
cli = "codex"
role = "plan"
[agents.coder]
cli = "codex"
role = "implement"
"""
    )
    (repo / ".git" / "info" / "exclude").write_text(".brigade/runs/\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")
    # Batch execution never plans or synthesizes through the orchestrator.
    monkeypatch.setattr(aboyeur.planning, "plan", Mock(side_effect=AssertionError("planner called")))
    monkeypatch.setattr(aboyeur.planning, "_run_orchestrator", Mock(side_effect=AssertionError("synthesis called")))
    return Site(repo=repo, base_sha=base_sha, home=home, cache=workspace.cache_root())


def invoke(site: Site, capsys, tasks: list[dict[str, object]], *, request: str = "req"):
    path = site.home / "batch.json"
    path.write_text(json.dumps({"schema": SCHEMA, "request_id": request, "tasks": tasks}))
    rc = cli.main(["run", "batch", str(path), "--cwd", str(site.repo), "--json"])
    captured = capsys.readouterr()
    assert captured.out, captured.err
    return rc, json.loads(captured.out), captured.err


def record_cwd(monkeypatch) -> dict[str, Path]:
    seen: dict[str, Path] = {}
    lock = threading.Lock()

    def model(agent, prompt, **kwargs):
        name = "b" if "Batch task_id: b" in prompt else "a"
        with lock:
            seen[name] = Path(kwargs["cwd"])
        return agents.AgentResult(text="done", ok=True)

    monkeypatch.setattr(agents, "run_agent", model)
    return seen


def test_two_writable_worktree_tasks_run_in_separate_worktrees(site, capsys, monkeypatch):
    seen = record_cwd(monkeypatch)
    before = _files(site.repo)
    rc, result, err = invoke(
        site,
        capsys,
        [
            site.task("a", isolation="worktree"),
            site.task("b", isolation="worktree"),
        ],
    )
    assert rc == 0, err
    first, second = seen["a"], seen["b"]
    assert first != second
    assert {first.parent, second.parent} == {site.cache}
    for path in (first, second):
        assert path.is_dir()
        assert Path(_git(path, "rev-parse", "--show-toplevel")).resolve() == path.resolve()
        assert _git(path, "rev-parse", "HEAD") == site.base_sha
        assert _git(path, "symbolic-ref", "--short", "HEAD").startswith(workspace.BRANCH_PREFIX)
    # The caller checkout is untouched, and both checkouts and branches survive the run.
    assert _files(site.repo) == before
    # Brigade's own run-lock files under .brigade/ (Windows keeps a recovery
    # gate there) are not worker writes; every other path must be untouched.
    changed = [
        line for line in _git(site.repo, "status", "--porcelain").splitlines() if not line[3:].startswith(".brigade/")
    ]
    assert changed == []
    assert _git(site.repo, "rev-parse", "HEAD") == site.base_sha
    assert first.is_dir() and second.is_dir()
    assert result["tasks"]["a"]["workspace"] == "worktree"
    assert result["tasks"]["b"]["workspace"] == "worktree"
    assert result["tasks"]["a"]["checkout_created"] is True
    assert result["tasks"]["b"]["checkout_created"] is True


def test_shared_task_still_gets_the_caller_workspace(site, capsys, monkeypatch):
    seen = record_cwd(monkeypatch)
    rc, result, err = invoke(
        site,
        capsys,
        [
            site.task("a", isolation="worktree"),
            site.task("b", read_only=True, depends_on=["a"]),
        ],
    )
    assert rc == 0, err
    assert seen["a"] != site.repo and seen["a"].parent == site.cache
    assert seen["b"].resolve() == site.repo.resolve()
    assert result["tasks"]["a"]["workspace"] == "worktree"
    assert result["tasks"]["b"]["workspace"] == "shared"
    assert result["tasks"]["a"]["checkout_created"] is True
    assert result["tasks"]["b"]["checkout_created"] is False


def test_caller_cwd_and_run_lock_resolution_keep_the_batch_workspace(site, capsys, monkeypatch):
    recordings: list[tuple[Path, Path | None]] = []
    real_record = run_cassette.record_result

    def record(**kwargs):
        recordings.append((Path(kwargs["workspace"]), kwargs.get("policy_workspace")))
        return None

    seen = record_cwd(monkeypatch)
    monkeypatch.setattr(run_cassette, "record_result", record)
    try:
        rc, result, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    finally:
        monkeypatch.setattr(run_cassette, "record_result", real_record)
    assert rc == 0, err
    # Cassette publication is keyed to the caller workspace, not the task worktree.
    assert [path.resolve() for path, _ in recordings] == [site.repo.resolve()]
    run_meta = json.loads((site.run_dir() / "run.json").read_text())
    assert Path(run_meta["lock_workspace"]).resolve() == site.repo.resolve()
    assert not (seen["a"] / ".brigade" / "run.lock").exists()


def test_moved_base_refuses_the_whole_batch_before_any_launch(site, capsys, monkeypatch):
    from brigade import run_batch

    calls: list[str] = []
    monkeypatch.setattr(agents, "run_agent", lambda *a, **k: calls.append("launched"))
    pinned = site.base_sha
    # The request was pinned before the caller advanced HEAD; the run must refuse
    # the whole batch instead of building checkouts from a stale revision.
    (site.repo / "late.txt").write_text("late\n")
    _git(site.repo, "add", "late.txt")
    _git(site.repo, "commit", "-q", "-m", "late")
    monkeypatch.setattr(run_batch, "_pinned_base_sha", lambda canonical, cwd: pinned)
    rc, result, err = invoke(
        site,
        capsys,
        [site.task("a", read_only=True), site.task("b", isolation="worktree", depends_on=["a"])],
    )
    assert rc == 2, err
    assert result["error"]["code"] == "source-changed"
    assert calls == []
    assert not list(site.cache.glob("*"))


def test_crash_after_binding_replays_the_same_worktree_once(site, capsys, monkeypatch):
    from brigade import run_journal, run_lifecycle

    real_dispatch = aboyeur.planning.dispatch
    monkeypatch.setattr(aboyeur.planning, "dispatch", Mock(side_effect=KeyboardInterrupt))
    rc, first, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 1, err
    path = site.path_for("a")
    assert path.is_dir()
    run_dir = site.run_dir()
    state = run_tasks.read_tasks(run_dir)[0]
    assert state.workspace is not None and state.handle.attempt_id is None
    events = run_journal.read_journal_bounded(run_lifecycle._journal_path(run_dir)).events
    assert [e.event_type for e in events].count("task.workspace-bound") == 1

    seen = record_cwd(monkeypatch)
    monkeypatch.setattr(aboyeur.planning, "dispatch", real_dispatch)
    rc, second, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 0, err
    # The recorded checkout is validated and reused; nothing is recreated.
    assert seen["a"].resolve() == path.resolve()
    assert [p for p in site.cache.iterdir() if p.name.startswith(path.name)] == [path]
    events = run_journal.read_journal_bounded(run_lifecycle._journal_path(run_dir)).events
    assert [e.event_type for e in events].count("task.workspace-bound") == 1
    assert second["tasks"]["a"]["status"] == "completed"


def test_crash_after_prepare_never_creates_a_second_worktree(site, capsys, monkeypatch):
    def crash(agent, prompt, **kwargs):
        site.notes["launches"] = int(site.notes.get("launches", 0)) + 1
        raise KeyboardInterrupt

    monkeypatch.setattr(agents, "run_agent", crash)
    rc, first, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 1, err
    run_dir = site.run_dir()
    state = run_tasks.read_tasks(run_dir)[0]
    assert state.handle.attempt_id is not None and state.status == "unknown"
    path = site.path_for("a")
    assert path.is_dir()
    before = sorted(p.name for p in site.cache.iterdir())

    seen = record_cwd(monkeypatch)
    rc, second, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    # The existing relaunch fence refuses replay, so no checkout is prepared again.
    assert rc == 1, err
    assert second == first
    assert sorted(p.name for p in site.cache.iterdir()) == before
    assert site.notes["launches"] == 1
    assert seen == {}
    assert path.is_dir()


def test_file_added_after_creation_refuses_that_task(site, capsys, monkeypatch):
    from brigade.run_batch_execute import BatchExecution

    calls: list[str] = []
    monkeypatch.setattr(agents, "run_agent", lambda *a, **k: calls.append("launched"))
    refusals: dict[str, tuple[str, str]] = {}
    real_validate = BatchExecution._validate_at_launch

    def validate(self, task_id):
        try:
            real_validate(self, task_id)
        finally:
            if task_id in self.workspace_refusals:
                refusals[task_id] = self.workspace_refusals[task_id]

    real_prepare = BatchExecution.prepare_workspaces

    def prepare(self, stack):
        real_prepare(self, stack)
        # A file appears in the checkout between creation and launch.
        for binding in self.workspaces.values():
            (binding.path / "scratch.txt").write_text("added late\n")

    monkeypatch.setattr(BatchExecution, "_validate_at_launch", validate)
    monkeypatch.setattr(BatchExecution, "prepare_workspaces", prepare)
    rc, result, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 2, err
    assert calls == []
    assert refusals == {"a": (workspace.WORKSPACE_INVALID, "dirty")}
    assert result["tasks"]["a"]["status"] == "queued"
    assert result["tasks"]["a"]["not_run"] is True
    # The refusal code reaches the CLI result, not only the folded worker receipt.
    assert result["tasks"]["a"]["refusal"] == {"code": workspace.WORKSPACE_INVALID, "reason": "dirty"}
    assert site.path_for("a").is_dir()
    receipts = json.loads((site.run_dir() / "worker-results.json").read_text())
    assert [r["detail"] for r in receipts["results"]] == ["task a workspace workspace-invalid: dirty"]
    assert cli.main(["run", "batch", str(site.home / "batch.json"), "--cwd", str(site.repo)]) == 2
    assert "task a: workspace-invalid (dirty)" in capsys.readouterr().err


def test_worktree_refused_before_checkout_reports_not_created(site, capsys, monkeypatch):
    def refuse_create(*args, **kwargs):
        raise workspace.WorkspaceError(workspace.WORKSPACE_UNAVAILABLE, "create")

    monkeypatch.setattr(workspace, "create", refuse_create)
    rc, result, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 2, err
    assert result["tasks"]["a"]["workspace"] == "worktree"
    assert result["tasks"]["a"]["checkout_created"] is False
    assert result["tasks"]["a"]["refusal"] == {
        "code": workspace.WORKSPACE_UNAVAILABLE,
        "reason": "create",
    }


_DEAD_PID = 99999999


def publish_dead_owner_lock(checkout: Path, run_dir: Path, monkeypatch) -> Path:
    """Publish a per-task run lock, then mark its owner dead the way a SIGKILLed dispatch leaves it."""
    path = runguard.lock_path(checkout)
    path.parent.mkdir(parents=True, exist_ok=True)
    runguard._publish_lock(path, run_dir=run_dir)
    (path / "pid").write_text(f"{_DEAD_PID}\n")
    owner = json.loads((path / "owner.json").read_text())
    owner["pid"] = _DEAD_PID
    (path / "owner.json").write_text(json.dumps(owner))
    monkeypatch.setattr(runguard, "_pid_is_active", lambda pid: pid != _DEAD_PID)
    return path


def crash_after_binding(site, capsys, monkeypatch) -> tuple[Path, Path]:
    """Run once and stop after the workspace binding, so a replay is allowed."""
    real_dispatch = aboyeur.planning.dispatch
    monkeypatch.setattr(aboyeur.planning, "dispatch", Mock(side_effect=KeyboardInterrupt))
    rc, _, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 1, err
    run_dir = site.run_dir()
    checkout = site.path_for("a")
    state = run_tasks.read_tasks(run_dir)[0]
    assert state.workspace is not None and state.handle.attempt_id is None
    monkeypatch.setattr(aboyeur.planning, "dispatch", real_dispatch)
    return run_dir, checkout


def test_replay_takes_over_a_dead_owner_lock_for_this_run(site, capsys, monkeypatch):
    run_dir, checkout = crash_after_binding(site, capsys, monkeypatch)
    publish_dead_owner_lock(checkout, run_dir, monkeypatch)
    # A SIGKILLed dispatch leaves a non-terminal receipt, unlike an interrupt.
    meta = json.loads((run_dir / "run.json").read_text())
    meta.pop("finished_at", None)
    meta["status"] = "dispatching"
    (run_dir / "run.json").write_text(json.dumps(meta))
    # This is the stale same-run lock recover mode refuses: enrolled journal, live run.
    assert runguard.run_lock_state(checkout, run_dir) == "stale"
    assert (run_dir / "events" / "lifecycle.jsonl").is_file()
    seen = record_cwd(monkeypatch)
    rc, result, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 0, err
    assert seen == {"a": checkout}
    assert result["tasks"]["a"]["status"] == "completed"
    run_meta = (run_dir / "run.json").read_text()
    assert "stale-lock-recovery" not in run_meta
    assert json.loads(run_meta)["status"] == "ok"
    # The takeover claimed and removed the dead lock; nothing was quarantined.
    assert runguard.run_lock_state(checkout, run_dir) == "absent"
    assert list(runguard.lock_path(checkout).parent.glob(".*.stale")) == []


def test_foreign_dead_owner_lock_still_refuses_the_task(site, capsys, monkeypatch):
    run_dir, checkout = crash_after_binding(site, capsys, monkeypatch)
    foreign = site.home / "another-run"
    publish_dead_owner_lock(checkout, foreign, monkeypatch)
    calls: list[str] = []
    monkeypatch.setattr(agents, "run_agent", lambda *a, **k: calls.append("launched"))
    rc, result, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 2, err
    assert calls == []
    assert result["tasks"]["a"]["refusal"] == {"code": workspace.WORKSPACE_UNAVAILABLE, "reason": "run-lock"}
    # A lock that belongs to another run is restored, never claimed or deleted.
    assert runguard.lock_path(checkout).is_dir()
    state = run_tasks.read_tasks(run_dir)[0]
    assert (state.status, state.handle.attempt_id) == ("queued", None)


def test_replay_refuses_a_rebuilt_binding_digest_mismatch(site, capsys, monkeypatch):
    run_dir, checkout = crash_after_binding(site, capsys, monkeypatch)
    # A different directory now occupies the recorded path, so its dev/inode differs.
    checkout.rename(checkout.with_name(checkout.name + "-moved"))
    checkout.mkdir()
    calls: list[str] = []
    monkeypatch.setattr(agents, "run_agent", lambda *a, **k: calls.append("launched"))
    rc, result, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 2, err
    assert calls == []
    assert result["tasks"]["a"]["refusal"] == {"code": workspace.WORKSPACE_INVALID, "reason": "binding-digest"}
    assert result["tasks"]["a"]["status"] == "queued"
    assert (checkout.with_name(checkout.name + "-moved")).is_dir()


def test_remote_routing_refuses_worktree_tasks_before_any_launch(site, capsys, monkeypatch):
    from brigade.aboyeur import orchestrator

    calls: list[str] = []
    monkeypatch.setattr(agents, "run_agent", lambda *a, **k: calls.append("launched"))
    monkeypatch.setattr(orchestrator, "_worker_remote_transport", lambda **kwargs: Mock(name="remote"))
    rc, result, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 2, err
    assert result["error"]["code"] == "isolation-remote-unsupported"
    assert calls == []
    assert not list(site.cache.glob("*"))


def test_prune_worktrees_skips_a_live_task_worktree(site, capsys, monkeypatch):
    classifications: list[dict[str, object]] = []
    lock = threading.Lock()

    def model(agent, prompt, **kwargs):
        buffer = io.StringIO()
        with lock, contextlib.redirect_stdout(buffer):
            runs_cmd_worktrees.prune_worktrees(site.repo, older_than_days=0, apply=True, json_output=True)
        classifications.append(json.loads(buffer.getvalue()))
        return agents.AgentResult(text="done", ok=True)

    monkeypatch.setattr(agents, "run_agent", model)
    rc, result, err = invoke(
        site,
        capsys,
        [site.task("a", isolation="worktree"), site.task("b", isolation="worktree")],
    )
    assert rc == 0, err
    assert classifications
    entries = {Path(entry["path"]).resolve(): entry for entry in classifications[0]["worktrees"]}
    for task_id in ("a", "b"):
        path = site.path_for(task_id)
        assert path.is_dir()
        assert entries[path.resolve()]["removable"] is False
        assert "run lock is present" in entries[path.resolve()]["reasons"]
    assert classifications[0]["removed"] == []
    # After the run the leases are released, so nothing is left fenced.
    for task_id in ("a", "b"):
        assert runguard.run_lock_state(site.path_for(task_id), site.run_dir()) == "absent"


def test_worktree_task_worktree_is_never_removed_on_failure(site, capsys, monkeypatch):
    monkeypatch.setattr(agents, "run_agent", Mock(return_value=agents.AgentResult(text="no", ok=False)))
    rc, result, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 1, err
    assert result["tasks"]["a"]["status"] == "failed"
    path = site.path_for("a")
    assert path.is_dir()
    branches = _git(site.repo, "branch", "--list", workspace.branch_name(site.run_dir().name, "a"))
    assert workspace.branch_name(site.run_dir().name, "a") in branches


def test_existing_downstream_path_refuses_before_creating_any_checkout(site, capsys, monkeypatch):
    import hashlib

    seen = record_cwd(monkeypatch)
    run_id = "batch-" + hashlib.sha256(b"req").hexdigest()
    downstream = workspace.expected_path(site.repo, run_id, "b")
    downstream.mkdir(parents=True)
    rc, result, err = invoke(
        site, capsys, [site.task("a", isolation="worktree"), site.task("b", isolation="worktree", depends_on=["a"])]
    )
    assert rc == 2, err
    assert result["error"]["code"] == "workspace-exists"
    assert seen == {}
    assert not site.path_for("a").exists()
    assert list(downstream.iterdir()) == []
    assert _git(site.repo, "branch", "--list", "brigade/batch/*") == ""


@pytest.mark.parametrize("succeeds", [False, True])
def test_dependent_checkout_waits_for_all_prerequisites(site, capsys, monkeypatch, succeeds):
    calls = []

    def model(agent, prompt, **kwargs):
        task_id = prompt.split("Batch task_id: ", 1)[1].splitlines()[0]
        calls.append(task_id)
        checkout = Path(kwargs["cwd"])
        assert checkout == site.path_for(task_id)
        assert _git(checkout, "rev-parse", "HEAD") == site.base_sha
        assert runguard.run_lock_state(checkout, site.run_dir()) == "live"
        if task_id != "b":
            assert not site.path_for("b").exists()
            if task_id == "a" and not succeeds:
                return agents.AgentResult(text="failed", ok=False)
        return agents.AgentResult(text="done", ok=True)

    monkeypatch.setattr(agents, "run_agent", model)
    tasks = [
        site.task("a", isolation="worktree"),
        site.task("c", isolation="worktree"),
        site.task("b", isolation="worktree", depends_on=["a", "c"]),
    ]
    rc, result, err = invoke(site, capsys, tasks)
    assert rc == (0 if succeeds else 1), err
    assert sorted(calls) == (["a", "b", "c"] if succeeds else ["a", "c"])
    assert result["tasks"]["b"]["checkout_created"] is succeeds
    assert site.path_for("b").is_dir() is succeeds
    assert runguard.run_lock_state(site.path_for("a"), site.run_dir()) == "absent"
    if succeeds:
        assert runguard.run_lock_state(site.path_for("b"), site.run_dir()) == "absent"
    else:
        assert _git(site.repo, "branch", "--list", workspace.branch_name(site.run_dir().name, "b")) == ""


@pytest.mark.parametrize("materialized", [False, True])
def test_cancel_dependent_checkout_before_launch(site, capsys, monkeypatch, materialized):
    from brigade import run_task_inbox

    calls = []

    def cancel():
        assert run_task_inbox.submit(site.run_dir(), "cancel", "b") == "created"

    def model(agent, prompt, **kwargs):
        task_id = prompt.split("Batch task_id: ", 1)[1].splitlines()[0]
        calls.append(task_id)
        if task_id == "a" and not materialized:
            cancel()
        return agents.AgentResult(text="done", ok=True)

    create = workspace.create

    def create_then_cancel(*args, **kwargs):
        binding = create(*args, **kwargs)
        if materialized and binding.task_id == "b":
            cancel()
        return binding

    monkeypatch.setattr(agents, "run_agent", model)
    monkeypatch.setattr(workspace, "create", create_then_cancel)
    tasks = [site.task("a", isolation="worktree"), site.task("b", isolation="worktree", depends_on=["a"])]
    rc, result, err = invoke(site, capsys, tasks)
    assert rc == 1, err
    assert calls == ["a"]
    assert result["tasks"]["b"]["status"] == "cancelled"
    assert result["tasks"]["b"]["checkout_created"] is materialized
    assert site.path_for("b").is_dir() is materialized
    assert runguard.run_lock_state(site.path_for("b"), site.run_dir()) == "absent"


@pytest.mark.parametrize("materialized", [False, True])
def test_restart_after_prerequisite_does_not_relaunch_or_create_checkouts(site, capsys, monkeypatch, materialized):
    from brigade.run_batch_execute import BatchExecution

    seen = record_cwd(monkeypatch)
    dispatch = aboyeur.planning.dispatch

    def interrupt_before_wave(assignments, roster, **kwargs):
        start = kwargs["on_stage_start"]

        def stage_started(stage, seats):
            if not materialized and stage == 1:
                raise KeyboardInterrupt
            start(stage, seats)

        return dispatch(assignments, roster, **{**kwargs, "on_stage_start": stage_started})

    validate = BatchExecution._validate_at_launch

    def interrupt_before_attempt(self, task_id):
        if materialized and task_id == "b":
            raise KeyboardInterrupt
        validate(self, task_id)

    monkeypatch.setattr(aboyeur.planning, "dispatch", interrupt_before_wave)
    monkeypatch.setattr(BatchExecution, "_validate_at_launch", interrupt_before_attempt)
    tasks = [site.task("a", isolation="worktree"), site.task("b", isolation="worktree", depends_on=["a"])]
    rc, _, err = invoke(site, capsys, tasks)
    assert rc == 1, err
    later_path = site.path_for("b")
    assert "b" not in seen
    assert later_path.is_dir() is materialized
    assert runguard.run_lock_state(later_path, site.run_dir()) == "absent"
    before = run_tasks.read_tasks(site.run_dir())
    by_id = {state.handle.spec.task_id: state for state in before}
    assert by_id["a"].status == "completed"
    assert by_id["b"].status == "queued" and by_id["b"].handle.attempt_id is None
    assert (by_id["b"].workspace is not None) is materialized

    monkeypatch.setattr(aboyeur.planning, "dispatch", dispatch)
    monkeypatch.setattr(BatchExecution, "_validate_at_launch", validate)
    seen.clear()
    rc, _, err = invoke(site, capsys, tasks)
    assert rc != 0, err
    assert seen == {}
    assert later_path.is_dir() is materialized
    assert run_tasks.read_tasks(site.run_dir()) == before


def test_cancelled_prerequisite_leaves_dependent_pending(site, capsys, monkeypatch):
    import hashlib

    from brigade import run_task_inbox

    run_id = "batch-" + hashlib.sha256(b"req").hexdigest()
    run_dir = site.repo / ".brigade" / "runs" / run_id
    run_dir.mkdir(parents=True)
    assert run_task_inbox.submit(run_dir, "cancel", "a") == "created"
    seen = record_cwd(monkeypatch)
    rc, result, err = invoke(
        site, capsys, [site.task("a", isolation="worktree"), site.task("b", isolation="worktree", depends_on=["a"])]
    )
    assert rc == 1, err
    assert result["tasks"]["a"]["status"] == "cancelled"
    assert result["tasks"]["b"]["status"] == "queued"
    assert result["tasks"]["b"]["refusal"]["code"] == "prerequisite-cancelled"
    assert seen == {}
    assert not site.path_for("a").exists()
    assert not site.path_for("b").exists()


def test_downstream_path_taken_after_preflight_is_never_adopted(site, capsys, monkeypatch):
    calls = []

    def model(agent, prompt, **kwargs):
        task_id = prompt.split("Batch task_id: ", 1)[1].splitlines()[0]
        calls.append(task_id)
        if task_id == "a":
            path = site.path_for("b")
            path.mkdir(exist_ok=True)
            (path / "foreign.txt").write_text("leave in place\n")
        return agents.AgentResult(text="done", ok=True)

    monkeypatch.setattr(agents, "run_agent", model)
    rc, result, err = invoke(
        site, capsys, [site.task("a", isolation="worktree"), site.task("b", isolation="worktree", depends_on=["a"])]
    )
    assert rc == 2, err
    assert calls == ["a"]
    assert result["tasks"]["b"]["checkout_created"] is False
    assert result["tasks"]["b"]["refusal"] == {"code": "workspace-exists", "reason": "path"}
    assert (site.path_for("b") / "foreign.txt").read_text() == "leave in place\n"


def test_taken_root_checkout_refuses_only_that_task_in_first_wave(site, capsys, monkeypatch):
    import hashlib

    seen = record_cwd(monkeypatch)
    run_id = "batch-" + hashlib.sha256(b"req").hexdigest()
    taken = workspace.expected_path(site.repo, run_id, "a")
    taken.mkdir(parents=True)
    tasks = [
        site.task("a", isolation="worktree"),
        site.task("b", isolation="worktree"),
        site.task("c", isolation="worktree", depends_on=["a"]),
    ]
    rc, result, err = invoke(site, capsys, tasks)
    assert rc == 2, err
    assert result["tasks"]["a"]["status"] == "queued"
    assert result["tasks"]["a"]["refusal"] == {"code": "workspace-exists", "reason": "path"}
    assert seen == {"b": site.path_for("b")}
    assert result["tasks"]["b"]["status"] == "completed"
    states = {state.handle.spec.task_id: state for state in run_tasks.read_tasks(site.run_dir())}
    for task_id in ("a", "c"):
        assert states[task_id].status == "queued"
        assert states[task_id].handle.attempt_id is None
        assert states[task_id].workspace is None
    assert list(taken.iterdir()) == []
    assert not site.path_for("c").exists()


def test_precancelled_root_reports_cancellation_even_with_taken_checkout(site, capsys, monkeypatch):
    import hashlib

    from brigade import run_task_inbox

    run_id = "batch-" + hashlib.sha256(b"req").hexdigest()
    run_dir = site.repo / ".brigade" / "runs" / run_id
    run_dir.mkdir(parents=True)
    assert run_task_inbox.submit(run_dir, "cancel", "a", reason="operator") == "created"
    taken = workspace.expected_path(site.repo, run_id, "a")
    taken.mkdir(parents=True)

    seen = record_cwd(monkeypatch)
    rc, result, err = invoke(site, capsys, [site.task("a", isolation="worktree"), site.task("b", isolation="worktree")])
    assert rc == 1, err
    assert result["tasks"]["a"]["status"] == "cancelled"
    assert result["tasks"]["a"]["refusal"] == {
        "code": "cancelled-before-launch",
        "reason": "task a was cancelled before it launched",
    }
    assert result["tasks"]["a"]["checkout_created"] is False
    state = next(state for state in run_tasks.read_tasks(run_dir) if state.handle.spec.task_id == "a")
    assert state.status == "cancelled"
    assert state.containment == "not-launched"
    assert state.launch_claim is None
    assert state.workspace is None
    assert list(taken.iterdir()) == []
    assert seen == {"b": site.path_for("b")}
    assert result["tasks"]["b"]["status"] == "completed"


def _built_heads(site: Site) -> list[str | None]:
    document = json.loads((site.run_dir() / "worker-results.json").read_text())
    return [attempt.get("built_head") for entry in document["results"] for attempt in entry.get("attempts", [])]


def _worker(monkeypatch, *, commit: bool, leftover: bool, effective_model: str | None = "gpt-test") -> dict[str, str]:
    seen: dict[str, str] = {}

    def model(agent, prompt, **kwargs):
        cwd = Path(kwargs["cwd"])
        if commit:
            (cwd / "src" / "app.py").write_text("print('built')\n")
            _git(cwd, "commit", "-q", "-am", "worker change")
            seen["head"] = _git(cwd, "rev-parse", "HEAD")
        if leftover:
            (cwd / "leftover.txt").write_text("left\n")
        return agents.AgentResult(text="done", ok=True, effective_model=effective_model)

    monkeypatch.setattr(agents, "run_agent", model)
    return seen


def test_worker_commit_records_built_head_on_one_selected_attempt(site, capsys, monkeypatch):
    seen = _worker(monkeypatch, commit=True, leftover=False)
    rc, result, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 0, err
    document = json.loads((site.run_dir() / "worker-results.json").read_text())
    (entry,) = document["results"]
    (attempt,) = entry["attempts"]
    assert attempt["built_head"] == seen["head"]
    assert (attempt["kind"], attempt["selected"], attempt["worker"]) == ("initial", True, "coder")
    assert entry["effective_model"] == "gpt-test"
    assert result["tasks"]["a"]["artifact"]["candidate_commit"] == seen["head"]
    # No other receipt names the head under the new key.
    assert '"built_head"' not in (site.run_dir() / "run.json").read_text()
    assert all('"built_head"' not in p.read_text() for p in site.run_dir().glob("batch-result-*.json"))
    assert '"built_head"' not in json.dumps(result)


@pytest.mark.parametrize(
    ("commit", "leftover", "effective_model"),
    [
        (False, True, "gpt-test"),  # only a Brigade checkpoint commit would exist
        (True, True, "gpt-test"),  # worker head plus leftovers: checkpoint becomes HEAD
        (False, False, "gpt-test"),  # no commit at all
        (True, False, None),  # no observed effective model: never fall back to requested
        (True, False, "  "),
    ],
)
def test_built_head_omitted_when_ownership_is_uncertain(site, capsys, monkeypatch, commit, leftover, effective_model):
    _worker(monkeypatch, commit=commit, leftover=leftover, effective_model=effective_model)
    rc, _, err = invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert rc == 0, err
    assert '"built_head"' not in (site.run_dir() / "worker-results.json").read_text()


def test_built_head_omitted_for_shared_checkout(site, capsys, monkeypatch):
    _worker(monkeypatch, commit=False, leftover=False)
    rc, _, err = invoke(site, capsys, [site.task("a")])
    assert rc == 0, err
    assert '"built_head"' not in (site.run_dir() / "worker-results.json").read_text()


def test_built_head_omitted_when_worker_fails(site, capsys, monkeypatch):
    def model(agent, prompt, **kwargs):
        cwd = Path(kwargs["cwd"])
        (cwd / "src" / "app.py").write_text("print('built')\n")
        _git(cwd, "commit", "-q", "-am", "worker change")
        return agents.AgentResult(text="", ok=False, detail="boom", effective_model="gpt-test")

    monkeypatch.setattr(agents, "run_agent", model)
    invoke(site, capsys, [site.task("a", isolation="worktree")])
    assert '"built_head"' not in (site.run_dir() / "worker-results.json").read_text()
