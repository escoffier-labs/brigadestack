import json
import os
import runpy
import subprocess
from pathlib import Path

import pytest


pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX worktree builder")
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def builder():
    return runpy.run_path(str(ROOT / "scripts/verify-worktree"))["main"].__globals__


def plan(**changes):
    return {
        "base": "base",
        "head_sha": "head",
        "tree_id": "tree",
        "base_trusted": True,
        "mode": "selective",
        "tests": ["tests/test_verify_worktree.py"],
        "test_files_total": 100,
        "run_argv": ["./scripts/verify-focused", "--", "tests/test_name with spaces;literal.py"],
        **changes,
    }


@pytest.fixture
def workflow(builder, monkeypatch, tmp_path):
    calls = []
    plans = [plan(), plan()]
    receipt = {
        "path": str(tmp_path),
        "status": "completed",
        "tree_fingerprint": "tree",
        "tree_fingerprint_after": "tree",
        "tree_fingerprint_head": "head",
        "tree_stable": True,
        "gating": {
            "base_commit": "base",
            "eligible": True,
            "plan": {
                "base_commit": "base",
                "snapshot_tree": "tree",
                "mode": "selective",
                "required_files": plan()["tests"],
            },
        },
    }

    def invoke(_cli, args):
        calls.append(args)
        if args[0] == "required":
            return 0, plans.pop(0)
        receipt["commands"] = [
            {"argv": json.loads(args[args.index("--argv-json") + 1]), "status": "completed", "exit_code": 0}
        ]
        return 0, receipt

    monkeypatch.setitem(builder, "verify_json", invoke)
    monkeypatch.setitem(builder, "git", lambda *args: "")
    return calls, plans, receipt


def test_selective_passes_complete_argv_without_shell(builder, workflow):
    calls, _, _ = workflow
    builder["verify"](["python", "-I", "-m", "brigade"], [])
    assert [call[0] for call in calls] == ["required", "run", "required"]
    assert "--no-reuse" in calls[1]
    assert json.loads(calls[1][calls[1].index("--argv-json") + 1]) == plan()["run_argv"]


@pytest.mark.parametrize(
    "changes",
    [
        {"mode": "full", "tests": [], "run_argv": []},
        {"tests": [f"tests/test_{i}.py" for i in range(21)]},
        {"test_files_total": 1},
    ],
)
def test_broad_plan_reports_ci_handoff(builder, workflow, capsys, changes):
    calls, plans, receipt = workflow
    plans[:] = [plan(**changes), plan(**changes)]
    receipt["gating"]["plan"].update(mode="ci_required", required_files=plans[0]["tests"])
    builder["verify"]([], ["tests/test_verify_worktree.py::test_selective_passes_complete_argv_without_shell"])
    argv = json.loads(calls[1][calls[1].index("--argv-json") + 1])
    assert argv == [
        "./scripts/verify-focused",
        "--",
        "tests/test_verify_worktree.py::test_selective_passes_complete_argv_without_shell",
    ]
    assert "Required CI" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("changes", "changed"),
    [
        ({"mode": "full", "tests": [], "run_argv": []}, "tests/repeat_watch_approval_test.py"),
        ({"tests": ["tests/test_module_size_ratchet.py"], "test_files_total": 1}, "tests/test_verify_worktree.py"),
    ],
)
def test_broad_plan_prefers_changed_test_files(builder, monkeypatch, tmp_path, changes, changed):
    (tmp_path / "tests").mkdir()
    for path in (builder["SMOKE"].partition("::")[0], changed, *changes["tests"]):
        (tmp_path / path).touch()
    monkeypatch.setitem(builder, "ROOT", tmp_path)
    monkeypatch.setitem(builder, "git", lambda *args: changed + "\0")

    argv, broad = builder["choose_argv"](plan(**changes), [])

    assert broad
    assert argv == ["./scripts/verify-focused", "--", changed]


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda plans, _: plans[1].update(tree_id="changed"), "Tree mismatch"),
        (lambda plans, _: plans[1].update(tree_id="changed", mode="error"), "Tree mismatch"),
        (lambda plans, _: plans[1].update(base="changed"), "Stale planning base"),
        (lambda plans, _: plans[1].update(base=None), "Planning base is unresolved"),
        (lambda plans, _: plans[1].update(run_argv=["other"]), "Plan changed"),
        (lambda _, receipt: receipt["gating"].update(base_commit="changed"), "Stale planning base"),
        (lambda _, receipt: receipt.update(tree_stable=False), "Tree mismatch"),
    ],
)
def test_drift_fails_and_displays_receipt(builder, workflow, capsys, change, message):
    _, plans, receipt = workflow
    change(plans, receipt)
    with pytest.raises(builder["BuilderError"], match=message):
        builder["verify"]([], [])
    assert receipt["path"] in capsys.readouterr().out


def test_setup_refuses_shared_venv(builder, tmp_path, monkeypatch):
    other = tmp_path / "other"
    other.mkdir()
    worktree = tmp_path / "worktree"
    worktree.mkdir()
    (worktree / ".venv").symlink_to(other, target_is_directory=True)
    monkeypatch.setitem(builder, "ROOT", worktree)
    with pytest.raises(builder["BuilderError"], match="real directory"):
        builder["setup"]()
    assert list(other.iterdir()) == []


@pytest.mark.parametrize("healthy", [True, False])
def test_setup_preserves_healthy_venv_and_repairs_incomplete_one(builder, tmp_path, monkeypatch, healthy):
    monkeypatch.setitem(builder, "ROOT", tmp_path)
    venv = tmp_path / ".venv"
    venv.mkdir()
    (venv / "pyvenv.cfg").touch()
    (venv / "bin").mkdir()
    (venv / "bin/python").touch()
    python = str(venv / "bin/python")
    calls = []
    ready_results = iter([healthy, True])

    def run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=str(venv))

    monkeypatch.setitem(builder, "run", run)
    monkeypatch.setitem(builder, "environment_ready", lambda _: next(ready_results))
    monkeypatch.setitem(builder, "pip", lambda python, *args, **kwargs: calls.append(args) or True)
    monkeypatch.setitem(builder, "missing_launchers", lambda _: [])
    assert builder["setup"]() == python
    assert any("install" in argv for argv in calls) is not healthy


def test_interrupted_bootstrap_can_resume(builder, tmp_path, monkeypatch):
    monkeypatch.setitem(builder, "ROOT", tmp_path)
    venv = tmp_path / ".venv"
    attempts = []

    def bootstrap(argv, **kwargs):
        attempts.append(argv)
        (venv / "bin").mkdir(exist_ok=True)
        if len(attempts) == 1:
            raise subprocess.CalledProcessError(1, argv)
        (venv / "bin/python").touch()
        (venv / "pyvenv.cfg").touch()

    monkeypatch.setitem(builder, "run", bootstrap)
    monkeypatch.setitem(builder, "environment_ready", lambda _: True)
    monkeypatch.setitem(builder, "pip", lambda *args: True)
    monkeypatch.setitem(builder, "missing_launchers", lambda _: [])
    with pytest.raises(subprocess.CalledProcessError):
        builder["setup"]()
    assert (venv / ".verify-worktree-setup").is_file()
    assert builder["setup"]() == str(venv / "bin/python")
    assert len(attempts) == 2
    assert not (venv / ".verify-worktree-setup").exists()


def test_unconfigured_planner_runs_no_check(builder, workflow):
    calls, plans, _ = workflow
    plans[0] = plan(mode="unconfigured")
    with pytest.raises(builder["BuilderError"], match="No usable verification plan"):
        builder["verify"]([], [])
    assert [call[0] for call in calls] == ["required"]


def test_failed_run_preserves_receipt_location(builder, workflow, capsys, monkeypatch):
    _, _, receipt = workflow
    invoke = builder["verify_json"]

    def fail(cli, args):
        code, payload = invoke(cli, args)
        return (1, payload) if args[0] == "run" else (code, payload)

    monkeypatch.setitem(builder, "verify_json", fail)
    with pytest.raises(builder["BuilderError"], match="Verification failed"):
        builder["verify"]([], [])
    assert receipt["path"] in capsys.readouterr().out
