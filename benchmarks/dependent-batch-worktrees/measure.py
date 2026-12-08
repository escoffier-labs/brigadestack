"""Measure explicit batch startup with real checkouts and a stub worker."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter_ns
from typing import Any


def sample() -> None:
    with tempfile.TemporaryDirectory(prefix="batch-startup-") as temp:
        root = Path(temp)
        home = root / "home"
        home.mkdir()
        os.environ.update(
            HOME=str(home),
            USERPROFILE=str(home),
            BRIGADE_HOME=str(home / ".brigade"),
            BRIGADE_USER_DIR=str(home / ".brigade"),
            BRIGADE_NO_UPDATE_CHECK="1",
            BRIGADE_TELEMETRY="0",
            BRIGADE_CI_ATTESTATION="off",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_DATE="2026-01-01T00:00:00Z",
            GIT_COMMITTER_DATE="2026-01-01T00:00:00Z",
        )
        for name in tuple(os.environ):
            if name.startswith(("BRIGADE_FLEET_", "BRIGADE_MEMORY_HUB_", "XDG_")):
                del os.environ[name]

        from brigade import agents, cli
        from brigade.run_batch import SCHEMA

        repo = root / "repo"
        repo.mkdir()

        def git(*args: str) -> str:
            return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()

        git("init", "-q", "-b", "main")
        git("config", "user.name", "Benchmark")
        git("config", "user.email", "benchmark@example.invalid")
        (repo / ".gitignore").write_text(".brigade/\n")
        (repo / ".brigade").mkdir()
        (repo / ".brigade" / "roster.toml").write_text(
            'orchestrator = "chef"\n[limits]\nmax_workers = 1\n'
            '[agents.chef]\ncli = "codex"\nrole = "plan"\n'
            '[agents.coder]\ncli = "codex"\nrole = "implement"\n'
        )
        source = repo / "src"
        source.mkdir()
        for i in range(1200):
            (source / f"file-{i:04}.txt").write_text(f"fixture {i:04}\n" * 32)
        git("add", ".")
        git("add", "-f", ".brigade/roster.toml")
        git("commit", "-qm", "fixture")
        source_revision = git("rev-parse", "HEAD")
        tasks = [
            {
                "task_id": f"task-{i}",
                "seat": "coder",
                "isolation": "worktree",
                "text": "Inspect the checkout.",
                "depends_on": ["task-0"] if i else [],
            }
            for i in range(8)
        ]
        request = home / "batch.json"
        request.write_text(json.dumps({"schema": SCHEMA, "request_id": "startup", "tasks": tasks}))

        first_ns = 0
        first_worktrees = 0
        launched = 0

        def worker(*args: Any, **kwargs: Any) -> agents.AgentResult:
            nonlocal first_ns, first_worktrees, launched
            if launched == 0:
                first_ns = perf_counter_ns() - start
                first_worktrees = git("worktree", "list", "--porcelain").count("worktree ") - 1
            assert Path(kwargs["cwd"]).parent == home / ".cache/brigade/worktrees"
            launched += 1
            return agents.AgentResult(text="done", ok=True)

        agents.run_agent = worker
        out, err = io.StringIO(), io.StringIO()
        argv = ["run", "batch", str(request), "--cwd", str(repo), "--json"]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            start = perf_counter_ns()
            code = cli.main(argv)
        assert code == 0, (out.getvalue(), err.getvalue(), git("status", "--short"))
        assert launched == len(tasks)
        assert git("worktree", "list", "--porcelain").count("worktree ") == launched + 1
        print(f"{first_ns},{first_worktrees},{launched},{source_revision}")


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("usage: PYTHONPATH=<checkout>/src python measure.py")
    sample()
