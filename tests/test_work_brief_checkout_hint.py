"""`brigade work brief` says when the checkout is far behind, from local git reads only."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from brigade import work_cmd
from brigade.work_cmd import helpers

_GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
}


def _git(cwd: Path, *args: str) -> str:
    env = {**os.environ, **_GIT_ENV, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    result = subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True, env=env)
    return result.stdout.strip()


def _commit_many(repo: Path, count: int) -> None:
    for index in range(count):
        _git(repo, "commit", "--allow-empty", "-q", "-m", f"c{index}")


def _make_repos(tmp_path: Path, *, remote_ahead: int) -> Path:
    """Return a clone whose upstream is `remote_ahead` commits ahead, already fetched."""
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
    seed = tmp_path / "seed"
    subprocess.run(["git", "clone", "-q", str(bare), str(seed)], check=True, capture_output=True)
    _git(seed, "checkout", "-q", "-b", "main")
    _commit_many(seed, 1)
    _git(seed, "push", "-q", "-u", "origin", "main")
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", str(bare), str(clone)], check=True, capture_output=True)
    _commit_many(seed, remote_ahead)
    _git(seed, "push", "-q", "origin", "main")
    _git(clone, "fetch", "-q", "origin")
    return clone


def _age_fetch_head(clone: Path, days: float, fetch_head: Path | None = None) -> None:
    fetch_head = fetch_head or clone / ".git" / "FETCH_HEAD"
    stamp = time.time() - days * 86400
    os.utime(fetch_head, (stamp, stamp))


def _brief_text(clone: Path, capsys) -> str:
    capsys.readouterr()
    assert work_cmd.brief(target=clone) == 0
    return capsys.readouterr().out


@pytest.fixture(autouse=True)
def _isolated_git(monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    for key, value in _GIT_ENV.items():
        monkeypatch.setenv(key, value)


def test_hint_appears_when_far_behind_upstream(tmp_path, capsys):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS)
    out = _brief_text(clone, capsys)
    lines = out.splitlines()
    hint = [line for line in lines if line.startswith("checkout_hint:")]
    assert hint == [
        "checkout_hint: 100 commits behind origin/main (last fetch 0 days ago). "
        "Fetch and update this checkout before starting work."
    ]
    # The hint sits right after the dirty_files block.
    dirty_index = next(i for i, line in enumerate(lines) if line.startswith("dirty_files:"))
    assert lines[dirty_index + 1] == hint[0]


def test_hint_absent_when_current_and_fetch_fresh(tmp_path, capsys):
    clone = _make_repos(tmp_path, remote_ahead=0)
    assert "checkout_hint" not in _brief_text(clone, capsys)


def test_hint_absent_just_below_the_behind_threshold(tmp_path, capsys):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS - 1)
    assert "checkout_hint" not in _brief_text(clone, capsys)


def test_hint_uses_origin_head_without_upstream(tmp_path, capsys):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS)
    _git(clone, "branch", "--unset-upstream")
    with pytest.raises(subprocess.CalledProcessError):
        _git(clone, "rev-parse", "@{upstream}")
    out = _brief_text(clone, capsys)
    assert "checkout_hint: 100 commits behind origin/main (last fetch 0 days ago)." in out


def test_no_upstream_and_no_origin_head_gives_no_hint(tmp_path, capsys):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS)
    _git(clone, "branch", "--unset-upstream")
    _git(clone, "remote", "set-head", "origin", "--delete")
    assert helpers._checkout_hint(clone) is None
    assert "checkout_hint" not in _brief_text(clone, capsys)


def test_stale_fetch_head_alone_uses_the_fetch_age_form(tmp_path, capsys):
    clone = _make_repos(tmp_path, remote_ahead=0)
    _age_fetch_head(clone, helpers.CHECKOUT_HINT_FETCH_DAYS + 1)
    out = _brief_text(clone, capsys)
    assert "checkout_hint: last fetch 8 days ago, so origin/main may be stale. Fetch before starting work." in out


def test_missing_fetch_head_drops_the_parenthetical(tmp_path):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS)
    (clone / ".git" / "FETCH_HEAD").unlink()
    assert helpers._checkout_hint(clone) == (
        "checkout_hint: 100 commits behind origin/main. Fetch and update this checkout before starting work."
    )


def test_missing_fetch_head_alone_gives_no_hint(tmp_path):
    clone = _make_repos(tmp_path, remote_ahead=0)
    (clone / ".git" / "FETCH_HEAD").unlink()
    assert helpers._checkout_hint(clone) is None


def test_brief_runs_no_git_fetch(tmp_path, monkeypatch, capsys):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS)
    real_run = subprocess.run
    argvs: list[list[str]] = []

    def spy(cmd, *args, **kwargs):
        argvs.append([str(part) for part in cmd] if isinstance(cmd, (list, tuple)) else [str(cmd)])
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", spy)
    out = _brief_text(clone, capsys)
    assert "checkout_hint:" in out
    assert argvs, "expected the brief to run git"
    assert not any("fetch" in argv for argv in argvs)


def test_git_failure_or_timeout_returns_none(tmp_path, monkeypatch):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS)

    def boom(cmd, *args, **kwargs):
        raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 0))

    monkeypatch.setattr(subprocess, "run", boom)
    assert helpers._checkout_hint(clone) is None


def _linked_worktree(clone: Path, tmp_path: Path) -> Path:
    worktree = tmp_path / "linked"
    _git(clone, "worktree", "add", "-q", "-b", "side", str(worktree), "origin/main")
    _git(worktree, "fetch", "-q", "origin")
    return worktree


def _worktree_fetch_head(worktree: Path) -> Path:
    return Path(_git(worktree, "rev-parse", "--absolute-git-dir")) / "FETCH_HEAD"


def test_linked_worktree_reads_its_own_fresh_fetch_head(tmp_path):
    clone = _make_repos(tmp_path, remote_ahead=0)
    worktree = _linked_worktree(clone, tmp_path)
    _age_fetch_head(clone, 30)
    assert _worktree_fetch_head(worktree) != clone / ".git" / "FETCH_HEAD"
    assert helpers._checkout_hint(worktree) is None


def test_linked_worktree_reads_its_own_aged_fetch_head(tmp_path):
    clone = _make_repos(tmp_path, remote_ahead=0)
    worktree = _linked_worktree(clone, tmp_path)
    _age_fetch_head(worktree, 30, _worktree_fetch_head(worktree))
    assert helpers._checkout_hint(worktree) == (
        "checkout_hint: last fetch 30 days ago, so origin/main may be stale. Fetch before starting work."
    )


def test_subdirectory_target_still_finds_fetch_head(tmp_path):
    clone = _make_repos(tmp_path, remote_ahead=0)
    sub = clone / "nested" / "dir"
    sub.mkdir(parents=True)
    _age_fetch_head(clone, 8)
    assert helpers._checkout_hint(sub) == (
        "checkout_hint: last fetch 8 days ago, so origin/main may be stale. Fetch before starting work."
    )


def test_detached_head_gives_no_hint(tmp_path):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS)
    assert helpers._checkout_hint(clone) is not None
    _git(clone, "checkout", "-q", "--detach", "HEAD")
    assert helpers._checkout_hint(clone) is None


def test_exactly_seven_days_of_fetch_age_triggers_the_hint(tmp_path):
    clone = _make_repos(tmp_path, remote_ahead=0)
    os.utime(clone / ".git" / "FETCH_HEAD", (time.time() - 7 * 86400 - 5,) * 2)
    assert helpers._checkout_hint(clone) == (
        "checkout_hint: last fetch 7 days ago, so origin/main may be stale. Fetch before starting work."
    )


def test_six_days_of_fetch_age_gives_no_hint(tmp_path):
    clone = _make_repos(tmp_path, remote_ahead=0)
    os.utime(clone / ".git" / "FETCH_HEAD", (time.time() - 6 * 86400 - 3600,) * 2)
    assert helpers._checkout_hint(clone) is None


def _fake_clock(monkeypatch, advance_per_call: float):
    """Make every git call cost `advance_per_call` seconds of the hint's clock."""
    state = {"now": 1000.0}
    calls: list[tuple[list[str], float, float]] = []
    real_run = subprocess.run

    def spy(cmd, *args, **kwargs):
        calls.append(([str(part) for part in cmd], kwargs.get("timeout"), state["now"]))
        state["now"] += advance_per_call
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", spy)
    monkeypatch.setattr(helpers, "time_mod", SimpleNamespace(monotonic=lambda: state["now"], time=time.time))
    return calls


def test_budget_spent_by_the_first_call_stops_all_later_git_calls(tmp_path, monkeypatch):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS)
    calls = _fake_clock(monkeypatch, helpers._CHECKOUT_HINT_BUDGET_SECONDS)
    assert helpers._checkout_hint(clone) is None
    assert len(calls) == 1


def test_each_git_call_timeout_fits_the_remaining_budget(tmp_path, monkeypatch):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS)
    calls = _fake_clock(monkeypatch, 0.6)
    helpers._checkout_hint(clone)
    budget = helpers._CHECKOUT_HINT_BUDGET_SECONDS
    assert len(calls) >= 3
    for _argv, timeout, started in calls:
        assert 0 < timeout <= budget - (started - 1000.0) + 1e-9
    assert len(calls) <= 4


def _walk_payload(node):
    """Collect every dict key and string value in a parsed JSON payload."""
    keys: list[str] = []
    values: list[str] = []
    if isinstance(node, dict):
        for key, child in node.items():
            keys.append(key)
            child_keys, child_values = _walk_payload(child)
            keys.extend(child_keys)
            values.extend(child_values)
    elif isinstance(node, list):
        for child in node:
            child_keys, child_values = _walk_payload(child)
            keys.extend(child_keys)
            values.extend(child_values)
    elif isinstance(node, str):
        values.append(node)
    return keys, values


def test_json_payload_has_no_hint_key(tmp_path, capsys):
    clone = _make_repos(tmp_path, remote_ahead=helpers.CHECKOUT_HINT_BEHIND_COMMITS)
    capsys.readouterr()
    assert work_cmd.brief(target=clone, json_output=True) == 0
    raw = capsys.readouterr().out
    payload = json.loads(raw)
    assert "checkout_hint" not in payload
    assert "checkout_hint" not in payload["git"]
    keys, values = _walk_payload(payload)
    assert "checkout_hint" not in keys
    assert not [value for value in values if value.startswith("checkout_hint:")]
