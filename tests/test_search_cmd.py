"""Tests for the search station CLI (GraphTrail + code-search process-boundary sidecars)."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
from pathlib import Path

import pytest

from brigade import search_cmd


def test_search_status_reports_uninstalled(monkeypatch, tmp_path):
    monkeypatch.setattr(search_cmd.proc, "which", lambda cmd: None)

    payload = search_cmd.status_payload(tmp_path)

    assert payload["installed"] is False
    assert payload["health"] == "missing"
    assert "brigade setup" in payload["summary"]
    assert "brigade search sync plan" in payload["next_commands"]
    assert payload["pipeline"][0] == "graphtrail sync"


def test_search_status_ok_with_graphtrail(monkeypatch, tmp_path):
    db = tmp_path / ".brigade" / "code-graph" / "code-graph.db"
    db.parent.mkdir(parents=True)
    db.write_text("x")

    def which(cmd):
        return f"/x/{cmd}" if cmd == "graphtrail" else None

    monkeypatch.setattr(search_cmd.proc, "which", which)
    monkeypatch.setattr(
        search_cmd.component_bins,
        "resolve",
        lambda name, **kw: "/x/graphtrail" if name == "brigade-code-graph" else None,
    )

    def fake_run(args, **kw):
        if args[:2] == ["/x/graphtrail", "doctor"]:
            return search_cmd.proc.Result(0, json.dumps({"ok": True}), "")
        raise AssertionError(args)

    monkeypatch.setattr(search_cmd.proc, "run", fake_run)

    payload = search_cmd.status_payload(tmp_path)

    assert payload["installed"] is True
    assert payload["health"] == "ok"
    assert payload["tools"]["graphtrail"]["db_present"] is True
    # Canonical and legacy keys carry equal values through v0.32.
    tools = payload["tools"]
    assert tools[search_cmd.CODE_GRAPH_TOOL] == tools[search_cmd.LEGACY_CODE_GRAPH_TOOL]
    assert any("sync plan" in cmd for cmd in payload["next_commands"])


def test_search_status_unwired_without_db(monkeypatch, tmp_path):
    def which(cmd):
        return f"/x/{cmd}" if cmd == "graphtrail" else None

    monkeypatch.setattr(search_cmd.proc, "which", which)
    monkeypatch.setattr(
        search_cmd.component_bins,
        "resolve",
        lambda name, **kw: "/x/graphtrail" if name == "brigade-code-graph" else None,
    )
    monkeypatch.setattr(
        search_cmd.proc,
        "run",
        lambda args, **kw: search_cmd.proc.Result(0, "{}", ""),
    )

    payload = search_cmd.status_payload(tmp_path)
    assert payload["health"] == "unwired"
    # unwired is advisory guidance, not a hard doctor failure
    assert search_cmd.doctor(target=tmp_path) == 0


def test_sync_plan_is_review_only(tmp_path):
    payload = search_cmd.sync_plan_payload(target=tmp_path)
    rendered = search_cmd.health.render_plan_md("search sync plan", payload)

    assert ["graphtrail", "sync", str(tmp_path.resolve())] in payload["commands"]
    assert any("brigade code sync" in boundary for boundary in payload["boundaries"])
    assert any("brigade search sync plan" in boundary for boundary in payload["boundaries"])
    assert any("Brigade never starts code-search-api" in boundary for boundary in payload["boundaries"])
    assert not any("only installs, plans, and health-checks" in boundary for boundary in payload["boundaries"])
    assert not any(
        "does not start code-search-api or run graphtrail sync" in boundary for boundary in payload["boundaries"]
    )
    assert "graphtrail sync" in rendered


def test_sync_plan_write_creates_files(tmp_path):
    rc = search_cmd.sync_plan(target=tmp_path, write=True, json_output=True)
    assert rc == 0
    plans = list((tmp_path / ".brigade" / "search" / "plans").glob("*/plan.json"))
    assert len(plans) == 1
    assert (plans[0].parent / "PLAN.md").exists()


def test_search_names_code_search_api_mcp_as_maintained_owner(monkeypatch, tmp_path):
    monkeypatch.setattr(search_cmd.proc, "which", lambda cmd: None)
    payload = search_cmd.status_payload(tmp_path)
    compat = payload["tools"]["code-search-mcp"]
    assert compat["owner"] == "code-search-api/mcp"
    assert compat["compatibility_key"] == "code-search-mcp"
    assert "github.com/escoffier-labs/code-search-mcp" not in str(payload)


def test_search_status_with_only_the_canonical_executable_names_it(monkeypatch, tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    # Windows PATH lookup only finds PATHEXT names, so the stand-in carries .exe there. It is never executed.
    exe = bindir / (f"{search_cmd.CODE_GRAPH_TOOL}.exe" if os.name == "nt" else search_cmd.CODE_GRAPH_TOOL)
    exe.write_text("#!/bin/sh\nexit 0\n")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    # The legacy name resolves nowhere; only the canonical executable is on PATH.
    monkeypatch.setattr(search_cmd.proc, "which", lambda cmd: None)
    monkeypatch.setattr(search_cmd.proc, "run", lambda args, **kw: search_cmd.proc.Result(0, "{}", ""))

    payload = search_cmd.status_payload(tmp_path)

    row = payload["tools"][search_cmd.CODE_GRAPH_TOOL]
    resolved = row["binary"]
    # shutil.which on Windows may return the PATHEXT spelling (".EXE"), so compare case-normalized paths.
    assert row["installed"] is True and os.path.normcase(resolved) == os.path.normcase(str(exe))
    assert payload["health"] == "unwired"
    hint = search_cmd._sync_hint(resolved, tmp_path.resolve(), Path(row["db_path"]))
    assert f"run `{hint}`" in payload["summary"]
    assert f"`{search_cmd.LEGACY_CODE_GRAPH_TOOL} sync" not in payload["summary"]
    assert hint in payload["next_commands"]


@pytest.mark.parametrize("override", [None, os.path.join("custom", "index.db")])
@pytest.mark.parametrize(
    ("target_state", "parent_state", "health", "exit_code"),
    [("healthy", None, "ok", 0), ("healthy", "stale", "ok", 0), ("stale", "healthy", "fail", 1)],
)
def test_search_checks_the_target_from_another_directory(
    monkeypatch, tmp_path, override, target_state, parent_state, health, exit_code
):
    parent = tmp_path.resolve()
    repo = parent / "repo"
    index = override or str(search_cmd.engine_paths.CODE_GRAPH_DB)
    for root, state in ((repo, target_state), (parent, parent_state)):
        (root / index).parent.mkdir(parents=True)
        if state is not None:
            (root / index).write_text(state)
    if override is None:
        monkeypatch.delenv("BRIGADE_CODE_GRAPH_DB", raising=False)
    else:
        monkeypatch.setenv("BRIGADE_CODE_GRAPH_DB", override)
    monkeypatch.chdir(parent)
    monkeypatch.setattr(search_cmd.proc, "which", lambda cmd: None)
    relative = os.path.join("bin", search_cmd.CODE_GRAPH_TOOL)
    monkeypatch.setattr(search_cmd.component_bins, "resolve", lambda name, **kw: relative)
    calls = []

    def engine(args, *, cwd=None, **kw):
        # Resolve the database as the engine would: relative to its working directory.
        calls.append((args, Path(cwd)))
        db = Path(cwd) / args[args.index("--db") + 1]
        return search_cmd.proc.Result(0 if db.read_text() == "healthy" else 1, "{}", "")

    monkeypatch.setattr(search_cmd.proc, "run", engine)

    payload = search_cmd.status_payload(Path("./repo"))
    assert payload["health"] == health
    assert search_cmd.doctor(target=Path("./repo"), json_output=True) == exit_code

    db = payload["tools"][search_cmd.CODE_GRAPH_TOOL]["db_path"]
    assert db == str(repo / index)
    assert calls == [([str(parent / relative), "doctor", "--json", "--db", db], repo)] * 2


@pytest.mark.skipif(os.name == "nt", reason="runs the hint in a POSIX shell")
@pytest.mark.parametrize("override", [None, "custom dir/index.db", "absolute"])
@pytest.mark.parametrize("state", [None, "stale"])
def test_search_sync_hint_repairs_the_target_from_another_directory(monkeypatch, tmp_path, override, state):
    caller = tmp_path.resolve() / "caller's $HOME dir"
    repo = caller / "my repo"
    repo.mkdir(parents=True)
    (caller / "source").write_text("caller\n")
    (repo / "source").write_text("target\n")
    if override == "absolute":
        override = str(repo / "custom dir" / "index.db")
    db = repo / (override or search_cmd.engine_paths.CODE_GRAPH_DB)
    db.parent.mkdir(parents=True)
    if state is not None:
        db.write_text(state)
    engine = caller / "bin" / search_cmd.CODE_GRAPH_TOOL
    engine.parent.mkdir()
    # Like the engine, `sync` indexes the root it is given into the database it is given.
    engine.write_text(
        '#!/bin/sh\ncase "$1" in\n'
        """doctor) read -r state < "$4" && [ "$state" = target ] ;;\n"""
        'sync) root=${2:-.}; [ "$3" = --db ] && db=$4; read -r seen < "$root/source"\n'
        '  printf "%s\\n" "$seen" > "${db:-$BRIGADE_CODE_GRAPH_DB}" ;;\n'
        "esac\n"
    )
    engine.chmod(0o755)
    monkeypatch.chdir(caller)
    monkeypatch.setattr(search_cmd.proc, "which", lambda cmd: None)
    monkeypatch.setenv("BRIGADE_CODE_GRAPH_BIN", os.path.join("bin", engine.name))
    if override is None:
        monkeypatch.delenv("BRIGADE_CODE_GRAPH_DB", raising=False)
    else:
        monkeypatch.setenv("BRIGADE_CODE_GRAPH_DB", override)

    payload = search_cmd.status_payload(Path("my repo"))
    assert payload["health"] == ("fail" if state else "unwired")
    hint = payload["next_commands"][1]
    assert shlex.split(payload["next_commands"][2]) == ["brigade", "search", "doctor", "--target", str(repo)]
    if state is None:
        assert f"run `{hint}`" in payload["summary"]
    subprocess.run(["/bin/sh", "-c", hint], check=True)

    assert db.read_text() == "target\n"
    assert search_cmd.status_payload(Path("my repo"))["health"] == "ok"


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["C:\\bin\\engine.exe", "sync", "C:\\RUNNER~1\\repo"], "C:\\bin\\engine.exe sync C:\\RUNNER~1\\repo"),
        (["C:\\a b\\engine.exe", "sync", "C:\\it's\\$x"], "& 'C:\\a b\\engine.exe' sync 'C:\\it''s\\$x'"),
        (["engine", "a\u2019b"], "engine 'a\u2019\u2019b'"),
    ],
)
def test_search_sync_hint_quotes_for_powershell(argv, expected):
    assert search_cmd.health._powershell_command(argv) == expected


def test_search_offers_no_sync_for_a_missing_target(monkeypatch, tmp_path):
    monkeypatch.delenv("BRIGADE_CODE_GRAPH_DB", raising=False)
    monkeypatch.setattr(search_cmd.proc, "which", lambda cmd: None)
    monkeypatch.setattr(search_cmd.component_bins, "resolve", lambda name, **kw: str(tmp_path / "engine"))
    monkeypatch.setattr(search_cmd.proc, "run", lambda args, **kw: search_cmd.proc.Result(127, "", ""))
    missing = tmp_path.resolve() / "mistyped"

    payload = search_cmd.status_payload(missing)

    assert payload["health"] == "unwired"
    assert payload["summary"] == f"engine installed; target is not a directory: {missing}"
    assert not [command for command in payload["next_commands"] if "--db" in command]


@pytest.mark.parametrize("windows", [False, True])
def test_search_sync_plan_text_keeps_a_spaced_target_whole(monkeypatch, tmp_path, capsys, windows):
    target = tmp_path.resolve() / "my repo"
    target.mkdir()
    engine = str(tmp_path / "eng ine")
    monkeypatch.setattr(search_cmd.component_bins, "resolve", lambda name, **kw: engine)
    argv = [engine, "sync", str(target)]
    quote = search_cmd.health._powershell_command if windows else shlex.join
    monkeypatch.setattr(search_cmd.health, "shell_command", quote)

    assert search_cmd.sync_plan(target=target, write=True, json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["commands"][0] == argv
    assert search_cmd.sync_plan(target=target) == 0

    for text in (capsys.readouterr().out, Path(payload["plan_path"]).read_text()):
        command = text.split("```sh\n")[1].splitlines()[0]
        if windows:
            assert command == f"& '{engine}' sync '{target}'"
        else:
            assert shlex.split(command) == argv
