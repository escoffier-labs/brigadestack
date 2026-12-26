"""Resolution order for managed engine executables."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from brigade import (
    code_graph_background,
    component_bins,
    component_paths,
    component_report,
    component_state,
    doctor,
    localio,
)
from tests._home import set_home

_SHA = "0" * 64


def _write_executable(path: Path) -> Path:
    if os.name == "nt":
        path = path.with_suffix(".exe")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _write_installed_state(data_home: Path, components: dict[str, Path]) -> None:
    state_dir = data_home / "brigade"
    state_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "brigade_version": "0.25.0",
        "manifest_revision": "v0.25.0+test",
        "platform": "linux-amd64",
        "installed_at": "2026-07-21T00:00:00+00:00",
        "components": {
            name: {
                "component_revision": "test",
                "asset_name": f"{name}-linux-amd64",
                "byte_size": 1,
                "sha256": _SHA,
                "download_url": f"https://example.invalid/{name}",
                "executable": str(path),
            }
            for name, path in components.items()
        },
    }
    (state_dir / "installed.json").write_text(json.dumps(payload))


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    return {
        "HOME": str(tmp_path),
        "USERPROFILE": str(tmp_path),
        "XDG_DATA_HOME": str(tmp_path / "data"),
        "LOCALAPPDATA": str(tmp_path / "data"),
        **extra,
    }


def _assert_path_match(actual: str | None, expected: Path) -> None:
    # Windows lookup may preserve the PATHEXT spelling rather than file casing.
    assert actual is not None
    assert os.path.normcase(actual) == os.path.normcase(str(expected))


def test_managed_path_returns_installed_executable(tmp_path):
    binary = _write_executable(tmp_path / "managed" / "brigade-code-graph")
    _write_installed_state(tmp_path / "data", {"brigade-code-graph": binary})
    assert component_bins.managed_path("brigade-code-graph", env=_env(tmp_path)) == str(binary)


def test_managed_path_requires_binary_on_disk(tmp_path):
    _write_installed_state(tmp_path / "data", {"brigade-code-graph": tmp_path / "missing" / "brigade-code-graph"})
    assert component_bins.managed_path("brigade-code-graph", env=_env(tmp_path)) is None


def test_managed_path_without_state_file(tmp_path):
    assert component_bins.managed_path("brigade-code-graph", env=_env(tmp_path)) is None


def test_resolve_prefers_env_override(tmp_path, monkeypatch):
    override = _write_executable(tmp_path / "override" / "brigade-code-graph")
    managed = _write_executable(tmp_path / "managed" / "brigade-code-graph")
    _write_installed_state(tmp_path / "data", {"brigade-code-graph": managed})
    env = _env(tmp_path, BRIGADE_CODE_GRAPH_BIN=str(override))
    assert component_bins.resolve("brigade-code-graph", env=env) == str(override)


def test_resolve_broken_override_does_not_fall_through(tmp_path, monkeypatch):
    managed = _write_executable(tmp_path / "managed" / "brigade-code-graph")
    _write_installed_state(tmp_path / "data", {"brigade-code-graph": managed})
    monkeypatch.setenv("PATH", str(managed.parent))
    env = _env(tmp_path, BRIGADE_CODE_GRAPH_BIN=str(tmp_path / "nope"))
    assert component_bins.resolve("brigade-code-graph", env=env) is None


def test_resolve_prefers_managed_over_path(tmp_path, monkeypatch):
    managed = _write_executable(tmp_path / "managed" / "brigade-code-graph")
    on_path = _write_executable(tmp_path / "pathdir" / "brigade-code-graph")
    _write_installed_state(tmp_path / "data", {"brigade-code-graph": managed})
    monkeypatch.setenv("PATH", str(tmp_path / "elsewhere"))
    env = _env(tmp_path, PATH=str(on_path.parent))
    assert component_bins.resolve("brigade-code-graph", env=env) == str(managed)


def test_resolve_falls_back_to_supplied_path(tmp_path, monkeypatch):
    on_path = _write_executable(tmp_path / "pathdir" / "brigade-code-graph")
    monkeypatch.setenv("PATH", str(tmp_path / "elsewhere"))
    env = _env(tmp_path, PATH=str(on_path.parent))
    _assert_path_match(component_bins.resolve("brigade-code-graph", env=env), on_path)


def test_resolve_unknown_name_uses_path_only(tmp_path, monkeypatch):
    on_path = _write_executable(tmp_path / "pathdir" / "custom-tool")
    monkeypatch.setenv("PATH", str(tmp_path / "elsewhere"))
    env = _env(tmp_path, PATH=str(on_path.parent))
    _assert_path_match(component_bins.resolve("custom-tool", env=env), on_path)


def test_resolve_override_tilde_uses_supplied_home(tmp_path, monkeypatch):
    override_bin = _write_executable(tmp_path / "supplied-home" / "tools" / "brigade-code-graph")
    set_home(monkeypatch, str(tmp_path / "host-home"))
    env = _env(tmp_path, BRIGADE_CODE_GRAPH_BIN=f"~/tools/{override_bin.name}")
    env["HOME"] = str(tmp_path / "supplied-home")
    env["USERPROFILE"] = str(tmp_path / "supplied-home")
    assert component_bins.resolve("brigade-code-graph", env=env) == str(override_bin)


def test_override_tilde_accepts_the_native_separator(tmp_path, monkeypatch):
    from brigade.work_cmd import verify_engine

    override_bin = _write_executable(tmp_path / "supplied-home" / "tools" / "brigade-verify")
    set_home(monkeypatch, str(tmp_path / "host-home"))
    env = _env(tmp_path, BRIGADE_VERIFY_BIN=os.sep.join(("~", "tools", override_bin.name)))
    env["HOME"] = str(tmp_path / "supplied-home")
    assert component_bins.resolve("brigade-verify", env=env) == str(override_bin)
    assert verify_engine.resolve_engine(env=env) == override_bin


@pytest.mark.parametrize(
    ("separator", "alternate", "value", "expands"),
    [
        ("\\", "/", "~\\engine.exe", True),
        ("\\", "/", "~/engine.exe", True),
        ("/", None, "~/engine.exe", True),
        ("/", None, "~\\engine.exe", False),
    ],
)
def test_expand_home_follows_platform_separators(tmp_path, monkeypatch, separator, alternate, value, expands):
    set_home(monkeypatch, str(tmp_path / "host-home"))
    monkeypatch.setattr(component_bins, "os", SimpleNamespace(sep=separator, altsep=alternate))
    supplied = tmp_path / "supplied-home"
    expanded = component_bins.expand_home(value, {"HOME": str(supplied)})
    assert (expanded == supplied / "engine.exe") is expands


def test_override_with_an_unknown_home_is_invalid(tmp_path, monkeypatch):
    from brigade.work_cmd import verify_engine

    def unknown_home(self):
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.setattr(Path, "expanduser", unknown_home)
    checkout = tmp_path / "checkout"
    planted = _write_executable(checkout / "~no-such-user" / "brigade-verify")
    monkeypatch.chdir(checkout)
    env = _env(tmp_path, BRIGADE_VERIFY_BIN=f"~no-such-user/{planted.name}")
    assert component_bins.resolve("brigade-verify", env=env) is None
    with pytest.raises(verify_engine.VerifyEngineError, match="invalid explicit executable override"):
        verify_engine.resolve_engine(env=env)


def test_resolve_argv_rewrites_engine_head(tmp_path, monkeypatch):
    managed = _write_executable(tmp_path / "managed" / "brigade-evidence")
    _write_installed_state(tmp_path / "data", {"brigade-evidence": managed})
    set_home(monkeypatch, str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "data"))
    assert component_bins.resolve_argv(("brigade-evidence", "doctor", "--json")) == [
        str(managed),
        "doctor",
        "--json",
    ]


def test_resolve_argv_passes_through_absolute_and_unknown(tmp_path):
    absolute = ("/usr/bin/true", "--flag")
    assert component_bins.resolve_argv(absolute) == list(absolute)
    unknown = ("some-tool", "run")
    assert component_bins.resolve_argv(unknown) == list(unknown)


def test_resolve_agent_notify_prefers_env_override(tmp_path, monkeypatch):
    override = _write_executable(tmp_path / "override" / "agent-notify")
    managed = _write_executable(tmp_path / "managed" / "agent-notify")
    _write_installed_state(tmp_path / "data", {"agent-notify": managed})
    env = _env(tmp_path, AGENT_NOTIFY_BIN=str(override))
    assert component_bins.resolve("agent-notify", env=env) == str(override)


def test_resolve_agent_notify_broken_override_does_not_fall_through(tmp_path, monkeypatch):
    managed = _write_executable(tmp_path / "managed" / "agent-notify")
    _write_installed_state(tmp_path / "data", {"agent-notify": managed})
    monkeypatch.setenv("PATH", str(managed.parent))
    env = _env(tmp_path, AGENT_NOTIFY_BIN=str(tmp_path / "nope"))
    assert component_bins.resolve("agent-notify", env=env) is None


def test_resolve_agent_notify_prefers_managed_over_legacy_go_bin(tmp_path, monkeypatch):
    managed = _write_executable(tmp_path / "managed" / "agent-notify")
    _write_executable(tmp_path / "go" / "bin" / "agent-notify")
    _write_installed_state(tmp_path / "data", {"agent-notify": managed})
    monkeypatch.setenv("PATH", str(tmp_path / "elsewhere"))
    env = _env(tmp_path, PATH=str(tmp_path / "empty"))
    assert component_bins.resolve("agent-notify", env=env) == str(managed)


def test_resolve_agent_notify_falls_back_to_legacy_go_bin(tmp_path, monkeypatch):
    legacy = _write_executable(tmp_path / "go" / "bin" / "agent-notify")
    set_home(monkeypatch, str(tmp_path / "host-home"))
    monkeypatch.setenv("PATH", str(tmp_path / "elsewhere"))
    env = _env(tmp_path, PATH=str(tmp_path / "empty"))
    assert component_bins.resolve("agent-notify", env=env) == str(legacy)


def test_resolve_agent_notify_falls_back_to_supplied_path(tmp_path, monkeypatch):
    on_path = _write_executable(tmp_path / "pathdir" / "agent-notify")
    monkeypatch.setenv("PATH", str(tmp_path / "elsewhere"))
    env = _env(tmp_path, PATH=str(on_path.parent))
    _assert_path_match(component_bins.resolve("agent-notify", env=env), on_path)


def test_resolve_argv_rewrites_agent_notify_head(tmp_path, monkeypatch):
    managed = _write_executable(tmp_path / "managed" / "agent-notify")
    _write_installed_state(tmp_path / "data", {"agent-notify": managed})
    set_home(monkeypatch, str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "data"))
    assert component_bins.resolve_argv(("agent-notify", "version", "--json")) == [
        str(managed),
        "version",
        "--json",
    ]


@pytest.mark.parametrize(
    ("legacy", "canonical"),
    [
        ("graphtrail", "brigade-code-graph"),
        ("graphtrail-mcp", "brigade-code-graph-mcp"),
        ("miseledger", "brigade-evidence"),
    ],
)
def test_resolver_ignores_retired_component_sources(tmp_path, legacy, canonical):
    retired_env = f"{legacy.upper().replace('-', '_')}_BIN"
    old = _write_executable(tmp_path / "earlier" / legacy)
    current = _write_executable(tmp_path / "later" / canonical)
    _write_installed_state(tmp_path / "data", {legacy: old})
    for directory in (".cargo", ".local"):
        _write_executable(tmp_path / directory / "bin" / legacy)
    env = _env(tmp_path, PATH=str(old.parent), **{retired_env: str(old)})

    assert component_bins.managed_path(canonical, env=env) is None
    assert component_bins.managed_path(legacy, env=env) is None
    assert not component_bins.has_explicit_override(canonical, env=env)
    assert component_bins.resolve(canonical, env=env) is None

    env["PATH"] += os.pathsep + str(current.parent)
    _assert_path_match(component_bins.resolve(canonical, env=env), current)


@pytest.mark.parametrize("override", ["", "missing"])
def test_argv_refuses_explicit_override_instead_of_executing_path(tmp_path, monkeypatch, override):
    on_path = _write_executable(tmp_path / "path" / "brigade-code-graph")
    monkeypatch.setenv("PATH", str(on_path.parent))
    monkeypatch.setenv("BRIGADE_CODE_GRAPH_BIN", str(tmp_path / override) if override else override)
    with pytest.raises(ValueError, match="override"):
        component_bins.resolve_argv(["brigade-code-graph", "--version"])


def test_nonrenamed_components_keep_empty_overrides_unset(tmp_path, monkeypatch):
    set_home(monkeypatch, str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "data"))
    for name, key in (("agent-notify", "AGENT_NOTIFY_BIN"), ("sessionfind", "SESSIONFIND_BIN")):
        binary = _write_executable(tmp_path / name / name)
        env = _env(tmp_path, PATH=str(binary.parent), **{key: ""})
        _assert_path_match(component_bins.resolve(name, env=env), binary)
        monkeypatch.setenv("PATH", str(binary.parent))
        monkeypatch.setenv(key, "")
        _assert_path_match(component_bins.resolve_argv([name, "version"])[0], binary)


def _write_graph_release(binary: Path, env: dict[str, str], revision: str) -> Path:
    record = component_state.InstalledComponentRecord(
        "a" * 40,
        binary.name,
        binary.stat().st_size,
        localio.file_sha256(binary),
        "https://example.invalid/engine",
        str(binary),
    )
    state = component_state.InstalledState(
        1,
        "0.99.0",
        revision,
        "windows-amd64",
        "2026-01-01T00:00:00Z",
        {"brigade-code-graph": record},
    )
    path = Path(component_paths.installed_state_path(component_paths.data_root(env=env)))
    component_state.write_installed_state(path, state)
    return path


def test_managed_release_follows_engine_revision_and_caches_verified_bytes(tmp_path, monkeypatch):
    binary = _write_executable(tmp_path / "engine")
    env = _env(tmp_path)
    state = _write_graph_release(binary, env, "v0.32.0+" + "a" * 40)
    name = "brigade-code-graph"
    # Blank values supply no override for managed-release attribution.
    env["BRIGADE_CODE_GRAPH_BIN"] = ""
    hashes = []
    real_hash = localio.file_sha256

    def record_hash(path):
        hashes.append(path)
        return real_hash(path)

    monkeypatch.setattr(localio, "file_sha256", record_hash)
    assert component_bins.managed_release(name, str(binary), env=env) == "v0.32.0+" + "a" * 40
    assert component_bins.managed_release(name, str(binary), env=env) == "v0.32.0+" + "a" * 40
    assert hashes == [binary]
    override = {**env, "BRIGADE_CODE_GRAPH_BIN": str(binary)}
    assert component_bins.managed_release(name, str(binary), env=override) is None

    state_mtime = state.stat().st_mtime_ns
    state.write_bytes(state.read_bytes().replace(b"v0.32.0", b"v0.32.1"))
    os.utime(state, ns=(state_mtime, state_mtime + 2_000_000_000))
    assert component_bins.managed_release(name, str(binary), env=env) == "v0.32.1+" + "a" * 40
    assert hashes == [binary, binary]

    binary_mtime = binary.stat().st_mtime_ns
    binary.write_bytes(b"x" * binary.stat().st_size)
    os.utime(binary, ns=(binary_mtime, binary_mtime + 2_000_000_000))
    assert component_bins.managed_release(name, str(binary), env=env) is None
    assert hashes == [binary, binary, binary]


@pytest.mark.parametrize(
    ("revision", "override", "detail"),
    [
        ("v0.32.1", False, "enabled"),
        ("v0.32.0", False, "deferred because the managed engine predates the writer lock fix"),
        ("2026-07-19", False, "deferred because the managed engine release could not be verified"),
        ("v0.32.1", True, "deferred because an executable override is configured"),
    ],
)
def test_windows_doctor_explains_foreground_graph_sync(tmp_path, monkeypatch, capsys, revision, override, detail):
    binary = _write_executable(tmp_path / "engine")
    env = _env(tmp_path)
    _write_graph_release(binary, env, revision)
    if override:
        env["BRIGADE_CODE_GRAPH_BIN"] = str(binary)
    platform = SimpleNamespace(platform="win32")
    monkeypatch.setattr(code_graph_background, "sys", platform)
    monkeypatch.setattr(component_report, "sys", platform)
    rows = component_report.outdated_doctor_checks(env=env)
    assert ("INFO", "Windows foreground graph sync", detail) in rows
    assert doctor._report(rows, full=False) == 0
    assert any(
        "Windows foreground graph sync" in line and line.endswith(detail)
        for line in capsys.readouterr().out.splitlines()
    )


def test_evidence_gitlog_resolves_env_override_and_managed_install(tmp_path, monkeypatch):
    from brigade import evidence_cmd

    env = _env(tmp_path)
    data_home = Path(env["XDG_DATA_HOME"])
    managed = _write_executable(data_home / "brigade" / "bin" / "brigade-evidence-gitlog")
    override = _write_executable(tmp_path / "override" / "brigade-evidence-gitlog")
    _write_installed_state(data_home, {"brigade-evidence-gitlog": managed})

    assert component_bins.resolve("brigade-evidence-gitlog", env=env) == str(managed)
    assert component_bins.resolve(
        "brigade-evidence-gitlog",
        env={**env, "BRIGADE_EVIDENCE_GITLOG_BIN": str(override)},
    ) == str(override)
    assert (
        component_bins.resolve(
            "brigade-evidence-gitlog",
            env={**env, "BRIGADE_EVIDENCE_GITLOG_BIN": ""},
        )
        is None
    )

    set_home(monkeypatch, tmp_path)
    monkeypatch.setenv("XDG_DATA_HOME", str(data_home))
    monkeypatch.setenv("LOCALAPPDATA", str(data_home))
    monkeypatch.setenv("PATH", "")
    monkeypatch.delenv("BRIGADE_EVIDENCE_GITLOG_BIN", raising=False)
    monkeypatch.delenv("BRIGADE_EVIDENCE_BIN", raising=False)
    assert evidence_cmd._evidence_gitlog_bin(None) == str(managed)


def test_verify_engine_prefers_override_then_managed_install_then_path(tmp_path, monkeypatch):
    from brigade.work_cmd import verify_engine

    env = _env(tmp_path)
    data_home = Path(env["XDG_DATA_HOME"])
    managed = _write_executable(data_home / "brigade" / "bin" / "brigade-verify")
    override = _write_executable(tmp_path / "override" / "brigade-verify")
    on_path = _write_executable(tmp_path / "path-bin" / "brigade-verify")
    env["PATH"] = str(on_path.parent)
    monkeypatch.setattr(verify_engine, "_SOURCE_ROOT", tmp_path / "no-source")

    assert verify_engine.resolve_engine(env=env) == on_path
    _write_installed_state(data_home, {"brigade-verify": managed})
    assert component_bins.resolve("brigade-verify", env=env) == str(managed)
    assert verify_engine.resolve_engine(env=env) == managed

    overridden = {**env, "BRIGADE_VERIFY_BIN": str(override)}
    assert component_bins.resolve("brigade-verify", env=overridden) == str(override)
    assert verify_engine.resolve_engine(env=overridden) == override
    for invalid in ("", str(tmp_path / "missing")):
        rejected = {**env, "BRIGADE_VERIFY_BIN": invalid}
        assert component_bins.resolve("brigade-verify", env=rejected) is None
        with pytest.raises(verify_engine.VerifyEngineError, match="invalid explicit executable override"):
            verify_engine.resolve_engine(env=rejected)

    managed.unlink()
    assert verify_engine.resolve_engine(env=env) == on_path

    source = tmp_path / "source"
    name = verify_engine._executable_name()
    release_build = _write_executable(source / "target" / "release" / name)
    debug_build = _write_executable(source / "target" / "debug" / name)
    monkeypatch.setattr(verify_engine, "_SOURCE_ROOT", source)
    _write_executable(managed)
    assert verify_engine.resolve_engine(env=env) == managed
    managed.unlink()
    assert verify_engine.resolve_engine(env=env) == on_path
    on_path.unlink()
    assert verify_engine.resolve_engine(env=env) == debug_build
    debug_build.unlink()
    assert verify_engine.resolve_engine(env=env) == release_build
    release_build.unlink()
    assert verify_engine.resolve_engine(env=env) is None


def test_verify_engine_override_must_be_a_path(tmp_path, monkeypatch):
    from brigade.work_cmd import verify_engine

    env = _env(tmp_path)
    in_home = _write_executable(Path(env["HOME"]) / "engines" / "brigade-verify")
    assert verify_engine.resolve_engine(env={**env, "BRIGADE_VERIFY_BIN": f"~/engines/{in_home.name}"}) == in_home

    # A relative path is fixed before the engine starts inside the verified repository.
    checkout = tmp_path / "checkout"
    local = _write_executable(checkout / "bin" / "brigade-verify")
    monkeypatch.chdir(checkout)
    assert verify_engine.resolve_engine(env={**env, "BRIGADE_VERIFY_BIN": f"bin/{local.name}"}) == local

    # A bare name never selects a file from the working directory or PATH.
    planted = _write_executable(checkout / "brigade-verify")
    bare = {**env, "BRIGADE_VERIFY_BIN": planted.name, "PATH": str(planted.parent)}
    with pytest.raises(verify_engine.VerifyEngineError, match="is not a path"):
        verify_engine.resolve_engine(env=bare)
