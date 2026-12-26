"""Resolve executables for the native components ``brigade setup`` manages.

Every consumer of a managed engine (code graph, evidence, sessionfind, verify) goes
through :func:`resolve` so one resolution order applies everywhere:

1. an explicit env override (``BRIGADE_CODE_GRAPH_BIN``, ``BRIGADE_EVIDENCE_BIN``,
   ...);
2. the managed install recorded in ``installed.json`` under the user data root;
3. the canonical executable on ``PATH`` (or the unchanged tool name for other tools);
4. the standalone location for agent-notify and sessionfind.

Config generators use the same resolver so emitted configs (Cursor MCP
servers, station wiring) carry the managed absolute path instead of a bare
name that depends on the spawning environment's PATH.
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from . import component_manifest, component_paths, component_state, localio

# Engine name -> env var override honored before any other resolution step.
ENV_OVERRIDES = {
    "agent-notify": "AGENT_NOTIFY_BIN",
    "brigade-code-graph": "BRIGADE_CODE_GRAPH_BIN",
    "brigade-code-graph-mcp": "BRIGADE_CODE_GRAPH_MCP_BIN",
    "brigade-evidence": "BRIGADE_EVIDENCE_BIN",
    "brigade-evidence-gitlog": "BRIGADE_EVIDENCE_GITLOG_BIN",
    "brigade-verify": "BRIGADE_VERIFY_BIN",
    "sessionfind": "SESSIONFIND_BIN",
}

_ENGINE_COMMANDS = frozenset(
    {"brigade-code-graph", "brigade-code-graph-mcp", "brigade-evidence", "brigade-evidence-gitlog", "brigade-verify"}
)

# Pre-consolidation install locations for components whose names stayed the same.
_STANDALONE_RELATIVE = {
    "agent-notify": Path("go") / "bin" / "agent-notify",
    "sessionfind": Path(".local") / "bin" / "sessionfind",
}


def _is_executable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def expand_home(value: str, environment: Mapping[str, str]) -> Path | None:
    """Expand a leading ``~`` against the supplied environment's HOME.

    None means the home is unknown. The literal ``~user`` path must not be used
    instead: it is relative, so the current directory could supply it.
    """
    home = environment.get("HOME")
    if home:
        if value == "~":
            return Path(home)
        # Windows also accepts a backslash; on POSIX it is an ordinary filename character.
        if value.startswith(tuple(f"~{separator}" for separator in (os.sep, os.altsep) if separator)):
            return Path(home) / value[2:]
    try:
        return Path(value).expanduser()
    except RuntimeError:
        return None


def _managed_record(
    name: str, state_path: Path
) -> tuple[component_state.InstalledState, component_state.InstalledComponentRecord] | None:
    if name not in component_manifest.KNOWN_COMPONENT_IDS:
        return None
    state = component_state.load_installed_state(state_path)
    if state is None:
        return None
    record = state.components.get(name)
    return (state, record) if record is not None else None


def managed_path(name: str, *, env: Mapping[str, str] | None = None) -> str | None:
    """Return the installed.json executable for ``name`` when present on disk."""
    try:
        state_path = _installed_state_path(env)
    except ValueError:
        return None
    entry = _managed_record(name, state_path)
    if entry is None:
        return None
    _, record = entry
    executable = Path(record.executable)
    return str(executable) if _is_executable(executable) else None


def _override(name: str, environment: Mapping[str, str]) -> str | None:
    key = ENV_OVERRIDES.get(name)
    value = environment.get(key) if key is not None else None
    # These engines treat an explicitly empty override as invalid.
    return value if value or name in _ENGINE_COMMANDS else None


def has_explicit_override(name: str, *, env: Mapping[str, str] | None = None) -> bool:
    environment = os.environ if env is None else env
    return bool((_override(name, environment) or "").strip())


def _installed_state_path(env: Mapping[str, str] | None) -> Path:
    return Path(component_paths.installed_state_path(component_paths.data_root(env=env)))


def _file_identity(path: Path) -> tuple[int, int, int, int, int]:
    stat = path.stat()
    return stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_dev, stat.st_ino


# Release installation manifests use the release tag and optional full Git SHA.
_RELEASE_REVISION = re.compile(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:\+[0-9a-f]{40})?")


@lru_cache(maxsize=32)
def _verified_managed_release(
    name: str,
    binary: Path,
    binary_identity: tuple[int, ...],
    state_path: Path,
    state_identity: tuple[int, ...],
) -> str:
    entry = _managed_record(name, state_path)
    if entry is None:
        raise ValueError("no managed component record")
    state, record = entry
    if not _RELEASE_REVISION.fullmatch(state.manifest_revision):
        raise ValueError("not a release manifest revision")
    if binary != Path(record.executable) or binary_identity[0] != record.byte_size:
        raise ValueError("binary does not match the managed component record")
    if localio.file_sha256(binary) != record.sha256:
        raise ValueError("binary digest does not match the managed component record")
    if _file_identity(binary) != binary_identity or _file_identity(state_path) != state_identity:
        raise ValueError("managed component changed during verification")
    return state.manifest_revision


def managed_release(name: str, binary: str, *, env: Mapping[str, str] | None = None) -> str | None:
    """Return the recorded release only for a matching managed executable."""
    if has_explicit_override(name, env=env):
        return None
    executable = Path(binary)
    if not executable.is_absolute():
        return None
    try:
        state_path = _installed_state_path(env)
        if not _is_executable(executable):
            return None
        return _verified_managed_release(
            name, executable, _file_identity(executable), state_path, _file_identity(state_path)
        )
    except (OSError, ValueError, RecursionError):
        return None


def resolve(name: str, *, env: Mapping[str, str] | None = None) -> str | None:
    """Resolve ``name`` to an executable path, or None when nowhere to be found."""
    environment = env if env is not None else os.environ
    search_path = environment.get("PATH")
    override = _override(name, environment)
    if override is not None:
        if not override.strip():
            return None
        candidate = expand_home(override, environment)
        if candidate is None:
            return None
        if _is_executable(candidate):
            return str(candidate)
        return shutil.which(override, path=search_path)
    managed = managed_path(name, env=env)
    if managed:
        return managed
    found = shutil.which(name, path=search_path)
    if found:
        return found
    relative = _STANDALONE_RELATIVE.get(name)
    if relative is not None:
        home = environment.get("HOME")
        candidate = (Path(home) if home else Path.home()) / relative
        if os.name == "nt":
            candidate = candidate.with_suffix(".exe")
        if _is_executable(candidate):
            return str(candidate)
    return None


def resolve_argv(argv: tuple[str, ...] | list[str]) -> list[str]:
    """Return argv with a managed engine name in position 0 resolved to a path.

    Unknown or already-absolute commands pass through unchanged. Invalid explicit
    overrides raise ValueError so callers cannot silently fall back to PATH.
    """
    if not argv:
        return list(argv)
    head = argv[0]
    if head in ENV_OVERRIDES and not Path(head).is_absolute():
        resolved = resolve(head)
        if resolved:
            return [resolved, *argv[1:]]
        if _override(head, os.environ) is not None:
            raise ValueError(f"invalid explicit executable override for {head!r}")
    return list(argv)


def canonical_command(command: str | None) -> str | None:
    """Project bare engine commands to a resolved engine path, preserving anything unresolved.

    When Brigade cannot resolve the engine, the original command is kept: the
    server may find it through its own PATH, and a bare canonical name could
    point at nothing there.
    """
    if command is not None and command in _ENGINE_COMMANDS:
        return resolve_argv([command])[0]
    return command
