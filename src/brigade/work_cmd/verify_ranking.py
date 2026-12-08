"""Rank candidate verification commands from GraphTrail affected-test impact.

``work verify plan`` can propose pytest (or similar) commands scoped to the
tests GraphTrail attributes to changed files, with hop distance and via-symbols
as evidence. The worker still chooses which command to run.

GraphTrail stays a read-only oracle. When the binary or index is missing, this
module degrades to an empty ranking (never raises) so verify planning keeps
working without the engine.
"""

from __future__ import annotations

import configparser
import os
from pathlib import Path
import re
import shlex
import subprocess
import tomllib
from typing import Any, Iterable, Sequence

from .. import bounded_read, component_bins, engine_paths, proc

DEFAULT_AFFECTED_DEPTH = 3
# Soft cap on how many single-file candidate commands we surface.
CANDIDATE_FILE_CAP = 12

_ATTRIBUTION = (
    "tests statically attributed through incoming call edges; a lower bound, "
    "not coverage. Absence here does not mean untested."
)


def degraded_ranking(*, reason: str, changed_files: Sequence[str] | None = None) -> dict[str, Any]:
    """Empty ranking used when GraphTrail cannot enrich verify planning."""
    return {
        "degraded": True,
        "degraded_reason": reason,
        "changed_files": _unique_paths(changed_files),
        "missing_files": [],
        "depth": DEFAULT_AFFECTED_DEPTH,
        "attribution": _ATTRIBUTION,
        "candidates": [],
        "suggested_command": None,
    }


def collect_changed_files(target: Path, files: Sequence[str] | None = None) -> list[str]:
    """Return explicit paths or Git's staged, unstaged and nonignored untracked paths."""
    if files is not None:
        return _unique_paths(files)
    target = target.expanduser().resolve()
    try:
        result = subprocess.run(
            ["git", "--no-optional-locks", "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames"],
            cwd=target,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if result.returncode != 0 or not result.stdout.endswith(b"\0"):
        return []
    # Disabling rename detection emits both paths as separate add/delete entries.
    entries = result.stdout[:-1].split(b"\0")
    if any(len(entry) < 4 or entry[2:3] != b" " for entry in entries):
        return []
    return _unique_paths([entry[3:].decode("utf-8", errors="surrogateescape") for entry in entries])


def confidence_for_hops(min_hops: int) -> dict[str, Any]:
    """Map GraphTrail min_hops to a display confidence band and numeric score.

    Lower hop distance means a shorter static call path from the test to a
    changed symbol, so confidence is higher. This is structural evidence, not
    coverage proof.
    """
    hops = max(0, int(min_hops))
    score = round(max(0.1, 1.0 - (0.2 * hops)), 3)
    if hops <= 1:
        band = "high"
    elif hops <= 3:
        band = "medium"
    else:
        band = "low"
    return {"score": score, "band": band, "min_hops": hops}


def rank_verification_candidates(
    target: Path,
    *,
    files: Sequence[str] | None = None,
    depth: int = DEFAULT_AFFECTED_DEPTH,
    affected_runner: Any | None = None,
) -> dict[str, Any]:
    """Rank verification command candidates from GraphTrail ``affected``.

    Degrades to an empty ranking when GraphTrail is unavailable or when there
    are no changed files to attribute. Never raises.
    """
    target = target.expanduser().resolve()
    changed = collect_changed_files(target, files)
    binary = component_bins.resolve("brigade-code-graph")
    if binary is None:
        return degraded_ranking(reason="graphtrail binary not found", changed_files=changed)
    try:
        db_path = engine_paths.code_graph_db(target).path
    except ValueError as exc:
        return degraded_ranking(reason=str(exc), changed_files=changed)
    if not db_path.is_file():
        return degraded_ranking(reason="graphtrail index not found", changed_files=changed)
    if not changed:
        # Oracle is available but nothing changed — not degraded.
        return {
            "degraded": False,
            "changed_files": [],
            "missing_files": [],
            "depth": depth,
            "attribution": _ATTRIBUTION,
            "candidates": [],
            "suggested_command": None,
            "note": "no changed files to attribute",
        }

    runner = affected_runner or _run_graphtrail_affected
    report = runner(target, binary, db_path, changed, depth)
    if not isinstance(report, dict):
        return degraded_ranking(reason="graphtrail affected returned no usable report", changed_files=changed)

    return _ranking_from_affected_report(target, report, depth=depth)


def _ranking_from_affected_report(target: Path, report: dict[str, Any], *, depth: int) -> dict[str, Any]:
    changed_files = _unique_paths(report.get("changed_files"))
    missing_files = _unique_paths(report.get("missing_files"))
    attribution = report.get("attribution")
    if not isinstance(attribution, str) or not attribution.strip():
        attribution = _ATTRIBUTION
    report_depth = report.get("depth")
    if isinstance(report_depth, int) and report_depth > 0:
        depth = report_depth

    affected_tests = report.get("affected_tests")
    if not isinstance(affected_tests, list):
        affected_tests = []

    candidate_prefix = _candidate_command_prefix(target)
    combined_prefix = _verification_command_prefix(target)
    by_path: dict[str, dict[str, Any]] = {}
    for row in affected_tests:
        if not isinstance(row, dict):
            continue
        path = row.get("file_path") or row.get("path")
        if not isinstance(path, str) or not path or "\0" in path:
            continue
        min_hops_raw = row.get("min_hops")
        try:
            min_hops = int(min_hops_raw) if min_hops_raw is not None else 0
        except (TypeError, ValueError):
            min_hops = 0
        via = _unique_strings(row.get("via"))
        confidence = confidence_for_hops(min_hops)
        command = f"{candidate_prefix} {_quote_test_path(path)}" if candidate_prefix else path
        candidate = {
            "command": command,
            "test_path": path,
            "confidence": confidence,
            "evidence": {
                "file_path": path,
                "min_hops": min_hops,
                "via": via,
                "source": "graphtrail.affected",
            },
        }
        existing = by_path.get(path)
        if existing is None or _candidate_rank_key(candidate) < _candidate_rank_key(existing):
            by_path[path] = candidate

    candidates = sorted(by_path.values(), key=_candidate_rank_key)
    if len(candidates) > CANDIDATE_FILE_CAP:
        candidates = candidates[:CANDIDATE_FILE_CAP]

    if candidates and candidate_prefix is None:
        # Keep Go commands on individual candidates. A combined suggestion would
        # also become a default planned command.
        go_commands = _go_package_commands(target, (item["test_path"] for item in candidates))
        for candidate in candidates:
            path = candidate["test_path"]
            if path in go_commands:
                candidate["command"] = go_commands[path]

    suggested_command = None
    if candidates and combined_prefix:
        # Prefer a single combined command covering the highest-confidence tests.
        joined = " ".join(_quote_test_path(item["test_path"]) for item in candidates)
        suggested_command = f"{combined_prefix} {joined}"

    return {
        "degraded": False,
        "changed_files": changed_files,
        "missing_files": missing_files,
        "depth": depth,
        "attribution": attribution.strip(),
        "candidates": candidates,
        "suggested_command": suggested_command,
        "truncated": bool(report.get("truncated")),
    }


def _candidate_rank_key(item: dict[str, Any]) -> tuple[float, int, str]:
    confidence = item.get("confidence") or {}
    return (
        -float(confidence.get("score", 0.0)),
        int(confidence.get("min_hops", 0)),
        str(item.get("test_path") or ""),
    )


def _quote_test_path(path: str) -> str:
    if path.startswith("-"):
        path = f"./{path}"
    quoted = shlex.quote(path)
    if os.name == "nt" and quoted != path:
        # Windows verify parsing removes one outer quote pair without POSIX escapes.
        return f'"{path}"'
    return quoted


# Filename constraints recognized by Go's go/build package (knownOS and knownArch).
_GO_PLATFORM_SUFFIXES = frozenset(
    "aix android darwin dragonfly freebsd hurd illumos ios js linux nacl netbsd openbsd plan9 solaris wasip1 windows zos "
    "386 amd64 amd64p32 arm armbe arm64 arm64be loong64 mips mipsle mips64 mips64le mips64p32 mips64p32le "
    "ppc ppc64 ppc64le riscv riscv64 s390 s390x sparc sparc64 wasm".split()
)


def _go_test_has_unconditional_header(file: Path) -> bool:
    stem = file.name.partition(".")[0].removesuffix("_test")
    if "_" in stem and stem.rsplit("_", 1)[1] in _GO_PLATFORM_SUFFIXES:
        return False
    # Conservatively decline any build marker, even in a comment or string. Go
    # trims Unicode whitespace before "+build", so match the literal anywhere.
    # Files over the inspection budget keep their original path suggestion.
    source = bounded_read.read_regular_file(file, max_bytes=64 * 1024, no_follow=True, require_stable=True).data
    return source is not None and re.search(rb"//go:build|\+build", source) is None


def _go_package_commands(target: Path, candidates: Iterable[str]) -> dict[str, str]:
    """Return package selectors only for test paths in the target's root module."""
    commands: dict[str, str] = {}
    try:
        module = target / "go.mod"
        if not module.is_file() or module.is_symlink():
            return {}
        for directory in (target, *target.parents):
            workspace = directory / "go.work"
            if workspace.exists() or workspace.is_symlink():
                return {}
        for path in candidates:
            parts = path.split("/")
            if not path.endswith("_test.go") or any(
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", part) or part.endswith(".") or "..." in part
                for part in parts
            ):
                return {}
            if {"vendor", "testdata"}.intersection(parts[:-1]):
                return {}
            file = target.joinpath(*parts)
            if file.resolve(strict=True) != file or not file.is_file() or not _go_test_has_unconditional_header(file):
                return {}
            for directory in file.relative_to(target).parents:
                if directory == Path("."):
                    break
                nested_module = target / directory / "go.mod"
                if nested_module.exists() or nested_module.is_symlink():
                    return {}
            package = f"./{'/'.join(parts[:-1])}" if len(parts) > 1 else "."
            commands[path] = f"go test {_quote_test_path(package)}"
    except (OSError, RuntimeError):
        # A stale index or unreadable path cannot establish module membership.
        return {}
    return commands


def _verification_command_prefix(target: Path) -> str | None:
    """Return a pytest prefix to which the ranked file selectors are appended.

    Return ``None`` outside a recognized Python layout. For npm projects, list
    candidates individually because test scripts vary in how they handle file
    arguments.
    """
    if _has_pytest_evidence(target):
        if (target / "src").is_dir():
            return "PYTHONPATH=src python3 -m pytest -q"
        return "python3 -m pytest -q"
    # No Python project marker: do not guess a runner. The caller then asks for a command.
    return None


def _has_pytest_evidence(target: Path) -> bool:
    if any((target / path).is_file() for path in ("pytest.ini", "conftest.py", "tests/conftest.py")):
        return True
    if _config_has_section(target / "setup.cfg", "tool:pytest"):
        return True
    if _config_has_section(target / "tox.ini", "pytest"):
        return True

    try:
        requirements = (target / "requirements-dev.txt").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        requirements = ""
    if _dependencies_include_pytest(requirements.splitlines()):
        return True

    pyproject = target / "pyproject.toml"
    if not pyproject.is_file():
        return False
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return False
    tool = data.get("tool")
    if isinstance(tool, dict) and "pytest" in tool:
        return True
    dependency_groups: list[object] = []
    project = data.get("project")
    if isinstance(project, dict):
        dependency_groups.append(project.get("dependencies"))
        dependency_groups.extend(_table_values(project.get("optional-dependencies")))
    dependency_groups.extend(_table_values(data.get("dependency-groups")))
    if isinstance(tool, dict):
        poetry = tool.get("poetry")
        if isinstance(poetry, dict):
            dependency_groups.append(poetry.get("dependencies"))
            # Poetry before 1.2 declares test tools here instead of in groups.
            dependency_groups.append(poetry.get("dev-dependencies"))
            for group in _table_values(poetry.get("group")):
                if isinstance(group, dict):
                    dependency_groups.append(group.get("dependencies"))
        pdm = tool.get("pdm")
        if isinstance(pdm, dict):
            dependency_groups.extend(_table_values(pdm.get("dev-dependencies")))
    return any(_dependencies_include_pytest(group) for group in dependency_groups)


def _table_values(value: object) -> list[object]:
    return list(value.values()) if isinstance(value, dict) else []


def _config_has_section(path: Path, section: str) -> bool:
    if not path.is_file():
        return False
    parser = configparser.ConfigParser()
    try:
        parser.read(path, encoding="utf-8")
    except (configparser.Error, OSError, UnicodeDecodeError):
        return False
    return parser.has_section(section)


def _dependencies_include_pytest(value: object) -> bool:
    if isinstance(value, dict):
        return any(isinstance(name, str) and name.casefold() == "pytest" for name in value)
    if not isinstance(value, list):
        return False
    return any(
        isinstance(item, str) and re.match(r"^pytest(?:\s|\[|[<>=!~;@]|$)", item.strip(), re.IGNORECASE)
        for item in value
    )


def _candidate_command_prefix(target: Path) -> str | None:
    """Return an executable prefix for each ranked candidate command."""
    combined = _verification_command_prefix(target)
    if combined is not None:
        return combined
    if (target / "package.json").is_file():
        return "npm test --"
    return None


def _run_graphtrail_affected(
    target: Path,
    binary: str,
    db_path: Path,
    files: Sequence[str],
    depth: int,
) -> dict[str, Any] | None:
    argv = [binary, "--db", str(db_path), "affected", "--depth", str(depth), "--json", "--", *files]
    result = proc.run(argv, timeout=15.0, cwd=target)
    if result.code != 0:
        return None
    data = result.json()
    if isinstance(data, dict):
        return data
    return None


def _unique_paths(value: object) -> list[str]:
    paths = [value] if isinstance(value, str) else value
    if not isinstance(paths, Sequence):
        return []
    return list(
        dict.fromkeys(
            path.replace("\\", "/") if os.name == "nt" else path
            for path in paths
            if isinstance(path, str) and path and "\0" not in path
        )
    )


def _unique_strings(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        values: Sequence[object] = [value]
    elif isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        values = value
    else:
        return []
    result: list[str] = []
    seen: set[str] = set()
    for item in values:
        text = str(item).strip().replace("\\", "/")
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result
