"""Checks that replace prose in the repository's own agent instruction files.

Each rule here used to be a sentence in AGENTS.md. A check fails with the fix,
so the sentence no longer needs to sit in every agent's context window.
"""

from __future__ import annotations

import re
import subprocess
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent

# Instruction files an agent developing this repository loads. Shipped templates
# and fixtures under src/brigade are product output with their own snapshot tests.
INSTRUCTION_FILES = (
    "AGENTS.md",
    "engines/code-graph/AGENTS.md",
    "engines/evidence-ledger/AGENTS.md",
    "engines/evidence-ledger/CLAUDE.md",
)

# Byte ceilings. Lower one when a file shrinks; raising one needs a reason in
# the pull request, because every byte here is loaded into every session.
INSTRUCTION_BUDGET_BYTES = {
    "AGENTS.md": 2600,
    "engines/code-graph/AGENTS.md": 2400,
    "engines/evidence-ledger/AGENTS.md": 1600,
    "engines/evidence-ledger/CLAUDE.md": 200,
}

_LINK = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")
_CODE = re.compile(r"`([^`\n]+)`")
_PATHLIKE = re.compile(
    r"^\.?/?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.*<>-]+)+/?$|^[A-Za-z0-9_-]+\.(?:md|py|toml|json|yml|rs|go)$"
)


def _tracked_instruction_files() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "*AGENTS.md", "*CLAUDE.md", "*GEMINI.md", "*.mdc", ".cursorrules"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    return sorted(path for path in out if not path.startswith(("src/brigade/", "tests/")))


def test_instruction_file_list_is_complete() -> None:
    """A new instruction file must join INSTRUCTION_FILES so the checks below see it."""
    assert _tracked_instruction_files() == sorted(INSTRUCTION_FILES)


@pytest.mark.parametrize("name", INSTRUCTION_FILES)
def test_instruction_file_stays_within_budget(name: str) -> None:
    size = (REPO / name).stat().st_size
    budget = INSTRUCTION_BUDGET_BYTES[name]
    assert size <= budget, (
        f"{name} is {size} bytes, budget {budget}. Move rules a tool can check into a test or lint, "
        "and delete sentences that restate code, config, or CI."
    )


def _referenced_paths(text: str) -> set[str]:
    refs = {match for match in _LINK.findall(text) if "://" not in match}
    for token in _CODE.findall(text):
        token = token.strip()
        if _PATHLIKE.match(token) and not token.startswith(("http", "-")):
            refs.add(token)
    return refs


_MODULE_PATH = re.compile(r"^[a-z0-9-]+\.(?:org|com|io|dev|net)/")


def _ignored(ref: str) -> bool:
    return subprocess.run(["git", "check-ignore", "-q", "--no-index", ref], cwd=REPO).returncode == 0


def _exists(base: Path, ref: str) -> bool:
    ref = ref.removeprefix("./")
    if _MODULE_PATH.match(ref):
        return True
    if "<" in ref or "*" in ref:
        ref = ref.split("<", 1)[0].split("*", 1)[0].rsplit("/", 1)[0]
    roots = (base, base / "src", REPO)
    return any((root / ref).exists() for root in roots) or _ignored(ref)


@pytest.mark.parametrize("name", INSTRUCTION_FILES)
def test_instruction_file_paths_resolve(name: str) -> None:
    """Stale paths in instructions send agents to files that no longer exist."""
    path = REPO / name
    missing = sorted(
        ref for ref in _referenced_paths(path.read_text(encoding="utf-8")) if not _exists(path.parent, ref)
    )
    assert not missing, f"{name} names paths that do not exist: {missing}"


def test_package_has_no_runtime_dependencies() -> None:
    """Brigade ships with zero runtime dependencies (CONTRIBUTING.md scope gates)."""
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["dependencies"] == [], (
        "Adding a runtime dependency needs an approved issue or discussion first (CONTRIBUTING.md). "
        "Put optional integrations under [project.optional-dependencies]."
    )


_NETWORK_CRATES = {"ureq", "reqwest", "hyper", "isahc", "curl", "surf", "attohttpc", "tokio"}


def test_code_graph_default_build_makes_no_network_calls() -> None:
    """Network integrations stay behind an optional cargo feature (see `codesearch`)."""
    cargo = tomllib.loads((REPO / "engines/code-graph/Cargo.toml").read_text(encoding="utf-8"))
    tables = [cargo.get("dependencies", {})]
    tables += [target.get("dependencies", {}) for target in cargo.get("target", {}).values()]
    always_on = {
        name
        for table in tables
        for name, spec in table.items()
        if not (isinstance(spec, dict) and spec.get("optional"))
    }
    assert not always_on & _NETWORK_CRATES, f"network crates must be optional: {sorted(always_on & _NETWORK_CRATES)}"
    features = cargo.get("features", {})
    enabled: set[str] = set()
    pending = list(features.get("default", []))
    while pending:
        feature = pending.pop()
        if feature in enabled:
            continue
        enabled.add(feature)
        pending.extend(features.get(feature, []))
    pulled = {item.removeprefix("dep:") for item in enabled} & _NETWORK_CRATES
    assert not pulled, f"default features enable network crates: {sorted(pulled)}; put them behind an opt-in feature"
