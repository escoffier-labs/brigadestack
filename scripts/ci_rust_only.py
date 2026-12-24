#!/usr/bin/env python3
"""Conservatively classify a pull request as changing only standalone Rust crates.

Only a pull request's synthetic test merge is eligible for the fast Rust-only
path. Every other event runs full CI. The classifier is stdlib-only so CI can
run it under ``python3 -I -S`` and never loads proposal-owned Python.
"""

import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess


STANDALONE_WORKSPACE_CRATES = frozenset(
    {
        "brigade",
        "work",
        "memory",
        "evidence",
        "fleet-client",
        "brigade-guard",
    }
)
STANDALONE_RUST_CRATES = STANDALONE_WORKSPACE_CRATES | frozenset({"code-graph"})
NON_PR_EVENTS = frozenset({"push", "merge_group", "workflow_dispatch"})

# Documentation/changelog companions mirror scripts/ci_docs_only.py exactly.
ROOT_DOCS = {
    "README.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "GOVERNANCE.md",
    "ROADMAP.md",
    "QUICKSTART.md",
    "RELEASE.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
}
# SVG can contain executable content. Only raster images are documentation here.
DOC_SUFFIXES = {".md", ".png", ".jpg", ".jpeg", ".gif", ".webp"}
POLICY_NAMES = {"AGENTS.md", "CLAUDE.md", "SKILL.md"}
RUST_EXCLUDED_BASENAMES = frozenset(
    {
        "AGENTS.md",
        "CLAUDE.md",
        "SKILL.md",
        "GEMINI.md",
        ".cursorrules",
        "conftest.py",
        "station.json",
        "Cargo.toml",
        "Cargo.lock",
    }
)
# Files inside standalone Rust crate trees that are pinned by Python contract
# tests (test_frozen_engine_identifiers.py, test_guard_native_pin_and_bench.py).
RUST_EXCLUDED_PATHS = frozenset(
    {
        "engines/code-graph/src/query/graph.rs",
        "engines/brigade-guard/src/main.rs",
        "engines/brigade-guard/README.md",
    }
)

RUST_MODES = {b"000000", b"100644", b"100755"}
DOC_MODES = {b"000000", b"100644"}
ALLOWED_STATUSES = {b"A", b"D", b"M"}

SHA = re.compile(r"[0-9a-f]{40}")

SAFE_REASONS = {
    "missing-or-invalid-commit",
    "checkout-head-mismatch",
    "not-the-pull-request-test-merge",
    "unsupported-event",
    "invalid-path-encoding",
    "invalid-path-character",
    "empty-or-unreadable-diff",
    "malformed-diff",
    "unsafe-file-mode",
    "unsupported-change-status",
    "invalid-event-or-path",
}


def git(*args: str) -> bytes:
    return subprocess.run(
        ["git", "--no-replace-objects", *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60
    ).stdout


def commit_sha(value: object) -> str:
    if not isinstance(value, str) or not SHA.fullmatch(value) or value == "0" * 40:
        raise ValueError("missing-or-invalid-commit")
    return value


def ensure_commit(sha: str) -> None:
    try:
        git("cat-file", "-e", f"{sha}^{{commit}}")
    except subprocess.CalledProcessError:
        # Only a validated object id reaches fetch, never an event-supplied ref
        # or shell expression. No history walk or unbounded deepening loop.
        git("fetch", "--no-tags", "--no-recurse-submodules", "--depth=1", "origin", sha)
        git("cat-file", "-e", f"{sha}^{{commit}}")


def documentation_path(path: bytes) -> bool:
    name = path.decode("utf-8")
    if name in ROOT_DOCS:
        return True
    parts = PurePosixPath(name).parts
    # A changelog fragment is inert prose that every PR must add, so it must not
    # turn a Rust-only PR into a full CI run. Exactly one level, no dotfiles.
    if len(parts) == 2 and parts[0] == "changelog.d" and parts[1].endswith(".md") and not parts[1].startswith("."):
        return True
    return (
        len(parts) > 1
        and parts[0] == "docs"
        and all(not part.startswith(".") for part in parts)
        and parts[-1] not in POLICY_NAMES
        and PurePosixPath(name).suffix in DOC_SUFFIXES
    )


def _has_unsafe_path_char(name: str) -> bool:
    return "\\" in name or any(ord(ch) < 32 or ord(ch) == 127 for ch in name)


def standalone_rust_crate(path: bytes) -> str | None:
    name = path.decode("utf-8")
    if name in RUST_EXCLUDED_PATHS:
        return None
    parts = PurePosixPath(name).parts
    if not (
        len(parts) >= 3
        and parts[0] == "engines"
        and parts[1] in STANDALONE_RUST_CRATES
        and all(part not in {"", ".", ".."} for part in parts)
    ):
        return None
    if ".cargo" in parts:
        return None
    basename = parts[-1]
    if basename in RUST_EXCLUDED_BASENAMES or basename.endswith(".mdc"):
        return None
    return parts[1]


def standalone_rust_path(path: bytes) -> bool:
    return standalone_rust_crate(path) is not None


def classify() -> tuple[bool, bool, str, bool, bool]:
    try:
        event_name = os.environ.get("GITHUB_EVENT_NAME", "")
        if event_name in NON_PR_EVENTS:
            return False, False, "event-not-pull-request", False, False
        if event_name != "pull_request":
            raise ValueError("unsupported-event")

        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        head = commit_sha(os.environ["GITHUB_SHA"])
        if git("rev-parse", "HEAD").decode().strip() != head:
            raise ValueError("checkout-head-mismatch")
        pr_head = commit_sha(event["pull_request"]["head"]["sha"])
        # checkout fetch-depth: 2 supplies both parents of the test merge.
        parents = git("show", "-s", "--format=%P", head).decode().split()
        if len(parents) != 2 or parents[1] != pr_head:
            raise ValueError("not-the-pull-request-test-merge")
        base = commit_sha(parents[0])

        ensure_commit(base)
        ensure_commit(head)
        # Disabling rename detection exposes both old and new paths as D/A.
        # Raw NUL records retain whitespace and file modes, including deletions
        # of symlinks/executables. No path is passed back to a Git command.
        raw = git(
            "diff",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            base,
            head,
            "--",
        )
        if not raw or not raw.endswith(b"\0"):
            raise ValueError("empty-or-unreadable-diff")
        records = raw[:-1].split(b"\0")
        if len(records) % 2:
            raise ValueError("malformed-diff")

        rust_workspace = False
        code_graph = False
        for header, path in zip(records[::2], records[1::2], strict=True):
            match = re.fullmatch(rb":([0-7]{6}) ([0-7]{6}) [0-9a-f]{40} [0-9a-f]{40} ([A-Z])", header)
            if not match or not path:
                raise ValueError("malformed-diff")
            try:
                decoded = path.decode("utf-8")
            except UnicodeDecodeError as error:
                raise ValueError("invalid-path-encoding") from error
            if _has_unsafe_path_char(decoded):
                raise ValueError("invalid-path-character")
            crate = standalone_rust_crate(path)
            is_rust = crate is not None
            is_doc = documentation_path(path)
            old_mode, new_mode, status = match.groups()
            if not is_rust and not is_doc:
                return False, False, "non-standalone-rust-change", False, False
            if status not in ALLOWED_STATUSES:
                raise ValueError("unsupported-change-status")
            modes = {old_mode, new_mode}
            if is_rust:
                if modes - RUST_MODES:
                    raise ValueError("unsafe-file-mode")
                if crate == "code-graph":
                    code_graph = True
                else:
                    rust_workspace = True
            if is_doc and modes - DOC_MODES:
                raise ValueError("unsafe-file-mode")
        if not (rust_workspace or code_graph):
            return False, False, "no-standalone-rust-change", False, False
        return True, False, "standalone-rust-only", rust_workspace, code_graph
    except ValueError as error:
        # Reasons are fixed strings, never untrusted paths/metadata in output.
        reason = str(error) if str(error) in SAFE_REASONS else "invalid-event-or-path"
        return False, True, reason, False, False
    except (KeyError, TypeError, OSError, subprocess.SubprocessError):
        return False, True, "unavailable-event-or-git-diff", False, False


def main() -> None:
    rust_only, uncertain, reason, rust_workspace, code_graph = classify()
    output = (
        f"rust_only={str(rust_only).lower()}\n"
        f"uncertain={str(uncertain).lower()}\n"
        f"reason={reason}\n"
        f"rust_workspace={str(rust_workspace).lower()}\n"
        f"code_graph={str(code_graph).lower()}\n"
    )
    print(output, end="")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        stream.write(output)


if __name__ == "__main__":
    main()
