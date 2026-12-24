"""Trusted observer for the Independent re-run workflow.

This file holds the decision glue, the summary text and the observation path. It
runs from the default branch and never imports anything from the pull request
head. The parent process holds the read-only API token and reads the pull
request, the head and the tree. The claimed check runs only inside Bubblewrap
with a fresh network, process and mount namespace, a read-only checkout without
repository metadata, a scratch area and an empty environment. The parent starts
Bubblewrap with a minimal environment too, because its init process keeps the one
it was started with.

The claimed command must be one of a small set of literal forms (see
``_plan_command``). The observer never uses a shell and never runs an argv it did
not rebuild from those forms. A claim outside them is declined, not run.

The summary uses only the public names below. It never carries raw rejected
input, logs or arbitrary description text: every value is either a fixed phrase,
a digest, a number, or text that the bounded claim reader already accepted, and
that text is escaped and cut to a fixed length.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from functools import partial
from typing import Any
from pathlib import Path

# Tests import this file as a module; direct runs need the repository on the path.
if __package__ in (None, ""):
    _ROOT = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(_ROOT), str(_ROOT / "src")]

from brigade.work_cmd import rerun_claim_compare as _cmp
from scripts import ci_rerun_claim as _claim

# Vendored frozen copy of `pytest_outcomes` from
# `src/brigade/work_cmd/verify_receipt_details.py` at 016283db. Main retired
# the Python verify stdout parser in #3669 (the Rust engine owns it now), but
# this trusted observer must keep parsing the exact summary-line shape it was
# reviewed with, so the copy lives here instead of tracking the verify parser.
_OUTCOMES = ("passed", "failed", "errors", "skipped", "xfailed", "xpassed", "deselected")
# Outcomes that mean a test was actually run or reported, as opposed to left out.
_RAN = ("passed", "failed", "errors", "skipped", "xfailed", "xpassed")
_LABEL = r"passed|failed|errors?|skipped|xfailed|xpassed|deselected|warnings?|rerun|subtests (?:passed|failed|skipped|xfailed|xpassed)"
_ITEM = rf"\d+ (?:{_LABEL})"
_DURATION = r" in \d+(?:\.\d+)?s(?: \([^)]*\))?"
# pytest's terminal summary line, with or without the ``===`` rule that -q drops.
_SUMMARY = re.compile(rf"^(?:=+ )?(?P<body>{_ITEM}(?:, {_ITEM})*){_DURATION}(?: =+)?$")
_NO_TESTS = re.compile(rf"^(?:=+ )?no tests ran{_DURATION}(?: =+)?$")
# The full gate prints one combined line for all shards (scripts/verify_parallel.py).
_AGGREGATE = re.compile(rf"^Aggregate: (?P<body>{_ITEM}(?:, {_ITEM})*)$")
_COUNT = re.compile(rf"(?P<count>\d+) (?P<name>{_LABEL})")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def pytest_outcomes(stdout: str) -> dict[str, int | bool] | None:
    """Parse pytest's terminal summary line from complete captured stdout.

    Only a line shaped like the summary counts, read from the end of the
    output. Other tools print similar phrases ("Found 3 errors in 2 files"),
    and a test may print "no tests ran" itself.
    """
    for raw in reversed(stdout.splitlines()):
        # pytest colors the summary when asked to, even when its output is captured.
        line = _ANSI.sub("", raw).strip()
        if _NO_TESTS.match(line):
            return {**dict.fromkeys(_OUTCOMES, 0), "no_tests_ran": True}
        match = _SUMMARY.match(line) or _AGGREGATE.match(line)
        if match is None:
            continue
        counts = dict.fromkeys(_OUTCOMES, 0)
        for item in _COUNT.finditer(match.group("body")):
            name = item.group("name")
            if name == "error":
                name = "errors"
            elif name == "subtests failed":
                name = "failed"
            if name in counts:
                counts[name] += int(item.group("count"))
        return {**counts, "no_tests_ran": sum(counts[name] for name in _RAN) == 0}
    return None

WORKFLOW_NAME = "Independent re-run"
JOB_NAME = "Compare claimed check"

# The only reason sentences the summary may show, one per decision reason.
_REASONS: dict[_cmp._Reason, str] = {
    _cmp._Reason.NO_CLAIM: "No claim was supplied.",
    _cmp._Reason.UNREADABLE: "The claim could not be read.",
    _cmp._Reason.UNBOUND: "The claim could not be bound to this head and tree.",
    _cmp._Reason.NO_RECEIPT: "The original receipt was unavailable.",
    _cmp._Reason.UNSUPPORTED: "The claimed check is outside the supported command forms.",
    _cmp._Reason.ENVIRONMENT: "The observer could not establish the required environment.",
    _cmp._Reason.FILES: "The selected files could not be confirmed.",
    _cmp._Reason.INCOMPLETE: "The observer could not complete a comparable check.",
    _cmp._Reason.AGREE: "The observed exit code and test counts agree with the claim for the compared files and settings.",
    _cmp._Reason.DIFFER: "The observed exit code or test counts differ from the claim for the compared files and settings.",
}

_COUNT_NAMES = ("passed", "failed", "errors", "skipped", "xfailed", "xpassed", "deselected")
_TEXT_LIMIT = 600
_SPECIAL = re.compile(r"([\\`*_{}\[\]()<>#+!|~$&])")
_SAFE_RUN = re.compile(r"[0-9]{1,20}")


def _escape(value: object, limit: int = _TEXT_LIMIT) -> str:
    """Printable ASCII only, cut to ``limit``, with every markup character escaped."""
    text = value if isinstance(value, str) else ""
    flat = "".join(char if char.isascii() and char.isprintable() else "?" for char in text)
    if len(flat) > limit:
        flat = flat[: limit - 3] + "..."
    return _SPECIAL.sub(r"\\\1", flat)


def _result_text(exit_code: int | None, counts: tuple[int, ...] | None) -> str:
    if exit_code is None or counts is None or len(counts) != len(_COUNT_NAMES):
        return ""
    parts = ", ".join(f"{name} {count}" for name, count in zip(_COUNT_NAMES, counts, strict=True))
    return f"exit {exit_code}; {parts}"


def _bound(claim: _claim._Claim, head: str, tree: str) -> bool:
    """The claim must name this head and this commit tree, and any snapshot tree must be the same tree."""
    return claim.head == head and claim.tree_fingerprint == tree and claim.snapshot_tree in (None, tree)


def _claimed(claim: _claim._Claim) -> _cmp._Claimed:
    return _cmp._Claimed(
        required_files=claim.required_files,
        pythonpath_set=claim.pythonpath_set,
        py_set=claim.py_set,
        pytest_addopts=claim.pytest_addopts,
        pytest_plugins=claim.pytest_plugins,
        exit_code=claim.exit_code,
        counts=claim.test_outcomes,
        no_tests_ran=claim.no_tests_ran,
        reused=claim.reused_from is not None,
    )


def _decide(
    parsed: _claim._Result,
    *,
    head: str,
    tree: str,
    receipt_available: bool,
    supported: bool = True,
    environment_available: bool = True,
    observed: _cmp._Observed | None,
) -> _cmp._Decision:
    """Map a claim reader result and one observation to the outcome. Never raises on odd input."""
    claim = parsed.claim
    return _cmp._decide(
        present=parsed.status is not _claim._Status.ABSENT,
        accepted=parsed.status is _claim._Status.VALID and claim is not None,
        bound=claim is not None and _bound(claim, head, tree),
        receipt_available=receipt_available,
        claimed=_claimed(claim) if claim is not None else None,
        supported=supported,
        environment_available=environment_available,
        observed=observed,
    )


def _summary(
    decision: _cmp._Decision,
    parsed: _claim._Result,
    *,
    head: str,
    tree: str,
    observed_argv: tuple[str, ...] | None,
    observed: _cmp._Observed | None,
    run_id: object,
) -> str:
    """Markdown summary with the public labels only.

    Accepted claim details and both digests appear whenever the reader accepted
    the claim, including a fence a rendered description would hide. A rejected or
    missing claim shows no claim fields at all.
    """
    claim = parsed.claim if parsed.status is _claim._Status.VALID else None
    snapshot = parsed.snapshot if claim is not None else None
    run = str(run_id) if isinstance(run_id, (int, str)) and _SAFE_RUN.fullmatch(str(run_id)) else ""
    rows = (
        ("Head", head),
        ("Tree", tree),
        ("Receipt digest", claim.receipt_sha256 if claim else ""),
        ("Claim digest", snapshot.digest if snapshot else ""),
        ("Claimed check", " ".join(claim.argv) if claim else ""),
        ("Observed check", " ".join(observed_argv) if observed_argv else ""),
        ("Claimed result", _result_text(claim.exit_code, claim.test_outcomes) if claim else ""),
        ("Observed result", _result_text(observed.exit_code, observed.counts) if observed else ""),
        ("Outcome", decision.outcome.value),
        ("Reason", _REASONS[decision.reason]),
        ("Observer run", run),
    )
    lines = [f"## {WORKFLOW_NAME}", "", f"Job: {JOB_NAME}", ""]
    for label, value in rows:
        text = _escape(value)
        lines.append(f"- {label}: {text}" if text else f"- {label}:")
    return "\n".join(lines) + "\n"


def _reason_sentences() -> tuple[str, ...]:
    return tuple(_REASONS[reason] for reason in _cmp._Reason)


# ---------------------------------------------------------------------------
# Supported command forms
# ---------------------------------------------------------------------------

_FLAGS = frozenset({"-q", "-x", "-v", "--no-header", "-rs", "-ra", "--tb=short", "--tb=line", "--tb=no"})
_SELECTOR_PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}\.py")
_SELECTOR_NODE = re.compile(r"[A-Za-z0-9_\[\].,:+=@% /-]{0,200}")
_KEYWORD = re.compile(r"(?:not )?[A-Za-z0-9_]+(?: (?:and|or) (?:not )?[A-Za-z0-9_]+){0,8}")
_PLUGINS = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*(?:,[A-Za-z_][A-Za-z0-9_.]*){0,7}")
_MAX_SELECTORS = 64


@dataclass(frozen=True)
class _Plan:
    """A claimed check rebuilt from supported literal forms only."""

    tokens: tuple[str, ...]
    files: tuple[str, ...]


def _in_root(root: Path, relative: str) -> bool:
    """Whether a selector file is a regular file that resolves inside ``root``."""
    parts = relative.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    try:
        real = (root / relative).resolve(strict=True)
        base = root.resolve(strict=True)
    except (OSError, RuntimeError):
        return False
    return base in real.parents and real.is_file()


def _option_string_ok(value: str) -> bool:
    """PYTEST_ADDOPTS may only carry the same fixed flags, with no path or option value."""
    tokens = value.split()
    index = 0
    while index < len(tokens):
        if tokens[index] in _FLAGS:
            index += 1
        elif tokens[index] == "-p" and tokens[index + 1 : index + 2] == ["no:cacheprovider"]:
            index += 2
        else:
            return False
    return True


def _environment_supported(claim: _claim._Claim) -> bool:
    """Whether every environment setting the claim names is one the observer can apply exactly."""
    if claim.pythonpath_set or claim.py_set:
        return False
    if claim.pytest_addopts is not None and not _option_string_ok(claim.pytest_addopts):
        return False
    return claim.pytest_plugins is None or _PLUGINS.fullmatch(claim.pytest_plugins) is not None


def _plan_command(claim: _claim._Claim, root: Path) -> _Plan | None:
    """Rebuild the claimed argv from the supported forms, or None when it is outside them.

    ``python3 -m pytest`` followed by fixed flags, ``-p no:cacheprovider``, ``-k``
    with a plain word expression and at least one ``file.py[::node]`` selector.
    Attached short options (``-cfile``), equals assignments other than the fixed
    ``--tb`` forms, option strings and every other form are declined. Each
    selector must resolve to a regular file inside the checkout.
    """
    argv = claim.argv
    if tuple(argv[:3]) != ("python3", "-m", "pytest"):
        return None
    tokens: list[str] = []
    files: list[str] = []
    rest = list(argv[3:])
    index = 0
    while index < len(rest):
        item = rest[index]
        if item in _FLAGS:
            tokens.append(item)
        elif item == "-p" and rest[index + 1 : index + 2] == ["no:cacheprovider"]:
            tokens += ["-p", "no:cacheprovider"]
            index += 1
        elif item == "-k" and index + 1 < len(rest) and _KEYWORD.fullmatch(rest[index + 1]):
            tokens += ["-k", rest[index + 1]]
            index += 1
        elif item.startswith("-") or item == "":
            return None
        else:
            path, sep, node = item.partition("::")
            if not _SELECTOR_PATH.fullmatch(path) or (sep and not _SELECTOR_NODE.fullmatch(node)):
                return None
            if not _in_root(root, path):
                return None
            tokens.append(item)
            if path not in files:
                files.append(path)
        index += 1
    if not files or len(files) > _MAX_SELECTORS:
        return None
    return _Plan(tuple(tokens), tuple(sorted(files)))


# ---------------------------------------------------------------------------
# Sandbox
# ---------------------------------------------------------------------------

_LAUNCH_ENV = {"PATH": "/usr/bin:/bin"}
_BASE_SETENV: tuple[tuple[str, str], ...] = (
    ("PATH", "/usr/bin:/bin"),
    ("HOME", "/scratch"),
    ("TMPDIR", "/tmp"),
    ("LANG", "C.UTF-8"),
    ("PYTHONDONTWRITEBYTECODE", "1"),
    ("NO_COLOR", "1"),
)
_ROOT_LINKS = ("bin", "lib", "lib64", "sbin")
_RUN_SECONDS = 600
_OUTPUT_LIMIT = 1_048_576
_PROCESS_HEADROOM = 512
_FILE_LIMIT = 256 * 1024 * 1024
_DIAGNOSTIC_LIMIT = 400


def _under(path: Path, base: Path) -> bool:
    return path == base or base in path.parents


def _sandbox_argv(
    bwrap: str,
    checkout: Path,
    program: Sequence[str],
    *,
    binds: Sequence[Path] = (),
    setenv: Sequence[tuple[str, str]] = _BASE_SETENV,
) -> list[str]:
    """Bubblewrap argv: fresh namespaces, read-only system and checkout, scratch, no host files."""
    argv = [
        bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--clearenv", "--hostname", "sandbox", "--ro-bind", "/usr", "/usr",
    ]  # fmt: skip
    for name in _ROOT_LINKS:
        host = Path("/") / name
        if host.is_symlink():
            argv += ["--symlink", os.readlink(host), f"/{name}"]
        elif host.is_dir():
            argv += ["--ro-bind", str(host), f"/{name}"]
    bound: list[Path] = [Path("/usr")]
    for extra in binds:
        real = extra.resolve()
        if not any(_under(real, base) for base in bound):
            argv += ["--ro-bind", str(real), str(real)]
            bound.append(real)
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/scratch"]
    argv += ["--ro-bind", str(checkout), "/work"]
    git = checkout / ".git"
    if git.is_dir():
        argv += ["--tmpfs", "/work/.git"]
    elif git.exists():
        argv += ["--ro-bind", "/dev/null", "/work/.git"]
    for name, value in setenv:
        argv += ["--setenv", name, value]
    return [*argv, "--chdir", "/work", "--", *program]


def _bounded(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= _DIAGNOSTIC_LIMIT else flat[: _DIAGNOSTIC_LIMIT - 3] + "..."


def _process_count() -> int:
    """Tasks (threads included) owned by this user, which is what RLIMIT_NPROC counts."""
    uid = os.getuid()
    count = 0
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                if os.stat(f"/proc/{entry}").st_uid == uid:
                    count += len(os.listdir(f"/proc/{entry}/task"))
            except OSError:
                pass
    return count


def _limits(nproc: int) -> None:  # pragma: no cover - runs in the forked child
    import resource

    for name, value in (
        ("RLIMIT_CORE", 0),
        ("RLIMIT_FSIZE", _FILE_LIMIT),
        ("RLIMIT_NOFILE", 1024),
        ("RLIMIT_CPU", _RUN_SECONDS * 2),
        ("RLIMIT_NPROC", nproc),
    ):
        resource.setrlimit(getattr(resource, name), (value, value))


@dataclass(frozen=True)
class _Ran:
    code: int | None
    output: str
    complete: bool


def _run_bounded(argv: Sequence[str], *, seconds: int = _RUN_SECONDS, limit: int = _OUTPUT_LIMIT) -> _Ran:
    """Launch once and finish within one deadline, with a minimal environment and process limits.

    Standard input is closed and the child leads its own session. The pipe read
    stops at ``limit`` bytes. End of output is not completion: after it the child
    must still exit normally within what is left of the same deadline. A timeout
    or oversize output is incomplete and carries no exit code. Cleanup signals the child process group.
    Bubblewrap tears down its PID namespace when its parent dies.
    """
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
        list(argv), env=dict(_LAUNCH_ENV), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, close_fds=True, start_new_session=True, preexec_fn=partial(_limits, _process_count() + _PROCESS_HEADROOM),
    )  # fmt: skip
    chunks: list[bytes] = []
    size = 0
    code: int | None = None
    deadline = time.monotonic() + seconds
    assert proc.stdout is not None
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            eof = False
            while not eof:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise subprocess.TimeoutExpired(list(argv), seconds)
                if not selector.select(min(left, 1.0)):
                    continue
                data = os.read(proc.stdout.fileno(), 65536)
                if not data:
                    eof = True
                    continue
                chunks.append(data)
                size += len(data)
                if size > limit:
                    raise subprocess.TimeoutExpired(list(argv), seconds)
        code = proc.wait(timeout=max(deadline - time.monotonic(), 0.001))
    except subprocess.TimeoutExpired:
        code = None
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()
        proc.stdout.close()
    return _Ran(code, b"".join(chunks).decode("utf-8", "replace"), code is not None)


_PREFLIGHT = r"""
import json, os, socket, sys
arg = json.loads(sys.argv[1])
bad = []
for name, outer in arg["namespaces"].items():
    if os.readlink("/proc/self/ns/" + name) == outer:
        bad.append("ns_" + name)
if not set(os.environ) <= set(arg["env"]):
    bad.append("env")
if os.path.exists(arg["trusted"]):
    bad.append("trusted")
if os.path.exists("/work/.git/config") or os.listdir("/work/.git"):
    bad.append("git")
try:
    with open("/scratch/ok", "w") as handle:
        handle.write("x")
except OSError:
    bad.append("scratch")
try:
    socket.create_connection(("127.0.0.1", arg["port"]), timeout=2).close()
    bad.append("network")
except OSError:
    pass
print(json.dumps(bad))
"""


def _preflight(bwrap: str, checkout: Path, python: str, binds: Sequence[Path], trusted: Path) -> str | None:
    """Run a fixed no-op check of the real sandbox. None means ready, otherwise a bounded reason."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        arg = {
            "namespaces": {n: os.readlink(f"/proc/self/ns/{n}") for n in ("net", "pid", "mnt", "user", "ipc", "uts")},
            "env": [name for name, _ in _BASE_SETENV] + ["PWD"],
            "trusted": str(trusted),
            "port": listener.getsockname()[1],
        }
        ran = _run_bounded(
            _sandbox_argv(bwrap, checkout, [python, "-I", "-S", "-c", _PREFLIGHT, json.dumps(arg)], binds=binds),
            seconds=60,
            limit=65536,
        )
    finally:
        listener.close()
    if not ran.complete or ran.code != 0:
        return _bounded(ran.output) or "sandbox preflight did not complete"
    try:
        bad = json.loads(ran.output.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return "sandbox preflight gave no result"
    return None if bad == [] else "sandbox boundary check failed: " + ",".join(str(b) for b in bad)[:200]


# ---------------------------------------------------------------------------
# Observation
# ---------------------------------------------------------------------------

# Runs inside the sandbox in place of ``python3 -m pytest``. It puts the candidate's own
# checkout and ``src`` first on the module path, so the candidate's source is what the
# selected tests import wherever the test file sits. It records what pytest really did:
# the arguments it received, the files of the tests it selected, and the environment it
# saw. The record is one line after pytest finishes, tagged with a per-run nonce.
_BOOTSTRAP = r"""
import json, os, sys
nonce, root = sys.argv[1], "/work"
sys.path[:0] = [root] + ([root + "/src"] if os.path.isdir(root + "/src") else [])
seen = {
    "pythonpath_set": "PYTHONPATH" in os.environ,
    "py_set": "PY" in os.environ,
    "addopts": os.environ.get("PYTEST_ADDOPTS"),
    "plugins": os.environ.get("PYTEST_PLUGINS"),
}
import pytest
files = set()
class Recorder:
    def pytest_collection_finish(self, session):
        for item in session.items:
            files.add(os.path.relpath(str(item.path), root).replace(os.sep, "/"))
args = sys.argv[2:]
code = int(pytest.main(args, plugins=[Recorder()]))
sys.stdout.flush()
print()
print("rerun-observe-record " + nonce + " " + json.dumps({"exit": code, "args": args, "files": sorted(files), "env": seen}))
sys.stdout.flush()
raise SystemExit(code)
"""
_RECORD = re.compile(r"rerun-observe-record ([0-9a-f]{32}) (\{.*\})")


@dataclass(frozen=True)
class _Record:
    exit_code: int
    args: tuple[str, ...]
    files: tuple[str, ...]
    pythonpath_set: bool
    py_set: bool
    addopts: str | None
    plugins: str | None


def _read_record(output: str, nonce: str) -> tuple[_Record | None, str]:
    """The sandbox record and the text before it, or None when the run did not end with one.

    The record must be the last line. The line before it, ignoring blank lines, is
    the only place a pytest summary is read from. Candidate code shares the
    recorder process, so the record cannot establish who produced its contents.
    """
    lines = output.rstrip().splitlines()
    if not lines:
        return None, ""
    found = _RECORD.fullmatch(lines[-1].strip())
    if found is None or found[1] != nonce:
        return None, ""
    try:
        raw = json.loads(found[2])
        env = raw["env"]
        record = _Record(
            exit_code=raw["exit"],
            args=tuple(raw["args"]),
            files=tuple(raw["files"]),
            pythonpath_set=env["pythonpath_set"],
            py_set=env["py_set"],
            addopts=env["addopts"],
            plugins=env["plugins"],
        )
    except (ValueError, KeyError, TypeError):
        return None, ""
    good = (
        isinstance(record.exit_code, int)
        and not isinstance(record.exit_code, bool)
        and all(isinstance(item, str) for item in (*record.args, *record.files))
        and isinstance(record.pythonpath_set, bool)
        and isinstance(record.py_set, bool)
        and all(value is None or isinstance(value, str) for value in (record.addopts, record.plugins))
        and all(_SELECTOR_PATH.fullmatch(name) for name in record.files)
    )
    return (record, "\n".join(lines[:-1])) if good else (None, "")


def _summary_line(before: str) -> str | None:
    """The last non-blank line before the record, which pytest prints last."""
    for line in reversed(before.splitlines()):
        if line.strip():
            return line
    return None


def _git(checkout: Path, *args: str) -> str | None:
    env = {
        "PATH": "/usr/bin:/bin",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }
    try:
        done = subprocess.run(  # noqa: S603 - fixed git argv
            ["git", "-C", str(checkout), *args], env=env, capture_output=True, text=True, timeout=60, check=False,
            stdin=subprocess.DEVNULL,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def _checkout_tree(checkout: Path, head: str) -> str | None:
    """The tree of the checked out commit, only when HEAD is exactly ``head`` and the tree is clean."""
    if (
        _git(checkout, "rev-parse", "HEAD") != head
        or _git(checkout, "status", "--porcelain", "--untracked-files=all") != ""
    ):
        return None
    return _git(checkout, "rev-parse", "HEAD^{tree}")


def _interpreter_binds(venv_python: Path) -> list[Path]:
    """Read-only mounts the trusted interpreter needs: its prefixes and every absolute directory on its path."""
    binds = [Path(sys.base_prefix), venv_python.parent.parent]
    try:
        done = subprocess.run(  # noqa: S603 - fixed argv
            [str(venv_python), "-c", "import json, sys; print(json.dumps(sys.path))"], env=dict(_LAUNCH_ENV),
            capture_output=True, text=True, timeout=60, check=False, stdin=subprocess.DEVNULL,
        )  # fmt: skip
        listed = json.loads(done.stdout) if done.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        listed = []
    for entry in listed:
        if isinstance(entry, str) and entry.startswith("/") and Path(entry).is_dir():
            binds.append(Path(entry))
    return binds


@dataclass(frozen=True)
class _Observation:
    """One launch. ``argv`` is set only when the check was launched, ``observed`` only when it was read."""

    argv: tuple[str, ...] | None
    observed: _cmp._Observed | None


def _observe(
    claim: _claim._Claim,
    plan: _Plan,
    checkout: Path,
    head: str,
    tree: str,
    venv_python: Path,
    trusted: Path,
    binds: Sequence[Path] | None = None,
) -> _Observation:
    """Launch the plan once in the sandbox and report only what that run showed.

    Nothing is copied from the claim or from the plan: the files, environment, exit
    code and counts all come from the run. Without a ready sandbox nothing runs and
    every observed cell stays blank.
    """
    bwrap = shutil.which("bwrap", path=_LAUNCH_ENV["PATH"])
    if bwrap is None:
        print("::warning title=Independent re-run sandbox unavailable::Bubblewrap was not found.", file=sys.stderr)
        return _Observation(None, None)
    if sys.platform != "linux":
        return _Observation(None, None)
    python = str(venv_python)
    mounts = list(binds) if binds is not None else _interpreter_binds(venv_python)
    setenv = list(_BASE_SETENV)
    if claim.pytest_addopts is not None:
        setenv.append(("PYTEST_ADDOPTS", claim.pytest_addopts))
    if claim.pytest_plugins is not None:
        setenv.append(("PYTEST_PLUGINS", claim.pytest_plugins))
    reason = _preflight(bwrap, checkout, python, mounts, trusted)
    if reason is not None:
        print(f"::warning title=Independent re-run sandbox unavailable::{reason}", file=sys.stderr)
        return _Observation(None, None)
    nonce = secrets.token_hex(16)
    program = [python, "-I", "-c", _BOOTSTRAP, nonce, *plan.tokens]
    before = _checkout_tree(checkout, head)
    ran = _run_bounded(_sandbox_argv(bwrap, checkout, program, binds=mounts, setenv=setenv))
    after = _checkout_tree(checkout, head)
    attempted = ("python3", "-m", "pytest", *plan.tokens)
    incomplete = _Observation(attempted, _cmp._Observed(None, None, None, None, None, False, False, None, None, None))
    record, text = _read_record(ran.output, nonce) if ran.complete else (None, "")
    code = ran.code
    if record is None or code is None or not 0 <= code <= 255 or record.exit_code != code or record.args != plan.tokens:
        return incomplete
    # The summary comes from the vendored parser above, applied to the one line pytest prints last.
    line = _summary_line(text)
    try:
        outcomes = pytest_outcomes(line) if line is not None else None
    except ValueError:
        # A crafted summary line with an absurd digit count trips Python's
        # int-string conversion limit; treat it as unparseable, not a crash.
        outcomes = None
    if outcomes is None:
        return incomplete
    counts = tuple(int(outcomes[name]) for name in _COUNT_NAMES)
    try:
        # Repeated labels can sum past Python's int-to-str digit limit even
        # when each token parsed; such counts cannot be rendered in the
        # summary, so treat the observation as incomplete.
        for count in counts:
            str(count)
    except ValueError:
        return incomplete
    return _Observation(
        ("python3", "-m", "pytest", *record.args),
        _cmp._Observed(
            files=record.files,
            pythonpath_set=record.pythonpath_set,
            py_set=record.py_set,
            pytest_addopts=record.addopts,
            pytest_plugins=record.plugins,
            complete=True,
            stable=before == tree and after == tree,
            exit_code=code,
            counts=counts,
            no_tests_ran=bool(outcomes["no_tests_ran"]),
        ),
    )


# ---------------------------------------------------------------------------
# Trusted parent: event, API, orchestration
# ---------------------------------------------------------------------------

_HEX40 = re.compile(r"[0-9a-f]{40}")
_API_LIMIT = 4_194_304
_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")


class _ApiError(Exception):
    pass


def _api(path: str) -> Any:
    """One read-only GET with the job token. Raises ``_ApiError`` with no response text."""
    base = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    request = urllib.request.Request(base + path, headers={"Accept": "application/vnd.github+json"})  # noqa: S310
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
            data = response.read(_API_LIMIT + 1)
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise _ApiError(type(error).__name__) from None
    if len(data) > _API_LIMIT:
        raise _ApiError("too large")
    try:
        return json.loads(data)
    except ValueError:
        raise _ApiError("not json") from None


@dataclass(frozen=True)
class _Association:
    head: str
    number: int
    body: str | None


def _get(mapping: object, *keys: str) -> Any:
    for key in keys:
        mapping = mapping.get(key) if isinstance(mapping, dict) else None
    return mapping


def _associate(event: object, repo: str) -> _Association | None:
    """Bind the event to exactly one open pull request whose current head is the run's head, else None."""
    run = _get(event, "workflow_run")
    head = _get(run, "head_sha")
    run_id = _get(run, "id")
    if (
        _get(event, "action") != "completed"
        or _get(run, "event") != "pull_request"
        or _get(run, "name") != "ci"
        or not isinstance(head, str)
        or not _HEX40.fullmatch(head)
        or not isinstance(run_id, int)
        or isinstance(run_id, bool)
        or _get(run, "head_repository", "full_name") != repo
        or _get(run, "repository", "full_name") != repo
        or str(_get(run, "path") or "").split("@")[0] != ".github/workflows/ci.yml"
    ):
        return None
    # The event is only a pointer. The run is read again from the API and must agree with it.
    live = _api(f"/repos/{repo}/actions/runs/{run_id}")
    if (
        _get(live, "head_sha") != head
        or _get(live, "event") != "pull_request"
        or _get(live, "status") != "completed"
        or _get(live, "head_repository", "full_name") != repo
        or _get(live, "repository", "full_name") != repo
        or _get(live, "head_branch") != _get(run, "head_branch")
    ):
        return None
    listed = _get(run, "pull_requests")
    numbers = [_get(item, "number") for item in listed] if isinstance(listed, list) else []
    if not numbers:
        # A same-repository run can omit its pull request list.
        found = _api(f"/repos/{repo}/commits/{head}/pulls")
        numbers = [_get(item, "number") for item in found] if isinstance(found, list) else []
    if len(numbers) != 1 or not isinstance(numbers[0], int) or isinstance(numbers[0], bool):
        return None
    pull = _api(f"/repos/{repo}/pulls/{numbers[0]}")
    body = _get(pull, "body")
    if (
        _get(pull, "number") != numbers[0]
        or _get(pull, "state") != "open"
        or _get(pull, "base", "repo", "full_name") != repo
        or _get(pull, "head", "repo", "full_name") != repo
        or _get(pull, "head", "sha") != head
        or _get(pull, "head", "ref") != _get(run, "head_branch")
        or not (body is None or isinstance(body, str))
    ):
        return None
    return _Association(head, numbers[0], body)


def _emit(text: str) -> None:
    sys.stdout.write(text)
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(text)


def _no_claim() -> _claim._Result:
    return _claim._Result(_claim._Status.ABSENT)


def run(event: object, repo: str, checkout: Path, venv_python: Path, trusted: Path, run_id: object) -> str:
    """Produce the summary for one workflow_run event. Report only: it changes nothing on GitHub."""
    association = _associate(event, repo)
    if association is None:
        head = _get(event, "workflow_run", "head_sha")
        shown = head if isinstance(head, str) and _HEX40.fullmatch(head) else ""
        decision = _cmp._Decision(_cmp._Outcome.NOT_RERUNNABLE, _cmp._Reason.UNBOUND)
        return _summary(decision, _no_claim(), head=shown, tree="", observed_argv=None, observed=None, run_id=run_id)
    head = association.head
    tree = _checkout_tree(checkout, head) or ""
    parsed = _claim._parse_description(association.body, head)
    claim = parsed.claim
    observation = _Observation(None, None)
    supported = environment_available = True
    if claim is not None and tree and _bound(claim, head, tree) and claim.reused_from is None:
        plan = _plan_command(claim, checkout)
        supported = plan is not None
        environment_available = _environment_supported(claim)
        # What the run selected is read from the run, never taken from the selectors.
        if plan is not None and environment_available:
            observation = _observe(claim, plan, checkout, head, tree, venv_python, trusted)
    decision = _decide(
        parsed,
        head=head,
        tree=tree or "x",
        receipt_available=False,
        supported=supported,
        environment_available=environment_available,
        observed=observation.observed,
    )
    return _summary(
        decision,
        parsed,
        head=head,
        tree=tree,
        observed_argv=observation.argv,
        observed=observation.observed,
        run_id=run_id,
    )


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=WORKFLOW_NAME)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--venv-python", type=Path, required=True)
    parser.add_argument("--trusted", type=Path, required=True)
    args = parser.parse_args(argv)
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if os.environ.get("GITHUB_EVENT_NAME") != "workflow_run" or not _REPO.fullmatch(repo) or not event_path:
        print("not a workflow_run event for this repository", file=sys.stderr)
        return 1
    try:
        with open(event_path, encoding="utf-8") as handle:
            event = json.load(handle)
        text = run(event, repo, args.candidate, args.venv_python, args.trusted, os.environ.get("GITHUB_RUN_ID"))
    except _ApiError as error:
        print(f"read-only API request failed: {error}", file=sys.stderr)
        return 1
    _emit(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
