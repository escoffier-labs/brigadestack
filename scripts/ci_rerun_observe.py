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
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from brigade.work_cmd import rerun_claim_compare as _cmp
from scripts import ci_rerun_claim as _claim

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
    if claim.pytest_addopts is not None and not _option_string_ok(claim.pytest_addopts):
        return None
    if claim.pytest_plugins is not None and not _PLUGINS.fullmatch(claim.pytest_plugins):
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
    """Run with a minimal environment, a time bound, an output bound and process limits.

    Standard input is closed, the child leads its own session so one signal ends
    every descendant, and the pipe read stops at ``limit`` bytes. A timeout or an
    oversize result is incomplete, never a result.
    """
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, no shell
        list(argv), env=dict(_LAUNCH_ENV), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, close_fds=True, start_new_session=True, preexec_fn=partial(_limits, _process_count() + _PROCESS_HEADROOM),
    )  # fmt: skip
    chunks: list[bytes] = []
    size = 0
    complete = True
    deadline = time.monotonic() + seconds
    assert proc.stdout is not None
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                complete = False
                break
            if not selector.select(min(left, 1.0)):
                if proc.poll() is not None and not selector.select(0):
                    break
                continue
            data = os.read(proc.stdout.fileno(), 65536)
            if not data:
                break
            chunks.append(data)
            size += len(data)
            if size > limit:
                complete = False
                break
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    code = proc.wait()
    proc.stdout.close()
    return _Ran(code if complete else None, b"".join(chunks).decode("utf-8", "replace"), complete)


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

_KEYS = {"passed": 0, "failed": 1, "error": 2, "errors": 2, "skipped": 3, "xfailed": 4, "xpassed": 5, "deselected": 6}
_ANY_WORD = re.compile(r"(\d+) ([a-z]+)")


def _parse_counts(output: str) -> tuple[tuple[int, ...], bool] | None:
    """Counts and no_tests_ran from the pytest summary line, None when it cannot be read exactly."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        return None
    last = re.sub(r"\s+in [0-9.]+s(?: \([0-9:]+\))?\s*=*$", "", lines[-1].strip("= ").strip())
    if last == "no tests ran":
        return (0,) * 7, True
    counts = [0] * 7
    for part in last.split(", "):
        found = _ANY_WORD.fullmatch(part)
        if not found:
            return None
        word = found[2]
        if word in ("warning", "warnings"):
            continue
        if word not in _KEYS:
            return None
        counts[_KEYS[word]] += int(found[1])
    if sum(counts) == 0 and "deselected" not in last:
        return None
    return tuple(counts), sum(counts[:6]) == 0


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


def _observe(
    claim: _claim._Claim, plan: _Plan, checkout: Path, head: str, tree: str, venv_python: Path, trusted: Path
) -> _cmp._Observed:
    """Run the plan twice in the sandbox and report only what was seen. Never copies the claim's results."""
    blank = _cmp._Observed(
        supported=True, files=plan.files, pythonpath_set=False, py_set=False,
        pytest_addopts=claim.pytest_addopts, pytest_plugins=claim.pytest_plugins,
        complete=False, stable=False, exit_code=None, counts=None, no_tests_ran=None,
    )  # fmt: skip
    bwrap = shutil.which("bwrap", path=_LAUNCH_ENV["PATH"])
    if bwrap is None or sys.platform != "linux":
        return blank
    python = str(venv_python)
    binds = [Path(sys.base_prefix), venv_python.parent.parent]
    setenv = list(_BASE_SETENV)
    if claim.pytest_addopts is not None:
        setenv.append(("PYTEST_ADDOPTS", claim.pytest_addopts))
    if claim.pytest_plugins is not None:
        setenv.append(("PYTEST_PLUGINS", claim.pytest_plugins))
    reason = _preflight(bwrap, checkout, python, binds, trusted)
    if reason is not None:
        print(f"::warning title=Independent re-run sandbox unavailable::{reason}", file=sys.stderr)
        return blank
    results: list[tuple[int, tuple[int, ...], bool]] = []
    for _ in range(2):
        ran = _run_bounded(
            _sandbox_argv(bwrap, checkout, [python, "-m", "pytest", *plan.tokens], binds=binds, setenv=setenv)
        )
        parsed = _parse_counts(ran.output) if ran.complete else None
        if not ran.complete or ran.code is None or not 0 <= ran.code <= 255 or parsed is None:
            return blank
        results.append((ran.code, parsed[0], parsed[1]))
    stable = results[0] == results[1] and _checkout_tree(checkout, head) == tree
    code, counts, none_ran = results[0]
    return _cmp._Observed(
        supported=True, files=plan.files, pythonpath_set=False, py_set=False,
        pytest_addopts=claim.pytest_addopts, pytest_plugins=claim.pytest_plugins,
        complete=True, stable=stable, exit_code=code, counts=counts, no_tests_ran=none_ran,
    )  # fmt: skip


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
        or _get(live, "repository", "full_name") != repo
        or _get(live, "head_branch") != _get(run, "head_branch")
    ):
        return None
    listed = _get(run, "pull_requests")
    numbers = [_get(item, "number") for item in listed] if isinstance(listed, list) else []
    if not numbers:
        # A fork's run lists no pull request. Ask which pull requests contain the head commit.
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
    observed: _cmp._Observed | None = None
    argv: tuple[str, ...] | None = None
    if claim is not None and tree and _bound(claim, head, tree) and claim.reused_from is None:
        plan = _plan_command(claim, checkout)
        if plan is not None:
            partial = _cmp._Observed(
                supported=True, files=plan.files, pythonpath_set=False, py_set=False,
                pytest_addopts=claim.pytest_addopts, pytest_plugins=claim.pytest_plugins,
                complete=False, stable=False, exit_code=None, counts=None, no_tests_ran=None,
            )  # fmt: skip
            observed = partial
            # Run only when the environment can be reproduced and the files agree. Otherwise the answer is already fixed.
            if not _cmp._environment_differs(_claimed(claim), partial) and plan.files == tuple(
                sorted(claim.required_files)
            ):
                observed = _observe(claim, plan, checkout, head, tree, venv_python, trusted)
                argv = claim.argv
    decision = _decide(parsed, head=head, tree=tree or "x", receipt_available=False, observed=observed)
    return _summary(decision, parsed, head=head, tree=tree, observed_argv=argv, observed=observed, run_id=run_id)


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
