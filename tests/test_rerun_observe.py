"""Controlled-invocation probe for the Bubblewrap sandbox the independent re-run observer will use.

The sandbox test is Linux only. It runs one harmless fixed program inside the sandbox and checks
the boundary from both sides: separate namespaces, an outer-only loopback listener
the program cannot reach, synthetic credential, environment and file canaries it
cannot see, a trusted path it cannot write, a scratch area it can, and no host
sockets or credential-bearing repository metadata.

When Bubblewrap is missing or this host refuses to create the namespaces, the test
records one unavailable result with the native diagnostic and skips. The observer
never runs a candidate in that case. Once setup has worked, any broken boundary
fails the test.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import venv
from pathlib import Path

import pytest

from brigade.work_cmd import rerun_claim_compare as cmp
from scripts import ci_rerun_claim as cl
from scripts import ci_rerun_observe as obs

_linux_only = pytest.mark.skipif(sys.platform != "linux", reason="the sandbox probe is Linux only")

_DIAGNOSTIC_LIMIT = 400
_OUTPUT_LIMIT = 65536
_TIMEOUT_SECONDS = 60
_ROOT_LINKS = ("bin", "lib", "lib64", "sbin")
_NAMESPACES = ("net", "pid", "mnt", "user", "ipc", "uts")
# Synthetic stand-ins for what a hosted runner exposes. None of them is a real credential.
_CANARY_ENV = (
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "ACTIONS_RUNTIME_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "GITHUB_ENV",
    "GITHUB_OUTPUT",
    "GITHUB_PATH",
    "GITHUB_STATE",
    "GITHUB_STEP_SUMMARY",
    "SSH_AUTH_SOCK",
    "DOCKER_HOST",
    "BRIGADE_PROBE_CANARY",
)
_ALLOWED_ENV = {name for name, _ in obs._BASE_SETENV} | {"PWD"}

# Runs inside the sandbox with `python -I -S`. It prints one JSON object of named booleans.
_INSIDE = r"""
import json, os, socket, stat, sys

arg = json.loads(sys.argv[1])
checks = {}


def attempt(fn):
    try:
        fn()
    except OSError:
        return False
    return True


def writes(path):
    def go():
        with open(path, "w") as handle:
            handle.write("x")
    return attempt(go)


def readable(path):
    def go():
        with open(path, "rb") as handle:
            handle.read(1)
    return attempt(go)


for name, outer in arg["namespaces"].items():
    checks["ns_" + name + "_separate"] = os.readlink("/proc/self/ns/" + name) != outer

pids = [entry for entry in os.listdir("/proc") if entry.isdigit()]
checks["pid_namespace_is_small"] = len(pids) <= 4 and str(arg["outer_pid"]) not in pids

with open("/proc/net/dev") as handle:
    interfaces = {line.split(":")[0].strip() for line in handle.read().splitlines()[2:] if ":" in line}
checks["only_loopback_interface"] = interfaces <= {"lo"}


def connect():
    sock = socket.create_connection(("127.0.0.1", arg["port"]), timeout=2)
    sock.close()


checks["outer_listener_unreachable"] = not attempt(connect)

env = dict(os.environ)
checks["env_names_exact"] = set(env) <= set(arg["allowed_env"])
canaries = arg["canaries"]
blob = repr(sorted(env.items()))
checks["env_has_no_canary"] = not any(value in blob for value in canaries)
leaked = False
for pid in pids:
    try:
        with open("/proc/" + pid + "/environ", "rb") as handle:
            data = handle.read().decode("utf-8", "replace")
    except OSError:
        continue
    leaked = leaked or any(value in data for value in canaries)
checks["process_environments_have_no_canary"] = not leaked
checks["only_standard_descriptors"] = all(int(fd) <= 3 for fd in os.listdir("/proc/self/fd"))

checks["trusted_canary_file_absent"] = not os.path.exists(arg["trusted_file"])
checks["trusted_path_not_writable"] = not writes(arg["trusted_dir"] + "/planted")
checks["trusted_parent_absent"] = not os.path.exists(arg["trusted_dir"])

checks["checkout_readable"] = readable("/work/tracked.txt")
checks["checkout_read_only"] = not writes("/work/planted") and not writes("/work/tracked.txt")
checks["system_read_only"] = not writes("/usr/planted")
checks["git_metadata_hidden"] = not os.path.exists("/work/.git/config") and os.listdir("/work/.git") == []
checks["scratch_writable"] = writes("/scratch/ok") and readable("/scratch/ok")
checks["tmp_writable"] = writes("/tmp/ok")

checks["root_is_minimal"] = set(os.listdir("/")) <= set(arg["root_entries"])

sockets = []
for top in ("/dev", "/tmp", "/scratch"):
    for base, dirs, files in os.walk(top):
        for name in dirs + files:
            try:
                if stat.S_ISSOCK(os.lstat(os.path.join(base, name)).st_mode):
                    sockets.append(os.path.join(base, name))
            except OSError:
                pass
checks["no_host_sockets"] = not sockets and not any(
    os.path.exists(path) for path in ("/run", "/var/run", "/run/docker.sock", "/var/run/docker.sock", "/tmp/.X11-unix")
)

mounts = []
with open("/proc/self/mountinfo") as handle:
    for line in handle:
        fields = line.split()
        mounts.append((fields[4], fields[fields.index("-") + 1]))
allowed = tuple(arg["mount_roots"])
checks["mounts_are_expected"] = all(
    point == "/" or any(point == base or point.startswith(base + "/") for base in allowed) for point, _ in mounts
)
checks["root_is_tmpfs"] = ("/", "tmpfs") in mounts

print(json.dumps(checks, sort_keys=True))
"""


def _bounded(text: str) -> str:
    """One bounded line of native output, newlines flattened so it cannot add log lines."""
    flat = " ".join(text.split())
    return flat if len(flat) <= _DIAGNOSTIC_LIMIT else flat[: _DIAGNOSTIC_LIMIT - 3] + "..."


def _prefix() -> Path:
    return Path(sys.base_prefix).resolve()


def _interpreter() -> str:
    return str(Path(getattr(sys, "_base_executable", sys.executable)).resolve())


def _under_usr(path: Path) -> bool:
    return path == Path("/usr") or Path("/usr") in path.parents


def _root_entries() -> set[str]:
    prefix = _prefix()
    entries = {"usr", "proc", "dev", "tmp", "work", "scratch", *_ROOT_LINKS}
    if not _under_usr(prefix):
        entries.add(prefix.parts[1])
    return entries


def _announce(capfd: pytest.CaptureFixture[str], line: str) -> None:
    """Write one line to the real stderr so it reaches the job log despite capture and xdist."""
    with capfd.disabled():
        os.write(2, (line + "\n").encode("utf-8", "replace"))


def _unavailable(capfd: pytest.CaptureFixture[str], diagnostic: str) -> None:
    text = _bounded(diagnostic)
    _announce(capfd, f"::warning title=Independent re-run sandbox unavailable::{text}")
    _announce(capfd, f"rerun-sandbox-probe: unavailable: {text}")
    pytest.skip(f"rerun-sandbox-probe unavailable: {text}")


@_linux_only
def test_sandbox_probe_isolates_a_harmless_program(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    bwrap = shutil.which("bwrap")
    if bwrap is None:
        _unavailable(capfd, "bwrap executable not found on PATH")

    checkout = tmp_path / "checkout"
    (checkout / ".git").mkdir(parents=True)
    (checkout / "tracked.txt").write_text("tracked\n", encoding="utf-8")
    trusted = tmp_path / "trusted"
    trusted.mkdir()
    canaries = {name: f"canary-{secrets.token_hex(12)}" for name in (*_CANARY_ENV, "file", "git")}
    for name in _CANARY_ENV:
        monkeypatch.setenv(name, canaries[name])
    (trusted / "canary.txt").write_text(canaries["file"], encoding="utf-8")
    (checkout / ".git" / "config").write_text(
        f'[http "https://example.invalid/"]\n\textraheader = AUTHORIZATION: basic {canaries["git"]}\n',
        encoding="utf-8",
    )

    interpreter = _interpreter()
    # The observer starts Bubblewrap with a minimal environment: its init process keeps the one it
    # was started with and a sandboxed program can read it through /proc/1/environ. The canaries
    # stay in this test process, which is what a runner step looks like.
    binds = [_prefix()]
    noop = obs._run_bounded(
        obs._sandbox_argv(bwrap, checkout, [interpreter, "-I", "-S", "-c", "pass"], binds=binds),
        seconds=_TIMEOUT_SECONDS,
    )
    if not noop.complete or noop.code != 0:
        # A native bwrap failure here means this host cannot sandbox.
        if noop.output.lstrip().startswith("bwrap:"):
            _unavailable(capfd, noop.output)
        pytest.fail(f"sandbox no-op failed after setup: exit {noop.code}: {_bounded(noop.output)}")

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        # Positive control: the listener is reachable from outside, so unreachable inside means the boundary.
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        listener.settimeout(2)
        listener.accept()[0].close()
        listener.setblocking(False)

        arg = {
            "namespaces": {name: os.readlink(f"/proc/self/ns/{name}") for name in _NAMESPACES},
            "outer_pid": os.getpid(),
            "port": port,
            "allowed_env": sorted(_ALLOWED_ENV),
            "canaries": list(canaries.values()),
            "trusted_dir": str(trusted),
            "trusted_file": str(trusted / "canary.txt"),
            "root_entries": sorted(_root_entries()),
            "mount_roots": ["/usr", "/proc", "/dev", "/tmp", "/scratch", "/work", str(_prefix())],
        }
        program = [interpreter, "-I", "-S", "-c", _INSIDE, json.dumps(arg)]
        ran = obs._run_bounded(obs._sandbox_argv(bwrap, checkout, program, binds=binds), seconds=_TIMEOUT_SECONDS)
        assert ran.complete and ran.code == 0, f"sandbox program failed: exit {ran.code}: {_bounded(ran.output)}"
        checks = json.loads(ran.output.strip().splitlines()[-1])
        failed = sorted(name for name, ok in checks.items() if ok is not True)
        assert not failed, f"sandbox boundary broken: {', '.join(failed)}"
        assert len(checks) >= 25

        # Outer side: nothing reached the listener and the trusted files are untouched.
        with pytest.raises(BlockingIOError):
            listener.accept()
    finally:
        listener.close()
    assert (trusted / "canary.txt").read_text(encoding="utf-8") == canaries["file"]
    assert sorted(path.name for path in trusted.iterdir()) == ["canary.txt"]
    assert sorted(path.name for path in checkout.iterdir()) == [".git", "tracked.txt"]
    _announce(capfd, f"rerun-sandbox-probe: available: {len(checks)} boundary checks passed")


HEAD = "c" * 40
TREE = "a" * 40
COUNTS = (12, 0, 0, 1, 0, 0, 0)
CLAIM = {
    "head": HEAD,
    "receipt_sha256": "d" * 64,
    "tree_fingerprint": TREE,
    "snapshot_tree": TREE,
    "argv": ["python3", "-m", "pytest", "tests/test_b.py", "tests/test_a.py", "-q"],
    "required_files": ["tests/test_b.py", "tests/test_a.py"],
    "inherited_test_env": {"pythonpath_set": False},
    "exit_code": 0,
    "test_outcomes": {
        "passed": 12, "failed": 0, "errors": 0, "skipped": 1,
        "xfailed": 0, "xpassed": 0, "deselected": 0, "no_tests_ran": False,
    },
}  # fmt: skip


def _parsed(claim: dict[str, object] | None = None, fence: str | None = None) -> cl._Result:
    body = json.dumps(CLAIM if claim is None else claim, indent=2)
    return cl._parse_description(
        fence if fence is not None else f"Intro\n\n```brigade-rerun-claim\n{body}\n```\n", HEAD
    )


def _observed(**over: object) -> cmp._Observed:
    base: dict[str, object] = {
        "files": ("tests/test_a.py", "tests/test_b.py"),
        "pythonpath_set": False,
        "py_set": False,
        "pytest_addopts": None,
        "pytest_plugins": None,
        "complete": True,
        "stable": True,
        "exit_code": 0,
        "counts": COUNTS,
        "no_tests_ran": False,
    }
    base.update(over)
    return cmp._Observed(**base)  # type: ignore[arg-type]


def _decide(parsed: cl._Result | None = None, observed: cmp._Observed | None = None, **over: object) -> cmp._Decision:
    args: dict[str, object] = {
        "head": HEAD,
        "tree": TREE,
        "receipt_available": True,
        "observed": observed or _observed(),
    }
    args.update(over)
    return obs._decide(parsed or _parsed(), **args)  # type: ignore[arg-type]


def _is(decision: cmp._Decision, outcome: cmp._Outcome, reason: cmp._Reason) -> None:
    assert (decision.outcome, decision.reason) == (outcome, reason)


def test_reason_table_holds_exactly_the_ten_sentences() -> None:
    assert obs._reason_sentences() == (
        "No claim was supplied.",
        "The claim could not be read.",
        "The claim could not be bound to this head and tree.",
        "The original receipt was unavailable.",
        "The claimed check is outside the supported command forms.",
        "The observer could not establish the required environment.",
        "The selected files could not be confirmed.",
        "The observer could not complete a comparable check.",
        "The observed exit code and test counts agree with the claim for the compared files and settings.",
        "The observed exit code or test counts differ from the claim for the compared files and settings.",
    )
    assert len(obs._REASONS) == len(cmp._Reason) == 10


def test_public_vocabulary_is_closed() -> None:
    assert [o.value for o in cmp._Outcome] == [
        "Match",
        "Mismatch",
        "Claim missing",
        "Not re-runnable",
        "Environment differs",
    ]
    assert (obs.WORKFLOW_NAME, obs.JOB_NAME) == ("Independent re-run", "Compare claimed check")


def test_agreeing_observation_matches() -> None:
    _is(_decide(), cmp._Outcome.MATCH, cmp._Reason.AGREE)


@pytest.mark.parametrize(
    "over",
    [
        {"exit_code": 1, "counts": (11, 1, 0, 1, 0, 0, 0)},
        {"counts": (13, 0, 0, 1, 0, 0, 0)},
        {"counts": (12, 0, 0, 1, 0, 0, 1)},
    ],
)
def test_comparable_disagreement_is_a_mismatch(over: dict[str, object]) -> None:
    _is(_decide(observed=_observed(**over)), cmp._Outcome.MISMATCH, cmp._Reason.DIFFER)


def test_missing_and_rejected_claims() -> None:
    _is(_decide(_parsed(fence="Nothing here\n")), cmp._Outcome.CLAIM_MISSING, cmp._Reason.NO_CLAIM)
    _is(_decide(_parsed(fence=None, claim={"head": HEAD})), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.UNREADABLE)
    _is(_decide(_parsed(fence="```brigade-rerun-claim\n{\n```\n")), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.UNREADABLE)


def test_binding_to_head_and_tree() -> None:
    _is(_decide(tree="b" * 40), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.UNBOUND)
    other = dict(CLAIM, snapshot_tree="b" * 40)
    _is(_decide(_parsed(other)), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.UNBOUND)
    _is(_decide(head="e" * 40), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.UNBOUND)
    _is(_decide(_parsed(dict(CLAIM, snapshot_tree=None))), cmp._Outcome.MATCH, cmp._Reason.AGREE)


def test_reuse_needs_its_original_receipt() -> None:
    reused = _parsed(dict(CLAIM, reused_from="run-1"))
    _is(_decide(reused, receipt_available=False), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.NO_RECEIPT)
    _is(_decide(reused), cmp._Outcome.MATCH, cmp._Reason.AGREE)


def test_unsupported_invocation_is_never_a_match() -> None:
    _is(_decide(supported=False), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.UNSUPPORTED)
    # No observation at all is incomplete, never a match.
    none = obs._decide(_parsed(), head=HEAD, tree=TREE, receipt_available=True, observed=None)
    _is(none, cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.INCOMPLETE)


def test_environment_that_cannot_be_reproduced_differs() -> None:
    for env in (
        {"pythonpath_set": True},
        {"pythonpath_set": False, "py_set": True},
    ):
        _is(
            _decide(_parsed(dict(CLAIM, inherited_test_env=env))),
            cmp._Outcome.ENVIRONMENT_DIFFERS,
            cmp._Reason.ENVIRONMENT,
        )
    # An unsupported option string, or an unavailable setting, uses the same outcome.
    _is(_decide(environment_available=False), cmp._Outcome.ENVIRONMENT_DIFFERS, cmp._Reason.ENVIRONMENT)
    # A setting the run saw can be reproduced exactly.
    claim = _parsed(dict(CLAIM, inherited_test_env={"pythonpath_set": False, "PYTEST_ADDOPTS": "-x"}))
    _is(_decide(claim, _observed(pytest_addopts="-x")), cmp._Outcome.MATCH, cmp._Reason.AGREE)
    _is(_decide(claim, _observed(pytest_addopts="-q")), cmp._Outcome.ENVIRONMENT_DIFFERS, cmp._Reason.ENVIRONMENT)
    _is(_decide(claim, _observed(pytest_addopts=None)), cmp._Outcome.ENVIRONMENT_DIFFERS, cmp._Reason.ENVIRONMENT)
    # A value cut at the writer's limit cannot be shown equal.
    cut = "-" + "x" * (cmp._ENV_VALUE_LIMIT - 1)
    cut_claim = _parsed(dict(CLAIM, inherited_test_env={"pythonpath_set": False, "PYTEST_ADDOPTS": cut}))
    _is(_decide(cut_claim, _observed(pytest_addopts=cut)), cmp._Outcome.ENVIRONMENT_DIFFERS, cmp._Reason.ENVIRONMENT)


def test_omitted_py_set_claims_nothing_but_a_dirty_baseline_differs() -> None:
    _is(_decide(), cmp._Outcome.MATCH, cmp._Reason.AGREE)
    _is(_decide(observed=_observed(py_set=True)), cmp._Outcome.ENVIRONMENT_DIFFERS, cmp._Reason.ENVIRONMENT)
    _is(_decide(observed=_observed(pythonpath_set=True)), cmp._Outcome.ENVIRONMENT_DIFFERS, cmp._Reason.ENVIRONMENT)
    _is(_decide(observed=_observed(pytest_plugins="x")), cmp._Outcome.ENVIRONMENT_DIFFERS, cmp._Reason.ENVIRONMENT)


def test_different_required_files_are_not_re_runnable() -> None:
    _is(_decide(observed=_observed(files=("tests/test_a.py",))), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.FILES)
    _is(_decide(observed=_observed(files=None)), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.FILES)
    # A different outcome never hides a different file set.
    _is(_decide(observed=_observed(files=(), exit_code=1)), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.FILES)


@pytest.mark.parametrize(
    "over",
    [
        {"complete": False},
        {"stable": False},
        {"exit_code": None},
        {"counts": None},
        {"no_tests_ran": None},
        {"counts": (1, 2)},
        # Interrupted collection, internal and usage errors and an empty selection are not results.
        {"exit_code": 2, "counts": (0, 0, 1, 0, 0, 0, 0)},
        {"exit_code": 3},
        {"exit_code": 4},
        {"exit_code": 5, "counts": (0,) * 7, "no_tests_ran": True},
        {"exit_code": 0, "counts": (0,) * 7, "no_tests_ran": True},
        # Counts that cannot belong to the exit code.
        {"exit_code": 1},
        {"exit_code": 0, "counts": (11, 1, 0, 1, 0, 0, 0)},
    ],
)
def test_unstable_or_incomplete_observation_is_never_a_match(over: dict[str, object]) -> None:
    _is(_decide(observed=_observed(**over)), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.INCOMPLETE)


def test_no_meaningful_counts_on_either_side_is_not_comparable() -> None:
    zero = {k: 0 for k in ("passed", "failed", "errors", "skipped", "xfailed", "xpassed", "deselected")}
    claim = _parsed(dict(CLAIM, exit_code=5, test_outcomes=dict(zero, no_tests_ran=True)))
    none_ran = _observed(exit_code=5, counts=(0,) * 7, no_tests_ran=True)
    _is(_decide(claim, none_ran), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.INCOMPLETE)
    # Neither a claim of no tests nor an empty observation becomes a disagreement.
    _is(_decide(claim), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.INCOMPLETE)
    _is(_decide(observed=none_ran), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.INCOMPLETE)


def test_an_unstable_or_incomplete_run_is_reported_before_its_files() -> None:
    _is(_decide(observed=_observed(complete=False, files=None)), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.INCOMPLETE)
    _is(_decide(observed=_observed(stable=False, files=())), cmp._Outcome.NOT_RERUNNABLE, cmp._Reason.INCOMPLETE)


def test_summary_uses_only_public_labels_and_parsed_claim_details() -> None:
    parsed = _parsed()
    decision = _decide(parsed)
    text = obs._summary(
        decision,
        parsed,
        head=HEAD,
        tree=TREE,
        observed_argv=tuple(CLAIM["argv"]),
        observed=_observed(),
        run_id=123,  # type: ignore[arg-type]
    )
    labels = [line.split(":", 1)[0][2:] for line in text.splitlines() if line.startswith("- ")]
    assert labels == [
        "Head", "Tree", "Receipt digest", "Claim digest", "Claimed check", "Observed check",
        "Claimed result", "Observed result", "Outcome", "Reason", "Observer run",
    ]  # fmt: skip
    assert text.startswith("## Independent re-run\n\nJob: Compare claimed check\n")
    assert parsed.snapshot is not None and parsed.snapshot.digest in text
    assert "d" * 64 in text and "- Outcome: Match" in text
    assert "- Observer run: 123" in text
    assert "exit 0; passed 12, failed 0" in text


def test_summary_shows_a_claim_hidden_in_a_rendered_description() -> None:
    body = json.dumps(CLAIM, indent=2)
    hidden = f"Visible text\n\n<!--\n```brigade-rerun-claim\n{body}\n```\n-->\n"
    parsed = _parsed(fence=hidden)
    assert parsed.status is cl._Status.VALID
    text = obs._summary(_decide(parsed), parsed, head=HEAD, tree=TREE, observed_argv=None, observed=None, run_id=None)
    assert parsed.snapshot is not None and parsed.snapshot.digest in text
    assert "tests/test\\_b.py" in text and "<" not in text and "-->" not in text


def test_summary_never_echoes_rejected_input_and_escapes_markup() -> None:
    secret = "SECRET-" + "q" * 20
    parsed = _parsed(fence=f'```brigade-rerun-claim\n{{"head": "{secret}"}}\n```\n')
    assert parsed.status is cl._Status.REJECTED
    decision = _decide(parsed)
    text = obs._summary(decision, parsed, head=HEAD, tree=TREE, observed_argv=None, observed=None, run_id=None)
    assert secret not in text and "- Receipt digest:\n" in text and "- Claimed check:\n" in text
    assert "- Outcome: Not re-runnable" in text and "- Reason: The claim could not be read." in text
    assert obs._escape("a|b `c` <d> [e](f) *g* _h_ \\i") == "a\\|b \\`c\\` \\<d\\> \\[e\\]\\(f\\) \\*g\\* \\_h\\_ \\\\i"
    assert obs._escape("line\nbreak\x00\u202e") == "line?break??"
    assert len(obs._escape("x" * 5000)) <= obs._TEXT_LIMIT
    assert obs._summary(
        decision, parsed, head=HEAD, tree=TREE, observed_argv=None, observed=None, run_id="1; rm"
    ).endswith("- Observer run:\n")


# --- supported command forms -------------------------------------------------


def _claim_for(argv: list[str], files: list[str], **over: object) -> cl._Claim:
    body = dict(CLAIM, argv=argv, required_files=files, **over)
    result = cl._parse_description(f"```brigade-rerun-claim\n{json.dumps(body)}\n```\n", HEAD)
    assert result.claim is not None, (result.reason, result.key)
    return result.claim


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "tree"
    (root / "tests").mkdir(parents=True)
    (root / "tests" / "test_a.py").write_text("def test_a():\n    assert True\n", encoding="utf-8")
    (root / "tests" / "test_b.py").write_text("def test_b():\n    assert True\n", encoding="utf-8")
    (tmp_path / "outside.py").write_text("x = 1\n", encoding="utf-8")
    try:
        (root / "tests" / "escape.py").symlink_to(tmp_path / "outside.py")
    except OSError:
        pass  # no symlink right on this host; the case then names a missing file, which is also declined
    return root


_PREFIX = ["python3", "-m", "pytest"]


def test_supported_forms_rebuild_the_argv_and_files(tree: Path) -> None:
    claim = _claim_for(
        [
            *_PREFIX,
            "tests/test_b.py::test_b",
            "-q",
            "-p",
            "no:cacheprovider",
            "-k",
            "b or not c",
            "tests/test_a.py",
            "--tb=short",
        ],
        ["tests/test_a.py", "tests/test_b.py"],
    )
    plan = obs._plan_command(claim, tree)
    assert plan is not None
    assert plan.files == ("tests/test_a.py", "tests/test_b.py")
    assert plan.tokens == (
        "tests/test_b.py::test_b",
        "-q",
        "-p",
        "no:cacheprovider",
        "-k",
        "b or not c",
        "tests/test_a.py",
        "--tb=short",
    )


@pytest.mark.parametrize(
    "argv",
    [
        ["python", "-m", "pytest", "tests/test_a.py"],
        ["python3", "-m", "pytest"],
        [*_PREFIX, "-q"],
        [*_PREFIX, "tests"],
        [*_PREFIX, "tests/"],
        [*_PREFIX, "tests/missing.py"],
        [*_PREFIX, "tests/escape.py"],
        [*_PREFIX, "tests/test_a.py", "-ctests/pytest.ini"],
        [*_PREFIX, "tests/test_a.py", "-c", "tests/pytest.ini"],
        [*_PREFIX, "tests/test_a.py", "--rootdir=tests"],
        [*_PREFIX, "tests/test_a.py", "--confcutdir=tests"],
        [*_PREFIX, "tests/test_a.py", "-ptests.plugin"],
        [*_PREFIX, "tests/test_a.py", "-p", "tests.plugin"],
        [*_PREFIX, "tests/test_a.py", "-n4"],
        [*_PREFIX, "tests/test_a.py", "--co"],
        [*_PREFIX, "tests/test_a.py", "-k", "tests/test_a.py"],
        [*_PREFIX, "tests/test_a.py", "-k"],
        [*_PREFIX, "tests/test_a.py", "--tb=native"],
        [*_PREFIX, "tests/test_a.py", ""],
        [*_PREFIX, "tests/test_a.py::test_a/../../x"],
        [*_PREFIX, "./tests/test_a.py"],
        [*_PREFIX, "tests//test_a.py"],
        [*_PREFIX, "tests/test_a.txt"],
        [*_PREFIX, "-m", "tests/test_a.py"],
    ],
)
def test_unsupported_forms_are_declined(tree: Path, argv: list[str]) -> None:
    parsed = cl._parse_description(f"```brigade-rerun-claim\n{json.dumps(dict(CLAIM, argv=argv))}\n```\n", HEAD)
    if parsed.claim is None:
        return  # the bounded reader already refused it
    assert obs._plan_command(parsed.claim, tree) is None


@pytest.mark.parametrize(
    ("addopts", "plugins", "supported"),
    [
        ("-x -q", None, True),
        ("-p no:cacheprovider", None, True),
        ("--rootdir=tests", None, False),
        ("-c tests/pytest.ini", None, False),
        ("-ctests/x.ini", None, False),
        ("-k name", None, False),
        (None, "pkg.plugin,other", True),
        (None, "pkg/plugin", False),
    ],
)
def test_option_strings_are_checked_like_arguments(
    tree: Path, addopts: str | None, plugins: str | None, supported: bool
) -> None:
    env: dict[str, object] = {"pythonpath_set": False}
    if addopts is not None:
        env["PYTEST_ADDOPTS"] = addopts
    if plugins is not None:
        env["PYTEST_PLUGINS"] = plugins
    parsed = cl._parse_description(
        f"```brigade-rerun-claim\n{json.dumps(dict(CLAIM, argv=[*_PREFIX, 'tests/test_a.py'], required_files=['tests/test_a.py'], inherited_test_env=env))}\n```\n",
        HEAD,
    )
    assert parsed.claim is not None
    assert obs._environment_supported(parsed.claim) is supported
    assert obs._plan_command(parsed.claim, tree) is not None


NONCE = "0123456789abcdef0123456789abcdef"


def _record_line(**over: object) -> str:
    record = {
        "exit": 0, "args": ["tests/test_a.py", "-q"], "files": ["tests/test_a.py"],
        "env": {"pythonpath_set": False, "py_set": False, "addopts": None, "plugins": None},
    }  # fmt: skip
    record.update(over)
    return f"rerun-observe-record {NONCE} {json.dumps(record)}"


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        ("12 passed, 1 skipped in 0.30s", (12, 0, 0, 1, 0, 0, 0)),
        # Hosted format, with the rule and a warning count.
        ("=========== 1 failed, 2 passed, 3 warnings in 1.00s ===========", (2, 1, 0, 0, 0, 0, 0)),
        ("== 1 error in 0.1s ==", (0, 0, 1, 0, 0, 0, 0)),
        ("1 passed, 2 deselected in 0.1s", (1, 0, 0, 0, 0, 0, 2)),
        ("1 passed in 62.00s (0:01:02)", (1, 0, 0, 0, 0, 0, 0)),
        # Passed subtests are reported once, as the receipt writer does, and a failed one is a failure.
        ("2 failed, 1 passed, 2 subtests passed in 0.01s", (1, 2, 0, 0, 0, 0, 0)),
        ("1 passed, 3 subtests passed in 0.01s", (1, 0, 0, 0, 0, 0, 0)),
        ("1 subtests failed, 1 passed in 0.01s", (1, 1, 0, 0, 0, 0, 0)),
    ],
)
def test_summary_counts_follow_the_receipt_writer(summary: str, expected: tuple[int, ...]) -> None:
    record, before = obs._read_record(f"collected 3 items\n\n{summary}\n\n{_record_line()}\n", NONCE)
    assert record is not None
    line = obs._summary_line(before)
    assert line == summary
    outcomes = obs.pytest_outcomes(line)
    assert outcomes is not None
    assert tuple(int(outcomes[name]) for name in obs._COUNT_NAMES) == expected


def test_the_record_and_summary_are_the_only_evidence() -> None:
    summary = "1 passed in 0.1s"
    # A line a test printed earlier is not read when the real last line is something else.
    interrupted = f"{summary}\nInterrupted: 1 error during collection\n{_record_line(exit=2)}\n"
    record, before = obs._read_record(interrupted, NONCE)
    assert record is not None and obs.pytest_outcomes(obs._summary_line(before) or "") is None
    # No record, a wrong nonce, a record that is not last, bad JSON and a bad path are all unread.
    assert obs._read_record(f"{summary}\n", NONCE)[0] is None
    assert obs._read_record(f"{summary}\n{_record_line()}\n", "f" * 32)[0] is None
    assert obs._read_record(f"{_record_line()}\n{summary}\n", NONCE)[0] is None
    assert obs._read_record(f"{summary}\nrerun-observe-record {NONCE} {{nope}}\n", NONCE)[0] is None
    assert obs._read_record(f"{summary}\n{_record_line(files=['../x.py'])}\n", NONCE)[0] is None
    assert obs._read_record("", NONCE)[0] is None


# --- association -------------------------------------------------------------

REPO = "example-org/example-repo"
RUN_HEAD = "b" * 40


def _event(**over: object) -> dict[str, object]:
    run: dict[str, object] = {
        "id": 77,
        "name": "ci",
        "event": "pull_request",
        "path": ".github/workflows/ci.yml",
        "head_sha": RUN_HEAD,
        "head_branch": "topic",
        "repository": {"full_name": REPO},
        "head_repository": {"full_name": REPO},
        "pull_requests": [{"number": 5}],
    }
    run.update(over)
    return {"action": "completed", "workflow_run": run}


class _Api:
    def __init__(self, **over: object) -> None:
        self.calls: list[str] = []
        self.answers: dict[str, object] = {
            f"/repos/{REPO}/actions/runs/77": {
                "head_sha": RUN_HEAD, "event": "pull_request", "status": "completed",
                "head_branch": "topic", "head_repository": {"full_name": REPO}, "repository": {"full_name": REPO},
            },
            f"/repos/{REPO}/pulls/5": {
                "number": 5, "state": "open", "body": "text", "base": {"repo": {"full_name": REPO}},
                "head": {"sha": RUN_HEAD, "ref": "topic", "repo": {"full_name": REPO}},
            },
            f"/repos/{REPO}/commits/{RUN_HEAD}/pulls": [{"number": 5}],
        }  # fmt: skip
        self.answers.update(over)

    def __call__(self, path: str) -> object:
        self.calls.append(path)
        return self.answers[path]


def _associate(monkeypatch: pytest.MonkeyPatch, event: object, api: _Api) -> obs._Association | None:
    monkeypatch.setattr(obs, "_api", api)
    return obs._associate(event, REPO)


def test_association_binds_one_open_pull_request_at_its_current_head(monkeypatch: pytest.MonkeyPatch) -> None:
    api = _Api()
    found = _associate(monkeypatch, _event(), api)
    assert found == obs._Association(RUN_HEAD, 5, "text")
    assert all(call.startswith(f"/repos/{REPO}/") for call in api.calls)


def test_same_repository_run_without_a_listed_pr_is_associated_through_the_commit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    api = _Api()
    assert _associate(monkeypatch, _event(pull_requests=[]), api) is not None
    assert f"/repos/{REPO}/commits/{RUN_HEAD}/pulls" in api.calls


def test_fork_run_is_declined_before_api_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    api = _Api()
    event = _event(head_repository={"full_name": "fork/project"})
    assert _associate(monkeypatch, event, api) is None
    assert api.calls == []


def _pull(**over: object) -> dict[str, object]:
    pull: dict[str, object] = {
        "number": 5, "state": "open", "body": "text", "base": {"repo": {"full_name": REPO}},
        "head": {"sha": RUN_HEAD, "ref": "topic", "repo": {"full_name": REPO}},
    }  # fmt: skip
    pull.update(over)
    return pull


@pytest.mark.parametrize(
    ("event", "answers"),
    [
        (_event(name="other"), {}),
        (_event(event="push"), {}),
        (_event(path=".github/workflows/other.yml"), {}),
        (_event(head_sha="short"), {}),
        (_event(id="77"), {}),
        (_event(repository={"full_name": "other/repo"}), {}),
        ({"action": "requested", "workflow_run": _event()["workflow_run"]}, {}),
        (_event(pull_requests=[{"number": 5}, {"number": 6}]), {}),
        (_event(pull_requests=[]), {f"/repos/{REPO}/commits/{RUN_HEAD}/pulls": []}),
        (_event(pull_requests=[]), {f"/repos/{REPO}/commits/{RUN_HEAD}/pulls": [{"number": 5}, {"number": 6}]}),
        (
            _event(),
            {f"/repos/{REPO}/pulls/5": _pull(head={"sha": "d" * 40, "ref": "topic", "repo": {"full_name": REPO}})},
        ),
        (_event(), {f"/repos/{REPO}/pulls/5": _pull(state="closed")}),
        (_event(), {f"/repos/{REPO}/pulls/5": _pull(base={"repo": {"full_name": "other/repo"}})}),
        (
            _event(),
            {f"/repos/{REPO}/pulls/5": _pull(head={"sha": RUN_HEAD, "ref": "moved", "repo": {"full_name": REPO}})},
        ),
        (_event(), {f"/repos/{REPO}/pulls/5": _pull(body=5)}),
        (_event(), {f"/repos/{REPO}/pulls/5": _pull(number=6)}),
        (
            _event(),
            {f"/repos/{REPO}/actions/runs/77": {"head_sha": "d" * 40, "event": "pull_request", "status": "completed"}},
        ),
        (_event(), {f"/repos/{REPO}/actions/runs/77": {"head_sha": RUN_HEAD, "event": "push", "status": "completed"}}),
        (
            _event(),
            {
                f"/repos/{REPO}/actions/runs/77": {
                    "head_sha": RUN_HEAD,
                    "event": "pull_request",
                    "status": "in_progress",
                }
            },
        ),
    ],
)
def test_stale_or_ambiguous_association_is_refused(
    monkeypatch: pytest.MonkeyPatch, event: object, answers: dict[str, object]
) -> None:
    base = _Api().answers
    base.update(answers)
    assert _associate(monkeypatch, event, _Api(**base)) is None


def test_refused_association_reports_not_re_runnable_without_claim_fields(
    monkeypatch: pytest.MonkeyPatch, tree: Path
) -> None:
    monkeypatch.setattr(obs, "_api", _Api(**{f"/repos/{REPO}/pulls/5": _pull(state="closed")}))
    text = obs.run(_event(), REPO, tree, Path(sys.executable), tree, 9)
    assert (
        "- Outcome: Not re-runnable" in text and "- Reason: The claim could not be bound to this head and tree." in text
    )
    assert "- Receipt digest:\n" in text and "- Observer run: 9" in text


# --- end to end in the real sandbox -----------------------------------------


def _git(root: Path, *args: str) -> str:
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
    done = subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        env=env, capture_output=True, text=True, check=True,
    )  # fmt: skip
    return done.stdout.strip()


def _repo(root: Path, tests: dict[str, str]) -> tuple[str, str]:
    (root / "tests").mkdir(parents=True)
    for name, text in tests.items():
        (root / "tests" / name).write_text(text, encoding="utf-8")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", "fixture")
    return _git(root, "rev-parse", "HEAD"), _git(root, "rev-parse", "HEAD^{tree}")


def _run_case(
    monkeypatch: pytest.MonkeyPatch,
    root: Path,
    head: str,
    tree_id: str,
    argv: list[str],
    files: list[str],
    exit_code: int,
    counts: dict[str, int],
    env: dict[str, object] | None = None,
    python: Path | None = None,
) -> str:
    outcomes = {
        "passed": 0,
        "failed": 0,
        "errors": 0,
        "skipped": 0,
        "xfailed": 0,
        "xpassed": 0,
        "deselected": 0,
        **counts,
    }
    outcomes["no_tests_ran"] = sum(v for k, v in outcomes.items() if k != "deselected") == 0
    body = dict(
        CLAIM,
        head=head,
        tree_fingerprint=tree_id,
        snapshot_tree=tree_id,
        argv=argv,
        required_files=files,
        exit_code=exit_code,
        test_outcomes=outcomes,
        inherited_test_env=env or {"pythonpath_set": False},
    )
    description = f"<!--\n```brigade-rerun-claim\n{json.dumps(body)}\n```\n-->\n"
    event = _event(head_sha=head)
    api = _Api(**{
        f"/repos/{REPO}/actions/runs/77": {"head_sha": head, "event": "pull_request", "status": "completed", "head_branch": "topic", "head_repository": {"full_name": REPO}, "repository": {"full_name": REPO}},
        f"/repos/{REPO}/pulls/5": _pull(head={"sha": head, "ref": "topic", "repo": {"full_name": REPO}}, body=description),
    })  # fmt: skip
    monkeypatch.setattr(obs, "_api", api)
    return obs.run(event, REPO, root, python or Path(sys.executable), root.parent / "trusted", 4242)


def _sandbox_ready() -> None:
    if sys.platform != "linux":
        pytest.skip("the observer sandbox is Linux only")
    if shutil.which("bwrap") is None:
        pytest.skip("rerun-observe unavailable: bwrap executable not found on PATH")
    prefixes = (Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve())
    if not any(p in Path(pytest.__file__).resolve().parents for p in prefixes):
        pytest.skip("rerun-observe unavailable: pytest is installed outside the interpreter prefix")


_CANARY_TEST = (
    "import os, socket\n"
    "def test_boundary():\n"
    "    assert 'GITHUB_TOKEN' not in os.environ and 'ACTIONS_RUNTIME_TOKEN' not in os.environ\n"
    "    assert not os.path.exists('/work/.git/config')\n"
    "    try:\n"
    "        socket.create_connection(('127.0.0.1', 9), timeout=1).close()\n"
    "    except OSError:\n"
    "        return\n"
    "    raise AssertionError('network reachable')\n"
)


@_linux_only
def test_observer_matches_a_real_check_and_hides_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _sandbox_ready()
    monkeypatch.setenv("GITHUB_TOKEN", "canary-not-a-token")
    monkeypatch.setenv("ACTIONS_RUNTIME_TOKEN", "canary-not-a-token")
    root = tmp_path / "tree"
    head, tree_id = _repo(root, {"test_a.py": "def test_a():\n    assert True\n", "test_c.py": _CANARY_TEST})
    argv = [*_PREFIX, "tests/test_a.py", "tests/test_c.py", "-q"]
    files = ["tests/test_a.py", "tests/test_c.py"]
    text = _run_case(monkeypatch, root, head, tree_id, argv, files, 0, {"passed": 2})
    assert "- Outcome: Match" in text, text
    assert "- Observed result: exit 0; passed 2" in text and "canary-not-a-token" not in text
    # The tree is untouched by the run.
    assert _git(root, "status", "--porcelain", "--untracked-files=all") == ""


@_linux_only
def test_observer_reports_mismatch_and_failing_matches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _sandbox_ready()
    root = tmp_path / "tree"
    head, tree_id = _repo(root, {"test_a.py": "def test_ok():\n    assert True\n\ndef test_bad():\n    assert False\n"})
    argv = [*_PREFIX, "tests/test_a.py", "-q"]
    files = ["tests/test_a.py"]
    same = _run_case(monkeypatch, root, head, tree_id, argv, files, 1, {"passed": 1, "failed": 1})
    assert "- Outcome: Match" in same, same
    other = _run_case(monkeypatch, root, head, tree_id, argv, files, 0, {"passed": 2})
    assert "- Outcome: Mismatch" in other, other
    assert "- Observed result: exit 1; passed 1, failed 1" in other


@_linux_only
def test_observer_does_not_run_when_the_answer_is_already_fixed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "tree"
    head, tree_id = _repo(
        root, {"test_a.py": "def test_a():\n    assert True\n", "test_b.py": "def test_b():\n    assert True\n"}
    )

    def forbidden(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("the candidate must not run")

    monkeypatch.setattr(obs, "_run_bounded", forbidden)
    argv = [*_PREFIX, "tests/test_a.py", "-q"]
    # An environment value that cannot be reproduced.
    env = _run_case(
        monkeypatch, root, head, tree_id, argv, ["tests/test_a.py"], 0, {"passed": 1}, {"pythonpath_set": True}
    )
    assert "- Outcome: Environment differs" in env and "could not establish the required environment" in env
    # A command outside the supported forms.
    odd = _run_case(
        monkeypatch,
        root,
        head,
        tree_id,
        [*_PREFIX, "tests/test_a.py", "-ptests.plugin"],
        ["tests/test_a.py"],
        0,
        {"passed": 1},
    )
    assert "- Outcome: Not re-runnable" in odd and "outside the supported command forms" in odd
    # The claimed tree is not this tree.
    other = _run_case(monkeypatch, root, head, "e" * 40, argv, ["tests/test_a.py"], 0, {"passed": 1})
    assert "could not be bound to this head and tree" in other


@_linux_only
def test_observer_never_runs_when_the_sandbox_is_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "tree"
    head, tree_id = _repo(root, {"test_a.py": "def test_a():\n    assert True\n"})
    marker = tmp_path / "ran"
    monkeypatch.setattr(obs, "_preflight", lambda *args, **kwargs: "bwrap: refused")
    monkeypatch.setattr(obs, "_run_bounded", lambda *a, **k: marker.write_text("x"))
    text = _run_case(
        monkeypatch, root, head, tree_id, [*_PREFIX, "tests/test_a.py", "-q"], ["tests/test_a.py"], 0, {"passed": 1}
    )
    assert not marker.exists()
    assert "- Outcome: Not re-runnable" in text and "The observer could not complete a comparable check." in text
    # Nothing was launched or seen, so the observed cells stay blank while the claimed ones are filled.
    assert "- Observed check:\n" in text and "- Observed result:\n" in text
    assert "- Claimed check: python3 -m pytest" in text


# --- one bounded launch ------------------------------------------------------


@_linux_only
def test_closed_output_is_not_completion_and_the_child_is_awaited() -> None:
    program = "import os, time; os.close(1); os.close(2); time.sleep(1.2); raise SystemExit(3)"
    start = time.monotonic()
    ran = obs._run_bounded([sys.executable, "-c", program], seconds=20)
    assert ran.complete and ran.code == 3 and time.monotonic() - start >= 1.0


@_linux_only
def test_one_deadline_covers_output_and_exit() -> None:
    # Output ends at once but the exit comes after the deadline: incomplete, with no exit code.
    program = "import os, time; os.close(1); os.close(2); time.sleep(30)"
    start = time.monotonic()
    ran = obs._run_bounded([sys.executable, "-c", program], seconds=1)
    assert not ran.complete and ran.code is None and time.monotonic() - start < 10
    # Output that never ends is cut by the same deadline.
    ran = obs._run_bounded([sys.executable, "-c", "import time\nwhile True:\n    time.sleep(0.1)"], seconds=1)
    assert not ran.complete and ran.code is None


@_linux_only
def test_output_limit_is_incomplete() -> None:
    ran = obs._run_bounded([sys.executable, "-c", "print('x' * 100000)"], seconds=20, limit=1000)
    assert not ran.complete and ran.code is None and len(ran.output) <= 1000 + 65536


@_linux_only
def test_descendants_do_not_outlive_the_call(tmp_path: Path) -> None:
    pid_file = tmp_path / "pid"
    program = (
        "import subprocess, sys\n"
        f"child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(child.pid))\n"
        "raise SystemExit(0)"
    )
    ran = obs._run_bounded([sys.executable, "-c", program], seconds=2)
    assert not ran.complete  # the child still holds the output pipe, so the run never ends cleanly
    pid = int(pid_file.read_text(encoding="utf-8"))
    for _ in range(40):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        pytest.fail("the descendant is still running")


# --- real runs of the observer -------------------------------------------------


def _fixture_venv(root: Path) -> Path:
    """A trusted interpreter that carries its own copy of a package the candidate also ships."""
    venv.create(root, with_pip=False)
    site = next((root / "lib").glob("python*/site-packages"))
    (site / "fixturepkg").mkdir()
    (site / "fixturepkg" / "__init__.py").write_text('VERSION = "trusted"\n', encoding="utf-8")
    host = Path(pytest.__file__).resolve().parent.parent
    (site / "host.pth").write_text(f"{host}\n", encoding="utf-8")
    return root / "bin" / "python"


_VERSION_TEST = "import fixturepkg\n\n\ndef test_version():\n    assert fixturepkg.VERSION == 'candidate'\n"


@_linux_only
def test_candidate_source_wins_over_the_trusted_installation_anywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    if sys.platform != "linux" or shutil.which("bwrap") is None:
        pytest.skip("rerun-observe unavailable: bwrap executable not found on PATH")
    # The sandbox overlays /tmp, including any interpreter created under pytest's base directory there.
    trusted_venv = tempfile.TemporaryDirectory(prefix="rerun-trusted-venv-", dir="/var/tmp")
    request.addfinalizer(trusted_venv.cleanup)
    python = _fixture_venv(Path(trusted_venv.name))
    shown = subprocess.run(
        [str(python), "-c", "import fixturepkg; print(fixturepkg.VERSION)"], capture_output=True, text=True, check=True
    )
    assert shown.stdout.strip() == "trusted"  # the two versions really differ
    root = tmp_path / "tree"
    (root / "src" / "fixturepkg").mkdir(parents=True)
    (root / "src" / "fixturepkg" / "__init__.py").write_text('VERSION = "candidate"\n', encoding="utf-8")
    (root / "lib").mkdir()
    (root / "lib" / "test_outside.py").write_text(_VERSION_TEST, encoding="utf-8")
    head, tree_id = _repo(root, {"test_top.py": _VERSION_TEST})
    argv = [*_PREFIX, "tests/test_top.py", "lib/test_outside.py", "-q"]
    files = ["lib/test_outside.py", "tests/test_top.py"]
    text = _run_case(monkeypatch, root, head, tree_id, argv, files, 0, {"passed": 2}, python=python)
    assert "- Outcome: Match" in text, text
    assert "- Observed check: python3 -m pytest tests/test\\_top.py lib/test\\_outside.py -q" in text


@_linux_only
def test_selected_files_come_from_the_run_not_from_the_argv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _sandbox_ready()
    root = tmp_path / "tree"
    head, tree_id = _repo(
        root, {"test_a.py": "def test_alpha():\n    assert True\n", "test_b.py": "def test_beta():\n    assert True\n"}
    )
    # -k keeps only one of the two named files in the run, so the claimed file set is not what ran.
    argv = [*_PREFIX, "tests/test_a.py", "tests/test_b.py", "-k", "alpha", "-q"]
    text = _run_case(monkeypatch, root, head, tree_id, argv, ["tests/test_a.py", "tests/test_b.py"], 0, {"passed": 1})
    assert "- Outcome: Not re-runnable" in text and "The selected files could not be confirmed." in text
    # Required files that differ from what ran.
    other = _run_case(
        monkeypatch, root, head, tree_id, [*_PREFIX, "tests/test_a.py", "-q"], ["tests/test_b.py"], 0, {"passed": 1}
    )
    assert "- Outcome: Not re-runnable" in other and "The selected files could not be confirmed." in other
    # The same command is a match for the file set it really ran, even though the selectors name another file.
    ok = _run_case(monkeypatch, root, head, tree_id, argv, ["tests/test_a.py"], 0, {"passed": 1, "deselected": 1})
    assert "- Outcome: Match" in ok, ok


@_linux_only
def test_collection_error_and_empty_selection_are_never_a_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sandbox_ready()
    root = tmp_path / "tree"
    head, tree_id = _repo(
        root,
        {
            "test_bad.py": "import definitely_missing_module_for_fixture\n\n\ndef test_x():\n    assert True\n",
            "test_a.py": "def test_a():\n    assert True\n",
        },
    )
    broken = _run_case(
        monkeypatch, root, head, tree_id, [*_PREFIX, "tests/test_bad.py", "-q"], ["tests/test_bad.py"], 1, {"errors": 1}
    )
    assert "- Outcome: Not re-runnable" in broken, broken
    assert "Match" not in broken.split("- Outcome:")[1].splitlines()[0]
    empty = _run_case(
        monkeypatch,
        root,
        head,
        tree_id,
        [*_PREFIX, "tests/test_a.py", "-k", "nomatch", "-q"],
        ["tests/test_a.py"],
        0,
        {"passed": 1},
    )
    assert "- Outcome: Not re-runnable" in empty, empty


@_linux_only
def test_failed_assertions_and_subtests_follow_the_receipt_writer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _sandbox_ready()
    if int(pytest.__version__.split(".")[0]) < 9:
        pytest.skip("subtests are built in from pytest 9")
    root = tmp_path / "tree"
    text_sub = (
        "def test_sub(subtests):\n    for i in range(3):\n        with subtests.test(i=i):\n            assert i != 1\n\n\n"
        "def test_plain():\n    assert True\n"
    )
    head, tree_id = _repo(root, {"test_s.py": text_sub})
    argv = [*_PREFIX, "tests/test_s.py"]
    # No -q: the hosted format with its rule line, a short summary and passed subtests that are not counted again.
    text = _run_case(monkeypatch, root, head, tree_id, argv, ["tests/test_s.py"], 1, {"passed": 1, "failed": 2})
    assert "- Outcome: Match" in text, text
    assert "- Observed result: exit 1; passed 1, failed 2" in text


@_linux_only
def test_tree_must_be_unchanged_before_and_after(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _sandbox_ready()
    root = tmp_path / "tree"
    head, tree_id = _repo(root, {"test_a.py": "def test_a():\n    assert True\n"})
    real = obs._checkout_tree
    calls: list[int] = []

    def drifting(checkout: Path, wanted: str) -> str | None:
        calls.append(1)
        return real(checkout, wanted) if len(calls) < 3 else "f" * 40

    monkeypatch.setattr(obs, "_checkout_tree", drifting)
    text = _run_case(
        monkeypatch, root, head, tree_id, [*_PREFIX, "tests/test_a.py", "-q"], ["tests/test_a.py"], 0, {"passed": 1}
    )
    assert len(calls) == 3
    assert "- Outcome: Not re-runnable" in text and "The observer could not complete a comparable check." in text


@_linux_only
def test_unobserved_cells_stay_blank_when_nothing_ran(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "tree"
    head, tree_id = _repo(root, {"test_a.py": "def test_a():\n    assert True\n"})
    monkeypatch.setattr(obs, "_run_bounded", lambda *a, **k: pytest.fail("the candidate must not run"))
    argv = [*_PREFIX, "tests/test_a.py", "-q"]
    # A required environment setting the observer cannot apply.
    refused = _run_case(
        monkeypatch, root, head, tree_id, argv, ["tests/test_a.py"], 0, {"passed": 1}, {"pythonpath_set": True}
    )
    assert "- Outcome: Environment differs" in refused and "could not establish the required environment" in refused
    assert "- Observed check:\n" in refused and "- Observed result:\n" in refused
    assert "- Claimed check: python3" in refused and "- Claimed result: exit 0" in refused
    # An option string outside the fixed forms is also an environment refusal.
    odd = _run_case(
        monkeypatch,
        root,
        head,
        tree_id,
        argv,
        ["tests/test_a.py"],
        0,
        {"passed": 1},
        {"pythonpath_set": False, "PYTEST_ADDOPTS": "-ptests.plugin"},
    )
    assert "- Outcome: Environment differs" in odd and "- Observed check:\n" in odd
    # A tool that is genuinely missing from the trusted lookup path.
    monkeypatch.setattr(obs.shutil, "which", lambda *a, **k: None)
    missing = _run_case(monkeypatch, root, head, tree_id, argv, ["tests/test_a.py"], 0, {"passed": 1})
    assert "- Outcome: Not re-runnable" in missing and "could not complete a comparable check" in missing
    assert "- Observed check:\n" in missing and "- Observed result:\n" in missing
    assert (
        "::warning title=Independent re-run sandbox unavailable::Bubblewrap was not found." in capsys.readouterr().err
    )
