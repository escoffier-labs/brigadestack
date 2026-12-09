"""Controlled-invocation probe for the Bubblewrap sandbox the independent re-run observer will use.

Linux only. The test runs one harmless fixed program inside the sandbox and checks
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
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the sandbox probe is Linux only")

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
_ALLOWED_ENV = {"PATH", "HOME", "TMPDIR", "LANG", "PWD", "PYTHONDONTWRITEBYTECODE"}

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


def _sandbox_argv(bwrap: str, checkout: Path, program: list[str]) -> list[str]:
    """Bubblewrap argv: fresh namespaces, read-only system and checkout, scratch, empty environment."""
    prefix = _prefix()
    argv = [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--hostname",
        "sandbox",
        "--ro-bind",
        "/usr",
        "/usr",
    ]
    for name in _ROOT_LINKS:
        host = Path("/") / name
        if host.is_symlink():
            argv += ["--symlink", os.readlink(host), f"/{name}"]
        elif host.is_dir():
            argv += ["--ro-bind", str(host), f"/{name}"]
    if not _under_usr(prefix):
        argv += ["--ro-bind", str(prefix), str(prefix)]
    argv += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/scratch"]
    argv += ["--ro-bind", str(checkout), "/work"]
    git = checkout / ".git"
    if git.is_dir():
        argv += ["--tmpfs", "/work/.git"]
    elif git.exists():
        argv += ["--ro-bind", "/dev/null", "/work/.git"]
    for name, value in (
        ("PATH", "/usr/bin:/bin"),
        ("HOME", "/scratch"),
        ("TMPDIR", "/tmp"),
        ("LANG", "C.UTF-8"),
        ("PYTHONDONTWRITEBYTECODE", "1"),
    ):
        argv += ["--setenv", name, value]
    return [*argv, "--chdir", "/work", "--", *program]


def _run(argv: list[str], env: dict[str, str]) -> tuple[int, str, str]:
    """Run with a bound on time and output. A timeout or oversize output is a failure."""
    done = subprocess.run(
        argv,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=_TIMEOUT_SECONDS,
        check=False,
    )
    assert len(done.stdout) <= _OUTPUT_LIMIT and len(done.stderr) <= _OUTPUT_LIMIT
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


def _announce(capfd: pytest.CaptureFixture[str], line: str) -> None:
    """Write one line to the real stderr so it reaches the job log despite capture and xdist."""
    with capfd.disabled():
        os.write(2, (line + "\n").encode("utf-8", "replace"))


def _unavailable(capfd: pytest.CaptureFixture[str], diagnostic: str) -> None:
    text = _bounded(diagnostic)
    _announce(capfd, f"::warning title=Independent re-run sandbox unavailable::{text}")
    _announce(capfd, f"rerun-sandbox-probe: unavailable: {text}")
    pytest.skip(f"rerun-sandbox-probe unavailable: {text}")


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
    # Bubblewrap's own init process keeps the environment it was started with, and a sandboxed
    # program can read it through /proc/1/environ. So the trusted parent starts it with a minimal
    # environment. The canaries stay in this test process, which is what a runner step looks like.
    outer_env = {"PATH": "/usr/bin:/bin"}

    # Preflight with a no-op program. A native bwrap failure here means this host cannot sandbox.
    code, _, err = _run(_sandbox_argv(bwrap, checkout, [interpreter, "-I", "-S", "-c", "pass"]), outer_env)
    if code != 0:
        if err.lstrip().startswith("bwrap:"):
            _unavailable(capfd, err)
        pytest.fail(f"sandbox no-op failed after setup: exit {code}: {_bounded(err)}")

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
        code, out, err = _run(_sandbox_argv(bwrap, checkout, program), outer_env)
        assert code == 0, f"sandbox program failed: exit {code}: {_bounded(err)}"
        checks = json.loads(out)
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
