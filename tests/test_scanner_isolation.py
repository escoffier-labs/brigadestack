"""Process containment tests for the scanner launcher."""

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from shutil import which

import pytest

from brigade import scanner_isolation
from brigade.work_cmd import constants, inbox_lock, scanners
from tests._posix import requires_scanner_descriptors

pytestmark = requires_scanner_descriptors


@pytest.fixture(autouse=True)
def _without_operator_credentials(monkeypatch):
    for name in (
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_ENTERPRISE_TOKEN",
        "GITHUB_ENTERPRISE_TOKEN",
        "GH_CONFIG_DIR",
        "SSH_AUTH_SOCK",
    ):
        monkeypatch.delenv(name, raising=False)


def _profile(target, script):
    path = target / "probe.py"
    path.write_text(script)
    return {"id": "probe", "command": shlex.join([sys.executable, str(path)]), "timeout": 15}


def _run(target, profile, **kwargs):
    run = scanners._scanner_run_one(target, profile, **kwargs)
    try:
        return run, json.loads((Path(run["path"]) / "receipt.json").read_bytes())
    finally:
        scanners._release_scanner_run_directory_authority(run)


def test_custom_scanner_refuses_when_containment_is_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner_isolation, "_containment_binary", lambda: None, raising=False)
    profile = _profile(tmp_path, "from pathlib import Path\nPath('spawned').touch()\n")
    run, receipt = _run(tmp_path, profile, force=True)
    assert not (tmp_path / "spawned").exists()
    assert run["status"] == receipt["status"] == "failed"
    assert receipt["containment_required"] is True
    assert receipt["containment_empty"] is receipt["descendants_reaped"] is False
    assert "containment" in receipt["error"]


def test_builtin_scanner_runs_without_containment(tmp_path, monkeypatch):
    profile = _profile(tmp_path, "from pathlib import Path\nPath('spawned').touch()\n")
    monkeypatch.setattr(constants, "SCANNER_DEFAULTS", ({**constants.SCANNER_DEFAULTS[0], **profile},))
    monkeypatch.setattr(scanner_isolation, "_containment_binary", lambda: None, raising=False)
    run, receipt = _run(tmp_path, constants.SCANNER_DEFAULTS[0])
    assert (tmp_path / "spawned").is_file()
    assert run["status"] == receipt["status"] == "completed"
    assert receipt["containment_required"] is receipt["containment_empty"] is False


def _require_namespace_runtime():
    if sys.platform != "linux":
        pytest.skip("requires Linux PID namespaces")
    binary = which("bwrap", path=os.defpath)
    if binary is None:
        pytest.skip("requires Bubblewrap")
    capability = subprocess.run(
        [
            binary,
            "--unshare-user",
            "--unshare-pid",
            "--disable-userns",
            "--cap-drop",
            "ALL",
            "--as-pid-1",
            "--bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--",
            sys.executable,
            "-I",
            "-S",
            "-c",
            "import os; assert os.getpid() == 1",
        ],
        env={},
        cwd="/",
        capture_output=True,
        timeout=5,
        check=False,
    )
    if capability.returncode:
        pytest.skip(capability.stderr.decode(errors="replace"))
    status = scanner_isolation.probe_isolation()
    assert status.available, status.reason


def test_custom_scanner_refuses_when_launcher_cannot_verify_namespace(tmp_path, monkeypatch):
    _require_namespace_runtime()
    # Keep the actual trusted launcher and bwrap, but omit PID namespace creation.
    original = scanner_isolation._containment_argv

    def without_pid_namespace(*args, **kwargs):
        argv = original(*args, **kwargs)
        argv.remove("--unshare-pid")
        argv.remove("--as-pid-1")
        proc_index = argv.index("--proc")
        del argv[proc_index : proc_index + 2]
        return argv

    monkeypatch.setattr(scanner_isolation, "_containment_argv", without_pid_namespace)
    profile = _profile(tmp_path, "from pathlib import Path\nPath('spawned').touch()\n")
    run, receipt = _run(tmp_path, profile)
    assert not (tmp_path / "spawned").exists()
    assert run["status"] == receipt["status"] == "failed"
    assert receipt["containment_empty"] is receipt["descendants_reaped"] is False
    assert "launcher could not verify" in receipt["error"]


def test_custom_scanner_reports_only_verified_cleanup(tmp_path):
    _require_namespace_runtime()
    profile = _profile(tmp_path, "print('scanner output')\n")
    run, receipt = _run(tmp_path, profile)
    assert run["status"] == receipt["status"] == "completed"
    assert receipt["stdout_summary"] == "scanner output"
    assert receipt["containment_empty"] is receipt["descendants_reaped"] is True


def test_custom_scanner_timeout_keeps_unverified_cleanup_false(tmp_path):
    _require_namespace_runtime()
    profile = _profile(tmp_path, "import time\ntime.sleep(20)\n")
    profile["timeout"] = 0.5
    run, receipt = _run(tmp_path, profile)
    assert run["status"] == receipt["status"] == "failed"
    assert receipt["timed_out"] is True
    assert receipt["containment_empty"] is receipt["descendants_reaped"] is False


@pytest.mark.parametrize("double_fork", [False, True])
def test_custom_scanner_reaps_detached_writer_in_real_namespace(tmp_path, double_fork):
    _require_namespace_runtime()
    lock_path = inbox_lock.inbox_writer_lock_path(tmp_path)
    with inbox_lock.inbox_writer_lock(tmp_path):
        pass

    profile = _profile(
        tmp_path,
        f"""
import fcntl, os, time
from pathlib import Path

assert os.getpid() > 1
assert not any(Path("/proc/self/fd", str(fd)).exists() for fd in range(3, 64))
assert not any(int(line.split()[1], 16) for line in Path("/proc/self/status").read_text().splitlines()
               if line.startswith(("CapEff:", "CapPrm:", "CapBnd:")))
if os.fork() == 0:
    os.setsid()
    if {double_fork!r} and os.fork():
        os._exit(0)
    for fd in (0, 1, 2):
        os.close(fd)
    with open({str(lock_path)!r}, "rb+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        Path("locked").touch()
        time.sleep(30)
deadline = time.monotonic() + 5
while not Path("locked").exists():
    assert time.monotonic() < deadline
    time.sleep(0.01)
""",
    )
    run, receipt = _run(tmp_path, profile)
    assert (tmp_path / "locked").is_file(), run
    assert run["status"] == receipt["status"] == "failed"
    assert receipt["containment_required"] is True
    assert receipt["containment_empty"] is receipt["descendants_reaped"] is True
    with inbox_lock.inbox_writer_lock(tmp_path, deadline_seconds=0.1):
        assert os.path.exists(lock_path)
