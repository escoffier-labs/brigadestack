"""Exercise the standalone preview without invoking Brigade's usual entry point."""

import hashlib
import os
import subprocess
import sys

MODULE = "brigade.consent_preview"
BANNER = b"Local preview only. Sends nothing and accepts no answer.\n\n"


def test_preview_prints_exact_approved_prompt():
    result = subprocess.run(
        [sys.executable, "-m", MODULE],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=10,
    )

    banner, separator, prompt = result.stdout.partition(b"\n\n")
    assert banner + separator == BANNER
    # SHA-256 of the text block, including its final newline, from
    # issue #1861, comment 6810161482.
    assert hashlib.sha256(prompt).hexdigest() == "a883c1489ae28f2361aa80b48936c4278f6ed341772ac3ea22315bf6419868ac"
    assert result.stderr == b""


def test_preview_completes_without_reading_stdin():
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import os
import runpy
import sys
from unittest.mock import Mock

real_read = os.read
def read(fd, size):
    assert fd != 0, "preview read stdin"
    return real_read(fd, size)

os.read = read
stdin = Mock(spec=[])
sys.stdin = sys.__stdin__ = stdin
runpy.run_module("brigade.consent_preview", run_name="__main__")
assert stdin.mock_calls == []
""",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=10,
    )


def test_preview_skips_cli_startup_network_and_subprocesses():
    subprocess.run(
        [
            sys.executable,
            "-c",
            """
import runpy
import sys

attempts = []
def audit(event, args):
    if event.startswith("socket.") or event in {
        "subprocess.Popen", "_winapi.CreateProcess", "os.system",
        "os.exec", "os.fork", "os.forkpty", "os.posix_spawn", "os.spawn",
        "os.startfile", "os.startfile/2", "os.spawnve",
    }:
        attempts.append(event)
        raise AssertionError(event)

sys.addaudithook(audit)
runpy.run_module("brigade.consent_preview", run_name="__main__")
assert not attempts, attempts
assert "brigade.cli" not in sys.modules
""",
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=10,
    )


def test_preview_leaves_disposable_user_directories_unchanged(tmp_path):
    env = os.environ.copy()
    for name in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "BRIGADE_HOME"):
        directory = tmp_path / name
        directory.mkdir()
        (directory / "sentinel").write_bytes(b"keep me")
        env[name] = str(directory)

    def snapshot():
        return {
            path.relative_to(tmp_path): path.read_bytes() if path.is_file() else None for path in tmp_path.rglob("*")
        }

    before = snapshot()
    subprocess.run(
        [sys.executable, "-m", MODULE],
        cwd=tmp_path,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        timeout=10,
    )

    assert snapshot() == before
