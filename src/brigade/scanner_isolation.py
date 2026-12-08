"""Linux scanner isolation with a verified PID-namespace lifetime."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from shutil import which

from . import proc

ISOLATION_FLAG = "--isolated-scanners"
ISOLATION_ENV = "BRIGADE_ISOLATED_SCANNERS"


@dataclass(frozen=True)
class IsolationStatus:
    available: bool
    reason: str
    platform: str
    method: str = ""


def isolation_requested(*, env: Mapping[str, str] | None = None, isolated: bool = False) -> bool:
    if isolated:
        return True
    environment = env if env is not None else os.environ
    return environment.get(ISOLATION_ENV) == "1"


def probe_isolation() -> IsolationStatus:
    """Check whether the launcher can run a trusted no-op with verified cleanup."""
    result, empty = run_contained([sys.executable, "-I", "-S", "-c", "pass"], cwd=Path("/"), env={}, timeout=5)
    if empty and result.code == 0:
        return IsolationStatus(
            True, "unprivileged PID and mount namespaces are available", sys.platform, "pid-namespace"
        )
    reason = result.stderr.strip() or "could not verify the scanner PID namespace"
    return IsolationStatus(False, reason, sys.platform)


def doctor_check() -> tuple[str, str, str]:
    status = probe_isolation()
    level = "OK" if status.available else "MANUAL" if status.platform.startswith("win") else "WARN"
    return (level, "security: scanner isolation", status.reason)


def _operator_hide_paths(*, env: Mapping[str, str] | None = None) -> list[Path]:
    from . import authority_key, component_paths

    paths: list[Path] = []
    try:
        paths.append(authority_key.authority_dir(env=env))
    except OSError:
        pass
    try:
        paths.append(Path(component_paths.data_root(env=env)) / "brigade" / "directory-authority")
    except ValueError:
        pass
    try:
        import pwd

        real_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        paths.append(real_home / ".config" / "brigade" / "authority")
        paths.append(real_home / ".local" / "share" / "brigade" / "directory-authority")
    except (ImportError, KeyError, OSError):
        pass
    unique: list[Path] = []
    seen: set[str] = set()
    for path in paths:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        unique.append(path)
    return unique


def prepare_isolation_covers(
    sandbox: Path,
    *,
    hide_paths: Sequence[Path] | None = None,
    env: Mapping[str, str] | None = None,
) -> list[tuple[Path, Path]]:
    """Create private read-only covers for existing authority directories."""
    hides = list(hide_paths) if hide_paths is not None else _operator_hide_paths(env=env)
    hide_root = sandbox / ".brigade-isolation-hides"
    pairs: list[tuple[Path, Path]] = []
    for index, path in enumerate(hides):
        if not path.is_dir():
            continue
        cover = hide_root / str(index)
        cover.mkdir(mode=0o700, parents=True)
        pairs.append((cover, path))
    return pairs


# With --as-pid-1 there is no bwrap exit notification from a separate scanner
# child. The outer bwrap monitor waits for PID 1 itself to exit. Linux kills
# and waits for the remaining namespace processes during that exit.
_NAMESPACE_INIT = """
import os
import subprocess
import sys
import time

pid_ns, mount_ns, drain = sys.argv[1:4]
with open("/proc/self/status") as status:
    fields = dict(line.strip().split(":", 1) for line in status if ":" in line)
if (
    os.getpid() != 1
    or os.stat("/proc/self/ns/pid").st_ino == int(pid_ns)
    or os.stat("/proc/self/ns/mnt").st_ino == int(mount_ns)
    or fields["NoNewPrivs"].strip() != "1"
    or any(int(fields[cap], 16) for cap in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
):
    sys.exit("scanner launcher could not verify an unprivileged PID and mount namespace")

try:
    code = subprocess.call(sys.argv[4:])
except FileNotFoundError as exc:
    print(exc, file=sys.stderr)
    sys.exit(127)
except OSError as exc:
    print(exc, file=sys.stderr)
    sys.exit(126)

deadline = time.monotonic() + float(drain)
while True:
    try:
        pid, _ = os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        sys.exit(code if code >= 0 else 128 - code)
    if time.monotonic() >= deadline:
        sys.exit("scanner descendants still running at the namespace drain deadline")
    if pid == 0:
        time.sleep(0.01)
"""


def _containment_binary() -> str | None:
    # The scanner's PATH and cwd must never select the containment launcher.
    binary = which("bwrap", path=os.defpath) if sys.platform == "linux" else None
    if binary is None or Path(binary).stat().st_mode & (stat.S_ISUID | stat.S_ISGID):
        return None
    return binary


def _containment_argv(
    binary: str,
    argv: Sequence[str],
    covers: Sequence[tuple[Path, Path]],
    *,
    status_fd: int,
    pid_ns: int,
    mount_ns: int,
    cwd: Path,
) -> list[str]:
    prefix = [
        binary,
        "--unshare-user",
        "--unshare-pid",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--as-pid-1",
        "--json-status-fd",
        str(status_fd),
        "--bind",
        "/",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]
    for cover, target in covers:
        prefix.extend(("--ro-bind", str(cover), str(target)))
    return [
        *prefix,
        "--chdir",
        str(cwd),
        "--",
        sys.executable,
        "-I",
        "-S",
        "-c",
        _NAMESPACE_INIT,
        str(pid_ns),
        str(mount_ns),
        str(proc.GROUP_DRAIN_SECONDS),
        *argv,
    ]


def _namespace_exited(reader: int, result: proc.Result, *, pid_ns: int, mount_ns: int) -> bool:
    """Read only the trusted outer monitor's private report."""
    if result.timed_out or result.incomplete_process_group or result.launch_failed:
        return False
    try:
        setup, exit_status = (json.loads(line) for line in os.read(reader, 4096).splitlines())
    except (OSError, ValueError):
        return False
    return (
        isinstance(setup, dict)
        and type(setup.get("pid-namespace")) is int
        and setup["pid-namespace"] != pid_ns
        and type(setup.get("mnt-namespace")) is int
        and setup["mnt-namespace"] != mount_ns
        and exit_status == {"exit-code": result.code}
    )


def run_contained(
    argv: Sequence[str], *, cwd: Path, env: dict[str, str], timeout: float, sandbox: Path | None = None
) -> tuple[proc.Result, bool]:
    """Run only after in-namespace checks and attest cleanup only after PID 1 exit."""
    try:
        binary = _containment_binary()
        if binary is None:
            raise OSError("unprivileged Bubblewrap on Linux is required for scanner process containment")
        pid_ns = os.stat("/proc/self/ns/pid").st_ino
        mount_ns = os.stat("/proc/self/ns/mnt").st_ino
        covers = prepare_isolation_covers(sandbox) if sandbox is not None else []
        reader, writer = os.pipe()
        try:
            os.set_blocking(reader, False)
            command = _containment_argv(
                binary, argv, covers, status_fd=writer, pid_ns=pid_ns, mount_ns=mount_ns, cwd=cwd
            )
            # bwrap closes its status fd on the namespace side before exec.
            # No lock descriptors or status fd reach the scanner itself.
            result = proc._launch_and_collect(
                command, subprocess.PIPE, timeout=timeout, env=env, cwd=Path("/"), pass_fds=(writer,)
            )
            return result, _namespace_exited(reader, result, pid_ns=pid_ns, mount_ns=mount_ns)
        finally:
            os.close(writer)
            os.close(reader)
    except OSError as exc:
        return proc.Result(code=126, stdout="", stderr=str(exc), launch_failed=True), False
