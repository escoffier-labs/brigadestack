"""Owned-process-group draining for supervised children.

A supervised run can leave descendants that are still finishing the run's own
output when the direct child exits. Draining waits, bounded, for them instead
of reaping the group mid-write, and keeps the leader's pid and process group id
reserved for the whole wait, so a recycled id can never be probed or signaled
(#2286).

A descendant that calls ``setsid`` leaves both the group and the session. The
leftover scan finds processes carrying the run's inherited environment token,
and ``kill_strays`` rechecks that token before signaling through a pinned pidfd.
Pipe matching is a best-effort detection signal. A descriptor can be shared
outside the run, so a pipe match provides neither containment nor proof of
ancestry. Linux paired trial cells use a fresh cgroup v2 instead.
"""

from __future__ import annotations

import errno
import os
import select
import signal
import subprocess
import sys
import time
import uuid
from collections.abc import Callable, Collection, Sequence
from pathlib import Path
from typing import IO, NamedTuple

from . import dirfd


def linux_cgroup_parent() -> Path:
    """Locate this process's cgroup on the standard Linux unified mount."""
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            scope = Path(line[3:])
            if scope.is_absolute() and ".." not in scope.parts:
                return Path("/sys/fs/cgroup").joinpath(*scope.parts[1:])
    raise OSError(errno.ENODEV, "the current cgroup v2 is unavailable")


_CGROUP_JOIN = r"""
import os, signal, sys
group, ready = map(int, sys.argv[1:3])
argv = sys.argv[3:]
try:
    with os.fdopen(os.open("cgroup.procs", os.O_WRONLY | os.O_NOFOLLOW, dir_fd=group), "wb") as procs:
        procs.write(b"0")
    with os.fdopen(os.open("cgroup.procs", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=group), "rb") as procs:
        if procs.read().split() != [str(os.getpid()).encode()]:
            os._exit(125)
    os.close(group)
    os.write(ready, b"1")
except OSError:
    os._exit(125)
os.close(ready)
for name in ("SIGPIPE", "SIGXFSZ"):
    if hasattr(signal, name):
        signal.signal(getattr(signal, name), signal.SIG_DFL)
try:
    # Keep Python startup's locale coercion out of the arm's allowlisted environment.
    with open("/proc/self/environ", "rb") as handle:
        env = dict(entry.partition(b"=")[::2] for entry in handle.read().split(b"\0") if entry.find(b"=") > 0)
    os.execvpe(argv[0], argv, env)
except OSError:
    os._exit(126)
"""


class CellCgroup:
    """Own a fresh cgroup and pin the kernel's kill file until teardown completes.

    Session changes, exec and forks inherit membership. This is lifecycle containment
    for cooperating workloads. Other code with the same delegation can move processes.
    """

    def __init__(self, path: Path, directory: int, killer: int) -> None:
        self.path = path
        self.directory = directory
        self.killer = killer

    @classmethod
    def create(cls) -> CellCgroup:
        path = linux_cgroup_parent() / f"brigade-cell-{uuid.uuid4().hex}"
        path.mkdir(mode=0o700)
        directory = killer = -1
        try:
            directory = os.open(path, dirfd.directory_flags())
            if os.fstat(directory).st_uid != os.geteuid():
                raise OSError(errno.EPERM, "cell cgroup ownership could not be verified")
            killer = os.open("cgroup.kill", os.O_WRONLY | os.O_NOFOLLOW, dir_fd=directory)
            group = cls(path, directory, killer)
            if group.populated():
                raise OSError(errno.EBUSY, "the new cell cgroup is populated")
        except BaseException:
            if killer != -1:
                os.close(killer)
            if directory != -1:
                os.close(directory)
            try:
                path.rmdir()
            except OSError:
                pass
            raise
        return group

    def launch(
        self, command: Sequence[str], pass_fds: tuple[int, ...], *, cwd: Path, env: dict[str, str]
    ) -> tuple[subprocess.Popen[bytes], int]:
        """Only the isolated Python joiner runs before the kernel confirms membership."""
        read_fd, ready = os.pipe()
        try:
            child: subprocess.Popen[bytes] = subprocess.Popen(
                [sys.executable, "-I", "-S", "-c", _CGROUP_JOIN, str(self.directory), str(ready), *command],
                cwd=cwd,
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                start_new_session=True,
                pass_fds=(*pass_fds, self.directory, ready),
            )
        except BaseException:
            os.close(read_fd)
            raise
        finally:
            os.close(ready)
        return child, read_fd

    @staticmethod
    def joined(ready: int, deadline: float) -> bool:
        """Read the joiner's acknowledgement on a pipe never inherited by the arm."""
        try:
            poller = select.poll()
            poller.register(ready, select.POLLIN | select.POLLHUP | select.POLLERR)
            while (remaining := deadline - time.monotonic()) > 0:
                if poller.poll(int(min(remaining, 0.05) * 1000)):
                    return os.read(ready, 1) == b"1"
        finally:
            os.close(ready)
        return False

    def kill(self) -> None:
        # cgroup.kill applies to the subtree and is atomic against concurrent fork and migration.
        if os.write(self.killer, b"1") != 1:
            raise OSError(errno.EIO, "the cell cgroup kill was incomplete")

    def populated(self) -> bool:
        fd = os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.directory)
        with os.fdopen(fd, "rb") as events:
            for line in events:
                if line in (b"populated 0\n", b"populated 1\n"):
                    return line == b"populated 1\n"
        raise OSError(errno.EIO, "cell cgroup population could not be verified")

    def close(self) -> None:
        try:
            if not os.path.samestat(os.fstat(self.directory), self.path.lstat()):
                raise OSError(errno.ESTALE, "the cell cgroup path changed")
            self.path.rmdir()
        finally:
            try:
                os.close(self.killer)
            finally:
                os.close(self.directory)

    @staticmethod
    def send_input(pipe: IO[bytes], message: str, deadline: float) -> None:
        """Send the prompt within the arm budget, including when the child never reads."""
        with pipe:
            fd = pipe.fileno()
            os.set_blocking(fd, False)
            poller = select.poll()
            poller.register(fd, select.POLLOUT)
            pending = memoryview(message.encode("utf-8"))
            while pending and (remaining := deadline - time.monotonic()) > 0:
                if not poller.poll(int(min(remaining, 0.05) * 1000)):
                    continue
                try:
                    pending = pending[os.write(fd, pending) :]
                except BlockingIOError:
                    continue
                except BrokenPipeError:
                    return

    def finish(
        self, child: subprocess.Popen[bytes] | None, *, joined: bool, deadline: float
    ) -> tuple[list[str], int | None]:
        """Kill, reap and verify the cell with only the original budget remaining."""
        errors: list[str] = []
        code: int | None = None
        # On missing acknowledgement only the direct, unreaped joiner might still be
        # outside the cgroup. Stop it before killing the subtree so it cannot migrate late.
        if child is not None and not joined:
            try:
                child.kill()
            except OSError:
                errors.append("joiner_kill")
        try:
            self.kill()
        except OSError:
            errors.append("kill")
        if child is not None:
            for pipe in (child.stdin, child.stdout):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        errors.append("pipe_close")
            try:
                code = child.wait(timeout=max(0, deadline - time.monotonic()))
            except (OSError, subprocess.TimeoutExpired):
                errors.append("reap")
        try:
            while self.populated():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    errors.append("populated")
                    break
                time.sleep(min(0.005, remaining))
        except OSError:
            errors.append("population_check")
        try:
            self.close()
        except OSError:
            errors.append("remove")
        return errors, code


def pipe_inodes(child: subprocess.Popen[bytes]) -> frozenset[int]:
    """The inodes of the pipes the arm inherited, read from our own ends while they are still open."""
    inodes = set()
    for pipe in (child.stdout, child.stderr):
        if pipe is None:
            continue
        try:
            target = os.readlink(f"/proc/self/fd/{pipe.fileno()}")
        except (OSError, ValueError):
            continue
        if target.startswith("pipe:[") and target.endswith("]"):
            try:
                inodes.add(int(target[6:-1]))
            except ValueError:
                continue
    return frozenset(inodes)


def poll_arm(
    child: subprocess.Popen[bytes], deadline: float, stderr_eof: Callable[[], bool], stderr_fault: Callable[[], bool]
) -> int | None:
    """Observe the leader and stderr after stdout stops, using the original work cutoff."""
    while True:
        code = child.poll()
        if stderr_fault() or (code is not None and stderr_eof()):
            return code
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return code
        time.sleep(min(0.005, remaining))


def drain_supported() -> bool:
    """Whether the leader's exit can be observed without reaping it."""
    return (
        os.name == "posix" and hasattr(os, "waitid") and bool(getattr(os, "WNOWAIT", 0)) and Path("/proc/self").is_dir()
    )


def observe_leader_exit(process: subprocess.Popen[bytes]) -> None:
    """Block until the direct child exits without reaping it, keeping its pid and pgid reserved."""
    try:
        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOWAIT)
    except OSError:
        # Already reaped, or the platform refused the observation: treat the
        # child as gone and let the drain fail closed if the group is alive.
        pass


class ProcessGroupUnreadable(OSError):
    """The process table could not be read, so group membership cannot be verified."""


def group_has_live_members(pgid: int) -> bool:
    """Whether any non-zombie process belongs to ``pgid``'s group or session.

    The leader starts a new session, so its pid is both the group and the
    session id. A descendant that moves to its own group with ``setpgid`` keeps
    that session id and still counts. A zombie cannot write, so a drained but
    deliberately unreaped leader does not count as a live member.
    """
    records = _member_records(pgid)
    if records is None:
        # The group's fate cannot be observed, so it is treated as alive.
        return True
    return bool(records)


def group_member_pids(pgid: int) -> list[int] | None:
    """Live (non-zombie) pids in ``pgid``'s group or session, or None when /proc is unreadable."""
    records = _member_records(pgid)
    if records is None:
        return None
    return [pid for pid, _ in records]


def _member_records(pgid: int) -> list[tuple[int, int]] | None:
    """(pid, starttime) for every live member, or None when the process table cannot be read."""
    if pgid <= 0:
        return []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return None
    try:
        return _members(entries, pgid)
    except OSError:
        # A member whose stat cannot be read makes the whole group unknown, never empty.
        return None


def _members(entries: list[str], pgid: int) -> list[tuple[int, int]]:
    if pgid <= 0:
        return []
    target = str(pgid).encode()
    members: list[tuple[int, int]] = []
    for entry in entries:
        if not entry.isdigit():
            continue
        fields = _stat_fields(int(entry))
        if fields is None or len(fields) <= 19:
            continue
        # The process name may contain ")", so the split in ``_stat_fields`` uses the last one.
        # Field 22 is starttime, which pins this pid to one process across the scan and the signal.
        if target not in (fields[2], fields[3]) or fields[0] == b"Z":
            continue
        try:
            started = int(fields[19])
        except ValueError:
            continue
        members.append((int(entry), started))
    return members


def _stat_fields(pid: int) -> list[bytes] | None:
    try:
        rest = Path(f"/proc/{pid}/stat").read_bytes().rpartition(b")")[2]
    except OSError as exc:
        if isinstance(exc, (FileNotFoundError, ProcessLookupError)) or exc.errno in (errno.ENOENT, errno.ESRCH):
            return None
        if isinstance(exc, PermissionError) and not _owned_by_us(pid):
            # Under hidepid=1 another user's stat is unreadable. Such a process cannot be signaled
            # by us, so it is not a member we could drain.
            return None
        raise ProcessGroupUnreadable(f"cannot read the process table for {pid}") from exc
    return rest.split()


def _owned_by_us(pid: int) -> bool:
    """Whether ``/proc/<pid>`` belongs to this user. An unknown owner counts as ours, so it fails closed."""
    try:
        return os.stat(f"/proc/{pid}").st_uid == os.getuid()
    except FileNotFoundError:
        return False  # The process is gone, so there is nothing to drain.
    except OSError:
        return True


def kill_group_members(pgid: int, sig: int) -> int:
    """Signal every live member of ``pgid``'s group or session; return how many were signaled.

    A descendant that called ``setpgid`` keeps the leader's session id, so a group kill alone misses
    it. Each candidate gets a pidfd before its stat is re-read. The signal goes through that
    descriptor only when the re-read still names the same group or session, the state is not a
    zombie, and starttime matches the scan, so a pid recycled in between can never be signaled.
    Raises ``ProcessGroupUnreadable`` when the process table cannot be read.
    """
    if pgid <= 0:
        return 0
    records = _member_records(pgid)
    if records is None:
        raise ProcessGroupUnreadable("the process table is unreadable")
    pidfd_open = getattr(os, "pidfd_open", None)
    pidfd_send_signal = getattr(signal, "pidfd_send_signal", None)
    if pidfd_open is None or pidfd_send_signal is None:
        return 0
    target = str(pgid).encode()
    signalled = 0
    for pid, started in records:
        try:
            descriptor = pidfd_open(pid)
        except OSError:
            continue
        try:
            fields = _stat_fields(pid)
            if fields is None or len(fields) <= 19:
                continue
            try:
                started_now = int(fields[19])
            except ValueError:
                continue
            if started_now != started or fields[0] == b"Z" or target not in (fields[2], fields[3]):
                continue
            try:
                pidfd_send_signal(descriptor, sig)
            except OSError:
                continue
            signalled += 1
        finally:
            try:
                os.close(descriptor)
            except OSError:
                pass
    return signalled


def wait_for_group(process: subprocess.Popen[bytes], timeout: float) -> bool:
    """Wait bounded for the group to have no live members; True when some outlived ``timeout``."""
    deadline = time.monotonic() + max(timeout, 0.0)
    while True:
        if not group_has_live_members(process.pid):
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return True
        time.sleep(min(0.02, remaining))


class PipeHolder(NamedTuple):
    """A pipe match without a confirmed token, with start time in ticks since boot."""

    pid: int
    start_time: int
    comm: bytes


def stray_processes(
    key: str,
    token: str,
    *,
    not_before: int | None = None,
    pipes: Collection[int] = (),
    root: Path | None = None,
    pipe_holders: set[PipeHolder] | None = None,
) -> list[tuple[int, int]] | None:
    """Return (pid, starttime) for live token carriers after the group and session drain.

    Pipe matching is a best-effort detection signal, independent of process age. A match without
    a confirmed token goes into ``pipe_holders`` for diagnostics. Descriptors can be shared across
    processes, so a match provides neither containment nor proof of ancestry (#2847).

    Return ``None`` when the process table is unreadable, or when a same-user process inside
    ``root`` started at or after ``not_before`` and its environment cannot be read. A pipe match
    without a confirmed token also returns ``None`` when no collection was supplied for reporting.
    """
    wanted = f"{key}={token}".encode()
    try:
        entries = os.listdir("/proc")
    except OSError:
        return None
    target = Path(os.path.realpath(root)) if root is not None else None
    mine = os.getpid()
    found: list[tuple[int, int]] = []
    unreadable = False
    try:
        for entry in entries:
            if not entry.isdigit() or int(entry) == mine:
                continue
            pid = int(entry)
            fields = _stat_fields(pid)
            if fields is None or len(fields) <= 19 or fields[0] in (b"Z", b"X", b"x"):
                continue
            try:
                started = int(fields[19])
            except ValueError:
                continue
            carries = _carries_token(pid, wanted)
            if carries is True:
                found.append((pid, started))
            elif _holds_pipe(pid, pipes):
                if pipe_holders is not None:
                    pipe_holders.add(PipeHolder(pid, started, _process_comm(pid, started)))
                else:
                    unreadable = True
            elif carries is None and (not_before is None or started >= not_before):
                unreadable |= target is not None and _inside(target, pid)
    except OSError:
        return None
    return None if unreadable else found


def _process_comm(pid: int, started: int) -> bytes:
    try:
        comm = Path(f"/proc/{pid}/comm").read_bytes().removesuffix(b"\n")
    except OSError:
        return b"[unavailable]"
    return comm if process_start_time(pid) == started else b"[unavailable]"


def kill_strays(
    records: Sequence[tuple[int, int]],
    sig: int,
    key: str,
    token: str,
) -> int:
    """Signal each recorded process through its pidfd, after re-reading its identity and ownership.

    The pidfd pins the process itself, so a recycled number cannot redirect the signal. The stat
    re-read drops a pid whose starttime moved or which became a zombie since the scan, and the
    environment re-read requires the run's token. Returns how many were signaled.
    Raises ``ProcessGroupUnreadable`` when the process table cannot be read.
    """
    wanted = f"{key}={token}".encode()
    pidfd_open = getattr(os, "pidfd_open", None)
    pidfd_send_signal = getattr(signal, "pidfd_send_signal", None)
    if pidfd_open is None or pidfd_send_signal is None:
        return 0
    signalled = 0
    for pid, started in records:
        try:
            descriptor = pidfd_open(pid)
        except OSError:
            continue
        try:
            fields = _stat_fields(pid)
            if fields is None or len(fields) <= 19:
                continue
            try:
                started_now = int(fields[19])
            except ValueError:
                continue
            if started_now != started or fields[0] in (b"Z", b"X", b"x"):
                continue
            if _carries_token(pid, wanted) is not True:
                continue
            try:
                pidfd_send_signal(descriptor, sig)
            except OSError:
                continue
            signalled += 1
        finally:
            try:
                os.close(descriptor)
            except OSError:
                pass
    return signalled


def _carries_token(pid: int, wanted: bytes) -> bool | None:
    """Whether ``pid`` holds the exact ``KEY=token`` entry. ``None`` when ours but unreadable."""
    try:
        environ = Path(f"/proc/{pid}/environ").read_bytes()
    except (FileNotFoundError, ProcessLookupError):
        return False
    except OSError:
        if _owned_by_us(pid):
            # A same-user process whose environ cannot be read is not confirmed quiet.
            return None
        return False  # Another user's process cannot be signaled by us, so it is not our stray.
    return wanted in environ.split(b"\0")


def _inside(root: Path, pid: int) -> bool:
    """Whether the process in ``pid`` runs with a working directory inside ``root``."""
    try:
        return Path(os.readlink(f"/proc/{pid}/cwd")).is_relative_to(root)
    except OSError:
        return False


def _holds_pipe(pid: int, inodes: Collection[int]) -> bool:
    """Whether any descriptor of ``pid`` is one of the listed pipes."""
    if not inodes:
        return False
    try:
        names = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return False
    for name in names:
        try:
            target = os.readlink(f"/proc/{pid}/fd/{name}")
        except OSError:
            continue
        if target.startswith("pipe:[") and target.endswith("]"):
            try:
                if int(target[6:-1]) in inodes:
                    return True
            except ValueError:
                continue
    return False


def process_start_time(pid: int) -> int | None:
    """The process starttime in clock ticks since boot, or None when it cannot be read."""
    try:
        fields = _stat_fields(pid)
    except ProcessGroupUnreadable:
        return None
    if fields is None or len(fields) <= 19:
        return None
    try:
        return int(fields[19])
    except ValueError:
        return None
