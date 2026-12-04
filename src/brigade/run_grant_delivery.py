"""Private Linux tmpfs delivery for a single worker memory grant."""

import base64
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
import os
from pathlib import Path
import re
import secrets
import stat
import sys


class DeliveryRefusal(Exception):
    """The worker grant could not be delivered or read safely."""


class CleanupRefusal(DeliveryRefusal):
    """The private grant path still needs cleanup."""

    def __init__(self, path: Path) -> None:
        super().__init__("worker grant delivery cleanup is unavailable")
        self.path = path


_ATTEMPT = re.compile(r"brigade-run-grant-[0-9a-f]{32}(?:\.([A-Za-z0-9_-]{1,200}))?")
PATH_ENV = "BRIGADE_WORKER_GRANT_PATH"
_BEARER = re.compile(rb"brw\.[A-Za-z0-9_-]{43}")
_FILE = "grant"
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _runtime_path() -> Path:
    return Path("/run/user") / str(os.geteuid())


def _on_tmpfs(fd: int) -> bool:
    # The mount ID identifies the opened file's mount even if the pathname
    # is renamed, removed or covered by a different mount after open.
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        mount_id = next((line.split()[1] for line in info if line.startswith("mnt_id:")), None)
    if mount_id is None:
        return False
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as mounts:
        for line in mounts:
            mount, _, filesystem = line.partition(" - ")
            if mount.split()[0] == mount_id:
                return filesystem.split()[:1] == ["tmpfs"]
    return False


def _check(fd: int, *, directory: bool) -> os.stat_result:
    opened = os.fstat(fd)
    check_type, mode = (stat.S_ISDIR, 0o700) if directory else (stat.S_ISREG, 0o600)
    if (
        not check_type(opened.st_mode)
        or opened.st_uid != os.geteuid()
        or stat.S_IMODE(opened.st_mode) != mode
        or not _on_tmpfs(fd)
    ):
        raise DeliveryRefusal("worker grant delivery is unverified")
    return opened


@contextmanager
def _open_runtime() -> Iterator[int]:
    if sys.platform != "linux":
        raise DeliveryRefusal("worker grant delivery requires Linux")
    fd = os.open("/", _DIR_FLAGS)
    try:
        for component in _runtime_path().parts[1:]:
            child = os.open(component, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        _check(fd, directory=True)
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _attempt_dir(runtime: int, name: str) -> Iterator[int]:
    fd = os.open(name, _DIR_FLAGS, dir_fd=runtime)
    try:
        _check(fd, directory=True)
        yield fd
    finally:
        os.close(fd)


def cleanup_name(name: str) -> None:
    cleanup(_runtime_path() / name / _FILE)


def cleanup(path: Path) -> None:
    """Retry removal using verified directory descriptors."""
    name = path.parent.name
    if path.parent.parent != _runtime_path() or path.name != _FILE or not _ATTEMPT.fullmatch(name):
        raise CleanupRefusal(path)
    try:
        with _open_runtime() as runtime:
            _remove_attempt(runtime, name)
    except (OSError, DeliveryRefusal):
        raise CleanupRefusal(path) from None


def _remove_attempt(runtime: int, name: str) -> None:
    try:
        with _attempt_dir(runtime, name) as attempt:
            try:
                os.unlink(_FILE, dir_fd=attempt)
            except FileNotFoundError:
                pass
        os.rmdir(name, dir_fd=runtime)
    except FileNotFoundError:
        pass


def stage(bearer: str, *, hub: str = "", remember: Callable[[str], None] | None = None) -> AbstractContextManager[Path]:
    """Store only the bearer and remove the private delivery path on exit."""

    @contextmanager
    def staged() -> Iterator[Path]:
        delivering = True
        try:
            data = bearer.encode("ascii")
            if not _BEARER.fullmatch(data):
                raise DeliveryRefusal("invalid worker grant format")
            with _open_runtime() as runtime:
                name = "brigade-run-grant-" + secrets.token_hex(16)
                if hub:
                    name += "." + base64.urlsafe_b64encode(hub.encode("ascii")).decode("ascii").rstrip("=")
                if not _ATTEMPT.fullmatch(name):
                    raise DeliveryRefusal("worker grant Hub identity is too long")
                if remember is not None:
                    remember(name)
                os.mkdir(name, 0o700, dir_fd=runtime)
                path = _runtime_path() / name / _FILE
                try:
                    with _attempt_dir(runtime, name) as attempt:
                        fd = os.open(_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=attempt)
                        with os.fdopen(fd, "wb") as handle:
                            _check(handle.fileno(), directory=False)
                            handle.write(data)
                    delivering = False
                    yield path
                finally:
                    try:
                        _remove_attempt(runtime, name)
                    except (OSError, DeliveryRefusal):
                        raise CleanupRefusal(path) from None
        except (OSError, UnicodeError):
            if not delivering:
                raise
            raise DeliveryRefusal("worker grant delivery is unavailable") from None

    return staged()


def resolve(path: Path) -> str:
    """Read the exact opened file after checking its type, owner and identity."""
    if path.parent.parent != _runtime_path() or path.name != _FILE or not _ATTEMPT.fullmatch(path.parent.name):
        raise DeliveryRefusal("invalid worker grant path")
    try:
        with _open_runtime() as runtime, _attempt_dir(runtime, path.parent.name) as attempt:
            expected = os.stat(_FILE, dir_fd=attempt, follow_symlinks=False)
            if not stat.S_ISREG(expected.st_mode):
                raise DeliveryRefusal("invalid worker grant file")
            fd = os.open(_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=attempt)
            with os.fdopen(fd, "rb") as handle:
                opened = _check(handle.fileno(), directory=False)
                if not os.path.samestat(expected, opened):
                    raise DeliveryRefusal("worker grant changed before open")
                data = handle.read(48)
                if not _BEARER.fullmatch(data):
                    raise DeliveryRefusal("invalid worker grant format")
                return data.decode("ascii")
    except OSError:
        raise DeliveryRefusal("worker grant file is unavailable") from None


def bound_hub(path: Path) -> str:
    """Recover the supervisor's endpoint from the verified delivery path."""
    match = _ATTEMPT.fullmatch(path.parent.name)
    if match is None or (encoded := match[1]) is None:
        raise DeliveryRefusal("worker grant has no Hub binding")
    try:
        return base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True).decode("ascii")
    except (ValueError, UnicodeError):
        raise DeliveryRefusal("invalid worker grant Hub identity") from None
