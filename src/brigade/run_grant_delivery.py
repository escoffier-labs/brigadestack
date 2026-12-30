"""Per-attempt Hub worker memory grant delivery (H4 PR3, issue #2615).

Tier 1 (Linux): stages a short-lived ``brw.*`` worker grant payload as a ``0600``
regular file inside a ``0700`` subdirectory under a verified ``tmpfs`` runtime
root (``/run/user/<uid>`` by default), using ``O_NOFOLLOW`` + ``dir_fd`` and
``/proc/self/fdinfo`` + ``/proc/self/mountinfo`` mount-ID verification.

Tier 2 (macOS / Windows, PR5 follow-up): fails closed with
``worker_memory_unsupported_platform`` so non-Linux hosts never fall back to
node credentials or pretend delivery succeeded.

Standard library only.
"""

from __future__ import annotations

import errno
import ipaddress
import json
import os
import re
import secrets
import stat
import sys
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

GRANT_SCHEMA = "brigade.worker_memory_grant.v1"
WORKER_GRANT_PATH_ENV = "BRIGADE_WORKER_GRANT_PATH"
TOKEN_PREFIX = "brw."
GRANTS_SUBDIR_NAME = "brigade-worker-grants"

UNSUPPORTED_PLATFORM_CODE = "worker_memory_unsupported_platform"
DELIVERY_REFUSED_CODE = "worker_memory_delivery_refused"
TMPFS_UNAVAILABLE_CODE = "worker_memory_tmpfs_unavailable"
SYMLINK_REFUSED_CODE = "worker_memory_symlink_refused"
PERMISSION_REFUSED_CODE = "worker_memory_permission_refused"
MOUNT_MISMATCH_CODE = "worker_memory_mount_mismatch"
INVALID_URL_CODE = "worker_memory_invalid_url"
INVALID_BEARER_CODE = "worker_memory_invalid_bearer"

_DIR_MODE = 0o700
_FILE_MODE = 0o600
_MAX_GRANT_FILE_BYTES = 16384
_REMOVE_RETRIES = 3
_REMOVE_RETRY_SLEEP_SECONDS = 0.02

_BEARER_RE = re.compile(r"^brw\.[A-Za-z0-9_-]{43}$")
_HANDLE_NAME_RE = re.compile(r"^grant-[0-9a-f]{32}\.json$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class DeliveryRefusal(RuntimeError):
    """Fail-closed grant delivery refusal. Never includes raw bearer bytes."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class DeliveryHandle:
    """Reference to a locally staged grant artifact (never contains bearer bytes)."""

    handle_name: str
    path: Path
    dir_path: Path
    mount_id: int | None = None


@dataclass(frozen=True)
class GrantPayload:
    """Validated payload read from a staged worker grant file."""

    hub_url: str
    bearer: str = field(repr=False)
    grant_id: str
    repo: str
    scope: str
    expires_ms: int
    schema: str = GRANT_SCHEMA


_HANDLE_NAME_RE = re.compile(r"^grant-[0-9a-f]{32}\.json$")


def generate_grant_handle_name() -> str:
    """Generate a random, bearer-free filename for a staged worker grant."""
    return f"grant-{secrets.token_hex(16)}.json"


def _valid_handle_name(name: str) -> bool:
    if not name or "/" in name or "\\" in name or name in {".", ".."}:
        return False
    if TOKEN_PREFIX in name:
        return False
    return _HANDLE_NAME_RE.fullmatch(name) is not None


class GrantDeliveryBackend(Protocol):
    """OS-specific transport for staging and removing a single-attempt bearer."""

    def stage(
        self,
        *,
        hub_url: str,
        bearer: str,
        grant_id: str,
        repo: str,
        expires_ms: int,
        handle_name: str | None = None,
    ) -> DeliveryHandle: ...

    def remove(self, handle: DeliveryHandle) -> None: ...


def is_platform_supported(platform: str | None = None) -> bool:
    """True on Linux (Tier 1); False on macOS/Windows until PR5 Tier 2 lands."""
    active = sys.platform if platform is None else platform
    return active == "linux"


def valid_worker_bearer(token: object) -> bool:
    """True when `token` matches the Hub's `brw.<43-char-base64url>` format."""
    return isinstance(token, str) and _BEARER_RE.fullmatch(token) is not None


def _is_loopback_host(host: str) -> bool:
    lower = host.lower()
    if lower == "localhost":
        return True
    try:
        return ipaddress.ip_address(lower).is_loopback
    except ValueError:
        return False


def normalize_hub_url(url: str) -> str:
    """Normalize a Hub endpoint URL to `scheme://host[:port]` for audience binding.

    Rejects userinfo, query strings, fragments, non-root paths, and plaintext
    `http://` on non-loopback hosts.
    """
    if not isinstance(url, str) or not url.strip():
        raise DeliveryRefusal(INVALID_URL_CODE, "hub_url must be a non-empty URL")
    parts = urllib.parse.urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in {"https", "http"}:
        raise DeliveryRefusal(INVALID_URL_CODE, "hub_url must use https (or http on loopback)")
    if parts.username is not None or parts.password is not None:
        raise DeliveryRefusal(INVALID_URL_CODE, "hub_url must not include userinfo")
    if parts.query or parts.fragment:
        raise DeliveryRefusal(INVALID_URL_CODE, "hub_url must not include query or fragment")
    if parts.path not in {"", "/"}:
        raise DeliveryRefusal(INVALID_URL_CODE, "hub_url must not include a path")
    host = parts.hostname
    if not host:
        raise DeliveryRefusal(INVALID_URL_CODE, "hub_url is missing a host")
    if scheme == "http" and not _is_loopback_host(host):
        raise DeliveryRefusal(INVALID_URL_CODE, "plaintext http hub_url is allowed on loopback only")
    try:
        port = parts.port
    except ValueError as exc:
        raise DeliveryRefusal(INVALID_URL_CODE, "hub_url has an invalid port") from exc
    formatted_host = f"[{host.lower()}]" if ":" in host else host.lower()
    if port is not None:
        return f"{scheme}://{formatted_host}:{port}"
    return f"{scheme}://{formatted_host}"


def parse_fdinfo_mount_id(text: str) -> int | None:
    """Extract `mnt_id` from `/proc/self/fdinfo/<fd>` contents."""
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip() == "mnt_id":
            raw = value.strip()
            try:
                return int(raw)
            except ValueError:
                return None
    return None


def parse_mountinfo_fstype(text: str, mount_id: int) -> str | None:
    """Return the filesystem type for `mount_id` from `/proc/self/mountinfo`."""
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        left_fields = left.split()
        right_fields = right.split()
        if not left_fields or not right_fields:
            continue
        try:
            line_id = int(left_fields[0])
        except ValueError:
            continue
        if line_id == mount_id:
            return right_fields[0]
    return None


def _default_fdinfo_reader(fd: int) -> str:
    return Path(f"/proc/self/fdinfo/{fd}").read_text(encoding="utf-8")


def _default_mountinfo_reader() -> str:
    return Path("/proc/self/mountinfo").read_text(encoding="utf-8")


def _close_quietly(fd: int | None) -> None:
    if fd is None or fd < 0:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    while written < len(data):
        count = os.write(fd, view[written:])
        if count <= 0:
            raise OSError("short write while staging worker grant")
        written += count


def _map_open_error(exc: OSError, label: str) -> DeliveryRefusal:
    if exc.errno == errno.ELOOP:
        return DeliveryRefusal(SYMLINK_REFUSED_CODE, f"{label} must not be a symlink")
    if exc.errno == errno.ENOTDIR:
        return DeliveryRefusal(SYMLINK_REFUSED_CODE, f"{label} must be a directory")
    if exc.errno in (errno.EACCES, errno.EPERM):
        return DeliveryRefusal(PERMISSION_REFUSED_CODE, f"{label} is not accessible")
    return DeliveryRefusal(TMPFS_UNAVAILABLE_CODE, f"{label} unavailable: {exc.strerror or exc}")


def _validate_grant_fields(
    *,
    hub_url: str,
    bearer: str,
    grant_id: str,
    repo: str,
    expires_ms: int,
) -> tuple[str, dict[str, object]]:
    normalized_url = normalize_hub_url(hub_url)
    if not valid_worker_bearer(bearer):
        raise DeliveryRefusal(INVALID_BEARER_CODE, "worker bearer has invalid format")
    if not isinstance(grant_id, str) or not grant_id.strip():
        raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "grant_id must be a non-empty string")
    if not isinstance(repo, str) or not repo.strip():
        raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "repo must be a non-empty string")
    if type(expires_ms) is not int or expires_ms <= 0:
        raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "expires_ms must be a positive integer")
    payload: dict[str, object] = {
        "schema": GRANT_SCHEMA,
        "hub_url": normalized_url,
        "bearer": bearer,
        "grant_id": grant_id,
        "repo": repo,
        "scope": f"repo:{repo}",
        "expires_ms": expires_ms,
    }
    return normalized_url, payload


class LinuxTmpfsDeliveryBackend:
    """Verified Linux `tmpfs` delivery backend under `/run/user/<uid>`.

    On non-Linux platforms, every operation fails closed with
    ``worker_memory_unsupported_platform``.
    """

    def __init__(
        self,
        *,
        runtime_root: Path | None = None,
        platform: str | None = None,
        euid: int | None = None,
        fdinfo_reader: Callable[[int], str] | None = None,
        mountinfo_reader: Callable[[], str] | None = None,
        unlink_fn: Callable[..., None] | None = None,
    ) -> None:
        self._runtime_root = runtime_root
        self._platform = sys.platform if platform is None else platform
        self._euid = euid
        self._fdinfo_reader = fdinfo_reader or _default_fdinfo_reader
        self._mountinfo_reader = mountinfo_reader or _default_mountinfo_reader
        self._unlink_fn = unlink_fn or os.unlink

    def _require_linux(self) -> int:
        if not is_platform_supported(self._platform):
            raise DeliveryRefusal(
                UNSUPPORTED_PLATFORM_CODE,
                f"worker memory grant delivery is not supported on {self._platform} (Linux tmpfs only in v1)",
            )
        if self._euid is not None:
            return self._euid
        geteuid = getattr(os, "geteuid", None)
        if geteuid is None:
            raise DeliveryRefusal(UNSUPPORTED_PLATFORM_CODE, "os.geteuid is unavailable on this platform")
        return int(geteuid())

    def _resolve_runtime_root(self, euid: int) -> Path:
        if self._runtime_root is not None:
            return self._runtime_root
        return Path("/run/user") / str(euid)

    def _read_mount_id(self, fd: int, label: str) -> int:
        try:
            raw = self._fdinfo_reader(fd)
        except OSError as exc:
            raise DeliveryRefusal(TMPFS_UNAVAILABLE_CODE, f"could not inspect fdinfo for {label}") from exc
        mount_id = parse_fdinfo_mount_id(raw)
        if mount_id is None:
            raise DeliveryRefusal(TMPFS_UNAVAILABLE_CODE, f"missing mount id for {label}")
        return mount_id

    def _verify_tmpfs_mount(self, mount_id: int, label: str) -> None:
        try:
            mountinfo = self._mountinfo_reader()
        except OSError as exc:
            raise DeliveryRefusal(TMPFS_UNAVAILABLE_CODE, f"could not read mountinfo for {label}") from exc
        fstype = parse_mountinfo_fstype(mountinfo, mount_id)
        if fstype != "tmpfs":
            raise DeliveryRefusal(
                TMPFS_UNAVAILABLE_CODE,
                f"{label} must reside on tmpfs (got {fstype or 'unknown'})",
            )

    def _verify_dir_fd(self, fd: int, *, euid: int, label: str, expected_mount_id: int | None = None) -> int:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise DeliveryRefusal(SYMLINK_REFUSED_CODE, f"{label} is not a directory")
        if st.st_uid != euid:
            raise DeliveryRefusal(PERMISSION_REFUSED_CODE, f"{label} is not owned by current user")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise DeliveryRefusal(PERMISSION_REFUSED_CODE, f"{label} must not be group/world accessible")
        mount_id = self._read_mount_id(fd, label)
        if expected_mount_id is not None and mount_id != expected_mount_id:
            raise DeliveryRefusal(MOUNT_MISMATCH_CODE, f"{label} mount id changed")
        return mount_id

    def stage(
        self,
        *,
        hub_url: str,
        bearer: str,
        grant_id: str,
        repo: str,
        expires_ms: int,
        handle_name: str | None = None,
    ) -> DeliveryHandle:
        euid = self._require_linux()
        if handle_name is None:
            resolved_handle_name = generate_grant_handle_name()
        else:
            if not _valid_handle_name(handle_name):
                raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "invalid grant handle name")
            resolved_handle_name = handle_name
        _, payload = _validate_grant_fields(
            hub_url=hub_url,
            bearer=bearer,
            grant_id=grant_id,
            repo=repo,
            expires_ms=expires_ms,
        )
        encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        runtime_root = self._resolve_runtime_root(euid)
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC

        root_fd: int | None = None
        grants_dir_fd: int | None = None
        file_fd: int | None = None
        created_name: str | None = None
        try:
            try:
                root_fd = os.open(os.fspath(runtime_root), dir_flags)
            except OSError as exc:
                raise _map_open_error(exc, "runtime root") from exc

            root_mount_id = self._verify_dir_fd(root_fd, euid=euid, label="runtime root")
            self._verify_tmpfs_mount(root_mount_id, "runtime root")

            try:
                os.mkdir(GRANTS_SUBDIR_NAME, _DIR_MODE, dir_fd=root_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise _map_open_error(exc, "grants directory") from exc

            try:
                grants_dir_fd = os.open(GRANTS_SUBDIR_NAME, dir_flags, dir_fd=root_fd)
            except OSError as exc:
                raise _map_open_error(exc, "grants directory") from exc

            self._verify_dir_fd(
                grants_dir_fd,
                euid=euid,
                label="grants directory",
                expected_mount_id=root_mount_id,
            )

            file_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC
            try:
                file_fd = os.open(resolved_handle_name, file_flags, _FILE_MODE, dir_fd=grants_dir_fd)
            except OSError as exc:
                raise _map_open_error(exc, "grant file") from exc
            created_name = resolved_handle_name

            os.fchmod(file_fd, _FILE_MODE)
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode):
                raise DeliveryRefusal(SYMLINK_REFUSED_CODE, "grant file is not a regular file")
            if st.st_uid != euid:
                raise DeliveryRefusal(PERMISSION_REFUSED_CODE, "grant file is not owned by current user")
            if stat.S_IMODE(st.st_mode) != _FILE_MODE:
                raise DeliveryRefusal(PERMISSION_REFUSED_CODE, "grant file mode must be 0600")
            if st.st_nlink != 1:
                raise DeliveryRefusal(SYMLINK_REFUSED_CODE, "grant file must not be hard-linked")
            file_mount_id = self._read_mount_id(file_fd, "grant file")
            if file_mount_id != root_mount_id:
                raise DeliveryRefusal(MOUNT_MISMATCH_CODE, "grant file mount id does not match runtime root")

            _write_all(file_fd, encoded)
            _close_quietly(file_fd)
            file_fd = None

            grants_dir_path = runtime_root / GRANTS_SUBDIR_NAME
            return DeliveryHandle(
                handle_name=resolved_handle_name,
                path=grants_dir_path / resolved_handle_name,
                dir_path=grants_dir_path,
                mount_id=root_mount_id,
            )
        except BaseException:
            _close_quietly(file_fd)
            if created_name is not None and grants_dir_fd is not None:
                try:
                    self._unlink_fn(created_name, dir_fd=grants_dir_fd)
                except OSError:
                    pass
            raise
        finally:
            _close_quietly(file_fd)
            _close_quietly(grants_dir_fd)
            _close_quietly(root_fd)

    def remove(self, handle: DeliveryHandle) -> None:
        euid = self._require_linux()
        if not _HANDLE_NAME_RE.fullmatch(handle.handle_name):
            raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "invalid grant handle name")

        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        dir_fd: int | None = None
        try:
            try:
                dir_fd = os.open(os.fspath(handle.dir_path), dir_flags)
            except FileNotFoundError:
                return
            except OSError as exc:
                raise _map_open_error(exc, "grants directory") from exc

            self._verify_dir_fd(
                dir_fd,
                euid=euid,
                label="grants directory",
                expected_mount_id=handle.mount_id,
            )

            last_exc: OSError | None = None
            for attempt in range(_REMOVE_RETRIES):
                try:
                    self._unlink_fn(handle.handle_name, dir_fd=dir_fd)
                    return
                except FileNotFoundError:
                    return
                except OSError as exc:
                    last_exc = exc
                    if exc.errno in (errno.EBUSY, errno.EAGAIN) and attempt + 1 < _REMOVE_RETRIES:
                        time.sleep(_REMOVE_RETRY_SLEEP_SECONDS)
                        continue
                    break
            raise DeliveryRefusal(
                DELIVERY_REFUSED_CODE,
                f"could not remove grant file: {last_exc.strerror if last_exc else 'unknown error'}",
            ) from last_exc
        finally:
            _close_quietly(dir_fd)


def read_grant_file(path: Path, *, euid: int | None = None) -> GrantPayload:
    """Read and validate a staged worker grant file with no-follow and mode checks."""
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC
    fd: int | None = None
    try:
        try:
            fd = os.open(os.fspath(path), flags)
        except OSError as exc:
            raise _map_open_error(exc, "grant file") from exc

        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DeliveryRefusal(SYMLINK_REFUSED_CODE, "grant file is not a regular file")
        if os.name == "posix":
            expected_uid = os.geteuid() if euid is None else euid
            if st.st_uid != expected_uid:
                raise DeliveryRefusal(PERMISSION_REFUSED_CODE, "grant file is not owned by current user")
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise DeliveryRefusal(PERMISSION_REFUSED_CODE, "grant file must not be group/world accessible")
        if st.st_size > _MAX_GRANT_FILE_BYTES:
            raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "grant file exceeds maximum allowed size")

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_GRANT_FILE_BYTES:
                raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "grant file exceeds maximum allowed size")
            chunks.append(chunk)
    finally:
        _close_quietly(fd)

    try:
        raw = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "grant file is not valid JSON") from exc
    if not isinstance(raw, dict):
        raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "grant file must contain a JSON object")
    if raw.get("schema") != GRANT_SCHEMA:
        raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "unexpected grant file schema")
    hub_url = normalize_hub_url(str(raw.get("hub_url") or ""))
    bearer = raw.get("bearer")
    if not valid_worker_bearer(bearer):
        raise DeliveryRefusal(INVALID_BEARER_CODE, "grant file contains an invalid bearer")
    assert isinstance(bearer, str)
    grant_id = raw.get("grant_id")
    repo = raw.get("repo")
    scope = raw.get("scope")
    expires_ms = raw.get("expires_ms")
    if not isinstance(grant_id, str) or not grant_id.strip():
        raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "grant file missing grant_id")
    if not isinstance(repo, str) or not repo.strip():
        raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "grant file missing repo")
    if scope != f"repo:{repo}":
        raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "grant file scope does not match repo")
    if type(expires_ms) is not int or expires_ms <= 0:
        raise DeliveryRefusal(DELIVERY_REFUSED_CODE, "grant file missing expires_ms")
    return GrantPayload(
        hub_url=hub_url,
        bearer=bearer,
        grant_id=grant_id,
        repo=repo,
        scope=scope,
        expires_ms=expires_ms,
        schema=GRANT_SCHEMA,
    )
