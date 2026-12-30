"""Linux tmpfs worker memory grant delivery tests (H4 PR3, issue #2615).

Uses pytest temp directories with injected /proc fdinfo/mountinfo readers so
every tmpfs, symlink, permission, mount-ID, and cleanup-retry path is verified
deterministically without touching real user runtime directories.
"""

from __future__ import annotations

import errno
import os
import stat
import sys
from pathlib import Path

import pytest

from brigade.run_grant_delivery import (
    DELIVERY_REFUSED_CODE,
    GRANT_SCHEMA,
    GRANTS_SUBDIR_NAME,
    INVALID_BEARER_CODE,
    INVALID_URL_CODE,
    MOUNT_MISMATCH_CODE,
    PERMISSION_REFUSED_CODE,
    SYMLINK_REFUSED_CODE,
    TMPFS_UNAVAILABLE_CODE,
    UNSUPPORTED_PLATFORM_CODE,
    DeliveryRefusal,
    LinuxTmpfsDeliveryBackend,
    normalize_hub_url,
    parse_fdinfo_mount_id,
    parse_mountinfo_fstype,
    read_grant_file,
    valid_worker_bearer,
)

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux tmpfs grant delivery tests")

_SAMPLE_BEARER = "brw." + ("A" * 43)
_MOUNTINFO_TMPFS = "42 23 0:30 / /run/user/1000 rw,nosuid,nodev - tmpfs tmpfs rw,size=1024k,mode=700\n"
_MOUNTINFO_EXT4 = "42 23 8:1 / /run/user/1000 rw,relatime - ext4 /dev/sda1 rw\n"


def _make_runtime_root(tmp_path: Path, mode: int = 0o700) -> Path:
    root = tmp_path / "runtime-root"
    root.mkdir(mode=mode)
    os.chmod(root, mode)
    return root


def _tmpfs_backend(
    runtime_root: Path,
    *,
    mount_id: int = 42,
    mountinfo: str = _MOUNTINFO_TMPFS,
    euid: int | None = None,
    platform: str = "linux",
    fdinfo_reader=None,
    unlink_fn=None,
) -> LinuxTmpfsDeliveryBackend:
    return LinuxTmpfsDeliveryBackend(
        runtime_root=runtime_root,
        platform=platform,
        euid=os.geteuid() if euid is None else euid,
        fdinfo_reader=fdinfo_reader or (lambda _fd: f"pos:\t0\nflags:\t02000000\nmnt_id:\t{mount_id}\n"),
        mountinfo_reader=lambda: mountinfo,
        unlink_fn=unlink_fn,
    )


def test_parse_proc_helpers() -> None:
    assert parse_fdinfo_mount_id("pos:\t0\nmnt_id:\t42\nino:\t7\n") == 42
    assert parse_fdinfo_mount_id("pos:\t0\n") is None
    assert parse_mountinfo_fstype(_MOUNTINFO_TMPFS, 42) == "tmpfs"
    assert parse_mountinfo_fstype(_MOUNTINFO_EXT4, 42) == "ext4"
    assert parse_mountinfo_fstype(_MOUNTINFO_TMPFS, 999) is None


def test_normalize_hub_url_and_bearer_validation() -> None:
    assert normalize_hub_url("https://Hub.Example.Test:3774/") == "https://hub.example.test:3774"
    assert normalize_hub_url("http://127.0.0.1:8787") == "http://127.0.0.1:8787"
    assert normalize_hub_url("http://localhost:8787/") == "http://localhost:8787"
    assert normalize_hub_url("http://[::1]:8787") == "http://[::1]:8787"

    for bad_url in (
        "",
        "http://hub.example.test:3774",
        "https://user:pass@hub.example.test:3774",
        "https://hub.example.test:3774/memory",
        "https://hub.example.test:3774?foo=1",
        "https://hub.example.test:3774#frag",
        "ftp://hub.example.test",
    ):
        with pytest.raises(DeliveryRefusal) as exc_info:
            normalize_hub_url(bad_url)
        assert exc_info.value.code == INVALID_URL_CODE

    assert valid_worker_bearer(_SAMPLE_BEARER)
    assert not valid_worker_bearer("brw.short")
    assert not valid_worker_bearer("node." + ("A" * 43))
    assert not valid_worker_bearer("brw." + ("!" * 43))


def test_stage_read_and_remove_happy_path(tmp_path: Path) -> None:
    root = _make_runtime_root(tmp_path)
    backend = _tmpfs_backend(root)

    handle = backend.stage(
        hub_url="https://hub.example.test:3774/",
        bearer=_SAMPLE_BEARER,
        grant_id="wmg-01TESTGRANT",
        repo="escoffier-labs/brigadestack",
        expires_ms=1_900_000_000_000,
    )

    assert handle.path.is_file()
    assert handle.dir_path == root / GRANTS_SUBDIR_NAME
    assert handle.mount_id == 42
    assert _SAMPLE_BEARER not in handle.handle_name
    assert stat.S_IMODE(handle.dir_path.stat().st_mode) == 0o700
    assert stat.S_IMODE(handle.path.stat().st_mode) == 0o600

    payload = read_grant_file(handle.path)
    assert payload.schema == GRANT_SCHEMA
    assert payload.hub_url == "https://hub.example.test:3774"
    assert payload.bearer == _SAMPLE_BEARER
    assert payload.grant_id == "wmg-01TESTGRANT"
    assert payload.repo == "escoffier-labs/brigadestack"
    assert payload.scope == "repo:escoffier-labs/brigadestack"
    assert payload.expires_ms == 1_900_000_000_000
    assert _SAMPLE_BEARER not in repr(payload)

    backend.remove(handle)
    assert not handle.path.exists()
    # Second remove is idempotent.
    backend.remove(handle)


def test_refuses_non_tmpfs_filesystem(tmp_path: Path) -> None:
    root = _make_runtime_root(tmp_path)
    backend = _tmpfs_backend(root, mountinfo=_MOUNTINFO_EXT4)

    with pytest.raises(DeliveryRefusal) as exc_info:
        backend.stage(
            hub_url="https://hub.example.test",
            bearer=_SAMPLE_BEARER,
            grant_id="wmg-1",
            repo="owner/repo",
            expires_ms=1_900_000_000_000,
        )
    assert exc_info.value.code == TMPFS_UNAVAILABLE_CODE
    assert _SAMPLE_BEARER not in str(exc_info.value)


def test_refuses_symlink_runtime_root_and_subdir_and_file(tmp_path: Path) -> None:
    real_root = _make_runtime_root(tmp_path)
    link_root = tmp_path / "link-root"
    link_root.symlink_to(real_root)
    backend = _tmpfs_backend(link_root)

    with pytest.raises(DeliveryRefusal) as exc_info:
        backend.stage(
            hub_url="https://hub.example.test",
            bearer=_SAMPLE_BEARER,
            grant_id="wmg-1",
            repo="owner/repo",
            expires_ms=1_900_000_000_000,
        )
    assert exc_info.value.code == SYMLINK_REFUSED_CODE

    # Symlinked grants subdirectory inside real runtime root.
    other_dir = tmp_path / "other"
    other_dir.mkdir(mode=0o700)
    (real_root / GRANTS_SUBDIR_NAME).symlink_to(other_dir)
    backend2 = _tmpfs_backend(real_root)
    with pytest.raises(DeliveryRefusal) as exc_info2:
        backend2.stage(
            hub_url="https://hub.example.test",
            bearer=_SAMPLE_BEARER,
            grant_id="wmg-1",
            repo="owner/repo",
            expires_ms=1_900_000_000_000,
        )
    assert exc_info2.value.code == SYMLINK_REFUSED_CODE

    # Symlinked grant file refused by read_grant_file.
    target = tmp_path / "real.json"
    target.write_text("{}", encoding="utf-8")
    os.chmod(target, 0o600)
    file_link = tmp_path / "link.json"
    file_link.symlink_to(target)
    with pytest.raises(DeliveryRefusal) as exc_info3:
        read_grant_file(file_link)
    assert exc_info3.value.code == SYMLINK_REFUSED_CODE


def test_refuses_permissive_modes_and_uid_mismatch(tmp_path: Path) -> None:
    wide_root = _make_runtime_root(tmp_path, mode=0o755)
    backend = _tmpfs_backend(wide_root)
    with pytest.raises(DeliveryRefusal) as exc_info:
        backend.stage(
            hub_url="https://hub.example.test",
            bearer=_SAMPLE_BEARER,
            grant_id="wmg-1",
            repo="owner/repo",
            expires_ms=1_900_000_000_000,
        )
    assert exc_info.value.code == PERMISSION_REFUSED_CODE

    strict_root = tmp_path / "strict-root"
    strict_root.mkdir(mode=0o700)
    os.chmod(strict_root, 0o700)
    wrong_uid_backend = _tmpfs_backend(strict_root, euid=os.geteuid() + 1)
    with pytest.raises(DeliveryRefusal) as exc_info2:
        wrong_uid_backend.stage(
            hub_url="https://hub.example.test",
            bearer=_SAMPLE_BEARER,
            grant_id="wmg-1",
            repo="owner/repo",
            expires_ms=1_900_000_000_000,
        )
    assert exc_info2.value.code == PERMISSION_REFUSED_CODE

    # Group-readable grant file refused by read_grant_file.
    good_backend = _tmpfs_backend(strict_root)
    handle = good_backend.stage(
        hub_url="https://hub.example.test",
        bearer=_SAMPLE_BEARER,
        grant_id="wmg-1",
        repo="owner/repo",
        expires_ms=1_900_000_000_000,
    )
    os.chmod(handle.path, 0o640)
    with pytest.raises(DeliveryRefusal) as exc_info3:
        read_grant_file(handle.path)
    assert exc_info3.value.code == PERMISSION_REFUSED_CODE
    good_backend.remove(handle)


def test_refuses_mount_id_change_between_root_and_subdir(tmp_path: Path) -> None:
    root = _make_runtime_root(tmp_path)
    calls = {"n": 0}

    def shifting_fdinfo(_fd: int) -> str:
        calls["n"] += 1
        mnt = 42 if calls["n"] == 1 else 99
        return f"mnt_id:\t{mnt}\n"

    backend = _tmpfs_backend(root, fdinfo_reader=shifting_fdinfo)
    with pytest.raises(DeliveryRefusal) as exc_info:
        backend.stage(
            hub_url="https://hub.example.test",
            bearer=_SAMPLE_BEARER,
            grant_id="wmg-1",
            repo="owner/repo",
            expires_ms=1_900_000_000_000,
        )
    assert exc_info.value.code == MOUNT_MISMATCH_CODE


def test_remove_retries_on_transient_ebusy(tmp_path: Path) -> None:
    root = _make_runtime_root(tmp_path)
    attempts = {"count": 0}

    def flaky_unlink(name: str, *, dir_fd: int) -> None:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise OSError(errno.EBUSY, "Device or resource busy")
        os.unlink(name, dir_fd=dir_fd)

    backend = _tmpfs_backend(root, unlink_fn=flaky_unlink)
    handle = backend.stage(
        hub_url="https://hub.example.test",
        bearer=_SAMPLE_BEARER,
        grant_id="wmg-retry",
        repo="owner/repo",
        expires_ms=1_900_000_000_000,
    )
    backend.remove(handle)
    assert attempts["count"] == 2
    assert not handle.path.exists()


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_non_linux_platform_fails_closed(tmp_path: Path, platform: str) -> None:
    root = _make_runtime_root(tmp_path)
    backend = _tmpfs_backend(root, platform=platform)
    with pytest.raises(DeliveryRefusal) as exc_info:
        backend.stage(
            hub_url="https://hub.example.test",
            bearer=_SAMPLE_BEARER,
            grant_id="wmg-1",
            repo="owner/repo",
            expires_ms=1_900_000_000_000,
        )
    assert exc_info.value.code == UNSUPPORTED_PLATFORM_CODE


def test_invalid_bearer_and_grant_id_refused(tmp_path: Path) -> None:
    root = _make_runtime_root(tmp_path)
    backend = _tmpfs_backend(root)
    with pytest.raises(DeliveryRefusal) as exc_info:
        backend.stage(
            hub_url="https://hub.example.test",
            bearer="not-a-worker-token",
            grant_id="wmg-1",
            repo="owner/repo",
            expires_ms=1_900_000_000_000,
        )
    assert exc_info.value.code == INVALID_BEARER_CODE

    with pytest.raises(DeliveryRefusal) as exc_info2:
        backend.stage(
            hub_url="https://hub.example.test",
            bearer=_SAMPLE_BEARER,
            grant_id="",
            repo="owner/repo",
            expires_ms=1_900_000_000_000,
        )
    assert exc_info2.value.code == DELIVERY_REFUSED_CODE
