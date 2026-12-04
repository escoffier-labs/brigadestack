"""Exercise the Linux run-grant delivery filesystem boundary."""

import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile

import pytest

from brigade import run_grant_delivery as delivery

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux run grant delivery")


@pytest.fixture
def runtime(monkeypatch):
    if not Path("/dev/shm").is_dir():
        pytest.skip("no tmpfs stand-in")
    with tempfile.TemporaryDirectory(dir="/dev/shm") as entry:
        path = Path(entry)
        monkeypatch.setattr(delivery, "_runtime_path", lambda: path)
        with delivery._open_runtime():
            yield path


def test_run_grant_delivery_round_trip_and_cleanup(runtime):
    grant = "brw." + secrets.token_urlsafe(32)
    with delivery.stage(grant) as path:
        assert path.parent.parent == runtime
        assert path.parent.stat().st_mode & 0o777 == 0o700
        assert path.stat().st_mode & 0o777 == 0o600
        if not secrets.compare_digest(delivery.resolve(path), grant):
            pytest.fail("resolved bearer did not match the staged grant")
    assert not path.parent.exists()


def test_run_grant_delivery_cleans_up_on_abort(runtime):
    with pytest.raises(InterruptedError), delivery.stage("brw." + secrets.token_urlsafe(32)) as path:
        raise InterruptedError
    assert not path.parent.exists()


@pytest.mark.parametrize("kind", ["mode", "symlink", "directory", "fifo", "parent-mode", "missing"])
def test_run_grant_delivery_refuses_unsafe_path(runtime, kind):
    with delivery.stage("brw." + secrets.token_urlsafe(32)) as path:
        if kind == "mode":
            path.chmod(0o640)
        elif kind == "parent-mode":
            path.parent.chmod(0o750)
        else:
            path.unlink()
            if kind == "symlink":
                path.symlink_to(runtime / "other")
            elif kind == "directory":
                path.mkdir()
            elif kind == "fifo":
                os.mkfifo(path)
        try:
            with pytest.raises(delivery.DeliveryRefusal):
                delivery.resolve(path)
        finally:
            if kind == "parent-mode":
                path.parent.chmod(0o700)
            if kind == "directory":
                shutil.rmtree(path)


def test_run_grant_delivery_refuses_persistent_runtime(tmp_path, monkeypatch):
    monkeypatch.setattr(delivery, "_runtime_path", lambda: tmp_path)
    tmp_path.chmod(0o700)
    with pytest.raises(delivery.DeliveryRefusal), delivery.stage("brw." + secrets.token_urlsafe(32)):
        pytest.fail("grant delivery proceeded")
    assert list(tmp_path.iterdir()) == []


def test_run_grant_delivery_refuses_identity_change(runtime, monkeypatch):
    with delivery.stage("brw." + secrets.token_urlsafe(32)) as path:
        original = delivery._check

        def changed(fd, *, directory):
            result = original(fd, directory=directory)
            if directory:
                return result
            fields = list(result)
            fields[1] += 1
            return os.stat_result(fields)

        monkeypatch.setattr(delivery, "_check", changed)
        with pytest.raises(delivery.DeliveryRefusal, match="changed before open"):
            delivery.resolve(path)


def test_run_grant_delivery_refuses_wrong_owner(runtime, monkeypatch):
    with delivery.stage("brw." + secrets.token_urlsafe(32)) as path:
        original = os.fstat

        def wrong_owner(fd):
            fields = list(original(fd))
            if fields[0] & 0o170000 == 0o100000:
                fields[4] += 1
            return os.stat_result(fields)

        monkeypatch.setattr(os, "fstat", wrong_owner)
        with pytest.raises(delivery.DeliveryRefusal, match="unverified"):
            delivery.resolve(path)
