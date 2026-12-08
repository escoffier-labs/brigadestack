"""Installed build metadata used by verification evidence."""

import os
import stat
import sys

import pytest

from brigade import __version__, install_provenance


@pytest.fixture
def root(tmp_path, monkeypatch):
    site = tmp_path / "site-packages"
    site.mkdir()
    monkeypatch.setattr(install_provenance, "_package_root", lambda: site)
    monkeypatch.setattr(install_provenance, "_provenance", None)
    return site


@pytest.fixture
def dist_info(root):
    path = root / "brigadestack-1.2.3.dist-info"
    path.mkdir()
    return path


def expected(source, commit=None):
    return {"version": __version__, "source": source, "source_commit": commit}


@pytest.mark.parametrize(
    ("direct_url", "source", "commit"),
    [
        ('{"vcs_info": {"commit_id": "' + "a" * 40 + '"}}', "vcs", "a" * 40),
        ('{"vcs_info": {"commit_id": "' + "b" * 64 + '"}}', "vcs", "b" * 64),
        ('{"dir_info": {"editable": true}}', "editable", None),
        (None, "index", None),
        ('{"archive_info": {}}', "archive", None),
        ("{", "unknown", None),
        ("[]", "unknown", None),
        ('{"archive_info": false}', "unknown", None),
        ('{"dir_info": {"editable": 1}}', "unknown", None),
        ('{"vcs_info": {"commit_id": "' + "g" * 40 + '"}}', "unknown", None),
        ('{"vcs_info": {"commit_id": "' + "A" * 40 + '"}}', "unknown", None),
        ('{"vcs_info": {"commit_id": "abc"}}', "unknown", None),
    ],
)
def test_classifies_install_metadata(dist_info, direct_url, source, commit):
    if direct_url is not None:
        (dist_info / "direct_url.json").write_text(direct_url, encoding="utf-8")

    assert install_provenance.installed_build() == expected(source, commit)


def test_no_metadata_next_to_the_package_is_unknown(root):
    assert install_provenance.installed_build() == expected("unknown")


def test_metadata_elsewhere_on_the_module_path_is_ignored(root, tmp_path, monkeypatch):
    other = tmp_path / "elsewhere" / "brigadestack-9.9.9.dist-info"
    other.mkdir(parents=True)
    (other / "direct_url.json").write_text('{"vcs_info": {"commit_id": "' + "c" * 40 + '"}}', encoding="utf-8")
    monkeypatch.syspath_prepend(str(other.parent))

    assert install_provenance.installed_build() == expected("unknown")


def test_two_metadata_directories_are_unknown(root):
    for version in ("1.0.0", "2.0.0"):
        path = root / f"brigadestack-{version}.dist-info"
        path.mkdir()
        (path / "direct_url.json").write_text('{"vcs_info": {"commit_id": "' + "a" * 40 + '"}}', encoding="utf-8")

    assert install_provenance.installed_build() == expected("unknown")


def test_oversized_record_is_unknown(dist_info):
    commit = '{"vcs_info": {"commit_id": "' + "a" * 40 + '"}}'
    (dist_info / "direct_url.json").write_text(commit + " " * install_provenance.MAX_DIRECT_URL_BYTES, encoding="utf-8")

    assert install_provenance.installed_build() == expected("unknown")


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks and FIFOs need POSIX")
def test_linked_record_is_unknown(dist_info, tmp_path):
    target = tmp_path / "real.json"
    target.write_text('{"vcs_info": {"commit_id": "' + "a" * 40 + '"}}', encoding="utf-8")
    (dist_info / "direct_url.json").symlink_to(target)

    assert install_provenance.installed_build() == expected("unknown")


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks and FIFOs need POSIX")
def test_fifo_record_is_unknown_without_blocking(dist_info):
    os.mkfifo(dist_info / "direct_url.json")

    assert install_provenance.installed_build() == expected("unknown")


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks and FIFOs need POSIX")
def test_linked_metadata_directory_is_ignored(root, tmp_path):
    real = tmp_path / "real-dist-info"
    real.mkdir()
    (real / "direct_url.json").write_text('{"vcs_info": {"commit_id": "' + "a" * 40 + '"}}', encoding="utf-8")
    (root / "brigadestack-1.2.3.dist-info").symlink_to(real, target_is_directory=True)

    assert install_provenance.installed_build() == expected("unknown")


def test_unreadable_direct_url_is_unknown(dist_info):
    (dist_info / "direct_url.json").write_bytes(b"\xff")

    assert install_provenance.installed_build() == expected("unknown")


def test_package_root_is_the_directory_holding_the_brigade_package(tmp_path, monkeypatch):
    import brigade

    layout = tmp_path / "site-packages"
    package = layout / "brigade"
    package.mkdir(parents=True)
    detour = tmp_path / "detour"
    detour.mkdir()
    init = package / "__init__.py"
    init.write_text("", encoding="utf-8")
    # An unnormalized path proves the result is resolved, not echoed back.
    monkeypatch.setattr(brigade, "__file__", str(detour / ".." / "site-packages" / "brigade" / "__init__.py"))

    assert install_provenance._package_root() == layout.resolve()


def test_package_root_of_the_imported_package_holds_brigade():
    import brigade

    root = install_provenance._package_root()

    assert (root / "brigade" / "__init__.py").samefile(brigade.__file__)


def test_installed_build_reads_metadata_next_to_the_real_package_root(tmp_path, monkeypatch):
    import brigade

    layout = tmp_path / "site-packages"
    (layout / "brigade").mkdir(parents=True)
    (layout / "brigade" / "__init__.py").write_text("", encoding="utf-8")
    dist = layout / "brigadestack-1.2.3.dist-info"
    dist.mkdir()
    (dist / "direct_url.json").write_text('{"archive_info": {}}', encoding="utf-8")
    nested = layout / "brigade" / "brigadestack-9.9.9.dist-info"
    nested.mkdir()
    (nested / "direct_url.json").write_text('{"dir_info": {"editable": true}}', encoding="utf-8")
    monkeypatch.setattr(brigade, "__file__", str(layout / "brigade" / "__init__.py"))
    monkeypatch.setattr(install_provenance, "_provenance", None)

    assert install_provenance.installed_build() == expected("archive")


@pytest.fixture
def directory_reads(monkeypatch):
    """Record os.read calls made on a directory descriptor, passing every call through."""
    attempts = []
    real_read = os.read

    def spy(fd, length):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            attempts.append(fd)
        return real_read(fd, length)

    monkeypatch.setattr(install_provenance.os, "read", spy)
    return attempts


def test_directory_record_is_rejected_before_any_read(dist_info, directory_reads):
    (dist_info / "direct_url.json").mkdir()

    try:
        install_provenance._read_direct_url(dist_info)
    except ValueError as error:
        # The regular-file check fired; an attempted read would raise IsADirectoryError instead.
        assert "regular file" in str(error)
    except OSError:
        # Native Windows refuses to open a directory at all, so no descriptor exists to read.
        assert sys.platform == "win32"
    else:
        pytest.fail("a directory was accepted as direct_url.json")
    assert directory_reads == []


def test_directory_record_is_unknown_without_reading_it(dist_info, directory_reads):
    (dist_info / "direct_url.json").mkdir()

    assert install_provenance.installed_build() == expected("unknown")
    assert directory_reads == []


def test_repeated_calls_do_not_read_metadata_again(dist_info):
    path = dist_info / "direct_url.json"
    path.write_text('{"archive_info": {}}', encoding="utf-8")

    assert install_provenance.installed_build() == expected("archive")
    path.unlink()
    assert install_provenance.installed_build() == expected("archive")


def test_stamp_records_the_installed_build_for_a_fresh_run(monkeypatch):
    build = {"version": "0.0.1", "source": "index", "source_commit": None}
    monkeypatch.setattr(install_provenance, "_provenance", build)
    receipt: dict = {}
    install_provenance.stamp(receipt)
    assert receipt["brigade_install"] == build
    receipt["brigade_install"]["source"] = "changed"
    assert install_provenance.installed_build() == {"version": "0.0.1", "source": "index", "source_commit": None}


def test_stamp_copies_the_reused_receipts_build_not_the_current_one(monkeypatch):
    monkeypatch.setattr(install_provenance, "_provenance", {"version": "2", "source": "vcs", "source_commit": "b" * 40})
    original = {"version": "1", "source": "vcs", "source_commit": "a" * 40}
    receipt: dict = {}
    install_provenance.stamp(receipt, {"brigade_install": original})
    assert receipt["brigade_install"] == original
    assert receipt["brigade_install"] is not original


@pytest.mark.parametrize(
    ("stored", "copied"),
    [
        (
            {"version": "1", "source": "vcs", "source_commit": "a" * 40, "path": "<install-path>", "extra": 1},
            {"version": "1", "source": "vcs", "source_commit": "a" * 40},
        ),
        (
            {"version": "1", "source": "vcs", "source_commit": "not-a-commit"},
            {"version": "1", "source": "unknown", "source_commit": None},
        ),
        (
            {"version": 3, "source": "made-up", "source_commit": "a" * 40},
            {"version": None, "source": "unknown", "source_commit": None},
        ),
        (
            {"version": "1", "source": "archive", "source_commit": "a" * 40},
            {"version": "1", "source": "archive", "source_commit": None},
        ),
    ],
)
def test_stamp_copies_only_the_three_known_keys_on_reuse(stored, copied):
    receipt: dict = {}
    install_provenance.stamp(receipt, {"brigade_install": stored})
    assert receipt["brigade_install"] == copied


def test_stamp_leaves_no_field_when_the_reused_receipt_has_none(monkeypatch):
    monkeypatch.setattr(install_provenance, "_provenance", {"version": "2", "source": "vcs", "source_commit": "b" * 40})
    receipt: dict = {"brigade_install": {"version": "2"}}
    install_provenance.stamp(receipt, {})
    assert "brigade_install" not in receipt
