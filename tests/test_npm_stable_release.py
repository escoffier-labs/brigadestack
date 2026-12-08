"""Exercise the stable npm release qualification against read-only fixtures."""

import importlib.util
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "npm/feasibility/stable_release.py"
REPOSITORY = "escoffier-labs/brigadestack"
COMMIT = "a" * 40
TAG_OBJECT = "b" * 40
REF = "refs/tags/v12.0.34"


@pytest.fixture
def release():
    spec = importlib.util.spec_from_file_location("npm_stable_release", HELPER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def push():
    return {
        "repository": {"full_name": REPOSITORY, "id": 1238165856},
        "ref": REF,
        "created": True,
        "deleted": False,
        "forced": False,
        "after": TAG_OBJECT,
        "before": "0" * 40,
    }


@pytest.fixture
def context():
    return {
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REF_TYPE": "tag",
        "GITHUB_REF_PROTECTED": "true",
        "GITHUB_REF": REF,
        "GITHUB_REF_NAME": "v12.0.34",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REPOSITORY_ID": "1238165856",
        "GITHUB_SHA": COMMIT,
    }


@pytest.mark.parametrize("version", ["0.0.0", "1.2.3", "12.0.34"])
def test_accepts_canonical_push_with_lightweight_or_annotated_identity(release, push, context, version):
    tag = f"v{version}"
    ref = f"refs/tags/{tag}"
    for after in (COMMIT, TAG_OBJECT):
        assert (
            release.push_version(
                {**push, "ref": ref, "after": after},
                {**context, "GITHUB_REF": ref, "GITHUB_REF_NAME": tag},
                COMMIT,
                TAG_OBJECT,
            )
            == version
        )


@pytest.mark.parametrize("tag", ["1.2.3", "v01.2.3", "v1.2.3-rc.1", "v1.2.3+build", "v1.2", "v1/2.3.4", "v１.2.3"])
def test_rejects_noncanonical_refs(release, push, context, tag):
    ref = f"refs/tags/{tag}"
    with pytest.raises(ValueError, match="stable"):
        release.push_version(
            {**push, "ref": ref}, {**context, "GITHUB_REF": ref, "GITHUB_REF_NAME": tag}, COMMIT, TAG_OBJECT
        )


@pytest.mark.parametrize(
    "event_changes,context_changes,head,tag_object",
    [
        ({"created": False}, {}, COMMIT, TAG_OBJECT),
        ({"deleted": True}, {}, COMMIT, TAG_OBJECT),
        ({"forced": True}, {}, COMMIT, TAG_OBJECT),
        ({"before": COMMIT}, {}, COMMIT, TAG_OBJECT),
        ({"ref": "refs/tags/v12.0.35"}, {}, COMMIT, TAG_OBJECT),
        ({"repository": {"full_name": REPOSITORY, "id": 1}}, {}, COMMIT, TAG_OBJECT),
        ({}, {"GITHUB_REPOSITORY_ID": "1"}, COMMIT, TAG_OBJECT),
        ({}, {"GITHUB_REF_NAME": "v12.0.35"}, COMMIT, TAG_OBJECT),
        ({}, {"GITHUB_EVENT_NAME": "workflow_dispatch"}, COMMIT, TAG_OBJECT),
        ({}, {"GITHUB_REF_PROTECTED": "false"}, COMMIT, TAG_OBJECT),
        ({}, {}, "c" * 40, TAG_OBJECT),
        ({}, {}, COMMIT, "c" * 40),
    ],
)
def test_rejects_mismatched_push_and_checkout(release, push, context, event_changes, context_changes, head, tag_object):
    with pytest.raises(ValueError):
        release.push_version({**push, **event_changes}, {**context, **context_changes}, head, tag_object)


def test_attestation_requires_exact_workflow_ref_commit_and_repository(release, tmp_path, monkeypatch):
    manifest = tmp_path / release.MANIFEST
    manifest.write_bytes(b"signed release inventory")
    calls = []

    def verify(argv, **kwargs):
        calls.append(argv)
        return json.dumps(
            [{"verificationResult": {"signature": {"certificate": {"sourceRepositoryIdentifier": "1238165856"}}}}]
        )

    monkeypatch.setattr(subprocess, "check_output", verify)
    release.verify_attestation(manifest, REPOSITORY, REF, COMMIT)
    assert calls == [
        [
            "gh",
            "attestation",
            "verify",
            str(manifest),
            "--repo",
            REPOSITORY,
            "--signer-workflow",
            f"{REPOSITORY}/.github/workflows/publish.yml",
            "--source-ref",
            REF,
            "--source-digest",
            COMMIT,
            "--signer-digest",
            COMMIT,
            "--format",
            "json",
        ]
    ]


@pytest.mark.parametrize("result", ["[]", "invalid JSON", '[{"verificationResult": {}}]'])
def test_refuses_unverified_or_wrong_repository_attestation(release, tmp_path, monkeypatch, result):
    monkeypatch.setattr(subprocess, "check_output", lambda *args, **kwargs: result)
    with pytest.raises(ValueError, match="attestation"):
        release.verify_attestation(tmp_path / release.MANIFEST, REPOSITORY, REF, COMMIT)


def test_attestation_verifier_failure_is_terminal(release, tmp_path, monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(1, "gh")

    monkeypatch.setattr(subprocess, "check_output", fail)
    with pytest.raises(subprocess.CalledProcessError):
        release.verify_attestation(tmp_path / release.MANIFEST, REPOSITORY, REF, COMMIT)


def test_pending_release_retries_within_budget_and_times_out(release, monkeypatch):
    now = [0]
    monkeypatch.setattr(release.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(release.time, "sleep", lambda delay: now.__setitem__(0, now[0] + delay))
    calls = []

    def poll():
        calls.append(now[0])
        raise release.PendingRelease("waiting for published assets")

    with pytest.raises(ValueError, match="timed out"):
        release.wait_for(poll, deadline=31)
    assert calls == [0, 15, 30]


def test_wait_does_not_retry_invalid_evidence(release):
    def invalid():
        raise ValueError("release inventory changed")

    with pytest.raises(ValueError, match="inventory changed"):
        release.wait_for(invalid, deadline=release.time.monotonic() + 60)


@pytest.fixture
def qualified_assets(release, tmp_path, monkeypatch):
    import hashlib
    import sys

    identity = {
        "repository": REPOSITORY,
        "tag": "v12.0.34",
        "ref": REF,
        "version": "12.0.34",
        "commit": COMMIT,
        "tagObject": COMMIT,
    }
    files = tmp_path / "assets"
    files.mkdir()
    for component in release.provenance.COMPONENT_IDS:
        for platform in release.provenance.COMPONENT_PLATFORMS.get(component, release.provenance.SUPPORTED_PLATFORMS):
            name = component + "-" + platform + (".exe" if platform.startswith("windows-") else "")
            (files / name).write_bytes(name.encode())
    monkeypatch.setenv("GITHUB_REPOSITORY", REPOSITORY)
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/generate_component_manifest.py"),
            "--tag",
            identity["tag"],
            "--commit",
            COMMIT,
            "--assets-dir",
            str(files),
            "--output",
            str(files / release.MANIFEST),
            "--checksums-output",
            str(files / release.CHECKSUMS),
        ],
        check=True,
    )
    assets = []
    contents = {}
    for index, path in enumerate(sorted(files.iterdir()), 1):
        data = path.read_bytes()
        url = release.release_url(identity, path.name)
        assets.append(
            {
                "id": index,
                "name": path.name,
                "size": len(data),
                "state": "uploaded",
                "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                "browser_download_url": url,
            }
        )
        if path.name in {release.MANIFEST, release.CHECKSUMS}:
            contents[url] = (200, data.decode())
    tag_object = {"ref": REF, "object": {"type": "commit", "sha": COMMIT}}
    contents[f"https://api.github.com/repos/{REPOSITORY}"] = (200, '{"id":1238165856}')
    contents[f"https://api.github.com/repos/{REPOSITORY}/git/ref/tags/v12.0.34"] = (200, tag_object)
    published = {
        "id": 123,
        "tag_name": identity["tag"],
        "published_at": "2026-01-01T00:00:00Z",
        "draft": False,
        "prerelease": False,
        "assets": assets,
    }
    contents[f"https://api.github.com/repos/{REPOSITORY}/releases/tags/v12.0.34"] = (200, published)

    def fetch(url):
        status, data = contents.get(url, (404, ""))
        return status, data if isinstance(data, str) else json.dumps(data)

    monkeypatch.setattr(release, "fetch", fetch)
    return identity, published, tag_object, contents


@pytest.mark.parametrize(
    "tamper", [None, "state", "missing-asset", "asset-digest", "manifest", "checksums", "tag", "draft", "prerelease"]
)
def test_qualifies_only_exact_published_assets(release, qualified_assets, tmp_path, monkeypatch, tamper):
    identity, published, _, contents = qualified_assets
    # The attestation binary and its refusal paths are exercised separately. Keep the full production
    # manifest verifier, including the digest chain and the public release and tag lookups.
    monkeypatch.setattr(release, "verify_attestation", lambda *args: None)
    if tamper == "state":
        published["assets"][0]["state"] = "starter"
    elif tamper == "missing-asset":
        published["assets"].pop()
    elif tamper == "asset-digest":
        published["assets"][0]["digest"] = "sha256:" + "f" * 64
    elif tamper == "manifest":
        contents[release.release_url(identity, release.MANIFEST)] = (200, "{}")
    elif tamper == "checksums":
        contents[release.release_url(identity, release.CHECKSUMS)] = (200, "0" * 64 + " wrong\n")
    elif tamper == "tag":
        published["tag_name"] = "v12.0.35"
    elif tamper == "draft":
        published["draft"] = True
    elif tamper == "prerelease":
        published["prerelease"] = True
    if tamper is None:
        release.verify_published_assets(identity, release.published_release(identity), tmp_path)
    else:
        with pytest.raises(release.PendingRelease if tamper == "draft" else ValueError):
            release.verify_published_assets(identity, release.published_release(identity), tmp_path)


@pytest.mark.parametrize("change", ["release-id", "asset-id", "tag-movement", "became-draft"])
def test_publisher_recheck_refuses_changed_qualified_identity(release, qualified_assets, change):
    identity, published, tag_object, _ = qualified_assets
    snapshot = release.published_release(identity)
    if change == "release-id":
        published["id"] += 1
    elif change == "asset-id":
        published["assets"][0]["id"] += 100
    elif change == "tag-movement":
        tag_object["object"]["sha"] = TAG_OBJECT
    elif change == "became-draft":
        published["draft"] = True
    with pytest.raises(ValueError, match="moved|changed|no longer public"):
        release.require_same_release(identity, snapshot)


@pytest.mark.parametrize("change", [None, "missing", "yanked", "wrong-url", "wrong-version"])
def test_official_wheel_pin_uses_only_exact_version(release, qualified_assets, change):
    identity, _, _, contents = qualified_assets
    filename = "brigadestack-12.0.34-py3-none-any.whl"
    wheel = {
        "filename": filename,
        "url": "https://files.pythonhosted.org/packages/a1/b2/" + filename,
        "packagetype": "bdist_wheel",
        "yanked": False,
        "digests": {"sha256": "a" * 64},
    }
    reply = {"info": {"name": "brigadestack", "version": "12.0.34"}, "urls": [wheel]}
    contents["https://pypi.org/pypi/brigadestack/12.0.34/json"] = (200, reply)
    if change == "missing":
        reply["urls"].clear()
    elif change == "yanked":
        wheel["yanked"] = True
    elif change == "wrong-url":
        wheel["url"] = "https://pypi.example/" + filename
    elif change == "wrong-version":
        reply["info"]["version"] = "12.0.35"
    if change is None:
        assert release.wheel_pin(identity) == {"distribution": "brigadestack", "url": wheel["url"], "sha256": "a" * 64}
    else:
        with pytest.raises(release.PendingRelease if change == "missing" else ValueError):
            release.wheel_pin(identity)
