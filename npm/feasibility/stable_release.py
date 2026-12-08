#!/usr/bin/env python3
"""Qualify the published assets and wheel for one immutable stable tag push."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
import verify_component_manifest_provenance as provenance  # noqa: E402

MANIFEST = "component-manifest-v1.json"
CHECKSUMS = "checksums.txt"
STABLE_REF = re.compile(r"refs/tags/v((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2})")
COMMIT_SHA = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
WAIT_SECONDS = 45 * 60


class PendingRelease(Exception):
    """The release or wheel is not public yet."""


def push_version(event, env, head, tag_object):
    ref = env["GITHUB_REF"]
    match = STABLE_REF.fullmatch(ref)
    if not match:
        raise ValueError("expected a canonical stable tag refs/tags/vMAJOR.MINOR.PATCH")
    repository = event.get("repository", {})
    if (
        env["GITHUB_REPOSITORY"] not in provenance.ACCEPTED_REPOSITORIES
        or env["GITHUB_REPOSITORY_ID"] != str(provenance.REPOSITORY_ID)
        or repository.get("full_name") != env["GITHUB_REPOSITORY"]
        or repository.get("id") != provenance.REPOSITORY_ID
    ):
        raise ValueError("push does not identify the Brigade repository")
    if (
        env["GITHUB_EVENT_NAME"] != "push"
        or env["GITHUB_REF_TYPE"] != "tag"
        or env["GITHUB_REF_PROTECTED"] != "true"
        or env["GITHUB_REF_NAME"] != ref.removeprefix("refs/tags/")
        or event.get("ref") != ref
        or event.get("created") is not True
        or event.get("deleted") is not False
        or event.get("forced") is not False
        or event.get("before") != "0" * 40
    ):
        raise ValueError("expected the creation of the exact protected event tag")
    if (
        not COMMIT_SHA.fullmatch(head)
        or not COMMIT_SHA.fullmatch(tag_object)
        or env["GITHUB_SHA"] != head
        or event.get("after") not in {head, tag_object}
    ):
        raise ValueError("push, checkout and tag object identities do not match")
    return match[1]


def git(*args):
    return subprocess.check_output(["git", "-C", str(REPO), *args], text=True, timeout=20).strip()


def source_identity(env):
    ref = env["GITHUB_REF"]
    if not STABLE_REF.fullmatch(ref):
        raise ValueError("expected a canonical stable tag ref")
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())
    head = git("rev-parse", "HEAD")
    if git("rev-parse", f"{ref}^{{commit}}") != head or git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError("checkout must be clean at the peeled event tag commit")
    tag_object = git("rev-parse", ref)
    version = push_version(event, env, head, tag_object)
    project = tomllib.loads((REPO / "pyproject.toml").read_text())["project"]
    if project["name"] != "brigadestack" or project["version"] != version:
        raise ValueError("stable tag and checked-out Python version must agree")
    return {
        "repository": env["GITHUB_REPOSITORY"],
        "version": version,
        "ref": ref,
        "tag": env["GITHUB_REF_NAME"],
        "tagObject": tag_object,
        "commit": head,
        "registrySpec": f"brigadestack@{version}",
    }


def fetch(url):
    headers = {"User-Agent": "brigade-stable-npm-release/1.0"}
    if url.startswith("https://api.github.com/") and (token := os.environ.get("GH_TOKEN")):
        headers["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as response:
            data = response.read(4 * 1024 * 1024 + 1)
            if len(data) > 4 * 1024 * 1024:
                raise ValueError("release metadata exceeded its size limit")
            return response.status, data.decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, ""


def wait_for(operation, *, deadline):
    reason = "release qualification did not complete"
    while time.monotonic() < deadline:
        try:
            result = operation()
        except PendingRelease as exc:
            reason = str(exc)
        else:
            if time.monotonic() < deadline:
                return result
            break
        time.sleep(min(15, max(0, deadline - time.monotonic())))
    raise ValueError(f"timed out: {reason}")


def check_remote_tag(identity):
    repo = identity["repository"]
    ref = identity["ref"]
    errors = provenance.repository_identity_errors(repo, fetch)
    if errors:
        raise ValueError("; ".join(errors))
    status, body = fetch(f"https://api.github.com/repos/{repo}/git/ref/tags/{identity['tag']}")
    if status != 200:
        raise ValueError(f"event tag became unavailable: HTTP {status}")
    document = json.loads(body)
    if document.get("ref") != ref or document.get("object", {}).get("sha") != identity["tagObject"]:
        raise ValueError("remote tag moved from the checked-out event tag object")
    # The raw object ID commits to its target, including for annotated tags.


def published_release(identity):
    check_remote_tag(identity)
    repo, tag = identity["repository"], identity["tag"]
    status, body = fetch(f"https://api.github.com/repos/{repo}/releases/tags/{tag}")
    if status == 404:
        raise PendingRelease(f"waiting for GitHub release {tag}")
    if status != 200:
        raise ValueError(f"GitHub release lookup failed: HTTP {status}")
    release = json.loads(body)
    if release.get("tag_name") != tag or release.get("prerelease") is not False:
        raise ValueError("GitHub release does not match the stable event tag")
    if release.get("draft") is True:
        raise PendingRelease(f"waiting for draft release {tag} to become public")
    if release.get("draft") is not False or not release.get("published_at") or type(release.get("id")) is not int:
        raise ValueError("GitHub release has no published identity")
    assets = {}
    for asset in release["assets"]:
        name = asset["name"]
        checksum = asset.get("digest")
        if (
            not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", name)
            or name in assets
            or asset.get("state") != "uploaded"
            or type(asset.get("id")) is not int
            or type(asset.get("size")) is not int
            or asset["size"] <= 0
            or not isinstance(checksum, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", checksum)
            or asset.get("browser_download_url") != release_url(identity, name)
        ):
            raise ValueError(f"invalid or duplicate GitHub release asset: {name}")
        assets[name] = {"id": asset["id"], "size": asset["size"], "sha256": checksum.removeprefix("sha256:")}
    if len(assets) != 29 or not {MANIFEST, CHECKSUMS} <= assets.keys():
        raise ValueError("published release is missing the exact 29-asset inventory")
    return {"id": release["id"], "assets": assets}


def release_url(identity, name):
    return f"https://github.com/{identity['repository']}/releases/download/{identity['tag']}/{name}"


def verify_attestation(manifest, repository, ref, commit):
    result = subprocess.check_output(
        [
            "gh",
            "attestation",
            "verify",
            str(manifest),
            "--repo",
            repository,
            "--signer-workflow",
            f"{repository}/.github/workflows/publish.yml",
            "--source-ref",
            ref,
            "--source-digest",
            commit,
            "--signer-digest",
            commit,
            "--format",
            "json",
        ],
        text=True,
        timeout=90,
    )
    errors = provenance.attestation_repository_errors(result)
    if errors:
        raise ValueError("; ".join(errors))


def verify_published_assets(identity, snapshot, directory):
    assets = snapshot["assets"]
    manifest = directory / MANIFEST
    status, body = fetch(release_url(identity, MANIFEST))
    data = body.encode("utf-8")
    if (
        status != 200
        or len(data) != assets[MANIFEST]["size"]
        or hashlib.sha256(data).hexdigest() != assets[MANIFEST]["sha256"]
    ):
        raise ValueError("published component manifest does not match its release asset")
    manifest.write_bytes(data)
    verify_attestation(manifest, identity["repository"], identity["ref"], identity["commit"])
    document = json.loads(body)
    if (
        document.get("brigade_version") != identity["version"]
        or document.get("manifest_revision") != f"{identity['tag']}+{identity['commit']}"
        or any(c["source"]["release_tag"] != identity["tag"] for c in document["components"].values())
    ):
        raise ValueError("component manifest does not identify the exact event tag and commit")

    # The signed manifest and checksum inventory must agree with the published asset digests.
    # GitHub records each digest from its stored bytes. This requalifies the release without
    # borrowing success from a workflow attempt whose assets might differ.
    checksums_url = release_url(identity, CHECKSUMS)
    checksums_status, checksums = fetch(checksums_url)
    checksum_bytes = checksums.encode("utf-8")
    if (
        checksums_status != 200
        or len(checksum_bytes) != assets[CHECKSUMS]["size"]
        or hashlib.sha256(checksum_bytes).hexdigest() != assets[CHECKSUMS]["sha256"]
        or provenance.parse_checksums(checksums)
        != {name: asset["sha256"] for name, asset in assets.items() if name != CHECKSUMS}
    ):
        raise ValueError("published checksums do not match the qualified release inventory")

    def qualified_fetch(url):
        if url == checksums_url:
            return 200, checksums
        if url == release_url(identity, MANIFEST):
            return 200, body
        return fetch(url)

    errors = provenance.verify_manifest(manifest, fetch=qualified_fetch, expected_repository=identity["repository"])
    if errors:
        raise ValueError("; ".join(errors))
    for component in document["components"].values():
        for asset in component["assets"].values():
            published = assets[asset["asset_name"]]
            if (published["size"], published["sha256"]) != (asset["byte_size"], asset["sha256"]):
                raise ValueError("signed component asset differs from the qualified release inventory")


def wheel_pin(identity):
    version = identity["version"]
    filename = f"brigadestack-{version}-py3-none-any.whl"
    status, body = fetch(f"https://pypi.org/pypi/brigadestack/{version}/json")
    if status == 404:
        raise PendingRelease(f"waiting for the official PyPI wheel {filename}")
    if status != 200:
        raise ValueError(f"PyPI release lookup failed: HTTP {status}")
    release = json.loads(body)
    if release["info"]["name"] != "brigadestack" or release["info"]["version"] != version:
        raise ValueError("PyPI release does not match the event tag")
    wheels = [entry for entry in release["urls"] if entry["filename"] == filename]
    if not wheels:
        raise PendingRelease(f"waiting for the official PyPI wheel {filename}")
    if len(wheels) != 1:
        raise ValueError("PyPI must list exactly one expected wheel")
    wheel = wheels[0]
    if (
        wheel.get("yanked") is not False
        or wheel.get("packagetype") != "bdist_wheel"
        or not re.fullmatch(
            r"https://files\.pythonhosted\.org/packages/[a-f0-9/]+/" + re.escape(filename), wheel["url"]
        )
        or not SHA256.fullmatch(wheel["digests"]["sha256"])
    ):
        raise ValueError("invalid official PyPI wheel identity")
    return {"distribution": "brigadestack", "url": wheel["url"], "sha256": wheel["digests"]["sha256"]}


def require_same_release(identity, snapshot):
    try:
        current = published_release(identity)
    except PendingRelease as exc:
        raise ValueError("qualified release is no longer public") from exc
    if current != snapshot:
        raise ValueError("qualified release inventory changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--recheck", action="store_true", help="check the build-qualified release before a registry write"
    )
    args = parser.parse_args()
    identity = source_identity(os.environ)
    if args.recheck:
        if identity != json.loads(os.environ["RELEASE_IDENTITY"]):
            raise ValueError("checked-out source does not match the qualified release identity")
        require_same_release(identity, json.loads(os.environ["RELEASE_SNAPSHOT"]))
        return

    subprocess.run(
        ["git", "-C", str(REPO), "merge-base", "--is-ancestor", identity["commit"], "refs/remotes/origin/main"],
        check=True,
        timeout=20,
    )
    deadline = time.monotonic() + WAIT_SECONDS
    snapshot = wait_for(lambda: published_release(identity), deadline=deadline)
    with tempfile.TemporaryDirectory() as directory:
        verify_published_assets(identity, snapshot, Path(directory))
    wheel = wait_for(lambda: wheel_pin(identity), deadline=deadline)
    require_same_release(identity, snapshot)
    pin = {
        **wheel,
        "releaseTag": identity["tag"],
        "sourceCommit": identity["commit"],
        "componentManifest": {
            "url": release_url(identity, MANIFEST),
            "sha256": snapshot["assets"][MANIFEST]["sha256"],
            "checksumsUrl": release_url(identity, CHECKSUMS),
            "checksumsSha256": snapshot["assets"][CHECKSUMS]["sha256"],
        },
    }
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        for key in ("ref", "version", "commit", "registrySpec"):
            print(f"{key}={identity[key]}", file=output)
        for key, value in (("identity", identity), ("snapshot", snapshot), ("pin", pin)):
            print(f"{key}={json.dumps(value, separators=(',', ':'))}", file=output)


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"npm release qualification: {exc}") from exc
