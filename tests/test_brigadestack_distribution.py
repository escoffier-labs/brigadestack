"""Distribution contracts: brigadestack is the real package, brigade-cli is the final migration stub."""

import hashlib
import importlib.util
import json
import os
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import venv
import zipfile
from email.parser import Parser
from pathlib import Path

import pytest

from tests._posix import requires_process_groups
from tests.test_download_metrics import _workflow_bash
from tests.test_publish_workflow import _load_workflow_yaml

import tomllib

ROOT = Path(__file__).resolve().parents[1]
NPM_COMPAT = ROOT / "distribution/escoffier-labs-brigade/npm"
NPM_REAL = ROOT / "npm/feasibility"
BRIGADE_CLI_STUB_DIR = ROOT / "distribution/brigade-cli/pypi"
BRIGADE_CLI_README = BRIGADE_CLI_STUB_DIR / "README.md"
MAIN_DISPATCH = "github.repository_id == '1238165856' && github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch'"


def test_retired_npm_bridge_workflow_is_gone_and_one_workflow_publishes_every_npm_package():
    # npm allows one trusted publisher per package, so brigadestack moves to npm-publish.yml,
    # the file the six existing names already trust. The bridge workflow no longer exists.
    assert not (ROOT / ".github/workflows/brigadestack-npm-publish.yml").exists()
    assert not (ROOT / "distribution/brigadestack/npm").exists()
    workflow = _load_workflow_yaml(ROOT / ".github/workflows/npm-publish.yml")
    jobs = workflow["jobs"]
    assert "publish-compat" in jobs
    oidc = {name for name, job in jobs.items() if "id-token" in job.get("permissions", {})}
    # Only the two registry-writing jobs may request an OIDC token, both inside the npm environment.
    assert oidc == {"publish", "publish-compat"}
    for name in oidc:
        assert jobs[name]["environment"] == "npm"
        assert jobs[name]["permissions"] == {"contents": "read", "id-token": "write"}
    # The compatibility package depends on exactly the brigadestack version this run published.
    assert set(jobs["prepare-compat"]["needs"]) == {"build", "registry-acceptance"}
    assert set(jobs["publish-compat"]["needs"]) == {"build", "prepare-compat"}
    assert jobs["registry-acceptance"]["needs"] == ["build", "publish"]
    assert "publish-compat" in jobs["release-gate"]["needs"]
    steps = "\n".join(step.get("run", "") for step in jobs["publish-compat"]["steps"])
    assert "stable_release.py --recheck" in steps
    assert jobs["prepare-compat"]["env"]["COMPAT_DIR"] == "distribution/escoffier-labs-brigade/npm"
    # A rerun reconciles integrity and provenance in the publisher instead of a bare publish, and the
    # job no longer aborts when the version is already live.
    assert "node npm/feasibility/publish-compat.cjs" in steps
    assert "npm publish" not in steps
    assert "bump ${process.env.COMPAT_DIR}" not in steps
    assert 'npm pkg set "version=$VERSION" "dependencies.brigadestack=$VERSION"' in "\n".join(
        step.get("run", "") for step in jobs["prepare-compat"]["steps"]
    )
    publisher = (ROOT / "npm/feasibility/publish-compat.cjs").read_text()
    assert "--provenance" in publisher and "Immutable registry integrity mismatch" in publisher


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


BRIGADESTACK_SCRIPTS = {
    "brigade": "brigade.cli:process_main",
    "brigadestack": "brigade.cli:process_main",
    "brigade-hook": "brigade.claude_hooks.entry:main",
}
BRIGADE_CLI_STUB_SCRIPTS = {
    "brigade": "brigade_cli_stub:main",
    "brigade-cli": "brigade_cli_stub:main",
    "brigade-hook": "brigade_cli_stub:main",
}


def test_root_package_is_brigadestack_with_the_brigadestack_and_brigade_scripts():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert project["name"] == "brigadestack"
    assert project["dependencies"] == []
    assert project["scripts"] == BRIGADESTACK_SCRIPTS
    # The brigade-cli migration stub owns this script.
    assert "brigade-cli" not in project["scripts"]


def test_brigade_cli_stub_pyproject_and_removed_stamp_scripts():
    assert not (ROOT / "scripts/stamp_brigade_cli.py").exists()
    assert not (ROOT / "scripts/check_cli_upgrade.py").exists()
    root = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    stub_pyproject = BRIGADE_CLI_STUB_DIR / "pyproject.toml"
    assert stub_pyproject.is_file()
    stub = tomllib.loads(stub_pyproject.read_text())["project"]
    assert stub["name"] == "brigade-cli"
    assert stub["version"] == root["version"]
    assert stub["requires-python"] == root["requires-python"]
    assert stub["dependencies"] == []
    assert "optional-dependencies" not in stub
    assert stub["scripts"] == BRIGADE_CLI_STUB_SCRIPTS


def test_brigade_cli_readme_points_to_brigadestack_and_does_not_claim_the_registry_markers():
    readme = BRIGADE_CLI_README.read_text()
    assert "old PyPI name" in readme
    assert "migration stub" in readme
    assert "pipx uninstall brigade-cli" in readme
    assert "pipx install brigadestack" in readme
    # The MCP registry reads these from the README PyPI shows for `brigadestack`.
    assert "mcp-name" not in readme
    assert "mcp-name: io.github.escoffier-labs/brigade-memory" in (ROOT / "README.md").read_text()


def _copy_checkout(destination: Path) -> Path:
    """Copy what a build of the real checkout can pick up: its top-level files, src/ and tests/."""
    destination.mkdir()
    for path in ROOT.iterdir():
        if path.is_file():
            shutil.copy2(path, destination / path.name)
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info")
    shutil.copytree(ROOT / "src", destination / "src", ignore=ignore)
    shutil.copytree(ROOT / "tests", destination / "tests", ignore=ignore)
    return destination


def _builder_python(work: Path) -> str:
    """A Python that has ``build``; the project's own env does not."""
    if importlib.util.find_spec("build") is not None:
        return sys.executable
    env_dir = work / "builder"
    venv.EnvBuilder(with_pip=True).create(env_dir)
    python = str(env_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
    result = subprocess.run(
        [python, "-m", "pip", "install", "--quiet", "build"], capture_output=True, text=True, timeout=600
    )
    if result.returncode != 0:
        pytest.skip(f"cannot install the build frontend offline: {result.stderr[-300:]}")
    return python


@pytest.fixture(scope="module")
def built_distributions(tmp_path_factory):
    """Build brigadestack from a copy of the real checkout and brigade-cli from the migration stub."""
    work = tmp_path_factory.mktemp("distributions")
    python = _builder_python(work)
    real = _copy_checkout(work / "brigadestack")
    stub = work / "brigade-cli"
    shutil.copytree(
        BRIGADE_CLI_STUB_DIR,
        stub,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"),
    )
    out = work / "dist"
    for source in (real, stub):
        result = subprocess.run(
            [python, "-m", "build", "--outdir", str(out), str(source)], capture_output=True, text=True, timeout=900
        )
        if result.returncode != 0 and any(
            marker in result.stderr for marker in ("Could not find a version", "Connection", "resolution")
        ):
            pytest.skip(f"cannot fetch the build backend offline: {result.stderr[-300:]}")
        assert result.returncode == 0, result.stdout + result.stderr
    return {
        "brigadestack": next(out.glob("brigadestack-*.whl")),
        "brigade-cli": next(out.glob("brigade_cli-*.whl")),
        "brigadestack-sdist": next(out.glob("brigadestack-*.tar.gz")),
        "brigade-cli-sdist": next(out.glob("brigade_cli-*.tar.gz")),
    }


def _read_wheel(path: Path):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        dist_info = next(name.split("/")[0] for name in names if name.endswith(".dist-info/METADATA"))
        metadata = Parser().parsestr(archive.read(f"{dist_info}/METADATA").decode())
        entry_points = archive.read(f"{dist_info}/entry_points.txt").decode()
        hashes = {
            name.replace(dist_info, "DIST-INFO", 1): hashlib.sha256(archive.read(name)).hexdigest()
            for name in names
            if not name.endswith("/")
        }
    scripts = dict(
        line.split(" = ", 1) for line in entry_points.split("[console_scripts]")[1].strip().splitlines() if line.strip()
    )
    return metadata, scripts, hashes


def test_brigadestack_wheel_and_brigade_cli_stub_wheel_contracts(built_distributions):
    real_metadata, real_scripts, real_files = _read_wheel(built_distributions["brigadestack"])
    stub_metadata, stub_scripts, stub_files = _read_wheel(built_distributions["brigade-cli"])
    root = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]

    assert real_metadata["Name"] == "brigadestack"
    assert stub_metadata["Name"] == "brigade-cli"
    assert real_metadata["Version"] == stub_metadata["Version"] == root["version"]
    assert real_metadata["Requires-Python"] == stub_metadata["Requires-Python"] == root["requires-python"]
    # The final brigade-cli stub has zero dependencies and must not depend on brigadestack.
    assert stub_metadata.get_all("Requires-Dist") is None
    assert stub_metadata.get_all("Provides-Extra") is None
    assert "brigade/cli/__init__.py" in real_files
    assert not any(name.startswith("brigade/") for name in stub_files)
    assert "brigade_cli_stub/__init__.py" in stub_files
    # Both wheels ship the license.
    assert "DIST-INFO/licenses/LICENSE" in real_files
    assert "DIST-INFO/licenses/LICENSE" in stub_files
    assert real_scripts == BRIGADESTACK_SCRIPTS
    assert stub_scripts == BRIGADE_CLI_STUB_SCRIPTS
    stub_readme = stub_metadata.get_payload()
    assert "old PyPI name" in stub_readme
    assert "pipx uninstall brigade-cli" in stub_readme
    assert "pipx install brigadestack" in stub_readme
    assert "old PyPI name" not in real_metadata.get_payload()


def _sdist_files(path: Path) -> set[str]:
    prefix = path.name.removesuffix(".tar.gz") + "/"
    with tarfile.open(path) as archive:
        names = {name.removeprefix(prefix) for name in archive.getnames() if name != prefix.rstrip("/")}
    return {name for name in names if "egg-info" not in name}


def test_stub_sdist_and_installed_console_scripts_print_migration_and_exit_nonzero(built_distributions, tmp_path):
    real = _sdist_files(built_distributions["brigadestack-sdist"])
    stub = _sdist_files(built_distributions["brigade-cli-sdist"])
    assert {"LICENSE", "MANIFEST.in", "QUICKSTART.md", "THIRD_PARTY_NOTICES.md", "pyproject.toml"} <= real
    assert any(name.startswith("tests/test_") for name in real)
    assert {"LICENSE", "README.md", "pyproject.toml", "src/brigade_cli_stub/__init__.py"} <= stub
    assert not any(name.startswith("src/brigade/") for name in stub)

    env_dir = tmp_path / "stub-venv"
    venv.EnvBuilder(with_pip=True, clear=True).create(env_dir)
    bin_dir = env_dir / ("Scripts" if os.name == "nt" else "bin")
    suffix = ".exe" if os.name == "nt" else ""
    python = str(bin_dir / f"python{suffix}")
    install = subprocess.run(
        [python, "-m", "pip", "install", "--quiet", "--no-deps", str(built_distributions["brigade-cli"])],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert install.returncode == 0, install.stdout + install.stderr
    for cmd in ("brigade", "brigade-cli", "brigade-hook"):
        result = subprocess.run([str(bin_dir / f"{cmd}{suffix}")], capture_output=True, text=True, timeout=30)
        assert result.returncode == 1
        assert "pipx uninstall brigade-cli" in result.stderr
        assert "pipx install brigadestack" in result.stderr


def test_mcp_registry_manifests_launch_the_brigadestack_package():
    for server in ("memory", "skills"):
        manifest = json.loads((ROOT / f"mcp-registry/{server}/server.json").read_text())
        assert [package["identifier"] for package in manifest["packages"]] == ["brigadestack"]


def test_retired_bridge_publish_workflow_is_gone():
    assert not (ROOT / ".github/workflows/brigadestack-publish.yml").exists()
    assert not (ROOT / "distribution/brigadestack/pypi").exists()


def test_npm_real_package_is_brigadestack_with_both_commands():
    manifest = json.loads((NPM_REAL / "package.json").read_text())
    assert manifest["name"] == "brigadestack"
    assert manifest["bin"] == {"brigade": "launcher.cjs", "brigadestack": "launcher.cjs"}
    assert "dependencies" not in manifest
    assert all(name.startswith("@escoffier-labs/brigade-uv-") for name in manifest["optionalDependencies"])


def test_checked_in_npm_templates_keep_their_offline_fixture_versions_aligned():
    # Stable publication stamps the tag on staged manifests. The checked-in defaults
    # still agree for local historical builds and compatibility candidate checks.
    manifest = json.loads((NPM_COMPAT / "package.json").read_text())
    runtime = json.loads((NPM_REAL / "runtime.json").read_text())
    launcher = json.loads((NPM_REAL / "package.json").read_text())
    assert manifest["name"] == "@escoffier-labs/brigade"
    assert manifest["version"] == runtime["version"] == runtime["payloadVersion"] == launcher["version"]
    assert manifest["dependencies"] == {"brigadestack": launcher["version"]}


def test_npm_compat_package_is_not_version_synced_with_pyproject():
    sync = (ROOT / "scripts/version_sync.py").read_text()
    assert "escoffier-labs-brigade" not in sync.split("PLUGIN_LOCATIONS = [")[1].split("# ----")[0]


def test_npm_compat_package_declares_its_own_bin_and_payload():
    manifest = json.loads((NPM_COMPAT / "package.json").read_text())
    # npm links only the installed package's own bins, so `npm update -g` needs this one.
    assert manifest["bin"] == {"brigade": "launcher.cjs"}
    assert manifest["files"] == ["launcher.cjs", "README.md", "LICENSE"]
    assert manifest["engines"]["node"] == ">=22"
    assert manifest["repository"]["directory"] == "distribution/escoffier-labs-brigade/npm"


def test_npm_compat_workflow_packs_the_exact_stable_version_offline(tmp_path):
    if not all(shutil.which(tool) for tool in ("node", "npm", "tar")):
        pytest.skip("Node, npm and tar are required for the offline packaging fixture")
    bash = _workflow_bash()
    workflow = _load_workflow_yaml(ROOT / ".github/workflows/npm-publish.yml")
    pack = next(
        step["run"]
        for step in workflow["jobs"]["prepare-compat"]["steps"]
        if step.get("name") == "Pack and check the compatibility-only payload"
    )
    if os.name == "nt":
        # Give Git Bash POSIX paths so tar never sees a drive colon in the archive path.
        pack = 'RUNNER_TEMP=$(cygpath -u "$RUNNER_TEMP")\nCOMPAT_DIR=$(cygpath -u "$COMPAT_DIR")\n' + pack
    subprocess.run(
        [bash, "-euo", "pipefail", "-c", pack],
        cwd=ROOT,
        env={
            **os.environ,
            "RUNNER_TEMP": tmp_path.as_posix(),
            "COMPAT_DIR": NPM_COMPAT.as_posix(),
            "VERSION": "12.0.34",
            "GITHUB_REPOSITORY": "escoffier-labs/brigadestack",
            "GITHUB_REPOSITORY_ID": "1238165856",
            "npm_config_offline": "true",
            "npm_config_cache": (tmp_path / "npm-cache").as_posix(),
        },
        check=True,
        timeout=30,
    )
    with tarfile.open(tmp_path / "escoffier-brigade-npm/escoffier-labs-brigade-12.0.34.tgz") as tar:
        entry = tar.extractfile("package/package.json")
        assert entry is not None
        manifest = json.load(entry)
    assert manifest["name"] == "@escoffier-labs/brigade"
    assert manifest["version"] == "12.0.34"
    assert manifest["dependencies"] == {"brigadestack": "12.0.34"}
    assert manifest["repository"]["url"] == "git+https://github.com/escoffier-labs/brigadestack.git"


@requires_process_groups
@pytest.mark.parametrize("mutate", [False, True])
def test_compat_smoke_rechecks_the_original_digest(tmp_path, mutate):
    if not all(shutil.which(tool) for tool in ("bash", "sha256sum")):
        pytest.skip("bash and sha256sum are required for the offline smoke fixture")
    workflow = _load_workflow_yaml(ROOT / ".github/workflows/npm-publish.yml")
    job = workflow["jobs"]["prepare-compat"]
    assert job["permissions"] == {"contents": "read"}
    assert "environment" not in job
    smoke = next(step["run"] for step in job["steps"] if step.get("name", "").startswith("Install the tarball"))
    archive = tmp_path / "escoffier-brigade-npm/escoffier-labs-brigade-12.0.34.tgz"
    archive.parent.mkdir()
    archive.write_bytes(b"original tarball")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    npm = fake_bin / "npm"
    npm.write_text(
        "#!/bin/bash\nset -eu\n"
        'test "$1 $2 $3" = "install --global --prefix"\n'
        'test -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}"\n'
        'mkdir -p "$4/bin"\n'
        'printf "#!/bin/bash\\necho brigade 12.0.34\\n" > "$4/bin/brigade"\n'
        'chmod +x "$4/bin/brigade"\n'
        'if [[ "$MUTATE" == 1 ]]; then printf tampered >> "$5"; fi\n'
    )
    npm.chmod(0o755)
    env = {**os.environ}
    env.pop("ACTIONS_ID_TOKEN_REQUEST_TOKEN", None)
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", smoke],
        env={
            **env,
            "PATH": str(fake_bin) + os.pathsep + env["PATH"],
            "RUNNER_TEMP": str(tmp_path),
            "VERSION": "12.0.34",
            "COMPAT_SHA256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            "MUTATE": str(int(mutate)),
        },
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == int(mutate), result.stdout + result.stderr
    assert ("FAILED" if mutate else "OK") in result.stdout


def test_npm_compat_launcher_resolves_brigadestack_not_itself():
    launcher = (NPM_COMPAT / "launcher.cjs").read_text()
    # Node's resolver would also consult NODE_PATH and global folders, so the lookup is manual.
    assert "require.resolve" not in launcher
    assert "path.join(dir, 'node_modules', 'brigadestack')" in launcher
    assert "@escoffier-labs/brigade/launcher.cjs" not in launcher


def _assert_release_version_docs_match(expected_version: str, quickstart_text: str, overview_text: str) -> None:
    assert "npm install --global brigadestack@latest" in quickstart_text
    quickstart_example = re.search(r"for example `brigade ([^`]+)`", quickstart_text)
    assert quickstart_example is not None
    assert quickstart_example.group(1) == expected_version

    overview_stable = re.search(r"^\|\s*Stable release\s*\|\s*v?([0-9]+\.[0-9]+\.[0-9]+[^\s|]*)", overview_text, re.M)
    assert overview_stable is not None
    assert overview_stable.group(1) == expected_version

    overview_preview = re.search(r"^\|\s*Preview line\s*\|\s*([^\n]+)", overview_text, re.M)
    assert overview_preview is not None
    assert "update-channels.md" in overview_preview.group(1)


def test_npm_launcher_first_run_pin_matches_expected_output():
    walkthrough = (ROOT / "docs/first-10-minutes.md").read_text()
    install_version = re.search(r"npm install --global brigadestack@([^\s`]+)", walkthrough)
    output_version = re.search(r"Expected version: `brigade ([^`]+)`", walkthrough)
    assert install_version is not None
    assert output_version is not None
    assert install_version.group(1) == output_version.group(1)

    release_version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    _assert_release_version_docs_match(
        release_version,
        (ROOT / "QUICKSTART.md").read_text(encoding="utf-8"),
        (ROOT / "docs/overview.md").read_text(encoding="utf-8"),
    )


def test_release_version_doc_check_rejects_stale_versions():
    release_version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    quickstart = (ROOT / "QUICKSTART.md").read_text(encoding="utf-8")
    overview = (ROOT / "docs/overview.md").read_text(encoding="utf-8")

    stale_quickstart = quickstart.replace(f"for example `brigade {release_version}`", "for example `brigade 0.31.0`")
    with pytest.raises(AssertionError):
        _assert_release_version_docs_match(release_version, stale_quickstart, overview)

    stale_overview = overview.replace(f"v{release_version}", "v0.31.0", 1)
    with pytest.raises(AssertionError):
        _assert_release_version_docs_match(release_version, quickstart, stale_overview)


def test_npm_launcher_contracts():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for compatibility launcher contract tests")
    result = subprocess.run(
        [node, "--test", str(NPM_COMPAT / "launcher.test.cjs")],
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@requires_process_groups
@pytest.mark.skipif(
    os.name != "posix" or shutil.which("bash") is None,
    reason="Requires a POSIX controlling terminal and bash job control",
)
@pytest.mark.parametrize("entrypoint", ["direct", "compat"])
def test_npm_launcher_preserves_controlling_terminal_and_job_control(tmp_path, entrypoint):
    """A stopped foreground job must stop its workload, then resume and cancel."""
    import pty

    node = shutil.which("node")
    if node is None:
        pytest.skip("Node is required for compatibility terminal tests")
    dependency = tmp_path / "node_modules/brigadestack"
    dependency.mkdir(parents=True)
    (dependency / "package.json").write_text(json.dumps({"name": "brigadestack", "version": "1.0.0"}))
    ready = tmp_path / "ready.json"
    heartbeat = tmp_path / "heartbeat"
    (dependency / "launcher.cjs").write_text(
        "const fs = require('node:fs');\n"
        "let tty;\n"
        "try { fs.closeSync(fs.openSync('/dev/tty', 'r+')); tty = 'open'; }\n"
        "catch (error) { tty = error.code; }\n"
        f"fs.writeFileSync({json.dumps(str(ready))}, JSON.stringify({{\n"
        "  pid: process.pid, tty, stdinTTY: process.stdin.isTTY }));\n"
        f"setInterval(() => fs.appendFileSync({json.dumps(str(heartbeat))}, '.'), 25);\n"
    )
    launcher = tmp_path / "launcher.cjs"
    shutil.copyfile(NPM_COMPAT / "launcher.cjs", launcher)
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "@escoffier-labs/brigade", "version": "1.0.0", "dependencies": {"brigadestack": "1.0.0"}})
    )
    command = dependency / "launcher.cjs" if entrypoint == "direct" else launcher
    prompt = b"COMPAT_TEST_PROMPT> "
    shell_pid, terminal = pty.fork()
    if shell_pid == 0:
        os.execve(
            shutil.which("bash"),
            ["bash", "--noprofile", "--norc", "-i"],
            {**os.environ, "PS1": prompt.decode(), "PROMPT_COMMAND": ""},
        )

    workload_pid = None
    foreground_group = None
    transcript = bytearray()

    def read_until(marker):
        output = bytearray()
        deadline = time.monotonic() + 5
        while marker not in output:
            remaining = deadline - time.monotonic()
            assert remaining > 0, bytes(transcript)
            if select.select([terminal], [], [], remaining)[0]:
                chunk = os.read(terminal, 65536)
                assert chunk, bytes(transcript)
                output.extend(chunk)
                transcript.extend(chunk)
        return bytes(output)

    def ticks():
        return heartbeat.stat().st_size if heartbeat.exists() else 0

    def wait_for_ticks(after):
        deadline = time.monotonic() + 5
        while ticks() <= after:
            assert time.monotonic() < deadline, bytes(transcript)
            time.sleep(0.01)

    try:
        read_until(prompt)
        os.write(terminal, (shlex.join([node, str(command)]) + "\n").encode())
        wait_for_ticks(0)
        metadata = json.loads(ready.read_text())
        workload_pid = metadata["pid"]
        foreground_group = os.tcgetpgrp(terminal)
        workload_group = os.getpgid(workload_pid)
        os.write(terminal, b"\x1a")  # Terminal-generated SIGTSTP, as with Ctrl-Z.
        stopped_output = read_until(prompt)
        stopped_ticks = ticks()
        time.sleep(0.3)  # Observe twelve workload intervals while the shell owns the tty.
        ticks_while_stopped = ticks() - stopped_ticks

        os.write(terminal, b"fg\n")
        wait_for_ticks(ticks())
        resumed_group = os.tcgetpgrp(terminal)
        os.write(terminal, b"\x03")  # Cancel the resumed foreground job with Ctrl-C.
        read_until(prompt)
        cancelled_ticks = ticks()
        time.sleep(0.1)

        assert b"Stopped" in stopped_output, stopped_output
        assert {
            "tty": metadata["tty"],
            "stdinTTY": metadata["stdinTTY"],
            "workload_in_foreground_group": workload_group == foreground_group,
            "ticks_while_stopped": ticks_while_stopped,
        } == {
            "tty": "open",
            "stdinTTY": True,
            "workload_in_foreground_group": True,
            "ticks_while_stopped": 0,
        }
        assert resumed_group == foreground_group
        assert ticks() == cancelled_ticks, "Ctrl-C left the actual workload running"
        with pytest.raises(ProcessLookupError):
            os.kill(workload_pid, 0)
    finally:
        # Also clean up the detached workload on the known-bad launcher.
        for pid in [workload_pid, -foreground_group if foreground_group else None]:
            if pid is not None:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        os.kill(shell_pid, signal.SIGKILL)
        os.waitpid(shell_pid, 0)
        os.close(terminal)


@pytest.mark.parametrize(
    "page",
    [
        "README.md",
        "docs/update-channels.md",
        "npm/feasibility/README.md",
        "distribution/escoffier-labs-brigade/npm/README.md",
    ],
)
def test_install_pages_explain_the_global_brigade_bin_conflict_with_both_commands(page):
    # npm refuses the second global install because both packages link `brigade`.
    text = (ROOT / page).read_text()
    assert "EEXIST" in text or "refuses the second" in text or "npm refuses" in text
    assert "npm uninstall --global @escoffier-labs/brigade" in text
    assert "npm install --global brigadestack" in text
