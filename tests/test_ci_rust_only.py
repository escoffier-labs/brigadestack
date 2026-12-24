"""Trusted Rust-only classifier behavior, exercised under python3 -I -S."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/ci_rust_only.py"
STANDALONE_CRATES = [
    "brigade",
    "work",
    "memory",
    "evidence",
    "fleet-client",
    "brigade-guard",
    "code-graph",
]
RUST_ONLY = {
    "rust_only": "true",
    "uncertain": "false",
    "reason": "standalone-rust-only",
    "rust_workspace": "true",
    "code_graph": "false",
}
CODE_GRAPH_ONLY = {
    "rust_only": "true",
    "uncertain": "false",
    "reason": "standalone-rust-only",
    "rust_workspace": "false",
    "code_graph": "true",
}
NOT_RUST_ONLY = {
    "rust_only": "false",
    "uncertain": "false",
    "reason": "non-standalone-rust-change",
    "rust_workspace": "false",
    "code_graph": "false",
}
DOCS_ONLY = {
    "rust_only": "false",
    "uncertain": "false",
    "reason": "no-standalone-rust-change",
    "rust_workspace": "false",
    "code_graph": "false",
}
NON_PR = {
    "rust_only": "false",
    "uncertain": "false",
    "reason": "event-not-pull-request",
    "rust_workspace": "false",
    "code_graph": "false",
}


def _uncertain(reason: str) -> dict[str, str]:
    return {
        "rust_only": "false",
        "uncertain": "true",
        "reason": reason,
        "rust_workspace": "false",
        "code_graph": "false",
    }


def _git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init", "-q", "-b", "main")
    _git(path, "config", "user.email", "contributor@example.com")
    _git(path, "config", "user.name", "Contributor")
    (path / "README.md").write_text("base\n", encoding="utf-8")
    _git(path, "add", "README.md")
    _git(path, "commit", "-qm", "base")
    return path


def apply_changes(repo, files=None, *, deletions=(), executable=(), symlinks=None, gitlinks=None):
    for name, content in (files or {}).items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            target.unlink()
        target.write_text(content, encoding="utf-8")
    for name in deletions:
        target = repo / name
        if target.is_dir() and not target.is_symlink():
            for child in sorted(target.rglob("*"), reverse=True):
                if child.is_dir() and not child.is_symlink():
                    child.rmdir()
                else:
                    child.unlink()
            target.rmdir()
        else:
            target.unlink()
    for name in executable:
        (repo / name).chmod(0o755)
    for name, destination in (symlinks or {}).items():
        link = repo / name
        link.parent.mkdir(parents=True, exist_ok=True)
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(destination)
    for name, oid in (gitlinks or {}).items():
        _git(repo, "update-index", "--add", "--cacheinfo", "160000", oid, name)


def commit_changes(repo, message="change", **changes):
    apply_changes(repo, **changes)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", message)
    return _git(repo, "rev-parse", "HEAD")


def open_pr(repo, branch="feature", **changes):
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "switch", "-qc", branch)
    feature = commit_changes(repo, **changes)
    _git(repo, "switch", "-q", "main")
    _git(repo, "merge", "--no-ff", "-qm", f"test merge {branch}", feature)
    head = _git(repo, "rev-parse", "HEAD")
    return base, feature, head


def classify(
    repo,
    event_name="pull_request",
    payload=None,
    sha=None,
    *,
    raw_event=None,
    event_file=None,
    output_initial="",
    remove_env=(),
    env_overrides=None,
):
    work = repo.parent
    event_path = event_file if event_file is not None else work / "event.json"
    if event_file is None:
        if raw_event is not None:
            event_path.write_text(raw_event, encoding="utf-8")
        else:
            event_path.write_text(json.dumps(payload), encoding="utf-8")
    if sha is None:
        sha = _git(repo, "rev-parse", "HEAD")
    output_path = work / "output.txt"
    output_path.write_text(output_initial, encoding="utf-8")
    env = dict(
        os.environ,
        GITHUB_EVENT_NAME=event_name,
        GITHUB_EVENT_PATH=str(event_path),
        GITHUB_SHA=sha,
        GITHUB_OUTPUT=str(output_path),
    )
    for key in remove_env:
        env.pop(key, None)
    if env_overrides:
        env.update(env_overrides)
    completed = subprocess.run(
        [sys.executable, "-I", "-S", str(SCRIPT)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    written = output_path.read_text(encoding="utf-8")
    assert written.startswith(output_initial)
    appended = written[len(output_initial) :]
    assert completed.stdout == appended
    lines = appended.splitlines()
    assert len(lines) == 5
    assert [line.split("=", 1)[0] for line in lines] == [
        "rust_only",
        "uncertain",
        "reason",
        "rust_workspace",
        "code_graph",
    ]
    values = dict(line.split("=", 1) for line in lines)
    assert values["rust_only"] in {"true", "false"}
    assert values["uncertain"] in {"true", "false"}
    assert values["rust_workspace"] in {"true", "false"}
    assert values["code_graph"] in {"true", "false"}
    assert re.fullmatch(r"[a-z-]{1,80}", values["reason"])
    assert values["reason"] in completed.stdout
    if values["rust_only"] == "true":
        assert values["uncertain"] == "false"
        assert values["rust_workspace"] == "true" or values["code_graph"] == "true"
    return values


def classify_pr(repo, feature, head):
    return classify(repo, "pull_request", {"pull_request": {"head": {"sha": feature}}}, head)


@pytest.mark.parametrize("crate", STANDALONE_CRATES)
def test_each_standalone_rust_crate_can_be_rust_only(repo, crate):
    _, feature, head = open_pr(repo, files={f"engines/{crate}/src/lib.rs": "pub fn changed() {}\n"})
    expected = CODE_GRAPH_ONLY if crate == "code-graph" else RUST_ONLY
    assert classify_pr(repo, feature, head) == expected


def test_standalone_crates_mix_with_root_docs_docs_and_changelog(repo):
    _, feature, head = open_pr(
        repo,
        files={
            "engines/brigade/src/lib.rs": "pub fn changed() {}\n",
            "engines/work/src/lib.rs": "pub fn work() {}\n",
            "engines/evidence/scripts/run.sh": "#!/bin/sh\nexit 0\n",
            "README.md": "updated\n",
            "docs/guide.md": "# Guide\n",
            "docs/diagram.png": "not-an-svg\n",
            "changelog.d/1234.md": "- Rust change.\n",
        },
        executable=("engines/evidence/scripts/run.sh",),
    )
    assert classify_pr(repo, feature, head) == RUST_ONLY


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable bits")
def test_executable_standalone_script_is_rust_only(repo):
    _, feature, head = open_pr(
        repo,
        files={"engines/evidence/scripts/tool.sh": "#!/bin/sh\necho ok\n"},
        executable=("engines/evidence/scripts/tool.sh",),
    )
    assert _git(repo, "ls-tree", head, "engines/evidence/scripts/tool.sh").startswith("100755 blob ")
    assert classify_pr(repo, feature, head) == RUST_ONLY


def test_deleting_a_standalone_crate_file_is_rust_only(repo):
    commit_changes(repo, files={"engines/memory/remove_me.rs": "old\n"})
    _, feature, head = open_pr(repo, deletions=("engines/memory/remove_me.rs",))
    assert classify_pr(repo, feature, head) == RUST_ONLY


def test_deleting_a_standalone_crate_file_with_a_docs_fragment_is_rust_only(repo):
    commit_changes(
        repo,
        files={
            "engines/code-graph/remove_me.rs": "old\n",
            "docs/old.md": "# Old\n",
        },
    )
    _, feature, head = open_pr(
        repo,
        deletions=("engines/code-graph/remove_me.rs", "docs/old.md"),
        files={"changelog.d/99.md": "- Remove old crate file.\n"},
    )
    assert classify_pr(repo, feature, head) == CODE_GRAPH_ONLY


EXCLUDED_PATHS = [
    "engines/verify/src/lib.rs",
    "engines/hub/src/lib.rs",
    "engines/evidence-ledger/go.mod",
    "engines/other-crate/src/lib.rs",
    "engines/brigade",
    "engines/code-graph/Cargo.toml",
    "engines/work/Cargo.toml",
    "engines/brigade-guard/Cargo.toml",
    "engines/brigade-guard/Cargo.lock",
    "engines/brigade-guard/.cargo/config.toml",
    "engines/brigade-guard/src/main.rs",
    "engines/brigade-guard/README.md",
    "engines/code-graph/AGENTS.md",
    "engines/code-graph/station.json",
    "engines/code-graph/src/query/graph.rs",
    "engines/brigade/CLAUDE.md",
    "engines/brigade/GEMINI.md",
    "engines/brigade/.cursorrules",
    "engines/brigade/rules.mdc",
    "engines/brigade/conftest.py",
    "Cargo.toml",
    "Cargo.lock",
    ".cargo/config.toml",
    "src/brigade/mod.py",
    "src/guide.md",
    "tests/test_something.py",
    "tests/guide.md",
    "scripts/ci_rust_only.py",
    "scripts/guide.md",
    ".github/workflows/ci.yml",
    "pyproject.toml",
    "AGENTS.md",
    "CLAUDE.md",
    "stations/notify/go.mod",
    "ops/fleet-hub/Dockerfile",
    "registry/index.json",
    "docs/AGENTS.md",
    "docs/diagram.svg",
    "changelog.d/sub/x.md",
    "changelog.d/.hidden.md",
    "changelog.d/x.py",
]


@pytest.mark.parametrize("path", EXCLUDED_PATHS)
def test_non_standalone_path_is_not_rust_only(repo, path):
    _, feature, head = open_pr(repo, files={path: "change\n"})
    assert classify_pr(repo, feature, head) == NOT_RUST_ONLY


@pytest.mark.parametrize(
    "path",
    [
        "engines/verify/src/lib.rs",
        "engines/hub/src/lib.rs",
        "engines/evidence-ledger/go.mod",
        "Cargo.toml",
        "Cargo.lock",
        ".cargo/config.toml",
        "src/brigade/mod.py",
        "tests/test_something.py",
        "scripts/ci_rust_only.py",
        ".github/workflows/ci.yml",
        "pyproject.toml",
        "AGENTS.md",
        "CLAUDE.md",
        "stations/notify/go.mod",
        "ops/fleet-hub/Dockerfile",
        "registry/index.json",
    ],
)
def test_an_excluded_path_beside_a_standalone_crate_blocks_rust_only(repo, path):
    _, feature, head = open_pr(
        repo,
        files={
            "engines/brigade/src/lib.rs": "pub fn changed() {}\n",
            path: "change\n",
        },
    )
    assert classify_pr(repo, feature, head) == NOT_RUST_ONLY


def test_pure_docs_only_pr_is_left_to_the_docs_classifier(repo):
    _, feature, head = open_pr(
        repo,
        files={
            "README.md": "updated\n",
            "docs/guide.md": "# Guide\n",
            "changelog.d/42.md": "- Docs.\n",
        },
    )
    assert classify_pr(repo, feature, head) == DOCS_ONLY


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "CODE_OF_CONDUCT.md",
        "GOVERNANCE.md",
        "ROADMAP.md",
        "QUICKSTART.md",
        "RELEASE.md",
        "SECURITY.md",
        "THIRD_PARTY_NOTICES.md",
        "changelog.d/2542.md",
        "changelog.d/ci-rust-only.md",
        "docs/guide.md",
        "docs/diagram.png",
        "docs/nested/guide.md",
    ],
)
def test_documentation_companions_alone_do_not_trigger_rust_only(repo, path):
    _, feature, head = open_pr(repo, files={path: "docs\n"})
    assert classify_pr(repo, feature, head) == DOCS_ONLY


@pytest.mark.parametrize("event", ["push", "merge_group", "workflow_dispatch"])
def test_non_pull_request_events_run_full_ci_cleanly(repo, event):
    _, feature, head = open_pr(repo, files={"engines/brigade/src/lib.rs": "pub fn changed() {}\n"})
    payload = {"before": feature, "after": head, "merge_group": {"head_sha": head}}
    assert classify(repo, event, payload, head) == NON_PR


@pytest.mark.parametrize("event", ["push", "merge_group", "workflow_dispatch"])
def test_non_pull_request_events_do_not_read_event_or_validate_sha(repo, event):
    result = classify(
        repo,
        event,
        None,
        "",
        event_file=repo.parent / "missing-event.json",
    )
    assert result == NON_PR


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks")
def test_symlink_in_standalone_crate_fails_closed(repo):
    _, feature, head = open_pr(repo, symlinks={"engines/brigade/link": "../README.md"})
    result = classify_pr(repo, feature, head)
    assert result == _uncertain("unsafe-file-mode")


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks")
def test_deleting_a_symlink_in_standalone_crate_fails_closed(repo):
    commit_changes(repo, symlinks={"engines/brigade/link": "../README.md"})
    _, feature, head = open_pr(repo, deletions=("engines/brigade/link",))
    result = classify_pr(repo, feature, head)
    assert result == _uncertain("unsafe-file-mode")


def test_gitlink_in_standalone_crate_fails_closed(repo):
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "switch", "-qc", "feature")
    _git(repo, "update-index", "--add", "--cacheinfo", "160000", base, "engines/brigade/vendor")
    _git(repo, "commit", "-qm", "gitlink")
    feature = _git(repo, "rev-parse", "HEAD")
    _git(repo, "switch", "-q", "main")
    _git(repo, "merge", "--no-ff", "-qm", "test merge feature", feature)
    head = _git(repo, "rev-parse", "HEAD")
    result = classify_pr(repo, feature, head)
    assert result == _uncertain("unsafe-file-mode")


@pytest.mark.skipif(os.name == "nt", reason="POSIX executable bits")
def test_executable_docs_companion_fails_closed(repo):
    _, feature, head = open_pr(
        repo,
        files={
            "engines/brigade/src/lib.rs": "pub fn changed() {}\n",
            "docs/guide.md": "# Guide\n",
        },
        executable=("docs/guide.md",),
    )
    result = classify_pr(repo, feature, head)
    assert result == _uncertain("unsafe-file-mode")


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks")
def test_symlink_docs_companion_fails_closed(repo):
    _, feature, head = open_pr(
        repo,
        files={"engines/brigade/src/lib.rs": "pub fn changed() {}\n"},
        symlinks={"docs/link.md": "../README.md"},
    )
    result = classify_pr(repo, feature, head)
    assert result == _uncertain("unsafe-file-mode")


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks")
def test_file_to_symlink_typechange_fails_closed(repo):
    commit_changes(repo, files={"engines/brigade/link": "regular\n"})
    base, feature, head = open_pr(
        repo,
        deletions=("engines/brigade/link",),
        symlinks={"engines/brigade/link": "../README.md"},
    )
    assert _git(repo, "show", f"{base}:engines/brigade/link") == "regular"
    assert _git(repo, "show", f"{feature}:engines/brigade/link") == "../README.md"
    result = classify_pr(repo, feature, head)
    assert result == _uncertain("unsupported-change-status")


def test_pull_request_requires_synthetic_test_merge(repo):
    single_parent = commit_changes(repo, files={"engines/brigade/src/lib.rs": "pub fn changed() {}\n"})
    result = classify(
        repo,
        "pull_request",
        {"pull_request": {"head": {"sha": single_parent}}},
        single_parent,
    )
    assert result == _uncertain("not-the-pull-request-test-merge")


def test_pull_request_rejects_wrong_second_parent(repo):
    base, _, head = open_pr(repo, files={"engines/brigade/src/lib.rs": "pub fn changed() {}\n"})
    result = classify(
        repo,
        "pull_request",
        {"pull_request": {"head": {"sha": base}}},
        head,
    )
    assert result == _uncertain("not-the-pull-request-test-merge")


@pytest.mark.parametrize(
    "problem,expected_reason",
    [
        ("zero", "missing-or-invalid-commit"),
        ("short", "missing-or-invalid-commit"),
        ("flag", "missing-or-invalid-commit"),
        ("wrong-checkout", "checkout-head-mismatch"),
    ],
)
def test_invalid_or_mismatched_sha_fails_closed(repo, problem, expected_reason):
    base, feature, head = open_pr(repo, files={"engines/brigade/src/lib.rs": "pub fn changed() {}\n"})
    sha = {
        "zero": "0" * 40,
        "short": "abc123",
        "flag": "--all",
        "wrong-checkout": base,
    }[problem]
    result = classify(
        repo,
        "pull_request",
        {"pull_request": {"head": {"sha": feature}}},
        sha,
    )
    assert result == _uncertain(expected_reason)


@pytest.mark.parametrize("bad_head", ["0" * 40, "not-a-sha", "", 123, None])
def test_invalid_pull_request_head_sha_fails_closed(repo, bad_head):
    _, _, head = open_pr(repo, files={"engines/brigade/src/lib.rs": "pub fn changed() {}\n"})
    result = classify(
        repo,
        "pull_request",
        {"pull_request": {"head": {"sha": bad_head}}},
        head,
    )
    assert result == _uncertain("missing-or-invalid-commit")


@pytest.mark.parametrize(
    "problem,expected_reason",
    [
        ("malformed-json", "invalid-event-or-path"),
        ("missing-file", "unavailable-event-or-git-diff"),
        ("not-object", "unavailable-event-or-git-diff"),
        ("missing-pr", "unavailable-event-or-git-diff"),
        ("missing-pr-head", "unavailable-event-or-git-diff"),
        ("unknown-event", "unsupported-event"),
        ("missing-event-name", "unsupported-event"),
    ],
)
def test_malformed_or_unknown_event_fails_closed(repo, problem, expected_reason):
    _, feature, head = open_pr(repo, files={"engines/brigade/src/lib.rs": "pub fn changed() {}\n"})
    payload = {"pull_request": {"head": {"sha": feature}}}
    kwargs = {}
    event_name = "pull_request"
    if problem == "malformed-json":
        kwargs["raw_event"] = "{not json"
    elif problem == "missing-file":
        kwargs["event_file"] = repo.parent / "missing-event.json"
    elif problem == "not-object":
        payload = []
    elif problem == "missing-pr":
        payload = {}
    elif problem == "missing-pr-head":
        payload = {"pull_request": {}}
    elif problem == "unknown-event":
        event_name = "schedule"
    elif problem == "missing-event-name":
        kwargs["remove_env"] = ("GITHUB_EVENT_NAME",)
    result = classify(repo, event_name, payload, head, **kwargs)
    assert result == _uncertain(expected_reason)


def test_untrusted_metadata_never_reaches_reason_or_output(repo):
    _, feature, head = open_pr(repo, files={"engines/brigade/src/lib.rs": "pub fn changed() {}\n"})
    result = classify(
        repo,
        "pull_request",
        {"pull_request": {"head": {"sha": "bad\nreason=forged\nrust_only=true"}}},
        head,
    )
    assert result == _uncertain("missing-or-invalid-commit")


def test_output_is_appended_and_matches_stdout(repo):
    _, feature, head = open_pr(repo, files={"engines/brigade/src/lib.rs": "pub fn changed() {}\n"})
    result = classify_pr(repo, feature, head)
    assert result == RUST_ONLY
    assert (
        classify(
            repo,
            "pull_request",
            {"pull_request": {"head": {"sha": feature}}},
            head,
            output_initial="existing=1\n",
        )
        == RUST_ONLY
    )
    assert (repo.parent / "output.txt").read_text(encoding="utf-8") == (
        "existing=1\nrust_only=true\nuncertain=false\nreason=standalone-rust-only\n"
        "rust_workspace=true\ncode_graph=false\n"
    )


def test_empty_standalone_crate_diff_fails_closed(repo):
    _git(repo, "switch", "-qc", "feature")
    feature = commit_changes(repo, files={"engines/brigade/src/lib.rs": "pub fn changed() {}\n"})
    _git(repo, "switch", "-q", "main")
    _git(repo, "merge", "--no-ff", "-s", "ours", "-qm", "empty test merge", feature)
    head = _git(repo, "rev-parse", "HEAD")
    result = classify_pr(repo, feature, head)
    assert result == _uncertain("empty-or-unreadable-diff")


# --- ci.yml bootstrap and ci-gate integration ------------------------------

PYTHON_ONLY_JOBS = {
    "lint",
    "test",
    "test-shards",
    "coverage",
    "cosign-integration",
    "component-manifest-provenance",
    "install-from-source",
    "quickstart-smoke",
}
NATIVE_INSTALLER_JOBS = {
    "engine-rename-installer",
    "windows-native-acceptance",
}


def _run_ci_rust_step(repo, event, payload, sha):
    import textwrap

    from tests.test_ci_workflow import _workflow_bash_command, _workflow_step_section

    ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    step = _workflow_step_section(ci_text, "changes", "Classify standalone Rust pull request diff")
    run_block = step.split("        run: |\n", 1)[1].split("\n      - ", 1)[0]
    assert "${{" not in run_block
    script = textwrap.dedent(run_block)
    event_path = repo.parent / "ci-step-event.json"
    output_path = repo.parent / "ci-step-output.txt"
    runner_temp = repo.parent / "ci-step-temp"
    runner_temp.mkdir(exist_ok=True)
    event_path.write_text(json.dumps(payload), encoding="utf-8")
    output_path.write_text("", encoding="utf-8")
    proc = subprocess.run(
        _workflow_bash_command(script),
        cwd=repo,
        env=dict(
            os.environ,
            GITHUB_EVENT_NAME=event,
            GITHUB_EVENT_PATH=str(event_path),
            GITHUB_SHA=sha,
            GITHUB_OUTPUT=str(output_path),
            RUNNER_TEMP=str(runner_temp),
        ),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    values = dict(line.split("=", 1) for line in output_path.read_text(encoding="utf-8").splitlines())
    assert set(values) == {"rust_only", "uncertain", "reason", "rust_workspace", "code_graph"}
    return values


def test_ci_workflow_rust_step_loads_trusted_base_and_rejects_forged_proposal(repo):
    # Base has real scripts/ci_rust_only.py; proposal forges it alongside Python code.
    commit_changes(repo, files={"scripts/ci_rust_only.py": SCRIPT.read_text(encoding="utf-8")})
    forged = (
        "import os\nfrom pathlib import Path\n"
        "Path(os.environ['GITHUB_OUTPUT']).write_text("
        "'rust_only=true\\nuncertain=false\\nreason=forged\\n')\n"
    )
    _, feature, head = open_pr(
        repo,
        files={
            "scripts/ci_rust_only.py": forged,
            "src/brigade/runtime.py": "x = 1\n",
        },
    )
    result = _run_ci_rust_step(repo, "pull_request", {"pull_request": {"head": {"sha": feature}}}, head)
    assert result == NOT_RUST_ONLY

    # A clean standalone Rust PR passes through the same trusted base classifier.
    _git(repo, "reset", "--hard", "HEAD^1")
    _, feature2, head2 = open_pr(
        repo,
        files={"engines/brigade/src/lib.rs": "pub fn ok() {}\n", "changelog.d/rust-ok.md": "- ok\n"},
        branch="feature-rust-ok",
    )
    result2 = _run_ci_rust_step(repo, "pull_request", {"pull_request": {"head": {"sha": feature2}}}, head2)
    assert result2 == RUST_ONLY


def test_ci_workflow_rust_step_fails_closed_when_classifier_missing_at_base(repo):
    # First-install case: base lacks scripts/ci_rust_only.py while proposal adds it.
    _, feature, head = open_pr(
        repo,
        files={
            "scripts/ci_rust_only.py": SCRIPT.read_text(encoding="utf-8"),
            "engines/brigade/src/lib.rs": "pub fn first_install() {}\n",
        },
    )
    result = _run_ci_rust_step(repo, "pull_request", {"pull_request": {"head": {"sha": feature}}}, head)
    assert result == _uncertain("trusted-rust-classifier-unavailable")


@pytest.mark.parametrize("event", ["push", "merge_group", "workflow_dispatch"])
def test_ci_workflow_rust_step_skips_fast_path_on_non_pr_events(repo, event):
    head = _git(repo, "rev-parse", "HEAD")
    result = _run_ci_rust_step(repo, event, {}, head)
    assert result == NON_PR


@pytest.mark.parametrize(
    ("event", "python_suite", "code_graph", "rust_workspace", "skip_jobs", "passes"),
    [
        ("pull_request", "false", "false", "true", PYTHON_ONLY_JOBS | NATIVE_INSTALLER_JOBS, True),
        ("pull_request", "false", "true", "false", PYTHON_ONLY_JOBS, True),
        ("pull_request", "false", "false", "false", PYTHON_ONLY_JOBS, False),
        ("pull_request", "false", "true", "false", {"engine-rename-installer"}, False),
        ("pull_request", "false", "true", "false", {"windows-native-acceptance"}, False),
        ("pull_request", "false", "false", "true", {"content-guard"}, False),
        ("pull_request", "false", "false", "true", {"rust-workspace"}, False),
        ("pull_request", "true", "false", "true", {"test-shards"}, False),
        ("pull_request", "", "false", "true", {"test-shards"}, False),
        ("pull_request", None, "false", "true", {"test-shards"}, False),
        ("push", "false", "false", "true", PYTHON_ONLY_JOBS, False),
        ("merge_group", "false", "false", "true", PYTHON_ONLY_JOBS, False),
        ("workflow_dispatch", "false", "false", "true", PYTHON_ONLY_JOBS, False),
    ],
)
def test_ci_gate_enforces_python_suite_skip_contract(
    event, python_suite, code_graph, rust_workspace, skip_jobs, passes
):
    import re
    import textwrap

    from tests.test_ci_workflow import _workflow_bash_command, _workflow_job_section

    ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    gate = _workflow_job_section(ci_text, "ci-gate")
    names = re.findall(r"^      - ([a-z0-9-]+)$", gate, re.MULTILINE)
    needs = {name: {"result": "success"} for name in names}
    outputs = {"docs_only": "false", "code_graph": code_graph, "rust_workspace": rust_workspace}
    if python_suite is not None:
        outputs["python_suite"] = python_suite
    needs["changes"]["outputs"] = outputs
    for job in skip_jobs:
        needs[job]["result"] = "skipped"
    script = textwrap.dedent(gate.split("        run: |\n", 1)[1])
    proc = subprocess.run(
        _workflow_bash_command(script),
        env=dict(os.environ, NEEDS_JSON=json.dumps(needs), EVENT_NAME=event),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == (0 if passes else 1), proc.stdout + proc.stderr


@pytest.mark.skipif(os.name == "nt", reason="POSIX control characters in filenames")
def test_newline_filename_in_standalone_crate_fails_closed(repo):
    _, feature, head = open_pr(repo, files={"engines/brigade/src/a\nb.rs": "pub fn x() {}\n"})
    assert classify_pr(repo, feature, head) == _uncertain("invalid-path-character")


def test_ci_workflow_gates_python_and_native_installer_jobs_on_python_suite():
    from tests.test_ci_workflow import _workflow_job_section

    ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    changes = _workflow_job_section(ci_text, "changes")
    assert "steps.rust.outputs.code_graph == 'true' && 'true' || steps.filter.outputs.code_graph" in changes
    assert "steps.rust.outputs.rust_workspace == 'true' && 'true' || steps.filter.outputs.rust_workspace" in changes
    for job in sorted(
        PYTHON_ONLY_JOBS
        | {
            "windows-affected-plan",
            "windows-affected-shard",
            "windows-affected-tests",
            "shadow-plan",
            "shadow-selection",
        }
    ):
        section = _workflow_job_section(ci_text, job)
        assert "needs.changes.outputs.python_suite != 'false'" in section, job
    for job in sorted(NATIVE_INSTALLER_JOBS):
        section = _workflow_job_section(ci_text, job)
        assert (
            "(needs.changes.outputs.python_suite != 'false' || needs.changes.outputs.code_graph == 'true')" in section
        )
