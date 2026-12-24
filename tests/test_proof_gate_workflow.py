"""Tests for fail-closed path gating in the Proof Gate workflow."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
import textwrap

import pytest

from tests.test_ci_workflow import _workflow_bash_command

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "proof-gate.yml"
POLICY_PATH = ROOT / ".brigade" / "proof-policy.json"

STEP_RE = re.compile(r"^      - name: (.+)$", re.MULTILINE)

HEAVY_TRUE_STEPS = (
    "Set up Python",
    "Install Brigade",
    "Read proof toolchain pins",
    "Install pinned Rust toolchain",
    "Cache cargo registry and Kani",
    "Install pinned Kani",
    "Check re-pin approval",
    "Proof gate",
)
ALWAYS_TRUE_STEPS = (
    "Verify proof receipts",
    "Upload proof evidence",
)
SKIP_STEP = "Skip proof gate (no proof-relevant changes)"


def _workflow_text() -> str:
    return WORKFLOW_PATH.read_text(encoding="utf-8")


def _step_blocks(text: str | None = None) -> dict[str, str]:
    workflow = _workflow_text() if text is None else text
    job = workflow.split("jobs:\n", 1)[1]
    matches = list(STEP_RE.finditer(job))
    blocks: dict[str, str] = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(job)
        blocks[match.group(1).strip()] = job[match.start() : end]
    return blocks


def _block_run(block: str) -> str:
    lines = block.splitlines()
    for index, line in enumerate(lines):
        if line == "        run: |":
            body: list[str] = []
            for content in lines[index + 1 :]:
                if content and not content.startswith("          "):
                    break
                body.append(content)
            return textwrap.dedent("\n".join(body)) + "\n"
        if line.startswith("        run: "):
            return line.split("        run: ", 1)[1]
    raise AssertionError("step has no run block")


def _classifier_script() -> str:
    blocks = _step_blocks()
    return _block_run(blocks["Classify proof-relevant changes"])


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _commit(repo: Path, message: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "--allow-empty", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


@dataclass
class RepoState:
    path: Path
    base_sha: str
    pr_head_sha: str
    merge_sha: str


def _build_pr_repo(
    tmp_path: Path,
    *,
    changes: dict[str, str] | None = None,
    include_policy: bool = True,
    base_policy: str | None = None,
    empty_diff: bool = False,
) -> RepoState:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "proof-gate-test@example.com")
    _git(repo, "config", "user.name", "Proof Gate Test")
    _write(repo / "README.md", "base\n")
    if include_policy:
        policy_text = base_policy if base_policy is not None else POLICY_PATH.read_text(encoding="utf-8")
        _write(repo / ".brigade" / "proof-policy.json", policy_text)
    base_sha = _commit(repo, "base")
    _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
    _git(repo, "checkout", "-b", "pr")
    for relative, content in (changes or {}).items():
        _write(repo / relative, content)
    pr_head_sha = _commit(repo, "pull request head")
    _git(repo, "checkout", "main")
    if empty_diff:
        base_tree = _git(repo, "rev-parse", f"{base_sha}^{{tree}}")
        merge_sha = _git(
            repo,
            "commit-tree",
            base_tree,
            "-p",
            base_sha,
            "-p",
            pr_head_sha,
            "-m",
            "test merge",
        )
        _git(repo, "reset", "--hard", merge_sha)
        merge_sha = _git(repo, "rev-parse", "HEAD")
    else:
        _git(repo, "merge", "--no-ff", "--no-edit", "pr")
        merge_sha = _git(repo, "rev-parse", "HEAD")
    return RepoState(repo, base_sha, pr_head_sha, merge_sha)


def _run_classifier(
    state: RepoState,
    *,
    base_ref: str = "main",
    event_action: str = "synchronize",
    event_label: str = "",
    github_sha: str | None = None,
    pr_head_sha: str | None = None,
) -> tuple[dict[str, str], str]:
    output_path = state.path.parent / "github-output.txt"
    summary_path = state.path.parent / "github-summary.md"
    output_path.write_text("", encoding="utf-8")
    summary_path.write_text("", encoding="utf-8")
    env = os.environ.copy()
    env.update(
        {
            "BASE_REF": base_ref,
            "EVENT_ACTION": event_action,
            "EVENT_LABEL": event_label,
            "PR_HEAD_SHA": state.pr_head_sha if pr_head_sha is None else pr_head_sha,
            "GITHUB_SHA": state.merge_sha if github_sha is None else github_sha,
            "GITHUB_OUTPUT": str(output_path),
            "GITHUB_STEP_SUMMARY": str(summary_path),
        }
    )
    result = subprocess.run(
        _workflow_bash_command(_classifier_script()),
        cwd=state.path,
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    outputs: dict[str, str] = {}
    for line in output_path.read_text(encoding="utf-8").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            outputs[key] = value
    assert set(outputs) == {"run_gate", "reason"}
    return outputs, result.stdout


@pytest.mark.parametrize(
    "path",
    [
        "engines/brigade/src/lib.rs",
        "docs/guide.md",
        "README.md",
    ],
)
def test_unrelated_changes_skip_the_gate(tmp_path: Path, path: str) -> None:
    state = _build_pr_repo(tmp_path, changes={path: "changed\n"})

    outputs, _ = _run_classifier(state)

    assert outputs == {"run_gate": "false", "reason": "no-proof-paths-changed"}


@pytest.mark.parametrize(
    "path",
    [
        # `**/` must match zero segments.
        "engines/memory/src/recall.rs",
        # `**/` must match multiple segments.
        "engines/memory/src/sub/foo.rs",
        "engines/memory/src/deep/nested/sub/foo.rs",
    ],
)
def test_impl_globs_match_zero_or_more_segments(tmp_path: Path, path: str) -> None:
    state = _build_pr_repo(tmp_path, changes={path: "changed\n"})

    outputs, _ = _run_classifier(state)

    assert outputs == {"run_gate": "true", "reason": "proof-paths-changed"}


@pytest.mark.parametrize(
    "path",
    [
        "Cargo.lock",
        "Cargo.toml",
        "engines/memory/Cargo.toml",
        "proof-rust-toolchain.toml",
        ".brigade/proof-policy.json",
        ".github/workflows/proof-gate.yml",
        "src/brigade/proof/gate.py",
        "engines/memory/src/kani_proofs.rs",
        "src/brigade/cli/proof.py",
    ],
)
def test_policy_build_toolchain_spec_and_gate_paths_run_the_gate(tmp_path: Path, path: str) -> None:
    policy_text = POLICY_PATH.read_text(encoding="utf-8")
    content = policy_text + "\n" if path == ".brigade/proof-policy.json" else "changed\n"
    state = _build_pr_repo(tmp_path, changes={path: content})

    outputs, _ = _run_classifier(state)

    assert outputs == {"run_gate": "true", "reason": "proof-paths-changed"}


def test_forged_policy_in_proposal_cannot_hide_impl_changes(tmp_path: Path) -> None:
    forged_policy = (
        '{"schema": "brigade.proof_policy.v1", "schema_version": 1, '
        '"spec_globs": [], "impl_globs": [], "build_config_globs": [], '
        '"checker": {"toolchain_file": ""}}\n'
    )
    state = _build_pr_repo(
        tmp_path,
        changes={
            ".brigade/proof-policy.json": forged_policy,
            "engines/memory/src/recall.rs": "changed\n",
        },
    )

    outputs, stdout = _run_classifier(state)

    assert outputs == {"run_gate": "true", "reason": "proof-paths-changed"}
    assert "run_gate=true" in stdout


def test_classifier_reads_policy_from_base_ref_not_working_tree(tmp_path: Path) -> None:
    state = _build_pr_repo(
        tmp_path,
        changes={"engines/memory/src/recall.rs": "changed\n"},
    )
    # Dirty the proposal's working tree with an emptied policy. The classifier
    # must still read the trusted policy from origin/main via `git show`.
    _write(
        state.path / ".brigade" / "proof-policy.json",
        '{"spec_globs": [], "impl_globs": [], "build_config_globs": []}\n',
    )

    outputs, _ = _run_classifier(state)

    assert outputs == {"run_gate": "true", "reason": "proof-paths-changed"}


def test_classifier_uses_base_policy_for_custom_globs(tmp_path: Path) -> None:
    base_policy = (
        '{"spec_globs": ["specs/swarm/**"], "impl_globs": ["src/swarm/**"], '
        '"build_config_globs": ["Cargo.toml"], "checker": {}}\n'
    )
    state = _build_pr_repo(
        tmp_path,
        base_policy=base_policy,
        changes={"specs/swarm/check.rs": "changed\n"},
    )

    outputs, _ = _run_classifier(state)

    assert outputs == {"run_gate": "true", "reason": "proof-paths-changed"}


def test_repin_approval_label_event_runs_the_gate_on_unrelated_diff(tmp_path: Path) -> None:
    state = _build_pr_repo(tmp_path, changes={"docs/guide.md": "changed\n"})

    outputs, _ = _run_classifier(
        state,
        event_action="labeled",
        event_label="proof-repin-approved",
    )

    assert outputs == {"run_gate": "true", "reason": "repin-label-event"}


@pytest.mark.parametrize(
    ("event_action", "event_label"),
    [
        ("labeled", "workflow-change-approved"),
        ("unlabeled", "proof-repin-approved"),
        ("synchronize", "proof-repin-approved"),
        ("reopened", "proof-repin-approved"),
    ],
)
def test_repin_label_shortcut_requires_exact_labeled_event(tmp_path: Path, event_action: str, event_label: str) -> None:
    state = _build_pr_repo(tmp_path, changes={"docs/guide.md": "changed\n"})

    outputs, _ = _run_classifier(state, event_action=event_action, event_label=event_label)

    assert outputs == {"run_gate": "false", "reason": "no-proof-paths-changed"}


def test_missing_base_policy_is_bootstrap_and_fails_closed(tmp_path: Path) -> None:
    state = _build_pr_repo(
        tmp_path,
        include_policy=False,
        changes={"docs/guide.md": "changed\n"},
    )

    outputs, _ = _run_classifier(state)

    assert outputs == {"run_gate": "true", "reason": "policy-bootstrap"}


@pytest.mark.parametrize(
    "base_ref",
    ["", "../main", "main..evil", "-main", "main;echo pwned", "bad ref", "main$"],
)
def test_invalid_base_ref_fails_closed(tmp_path: Path, base_ref: str) -> None:
    state = _build_pr_repo(tmp_path, changes={"docs/guide.md": "changed\n"})

    outputs, _ = _run_classifier(state, base_ref=base_ref)

    assert outputs == {"run_gate": "true", "reason": "classifier-error"}


def test_non_merge_head_fails_closed(tmp_path: Path) -> None:
    state = _build_pr_repo(tmp_path, changes={"docs/guide.md": "changed\n"})
    _git(state.path, "checkout", "--detach", state.pr_head_sha)

    outputs, _ = _run_classifier(
        state,
        github_sha=state.pr_head_sha,
        pr_head_sha=state.pr_head_sha,
    )

    assert outputs == {"run_gate": "true", "reason": "classifier-error"}


def test_head_sha_mismatch_fails_closed(tmp_path: Path) -> None:
    state = _build_pr_repo(tmp_path, changes={"docs/guide.md": "changed\n"})

    outputs, _ = _run_classifier(state, github_sha="0" * 40)

    assert outputs == {"run_gate": "true", "reason": "classifier-error"}


def test_merge_commit_with_wrong_second_parent_fails_closed(tmp_path: Path) -> None:
    state = _build_pr_repo(tmp_path, changes={"docs/guide.md": "changed\n"})

    outputs, _ = _run_classifier(state, pr_head_sha=state.base_sha)

    assert outputs == {"run_gate": "true", "reason": "classifier-error"}


def test_empty_diff_fails_closed(tmp_path: Path) -> None:
    state = _build_pr_repo(tmp_path, changes={}, empty_diff=True)

    outputs, _ = _run_classifier(state)

    assert outputs == {"run_gate": "true", "reason": "empty-diff"}


def test_workflow_keeps_strict_security_posture_and_gates_every_heavy_step() -> None:
    text = _workflow_text()
    blocks = _step_blocks(text)

    assert "pull_request_target" not in text
    assert "on:\n  pull_request:\n    types: [opened, synchronize, reopened, labeled, unlabeled]\n" in text
    assert "permissions:\n  contents: read\n  issues: read\n  pull-requests: read\n" in text
    assert "uses: actions/checkout@v7" in text
    assert "fetch-depth: 0" in text
    assert "persist-credentials: false" in text
    assert "contents: write" not in text
    assert "pull-requests: write" not in text

    step_names = list(blocks)
    assert step_names[:2] == ["Check out the pull request", "Classify proof-relevant changes"]
    assert step_names[-1] == SKIP_STEP

    classifier = blocks["Classify proof-relevant changes"]
    assert "        id: scope\n" in classifier
    for expected in (
        "BASE_REF: ${{ github.base_ref }}",
        "EVENT_ACTION: ${{ github.event.action }}",
        "EVENT_LABEL: ${{ github.event.label.name }}",
        "PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}",
    ):
        assert expected in classifier

    for name in HEAVY_TRUE_STEPS:
        assert "        if: ${{ steps.scope.outputs.run_gate != 'false' }}\n" in blocks[name], name
    for name in ALWAYS_TRUE_STEPS:
        assert "        if: ${{ always() && steps.scope.outputs.run_gate != 'false' }}\n" in blocks[name], name
    assert (
        "        if: ${{ steps.scope.outcome == 'success' && steps.scope.outputs.run_gate == 'false' }}\n"
        in blocks[SKIP_STEP]
    )

    # No pull-request metadata expressions inside any run script.
    for name, block in blocks.items():
        if "        run: " in block:
            assert "${{" not in _block_run(block), name


def test_skip_notice_writes_one_line_to_stdout_and_step_summary(tmp_path: Path) -> None:
    block = _step_blocks()[SKIP_STEP]
    summary_path = tmp_path / "summary.md"
    summary_path.write_text("", encoding="utf-8")
    env = os.environ.copy()
    env["GITHUB_STEP_SUMMARY"] = str(summary_path)

    result = subprocess.run(
        _workflow_bash_command(_block_run(block)),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    notice = result.stdout.strip()
    assert "Proof gate skipped" in notice
    assert "no proof-policy paths changed" in notice
    assert summary_path.read_text(encoding="utf-8").splitlines() == [notice]


@pytest.mark.parametrize(
    "path",
    [
        ".cargo/config",
        ".cargo/config.toml",
        "engines/memory/.cargo/config",
        "rust-toolchain",
        "rust-toolchain.toml",
        "engines/memory/rust-toolchain.toml",
        "build.rs",
        "engines/memory/build.rs",
        "engines/brigade/Cargo.toml",
        "lean-toolchain",
        "lakefile.lean",
        "lakefile.toml",
        "lake-manifest.json",
    ],
)
def test_build_and_toolchain_surfaces_trigger_proof_gate(tmp_path: Path, path: str) -> None:
    state = _build_pr_repo(tmp_path, changes={path: "changed\n"})
    outputs, _ = _run_classifier(state)
    assert outputs == {"run_gate": "true", "reason": "proof-paths-changed"}


def test_empty_policy_glob_list_fails_closed(tmp_path: Path) -> None:
    import json

    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    policy["spec_globs"] = []
    state = _build_pr_repo(
        tmp_path,
        base_policy=json.dumps(policy),
        changes={"docs/guide.md": "changed\n"},
    )
    outputs, _ = _run_classifier(state)
    assert outputs == {"run_gate": "true", "reason": "classifier-error"}


def test_character_class_glob_in_base_policy_matches(tmp_path: Path) -> None:
    import json

    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    policy["impl_globs"] = ["engines/memory/src/part_[ab].rs"]
    state = _build_pr_repo(
        tmp_path,
        base_policy=json.dumps(policy),
        changes={"engines/memory/src/part_b.rs": "pub fn x() {}\n"},
    )
    outputs, _ = _run_classifier(state)
    assert outputs == {"run_gate": "true", "reason": "proof-paths-changed"}


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlinks and newline filenames")
def test_newline_filename_and_symlink_fail_closed(tmp_path: Path) -> None:
    state_nl = _build_pr_repo(
        tmp_path / "nl",
        changes={"src/brigade/proof/a\nb.py": "x = 1\n"},
    )
    outputs_nl, _ = _run_classifier(state_nl)
    assert outputs_nl == {"run_gate": "true", "reason": "proof-paths-changed"}

    state_sym = _build_pr_repo(tmp_path / "sym", changes={"docs/guide.md": "ok\n"})
    _git(state_sym.path, "checkout", "pr")
    link = state_sym.path / "docs" / "escape"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to("../engines/memory")
    pr_head = _commit(state_sym.path, "add symlink")
    _git(state_sym.path, "checkout", "main")
    _git(state_sym.path, "reset", "--hard", state_sym.base_sha)
    _git(state_sym.path, "merge", "--no-ff", "--no-edit", "pr")
    merge_sha = _git(state_sym.path, "rev-parse", "HEAD")
    outputs_sym, _ = _run_classifier(RepoState(state_sym.path, state_sym.base_sha, pr_head, merge_sha))
    assert outputs_sym == {"run_gate": "true", "reason": "unsafe-diff-mode"}
