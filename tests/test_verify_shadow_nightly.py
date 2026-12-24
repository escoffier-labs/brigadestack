from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/verify-shadow-nightly.yml"
RUST_TOOLCHAIN = "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8 # master"
RUST_CACHE = "Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3"
SHARD_PLAN_ENV = (
    "BRIGADE_CI_SHARD_PLAN: ${{ hashFiles('scripts/ci_shard_plan.json') != '' && 'scripts/ci_shard_plan.json' || '' }}"
)


def _workflow_job_section(text: str, job_name: str) -> str:
    start = text.index(f"  {job_name}:")
    next_job = re.search(r"^  [a-z0-9][a-z0-9-]*:$", text[start + 1 :], re.MULTILINE)
    end = start + 1 + next_job.start() if next_job else len(text)
    return text[start:end]


def _workflow_step_section(text: str, job_name: str, step_name: str) -> str:
    job = _workflow_job_section(text, job_name)
    marker = f"      - name: {step_name}"
    start = job.index(marker)
    next_step = job.find("\n      - name:", start + len(marker))
    end = next_step if next_step != -1 else len(job)
    return job[start:end]


def test_verify_shadow_observe_points_python_at_built_brigade_verify():
    text = WORKFLOW.read_text()
    observe = _workflow_job_section(text, "verify-observe")

    # Job-level env, set before any step runs, so every pytest process in
    # both observation passes resolves the Rust authority built below.
    assert (
        "    env:\n"
        "      # The Rust work-verify gate is the authority; point Python at the build below.\n"
        "      BRIGADE_VERIFY_BIN: ${{ github.workspace }}/target/debug/brigade-verify\n"
    ) in observe
    assert observe.index("BRIGADE_VERIFY_BIN:") < observe.index("    steps:")


def test_verify_shadow_observe_builds_brigade_verify_before_observation_steps():
    text = WORKFLOW.read_text()
    observe = _workflow_job_section(text, "verify-observe")

    assert f"uses: {RUST_TOOLCHAIN}" in observe
    assert "          toolchain: stable" in observe
    assert f"uses: {RUST_CACHE}" in observe
    assert "          workspaces: ." in observe
    assert (
        "      - name: Build brigade-verify\n"
        "        run: cargo build --locked -p brigade-verify-engine --bin brigade-verify\n"
    ) in observe

    build = observe.index("cargo build --locked -p brigade-verify-engine --bin brigade-verify")
    outcomes_marker = "      - name: Collect clean ground-truth outcomes\n"
    edges_marker = "      - name: Collect traced dynamic edges\n"
    assert observe.index(RUST_TOOLCHAIN) < build
    assert observe.index(RUST_CACHE) < build
    assert build < observe.index(outcomes_marker)
    assert build < observe.index(edges_marker)
    # The build must also follow the Python install so a dependency failure
    # cannot hide behind, or be skipped by, an earlier cached Rust build.
    assert observe.index('python -m pip install -e ".[dev,connector]"') < build


def test_verify_shadow_observe_passes_shard_plan_to_both_observation_steps():
    text = WORKFLOW.read_text()

    for step_name in (
        "Collect clean ground-truth outcomes",
        "Collect traced dynamic edges",
    ):
        step = _workflow_step_section(text, "verify-observe", step_name)
        assert f"        env:\n          {SHARD_PLAN_ENV}\n" in step
        # The plan stays on the step env, not in the run command or job env.
        assert "BRIGADE_CI_SHARD_PLAN" not in step.split("        run:", 1)[1]
