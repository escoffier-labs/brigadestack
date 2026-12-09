import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from scripts import ci_pytest_shard

ROOT = Path(__file__).resolve().parents[1]


def test_shard_assignment_is_stable_disjoint_and_exhaustive():
    nodeids = [f"tests/test_{number}.py::test_{number}" for number in range(200)]
    first = [
        [nodeid for nodeid in nodeids if ci_pytest_shard.shard_for_nodeid(nodeid, 4) == index] for index in range(4)
    ]
    second = [
        [nodeid for nodeid in nodeids if ci_pytest_shard.shard_for_nodeid(nodeid, 4) == index] for index in range(4)
    ]
    flattened = [nodeid for shard in first for nodeid in shard]
    assert first == second
    assert sorted(flattened) == sorted(nodeids)
    assert len(flattened) == len(set(flattened))
    assert all(first)


@pytest.mark.parametrize(("index", "count"), [(-1, 4), (4, 4), (0, 0)])
def test_shard_plugin_rejects_invalid_coordinates(index, count):
    with pytest.raises(ValueError, match="shard index"):
        ci_pytest_shard.ShardPlugin(index=index, count=count)


def test_main_loads_selector_as_plugin_and_forwards_pytest_arguments(monkeypatch, tmp_path):
    recorded = {}

    def fake_main(args):
        recorded["args"] = args
        return 17

    monkeypatch.setattr(ci_pytest_shard.pytest, "main", fake_main)
    result_json = tmp_path / "shard.json"
    result = ci_pytest_shard.main(
        ["--shard-index", "2", "--shard-count", "4", "--result-json", str(result_json), "--", "-q", "tests/x.py"]
    )
    assert result == 17
    assert recorded["args"] == [
        "-p",
        "ci_pytest_shard",
        "--ci-shard-index=2",
        "--ci-shard-count=4",
        f"--ci-shard-result-json={result_json.resolve()}",
        "-q",
        "tests/x.py",
    ]


@pytest.mark.parametrize("workers", [None, "2"])
def test_shard_runs_exactly_its_selection_serially_and_under_xdist(tmp_path, workers):
    if workers is not None:
        pytest.importorskip("xdist")
    suite = tmp_path / "test_probe.py"
    suite.write_text(
        "import os, pathlib, pytest\n"
        "@pytest.mark.parametrize('case', range(40))\n"
        "def test_case(case, request):\n"
        "    ran = pathlib.Path(os.environ['SHARD_PROBE_DIR'])\n"
        "    (ran / str(case)).write_text(request.node.nodeid)\n"
    )
    ran = tmp_path / "ran"
    ran.mkdir()
    result_json = tmp_path / "shard.json"
    command = [
        sys.executable,
        str(ROOT / "scripts/ci_pytest_shard.py"),
        "--shard-index",
        "1",
        "--shard-count",
        "4",
        "--result-json",
        str(result_json),
        "--",
        "-q",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(tmp_path),
        "-c",
        str(tmp_path / "pytest.ini"),
        str(suite),
    ]
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    if workers is not None:
        command[command.index("--") + 1 : command.index("--") + 1] = ["-n", workers]
    result = subprocess.run(
        command,
        cwd=tmp_path,
        env=dict(os.environ, SHARD_PROBE_DIR=str(ran)),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    nodeids = [f"test_probe.py::test_case[{case}]" for case in range(40)]
    expected = {nodeid for nodeid in nodeids if ci_pytest_shard.shard_for_nodeid(nodeid, 4) == 1}
    executed = {path.read_text() for path in ran.iterdir()}
    assert executed == expected
    markers = [line for line in result.stdout.splitlines() if line.startswith("CI shard ")]
    assert markers == [f"CI shard 2/4: selected {len(expected)} of 40 tests"]
    summary = result.stdout.splitlines()[-1]
    assert result.stdout.index(markers[0]) < result.stdout.index(summary)
    recorded = json.loads(result_json.read_text())
    assert recorded["collected"] == 40
    assert recorded["selected"] == len(expected)
    assert recorded["counts"]["passed"] == len(expected)


def test_empty_shard_is_successful_after_nonempty_collection():
    plugin = ci_pytest_shard.ShardPlugin(index=0, count=4)
    plugin.collected = 3
    plugin.selected = 0
    session = SimpleNamespace(exitstatus=pytest.ExitCode.NO_TESTS_COLLECTED, config=SimpleNamespace())
    plugin.pytest_sessionfinish(session, pytest.ExitCode.NO_TESTS_COLLECTED)
    assert session.exitstatus == pytest.ExitCode.OK


# --- bounded retry of failed tests ---------------------------------------------------

PROBE_CONFTEST = """
import os, pathlib
RUNS = pathlib.Path(os.environ["RETRY_PROBE_DIR"])

def pytest_collection_modifyitems(items):
    if os.environ.get("RETRY_PROBE_VANISH") and (RUNS / "ran-once").exists():
        items[:] = [item for item in items if "vanish" not in item.name]
    if (RUNS / "first-done").exists():
        import pytest
        for item in items:
            if "xpass" in item.name:
                item.add_marker(pytest.mark.xfail(strict="strict" in item.name, reason="retry"))

def pytest_runtest_teardown(item):
    if os.environ.get("RETRY_PROBE_ERROR") and (RUNS / "first-done").exists():
        import pytest
        report = pytest.TestReport(item.nodeid, item.location, {}, "failed", "infra", "???")
        item.config.hook.pytest_runtest_logreport(report=report)

def pytest_sessionfinish(session):
    (RUNS / "first-done").touch()
"""


def _probe(tmp_path, body, *, conftest=PROBE_CONFTEST):
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "conftest.py").write_text(conftest)
    (tmp_path / "test_probe.py").write_text(
        "import os, pathlib, pytest\n"
        "RUNS = pathlib.Path(os.environ['RETRY_PROBE_DIR'])\n"
        "def attempt(name):\n"
        "    with open(RUNS / name, 'a') as handle:\n"
        "        handle.write('x')\n"
        "    return (RUNS / name).read_text().count('x')\n" + body
    )
    (tmp_path / "runs").mkdir(exist_ok=True)


def _run_retry(tmp_path, *pytest_args, workers=None, env=None, launcher=(), bare=False, event="pull_request"):
    report = tmp_path / ci_pytest_shard.REPORT_NAME
    summary = tmp_path / "summary.md"
    command = [
        sys.executable,
        str(ROOT / "scripts/ci_pytest_shard.py"),
        "--shard-index",
        "0",
        "--shard-count",
        "1",
        *(["--retry-report"] if bare else ["--retry-report", str(report)]),
        *launcher,
        "--",
        "-q",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(tmp_path),
        "-c",
        str(tmp_path / "pytest.ini"),
    ]
    if workers is not None:
        command += ["-n", workers]
    command += [*pytest_args, str(tmp_path / "test_probe.py")]
    result = subprocess.run(
        command,
        cwd=tmp_path,
        env=dict(
            {key: value for key, value in os.environ.items() if key != "GITHUB_EVENT_NAME"},
            RETRY_PROBE_DIR=str(tmp_path / "runs"),
            GITHUB_STEP_SUMMARY=str(summary),
            **({} if event is None else {"GITHUB_EVENT_NAME": event}),
            **(env or {}),
        ),
        capture_output=True,
        text=True,
        timeout=120,
    )
    data = json.loads(report.read_text()) if report.is_file() else None
    return result, data, summary.read_text() if summary.exists() else ""


def _runs(tmp_path, name):
    path = tmp_path / "runs" / name
    return path.read_text().count("x") if path.exists() else 0


FLAKY = "def test_flaky():\n    assert attempt('flaky') > 1, 'first attempt fails'\n"


@pytest.mark.parametrize("workers", [None, "2"])
def test_retry_recovers_one_failure_and_preserves_first_run_artifacts(tmp_path, workers):
    if workers is not None:
        pytest.importorskip("xdist")
    _probe(tmp_path, FLAKY + "def test_ok():\n    pass\n")
    junit = tmp_path / "first.xml"
    result, report, summary = _run_retry(tmp_path, f"--junitxml={junit}", "-o", "junit_family=xunit1", workers=workers)
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == "recovered"
    assert report["tests"][0]["nodeid"] == "test_probe.py::test_flaky"
    assert "first attempt fails" in report["tests"][0]["first_reason"]
    assert _runs(tmp_path, "flaky") == 2
    # The shadow JUnit file still describes the first run, including its failure.
    first = junit.read_text()
    assert 'failures="1"' in first and "first attempt fails" in first
    assert "## Pytest shard retries" in summary and "test\\_probe" in summary


def test_retry_keeps_original_coverage_data(tmp_path):
    pytest.importorskip("pytest_cov")
    _probe(tmp_path, FLAKY)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/__init__.py").write_text("VALUE = 1\n")
    coverage_file = tmp_path / ".cov.first"
    result, report, _ = _run_retry(
        tmp_path, f"--cov={tmp_path / 'pkg'}", "--cov-report=", env={"COVERAGE_FILE": str(coverage_file)}
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == "recovered"
    assert coverage_file.exists()
    assert [path.name for path in tmp_path.glob(".cov*")] == [".cov.first"]
    before = coverage_file.stat().st_mtime_ns
    assert before == coverage_file.stat().st_mtime_ns


def test_double_failure_keeps_failing_status_and_still_writes_the_report(tmp_path):
    _probe(tmp_path, "def test_always():\n    attempt('always')\n    assert False, 'still broken'\n")
    result, report, summary = _run_retry(tmp_path)
    assert result.returncode == 1
    assert _runs(tmp_path, "always") == 2
    assert report["status"] == "retry_failed"
    assert report["tests"][0]["retry_outcome"] == "failed"
    assert "still broken" in report["tests"][0]["first_reason"]
    assert "retry failed" in summary


@pytest.mark.parametrize(("count", "retried"), [(5, True), (6, False)])
def test_retry_is_capped_at_five_failures(tmp_path, count, retried):
    _probe(
        tmp_path,
        "@pytest.mark.parametrize('case', range(%d))\n"
        "def test_flaky(case):\n    assert attempt(f'flaky{case}') > 1\n" % count,
    )
    result, report, summary = _run_retry(tmp_path)
    if retried:
        assert result.returncode == 0, result.stdout + result.stderr
        assert report["status"] == "recovered" and len(report["tests"]) == 5
    else:
        assert result.returncode == 1
        assert report is None
        assert "too\\_many\\_failures" in summary and "6 failed in the first run" in summary
        assert summary.count("\n- ") == count
        assert all(_runs(tmp_path, f"flaky{case}") == 1 for case in range(count))


@pytest.mark.parametrize(
    ("second_run", "outcome"),
    [
        ("pytest.skip('gone on retry')", "skipped"),
        ("pytest.xfail('expected on retry')", "xfail"),
    ],
)
def test_retry_that_does_not_pass_is_not_green(tmp_path, second_run, outcome):
    _probe(
        tmp_path,
        f"def test_flaky():\n    if attempt('flaky') > 1:\n        {second_run}\n    assert False, 'first run fails'\n",
    )
    result, report, _ = _run_retry(tmp_path)
    assert result.returncode == 1
    assert report["status"] == "retry_failed"
    assert report["tests"][0]["retry_outcome"] == outcome


def test_retry_that_never_runs_the_test_is_not_green(tmp_path):
    _probe(
        tmp_path,
        "def test_vanish():\n    (RUNS / 'ran-once').write_text('x')\n    assert False\n",
    )
    result, report, _ = _run_retry(tmp_path, env={"RETRY_PROBE_VANISH": "1"})
    assert result.returncode == 1
    assert report["status"] == "retry_failed"
    assert report["tests"][0]["retry_outcome"] == "missing"


def test_retry_with_teardown_failure_is_not_green(tmp_path):
    _probe(
        tmp_path,
        "@pytest.fixture\n"
        "def noisy():\n"
        "    yield\n"
        "    if attempt('teardown') > 1:\n"
        "        raise RuntimeError('teardown broke')\n"
        "def test_flaky(noisy):\n"
        "    assert attempt('call') > 1\n",
    )
    result, report, _ = _run_retry(tmp_path)
    assert result.returncode == 1
    assert report["tests"][0]["retry_outcome"] == "failed"


def test_collection_error_blocks_retry(tmp_path):
    _probe(tmp_path, FLAKY)
    (tmp_path / "test_broken.py").write_text("raise RuntimeError('cannot import')\n")
    result, report, _ = _run_retry(tmp_path, "--continue-on-collection-errors", str(tmp_path / "test_broken.py"))
    assert result.returncode != 0
    assert report is None
    assert _runs(tmp_path, "flaky") == 1


def test_stop_after_first_failure_blocks_retry(tmp_path):
    _probe(tmp_path, FLAKY + "def test_never_reached():\n    pass\n")
    result, report, _ = _run_retry(tmp_path, "-x")
    assert result.returncode == 1
    assert report is None
    assert _runs(tmp_path, "flaky") == 1


def test_worker_crash_blocks_retry(tmp_path):
    pytest.importorskip("xdist")
    _probe(tmp_path, FLAKY + "def test_crash():\n    os._exit(3)\n")
    result, report, _ = _run_retry(tmp_path, workers="2")
    assert result.returncode != 0
    assert report is None
    assert _runs(tmp_path, "flaky") == 1


def test_clean_run_writes_no_report_and_no_summary(tmp_path):
    _probe(tmp_path, "def test_ok():\n    pass\n")
    result, report, summary = _run_retry(tmp_path)
    assert result.returncode == 0
    assert report is None
    assert summary == ""


def test_report_write_failure_is_not_green_after_recovery(tmp_path):
    _probe(tmp_path, FLAKY)
    (tmp_path / "pytest-retries.json").mkdir()
    result, _, _ = _run_retry(tmp_path)
    assert result.returncode == 1
    assert _runs(tmp_path, "flaky") == 2


def test_summary_and_report_neutralize_untrusted_text(tmp_path):
    _probe(
        tmp_path,
        "def test_hostile():\n"
        "    attempt('hostile')\n"
        "    raise AssertionError('<b>@octocat</b> \\x1b[31m| [x](http://example.test) ' + 'A' * 500 + '\\nsecond line')\n",
    )
    result, report, summary = _run_retry(tmp_path)
    assert result.returncode == 1
    reason = report["tests"][0]["first_reason"]
    assert len(reason) <= ci_pytest_shard.REASON_LIMIT
    assert "\x1b" not in reason and "second line" not in reason
    assert "\x1b" not in summary
    assert "<b>" not in summary and "@octocat" not in summary and "](http" not in summary
    assert summary.count("\n- ") == 1


def test_retry_report_defaults_to_the_shared_file_name(tmp_path):
    _probe(tmp_path, FLAKY)
    result, report, _ = _run_retry(tmp_path, bare=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == ci_pytest_shard.STATUS_RECOVERED


def test_retry_run_writes_neither_coverage_nor_junit_even_when_inherited(tmp_path):
    pytest.importorskip("pytest_cov")
    _probe(tmp_path, FLAKY)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg/__init__.py").write_text("VALUE = 1\n")
    junit = tmp_path / "inherited.xml"
    coverage_file = tmp_path / ".cov.first"
    result, report, _ = _run_retry(
        tmp_path,
        env={
            "PYTEST_ADDOPTS": "--cov=pkg --cov-report= --cov-fail-under=1 --junitxml=inherited.xml",
            "COVERAGE_FILE": str(coverage_file),
        },
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["status"] == ci_pytest_shard.STATUS_RECOVERED
    assert 'failures="1"' in junit.read_text()
    assert [path.name for path in tmp_path.glob(".cov*")] == [".cov.first"]


def test_retry_timeout_is_internal_and_expiry_fails(tmp_path, monkeypatch):
    _probe(tmp_path, "def test_flaky():\n    import time\n    time.sleep(60)\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    args = ["-q", "-p", "no:cacheprovider", "--rootdir", str(tmp_path), "-c", str(tmp_path / "pytest.ini")]
    outcomes = ci_pytest_shard._run_retry(["test_probe.py::test_flaky"], args, tmp_path, timeout=2)
    assert outcomes == {"test_probe.py::test_flaky": ci_pytest_shard.OUTCOME_TIMEOUT}
    assert ci_pytest_shard.RETRY_TIMEOUT_SECONDS == 600


@pytest.mark.parametrize("flag", [["--retry-timeout", "5"], ["--retry-child", "x"]])
def test_retry_internals_are_not_command_line_options(flag):
    with pytest.raises(SystemExit):
        ci_pytest_shard.main(["--shard-index", "0", "--shard-count", "1", *flag, "--"])


def test_node_ids_reach_the_retry_as_exact_argv_without_a_shell(tmp_path):
    hostile = "case;touch pwned $(touch pwned2) *"
    _probe(
        tmp_path,
        f"@pytest.mark.parametrize('case', [{hostile!r}, 'other'])\n"
        "def test_flaky(case):\n"
        "    assert attempt('flaky' + str(case == 'other')) > 1\n",
    )
    result, report, _ = _run_retry(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert len(report["tests"]) == 2
    assert not (tmp_path / "pwned").exists() and not (tmp_path / "pwned2").exists()


def test_default_invocation_does_not_retry_or_write_a_report(tmp_path):
    _probe(tmp_path, FLAKY)
    command = [
        sys.executable,
        str(ROOT / "scripts/ci_pytest_shard.py"),
        "--shard-index",
        "0",
        "--shard-count",
        "1",
        "--",
        "-q",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(tmp_path),
        "-c",
        str(tmp_path / "pytest.ini"),
        str(tmp_path / "test_probe.py"),
    ]
    result = subprocess.run(
        command,
        cwd=tmp_path,
        env=dict(os.environ, RETRY_PROBE_DIR=str(tmp_path / "runs")),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 1
    assert _runs(tmp_path, "flaky") == 1
    assert not list(tmp_path.glob("pytest-retries*"))


@pytest.mark.parametrize(
    ("event", "retries"),
    [
        ("pull_request", True),
        ("merge_group", True),
        ("push", False),
        ("workflow_dispatch", False),
        ("schedule", False),
        ("PULL_REQUEST", False),
        ("", False),
        (None, False),
    ],
)
def test_retry_needs_the_flag_and_an_accepted_event(tmp_path, event, retries):
    _probe(tmp_path, FLAKY)
    result, report, summary = _run_retry(tmp_path, event=event)
    if retries:
        assert result.returncode == 0, result.stdout + result.stderr
        assert report["status"] == ci_pytest_shard.STATUS_RECOVERED
        assert _runs(tmp_path, "flaky") == 2
    else:
        assert result.returncode == 1
        assert report is None and summary == ""
        assert _runs(tmp_path, "flaky") == 1


def test_accepted_event_without_the_flag_does_not_retry(tmp_path):
    _probe(tmp_path, FLAKY)
    command = [
        sys.executable,
        str(ROOT / "scripts/ci_pytest_shard.py"),
        "--shard-index",
        "0",
        "--shard-count",
        "1",
        "--",
        "-q",
        "-p",
        "no:cacheprovider",
        "--rootdir",
        str(tmp_path),
        "-c",
        str(tmp_path / "pytest.ini"),
        str(tmp_path / "test_probe.py"),
    ]
    env = dict(os.environ, RETRY_PROBE_DIR=str(tmp_path / "runs"), GITHUB_EVENT_NAME="pull_request")
    result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert result.returncode == 1
    assert _runs(tmp_path, "flaky") == 1
    assert not list(tmp_path.glob("pytest-retries*"))


def _outcomes(report):
    return {entry["nodeid"]: entry["retry_outcome"] for entry in report["tests"]}


def test_every_retry_outcome_is_reported_per_test_in_one_mixed_run(tmp_path):
    _probe(
        tmp_path,
        "def test_passes():\n    assert attempt('p') > 1\n"
        "def test_fails():\n    attempt('f')\n    assert False\n"
        "def test_skips():\n    if attempt('s') > 1:\n        pytest.skip('later')\n    assert False\n"
        "def test_xfails():\n    if attempt('x') > 1:\n        pytest.xfail('later')\n    assert False\n"
        "def test_xpasslax():\n    assert attempt('l') > 1\n",
    )
    result, report, summary = _run_retry(tmp_path)
    assert result.returncode == 1
    assert report["status"] == ci_pytest_shard.STATUS_RETRY_FAILED
    assert _outcomes(report) == {
        "test_probe.py::test_passes": ci_pytest_shard.OUTCOME_PASSED,
        "test_probe.py::test_fails": ci_pytest_shard.OUTCOME_FAILED,
        "test_probe.py::test_skips": ci_pytest_shard.OUTCOME_SKIPPED,
        "test_probe.py::test_xfails": ci_pytest_shard.OUTCOME_XFAIL,
        "test_probe.py::test_xpasslax": ci_pytest_shard.OUTCOME_XPASS,
    }
    assert summary.count("\n- ") == 5


def test_strict_xpass_missing_and_a_real_pass_are_told_apart(tmp_path):
    _probe(
        tmp_path,
        "def test_passes():\n    assert attempt('p') > 1\n"
        "def test_xpassstrict():\n    assert attempt('s') > 1\n"
        "def test_vanish():\n    (RUNS / 'ran-once').write_text('x')\n    assert False\n",
    )
    result, report, _ = _run_retry(tmp_path, env={"RETRY_PROBE_VANISH": "1"})
    assert result.returncode == 1
    assert _outcomes(report) == {
        "test_probe.py::test_passes": ci_pytest_shard.OUTCOME_PASSED,
        "test_probe.py::test_xpassstrict": ci_pytest_shard.OUTCOME_XPASS,
        "test_probe.py::test_vanish": ci_pytest_shard.OUTCOME_MISSING,
    }


def test_a_strict_xpass_in_the_first_run_is_retried_and_stays_xpass(tmp_path):
    _probe(tmp_path, "@pytest.mark.xfail(strict=True)\ndef test_surprise():\n    attempt('s')\n")
    result, report, _ = _run_retry(tmp_path)
    assert result.returncode == 1
    assert _runs(tmp_path, "s") == 2
    assert report["status"] == ci_pytest_shard.STATUS_RETRY_FAILED
    assert report["tests"][0]["retry_outcome"] == ci_pytest_shard.OUTCOME_XPASS
    assert "XPASS(strict)" in report["tests"][0]["first_reason"]


def test_infrastructure_trouble_in_the_retry_is_the_error_outcome(tmp_path):
    _probe(tmp_path, FLAKY)
    result, report, _ = _run_retry(tmp_path, env={"RETRY_PROBE_ERROR": "1"})
    assert result.returncode == 1
    assert report["status"] == ci_pytest_shard.STATUS_RETRY_FAILED
    assert report["tests"][0]["retry_outcome"] == ci_pytest_shard.OUTCOME_ERROR


def test_machine_readable_report_keeps_the_full_node_id(tmp_path):
    long_case = "c" * 400
    _probe(
        tmp_path,
        f"@pytest.mark.parametrize('case', [{long_case!r}], ids=[{long_case!r}])\ndef test_flaky(case):\n    assert attempt('flaky') > 1\n",
    )
    result, report, summary = _run_retry(tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert report["tests"][0]["nodeid"] == f"test_probe.py::test_flaky[{long_case}]"
    assert long_case not in summary


def test_timed_out_retry_reaps_the_child_process(tmp_path, monkeypatch):
    _probe(tmp_path, "def test_slow():\n    import time\n    time.sleep(60)\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RETRY_PROBE_DIR", str(tmp_path / "runs"))
    children = []
    popen = subprocess.Popen

    def record_child(*args, **kwargs):
        child = popen(*args, **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", record_child)
    args = ["-q", "--rootdir", str(tmp_path), "-c", str(tmp_path / "pytest.ini")]
    outcomes = ci_pytest_shard._run_retry(["test_probe.py::test_slow"], args, tmp_path, timeout=2)

    assert outcomes == {"test_probe.py::test_slow": ci_pytest_shard.OUTCOME_TIMEOUT}
    [child] = children
    assert child.returncode is not None
    assert child.returncode != 0
