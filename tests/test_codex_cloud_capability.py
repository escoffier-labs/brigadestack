"""Offline coverage for the legacy Codex Cloud capability boundary."""

import json
import os
import stat

import pytest

from brigade import cli, cloud_tracker, codex_cloud, codex_cloud_capability, fleet_client, proc
from brigade.seat_health import SeatHealthProbe


def test_real_probe_reports_missing_executable(tmp_path):
    assert codex_cloud_capability.probe(executable=str(tmp_path / "missing-codex")) == "codex-cloud-unavailable"


@pytest.mark.parametrize(
    "help_result",
    [
        proc.Result(127, "", "", launch_failed=True),
        # The pinned rust-v0.175.0-alpha.2 CLI's Subcommand enum still
        # advertises Exec and Login, and omits Cloud and Apply.
        proc.Result(
            0,
            "Usage: codex [OPTIONS] [PROMPT]\n\nCommands:\n  exec   Run Codex\n  login  Manage login\n\nOptions:\n",
            "",
        ),
    ],
    ids=["missing-executable", "retired-command"],
)
def test_unavailable_lane_stops_dispatch_and_timer_before_side_effects(
    monkeypatch,
    tmp_path,
    capsys,
    help_result,
):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        assert argv == ["codex", "--help"]
        assert 0 < kwargs["timeout"] <= 3
        return help_result

    def unexpected(*args, **kwargs):
        pytest.fail("unavailable lane reached a side effect")

    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(codex_cloud, "require_hub_lease_storage", unexpected)
    monkeypatch.setattr(codex_cloud, "_hub_configured", unexpected)
    monkeypatch.setattr(codex_cloud, "_persist_lease_holder", unexpected)
    monkeypatch.setattr(cloud_tracker, "register", unexpected)
    for name in ("fetch_cloud", "admit_cloud", "renew_cloud", "release_cloud"):
        monkeypatch.setattr(fleet_client, name, unexpected)

    launch = codex_cloud.launch_task("test", target=tmp_path, repo="example/repo", label="test")
    worker = codex_cloud.run_cloud_task("test", cwd=tmp_path, env_id="example", timeout=20)
    assert launch["reason"] == worker.failure_kind == "codex-cloud-unavailable"
    assert launch["detail"] == worker.detail == "Codex Cloud lane unavailable"
    assert not launch["ok"] and not worker.ok

    timer = ["run", "cloud", "sync", "--target", str(tmp_path), "--codex-leases-only"]
    assert cli.main([*timer, "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["reason"] == "codex-cloud-unavailable"
    monkeypatch.setattr(
        cloud_tracker,
        "load_registry",
        lambda _: {"entries": [{"provider": "codex-cloud", "task_id": "task_example", "lease_holder": "fixture"}]},
    )
    assert cli.main(timer) == 1
    assert "Codex Cloud lane unavailable" in capsys.readouterr().out
    assert len(calls) == 4


@pytest.mark.parametrize(
    ("help_result", "reason"),
    [
        (proc.Result(0, "Commands:\n  exec  Run Codex\n  cloud  Browse tasks\n  login  Manage login\n", ""), None),
        (
            proc.Result(2, "", "error: unrecognized subcommand 'cloud'\n\nUsage: codex [OPTIONS] [PROMPT]\n"),
            "codex-cloud-unavailable",
        ),
        (proc.Result(124, "", "", timed_out=True), "provider-timeout"),
        (proc.Result(1, "", "Not logged in"), "auth-failure"),
        (proc.Result(1, "", "Provider error"), "provider-error"),
        (proc.Result(0, "partial output", "", output_limit_exceeded=True), "provider-error"),
    ],
)
def test_capability_classifies_help_separately(monkeypatch, help_result, reason):
    monkeypatch.setattr(proc, "run", lambda *args, **kwargs: help_result)
    assert codex_cloud_capability.probe() == reason


@pytest.fixture
def retired_cli(monkeypatch):

    def run(argv, **kwargs):
        if argv[:2] == ["git", "rev-parse"]:
            return proc.Result(1, "", "test workspace has no Git metadata")
        assert argv == ["codex", "--help"]
        return proc.Result(0, "Commands:\n  exec  Run Codex\n  login  Manage login\n\nOptions:\n", "")

    monkeypatch.setattr(proc, "run", run)


@pytest.mark.real_codex_cloud
def test_unavailable_lane_is_visible_to_doctor_canary_and_seat_health(retired_cli, tmp_path, capsys):
    from brigade import roster, roster_cmd

    for command in ("doctor", "canary"):
        argv = ["run", "cloud", command, "--provider", "codex-cloud", "--target", str(tmp_path)]
        assert cli.main([*argv, "--selector", "example", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["reason"] == "codex-cloud-unavailable"
        assert cli.main(argv) == 1
        assert "Codex Cloud lane unavailable" in capsys.readouterr().out

    path = tmp_path / "roster.toml"
    path.write_text(
        'orchestrator = "local"\n[agents.local]\ncli = "codex"\nrole = "orchestrator"\n'
        '[agents.cloud]\ncli = "codex-cloud:configured"\nrole = "worker"\n'
    )
    loaded = roster.load_roster(path)
    health_probe = SeatHealthProbe()
    health = health_probe.probe(loaded.agents["cloud"], loaded, workspace=tmp_path)
    assert health.status == "unhealthy"
    assert health.failure.cause_code == "codex-cloud-unavailable"
    assert health.failure.detail == "Codex Cloud lane unavailable"

    assert (
        roster_cmd.ready(
            tmp_path, workers=("cloud",), roster_path=path, json_output=True, health_probe=SeatHealthProbe()
        )
        == 2
    )
    report = json.loads(capsys.readouterr().out)
    assert report["limiting_reason"] == "codex-cloud-unavailable"


@pytest.mark.real_codex_cloud
def test_tracker_and_brief_keep_cursor_available(retired_cli, monkeypatch, tmp_path, capsys):
    from brigade import cloud_codex_probes
    from brigade.work_cmd.session import briefing

    cloud_tracker.register(
        tmp_path, provider="codex-cloud", task_id="task_codex", label="Codex", lease_holder="fixture"
    )
    cloud_tracker.register(tmp_path, provider="cursor-cloud", task_id="cursor_example", label="Cursor")
    monkeypatch.setattr(
        cloud_tracker,
        "_cursor_cloud_observation",
        lambda *args, **kwargs: cloud_tracker.ProviderObservation(
            True, True, None, {"cursor_example": {"state": "running"}}, True
        ),
    )
    monkeypatch.setattr(cloud_tracker, "observe_github", lambda *args, **kwargs: {})

    def no_mutation(*args, **kwargs):
        pytest.fail("unavailable inventory advanced a lease or launch")

    monkeypatch.setattr(codex_cloud, "reconcile_launches", no_mutation)
    monkeypatch.setattr(
        fleet_client,
        "fetch_cloud",
        lambda: {
            "leases": [
                {"provider": "codex", "provider_task_id": "task_codex", "lease_id": "fixture"},
            ]
        },
    )
    monkeypatch.setattr(fleet_client, "renew_cloud", no_mutation)
    monkeypatch.setattr(fleet_client, "release_cloud", no_mutation)
    for command in ("status", "sync"):
        argv = ["run", "cloud", command, "--target", str(tmp_path)]
        assert cli.main([*argv, "--json"]) == 0
        sources = json.loads(capsys.readouterr().out)["sources"]
        assert sources["codex-cloud"]["reachable"] is False
        assert sources["codex-cloud"]["complete"] is False
        assert sources["codex-cloud"]["reason"] == "codex-cloud-unavailable"
        assert sources["cursor-cloud"]["reachable"] is True
        assert cli.main(argv) == 0
        output = capsys.readouterr().out
        assert "Codex Cloud lane unavailable" in output
        assert "source cursor-cloud: wired" in output

    seen = []
    now = cloud_tracker.time.monotonic()

    def record_probe(**kwargs):
        seen.append(kwargs["timeout"])
        return "codex-cloud-unavailable"

    monkeypatch.setattr(codex_cloud_capability, "probe", record_probe)
    brief = cloud_tracker.stale_entries_for_brief(tmp_path)
    assert brief["sources"]["codex-cloud"]["reason"] == "codex-cloud-unavailable"
    assert brief["sources"]["cursor-cloud"]["reachable"] is True
    assert len(seen) == 1 and 0 < seen[0] < cloud_codex_probes.BRIEF_CODEX_BUDGET_SECONDS
    assert cloud_tracker.time.monotonic() - now < cloud_codex_probes.BRIEF_CODEX_BUDGET_SECONDS
    assert "inventory_observed_at" not in cloud_tracker.load_registry(tmp_path)["entries"][0]

    monkeypatch.setattr(briefing, "_brief_payload", lambda *args, **kwargs: {"cloud_tracker": brief})
    assert briefing.brief(target=tmp_path) == 0
    assert "Codex Cloud lane unavailable" in capsys.readouterr().out
    assert briefing.brief(target=tmp_path, json_output=True) == 0
    assert json.loads(capsys.readouterr().out)["cloud_tracker"]["sources"]["codex-cloud"]["reason"] == (
        "codex-cloud-unavailable"
    )


@pytest.mark.real_codex_cloud
def test_failed_later_inventory_page_retains_rows_without_advancing_absence_or_leases(
    monkeypatch,
    tmp_path,
):
    replies = iter(
        [
            proc.Result(0, "Commands:\n  exec  Run Codex\n  cloud  Browse tasks\n  login  Manage login\n", ""),
            proc.Result(0, '{"tasks":[{"id":"task_seen","status":"running"}],"cursor":"next"}', ""),
            proc.Result(1, "", "Provider error"),
        ]
    )
    monkeypatch.setattr(proc, "run", lambda argv, **kwargs: next(replies))
    cloud_tracker.register(tmp_path, provider="codex-cloud", task_id="task_seen", label="seen", lease_holder="fixture")
    cloud_tracker.register(tmp_path, provider="codex-cloud", task_id="task_missing", label="missing")

    def no_mutation(*args, **kwargs):
        pytest.fail("failed inventory advanced a lease")

    monkeypatch.setattr(fleet_client, "renew_cloud", no_mutation)
    monkeypatch.setattr(fleet_client, "release_cloud", no_mutation)
    observation = cloud_tracker.observe_provider("codex-cloud", tmp_path)
    assert observation.reason == "provider-error"
    assert not observation.reachable and not observation.complete
    assert observation.tasks == {"task_seen": {"state": "running", "ready_at": None}}
    cloud_tracker.sync_payload(
        tmp_path,
        github={},
        provider_observations={"codex-cloud": observation},
        hub_leases=[{"lease_id": "fixture", "provider_task_id": "task_seen"}],
    )
    entries = cloud_tracker.load_registry(tmp_path)["entries"]
    assert entries[0]["last_seen_at"]
    assert "missing_since" not in entries[1]
    assert "missing_confirmed" not in entries[1]


def test_supported_worker_checks_help_once_then_collects_empty_diff(monkeypatch):
    calls = []
    replies = {
        "--help": proc.Result(0, "Commands:\n  exec  Run Codex\n  cloud  Browse tasks\n  login  Manage login\n", ""),
        "exec": proc.Result(0, "task_example", ""),
        "status": proc.Result(0, "[COMPLETED] example", ""),
        "diff": proc.Result(0, "", ""),
    }

    def run(argv, **kwargs):
        assert argv[0] == "codex"
        key = argv[1] if len(argv) == 2 else argv[2]
        calls.append(key)
        return replies[key]

    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(codex_cloud, "_hub_configured", lambda: False)
    result = codex_cloud.run_cloud_task("test", env_id="example", timeout=20)
    assert result.ok and result.status == "completed" and result.thread_id == "task_example"
    assert "No diff produced" in result.text
    assert calls == ["--help", "exec", "status", "diff"]


@pytest.mark.real_codex_cloud
def test_help_timeout_does_not_probe_individual_tasks(monkeypatch, tmp_path):
    cloud_tracker.register(tmp_path, provider="codex-cloud", task_id="task_example", label="example")

    def run(argv, **kwargs):
        assert argv == ["codex", "--help"]
        return proc.Result(124, "", "", timed_out=True)

    def unexpected(*args, **kwargs):
        pytest.fail("failed capability check reached a task probe")

    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(cloud_tracker, "_run_text", unexpected)
    result = cloud_tracker.observe_provider("codex-cloud", tmp_path)
    assert (result.reason, result.reachable, result.complete) == ("provider-timeout", False, False)


@pytest.mark.parametrize(
    ("worker_timeout", "help_elapsed"),
    [(9.0, 1.25), (3.0, 3.0)],
    ids=["reduces-budget", "exhausts-budget"],
)
def test_worker_charges_help_elapsed_to_timeout_budget(monkeypatch, tmp_path, worker_timeout, help_elapsed):
    now = 0.0
    calls = []
    hub_checks = []

    def run(argv, *, timeout, **kwargs):
        nonlocal now
        if argv == ["codex", "--help"]:
            calls.append(("help", timeout))
            now += help_elapsed
            return proc.Result(0, "Commands:\n  exec  Run Codex\n  cloud  Browse tasks\n  login  Manage login\n", "")
        subcommand = argv[2]
        calls.append((subcommand, timeout))
        if subcommand == "exec":
            return proc.Result(0, "task_example", "")
        if subcommand == "status":
            return proc.Result(0, "[COMPLETED] example", "")
        assert subcommand == "diff"
        return proc.Result(0, "", "")

    def hub_configured():
        hub_checks.append("checked")
        return False

    def unexpected(*args, **kwargs):
        pytest.fail("exhausted budget reached admission or registry writes")

    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(codex_cloud, "_hub_configured", hub_configured)
    monkeypatch.setattr(fleet_client, "admit_cloud", unexpected)
    if help_elapsed >= worker_timeout:
        monkeypatch.setattr(cloud_tracker, "register", unexpected)

    result = codex_cloud.run_cloud_task(
        "test", env_id="example", timeout=worker_timeout, register_target=tmp_path, clock=lambda: now
    )

    if help_elapsed >= worker_timeout:
        assert not result.ok
        assert result.timed_out
        assert result.failure_kind == "provider-timeout"
        assert hub_checks == []
        assert calls == [("help", 3.0)]
    else:
        assert result.ok
        assert hub_checks == ["checked"]
        assert calls == [("help", 3.0), ("exec", 7.75), ("status", 7.75), ("diff", 30.0)]


def test_register_recovery_checks_help_before_status(monkeypatch, tmp_path, capsys):
    cloud_tracker.register(tmp_path, provider="codex-cloud", label="pending", launch_tag="brigade-launch-" + "a" * 32)
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return proc.Result(0, "Commands:\n  exec  Run Codex\n  login  Manage login\n", "")

    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(codex_cloud, "require_hub_lease_storage", lambda: False)
    result = cli.main(
        [
            "run",
            "cloud",
            "register",
            "--provider",
            "codex-cloud",
            "--target",
            str(tmp_path),
            "--task-id",
            "task_example",
            "--label",
            "example",
        ]
    )

    assert calls == [["codex", "--help"]]
    assert result == 2
    assert "Codex Cloud lane unavailable" in capsys.readouterr().err


@pytest.mark.real_codex_cloud
@pytest.mark.parametrize(
    ("help_result", "reason"),
    [
        (proc.Result(127, "", "", launch_failed=True), "codex-cloud-unavailable"),
        (proc.Result(126, "", ""), "provider-unavailable"),
        (proc.Result(127, "", ""), "provider-missing"),
        (proc.Result(1, "", "Not logged in"), "auth-failure"),
        (proc.Result(124, "", ""), "provider-timeout"),
        (proc.Result(1, "", "Provider error"), "provider-error"),
    ],
    ids=["unavailable", "exit-126", "exit-127", "auth", "timeout", "provider-error"],
)
def test_sync_probe_failure_preserves_registry_bytes(monkeypatch, tmp_path, capsys, help_result, reason):
    intent = cloud_tracker.register(
        tmp_path, provider="codex-cloud", label="pending", launch_tag="brigade-launch-" + "a" * 32
    )
    registry = cloud_tracker.load_registry(tmp_path)
    registry["entries"][0]["launch_candidate_id"] = "task_candidate"
    cloud_tracker.save_registry(tmp_path, registry)
    registry_path = cloud_tracker.registry_path(tmp_path)
    before = registry_path.read_bytes()
    calls = []

    def run(argv, **kwargs):
        assert argv == ["codex", "--help"]
        return help_result

    def track(*args, **kwargs):
        calls.append("track candidate")
        return "tracking-failed", intent

    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(codex_cloud, "_finish_launch_intent", track)
    monkeypatch.setattr(fleet_client, "fetch_cloud", lambda: {"leases": []})
    monkeypatch.setattr(
        cloud_tracker,
        "_cursor_cloud_observation",
        lambda *args, **kwargs: cloud_tracker.ProviderObservation(
            True, True, None, {"cursor_example": {"state": "running"}}, True
        ),
    )
    monkeypatch.setattr(cloud_tracker, "observe_github", lambda *args, **kwargs: {})
    result = cli.main(["run", "cloud", "sync", "--target", str(tmp_path), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert registry_path.read_bytes() == before
    assert calls == []
    assert result == 0
    assert payload["sources"]["codex-cloud"]["reason"] == reason
    assert payload["sources"]["cursor-cloud"]["reachable"] is True


@pytest.mark.parametrize("code", [126, 127])
def test_started_command_auth_diagnostic_precedes_exit_code(code):
    assert codex_cloud_capability.failure_reason(proc.Result(code, "", "Not logged in")) == "auth-failure"


@pytest.mark.parametrize(
    "result",
    [
        proc.Result(124, "", "Not logged in"),
        proc.Result(126, "", "Not logged in", timed_out=True),
    ],
    ids=["exit-124", "timed-out"],
)
def test_auth_diagnostic_does_not_override_timeout(result):
    assert codex_cloud_capability.failure_reason(result) == "provider-timeout"


def test_retired_command_diagnostic_accepts_crlf():
    result = proc.Result(2, "", "error: unrecognized subcommand 'cloud'\r\n\r\nUsage: codex\r\n")
    assert codex_cloud_capability.failure_reason(result) == "codex-cloud-unavailable"


def test_probe_reports_missing_working_directory_as_provider_config(monkeypatch, tmp_path):
    def run(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(proc, "run", run)
    assert codex_cloud_capability.probe(cwd=tmp_path / "missing") == "provider-config"


def test_exhausted_worker_budget_overrides_failed_probe(monkeypatch, tmp_path):
    now = 0.0

    def run(argv, **kwargs):
        nonlocal now
        assert argv == ["codex", "--help"]
        now += 1.0
        return proc.Result(1, "", "Not logged in")

    def unexpected(*args, **kwargs):
        pytest.fail("exhausted preflight reached admission")

    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(codex_cloud, "_hub_configured", unexpected)
    result = codex_cloud.run_cloud_task("test", env_id="example", cwd=tmp_path, timeout=1.0, clock=lambda: now)
    assert not result.ok
    assert result.failure_kind == "provider-timeout"
    assert result.timed_out


@pytest.mark.real_codex_cloud
@pytest.mark.parametrize(
    ("help_result", "reason"),
    [
        (proc.Result(127, "", "", launch_failed=True), "codex-cloud-unavailable"),
        (proc.Result(126, "", ""), "provider-unavailable"),
        (proc.Result(127, "", ""), "provider-missing"),
        (proc.Result(1, "", "Not logged in"), "auth-failure"),
        (proc.Result(124, "", ""), "provider-timeout"),
        (proc.Result(1, "", "Provider error"), "provider-error"),
        (
            proc.Result(0, "Commands:\n  exec  Run Codex\n  cloud  Browse tasks\n  login  Manage login\n", ""),
            "codex-cloud-unavailable",
        ),
    ],
    ids=["unavailable", "exit-126", "exit-127", "auth", "timeout", "provider-error", "retired-during-list"],
)
def test_sync_keeps_cursor_leases_and_inventory_current_when_codex_fails(
    monkeypatch,
    tmp_path,
    capsys,
    help_result,
    reason,
):
    cloud_tracker.register(tmp_path, provider="codex-cloud", label="pending", launch_tag="brigade-launch-" + "a" * 32)
    cloud_tracker.register(
        tmp_path, provider="codex-cloud", task_id="task_codex", label="Codex", lease_holder="codex-fixture"
    )
    for task_id in ("cursor_running", "cursor_completed"):
        cloud_tracker.register(tmp_path, provider="cursor-cloud", task_id=task_id, label=task_id, lease_holder=task_id)
    previous_seen = "2026-01-01T00:00:00Z"
    registry = cloud_tracker.load_registry(tmp_path)
    registry["entries"][0]["launch_candidate_id"] = "task_candidate"
    for entry in registry["entries"][1:]:
        entry["last_seen_at"] = previous_seen
    cloud_tracker.save_registry(tmp_path, registry)

    def codex_entries_bytes():
        entries = cloud_tracker.load_registry(tmp_path)["entries"]
        return json.dumps([entry for entry in entries if entry["provider"] == "codex-cloud"], sort_keys=True).encode()

    before_codex = codex_entries_bytes()
    lease_calls = []
    provider_commands = []

    def run(argv, **kwargs):
        provider_commands.append(argv[:3])
        if argv == ["codex", "--help"]:
            return help_result
        assert help_result.code == 0
        assert argv[:3] == ["codex", "cloud", "list"]
        if "--cursor" not in argv:
            return proc.Result(0, '{"tasks":[{"id":"task_codex","status":"running"}],"cursor":"next"}', "")
        return proc.Result(2, "", "error: unrecognized subcommand 'cloud'\r\n")

    def unexpected(*args, **kwargs):
        pytest.fail("Codex launch reconciliation or lease bind ran after capability failure")

    def fetch():
        lease_calls.append(("fetch", None))
        return {
            "leases": [
                {"lease_id": "codex-lease", "provider": "codex", "provider_task_id": "task_codex"},
                {"lease_id": "running-lease", "provider": "cursor", "provider_task_id": "cursor_running"},
                {"lease_id": "completed-lease", "provider": "cursor", "provider_task_id": "cursor_completed"},
            ]
        }

    def renew(lease_id, **kwargs):
        lease_calls.append(("renew", lease_id))
        return fleet_client.CloudDecision(True, "ok")

    def release(lease_id, **kwargs):
        lease_calls.append(("release", lease_id))
        return fleet_client.CloudDecision(True, "ok")

    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(codex_cloud, "reconcile_launches", unexpected)
    monkeypatch.setattr(fleet_client, "bind_cloud", unexpected)
    monkeypatch.setattr(fleet_client, "fetch_cloud", fetch)
    monkeypatch.setattr(fleet_client, "renew_cloud", renew)
    monkeypatch.setattr(fleet_client, "release_cloud", release)
    monkeypatch.setattr(
        cloud_tracker,
        "_cursor_cloud_observation",
        lambda *args, **kwargs: cloud_tracker.ProviderObservation(
            True,
            True,
            None,
            {"cursor_running": {"state": "running"}, "cursor_completed": {"state": "completed"}},
            True,
        ),
    )
    monkeypatch.setattr(cloud_tracker, "observe_github", lambda *args, **kwargs: {})

    assert cli.main(["run", "cloud", "sync", "--target", str(tmp_path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert lease_calls == [("fetch", None), ("renew", "running-lease"), ("release", "completed-lease")]
    assert codex_entries_bytes() == before_codex
    entries = cloud_tracker.load_registry(tmp_path)["entries"]
    assert all(entry["last_seen_at"] > previous_seen for entry in entries if entry["provider"] == "cursor-cloud")
    assert payload["sources"]["codex-cloud"]["reason"] == reason
    assert "launch_intents" not in payload
    assert provider_commands == (
        [["codex", "--help"], ["codex", "cloud", "list"], ["codex", "cloud", "list"]]
        if help_result.code == 0
        else [["codex", "--help"]]
    )


@pytest.mark.parametrize("propagate_stat_error", [False, True], ids=["native-path", "raising-path"])
def test_probe_reports_inaccessible_working_directory(monkeypatch, tmp_path, propagate_stat_error):
    if os.name != "posix" or os.geteuid() == 0:
        pytest.skip("requires unprivileged POSIX directory traversal permissions")
    parent = tmp_path / "parent"
    cwd = parent / "checkout"
    cwd.mkdir(parents=True)

    class StatCheckingPath(type(tmp_path)):
        def is_dir(self):
            # Emulate pathlib versions that propagate a real stat permission error.
            return stat.S_ISDIR(self.stat().st_mode)

    def unexpected(*args, **kwargs):
        pytest.fail("inaccessible directory reached the CLI")

    monkeypatch.setattr(proc, "run", unexpected)
    parent.chmod(0)
    try:
        try:
            cwd.stat()
        except PermissionError:
            pass
        else:
            pytest.skip("this filesystem or process can traverse a mode-000 directory")
        if propagate_stat_error:
            cwd = StatCheckingPath(cwd)
        assert codex_cloud_capability.probe(cwd=cwd) == "provider-config"
    finally:
        parent.chmod(0o700)
