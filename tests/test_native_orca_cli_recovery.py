"""Focused recovery scenarios for native Orca CLI behavior."""

import pytest

from brigade import native_child_custody
from tests.native_orca_cli_helpers import _recovery_fixture

pytest_plugins = ("tests.native_orca_cli_fixtures",)

VERSION = "1.4.269"
pytestmark = pytest.mark.skipif(
    not native_child_custody.supported_platform(), reason="Native enrollment requires private custody"
)


@pytest.mark.parametrize("verb", ["accepted", "hold-resolve"])
@pytest.mark.parametrize(
    ("row", "field", "value", "error"),
    [
        (None, None, None, None),
        ("terminalResource", "releaseState", "retained", "start-unknown"),
        ("terminalResource", "ownershipState", None, "start-unknown"),
        ("dispatch", "id", "ctx_000000000009", "native-mismatch"),
        ("worker", "dispatchId", "ctx_000000000009", "native-mismatch"),
        ("projection", "liveness", {"verdict": "unknown"}, "start-unknown"),
        ("projection", "liveness", None, "start-unknown"),
        ("observation", "status", "live", "start-unknown"),
        ("dispatch", "status", "circuit_broken", "circuit-broken"),
        ("dispatch", "hostScope", {"kind": "remote"}, "remote-mismatch"),
        ("terminalResource", "terminalHandle", "term_other", "start-unknown"),
        ("terminalResource", "terminalHandle", None, "start-unknown"),
        ("terminalResource", "worktreeId", "worktree_other", "start-unknown"),
        ("terminalResource", "worktreeId", None, "start-unknown"),
        ("result", "terminalResource", None, "start-unknown"),
        ("residual", None, {"kind": "terminal", "id": "term_other"}, "start-unknown"),
        ("residual", None, {"kind": "helper", "id": "term_example"}, "start-unknown"),
        ("residual", None, {"kind": "terminal"}, "start-unknown"),
        ("residual", None, {"kind": "worktree", "id": 42}, "start-unknown"),
        ("residual", None, "term_example", "start-unknown"),
        ("exit_code", None, 0, "start-unknown"),
    ],
)
def test_orca_1_4_271_recovers_failed_start_only_after_release_and_exit(coordinator, verb, row, field, value, error):
    coordinator.limit_one_worker()
    roster = coordinator.workspace / ".brigade" / "roster.toml"
    roster.write_text(roster.read_text().replace(VERSION, "1.4.271"))
    run_id = coordinator.open()
    receipt = _recovery_fixture("start-failed-residual")
    receipt["result"]["mutation"]["requestId"] = coordinator.claim()["retry_request"]
    coordinator.accept(receipt, 1, error="start-unknown")
    coordinator.invoke("finalize", run_id, error="finalize-live")

    show = _recovery_fixture("worker-show-released-exited")
    exit_code = 1
    if row == "exit_code":
        exit_code = value
    elif row == "residual":
        receipt["result"]["residualResources"].append(value)
    elif row is not None:
        target = show["result"] if row == "result" else show["result"][row]
        if value is None:
            del target[field]
        else:
            target[field] = value
    if error in ("circuit-broken", "remote-mismatch"):
        show["result"]["dispatch"]["id"] = "ctx_000000000009"
    args = (
        verb,
        run_id,
        "one",
        "--native-json",
        coordinator.payload("start", receipt),
        "--exit-code",
        exit_code,
        "--show-json",
        coordinator.payload("show", show),
    )
    result = coordinator.invoke(*args, error=error)
    if error is not None:
        assert coordinator.status()["capacity"]["live"] == 1
        coordinator.invoke("finalize", run_id, error="finalize-live")
        return

    assert (result["mode"], result["reason"], result["status"]) == ("start-refusal", "start-failed", "failed")
    assert result["worktree_retained"] is True
    assert not coordinator.status()["tasks"][0]["correlated"]
    replay = coordinator.invoke(*args)
    assert replay["replayed"] and replay["result_id"] == result["result_id"]
    assert replay["worktree_retained"] is True
    coordinator.invoke("ack", run_id, "one", "--result-id", result["result_id"])
    assert coordinator.status()["capacity"]["live"] == 0
    final = coordinator.invoke("finalize", run_id)
    assert (final["status"], final["terminals"], final["acknowledged"]) == ("failed", 1, 1)
