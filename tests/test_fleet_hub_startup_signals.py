"""The Python hub's shutdown survives a second stop signal."""

from __future__ import annotations

import os
import signal
import time

import pytest

from brigade import fleet_admin_stats, fleet_hub, fleet_hub_events_dispatch, fleet_hub_grokbot, fleet_hub_startup

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX signals")


class _Server:
    server_address = ("127.0.0.1", 1)
    closed = False

    def serve_forever(self):
        # The first stop: SIGTERM and Ctrl-C both end serving this way.
        raise KeyboardInterrupt

    def server_close(self):
        self.closed = True


class _SecondStop:
    """A shutdown join that takes a second stop, as a process-group signal followed by a supervisor's SIGTERM."""

    def __init__(self, signum):
        self.signum = signum
        self.joined = False

    def join(self, timeout=None):
        os.kill(os.getpid(), self.signum)
        time.sleep(0.05)
        self.joined = True


@pytest.mark.parametrize("second", [signal.SIGTERM, signal.SIGINT])
def test_a_second_stop_during_shutdown_is_ignored_and_the_handlers_come_back(monkeypatch, tmp_path, capsys, second):
    server = _Server()
    joins = {"expiry": _SecondStop(second), "stats": _SecondStop(second), "events": _SecondStop(second)}
    monkeypatch.setenv("BRIGADE_FLEET_TOKEN", "fake-admin-token")
    monkeypatch.setattr(fleet_hub, "make_server", lambda *_a, **_k: server)
    monkeypatch.setattr(fleet_hub_grokbot, "start_expiry_sweeper", lambda *_a, **_k: joins["expiry"])
    monkeypatch.setattr(fleet_admin_stats, "start_retention_sweeper", lambda *_a, **_k: joins["stats"])
    monkeypatch.setattr(fleet_hub_events_dispatch, "start_dispatcher", lambda *_a, **_k: joins["events"])
    before = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGINT)}
    try:
        code = fleet_hub_startup.run(host="127.0.0.1", port=0, db_path=tmp_path / "hub.db", token_file=None)
        after = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGINT)}
    finally:
        for signum, handler in before.items():
            signal.signal(signum, handler)
    assert code == 0
    assert server.closed and all(join.joined for join in joins.values())
    assert capsys.readouterr().out.splitlines()[-1] == "brigade fleet hub stopped cleanly"
    assert after == before


@pytest.mark.parametrize("second", [signal.SIGTERM, signal.SIGINT])
@pytest.mark.parametrize("when", ["before_hold", "during_held_handler_restore", "pending_handler"])
def test_a_second_stop_at_the_shutdown_boundary_is_ignored(monkeypatch, tmp_path, capsys, second, when):
    server = _Server()
    first_handler = None

    def serve():
        nonlocal first_handler
        first_handler = signal.getsignal(signal.SIGTERM)
        signal.raise_signal(signal.SIGTERM)

    monkeypatch.setattr(server, "serve_forever", serve)
    monkeypatch.setattr(fleet_hub, "_load_token", lambda _args: "unused")
    monkeypatch.setattr(fleet_hub, "make_server", lambda *_a, **_k: server)

    class IdleWorker:
        def join(self, timeout=None):
            pass

    monkeypatch.setattr(fleet_hub_grokbot, "start_expiry_sweeper", lambda *_a, **_k: IdleWorker())
    monkeypatch.setattr(fleet_admin_stats, "start_retention_sweeper", lambda *_a, **_k: IdleWorker())
    monkeypatch.setattr(fleet_hub_events_dispatch, "start_dispatcher", lambda *_a, **_k: IdleWorker())
    real_hold = fleet_hub_startup._hold_stop_signals

    class HeldHandlers(dict):
        def items(self):
            yield from super().items()
            signal.raise_signal(second)

    def hold():
        if when == "before_hold":
            signal.raise_signal(second)
        if when == "pending_handler":
            # Python may already have queued the callback when the OS handler starts ignoring signals.
            assert callable(first_handler)
            first_handler(second, None)
        held = real_hold()
        return HeldHandlers(held) if when == "during_held_handler_restore" else held

    def timeout(_signum, _frame):
        pytest.fail("hub shutdown exceeded 10 seconds")

    monkeypatch.setattr(fleet_hub_startup, "_hold_stop_signals", hold)
    before = {signum: signal.getsignal(signum) for signum in (signal.SIGTERM, signal.SIGINT)}
    previous_alarm = signal.signal(signal.SIGALRM, timeout)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 10)
    try:
        try:
            code = fleet_hub_startup.run(host="localhost", port=0, db_path=tmp_path / "hub.db", token_file=None)
        except KeyboardInterrupt:
            pytest.fail("a second stop escaped shutdown")
        after = {signum: signal.getsignal(signum) for signum in before}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_alarm)
        signal.setitimer(signal.ITIMER_REAL, *previous_timer)
        for signum, handler in before.items():
            signal.signal(signum, handler)
    assert code == 0
    assert server.closed
    assert capsys.readouterr().out.splitlines()[-1] == "brigade fleet hub stopped cleanly"
    assert after == before


@pytest.mark.parametrize("second", [signal.SIGTERM, signal.SIGINT])
def test_a_second_stop_before_the_clean_stop_line_is_ignored(monkeypatch, tmp_path, capsys, second):
    server = _Server()
    clean_stop_line = "brigade fleet hub stopped cleanly"
    recorded_signals = []

    class IdleWorker:
        def join(self, timeout=None):
            pass

    def print_with_second_stop(message, **kwargs):
        if message == clean_stop_line:
            signal.raise_signal(second)
        print(message, **kwargs)

    def record_stop(signum, _frame):
        recorded_signals.append(signum)

    def timeout(_signum, _frame):
        pytest.fail("hub shutdown exceeded 10 seconds")

    monkeypatch.setattr(server, "serve_forever", lambda: signal.raise_signal(signal.SIGTERM))
    monkeypatch.setattr(fleet_hub, "_load_token", lambda _args: "unused")
    monkeypatch.setattr(fleet_hub, "make_server", lambda *_a, **_k: server)
    monkeypatch.setattr(fleet_hub_grokbot, "start_expiry_sweeper", lambda *_a, **_k: IdleWorker())
    monkeypatch.setattr(fleet_admin_stats, "start_retention_sweeper", lambda *_a, **_k: IdleWorker())
    monkeypatch.setattr(fleet_hub_events_dispatch, "start_dispatcher", lambda *_a, **_k: IdleWorker())
    monkeypatch.setattr(fleet_hub_startup, "print", print_with_second_stop, raising=False)

    before = {signum: signal.signal(signum, record_stop) for signum in (signal.SIGTERM, signal.SIGINT)}
    previous_alarm = signal.signal(signal.SIGALRM, timeout)
    previous_timer = signal.setitimer(signal.ITIMER_REAL, 10)
    try:
        code = fleet_hub_startup.run(host="localhost", port=0, db_path=tmp_path / "hub.db", token_file=None)
        after = {signum: signal.getsignal(signum) for signum in before}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous_alarm)
        signal.setitimer(signal.ITIMER_REAL, *previous_timer)
        for signum, handler in before.items():
            signal.signal(signum, handler)

    assert code == 0
    assert capsys.readouterr().out.splitlines()[-1] == clean_stop_line
    assert recorded_signals == []
    assert after == {signum: record_stop for signum in before}
