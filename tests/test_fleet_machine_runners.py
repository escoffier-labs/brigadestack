"""Runner telemetry through the real HTTP handler with an offline SQLite fixture."""

from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import closing
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path

import pytest

from brigade import (
    fleet_hub,
    fleet_hub_enrollment,
    fleet_hub_http,
    fleet_hub_policy,
    fleet_hub_routing,
    fleet_machine_runners,
)

ALPHA = "node-alpha"
BRAVO = "node-bravo"
ADMIN = "fixture-admin"
NOW = datetime(2026, 11, 1, 12, tzinfo=timezone.utc)


def runner(now=NOW, **fields):
    return {
        "name": "runner-alpha-1",
        "agent_id": 21,
        "service_state": "active",
        "connected": True,
        "busy": False,
        "sampled_at": now.isoformat(),
        **fields,
    }


def job(repo="example-org/public-demo", run_id=87654321, **fields):
    return {
        "repository": repo,
        "workflow": "Validate pull request",
        "name": "Run checks",
        "run_id": run_id,
        "run_url": f"https://github.com/{repo}/actions/runs/{run_id}",
        **fields,
    }


def report(node_id=ALPHA, observed_at=NOW, **fields):
    return {
        "action": "telemetry-observe",
        "node_id": node_id,
        "observed_at": observed_at.isoformat(),
        "status": "available",
        "credential_state": "ok",
        "usable_seats": [],
        **fields,
    }


@pytest.fixture
def offline_hub(monkeypatch):
    uri = f"file:runner-test-{uuid.uuid4()}?mode=memory&cache=shared"
    path = Path(":memory:")

    def connect(*args, **kwargs):
        return sqlite3.connect(uri, uri=True)

    class FixtureClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.astimezone(tz)

    monkeypatch.delenv("BRIGADE_HUB_UPSTREAM_KEY", raising=False)
    monkeypatch.setattr(fleet_hub_http, "open_db", connect)
    monkeypatch.setattr(fleet_hub_http, "datetime", FixtureClock)
    monkeypatch.setattr(fleet_hub_routing, "_now", lambda: NOW)
    with closing(connect()) as conn:
        fleet_hub._init_schema(conn, path)
        fleet_hub_policy.save_policy(
            conn,
            {
                "schema": "brigade.fleet_policy.v1",
                "machines": {node: {"os": "linux", "node_id": node, "concurrency": 1} for node in (ALPHA, BRAVO)},
            },
            expected_version=1,
            actor="fixture",
            reason="runner board fixture",
        )
        tokens = {node: fleet_hub.add_node(conn, node)[1] for node in (ALPHA, BRAVO)}
        for node in tokens:
            fleet_hub.store_events(
                conn,
                [
                    {
                        "node_id": node,
                        "run_id": f"run-{node}",
                        "repo": "example-org/brigade-demo",
                        "state": "run.created",
                        "ts": NOW.isoformat(),
                        "sequence": 1,
                        "digest": "fixture-digest",
                    }
                ],
                caller_node=node,
            )
        handler = fleet_hub_http.make_handler(ADMIN, path, trust_tailscale_identity=True)

        def request(method, path, *, payload=None, token=None, shared=False, cookie=None):
            data = json.dumps(payload).encode() if payload is not None else b""
            headers = [f"{method} {path} HTTP/1.1", "Host: example.test", f"Content-Length: {len(data)}"]
            if token:
                headers.append(f"Authorization: Bearer {token}")
            if cookie:
                headers.append(f"Cookie: {cookie}")
            if shared:
                headers.append("Tailscale-User-Login: fixture@example.test")
            instance = handler.__new__(handler)
            instance.client_address = ("127.0.0.1", 0)
            instance.rfile = BytesIO(("\r\n".join(headers) + "\r\n\r\n").encode() + data)
            instance.wfile = BytesIO()
            instance.handle_one_request()
            head, body = instance.wfile.getvalue().split(b"\r\n\r\n", 1)
            return int(head.split()[1]), body

        yield conn, tokens, request


def test_validation_accepts_additive_field_and_drops_unknown_keys(offline_hub):
    conn, tokens, request = offline_hub
    public_job = job()
    with conn:
        conn.execute("INSERT INTO ci_repo_state(repo, visibility) VALUES (?, 'public')", (public_job["repository"],))
    entry = runner(node_id=BRAVO, busy=True, job=public_job | {"unexpected": "ignored"})
    status, _ = request("POST", "/policy", token=tokens[ALPHA], payload=report(github_runners=[entry]))
    assert status == 200
    stored = conn.execute("SELECT value FROM hub_meta WHERE key=?", (f"fleet-github-runners:{ALPHA}",)).fetchone()
    assert stored is not None
    _, readings = json.loads(stored[0])
    assert readings == [runner(busy=True, job=public_job, sampled_at="2026-11-01T12:00:00Z")]

    # An older publisher can still omit the extension, and a node with no report
    # gets the same empty state.
    assert (
        request("POST", "/policy", token=tokens[ALPHA], payload=report(observed_at=NOW + timedelta(seconds=1)))[0]
        == 200
    )
    assert request("GET", "/view/machines", token=ADMIN)[1].count(b"No runner reported") >= 2


@pytest.mark.parametrize(
    ("entries", "label"),
    [
        ([runner(name=f"runner-{index}") for index in range(9)], b"No runner reported"),
        ([runner(name="runner<script>")], b"No runner reported"),
        ([runner(agent_id=True)], b"No runner reported"),
        ([runner(connected="true")], b"No runner reported"),
        (
            [runner(busy=True, job=job(run_url="https://github.com/example-org/other/actions/runs/87654321"))],
            b"Online, busy",
        ),
        (
            [runner(busy=True, job=job(run_url="https://example.test/example-org/public-demo/actions/runs/87654321"))],
            b"Online, busy",
        ),
        (
            [runner(busy=True, job=job(run_url="https://github.com/example-org/public-demo/actions/runs/999"))],
            b"Online, busy",
        ),
        ([runner(busy=True, job=job(workflow="hidden\nworkflow"))], b"Online, busy"),
        (
            [
                runner(
                    busy=True,
                    job=job(
                        "example-org/checks",
                        run_url="https://github.com/example-org/chec\u212as/actions/runs/87654321",
                    ),
                )
            ],
            b"Online, busy",
        ),
    ],
)
def test_invalid_runner_data_keeps_machine_telemetry(offline_hub, entries, label):
    conn, tokens, request = offline_hub
    conn.executemany(
        "INSERT INTO ci_repo_state(repo, visibility) VALUES (?, 'public')",
        [(job()["repository"],), ("example-org/checks",)],
    )
    conn.commit()
    assert request("POST", "/policy", token=tokens[ALPHA], payload=report(github_runners=entries))[0] == 200
    status, body = request("GET", f"/view/machines?node={ALPHA}", token=ADMIN)
    assert status == 200
    assert b">" + label + b"</span>" in body
    for hidden in (b"github.com/example-org", b"Run checks", b"runner<script>", b"runner-8"):
        assert hidden not in body


def test_runner_provenance_uses_authenticated_configured_node(offline_hub):
    conn, tokens, request = offline_hub
    entry = runner(node_id=BRAVO)
    assert request("POST", "/policy", payload=report(github_runners=[entry]))[0] == 401
    assert request("POST", "/policy", token=tokens[ALPHA], payload=report(BRAVO, github_runners=[entry]))[0] == 403
    assert conn.execute("SELECT COUNT(*) FROM fleet_machine_telemetry").fetchone() == (0,)
    assert request("POST", "/policy", token=tokens[ALPHA], payload=report(github_runners=[entry]))[0] == 200
    assert conn.execute("SELECT node_id FROM fleet_machine_telemetry").fetchall() == [(ALPHA,)]
    status, page = request("GET", f"/view/machines?node={ALPHA}", shared=True)
    assert status == 200
    assert b"runner-alpha-1" not in page
    assert "Runner 1 · ".encode() in page
    assert b"runner-alpha-1" not in request("GET", f"/view/machines?node={BRAVO}", shared=True)[1]


@pytest.mark.parametrize("reader", ["operator", "cookie", "tailscale"])
def test_runner_names_follow_machines_reader_permissions(offline_hub, reader):
    conn, tokens, request = offline_hub
    readers = {"operator": {"token": ADMIN}, "tailscale": {"shared": True}}
    if reader == "cookie":
        credential = fleet_hub_enrollment.redeem(conn, fleet_hub_enrollment.mint(conn)["code"])
        readers["cookie"] = {"cookie": f"{fleet_hub.DASHBOARD_COOKIE}={credential}"}
    names = ("payroll-ci-1", "runner-offline", "runner-stale", "runner-unknown", "runner-busy")
    entries = [
        runner(name=names[0]),
        runner(name=names[1], connected=False),
        runner(NOW - timedelta(minutes=6), name=names[2]),
        runner(name=names[3], busy=None),
        runner(name=names[4], busy=True),
    ]
    page_path = f"/view/machines?node={ALPHA}"
    for observed_at, samples in [(NOW - timedelta(seconds=1), entries), (NOW, list(reversed(entries)))]:
        assert (
            request(
                "POST", "/policy", token=tokens[ALPHA], payload=report(observed_at=observed_at, github_runners=samples)
            )[0]
            == 200
        )
        status, page = request("GET", page_path, **readers[reader])
        assert status == 200
        states = ("Online, idle", "Offline", "Stale", "Unknown", "Online, busy")
        rows = dict(zip(names, states, strict=True))
        for ordinal, name in enumerate(sorted(rows), 1):
            label = name if reader == "operator" else f"Runner {ordinal}"
            prefix = f"<li>{label} · <span".encode()
            assert prefix in page
            row = page.split(prefix, 1)[1].split(b"</li>", 1)[0]
            assert f">{rows[name]}</span>".encode() in row
            if reader != "operator":
                assert name.encode() not in page


@pytest.mark.parametrize(
    ("sample", "expected"),
    [
        (runner(), "Online, idle"),
        (runner(busy=True, connected=None), "Online, busy"),
        (runner(service_state="inactive", connected=None, busy=None), "Offline"),
        (runner(service_state="failed", busy=True), "Offline"),
        (runner(connected=False, busy=None), "Offline"),
        (runner(busy=None), "Unknown"),
        (runner(connected=None), "Unknown"),
        (runner(NOW - timedelta(minutes=5)), "Online, idle"),
        (runner(NOW - timedelta(minutes=5, microseconds=1), connected=False), "Stale"),
        (runner(NOW + timedelta(seconds=5)), "Online, idle"),
        (runner(NOW + timedelta(seconds=5, microseconds=1)), "Unknown"),
    ],
)
def test_runner_state_and_tooltip(offline_hub, sample, expected):
    _, tokens, request = offline_hub
    assert request("POST", "/policy", token=tokens[ALPHA], payload=report(github_runners=[sample]))[0] == 200
    code, body = request("GET", f"/view/machines?node={ALPHA}", token=ADMIN)
    assert code == 200
    assert f">{expected}</span>".encode() in body
    assert b'<span title="' in body


@pytest.mark.parametrize("visibility", ["private", "unknown", None])
def test_shared_responses_only_show_confirmed_public_jobs(offline_hub, visibility):
    conn, tokens, request = offline_hub
    public = job()
    hidden = job("example-org/private-demo", 98765432, workflow="Fixture confidential workflow", name="Hidden job")
    runner_label = "runner/example-org/private-demo"
    conn.execute("INSERT INTO ci_repo_state(repo, visibility) VALUES (?, 'public')", (public["repository"],))
    if visibility is not None:
        conn.execute("INSERT INTO ci_repo_state(repo, visibility) VALUES (?, ?)", (hidden["repository"], visibility))
    conn.commit()
    entries = [
        runner(busy=True, job=public),
        runner(name=runner_label, agent_id=98765431, busy=True, job=hidden | {"visibility": "public"}),
    ]
    status, observed = request("POST", "/policy", token=tokens[ALPHA], payload=report(github_runners=entries))
    assert status == 200
    status, page = request("GET", f"/view/machines?node={ALPHA}", shared=True)
    assert status == 200
    assert b">Online, busy</span></li>" in page
    for value in public.values():
        assert str(value).encode() in page
    status, policy = request("GET", "/policy/status", token=tokens[ALPHA])
    assert status == 200
    for response in (page, observed, policy, request("GET", "/view/machines", token=ADMIN)[1]):
        for value in (*hidden.values(), runner_label, "98765431"):
            assert str(value).encode() not in response
    conn.execute("UPDATE ci_repo_state SET visibility='private' WHERE repo=?", (public["repository"],))
    conn.commit()
    page = request("GET", f"/view/machines?node={ALPHA}", shared=True)[1]
    for value in (*public.values(), "runner-alpha-1"):
        assert str(value).encode() not in page


def test_older_runner_sample_cannot_replace_newer_sample(offline_hub):
    _, tokens, request = offline_hub
    newer = runner()
    older = runner(NOW - timedelta(seconds=30), connected=False)
    for entry, observed_at in [(newer, NOW - timedelta(seconds=1)), (older, NOW)]:
        status, _ = request(
            "POST", "/policy", token=tokens[ALPHA], payload=report(observed_at=observed_at, github_runners=[entry])
        )
        assert status == 200
    page = request("GET", f"/view/machines?node={ALPHA}", token=ADMIN)[1]
    assert b">Online, idle</span>" in page
    assert b">Offline</span>" not in page


@pytest.mark.parametrize("visibility", ["private", "unknown", None])
def test_ingest_keeps_busy_without_unconfirmed_job_details(offline_hub, visibility):
    conn, tokens, request = offline_hub
    details = job()
    repo = details["repository"]
    key = f"fleet-github-runners:{ALPHA}"
    page_path = f"/view/machines?node={ALPHA}"
    if visibility is not None:
        with conn:
            conn.execute("INSERT INTO ci_repo_state(repo, visibility) VALUES (?, ?)", (repo, visibility))

    assert (
        request(
            "POST", "/policy", token=tokens[ALPHA], payload=report(github_runners=[runner(busy=True, job=details)])
        )[0]
        == 200
    )
    stored = conn.execute("SELECT value FROM hub_meta WHERE key=?", (key,)).fetchone()
    assert stored is not None
    _, readings = json.loads(stored[0])
    assert readings == [runner(busy=True, sampled_at="2026-11-01T12:00:00Z")]

    with conn:
        conn.execute(
            "INSERT INTO ci_repo_state(repo, visibility) VALUES (?, 'public') "
            "ON CONFLICT(repo) DO UPDATE SET visibility=excluded.visibility",
            (repo,),
        )
    status, page = request("GET", page_path, shared=True)
    assert status == 200
    assert b">Online, busy</span></li>" in page
    for value in details.values():
        assert str(value).encode() not in page

    later = NOW + timedelta(seconds=1)
    assert (
        request(
            "POST",
            "/policy",
            token=tokens[ALPHA],
            payload=report(observed_at=later, github_runners=[runner(later, busy=True, job=details)]),
        )[0]
        == 200
    )
    _, readings = json.loads(conn.execute("SELECT value FROM hub_meta WHERE key=?", (key,)).fetchone()[0])
    assert readings[0]["job"] == details
    status, page = request("GET", page_path, shared=True)
    assert status == 200
    for value in details.values():
        assert str(value).encode() in page


@pytest.mark.parametrize("runner_fields", [{}, {"github_runners": {}}, {"github_runners": [{"busy": True}]}])
def test_same_instant_replay_preserves_runner_samples(offline_hub, runner_fields):
    conn, tokens, request = offline_hub
    key = f"fleet-github-runners:{ALPHA}"

    def attachment():
        return conn.execute("SELECT value FROM hub_meta WHERE key=?", (key,)).fetchone()

    initial = report(github_runners=[runner()])
    assert request("POST", "/policy", token=tokens[ALPHA], payload=initial)[0] == 200
    stored = attachment()
    assert stored is not None
    assert request("POST", "/policy", token=tokens[ALPHA], payload=initial)[0] == 200
    assert attachment() == stored

    replay = report(**runner_fields) | {"observed_at": "2026-11-01T12:00:00Z"}
    assert request("POST", "/policy", token=tokens[ALPHA], payload=replay)[0] == 200
    assert attachment() == stored
    status, page = request("GET", f"/view/machines?node={ALPHA}", shared=True)
    assert status == 200
    assert b">Online, idle</span>" in page

    later = report(observed_at=NOW + timedelta(seconds=1))
    assert request("POST", "/policy", token=tokens[ALPHA], payload=later)[0] == 200
    assert attachment() is None


def test_rolled_back_hub_observation_hides_old_runner_samples(offline_hub):
    conn, tokens, request = offline_hub
    assert request("POST", "/policy", token=tokens[ALPHA], payload=report(github_runners=[runner()]))[0] == 200
    page_path = f"/view/machines?node={ALPHA}"
    assert b">Online, idle</span>" in request("GET", page_path, shared=True)[1]
    with conn:
        conn.execute("UPDATE fleet_machine_telemetry SET observed_id=? WHERE node_id=?", ("obs-fixture", ALPHA))
    status, page = request("GET", page_path, shared=True)
    assert status == 200
    assert b">No runner reported</span>" in page
    assert b">Online, idle</span>" not in page


def test_future_skewed_sample_stays_unknown_after_clock_catches_up(offline_hub, monkeypatch):
    _, tokens, request = offline_hub
    later = NOW + timedelta(seconds=6)
    assert request("POST", "/policy", token=tokens[ALPHA], payload=report(github_runners=[runner(later)]))[0] == 200
    page_path = f"/view/machines?node={ALPHA}"

    class LaterClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return later.astimezone(tz)

    for clock in (fleet_hub_http.datetime, LaterClock):
        monkeypatch.setattr(fleet_hub_http, "datetime", clock)
        status, page = request("GET", page_path, shared=True)
        assert status == 200
        assert b">Unknown</span>" in page
        assert b">Online, idle</span>" not in page


@pytest.mark.parametrize(
    ("stamp", "normalized"),
    [
        ("2026-11-01T12:00:00Z", "2026-11-01T12:00:00Z"),
        ("2026-11-01T12:00:00+00:00", "2026-11-01T12:00:00Z"),
        ("2026-11-01T12:00:00.1Z", "2026-11-01T12:00:00.100000Z"),
        ("2026-11-01T12:00:00.123456+00:00", "2026-11-01T12:00:00.123456Z"),
        ("2026-11-01T12:00:00.1234567Z", None),
        ("2026-11-01T13:00:00+01:00", None),
        ("2026-11-01 12:00:00Z", None),
        ("2026-11-01T12:00Z", None),
        ("2026-02-30T12:00:00Z", None),
    ],
)
def test_sample_timestamp_forms(stamp, normalized):
    readings = fleet_machine_runners._normalize([runner(sampled_at=stamp)])
    assert [reading["sampled_at"] for reading in readings] == ([] if normalized is None else [normalized])


@pytest.mark.parametrize(
    ("identifier", "valid"),
    [(1, True), ((1 << 63) - 1, True), (0, False), (1 << 63, False), ("21", False), (21.0, False), (True, False)],
)
def test_runner_and_job_id_forms(identifier, valid):
    readings = fleet_machine_runners._normalize([runner(agent_id=identifier)])
    assert [reading["agent_id"] for reading in readings] == ([identifier] if valid else [])
    details = job(run_id=identifier)
    assert fleet_machine_runners._job(details) == (details if valid else None)


@pytest.mark.parametrize(
    ("text", "valid"),
    [(" Vérify ", True), ("a" * 128, True), ("a" * 129, False), ("", False), ("a\u200db", False)],
)
def test_job_text_forms(text, valid):
    details = job(workflow=text, name=text)
    assert fleet_machine_runners._job(details) == (details if valid else None)
