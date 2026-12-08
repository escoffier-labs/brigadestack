"""Master roster distribution uses disposable hubs and synthetic enrollment."""

from __future__ import annotations

import json
import os
import shlex
import socket
import sqlite3
import ssl
import sys
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from email.message import Message
from io import BytesIO
from pathlib import Path
from urllib.response import addinfourl

import pytest

from brigade import cli, fleet_hub, fleet_master_roster, fleet_master_roster_client as client

ROUTE = "/master-roster"
ADMIN = "fixture-admin"
NODE_ID = "fixture-node"


@pytest.fixture
def hub(tmp_path: Path) -> Iterator[tuple[str, Path, str]]:
    db = tmp_path / "hub.db"
    with closing(fleet_hub.init_db(db)) as conn:
        _, token = fleet_hub.add_node(conn, NODE_ID)
    loopback, _ = socket.getaddrinfo(None, 0, socket.AF_INET, socket.SOCK_STREAM)[0][4]
    with fleet_hub.make_server(loopback, 0, db, ADMIN) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://{loopback}:{server.server_port}", db, token
        finally:
            server.shutdown()
            thread.join()


def request(url, token, body=None, *, node=NODE_ID):
    headers = {"X-Brigade-Node-Id": node}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        url + ROUTE, data=json.dumps(body).encode() if body is not None else None, headers=headers
    )
    try:
        response = urllib.request.urlopen(req, timeout=3)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        assert response.headers["Cache-Control"] == "no-store"
        return response.code, json.load(response)


def document(revision):
    return {"schema": fleet_master_roster.SCHEMA, "revision": revision, "seats": []}


def submission(revision, expected):
    return {"expected_revision": expected, "document": json.dumps(document(revision))}


def _assert_publish_replay_and_enrolled_read(url, db, token, *, admin=ADMIN):
    assert request(url, None)[0] == 401
    assert request(url, None, submission(1, 0))[0] == 401
    assert request(url, admin)[0] == 403
    assert request(url, token, node="fixture-other")[0] == 403
    assert request(url, token)[0] == 404
    assert request(url, token, submission(1, 0))[0] == 403
    status, published = request(url, admin, submission(1, 0))
    assert status == 200
    assert published["published_by"] == "admin"
    assert published["revision"] == 1
    assert published["sha256"] == fleet_master_roster.parse(document(1))["sha256"]
    assert published["published_at"].endswith("Z")
    assert request(url, admin, submission(1, 0)) == (200, published)
    assert request(url, admin, submission(1, 1))[0] == 409
    assert request(url, admin, submission(2, 0))[0] == 409
    assert request(url, token) == (200, {**published, "node_id": NODE_ID, "document": document(1)})
    assert request(url, admin, submission(2, 1))[0] == 200
    assert request(url, admin, submission(1, 0)) == (200, published)
    assert request(url, token)[1]["revision"] == 2
    with closing(fleet_hub.open_db(db)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM fleet_master_roster_revisions").fetchone() == (2,)
        fleet_hub.revoke_node(conn, NODE_ID)
    assert request(url, token)[0] == 401


def test_python_hub_publication_and_enrolled_read(hub):
    _assert_publish_replay_and_enrolled_read(*hub)


def test_rust_hub_publication_and_enrolled_read(tmp_path, monkeypatch):
    binary = os.environ.get("BRIGADE_HUB_BINARY")
    if not binary:
        pytest.skip("native Hub executable is selected with BRIGADE_HUB_BINARY")
    root = Path(__file__).resolve().parents[1]
    monkeypatch.syspath_prepend(str(root / "registry/skills/verify-brigade"))
    import hub_contract

    db = tmp_path / "hub.db"
    with closing(fleet_hub.init_db(db)) as conn:
        _, token = fleet_hub.add_node(conn, NODE_ID)
        assert conn.execute("PRAGMA user_version").fetchone() == (51,)
        conn.execute("DROP TABLE fleet_master_roster_revisions")
        conn.commit()
    template = f"{shlex.quote(binary)} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}"
    native = hub_contract.launch_hub(
        template,
        brigade=[sys.executable, "-m", "brigade"],
        state_dir=tmp_path,
        startup_timeout=30,
        env_overrides={"BRIGADE_HUB_PYTHON": sys.executable},
    )
    try:
        _assert_publish_replay_and_enrolled_read(native.url, db, token, admin=native.admin_token)
        logs = native.log.read_text(encoding="utf-8")
        assert "/master-roster" in logs
        assert token not in logs and native.admin_token not in logs
        assert fleet_master_roster.SCHEMA not in logs
    finally:
        hub_contract.stop_hub(native)


@pytest.mark.parametrize(
    "raw",
    [
        json.dumps(document(fleet_master_roster.MAX_REVISION + 1)),
        json.dumps(document(True)),
        json.dumps(document(1)) + " " * fleet_master_roster.MAX_DOCUMENT_BYTES,
        '{"schema":"brigade.fleet_master_roster.v1","revision":1,"revision":2,"seats":[]}',
        json.dumps({**document(1), "settings": "fixture-private-field"}),
    ],
)
def test_publication_preserves_document_limits(hub, raw):
    url, _, _ = hub
    assert request(url, ADMIN, {"expected_revision": 0, "document": raw}) == (
        400,
        {"error": "invalid master roster document"},
    )


def test_concurrent_cas_and_changed_replay(hub):
    url, db, _ = hub
    other = document(1)
    other["seats"] = [
        {
            "name": "sample",
            "cli": "codex",
            "model": "fixture-model",
            "purpose": "implementation",
            "fallbacks": [],
            "enabled": True,
        }
    ]
    candidates = [submission(1, 0), {"expected_revision": 0, "document": json.dumps(other)}]
    with ThreadPoolExecutor(2) as workers:
        attempts = list(workers.map(lambda payload: request(url, ADMIN, payload), candidates))
    assert sorted(status for status, _ in attempts) == [200, 409]
    index = next(i for i, (status, _) in enumerate(attempts) if status == 200)
    assert request(url, ADMIN, candidates[index]) == attempts[index]
    assert request(url, ADMIN, candidates[1 - index])[0] == 409
    with closing(fleet_hub.open_db(db)) as conn:
        revision, raw, digest, actor = conn.execute(
            "SELECT revision, document, digest, published_by FROM fleet_master_roster_revisions"
        ).fetchone()
    parsed = fleet_master_roster.parse(candidates[index]["document"])
    assert (revision, raw, digest, actor) == (
        1,
        fleet_master_roster.canonical_document(parsed),
        parsed["sha256"],
        "admin",
    )


def test_fetch_reports_current_revision_after_hub_restore(hub):
    url, db, token = hub
    assert request(url, ADMIN, submission(1, 0))[0] == 200
    with closing(sqlite3.connect(":memory:")) as backup, closing(fleet_hub.open_db(db)) as conn:
        conn.backup(backup)
        assert request(url, ADMIN, submission(2, 1))[0] == 200
        latest = client.fetch(url, NODE_ID, token)
        assert (latest.source, latest.roster["revision"]) == ("hub", 2)
        backup.backup(conn)
    restored = client.fetch(url, NODE_ID, token)
    assert (restored.source, restored.roster["revision"]) == ("hub", 1)


@pytest.mark.parametrize("refusal", ["invalid", "tls", "wrong-digest", "wrong-identity"])
def test_fetch_refuses_invalid_or_untrusted_responses(hub, monkeypatch, refusal):
    url, _, token = hub
    assert request(url, ADMIN, submission(1, 0))[0] == 200
    _, envelope = request(url, token)

    def respond(*args, **kwargs):
        if refusal == "tls":
            raise urllib.error.URLError(ssl.SSLCertVerificationError())
        if refusal == "wrong-digest":
            return {**envelope, "sha256": "fixture-digest"}
        if refusal == "wrong-identity":
            return {**envelope, "node_id": "fixture-other"}
        return {"document": []}

    monkeypatch.setattr(client, "_exchange", respond)
    result = client.fetch(url, NODE_ID, token)
    assert result.source == "local"
    assert result.roster is None


@pytest.mark.parametrize("existing", [False, True])
def test_fleet_roster_publish_and_fetch_cli(hub, tmp_path, monkeypatch, capsys, existing):
    from brigade import fleet_client

    url, db, token = hub
    user = tmp_path / "client"
    user.mkdir()
    candidate = user / "candidate.json"
    candidate.write_text(json.dumps(document(fleet_master_roster.MAX_REVISION)), encoding="utf-8")
    local = user / ".brigade" / "roster.toml"
    local.parent.mkdir()
    local.write_text('orchestrator = "chef"\n[agents.chef]\ncli = "codex"\nrole = "plan"\n', encoding="utf-8")
    if existing:
        saved = user / "master-roster" / "fixture-snapshot.json"
        saved.parent.mkdir()
        saved.write_bytes(b"fixture saved roster")
    monkeypatch.chdir(user)
    monkeypatch.setattr(Path, "home", lambda: user)
    monkeypatch.setenv("BRIGADE_HOME", str(user))
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(user))
    for name in ("CONFIG", "DATA", "CACHE", "STATE"):
        monkeypatch.setenv(f"XDG_{name}_HOME", str(user / name.lower()))
    monkeypatch.setenv("BRIGADE_FLEET_HUB_URL", url)
    monkeypatch.setenv("BRIGADE_FLEET_TOKEN", ADMIN)
    monkeypatch.setenv("BRIGADE_FLEET_NODE_TOKEN", token)
    monkeypatch.setattr(fleet_client, "resolve_node_id", lambda: NODE_ID)

    def snapshot():
        return {
            path.relative_to(user): (path.stat().st_mtime_ns, path.read_bytes() if path.is_file() else None)
            for path in (user, *user.rglob("*"))
        }

    before = snapshot()
    assert cli.main(["fleet", "roster", "publish", "--file", str(candidate), "--expect-revision", "0", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["revision"] == fleet_master_roster.MAX_REVISION
    assert snapshot() == before
    assert cli.main(["fleet", "roster", "publish", "--file", str(candidate), "--expect-revision", "1", "--json"]) == 1
    assert "HTTP 409" in capsys.readouterr().err
    assert snapshot() == before
    assert cli.main(["fleet", "roster", "fetch", "--json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["source"] == "hub"
    assert output["roster"]["document"] == document(fleet_master_roster.MAX_REVISION)
    assert snapshot() == before

    def assert_refusal(reason):
        assert cli.main(["fleet", "roster", "fetch", "--json"]) == 1
        assert json.loads(capsys.readouterr().out) == {"source": "local", "reason": reason, "roster": None}
        assert snapshot() == before

    with monkeypatch.context() as patch:
        patch.setattr(client, "_exchange", lambda *args, **kwargs: {"document": []})
        assert_refusal("invalid-response")

        def timeout(*args, **kwargs):
            raise TimeoutError

        patch.setattr(client, "_exchange", timeout)
        assert_refusal("hub-unavailable")

    with closing(fleet_hub.open_db(db)) as conn:
        fleet_hub.revoke_node(conn, NODE_ID)
    assert_refusal("authorization-refused")
    monkeypatch.delenv("BRIGADE_FLEET_NODE_TOKEN")
    assert_refusal("enrollment-required")
    assert cli.main(["fleet", "roster", "preview", "--file", str(candidate), "--target", str(user), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["fills"] == []
    assert snapshot() == before


@pytest.mark.parametrize(
    "status, reason",
    [
        (401, "authorization-refused"),
        (403, "authorization-refused"),
        (404, "unpublished"),
        (429, "hub-refused"),
        (500, "hub-refused"),
        (502, "hub-unavailable"),
        (503, "hub-unavailable"),
        (504, "hub-unavailable"),
    ],
)
def test_fetch_http_refusals_return_no_roster(hub, monkeypatch, status, reason):
    url, _, token = hub
    assert request(url, ADMIN, submission(1, 0))[0] == 200

    def respond(*args, **kwargs):
        raise urllib.error.HTTPError(url, status, "", None, None)

    monkeypatch.setattr(client, "_exchange", respond)
    assert client.fetch(url, NODE_ID, token) == client.FetchResult("local", reason)


def test_fetch_refuses_oversized_live_response(hub, monkeypatch):
    url, _, token = hub
    body = BytesIO(b" " * (client._WIRE_LIMIT + 2))

    def respond(self, req):
        response = addinfourl(body, Message(), req.full_url, 200)
        response.msg = "fixture response"
        return response

    monkeypatch.setattr(urllib.request.HTTPHandler, "http_open", respond)
    assert client.fetch(url, NODE_ID, token) == client.FetchResult("local", "invalid-response")
    assert body.closed


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_roster_redirect_refuses_body_and_destination(hub, monkeypatch, status):
    url, _, token = hub
    assert request(url, ADMIN, submission(1, 0))[0] == 200
    headers = Message()
    headers["Location"] = "/fixture-other"
    opened = []
    reads = []

    class RedirectBody(BytesIO):
        def read(self, size=-1):
            reads.append(size)
            return super().read(size)

    body = RedirectBody(b"fixture redirect body")

    def respond(self, req):
        opened.append(req.full_url)
        if req.full_url == url + ROUTE:
            response = addinfourl(body, headers, req.full_url, status)
            response.msg = "fixture redirect"
        else:
            response = addinfourl(BytesIO(), Message(), req.full_url, 503)
            response.msg = "fixture outage"
        return response

    monkeypatch.setattr(urllib.request.HTTPHandler, "http_open", respond)
    result = client.fetch(url, NODE_ID, token)
    assert (result.source, result.reason, opened, reads) == ("local", "hub-refused", [url + ROUTE], [])
    assert body.closed
    assert result.roster is None


def test_publish_conflict_names_live_hub_revision(hub):
    from brigade import fleet_client

    url, _, _ = hub
    assert request(url, ADMIN, submission(3, 0))[0] == 200
    with pytest.raises(fleet_client.FleetClientError) as excinfo:
        client.publish(url, ADMIN, fleet_master_roster.parse(document(4)), 1)
    assert str(excinfo.value) == (
        "master roster publication refused (HTTP 409): the Hub is at revision 3; "
        "publish with --expect-revision 3 and a document revision above 3"
    )
