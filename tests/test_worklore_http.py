# Synthetic rejection fixtures retain private paths to exercise redaction.
# content-guard: allow home-path file
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
from base64 import urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from threading import Barrier
from urllib.parse import quote
from pathlib import Path

import pytest

from brigade import fleet_hub
from brigade import fleet_hub_http
from brigade import worklore_github_sync as github_sync
from brigade import worklore_http
from brigade import worklore_ownership as ownership
from brigade import worklore_http as http
from brigade import worklore_store as store

_CLOUD = importlib.util.spec_from_file_location(
    "worklore_http_fleet_cloud_helpers", Path(__file__).with_name("test_fleet_cloud.py")
)
assert _CLOUD is not None and _CLOUD.loader is not None
_cloud = importlib.util.module_from_spec(_CLOUD)
_CLOUD.loader.exec_module(_cloud)
ADMIN_TOKEN = _cloud.ADMIN_TOKEN
_hub = _cloud._hub
_request = _cloud._request


def _req(
    method,
    path,
    *,
    admin=False,
    node=None,
    operator=False,
    operator_authorization_resolved=None,
    body=None,
    headers=None,
):
    return http.Request(
        method=method,
        path=path,
        is_admin=admin,
        node_id=node,
        is_operator=operator,
        operator_authorization_resolved=(
            operator if operator_authorization_resolved is None else operator_authorization_resolved
        ),
        body=body or {},
        headers=headers or {},
    )


def _http_conn(tmp_path):
    conn = fleet_hub.init_db(tmp_path / "db")
    store.ensure_schema(conn)
    return conn


def test_cookie_caller_cannot_read_or_write(tmp_path):
    conn = _http_conn(tmp_path)
    status, body = http.handle(conn, _req("GET", "/work/items"))
    assert status == 401 and body["code"] == "unauthorized"


def test_prepared_handoff_uses_existing_read_auth_and_refuses_mutations(tmp_path, monkeypatch):
    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    with _hub(tmp_path) as hub:
        conn = fleet_hub.open_db(hub[2])
        try:
            _, node_token = fleet_hub.add_node(conn, "node-a", "node-a")
            item = store.create_item(
                conn, {"title": "Fixture", "kind": "repo"}, actor_id="admin", actor_type="operator"
            )
            before = conn.execute("SELECT COUNT(*) FROM work_events").fetchone()[0]
        finally:
            conn.close()
        path = f"/work/items/{item['work_id']}/prepared-handoff"
        for token in (node_token, ADMIN_TOKEN):
            status, payload = _request(hub, "GET", path, token=token)
            assert status == 200
            assert set(payload) == {"prepared_handoff"}
            assert payload["prepared_handoff"]["item"]["work_id"] == item["work_id"]
        assert _request(hub, "GET", path)[0] == 401
        assert _request(hub, "GET", path, token="invalid")[0] == 401
        assert _request(hub, "GET", path, extra_headers={"Cookie": "fixture-session"})[0] == 401
        status, enrollment = _request(hub, "POST", "/dashboard/enrollment", token=ADMIN_TOKEN, body={})
        assert status == 201
        connection = HTTPConnection(hub[0], hub[1], timeout=5)
        try:
            connection.request(
                "POST",
                "/enroll",
                body=f"code={enrollment['code']}",
                headers={"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Site": "same-origin"},
            )
            response = connection.getresponse()
            assert response.status == 303
            cookie = response.getheader("Set-Cookie").split(";")[0]
            response.read()
        finally:
            connection.close()
        assert _request(hub, "GET", path, extra_headers={"Cookie": cookie})[0] == 401
        assert _request(hub, "GET", path + "?limit=1", token=node_token)[0] == 400
        status, refusal = _request(hub, "GET", "/work/items/absent/prepared-handoff", token=node_token)
        assert (status, refusal["code"]) == (404, "not-found")
        for method in ("POST", "PATCH", "DELETE"):
            assert _request(hub, method, path, token=node_token, body={})[0] == 404
        conn = fleet_hub.open_db(hub[2])
        try:
            assert conn.execute("SELECT COUNT(*) FROM work_events").fetchone()[0] == before
        finally:
            conn.close()


@pytest.mark.parametrize(
    "invalid_field",
    [
        "title",
        "timestamp",
        "report",
        "event-empty",
        "event-array",
        "ownership-empty",
        "ownership-null",
        "report-array",
        "reporter-missing",
    ],
)
def test_prepared_handoff_stored_validation_is_a_safe_server_error(tmp_path, monkeypatch, invalid_field):
    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    with _hub(tmp_path) as hub:
        conn = fleet_hub.open_db(hub[2])
        try:
            item = store.create_item(
                conn, {"title": "Fixture", "kind": "repo"}, actor_id="admin", actor_type="operator"
            )
            if invalid_field == "title":
                conn.execute(
                    "UPDATE work_items SET title=? WHERE work_id=?", ("x" * (store.TITLE_MAX + 1), item["work_id"])
                )
            else:
                fleet_hub.add_node(conn, "node-a", "node-a")
                ownership.ownership_action(
                    conn,
                    item["work_id"],
                    {
                        "action": "offer",
                        "target_node": "node-a",
                        "exclusions": [],
                        "authorization_ref": "fixture-grant",
                        "attempt_budget": {"cap": 1, "source_ref": "fixture-budget"},
                    },
                    expected_revision=0,
                    idempotency_key="fixture-offer",
                    actor_id="admin",
                    actor_type="operator",
                    is_admin=True,
                )
                seq, raw = conn.execute(
                    "SELECT seq, detail_json FROM work_events WHERE work_id=? AND event_type=?",
                    (item["work_id"], ownership.EVENT_TYPES["offer"]),
                ).fetchone()
                detail = json.loads(raw)
                if invalid_field == "timestamp":
                    detail["ownership"]["updated_at"] = "not-a-timestamp"
                elif invalid_field == "report":
                    detail["ownership"]["last_report"] = {"provider": "invalid"}
                elif invalid_field == "event-empty":
                    detail = {}
                elif invalid_field == "event-array":
                    detail = []
                elif invalid_field == "ownership-empty":
                    detail["ownership"] = {}
                elif invalid_field == "ownership-null":
                    detail["ownership"] = None
                elif invalid_field == "report-array":
                    detail["ownership"]["last_report"] = []
                else:
                    detail["ownership"]["last_report"] = {
                        "version": 1,
                        "provider": "dot",
                        "session_id": "session-a",
                        "agent_label": "worker-a",
                        "observed_at": "2026-01-01T00:00:00+00:00",
                        "sequence": 1,
                        "progress": "Fixture",
                        "evidence_refs": [],
                    }
                conn.execute("UPDATE work_events SET detail_json=? WHERE seq=?", (json.dumps(detail), seq))
            conn.commit()
        finally:
            conn.close()
        status, response = _request(hub, "GET", f"/work/items/{item['work_id']}/prepared-handoff", token=ADMIN_TOKEN)
        assert status == 500
        assert response == {"error": "internal error", "code": "internal-error"}


def test_node_can_read_and_import_but_cannot_transition(tmp_path):
    conn = _http_conn(tmp_path)
    status, created = http.handle(
        conn,
        _req("POST", "/work/items", admin=True, body={"title": "Native", "kind": "fleet"}),
    )
    assert status == 201
    work_id = created["item"]["work_id"]
    status, body = http.handle(conn, _req("GET", f"/work/items/{work_id}", node="node-a"))
    assert status == 200 and body["item"]["title"] == "Native"
    status, body = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/transitions",
            node="node-a",
            body={"to_status": "defining"},
            headers={"If-Match": "1"},
        ),
    )
    assert status == 403 and body["code"] == "forbidden"


def test_patch_and_transition_require_if_match(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(
        conn,
        _req("POST", "/work/items", admin=True, body={"title": "Edit me", "kind": "admin"}),
    )
    work_id = created["item"]["work_id"]
    status, body = http.handle(
        conn,
        _req("PATCH", f"/work/items/{work_id}", admin=True, body={"priority": "high"}),
    )
    assert status == 400 and body["code"] == "if-match-required"
    status, body = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/transitions",
            admin=True,
            body={"to_status": "defining"},
        ),
    )
    assert status == 400 and body["code"] == "if-match-required"
    status, ok = http.handle(
        conn,
        _req(
            "PATCH",
            f"/work/items/{work_id}",
            admin=True,
            body={"priority": "high"},
            headers={"If-Match": "1"},
        ),
    )
    assert status == 200 and ok["item"]["version"] == 2
    status, ready = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/transitions",
            admin=True,
            body={"to_status": "defining"},
            headers={"If-Match": "2"},
        ),
    )
    assert status == 200 and ready["item"]["status"] == "defining"
    status, conflict = http.handle(
        conn,
        _req(
            "PATCH",
            f"/work/items/{work_id}",
            admin=True,
            body={"priority": "low"},
            headers={"If-Match": "2"},
        ),
    )
    assert status == 409 and conflict["code"] == "version-conflict"


def test_invalid_transition_and_missing_item_use_stable_codes(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(
        conn,
        _req("POST", "/work/items", admin=True, body={"title": "X", "kind": "fleet"}),
    )
    work_id = created["item"]["work_id"]
    status, body = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/transitions",
            admin=True,
            body={"to_status": "running"},
            headers={"If-Match": "1"},
        ),
    )
    assert status == 400 and body["code"] == "invalid-transition"
    status, body = http.handle(conn, _req("GET", "/work/items/wl-missing", admin=True))
    assert status == 404 and body["code"] == "not-found"


def test_attempts_body_is_action_and_optional_run_id(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(
        conn,
        _req("POST", "/work/items", admin=True, body={"title": "Try", "kind": "fleet"}),
    )
    work_id = created["item"]["work_id"]
    status, body = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/attempts",
            node="node-a",
            body={"action": "failed"},
            headers={"If-Match": "1"},
        ),
    )
    assert status == 403 and body["code"] == "attempt-forbidden"


def test_attempt_run_id_uses_canonical_safe_text_validation(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(
        conn,
        _req("POST", "/work/items", admin=True, body={"title": "Try", "kind": "fleet"}),
    )
    work_id = created["item"]["work_id"]
    cases = [
        ("x" * (store.ATTEMPT_RUN_ID_MAX + 1), "field-bound"),
        ("run\x1b[31m", "field-bound"),
        ("/home/example/run", "private-data"),
        (1, "field-bound"),
    ]
    for run_id, code in cases:
        status, body = http.handle(
            conn,
            _req(
                "POST",
                f"/work/items/{work_id}/attempts",
                admin=True,
                body={"action": "started", "run_id": run_id},
                headers={"If-Match": "1"},
            ),
        )
        assert status == 400 and body["code"] == code


def test_attempt_reset_discards_a_run_id_over_http(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(
        conn,
        _req("POST", "/work/items", admin=True, body={"title": "Try", "kind": "fleet"}),
    )
    work_id = created["item"]["work_id"]

    status, _ = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/attempts",
            admin=True,
            body={"action": "reset", "run_id": "run-do-not-persist"},
            headers={"If-Match": "1"},
        ),
    )

    assert status == 200 and store.list_events(conn, work_id)[-1]["run_id"] is None


def test_authenticated_node_attempt_replay_is_idempotent_over_http(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(
        conn,
        _req("POST", "/work/items", admin=True, body={"title": "Try", "kind": "fleet"}),
    )
    work_id = created["item"]["work_id"]
    conn.execute(
        "INSERT INTO events (node_id, run_id, sequence, digest, state, ts, received_at) "
        "VALUES ('node-a', 'run-1', 1, 'd', 'run.created', 't', 't')"
    )
    conn.commit()
    status, _ = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/execution",
            node="node-a",
            body={"node_id": "node-a", "run_id": "run-1"},
        ),
    )
    assert status == 201
    request = _req(
        "POST",
        f"/work/items/{work_id}/attempts",
        node="node-a",
        body={"action": "failed", "run_id": "run-1"},
        headers={"If-Match": "1"},
    )

    first_status, first = http.handle(conn, request)
    replay_status, replay = http.handle(conn, request)

    assert (first_status, replay_status) == (200, 200)
    assert replay["item"] == first["item"]
    assert [event["event_type"] for event in store.list_events(conn, work_id)].count("attempt-failed") == 1


def test_worklore_enabled_is_fail_closed_and_reads_fleet_config(tmp_path):
    config = tmp_path / "fleet.toml"
    assert worklore_http.enabled(environ={}, config_path=config) is False
    config.write_text("[fleet.worklore]\nenabled = true\n")
    assert worklore_http.enabled(environ={}, config_path=config) is True
    assert worklore_http.enabled(environ={"BRIGADE_WORKLORE_ENABLED": "0"}, config_path=config) is False
    assert worklore_http.enabled(environ={"BRIGADE_WORKLORE_ENABLED": "1"}, config_path=config) is True


def test_worklore_enabled_uses_brigade_home_config(monkeypatch, tmp_path):
    home = tmp_path / "brigade-home"
    home.mkdir()
    (home / "fleet.toml").write_text("[fleet.worklore]\nenabled = true\n")
    monkeypatch.setenv("BRIGADE_HOME", str(home))
    assert worklore_http.enabled(environ={}) is True


def test_worklore_list_query_validation_and_pagination(tmp_path):
    conn = _http_conn(tmp_path)
    for index in range(3):
        http.handle(conn, _req("POST", "/work/items", admin=True, body={"title": f"Item {index}", "kind": "fleet"}))
    status, body = http.handle(conn, _req("GET", "/work/items?kind=fleet&burn_eligible=false&limit=2", admin=True))
    assert status == 200 and len(body["items"]) == 2 and body["next_cursor"]
    status, body = http.handle(conn, _req("GET", "/work/items?unknown=x", admin=True))
    assert status == 400 and body["code"] == "unknown-field"
    status, body = http.handle(conn, _req("GET", "/work/events?limit=0", admin=True))
    assert status == 400 and body["code"] == "field-bound"
    status, body = http.handle(conn, _req("GET", "/work/events?unknown=x", admin=True))
    assert status == 400 and body["code"] == "unknown-field"
    work_id = store.list_items(conn, kind="fleet")["items"][0]["work_id"]
    status, body = http.handle(conn, _req("GET", f"/work/items/{work_id}/events?limit=1", admin=True))
    assert status == 200 and len(body["events"]) == 1
    status, body = http.handle(conn, _req("GET", f"/work/items/{work_id}/events?status=ready", admin=True))
    assert status == 400 and body["code"] == "unknown-field"


def test_worklore_admin_link_routes_call_store_directly(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(
        conn,
        _req("POST", "/work/items", admin=True, body={"title": "Links", "kind": "admin"}),
    )
    work_id = created["item"]["work_id"]
    status, added = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/links",
            admin=True,
            body={"link_type": "url", "external_key": "https://example.invalid/runbook"},
        ),
    )
    assert status == 201
    status, body = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/links",
            admin=True,
            body={"link_type": "fleet-run", "external_key": "node/run"},
        ),
    )
    assert status == 403 and body["code"] == "link-forbidden"
    status, body = http.handle(
        conn,
        _req("DELETE", f"/work/items/{work_id}/links/{added['link']['link_id']}", admin=True),
    )
    assert status == 200 and body == {"ok": True}


def test_link_delete_honors_if_match_and_keeps_the_link_on_conflict(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(conn, _req("POST", "/work/items", admin=True, body={"title": "Links", "kind": "admin"}))
    work_id = created["item"]["work_id"]
    _, added = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/links",
            admin=True,
            body={"link_type": "url", "external_key": "https://example.invalid/runbook"},
        ),
    )
    http.handle(
        conn,
        _req(
            "PATCH",
            f"/work/items/{work_id}",
            admin=True,
            body={"priority": "high"},
            headers={"If-Match": "1"},
        ),
    )

    status, body = http.handle(
        conn,
        _req(
            "DELETE",
            f"/work/items/{work_id}/links/{added['link']['link_id']}",
            admin=True,
            headers={"If-Match": "1"},
        ),
    )

    assert (status, body["code"]) == (409, "version-conflict")
    assert store.list_links(conn, work_id)[0]["link_id"] == added["link"]["link_id"]


def test_worklore_routes_are_absent_when_disabled(tmp_path):
    with _hub(tmp_path) as hub:
        status, body = _request(hub, "GET", "/work/items", token=ADMIN_TOKEN)
        assert status == 404
        assert body["error"] == "not found"


def test_worklore_native_create_to_burn_on_enabled_hub(tmp_path, monkeypatch):
    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    with _hub(tmp_path) as hub:
        status, created = _request(
            hub, "POST", "/work/items", token=ADMIN_TOKEN, body={"title": "NAS restic", "kind": "fleet"}
        )
        assert status == 201
        work_id = created["item"]["work_id"]
        _request(
            hub,
            "PATCH",
            f"/work/items/{work_id}",
            token=ADMIN_TOKEN,
            body={
                "acceptance": ["restic snapshots --latest 1 succeeds"],
                "burn_eligible": True,
                "execution_mode": "agent",
            },
            extra_headers={"If-Match": "1"},
        )
        _request(
            hub,
            "POST",
            f"/work/items/{work_id}/transitions",
            token=ADMIN_TOKEN,
            body={"to_status": "ready"},
            extra_headers={"If-Match": "2"},
        )
        status, queue = _request(hub, "GET", "/work/queue/burn", token=ADMIN_TOKEN)
        assert status == 200
        assert queue["items"][0]["work_id"] == work_id


def test_admin_worklore_patch_succeeds_without_allow_admin_writes(tmp_path, monkeypatch):
    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    with _hub(tmp_path) as hub:
        _, created = _request(
            hub, "POST", "/work/items", token=ADMIN_TOKEN, body={"title": "Admin write", "kind": "admin"}
        )
        status, patched = _request(
            hub,
            "PATCH",
            f"/work/items/{created['item']['work_id']}",
            token=ADMIN_TOKEN,
            body={"priority": "high"},
            extra_headers={"If-Match": "1"},
        )
        assert status == 200
        assert patched["item"]["priority"] == "high"


def test_existing_claim_and_dashboard_routes_stay_unchanged(tmp_path):
    with _hub(tmp_path) as hub:
        assert _request(hub, "GET", "/claims", token=ADMIN_TOKEN)[0] == 200
        assert _request(hub, "GET", "/health")[0] == 200


def test_operator_nodes_reads_toml_and_bounded_env(tmp_path):
    config = tmp_path / "fleet.toml"
    assert worklore_http.operator_nodes(environ={}, config_path=config) == ()
    config.write_text('[fleet.worklore]\noperator_nodes = ["alpha", "unknown", "bad id", "alpha", "beta"]\n')
    assert worklore_http.operator_nodes(environ={}, config_path=config) == ("alpha", "beta")
    config.write_text('[fleet.worklore]\noperator_nodes = "alpha"\n')
    assert worklore_http.operator_nodes(environ={}, config_path=config) == ()
    env = {"BRIGADE_WORKLORE_OPERATOR_NODES": "gamma, unknown, n1"}
    config.write_text('[fleet.worklore]\noperator_nodes = ["alpha"]\n')
    assert worklore_http.operator_nodes(environ=env, config_path=config) == ("gamma", "n1")
    assert worklore_http.operator_nodes(environ={"BRIGADE_WORKLORE_OPERATOR_NODES": ""}, config_path=config) == ()
    too_long = "a" * 129
    env = {"BRIGADE_WORKLORE_OPERATOR_NODES": f"alpha,{too_long},beta"}
    assert worklore_http.operator_nodes(environ=env, config_path=config) == ("alpha", "beta")
    many = ",".join(f"n{index}" for index in range(40))
    nodes = worklore_http.operator_nodes(environ={"BRIGADE_WORKLORE_OPERATOR_NODES": many}, config_path=config)
    assert len(nodes) == 32
    assert nodes[0] == "n0" and nodes[-1] == "n31"


def test_operator_authorization_is_snapshotted_once_per_request(tmp_path, monkeypatch):
    conn = _http_conn(tmp_path)
    decisions = []

    def rotating_operator_nodes():
        decisions.append("read")
        return ("ops-node",) if len(decisions) == 1 else ()

    monkeypatch.setattr(http, "operator_nodes", rotating_operator_nodes)
    status, created = http.handle(
        conn,
        _req("POST", "/work/items", node="ops-node", body={"title": "Native", "kind": "fleet"}),
    )

    assert status == 201
    assert decisions == ["read"]
    assert store.list_events(conn, created["item"]["work_id"])[0]["actor_type"] == "operator"


def test_direct_request_can_supply_a_resolved_non_operator_snapshot(tmp_path, monkeypatch):
    conn = _http_conn(tmp_path)
    decisions = []
    monkeypatch.setattr(http, "operator_nodes", lambda: decisions.append("read") or ("ops-node",))

    status, body = http.handle(
        conn,
        _req(
            "POST",
            "/work/items",
            node="node-a",
            operator_authorization_resolved=True,
            body={"title": "No config read", "kind": "fleet"},
        ),
    )

    assert (status, body["code"]) == (403, "forbidden")
    assert decisions == []


def test_fleet_hub_reads_operator_configuration_once_for_a_non_operator_node(tmp_path, monkeypatch):
    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    decisions = []
    monkeypatch.setattr(worklore_http, "operator_nodes", lambda: decisions.append("read") or ())

    with _hub(tmp_path) as hub:
        conn = fleet_hub.open_db(hub[2])
        try:
            _node, node_token = fleet_hub.add_node(conn, "node-a", "node-a")
        finally:
            conn.close()
        status, _body = _request(hub, "GET", "/work/items", token=node_token)

    assert status == 200
    assert decisions == ["read"]


def test_operator_node_can_create_patch_transition_reset_and_link(tmp_path):
    conn = _http_conn(tmp_path)
    status, created = http.handle(
        conn,
        _req(
            "POST",
            "/work/items",
            node="ops-node",
            operator=True,
            body={"title": "Native", "kind": "fleet"},
            headers={"Idempotency-Key": "create-1"},
        ),
    )
    assert status == 201
    work_id = created["item"]["work_id"]
    events = store.list_events(conn, work_id)
    assert [event["event_type"] for event in events] == ["created"]
    assert events[0]["actor_type"] == "operator"
    assert events[0]["actor_id"] == "ops-node"
    assert events[0]["node_id"] == "ops-node"
    status, patched = http.handle(
        conn,
        _req(
            "PATCH",
            f"/work/items/{work_id}",
            node="ops-node",
            operator=True,
            body={"priority": "high"},
            headers={"If-Match": "1"},
        ),
    )
    assert status == 200 and patched["item"]["priority"] == "high"
    assert store.list_events(conn, work_id)[-1]["actor_type"] == "operator"
    status, moved = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/transitions",
            node="ops-node",
            operator=True,
            body={"to_status": "defining"},
            headers={"If-Match": "2"},
        ),
    )
    assert status == 200 and moved["item"]["status"] == "defining"
    status, reset = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/attempts",
            node="ops-node",
            operator=True,
            body={"action": "reset"},
            headers={"If-Match": "3"},
        ),
    )
    assert status == 200 and reset["item"]["attempt_count"] == 0
    reset_event = store.list_events(conn, work_id)[-1]
    assert reset_event["event_type"] == "attempt-reset"
    assert reset_event["actor_type"] == "operator"
    assert reset_event["node_id"] == "ops-node"
    status, added = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/links",
            node="ops-node",
            operator=True,
            body={"link_type": "url", "external_key": "https://example.invalid/runbook"},
        ),
    )
    assert status == 201
    status, body = http.handle(
        conn,
        _req(
            "DELETE",
            f"/work/items/{work_id}/links/{added['link']['link_id']}",
            node="ops-node",
            operator=True,
        ),
    )
    assert status == 200 and body == {"ok": True}


def test_ordinary_node_keeps_read_but_cannot_mutate_or_import(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(
        conn,
        _req("POST", "/work/items", admin=True, body={"title": "Native", "kind": "fleet"}),
    )
    work_id = created["item"]["work_id"]
    status, body = http.handle(conn, _req("GET", f"/work/items/{work_id}", node="node-a"))
    assert status == 200
    status, body = http.handle(
        conn,
        _req("POST", "/work/items", node="node-a", body={"title": "Nope", "kind": "fleet"}),
    )
    assert status == 403 and body["code"] == "forbidden"
    status, body = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/attempts",
            node="node-a",
            body={"action": "reset"},
            headers={"If-Match": "1"},
        ),
    )
    assert status == 403 and body["code"] == "forbidden"
    import_body = {
        "adapter_id": "github:escoffier-labs",
        "source_type": "github",
        "idempotency_key": "imp-1",
        "observations": [
            {
                "external_key": "escoffier-labs/brigade#1",
                "link_type": "github",
                "title": "Imported",
                "source_policy": "eligible",
                "url": "https://github.com/escoffier-labs/brigade/issues/1",
                "external_updated_at": "2026-01-01T00:00:00+00:00",
            }
        ],
    }
    status, body = http.handle(conn, _req("POST", "/work/imports", node="node-a", body=import_body))
    assert status == 403 and body["code"] == "forbidden"
    assert conn.execute("SELECT COUNT(*) FROM work_sync_cursors").fetchone()[0] == 0
    status, imported = http.handle(
        conn,
        _req("POST", "/work/imports", node="ops-node", operator=True, body=import_body),
    )
    assert status == 200 and imported["created"] == 1


def test_native_create_idempotency_replays_and_conflicts(tmp_path):
    conn = _http_conn(tmp_path)
    body = {"title": "Retry me", "kind": "fleet"}
    first_status, first = http.handle(
        conn,
        _req(
            "POST",
            "/work/items",
            node="ops-node",
            operator=True,
            body=body,
            headers={"Idempotency-Key": "native-1"},
        ),
    )
    assert first_status == 201
    work_id = first["item"]["work_id"]
    second_status, second = http.handle(
        conn,
        _req(
            "POST",
            "/work/items",
            node="ops-node",
            operator=True,
            body=body,
            headers={"Idempotency-Key": "native-1"},
        ),
    )
    assert second_status == 201
    assert second["item"]["work_id"] == work_id
    assert [event["event_type"] for event in store.list_events(conn, work_id)] == ["created"]
    conflict_status, conflict = http.handle(
        conn,
        _req(
            "POST",
            "/work/items",
            node="ops-node",
            operator=True,
            body={"title": "Different", "kind": "fleet"},
            headers={"Idempotency-Key": "native-1"},
        ),
    )
    assert conflict_status == 409 and conflict["code"] == "import-conflict"
    other_status, other = http.handle(
        conn,
        _req(
            "POST",
            "/work/items",
            admin=True,
            body=body,
            headers={"Idempotency-Key": "native-1"},
        ),
    )
    assert other_status == 201
    assert other["item"]["work_id"] != work_id


def test_hub_marks_configured_operator_node_only(tmp_path, monkeypatch):
    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    monkeypatch.setenv("BRIGADE_WORKLORE_OPERATOR_NODES", "ops-node")
    with _hub(tmp_path) as hub:
        db = fleet_hub.open_db(hub[2])
        try:
            _, operator_token = fleet_hub.add_node(db, "ops-node")
            _, worker_token = fleet_hub.add_node(db, "worker-node")
        finally:
            db.close()
        status, created = _request(
            hub,
            "POST",
            "/work/items",
            token=operator_token,
            body={"title": "From node", "kind": "fleet"},
            extra_headers={"Idempotency-Key": "hub-create-1"},
        )
        assert status == 201
        work_id = created["item"]["work_id"]
        status, shown = _request(hub, "GET", f"/work/items/{work_id}", token=operator_token)
        assert status == 200
        created_event = shown["recent_events"][0]
        assert created_event["actor_type"] == "operator"
        assert created_event["actor_id"] == "ops-node"
        assert created_event["node_id"] == "ops-node"
        status, refused = _request(
            hub,
            "POST",
            "/work/items",
            token=worker_token,
            body={"title": "From worker", "kind": "fleet"},
        )
        assert status == 403 and refused["code"] == "forbidden"
        status, listed = _request(hub, "GET", "/work/items", token=worker_token)
        assert status == 200 and listed["items"][0]["work_id"] == work_id
        status, admin_created = _request(
            hub, "POST", "/work/items", token=ADMIN_TOKEN, body={"title": "Admin still works", "kind": "admin"}
        )
        assert status == 201


def test_worklore_open_db_error_does_not_leak_sqlite_text(tmp_path, monkeypatch):
    marker = "SECRET_MARKER_/tmp/fake-worklore.db"

    def _boom(*_args, **_kwargs):
        raise sqlite3.OperationalError(f"unable to open database file: {marker}")

    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    monkeypatch.setattr(fleet_hub_http, "open_db", _boom)
    with _hub(tmp_path) as hub:
        status, body = _request(hub, "GET", "/work/items", token=ADMIN_TOKEN)
    assert status == 500
    assert body["error"] == "hub database error"
    assert marker not in str(body)


def test_sqlite_failure_maps_to_a_stable_internal_error(tmp_path, monkeypatch):
    conn = _http_conn(tmp_path)

    def _boom(*_args, **_kwargs):
        raise sqlite3.OperationalError("no such column: /tmp/secret-worklore.db")

    monkeypatch.setattr(store, "list_items", _boom)
    status, body = http.handle(conn, _req("GET", "/work/items", admin=True))
    assert status == 500
    assert body == {"error": "internal error", "code": "internal-error"}
    assert "secret-worklore" not in str(body)
    assert http._STATUS_BY_CODE["internal-error"] == 500


def test_item_detail_uses_the_documented_recent_events_key(tmp_path):
    conn = _http_conn(tmp_path)
    status, created = http.handle(
        conn, _req("POST", "/work/items", admin=True, body={"title": "Detail", "kind": "fleet"})
    )
    assert status == 201
    work_id = created["item"]["work_id"]
    status, body = http.handle(conn, _req("GET", f"/work/items/{work_id}", admin=True))
    assert status == 200
    assert set(body) == {"item", "links", "links_next_cursor", "recent_events"}
    assert [event["event_type"] for event in body["recent_events"]] == ["created"]
    assert body["links"] == [] and body["links_next_cursor"] is None


def test_execution_link_returns_201_and_passes_admin_authority(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(conn, _req("POST", "/work/items", admin=True, body={"title": "Run", "kind": "fleet"}))
    work_id = created["item"]["work_id"]
    conn.execute(
        "INSERT INTO events (node_id, run_id, sequence, digest, state, ts, received_at) "
        "VALUES ('node-a', 'run-1', 1, 'd', 'run.created', 't', 't')"
    )
    conn.commit()
    status, body = http.handle(
        conn,
        _req("POST", f"/work/items/{work_id}/execution", admin=True, body={"node_id": "node-a", "run_id": "run-1"}),
    )
    assert status == 201 and body["link"]["link_type"] == "fleet-run"
    assert store.list_events(conn, work_id)[-1]["actor_type"] == "operator"


def test_node_cannot_link_another_nodes_run_through_the_route(tmp_path):
    conn = _http_conn(tmp_path)
    _, created = http.handle(conn, _req("POST", "/work/items", admin=True, body={"title": "Run", "kind": "fleet"}))
    work_id = created["item"]["work_id"]
    conn.execute(
        "INSERT INTO events (node_id, run_id, sequence, digest, state, ts, received_at) "
        "VALUES ('node-a', 'run-1', 1, 'd', 'run.created', 't', 't')"
    )
    conn.commit()
    status, body = http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/execution",
            node="node-b",
            body={"node_id": "node-a", "run_id": "run-1"},
        ),
    )
    assert status == 403 and body["code"] == "execution-mismatch"


def test_operator_can_unlink_a_retired_source_link_but_not_an_eligible_one(tmp_path):
    conn = _http_conn(tmp_path)
    observation = {
        "external_key": "escoffier-labs/brigade#31",
        "link_type": "github",
        "title": "Retire me",
        "source_policy": "eligible",
        "external_updated_at": "2026-01-01T00:00:00+00:00",
    }
    status, imported = http.handle(
        conn,
        _req(
            "POST",
            "/work/imports",
            node="ops-node",
            operator=True,
            body={
                "adapter_id": "github:escoffier-labs",
                "source_type": "github",
                "idempotency_key": "http-1",
                "observations": [observation],
            },
        ),
    )
    assert status == 200
    work_id = imported["items"][0]["work_id"]
    link_id = store.list_links(conn, work_id)[0]["link_id"]
    status, refused = http.handle(conn, _req("DELETE", f"/work/items/{work_id}/links/{link_id}", admin=True))
    assert status == 403 and refused["code"] == "link-forbidden"
    http.handle(
        conn,
        _req(
            "POST",
            "/work/imports",
            node="ops-node",
            operator=True,
            body={
                "adapter_id": "github:escoffier-labs",
                "source_type": "github",
                "idempotency_key": "http-2",
                "observations": [
                    {
                        **observation,
                        "source_policy": "closed",
                        "external_updated_at": "2026-01-02T00:00:00+00:00",
                    }
                ],
            },
        ),
    )
    status, body = http.handle(
        conn, _req("DELETE", f"/work/items/{work_id}/links/{link_id}", node="ops-node", operator=True)
    )
    assert status == 200 and body == {"ok": True}
    assert store.list_links(conn, work_id) == []
    assert store.list_items(conn, source="native")["items"][0]["work_id"] == work_id


# --- numeric field bounds (Daybreak finding 6) -------------------------------

_WIDE = "9" * 5000


def _seeded_item(conn) -> str:
    status, created = http.handle(
        conn,
        _req("POST", "/work/items", admin=True, body={"title": "Native", "kind": "fleet"}),
    )
    assert status == 201
    return created["item"]["work_id"]


def _cursor(kind: str, values: dict[str, str]) -> str:
    payload = json.dumps({"kind": kind, "values": values}, sort_keys=True, separators=(",", ":"))
    return urlsafe_b64encode(payload.encode("utf-8")).decode("ascii").rstrip("=")


def test_oversized_limit_is_a_field_bound_refusal(tmp_path):
    conn = _http_conn(tmp_path)
    work_id = _seeded_item(conn)
    for path in ("/work/items", "/work/events", f"/work/items/{work_id}/events"):
        status, body = http.handle(conn, _req("GET", f"{path}?limit={_WIDE}", admin=True))
        assert (status, body["code"]) == (400, "field-bound"), path
        assert "1 to 100" in body["error"]


def test_ordinary_limits_still_reach_the_store(tmp_path):
    conn = _http_conn(tmp_path)
    _seeded_item(conn)
    status, body = http.handle(conn, _req("GET", "/work/items?limit=1", admin=True))
    assert status == 200 and len(body["items"]) == 1
    status, body = http.handle(conn, _req("GET", "/work/items?limit=0", admin=True))
    assert (status, body["code"]) == (400, "field-bound")
    status, body = http.handle(conn, _req("GET", "/work/items?limit=abc", admin=True))
    assert (status, body["code"]) == (400, "field-bound")


def test_oversized_cursor_is_refused_before_it_is_decoded(tmp_path):
    conn = _http_conn(tmp_path)
    work_id = _seeded_item(conn)
    cases = [
        ("/work/items", _cursor("items", {"created_at": "2026-01-01T00:00:00Z", "work_id": "wl-" + _WIDE})),
        ("/work/events", _cursor("events", {"occurred_at": "2026-01-01T00:00:00Z", "seq": _WIDE})),
        (f"/work/items/{work_id}/events", _cursor("item-events", {"seq": _WIDE})),
    ]
    for path, cursor in cases:
        status, body = http.handle(conn, _req("GET", f"{path}?cursor={cursor}", admin=True))
        assert (status, body["code"]) == (400, "field-bound"), path
        assert body["error"] == "cursor is invalid"


def test_a_cursor_sequence_wider_than_sqlite_is_a_field_bound_refusal(tmp_path):
    """A short cursor can still carry an integer SQLite cannot bind; the overflow
    becomes the ordinary refusal instead of a traceback."""
    conn = _http_conn(tmp_path)
    work_id = _seeded_item(conn)
    cases = [
        ("/work/events", _cursor("events", {"occurred_at": "2026-01-01T00:00:00Z", "seq": "9" * 40})),
        (f"/work/items/{work_id}/events", _cursor("item-events", {"seq": "9" * 40})),
    ]
    for path, cursor in cases:
        status, body = http.handle(conn, _req("GET", f"{path}?cursor={cursor}", admin=True))
        assert (status, body["code"]) == (400, "field-bound"), path
        assert body["error"] == "request field is out of bounds"


def test_paging_cursors_still_round_trip(tmp_path):
    conn = _http_conn(tmp_path)
    _seeded_item(conn)
    _seeded_item(conn)
    status, first = http.handle(conn, _req("GET", "/work/items?limit=1", admin=True))
    assert status == 200 and first["next_cursor"]
    status, second = http.handle(conn, _req("GET", f"/work/items?limit=1&cursor={first['next_cursor']}", admin=True))
    assert status == 200 and len(second["items"]) == 1
    assert second["items"][0]["work_id"] != first["items"][0]["work_id"]


def test_oversized_if_match_is_refused_without_a_traceback(tmp_path):
    conn = _http_conn(tmp_path)
    work_id = _seeded_item(conn)
    routes = [
        ("PATCH", f"/work/items/{work_id}", {"priority": "high"}),
        ("POST", f"/work/items/{work_id}/transitions", {"to_status": "ready"}),
        ("POST", f"/work/items/{work_id}/attempts", {"action": "start"}),
    ]
    for method, path, body in routes:
        status, payload = http.handle(conn, _req(method, path, admin=True, body=body, headers={"If-Match": _WIDE}))
        assert (status, payload["code"]) == (400, "if-match-required"), path


def test_ordinary_if_match_values_still_work(tmp_path):
    conn = _http_conn(tmp_path)
    work_id = _seeded_item(conn)
    status, body = http.handle(
        conn,
        _req("PATCH", f"/work/items/{work_id}", admin=True, body={"priority": "high"}, headers={"If-Match": "1"}),
    )
    assert status == 200 and body["item"]["priority"] == "high"
    status, body = http.handle(
        conn,
        _req(
            "PATCH",
            f"/work/items/{work_id}",
            admin=True,
            body={"priority": "low"},
            headers={"If-Match": "9999999999"},
        ),
    )
    assert (status, body["code"]) == (409, "version-conflict")


# --- import authz and private data (Daybreak findings 2 and 3) ---------------


def _import_body(**overrides):
    body = {
        "adapter_id": "github:escoffier-labs",
        "source_type": "github",
        "idempotency_key": "imp-x",
        "observations": [
            {
                "external_key": "escoffier-labs/brigade#41",
                "link_type": "github",
                "title": "Imported",
                "source_policy": "eligible",
                "url": "https://github.com/escoffier-labs/brigade/issues/41",
                # The hub refuses to project an observation whose source reports no
                # revision, so the ordinary import body carries one.
                "external_updated_at": "2026-01-01T00:00:00+00:00",
            }
        ],
    }
    body.update(overrides)
    return body


def test_direct_github_404_through_hub_marks_the_link_stale_and_excludes_it_from_burn(tmp_path, monkeypatch):
    conn = _http_conn(tmp_path)
    status, imported = http.handle(conn, _req("POST", "/work/imports", admin=True, body=_import_body()))
    assert status == 200 and imported["created"] == 1
    work_id = imported["items"][0]["work_id"]
    http.handle(
        conn,
        _req(
            "PATCH",
            f"/work/items/{work_id}",
            admin=True,
            body={"acceptance": ["done"], "burn_eligible": True, "execution_mode": "agent"},
            headers={"If-Match": "1"},
        ),
    )
    http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/transitions",
            admin=True,
            body={"to_status": "ready"},
            headers={"If-Match": "2"},
        ),
    )

    def fake_run(argv, **kwargs):
        if "search" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="[]", stderr="")
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="HTTP 404")

    monkeypatch.setattr(github_sync.shutil, "which", lambda _name: None)
    monkeypatch.setattr(github_sync.subprocess, "run", fake_run)
    tombstone = github_sync.discover_and_reconcile(
        [{"name": "escoffier-labs", "visibility": "public"}],
        label="burn-queue",
        state="all",
        existing_items=store.list_items(conn, source="github")["items"],
    )
    status, reconciled = http.handle(
        conn,
        _req(
            "POST",
            "/work/imports",
            admin=True,
            body=_import_body(idempotency_key="direct-404", observations=tombstone),
        ),
    )
    assert status == 200 and (reconciled["updated"], reconciled["refused"]) == (1, 0)
    assert store.list_links(conn, work_id)[0]["stale_at"] is not None
    queue = store.burn_queue(conn)
    assert queue["items"] == []
    assert queue["exclusions"]["source-policy"] == 1


def test_imports_need_a_configured_operator_node(tmp_path):
    conn = _http_conn(tmp_path)
    status, body = http.handle(conn, _req("POST", "/work/imports", node="node-a", body=_import_body()))
    assert status == 403 and body["code"] == "forbidden"
    assert conn.execute("SELECT COUNT(*) FROM work_items").fetchone()[0] == 0
    status, admin_import = http.handle(conn, _req("POST", "/work/imports", admin=True, body=_import_body()))
    assert status == 200 and admin_import["created"] == 1


def test_an_ordinary_node_cannot_squat_an_adapter_namespace_over_http(tmp_path):
    conn = _http_conn(tmp_path)
    status, body = http.handle(
        conn,
        _req("POST", "/work/imports", node="node-squatter", body=_import_body(observations=[])),
    )
    assert status == 403 and body["code"] == "forbidden"
    status, empty = http.handle(
        conn,
        _req(
            "POST",
            "/work/imports",
            node="ops-squatter",
            operator=True,
            body=_import_body(observations=[], idempotency_key="empty-1"),
        ),
    )
    assert status == 200 and empty == {
        "created": 0,
        "updated": 0,
        "unchanged": 0,
        "refused": 0,
        "refused_details": [],
        "items": [],
    }
    assert conn.execute("SELECT COUNT(*) FROM work_sync_cursors").fetchone()[0] == 0
    status, imported = http.handle(
        conn,
        _req("POST", "/work/imports", node="ops-node", operator=True, body=_import_body()),
    )
    assert status == 200 and imported["created"] == 1
    assert conn.execute("SELECT owner_node FROM work_sync_cursors").fetchone()[0] == "ops-node"


def test_adapter_prefix_and_private_data_are_bad_requests(tmp_path):
    conn = _http_conn(tmp_path)
    status, body = http.handle(
        conn,
        _req(
            "POST",
            "/work/imports",
            node="ops-node",
            operator=True,
            body=_import_body(adapter_id="brigade:escoffier-labs"),
        ),
    )
    assert status == 400 and body["code"] == "field-bound"
    leaky = dict(_import_body()["observations"][0], title="see /home/operator/notes")
    status, body = http.handle(
        conn,
        _req(
            "POST",
            "/work/imports",
            node="ops-node",
            operator=True,
            body=_import_body(observations=[leaky]),
        ),
    )
    assert status == 400 and body["code"] == "private-data"
    assert conn.execute("SELECT COUNT(*) FROM work_items").fetchone()[0] == 0


def _ready(conn, title):
    created = http.handle(conn, _req("POST", "/work/items", admin=True, body={"title": title, "kind": "fleet"}))[1]
    work_id = created["item"]["work_id"]
    http.handle(
        conn,
        _req(
            "PATCH",
            f"/work/items/{work_id}",
            admin=True,
            body={"acceptance": ["done"], "burn_eligible": True, "execution_mode": "agent"},
            headers={"If-Match": "1"},
        ),
    )
    http.handle(
        conn,
        _req(
            "POST",
            f"/work/items/{work_id}/transitions",
            admin=True,
            body={"to_status": "ready"},
            headers={"If-Match": "2"},
        ),
    )
    return work_id


def test_burn_queue_is_paged_and_rejects_unknown_query_fields(tmp_path):
    conn = _http_conn(tmp_path)
    ready = [_ready(conn, f"Ready {index}") for index in range(3)]
    status, first = http.handle(conn, _req("GET", "/work/queue/burn?limit=2", admin=True))
    assert status == 200
    assert set(first) == {"items", "exclusions", "next_cursor"}
    assert [item["work_id"] for item in first["items"]] == ready[:2]
    assert first["next_cursor"]
    cursor = urlsafe_b64encode(b"x").decode("ascii")
    status, last = http.handle(conn, _req("GET", f"/work/queue/burn?limit=2&cursor={first['next_cursor']}", admin=True))
    assert status == 200
    assert [item["work_id"] for item in last["items"]] == ready[2:]
    assert last["next_cursor"] is None
    status, body = http.handle(conn, _req("GET", "/work/queue/burn?state=ready", admin=True))
    assert status == 400 and body["code"] == "unknown-field"
    status, body = http.handle(conn, _req("GET", "/work/queue/burn?limit=0", admin=True))
    assert status == 400 and body["code"] == "field-bound"
    status, body = http.handle(conn, _req("GET", f"/work/queue/burn?cursor={cursor}", admin=True))
    assert status == 400 and body["code"] == "field-bound"


def test_burn_queue_default_page_is_bounded(tmp_path):
    conn = _http_conn(tmp_path)
    for index in range(store.BURN_PAGE_DEFAULT + 2):
        _ready(conn, f"Ready {index:03d}")
    status, body = http.handle(conn, _req("GET", "/work/queue/burn", admin=True))
    assert status == 200
    assert len(body["items"]) == store.BURN_PAGE_DEFAULT
    assert body["next_cursor"]


def test_item_detail_reads_only_the_recent_events_it_returns(tmp_path):
    conn = _http_conn(tmp_path)
    created = http.handle(conn, _req("POST", "/work/items", admin=True, body={"title": "Chatty", "kind": "fleet"}))[1]
    work_id = created["item"]["work_id"]
    for version in range(1, 25):
        http.handle(
            conn,
            _req(
                "PATCH",
                f"/work/items/{work_id}",
                admin=True,
                body={"scope": f"scope-{version}"},
                headers={"If-Match": str(version)},
            ),
        )
    status, body = http.handle(conn, _req("GET", f"/work/items/{work_id}", admin=True))
    assert status == 200
    assert len(body["recent_events"]) == store.DETAIL_RECENT_EVENTS
    assert body["recent_events"] == store.list_events(conn, work_id)[-store.DETAIL_RECENT_EVENTS :]


def test_native_create_and_patch_reject_private_data_over_http(tmp_path):
    conn = _http_conn(tmp_path)
    status, body = http.handle(
        conn,
        _req(
            "POST",
            "/work/items",
            admin=True,
            body={"title": "Leaky", "kind": "fleet", "description": "see /home/operator/notes"},
        ),
    )
    assert status == 400 and body["code"] == "private-data"
    assert conn.execute("SELECT COUNT(*) FROM work_items").fetchone()[0] == 0
    created = http.handle(conn, _req("POST", "/work/items", admin=True, body={"title": "Clean", "kind": "fleet"}))[1]
    work_id = created["item"]["work_id"]
    status, body = http.handle(
        conn,
        _req(
            "PATCH",
            f"/work/items/{work_id}",
            admin=True,
            body={"acceptance": ["paste " + "ghp_" + "a" * 36]},
            headers={"if-match": "1"},
        ),
    )
    assert status == 400 and body["code"] == "private-data"
    assert http.handle(conn, _req("GET", f"/work/items/{work_id}", admin=True))[1]["item"]["version"] == 1


def test_item_detail_pages_links_and_rejects_unknown_query_keys(tmp_path):
    conn = _http_conn(tmp_path)
    created = http.handle(conn, _req("POST", "/work/items", admin=True, body={"title": "Linked", "kind": "fleet"}))[1]
    work_id = created["item"]["work_id"]
    for number in range(3):
        status, _ = http.handle(
            conn,
            _req(
                "POST",
                f"/work/items/{work_id}/links",
                admin=True,
                body={"link_type": "url", "external_key": f"https://example.com/{number}"},
            ),
        )
        assert status == 201
    seen = []
    cursor = None
    for _ in range(4):
        suffix = "?links_limit=2" + (f"&links_cursor={cursor}" if cursor else "")
        status, body = http.handle(conn, _req("GET", f"/work/items/{work_id}{suffix}", admin=True))
        assert status == 200 and len(body["links"]) <= 2
        seen.extend(link["link_id"] for link in body["links"])
        cursor = body["links_next_cursor"]
        if cursor is None:
            break
    assert cursor is None
    assert seen == [link["link_id"] for link in store.list_links(conn, work_id)]
    status, body = http.handle(conn, _req("GET", f"/work/items/{work_id}?limit=2", admin=True))
    assert status == 400 and body["code"] == "unknown-field"


def test_a_node_may_not_present_the_reserved_admin_node_id(tmp_path):
    conn = _http_conn(tmp_path)
    for request in (
        _req("GET", "/work/items", node="admin"),
        _req("GET", "/work/items", node="admin", operator=True),
        _req(
            "POST",
            "/work/imports",
            node="admin",
            operator=True,
            body={"adapter_id": "github:x", "source_type": "github", "idempotency_key": "k", "observations": []},
        ),
    ):
        status, body = http.handle(conn, request)
        assert (status, body["code"]) == (403, "forbidden")


def test_the_admin_node_id_is_never_a_configured_operator_node(monkeypatch):
    monkeypatch.setenv("BRIGADE_WORKLORE_OPERATOR_NODES", "admin,node-a")
    assert worklore_http.operator_nodes() == ("node-a",)


def _campaign_body(**changes):
    body = {
        "campaign_key": "camp-http",
        "title": "Sweep",
        "description": "Do the sweep.",
        "acceptance": ["Done"],
        "members": [{"repo": "acme/one"}, {"repo": "acme/two"}],
    }
    body.update(changes)
    return body


def test_campaign_routes_create_list_show(tmp_path):
    conn = _http_conn(tmp_path)
    status, created = http.handle(conn, _req("POST", "/work/campaigns", admin=True, body=_campaign_body()))
    assert status == 201 and created["created"] is True and created["added"] == ["acme/one", "acme/two"]
    status, again = http.handle(conn, _req("POST", "/work/campaigns", node="op", operator=True, body=_campaign_body()))
    assert status == 200 and again["created"] is False and again["added"] == []
    status, listing = http.handle(conn, _req("GET", "/work/campaigns?limit=5", node="node-a"))
    assert status == 200 and [c["campaign_key"] for c in listing["campaigns"]] == ["camp-http"]
    status, shown = http.handle(conn, _req("GET", "/work/campaigns/camp-http", node="node-a"))
    assert status == 200 and [m["repo"] for m in shown["members"]] == ["acme/one", "acme/two"]
    assert shown["campaign"]["summary"]["total"] == 2


def test_campaign_create_is_operator_only(tmp_path):
    conn = _http_conn(tmp_path)
    status, body = http.handle(conn, _req("POST", "/work/campaigns", node="node-a", body=_campaign_body()))
    assert status == 403 and body["code"] == "forbidden"
    assert conn.execute("SELECT COUNT(*) FROM work_campaigns").fetchone()[0] == 0


def test_campaign_credential_shaped_key_is_rejected_without_writes_or_echo(tmp_path):
    conn = _http_conn(tmp_path)
    synthetic_key = "ghp_" + "fake" * 5
    status, body = http.handle(
        conn, _req("POST", "/work/campaigns", admin=True, body=_campaign_body(campaign_key=synthetic_key))
    )
    assert status == 400 and body["code"] == "private-data"
    assert synthetic_key not in json.dumps(body)
    for table in ("work_items", "work_events", "work_campaigns", "work_campaign_members"):
        assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
    status, listing = http.handle(conn, _req("GET", "/work/campaigns", node="node-a"))
    assert status == 200 and listing == {"campaigns": []}


def test_campaign_unknown_key_spec_change_and_bad_query(tmp_path):
    conn = _http_conn(tmp_path)
    status, body = http.handle(conn, _req("GET", "/work/campaigns/nope", node="node-a"))
    assert status == 404 and body["code"] == "not-found"
    http.handle(conn, _req("POST", "/work/campaigns", admin=True, body=_campaign_body()))
    status, body = http.handle(
        conn, _req("POST", "/work/campaigns", admin=True, body=_campaign_body(description="Changed"))
    )
    assert status == 409 and body["code"] == "campaign-spec-changed"
    status, body = http.handle(conn, _req("GET", "/work/campaigns?bogus=1", node="node-a"))
    assert status == 400 and body["code"] == "unknown-field"
    status, body = http.handle(conn, _req("GET", "/work/campaigns?limit=999", node="node-a"))
    assert status == 400 and body["code"] == "field-bound"
    status, body = http.handle(conn, _req("POST", "/work/campaigns", admin=True, body=_campaign_body(extra=1)))
    assert status == 400 and body["code"] == "unknown-field"


def test_campaign_key_with_colon_round_trips_through_the_client_path(tmp_path):
    conn = _http_conn(tmp_path)
    key = "release:0.28"
    status, _ = http.handle(conn, _req("POST", "/work/campaigns", admin=True, body=_campaign_body(campaign_key=key)))
    assert status == 201
    path = "/work/campaigns/" + quote(key, safe="")
    assert "%3A" in path
    status, shown = http.handle(conn, _req("GET", path, node="node-a"))
    assert status == 200 and shown["campaign"]["campaign_key"] == key
    for bad in ("bad%20key", "a%2Fb", "latest"):
        status, body = http.handle(conn, _req("GET", "/work/campaigns/" + bad, node="node-a"))
        assert status == 404 and body["code"] == "not-found"


def test_campaign_list_limit_message_states_the_route_range(tmp_path):
    conn = _http_conn(tmp_path)
    for limit in ("51", "9" * 40):
        status, body = http.handle(conn, _req("GET", f"/work/campaigns?limit={limit}", node="node-a"))
        assert status == 400 and "1 to 50" in body["error"]


def test_dependency_edges_wire_contract(tmp_path, monkeypatch):
    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    with _hub(tmp_path) as hub:

        def request(method, path, *, body=None, version=None, token=ADMIN_TOKEN):
            headers = {"If-Match": str(version)} if version is not None else None
            return _request(hub, method, path, token=token, body=body, extra_headers=headers)

        queue = "/work/queue/ready"
        assert request("GET", queue, token=None)[0] == 401
        assert request("GET", queue) == (200, {"items": [], "ready_count": 0, "truncated": False})
        for limit in ("0", "101", "invalid"):
            status, invalid = request("GET", f"{queue}?limit={limit}")
            assert (status, invalid["code"]) == (400, "field-bound")
        with fleet_hub.open_db(hub[2]) as conn:
            assert conn.execute("SELECT 1 FROM sqlite_schema WHERE name = 'work_edges'").fetchone() is None

        ids = []
        for title in ("Blocker", "Parent", "Child"):
            status, created = request(
                "POST",
                "/work/items",
                body={"title": title, "kind": "other", "acceptance": ["Evidence recorded"]},
            )
            assert status == 201
            work_id = created["item"]["work_id"]
            assert (
                request("POST", f"/work/items/{work_id}/transitions", body={"to_status": "ready"}, version=1)[0] == 200
            )
            ids.append(work_id)
        blocker, parent, child = ids
        status, page = request("GET", f"{queue}?limit=1")
        assert status == 200
        assert page["ready_count"] == 1 and page["truncated"] is True
        assert [item["work_id"] for item in page["items"]] == [blocker]

        direct = {"source": blocker, "target": parent, "type": "blocks"}
        status, created = request("POST", "/work/edges", body=direct)
        assert status == 201 and created["created"]
        assert request("POST", "/work/edges", body=direct) == (200, {**created, "created": False})
        status, reversed_edge = request(
            "POST", "/work/edges", body={"source": parent, "target": blocker, "type": "blocks"}
        )
        assert (status, reversed_edge["code"]) == (409, "dependency-cycle")
        assert (
            request("POST", "/work/edges", body={"source": parent, "target": child, "type": "parent-child"})[0] == 201
        )
        status, transitive = request("POST", "/work/edges", body={"source": child, "target": blocker, "type": "blocks"})
        assert (status, transitive["code"]) == (409, "dependency-cycle")

        status, blocked = request("POST", f"/work/items/{child}/transitions", body={"to_status": "claimed"}, version=2)
        assert (status, blocked["code"]) == (409, "open-blockers")
        assert [item["work_id"] for item in request("GET", queue)[1]["items"]] == [blocker]

        assert request("POST", f"/work/items/{blocker}/completions", body={}, version=2)[0] == 200
        assert [item["work_id"] for item in request("GET", queue)[1]["items"]] == [child]
        assert request("DELETE", f"/work/edges/{created['edge']['id']}")[0] == 200


def test_candidate_surfaces_follow_hub_dependency_and_ownership(tmp_path, monkeypatch):
    from brigade.fleet_mcp import FleetMcp

    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    with _hub(tmp_path) as hub:
        nodes = ("node-a", "node-b")
        with closing(fleet_hub.open_db(hub[2])) as conn:
            tokens = {node: fleet_hub.add_node(conn, node, node)[1] for node in nodes}

        for node in nodes:
            workspace = tmp_path / node
            subprocess.run(["git", "init", "-q", "-b", "main", str(workspace)], check=True)
            (workspace / "brigade-home").mkdir()

        def clients(node):
            workspace = tmp_path / node
            settings = {
                "HOME": str(workspace),
                "BRIGADE_HOME": str(workspace / "brigade-home"),
                "BRIGADE_FLEET_HUB_URL": f"http://{hub[0]}:{hub[1]}",
                "BRIGADE_FLEET_NODE_TOKEN": tokens[node],
            }
            results = {}
            for command in ("ready", "burn", "next"):
                result = subprocess.run(
                    [sys.executable, "-m", "brigade", "fleet", "work", command, "--json"],
                    cwd=workspace,
                    env={**os.environ, **settings},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                payload = json.loads(result.stdout)
                assert "error" not in payload, payload
                assert result.returncode == int(command == "next" and payload["work_id"] is None)
                results[command] = payload
            with monkeypatch.context() as context:
                context.chdir(workspace)
                for key, value in settings.items():
                    context.setenv(key, value)
                results["mcp"], is_error = FleetMcp().call("fleet_work_ready", {})
                assert not is_error, results["mcp"]
            return results

        def put_ready(**fields):
            status, payload = _request(
                hub, "POST", "/work/items", token=ADMIN_TOKEN, body={"kind": "other", "acceptance": ["Done"], **fields}
            )
            assert status == 201, payload
            work_id = payload["item"]["work_id"]
            assert (
                _request(
                    hub,
                    "POST",
                    f"/work/items/{work_id}/transitions",
                    token=ADMIN_TOKEN,
                    body={"to_status": "ready"},
                    extra_headers={"If-Match": "1"},
                )[0]
                == 200
            )
            return work_id

        blocker = put_ready(title="Prerequisite")
        parent = put_ready(title="Parent")
        direct = put_ready(title="Direct dependent", burn_eligible=True, execution_mode="agent", burn_rank=2)
        status, created = _request(
            hub,
            "POST",
            "/work/campaigns",
            token=ADMIN_TOKEN,
            body=_campaign_body(
                members=[{"repo": "acme/one"}],
                offer={
                    "allowed_nodes": list(nodes),
                    "per_node_concurrency": 1,
                    "attempt_budget": {"cap": 2, "source_ref": "fixture-budget"},
                    "authorization_ref": "fixture-grant",
                    "exclusions": [],
                    "lease_seconds": 60,
                },
            ),
        )
        assert status == 201, created
        with closing(fleet_hub.open_db(hub[2])) as conn:
            from brigade.worklore_campaigns import show_campaign

            member = show_campaign(conn, "camp-http")["members"][0]["work_id"]
            store.patch_item(
                conn, member, {"burn_eligible": True, "burn_rank": 1}, expected_version=1, actor_id="admin"
            )
            store.transition(conn, member, to_status="ready", expected_version=2, actor_id="admin")
        for source, target, kind in (
            (blocker, direct, "blocks"),
            (blocker, parent, "blocks"),
            (parent, member, "parent-child"),
        ):
            assert (
                _request(
                    hub,
                    "POST",
                    "/work/edges",
                    token=ADMIN_TOKEN,
                    body={"source": source, "target": target, "type": kind},
                )[0]
                == 201
            )

        def take(node, stage):
            nonce = urlsafe_b64encode((node[-1] * 32).encode()).decode().rstrip("=")
            return _request(
                hub,
                "POST",
                f"/work/items/{member}/ownership",
                token=tokens[node],
                body={"action": "take", "generation": 0},
                extra_headers={"If-Match": "0", "Idempotency-Key": f"{stage}-{node}", "X-Worklore-Holder": nonce},
            )

        def durable_state():
            with closing(fleet_hub.open_db(hub[2])) as conn:
                return tuple(
                    [tuple(row) for row in conn.execute(query)]
                    for query in ("SELECT * FROM work_items ORDER BY work_id", "SELECT * FROM work_events ORDER BY seq")
                )

        blocked = clients(nodes[0])
        before = durable_state()
        rejected = [take(node, "blocked") for node in nodes]
        assert [(status, payload["code"]) for status, payload in rejected] == [(409, "open-blockers")] * 2
        assert durable_state() == before
        assert (
            _request(
                hub,
                "POST",
                f"/work/items/{blocker}/completions",
                token=ADMIN_TOKEN,
                body={},
                extra_headers={"If-Match": "2"},
            )[0]
            == 200
        )

        def ids(payload):
            return {item["work_id"] for item in payload["items"]}

        for node in nodes:
            saw = clients(node)
            assert all({member, direct} <= ids(saw[command]) for command in ("ready", "mcp", "burn"))
            assert saw["next"]["work_id"] == member  # Both snapshots can become stale before take.

        start = Barrier(2)

        def compete(node):
            start.wait(timeout=5)
            return node, take(node, "race")

        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = dict(executor.map(compete, nodes))
        assert sorted(status for status, _ in outcomes.values()) == [200, 409]
        winner = next(node for node, (status, _) in outcomes.items() if status == 200)
        loser = next(node for node in nodes if node != winner)
        assert outcomes[loser][1]["code"] == "version-conflict"
        owner = outcomes[winner][1]["ownership"]
        assert (owner["owner_node"], owner["generation"]) == (winner, 1)
        held = clients(loser)

        with closing(fleet_hub.open_db(hub[2])) as conn:
            fleet_hub.revoke_node(conn, winner)
        assert take(winner, "revoked")[0] in (401, 403)
        status, graph_item = _request(hub, "GET", f"/work/items/{member}", token=tokens[loser])
        assert (status, graph_item["item"]["status"]) == (200, "ready")

        candidate_ids = {member, direct}
        assert {
            "blocked_ready": ids(blocked["ready"]) & candidate_ids,
            "blocked_mcp": ids(blocked["mcp"]) & candidate_ids,
            "blocked_burn": ids(blocked["burn"]) & candidate_ids,
            "blocked_next": blocked["next"]["work_id"],
            "owned_ready": ids(held["ready"]) & candidate_ids,
            "owned_mcp": ids(held["mcp"]) & candidate_ids,
            "owned_burn": ids(held["burn"]) & candidate_ids,
            "owned_next": held["next"]["work_id"],
        } == {
            "blocked_ready": set(),
            "blocked_mcp": set(),
            "blocked_burn": set(),
            "blocked_next": None,
            "owned_ready": {direct},
            "owned_mcp": {direct},
            "owned_burn": {direct},
            "owned_next": direct,
        }
        assert all(
            {"work_id": work_id, "bucket": "open-blockers"} in blocked["next"]["considered"]
            for work_id in candidate_ids
        )
        assert {"work_id": member, "bucket": "ownership-conflict"} in held["next"]["considered"]


@pytest.mark.parametrize("scenario", ["normal", "graph-capped", "no-campaign-tables"])
def test_node_candidates_respect_noncampaign_reservations(tmp_path, monkeypatch, scenario):
    from brigade import worklore_edges

    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    with _hub(tmp_path) as hub:
        with closing(fleet_hub.open_db(hub[2])) as conn:
            tokens = {node: fleet_hub.add_node(conn, node, node)[1] for node in ("node-a", "node-b")}

            def seed(title, rank):
                item = store.create_item(
                    conn,
                    {
                        "title": title,
                        "kind": "other",
                        "acceptance": ["Done"],
                        "burn_eligible": True,
                        "execution_mode": "agent",
                        "burn_rank": rank,
                    },
                    actor_id="admin",
                )
                work_id = item["work_id"]
                store.transition(conn, work_id, to_status="ready", expected_version=1, actor_id="admin")
                return work_id

            held, offered, handoff, free = (
                seed(title, rank) for rank, title in enumerate(("Held", "Offered", "Handoff", "Free"), 1)
            )
            nonce = urlsafe_b64encode(b"a" * 32).decode().rstrip("=")
            for work_id, target in ((held, "node-a"), (offered, "node-b"), (handoff, "node-a")):
                ownership.ownership_action(
                    conn,
                    work_id,
                    {
                        "action": "offer",
                        "target_node": target,
                        "exclusions": [],
                        "authorization_ref": "fixture-grant",
                        "attempt_budget": {"cap": 2, "source_ref": "fixture-budget"},
                    },
                    expected_revision=0,
                    idempotency_key="offer",
                    actor_id="admin",
                    actor_type="operator",
                    is_admin=True,
                )
                if work_id != offered:
                    ownership.ownership_action(
                        conn,
                        work_id,
                        {"action": "accept", "generation": 0},
                        expected_revision=1,
                        idempotency_key="accept",
                        actor_id="node-a",
                        actor_type="node",
                        holder_nonce=nonce,
                    )
            ownership.ownership_action(
                conn,
                handoff,
                {"action": "handoff", "generation": 1, "target_node": "node-b"},
                expected_revision=2,
                idempotency_key="handoff",
                actor_id="node-a",
                actor_type="node",
                holder_nonce=nonce,
            )
            if scenario == "graph-capped":
                prerequisite, linked = seed("Prerequisite", 5), seed("Linked", 6)
                worklore_edges.add_edge(conn, {"source": prerequisite, "target": linked, "type": "blocks"})
                monkeypatch.setattr(worklore_edges, "READY_MAX_ITEMS", 1)
            elif scenario == "no-campaign-tables":
                conn.execute("DROP TABLE work_campaign_members")
                conn.execute("DROP TABLE work_campaigns")
            before = conn.execute("SELECT COUNT(*) FROM work_events").fetchone()[0]

        for node, expected in (("node-a", [free]), ("node-b", [offered, handoff, free])):
            token = tokens[node]
            status, ready = _request(hub, "GET", "/work/queue/ready", token=token)
            if scenario == "graph-capped":
                assert (status, ready["code"]) == (409, "ready-graph-too-large")
            else:
                assert status == 200
                assert {item["work_id"] for item in ready["items"]} == set(expected)
            status, burn = _request(hub, "GET", "/work/queue/burn", token=token)
            assert status == 200
            assert [item["work_id"] for item in burn["items"]] == expected
            assert burn["exclusions"]["ownership-conflict"] == 4 - len(expected)
            if scenario == "graph-capped":
                assert burn["exclusions"]["ready-graph-too-large"] == 2
            status, next_item = _request(hub, "POST", "/policy", token=token, body={"action": "work-next"})
            assert status == 200
            assert next_item["work_id"] == expected[0]
            assert next_item["considered"] == [
                {"work_id": work_id, "bucket": "ownership-conflict"}
                for work_id in ([held, offered, handoff] if node == "node-a" else [held])
            ]

        status, admin_burn = _request(hub, "GET", "/work/queue/burn", token=ADMIN_TOKEN)
        assert status == 200
        assert [item["work_id"] for item in admin_burn["items"]] == [held, offered, handoff, free]
        with closing(fleet_hub.open_db(hub[2])) as conn:
            assert conn.execute("SELECT COUNT(*) FROM work_events").fetchone()[0] == before


def test_node_candidate_refuses_partial_campaign_schema(tmp_path):
    from brigade.worklore_campaigns import CandidateAuthority

    with closing(_http_conn(tmp_path)) as conn:
        conn.execute("DROP TABLE work_campaign_members")
        item = store.create_item(conn, {"title": "Fixture", "kind": "other"}, actor_id="admin")
        assert CandidateAuthority(conn, "node-a", store._utc_now()).refusal(item["work_id"]) == "unreadable"


def test_dependency_edge_batch_route_commits_all_or_none(tmp_path, monkeypatch):
    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    with _hub(tmp_path) as hub:
        work_ids = []
        for title in ("Batch A", "Batch B", "Batch C"):
            status, created = _request(
                hub,
                "POST",
                "/work/items",
                token=ADMIN_TOKEN,
                body={"title": title, "kind": "other"},
            )
            assert status == 201
            work_ids.append(created["item"]["work_id"])
        first, second, third = work_ids
        status, original = _request(
            hub,
            "POST",
            "/work/edges",
            token=ADMIN_TOKEN,
            body={"source": third, "target": first, "type": "blocks"},
        )
        assert status == 201

        status, refusal = _request(
            hub,
            "POST",
            "/work/edges",
            token=ADMIN_TOKEN,
            body={
                "edges": [
                    {"source": first, "target": second, "type": "blocks"},
                    {"source": second, "target": third, "type": "blocks"},
                ]
            },
        )

        assert (status, refusal["code"]) == (409, "dependency-cycle")
        with fleet_hub.open_db(hub[2]) as conn:
            rows = conn.execute("SELECT source_work_id, target_work_id FROM work_edges").fetchall()
        assert [tuple(row) for row in rows] == [(third, first)]
        assert original["edge"]["source"] == third


def test_ready_route_reports_graph_bound(tmp_path, monkeypatch):
    monkeypatch.setattr("brigade.worklore_edges.READY_MAX_ITEMS", 1)
    conn = _http_conn(tmp_path)
    for title in ("First", "Second"):
        store.create_item(conn, {"title": title, "kind": "other"}, actor_id="operator")

    status, refusal = http.handle(conn, _req("GET", "/work/queue/ready?limit=1", admin=True))
    assert (status, refusal["code"]) == (409, "ready-graph-too-large")


@pytest.mark.skipif(sys.platform == "win32", reason="full gate uses a POSIX slot")
@pytest.mark.parametrize(
    "scenario",
    [
        "handoff",
        "newer-busy",
        "newer-success",
        "manual-aba",
        "copied-wait-reset",
        "dirty",
        "mismatched-head",
        "unrelated-action",
        "staged",
        "pre-admission-error",
        "reuse",
        "legacy-reuse",
        "github-identity",
        "drop-before-commit",
        "drop-after-commit",
        "invalid-post-response",
        "interrupt-before-callback",
        "plan-error",
        "confirmed-policy-change",
        "newer-failure-pending",
        "newer-failure-confirmed",
        "newer-failure-before-callback",
        "prune-archive",
        "prune-no-archive",
        "retry-manual-copy",
        "retry-scope-change",
        "retry-source-change",
        "retry-new-holder",
        "retry-other-item",
        "retry-tampered-receipt",
        "retry-dirty-tree",
    ],
)
def test_owned_full_gate_checkpoint(tmp_path, monkeypatch, capsys, scenario):
    import fcntl
    import shutil

    from brigade import cli, localio, worklore_client
    from brigade.work_cmd import helpers, owned_verification, verification, verify_gate, verify_runtime

    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    repo = tmp_path / "candidate"
    repo.mkdir()
    (repo / "scripts").mkdir()
    for name in ("verify", "verify_lock.py", "verify_parallel.py"):
        shutil.copy2(Path(__file__).resolve().parents[1] / "scripts" / name, repo / "scripts")
    (repo / ".gitignore").write_text(".brigade/\n__pycache__/\n")
    for command in (
        ("init", "-q"),
        ("remote", "add", "origin", "https://github.com/example/project.git"),
        ("add", "."),
        ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.com", "commit", "-qm", "Candidate"),
    ):
        subprocess.run(["git", *command], cwd=repo, check=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    slot = tmp_path / "slot"
    slot.touch(mode=0o600)
    monkeypatch.setenv("BRIGADE_VERIFY_LOCK_PATH", str(slot))
    monkeypatch.setenv("BRIGADE_VERIFY_LOCK_PYTHON", sys.executable)
    monkeypatch.setenv("BRIGADE_VERIFY_SLOTS", "1")
    monkeypatch.setenv("BRIGADE_VERIFY_WAIT", "0")
    monkeypatch.delenv("BRIGADE_VERIFY_LOCK_HELD", raising=False)
    monkeypatch.setattr(verification, "_report_fleet_completion", lambda *args: None)

    fault = scenario if scenario.startswith(("drop-", "invalid-")) else None
    if scenario.startswith("retry-"):
        fault = "drop-after-commit" if scenario == "retry-manual-copy" else "drop-before-commit"
    if scenario in {"confirmed-policy-change", "newer-failure-pending"}:
        fault = "drop-after-commit" if scenario == "confirmed-policy-change" else "drop-before-commit"
    disconnected = False
    workload = tmp_path / "workload"
    if fault:
        # Run the production gate and slot wrapper, with a bounded gate workload.
        tools = tmp_path / "gate-tools"
        tools.mkdir()
        (tools / "python").symlink_to(sys.executable)
        for name in ("ruff", "mypy"):
            tool = tools / name
            tool.write_text("#!/bin/sh\nexit 0\n")
            tool.chmod(0o755)
        monkeypatch.setenv("PY", str(tools))
        for name in (
            "verify_env.py",
            "version_sync.py",
            "managed_snapshot.py",
            "template_profile_snapshot.py",
            "shipped_file_history.py",
        ):
            (repo / "scripts" / name).touch()
        parallel = repo / "scripts" / "verify_parallel.py"
        parallel.rename(parallel.with_name("fixture_parallel.py"))
        parallel.write_text(
            "import os\nfrom pathlib import Path\n"
            "from fixture_parallel import positive_setting, shard_count\n"
            "if __name__ == '__main__':\n"
            "    assert int(os.environ['BRIGADE_VERIFY_LOCK_HELD']) == os.getpid()\n"
            f"    with Path({str(workload)!r}).open('a') as log:\n        log.write('run\\n')\n"
        )
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.com",
                "commit",
                "-qm",
                "Gate workload",
            ],
            cwd=repo,
            check=True,
        )
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        make_handler = fleet_hub_http.make_handler

        def faulted_handler(*args, **kwargs):
            handler = make_handler(*args, **kwargs)
            handle = handler._handle_worklore
            send = handler._send_json

            def handle_worklore(request):
                nonlocal disconnected
                publication = request.headers.get("Idempotency-Key", "").startswith("verify-full.")
                holder_read = request.command == "GET" and request.headers.get("X-Worklore-Holder")
                if fault and publication:
                    disconnected = True
                    if fault == "drop-before-commit":
                        request.close_connection = True
                        return True
                if fault and disconnected and holder_read:
                    request.close_connection = True
                    return True
                return handle(request)

            def send_json(request, status, payload):
                publication = request.headers.get("Idempotency-Key", "").startswith("verify-full.")
                if fault and publication:
                    assert status == 200
                    if fault == "drop-after-commit":
                        request.close_connection = True
                        return
                    if fault == "invalid-post-response":
                        payload = {"ownership": payload["ownership"] | {"evidence_refs": []}}
                send(request, status, payload)

            handler._handle_worklore = handle_worklore
            handler._send_json = send_json
            return handler

        monkeypatch.setattr(fleet_hub_http, "make_handler", faulted_handler)

    with _hub(tmp_path) as hub:
        with closing(fleet_hub.open_db(hub[2])) as conn:
            item = store.create_item(
                conn, {"title": "Fixture", "kind": "repo"}, actor_id="admin", actor_type="operator"
            )
            tokens = {node: fleet_hub.add_node(conn, node, node)[1] for node in ("node-a", "node-b")}
        nonces = {node: worklore_client.new_ownership_nonce() for node in tokens}
        holder_file = tmp_path / "holder"
        holder_file.touch(mode=0o600)
        holder_file.write_text(nonces["node-a"])
        work_id = item["work_id"]
        path = f"/work/items/{work_id}/ownership"
        current_node = "node-a"
        monkeypatch.setattr(
            worklore_client,
            "load_fleet_settings",
            lambda: {"hub_url": f"http://{hub[0]}:{hub[1]}", "node_token": tokens[current_node]},
        )

        def action(revision, name, node=None, **fields):
            headers = {"If-Match": str(revision), "Idempotency-Key": f"fixture-{revision}-{name}"}
            if node:
                headers["X-Worklore-Holder"] = nonces[node]
            status, result = _request(
                hub,
                "POST",
                path,
                body={"action": name, **fields},
                token=tokens[node] if node else ADMIN_TOKEN,
                extra_headers=headers,
            )
            assert status == 200, result
            return result["ownership"]

        action(
            0,
            "offer",
            target_node="node-a",
            exclusions=[],
            authorization_ref="fixture-grant",
            attempt_budget={"cap": 2, "source_ref": "fixture-budget"},
        )
        action(1, "accept", "node-a", generation=0)
        existing = {"kind": "github-pr", "ref": "pr-1", "source_revision": commit}
        foreign = {"kind": "receipt", "ref": "verify-focused.v1.fixture", "source_revision": commit}
        old_source = {
            "kind": "receipt",
            "ref": "verify-full.v1.2.20990101000000000000.busy.20990101-000000-work-verify-fedcba",
            "source_revision": "1" * 40,
        }
        unrelated = [existing, foreign, old_source]
        identity = "GitHub.com/Example/Project" if scenario == "github-identity" else "example/project"
        scope = {"repo_identity": identity, "source_revision": commit, "write_scope": ["scripts"]}
        ready = {"kind": "verify", "resume_condition": ""}
        deferred = []
        publish = owned_verification.OwnedVerification.publish

        def capture_receipt(bound, *args, **kwargs):
            deferred.append(lambda: publish(bound, *args, **kwargs))

        def snapshot():
            return worklore_client.get_ownership(work_id)["ownership"]

        action(
            2,
            "checkpoint",
            "node-a",
            generation=1,
            evidence_refs=unrelated,
            next_action=ready,
            **scope,
        )
        verify = [
            "fleet",
            "work",
            "ownership",
            "verify",
            work_id,
            "--holder-file",
            str(holder_file),
            "--target",
            str(repo),
            "--json",
        ]

        if fault:
            expected_revision = 3 if fault == "drop-before-commit" else 4
            first_rc = cli.main(verify)
            first = capsys.readouterr()
            original = json.loads(first.out)
            assert original["status"] == "completed", original["commands"][0]["stderr_summary"]
            assert workload.read_text() == "run\n"
            assert disconnected
            assert snapshot()["revision"] == expected_revision
            assert first_rc == 2
            assert "could not be confirmed" in first.err
            assert cli.main(verify) == 2
            assert "checkpoint not published" in capsys.readouterr().err
            if fault == "drop-before-commit":
                # Allow a holder read, then drop a second write before commit.
                disconnected = False
                assert cli.main(verify) == 2
                assert "could not be confirmed" in capsys.readouterr().err
                assert disconnected and snapshot()["revision"] == expected_revision
            fault = None
            if scenario == "confirmed-policy-change":
                # A current policy miss must not prevent exact Hub read-back.
                monkeypatch.setattr(verify_gate, "reuse_gating", lambda *args, **kwargs: None)
            if scenario == "newer-failure-pending":
                with monkeypatch.context() as patch:
                    patch.setattr(verify_runtime, "_run_verify_child_process", lambda *a, **k: ("failed", 1, "", ""))
                    assert verification.verify_run(target=repo, commands=["./scripts/verify"], reuse=False) == 1
                    capsys.readouterr()
                    assert cli.main(verify) == 1
                failed = json.loads(capsys.readouterr().out)
                assert failed["run_id"] != original["run_id"]
                assert snapshot()["revision"] == 3
                assert workload.read_text() == "run\n"
                return
            if scenario.startswith("retry-"):
                if scenario in {"retry-manual-copy", "retry-scope-change"}:
                    latest = snapshot()
                    changed = scope | {"write_scope": ["docs"]} if scenario == "retry-scope-change" else scope
                    action(
                        latest["revision"],
                        "checkpoint",
                        "node-a",
                        generation=1,
                        next_action=ready,
                        evidence_refs=latest["evidence_refs"],
                        **changed,
                    )
                elif scenario == "retry-source-change":
                    subprocess.run(
                        [
                            "git",
                            "-c",
                            "user.name=Fixture",
                            "-c",
                            "user.email=fixture@example.com",
                            "commit",
                            "--allow-empty",
                            "-qm",
                            "New source",
                        ],
                        cwd=repo,
                        check=True,
                    )
                    changed = scope | {
                        "source_revision": subprocess.check_output(
                            ["git", "rev-parse", "HEAD"], cwd=repo, text=True
                        ).strip()
                    }
                    action(
                        3, "checkpoint", "node-a", generation=1, next_action=ready, evidence_refs=unrelated, **changed
                    )
                elif scenario == "retry-new-holder":
                    action(3, "handoff", "node-a", generation=1, target_node="node-b")
                    action(4, "accept", "node-b", generation=1)
                    current_node = "node-b"
                    holder_file.write_text(nonces["node-b"])
                elif scenario == "retry-other-item":
                    # Release the original item's overlapping path reservation.
                    action(3, "release", "node-a", generation=1)
                    with closing(fleet_hub.open_db(hub[2])) as conn:
                        other = store.create_item(
                            conn, {"title": "Other fixture", "kind": "repo"}, actor_id="admin", actor_type="operator"
                        )
                    work_id = other["work_id"]
                    path = f"/work/items/{work_id}/ownership"
                    verify[4] = work_id
                    action(
                        0,
                        "offer",
                        target_node="node-a",
                        exclusions=[],
                        authorization_ref="fixture-grant",
                        attempt_budget={"cap": 2, "source_ref": "fixture-budget"},
                    )
                    action(1, "accept", "node-a", generation=0)
                    action(2, "checkpoint", "node-a", generation=1, next_action=ready, evidence_refs=unrelated, **scope)
                elif scenario == "retry-tampered-receipt":
                    receipt_path = Path(original["path"]) / "receipt.json"
                    with receipt_path.open() as f:
                        changed_receipt = json.load(f)
                    changed_receipt["duration_seconds"] += 1
                    changed_receipt["digests"]["receipt_sha256"] = localio.canonical_json_digest(
                        changed_receipt, exclude_keys={"digests"}
                    )
                    receipt_path.write_text(json.dumps(changed_receipt))
                elif scenario == "retry-dirty-tree":
                    (repo / ".gitignore").write_text("changed\n")
                fenced = snapshot()
                if scenario in {"retry-dirty-tree", "retry-tampered-receipt"}:
                    assert cli.main(verify) == 2
                    assert "checkpoint not published" in capsys.readouterr().err
                else:
                    # The old binding cannot publish under the new checkpoint.
                    # A newly admitted gate must execute under that checkpoint.
                    with monkeypatch.context() as patch:
                        patch.setattr(
                            verify_runtime, "_run_verify_child_process", lambda *a, **k: ("failed", 1, "", "")
                        )
                        assert cli.main(verify) == 1
                    failed = json.loads(capsys.readouterr().out)
                    assert failed["run_id"] != original["run_id"]
                assert snapshot() == fenced
                assert workload.read_text() == "run\n"
                return

            from datetime import timedelta

            now = helpers._now
            with monkeypatch.context() as patch:
                patch.setattr(helpers, "_now", lambda: now() - timedelta(days=1))
                assert cli.main(verify) == 0
            recovered = json.loads(capsys.readouterr().out)
            assert recovered == original
            visible = snapshot()
            assert visible["revision"] == 4
            refs = [entry for entry in visible["evidence_refs"] if entry not in unrelated]
            assert len(refs) == 1
            assert original["run_id"] in refs[0]["ref"]
            assert cli.main(["fleet", "work", "handoff", "show", work_id, "--json"]) == 0
            handoff = json.loads(capsys.readouterr().out)
            assert handoff["checkpoint"]["evidence_refs"] == visible["evidence_refs"]
            for _ in range(3):
                assert cli.main(verify) == 0
                assert json.loads(capsys.readouterr().out) == original
            assert len(list((repo / ".brigade/work/verify-runs").iterdir())) == 1
            with closing(fleet_hub.open_db(hub[2])) as conn:
                count = conn.execute(
                    "SELECT COUNT(*) FROM work_events WHERE work_id=? AND event_type='ownership-checkpoint'",
                    (work_id,),
                ).fetchone()[0]
            assert count == 2  # Original checkpoint plus exactly one publication.
            assert workload.read_text() == "run\n"
            return

        def local_result(code, *, delay=False, missing_marker=False):
            with monkeypatch.context() as patch:
                # Ordering scenarios require a new execution for each synthetic result.
                patch.setattr(owned_verification.OwnedVerification, "recover", lambda *args, **kwargs: False)
                if code != 75 or missing_marker:
                    command_rc = 75 if missing_marker else code
                    status = "completed" if command_rc == 0 else "failed"
                    patch.setattr(
                        verify_runtime,
                        "_run_verify_child_process",
                        lambda *args, **kwargs: (status, command_rc, "", ""),
                    )
                if delay:
                    patch.setattr(owned_verification.OwnedVerification, "publish", capture_receipt)
                assert cli.main(verify) == code
                output = capsys.readouterr()
            return json.loads(output.out), output.err

        if scenario in {"dirty", "staged", "mismatched-head", "unrelated-action"}:
            if scenario in {"dirty", "staged"}:
                (repo / ".gitignore").write_text("changed\n")
            if scenario in {"mismatched-head", "unrelated-action"}:
                wrong_scope = scope | {"source_revision": "1" * 40} if scenario == "mismatched-head" else scope
                wrong_action = {"kind": "blocked", "resume_condition": "Wait for independent approval."}
                action(
                    3,
                    "checkpoint",
                    "node-a",
                    generation=1,
                    evidence_refs=unrelated,
                    next_action=wrong_action if scenario == "unrelated-action" else ready,
                    **wrong_scope,
                )
            if scenario == "staged":
                subprocess.run(["git", "add", ".gitignore"], cwd=repo, check=True)
                # The working file matches HEAD, so the temporary fingerprint
                # index alone cannot identify the staged edit.
                (repo / ".gitignore").write_text(".brigade/\n__pycache__/\n")
            before = snapshot()
            with monkeypatch.context() as patch:
                patch.setattr(verification, "verify_run", lambda **kwargs: pytest.fail("entered the gate"))
                assert cli.main(verify) == 2
            assert "checkpoint not published" in capsys.readouterr().err
            assert snapshot() == before
            return

        if scenario == "github-identity":
            local_result(0)
            assert snapshot()["revision"] == 4
            assert snapshot()["repo_identity"] == identity
            return

        if scenario in {"reuse", "legacy-reuse"}:
            monkeypatch.setattr(
                verify_runtime, "_run_verify_child_process", lambda *args, **kwargs: ("completed", 0, "", "")
            )
            assert verification.verify_run(target=repo, commands=["./scripts/verify"], json_output=True) == 0
            original = json.loads(capsys.readouterr().out)
            if scenario == "legacy-reuse":
                # A legacy receipt can still serve ordinary local reuse.
                original.pop("run_id")
                original.pop("gating")
                localio.write_json(Path(original["path"]) / "receipt.json", original)
            assert verification.verify_run(target=repo, commands=["./scripts/verify"], json_output=True) == 0
            reused = json.loads(capsys.readouterr().out)
            assert reused["commands"] == original["commands"]
            assert cli.main(verify) == 0
            fresh = json.loads(capsys.readouterr().out)
            assert fresh["commands"] != original["commands"]
            assert not fresh.get("reused_from")
            assert any(fresh["run_id"] in entry["ref"] for entry in snapshot()["evidence_refs"])
            return

        if scenario == "plan-error":
            stamp_gating = verify_gate.stamp_gating

            def plan_error(*args, **kwargs):
                stamp_gating(*args, **kwargs)
                args[1]["gating"].update(eligible=False, reason="plan_error")

            monkeypatch.setattr(
                verify_runtime, "_run_verify_child_process", lambda *args, **kwargs: ("completed", 0, "", "")
            )
            with monkeypatch.context() as patch:
                patch.setattr(verify_gate, "stamp_gating", plan_error)
                assert cli.main(verify) == 2
                ineligible = json.loads(capsys.readouterr().out)
                assert snapshot()["revision"] == 3
            assert cli.main(verify) == 0
            fresh = json.loads(capsys.readouterr().out)
            assert not fresh.get("reused_from")
            assert fresh["run_id"] != ineligible["run_id"]
            assert any(fresh["run_id"] in entry["ref"] for entry in snapshot()["evidence_refs"])
            return

        if scenario == "newer-failure-before-callback":
            local_result(0, delay=True)
            with monkeypatch.context() as patch:
                patch.setattr(verify_runtime, "_run_verify_child_process", lambda *a, **k: ("failed", 1, "", ""))
                assert verification.verify_run(target=repo, commands=["./scripts/verify"], reuse=False) == 1
            capsys.readouterr()
            deferred.pop()()
            assert "checkpoint not published" in capsys.readouterr().err
            assert snapshot()["revision"] == 3
            return

        if scenario in {"interrupt-before-callback", "newer-failure-confirmed", "prune-archive", "prune-no-archive"}:
            root = helpers._verify_runs_root(repo)
            monkeypatch.setattr(
                verify_runtime, "_run_verify_child_process", lambda *args, **kwargs: ("completed", 0, "", "")
            )
            if scenario == "newer-failure-confirmed":
                assert cli.main(verify) == 0
                original = json.loads(capsys.readouterr().out)
            else:

                class Interrupted(BaseException):
                    pass

                def interrupt(*args):
                    raise Interrupted

                with monkeypatch.context() as patch:
                    patch.setattr(verification, "_report_fleet_completion", interrupt)
                    with pytest.raises(Interrupted):
                        cli.main(verify)
                assert not capsys.readouterr().out
                assert snapshot()["revision"] == 3
                (receipt_path,) = root.glob("*/receipt.json")
                original = json.loads(receipt_path.read_text())
                assert original["status"] == "completed"
                assert "owned_publication" in original
                assert original["digests"]["receipt_sha256"] == localio.canonical_json_digest(
                    original, exclude_keys={"digests"}
                )
                assert nonces["node-a"] not in receipt_path.read_text()

            if scenario == "newer-failure-confirmed":
                monkeypatch.setattr(
                    verify_runtime, "_run_verify_child_process", lambda *args, **kwargs: ("failed", 1, "", "")
                )
                assert verification.verify_run(target=repo, commands=["./scripts/verify"], reuse=False) == 1
                capsys.readouterr()
                before = snapshot()
                assert cli.main(verify) == 1
                failed = json.loads(capsys.readouterr().out)
                assert failed["run_id"] != original["run_id"]
                assert snapshot() == before
                return

            if scenario.startswith("prune-"):
                archive = scenario == "prune-archive"
                localio.write_json(
                    repo / ".brigade/config.json",
                    {
                        "version": 1,
                        "depth": "repo",
                        "harnesses": ["codex"],
                        "verify_runs_keep": 1,
                        "verify_archive_enabled": archive,
                    },
                )
                from datetime import timedelta

                now = helpers._now
                for offset in (1, 2):
                    with monkeypatch.context() as patch:
                        patch.setattr(helpers, "_now", lambda offset=offset: now() + timedelta(seconds=offset))
                        assert (
                            verification.verify_run(target=repo, commands=["git status --porcelain"], reuse=False) == 0
                        )
                    capsys.readouterr()
                assert len(list(root.iterdir())) == 2
            before = snapshot()
            monkeypatch.setattr(
                verify_runtime, "_run_verify_child_process", lambda *args, **kwargs: pytest.fail("executed gate")
            )
            assert cli.main(verify) == 0
            assert json.loads(capsys.readouterr().out) == original
            assert snapshot()["revision"] == before["revision"] + 1
            if scenario.startswith("prune-"):
                assert verification._prune_verify_runs(repo) == 1
                assert not (root / original["run_id"]).exists()
                archive_root = verification._verify_archive_root(repo)
                if archive:
                    assert (archive_root / original["run_id"] / "receipt.json").is_file()
            return

        with slot.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if scenario in {"newer-busy", "newer-success"}:
                older, newer = (0, 75) if scenario == "newer-busy" else (75, 0)
                local_result(older, delay=True)
                result, _ = local_result(newer, delay=True)
                post = worklore_client.ownership_action
                raced = False

                def publish_with_competitor(*args, **kwargs):
                    nonlocal raced
                    if not raced:
                        raced = True
                        deferred[0]()
                    return post(*args, **kwargs)

                with monkeypatch.context() as patch:
                    patch.setattr(worklore_client, "ownership_action", publish_with_competitor)
                    deferred[1]()
                after = snapshot()
                assert after["revision"] == 5
                assert after["next_action"]["kind"] == ("blocked" if newer == 75 else "verify")
                assert any(result["run_id"] in entry["ref"] for entry in after["evidence_refs"])
                return

            if scenario in {"manual-aba", "copied-wait-reset", "pre-admission-error"}:
                local_result(75)
                wait = snapshot()
                if scenario == "pre-admission-error":
                    monkeypatch.setenv("BRIGADE_VERIFY_SLOTS", "invalid")
                    assert cli.main(verify) == 2
                    receipt = json.loads(capsys.readouterr().out)
                    assert receipt["status"] == "failed"
                    assert receipt["commands"][0]["exit_code"] == 2
                    assert snapshot() == wait
                    return

                if scenario == "copied-wait-reset":
                    from datetime import timedelta

                    now = helpers._now
                    with monkeypatch.context() as patch:
                        patch.setattr(helpers, "_now", lambda: now() + timedelta(seconds=10))
                        local_result(0, delay=True)
                else:
                    local_result(0, delay=True)
                action(4, "checkpoint", "node-a", generation=1, next_action=ready, evidence_refs=unrelated, **scope)
                action(
                    5,
                    "checkpoint",
                    "node-a",
                    generation=1,
                    next_action=wait["next_action"],
                    evidence_refs=wait["evidence_refs"],
                    **scope,
                )
                if scenario == "copied-wait-reset":
                    local_result(75)
                    assert snapshot()["revision"] == 7
                restored = snapshot()
                deferred.pop()()
                assert snapshot() == restored
                return

            assert cli.main(verify) == 75
            output = capsys.readouterr()
            receipt = json.loads(output.out)
            assert receipt["status"] == "busy"
            assert "brigade-verify: busy" in Path(receipt["commands"][0]["stderr_log_path"]).read_text()
            assert nonces["node-a"] not in output.out + output.err

            local_result(75, delay=True)
            action(4, "handoff", "node-a", generation=1, target_node="node-b")
            action(5, "accept", "node-b", generation=1)
            current_node = "node-b"
            assert cli.main(["fleet", "work", "handoff", "show", work_id, "--json"]) == 0
            handoff = json.loads(capsys.readouterr().out)
            assert handoff["ownership"]["generation"] == 2
            checkpoint = handoff["checkpoint"]
            assert checkpoint["next_action"]["kind"] == "blocked"
            assert checkpoint["evidence_verification"] == "reported-unverified"
            assert checkpoint["write_scope"] == ["scripts"]
            assert existing in checkpoint["evidence_refs"]
            assert any(receipt["run_id"] in record["ref"] for record in checkpoint["evidence_refs"])

            # A nonce from the old holder cannot submit a new busy observation.
            current_node = "node-a"
            assert cli.main(verify) == 2
            assert "checkpoint not published" in capsys.readouterr().err
            deferred.pop()()
            assert "checkpoint not published" in capsys.readouterr().err
            assert snapshot()["revision"] == 6

            current_node = "node-b"
            # A valid node paired with the old nonce is refused too.
            assert cli.main(verify) == 2
            assert "checkpoint not published" in capsys.readouterr().err
            assert snapshot()["revision"] == 6
            holder_file.write_text(nonces["node-b"])

            missing_marker, stderr = local_result(1, missing_marker=True)
            assert missing_marker["status"] == "failed"
            assert missing_marker["commands"][0]["exit_code"] == 75
            assert "checkpoint not published" in stderr
            assert snapshot()["revision"] == 6

            local_result(0)
            assert snapshot()["next_action"] == ready
            assert snapshot()["revision"] == 7

            # Success records an ordering watermark even when it sees no wait.
            local_result(75, delay=True)
            local_result(0)
            clear = snapshot()
            assert clear["revision"] == 8
            deferred.pop()()
            assert snapshot() == clear

            local_result(0, delay=True)
            busy, stderr = local_result(75, delay=True)
            assert not stderr
            repeated = deferred.pop()
            repeated()
            newer_wait = snapshot()
            assert newer_wait["revision"] == 9
            assert newer_wait["next_action"]["kind"] == "blocked"
            assert any(busy["run_id"] in entry["ref"] for entry in newer_wait["evidence_refs"])
            assert newer_wait["evidence_refs"][:-1] == unrelated
            repeated()
            assert snapshot() == newer_wait
            deferred.pop()()
            assert snapshot() == newer_wait

            # Even a newer observation cannot overwrite a manual blocker installed
            # after its final read. The existing Hub CAS rejects the stale write.
            local_result(0, delay=True)
            post = worklore_client.ownership_action
            blocker = {"kind": "blocked", "resume_condition": "Wait for independent approval."}

            def race(*args, **kwargs):
                action(
                    9,
                    "checkpoint",
                    "node-b",
                    generation=2,
                    next_action=blocker,
                    evidence_refs=newer_wait["evidence_refs"],
                    **scope,
                )
                return post(*args, **kwargs)

            with monkeypatch.context() as patch:
                patch.setattr(worklore_client, "ownership_action", race)
                replay = deferred.pop()
                replay()
            assert "checkpoint not published" in capsys.readouterr().err
            blocked = snapshot()
            assert blocked["revision"] == 10
            assert blocked["next_action"] == blocker
            replay()
            assert snapshot() == blocked

            changed = action(
                10,
                "checkpoint",
                "node-b",
                generation=2,
                next_action=ready,
                evidence_refs=unrelated,
                **(scope | {"source_revision": old_source["source_revision"]}),
            )
            replay()
            assert "checkpoint not published" in capsys.readouterr().err
            assert snapshot()["revision"] == changed["revision"]


@pytest.mark.skipif(sys.platform == "win32", reason="full gate uses a POSIX slot")
def test_owned_full_gate_timeout_handoff_same_slot(tmp_path, monkeypatch, request):
    """A handoff does not transfer the host slot held by the old verifier."""
    import socket
    import shutil

    from brigade import worklore_client

    monkeypatch.setenv("BRIGADE_WORKLORE_ENABLED", "1")
    repo = tmp_path / "candidate"
    repo.mkdir()
    scripts = repo / "scripts"
    scripts.mkdir()
    source_scripts = Path(__file__).resolve().parents[1] / "scripts"
    for name in ("verify", "verify_lock.py", "verify_parallel.py"):
        shutil.copy2(source_scripts / name, scripts / name)
    (scripts / "verify_parallel.py").rename(scripts / "fixture_parallel.py")

    entered = socket.socket()
    request.addfinalizer(entered.close)
    entered.bind(("127.0.0.1", 0))
    entered.listen(3)
    entered.settimeout(10)
    port = entered.getsockname()[1]
    success = tmp_path / "allow-success"
    workload = tmp_path / "workload"
    (scripts / "verify_parallel.py").write_text(
        "import os, socket\n"
        "from pathlib import Path\n"
        "from fixture_parallel import positive_setting, shard_count\n"
        "if __name__ == '__main__':\n"
        "    assert int(os.environ['BRIGADE_VERIFY_LOCK_HELD']) == os.getpid()\n"
        f"    with Path({str(workload)!r}).open('a') as log: log.write('run\\n')\n"
        f"    sock = socket.create_connection(('127.0.0.1', {port}), timeout=5)\n"
        "    sock.settimeout(None)\n"
        "    sock.sendall(b'e')\n"
        f"    if not Path({str(success)!r}).exists(): sock.recv(1)\n"
    )
    tools = tmp_path / "gate-tools"
    tools.mkdir()
    (tools / "python").symlink_to(sys.executable)
    for name in ("ruff", "mypy"):
        tool = tools / name
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o755)
    for name in (
        "verify_env.py",
        "version_sync.py",
        "managed_snapshot.py",
        "template_profile_snapshot.py",
        "shipped_file_history.py",
    ):
        (scripts / name).write_text("")
    (repo / ".gitignore").write_text(".brigade/\n__pycache__/\n")
    for command in (
        ("init", "-q"),
        ("remote", "add", "origin", "https://github.com/example/project.git"),
        ("add", "."),
        ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.com", "commit", "-qm", "Candidate"),
    ):
        subprocess.run(["git", *command], cwd=repo, check=True)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

    slot = tmp_path / "same-seat-slot"
    slot.touch(mode=0o600)
    base_env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "BRIGADE_NO_UPDATE_CHECK": "1",
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        "PY": str(tools),
        "BRIGADE_WORKLORE_ENABLED": "1",
        "BRIGADE_VERIFY_LOCK_PATH": str(slot),
        "BRIGADE_VERIFY_LOCK_PYTHON": sys.executable,
        "BRIGADE_VERIFY_SLOTS": "1",
        "BRIGADE_VERIFY_WAIT": "0",
    }

    with _hub(tmp_path) as hub:
        with closing(fleet_hub.open_db(hub[2])) as conn:
            item = store.create_item(conn, {"title": "Same-seat timeout", "kind": "repo"}, actor_id="admin")
            tokens = {node: fleet_hub.add_node(conn, node, node)[1] for node in ("node-a", "node-b")}
        nonces = {node: worklore_client.new_ownership_nonce() for node in tokens}
        holders = {}
        for node, nonce in nonces.items():
            (tmp_path / node / ".brigade").mkdir(parents=True)
            holders[node] = tmp_path / f"{node}.holder"
            holders[node].write_text(nonce)
            holders[node].chmod(0o600)
        work_id = item["work_id"]
        ownership_path = f"/work/items/{work_id}/ownership"

        def action(revision, name, node=None, **fields):
            headers = {"If-Match": str(revision), "Idempotency-Key": f"same-seat-{revision}-{name}"}
            if node:
                headers["X-Worklore-Holder"] = nonces[node]
            status, result = _request(
                hub,
                "POST",
                ownership_path,
                body={"action": name, **fields},
                token=tokens[node] if node else ADMIN_TOKEN,
                extra_headers=headers,
            )
            assert status == 200, result
            return result["ownership"]

        action(
            0,
            "offer",
            target_node="node-a",
            exclusions=[],
            authorization_ref="fixture-grant",
            attempt_budget={"cap": 2, "source_ref": "fixture-budget"},
        )
        action(1, "accept", "node-a", generation=0)
        scope = {"repo_identity": "example/project", "source_revision": commit, "write_scope": ["scripts"]}
        action(
            2,
            "checkpoint",
            "node-a",
            generation=1,
            next_action={"kind": "verify", "resume_condition": ""},
            evidence_refs=[],
            **scope,
        )

        argv = [
            sys.executable,
            "-m",
            "brigade",
            "fleet",
            "work",
            "ownership",
            "verify",
            work_id,
            "--target",
            str(repo),
            "--timeout",
            "15",
            "--json",
        ]

        def node_env(node):
            home = tmp_path / node
            return base_env | {
                "HOME": str(home),
                "BRIGADE_HOME": str(home / ".brigade"),
                "BRIGADE_FLEET_HUB_URL": f"http://{hub[0]}:{hub[1]}",
                "BRIGADE_FLEET_NODE_TOKEN": tokens[node],
            }

        original = subprocess.Popen(
            [*argv, "--holder-file", str(holders["node-a"])],
            cwd=repo,
            env=node_env("node-a"),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        def reap_original():
            if original.poll() is None:
                original.terminate()
            try:
                original.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                original.kill()
                original.communicate(timeout=5)

        request.addfinalizer(reap_original)
        connection, _ = entered.accept()
        request.addfinalizer(connection.close)
        connection.settimeout(3)
        assert connection.recv(1) == b"e"
        assert workload.read_text() == "run\n"

        busy_a = subprocess.run(
            [*argv, "--holder-file", str(holders["node-a"])],
            cwd=repo,
            env=node_env("node-a"),
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert busy_a.returncode == 75, busy_a.stderr
        busy_receipt = json.loads(busy_a.stdout)
        assert busy_receipt["status"] == "busy"
        assert workload.read_text() == "run\n"

        action(4, "handoff", "node-a", generation=1, target_node="node-b")
        action(5, "accept", "node-b", generation=1)

        def prepared_handoff():
            status, prepared = _request(hub, "GET", f"/work/items/{work_id}/prepared-handoff", token=tokens["node-b"])
            assert status == 200
            return prepared["prepared_handoff"]

        checkpoint = prepared_handoff()["checkpoint"]
        assert checkpoint["next_action"]["kind"] == "blocked"
        assert any(busy_receipt["run_id"] in ref["ref"] for ref in checkpoint["evidence_refs"])

        busy_b = subprocess.run(
            [*argv, "--holder-file", str(holders["node-b"])],
            cwd=repo,
            env=node_env("node-b"),
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert original.poll() is None
        assert busy_b.returncode == 75, busy_b.stderr
        assert json.loads(busy_b.stdout)["status"] == "busy"
        assert workload.read_text() == "run\n"

        before_timeout = prepared_handoff()
        assert before_timeout["checkpoint"]["next_action"]["kind"] == "blocked"
        stdout, stderr = original.communicate(timeout=20)
        connection.close()
        assert original.returncode == 124, stderr
        timed_out = json.loads(stdout)
        assert timed_out["status"] == "failed"
        assert timed_out["commands"][0]["status"] == "timed_out"
        assert timed_out["commands"][0]["failure_kind"] == "timeout"

        after_timeout = prepared_handoff()
        assert after_timeout["ownership"]["revision"] == before_timeout["ownership"]["revision"]
        for field in ("next_action", "evidence_refs"):
            assert after_timeout["checkpoint"][field] == before_timeout["checkpoint"][field]

        success.touch()
        fresh = subprocess.run(
            [*argv, "--holder-file", str(holders["node-b"])],
            cwd=repo,
            env=node_env("node-b"),
            text=True,
            capture_output=True,
            timeout=10,
        )
        assert fresh.returncode == 0, fresh.stderr
        with closing(entered.accept()[0]) as final_connection:
            final_connection.settimeout(3)
            assert final_connection.recv(1) == b"e"
        assert json.loads(fresh.stdout)["status"] == "completed"
        assert workload.read_text() == "run\nrun\n"
        assert prepared_handoff()["checkpoint"]["next_action"] == {"kind": "verify", "resume_condition": ""}
