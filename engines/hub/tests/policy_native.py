"""Native GET /policy, /policy/status and /policy/inventory preserve Python bytes."""

import copy
import hashlib
import http.client
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "registry/skills/verify-brigade"))
sys.path.insert(0, str(ROOT / "src"))
import hub_contract as hc  # noqa: E402

from brigade import (  # noqa: E402
    fleet_hub,
    fleet_hub_policy,
    fleet_model_inventory,
    fleet_model_roster,
    fleet_policy,
    fleet_t3_health,
)

BINARY = Path(
    os.environ.get("BRIGADE_HUB_BINARY", ROOT / "engines/hub/target/debug/brigade-hub")
)
START = 1767225600  # 2026-01-01T00:00:00+00:00


def iso(offset: int) -> str:
    from datetime import datetime, timezone

    return datetime.fromtimestamp(START + offset, tz=timezone.utc).isoformat()


def context_hash(label: str) -> str:
    return "sha256:" + hashlib.sha256(label.encode()).hexdigest()


def policy_document() -> dict:
    return {
        "schema": fleet_policy.POLICY_SCHEMA,
        "defaults": {
            "roles": {"impl": "seat-alpha"},
            "data": {"allow_training": False},
        },
        "machines": {
            "worker-a": {"os": "linux", "node_id": "node-a", "concurrency": 2},
            "worker-b": {"os": "linux", "node_id": "node-b", "concurrency": 1},
            "worker-c": {"os": "linux", "node_id": "node-c", "concurrency": 1},
            "worker-d": {
                "os": "linux",
                "node_id": "node-d",
                "concurrency": 1,
                "enabled": False,
            },
            "worker-e": {"os": "linux", "node_id": "node-e", "concurrency": 3},
            "worker-f": {"os": "linux", "node_id": "node-f", "concurrency": 1},
        },
        "seats": {
            "seat-alpha": {"provider": "provider-a", "model": "model-a-1"},
            "seat-beta": {"provider": "provider-b", "model": "model-b-1"},
        },
        "consumers": {
            "t3-fleet": {"reload": "refreshable"},
            "brigade-run": {"reload": "restart-required"},
        },
        "repositories": {"repo/public": {"privacy": "public"}},
        "routing": {
            "enabled": True,
            "telemetry_ttl_seconds": 300,
            "quota_pools": {
                "pool-a": {
                    "account_id": "acct-a",
                    "provider": "provider-a",
                    "windows": {"weekly": {"unit": "requests", "limit": 100}},
                },
                "pool-b": {
                    "account_id": "acct-b",
                    "provider": "provider-b",
                    "windows": {"weekly": {"unit": "requests", "limit": 50}},
                },
            },
            "inventory_collectors": {
                "agy-a": {
                    "node_id": "node-a",
                    "source": "cli:agy",
                    "provider": "provider-a",
                    "harness": "agy",
                    "account_id": "acct-generic",
                },
                "browser-b": {
                    "node_id": "node-a",
                    "source": "manual:browser",
                    "provider": "provider-b",
                    "harness": "browser",
                    "account_id": "acct-browser",
                },
                "agy-d": {
                    "node_id": "node-a",
                    "source": "cli:agy",
                    "provider": "provider-d",
                    "harness": "d-harness",
                    "account_id": "acct-d",
                },
            },
        },
    }


def seed_db(path: Path) -> dict:
    conn = fleet_hub.init_db(path)
    try:
        tokens = {}
        for node in ("node-a", "node-b", "node-revoked"):
            _, token = fleet_hub.add_node(conn, node, node)
            tokens[node] = token
        # Seed revision 2 directly: parse_document's quota window is not yet
        # idempotent through pin_violations, and this fixture only needs the
        # stored document read paths exercise.
        parsed_document = fleet_policy.parse_document(policy_document())
        rendered = fleet_model_roster.canonical_json(parsed_document)
        conn.execute(
            "INSERT INTO fleet_policy_revisions (revision, schema, digest, document, actor, reason, "
            "created_at, parent_revision) VALUES (2, ?, ?, ?, ?, ?, ?, 1)",
            (
                fleet_policy.POLICY_SCHEMA,
                "sha256:" + hashlib.sha256(rendered.encode("ascii")).hexdigest(),
                rendered,
                "fixture",
                "install policy",
                iso(0),
            ),
        )
        conn.execute(
            "UPDATE fleet_policy_meta SET current_revision=2, updated_at=? WHERE singleton=1",
            (iso(0),),
        )
        current = fleet_hub_policy.current_policy(conn)
        assert current["revision"] == 2

        def pending(session_id: str, consumer: str, node: str, label: str) -> dict:
            return fleet_hub_policy.record_pending_policy(
                conn,
                session_id=session_id,
                consumer=consumer,
                node_id=node,
                repo_identity="repo/public",
                origin=consumer,
                revision=current["revision"],
                digest=current["digest"],
                overrides={},
                override_reason=None,
                effective={"model": "model-a-1"},
                sources={"source": label},
                selected={},
                context_hash=context_hash(label),
            )

        loaded = pending("session-01", "t3-fleet", "node-a", "loaded-1")
        fleet_hub_policy.record_acknowledged_policy(
            conn,
            loaded,
            node_id="node-a",
            expected_context_hash=context_hash("loaded-1"),
            loaded_at="2025-12-31T23:00:00+00:00",
        )
        pending("session-01", "t3-fleet", "node-a", "pending-1")

        current_pending = pending("session-03", "t3-fleet", "node-a", "current-3")
        fleet_hub_policy.record_acknowledged_policy(
            conn,
            current_pending,
            node_id="node-a",
            expected_context_hash=context_hash("current-3"),
            loaded_at="2025-12-31T23:30:00+00:00",
        )
        old_revision = conn.execute(
            "SELECT revision, digest FROM fleet_policy_revisions WHERE revision=1"
        ).fetchone()
        conn.execute(
            "INSERT INTO fleet_policy_sessions (session_id, consumer, owner_node, repo_identity, "
            "revision, digest, source, loaded_at, refresh_state, refresh_requested_at, "
            "refresh_updated_at, refresh_detail, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "legacy-session",
                "brigade-run",
                "node-b",
                "repo/public",
                old_revision[0],
                old_revision[1],
                "resolve",
                "2025-12-31T22:00:00+00:00",
                "failed",
                "2025-12-31T22:30:00+00:00",
                None,
                "refresh failed",
                "2025-12-31T22:30:00+00:00",
            ),
        )

        # Claims + fences: one active claim owned by node-a.
        conn.execute(
            "INSERT INTO claim_fences (target, generation) VALUES (?, 1)",
            ("repo/claimed@checkout",),
        )
        conn.execute(
            "INSERT INTO claims (target, owner_node, owner_conductor, harness, role, job, session, "
            "holder_token, acquired_at, renewed_at, ttl_seconds, expires_at, lock_token, "
            "lock_acquired_at, lock_run_dir) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "repo/claimed@checkout",
                "node-a",
                None,
                "codex",
                None,
                None,
                "session-claim-1",
                "holder",
                iso(-60),
                iso(-60),
                3600,
                START + 3600,
                None,
                None,
                "/runs/run-claim-1",
            ),
        )

        # Reservations occupy machine slots.
        for row in (
            (
                "res-1",
                "decision-1",
                "session-claim-1",
                "worker-a",
                "seat-alpha",
                "node-a",
                "node-a",
                "active",
                1,
                iso(3600),
                iso(-120),
                iso(-120),
            ),
            (
                "res-expired",
                "decision-old",
                "session-expired",
                "worker-b",
                "seat-beta",
                "node-b",
                "node-b",
                "active",
                1,
                iso(-10),
                iso(-120),
                iso(-120),
            ),
        ):
            conn.execute(
                "INSERT INTO fleet_reservations (reservation_id, decision_id, session_id, machine, seat, "
                "node_id, origin_node, state, accepted, expires_at, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                row,
            )

        # Telemetry rows.
        def telemetry(
            node: str,
            machine: str,
            observed: int,
            ttl: int,
            status: str,
            load: float,
            running: dict,
            usable: list,
            credential: str,
        ) -> None:
            conn.execute(
                "INSERT INTO fleet_machine_telemetry (node_id, machine, observed_at, ttl_seconds, "
                "status, load, running, active_claims, usable_seats, credential_state, observed_id, "
                "updated_at, memory_pressure, swap_pressure) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    node,
                    machine,
                    iso(observed),
                    ttl,
                    status,
                    load,
                    json.dumps(running),
                    "[]",
                    json.dumps(usable),
                    credential,
                    f"obs-{node}",
                    iso(observed),
                    None,
                    None,
                ),
            )

        telemetry(
            "node-a",
            "worker-a",
            -10,
            300,
            "available",
            0.5,
            {"session_ids": ["session-claim-1"], "run_ids": ["run-x"]},
            ["seat-alpha"],
            "ok",
        )
        telemetry(
            "node-b",
            "worker-b",
            -5,
            60,
            "busy",
            1.0,
            {"session_ids": [], "run_ids": []},
            ["seat-alpha", "seat-beta"],
            "stale",
        )
        telemetry(
            "node-c",
            "worker-c",
            -1000,
            300,
            "available",
            0.0,
            {"session_ids": [], "run_ids": []},
            ["seat-alpha"],
            "ok",
        )
        telemetry(
            "node-e",
            "worker-e",
            -10,
            300,
            "available",
            0.25,
            {"session_ids": [], "run_ids": []},
            ["seat-alpha"],
            "ok",
        )
        telemetry(
            "node-f",
            "worker-f",
            -10,
            300,
            "available",
            0.1,
            {"session_ids": [], "run_ids": []},
            ["seat-alpha"],
            "ok",
        )

        # Optional T3 health table.
        fleet_t3_health.ensure_schema(conn)
        for node, offset in (
            ("node-a", -10),
            ("node-b", -500),
            ("node-c", -10),
            ("node-f", -500),
        ):
            conn.execute(
                "INSERT INTO fleet_t3_observations (node_id, last_success_at, last_attempt_at, "
                "updated_at, memory_used) VALUES (?,?,?,?,?)",
                (node, iso(offset), iso(offset), iso(offset), None),
            )

        # Route decisions (one selected, one denied/pending autotick).
        decisions = [
            (
                "decision-1",
                "key-1",
                "digest-1",
                3,
                2,
                current["digest"],
                "node-a",
                "node-a",
                "session-claim-1",
                "t3-fleet",
                "repo/public",
                "general",
                "work-1",
                "worker-a",
                "seat-alpha",
                "res-1",
                "ranked",
                None,
                "{}",
                json.dumps(
                    {
                        "schema": "brigade.fleet_route.v1",
                        "decision_id": "decision-1",
                        "policy_version": 2,
                        "digest": current["digest"],
                        "selected": {"machine": "worker-a", "seat": "seat-alpha"},
                        "reason": "ranked",
                        "candidates": [
                            {
                                "machine": "worker-a",
                                "seat": "seat-alpha",
                                "eligible": True,
                                "reason": None,
                            }
                        ],
                        "work_id": "work-1",
                    }
                ),
                iso(-30),
            ),
            (
                "decision-2",
                "key-2",
                "digest-2",
                7,
                2,
                current["digest"],
                "node-a",
                "node-a",
                "session-denied",
                "t3-fleet",
                "repo/public",
                "general",
                None,
                None,
                None,
                None,
                "no-eligible-machine",
                "override note",
                "{}",
                json.dumps(
                    {
                        "decision_id": "decision-2",
                        "selected": None,
                        "reason": "no-eligible-machine",
                        "candidates": [],
                    }
                ),
                iso(-10),
            ),
        ]
        conn.executemany(
            "INSERT INTO fleet_route_decisions (decision_id, request_key, request_digest, "
            "admission_generation, policy_version, policy_digest, origin, origin_node, session_id, "
            "consumer, repo_identity, workload, work_id, selected_machine, selected_seat, "
            "reservation_id, reason, override_reason, request_document, document, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            decisions,
        )

        # Quota observation for pool-a.
        observation = {
            "observation_id": "quota-obs-1",
            "account_id": "acct-a",
            "pool_id": "pool-a",
            "provider": "provider-a",
            "source": "crossusage-probe",
            "source_ref": "fixture",
            "collected_at": iso(-30),
            "provider_time": None,
            "expires_at": iso(21600),
            "status": "current",
            "windows": [
                {
                    "window_id": "weekly",
                    "label": "Weekly",
                    "used": 10,
                    "limit": 100,
                    "unit": "requests",
                    "resets_at": None,
                    "period_duration_ms": None,
                }
            ],
            "reason": None,
            "overrides_observation_id": None,
        }
        conn.execute(
            "INSERT INTO fleet_quota_observations (observation_id, account_id, pool_id, provider, "
            "source, source_ref, collected_at, provider_time, expires_at, status, digest, document, "
            "raw, overrides_observation_id, reason, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "quota-obs-1",
                "acct-a",
                "pool-a",
                "provider-a",
                "crossusage-probe",
                "fixture",
                iso(-30),
                None,
                iso(21600),
                "current",
                "sha256:" + "0" * 64,
                fleet_model_roster.canonical_json(observation),
                fleet_model_roster.canonical_json(observation),
                None,
                None,
                iso(-20),
            ),
        )

        # Inventory projections and aliases.
        fleet_model_inventory.ensure_schema(conn)

        def models(entries: list) -> str:
            return json.dumps(entries, sort_keys=True)

        projections = [
            (
                "provider-a",
                "agy",
                "acct-generic",
                "obs-pa",
                "cli:agy",
                "complete",
                "ok",
                iso(-60),
                iso(21600),
                models(
                    [
                        {
                            "model_id": "model-a-1",
                            "native_id": "model-a-1",
                            "state": "available",
                        },
                        {
                            "model_id": "model-a-2",
                            "native_id": "model-a-2",
                            "state": "retired",
                        },
                        {
                            "model_id": "model-a-3",
                            "native_id": "model-a-3",
                            "state": "blocked",
                        },
                    ]
                ),
                None,
                "cli_probe",
                iso(-60),
            ),
            (
                "provider-b",
                "browser",
                "acct-browser",
                "obs-pb",
                "manual:browser",
                "complete",
                "ok",
                iso(-60),
                iso(21600),
                models(
                    [
                        {
                            "model_id": "model-b-1",
                            "native_id": "model-b-1",
                            "state": "available",
                        }
                    ]
                ),
                None,
                "manual_browser",
                iso(-60),
            ),
            (
                "provider-c",
                "h1",
                "c1",
                "obs-pc1",
                "cli:agy",
                "complete",
                "ok",
                iso(-60),
                iso(21600),
                models([{"model_id": "model-c-1", "state": "available"}]),
                None,
                "cli_probe",
                iso(-60),
            ),
            (
                "provider-c",
                "h2",
                "c2",
                "obs-pc2",
                "cli:agy",
                "complete",
                "ok",
                iso(-60),
                iso(21600),
                models([{"model_id": "model-c-2", "state": "available"}]),
                None,
                "cli_probe",
                iso(-60),
            ),
            (
                "provider-d",
                "other-harness",
                "acct-other",
                "obs-pd",
                "cli:agy",
                "complete",
                "ok",
                iso(-60),
                iso(21600),
                models([{"model_id": "model-d-1", "state": "available"}]),
                None,
                "cli_probe",
                iso(-60),
            ),
            (
                "provider-e",
                "agy",
                "acct-e",
                "obs-pe",
                "cli:agy",
                "complete",
                "error",
                iso(-60),
                iso(21600),
                "[]",
                "probe-timed-out",
                "cli_probe",
                iso(-60),
            ),
            (
                "provider-f",
                "agy",
                "acct-f",
                "obs-pf",
                "cli:agy",
                "complete",
                "ok",
                iso(-600),
                iso(-60),
                models([{"model_id": "model-f-1", "state": "available"}]),
                None,
                "cli_probe",
                iso(-600),
            ),
            (
                "provider-g",
                "agy",
                "acct-g",
                "obs-pg",
                "cli:agy",
                "partial",
                "ok",
                iso(-60),
                iso(21600),
                models([{"model_id": "model-g-1", "state": "available"}]),
                None,
                "cli_probe",
                iso(-60),
            ),
        ]
        conn.executemany(
            "INSERT INTO fleet_model_inventory_projections (provider, harness, account_id, "
            "observation_id, source, scope, status, captured_at, expires_at, models_json, "
            "error_reason, evidence_type, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            projections,
        )
        conn.execute(
            "INSERT INTO fleet_model_inventory_aliases (provider, canonical_model, native_model, created_at) "
            "VALUES ('provider-a','model-a-alias','model-a-1',?)",
            (iso(-60),),
        )
        # Revoke one node after capturing its token.
        fleet_hub.revoke_node(conn, "node-revoked")
        conn.commit()
        return {
            "node-a": tokens["node-a"],
            "node-b": tokens["node-b"],
            "revoked": tokens["node-revoked"],
        }
    finally:
        conn.close()


def send(hub, method, path, token=None, body=None):
    origin = urlsplit(hub.url)
    connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=30)
    try:
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        connection.request(
            method,
            path,
            body=json.dumps(body).encode() if body is not None else None,
            headers=headers,
        )
        received = connection.getresponse()
        data = received.read()
        return SimpleNamespace(
            status=received.status,
            body=data,
            headers={k.lower(): v for k, v in received.getheaders()},
        )
    finally:
        connection.close()


def send_raw(hub, method, path, token=None, data=b"", headers=None):
    """Send exact request bytes (for malformed-body parity cases)."""
    origin = urlsplit(hub.url)
    connection = http.client.HTTPConnection(origin.hostname, origin.port, timeout=30)
    try:
        request_headers = {"Content-Type": "application/json"}
        if token is not None:
            request_headers["Authorization"] = "Bearer " + token
        if headers:
            request_headers.update(headers)
        connection.request(method, path, body=data, headers=request_headers)
        received = connection.getresponse()
        response_body = received.read()
        return SimpleNamespace(
            status=received.status,
            body=response_body,
            headers={k.lower(): v for k, v in received.getheaders()},
        )
    finally:
        connection.close()


class PolicyReads(unittest.TestCase):
    def test_python_byte_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            template = work / "template.db"
            tokens = seed_db(template)
            hubs = []
            try:
                for native in (False, True):
                    state = work / ("native" if native else "proxy")
                    state.mkdir()
                    shutil.copyfile(template, state / "hub.db")
                    for suffix in ("-wal", "-shm"):
                        extra = Path(str(template) + suffix)
                        if extra.exists():
                            shutil.copyfile(extra, Path(str(state / "hub.db") + suffix))
                    template_text = (
                        f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}} "
                        f"--test-clock-file {clock}"
                    )
                    template_text += (
                        " --route-mode policy=native"
                        if native
                        else " --route-mode policy=proxy"
                    )
                    overrides = None
                    if os.environ.get("BRIGADE_HUB_PYTHON"):
                        overrides = {
                            "BRIGADE_HUB_PYTHON": os.environ["BRIGADE_HUB_PYTHON"]
                        }
                    hubs.append(
                        hc.launch_hub(
                            template_text,
                            brigade=[sys.executable, "-m", "brigade"],
                            state_dir=state,
                            startup_timeout=30,
                            env_overrides=overrides,
                        )
                    )

                def compare(path: str, who):
                    responses = []
                    for hub in hubs:
                        token = {
                            "admin": hub.admin_token,
                            "node-a": tokens["node-a"],
                            "node-b": tokens["node-b"],
                            "revoked": tokens["revoked"],
                            "bogus": "not-a-real-token",
                            "none": None,
                        }[who]
                        responses.append(send(hub, "GET", path, token))
                    case = (path, who)
                    self.assertEqual(
                        responses[0].status,
                        responses[1].status,
                        (case, responses[0].body, responses[1].body),
                    )
                    self.assertEqual(responses[0].body, responses[1].body, case)
                    for header in (
                        "content-type",
                        "cache-control",
                        "referrer-policy",
                    ):
                        self.assertEqual(
                            responses[0].headers.get(header),
                            responses[1].headers.get(header),
                            case,
                        )
                    return responses[1]

                # GET /policy: document, history, validation, auth.
                for who in ("admin", "node-a", "node-b", "revoked", "bogus", "none"):
                    compare("/policy", who)
                    compare("/policy/status", who)
                    compare("/policy/inventory", who)
                compare("/policy?history=1", "admin")
                compare("/policy?history=TRUE&limit=1", "node-a")
                compare("/policy?history=0&limit=999", "admin")
                compare("/policy?limit=abc", "admin")
                compare("/policy?limit=", "admin")
                compare("/policy?limit=%2B2", "admin")
                compare("/policy?history=yes&limit=2", "admin")
                compare("/policy?history=1&limit=501", "admin")
                compare("/policy?history=1&limit=0", "admin")
                compare("/policy/status?all=1", "admin")
                compare("/policy/inventory?ignored=1", "node-a")

                def compare_post(path, who, body):
                    responses = []
                    token_map = {
                        "admin": hubs[0].admin_token,
                        "node-a": tokens["node-a"],
                        "node-b": tokens["node-b"],
                        "revoked": tokens["revoked"],
                        "bogus": "not-a-real-token",
                        "none": None,
                    }
                    for hub in hubs:
                        token = hub.admin_token if who == "admin" else token_map[who]
                        responses.append(send(hub, "POST", path, token, body))
                    case = (path, who, body)
                    self.assertEqual(
                        responses[0].status,
                        responses[1].status,
                        (case, responses[0].body, responses[1].body),
                    )
                    self.assertEqual(responses[0].body, responses[1].body, case)
                    for header in (
                        "content-type",
                        "cache-control",
                        "referrer-policy",
                    ):
                        self.assertEqual(
                            responses[0].headers.get(header),
                            responses[1].headers.get(header),
                            case,
                        )
                    return responses[1]

                def compare_post_raw(path, who, data):
                    responses = []
                    for hub in hubs:
                        token = (
                            hub.admin_token
                            if who == "admin"
                            else tokens["node-a"]
                            if who == "node-a"
                            else None
                        )
                        responses.append(send_raw(hub, "POST", path, token, data))
                    case = (path, who, data)
                    self.assertEqual(
                        responses[0].status,
                        responses[1].status,
                        (case, responses[0].body, responses[1].body),
                    )
                    self.assertEqual(responses[0].body, responses[1].body, case)
                    return responses[1]

                # POST /policy auth ladder, invalid actions and body parsing.
                for who in ("admin", "node-a", "node-b", "revoked", "bogus", "none"):
                    compare_post("/policy", who, {"action": "bogus"})
                compare_post("/policy", "none", {"action": "preview"})
                compare_post("/policy", "node-a", {"action": "preview"})
                compare_post("/policy", "node-a", {"action": "save", "document": {}})
                compare_post("/policy", "admin", {"action": "resolve"})
                compare_post("/policy", "admin", {"action": " resolve "})
                compare_post(
                    "/policy", "node-a", {"action": "resolve", "node_id": "node-b"}
                )
                compare_post(
                    "/policy", "node-a", {"action": "resolve", "node_id": "node-a"}
                )
                compare_post("/policy?token=1", "admin", {"action": "preview"})
                for data in (
                    b"{",
                    b"null",
                    b"[]",
                    b"5",
                    b"",
                    b'{"action":"save","action":}',
                    b'{"action":"preview","document":NaN}',
                ):
                    compare_post_raw("/policy", "admin", data)
                for body in (
                    {},
                    {"action": None},
                    {"action": 5},
                    {"action": "   "},
                    {"action": "x" * 300},
                    {"action": "preview\x01"},
                    {"action": "bogus"},
                ):
                    compare_post("/policy", "admin", body)
                # Unported actions stay on the Python upstream but keep the
                # same bytes and change no state.
                compare_post(
                    "/policy",
                    "admin",
                    {
                        "action": "refresh",
                        "consumer": "t3-fleet",
                        "session_id": "missing",
                    },
                )
                compare_post(
                    "/policy",
                    "node-a",
                    {"action": "resolve", "consumer": "t3-fleet"},
                )
                compare("/policy", "admin")

                # Request logs classify every policy route as the policy family
                # with stable route labels (POST /policy included).
                for hub in hubs:
                    lines = [
                        json.loads(line)
                        for line in hub.log.read_text().splitlines()
                        if line.startswith("{") and '"event":"request"' in line
                    ]
                    seen = {
                        (line["method"], line["route"]): line["family"]
                        for line in lines
                    }
                    for route in ("/policy", "/policy/status", "/policy/inventory"):
                        self.assertEqual(seen.get(("GET", route)), "policy", route)
                    self.assertEqual(seen.get(("POST", "/policy")), "policy")
                    post_lines = [
                        line
                        for line in lines
                        if line["method"] == "POST" and line["route"] == "/policy"
                    ]
                    self.assertTrue(post_lines)
                    self.assertTrue(
                        all(line["family"] == "policy" for line in post_lines)
                    )
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)


def _token_for(hub, tokens, who):
    if who == "admin":
        return hub.admin_token
    if who in ("node-a", "node-b", "revoked"):
        return tokens[who]
    if who == "bogus":
        return "not-a-real-token"
    return None


def launch_policy_pair(work, template, clock, *, allow_admin_writes=False):
    """Launch proxy and native hubs from one copied template, proxy first."""
    hubs, states = [], []
    overrides = None
    if os.environ.get("BRIGADE_HUB_PYTHON"):
        overrides = {"BRIGADE_HUB_PYTHON": os.environ["BRIGADE_HUB_PYTHON"]}
    for native in (False, True):
        state = work / ("native-write" if native else "proxy-write")
        state.mkdir()
        shutil.copyfile(template, state / "hub.db")
        for suffix in ("-wal", "-shm"):
            extra = Path(str(template) + suffix)
            if extra.exists():
                shutil.copyfile(extra, Path(str(state / "hub.db") + suffix))
        template_text = (
            f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}} "
            f"--test-clock-file {clock}"
        )
        template_text += (
            " --route-mode policy=native" if native else " --route-mode policy=proxy"
        )
        if allow_admin_writes:
            template_text += " --allow-admin-writes"
        hubs.append(
            hc.launch_hub(
                template_text,
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=state,
                startup_timeout=30,
                env_overrides=overrides,
            )
        )
        states.append(state)
    return hubs, states


def fresh_write_template(path):
    conn = fleet_hub.init_db(path)
    try:
        tokens = {}
        for node in ("node-a", "node-b", "node-revoked"):
            _, token = fleet_hub.add_node(conn, node, node)
            tokens[node] = token
        fleet_hub.revoke_node(conn, "node-revoked")
        # One idle session (swept by save) and one inside retention (kept).
        for session_id, stamp in (
            ("old-session", "2020-01-01T00:00:00+00:00"),
            ("recent-session", "2025-12-31T00:00:00+00:00"),
        ):
            conn.execute(
                "INSERT INTO fleet_policy_sessions (session_id, consumer, owner_node, repo_identity, "
                "revision, digest, source, loaded_at, refresh_state, updated_at) "
                "VALUES (?, 't3-fleet', 'node-a', 'repo/public', 1, 'sha256:x', 'startup', ?, 'none', ?)",
                (session_id, stamp, stamp),
            )
        conn.commit()
        return tokens
    finally:
        conn.close()


class PolicyAdminWrites(unittest.TestCase):
    def _document(self, *, impl="seat-alpha", model="model-a-1", pinned=False):
        return {
            "schema": fleet_policy.POLICY_SCHEMA,
            "defaults": {
                "roles": {"impl": impl},
                "data": {"allow_training": False},
            },
            "machines": {
                "worker-a": {"os": "linux", "node_id": "node-a", "concurrency": 2},
            },
            "seats": {
                "seat-alpha": {
                    "provider": "provider-a",
                    "model": model,
                    "pinned": pinned,
                },
                "seat-beta": {"provider": "provider-b", "model": "model-b-1"},
            },
            "consumers": {"t3-fleet": {"reload": "refreshable"}},
            "repositories": {"repo/public": {"privacy": "public"}},
        }

    def _compare(
        self,
        hubs,
        tokens,
        method,
        path,
        who,
        body=None,
        raw_data=None,
    ):
        responses = []
        for hub in hubs:
            token = _token_for(hub, tokens, who)
            if raw_data is not None:
                responses.append(send_raw(hub, method, path, token, raw_data))
            else:
                responses.append(send(hub, method, path, token, body))
        case = (method, path, who, body if raw_data is None else raw_data)
        self.assertEqual(
            responses[0].status,
            responses[1].status,
            (case, responses[0].body, responses[1].body),
        )
        self.assertEqual(responses[0].body, responses[1].body, case)
        for header in ("content-type", "cache-control", "referrer-policy"):
            self.assertEqual(
                responses[0].headers.get(header),
                responses[1].headers.get(header),
                case,
            )
        return responses[1]

    def _payload(self, response):
        return json.loads(response.body) if response.body else {}

    def test_admin_writes_byte_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            template = work / "template.db"
            tokens = fresh_write_template(template)
            hubs, states = launch_policy_pair(work, template, clock)
            try:
                first = self._document()
                # Preview, conflict, invalid document and field validation.
                preview = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "preview",
                        "document": first,
                        "expected_version": 1,
                        "reason": "first",
                    },
                )
                payload = self._payload(preview)
                self.assertEqual(preview.status, 200)
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["current_revision"], 1)
                self.assertEqual(payload["next_revision"], 2)
                self.assertTrue(payload["digest"].startswith("sha256:"))

                conflict = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "preview",
                        "document": first,
                        "expected_version": 0,
                        "reason": "stale",
                    },
                )
                payload = self._payload(conflict)
                self.assertFalse(payload["ok"])
                self.assertEqual(
                    payload["errors"][0]["code"], "policy_revision_conflict"
                )

                invalid = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "preview",
                        "document": {"schema": "x"},
                        "expected_version": 1,
                        "reason": "bad",
                    },
                )
                self.assertEqual(
                    self._payload(invalid)["errors"][0]["code"], "invalid_document"
                )
                for body in (
                    {"action": "preview", "document": first, "reason": "x"},
                    {
                        "action": "preview",
                        "document": first,
                        "expected_version": True,
                        "reason": "x",
                    },
                    {
                        "action": "preview",
                        "document": first,
                        "expected_version": 1,
                        "reason": "",
                    },
                    {
                        "action": "preview",
                        "document": first,
                        "expected_version": 1,
                        "reason": "a\u0080b",
                    },
                ):
                    self._compare(hubs, tokens, "POST", "/policy", "admin", body)

                # Save happy path, history and idle-session sweep parity.
                saved = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": first,
                        "expected_version": 1,
                        "reason": " install ",
                    },
                )
                payload = self._payload(saved)
                self.assertEqual(saved.status, 200)
                self.assertEqual(payload["revision"], 2)
                self.assertEqual(payload["parent_revision"], 1)
                self.assertEqual(payload["actor"], "admin")
                self.assertEqual(payload["reason"], "install")
                self.assertEqual(payload["created_at"], iso(0))
                self.assertEqual(
                    payload["document"]["schema"], fleet_policy.POLICY_SCHEMA
                )
                self.assertEqual(
                    payload["digest"], fleet_policy.document_digest(payload["document"])
                )
                self._compare(hubs, tokens, "GET", "/policy", "admin")
                self._compare(hubs, tokens, "GET", "/policy?history=1", "admin")
                session_rows = []
                for state in states:
                    connection = sqlite3.connect(
                        f"file:{state / 'hub.db'}?mode=ro", uri=True
                    )
                    try:
                        rows = connection.execute(
                            "SELECT session_id FROM fleet_policy_sessions ORDER BY session_id"
                        ).fetchall()
                    finally:
                        connection.close()
                    session_rows.append([row[0] for row in rows])
                self.assertEqual(session_rows[0], ["recent-session"])
                self.assertEqual(session_rows[1], ["recent-session"])

                # Save refusals: CAS, invalid document, memory precheck, missing fields.
                stale = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": self._document(impl="seat-beta"),
                        "expected_version": 1,
                        "reason": "stale",
                    },
                )
                self.assertEqual(stale.status, 409)
                self.assertEqual(
                    self._payload(stale)["error"]["code"], "revision-conflict"
                )
                broken = self._document()
                broken["seats"]["seat-alpha"]["speed"] = "fast"
                bad_doc = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": broken,
                        "expected_version": 2,
                        "reason": "broken",
                    },
                )
                self.assertEqual(bad_doc.status, 400)
                self.assertEqual(
                    self._payload(bad_doc)["error"]["code"], "invalid-request"
                )
                memory = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {"action": "save", "document": {"memory": {"auto_apply": True}}},
                )
                self.assertEqual(memory.status, 422)
                self.assertEqual(
                    self._payload(memory)["error"]["code"], "invalid-memory-policy"
                )
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "expected_version": 2,
                        "reason": "missing document",
                    },
                )

                # Pins: change refused, explicit unpin allowed, then model change.
                pinned = self._document(pinned=True)
                pinned_saved = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": pinned,
                        "expected_version": 2,
                        "reason": "pin",
                    },
                )
                self.assertEqual(self._payload(pinned_saved)["revision"], 3)
                changed_pinned = copy.deepcopy(pinned)
                changed_pinned["seats"]["seat-alpha"]["model"] = "model-a-9"
                refused = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": changed_pinned,
                        "expected_version": 3,
                        "reason": "move pinned",
                    },
                )
                self.assertEqual(refused.status, 400)
                self.assertIn(
                    "pinned-seat-change",
                    self._payload(refused)["error"]["message"],
                )
                unpinned = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": first,
                        "expected_version": 3,
                        "reason": "unpin",
                    },
                )
                self.assertEqual(self._payload(unpinned)["revision"], 4)
                changed = self._document(model="model-a-9")
                moved = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": changed,
                        "expected_version": 4,
                        "reason": "change",
                    },
                )
                self.assertEqual(self._payload(moved)["revision"], 5)

                # Rollback happy path, fallback field, unknown and CAS failures.
                rolled = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": 2,
                        "expected_version": 5,
                        "reason": "undo",
                    },
                )
                payload = self._payload(rolled)
                self.assertEqual(rolled.status, 200)
                self.assertEqual(payload["revision"], 6)
                self.assertEqual(payload["parent_revision"], 5)
                self.assertEqual(payload["rolled_back_from"], 5)
                self.assertEqual(payload["restored_revision"], 2)
                self.assertEqual(
                    payload["document"]["seats"]["seat-alpha"]["model"], "model-a-1"
                )
                unknown = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": 99,
                        "expected_version": 6,
                        "reason": "x",
                    },
                )
                self.assertEqual(unknown.status, 400)
                self.assertEqual(
                    self._payload(unknown)["error"]["message"],
                    "fleet policy revision 99 does not exist",
                )
                rolled_conflict = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": 2,
                        "expected_version": 5,
                        "reason": "x",
                    },
                )
                self.assertEqual(rolled_conflict.status, 409)
                self.assertEqual(
                    self._payload(rolled_conflict)["error"]["code"], "revision-conflict"
                )
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {"action": "rollback", "expected_version": 6, "reason": "x"},
                )
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": True,
                        "expected_version": 6,
                        "reason": "x",
                    },
                )
                fallback = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": 0,
                        "to_revision": 2,
                        "expected_version": 6,
                        "reason": "fallback",
                    },
                )
                self.assertEqual(self._payload(fallback)["revision"], 7)
                self.assertEqual(self._payload(fallback)["restored_revision"], 2)

                # Preview scope includes the surviving session.
                scoped = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "preview",
                        "document": self._document(impl="seat-beta"),
                        "expected_version": 7,
                        "reason": "switch impl",
                    },
                )
                payload = self._payload(scoped)
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["affected"]["sessions"], ["recent-session"])
                self._compare(hubs, tokens, "GET", "/policy", "admin")
                self._compare(hubs, tokens, "GET", "/policy?history=1", "admin")
                # Unported shared action still proxies with identical bytes.
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "refresh",
                        "consumer": "t3-fleet",
                        "session_id": "missing",
                    },
                )
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

    def test_rollback_pin_and_change_refused_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            template = work / "template.db"
            conn = fleet_hub.init_db(template)
            try:
                tokens = {}
                for node in ("node-a", "node-b", "node-revoked"):
                    _, token = fleet_hub.add_node(conn, node, node)
                    tokens[node] = token
                fleet_hub.revoke_node(conn, "node-revoked")
                unpinned_doc = self._document(model="model-a-1")
                pinned_doc = self._document(model="model-a-9", pinned=True)

                def insert_revision(revision, document, parent):
                    parsed = fleet_policy.parse_document(document)
                    rendered = fleet_model_roster.canonical_json(parsed)
                    digest = (
                        "sha256:" + hashlib.sha256(rendered.encode("ascii")).hexdigest()
                    )
                    conn.execute(
                        "INSERT INTO fleet_policy_revisions (revision, schema, digest, document, "
                        "actor, reason, created_at, parent_revision) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            revision,
                            fleet_policy.POLICY_SCHEMA,
                            digest,
                            rendered,
                            "fixture",
                            "install policy",
                            iso(0),
                            parent,
                        ),
                    )

                insert_revision(2, unpinned_doc, 1)
                insert_revision(3, pinned_doc, 2)
                conn.execute(
                    "UPDATE fleet_policy_meta SET current_revision=3, updated_at=? WHERE singleton=1",
                    (iso(0),),
                )
                conn.commit()
            finally:
                conn.close()
            hubs, _states = launch_policy_pair(work, template, clock)
            try:
                refused = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "rollback",
                        "revision": 2,
                        "expected_version": 3,
                        "reason": "undo",
                    },
                )
                self.assertEqual(refused.status, 400)
                self.assertIn(
                    "unpin-and-change",
                    self._payload(refused)["error"]["message"],
                )
                self._compare(hubs, tokens, "GET", "/policy", "admin")
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

    def test_allow_admin_writes_node_action_parity(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            template = work / "template.db"
            tokens = fresh_write_template(template)
            hubs, _states = launch_policy_pair(
                work, template, clock, allow_admin_writes=True
            )
            try:
                resolve = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {"action": "resolve"},
                )
                self.assertEqual(resolve.status, 403)
                self.assertIn(
                    "enroll this node with 'brigade fleet nodes add'",
                    self._payload(resolve)["error"]["message"],
                )
                document = self._document()
                preview = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "preview",
                        "document": document,
                        "expected_version": 1,
                        "reason": "first",
                    },
                )
                self.assertEqual(preview.status, 200)
                self.assertTrue(self._payload(preview)["ok"])
                saved = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "document": document,
                        "expected_version": 1,
                        "reason": "first",
                    },
                )
                self.assertEqual(self._payload(saved)["revision"], 2)
                node_resolve = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {"action": "resolve", "consumer": "t3-fleet"},
                )
                self.assertEqual(node_resolve.status, 400)
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {"action": "save", "document": document},
                )
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "refresh",
                        "consumer": "t3-fleet",
                        "session_id": "missing",
                    },
                )
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

    def test_status_worklore_burn_parity_and_default_native_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            template = work / "template.db"
            tokens = seed_db(template)

            def insert_item(
                conn,
                work_id,
                *,
                status="ready",
                burn_eligible=1,
                burn_rank=10,
                execution_mode="autonomous",
                acceptance='["passes"]',
                blocker=None,
                review_after=None,
                attempt_count=0,
            ):
                conn.execute(
                    "INSERT INTO work_items (work_id, title, description, kind, scope, status, "
                    "priority, burn_eligible, burn_rank, token_appetite, execution_mode, "
                    "acceptance_json, blocker, review_after, spend_by, ready_at, attempt_count, "
                    "version, created_at, updated_at, archived_at) "
                    "VALUES (?, ?, 'desc', 'task', NULL, ?, 'normal', ?, ?, 'medium', ?, ?, ?, ?, "
                    "NULL, ?, ?, 1, ?, ?, NULL)",
                    (
                        work_id,
                        work_id,
                        status,
                        burn_eligible,
                        burn_rank,
                        execution_mode,
                        acceptance,
                        blocker,
                        review_after,
                        iso(-3600),
                        attempt_count,
                        iso(-3600),
                        iso(-3600),
                    ),
                )

            from brigade import worklore_edges

            conn = sqlite3.connect(template)
            try:
                worklore_edges.ensure_schema(conn)
                insert_item(conn, "work-eligible", burn_rank=1)
                insert_item(conn, "work-not-ready", status="draft", burn_rank=2)
                insert_item(conn, "work-not-eligible", burn_eligible=0, burn_rank=3)
                insert_item(conn, "work-no-accept", acceptance="[]", burn_rank=4)
                insert_item(conn, "work-manual", execution_mode="manual", burn_rank=5)
                insert_item(conn, "work-blocker", blocker="waiting", burn_rank=6)
                insert_item(conn, "work-attempts", attempt_count=2, burn_rank=7)
                insert_item(conn, "work-future", review_after=iso(3600), burn_rank=8)
                insert_item(conn, "work-dep-blocked", burn_rank=9)
                conn.execute(
                    "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
                    "VALUES ('edge-1', 'work-not-ready', 'work-dep-blocked', 'blocks', ?)",
                    (iso(-1800),),
                )
                conn.commit()
            finally:
                conn.close()

            overrides = None
            if os.environ.get("BRIGADE_HUB_PYTHON"):
                overrides = {"BRIGADE_HUB_PYTHON": os.environ["BRIGADE_HUB_PYTHON"]}

            hubs = []
            try:
                # Proxy hub pins policy=proxy; default hub passes no --route-mode flags at all.
                for name, extra in (
                    ("proxy", " --route-mode policy=proxy --route-mode work=proxy"),
                    ("default", ""),
                ):
                    state = work / name
                    state.mkdir()
                    shutil.copyfile(template, state / "hub.db")
                    for suffix in ("-wal", "-shm"):
                        src = Path(str(template) + suffix)
                        if src.exists():
                            shutil.copyfile(src, Path(str(state / "hub.db") + suffix))
                    cmd = (
                        f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}} "
                        f"--test-clock-file {clock}{extra}"
                    )
                    hubs.append(
                        hc.launch_hub(
                            cmd,
                            brigade=[sys.executable, "-m", "brigade"],
                            state_dir=state,
                            startup_timeout=30,
                            env_overrides=overrides,
                        )
                    )

                for who in ("admin", "node-a", "revoked", "bogus", "none"):
                    res = self._compare(hubs, tokens, "GET", "/policy/status", who)
                    if who in ("admin", "node-a"):
                        self.assertEqual(res.status, 200)
                        queue = self._payload(res)["queue"]
                        self.assertTrue(queue["complete"])
                        self.assertEqual(queue["eligible_count"], 1)
                        self.assertEqual(queue["queued_count"], 1)
                        reasons = {entry["reason"]: entry["count"] for entry in queue["blocked"]}
                        self.assertEqual(
                            reasons,
                            {
                                "acceptance-required": 1,
                                "not-ready": 1,
                                "not-eligible": 1,
                                "manual-mode": 1,
                                "blocker": 1,
                                "attempt-limit": 1,
                                "review-after": 1,
                                "open-blockers": 1,
                            },
                        )

                # Incomplete scan (>50 eligible items) leaves counts null in both engines.
                for state_name in ("proxy", "default"):
                    conn = sqlite3.connect(work / state_name / "hub.db")
                    try:
                        for i in range(52):
                            insert_item(conn, f"work-extra-{i:03d}", burn_rank=100 + i)
                        conn.commit()
                    finally:
                        conn.close()
                paged = self._compare(hubs, tokens, "GET", "/policy/status", "admin")
                self.assertEqual(paged.status, 200)
                paged_queue = self._payload(paged)["queue"]
                self.assertFalse(paged_queue["complete"])
                self.assertIsNone(paged_queue["eligible_count"])
                self.assertIsNone(paged_queue["queued_count"])

                # Malformed acceptance_json fails closed identically in both engines.
                for state_name in ("proxy", "default"):
                    conn = sqlite3.connect(work / state_name / "hub.db")
                    try:
                        conn.execute(
                            "UPDATE work_items SET acceptance_json='not-json' WHERE work_id='work-eligible'"
                        )
                        conn.commit()
                    finally:
                        conn.close()
                broken = self._compare(hubs, tokens, "GET", "/policy/status", "admin")
                self.assertEqual(broken.status, 200)
                broken_queue = self._payload(broken)["queue"]
                self.assertFalse(broken_queue["complete"])
                self.assertIsNone(broken_queue["eligible_count"])
                self.assertEqual(broken_queue["blocked"], [])
                self.assertEqual(broken_queue["pending_autotick"], [])
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

            # Prove no-flag startup serves policy/status (with non-empty work_items)
            # and work routes natively without touching an unreachable upstream,
            # while explicit =proxy overrides still proxy (502 upstream-down).
            dead_hubs = []
            try:
                for name, extra in (
                    ("dead-default", ""),
                    ("dead-proxy", " --route-mode policy=proxy --route-mode work=proxy"),
                ):
                    state = work / name
                    state.mkdir()
                    shutil.copyfile(template, state / "hub.db")
                    cmd = (
                        f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}} "
                        f"--test-clock-file {clock} --upstream http://127.0.0.1:1{extra}"
                    )
                    dead_hubs.append(
                        hc.launch_hub(
                            cmd,
                            brigade=[sys.executable, "-m", "brigade"],
                            state_dir=state,
                            startup_timeout=30,
                            env_overrides={
                                **(overrides or {}),
                                "BRIGADE_WORKLORE_ENABLED": "1",
                            },
                        )
                    )
                default_hub, proxy_hub = dead_hubs
                status_native = send(default_hub, "GET", "/policy/status", default_hub.admin_token)
                self.assertEqual(status_native.status, 200, status_native.body)
                self.assertTrue(self._payload(status_native)["queue"]["complete"])
                self.assertEqual(self._payload(status_native)["queue"]["eligible_count"], 1)

                work_native = send(default_hub, "GET", "/work/items", default_hub.admin_token)
                self.assertEqual(work_native.status, 200, work_native.body)

                status_proxied = send(proxy_hub, "GET", "/policy/status", proxy_hub.admin_token)
                self.assertEqual(status_proxied.status, 502, status_proxied.body)
                work_proxied = send(proxy_hub, "GET", "/work/items", proxy_hub.admin_token)
                self.assertEqual(work_proxied.status, 502, work_proxied.body)
            finally:
                for hub in dead_hubs:
                    hc.stop_hub(hub)


class PolicyRuntimeActionsAndOwners(unittest.TestCase):
    """H2 live Python-vs-Rust parity for remaining POST /policy actions and GET /owners."""

    def _compare(self, hubs, tokens, method, path, who, body=None, *, normalize=None):
        proxy, native = hubs
        left_token = (
            proxy.admin_token
            if who == "admin"
            else (None if who == "none" else tokens.get(who, "bogus-token"))
        )
        right_token = (
            native.admin_token
            if who == "admin"
            else (None if who == "none" else tokens.get(who, "bogus-token"))
        )
        payload = json.loads(body.decode("utf-8")) if isinstance(body, bytes) else body
        left = send(proxy, method, path, left_token, payload)
        right = send(native, method, path, right_token, payload)
        self.assertEqual(
            left.status,
            right.status,
            f"{method} {path} ({who}) status mismatch: proxy={left.status} ({left.body!r}) "
            f"native={right.status} ({right.body!r})",
        )
        if normalize is not None:
            l_obj = normalize(json.loads(left.body.decode("utf-8")))
            r_obj = normalize(json.loads(right.body.decode("utf-8")))
            self.assertEqual(
                l_obj,
                r_obj,
                f"{method} {path} ({who}) normalized mismatch:\nproxy ={l_obj!r}\nnative={r_obj!r}",
            )
            # Also verify exact key order on top-level object.
            self.assertEqual(list(l_obj.keys()), list(r_obj.keys()))
        else:
            self.assertEqual(
                left.body,
                right.body,
                f"{method} {path} ({who}) byte mismatch:\nproxy ={left.body!r}\nnative={right.body!r}",
            )
        return left, right

    def test_owners_and_runtime_actions_parity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="brigade-policy-h2-") as tmp:
            work = Path(tmp)
            template = work / "template.db"
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            tokens = fresh_write_template(template)
            hubs, _states = launch_policy_pair(work, template, clock)
            try:
                # 1. GET /owners across all auth states (including missing bearer -> plain 401)
                for who in ("admin", "node-a", "revoked", "bogus", "none"):
                    self._compare(hubs, tokens, "GET", "/owners", who)

                # 2. telemetry-observe (node-a)
                telem_body = json.dumps(
                    {
                        "action": "telemetry-observe",
                        "observed_at": "2026-06-01T11:59:50+00:00",
                        "ttl_seconds": 90,
                        "status": "ready",
                        "load": 0.25,
                        "usable_seats": ["codex-main"],
                        "credential_state": "ok",
                    }
                ).encode("utf-8")
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    telem_body,
                    normalize=lambda d: {**d, "observed_id": "<id>"},
                )

                # 3. projects-observe (node-a)
                proj_body = json.dumps(
                    {
                        "action": "projects-observe",
                        "environment_id": "env-a",
                        "observed_at": "2026-06-01T11:59:55+00:00",
                        "ttl_seconds": 300,
                        "projects": [
                            {
                                "project_id": "proj-1",
                                "repo_key": "github.com/org/repo",
                            }
                        ],
                    }
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "node-a", proj_body)

                # 4. t3-observe (node-a)
                t3_body = json.dumps(
                    {
                        "action": "t3-observe",
                        "observed_at": "2026-06-01T11:59:55+00:00",
                        "status": "ok",
                        "memory_used": 0.35,
                    }
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "node-a", t3_body)

                # 5. place (read-only advisory placement)
                place_body = json.dumps(
                    {"action": "place", "repo": "github.com/org/repo"}
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "node-a", place_body)

                # 6. work-next (read-only)
                work_next_body = json.dumps(
                    {"action": "work-next", "consumer": "brigade-run", "workload": "general"}
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "node-a", work_next_body)

                # 7. resolve -> prepare -> acknowledge -> refresh
                resolve_body = json.dumps(
                    {
                        "action": "resolve",
                        "consumer": "brigade-run",
                        "session_id": "sess-h2-1",
                        "origin": "node-a",
                    }
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "node-a", resolve_body)

                prepare_body = json.dumps(
                    {
                        "action": "prepare",
                        "consumer": "brigade-run",
                        "session_id": "sess-h2-1",
                        "origin": "node-a",
                    }
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "node-a", prepare_body)

                ack_body = json.dumps(
                    {
                        "action": "acknowledge",
                        "consumer": "brigade-run",
                        "session_id": "sess-h2-1",
                        "origin": "node-a",
                    }
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "node-a", ack_body)

                refresh_body = json.dumps(
                    {
                        "action": "refresh",
                        "consumer": "brigade-run",
                        "session_id": "sess-h2-1",
                    }
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "admin", refresh_body)

                # 8. quota-ingest (error parity when pool does not exist)
                quota_body = json.dumps(
                    {
                        "action": "quota-ingest",
                        "observations": [
                            {
                                "pool_id": "nonexistent-pool",
                                "provider": "openai",
                                "account_id": "acct-1",
                                "source": "operator",
                                "collected_at": "2026-06-01T11:59:50+00:00",
                                "expires_at": "2026-06-01T13:00:00+00:00",
                                "status": "current",
                                "windows": [
                                    {
                                        "window_id": "daily",
                                        "label": "Daily",
                                        "used": 10,
                                        "limit": 100,
                                        "unit": "percent",
                                    }
                                ],
                                "reason": "manual check",
                            }
                        ],
                    }
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "admin", quota_body)

                # 9. inventory-ingest (admin manual-browser)
                inv_body = json.dumps(
                    {
                        "action": "inventory-ingest",
                        "provider": "openai",
                        "source_type": "manual-browser",
                        "collected_at": "2026-06-01T11:59:50+00:00",
                        "models": [{"model_id": "gpt-5", "status": "active"}],
                    }
                ).encode("utf-8")
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    inv_body,
                    normalize=lambda d: {
                        **d,
                        "observation_id": "<id>" if "observation_id" in d else None,
                    },
                )

                # 10. route (denied or selected) + reservation error parity + delegation error parity
                route_body = json.dumps(
                    {
                        "action": "route",
                        "consumer": "brigade-run",
                        "session_id": "sess-route-1",
                        "origin": "node-a",
                        "workload": "general",
                    }
                ).encode("utf-8")
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    route_body,
                    normalize=lambda d: {
                        **d,
                        "decision_id": "<dec>",
                        "reservation_id": "<rsv>" if d.get("reservation_id") else None,
                    },
                )

                for res_action in ("reservation-accept", "reservation-renew", "reservation-release"):
                    res_body = json.dumps(
                        {
                            "action": res_action,
                            "reservation_id": "rsv-missing",
                            "decision_id": "dec-missing",
                            "session_id": "sess-missing",
                        }
                    ).encode("utf-8")
                    self._compare(hubs, tokens, "POST", "/policy", "node-a", res_body)

                deleg_show = json.dumps(
                    {"action": "delegation-show", "delegation_id": "del-missing"}
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "node-a", deleg_show)

                deleg_create = json.dumps(
                    {
                        "action": "delegation-create",
                        "consumer": "brigade-run",
                        "session_id": "sess-del-1",
                        "decision_id": "dec-missing",
                        "reservation_id": "rsv-missing",
                        "target_machine": "mac-a",
                    }
                ).encode("utf-8")
                self._compare(hubs, tokens, "POST", "/policy", "node-a", deleg_create)
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

            # Dead-upstream proof: GET /owners and runtime POST actions work natively
            # with unreachable upstream, while --route-mode policy=proxy returns 502.
            dead_hubs = []
            try:
                for name, extra in (
                    ("dead-h2-native", ""),
                    ("dead-h2-proxy", " --route-mode policy=proxy"),
                ):
                    state = work / name
                    state.mkdir()
                    shutil.copyfile(template, state / "hub.db")
                    cmd = (
                        f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}} "
                        f"--test-clock-file {clock} --upstream http://127.0.0.1:1{extra}"
                    )
                    dead_hubs.append(
                        hc.launch_hub(
                            cmd,
                            brigade=[sys.executable, "-m", "brigade"],
                            state_dir=state,
                            startup_timeout=30,
                        )
                    )
                native_hub, proxy_hub = dead_hubs
                owners_native = send(native_hub, "GET", "/owners", native_hub.admin_token)
                self.assertEqual(owners_native.status, 200, owners_native.body)
                owners_proxied = send(proxy_hub, "GET", "/owners", proxy_hub.admin_token)
                self.assertEqual(owners_proxied.status, 502, owners_proxied.body)

                wn_body = {"action": "work-next"}
                wn_native = send(native_hub, "POST", "/policy", tokens["node-a"], wn_body)
                self.assertEqual(wn_native.status, 200, wn_native.body)
                wn_proxied = send(proxy_hub, "POST", "/policy", tokens["node-a"], wn_body)
                self.assertEqual(wn_proxied.status, 502, wn_proxied.body)
            finally:
                for hub in dead_hubs:
                    hc.stop_hub(hub)

    def test_full_routing_reservation_delegation_quota_lifecycle_parity(self) -> None:
        """Full happy-path lifecycle parity with an active policy document, routing,
        quota pool, reservations, delegations, placement recommendation, and owners."""
        with tempfile.TemporaryDirectory(prefix="brigade-policy-h2-life-") as tmp:
            work = Path(tmp)
            template = work / "template.db"
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            tokens = fresh_write_template(template)
            hubs, _states = launch_policy_pair(work, template, clock)
            try:
                from datetime import datetime, timezone

                obs_iso = datetime.fromtimestamp(START - 5, tz=timezone.utc).isoformat()
                exp_iso = datetime.fromtimestamp(START + 3600, tz=timezone.utc).isoformat()

                # Save a rich policy with routing enabled, machine mac-a (node-a),
                # seat codex-main bound to pool-a, and consumer brigade-run.
                doc = {
                    "schema": "brigade.fleet_policy.v1",
                    "defaults": {
                        "roles": {"impl": "codex-main"},
                        "data": {"allow_training": False},
                    },
                    "machines": {
                        "mac-a": {
                            "node_id": "node-a",
                            "enabled": True,
                            "draining": False,
                            "concurrency": 2,
                            "os": "linux",
                            "capabilities": ["docker"],
                            "t3_environment_id": "env-a",
                        },
                        "mac-b": {
                            "node_id": "node-b",
                            "enabled": True,
                            "draining": False,
                            "concurrency": 1,
                            "os": "macos",
                        },
                    },
                    "seats": {
                        "codex-main": {
                            "provider": "openai",
                            "model": "gpt-5",
                            "enabled": True,
                            "concurrency": 2,
                            "quota_pool": "pool-a",
                            "eligible_machines": ["mac-a"],
                            "bindings": {"t3_fleet": {"instance_id": "inst-1"}},
                        }
                    },
                    "consumers": {
                        "brigade-run": {
                            "reload": "refreshable",
                        },
                        "t3-fleet": {
                            "reload": "refreshable",
                        },
                    },
                    "repositories": {},
                    "routing": {
                        "enabled": True,
                        "reservation_ttl_seconds": 120,
                        "telemetry_ttl_seconds": 90,
                        "workload_requirements": {
                            "general": {"os": "linux", "capabilities": ["docker"]},
                        },
                        "quota_pools": {
                            "pool-a": {
                                "provider": "openai",
                                "account_id": "acct-1",
                                "reserve_percent": 10,
                                "collector_node": "node-a",
                            }
                        },
                    },
                }
                save_l, save_r = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "expected_version": 1,
                        "reason": "seed H2 routing policy",
                        "document": doc,
                    },
                )
                self.assertEqual(save_l.status, 200, save_l.body)

                # Observe telemetry, projects, and T3 health on node-a.
                t_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "telemetry-observe",
                        "node_id": "node-a",
                        "observed_at": obs_iso,
                        "ttl_seconds": 90,
                        "status": "available",
                        "load": 0.2,
                        "usable_seats": ["codex-main"],
                        "credential_state": "ok",
                    },
                    normalize=lambda d: {**d, "observed_id": "<id>"},
                )
                self.assertEqual(t_l.status, 200, t_l.body)

                p_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "projects-observe",
                        "node_id": "node-a",
                        "environment_id": "env-a",
                        "observed_at": obs_iso,
                        "ttl_seconds": 300,
                        "projects": [
                            {"project_id": "proj-1", "repo_key": "github.com/org/repo"}
                        ],
                    },
                )
                self.assertEqual(p_l.status, 200, p_l.body)

                t3_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "t3-observe",
                        "node_id": "node-a",
                        "ok": True,
                        "memory_used": 0.25,
                    },
                )
                self.assertEqual(t3_l.status, 200, t3_l.body)

                # Quota ingest for pool-a (collector node).
                q_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "quota-ingest",
                        "collected_at": obs_iso,
                        "observations": [
                            {
                                "observation_id": "qobs-1",
                                "pool_id": "pool-a",
                                "provider": "openai",
                                "account_id": "acct-1",
                                "source": "crossusage-probe",
                                "collected_at": obs_iso,
                                "expires_at": exp_iso,
                                "status": "current",
                                "windows": [
                                    {
                                        "window_id": "daily",
                                        "label": "Daily",
                                        "used": 10,
                                        "limit": 100,
                                        "unit": "percent",
                                    }
                                ],
                            }
                        ],
                    },
                )
                self.assertEqual(q_l.status, 200, q_l.body)

                # Place should now recommend mac-a with exact byte parity!
                pl_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {"action": "place", "repo": "github.com/org/repo"},
                )
                self.assertEqual(pl_l.status, 200, pl_l.body)
                self.assertEqual(json.loads(pl_l.body)["status"], "recommended")

                # Route from node-b selecting remote mac-a (node-a) / codex-main.
                rt_l, rt_r = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-b",
                    {
                        "action": "route",
                        "consumer": "brigade-run",
                        "session_id": "sess-life-1",
                        "origin": "mac-b",
                        "workload": "general",
                        "repo_identity": "github.com/org/repo",
                    },
                    normalize=lambda d: {
                        **d,
                        "decision_id": "<dec>",
                        "reservation_id": "<rsv>",
                    },
                )
                self.assertEqual(rt_l.status, 200, rt_l.body)
                rt_l_obj = json.loads(rt_l.body)
                rt_r_obj = json.loads(rt_r.body)
                self.assertEqual(rt_l_obj["reason"], "selected")

                # Accept, renew, create/show delegation, then release (using each hub's minted ids).
                proxy_hub, native_hub = hubs
                for action in ("reservation-accept", "reservation-renew"):
                    l_res = send(
                        proxy_hub,
                        "POST",
                        "/policy",
                        tokens["node-a"],
                        {
                            "action": action,
                            "reservation_id": rt_l_obj["reservation_id"],
                            "decision_id": rt_l_obj["decision_id"],
                            "session_id": "sess-life-1",
                        },
                    )
                    r_res = send(
                        native_hub,
                        "POST",
                        "/policy",
                        tokens["node-a"],
                        {
                            "action": action,
                            "reservation_id": rt_r_obj["reservation_id"],
                            "decision_id": rt_r_obj["decision_id"],
                            "session_id": "sess-life-1",
                        },
                    )
                    self.assertEqual(l_res.status, 200, l_res.body)
                    self.assertEqual(r_res.status, 200, r_res.body)
                    l_d = json.loads(l_res.body)
                    r_d = json.loads(r_res.body)
                    self.assertEqual(list(l_d.keys()), list(r_d.keys()))
                    self.assertEqual(l_d["state"], r_d["state"])
                    self.assertEqual(l_d["expires_at"], r_d["expires_at"])

                # Delegation create + show (from origin node-b targeting remote mac-a / node-a).
                dl_l = send(
                    proxy_hub,
                    "POST",
                    "/policy",
                    tokens["node-b"],
                    {
                        "action": "delegation-create",
                        "parent_request_id": "req-parent-1",
                        "source_revision": "0123456789abcdef0123456789abcdef01234567",
                        "decision_id": rt_l_obj["decision_id"],
                    },
                )
                dl_r = send(
                    native_hub,
                    "POST",
                    "/policy",
                    tokens["node-b"],
                    {
                        "action": "delegation-create",
                        "parent_request_id": "req-parent-1",
                        "source_revision": "0123456789abcdef0123456789abcdef01234567",
                        "decision_id": rt_r_obj["decision_id"],
                    },
                )
                self.assertEqual(dl_l.status, 200, dl_l.body)
                self.assertEqual(dl_r.status, 200, dl_r.body)
                dl_l_d = json.loads(dl_l.body)
                dl_r_d = json.loads(dl_r.body)
                self.assertEqual(list(dl_l_d.keys()), list(dl_r_d.keys()))
                self.assertEqual(dl_l_d["schema"], dl_r_d["schema"])
                self.assertEqual(dl_l_d["origin_node"], dl_r_d["origin_node"])
                self.assertEqual(dl_l_d["target_node"], dl_r_d["target_node"])

                ds_l = send(
                    proxy_hub,
                    "POST",
                    "/policy",
                    tokens["node-b"],
                    {"action": "delegation-show", "delegation_id": dl_l_d["delegation_id"]},
                )
                ds_r = send(
                    native_hub,
                    "POST",
                    "/policy",
                    tokens["node-b"],
                    {"action": "delegation-show", "delegation_id": dl_r_d["delegation_id"]},
                )
                self.assertEqual(ds_l.status, 200, ds_l.body)
                self.assertEqual(ds_r.status, 200, ds_r.body)
                self.assertEqual(list(json.loads(ds_l.body).keys()), list(json.loads(ds_r.body).keys()))

                # GET /owners now includes the active delegation holding!
                self._compare(
                    hubs,
                    tokens,
                    "GET",
                    "/owners",
                    "admin",
                    normalize=lambda d: {
                        **d,
                        "owners": [
                            {
                                **o,
                                "holdings": [
                                    {**h, "ref": "<ref>"} for h in o.get("holdings", [])
                                ],
                            }
                            for o in d.get("owners", [])
                        ],
                        "unassigned": [
                            {**h, "ref": "<ref>"} for h in d.get("unassigned", [])
                        ],
                    },
                )

                # Release reservation.
                rel_l = send(
                    proxy_hub,
                    "POST",
                    "/policy",
                    tokens["node-a"],
                    {
                        "action": "reservation-release",
                        "reservation_id": rt_l_obj["reservation_id"],
                        "decision_id": rt_l_obj["decision_id"],
                        "session_id": "sess-life-1",
                    },
                )
                rel_r = send(
                    native_hub,
                    "POST",
                    "/policy",
                    tokens["node-a"],
                    {
                        "action": "reservation-release",
                        "reservation_id": rt_r_obj["reservation_id"],
                        "decision_id": rt_r_obj["decision_id"],
                        "session_id": "sess-life-1",
                    },
                )
                self.assertEqual(rel_l.status, 200, rel_l.body)
                self.assertEqual(rel_r.status, 200, rel_r.body)
                self.assertEqual(json.loads(rel_l.body)["state"], "released")
                self.assertEqual(json.loads(rel_r.body)["state"], "released")

                # Resolve -> Prepare -> Acknowledge -> Refresh on the active policy.
                res_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "resolve",
                        "consumer": "t3-fleet",
                        "session_id": "sess-life-2",
                        "origin": "mac-a",
                    },
                )
                self.assertEqual(res_l.status, 200, res_l.body)
                prep_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "prepare",
                        "consumer": "t3-fleet",
                        "session_id": "sess-life-2",
                        "origin": "mac-a",
                        "provider": "openai",
                        "model": "gpt-5",
                        "instance_id": "inst-1",
                    },
                )
                self.assertEqual(prep_l.status, 200, prep_l.body)
                prep_obj = json.loads(prep_l.body)
                ack_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "acknowledge",
                        "consumer": "t3-fleet",
                        "session_id": "sess-life-2",
                        "origin": "mac-a",
                        "version": prep_obj["version"],
                        "digest": prep_obj["digest"],
                        "context_hash": prep_obj["context_hash"],
                    },
                )
                self.assertEqual(ack_l.status, 200, ack_l.body)
                ref_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "refresh",
                        "consumer": "t3-fleet",
                        "session_id": "sess-life-2",
                    },
                )
                self.assertEqual(ref_l.status, 200, ref_l.body)
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)

    def test_helium_review_regression_parity(self) -> None:
        """Targeted Python-vs-Rust parity regressions for work-next CandidateChecks,
        quota provider_time/future-skew/precedence, default 300s TTLs, malformed
        fleet_node_projects filtering, and falsy alias fallbacks."""
        from datetime import datetime, timezone

        with tempfile.TemporaryDirectory(prefix="brigade-policy-helium-") as tmp:
            work = Path(tmp)
            template = work / "template.db"
            clock = work / "clock"
            clock.write_text(str(START), encoding="utf-8")
            tokens = fresh_write_template(template)

            obs_iso = datetime.fromtimestamp(START - 5, tz=timezone.utc).isoformat()
            obs_fresh = datetime.fromtimestamp(START - 2, tz=timezone.utc).isoformat()
            pt_stale = datetime.fromtimestamp(START - 600, tz=timezone.utc).isoformat()
            exp_iso = datetime.fromtimestamp(START + 3600, tz=timezone.utc).isoformat()
            now_z = datetime.fromtimestamp(START - 60, tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )

            # Seed work_items + work_edges (open-blocker dependency) and a malformed
            # fleet_node_projects row into the shared template DB before starting both hubs.
            from brigade import worklore_edges

            c = sqlite3.connect(template)
            try:
                worklore_edges.ensure_schema(c)
                c.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS fleet_node_projects (
                        node_id TEXT NOT NULL,
                        environment_id TEXT NOT NULL,
                        project_id TEXT NOT NULL,
                        repo_key TEXT NOT NULL,
                        observed_at TEXT NOT NULL,
                        ttl_seconds INTEGER NOT NULL,
                        updated_at TEXT NOT NULL,
                        bound INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (node_id, project_id)
                    );
                    CREATE TABLE IF NOT EXISTS fleet_node_project_snapshots (
                        node_id TEXT NOT NULL PRIMARY KEY,
                        environment_id TEXT NOT NULL,
                        observed_at TEXT NOT NULL,
                        ttl_seconds INTEGER NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS fleet_node_projects_repo
                        ON fleet_node_projects (repo_key);
                    """
                )
                for wid, title, status, rank in [
                    ("w-blocker", "Blocker", "open", 1),
                    ("w-blocked", "Blocked", "ready", 2),
                    ("w-ready", "Ready", "ready", 3),
                ]:
                    c.execute(
                        "INSERT INTO work_items "
                        "(work_id, title, description, kind, scope, status, priority, "
                        "burn_eligible, burn_rank, token_appetite, execution_mode, "
                        "acceptance_json, blocker, review_after, spend_by, ready_at, "
                        "attempt_count, version, created_at, updated_at, archived_at) VALUES "
                        "(?, ?, 'desc', 'task', NULL, ?, 'p1', 1, ?, 'small', 'autonomous', "
                        "'[\"done\"]', NULL, NULL, NULL, ?, 0, 1, ?, ?, NULL)",
                        (wid, title, status, rank, now_z, now_z, now_z),
                    )
                c.execute(
                    "INSERT INTO work_edges (edge_id, source_work_id, target_work_id, edge_type, created_at) "
                    "VALUES ('e-1','w-blocker','w-blocked','blocks',?)",
                    (now_z,),
                )
                c.execute(
                    "INSERT INTO fleet_node_projects "
                    "(node_id, environment_id, project_id, repo_key, observed_at, ttl_seconds, updated_at) "
                    "VALUES ('node-a','env-a','bad proj id','github.com/org/repo',?,300,?)",
                    (obs_iso, obs_iso),
                )
                c.commit()
            finally:
                c.close()

            hubs, _states = launch_policy_pair(work, template, clock)
            try:
                # 1) Save policy with 2 quota windows and NO explicit reservation/telemetry TTLs
                #    so default 300s TTLs are exercised.
                doc = {
                    "schema": "brigade.fleet_policy.v1",
                    "defaults": {
                        "roles": {"impl": "codex-main"},
                        "data": {"allow_training": False},
                    },
                    "machines": {
                        "mac-a": {
                            "node_id": "node-a",
                            "os": "macos",
                            "concurrency": 2,
                            "enabled": True,
                            "t3_environment_id": "env-a",
                        }
                    },
                    "seats": {
                        "codex-main": {
                            "provider": "openai",
                            "model": "gpt-5",
                            "effort": "high",
                            "enabled": True,
                            "concurrency": 2,
                            "quota_pool": "pool-a",
                            "eligible_machines": ["mac-a"],
                            "bindings": {
                                "t3_fleet": {
                                    "instance_id": "inst-1",
                                }
                            },
                        }
                    },
                    "consumers": {"t3-fleet": {"reload": "restart-required"}},
                    "repositories": {
                        "github.com/org/repo": {"eligible_machines": ["mac-a"]}
                    },
                    "routing": {
                        "enabled": True,
                        "workload_requirements": {
                            "general": {"os": "macos"},
                        },
                        "quota_pools": {
                            "pool-a": {
                                "provider": "openai",
                                "account_id": "acct-1",
                                "collector_node": "node-a",
                            }
                        },
                    },
                }
                sv_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "admin",
                    {
                        "action": "save",
                        "expected_version": 1,
                        "reason": "helium regressions",
                        "document": doc,
                    },
                )
                self.assertEqual(sv_l.status, 200, sv_l.body)

                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "telemetry-observe",
                        "node_id": "node-a",
                        "observed_at": obs_iso,
                        "status": "available",
                        "load": 0.1,
                        "credential_state": "ok",
                        "usable_seats": ["codex-main"],
                    },
                )

                # 2) work-next with open-blocker dependency edge: blocked item is skipped
                #    with bucket "open-blockers" and unblocked item is returned.
                wn_l, wn_r = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {"action": "work-next", "consumer": "t3-fleet", "workload": "general"},
                )
                self.assertEqual(wn_l.status, 200, wn_l.body)
                wn_obj = json.loads(wn_l.body)
                self.assertEqual(wn_obj["work_id"], "w-ready")
                buckets = {item["work_id"]: item["bucket"] for item in wn_obj["considered"]}
                self.assertEqual(buckets.get("w-blocked"), "open-blockers")
                self.assertEqual(wn_l.body, wn_r.body)

                # 3) Mixed quota-exhausted (5h current 99/100) + quota-unknown (7d status=unknown)
                #    -> seat-quota-unknown takes precedence over seat-quota-exhausted.
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "quota-ingest",
                        "collected_at": obs_iso,
                        "observations": [
                            {
                                "observation_id": "q-mix-5h",
                                "pool_id": "pool-a",
                                "provider": "openai",
                                "account_id": "acct-1",
                                "source": "crossusage-probe",
                                "collected_at": obs_iso,
                                "expires_at": exp_iso,
                                "status": "current",
                                "windows": [
                                    {
                                        "window_id": "5h",
                                        "label": "5h",
                                        "used": 99,
                                        "limit": 100,
                                        "unit": "percent",
                                    }
                                ],
                            },
                            {
                                "observation_id": "q-mix-7d",
                                "pool_id": "pool-a",
                                "provider": "openai",
                                "account_id": "acct-1",
                                "source": "crossusage-probe",
                                "collected_at": obs_iso,
                                "expires_at": exp_iso,
                                "status": "unknown",
                                "windows": [
                                    {
                                        "window_id": "7d",
                                        "label": "7d",
                                        "used": 10,
                                        "limit": 100,
                                        "unit": "percent",
                                    }
                                ],
                            },
                        ],
                    },
                )
                norm_route = lambda d: {
                    **d,
                    "decision_id": "<dec>",
                    "reservation_id": "<res>" if d.get("reservation_id") else None,
                }
                rt_mix_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "route",
                        "consumer": "t3-fleet",
                        "session_id": "sess-h-1",
                        "origin": "mac-a",
                        "workload": "general",
                        "repo_identity": "github.com/org/repo",
                    },
                    normalize=norm_route,
                )
                self.assertEqual(rt_mix_l.status, 200, rt_mix_l.body)
                mix_obj = json.loads(rt_mix_l.body)
                self.assertIsNone(mix_obj["selected"])
                self.assertTrue(mix_obj["candidates"], mix_obj)
                self.assertIn(
                    "seat-quota-unknown",
                    mix_obj["candidates"][0]["reason"],
                )

                # 4) Stale provider_time despite fresh collected_at -> seat-quota-unknown.
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "quota-ingest",
                        "collected_at": obs_fresh,
                        "observations": [
                            {
                                "observation_id": "q-stale-pt",
                                "pool_id": "pool-a",
                                "provider": "openai",
                                "account_id": "acct-1",
                                "source": "crossusage-probe",
                                "collected_at": obs_fresh,
                                "provider_time": pt_stale,
                                "expires_at": exp_iso,
                                "status": "current",
                                "windows": [
                                    {
                                        "window_id": "5h",
                                        "label": "5h",
                                        "used": 10,
                                        "limit": 100,
                                        "unit": "percent",
                                    },
                                    {
                                        "window_id": "7d",
                                        "label": "7d",
                                        "used": 10,
                                        "limit": 100,
                                        "unit": "percent",
                                    },
                                ],
                            }
                        ],
                    },
                )
                rt_pt_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "route",
                        "consumer": "t3-fleet",
                        "session_id": "sess-h-2",
                        "origin": "mac-a",
                        "workload": "general",
                        "repo_identity": "github.com/org/repo",
                    },
                    normalize=norm_route,
                )
                self.assertEqual(rt_pt_l.status, 200, rt_pt_l.body)
                pt_obj = json.loads(rt_pt_l.body)
                self.assertIsNone(pt_obj["selected"])
                self.assertTrue(pt_obj["candidates"], pt_obj)
                self.assertIn(
                    "seat-quota-unknown",
                    pt_obj["candidates"][0]["reason"],
                )

                # 4b) Far-future collected_at (>60s ahead) -> seat-quota-unknown.
                future_iso = datetime.fromtimestamp(START + 120, tz=timezone.utc).isoformat()
                self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "quota-ingest",
                        "collected_at": future_iso,
                        "observations": [
                            {
                                "observation_id": "q-future-1",
                                "pool_id": "pool-a",
                                "provider": "openai",
                                "account_id": "acct-1",
                                "source": "crossusage-probe",
                                "collected_at": future_iso,
                                "expires_at": exp_iso,
                                "status": "current",
                                "windows": [
                                    {
                                        "window_id": "5h",
                                        "label": "5h",
                                        "used": 10,
                                        "limit": 100,
                                        "unit": "percent",
                                    },
                                ],
                            }
                        ],
                    },
                )
                rt_fut_l, _ = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "route",
                        "consumer": "t3-fleet",
                        "session_id": "sess-h-3",
                        "origin": "mac-a",
                        "workload": "general",
                        "repo_identity": "github.com/org/repo",
                    },
                    normalize=norm_route,
                )
                self.assertEqual(rt_fut_l.status, 200, rt_fut_l.body)
                fut_obj = json.loads(rt_fut_l.body)
                self.assertIsNone(fut_obj["selected"])
                self.assertIn("seat-quota-unknown", fut_obj["candidates"][0]["reason"])

                # 5) Malformed fleet_node_projects row (whitespace in project_id) is rejected
                #    instead of recommended.
                pl_bad_l, pl_bad_r = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "place",
                        "repo": "github.com/org/repo",
                    },
                )
                self.assertEqual(pl_bad_l.status, 200, pl_bad_l.body)
                self.assertEqual(json.loads(pl_bad_l.body)["status"], "none")
                self.assertEqual(pl_bad_l.body, pl_bad_r.body)

                # 6) Falsy primary aliases fall through to secondary aliases (repo, effort, revision).
                prep_alias_l, prep_alias_r = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "prepare",
                        "consumer": "t3-fleet",
                        "session_id": "sess-alias-1",
                        "origin": "mac-a",
                        "repo_identity": "",
                        "repo": "github.com/org/repo",
                        "provider": "openai",
                        "model": "gpt-5",
                        "instance_id": "inst-1",
                        "reasoning": "",
                        "effort": "high",
                    },
                )
                self.assertEqual(prep_alias_l.status, 200, prep_alias_l.body)
                self.assertEqual(prep_alias_l.body, prep_alias_r.body)
                prep_a = json.loads(prep_alias_l.body)
                ack_alias_l, ack_alias_r = self._compare(
                    hubs,
                    tokens,
                    "POST",
                    "/policy",
                    "node-a",
                    {
                        "action": "acknowledge",
                        "consumer": "t3-fleet",
                        "session_id": "sess-alias-1",
                        "origin": "mac-a",
                        "repo_identity": "",
                        "repo": "github.com/org/repo",
                        "version": 0,
                        "revision": prep_a["version"],
                        "digest": prep_a["digest"],
                        "context_hash": prep_a["context_hash"],
                    },
                )
                self.assertEqual(ack_alias_l.status, 200, ack_alias_l.body)
                self.assertEqual(ack_alias_l.body, ack_alias_r.body)
            finally:
                for hub in hubs:
                    hc.stop_hub(hub)


if __name__ == "__main__":
    unittest.main()
