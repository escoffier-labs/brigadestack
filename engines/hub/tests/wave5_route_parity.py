"""Byte-for-byte proxy-vs-native parity tests for Wave 5 Hub-B route slices."""

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import claims_native as cn  # noqa: E402
import hub_contract as hc  # noqa: E402

BINARY = Path(os.environ.get("BRIGADE_HUB_BINARY", ROOT / "engines/hub/target/debug/brigade-hub"))
START = cn.START


def _launch_pair(work: Path, clock: Path):
    hubs = []
    for native in (False, True):
        state = work / ("native" if native else "proxy")
        state.mkdir()
        template = (
            f"{BINARY} --host {{host}} --port {{port}} --db {{db}} "
            f"--token-file {{token_file}} --test-clock-file {clock}"
        )
        if native:
            template += (
                " --route-mode registration=native --route-mode claims=native"
                " --route-mode heartbeat=native --route-mode messages=native"
            )
        else:
            template += (
                " --route-mode registration=proxy --route-mode claims=proxy"
                " --route-mode heartbeat=proxy --route-mode messages=proxy"
            )
        hub = hc.launch_hub(
            template,
            brigade=[sys.executable, "-m", "brigade"],
            state_dir=state,
            startup_timeout=30,
        )
        hubs.append(hub)
    return hubs


class Wave5RouteParity(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        work = Path(self.directory.name)
        self.clock = work / "clock"
        self.clock.write_text(str(START), encoding="utf-8")
        self.hubs = _launch_pair(work, self.clock)
        self.addCleanup(self._stop_hubs)
        self.tokens = {}
        for name in ("node-a", "node-b"):
            pair = []
            for hub in self.hubs:
                reply = cn.send(hub, "POST", "/nodes", hub.admin_token, {"action": "add", "node_id": name})
                self.assertEqual(reply.status, 200, reply.body)
                pair.append(json.loads(reply.body)["token"])
            self.tokens[name] = pair
        self.event = {
            "node_id": "node-a",
            "run_id": "run-1",
            "sequence": 1,
            "digest": "d1",
            "state": "run.started",
            "ts": "2026-01-01T00:00:00Z",
        }

    def _stop_hubs(self):
        for hub in self.hubs:
            hc.stop_hub(hub)

    def compare(self, method, path, body=None, raw=None, actor="node-a"):
        answers = []
        for idx, hub in enumerate(self.hubs):
            token = hub.admin_token if actor == "admin" else self.tokens[actor][idx]
            reply = cn.send(hub, method, path, token, body=body, raw=raw)
            answers.append((reply.status, reply.body))
        self.assertEqual(answers[0], answers[1], f"{method} {path}")
        return answers[1]

    def test_heartbeat_execution_context_and_repr_parity(self):
        valid_ctx = {
            "schema": "brigade.t3_execution_context.v1",
            "request_id": "req-42",
            "thread_id": "thread-1",
            "turn_ref": "turn-1",
            "controller_id": "ctrl-1",
            "origin_node": "node-a",
            "target_host": "host-1",
            "work_id": "work-42",
            "issue_url": "https://github.com/escoffier-labs/brigadestack/issues/123",
            "initiator": {"kind": "agent", "label": "devin"},
            "policy": {"session_id": "sess-1", "decision_id": "dec-1"},
        }
        ev = dict(self.event, sequence=10, digest="d-ctx-ok", context=valid_ctx)
        status, _ = self.compare("POST", "/events", body=ev)
        self.assertEqual(status, 200)
        self.compare("GET", "/status?all=1")

        # Verify stored context JSON matches byte-for-byte between proxy and native.
        stored = []
        for hub in self.hubs:
            conn = sqlite3.connect(hub.state_dir / "hub.db")
            row = conn.execute("SELECT context FROM events WHERE digest='d-ctx-ok'").fetchone()
            conn.close()
            stored.append(row)
        self.assertEqual(stored[0], stored[1])

        bad_contexts = [
            "not-an-object",
            {"schema": "brigade.t3_execution_context.v1", "extra": "x"},
            {"schema": "wrong.v1"},
            {"schema": "brigade.t3_execution_context.v1", "work_id": "a\nb"},
            {"schema": "brigade.t3_execution_context.v1", "work_id": "x" * 129},
            {"schema": "brigade.t3_execution_context.v1", "work_id": "ghp" + "_1234567890abcdef1234"},
            {
                "schema": "brigade.t3_execution_context.v1",
                "work_id": "eyJ" + "abcdefgh.12345678.abcdefgh",
            },
            {"schema": "brigade.t3_execution_context.v1", "work_id": "token: secret"},
            {
                "schema": "brigade.t3_execution_context.v1",
                "work_id": 'token": ' + "1234567890123456",
            },
            {
                "schema": "brigade.t3_execution_context.v1",
                "work_id": 'api-key": "' + '1234567890123456"',
            },
            {
                "schema": "brigade.t3_execution_context.v1",
                "work_id": 'xsecret": ' + "1234567890123456",
            },
            {
                "schema": "brigade.t3_execution_context.v1",
                "work_id": 'access-token": ' + "1234567890123456",
            },
            {"schema": "brigade.t3_execution_context.v1", "work_id": "bearer abc123"},
            {"schema": "brigade.t3_execution_context.v1", "work_id": "a/b"},
            {"schema": "brigade.t3_execution_context.v1", "work_id": "op:vault"},
            {"schema": "brigade.t3_execution_context.v1", "issue_url": "https://example.com/1"},
            {"schema": "brigade.t3_execution_context.v1", "initiator": {"kind": "robot"}},
        ]
        for idx, ctx in enumerate(bad_contexts):
            with self.subTest(ctx=ctx):
                status, _ = self.compare(
                    "POST",
                    "/events",
                    body=dict(self.event, sequence=20 + idx, digest=f"d-bad-{idx}", context=ctx),
                )
                self.assertEqual(status, 422)

        # Negative parity check: non-token characters after quoted keyword are accepted by Python.
        status, _ = self.compare(
            "POST",
            "/events",
            body=dict(
                self.event,
                sequence=45,
                digest="d-ctx-bang",
                context={
                    "schema": "brigade.t3_execution_context.v1",
                    "work_id": 'token": ' + "!" * 16,
                },
            ),
        )
        self.assertEqual(status, 200)

        # Non-ASCII and non-printable node_id mismatch repr() parity.
        for bad_node in ("café", "a\u00a0b", "it's"):
            with self.subTest(node_id=bad_node):
                status, _ = self.compare(
                    "POST",
                    "/events",
                    body=dict(self.event, node_id=bad_node, sequence=50, digest="d-node"),
                )
                self.assertEqual(status, 403)

        # Numeric edge cases: float -0.0 rejected, integer -0 accepted.
        for field, literal, expected in (
            ("exit_status", "-0", 200),
            ("exit_status", "-0.0", 400),
            ("sequence", "-0", 200),
            ("sequence", "-0.0", 400),
        ):
            with self.subTest(field=field, literal=literal):
                raw = (
                    json.dumps(dict(self.event, digest=f"d-{field}-{literal}", **{field: "RAW"}))
                    .replace('"RAW"', literal)
                    .encode("utf-8")
                )
                status, _ = self.compare("POST", "/events", raw=raw)
                self.assertEqual(status, expected)

    def test_heartbeat_session_unknown_key_repr_and_status_datetimes(self):
        for bad_key in ("café", "a'b", 'a"b', "a\\b", "a\u00a0b"):
            with self.subTest(bad_key=bad_key):
                status, _ = self.compare(
                    "POST",
                    "/sessions",
                    body={"action": "upsert", "harness": "codex", "session_id": "s1", bad_key: 1},
                )
                self.assertEqual(status, 400)

        # Insert exotic ISO-8601 spellings into events and compare GET /status.
        for hub in self.hubs:
            conn = sqlite3.connect(hub.state_dir / "hub.db")
            conn.execute(
                "INSERT INTO events(node_id,run_id,sequence,digest,repo,seat,harness,state,ts,received_at) "
                "VALUES('node-a','run-exotic',1,'d-exotic','r','s','t3-fleet','run.running',"
                "'20260101T000000,5+00:00:30','2026-01-01 00:00:00+00:00')"
            )
            conn.execute(
                "INSERT INTO events(node_id,run_id,sequence,digest,repo,seat,harness,state,ts,received_at) "
                "VALUES('node-a','run-bad-ts',1,'d-bad-ts','r','s','t3-fleet','run.running',"
                "'not-a-timestamp','2026-01-01T00:00:00Z')"
            )
            conn.execute(
                "INSERT INTO events(node_id,run_id,sequence,digest,repo,seat,harness,state,ts,received_at) "
                "VALUES('node-a','run-bad-recv',1,'d-bad-recv','r','s','codex','run.running',"
                "'2026-01-01T00:00:00Z','not-a-timestamp')"
            )
            conn.commit()
            conn.close()
        self.compare("GET", "/status")
        self.compare("GET", "/status?all=1")

    def test_claims_non_ascii_neg_zero_and_grokbot_display_parity(self):
        # Non-ASCII target refusal and -0 vs -0.0 generation.
        self.compare(
            "POST",
            "/claims",
            body={"action": "claim", "target": "café", "node_id": "node-a"},
        )
        self.compare(
            "POST",
            "/claims",
            body={"action": "claim", "target": "café", "node_id": "node-b"},
            actor="node-b",
        )
        # Non-printable target refusal repr() parity.
        status, _ = self.compare(
            "POST",
            "/claims",
            body={"action": "claim", "target": "bad\x01target", "node_id": "node-a"},
        )
        self.assertEqual(status, 400)
        for literal, expected in (("-0", 200), ("-0.0", 400)):
            with self.subTest(generation=literal):
                raw = (
                    json.dumps(
                        {
                            "action": "release",
                            "scope": "node",
                            "target": "repo-z",
                            "node_id": "node-a",
                            "acquired_at": "2026-01-01T00:00:00Z",
                            "generation": "RAW",
                        }
                    )
                    .replace('"RAW"', literal)
                    .encode("utf-8")
                )
                status, _ = self.compare("POST", "/claims", raw=raw)
                self.assertEqual(status, expected)

        # Active and expired grokbot_jobs rows projected identically in GET /claims.
        for hub in self.hubs:
            conn = sqlite3.connect(hub.state_dir / "hub.db")
            conn.execute(
                "INSERT INTO grokbot_jobs("
                "job_id,role,repository,label,task_digest,idempotency_key_hash,state,"
                "item_revision,sequence,created_at,updated_at,queued_at,timeout_seconds,"
                "artifact_kind,claimed_at,lease_expires_at,owner_node,claimant_node,claimant_worker"
                ") VALUES "
                "('job-1','builder','org/repo','Fix\u0085PR','td1','ih1','running',1,1,"
                "'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z',300,"
                "'patch','2026-01-01T00:00:00Z','2026-01-01T00:15:00Z','node-a','node-b','worker-1'),"
                "('job-2','reviewer','org/repo','job-2','td2','ih2','claimed',1,2,"
                "'2025-12-31T23:00:00Z','2025-12-31T23:00:00Z','2025-12-31T23:00:00Z',300,"
                "'patch','2025-12-31T23:00:00Z','2025-12-31T23:30:00Z','node-a','','')"
            )
            conn.commit()
            conn.close()
        self.compare("GET", "/claims")
        self.compare("GET", "/claims?all=1")
        # Pagination with active Grok Bot rows must preserve limit + next_cursor.
        pages = []
        for hub, token in zip(self.hubs, self.tokens["node-a"]):
            r1 = cn.send(hub, "GET", "/claims?all=1&limit=1", token=token)
            self.assertEqual(r1.status, 200)
            p1 = json.loads(r1.body)
            self.assertEqual(len(p1["claims"]), 1)
            self.assertIn("next_cursor", p1)
            r2 = cn.send(
                hub,
                "GET",
                f"/claims?all=1&limit=1&cursor={p1['next_cursor']}",
                token=token,
            )
            self.assertEqual(r2.status, 200)
            p2 = json.loads(r2.body)
            self.assertEqual(len(p2["claims"]), 1)
            self.assertNotEqual(p1["claims"], p2["claims"])
            pages.append((p1["claims"], p2["claims"]))
        self.assertEqual(pages[0], pages[1])

    def test_messages_enqueued_at_and_neg_zero_parity(self):
        # Nodes can send to each other by default; test enqueued_at and -0/-0.0 parity directly.

        for idx, ts in enumerate(
            (
                "2026-01-01 00:00:00+00:00",
                "2026-01-01T00:00:00.1Z",
                "2026-01-01T00:00:30+00:00:30",
                "2026-01-01",
                "2026-02-30T00:00:00Z",
                "0001-01-01T00:00:00+01:00",
            )
        ):
            with self.subTest(enqueued_at=ts):
                self.compare(
                    "POST",
                    "/messages",
                    body={
                        "action": "send",
                        "to": "node-b",
                        "subject": "s",
                        "body": "hello",
                        "client_id": f"cid-{idx}",
                        "enqueued_at": ts,
                    },
                )

        for literal in ("-0", "-0.0"):
            with self.subTest(limit=literal):
                raw = (
                    json.dumps({"action": "list", "limit": "RAW"})
                    .replace('"RAW"', literal)
                    .encode("utf-8")
                )
                self.compare("POST", "/messages", raw=raw)

        # Shadowed duplicate container keys must not mutate winning -0.0 into 0.
        for label, raw in (
            (
                "dup-obj",
                b'{"action":"list","meta":{"k":-0},"meta":{"k":-0.0}}',
            ),
            (
                "dup-arr",
                b'{"action":"list","meta":[-0],"meta":[-0.0]}',
            ),
            (
                "dup-arr-len",
                b'{"action":"list","meta":[1,2],"meta":[-0.0]}',
            ),
        ):
            with self.subTest(dup=label):
                self.compare("POST", "/messages", raw=raw)


if __name__ == "__main__":
    unittest.main()
