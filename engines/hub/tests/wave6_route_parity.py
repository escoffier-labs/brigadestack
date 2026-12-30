"""Byte-for-byte proxy-vs-native parity tests for Wave 6 Hub-B2 route slices.

Covers:
1. messages `keys_publish` native path (initial publish, key-order preservation,
   duplicate/revoked refusals, active-key replacement with prev_kid/prev_sig/created_at,
   and hub-identity validation).
2. messages sealed sends while Hub identity is installed in `hub_meta` (matching
   hub, mismatched hub -> `hub_identity_changed`, stale key hub -> `sender_key_stale`
   / `recipient_key_stale`, invalid `hub_meta.identity` -> `hub_identity_invalid`).
3. heartbeat `GET /sessions` native path (active vs all, T3 observer suppression,
   `fleet_t3_observations` fresh/stale/invalid/null `nodes_unknown` projection,
   cloud session rendering, and paged `?limit=...` fallback).
4. heartbeat `POST /sessions` cloud session writes (`cloud_context` v1 and v2,
   admin-token refusal, idempotent replay, sequence conflict/stale, observation
   stale/future, immutable linkage, parent chain cycle/self-parent, end refusal,
   and privacy/evidence_refs/repo_identity validators).
"""

import base64
import contextlib
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import claims_native as cn  # noqa: E402
import hub_contract as hc  # noqa: E402
import storage_parity as sp  # noqa: E402

BINARY = Path(os.environ.get("BRIGADE_HUB_BINARY", ROOT / "engines/hub/target/debug/brigade-hub"))
START = cn.START


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


class Wave6RouteParity(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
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

    def _stop_hubs(self):
        for hub in self.hubs:
            hc.stop_hub(hub)

    def _compare(self, method: str, path: str, body=None, *, who: str = "node-a", raw: bytes | None = None):
        answers = []
        for idx, hub in enumerate(self.hubs):
            token = hub.admin_token if who == "admin" else self.tokens[who][idx]
            answers.append(cn.send(hub, method, path, token, body, raw))
        self.assertEqual(
            answers[0].status,
            answers[1].status,
            (method, path, body, answers[0].body, answers[1].body),
        )
        self.assertEqual(
            answers[0].body,
            answers[1].body,
            (method, path, body, answers[0].body, answers[1].body),
        )
        return answers[0].status, json.loads(answers[0].body)

    def _install_hub_identity(self):
        pub_raw = b"\x11" * 32
        pub_key = base64.urlsafe_b64encode(pub_raw).rstrip(b"=").decode("ascii")
        hub_id = (
            "h_"
            + base64.urlsafe_b64encode(
                hashlib.sha256(b"brigade-mesh/v1/hub-id\0" + pub_raw).digest()[:16]
            )
            .rstrip(b"=")
            .decode("ascii")
        )
        sig_bytes = base64.urlsafe_b64encode(b"\x22" * 64).rstrip(b"=").decode("ascii")
        id_v1 = {
            "v": 1,
            "hub_id": hub_id,
            "seq": 1,
            "backend": "full",
            "capabilities": ["claims", "messages"],
            "endpoint": "https://hub2.example.com:8443",
            "hub_sig_pub": pub_key,
            "sig": sig_bytes,
        }
        status, _ = self._compare("POST", "/mesh/identity", {"identity": id_v1}, who="admin")
        self.assertEqual(status, 200)
        return hub_id

    def test_keys_publish_and_sealed_send_with_installed_hub_identity(self):
        hub_id = self._install_hub_identity()

        # Initial publish with non-alphabetical key order preserved in stored record.
        rec_a1 = hc.key_record("node-a", hub_id)
        rec_a1_ordered = dict(reversed(list(rec_a1.items())))
        status, body = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_a1_ordered})
        self.assertEqual(status, 201)
        self.assertEqual(list(body["key"]["record"].keys()), list(rec_a1_ordered.keys()))

        # Duplicate kid -> 409 principal_key_exists.
        status, _ = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_a1})
        self.assertEqual(status, 409)

        # Caller mismatch -> 403; wrong hub -> 409 hub_identity_changed; unknown field -> 400.
        rec_b1 = hc.key_record("node-b", hub_id)
        status, _ = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_b1}, who="node-a")
        self.assertEqual(status, 403)
        status, _ = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_b1}, who="node-b")
        self.assertEqual(status, 201)

        bad_hub = (
            "h_"
            + base64.urlsafe_b64encode(
                hashlib.sha256(b"brigade-mesh/v1/hub-id\0" + b"\x33" * 32).digest()[:16]
            )
            .rstrip(b"=")
            .decode("ascii")
        )
        rec_wrong_hub = hc.key_record("node-a", bad_hub)
        status, err = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_wrong_hub})
        self.assertEqual(status, 409)
        self.assertEqual(err.get("code"), "hub_identity_changed")

        status, _ = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_a1, "extra": 1})
        self.assertEqual(status, 400)

        # Sealed send succeeds natively with Hub identity installed!
        stamp = datetime.fromtimestamp(START, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        env = sp.envelope(
            sender="node-a",
            sender_kid=rec_a1["kid"],
            recipient="node-b",
            recipient_kid=rec_b1["kid"],
            client_id="sealed-with-identity-1",
            created_at=stamp,
        )
        env["hub"] = hub_id
        status, sent = self._compare("POST", "/messages", {"action": "send", "envelope": hc.canonical(env)})
        self.assertEqual(status, 201)
        self.assertIn("envelope", sent["message"])

        # Sealed send with mismatched hub -> 409 hub_identity_changed.
        env_wrong_hub = {**env, "hub": bad_hub, "client_id": "sealed-wrong-hub"}
        status, err = self._compare("POST", "/messages", {"action": "send", "envelope": hc.canonical(env_wrong_hub)})
        self.assertEqual(status, 409)
        self.assertEqual(err.get("code"), "hub_identity_changed")

        # Active-key rotation checks:
        # 1) invalid prev_kid format -> 400
        prev_sig = base64.urlsafe_b64encode(b"\x11" * 64).rstrip(b"=").decode("ascii")
        rec_a2_bad_fmt = hc.key_record("node-a", hub_id)
        rec_a2_bad_fmt["prev_kid"] = "k_" + "d" * 22
        rec_a2_bad_fmt["prev_sig"] = prev_sig
        status, _ = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_a2_bad_fmt})
        self.assertEqual(status, 400)

        # 2) valid-format prev_kid that does not match current active kid -> 409 principal_key_exists
        wrong_kid = "k1_" + base64.urlsafe_b64encode(b"\x44" * 16).rstrip(b"=").decode("ascii")
        rec_a2_wrong_prev = hc.key_record("node-a", hub_id)
        rec_a2_wrong_prev["prev_kid"] = wrong_kid
        rec_a2_wrong_prev["prev_sig"] = prev_sig
        rec_a2_wrong_prev["created_at"] = "2026-01-01T00:01:00Z"
        status, err = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_a2_wrong_prev})
        self.assertEqual(status, 409)
        self.assertEqual(err.get("code"), "principal_key_exists")

        # 3) non-increasing created_at on rotation -> 400
        rec_a2_non_inc = hc.key_record("node-a", hub_id)
        rec_a2_non_inc["prev_kid"] = rec_a1["kid"]
        rec_a2_non_inc["prev_sig"] = prev_sig
        rec_a2_non_inc["created_at"] = rec_a1["created_at"]
        status, _ = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_a2_non_inc})
        self.assertEqual(status, 400)

        # 4) valid active-key rotation -> 201
        rec_a2 = hc.key_record("node-a", hub_id)
        rec_a2["prev_kid"] = rec_a1["kid"]
        rec_a2["prev_sig"] = prev_sig
        rec_a2["created_at"] = "2026-01-01T00:01:00Z"
        status, rotated = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_a2})
        self.assertEqual(status, 201)
        self.assertEqual(rotated["key"]["kid"], rec_a2["kid"])

        # 5) sealed sends using retired key -> 409 sender_key_stale / recipient_key_stale
        env_stale_sender = {**env, "client_id": "sealed-stale-sender"}
        status, err = self._compare(
            "POST", "/messages", {"action": "send", "envelope": hc.canonical(env_stale_sender)}
        )
        self.assertEqual(status, 409)
        self.assertEqual(err.get("code"), "sender_key_stale")

        env_stale_recipient = sp.envelope(
            sender="node-b",
            sender_kid=rec_b1["kid"],
            recipient="node-a",
            recipient_kid=rec_a1["kid"],
            client_id="sealed-stale-recipient",
            created_at=stamp,
        )
        env_stale_recipient["hub"] = hub_id
        status, err = self._compare(
            "POST",
            "/messages",
            {"action": "send", "envelope": hc.canonical(env_stale_recipient)},
            who="node-b",
        )
        self.assertEqual(status, 409)
        self.assertEqual(err.get("code"), "recipient_key_stale")

        # 6) revoked key refusal -> 409 principal_key_revoked
        for hub in self.hubs:
            with contextlib.closing(sqlite3.connect(hub.state_dir / "hub.db")) as conn:
                conn.execute(
                    "UPDATE fleet_message_keys SET state = 'revoked', revoked_at = ? WHERE kid = ?",
                    ("2026-01-01T00:02:00Z", rec_b1["kid"]),
                )
                conn.commit()
        status, err = self._compare("POST", "/messages", {"action": "keys_publish", "record": rec_b1}, who="node-b")
        self.assertEqual(status, 409)
        self.assertEqual(err.get("code"), "principal_key_revoked")

        # 7) valid-JSON invalid hub_meta.migration -> native 400 hub_identity_invalid
        for hub in self.hubs:
            with contextlib.closing(sqlite3.connect(hub.state_dir / "hub.db")) as conn:
                conn.execute("INSERT OR REPLACE INTO hub_meta(key, value) VALUES ('migration', '{\"v\":2}')")
                conn.commit()
        env_bad_mig = {**env, "client_id": "sealed-bad-migration"}
        status, err = self._compare("POST", "/messages", {"action": "send", "envelope": hc.canonical(env_bad_mig)})
        self.assertEqual(status, 400)
        self.assertEqual(err.get("code"), "hub_identity_invalid")

        # 8) valid-JSON invalid hub_meta.identity -> native 400 hub_identity_invalid
        for hub in self.hubs:
            with contextlib.closing(sqlite3.connect(hub.state_dir / "hub.db")) as conn:
                conn.execute("DELETE FROM hub_meta WHERE key = 'migration'")
                conn.execute("UPDATE hub_meta SET value = '{\"bad\":1}' WHERE key = 'identity'")
                conn.commit()
        env_after_corrupt = {**env, "client_id": "sealed-corrupt-identity"}
        status, err = self._compare("POST", "/messages", {"action": "send", "envelope": hc.canonical(env_after_corrupt)})
        self.assertEqual(status, 400)
        self.assertEqual(err.get("code"), "hub_identity_invalid")

    def test_get_sessions_t3_health_suppression_and_paging_parity(self):
        # Empty GET /sessions before any rows or fleet_t3_observations table.
        status, body = self._compare("GET", "/sessions")
        self.assertEqual(status, 200)
        self.assertEqual(body, {"sessions": [], "nodes_unknown": []})

        # Create active Claude session + linked T3 observer on same checkout (suppressed)
        # + unlinked T3 observer on another checkout (visible).
        base = {
            "action": "upsert",
            "repo_identity": "github.com/acme/demo",
            "identity_scope": "fleet",
            "repo_label": "demo",
            "checkout_path": "/workspace/demo",
            "branch": "main",
            "dirty_paths": [],
            "dirty_truncated": False,
            "ttl_seconds": 600,
        }
        self._compare("POST", "/sessions", {**base, "harness": "claude", "session_id": "claude-1"})
        self._compare(
            "POST",
            "/sessions",
            {
                **base,
                "harness": "t3",
                "session_id": "t3-linked",
                "provider_link": {"harness": "claude", "session_id": "claude-1"},
            },
        )
        self._compare(
            "POST",
            "/sessions",
            {
                **base,
                "harness": "t3",
                "session_id": "t3-standalone",
                "checkout_path": "/workspace/other",
            },
        )

        status, body = self._compare("GET", "/sessions")
        self.assertEqual(status, 200)
        self.assertEqual(body["nodes_unknown"], [])
        self.assertEqual([s["session_id"] for s in body["sessions"]], ["claude-1", "t3-standalone"])

        # End claude-1 -> t3-linked becomes visible on active GET /sessions; ?all=1 includes ended claude-1.
        self._compare(
            "POST",
            "/sessions",
            {
                "action": "end",
                "harness": "claude",
                "session_id": "claude-1",
                "repo_identity": "github.com/acme/demo",
            },
        )

        # Populate fleet_t3_observations with fresh, stale, invalid, and NULL timestamps
        # using the exact schema owned by fleet_t3_health (after all writer mutations so
        # external DDL does not bump SQLite schema_version under the running writer).
        from brigade import fleet_t3_health

        for hub in self.hubs:
            with contextlib.closing(sqlite3.connect(hub.state_dir / "hub.db")) as conn:
                fleet_t3_health.ensure_schema(conn)
                stamp_now = _iso(START)
                conn.executemany(
                    "INSERT INTO fleet_t3_observations(node_id, last_success_at, last_attempt_at, updated_at) "
                    "VALUES (?, ?, ?, ?)",
                    [
                        ("fresh-node", _iso(START - 60), stamp_now, stamp_now),
                        ("stale-node", _iso(START - 301), stamp_now, stamp_now),
                        ("null-node", None, stamp_now, stamp_now),
                        ("bad-node", "not-a-timestamp", stamp_now, stamp_now),
                    ],
                )
                conn.commit()

        status, active = self._compare("GET", "/sessions")
        self.assertEqual(status, 200)
        self.assertEqual(active["nodes_unknown"], ["bad-node", "null-node", "stale-node"])
        self.assertEqual([s["session_id"] for s in active["sessions"]], ["t3-linked", "t3-standalone"])

        status, all_rows = self._compare("GET", "/sessions?all=1")
        self.assertEqual(status, 200)
        self.assertEqual([s["session_id"] for s in all_rows["sessions"]], ["claude-1", "t3-linked", "t3-standalone"])

        # Paged query falls back to Python cleanly for cursor signing (each hub
        # signs its own cursor with its own admin token, so compare payload fields
        # and follow each hub's cursor to page 2).
        page1_pair = [
            cn.send(hub, "GET", "/sessions?limit=1", self.tokens["node-a"][idx])
            for idx, hub in enumerate(self.hubs)
        ]
        self.assertEqual(page1_pair[0].status, 200)
        self.assertEqual(page1_pair[1].status, 200)
        p0, p1 = json.loads(page1_pair[0].body), json.loads(page1_pair[1].body)
        self.assertEqual(p0["sessions"], p1["sessions"])
        self.assertEqual(p0["nodes_unknown"], p1["nodes_unknown"])
        self.assertEqual(len(p0["sessions"]), 1)
        self.assertTrue(p0.get("next_cursor") and p1.get("next_cursor"))
        page2_pair = [
            cn.send(
                hub,
                "GET",
                f"/sessions?limit=1&cursor={json.loads(page1_pair[idx].body)['next_cursor']}",
                self.tokens["node-a"][idx],
            )
            for idx, hub in enumerate(self.hubs)
        ]
        self.assertEqual(page2_pair[0].status, 200)
        self.assertEqual(page2_pair[1].status, 200)
        self.assertEqual(page2_pair[0].body, page2_pair[1].body)

    def test_cloud_session_writes_v1_v2_and_validators_parity(self):
        v1_ctx = {
            "version": 1,
            "provider": "dot",
            "agent_label": "worker-1",
            "sequence": 1,
            "observed_at": _iso(START - 10),
        }
        v1_req = {
            "action": "upsert",
            "harness": "dot",
            "session_id": "cloud-v1",
            "repo_identity": "",
            "identity_scope": "node",
            "repo_label": "",
            "checkout_path": None,
            "branch": None,
            "dirty_paths": [],
            "dirty_truncated": False,
            "ttl_seconds": 600,
            "cloud_context": v1_ctx,
        }

        # Admin token refused for cloud presence (403 without allow-admin-writes).
        status, _ = self._compare("POST", "/sessions", {**v1_req, "node_id": "node-a"}, who="admin")
        self.assertEqual(status, 403)

        # Valid v1 upsert -> 200 exact parity.
        status, created = self._compare("POST", "/sessions", v1_req)
        self.assertEqual(status, 200)
        self.assertEqual(created["session"]["presence_state"], "active")
        self.assertEqual(created["session"]["provider_lifecycle"], "unobserved")

        # Idempotent replay (same sequence, context, TTL) -> 200 without extending expires_at.
        self.clock.write_text(str(START + 30), encoding="utf-8")
        status, replayed = self._compare("POST", "/sessions", v1_req)
        self.assertEqual(status, 200)
        self.assertEqual(replayed["session"]["expires_at"], created["session"]["expires_at"])

        # Sequence conflict (same sequence, different TTL) -> 400.
        status, _ = self._compare("POST", "/sessions", {**v1_req, "ttl_seconds": 300})
        self.assertEqual(status, 400)

        # Stale observed_at on higher sequence -> 400.
        status, _ = self._compare(
            "POST",
            "/sessions",
            {**v1_req, "cloud_context": {**v1_ctx, "sequence": 2, "observed_at": _iso(START - 20)}},
        )
        self.assertEqual(status, 400)

        # Future observed_at (> now + 60) -> 400.
        status, _ = self._compare(
            "POST",
            "/sessions",
            {**v1_req, "cloud_context": {**v1_ctx, "sequence": 2, "observed_at": _iso(START + 200)}},
        )
        self.assertEqual(status, 400)

        # Valid sequence advance -> 200; then stale sequence -> 400.
        status, _ = self._compare(
            "POST",
            "/sessions",
            {**v1_req, "cloud_context": {**v1_ctx, "sequence": 2, "observed_at": _iso(START + 10)}},
        )
        self.assertEqual(status, 200)
        status, _ = self._compare("POST", "/sessions", v1_req)
        self.assertEqual(status, 400)

        # Immutable linkage change -> 400.
        status, _ = self._compare(
            "POST",
            "/sessions",
            {**v1_req, "cloud_context": {**v1_ctx, "sequence": 3, "agent_label": "worker-2"}},
        )
        self.assertEqual(status, 400)

        # End refused on cloud session -> 400.
        status, _ = self._compare(
            "POST",
            "/sessions",
            {"action": "end", "harness": "dot", "session_id": "cloud-v1", "repo_identity": ""},
        )
        self.assertEqual(status, 400)

        # Valid v2 fleet-scoped session with evidence_refs + parent chain + GET /sessions rendering.
        v2_ctx = {
            "version": 2,
            "provider": "dot",
            "agent_label": "worker-v2",
            "sequence": 1,
            "source": "cloud_threads",
            "source_scope": "caller-created-tasks",
            "observed_at": _iso(START + 10),
            "parent_session_id": "cloud-v1",
            "reported_state": "running",
            "task": "Verify Wave 6 cloud presence parity",
            "progress": "50 percent complete",
            "evidence_refs": ["run-42", "https://github.com/escoffier-labs/brigadestack"],
        }
        v2_req = {
            "action": "upsert",
            "harness": "dot",
            "session_id": "cloud-v2",
            "repo_identity": "github.com/escoffier-labs/brigadestack",
            "identity_scope": "fleet",
            "repo_label": "brigadestack",
            "checkout_path": None,
            "branch": None,
            "dirty_paths": [],
            "dirty_truncated": False,
            "ttl_seconds": 600,
            "cloud_context": v2_ctx,
        }
        status, v2_body = self._compare("POST", "/sessions", v2_req)
        self.assertEqual(status, 200)
        self.assertEqual(v2_body["session"]["evidence_verification"], "reported-unverified")

        # GET /sessions renders both cloud sessions byte-for-byte identically!
        status, listed = self._compare("GET", "/sessions")
        self.assertEqual(status, 200)
        self.assertEqual([s["session_id"] for s in listed["sessions"]], ["cloud-v1", "cloud-v2"])

        # Parent cycle refusal (A -> B, then B -> A) and self-parent refusal.
        cycle_a = {
            **v1_req,
            "session_id": "cycle-a",
            "cloud_context": {**v1_ctx, "parent_session_id": "cycle-b", "observed_at": _iso(START + 10)},
        }
        cycle_b = {
            **v1_req,
            "session_id": "cycle-b",
            "cloud_context": {**v1_ctx, "parent_session_id": "cycle-a", "observed_at": _iso(START + 10)},
        }
        status, _ = self._compare("POST", "/sessions", cycle_a)
        self.assertEqual(status, 200)
        status, _ = self._compare("POST", "/sessions", cycle_b)
        self.assertEqual(status, 400)

        # Validation & privacy refusals.
        for bad in (
            {**v1_req, "session_id": "self-p", "cloud_context": {**v1_ctx, "parent_session_id": "self-p"}},
            {**v1_req, "session_id": "local-leak", "checkout_path": "/workspace/nope"},
            {
                **v2_req,
                "session_id": "bad-ev-ip",
                "cloud_context": {**v2_ctx, "evidence_refs": ["https://" + ".".join(("127", "0", "0", "1")) + "/a"]},
            },
            {
                **v2_req,
                "session_id": "bad-ev-v6-nat64",
                "cloud_context": {**v2_ctx, "evidence_refs": ["https://[64:ff9b:1::1]/a"]},
            },
            {
                **v2_req,
                "session_id": "bad-ev-v6-teredo",
                "cloud_context": {**v2_ctx, "evidence_refs": ["https://[2001:0:4136:e378::1]/a"]},
            },
            {
                **v2_req,
                "session_id": "bad-ev-v6-orchid",
                "cloud_context": {**v2_ctx, "evidence_refs": ["https://[2001:10::1]/a"]},
            },
            {
                **v2_req,
                "session_id": "bad-ev-v6-ietf",
                "cloud_context": {**v2_ctx, "evidence_refs": ["https://[2001:1::3]/a"]},
            },
            {
                **v2_req,
                "session_id": "bad-ev-v6-3fff",
                "cloud_context": {**v2_ctx, "evidence_refs": ["https://[3fff::1]/a"]},
            },
            {
                **v2_req,
                "session_id": "bad-ev-tld",
                "cloud_context": {**v2_ctx, "evidence_refs": ["https://box." + "local/a"]},
            },
            {**v2_req, "session_id": "bad-secret", "cloud_context": {**v2_ctx, "task": "token=abc123"}},
            {**v2_req, "session_id": "bad-secret-nbsp", "cloud_context": {**v2_ctx, "task": "token\u00a0=abc123"}},
            {**v2_req, "session_id": "bad-bearer-nbsp", "cloud_context": {**v2_ctx, "task": "Bearer\u00a0xyz"}},
            {**v2_req, "session_id": "bad-auth-nbsp", "cloud_context": {**v2_ctx, "task": "Authorization\u00a0: xyz"}},
            {**v2_req, "session_id": "bad-naive", "cloud_context": {**v2_ctx, "observed_at": "2026-01-01T00:00:00"}},
            {
                **v2_req,
                "session_id": "bad-year-underflow",
                "cloud_context": {**v2_ctx, "observed_at": "0001-01-01T00:00:00+23:59"},
            },
            {
                **v2_req,
                "session_id": "bad-year-overflow",
                "cloud_context": {**v2_ctx, "observed_at": "9999-12-31T23:59:59-23:59"},
            },
            {**v2_req, "session_id": "bad-repo", "repo_identity": "GitHub.com/Org/Repo", "repo_label": "Repo"},
            {**v2_req, "session_id": "bad-v2-src", "cloud_context": {k: v for k, v in v2_ctx.items() if k != "source"}},
        ):
            status, _ = self._compare("POST", "/sessions", bad)
            self.assertEqual(status, 400, bad["session_id"])

        # Public IPv6 & IPv4 exceptions allowed by Python ipaddress.is_global.
        for sid, url in (
            ("ok-ev-v6-exc1", "https://[2001:1::1]/a"),
            ("ok-ev-v6-exc2", "https://[2001:20::1]/a"),
            ("ok-ev-v4-exc", "https://" + ".".join(("192", "0", "0", "9")) + "/a"),
        ):
            status, _ = self._compare(
                "POST",
                "/sessions",
                {**v2_req, "session_id": sid, "cloud_context": {**v2_ctx, "evidence_refs": [url]}},
            )
            self.assertEqual(status, 200, sid)


if __name__ == "__main__":
    unittest.main()
