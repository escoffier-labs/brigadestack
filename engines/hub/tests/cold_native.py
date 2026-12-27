"""Native cold API routes preserve Python status codes and JSON bytes under --route-mode cold=native."""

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
    fleet_hub_audit,
    fleet_hub_enrollment,
    fleet_hub_findings,
    fleet_hub_identity,
    fleet_hub_messages,
)

def _default_binary() -> Path:
    if env := os.environ.get("BRIGADE_HUB_BINARY"):
        return Path(env)
    for candidate in (
        ROOT / "target/debug/brigade-hub",
        ROOT / "engines/hub/target/debug/brigade-hub",
    ):
        if candidate.exists():
            return candidate
    return ROOT / "target/debug/brigade-hub"


BINARY = _default_binary()
START = 1767225600  # 2026-01-01T00:00:00+00:00


def iso(offset: int) -> str:
    from datetime import datetime, timezone

    return datetime.fromtimestamp(START + offset, tz=timezone.utc).isoformat()


def send(
    hub,
    method: str,
    path: str,
    token: str | None = None,
    body: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
    include_content_type: bool = True,
):
    parsed = urlsplit(hub.url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=15)
    headers: dict[str, str] = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None and include_content_type:
        headers["Content-Type"] = "application/json"
    if extra_headers:
        headers.update(extra_headers)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        return SimpleNamespace(
            status=resp.status,
            body=raw,
            headers={k.lower(): v for k, v in resp.getheaders()},
        )
    finally:
        conn.close()


def send_raw(hub, raw_request: bytes) -> tuple[int, dict[str, str], bytes]:
    import socket

    parsed = urlsplit(hub.url)
    with socket.create_connection((parsed.hostname, parsed.port), timeout=15) as sock:
        sock.sendall(raw_request)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        k, _, v = line.partition(b":")
        headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()
    return status, headers, body


def seed_db(
    path: Path,
    *,
    with_identity: bool = True,
    with_migration: bool = True,
    with_roster: bool = True,
    policy_activated: bool = False,
    extra_sessions: int = 0,
) -> dict:
    conn = fleet_hub.init_db(path)
    try:
        tokens: dict[str, str] = {}
        for node in ("node-a", "node-b", "node-revoked"):
            _, token = fleet_hub.add_node(conn, node, node)
            tokens[node] = token
        fleet_hub.revoke_node(conn, "node-revoked")

        # Create two message principals: one granted for findings, one ungranted
        fleet_hub_messages.ensure_schema(conn)
        fleet_hub_findings.ensure_schema(conn)
        conn.commit()
        for name in ("scout", "ungranted"):
            created = fleet_hub_messages.add_principal(conn, {"name": name})
            tokens[f"agent:{name}"] = created["token"]
        epoch = conn.execute(
            "SELECT created_at FROM fleet_message_principals WHERE principal_id='agent:scout'"
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO fleet_finding_grants (principal_id, granted_at, enrollment_epoch) "
            "VALUES ('agent:scout', ?, ?)",
            (float(START + 1), epoch),
        )

        # Audit entries
        fleet_hub_audit.ensure_schema(conn)
        conn.execute(
            "INSERT INTO fleet_audit_log (at, actor, action, subject, detail) VALUES (?, ?, ?, ?, ?)",
            (iso(10), "admin", "memory.read_stats", "agent:scout", '{"count": 4, "scope": "fleet"}'),
        )
        conn.execute(
            "INSERT INTO fleet_audit_log (at, actor, action, subject, detail) VALUES (?, ?, ?, ?, ?)",
            (iso(20), "admin", "grants.change", "node-a", '{"grants": ["*", "agent:scout"], "role": "agent"}'),
        )

        # Mesh identity
        if with_identity:
            fleet_hub_identity.ensure_schema(conn)
            id_doc = json.dumps(
                {
                    "schema": "brigade.mesh_identity.v1",
                    "hub_id": "h_testidentity1234567890",
                    "created_at": iso(5),
                }
            )
            conn.execute(
                "INSERT OR REPLACE INTO hub_meta (key, value) VALUES ('identity', ?)",
                (id_doc,),
            )
            if with_migration:
                mig_doc = json.dumps(
                    {
                        "schema": "brigade.mesh_migration.v1",
                        "from_hub_id": "h_oldidentity12345678901",
                        "migrated_at": iso(6),
                    }
                )
                conn.execute(
                    "INSERT OR REPLACE INTO hub_meta (key, value) VALUES ('migration', ?)",
                    (mig_doc,),
                )

        # Master roster
        if with_roster:
            doc = json.dumps({"schema": "brigade.fleet_master_roster.v1", "entries": []}, sort_keys=True)
            digest = "sha256:" + hashlib.sha256(doc.encode("ascii")).hexdigest()
            conn.execute(
                "INSERT INTO fleet_master_roster_revisions "
                "(revision, document, digest, published_by, published_at) "
                "VALUES (1, ?, ?, 'admin', ?)",
                (doc, digest, iso(15)),
            )

        # Dashboard sessions
        fleet_hub_enrollment.ensure_schema(conn)
        conn.execute(
            "INSERT INTO dashboard_sessions "
            "(session_id, credential_digest, label, scope, created_at, expires_at, revoked_at) "
            "VALUES ('ds_00000000000000000000000000000001', ?, 'laptop', 'read-only', ?, ?, NULL)",
            ("a" * 64, float(START + 1), float(START + 86400)),
        )
        conn.execute(
            "INSERT INTO dashboard_sessions "
            "(session_id, credential_digest, label, scope, created_at, expires_at, revoked_at) "
            "VALUES ('ds_00000000000000000000000000000002', ?, 'phone', 'read-only', ?, ?, ?)",
            ("b" * 64, float(START + 2), float(START + 86400), float(START + 3)),
        )
        for idx in range(extra_sessions):
            sid = f"ds_{idx + 10:032x}"
            dig = hashlib.sha256(sid.encode()).hexdigest()
            conn.execute(
                "INSERT INTO dashboard_sessions "
                "(session_id, credential_digest, label, scope, created_at, expires_at, revoked_at) "
                "VALUES (?, ?, ?, 'read-only', ?, ?, NULL)",
                (sid, dig, f"dev-{idx}", float(START + 10 + idx), float(START + 86400)),
            )

        # Seed a policy revision granting agent:scout ownership of pull-request findings
        if policy_activated:
            policy_doc = json.dumps(
                {
                    "schema": "brigade.fleet_policy.v1",
                    "seats": {
                        "claude-opus": {
                            "provider": "anthropic",
                            "model": "claude-opus-4",
                            "enabled": True,
                        },
                        "claude-sonnet": {
                            "provider": "anthropic",
                            "model": "claude-sonnet-4",
                            "enabled": True,
                        },
                    },
                    "defaults": {
                        "roles": {
                            "impl": "claude-opus",
                            "chef": "claude-sonnet",
                        }
                    },
                }
            )
        else:
            policy_doc = json.dumps(
                {
                    "schema": "brigade.fleet_policy.v1",
                    "defaults": {
                        "roles": {
                            "impl": "claude-opus",
                            "chef": "claude-sonnet",
                        }
                    },
                    "owners": {
                        "pr-triage": {
                            "label": "PR triage",
                            "match": {
                                "findings": ["pull-request"],
                                "principals": ["agent:scout"],
                            },
                        }
                    },
                }
            )
        policy_digest = "sha256:" + hashlib.sha256(policy_doc.encode("ascii")).hexdigest()
        conn.execute(
            "INSERT OR REPLACE INTO fleet_policy_revisions "
            "(revision, schema, digest, document, actor, reason, created_at, parent_revision) "
            "VALUES (2, 'brigade.fleet_policy.v1', ?, ?, 'admin', 'seed owners', ?, 1)",
            (policy_digest, policy_doc, iso(2)),
        )
        conn.execute(
            "UPDATE fleet_policy_meta SET current_revision=2, updated_at=? WHERE singleton=1",
            (iso(2),),
        )
        if policy_activated:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fleet_policy_migration (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    activated INTEGER NOT NULL CHECK (activated IN (0, 1)),
                    activated_at TEXT,
                    activated_by TEXT,
                    reason TEXT,
                    preview_digest TEXT NOT NULL,
                    policy_revision INTEGER NOT NULL,
                    roster_revision INTEGER NOT NULL,
                    preference_digest TEXT,
                    candidate_digest TEXT
                )
                """
            )
            conn.execute(
                "INSERT OR REPLACE INTO fleet_policy_migration "
                "(singleton, activated, activated_at, activated_by, reason, "
                "preview_digest, policy_revision, roster_revision) "
                "VALUES (1, 1, ?, 'admin', 'parity test', 'sha256:00', 2, 1)",
                (iso(3),),
            )

        # Fixed findings key file beside DB so HMACs match byte-for-byte between proxy and native
        key_path = path.parent / f"{path.name}.findings-key"
        key_path.write_bytes(bytes(range(32)))
        os.chmod(key_path, 0o600)

        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return tokens
    finally:
        conn.close()


class ColdNativeParityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="brigade-cold-native-"))
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.clock = self.tmp / "clock"
        self.clock.write_text(f"{START + 100}\n", encoding="utf-8")

    def launch_pair(
        self,
        *,
        with_identity: bool = True,
        with_migration: bool = True,
        with_roster: bool = True,
        policy_activated: bool = False,
        extra_sessions: int = 0,
        env_overrides: dict[str, str] | None = None,
    ):
        seed_path = self.tmp / "seed.db"
        tokens = seed_db(
            seed_path,
            with_identity=with_identity,
            with_migration=with_migration,
            with_roster=with_roster,
            policy_activated=policy_activated,
            extra_sessions=extra_sessions,
        )
        seed_key = seed_path.parent / f"{seed_path.name}.findings-key"
        hubs = []
        for label, native in (("proxy", False), ("native", True)):
            state = self.tmp / label
            state.mkdir()
            db_path = state / "fleet-hub.db"
            shutil.copy2(seed_path, db_path)
            key_dst = state / "fleet-hub.db.findings-key"
            shutil.copy2(seed_key, key_dst)
            os.chmod(key_dst, 0o600)
            template = (
                f"{BINARY} --host {{host}} --port {{port}} --db {db_path} "
                f"--token-file {{token}} --test-clock-file {self.clock} "
                f"--route-mode cold={'native' if native else 'proxy'}"
            )
            overrides = dict(env_overrides or {})
            if os.environ.get("BRIGADE_HUB_PYTHON"):
                overrides["BRIGADE_HUB_PYTHON"] = os.environ["BRIGADE_HUB_PYTHON"]
            hub = hc.launch_hub(
                template,
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=state,
                startup_timeout=30,
                env_overrides=overrides or None,
            )
            self.addCleanup(hc.stop_hub, hub)
            hubs.append(hub)
        return hubs[0], hubs[1], tokens

    def compare(
        self,
        proxy,
        native,
        tokens: dict[str, str],
        method: str,
        path: str,
        who: str,
        body: bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        include_content_type: bool = True,
    ):
        resps = []
        for hub in (proxy, native):
            tok = {
                "admin": hub.admin_token,
                "node-a": tokens["node-a"],
                "node-b": tokens["node-b"],
                "revoked": tokens["node-revoked"],
                "agent:scout": tokens["agent:scout"],
                "agent:ungranted": tokens["agent:ungranted"],
                "bogus": "not-a-valid-token",
                "none": None,
            }[who]
            resps.append(
                send(
                    hub,
                    method,
                    path,
                    token=tok,
                    body=body,
                    extra_headers=extra_headers,
                    include_content_type=include_content_type,
                )
            )
        case = (method, path, who, body)
        self.assertEqual(resps[0].status, resps[1].status, (case, resps[0].body, resps[1].body))
        self.assertEqual(resps[0].body, resps[1].body, case)
        return resps[0], resps[1]

    def test_audit_identity_roster_cloud_parity(self):
        proxy, native, tokens = self.launch_pair(with_identity=True, with_roster=True)

        # GET /audit auth + pagination + malformed
        for who in ("none", "bogus", "node-a", "admin"):
            self.compare(proxy, native, tokens, "GET", "/audit", who)
        for q in (
            "/audit?after_id=0&limit=1",
            "/audit?after_id=1&limit=10",
            "/audit?after_id=999",
            "/audit?foo=1",
            "/audit?limit=0",
            "/audit?limit=501",
            "/audit?after_id=-1",
            "/audit?after_id=abc",
            "/audit?limit=1&limit=2",
            "/audit?after_id=999999999999999999999999999999",
            "/audit?limit=999999999999999999999999999999",
        ):
            self.compare(proxy, native, tokens, "GET", q, "admin")

        # GET /mesh/identity public (with migration) -> 200 parity
        for who in ("none", "node-a", "admin"):
            r_id, _ = self.compare(proxy, native, tokens, "GET", "/mesh/identity", who)
            self.assertEqual(r_id.status, 200, r_id.body)
            self.assertIn("migration", json.loads(r_id.body))

        # GET /master-roster auth + header validation
        self.compare(proxy, native, tokens, "GET", "/master-roster", "none")
        self.compare(proxy, native, tokens, "GET", "/master-roster", "admin")
        self.compare(proxy, native, tokens, "GET", "/master-roster", "node-a")
        self.compare(
            proxy,
            native,
            tokens,
            "GET",
            "/master-roster",
            "node-a",
            extra_headers={"X-Brigade-Node-Id": "node-b"},
        )
        r_proxy, _ = self.compare(
            proxy,
            native,
            tokens,
            "GET",
            "/master-roster",
            "node-a",
            extra_headers={"X-Brigade-Node-Id": "node-a"},
        )
        self.assertEqual(r_proxy.status, 200)

        # Duplicate and non-UTF-8 X-Brigade-Node-Id headers -> 403 parity
        for raw_hdrs in (
            f"Authorization: Bearer {tokens['node-a']}\r\n"
            "X-Brigade-Node-Id: node-a\r\n"
            "X-Brigade-Node-Id: node-a\r\n".encode(),
            f"Authorization: Bearer {tokens['node-a']}\r\n"
            "X-Brigade-Node-Id: node-a\r\n".encode()
            + b"X-Brigade-Node-Id: \xff\xfe\r\n",
        ):
            resps = [
                send_raw(
                    hub,
                    b"GET /master-roster HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    + raw_hdrs
                    + b"Connection: close\r\n\r\n",
                )
                for hub in (proxy, native)
            ]
            self.assertEqual(resps[0][0], 403, resps)
            self.assertEqual(resps[0][0], resps[1][0], resps)
            self.assertEqual(resps[0][2], resps[1][2], resps)

        # GET /cloud?view=capabilities
        for who in ("none", "bogus", "node-a", "admin"):
            self.compare(proxy, native, tokens, "GET", "/cloud?view=capabilities", who)

    def test_identity_without_migration_parity(self):
        proxy, native, tokens = self.launch_pair(with_identity=True, with_migration=False)
        r_id, _ = self.compare(proxy, native, tokens, "GET", "/mesh/identity", "none")
        self.assertEqual(r_id.status, 200, r_id.body)
        parsed = json.loads(r_id.body)
        self.assertEqual(parsed["hub_id"], "h_testidentity1234567890")
        self.assertNotIn("migration", parsed)

    def test_missing_identity_and_empty_roster_parity(self):
        proxy, native, tokens = self.launch_pair(with_identity=False, with_roster=False)
        r_id, _ = self.compare(proxy, native, tokens, "GET", "/mesh/identity", "none")
        self.assertEqual(r_id.status, 404)
        r_ros, _ = self.compare(
            proxy,
            native,
            tokens,
            "GET",
            "/master-roster",
            "node-a",
            extra_headers={"X-Brigade-Node-Id": "node-a"},
        )
        self.assertEqual(r_ros.status, 404)

    def test_preference_read_write_and_validation_parity(self):
        proxy, native, tokens = self.launch_pair()
        for who in ("none", "bogus", "node-a", "admin"):
            self.compare(proxy, native, tokens, "GET", "/preference", who)

        # PUT auth denials
        valid = json.dumps({"impl": "claude-opus", "notes": "prefer fast review"}).encode()
        self.compare(proxy, native, tokens, "PUT", "/preference", "none", body=valid)
        self.compare(proxy, native, tokens, "PUT", "/preference", "node-a", body=valid)

        # Malformed / empty / secret-bearing PUTs
        for bad in (
            b"",
            b"not-json",
            b"null",
            b"[]",
            json.dumps({"unknown": 1}).encode(),
            json.dumps({"impl": "BAD SEAT!"}).encode(),
            json.dumps({"notes": "ghp_" + "secretvalue1234567890"}).encode(),
            json.dumps({"notes": "/Users/" + "alice/secret"}).encode(),
            json.dumps({"preference": {"impl": "claude-opus"}, "pad": [0] * 1001}).encode(),
        ):
            self.compare(proxy, native, tokens, "PUT", "/preference", "admin", body=bad)

        # Exponent-overflow float in ignored sibling field falls back to Python parity
        r_exp, _ = self.compare(
            proxy,
            native,
            tokens,
            "PUT",
            "/preference",
            "admin",
            body=b'{"preference":{"impl":"claude-opus"},"ignored":1e400}',
        )
        self.assertEqual(r_exp.status, 200)

        # Valid PUT + read-after-write
        r_put, _ = self.compare(proxy, native, tokens, "PUT", "/preference", "admin", body=valid)
        self.assertEqual(r_put.status, 200)
        self.compare(proxy, native, tokens, "GET", "/preference", "node-a")

    def test_preference_after_policy_migration_parity(self):
        proxy, native, tokens = self.launch_pair(policy_activated=True)
        r_get, _ = self.compare(proxy, native, tokens, "GET", "/preference", "node-a")
        self.assertEqual(r_get.status, 200)
        self.assertEqual(json.loads(r_get.body)["preference"]["impl"], "claude-opus")
        self.assertEqual(json.loads(r_get.body)["preference"]["chef"], "claude-sonnet")
        valid = json.dumps({"impl": "claude-opus"}).encode()
        r_put, _ = self.compare(proxy, native, tokens, "PUT", "/preference", "admin", body=valid)
        self.assertEqual(r_put.status, 400)

    def test_dashboard_sessions_and_enrollment_parity(self):
        proxy, native, tokens = self.launch_pair()
        # Auth denials
        for who in ("none", "bogus", "node-a"):
            self.compare(proxy, native, tokens, "GET", "/dashboard/sessions", who)
            self.compare(proxy, native, tokens, "POST", "/dashboard/enrollment", who, body=b"{}")
            self.compare(proxy, native, tokens, "POST", "/dashboard/sessions", who, body=b"{}")

        # Session listing + pagination + malformed queries
        for q in (
            "/dashboard/sessions",
            "/dashboard/sessions?all=1",
            "/dashboard/sessions?after=ds_00000000000000000000000000000001",
            "/dashboard/sessions?all=1&after=ds_00000000000000000000000000000001",
            "/dashboard/sessions?all=2",
            "/dashboard/sessions?after=bad",
            "/dashboard/sessions?unknown=1",
        ):
            self.compare(proxy, native, tokens, "GET", q, "admin")

        # POST header & body validation parity
        self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/dashboard/enrollment",
            "admin",
            body=b"{}",
            include_content_type=False,
        )
        for bad in (
            b'{"label": "a", "label": "b"}',
            b'{"extra": 1}',
            json.dumps({"label": "x" * 65}).encode(),
        ):
            self.compare(proxy, native, tokens, "POST", "/dashboard/enrollment", "admin", body=bad)

        # Mint enrollment (random code, so compare shape & status)
        rp = send(proxy, "POST", "/dashboard/enrollment", token=proxy.admin_token, body=b'{"label": "desk"}')
        rn = send(native, "POST", "/dashboard/enrollment", token=native.admin_token, body=b'{"label": "desk"}')
        self.assertEqual(rp.status, 201)
        self.assertEqual(rn.status, 201)
        jp, jn = json.loads(rp.body), json.loads(rn.body)
        self.assertEqual(list(jp.keys()), list(jn.keys()))
        self.assertEqual(jp["expires_at"], jn["expires_at"])
        self.assertTrue(jn["code"])

        # Revoke session parity
        revoke_body = json.dumps(
            {"action": "revoke", "session_id": "ds_00000000000000000000000000000001"}
        ).encode()
        r_rev, _ = self.compare(proxy, native, tokens, "POST", "/dashboard/sessions", "admin", body=revoke_body)
        self.assertEqual(r_rev.status, 200)
        # Missing session -> 404
        missing_body = json.dumps(
            {"action": "revoke", "session_id": "ds_000000000000000000000000000000ff"}
        ).encode()
        r_miss, _ = self.compare(proxy, native, tokens, "POST", "/dashboard/sessions", "admin", body=missing_body)
        self.assertEqual(r_miss.status, 404)

        # Raw framing refusals on dashboard POST (Transfer-Encoding, >i64::MAX Content-Length)
        # Native cold=native enforces Python's dashboard plain-text refusal + CSP/Vary headers.
        for hdr_block, expected_status in (
            (b"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n", 400),
            (b"Content-Type: application/json\r\nContent-Length: 10000000000000000000\r\n", 413),
        ):
            status, headers, body = send_raw(
                native,
                b"POST /dashboard/enrollment HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                + f"Authorization: Bearer {native.admin_token}\r\n".encode()
                + hdr_block
                + b"Connection: close\r\n\r\n{}",
            )
            self.assertEqual(status, expected_status, (status, headers, body))
            self.assertIn(b"Dashboard request refused.\n", body)
            self.assertIn("content-security-policy", headers)
            self.assertEqual(headers.get("vary"), "Cookie")
        # Conflicting duplicate Content-Length is rejected with 400 on both.
        dup_status, _, _ = send_raw(
            native,
            b"POST /dashboard/enrollment HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            + f"Authorization: Bearer {native.admin_token}\r\n".encode()
            + b"Content-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 3\r\n"
            + b"Connection: close\r\n\r\n{}",
        )
        self.assertEqual(dup_status, 400)

    def test_dashboard_sessions_pagination_over_100_parity(self):
        proxy, native, tokens = self.launch_pair(extra_sessions=105)
        r1, _ = self.compare(proxy, native, tokens, "GET", "/dashboard/sessions", "admin")
        self.assertEqual(r1.status, 200)
        p1 = json.loads(r1.body)
        self.assertEqual(len(p1["sessions"]), 100)
        self.assertIsNotNone(p1["next_after"])
        r2, _ = self.compare(
            proxy, native, tokens, "GET", f"/dashboard/sessions?after={p1['next_after']}", "admin"
        )
        self.assertEqual(r2.status, 200)
        self.assertIsNone(json.loads(r2.body)["next_after"])

    def test_findings_auth_validation_and_lifecycle_parity(self):
        proxy, native, tokens = self.launch_pair()
        obs = json.dumps(
            {
                "action": "observe",
                "kind": "pr",
                "key": "org/repo#42",
                "url": "https://github.com/org/repo/pull/42?utm_source=test",
            }
        ).encode()

        # Auth denials
        for who in ("none", "bogus", "revoked", "agent:ungranted"):
            self.compare(proxy, native, tokens, "POST", "/findings", who, body=obs)

        # Oversized, empty, null & malformed
        self.compare(proxy, native, tokens, "POST", "/findings", "admin", body=b" " * 16385)
        self.compare(proxy, native, tokens, "POST", "/findings", "admin", body=b"")
        self.compare(proxy, native, tokens, "POST", "/findings", "admin", body=b"null")
        self.compare(proxy, native, tokens, "POST", "/findings", "admin", body=b"not-json")
        self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/findings",
            "admin",
            body=json.dumps({"action": "nope"}).encode(),
        )

        # Grant agent:scout via admin action (verifies grant parity + sets exact epoch)
        grant_body = json.dumps(
            {"action": "grant", "principal_id": "agent:scout", "enabled": True}
        ).encode()
        self.compare(proxy, native, tokens, "POST", "/findings", "agent:scout", body=grant_body)
        r_grant, _ = self.compare(proxy, native, tokens, "POST", "/findings", "admin", body=grant_body)
        self.assertEqual(r_grant.status, 200)

        # Observe (random finding_id + reservation_id, compare keys + deterministic fields)
        rp = send(proxy, "POST", "/findings", token=tokens["agent:scout"], body=obs)
        rn = send(native, "POST", "/findings", token=tokens["agent:scout"], body=obs)
        self.assertEqual(rp.status, 200, (rp.body, rn.body))
        self.assertEqual(rn.status, 200, (rp.body, rn.body))
        jp, jn = json.loads(rp.body), json.loads(rn.body)
        self.assertEqual(list(jp.keys()), list(jn.keys()))
        self.assertEqual(jp["state"], "open")
        self.assertEqual(jn["state"], "open")
        self.assertEqual(jp["first_seen"], jn["first_seen"])
        import hmac

        report_hmac_key = hmac.new(bytes(range(32)), b"brigade.findings.report.v1", hashlib.sha256).digest()

        def expected_report_key(finding_id: str) -> str:
            return hmac.new(report_hmac_key, f"report:{finding_id}".encode("utf-8"), hashlib.sha256).hexdigest()

        self.assertEqual(jp["owner"], "pr-triage")
        self.assertEqual(jn["owner"], "pr-triage")
        self.assertEqual(jp["reservation_expires_at"], jn["reservation_expires_at"])
        self.assertIsNotNone(jp["reservation"])
        self.assertIsNotNone(jn["reservation"])
        self.assertEqual(list(jp["reservation"].keys()), list(jn["reservation"].keys()))
        self.assertEqual(jp["reservation"]["generation"], jn["reservation"]["generation"])
        self.assertEqual(jp["reservation"]["expires_at"], jn["reservation"]["expires_at"])
        self.assertEqual(jp["reservation"]["report_key"], expected_report_key(jp["finding_id"]))
        self.assertEqual(jn["reservation"]["report_key"], expected_report_key(jn["finding_id"]))

        # 409 conflicts: wrong generation on reported + non-holder resolve while live reservation held
        for hub, j in ((proxy, jp), (native, jn)):
            bad_rep = json.dumps(
                {
                    "action": "reported",
                    "finding_id": j["finding_id"],
                    "reservation_id": j["reservation"]["reservation_id"],
                    "generation": j["reservation"]["generation"] + 99,
                    "report_ref": "https://github.com/org/repo/pull/42",
                }
            ).encode()
            r_bad_rep = send(hub, "POST", "/findings", token=tokens["agent:scout"], body=bad_rep)
            self.assertEqual(r_bad_rep.status, 409, r_bad_rep.body)

            live_res = json.dumps({"action": "resolve", "finding_id": j["finding_id"]}).encode()
            # Non-admin non-holder resolving while agent:scout holds a live reservation -> 409 finding_reserved
            r_live = send(hub, "POST", "/findings", token=tokens["node-a"], body=live_res)
            self.assertEqual(r_live.status, 409, r_live.body)

        # Node caller auth + job URL canonicalization + email kind parity
        job_obs = json.dumps(
            {
                "action": "observe",
                "kind": "job",
                "key": "http://Example.COM:80/jobs/42/?utm_source=x&b=2&a=1#frag",
            }
        ).encode()
        rp_job = send(proxy, "POST", "/findings", token=tokens["node-a"], body=job_obs)
        rn_job = send(native, "POST", "/findings", token=tokens["node-a"], body=job_obs)
        self.assertEqual(rp_job.status, 200, (rp_job.body, rn_job.body))
        self.assertEqual(rn_job.status, 200, (rp_job.body, rn_job.body))
        jp_job, jn_job = json.loads(rp_job.body), json.loads(rn_job.body)
        self.assertEqual(list(jp_job.keys()), list(jn_job.keys()))
        self.assertEqual(jp_job["state"], jn_job["state"])
        self.assertEqual(jp_job["owner"], jn_job["owner"])
        self.assertEqual(jp_job["reservation"], jn_job["reservation"])
        # Re-observing the canonicalized URL returns the same finding_id on both hubs
        job_obs_canon = json.dumps(
            {
                "action": "observe",
                "kind": "job",
                "key": "https://example.com/jobs/42?a=1&b=2",
            }
        ).encode()
        rp_job2 = send(proxy, "POST", "/findings", token=tokens["node-a"], body=job_obs_canon)
        rn_job2 = send(native, "POST", "/findings", token=tokens["node-a"], body=job_obs_canon)
        self.assertEqual(json.loads(rp_job2.body)["finding_id"], jp_job["finding_id"])
        self.assertEqual(json.loads(rn_job2.body)["finding_id"], jn_job["finding_id"])

        email_obs = json.dumps(
            {
                "action": "observe",
                "kind": "email",
                "key": "msg-abc-123@example.com",
            }
        ).encode()
        rp_em = send(proxy, "POST", "/findings", token=tokens["node-a"], body=email_obs)
        rn_em = send(native, "POST", "/findings", token=tokens["node-a"], body=email_obs)
        self.assertEqual(rp_em.status, 200, (rp_em.body, rn_em.body))
        self.assertEqual(rn_em.status, 200, (rp_em.body, rn_em.body))
        jp_em, jn_em = json.loads(rp_em.body), json.loads(rn_em.body)
        self.assertEqual(list(jp_em.keys()), list(jn_em.keys()))
        self.assertEqual(jp_em["state"], jn_em["state"])
        self.assertEqual(jp_em["reservation"], jn_em["reservation"])

        # Reported using each hub's finding_id + reservation -> compare keys & state
        for hub, j in ((proxy, jp), (native, jn)):
            rep_body = json.dumps(
                {
                    "action": "reported",
                    "finding_id": j["finding_id"],
                    "reservation_id": j["reservation"]["reservation_id"],
                    "generation": j["reservation"]["generation"],
                    "report_ref": "https://github.com/org/repo/pull/42?utm_source=x",
                }
            ).encode()
            r = send(hub, "POST", "/findings", token=tokens["agent:scout"], body=rep_body)
            self.assertEqual(r.status, 200, r.body)
            parsed = json.loads(r.body)
            self.assertEqual(parsed["state"], "reported")
            self.assertEqual(parsed["report_ref"], "https://github.com/org/repo/pull/42?utm_source=x")

        # Observe after report -> state=reported on both
        rp2 = send(proxy, "POST", "/findings", token=tokens["agent:scout"], body=obs)
        rn2 = send(native, "POST", "/findings", token=tokens["agent:scout"], body=obs)
        self.assertEqual(rp2.status, 200)
        self.assertEqual(rn2.status, 200)
        jp2, jn2 = json.loads(rp2.body), json.loads(rn2.body)
        self.assertEqual(list(jp2.keys()), list(jn2.keys()))
        self.assertEqual(jp2["state"], "reported")
        self.assertEqual(jn2["state"], "reported")
        self.assertEqual(jp2["report_ref"], jn2["report_ref"])

        # Advance clock past reservation expiry, then verify 403 resolve by non-owner node caller
        self.clock.write_text(f"{START + 5000}\n", encoding="utf-8")
        for hub, j in ((proxy, jp), (native, jn)):
            res_body = json.dumps({"action": "resolve", "finding_id": j["finding_id"]}).encode()
            r_forbid = send(hub, "POST", "/findings", token=tokens["node-a"], body=res_body)
            self.assertEqual(r_forbid.status, 403, r_forbid.body)

        # Resolve -> compare keys & state
        for hub, j in ((proxy, jp), (native, jn)):
            res_body = json.dumps({"action": "resolve", "finding_id": j["finding_id"]}).encode()
            r = send(hub, "POST", "/findings", token=tokens["agent:scout"], body=res_body)
            self.assertEqual(r.status, 200, r.body)
            self.assertEqual(json.loads(r.body)["state"], "resolved")

        # Missing finding -> exact byte parity 404
        missing_res = json.dumps({"action": "resolve", "finding_id": "nonexistent-finding"}).encode()
        self.compare(proxy, native, tokens, "POST", "/findings", "agent:scout", body=missing_res)

        # Revoke grant -> exact byte parity
        revoke_grant = json.dumps(
            {"action": "grant", "principal_id": "agent:scout", "enabled": False}
        ).encode()
        r_rev_grant, _ = self.compare(
            proxy, native, tokens, "POST", "/findings", "admin", body=revoke_grant
        )
        self.assertEqual(r_rev_grant.status, 200)

    def test_master_roster_post_parity(self) -> None:
        proxy, native, tokens = self.launch_pair(with_roster=False)
        doc1 = json.dumps(
            {
                "schema": "brigade.fleet_master_roster.v1",
                "revision": 1,
                "seats": [
                    {
                        "name": "planner",
                        "cli": "claude",
                        "model": "claude-opus-4-6",
                        "purpose": "planning",
                        "caveats": [],
                        "fallbacks": [],
                        "enabled": True,
                    },
                    {
                        "name": "worker",
                        "cli": "codex",
                        "model": "gpt-5",
                        "purpose": "implementation",
                        "caveats": ["focused-verification"],
                        "fallbacks": ["planner"],
                        "enabled": True,
                    },
                ],
            }
        )
        valid_body = json.dumps({"expected_revision": 0, "document": doc1}).encode()

        # Auth denials (including auth-before-framing checks)
        for who in ("none", "bogus", "revoked", "node-a"):
            self.compare(proxy, native, tokens, "POST", "/master-roster", who, body=valid_body)
        self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/master-roster",
            "node-a",
            body=b"{bad",
            include_content_type=False,
        )

        # Malformed inputs
        for bad in (
            b"",
            b"{bad",
            b"[]",
            b"{}",
            json.dumps({"expected_revision": True, "document": doc1}).encode(),
            json.dumps({"expected_revision": -1, "document": doc1}).encode(),
            json.dumps({"expected_revision": 0, "document": doc1, "extra": 1}).encode(),
            json.dumps({"expected_revision": 0, "document": 123}).encode(),
            json.dumps({"expected_revision": 0, "document": "{bad"}).encode(),
            json.dumps(
                {
                    "expected_revision": 0,
                    "document": '{"schema":"brigade.fleet_master_roster.v1","revision":1,"revision":1,"seats":[]}',
                }
            ).encode(),
            json.dumps(
                {
                    "expected_revision": 0,
                    "document": json.dumps(
                        {
                            "schema": "brigade.fleet_master_roster.v1",
                            "revision": 1,
                            "seats": [
                                {
                                    "name": "a",
                                    "cli": "claude",
                                    "model": "m",
                                    "purpose": "implementation",
                                    "caveats": [],
                                    "fallbacks": ["missing"],
                                    "enabled": True,
                                }
                            ],
                        }
                    ),
                }
            ).encode(),
            # Non-standard JSON accepted by Python json.loads (NaN, 1e400, lone surrogate)
            b'{"expected_revision": 0, "document": "{}", "extra": NaN}',
            b'{"expected_revision": 0, "document": "{}", "extra": 1e400}',
            b'{"expected_revision": 0, "document": "{\\"note\\": \\"\\ud800\\"}"}',
            # Cf (\u200b), Zl (\u2028), Zp (\u2029) chars in seat purpose/caveat + fallback chaining
            *(
                json.dumps(
                    {
                        "expected_revision": 0,
                        "document": json.dumps(
                            {
                                "schema": "brigade.fleet_master_roster.v1",
                                "revision": 1,
                                "seats": [
                                    {
                                        "name": "a",
                                        "cli": "claude",
                                        "model": "claude-sonnet-4-6[200k]",
                                        "purpose": f"impl{bad_ch}",
                                        "caveats": [],
                                        "fallbacks": [],
                                        "enabled": True,
                                    }
                                ],
                            }
                        ),
                    }
                ).encode()
                for bad_ch in ("\u200b", "\u2028", "\u2029")
            ),
            json.dumps(
                {
                    "expected_revision": 0,
                    "document": json.dumps(
                        {
                            "schema": "brigade.fleet_master_roster.v1",
                            "revision": 1,
                            "seats": [
                                {
                                    "name": "a",
                                    "cli": "claude",
                                    "model": "claude-sonnet-4-6",
                                    "purpose": "implementation",
                                    "caveats": [],
                                    "fallbacks": ["b"],
                                    "enabled": True,
                                },
                                {
                                    "name": "b",
                                    "cli": "codex",
                                    "model": "gpt-5",
                                    "purpose": "implementation",
                                    "caveats": [],
                                    "fallbacks": ["c"],
                                    "enabled": True,
                                },
                                {
                                    "name": "c",
                                    "cli": "codex",
                                    "model": "gpt-5",
                                    "purpose": "implementation",
                                    "caveats": [],
                                    "fallbacks": [],
                                    "enabled": True,
                                },
                            ],
                        }
                    ),
                }
            ).encode(),
        ):
            r, _ = self.compare(proxy, native, tokens, "POST", "/master-roster", "admin", body=bad)
            self.assertEqual(r.status, 400, (bad, r.body))

        # Publish revision 0 -> 1
        r1, _ = self.compare(
            proxy, native, tokens, "POST", "/master-roster", "admin", body=valid_body
        )
        self.assertEqual(r1.status, 200, r1.body)
        self.compare(proxy, native, tokens, "GET", "/master-roster", "admin")

        # Exact duplicate replay at expected_revision=0 returns 200
        r_dup, _ = self.compare(
            proxy, native, tokens, "POST", "/master-roster", "admin", body=valid_body
        )
        self.assertEqual(r_dup.status, 200, r_dup.body)

        # Different document at stale expected_revision=0 -> 409 conflict
        doc2 = json.dumps(
            {
                "schema": "brigade.fleet_master_roster.v1",
                "revision": 2,
                "seats": [
                    {
                        "name": "planner",
                        "cli": "claude",
                        "model": "claude-sonnet-4-6",
                        "purpose": "planning",
                        "caveats": [],
                        "fallbacks": [],
                        "enabled": True,
                    }
                ],
            }
        )
        conflict_body = json.dumps({"expected_revision": 0, "document": doc2}).encode()
        r_conf, _ = self.compare(
            proxy, native, tokens, "POST", "/master-roster", "admin", body=conflict_body
        )
        self.assertEqual(r_conf.status, 409, r_conf.body)

        # Publish revision 1 -> 2 with model [200k] suffix
        doc2_suffix = json.dumps(
            {
                "schema": "brigade.fleet_master_roster.v1",
                "revision": 2,
                "seats": [
                    {
                        "name": "planner",
                        "cli": "claude",
                        "model": "claude-sonnet-4-6[200k]",
                        "purpose": "planning",
                        "caveats": [],
                        "fallbacks": [],
                        "enabled": True,
                    }
                ],
            }
        )
        # revision > current with stale expected_revision -> 409
        doc_future = json.dumps(
            {
                "schema": "brigade.fleet_master_roster.v1",
                "revision": 5,
                "seats": [],
            }
        )
        r_future_stale, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/master-roster",
            "admin",
            body=json.dumps({"expected_revision": 0, "document": doc_future}).encode(),
        )
        self.assertEqual(r_future_stale.status, 409, r_future_stale.body)

        update_body = json.dumps({"expected_revision": 1, "document": doc2_suffix}).encode()
        r2, _ = self.compare(
            proxy, native, tokens, "POST", "/master-roster", "admin", body=update_body
        )
        self.assertEqual(r2.status, 200, r2.body)
        self.compare(proxy, native, tokens, "GET", "/master-roster", "node-a")

    def test_mesh_identity_and_statements_post_parity(self) -> None:
        import base64

        proxy, native, tokens = self.launch_pair(with_identity=False, with_roster=False)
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
        id_body = json.dumps({"identity": id_v1}).encode()

        # Auth denials for both POST /mesh/identity and POST /mesh/statements
        for path in ("/mesh/identity", "/mesh/statements"):
            for who in ("none", "bogus", "revoked", "node-a"):
                self.compare(proxy, native, tokens, "POST", path, who, body=id_body)

        # Malformed POST /mesh/identity
        for bad in (
            b"",
            b"{bad",
            b"[]",
            b"{}",
            json.dumps({"identity": "not-an-object"}).encode(),
            json.dumps({"identity": {**id_v1, "seq": -1}}).encode(),
            json.dumps({"identity": {**id_v1, "require_sealed": True}}).encode(),
            json.dumps({"identity": id_v1, "migration": "bad"}).encode(),
        ):
            r, _ = self.compare(proxy, native, tokens, "POST", "/mesh/identity", "admin", body=bad)
            self.assertEqual(r.status, 400, (bad, r.body))

        # Initial install + GET /mesh/identity parity
        r_init, _ = self.compare(
            proxy, native, tokens, "POST", "/mesh/identity", "admin", body=id_body
        )
        self.assertEqual(r_init.status, 200, r_init.body)
        self.compare(proxy, native, tokens, "GET", "/mesh/identity", "none")

        # Update with seq=2 and valid migration metadata
        id_v2 = {**id_v1, "seq": 2}
        id_v2_canon = json.dumps(id_v2, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        id_v2_sha = base64.urlsafe_b64encode(hashlib.sha256(id_v2_canon).digest()).rstrip(b"=").decode("ascii")
        old_hub_id = "h_" + base64.urlsafe_b64encode(b"\x99" * 16).rstrip(b"=").decode("ascii")
        mig = {
            "v": 1,
            "old_hub_id": old_hub_id,
            "new_hub_id": hub_id,
            "new_hub_sig_pub": pub_key,
            "new_identity_seq": 2,
            "new_identity_sha256": id_v2_sha,
            "endpoint": "https://hub2.example.com:8443",
            "created_at": "2026-06-01T00:00:00Z",
            "seq": 1,
            "sig": sig_bytes,
        }
        r_v2, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/mesh/identity",
            "admin",
            body=json.dumps({"identity": id_v2, "migration": mig}).encode(),
        )
        self.assertEqual(r_v2.status, 200, r_v2.body)
        self.compare(proxy, native, tokens, "GET", "/mesh/identity", "none")

        # Stale seq=1 -> 409 conflict; different hub_id -> 409 conflict
        r_stale, _ = self.compare(
            proxy, native, tokens, "POST", "/mesh/identity", "admin", body=id_body
        )
        self.assertEqual(r_stale.status, 409, r_stale.body)
        other_pub_raw = b"\x33" * 32
        other_pub = base64.urlsafe_b64encode(other_pub_raw).rstrip(b"=").decode("ascii")
        other_hub_id = (
            "h_"
            + base64.urlsafe_b64encode(
                hashlib.sha256(b"brigade-mesh/v1/hub-id\0" + other_pub_raw).digest()[:16]
            )
            .rstrip(b"=")
            .decode("ascii")
        )
        r_hub, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/mesh/identity",
            "admin",
            body=json.dumps(
                {"identity": {**id_v2, "hub_id": other_hub_id, "hub_sig_pub": other_pub, "seq": 3}}
            ).encode(),
        )
        self.assertEqual(r_hub.status, 200, r_hub.body)
        # Equivocation at same seq=3 with different capabilities -> 409 conflict
        r_equiv, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/mesh/identity",
            "admin",
            body=json.dumps(
                {
                    "identity": {
                        **id_v2,
                        "hub_id": other_hub_id,
                        "hub_sig_pub": other_pub,
                        "capabilities": ["messages"],
                        "seq": 3,
                    }
                }
            ).encode(),
        )
        self.assertEqual(r_equiv.status, 409, r_equiv.body)

        # Historical exact replay of an older seq for the same signer -> 409
        r_hist, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/mesh/identity",
            "admin",
            body=json.dumps({"identity": id_v1}).encode(),
        )
        self.assertEqual(r_hist.status, 409, r_hist.body)

        # Identity upload with an oversized integer in an opaque field must
        # round-trip exact digits on GET and must not block subsequent updates.
        big_id_int = 10**30 + 987654321
        id_v3_big = {**id_v2, "seq": 3, "opaque_big": big_id_int}
        r_id_big, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/mesh/identity",
            "admin",
            body=json.dumps({"identity": id_v3_big}).encode(),
        )
        self.assertEqual(r_id_big.status, 200, r_id_big.body)
        r_get_big, _ = self.compare(proxy, native, tokens, "GET", "/mesh/identity", "none")
        self.assertEqual(r_get_big.status, 200, r_get_big.body)
        self.assertIn(str(big_id_int).encode(), r_get_big.body)
        id_v4 = {**id_v2, "seq": 4}
        r_id_v4, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/mesh/identity",
            "admin",
            body=json.dumps({"identity": id_v4}).encode(),
        )
        self.assertEqual(r_id_v4.status, 200, r_id_v4.body)

        # Non-standard JSON (NaN, 1e400, lone surrogate) on POST /mesh/identity
        for raw_nonstd in (
            b'{"identity": {"v": 1, "bad": NaN}}',
            b'{"identity": {"v": 1, "bad": 1e400}}',
            b'{"identity": {"v": 1, "bad": "\\ud800"}}',
        ):
            r_ns, _ = self.compare(
                proxy, native, tokens, "POST", "/mesh/identity", "admin", body=raw_nonstd
            )
            self.assertEqual(r_ns.status, 400, (raw_nonstd, r_ns.body))

        # Non-canonical compact hub_meta.identity with oversized int formats identically to Python
        compact_big = (
            json.dumps(id_v3_big, separators=(",", ":"))
        )
        for label in ("proxy", "native"):
            conn = sqlite3.connect(self.tmp / label / "fleet-hub.db")
            conn.execute("UPDATE hub_meta SET value=? WHERE key='identity'", (compact_big,))
            conn.commit()
            conn.close()
        r_compact, _ = self.compare(proxy, native, tokens, "GET", "/mesh/identity", "none")
        self.assertEqual(r_compact.status, 200, r_compact.body)
        self.assertIn(b": ", r_compact.body)

        # Corrupt hub_meta.identity containing an oversized int token must return 500, never 200
        for label in ("proxy", "native"):
            conn = sqlite3.connect(self.tmp / label / "fleet-hub.db")
            conn.execute(
                "UPDATE hub_meta SET value=? WHERE key='identity'",
                ("broken 999999999999999999999999",),
            )
            conn.commit()
            conn.close()
        r_corrupt, _ = self.compare(proxy, native, tokens, "GET", "/mesh/identity", "none")
        self.assertNotEqual(r_corrupt.status, 200, r_corrupt.body)

        # POST /mesh/statements malformed inputs (including NaN and 1e400)
        for bad in (
            b"",
            b"{bad",
            b"[]",
            b"{}",
            b'{"kind": "membership", "statement": {"seq": 1, "bad": NaN}}',
            b'{"kind": "membership", "statement": {"seq": 1, "bad": 1e400}}',
            json.dumps({"kind": "bogus", "statement": {"seq": 1}}).encode(),
            json.dumps({"kind": "membership", "statement": "nope"}).encode(),
            json.dumps({"kind": "membership", "statement": {"seq": True}}).encode(),
            json.dumps({"kind": "membership", "statement": {"seq": -1}}).encode(),
        ):
            r, _ = self.compare(
                proxy, native, tokens, "POST", "/mesh/statements", "admin", body=bad
            )
            self.assertEqual(r.status, 400, (bad, r.body))

        # Escaped lone surrogate in opaque statement field is accepted by Python (200 parity)
        r_surr, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/mesh/statements",
            "admin",
            body=b'{"kind": "membership", "statement": {"seq": 0, "note": "\\ud800"}}',
        )
        self.assertEqual(r_surr.status, 200, r_surr.body)

        # Valid statements for all three kinds + seq monotonicity
        for kind in ("membership", "manifest", "revocation"):
            stmt1 = json.dumps({"kind": kind, "statement": {"seq": 1, "items": [kind]}}).encode()
            rs1, _ = self.compare(
                proxy, native, tokens, "POST", "/mesh/statements", "admin", body=stmt1
            )
            self.assertEqual(rs1.status, 200, rs1.body)
            # Same seq -> exact parity with Python
            self.compare(proxy, native, tokens, "POST", "/mesh/statements", "admin", body=stmt1)
            # Higher seq -> 200
            stmt2 = json.dumps({"kind": kind, "statement": {"seq": 2, "items": [kind, "v2"]}}).encode()
            rs2, _ = self.compare(
                proxy, native, tokens, "POST", "/mesh/statements", "admin", body=stmt2
            )
            self.assertEqual(rs2.status, 200, rs2.body)

        # Oversized integer in opaque statement field preserves exact digits (no float rounding)
        big_int = 10**30 + 123456789
        stmt_big = (
            f'{{"kind":"membership","statement":{{"seq":3,"opaque_big":{big_int}}}}}'
        ).encode("ascii")
        rs_big, _ = self.compare(
            proxy, native, tokens, "POST", "/mesh/statements", "admin", body=stmt_big
        )
        self.assertEqual(rs_big.status, 200, rs_big.body)
        for label in ("proxy", "native"):
            conn = sqlite3.connect(self.tmp / label / "fleet-hub.db")
            stored = conn.execute(
                "SELECT statement FROM fleet_mesh_statements WHERE kind='membership'"
            ).fetchone()[0]
            conn.close()
            self.assertIn(str(big_int), stored, label)

        # Existing stored statement containing an escaped lone surrogate must not block other kinds
        for label in ("proxy", "native"):
            conn = sqlite3.connect(self.tmp / label / "fleet-hub.db")
            conn.execute(
                "UPDATE fleet_mesh_statements SET statement=? WHERE kind='revocation'",
                (r'{"seq": 2, "note": "\ud800"}',),
            )
            conn.commit()
            conn.close()
        stmt_after = json.dumps({"kind": "manifest", "statement": {"seq": 3, "ok": True}}).encode()
        rs_after, _ = self.compare(
            proxy, native, tokens, "POST", "/mesh/statements", "admin", body=stmt_after
        )
        self.assertEqual(rs_after.status, 200, rs_after.body)

        # Oversized-int sibling statement near 8 MiB response size limit must not undercount
        big_pad = "1" + ("0" * 4000)
        huge_existing = '{"seq": 3, "big": ' + big_pad + ', "pad": "' + ("x" * (8 * 1024 * 1024 - 4500)) + '"}'
        for label in ("proxy", "native"):
            conn = sqlite3.connect(self.tmp / label / "fleet-hub.db")
            conn.execute(
                "UPDATE fleet_mesh_statements SET statement=? WHERE kind='membership'",
                (huge_existing,),
            )
            conn.commit()
            conn.close()
        stmt_over = json.dumps({"kind": "manifest", "statement": {"seq": 4, "pad": "y" * 2000}}).encode()
        rs_over, _ = self.compare(
            proxy, native, tokens, "POST", "/mesh/statements", "admin", body=stmt_over
        )
        self.assertEqual(rs_over.status, 400, rs_over.body)

    def test_events_messages_disabled_parity(self) -> None:
        proxy, native, tokens = self.launch_pair()
        for payload in (
            {"action": "events_list"},
            {"action": "events_unsubscribe", "id": "sub_abc"},
            {"action": "events_subscribe", "name": "message.created"},
            {"action": "events_bogus"},
        ):
            raw = json.dumps(payload).encode()
            # Unauthenticated -> 401
            r401, _ = self.compare(proxy, native, tokens, "POST", "/messages", "none", body=raw)
            self.assertEqual(r401.status, 401)
            # Admin token -> 403 a node principal is required
            r403, _ = self.compare(proxy, native, tokens, "POST", "/messages", "admin", body=raw)
            self.assertEqual(r403.status, 403)
            # Node token -> 404 events_disabled
            r404, _ = self.compare(proxy, native, tokens, "POST", "/messages", "node-a", body=raw)
            self.assertEqual(r404.status, 404)

        # Non-events POST /messages action still works identically when cold=native, messages=proxy
        r_list, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "node-a",
            body=json.dumps({"action": "list"}).encode(),
        )
        self.assertEqual(r_list.status, 200)

    def test_events_messages_enabled_parity(self) -> None:
        proxy, native, tokens = self.launch_pair(
            env_overrides={"BRIGADE_FLEET_EVENTS_CALLBACK_HOSTS": "example.com"}
        )

        # Seed identical subscriptions & deliveries in both hub DBs
        sub_a_id = "sub_node_a_manual"
        sub_b_id = "sub_node_b_manual"
        tuple_canonical = '{"recipient":"node-a"}'
        tuple_list = json.dumps(
            ["node-a", "https://example.com/hook", "message.created", tuple_canonical]
        )
        tuple_sid = "sub_" + hashlib.sha256(tuple_list.encode("utf-8")).hexdigest()
        claim_sid = (
            "sub_"
            + hashlib.sha256(
                json.dumps(
                    [
                        "node-a",
                        "https://example.com/hook",
                        "claim.expired",
                        '{"owner_node":"node-a"}',
                    ]
                ).encode("utf-8")
            ).hexdigest()
        )
        run_sid = (
            "sub_"
            + hashlib.sha256(
                json.dumps(
                    [
                        "node-a",
                        "https://example.com/hook",
                        "run.failed",
                        '{"node_id":"node-a"}',
                    ]
                ).encode("utf-8")
            ).hexdigest()
        )
        for label in ("proxy", "native"):
            conn = sqlite3.connect(self.tmp / label / "fleet-hub.db")
            for sid, owner, ev_name, ev_args in (
                (sub_a_id, "node-a", "message.created", '{"recipient":"node-a"}'),
                (tuple_sid, "node-a", "message.created", '{"recipient":"node-a"}'),
                (claim_sid, "node-a", "claim.expired", '{"owner_node":"node-a"}'),
                (run_sid, "node-a", "run.failed", '{"node_id":"node-a"}'),
                (sub_b_id, "node-b", "message.created", '{"recipient":"node-b"}'),
            ):
                conn.execute(
                    "INSERT INTO fleet_event_subscriptions "
                    "(id, principal_id, name, arguments, filter_value, url, secret, "
                    "created_at, expires_at, cursor_seq, failures, generation) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 'g1')",
                    (
                        sid,
                        owner,
                        ev_name,
                        ev_args,
                        owner,
                        "https://example.com/hook",
                        "s" * 32,
                        float(START + 1),
                        float(START + 86400),
                    ),
                )
                conn.execute(
                    "INSERT INTO fleet_event_deliveries "
                    "(seq, subscription_id, state, attempts, next_attempt) "
                    "VALUES (1, ?, 'pending', 0, ?)",
                    (sid, float(START + 9999)),
                )
            conn.commit()
            conn.close()

        # events_list happy path + extra arg refusal + auth denials
        r_list, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "node-a",
            body=json.dumps({"action": "events_list"}).encode(),
        )
        self.assertEqual(r_list.status, 200)
        self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "node-a",
            body=json.dumps({"action": "events_list", "extra": 1}).encode(),
        )
        self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "admin",
            body=json.dumps({"action": "events_list"}).encode(),
        )
        self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "revoked",
            body=json.dumps({"action": "events_list"}).encode(),
        )

        # Revoked token on events_unsubscribe -> 401 unauthorized: node token revoked
        r_rev_unsub, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "revoked",
            body=json.dumps({"action": "events_unsubscribe", "id": sub_a_id}).encode(),
        )
        self.assertEqual(r_rev_unsub.status, 401, r_rev_unsub.body)

        # Valid tuple unsubscribe deletion for claim.expired and run.failed
        for ok_tuple in (
            {
                "action": "events_unsubscribe",
                "name": "claim.expired",
                "arguments": {"owner_node": "node-a"},
                "delivery": {"mode": "webhook", "url": "https://example.com/hook"},
            },
            {
                "action": "events_unsubscribe",
                "name": "run.failed",
                "arguments": {"node_id": "node-a"},
                "delivery": {"mode": "webhook", "url": "https://example.com/hook"},
            },
        ):
            r_ok, _ = self.compare(
                proxy,
                native,
                tokens,
                "POST",
                "/messages",
                "node-a",
                body=json.dumps(ok_tuple).encode(),
            )
            self.assertEqual(r_ok.status, 200, (ok_tuple, r_ok.body))
            self.assertEqual(r_ok.body, b"{}", (ok_tuple, r_ok.body))
        for label in ("proxy", "native"):
            conn = sqlite3.connect(self.tmp / label / "fleet-hub.db")
            remaining = {
                row[0]
                for row in conn.execute(
                    "SELECT id FROM fleet_event_subscriptions WHERE id IN (?, ?)",
                    (claim_sid, run_sid),
                ).fetchall()
            }
            conn.close()
            self.assertEqual(remaining, set(), (label, remaining))

        # Isolated validation checks: arguments: null (with valid delivery) and delivery.secret
        for extra_bad in (
            {
                "action": "events_unsubscribe",
                "name": "claim.expired",
                "arguments": None,
                "delivery": {"mode": "webhook", "url": "https://example.com/hook"},
            },
            {
                "action": "events_unsubscribe",
                "name": "run.failed",
                "arguments": {"node_id": "node-a"},
                "delivery": {
                    "mode": "webhook",
                    "url": "https://example.com/hook",
                    "secret": "s" * 32,
                },
            },
        ):
            r_eb, _ = self.compare(
                proxy,
                native,
                tokens,
                "POST",
                "/messages",
                "node-a",
                body=json.dumps(extra_bad).encode(),
            )
            self.assertEqual(r_eb.status, 400, (extra_bad, r_eb.body))

        # Unknown events_* action -> 400
        r_unk, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "node-a",
            body=json.dumps({"action": "events_bogus"}).encode(),
        )
        self.assertEqual(r_unk.status, 400)

        # events_unsubscribe validation errors + forbidden recipient
        for bad in (
            {"action": "events_unsubscribe"},
            {"action": "events_unsubscribe", "id": 123},
            {"action": "events_unsubscribe", "name": "unknown.event"},
            {
                "action": "events_unsubscribe",
                "name": "message.created",
                "arguments": {"recipient": "node-b"},
                "delivery": {"mode": "webhook", "url": "https://example.com/hook"},
            },
            {
                "action": "events_unsubscribe",
                "name": "message.created",
                "delivery": {"mode": "email", "url": "https://example.com/hook"},
            },
        ):
            self.compare(
                proxy, native, tokens, "POST", "/messages", "node-a", body=json.dumps(bad).encode()
            )

        # events_unsubscribe by id (caller's own + attempt on node-b's id)
        r_u1, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "node-a",
            body=json.dumps({"action": "events_unsubscribe", "id": sub_a_id}).encode(),
        )
        self.assertEqual(r_u1.status, 200)
        self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "node-a",
            body=json.dumps({"action": "events_unsubscribe", "id": sub_b_id}).encode(),
        )

        # events_unsubscribe by tuple
        r_u2, _ = self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "node-a",
            body=json.dumps(
                {
                    "action": "events_unsubscribe",
                    "name": "message.created",
                    "delivery": {"mode": "webhook", "url": "https://example.com/hook"},
                }
            ).encode(),
        )
        self.assertEqual(r_u2.status, 200)

        # Verify both DBs have the exact same remaining subscriptions and deliveries (only node-b left)
        for label in ("proxy", "native"):
            conn = sqlite3.connect(self.tmp / label / "fleet-hub.db")
            subs = [
                r[0]
                for r in conn.execute(
                    "SELECT id FROM fleet_event_subscriptions ORDER BY id"
                ).fetchall()
            ]
            dels = [
                r[0]
                for r in conn.execute(
                    "SELECT subscription_id FROM fleet_event_deliveries ORDER BY subscription_id"
                ).fetchall()
            ]
            conn.close()
            self.assertEqual(subs, [sub_b_id], label)
            self.assertEqual(dels, [sub_b_id], label)

        # events_subscribe stays proxied to Python and matches byte-for-byte
        self.compare(
            proxy,
            native,
            tokens,
            "POST",
            "/messages",
            "node-a",
            body=json.dumps({"action": "events_subscribe", "name": "message.created"}).encode(),
        )


if __name__ == "__main__":
    unittest.main()
