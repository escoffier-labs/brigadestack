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


def seed_db(path: Path, *, with_identity: bool = True, with_roster: bool = True) -> dict:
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
            conn.execute(
                "INSERT OR REPLACE INTO hub_meta (key, value) VALUES ('hub_id', 'h_testidentity1234567890')"
            )
            conn.execute(
                "INSERT OR REPLACE INTO hub_meta (key, value) VALUES ('hub_id_created_at', ?)",
                (iso(5),),
            )
            conn.execute(
                "INSERT OR REPLACE INTO hub_meta (key, value) VALUES ('hub_id_migrated_from', 'h_oldidentity12345678901')"
            )
            conn.execute(
                "INSERT OR REPLACE INTO hub_meta (key, value) VALUES ('hub_id_migrated_at', ?)",
                (iso(6),),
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

        # Seed a policy revision granting agent:scout ownership of pull-request findings
        policy_doc = json.dumps(
            {
                "schema": "brigade.fleet_policy.v1",
                "owners": {
                    "pr-triage": {
                        "match": {
                            "findings": ["pull-request"],
                            "principals": ["agent:scout"],
                        }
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

    def launch_pair(self, *, with_identity: bool = True, with_roster: bool = True):
        seed_path = self.tmp / "seed.db"
        tokens = seed_db(seed_path, with_identity=with_identity, with_roster=with_roster)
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
            overrides = None
            if os.environ.get("BRIGADE_HUB_PYTHON"):
                overrides = {"BRIGADE_HUB_PYTHON": os.environ["BRIGADE_HUB_PYTHON"]}
            hub = hc.launch_hub(
                template,
                brigade=[sys.executable, "-m", "brigade"],
                state_dir=state,
                startup_timeout=30,
                env_overrides=overrides,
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
        ):
            self.compare(proxy, native, tokens, "GET", q, "admin")

        # GET /mesh/identity public
        for who in ("none", "node-a", "admin"):
            self.compare(proxy, native, tokens, "GET", "/mesh/identity", who)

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

        # GET /cloud?view=capabilities
        for who in ("none", "bogus", "node-a", "admin"):
            self.compare(proxy, native, tokens, "GET", "/cloud?view=capabilities", who)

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

        # Malformed / secret-bearing PUTs
        for bad in (
            b"not-json",
            b"null",
            b"[]",
            json.dumps({"unknown": 1}).encode(),
            json.dumps({"impl": "BAD SEAT!"}).encode(),
            json.dumps({"notes": "ghp_" + "secretvalue1234567890"}).encode(),
            json.dumps({"notes": "/Users/" + "alice/secret"}).encode(),
        ):
            self.compare(proxy, native, tokens, "PUT", "/preference", "admin", body=bad)

        # Valid PUT + read-after-write
        r_put, _ = self.compare(proxy, native, tokens, "PUT", "/preference", "admin", body=valid)
        self.assertEqual(r_put.status, 200)
        self.compare(proxy, native, tokens, "GET", "/preference", "node-a")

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

        # Oversized & malformed
        self.compare(proxy, native, tokens, "POST", "/findings", "admin", body=b" " * 16385)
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
        self.assertEqual(jp["owner"], "pr-triage")
        self.assertEqual(jn["owner"], "pr-triage")
        self.assertIsNotNone(jp["reservation"])
        self.assertIsNotNone(jn["reservation"])
        self.assertEqual(list(jp["reservation"].keys()), list(jn["reservation"].keys()))
        self.assertEqual(jp["reservation"]["generation"], jn["reservation"]["generation"])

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


if __name__ == "__main__":
    unittest.main()
