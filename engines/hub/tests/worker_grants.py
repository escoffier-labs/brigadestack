"""Worker memory grants over the wire (#2615): the real binary, its schema gate
and policy route, and the hub file under the Python engine afterwards."""

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "registry/skills/verify-brigade"))
sys.path.insert(0, str(ROOT / "src"))
import hub_contract as hc  # noqa: E402 - repository-local drive helper
import hub_contract_memory as hm  # noqa: E402

from brigade import fleet_hub, fleet_policy  # noqa: E402

BINARY = Path(os.environ.get("BRIGADE_HUB_BINARY", ROOT / "engines/hub/target/debug/brigade-hub"))
BASE = (
    f"{BINARY} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}} "
    "--route-mode registration=native --route-mode memory=native"
)
REPO = "Acme/Kitchen"


class WorkerGrants(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)

    def launch(self, extra: str = "") -> hc.Hub:
        hub = hc.launch_hub(
            f"{BASE} {extra}".strip(),
            brigade=[sys.executable, "-m", "brigade"],
            state_dir=self.state,
            startup_timeout=30,
        )
        self.addCleanup(hc.stop_hub, hub)
        return hub

    def post(self, hub, path, token, body):
        return hc.request(hub.url, "POST", path, token=token, body=body)

    def enroll(self, hub, node):
        added = self.post(hub, "/nodes", hub.admin_token, {"action": "add", "node_id": node})
        self.assertEqual(added.status, 200, added)
        return added.json["token"]

    def delegate(self, hub, repositories):
        """Commits a revision as Python would, while the hub runs."""
        with closing(sqlite3.connect(self.state / "hub.db")) as db, db:
            document = fleet_policy.parse_document(
                {
                    "schema": fleet_policy.POLICY_SCHEMA,
                    "memory": {"local_worker_reads": {"node-1": {"repositories": repositories}}},
                }
            )
            revision = db.execute("SELECT max(revision)+1 FROM fleet_policy_revisions").fetchone()[0]
            db.execute(
                "INSERT INTO fleet_policy_revisions(revision,schema,digest,document,actor,reason,created_at) "
                "VALUES(?,?,'d',?,'t','t','t')",
                (revision, fleet_policy.POLICY_SCHEMA, json.dumps(document)),
            )
            db.execute("UPDATE fleet_policy_meta SET current_revision=?", (revision,))

    def admission(self, attempt=1):
        return {
            "action": "worker_grant_admit",
            "repo": REPO,
            "run_id": "run-1",
            "seat": "cook",
            "attempt_id": f"cook:{attempt}",
        }

    def test_a_grant_from_first_admission_to_the_python_engine(self):
        hub = self.launch("--worker-grants=enforce")
        node = self.enroll(hub, "node-1")
        self.delegate(hub, ["acme/kitchen.git"])
        put = {
            "action": "put",
            "scope": f"repo:{REPO}",
            "card_id": "oven",
            "text": "the oven runs hot",
            "client_event_id": hm.event_id(),
        }
        self.assertEqual(self.post(hub, "/memory", node, put).status, 201)
        admitted = self.post(hub, "/memory", node, self.admission())
        self.assertEqual(admitted.status, 201, admitted)
        # The new table moved the schema cookie. The gate must have followed it.
        self.enroll(hub, "node-after-schema-change")
        grant = {"grant_id": admitted.json["grant_id"]}
        issued = self.post(hub, "/memory", node, {"action": "worker_grant_issue", **grant})
        self.assertEqual(issued.status, 201, issued)
        bearer = issued.json["bearer"]

        search = {"action": "search", "query": "oven"}
        found = self.post(hub, "/memory", bearer, search)
        self.assertEqual(found.status, 200, found)
        self.assertEqual([m["card_id"] for m in found.json["matches"]], ["oven"])
        put["client_event_id"] = hm.event_id()
        for path, body in (("/memory", put), ("/messages", {}), ("/claims", {}), ("/nodes", {})):
            refused = self.post(hub, path, bearer, body)
            self.assertEqual((refused.status, refused.json["code"]), (403, "worker_memory_refused"), path)
        for path in ("/health", "/ready", "/metrics", "/policy", "/events", "/worklore"):
            headers = {"Authorization": f"bEARER  {bearer}"}
            self.assertEqual(hc.request(hub.url, "GET", path, headers=headers).status, 403, path)
            self.assertEqual(hc.request(hub.url, "GET", f"{path}?token={bearer}").status, 401, path)
        metrics = hc.request(hub.url, "GET", "/metrics", token=hub.admin_token).body.decode()
        self.assertIn('brigade_hub_worker_grants_total{event="issued"} 1\n', metrics)
        self.assertNotIn(bearer, metrics)

        # Clearing the policy is the fleet-wide kill switch, and re-adding the
        # repository does not bring an old grant back.
        self.delegate(hub, [])
        self.assertEqual(self.post(hub, "/memory", bearer, search).status, 403)
        self.delegate(hub, [REPO])
        self.assertEqual(self.post(hub, "/memory", bearer, search).status, 403)
        hc.stop_hub(hub)

        for path in self.state.rglob("*"):
            if path.is_file():
                self.assertNotIn(bearer.encode(), path.read_bytes(), path.name)
        with closing(fleet_hub.init_db(self.state / "hub.db")) as db:
            rows = db.execute("SELECT state,repo,length(grant_digest) FROM worker_memory_grants").fetchall()
        self.assertEqual([tuple(row) for row in rows], [("active", REPO, 64)])

    def test_grants_are_off_by_default(self):
        hub = self.launch()
        node = self.enroll(hub, "node-1")
        self.delegate(hub, [REPO])
        refused = self.post(hub, "/memory", node, self.admission())
        self.assertEqual((refused.status, refused.json["code"]), (403, "worker_memory_refused"))
        worker = "brw." + "A" * 43
        for path in ("/memory", "/health"):
            self.assertEqual(self.post(hub, path, worker, {"action": "status"}).status, 403)
        with closing(sqlite3.connect(self.state / "hub.db")) as db:
            found = db.execute("SELECT 1 FROM sqlite_schema WHERE name='worker_memory_grants'").fetchall()
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
