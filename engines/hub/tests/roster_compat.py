"""Drive a staged v51 roster upgrade through the managed Rust front."""

import os
import shlex
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing, contextmanager
from pathlib import Path

from brigade import fleet_hub

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "registry/skills/verify-brigade"))
import hub_contract as hc  # noqa: E402 - repository-local import after path bootstrap

BINARY = Path(os.environ.get("BRIGADE_HUB_BINARY", ROOT / "engines/hub/target/debug/brigade-hub")).resolve()
DDL = ROOT / "engines/hub/schema/roster-compat-v51.sql"
ROSTER = (1, "{}", "roster-probe", "schema-probe", "2026-01-01T00:00:00Z")


@contextmanager
def managed_front(work):
    template = f"{shlex.quote(str(BINARY))} --host {{host}} --port {{port}} --db {{db}} --token-file {{token_file}}"
    try:
        hub = hc.launch_hub(
            template,
            brigade=[sys.executable, "-m", "brigade"],
            state_dir=work,
            startup_timeout=30,
            env_overrides={"BRIGADE_HUB_PYTHON": sys.executable},
        )
    except hc.ContractError as exc:
        if "schema-changed: Python schema differs from required.json" in str(exc):
            raise hc.ContractError("native schema gate refused the database") from None
        raise hc.ContractError("managed front failed before readiness [diagnostics redacted]") from None
    try:
        yield hub
    finally:
        hc.stop_hub(hub)


class RosterCompatibility(unittest.TestCase):
    def test_v51_first_start_creates_empty_roster(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            with managed_front(work) as hub:
                self.assert_serving(hub)
            with closing(sqlite3.connect(work / "hub.db")) as conn:
                self.assert_version(conn)
                self.assertEqual(conn.execute("SELECT * FROM fleet_master_roster_revisions").fetchall(), [])

    def test_v51_with_roster_across_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            db = work / "hub.db"
            with closing(fleet_hub.init_db(db)) as conn:
                conn.executescript(DDL.read_text(encoding="utf-8"))
                conn.execute("INSERT INTO fleet_master_roster_revisions VALUES (?, ?, ?, ?, ?)", ROSTER)
                fleet_hub.store_events(
                    conn,
                    [
                        {
                            "node_id": "schema-probe",
                            "run_id": "roster-compat",
                            "sequence": 1,
                            "state": "run.started",
                            "ts": "2026-01-01T00:00:00Z",
                            "digest": "event-probe",
                        }
                    ],
                )
                events = conn.execute("SELECT * FROM events").fetchall()
                self.assertEqual(len(events), 1)
            for _ in range(2):
                with managed_front(work) as hub:
                    runs = self.assert_serving(hub).json["runs"]
                    self.assertIn("roster-compat", {run["run_id"] for run in runs})
                with closing(sqlite3.connect(db)) as conn:
                    self.assert_version(conn)
                    self.assertEqual(conn.execute("SELECT * FROM fleet_master_roster_revisions").fetchall(), [ROSTER])
                    self.assertEqual(conn.execute("SELECT * FROM events").fetchall(), events)

    def test_v51_with_changed_roster_shape_refuses_startup(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            with closing(fleet_hub.init_db(work / "hub.db")) as conn:
                conn.execute("DROP TABLE fleet_master_roster_revisions")
                conn.executescript(DDL.read_text(encoding="utf-8").replace("9007199254740991", "9007199254740990"))
            with self.assertRaisesRegex(hc.ContractError, "native schema gate refused the database"):
                with managed_front(work):
                    self.fail("managed front accepted a different roster revision bound")

    def assert_serving(self, hub):
        for path in ("/health", "/ready"):
            self.assertEqual(hc.request(hub.url, "GET", path).status, 200, path)
        status = hc.request(hub.url, "GET", "/status?all=1", token=hub.admin_token)
        self.assertEqual(status.status, 200, "/status?all=1")
        return status

    def assert_version(self, conn):
        self.assertEqual(conn.execute("PRAGMA user_version").fetchone(), (51,))


if __name__ == "__main__":
    unittest.main()
