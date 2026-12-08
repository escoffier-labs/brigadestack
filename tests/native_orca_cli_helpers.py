"""Shared fixtures for native Orca CLI test modules."""

import json
from pathlib import Path


from brigade import cli
from tests.test_native_orca import RUN, TASK, _fixture
from tests.test_native_t3_claim import TASK_TEXT, _batch, _workspace

VERSION = "1.4.269"


class Coordinator:
    def __init__(self, tmp_path, capsys):
        self.home = tmp_path
        self.workspace = _workspace(tmp_path, targets=())
        self.capsys = capsys
        self.batch = _batch(tmp_path)
        roster = self.workspace / ".brigade" / "roster.toml"
        with roster.open("a") as stream:
            stream.write(
                f'\n[orca_targets.coder]\nagent = "codex"\nworktree = "new-child"\norca_version = "{VERSION}"\n'
            )
        self.run_id = ""

    def invoke(self, *args, error=None):
        rc = cli.main(["orca", *map(str, args), "--target", str(self.workspace)])
        out, err = self.capsys.readouterr()
        if error is not None:
            assert rc == 2 and not out, err
            assert f"[{error}]" in err
            assert TASK_TEXT not in err
            return err
        assert rc == 0 and not err, err
        return json.loads(out)

    def payload(self, name, data):
        path = self.home / f"{name}.json"
        path.write_text(json.dumps(data))
        return path

    def open(self):
        self.run_id = self.invoke("open", self.batch)["run_id"]
        return self.run_id

    def claim(self, task="one", orca_task=TASK, **kwargs):
        return self.invoke("claim", self.run_id, task, "--orca-run", RUN, "--orca-task", orca_task, **kwargs)

    def accept(self, payload, exit_code=0, **kwargs):
        return self.invoke(
            "accepted",
            self.run_id,
            "one",
            "--native-json",
            self.payload("start", payload),
            "--exit-code",
            exit_code,
            **kwargs,
        )

    def observe(self, show, *args, **kwargs):
        return self.invoke("observe", self.run_id, "one", "--native-json", self.payload("show", show), *args, **kwargs)

    def limit_one_worker(self):
        roster = self.workspace / ".brigade" / "roster.toml"
        roster.write_text(roster.read_text() + "\n[limits]\nmax_workers = 1\n")

    def status(self):
        return self.invoke("status", self.run_id, "--json")

    def start(self):
        grant = self.claim()
        argv = grant["argv"]
        assert argv[:5] == ["orca-ide", "orchestration", "worker-start", "--environment", "local"]
        assert argv[5:11] == ["--retry-request", grant["retry_request"], "--run", RUN, "--task", TASK]
        assert argv[-2:] == ["--json", "--full"]
        assert TASK_TEXT not in json.dumps(grant)
        receipt = _fixture("worker-start")
        receipt["result"]["mutation"]["requestId"] = grant["retry_request"]
        return receipt


def _recovery_fixture(name):
    path = Path(__file__).parent / "fixtures" / "native_orca" / f"{name}-1.4.271.json"
    return json.loads(path.read_text())["payload"]
