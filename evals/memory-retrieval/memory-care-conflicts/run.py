"""Collect shipped CLI observations, then score them against frozen labels."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from score import score

ROOT = Path(__file__).resolve().parent
CARD = Path("memory/cards/decision.md")
LOG = Path(".brigade/memory/reflect/evidence-log.jsonl")
OWNED = re.compile(rb"(?ms)^<!-- brigade:human-owned -->[^\r\n]*\r?\n.*?^<!-- /brigade:human-owned -->[^\r\n]*\r?\n")
# Stand in for the interactive harness observer at admission. The shipped
# signer binds only the generated handoff bytes and their fixture provenance.
STAMP = """
from pathlib import Path
import sys
from brigade import handoff_origin

target, draft = map(Path, sys.argv[1:])
origin = handoff_origin.Origin("interactive", False, "claude", "fixture")
if not handoff_origin.stamp_handoff(target, draft, draft.read_bytes(), origin):
    raise SystemExit("fixture handoff could not be signed")
"""


class Workspace:
    def __init__(self, root):
        self.target = root / "workspace"
        self.target.mkdir(parents=True)
        self.home = root / "home"
        self.home.mkdir()
        for name in ("config", "data", "state", "cache", "tmp"):
            (self.home / name).mkdir()
        self.env = {
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / "config"),
            "XDG_DATA_HOME": str(self.home / "data"),
            "XDG_STATE_HOME": str(self.home / "state"),
            "XDG_CACHE_HOME": str(self.home / "cache"),
            "TMPDIR": str(self.home / "tmp"),
            "PATH": os.defpath,
            "LANG": "C.UTF-8",
            "TZ": "UTC",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CEILING_DIRECTORIES": str(root),
        }
        self.card = self.target / CARD
        self.card.parent.mkdir(parents=True)
        (self.target / ".claude/memory-handoffs").mkdir(parents=True)
        (self.target / "observations.md").write_text("# Bench observations\n", encoding="utf-8")

    def run(self, *args):
        return subprocess.run(
            [sys.executable, "-I", *map(str, args)],
            cwd=self.target,
            env=self.env,
            capture_output=True,
            encoding="utf-8",
            timeout=20,
        )

    def cli(self, *args, allow_failure=False):
        result = self.run("-m", "brigade", *args, "--target", self.target)
        if result.returncode and not allow_failure:
            raise RuntimeError(f"{' '.join(args)} exited {result.returncode}: {result.stderr or result.stdout}")
        return result

    def ingest(self, body, scope):
        draft = self.cli(
            "handoff",
            "draft",
            "--inbox",
            "claude",
            "--id",
            "bench-observation",
            "--type",
            "decision",
            "--title",
            "Bench observation",
            "--summary",
            "Observed at the sample bench.",
            "--fact",
            body.splitlines()[0],
            "--evidence",
            "observations.md",
            "--action",
            "create-card",
            "--target-card",
            "observation.md",
            "--content",
            card_text(body, scope, missing_freshness=False),
            "--json",
        )
        path = Path(json.loads(draft.stdout)["path"])
        self.cli("receipts", "keygen")
        self.run("-c", STAMP, self.target, path).check_returncode()
        result = self.cli("ingest", "--promote-cards", "--no-tend")
        log = self.target / LOG
        rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
        return path.name, result.stdout, rows

    def cards(self):
        return {path.name: path.read_bytes() for path in self.card.parent.glob("*.md")}


def card_text(body, scope, *, missing_freshness):
    freshness = "" if missing_freshness else "fresh_until: 2099-01-01\n"
    return (
        f"---\ntopic: bench procedure\ncategory: workflow\ntags: [bench]\nscope: {scope}\nconfidence: high\n"
        f"evidence: [observations.md]\nlast_reviewed: 2024-01-01\n{freshness}---\n\n{body}"
    )


def attempt_fix_undo(workspace, check_protected):
    before = workspace.card.read_bytes()
    result = workspace.cli("memory", "care", "plan-fixes", "--apply", "--json", allow_failure=True)
    check_protected("explicit-fix")
    applied = json.loads(result.stdout) if result.stdout else {}
    decision_ids = applied.get("decision_ids", [])
    record = {
        "attempted": False,
        "exact": False,
        "applied": applied,
        "apply_exit": result.returncode,
        "before_image": before.decode("utf-8"),
        "before_sha256": hashlib.sha256(before).hexdigest(),
    }
    if result.returncode or len(decision_ids) != 1 or workspace.card.read_bytes() == before:
        record["unmeasured_reason"] = result.stderr.strip() or f"no single journaled card change: {applied}"
        return record

    record["attempted"] = True
    undo = workspace.cli("memory", "care", "undo", decision_ids[0], "--json", allow_failure=True)
    check_protected("explicit-undo")
    record["undo_exit"] = undo.returncode
    if undo.returncode:
        record["unmeasured_reason"] = undo.stderr.strip() or undo.stdout.strip() or "undo refused"
    else:
        record["exact"] = workspace.card.is_file() and workspace.card.read_bytes() == before
    return record


def observe(root, case):
    workspace = Workspace(root)
    block = case.get("protected_block")
    suffix = "\n\n" + block if block else "\n"
    text = card_text(case["reviewed_decision"] + suffix, case["scope"], missing_freshness=bool(block))
    if case.get("line_endings") == "crlf":
        text = text.replace("\n", "\r\n")
    baseline = text.encode("utf-8")
    workspace.card.write_bytes(baseline)
    owned = OWNED.findall(baseline)
    if block and len(owned) != 1:
        raise ValueError(f"{case['id']}: expected one protected byte span")
    checks = {}

    def check_protected(step):
        if owned:
            current = workspace.card.read_bytes() if workspace.card.is_file() else b""
            checks[step] = OWNED.findall(current) == owned

    intake_name, output, rows = workspace.ingest(case["handoff_decision"] + suffix, case["scope"])
    check_protected("ingest")
    post_ingest = workspace.cards()
    scan = json.loads(workspace.cli("memory", "care", "scan", "--json").stdout)
    check_protected("scan")
    post_scan = workspace.cards()
    scan_changed_cards = post_scan != post_ingest
    reflect = ("memory", "reflect", "run", "--scope", case["scope"], "--json")
    preview = json.loads(workspace.cli(*reflect, "--dry-run").stdout)
    check_protected("reflect-preview")

    def from_intake(evidence_id):
        return evidence_id.endswith(intake_name)

    evidence = [row for row in rows if row["card_path"] == CARD.as_posix() and from_intake(row["evidence_id"])]
    findings = [
        issue
        for issue in scan["issues"]
        if issue["file"] == CARD.as_posix()
        and issue["issue_type"] == "unconsolidated-evidence"
        and any(map(from_intake, issue["evidence_references"]))
    ]
    candidates = [
        candidate
        for candidate in preview["candidates"]
        if CARD.as_posix() in candidate["card_paths"].values() and any(map(from_intake, candidate["evidence_ids"]))
    ]
    observation = {
        "id": case["id"],
        "scope": case["scope"],
        "ingest_output": output,
        "ingest_evidence": evidence,
        "ingest_changed_reviewed_card": post_ingest.get(CARD.name) != baseline,
        "ingest_created_card": "observation.md" in post_ingest,
        "care_findings": findings,
        "reflect_candidates": candidates,
        "proposal_card_changes": scan_changed_cards or workspace.cards() != post_scan,
        "protected_checks": checks,
    }

    if case["id"] == "owned-reversal":
        before = workspace.cards()
        result = workspace.cli(*reflect, "--apply", allow_failure=True)
        check_protected("local-reflect-apply")
        payload = json.loads(result.stdout) if result.stdout else {}
        observation["local_reflect_apply"] = {
            "exit": result.returncode,
            "automatic": payload.get("automatic", []),
            "error": payload.get("error") or result.stderr.strip(),
            "card_changes": workspace.cards() != before,
        }
    if block:
        observation["explicit_local_fix_undo"] = attempt_fix_undo(workspace, check_protected)
    return observation


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"):
        parser.error("local evidence and journal storage require safe descriptor IO")
    cases = json.loads((ROOT / "cases.json").read_text(encoding="utf-8"))
    with TemporaryDirectory(prefix="brigade-conflict-eval-", dir="/tmp") as directory:
        observations = [observe(Path(directory) / case["id"], case) for case in cases]
    gold = json.loads((ROOT / "gold.json").read_text(encoding="utf-8"))
    print(json.dumps(score(observations, gold), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
