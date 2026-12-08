"""Run both local CLI arms on the frozen fixture without opening answer labels."""

from __future__ import annotations

import argparse
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from time import perf_counter
from unittest.mock import patch

from brigade import cli, memory_citations, memory_hub_search

HERE = Path(__file__).resolve().parent
K = 5


def read_json(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def fixture(target, env):
    corpus = read_json("corpus.json")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=target, env=env).decode().strip()

    git("init", "-q", "--template=", "--object-format=sha1")
    for name, source in corpus["sources"].items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source.encode())
    git("-c", "core.autocrlf=false", "add", "src")
    tree = git("write-tree")
    revision = git("commit-tree", tree, "-m", "Pin synthetic citation source")
    if revision != read_json("manifest.json")["revision"]:
        raise ValueError("synthetic source did not reproduce the pinned commit")
    git("update-ref", "HEAD", revision)
    for name in corpus["sources"]:
        (target / name).write_text("# Live source diverges from the pinned declarations.\n", encoding="utf-8")

    cards = target / "memory/cards"
    cards.mkdir(parents=True)
    for card in corpus["cards"]:
        # Expose the decision as a normal CLI search summary for strict scoring.
        (cards / f"{card['id']}.md").write_text(
            f"---\ntitle: {card['title']}\ndescription: {card['decision']}\n---\n\n{card['decision']}\n",
            encoding="utf-8",
        )
    config = target / ".brigade/memory-care.toml"
    config.parent.mkdir()
    config.write_text(f"exclude_paths = {json.dumps(corpus['exclude_paths'])}\n", encoding="utf-8")


def retrieve(target, env, baseline_src):
    queries = read_json("queries.json")
    questions = {}
    git = memory_citations._git
    load = memory_citations._load_manifest
    repair = memory_citations.repair
    git_calls = []
    source_reads = []
    checked_blob = None
    manifests = []
    repair_times = []

    def trace_git(target, deadline, *args):
        nonlocal checked_blob
        git_calls.append(args)
        if args[:2] == ("cat-file", "blob"):
            if checked_blob is None or checked_blob[0] != args[-1]:
                raise AssertionError("blob read is not tied to a checked tree path")
            source_reads.append(checked_blob[1])
        elif args[0] not in ("rev-parse", "ls-tree"):
            raise AssertionError("untracked resolver Git operation")
        output = git(target, deadline, *args)
        if args[0] == "ls-tree":
            metadata = (output or b"").partition(b"\t")[0].split()
            checked_blob = (metadata[2].decode("ascii"), args[-1]) if len(metadata) == 4 else None
        return output

    def trace_manifest(manifest):
        manifests.append(manifest)
        return load(manifest)

    def trace_repair(*args):
        start = perf_counter()
        repair(*args)
        repair_times.append(perf_counter() - start)

    def forbidden(*args, **kwargs):
        raise AssertionError("network and Hub search must be unused in this eval")

    with (
        patch.dict(os.environ, env, clear=True),
        patch.object(socket.socket, "connect", forbidden),
        patch.object(socket.socket, "connect_ex", forbidden),
        patch.object(memory_hub_search, "search", forbidden),
        patch.object(memory_citations, "_git", trace_git),
        patch.object(memory_citations, "_load_manifest", trace_manifest),
        patch.object(memory_citations, "repair", trace_repair),
    ):
        fixture(target, env)
        with redirect_stdout(io.StringIO()):
            if cli.main(["memory", "search", "--target", str(target), "--json", "warmup"]):
                raise RuntimeError("local CLI warmup failed")
        for index, item in enumerate(queries):
            argv = ["memory", "search", item["query"], "--target", str(target), "--limit", str(K), "--json"]
            arms = {}
            order = (False, True) if index % 2 == 0 else (True, False)
            for enabled in order:
                git_calls.clear()
                source_reads.clear()
                checked_blob = None
                manifests.clear()
                repair_times.clear()
                stdout, stderr = io.StringIO(), io.StringIO()
                flags = ["--repair-citations", str(HERE / "manifest.json")] if enabled else []
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    start = perf_counter()
                    status = cli.main([*argv, *flags])
                    seconds = perf_counter() - start
                if status or stderr.getvalue():
                    raise RuntimeError(stderr.getvalue())
                arms["on" if enabled else "off"] = {
                    "payload": json.loads(stdout.getvalue()),
                    "seconds": seconds,
                    "resolver_seconds": sum(repair_times),
                    "manifest_reads": len(manifests),
                    "git_commands": len(git_calls),
                    "source_lookups": [args[-1] for args in git_calls if args[0] == "ls-tree"],
                    "source_reads": list(source_reads),
                }

            off = arms["off"]
            on = arms["on"]["payload"]
            stripped = {**on, "matches": [{k: v for k, v in hit.items() if k != "citation"} for hit in on["matches"]]}
            if off["payload"] != stripped or off["git_commands"] or off["manifest_reads"] or off["resolver_seconds"]:
                raise AssertionError(f"lexical parity or flag-off I/O failed for {item['id']}")
            if baseline_src:
                legacy = subprocess.check_output(
                    [sys.executable, "-m", "brigade", *argv],
                    cwd=target,
                    env={**env, "PYTHONPATH": str(baseline_src)},
                )
                if off["payload"] != json.loads(legacy):
                    raise AssertionError(f"base payload parity failed for {item['id']}")
            questions[item["id"]] = arms
    return {"k": K, "base_payload_checked": baseline_src is not None, "questions": questions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Candidate report path")
    parser.add_argument("--baseline-src", type=Path, help="Optional src directory exported from the base checkout")
    args = parser.parse_args()
    baseline_src = args.baseline_src.resolve() if args.baseline_src else None
    with tempfile.TemporaryDirectory(prefix="brigade-local-citations-") as tmp:
        root = Path(tmp)
        target, home, config = (root / name for name in ("repo", "home", "config"))
        for directory in (target, home, config):
            directory.mkdir()
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(home),
            "USERPROFILE": str(home),
            "XDG_CONFIG_HOME": str(config),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_AUTHOR_NAME": "Fixture",
            "GIT_COMMITTER_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GIT_AUTHOR_DATE": "2001-01-01T00:00:00+00:00",
            "GIT_COMMITTER_DATE": "2001-01-01T00:00:00+00:00",
        }
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        result = retrieve(target, env, baseline_src)
    args.output.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
