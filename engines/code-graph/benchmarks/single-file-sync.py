"""Benchmark one changed-file sync and an unchanged control from a fixed snapshot.

Run from the repository with release binaries built separately with
`cargo build --locked --release --bin brigade-code-graph`:

    python engines/code-graph/benchmarks/single-file-sync.py BASE PARENT WORKDIR
    python engines/code-graph/benchmarks/single-file-sync.py BASE PARENT WORKDIR --head HEAD_BIN

WORKDIR holds an archived source tree and index snapshot. Reserve about 1 GB
when benchmarking BrigadeStack. Trials alternate parent/head order.
"""

import argparse
import hashlib
import io
import json
import os
import platform
import shutil
import sqlite3
import statistics
import subprocess
import tarfile
import time
from contextlib import closing
from pathlib import Path


def edge_digest(db):
    """Compare complete edge tuples, in order, outside the timed section."""
    digest = hashlib.sha256()
    with closing(sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True)) as conn:
        rows = conn.execute("SELECT source, target, kind, line, confidence FROM edges ORDER BY 1, 2, 3, 4, 5")
        for row in rows:
            digest.update(json.dumps(row).encode())
            digest.update(b"\n")
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base")
    parser.add_argument("parent", type=Path)
    parser.add_argument("workdir", type=Path)
    parser.add_argument("--head", type=Path)
    parser.add_argument("--trials", type=int, default=9)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("--trials must be positive")
    work = args.workdir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    env = os.environ | {f"XDG_{kind}_HOME": str(work / kind.lower()) for kind in ("DATA", "CACHE")}
    root = work / "corpus"
    snapshot = work / "snapshot.db"
    db = work / "trial.db"
    binaries = [args.parent.resolve()] + ([args.head.resolve()] if args.head else [])

    def sync(binary, database):
        command = [str(binary), "sync", str(root), "--db", str(database)]
        start = time.perf_counter()
        result = subprocess.run(command, check=True, capture_output=True, text=True, env=env)
        elapsed_ms = (time.perf_counter() - start) * 1000
        return elapsed_ms, result.stdout.strip(), result.stderr.strip()

    # Reuse this exact snapshot for the baseline and paired run.
    base = subprocess.check_output(["git", "rev-parse", args.base], text=True).strip()
    if not snapshot.exists():
        root.mkdir()
        archive = subprocess.check_output(["git", "archive", base])
        with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
            tree.extractall(root, filter="data")
        sync(binaries[0], snapshot)
        (work / "base").write_text(base)
    elif (work / "base").read_text() != base:
        parser.error("existing workdir contains a different base")

    edited = root / "engines/code-graph/src/store/sync.rs"
    original = subprocess.check_output(["git", "show", f"{base}:{edited.relative_to(root).as_posix()}"])
    if edited.read_bytes() != original:
        parser.error("the corpus edit file differs from the archived base")
    original_stat = edited.stat()
    edit = original + b"\n// single-file edge benchmark edit\n"

    wal = snapshot.with_suffix(".db-wal")
    if wal.exists() and wal.stat().st_size:
        parser.error("snapshot still contains uncheckpointed WAL data")
    with closing(sqlite3.connect(f"{snapshot.as_uri()}?mode=ro", uri=True)) as conn:
        counts = {
            table: conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in ("files", "symbols", "pending_calls", "edges")
        }
    print(
        json.dumps(
            {
                "base": base,
                "platform": platform.platform(),
                "counts": counts,
                "affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
                "edit": str(edited),
                "command": "BIN sync CORPUS --db TRIAL_DB",
            }
        ),
        flush=True,
    )

    expected_edges = edge_digest(snapshot)
    try:
        for workload, contents in (("edit", edit), ("control", original)):
            edited.write_bytes(contents)
            mtime = original_stat.st_mtime_ns + (10_000_000_000 if workload == "edit" else 0)
            os.utime(edited, ns=(original_stat.st_atime_ns, mtime))
            samples = {binary: [] for binary in binaries}
            for trial in range(-1, args.trials):
                order = binaries if trial % 2 == 0 else reversed(binaries)
                for binary in order:
                    for suffix in ("-wal", "-shm"):
                        Path(str(db) + suffix).unlink(missing_ok=True)
                    shutil.copyfile(snapshot, db)
                    elapsed, stdout, stderr = sync(binary, db)
                    expected_prefix = "indexed " if workload == "edit" else "unchanged:"
                    if not stdout.startswith(expected_prefix):
                        raise ValueError(f"{binary} returned unexpected sync result: {stdout}")
                    if trial >= 0:
                        samples[binary].append(round(elapsed, 2))
                    if trial == -1:
                        actual_edges = edge_digest(db)
                        if actual_edges != expected_edges:
                            raise ValueError(f"{binary} changed edge tuples on a comment edit or control")
                        print(
                            json.dumps(
                                {
                                    "workload": workload,
                                    "binary": str(binary),
                                    "stdout": stdout,
                                    "stderr": stderr,
                                    "edges_sha256": actual_edges,
                                }
                            ),
                            flush=True,
                        )
            for binary, raw in samples.items():
                print(
                    json.dumps(
                        {
                            "workload": workload,
                            "binary": str(binary),
                            "raw_ms": raw,
                            "median_ms": statistics.median(raw),
                        }
                    ),
                    flush=True,
                )
    finally:
        edited.write_bytes(original)
        os.utime(edited, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))


if __name__ == "__main__":
    main()
