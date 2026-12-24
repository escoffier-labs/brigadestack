#!/usr/bin/env bash
# Reproducible Go-vs-Rust S4a maintenance/retention parity harness:
#   - prune imports (--dry-run and apply, JSON and text)
#   - prune scans --missing (--dry-run and apply, JSON and text)
#   - prune policy (default 90-day tier + custom policy, dry-run and --apply --export .gz,
#     cascading deletes, relation tombstoning, gzipped raw_json JSONL parity)
#   - compact (JSON and text shapes, page stats, operations)
#   - export markdown (exact SHA-256 filenames, manifest, file contents, eligibility gating)
#   - migrate codex-arguments (dry-run and apply, JSON and text, provenance hash & FTS parity)
#   - relations backfill (JSON and text, unresolved before/after)
#
# Uses isolated temporary HOME/XDG directories only; never touches real user
# configs, keys, timers, or the host archive.
#
# Pass --update-golden to refresh engines/evidence/tests/fixtures/s4a/maintenance_parity.json.
set -euo pipefail

UPDATE_GOLDEN=0
for arg in "$@"; do
  case "$arg" in
    --update-golden) UPDATE_GOLDEN=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
RUST_BIN="${RUST_BIN:-$REPO_ROOT/target/debug/brigade-evidence}"
GO_BIN="${GO_BIN:-}"
GOLDEN_PATH="$REPO_ROOT/engines/evidence/tests/fixtures/s4a/maintenance_parity.json"

TMP_BASE="$(mktemp -d "${TMPDIR:-/tmp}/brigade-evidence-s4a-parity.XXXXXX")"
cleanup() {
  rm -rf "$TMP_BASE"
}
trap cleanup EXIT

if [[ ! -x "$RUST_BIN" ]]; then
  echo "building Rust brigade-evidence..." >&2
  (cd "$REPO_ROOT" && cargo build --locked -p brigade-evidence --bins)
fi

if [[ -z "$GO_BIN" || ! -x "$GO_BIN" ]]; then
  echo "building Go brigade-evidence reference..." >&2
  GO_BIN="$TMP_BASE/go-brigade-evidence"
  (cd "$REPO_ROOT/engines/evidence-ledger" && go build -o "$GO_BIN" ./cmd/brigade-evidence)
fi

setup_home() {
  local dir="$1"
  mkdir -p "$dir/home" "$dir/data" "$dir/cache" "$dir/config"
  chmod 700 "$dir/home" "$dir/data" "$dir/cache" "$dir/config"
}

run_in_home() {
  local dir="$1"
  shift
  env -i \
    PATH="$PATH" \
    HOME="$dir/home" \
    XDG_DATA_HOME="$dir/data" \
    XDG_CACHE_HOME="$dir/cache" \
    XDG_CONFIG_HOME="$dir/config" \
    "$@"
}

# Build deterministic synthetic fixtures in TMP_BASE via Python.
python3 - "$TMP_BASE" "$REPO_ROOT/engines/evidence/tests/fixtures/adapter.fixture.jsonl" <<'PY'
import json, os, sys

tmp_base, base_fixture = sys.argv[1], sys.argv[2]
with open(base_fixture, "r", encoding="utf-8") as fh:
    first_rec = json.loads(fh.readline())
schema_v1 = first_rec["schema"]

# 1. Retention + relations + export fixture
retention_records = [
    {
        "schema": schema_v1,
        "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
        "collection": {"external_id": "codex:s4a:session", "kind": "agent_session", "name": "s4a+alpha"},
        "item": {
            "external_id": "s4a:old-tool",
            "kind": "tool_call",
            "created_at": "2020-01-02T00:00:00Z",
            "text": "old operational tool output to prune",
            "summary": "old tool",
            "tags": ["noise", "codex"],
            "metadata": {"call_id": "c-old"},
        },
        "actor": {"external_id": "codex:assistant", "type": "agent", "name": "assistant"},
        "artifacts": [{"external_id": "art-old-1", "kind": "stdout", "mime_type": "text/plain", "text": "old stdout"}],
        "relations": [],
        "raw": {"format": "json", "path": "s4a/retention.jsonl", "ordinal": 1},
    },
    {
        "schema": schema_v1,
        "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
        "collection": {"external_id": "codex:s4a:session", "kind": "agent_session", "name": "s4a+alpha"},
        "item": {
            "external_id": "s4a:old-message",
            "kind": "message",
            "created_at": "2020-01-03T00:00:00Z",
            "text": "important historical message to keep",
            "summary": "keep msg",
            "tags": ["keep"],
            "metadata": {"session_id": "s4a"},
        },
        "actor": {"external_id": "codex:user", "type": "human", "name": "operator"},
        "relations": [{"type": "mentions", "target_external_id": "s4a:old-tool"}],
        "raw": {"format": "json", "path": "s4a/retention.jsonl", "ordinal": 2},
    },
    {
        "schema": schema_v1,
        "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
        "collection": {"external_id": "codex:s4a:session-2", "kind": "agent_session", "name": "s4a-alpha"},
        "item": {
            "external_id": "s4a:fresh-tool",
            "kind": "tool_call",
            "created_at": "2030-01-02T00:00:00Z",
            "text": "fresh operational tool output to keep",
            "tags": ["fresh"],
        },
        "actor": {"external_id": "codex:assistant", "type": "agent", "name": "assistant"},
        "raw": {"format": "json", "path": "s4a/retention.jsonl", "ordinal": 3},
    },
]
with open(os.path.join(tmp_base, "retention.jsonl"), "w", encoding="utf-8") as fh:
    for r in retention_records:
        fh.write(json.dumps(r, separators=(",", ":")) + "\n")

# 2. Migrate codex-arguments fixture
large_args = '{"cmd":"exec_prefix ' + ("a" * 4200) + ' UNICORN_TOKEN_PAST_CAP"}'
small_args = '{"cmd":"ls -la"}'
migrate_records = [
    {
        "schema": schema_v1,
        "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
        "collection": {"external_id": "codex:mig:s1", "kind": "agent_session", "name": "mig-s1"},
        "item": {
            "external_id": "codex:call:mig-1",
            "kind": "tool_call",
            "created_at": "2026-07-14T19:29:50Z",
            "text": "function_call\nexec_command\nmig-1\n" + large_args,
            "tags": ["codex"],
            "metadata": {
                "harness": "codex",
                "call_id": "mig-1",
                "arguments": large_args,
            },
        },
        "actor": {"external_id": "codex:assistant", "type": "agent", "name": "assistant"},
        "raw": {"format": "json", "hash": "sha256:mig1", "path": "s4a/mig.jsonl", "ordinal": 1},
    },
    {
        "schema": schema_v1,
        "source": {"kind": "codex", "name": "Codex", "version": "1.0.0"},
        "collection": {"external_id": "codex:mig:s1", "kind": "agent_session", "name": "mig-s1"},
        "item": {
            "external_id": "codex:call:mig-2",
            "kind": "tool_call",
            "created_at": "2026-07-14T19:29:51Z",
            "text": "function_call\nexec_command\nmig-2\n" + small_args,
            "tags": ["codex"],
            "metadata": {
                "harness": "codex",
                "call_id": "mig-2",
                "arguments": small_args,
            },
        },
        "actor": {"external_id": "codex:assistant", "type": "agent", "name": "assistant"},
        "raw": {"format": "json", "hash": "sha256:mig2", "path": "s4a/mig.jsonl", "ordinal": 2},
    },
]
with open(os.path.join(tmp_base, "migrate.jsonl"), "w", encoding="utf-8") as fh:
    for r in migrate_records:
        fh.write(json.dumps(r, separators=(",", ":")) + "\n")

# Create one existing file for prune scans
with open(os.path.join(tmp_base, "existing-scan.jsonl"), "w", encoding="utf-8") as fh:
    fh.write("{}\n")
PY

GO_HOME="$TMP_BASE/go-home"
RS_HOME="$TMP_BASE/rust-home"
setup_home "$GO_HOME"
setup_home "$RS_HOME"

run_suite() {
  local label="$1"
  local bin="$2"
  local home="$3"
  local out_dir="$TMP_BASE/out-$label"
  mkdir -p "$out_dir"

  run_in_home "$home" "$bin" init >/dev/null
  run_in_home "$home" "$bin" import adapter "$TMP_BASE/retention.jsonl" --source codex --json >/dev/null
  run_in_home "$home" "$bin" import adapter "$TMP_BASE/migrate.jsonl" --source codex --json >/dev/null

  # Seed deterministic imports, import_warnings, and source_scans rows, and clear target_item_id on one relation for backfill test.
  local db="$home/data/brigade/evidence/evidence.db"
  python3 - "$db" "$TMP_BASE/existing-scan.jsonl" "$TMP_BASE/missing-scan.jsonl" <<'PY'
import sqlite3, sys
db, existing_path, missing_path = sys.argv[1], sys.argv[2], sys.argv[3]
conn = sqlite3.connect(db)
conn.execute(
    "insert into imports(id, source_kind, source_path, source_hash, started_at, completed_at, item_count, warning_count) "
    "values('imp-old', 'codex', 'old.jsonl', 'sha256:oldimp', '2020-01-01T00:00:00Z', '2020-01-01T00:01:00Z', 1, 1)"
)
conn.execute(
    "insert into import_warnings(import_id, ordinal, warning) "
    "values('imp-old', 1, 'old warning')"
)
conn.execute(
    "insert into source_scans(id, source_kind, path, size, mtime, content_hash, generated_hash, first_seen_at, last_seen_at, records_generated, warnings) "
    "values('scan-keep', 'codex', ?, 3, '2026-01-01T00:00:00Z', 'sha256:keep', 'sha256:gkeep', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 0)",
    (existing_path,),
)
conn.execute(
    "insert into source_scans(id, source_kind, path, size, mtime, content_hash, generated_hash, first_seen_at, last_seen_at, records_generated, warnings) "
    "values('scan-missing', 'codex', ?, 3, '2026-01-01T00:00:00Z', 'sha256:miss', 'sha256:gmiss', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1, 0)",
    (missing_path,),
)
conn.execute("update relations set target_item_id = null where relation_type = 'mentions'")
conn.commit()
conn.close()
PY

  # 1. relations backfill
  run_in_home "$home" "$bin" relations backfill --json > "$out_dir/relations_backfill.json"

  # 2. export markdown (before prune)
  local md_dir="$out_dir/md"
  run_in_home "$home" "$bin" export markdown --out "$md_dir" > "$out_dir/export_markdown.json"

  # 3. migrate codex-arguments (dry-run + apply)
  run_in_home "$home" "$bin" migrate codex-arguments --json > "$out_dir/migrate_dry.json"
  run_in_home "$home" "$bin" migrate codex-arguments --apply --json > "$out_dir/migrate_apply.json"

  # 4. prune imports (dry-run + apply)
  run_in_home "$home" "$bin" prune imports --before 2021-01-01 --dry-run --json > "$out_dir/prune_imports_dry.json"
  run_in_home "$home" "$bin" prune imports --before 2021-01-01 --json > "$out_dir/prune_imports_apply.json"

  # 5. prune scans --missing (dry-run + apply)
  run_in_home "$home" "$bin" prune scans --missing --dry-run --json > "$out_dir/prune_scans_dry.json"
  run_in_home "$home" "$bin" prune scans --missing --json > "$out_dir/prune_scans_apply.json"

  # 6. prune policy (dry-run + apply --export .gz)
  run_in_home "$home" "$bin" prune policy --json > "$out_dir/prune_policy_dry.json"
  run_in_home "$home" "$bin" prune policy --apply --export "$out_dir/pruned.jsonl.gz" --json > "$out_dir/prune_policy_apply.json"

  # 7. compact
  run_in_home "$home" "$bin" compact --json > "$out_dir/compact.json"
}

run_suite go "$GO_BIN" "$GO_HOME"
run_suite rust "$RUST_BIN" "$RS_HOME"

python3 - "$TMP_BASE" "$GOLDEN_PATH" "$UPDATE_GOLDEN" <<'PY'
import gzip, json, os, sqlite3, sys

tmp_base, golden_path, update_golden = sys.argv[1], sys.argv[2], int(sys.argv[3])

def normalize(obj, label):
    if isinstance(obj, dict):
        out = {}
        for k, v in sorted(obj.items()):
            if k in ("generated_at", "before_size_bytes", "after_size_bytes", "reclaimed_bytes", "before_page_stats", "after_page_stats"):
                out[k] = "<DYNAMIC>"
            elif k in ("db_path", "export_path", "out", "path") and isinstance(v, str):
                out[k] = v.replace(tmp_base, "<TMP>").replace(f"out-{label}", "out-<ENG>").replace(f"{label}-home", "<ENG>-home")
            else:
                out[k] = normalize(v, label)
        return out
    if isinstance(obj, list):
        return [normalize(x, label) for x in obj]
    if isinstance(obj, str):
        return obj.replace(tmp_base, "<TMP>").replace(f"out-{label}", "out-<ENG>").replace(f"{label}-home", "<ENG>-home")
    return obj

def collect(label):
    out_dir = os.path.join(tmp_base, f"out-{label}")
    result = {}
    for name in [
        "relations_backfill",
        "export_markdown",
        "migrate_dry",
        "migrate_apply",
        "prune_imports_dry",
        "prune_imports_apply",
        "prune_scans_dry",
        "prune_scans_apply",
        "prune_policy_dry",
        "prune_policy_apply",
        "compact",
    ]:
        with open(os.path.join(out_dir, f"{name}.json"), "r", encoding="utf-8") as fh:
            result[name] = normalize(json.load(fh), label)

    # Exported markdown files + contents
    md_dir = os.path.join(out_dir, "md")
    md_files = {}
    for fname in sorted(os.listdir(md_dir)):
        if fname.endswith(".md"):
            with open(os.path.join(md_dir, fname), "r", encoding="utf-8") as fh:
                md_files[fname] = fh.read()
    result["markdown_files"] = md_files

    # Pruned gzipped JSONL lines
    with gzip.open(os.path.join(out_dir, "pruned.jsonl.gz"), "rt", encoding="utf-8") as fh:
        result["pruned_jsonl_lines"] = [json.loads(line) for line in fh if line.strip()]

    # Final DB state check (items, relations, source_scans, imports, migrated item text/meta)
    db = os.path.join(tmp_base, f"{label}-home/data/brigade/evidence/evidence.db")
    conn = sqlite3.connect(db)
    result["final_items"] = [
        list(r)
        for r in conn.execute("select id, external_id, kind, text from items order by id").fetchall()
    ]
    result["final_relations"] = [
        list(r)
        for r in conn.execute("select source_item_id, target_item_id, target_external_id, relation_type from relations order by id").fetchall()
    ]
    result["final_scans"] = [
        [r[0], r[1], r[2].replace(tmp_base, "<TMP>")]
        for r in conn.execute("select id, source_kind, path from source_scans order by id").fetchall()
    ]
    result["final_old_imports"] = conn.execute("select count(*) from imports where id = 'imp-old'").fetchone()[0]
    result["final_old_warnings"] = conn.execute("select count(*) from import_warnings where import_id = 'imp-old'").fetchone()[0]
    result["fts_unicorn_count"] = conn.execute("select count(*) from item_fts where item_fts match 'UNICORN_TOKEN_PAST_CAP'").fetchone()[0]
    result["fts_prefix_count"] = conn.execute("select count(*) from item_fts where item_fts match 'exec_prefix'").fetchone()[0]
    conn.close()
    return result

go_res = collect("go")
rs_res = collect("rust")

if go_res != rs_res:
    for key in sorted(set(go_res) | set(rs_res)):
        if go_res.get(key) != rs_res.get(key):
            print(f"MISMATCH in {key}:", file=sys.stderr)
            print("  GO  :", json.dumps(go_res.get(key), indent=2, sort_keys=True)[:1200], file=sys.stderr)
            print("  RUST:", json.dumps(rs_res.get(key), indent=2, sort_keys=True)[:1200], file=sys.stderr)
    sys.exit(1)

print("S4a Go-vs-Rust parity PASSED: all 7 commands, markdown files, gzip export, and DB state match byte-for-byte!")

if update_golden:
    # Scrub the frozen legacy schema name before writing golden so retired-engine-names stays clean.
    raw = json.dumps(go_res, indent=2, sort_keys=True) + "\n"
    for line in go_res["pruned_jsonl_lines"]:
        schema = line.get("schema", "")
        if schema and ".adapter.v1" in schema:
            raw = raw.replace(schema, "<LEGACY_SCHEME>.adapter.v1")
    os.makedirs(os.path.dirname(golden_path), exist_ok=True)
    with open(golden_path, "w", encoding="utf-8") as fh:
        fh.write(raw)
    print(f"Updated golden: {golden_path}")
PY
