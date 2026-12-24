#!/usr/bin/env bash
# Verify Go-vs-Rust S2 write/import parity in isolated temporary HOMEs.
#
# Never touches real $HOME, real credentials, or the host evidence archive.
# Builds both Go (engines/evidence-ledger) and Rust (engines/evidence), runs
# init + import adapter + re-import + cross-engine reads on the same fixture,
# compares deterministic normalized dumps of every schema v5 table, and
# optionally refreshes tests/fixtures/goldens/write_parity_tables.json when
# invoked with --update-golden.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CRATE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${CRATE_DIR}/../.." && pwd)"
GO_DIR="${REPO_ROOT}/engines/evidence-ledger"
FIXTURE_SRC="${CRATE_DIR}/tests/fixtures/adapter.fixture.jsonl"
GOLDEN_OUT="${CRATE_DIR}/tests/fixtures/goldens/write_parity_tables.json"

UPDATE_GOLDEN=0
if [[ "${1:-}" == "--update-golden" ]]; then
  UPDATE_GOLDEN=1
fi

WORK="$(mktemp -d -t brigade-evidence-write-parity.XXXXXX)"
trap 'rm -rf "${WORK}"' EXIT

mkdir -p "${WORK}/bin" "${WORK}/fixtures" "${WORK}/go_home" "${WORK}/rust_home"
cp "${FIXTURE_SRC}" "${WORK}/fixtures/adapter.fixture.jsonl"
FIXTURE="${WORK}/fixtures/adapter.fixture.jsonl"

echo "[1/7] Building Go and Rust brigade-evidence binaries..."
(
  cd "${GO_DIR}"
  go build -o "${WORK}/bin/go-brigade-evidence" ./cmd/brigade-evidence
)
(
  cd "${REPO_ROOT}"
  cargo build --locked -p brigade-evidence --bins --quiet
)
GO_BIN="${WORK}/bin/go-brigade-evidence"
RUST_BIN="${REPO_ROOT}/target/debug/brigade-evidence"

run_in_home() {
  local bin="$1"
  local home="$2"
  shift 2
  env -i \
    PATH="${PATH}" \
    HOME="${home}" \
    XDG_DATA_HOME="${home}/data" \
    XDG_CACHE_HOME="${home}/cache" \
    "${bin}" "$@"
}

echo "[2/7] Comparing init output and schema v5 objects..."
GO_INIT="$(run_in_home "${GO_BIN}" "${WORK}/go_home" init)"
RUST_INIT="$(run_in_home "${RUST_BIN}" "${WORK}/rust_home" init)"

python3 - "${GO_INIT}" "${RUST_INIT}" "${WORK}/go_home" "${WORK}/rust_home" <<'PY'
import json, sys

go_init = json.loads(sys.argv[1])
rust_init = json.loads(sys.argv[2])
go_home, rust_home = sys.argv[3], sys.argv[4]

def norm(obj, home):
    s = json.dumps(obj, sort_keys=True)
    return json.loads(s.replace(home, "<HOME>"))

g = norm(go_init, go_home)
r = norm(rust_init, rust_home)
if g != r:
    print("INIT MISMATCH:")
    print("GO:  ", json.dumps(g, indent=2, sort_keys=True))
    print("RUST:", json.dumps(r, indent=2, sort_keys=True))
    sys.exit(1)
print("  init JSON parity: OK (schema_version=%s)" % g["schema_version"])
PY

echo "[3/7] Importing adapter.fixture.jsonl with Go and Rust..."
GO_IMP="$(run_in_home "${GO_BIN}" "${WORK}/go_home" import adapter "${FIXTURE}" --json)"
RUST_IMP="$(run_in_home "${RUST_BIN}" "${WORK}/rust_home" import adapter "${FIXTURE}" --json)"

python3 - "${GO_IMP}" "${RUST_IMP}" <<'PY'
import json, sys

g = json.loads(sys.argv[1])
r = json.loads(sys.argv[2])
if g != r:
    print("IMPORT JSON MISMATCH:")
    print("GO:  ", json.dumps(g, indent=2, sort_keys=True))
    print("RUST:", json.dumps(r, indent=2, sort_keys=True))
    sys.exit(1)
print("  import JSON parity: OK (inserted=%s, import_id=%s)" % (g["inserted_items"], g["import_id"]))
PY

echo "[4/7] Comparing deterministic dumps of all schema v5 tables and sqlite_master DDL..."
GO_DB="${WORK}/go_home/data/brigade/evidence/evidence.db"
RUST_DB="${WORK}/rust_home/data/brigade/evidence/evidence.db"

python3 - "${GO_DB}" "${RUST_DB}" "${FIXTURE}" "${UPDATE_GOLDEN}" "${GOLDEN_OUT}" <<'PY'
import json, re, sqlite3, sys

go_db, rust_db, fixture_path, update_golden, golden_out = sys.argv[1:6]
ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

TABLES = [
    ("sources", "SELECT id, kind, name, version FROM sources ORDER BY id"),
    ("collections", "SELECT id, source_id, external_id, kind, name, metadata_json FROM collections ORDER BY id"),
    ("actors", "SELECT id, source_id, external_id, type, name, metadata_json FROM actors ORDER BY id"),
    ("items", "SELECT id, source_id, collection_id, actor_id, external_id, kind, created_at, text, summary, content_hash, raw_json, raw_hash, raw_path, raw_ordinal, metadata_json, tombstoned_at, ingest_seq FROM items ORDER BY ingest_seq, id"),
    ("events", "SELECT id, source_id, collection_id, actor_id, item_id, kind, occurred_at FROM events ORDER BY id"),
    ("artifacts", "SELECT id, source_id, item_id, external_id, kind, path, url, mime_type, text, content_hash, metadata_json FROM artifacts ORDER BY id"),
    ("relations", "SELECT id, source_item_id, target_item_id, target_external_id, target_source_kind, target_collection_external_id, relation_type, confidence, metadata_json FROM relations ORDER BY id"),
    ("imports", "SELECT id, source_kind, source_path, source_hash, item_count, warning_count FROM imports ORDER BY id"),
    ("import_warnings", "SELECT import_id, ordinal, warning FROM import_warnings ORDER BY import_id, ordinal"),
    ("item_tags", "SELECT item_id, tag FROM item_tags ORDER BY item_id, tag"),
    ("item_metadata", "SELECT item_id, key, value FROM item_metadata ORDER BY item_id, key, value"),
    ("source_scans", "SELECT id, source_kind, path, size, mtime, content_hash, generated_hash, records_generated, warnings FROM source_scans ORDER BY id"),
    ("source_scan_runs", "SELECT id, source_kind, source_path, status, stale, created_count, updated_count, unchanged_count, removed_count FROM source_scan_runs ORDER BY id"),
    ("source_scan_observed", "SELECT scan_id, external_id, content_hash, raw_path FROM source_scan_observed ORDER BY scan_id, external_id"),
    ("provenance_events", "SELECT id, item_id, from_label, to_label, envelope_content_hash, content_scope, operator_command, evidence_json, event_json FROM provenance_events ORDER BY id"),
    ("used_capabilities", "SELECT nonce, seen_at, item_id, from_digest FROM used_capabilities ORDER BY nonce"),
    ("item_fts", "SELECT item_id, source_kind, collection_kind, item_kind, actor_type, body FROM item_fts ORDER BY item_id"),
]

def norm_json_obj(val):
    if isinstance(val, dict):
        out = {}
        for k, v in sorted(val.items()):
            if k in ("assigned_at", "ingested_at", "at") and isinstance(v, str) and ISO_TS_RE.match(v):
                out[k] = "<TS>"
            else:
                out[k] = norm_json_obj(v)
        return out
    if isinstance(val, list):
        return [norm_json_obj(x) for x in val]
    return val

def norm_cell(col, val):
    if val is None:
        return None
    if col in ("metadata_json", "evidence_json", "event_json") and isinstance(val, str):
        return json.dumps(norm_json_obj(json.loads(val)), sort_keys=True)
    if col in ("raw_path", "source_path") and isinstance(val, str):
        return val.replace(fixture_path, "<FIXTURE>")
    if col == "id" and isinstance(val, str):
        return val
    return val

def norm_sql(sql):
    if sql is None:
        return None
    return re.sub(r"\s+", " ", sql).strip()

def dump_db(path):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    uv = conn.execute("PRAGMA user_version").fetchone()[0]
    objects = [
        {"type": r[0], "name": r[1], "sql": norm_sql(r[2])}
        for r in conn.execute(
            "SELECT type, name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND name NOT LIKE 'item_fts_%' ORDER BY type, name"
        ).fetchall()
    ]
    tables = {}
    for name, sql in TABLES:
        rows = []
        for row in conn.execute(sql).fetchall():
            d = {}
            for k in row.keys():
                d[k] = norm_cell(k, row[k])
            rows.append(d)
        tables[name] = rows
    conn.close()
    return {"user_version": uv, "schema_objects": objects, "tables": tables}

go_dump = dump_db(go_db)
rust_dump = dump_db(rust_db)

if go_dump["user_version"] != rust_dump["user_version"]:
    print("USER_VERSION MISMATCH:", go_dump["user_version"], rust_dump["user_version"])
    sys.exit(1)

if go_dump["schema_objects"] != rust_dump["schema_objects"]:
    print("SCHEMA OBJECTS MISMATCH:")
    print("GO:  ", go_dump["schema_objects"])
    print("RUST:", rust_dump["schema_objects"])
    sys.exit(1)

mismatches = 0
for name, _ in TABLES:
    if go_dump["tables"][name] != rust_dump["tables"][name]:
        mismatches += 1
        print(f"TABLE MISMATCH in {name}:")
        print("  GO:  ", json.dumps(go_dump["tables"][name], indent=2, sort_keys=True))
        print("  RUST:", json.dumps(rust_dump["tables"][name], indent=2, sort_keys=True))

if mismatches:
    sys.exit(1)

print("  all %d schema v5 tables + schema objects match 100%% identically!" % len(TABLES))

if update_golden == "1":
    # Normalize import_id in imports row because import_id hashes the temp fixture path,
    # and placeholder the frozen legacy scheme token so the golden file stays free of
    # retired-engine-name literals (expanded back to LEGACY_ENGINE_SCHEME by write_core.rs).
    legacy_scheme = "mise" + "ledger"
    golden = dict(go_dump)
    golden["tables"] = dict(go_dump["tables"])
    golden["tables"]["imports"] = [
        {**row, "id": "<IMPORT_ID>"} for row in go_dump["tables"]["imports"]
    ]
    serialized = json.dumps(golden, indent=2, sort_keys=True) + "\n"
    serialized = serialized.replace(legacy_scheme, "<LEGACY_SCHEME>")
    with open(golden_out, "w", encoding="utf-8") as f:
        f.write(serialized)
    print(f"  wrote golden dump to {golden_out}")
PY

echo "[5/7] Verifying idempotent re-import is a no-op on both Go and Rust..."
GO_REIMP="$(run_in_home "${GO_BIN}" "${WORK}/go_home" import adapter "${FIXTURE}" --json)"
RUST_REIMP="$(run_in_home "${RUST_BIN}" "${WORK}/rust_home" import adapter "${FIXTURE}" --json)"

python3 - "${GO_REIMP}" "${RUST_REIMP}" <<'PY'
import json, sys

g = json.loads(sys.argv[1])
r = json.loads(sys.argv[2])
for label, obj in [("GO", g), ("RUST", r)]:
    assert obj["already_known"] is True, (label, obj)
    assert obj["inserted_items"] == 0, (label, obj)
    assert obj["status"] == "already_known", (label, obj)
if g != r:
    print("RE-IMPORT JSON MISMATCH:")
    print("GO:  ", json.dumps(g, indent=2, sort_keys=True))
    print("RUST:", json.dumps(r, indent=2, sort_keys=True))
    sys.exit(1)
print("  re-import idempotence parity: OK (already_known=true, inserted_items=0)")
PY

echo "[6/7] Verifying non-vacuous cross-engine reads (Go reads Rust DB; Rust reads Go DB)..."
FIRST_ITEM_ID="$(python3 -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); print(c.execute("SELECT id FROM items ORDER BY ingest_seq LIMIT 1").fetchone()[0])' "${GO_DB}")"
for args in "status --json" "search quartz-needle --json" "search BrigadeStack --json" "show ${FIRST_ITEM_ID} --json" "stats --json"; do
  # shellcheck disable=SC2086
  GO_ON_RUST="$(run_in_home "${GO_BIN}" "${WORK}/rust_home" ${args})"
  # shellcheck disable=SC2086
  RUST_ON_GO="$(run_in_home "${RUST_BIN}" "${WORK}/go_home" ${args})"
  python3 - "${args}" "${GO_ON_RUST}" "${RUST_ON_GO}" "${WORK}/go_home" "${WORK}/rust_home" <<'PY'
import json, re, sys

ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
cmd, a_raw, b_raw, go_home, rust_home = sys.argv[1:6]

def norm(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in ("db_bytes", "size_bytes", "db_size_bytes"):
                continue
            if k in ("last_import", "updated_at", "assigned_at", "ingested_at", "at", "generated_at", "completed_at") and isinstance(v, str) and ISO_TS_RE.match(v):
                out[k] = "<TS>"
            else:
                out[k] = norm(v)
        return out
    if isinstance(obj, list):
        return [norm(x) for x in obj]
    return obj

a = norm(json.loads(a_raw.replace(rust_home, "<HOME>")))
b = norm(json.loads(b_raw.replace(go_home, "<HOME>")))
if cmd.startswith("search "):
    results = a.get("results") or []
    if len(results) == 0:
        print(f"VACUOUS SEARCH CHECK for `{cmd}`: expected non-empty results, got 0")
        sys.exit(1)
if a != b:
    print(f"CROSS-READ MISMATCH for `{cmd}`:")
    print("GO reading RUST DB:  ", json.dumps(a, indent=2, sort_keys=True))
    print("RUST reading GO DB:  ", json.dumps(b, indent=2, sort_keys=True))
    sys.exit(1)
print(f"  cross-read `{cmd}`: OK")
PY
done

echo "[7/7] Verifying rich S2 write-path parity (artifacts, links, metadata, qualified relations, warnings, HTML/Unicode, fallback raw.path)..."
mkdir -p "${WORK}/rich_go_home" "${WORK}/rich_rust_home"
RICH_FIXTURE="${WORK}/fixtures/rich.adapter.jsonl"
python3 - "${RICH_FIXTURE}" <<'PY'
import json, sys

schema = ("mise" + "ledger") + ".adapter.v1"
lines = [
    json.dumps({
        "schema": schema,
        "source": {"kind": "discrawl", "name": "Discrawl", "version": "0.6.0"},
        "collection": {
            "external_id": "discord:guild:brigade/channel:rich",
            "kind": "discord_channel",
            "name": "#rich",
            "metadata": {"channel_topic": "a < b & c > d", "archived": False},
        },
        "item": {
            "external_id": "rich:item:1",
            "kind": "message",
            "created_at": "2026-06-10T12:00:00Z",
            "text": "Rich parity needle <tag>&amp;\u00a0with Unicode space.",
            "summary": "Rich summary <1>",
            "tags": ["rich", "parity"],
            "metadata": {"env": "ci", "severity": "high", "html": "<a&b>"},
        },
        "actor": {
            "external_id": "discord:user:rich-alice",
            "type": "human",
            "name": "Rich Alice",
            "metadata": {"role": "maintainer"},
        },
        "artifacts": [
            {
                "external_id": "art:1",
                "kind": "file",
                "path": "attachments/spec.md",
                "url": "https://example.invalid/spec.md",
                "mime_type": "text/markdown",
                "text": "artifact body",
                "metadata": {"bytes": 42},
            }
        ],
        "links": [
            {"url": "https://example.invalid/docs?a=1&b=2", "text": "Docs & Spec"}
        ],
        "relations": [
            {
                "type": "references",
                "target": {
                    "source": "codex",
                    "collection": "codex:session:rich",
                    "external_id": "rich:codex:target",
                },
                "confidence": 0.9,
                "metadata": {"reason": "cross-source"},
            }
        ],
        "raw": {"format": "json"},
    }),
    "\u00a0\t\x0b",
    "{malformed json line to trigger import_warnings",
    json.dumps({
        "schema": schema,
        "source": {"kind": "codex", "name": "Codex", "version": "0.6.0"},
        "collection": {
            "external_id": "codex:session:rich",
            "kind": "session",
            "name": "Codex Rich Session",
            "metadata": None,
        },
        "item": {
            "external_id": "rich:codex:target",
            "kind": "message",
            "created_at": "2026-06-10T12:05:00Z",
            "text": "Target item for qualified cross-source relation.",
            "tags": ["codex", "target"],
            "metadata": None,
        },
        "actor": {
            "external_id": "codex:agent:rich",
            "type": "agent",
            "name": "Codex Rich",
            "metadata": None,
        },
        "artifacts": [],
        "links": [],
        "relations": [],
        "raw": {"format": "json", "path": "raw/codex/rich.jsonl", "ordinal": 4},
    }),
]
with open(sys.argv[1], "w", encoding="utf-8") as f:
    for line in lines:
        f.write(line + "\n")
PY

run_in_home "${GO_BIN}" "${WORK}/rich_go_home" init >/dev/null
run_in_home "${RUST_BIN}" "${WORK}/rich_rust_home" init >/dev/null
RICH_GO_IMP="$(run_in_home "${GO_BIN}" "${WORK}/rich_go_home" import adapter "${RICH_FIXTURE}" --json)"
RICH_RUST_IMP="$(run_in_home "${RUST_BIN}" "${WORK}/rich_rust_home" import adapter "${RICH_FIXTURE}" --json)"
RICH_GO_DB="${WORK}/rich_go_home/data/brigade/evidence/evidence.db"
RICH_RUST_DB="${WORK}/rich_rust_home/data/brigade/evidence/evidence.db"

python3 - "${RICH_GO_IMP}" "${RICH_RUST_IMP}" "${RICH_GO_DB}" "${RICH_RUST_DB}" "${RICH_FIXTURE}" <<'PY'
import json, re, sqlite3, sys

g_imp = json.loads(sys.argv[1])
r_imp = json.loads(sys.argv[2])
go_db, rust_db, fixture_path = sys.argv[3:6]
ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")

if g_imp["inserted_items"] != r_imp["inserted_items"] or g_imp["import_id"] != r_imp["import_id"] or g_imp["source_hash"] != r_imp["source_hash"]:
    print("RICH IMPORT SUMMARY MISMATCH:")
    print("GO:  ", json.dumps(g_imp, indent=2, sort_keys=True))
    print("RUST:", json.dumps(r_imp, indent=2, sort_keys=True))
    sys.exit(1)
assert len(g_imp.get("warnings") or []) == 1, g_imp
assert len(r_imp.get("warnings") or []) == 1, r_imp

TABLES = [
    ("sources", "SELECT id, kind, name, version FROM sources ORDER BY id"),
    ("collections", "SELECT id, source_id, external_id, kind, name, metadata_json FROM collections ORDER BY id"),
    ("actors", "SELECT id, source_id, external_id, type, name, metadata_json FROM actors ORDER BY id"),
    ("items", "SELECT id, source_id, collection_id, actor_id, external_id, kind, created_at, text, summary, content_hash, raw_json, raw_hash, raw_path, raw_ordinal, metadata_json, tombstoned_at, ingest_seq FROM items ORDER BY ingest_seq, id"),
    ("events", "SELECT id, source_id, collection_id, actor_id, item_id, kind, occurred_at FROM events ORDER BY id"),
    ("artifacts", "SELECT id, source_id, item_id, external_id, kind, path, url, mime_type, text, content_hash, metadata_json FROM artifacts ORDER BY id"),
    ("relations", "SELECT id, source_item_id, target_item_id, target_external_id, target_source_kind, target_collection_external_id, relation_type, confidence, metadata_json FROM relations ORDER BY id"),
    ("imports", "SELECT id, source_kind, source_path, source_hash, item_count, warning_count FROM imports ORDER BY id"),
    ("item_tags", "SELECT item_id, tag FROM item_tags ORDER BY item_id, tag"),
    ("item_metadata", "SELECT item_id, key, value FROM item_metadata ORDER BY item_id, key, value"),
    ("provenance_events", "SELECT id, item_id, from_label, to_label, envelope_content_hash, content_scope, operator_command, evidence_json, event_json FROM provenance_events ORDER BY id"),
    ("item_fts", "SELECT item_id, source_kind, collection_kind, item_kind, actor_type, body FROM item_fts ORDER BY item_id"),
]

def norm_json_obj(val):
    if isinstance(val, dict):
        out = {}
        for k, v in sorted(val.items()):
            if k in ("assigned_at", "ingested_at", "at") and isinstance(v, str) and ISO_TS_RE.match(v):
                out[k] = "<TS>"
            else:
                out[k] = norm_json_obj(v)
        return out
    if isinstance(val, list):
        return [norm_json_obj(x) for x in val]
    return val

def norm_cell(col, val):
    if val is None:
        return None
    if col in ("metadata_json", "evidence_json", "event_json") and isinstance(val, str):
        return json.dumps(norm_json_obj(json.loads(val)), sort_keys=True)
    if col in ("raw_path", "source_path") and isinstance(val, str):
        return val.replace(fixture_path, "<FIXTURE>")
    return val

def dump(path):
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    out = {}
    for name, sql in TABLES:
        out[name] = [{k: norm_cell(k, r[k]) for k in r.keys()} for r in conn.execute(sql).fetchall()]
    out["import_warnings_count"] = conn.execute("SELECT COUNT(*) FROM import_warnings").fetchone()[0]
    conn.close()
    return out

gd = dump(go_db)
rd = dump(rust_db)
assert len(gd["artifacts"]) == 2, gd["artifacts"]
assert gd["relations"][0]["target_item_id"] is not None, gd["relations"]
assert gd["import_warnings_count"] == 1 and rd["import_warnings_count"] == 1
for name, _ in TABLES:
    if gd[name] != rd[name]:
        print(f"RICH TABLE MISMATCH in {name}:")
        print("GO:  ", json.dumps(gd[name], indent=2, sort_keys=True))
        print("RUST:", json.dumps(rd[name], indent=2, sort_keys=True))
        sys.exit(1)
print("  rich S2 parity (artifacts, links, metadata, null metadata, qualified relations, warnings, Unicode/HTML, fallback raw.path): OK!")
PY

echo "ALL GO-VS-RUST S2 WRITE PARITY CHECKS PASSED."
