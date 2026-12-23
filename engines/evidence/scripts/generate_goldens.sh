#!/bin/sh
set -eu

# Regenerates the deterministic schema-v5 SQLite fixture DB and Go golden
# outputs under engines/evidence/tests/fixtures/.
#
# Uses full temp-HOME and XDG isolation so no real user archive is ever touched.

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
CRATE_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(CDPATH= cd -- "$CRATE_ROOT/../.." && pwd)"
GO_ROOT="$REPO_ROOT/engines/evidence-ledger"
FIXTURES_DIR="$CRATE_ROOT/tests/fixtures"
GOLDENS_DIR="$FIXTURES_DIR/goldens"

TMP_HOME="$(mktemp -d)"
TMP_BIN="$(mktemp -d)"
cleanup() {
  chmod -R u+w "$TMP_HOME" "$TMP_BIN" 2>/dev/null || true
  rm -rf "$TMP_HOME" "$TMP_BIN"
}
trap cleanup EXIT

export GOPATH="${GOPATH:-$(go env GOPATH)}"
export GOMODCACHE="${GOMODCACHE:-$(go env GOMODCACHE)}"
export GOCACHE="${GOCACHE:-$(go env GOCACHE)}"
export HOME="$TMP_HOME"
export XDG_CONFIG_HOME="$TMP_HOME/.config"
export XDG_DATA_HOME="$TMP_HOME/.local/share"
export XDG_CACHE_HOME="$TMP_HOME/.cache"

GO_BIN="${EVIDENCE_GO_BIN:-$TMP_BIN/brigade-evidence-go}"
(cd "$GO_ROOT" && go build -o "$GO_BIN" ./cmd/brigade-evidence)

"$GO_BIN" init >/dev/null
"$GO_BIN" import adapter "$FIXTURES_DIR/adapter.fixture.jsonl" --source discrawl --json >/dev/null
"$GO_BIN" relations backfill --json >/dev/null

DB_PATH="$XDG_DATA_HOME/brigade/evidence/evidence.db"

# Apply deterministic provenance/integrity/metadata states for parity coverage,
# mutating the real Go-generated brigade.provenance-envelope.v1 envelopes.
python3 - "$DB_PATH" <<'PY'
import json
import sqlite3
import sys

db_path = sys.argv[1]
conn = sqlite3.connect(db_path)
conn.row_factory = sqlite3.Row

rows = {r["external_id"]: dict(r) for r in conn.execute("SELECT * FROM items").fetchall()}

def set_provenance(row, *, trust_label=None, origin=None, modality=None, injection_status=None, tamper_content_hash=False, project=None, encrypted_codex_reasoning=False):
    meta = json.loads(row["metadata_json"] or "{}")
    if project is not None:
        meta["project"] = project
        conn.execute(
            "INSERT OR REPLACE INTO item_metadata (item_id, key, value) VALUES (?, 'project', ?)",
            (row["id"], project),
        )
    if encrypted_codex_reasoning:
        meta["event_type"] = "response_item"
        meta["payload_type"] = "reasoning"
        meta["encrypted"] = True
    prov = meta.get("provenance")
    assert isinstance(prov, dict), f"expected Go-generated provenance envelope on {row['external_id']}"
    prov["ingested_at"] = "2026-06-07T12:00:00Z"
    prov["trust"]["assigned_at"] = "2026-06-07T12:00:00Z"
    if origin is not None:
        prov["origin"] = origin
    if modality is not None:
        prov["modality"] = modality
    if trust_label is not None:
        prov["trust"]["label"] = trust_label
    if injection_status is not None:
        prov["trust"]["injection"]["status"] = injection_status
    if tamper_content_hash:
        prov["hashes"]["content"] = "0" * 64
    meta["provenance"] = prov
    conn.execute("UPDATE items SET metadata_json = ? WHERE id = ?", (json.dumps(meta, sort_keys=True), row["id"]))
    conn.execute(
        "INSERT OR REPLACE INTO item_metadata (item_id, key, value) VALUES (?, 'provenance.origin', ?)",
        (row["id"], prov["origin"]),
    )
    conn.execute(
        "INSERT OR REPLACE INTO item_metadata (item_id, key, value) VALUES (?, 'provenance.modality', ?)",
        (row["id"], prov["modality"]),
    )
    conn.execute(
        "INSERT OR REPLACE INTO item_metadata (item_id, key, value) VALUES (?, 'provenance.trust_label', ?)",
        (row["id"], prov["trust"]["label"]),
    )

# 1) Eligible verified items (fixture:eligible:1 and fixture:eligible:2)
set_provenance(rows["fixture:eligible:1"], trust_label="verified", origin="operator-input", modality="human-written", injection_status="clean", project="brigadestack")
set_provenance(rows["fixture:eligible:2"], trust_label="verified", origin="operator-input", modality="human-written", injection_status="clean", project="brigadestack")

# 2) Ineligible quarantined item (fixture:ineligible:1)
set_provenance(rows["fixture:ineligible:1"], trust_label="quarantined", origin="agent-session", modality="model-generated", project="brigadestack")

# 3) Integrity-mismatch item (fixture:mismatch:1): clean injection status so
# --forensic-content actually reveals the body and emits integrity_warning.
set_provenance(rows["fixture:mismatch:1"], trust_label="verified", origin="operator-input", modality="human-written", injection_status="clean", tamper_content_hash=True)

# 4) Legacy item (fixture:legacy:1): strip provenance envelope & events
row = rows["fixture:legacy:1"]
meta = json.loads(row["metadata_json"] or "{}")
meta.pop("provenance", None)
conn.execute("UPDATE items SET metadata_json = ? WHERE id = ?", (json.dumps(meta, sort_keys=True), row["id"]))
conn.execute("DELETE FROM provenance_events WHERE item_id = ?", (row["id"],))
conn.execute("DELETE FROM item_metadata WHERE item_id = ? AND key LIKE 'provenance.%'", (row["id"],))

# 5) Encrypted Codex reasoning item (fixture:codex:reasoning:1)
row = rows["fixture:codex:reasoning:1"]
codex_source = conn.execute("SELECT id FROM sources WHERE kind = 'codex'").fetchone()
if codex_source is None:
    conn.execute(
        "INSERT INTO sources (id, kind, name, version, created_at, updated_at) VALUES ('src_codex_fixture', 'codex', 'Codex', '0.6.0', '2026-06-07T12:00:00Z', '2026-06-07T12:00:00Z')"
    )
    codex_source_id = "src_codex_fixture"
else:
    codex_source_id = codex_source[0]
conn.execute("UPDATE items SET source_id = ? WHERE id = ?", (codex_source_id, row["id"]))
set_provenance(row, trust_label="verified", origin="agent-session", modality="model-generated", encrypted_codex_reasoning=True)

# Normalize timestamps and source_path in imports for deterministic fixture DB bytes across machines.
imp_cols = {r[1] for r in conn.execute("PRAGMA table_info(imports)").fetchall()}
if "started_at" in imp_cols:
    conn.execute("UPDATE imports SET started_at = '2026-06-07T12:00:00Z'")
if "ended_at" in imp_cols:
    conn.execute("UPDATE imports SET ended_at = '2026-06-07T12:00:01Z'")
if "completed_at" in imp_cols:
    conn.execute("UPDATE imports SET completed_at = '2026-06-07T12:00:01Z'")
if "source_path" in imp_cols:
    conn.execute("UPDATE imports SET source_path = 'engines/evidence/tests/fixtures/adapter.fixture.jsonl'")
conn.commit()
conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
conn.execute("PRAGMA journal_mode = DELETE")
conn.execute("VACUUM")
conn.close()
PY

mkdir -p "$GOLDENS_DIR"

# Warm up Go's open path once so page count is stable, then switch back to DELETE
# journal mode (without VACUUM) so archive_v5.db is a clean single-file DELETE-mode
# fixture that never creates -wal/-shm sidecars under read-only opens. WAL-mode
# archive behavior is covered by separate integration tests.
"$GO_BIN" status >/dev/null
python3 - "$DB_PATH" <<'PY'
import sqlite3, sys
conn = sqlite3.connect(sys.argv[1])
conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
conn.execute("PRAGMA journal_mode = DELETE")
conn.close()
PY
cp "$DB_PATH" "$FIXTURES_DIR/archive_v5.db"
rm -f "$DB_PATH-wal" "$DB_PATH-shm"

# Resolve item IDs for show commands and save manifest for Rust tests.
python3 - "$DB_PATH" "$FIXTURES_DIR/manifest.json" <<'PY'
import json
import sqlite3
import sys

conn = sqlite3.connect(sys.argv[1])
rows = conn.execute("SELECT external_id, id FROM items ORDER BY external_id").fetchall()
manifest = {ext: item_id for ext, item_id in rows}
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
PY

ELIGIBLE_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["fixture:eligible:1"])' "$FIXTURES_DIR/manifest.json")"
INELIGIBLE_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["fixture:ineligible:1"])' "$FIXTURES_DIR/manifest.json")"
MISMATCH_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["fixture:mismatch:1"])' "$FIXTURES_DIR/manifest.json")"
LEGACY_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["fixture:legacy:1"])' "$FIXTURES_DIR/manifest.json")"

capture() {
  name="$1"
  shift
  "$GO_BIN" "$@" | python3 -c '
import re, sys
data = sys.stdin.read()
data = data.replace(sys.argv[1], "__TMP_HOME__")
data = re.sub(r"(\"generated_at\": \")[^\"]+(\")", r"\1__GENERATED_AT__\2", data)
sys.stdout.write(data)
' "$TMP_HOME" >"$GOLDENS_DIR/$name"
}

capture status.json status --json
capture status.txt status
capture search_rare.json search "quartz-needle" --json
capture search_rare.txt search "quartz-needle"
capture search_broad.json search "evidence parity" --json
capture search_broad.txt search "evidence parity"
capture search_filtered.json search "evidence" --source discrawl --kind message --actor-type human --project brigadestack --tags brigade --from 2026-06-03 --to 2026-06-05 --limit 5 --json
capture search_filtered.txt search "evidence" --source discrawl --kind message --actor-type human --project brigadestack --tags brigade --from 2026-06-03 --to 2026-06-05 --limit 5
capture search_fts_reserved.json search "AND OR NOT NEAR" --json
capture search_fts_reserved.txt search "AND OR NOT NEAR"
capture search_provenance.json search "evidence" --origin operator-input --modality human-written --trust-label verified --json
capture search_mismatch.json search "integrity-sentinel" --json
capture search_mismatch.txt search "integrity-sentinel"
capture show_eligible.json show "$ELIGIBLE_ID" --json
capture show_eligible.txt show "$ELIGIBLE_ID"
capture show_ineligible.json show "$INELIGIBLE_ID" --json
capture show_ineligible.txt show "$INELIGIBLE_ID"
capture show_ineligible_reveal.json show "$INELIGIBLE_ID" --include-untrusted-body --json
capture show_ineligible_reveal.txt show "$INELIGIBLE_ID" --include-untrusted-body
capture show_mismatch.json show "$MISMATCH_ID" --json
capture show_mismatch.txt show "$MISMATCH_ID"
capture show_mismatch_forensic.json show "$MISMATCH_ID" --forensic-content --json
capture show_mismatch_forensic.txt show "$MISMATCH_ID" --forensic-content
capture show_legacy.json show "$LEGACY_ID" --json
capture show_legacy.txt show "$LEGACY_ID"
capture show_legacy_reveal.json show "$LEGACY_ID" --include-untrusted-body --json
capture show_legacy_reveal.txt show "$LEGACY_ID" --include-untrusted-body
capture explain_broad.json explain "evidence parity" --json
capture explain_broad.txt explain "evidence parity"
capture stats.json stats --json
capture stats.txt stats
capture sql_select.json sql "SELECT external_id, kind FROM items ORDER BY external_id" --json
capture sql_select.csv sql "SELECT external_id, kind FROM items ORDER BY external_id"
capture sql_with_cte.json sql "WITH cnt AS (SELECT COUNT(*) AS n FROM items) SELECT n FROM cnt" --json
capture sql_pragma_user_version.json sql "PRAGMA user_version" --json
capture sql_empty.json sql "SELECT external_id FROM items WHERE external_id = 'no-such-row'" --json
capture sql_empty.csv sql "SELECT external_id FROM items WHERE external_id = 'no-such-row'"

echo "Generated fixture archive and $(ls -1 "$GOLDENS_DIR" | wc -l | tr -d ' ') golden files in $GOLDENS_DIR"
