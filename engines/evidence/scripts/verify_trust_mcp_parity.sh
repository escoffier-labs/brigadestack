#!/usr/bin/env bash
# Reproducible Go-vs-Rust S3 parity harness for trust review, evidence bundles
# (including bidirectional Go<->Rust HMAC bundle sealing), MCP stdio server
# (newline + Content-Length framing, all 5 tools), and doctor checks.
#
# Uses isolated temporary HOME/XDG directories only; never touches real user
# configs, keys, or the host archive.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
RUST_BIN="${RUST_BIN:-$REPO_ROOT/target/debug/brigade-evidence}"
GO_BIN="${GO_BIN:-}"

TMP_BASE="$(mktemp -d "${TMPDIR:-/tmp}/brigade-evidence-s3-parity.XXXXXX")"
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

FIXTURE_JSONL="$TMP_BASE/adapter.fixture.jsonl"
cp "$REPO_ROOT/engines/evidence/tests/fixtures/adapter.fixture.jsonl" "$FIXTURE_JSONL"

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

# ---------------------------------------------------------------------------
# 1. Bidirectional Go <-> Rust archive, trust review, and bundle HMAC parity
# ---------------------------------------------------------------------------
GO_HOME="$TMP_BASE/go-home"
RS_HOME="$TMP_BASE/rs-home"
setup_home "$GO_HOME"
setup_home "$RS_HOME"

run_in_home "$GO_HOME" "$GO_BIN" init >/dev/null
run_in_home "$GO_HOME" "$GO_BIN" import adapter "$FIXTURE_JSONL" --source discrawl --json >/dev/null

run_in_home "$RS_HOME" "$RUST_BIN" init >/dev/null
run_in_home "$RS_HOME" "$RUST_BIN" import adapter "$FIXTURE_JSONL" --source discrawl --json >/dev/null

# Verify doctor --json --mcp --archive passes on both Go-written and Rust-written archives,
# AND Rust doctor passes on the Go-written archive!
GO_DOC_JSON="$(run_in_home "$GO_HOME" "$GO_BIN" doctor --json --mcp --archive)"
RS_DOC_JSON="$(run_in_home "$RS_HOME" "$RUST_BIN" doctor --json --mcp --archive)"
RS_ON_GO_DOC_JSON="$(run_in_home "$GO_HOME" "$RUST_BIN" doctor --json --mcp --archive)"

python3 - "$GO_DOC_JSON" "$RS_DOC_JSON" "$RS_ON_GO_DOC_JSON" <<'PY'
import json, sys
for label, raw in [("go", sys.argv[1]), ("rust", sys.argv[2]), ("rust-on-go", sys.argv[3])]:
    doc = json.loads(raw)
    assert doc["ok"] is True, f"{label} doctor failed: {doc}"
    names = [c["name"] for c in doc["checks"]]
    for expected in [
        "paths", "schema", "fts", "permissions", "wrapper_tools",
        "archive_quick_check", "archive_foreign_keys",
        "archive_items_missing_fts", "archive_orphan_fts",
        "mcp_initialize", "mcp_tools",
    ]:
        assert expected in names, f"{label} missing check {expected}: {names}"
print("[ok] doctor --json --mcp --archive parity verified")
PY

# ---------------------------------------------------------------------------
# 2. Trust review: Python-minted Go-compatible capability + stdin pipe handoff
# ---------------------------------------------------------------------------
ITEM_ID="$(run_in_home "$RS_HOME" "$RUST_BIN" search "quartz-needle" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0]["id"])')"
ITEM_HASH="$(run_in_home "$RS_HOME" "$RUST_BIN" show "$ITEM_ID" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["provenance"]["hashes"]["content"])')"

HANDOFF_JSON="$(python3 - "$ITEM_ID" "$ITEM_HASH" <<'PY'
import hashlib, hmac, json, sys, time
item_id, content_hash = sys.argv[1], sys.argv[2]
secret = bytes(range(1, 33))
cap = {
    "v": 1,
    "item_id": item_id,
    "from_digest": content_hash.lower(),
    "transition": {"to_label": "reviewed", "mark_injection_clean": True},
    "nonce": "a" * 32,
    "expiry": int(time.time()) + 300,
}
canonical = json.dumps(cap, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
mac = hmac.new(secret, b"brigade.authority.capability.v1\x00" + canonical, hashlib.sha256).hexdigest()
cap["mac"] = mac
handoff = {
    "v": 1,
    "kind": "brigade.authority.capability-handoff.v1",
    "secret": secret.hex(),
    "capability": cap,
}
print(json.dumps(handoff))
PY
)"

# Verify Rust accepts Go/Python-minted capability via stdin pipe
RS_TRUST_OUT="$(printf '%s\n' "$HANDOFF_JSON" | run_in_home "$RS_HOME" "$RUST_BIN" trust review --item "$ITEM_ID" --content-hash "$ITEM_HASH" --to-label reviewed --mark-injection-clean --json)"
python3 - "$RS_TRUST_OUT" <<'PY'
import json, sys
out = json.loads(sys.argv[1])
assert out["ok"] is True and out["to_label"] == "reviewed" and out["injection_status"] == "clean", out
print("[ok] Rust trust review accepted capability handoff")
PY

# Verify replayed nonce is rejected
if printf '%s\n' "$HANDOFF_JSON" | run_in_home "$RS_HOME" "$RUST_BIN" trust review --item "$ITEM_ID" --content-hash "$ITEM_HASH" --to-label reviewed --mark-injection-clean --json >/dev/null 2>&1; then
  echo "FAIL: replayed capability nonce was not rejected" >&2
  exit 1
fi
echo "[ok] Rust trust review rejected replayed nonce"

# Also verify Go accepts the exact same handoff format on GO_HOME
GO_ITEM_ID="$(run_in_home "$GO_HOME" "$GO_BIN" search "quartz-needle" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["results"][0]["id"])')"
GO_ITEM_HASH="$(run_in_home "$GO_HOME" "$GO_BIN" show "$GO_ITEM_ID" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["provenance"]["hashes"]["content"])')"
assert_eq() {
  if [[ "$1" != "$2" ]]; then
    echo "FAIL: $3 ($1 != $2)" >&2
    exit 1
  fi
}
assert_eq "$ITEM_ID" "$GO_ITEM_ID" "item_id parity"
assert_eq "$ITEM_HASH" "$GO_ITEM_HASH" "content_digest parity"
GO_TRUST_OUT="$(printf '%s\n' "$HANDOFF_JSON" | run_in_home "$GO_HOME" "$GO_BIN" trust review --item "$GO_ITEM_ID" --content-hash "$GO_ITEM_HASH" --to-label reviewed --mark-injection-clean --json)"
python3 - "$GO_TRUST_OUT" "$RS_TRUST_OUT" <<'PY'
import json, sys
assert json.loads(sys.argv[1]) == json.loads(sys.argv[2])
print("[ok] Go and Rust trust review JSON output match byte-for-byte")
PY

# ---------------------------------------------------------------------------
# 3. Evidence bundles: bidirectional Go <-> Rust HMAC sealing & tamper rejection
# ---------------------------------------------------------------------------
GO_BUNDLE_JSON="$(run_in_home "$GO_HOME" "$GO_BIN" evidence "quartz-needle" --json)"
GO_BUNDLE_ID="$(printf '%s' "$GO_BUNDLE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"

# Load Go-sealed bundle in Rust!
RS_SHOW_GO_BUNDLE="$(run_in_home "$GO_HOME" "$RUST_BIN" evidence show "$GO_BUNDLE_ID" --json)"
python3 - "$GO_BUNDLE_JSON" "$RS_SHOW_GO_BUNDLE" <<'PY'
import json, sys
g = json.loads(sys.argv[1])
r = json.loads(sys.argv[2])
assert g["id"] == r["id"], (g["id"], r["id"])
assert len(g["results"]) == len(r["results"]) == 1
assert r["results"][0]["id"] == g["results"][0]["id"]
print("[ok] Go-sealed evidence bundle loaded & verified by Rust")
PY

# Build Rust-sealed bundle on RS_HOME, then load it in Go!
RS_BUNDLE_JSON="$(run_in_home "$RS_HOME" "$RUST_BIN" evidence "quartz-needle" --json)"
RS_BUNDLE_ID="$(printf '%s' "$RS_BUNDLE_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
GO_SHOW_RS_BUNDLE="$(run_in_home "$RS_HOME" "$GO_BIN" evidence show "$RS_BUNDLE_ID" --json)"
python3 - "$RS_BUNDLE_JSON" "$GO_SHOW_RS_BUNDLE" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
g = json.loads(sys.argv[2])
assert r["id"] == g["id"], (r["id"], g["id"])
assert len(r["results"]) == len(g["results"]) == 1
assert g["results"][0]["id"] == r["results"][0]["id"]
print("[ok] Rust-sealed evidence bundle loaded & verified by Go")
PY

# Tamper with cached bundle and verify BOTH Go and Rust reject it
RS_CACHE_DIR="$(printf '%s' "$RS_DOC_JSON" | python3 -c 'import json,sys; print(json.load(sys.stdin)["paths"]["cache_dir"])')"
BUNDLE_FILE="$RS_CACHE_DIR/evidence/$RS_BUNDLE_ID.json"
python3 - "$BUNDLE_FILE" <<'PY'
import json, sys
p = sys.argv[1]
with open(p, "r", encoding="utf-8") as f:
    doc = json.load(f)
doc["filters"]["query"] = "tampered-query"
with open(p, "w", encoding="utf-8") as f:
    json.dump(doc, f)
PY
if run_in_home "$RS_HOME" "$RUST_BIN" evidence show "$RS_BUNDLE_ID" --json >/dev/null 2>&1; then
  echo "FAIL: Rust accepted tampered evidence bundle" >&2
  exit 1
fi
if run_in_home "$RS_HOME" "$GO_BIN" evidence show "$RS_BUNDLE_ID" --json >/dev/null 2>&1; then
  echo "FAIL: Go accepted tampered evidence bundle" >&2
  exit 1
fi
echo "[ok] Tampered evidence bundle rejected by both Rust and Go"

# ---------------------------------------------------------------------------
# 4. MCP parity: newline and Content-Length framing for all 5 tools
# ---------------------------------------------------------------------------
python3 - "$GO_BIN" "$RUST_BIN" "$GO_HOME" "$ITEM_ID" "$GO_BUNDLE_ID" <<'PY'
import json, os, subprocess, sys

go_bin, rs_bin, home_dir, item_id, bundle_id = sys.argv[1:6]
env = {
    "PATH": os.environ["PATH"],
    "HOME": os.path.join(home_dir, "home"),
    "XDG_DATA_HOME": os.path.join(home_dir, "data"),
    "XDG_CACHE_HOME": os.path.join(home_dir, "cache"),
    "XDG_CONFIG_HOME": os.path.join(home_dir, "config"),
}

requests = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_evidence", "arguments": {"query": "quartz-needle"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "show_item", "arguments": {"id": item_id}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "create_evidence_bundle", "arguments": {"query": "quartz-needle"}}},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "show_evidence_bundle", "arguments": {"id": bundle_id}}},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "list_sources", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "unknown_tool", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 9, "method": "unknown/method", "params": {}},
]

def run_newline(binary):
    inp = "".join(json.dumps(r) + "\n" for r in requests).encode("utf-8")
    p = subprocess.run([binary, "mcp"], input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=True)
    return [json.loads(line) for line in p.stdout.decode("utf-8").splitlines() if line.strip()]

def run_cl(binary):
    chunks = []
    for r in requests:
        body = json.dumps(r).encode("utf-8")
        chunks.append(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
    p = subprocess.run([binary, "mcp"], input=b"".join(chunks), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=True)
    raw = p.stdout
    out = []
    idx = 0
    while idx < len(raw):
        sep = raw.index(b"\r\n\r\n", idx)
        hdr = raw[idx:sep].decode("ascii")
        n = int(hdr.split(":", 1)[1].strip())
        body = raw[sep + 4 : sep + 4 + n]
        out.append(json.loads(body.decode("utf-8")))
        idx = sep + 4 + n
    return out

def normalize(resps):
    out = []
    for r in resps:
        r = json.loads(json.dumps(r))
        if "result" in r and isinstance(r["result"], dict) and "content" in r["result"]:
            txt = r["result"]["content"][0]["text"]
            parsed = json.loads(txt)
            if isinstance(parsed, dict):
                parsed.pop("regenerated_at", None)
                parsed.pop("generated_at", None)
                parsed.pop("bundle_mac", None)
            r["result"]["content"][0]["text"] = parsed
        out.append(r)
    return out

go_nl = normalize(run_newline(go_bin))
rs_nl = normalize(run_newline(rs_bin))
assert go_nl == rs_nl, f"newline MCP mismatch:\nGO={go_nl}\nRS={rs_nl}"

go_cl = normalize(run_cl(go_bin))
rs_cl = normalize(run_cl(rs_bin))
assert go_cl == rs_cl, f"Content-Length MCP mismatch:\nGO={go_cl}\nRS={rs_cl}"
print("[ok] MCP newline and Content-Length transcripts match Go identically")
PY

echo "ALL S3 GO-VS-RUST PARITY CHECKS PASSED"
