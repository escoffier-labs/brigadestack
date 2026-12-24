# Evidence-Ledger Rust Cutover Runbook

> **Status: S5 cutover complete.** The Rust engine in `engines/evidence`
> (`brigade-evidence`, `brigade-evidence-gitlog`, `sessionfind`) is now
> authoritative in CI and release publishing, and the former Go
> `engines/evidence-ledger` tree has been retired and deleted. Keep this
> runbook for operator backup/rollback procedures and legacy archive path
> reference.

## 1. Option C Migration Summary and Slice Status

BrigadeStack migrated the evidence archive engine from Go
(`engines/evidence-ledger`, retired) to Rust (`engines/evidence`, binary
`brigade-evidence`) under **Option C**:

- Keep SQLite **schema v5** and **FTS5** (`item_fts`) unchanged so existing
  archives remain readable without a destructive schema rewrite.
- Accept **`miseledger.adapter.v1`** JSONL as the sole ingestion boundary
  (`import adapter`) rather than porting vendor-specific session/export parsers
  into the Rust binary.
- Replace the retired `sourceharvest gitlog` helper with a small standalone
  emitter (`brigade-evidence-gitlog`) that runs `git log` and emits
  deterministic `adapter.v1` JSONL to stdout or a file for `import adapter`.

| Slice | Status | Scope |
| --- | --- | --- |
| **S0** | Done | `engines/evidence` crate scaffold and workspace/CI registration. |
| **S1** | Done | Read-only SQLite schema v5 + FTS5 query core and CLI (`status`, `search`, `show`, `explain`, `stats`, `sql`, `version`) with 37/37 golden parity cases. |
| **S2** | Done | `adapter.v1` validation and import write core in Rust. |
| **Cutover rehearsal + gitlog emitter** | Done | Non-destructive host cutover rehearsal script, this runbook, and standalone `brigade-evidence-gitlog` binary. |
| **S3** | Done | Trust-label mutations (`trust review`), untrusted-context boundary, `evidence` bundles, `mcp` stdio server, and `doctor`. |
| **S4a / S4b** | Done | Retention, compaction, and archive maintenance (S4a); Python crawl-plan and care-job wiring (S4b). |
| **S5** | Done | `sessions list`/`sessions search` + `sessionfind` Rust shim, release/CI cutover to Rust, and Go engine retirement. |

## 2. Non-Destructive Host Cutover Rehearsal

Never run rehearsal commands against the live archive in place. Always back up
the source database first and run both binaries against isolated temporary
`HOME`/`XDG` directories.

### Automated rehearsal script

`engines/evidence/scripts/evidence_cutover_rehearsal.py` automates the full
rehearsal using only the Python standard library and `sqlite3`:

```bash
# 1) Validate paths and plan without copying or running binaries
python3 engines/evidence/scripts/evidence_cutover_rehearsal.py \
  --source-db ~/.local/share/miseledger/miseledger.db \
  --go-bin /path/to/go/brigade-evidence \
  --rust-bin target/debug/brigade-evidence \
  --dry-run --json

# 2) Run full non-destructive backup, integrity check, and Go-vs-Rust parity check
REPORT_DIR="$(mktemp -d)" && chmod 700 "$REPORT_DIR"
python3 engines/evidence/scripts/evidence_cutover_rehearsal.py \
  --source-db ~/.local/share/miseledger/miseledger.db \
  --go-bin /path/to/go/brigade-evidence \
  --rust-bin target/debug/brigade-evidence \
  --backup-method vacuum-into \
  --keep-backup \
  --report "$REPORT_DIR/evidence-rehearsal-report.json"
```

What the script checks (failing closed on any error or mismatch):

1. **Non-destructive backup:** Opens `--source-db` read-only (`mode=ro`) and
   creates a clean standalone backup copy using SQLite's online backup API
   (`--backup-method backup`, default) or `VACUUM INTO`
   (`--backup-method vacuum-into`), handling WAL archives safely and verifying
   that the source file SHA-256 did not change.
2. **SQLite and FTS5 verification:** Runs `PRAGMA integrity_check` (must be
   `ok`), `PRAGMA user_version` (must be `5`), verifies all 17 required
   schema-v5 tables exist, records per-table row counts, and runs FTS5
   `INSERT INTO item_fts(item_fts) VALUES('integrity-check')`.
3. **Isolated Go-vs-Rust parity:** Copies the backup into two separate
   temporary `HOME`/`XDG` directories at the canonical path
   `$XDG_DATA_HOME/brigade/evidence/evidence.db`, runs `status --json`,
   `stats --json`, and representative `search <query> --json` queries on both
   binaries, and compares normalized outputs (`HOME` -> `__TMP_HOME__`,
   `generated_at` -> `__GENERATED_AT__`, and `stats.db_size_bytes` normalized
   while recording both raw sizes because Go opens RW/WAL while Rust S1 opens
   strictly read-only). Search checks compare exact result count, item IDs,
   ordering, scores, snippets, and provenance fields.
4. **Read-only guarantee:** Verifies the Rust binary did not modify its DB copy
   SHA-256.

### Manual `VACUUM INTO` backup and integrity check

If you want to capture an operator backup manually before rehearsal or cutover:

```bash
BACKUP_DIR="$(mktemp -d)"
sqlite3 "file:$HOME/.local/share/miseledger/miseledger.db?mode=ro" \
  "VACUUM INTO '$BACKUP_DIR/evidence.backup.db';"
sqlite3 "$BACKUP_DIR/evidence.backup.db" \
  "PRAGMA integrity_check; PRAGMA user_version;"
```

### Rollback procedure

If any rehearsal or future cutover step shows a mismatch or error:

1. Do **not** wipe, recreate, or run `migrate`/`compact` on the live archive.
2. Keep the Go `brigade-evidence` binary installed as the active executable.
3. If a live cutover had already moved the file, stop scheduled writes, restore
   the verified backup copy to the active path, and re-run `status --json` and
   `PRAGMA integrity_check` before re-enabling scheduled jobs.

## 3. Host Cutover Checklist (After S2-S5 Complete)

Do **not** execute destructive host steps until S2-S5 are merged and the
rehearsal script passes cleanly on the target host archive.

### What NOT to remove before cutover

- **Keep `evidence-crawl`** scheduled care job enabled and intact so regular
  evidence ingestion continues uninterrupted.
- **Do not remove `miseledger-refresh`** or **repoint `receipts-export`** until
  after the Rust binary is cut over and verified. Remove `miseledger-refresh`
  and repoint `receipts-export` only as part of post-cutover cleanup once the
  canonical path and Rust write path are confirmed healthy.

### Canonical archive path move (S5 cutover)

Path resolution in both Go and Rust follows the same precedence:

1. Canonical layout (`$XDG_DATA_HOME/brigade/evidence/evidence.db`, default
   `~/.local/share/brigade/evidence/evidence.db`) wins whenever its data or
   config directory exists.
2. Legacy layout (`~/.local/share/miseledger/miseledger.db`) is used in place
   only when canonical directories are absent.

When moving the archive at cutover (after pausing writers and taking a verified
`VACUUM INTO` backup):

```bash
mkdir -p ~/.local/share/brigade/evidence
chmod 700 ~/.local/share/brigade/evidence
cp -p "$BACKUP_DIR/evidence.backup.db" ~/.local/share/brigade/evidence/evidence.db
chmod 600 ~/.local/share/brigade/evidence/evidence.db
# Keep the legacy file intact (read-only backup) until the 7-day checkpoint passes.
```

### 7-day post-cutover verification checkpoint

One week after cutting over to the Rust binary on the canonical path:

1. Run `sqlite3 ~/.local/share/brigade/evidence/evidence.db "PRAGMA integrity_check; PRAGMA user_version;"`
   and confirm `ok` and `5`.
2. Run `brigade-evidence status --json` and `brigade-evidence stats --json`,
   confirming `paths.db_path` points to `~/.local/share/brigade/evidence/evidence.db`,
   `fts` is `ok`, and `last_import` reflects recent scheduled runs.
3. Run representative `brigade-evidence search "<term>" --json` queries and
   confirm expected items, scores, and provenance snippets.
4. Check `brigade care status` for `evidence-crawl` and confirm no repeated
   failures, `SQLITE_BUSY` timeouts, or schema errors in recent receipts.
5. Only after all checks pass: retire the legacy `miseledger-refresh` timer,
   verify `receipts-export` targets the canonical archive, and archive/remove
   the old legacy DB copy.

## 4. Standalone Gitlog Emitter (`brigade-evidence-gitlog`)

`brigade-evidence-gitlog` walks a local git repository via `git log` and emits
deterministic `adapter.v1` JSONL records (newest-first, 1-based ordinal):

```bash
# Build the standalone emitter
cargo build --locked -p brigade-evidence --bin brigade-evidence-gitlog

# Emit deterministic adapter.v1 JSONL to stdout and pipe to import adapter
# Default --collection is <source>:<basename> (e.g. gitlog:myrepo), matching
# Go crawl gitlog / crawl repo collection IDs for already_known deduplication.
target/debug/brigade-evidence-gitlog /path/to/repo \
  --source gitlog \
  --collection gitlog:myrepo \
  --out - \
| brigade-evidence import adapter - --source gitlog --json

# Or write atomically (0600) to a private file with a JSON summary on stdout
OUT_DIR="$(mktemp -d)" && chmod 700 "$OUT_DIR"
target/debug/brigade-evidence-gitlog /path/to/repo \
  --collection gitlog:myrepo \
  --limit 100 \
  --out "$OUT_DIR/myrepo-gitlog.jsonl" \
  --json
```

Notes and boundaries:

- **Item and collection ID compatibility:** Emits
  `collection.external_id = "<source>:<basename>"` (default `gitlog:<basename>`,
  matching Go `crawl gitlog` / `crawl repo`) and
  `item.external_id = "<source>:commit:<40hex-sha>"` (default
  `gitlog:commit:<sha>`), preserving `already_known` / item deduplication with
  existing Go-crawled archives. Passing a different collection prefix (such as
  `repo:<basename>`) creates a separate collection in the archive.
- **Residual byte-level note:** `actor.external_id` (`<source>:author:<24hex>`)
  and `artifacts[].external_id` (`<24hex>`) use documented deterministic
  SHA-256 prefixes because the retired `sourceharvest` binary's internal hash
  inputs are not stored in this repository. Default `--source gitlog` emits
  deduplicated `tags: ["gitlog"]` (instead of legacy `["gitlog", "gitlog"]`),
  and `raw.hash` uses length-prefixed framing. Item IDs, collection IDs, and
  `import adapter` deduplication semantics remain compatible.
- **Crawl-plan and care-job wiring (S4b):** `brigade evidence crawl plan` now
  emits the `brigade-evidence-gitlog` + `brigade-evidence import adapter` steps
  when `brigade-evidence-gitlog` is resolved (via `BRIGADE_EVIDENCE_GITLOG_BIN`,
  sibling of `brigade-evidence`, the managed `brigade setup` install, or `PATH`) and the target is inside a git
  repository (passing the resolved repo root so `gitlog:<basename>` collection
  IDs stay consistent for subdirectory targets), and omits them cleanly when
  the binary is missing or the target is outside a git repository. For bare
  clones, the printed `--out` path defaults to `<target>/.brigade/evidence/gitlog.jsonl`
  (matching `--write` plan conventions); operators targeting read-only or
  mirror bare clones should redirect `--out` to a separate private directory.
  The `evidence-crawl` scheduled care job stays active throughout cutover.
- **Session-history boundary:** Future session-history ingestion into Rust
  `engines/evidence` remains strictly **`adapter.v1` JSONL only**; vendor
  session parsers stay outside the Rust evidence engine.
