# brigade-evidence

Rust evidence-ledger core and CLI for BrigadeStack (SQLite schema v5 + FTS5).

Slices S1, S2, S3, S4a, S4b, and S5 port the read-only query core, writable
archive open + schema v1->v5 migrations, `init`, `import adapter`, `trust review`
(capability MAC + pipe handoff + nonce consumption), `evidence` bundles
(outbound sanitization + HMAC cache auth + show/list), `mcp` stdio JSON-RPC
server, `doctor` (archive/FTS/permissions/MCP/provenance backfill), archive
maintenance/retention (`prune imports`, `prune scans`, `prune policy`,
`compact`, `export markdown`, `migrate codex-arguments`, `relations backfill`),
`sessions list`/`sessions search`, the standalone `brigade-evidence-gitlog`
emitter, and the `sessionfind` CLI shim. The Rust engine is now authoritative
and the former Go `engines/evidence-ledger` engine has been retired.

## Migration scope (S0-S5)

- **S0 (done):** Empty `engines/evidence` (`brigade-evidence`) crate scaffold
  and workspace/CI registration.
- **S1 (done):** Read-only SQLite schema v5 + FTS5 query core, CLI binary for
  `status`, `search`, `show`, `explain`, `stats`, and `sql`, and Go-vs-Rust
  golden parity harness.
- **S2 (done):** Writable archive open, schema v1->v5 migrations, `init`,
  `import adapter` (`adapter.v1` validation, batching, idempotent upsert,
  tombstones/`ingest_seq`, provenance envelopes/`provenance_events`, relation
  resolution, FTS indexing), and Go-vs-Rust write parity harness.
- **S3 (done):** `trust review` (capability MAC + pipe handoff +
  `used_capabilities` replay protection), `evidence` bundles (`evidence`,
  `evidence show`, `evidence list`, outbound allowlist sanitizer, bidirectional
  Go↔Rust HMAC cache auth), `mcp` stdio server (newline & `Content-Length`
  framing, 5 tools: read-only `search_evidence`/`show_item`/`list_sources` plus
  bundle-cache `create_evidence_bundle`/`show_evidence_bundle`), and `doctor`
  (`--json`, `--mcp`, `--archive`, `doctor provenance backfill`).
- **S4a (done):** Archive maintenance, retention, export, migration, and
  relation backfill (`prune imports`, `prune scans`, `prune policy`, `compact`,
  `export markdown`, `migrate codex-arguments`, `relations backfill`).
- **S4b (done):** Standalone `brigade-evidence-gitlog` emitter wired into
  Python crawl plans and care jobs.
- **S5 (done):** `sessions list`/`sessions search` + `sessionfind` Rust shim,
  publish/CI cutover to Rust, and retirement/deletion of the Go
  `engines/evidence-ledger` tree.

## Implemented commands (S1-S5)

All read-only commands (`status`, `sources`, `scans`, `search`, `show`,
`explain`, `stats`, `diff`, `sql`, `sessions`) open the archive through
SQLite's read-only API (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`)
when touching the database, validate schema version `5` and required tables,
and never write archive database bytes, mtime, or journal mode. For a
DELETE-journal archive (including the golden fixture), SQLite creates no
sidecars. For a WAL-journal archive (as produced by Go `archive.Open` or Rust
`init`/`import adapter`), SQLite may create or map `-wal`/`-shm` coordination
sidecars when the directory is writable, even for a read-only connection.
Opening a WAL archive in a non-writable directory without existing usable
sidecars fails closed with an archive error; existing readable sidecars allow
read-only access from a non-writable directory.

S2 write commands (`init`, `import adapter`) open the archive read-write with
WAL mode, `synchronous = NORMAL`, `foreign_keys = ON`, 10-second busy timeout,
private Unix permissions (`0700` directories, `0600` database files), and
automatic schema v1->v5 migration (refusing `user_version > 5`).

| Command | Flags | Output / Behavior |
| --- | --- | --- |
| `version` | — | Prints `brigade-evidence 0.6.0` |
| `init` | — | Creates private data/cache directories and initializes or migrates the archive to schema v5 (WAL); prints JSON `{ok, paths, schema_version}` |
| `import adapter <path>` | `[--source KIND] [--json]` | Streams `adapter.v1` JSONL from file or stdin (`-`), validates records, skips malformed/oversized lines with warnings, rejects truncated final records, batches commits (1000/tx), writes sources/collections/actors/items/events/artifacts/links/relations/tags/metadata/provenance/FTS, resolves relations, handles tombstones/`ingest_seq`, and prints text or JSON summary |
| `status` | `[--json]` | Schema version, resolved paths, counts, FTS health, source counts, memory/capability metadata |
| `sources discover` | `[--json]` | Discovers local harness session/export roots (`codex`, `openclaw`, `claude`, `pi`, `hermes`, `opencode`, `cursor`, `grok`, `antigravity`) and reports root path, existence, session/file count, and status |
| `scans list` | `[--source KIND] [--json]` | Lists recorded `source_scans` rows (read-only, ordered by `source_kind, path`) |
| `scans show <id-or-path>` | `[--json]` | Shows a single recorded `source_scans` row by `id` or `path` (read-only) |
| `scans diff <path>` | `[--json]` | Compares a file on disk (size + SHA-256) against its recorded `source_scans` row (`unseen`, `missing`, `changed`, `unchanged`; read-only) |
| `scans changed` | `[--source KIND] [--json]` | Lists recorded `source_scans` entries whose files on disk changed or went missing (read-only) |
| `diff [<base-db>] <fork-db>` | `[--json]` | Structurally compares item identities/content hashes and relation keys between two archives (or the live archive and `<fork-db>`) strictly read-only |
| `search <query>` | `[--json] [--limit N] [--source KIND] [--collection ID] [--kind KIND] [--actor-type TYPE] [--project NAME] [--tags LIST] [--from DATE] [--to DATE] [--code-reference REF] [--origin ORIGIN] [--modality MODALITY] [--trust-label LABEL]` | FTS5 literal-quoted search, live-version selection, encrypted Codex reasoning exclusion, candidate cap, relation boost, provenance/integrity snippet gating |
| `show <item-id>` | `[--json] [--include-untrusted-body] [--forensic-content]` | Single-item inspection with nested source/collection/actor/raw_ref/artifacts/relations, provenance validation, hash verification, and body omission by default for ineligible or integrity-mismatched items |
| `explain <query>` | `[--json] [--limit N] [--source KIND] [--collection ID] [--kind KIND] [--actor-type TYPE] [--project NAME] [--tags LIST] [--from DATE] [--to DATE] [--code-reference REF]` | FTS query translation, source/kind counts, top results, and untrusted-context warnings |
| `stats` | `[--json] [--budget 25s]` | Bounded-budget aggregate archive statistics with deadline interrupt handling |
| `sql <select>` | `[--json]` | Read-only SQL (`SELECT`, `WITH`, safe `PRAGMA`s only); rejects mutations, multi-statement queries, and unsafe PRAGMAs; CSV output neutralizes spreadsheet formula cells |
| `trust review` | `--item ID --content-hash DIGEST [--to-label reviewed\|verified] [--mark-injection-clean] [--operator-command CMD] [--capability JSON] [--json]` | Verifies domain-separated HMAC-SHA256 operator capability via stdin pipe handoff (rejects TTY/chardev, malformed, expired, and replayed nonces via `used_capabilities`), atomically updates trust label / injection status, refreshes projections, and appends provenance events |
| `evidence <query>` | `[--json] [--markdown] [--include-related] [--include-artifact-text] [--limit N] [--source KIND] [--project NAME] [--from DATE] [--to DATE] [--code-reference REF]` | Builds search-backed evidence bundle, applies strict outbound allowlist sanitization (ineligible items reduced to metadata-only stubs), seals cache file with HMAC-SHA256 (`evidence-bundle-mac.key`, mode `0600`), and outputs JSON or Markdown |
| `evidence show <id>` | `[--json] [--markdown]` | Verifies cached bundle HMAC-SHA256 (compatible with Go-sealed bundles; rejects tampered bundles), regenerates from current archive state, and renders JSON or Markdown |
| `evidence list` | `[--json]` | Lists authenticated cached bundles (skipping invalid/tampered files) in JSON or text |
| `mcp` | — | Stdio JSON-RPC 2.0 server supporting auto-detected newline-delimited and `Content-Length` framing with 5 tools: read-only `search_evidence`, `show_item`, and `list_sources`, plus `create_evidence_bundle` and `show_evidence_bundle` (which open/migrate the archive, manage the bundle cache & MAC key, and may log integrity-mismatch provenance events) |
| `doctor` | `[--json] [--mcp] [--archive]` | Opens/migrates the archive if needed, then checks paths, schema v5, FTS5, private runtime directory permissions, wrapper tool discovery, optional SQLite/FTS/relation archive integrity (`--archive`), memory projection health, and optional MCP initialize/tools checks (`--mcp`); exits `1` on failure |
| `doctor provenance backfill` | `[--json] [--batch N] [--after ID]` | Batched provenance envelope backfill for legacy items |
| `prune imports` | `--before DATE [--json] [--dry-run]` | Deletes completed `imports` and dependent `import_warnings` before normalized RFC3339/YYYY-MM-DD cutoff and checkpoints WAL; dry-run counts only |
| `prune scans` | `--missing [--json] [--dry-run]` | Deletes `source_scans` rows whose `path` no longer exists on disk; dry-run counts only |
| `prune policy` | `[--policy default\|FILE] [--json] [--dry-run] [--apply --export PATH]` | Evaluates retention policy tiers (default 90-day operational-noise tier), streams atomic private gzipped `raw_json` JSONL export before deleting, cascades across `item_tags`/`item_metadata`/`events`/`artifacts`/`item_fts`/`relations`, tombstones incoming relations, optimizes FTS, and checkpoints WAL |
| `compact` | `[--json]` | Runs WAL checkpoint truncate, `ANALYZE`, `VACUUM`, and `PRAGMA optimize`; reports before/after file sizes, reclaimed bytes, and page stats |
| `export markdown` | `--out DIR` | Groups live non-superseded/non-tombstoned items, gates body content by provenance/integrity eligibility, stages private atomic files with SHA-256 collision-resistant filenames, reconciles managed files via manifest while preserving user files, and fails before staging on basename collision |
| `migrate codex-arguments` | `[--dry-run] [--apply] [--json]` | Keyset-paged (batch 1000) rune-safe truncation of oversized Codex `arguments` (> 4000 runes), SHA-256 `arguments_digest`, recomputed provenance content/raw hashes, and FTS rowid-aware body updates |
| `relations backfill` | `[--json]` | Resolves unresolved `relations.target_item_id` references and reports before/resolved/after counts |
| `sessions list` | `[--source KIND] [--project NAME] [--model NAME] [--limit N] [--json]` | Lists session collections (read-only, schema v5, bounded budget, preview gated on provenance/integrity eligibility); also exposed via the `sessionfind` binary shim |
| `sessions search <query>` | `[--source KIND] [--project NAME] [--model NAME] [--limit N] [--json]` | Searches session collections via FTS5 grouped by collection with `match_count` and eligibility-gated snippets; also exposed via `sessionfind <query>` |

### Path resolution

Canonical + legacy archive layout:

1. Canonical XDG layout (`$XDG_DATA_HOME/brigade/evidence/evidence.db`, default
   `~/.local/share/brigade/evidence/evidence.db`) wins when its data or config
   directory exists.
2. Legacy `miseledger` layout (`$XDG_DATA_HOME/miseledger/miseledger.db`,
   default `~/.local/share/miseledger/miseledger.db`) is used in place when
   canonical is absent and legacy exists.
3. Otherwise canonical is returned as a new layout (and read-only commands fail
   with exit code `1` without creating the file).

### Unported and retired commands

The following commands remain unported in Rust and exit explicitly with code
`2` (`not ported in Rust: <cmd>`):

- **Deferred write/daemon/orchestration commands (follow-up):** `serve`,
  `watch`, `schedule`, `crawl`, `fork`.
- **Intentionally retired/excluded ingestion commands (Option C cutover):**
  `adapter` and all native `import` subcommands other than `import adapter`
  (`discovered`, `stationtrail`, `sourceharvest`, `codex`, `openclaw`,
  `claude`, `pi`, `hermes`, `opencode`, `cursor`, `grok`, `antigravity`,
  `chatgpt-export`, `claude-export`). Under Option C (see
  `docs/runbooks/evidence-ledger-rust-cutover.md`), `adapter.v1` JSONL via
  `import adapter` is the sole ingestion boundary in the Rust binary; the
  former `sourceharvest` and `stationtrail` helpers are retired, and gitlog
  ingestion uses the standalone `brigade-evidence-gitlog` emitter piped into
  `import adapter`.

Residual S2 note: `.gz` compressed adapter files fail closed with exit `1`
(decompress before importing); S4a adds workspace-locked `flate2` for gzipped
retention exports.

## Parity notes and SQLite version difference

- Go (`modernc.org/sqlite`) bundles SQLite `3.54.1`; Rust (`rusqlite` 0.40
  `bundled`) bundles SQLite `3.53.2`.
- Across the 37 Go-captured S1 golden cases (status, rare/broad/filtered/FTS-reserved/
  provenance/mismatch search, eligible/ineligible/mismatch/legacy show + reveal
  flags, explain, stats, and SQL JSON/CSV), BM25 scores, ordering, verified
  snippets, and JSON/text outputs are **37/37 byte-for-byte identical**.
- Across all 17 schema v5 tables + `sqlite_master` objects, Rust `init` +
  `import adapter` produces identical rows, stable IDs, content/raw hashes,
  provenance envelopes, provenance events, relations, tags, metadata, and FTS
  entries compared to Go (normalizing only wall-clock timestamps and temporary
  fixture path / `import_id`), re-import is an idempotent no-op, and Go and
  Rust cross-read each other's archives identically.
- Residual parity note: Go opens archives read-write (enabling WAL on open);
  Rust S1 read-only commands open strictly read-only (`SQLITE_OPEN_READ_ONLY` +
  `query_only = ON`) so read-only commands never alter archive bytes, mtime, or
  journal mode.
- Write-safety improvements over Go: Rust opens write transactions with
  `BEGIN IMMEDIATE` (avoiding `SQLITE_BUSY_SNAPSHOT` on `SELECT`-first upserts
  under concurrent WAL writers), preserves typed `EvidenceError::Busy` with
  bounded `retry_on_busy` (`DEFAULT_BUSY_RETRIES = 4`, `DEFAULT_BUSY_TOTAL_WAIT = 4s`),
  pre-creates new DB files with `0o600` on Unix before opening, and recovers
  incomplete (`completed_at IS NULL`) `imports` rows retried from a different
  `source_path` by reusing the persisted `imports.id` (avoiding Go's FK error on
  `import_warnings` in `importer.go:291-313`).
- `stats` deadline interruption uses `rusqlite::InterruptHandle` with a timer
  thread (equivalent to Go's `context.WithTimeout` query cancellation). Open
  and schema validation share one deadline, and a lock timeout emits partial
  stats with `timed_out: true` without `db_size_bytes`, matching Go.
- The integration suite also covers WAL-mode archives in writable and read-only
  directories, exact code-reference lookup/fallback/validation (including
  Unicode-escaped JSON keys), candidate-pool refill past superseded/tombstoned
  rows, Codex `untrusted_hint`, malformed/flagged/legacy `show` paths, memory
  health reconciliation, mid-query stats interruption, SQL CSV formula
  neutralization, schema v1->v5 migration + `user_version > 5` refusal,
  `adapter.v1` warnings/override/truncation/stdin handling, version
  tombstoning/revival/`ingest_seq`, and Go-golden table-dump parity.

## Tests and golden fixtures

Run the Rust unit, sessions/`sessionfind`, and golden parity integration tests (does **not** require Go):

```bash
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null cargo test --locked -p brigade-evidence
```

The committed golden fixtures (`tests/fixtures/archive_v5.db`,
`tests/fixtures/goldens/`, `tests/fixtures/s4a/maintenance_parity.json`) were
captured from the retired Go reference binary prior to S5 deletion and remain
self-contained regression tests.
