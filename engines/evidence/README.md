# brigade-evidence

Rust read-only evidence-ledger core and CLI for BrigadeStack (SQLite schema v5
+ FTS5).

Slice S1 ports the read-only query core and CLI entry point from the Go engine
in `engines/evidence-ledger`. The Go engine remains active for all write,
import, crawl, trust-review mutation, evidence bundle, server/MCP, and
maintenance workflows until cutover (S5).

## Migration scope (S0-S5)

- **S0 (done):** Empty `engines/evidence` (`brigade-evidence`) crate scaffold
  and workspace/CI registration.
- **S1 (this slice):** Read-only SQLite schema v5 + FTS5 query core, CLI binary
  for `status`, `search`, `show`, `explain`, `stats`, and `sql`, and Go-vs-Rust
  golden parity harness.
- **S2:** `adapter.v1` record validation and import path.
- **S3:** Trust labeling mutations, untrusted-context boundary, and evidence
  bundle export.
- **S4:** Retention, compaction, and archive maintenance.
- **S5:** Cutover and retirement of the Go engine and legacy crawlers.

## Implemented commands (S1)

All S1 commands open the archive strictly read-only (`SQLITE_OPEN_READ_ONLY` +
`PRAGMA query_only = ON`), validate schema version `5` and required tables, and
never create or modify the database file or WAL/SHM sidecars.

| Command | Flags | Output / Behavior |
| --- | --- | --- |
| `version` | — | Prints `brigade-evidence 0.6.0` |
| `status` | `[--json]` | Schema version, resolved paths, counts, FTS health, source counts, memory/capability metadata |
| `search <query>` | `[--json] [--limit N] [--source KIND] [--collection ID] [--kind KIND] [--actor-type TYPE] [--project NAME] [--tags LIST] [--from DATE] [--to DATE] [--code-reference REF] [--origin ORIGIN] [--modality MODALITY] [--trust-label LABEL]` | FTS5 literal-quoted search, live-version selection, encrypted Codex reasoning exclusion, candidate cap, relation boost, provenance/integrity snippet gating |
| `show <item-id>` | `[--json] [--include-untrusted-body] [--forensic-content]` | Single-item inspection with nested source/collection/actor/raw_ref/artifacts/relations, provenance validation, hash verification, and body omission by default for ineligible or integrity-mismatched items |
| `explain <query>` | `[--json] [--limit N] [--source KIND] [--collection ID] [--kind KIND] [--actor-type TYPE] [--project NAME] [--tags LIST] [--from DATE] [--to DATE] [--code-reference REF]` | FTS query translation, source/kind counts, top results, and untrusted-context warnings |
| `stats` | `[--json] [--budget 25s]` | Bounded-budget aggregate archive statistics with deadline interrupt handling |
| `sql <select>` | `[--json]` | Read-only SQL (`SELECT`, `WITH`, safe `PRAGMA`s only); rejects mutations, multi-statement queries, and unsafe PRAGMAs; CSV output neutralizes spreadsheet formula cells |

### Path resolution

Matches `engines/evidence-ledger/internal/app/paths.go`:

1. Canonical XDG layout (`$XDG_DATA_HOME/brigade/evidence/evidence.db`, default
   `~/.local/share/brigade/evidence/evidence.db`) wins when its data or config
   directory exists.
2. Legacy `miseledger` layout (`$XDG_DATA_HOME/miseledger/miseledger.db`,
   default `~/.local/share/miseledger/miseledger.db`) is used in place when
   canonical is absent and legacy exists.
3. Otherwise canonical is returned as a new layout (and read-only commands fail
   with exit code `1` without creating the file).

### Unported commands

The following Go commands are intentionally unported in S1 and exit explicitly
with code `2` (`not ported in Rust S1: <cmd>`):

`init`, `sources`, `scans`, `sessions`, `serve`, `mcp`, `watch`, `schedule`,
`crawl`, `adapter`, `import`, `evidence`, `export`, `relations`, `fork`, `diff`,
`compact`, `prune`, `migrate`, `doctor`, `trust`.

## Parity notes and SQLite version difference

- Go (`modernc.org/sqlite`) bundles SQLite `3.54.1`; Rust (`rusqlite` 0.40
  `bundled`) bundles SQLite `3.53.2`.
- Across the 37 Go-captured golden cases (status, rare/broad/filtered/FTS-reserved/
  provenance/mismatch search, eligible/ineligible/mismatch/legacy show + reveal
  flags, explain, stats, and SQL JSON/CSV), BM25 scores, ordering, verified
  snippets, and JSON/text outputs are **37/37 byte-for-byte identical**.
- Residual parity note: Go opens archives read-write (enabling WAL on open);
  Rust S1 opens strictly read-only (`SQLITE_OPEN_READ_ONLY` + `query_only = ON`)
  so read-only commands never alter archive bytes, mtime, or journal mode.
- `stats` deadline interruption uses `rusqlite::InterruptHandle` with a timer
  thread (equivalent to Go's `context.WithTimeout` query cancellation).

## Tests and golden fixture regeneration

Run the Rust unit and golden parity integration tests (does **not** require Go):

```bash
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null cargo test --locked -p brigade-evidence
```

To regenerate the deterministic schema-v5 fixture database
(`tests/fixtures/archive_v5.db`) and Go golden outputs
(`tests/fixtures/goldens/`) using the Go reference binary in an isolated
temporary `HOME`/XDG directory:

```bash
engines/evidence/scripts/generate_goldens.sh
```
