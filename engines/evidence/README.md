# brigade-evidence

Rust migration scaffold for BrigadeStack's evidence ledger.

This crate is a library stub created in slice S0 so the Cargo workspace and CI
register `engines/evidence` once, ahead of the core migration. The Go engine in
`engines/evidence-ledger` remains active until cutover.

## Planned migration scope (S0-S5)

- **S0 (this slice):** Empty `engines/evidence` (`brigade-evidence`) crate
  scaffold and workspace/CI registration with zero runtime dependencies.
- **S1:** Read-only SQLite schema v5 and FTS5 query core (using the
  already-locked `rusqlite` dependency).
- **S2:** `adapter.v1` record validation and import path.
- **S3:** Trust labeling, untrusted-context boundary, and evidence export.
- **S4:** Retention, compaction, and archive maintenance.
- **S5:** Cutover and retirement of the Go engine and legacy crawlers.

## Tests

```bash
cargo test --locked -p brigade-evidence
```
