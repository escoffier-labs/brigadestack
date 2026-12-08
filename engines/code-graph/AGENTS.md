# AGENTS.md

Brigade Code Graph: a tree-sitter indexer with a CLI (`brigade-code-graph`) and
a stdio MCP server (`brigade-code-graph-mcp`). See [README.md](README.md) for
design. CI runs `cargo fmt --check`, `cargo clippy --all-targets --all-features
-- -D warnings` and `cargo test --all-features`; tests pin the MCP tool list,
read-only query connections, the network-free default build, and extractor
output against each `EXTRACTOR_FINGERPRINT`.

MCP query connections are read-only. `refresh: true` starts an incremental graph-index write and waits up to 10 seconds before opening the query read-only. If the refresh fails or times out, the query proceeds and appends a `refresh_error` note to its text result. A timed-out worker may finish concurrently with that read-only query. Without `refresh`, query tools do not write the graph.

Judgment calls no test covers:

- Schema, JSON output shapes and MCP tool contracts are stable. Discuss a
  breaking change before making it.
- Keep `refresh: true` the only sanctioned graph write from MCP.
- A change to the shared symbol-id derivation in `src/extractors/common.rs`
  ships as a schema migration that rewrites ids in place (see the v7 rewrite
  in `src/store/schema.rs`), not as a fingerprint bump on every language.

## Brigade work loop

At session start, discover workflow skills in the active harness's installed skill catalog. If Superpowers is installed, use its `using-superpowers` entrypoint. Use `brigade-work` before running raw Brigade commands. Read `brigade work brief --target .`, then run checks with `brigade work verify run --target . --command "cargo test --all-features" --capture brigade-work` (or `brigade outcome capture` afterwards). Write durable findings under `.claude/memory-handoffs/`.
