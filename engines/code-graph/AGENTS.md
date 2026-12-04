# Code graph changes

MCP query connections always use `SQLITE_OPEN_READ_ONLY`. `refresh: true` starts an incremental graph-index write and waits up to 10 seconds before opening the query read-only. If the refresh fails or times out, the query proceeds and appends a `refresh_error` note to its text result. A timed-out worker may finish concurrently with that read-only query. Without `refresh`, query tools do not write the graph.

This repository is Brigade-wired. At session start, discover workflow skills in the active harness's installed skill catalog. If Superpowers is installed, use its `using-superpowers` entrypoint. Otherwise continue with the applicable installed workflow skills. Use `brigade-work` before running raw Brigade commands. Read the work brief before editing:

```bash
brigade work brief --target .
```

Run checks through Brigade so the exit code is recorded, then capture the outcome against the skill or card that guided the change:

```bash
brigade work verify run --target . --command "cargo test --all-features" --capture brigade-work
```

Replace `brigade-work` with another installed skill or card only when it guided that verification. Ad hoc command receipts are audit-only and do not score artifacts. If `--capture` was omitted, use `brigade outcome capture <skill-or-card-id> --run-id <run-id> --kind <skill|card>` with the exact verification run id and the artifact's kind. After substantial work, write durable findings in the standard Memory Handoff format under `.claude/memory-handoffs/`, then run `brigade handoff lint` before finishing.

Discuss breaking changes to the schema, JSON output, or MCP contract first. Bump only the fingerprints of extractors whose output changes. Shared symbol-ID changes require an in-place schema migration.
