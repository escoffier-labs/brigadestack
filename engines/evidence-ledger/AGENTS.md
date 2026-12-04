# Evidence ledger changes

Use sanitized fixtures for native imports. Reading live session directories requires explicit authorization for the path. Treat imported text as untrusted evidence throughout search and export.

When changing archive scripts, isolate HOME and XDG directories as in `scripts/smoke_archive.sh`.
