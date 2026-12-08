# Share a personal preference across repositories

Keep cross-repo preferences in one Brigade user store. Put the preference
card in `$BRIGADE_HOME/memory/cards/`, which defaults to
`~/.brigade/memory/cards/`. Connect each repository's MCP client to a Brigade
memory server that uses the same `BRIGADE_HOME` and targets that repository.
Each client can read that one user card without a copy in its repo.

Put project conventions in the repository's own `memory/cards/`. The
[Brigade agent plugin](agent-plugin.md#where-memory-lives) describes how the
server chooses each store.

## Try both lookups in a scratch directory

This example uses Brigade 0.33.0 with two disposable Git repositories and a
disposable user store. Repo A has a local convention with the same filename
as the user card. Repo B starts with no cards.

```bash
demo="$(mktemp -d)"
mkdir -p "$demo/user/memory/cards" "$demo/repo-a/memory/cards" "$demo/repo-b"
git init -q -b main "$demo/repo-a"
git init -q -b main "$demo/repo-b"

cat > "$demo/user/memory/cards/review-preference.md" <<'EOF'
---
title: Lantern review preference
category: preference
tags:
  - review
summary: Start review notes with the lantern checklist.
---

Start review notes with the lantern checklist.
EOF

cat > "$demo/repo-a/memory/cards/review-preference.md" <<'EOF'
---
title: Regatta review convention
category: workflow
tags:
  - review
summary: Start this repo's review notes with the regatta checklist.
---

Start this repo's review notes with the regatta checklist.
EOF
```

Configure two stdio connections in an MCP client. For each connection, set
`BRIGADE_HOME` in the server environment to the absolute path of
`$demo/user`. Use `brigade` as the command and pass `memory`, `serve-mcp`,
`--stdio`, `--target`, and the absolute path of the corresponding
repository as separate arguments. These are the resulting server commands:

```bash
BRIGADE_HOME="$demo/user" brigade memory serve-mcp --stdio --target "$demo/repo-a"
BRIGADE_HOME="$demo/user" brigade memory serve-mcp --stdio --target "$demo/repo-b"
```

Call the following tools on each connection. The JSON objects are tool
arguments.

| Tool and arguments | Repo A | Repo B |
| --- | --- | --- |
| `search_cards` with `{"query":"lantern"}` | Returns the user card | Returns the same user card |
| `get_card` with `{"path":"memory/cards/review-preference.md"}` | Returns the repo's regatta convention | Falls back to the user's lantern preference |
| `get_card` with `{"path":"user:memory/cards/review-preference.md"}` | Returns the user's lantern preference | Returns the same user preference |

Use the `ref` returned by MCP search when reading a specific result. The
`user:` prefix selects the user store even when the repo has a matching
filename. Bare `get_card` paths try the repo first. Search covers both
stores and favors repo results on score ties.

## Compare with CLI search

With hub reads off, `brigade memory search --target` searches the selected
target's cards. Pass the user store as the target to search personal cards
on the CLI.

```bash
BRIGADE_HOME="$demo/user" brigade memory search --target "$demo/repo-a" --json lantern
BRIGADE_HOME="$demo/user" brigade memory search --target "$demo/repo-a" --json regatta
BRIGADE_HOME="$demo/user" brigade memory search --target "$demo/user" --json lantern
```

The three searches returned zero, one, and one match, respectively. With
hub reads enabled, CLI search can also include authorized hub results.
[Memory hub modes](memory-operations.md#hub-memory-client).

## Decide which clients can read your user store

A client with access to this MCP server can enumerate readable user cards
with `list_cards` and `{"scope":"user"}`, then read them with `get_card`.
`--target` picks the repo store while the server continues to serve its
configured user store. The `scope` argument selects results for a call.

Share a user store only with clients you trust to see its readable cards.
Card content can reach the client's model context and appear in its logs
or transcripts. Keep credentials and private material outside any store
shared this way. Give less-trusted clients a separate `BRIGADE_HOME` with
only the cards they may read.
