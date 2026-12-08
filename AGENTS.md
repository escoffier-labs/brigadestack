# AGENTS.md

For developing Brigade itself. To install or adapt Brigade for a user, follow
[docs/agents-guide.md](docs/agents-guide.md). Contributor policy lives in
[CONTRIBUTING.md](CONTRIBUTING.md).

Tests, lints and CI enforce formatting, types, version sync, changelog fragment
format, private-data scans, module size limits and protected workflow paths.
Their failure messages say how to fix them. These rules have no check:

- **Definition of done:** run
  `brigade work verify run --target . --argv-json '["./scripts/verify-focused","--","tests/<file>.py"]' --capture brigade-work`
  with the tests that cover your change, which
  `brigade work verify required --worktree --json` lists. Required `ci-gate` on the head commit is the suite
  evidence. Run the full `./scripts/verify` only when the operator asks, never
  in a review lane or on `main`. Exit 75 means another full gate holds the slot:
  do not retry.
- **Failing tests:** fix the code. Never weaken, skip or delete a test to get
  green; if the test is wrong, say why and get agreement first.
- **Pushing and hooks:** push a feature branch and open a PR. Never push to
  `main`. Never bypass a hook with `--no-verify`; fix what it flags or add a
  reviewed inline allow-tag (`<!-- content-guard: allow <rule-id> -->`).
- **User-visible change:** add `changelog.d/<pr-or-slug>.md` with `- ` bullets.
- **Docs:** when you change behavior, `git grep` the `docs/` tree for the command,
  flag, field or message you touched, and update each page that describes it in
  the same change.
- **Isolation:** never run `ingest`, `init`, `operator` or `quickstart` against
  a real home or operator workspace; use `tmp_target` or `mktemp -d`.
- **Scope gates:** a new harness, depth or include needs an approved issue
  first.
- **Memory handoff:** write one with `brigade handoff draft` only for durable
  knowledge the repo, git history and cards lack. Otherwise end with
  `Nothing durable: <reason>`.
- **Protected CI paths:** the author never applies `workflow-change-approved`.
  The conductor applies it only after an independent review of the protected
  diff at the current head, and a new head needs it again
  ([docs/workflow-guard.md](docs/workflow-guard.md)).
