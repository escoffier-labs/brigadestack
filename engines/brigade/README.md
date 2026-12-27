# brigade

The single `brigade` binary for the BrigadeStack Rust workspace (package
`brigade-cli`). This crate is CLI wiring only over the ported Rust library
crates (`brigade-work`, `brigade-verify-engine`, `brigade-memory`,
`brigade-guard`, `brigade-fleet-client`). Unported
verbs, unported subcommands, and unported flags exit with code 3 and
`` `brigade <verb>` is not ported yet `` on stderr. The Python `brigade`
remains the working CLI until parity is proven and entry points switch.

Verbs: `init`, `doctor`, `status`, `version`, `operator`, `receipts`,
`handoff`, `memory`, `ingest`, `work`, `outcome`, `code`, `evidence`, `fleet`,
`hub`, `node`, `guard`, `security`, `completions`.

## Implemented vs NotPorted commands

| Verb | Implemented in Rust | Still NotPorted (exit 3) |
|---|---|---|
| `init` | Materialize a selection into a target directory (`--target`/`-t`, `--force`, `--allow-home`, `--no-gitignore`, `--no-wire`, `--git-exclude`, `--dry-run`, `--no-care`, `--json`, `--profile`, `--depth`, `--harnesses`, `--owner`, `--include`, `--full`, `--off`/`--yolo`, `--strict`/`--engineer`, `--observe`) | Interactive TTY prompts (exit 3); care schedule installation, Antigravity presence hooks / legacy `.antigravity/` migration, and past-release `SKILL.md` pristine refresh / skills inbox proposals (emit non-fatal warnings or keep existing files untouched until ported) |
| `version` | `version`, `--version`, `-V` | — |
| `doctor` | Read-only target, harness, operator, and agent checks (`--target`/`-t`, `--cwd`, `--harness generic\|openclaw\|hermes\|codex`, `--operator`, `--full`, `--json`, `--agent`); see [Doctor checks](#doctor-checks) | Remaining Python-only target checks listed in `not_ported` |
| `status` | Read-only workspace and station health summary (`--target`/`-t`, `--json`) | — |
| `operator` | `guide`, `status`, `doctor`, `verify-harness`, `checkup` (`--surface`, `--preset`, `--list-surfaces`), `adopt` (`plan`, `capture`), `surfaces` (`capture`, `list`, `doctor`, `review`, `reviews`), `migration` (`status`, `doctor`) | `sync-tools`, `sync-mcp`, `quickstart`, `adopt import-issues`, `surfaces import-issues`, `migration import-issues`, `migration consolidate`, `verify-harness --harness hermes`, and unported `checkup` surfaces (`tools`, `skills`, `security`, `work`, `graph`, `ledger`, `outcome` report `exit_code: 3`); in `status`/`doctor`, `tool_health`/`tool_projection_health` (`tools_cmd.health`), `legacy_cloud_rows` (`cloud_tracker`), and non-bundle `security` checks (config/suppressions/wiring/closeouts) remain unported stubs until those subsystems are ported |
| `receipts` | `verify` (`--target`/`-t`, `--json`), `export evidence` (`--target`/`-t`, `--out`, `--limit`, `--new-only`, `--import`, `--json`) | `receipts verify --commit`, `receipts verify --strict-approvals`, `receipts export evidence --fleet`, and other `receipts` subcommands (`list`, `show`, `tail`, `prune`, `sign`, ...) |
| `work` | `start` (`[TITLE...]`, `--target`/`-t`, `--force`), `note` (`TEXT...`, `--target`/`-t`), `end` (`--target`/`-t`, `--note`, `--handoff`, `--handoff-inbox`), `show` (`SESSION`, `--target`/`-t`), `list` (`--target`/`-t`, `--limit`), `latest` (`--target`/`-t`), `recap` (`--target`/`-t`, `--limit`, `--since`), `tasks`, `task add` (text, `--from-next`, `--type`, `--priority`, `--acceptance`, `--template`, `--deps`, `--symbol`, `--file`, `--seat-class`, `--spend-by`, `--graph`, `--dry-run`, `--json`), `task done` (`--force`, `--json`), `task edge remove` (`--id`, `--type`, `--source`, `--edge-target`, `--json`), `ready` (without `--campaign`/`--parallel-safe`), `next`, `claim`, `release`, `reassign`, `brief`, `mode` (`show`, `set`), `rails` (`show`, `on`, `off`, `check`), `status`, `resume`, `hooks` (`install`, `update`, `status`, `uninstall`), `hook-run` / `brigade-hook` (all 9 managed Claude hook events: `SessionStart`, `PostModelSwitch`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PreCompact`, `Stop`, `SessionEnd`), `verify required`, `verify plan` (`--target`/`-t`, `--command`, `--manifest`, `--file`, `--json`), `verify run` (direct `--command` / `--argv-json`, `--manifest`, `--code-graph-timeout`, `--capture`, `--capture-kind`, `capture_before_retry`, reuse, identity/patch, `summary.md`, `digests`/signing, prune/archive), `verify runs`, `verify show`, `verify ci`, `verify push-check`, `verify push-gate` (`run`, `install`, `status`, `uninstall`, `report`, `prune`), `closeout` (`[SESSION_ID|latest]`, `--target`/`-t`, `--json`) | `work task add --from-issue`, `work task plan`, other `work task` / `work task edge` subcommands, other `work` subcommands (`doctor`, `run`, `loop`, ...), and unported flags |
| `outcome` | `list`, `status`, `doctor` (receipt digests, completed ledger integrity, status projection drift), `capture` (`ARTIFACT_ID`, `--kind`, `--task-id`, `--run-id`, `--run-receipt`, `--target`/`-t`, `--json`), `score` (`[ARTIFACT_ID]`, `--target`/`-t`, `--json`) | `outcome capture auto` and remaining `outcome` subcommands (`record`, `reconcile`, `repair`, ...) |
| `memory` | `search` (local BM25 + search-log when `[hub] mode = "off"`, `--include-archived` local-only search, `--repair-citations` pinned git source citations, and hub-mode fused RRF search + replica fallback in `[hub] mode = "read" \| "sync"` over `brigade-fleet-client`), `recall`, `status`, `lint`, `topology`, `inventory`, `review`, `care` (`init`, `scan`, `status`, `doctor`, `backfill`, `plan-fixes`, `closeout`, `tend`), `compact`, `anchor`, `project-vault`, `vault-index`, `vault-search`, `vault-show`, `vault-doctor`, `vault-propose` | `care init --with-runbooks`, `care schedule`/`import`, external `tend` stages (`hub`, `lifecycle`, `retire`, `inbox`, `instructions` reported as residuals), and remaining proposals/hub/archive subcommands |
| `handoff` | `list`, `show`, `draft` (including `--guard` / `--guard-policy`), `lint` (`[PATHS...]`, `--target`/`-t`, `--workspace`, `--json`, `--strict`, `--content-guard` / `--guard-policy`, including prompt-injection heuristics and `brigade-guard` egress scanning), `runs`, `run-show`, `doctor`, `issues` | `handoff draft --causal-parent`, mutating `handoff sources init`, `handoff archive`, `handoff ingest`, and other unported subcommands/flags |
| `node` | `node` (`--target`, `--machine`, `--json`) | — |
| `fleet` | `status`, `claims` (list + `--acquire`/`--heartbeat`/`--release` with `--harness`/`--session`/`--role`/`--job`/`--holder`/`--ttl`/`--outcome`/`--path`/`--node`/`--force`/`--json`), `sessions`, `nodes list` | `fleet sessions --dashboard`, other `fleet nodes` subcommands, and all other `fleet` subcommands |
| `hub` | `hub connector` (`list`, `show`, `setup`, `update`, `remove`, `install-service`, `doctor`, `canary`) | `hub connector serve` and other `hub` subcommands |
| `code` | Passthrough to `brigade-code-graph` (`sync`, `digest`, `search`, `neighbors`, `outline`, `callers`, `callees`, `impact`, `context`, `dead-code`, `cycles`, `affected`, `evaluate`, `explain`, `export`, `stats`, `doctor`, `diff`), including `--target <dir>` extraction and `Usage:` rebranding | `code export --json` (Python Center JSON exporter); `init` and `watch` remain unexposed |
| `evidence` | Passthrough to `brigade-evidence` (`init`, `import`, `status`, `search`, `show`, `explain`, `stats`, `sql`, `mcp`, `doctor`, `trust`, `version`, `crawl`) and `brigade-evidence-gitlog` (`gitlog`) | `evidence crawl plan`, `evidence controls`, `evidence export plan`, `evidence memory audit`, and other Python-only `evidence` subcommands |
| `guard` | In-process `brigade-guard` (PCRE2 JIT) `scan` and `check` alias (file, markdown directory, or stdin; `--policy`, `--json`, `--scan-frontmatter`, `--skip-code-blocks`, `--no-allow-comments`) | `guard scan --opf`/`--baseline`; `redact`, `diff`, `audit`, `baseline`, `allow`, `git`, `commits`, `publish-check`, `pr`, `pr-prepare`, `n8n-advisory`, `n8n-validate` |
| `security` | `init`, `config`, `doctor`, `template-audit`, `fix`, `review`, `findings`, `diff`, `sarif`, `show`, `enrich` (`--provider local`), `suppress`, `unsuppress`, `closeout`, `scan` (`--policy`, `--fail-on`, `--include-templates`/`--no-include-templates`, `--output-dir`, `--import-findings`, `--json`) | `security enrich --provider misp` (outbound MISP lookup), `security authority downgrade --confirm` (HMAC authority-store downgrade); intentional JSON schema/behavior residuals: `scan` report uses `files_scanned`/`artifacts: {}`/`detail`/`recommendation` (vs Python `scanned_file_count`/`artifacts: str`/`evidence`/`suggestion`), `review` omits `findings` and both `review`/`findings` omit `suppressed_findings` (and do not re-evaluate live suppressions or embed `enrichment`), `security doctor` omits `template_privacy`/`harness_wiring`/`open_findings`/`authority_store`/`scanner_isolation`, and `suppress`/`unsuppress` require full 16-hex fingerprints (not abbreviated prefixes) |
| `completions` | Static `bash`, `zsh`, and `fish` completion scripts generated from the clap command tree | — |

## Doctor checks

`brigade doctor` writes nothing and makes no network calls. It exits 0 when no
check fails (warnings do not change the exit code), 1 when any check fails and
2 on a usage error. Ported rows keep Python's names, text and order.

| Area | Rows |
|---|---|
| Config | `config: .brigade/config.json` (Rust only: validity, depth, harnesses, owner, includes, `work.mode`), `unknown config key` |
| Bootstrap | `bootstrap: *` files, `agents-quality: AGENTS.md`, `bootstrap-budget: *`, default wired skills, orphan inboxes |
| Harnesses | `instruction-chain: codex` (`--harness codex` / `--cwd`), `hermes: *` fragment and inbox checks (`--harness hermes`), `openclaw: *` host checks (`--harness openclaw --operator`) |
| Hooks | `claude work loop` (settings errors, missing or stale package, legacy handlers, `@AGENTS.md` import, `brigade-work` skill), recall audience, timeout latch |
| Work loop | `work mode`, `work.mode`, `work.rails`, `safety rails`, `outcome loop: dormant`, `outcome loop: ledger stale` |
| Tasks | `work: task ledger`, `work: readiness`, `work: brief` (Rust only) |
| Memory | handoff inboxes, `handoff: sources`, `memory: cards/`, card size budget and empty cards, `MEMORY.md` card links |
| Security & MCP | `security: built-in scanner`, `security: config`, `security: enrichment`, `security: suppressions` / stale / reasons, `security: evidence bundle`, `security: evidence ignored`, `mcp: catalog`, `receipts: verify` |
| Operator | `operator: user directory`, `operator: git`, `openclaw: *` (only with `--operator`) |
| Git | `verify push gate`, `verify run retention`, `publish: hooks/pre-push`, `git: worktree` (Rust only) |
| Version | `cli: version` (Rust only) |

These Python checks are not ported yet. Every report names them in an
`INFO` row called `not checked by the Rust CLI`, and `--json` lists them in
`not_ported`, a key Python does not emit:

- Claude work-loop dormancy and session integrity, observed-check recording
- run recovery, lock, journal and lineage; `outcome loop: half-fed` and the dormant receipt-audit condition
- directory authority, proof policy and toolchain
- memory care, its schedule and the read recorder
- fleet tokens, bundled skill templates, component versions
- OpenClaw `jq` and cron schedule checks, MCP server entry validation and recovery records
- security scanner isolation and authority store checks, instruction budget config overrides and loader totals, Codex user-base `project_doc_max_bytes` cap parsing

`safety rails` says the scans run when Git is configured to use
`hooks/pre-push`, because installing that file does not activate it; Python
calls them active. Repair hints that need `--capture` name the Python CLI.
Because dormancy is not checked, a clean strict workspace reports
`state=hooks-current`, never Python's `state=enforced`. A missing config is a
warning and an invalid one is a failure; Python treats both as an unwired
target. JSON parser error text comes from `serde_json`.

## Known differences from Python in this slice

Python remains the working CLI; these gaps are why entry points are not
switched yet. Unported verbs, subcommands, and flags exit 3 rather than falling
back silently.

- `init` materializes bundled templates, `.brigade/config.json`, `.gitignore` /
  `.git/info/exclude` managed blocks, workspace reflection policy seeds,
  never-overwrite wired skills, and Claude/Cursor project hooks while enforcing
  `$HOME` refusal without `--allow-home`, template-root path confinement, and
  symlink refusal. Care schedule installation is fail-open and reports a
  non-fatal warning when `--no-care` and `--dry-run` are not set.
- `operator` ports `guide`, `status`, `doctor`, `verify-harness`, `checkup`,
  `adopt` (`plan`, `capture`), `surfaces` (`capture`, `list`, `doctor`,
  `review`, `reviews`), and `migration` (`status`, `doctor`) with strictly
  redacted external surface counts and fingerprints (omitting raw scheduler
  lines, job/process names, command paths, env values, and host details).
  `sync-tools`, `sync-mcp`, `quickstart`, `adopt import-issues`,
  `surfaces import-issues`, `migration import-issues`, and
  `migration consolidate` preserve exact clap flags and exit 3 (`NotPorted`).
- `code` and `evidence` are thin process-boundary passthrough facades over
  `brigade-code-graph`, `brigade-evidence`, and `brigade-evidence-gitlog`.
  Binary resolution checks the explicit environment override first
  (`BRIGADE_CODE_GRAPH_BIN`, `BRIGADE_EVIDENCE_BIN`,
  `BRIGADE_EVIDENCE_GITLOG_BIN` — failing closed with exit 127 if set and
  empty/missing/non-executable), then sibling binaries next to the running
  `brigade` executable (and next to `brigade-evidence` for
  `brigade-evidence-gitlog`), then `PATH`. Missing binaries fail closed with
  exit 127 and an actionable error message. `code export --json` (Python-only
  Center JSON export), `evidence crawl plan`, `evidence controls`,
  `evidence export plan`, and `evidence memory audit` exit 3 (`NotPorted`).
- `guard scan` (and its `check` alias) runs the embedded `brigade-guard` PCRE2
  JIT engine in-process with the shared policy/rule/allow-comment/precedence
  engine from `handoff_guard`. It supports file, markdown directory, and stdin
  targets plus `--policy`, `--json`, `--scan-frontmatter`, `--skip-code-blocks`,
  and `--no-allow-comments`. Python-only `--opf*` / `--baseline` flags and
  unported `guard` subcommands (`redact`, `diff`, `audit`, `baseline`, `allow`,
  `git`, `commits`, `publish-check`, `pr`, `pr-prepare`, `n8n-*`) exit 3
  (`NotPorted`).
- `completions bash|zsh|fish` emits static shell completion scripts directly
  from the clap `Cli::command()` tree with zero extra crate dependencies,
  mirroring `src/brigade/completions.py`.
- `memory search` with `[hub]` mode `read` or `sync` exits 3 instead of running
  the hub/replica search (unless `--include-archived` is passed, which always
  runs local-only search with `search_scope: "local-only"` and a stderr notice,
  matching Python); it never writes the query to the local plaintext search log
  on the unported hub path. Local search accepts `--limit 0` and a missing
  target directory like Python.
- `work verify runs` / `show` read receipts with `serde_json`: they skip receipts
  deeper than serde_json's nesting limit or containing non-standard
  `NaN`/`Infinity` numbers that Python's `json.loads` accepts, and an unreadable
  run subdirectory is skipped rather than failing the metadata check.
- `status` runs read-only, offline station health aggregation over the ported
  `doctor` station checks (`core`, `skills`, `memory`, `guard`), engine binary
  availability probes (`search` via `brigade-code-graph`, `evidence` via
  `brigade-evidence`), and `unchecked` placeholders for unported Python-only
  stations (`tokens`, `security`, `pantry`, `notifications`, `mcp`). Update
  checks stay `null` (offline) and exit code is always `0`.
- `receipts verify` verifies SHA-256 canonical payload digests, log file
  digests, optional HMAC-SHA256 signatures (`BRIGADE_RECEIPT_SIGNING_KEY_FILE`
  or `<target>/.brigade/receipt-signing-key`), and `memory/outcome/records.jsonl`
  hash chains across verify, runbook, and proof receipt trees (exit 0 when
  clean, 1 on any `MISMATCH`/`MISSING`/`SIGNATURE-MISMATCH`, 2 on invalid
  `--target`). `--commit` exits 3 (`NotPorted`).
- `receipts export evidence` exports `.brigade/work/verify-runs/*/receipt.json`
  and `.brigade/runs/*/run.json` as sorted-key canonical adapter JSONL, keeps
  the frozen cursor file path and schema identifiers for compatibility with
  existing workspaces, enforces fail-closed handling on malformed/unreadable
  receipts, supports `--new-only` idempotent cursor advancement, and optionally
  invokes `brigade-evidence import adapter` on `--import` (failing closed
  without advancing the cursor on import errors). `--fleet` exits 3
  (`NotPorted`).
- `outcome doctor` combines receipt digest verification, completed outcome
  ledger diagnosis (`memory/outcome/records.jsonl`), and status projection
  drift checks (`memory/outcome/status.json` vs `memory/outcome/decisions/*.json`).
  `outcome capture` appends hash-chained records from verify or run receipts
  (`outcome capture auto` exits 3), and `outcome score` computes deduplicated
  Wilson lower-bound scores (`z = 1.96`). `handoff lint --content-guard` and
  `handoff draft --guard` are ported over `brigade-guard` (PCRE2 JIT), matching
  Python's policy resolution, allow-comment/frontmatter/precedence semantics,
  clean/blocked verdicts, fail-closed missing-engine handling, and
  `egress` + `injection` combined reporting. When `CONTENT_GUARD_DIR` is set,
  Rust validates `<dir>/src/content_guard/__init__.py` and consults
  `<dir>/policies/<name>.json` as a fallback after repo-local and bundled
  policies, while always executing the embedded `brigade-guard` PCRE2 engine
  rather than running external Python scanner code.
  Default `handoff lint` runs the ported prompt-injection heuristics
  (`brigade-memory::untrusted`) on every linted file, matching Python's default
  lint behavior (exit 0 when structurally valid and not failing `--strict`,
  surfacing injection warnings/info in text and
  `injection_signals`/`injection_heuristics`/`injection_flagged_count` in JSON;
  exit 1 on structural errors or `--strict` readability failures; exit 2 on
  invalid `--target`). `handoff runs` and `handoff run-show` read local ingest
  receipts from `.brigade/handoffs/ingest-runs/*.json`.
- `work start`, `work note`, `work end`, `work show`, `work list`, `work latest`,
  and `work recap` port the daily work-session lifecycle and session views over
  `.brigade/work/<session>/session.json` and `.brigade/work/current` with
  Python-compatible text output, exit codes, NUL-separated `z1` git snapshots,
  and `--handoff` inbox resolution (explicit `--handoff-inbox`, configured
  `.brigade/dogfood.toml` `handoff_inbox`, or default `.codex/memory-handoffs`).
  Known differences from Python:
  - All writes (`session.json`, `start.md`, `notes.md`, `end.md`, `current`, and
    handoff files) are atomic and owner-only (`0600` on Unix independent of
    umask), and writers/readers refuse symlinked `.brigade`, `.brigade/work`,
    `current`, session directories, or `session.json` files as well as `..`
    traversal; Python follows symlinks and writes with default umask.
  - `work show SESSION` additionally resolves a unique session id prefix under
    `.brigade/work/` (returning exit 2 on ambiguous prefixes) alongside exact
    ids and explicit non-symlink directory paths.
  - `dogfood` snapshots written into `session.json` come from `Dogfood::to_json`
    (which includes `config_exists` and `latest_run_error` alongside Python's
    `ready`, `config`, `target`, `artifacts_dir`, `handoff_inbox`, `latest_run`,
    `next`, and `next_source` fields).
- `work task add`, `work task done`, and `work task edge remove` port task-ledger
  mutations on the existing `.brigade/work/tasks.json` v2 schema using
  `LedgerSession` locking and atomic writes. Remaining differences from Python:
  - `work task add --from-issue` exits 3 (`NotPorted`) because GitHub `gh`
    issue fetching is not ported yet; `work task plan` and other unported
    `work task` / `work task edge` subcommands also exit 3.
  - Live `brigade-code-graph` impact prediction on `task add` and
    `code_graph_delta` receipt extraction on `task done` are not invoked in
    Rust: `task add` attaches a degraded predicted footprint
    (`degraded: true`, `degraded_reason: "code graph unavailable"`), and
    `task done` reconciles the task's prior footprint to `phase: "reconciled"`.
  - Task and acceptance dedupe casefolds sharp s, long s, final sigma, micro
    sign and Latin ligatures; a rarer Unicode character that folds differently
    can produce a different key than Python's `str.casefold`.
- `work next --json` emits the library's work-loop subset (`target`,
  `active_session`, `next`, `next_source`, `task_id`, `suggested_command`,
  `ready`); Python's `dogfood`, `next_task`, and `next_issue` sections are not
  ported. `work brief` likewise omits sections from other subsystems listed in
  `engines/work/README.md`, and text renderings omit some Python detail lines.
- `fleet` text tables show raw timestamps for some columns, and the cached
  run-preference fallback and local event-spool warning are not ported. JSON
  payloads are preferred for programmatic use.
- `hub connector`: `list`, `show`, `setup`, `update`, `remove`,
  `install-service`, `doctor`, and `canary` are ported with strict private-file
  (`O_NOFOLLOW | O_NONBLOCK`, `0600`, `nlink == 1`, `0700` parent) checks,
  duplicate-key rejection, closed runtime schemas, and active/retired/fleet
  credential isolation. Remaining differences from Python:
  - `hub connector serve` remains `NotPorted` (exit 3) pending the Rust MCP
    listener stack; `install-service` emits Python `module_argv`
    (`<python> -m brigade hub connector serve ...`, matching `lifecycle.py`)
    and refuses native binaries (including copies of the Rust CLI) or
    non-Python shell wrappers so units never crash-loop on exit 3.
  - `hub connector doctor` reports the Python `dependency` check and `dot`'s
    `t3-fleet` check explicitly as `"status": "skipped"` (with reason) rather
    than silently omitting them.
- `work verify run` ports direct-command execution (`--command`, `--argv-json`),
  tracked workspace manifest resolution and execution (`--manifest ID|PATH`
  against the trusted Git base/default branch), preflight command/policy
  validation, `brigade-verify-engine::work_run` execution and gating, reuse on
  matching stable trees (`--no-reuse` to force re-execution), bounded
  `changes.patch` capture with `changes_patch_sha256` and tree-change detection,
  `summary.md`, canonical `digests` (sorted relative log SHA-256 hashes,
  canonical `receipt_sha256`, optional HMAC `signature`/`key_id` and confined
  Unix `workspace_signature`/`workspace_key_id`), failure taxonomy, and
  best-effort config-driven retention/archival (`verify_runs_keep`,
  `verify_archive_enabled`, `verify_archive_dir`, integrity checks, append-only
  `index.jsonl`, symlink and overlap safety). `run`, `runs` and `show` refuse
  a `.brigade/work/verify-runs` that is a symbolic link, which Python follows.
  `--code-graph-timeout` (flag + `code_graph_delta_timeout_seconds` config
  validation/resolution; live before/after `graph-delta.json` execution is
  deferred), `--capture` (including `--capture auto` with session-observed
  skill resolution and `brigade-work` fallback), `--capture-kind` (`skill`|`card`),
  `capture_before_retry` (`warn`|`block`|`off`), `producer_work_session_id` /
  `outcome_capture` receipt stamping, outcome ledger writes (with bare 64-char
  hex skill-bundle / linked-card fingerprints), and fail-closed scoreability
  notices (failing closed with `trial_projection_unported` until full
  `verify_trial.project_trial` cryptographic projection is ported) are ported.
  Remaining receipt/lifecycle differences from Python:
  - Manifest `verification_contract` declarations are checked only for object
    shape and consequential presence; full contract validation, `budget_use`,
    and `model_completion`/`verification` contract outcome stamping are not
    ported yet.
  - Built-in template manifests (`src/brigade/templates/verify/manifests`) are
    not searched; tracked workspace manifests are resolved.
  - Manifest `subject_binding` resolves `content_fingerprint` from explicit
    manifest fingerprints or `subject_path` file SHA-256 (Python's skill-bundle
    / linked-card `outcome_cmd.artifact_fingerprint` and hook-session start-git
    ownership projection for `subject_clean_at_start` are not ported yet, so
    Rust `patch_backed` receipts keep `subject_clean_at_start: false` and
    `generated_patch_quarantine` is omitted). `subject_path` values must be
    relative, non-traversing paths confined to the target.
  - Retention pruning does not yet port Python's `retained_pending_runs`
    exemption for pending owned-verification runs or recovery-checkpoint /
    cassette export stripping. Runs containing private recovery-checkpoint or
    cassette bodies are not archived or pruned; they stay local until export
    stripping is ported. Corrupt or invalid workspace config aborts pruning
    fail-closed like Python.
  - Receipts still omit Python-side auxiliary sections that are not yet ported
    (`agent_identity`, `brigade_install`, `causal_receipt`, `code_graph_delta`,
    `evidence`, `producer_work_session_id`), and cancellation-signal deferral
    and fleet completion events remain unported.
  - Blank raw `--command` entries are refused up front (exit 2) instead of
    writing a rejected receipt with an empty `planned_commands` entry that
    `work verify push-check` treats as malformed.
- `work verify ci` ports `verify_ci.py` (clean/dirty worktree check ignoring
  `.brigade/work`, GitHub `origin` remote parsing, bounded/scrubbed `gh api`
  check-run lookup with trusted `github-actions` filtering for `ci-gate`,
  `brigade.verify_ci.v1` record persistence under `.brigade/work/verify-ci/`,
  exit-code mapping `0`/`1`/`2`, text/JSON output, and module-level
  `closeout_evidence`/`closeout_summary` helpers).
- `work verify push-check` reads `verify_archive_dir` from `.brigade/config.json`
  when present (falling back to `.brigade/work/verify-archive`) without running
  Python's full config-schema validation, and rejects non-UTF-8 pre-push stdin
  with exit 2 rather than surrogate-escaping raw bytes.
- `work verify push-gate` ports `run [--hook-v2]` (including the direct
  `main_from_env` fast path bypassing clap parsing), `install` (`--mode`,
  `--block-only`, `--dry-run`, `--confirm-insert`, minimal hook creation,
  atomic block replacement with `.bak` backup and race check), `status`,
  `uninstall`, `report` (`--since`, text/JSON aggregation), and `prune`
  (60-second grace period + verify archival). Known differences from Python:
  - Telemetry log rows (`brigade.push_gate.v1`) stamp
    `brigade_install_source: "rust_cli"`, `brigade_source_commit: null`, and
    `brigade_version` from the crate version (`0.1.0`) rather than Python
    wheel/editable provenance/version (`0.37.0`).
  - The `timeout -k` probe checks `timeout` on `PATH` directly (Python
    additionally probes Git for Windows's bundled `bin/bash.exe` `/usr/bin`).
- `work hooks` (`install`, `update`, `status`, `uninstall`) and the `brigade-hook`
  binary / `work hook-run` entry boundary live under `engines/brigade/src/hooks/`
  (dedicated `engines/hooks` crate extraction is deferred until a human
  proof-policy re-pin permits a workspace / `Cargo.lock` change).
  - `brigade-hook` and `brigade work hook-run` implement Python `entry.py`'s
    lightweight flag contract (`--event`, `--package`, `--target/-t`, argparse
    exit-2 errors, and fast-path dispatch without building the full clap tree),
    then route all 9 managed Claude work-loop events through
    `hooks::runtime::hook_run` (no valid managed event returns `NotPorted`
    exit 3):
    - `SessionStart`: bounded 1 MiB stdin parsing, wired target discovery
      (`--target` pin + payload `cwd` + Claude-wired `.brigade/config.json`),
      unwired real-git-checkout init hint (skipping operator home and `.git`
      files such as worktrees/submodules), `brigade_work` brief injection,
      audience-aware `brigade_memory` recall, atomic no-follow session state
      under `.brigade/work/claude-hooks/sessions/` with idempotent `briefed`
      tracking, compaction marker clearing and compaction restore
      (`source == "compact"`), and bounded `hookSpecificOutput` envelope +
      private `hook.log` fail-open diagnostics.
    - `UserPromptSubmit`: wired target check, one-shot pending compaction
      marker claim and work-brief restore (`[Brigade] Context was compacted;
      the workflow rules below are restored.`), and audience-aware prompt
      recall via `brigade_memory`, emitting `hookSpecificOutput` when context
      applies and `{}` otherwise.
    - `PreToolUse`: records monotonic `pending_write_at` (and `pending_bash_*`
      for Bash) under the held session-state lock for direct write tools
      (`Edit`, `Write`, `NotebookEdit`) and confident Bash write commands
      targeting the wired workspace (redirections `>`/`>>`, `tee`, `cp`, `mv`,
      `rm`, `touch`, `mkdir`, `install`, `patch`, `apply_patch`, and common
      mutating `git` subcommands). Non-write tools return `{}`; integrity
      refusals deny with `permissionDecision: "deny"`.
    - `PostToolUse`: sets `write_observed: true` and monotonic
      `last_write_at` / `last_verification_write_at` /
      `last_attributed_write_at`, and clears `pending_write_at` /
      `pending_bash_*` for direct write tools and confident Bash writes
      (including pending Bash entries recorded on `PreToolUse`).
    - `PostToolUseFailure`: conservatively clears pending Bash/write state;
      if a failed Bash command was a confident or pending write, records
      `write_observed: true` so Stop still gates on partial mutations.
    - `PreCompact`: writes a versioned `pending.json` marker under user cache
      (`brigade/claude-hooks/compaction/<stable_hash(session_id, workspace)>/`,
      mode `0600` inside `0700` dirs, rejecting symlinks, operator home, and
      unwired targets) and returns `{}`.
    - `PostModelSwitch`: records switched `model` / `model_source` in local
      session state when `work.mode != "off"` and returns `{}`.
    - `Stop`: honors `stop_hook_active`, respects `work.mode` (`strict` gates,
      `observe`/`off` do not block), treats `write_observed` or active
      `pending_write_at` as requiring verification, evaluates covering verify
      receipts via `brigade_verify_engine::work_gate::evaluate_stop`, emits
      `{"decision":"block","reason":...}` at most once when verification is
      unconfirmed, leaves session state intact on covering receipts and
      `observe`/`off`, and records `ended_unverified` on an already-blocked
      unverified Stop retry (active `stop_hook_active` stops return silently).
    - `SessionEnd`: validates session-state directory integrity without
      creating state or making network calls, and returns `{}`.
    - Package mismatch (`--package != brigade-claude-work-loop@1.5.0`) exits 0
      silently (no stdout) like Python.
    - Known runtime residuals not ported in this slice:
      - Full `memory_content_scan` / `brigade-guard` egress scanner is not
        linked into `brigade-cli` under the lockfile rule, so `connector`
        audience (or any environment/marker refusing `local`) fails closed and
        withholds recall text rather than risking private-class egress. Local
        audience recall also does not run that content scan in this slice.
      - Stop replacement guidance omits Python's `--capture auto` flag until
        Rust `work verify run --capture` is ported; the generated guidance uses
        only flags the Rust CLI accepts today.
      - Session-state integrity refusals fail closed (`decision: block` for Stop
        unless `stop_hook_active`, `permissionDecision: "deny"` for
        `PreToolUse`, otherwise `continue: false`), and Stop no longer deletes
        session state files.
      - Advanced write-attribution and hook features remain unported: full
        recursive shell/heredoc/subshell/script write analysis, git-status
        workspace-tree diff fallback and multi-session foreign-write waiver,
        `PostToolUse` `Skill`/`Read` and dependency-warning checks, manifest
        loop stop checks, hub recall / fleet inbox / presence / local
        heartbeat files, timeout latch worker process, and handoff close-note
        edge cases.
      - Cross-workspace `session_repos` linking is not ported; tool events
        prefer the session `cwd` workspace over `tool_input` paths when `cwd`
        is wired.
  - `work hooks install|update|status|uninstall` port project and user layouts,
    home/user-settings collision refusal, user-scope target pin validation,
    foreign/legacy/duplicate settings reconciliation, sidecar and user-script
    generation (`brigade-claude-work-loop@1.5.0`), `--recall-audience local|connector`
    host-bound markers, and Codex observe-hook cleanup on uninstall.
    On Windows the Rust port keeps local recall explicitly unsupported until the
    Windows `MachineGuid`/file-index binding is ported; connector opt-out writes
    and removes its marker atomically.
  - `hooks::doctor` holds the Claude hook checks that `brigade doctor` reports.
- `work mode set` edits only `work.mode` in the text of `.brigade/config.json`,
  so formatting and unknown keys survive; Python rewrites the file from its
  known fields. Rust refuses to write the config when its resolved path escapes
  the selected target (for example a config symlink to another workspace);
  Python's `write_config` writes through the link. A config that is not a JSON object exits 2, where Python prints
  a traceback. `set` re-merges an existing project-scope Claude hook install and
  adds or removes the Codex observe hooks like Python, but rewrites a changed
  `.codex/hooks.json` as sorted, indented JSON instead of splicing its text. The
  installed Codex hooks call `brigade work presence-hook`, which only the Python
  CLI implements.
- `work rails show|on|off|check` has every Python action and flag. `check` exits
  3 when rails are off, which is also the `NotPorted` code, so nothing under
  `work rails` may report `NotPorted`; usage errors exit 2. Known differences
  from Python, which all leave rails on or the record unchanged:
  - `off` refuses a record that is unreadable, is not JSON, or has another
    version, where Python replaces it and drops the entries of other
    repositories. `on` succeeds without writing, as in Python.
  - `on` and `off` refuse to replace a record that is a symbolic link; Python
    swaps the link for a regular file. The link is still followed for reading.
  - A record whose directory is inside the repository is ignored even when the
    file itself links outside it.
  - A target path that is not UTF-8 cannot be recorded.
  - Unknown top-level keys in the record survive a write.
  - On macOS and Windows the case-folded key covers common characters. A path
    with a rarer one gets a different key than Python writes, so each CLI
    may not see or clear the other's entry.
- `work resume` prints the same text as Python's `work resume`, except for the
  suggested command and the session pointer below. `--json` is a
  Rust addition with the same facts plus `brief` (next task from the ledger,
  or `brief_error`) and `session_resume`, the resumable Claude or Codex session
  that Python prints only in `work show`. That pointer reads at most the first
  64 KiB line of each transcript under `~/.claude/projects` and `~/.codex`.
  - Suggested commands name the inspected `--target`, and `work next` replaces
    Python's `work run`, which neither CLI has any more. This applies to `work
    status` and `work brief`. `work next` prints `suggested_command: none`
    (JSON `null`) when there is no active session or blocked ledger to diagnose,
    and `work resume` prints `none` when a saved dogfood next step is already
    shown. `work end` exists only in the Python CLI.
  - `.brigade/work/current` is reported as invalid when it is a symbolic link or
    names anything but a real directory directly under `.brigade/work`. Python
    follows it.
- `work status` prints Python's lines first, then `work_mode`, `safety_rails`,
  `tasks`, `active_claims`, `task_next`, the active and latest session,
  `suggested_command`, `verify_receipts` and `not_checked`. Those rows and
  `--json` are Rust additions; Python accepts only `--target` and `--limit`.
  It writes nothing and makes no network calls.
  - Every line of Python's `work status` is ported. A value that cannot be read
    is `unknown` in text and `null` or an `error` key in JSON, never 0: for
    example Python prints `dirty_files: 0` when `git status` fails.
  - The first `dirty_files` entry keeps the leading space of its status code.
    Python strips it, so an unstaged change reads as staged.
  - `verify_receipts` counts saved receipts. It does not check their signatures
    or whether they cover the current tree.
  - `not_checked` (text and JSON) lists the state `work status` does not look
    at: receipt validity, plan coverage and acceptance, scanner imports and
    inbox hygiene, reviews and phases, GitHub issues, memory, security, backup
    and tool health, the code graph, and fleet claims and sessions.
- `work resume` and `work status` read `.brigade/dogfood.toml` with the
  `toml` crate and the pre-TOML fallback Python keeps. Values that only
  `ast.literal_eval` accepts beyond scalars, lists and tuples stay text.
- `work verify plan` and `work closeout` are ported. `work verify plan` runs
  advisory `brigade-code-graph affected` ranking when the binary and index are
  present (degrading cleanly when absent) and validates `--command` / `--manifest`
  inputs. `work closeout` delegates receipt eligibility to
  `brigade-verify-engine::evaluate_closeout`, reuses `work_verify_ci::closeout_evidence`,
  and writes `.brigade/work/closeouts/<closeout_id>/closeout.{json,md}`; scanner
  sweep, code-review run, and handoff-draft rollups in closeout remain lightweight
  until those subsystems are ported.
- `node` does not read or print `center_url`/`center_url_status`; the fleet
  client ignores `center_url` on load by design until its validation is ported.

## Convention for porting a subsystem

One subsystem per new library crate under `engines/<subsystem>` speaking
existing on-disk formats; a single integrator owns
`engines/brigade/src/main.rs` and CLI wiring.

- A port creates `engines/<subsystem>` and puts its logic, tests and argument
  types there. The root `Cargo.toml` members glob `engines/*` picks the crate
  up, so ports do not edit it. It reads and writes the files the
  Python implementation does, so both CLIs work on one workspace.
- The integrator wires it in: a dependency in this crate's `Cargo.toml`, the
  verb's arguments in `src/cli.rs` in place of `Unported`, and a match arm in
  `run` in `src/lib.rs`. Subsystem ports do not edit this crate.
- No placeholder crates. A crate is added when its subsystem is ported.

## Layout

| File | Contents |
|---|---|
| `src/main.rs` | Entry point. Calls `brigade_cli::main_from_env`. |
| `src/bin/brigade-hook.rs` | Direct hook entry binary (`brigade-hook`). Calls `brigade_cli::hooks::entry::main_from_env`. |
| `src/cli.rs` | The clap command tree, one variant per verb. |
| `src/lib.rs` | Dispatch, `CommandOutcome`, `NotPorted`, version helpers, fast-path dispatch. |
| `src/commands/` | Subcommand argument definitions and dispatch (`work`, `work_hooks`, `work_mode`, `work_rails`, `work_status`, `work_resume`, `work_verify`, `work_verify_ci`, `work_verify_push_gate*`, `doctor`, `outcome`, `memory`, `handoff`, `node`, `fleet`). |
| `src/doctor/` | `brigade doctor` checks by area, and the text and JSON report. |
| `src/work_mode.rs` | Work-mode config reads and writes, and the per-user safety-rails record. |
| `src/dogfood.rs` | Dogfood config, latest run and next-step readers. |
| `src/session_resume.rs` | Pointers to resumable Claude and Codex sessions. |
| `src/hooks/` | Claude hook package identity, paths, install/status/uninstall, Codex observe hooks, recall audience, hook doctor checks, and `brigade-hook` / `work hook-run` entry/runtime boundary. |
| `tests/` | Binary integration tests (`cli.rs`, `doctor.rs`, `work_mode.rs`, `work_rails.rs`, `work_status_resume.rs`, `work_outcome.rs`, `work_hooks.rs`, `work_hooks_runtime.rs`, `work_verify.rs`, `work_verify_ci.rs`, `work_verify_push_gate.rs`, `memory_handoff.rs`, `node_fleet.rs`). |

## Workspace

The root `Cargo.toml` is one workspace over every crate directly under
`engines/` (members glob `engines/*`): this crate and the four engines
(`brigade-guard`, `code-graph`, `hub`, `verify`), with one root `Cargo.lock`.
A directory under `engines/` without a `Cargo.toml` must be in `exclude`, as
any non-Rust directory under `engines/`, or cargo fails to load the workspace.
From the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo build --locked --workspace
cargo test --locked --workspace
./target/debug/brigade --help
```

- Clippy needs `--all-features`: without it `brigade-code-graph` fails
  `-D warnings` on two `unused_mut` in its tests, as it does on its own.
- The hub tests start Python children, so `cargo test --workspace` needs a
  `python3` that imports this checkout's `brigade` package (an editable
  install, or `BRIGADE_HUB_PYTHON`). See `engines/hub/README.md`.
- Per-engine commands still work, with `--manifest-path` or from the engine
  directory, and all resolve against the root `Cargo.lock`. `code-graph`, `hub`
  and `verify` each have a `.cargo/config.toml` that keeps output in
  `engines/<engine>/target` when cargo runs from that directory, where CI and
  packaging expect it. `brigade-guard` has none, because
  `tests/test_guard_native_pin_and_bench.py` forbids an engine-local cargo
  config there, so it builds into the root `target/`. So does any cargo run
  from the repository root, including with `--manifest-path`.
- `engines/code-graph/Cargo.lock` remains, because the code-graph Docker image
  builds from that directory alone. Cargo ignores it inside this repository.
  No other engine keeps its own lockfile.
