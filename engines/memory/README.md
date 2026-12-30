# brigade-memory

Local memory search and handoff core for BrigadeStack, in Rust. It is the
first port of the Python local daily path and reads and writes the same files
at the same paths, so Python and Rust can work on one workspace with no
migration.

This is a library crate with no binary. `engines/brigade` will wire it under
`brigade memory` and `brigade handoff` in a later change. Until then the
Python CLI is unchanged.

## API

| Operation | Rust | Python |
| --- | --- | --- |
| Card discovery | `cards::discover`, `cards::discover_with_archived`, `cards::load_search_fields`, `cards::load_search_fields_with_archived` | `memory_cmd._card_paths`, `search_card_fields` |
| Front matter | `frontmatter::Frontmatter`, `pytext::front_matter` | `memory_cmd._front_matter`, `frontmatter_literal.py` |
| Card id and aliases | `identity::card_identity` | `card_identity.py` |
| Care config | `config::load_config` | `memory_cmd.load_config`, `MemoryCareConfig` |
| BM25 | `bm25::rank`, `bm25::card_text`, `pytext::ranking_text` | `memory_bm25.py` |
| `memory search` | `search::search_cards`, `search::search_cards_with_options`, `search::search`, `search::search_with_options` (local BM25 + `--include-archived` + `--repair-citations`), `hub_search::search_payload` (hub-mode fused RRF search + replica fallback) | `memory_cmd.search_cards_payload`, `search`, `memory_hub_search.py`, `memory_hub_client.py`, `memory_hub_store.py` |
| Search log and follow-up rate | `search_log::record_search`, `record_recall`, `search_recall_status` | `memory_cmd` search log, `memory_recall_log.py`, `memory_search_diagnostics.py` |
| `memory recall` | `recall::recall_cards`, `recall::recall` | `memory_hooks.recall_cards_payload` |
| `memory status`, `lint` | `doctor::resolve_paths`, `doctor::collect_status`, `doctor::lint`, `doctor::scan_dead_links` | `memory_doctor_cmd.status`, `memory_doctor_cmd.lint`, `memory_doctor/{paths,status,lint,parsing}.py` |
| `memory topology`, `inventory` | `operations::topology_payload`, `operations::inventory_payload`, `operations::detect_flags` | `memory_operations.py` |
| `memory review` | `review::review_payload`, `review::format_review_text` | `memory_review.py` |
| `memory proposal` (`create`, `show`, `review`, `reject`, `apply`) | `proposals::{create_command,show_command,review_command,reject_command,apply_command}`, `proposals::ops` | `memory_proposals.py`, `memory_proposal_v2.py`, `memory_proposal_v2_ops.py`, `preference_replace.py` |
| `memory care` (`init` incl. `--with-runbooks`, `scan`, `status`, `doctor`, `backfill`, `plan-fixes`, `closeout`, `tend`, `undo`, `archive`, `recover`, `rollback-preview`, `import-issues`, `clear-read-recorder`) | `care::{init,runbooks,scan,status,backfill,plan_fixes,closeout,tend,journal,archive,rollback_preview,import_issues}`, `card_reads::clear_disabled` | `memory_cmd.py`, `care_runbooks.py`, `memory_archive.py`, `memory_care_journal.py`, `memory_rollback_preview.py`, `memory_read_recorder_cmd.py`, `memory_care_{dates,frontmatter,plan,fixes,backfill,closeout,status,tend}.py` |
| `memory compact` | `care::compact::run` | `memory_doctor/{compact,safety,git}.py` |
| `memory init-git` | `care::init_git::run` | `memory_doctor/init_git.py` |
| `memory anchor` | `care::anchor::run`, `care::anchor::anchor_text` | `memory_anchor_cmd.py`, `memory_proposal_v2_ops.anchor_text` |
| `memory reflect` (`run`, `status`, `candidates`, `show`, `propose`, `preflight`, `auto-apply`; explicit exit-3 `rollback` and `--hub`) | `reflect::{run_command,status_command,candidates_command,show_command,propose_command,preflight_command,auto_apply_command,rollback_command}` | `memory_reflect.py`, `memory_reflect_candidates.py`, `memory_reflect_policy.py`, `memory_reflect_anchors.py`, `memory_proposal_v2_reflect.py`, `memory_tier0_preflight.py` |
| `memory project-vault` | `vault::project::project_payload`, `vault::project::format_project_text`, `vault::project::status_payload` | `obsidian_vault.py`, `projection_kernel.py` |
| `memory vault-index`, `vault-search`, `vault-show`, `vault-doctor`, `vault-propose` | `vault::config`, `vault::fs`, `vault::kernel`, `vault::read::{build_index,search_payload,show_payload,doctor_payload}`, `vault::propose::propose_payload` | `memory_vault.py` |
| Signed card read recorder | `card_reads::{record,record_content,load,covered,last_read,authenticate,authenticated,coverage_policy,disabled_sentinel,clear_disabled}` | `memory_card_reads.py` |
| `handoff doctor`, `issues` | `handoff::inspect`, `handoff::doctor_checks`, `handoff::collect_issues`, `handoff::issues_payload` | `handoff_cmd/{models,sources,inspect_ops,issue_ops}.py` |
| Citation repair | `citations::load_manifest`, `citations::repair`, `citations::python_declarations` | `memory_citations.py` |
| Anchor stripping | `strip_anchors`, `is_anchor_id` | `memory_claim_blocks.py` |
| Handoff sections | `handoff::sections` | `handoff_cmd/issue_ops.py`, `handoff_content.py` |
| Content rules | `handoff::rules` | `handoff_ingest_rules.py`, `memory_hub_import.derive_card_id` |
| Readability | `handoff::scan_standalone_readability` | `handoff_cmd/readability.py` |
| Prompt-injection heuristics | `untrusted::scan_handoff_injection_heuristics`, `scan_untrusted`, `fold_whitespace` | `untrusted.py` |
| `handoff lint` | `handoff::lint_text`, `lint_file`, `lint_paths`, `lint_handoffs`, `pending_handoff_paths` | `handoff_cmd/linting.py`, `handoff_card_overlap.py` |
| `handoff draft` | `handoff::build_draft` | `handoff_cmd/drafts.build_draft`, `handoff_publish.py` |
| `handoff list`, `show` | `handoff::list_drafts`, `show_draft`, `find_draft` | `handoff_cmd/drafts.py` |
| `handoff archive`, `closeout`, `migrate`, `reconcile`, `receipt {plan,record}`, `sources init` | `handoff::lifecycle::{archive_drafts,closeout_drafts,migrate_handoffs,reconcile_ingestor,receipt_plan,receipt_record,sources_init}` | `handoff_cmd/{drafts,receipts,migrate_ops,sources,issue_ops}.py` |
| Signed handoff origins | `handoff::origin::{stamp_handoff,verify_handoff,unstamped_origin,stamp_review_draft,verify_review_draft,read_handoff}` | `handoff_origin.py`, `receipt_signing.py` |
| `brigade ingest` | `handoff::ingest::run` | `ingest.py`, `ingest_content_policy.py`, `handoff_worktrees.py`, `handoff_quarantine.py`, `instruction_overflow.py` |
| Ingest receipts | `handoff::ingest_receipts`, `handoff::list_ingest_runs`, `handoff::show_ingest_run` | `drafts._ingest_receipts`, `_normalize_ingest_receipt`, `receipts.runs`, `receipts.run_show` |
| Source config | `handoff::queue::load_sources` | `handoff_cmd/sources.py` |

Result types have `to_json()` for the Python JSON payload and, where the CLI
prints text, `to_text()`. Errors are `Error::Invalid` (exit 2 in Python),
`Error::NotFound` (exit 1), `Error::DraftRefused` and `Error::Io`.

## Files

| Path | Format | Access |
| --- | --- | --- |
| `memory/cards/**/*.md` (not `memory/cards/decay`) | Markdown with front matter | read |
| `.brigade/memory-care.toml` | TOML | read |
| `.brigade/memory/search-log.jsonl` | JSONL, newest 500 records | read, append |
| `.brigade/memory/search-log-key` | 64 hex characters, mode 0600 | read, create |
| `<harness>/memory-handoffs/*.md` such as `.codex/memory-handoffs` | Markdown, `## ` sections | read, create |
| `.brigade/handoffs/origins/<sha256 of path>.json` | JSON | create |
| `.brigade/handoff-sources.json` | JSON | read |
| `.brigade/handoffs/ingest-runs/*.json` | JSON | read |
| `.brigade/handoffs/archive.jsonl` | JSONL | read |
| `.brigade/vault.toml` | TOML (`schema_version = 1`) | read |
| `.brigade/vault-index/index.json` | JSON (mode 0600 in 0700 dir) | read, write |
| `.brigade/vault-propose/*.md` | Markdown staging (mode 0600 in 0700 dir) | create, remove |
| `.brigade/memory-vault/<hash>.json` | JSON projection ledger (mode 0600) | read, write |
| `.brigade/memory/card-reads.json` | Signed JSON read-coverage ledger (HMAC-SHA256, mode 0600) | read, write |
| `.brigade/memory/read-coverage/*.json` | Pending read-coverage intent markers (mode 0600) | create, read, remove |
| `.brigade/read-recorder-failures/*.json` | Coalesced daily failure markers (mode 0600) | create, read, remove |
| `.brigade-read-recorder-disabled` | Workspace-root stop sentinel | read, create |
| `.brigade/projection/operations/<id>/*` | Transaction journal, before-images, receipt | create, read, write |
| `.brigade/memory/reflect/runs/<run_id>/{receipt.json,candidates.jsonl,automatic.json}` | JSON / JSONL reflection run receipts, candidates, local auto-apply fallback (mode 0600 in 0700 dir) | create, read, prune |
| `.brigade/memory/reflect/policy.json` | JSON Tier 0 auto-apply policy (mode 0600) | read, write |
| `.brigade/memory/reflect/evidence-log.jsonl` | JSONL evidence ledger | read |
| `.brigade/memory/reflect/schedule.json` | JSON hub reflection schedule state | read |

Local search keeps no index: like Python, it rebuilds BM25 in memory on each
call. Nothing here uses SQLite.

## Bounds

A card over 8 MiB is skipped and named in `SearchPayload::oversized`; Python
reads cards unbounded. Handoffs are read up to 1 MiB and state files up to
16 MiB. Front matter literals are limited to 16,384 characters and 32 levels.
Recall caps the query at 256 characters and the result at 5 matches.

## Differences from Python

- Every Rust draft gets the unsigned origin sidecar (`"unstamped": true`).
  Python signs the origin of a draft written inside an attested agent
  session; that signing is not ported, so a Rust draft always waits for
  review.
- `handoff::list_drafts` is read-only. Python's `handoff list` also rewrites
  `archive.jsonl` when a receipt changes an archived record.
- `DraftQueue::checks` omits `handoff_draft_missing_source_import` and
  `handoff_draft_changed_source_fingerprint`, which cross-check `work`
  imports.
- Lint checks a no-card handoff's target document itself. Python first asks
  `instruction_overflow.route` whether ingest would send the append to an
  overflow card under `memory/cards/instructions/`, and reports that card's
  problem instead. The instruction inventory behind that routing is not
  ported, so Rust refuses a symlinked `USER.md` that Python would route, and
  does not see a blocked overflow card.
- `operations::topology_payload` keeps scheduler/evidence/vault/external-surface
  probes offline and fail-open (`care_job:*` defaults to `disabled`,
  `evidence_projection.status` is `unknown`, optional Obsidian vault and
  external scheduler surface nodes are omitted until M3-M5).
- `review::review_payload` evaluates local `trust: agent-unreviewed` cards,
  authenticated interactive hook recall ledgers (HMAC-SHA256 with
  `.brigade/receipt-signing-key`), and legacy `card-reads.json` reads; cached
  hub replica heads and hub fairness totals (`hub_total_reads`) remain `null`
  in the local-only slice.
- `handoff::collect_issues` covers source config, inbox coverage, pending lint,
  and missing/stale ingestor log issues; fine-grained per-line ingestor log
  warning extraction remains unported (`handoff sources init` is ported).
- `brigade-memory` itself stays free of extra crate dependencies: the
  `--content-guard` egress leak scan option of `handoff lint` and the
  `--guard` option of `handoff draft` are wired in `engines/brigade` over
  `brigade-guard` (PCRE2 JIT). In `handoff::ingest` content-policy scanning,
  `brigade-memory` loads `src/brigade/guard/memory-rules.json` (with NFKC and
  fullwidth folding, lookaround-free `regex` equivalents for PCRE2-only rules,
  Unicode Default_Ignorable/bidi detection with index-0 BOM and emoji-selector
  exemptions, `untrusted::scan_untrusted`, and `max_card_bytes`); direct PCRE2
  delegation to `brigade-guard` remains a crate-boundary residual to avoid
  adding dependencies to `brigade-memory/Cargo.toml`.
- Key owner UID verification in `handoff::origin` uses `/proc/self` on Linux
  and a cached `id -u` fallback on other Unix platforms (fail-closed if
  unavailable) to keep `origin.rs` free of `unsafe` blocks outside the
  Kani-allowlisted `fsio.rs`/`search_log.rs`.
- Vault read/proposal containment uses `O_NOFOLLOW` plus post-open
  `/proc/self/fd` verification against fixed canonicalized `root_dir` /
  `inbox_dir` handles (rather than `unsafe` `openat`/`fdopendir` FFI) to stay
  within the Kani `unsafe` allowlist (`fsio.rs`/`search_log.rs`).

## Not ported

- Hub-hosted memory mirror push/pull/sync (`memory hub *`), embeddings and hub-side hybrid indexing. (`memory search` in `[hub] mode = "read" | "sync"` with RRF fusion, replica fallback, refused-scope caching, and `--repair-citations` against pinned git revisions are ported.)
- Memory care external surfaces: `memory care install` / `uninstall` scheduler
  wrappers (owned by `commands/care.rs` lane), Python-only `tend`
  stages (`hub`, `lifecycle`, `retire`, `inbox`, `instructions`, which report
  explicit `"status": "skipped", "residual": true` in Rust), and automatic
  `missing-reviewed` git/mtime repair in `plan-fixes` (intentionally blocked
  fail-closed with `requires-current-evidence-review` in Rust; use `backfill`
  for git/mtime review-date derivation).
- The MCP server and the hook installers.
- `memory reflect run --hub` (and workspaces with `[hub] mode != "off"`) and
  `memory reflect rollback` remain `NotPorted` (exit 3) pending the Hub API
  transport slice.
- `handoff import-issues`, `handoff sync-issues`, `handoff draft --causal-parent`,
  and `handoff rescue` remain `NotPorted` (exit 3).

## Tests

```bash
cargo test --locked -p brigade-memory
```

`tests/parity.rs` checks ranking against the repository's retrieval fixtures
using results recorded from Python in `tests/fixtures/retrieval-expected.json`,
and checks prompt-injection heuristics against `tests/fixtures/injection-expected.json`.
Its `live_*` tests run the Python package beside the Rust crate on temporary
workspaces. They use `BRIGADE_PARITY_PYTHON`, or `.venv/bin/python` in the
repository, and pass with a notice when neither exists. To record the
fixtures again:

```bash
python engines/memory/tests/parity/python_reference.py retrieval . \
  | python -m json.tool --indent 1 --sort-keys --no-ensure-ascii \
  > engines/memory/tests/fixtures/retrieval-expected.json

python engines/memory/tests/parity/python_reference.py injection-fixtures . \
  | python -m json.tool --indent 1 --sort-keys --no-ensure-ascii \
  > engines/memory/tests/fixtures/injection-expected.json
```
