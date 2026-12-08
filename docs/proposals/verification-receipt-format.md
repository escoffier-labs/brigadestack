# Proposal: a small verification receipt format

Status: design proposal, 2026-12-08. Nothing here is implemented or a current
Brigade contract. Every field name below is a proposed design name. It is not an
output key of any Brigade command today, and adopting it needs a separate
decision (see section 7).

## 1. Purpose and non-goals

**Purpose.** Define a small JSON document that any agent tool can write after it
runs checks and that any merge gate can read without trusting the writer's
tooling. The document answers one question: which checks ran against which
tree, what did they return, and what does the writer not know.

**Non-goals.** The receipt is not:

- a transcript of the agent session, its prompts, or its reasoning;
- authorship attribution of lines or files (that is the job of formats such as
  Agent Trace, see section 4);
- a signed attestation by itself. A signature or an in-toto wrapper can be added
  around it, and the receipt stays useful and readable without either;
- a human approval, a policy decision, or a replacement for CI on the head
  commit;
- a complete event log. It describes one batch of checks, and anything the writer
  did not record is stated as unknown.

## 2. Minimal receipt

### 2.1 Where today's stored receipts stand

The reference point is the verify receipt contract in
[receipt-schemas.md](../receipt-schemas.md#brigadework_verify_receipt-schema_version-2)
(`brigade.work_verify_receipt`, `schema_version: 2`) and the code that writes it
in [`work_cmd/verification.py`](../../src/brigade/work_cmd/verification.py),
[`work_cmd/verify_receipt_details.py`](../../src/brigade/work_cmd/verify_receipt_details.py)
and [`agent_identity.py`](../../src/brigade/agent_identity.py).

Status words: **present** means a distinct field exists in both the docs and the
code path. **Partial** means the fact is recorded but narrower, derived,
optional, or only on some runs. **Absent** means no field carries it.
**Unknown** means the docs and code read for this proposal do not settle it.

| Needed fact | Today's field and code behavior | Status |
| --- | --- | --- |
| Exact command argv | `commands[].argv` is the resolved argv, written after the child runs (`verification.py` line 1598). A command rejected before execution has no `argv`. The path-normalized argv that was actually passed to the child (`_verify_execution_argv`) is not stored. | Partial |
| Rendered command string | `commands[].command` and `planned_commands`. For argv input it is `shlex.join(argv)`; for string input it is the original text. Display only. | Present, display-only |
| Inline environment | `commands[].env`, sorted `KEY=value` strings from leading assignments of a string command. Argv-form input yields an empty list. The inherited environment is not recorded except the `inherited_test_env` subset. | Partial |
| Exit code | `commands[].exit_code`. `null` for a timed-out or interrupted child. `2` for a rejected command, which is a synthesized code and not a child's exit status. | Present |
| Start and end time | Receipt `started_at` and `completed_at` (the latter optional). Per command `started_at`, `completed_at`, `duration_seconds`. Rejected commands have no `completed_at` or duration. The clock is the writing host's wall clock; no field records its source or skew. | Present, clock source unknown |
| Commit | `baseline_commit` is the `HEAD` commit when identity was captured, `null` when capture failed. There is no field naming the commit that the tested tree equals. | Partial |
| Tree fingerprint | `tree_fingerprint` is a Git tree object hash of a snapshot of the live workspace: a private index is built from `HEAD`, `add -A` is applied, and excluded evidence paths are reset to `HEAD` (`localio.tree_fingerprint_with_head`). Companions: `tree_fingerprint_head`, `changes_patch_sha256`, and the additive `tree_fingerprint_after` and `tree_stable`. All of the first four are `null` when capture is unavailable. | Present, snapshot kind only |
| Snapshot versus commit | The snapshot equals a commit's tree only when the workspace had no changes outside the excluded paths. The receipt expresses that only indirectly through the optional `git.dirty_files` count. | Unknown for any given receipt |
| Tool name and version | `brigade_install` (`version`, `source`, `source_commit`) names the build that wrote the receipt. It is optional and additive. The checked tool (a test runner, linter) has no name or version field; only `argv[0]` and, for pytest-shaped output, `test_outcomes` counts. Operating system and interpreter versions are not recorded. | Partial for the writer, absent for the checked tool |
| Model ID when known | `agent_identity.model` with `model_source` (`env`, `hook-session-start`, `hook-model-switch`, `hook-event`, or `unknown`). The value is kept only if it matches a closed set of family prefixes; otherwise it is `unknown`. It comes from `BRIGADE_CONTEXT_MODEL` or a Claude hook cache, so it is declared by the environment and not observed from a provider. Documented in the technical guide, not in the verify table of receipt-schemas.md. | Partial |
| Who or what ran it | `agent_identity.harness`, `harness_source`, `agent_type`; `harness_session` (`harness` is `claude` only); `producer_run_id`; `producer_work_session_id` and `producer_attempt_id` (code only, not in the schema table); `target` (an absolute local path). No human principal, host, or CI job identity. | Partial |
| Producer versus executor | The fields above describe the agent session that requested the check. No field separates it from the process that ran the argv; `brigade_install` is the nearest executor fact. | Absent |
| Log digests | `digests.logs` maps run-directory-relative log names to SHA-256, built at finalize from `stdout_log_path` and `stderr_log_path` plus the graph sidecar. A log that cannot be read at that moment is skipped silently, and a reused receipt (`reused_from`) gets none. Nothing records whether a log was captured, so absence from the map is ambiguous. | Partial |
| Log bodies | Stored at absolute local `*_log_path` values. The [evidence package](../evidence-package.md) copies `receipt.json`, `changes.patch`, attestation files and `summary.md`, and never command logs. Inline `stdout_summary` and `stderr_summary` are summaries, not logs. | Absent from any exported package |
| Receipt digest | `digests.receipt_sha256`, SHA-256 of compact sorted-key JSON with only the top-level `digests` member omitted ([attestation-receipt-digests.md](../attestation-receipt-digests.md)). Present only when finalize succeeded. Legacy receipts may lack it. | Present, conditional |
| Signature | Optional `digests.signature` and `digests.key_id` from a local key. Other signing paths were not read for this proposal. | Unknown |
| Check identity | `check_id`, `check_role`, `obligation_id` exist only for manifest-selected runs. | Partial |

### 2.2 Proposed minimal receipt (design)

One document per batch of checks. Required members are the ones a gate needs to
decide; everything else is optional. The member names reuse today's names where
a mapping exists, so a projection (section 6) stays mechanical.

| Member | Required | Meaning |
| --- | --- | --- |
| `format` | yes | Identifier and integer version of this format. Name is open (section 7, question 1). |
| `subject` | yes | What was checked. `vcs` (`git`), `tree` (40-hex tree object), `tree_kind` (`snapshot` or `commit`), and optional `commit`, `base_commit`, `patch_sha256`. `tree_kind: commit` means `tree` is the tree of `commit`; `snapshot` means it is not claimed to be. |
| `producer` | yes | The party that requested and reported the checks. `tool` (`name`, `version`), optional `session_id`, optional `model` (`id`, `attribution`). |
| `executor` | no | The party that ran the argv, when it differs from the producer. `tool` (`name`, `version`). When absent the reader assumes nothing about it. |
| `checks[]` | yes | One entry per command, in run order. `argv` (array of strings, required), `display` (string, optional, never used for matching), `exit_code` (integer or `null`), `status`, `started_at`, `ended_at`, `stdout` and `stderr` (each `{sha256, bytes, captured}`), optional `tool` (`name`, `version`) of the checked program. |
| `started_at`, `ended_at` | yes | Whole-batch window, UTC, RFC 3339. |
| `previous` | no | SHA-256 of an earlier receipt this one follows (retry chain). |
| `digests` | no | Optional member omitted from the receipt digest, same rule as today. |

Value rules:

- **Absent versus `null`.** An omitted member means the writer did not record it.
  An explicit `null` means the writer tried and could not determine it. This is
  the same convention as the verify v2 identity tuple in
  [receipt-schemas.md](../receipt-schemas.md#evolution-rules-all-families).
- **`argv` versus `display`.** `argv` is the array the writer passed to the
  process. `display` is for people. A check with only `display` has `argv`
  omitted, and a gate cannot match it.
- **`captured`.** `true` means the writer hashed the bytes it kept, `false` means
  the stream was not retained and `sha256` is omitted. A digest without the log
  body is a claim a reader cannot check until the body arrives.
- **`model.attribution`.** Reuse the closed set from the
  [provenance envelope](provenance-envelope.md): `observed`, `declared`,
  `inferred`. A model ID read from an environment variable is `declared`.
- **Digest scope.** The receipt digest is SHA-256 of compact sorted-key JSON with
  the top-level `digests` member omitted, matching
  [attestation-receipt-digests.md](../attestation-receipt-digests.md). Log
  digests sit inside `checks[]`, so the receipt digest covers them.

Sample, with synthetic values. This is a proposal, and no Brigade command emits
it today.

```json
{
  "format": "example-verification-receipt/1",
  "subject": {
    "vcs": "git",
    "tree": "1111111111111111111111111111111111111111",
    "tree_kind": "snapshot",
    "base_commit": "2222222222222222222222222222222222222222",
    "patch_sha256": "3333333333333333333333333333333333333333333333333333333333333333"
  },
  "producer": {
    "tool": {"name": "example-agent", "version": "1.0.0"},
    "session_id": "session-0001",
    "model": {"id": "example-model-1", "attribution": "declared"}
  },
  "executor": {"tool": {"name": "example-runner", "version": "0.1.0"}},
  "started_at": "2026-01-01T00:00:00Z",
  "ended_at": "2026-01-01T00:00:09Z",
  "checks": [
    {
      "argv": ["example-test", "--quiet", "tests/test_example.py"],
      "exit_code": 0,
      "status": "completed",
      "started_at": "2026-01-01T00:00:01Z",
      "ended_at": "2026-01-01T00:00:08Z",
      "stdout": {"captured": true, "bytes": 120, "sha256": "4444444444444444444444444444444444444444444444444444444444444444"},
      "stderr": {"captured": false}
    }
  ]
}
```

### 2.3 How an independent reader interprets it

A receipt is a set of claims by its writer. A reader separates what it can
check from what it can only carry forward.

| Claim | Reader can verify | Reader cannot verify |
| --- | --- | --- |
| Receipt is intact | Recompute the digest and compare it to the one the gate holds out of band. | That the writer was honest. |
| Subject | Compute the tree of the candidate checkout and compare to `subject.tree`. With `tree_kind: commit`, also confirm `commit^{tree}` equals `tree`. | That nothing outside the tree influenced the run. |
| Patch | Hash a supplied patch and compare to `patch_sha256`. | That the patch is the whole change when none is supplied. |
| Argv and exit code | Match `argv` exactly against the required check. Compare exit codes. | That the process ran, or that it exited with that code, without a rerun (section 3). |
| Logs | When bodies are supplied, hash them and compare. | Anything about a log with `captured: false` or no body. |
| Times | Check ordering and plausibility. | Clock accuracy or source. |
| Model and producer identity | Read as declared text. | That the named model produced anything. |

Rules for missing data: an omitted or `null` member is `unknown`, never a
default, never `0`, never success. A check with `exit_code: null` is not a pass.
A receipt with `tree_kind: snapshot` may satisfy a gate only by tree equality,
and the reader must not derive a commit from `base_commit`.

## 3. Optional reviewer verdict

A reviewer verdict is a second, separate document. It never edits the producer's
receipt. It records an independent rerun in a clean checkout and compares what
the producer claimed with what the reviewer observed.

| Member | Meaning |
| --- | --- |
| `format` | Identifier and version, same naming question as section 2. |
| `reviewed` | `{sha256}` of the producer receipt (the receipt digest from section 2). |
| `previous` | `{sha256}` of the earlier verdict or receipt this one follows, so a chain of attempts is visible. Omitted for the first. |
| `reviewer` | `{tool: {name, version}, session_id?, model?}`, independent of the producer's tool and session. |
| `checkout` | `{vcs, commit, tree, clean}`. `clean: true` means no uncommitted changes, so `tree` is the tree of `commit`. |
| `observed[]` | The reviewer's own check records, same shape as `checks[]`. |
| `comparison[]` | One row per claimed check: `claimed_index`, `observed_index` or `null`, and `result`. |
| `verdict` | `reproduced`, `not_reproduced`, `partial`, or `inconclusive`. |

`comparison[].result` is one of `match` (same `argv`, same exit code), `differs`
(same `argv`, different exit code), `not_run` (claimed, not observed),
`not_comparable` (claimed with `display` only, or `argv` differs), and `extra`
(observed but not claimed). A verdict of `reproduced` requires every claimed
check to be `match` and the checkout tree to equal `subject.tree`. Any `unknown`
claim makes the verdict at most `partial`. The reviewer states what it could not
run and why instead of omitting the row.

The verdict is a claim by the reviewer under the same reading rules as section
2.3. A verdict from the same session and tool as the producer is recorded
accurately and a policy can decline to count it.

## 4. Source readings

Retrieval date for every page in this section: **2026-12-08**. Public pages were
fetched through PageForge first. Its `ingest_url` returned `fetch failed` for the
GitHub URLs and hung on the raw GitHub URL until the shell timeout. The fallback
was a plain HTTPS `GET` of the original page or its raw source, saved locally and
read in full. No page was read through a search snippet or a summary.

### 4.1 in-toto Statement v1

Read: `spec/v1/statement.md` in the in-toto attestation repository
(`https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md`, read as
raw source from the `main` branch).

- Fields: `_type` (required, always `https://in-toto.io/Statement/v1`),
  `subject` (required array of ResourceDescriptor, each element must set
  `digest`; subjects are assumed immutable), `predicateType` (required type
  URI), `predicate` (optional object).
- `name` is optional and its meaning is left to producer and consumer. Subjects
  are matched purely by digest.
- Mapping limit: the Statement binds a predicate to a digest and says nothing
  about checks. Everything about argv, exit codes, times and identities lives in
  the predicate.

### 4.2 in-toto Test Result predicate

Read: `spec/predicates/test-result.md`
(`https://github.com/in-toto/attestation/blob/main/spec/predicates/test-result.md`).

- Type URI `https://in-toto.io/attestation/test-result/v0.1`, version 0.1.0.
- Predicate fields: `result` (required, `PASSED`, `WARNED` or `FAILED`),
  `configuration` (required list of ResourceDescriptor), `url` (optional),
  `passedTests`, `warnedTests`, `failedTests` (optional lists of test names,
  whose meaning producer and consumer agree separately).
- The page states that each attestation corresponds to one invocation of a test
  suite, and its example subject uses a `gitCommit` digest.
- Mapping limit: no field for argv, exit code, start or end time, tool or model
  identity, executor, or log digests. A receipt in this proposal would ride
  inside the predicate by reference, in `configuration`, as Brigade's existing
  Test Result export already does with the receipt digest
  ([receipt-schemas.md](../receipt-schemas.md#statement-shape)). The `gitTree`
  digest key that export uses is taken from that Brigade document, because the
  pages read this run show only `gitCommit` and `gitBlob`. Not verified: any
  registry of digest key names.

### 4.3 Agent Trace RFC

Read: `https://agent-trace.dev/`, which presents itself as version 0.1.0,
status RFC, dated January 2026, released under CC BY 4.0. The linked repository
`https://github.com/cursor/agent-trace` returned 404 on 2026-12-08, so the
reference implementation and the issue tracker are **not verified**.

- Trace record, required: `version`, `id` (UUID), `timestamp` (RFC 3339),
  `files`. Optional: `vcs` (`type` of `git`, `jj`, `hg` or `svn`, and
  `revision`), `tool` (`name`, `version`), `metadata`.
- `files[].path`, `files[].conversations[]` with `url`, `contributor`
  (`type` of `human`, `ai`, `mixed`, `unknown`, and `model_id`, max 250
  characters, `provider/model-name` per models.dev), `ranges[]` (`start_line`,
  `end_line`, `content_hash`, optional `contributor`), and `related[]`.
- MIME type `application/vnd.agent-trace.record+json`. The page's schema gives
  `version` the pattern `^[0-9]+\.[0-9]+$` while its examples use `0.1.0`.
- Mapping: `tool.name` and `tool.version` match `producer.tool`. `vcs.revision`
  for git is a commit SHA, so it joins to a receipt only when the receipt has a
  `commit`. `model_id` uses a `provider/model-name` form that Brigade's closed
  model set does not use (section 7, question 4).
- Mapping limit: it attributes line ranges to contributors. It has no check
  records, exit codes, or per-check times, and its `timestamp` is one record
  time.

### 4.4 OpenTelemetry GenAI attribute names

Read, from the `open-telemetry/semantic-conventions-genai` repository, `main`
branch, raw source: `docs/registry/attributes/gen-ai.md` (last commit touching
it, 2026-12-04), `docs/gen-ai/gen-ai-agent-spans.md` and
`docs/gen-ai/execute-tool.md`. All three mark the conventions **Development**,
not stable.

- Attribute spellings read in the registry: `gen_ai.operation.name`,
  `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.response.model`,
  `gen_ai.agent.id`, `gen_ai.agent.name`, `gen_ai.agent.version`,
  `gen_ai.agent.description`, `gen_ai.conversation.id`, `gen_ai.tool.name`,
  `gen_ai.tool.type`, `gen_ai.tool.call.id`, `gen_ai.tool.call.arguments`,
  `gen_ai.tool.call.result`, `gen_ai.usage.input_tokens`,
  `gen_ai.usage.output_tokens`.
- The execute-tool span: `gen_ai.operation.name` should be `execute_tool`; the
  span name should be `{gen_ai.operation.name} {gen_ai.tool.name}`;
  `gen_ai.tool.name` is Required; `gen_ai.tool.call.id` is Conditionally
  Required; `error.type` (a stable attribute from the general registry) is
  Conditionally Required when the call failed.
- Mapping: `producer.model.id` corresponds to `gen_ai.request.model` (what was
  asked for) and, when known, `gen_ai.response.model` (what answered); a receipt
  with one model field cannot say which. `producer.session_id` corresponds to
  `gen_ai.conversation.id`. `producer.tool` has no direct counterpart in the
  `gen_ai.agent.*` set read, which names an agent, not a client tool build.
- Mapping limit: none of the attributes read carries an exit code, a process
  argv, a file or log digest, or a git tree. `gen_ai.tool.call.arguments` is
  typed `any`; its requirement level and content-capture guidance were not read
  and are **not verified**. The general `process.*` attributes were not read:
  **not verified**. OTel records live telemetry, and a receipt is a file written
  after the fact, so this proposal defines no trace or span fields.

### 4.5 AAIF Observability and Traceability working group

Repository: `https://github.com/aaif/wg-observability-and-traceability`.
Read in full, from `working-documents/`: `PRIOR-WORK.md`, `USE-CASES.md` and
`AGENT-BEHAVIOR-TRACE-MODEL-EXECUTION-PLAN.md`. The latest commit touching that
directory was dated 2026-11-25.

**These are working documents, not standards.** Each calls itself a living group
document (`PRIOR-WORK.md` and `USE-CASES.md` "last reviewed 2026-08-13", the
plan "last reviewed 2026-09-01"). `PRIOR-WORK.md` is a survey of existing efforts, with the
group's own assessments, and `USE-CASES.md` is a catalog whose priority matrix is
still blank. The plan says that recording it "does not make those semantics an
adopted standard" and that detailed relationship semantics are still to be
resolved. Nothing here can be conformed to yet. The comparisons below are about
vocabulary and shared concerns only.

| Working-document statement | This receipt | Overlap or difference |
| --- | --- | --- |
| Plan, Evidence: "missing observations mean unknown, not zero or success"; observed approval is not proof of enforcement; a service-side receipt is not cryptographic attestation. | Section 2.3 treats omitted and `null` as unknown, and section 1 disclaims attestation and approval. | Same rule. The receipt applies it to one batch of checks. |
| `USE-CASES.md` cross-cutting "Source and trust": telemetry should say who produced it and where it was observed, separating agent self-report from framework, gateway, sandbox or OS evidence. | `producer`, `executor`, reviewer, and `attribution` (`observed`, `declared`, `inferred`). | Partial overlap. The receipt has three attribution levels and two parties. The group asks for a richer observation-point taxonomy. |
| Cross-cutting "Schema evolution": identify schema, instrumentation, agent, model, tool and configuration versions. | `format` version, `producer.tool`, `executor.tool`, `checks[].tool`. | Overlap in intent. The receipt carries no configuration version. |
| Cross-cutting "Completeness and sampling" and E3/E4 audit trails: declare gaps, signed or chain-linked records. | Explicit unknowns, `previous` link, receipt digest. | The receipt claims no completeness and is not a log. `previous` links attempts only. |
| C1/C2: code attribution is Agent Trace's area; the group lists a missing bridge between attribution and behavior. | `subject.commit` is a possible join key to Agent Trace `vcs.revision`. | Different question. Attribution says who wrote lines, the receipt says what was checked. The join works only when a `commit` is recorded. |
| A3: reproducing behavior; the group notes exact reproduction may be impossible. | The reviewer rerun in section 3. | Different scope. The rerun reproduces checks on a tree, not a session. |
| Plan Task 7: two independently implemented readers should produce the same answers from the same records, including when records are missing, duplicated, delayed or conflicting. | Sections 2.3 and 5 are written so two gates can agree. | Direct parallel. Duplicate and conflicting receipts are not specified here (section 7, question 7). |
| Plan: sessions, turns, calls, retries, approvals, effects, traced through OpenTelemetry. | None of these. | Out of scope. The receipt has no trace or span identity. Whether to reserve an optional correlation reference is an open question. |

Not verified: the working group's OCSF, AOS and ATIF entries (read only as
survey text, not from their own specifications), the plan's linked issues, and
the group's trace-model proposal documents, which are Google Docs.

### 4.6 Repository documents reused

- [attestation-receipt-digests.md](../attestation-receipt-digests.md): the digest
  scope rule (compact sorted-key JSON, top-level `digests` omitted), and the
  statement that a signature asserts a key, not a person.
- [evidence-package.md](../evidence-package.md): the file set that travels
  (`receipt.json`, `changes.patch`, attestation files, `summary.md`), that logs
  never travel, and that the package checks integrity only.
- [provenance-envelope.md](provenance-envelope.md): the `attribution` set and the
  rule that a hash proves integrity of bytes, not truth.
- [2026-09-02 governance research](../research/2026-09-02-ai-governance-standards-for-brigade.md):
  the reviewer findings that the Test Result predicate has no per-command exit
  code field, that a signature should be detached from the receipt it covers, and
  that a subject should name a tree. The first point was re-read against the
  predicate page above.

## 5. Gate steps

A merge gate that reads a receipt performs these steps. Each step ends in
`pass`, `fail`, or `unknown`, and the gate passes only if every required step
passes.

1. **Load.** Obtain the receipt and, if present, the reviewer verdict. Refuse a
   `format` or version the gate does not know.
2. **Digest.** Recompute the receipt digest. If the gate holds an expected
   digest, compare it. A mismatch is `fail`.
3. **Subject.** Check out the candidate head, compute its tree, and compare to
   `subject.tree`. Not equal is `fail`. If `tree_kind` is `commit`, also check
   `commit^{tree}`.
4. **Required checks.** Read the list of required `argv` arrays from the gate's
   own policy, not from the receipt. For each, find a `checks[]` entry with an
   identical `argv` array and `exit_code` of `0`. No such entry is `fail`. An
   entry with `exit_code: null`, or with `display` only, is `unknown`.
5. **Logs.** If log bodies are supplied, hash each and compare to `sha256`. A
   difference is `fail`. If bodies are not supplied, record `digest-only` and
   continue.
6. **Patch.** If a patch is supplied, hash it and compare to `patch_sha256`.
7. **Verdict.** If policy requires a reviewer verdict, require `reviewed` to
   equal the receipt digest, `verdict: reproduced`, and a checkout tree equal to
   the subject tree. A same-session reviewer is `unknown` when policy requires
   independence.
8. **Decide.** Report `pass`, `fail`, or `insufficient`. `insufficient` blocks
   exactly as `fail` does and names the unknown members.

## 6. Mapping today's stored receipts

A projection reads a stored `receipt.json` and builds the proposed document in
memory or beside it. It never rewrites the stored file, which keeps its own
digest valid. The projection records `source_receipt_sha256` from
`digests.receipt_sha256` when present, and flags a recomputed mismatch.

| Proposed member | Source in a verify v2 receipt | Rule |
| --- | --- | --- |
| `subject.tree` | `tree_fingerprint` | Copy. If `null`, the projection fails closed. |
| `subject.tree_kind` | none | Always `snapshot`. Never `commit`. |
| `subject.base_commit` | `baseline_commit` | Copy. |
| `subject.commit` | none | Omit. Never derive it from `baseline_commit`. |
| `subject.patch_sha256` | `changes_patch_sha256` | Copy, `null` preserved. |
| `producer.tool` | none | Omit. |
| `producer.session_id` | `harness_session.fingerprint`, else `producer_run_id` | Copy the first present value and keep which field it came from. |
| `producer.model.id` | `agent_identity.model` | Copy unless `unknown`, and omit it when `unknown`. Set `attribution` to `declared` when `model_source` is `env`. Leave `attribution` unset for hook-sourced values until a rule is agreed, and never infer `observed`. |
| `executor.tool` | `brigade_install.version` | Name is the Brigade runner, version from the field. Omit when the field is absent. |
| `checks[].argv` | `commands[].argv` | Copy. A rejected command has none and is projected with `display` only. |
| `checks[].display` | `commands[].command` | Copy. |
| `checks[].exit_code` | `commands[].exit_code` | Copy. A rejected command keeps `2` with `status: rejected`. |
| `checks[].started_at`, `ended_at` | `commands[].started_at`, `completed_at` | Copy. |
| `checks[].stdout.sha256` | `digests.logs["command-<n>-stdout.log"]` | Copy when present and mark `captured: true`. When absent, omit `captured` because the receipt cannot say whether the log was retained. |
| `started_at`, `ended_at` | `started_at`, `completed_at` | Copy. |
| `previous` | none | Omit. `reused_from` is preserved as an extra note and is not a digest link. |

Receipts without `schema_version` (pre-#506) are projected with every
unrecorded member omitted. Reused receipts keep `reused_from` and have no log
digests of their own. A receipt from an evidence package has log digests but no
log bodies, so the gate records `digest-only`. No member is filled in to make a
projection look complete.

## 7. Open questions for Solomon

1. **Format name and home.** What is the identifier, and is this a new document
   family, or a version 3 superset of `brigade.work_verify_receipt` that other
   tools also write? A separate family keeps non-Brigade writers independent
   of Brigade's schema. A version 3 keeps one reader.
2. **In-toto wrapping.** Should the first export be this standalone JSON, with
   the in-toto Test Result wrapper added later by reference (as Brigade does
   today), or should the receipt be defined as a predicate type from the start?
   Section 4.2 shows the Test Result predicate cannot carry argv or exit codes.
3. **Subject rule.** Is tree equality enough for a gate to accept a snapshot
   receipt, with commit as optional? The design assumes yes.
4. **Model ID spelling.** Keep Brigade's closed family-prefix form, adopt Agent
   Trace's `provider/model-name`, or carry a free string with `attribution` and
   map outward? The design assumes the free string.
5. **Log bodies.** Must a gate require log bodies, or accept `digest-only`? Today
   no exported package carries logs. Requiring them changes the package contents.
6. **Reviewer independence.** What counts as independent: a different session, a
   different tool, a different model family, or a different principal? The design
   leaves it to gate policy.
7. **Duplicates and conflicts.** When two receipts cover the same tree with
   different results, should the format say which wins, or is that always gate
   policy? The AAIF plan lists conflicting records as a case readers must
   handle.
8. **Correlation reference.** Reserve an optional member that points to an
   OpenTelemetry trace or an Agent Trace record, or leave it out until the
   working group's contract settles?
9. **Sharing with the working group.** Do you want this proposal, once settled,
   offered to the AAIF group as an input? That is outward publication and needs
   your decision first.
