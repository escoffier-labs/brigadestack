# Proposal: score models and routes from verified outcomes

Status: proposal, not adopted. Nothing here is built.

## 1. Summary

BrigadeStack scores skills and cards from verified receipts. This proposal asks whether the same records could also score what did the work: the model, the harness, and the route a change took (builder, reviewer, machine). The measures would be things like passing required CI on the first try, needing fix rounds, or being blocked at review. A later step could combine those scores with live quota and machine load to suggest where the next piece of work should go. Section 2 to 4 say what the records support today. Most of the measures cannot be computed from them yet. This document decides nothing, and any new command, flag or output field is a maintainer decision.

Companion proposals, in review in separate pull requests: `docs/proposals/verification-receipt-format.md`, `docs/proposals/independent-rerun.md` and `docs/proposals/held-out-checks.md`. This proposal does not depend on their content.

## 2. What exists today

Everything in this section is described by the docs and code on `main`.

**The subject of a score is an artifact, not a worker.** The outcome ledger records one row per signal for one artifact, either a card or a skill. A row carries the artifact id and kind, a task id, a source, a signal value of +1, 0 or -1, a path to the evidence receipt, a timestamp and chain digests ([receipt schemas](../receipt-schemas.md), outcome ledger row). The row type is `OutcomeRecord` in `src/brigade/outcome.py`.

**A signal comes from a real exit code.** `brigade outcome capture` reads a verify receipt, a run receipt and worker results, and classifies the result ([outcome scoring](../outcome-scoring.md#verdict-rules)). Infrastructure faults score 0, real failures score -1, successful runs score +1. A run whose seats all exited cleanly but changed no files is scored -1 as a suspected no-op.

**Scorecards use a narrower set of receipts.** `src/brigade/scorecard.py` builds a scorecard per subject, made of a kind, an id and a content fingerprint. A receipt is eligible only when a git-tracked manifest under `verify/manifests/` authored its subject binding. Ad-hoc `--command` runs are audit-only ([outcome scoring](../outcome-scoring.md#which-receipts-are-scoreable)). The scorecard dimensions are effectiveness (helped, hurt, a Wilson lower bound, trial counts split into local and attested), verifier cost, retry stability and evidence integrity.

**Attribution is mostly caller-side.** Each row records an `attribution_source`. A typed artifact id is `caller_typed`. An id read from the harness hook session state is `session_observed`. Both are forgeable by the agent being scored, so `session_observed` rows can only lower a rank, and neither can promote a skill ([outcome scoring](../outcome-scoring.md#attribution-sources)).

**A committed ledger uses CI results.** `outcome-ledger/skills.json` holds one trial per in-scope commit on `main`. A trial is `helped` or `hurt` from the verdict of a CI job named for the manifest. A pull request that touches the ledger must pass a required recompute check that rebuilds it from trusted inputs ([outcome scoring](../outcome-scoring.md#outcome-ledger)). The docs name one subject, a bundled skill.

**Ranking is observational.** `brigade outcome rank` orders artifacts by a Wilson lower bound. A weekly care entry runs rank and a dry-run reconcile. Promotion and rollback decisions come from the scorecard and the ledger rules, not from the context fields described next ([outcome scoring](../outcome-scoring.md#the-default-loop)).

**The epics.** Issue [#2589](https://github.com/escoffier-labs/brigadestack/issues/2589) (closed) automated skill scoring from verified receipts. Issue [#2835](https://github.com/escoffier-labs/brigadestack/issues/2835) (open) makes required CI on the exact head commit the evidence that a suite passed, because an agent cannot write that result for itself. It also lists closeout reporting local checks and CI as two separate facts.

## 3. What a record says today about who did the work

This section lists fields by record. A field named here appears in [receipt schemas](../receipt-schemas.md) or in the source. Anything else is marked "not recorded today".

### Outcome ledger row

| Question | What the row holds |
| --- | --- |
| Which harness | `context.harness`, with `context.harness_source` saying how it was found. Best effort. It comes from environment signals or from an operator override named in `docs/design/context-blind-spot.md`. |
| Which model | `context.model`, `context.model_family` and `context.model_source`. On the `brigade run` path the model comes from the run receipt's agent. Otherwise it comes from an operator override, and if neither exists it is `unknown`. The design page says the model that executed a plain verify capture is not observable. |
| A coarse capability bucket | `capability_fingerprint`, a hash of harness, model family, interpreter version and platform. It is used for retrieval views in `outcome rank` and `outcome explain`. It does not change a decision ([context design](../design/context-blind-spot.md)). |
| Which route | `route` and `route_fingerprint`. This is the shape of the plan a `brigade run` followed, made of path, size and signals. It is **not** a builder, reviewer or machine route. The word collides with the meaning in this proposal, so read the field name carefully ([route cohort design](../design/route-outcome-cohort.md)). |
| Which seat | Not recorded today on the row. |
| Which machine | Not recorded today. |
| Who reviewed | Not recorded today. |

### Verify receipt

The receipt records the commands, exit codes, a Git baseline and tree fingerprints. It has an optional `harness_session` with a harness name and a session fingerprint, an optional `producer_run_id` when the verify ran under a Brigade run, and a `git` object with head, branch and dirty files. A model is not recorded today. A seat is not recorded today. A machine is not recorded today.

### Run receipts

`run.json` records the orchestrator seat, an optional direct-worker seat, roster resolution metadata, the plan route, and failure details. Roster agent rows hold `cli` and `model` per seat. Worker results hold the seat name, `requested_model`, `effective_model`, an optional reasoning tier, duration and a failure object. They also allow an optional `cloud_environment` object and a `metadata_provenance` object with allowlisted model and adapter-version observations. This is the richest source of who did the work, but only for work that went through `brigade run`.

### Agent-change evidence

The agent-change predicate has a `participants` list with `seat`, `harness`, `modelDeclared`, `source` and `providerObserved`, plus the run's orchestrator and worker seats. Its `signerIndependence` value is always `shared-workspace-key` in the current slice, so the signer is not independent of the workspace.

### Review records

A code-review producer is configured with an id and a command. Imported findings keep the reviewer id, severity, category, confidence and a resolution state ([code review](../code-review.md)). A reviewer's model is not recorded today. A review verdict of approve or block is not recorded today. Review state on a pull request is not read by the records in this section.

### CI and push records

`brigade work verify ci` saves the newest non-canceled `ci-gate` run for the exact head commit, one file per commit ([verify ci](../verify-ci.md)). Earlier attempts on the same commit are not kept. The push gate log keeps one row per push update with the ref, tip, tree, result, a would-block flag, duration, Brigade version and a local worktree path ([receipt schemas](../receipt-schemas.md) and `src/brigade/work_cmd/push_gate_hook.py`). The log stays in the local Git directory and drops its oldest lines at a size limit. The worktree path is not a machine identity.

### Machine and quota records

Fleet placement is separate from outcomes. `brigade fleet place` asks the Hub which machine should run a new child agent. It reads node-reported telemetry and inventory and says it is advice, never admission ([fleet T3 observer](../fleet-t3-observer.md#placement)). Its answer picks a machine. It does not pick a model. Nothing in the docs read here links a placement answer to the outcome row of the work that followed. Quota enters the Hub's routing evaluator, and a command to ingest quota exists in the [command inventory](../command-inventory.md). This proposal did not map the quota data in detail.

## 4. Candidate measures

Each measure is a definition only. No value is reported here.

**First-try pass on required CI.** Of the changes a worker produced, the share whose first head commit passed the required `ci-gate` check without another push. Needs: the earliest completed CI result for the first head of each change, the link from that head to the worker that produced it, and the worker identity. Computable today: **no**. The CI record keeps only the newest non-canceled run per commit, so the first attempt on a head is lost, and a later head is a different file. No record ties a head to a model or seat outside `brigade run`.

**Fix rounds per merged change.** The number of additional heads pushed to one pull request before merge, counting only rounds triggered by a failed check or a review request. Needs: the ordered heads of each pull request, the reason for each new head, and the merge result. Computable today: **no**. The records have no pull request identity, no ordered heads and no reason for a push. Verify receipts carry a Git head and branch, which could approximate rounds, but a branch can be rebased and reused.

**Review verdicts by reviewer model.** For each reviewer, how often a review ended as approve, change requested or blocked. Needs: the verdict, the reviewer's model and harness, and the head it applied to. Computable today: **no**. The review producer records findings and a reviewer id. It records no verdict and no model.

**Time from first push to merge.** Elapsed time between the first push of a change and its merge. Needs: both timestamps and the identity of the change. Computable today: **no**. Push gate rows carry a time and a tip, but they are local to one Git directory and capped. A merge time is not recorded.

**Would-block rate at the push gate.** The share of pushes where the gate would have refused because a required verify receipt was missing or rejected. Computable today: **partly**. The push gate log has a would-block flag and a result per push update. It cannot be split by model, seat or machine, because none of those is in the row, and it measures receipt presence, not code quality.

**Reverted changes.** The share of merged changes later undone. Needs: a link from a revert commit to the original change, and from the original change to its worker. Computable today: **no**. No record in the docs read for this proposal marks a revert.

**Signal per worker from existing rows.** As a baseline, the existing outcome rows could be grouped by `context.model_family` or `capability_fingerprint`. Computable today: **partly**. The data exists, but the subject is still a skill or card, the model field is often `unknown`, and the grouping is coarse on purpose. A group such as this describes how a skill fared under a model family. It is not a score for the worker.

## 5. Why scores can mislead

**Small samples.** A model or route with few trials gets a noisy number. The repo already uses a Wilson lower bound and shrinks thin capability cohorts toward the pooled rate for display ([context design](../design/context-blind-spot.md)). Any worker score would need the same care, and the model-rating guide says to treat small gaps as noise until runs repeat ([model ratings](../model-ratings.md)).

**Tasks differ in difficulty.** A seat that is sent small, well-specified changes will look better than one sent a hard migration. A score per worker confounds the worker with the task mix. The existing route fields (path and size) are a first stratifier. A comparison would need to hold task kind and size fixed.

**A model that gets the easy tasks.** If routing already sends easy work to one seat because a score said so, the score feeds itself. A suggestion that uses scores changes the data that later scores are built from. Some share of work would need to be routed without regard to score for the numbers to stay meaningful.

**Reviewers differ in strictness.** A reviewer that blocks more is not necessarily a better reviewer, and a model reviewed by a strict reviewer looks worse than the same model reviewed by a lenient one. Review verdicts only make sense per reviewer and per pair.

**Ceiling effects.** The model-rating guide notes that when every seat passes a battery, the table ranks speed and the tail of the hardest task instead of ability, and that adapter gaps are not model gaps ([model ratings](../model-ratings.md#pitfalls-that-will-skew-your-table)). The model-trial taxonomy separates real results from measurement faults and says consumers must not read an environmental state as seat performance ([taxonomy](../model-trial-taxonomy.md)). Outcome capture already scores infrastructure faults as neutral.

**An agent scoring its own work.** The repo's current answer for skills is layered:

- Attribution typed by the caller or read from session state is forgeable, so it may veto or raise a flag and never authorizes a change ([outcome scoring](../outcome-scoring.md#attribution-sources)).
- Scoreable evidence needs a verifier-authored subject binding from a tracked manifest, not an artifact id the caller names ([outcome scoring](../outcome-scoring.md#which-receipts-are-scoreable)).
- The committed ledger takes its verdicts from CI jobs and rebuilds the file in a required check that a hand edit cannot match ([outcome scoring](../outcome-scoring.md#outcome-ledger)).
- Issue #2835 applies the same principle to suite evidence: required CI on the exact head commit is a result the agent cannot write for itself.

By the same rule, a worker score would need to come from evidence the scored worker cannot author, such as the required CI result on a head commit and a review recorded by a party other than the author. Fields like `context.model` are best effort and carry a source tag. They could be used to group results, but a model name that the worker or its wrapper declared is a label, not proof. The agent-change evidence says its signer is not independent of the workspace in the current slice, so it does not close this gap.

## 6. From scores to routing

A routing suggestion would be an input to a person or a conductor, never an admission control. The existing placement answer already works that way. It reserves nothing and expires within minutes ([fleet T3 observer](../fleet-t3-observer.md#placement)).

A suggestion could combine three kinds of input:

1. A score for each candidate worker and task kind, shown with its sample size and how stale it is.
2. Live quota for each candidate, so a strong but nearly exhausted lane is not suggested.
3. Machine load and eligibility from the existing placement evaluator.

Rules the suggestion would need to follow:

- A thin or stale score counts as "no information", not as a low score.
- A hard constraint (policy, quota exhausted, machine not eligible) removes a candidate before any score is read.
- The output states its inputs and its reasons so the operator can see why, and it can be ignored.
- Some work would be routed without a score so that the data stays comparable.

```mermaid
flowchart TD
    A[Verify receipts and CI result on head commit] --> D[Per-worker measures]
    B[Run receipts: seat, model, route] --> D
    C[Review records and merge history] --> D
    D --> E[Scores with sample size and age]
    E --> F{Enough evidence?}
    F -- no --> G[No score shown, route as today]
    F -- yes --> H[Combine with live quota and machine load]
    Q[Quota data] --> H
    L[Placement telemetry and eligibility] --> H
    H --> I[Routing suggestion with reasons]
    I --> J{Person or conductor decides}
    J -- accept --> K[Work dispatched]
    J -- overrule --> K
    K --> A
```

The last arrow shows the feedback loop from section 5. Work routed by a suggestion becomes new evidence, which is why some unscored routing is needed.

## 7. Options for the maintainer

This list does not choose. Any new command, flag, output field or record is a maintainer decision. These options describe behavior in words and name none.

**Option A: record more, report nothing.** Add the missing facts to existing records (for example which seat and model produced a head, and the identity of the pull request) and compute nothing from them yet.
- For: it is the smallest step and every later option needs it. It can be judged on data quality alone.
- Against: it adds fields to receipt families with their own compatibility rules, and it delivers no visible value until a reader is added.

**Option B: report only.** Add a read-only report that groups existing outcome evidence by worker and shows each measure that can be computed, with sample sizes.
- For: it makes the data visible without changing any decision. It fits how the weekly ratchet report works today.
- Against: most measures in section 4 cannot be computed yet, so the first report would be thin. A visible ranking invites people to treat it as a leaderboard.

**Option C: report plus a suggestion.** On top of B, print a suggested destination for the next piece of work, combined with quota and load, as advice an operator or conductor can overrule.
- For: it closes the loop the proposal started with.
- Against: it carries the feedback risk in section 5. It relies on quota and load data whose reliability this proposal did not assess. A suggestion that looks authoritative may be followed without thought.

**Option D: do nothing now.** Keep routing as it is and revisit after the companion proposals land.
- For: it avoids building on receipts whose meaning is still being settled in issue #2835.
- Against: the missing data keeps not accumulating, and a later scoring step starts with no history.

Two choices cut across the options.

**Per-repository scores or fleet-wide scores.** Per-repository scores stay on one host's records and match how receipts are stored today. They are small samples and say nothing about a worker's use elsewhere. Fleet-wide scores pool more data and need a shared store with its own trust model. The docs read here describe the committed ledger and the Hub as the places where state is shared, and both carry their own gates.

**Where a score is allowed to act.** A score shown beside a suggestion is a display. A score that changes a roster, a quota split or a merge rule is a decision input. Skill scoring today draws that line explicitly, with forgeable local evidence allowed to veto and never to authorize. A worker score would need the same line drawn before anything reads it.

## 8. Open questions

1. What is the unit of a score: a model, a harness, a seat, a seat plus model, or a machine? Each gives different sample sizes and different confounders.
2. Which party is trusted to record who did the work, given that wrapper-declared model names are labels and signer independence is not yet provided?
3. Where should the link between a change, its pull request, its head commits and its worker live, and who writes it?
4. Is the first head of a change the right unit for a first-try measure, given rebases and squashes?
5. How should an environmental failure, such as exhausted quota or an unreachable provider, be kept out of a worker's score? The skill rules and the model-trial taxonomy have a starting point.
6. How much unscored routing is enough to keep scores comparable, and who sets it?
7. Should a worker score ever change policy, or stay a display for an operator?
8. How do review verdicts get recorded in a way the reviewed worker cannot write?
9. Is quota data reliable and timely enough to be an input to a suggestion? This proposal did not check.
10. How do the companion proposals change what a receipt means, and does any option here need to wait for them?
