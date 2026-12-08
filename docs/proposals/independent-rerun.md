# Proposal: independent re-run of claimed checks

Status: proposal, not adopted. Nothing here is built.

## Summary

Today a verification receipt records what the working agent says it ran, on the machine where it worked. Hosted CI on the exact head commit is already one independent observation of the full suite. This proposal describes a general "claimed versus observed" step. A second party that did not do the work re-runs the checks a receipt claims, on a checkout whose tree equals the tree the receipt names, and records whether the observed result matches the claim. The step would complement the push gate and required CI and would replace neither. This page decides nothing, and every choice in it is the maintainer's.

## What exists today

### A local receipt

`brigade work verify run` records the command, its exit status, log paths and the fingerprint of the tree that was checked ([verify-gate.md](../verify-gate.md)). The receipt fields are listed in [receipt-schemas.md](../receipt-schemas.md#brigadework_verify_receipt-schema_version-2). They include the `commands` array, `baseline_commit`, `tree_fingerprint`, `tree_fingerprint_after`, `tree_stable` and a per-command `test_outcomes` object with pass, fail and error counts.

What the receipt proves is limited by who wrote it. The command is whatever the caller chose, and a receipt counts when the run finished on a stable tree and, if the repository declares a required check, meets that check ([How a check counts](../verify-gate.md#how-a-check-counts)). Nothing in the receipt comes from a party other than the one that ran the command.

### Required CI on the head commit

`brigade work verify ci` reads the newest run of `ci-gate` that was not canceled, for the exact commit, and records it under `.brigade/work/verify-ci/` ([verify-ci.md](../verify-ci.md)). That page says "Only `passed` for the required check on the exact head commit counts as suite evidence. Local verification receipts describe local checks." The public epic [#2835](https://github.com/escoffier-labs/brigadestack/issues/2835) records the maintainer decision that required CI on the exact head commit is the "suite passed" evidence and that an agent cannot write that result for itself.

### The push gate

`brigade work verify push-check` reads local receipt files and compares each receipt's tree fingerprint, and its plan snapshot tree if present, with the committed tree of the pushed branch tip. It then compares the recorded command with the declared required argv prefix ([verify-gate.md](../verify-gate.md#push-check)). It runs offline. In `warn` mode it advises, and in `enforce` mode it refuses the push. It never runs a test, and it never contacts CI.

### Today the two are separate facts

[verify-gate.md](../verify-gate.md#how-a-check-counts) says: "Required CI is separate. No code compares a local receipt with the `ci-gate` result." Closeout reports local checks and CI on the head commit as two separate facts, which is one of the stated outcomes of the epic.

## The gap

This section uses only limits that tracked docs or the public epic already state.

- **The receipt is the working party's own record.** The epic says a verify receipt is marked `completed` when the aggregate exit code is 0, and "the command is whatever the caller chose". A receipt can also reach `completed` by reuse. The reuse path copies the commands from an earlier run, executes none, and records the source run in `reused_from` ([receipt-schemas.md](../receipt-schemas.md#brigadework_verify_receipt-schema_version-2)). The same epic states that receipt signing keys sit inside the agent's own worktree and that the signing module's docstring says this does not hold against an agent with shell access.
- **Local files are not immutable.** The [Integrity boundary](../control-crosswalk.md) text reads: "Local receipts, journals, archive indexes and package manifests are ordinary files on a writable filesystem, not immutable records. They are tamper-evident only where a verifier recomputes a digest, hash chain or signature, and only relative to a trusted reference copy or key."
- **A signature names a key, not an independent party.** [attestation-receipt-digests.md](../attestation-receipt-digests.md) says a valid, trusted signature "does not establish which person controlled the key" or "that the key was held independently of whoever made the change."
- **A package checks integrity only.** [evidence-package.md](../evidence-package.md) says `verify-package` "does **not** prove that the package came from a trusted producer."
- **The planner and base come from local state.** [verify-required.md](../verify-required.md) says "someone who controls the local repository or environment can make a stale or forged `origin` ref count as the base. Required CI on the head commit is the independent check."
- **Verify runs the declared command in the caller's environment, and the gate only reads receipts.** [verify-gate.md](../verify-gate.md#limits) says Brigade "runs the declared command from the working tree with the caller's environment" and that the gate "does not compare the script with the copy on the base".
- **Selectors can be narrow.** The same Limits list says that with plan coverage off, "a narrow or unrelated selector can satisfy the gate. Required CI on the head commit is the backstop."
- **Required CI answers the suite question only.** It reads the `ci-gate` result for the head commit. [verify-ci.md](../verify-ci.md) says a fork checkout, where the check ran upstream, reads `unknown`. No code relates a particular receipt's claim to that result.
- **Caller-side identity is forgeable.** [outcome-scoring.md](../outcome-scoring.md) says an override naming another session id "is taken at its word, because it is as forgeable as the rest of the caller-side state."

The gap this proposal names is narrower than all of the above. A specific receipt claims that specific commands passed on a specific tree. No second party has observed that claim. Required CI observes the suite, which may or may not include the claimed selectors.

## The proposed step

### Who can be the second party

Any party that did not do the work and can check out the commit cleanly:

- **Hosted CI.** It already runs on the head commit. It could run the claimed commands and selectors as well as the suite, and then record the comparison.
- **Another machine in the same fleet.** A machine other than the one that produced the receipt, using a fresh checkout.
- **A different agent on a clean checkout.** Separate from the session that produced the work, with no access to its worktree.

Each choice differs in how independent it is and what it costs. The options section lists them with tradeoffs.

### What it re-runs

The commands and test selectors the receipt names, on the tree the receipt names. The receipt's `baseline_commit` is the HEAD at verify time, and its `tree_fingerprint` can describe a working tree that no commit holds. So the observer first confirms that its checkout's tree equals the tree the receipt names, and the plan's `snapshot_tree` when the receipt carries one, which is the match the [push check](../verify-gate.md#push-check) makes. It runs nothing before that. When the trees differ it records "not re-runnable". The inputs are fields a receipt already carries, such as `commands`, `tree_fingerprint` and the planned test files in the gate plan.

For a reused receipt, the observer follows `reused_from` to the source run and compares against that run's identity and result, because the reused receipt itself executed nothing. The step does not choose its own commands. A re-run that substitutes a broader or different command answers a different question, which is the question required CI already answers.

### What it records

For each claimed check:

1. **The claim.** The command, selector and result as the receipt states them. For a reused receipt, the claim is the source run's, reached through `reused_from`, and the record says the receipt was reused.
2. **The observed result.** What the second party saw when it ran the same check.
3. **Match or mismatch.** Whether exit status and test outcome counts agree. Equal counts can come from different tests, so a match would also have to compare the receipt's `gating.plan.required_files` and its `inherited_test_env`. Whether that is enough is listed as an open question.
4. **Could not reproduce the environment.** The second party lacked the interpreter version, operating system, tool or dependency the claim needs. This is different from a mismatch, because it says nothing about the claim. On main, a receipt records no interpreter version and no operating system. Its only environment field is `inherited_test_env`, which holds `PYTEST_ADDOPTS`, `PYTEST_PLUGINS` and whether `PYTHONPATH` was set. So this branch depends on the companion receipt-format proposal, [pull request #3529](https://github.com/escoffier-labs/brigadestack/pull/3529), or on a person's judgment.
5. **Check not re-runnable.** The command needs a secret, a private service or state that no longer exists. A receipt whose named tree does not match the observer's checkout also lands here, for example when the tree was an uncommitted working tree.
6. **Reused.** The receipt executed nothing and points at a source run. The record names the source run and compares against it, as described above.

### What it must not do

- It never edits the original receipt. The comparison is a separate record that points at the receipt, so the receipt's own digest stays valid.
- It never marks the original receipt as passed or failed.
- It does not rewrite the claim to fit what it observed.
- It does not widen its own scope silently. A command that cannot be re-run is reported as not re-runnable, never swapped for a similar one.

## Outcomes

Every action in this table is an option for a merge gate and not a recommendation.

| Outcome | Meaning | Options for a merge gate |
| --- | --- | --- |
| Match | The observed result agrees with the claim. | Record it and let other gates decide. Treat it as extra evidence next to required CI. Skip further scrutiny of that receipt. |
| Mismatch | The observed result differs from the claim. | Block until a person reviews it. Warn only. Require a fresh local run plus a new comparison. |
| Claim missing | The change has no receipt to compare, or the receipt names no re-runnable command. | Fall back to required CI alone. Warn. Block only where the repository already requires a receipt. |
| Not re-runnable | The second party cannot run the check, for example it needs a secret. | Report as "not observed". Accept the claim as unverified and rely on required CI. Ask a party with access to re-run. |
| Environment differs | The second party could not match the interpreter, operating system or tools the claim needs. | Report as "not observed". Retry on a matching second party. Do not treat it as a mismatch. |

A mismatch does not by itself say which side is wrong. [outcome-scoring.md](../outcome-scoring.md) already makes a related point about scoring: "A failed check does not establish that a claim is false."

## Cost and limits

- **Time.** A re-run repeats the claimed checks. The epic's receipt count shows a median passing focused run of 27 seconds, and it describes the local full gate as a 30-minute run that was retired as a routine step. Re-running only the receipt's own claimed selectors keeps the cost near the focused figure.
- **Compute.** The second party needs a clean checkout and an installed environment for every re-run, plus somewhere to run it.
- **Flaky tests.** A test that fails sometimes can produce a mismatch with no real disagreement. A policy would have to say whether one repeat is allowed before a mismatch is recorded.
- **Secrets and platform.** A check that needs a secret, a private service or a particular operating system may be not re-runnable or environment differs on the second party. Hosted CI may have secrets and platforms that a fleet machine lacks, and the reverse.
- **Not a cryptographic proof.** A re-run is a second observation. A matching result shows that a second party, on a checkout of the same tree, saw the same result at that time. It does not prove that the receipt was honest, that the second party was independent, or that the result would hold on a different machine. The comparison record is itself an ordinary file on a writable filesystem under the [Integrity boundary](../control-crosswalk.md) unless something outside that file protects it.
- **A match does not show the command checks what it claims.** The re-run executes the declared command as it exists in the claimed tree. [verify-gate.md](../verify-gate.md#limits) says the gate "does not compare the script with the copy on the base". A match shows that the committed command gives the same result again, and does not show that the command tests what the receipt says it tests.

```mermaid
flowchart TD
    A["Receipt names the commands,<br/>selectors and tree"] --> B{"Receipt present and<br/>names a re-runnable check?"}
    B -->|no| M["Record: claim missing<br/>or not re-runnable"]
    B -->|yes| C{"Observer checkout tree equals<br/>the receipt tree and snapshot tree?"}
    C -->|no| N["Record: not re-runnable"]
    C -->|yes| D{"Environment can match<br/>what the claim needs?"}
    D -->|no| E["Record: environment differs"]
    D -->|yes| F["Re-run the claimed commands<br/>and selectors"]
    F --> G{"Observed result equals<br/>the claim?"}
    G -->|yes| H["Record: match"]
    G -->|no| I["Record: mismatch"]
    N --> Z
    M --> Z["Comparison stored as its own record<br/>The original receipt is never edited"]
    E --> Z
    H --> Z
    I --> Z
```

## How it relates to the push gate and required CI

The three answer different questions.

| Mechanism | Question it answers | What it reads | What it cannot say |
| --- | --- | --- | --- |
| Push gate | Is there a local receipt for the pushed tree that meets the declared check? | Local receipt files, offline | Whether the claimed run really happened as recorded |
| Required CI on the head commit | Did the suite pass on this exact commit, observed by hosted infrastructure? | The `ci-gate` result | Whether a particular receipt's claim is true |
| Independent re-run | Did a second party see what this receipt claims? | A receipt plus a checkout whose tree equals the receipt's tree | Anything about checks the receipt does not name |

They are complementary. The push gate stays fast and offline. Required CI stays the suite evidence, as the epic decided. The re-run would sit between them and connect one receipt to one independent observation. It does not replace the push gate, and it does not replace required CI.

## Options for the maintainer

None of these is chosen here. Any new command, flag or output field would be a maintainer decision, and none is proposed as settled. The options below describe behavior in words only.

1. **Reuse hosted CI as the observer and only record the comparison.**
   - For: no new infrastructure, because CI already runs on the head commit. It is independent of the working agent.
   - Against: CI would need to run the receipt's claimed selectors in addition to the suite, which it may not do today. It cannot cover checks that need local resources.
   - What it adds: required CI already runs the full suite, which normally includes the selectors a receipt names. Beyond comparing the two results, this option adds only a per-receipt record that ties one claim to one observation, plus any claimed command that is not part of the suite.
   - Who writes the record: the CI workflow. It is independent of the author only if the author cannot change the workflow or the comparison step on the same branch.
   - Cost: low in new infrastructure, plus extra CI minutes when the claimed commands are not already in the suite.
2. **Add a fleet observer.** Another machine in the fleet re-runs on a clean checkout.
   - For: can cover platforms and resources that CI lacks.
   - Against: needs a way to find and trust the observer, and the observer needs the same dependencies. Fleet machines may share an owner with the working agent, which limits independence.
   - Who writes the record: the observer machine. It is independent of the author only to the degree that a different party controls it.
   - Cost: moderate. It needs a machine, a fresh environment per run and a way to hand over receipts.
3. **Use a different agent on a clean checkout.**
   - For: easy to start, and works where CI does not.
   - Against: independence is weakest, because the same operator may control both agents, and agent runs cost tokens.
   - Who writes the record: the second agent. It is independent of the author in session only, since the same operator may control both.
   - Cost: model usage per comparison, plus a fresh checkout and environment.
4. **Sample a share of receipts instead of all.**
   - For: bounds cost and still creates a real chance that a false claim is observed.
   - Against: a receipt that is not sampled gets no observation. The sampling rule would have to be public and not predictable by the working party.
   - Who writes the record: whichever observer the sample uses, so independence follows that observer.
   - Cost: a fraction of the chosen observer's cost, in proportion to the share sampled.
5. **Re-run only on request.** A reviewer asks for a comparison when a change looks risky.
   - For: lowest cost.
   - Against: relies on someone choosing to ask.
   - Who writes the record: the observer the reviewer picks, so independence follows that observer.
   - Cost: lowest, paid only when a reviewer asks.
6. **Do nothing and keep the current split.** Local receipts remain local claims and required CI remains the suite evidence.
   - For: no new work and no new failure modes.
   - Against: the gap described above stays.
   - Who writes the record: nobody. Nothing new is recorded.
   - Cost: none.

The options can be combined. For example, hosted CI as the default observer plus a sampled fleet observer for checks CI cannot run.

## Open questions

- Which claimed checks are worth re-running? All of them, only the required prefix, or only the planned test files?
- Where should a comparison record live, and who may write it? A record the working party can write adds nothing.
- Should a mismatch be able to block a merge, or only inform a reviewer?
- How is a flaky test handled? One repeat, a quarantine list, or no special handling?
- How does a second party obtain a receipt's tree when the receipt covers an uncommitted working tree that no commit holds?
- Is comparing exit status, test counts, `gating.plan.required_files` and `inherited_test_env` enough to call a result a match, or must the comparison name the individual tests?
- What is the right treatment of a receipt whose commands contain local paths? [evidence-package.md](../evidence-package.md) lists `receipt-contains-local-paths` as a known limitation.
- Does the companion proposal on the receipt format, [pull request #3529](https://github.com/escoffier-labs/brigadestack/pull/3529), which is in review, change what a receipt must name so that a re-run is possible?
- Should the outcome ledger or skill scoring consume the comparison, given that [outcome-scoring.md](../outcome-scoring.md) already depends on what a receipt means?
- Who pays for the compute, and what is the budget per change?
- No measurement of how often a local receipt and the hosted CI result disagree is included here. One is needed to size this.
