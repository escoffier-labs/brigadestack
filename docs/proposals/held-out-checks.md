# Proposal: held-out checks for agent-written changes

Issue: [#2835](https://github.com/escoffier-labs/brigadestack/issues/2835).

## Summary

Today the tracked docs describe two separate pieces of evidence. A local verify receipt records the commands a caller ran and a fingerprint of the tree that was checked. That tree can include tracked edits and untracked files that are not committed ([verify-gate.md](../verify-gate.md), [verify-required.md](../verify-required.md)). What the local gate enforces depends on the configured mode and on whether the repository declares a required check ([verify-gate.md](../verify-gate.md#the-local-verify-gate), [agent-assisted-setup.md](../agent-assisted-setup.md#strict-observe-and-off-modes-and-safety-rails)). Required `ci-gate` on the exact head commit is the suite evidence, and a local receipt is not ([verify-ci.md](../verify-ci.md)). Both kinds of check run tests from the tree the working agent wrote, so they show that the change passes the tests that came with it. A held-out check is a check the working agent could not see or change while it worked, such as tests kept back, an acceptance script owned by the reviewer, or a check that runs only at review. This document describes where such checks could live, how their results could be recorded, and what they would cost. It lists options for the maintainer and does not choose one.

Status: proposal, not adopted. Nothing here is built.

Two related proposals are in review in separate pull requests and are not on `main`: `docs/proposals/verification-receipt-format.md` and `docs/proposals/independent-rerun.md`. They are companion proposals, in review. This document does not depend on their content.

## What exists today

This section describes only behavior that the tracked docs on `main` state.

### Checks the working agent can see and edit

- `brigade work verify run` records the commands the caller ran, their exit status, log paths and the tree fingerprint. The caller chooses the commands ([verify-gate.md](../verify-gate.md)).
- When a repository declares a required check, Brigade first looks for the declaration at the merge base with the remote default branch. If it resolves that base, it uses only the committed contents. If it cannot resolve the base, it checks the fetched default-branch tip, then local `HEAD`, then the working tree, and the receipt stamp records the fallback source. Without any copy, the repository is audit-only ([verify-gate.md](../verify-gate.md#the-local-verify-gate)). The planner and its settings come from the resolved base ([verify-gate.md](../verify-gate.md#the-local-verify-gate), [verify-required.md](../verify-required.md)).
- The planner selects tests from the tree being verified, including tracked edits and untracked files that Git does not ignore ([verify-required.md](../verify-required.md), [verify-gate.md](../verify-gate.md#the-local-verify-gate)). Those test files are part of the change.
- Brigade runs the declared command from the working tree with the caller's environment and does not compare the script with the copy on the base ([verify-gate.md](../verify-gate.md#limits)).
- Required `ci-gate` on the exact head commit is the suite evidence, and a local receipt is not evidence that the suite passed ([verify-ci.md](../verify-ci.md), [CONTRIBUTING.md](../../CONTRIBUTING.md#local-dev)). The merge queue reruns `ci.yml` against the pull request combined with current `main` and any pull requests ahead of it ([CONTRIBUTING.md](../../CONTRIBUTING.md#pull-requests)).

### Who chooses the required checks

- On `main`, GitHub enforces the configured required checks, and `workflow-guard` and `ci-gate` are required ([CONTRIBUTING.md](../../CONTRIBUTING.md#pull-requests)).
- The workflow guard protects workflows, `pyproject.toml`, everything under `verify/`, the CI scripts, every `conftest.py` and named shared test support files. A change to those paths needs the `workflow-change-approved` label at the current head, applied by the conductor after an independent security review. The author never applies it ([workflow-guard.md](../workflow-guard.md)).
- The outcome ledger's required check loads its logic from a copy of `main`'s tree and treats the pull request's ledger as data only ([outcome-scoring.md](../outcome-scoring.md#the-required-check)).

These rules keep a pull request from changing the check that judges it. They do not keep it from changing the ordinary test files that the check runs, because those files are not on the guard's list.

### What review adds

- The author cannot approve their own pull request. A reviewer checks the diff and the evidence and records findings, and all review conversations must be resolved before merge ([CONTRIBUTING.md](../../CONTRIBUTING.md#pull-requests)).
- Configured local code-review producers write normalized findings that become reviewed work imports. Brigade does not run reviewers from `work run`, apply fixes or promote findings automatically ([code-review.md](../code-review.md)).
- Protected-path changes get one independent security review at the current head ([workflow-guard.md](../workflow-guard.md#who-applies-the-label)).

None of these pages describes a review step that runs a check the author has not seen.

## The problem

A check the author can read and change measures less than a check the author cannot. The author of a change also writes or edits the tests that judge it, so a pass shows that the code and its tests agree with each other. It does not show that the tests ask the right questions.

The tracked docs already state the limits this rests on:

- `AGENTS.md` tells agents never to weaken, skip or delete a test to get green, and lists that rule among the rules that have no check ([AGENTS.md](../../AGENTS.md)).
- With plan coverage off, any selector passed to the declared command counts once at least one test passes with no failures or errors, so a narrow or unrelated selector can satisfy the local gate. The doc names required CI on the head commit as the backstop ([verify-gate.md](../verify-gate.md#limits)).
- Deleting the only test that imports a changed module removes that test from the plan. The doc again names required CI on the head commit as the check ([verify-gate.md](../verify-gate.md#limits)).
- Verify receipts are local files that the gate does not authenticate ([verify-gate.md](../verify-gate.md#known-limits)). Local receipts and journals are ordinary files on a writable filesystem, tamper-evident only relative to a reference held outside the file ([control-crosswalk.md](../control-crosswalk.md)).
- Someone who controls the local repository or environment can make a stale or forged `origin` ref count as the base ([verify-required.md](../verify-required.md)).
- On a single-user host, the local state around a receipt is writable by the scored agent, and agents on the host work under the owner's GitHub identity ([outcome-scoring.md](../outcome-scoring.md#what-stays-manual-or-proposal-only), [outcome-scoring.md](../outcome-scoring.md#owner-review)).

The docs name required CI on the exact head commit as the independent evidence for these limits ([verify-gate.md](../verify-gate.md#known-limits), [verify-required.md](../verify-required.md), [verify-ci.md](../verify-ci.md)). `brigade work verify ci` saves its result under `.brigade/work/verify-ci/` ([verify-ci.md](../verify-ci.md)). Separately, the docs describe the host's lookup of `outcome-attest` check runs as forgeable by a same-user agent ([outcome-scoring.md](../outcome-scoring.md#ci-results-shown-on-the-host-display-only)). Required CI still runs the tests that are in the head commit, which came with the change. Held-out checks would add a second question: does the change also pass checks its author never saw?

## Kinds of held-out check

Each example uses the same hypothetical Python command-line tool. It reads a CSV file of tasks and prints a summary. The issue asks for a way to list only the tasks that are overdue.

### Tests kept back

The maintainer writes tests for the issue and keeps them in a separate repository, or on a branch, that the working agent's clone does not receive. For the example tool, the kept-back tests run the tool as a subprocess on fixture files and check its output: an empty file, a task due today, a task due yesterday and a row with a malformed date. The working agent sees only the issue text. After the agent opens its pull request, the kept-back tests run against the head commit.

### Reviewer-written acceptance checks

The reviewer reads the issue, not the diff, and writes a short acceptance script before looking at the change. For the example tool, the script runs the tool on three input files and compares its output with expected text the reviewer wrote by hand. The script belongs to the reviewer and lives outside the pull request.

### Checks generated at review time from the issue text

At review, a reviewer or a separate model reads only the issue and writes test cases from the behavior it states. For the example tool, the issue says a task due today is not overdue, so one generated case checks exactly that. The cases are written after the change exists and are run against the head commit. To stay held out, the generator must not read the diff or the agent's tests.

### Checks that run only on the merge result

A check runs only on the combined change in the merge queue, not on the branch. For the example tool, such a check could build the package, install it in a clean environment and run it against a fixture directory. Timing alone does not hold a check out. If the check's content sits in the repository's workflow files or tests, the working agent can read it. This kind is held out only when the check's content is also stored where the working agent cannot read it.

## Who owns them and where they live

The working agent never writes or edits a held-out check. The maintainer or the reviewer owns each check set and decides when to add, change or retire a case.

Possible places to keep them:

- a separate repository or branch that the working agent's credentials cannot read,
- a store that only a CI job or a separate review seat can read,
- the reviewer's own environment, with results reported back on the pull request.

On a single machine, "unseen" is hard to guarantee. The docs state that the local state around a receipt is writable by the scored agent on a single-user host, and that agents on the host work under the owner's GitHub identity ([outcome-scoring.md](../outcome-scoring.md#what-stays-manual-or-proposal-only), [outcome-scoring.md](../outcome-scoring.md#owner-review)). Under those conditions, a file or repository kept under the same user or the same GitHub identity as the agent offers no separation from it, and a held-out check kept there records intent, not separation. The docs do not say what holds under other setups.

A small fleet can do better. The check set can live on a different machine or under a different account that the working seat has no credentials for, and run there against the pushed head commit. The separation then depends on how those accounts and credentials are set up. That is the adopting organization's responsibility, as the integrity boundary in [control-crosswalk.md](../control-crosswalk.md) already says for custody and storage. The check runner would report the result without sending the check's content back to the working seat.

## How a result would be recorded

Closeout already reports local checks and CI on the head commit as two separate facts ([verify-ci.md](../verify-ci.md), [receipt-schemas.md](../receipt-schemas.md#brigadework_closeout-schema_version-1)). Option 5 below would add a held-out result as a further fact. Whether to add one is a maintainer decision. If one is added, keeping it apart from the local receipt would matter, because a record on the working agent's machine has the same limits as any other local file ([control-crosswalk.md](../control-crosswalk.md)).

In words, a recorded held-out result would need to say:

- which commit and tree it ran against, so it can be matched to the receipt and the `ci-gate` result for the same head,
- which check set ran, who owns it and which version of the set it was, without including the checks themselves,
- whether each case passed, failed or could not run, and how many cases there were,
- when and where it ran, at the level of "in CI" or "on the review seat", without host details.

A result produced by CI from a store the working agent cannot read would be closer to `ci-gate` evidence than to a local receipt. A result written on the working agent's machine would carry the same trust as a local receipt.

This section names no command, flag or field. Any new command, flag or output field would be a maintainer decision.

## Costs and failure cases

- **Stale held-out tests.** The code moves on and a held-out case starts to fail for reasons unrelated to the change. Someone has to keep each check set current, and the agent cannot help with that without seeing it.
- **Flaky checks.** A held-out check that fails at random is harder to fix than a visible one, because the author cannot read it. A flaky held-out failure can block a correct change.
- **Leakage after a failure.** When a held-out case fails, the author needs some detail to fix the change. Each detail shown to the author makes that case less held out. After a case has been shown, it is a visible test in practice. Whether to replace it with a new case or move it into the visible suite is open question 7.
- **Wrong expectations.** A reviewer-written or generated case can encode a wrong reading of the issue. A failure then needs a person to decide whether the change or the check is wrong.
- **Extra review time.** Writing acceptance checks before review, keeping a separate store and reading held-out failures all add work for the maintainer or the reviewer.
- **Access setup.** Real separation needs credentials and storage the working seat does not have. Where agents work under the owner's GitHub identity and the local state is writable by the scored agent, as the tracked docs describe for a single-user host ([outcome-scoring.md](../outcome-scoring.md#owner-review)), that identity and that state do not provide it.

One possible flow, drawn to show how the pieces could fit. It is not a decision. Each step that records a result or assigns a role depends on the options and open questions below.

```mermaid
flowchart TD
    A["Agent writes change and its tests"] --> B["Local receipt and required ci-gate<br/>on the exact head commit"]
    B --> C["Held-out check set, owned by<br/>maintainer or reviewer, stored<br/>where the agent cannot read it"]
    C --> D["Run held-out checks against<br/>the head commit or the merge result"]
    D --> E{"Held-out result"}
    E -->|pass| F["If recorded (option 5): result<br/>next to the receipt and CI result"]
    E -->|fail| G["Open question 2: how much detail<br/>the author sees, and who decides"]
    E -->|could not run| H["If recorded (option 5): no held-out<br/>result exists for this head"]
    G --> I["Author fixes the change"]
    I --> B
    G --> J["Open question 7: what happens<br/>to a case that was shown"]
    F --> K["Reviewer reads the facts that exist"]
    H --> K
```

## Options for the maintainer

This list does not choose an option. Any new command, flag or output field in any of them is a maintainer decision.

1. **Document a manual practice only.** The reviewer keeps acceptance checks outside the repository and reports the result in a review comment. Nothing is built. The result is not recorded in any structured form, and the practice depends on reviewer discipline.
2. **Reviewer-owned checks run by CI from a separate store.** A CI job fetches the check set from a store the working agent cannot read and runs it on the pull request head. This gives early feedback and a result the agent cannot write, if that separation holds. It needs credentials the working identity lacks. A workflow change touches a protected path and needs its own review. Where agents work under the owner's GitHub identity, that separation is not there ([outcome-scoring.md](../outcome-scoring.md#owner-review)).
3. **Held-out checks only in the merge queue.** The check runs on the combined change. Feedback comes later, and a queue failure removes the pull request from the queue ([CONTRIBUTING.md](../../CONTRIBUTING.md#pull-requests)). This only holds the check out when its content is also stored outside the repository.
4. **Checks generated at review time from the issue text.** Cases are written fresh for each change, so there is less to keep current and less to leak over time. They cost more per review, can encode wrong expectations, and stay held out only if the generator never sees the diff.
5. **Record held-out results as a third fact at closeout.** This is about the record, not the check, and it can be combined with options 2 to 4. It would make the result visible next to the local receipt and the CI result. It needs a new output, which is a maintainer decision.

## Open questions

1. Should a held-out failure block merge, or only inform the reviewer?
2. How much failure detail should the author see, and who decides for each case?
3. Who keeps each check set current when the code it tests changes?
4. Can a single-user host take part at all, or are held-out checks only meaningful where a separate account runs them?
5. Should held-out checks apply to every change, or only to changes from agents, or only to some paths?
6. How should a held-out result relate to the companion proposals in review, if either is adopted?
7. When a held-out case has been shown to an author, should it move into the visible test suite?
