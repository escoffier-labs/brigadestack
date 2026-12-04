# Which instructions helped on a Brigade maintenance task?

Nine fresh GPT-6.2 Astra sessions added the same metric to the code graph evaluator. Each returned the sorted difference of the normalized brief and delta sets. All nine compiled implementations passed eight probes. A separate Claude Opus 5.5 judge gave every patch one point for its regression test and one for implementation quality. The pre-registered two-point threshold selects C for this task.

| Repository context | Scores out of 10 | Median cumulative input tokens | Wrote release fragment |
| --- | --- | ---: | ---: |
| A, full checkout | 10, 10, 10 | 166,151 | 3/3 |
| B, minimal root and metrics paragraph | 10, 10, 10 | 163,964 | 0/3 |
| C, minimal root | 10, 10, 10 | 150,799 | 0/3 |

The full instructions changed release hygiene. Every full-context session consulted contributor guidance and added a fragment. The rubric gave no points for fragments. All three also investigated focused verification in a checkout without the development environment. The largest run consumed 296,420 cumulative input tokens. Repeated input and cached tokens count in these totals. They cannot isolate the cost of loading AGENTS.md.

## What reached the model

Each cell used a fresh login-backed CLI process at medium effort and default service. Each saw a separately initialized, history-free repository mounted at the same path. The setup compared Git tree entries with the base and refused differences outside treatment files. The initial user and developer messages were inspected in the rollouts. Root instructions were injected in all nine, with no installed skill catalog. In A, the checkout exposed its repository skills at their original paths.

Three A transcripts returned matching lines from CONTRIBUTING.md. No transcript returned skill content or the B metrics paragraph. Helper processes opened changelog fragments while checking them. A filename in search output can show discoverability without exposing its contents. The open trace recorded Linux openat calls and can miss other open syscalls. An empty open column therefore means no observed open. Files absent at startup in B and C could not be read from those fixture commits.

## What changed in the repository

The root and three engine instruction files fell from 14,310 bytes to 2,528 bytes. The root keeps judgment about disposable development targets, contract changes, contested tests and durable handoffs. Its 411-byte shipping form is longer than the 31-byte C fixture. The experiment did not measure the exact shipping form.

The CI test now checks that the jobs exist and feed the aggregate gate. The handoff test exercises command dispatch and compares stdout to the packaged template. Focused verification emits an actionable diagnostic for a missing interpreter. Its regression test reproduces that failure with a temporary missing environment. Rust repository contract tests still require some engine-specific wording.

Wholesale removal would break shipped behavior. As a separate consumer check, running the source checkout's `python3 -m brigade handoff-template` returned 0 in A and 1 in both B and C, with `error: packaged TEMPLATE.md missing`. Installer templates, eval fixtures and release history have consumers outside this task. This experiment offers no document-level causal estimate and provides no Rust, Go, release or installation task scores. All three conditions reached the rubric ceiling.

The verification skill now points to one maintained feature map. A test resolves its named test files against the checkout. The route-cohort design keeps its rationale and proposed experiments and points to the maintained implementation and tests for shipped behavior.

## Evidence files

- [Pre-registered task, threshold and rubric](protocol.md)
- [Individual scores, fixture commits and token counts](scores.tsv)
- [Compiled artifact and diff digests](artifacts.tsv)
- [Probe inputs and expected extra files](probes.json). Probe eight also checks all original fields and counts on a mixed case.
- [File inventory with original Git blob sizes](inventory.tsv). The 535 entries include 475 tracked Markdown files and supporting assets. There were no tracked Cursor rule files.
- [Exposure by file and replicate](exposure.tsv). A dash means no observation in that column.
- [Root instruction claims and enforcement evidence](root-claims.tsv)
- [Harness and installer claim ledger](harness-claims.tsv). The workspace install guide now directs operators to the scheduler for active jobs. The adapter ships a sample cron fragment.

## Claim review coverage

The static reviews classified 36 root claims, 172 harness and template entries, 367 skill and rule claims, and 1,577 design and specification entries. The skill census covers all 18 SKILL.md paths plus two workspace rules. The design census covers the 12 tracked Markdown paths under design or specs directories or with architecture in the name. Eight skill claims need external or historical confirmation. For 490 hub design entries the review identified related code or tests without verifying each clause. Other prose was indexed mechanically at sentence or list-item level. Those labels are candidates for review and cannot establish that a claim is enforced.

Two historical documents needed corrections. The evidence sanitizer has shipped and has tests. The hub's 10,000-waiter profile is a design target. Its current constructor limits the total to 3,072.
