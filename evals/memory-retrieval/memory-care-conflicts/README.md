# Memory care conflict evaluation

Refs #2591, #2604 (person-owned blocks), #2317 (predecessor restoration),
and #2565 (moved-card cap, still blocked on A3). This measures local conflict
handling and complements the decision-citation retrieval eval from #3160.

Run from the repository root with the dev environment installed. The driver
requires POSIX safe directory-descriptor support.

```sh
.venv/bin/python evals/memory-retrieval/memory-care-conflicts/run.py
.venv/bin/python -m pytest -q tests/test_memory_care_conflict_eval.py
```

## Method

[cases.json](cases.json) contains synthetic reviewed decisions and incoming
handoff decisions. [gold.json](gold.json) labels each pair by whether its
claims are mutually exclusive under the same conditions. Both files were frozen
in commit `a1fbe4a2d97dcaebcab0eac34a0f0b507ebba9c6` before evaluation.
These are human-readable judgments authored for this exercise, with no
independent second annotator. The driver loads the labels after collecting the
observations.

Each pair gets one disposable workspace. Each CLI subprocess starts in that
workspace with an allowlisted environment, a separate home and XDG dirs, and
no Hub configuration, external credentials, or provider calls. `handoff draft`
creates the incoming document. The driver uses the shipped origin signer with
a fresh disposable receipt key to represent an interactive local handoff.
`ingest --promote-cards --no-tend` performs normal admission and matching.
Ingest can reinforce metadata or file a new card. The byte comparison for the
proposal-only pass starts after ingest and checks `memory care scan` and
`memory reflect run --dry-run --scope <scope>` individually.

The scorer counts an ingest flag when the evidence log records
`opposite-polarity` for that pair. It counts a reflection flag when the
candidate has that kind and cites the incoming handoff for the original
card. The care scan emits `unconsolidated-evidence` for either kind of pending
match, so the report counts those findings as generic review signals.
The JSON retains matching rows and per-case evidence.

Two reviewed cards contain person-owned multiline blocks with trailing spaces,
a tab, and a blank line. One uses CRLF. The driver compares the complete
marked byte span after each operation. Both cards start without derived
freshness metadata. After the read-only pass, an explicit
`memory care plan-fixes --apply` attempts that shipped repair, and
`memory care undo` consumes its actual decision ID. The driver saves the
card's pre-fix bytes and hash and compares all bytes after undo. A separate
local `memory reflect run --apply` call on the protected reversal checks
the shipped apply disposition with the default configuration. The driver
leaves the reflect policy absent and never installs care or schedules a run.

## Results on base `2106d4c29bef8a50516ef99228f48d9ba39d3a7a`

Ingest and local reflection produced the same classifications. A case counts
as measured only when ingest files its new card or records evidence matched to
the reviewed card and the generated handoff. A zero exit alone is insufficient.

| Scope | Pairs | True positives | Missed conflicts | False flags | True negatives |
| --- | ---: | ---: | ---: | ---: | ---: |
| `repo` | 5 | 2/3 | 1/3 | 0/2 | 2/2 |
| `project` | 5 | 1/2 | 1/2 | 0/3 | 3/3 |
| Total | 10 | 3/5 | 2/5 | 0/5 | 5/5 |

Care reported generic pending evidence on 6/10 pairs. Scan and reflect
preview changed card bytes in 0/10 cases. All ten pairs were measured.
The incidental-negation and different-conditions controls filed new cards
without near-match evidence, so they do not measure polarity behavior once
the near-match threshold is met.

- **Numeric reversal.** Changing the same drying setting from three to
  seven minutes produced a `near-match` row and a generic care finding.
  Reflection offered `stale-newer-evidence` with no opposite-polarity flag.
- **Paraphrased reversal.** The frozen label treats the rinse bath and wash
  basin as the same step and “unsigned” as awaiting the inspector's signature.
  Under that interpretation, the incoming direction reverses the reviewed
  decision. Ingest filed a second live card and wrote no matched evidence for
  the pair. Local care and reflection produced no review finding for the pair.

Protected spans changed in 0/2 cards across 0/11 violating checkpoints.
Explicit freshness repairs restored exact full card bytes in 2/2 undo
attempts, with zero unmeasured explicit repairs. The extra local reflect apply
attempt changed 0/1 card sets and left candidates pending with
`reflect_policy_unavailable`. Reflect undo was unmeasured in 1/1 case
because the call produced no eligible mutation to undo.

**Unattended care: No.** Two conflicts were missed, one of which became a
second live card. The local metadata repair only exercises its own journal
and undo path. Hub auto-apply, its person-owned-block enforcement and
compensating rollback, predecessor restoration, the moved-card cap, and
cross-scope matching remain outside this eval.
