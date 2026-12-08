# Local search citation holdout

This fixture measures the production `brigade memory search` CLI with and
without `--repair-citations`. Sixteen new answerable questions and two scope
canaries were frozen in commit `95ffeef87516fd2981f0f0df56ff37b3149ea8f5`
before either arm ran. The separate [eight-question benchmark](../README.md)
uses its own fixture and stored-citation comparison.

## Reproduce

Run from the repository root in the editable development environment. The
optional base export checks every JSON field against search at the
implementation base.

```sh
eval_dir=evals/memory-retrieval/decision-citations/local-search
out=$(mktemp -d)
git archive 2106d4c29bef8a50516ef99228f48d9ba39d3a7a src/brigade | tar -xf - -C "$out"
python "$eval_dir/retrieve.py" --baseline-src "$out/src" --output "$out/hits.json"
python "$eval_dir/score.py" "$out/hits.json"
```

The runner builds a disposable Git repository and replaces every live source
file after pinning the synthetic source commit. It uses an isolated home and
config, rejects Hub and socket calls in the measured process, and runs both
arms against the same cards and top-five cutoff. It checks exact lexical
payload equality after removing the new citation fields and checks that
flag-off performs zero resolver calls or I/O. The runner reads the
[query text](queries.json), [corpus](corpus.json), and [manifest](manifest.json).
The scorer reads [gold](gold.json) only after the candidate report exists. A
decision hit requires the correct card ID and exact decision summary. A strict
hit additionally requires the exact revision, path, qualified symbol, and
declaration line.

The denied-card query targets a card excluded by memory-care configuration.
The denied-source query returns an eligible card with a source claim in prose
and a manifest hint whose path is outside the allowlist. The scorer counts
denied hits, citations, and instrumented Git path lookups and blob reads
across every query. It prints all counts and exits nonzero if any is nonzero.

## Results

| Arm | Decision @1 | Decision @5 | Strict @1 | Strict @5 |
| --- | ---: | ---: | ---: | ---: |
| Flag off | 14/16 | 16/16 | 0/16 | 0/16 |
| Flag on | 14/16 | 16/16 | 14/16 | 16/16 |

There were no regressions. Two lexical distractors stayed at rank one for tile
cache eviction and quota reservation expiry. The flag-off CLI emitted no
structured source citations. Across both canaries and all 18 searches in
each arm, denied card hits, denied citations, denied path lookups and denied
blob reads were each zero.

Original pre-hard-limit timing on the first implementation commit
`e10fe39d387936c4b7793f4970a066554cee2876`:

| Arm | CLI time | Resolver time | Manifest reads | Git commands | Source blob reads |
| --- | ---: | ---: | ---: | ---: | ---: |
| Flag off | 302.8 ms | 0.0 ms | 0 | 0 | 0 |
| Flag on | 416.4 ms | 123.4 ms | 17 | 90 | 37 |

The incremental CLI wall time was 113.6 ms across 18 queries on one host.
Timings include CLI parsing, search and logging, with a warmup and alternating
arm order. Manifest loads and source blobs are counted at the resolver
boundary. Source lookups and reads are deduplicated within a query.

The synthetic cards, reviewed symbol hints and expected labels were authored
together. The fixture tests exact extraction with provided hints and offers
limited evidence about uncurated corpora. Citation repair locates declarations
in Python source. Verifying that a decision accurately describes runtime
behavior requires separate evidence.
