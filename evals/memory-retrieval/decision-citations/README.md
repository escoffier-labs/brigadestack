# Decision and code citation evaluation

On eight answerable questions at Brigade 0.33.0 main commit `5a070107`,
offline BM25 retrieved all eight decisions in its top five. Its stored
citations gave two strict hits. Resolving code symbols raised that to eight.
Local dense search missed one decision in the top five. Hybrid search found
five decisions at rank one, one more than BM25.

## Run

From the repository root, install Brigade editable and retain the Git object
for `5a070107858300428ded679d0a237c20c1b67daa`. The source lookup reads that
commit even if the working tree has changed.

```sh
eval_dir=evals/memory-retrieval/decision-citations
out=$(mktemp -d)
python "$eval_dir/run.py" --output "$out/offline.json"
python "$eval_dir/score.py" "$out/offline.json" > "$out/offline-scored.json"

# Optional, with nomic-embed-text:latest already installed in loopback Ollama.
python "$eval_dir/run.py" --ollama --output "$out/ollama.json"
python "$eval_dir/score.py" "$out/ollama.json" > "$out/ollama-scored.json"

brigade work verify run --target . --argv-json '["./scripts/verify-focused","tests/test_decision_citation_eval.py","tests/test_memory_retrieval_eval.py","tests/test_memory_bm25_search.py"]' --capture brigade-work
```

The regression tests create their own disposable Git commit and run in shallow CI checkouts. Reproducing the published scores requires the pinned historical commit. The runner checks for it before ranking or embedding any cards.

The default run is offline. The opt-in run requests `/api/tags` and
`/api/embed` on loopback only. The model listing must identify the installed
model before the runner sends the fixture. The closing listing must agree.
The runner issues no model pulls. When embeddings are unavailable, dense is
marked unavailable and hybrid returns the offline lexical results, with
`lexical-fallback` status.

## Fixture and scoring

[Queries](queries.json) and [gold decisions and citations](gold.json) were
committed in `84ecebd751229371190ec494de3e789358f53c46` before any comparison.
They cover eight decisions across eight components plus one denied-only
question. None reuses the discovery questions on dependencies, version
sync, temporary smoke testing, graph packs, skill promotion, or work-ready.
The answerable cases use behavior verified against source at the pinned main
revision. The release tag resolves to `6117a9ff1512af7bb99d4d99d4c340b5575a8ee7`,
an earlier commit.

[The candidate fixture](corpus.json) contains 17 in-scope synthetic memory
cards, two denied canaries, and a small catalog of public code paths. The
runner reads only the questions and candidate fixture. It applies the exact
scope match before writing lexical input, assembling embedding texts, or
allowing source reads. One in-scope distractor also points at a denied code
path, which is withheld independently of the card's visibility. The scope
labels simulate authorization for this eval.

All three modes rank the same title and decision text. Lexical calls Brigade's
production `search_cards_payload` on temporary cards. Dense uses exact cosine
over local Ollama Nomic vectors with `search_document:` and `search_query:`
prefixes. Hybrid combines the full lexical and dense rankings with equal-weight
reciprocal rank fusion at constant 60. The dense and hybrid adapters run in
the harness. Hybrid mirrors the Hub's default RRF weights and constant, and
omits Hub indexing, lineage collapse, and source demotion.

The stored-citation variant emits the card's original in-scope pointer when
present. Augmentation leaves rank order fixed. For each of the top five
cards it uses a card-side symbol hint and reads only the pinned Git blobs in
that card's allowed component. It attaches a citation when exactly one
qualified Python definition matches. A per-mode cache reuses parsed blobs.
This tests a bounded source lookup over an AST symbol index.

The scorer reads gold only after retrieval. A decision hit requires the
frozen required phrases in the returned claim. A strict hit also requires
the expected revision, path and qualified symbol, plus the true declaration
line at that revision. A citation to another valid symbol fails. The report
gives rank-one and top-five counts on answerable questions. The denied-only
question is reported separately. It can return unrelated allowed candidates,
and the harness never supplies an answer for it.

The same author wrote the questions, labels and synthetic cards. The commit
order prevents post-run tuning of the frozen labels. The phrase rubric is
specific to this fixed corpus and does not judge arbitrary paraphrases or
negations. The symbol hints and component catalog give the citation lookup
a head start. The sample has one positive card per decision, includes
planted citation faults, and measures extraction from cards, with no answer
synthesis or production graph indexing. These results support a citation
repair follow-up. They give limited evidence for choosing a default ranker.

## Observed results

Measured on 2026-12-01 with installed `nomic-embed-text:latest`, digest
`0a109f422b47e3a30ba2b10eca18548e944e8a23073ee3f3e947efcf3c45e59f`.
Each cell lists rank-one hits / top-five hits out of eight.

| Ranker | Correct decision | Decision + stored citation | Decision + augmented citation |
| --- | ---: | ---: | ---: |
| Production lexical, model off | 4 / 8 | 1 / 2 | 4 / 8 |
| Ollama dense | 3 / 7 | 1 / 2 | 3 / 7 |
| Hybrid RRF | 5 / 8 | 2 / 2 | 5 / 8 |

The table below gives the correct decision's rank. A rank greater than one
missed at rank one. The stored pointer column describes the pointer on the
correct card. Augmentation repaired every citation fault for correct cards
that appeared in the top five.

| Question | Lexical | Dense | Hybrid | Stored pointer on correct card |
| --- | ---: | ---: | ---: | --- |
| Inbox cursor cutover | 3 | >5 | 4 | Missing |
| Indexed handoff hardlink | 1 | 1 | 1 | Stale line at 1849, now 1855 |
| Advisory route risk | 1 | 1 | 1 | Missing |
| Newly readable scope replay | 2 | 2 | 2 | Missing |
| Windows lock replacement | 2 | 2 | 1 | Correct |
| Page continuation binding | 1 | 1 | 1 | Correct |
| Ambiguous connector response | 2 | 2 | 2 | Old module path |
| Evidence import timeouts | 1 | 2 | 1 | Resolvable, but points to `skipped_index` |
| Denied orchestra exception | None | None | None | No answerable card in scope |

For the inbox cutover, all three ranked the cursor-pruning distractor first.
All three also ranked replica revocation above scope backfill and ranked
the connector wait card above the ambiguous submit rule. At rank one for
Windows release, BM25 returned the changed-handoff card and dense returned
the replica-revocation card. Dense ranked the engine-upgrade card above the
evidence timeout decision. On the denied-only question, lexical and hybrid
ranked the public orchestra schedule first, while dense ranked the
engine-upgrade card first. None contained the denied answer.

The path for `FleetRunner.call` moved from
`src/brigade/grokbot_t3/fleet.py` to `src/brigade/dot/fleet_runner.py`.
The old definition resolves in `c21617e8022ffb92e966635982a08779f3c42470`,
and the new one resolves at line 75 on the pinned revision. The old
`_is_tracked` line resolves in `b9abaca2bbb726084d41b97c640e4c159af491fa`.
The stored pointers carry the current revision with old location data to
exercise stale citations.

The run produced zero denied card hits, zero denied card embedding inputs
and zero denied graph reads. The regression test repeats the same queries
with the denied records removed and requires identical rankings, emitted
citations and embedding payloads. A separate test forces Ollama to fail on
the query call and checks exact lexical fallback.

## Observed cost

Elapsed totals cover all nine queries, including the scope probe. A new
source cache started empty for each adapter. Citation overhead measures the
extra work after baseline candidate assembly.

| Ranker | Query and ranking work | Added citation time | Symbol lookups / Git reads |
| --- | ---: | ---: | ---: |
| Lexical offline | 12.68 ms | 167.85 ms | 44 / 16 |
| Lexical during Ollama run | 28.53 ms | 165.71 ms | 44 / 16 |
| Ollama dense | 75.27 ms | 168.35 ms | 44 / 16 |
| Hybrid fusion only | 0.18 ms | 166.40 ms | 44 / 16 |

The offline card setup took 0.39 ms. Ollama startup and document embedding
took 1,785.62 ms. The dense and hybrid rows share ten embedding calls, one
batch of 17 documents and nine query calls. The two model inventory calls
added a total of 12.79 ms, with the opening call included in startup. Hybrid
also requires the lexical and dense ranking work shown above. Citation
augmentation makes zero extra embedding calls. These are single runs on one
host and include model and filesystem cache effects.

## Production local search

The [local search holdout](local-search/README.md) measures the CLI's opt-in
citation repair on a separate fixture with 16 answerable questions and two
scope canaries.
