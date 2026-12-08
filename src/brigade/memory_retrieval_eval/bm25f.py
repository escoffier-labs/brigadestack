"""Field-weighted BM25 for the offline retrieval eval."""

from __future__ import annotations

import math
from collections.abc import Callable, Sequence

from brigade import memory_bm25

from .corpus import CardDoc

# Title, tags, summary, body. Fixed before evaluating either corpus.
FIELD_WEIGHTS = (3.0, 2.0, 1.5, 1.0)


def bm25f_adapter(
    cards: Sequence[CardDoc],
    *,
    tokenizer: Callable[[str], list[str]] = memory_bm25.tokenize,
    weights: tuple[float, float, float, float] = FIELD_WEIGHTS,
) -> Callable[[str, int], list[tuple[str, float]]]:
    """Build postings of weighted, length-normalized term frequencies per card."""
    fields = (
        [card.title for card in cards],
        [" ".join(card.tags) for card in cards],
        [card.summary for card in cards],
        [card.body for card in cards],
    )
    postings: dict[str, dict[int, float]] = {}
    for texts, weight in zip(fields, weights, strict=True):
        field = memory_bm25.Bm25Index.build(texts, tokenizer=tokenizer)
        if not field.avg_length:
            continue
        factors = [
            weight / (1.0 - memory_bm25.B + memory_bm25.B * length / field.avg_length) for length in field.doc_lengths
        ]
        for term, (docs, freqs) in field.postings.items():
            card_freqs = postings.setdefault(term, {})
            for doc, freq in zip(docs, freqs, strict=True):
                card_freqs[doc] = card_freqs.get(doc, 0.0) + factors[doc] * freq

    def search(query: str, limit: int) -> list[tuple[str, float]]:
        raw: dict[int, float] = {}
        if not memory_bm25.tokenize(query):
            raw = dict(memory_bm25.rank([card.searchable_text for card in cards], query))
        else:
            k1 = memory_bm25.K1
            for term in dict.fromkeys(tokenizer(query)):
                card_freqs = postings.get(term)
                if card_freqs is None:
                    continue
                df = len(card_freqs)
                idf = math.log(1.0 + (len(cards) - df + 0.5) / (df + 0.5))
                for doc, tf in card_freqs.items():
                    raw[doc] = raw.get(doc, 0.0) + idf * tf * (k1 + 1.0) / (tf + k1)

        scored = [(round(score, memory_bm25.SCORE_DIGITS), cards[doc]) for doc, score in raw.items()]
        scored.sort(key=lambda item: (-item[0], item[1].path))
        return [(card.card_id, score) for score, card in scored[:limit]]

    return search
