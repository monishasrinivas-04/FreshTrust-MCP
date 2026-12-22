
"""Combine semantic relevance with a bounded freshness adjustment."""

import math

from config.settings import settings


def combine_scores(chunks, relevance_scores, lexical_scores=None):
    """Rank chunks by cosine similarity, with a limited freshness penalty."""

    values = [float(value) for value in relevance_scores]

    if len(chunks) != len(values):
        raise ValueError(
            "The number of chunks must match the number of relevance scores."
        )

    if lexical_scores is None:
        lexical_values = None
    else:
        lexical_values = [float(value) for value in lexical_scores]
        if len(chunks) != len(lexical_values):
            raise ValueError(
                "The number of chunks must match the number of lexical scores."
            )
        if not all(math.isfinite(value) for value in lexical_values):
            raise ValueError("Lexical scores must contain finite values.")

    if not all(math.isfinite(value) for value in values):
        raise ValueError("Relevance scores must contain finite values.")

    relevance_weight = float(
        getattr(settings, "semantic_weight", 0.90)
    )
    freshness_weight = float(
        getattr(settings, "freshness_weight", 0.10)
    )

    if (
        not math.isfinite(relevance_weight)
        or not math.isfinite(freshness_weight)
        or relevance_weight < 0
        or freshness_weight < 0
    ):
        raise ValueError("Ranking weights must be finite and non-negative.")

    total_weight = relevance_weight + freshness_weight

    if total_weight <= 0:
        relevance_weight = 1.0
        freshness_weight = 0.0
        total_weight = 1.0

    relevance_weight /= total_weight
    freshness_weight /= total_weight

    ranked = []

    # BM25 scores are normalized within this query only for fusion. Raw
    # semantic similarity remains separately exposed for honest evaluation.
    lexical_max = (
        max(lexical_values, default=0.0)
        if lexical_values is not None else 0.0
    )

    for index, (chunk, raw_relevance) in enumerate(zip(chunks, values)):
        # Cosine similarity is already meaningful because embeddings
        # are L2-normalized. Do not min-max normalize across the batch.
        relevance = max(0.0, min(1.0, raw_relevance))
        lexical = (
            max(0.0, lexical_values[index]) / lexical_max
            if lexical_values is not None and lexical_max > 0
            else 0.0
        )

        # Semantic similarity carries most of the weight; lexical BM25
        # supplements it for exact identifiers, filenames and API symbols.
        hybrid_relevance = (
            0.80 * relevance + 0.20 * lexical
            if lexical_values is not None
            else relevance
        )

        fresh = chunk.get("freshness_score")

        if fresh is None:
            combined = hybrid_relevance
        else:
            try:
                fresh = float(fresh)
            except (TypeError, ValueError, OverflowError):
                fresh = None

            if fresh is None or not math.isfinite(fresh):
                combined = hybrid_relevance
            else:
                freshness_factor = max(
                    0.0,
                    min(100.0, fresh),
                ) / 100.0

                # Freshness only discounts stale evidence.
                # It cannot add relevance to a weak semantic match.
                combined = hybrid_relevance * (
                    relevance_weight
                    + freshness_weight * freshness_factor
                )

        item = dict(chunk)

        item["relevance_score"] = float(relevance)
        item["semantic_similarity"] = float(raw_relevance)
        item["lexical_score"] = float(lexical)
        item["hybrid_score"] = float(hybrid_relevance)

        # Retain the legacy field for compatibility.
        item["rrf_score"] = float(raw_relevance)

        item["combined_score"] = float(combined)

        ranked.append(item)

    return sorted(
        ranked,
        key=lambda item: item["combined_score"],
        reverse=True,
    )
