
import pytest

from rag.reranker import combine_scores


def test_semantic_relevance_is_not_batch_min_max_normalized():
    chunks = [
        {"path": "a.py", "freshness_score": 100},
        {"path": "b.py", "freshness_score": 100},
    ]

    ranked = combine_scores(chunks, [0.42, 0.31])

    assert ranked[0]["path"] == "a.py"
    assert ranked[0]["relevance_score"] == pytest.approx(0.42)
    assert ranked[1]["relevance_score"] == pytest.approx(0.31)


def test_stale_chunk_is_penalized_without_freshness_bonus():
    chunks = [
        {"path": "fresh.py", "freshness_score": 100},
        {"path": "old.py", "freshness_score": 0},
    ]

    ranked = combine_scores(chunks, [0.70, 0.70])

    assert ranked[0]["path"] == "fresh.py"
    assert ranked[0]["combined_score"] == pytest.approx(0.70)
    assert ranked[1]["combined_score"] == pytest.approx(0.63)


def test_missing_freshness_does_not_penalize_relevance():
    chunks = [
        {"path": "unknown.py", "freshness_score": None},
    ]

    ranked = combine_scores(chunks, [0.65])

    assert ranked[0]["combined_score"] == pytest.approx(0.65)


def test_negative_cosine_similarity_is_clamped():
    chunks = [{"path": "negative.py", "freshness_score": 100}]

    ranked = combine_scores(chunks, [-0.20])

    assert ranked[0]["relevance_score"] == 0.0
    assert ranked[0]["combined_score"] == 0.0


def test_mismatched_chunk_and_score_counts_are_rejected():
    with pytest.raises(ValueError):
        combine_scores([{"path": "a.py"}], [])


def test_non_finite_similarity_is_rejected():
    with pytest.raises(ValueError):
        combine_scores([{"path": "a.py"}], [float("nan")])



def test_lexical_score_can_rescue_exact_identifier_match():
    chunks = [
        {"path": "generic.py", "freshness_score": 100},
        {"path": "github_client.py", "freshness_score": 100},
    ]

    ranked = combine_scores(
        chunks,
        [0.70, 0.60],
        lexical_scores=[0.0, 5.0],
    )

    assert ranked[0]["path"] == "github_client.py"
    assert ranked[0]["semantic_similarity"] == pytest.approx(0.60)
    assert ranked[0]["lexical_score"] == pytest.approx(1.0)
    assert ranked[0]["hybrid_score"] == pytest.approx(0.68)


def test_invalid_lexical_score_count_is_rejected():
    with pytest.raises(ValueError):
        combine_scores(
            [{"path": "a.py"}],
            [0.5],
            lexical_scores=[],
        )


def test_non_finite_lexical_score_is_rejected():
    with pytest.raises(ValueError):
        combine_scores(
            [{"path": "a.py"}],
            [0.5],
            lexical_scores=[float("inf")],
        )
