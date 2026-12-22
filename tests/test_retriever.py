import numpy as np

from rag.retriever import _bm25_scores


def test_bm25_rewards_exact_identifiers_and_file_names():
    chunks = [
        {"path": "src/generic.py", "text": "loads repository metadata"},
        {"path": "mcp_layer/github_client.py", "text": "GitHubMCPAuthenticationRequired token"},
    ]

    scores = _bm25_scores(
        "GitHubMCPAuthenticationRequired github_client.py",
        chunks,
    )

    assert scores.shape == (2,)
    assert np.all(np.isfinite(scores))
    assert scores[1] > scores[0]


def test_bm25_returns_zero_scores_for_empty_query():
    chunks = [
        {"path": "a.py", "text": "sample repository file"},
        {"path": "b.py", "text": "another sample file"},
    ]

    scores = _bm25_scores("", chunks)

    assert np.array_equal(scores, np.zeros(2, dtype=np.float32))
