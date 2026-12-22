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



def test_rank_repository_returns_distinct_files(monkeypatch):
    import rag.retriever as retriever

    first_file = "\\n".join(["alpha evidence"] * 170)
    second_file = "\\n".join(["alpha supporting evidence"] * 80)

    def fake_embed_texts(texts, use_cache=True):
        # Query first, then three chunks from file A, then one from file B.
        return np.asarray([
            [1.0, 0.0],
            [0.99, 0.01],
            [0.95, 0.05],
            [0.80, 0.20],
            [0.90, 0.10],
        ], dtype=np.float32)

    monkeypatch.setattr(retriever, "embed_texts", fake_embed_texts)

    ranked, metrics = retriever.rank_repository(
        question="alpha",
        files=[
            {"path": "a.py", "content": first_file},
            {"path": "b.py", "content": second_file},
        ],
        owner="example",
        repo="repo",
        top_k=2,
    )

    assert [item["path"] for item in ranked] == ["a.py", "b.py"]
    assert metrics["unique_files_returned"] == 2
