
"""Repository chunk retrieval, embedding and relevance/freshness ranking."""

import logging
import time

import numpy as np

from rag.chunker import chunk_source
from rag.embeddings import embed_texts, lexical_fallback
from rag.freshness import freshness_score
from rag.reranker import combine_scores


logger = logging.getLogger(__name__)


def rank_repository(
    question,
    files,
    owner,
    repo,
    token=None,
    top_k=5,
    cache_embeddings=True,
):
    """Rank repository chunks using semantic similarity and freshness."""
    start = time.perf_counter()

    chunks = []

    # Commit SHA and timestamp are supplied by GitHubMCPClient via list_commits.
    for file_item in files:
        timestamp = file_item.get("commit_timestamp")
        sha = file_item.get("commit_sha")

        score, status = freshness_score(timestamp)

        for chunk in chunk_source(
            file_item["content"],
            file_item["path"],
        ):
            chunk.update(
                commit_sha=sha,
                commit_timestamp=timestamp,
                freshness_score=score,
                freshness_status=status,
            )

            chunks.append(chunk)

    if not chunks:
        raise RuntimeError(
            "No text chunks were available for retrieval."
        )

    texts = [item["text"] for item in chunks]

    try:
        vectors = embed_texts(
            [question] + texts,
            use_cache=cache_embeddings,
        )

        if (
            vectors.ndim != 2
            or vectors.shape[0] != len(chunks) + 1
            or not np.all(np.isfinite(vectors))
        ):
            raise ValueError(
                "Embedding service returned an invalid vector matrix."
            )

        similarities = np.dot(vectors[1:], vectors[0])

        embedding_mode = (
            "cloudflare_workers_ai_cache_enabled"
            if cache_embeddings
            else "cloudflare_workers_ai_uncached"
        )

    except Exception as exc:
        # Do not log query text, repository contents, tokens or credentials.
        logger.warning(
            "Embedding retrieval failed; using lexical fallback. "
            "Failure type: %s",
            type(exc).__name__,
        )

        similarities, embedding_mode = lexical_fallback(
            question,
            texts,
        )

    ranked = combine_scores(
        chunks,
        similarities,
    )[:max(1, int(top_k))]

    return ranked, {
        "embedding_and_ranking_seconds": (
            time.perf_counter() - start
        ),
        "embedding_mode": embedding_mode,
        "chunks_processed": len(chunks),
        "embedding_cache_enabled": cache_embeddings,
    }
