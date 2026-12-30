
"""Repository chunk retrieval, embedding and relevance/freshness ranking."""

import logging
import re
import time
from collections import Counter

import numpy as np

from rag.chunker import chunk_source
from rag.embeddings import embed_texts, lexical_fallback
from rag.freshness import freshness_score
from rag.reranker import combine_scores


logger = logging.getLogger(__name__)

_TOKEN_PATTERN = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*|\d+")


def _bm25_scores(query, chunks):
    """Compute deterministic BM25 scores over retrieved repository chunks."""
    import math

    query_terms = _TOKEN_PATTERN.findall(str(query).lower())
    documents = [
        _TOKEN_PATTERN.findall(
            (
                str(item.get("path", ""))
                + " "
                + str(item.get("text", ""))
            ).lower()
        )
        for item in chunks
    ]

    if not query_terms or not documents:
        return np.zeros(len(documents), dtype=np.float32)

    frequencies = [Counter(document) for document in documents]
    lengths = [len(document) for document in documents]
    average_length = sum(lengths) / max(1, len(lengths))
    document_count = len(documents)

    k1 = 1.5
    b = 0.75
    scores = np.zeros(document_count, dtype=np.float32)

    for term in set(query_terms):
        document_frequency = sum(
            1 for counts in frequencies if counts.get(term, 0) > 0
        )
        inverse_document_frequency = math.log(
            1.0
            + (
                document_count - document_frequency + 0.5
            )
            / (document_frequency + 0.5)
        )

        for index, counts in enumerate(frequencies):
            term_frequency = counts.get(term, 0)
            if not term_frequency:
                continue

            length_norm = (
                1.0
                - b
                + b * lengths[index] / max(1.0, average_length)
            )
            denominator = term_frequency + k1 * length_norm

            scores[index] += (
                inverse_document_frequency
                * term_frequency
                * (k1 + 1.0)
                / denominator
            )

    return scores


def _normal_path(item):
    return str(item.get("path", "")).replace("\\", "/").strip().lower()


def _unique_paths_by_score(chunks, scores, limit):
    """Return unique file paths ordered by a supplied chunk-score vector."""
    order = np.argsort(-np.asarray(scores))
    paths = []

    for index in order:
        path = _normal_path(chunks[int(index)])
        if path and path not in paths:
            paths.append(path)

        if len(paths) >= max(1, int(limit)):
            break

    return paths


def _retrieval_diagnostics(question, chunks, lexical_scores, top_k):
    """Calculate label-free diagnostics from actual retrieved chunks."""
    query_terms = set(
        _TOKEN_PATTERN.findall(str(question).lower())
    )

    candidate_terms = set()
    for item in chunks:
        candidate_terms.update(
            _TOKEN_PATTERN.findall(
                (
                    str(item.get("path", ""))
                    + " "
                    + str(item.get("text", ""))
                ).lower()
            )
        )

    matched_query_terms = query_terms.intersection(candidate_terms)

    paths = [
        _normal_path(item)
        for item in chunks
        if _normal_path(item)
    ]
    unique_paths = set(paths)

    chunk_count = len(chunks)
    unique_file_count = len(unique_paths)

    bm25_paths = _unique_paths_by_score(
        chunks,
        lexical_scores,
        top_k,
    )

    positive_bm25 = bool(
        len(lexical_scores)
        and np.any(np.asarray(lexical_scores) > 0)
    )

    directory_count = len({
        path.rsplit("/", 1)[0]
        for path in unique_paths
        if "/" in path
    })

    return {
        "retrieved_chunk_count": chunk_count,
        "candidate_unique_file_count": unique_file_count,
        "candidate_unique_directory_count": directory_count,
        "unique_document_ratio_pct": (
            round(100.0 * unique_file_count / chunk_count, 2)
            if chunk_count else None
        ),
        "retrieval_redundancy_pct": (
            round(
                100.0 * (chunk_count - unique_file_count) / chunk_count,
                2,
            )
            if chunk_count else None
        ),
        "bm25_query_term_coverage_pct": (
            round(
                100.0 * len(matched_query_terms) / len(query_terms),
                2,
            )
            if query_terms else None
        ),
        "bm25_zero_hit": not positive_bm25,
        "bm25_candidate_unique_files": len(bm25_paths),
    }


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

    bm25_started = time.perf_counter()
    lexical_scores = _bm25_scores(question, chunks)
    bm25_seconds = time.perf_counter() - bm25_started

    diagnostics = _retrieval_diagnostics(
        question,
        chunks,
        lexical_scores,
        top_k,
    )

    # Measure the independent semantic-only candidate list only when
    # genuine embedding similarities are available.
    semantic_paths = None
    if embedding_mode in {
        "cloudflare_workers_ai_cache_enabled",
        "cloudflare_workers_ai_uncached",
    }:
        semantic_paths = _unique_paths_by_score(
            chunks,
            similarities,
            top_k,
        )

    ranked_chunks = combine_scores(
        chunks,
        similarities,
        lexical_scores=lexical_scores,
    )

    # The evaluation unit is unique repository files. Select the best chunk
    # from each file so top-k retrieval and file-level Precision/Recall use
    # the same unit instead of filling the result with duplicate chunks.
    ranked = []
    seen_paths = set()

    for item in ranked_chunks:
        path = _normal_path(item)

        if not path or path in seen_paths:
            continue

        seen_paths.add(path)
        ranked.append(item)

        if len(ranked) >= max(1, int(top_k)):
            break

    hybrid_paths = [
        _normal_path(item)
        for item in ranked
        if _normal_path(item)
    ]

    if semantic_paths is not None:
        semantic_path_set = set(semantic_paths)
        added_by_hybrid = [
            path for path in hybrid_paths
            if path not in semantic_path_set
        ]
        diagnostics["hybrid_added_vs_semantic_files"] = len(
            added_by_hybrid
        )
        diagnostics["hybrid_added_vs_semantic_pct"] = (
            round(
                100.0 * len(added_by_hybrid) / len(hybrid_paths),
                2,
            )
            if hybrid_paths else 0.0
        )

    return ranked, {
        "embedding_and_ranking_seconds": (
            time.perf_counter() - start
        ),
        "bm25_scoring_seconds": bm25_seconds,
        "embedding_mode": embedding_mode,
        "ranking_mode": "hybrid_semantic_bm25",
        "chunks_processed": len(chunks),
        "unique_files_returned": len(ranked),
        "embedding_cache_enabled": cache_embeddings,
        **diagnostics,
    }
