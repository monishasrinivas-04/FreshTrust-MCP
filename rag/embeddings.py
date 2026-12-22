
"""Cloudflare Workers AI embeddings with public-only persistent caching."""

from contextlib import closing
from hashlib import sha256
import os
from pathlib import Path
import sqlite3

import numpy as np
import requests

from config.settings import settings


CACHE_DB = Path(".cache") / "freshtrust_embeddings.sqlite3"

EMBEDDING_MODEL = os.getenv(
    "CLOUDFLARE_EMBEDDING_MODEL",
    "@cf/baai/bge-small-en-v1.5",
)

EMBEDDING_BATCH_SIZE = 32
EMBEDDING_TIMEOUT_SECONDS = 60

# Stay below SQLite's common maximum number of bound variables.
SQLITE_VARIABLE_LIMIT = 900


def _cache_key(text: str) -> str:
    """Create a model-specific key for an embedding."""
    return sha256(
        f"{EMBEDDING_MODEL}\0{text}".encode("utf-8")
    ).hexdigest()


def _connect_cache():
    """Open and initialize the persistent embedding cache."""
    CACHE_DB.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(CACHE_DB), timeout=30)

    try:
        conn.execute("PRAGMA journal_mode=WAL")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS embeddings (
                cache_key TEXT PRIMARY KEY,
                vector BLOB NOT NULL,
                dimension INTEGER NOT NULL
            )
            """
        )

        return conn

    except Exception:
        conn.close()
        raise


def _read_cached(keys):
    """Read cached vectors using bounded batch queries."""
    found = {}

    if not keys:
        return found

    try:
        with closing(_connect_cache()) as conn:
            with conn:
                for start in range(0, len(keys), SQLITE_VARIABLE_LIMIT):
                    batch = keys[
                        start:start + SQLITE_VARIABLE_LIMIT
                    ]

                    placeholders = ",".join("?" for _ in batch)

                    rows = conn.execute(
                        f"""
                        SELECT cache_key, vector, dimension
                        FROM embeddings
                        WHERE cache_key IN ({placeholders})
                        """,
                        batch,
                    ).fetchall()

                    for key, blob, dimension in rows:
                        vector = np.frombuffer(
                            blob,
                            dtype=np.float32,
                        )

                        if vector.size == dimension:
                            found[key] = vector.copy()

    except (sqlite3.Error, OSError):
        # Cache failures must not prevent embedding generation.
        return {}

    return found


def _write_cached(items):
    """Persist newly generated public-repository embeddings."""
    if not items:
        return

    try:
        with closing(_connect_cache()) as conn:
            with conn:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO embeddings(
                        cache_key,
                        vector,
                        dimension
                    )
                    VALUES (?, ?, ?)
                    """,
                    [
                        (
                            key,
                            np.asarray(
                                vector,
                                dtype=np.float32,
                            ).tobytes(),
                            int(vector.size),
                        )
                        for key, vector in items.items()
                    ],
                )

    except (sqlite3.Error, OSError):
        # Caching is an optimization; generation can still succeed.
        pass


def _normalize_vectors(vectors, expected_count):
    """Validate and L2-normalize embedding vectors."""
    try:
        result = np.asarray(vectors, dtype=np.float32)

    except (TypeError, ValueError):
        raise RuntimeError(
            "Cloudflare returned embeddings in an invalid format."
        ) from None

    if result.ndim != 2 or result.shape[0] != expected_count:
        raise RuntimeError(
            "Cloudflare returned an unexpected number or shape "
            "of embeddings."
        )

    if result.shape[1] == 0 or not np.all(np.isfinite(result)):
        raise RuntimeError(
            "Cloudflare returned invalid embedding values."
        )

    norms = np.linalg.norm(result, axis=1, keepdims=True)

    if np.any(norms <= 0):
        raise RuntimeError(
            "Cloudflare returned a zero-length embedding."
        )

    return result / norms


def _cloudflare_embed_batch(texts):
    """Generate one batch of embeddings using Cloudflare Workers AI."""
    if (
        not settings.cloudflare_account_id
        or not settings.cloudflare_api_token
    ):
        raise RuntimeError(
            "Cloudflare Workers AI embeddings are not configured. "
            "Check CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN."
        )

    url = (
        "https://api.cloudflare.com/client/v4/accounts/"
        f"{settings.cloudflare_account_id}/ai/run/{EMBEDDING_MODEL}"
    )

    headers = {
        "Authorization": f"Bearer {settings.cloudflare_api_token}",
        "Content-Type": "application/json",
    }

    try:
        response = requests.post(
            url,
            headers=headers,
            json={"text": texts},
            timeout=EMBEDDING_TIMEOUT_SECONDS,
        )

    except requests.RequestException:
        raise RuntimeError(
            "Cloudflare Workers AI embeddings endpoint is unreachable."
        ) from None

    if not response.ok:
        raise RuntimeError(
            "Cloudflare Workers AI embeddings returned "
            f"HTTP {response.status_code}."
        )

    try:
        payload = response.json()

    except ValueError:
        raise RuntimeError(
            "Cloudflare Workers AI returned an invalid embeddings response."
        ) from None

    if not isinstance(payload, dict) or not payload.get("success"):
        raise RuntimeError(
            "Cloudflare Workers AI did not successfully generate embeddings."
        )

    result = payload.get("result") or {}
    vectors = result.get("data") if isinstance(result, dict) else None

    if not isinstance(vectors, list):
        raise RuntimeError(
            "Cloudflare Workers AI response did not contain embedding vectors."
        )

    return _normalize_vectors(vectors, len(texts))


def _generate_embeddings(texts):
    """Generate hosted embeddings in bounded batches."""
    batches = []

    for start in range(0, len(texts), EMBEDDING_BATCH_SIZE):
        batch = texts[start:start + EMBEDDING_BATCH_SIZE]
        batches.append(_cloudflare_embed_batch(batch))

    if not batches:
        return np.empty((0, 0), dtype=np.float32)

    return np.vstack(batches).astype(np.float32, copy=False)


def embed_texts(texts, use_cache=True):
    """
    Return normalized Cloudflare embeddings.

    Public requests may use the persistent SQLite cache.

    Private requests must pass use_cache=False. In that mode, persistent
    cache reads and writes are completely bypassed.
    """
    texts = [str(text) for text in texts]

    if not texts:
        return np.empty((0, 0), dtype=np.float32)

    # Never read or write persistent cache for private repository content.
    if not use_cache:
        return _generate_embeddings(texts)

    keys = [_cache_key(text) for text in texts]

    cached = _read_cached(list(dict.fromkeys(keys)))

    missing_texts = []
    missing_keys = []
    seen_missing = set()

    for key, text in zip(keys, texts):
        if key not in cached and key not in seen_missing:
            missing_keys.append(key)
            missing_texts.append(text)
            seen_missing.add(key)

    if missing_texts:
        vectors = _generate_embeddings(missing_texts)

        new_vectors = {
            key: vector
            for key, vector in zip(missing_keys, vectors)
        }

        _write_cached(new_vectors)
        cached.update(new_vectors)

    return np.vstack(
        [cached[key] for key in keys]
    ).astype(np.float32, copy=False)


def lexical_fallback(query, texts):
    """Deterministic fallback if the hosted embedding service is unavailable."""
    query_tokens = set(query.lower().split())
    scores = []

    for text in texts:
        text_tokens = set(text.lower().split())

        scores.append(
            len(query_tokens & text_tokens)
            / max(1, len(query_tokens))
        )

    return np.asarray(scores, dtype=float), "lexical_fallback"
