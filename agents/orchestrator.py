
import asyncio
import logging
import math
import time
from typing import TypedDict
from contextvars import ContextVar
from langgraph.graph import StateGraph, END

from config.settings import settings
from security.input_validation import parse_github_repo_url
from rag.cache import FileCache
from mcp_layer.github_client import GitHubMCPClient as GitHubRepositoryClient
from security.request_secret import encrypted_request_secret, get_request_secret
from rag.retriever import rank_repository
from rag.context_refiner import refine_context
from llm.cloudflare_client import generate_answer
from llm.prompts import classify_task

log = logging.getLogger(__name__)
_PROGRESS_CALLBACK = ContextVar(
    "freshtrust_progress_callback",
    default=None,
)
_TOKEN_CALLBACK = ContextVar("token_callback", default=None)

_PROGRESS_STAGES = {
    "validate": (
        "Validating repository URL and access permissions",
        "Repository validation completed",
    ),
    "retrieve": (
        "Retrieving repository files through GitHub MCP",
        "Repository file retrieval completed",
    ),
    "rank": (
        "Ranking relevant source chunks and refining context",
        "Evidence ranking and context preparation completed",
    ),
    "generate": (
        "Generating an evidence-grounded answer",
        "Answer generation completed",
    ),
    "format": (
        "Preparing citations, freshness and evaluation metrics",
        "Analysis pipeline completed",
    ),
}


def _emit_progress(state, stage, completed=False):
    """Report actual LangGraph stage progress to the Gradio callback."""

    callback = _PROGRESS_CALLBACK.get()

    if callback is None:
        return

    total = len(_PROGRESS_STAGES)
    stage_index = list(_PROGRESS_STAGES).index(stage)

    if completed:
        current = stage_index + 1
        description = _PROGRESS_STAGES[stage][1]
    else:
        current = stage_index
        description = _PROGRESS_STAGES[stage][0]

    if stage == "retrieve":
        visibility = state.get("visibility", "Public")

        if visibility == "Private":
            description = (
                "Retrieving private repository files through GitHub MCP"
                if not completed
                else "Private repository file retrieval completed"
            )
        else:
            description = (
                "Retrieving public repository files through GitHub MCP"
                if not completed
                else "Public repository file retrieval completed"
            )

    callback(current, total, description)

class FreshTrustState(TypedDict, total=False):
    repo_url: str
    question: str
    visibility: str
    top_k: int
    owner: str
    repo: str
    files: list
    ranked: list
    context: str
    answer: str
    provenance: list
    freshness: list
    latency: dict
    retrieval_mode: str
    model: str
    task_type: str


_SEMANTIC_EMBEDDING_MODES = {
    "cloudflare_workers_ai_cache_enabled",
    "cloudflare_workers_ai_uncached",
}


def _get_similarity_score(item, embedding_mode):
    """
    Return only a genuine embedding similarity score.

    Do not substitute RRF, BM25, lexical-fallback, or generic relevance
    scores: those values are not directly comparable to cosine similarity.
    Return None when the run or item has no valid semantic score.
    """
    if embedding_mode not in _SEMANTIC_EMBEDDING_MODES:
        return None

    value = item.get("semantic_similarity")

    if value is None or isinstance(value, bool):
        return None

    try:
        score = float(value)
    except (TypeError, ValueError, OverflowError):
        return None

    if not math.isfinite(score):
        return None

    return round(score, 6)


def validate_node(state):
    _emit_progress(state, "validate")
    owner, repo = parse_github_repo_url(state["repo_url"])
    visibility = state.get("visibility", "Public")

    if visibility not in {"Public", "Private"}:
        raise ValueError("Repository visibility must be Public or Private.")

    if visibility == "Private" and not get_request_secret():
        raise PermissionError(
            "A GitHub Personal Access Token is required for a private repository."
        )
    _emit_progress(state, "validate", completed=True)
    return {
        "owner": owner,
        "repo": repo,
        "task_type": classify_task(state["question"]),
    }


async def retrieve_node(state):
    start = time.perf_counter()
    _emit_progress(state, "retrieve")
    visibility = state.get("visibility", "Public")
    token = get_request_secret() if visibility == "Private" else None

    cache = FileCache()
    repo_key = f"{state['owner']}/{state['repo']}"

    try:
        client = GitHubRepositoryClient()

        files = await client.retrieve(
            owner=state["owner"],
            repo=state["repo"],
            question=state["question"],
            max_files=30,
            visibility=visibility,
            token=token,
            public_cache=cache if visibility == "Public" else None,
        )

        mode = (
            files[0].get("retrieval_source", "github_mcp")
            if files
            else "github_mcp"
        )

                # Only public repository content may enter the shared persistent cache.
        if visibility == "Public":
            for item in files:
                cache.put(
                    repo_key,
                    item["path"],
                    item["content"],
                    revision=item.get("commit_sha"),
                    commit_sha=item.get("commit_sha"),
                    commit_timestamp=item.get("commit_timestamp"),
                )

       
    except Exception as exc:
        # Private requests must never fall back to shared persistent files.
        if visibility != "Public":
            raise

        message = str(exc).upper()

        if (
            "RATE_LIMIT" not in message
            and "RATE LIMIT" not in message
            and "RATE-LIMIT" not in message
            and "429" not in message
        ):
            raise

        cached_files = []

        for cached_item in cache.list_repo(repo_key):
            fresh_item = cache.get(
                repo_key,
                cached_item["path"],
                revision=cached_item.get("revision"),
            )

            if fresh_item is not None:
                cached_files.append({
                    "path": cached_item["path"],
                    "content": fresh_item["content"],
                    "commit_sha": fresh_item.get("commit_sha"),
                    "commit_timestamp": fresh_item.get("commit_timestamp"),
                })

        if not cached_files:
            raise RuntimeError(
                "GitHub rate limit reached and no unexpired cached repository "
                "content is available. Please retry after the limit resets."
            ) from exc

        files = cached_files
        mode = "validated_cache_fallback"

    if not files:
        raise RuntimeError(
            "No readable repository files were retrieved. Check repository URL, "
            "visibility, and access permissions."
        )
    _emit_progress(state, "retrieve", completed=True)
    return {
        "files": files,
        "latency": {
            **state.get("latency", {}),
            "repository_retrieval_seconds": time.perf_counter() - start,
        },
        "retrieval_mode": mode,
    }


def rank_node(state):
    start = time.perf_counter()
    _emit_progress(state, "rank")
    visibility = state.get("visibility", "Public")

    # Keep the request-scoped token available for any future metadata lookup.
    token = get_request_secret() if visibility == "Private" else None

    # Persistent embedding cache is permitted only for public repositories.
    cache_embeddings = visibility == "Public"

    ranked, metrics = rank_repository(
        state["question"],
        state["files"],
        state["owner"],
        state["repo"],
        token,
        state.get("top_k", 5),
        cache_embeddings=cache_embeddings,
    )

    context_start = time.perf_counter()

    # Use the configured context budget instead of the refiner's fallback.
    context = refine_context(
        ranked,
        max_chars=settings.max_context_chars,
    )

    context_seconds = time.perf_counter() - context_start

    # Keep the embedding mode alongside the timing data because
    # evaluation.metrics uses it to distinguish real embedding scores
    # from lexical fallback scores.
    rank_metrics = metrics if isinstance(metrics, dict) else {}
    embedding_mode = rank_metrics.get("embedding_mode")

    latency = {
        **state.get("latency", {}),
        **rank_metrics,
        "embedding_mode": embedding_mode,
        "context_refinement_seconds": context_seconds,
        # This measurement includes ranking and context refinement.
        "retrieval_ranking_seconds": time.perf_counter() - start,
    }
    _emit_progress(state, "rank", completed=True)
    return {
        "ranked": ranked,
        "context": context,
        "latency": latency,
    }


def generate_node(state):
    _emit_progress(state, "generate")
    task_type = state.get("task_type") or classify_task(state["question"])

    answer, elapsed = generate_answer(
        state["question"],
        state["context"],
        task_type=task_type,
        
    )
    _emit_progress(state, "generate", completed=True)
    return {
        "answer": answer,
        "task_type": task_type,
        "model": settings.cloudflare_model,
        "latency": {
            **state.get("latency", {}),
            "generation_seconds": elapsed,
        },
    }


def format_node(state):
    _emit_progress(state, "format")
    ranked = state["ranked"]

    embedding_mode = (state.get("latency") or {}).get("embedding_mode")

    provenance = [
        [
            item["path"],
            f"{item['start_line']}-{item['end_line']}",
            _get_similarity_score(item, embedding_mode),
            item.get("commit_sha") or "unknown",
            (
                f"https://github.com/{state['owner']}/"
                f"{state['repo']}/blob/HEAD/{item['path']}"
            ),
        ]
        for item in ranked
    ]

    freshness = [
        [
            item["path"],
            item.get("commit_timestamp"),
            item.get("freshness_score"),
            item.get("freshness_status") or "unknown",
            item.get("commit_sha"),
        ]
        for item in ranked
    ]
    _emit_progress(state, "format", completed=True)
    return {
        "provenance": provenance,
        "freshness": freshness,
    }


def build_graph():
    graph = StateGraph(FreshTrustState)

    graph.add_node("validate", validate_node)
    graph.add_node("retrieve", retrieve_node)
    graph.add_node("rank", rank_node)
    graph.add_node("generate", generate_node)
    graph.add_node("format", format_node)

    graph.set_entry_point("validate")
    graph.add_edge("validate", "retrieve")
    graph.add_edge("retrieve", "rank")
    graph.add_edge("rank", "generate")
    graph.add_edge("generate", "format")
    graph.add_edge("format", END)

    return graph.compile()


_GRAPH = build_graph()


def run_query(
    repo_url,
    question,
    visibility="Public",
    github_token="",
    top_k=5,
    progress_callback=None,
    
):
    pipeline_start = time.perf_counter()

    state = {
        "repo_url": repo_url,
        "question": question,
        "visibility": visibility,
        "top_k": top_k,
        "latency": {},
    }

    progress_token = _PROGRESS_CALLBACK.set(progress_callback)
    

    try:
        with encrypted_request_secret(
            github_token if visibility == "Private" else ""
        ):
            result = asyncio.run(_GRAPH.ainvoke(state))

    finally:
       
        _PROGRESS_CALLBACK.reset(progress_token)

    result["latency"]["total_seconds"] = (
        time.perf_counter() - pipeline_start
    )

    result["latency"]["latency_accounting"] = (
        "total_seconds is end-to-end wall time; "
        "substage metrics may overlap."
    )

    return result
