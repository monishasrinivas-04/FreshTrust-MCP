
"""Repeatable labelled and unlabelled retrieval benchmark for FreshTrust-MCP.

Example (PowerShell):
  $env:FRESHTRUST_GITHUB_PAT = "<PAT entered locally>"
  python -m evaluation.benchmark_runner --repo owner/repository --visibility Private --dataset evaluation/friend_repo_dataset.json

The PAT is read from the process environment and is never written to
the benchmark output. Use relevant_files paths belonging to the repository.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agents.orchestrator import run_query
from evaluation.metrics import calculate_run_metrics


def _finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _mean(records, section, key):
    values = []

    for record in records:
        value = (
            record.get("metrics", {})
            .get(section, {})
            .get(key)
        )

        if _finite_number(value):
            values.append(float(value))

    return (
        round(statistics.mean(values), 4)
        if values else None
    )


def _percentile(values, percentile):
    if not values:
        return None

    ordered = sorted(values)
    index = max(
        0,
        min(
            len(ordered) - 1,
            math.ceil(percentile * len(ordered)) - 1,
        ),
    )

    return round(ordered[index], 4)


def _validate_dataset(dataset):
    if not isinstance(dataset, list) or not dataset:
        raise SystemExit(
            "The benchmark dataset must be a non-empty JSON list."
        )

    validated = []

    for index, item in enumerate(dataset, start=1):
        if not isinstance(item, dict):
            raise SystemExit(
                f"Dataset entry {index} must be a JSON object."
            )

        question = str(item.get("query", "")).strip()

        if not question:
            raise SystemExit(
                f"Dataset entry {index} has an empty query."
            )

        expected = item.get("relevant_files", [])

        if expected is None:
            expected = []

        if not isinstance(expected, (list, str)):
            raise SystemExit(
                f"Dataset entry {index}: relevant_files must be "
                "a list of paths or a comma-separated string."
            )

        if isinstance(expected, list):
            if any(
                not isinstance(path, str) or not path.strip()
                for path in expected
            ):
                raise SystemExit(
                    f"Dataset entry {index}: relevant_files contains "
                    "an invalid path."
                )

        validated.append({
            "id": str(item.get("id", f"Q{index:03d}")),
            "query": question,
            "relevant_files": expected,
        })

    return validated


def _safe_retrieved_files(provenance):
    """Return retrieved file paths without copying other provenance data."""
    files = []

    for row in provenance or []:
        if not row or not row[0]:
            continue

        files.append(str(row[0]))

    return files


def main():
    parser = argparse.ArgumentParser(
        description="Run a repeatable FreshTrust-MCP retrieval benchmark."
    )

    parser.add_argument(
        "--repo",
        required=True,
        help="GitHub repository in owner/repository form",
    )

    parser.add_argument(
        "--visibility",
        choices=("Public", "Private"),
        default="Public",
    )

    parser.add_argument(
        "--dataset",
        required=True,
        help="JSON list containing id, query and relevant_files",
    )

    parser.add_argument(
        "--top-k",
        type=int,
        default=5,
    )

    parser.add_argument(
        "--output",
        default="data/retrieval_benchmark_results.jsonl",
    )

    args = parser.parse_args()

    repo_parts = args.repo.strip().split("/")

    if (
        len(repo_parts) != 2
        or not all(part.strip() for part in repo_parts)
    ):
        raise SystemExit(
            "--repo must be in owner/repository form."
        )

    if args.top_k <= 0:
        raise SystemExit("--top-k must be greater than zero.")

    token = os.environ.get(
        "FRESHTRUST_GITHUB_PAT", ""
    ).strip()

    if args.visibility == "Private" and not token:
        raise SystemExit(
            "Set FRESHTRUST_GITHUB_PAT in your local shell before "
            "running a private-repository benchmark."
        )

    dataset_path = Path(args.dataset)

    if not dataset_path.is_file():
        raise SystemExit(
            f"Benchmark dataset not found: {dataset_path}"
        )

    try:
        raw_dataset = json.loads(
            dataset_path.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(
            f"Could not read benchmark dataset ({type(exc).__name__})."
        ) from None

    dataset = _validate_dataset(raw_dataset)

    repo_url = f"https://github.com/{args.repo}"
    records = []
    benchmark_started = time.perf_counter()

    for item in dataset:
        question_id = item["id"]
        question = item["query"]
        expected = item["relevant_files"]

        run_started = time.perf_counter()

        try:
            result = run_query(
                repo_url=repo_url,
                question=question,
                visibility=args.visibility,
                github_token=token,
                top_k=args.top_k,
            )

            answer = result.get("answer", "")
            provenance = result.get("provenance", [])
            freshness = result.get("freshness", [])
            latency = result.get("latency", {})

            if not isinstance(answer, str) or not answer.strip():
                raise RuntimeError(
                    "The pipeline returned an empty answer."
                )

            if not provenance:
                raise RuntimeError(
                    "The pipeline returned no provenance records."
                )

            metrics = calculate_run_metrics(
                answer=answer,
                provenance=provenance,
                freshness=freshness,
                latency=latency,
                expected_relevant_paths=expected,
                k=args.top_k,
            )

            elapsed = time.perf_counter() - run_started

            record = {
                "benchmark_id": question_id,
                "repo": args.repo,
                "query": question,
                "status": "success",
                "elapsed_seconds": round(elapsed, 4),
                "retrieved_files": _safe_retrieved_files(
                    provenance
                ),
                "expected_relevant_files": expected,
                "metrics": metrics,
                "retrieval_mode": result.get("retrieval_mode"),
                "embedding_mode": latency.get("embedding_mode"),
                "ranking_mode": latency.get("ranking_mode"),
            }

            retrieval_metrics = metrics["retrieval"]

            print(
                f"{question_id}: success | "
                f"P@{args.top_k}="
                f"{retrieval_metrics.get(f'precision_at_{args.top_k}')} | "
                f"R@{args.top_k}="
                f"{retrieval_metrics.get(f'recall_at_{args.top_k}')} | "
                f"MRR={retrieval_metrics.get('mrr')}"
            )

        except Exception as exc:
            record = {
                "benchmark_id": question_id,
                "repo": args.repo,
                "query": question,
                "status": "failed",
                "elapsed_seconds": round(
                    time.perf_counter() - run_started, 4
                ),
                "error_type": type(exc).__name__,
            }

            print(
                f"{question_id}: failed "
                f"({type(exc).__name__})"
            )

        records.append(record)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("a", encoding="utf-8") as handle:
        for record in records:
            record["recorded_at_utc"] = (
                datetime.now(timezone.utc).isoformat()
            )

            handle.write(
                json.dumps(record, ensure_ascii=False) + "\n"
            )

    successful_records = [
        record
        for record in records
        if record["status"] == "success"
    ]

    failed_records = [
        record
        for record in records
        if record["status"] == "failed"
    ]

    successful_durations = [
        record["elapsed_seconds"]
        for record in successful_records
        if _finite_number(record.get("elapsed_seconds"))
    ]

    successes = len(successful_records)
    total = len(records)

    print("\n=== Benchmark summary ===")
    print(f"Repository: {args.repo}")
    print(f"Completed: {successes}/{total}")
    print(f"Failed: {len(failed_records)}")

    print(
        f"Success rate: {100 * successes / total:.2f}%"
        if total else "Success rate: n/a"
    )

    print("\n--- Labelled retrieval quality ---")
    print(
        f"Mean Precision@{args.top_k}: "
        f"{_mean(successful_records, 'retrieval', f'precision_at_{args.top_k}')}"
    )
    print(
        f"Mean Recall@{args.top_k}: "
        f"{_mean(successful_records, 'retrieval', f'recall_at_{args.top_k}')}"
    )
    print(
        f"Mean MRR: "
        f"{_mean(successful_records, 'retrieval', 'mrr')}"
    )

    print("\n--- Similarity and retrieval diagnostics ---")
    print(
        "Mean semantic similarity proxy: "
        f"{_mean(successful_records, 'retrieval', 'mean_similarity_proxy')}"
    )
    print(
        "Mean file similarity proxy: "
        f"{_mean(successful_records, 'retrieval', 'mean_file_similarity_proxy')}"
    )
    print(
        "Mean BM25 query-term coverage (%): "
        f"{_mean(successful_records, 'retrieval', 'bm25_query_term_coverage_pct')}"
    )
    print(
        "Mean unique-document ratio (%): "
        f"{_mean(successful_records, 'retrieval', 'unique_document_ratio_pct')}"
    )
    print(
        "Mean retrieval redundancy (%): "
        f"{_mean(successful_records, 'retrieval', 'retrieval_redundancy_pct')}"
    )
    print(
        "Mean hybrid-added files: "
        f"{_mean(successful_records, 'retrieval', 'hybrid_added_vs_semantic_files')}"
    )
    print(
        "Mean hybrid-added share (%): "
        f"{_mean(successful_records, 'retrieval', 'hybrid_added_vs_semantic_pct')}"
    )

    zero_hit_values = [
        record["metrics"]["retrieval"]["bm25_zero_hit"]
        for record in successful_records
        if isinstance(
            record.get("metrics", {})
            .get("retrieval", {})
            .get("bm25_zero_hit"),
            bool,
        )
    ]

    print(
        "BM25 zero-hit rate (%): "
        f"{round(100 * sum(zero_hit_values) / len(zero_hit_values), 2)}"
        if zero_hit_values
        else "BM25 zero-hit rate (%): n/a"
    )

    print("\n--- Freshness diagnostics ---")
    print(
        "Mean freshness score: "
        f"{_mean(successful_records, 'freshness', 'mean_freshness_score')}"
    )
    print(
        "Mean freshness coverage (%): "
        f"{_mean(successful_records, 'freshness', 'freshness_coverage_pct')}"
    )
    print(
        "Mean stale-evidence ratio (%): "
        f"{_mean(successful_records, 'freshness', 'stale_evidence_ratio_pct')}"
    )

    print("\n--- Benchmark execution time ---")
    print(
        "Mean successful query time (s): "
        f"{round(statistics.mean(successful_durations), 4)}"
        if successful_durations
        else "Mean successful query time (s): n/a"
    )
    print(
        f"Median successful query time (s): "
        f"{round(statistics.median(successful_durations), 4)}"
        if successful_durations
        else "Median successful query time (s): n/a"
    )
    print(
        "P95 successful query time (s): "
        f"{_percentile(successful_durations, 0.95)}"
    )

    print(
        f"Total benchmark wall time: "
        f"{time.perf_counter() - benchmark_started:.2f}s"
    )
    print(f"Results appended to: {output}")


if __name__ == "__main__":
    main()
