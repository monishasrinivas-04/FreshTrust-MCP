"""Repeatable labelled retrieval benchmark for FreshTrust-MCP.

Example (PowerShell):
  $env:FRESHTRUST_GITHUB_PAT = "<PAT entered locally>"
  python -m evaluation.benchmark_runner --repo owner/repo --visibility Private --dataset evaluation/friend_repo_dataset.json

The PAT is read from the process environment and is never written to the
benchmark output. Use a dataset whose relevant_files paths belong to the
repository being tested.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path

from agents.orchestrator import run_query
from evaluation.metrics import calculate_run_metrics


def _mean(records, section, key):
    values = []
    for record in records:
        value = record.get("metrics", {}).get(section, {}).get(key)
        if isinstance(value, (int, float)):
            values.append(float(value))
    return round(statistics.mean(values), 4) if values else None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True, help="owner/repository")
    parser.add_argument(
        "--visibility", choices=("Public", "Private"), default="Public"
    )
    parser.add_argument(
        "--dataset", required=True,
        help="JSON list with id, query, and relevant_files for this repository",
    )
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument(
        "--output", default="data/retrieval_benchmark_results.jsonl"
    )
    args = parser.parse_args()

    if "/" not in args.repo or len(args.repo.split("/")) != 2:
        raise SystemExit("--repo must be in owner/repository form")

    token = os.environ.get("FRESHTRUST_GITHUB_PAT", "").strip()
    if args.visibility == "Private" and not token:
        raise SystemExit(
            "Set FRESHTRUST_GITHUB_PAT in your local shell before running "
            "a private-repository benchmark."
        )

    dataset_path = Path(args.dataset)
    dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
    if not isinstance(dataset, list) or not dataset:
        raise SystemExit("The benchmark dataset must be a non-empty JSON list.")

    repo_url = f"https://github.com/{args.repo}"
    records = []
    started = time.perf_counter()

    for index, item in enumerate(dataset, start=1):
        question_id = str(item.get("id", f"Q{index:03d}"))
        question = str(item.get("query", "")).strip()
        expected = item.get("relevant_files", [])

        if not question:
            print(f"Skipping {question_id}: empty query")
            continue

        run_started = time.perf_counter()
        try:
            result = run_query(
                repo_url=repo_url,
                question=question,
                visibility=args.visibility,
                github_token=token,
                top_k=args.top_k,
            )
            metrics = calculate_run_metrics(
                answer=result.get("answer", ""),
                provenance=result.get("provenance", []),
                freshness=result.get("freshness", []),
                latency=result.get("latency", {}),
                expected_relevant_paths=expected,
                k=args.top_k,
            )
            retrieved = [
                row[0] for row in result.get("provenance", [])
                if row and row[0]
            ]
            record = {
                "benchmark_id": question_id,
                "repo": args.repo,
                "query": question,
                "status": "success",
                "elapsed_seconds": round(time.perf_counter() - run_started, 4),
                "retrieved_files": retrieved,
                "expected_relevant_files": expected,
                "metrics": metrics,
                "retrieval_mode": result.get("retrieval_mode"),
                "embedding_mode": result.get("latency", {}).get("embedding_mode"),
                "ranking_mode": result.get("latency", {}).get("ranking_mode"),
            }
            print(
                f"{question_id}: success | "
                f"P@{args.top_k}={metrics['retrieval'].get(f'precision_at_{args.top_k}')} | "
                f"R@{args.top_k}={metrics['retrieval'].get(f'recall_at_{args.top_k}')} | "
                f"MRR={metrics['retrieval'].get('mrr')}"
            )
        except Exception as exc:
            record = {
                "benchmark_id": question_id,
                "repo": args.repo,
                "query": question,
                "status": "failed",
                "elapsed_seconds": round(time.perf_counter() - run_started, 4),
                "error_type": type(exc).__name__,
            }
            print(f"{question_id}: failed ({type(exc).__name__})")

        records.append(record)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("a", encoding="utf-8") as handle:
        for record in records:
            record["recorded_at_utc"] = datetime.now(timezone.utc).isoformat()
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    successes = sum(record["status"] == "success" for record in records)
    total = len(records)
    successful_records = [
        record for record in records if record["status"] == "success"
    ]

    print("\n=== Benchmark summary ===")
    print(f"Repository: {args.repo}")
    print(f"Completed: {successes}/{total}")
    print(f"Success rate: {100 * successes / total:.2f}%" if total else "Success rate: n/a")
    print(f"Mean Precision@{args.top_k}: {_mean(successful_records, 'retrieval', f'precision_at_{args.top_k}')}")
    print(f"Mean Recall@{args.top_k}: {_mean(successful_records, 'retrieval', f'recall_at_{args.top_k}')}")
    print(f"Mean MRR: {_mean(successful_records, 'retrieval', 'mrr')}")
    print(f"Mean semantic similarity proxy: {_mean(successful_records, 'retrieval', 'mean_similarity_proxy')}")
    print(f"Total benchmark time: {time.perf_counter() - started:.2f}s")
    print(f"Results appended to: {output}")


if __name__ == "__main__":
    main()
