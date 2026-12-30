
"""FreshTrust-MCP application. Public repositories are anonymous; private repositories use a request-scoped PAT."""

from __future__ import annotations
import queue
import hashlib
import html
import hmac
import logging
import os
import time
import threading
import webbrowser
from datetime import datetime, timezone
from pathlib import Path

import gradio as gr
from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from urllib.parse import parse_qs
import uvicorn
import math
import plotly.graph_objects as go

from agents.orchestrator import run_query
from agents.dependency_scan import run_dependency_scan
from agents.osv_report import format_osv_report as _format_osv_report
from evaluation.metrics import (
    calculate_run_metrics,
    record_execution,
    record_human_review,
    dashboard_summary,
)
from mcp_layer.github_client import (
    GitHubMCPClient,
    GitHubMCPAuthenticationRequired,
    GitHubPATAuthenticationFailed,
    close_public_mcp,
)
from security.redaction import redact
from security.email_approval import (
    create_pending_approval, send_approval_email, get_approval_page,
    decide_approval, consume_approved_request, mark_email_failed,
)

# --------------------------------------------------
# Duplicate repository-analysis submission guard
# --------------------------------------------------

_ANALYSIS_SUBMISSION_LOCK = threading.Lock()
_ANALYSIS_SUBMISSIONS = {}
_ANALYSIS_DUPLICATE_WINDOW_SECONDS = 3.0


def _claim_analysis_submission(session_hash, fingerprint):
    """Claim a submission for one Gradio session and request fingerprint."""

    now = time.monotonic()
    key = (str(session_hash), fingerprint)

    with _ANALYSIS_SUBMISSION_LOCK:
        expired = [
            existing_key
            for existing_key, entry in _ANALYSIS_SUBMISSIONS.items()
            if (
                not entry["active"]
                and now - entry["started_at"]
                >= _ANALYSIS_DUPLICATE_WINDOW_SECONDS
            )
        ]

        for existing_key in expired:
            _ANALYSIS_SUBMISSIONS.pop(existing_key, None)

        existing = _ANALYSIS_SUBMISSIONS.get(key)

        if existing is not None:
            if (
                existing["active"]
                or now - existing["started_at"]
                < _ANALYSIS_DUPLICATE_WINDOW_SECONDS
            ):
                return False, key

        _ANALYSIS_SUBMISSIONS[key] = {
            "started_at": now,
            "active": True,
        }

        return True, key


def _release_analysis_submission(key):
    """Mark a claimed submission as completed."""

    with _ANALYSIS_SUBMISSION_LOCK:
        entry = _ANALYSIS_SUBMISSIONS.get(key)

        if entry is not None:
            entry["active"] = False


def _duplicate_submission_response():
    """Keep all existing UI outputs unchanged except the status message."""

    response = [gr.update() for _ in range(18)]
    response[8] = (
        "Duplicate submission ignored. This repository question is already "
        "running or was submitted moments ago. No execution trial was recorded."
    )

    return tuple(response)

# --------------------------------------------------
# 1. CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / ".env", override=False)

DEFAULT_TOP_K = 5

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("FreshTrust-MCP")


# --------------------------------------------------
# 2. ERROR DIAGNOSTICS
# --------------------------------------------------

def describe_error(error, depth=0):
    indent = "  " * depth

    try:
        message = redact(str(error))[:500]
    except Exception:
        message = "Error details unavailable."

    details = [f"{indent}{type(error).__name__}: {message}"]

    nested_errors = getattr(error, "exceptions", None)

    if nested_errors:
        for child in nested_errors:
            details.extend(describe_error(child, depth + 1))
    elif error.__cause__ is not None:
        details.extend(describe_error(error.__cause__, depth + 1))

    return details


# --------------------------------------------------
# 4. REPOSITORY VISIBILITY
# --------------------------------------------------

def toggle_repository_mode(visibility):
    if visibility == "Private":
        return (
            gr.update(visible=False, value=""),
            gr.update(visible=True, value=None, choices=[]),
            gr.update(visible=True, value=""),
            gr.update(visible=True),
            "Private mode: use a PAT with access to the repository and permission to read the GitHub owner email (classic PAT: user:email; fine-grained PAT: Email addresses read). Organization repositories also require the PAT user to be an active org owner.",
        )
    return (
        gr.update(visible=True, value=""),
        gr.update(visible=False, value=None, choices=[]),
        gr.update(visible=False, value=""),
        gr.update(visible=False),
        "Public mode: enter the repository URL. Access is anonymous; no login, OAuth, PAT, or admin key is required.",
    )


def discover_private_repositories(github_token):
    token_value = (github_token or "").strip()
    if not token_value:
        return (
            gr.update(choices=[], value=None),
            "Enter your GitHub Personal Access Token before discovering repositories.",
        )

    try:
        repositories = GitHubMCPClient.discover_repositories(token_value)
        choices = [item["full_name"] for item in repositories]

        if not choices:
            return (
                gr.update(choices=[], value=None),
                "No private repositories were returned for this token. "
                "Check its repository permissions and organization access.",
            )

        return (
            gr.update(choices=choices, value=None),
            f"Found **{len(choices)}** accessible private repositories. Select one below.",
        )
    except GitHubPATAuthenticationFailed:
        raise
    except Exception as exc:
         logger.exception("Private repository discovery failed")

    return(
            gr.update(choices=[], value=None),
            "Repository discovery failed. Verify the PAT permissions and Docker "
            "GitHub MCP Server connection, then try again.",
        )


def _token_fingerprint(token):
    return hashlib.sha256((token or "").strip().encode("utf-8")).hexdigest()

def request_private_email_approval(github_token, private_repository, question):
    """Verify PAT access and resolve the repository owner's eligible GitHub email without reading files."""
    token_value = (github_token or "").strip()
    selected = (private_repository or "").strip()
    if not token_value:
        return None, "Enter your GitHub PAT first."
    if not selected or "/" not in selected:
        return None, "Select a private repository first."
    if not question or not question.strip():
        return None, "Enter your question before requesting approval."

    try:
        # This checks the PAT's repository access using repository metadata only.
        # No source files are retrieved before the email approval is granted.
        repositories = GitHubMCPClient.discover_repositories(token_value)
        accessible = {item.get("full_name", "").casefold() for item in repositories}
        if selected.casefold() not in accessible:
            return None, (
                "The selected repository is not accessible with this PAT. "
                "No repository contents were retrieved and no email was sent."
            )

        # Resolve the owner/admin email from GitHub using this PAT; no email
        # address is supplied by the UI or stored in server-side mapping config.
        approver_email = GitHubMCPClient.get_repository_owner_email(
            token_value, selected
        )

        request_id, raw_token = create_pending_approval(
            approver_email=approver_email,
            repository=selected,
            question=question,
            pat_fingerprint=_token_fingerprint(token_value),
        )
        try:
            send_approval_email(approver_email, selected, question, raw_token)
        except Exception:
            mark_email_failed(request_id)
            raise

        request_context = {
            "request_id": request_id,
            "repository": selected,
            "question": question.strip(),
            "token_fingerprint": _token_fingerprint(token_value),
        }
        return request_context, (
            f"**GitHub owner/admin approval email sent to `{approver_email}`.** "
            f"The recipient must explicitly approve or reject access to `{selected}`. "
            "The link expires in 10 minutes. After approval, return here and "
            "click **Analyze repository**. No repository files have been retrieved yet."
        )
    except Exception as exc:
        # Redact before logging/displaying; never expose the PAT.
        safe_error = redact(str(exc))[:350]
        logger.warning(
            "Private email approval request failed (%s): %s",
            type(exc).__name__,
            safe_error,
        )
        return None, (
            "Could not send the approval request. No repository files were retrieved. "
            f"**Details:** `{safe_error}`"
        )


def invalidate_private_consent(visibility="Private"):
    """Invalidate private approval after an input change; keep public mode quiet."""
    if visibility == "Private":
        return None, gr.update(
            value="Request changed. Send a new email approval request before analyzing.",
            visible=True,
        )
    return None, gr.update(value="", visible=False)


def _approval_html(title: str, message: str, token: str = "", show_actions: bool = False):
    actions = ""
    if show_actions:
        action_url = f"/email-approval/{token}/decision"
        actions = (
            f'<form method="post" action="{action_url}" style="display:flex;gap:12px;margin-top:24px">'
            '<button name="decision" value="approved" style="padding:12px 20px;background:#16a34a;color:white;border:0;border-radius:8px;font-weight:bold">Approve access</button>'
            '<button name="decision" value="rejected" style="padding:12px 20px;background:#dc2626;color:white;border:0;border-radius:8px;font-weight:bold">Reject access</button>'
            '</form>'
        )
    return (
        '<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"></head>'
        '<body style="font-family:Arial,sans-serif;background:#0b1020;color:#f8fafc;padding:32px">'
        '<main style="max-width:640px;margin:40px auto;background:#1e293b;padding:28px;border-radius:14px">'
        f'<h2>FreshTrust-MCP</h2><h3>{title}</h3><p>{message}</p>{actions}'
        '</main></body></html>'
    )


# --------------------------------------------------
# 5. EVALUATION DISPLAY HELPERS
# --------------------------------------------------

def _is_missing(value):
    """Return True for null-like values without treating valid zero/False as missing."""
    if value is None:
        return True
    if isinstance(value, str):
        return value.strip().casefold() in {"", "null", "none", "nan", "n/a"}
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return True
    return False


def _clean_cell(value):
    """Prevent Python/JSON nulls from appearing literally in Gradio tables."""
    return "" if _is_missing(value) else value


def _metric_rows(metrics):
    rows = []
    sections = [
        ("Retrieval", metrics.get("retrieval", {})),
        ("Freshness", metrics.get("freshness", {})),
        ("Response grounding", metrics.get("response", {})),
        ("Latency", metrics.get("latency", {})),
    ]
    labelled = metrics.get("retrieval", {}).get("labelled_evaluation", False)
    unlabelled_metrics = {"precision_at_5", "recall_at_5", "mrr"}
    for section, values in sections:
        if not isinstance(values, dict):
            continue
        for key, value in values.items():
            if _is_missing(value):
                continue
            if key in unlabelled_metrics and not labelled:
                continue
            display = round(value, 4) if isinstance(value, float) else value
            rows.append([section, key.replace("_", " ").title(), display])
    return rows


def _metric_summary_markdown(metrics):
    """Show only metrics that were actually measured in this run."""
    retrieval = metrics.get("retrieval", {})
    sections = [
        ("Retrieval", metrics.get("retrieval", {}), [
            ("Retrieved unique files", "retrieved_unique_files", ""),
            ("Mean similarity proxy", "mean_similarity_proxy", ""),
            ("Top-1 similarity proxy", "top1_similarity_proxy", ""),
            ("Precision@5", "precision_at_5", ""),
            ("Recall@5", "recall_at_5", ""),
            ("MRR", "mrr", ""),
        ]),
        ("Freshness", metrics.get("freshness", {}), [
            ("Mean source freshness", "mean_freshness_score", ""),
            ("Freshness coverage", "freshness_coverage_pct", "%"),
            ("Recent sources", "recent_sources_pct", "%"),
        ]),
        ("Response grounding", metrics.get("response", {}), [
            ("Citation provenance precision", "citation_provenance_precision_pct", "%"),
        ]),
        ("Latency", metrics.get("latency", {}), [
            ("End-to-end latency", "total_seconds", " s"),
        ]),
    ]
    lines = ["### Measured results"]
    for title, values, fields in sections:
        if not isinstance(values, dict):
            continue
        present = []
        for label, key, suffix in fields:
            value = values.get(key)
            if _is_missing(value):
                continue
            if key in {"precision_at_5", "recall_at_5", "mrr"} and not retrieval.get("labelled_evaluation", False):
                continue
            if isinstance(value, float):
                value = round(value, 4)
            present.append(f"**{label}:** {value}{suffix}")
        if present:
            lines.append(f"**{title}** — " + " · ".join(present))
    return "\n\n".join(lines) if len(lines) > 1 else ""


def _results_overview_html(metrics):
    """Compact summary containing only existing, non-null metrics."""
    retrieval = metrics.get("retrieval", {})
    freshness = metrics.get("freshness", {})
    latency_data = metrics.get("latency", {})
    candidates = [
        ("Files retrieved", retrieval.get("retrieved_unique_files"), ""),
        ("Mean similarity proxy", retrieval.get("mean_similarity_proxy"), ""),
        ("Mean source freshness", freshness.get("mean_freshness_score"), ""),
        ("End-to-end time", latency_data.get("total_seconds"), " s"),
    ]
    cards = []
    for label, value, suffix in candidates:
        if _is_missing(value):
            continue
        if isinstance(value, float):
            value = round(value, 3)
        cards.append(
            '<div class="ft-result-card">'
            f'<div class="ft-result-label">{html.escape(label)}</div>'
            f'<div class="ft-result-value">{html.escape(str(value))}{suffix}</div>'
            '</div>'
        )
    if not cards:
        return ""
    return '<div class="ft-results-grid">' + "".join(cards) + '</div>'


def _row_value(row, index, key=None):
    if isinstance(row, dict):
        return row.get(key) if key else None
    if isinstance(row, (list, tuple)) and len(row) > index:
        return row[index]
    return None


def _normalise_provenance(provenance):
    """Normalize the existing provenance table rows; do not derive new scores."""
    normalized = []
    for row in provenance or []:
        if isinstance(row, dict):
            values = [row.get("file"), row.get("lines"), row.get("similarity"),
                      row.get("commit_sha"), row.get("source_url")]
        elif isinstance(row, (list, tuple)):
            values = list(row[:5]) + [None] * max(0, 5 - len(row))
        else:
            continue
        if _is_missing(values[0]):
            continue
        normalized.append([_clean_cell(v) for v in values])
    return normalized


def _normalise_freshness(freshness_rows):
    normalized = []
    for row in freshness_rows or []:
        if isinstance(row, dict):
            values = [row.get("file"), row.get("age_hours"), row.get("freshness_score"),
                      row.get("status"), row.get("commit_sha")]
        elif isinstance(row, (list, tuple)):
            values = list(row[:5]) + [None] * max(0, 5 - len(row))
        else:
            continue
        if _is_missing(values[0]):
            continue
        normalized.append([_clean_cell(v) for v in values])
    return normalized


def _build_evidence_graph(provenance_rows, freshness_rows):
    """Create a 3D repository-to-retrieved-file graph from actual provenance rows."""
    provenance_rows = _normalise_provenance(provenance_rows)
    freshness_rows = _normalise_freshness(freshness_rows)
    if not provenance_rows:
        return go.Figure().update_layout(
            template="plotly_dark", title="No retrieved file evidence available",
            annotations=[{"text": "No file-level provenance was returned for this run.",
                          "xref": "paper", "yref": "paper", "x": 0.5, "y": 0.5,
                          "showarrow": False}],
            height=560,
        ), []

    freshness_by_file = {str(row[0]): row for row in freshness_rows}
    count = len(provenance_rows)
    node_details = []
    file_x, file_y, file_z, file_text, file_custom = [], [], [], [], []
    edge_x, edge_y, edge_z = [], [], []

    # Coordinates are a visual layout only; they do not encode invented metrics.
    for index, row in enumerate(provenance_rows):
        angle = (2 * math.pi * index / max(count, 1))
        radius = 2.2 + (0.35 * (index % 2))
        x = radius * math.cos(angle)
        y = radius * math.sin(angle)
        z = ((index % 3) - 1) * 0.65
        file_path, line_ref, similarity, commit_sha, source_url = row
        fresh = freshness_by_file.get(str(file_path), [])
        age = fresh[1] if len(fresh) > 1 else ""
        freshness_score = fresh[2] if len(fresh) > 2 else ""
        freshness_status = fresh[3] if len(fresh) > 3 else ""
        detail = {
            "file": file_path,
            "lines": line_ref,
            "similarity": similarity,
            "commit_sha": commit_sha,
            "source_url": source_url,
            "age_hours": age,
            "freshness_score": freshness_score,
            "freshness_status": freshness_status,
        }
        node_details.append(detail)
        file_x.append(x); file_y.append(y); file_z.append(z)
        label = str(file_path)
        hover_parts = [f"<b>{html.escape(label)}</b>"]
        for name, value in [("Similarity", similarity), ("Lines", line_ref),
                            ("Freshness score", freshness_score), ("Age (hours)", age),
                            ("Status", freshness_status), ("Commit", commit_sha)]:
            if not _is_missing(value):
                hover_parts.append(f"{name}: {html.escape(str(value))}")
        file_text.append("<br>".join(hover_parts))
        file_custom.append(index)
        edge_x.extend([0, x, None]); edge_y.extend([0, y, None]); edge_z.extend([0, z, None])

    fig = go.Figure()
    fig.add_trace(go.Scatter3d(
        x=edge_x, y=edge_y, z=edge_z, mode="lines",
        line=dict(color="rgba(110,140,180,0.45)", width=3),
        hoverinfo="skip", name="Retrieved from repository",
    ))
    fig.add_trace(go.Scatter3d(
        x=[0], y=[0], z=[0], mode="markers+text",
        marker=dict(size=17, color="#8b5cf6", symbol="diamond", line=dict(width=1, color="#ddd6fe")),
        text=["Repository"], textposition="bottom center",
        hovertemplate="<b>Repository</b><extra></extra>", name="Repository",
    ))

    similarities = []
    for item in node_details:
        value = item.get("similarity")
        try:
            similarities.append(float(value) if not _is_missing(value) else None)
        except (TypeError, ValueError):
            similarities.append(None)
    freshness_values = []
    for item in node_details:
        value = item.get("freshness_score")
        try:
            freshness_values.append(float(value) if not _is_missing(value) else None)
        except (TypeError, ValueError):
            freshness_values.append(None)

    marker = dict(size=9, color="#22d3ee", line=dict(width=1, color="#cffafe"))
    if any(value is not None for value in freshness_values):
        marker.update(color=[v if v is not None else 0 for v in freshness_values],
                      colorscale="Viridis", showscale=True,
                      colorbar=dict(title="Freshness score"))
    if any(value is not None for value in similarities):
        marker["size"] = [8 + (max(0.0, min(1.0, v)) * 8) if v is not None else 8
                          for v in similarities]
    fig.add_trace(go.Scatter3d(
        x=file_x, y=file_y, z=file_z, mode="markers+text",
        marker=marker, text=[str(row[0]) for row in provenance_rows],
        textposition="top center", customdata=file_custom,
        hovertext=file_text, hovertemplate="%{hovertext}<extra></extra>",
        name="Retrieved files",
    ))
    fig.update_layout(
        template="plotly_dark", height=600,
        margin=dict(l=0, r=0, t=35, b=0),
        title="Repository evidence network",
        scene=dict(xaxis=dict(visible=False), yaxis=dict(visible=False),
                   zaxis=dict(visible=False), bgcolor="#0b1020",
                   aspectmode="data"),
        paper_bgcolor="#0b1020", plot_bgcolor="#0b1020",
        legend=dict(orientation="h", y=-0.04),
    )
    return fig, node_details


def _build_freshness_chart(freshness_rows):
    rows = _normalise_freshness(freshness_rows)
    usable = []
    for row in rows:
        # The display rows contain file, age in hours, score, status, SHA.
        if _is_missing(row[1]) and _is_missing(row[2]):
            continue
        usable.append(row)
    if not usable:
        return go.Figure().update_layout(
            template="plotly_dark", title="Source freshness",
            annotations=[{"text": "No timestamp or freshness score was returned.",
                          "xref": "paper", "yref": "paper", "x": 0.5, "y": 0.5,
                          "showarrow": False}], height=380)
    fig = go.Figure()
    scores = [float(row[2]) if not _is_missing(row[2]) else None for row in usable]
    fig.add_trace(go.Bar(
        x=[str(row[0]) for row in usable], y=scores,
        marker_color="#22c55e", name="Freshness score",
        customdata=[[row[1], row[3]] for row in usable],
        hovertemplate="%{x}<br>Freshness score: %{y}<br>Age (hours): %{customdata[0]}<br>Status: %{customdata[1]}<extra></extra>",
    ))
    fig.update_layout(template="plotly_dark", title="Source freshness by retrieved file",
                      height=380, yaxis_title="Freshness score", xaxis_title="Retrieved file",
                      paper_bgcolor="#0b1020", plot_bgcolor="#0b1020")
    fig.update_xaxes(tickangle=-30)
    return fig


def _build_retrieval_chart(provenance_rows):
    rows = _normalise_provenance(provenance_rows)
    usable = []
    for rank, row in enumerate(rows, start=1):
        try:
            score = float(row[2]) if not _is_missing(row[2]) else None
        except (TypeError, ValueError):
            score = None
        if score is not None:
            usable.append((rank, row[0], score))
    if not usable:
        return go.Figure().update_layout(
            template="plotly_dark", title="Retrieval ranking",
            annotations=[{"text": "No similarity scores were returned.",
                          "xref": "paper", "yref": "paper", "x": 0.5, "y": 0.5,
                          "showarrow": False}], height=380)
    fig = go.Figure(go.Bar(
        x=[item[2] for item in usable], y=[str(item[1]) for item in usable],
        orientation="h", marker_color="#818cf8",
        customdata=[[item[0]] for item in usable],
        hovertemplate="%{y}<br>Similarity: %{x}<br>Retrieved position: %{customdata[0]}<extra></extra>",
    ))
    fig.update_layout(template="plotly_dark", title="Retrieved file similarity ranking",
                      height=max(340, 55 * len(usable)), xaxis_title="Similarity score",
                      yaxis_title="Retrieved file", yaxis=dict(autorange="reversed"),
                      paper_bgcolor="#0b1020", plot_bgcolor="#0b1020")
    return fig


def _build_latency_chart(latency_rows):
    usable = [(str(row[0]), float(row[1])) for row in (latency_rows or [])
              if len(row) >= 2 and not _is_missing(row[0]) and not _is_missing(row[1])]
    if not usable:
        return go.Figure().update_layout(
            template="plotly_dark", title="Pipeline latency",
            annotations=[{"text": "No latency measurements were returned.",
                          "xref": "paper", "yref": "paper", "x": 0.5, "y": 0.5,
                          "showarrow": False}], height=360)
    fig = go.Figure(go.Bar(x=[v for _, v in usable], y=[k for k, _ in usable],
                           orientation="h", marker_color="#38bdf8"))
    fig.update_layout(template="plotly_dark", title="Measured pipeline latency",
                      height=max(320, 45 * len(usable)), xaxis_title="Seconds",
                      paper_bgcolor="#0b1020", plot_bgcolor="#0b1020")
    return fig


def _selected_evidence_details(selected_file, node_details):
    """Show details for the selected retrieved file."""
    if _is_missing(selected_file):
        return ""
    item = next((entry for entry in (node_details or [])
                 if str(entry.get("file")) == str(selected_file)), None)
    if item is None:
        return ""
    labels = [
        ("File", "file"), ("Lines", "lines"), ("Similarity", "similarity"),
        ("Freshness score", "freshness_score"), ("Age (hours)", "age_hours"),
        ("Freshness status", "freshness_status"), ("Commit SHA", "commit_sha"),
        ("Source URL", "source_url"),
    ]
    lines = ["### Selected evidence file"]
    for label, key in labels:
        value = item.get(key)
        if _is_missing(value):
            continue
        safe_value = html.escape(str(value))
        if key == "source_url" and str(value).startswith(("https://", "http://")):
            safe_value = f"[{safe_value}]({safe_value})"
        lines.append(f"- **{label}:** {safe_value}")
    return "\n".join(lines)

def _history_rows():
    summary = dashboard_summary()

    rows = [
        ["Runs recorded", summary.get("runs_recorded")],
        ["Success rate (%)", summary.get("success_rate_pct")],
        ["Failures", summary.get("failure_count")],
        ["Median end-to-end (s)", summary.get("median_end_to_end_seconds")],
        ["P95 end-to-end (s)", summary.get("p95_end_to_end_seconds")],
        ["Human reviews", summary.get("human_reviews")],
        ["Mean human quality rating (1-5)", summary.get("mean_human_quality_rating")],
        ["Human-verified grounded (%)", summary.get("human_grounded_pct")],
        ["Human-verified complete (%)", summary.get("human_complete_pct")],
    ]
    return [[label, _clean_cell(value)] for label, value in rows if not _is_missing(value)]


# --------------------------------------------------
# 6. REPOSITORY ANALYSIS
# --------------------------------------------------

def _ask_impl(
    public_repo_url,
    visibility,
    github_token,
    private_repository,
    question,
    expected_relevant_files,
    private_approval,
    progress=None,
    progress_callback=None,
):
    run_started = time.perf_counter()

    if visibility == "Private":
        selected = (private_repository or "").strip()
        if not selected or "/" not in selected:
            return (
                "Enter your PAT, discover repositories, and select a private repository.",
                [], [], [], [], "", "", _history_rows(), "Repository selection required", None,
                gr.update(visible=False),
                go.Figure(), [], gr.update(choices=[], value=None), go.Figure(), go.Figure(), go.Figure(), "",
            )
        repo_key = f"https://github.com/{selected}"
    else:
        repo_key = (public_repo_url or "").strip()
        if not repo_key:
            return (
                "Please enter a public GitHub repository URL.",
                [], [], [], [], "", "", _history_rows(), "Not run", private_approval,
                gr.update(visible=False),
                go.Figure(), [], gr.update(choices=[], value=None), go.Figure(), go.Figure(), go.Figure(), "",
            )

    if not question or not question.strip():
        return (
            "Please enter a question about the repository.",
            [], [], [], [], "", "", _history_rows(), "Not run", private_approval,
            gr.update(visible=False),
            go.Figure(), [], gr.update(choices=[], value=None), go.Figure(), go.Figure(), go.Figure(), "",
        )

    if visibility == "Private" and not (github_token and github_token.strip()):
        return (
            "A GitHub Personal Access Token is required for private repositories.",
            [], [], [], [], "", "", _history_rows(), "Authentication required", None,
            gr.update(visible=False),
            go.Figure(), [], gr.update(choices=[], value=None), go.Figure(), go.Figure(), go.Figure(), "",
        )

    if visibility == "Private":
        valid_request = (
            isinstance(private_approval, dict)
            and private_approval.get("request_id")
            and private_approval.get("repository") == selected
            and private_approval.get("question") == question.strip()
            and hmac.compare_digest(
                private_approval.get("token_fingerprint", ""),
                _token_fingerprint(github_token),
            )
        )
        if not valid_request or not consume_approved_request(
            private_approval.get("request_id", "") if isinstance(private_approval, dict) else "",
            selected, question.strip(), _token_fingerprint(github_token),
        ):
            return (
                "Email approval is still required, has expired, or does not match this request. Check your email and approve the exact repository request before analyzing.",
                [], [], [], [], "",
                "", _history_rows(), "Email approval required", None,
                gr.update(visible=False),
                go.Figure(), [], gr.update(choices=[], value=None), go.Figure(), go.Figure(), go.Figure(), "",
            )

    try:
        logger.info(
            "Starting repository analysis. Visibility: %s",
            visibility,
        )

        token_to_use = (
            github_token.strip()
            if visibility == "Private" and github_token
            else ""
        )

        def report_progress(completed, total, description):
            if progress_callback is not None:
                progress_callback(
                    completed,
                    total,
                    description,
                )
            elif progress is not None:
                progress(
                    (completed, total),
                    desc=description,
                    unit="stages",
                )

        result = run_query(
            repo_url=repo_key,
            question=question.strip(),
            visibility=visibility,
            github_token=token_to_use,
            top_k=DEFAULT_TOP_K,
            progress_callback=report_progress,
        )
        

        answer_text = result.get("answer", "")

        if not answer_text or not answer_text.strip():
            raise RuntimeError(
                "The analysis pipeline completed without generating an answer."
            )

        provenance = result.get("provenance", [])
        freshness = result.get("freshness", [])
        latency_data = result.get("latency", {})

        if not provenance:
            raise RuntimeError(
                "The repository was retrieved, but no ranked evidence was available. "
                "The analysis cannot be counted as a successful retrieval."
            )

        elapsed = time.perf_counter() - run_started
        latency_data["ui_end_to_end_seconds"] = elapsed

        metrics = calculate_run_metrics(
            answer=answer_text,
            provenance=provenance,
            freshness=freshness,
            latency=latency_data,
            expected_relevant_paths=expected_relevant_files,
            k=DEFAULT_TOP_K,
        )

        record_execution(
            repo_key=repo_key,
            success=True,
            elapsed_seconds=elapsed,
            metrics=metrics,
            retrieval_mode=result.get("retrieval_mode", "unknown"),
        )

        latency_rows = [
            [key.replace("_", " ").title(), round(float(value), 4)]
            for key, value in latency_data.items()
            if key.endswith("_seconds")
            and isinstance(value, (int, float))
            and not isinstance(value, bool)
            and math.isfinite(float(value))
            and float(value) >= 0
        ]

        # Convert commit timestamps to age in hours for display.
        # This is source recency, not retrieval accuracy.
        freshness_display = []
        now = datetime.now(timezone.utc)

        for row in freshness:
            if not row:
                continue

            timestamp = row[1] if len(row) > 1 else None
            age_hours = None

            if timestamp:
                try:
                    parsed = datetime.fromisoformat(
                        str(timestamp).replace("Z", "+00:00")
                    )

                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=timezone.utc)

                    age_hours = round(
                        max(
                            0.0,
                            (
                                now - parsed.astimezone(timezone.utc)
                            ).total_seconds() / 3600,
                        ),
                        2,
                    )
                except (TypeError, ValueError):
                    age_hours = None

            freshness_display.append([
                _clean_cell(row[0]),
                _clean_cell(age_hours),
                _clean_cell(row[2] if len(row) > 2 else None),
                _clean_cell(row[3] if len(row) > 3 else None),
                _clean_cell(row[4] if len(row) > 4 else None),
            ])

        provenance_display = _normalise_provenance(provenance)
        freshness_display = _normalise_freshness(freshness_display)
        evidence_figure, evidence_nodes = _build_evidence_graph(
            provenance_display, freshness_display
        )

        status_parts = ["Success"]
        retrieval_mode = result.get("retrieval_mode")
        model_name = result.get("model")
        if not _is_missing(retrieval_mode):
            status_parts.append(f"{retrieval_mode} retrieval")
        if not _is_missing(model_name):
            status_parts.append(str(model_name))
        status = " · ".join(status_parts)

        logger.info("Repository analysis completed successfully.")

        return (
            answer_text,
            provenance_display,
            freshness_display,
            latency_rows,
            _metric_rows(metrics),
            _metric_summary_markdown(metrics),
            _results_overview_html(metrics),
            _history_rows(),
            status,
            None,
            gr.update(visible=True),
            evidence_figure,
            evidence_nodes,
            gr.update(choices=[item["file"] for item in evidence_nodes], value=None),
            _build_retrieval_chart(provenance),
            _build_freshness_chart(freshness_display),
            _build_latency_chart(latency_rows),
            "",
        )

    except GitHubPATAuthenticationFailed as exc:
        # Invalid/expired PAT is an authentication issue, not an analysis trial.
        safe_error = redact(str(exc))[:350]

        logger.warning(
            "Private repository analysis skipped due to PAT authentication failure."
        )

        error_message = (
            "### Authentication failed\n\n"
            f"{safe_error}\n\n"
            "This attempt is excluded from execution statistics. "
            "Verify your PAT and request approval again."
        )

        return (
            error_message,
            [], [], [], [], "", "", _history_rows(),
            "Authentication not counted", None,
            gr.update(visible=False),
            go.Figure(), [], gr.update(choices=[], value=None),
            go.Figure(), go.Figure(), go.Figure(), "",
        )

    except Exception as exc:
        elapsed = time.perf_counter() - run_started

        authentication_rejection = (
            visibility == "Private"
            and isinstance(
                exc,
                (
                    GitHubPATAuthenticationFailed,
                    GitHubMCPAuthenticationRequired,
                ),
            )
        )

        if authentication_rejection:
            # Authentication rejection is not a retrieval/system failure and
            # must not affect historical execution reliability statistics.
            logger.info(
                "Excluded private analysis attempt from reliability metrics: "
                "GitHub authentication was rejected."
            )
        else:
            record_execution(
                repo_key=repo_key or "invalid-repository",
                success=False,
                elapsed_seconds=elapsed,
                error_type=type(exc).__name__,
            )

        error_details = "\n".join(describe_error(exc))
        logger.error("Repository analysis failed:\n%s", error_details)

        error_message = (
            "### Repository analysis failed\n\n"
            "```text\n"
            + f"{error_details[:2000]}\n"
            + "```\n\n"
            "Check the application terminal for diagnostic details."
        )

        return (
            error_message,
            [], [], [], [], "", "", _history_rows(), "Failed", None,
            gr.update(visible=False),
            go.Figure(), [], gr.update(choices=[], value=None), go.Figure(), go.Figure(), go.Figure(), "",
        )

def ask(
    public_repo_url,
    visibility,
    github_token,
    private_repository,
    question,
    expected_relevant_files,
    private_approval,
    request: gr.Request = None,
    progress=gr.Progress(),
):
    """
    Prevent accidental duplicate submissions within one Gradio session.

    The existing analysis implementation remains in _ask_impl().
    """

    session_hash = getattr(request, "session_hash", None)

    if not session_hash:
        return _ask_impl(
            public_repo_url,
            visibility,
            github_token,
            private_repository,
            question,
            expected_relevant_files,
            private_approval,
            progress=progress,
        )

    repository_key = (
        (private_repository or "").strip()
        if visibility == "Private"
        else (public_repo_url or "").strip()
    )

    fingerprint_input = "\0".join(
        [
            str(visibility or ""),
            repository_key,
            str(question or "").strip(),
            str(expected_relevant_files or "").strip(),
        ]
    )

    fingerprint = hashlib.sha256(
        fingerprint_input.encode("utf-8")
    ).hexdigest()

    claimed, submission_key = _claim_analysis_submission(
        session_hash,
        fingerprint,
    )

    if not claimed:
        logger.info(
            "Duplicate repository analysis submission suppressed."
        )
        return _duplicate_submission_response()

    try:
        return _ask_impl(
            public_repo_url,
            visibility,
            github_token,
            private_repository,
            question,
            expected_relevant_files,
            private_approval,
            progress=progress,
        )
    finally:
        _release_analysis_submission(submission_key)
# --------------------------------------------------
# 6A. OSV DEPENDENCY VULNERABILITY SCAN
# --------------------------------------------------

OSV_SCAN_APPROVAL_QUESTION = (
    "Approve read-only dependency manifest retrieval and transmission of "
    "dependency package names and exact versions to OSV for vulnerability lookup."
)


def invalidate_osv_approval():
    return None, "OSV scan approval invalidated because the request details changed."


def scan_repository_dependencies(
    public_repo_url,
    visibility,
    github_token,
    private_repository,
    external_data_consent,
    private_approval,
):
    if not external_data_consent:
        return "Confirm the OSV data-sharing notice before starting the scan.", "Consent required"

    if visibility == "Private":
        selected = (private_repository or "").strip()
        if not selected or "/" not in selected:
            return "Select a private repository first.", "Repository selection required"
        valid_request = (
            isinstance(private_approval, dict)
            and private_approval.get("request_id")
            and private_approval.get("repository") == selected
            and private_approval.get("question") == OSV_SCAN_APPROVAL_QUESTION
            and hmac.compare_digest(
                private_approval.get("token_fingerprint", ""),
                _token_fingerprint(github_token),
            )
        )
        if not valid_request or not consume_approved_request(
            private_approval.get("request_id", "") if isinstance(private_approval, dict) else "",
            selected,
            OSV_SCAN_APPROVAL_QUESTION,
            _token_fingerprint(github_token),
        ):
            return (
                "Request owner/admin email approval for this OSV scan first. "
                "The approval explicitly describes sending dependency names and versions to OSV.",
                "Email approval required",
            )
        repo_url = f"https://github.com/{selected}"
        token_value = (github_token or "").strip()
    else:
        repo_url = (public_repo_url or "").strip()
        token_value = ""
        if not repo_url:
            return "Enter a public GitHub repository URL.", "Repository URL required"

    try:
        result = run_dependency_scan(
            repo_url=repo_url,
            visibility=visibility,
            github_token=token_value,
        )
        return _format_osv_report(result), "OSV scan completed"
    except Exception as exc:
        details = "\n".join(describe_error(exc))
        logger.error("OSV dependency scan failed:\n%s", details)
        return (
            "## OSV dependency scan failed\n\n"
            "The scan did not complete. Check the application terminal for diagnostic details.",
            "OSV scan failed",
        )


# --------------------------------------------------
# 7. HUMAN EVALUATION
# --------------------------------------------------

def save_review(
    public_repo_url,
    visibility,
    private_repository,
    quality_rating,
    grounded,
    complete,
):
    if visibility == "Private":
        selected = (private_repository or "").strip()
        repo_key = f"https://github.com/{selected}" if selected else ""
    else:
        repo_key = (public_repo_url or "").strip()

    if not repo_key:
        return "Select or enter a repository before saving a review.", _history_rows()

    try:
        record_human_review(
            repo_key=repo_key,
            quality_rating=int(quality_rating),
            grounded=bool(grounded),
            complete=bool(complete),
        )
        return "Human review saved successfully.", _history_rows()
    except Exception as exc:
        logger.error(
            "Could not save human evaluation review (%s).",
            type(exc).__name__,
        )
        return "Could not save the human review. Check the application logs.", _history_rows()


# --------------------------------------------------
# 8. GRADIO INTERFACE
# --------------------------------------------------

CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

.gradio-container {
    max-width: 1180px !important;
    margin: auto !important;
    font-family: 'Inter', 'Segoe UI', Arial, sans-serif !important;
}

.gradio-container button,
.gradio-container input,
.gradio-container textarea,
.gradio-container select {
    font-family: 'Inter', 'Segoe UI', Arial, sans-serif !important;
}

#hero {
    padding: 22px 26px;
    border: 1px solid var(--border-color-primary);
    border-radius: 16px;
    font-family: 'Inter', 'Segoe UI', Arial, sans-serif;
}

.ft-results-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin: 12px 0 20px;
}
.ft-result-card {
    background: var(--block-background-fill);
    border: 1px solid var(--border-color-primary);
    border-radius: 12px;
    padding: 14px 16px;
}
.ft-result-label { color: var(--body-text-color-subdued); font-size: 0.85rem; }
.ft-result-value { font-size: 1.35rem; font-weight: 650; margin-top: 5px; }
"""


with gr.Blocks(
    title="FreshTrust-MCP",
    theme=gr.themes.Soft(),
    css=CSS,
) as demo:

    gr.HTML(
        """
        <div id="hero">
            <h1>FreshTrust-MCP</h1>
            <p>
                Secure, adaptive and freshness-aware repository intelligence
            </p>
            <small>
                GitHub MCP retrieval · Semantic RAG · Source freshness ·
                Evidence-grounded answers
            </small>
        </div>
        """
    )

    gr.Markdown("## Repository analysis")

    visibility = gr.Radio(
        choices=["Public", "Private"],
        value="Public",
        label="Repository visibility",
    )

    repo = gr.Textbox(
        label="Public GitHub repository URL",
        placeholder="https://github.com/owner/repository",
        visible=True,
    )

    token = gr.Textbox(
        label="GitHub Personal Access Token",
        type="password",
        placeholder="Paste your PAT to discover repositories you can access",
        visible=False,
    )


    with gr.Row():
        discover_button = gr.Button(
            "Discover private repositories",
            visible=False,
        )
        private_repo = gr.Dropdown(
            label="Select a private repository",
            choices=[],
            value=None,
            interactive=True,
            visible=False,
        )

    token_info = gr.Markdown(
        "Public mode: enter the repository URL. Access is anonymous; no login, OAuth, PAT, or admin key is required."
    )
    discovery_status = gr.Markdown()

    approved_private_context = gr.State(value=None)
    verify_private_button = gr.Button(
        "Verify repository and email approval request", visible=False
    )
    consent_notice = gr.Markdown(visible=False)

    question = gr.Textbox(
        label="Ask about the repository",
        lines=3,
        placeholder=(
            "Summarize this repository, explain its architecture, "
            "or ask about its implementation."
        ),
    )

    expected_relevant_files = gr.Textbox(
        label="Expected relevant files (optional; for labelled retrieval evaluation)",
        placeholder="Example: README.md, app.py, requirements.txt",
        info=(
            "Enter comma-separated files known to contain the answer. "
            "Leave blank for unlabelled runs."
        ),
    )

    gr.Markdown(
        "*The system ranks evidence using semantic and lexical relevance, returning up to 5 distinct repository files.*"
    )

    with gr.Row():
        submit = gr.Button("Analyze repository", variant="primary")
        clear = gr.ClearButton([repo, token, private_repo, question])


    status = gr.Markdown("Ready")
    answer = gr.Markdown(label="Answer")


    with gr.Accordion("Dependency vulnerability scan (OSV)", open=False):
        gr.Markdown(
            "Scan supported Python dependency manifests against the OSV vulnerability database. "
            "Only dependency package names, ecosystems, and exact versions are sent to OSV; "
            "repository source code and GitHub credentials are not sent."
        )
        osv_external_data_consent = gr.Checkbox(
            label="I consent to sending dependency package names and exact versions to OSV for vulnerability lookup.",
            value=False,
        )
        osv_private_approval = gr.State(value=None)
        osv_approval_status = gr.Markdown()
        osv_approval_button = gr.Button(
            "Request owner/admin approval for private OSV scan",
            visible=False,
        )
        osv_scan_button = gr.Button("Scan dependencies with OSV")
        osv_scan_status = gr.Markdown("No dependency scan has been run.")
        osv_report = gr.Markdown()

    with gr.Column(visible=False) as evaluation_panel:
        gr.Markdown("## Repository Intelligence Explorer")
        with gr.Tabs():
            with gr.Tab("Overview"):
                overview_cards = gr.HTML()
                evidence_graph = gr.Plot(label="3D repository evidence graph")
                graph_node_data = gr.State(value=[])
                evidence_file_selector = gr.Dropdown(
                    label="Inspect a retrieved file",
                    choices=[],
                    value=None,
                    interactive=True,
                )
                selected_evidence = gr.Markdown()
                metrics_summary = gr.Markdown()
            with gr.Tab("Evidence & freshness"):
                gr.Markdown("Explore the actual retrieved files, their similarity scores and available source freshness data.")
                with gr.Row():
                    retrieval_chart = gr.Plot(label="Retrieval ranking")
                    freshness_chart = gr.Plot(label="Source freshness")
                with gr.Accordion("Source provenance records", open=False):
                    provenance = gr.Dataframe(
                        headers=["File", "Lines", "Similarity", "Commit SHA", "Source URL"],
                        interactive=False,
                    )
                with gr.Accordion("Freshness records", open=False):
                    freshness = gr.Dataframe(
                        headers=["File", "Age (hours)", "Freshness score", "Status", "Commit SHA"],
                        interactive=False,
                    )
            with gr.Tab("Diagnostics"):
                latency_chart = gr.Plot(label="Measured pipeline latency")
                with gr.Accordion("Detailed measured metrics", open=False):
                    evaluation = gr.Dataframe(
                        headers=["Dimension", "Metric", "Measured value"],
                        interactive=False,
                    )
                    gr.Markdown(
                        "Only metrics produced by the current evaluation run are displayed. "
                        "Similarity is a ranking proxy, not retrieval accuracy. Freshness describes source recency."
                    )
                with gr.Accordion("Latency measurements", open=False):
                    latency = gr.Dataframe(headers=["Stage", "Seconds"], interactive=False)
                with gr.Accordion("Historical reliability", open=False):
                    history = gr.Dataframe(
                        headers=["Metric", "Value"], value=_history_rows(), interactive=False
                    )
                with gr.Accordion("Human response-quality review", open=False):
                    quality_rating = gr.Slider(
                        minimum=1, maximum=5, step=1, value=3,
                        label="Answer quality rating (1 = poor, 5 = excellent)",
                    )
                    grounded = gr.Checkbox(
                        label="The answer's factual claims are supported by its cited evidence",
                        value=False,
                    )
                    complete = gr.Checkbox(
                        label="The answer sufficiently addresses the question", value=False
                    )
                    save_review_button = gr.Button("Save human evaluation")
                    review_status = gr.Markdown()
                    save_review_button.click(
                        fn=save_review,
                        inputs=[repo, visibility, private_repo, quality_rating, grounded, complete],
                        outputs=[review_status, history],
                    )

        evidence_file_selector.change(
            fn=_selected_evidence_details,
            inputs=[evidence_file_selector, graph_node_data],
            outputs=[selected_evidence],
        )

    clear.click(
        fn=lambda: gr.update(visible=False),
        inputs=[],
        outputs=[evaluation_panel],
    )


    inputs = [
        repo,
        visibility,
        token,
        private_repo,
        question,
        expected_relevant_files,
        approved_private_context,
    ]

    outputs = [
        answer,
        provenance,
        freshness,
        latency,
        evaluation,
        metrics_summary,
        overview_cards,
        history,
        status,
        approved_private_context,
        evaluation_panel,
        evidence_graph,
        graph_node_data,
        evidence_file_selector,
        retrieval_chart,
        freshness_chart,
        latency_chart,
        selected_evidence,
    ]

    visibility.change(
        fn=toggle_repository_mode,
        inputs=[visibility],
        outputs=[repo, private_repo, token, discover_button, token_info],
    )

    discover_button.click(
        fn=discover_private_repositories,
        inputs=[token],
        outputs=[private_repo, discovery_status],
    )

    visibility.change(
        fn=lambda mode: gr.update(visible=(mode == "Private")),
        inputs=[visibility],
        outputs=[verify_private_button],
    )
    visibility.change(
        fn=invalidate_private_consent,
        inputs=[visibility],
        outputs=[approved_private_context, consent_notice],
    )

    verify_private_button.click(
        fn=request_private_email_approval,
        inputs=[token, private_repo, question],
        outputs=[approved_private_context, consent_notice],
    )

    # Editing any request input invalidates verification and approval.
    for component in (token, private_repo, question):
        component.change(
            fn=invalidate_private_consent,
            inputs=[visibility],
            outputs=[approved_private_context, consent_notice],
        )

    clear.click(
        fn=invalidate_private_consent,
        inputs=[visibility],
        outputs=[approved_private_context, consent_notice],
    )

    visibility.change(
        fn=lambda mode: gr.update(visible=(mode == "Private")),
        inputs=[visibility],
        outputs=[osv_approval_button],
    )

    visibility.change(
        fn=invalidate_osv_approval,
        inputs=[],
        outputs=[osv_private_approval, osv_approval_status],
    )

    osv_approval_button.click(
        fn=lambda github_pat, selected_repo: request_private_email_approval(
            github_pat, selected_repo, OSV_SCAN_APPROVAL_QUESTION
        ),
        inputs=[token, private_repo],
        outputs=[osv_private_approval, osv_approval_status],
    )

    for component in (token, private_repo):
        component.change(
            fn=invalidate_osv_approval,
            inputs=[],
            outputs=[osv_private_approval, osv_approval_status],
        )

    clear.click(
        fn=invalidate_osv_approval,
        inputs=[],
        outputs=[osv_private_approval, osv_approval_status],
    )

    osv_scan_button.click(
        fn=scan_repository_dependencies,
        inputs=[
            repo,
            visibility,
            token,
            private_repo,
            osv_external_data_consent,
            osv_private_approval,
        ],
        outputs=[osv_report, osv_scan_status],
    )

    submit.click(
        fn=ask,
        inputs=inputs,
        outputs=outputs,
        trigger_mode="once",
        concurrency_limit=1,
        concurrency_id="repository-analysis",
    )

    question.submit(
        fn=ask,
        inputs=inputs,
        outputs=outputs,
        trigger_mode="once",
        concurrency_limit=1,
        concurrency_id="repository-analysis",
    )


# Email approval endpoints are registered before the Gradio catch-all mount.
app = FastAPI(title="FreshTrust-MCP API")


@app.get("/email-approval/{token}", response_class=HTMLResponse)
async def email_approval_landing(token: str):
    # GET is read-only: email security scanners may open links automatically.
    record = get_approval_page(token)
    if not record:
        return HTMLResponse(_approval_html("Invalid approval link", "This approval link is invalid."), status_code=404)
    if record.get("status") != "pending":
        return HTMLResponse(_approval_html("Request unavailable", "This request has expired or has already been decided."), status_code=410)
    repository = html.escape(record["repository"])
    return HTMLResponse(_approval_html(
        "Review private repository access",
        f"You are being asked to approve read-only analysis of <strong>{repository}</strong>. Choose Approve or Reject below. Opening this page alone does not approve access.",
        token=token, show_actions=True,
    ))


@app.post("/email-approval/{token}/decision", response_class=HTMLResponse)
async def email_approval_decision(token: str, request: Request):
    body = (await request.body()).decode("utf-8", errors="replace")
    decision = parse_qs(body).get("decision", [""])[0]
    if decision not in {"approved", "rejected"}:
        return HTMLResponse(_approval_html("Invalid decision", "Choose Approve or Reject."), status_code=400)
    if not decide_approval(token, decision):
        return HTMLResponse(_approval_html("Request unavailable", "This link is invalid, expired, or has already been used."), status_code=410)
    if decision == "approved":
        title = "Access approved"
        message = "Access approved. Return to FreshTrust-MCP and click Analyze repository to start retrieval and answer generation."
    else:
        title = "Access Declined"
        message = (
        "The repository owner or administrator has declined access "
        "to this private repository. No repository files were retrieved, "
        "and no analysis or answer generation was performed. "
        "You may close this page."
              )

    return HTMLResponse(_approval_html(title, message))


app = gr.mount_gradio_app(app, demo, path="/")

@app.on_event("startup")
async def _open_local_browser():
    # Avoid opening a browser on hosted/headless deployments.
    if os.getenv("RENDER") or os.getenv("DYNO") or os.getenv("K_SERVICE"):
        return
    port = int(os.environ.get("PORT", "7860"))
    local_url = f"http://127.0.0.1:{port}/"
    logger.info("Opening FreshTrust-MCP UI at %s", local_url)
    threading.Timer(1.2, lambda: webbrowser.open(local_url, new=2)).start()


@app.on_event("shutdown")
async def _shutdown_public_github_mcp():
    close_public_mcp()


# --------------------------------------------------
# 10. APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":
    logger.info("Starting FreshTrust-MCP with FastAPI and Gradio.")

    port = int(os.environ.get("PORT", "7860"))

    uvicorn.run(
        app,
        host="0.0.0.0",
        port=port,
        log_level="info",
    )
