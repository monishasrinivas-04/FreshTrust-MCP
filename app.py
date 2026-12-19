
"""FreshTrust-MCP application. Public repositories are anonymous; private repositories use a request-scoped PAT."""

from __future__ import annotations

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

from agents.orchestrator import run_query
from agents.dependency_scan import run_dependency_scan
from evaluation.metrics import (
    calculate_run_metrics,
    record_execution,
    record_human_review,
    dashboard_summary,
)
from mcp_layer.github_client import GitHubMCPClient, close_public_mcp
from security.redaction import redact
from security.email_approval import (
    create_pending_approval, send_approval_email, get_approval_page,
    decide_approval, consume_approved_request, mark_email_failed,
)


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


def invalidate_private_consent():
    return None, "Request changed. Send a new email approval request before analyzing."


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

def _metric_rows(metrics):
    rows = []

    sections = [
        ("Retrieval", metrics.get("retrieval", {})),
        ("Freshness", metrics.get("freshness", {})),
        ("Response grounding", metrics.get("response", {})),
        ("Latency", metrics.get("latency", {})),
    ]

    for section, values in sections:
        for key, value in values.items():
            display = round(value, 4) if isinstance(value, float) else value
            rows.append([section, key.replace("_", " ").title(), display])

    return rows


def _metric_summary_markdown(metrics):
    """Compact, always-visible summary of the current run."""
    retrieval = metrics.get("retrieval", {})
    freshness = metrics.get("freshness", {})
    response = metrics.get("response", {})
    latency_data = metrics.get("latency", {})

    def fmt(value, suffix=""):
        return "Not measured" if value is None else f"{value}{suffix}"

    labelled = retrieval.get("labelled_evaluation", False)
    note = (
        "Expected relevant-file labels were supplied for this run."
        if labelled else
        "Precision@5, Recall@5 and MRR require expected relevant file paths; supply them above to calculate these metrics."
    )
    return (
        "### Run metrics\\n"
        f"- **Precision@5:** {fmt(retrieval.get('precision_at_5'))}  |  "
        f"**Recall@5:** {fmt(retrieval.get('recall_at_5'))}  |  "
        f"**MRR:** {fmt(retrieval.get('mrr'))}\\n"
        f"- **Mean source freshness:** {fmt(freshness.get('mean_freshness_score'))}  |  "
        f"**Freshness coverage:** {fmt(freshness.get('freshness_coverage_pct'), '%')}\\n"
        f"- **Citation provenance precision:** {fmt(response.get('citation_provenance_precision_pct'), '%')}  |  "
        f"**End-to-end latency:** {fmt(latency_data.get('total_seconds'), ' s')}\\n\\n"
        f"*{note} Freshness measures source commit recency, not retrieval accuracy.*"
    )


def _history_rows():
    summary = dashboard_summary()

    return [
        ["Runs recorded", summary["runs_recorded"]],
        ["Success rate (%)", summary["success_rate_pct"]],
        ["Failures", summary["failure_count"]],
        ["Median end-to-end (s)", summary["median_end_to_end_seconds"]],
        ["P95 end-to-end (s)", summary["p95_end_to_end_seconds"]],
        ["Human reviews", summary["human_reviews"]],
        ["Mean human quality rating (1-5)", summary["mean_human_quality_rating"]],
        ["Human-verified grounded (%)", summary["human_grounded_pct"]],
        ["Human-verified complete (%)", summary["human_complete_pct"]],
    ]


# --------------------------------------------------
# 6. REPOSITORY ANALYSIS
# --------------------------------------------------

def ask(
    public_repo_url,
    visibility,
    github_token,
    private_repository,
    question,
    expected_relevant_files,
    private_approval,
):
    run_started = time.perf_counter()

    if visibility == "Private":
        selected = (private_repository or "").strip()
        if not selected or "/" not in selected:
            return (
                "Enter your PAT, discover repositories, and select a private repository.",
                [], [], [], [], "Metrics will appear after a successful analysis.", _history_rows(), "Repository selection required", None,
                gr.update(visible=False),
            )
        repo_key = f"https://github.com/{selected}"
    else:
        repo_key = (public_repo_url or "").strip()
        if not repo_key:
            return (
                "Please enter a public GitHub repository URL.",
                [], [], [], [], "Metrics will appear after a successful analysis.", _history_rows(), "Not run", private_approval,
                gr.update(visible=False),
            )

    if not question or not question.strip():
        return (
            "Please enter a question about the repository.",
            [], [], [], [], "Metrics will appear after a successful analysis.", _history_rows(), "Not run", private_approval,
            gr.update(visible=False),
        )

    if visibility == "Private" and not (github_token and github_token.strip()):
        return (
            "A GitHub Personal Access Token is required for private repositories.",
            [], [], [], [], "Metrics will appear after a successful analysis.", _history_rows(), "Authentication required", None,
            gr.update(visible=False),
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
                [], [], [], [], "Metrics will appear after a successful analysis.",
                _history_rows(), "Email approval required", None,
                gr.update(visible=False),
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

        result = run_query(
            repo_url=repo_key,
            question=question.strip(),
            visibility=visibility,
            github_token=token_to_use,
            top_k=DEFAULT_TOP_K,
        )

        answer_text = result.get("answer", "")

        if not answer_text or not answer_text.strip():
            raise RuntimeError(
                "The analysis pipeline completed without generating an answer."
            )

        provenance = result.get("provenance", [])
        freshness = result.get("freshness", [])
        latency_data = result.get("latency", {})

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
            [key.replace("_", " ").title(), round(value, 4)]
            for key, value in latency_data.items()
            if isinstance(value, (int, float))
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
                row[0],
                age_hours,
                row[2] if len(row) > 2 else None,
                row[3] if len(row) > 3 else "unknown",
                row[4] if len(row) > 4 else None,
            ])

        status = (
            f"Success · {result.get('retrieval_mode', 'unknown')} retrieval · "
            f"{result.get('model', 'Qwen')}"
        )

        logger.info("Repository analysis completed successfully.")

        return (
            answer_text,
            provenance,
            freshness_display,
            latency_rows,
            _metric_rows(metrics),
            _metric_summary_markdown(metrics),
            _history_rows(),
            status,
            None,
            gr.update(visible=True),
        )

    except Exception as exc:
        elapsed = time.perf_counter() - run_started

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
            [], [], [], [], "Metrics unavailable because this analysis failed.", _history_rows(), "Failed", None,
            gr.update(visible=False),
        )


# --------------------------------------------------
# 6A. OSV DEPENDENCY VULNERABILITY SCAN
# --------------------------------------------------

OSV_SCAN_APPROVAL_QUESTION = (
    "Approve read-only dependency manifest retrieval and transmission of "
    "dependency package names and exact versions to OSV for vulnerability lookup."
)


def invalidate_osv_approval():
    return None, "OSV scan approval invalidated because the request details changed."


def _osv_fixed_versions(advisory):
    fixed = set()
    for affected in advisory.get("affected", []) or []:
        for version_range in affected.get("ranges", []) or []:
            for event in version_range.get("events", []) or []:
                if event.get("fixed"):
                    fixed.add(str(event["fixed"]))
    return sorted(fixed)


def _format_osv_report(result):
    scan = result["scan"]
    findings = scan.get("findings", [])
    checked = scan.get("checked", 0)
    vulnerable_packages = {
        (item["ecosystem"], item["package"], item["version"])
        for item in findings
    }
    no_match = max(0, checked - len(vulnerable_packages))

    lines = [
        "## OSV dependency vulnerability report",
        f"**Repository:** `{result['repository']}`",
        "",
        f"- **Manifests retrieved:** {len(result['manifests'])}",
        f"- **Exact package versions checked:** {checked}",
        f"- **Packages with OSV findings:** {len(vulnerable_packages)}",
        f"- **Packages with no matching OSV finding:** {no_match}",
        f"- **Vulnerability records:** {len(findings)}",
        "",
        "### Dependency manifests",
    ]
    lines.extend(f"- `{path}`" for path in result["manifests"])

    if findings:
        lines.extend(["", "### Vulnerabilities"])
        seen = set()
        for item in findings:
            advisory = item.get("advisory", {})
            vulnerability_id = advisory.get("id") or "Unknown ID"
            key = (item["ecosystem"], item["package"], item["version"], vulnerability_id)
            if key in seen:
                continue
            seen.add(key)
            summary = (advisory.get("summary") or "No summary supplied by OSV.").replace("\n", " ")
            lines.extend([
                f"#### {vulnerability_id} — `{item['package']}=={item['version']}`",
                f"- **Ecosystem:** {item['ecosystem']}",
                f"- **Summary:** {summary[:500]}",
            ])
            fixed = _osv_fixed_versions(advisory)
            if fixed:
                lines.append(f"- **Fixed version(s) reported:** {', '.join(f'`{v}`' for v in fixed)}")
            references = [
                ref.get("url") for ref in advisory.get("references", []) or []
                if isinstance(ref, dict) and ref.get("url")
            ]
            if references:
                lines.append(f"- **References:** [OSV advisory]({references[0]})")
            elif advisory.get("details_unavailable"):
                lines.append("- **Advisory details:** OSV returned the ID, but full details could not be retrieved.")

    if result["skipped"]:
        lines.extend(["", "### Dependencies not checked"])
        for item in result["skipped"][:40]:
            location = f" ({item['manifest']})" if item.get("manifest") else ""
            lines.append(f"- `{item.get('dependency', 'unknown')}`{location}: {item['reason']}")
        if len(result["skipped"]) > 40:
            lines.append(f"- ...and {len(result['skipped']) - 40} more skipped entries.")

    lines.extend([
        "",
        "> A package with no matching OSV record is not guaranteed to be secure. "
        "This report reflects the OSV data returned at scan time and only covers "
        "exact dependency versions parsed from the supported manifests.",
    ])
    return "\n".join(lines)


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
.gradio-container {
    max-width: 1180px !important;
    margin: auto !important;
}

#hero {
    padding: 22px 26px;
    border: 1px solid var(--border-color-primary);
    border-radius: 16px;
}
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
    consent_notice = gr.Markdown(visible=True)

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
        "*The system automatically retrieves the 5 most relevant evidence chunks.*"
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

        metrics_summary = gr.Markdown(
        "Run an analysis to display evaluation metrics, freshness, and latency."
        )    

        with gr.Accordion("Source provenance", open=True):
            provenance = gr.Dataframe(
                headers=[
                    "File",
                    "Lines",
                    "Similarity",
                    "Commit SHA",
                    "Source URL",
                ],
                interactive=False,
            )

        with gr.Accordion("Freshness details", open=True):
            freshness = gr.Dataframe(
                headers=[
                    "File",
                    "Age (hours)",
                    "Freshness score",
                    "Status",
                    "Commit SHA",
                ],
                interactive=False,
            )

            gr.Markdown(
                "**Interpretation:** Age in hours and the freshness score describe "
                "source commit recency. They do not measure retrieval accuracy."
            )

        with gr.Accordion("Latency details", open=True):
            latency = gr.Dataframe(
                headers=["Stage", "Seconds"],
                interactive=False,
            )

        with gr.Accordion("Detailed evaluation metrics", open=True):
            evaluation = gr.Dataframe(
                headers=["Dimension", "Metric", "Measured value"],
                interactive=False,
            )

            gr.Markdown(
                "**Metric interpretation:** Precision@5, Recall@5 and MRR require "
                "expected relevant-file labels. Similarity is a ranking proxy, not "
                "retrieval accuracy. Citation provenance checks validate source/line "
                "references, but do not replace human answer-quality assessment."
            )

        with gr.Accordion("Historical reliability and latency", open=False):
            history = gr.Dataframe(
                headers=["Metric", "Value"],
                value=_history_rows(),
                interactive=False,
            )

        with gr.Accordion("Human response-quality review", open=False):
            quality_rating = gr.Slider(
                minimum=1,
                maximum=5,
                step=1,
                value=3,
                label="Answer quality rating (1 = poor, 5 = excellent)",
            )

            grounded = gr.Checkbox(
                label="The answer's factual claims are supported by its cited evidence",
                value=False,
            )

            complete = gr.Checkbox(
                label="The answer sufficiently addresses the question",
                value=False,
            )

            save_review_button = gr.Button("Save human evaluation")
            review_status = gr.Markdown()

            save_review_button.click(
                fn=save_review,
                inputs=[
                    repo,
                    visibility,
                    private_repo,
                    quality_rating,
                    grounded,
                    complete,
                ],
                outputs=[review_status, history],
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
    history,
    status,
    approved_private_context,
    evaluation_panel,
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
        inputs=[],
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
            inputs=[],
            outputs=[approved_private_context, consent_notice],
        )

    clear.click(
        fn=invalidate_private_consent,
        inputs=[],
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
    )

    question.submit(
        fn=ask,
        inputs=inputs,
        outputs=outputs,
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
