"""Independent repository dependency scan workflow using OSV."""
from __future__ import annotations

import asyncio

from mcp_layer.github_client import GitHubMCPClient
from mcp_layer.knowledge_sources.dependency_parser import parse_dependency_manifests
from mcp_layer.knowledge_sources.osv_client import OSVClient
from security.input_validation import parse_github_repo_url
from security.request_secret import encrypted_request_secret, get_request_secret

def run_dependency_scan(repo_url: str, visibility: str = "Public", github_token: str = "") -> dict:
    """Retrieve supported manifests and query OSV for exact dependency versions.

    Private credentials are held in the existing request-scoped encrypted
    secret envelope. They are passed only to the GitHub retrieval client and
    are never included in the OSV request or returned report.
    """
    owner, repo = parse_github_repo_url(repo_url)
    if visibility not in {"Public", "Private"}:
        raise ValueError("Repository visibility must be Public or Private.")
    if visibility == "Private" and not (github_token or "").strip():
        raise PermissionError("A GitHub Personal Access Token is required for a private repository.")

    with encrypted_request_secret(github_token if visibility == "Private" else ""):
        token = get_request_secret() if visibility == "Private" else None
        client = GitHubMCPClient()
        unretrieved: list[dict] = []
        files = asyncio.run(
            client.retrieve(
                owner=owner,
                repo=repo,
                manifests_only=True,
                unretrieved=unretrieved,
                max_files=30,
                visibility=visibility,
                token=token,
            )
        )

    parsed = parse_dependency_manifests(files)
    if not parsed["manifests"] and unretrieved:
        raise RuntimeError(
            "No dependency manifest could be read: "
            + "; ".join(f"{item['path']} ({item['reason']})" for item in unretrieved[:5])
        )
    if not parsed["manifests"]:
        raise RuntimeError(
            "No supported dependency manifest was found. Supported files are "
            "requirements.txt, pyproject.toml, Pipfile.lock, poetry.lock, "
            "uv.lock, pdm.lock, and pylock.toml."
        )

    scan = OSVClient().scan(parsed["packages"]) if parsed["packages"] else {
        "checked": 0,
        "vulnerabilities_found": 0,
        "findings": [],
        "scanned_at": None,
        "source": "https://api.osv.dev/v1",
    }

    return {
        "repository": f"{owner}/{repo}",
        "manifests": parsed["manifests"],
        "packages": parsed["packages"],
        "skipped": parsed["skipped"],
        "scan": scan,
        "unretrieved": unretrieved,
    }