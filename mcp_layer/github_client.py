"""GitHub access for FreshTrust-MCP.

Public repositories use anonymous GitHub REST/raw HTTPS access.
Private repositories use the official GitHub MCP Server with a request-scoped PAT.
Private credentials are not persisted or logged.
"""
from __future__ import annotations

import time
import asyncio
import concurrent.futures
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen
from concurrent.futures import ThreadPoolExecutor

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from config.settings import settings
from mcp_layer.knowledge_sources.dependency_parser import is_supported_manifest
from mcp_layer.response_parser import extract_mcp_text
from security.authorization import (
    authorize_tool,
    validate_repository,
    validate_repository_path,
)

log = logging.getLogger(__name__)

DEFAULT_CANDIDATE_PATHS = (
    "README.md", "pyproject.toml", "requirements.txt", "Pipfile.lock",
    "poetry.lock", "package.json", "main.py", "app.py", "src/main.py",
)
SUPPORTED_SUFFIXES = {
    ".py", ".md", ".txt", ".rst", ".toml", ".yaml", ".yml", ".json",
    ".js", ".jsx", ".ts", ".tsx", ".sql", ".sh", ".ipynb", ".java",
    ".c", ".cpp", ".h", ".html", ".css",
}
IGNORED_PARTS = {
    ".git", ".venv", "venv", "node_modules", "__pycache__", "dist",
    "build", ".next", ".idea",
}
# Dependency scans need whole files: a truncated lockfile cannot be parsed.
MAX_MANIFEST_BYTES = 5_000_000
MAX_MANIFEST_DIRECTORIES = 200
SCOPE_INPUT_PATTERN = re.compile(r"(?<!\S)(?:repo|org|user):", re.IGNORECASE)
# Short-lived cache for public per-file commit metadata.
# This is deliberately separate from the persistent file-content cache.
_COMMIT_METADATA_CACHE = {}
_COMMIT_METADATA_LOCK = threading.Lock()
_COMMIT_METADATA_CACHE_MAX = 2048
_COMMIT_METADATA_CACHE_TTL = max(
    30,
    min(getattr(settings, "cache_ttl_seconds", 300), 300),
)


class GitHubMCPAuthenticationRequired(RuntimeError):
    """Raised when the public MCP process needs its first OAuth authorization."""
    def __init__(self, message: str, authorization_url: str = ""):
        super().__init__(message)
        self.authorization_url = authorization_url


class GitHubPATAuthenticationFailed(PermissionError):
    """Raised when GitHub explicitly rejects a supplied request-scoped PAT."""


def _normalise_visibility(visibility: Optional[str]) -> str:
    value = (visibility or "").strip().lower()
    if value not in {"public", "private"}:
        raise ValueError("Visibility must be Public or Private.")
    return value


def _server_parameters(token: Optional[str] = None, public_oauth: bool = False):
    """
    Build stdio parameters for the official GitHub MCP Server.

    On Windows/local development, Docker Desktop launches the official MCP
    container. On the Render Docker image, the bundled native executable is
    launched directly. A private PAT is passed only to the request-scoped
    child process and is never written to disk or logged.

    The legacy public_oauth branch is retained for compatibility with
    _PersistentPublicMCP. The active public-repository retrieval path remains
    the anonymous GitHub REST/raw HTTPS implementation.
    """
    env = os.environ.copy()
    env.pop("GITHUB_PERSONAL_ACCESS_TOKEN", None)
    env.pop("GITHUB_PUBLIC_TOKEN", None)

    if public_oauth:
        port = settings.github_mcp_oauth_callback_port
        env["GITHUB_OAUTH_CALLBACK_PORT"] = str(port)
        args = [
            "run", "-i", "--rm",
            "-p", f"127.0.0.1:{port}:{port}",
            "-e", f"GITHUB_OAUTH_CALLBACK_PORT={port}",
            "-e", f"GITHUB_TOOLSETS={settings.github_mcp_toolsets}",
            settings.github_mcp_image, "stdio", "--read-only",
        ]
        return StdioServerParameters(
            command=settings.github_mcp_docker_command,
            args=args,
            env=env,
        )

    env["GITHUB_TOOLSETS"] = settings.github_mcp_toolsets
    if token and token.strip():
        env["GITHUB_PERSONAL_ACCESS_TOKEN"] = token.strip()

    # Windows local development: use Docker Desktop because the Render
    # executable path (/usr/local/bin/...) is not available on Windows.
    use_docker = os.name == "nt" or os.getenv("GITHUB_MCP_USE_DOCKER", "").lower() in {
        "1", "true", "yes"
    }

    if use_docker:
        args = [
            "run", "-i", "--rm",
            "-e", "GITHUB_TOOLSETS",
            "-e", "GITHUB_PERSONAL_ACCESS_TOKEN",
            settings.github_mcp_image,
            "stdio", "--read-only",
        ]
        return StdioServerParameters(
            command=settings.github_mcp_docker_command,
            args=args,
            env=env,
        )

    # Render/Linux deployment: use the native executable built into the image.
    binary_path = os.getenv(
        "GITHUB_MCP_BINARY_PATH",
        "/usr/local/bin/github-mcp-server",
    )
    return StdioServerParameters(
        command=binary_path,
        args=["stdio", "--read-only"],
        env=env,
    )



def _tool_schema(tool: Any) -> Dict[str, Any]:
    schema = getattr(tool, "inputSchema", None) or getattr(tool, "input_schema", None) or {}
    return schema if isinstance(schema, dict) else {}


def _find_tool(tools: List[Any], name: str) -> Any:
    matches = [tool for tool in tools if getattr(tool, "name", None) == name]
    if len(matches) != 1:
        raise RuntimeError(f"Expected exactly one GitHub MCP tool named {name!r}.")
    return matches[0]


def _text(result: Any) -> str:
    try:
        return extract_mcp_text(result) or ""
    except Exception:
        blocks = getattr(result, "content", None) or []
        return "\n".join(
            str(getattr(block, "text", ""))
            for block in blocks if getattr(block, "text", None)
        )



def _raise_if_auth_challenge(value: Any) -> None:
    text = value if isinstance(value, str) else str(value)
    lowered = text.lower()

    # Only recognize actual GitHub OAuth/device authorization URLs.
    urls = re.findall(
        r"https://(?:github\.com|githubcopilot\.com)/[^\s<>\"']+",
        text,
        flags=re.IGNORECASE,
    )

    auth_url = next(
        (
            url.rstrip(".,;:)]")
            for url in urls
            if re.search(
                r"/login/(?:device|oauth/authorize)(?:[/?#]|$)",
                url,
                flags=re.IGNORECASE,
            )
        ),
        "",
    )

    # Require an actual authorization URL and explicit authentication
    # challenge wording. Ordinary repository content is not an auth challenge.
    challenge_markers = (
        "device authorization",
        "enter the code",
        "verification code",
        "authorize this application",
        "sign in to github to continue",
    )

    if not auth_url or not any(
        marker in lowered for marker in challenge_markers
    ):
        return

    message = (
        "GitHub MCP returned an interactive OAuth challenge, although "
        "FreshTrust should authenticate this private request using its "
        "request-scoped GitHub PAT. Verify that the PAT is accepted and "
        "has access to this repository."
    )

    message += f"\n\n[Open GitHub authorization]({auth_url})"

    raise GitHubMCPAuthenticationRequired(message, auth_url)

def _is_pat_authentication_failure(error: BaseException) -> bool:
    """Recognize explicit GitHub credential rejection, not generic access errors."""
    if isinstance(error, BaseExceptionGroup):
        return any(
            _is_pat_authentication_failure(child)
            for child in error.exceptions
        )

    message = " ".join(str(error).lower().split())
    if "rate limit" in message or "rate_limit" in message:
        return False

    explicit_markers = (
        "bad credentials",
        "invalid token",
        "token has expired",
        "token expired",
        "expired token",
        "authentication failed",
        "requires authentication",
        "http 401",
        "status code 401",
        "status: 401",
        "unauthorized",
        "resource not accessible by integration",
    )
    return any(marker in message for marker in explicit_markers)


def _raise_if_pat_authentication_failure(value: Any) -> None:
    """Raise a typed error when GitHub explicitly reports invalid credentials."""
    if isinstance(value, GitHubPATAuthenticationFailed):
        raise value

    if getattr(value, "code", None) == 401:
        raise GitHubPATAuthenticationFailed(
            "GitHub rejected the supplied PAT (HTTP 401). "
            "Check whether it is invalid, revoked, or expired."
        ) from None

    error = value if isinstance(value, BaseException) else RuntimeError(str(value))
    if _is_pat_authentication_failure(error):
        raise GitHubPATAuthenticationFailed(
            "GitHub rejected the supplied PAT. Verify that it is valid, "
            "unexpired, and has repository read access."
        ) from None



def _decode_payload(result: Any) -> Any:
    structured = getattr(result, "structuredContent", None)
    if structured is None:
        structured = getattr(result, "structured_content", None)
    if structured is not None:
        return structured
    text = _text(result)
    _raise_if_auth_challenge(text)
    try:
        return json.loads(text)
    except (TypeError, json.JSONDecodeError):
        match = re.search(r"\{.*\}|\[.*\]", text, flags=re.DOTALL)
        if match:
            try:
                return json.loads(match.group(0))
            except json.JSONDecodeError:
                pass
    return text


def _walk_json(value: Any):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk_json(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_json(child)


def _repo_items(payload: Any) -> List[Dict[str, Any]]:
    candidates = []
    if isinstance(payload, dict):
        for key in ("items", "repositories", "repos", "results"):
            if isinstance(payload.get(key), list):
                candidates.extend(payload[key])
        candidates.append(payload)
    elif isinstance(payload, list):
        candidates.extend(payload)
    candidates.extend(
        item for item in _walk_json(payload)
        if isinstance(item, dict) and (
            isinstance(item.get("full_name"), str)
            or (isinstance(item.get("name"), str) and isinstance(item.get("owner"), dict))
        )
    )
    output, seen = [], set()
    for item in candidates:
        if not isinstance(item, dict):
            continue
        owner = item.get("owner")
        owner_login = owner.get("login") if isinstance(owner, dict) else None
        full_name = item.get("full_name") or (
            f"{owner_login}/{item['name']}" if owner_login and item.get("name") else ""
        )
        if not isinstance(full_name, str) or "/" not in full_name:
            continue
        # Search is explicitly is:private; do not silently include public repos.
        if item.get("private") is False:
            continue
        full_name = full_name.strip()
        if full_name.lower() not in seen:
            seen.add(full_name.lower())
            output.append({
                "full_name": full_name,
                "private": bool(item.get("private", True)),
                "html_url": item.get("html_url") or f"https://github.com/{full_name}",
                "description": item.get("description") or "",
            })
    return output


def _build_discovery_args(tool: Any) -> Dict[str, Any]:
    schema = _tool_schema(tool)
    props = schema.get("properties", {}) or {}
    required = set(schema.get("required", []) or [])
    query_key = next((key for key in ("query", "q") if key in props), None)
    if query_key is None:
        raise RuntimeError("search_repositories has no supported query parameter.")
    args = {query_key: "is:private"}
    for key, value in (("perPage", 100), ("per_page", 100), ("page", 1), ("sort", "updated"), ("order", "desc")):
        if key in props and key not in args:
            args[key] = value
    if required - set(args):
        raise RuntimeError("The GitHub MCP repository-search tool requires unsupported arguments.")
    return args


async def _discover_repositories_async(token: str) -> List[Dict[str, Any]]:
    if not token or not token.strip():
        raise PermissionError("Enter your GitHub Personal Access Token first.")
    async with stdio_client(_server_parameters(token=token)) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools = list((await session.list_tools()).tools)
            me_tool = _find_tool(tools, "get_me")
            search_tool = _find_tool(tools, "search_repositories")
            me_result = await session.call_tool(me_tool.name, arguments={})

            if getattr(me_result, "isError", False):
                    detail = _text(me_result).strip()

                    if not detail:
                        detail = "GitHub MCP returned an error without details."

                    # Prevent accidental exposure of GitHub tokens in error messages.
                    detail = re.sub(
                        r"(?i)\b(?:github_pat_[A-Za-z0-9_]+|gh[pousr]_[A-Za-z0-9]+)\b",
                        "[REDACTED]",
                        detail,
                    )

                    raise PermissionError(
                        f"GitHub MCP get_me failed: {detail[:1000]}"
                    )
            result = await session.call_tool(search_tool.name, arguments=_build_discovery_args(search_tool))
            if getattr(result, "isError", False):
                _raise_if_auth_challenge(_text(result))
                raise PermissionError("GitHub could not list repositories accessible to this token.")
            repos = _repo_items(_decode_payload(result))
            return sorted(repos, key=lambda item: item["full_name"].lower())


def discover_repositories(token: str) -> List[Dict[str, Any]]:
    try:
        return asyncio.run(_discover_repositories_async(token))
    except RuntimeError as exc:
        if "asyncio.run()" in str(exc):
            raise RuntimeError("Repository discovery cannot run inside an active event loop.") from None
        raise


def _build_search_query(owner: str, repo: str, question: str) -> str:
    question = (question or "").strip()
    if SCOPE_INPUT_PATTERN.search(question):
        raise ValueError("Remove GitHub repository, organization, or user qualifiers from the question.")
    query = f"repo:{owner}/{repo}"
    if question:
        query += f" {question}"
    if len(query) > 256:
        raise ValueError("The GitHub code-search query exceeds GitHub's 256-character limit.")
    return query


def _extract_paths(text: str) -> List[str]:
    _raise_if_auth_challenge(text)
    found: List[str] = []
    def walk(value: Any):
        if isinstance(value, dict):
            for key, child in value.items():
                if key.lower() in {"path", "file_path", "filename"} and isinstance(child, str):
                    found.append(child)
                else:
                    walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)
    try:
        walk(json.loads(text))
    except (json.JSONDecodeError, TypeError):
        pass
    pattern = r'(?<![\w.-])(?:[\w.-]+/)*[\w.-]+\.(?:py|md|txt|rst|toml|yaml|yml|json|js|jsx|ts|tsx|sql|sh|java|c|cpp|h|ipynb|html|css|lock)'
    found.extend(re.findall(pattern, text or "", flags=re.IGNORECASE))
    output, seen = [], set()
    for path in found:
        path = path.strip().strip("`'\"")
        try:
            validate_repository_path(path)
        except PermissionError:
            continue
        if any(part.lower() in IGNORED_PARTS for part in path.split("/")):
            continue
        suffix = "." + path.rsplit(".", 1)[-1].lower()
        manifest_name = path.rsplit("/", 1)[-1].lower()
        if (suffix in SUPPORTED_SUFFIXES or manifest_name in {"pipfile.lock", "poetry.lock"}) and path not in seen:
            seen.add(path)
            output.append(path)
    return output


def _clean_file_text(text: str) -> str:
    _raise_if_auth_challenge(text)
    lines = (text or "").strip().splitlines()
    markers = ("successfully downloaded text file", "successfully retrieved file")
    while lines and any(marker in lines[0].lower() for marker in markers):
        lines.pop(0)
    cleaned = "\n".join(lines).strip()
    if not cleaned:
        return ""
    # Guard against MCP auth/error pages being indexed as repository content.
    low = cleaned.lower()
    if "device authorization" in low or "authorize github" in low or "login to github" in low:
        _raise_if_auth_challenge(cleaned)
    return cleaned


class _PersistentPublicMCP:
    """Own one Docker stdio process/session on a dedicated asyncio thread."""
    def __init__(self):
        self._thread = None
        self._loop = None
        self._session = None
        self._stack = None
        self._ready = threading.Event()
        self._startup_error = None
        self._call_lock = threading.Lock()

    def _thread_main(self):
        loop = asyncio.new_event_loop()
        self._loop = loop
        asyncio.set_event_loop(loop)
        self._ready.set()
        loop.run_forever()
        pending = asyncio.all_tasks(loop)
        for task in pending:
            task.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.close()

    async def _open(self):
        self._stack = AsyncExitStack()
        read_stream, write_stream = await self._stack.enter_async_context(
            stdio_client(_server_parameters(public_oauth=True))
        )
        self._session = await self._stack.enter_async_context(
            ClientSession(read_stream, write_stream)
        )
        await self._session.initialize()
        await self._session.list_tools()

    def _submit(self, coroutine, timeout=None):
        future = asyncio.run_coroutine_threadsafe(coroutine, self._loop)
        return future.result(timeout=timeout or settings.github_mcp_timeout_seconds)

    def _ensure_started(self):
        if self._thread is None:
            with self._call_lock:
                if self._thread is None:
                    self._thread = threading.Thread(
                        target=self._thread_main,
                        name="freshtrust-public-github-mcp",
                        daemon=True,
                    )
                    self._thread.start()
                    self._ready.wait(timeout=10)
        if self._session is None:
            try:
                self._submit(self._open(), timeout=45)
            except Exception as exc:
                self._startup_error = exc
                self.close()
                raise RuntimeError(
                    "Could not start the persistent public GitHub MCP Server. "
                    "Check Docker is running and that loopback port "
                    f"{settings.github_mcp_oauth_callback_port} is available."
                ) from None

    async def _call(self, name: str, arguments: Dict[str, Any]):
        if self._session is None:
            raise RuntimeError("The public GitHub MCP session is not initialized.")
        return await self._session.call_tool(name, arguments=arguments)

    def call_tool(self, name: str, arguments: Dict[str, Any]):
        self._ensure_started()
        with self._call_lock:
            try:
                result = self._submit(self._call(name, arguments))
            except concurrent.futures.TimeoutError:
                raise RuntimeError("The public GitHub MCP request timed out.") from None
            except GitHubMCPAuthenticationRequired:
                raise
            except Exception as exc:
                _raise_if_auth_challenge(str(exc))
                raise RuntimeError(
                    f"The persistent GitHub MCP tool '{name}' failed ({type(exc).__name__})."
                ) from None
        if getattr(result, "isError", False):
            _raise_if_auth_challenge(_text(result))
            raise RuntimeError(f"GitHub MCP tool '{name}' returned an error.")
        _raise_if_auth_challenge(_text(result))
        return result

    def close(self):
        if self._loop is not None and self._loop.is_running():
            try:
                if self._stack is not None:
                    self._submit(self._stack.aclose(), timeout=10)
            except Exception:
                pass
            self._loop.call_soon_threadsafe(self._loop.stop)
        self._session = None
        self._stack = None
        self._thread = None
        self._loop = None
        self._ready.clear()


_PUBLIC_MCP = _PersistentPublicMCP()


def close_public_mcp():
    """Close the persistent public MCP process during application shutdown."""
    _PUBLIC_MCP.close()



async def _fetch_files_with_session(
    session: Any,
    owner: str,
    repo: str,
    question: str,
    max_files: int,
    token: Optional[str] = None,
):
    """Retrieve search matches plus source files discovered by directory traversal."""

    max_files = max(1, int(max_files))

    tools = list((await session.list_tools()).tools)
    file_tool = _find_tool(tools, "get_file_contents")
    search_tool = _find_tool(tools, "search_code")

    file_schema = _tool_schema(file_tool)
    file_props = file_schema.get("properties", {}) or {}
    file_required = set(file_schema.get("required", []) or [])

    if not {"owner", "repo", "path"}.issubset(file_props):
        raise RuntimeError(
            "get_file_contents has an unexpected input schema."
        )

    if not {"owner", "repo"}.issubset(file_required):
        raise RuntimeError(
            "get_file_contents has an unexpected required schema."
        )

    search_schema = _tool_schema(search_tool)
    search_props = search_schema.get("properties", {}) or {}
    search_required = set(search_schema.get("required", []) or [])

    if "query" not in search_props or "query" not in search_required:
        raise RuntimeError(
            "search_code has an unexpected input schema."
        )

    # Preserve the order of question-specific search results.
    search_paths = []

    if question and question.strip():
        query = _build_search_query(owner, repo, question)
        args = {"query": query}

        authorize_tool("search_code", args, owner, repo)

        search_result = await session.call_tool(
            "search_code",
            arguments=args,
        )

        if getattr(search_result, "isError", False):
            search_error = _text(search_result)
            _raise_if_auth_challenge(search_error)
            _raise_if_pat_authentication_failure(search_error)
            raise RuntimeError("GitHub MCP code search failed.")

        search_paths.extend(_extract_paths(_text(search_result)))

    # Discover files independently of code-search results.
    # This prevents README/config-only search results from hiding source code.
    discovered_paths = []
    pending_directories = ["/"]
    visited_directories = set()
    listed_directories = 0

    while (
        pending_directories
        and listed_directories < MAX_MANIFEST_DIRECTORIES
    ):
        directory = pending_directories.pop(0)
        directory_key = directory.strip("/").lower()

        if directory_key in visited_directories:
            continue

        visited_directories.add(directory_key)
        listed_directories += 1

        args = {
            "owner": owner,
            "repo": repo,
            "path": directory,
        }

        authorize_tool("get_file_contents", args, owner, repo)

        try:
            result = await session.call_tool(
                "get_file_contents",
                arguments=args,
            )
        except Exception as exc:
            _raise_if_auth_challenge(str(exc))
            _raise_if_pat_authentication_failure(exc)
            # A failed subdirectory listing should not discard valid search hits.
            continue

        if getattr(result, "isError", False):
            search_error = _text(result)
            _raise_if_auth_challenge(search_error)
            _raise_if_pat_authentication_failure(search_error)
            raise RuntimeError("GitHub MCP code search failed.")

        entries = _directory_entries(_text(result))

        if entries is None:
            # Some MCP servers may not support directory listing.
            # Search results remain usable in that situation.
            continue

        for entry in entries:
            entry_type = entry.get("type")
            raw_path = str(entry.get("path", "")).strip()

            if not raw_path:
                continue

            path = raw_path.replace("\\", "/").strip("/")

            if not path:
                continue

            # Some directory-listing implementations return paths relative
            # to the requested directory. Normalize those paths.
            current_directory = directory.strip("/")

            if (
                current_directory
                and path != current_directory
                and not path.startswith(current_directory + "/")
            ):
                path = f"{current_directory}/{path}"

            parts = path.split("/")

            if any(
                part.lower() in IGNORED_PARTS
                for part in parts
            ):
                continue

            if entry_type == "dir":
                pending_directories.append(path)
                continue

            if entry_type != "file":
                continue

            filename = parts[-1].lower()
            suffix = (
                "." + filename.rsplit(".", 1)[-1]
                if "." in filename
                else ""
            )

            supported = (
                suffix in SUPPORTED_SUFFIXES
                or is_supported_manifest(path)
                or filename in {
                    "dockerfile",
                    "makefile",
                    "procfile",
                }
            )

            if supported:
                discovered_paths.append(path)

    # Search results get priority, followed by repository-discovered files.
    # Defaults are only supplementary; they are not a substitute for traversal.
    candidate_paths = list(
        dict.fromkeys(
            search_paths
            + discovered_paths
            + list(DEFAULT_CANDIDATE_PATHS)
        )
    )

    filtered_paths = []

    for path in candidate_paths:
        normalized = str(path).replace("\\", "/").strip("/")

        if not normalized:
            continue

        if any(
            part.lower() in IGNORED_PARTS
            for part in normalized.split("/")
        ):
            continue

        filename = normalized.rsplit("/", 1)[-1].lower()
        suffix = (
            "." + filename.rsplit(".", 1)[-1]
            if "." in filename
            else ""
        )

        supported = (
            suffix in SUPPORTED_SUFFIXES
            or is_supported_manifest(normalized)
            or filename in {
                "dockerfile",
                "makefile",
                "procfile",
            }
        )

        if supported and normalized not in filtered_paths:
            filtered_paths.append(normalized)

    selected_paths = filtered_paths[:max_files]

    async def fetch_one(path):
        args = {
            "owner": owner,
            "repo": repo,
            "path": path,
        }

        authorize_tool("get_file_contents", args, owner, repo)

        try:
            result = await session.call_tool(
                "get_file_contents",
                arguments=args,
            )
        except Exception as exc:
            _raise_if_auth_challenge(str(exc))
            _raise_if_pat_authentication_failure(exc)
            return None

        if getattr(result, "isError", False):
            error_text = _text(result)
            _raise_if_auth_challenge(error_text)
            _raise_if_pat_authentication_failure(error_text)
            return None

        # A directory response or resource link is not file content.
        if any(
            getattr(block, "type", None) == "resource_link"
            for block in getattr(result, "content", None) or []
        ):
            return None

        content = _clean_file_text(_text(result))

        if not content:
            return None

        return {
            "path": path,
            "content": content,
        }

    fetched = await asyncio.gather(
        *(fetch_one(path) for path in selected_paths),
        return_exceptions=True,
    )

    files = []

    for item in fetched:
        if isinstance(
            item,
            (GitHubMCPAuthenticationRequired, GitHubPATAuthenticationFailed),
        ):
            raise item

        if isinstance(item, GitHubPATAuthenticationFailed):
            raise item

        if isinstance(item, BaseException):
            _raise_if_auth_challenge(str(item))
            _raise_if_pat_authentication_failure(item)
            continue

        if isinstance(item, dict):
            files.append(item)

    if not files:
        raise RuntimeError(
            f"GitHub MCP returned no readable files from {owner}/{repo}. "
            "The repository may be empty, inaccessible, or the MCP tools "
            "may not expose its files."
        )

    # Attach commit metadata without exceeding the GitHub API concurrency limit.
    semaphore = asyncio.Semaphore(6)

    async def enrich(item):
        async with semaphore:
            try:
                return await asyncio.to_thread(
                    _attach_commit_metadata,
                    owner,
                    repo,
                    item,
                    token,
                )
            except Exception as exc:
                _raise_if_pat_authentication_failure(exc)
                raise

    return await asyncio.gather(
        *(enrich(item) for item in files)
    )




def _not_retrieved(unretrieved: Optional[list], path: str, reason: str) -> None:
    if unretrieved is not None:
        unretrieved.append({"path": path, "reason": reason})



def _directory_entries(text: str) -> Optional[List[Dict[str, Any]]]:
    """Parse a GitHub MCP directory listing.

    Returns [] for a valid empty listing and None for an invalid response.
    """
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None

    valid_types = {"file", "dir", "symlink", "submodule"}

    if isinstance(payload, list):
        if not all(isinstance(item, dict) for item in payload):
            return None

        if not payload:
            return []

        entries = [
            item for item in payload
            if item.get("type") in valid_types
            and isinstance(item.get("path"), str)
        ]

        return entries if len(entries) == len(payload) else None

    if isinstance(payload, dict):
        entries = [
            item for item in _walk_json(payload)
            if isinstance(item, dict)
            and item.get("type") in valid_types
            and isinstance(item.get("path"), str)
        ]

        if entries:
            return entries

        # Recognize explicitly empty directory-listing containers.
        for key in ("items", "entries", "files", "content"):
            if isinstance(payload.get(key), list) and not payload[key]:
                return []

    return None



async def _fetch_manifests_with_session(
    session: Any,
    owner: str,
    repo: str,
    max_files: int,
    unretrieved: Optional[list] = None,
):
    """Discover and retrieve dependency manifests through GitHub MCP."""

    async def call(path):
        args = {"owner": owner, "repo": repo, "path": path}
        authorize_tool("get_file_contents", args, owner, repo)

        result = await session.call_tool(
            "get_file_contents",
            arguments=args,
        )

        if getattr(result, "isError", False):
            error_text = _text(result)
            _raise_if_auth_challenge(error_text)
            _raise_if_pat_authentication_failure(error_text)
            return None

        return result

    manifests: List[str] = []
    pending = ["/"]
    listed = 0

    while pending and listed < MAX_MANIFEST_DIRECTORIES:
        directory = pending.pop(0)
        listed += 1

        result = await call(directory)
        entries = (
            _directory_entries(_text(result))
            if result is not None
            else None
        )

        if entries is None:
            if directory == "/":
                raise RuntimeError(
                    "GitHub MCP did not return a valid repository directory listing."
                )

            _not_retrieved(
                unretrieved,
                directory,
                "Directory listing failed or returned an invalid response.",
            )
            continue

        if not entries:
            continue

        for entry in entries:
            path = entry["path"].strip("/")

            if any(
                part.lower() in IGNORED_PARTS
                for part in path.split("/")
            ):
                continue

            if entry["type"] == "dir":
                pending.append(path)
            elif is_supported_manifest(path):
                manifests.append(path)

    for directory in pending:
        _not_retrieved(
            unretrieved,
            directory,
            "Directory limit reached before it was searched.",
        )

    manifests = sorted(
        set(manifests),
        key=lambda path: (path.count("/"), path.lower()),
    )

    for path in manifests[max_files:]:
        _not_retrieved(
            unretrieved,
            path,
            "Manifest file-count limit reached.",
        )

    files = []

    for path in manifests[:max_files]:
        result = await call(path)

        if result is None:
            _not_retrieved(
                unretrieved,
                path,
                "Manifest could not be read.",
            )
            continue

        if any(
            getattr(block, "type", None) == "resource_link"
            for block in getattr(result, "content", None) or []
        ):
            _not_retrieved(
                unretrieved,
                path,
                "Manifest is too large for GitHub MCP to return.",
            )
            continue

        content = _clean_file_text(_text(result))

        # Empty manifests are valid retrieved files.
        files.append({
            "path": path,
            "content": content,
        })

    return files

async def _retrieve_private_async(owner, repo, question, max_files, token,
                                  manifests_only=False, unretrieved=None):
    async with stdio_client(_server_parameters(token=token)) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            if manifests_only:
                return await _fetch_manifests_with_session(
                    session, owner, repo, max_files, unretrieved
                )
            return await _fetch_files_with_session(
                session, owner, repo, question, max_files, token=token
            )


class GitHubMCPClient:
    """GitHub MCP client compatible with the existing LangGraph orchestrator."""
    def __init__(self, token: Optional[str] = None):
        self._token = (token or "").strip()

    @staticmethod
    def discover_repositories(token: str) -> List[Dict[str, Any]]:
        return discover_repositories(token)

    @staticmethod
    def get_repository_owner_email(token: str, repository_full_name: str) -> str:
        """Resolve an email belonging to the personal repo owner or an org owner."""
        return _get_repository_owner_email(token, repository_full_name)

    async def retrieve(
        self,
        owner: str,
        repo: str,
        question: str = "",
        max_files: int = 6,
        visibility: str = "Public",
        token: Optional[str] = None,
        manifests_only: bool = False,
        unretrieved: Optional[list] = None,
        public_cache=None,
    ) -> List[Dict[str, Any]]:
        """Retrieve repository files.

        With manifests_only=True only dependency manifests are returned, and
        any that could not be read are appended to ``unretrieved``.
        """
        validate_repository(owner, repo)
        visibility_value = _normalise_visibility(visibility)
        if not isinstance(max_files, int) or isinstance(max_files, bool) or max_files < 1:
            raise ValueError("max_files must be a positive integer.")
        max_files = min(max_files, 30)

        if visibility_value == "private":
            secret = (token or self._token or "").strip()
            if not secret:
                raise PermissionError("A GitHub PAT is required for a private repository.")
            try:
                return await _retrieve_private_async(
                    owner, repo, question or "", max_files, secret,
                    manifests_only, unretrieved,
                )
            except (GitHubMCPAuthenticationRequired, GitHubPATAuthenticationFailed):
                raise
            except Exception as exc:
                if _is_pat_authentication_failure(exc):
                    # Keep invalid/expired PATs distinct from genuine retrieval
                    # failures so reliability metrics do not count auth rejection.
                    log.info(
                        "Private GitHub PAT was rejected for %s/%s (%s).",
                        owner,
                        repo,
                        type(exc).__name__,
                    )
                    raise GitHubPATAuthenticationFailed(
                        "GitHub rejected the supplied PAT. Verify that it is "
                        "valid, unexpired, and has repository read access."
                    ) from None

                def describe_exception(error):
                    if isinstance(error, BaseExceptionGroup):
                        return " | ".join(
                            describe_exception(child)
                            for child in error.exceptions
                        )

                    detail = " ".join(str(error).split())

                    # Redact GitHub PATs before writing diagnostic information to logs.
                    detail = re.sub(
                        r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})\b",
                        "[REDACTED_GITHUB_TOKEN]",
                        detail,
                    )

                    detail = re.sub(
                        r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s,;]+",
                        r"\1[REDACTED]",
                        detail,
                    )

                    return f"{type(error).__name__}: {detail[:500]}"

                error_details = describe_exception(exc)

                log.error(
                    "Private GitHub MCP retrieval failed for %s/%s: %s",
                    owner,
                    repo,
                    error_details[:2000],
                )

                raise RuntimeError(
                    "Private GitHub MCP retrieval failed. Check the application logs for the diagnostic reason."
                ) from None

        # Public repositories: use the configured token for GitHub REST API
        # requests. Raw HTTPS downloads and the Git CLI fallback remain unchanged.
        public_token = os.getenv("GITHUB_PUBLIC_TOKEN", "").strip() or None
        try:
           return await asyncio.to_thread(
    _retrieve_public_sync,
    owner,
    repo,
    question or "",
    max_files,
    public_token,
    manifests_only,
    unretrieved,
    public_cache,
)
        except Exception as api_exc:
            api_detail = " ".join(str(api_exc).split())
            api_detail = re.sub(
                r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})\b",
                "[REDACTED_GITHUB_TOKEN]",
                api_detail,
            )

            log.warning(
                "Public GitHub API retrieval failed for %s/%s (%s): %s. "
                "Attempting Git CLI fallback.",
                owner,
                repo,
                type(api_exc).__name__,
                api_detail[:400] or "No exception detail was provided.",
            )

            if unretrieved is not None:
                unretrieved.clear()  # the fallback reports its own gaps

            try:
                files = await asyncio.to_thread(
                    _retrieve_public_git_cli_sync,
                    owner,
                    repo,
                    question or "",
                    max_files,
                    manifests_only,
                    unretrieved,
                )
                log.info(
                    "Git CLI fallback retrieved %d files from public repository %s/%s.",
                    len(files),
                    owner,
                    repo,
                )
                return files
            except Exception as git_exc:
                git_detail = " ".join(str(git_exc).split())
                git_detail = re.sub(
                    r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})\b",
                    "[REDACTED_GITHUB_TOKEN]",
                    git_detail,
                )

                log.error(
                    "Both public retrieval methods failed for %s/%s. "
                    "GitHub API error (%s): %s. Git CLI error (%s): %s.",
                    owner,
                    repo,
                    type(api_exc).__name__,
                    api_detail[:400] or "No exception detail was provided.",
                    type(git_exc).__name__,
                    git_detail[:400] or "No exception detail was provided.",
                )

                raise RuntimeError(
                    "Public GitHub API retrieval failed "
                    f"({type(api_exc).__name__}: {api_detail[:250]}). "
                    "Git CLI fallback also failed "
                    f"({type(git_exc).__name__}: {git_detail[:250]})."
                ) from git_exc



def _github_json(url: str, token: Optional[str] = None) -> Any:
    """Fetch GitHub API JSON; private requests use only the supplied request-scoped PAT."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "FreshTrust-MCP",
    }
    if token and token.strip():
        headers["Authorization"] = f"Bearer {token.strip()}"

    request = Request(url, headers=headers, method="GET")
    try:
        with urlopen(request, timeout=settings.github_mcp_timeout_seconds) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        if exc.code == 401 and token:
            raise GitHubPATAuthenticationFailed(
                "GitHub rejected the supplied PAT (HTTP 401). "
                "Check whether it is invalid, revoked, or expired."
            ) from None

        if exc.code == 404:
            raise FileNotFoundError(
                "GitHub repository/resource not found or is not accessible to this request."
            ) from None

        if exc.code == 403:
            raise RuntimeError(
                "GitHub API access was denied or rate-limited. "
                "Retry after the limit resets."
            ) from None

        raise RuntimeError(
            f"GitHub API request failed with HTTP {exc.code}."
        ) from None
    except (URLError, TimeoutError) as exc:
        raise RuntimeError(f"Could not connect to GitHub ({type(exc).__name__}).") from None


def _is_valid_github_email(value: Any) -> bool:
    return isinstance(value, str) and bool(
        re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", value.strip())
    )


def _get_verified_pat_email(token: str) -> str:
    """Return the primary verified email belonging to the PAT's authenticated user."""
    try:
        email_records = _github_json(
            "https://api.github.com/user/emails?per_page=100", token=token
        )

    except GitHubPATAuthenticationFailed:
        raise
       
    except Exception:
        raise PermissionError(
            "GitHub did not allow FreshTrust to read the PAT owner's email addresses. "
            "For a classic PAT, grant the user:email scope. For a fine-grained PAT, "
            "grant the Email addresses user permission (read). Also check organization "
            "SSO authorization and GitHub API rate limits."
        ) from None

    if not isinstance(email_records, list):
        raise PermissionError("GitHub returned an unexpected email-address response.")

    verified = [
        item for item in email_records
        if isinstance(item, dict)
        and item.get("verified") is True
        and _is_valid_github_email(item.get("email"))
    ]
    if not verified:
        raise PermissionError(
            "GitHub did not return a verified email address for the authenticated PAT account. "
            "Verify an email address in GitHub and grant the PAT email-read permission."
        )

    primary = next((item for item in verified if item.get("primary") is True), None)
    return (primary or verified[0])["email"].strip()


def _get_repository_owner_email(token: str, repository_full_name: str) -> str:
    """Resolve the actual repository owner's email without guessing or using UI input.

    Personal repositories:
      - If the PAT belongs to the repository owner, use that account's primary
        verified email from GET /user/emails.
      - If the PAT belongs to a collaborator, use only the owner's public
        GitHub-profile email. GitHub does not expose another user's private email.

    Organization repositories:
      - Require the PAT account to be an active organization owner (role=admin),
        then use that owner's primary verified email.
    """
    secret = (token or "").strip()
    full_name = (repository_full_name or "").strip()
    if not secret:
        raise PermissionError("A GitHub PAT is required to resolve the repository owner email.")

    parts = full_name.split("/", 1)
    if len(parts) != 2 or not all(parts):
        raise ValueError("Repository must be supplied as owner/repository.")
    requested_owner, requested_repo = parts

    repository_data = _github_json(
        f"https://api.github.com/repos/{quote(requested_owner)}/{quote(requested_repo)}",
        token=secret,
    )
    if repository_data.get("private") is not True:
        raise PermissionError("The selected repository is not private.")

    owner_data = repository_data.get("owner") or {}
    owner_login = owner_data.get("login")
    owner_type = (owner_data.get("type") or "").strip().lower()
    if not owner_login or owner_type not in {"user", "organization"}:
        raise RuntimeError("GitHub did not return a supported repository-owner identity.")

    authenticated_user = _github_json("https://api.github.com/user", token=secret)
    authenticated_login = (authenticated_user.get("login") or "").strip()
    if not authenticated_login:
        raise PermissionError("GitHub could not identify the account associated with this PAT.")

    if owner_type == "user":
        if authenticated_login.casefold() == owner_login.casefold():
            # The PAT belongs to the repository owner. Prefer a verified account email.
            try:
                return _get_verified_pat_email(secret)
            except PermissionError as email_error:
                # A public profile email is an acceptable fallback only if GitHub
                # explicitly publishes it; never substitute a collaborator's email.
                try:
                    profile = _github_json(
                        f"https://api.github.com/users/{quote(owner_login)}", token=secret
                    )
                except Exception:
                    raise email_error
                public_email = profile.get("email") if isinstance(profile, dict) else None
                if _is_valid_github_email(public_email):
                    return public_email.strip()
                raise email_error

        # The PAT belongs to a collaborator, not the personal repository owner.
        # Only use an email the owner has explicitly made public on GitHub.
        owner_profile = _github_json(
            f"https://api.github.com/users/{quote(owner_login)}", token=secret
        )
        public_email = owner_profile.get("email") if isinstance(owner_profile, dict) else None
        if _is_valid_github_email(public_email):
            return public_email.strip()
        raise PermissionError(
            f"The entered PAT belongs to @{authenticated_login}, but the repository is owned by "
            f"@{owner_login}. GitHub does not disclose that owner's private email to collaborators. "
            "Use a PAT belonging to the repository owner with email-read permission, or ask the "
            "owner to make a contact email public on their GitHub profile. No email was sent."
        )

    # Organization-owned repository: a member PAT is not enough to identify an
    # authorized approver. Verify that the PAT account is an active org owner.
    try:
        membership = _github_json(
            f"https://api.github.com/user/memberships/orgs/{quote(owner_login)}",
            token=secret,
        )
    except Exception:
        raise PermissionError(
            f"{owner_login} is an organization. To send approval to an organization owner, "
            "the PAT account must be an active organization owner and the token must be able "
            "to read organization membership (classic PAT: read:org; fine-grained PAT: "
            "Members organization permission read). GitHub does not expose private emails "
            "of other organization owners. No email was sent."
        ) from None

    if membership.get("state") != "active" or membership.get("role") != "admin":
        raise PermissionError(
            f"The PAT account @{authenticated_login} is not an active owner of organization "
            f"{owner_login}. A repository member/collaborator cannot retrieve an owner's private "
            "email through GitHub. Use an active organization-owner PAT. No email was sent."
        )

    return _get_verified_pat_email(secret)


def _latest_file_commit(
    owner: str,
    repo: str,
    path: str,
    token: Optional[str] = None,
):
    """
    Return the latest commit SHA and committer timestamp affecting a file.

    Successful metadata responses are cached briefly to avoid repeated
    per-file GitHub API requests during repository retrieval.
    """
    cache_key = (owner.lower(), repo.lower(), path)

    now = time.monotonic()

    with _COMMIT_METADATA_LOCK:
        cached = _COMMIT_METADATA_CACHE.get(cache_key)

        if cached is not None:
            cached_at, sha, timestamp = cached

            if now - cached_at <= _COMMIT_METADATA_CACHE_TTL:
                return sha, timestamp

            _COMMIT_METADATA_CACHE.pop(cache_key, None)

    base = (
        f"https://api.github.com/repos/"
        f"{quote(owner)}/{quote(repo)}"
    )
    encoded_path = quote(path, safe="/")
    url = f"{base}/commits?path={encoded_path}&per_page=1"

    try:
        payload = _github_json(url, token=token)

        if not isinstance(payload, list) or not payload:
            return None, None

        latest = payload[0]

        if not isinstance(latest, dict):
            return None, None

        sha = latest.get("sha")
        commit = latest.get("commit") or {}
        committer = commit.get("committer") or {}
        author = commit.get("author") or {}

        timestamp = (
            committer.get("date")
            or author.get("date")
        )

        # Cache only successful metadata responses.
        if sha or timestamp:
            with _COMMIT_METADATA_LOCK:
                if len(_COMMIT_METADATA_CACHE) >= _COMMIT_METADATA_CACHE_MAX:
                    oldest_key = next(iter(_COMMIT_METADATA_CACHE))
                    _COMMIT_METADATA_CACHE.pop(oldest_key, None)

                _COMMIT_METADATA_CACHE[cache_key] = (
                    time.monotonic(),
                    sha,
                    timestamp,
                )

        return sha, timestamp

    except Exception:
        # Metadata failures must not prevent file retrieval.
        return None, None


def _attach_commit_metadata(
    owner: str,
    repo: str,
    file_item: Dict[str, Any],
    token: Optional[str] = None,
) -> Dict[str, Any]:
    sha, timestamp = _latest_file_commit(
        owner,
        repo,
        file_item["path"],
        token,
    )

    return {
        **file_item,
        "commit_sha": sha,
        "commit_timestamp": timestamp,
    }

def _github_raw_text(
    url: str,
    max_bytes: Optional[int] = None,
    raise_on_404: bool = False,
) -> str:
    request = Request(
        url,
        headers={
            "User-Agent": "FreshTrust-MCP",
            "Accept": "text/plain",
        },
        method="GET",
    )

    try:
        with urlopen(
            request,
            timeout=settings.github_mcp_timeout_seconds,
        ) as response:
            limit = max_bytes or settings.max_file_chars
            return response.read(limit + 1).decode(
                "utf-8",
                errors="replace",
            )

    except HTTPError as exc:
        if exc.code == 404:
            if raise_on_404:
                raise FileNotFoundError(
                    "Public repository file was not found."
                ) from None
            return ""

        raise RuntimeError(
            f"Public file download failed with HTTP {exc.code}."
        ) from None

    except (URLError, TimeoutError) as exc:
        raise RuntimeError(
            f"Could not download public repository file ({type(exc).__name__})."
        ) from None


def _retrieve_public_git_cli_sync(
    owner: str,
    repo: str,
    question: str,
    max_files: int,
    manifests_only: bool = False,
    unretrieved: Optional[list] = None,
) -> List[Dict[str, Any]]:
    """
    Retrieve a public repository using a shallow Git clone.

    This is used only after the anonymous GitHub REST/raw HTTPS retrieval
    path fails. Private repositories must never call this function.

    The returned commit_sha identifies the exact cloned repository snapshot.
    File-level last-modified timestamps are left unknown because a depth-1
    clone does not reliably contain each file's historical last-changing
    commit.
    """
    git_executable = shutil.which("git")
    if not git_executable:
        raise RuntimeError(
            "Git CLI fallback is unavailable: the 'git' executable was not "
            "found in PATH."
        )

    clone_url = f"https://github.com/{owner}/{repo}.git"
    timeout_seconds = max(
        180,
        int(settings.github_mcp_timeout_seconds or 0),
    )

    with tempfile.TemporaryDirectory(prefix="freshtrust-public-git-") as temp_dir:
        repository_dir = Path(temp_dir) / "repository"

        clone_result = subprocess.run(
            [
                git_executable,
                "clone",
                "--depth",
                "1",
                "--single-branch",
                "--no-tags",
                clone_url,
                str(repository_dir),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )

        if clone_result.returncode != 0:
            diagnostic = (clone_result.stderr or clone_result.stdout or "").strip()
            raise RuntimeError(
                "Git CLI could not clone the public repository"
                + (f": {diagnostic[:500]}" if diagnostic else ".")
            )

        head_result = subprocess.run(
            [
                git_executable,
                "-C",
                str(repository_dir),
                "rev-parse",
                "HEAD",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if head_result.returncode != 0:
            raise RuntimeError(
                "Git CLI cloned the repository but could not determine its "
                "HEAD commit."
            )

        snapshot_sha = head_result.stdout.strip()
        if not re.fullmatch(r"[0-9a-fA-F]{40,64}", snapshot_sha):
            raise RuntimeError(
                "Git CLI returned an invalid repository snapshot commit SHA."
            )

        # Read tree entries in NUL-delimited form so paths containing spaces
        # or unusual characters are not split incorrectly.
        tree_result = subprocess.run(
            [
                git_executable,
                "-C",
                str(repository_dir),
                "ls-tree",
                "-r",
                "--full-tree",
                "-z",
                "HEAD",
            ],
            capture_output=True,
            timeout=60,
            check=False,
        )
        if tree_result.returncode != 0:
            diagnostic = tree_result.stderr.decode(
                "utf-8", errors="replace"
            ).strip()
            raise RuntimeError(
                "Git CLI could not list repository files"
                + (f": {diagnostic[:400]}" if diagnostic else ".")
            )

        candidates: List[str] = []
        for entry in tree_result.stdout.split(b"\0"):
            if not entry:
                continue

            metadata, separator, raw_path = entry.partition(b"\t")
            if not separator:
                continue

            metadata_parts = metadata.decode(
                "ascii", errors="replace"
            ).split()
            if len(metadata_parts) != 3:
                continue

            file_mode, object_type, _object_sha = metadata_parts

            # Only regular tracked files are retrieved. Exclude symlinks,
            # submodules, and tree entries.
            if object_type != "blob" or file_mode == "120000":
                continue

            path = raw_path.decode("utf-8", errors="replace")
            if not path:
                continue

            try:
                validate_repository_path(path)
            except (PermissionError, ValueError):
                continue

            path_parts = path.split("/")
            if any(part.lower() in IGNORED_PARTS for part in path_parts):
                continue

            suffix = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
            manifest_name = path.rsplit("/", 1)[-1].lower()

            if (
                is_supported_manifest(path) if manifests_only
                else suffix in SUPPORTED_SUFFIXES
                or manifest_name in {"pipfile.lock", "poetry.lock"}
            ):
                candidates.append(path)

        if not candidates and manifests_only:
            return []

        if not candidates:
            raise RuntimeError(
                f"No supported source files were found in public repository "
                f"{owner}/{repo} using Git CLI."
            )

        question_terms = {
            term.lower()
            for term in re.findall(r"[A-Za-z0-9_]{3,}", question or "")
        }

        ranked_paths = []
        for path in candidates:
            lower = path.lower()
            score = sum(1 for term in question_terms if term in lower)

            if lower in {
                "readme.md",
                "pyproject.toml",
                "requirements.txt",
                "pipfile.lock",
                "poetry.lock",
                "package.json",
            }:
                score += 5
            elif lower.endswith(("/readme.md", "/main.py", "/app.py")):
                score += 3

            ranked_paths.append((score, path))

        ranked_paths.sort(
            key=lambda item: (
                -item[0],
                item[1].count("/"),
                item[1].lower(),
            )
        )
        selected_paths = [
            path for _, path in ranked_paths[:max_files]
        ]
        if manifests_only:
            for _, path in ranked_paths[max_files:]:
                _not_retrieved(unretrieved, path, "Manifest file-count limit reached.")

        files: List[Dict[str, Any]] = []
        repository_root = repository_dir.resolve()

        for path in selected_paths:
            file_path = repository_dir.joinpath(*path.split("/"))

            try:
                # Do not follow symlinks or paths resolving outside the clone.
                if file_path.is_symlink():
                    continue

                resolved_path = file_path.resolve(strict=True)
                if not resolved_path.is_relative_to(repository_root):
                    continue
                if not resolved_path.is_file():
                    continue

                limit = (
                    MAX_MANIFEST_BYTES
                    if manifests_only
                    else settings.max_file_chars
                )

                if manifests_only:
                    with resolved_path.open("rb") as source_file:
                        raw_content = source_file.read(limit + 1)

                    if len(raw_content) > limit:
                        _not_retrieved(
                            unretrieved,
                            path,
                            "Manifest exceeds the size limit.",
                        )
                        continue

                    content = raw_content.decode("utf-8", errors="replace").strip()

                else:
                    with resolved_path.open(
                        "r",
                        encoding="utf-8",
                        errors="replace",
                    ) as source_file:
                        content = source_file.read(limit).strip()
            except (OSError, RuntimeError, ValueError):
                if manifests_only:
                    _not_retrieved(unretrieved, path, "Manifest could not be read.")
                continue

            if not content and not manifests_only:
                continue

            files.append(
                {
                    "path": path,
                    "content": content,
                    # This SHA identifies the exact snapshot from which
                    # content was read; it is not claimed as the file's
                    # historical last-modified commit.
                    "commit_sha": snapshot_sha,
                    "commit_timestamp": None,
                    "retrieval_source": "github_cli_fallback",
                    "repository_snapshot_sha": snapshot_sha,
                }
            )

        if not files and not manifests_only:
            raise RuntimeError(
                f"Git CLI cloned public repository {owner}/{repo}, but no "
                "readable supported source files could be extracted."
            )

        return files


def _retrieve_public_sync(
    owner: str,
    repo: str,
    question: str,
    max_files: int,
    token: Optional[str] = None,
    manifests_only: bool = False,
    unretrieved: Optional[list] = None,
    public_cache=None,
):
    """
    Retrieve files from a public GitHub repository.

    The Git tree blob SHA is used to validate cached file content.
    Raw public file downloads remain unauthenticated.

    Manifest-only retrieval deliberately bypasses the normal content cache
    because dependency scanning requires complete, untruncated file content.
    """
    base = (
        f"https://api.github.com/repos/"
        f"{quote(owner)}/{quote(repo)}"
    )

    repository = _github_json(base, token=token)
    branch = repository.get("default_branch")

    if not branch:
        raise RuntimeError("GitHub did not provide a default branch.")

    tree_payload = _github_json(
        f"{base}/git/trees/{quote(branch, safe='')}?recursive=1",
        token=token,
    )

    tree = tree_payload.get("tree", [])
    if tree_payload.get("truncated") and not manifests_only:
        raise RuntimeError(
            "GitHub returned a truncated repository tree. "
            "Using the Git CLI fallback to retrieve a complete file listing."
        )

    if not isinstance(tree, list):
        raise RuntimeError("GitHub returned an invalid repository tree.")

    question_terms = {
        term.lower()
        for term in re.findall(r"[A-Za-z0-9_]{3,}", question or "")
    }

    candidates = []

    for item in tree:
        if not isinstance(item, dict) or item.get("type") != "blob":
            continue

        path = item.get("path", "")
        blob_sha = item.get("sha")

        if not isinstance(path, str) or not path:
            continue

        if any(
            part.lower() in IGNORED_PARTS
            for part in path.split("/")
        ):
            continue

        suffix = (
            "." + path.rsplit(".", 1)[-1].lower()
            if "." in path
            else ""
        )

        manifest_name = path.rsplit("/", 1)[-1].lower()

        supported = (
            is_supported_manifest(path)
            if manifests_only
            else (
                suffix in SUPPORTED_SUFFIXES
                or manifest_name in {"pipfile.lock", "poetry.lock"}
            )
        )

        if supported:
            candidates.append((path, blob_sha))

    if manifests_only and tree_payload.get("truncated"):
        _not_retrieved(
            unretrieved,
            "(repository tree)",
            "GitHub truncated the file listing.",
        )

    if not candidates and manifests_only:
        return []

    if not candidates:
        raise RuntimeError(
            f"No supported source files were found in {owner}/{repo}."
        )

    ranked_paths = []

    for path, blob_sha in candidates:
        lower = path.lower()

        score = sum(
            1 for term in question_terms
            if term in lower
        )

        if lower in {
            "readme.md",
            "pyproject.toml",
            "requirements.txt",
            "pipfile.lock",
            "poetry.lock",
            "package.json",
        }:
            score += 5

        elif lower.endswith((
            "/readme.md",
            "/main.py",
            "/app.py",
        )):
            score += 3

        ranked_paths.append((score, path, blob_sha))

    ranked_paths.sort(
        key=lambda item: (
            -item[0],
            item[1].count("/"),
            item[1].lower(),
        )
    )

    selected_files = [
        (path, blob_sha)
        for _, path, blob_sha in ranked_paths[:max_files]
    ]

    if manifests_only:
        for _, path, _ in ranked_paths[max_files:]:
            _not_retrieved(
                unretrieved,
                path,
                "Manifest file-count limit reached.",
            )

    raw_root = (
        f"https://raw.githubusercontent.com/"
        f"{quote(owner)}/{quote(repo)}/"
        f"{quote(branch, safe='')}"
    )

    repo_key = f"{owner}/{repo}"

    def fetch(selected):
        path, blob_sha = selected

        # Manifest scanning requires complete content, so do not use
        # the normal source-file cache for this retrieval mode.
        if manifests_only:
            encoded_path = "/".join(
                quote(part, safe="")
                for part in path.split("/")
            )

            url = f"{raw_root}/{encoded_path}"

            try:
                content = _github_raw_text(
                    url,
                    MAX_MANIFEST_BYTES,
                    raise_on_404=True,
                )

            except FileNotFoundError:
                _not_retrieved(
                    unretrieved,
                    path,
                    "Manifest file was not found in the repository.",
                )
                return None

            if len(content.encode("utf-8")) > MAX_MANIFEST_BYTES:
                _not_retrieved(
                    unretrieved,
                    path,
                    "Manifest exceeds the size limit.",
                )
                return None

            return {
                "path": path,
                "content": content.strip(),
            }

        # A blob SHA identifies the exact file content revision.
        # Reuse cached content only when that SHA matches.
        cached_item = None

        if (
            public_cache is not None
            and isinstance(blob_sha, str)
            and blob_sha
        ):
            try:
                cached_item = public_cache.get(
                    repo_key,
                    path,
                    revision=blob_sha,
                )
            except Exception:
                log.warning(
                    "Public file cache read failed for %s/%s:%s.",
                    owner,
                    repo,
                    path,
                    exc_info=True,
                )

        if cached_item is not None:
            content = cached_item.get("content", "")

            if isinstance(content, str) and content.strip():
                file_item = {
                    "path": path,
                    "content": content,
                }

                return _attach_commit_metadata(
                    owner,
                    repo,
                    file_item,
                    token=token,
                )

        # Cache miss or changed blob SHA: download the current file.
        encoded_path = "/".join(
            quote(part, safe="")
            for part in path.split("/")
        )

        url = f"{raw_root}/{encoded_path}"

        try:
            content = _github_raw_text(
                url,
                raise_on_404=True,
            )
        except FileNotFoundError:
            _not_retrieved(
                unretrieved,
                path,
                "Source file was not found in the repository.",
            )
            return None

        content = (content[:settings.max_file_chars] or "").strip()

        if not content:
            return None

        file_item = _attach_commit_metadata(
            owner,
            repo,
            {
                "path": path,
                "content": content,
            },
            token=token,
        )

        # Store content under its Git tree blob SHA, not its commit SHA.
        if (
            public_cache is not None
            and isinstance(blob_sha, str)
            and blob_sha
        ):
            try:
                public_cache.put(
                    repo_key,
                    path,
                    content,
                    revision=blob_sha,
                    commit_sha=file_item.get("commit_sha"),
                    commit_timestamp=file_item.get("commit_timestamp"),
                )

            except Exception:
                log.warning(
                    "Public file cache write failed for %s/%s:%s.",
                    owner,
                    repo,
                    path,
                    exc_info=True,
                )

        return file_item

    # Bound concurrent file downloads and metadata lookups.
    with ThreadPoolExecutor(
        max_workers=min(6, max(1, len(selected_files)))
    ) as pool:
        files = [
            item
            for item in pool.map(fetch, selected_files)
            if item
        ]

    if not files and not manifests_only:
        raise RuntimeError(
            f"No readable files could be retrieved from public "
            f"repository {owner}/{repo}."
        )

    return files