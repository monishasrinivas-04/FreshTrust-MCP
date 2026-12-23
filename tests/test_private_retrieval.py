import asyncio
import json
from types import SimpleNamespace
import pytest
from mcp_layer import github_client as gc


class _FakePrivateSession:
    def __init__(self):
        self.files = {
            "README.md": "# Demo project\nA sample project.",
            "pyproject.toml": "[project]\nname='demo'",
            "package.json": '{"name":"demo"}',
            "src/main.py": "from src.core import run\nrun()",
            "src/core.py": "def run():\n    return 'working source code'",
        }

    async def list_tools(self):
        tools = [
            SimpleNamespace(
                name="get_file_contents",
                inputSchema={
                    "properties": {
                        "owner": {}, "repo": {}, "path": {}
                    },
                    "required": ["owner", "repo", "path"],
                },
            ),
            SimpleNamespace(
                name="search_code",
                inputSchema={
                    "properties": {"query": {}},
                    "required": ["query"],
                },
            ),
        ]
        return SimpleNamespace(tools=tools)

    async def call_tool(self, name, arguments):
        path = arguments.get("path", "")
        if name == "search_code":
            # Simulate GitHub code search returning only docs/config.
            return SimpleNamespace(
                isError=False,
                content=[SimpleNamespace(
                    type="text",
                    text=json.dumps({
                        "items": [
                            {"path": "README.md"},
                            {"path": "pyproject.toml"},
                            {"path": "package.json"},
                        ]
                    }),
                )],
            )

        if path == "/":
            entries = [
                {"path": "README.md", "type": "file"},
                {"path": "pyproject.toml", "type": "file"},
                {"path": "package.json", "type": "file"},
                {"path": "src", "type": "dir"},
            ]
            payload = json.dumps(entries)
        elif path == "src":
            payload = json.dumps([
                {"path": "src/main.py", "type": "file"},
                {"path": "src/core.py", "type": "file"},
            ])
        elif path in self.files:
            payload = self.files[path]
        else:
            return SimpleNamespace(isError=True, content=[])

        return SimpleNamespace(
            isError=False,
            content=[SimpleNamespace(type="text", text=payload)],
        )


def test_private_retrieval_discovers_source_files_beyond_search_hits(monkeypatch):
    monkeypatch.setattr(
        gc,
        "_attach_commit_metadata",
        lambda owner, repo, item, token=None: {
            **item, "commit_sha": "abc123", "commit_timestamp": None
        },
    )

    files = asyncio.run(
        gc._fetch_files_with_session(
            _FakePrivateSession(),
            "friend",
            "private-project",
            "what is this repo about",
            5,
            token="test-token",
        )
    )

    paths = {item["path"] for item in files}
    assert "README.md" in paths
    assert "src/main.py" in paths
    assert "src/core.py" in paths


def test_private_retrieval_propagates_pat_authentication_failure(monkeypatch):
    class _UnauthorizedSession(_FakePrivateSession):
        async def call_tool(self, name, arguments):
            if name == "get_file_contents":
                return SimpleNamespace(
                    isError=True,
                    content=[
                        SimpleNamespace(
                            type="text",
                            text="Bad credentials: HTTP 401 Unauthorized",
                        )
                    ],
                )

            return await super().call_tool(name, arguments)

    with pytest.raises(gc.GitHubPATAuthenticationFailed):
        asyncio.run(
            gc._fetch_files_with_session(
                _UnauthorizedSession(),
                "friend",
                "private-project",
                "Explain the project",
                5,
                token="dummy-test-token",
            )
        )
