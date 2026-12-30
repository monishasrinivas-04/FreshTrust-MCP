
import subprocess
from pathlib import Path

import pytest

from mcp_layer import github_client as gc


def test_normal_public_retrieval_rejects_truncated_tree(monkeypatch):
    def fake_github_json(url, token=None):
        if "/git/trees/" not in url:
            return {"default_branch": "main"}

        return {
            "truncated": True,
            "tree": [
                {
                    "type": "blob",
                    "path": "main.py",
                    "sha": "abc123",
                }
            ],
        }

    monkeypatch.setattr(gc, "_github_json", fake_github_json)

    with pytest.raises(RuntimeError, match="truncated repository tree"):
        gc._retrieve_public_sync(
            "owner",
            "repo",
            "",
            5,
            manifests_only=False,
        )


def test_git_cli_manifest_limit_uses_utf8_bytes(monkeypatch):
    monkeypatch.setattr(gc.shutil, "which", lambda _: "git")
    monkeypatch.setattr(gc, "MAX_MANIFEST_BYTES", 10)

    original_run = subprocess.run

    def fake_run(command, **kwargs):
        if command[1] == "clone":
            repository_dir = Path(command[-1])
            repository_dir.mkdir(parents=True)

            (repository_dir / "uv.lock").write_text(
                "é" * 6,
                encoding="utf-8",
            )

            return subprocess.CompletedProcess(
                command,
                0,
                stdout="",
                stderr="",
            )

        if "rev-parse" in command:
            return subprocess.CompletedProcess(
                command,
                0,
                stdout="a" * 40,
                stderr="",
            )

        if "ls-tree" in command:
            entry = (
                b"100644 blob "
                + b"b" * 40
                + b"\tuv.lock\0"
            )

            return subprocess.CompletedProcess(
                command,
                0,
                stdout=entry,
                stderr=b"",
            )

        return original_run(command, **kwargs)

    monkeypatch.setattr(gc.subprocess, "run", fake_run)

    missing = []

    files = gc._retrieve_public_git_cli_sync(
        "owner",
        "repo",
        "",
        10,
        manifests_only=True,
        unretrieved=missing,
    )

    assert files == []

    assert missing == [
        {
            "path": "uv.lock",
            "reason": "Manifest exceeds the size limit.",
        }
    ]


def test_public_retrieval_reports_missing_source_file(monkeypatch):
    def fake_github_json(url, token=None):
        # Repository metadata request.
        if "/git/trees/" not in url:
            return {"default_branch": "main"}

        # Recursive repository tree request.
        return {
            "truncated": False,
            "tree": [
                {
                    "type": "blob",
                    "path": "main.py",
                    "sha": "abc123",
                }
            ],
        }

    def fake_raw_text(url, max_bytes=None, raise_on_404=False):
        assert raise_on_404 is True
        raise FileNotFoundError("Missing source file")

    monkeypatch.setattr(gc, "_github_json", fake_github_json)
    monkeypatch.setattr(gc, "_github_raw_text", fake_raw_text)

    missing = []

    with pytest.raises(RuntimeError, match="No readable files"):
        gc._retrieve_public_sync(
            "owner",
            "repo",
            "",
            5,
            manifests_only=False,
            unretrieved=missing,
        )

    assert missing == [
        {
            "path": "main.py",
            "reason": "Source file was not found in the repository.",
        }
    ]
