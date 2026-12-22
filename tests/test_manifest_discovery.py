import asyncio
import json
from types import SimpleNamespace

import pytest

from agents.osv_report import format_osv_report
from mcp_layer import github_client as gc
from mcp_layer.knowledge_sources.dependency_parser import parse_dependency_manifests
from mcp_layer.knowledge_sources.osv_client import OSVClient, OSVClientError
from security.authorization import authorize_tool

FILES = {
    "README.md": "readme",
    "uv.lock": '[[package]]\nname = "a"\nversion = "1.0"\n',
    "svc/pdm.lock": '[[package]]\nname = "b"\nversion = "1.0"\n',
    "svc/pylock.dev.toml": '[[packages]]\nname = "c"\nversion = "1.0"\n',
    "svc/block.py": "x = 1",
}
MANIFESTS = ["uv.lock", "svc/pdm.lock", "svc/pylock.dev.toml"]


def fake_public(monkeypatch, files):
    def api(url, token=None):
        if url.endswith("/r"):
            return {"default_branch": "main"}
        assert "/git/trees/" in url, "scans must not request commit metadata"
        return {"tree": [{"type": "blob", "path": path} for path in files]}

    monkeypatch.setattr(gc, "_github_json", api)
    monkeypatch.setattr(
    gc,
    "_github_raw_text",
    lambda url, max_bytes=None, **kwargs: files[
        url.split("/main/", 1)[1]
    ],
)


def scan_public(max_files=30):
    missing = []
    files = asyncio.run(gc.GitHubMCPClient().retrieve(
        "o", "r", max_files=max_files, manifests_only=True, unretrieved=missing))
    return [item["path"] for item in files], missing


def test_public_scan_retrieves_only_manifests(monkeypatch):
    fake_public(monkeypatch, FILES)
    assert scan_public() == (MANIFESTS, [])


def test_public_scan_reports_file_limit_and_oversize(monkeypatch):
    fake_public(monkeypatch, FILES)
    paths, missing = scan_public(max_files=2)
    assert paths == MANIFESTS[:2]
    assert [item["path"] for item in missing] == MANIFESTS[2:]

    monkeypatch.setattr(gc, "MAX_MANIFEST_BYTES", 10)
    paths, missing = scan_public()
    assert paths == [] and len(missing) == 3


class FakeSession:
    def __init__(self, large=()):
        self.large = large

    async def call_tool(self, name, arguments):
        assert name == "get_file_contents"
        path = arguments["path"]
        if path in self.large:
            return SimpleNamespace(isError=False, content=[
                SimpleNamespace(type="text", text="File is too large to display"),
                SimpleNamespace(type="resource_link"),
            ])
        if path in FILES:
            resource = SimpleNamespace(text=FILES[path])
            return SimpleNamespace(isError=False,
                                   content=[SimpleNamespace(type="resource", resource=resource)])
        prefix = "" if path == "/" else path + "/"
        entries = {}
        for name in FILES:
            if name.startswith(prefix):
                head, sep, _ = name[len(prefix):].partition("/")
                entries[prefix + head] = "dir" if sep else "file"
        listing = json.dumps([{"path": p, "type": t} for p, t in entries.items()])
        return SimpleNamespace(isError=False, content=[SimpleNamespace(type="text", text=listing)])


def test_private_scan_walks_directories_through_mcp():
    missing = []
    files = asyncio.run(gc._fetch_manifests_with_session(
        FakeSession(large={"uv.lock"}), "o", "r", 30, missing))
    assert [item["path"] for item in files] == MANIFESTS[1:]
    assert [item["path"] for item in missing] == ["uv.lock"]


def test_root_listing_is_allowed_only_as_single_slash():
    args = {"owner": "o", "repo": "r", "path": "/"}
    assert authorize_tool("get_file_contents", args, "o", "r")
    for path in ("/etc/passwd", "//", "../x"):
        with pytest.raises(PermissionError):
            authorize_tool("get_file_contents", {**args, "path": path}, "o", "r")


def test_hashed_requirements_and_uv_virtual_root():
    requirements = "aaa==1.0 \\\n    --hash=sha256:0 \\\n    --hash=sha256:1\nbbb==2.0 --hash=sha256:2\n"
    uv = '[[package]]\nname = "me"\nversion = "0.1"\nsource = { virtual = "." }\n'
    result = parse_dependency_manifests([
        {"path": "requirements.txt", "content": requirements},
        {"path": "uv.lock", "content": uv},
    ])
    assert [p["name"] for p in result["packages"]] == ["aaa", "bbb"]
    assert [s["dependency"] for s in result["skipped"]] == ["me"]


class PagedSession:
    def __init__(self, endless=False):
        self.endless = endless
        self.sent = []

    def post(self, url, json, **kwargs):
        self.sent.append(json["queries"])
        if "page_token" not in json["queries"][-1]:
            results = [{}, {"vulns": [{"id": "A"}], "next_page_token": "t"}]
        else:
            results = [{"vulns": [{"id": "B"}], **({"next_page_token": "t"} if self.endless else {})}]
        return SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"results": results})

    def get(self, url, **kwargs):
        return SimpleNamespace(raise_for_status=lambda: None,
                               json=lambda: {"id": url.rsplit("/", 1)[-1]})


PACKAGES = [{"name": n, "version": "1", "ecosystem": "PyPI"} for n in ("x", "y")]


def test_osv_pagination_is_followed():
    session = PagedSession()
    result = OSVClient(session=session).scan(PACKAGES)
    assert result["checked"] == 2
    assert [(f["package"], f["advisory"]["id"]) for f in result["findings"]] == [("y", "A"), ("y", "B")]
    assert [q["package"]["name"] for q in session.sent[1]] == ["y"]


def test_unfinished_osv_pagination_fails():
    with pytest.raises(OSVClientError):
        OSVClient(session=PagedSession(endless=True)).scan(PACKAGES)


def test_unretrieved_manifest_makes_report_partial():
    report = format_osv_report({
        "packages": PACKAGES, "scan": {"checked": 2}, "manifests": ["uv.lock"],
        "unretrieved": [{"path": "svc/pdm.lock", "reason": "Too large."}],
    })
    assert "**Assessment status:** **Partial**" in report
    assert "`svc/pdm.lock`: Too large." in report
