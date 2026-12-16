from mcp_layer.knowledge_sources.osv_client import OSVClient


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self):
        self.posts = []
        self.gets = []

    def post(self, url, **kwargs):
        self.posts.append((url, kwargs))
        return FakeResponse({"results": [{"vulns": [{"id": "GHSA-test-1234"}]}]})

    def get(self, url, **kwargs):
        self.gets.append((url, kwargs))
        return FakeResponse({
            "id": "GHSA-test-1234",
            "summary": "Test advisory",
            "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
            "references": [{"type": "WEB", "url": "https://example.test/advisory"}],
        })


def test_scan_batches_queries_and_fetches_full_advisory():
    session = FakeSession()
    client = OSVClient(session=session)
    result = client.scan([{"name": "flask", "version": "1.0.0", "ecosystem": "PyPI"}])

    assert result["checked"] == 1
    assert result["vulnerabilities_found"] == 1
    assert result["findings"][0]["advisory"]["summary"] == "Test advisory"
    assert session.posts[0][0].endswith("/querybatch")
    assert session.gets[0][0].endswith("/vulns/GHSA-test-1234")


def test_scan_reports_no_vulnerabilities():
    class NoVulnSession(FakeSession):
        def post(self, url, **kwargs):
            self.posts.append((url, kwargs))
            return FakeResponse({"results": [{}]})

    result = OSVClient(session=NoVulnSession()).scan([
        {"name": "flask", "version": "3.0.0", "ecosystem": "PyPI"}
    ])
    assert result["checked"] == 1
    assert result["findings"] == []
    assert result["vulnerabilities_found"] == 0
