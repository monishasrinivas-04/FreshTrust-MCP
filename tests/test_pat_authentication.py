
import pytest
from urllib.error import HTTPError

from mcp_layer import github_client as gc


def make_http_error(status_code):
    return HTTPError(
        url="https://api.github.com/user",
        code=status_code,
        msg="Test response",
        hdrs=None,
        fp=None,
    )


@pytest.mark.parametrize(
    "error",
    [
        make_http_error(401),
        "Bad credentials",
        "HTTP 401 Unauthorized",
        "Invalid token",
        "Token expired",
    ],
)
def test_explicit_pat_authentication_errors_are_detected(error):
    with pytest.raises(gc.GitHubPATAuthenticationFailed):
        gc._raise_if_pat_authentication_failure(error)


@pytest.mark.parametrize(
    "error",
    [
        make_http_error(403),
        make_http_error(404),
        "Permission denied",
        "Repository not found",
        "Connection timed out",
    ],
)
def test_non_authentication_errors_are_not_classified_as_invalid_pat(error):
    # These errors must not be mistaken for an invalid or expired PAT.
    gc._raise_if_pat_authentication_failure(error)


def test_github_json_classifies_http_401_as_pat_failure(monkeypatch):
    def fake_urlopen(request, timeout):
        raise make_http_error(401)

    monkeypatch.setattr(gc, "urlopen", fake_urlopen)

    with pytest.raises(gc.GitHubPATAuthenticationFailed):
        gc._github_json(
            "https://api.github.com/user",
            token="dummy-test-token",
        )


def test_github_json_does_not_classify_http_403_as_invalid_pat(monkeypatch):
    def fake_urlopen(request, timeout):
        raise make_http_error(403)

    monkeypatch.setattr(gc, "urlopen", fake_urlopen)

    with pytest.raises(RuntimeError) as exc_info:
        gc._github_json(
            "https://api.github.com/user",
            token="dummy-test-token",
        )

    assert "denied or rate-limited" in str(exc_info.value)


def test_verified_email_preserves_pat_authentication_exception(monkeypatch):
    def fake_github_json(url, token=None):
        raise gc.GitHubPATAuthenticationFailed(
            "GitHub rejected the supplied PAT (HTTP 401)."
        )

    monkeypatch.setattr(gc, "_github_json", fake_github_json)

    with pytest.raises(gc.GitHubPATAuthenticationFailed):
        gc._get_verified_pat_email("dummy-test-token")



