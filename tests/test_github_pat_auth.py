import pytest

from mcp_layer.github_client import (
    GitHubPATAuthenticationFailed,
    _is_pat_authentication_failure,
    _raise_if_pat_authentication_failure,
)


@pytest.mark.parametrize(
    "message",
    [
        "Bad credentials",
        "HTTP 401: Requires authentication",
        "The supplied token has expired",
        "Unauthorized: invalid token",
        "Resource not accessible by integration",
    ],
)
def test_explicit_github_pat_rejections_are_classified(message):
    assert _is_pat_authentication_failure(RuntimeError(message))


@pytest.mark.parametrize(
    "message",
    [
        "Repository not found",
        "GitHub rate limit exceeded (429)",
        "The requested file could not be read",
    ],
)
def test_non_auth_errors_are_not_misclassified(message):
    assert not _is_pat_authentication_failure(RuntimeError(message))


def test_pat_authentication_error_has_safe_message():
    with pytest.raises(GitHubPATAuthenticationFailed) as error:
        _raise_if_pat_authentication_failure("Bad credentials")

    assert "valid" in str(error.value)
    assert "expired" in str(error.value)
