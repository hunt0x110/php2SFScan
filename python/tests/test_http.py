import pytest

from php2sfscan.errors import RequestBudgetExceeded
from php2sfscan.http import (
    HTTPClient,
    HTTPResult,
    parse_headers,
    redact_header,
    redact_headers,
    redact_text,
)
from tests.fixture_server import FixtureServer


def test_header_redaction():
    assert redact_header("Authorization", "Bearer secret") == "<redacted>"
    assert redact_header("Cookie", "a=b") == "<redacted>"
    assert redact_header("Server", "nginx") == "nginx"
    headers = redact_headers(
        {
            "Authorization": "Bearer secret",
            "Cookie": "session=1",
            "Server": "nginx",
        }
    )
    assert headers["Authorization"] == "<redacted>"
    assert headers["Cookie"] == "<redacted>"
    assert headers["Server"] == "nginx"


def test_text_redaction():
    text = redact_text("password=hunter2&token=abc123&sess=ok")
    assert "hunter2" not in text
    assert "abc123" not in text
    assert "<redacted>" in text


def test_parse_headers():
    assert parse_headers(["X-Test: value", "Authorization: Bearer t"]) == {
        "X-Test": "value",
        "Authorization": "Bearer t",
    }


@pytest.mark.parametrize(
    "value",
    ["NoColon", ": empty", "Bad Name: value", "X: a\r\nInjected: b"],
)


def test_parse_headers_rejects_invalid(value):
    with pytest.raises(ValueError):
        parse_headers([value])


def test_http_result_serialization_redacts():
    result = HTTPResult(
        status_code=200,
        headers={"Authorization": "Bearer secret", "Server": "nginx"},
        body=b"password=hunter2",
    )
    data = result.to_dict()
    assert data["headers"]["Authorization"] == "<redacted>"
    assert "hunter2" not in data["body_excerpt"]


def test_budget_is_enforced():
    with FixtureServer("clean") as server:
        client = HTTPClient(
            timeout=3,
            rate=100,
            max_requests=1,
            max_retries=0,
            url_validator=lambda url: None,
        )
        first = client.request(server.url)
        assert first.error is None
        with pytest.raises(RequestBudgetExceeded):
            client.request(server.url)
        assert client.stats.attempts == 1
        assert client.stats.budget_exceeded is True


def test_response_read_is_bounded():
    with FixtureServer("large_body") as server:
        client = HTTPClient(
            timeout=3,
            rate=100,
            max_requests=5,
            max_retries=0,
            max_bytes=1024,
            url_validator=lambda url: None,
        )
        result = client.request(server.url)
        assert result.status_code == 200
        assert result.truncated is True
        assert len(result.body) == 1024


def test_cross_host_redirect_is_refused():
    with FixtureServer("redirect_cross_host") as server:
        client = HTTPClient(
            timeout=3,
            rate=100,
            max_requests=5,
            max_retries=0,
            url_validator=lambda url: None,
        )
        result = client.request(server.url, follow_redirects=True)
        assert result.status_code == 302
        assert result.error_kind == "redirect"
        assert "cross-host redirect refused" in result.error
        assert client.stats.redirects_refused == 1


def test_url_validator_can_refuse_request():
    def refuse(url: str) -> None:
        raise ValueError("outside scope")

    with FixtureServer("clean") as server:
        client = HTTPClient(
            timeout=3,
            rate=100,
            max_requests=5,
            max_retries=0,
            url_validator=refuse,
        )
        result = client.request(server.url)
        assert result.error_kind == "scope"
        assert "outside scope" in result.error


def test_pinned_connect_ip():
    with FixtureServer("clean") as server:
        client = HTTPClient(
            timeout=3,
            rate=100,
            max_requests=5,
            max_retries=0,
            pins={"127.0.0.1": "127.0.0.1"},
            url_validator=lambda url: None,
        )
        result = client.request(server.url)
        assert result.status_code == 200


def test_unverified_ssl_option_does_not_crash():

    with FixtureServer("clean") as server:
        client = HTTPClient(
            timeout=3,
            rate=100,
            max_requests=5,
            max_retries=0,
            verify_ssl=False,
            url_validator=lambda url: None,
        )
        assert client.request(server.url).status_code == 200
