import ipaddress

import pytest

from php2sfscan.errors import ScanCancelled, ScopeError
from php2sfscan.scope import (
    CancellationToken,
    RateLimiter,
    build_scope,
    load_scope_file,
    normalize_target,
    validate_target,
)


def test_normalize_target_defaults_to_https():
    assert normalize_target("example.com") == "https://example.com/"
    assert normalize_target("HTTP://EXAMPLE.com:80/path?q=1#fragment") == "http://example.com/path?q=1"
    assert normalize_target("https://example.com:8443/x") == "https://example.com:8443/x"


def test_normalize_target_ipv6():
    assert normalize_target("http://[::1]:8080/x") == "http://[::1]:8080/x"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "ftp://example.com",
        "https://user:pass@example.com/",
        "https://example.com:99999/",
        "https://exa mple.com/",
        "https://example.com/\x00",
        "https://example.com\\path",
    ],
)


def test_normalize_target_rejects_unsafe(value):
    with pytest.raises(ValueError):
        normalize_target(value)


def test_validate_target_alias():
    assert validate_target("example.com") == "https://example.com/"


def test_private_addresses_require_explicit_flag():
    scope = build_scope("http://127.0.0.1:8080/", allow_private=False)
    with pytest.raises(ScopeError):
        scope.validate_resolution(["127.0.0.1"])

    lab = build_scope("http://127.0.0.1:8080/", allow_private=True)
    assert lab.validate_resolution(["127.0.0.1"]) == ["127.0.0.1"]


@pytest.mark.parametrize("address", ["169.254.1.10", "224.0.0.1", "0.0.0.0"])


def test_always_forbidden_addresses(address):
    scope = build_scope("http://example.com/", allow_private=True)
    with pytest.raises(ScopeError):
        scope.validate_resolution([address])


def test_scope_file_supports_urls_wildcards_and_cidrs(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text(
        "# authorized assets\n"
        "https://example.com/some/path\n"
        "*.example.org\n"
        "10.0.0.0/8\n"
        "93.184.216.34\n",
        encoding="utf-8",
    )
    entries = load_scope_file(str(path))
    assert "example.com" in entries["hosts"]
    assert "example.org" in entries["wildcards"]
    assert "10.0.0.0/8" in entries["networks"]
    assert "93.184.216.34" in entries["ips"]

    scope = build_scope(
        "https://api.example.org/",
        scope_file=str(path),
        authorized=True,
    )
    assert scope.host_allowed("api.example.org")
    assert not scope.host_allowed("example.org")


def test_scope_file_rejects_target_outside_scope(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("example.com\n", encoding="utf-8")
    with pytest.raises(ScopeError):
        build_scope("https://other.example/", scope_file=str(path), authorized=True)


def test_cidr_scope_checks_resolved_address(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("127.0.0.0/8\n", encoding="utf-8")
    scope = build_scope(
        "http://127.0.0.1:8080/",
        scope_file=str(path),
        allow_private=True,
        authorized=True,
    )
    assert scope.validate_resolution(["127.0.0.1"]) == ["127.0.0.1"]
    with pytest.raises(ScopeError):
        scope.validate_resolution(["10.1.2.3"])


def test_origin_ip_requires_authorization():
    with pytest.raises(ScopeError):
        build_scope("https://example.com/", origin_ip="93.184.216.34", authorized=False)

    scope = build_scope(
        "https://example.com/", origin_ip="93.184.216.34", authorized=True
    )
    assert scope.origin_ip == "93.184.216.34"

    with pytest.raises(ScopeError):
        build_scope(
            "https://example.com/",
            origin_ip="origin.example.com",
            authorized=True,
        )


def test_origin_ip_rejects_private_without_flag():
    with pytest.raises(ScopeError):
        build_scope(
            "https://example.com/",
            origin_ip="127.0.0.1",
            authorized=True,
            allow_private=False,
        )


def test_cancellation_token_raises():
    token = CancellationToken()
    token.cancel()
    assert token.cancelled
    with pytest.raises(ScanCancelled):
        token.raise_if_cancelled()


def test_rate_limiter_respects_cancellation():
    token = CancellationToken()
    token.cancel()
    with pytest.raises(ScanCancelled):
        RateLimiter(1000, cancellation=token).acquire()


def test_rate_limiter_basic():
    limiter = RateLimiter(1000)
    limiter.acquire()
    limiter.wait()


def test_ip_network_type_is_used_for_policy():

    network = ipaddress.ip_network("10.0.0.0/8")
    assert ipaddress.ip_address("10.1.2.3") in network
