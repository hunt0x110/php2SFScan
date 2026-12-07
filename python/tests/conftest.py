"""Deterministic hostname resolution for local-only test fixtures.

The HTTP and TLS fixtures bind to 127.0.0.1. Depending on the runner's
/etc/hosts and resolver ordering, "localhost" may otherwise resolve to ::1
first (or alongside IPv4), which the scanner intentionally rejects under its
reserved-address policy. Keep the tests focused on their IPv4-bound fixtures by
mapping only the test hostname to 127.0.0.1. This file is test-only and is not
included in either packaged scanner.
"""

import socket

import pytest


@pytest.fixture(autouse=True)
def localhost_uses_ipv4_fixture(monkeypatch):
    """Make localhost deterministic for fixtures bound to IPv4 loopback."""
    real_getaddrinfo = socket.getaddrinfo

    def fixture_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        if host in ("localhost", "localhost."):
            host = "127.0.0.1"
            if family in (0, socket.AF_UNSPEC):
                family = socket.AF_INET
        return real_getaddrinfo(host, port, family, type, proto, flags)

    monkeypatch.setattr(socket, "getaddrinfo", fixture_getaddrinfo)
