import pytest

pytestmark = pytest.mark.usefixtures("localhost_uses_ipv4_fixture")

import socket
import threading
import time

from php2sfscan.http import (
    _certificate_names,
    _certificate_sans,
    fetch_tls_info,
)
from php2sfscan.orchestrator import Orchestrator
from tests.tls_fixture import CA_FILE, TlsFixtureServer


def options(**overrides):
    base = {
        "timeout": 3,
        "connect_timeout": 2,
        "rate": 100,
        "max_requests": 20,
        "retries": 0,
        "allow_private": True,
        "authorized": True,
    }
    base.update(overrides)
    return base


def test_certificate_names_flattens_nested_rdn_tuples():
    value = ((("commonName", "localhost"),), (("organizationName", "Lab"),))
    assert _certificate_names(value) == {
        "commonName": "localhost",
        "organizationName": "Lab",
    }


def test_certificate_names_accepts_dicts_lists_and_scalars():
    assert _certificate_names({"commonName": "a"}) == {"commonName": "a"}
    assert _certificate_names([("commonName", "b")]) == {"commonName": "b"}
    assert _certificate_names(None) == {}
    assert _certificate_names("unexpected") == {}
    assert _certificate_names(42) == {}


def test_certificate_sans_accepts_ip_address_kind():
    value = (("DNS", "localhost"), ("IP Address", "127.0.0.1"), ("URI", "ignored"))
    assert _certificate_sans(value) == ["localhost", "127.0.0.1"]
    assert _certificate_sans(None) == []
    assert _certificate_sans([("malformed",)]) == []


def test_tls_valid_certificate_metadata_is_complete():
    with TlsFixtureServer("valid") as server:
        info = fetch_tls_info(
            "localhost", server.port, timeout=3, ca_file=str(CA_FILE)
        )
    assert info.error is None
    assert info.metadata_complete is True
    assert info.subject["commonName"] == "localhost"
    assert info.issuer["commonName"] == "php2SFScan Test CA"
    assert info.san == ["localhost", "127.0.0.1"]
    assert info.version.startswith("TLS")
    assert info.cipher
    assert info.not_after


def test_tls_scan_reports_completed_stage(monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", str(CA_FILE))
    with TlsFixtureServer("valid") as server:
        report = Orchestrator(options()).run(server.url)
    tls_test = next(item for item in report.tests if item.name == "tls_metadata")
    assert tls_test.status == "completed"
    assert tls_test.requests == 1
    assert "issuer=php2SFScan Test CA" in tls_test.detail
    assert report.infrastructure["tls"]["metadata_complete"] is True
    assert report.request_stats["tls_attempts"] == 1
    assert report.request_stats["tls_failures"] == 0


def test_tls_expired_certificate_is_failed_without_fabricated_metadata():
    with TlsFixtureServer("expired") as server:
        info = fetch_tls_info(
            "localhost", server.port, timeout=3, ca_file=str(CA_FILE)
        )
    assert info.error is not None
    assert "expired" in info.error.lower()
    assert info.metadata_complete is False
    assert info.subject == {}
    assert info.issuer == {}
    assert info.version is None


def test_tls_hostname_mismatch_is_failed():
    with TlsFixtureServer("wrong_host") as server:
        info = fetch_tls_info(
            "localhost", server.port, timeout=3, ca_file=str(CA_FILE)
        )
    assert info.error is not None
    assert "hostname mismatch" in info.error.lower()
    assert info.metadata_complete is False


def test_tls_untrusted_certificate_is_failed():
    with TlsFixtureServer("untrusted") as server:
        info = fetch_tls_info(
            "localhost", server.port, timeout=3, ca_file=str(CA_FILE)
        )
    assert info.error is not None
    assert "certificate verification failed" in info.error.lower()
    assert info.metadata_complete is False


def test_tls_connection_timeout_is_reported():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    accepted = []

    def hold():
        try:
            connection, _ = listener.accept()
            accepted.append(connection)
            time.sleep(3)
            connection.close()
        except OSError:
            pass

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    try:
        info = fetch_tls_info("localhost", port, timeout=0.3)
    finally:
        listener.close()
        for connection in accepted:
            try:
                connection.close()
            except OSError:
                pass
    assert info.error is not None
    assert "timed out" in info.error.lower()
    assert info.metadata_complete is False


def test_tls_connection_refused_is_reported():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    info = fetch_tls_info("localhost", port, timeout=1)
    assert info.error is not None
    assert "refused" in info.error.lower()
    assert info.metadata_complete is False


def test_tls_handshake_without_certificate_metadata_is_explicit():
    with TlsFixtureServer("valid") as server:
        info = fetch_tls_info("localhost", server.port, timeout=3, verify_ssl=False)
    assert info.error is None
    assert info.metadata_complete is False
    assert info.version.startswith("TLS")
    assert info.subject == {}
    assert info.san == []


def test_tls_failure_does_not_stop_unrelated_stages():
    with TlsFixtureServer("valid", fail_first_connection=True) as server:
        report = Orchestrator(options(insecure=True)).run(server.url)
    stages = {item.name: item for item in report.tests}
    assert stages["http_discovery"].status == "completed"
    assert stages["tls_metadata"].status == "failed"
    assert stages["tls_metadata"].requests == 1
    assert stages["cdn_detection"].status == "completed"
    assert stages["php_detection"].status == "completed"
    assert report.infrastructure["http"]["status_code"] == 200
    assert report.infrastructure["tls"]["error"]
    assert report.infrastructure["tls"]["subject"] == {}
    assert report.request_stats["tls_attempts"] == 1
    assert report.request_stats["tls_failures"] == 1
    assert report.findings
