from php2sfscan.http import HTTPResult
from php2sfscan.php_detector import (
    build_bounded_probe_body,
    crash_signal,
)
from php2sfscan.wp_detector import login_url_for


def test_bounded_probe_size_is_bounded():
    body = build_bounded_probe_body(1)
    assert 1_000_000 <= len(body) <= 1_100_000
    assert len(body) < 8 * 1024 * 1024


def test_bounded_probe_maximum_is_eight_mib():
    body = build_bounded_probe_body(8)
    assert 8 * 1024 * 1024 - 10_000 <= len(body) <= 8 * 1024 * 1024


def test_bounded_probe_rejects_small_size_by_clamping():

    assert len(build_bounded_probe_body(0)) >= 1_000_000


def test_crash_signal_memory_exhaustion():
    control = HTTPResult(status_code=200, body=b"ok")
    probe = HTTPResult(
        status_code=200,
        body=(
            b"Allowed memory size of 134217728 bytes exhausted "
            b"(tried to allocate 20480 bytes) in Unknown on line 0"
        ),
    )
    assert crash_signal(control, probe, "php-fpm") == "php_memory_exhausted_unknown"


def test_crash_signal_empty_500():
    control = HTTPResult(status_code=200, body=b"ok")
    probe = HTTPResult(status_code=500, body=b"")
    assert crash_signal(control, probe, "php-fpm") == "differential_empty_500"


def test_crash_signal_fpm_failure():
    control = HTTPResult(status_code=200, body=b"ok")
    probe = HTTPResult(status_code=502, body=b"bad gateway")
    assert crash_signal(control, probe, "php-fpm") == "fpm_worker_failure"


def test_crash_signal_mod_php_does_not_claim_fpm_failure():
    control = HTTPResult(status_code=200, body=b"ok")
    probe = HTTPResult(status_code=503, body=b"unavailable")
    assert crash_signal(control, probe, "mod_php") is None


def test_crash_signal_empty_200():
    control = HTTPResult(status_code=200, body=b"ok")
    probe = HTTPResult(status_code=200, body=b"")
    assert crash_signal(control, probe, "php-fpm") == "differential_empty_200"


def test_crash_signal_none_without_control_body():
    control = HTTPResult(status_code=200, body=b"")
    probe = HTTPResult(status_code=500, body=b"")
    assert crash_signal(control, probe, "php-fpm") is None


def test_login_url_for_root():
    assert login_url_for("https://example.com/") == "https://example.com/wp-login.php"
    assert login_url_for("https://example.com") == "https://example.com/wp-login.php"


def test_login_url_for_subdirectory():
    assert (
        login_url_for("https://example.com/blog/")
        == "https://example.com/blog/wp-login.php"
    )


def test_login_url_preserves_existing_login_path():
    assert (
        login_url_for("https://example.com/wp-login.php")
        == "https://example.com/wp-login.php"
    )
