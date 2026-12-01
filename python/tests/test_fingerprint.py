from php2sfscan.fingerprint import (
    fingerprint_from_response,
    fingerprint_php,
    fingerprint_wordpress,
)
from php2sfscan.http import HTTPResult


def test_php_header_detection():
    fp = fingerprint_php({"X-Powered-By": "PHP/8.3.14"}, "<html>index.php</html>")
    assert fp["detected"] is True
    assert fp["version"] == "8.3.14"
    assert fp["source"] == "header:x-powered-by"
    assert fp["classification"]["status"] == "VULNERABLE"


def test_php_cookie_detection():
    fp = fingerprint_php({"Set-Cookie": "PHPSESSID=abc; path=/"})
    assert fp["detected"] is True
    assert fp["source"] == "cookie:PHPSESSID"


def test_php_body_only_is_possible_not_detected():
    fp = fingerprint_php({}, '<a href="/index.php">home</a>')
    assert fp["detected"] is False
    assert fp["possible"] is True


def test_php_distro_and_explicit_mod_php():
    fp = fingerprint_php(
        {
            "X-Powered-By": "PHP/8.3.14",
            "Server": "Apache/2.4.58 (Debian) mod_php",
        },
        "",
    )
    assert fp["distro_marker"] == "debian"
    assert fp["classification"]["backport_risk"] is True
    assert fp["sapi"] == "apache2handler"
    assert fp["sapi_source"] == "header:server"
    assert fp["sapi_confidence"] == "MEDIUM"
    assert fp["persistent_worker"] is True


def test_nginx_header_does_not_imply_php_fpm_or_persistent_worker():
    fp = fingerprint_php(
        {"X-Powered-By": "PHP/8.4.27", "Server": "nginx/1.24.0"},
        "",
    )
    assert fp["detected"] is True
    assert fp["version"] == "8.4.27"
    assert fp["source"] == "header:x-powered-by"
    assert fp["sapi"] is None
    assert fp["sapi_source"] is None
    assert fp["sapi_confidence"] == "UNKNOWN"
    assert fp["persistent_worker"] is None
    assert fp["conflicts"] == []


def test_generic_apache_header_does_not_claim_apache2handler():
    fp = fingerprint_php(
        {"X-Powered-By": "PHP/8.4.27", "Server": "Apache/2.4.58 (Debian)"},
        "",
    )
    assert fp["detected"] is True
    assert fp["sapi"] is None
    assert fp["persistent_worker"] is None


def test_litespeed_server_header_does_not_imply_php_sapi():
    fp = fingerprint_php(
        {"X-Powered-By": "PHP/8.4.27", "Server": "LiteSpeed"},
        "",
    )
    assert fp["sapi"] is None
    assert fp["persistent_worker"] is None


def test_explicit_phpinfo_fpm_sapi_is_high_confidence():
    body = (
        '<tr><td class="e">PHP Version </td><td class="v">8.4.27</td></tr>'
        '<tr><td class="e">Server API </td><td class="v">FPM/FastCGI </td></tr>'
    )
    fp = fingerprint_php({"Server": "nginx/1.24.0"}, body, 200)
    assert fp["version"] == "8.4.27"
    assert fp["sapi"] == "php-fpm"
    assert fp["sapi_source"] == "body:phpinfo-server-api"
    assert fp["sapi_confidence"] == "HIGH"
    assert fp["persistent_worker"] is True
    assert any("sapi:body:phpinfo-server-api" in item for item in fp["signals"])


def test_explicit_litespeed_phpinfo_sapi_is_recognized():
    body = (
        '<tr><td class="e">PHP Version </td><td class="v">8.4.27</td></tr>'
        '<tr><td class="e">Server API </td><td class="v">LiteSpeed V8.3</td></tr>'
    )
    fp = fingerprint_php({}, body, 200)
    assert fp["sapi"] == "litespeed"
    assert fp["sapi_confidence"] == "HIGH"
    assert fp["persistent_worker"] is True


def test_explicit_phpinfo_apache_2_handler_is_recognized():
    body = (
        '<tr><td class="e">PHP Version </td><td class="v">8.4.27</td></tr>'
        '<tr><td class="e">Server API </td><td class="v">Apache 2.0 Handler</td></tr>'
    )
    fp = fingerprint_php({}, body, 200)
    assert fp["sapi"] == "apache2handler"
    assert fp["sapi_source"] == "body:phpinfo-server-api"
    assert fp["sapi_confidence"] == "HIGH"
    assert fp["persistent_worker"] is True


def test_explicit_fastcgi_header_is_recognized_without_claiming_persistence():
    fp = fingerprint_php({"X-Powered-By": "PHP/8.4.27 FastCGI"}, "")
    assert fp["sapi"] == "cgi-fcgi"
    assert fp["sapi_source"] == "header:x-powered-by"
    assert fp["sapi_confidence"] == "MEDIUM"
    assert fp["persistent_worker"] is None


def test_explicit_cgi_header_is_recognized_as_per_request():
    fp = fingerprint_php({"X-Powered-By": "PHP/8.4.27 CGI"}, "")
    assert fp["sapi"] == "cgi"
    assert fp["persistent_worker"] is False


def test_missing_sapi_evidence_stays_unknown():
    fp = fingerprint_php({}, "hello", 200)
    assert fp["sapi"] is None
    assert fp["sapi_source"] is None
    assert fp["sapi_confidence"] == "UNKNOWN"
    assert fp["persistent_worker"] is None


def test_contradictory_sapi_headers_do_not_invent_an_execution_model():
    fp = fingerprint_php(
        {
            "X-Powered-By": "PHP/8.4.27 FPM/FastCGI",
            "Server": "Apache/2.4.58 mod_php",
        },
        "",
    )
    assert fp["sapi"] is None
    assert fp["persistent_worker"] is None
    assert fp["sapi_confidence"] == "UNKNOWN"
    assert any("Contradictory PHP SAPI" in item for item in fp["conflicts"])


def test_phpinfo_sapi_outranks_a_contradictory_header_and_records_conflict():
    body = (
        '<tr><td class="e">PHP Version </td><td class="v">8.4.27</td></tr>'
        '<tr><td class="e">Server API </td><td class="v">FPM/FastCGI</td></tr>'
    )
    fp = fingerprint_php({"Server": "Apache/2.4.58 mod_php"}, body, 200)
    assert fp["sapi"] == "php-fpm"
    assert fp["sapi_confidence"] == "HIGH"
    assert fp["persistent_worker"] is True
    assert any("Contradictory PHP SAPI" in item for item in fp["conflicts"])


def test_wordpress_generator_detection():
    fp = fingerprint_wordpress(
        {}, '<meta name="generator" content="WordPress 6.9.4">'
    )
    assert fp["detected"] is True
    assert fp["version"] == "6.9.4"
    assert fp["source"] == "meta:generator"
    assert fp["classification"]["status"] == "VULNERABLE"


def test_wordpress_generator_reversed_attribute_order():
    fp = fingerprint_wordpress(
        {}, '<meta content="WordPress 7.0.3" name="generator">'
    )
    assert fp["version"] == "7.0.3"
    assert fp["classification"]["status"] == "PATCHED"


def test_wordpress_asset_version_fallback():
    fp = fingerprint_wordpress(
        {}, '<script src="/wp-includes/js/jquery.js?ver=6.9.4"></script>'
    )
    assert fp["detected"] is True
    assert fp["version"] == "6.9.4"
    assert fp["source"] == "asset:wp-includes-version"


def test_wordpress_header_markers():
    fp = fingerprint_wordpress(
        {
            "X-Pingback": "https://example.com/xmlrpc.php",
            "Link": "<https://example.com/wp-json/>; rel=api",
        },
        "",
    )
    assert fp["detected"] is True


def test_no_technology_detected():
    php = fingerprint_php({"Server": "fixture"}, "hello")
    wp = fingerprint_wordpress({"Server": "fixture"}, "hello")
    assert php["detected"] is False
    assert wp["detected"] is False


def test_fingerprint_from_response():
    response = HTTPResult(
        status_code=200,
        headers={"X-Powered-By": "PHP/8.4.27"},
        body=b'<meta name="generator" content="WordPress 7.0.3">',
    )
    fp = fingerprint_from_response(response)
    assert fp["php"]["version"] == "8.4.27"
    assert fp["wordpress"]["version"] == "7.0.3"
