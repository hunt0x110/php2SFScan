from __future__ import annotations

import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional, Tuple

SYNTHETIC_BANNER = "SYNTHETIC LAB FIXTURE — not a real vulnerability"


def wordpress_home(version: str, powered_by: str = "PHP/8.4.27") -> bytes:
    return (
        "<!doctype html><html><head>"
        f'<meta name="generator" content="WordPress {version}">'
        "</head><body>"
        '<a href="/wp-content/">wp-content</a>'
        '<script src="/wp-includes/js/jquery.js?ver=3.7.1"></script>'
        "</body></html>"
    ).encode()


class FixtureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    scenario = "clean"

    def log_message(self, fmt: str, *args) -> None:
        pass

    def _send(
        self,
        status: int,
        body: bytes = b"",
        headers: Optional[Dict[str, str]] = None,
        content_type: str = "text/html; charset=utf-8",
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        return self.rfile.read(length) if length > 0 else b""

    def do_GET(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        scenario = self.scenario
        self.server.request_log.append(("GET", path))

        port = self.server.server_address[1]
        if scenario in (
            "redirect_same_host",
            "redirect_chain",
            "redirect_loop",
            "redirect_malformed",
            "redirect_disallowed_ip",
            "redirect_protocol",
            "redirect_timeout",
            "technology_redirect",
            "redirect_cross_host",
            "redirect_absolute",
            "redirect_no_location",
            "redirect_credentials",
        ) and path == "/":
            location = {
                "redirect_same_host": "/wordpress-home",
                "redirect_chain": "/redirect-step",
                "redirect_loop": "/loop",
                "redirect_malformed": "http://",
                "redirect_disallowed_ip": "http://169.254.169.254/",
                "redirect_protocol": f"https://127.0.0.1:{port}/",
                "redirect_timeout": "/slow",
                "technology_redirect": "/wordpress-home",
                "redirect_cross_host": "http://example.invalid/elsewhere",
                "redirect_absolute": f"http://127.0.0.1:{port}/wordpress-home",
                "redirect_no_location": None,
                "redirect_credentials": f"http://user:secret@127.0.0.1:{port}/wordpress-home",
            }[scenario]
            headers = {} if location is None else {"Location": location}
            self._send(302, b"", headers)
            return

        if scenario == "redirect_chain" and path == "/redirect-step":
            self._send(301, b"", {"Location": "/wordpress-home"})
            return

        if scenario == "redirect_loop" and path == "/loop":
            self._send(302, b"", {"Location": "/loop"})
            return

        if path == "/slow":
            time.sleep(2.0)
            self._send(200, b"slow")
            return

        if path == "/wordpress-home":
            self._send(200, wordpress_home("6.9.4"), {"X-Powered-By": "PHP/8.4.27"})
            return

        if scenario == "error_page":
            self._send(500, b"")
            return

        if scenario == "empty_response":
            self._send(200, b"")
            return

        if scenario == "ambiguous_php":
            self._send(200, b"<html><body>see index.php for details</body></html>")
            return

        if scenario == "php_no_version":
            self._send(200, b"<html><body>app</body></html>", {"X-Powered-By": "PHP"})
            return

        if scenario == "misleading_headers":
            self._send(
                200,
                b"<html><body>Drupal site</body></html>",
                {"X-Powered-By": "PHP/8.4.27", "X-Generator": "Drupal 10"},
            )
            return

        if scenario == "conflicting_wordpress":
            self._send(
                200,
                (
                    '<html><head><meta name="generator" content="WordPress 7.0.3">'
                    '<meta name="generator" content="Drupal 10">'
                    "</head><body>wp-content wp-includes</body></html>"
                ).encode(),
                {"X-Powered-By": "PHP/8.4.27", "X-Generator": "Drupal 10"},
            )
            return

        if path.endswith("/wp-login.php"):
            self._send(
                200,
                (
                    '<!doctype html><html><body><form id="loginform">'
                    '<input name="log"><input name="pwd"></form></body></html>'
                ).encode(),
                {"X-Powered-By": "PHP/8.4.27"},
            )
            return

        if scenario == "wordpress_vulnerable":
            self._send(200, wordpress_home("6.9.4"), {"X-Powered-By": "PHP/8.4.27"})
            return
        if scenario == "wordpress_patched":
            self._send(200, wordpress_home("7.0.3"), {"X-Powered-By": "PHP/8.4.27"})
            return
        if scenario == "wordpress_waf_block":
            self._send(200, wordpress_home("6.9.4"), {"X-Powered-By": "PHP/8.4.27"})
            return
        if scenario == "wordpress_reflect_all":
            self._send(200, wordpress_home("6.9.4"), {"X-Powered-By": "PHP/8.4.27"})
            return
        if scenario in (
            "php_vulnerable",
            "php_vulnerable_nginx",
            "php_patched",
            "php_patched_oom",
            "php_eol",
            "php_rejecting_probe",
            "php_control_failure",
        ):
            version = {
                "php_vulnerable": "PHP/8.3.14",
                "php_vulnerable_nginx": "PHP/8.3.14",
                "php_patched": "PHP/8.4.27",
                "php_patched_oom": "PHP/8.4.27",
                "php_eol": "PHP/7.4.33",
                "php_rejecting_probe": "PHP/8.3.14",
                "php_control_failure": "PHP/8.3.14",
            }[scenario]
            self._send(
                200,
                b"<html><body>index.php</body></html>",
                {"X-Powered-By": version},
            )
            return
        if scenario == "large_body":
            self._send(200, b"A" * 500_000, {"Content-Type": "application/octet-stream"})
            return
        if scenario == "cdn_cloudflare":
            self._send(
                200,
                b"<html><body>edge</body></html>",
                {
                    "CF-Ray": "8f00deadbeef-LHR",
                    "CF-Cache-Status": "HIT",
                    "CF-Request-ID": "0a1b2c3d",
                },
            )
            return

        self._send(
            200,
            f"<html><body>{SYNTHETIC_BANNER}</body></html>".encode(),
        )

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        scenario = self.scenario
        self.server.request_log.append(("POST", path))
        body = self._read_body()

        if path.endswith("/wp-login.php"):
            fields = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"))
            username = (fields.get("log") or [""])[0]
            self._wp_login(username, scenario)
            return

        if scenario == "php_control_failure":
            self._send(500, b"control failed")
            return

        if scenario == "php_rejecting_probe":
            if len(body) >= 100_000:
                self._send(413, b"request entity too large")
            else:
                self._send(200, b"control-ok", {"X-Powered-By": self._php_version(scenario)})
            return

        if scenario in (
            "php_vulnerable",
            "php_vulnerable_nginx",
            "php_patched",
            "php_patched_oom",
            "php_eol",
            "php_rejecting_probe",
            "php_control_failure",
        ):
            if len(body) >= 100_000 and scenario in ("php_vulnerable", "php_vulnerable_nginx", "php_patched_oom"):
                self._send(
                    200,
                    (
                        "Allowed memory size of 134217728 bytes exhausted "
                        "(tried to allocate 20480 bytes) in Unknown on line 0"
                    ).encode(),
                    {"X-Powered-By": self._php_version(scenario)},
                )
            elif len(body) >= 100_000:
                self._send(200, b"ok", {"X-Powered-By": self._php_version(scenario)})
            else:
                self._send(200, b"control-ok", {"X-Powered-By": self._php_version(scenario)})
            return

        self._send(200, b"ok")

    @staticmethod
    def _php_version(scenario: str) -> str:
        return {
            "php_vulnerable": "PHP/8.3.14",
            "php_vulnerable_nginx": "PHP/8.3.14",
            "php_patched": "PHP/8.4.27",
            "php_patched_oom": "PHP/8.4.27",
            "php_eol": "PHP/7.4.33",
            "php_rejecting_probe": "PHP/8.3.14",
            "php_control_failure": "PHP/8.3.14",
        }.get(scenario, "PHP/8.4.27")

    def _wp_login(self, username: str, scenario: str) -> None:
        if scenario == "wordpress_waf_block" and "area" in username:
            self._send(
                406,
                b"Access Denied - Sucuri Website Firewall",
                {"X-Sucuri-ID": "fixture"},
            )
            return

        if scenario == "wordpress_reflect_all":
            error = '<div id="login_error">Error: <area id="ajaxurl" href="/?rest_route=/"></div>'
            self._send(200, f"<html><body>{error}</body></html>".encode())
            return

        if scenario == "wordpress_patched":
            escaped = username.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            error = f'<div id="login_error">Error: {escaped}</div>'
            self._send(200, f"<html><body>{error}</body></html>".encode())
            return

        if scenario in ("wordpress_vulnerable", "technology_redirect") and "area" in username and "ajaxurl" in username:
            error = (
                '<div id="login_error">Error: '
                '<area id="ajaxurl" href="/?rest_route=/" />'
                "</div>"
            )
            self._send(200, f"<html><body>{error}</body></html>".encode())
            return

        escaped = username.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        error = f'<div id="login_error">Error: unknown username {escaped}</div>'
        self._send(200, f"<html><body>{error}</body></html>".encode())


class FixtureServer:

    SERVER_BANNERS = {
        "php_vulnerable": ("Apache/2.4.58", "(Debian) mod_php"),
        "php_vulnerable_nginx": ("nginx/1.24.0", ""),
        "php_patched": ("Apache/2.4.58", "(Debian) mod_php"),
        "php_patched_oom": ("Apache/2.4.58", "(Debian) mod_php"),
        "php_eol": ("Apache/2.4.58", "(Debian) mod_php"),
        "php_rejecting_probe": ("Apache/2.4.58", "(Debian) mod_php"),
        "php_control_failure": ("Apache/2.4.58", "(Debian) mod_php"),
        "cdn_cloudflare": ("cloudflare", ""),
        "clean": ("fixture", ""),
    }

    def __init__(self, scenario: str = "clean") -> None:
        self.scenario = scenario
        server_version, sys_version = self.SERVER_BANNERS.get(
            scenario, ("nginx/1.24.0", "")
        )
        handler = type(
            f"Handler_{scenario}",
            (FixtureHandler,),
            {
                "scenario": scenario,
                "server_version": server_version,
                "sys_version": sys_version,
            },
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.httpd.daemon_threads = True
        self.httpd.request_log = []
        self.thread: Optional[threading.Thread] = None

    @property
    def url(self) -> str:
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}/"

    def start(self) -> "FixtureServer":
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)

    def __enter__(self) -> "FixtureServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def start_server(scenario: str) -> Tuple[FixtureServer, str]:
    server = FixtureServer(scenario).start()
    return server, server.url
