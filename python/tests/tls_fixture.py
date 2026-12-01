from __future__ import annotations

import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

CERTS = Path(__file__).with_name("certs")
CA_FILE = CERTS / "ca.pem"
CERT_FILES = {
    "valid": (CERTS / "server.pem", CERTS / "server.key"),
    "expired": (CERTS / "expired.pem", CERTS / "expired.key"),
    "wrong_host": (CERTS / "wrong.pem", CERTS / "wrong.key"),
    "untrusted": (CERTS / "selfsigned.pem", CERTS / "selfsigned.key"),
}


class _QuietHttpsServer(ThreadingHTTPServer):

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.context: Optional[ssl.SSLContext] = None
        self.fail_first_connection = False
        self.connection_count = 0
        self._accept_lock = threading.Lock()

    def get_request(self):
        sock, address = self.socket.accept()
        with self._accept_lock:
            self.connection_count += 1
            index = self.connection_count
        if self.fail_first_connection and index == 1:
            try:
                sock.close()
            except OSError:
                pass
            raise ConnectionResetError("fixture reset the first TLS connection")
        try:
            wrapped = self.context.wrap_socket(sock, server_side=True)
        except (ssl.SSLError, OSError):
            try:
                sock.close()
            except OSError:
                pass
            raise
        return wrapped, address

    def handle_error(self, request, client_address) -> None:
        pass


class _TlsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        pass

    def do_GET(self) -> None:
        self.server.request_log.append(("GET", self.path))
        body = b'<html><body><a href="/index.php">index</a></body></html>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("X-Powered-By", "PHP/8.4.27")
        self.end_headers()
        self.wfile.write(body)
        limit = int(getattr(self.server, "close_after_responses", 0) or 0)
        if limit and len(self.server.request_log) >= limit:
            try:
                self.server.socket.close()
            except OSError:
                pass


class TlsFixtureServer:
    def __init__(
        self,
        certificate: str = "valid",
        close_after_responses: int = 0,
        fail_first_connection: bool = False,
    ) -> None:
        cert_file, key_file = CERT_FILES[certificate]
        self.httpd = _QuietHttpsServer(("127.0.0.1", 0), _TlsHandler)
        self.httpd.daemon_threads = True
        self.httpd.request_log = []
        self.httpd.close_after_responses = close_after_responses
        self.httpd.fail_first_connection = fail_first_connection
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert_file), str(key_file))
        self.httpd.context = context
        self.thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"https://localhost:{self.port}/"

    def start(self) -> "TlsFixtureServer":
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)

    def __enter__(self) -> "TlsFixtureServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
