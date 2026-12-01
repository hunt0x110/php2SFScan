"""Reproduce the keep-alive measurement quoted in docs/performance.md.

The server disables Nagle (as nginx/Apache do) and answers HTTP/1.1 with
Content-Length, so the connection can be reused. Run from the project root:

    python3 tools/bench_keepalive.py
"""
from __future__ import annotations

import socket
import statistics
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, ".")

from php2sfscan.http import HTTPClient  # noqa: E402

BODY = b"<!doctype html><html><body>ok</body></html>"
REQUESTS = 12
REPEATS = 5


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(BODY)))
        self.send_header("X-Powered-By", "PHP/8.4.27")
        self.end_headers()
        self.wfile.write(BODY)


def run(url: str, keepalive: bool) -> float:
    timings = []
    for _ in range(REPEATS):
        client = HTTPClient(
            timeout=5,
            connect_timeout=5,
            rate=1000,
            max_requests=REQUESTS + 2,
            max_retries=0,
            keepalive=keepalive,
        )
        started = time.monotonic()
        try:
            for _ in range(REQUESTS):
                result = client.request(url, method="GET")
                if result.error:
                    raise SystemExit(f"request failed: {result.error}")
        finally:
            client.close()
        timings.append(time.monotonic() - started)
    return statistics.median(timings)


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    run(url, False)  # warm the interpreter paths
    cold = run(url, False)
    warm = run(url, True)
    server.shutdown()
    server.server_close()

    print(f"requests={REQUESTS} median-of-{REPEATS} (server TCP_NODELAY on)")
    print(f"no keep-alive : {cold * 1000:8.1f} ms  ({cold / REQUESTS * 1000:6.2f} ms/request)")
    print(f"keep-alive    : {warm * 1000:8.1f} ms  ({warm / REQUESTS * 1000:6.2f} ms/request)")
    print(f"speedup       : {cold / warm:8.2f}x")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
