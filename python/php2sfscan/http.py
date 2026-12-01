from __future__ import annotations

import http.client
import re
import socket
import ssl
import threading
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Optional

from .errors import RequestBudgetExceeded, ScanCancelled, ScopeError
from .models import RequestStats, TLSInfo
from .scope import CancellationToken, RateLimiter

SENSITIVE_HEADERS = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "set-cookie",
    "x-api-key",
}

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_REDACT_TEXT_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|session)(\s*[=:]\s*)([^&\s\"'<>]{1,200})"),
    re.compile(r"(?i)(authorization|bearer)(\s*[:=]\s*)([^\s\"'<>]{1,200})"),
]


def redact_header(name: str, value: str) -> str:
    return "<redacted>" if name.lower() in SENSITIVE_HEADERS else value


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    return {name: redact_header(name, value) for name, value in (headers or {}).items()}


def redact_url_credentials(value: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return "<redacted-url>"
    if parsed.username is None and parsed.password is None:
        return value
    host = parsed.hostname or ""
    if parsed.port:
        host = f"{host}:{parsed.port}"
    return urllib.parse.urlunsplit(
        (parsed.scheme, f"<redacted>@{host}", parsed.path, parsed.query, parsed.fragment)
    )


def redact_text(value: str, limit: int = 2048) -> str:

    text = (value or "")[:limit]
    for pattern in _REDACT_TEXT_PATTERNS:
        text = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}<redacted>", text)
    return text


def parse_headers(header_list: Optional[List[str]]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for header in header_list or []:
        if ":" not in header:
            raise ValueError(f"invalid header {header!r}; expected 'Key: Value'")
        key, value = header.split(":", 1)
        key = key.strip()
        value = value.lstrip()
        if not key:
            raise ValueError("empty header name")
        if not _HEADER_NAME_RE.fullmatch(key):
            raise ValueError(f"invalid header name {key!r}")
        if "\r" in value or "\n" in value:
            raise ValueError("invalid header value")
        try:
            key.encode("ascii")
            value.encode("latin-1")
        except UnicodeEncodeError as exc:
            raise ValueError("header cannot be encoded") from exc
        headers[key] = value
    return headers


def _close_quietly(connection: Any) -> None:
    try:
        connection.close()
    except Exception:
        pass


class _ConnectionPool:

    def __init__(self, max_idle_per_key: int = 2, idle_timeout: float = 15.0):
        self.max_idle = max(1, int(max_idle_per_key))
        self.idle_timeout = max(0.0, float(idle_timeout))
        self._idle: Dict[tuple, List[tuple]] = {}
        self._lock = threading.Lock()
        self.reused = 0

    def get(self, key: tuple) -> Optional[Any]:
        now = time.monotonic()
        with self._lock:
            entries = self._idle.get(key)
            while entries:
                expires, connection = entries.pop()
                if expires > now:
                    self.reused += 1
                    return connection
                _close_quietly(connection)
            if entries is not None and not entries:
                self._idle.pop(key, None)
        return None

    def put(self, key: tuple, connection: Any) -> None:
        with self._lock:
            entries = self._idle.setdefault(key, [])
            if len(entries) >= self.max_idle:
                _close_quietly(connection)
                return
            entries.append((time.monotonic() + self.idle_timeout, connection))

    def close(self) -> None:
        with self._lock:
            for entries in self._idle.values():
                for _expires, connection in entries:
                    _close_quietly(connection)
            self._idle.clear()


class HTTPResult:
    def __init__(
        self,
        status_code: Optional[int] = None,
        reason: str = "",
        headers: Optional[Dict[str, str]] = None,
        body: bytes = b"",
        error: Optional[str] = None,
        elapsed: float = 0.0,
        bytes_sent: int = 0,
        url: str = "",
        error_kind: Optional[str] = None,
        request_method: str = "GET",
        request_headers: Optional[Dict[str, str]] = None,
        redirects: Optional[List[str]] = None,
        truncated: bool = False,
    ):
        self.status_code = status_code
        self.reason = reason
        self.headers = headers or {}
        self.body = body
        self.error = error
        self.error_kind = error_kind
        self.elapsed = elapsed
        self.bytes_sent = bytes_sent
        self.url = url
        self.request_method = request_method
        self.request_headers = request_headers or {}
        self.redirects = redirects or []
        self.truncated = truncated

    def header(self, name: str) -> str:
        target = name.lower()
        for key, value in self.headers.items():
            if key.lower() == target:
                return value
        return ""

    def powered_by(self) -> str:
        return self.header("X-Powered-By")

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace") if self.body else ""

    def to_dict(self, include_excerpt: bool = True) -> Dict[str, Any]:
        headers = redact_headers(self.headers)
        if "Location" in headers:
            headers["Location"] = redact_url_credentials(headers["Location"])
        data: Dict[str, Any] = {
            "url": redact_url_credentials(self.url),
            "method": self.request_method,
            "status_code": self.status_code,
            "reason": self.reason,
            "headers": headers,
            "body_bytes": len(self.body),
            "truncated": self.truncated,
            "error": self.error,
            "error_kind": self.error_kind,
            "elapsed": round(self.elapsed, 3),
            "bytes_sent": self.bytes_sent,
            "redirects": [redact_url_credentials(item) for item in self.redirects],
            "final_url": redact_url_credentials(self.url),
        }
        if include_excerpt:
            data["body_excerpt"] = redact_text(self.text())
        return data


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, connect_ip: str, timeout: float, connect_timeout: float = None):
        super().__init__(host, port, timeout=timeout)
        self._connect_ip = connect_ip
        self._connect_timeout = connect_timeout if connect_timeout is not None else timeout

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._connect_ip, self.port), min(self._connect_timeout, self.timeout)
        )
        self.sock.settimeout(self.timeout)
        try:
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        connect_ip: str,
        sni_hostname: str,
        timeout: float,
        context: ssl.SSLContext,
        connect_timeout: float = None,
    ):
        super().__init__(host, port, timeout=timeout, context=context)
        self._connect_ip = connect_ip
        self._sni_hostname = sni_hostname
        self._connect_timeout = connect_timeout if connect_timeout is not None else timeout

    def connect(self) -> None:
        sock = socket.create_connection(
            (self._connect_ip, self.port), min(self._connect_timeout, self.timeout)
        )
        sock.settimeout(self.timeout)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_hostname)


class HTTPClient:
    def __init__(
        self,
        timeout: float = 10,
        connect_timeout: float = 5,
        verify_ssl: bool = True,
        rate: float = 2.0,
        max_requests: int = 60,
        max_retries: int = 1,
        max_bytes: int = 200_000,
        user_agent: str = "php2SFScan/2.1 (authorized-security-assessment)",
        pins: Optional[Dict[str, str]] = None,
        cancellation: Optional[CancellationToken] = None,
        limiter: Optional[RateLimiter] = None,
        url_validator: Optional[Callable[[str], None]] = None,
        keepalive: bool = False,
        pool: Optional[_ConnectionPool] = None,
    ):
        self.timeout = max(0.2, float(timeout))
        self.connect_timeout = max(0.2, min(float(connect_timeout), self.timeout))
        self.verify_ssl = bool(verify_ssl)
        self.max_requests = max(1, int(max_requests))
        self.max_retries = max(0, min(int(max_retries), 3))
        self.max_bytes = max(1024, int(max_bytes))
        self.user_agent = user_agent
        self.pins = dict(pins) if pins is not None else None
        self.cancellation = cancellation or CancellationToken()
        self.limiter = limiter or RateLimiter(rate, cancellation=self.cancellation)
        self.url_validator = url_validator
        self.keepalive = bool(keepalive)
        self.pool = pool if pool is not None else _ConnectionPool()
        self._owns_pool = pool is None
        self.stats = RequestStats()
        self._stats_lock = threading.Lock()

    def close(self) -> None:
        if self._owns_pool:
            self.pool.close()

    def _open_connection(
        self,
        scheme: str,
        host: str,
        port: int,
        pin: Optional[str],
        sni_hostname: Optional[str],
    ) -> Any:
        context = ssl.create_default_context()
        if not self.verify_ssl:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        if scheme == "https":
            return _PinnedHTTPSConnection(
                host, port, pin or host,
                sni_hostname or host, self.timeout, context,
                connect_timeout=self.connect_timeout,
            )
        return _PinnedHTTPConnection(
            host, port, pin or host, self.timeout,
            connect_timeout=self.connect_timeout,
        )

    def request(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
        follow_redirects: bool = False,
        max_redirects: int = 3,
        connect_ip: Optional[str] = None,
        sni_hostname: Optional[str] = None,
        retryable: Optional[bool] = None,
    ) -> HTTPResult:
        method = method.upper()
        if retryable is None:
            retryable = method in ("GET", "HEAD", "OPTIONS")
        attempts = self.max_retries + 1 if retryable else 1
        last_result: Optional[HTTPResult] = None
        for attempt in range(attempts):
            self.cancellation.raise_if_cancelled()
            result = self._request_once(
                url,
                method,
                headers or {},
                body,
                follow_redirects=follow_redirects,
                max_redirects=max_redirects,
                connect_ip=connect_ip,
                sni_hostname=sni_hostname,
            )
            last_result = result
            if result.error is None:
                return result
            if result.error_kind not in ("timeout", "connection"):
                break
            if attempt + 1 >= attempts:
                break
            self._sleep(0.25 * (attempt + 1))
        assert last_result is not None
        return last_result

    def _sleep(self, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.cancellation.raise_if_cancelled()
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))

    def _consume_budget(self) -> None:
        with self._stats_lock:
            if self.stats.attempts >= self.max_requests:
                self.stats.budget_exceeded = True
                raise RequestBudgetExceeded(
                    f"request budget of {self.max_requests} exhausted"
                )
            self.stats.attempts += 1

    def _pin_for(self, host: str, explicit: Optional[str]) -> Optional[str]:
        if explicit:
            return explicit
        if self.pins is None:
            return None
        if host in self.pins:
            return self.pins[host]
        try:
            import ipaddress
            ipaddress.ip_address(host)
            return host
        except ValueError:
            raise ScopeError(f"host {host!r} was not pinned during scope validation")

    def _request_once(
        self,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        follow_redirects: bool,
        max_redirects: int,
        connect_ip: Optional[str],
        sni_hostname: Optional[str],
    ) -> HTTPResult:
        started = time.monotonic()
        current = url
        redirects: List[str] = []
        bytes_sent = 0
        original = None
        while True:
            self.cancellation.raise_if_cancelled()
            try:
                parsed = urllib.parse.urlsplit(current)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    raise ScopeError("redirect to an unsupported URL")
                if self.url_validator is not None:
                    self.url_validator(current)
            except (ScopeError, ValueError, OSError) as exc:
                return self._error_result(current, method, headers, f"scope validation failed: {exc}", "scope",
                                          started, bytes_sent, redirects)

            if original is None:
                original = (
                    parsed.scheme,
                    parsed.hostname.lower(),
                    parsed.port or (443 if parsed.scheme == "https" else 80),
                )

            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query

            self.limiter.acquire()
            self._consume_budget()
            conn = None
            key = None
            try:
                pin = self._pin_for(host, connect_ip)
                key = (parsed.scheme, host.lower(), port, pin or host, sni_hostname or host)
                reused = False
                if self.keepalive:
                    conn = self.pool.get(key)
                    reused = conn is not None
                if conn is None:
                    conn = self._open_connection(parsed.scheme, host, port, pin, sni_hostname)

                req_headers = dict(headers)
                for name in ("Host", "Content-Length", "Transfer-Encoding"):
                    for header_key in list(req_headers):
                        if header_key.lower() == name.lower():
                            del req_headers[header_key]
                req_headers.setdefault("User-Agent", self.user_agent)
                req_headers.setdefault("Accept", "*/*")
                req_headers.setdefault("Connection", "keep-alive" if self.keepalive else "close")
                wire_headers = redact_headers(req_headers)
                if body is not None:
                    req_headers["Content-Length"] = str(len(body))

                try:
                    conn.request(method, path, body=body, headers=req_headers)
                    response = conn.getresponse()
                except (
                    http.client.RemoteDisconnected,
                    http.client.BadStatusLine,
                    ConnectionResetError,
                    BrokenPipeError,
                ):
                    if not reused:
                        raise
                    _close_quietly(conn)
                    conn = self._open_connection(parsed.scheme, host, port, pin, sni_hostname)
                    conn.request(method, path, body=body, headers=req_headers)
                    response = conn.getresponse()
                if body is not None:
                    bytes_sent += len(body)
                data = response.read(self.max_bytes + 1)
                reuse_response = not getattr(response, "will_close", True)
                truncated = len(data) > self.max_bytes
                if truncated:
                    data = data[:self.max_bytes]
                result = HTTPResult(
                    status_code=response.status,
                    reason=response.reason,
                    headers=dict(response.getheaders()),
                    body=data,
                    elapsed=time.monotonic() - started,
                    bytes_sent=bytes_sent,
                    url=current,
                    request_method=method,
                    request_headers=wire_headers,
                    redirects=list(redirects),
                    truncated=truncated,
                )
                with self._stats_lock:
                    self.stats.responses += 1
                    self.stats.bytes_sent += len(body) if body is not None else 0
                    self.stats.bytes_received += len(data)

                if conn is not None and key is not None:
                    if self.keepalive and reuse_response and not truncated:
                        self.pool.put(key, conn)
                    else:
                        _close_quietly(conn)
                    conn = None

                if not follow_redirects or response.status not in (301, 302, 303, 307, 308):
                    return result
                location = result.header("Location").strip()
                if not location:
                    return self._redirect_failure(result, "redirect response is missing a Location header")
                if len(redirects) >= max(0, max_redirects):
                    return self._redirect_failure(result, f"too many redirects (limit {max_redirects})")
                if any(ord(ch) < 0x20 or ch.isspace() for ch in location):
                    return self._redirect_failure(result, "malformed redirect Location header")
                try:
                    raw = urllib.parse.urlsplit(location)
                    if raw.scheme:
                        if raw.scheme not in ("http", "https"):
                            raise ValueError("unsupported redirect scheme")
                        if not raw.hostname:
                            raise ValueError("absolute redirect destination has no host")
                    elif "://" in location:
                        raise ValueError("malformed redirect destination")
                    elif location.startswith("//") and not raw.netloc:
                        raise ValueError("malformed redirect destination")
                    next_url = urllib.parse.urljoin(current, location)
                    next_parsed = urllib.parse.urlsplit(next_url)
                    if next_parsed.scheme not in ("http", "https") or not next_parsed.hostname:
                        raise ValueError("unsupported or hostless redirect destination")
                    if next_parsed.username is not None or next_parsed.password is not None:
                        raise ValueError("redirect destination contains credentials")
                    next_port = next_parsed.port or (443 if next_parsed.scheme == "https" else 80)
                except ValueError as exc:
                    return self._redirect_failure(result, f"malformed redirect destination: {exc}")
                next_origin = (
                    next_parsed.scheme,
                    next_parsed.hostname.lower(),
                    next_port,
                )
                if next_origin != original:
                    reason = (
                        "redirect scheme change refused"
                        if next_origin[0] != original[0]
                        else (
                            "cross-host redirect refused"
                            if next_origin[1] != original[1]
                            else "redirect port change refused"
                        )
                    )
                    return self._redirect_failure(result, reason)
                if next_url in redirects or next_url == url:
                    return self._redirect_failure(result, "redirect loop detected")
                redirects.append(next_url)
                current = next_url
                if response.status in (301, 302, 303):
                    method = "GET"
                    body = None
                continue
            except RequestBudgetExceeded:
                raise
            except ScanCancelled:
                raise
            except ScopeError as exc:
                return self._error_result(current, method, headers, str(exc), "scope", started, bytes_sent, redirects)
            except socket.timeout:
                result = self._error_result(current, method, headers, "request timed out", "timeout", started, bytes_sent, redirects)
                with self._stats_lock:
                    self.stats.failures += 1
                return result
            except socket.gaierror as exc:
                result = self._error_result(current, method, headers, f"DNS resolution failed: {exc}", "dns", started, bytes_sent, redirects)
                with self._stats_lock:
                    self.stats.failures += 1
                return result
            except ssl.SSLError as exc:
                result = self._error_result(current, method, headers, f"TLS error: {exc}", "tls", started, bytes_sent, redirects)
                with self._stats_lock:
                    self.stats.failures += 1
                return result
            except (http.client.HTTPException, ValueError) as exc:
                result = self._error_result(current, method, headers, f"HTTP protocol error: {exc}", "protocol", started, bytes_sent, redirects)
                with self._stats_lock:
                    self.stats.failures += 1
                return result
            except OSError as exc:
                result = self._error_result(current, method, headers, f"connection error: {exc}", "connection", started, bytes_sent, redirects)
                with self._stats_lock:
                    self.stats.failures += 1
                return result
            finally:
                try:
                    if conn is not None:
                        conn.close()
                except Exception:
                    pass

    def _redirect_failure(self, result: HTTPResult, message: str) -> HTTPResult:
        with self._stats_lock:
            self.stats.redirects_refused += 1
        result.error = message
        result.error_kind = "redirect"
        return result

    @staticmethod
    def _error_result(url: str, method: str, headers: Dict[str, str], error: str,
                      kind: str, started: float, bytes_sent: int,
                      redirects: List[str]) -> HTTPResult:
        return HTTPResult(
            error=error,
            error_kind=kind,
            elapsed=time.monotonic() - started,
            bytes_sent=bytes_sent,
            url=url,
            request_method=method,
            request_headers=redact_headers(headers),
            redirects=list(redirects),
        )


def http_request(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    timeout: float = 10,
    verify_ssl: bool = True,
    max_bytes: int = 200_000,
    follow_redirects: bool = False,
    max_redirects: int = 5,
) -> HTTPResult:

    client = HTTPClient(
        timeout=timeout,
        verify_ssl=verify_ssl,
        rate=1000.0,
        max_requests=10,
        max_retries=1,
        max_bytes=max_bytes,
    )
    try:
        return client.request(
            url,
            method=method,
            headers=headers,
            body=body,
            follow_redirects=follow_redirects,
            max_redirects=max_redirects,
        )
    except RequestBudgetExceeded as exc:
        return HTTPResult(error=str(exc), error_kind="budget", url=url)
    finally:
        client.close()


def _certificate_names(value: Any) -> Dict[str, str]:
    names: Dict[str, str] = {}
    if isinstance(value, dict):
        sequence = [(key, item) for key, item in value.items()]
    elif isinstance(value, (list, tuple)):
        sequence = []
        for entry in value:
            if isinstance(entry, dict):
                sequence.extend((key, item) for key, item in entry.items())
            elif isinstance(entry, (list, tuple)):
                if len(entry) == 2 and isinstance(entry[0], str):
                    sequence.append((entry[0], entry[1]))
                else:
                    for pair in entry:
                        if isinstance(pair, (list, tuple)) and len(pair) == 2 and isinstance(pair[0], str):
                            sequence.append((pair[0], pair[1]))
    else:
        return names
    for key, item in sequence:
        if not isinstance(key, str):
            key = str(key)
        names[key] = item if isinstance(item, str) else str(item)
    return names


def _certificate_sans(value: Any) -> List[str]:
    values: List[str] = []
    if not isinstance(value, (list, tuple)):
        return values
    for entry in value:
        if isinstance(entry, (list, tuple)) and len(entry) == 2:
            kind, item = entry
            normalized = str(kind).lower()
            if normalized in ("dns", "ip address", "ip") or normalized.startswith("ip "):
                values.append(str(item))
        elif isinstance(entry, str):
            values.append(entry)
    return values


def fetch_tls_info(
    host: str,
    port: int = 443,
    connect_ip: Optional[str] = None,
    timeout: float = 5,
    verify_ssl: bool = True,
    ca_file: Optional[str] = None,
) -> TLSInfo:
    info = TLSInfo(host=host, port=port)
    try:
        context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    except (OSError, ssl.SSLError) as exc:
        info.error = f"TLS inspection failed: cannot load trust store: {exc}"
        return info
    if not verify_ssl:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    sock = None
    try:
        sock = socket.create_connection((connect_ip or host, port), timeout=timeout)
        sock.settimeout(timeout)
        with context.wrap_socket(sock, server_hostname=host) as tls:
            sock = None
            version = tls.version()
            cipher_info = tls.cipher()
            cert = tls.getpeercert() or {}
            if not isinstance(cert, dict):
                raise ValueError("peer certificate metadata was not a dictionary")
            subject = _certificate_names(cert.get("subject"))
            issuer = _certificate_names(cert.get("issuer"))
            san = _certificate_sans(cert.get("subjectAltName"))
            info.version = version
            info.cipher = cipher_info[0] if cipher_info else None
            info.subject = subject
            info.issuer = issuer
            info.san = san
            info.not_before = cert.get("notBefore")
            info.not_after = cert.get("notAfter")
            info.serial = cert.get("serialNumber")
            info.metadata_complete = bool(cert)
    except ssl.SSLCertVerificationError as exc:
        reason = getattr(exc, "verify_message", "") or str(exc)
        info.error = f"TLS certificate verification failed: {reason}"
    except (socket.timeout, TimeoutError) as exc:
        info.error = f"TLS connection timed out after {timeout:g}s: {exc}"
    except ConnectionRefusedError as exc:
        info.error = f"TLS connection refused: {exc}"
    except socket.gaierror as exc:
        info.error = f"TLS DNS resolution failed: {exc}"
    except ssl.SSLError as exc:
        info.error = f"TLS handshake failed: {exc}"
    except OSError as exc:
        info.error = f"TLS connection failed: {exc}"
    except (ValueError, TypeError, KeyError) as exc:
        info.error = f"TLS metadata parsing failed: {exc}"
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass
    return info
