from __future__ import annotations

import ipaddress
import math
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

from .errors import ScanCancelled, ScopeError

_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")


def normalize_target(raw: str, default_scheme: str = "https") -> str:

    value = (raw or "").strip()
    if not value:
        raise ValueError("empty target")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError("target contains control characters")
    if "\\" in value:
        raise ValueError("backslashes are not allowed in targets")
    if "://" not in value:
        value = f"{default_scheme}://{value}"

    parsed = urlsplit(value)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("scheme must be http or https")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("credentials in URLs are not supported; use a header option")
    if parsed.hostname is None or not parsed.netloc:
        raise ValueError("target must include a host")

    host = parsed.hostname.rstrip(".")
    if not host:
        raise ValueError("empty hostname")

    try:
        ip = ipaddress.ip_address(host)
        is_ip = True
        host_ascii = str(ip)
        netloc_host = f"[{host_ascii}]" if ip.version == 6 else host_ascii
    except ValueError:
        is_ip = False
        if not _HOST_RE.fullmatch(host):
            raise ValueError("invalid hostname")
        try:
            host_ascii = host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("hostname cannot be IDNA-encoded") from exc
        netloc_host = host_ascii

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("port out of range")

    default_port = 443 if parsed.scheme.lower() == "https" else 80
    netloc = netloc_host if port in (None, default_port) else f"{netloc_host}:{port}"
    path = parsed.path or "/"

    return urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, ""))


def validate_target(raw: str, default_scheme: str = "https") -> str:

    return normalize_target(raw, default_scheme=default_scheme)


def _parse_scope_line(line: str) -> Tuple[str, str]:

    value = line.split("#", 1)[0].strip()
    if not value:
        raise ScopeError("empty scope entry")
    if value.startswith("*."):
        suffix = value[2:].strip().lower().rstrip(".")
        if not suffix or not _HOST_RE.fullmatch(suffix):
            raise ScopeError(f"invalid wildcard scope entry: {value}")
        return "wildcard", suffix
    if "://" in value:
        try:
            url = normalize_target(value)
        except ValueError as exc:
            raise ScopeError(f"invalid scope entry {value!r}: {exc}") from exc
        host = urlsplit(url).hostname or ""
        if not _HOST_RE.fullmatch(host):
            raise ScopeError(f"invalid scope host: {host}")
        return "host", host.lower()
    if "/" in value:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:

            try:
                url = normalize_target(value)
            except ValueError as exc:
                raise ScopeError(f"invalid scope entry {value!r}: {exc}") from exc
            host = urlsplit(url).hostname or ""
            if not _HOST_RE.fullmatch(host):
                raise ScopeError(f"invalid scope host: {host}")
            return "host", host.lower()
        return "network", str(network)
    try:
        ip = ipaddress.ip_address(value)
        return "ip", str(ip)
    except ValueError:
        pass
    try:
        url = normalize_target(value)
    except ValueError as exc:
        raise ScopeError(f"invalid scope entry {value!r}: {exc}") from exc
    host = urlsplit(url).hostname or ""
    if not _HOST_RE.fullmatch(host):
        raise ScopeError(f"invalid scope host: {host}")
    return "host", host.lower()


def load_scope_file(path: str) -> Dict[str, List[str]]:
    scope: Dict[str, List[str]] = {"hosts": [], "wildcards": [], "ips": [], "networks": []}
    try:
        with open(path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError as exc:
        raise ScopeError(f"cannot read scope file: {exc}") from exc
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        kind, value = _parse_scope_line(line)
        key = {"host": "hosts", "wildcard": "wildcards", "ip": "ips", "network": "networks"}[kind]
        if value not in scope[key]:
            scope[key].append(value)
    if not any(scope.values()):
        raise ScopeError("scope file contains no usable entries")
    return scope


def _ip_is_public(ip: ipaddress._BaseAddress) -> bool:

    return bool(ip.is_global)


def _ip_is_always_forbidden(ip: ipaddress._BaseAddress) -> bool:
    return bool(
        ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


@dataclass


class ScanScope:
    raw_target: str
    target_url: str
    host: str
    scheme: str
    port: int
    authorized: bool = False
    allow_private: bool = False
    origin_ip: Optional[str] = None
    scope_file: Optional[str] = None
    target_kind: str = "unknown"
    allowed_hosts: Set[str] = field(default_factory=set)
    allowed_wildcards: List[str] = field(default_factory=list)
    allowed_ips: Set[str] = field(default_factory=set)
    allowed_networks: List[ipaddress._BaseNetwork] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)

    def host_allowed(self, host: str) -> bool:
        host = (host or "").lower().rstrip(".")
        if host in self.allowed_hosts:
            return True
        for suffix in self.allowed_wildcards:
            if host.endswith("." + suffix) and host != suffix:
                return True
        return False

    def address_allowed(self, value: str) -> bool:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        if _ip_is_always_forbidden(ip):
            return False
        if not _ip_is_public(ip) and not self.allow_private:
            return False
        if self.allowed_ips and str(ip) not in self.allowed_ips and not any(ip in n for n in self.allowed_networks):
            return False
        if self.allowed_networks and not any(ip in n for n in self.allowed_networks):
            return False
        return True

    def validate_resolution(self, addresses: Iterable[str]) -> List[str]:
        values = list(dict.fromkeys(a for a in addresses if a))
        if not values:
            raise ScopeError("target did not resolve to any address")
        for value in values:
            try:
                ip = ipaddress.ip_address(value)
            except ValueError as exc:
                raise ScopeError(f"resolver returned an invalid address: {value}") from exc
            if _ip_is_always_forbidden(ip):
                raise ScopeError(f"refusing forbidden address {value} (link-local/multicast/reserved)")
            if not _ip_is_public(ip) and not self.allow_private:
                raise ScopeError(
                    f"refusing non-public address {value}; use --allow-private only for a local test fixture you own"
                )
            if self.allowed_networks and not any(ip in n for n in self.allowed_networks):
                raise ScopeError(f"resolved address {value} is outside the authorized CIDR scope")
            if self.allowed_ips and str(ip) not in self.allowed_ips and not any(ip in n for n in self.allowed_networks):
                raise ScopeError(f"resolved address {value} is outside the authorized IP scope")
        return values

    def validate_origin_ip(self, value: str) -> str:
        if not self.authorized:
            raise ScopeError("an explicit origin address requires --authorized")
        try:
            ip = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ScopeError("--origin-ip must be an IP address, not a hostname") from exc
        if _ip_is_always_forbidden(ip):
            raise ScopeError(f"refusing forbidden origin address {value}")
        if not _ip_is_public(ip) and not self.allow_private:
            raise ScopeError("origin IP is non-public; use --allow-private only in an owned lab")
        if self.allowed_ips and str(ip) not in self.allowed_ips and not any(ip in n for n in self.allowed_networks):
            raise ScopeError("origin IP is outside the authorized IP/CIDR scope")
        if self.allowed_networks and not any(ip in n for n in self.allowed_networks):
            raise ScopeError("origin IP is outside the authorized CIDR scope")
        return str(ip)

    def to_dict(self) -> Dict[str, object]:
        return {
            "authorized_attestation": self.authorized,
            "allow_private": self.allow_private,
            "normalized_target": self.target_url,
            "host": self.host,
            "target_kind": self.target_kind,
            "scheme": self.scheme,
            "port": self.port,
            "scope_file": self.scope_file,
            "allowed_hosts": sorted(self.allowed_hosts),
            "allowed_wildcards": list(self.allowed_wildcards),
            "allowed_ips": sorted(self.allowed_ips),
            "allowed_networks": [str(n) for n in self.allowed_networks],
            "origin_ip": self.origin_ip,
            "limitations": list(self.limitations),
        }


def infer_target_kind(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return "ip"
    except ValueError:
        return "domain"


def build_scope(
    raw_target: str,
    scope_file: Optional[str] = None,
    authorized: bool = False,
    allow_private: bool = False,
    origin_ip: Optional[str] = None,
    target_kind: Optional[str] = None,
) -> ScanScope:
    target_url = normalize_target(raw_target)
    parsed = urlsplit(target_url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    allowed_hosts: Set[str] = {host.lower()}
    wildcards: List[str] = []
    allowed_ips: Set[str] = set()
    networks: List[ipaddress._BaseNetwork] = []

    if scope_file:
        entries = load_scope_file(scope_file)
        allowed_hosts = set(entries["hosts"])
        wildcards = list(entries["wildcards"])
        allowed_ips = set(entries["ips"])
        networks = [ipaddress.ip_network(n) for n in entries["networks"]]

    scope = ScanScope(
        raw_target=raw_target,
        target_url=target_url,
        host=host,
        scheme=parsed.scheme,
        port=port,
        authorized=authorized,
        allow_private=allow_private,
        origin_ip=None,
        scope_file=scope_file,
        target_kind=target_kind or infer_target_kind(host),
        allowed_hosts=allowed_hosts,
        allowed_wildcards=wildcards,
        allowed_ips=allowed_ips,
        allowed_networks=networks,
    )

    if not scope.host_allowed(host) and not (allowed_ips or networks):
        raise ScopeError(f"target host {host!r} is not in the authorized scope file")
    if (allowed_ips or networks) and not scope.host_allowed(host):

        try:
            ipaddress.ip_address(host)
        except ValueError:
            scope.limitations.append(
                "scope file has no hostname entry for this target; authorization relies on resolved-address CIDR checks"
            )

    if origin_ip:
        scope.origin_ip = scope.validate_origin_ip(origin_ip)

    if not authorized:
        scope.limitations.append(
            "no authorization attestation supplied; only passive/default discovery is permitted"
        )
    return scope


def resolve_host(host: str) -> List[str]:

    try:
        infos = socket.getaddrinfo(host, None)
    except (OSError, UnicodeError):
        return []
    addresses: List[str] = []
    for _family, _type, _proto, _canon, sockaddr in infos:
        value = sockaddr[0]
        if value not in addresses:
            addresses.append(value)
    return addresses


class CancellationToken:

    def __init__(self) -> None:
        self._event = threading.Event()

    def cancel(self) -> None:
        self._event.set()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def raise_if_cancelled(self) -> None:
        if self.cancelled:
            raise ScanCancelled("scan cancelled")


class RateLimiter:

    def __init__(
        self,
        rate: float = 2.0,
        cancellation: Optional[CancellationToken] = None,
        burst: Optional[float] = None,
    ):
        self.rate = max(0.1, float(rate))
        self.interval = 1.0 / self.rate
        self.burst = max(1.0, float(burst)) if burst is not None else float(max(1, math.ceil(self.rate)))
        self._tokens = self.burst
        self._updated = time.monotonic()
        self._lock = threading.Lock()
        self.cancellation = cancellation or CancellationToken()

    def acquire(self) -> None:
        self.cancellation.raise_if_cancelled()
        while True:
            with self._lock:
                now = time.monotonic()
                elapsed = max(0.0, now - self._updated)
                self._updated = now
                self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait = min((1.0 - self._tokens) / self.rate, self.interval)
            deadline = time.monotonic() + wait
            while time.monotonic() < deadline:
                self.cancellation.raise_if_cancelled()
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        self.cancellation.raise_if_cancelled()

    def wait(self) -> None:
        self.acquire()
