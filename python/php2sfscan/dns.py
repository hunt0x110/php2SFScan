from __future__ import annotations

import ipaddress
import random
import socket
import struct
import time
from typing import Dict, List, Optional, Tuple

from .models import DNSInfo
from .scope import resolve_host

try:
    import dns.resolver
    import dns.rdatatype
    _HAVE_DNSPYTHON = True
except Exception:
    dns = None
    _HAVE_DNSPYTHON = False


def _read_nameservers() -> List[str]:
    servers: List[str] = []
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 2 and parts[0].lower() == "nameserver":
                    value = parts[1]
                    try:
                        ipaddress.ip_address(value.split("%", 1)[0])
                    except ValueError:
                        continue
                    if value not in servers:
                        servers.append(value)
    except OSError:
        pass
    return servers


def _encode_name(name: str) -> bytes:
    encoded = name.rstrip(".").encode("idna")
    out = bytearray()
    for label in encoded.split(b"."):
        if not label or len(label) > 63:
            raise ValueError("invalid DNS label")
        out.append(len(label))
        out.extend(label)
    out.append(0)
    return bytes(out)


def _decode_name(data: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    if depth > 20:
        raise ValueError("DNS compression loop")
    labels: List[str] = []
    consumed: Optional[int] = None
    while True:
        if offset >= len(data):
            raise ValueError("truncated DNS name")
        length = data[offset]
        if length == 0:
            offset += 1
            if consumed is None:
                consumed = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if consumed is None:
                consumed = offset + 2
            pointed, _ = _decode_name(data, pointer, depth + 1)
            if pointed:
                labels.append(pointed)
            offset += 2
            break
        offset += 1
        label = data[offset:offset + length]
        if len(label) != length:
            raise ValueError("truncated DNS label")
        labels.append(label.decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), consumed if consumed is not None else offset


def _parse_response(data: bytes, expected_id: int) -> Tuple[int, List[Dict[str, object]], bool]:
    if len(data) < 12:
        raise ValueError("short DNS response")
    ident, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if ident != expected_id:
        raise ValueError("DNS transaction ID mismatch")
    rcode = flags & 0x000F
    truncated = bool(flags & 0x0200)
    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_name(data, offset)
        offset += 4
    records: List[Dict[str, object]] = []
    for _ in range(ancount):
        owner, offset = _decode_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata_start = offset
        offset += rdlength
        if offset > len(data):
            break
        if rclass != 1:
            continue
        if rtype == 5:
            target, _ = _decode_name(data, rdata_start)
            records.append({"name": owner, "type": "CNAME", "value": target})
        elif rtype == 1 and rdlength == 4:
            records.append({"name": owner, "type": "A", "value": socket.inet_ntoa(data[rdata_start:rdlength + rdata_start])})
        elif rtype == 28 and rdlength == 16:
            records.append({"name": owner, "type": "AAAA", "value": socket.inet_ntop(socket.AF_INET6, data[rdata_start:rdlength + rdata_start])})
    return rcode, records, truncated


def _udp_query(server: str, name: str, qtype: int, timeout: float) -> Tuple[int, List[Dict[str, object]]]:
    ident = random.randint(0, 0xFFFF)
    packet = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack("!HH", qtype, 1)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            data, _addr = sock.recvfrom(65535)
            try:
                rcode, records, truncated = _parse_response(data, ident)
            except ValueError:
                continue
            if truncated:
                raise _Truncated()
            return rcode, records
    raise socket.timeout("DNS query timed out")


class _Truncated(Exception):
    pass


def _tcp_query(server: str, name: str, qtype: int, timeout: float) -> Tuple[int, List[Dict[str, object]]]:
    ident = random.randint(0, 0xFFFF)
    packet = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack("!HH", qtype, 1)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, 53))
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        length_data = sock.recv(2)
        if len(length_data) != 2:
            raise ValueError("short DNS TCP length")
        length = struct.unpack("!H", length_data)[0]
        chunks = []
        remaining = length
        while remaining > 0:
            chunk = sock.recv(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    return _parse_response(b"".join(chunks), ident)[0:2]


def _system_dns_query(nameservers: List[str], name: str, qtype: int, timeout: float) -> List[Dict[str, object]]:
    last_error: Optional[Exception] = None
    for server in nameservers:
        try:
            try:
                rcode, records = _udp_query(server, name, qtype, timeout)
            except _Truncated:
                rcode, records = _tcp_query(server, name, qtype, timeout)
            if rcode != 0:
                raise ValueError(f"DNS rcode {rcode}")
            return records
        except Exception as exc:
            last_error = exc
    if last_error:
        raise last_error
    raise ValueError("no nameservers configured")


def _dnspython_chain(host: str, timeout: float) -> Tuple[List[str], List[str]]:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    chain = [host]
    addresses: List[str] = []
    current = host
    for _ in range(10):
        try:
            answer = resolver.resolve(current, "A")
        except Exception:
            break
        cname = getattr(answer, "canonical_name", None)
        if cname:
            canonical = str(cname).rstrip(".")
            if canonical and canonical.lower() != current.lower() and canonical not in chain:
                chain.append(canonical)
                current = canonical
                continue
        for record in answer:
            value = str(record)
            if value not in addresses:
                addresses.append(value)
        break
    return chain, addresses


class DNSResolver:

    def __init__(self, timeout: float = 2.0, nameservers: Optional[List[str]] = None):
        self.timeout = max(0.2, min(float(timeout), 5.0))
        self.nameservers = nameservers or _read_nameservers()

    def resolve(self, host: str) -> DNSInfo:
        info = DNSInfo(host=host, nameservers=list(self.nameservers))
        try:
            literal = ipaddress.ip_address(host)
            info.addresses = [str(literal)]
            info.source = "literal"
            return info
        except ValueError:
            pass

        addresses = resolve_host(host)
        info.addresses = addresses
        if _HAVE_DNSPYTHON and self.nameservers:
            try:
                chain, dns_addresses = _dnspython_chain(host, self.timeout)
                info.cname_chain = chain
                info.source = "dns"
                for value in dns_addresses:
                    if value not in info.addresses:
                        info.addresses.append(value)
                if not info.addresses:
                    info.addresses = addresses
                return info
            except Exception as exc:
                info.error = f"DNS CNAME query failed: {exc}"

        chain = [host]
        current = host
        try:
            for _ in range(10):
                records = _system_dns_query(self.nameservers, current, 1, self.timeout)
                next_name = None
                for record in records:
                    if record["type"] == "CNAME" and str(record["name"]).lower().rstrip(".") == current.lower().rstrip("."):
                        next_name = str(record["value"]).rstrip(".")
                        break
                for record in records:
                    if record["type"] in ("A", "AAAA"):
                        value = str(record["value"])
                        if value not in info.addresses:
                            info.addresses.append(value)
                if not next_name or next_name.lower() in {c.lower() for c in chain}:
                    break
                chain.append(next_name)
                current = next_name
            info.cname_chain = chain
            info.source = "dns"
            info.error = None
        except Exception as exc:
            info.cname_chain = [host]
            info.error = f"DNS CNAME query failed: {exc} (system resolution still used)"

        if not info.addresses:
            info.error = info.error or "host did not resolve"
        return info
