from __future__ import annotations

import re
from typing import Any, Dict, Optional

from .knowledge import classify_php_version, classify_wordpress_version
from .http import HTTPResult

PHP_VERSION_RE = re.compile(r"\bPHP[/ ]v?(\d+\.\d+(?:\.\d+)?)([-+._][A-Za-z0-9.+~_-]+)?", re.I)
PHPINFO_VERSION_RE = re.compile(r"<td[^>]*>\s*PHP Version\s*</td>\s*<td[^>]*>\s*(\d+\.\d+(?:\.\d+)?)", re.I)
WP_GENERATOR_RE = re.compile(
    r"""<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+([0-9][0-9A-Za-z.\-]*)["']""",
    re.I,
)
WP_GENERATOR_RE_REVERSED = re.compile(
    r"""<meta[^>]+content=["']WordPress\s+([0-9][0-9A-Za-z.\-]*)["'][^>]+name=["']generator["']""",
    re.I,
)
WP_ASSET_VERSION_RE = re.compile(r"""/wp-includes/[^"'?\s]+\?[^"'\s]*\bver=([0-9]+\.[0-9]+(?:\.[0-9]+)?)""", re.I)
DISTRO_RE = re.compile(
    r"(ubuntu|debian|\+deb\d*|\.deb\d*|\.el\d+|~dfsg|\.fc\d+|suse|amzn|alpine|centos|rhel)",
    re.I,
)
PHPINFO_SAPI_RE = re.compile(
    r"<t[dh][^>]*>\s*Server API\s*</t[dh]>\s*<t[dh][^>]*>\s*([^<]+)",
    re.I,
)
PHPINFO_SAPI_TEXT_RE = re.compile(
    r"(?:^|[\r\n])\s*Server API\s*(?:=>|:)\s*([^\r\n<]+)",
    re.I,
)
PHP_SAPI_HEADER_PATTERNS = (
    ("php-fpm", True, re.compile(r"\bphp[-_ ]?fpm\b|\bfpm(?:[-_/ ]?fcgi)?\b", re.I)),
    ("apache2handler", True, re.compile(r"\bapache2handler\b|\bmod_php\b", re.I)),
    ("litespeed", True, re.compile(r"\blsapi\b", re.I)),
    ("cgi-fcgi", None, re.compile(r"\bcgi[-_/ ]?fcgi\b|\bfastcgi\b", re.I)),
    ("cgi", False, re.compile(r"\bphp[-_ ]?cgi\b|\bcgi(?:[/ ]|$)", re.I)),
)


BARE_VERSION_RE = re.compile(r"^v?(\d+\.\d+(?:\.\d+)?)")

PHP_VERSION_SOURCE_PRIORITY = (
    "header:x-powered-by",
    "header:server",
    "header:x-php-version",
    "body:phpinfo",
)


_VERSION_CARRY_KEYS = (
    "detected",
    "possible",
    "version",
    "version_full",
    "source",
    "confidence",
    "version_confidence",
    "sapi",
    "sapi_source",
    "sapi_confidence",
    "persistent_worker",
    "distro_marker",
    "classification",
    "classification_by_cve",
)


def _php_version_observations(lower: Dict[str, str], body: str) -> list[Dict[str, str]]:

    observations: list[Dict[str, str]] = []
    for header_name in ("x-powered-by", "server", "x-php-version"):
        value = lower.get(header_name, "")
        if not value:
            continue
        match = PHP_VERSION_RE.search(value)
        if match is None and header_name == "x-php-version":

            match = BARE_VERSION_RE.match(value.strip())
        if match:
            observations.append(
                {
                    "version": match.group(1),
                    "source": f"header:{header_name}",
                    "raw": value,
                }
            )
    info_match = PHPINFO_VERSION_RE.search(body or "")
    if info_match:
        observations.append(
            {
                "version": info_match.group(1),
                "source": "body:phpinfo",
                "raw": "Server API table",
            }
        )
    return observations


def _select_version(
    observations: list[Dict[str, str]],
) -> tuple[Optional[Dict[str, str]], list[str], str]:

    if not observations:
        return None, [], "UNKNOWN"
    grouped: Dict[str, list[Dict[str, str]]] = {}
    for item in observations:
        grouped.setdefault(item["version"], []).append(item)

    def rank(entry: tuple[str, list[Dict[str, str]]]) -> tuple[int, int]:
        _version, items = entry
        priority = 99
        for item in items:
            source = item["source"]
            if source in PHP_VERSION_SOURCE_PRIORITY:
                priority = min(priority, PHP_VERSION_SOURCE_PRIORITY.index(source))
        return (len(items), -priority)

    ordered = sorted(grouped.items(), key=rank, reverse=True)
    chosen_version, chosen_items = ordered[0]
    chosen = min(
        chosen_items,
        key=lambda item: PHP_VERSION_SOURCE_PRIORITY.index(item["source"])
        if item["source"] in PHP_VERSION_SOURCE_PRIORITY
        else len(PHP_VERSION_SOURCE_PRIORITY),
    )
    conflicts: list[str] = []
    if len(grouped) > 1:
        rendered = ", ".join(
            f"{item['source']}={item['version']}" for item in observations
        )
        conflicts.append(f"Conflicting PHP version observations: {rendered}")
    confidence = "HIGH" if len(chosen_items) >= 2 else "MEDIUM"
    return chosen, conflicts, confidence


def merge_fingerprints(
    primary: Dict[str, Any],
    extras: list[Dict[str, Any]],
    kind: str = "php",
) -> Dict[str, Any]:

    candidates = [primary] + [item for item in (extras or []) if isinstance(item, dict)]
    merged = dict(primary)
    merged["signals"] = list(primary.get("signals") or [])
    merged["conflicts"] = list(primary.get("conflicts") or [])
    sources = [primary.get("source")] if primary.get("source") else []

    if not merged.get("version"):
        chosen = next(
            (item for item in candidates[1:] if item.get("detected") and item.get("version")),
            None,
        )
        if chosen is None:
            chosen = next((item for item in candidates[1:] if item.get("detected")), None)
        if chosen is not None:
            for key in _VERSION_CARRY_KEYS:
                if key in chosen and chosen[key] not in (None, [], {}):
                    merged[key] = chosen[key]

    versions = {
        item.get("version")
        for item in candidates
        if item.get("detected") and item.get("version")
    }
    if len(versions) > 1:
        merged["conflicts"].append(
            f"{kind} responses disclosed different versions: "
            + ", ".join(sorted(str(value) for value in versions))
        )

    for item in candidates[1:]:
        if not item.get("detected"):
            continue
        label = item.get("source") or "deep"
        if label not in sources:
            sources.append(label)
        for signal in item.get("signals") or []:
            tagged = f"deep:{signal}"
            if tagged not in merged["signals"]:
                merged["signals"].append(tagged)

    if merged.get("detected"):
        merged["assessment"] = "DETECTED"
    elif merged.get("possible"):
        merged["assessment"] = "POSSIBLE"
    merged["deep_sources"] = [item for item in sources if item]
    return merged


def _normalize_sapi(value: str) -> tuple[Optional[str], Optional[bool]]:
    lowered = (value or "").strip().lower()
    if not lowered:
        return None, None
    if "fpm" in lowered:
        return "php-fpm", True
    if (
        "apache2handler" in lowered
        or "mod_php" in lowered
        or ("apache" in lowered and "handler" in lowered)
    ):
        return "apache2handler", True
    if "litespeed" in lowered or re.search(r"\blsapi\b", lowered):
        return "litespeed", True
    if "cgi" in lowered and "fastcgi" in lowered:
        return "cgi-fcgi", None
    if re.search(r"\bphp[-_ ]?cgi\b", lowered) or re.search(r"\bcgi\b", lowered):
        return "cgi", False
    if re.search(r"\bfastcgi\b", lowered):
        return "cgi-fcgi", None
    if re.search(r"\bcli\b", lowered):
        return "cli", False
    return None, None


def _sapi_from_body(body: str) -> Optional[Dict[str, Any]]:
    match = PHPINFO_SAPI_RE.search(body or "") or PHPINFO_SAPI_TEXT_RE.search(body or "")
    if not match:
        return None
    raw = match.group(1).strip()
    sapi, persistent = _normalize_sapi(raw)
    if sapi is None:
        return None
    return {
        "sapi": sapi,
        "persistent_worker": persistent,
        "source": "body:phpinfo-server-api",
        "confidence": "HIGH",
        "raw": raw,
    }


def _sapi_from_headers(lower: Dict[str, str]) -> list[Dict[str, Any]]:
    observations: list[Dict[str, Any]] = []
    for header_name in ("x-powered-by", "server", "x-php-version"):
        raw = lower.get(header_name, "")
        if not raw:
            continue
        for sapi, persistent, pattern in PHP_SAPI_HEADER_PATTERNS:
            if pattern.search(raw):
                observations.append(
                    {
                        "sapi": sapi,
                        "persistent_worker": persistent,
                        "source": f"header:{header_name}",
                        "confidence": "MEDIUM",
                        "raw": raw,
                    }
                )
                break
    return observations


def _select_sapi(
    observations: list[Dict[str, Any]],
) -> tuple[Optional[Dict[str, Any]], Optional[str]]:
    if not observations:
        return None, None
    distinct = {item["sapi"] for item in observations}
    if len(distinct) == 1:
        return observations[0], None
    rendered = ", ".join(
        f"{item['source']}={item['raw']}" for item in observations
    )
    conflict = f"Contradictory PHP SAPI evidence: {rendered}"
    ranks = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
    top = max(ranks.get(item["confidence"], 0) for item in observations)
    top_items = [
        item for item in observations if ranks.get(item["confidence"], 0) == top
    ]
    if len({item["sapi"] for item in top_items}) != 1:
        return None, conflict
    return top_items[0], conflict


def _insufficient_evidence(
    headers: Dict[str, str], body: str, status_code: Optional[int]
) -> bool:
    if status_code is None or status_code >= 500:
        return True
    if body:
        return False
    lowered = {key.lower() for key in (headers or {})}
    explicit = {
        "x-powered-by",
        "x-php-version",
        "set-cookie",
        "x-pingback",
        "x-generator",
    }
    return not bool(lowered & explicit)


def _header(headers: Dict[str, str], name: str) -> str:
    target = name.lower()
    for key, value in (headers or {}).items():
        if key.lower() == target:
            return value
    return ""


def fingerprint_php(headers: Dict[str, str], body: str = "", status_code: Optional[int] = None) -> Dict[str, Any]:
    headers = headers or {}
    lower = {k.lower(): v for k, v in headers.items()}
    out: Dict[str, Any] = {
        "detected": False,
        "possible": False,
        "assessment": "NOT_DETECTED",
        "version": None,
        "version_full": None,
        "source": None,
        "server": lower.get("server"),
        "sapi": None,
        "sapi_source": None,
        "sapi_confidence": "UNKNOWN",
        "persistent_worker": None,
        "distro_marker": None,
        "signals": [],
        "conflicts": [],
        "confidence": "UNKNOWN",
        "version_sources": [],
        "version_confidence": "UNKNOWN",
    }

    observations = _php_version_observations(lower, body or "")
    out["version_sources"] = [item["source"] for item in observations]
    selected, version_conflicts, version_confidence = _select_version(observations)
    if selected is not None:
        out["detected"] = True
        out["version"] = selected["version"]
        out["version_full"] = selected["version"]
        out["source"] = selected["source"]
        out["confidence"] = "MEDIUM"
        out["version_confidence"] = version_confidence
        out["signals"].append(f"{selected['source']}={selected['raw']}")
        for item in observations:
            if item["source"] == selected["source"]:
                continue
            out["signals"].append(f"version:{item['source']}={item['version']}")
        out["conflicts"].extend(version_conflicts)

    if not out["detected"]:
        xpb = lower.get("x-powered-by", "").lower()
        server = lower.get("server", "").lower()
        cookie = lower.get("set-cookie", "").lower()
        if "php" in xpb or "php" in server or "x-php-version" in lower:
            out["detected"] = True
            out["source"] = "header:php-marker"
            out["signals"].append("header:php-marker")
            out["confidence"] = "LOW"
        elif "phpsessid" in cookie:
            out["detected"] = True
            out["source"] = "cookie:PHPSESSID"
            out["signals"].append("cookie:PHPSESSID")
            out["confidence"] = "MEDIUM"
        elif re.search(r"\.php(?:[?#\"'\s]|$)", body or "", re.I):
            out["possible"] = True
            out["signals"].append("body:.php-reference")
            out["confidence"] = "LOW"

    blob = " ".join(
        filter(None, [out.get("server") or "", lower.get("x-powered-by", ""), out.get("version_full") or ""])
    )
    distro = DISTRO_RE.search(blob)
    if distro:
        out["distro_marker"] = distro.group(1).lower()

    sapi_observations: list[Dict[str, Any]] = []
    body_sapi = _sapi_from_body(body or "")
    if body_sapi is not None:
        sapi_observations.append(body_sapi)
    sapi_observations.extend(_sapi_from_headers(lower))
    selected_sapi, sapi_conflict = _select_sapi(sapi_observations)
    for observation in sapi_observations:
        out["signals"].append(
            f"sapi:{observation['source']}={observation['raw']}"
        )
    if selected_sapi is not None:
        out["sapi"] = selected_sapi["sapi"]
        out["sapi_source"] = selected_sapi["source"]
        out["sapi_confidence"] = selected_sapi["confidence"]
        out["persistent_worker"] = selected_sapi["persistent_worker"]
        out["signals"].append(
            f"persistent-worker:{selected_sapi['persistent_worker']}"
        )
    if sapi_conflict:
        out["conflicts"].append(sapi_conflict)

    xpb_value = lower.get("x-powered-by", "")
    if out["detected"] and xpb_value and "php" not in xpb_value.lower():
        php_markers = " ".join(
            [lower.get("server", ""), lower.get("x-php-version", ""), out.get("version_full") or ""]
        ).lower()
        if "php" in php_markers:
            out["conflicts"].append(
                "X-Powered-By advertises a non-PHP stack while other headers carry PHP markers."
            )

    if out["detected"]:
        out["assessment"] = "DETECTED"
    elif out["possible"]:
        out["assessment"] = "POSSIBLE"
    elif _insufficient_evidence(headers, body, status_code):
        out["assessment"] = "INSUFFICIENT_EVIDENCE"
    else:
        out["assessment"] = "NOT_DETECTED"

    classification = classify_php_version(out.get("version"), out.get("distro_marker"))
    out["classification"] = classification
    out["classification_by_cve"] = {
        vuln_id: classify_php_version(
            out.get("version"), out.get("distro_marker"), vuln_id
        )
        for vuln_id in ("CVE-2026-109618", "CVE-2026-109619")
    }
    if classification.get("backport_risk"):
        out["signals"].append("distro:backport-risk")
    return out


def fingerprint_wordpress(
    headers: Dict[str, str],
    body: str = "",
    status_code: Optional[int] = None,
) -> Dict[str, Any]:
    headers = headers or {}
    lower = {k.lower(): v for k, v in headers.items()}
    out: Dict[str, Any] = {
        "detected": False,
        "possible": False,
        "assessment": "NOT_DETECTED",
        "version": None,
        "source": None,
        "signals": [],
        "conflicts": [],
        "confidence": "UNKNOWN",
    }
    body = body or ""
    strong = False

    match = WP_GENERATOR_RE.search(body) or WP_GENERATOR_RE_REVERSED.search(body)
    if match:
        out["detected"] = True
        strong = True
        out["version"] = match.group(1).rstrip("/")
        out["source"] = "meta:generator"
        out["signals"].append("meta:generator")
        out["confidence"] = "MEDIUM"

    asset = WP_ASSET_VERSION_RE.search(body)
    if asset and not out["version"]:
        out["detected"] = True
        strong = True
        out["version"] = asset.group(1)
        out["source"] = "asset:wp-includes-version"
        out["signals"].append("asset:wp-includes-version")
        out["confidence"] = "LOW"

    weak_markers = [
        ("wp-content", "body:wp-content"),
        ("wp-includes", "body:wp-includes"),
        ("/wp-json", "body:wp-json"),
        ("wp-login.php", "body:wp-login"),
    ]
    weak_count = 0
    for token, label in weak_markers:
        if token in body and label not in out["signals"]:
            out["signals"].append(label)
            weak_count += 1

    if weak_count >= 2:
        out["detected"] = True
    elif weak_count == 1 and not out["detected"]:
        out["possible"] = True

    if lower.get("x-pingback") or "wordpress_test_cookie" in lower.get("set-cookie", "").lower():
        out["detected"] = True
        strong = True
        out["signals"].append("header:wordpress-marker")
    if lower.get("link", "").find("wp-json") >= 0:
        out["detected"] = True
        strong = True
        out["signals"].append("header:link-wp-json")

    lowered_body = body.lower()
    if strong and ("content=\"drupal" in lowered_body or "content=\"joomla" in lowered_body):
        out["conflicts"].append(
            "WordPress-specific indicators coexist with a different CMS generator tag."
        )

    if out["detected"] and not out["version"]:
        out["confidence"] = "LOW"
    if out["detected"]:
        out["assessment"] = "DETECTED"
    elif out["possible"]:
        out["assessment"] = "POSSIBLE"
    elif _insufficient_evidence(headers, body, status_code):
        out["assessment"] = "INSUFFICIENT_EVIDENCE"
    else:
        out["assessment"] = "NOT_DETECTED"
    out["classification"] = classify_wordpress_version(out.get("version"))
    return out


def fingerprint_from_response(response: Optional[HTTPResult]) -> Dict[str, Any]:
    if response is None:
        return {"php": fingerprint_php({}, ""), "wordpress": fingerprint_wordpress({}, "")}
    text = response.text()
    return {
        "php": fingerprint_php(response.headers, text, response.status_code),
        "wordpress": fingerprint_wordpress(response.headers, text, response.status_code),
    }
