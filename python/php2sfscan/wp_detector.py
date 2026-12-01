from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Optional

from .errors import Php2SFScanError, RequestBudgetExceeded, ScanCancelled
from .evidence import EvidenceValidationEngine
from .http import HTTPClient, HTTPResult
from .knowledge import get_vulnerability
from .models import CDNResult, Evidence, OriginAttribution, WAFResult
from .waf import WAFDetector

PAYLOAD = "< area id=ajaxurl href=/?rest_route=/>"
CONTROL_NAME = "php2sfscan_control_0001"
LIVE_ELEMENT_RE = re.compile(r"<\s*area\b", re.I)
PAYLOAD_MARKER_RE = re.compile(r"area\s+id\s*=\s*[\"']?ajaxurl", re.I)
ID_AJAXURL_RE = re.compile(r"""id\s*=\s*["']?ajaxurl["']?""", re.I)
WEAK_RE = re.compile(r"ajaxurl", re.I)
ESCAPED_RE = re.compile(r"&lt;\s*area|&amp;lt;\s*area", re.I)


def login_url_for(target_url: str) -> str:
    parsed = urllib.parse.urlsplit(target_url)
    path = parsed.path or "/"
    if path.endswith("/wp-login.php"):
        login_path = path
    elif path in ("", "/"):
        login_path = "/wp-login.php"
    else:
        login_path = path.rstrip("/") + "/wp-login.php"
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, login_path, "", ""))


class WordPressDetector:
    CVE = "CVE-2026-64638"

    def __init__(self, client: HTTPClient, engine: Optional[EvidenceValidationEngine] = None, timeout: float = 10):
        self.client = client
        self.engine = engine or EvidenceValidationEngine()
        self.timeout = timeout
        self.waf = WAFDetector()

    def _post_login(self, login_url: str, username: str) -> HTTPResult:
        body = urllib.parse.urlencode({"log": username, "pwd": "x", "wp-submit": "Log In"}).encode()
        return self.client.request(
            login_url,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=body,
            retryable=False,
            follow_redirects=False,
        )

    def detect(
        self,
        target_url: str,
        home: HTTPResult,
        wp_fingerprint: Dict[str, Any],
        cdn: Optional[CDNResult] = None,
        waf: Optional[WAFResult] = None,
        origin: Optional[OriginAttribution] = None,
        force: bool = False,
    ) -> List[Evidence]:
        detected = bool(wp_fingerprint.get("detected"))
        if not detected and not force:
            return []

        login_url = login_url_for(target_url)
        classification = wp_fingerprint.get("classification") or {}
        version_state = {
            "VULNERABLE": "VULNERABLE",
            "PATCHED": "PATCHED",
            "UNKNOWN": "UNKNOWN",
        }.get(classification.get("status", "UNKNOWN"), "UNKNOWN")
        version_based = version_state in ("VULNERABLE", "EOL", "PATCHED")

        control: Optional[HTTPResult] = None
        probes: List[HTTPResult] = []
        control_ok = False
        timeout_flag = False
        dns_flag = False
        connection_flag = False
        blocked = False
        block_reason = ""
        probe_waf: Optional[WAFResult] = None
        request_notes: List[str] = []

        try:
            control = self._post_login(login_url, CONTROL_NAME)
        except (RequestBudgetExceeded, ScanCancelled):
            raise
        except (Php2SFScanError, ValueError, OSError) as exc:
            request_notes.append(f"control request failed: {exc}")

        if control is not None and control.error is None and control.status_code is not None:
            control_ok = control.status_code < 500
            if not control_ok:
                request_notes.append(f"control request returned HTTP {control.status_code}")
            for _ in range(2):
                try:
                    probes.append(self._post_login(login_url, PAYLOAD))
                except (RequestBudgetExceeded, ScanCancelled):
                    raise
                except (Php2SFScanError, ValueError, OSError) as exc:
                    request_notes.append(f"probe request failed: {exc}")

        for response in [control] + probes:
            if response is None:
                continue
            if response.error_kind == "timeout":
                timeout_flag = True
            elif response.error_kind == "dns":
                dns_flag = True
            elif response.error_kind in ("connection", "tls", "protocol"):
                connection_flag = True

        def analyse(response: Optional[HTTPResult]) -> Dict[str, bool]:
            if response is None or response.error is not None:
                return {
                    "live_element_marker": False,
                    "payload_marker": False,
                    "weak_marker": False,
                    "escaped": False,
                    "content_type_html": False,
                }
            text = response.text()
            content_type = response.header("Content-Type")
            live = bool(
                LIVE_ELEMENT_RE.search(text)
                and ID_AJAXURL_RE.search(text)
                and (("error:" in text.lower()) or ("login_error" in text.lower()))
            )
            return {
                "live_element_marker": live,
                "payload_marker": bool(PAYLOAD_MARKER_RE.search(text)),
                "weak_marker": bool(WEAK_RE.search(text)),
                "escaped": bool(ESCAPED_RE.search(text)) and not live,
                "content_type_html": "text/html" in content_type.lower(),
            }

        control_analysis = analyse(control)
        probe_analyses = [analyse(response) for response in probes]
        successes = sum(1 for item in probe_analyses if item["live_element_marker"])
        attempts = len(probes)
        live_marker = successes >= 1
        payload_marker = any(
            (item["payload_marker"] or item["escaped"]) and not control_analysis["payload_marker"]
            for item in probe_analyses
        )
        weak_marker = any(
            item["weak_marker"] and not control_analysis["weak_marker"] for item in probe_analyses
        )
        escaped = any(item["escaped"] for item in probe_analyses) and not live_marker
        content_type_html = any(item["content_type_html"] for item in probe_analyses) if probes else False

        if probes and control_ok:
            first_probe = probes[0]
            probe_waf = self.waf.assess_interference(control, first_probe)
            if probe_waf.blocked:
                blocked = True
                block_reason = probe_waf.blocked_reason
            elif first_probe.error is None and first_probe.status_code in (403, 406, 429):
                request_notes.append(
                    f"probe received HTTP {first_probe.status_code} while the control succeeded; could be a WAF, rate limit, or application policy"
                )
                blocked = False
            if first_probe.error is None and first_probe.status_code == 404:
                request_notes.append("wp-login.php returned 404; the endpoint may be hidden or WordPress may be installed elsewhere")

        behavioural = bool(live_marker or payload_marker)
        observed: List[str] = []
        expected: List[str] = []
        limitations = list(request_notes)
        contradictions: List[str] = []

        if detected:
            observed.append(f"wordpress_detected=true source={wp_fingerprint.get('source')}")
            if wp_fingerprint.get("version"):
                observed.append(
                    f"wordpress_version={wp_fingerprint.get('version')} source={wp_fingerprint.get('source')}"
                )
            expected.append("WordPress version below its branch fixed release or unverified backport state")
        else:
            observed.append("wordpress_detected=false")

        observed.append(f"wp_login_status={probes[0].status_code if probes else (control.status_code if control else None)}")
        observed.append(f"live_element_marker={live_marker}")
        observed.append(f"weak_ajaxurl_marker={weak_marker}")
        observed.append(f"payload_escaped={escaped}")
        observed.append(f"content_type_html={content_type_html}")
        observed.append(f"probe_successes={successes}/{attempts}")
        if weak_marker and not live_marker:
            limitations.append(
                "Only a generic 'ajaxurl' substring was observed; normal WordPress pages can contain it, so it is weak evidence."
            )
        if escaped and not live_marker:
            limitations.append("The payload was entity-escaped in the response; no live-element reflection was observed.")
        if live_marker:
            expected.append("live parser-differential element on wp-login.php")
            limitations.append(
                "The reflected XSS stage is HTTP-observable; browser execution and the XSS2Shell RCE chain were not tested."
            )
        if version_based:
            limitations.append("A WordPress version/generator tag is suspicion only and can be stale or spoofed.")
            limitations.append(
                "A maintained branch may have received the vendor backport without a version change; verify the package/changelog."
            )
        if version_state == "PATCHED" and live_marker:
            contradictions.append(
                "The WordPress version appears patched for its branch, but the live-element marker was reproduced."
            )

        test_completed = not (control is None or (control.error is not None and not probes))
        rejected_before_parsing = False
        if probes:
            first = probes[0]
            if first.error is None and first.status_code in (400, 403, 406, 413, 429) and not live_marker:
                rejected_before_parsing = True
                limitations.append(
                    f"probe received HTTP {first.status_code} before a usable HTML reflection response; the test is inconclusive"
                )
        if rejected_before_parsing and not blocked:
            test_completed = False
        if control is not None and control.error_kind == "dns":
            test_completed = False

        ev = Evidence(
            vuln_id=self.CVE,
            target=target_url,
            endpoint=login_url,
            detection_method="safe_wp_login_control_diff",
            observed=observed,
            expected=expected,
            response_status=(probes[0].status_code if probes else (control.status_code if control else home.status_code)),
            response_headers=(probes[0].headers if probes else (control.headers if control else home.headers)),
            cdn=cdn,
            waf=probe_waf or waf,
            origin_attribution=origin,
            reproducibility=(
                "reproducible" if successes >= 2 else "intermittent" if successes == 1 else "unknown"
            ),
            behavioral=behavioural,
            version_based=version_based,
            version_state=version_state,
            version_value=wp_fingerprint.get("version"),
            version_source=wp_fingerprint.get("source"),
            blocked=blocked,
            block_reason=block_reason,
            control_ok=bool(control_ok and control is not None and control.error is None),
            timeout=timeout_flag,
            dns_failure=dns_flag,
            connection_error=connection_flag,
            test_completed=test_completed,
            contradictions=contradictions,
            limitations=limitations,
            attack_path_type="inferred" if behavioural else "theoretical",
            extra={
                "wordpress_detected": detected,
                "active_detail": f"{successes}/{attempts} probe reflections",
                "reflection": {
                    "live_element_marker": live_marker,
                    "payload_marker": payload_marker,
                    "weak_ajaxurl_marker": weak_marker,
                    "control_reflected": bool(control_analysis["live_element_marker"]),
                    "payload_escaped": escaped,
                    "content_type_html": content_type_html,
                    "successes": successes,
                    "attempts": attempts,
                },
                "generator_version": wp_fingerprint.get("version"),
                "knowledge": get_vulnerability(self.CVE).to_dict(),
            },
        )
        return [ev]
