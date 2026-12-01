from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

PHP_FIXED = {
    (8, 2): (8, 2, 35),
    (8, 3): (8, 3, 36),
    (8, 4): (8, 4, 27),
    (8, 5): (8, 5, 12),
}
PHP_LATEST_SUPPORTED_BRANCH = (8, 5)
PHP_EOL_CEILING = (8, 2)
PHP_AFFECTED_START = {
    "CVE-2026-109618": (7, 3, 0),
    "CVE-2026-109619": (5, 4, 0),
}

WORDPRESS_FIXED = (7, 0, 3)
WORDPRESS_MIN_BACKPORT_BRANCH = (4, 7)
WORDPRESS_FIXED_BRANCHES = {
    (4, 7): (4, 7, 34),
    (4, 8): (4, 8, 29),
    (4, 9): (4, 9, 30),
    (5, 0): (5, 0, 26),
    (5, 1): (5, 1, 23),
    (5, 2): (5, 2, 25),
    (5, 3): (5, 3, 22),
    (5, 4): (5, 4, 20),
    (5, 5): (5, 5, 19),
    (5, 6): (5, 6, 18),
    (5, 7): (5, 7, 16),
    (5, 8): (5, 8, 14),
    (5, 9): (5, 9, 14),
    (6, 0): (6, 0, 13),
    (6, 1): (6, 1, 11),
    (6, 2): (6, 2, 10),
    (6, 3): (6, 3, 9),
    (6, 4): (6, 4, 9),
    (6, 5): (6, 5, 9),
    (6, 6): (6, 6, 6),
    (6, 7): (6, 7, 6),
    (6, 8): (6, 8, 7),
    (6, 9): (6, 9, 6),
    (7, 0): (7, 0, 3),
}

CVE_VERIFICATION_DATE = "2026-10-24"
CVE_VERIFICATION = {
    "CVE-2026-109618": {
        "checked": CVE_VERIFICATION_DATE,
        "status": "verified",
        "nvd_status": "Analyzed",
        "sources": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-109618",
            "https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w",
        ],
        "affected_ranges": [
            {"start": "7.3.0", "end_exclusive": "8.2.35"},
            {"start": "8.3.0", "end_exclusive": "8.3.36"},
            {"start": "8.4.0", "end_exclusive": "8.4.27"},
            {"start": "8.5.0", "end_exclusive": "8.5.12"},
        ],
        "fixed_versions": ["8.2.35", "8.3.36", "8.4.27", "8.5.12"],
        "backports": (
            "The upstream advisory defines fixed releases only. Distribution backports "
            "must be verified from the package changelog."
        ),
        "sapi_scope": (
            "All PHP SAPIs. The advisory describes request-memory corruption reached "
            "through an out-of-memory condition, not a SAPI-specific defect."
        ),
        "unverified": [],
    },
    "CVE-2026-109619": {
        "checked": CVE_VERIFICATION_DATE,
        "status": "verified",
        "nvd_status": "Analyzed",
        "sources": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-109619",
            "https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp",
        ],
        "affected_ranges": [
            {"start": "5.4.0", "end_exclusive": "8.2.35"},
            {"start": "8.3.0", "end_exclusive": "8.3.36"},
            {"start": "8.4.0", "end_exclusive": "8.4.27"},
            {"start": "8.5.0", "end_exclusive": "8.5.12"},
        ],
        "fixed_versions": ["8.2.35", "8.3.36", "8.4.27", "8.5.12"],
        "backports": (
            "The upstream advisory defines fixed releases only. Distribution backports "
            "must be verified from the package changelog."
        ),
        "sapi_scope": (
            "Persistent-worker SAPIs (PHP-FPM, mod_php, LiteSpeed). Per-request CGI is "
            "materially less exposed. A generic Server header does not establish the SAPI "
            "or persistent-worker reuse."
        ),
        "unverified": [],
    },
    "CVE-2026-64638": {
        "checked": CVE_VERIFICATION_DATE,
        "status": "verified_vendor_advisory",
        "nvd_status": "Awaiting Analysis",
        "sources": [
            "https://nvd.nist.gov/vuln/detail/CVE-2026-64638",
            "https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-52p2-r8wf-jcrf",
            "https://wordpress.org/news/2026/08/wordpress-7-0-3-release/",
        ],
        "affected_ranges": (
            "All releases before the branch-specific fixed version. The vendor backported "
            "the fix to every branch from 4.7 through 6.9; no vendor backport exists below 4.7.0."
        ),
        "fixed_versions": [
            "7.0.3",
            "6.9.6",
            "6.8.7",
            "6.7.6",
            "6.6.6",
            "6.5.9",
            "6.4.9",
            "6.3.9",
            "6.2.10",
            "6.1.11",
            "6.0.13",
            "5.9.14",
            "5.8.14",
            "5.7.16",
            "5.6.18",
            "5.5.19",
            "5.4.20",
            "5.3.22",
            "5.2.25",
            "5.1.23",
            "5.0.26",
            "4.9.30",
            "4.8.29",
            "4.7.34",
        ],
        "backports": (
            "Vendor-confirmed backports through 4.7. A branch at or above its listed "
            "fixed version is treated as patched; a version below it remains vulnerable."
        ),
        "sapi_scope": "Not SAPI-specific; reflected XSS on the WordPress login screen.",
        "unverified": [
            "NVD status was Awaiting Analysis on the verification date; the vendor advisory "
            "and release notice were used as the authoritative source.",
        ],
    },
}


@dataclass


class VulnerabilityInfo:
    vuln_id: str
    name: str
    affected_component: str
    affected_versions: str
    patched_version: Optional[str]
    severity: str
    references: List[str] = field(default_factory=list)
    preconditions: List[str] = field(default_factory=list)
    impact: str = ""
    remediation: List[str] = field(default_factory=list)
    safe_validation: str = ""
    attack_path_theoretical: str = ""
    attack_path_inferred: str = ""
    chain_note: str = ""
    policy: str = ""
    exploit_requirements: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vuln_id": self.vuln_id,
            "name": self.name,
            "affected_component": self.affected_component,
            "affected_versions": self.affected_versions,
            "patched_version": self.patched_version,
            "severity": self.severity,
            "references": list(self.references),
            "preconditions": list(self.preconditions),
            "impact": self.impact,
            "remediation": list(self.remediation),
            "safe_validation": self.safe_validation,
            "attack_path_theoretical": self.attack_path_theoretical,
            "attack_path_inferred": self.attack_path_inferred,
            "chain_note": self.chain_note,
            "policy": self.policy,
            "exploit_requirements": [dict(item) for item in self.exploit_requirements],
        }

VULNERABILITIES: Dict[str, VulnerabilityInfo] = {
    "CVE-2026-109618": VulnerabilityInfo(
        vuln_id="CVE-2026-109618",
        name="PHP OOM corruption (php2shell)",
        affected_component="PHP core request shutdown / out-of-memory handling",
        affected_versions=(
            "PHP 7.3.0 through 8.2.34 on 8.2.x; 8.3.0 through 8.3.35; "
            "8.4.0 through 8.4.26; 8.5.0 through 8.5.11. EOL branches 7.3-8.1 "
            "received no upstream patch."
        ),
        patched_version="8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 (corresponding branch)",
        severity="Critical (CVSS 4.0 9.2; NVD CVSS 3.1 9.8)",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2026-109618",
            "https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w",
            "https://www.openwall.com/lists/oss-security/2026/10/21/6",
            "https://www.wiz.io/blog/php2shell-php-rce",
        ],
        preconditions=[
            "A reachable PHP application that creates an out-of-memory condition in a context that does not account for longjmp()",
            "Request cleanup must run on the affected PHP build (pre-fix)",
            "Exploitation requires additional heap/request-shaping conditions and is not proven by a crash alone",
            "A CDN/WAF may prevent the request from reaching PHP",
        ],
        impact=(
            "Potential remote code execution through use-after-free/uninitialized request memory "
            "during cleanup after an OOM. The full exploit path requires conditions beyond version disclosure."
        ),
        remediation=[
            "Upgrade PHP to the fixed release for the installed branch: 8.2.35, 8.3.36, 8.4.27, or 8.5.12 (or later).",
            "For EOL branches below 8.2, upgrade to a supported branch; no upstream patch exists.",
            "For distribution packages, verify the vendor advisory and changelog: the fix may be backported without changing the upstream version number.",
            "Reduce exposure until patched by enforcing request-size limits at the fronting server and reviewing PHP memory limits, without treating either as a fix.",
            "Do not rely on hiding X-Powered-By or the Server header as remediation.",
        ],
        safe_validation=(
            "Check the installed PHP package version and the distribution changelog/advisory. "
            "In an owned lab, use a bounded request under a memory limit and review PHP-FPM/Apache logs for worker crashes. "
            "A version banner or a single HTTP 500 is not sufficient."
        ),
        attack_path_theoretical=(
            "Documented path: a crafted request drives PHP into an OOM path; longjmp() exits without "
            "fully initializing request memory; shutdown cleanup reads or branches on that memory. "
            "The public advisory describes multiple OOM strategies leading to RCE. This scanner does not "
            "execute or verify an RCE chain."
        ),
        attack_path_inferred=(
            "When a bounded opt-in probe produces a vulnerability-specific differential (control succeeds, "
            "probe produces a PHP memory-exhaustion signature or worker failure), this is consistent with the "
            "documented precondition. It does not demonstrate code execution."
        ),
        chain_note="A crash/500 is at most a precondition observation, never proof of RCE.",
        policy="php_oom",
        exploit_requirements=[
            {"key": "php_affected_version", "description": "An affected PHP build must be installed on the origin"},
            {"key": "oom_reachable", "description": "The tested surface must drive PHP into the affected out-of-memory path"},
            {"key": "heap_shaping", "description": "Heap/request shaping must control the freed request memory"},
            {"key": "no_intermediary_block", "description": "No CDN/WAF or proxy may absorb or rewrite the request"},
        ],
    ),
    "CVE-2026-109619": VulnerabilityInfo(
        vuln_id="CVE-2026-109619",
        name="PHP stale global state (php2shell)",
        affected_component="PHP core global state across persistent worker requests",
        affected_versions=(
            "PHP 5.4.0 through 8.2.34 on 8.2.x; 8.3.0 through 8.3.35; "
            "8.4.0 through 8.4.26; 8.5.0 through 8.5.11. EOL branches 5.4-8.1 "
            "received no upstream patch."
        ),
        patched_version="8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 (corresponding branch)",
        severity="Critical (CVSS 4.0 9.2; NVD CVSS 3.1 8.1)",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2026-109619",
            "https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp",
            "https://www.openwall.com/lists/oss-security/2026/10/21/16",
            "https://www.wiz.io/blog/php2shell-php-rce",
        ],
        preconditions=[
            "A persistent PHP worker SAPI (PHP-FPM, mod_php, LiteSpeed, or similar) that reuses process state",
            "A request sequence that leaves global state pointing into freed request memory",
            "A subsequent request must read or branch on that stale state",
            "Exploitation requires additional shaping; the scanner cannot prove it from a version or crash",
            "Plain per-request CGI is materially less exposed",
        ],
        impact=(
            "Potential remote code execution from stale global state reused by a persistent worker. "
            "Version and SAPI evidence are preconditions, not confirmation."
        ),
        remediation=[
            "Upgrade PHP to the fixed release for the installed branch: 8.2.35, 8.3.36, 8.4.27, or 8.5.12 (or later).",
            "For EOL branches below 8.2, upgrade to a supported branch; no upstream patch exists.",
            "Verify distribution backports in the package changelog rather than relying on the banner.",
            "If immediate upgrade is impossible, reduce worker reuse/exposure as a temporary mitigation and treat the host as still affected.",
        ],
        safe_validation=(
            "Confirm the installed PHP version/SAPI and the vendor changelog. In an owned lab, exercise "
            "request sequences under observation; do not use destructive probes on production. "
            "A version banner alone is not evidence of exploitability."
        ),
        attack_path_theoretical=(
            "Documented path: global state temporarily points into request memory; cleanup/reset is incomplete "
            "and a persistent worker subsequently reads or branches on freed state. Multiple strategies can "
            "lead to RCE. This scanner does not execute or verify that chain."
        ),
        attack_path_inferred=(
            "An affected version on a persistent-worker SAPI raises the relevance of this CVE. "
            "Observed worker instability after a bounded probe is consistent with the precondition but does "
            "not demonstrate stale-state exploitation."
        ),
        chain_note="Persistent-worker instability is not proof of stale-state RCE.",
        policy="php_stale_state",
        exploit_requirements=[
            {"key": "php_affected_version", "description": "An affected PHP build must be installed on the origin"},
            {"key": "persistent_worker", "description": "A persistent worker SAPI must reuse process state between requests"},
            {"key": "stale_state_sequence", "description": "A request sequence must leave global state pointing into freed request memory"},
            {"key": "heap_shaping", "description": "Additional shaping must make the stale state reachable and controllable"},
        ],
    ),
    "CVE-2026-64638": VulnerabilityInfo(
        vuln_id="CVE-2026-64638",
        name="WordPress pre-auth reflected XSS on wp-login.php (XSS2Shell stage 1)",
        affected_component="WordPress core login screen (wp-login.php)",
        affected_versions=(
            "All WordPress versions before 7.0.3; the fix was backported through the 4.7 branch "
            "as backports became available."
        ),
        patched_version="WordPress 7.0.3 or later (or a branch with the vendor backport)",
        severity="High (CVSS 4.0 8.9; RCE requires additional conditions and user interaction)",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2026-64638",
            "https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-52p2-r8wf-jcrf",
            "https://wordpress.org/news/2026/08/wordpress-7-0-3-release/",
            "https://pwn.ai/blog/xss2shell",
            "https://thehackernews.com/2026/08/new-wordpress-pre-auth-xss-could-lead.html",
        ],
        preconditions=[
            "Unauthenticated access to wp-login.php",
            "A browser that re-parses the parser-differential payload into a live element (the safe scanner does not execute JavaScript)",
            "For the documented RCE escalation: a logged-in administrator must be socially engineered into visiting/triggering the attack",
            "The RCE stages additionally depend on application-password/OAuth and plugin-upload behavior that this scanner does not test",
        ],
        impact=(
            "Reflected cross-site scripting in the WordPress login origin. The documented XSS2Shell "
            "chain can escalate to RCE against an administrator, but that requires conditions this scanner "
            "does not verify. Detecting the reflection is not proof of RCE."
        ),
        remediation=[
            "Update WordPress core to 7.0.3 or later, or install the vendor backport for the maintained branch (through 4.7).",
            "Verify the update on the WordPress Updates screen and confirm the wp-includes/version.php $wp_version value.",
            "Do not rely on hiding the generator meta tag as a fix.",
            "Consider CSP and login-page hardening as defense in depth; they do not replace the update.",
            "Invalidate sessions/harden administrator accounts if exploitation is suspected.",
        ],
        safe_validation=(
            "After patching, submit the benign control and parser-differential payload used by this scanner "
            "and confirm the live-element marker is no longer reflected. Do not run the OAuth/plugin-upload "
            "chain on production."
        ),
        attack_path_theoretical=(
            "Documented chain: reflected parser-differential payload on wp-login.php -> live DOM injection -> "
            "automatic same-origin request -> administrator application-password abuse -> REST page creation -> "
            "plugin upload -> web shell. The chain requires a logged-in administrator and social engineering."
        ),
        attack_path_inferred=(
            "If the unescaped parser-differential marker is reproduced while a benign control is not, the XSS "
            "stage is inferred to be present. Later RCE stages remain untested and unverified."
        ),
        chain_note=(
            "The scanner reports the XSS stage at most. It never establishes a shell, runs remote commands, "
            "uploads a plugin, or claims a complete RCE chain."
        ),
        policy="wordpress_xss",
        exploit_requirements=[
            {"key": "wordpress_affected_version", "description": "WordPress core must be below its branch fixed release"},
            {"key": "wp_login_reachable", "description": "wp-login.php must be reachable without authentication"},
            {"key": "browser_execution", "description": "A browser must re-parse the reflected payload into a live element"},
            {"key": "admin_interaction", "description": "A logged-in administrator must be induced to trigger the chain"},
        ],
    ),
}


def get_vulnerability(vuln_id: str) -> VulnerabilityInfo:
    if vuln_id not in VULNERABILITIES:
        raise KeyError(f"unknown vulnerability: {vuln_id}")
    return VULNERABILITIES[vuln_id]


def parse_version(version: Optional[str]) -> Optional[Tuple[int, int, Optional[int]]]:
    if not version:
        return None
    match = re.match(r"^\s*(\d+)\.(\d+)(?:\.(\d+))?", str(version))
    if not match:
        return None
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)) if match.group(3) is not None else None,
    )


def classify_php_version(
    version: Optional[str],
    distro_marker: Optional[str] = None,
    vuln_id: Optional[str] = None,
) -> Dict[str, Any]:
    parsed = parse_version(version)
    affected_start = PHP_AFFECTED_START.get(vuln_id) if vuln_id else None
    if parsed is None:
        return {
            "version": version,
            "status": "UNKNOWN",
            "affected": None,
            "fixed": None,
            "affected_start": affected_start,
            "basis": "version",
            "detail": "PHP version not disclosed or unparseable",
            "backport_risk": False,
        }
    major, minor, patch = parsed
    if patch is None:
        return {
            "version": version,
            "status": "UNKNOWN",
            "affected": None,
            "fixed": None,
            "affected_start": affected_start,
            "basis": "version",
            "detail": "only the PHP branch was disclosed; patch level unknown",
            "backport_risk": bool(distro_marker),
        }
    current = (major, minor, patch)
    branch = (major, minor)
    if affected_start is not None and current < affected_start:
        return {
            "version": version,
            "status": "NOT_AFFECTED",
            "affected": False,
            "fixed": None,
            "affected_start": affected_start,
            "basis": "version",
            "detail": (
                f"PHP {version} is below the first version affected by {vuln_id} "
                f"({'.'.join(str(p) for p in affected_start)})"
            ),
            "backport_risk": False,
        }
    if branch < PHP_EOL_CEILING:
        return {
            "version": version,
            "status": "EOL",
            "affected": True,
            "fixed": None,
            "affected_start": affected_start,
            "basis": "version",
            "detail": (
                f"PHP {version} is an end-of-life branch; no upstream fix exists. "
                "A distro backport may still apply and must be verified."
            ),
            "backport_risk": bool(distro_marker),
        }
    if branch in PHP_FIXED:
        fixed = PHP_FIXED[branch]
        if current < fixed:
            return {
                "version": version,
                "status": "VULNERABLE",
                "affected": True,
                "fixed": ".".join(str(p) for p in fixed),
                "affected_start": affected_start,
                "basis": "version",
                "detail": f"PHP {version} is below the fixed release {'.'.join(str(p) for p in fixed)}",
                "backport_risk": bool(distro_marker),
            }
        return {
            "version": version,
            "status": "PATCHED",
            "affected": False,
            "fixed": ".".join(str(p) for p in fixed),
            "affected_start": affected_start,
            "basis": "version",
            "detail": (
                f"PHP {version} is at or above the fixed release {'.'.join(str(p) for p in fixed)}; "
                "this is a version-based classification and the installed patch was not verified."
            ),
            "backport_risk": False,
        }
    return {
        "version": version,
        "status": "UNKNOWN",
        "affected": None,
        "fixed": None,
        "affected_start": affected_start,
        "basis": "version",
        "detail": (
            f"PHP branch {major}.{minor} is outside the advisory range; check the vendor changelog"
        ),
        "backport_risk": bool(distro_marker),
    }


def classify_wordpress_version(version: Optional[str]) -> Dict[str, Any]:
    parsed = parse_version(version)
    if parsed is None:
        return {
            "version": version,
            "status": "UNKNOWN",
            "affected": None,
            "backport_possible": False,
            "fixed": None,
            "basis": "version",
            "detail": "WordPress version not disclosed or unparseable",
        }
    major, minor, patch = parsed
    if patch is None:
        return {
            "version": version,
            "status": "UNKNOWN",
            "affected": None,
            "backport_possible": False,
            "fixed": None,
            "basis": "version",
            "detail": "only the WordPress branch was disclosed; patch level unknown",
        }
    current = (major, minor, patch)
    if current >= WORDPRESS_FIXED:
        return {
            "version": version,
            "status": "PATCHED",
            "affected": False,
            "backport_possible": False,
            "fixed": "7.0.3",
            "basis": "version",
            "detail": (
                f"WordPress {version} is at or above 7.0.3; this is a version-based "
                "classification and the installed patch was not verified."
            ),
        }
    branch = (major, minor)
    branch_fixed = WORDPRESS_FIXED_BRANCHES.get(branch)
    if branch_fixed is not None:
        rendered = ".".join(str(p) for p in branch_fixed)
        if current < branch_fixed:
            return {
                "version": version,
                "status": "VULNERABLE",
                "affected": True,
                "backport_possible": True,
                "fixed": rendered,
                "basis": "version",
                "detail": (
                    f"WordPress {version} is below the vendor backport {rendered} for its "
                    "branch; the installed patch was not verified."
                ),
            }
        return {
            "version": version,
            "status": "PATCHED",
            "affected": False,
            "backport_possible": False,
            "fixed": rendered,
            "basis": "version",
            "detail": (
                f"WordPress {version} is at or above the vendor backport {rendered} for its "
                "branch; this is a version-based classification and the installed patch was "
                "not verified."
            ),
        }
    if branch < WORDPRESS_MIN_BACKPORT_BRANCH:
        return {
            "version": version,
            "status": "VULNERABLE",
            "affected": True,
            "backport_possible": False,
            "fixed": None,
            "basis": "version",
            "detail": (
                f"WordPress {version} predates the 4.7 branch and has no vendor backport; "
                "upgrade to 7.0.3 or later."
            ),
        }
    return {
        "version": version,
        "status": "UNKNOWN",
        "affected": None,
        "backport_possible": False,
        "fixed": None,
        "basis": "version",
        "detail": (
            f"WordPress branch {major}.{minor} is outside the verified backport table; "
            "check the vendor release notes"
        ),
    }
