import json

from php2sfscan.evidence import EvidenceValidationEngine
from php2sfscan.findings import build_finding
from php2sfscan.models import Evidence, Finding, ScanReport
from php2sfscan.reporting import json_report, terminal_report, terminal_safe


def test_json_report_integrity():
    report = ScanReport(target="https://example.com/")
    report.findings.append(
        Finding(
            vuln_id="CVE-2026-109618",
            name="test",
            affected_component="PHP",
            target="https://example.com/",
            verdict="NOT_DETECTED",
        )
    )
    data = json.loads(json_report(report))
    assert data["tool"] == "php2SFScan"
    assert data["schema_version"] == "2.0"
    assert data["target"] == "https://example.com/"
    assert data["findings"][0]["vuln_id"] == "CVE-2026-109618"
    assert "verdict_definitions" in data
    assert "redaction_policy" in data


def test_terminal_report_contains_required_sections():
    report = ScanReport(target="https://example.com/")
    report.infrastructure = {
        "cdn": {"state": "NOT_DETECTED", "confidence": "LOW"},
        "waf": {"state": "NOT_DETECTED"},
        "reverse_proxy": {"detected": False},
        "origin_attribution": {"confidence": "MEDIUM", "rationale": "no CDN"},
        "tls": None,
        "http": {"error": None},
    }
    text = terminal_report(report)
    assert "php2SFScan" in text
    assert "Infrastructure:" in text
    assert "Technology:" in text
    assert "Vulnerability findings:" in text
    assert "Limitations:" in text
    assert "Verdict note:" in text
    assert "NOT_DETECTED is not proof of safety" in text


def test_terminal_report_handles_empty_infrastructure():
    report = ScanReport(target="https://example.com/")
    text = terminal_report(report)
    assert "CDN: UNKNOWN" in text
    assert "No vulnerability findings" in text


def test_finding_headers_are_redacted():
    ev = Evidence(
        vuln_id="CVE-2026-109618",
        target="https://example.com/",
        detection_method="unit",
        response_headers={
            "Authorization": "Bearer secret",
            "Cookie": "session=1",
            "Server": "nginx",
        },
    )
    decision = EvidenceValidationEngine().validate(ev)
    finding = build_finding(ev, decision)
    assert finding.response_headers["Authorization"] == "<redacted>"
    assert finding.response_headers["Cookie"] == "<redacted>"
    assert finding.response_headers["Server"] == "nginx"
    text = terminal_report(ScanReport(target="https://example.com/", findings=[finding]))
    assert "secret" not in text


def test_terminal_safe_strips_ansi_and_control_characters():
    assert terminal_safe("\x1b[31mred\x1b[0m") == "red"
    assert "\x00" not in terminal_safe("a\x00b")
    assert "\\x00" in terminal_safe("a\x00b")


def test_synthetic_report_is_labelled():
    report = ScanReport(target="https://example.com/", synthetic=True)
    text = terminal_report(report)
    assert "SYNTHETIC LAB FIXTURE" in text


def test_json_serializes_validation_checks():
    ev = Evidence(
        vuln_id="CVE-2026-64638",
        target="https://example.com/",
        behavioral=True,
        control_ok=True,
        version_state="VULNERABLE",
        extra={
            "reflection": {
                "live_element_marker": True,
                "control_reflected": False,
                "content_type_html": True,
                "successes": 2,
                "attempts": 2,
                "payload_escaped": False,
            }
        },
    )
    decision = EvidenceValidationEngine().validate(ev)
    finding = build_finding(ev, decision)
    report = ScanReport(target="https://example.com/", findings=[finding])
    data = json.loads(json_report(report))
    assert data["findings"][0]["validation"]["checks"]
    assert data["findings"][0]["exploit_chain_verified"] is False
    assert data["findings"][0]["verdict"] == "CONFIRMED_VULNERABLE"
