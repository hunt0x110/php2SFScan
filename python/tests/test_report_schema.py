import json
import socket

import pytest

import php2sfscan.cli as cli
from php2sfscan.models import VERDICTS, Finding, ScanReport, summarize_report
from php2sfscan.orchestrator import Orchestrator
from php2sfscan.reporting import json_report, terminal_report
from tests.fixture_server import FixtureServer


def options(**overrides):
    base = {
        "timeout": 2,
        "connect_timeout": 1,
        "rate": 100,
        "max_requests": 30,
        "retries": 0,
        "allow_private": True,
        "authorized": True,
    }
    base.update(overrides)
    return base


def scan(scenario, **overrides):
    with FixtureServer(scenario) as server:
        return Orchestrator(options(**overrides)).run(server.url)


def finding(target, verdict, vuln_id="CVE-2026-109618"):
    return Finding(
        vuln_id=vuln_id,
        name="test finding",
        affected_component="PHP",
        target=target,
        verdict=verdict,
    )


def assert_schema(payload):
    required = {
        "tool",
        "schema_version",
        "tool_version",
        "target",
        "mode",
        "target_kind",
        "scope",
        "tests",
        "findings",
        "request_stats",
        "summary",
        "verdict_definitions",
    }
    assert required.issubset(payload)
    assert payload["schema_version"] == "2.0"
    assert payload["tool"] == "php2SFScan"
    assert isinstance(payload["findings"], list)
    assert isinstance(payload["tests"], list)
    summary = payload["summary"]
    count = sum(summary["finding_counts"].values())
    assert count == summary["findings_total"]
    assert summary["findings_total"] == len(payload["findings"])
    assert summary["tests_total"] == len(payload["tests"])
    assert sum(summary["test_status_counts"].values()) == len(payload["tests"])
    for item in payload["findings"]:
        assert item["verdict"] in VERDICTS
    for item in payload["tests"]:
        assert item["status"]


def test_summary_is_recomputed_from_final_findings():
    report = ScanReport(target="https://example.test/")
    report.findings.extend(
        [
            finding(report.target, "POTENTIALLY_VULNERABLE"),
            finding(report.target, "INCONCLUSIVE", "CVE-2026-64638"),
            finding(report.target, "NOT_APPLICABLE", "CVE-2026-109619"),
        ]
    )
    report.summary = {"findings_total": 999, "finding_counts": {}, "tests_total": 999}
    payload = report.to_dict()
    assert payload["summary"]["findings_total"] == 3
    assert payload["summary"]["finding_counts"]["POTENTIALLY_VULNERABLE"] == 1
    assert payload["summary"]["finding_counts"]["INCONCLUSIVE"] == 1
    assert payload["summary"]["finding_counts"]["NOT_APPLICABLE"] == 1
    assert payload["summary"]["has_vulnerable_findings"] is True
    assert_schema(json.loads(json_report(report)))


def test_empty_finding_list_has_zeroed_summary():
    report = ScanReport(target="https://example.test/")
    payload = json.loads(json_report(report))
    assert payload["findings"] == []
    assert payload["summary"]["findings_total"] == 0
    assert set(payload["summary"]["finding_counts"]) == set(VERDICTS)
    assert all(value == 0 for value in payload["summary"]["finding_counts"].values())
    assert payload["summary"]["has_vulnerable_findings"] is False
    assert_schema(payload)


def test_clean_scan_report_uses_final_not_applicable_counts():
    report = scan("clean")
    payload = json.loads(json_report(report))
    assert payload["summary"]["finding_counts"]["NOT_APPLICABLE"] == 3
    assert payload["summary"]["finding_counts"]["NOT_DETECTED"] == 0
    php_stage = next(item for item in payload["tests"] if item["name"] == "php_detection")
    assert php_stage["status"] == "skipped"
    assert_schema(payload)


def test_one_potential_finding_report_is_consistent():
    report = scan("php_vulnerable")
    payload = json.loads(json_report(report))
    assert payload["summary"]["finding_counts"]["POTENTIALLY_VULNERABLE"] == 2
    assert payload["summary"]["finding_counts"]["NOT_APPLICABLE"] == 1
    assert payload["summary"]["has_vulnerable_findings"] is True
    assert_schema(payload)


def test_multiple_verdicts_are_counted_independently():
    report = scan("wordpress_vulnerable")
    payload = json.loads(json_report(report))
    counts = payload["summary"]["finding_counts"]
    assert counts["CONFIRMED_VULNERABLE"] == 1
    assert counts["NOT_DETECTED"] == 2
    assert payload["findings"]
    assert_schema(payload)


def test_inconclusive_result_is_preserved_in_report():
    report = scan("ambiguous_php")
    payload = json.loads(json_report(report))
    assert payload["summary"]["finding_counts"]["INCONCLUSIVE"] == 2
    assert payload["summary"]["finding_counts"]["NOT_APPLICABLE"] == 1
    php_finding = next(
        item for item in payload["findings"] if item["vuln_id"] == "CVE-2026-109618"
    )
    assert any(
        "inconclusive" in limitation.lower()
        for limitation in php_finding["limitations"]
    )
    assert any(
        "technology_assessment=POSSIBLE" in item for item in php_finding["evidence"]
    )
    assert_schema(payload)


def test_failed_stage_report_is_truthful():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    report = Orchestrator(options()).run(f"http://127.0.0.1:{port}/")
    payload = json.loads(json_report(report))
    http_stage = next(item for item in payload["tests"] if item["name"] == "http_discovery")
    assert http_stage["status"] == "failed"
    assert payload["request_stats"]["failures"] == 1
    assert payload["summary"]["test_status_counts"]["failed"] == 1
    assert payload["summary"]["finding_counts"]["INCONCLUSIVE"] == 3
    assert_schema(payload)


def test_partial_scan_records_blocked_stage_and_budget():
    report = scan("wordpress_vulnerable", max_requests=1)
    payload = json.loads(json_report(report))
    wp_stage = next(
        item for item in payload["tests"] if item["name"] == "wordpress_detection"
    )
    assert wp_stage["status"] == "blocked"
    assert payload["request_stats"]["budget_exceeded"] is True
    assert payload["summary"]["finding_counts"]["INCONCLUSIVE"] >= 1
    assert_schema(payload)


def test_terminal_report_and_json_agree_on_summary_counts():
    report = scan("php_vulnerable")
    payload = json.loads(json_report(report))
    text = terminal_report(report)
    for verdict in VERDICTS:
        expected = payload["summary"]["finding_counts"][verdict]
        assert f"  {verdict}: {expected}" in text
    stats = payload["request_stats"]
    assert f"attempted={stats['attempts']}" in text
    assert f"tls_attempted={stats['tls_attempts']}" in text


def test_report_write_failure_returns_two_and_leaves_no_temp_file(tmp_path, capsys):
    target_directory = tmp_path / "not-a-file"
    target_directory.mkdir()
    with FixtureServer("clean") as server:
        code = cli.main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "2",
                "--quiet",
                "-o",
                str(target_directory),
            ]
        )
    assert code == 2
    assert "Cannot write JSON report" in capsys.readouterr().err
    assert list(tmp_path.glob(".php2sfscan-*")) == []
    assert target_directory.is_dir()


def test_terminal_report_distinguishes_technology_assessments():
    insufficient = scan("error_page")
    text = terminal_report(insufficient)
    assert "PHP: insufficient evidence" in text
    assert "WordPress: insufficient evidence" in text
    possible = scan("ambiguous_php")
    text = terminal_report(possible)
    assert "PHP: possible" in text


def test_report_write_does_not_touch_unrelated_files(tmp_path, capsys):
    reports = tmp_path / "reports"
    reports.mkdir()
    unrelated = reports / "php2SFScan-existing.json"
    unrelated.write_text('{"keep": true}\n', encoding="utf-8")
    destination = reports / "php2SFScan-new.json"
    with FixtureServer("clean") as server:
        code = cli.main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "2",
                "--quiet",
                "--report-path",
                str(destination),
            ]
        )
    assert code == 0
    assert unrelated.read_text(encoding="utf-8") == '{"keep": true}\n'
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["target"] == server.url
    assert list(reports.glob(".php2sfscan-*")) == []
