import pytest

pytestmark = pytest.mark.usefixtures("localhost_uses_ipv4_fixture")

import json
import re

import pytest

import php2sfscan.cli as cli
from tests.fixture_server import FixtureServer
from tests.tls_fixture import TlsFixtureServer

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def plain(value):
    return ANSI.sub("", value)


def base(server, *extra):
    return [
        server.url,
        "--allow-private",
        "--authorized",
        "--rate",
        "100",
        "--timeout",
        "2",
        "--json",
        *extra,
    ]


def payload(capsys):
    return json.loads(capsys.readouterr().out)


def stage(data, name):
    return next(item for item in data["tests"] if item["name"] == name)


def test_no_follow_redirects_inspects_only_first_response(capsys):
    with FixtureServer("technology_redirect") as server:
        code = cli.main([*base(server), "--no-follow-redirects"])
    assert code == 0
    data = payload(capsys)
    http_stage = stage(data, "http_discovery")
    assert http_stage["status"] == "completed"
    assert "HTTP 302" in http_stage["detail"]
    assert data["infrastructure"]["http"]["redirects"] == []
    assert data["fingerprint"]["wordpress"]["detected"] is False
    assert stage(data, "wordpress_detection")["status"] == "skipped"


def test_follow_redirects_reaches_technology_on_target(capsys):
    with FixtureServer("technology_redirect") as server:
        code = cli.main(base(server))
    assert code == 1
    data = payload(capsys)
    assert data["fingerprint"]["wordpress"]["detected"] is True
    assert stage(data, "wordpress_detection")["status"] == "completed"


def test_insecure_flag_changes_tls_execution(capsys):
    with TlsFixtureServer("untrusted") as server:
        strict = cli.main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "2",
                "--json",
            ]
        )
        strict_data = payload(capsys)
        relaxed = cli.main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "2",
                "--json",
                "--insecure",
            ]
        )
        relaxed_data = payload(capsys)
    assert strict == 0
    assert stage(strict_data, "http_discovery")["status"] == "failed"
    assert "certificate verify failed" in stage(strict_data, "http_discovery")["detail"].lower()
    strict_tls = stage(strict_data, "tls_metadata")
    assert strict_tls["status"] == "failed"
    assert "certificate" in strict_tls["detail"].lower()
    assert strict_data["request_stats"]["tls_attempts"] == 1
    assert strict_data["request_stats"]["tls_failures"] == 1
    assert "certificate" in strict_data["infrastructure"]["tls"]["error"].lower()
    assert strict_data["infrastructure"]["tls"]["metadata_complete"] is False
    assert relaxed == 0
    assert stage(relaxed_data, "http_discovery")["status"] == "completed"
    assert stage(relaxed_data, "tls_metadata")["status"] == "completed"
    assert relaxed_data["infrastructure"]["tls"]["metadata_complete"] is False


def test_force_php_changes_detector_stage(capsys):
    with FixtureServer("clean") as server:
        code = cli.main([*base(server), "--force-php"])
    assert code == 0
    data = payload(capsys)
    php_stage = stage(data, "php_detection")
    assert php_stage["status"] == "completed"
    assert "detected=False" in php_stage["detail"]
    assert all(
        item["verdict"] != "NOT_DETECTED"
        for item in data["findings"]
        if item["vuln_id"].startswith("CVE-2026-1096")
    )


def test_force_wp_changes_detector_stage_and_counts_requests(capsys):
    with FixtureServer("clean") as server:
        code = cli.main([*base(server), "--force-wp"])
    assert code == 0
    data = payload(capsys)
    wp_stage = stage(data, "wordpress_detection")
    assert wp_stage["status"] == "completed"
    assert wp_stage["requests"] == 3
    assert data["request_stats"]["attempts"] == 4


def test_probe_size_option_controls_probe_and_counter(capsys):
    with FixtureServer("php_vulnerable") as server:
        code = cli.main(
            [
                *base(server),
                "--active-probes",
                "--yes",
                "--probe-size-mib",
                "1",
            ]
        )
    assert code == 1
    data = payload(capsys)
    active = stage(data, "bounded_active_probe")
    assert active["status"] == "completed"
    assert active["requests"] == 2
    assert "1 MiB" in active["detail"]
    assert data["request_stats"]["attempts"] == 3
    assert data["request_stats"]["bytes_sent"] >= 1_000_000


@pytest.mark.parametrize("value", ["0", "9", "-1"])
def test_probe_size_bounds_are_enforced(value, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(
            [
                "http://127.0.0.1:1/",
                "--allow-private",
                "--probe-size-mib",
                value,
            ]
        )
    assert exc.value.code == 2
    assert "probe-size-mib" in capsys.readouterr().err


@pytest.mark.parametrize(
    "option,value,fragment",
    [
        ("--timeout", "nan", "timeout"),
        ("--timeout", "inf", "timeout"),
        ("--timeout", "-1", "timeout"),
        ("--connect-timeout", "0", "connect-timeout"),
        ("--rate", "0", "rate"),
        ("--max-requests", "0", "max-requests"),
        ("--max-requests", "10001", "max-requests"),
        ("--retries", "-1", "retries"),
        ("--retries", "4", "retries"),
        ("--threads", "0", "threads"),
        ("--threads", "17", "threads"),
    ],
)
def test_invalid_numeric_controls_are_rejected(option, value, fragment, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["http://127.0.0.1:1/", "--allow-private", option, value])
    assert exc.value.code == 2
    assert fragment in capsys.readouterr().err


def test_url_option_adds_a_second_target(capsys):
    with FixtureServer("clean") as first, FixtureServer("clean") as second:
        code = cli.main(
            [
                first.url,
                "-u",
                second.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "2",
                "--json",
            ]
        )
    assert code == 0
    data = payload(capsys)
    assert data["report_count"] == 2
    assert {item["target"] for item in data["reports"]} == {first.url, second.url}


def test_origin_ip_option_executes_explicit_origin_request(capsys):
    with FixtureServer("clean") as server:
        code = cli.main([*base(server), "--origin-ip", "127.0.0.1"])
    assert code == 0
    data = payload(capsys)
    origin = stage(data, "origin_attribution")
    assert origin["status"] == "completed"
    assert origin["requests"] == 1
    assert data["request_stats"]["attempts"] == 2
    assert data["infrastructure"]["explicit_origin"] is not None


def test_origin_ip_requires_authorization(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["http://127.0.0.1:1/", "--allow-private", "--origin-ip", "127.0.0.1"])
    assert exc.value.code == 2
    assert "--origin-ip requires --authorized" in capsys.readouterr().err


def test_safe_validation_without_eligible_findings_is_unavailable(capsys):
    with FixtureServer("clean") as server:
        code = cli.main([*base(server), "--safe-validation"])
    assert code == 0
    data = payload(capsys)
    assert data["safe_validation"]["status"] == "unavailable"
    assert data["safe_validation"]["requests"] == 0
    assert data["safe_validation"]["results"] == []


def test_verbose_flag_exposes_stage_and_validation_details(monkeypatch, capsys):
    monkeypatch.setenv("FORCE_COLOR", "0")
    with FixtureServer("wordpress_vulnerable") as server:
        code = cli.main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "2",
                "--verbose",
            ]
        )
    assert code == 1
    out = capsys.readouterr().out
    assert "Tests:" in out
    assert "Validation checks:" in out
    assert "wordpress_detection: completed" in out


def test_no_color_flag_suppresses_forced_ansi(monkeypatch, capsys):
    monkeypatch.setenv("FORCE_COLOR", "1")
    with FixtureServer("clean") as server:
        cli.main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "2",
                "--no-color",
            ]
        )
        plain = capsys.readouterr().out
        cli.main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "2",
            ]
        )
        colored = capsys.readouterr().out
    assert "\x1b[" not in plain
    assert "\x1b[" in colored


def test_menu_flag_starts_interactive_menu(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "6")
    code = cli.main(["--menu"])
    assert code == 0
    out = plain(capsys.readouterr().out)
    assert "php2SFScan" in out
    assert "[1] Scan a domain" in out
    assert "[6] Exit" in out
    assert out.rstrip().endswith("Good bye hunter")


def test_active_probe_confirmation_with_yes_is_non_interactive(capsys):
    with FixtureServer("php_vulnerable") as server:
        code = cli.main(
            [
                *base(server),
                "--active-probes",
                "--yes",
            ]
        )
    assert code == 1
    data = payload(capsys)
    assert stage(data, "bounded_active_probe")["status"] == "completed"


def test_url_long_option_adds_a_second_target(capsys):
    with FixtureServer("clean") as first, FixtureServer("clean") as second:
        code = cli.main(
            [
                first.url,
                "--url",
                second.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "2",
                "--json",
            ]
        )
    assert code == 0
    data = payload(capsys)
    assert data["report_count"] == 2


def test_list_long_option_reads_target_file(tmp_path, capsys):
    with FixtureServer("clean") as first, FixtureServer("clean") as second:
        target_file = tmp_path / "targets.txt"
        target_file.write_text(
            f"# fixtures\n{first.url}\n{second.url}\n", encoding="utf-8"
        )
        code = cli.main(
            [
                "--list",
                str(target_file),
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "2",
                "--json",
            ]
        )
    assert code == 0
    data = payload(capsys)
    assert data["report_count"] == 2


def test_output_long_option_writes_requested_file(tmp_path, capsys):
    destination = tmp_path / "scan.json"
    with FixtureServer("clean") as server:
        code = cli.main([*base(server)[:-1], "--output", str(destination)])
    assert code == 0
    data = json.loads(destination.read_text(encoding="utf-8"))
    assert data["target"] == server.url
    assert "JSON report written" in capsys.readouterr().out


def test_wordpress_alias_runs_wordpress_detector(capsys):
    with FixtureServer("clean") as server:
        code = cli.main([*base(server), "--wordpress"])
    assert code == 0
    data = payload(capsys)
    wp_stage = stage(data, "wordpress_detection")
    assert wp_stage["status"] == "completed"
    assert wp_stage["requests"] == 3


def test_probe_alias_executes_the_bounded_probe(capsys):
    with FixtureServer("php_vulnerable") as server:
        code = cli.main([*base(server), "--probe", "--yes"])
    assert code == 1
    data = payload(capsys)
    active = stage(data, "bounded_active_probe")
    assert active["status"] == "completed"
    assert active["requests"] == 2


def test_follow_redirects_explicit_flag_follows_chain(capsys):
    with FixtureServer("redirect_same_host") as server:
        code = cli.main([*base(server), "--follow-redirects"])
    assert code == 0
    data = payload(capsys)
    assert stage(data, "http_discovery")["requests"] == 2
    assert data["infrastructure"]["http"]["final_url"].endswith("/wordpress-home")


def test_retries_option_changes_network_attempt_count():
    probe = __import__("socket").socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    target = f"http://127.0.0.1:{port}/"
    base_options = {
        "timeout": 1,
        "connect_timeout": 1,
        "rate": 100,
        "max_requests": 10,
        "allow_private": True,
        "authorized": True,
    }
    from php2sfscan.orchestrator import Orchestrator

    no_retries = Orchestrator({**base_options, "retries": 0}).run(target)
    with_retries = Orchestrator({**base_options, "retries": 2}).run(target)
    assert no_retries.request_stats["attempts"] == 1
    assert with_retries.request_stats["attempts"] == 3
