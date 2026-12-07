import pytest

pytestmark = pytest.mark.usefixtures("localhost_uses_ipv4_fixture")

import json

import pytest

from php2sfscan.cli import main
from tests.fixture_server import FixtureServer


def _basic(server, *extra):
    return [
        server.url,
        "--allow-private",
        "--authorized",
        "--rate",
        "100",
        "--timeout",
        "5",
        "--json",
        *extra,
    ]


def test_scan_ip_command(capsys):
    with FixtureServer("php_vulnerable") as server:
        code = main(["scan-ip", *_basic(server)])
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    assert data["mode"] == "ip"
    assert data["target_kind"] == "ip"
    assert data["findings"]


def test_scan_domain_command(capsys):
    with FixtureServer("wordpress_vulnerable") as server:
        target = server.url.replace("127.0.0.1", "localhost")
        code = main(
            [
                "scan-domain",
                target,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "5",
                "--json",
            ]
        )
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    assert data["mode"] == "domain"
    assert data["target_kind"] == "domain"


def test_scan_domain_rejects_ip_literal(capsys):
    with FixtureServer("clean") as server:
        with pytest.raises(SystemExit) as exc:
            main(["scan-domain", server.url, "--allow-private", "--authorized"])
    assert exc.value.code == 2
    assert "requires hostnames" in capsys.readouterr().err


def test_scan_ip_rejects_hostname(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["scan-ip", "localhost", "--allow-private", "--authorized"])
    assert exc.value.code == 2
    assert "requires IP literals" in capsys.readouterr().err


def test_scan_both_requires_domain_then_ip(capsys):
    with FixtureServer("clean") as domain_server, FixtureServer("clean") as ip_server:
        with pytest.raises(SystemExit) as exc:
            main(
                [
                    "scan-both",
                    ip_server.url,
                    domain_server.url.replace("127.0.0.1", "localhost"),
                    "--allow-private",
                    "--authorized",
                ]
            )
        assert exc.value.code == 2
        assert "first target" in capsys.readouterr().err
        code = main(
            [
                "scan-both",
                domain_server.url.replace("127.0.0.1", "localhost"),
                ip_server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "5",
                "--json",
            ]
        )
        assert code == 0
        data = json.loads(capsys.readouterr().out)
        assert data["report_count"] == 2
        assert [item["target_kind"] for item in data["reports"]] == ["domain", "ip"]
        assert all(item["mode"] == "both" for item in data["reports"])


def test_cdn_aware_domain_scan(capsys):
    with FixtureServer("cdn_cloudflare") as server:
        code = main(
            [
                "scan-domain",
                server.url.replace("127.0.0.1", "localhost"),
                "--cdn-aware",
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "5",
                "--json",
            ]
        )
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["cdn_aware"] is True
    cdn = data["infrastructure"]["cdn"]
    assert cdn["cdn_aware"] is True
    assert cdn["state"] == "DETECTED"
    assert cdn["http_observations"]["headers"]
    assert cdn["dns_observations"]["host"] == "localhost"
    assert data["infrastructure"]["waf"]["state"] in ("NOT_DETECTED", "UNKNOWN")
    assert any("CDN-aware mode" in item for item in data["limitations"])


def test_cdn_aware_rejects_ip(capsys):
    with FixtureServer("clean") as server:
        with pytest.raises(SystemExit) as exc:
            main(
                [
                    "scan-ip",
                    server.url,
                    "--cdn-aware",
                    "--allow-private",
                    "--authorized",
                ]
            )
    assert exc.value.code == 2
    assert "--cdn-aware is only supported" in capsys.readouterr().err


def test_report_flag_writes_default_file(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    with FixtureServer("clean") as server:
        code = main([*_basic(server), "--report"])
    assert code == 0
    data = json.loads((tmp_path / "php2SFScan-report.json").read_text(encoding="utf-8"))
    assert data["tool"] == "php2SFScan"
    assert data["target"].startswith("http://127.0.0.1:")


def test_report_path_writes_custom_file(tmp_path, capsys):
    target = tmp_path / "custom" / "report.json"
    with FixtureServer("clean") as server:
        code = main([*_basic(server), "--report-path", str(target)])
    assert code == 0
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["schema_version"] == "2.0"


def test_command_without_target_returns_two(capsys):
    code = main(["scan-domain"])
    assert code == 2
    assert "usage:" in capsys.readouterr().out


def test_safe_validation_flag_is_json_clean(capsys):
    with FixtureServer("wordpress_vulnerable") as server:
        code = main([*_basic(server), "--safe-validation"])
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    assert data["safe_validation"]["status"] == "completed"
    assert data["safe_validation"]["requests"] >= 4
    assert data["safe_validation"]["results"][0]["outcome"] == "REPRODUCED"


class _Tty:
    def isatty(self):
        return True


def test_interactive_no_safe_validation_prints_exact_farewell(monkeypatch, capsys):
    monkeypatch.setattr("php2sfscan.cli.sys.stdin", _Tty())
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    with FixtureServer("wordpress_vulnerable") as server:
        code = main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "5",
            ]
        )
    assert code == 1
    out = capsys.readouterr().out
    assert out.rstrip().endswith("Good bye hunter")


def test_interactive_yes_safe_validation_runs(monkeypatch, capsys):
    monkeypatch.setattr("php2sfscan.cli.sys.stdin", _Tty())
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    with FixtureServer("wordpress_vulnerable") as server:
        code = main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "5",
            ]
        )
    assert code == 1
    out = capsys.readouterr().out
    assert "Safe validation" in out
    assert "REPRODUCED" in out


def test_interactive_clean_scan_asks_and_can_exit(monkeypatch, capsys):
    monkeypatch.setattr("php2sfscan.cli.sys.stdin", _Tty())
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    with FixtureServer("clean") as server:
        code = main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "5",
            ]
        )
    assert code == 0
    out = capsys.readouterr().out
    assert "Run additional safe validation now?" not in out
    assert "No additional safe validation procedure" in out
    assert out.rstrip().endswith("Good bye hunter")


def test_interactive_clean_scan_yes_reports_no_procedure(monkeypatch, capsys):
    monkeypatch.setattr("php2sfscan.cli.sys.stdin", _Tty())
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    with FixtureServer("clean") as server:
        code = main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "5",
            ]
        )
    assert code == 0
    out = capsys.readouterr().out
    assert "Run additional safe validation now?" not in out
    assert "No additional safe validation procedure" in out
