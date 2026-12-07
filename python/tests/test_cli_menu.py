import pytest

pytestmark = pytest.mark.usefixtures("localhost_uses_ipv4_fixture")

import io
import re

import php2sfscan.cli as cli

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def plain(value):
    return ANSI.sub("", value)


class TtyBuffer(io.StringIO):
    def isatty(self):
        return True


def test_interactive_menu_shows_config_and_exits(monkeypatch):
    stdin = TtyBuffer()
    stdout = TtyBuffer()
    answers = iter(["5", "6"])
    monkeypatch.setattr(cli.sys, "stdin", stdin)
    monkeypatch.setattr(cli.sys, "stdout", stdout)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    code = cli.main([])
    text = stdout.getvalue()
    assert code == 0
    assert "php2SFScan" in text
    assert "Unified Vulnerability Scanner" in text
    assert "Created by Rez Hunting" in text
    assert "Scan configuration" in text
    assert "[1]" in text and "[6]" in text
    assert text.rstrip().endswith("Good bye hunter")


def test_non_tty_without_target_returns_two(monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO())
    code = cli.main([])
    assert code == 2
    assert "usage:" in capsys.readouterr().out


import json

import pytest

from tests.fixture_server import FixtureServer


def menu_options(**overrides):
    base = {
        "allow_private": True,
        "rate": 100,
        "timeout": 2,
        "connect_timeout": 1,
        "max_requests": 40,
        "retries": 0,
    }
    base.update(overrides)
    return base


def run_menu(monkeypatch, answers, options=None):
    iterator = iter(answers)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(iterator))
    return cli.interactive_menu(menu_options(**(options or {})))


def test_menu_domain_scan_runs_and_writes_unique_report(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    with FixtureServer("clean") as server:
        target = server.url.replace("127.0.0.1", "localhost")
        code = run_menu(monkeypatch, ["1", target, "y", "6"])
    assert code == 0
    out = plain(capsys.readouterr().out)
    assert "Summary" in out
    assert "Targets scanned:      1" in out
    assert out.count("[5] View scan configuration") == 2
    assert out.count("Good bye hunter") == 1
    assert "No additional safe validation procedure is available" in out
    reports = list((tmp_path / "reports").glob("php2SFScan-*.json"))
    assert len(reports) == 1
    payload = json.loads(reports[0].read_text(encoding="utf-8"))
    assert payload["target"] == target
    assert payload["mode"] == "domain"


def test_menu_ip_scan_runs(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    with FixtureServer("php_vulnerable") as server:
        code = run_menu(monkeypatch, ["2", server.url, "y", "y", "6"])
    assert code == 0
    out = capsys.readouterr().out
    assert "Safe validation" in out
    assert "CONSISTENT" in out or "INCONCLUSIVE" in out
    files = list((tmp_path / "reports").glob("php2SFScan-*.json"))
    assert len(files) == 1


def test_menu_both_scan_runs(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    with FixtureServer("clean") as domain_server, FixtureServer("clean") as ip_server:
        domain = f"localhost:{domain_server.httpd.server_address[1]}"
        code = run_menu(monkeypatch, ["3", domain, ip_server.url, "y", "6"])
    assert code == 0
    out = capsys.readouterr().out
    assert "Targets scanned:      2" in out
    assert len(list((tmp_path / "reports").glob("php2SFScan-*.json"))) == 1


def test_menu_cdn_aware_scan_runs(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    with FixtureServer("cdn_cloudflare") as server:
        target = server.url.replace("127.0.0.1", "localhost")
        code = run_menu(monkeypatch, ["4", target, "y", "6"])
    assert code == 0
    out = capsys.readouterr().out
    assert "CDN-aware: yes" in out
    payload = json.loads(
        next((tmp_path / "reports").glob("php2SFScan-*.json")).read_text(
            encoding="utf-8"
        )
    )
    assert payload["cdn_aware"] is True
    assert payload["infrastructure"]["cdn"]["state"] == "DETECTED"


def test_menu_config_view_reports_effective_settings(monkeypatch, capsys):
    code = run_menu(
        monkeypatch,
        ["5", "6"],
        options={"allow_private": False, "follow_redirects": False},
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "Scan configuration" in out
    assert "Private addresses:    refused" in out
    assert "Redirects:            not followed" in out


def test_menu_invalid_and_empty_input_return_to_menu(monkeypatch, capsys):
    code = run_menu(monkeypatch, ["9", "1", "", "6"])
    assert code == 0
    out = capsys.readouterr().out
    assert "Invalid choice" in out
    assert "No target supplied" in out


def test_menu_requires_authorization_confirmation(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    with FixtureServer("clean") as server:
        target = f"localhost:{server.httpd.server_address[1]}"
        code = run_menu(monkeypatch, ["1", target, "n", "6"])
    assert code == 0
    out = capsys.readouterr().out
    assert "Authorization was not confirmed" in out
    assert not (tmp_path / "reports").exists()


def test_menu_domain_action_rejects_ip_literal(monkeypatch, capsys):
    code = run_menu(monkeypatch, ["1", "127.0.0.1:9", "6"])
    assert code == 0
    assert "requires a hostname" in capsys.readouterr().out


def test_menu_ip_action_rejects_hostname(monkeypatch, capsys):
    code = run_menu(monkeypatch, ["2", "example.test", "6"])
    assert code == 0
    assert "requires an IP literal" in capsys.readouterr().out


def test_menu_both_action_requires_domain_then_ip(monkeypatch, capsys):
    code = run_menu(monkeypatch, ["3", "127.0.0.1:9", "127.0.0.1:10", "6"])
    assert code == 0
    assert "first target must be the domain" in capsys.readouterr().out


def test_menu_quit_aliases_exit(monkeypatch, capsys):
    for answer in ("q", "quit", "exit"):
        code = run_menu(monkeypatch, [answer])
        assert code == 0
        assert capsys.readouterr().out.rstrip().endswith("Good bye hunter")


def test_menu_eof_does_not_hang(monkeypatch, capsys):
    def eof(prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)
    code = cli.interactive_menu({"allow_private": True})
    assert code == 0
    assert capsys.readouterr().out.rstrip().endswith("Good bye hunter")
