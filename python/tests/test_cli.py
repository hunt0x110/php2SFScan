import json

import pytest

from php2sfscan.cli import main
from tests.fixture_server import FixtureServer


def test_help_exits_zero():
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0


def test_version_exits_zero():
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0


def test_missing_target_returns_two(capsys):
    assert main([]) == 2
    captured = capsys.readouterr()
    assert "usage:" in captured.out


def test_active_probe_without_authorization_is_rejected():
    with pytest.raises(SystemExit) as exc:
        main(["https://example.com/", "--active-probes"])
    assert exc.value.code == 2


def test_active_probe_without_yes_is_rejected_non_interactively(capsys):
    with FixtureServer("php_vulnerable") as server:
        code = main(
            [
                server.url,
                "--allow-private",
                "--authorized",
                "--active-probes",
                "--rate",
                "100",
            ]
        )
    assert code == 2
    assert "without --yes" in capsys.readouterr().err


def test_invalid_target_returns_two(capsys):
    code = main(["ftp://example.com/"])
    assert code == 2
    assert "Invalid target" in capsys.readouterr().err


def test_clean_scan_json_exit_zero(capsys):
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
                "--json",
            ]
        )
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["target"].startswith("http://127.0.0.1:")
    assert data["findings"]
    assert all(item["verdict"] == "NOT_APPLICABLE" for item in data["findings"])
    assert data["summary"]["finding_counts"]["NOT_APPLICABLE"] == len(data["findings"])


def test_vulnerable_scan_exits_one(capsys):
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
                "--json",
            ]
        )
    assert code == 1
    data = json.loads(capsys.readouterr().out)
    assert any(
        item["verdict"] == "CONFIRMED_VULNERABLE" for item in data["findings"]
    )


def test_terminal_report_is_printed(capsys):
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
    assert "php2SFScan 2.1.0" in out
    assert "Vulnerability findings:" in out
    assert "Verdict note:" in out


def test_output_file_is_written(tmp_path, capsys):
    target = tmp_path / "report.json"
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
                "--quiet",
                "-o",
                str(target),
            ]
        )
    assert code == 0
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["schema_version"] == "2.0"
    assert capsys.readouterr().out == ""


def test_output_stdout_dash(capsys):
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
                "-o",
                "-",
            ]
        )
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert data["target"].startswith("http://127.0.0.1:")


def test_quiet_suppresses_terminal_report(capsys):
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
                "--quiet",
            ]
        )
    assert code == 0
    assert capsys.readouterr().out == ""


def test_target_list_and_bounded_concurrency(tmp_path, capsys):
    with FixtureServer("clean") as first, FixtureServer("clean") as second:
        list_file = tmp_path / "targets.txt"
        list_file.write_text(
            f"# lab fixtures\n{first.url}\n{second.url}\n", encoding="utf-8"
        )
        code = main(
            [
                "-l",
                str(list_file),
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "5",
                "--threads",
                "2",
                "--json",
            ]
        )
        assert code == 0
        data = json.loads(capsys.readouterr().out)
        assert data["report_count"] == 2
        assert len(data["reports"]) == 2


def test_scope_error_returns_two(tmp_path, capsys):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("10.0.0.0/8\n", encoding="utf-8")
    with FixtureServer("clean") as server:
        code = main(
            [
                server.url,
                "--scope-file",
                str(scope_file),
                "--allow-private",
                "--authorized",
                "--rate",
                "100",
                "--timeout",
                "5",
            ]
        )
    assert code == 2
    assert "Scan error" in capsys.readouterr().err


def test_authorization_warning_is_written_to_stderr(capsys):
    with FixtureServer("clean") as server:
        code = main(
            [
                server.url,
                "--allow-private",
                "--rate",
                "100",
                "--timeout",
                "5",
                "--quiet",
            ]
        )
    assert code == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "no --authorized" in captured.err
