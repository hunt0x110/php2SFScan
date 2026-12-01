from __future__ import annotations

import json
import os
import pty
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.fixture_server import FixtureServer
from tests.tls_fixture import CA_FILE, TlsFixtureServer

TOOL = str(ROOT / "php2SFScan")
REQUIRED = {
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
VERDICTS = {
    "CONFIRMED_VULNERABLE",
    "LIKELY_VULNERABLE",
    "POTENTIALLY_VULNERABLE",
    "NOT_DETECTED",
    "INCONCLUSIVE",
    "MITIGATED_OR_BLOCKED",
    "NOT_APPLICABLE",
}

failures: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"PASS {name}")
    else:
        print(f"FAIL {name} {detail}")
        failures.append(f"{name}: {detail}")


def validate_schema(data: dict) -> None:
    check("schema keys", REQUIRED.issubset(data), str(REQUIRED - set(data)))
    check("schema version", data.get("schema_version") == "2.0")
    summary = data["summary"]
    check(
        "finding count total",
        summary["findings_total"] == len(data["findings"])
        == sum(summary["finding_counts"].values()),
    )
    check("test count total", summary["tests_total"] == len(data["tests"]))
    check(
        "test status total",
        sum(summary["test_status_counts"].values()) == len(data["tests"]),
    )
    check(
        "verdict validity",
        all(item["verdict"] in VERDICTS for item in data["findings"]),
    )
    stats = data["request_stats"]
    check(
        "request stats keys",
        {
            "attempts",
            "responses",
            "failures",
            "redirects_refused",
            "bytes_sent",
            "bytes_received",
            "tls_attempts",
            "tls_failures",
            "budget_exceeded",
        }.issubset(stats),
    )


def run_cli(url: str, *extra: str, env_extra: dict | None = None) -> tuple[int, dict, str]:
    command = [
        TOOL,
        url,
        "--allow-private",
        "--authorized",
        "--rate",
        "100",
        "--timeout",
        "2",
        "--json",
        *extra,
    ]
    env = dict(os.environ)
    env.pop("SSL_CERT_FILE", None)
    if env_extra:
        env.update(env_extra)
    completed = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    data = json.loads(completed.stdout)
    return completed.returncode, data, completed.stderr


def stage(data: dict, name: str) -> dict:
    return next(item for item in data["tests"] if item["name"] == name)


def scenario_scan() -> None:
    expectations = {
        "clean": ("NOT_APPLICABLE", 0),
        "php_vulnerable": ("POTENTIALLY_VULNERABLE", 1),
        "wordpress_vulnerable": ("CONFIRMED_VULNERABLE", 1),
        "technology_redirect": ("CONFIRMED_VULNERABLE", 1),
        "error_page": ("INCONCLUSIVE", 0),
        "cdn_cloudflare": ("NOT_APPLICABLE", 0),
    }
    for scenario, (expected_verdict, expected_code) in expectations.items():
        with FixtureServer(scenario) as server:
            code, data, stderr = run_cli(server.url)
            validate_schema(data)
            check(f"{scenario} target normalized", data["target"] == server.url)
            check(f"{scenario} exit code", code == expected_code, f"got {code} {stderr}")
            check(
                f"{scenario} expected verdict present",
                any(item["verdict"] == expected_verdict for item in data["findings"]),
                str([(i["vuln_id"], i["verdict"]) for i in data["findings"]]),
            )

    with FixtureServer("php_vulnerable") as server:
        code, data, _ = run_cli(server.url, "--active-probes", "--yes")
        validate_schema(data)
        active = stage(data, "bounded_active_probe")
        check("active probe exit", code == 1, str(code))
        check("active probe completed", active["status"] == "completed", active["detail"])
        check("active probe requests", active["requests"] == 2, str(active["requests"]))
        check("active probe attempts", data["request_stats"]["attempts"] == 3)
        check("active probe bytes", data["request_stats"]["bytes_sent"] >= 1_000_000)
        check(
            "active probe verdict cap",
            all(item["verdict"] != "CONFIRMED_VULNERABLE" for item in data["findings"]),
        )

    with FixtureServer("redirect_same_host") as server:
        code, data, _ = run_cli(server.url)
        validate_schema(data)
        check("redirect follow requests", stage(data, "http_discovery")["requests"] == 2)
        check(
            "redirect final url",
            data["infrastructure"]["http"]["final_url"].endswith("/wordpress-home"),
        )
        code, data, _ = run_cli(server.url, "--no-follow-redirects")
        validate_schema(data)
        check(
            "redirect disabled one request",
            stage(data, "http_discovery")["requests"] == 1,
        )
        check(
            "redirect disabled no follow",
            data["infrastructure"]["http"]["redirects"] == [],
        )

    with FixtureServer("redirect_loop") as server:
        code, data, _ = run_cli(server.url)
        validate_schema(data)
        http = stage(data, "http_discovery")
        check("redirect loop failed", http["status"] == "failed", http["detail"])
        check(
            "redirect loop refused counter",
            data["request_stats"]["redirects_refused"] == 1,
        )

    with FixtureServer("redirect_credentials") as server:
        code, data, _ = run_cli(server.url)
        validate_schema(data)
        check("redirect credentials refused", stage(data, "http_discovery")["status"] == "failed")
        check(
            "redirect credentials redacted",
            "secret" not in json.dumps(data),
        )
        check(
            "redirect credentials no contact",
            data["request_stats"]["attempts"] == 1,
        )

    with FixtureServer("wordpress_vulnerable") as server:
        code, data, _ = run_cli(server.url, "--safe-validation")
        validate_schema(data)
        check("safe validation status", data["safe_validation"]["status"] == "completed")
        check("safe validation requests", data["safe_validation"]["requests"] >= 4)
        check(
            "safe validation scope revalidated",
            data["safe_validation"]["scope_revalidated"] is True,
        )
        check(
            "safe validation reproduced",
            data["safe_validation"]["results"][0]["outcome"] == "REPRODUCED",
        )

    with FixtureServer("clean") as server:
        code, data, _ = run_cli(server.url, "--safe-validation")
        validate_schema(data)
        check(
            "safe validation unavailable",
            data["safe_validation"]["status"] == "unavailable",
        )
        check("safe validation no requests", data["safe_validation"]["requests"] == 0)
        check(
            "safe validation no scope claim",
            data["safe_validation"]["scope_revalidated"] is False,
        )

    with FixtureServer("clean") as server:
        destination = Path(tempfile.mkdtemp(prefix="php2sfscan-e2e-")) / "report.json"
        code, data, _ = run_cli(server.url, "--report-path", str(destination))
        validate_schema(data)
        written = json.loads(destination.read_text(encoding="utf-8"))
        check("report file exists", written["target"] == server.url)


def tls_scan() -> None:
    with TlsFixtureServer("valid") as server:
        code, data, _ = run_cli(
            server.url, env_extra={"SSL_CERT_FILE": str(CA_FILE)}
        )
        validate_schema(data)
        tls = stage(data, "tls_metadata")
        check("tls valid completed", tls["status"] == "completed", tls["detail"])
        check(
            "tls valid metadata",
            data["infrastructure"]["tls"]["metadata_complete"] is True,
        )
        check("tls valid san", "localhost" in data["infrastructure"]["tls"]["san"])
        check("tls valid stats", data["request_stats"]["tls_attempts"] == 1)
        check("tls valid no failures", data["request_stats"]["tls_failures"] == 0)

    for certificate in ("expired", "wrong_host", "untrusted"):
        with TlsFixtureServer(certificate) as server:
            code, data, _ = run_cli(server.url)
            validate_schema(data)
            tls = stage(data, "tls_metadata")
            check(f"tls {certificate} failed", tls["status"] == "failed", tls["detail"])
            check(
                f"tls {certificate} metadata incomplete",
                data["infrastructure"]["tls"]["metadata_complete"] is False,
            )
            check(
                f"tls {certificate} no fabricated subject",
                data["infrastructure"]["tls"]["subject"] == {},
            )
            check(
                f"tls {certificate} failure counted",
                data["request_stats"]["tls_failures"] == 1,
            )
            check(
                f"tls {certificate} http also failed",
                stage(data, "http_discovery")["status"] == "failed",
            )

    with TlsFixtureServer("untrusted") as server:
        code, data, _ = run_cli(server.url, "--insecure")
        validate_schema(data)
        check(
            "tls insecure http completed",
            stage(data, "http_discovery")["status"] == "completed",
        )
        tls = stage(data, "tls_metadata")
        check("tls insecure completed", tls["status"] == "completed", tls["detail"])
        check(
            "tls insecure metadata explicit",
            data["infrastructure"]["tls"]["metadata_complete"] is False,
        )

    with TlsFixtureServer("valid", fail_first_connection=True) as server:
        code, data, _ = run_cli(server.url, "--insecure")
        validate_schema(data)
        check("tls isolated failure", stage(data, "tls_metadata")["status"] == "failed")
        check(
            "tls isolated http continues",
            stage(data, "http_discovery")["status"] == "completed",
        )
        check(
            "tls isolated php continues",
            stage(data, "php_detection")["status"] == "completed",
        )
        check(
            "tls isolated failure count",
            data["request_stats"]["tls_failures"] == 1,
        )


def pty_run(
    argv: list[str],
    lines: list[str],
    cwd: str,
    send_eof: bool = False,
) -> tuple[int, str]:
    master, slave = pty.openpty()
    process = subprocess.Popen(
        argv,
        cwd=cwd,
        stdin=slave,
        stdout=slave,
        stderr=slave,
        close_fds=True,
        env={**os.environ, "TERM": "dumb"},
    )
    os.close(slave)
    script = ("\n".join(lines) + "\n").encode() if not send_eof else b"\x04"
    sent = False
    output = b""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(master, 65536)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
        if not sent and b"Select [1-6]" in output:
            os.write(master, script)
            sent = True
        if process.poll() is not None and not ready:
            break
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    os.close(master)
    return process.returncode, output.decode("utf-8", "replace")


def menu_scan() -> None:
    directory = tempfile.mkdtemp(prefix="php2sfscan-menu-")
    code, output = pty_run([TOOL, "--menu"], ["6"], cwd=directory)
    check("menu exit code", code == 0, str(code))
    check("menu banner", "Unified Vulnerability Scanner" in output)
    check("menu farewell", output.rstrip().endswith("Good bye hunter"))
    check("menu config option", "[5] View scan configuration" in output)

    code, output = pty_run([TOOL, "--menu"], [], cwd=directory, send_eof=True)
    check("menu eof exit code", code == 0, str(code))
    check("menu eof farewell", output.rstrip().endswith("Good bye hunter"))

    menu_fixture = (
        "import sys; "
        f"sys.path.insert(0, {str(ROOT)!r}); "
        "import php2sfscan.cli as c; "
        "raise SystemExit(c.interactive_menu({'allow_private': True, 'rate': 100.0, "
        "'timeout': 2.0, 'connect_timeout': 1.0, 'max_requests': 40, 'retries': 0}))"
    )
    with FixtureServer("clean") as server:
        target = server.url.replace("127.0.0.1", "localhost")
        code, output = pty_run(
            [sys.executable, "-c", menu_fixture],
            ["1", target, "y", "6"],
            cwd=directory,
        )
        check("menu scan exit", code == 0, str(code))
        check("menu scan summary", "Summary" in output)
        check("menu scan target", server.url in output or target in output)
        reports = list(Path(directory, "reports").glob("php2SFScan-*.json"))
        check("menu scan report written", len(reports) == 1, str(reports))
        if reports:
            payload = json.loads(reports[0].read_text(encoding="utf-8"))
            validate_schema(payload)
            check("menu scan report target", payload["target"] == target)


def main() -> int:
    scenario_scan()
    tls_scan()
    menu_scan()
    if failures:
        print(f"\n{len(failures)} E2E FAILURE(S)")
        for item in failures:
            print(f" - {item}")
        return 1
    print("\nALL E2E CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
