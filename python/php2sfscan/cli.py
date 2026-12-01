from __future__ import annotations

import argparse
import datetime as _dt
import json
import math
import os
import signal
import sys
import tempfile
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from . import __schema_version__, __version__
from .errors import Php2SFScanError, ScanCancelled
from .orchestrator import Orchestrator
from .reporting import terminal_report
from .safe_validation import has_safe_validation, run_safe_validation
from .scope import CancellationToken, RateLimiter, infer_target_kind, normalize_target

VULNERABLE_VERDICTS = (
    "CONFIRMED_VULNERABLE",
    "LIKELY_VULNERABLE",
    "POTENTIALLY_VULNERABLE",
)

COMMANDS = {
    "scan-domain": ("domain", 1),
    "scan-ip": ("ip", 1),
    "scan-both": ("both", 2),
}

DEFAULT_REPORT_NAME = "php2SFScan-report.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="php2SFScan",
        description=(
            "Evidence-driven PHP/WordPress vulnerability scanner with one official "
            "entry point. Default scans are non-destructive. The bounded PHP probe "
            "is opt-in and requires --authorized plus --yes."
        ),
        epilog=(
            "Commands: scan-domain, scan-ip, scan-both. A bare target is accepted for "
            "backwards compatibility. Only test systems you own or are authorized to "
            "assess. NOT_DETECTED is not proof of safety."
        ),
    )
    parser.add_argument("targets", nargs="*", help="authorized target host(s) or URL(s)")
    parser.add_argument("-u", "--url", dest="urls", action="append", default=[],
                        help="additional target URL/host (repeatable)")
    parser.add_argument("-l", "--list", dest="list_file",
                        help="file with one target per line (# comments allowed)")
    parser.add_argument("--cdn-aware", action="store_true",
                        help="record explicit CDN/WAF edge observations for a domain scan")
    parser.add_argument("--menu", action="store_true",
                        help="start the interactive menu")

    safety = parser.add_argument_group("scope and authorization")
    safety.add_argument("--authorized", action="store_true",
                        help="attest that you are authorized to test the targets")
    safety.add_argument("--scope-file",
                        help="authorized scope file (hosts, *.wildcards, IPs, CIDRs)")
    safety.add_argument("--allow-private", action="store_true",
                        help="allow loopback/private addresses (owned lab fixtures only)")
    safety.add_argument("--origin-ip",
                        help="explicit owner-supplied origin IP; requires --authorized")

    active = parser.add_argument_group("active testing (opt-in)")
    active.add_argument("--active-probes", "--probe", dest="active_probes",
                        action="store_true",
                        help="send one bounded multipart probe (requires --authorized and --yes)")
    active.add_argument("--probe-size-mib", type=int, default=1,
                        help="probe body size in MiB, 1-8 (default: 1)")
    active.add_argument("--yes", action="store_true",
                        help="non-interactive confirmation for the bounded active probe")

    network = parser.add_argument_group("network controls")
    network.add_argument("--timeout", type=float, default=10.0,
                         help="per-request read timeout in seconds (default: 10)")
    network.add_argument("--connect-timeout", type=float, default=5.0,
                         help="connection timeout in seconds (default: 5)")
    network.add_argument("--rate", type=float, default=2.0,
                         help="maximum requests per second, shared across targets (default: 2)")
    network.add_argument("--max-requests", type=int, default=60,
                         help="hard request budget per target (default: 60)")
    network.add_argument("--retries", type=int, default=1,
                         help="bounded retries for idempotent requests, 0-3 (default: 1)")
    network.add_argument("--threads", type=int, default=1,
                         help="targets scanned concurrently, 1-16 (default: 1)")
    network.add_argument("--follow-redirects", action=argparse.BooleanOptionalAction,
                         default=True,
                         help="follow bounded same-host/same-port redirects (default: on; "
                              "use --no-follow-redirects to inspect only the first response)")
    network.add_argument("--insecure", action="store_true",
                         help="disable TLS certificate verification (lab use only)")

    detection = parser.add_argument_group("detection")
    detection.add_argument("--force-php", action="store_true",
                           help="run the PHP detector even without a PHP signal")
    detection.add_argument("--force-wp", "--wordpress", dest="force_wp",
                           action="store_true",
                           help="run the WordPress detector even without a WordPress signal")
    detection.add_argument("--deep-fingerprint", action="store_true",
                           help="merge up to two extra same-origin observations "
                                "(/index.php, /wp-json/) into the technology fingerprint")

    output = parser.add_argument_group("output and validation")
    output.add_argument("--json", action="store_true",
                        help="write the JSON report to stdout")
    output.add_argument("-o", "--output",
                        help="write the JSON report to a file ('-' for stdout)")
    output.add_argument("--report", action="store_true",
                        help=f"save the JSON report (default: {DEFAULT_REPORT_NAME})")
    output.add_argument("--report-path",
                        help="custom JSON report path (implies --report)")
    output.add_argument("--safe-validation", action="store_true",
                        help="run the additional safe validation pass automatically")
    output.add_argument("--verbose", action="store_true",
                        help="include tests, signals and validation checks")
    output.add_argument("--quiet", action="store_true",
                        help="suppress terminal reports and status messages")
    output.add_argument("--no-color", action="store_true",
                        help="disable ANSI colour")
    output.add_argument("--version", action="version",
                        version=f"php2SFScan {__version__} (schema {__schema_version__})")
    return parser


def _split_command(argv: Sequence[str]) -> Tuple[Optional[str], Optional[str], int, List[str]]:
    values = list(argv)
    if not values:
        return None, None, 0, values
    index = None
    for position, token in enumerate(values):
        if token in COMMANDS:
            index = position
            break
    if index is None:
        return None, None, 0, values
    name = values[index]
    mode, expected = COMMANDS[name]
    return name, mode, expected, values[:index] + values[index + 1:]


def _collect_targets(args: argparse.Namespace, parser: argparse.ArgumentParser) -> List[str]:
    targets: List[str] = list(args.targets or [])
    targets.extend(args.urls or [])
    if args.list_file:
        try:
            with open(args.list_file, "r", encoding="utf-8") as handle:
                for line in handle:
                    value = line.split("#", 1)[0].strip()
                    if value:
                        targets.append(value)
        except OSError as exc:
            parser.error(f"cannot read target list: {exc}")
    seen = set()
    unique: List[str] = []
    for target in targets:
        if target not in seen:
            seen.add(target)
            unique.append(target)
    return unique


def _validate_args(args: argparse.Namespace, parser: argparse.ArgumentParser, mode: Optional[str]) -> None:
    if args.active_probes and not args.authorized:
        parser.error("--active-probes requires --authorized")
    if args.origin_ip and not args.authorized:
        parser.error("--origin-ip requires --authorized")
    if not 1 <= args.probe_size_mib <= 8:
        parser.error("--probe-size-mib must be between 1 and 8")
    if not 1 <= args.threads <= 16:
        parser.error("--threads must be between 1 and 16")
    if not 1 <= args.max_requests <= 10000:
        parser.error("--max-requests must be between 1 and 10000")
    if not 0 <= args.retries <= 3:
        parser.error("--retries must be between 0 and 3")
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a finite positive number")
    if not math.isfinite(args.connect_timeout) or args.connect_timeout <= 0:
        parser.error("--connect-timeout must be a finite positive number")
    if not math.isfinite(args.rate) or args.rate <= 0:
        parser.error("--rate must be a finite positive number")
    if mode == "ip" and args.cdn_aware:
        parser.error("--cdn-aware is only supported for domain scans")
    if mode == "both" and args.cdn_aware:
        parser.error("--cdn-aware accepts a single domain target; run the domain and IP scans separately")


def _target_kind(target: str) -> str:
    parsed = urlsplit(normalize_target(target))
    return infer_target_kind(parsed.hostname or "")


def _validate_modes(
    targets: Sequence[str],
    mode: Optional[str],
    expected: int,
    parser: argparse.ArgumentParser,
    args: argparse.Namespace,
) -> None:
    if mode == "domain":
        for target in targets:
            if _target_kind(target) != "domain":
                parser.error(f"scan-domain requires hostnames, not IP literals: {target!r}")
    elif mode == "ip":
        for target in targets:
            if _target_kind(target) != "ip":
                parser.error(f"scan-ip requires IP literals, not hostnames: {target!r}")
    elif mode == "both":
        if len(targets) != expected:
            parser.error("scan-both requires exactly one <domain> and one <ip> target")
        if _target_kind(targets[0]) != "domain":
            parser.error("scan-both expects the domain as its first target")
        if _target_kind(targets[1]) != "ip":
            parser.error("scan-both expects the IP as its second target")
    if args.cdn_aware and any(_target_kind(target) != "domain" for target in targets):
        parser.error("--cdn-aware requires a domain target")


def _confirm_active_probe(args: argparse.Namespace) -> bool:
    if not args.active_probes or args.yes:
        return True
    if not sys.stdin.isatty():
        print(
            "Refusing the active probe: non-interactive session without --yes. "
            "The probe can exhaust worker memory and must be explicitly confirmed.",
            file=sys.stderr,
        )
        return False
    print(
        "The active probe sends ONE bounded multipart request ("
        f"{args.probe_size_mib} MiB) that may exhaust a PHP worker's memory.\n"
        "Run it only against a system you own or are explicitly authorized to test.",
        file=sys.stderr,
    )
    try:
        answer = input("Type 'yes' to continue: ").strip().lower()
    except EOFError:
        answer = ""
    if answer != "yes":
        print("Active probe not confirmed; aborting.", file=sys.stderr)
        return False
    return True


def _build_options(args: argparse.Namespace, mode: Optional[str]) -> Dict[str, Any]:
    return {
        "timeout": args.timeout,
        "connect_timeout": min(args.connect_timeout, args.timeout),
        "insecure": args.insecure,
        "rate": args.rate,
        "max_requests": args.max_requests,
        "retries": args.retries,
        "follow_redirects": args.follow_redirects,
        "active_probes": args.active_probes,
        "authorized": args.authorized,
        "probe_size_mib": args.probe_size_mib,
        "allow_private": args.allow_private,
        "origin_ip": args.origin_ip,
        "force_php": args.force_php,
        "force_wp": args.force_wp,
        "deep_fingerprint": args.deep_fingerprint,
        "scope_file": args.scope_file,
        "cdn_aware": args.cdn_aware,
        "mode": mode or "single",
    }


def _scan_one(
    target: str,
    options: Dict[str, Any],
    cancellation: CancellationToken,
    limiter: RateLimiter,
):
    return Orchestrator(options, cancellation=cancellation, limiter=limiter).run(target)


def _run_targets(
    targets: Sequence[str],
    options: Dict[str, Any],
    threads: int,
    cancellation: CancellationToken,
    limiter: RateLimiter,
) -> Tuple[List[Any], List[Tuple[str, str]]]:
    reports: List[Optional[Any]] = [None] * len(targets)
    errors: List[Tuple[str, str]] = []
    if threads == 1 or len(targets) == 1:
        for index, target in enumerate(targets):
            try:
                reports[index] = _scan_one(target, options, cancellation, limiter)
            except ScanCancelled:
                raise
            except Php2SFScanError as exc:
                errors.append((target, str(exc)))
            except (ValueError, OSError) as exc:
                errors.append((target, str(exc)))
            except Exception as exc:
                errors.append((target, f"{type(exc).__name__}: {exc}"))
        if cancellation.cancelled:
            raise ScanCancelled("scan cancelled")
        return [report for report in reports if report is not None], errors

    executor = ThreadPoolExecutor(max_workers=min(threads, len(targets)))
    futures: Dict[Future, int] = {
        executor.submit(_scan_one, target, options, cancellation, limiter): index
        for index, target in enumerate(targets)
    }
    try:
        for future in as_completed(futures):
            index = futures[future]
            target = targets[index]
            try:
                reports[index] = future.result()
            except ScanCancelled:
                continue
            except Php2SFScanError as exc:
                errors.append((target, str(exc)))
            except (ValueError, OSError) as exc:
                errors.append((target, str(exc)))
            except Exception as exc:
                errors.append((target, f"{type(exc).__name__}: {exc}"))
    except KeyboardInterrupt:
        cancellation.cancel()
        for future in futures:
            future.cancel()
        raise
    finally:
        executor.shutdown(wait=True, cancel_futures=True)
    if cancellation.cancelled:
        raise ScanCancelled("scan cancelled")
    return [report for report in reports if report is not None], errors


def _json_payload(reports: Sequence[Any]) -> Any:
    if len(reports) == 1:
        return reports[0].to_dict()
    return {
        "tool": "php2SFScan",
        "schema_version": __schema_version__,
        "tool_version": __version__,
        "report_count": len(reports),
        "reports": [report.to_dict() for report in reports],
    }


def _write_output(path: str, payload: Any) -> None:
    text = json.dumps(payload, indent=2, default=str, sort_keys=False)
    if path == "-":
        print(text)
        return
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=".php2sfscan-", suffix=".tmp", dir=parent, text=True
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.write("\n")
        os.replace(temporary, path)
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _report_path(args: argparse.Namespace) -> Optional[str]:
    if args.report_path:
        return args.report_path
    if args.report:
        return DEFAULT_REPORT_NAME
    return None


def _exit_code(reports: Sequence[Any], errors: Sequence[Tuple[str, str]]) -> int:
    if errors:
        return 2
    vulnerable = any(
        finding.verdict in VULNERABLE_VERDICTS
        for report in reports
        for finding in report.findings
    )
    return 1 if vulnerable else 0


def _print_reports(reports: Sequence[Any], verbose: bool) -> None:
    for index, report in enumerate(reports):
        if index:
            print()
        print(terminal_report(report, verbose=verbose))


def _prompt_safe_validation() -> bool:
    try:
        answer = input("Run additional safe validation now? [y/N]: ").strip().lower()
    except EOFError:
        return False
    except KeyboardInterrupt:
        print("")
        return False
    return answer in ("y", "yes")


def _interactive_scan(targets: List[str], options: Dict[str, Any]) -> Tuple[int, bool]:
    from .ui import make_palette, render_safe_validation, render_summary

    palette = make_palette()
    cancellation = CancellationToken()
    limiter = RateLimiter(float(options.get("rate", 2.0)), cancellation=cancellation)
    try:
        reports, errors = _run_targets(targets, options, 1, cancellation, limiter)
    except ScanCancelled:
        print("  Scan cancelled.")
        return 130, False
    for target, message in errors:
        print(f"  Scan error for {target}: {message}", file=sys.stderr)
    if not reports:
        print("  No scan report was produced.", file=sys.stderr)
        return _exit_code([], errors), False
    for index, report in enumerate(reports):
        if index:
            print()
        print(terminal_report(report, verbose=False))
    print()
    print(render_summary(reports, palette))
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    path = os.path.join("reports", f"php2SFScan-{stamp}.json")
    try:
        _write_output(path, _json_payload(reports))
        print(f"  JSON report saved to {path}")
    except OSError as exc:
        print(f"  Cannot save JSON report: {exc}", file=sys.stderr)
    if not has_safe_validation(reports):
        print("  No additional safe validation procedure is available for these findings.")
        print()
        return _exit_code(reports, errors), False
    if not _prompt_safe_validation():
        print("  Safe validation declined.")
        return _exit_code(reports, errors), False
    try:
        summary = run_safe_validation(reports, options, cancellation=cancellation, limiter=limiter)
    except ScanCancelled:
        print("  Safe validation cancelled.")
        return 130, True
    print()
    print(render_safe_validation(summary, palette))
    try:
        _write_output(path, _json_payload(reports))
        print(f"  Updated JSON report saved to {path}")
    except OSError as exc:
        print(f"  Cannot update JSON report: {exc}", file=sys.stderr)
    return _exit_code(reports, errors), False


def interactive_menu(options_override: Optional[Dict[str, Any]] = None) -> int:
    try:
        return _interactive_menu_loop(options_override)
    except EOFError:
        print("Good bye hunter")
        return 0


def _interactive_menu_loop(options_override: Optional[Dict[str, Any]] = None) -> int:
    from .ui import (
        make_palette,
        print_banner,
        prompt,
        render_config,
        render_menu,
    )

    palette = make_palette()
    print_banner()
    options: Dict[str, Any] = {
        "timeout": 10.0,
        "connect_timeout": 5.0,
        "rate": 2.0,
        "max_requests": 60,
        "retries": 1,
        "threads": 1,
        "follow_redirects": True,
        "insecure": False,
        "active_probes": False,
        "probe_size_mib": 1,
        "allow_private": False,
        "origin_ip": None,
        "force_php": False,
        "force_wp": False,
        "scope_file": None,
        "authorized": False,
        "cdn_aware": False,
        "deep_fingerprint": False,
        "mode": "single",
        "json": False,
        "output": None,
    }
    if options_override:
        options.update(options_override)
    while True:
        print(render_menu(palette))
        choice = prompt(
            "  " + palette.neon("hunter@php2SFScan") + palette.steel(":~$ ") 
        ).strip().lower()
        if choice in ("6", "q", "quit", "exit"):
            print("Good bye hunter")
            return 0
        if choice == "5":
            print(render_config(options))
            print()
            continue
        if choice not in ("1", "2", "3", "4"):
            print("  Invalid choice. Enter 1-6.")
            continue
        mode = {"1": "domain", "2": "ip", "3": "both", "4": "domain"}[choice]
        cdn_aware = choice == "4"
        if mode == "both":
            domain = prompt("  " + palette.amber("Authorized domain") + palette.steel(" > ")).strip()
            address = prompt(
                "  " + palette.amber("Authorized IP address") + palette.steel(" > ")
            ).strip()
            targets = [value for value in (domain, address) if value]
        else:
            label = "Authorized domain" if mode == "domain" else "Authorized IP address"
            value = prompt("  " + palette.amber(label) + palette.steel(" > ")).strip()
            targets = [value] if value else []
        if not targets:
            print("  No target supplied; returning to the menu.")
            continue
        try:
            for target in targets:
                normalize_target(target)
                kind = _target_kind(target)
                if mode == "domain" and kind != "domain":
                    raise ValueError("this option requires a hostname, not an IP literal")
                if mode == "ip" and kind != "ip":
                    raise ValueError("this option requires an IP literal, not a hostname")
            if mode == "both":
                if len(targets) != 2:
                    raise ValueError("provide both a domain and an IP")
                if _target_kind(targets[0]) != "domain" or _target_kind(targets[1]) != "ip":
                    raise ValueError("the first target must be the domain and the second the IP")
        except ValueError as exc:
            print(f"  Invalid target: {exc}")
            continue
        print(
            "  Only test systems you own or have written authorization to assess. "
            "The default scan is non-destructive."
        )
        answer = prompt("  Confirm authorization for this target? [y/N]: ").strip().lower()
        if answer not in ("y", "yes"):
            print("  Authorization was not confirmed; scan not started.")
            continue
        scan_options = dict(options)
        scan_options.update(
            {
                "authorized": True,
                "cdn_aware": cdn_aware,
                "mode": mode,
            }
        )
        code, exit_requested = _interactive_scan(targets, scan_options)
        if exit_requested:
            return code
        if code == 130:
            continue


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return interactive_menu()
        build_parser().print_help()
        return 2
    command, mode, expected, remaining = _split_command(raw)
    parser = build_parser()
    if "--menu" in remaining:
        return interactive_menu()
    args = parser.parse_args(remaining)
    args.command = command
    args.mode = mode
    _validate_args(args, parser, mode)
    targets = _collect_targets(args, parser)
    if not targets:
        parser.print_help()
        return 2
    for target in targets:
        try:
            normalize_target(target)
        except ValueError as exc:
            print(f"Invalid target {target!r}: {exc}", file=sys.stderr)
            return 2
    _validate_modes(targets, mode, expected, parser, args)
    if not _confirm_active_probe(args):
        return 2
    if not args.quiet and not args.json and args.output != "-":
        from .ui import print_banner

        print_banner(color=False if args.no_color else None)
    if not args.authorized:
        print(
            "Warning: no --authorized attestation supplied. Only the non-destructive "
            "default checks will run, and active probes/origin testing are refused.",
            file=sys.stderr,
        )

    cancellation = CancellationToken()
    limiter = RateLimiter(args.rate, cancellation=cancellation)
    previous_handler = None
    try:
        previous_handler = signal.getsignal(signal.SIGINT)

        def _cancel(_signum, _frame):
            cancellation.cancel()

        signal.signal(signal.SIGINT, _cancel)
    except (ValueError, OSError):
        previous_handler = None

    options = _build_options(args, mode)
    reports: List[Any] = []
    scan_errors: List[Tuple[str, str]] = []
    try:
        reports, scan_errors = _run_targets(targets, options, args.threads, cancellation, limiter)
    except ScanCancelled:
        print("Scan cancelled.", file=sys.stderr)
        return 130
    except KeyboardInterrupt:
        cancellation.cancel()
        print("Scan cancelled.", file=sys.stderr)
        return 130
    finally:
        if previous_handler is not None:
            try:
                signal.signal(signal.SIGINT, previous_handler)
            except (ValueError, OSError):
                pass

    for target, message in scan_errors:
        print(f"Scan error for {target}: {message}", file=sys.stderr)

    safe_summary = None
    if reports and args.safe_validation:
        try:
            safe_summary = run_safe_validation(
                reports, options, cancellation=cancellation, limiter=limiter
            )
        except ScanCancelled:
            print("Safe validation cancelled.", file=sys.stderr)
            safe_summary = None

    if reports:
        payload = _json_payload(reports)
        path = _report_path(args)
        if path and path != "-":
            try:
                _write_output(path, payload)
            except OSError as exc:
                print(f"Cannot write JSON report: {exc}", file=sys.stderr)
                return 2
            if not args.quiet and not args.json:
                print(f"JSON report written to {path}")
        wrote_stdout = False
        if args.output:
            try:
                _write_output(args.output, payload)
                wrote_stdout = args.output == "-"
            except OSError as exc:
                print(f"Cannot write JSON report: {exc}", file=sys.stderr)
                return 2
            if not args.quiet and not args.json and args.output != "-":
                print(f"JSON report written to {args.output}")
        if args.json and not wrote_stdout:
            print(json.dumps(payload, indent=2, default=str, sort_keys=False))
            wrote_stdout = True
        if not args.quiet and not wrote_stdout:
            from .ui import make_palette, render_summary

            palette = make_palette(False if args.no_color else None)
            _print_reports(reports, args.verbose)
            print()
            print(
                render_summary(
                    reports,
                    palette=palette,
                    safe_validation=safe_summary,
                )
            )
        if safe_summary is not None and not args.quiet and not args.json:
            from .ui import make_palette, render_safe_validation

            palette = make_palette(False if args.no_color else None)
            print()
            print(render_safe_validation(safe_summary, palette))
        if (
            reports
            and not args.quiet
            and not args.json
            and not args.safe_validation
            and sys.stdin.isatty()
        ):
            if not has_safe_validation(reports):
                print("No additional safe validation procedure is available for these findings.")
                print("Good bye hunter")
                return _exit_code(reports, scan_errors)
            if not _prompt_safe_validation():
                print("Good bye hunter")
                return _exit_code(reports, scan_errors)
            try:
                safe_summary = run_safe_validation(
                    reports, options, cancellation=cancellation, limiter=limiter
                )
            except ScanCancelled:
                print("Safe validation cancelled.", file=sys.stderr)
                safe_summary = None
            if path and path != "-":
                try:
                    _write_output(path, _json_payload(reports))
                except OSError as exc:
                    print(f"Cannot update JSON report: {exc}", file=sys.stderr)
            if not args.quiet:
                from .ui import make_palette, render_safe_validation

                palette = make_palette(False if args.no_color else None)
                print()
                print(render_safe_validation(safe_summary, palette))

    return _exit_code(reports, scan_errors)


if __name__ == "__main__":
    raise SystemExit(main())
