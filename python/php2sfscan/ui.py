from __future__ import annotations

import os
import shutil
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, TextIO, Tuple

from .models import TOOL_AUTHOR, TOOL_GITHUB

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
RED = "\x1b[31m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
CYAN = "\x1b[36m"
GREY = "\x1b[90m"
NEON = "\x1b[38;5;46m"
LIME = "\x1b[38;5;118m"
GLOW = "\x1b[38;5;51m"
BLUE_GLOW = "\x1b[38;5;39m"
MAGENTA = "\x1b[38;5;201m"
AMBER = "\x1b[38;5;214m"
CRIMSON = "\x1b[38;5;196m"
STEEL = "\x1b[38;5;244m"
STRONG = "\x1b[1;97m"

LOGO = (
    r"   ___ _  _ ___ ___ ___  ___  ___  ___",
    r"  | _ \ || | _ \_  ) __|/ __|/ __|/ __|",
    r"  |  _/ __ |  _// /| _| \__ \ (__| (__",
    r"  |_| |_||_|_| /___|_|  |___/\___|\___|",
)


def _stream_supports_color(stream: Optional[TextIO] = None) -> bool:
    target = stream if stream is not None else sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    try:
        return bool(target.isatty())
    except Exception:
        return False


def _stream_supports_unicode(stream: Optional[TextIO] = None) -> bool:
    target = stream if stream is not None else sys.stdout
    encoding = (getattr(target, "encoding", None) or "").lower()
    if "utf" not in encoding:
        return False
    try:
        "╔═║╚╝".encode(encoding)
        return True
    except Exception:
        return False


def terminal_width(default: int = 80) -> int:
    try:
        return max(40, min(int(shutil.get_terminal_size((default, 24)).columns), 120))
    except Exception:
        return default


class Palette:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def paint(self, value: str, code: str) -> str:
        if not self.enabled or not code:
            return value
        return f"{code}{value}{RESET}"

    def bold(self, value: str) -> str:
        return self.paint(value, BOLD)

    def dim(self, value: str) -> str:
        return self.paint(value, DIM)

    def accent(self, value: str) -> str:
        return self.paint(value, CYAN)

    def success(self, value: str) -> str:
        return self.paint(value, GREEN)

    def warning(self, value: str) -> str:
        return self.paint(value, YELLOW)

    def danger(self, value: str) -> str:
        return self.paint(value, RED)

    def muted(self, value: str) -> str:
        return self.paint(value, GREY)

    def neon(self, value: str) -> str:
        return self.paint(value, NEON)

    def glow(self, value: str) -> str:
        return self.paint(value, GLOW)

    def amber(self, value: str) -> str:
        return self.paint(value, AMBER)

    def crimson(self, value: str) -> str:
        return self.paint(value, CRIMSON)

    def steel(self, value: str) -> str:
        return self.paint(value, STEEL)

    def strong(self, value: str) -> str:
        return self.paint(value, STRONG)


def make_palette(enabled: Optional[bool] = None, stream: Optional[TextIO] = None) -> Palette:
    if enabled is None:
        enabled = _stream_supports_color(stream)
    return Palette(bool(enabled))


def _fit(value: str, width: int) -> str:
    if len(value) <= width:
        return value
    if width <= 1:
        return value[:width]
    return value[: width - 1] + "…"


_GLYPHS = {
    True: {
        "tl": "┌",
        "tr": "┐",
        "bl": "└",
        "br": "┘",
        "ml": "├",
        "mr": "┤",
        "h": "─",
        "v": "│",
    },
    False: {
        "tl": "+",
        "tr": "+",
        "bl": "+",
        "br": "+",
        "ml": "+",
        "mr": "+",
        "h": "-",
        "v": "|",
    },
}

MENU_OPTIONS = (
    ("1", "Scan a domain", "RECON"),
    ("2", "Scan an IP address", "NODE"),
    ("3", "Scan a domain and an IP together", "DUAL"),
    ("4", "CDN-aware domain scan", "EDGE"),
    ("5", "View scan configuration", "INTEL"),
    ("6", "Exit", "SIGN OFF"),
)

HINT_WIDTH = max(len(hint) for _, _, hint in MENU_OPTIONS)
LOGO_GLOW = (NEON, NEON, GLOW, BLUE_GLOW)


def _frame_edge(
    left_label: str,
    right_label: str,
    inner: int,
    glyphs: Dict[str, str],
    left_edge: str,
    right_edge: str,
) -> str:
    bar = glyphs["h"]
    left = f"{bar}[ {left_label} ]"
    right = f"[ {right_label} ]{bar}"
    fill = inner - len(left) - len(right)
    if fill < 1:
        right = bar
        fill = max(1, inner - len(left) - 1)
    return left_edge + left + bar * fill + right + right_edge


def _panel_row(
    segments: Sequence[Tuple[str, str]],
    inner: int,
    glyphs: Dict[str, str],
    palette: Palette,
) -> str:
    plain = "".join(text for text, _ in segments)
    body = "".join(palette.paint(text, code) for text, code in segments)
    padding = " " * max(0, inner - len(plain))
    border = palette.paint(glyphs["v"], GREY)
    return border + body + padding + border


def render_banner(palette: Optional[Palette] = None, width: Optional[int] = None) -> str:
    """Operator-console header: framed wordmark, scope stamp and credit line."""

    palette = palette or Palette(False)
    width = width or terminal_width()
    unicode = _stream_supports_unicode()
    glyphs = _GLYPHS[unicode]
    inner = max(52, min(width - 6, 76))

    lines: List[str] = [
        "  "
        + palette.neon(
            _frame_edge("php2SFScan :: v2.1.0", "LAB ONLY", inner, glyphs, glyphs["tl"], glyphs["tr"])
        )
    ]
    if width >= 50:
        for index, art in enumerate(LOGO):
            lines.append(
                "  " + _panel_row([("  " + art, LOGO_GLOW[index])], inner, glyphs, palette)
            )
    else:
        lines.append("  " + _panel_row([("  [ php2SFScan ]", NEON)], inner, glyphs, palette))
    lines.append(
        "  "
        + palette.glow(
            _frame_edge(
                "Unified Vulnerability Scanner",
                f"Created by {TOOL_AUTHOR}",
                inner,
                glyphs,
                glyphs["ml"],
                glyphs["mr"],
            )
        )
    )
    left = f"  {TOOL_GITHUB}"
    right = "[ authorized targets only ]  "
    gap = " " * max(1, inner - len(left) - len(right))
    lines.append(
        "  "
        + _panel_row(
            [(left, STEEL), (gap, ""), (right, MAGENTA)], inner, glyphs, palette
        )
    )
    lines.append("  " + palette.neon(glyphs["bl"] + glyphs["h"] * inner + glyphs["br"]))
    return "\n".join(lines)


def render_menu(palette: Optional[Palette] = None, width: Optional[int] = None) -> str:
    """Interactive operator console: framed option list with recon tags."""

    palette = palette or Palette(False)
    width = width or terminal_width()
    unicode = _stream_supports_unicode()
    glyphs = _GLYPHS[unicode]
    inner = max(46, min(width - 4, 78))
    status = _fit("[ session: local ]  [ scope: authorized ]  [ non-destructive ]", inner - 2)

    lines: List[str] = [
        "  "
        + palette.neon(
            _frame_edge(
                "php2SFScan :: v2.1.0",
                "OPERATOR CONSOLE",
                inner,
                glyphs,
                glyphs["tl"],
                glyphs["tr"],
            )
        )
    ]
    lines.append(
        "  "
        + _panel_row(
            [("  " + status, MAGENTA)],
            inner,
            glyphs,
            palette,
        )
    )
    lines.append("  " + _panel_row([("", "")], inner, glyphs, palette))
    dot = "·" if unicode else "."
    for number, label, hint in MENU_OPTIONS:
        key = f"[{number}]"
        prefix = f"  {key} {label}"
        dots = max(3, inner - len(prefix) - HINT_WIDTH - 3)
        lines.append(
            "  "
            + _panel_row(
                [
                    ("  ", ""),
                    (key, NEON),
                    (" " + label, STRONG),
                    (dot * dots, STEEL),
                    (" " + hint.ljust(HINT_WIDTH), AMBER),
                ],
                inner,
                glyphs,
                palette,
            )
        )
    lines.append("  " + _panel_row([("", "")], inner, glyphs, palette))
    footer = " [ ! ] LAB ONLY // authorized targets // NOT_DETECTED != SAFE "
    fill = inner - len(footer)
    if fill < 0:
        footer = footer[:inner]
        fill = 0
    lines.append(
        "  "
        + palette.amber(glyphs["bl"] + glyphs["h"])
        + palette.crimson(footer)
        + palette.amber(glyphs["h"] * fill + glyphs["br"])
    )
    lines.append("")
    lines.append(
        "  "
        + palette.steel(
            f"tip: [5] shows the effective configuration {dot} [q] powers down the console"
        )
    )
    lines.append("")
    return "\n".join(lines)


def render_config(options: Dict[str, Any]) -> str:
    modules = ", ".join(
        ("CVE-2026-109618", "CVE-2026-109619", "CVE-2026-64638")
    )
    scope_mode = "authorized target" if options.get("authorized") else "no attestation supplied"
    lines = [
        "  Scan configuration",
        "  ------------------",
        f"  Connect timeout:      {options.get('connect_timeout', 5)}s",
        f"  Read timeout:         {options.get('timeout', 10)}s",
        f"  Maximum retries:      {options.get('retries', 1)}",
        f"  Request rate:         {options.get('rate', 2)} req/s",
        f"  Concurrency:          {options.get('threads', 1)} target(s)",
        f"  Request budget:       {options.get('max_requests', 60)} per target",
        f"  Redirects:            {'followed' if options.get('follow_redirects', True) else 'not followed'}",
        f"  Detection modules:    {modules}",
        f"  Active PHP probe:     {'ENABLED' if options.get('active_probes') else 'disabled'}",
        f"  CDN-aware mode:       {'ENABLED' if options.get('cdn_aware') else 'disabled'}",
        f"  Scope:                {scope_mode}",
        f"  Private addresses:    {'allowed' if options.get('allow_private') else 'refused'}",
        f"  Scope file:           {options.get('scope_file') or 'none'}",
        f"  Origin IP:            {options.get('origin_ip') or 'not supplied'}",
        f"  Reporting:            {'JSON' if options.get('json') else 'terminal'}"
        + (f", file={options.get('output')}" if options.get("output") else ""),
        "  Secrets:              none stored or displayed",
    ]
    return "\n".join("  " + line if not line.startswith("  ") else line for line in lines)


def verdict_style(palette: Palette, verdict: str) -> str:
    if verdict == "CONFIRMED_VULNERABLE":
        return palette.danger(verdict)
    if verdict in ("LIKELY_VULNERABLE", "POTENTIALLY_VULNERABLE"):
        return palette.warning(verdict)
    if verdict == "NOT_DETECTED":
        return palette.success(verdict)
    if verdict == "MITIGATED_OR_BLOCKED":
        return palette.accent(verdict)
    return palette.muted(verdict)


def count_verdicts(reports: Iterable[Any]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for report in reports:
        for finding in getattr(report, "findings", []) or []:
            verdict = getattr(finding, "verdict", "INCONCLUSIVE")
            counts[verdict] = counts.get(verdict, 0) + 1
    return counts


def render_safe_validation(
    summary: Dict[str, Any],
    palette: Optional[Palette] = None,
) -> str:
    palette = palette or Palette(False)
    lines = [
        "  Safe validation",
        "  ---------------",
        f"  Status:               {summary.get('status', 'unavailable')}",
        f"  Additional requests:  {summary.get('requests', 0)}",
        f"  Scope revalidated:    {'yes' if summary.get('scope_revalidated') else 'no'}",
    ]
    results = summary.get("results") or []
    if results:
        lines.append("")
        for item in results:
            outcome = str(item.get("outcome", "INCONCLUSIVE"))
            if outcome in ("REPRODUCED", "STRONGER_EVIDENCE"):
                outcome_text = palette.warning(outcome)
            elif outcome == "NOT_REPRODUCED":
                outcome_text = palette.success(outcome)
            elif outcome == "BLOCKED":
                outcome_text = palette.accent(outcome)
            else:
                outcome_text = palette.muted(outcome)
            lines.append(
                f"  [{outcome_text}] {item.get('vuln_id')} on {item.get('target')}"
            )
            lines.append(
                f"    Original: {item.get('original_verdict')}  Fresh: {item.get('fresh_verdict')}"
            )
            if item.get("rationale"):
                lines.append(f"    {item.get('rationale')}")
    else:
        lines.append("  No safe-validation procedure was available for these findings.")
    for limitation in summary.get("limitations") or []:
        lines.append(f"  - {limitation}")
    return "\n".join(lines)


def render_summary(
    reports: Sequence[Any],
    palette: Optional[Palette] = None,
    safe_validation: Optional[Dict[str, Any]] = None,
) -> str:
    palette = palette or Palette(False)
    counts = count_verdicts(reports)
    rows = (
        ("Targets scanned:", len(reports), ""),
        ("Confirmed findings:", counts.get("CONFIRMED_VULNERABLE", 0), CRIMSON),
        ("Likely findings:", counts.get("LIKELY_VULNERABLE", 0), AMBER),
        ("Potential findings:", counts.get("POTENTIALLY_VULNERABLE", 0), YELLOW),
        ("Inconclusive tests:", counts.get("INCONCLUSIVE", 0), GREY),
        ("Blocked by controls:", counts.get("MITIGATED_OR_BLOCKED", 0), GLOW),
        ("Not detected:", counts.get("NOT_DETECTED", 0), NEON),
        ("Not applicable:", counts.get("NOT_APPLICABLE", 0), STEEL),
    )
    lines = [
        "  " + palette.amber("Summary"),
        "  " + palette.steel("───────"),
    ]
    for label, value, code in rows:
        line = f"  {label:<22}{value}"
        lines.append(palette.paint(line, code) if value else line)
    if safe_validation is not None:
        lines.append(
            f"  Safe validation:      {safe_validation.get('status', 'not run')}"
        )
    lines.append("")
    lines.append(
        "  " + palette.bold(f"php2SFScan by {TOOL_AUTHOR} — {TOOL_GITHUB}")
    )
    lines.append(
        "  " + palette.muted("NOT_DETECTED is not proof of safety. Authorized testing only.")
    )
    return "\n".join(lines)


def print_banner(stream: Optional[TextIO] = None, color: Optional[bool] = None) -> None:
    target = stream if stream is not None else sys.stdout
    palette = make_palette(color, target)
    print(render_banner(palette), file=target)


def prompt(text: str) -> str:
    try:
        return input(text)
    except (EOFError, KeyboardInterrupt):
        print("")
        raise EOFError("interactive input closed")
