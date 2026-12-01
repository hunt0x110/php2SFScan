import re

from php2sfscan.ui import Palette, render_banner, render_config, render_menu

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _plain(value):
    return ANSI.sub("", value)


def test_banner_has_required_identity_and_compact_size():
    text = _plain(render_banner(Palette(False), width=80))
    lines = [line for line in text.splitlines() if line.strip()]
    assert 6 <= len(lines) <= 12
    assert "php2SFScan" in text
    assert "Unified Vulnerability Scanner" in text
    assert "Created by Rez Hunting" in text
    assert "https://github.com/hunt0x110" in text
    assert "___" in text


def test_menu_options_are_numbered_one_to_six():
    text = _plain(render_menu(Palette(False), width=80))
    for number in range(1, 7):
        assert f"[{number}]" in text
    assert "Scan a domain" in text
    assert "Scan an IP address" in text
    assert "Scan a domain and an IP together" in text
    assert "CDN-aware domain scan" in text
    assert "View scan configuration" in text
    assert "Exit" in text


def test_config_shows_required_controls_and_no_secrets():
    text = _plain(
        render_config(
            {
                "connect_timeout": 5,
                "timeout": 10,
                "retries": 1,
                "rate": 2,
                "threads": 1,
                "max_requests": 60,
                "active_probes": False,
                "cdn_aware": True,
                "authorized": True,
                "allow_private": False,
                "scope_file": None,
                "origin_ip": None,
                "json": False,
                "output": None,
            }
        )
    )
    assert "Connect timeout" in text
    assert "Read timeout" in text
    assert "Maximum retries" in text
    assert "Request rate" in text
    assert "Concurrency" in text
    assert "Detection modules" in text
    assert "Reporting" in text
    assert "Scope" in text
    assert "CVE-2026-109618" in text
    assert "CVE-2026-109619" in text
    assert "CVE-2026-64638" in text
    assert "no secrets" in text.lower() or "none stored" in text.lower()
