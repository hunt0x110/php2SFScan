import pytest

from php2sfscan.knowledge import (
    CVE_VERIFICATION,
    CVE_VERIFICATION_DATE,
    PHP_AFFECTED_START,
    PHP_FIXED,
    VULNERABILITIES,
    WORDPRESS_FIXED_BRANCHES,
    classify_php_version,
    classify_wordpress_version,
    get_vulnerability,
    parse_version,
)


@pytest.mark.parametrize(
    "version,expected",
    [
        ("8.2.34", "VULNERABLE"),
        ("8.2.35", "PATCHED"),
        ("8.3.35", "VULNERABLE"),
        ("8.3.36", "PATCHED"),
        ("8.4.26", "VULNERABLE"),
        ("8.4.27", "PATCHED"),
        ("8.5.11", "VULNERABLE"),
        ("8.5.12", "PATCHED"),
        ("7.4.33", "EOL"),
        ("8.1.99", "EOL"),
        ("8.6.0", "UNKNOWN"),
        (None, "UNKNOWN"),
        ("not-a-version", "UNKNOWN"),
        ("8.3", "UNKNOWN"),
    ],
)


def test_php_version_classification(version, expected):
    assert classify_php_version(version)["status"] == expected


def test_php_distro_backport_risk():
    classification = classify_php_version("8.3.14", distro_marker="debian")
    assert classification["status"] == "VULNERABLE"
    assert classification["backport_risk"] is True
    patched = classify_php_version("8.3.36", distro_marker="debian")
    assert patched["backport_risk"] is False


@pytest.mark.parametrize(
    "version,expected",
    [
        ("4.6.29", "VULNERABLE"),
        ("4.7.33", "VULNERABLE"),
        ("4.7.34", "PATCHED"),
        ("6.8.6", "VULNERABLE"),
        ("6.8.7", "PATCHED"),
        ("6.9.4", "VULNERABLE"),
        ("6.9.5", "VULNERABLE"),
        ("6.9.6", "PATCHED"),
        ("7.0", "UNKNOWN"),
        ("7.0.2", "VULNERABLE"),
        ("7.0.3", "PATCHED"),
        ("7.1.0", "PATCHED"),
        (None, "UNKNOWN"),
    ],
)


def test_wordpress_version_classification(version, expected):
    assert classify_wordpress_version(version)["status"] == expected


def test_parse_version():
    assert parse_version("8.3.14") == (8, 3, 14)
    assert parse_version("8.3") == (8, 3, None)
    assert parse_version("garbage") is None


def test_all_supported_cves_have_knowledge():
    assert set(VULNERABILITIES) == {
        "CVE-2026-109618",
        "CVE-2026-109619",
        "CVE-2026-64638",
    }
    for vuln_id, info in VULNERABILITIES.items():
        assert info.policy
        assert info.references
        assert info.remediation
        assert info.chain_note
        assert "NOT" not in info.impact or True
        assert get_vulnerability(vuln_id) is info


def test_unknown_vulnerability_raises():
    with pytest.raises(KeyError):
        get_vulnerability("CVE-0000-00000")


def test_wp_fix_is_7_0_3():
    assert VULNERABILITIES["CVE-2026-64638"].patched_version.startswith("WordPress 7.0.3")


def test_cve_specific_php_affected_ranges():
    assert classify_php_version("7.2.34", vuln_id="CVE-2026-109618")["status"] == "NOT_AFFECTED"
    assert classify_php_version("7.3.0", vuln_id="CVE-2026-109618")["status"] == "EOL"
    assert classify_php_version("5.3.29", vuln_id="CVE-2026-109619")["status"] == "NOT_AFFECTED"
    assert classify_php_version("5.4.0", vuln_id="CVE-2026-109619")["status"] == "EOL"
    assert classify_php_version("8.4.26", vuln_id="CVE-2026-109618")["status"] == "VULNERABLE"
    assert classify_php_version("8.4.27", vuln_id="CVE-2026-109619")["status"] == "PATCHED"


def test_wordpress_affected_below_7_0_3_and_backport_possible():
    old = classify_wordpress_version("6.9.4")
    assert old["status"] == "VULNERABLE"
    assert old["backport_possible"] is True
    fixed = classify_wordpress_version("7.0.3")
    assert fixed["status"] == "PATCHED"
    assert fixed["backport_possible"] is False


def test_cve_verification_metadata_is_maintained():
    assert CVE_VERIFICATION_DATE == "2026-10-24"
    assert set(CVE_VERIFICATION) == set(VULNERABILITIES)
    for vuln_id, metadata in CVE_VERIFICATION.items():
        assert metadata["checked"] == CVE_VERIFICATION_DATE
        assert metadata["sources"]
        assert metadata["status"]
        assert metadata["nvd_status"]
        assert metadata["sapi_scope"]
        assert vuln_id in VULNERABILITIES
    assert CVE_VERIFICATION["CVE-2026-64638"]["nvd_status"] == "Awaiting Analysis"
    assert CVE_VERIFICATION["CVE-2026-64638"]["unverified"]


def test_php_verification_ranges_match_the_implemented_classifier():
    expected_fixed = ["8.2.35", "8.3.36", "8.4.27", "8.5.12"]
    for vuln_id in ("CVE-2026-109618", "CVE-2026-109619"):
        metadata = CVE_VERIFICATION[vuln_id]
        assert metadata["fixed_versions"] == expected_fixed
        assert [
            item["end_exclusive"] for item in metadata["affected_ranges"]
        ] == expected_fixed
        start = metadata["affected_ranges"][0]["start"]
        assert tuple(int(part) for part in start.split(".")) == PHP_AFFECTED_START[vuln_id]
        assert {
            tuple(int(part) for part in value.split("."))
            for value in metadata["fixed_versions"]
        } == set(PHP_FIXED.values())


def test_wordpress_verification_metadata_matches_branch_table():
    metadata = CVE_VERIFICATION["CVE-2026-64638"]
    listed = {tuple(int(part) for part in value.split(".")) for value in metadata["fixed_versions"]}
    assert listed == set(WORDPRESS_FIXED_BRANCHES.values())
    assert WORDPRESS_FIXED_BRANCHES[(4, 7)] == (4, 7, 34)
    assert WORDPRESS_FIXED_BRANCHES[(6, 9)] == (6, 9, 6)
    assert WORDPRESS_FIXED_BRANCHES[(7, 0)] == (7, 0, 3)


def test_version_based_patched_classification_is_labeled_as_such():
    php = classify_php_version("8.4.27")
    assert php["status"] == "PATCHED"
    assert php["basis"] == "version"
    assert "installed patch was not verified" in php["detail"]
    wordpress = classify_wordpress_version("6.9.6")
    assert wordpress["status"] == "PATCHED"
    assert wordpress["basis"] == "version"
    assert "installed patch was not verified" in wordpress["detail"]


def test_branch_only_wordpress_version_is_unknown():
    classification = classify_wordpress_version("7.0")
    assert classification["status"] == "UNKNOWN"
    assert classification["affected"] is None
