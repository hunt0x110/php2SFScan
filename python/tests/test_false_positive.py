from php2sfscan.evidence import EvidenceValidationEngine
from php2sfscan.false_positive import FalsePositiveFilter
from php2sfscan.models import CDNResult, Evidence


def make(**kwargs) -> Evidence:
    base = dict(vuln_id="CVE-2026-109618", target="https://example.com/")
    base.update(kwargs)
    return Evidence(**base)


def test_filter_annotates_without_changing_verdict():
    ev = make(
        version_based=True,
        version_state="VULNERABLE",
        cdn=CDNResult(state="DETECTED", provider="Cloudflare"),
    )
    before = EvidenceValidationEngine().validate(ev)
    review = FalsePositiveFilter().annotate(ev)
    after = EvidenceValidationEngine().validate(ev)
    assert before.verdict == after.verdict == "POTENTIALLY_VULNERABLE"
    assert review.flags["version_banner_only"] is True
    assert review.flags["cdn_edge_response"] is True
    assert ev.extra.get("false_positive_review")


def test_generic_500_flag():
    review = FalsePositiveFilter().review(make(response_status=500))
    assert review.flags["generic_http_500"] is True


def test_intermittent_evidence_flag():
    review = FalsePositiveFilter().review(make(reproducibility="intermittent"))
    assert review.flags["not_reproducible"] is True


def test_filter_findings_is_identity():
    findings = [object()]
    assert FalsePositiveFilter().filter_findings(findings) == findings
