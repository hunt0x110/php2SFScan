from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from .models import Evidence


@dataclass


class FilterReview:
    flags: Dict[str, bool] = field(default_factory=dict)
    limitations: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flags": dict(self.flags),
            "limitations": list(self.limitations),
            "notes": list(self.notes),
        }


class FalsePositiveFilter:

    def review(self, ev: Evidence) -> FilterReview:
        review = FilterReview()
        extra = ev.extra if isinstance(ev.extra, dict) else {}
        status = ev.response_status
        observed = [str(x).lower() for x in ev.observed]

        generic = bool(
            status == 500
            and not ev.behavioral
            and not any("signature" in item or "memory exhausted" in item or "reflection" in item for item in observed)
        )
        review.flags["generic_http_500"] = generic
        if generic:
            review.limitations.append("HTTP 500 was generic and was not treated as vulnerability evidence.")

        review.flags["version_banner_only"] = bool(ev.version_based and not ev.behavioral)
        if review.flags["version_banner_only"]:
            review.limitations.append(
                "Only version/banner evidence was available; this is suspicion, not exploitability proof."
            )

        cdn_state = getattr(ev.cdn, "state", None) if ev.cdn is not None else None
        review.flags["cdn_edge_response"] = cdn_state in ("DETECTED", "SUSPECTED")
        if review.flags["cdn_edge_response"]:
            review.limitations.append(
                "The response may have been generated at a CDN edge; origin software/version attribution is uncertain."
            )

        review.flags["waf_blocked"] = bool(ev.blocked)
        if ev.blocked:
            review.limitations.append("A security control interfered with the relevant test.")

        review.flags["network_failure"] = bool(ev.timeout or ev.dns_failure or ev.connection_error)
        review.flags["not_reproducible"] = ev.reproducibility == "intermittent"
        if ev.reproducibility == "intermittent":
            review.limitations.append("Evidence was intermittent and should be re-tested under controlled conditions.")

        review.flags["backport_risk"] = bool(extra.get("backport_risk"))
        if extra.get("backport_risk"):
            review.limitations.append(
                "Distribution build/backport risk: the upstream version number may not reflect the effective patch level."
            )

        review.flags["repeated_generic_errors"] = int(extra.get("generic_error_count", 0) or 0) >= 2
        if review.flags["repeated_generic_errors"]:
            review.limitations.append("Repeated generic errors were observed; repetition alone is not proof.")

        review.flags["contradictory_evidence"] = bool(ev.contradictions)
        if ev.contradictions:
            review.limitations.append("Contradictory evidence was surfaced for central validation.")

        return review

    def annotate(self, ev: Evidence) -> FilterReview:

        review = self.review(ev)
        for limitation in review.limitations:
            if limitation not in ev.limitations:
                ev.limitations.append(limitation)
        if isinstance(ev.extra, dict):
            ev.extra.setdefault("false_positive_review", review.to_dict())
        return review

    def filter_findings(self, findings: List[Any]) -> List[Any]:

        return list(findings)

    def is_generic_error(self, status: int = None, body: str = "") -> bool:
        if status is None:
            return False
        if status >= 500 and not body:
            return True
        if status >= 500 and len(body or "") < 50 and "error" in (body or "").lower():
            return True
        return False

    def version_banner_alone(self, evidence: Dict[str, Any]) -> bool:
        return bool(evidence.get("version_based")) and not evidence.get("behavioral")
