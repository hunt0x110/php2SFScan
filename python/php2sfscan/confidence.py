from __future__ import annotations

from typing import Any, Dict


def confidence_score(level: str) -> float:
    return {
        "HIGH": 0.9,
        "MEDIUM": 0.6,
        "LOW": 0.3,
        "UNKNOWN": 0.1,
    }.get(str(level).upper(), 0.1)


def assess_confidence(evidence: Any) -> str:

    if hasattr(evidence, "confidence"):
        level = getattr(evidence, "confidence")
        if level in ("HIGH", "MEDIUM", "LOW"):
            return level
    if isinstance(evidence, dict):
        if evidence.get("verdict"):
            return {
                "CONFIRMED_VULNERABLE": "HIGH",
                "LIKELY_VULNERABLE": "MEDIUM",
                "POTENTIALLY_VULNERABLE": "LOW",
                "NOT_DETECTED": "LOW",
            }.get(evidence["verdict"], "UNKNOWN")
        origin = evidence.get("origin_attribution") or {}
        if evidence.get("behavioral") and origin.get("confidence") != "LOW":
            return "MEDIUM"
        if evidence.get("version_based"):
            return "LOW"
    return "UNKNOWN"


def confidence_breakdown(reproducibility: str, independent_sources: int, origin_confidence: str) -> Dict[str, Any]:
    return {
        "reproducibility": reproducibility,
        "independent_sources": independent_sources,
        "origin_attribution": origin_confidence,
        "note": "descriptive only; the validation engine sets the final confidence",
    }
