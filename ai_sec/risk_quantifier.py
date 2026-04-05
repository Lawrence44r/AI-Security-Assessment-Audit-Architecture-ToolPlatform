"""
FAIR-Inspired Risk Quantifier -- estimates annualised financial loss ranges
for critical and high-risk findings from an AssessmentReport.

Uses pre-computed organisation-size profiles (no Monte Carlo simulation) to
produce deterministic ``RiskEstimate`` objects suitable for executive
reporting.
"""

from __future__ import annotations

from typing import Dict, List

from .models import (
    AssessmentReport,
    RiskEstimate,
    RiskLevel,
    ComplianceStatus,
)

# ---------------------------------------------------------------------------
# Organisation-size profiles
# ---------------------------------------------------------------------------

_ORG_PROFILES: Dict[str, Dict[str, float]] = {
    "small":      {"base_low": 10_000,    "base_high": 100_000,    "multiplier": 1.0},
    "medium":     {"base_low": 50_000,    "base_high": 500_000,    "multiplier": 2.5},
    "large":      {"base_low": 200_000,   "base_high": 2_000_000,  "multiplier": 5.0},
    "enterprise": {"base_low": 1_000_000, "base_high": 10_000_000, "multiplier": 10.0},
}

# Risk-level multipliers applied on top of the org profile.
_RISK_MULTIPLIER: Dict[RiskLevel, float] = {
    RiskLevel.CRITICAL: 3.0,
    RiskLevel.HIGH:     1.5,
}

# ---------------------------------------------------------------------------
# Frequency mapping (score-based)
# ---------------------------------------------------------------------------

def _frequency_label(score: float) -> str:
    """Map a 0-100 compliance score to a qualitative frequency label."""
    if score >= 80:
        return "Rare"
    if score >= 60:
        return "Unlikely"
    if score >= 40:
        return "Possible"
    if score >= 20:
        return "Likely"
    return "Almost Certain"


# ---------------------------------------------------------------------------
# Rationale generation
# ---------------------------------------------------------------------------

def _build_rationale(
    title: str,
    risk_level: RiskLevel,
    score: float,
    frequency: str,
    org_size: str,
    loss_low: int,
    loss_high: int,
) -> str:
    """Produce a human-readable rationale string for the estimate."""
    risk_word = risk_level.value.lower()
    return (
        f"The requirement \"{title}\" carries {risk_word} risk with a "
        f"compliance score of {score:.0f}/100 (frequency: {frequency}). "
        f"For a {org_size}-sized organisation, estimated annual loss "
        f"exposure ranges from ${loss_low:,} to ${loss_high:,} based on "
        f"FAIR-inspired base-rate profiles scaled by risk severity."
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def quantify_risks(report: AssessmentReport) -> List[RiskEstimate]:
    """Iterate all framework reports and produce a ``RiskEstimate`` for every
    CRITICAL or HIGH finding that is non-compliant or partially compliant.

    Parameters
    ----------
    report:
        A fully populated ``AssessmentReport``.

    Returns
    -------
    list[RiskEstimate]
        Sorted by estimated high-end loss descending.
    """

    org_size = report.org_size if report.org_size in _ORG_PROFILES else "medium"
    profile = _ORG_PROFILES[org_size]
    base_low = profile["base_low"]
    base_high = profile["base_high"]
    org_mult = profile["multiplier"]

    estimates: List[RiskEstimate] = []

    for fr in report.framework_reports:
        for req in fr.requirement_assessments:
            # Only quantify CRITICAL and HIGH risk findings.
            if req.risk_level not in (RiskLevel.CRITICAL, RiskLevel.HIGH):
                continue

            # Only quantify non-compliant or partially-compliant requirements.
            if req.compliance_status not in (
                ComplianceStatus.NON_COMPLIANT,
                ComplianceStatus.PARTIALLY_COMPLIANT,
            ):
                continue

            risk_mult = _RISK_MULTIPLIER.get(req.risk_level, 1.0)
            total_mult = org_mult * risk_mult

            loss_low = int(base_low * total_mult)
            loss_high = int(base_high * total_mult)

            frequency = _frequency_label(req.score)

            rationale = _build_rationale(
                title=req.title,
                risk_level=req.risk_level,
                score=req.score,
                frequency=frequency,
                org_size=org_size,
                loss_low=loss_low,
                loss_high=loss_high,
            )

            estimates.append(RiskEstimate(
                finding_summary=req.title,
                loss_range_low=loss_low,
                loss_range_high=loss_high,
                frequency=frequency,
                rationale=rationale,
            ))

    # Sort by highest potential loss descending.
    estimates.sort(key=lambda e: e.loss_range_high, reverse=True)

    return estimates
