"""
Baseline comparison engine for the AI Security Assessment Audit Architecture
ToolPlatform.  Loads a previously exported JSON report and diffs it against a
current AssessmentReport to surface score changes, trend direction, and
gap resolution progress.
"""

import json
from pathlib import Path

from .models import AssessmentReport


def _determine_trend(change: float) -> str:
    """Return 'improving', 'declining', or 'stable' based on score delta."""
    if change > 2:
        return "improving"
    if change < -2:
        return "declining"
    return "stable"


def _collect_all_gaps(framework_data: dict) -> set[str]:
    """Extract every gap string from a framework dict (JSON structure)."""
    gaps: set[str] = set()
    for ra in framework_data.get("requirement_assessments", []):
        for gap in ra.get("gaps", []):
            gaps.add(gap)
        for ca in ra.get("control_assessments", []):
            for gap in ca.get("gaps", []):
                gaps.add(gap)
    return gaps


def _collect_all_gaps_from_report(framework_report) -> set[str]:
    """Extract every gap string from a live FrameworkReport object."""
    gaps: set[str] = set()
    for ra in framework_report.requirement_assessments:
        for gap in ra.gaps:
            gaps.add(gap)
        for ca in ra.control_assessments:
            for gap in ca.gaps:
                gaps.add(gap)
    return gaps


def _maturity_change_label(baseline_maturity: str, current_maturity: str) -> str:
    """Return a concise 'L1 -> L2' style label, or empty string if unchanged."""
    # Extract the short prefix (e.g. "L1") from values like "L1 — Initial"
    base_short = baseline_maturity.split(" ")[0] if baseline_maturity else "?"
    curr_short = current_maturity.split(" ")[0] if current_maturity else "?"
    if base_short == curr_short:
        return ""
    return f"{base_short} -> {curr_short}"


def generate_diff(baseline_path: str, current_report: AssessmentReport) -> dict:
    """Compare a baseline JSON export to the current report and return a diff.

    Parameters
    ----------
    baseline_path:
        Filesystem path to a JSON file previously created by
        ``exporters.export_json``.
    current_report:
        The live AssessmentReport to compare against the baseline.

    Returns
    -------
    dict
        A structured diff containing score changes, trends, and gap
        resolution details per framework plus totals.
    """
    baseline_file = Path(baseline_path)
    with open(baseline_file, "r", encoding="utf-8") as fh:
        baseline: dict = json.load(fh)

    # Build a lookup of baseline frameworks keyed by framework_id
    baseline_fw_map: dict[str, dict] = {}
    for fw in baseline.get("framework_reports", []):
        baseline_fw_map[fw["framework_id"]] = fw

    baseline_overall = baseline.get("overall_score", 0.0)
    current_overall = round(current_report.overall_score, 2)
    overall_change = round(current_overall - baseline_overall, 2)

    framework_changes: list[dict] = []
    total_new_gaps = 0
    total_resolved_gaps = 0

    for current_fw in current_report.framework_reports:
        fw_id = current_fw.framework_id.value
        baseline_fw = baseline_fw_map.get(fw_id)

        current_score = round(current_fw.overall_score, 2)
        current_gaps = _collect_all_gaps_from_report(current_fw)
        current_maturity = current_fw.overall_maturity.value

        if baseline_fw is not None:
            baseline_score = baseline_fw.get("overall_score", 0.0)
            baseline_gaps = _collect_all_gaps(baseline_fw)
            baseline_maturity = baseline_fw.get("overall_maturity", "")
        else:
            # Framework was not assessed in the baseline — treat as fresh
            baseline_score = 0.0
            baseline_gaps = set()
            baseline_maturity = ""

        change = round(current_score - baseline_score, 2)
        new_gaps = sorted(current_gaps - baseline_gaps)
        resolved_gaps = sorted(baseline_gaps - current_gaps)

        total_new_gaps += len(new_gaps)
        total_resolved_gaps += len(resolved_gaps)

        framework_changes.append({
            "framework_id": fw_id,
            "framework_name": current_fw.framework_name,
            "baseline_score": baseline_score,
            "current_score": current_score,
            "change": change,
            "trend": _determine_trend(change),
            "new_gaps": new_gaps,
            "resolved_gaps": resolved_gaps,
            "maturity_change": _maturity_change_label(
                baseline_maturity, current_maturity
            ),
        })

    return {
        "baseline_date": baseline.get("generated_at", ""),
        "current_date": current_report.generated_at.isoformat(),
        "overall_score_change": overall_change,
        "overall_trend": _determine_trend(overall_change),
        "framework_changes": framework_changes,
        "new_gaps_total": total_new_gaps,
        "resolved_gaps_total": total_resolved_gaps,
    }
