"""
Export modules for the AI Security Assessment Audit Architecture ToolPlatform.
Supports JSON, SARIF 2.1.0, and CSV output formats.
"""

import csv
import json
from datetime import datetime
from pathlib import Path

from .models import AssessmentReport, ComplianceStatus, RiskLevel, MaturityLevel


def _timestamp_suffix() -> str:
    """Return a YYYYMMDD_HHMMSS string for filenames."""
    return datetime.now().strftime("%Y%m%d_%H%M%S")


# ---------------------------------------------------------------------------
# JSON Export
# ---------------------------------------------------------------------------

def export_json(report: AssessmentReport, output_dir: Path) -> Path:
    """Export the full assessment report as a structured JSON file.

    Returns the Path to the written file.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    payload = {
        "tool": "AI Security Assessment Audit Architecture ToolPlatform",
        "version": "1.0.0",
        "generated_at": report.generated_at.isoformat(),
        "organization": report.organization,
        "assessor": report.assessor_name,
        "scope": report.scope_description,
        "mode": report.mode,
        "org_size": report.org_size,
        "overall_score": round(report.overall_score, 2),
        "overall_status": report.overall_status.value,
        "overall_maturity": report.overall_maturity.value,
        "framework_reports": [],
        "ai_bom": [],
        "risk_estimates": [],
        "architecture_recommendations": [],
    }

    # --- Framework reports ---------------------------------------------------
    for fr in report.framework_reports:
        fr_dict = {
            "framework_id": fr.framework_id.value,
            "framework_name": fr.framework_name,
            "framework_version": fr.framework_version,
            "overall_score": round(fr.overall_score, 2),
            "overall_status": fr.overall_status.value,
            "overall_maturity": fr.overall_maturity.value,
            "executive_summary": fr.executive_summary,
            "requirement_assessments": [],
        }

        for ra in fr.requirement_assessments:
            ra_dict = {
                "requirement_id": ra.requirement_id,
                "title": ra.title,
                "score": round(ra.score, 2),
                "status": ra.compliance_status.value,
                "risk_level": ra.risk_level.value,
                "maturity_level": ra.maturity_level.value,
                "control_assessments": [],
                "gaps": list(ra.gaps),
                "recommendations": list(ra.recommendations),
            }

            for ca in ra.control_assessments:
                ca_dict = {
                    "control_id": ca.control_id,
                    "title": ca.title,
                    "score": round(ca.score, 2),
                    "status": ca.compliance_status.value,
                    "maturity_level": ca.maturity_level.value,
                    "evidence": list(ca.evidence),
                    "gaps": list(ca.gaps),
                    "recommendations": list(ca.recommendations),
                }
                ra_dict["control_assessments"].append(ca_dict)

            fr_dict["requirement_assessments"].append(ra_dict)

        payload["framework_reports"].append(fr_dict)

    # --- AI BOM --------------------------------------------------------------
    for bom in report.ai_bom:
        payload["ai_bom"].append({
            "component_type": bom.component_type,
            "name": bom.name,
            "version": bom.version,
            "source": bom.source,
            "risk_notes": bom.risk_notes,
        })

    # --- Risk estimates ------------------------------------------------------
    for re_ in report.risk_estimates:
        payload["risk_estimates"].append({
            "finding_summary": re_.finding_summary,
            "loss_range_low": re_.loss_range_low,
            "loss_range_high": re_.loss_range_high,
            "frequency": re_.frequency,
            "rationale": re_.rationale,
        })

    # --- Architecture recommendations ----------------------------------------
    for ar in report.architecture_recommendations:
        payload["architecture_recommendations"].append({
            "layer": ar.layer,
            "component": ar.component,
            "priority": ar.priority,
            "description": ar.description,
            "addresses_gaps": list(ar.addresses_gaps),
            "implementation_effort": ar.implementation_effort,
        })

    filepath = output_dir / f"ai_security_report_{_timestamp_suffix()}.json"
    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)

    return filepath


# ---------------------------------------------------------------------------
# SARIF 2.1.0 Export
# ---------------------------------------------------------------------------

_STATUS_TO_SARIF_LEVEL = {
    ComplianceStatus.NON_COMPLIANT: "error",
    ComplianceStatus.PARTIALLY_COMPLIANT: "warning",
    ComplianceStatus.COMPLIANT: "note",
    ComplianceStatus.NOT_APPLICABLE: "none",
    ComplianceStatus.NOT_ASSESSED: "none",
}


def export_sarif(report: AssessmentReport, output_dir: Path) -> Path:
    """Export findings in OASIS SARIF 2.1.0 format.

    Each control becomes a rule; each gap becomes a result.
    Returns the Path to the written file.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    rules: list[dict] = []
    results: list[dict] = []
    rule_index_map: dict[str, int] = {}

    for fr in report.framework_reports:
        for ra in fr.requirement_assessments:
            for ca in ra.control_assessments:
                # Build a unique rule id scoped to framework + control
                rule_id = f"{fr.framework_id.value}/{ca.control_id}"

                if rule_id not in rule_index_map:
                    rule_index_map[rule_id] = len(rules)
                    rules.append({
                        "id": rule_id,
                        "name": ca.title,
                        "shortDescription": {
                            "text": ca.title,
                        },
                        "fullDescription": {
                            "text": (
                                f"[{fr.framework_name}] {ra.requirement_id} — "
                                f"{ra.title}: {ca.title}"
                            ),
                        },
                        "defaultConfiguration": {
                            "level": _STATUS_TO_SARIF_LEVEL.get(
                                ca.compliance_status, "none"
                            ),
                        },
                        "properties": {
                            "framework": fr.framework_name,
                            "requirement": ra.requirement_id,
                            "score": round(ca.score, 2),
                            "maturity": ca.maturity_level.value,
                        },
                    })

                rule_idx = rule_index_map[rule_id]
                sarif_level = _STATUS_TO_SARIF_LEVEL.get(
                    ca.compliance_status, "none"
                )

                # Emit one result per gap
                for gap in ca.gaps:
                    results.append({
                        "ruleId": rule_id,
                        "ruleIndex": rule_idx,
                        "level": sarif_level,
                        "message": {
                            "text": gap,
                        },
                        "properties": {
                            "risk_level": ra.risk_level.value,
                            "recommendations": list(ca.recommendations),
                        },
                    })

            # Also emit results for requirement-level gaps not tied to a
            # specific control (orphan gaps).
            control_gap_texts = set()
            for ca in ra.control_assessments:
                control_gap_texts.update(ca.gaps)

            for gap in ra.gaps:
                if gap in control_gap_texts:
                    continue  # already reported at control level

                # Use a requirement-level rule id
                req_rule_id = f"{fr.framework_id.value}/{ra.requirement_id}"
                if req_rule_id not in rule_index_map:
                    rule_index_map[req_rule_id] = len(rules)
                    rules.append({
                        "id": req_rule_id,
                        "name": ra.title,
                        "shortDescription": {
                            "text": ra.title,
                        },
                        "fullDescription": {
                            "text": (
                                f"[{fr.framework_name}] {ra.requirement_id} — "
                                f"{ra.title}"
                            ),
                        },
                        "defaultConfiguration": {
                            "level": _STATUS_TO_SARIF_LEVEL.get(
                                ra.compliance_status, "none"
                            ),
                        },
                        "properties": {
                            "framework": fr.framework_name,
                            "requirement": ra.requirement_id,
                            "score": round(ra.score, 2),
                            "maturity": ra.maturity_level.value,
                        },
                    })

                results.append({
                    "ruleId": req_rule_id,
                    "ruleIndex": rule_index_map[req_rule_id],
                    "level": _STATUS_TO_SARIF_LEVEL.get(
                        ra.compliance_status, "none"
                    ),
                    "message": {
                        "text": gap,
                    },
                    "properties": {
                        "risk_level": ra.risk_level.value,
                        "recommendations": list(ra.recommendations),
                    },
                })

    sarif_doc = {
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
            "main/sarif-2.1/schema/sarif-schema-2.1.0.json"
        ),
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AI Security Assessment ToolPlatform",
                        "version": "1.0.0",
                        "informationUri": "",
                        "rules": rules,
                    },
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": report.generated_at.isoformat(),
                    },
                ],
            },
        ],
    }

    filepath = output_dir / f"ai_security_report_{_timestamp_suffix()}.sarif"
    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(sarif_doc, fh, indent=2, ensure_ascii=False)

    return filepath


# ---------------------------------------------------------------------------
# CSV Export
# ---------------------------------------------------------------------------

_CSV_COLUMNS = [
    "Framework",
    "Requirement ID",
    "Requirement Title",
    "Control ID",
    "Control Title",
    "Score",
    "Status",
    "Maturity",
    "Risk Level",
    "Gaps",
    "Recommendations",
]


def export_csv(report: AssessmentReport, output_dir: Path) -> Path:
    """Export a flat CSV with one row per control assessment.

    Returns the Path to the written file.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    filepath = output_dir / f"ai_security_report_{_timestamp_suffix()}.csv"

    with open(filepath, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(_CSV_COLUMNS)

        for fr in report.framework_reports:
            for ra in fr.requirement_assessments:
                for ca in ra.control_assessments:
                    writer.writerow([
                        fr.framework_name,
                        ra.requirement_id,
                        ra.title,
                        ca.control_id,
                        ca.title,
                        round(ca.score, 2),
                        ca.compliance_status.value,
                        ca.maturity_level.value,
                        ra.risk_level.value,
                        "; ".join(ca.gaps),
                        "; ".join(ca.recommendations),
                    ])

    return filepath
