"""
Architecture Builder -- generates architecture recommendations and an inline
SVG diagram from a completed AssessmentReport.

Consumes per-control ``architecture_layer`` metadata defined in framework
ControlDefinitions and maps them to eight canonical security layers.
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from .models import (
    AssessmentReport,
    ArchitectureRecommendation,
    ComplianceStatus,
    RiskLevel,
)
from .frameworks.base import ControlDefinition, FrameworkPlugin
from .frameworks import REGISTRY

# ---------------------------------------------------------------------------
# Canonical architecture layers (bottom-up)
# ---------------------------------------------------------------------------

LAYERS: List[Tuple[int, str]] = [
    (1, "Infrastructure"),
    (2, "Runtime"),
    (3, "Data"),
    (4, "Model"),
    (5, "Agent Core"),
    (6, "Tool Integration"),
    (7, "Policy / Guardrails"),
    (8, "Human Oversight"),
]

_LAYER_NAMES = [name for _, name in LAYERS]

# Short descriptions used when generating recommendations.
_LAYER_DESCRIPTIONS: Dict[str, str] = {
    "Infrastructure":       "Compute, network segmentation, isolation boundaries",
    "Runtime":              "Sandboxes, MicroVMs, container hardening",
    "Data":                 "Vector DBs, training-data pipelines, RAG store controls",
    "Model":                "Foundation models, fine-tuned weights, model signing",
    "Agent Core":           "Reasoning engine, planning, memory management",
    "Tool Integration":     "MCP security gateway, function-call authorization, API controls",
    "Policy / Guardrails":  "Input/output filtering, rate limiting, content moderation",
    "Human Oversight":      "Approval loops, kill switches, real-time monitoring",
}

# Mapping from free-form architecture_layer strings used in framework plugins
# to canonical layer names.  Keys are lower-cased for matching.
_LAYER_ALIASES: Dict[str, str] = {
    # direct matches
    "infrastructure":           "Infrastructure",
    "infrastructure layer":     "Infrastructure",
    "runtime":                  "Runtime",
    "runtime layer":            "Runtime",
    "data":                     "Data",
    "data layer":               "Data",
    "data operations layer":    "Data",
    "data & model layer":       "Data",
    "model":                    "Model",
    "model layer":              "Model",
    "foundation model layer":   "Model",
    "modelops":                 "Model",
    "agent core":               "Agent Core",
    "agent core layer":         "Agent Core",
    "agent layer":              "Agent Core",
    "tool integration":         "Tool Integration",
    "tool integration layer":   "Tool Integration",
    "tool layer":               "Tool Integration",
    "policy / guardrails":      "Policy / Guardrails",
    "policy":                   "Policy / Guardrails",
    "guardrails":               "Policy / Guardrails",
    "guardrails layer":         "Policy / Guardrails",
    "input/output layer":       "Policy / Guardrails",
    "human oversight":          "Human Oversight",
    "human oversight layer":    "Human Oversight",
    "monitoring":               "Human Oversight",
    "monitoring layer":         "Human Oversight",
    "observability":            "Human Oversight",
    # governance-oriented labels common in ISO 42001 / EU AI Act
    "governance":               "Policy / Guardrails",
    "governance layer":         "Policy / Guardrails",
    "risk management layer":    "Policy / Guardrails",
    "security layer":           "Infrastructure",
    "explainability":           "Human Oversight",
    "explainability layer":     "Human Oversight",
    "deployment layer":         "Runtime",
    "supply chain layer":       "Model",
}

# Priority ordering for sorting (lower index = higher priority).
_PRIORITY_ORDER = {
    "Critical": 0,
    "High":     1,
    "Medium":   2,
    "Low":      3,
}

# Effort heuristic based on risk level.
_EFFORT_MAP = {
    RiskLevel.CRITICAL: "Days",
    RiskLevel.HIGH:     "Weeks",
    RiskLevel.MEDIUM:   "Weeks",
    RiskLevel.LOW:      "Months",
    RiskLevel.INFO:     "Months",
}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _resolve_layer(raw: str) -> str:
    """Map a free-form architecture_layer string to one of the 8 canonical layers."""
    key = raw.strip().lower()
    if key in _LAYER_ALIASES:
        return _LAYER_ALIASES[key]
    # Fuzzy fallback: check if any canonical name appears as a substring.
    for canonical in _LAYER_NAMES:
        if canonical.lower() in key:
            return canonical
    return ""


def _build_control_layer_index() -> Dict[str, str]:
    """Return {control_id: canonical_layer} for every control across all frameworks."""
    index: Dict[str, str] = {}
    for plugin in REGISTRY.values():
        for req in plugin.get_requirements():
            for ctrl in req.controls:
                if ctrl.architecture_layer:
                    layer = _resolve_layer(ctrl.architecture_layer)
                    if layer:
                        index[ctrl.control_id] = layer
    return index


def _risk_to_priority(risk: RiskLevel) -> str:
    return risk.value  # "Critical", "High", "Medium", "Low", "Informational"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def build_architecture(report: AssessmentReport) -> List[ArchitectureRecommendation]:
    """Analyse an AssessmentReport and return architecture recommendations
    for every non-compliant or partially-compliant control that has a known
    architecture layer.

    Recommendations are deduplicated per layer and sorted by priority.
    """

    ctrl_layer_idx = _build_control_layer_index()

    # Collect gaps grouped by layer.
    # Key: canonical layer name
    # Value: list of (control_id, control_title, risk_level, gaps, recs)
    layer_gaps: Dict[str, List[Tuple[str, str, RiskLevel, List[str], List[str]]]] = {
        name: [] for name in _LAYER_NAMES
    }

    for fr in report.framework_reports:
        for req in fr.requirement_assessments:
            for ctrl in req.control_assessments:
                # Only consider non-compliant / partially-compliant controls.
                if ctrl.compliance_status not in (
                    ComplianceStatus.NON_COMPLIANT,
                    ComplianceStatus.PARTIALLY_COMPLIANT,
                ):
                    continue

                layer = ctrl_layer_idx.get(ctrl.control_id, "")
                if not layer:
                    continue

                layer_gaps[layer].append((
                    ctrl.control_id,
                    ctrl.title,
                    req.risk_level,
                    ctrl.gaps,
                    ctrl.recommendations,
                ))

    recommendations: List[ArchitectureRecommendation] = []

    for layer_name in _LAYER_NAMES:
        entries = layer_gaps[layer_name]
        if not entries:
            continue

        # Determine highest risk across entries in this layer.
        highest_risk = max(
            entries,
            key=lambda e: _PRIORITY_ORDER.get(e[2].value, 99),
        )
        # Actually we want the *lowest* priority-order number (most urgent).
        best_risk = min(
            (e[2] for e in entries),
            key=lambda r: _PRIORITY_ORDER.get(r.value, 99),
        )

        control_ids = [e[0] for e in entries]
        # Aggregate descriptions from gaps and recommendations.
        desc_parts: List[str] = []
        for _, title, _, gaps, recs in entries:
            if gaps:
                desc_parts.append(f"Gap in {title}: {gaps[0]}")
            elif recs:
                desc_parts.append(f"Recommendation for {title}: {recs[0]}")
            else:
                desc_parts.append(f"Address non-compliance in {title}")

        # Cap description length.
        description = "; ".join(desc_parts[:5])
        if len(entries) > 5:
            description += f" (+{len(entries) - 5} more)"

        priority = _risk_to_priority(best_risk)
        if priority == "Informational":
            priority = "Low"

        rec = ArchitectureRecommendation(
            layer=f"{layer_name} Layer",
            component=f"{layer_name} Security Controls",
            priority=priority,
            description=description,
            addresses_gaps=control_ids,
            implementation_effort=_EFFORT_MAP.get(best_risk, "Weeks"),
        )
        recommendations.append(rec)

    # Sort: Critical first, then High, Medium, Low.
    recommendations.sort(key=lambda r: _PRIORITY_ORDER.get(r.priority, 99))

    return recommendations


# ---------------------------------------------------------------------------
# SVG generation
# ---------------------------------------------------------------------------

def _layer_score(
    layer_name: str,
    report: AssessmentReport,
    ctrl_layer_idx: Dict[str, str],
) -> float:
    """Compute the average control score for a given canonical layer.
    Returns -1.0 if no controls mapped to this layer.
    """
    scores: List[float] = []
    for fr in report.framework_reports:
        for req in fr.requirement_assessments:
            for ctrl in req.control_assessments:
                if ctrl_layer_idx.get(ctrl.control_id) == layer_name:
                    scores.append(ctrl.score)
    if not scores:
        return -1.0
    return sum(scores) / len(scores)


def _score_color(score: float) -> str:
    """Return hex colour for a layer bar based on its average score."""
    if score < 0:
        return "#374151"   # Gray -- no data
    if score >= 85:
        return "#10B981"   # Green
    if score >= 60:
        return "#F59E0B"   # Yellow
    return "#EF4444"       # Red


def generate_architecture_svg(
    report: AssessmentReport,
    recommendations: List[ArchitectureRecommendation],
) -> str:
    """Return an inline SVG string (~400x700 px) showing the 8-layer stack.

    Each layer is a rounded rectangle colour-coded by its average control
    score.  Layer names are on the left; score percentages on the right.
    """

    ctrl_layer_idx = _build_control_layer_index()

    width = 400
    total_height = 700
    margin_top = 40
    margin_bottom = 20
    margin_x = 20
    bar_spacing = 8
    num_layers = len(LAYERS)
    usable_height = total_height - margin_top - margin_bottom
    bar_height = (usable_height - (num_layers - 1) * bar_spacing) / num_layers
    bar_width = width - 2 * margin_x
    corner_radius = 8

    # Build layer data (top-down in SVG = layer 8 at top, layer 1 at bottom).
    layer_data: List[Tuple[str, float, str]] = []
    for _idx, name in reversed(LAYERS):
        score = _layer_score(name, report, ctrl_layer_idx)
        color = _score_color(score)
        layer_data.append((name, score, color))

    # Assemble SVG.
    lines: List[str] = []
    lines.append(
        f'<svg xmlns="http://www.w3.org/2000/svg" '
        f'viewBox="0 0 {width} {total_height}" '
        f'width="{width}" height="{total_height}">'
    )
    # Background.
    lines.append(
        f'  <rect width="{width}" height="{total_height}" '
        f'rx="12" fill="#0A0A0A"/>'
    )
    # Title.
    lines.append(
        f'  <text x="{width // 2}" y="28" '
        f'text-anchor="middle" fill="#FF4500" '
        f'font-family="Arial,sans-serif" font-size="16" font-weight="bold">'
        f'AI Security Architecture Layers</text>'
    )

    y = margin_top
    for name, score, color in layer_data:
        # Bar.
        lines.append(
            f'  <rect x="{margin_x}" y="{y:.1f}" '
            f'width="{bar_width}" height="{bar_height:.1f}" '
            f'rx="{corner_radius}" fill="{color}" '
            f'stroke="#FF4500" stroke-width="1.5" opacity="0.9"/>'
        )
        # Layer name (left).
        text_y = y + bar_height / 2 + 5
        lines.append(
            f'  <text x="{margin_x + 12}" y="{text_y:.1f}" '
            f'fill="#FFFFFF" font-family="Arial,sans-serif" '
            f'font-size="13" font-weight="bold">{name}</text>'
        )
        # Score (right).
        score_text = f"{score:.0f}%" if score >= 0 else "N/A"
        lines.append(
            f'  <text x="{width - margin_x - 12}" y="{text_y:.1f}" '
            f'text-anchor="end" fill="#FF4500" '
            f'font-family="Arial,sans-serif" font-size="13" '
            f'font-weight="bold">{score_text}</text>'
        )
        y += bar_height + bar_spacing

    lines.append('</svg>')
    return "\n".join(lines)
