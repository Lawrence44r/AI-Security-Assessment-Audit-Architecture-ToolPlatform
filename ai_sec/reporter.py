"""
Reporter -- generates a self-contained HTML report for AI Security assessments.
Dark theme, inline CSS/JS/SVG, no external dependencies.
"""

from __future__ import annotations

import html
import math
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from .models import (
    AssessmentReport, FrameworkReport, RequirementAssessment,
    ControlAssessment, ComplianceStatus, RiskLevel, MaturityLevel,
    AIBomComponent, ArchitectureRecommendation, RiskEstimate,
)


# ---------------------------------------------------------------------------
# Color constants
# ---------------------------------------------------------------------------

_FW_COLORS = {
    "nist_ai_rmf":    "#FF4500",
    "owasp_llm":      "#E74C3C",
    "owasp_agentic":  "#F97316",
    "mitre_atlas":    "#A855F7",
    "iso_42001":      "#6366F1",
    "eu_ai_act":      "#0EA5E9",
    "maestro":        "#FF6A33",
    "ai_trism":       "#3B82F6",
    "strata8":        "#10B981",
}

_STATUS_COLORS = {
    ComplianceStatus.COMPLIANT:           "#10B981",
    ComplianceStatus.PARTIALLY_COMPLIANT: "#F59E0B",
    ComplianceStatus.NON_COMPLIANT:       "#EF4444",
    ComplianceStatus.NOT_APPLICABLE:      "#6B7280",
    ComplianceStatus.NOT_ASSESSED:        "#6B7280",
}

_RISK_COLORS = {
    RiskLevel.CRITICAL: "#EF4444",
    RiskLevel.HIGH:     "#F97316",
    RiskLevel.MEDIUM:   "#F59E0B",
    RiskLevel.LOW:      "#10B981",
    RiskLevel.INFO:     "#6B7280",
}

_MATURITY_COLORS = {
    MaturityLevel.L1_INITIAL:    "#EF4444",
    MaturityLevel.L2_DEVELOPING: "#F59E0B",
    MaturityLevel.L3_DEFINED:    "#3B82F6",
    MaturityLevel.L4_MANAGED:    "#10B981",
    MaturityLevel.L5_OPTIMIZING: "#06B6D4",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _e(text) -> str:
    """HTML-escape a string."""
    return html.escape(str(text), quote=True)


def _status_badge(status: ComplianceStatus) -> str:
    color = _STATUS_COLORS.get(status, "#6B7280")
    return (f'<span class="badge" style="background:{color}20;color:{color};'
            f'border:1px solid {color}40;">{_e(status.value)}</span>')


def _risk_badge(risk: RiskLevel) -> str:
    color = _RISK_COLORS.get(risk, "#6B7280")
    return (f'<span class="badge" style="background:{color}20;color:{color};'
            f'border:1px solid {color}40;">{_e(risk.value)}</span>')


def _maturity_badge(maturity: MaturityLevel) -> str:
    color = _MATURITY_COLORS.get(maturity, "#6B7280")
    return (f'<span class="badge" style="background:{color}20;color:{color};'
            f'border:1px solid {color}40;">{_e(maturity.value)}</span>')


def _score_bar(score: float) -> str:
    pct = max(0.0, min(100.0, score))
    if pct >= 85:
        c1, c2 = "#10B981", "#06B6D4"
    elif pct >= 60:
        c1, c2 = "#F59E0B", "#F97316"
    else:
        c1, c2 = "#EF4444", "#F97316"
    return (
        f'<div class="score-bar-wrap">'
        f'  <div class="score-bar-fill" style="width:{pct:.0f}%;'
        f'background:linear-gradient(90deg,{c1},{c2});"></div>'
        f'  <span class="score-label">{pct:.0f}%</span>'
        f'</div>'
    )


def _score_color(score: float) -> str:
    if score >= 85:
        return "#10B981"
    if score >= 60:
        return "#F59E0B"
    return "#EF4444"


def _donut_svg(score: float, size: int = 120, stroke: int = 14) -> str:
    """Generate an inline SVG donut chart."""
    pct = max(0.0, min(100.0, score))
    color = _score_color(pct)
    r = (size - stroke) / 2
    cx = cy = size / 2
    circ = 2 * math.pi * r
    dash = circ * pct / 100
    gap = circ - dash
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 {size} {size}">'
        f'  <circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
        f'stroke="#2A2A2A" stroke-width="{stroke}"/>'
        f'  <circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
        f'stroke="{color}" stroke-width="{stroke}" '
        f'stroke-dasharray="{dash:.1f} {gap:.1f}" '
        f'stroke-linecap="round" '
        f'transform="rotate(-90 {cx} {cy})"/>'
        f'  <text x="{cx}" y="{cy - 6}" text-anchor="middle" '
        f'fill="{color}" font-size="{size // 4}px" font-weight="700">{pct:.0f}</text>'
        f'  <text x="{cx}" y="{cy + 12}" text-anchor="middle" '
        f'fill="#9CA3AF" font-size="{size // 10}px">/ 100</text>'
        f'</svg>'
    )


def _radar_svg(frameworks: List[FrameworkReport], size: int = 400) -> str:
    """Generate an SVG radar/spider chart."""
    n = len(frameworks)
    if n < 3:
        return ""
    cx = cy = size / 2
    max_r = size / 2 - 50
    lines = [
        f'<svg width="{size}" height="{size}" viewBox="0 0 {size} {size}" '
        f'style="display:block;margin:0 auto;">',
    ]
    # Gridlines at 25, 50, 75, 100
    for level in (25, 50, 75, 100):
        r = max_r * level / 100
        pts = []
        for i in range(n):
            angle = (2 * math.pi * i / n) - math.pi / 2
            pts.append(f"{cx + r * math.cos(angle):.1f},{cy + r * math.sin(angle):.1f}")
        lines.append(
            f'  <polygon points="{" ".join(pts)}" fill="none" '
            f'stroke="#333" stroke-width="0.5"/>'
        )
        # Grid label
        label_x = cx + 4
        label_y = cy - r - 2
        lines.append(
            f'  <text x="{label_x:.1f}" y="{label_y:.1f}" fill="#555" '
            f'font-size="10" text-anchor="start">{level}</text>'
        )
    # Axis lines
    for i in range(n):
        angle = (2 * math.pi * i / n) - math.pi / 2
        ex = cx + max_r * math.cos(angle)
        ey = cy + max_r * math.sin(angle)
        lines.append(
            f'  <line x1="{cx}" y1="{cy}" x2="{ex:.1f}" y2="{ey:.1f}" '
            f'stroke="#333" stroke-width="0.5"/>'
        )
    # Data polygon
    data_pts = []
    for i, fr in enumerate(frameworks):
        angle = (2 * math.pi * i / n) - math.pi / 2
        r = max_r * max(0, min(100, fr.overall_score)) / 100
        data_pts.append(f"{cx + r * math.cos(angle):.1f},{cy + r * math.sin(angle):.1f}")
    lines.append(
        f'  <polygon points="{" ".join(data_pts)}" '
        f'fill="#FF450030" stroke="#FF4500" stroke-width="2"/>'
    )
    # Data dots and labels
    for i, fr in enumerate(frameworks):
        angle = (2 * math.pi * i / n) - math.pi / 2
        r = max_r * max(0, min(100, fr.overall_score)) / 100
        dx = cx + r * math.cos(angle)
        dy = cy + r * math.sin(angle)
        color = _FW_COLORS.get(fr.framework_id.value, "#FF4500")
        lines.append(
            f'  <circle cx="{dx:.1f}" cy="{dy:.1f}" r="4" fill="{color}"/>'
        )
        # Label placement
        label_r = max_r + 20
        lx = cx + label_r * math.cos(angle)
        ly = cy + label_r * math.sin(angle)
        anchor = "middle"
        if math.cos(angle) > 0.3:
            anchor = "start"
        elif math.cos(angle) < -0.3:
            anchor = "end"
        name = fr.framework_name
        if len(name) > 18:
            name = name[:16] + ".."
        lines.append(
            f'  <text x="{lx:.1f}" y="{ly:.1f}" fill="#E0E0E0" '
            f'font-size="11" text-anchor="{anchor}" dominant-baseline="central">'
            f'{_e(name)}</text>'
        )
    lines.append('</svg>')
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CSS
# ---------------------------------------------------------------------------

_CSS = """
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 14px; line-height: 1.6;
    background: #0A0A0A; color: #E0E0E0;
}
a { color: #FF4500; text-decoration: none; }
a:hover { text-decoration: underline; color: #FF6A33; }

/* Layout */
.layout { display: flex; min-height: 100vh; }
.sidebar {
    width: 260px; min-height: 100vh; background: #111111; color: #9CA3AF;
    position: sticky; top: 0; align-self: flex-start; padding: 0;
    flex-shrink: 0; border-right: 1px solid #222;
}
.sidebar-header {
    background: #0A0A0A; padding: 20px 16px 16px;
    border-bottom: 1px solid #222;
}
.sidebar-header h1 { font-size: 16px; color: #FF4500; margin-bottom: 2px; letter-spacing: 0.06em; }
.sidebar-header .org { font-size: 12px; color: #9CA3AF; }
.sidebar-nav { padding: 12px 0; }
.sidebar-nav a {
    display: flex; align-items: center; gap: 8px;
    padding: 8px 16px; color: #9CA3AF;
    font-size: 13px; border-left: 3px solid transparent;
    transition: all 0.15s;
}
.sidebar-nav a:hover, .sidebar-nav a.active {
    background: #1A1A1A; color: #E0E0E0; border-left-color: #FF4500;
    text-decoration: none;
}
.sidebar-nav .nav-section {
    font-size: 10px; font-weight: 700; color: #555;
    text-transform: uppercase; letter-spacing: 0.1em;
    padding: 14px 16px 4px;
}
.fw-dot {
    width: 8px; height: 8px; border-radius: 50%; display: inline-block; flex-shrink: 0;
}
.content { flex: 1; padding: 24px 32px; min-width: 0; max-width: 1200px; }

/* Cards */
.card {
    background: #1A1A1A; border-radius: 10px; padding: 24px;
    margin-bottom: 20px; border: 1px solid #222;
    transition: box-shadow 0.2s;
}
.card:hover { box-shadow: 0 4px 20px rgba(0,0,0,.3); }
.card-title {
    font-size: 16px; font-weight: 600; margin-bottom: 14px; color: #E0E0E0;
}
.card-sm { padding: 16px 20px; }

/* Badges */
.badge {
    display: inline-block; padding: 2px 10px; border-radius: 12px;
    font-size: 11px; font-weight: 600; white-space: nowrap;
}

/* Score bar */
.score-bar-wrap {
    background: #2A2A2A; border-radius: 4px; height: 14px;
    position: relative; overflow: visible; min-width: 80px;
}
.score-bar-fill { height: 100%; border-radius: 4px; transition: width 0.4s ease; }
.score-label {
    position: absolute; right: -44px; top: -1px;
    font-size: 12px; font-weight: 600; color: #9CA3AF;
}

/* Framework score cards grid */
.fw-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 16px; margin-bottom: 24px; }
.fw-score-card {
    background: #1A1A1A; border-radius: 10px; padding: 20px;
    border: 1px solid #222; text-align: center;
    border-left: 4px solid #444; transition: transform 0.15s, box-shadow 0.15s;
}
.fw-score-card:hover { transform: translateY(-2px); box-shadow: 0 6px 20px rgba(0,0,0,.4); }
.fw-score-card h3 { font-size: 13px; font-weight: 600; color: #9CA3AF; margin-bottom: 12px; }
.fw-counts { display: flex; justify-content: space-around; margin-top: 12px; font-size: 12px; }
.fw-counts .ct { text-align: center; }
.fw-counts .ct-n { font-weight: 700; font-size: 16px; }
.fw-counts .ct-l { color: #555; font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em; }

/* Tabs */
.tab-bar {
    display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 20px;
    border-bottom: 2px solid #222; padding-bottom: 0;
}
.tab-btn {
    padding: 8px 18px; border-radius: 6px 6px 0 0;
    border: 1px solid #333; border-bottom: 0;
    background: #111; cursor: pointer;
    font-size: 12px; font-weight: 600; color: #9CA3AF;
    margin-bottom: -2px; transition: all 0.15s;
}
.tab-btn:hover { background: #1A1A1A; color: #E0E0E0; }
.tab-btn.active { background: #1A1A1A; color: #E0E0E0; border-bottom: 2px solid #1A1A1A; }
.tab-pane { display: none; }
.tab-pane.active { display: block; }

/* Requirement sections */
.req-header {
    display: flex; align-items: center; gap: 12px; cursor: pointer;
    padding: 12px 16px; background: #111; border-radius: 6px;
    margin-bottom: 6px; user-select: none; transition: background 0.15s;
}
.req-header:hover { background: #1A1A1A; }
.req-id { font-size: 12px; font-weight: 700; color: #FF4500; min-width: 80px; font-family: monospace; }
.req-title { flex: 1; font-weight: 600; font-size: 13px; color: #E0E0E0; }
.req-score { min-width: 140px; }
details > summary { list-style: none; }
details > summary::-webkit-details-marker { display: none; }
details[open] .req-header {
    background: #1A1A1A; border-bottom-left-radius: 0; border-bottom-right-radius: 0;
    border-left: 3px solid #FF4500;
}
.req-body {
    padding: 16px; border: 1px solid #222; border-top: 0;
    border-radius: 0 0 6px 6px; margin-bottom: 12px; background: #141414;
}

/* Tables */
table { width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 13px; }
th {
    background: #111; font-weight: 600; text-align: left;
    padding: 10px 12px; border-bottom: 2px solid #333; color: #9CA3AF;
    font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em;
}
td { padding: 8px 12px; border-bottom: 1px solid #1A1A1A; vertical-align: top; color: #E0E0E0; }
tr:hover td { background: #1A1A1A; }
.num { font-family: "SF Mono", "Cascadia Code", Consolas, monospace; }

/* Gaps and recommendations */
.gap-list { list-style: none; padding: 0; }
.gap-item {
    padding: 8px 12px; margin: 4px 0; border-radius: 4px;
    border-left: 3px solid #EF4444; background: #1C1111; font-size: 13px; color: #E0E0E0;
}
.rec-item {
    padding: 8px 12px; margin: 4px 0; border-radius: 4px;
    border-left: 3px solid #3B82F6; background: #111118; font-size: 13px; color: #E0E0E0;
}

/* Section labels */
.section-label {
    font-size: 11px; font-weight: 700; color: #555;
    text-transform: uppercase; letter-spacing: 0.08em; margin: 18px 0 6px;
}

/* Stat row */
.stat-row { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 16px; }
.stat-box {
    text-align: center; padding: 14px 16px; border-radius: 8px; flex: 1 1 100px;
    min-width: 100px; background: #111; border: 1px solid #222;
}
.stat-box .stat-n { font-size: 26px; font-weight: 700; color: #E0E0E0; }
.stat-box .stat-l { font-size: 10px; color: #555; font-weight: 600; text-transform: uppercase; }

/* Artifact pills */
.pill { display: inline-block; padding: 1px 8px; border-radius: 8px; font-size: 11px; font-weight: 600; }
.pill-policy  { background: #0EA5E920; color: #0EA5E9; }
.pill-config  { background: #10B98120; color: #10B981; }
.pill-log     { background: #F59E0B20; color: #F59E0B; }
.pill-diagram { background: #A855F720; color: #A855F7; }
.pill-model   { background: #EF444420; color: #EF4444; }
.pill-data    { background: #3B82F620; color: #3B82F6; }
.pill-other   { background: #6B728020; color: #6B7280; }

/* Risk table rows */
.risk-critical td { border-left: 3px solid #EF4444; }
.risk-high td     { border-left: 3px solid #F97316; }
.risk-medium td   { border-left: 3px solid #F59E0B; }

/* Architecture */
.arch-placeholder {
    background: #111; border: 2px dashed #333; border-radius: 10px;
    padding: 40px; text-align: center; color: #555; margin-bottom: 16px;
}

/* Print */
@media print {
    body { background: #fff; color: #000; }
    .sidebar { display: none !important; }
    .content { padding: 0; }
    .card { background: #fff; border: 1px solid #ccc; box-shadow: none; }
    details[open] .req-body { display: block !important; }
    .tab-pane { display: block !important; }
    .tab-bar { display: none; }
    table, th, td { border: 1px solid #ccc; }
    th { background: #f5f5f5; color: #333; }
    td { color: #333; }
    .score-bar-wrap { background: #e5e5e5; }
    .req-header { background: #f5f5f5; }
    .req-body { background: #fff; }
    .gap-item { background: #fff5f5; }
    .rec-item { background: #f0f7ff; }
}
"""


# ---------------------------------------------------------------------------
# JavaScript
# ---------------------------------------------------------------------------

_JS = """
function showTab(fwId) {
    document.querySelectorAll('.tab-pane').forEach(function(p) { p.classList.remove('active'); });
    document.querySelectorAll('.tab-btn').forEach(function(b) { b.classList.remove('active'); });
    var pane = document.getElementById('fw-' + fwId);
    var btn  = document.getElementById('btn-' + fwId);
    if (pane) pane.classList.add('active');
    if (btn)  btn.classList.add('active');
}
window.addEventListener('DOMContentLoaded', function() {
    var first = document.querySelector('.tab-btn');
    if (first) first.click();
    // Sidebar active highlight on scroll
    var sections = document.querySelectorAll('[id]');
    var navLinks = document.querySelectorAll('.sidebar-nav a[href^="#"]');
    window.addEventListener('scroll', function() {
        var scrollY = window.scrollY + 100;
        sections.forEach(function(section) {
            if (section.offsetTop <= scrollY && section.offsetTop + section.offsetHeight > scrollY) {
                navLinks.forEach(function(link) {
                    link.classList.remove('active');
                    if (link.getAttribute('href') === '#' + section.id) {
                        link.classList.add('active');
                    }
                });
            }
        });
    });
});
"""


# ---------------------------------------------------------------------------
# Reporter class
# ---------------------------------------------------------------------------

class Reporter:

    def __init__(self, output_dir: Path = Path(".")):
        self._output_dir = Path(output_dir)

    def generate(self, report: AssessmentReport) -> Path:
        ts = report.generated_at.strftime("%Y%m%d_%H%M%S")
        filename = self._output_dir / f"ai_security_report_{ts}.html"
        html_content = self._render(report)
        filename.write_text(html_content, encoding="utf-8")
        return filename

    # ------------------------------------------------------------------
    # Top-level render
    # ------------------------------------------------------------------

    def _render(self, report: AssessmentReport) -> str:
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>AI Security Assessment — {_e(report.organization)}</title>
  <style>{_CSS}</style>
</head>
<body>
<div class="layout">
  {self._sidebar(report)}
  <main class="content">
    {self._header_card(report)}
    {self._executive_summary(report)}
    <div id="scores">
      <div class="card-title" style="margin-bottom:12px;">Framework Scores</div>
      {self._framework_score_cards(report)}
    </div>
    {self._radar_section(report)}
    <div id="frameworks">
      <div class="card-title" style="margin-bottom:12px;">Framework Details</div>
      {self._framework_tabs(report)}
    </div>
    {self._ai_bom_section(report)}
    {self._risk_estimates_section(report)}
    {self._architecture_section(report)}
    {self._artifact_appendix(report)}
  </main>
</div>
<script>{_JS}</script>
</body>
</html>"""

    # ------------------------------------------------------------------
    # Sidebar
    # ------------------------------------------------------------------

    def _sidebar(self, report: AssessmentReport) -> str:
        fw_links = ""
        for fr in report.framework_reports:
            fid = fr.framework_id.value
            color = _FW_COLORS.get(fid, "#666")
            fw_links += (
                f'<a href="javascript:void(0)" onclick="showTab(\'{fid}\')">'
                f'<span class="fw-dot" style="background:{color};"></span>'
                f'{_e(fr.framework_name)}</a>\n'
            )

        bom_link = ""
        if report.ai_bom:
            bom_link = '<a href="#ai-bom">AI Bill of Materials</a>'
        risk_link = ""
        if report.risk_estimates:
            risk_link = '<a href="#risk-estimates">Risk Estimates</a>'
        arch_link = ""
        if report.architecture_recommendations:
            arch_link = '<a href="#architecture">Architecture</a>'

        return f"""
<nav class="sidebar">
  <div class="sidebar-header">
    <h1>AI SEC ASSESS</h1>
    <div class="org">{_e(report.organization)}</div>
    <div class="org" style="margin-top:4px;font-size:11px;">
      {_e(report.generated_at.strftime("%d %b %Y %H:%M"))}
    </div>
  </div>
  <div class="sidebar-nav">
    <div class="nav-section">Overview</div>
    <a href="#overview">Executive Summary</a>
    <a href="#scores">Framework Scores</a>
    <a href="#radar">Radar Chart</a>
    <div class="nav-section">Frameworks</div>
    {fw_links}
    <div class="nav-section">Analysis</div>
    {bom_link}
    {risk_link}
    {arch_link}
    <div class="nav-section">Appendix</div>
    <a href="#artifacts">Artifact Inventory</a>
  </div>
</nav>"""

    # ------------------------------------------------------------------
    # Header card
    # ------------------------------------------------------------------

    def _header_card(self, report: AssessmentReport) -> str:
        score = report.overall_score
        color = _score_color(score)
        maturity = report.overall_maturity
        bom_count = len(report.ai_bom)
        artifact_count = len(report.artifacts_collected)

        return f"""
<div id="overview" class="card">
  <div style="display:flex;gap:28px;flex-wrap:wrap;align-items:flex-start;">
    <div style="flex:1;min-width:280px;">
      <div style="font-size:10px;color:#555;text-transform:uppercase;font-weight:700;letter-spacing:0.1em;margin-bottom:8px;">
        AI Security Assessment Report
      </div>
      <h2 style="font-size:22px;margin-bottom:6px;color:#E0E0E0;">{_e(report.organization)}</h2>
      <div style="color:#9CA3AF;margin-bottom:16px;font-size:13px;">{_e(report.scope_description)}</div>
      <div class="stat-row">
        <div class="stat-box">
          <div class="stat-n" style="color:{color};">{score:.0f}</div>
          <div class="stat-l">Overall Score</div>
        </div>
        <div class="stat-box">
          <div class="stat-n">{len(report.framework_reports)}</div>
          <div class="stat-l">Frameworks</div>
        </div>
        <div class="stat-box">
          <div class="stat-n">{artifact_count}</div>
          <div class="stat-l">Artifacts</div>
        </div>
        <div class="stat-box">
          <div class="stat-n">{bom_count}</div>
          <div class="stat-l">AI-BOM</div>
        </div>
      </div>
      <table style="font-size:13px;border:0;margin:0;">
        <tr><td style="padding:3px 0;color:#555;border:0;font-size:12px;">Assessor</td>
            <td style="padding:3px 12px;border:0;">{_e(report.assessor_name)}</td></tr>
        <tr><td style="padding:3px 0;color:#555;border:0;font-size:12px;">Date</td>
            <td style="padding:3px 12px;border:0;">{_e(report.generated_at.strftime('%B %d, %Y'))}</td></tr>
        <tr><td style="padding:3px 0;color:#555;border:0;font-size:12px;">Mode</td>
            <td style="padding:3px 12px;border:0;">{_e(report.mode)}</td></tr>
        <tr><td style="padding:3px 0;color:#555;border:0;font-size:12px;">Status</td>
            <td style="padding:3px 12px;border:0;">{_status_badge(report.overall_status)}</td></tr>
        <tr><td style="padding:3px 0;color:#555;border:0;font-size:12px;">Maturity</td>
            <td style="padding:3px 12px;border:0;">{_maturity_badge(maturity)}</td></tr>
      </table>
    </div>
    <div style="text-align:center;padding-top:16px;">
      {_donut_svg(score, size=120)}
      <div style="font-size:11px;color:#555;margin-top:4px;">Overall Score</div>
    </div>
  </div>
</div>"""

    # ------------------------------------------------------------------
    # Executive summary
    # ------------------------------------------------------------------

    def _executive_summary(self, report: AssessmentReport) -> str:
        score = report.overall_score
        maturity = report.overall_maturity
        fw_count = len(report.framework_reports)

        # Risk posture paragraph
        if score >= 85:
            posture = (f"The organization demonstrates a strong AI security posture with an overall score of "
                       f"{score:.0f}/100 across {fw_count} frameworks. Controls are well-established and risk "
                       f"exposure is low.")
        elif score >= 60:
            posture = (f"The organization shows a developing AI security posture with an overall score of "
                       f"{score:.0f}/100 across {fw_count} frameworks. While foundational controls exist, "
                       f"significant gaps require attention to reduce risk exposure.")
        else:
            posture = (f"The organization has significant AI security gaps with an overall score of "
                       f"{score:.0f}/100 across {fw_count} frameworks. Immediate action is required to "
                       f"address critical deficiencies and reduce risk exposure.")

        # Top 5 critical findings
        all_reqs = []
        for fr in report.framework_reports:
            for ra in fr.requirement_assessments:
                if ra.compliance_status in (ComplianceStatus.NON_COMPLIANT, ComplianceStatus.PARTIALLY_COMPLIANT):
                    all_reqs.append(ra)
        all_reqs.sort(key=lambda r: (0 if r.risk_level == RiskLevel.CRITICAL else
                                      1 if r.risk_level == RiskLevel.HIGH else
                                      2 if r.risk_level == RiskLevel.MEDIUM else 3, r.score))
        top5 = all_reqs[:5]
        findings_html = ""
        if top5:
            items = "".join(
                f'<li style="padding:6px 0;border-bottom:1px solid #222;">'
                f'<span style="color:#FF4500;font-weight:600;font-family:monospace;font-size:12px;">'
                f'{_e(r.requirement_id)}</span> '
                f'{_e(r.title)} '
                f'{_risk_badge(r.risk_level)} '
                f'{_status_badge(r.compliance_status)} '
                f'<span style="color:#555;font-size:12px;">({r.score:.0f}%)</span></li>'
                for r in top5
            )
            findings_html = f"""
<div class="section-label" style="margin-top:18px;">Top Critical Findings</div>
<ol style="padding-left:20px;margin:0;">{items}</ol>"""

        # Maturity description
        mat_descs = {
            MaturityLevel.L1_INITIAL: "Processes are ad hoc and reactive. AI security controls are informal or absent.",
            MaturityLevel.L2_DEVELOPING: "Basic AI security processes are being established but are not yet consistent.",
            MaturityLevel.L3_DEFINED: "AI security processes are documented, standardized, and integrated into operations.",
            MaturityLevel.L4_MANAGED: "AI security is measured, controlled, and continuously monitored with quantitative goals.",
            MaturityLevel.L5_OPTIMIZING: "AI security is continuously improved through proactive innovation and optimization.",
        }
        mat_desc = mat_descs.get(maturity, "")

        return f"""
<div class="card">
  <div class="card-title">Executive Summary</div>
  <p style="color:#9CA3AF;font-size:14px;line-height:1.7;margin-bottom:12px;">{_e(posture)}</p>
  {findings_html}
  <div class="section-label" style="margin-top:18px;">Maturity Assessment</div>
  <div style="display:flex;align-items:center;gap:12px;margin-top:6px;">
    {_maturity_badge(maturity)}
    <span style="color:#9CA3AF;font-size:13px;">{_e(mat_desc)}</span>
  </div>
</div>"""

    # ------------------------------------------------------------------
    # Framework score cards grid
    # ------------------------------------------------------------------

    def _framework_score_cards(self, report: AssessmentReport) -> str:
        cards = ""
        for fr in report.framework_reports:
            fid = fr.framework_id.value
            color = _FW_COLORS.get(fid, "#666")
            cards += f"""
<div class="fw-score-card" style="border-left-color:{color};">
  <h3>{_e(fr.framework_name)}</h3>
  {_donut_svg(fr.overall_score, size=80, stroke=10)}
  <div style="margin-top:8px;">
    {_maturity_badge(fr.overall_maturity)}
  </div>
  <div class="fw-counts">
    <div class="ct"><div class="ct-n" style="color:#10B981;">{fr.compliant_count}</div><div class="ct-l">Pass</div></div>
    <div class="ct"><div class="ct-n" style="color:#F59E0B;">{fr.partial_count}</div><div class="ct-l">Partial</div></div>
    <div class="ct"><div class="ct-n" style="color:#EF4444;">{fr.non_compliant_count}</div><div class="ct-l">Fail</div></div>
  </div>
</div>"""
        return f'<div class="fw-grid">{cards}</div>'

    # ------------------------------------------------------------------
    # Radar chart section
    # ------------------------------------------------------------------

    def _radar_section(self, report: AssessmentReport) -> str:
        if len(report.framework_reports) < 3:
            return ""
        radar = _radar_svg(report.framework_reports, size=420)
        return f"""
<div id="radar" class="card" style="text-align:center;">
  <div class="card-title" style="text-align:left;">Framework Coverage Radar</div>
  {radar}
</div>"""

    # ------------------------------------------------------------------
    # Framework tabs
    # ------------------------------------------------------------------

    def _framework_tabs(self, report: AssessmentReport) -> str:
        tab_buttons = ""
        tab_panes = ""

        for fr in report.framework_reports:
            fid = fr.framework_id.value
            color = _FW_COLORS.get(fid, "#666")
            tab_buttons += (
                f'<button id="btn-{fid}" class="tab-btn" '
                f'onclick="showTab(\'{fid}\')" '
                f'style="border-top:3px solid {color};">'
                f'{_e(fr.framework_name)}</button>\n'
            )
            tab_panes += f'<div id="fw-{fid}" class="tab-pane">{self._framework_pane(fr)}</div>\n'

        return f"""
<div class="tab-bar">{tab_buttons}</div>
{tab_panes}"""

    def _framework_pane(self, fr: FrameworkReport) -> str:
        reqs_html = "".join(self._requirement_section(ra) for ra in fr.requirement_assessments)
        summary = fr.executive_summary or "No executive summary available for this framework."
        return f"""
<div class="card card-sm">
  <p style="color:#9CA3AF;font-size:13px;line-height:1.7;">{_e(summary)}</p>
</div>
{reqs_html}"""

    # ------------------------------------------------------------------
    # Requirement detail section
    # ------------------------------------------------------------------

    def _requirement_section(self, ra: RequirementAssessment) -> str:
        ctrl_rows = "".join(self._control_row(ca) for ca in ra.control_assessments)
        ctrl_table = ""
        if ra.control_assessments:
            ctrl_table = f"""
<div class="section-label">Controls</div>
<table>
  <thead><tr>
    <th>Control ID</th><th>Title</th><th>Score</th><th>Status</th><th>Maturity</th>
  </tr></thead>
  <tbody>{ctrl_rows}</tbody>
</table>"""

        evidence_html = ""
        if ra.evidence_artifacts:
            items = "".join(
                f'<li style="font-family:monospace;font-size:12px;padding:2px 0;color:#9CA3AF;">{_e(p)}</li>'
                for p in ra.evidence_artifacts[:10]
            )
            more = ""
            if len(ra.evidence_artifacts) > 10:
                more = f'<li style="color:#555;">...and {len(ra.evidence_artifacts) - 10} more</li>'
            evidence_html = f'<div class="section-label">Evidence Artifacts</div><ul style="padding-left:16px;">{items}{more}</ul>'

        gaps_html = ""
        if ra.gaps:
            items = "".join(f'<li class="gap-item">{_e(g)}</li>' for g in ra.gaps[:15])
            gaps_html = f'<div class="section-label">Gaps Identified</div><ul class="gap-list">{items}</ul>'

        recs_html = ""
        if ra.recommendations:
            items = "".join(f'<li class="rec-item">{_e(r)}</li>' for r in ra.recommendations[:10])
            recs_html = f'<div class="section-label">Recommendations</div><ul class="gap-list">{items}</ul>'

        return f"""
<details>
  <summary>
    <div class="req-header">
      <span class="req-id">{_e(ra.requirement_id)}</span>
      <span class="req-title">{_e(ra.title)}</span>
      <span class="req-score">{_score_bar(ra.score)}</span>
      {_status_badge(ra.compliance_status)}
      {_risk_badge(ra.risk_level)}
      {_maturity_badge(ra.maturity_level)}
    </div>
  </summary>
  <div class="req-body">
    <p style="color:#9CA3AF;margin-bottom:12px;font-size:13px;">{_e(ra.description)}</p>
    {ctrl_table}
    {evidence_html}
    {gaps_html}
    {recs_html}
  </div>
</details>"""

    def _control_row(self, ca: ControlAssessment) -> str:
        return (
            f'<tr>'
            f'<td class="num">{_e(ca.control_id)}</td>'
            f'<td>{_e(ca.title)}</td>'
            f'<td style="min-width:140px;">{_score_bar(ca.score)}</td>'
            f'<td>{_status_badge(ca.compliance_status)}</td>'
            f'<td>{_maturity_badge(ca.maturity_level)}</td>'
            f'</tr>'
        )

    # ------------------------------------------------------------------
    # AI-BOM section
    # ------------------------------------------------------------------

    def _ai_bom_section(self, report: AssessmentReport) -> str:
        if not report.ai_bom:
            return ""
        rows = ""
        for comp in report.ai_bom:
            risk_class = ""
            if comp.risk_notes:
                risk_class = ' style="border-left:3px solid #F59E0B;"'
            rows += (
                f'<tr{risk_class}>'
                f'<td><span class="pill pill-{comp.component_type}">{_e(comp.component_type)}</span></td>'
                f'<td style="font-weight:600;">{_e(comp.name)}</td>'
                f'<td class="num">{_e(comp.version or "—")}</td>'
                f'<td style="font-family:monospace;font-size:12px;color:#9CA3AF;">{_e(comp.source or "—")}</td>'
                f'<td style="color:{("#F59E0B" if comp.risk_notes else "#555")};">'
                f'{_e(comp.risk_notes or "—")}</td>'
                f'</tr>'
            )
        return f"""
<div id="ai-bom" class="card" style="margin-top:24px;">
  <div class="card-title">AI Bill of Materials ({len(report.ai_bom)} components)</div>
  <table>
    <thead><tr>
      <th>Type</th><th>Name</th><th>Version</th><th>Source</th><th>Risk Notes</th>
    </tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>"""

    # ------------------------------------------------------------------
    # Risk estimates section
    # ------------------------------------------------------------------

    def _risk_estimates_section(self, report: AssessmentReport) -> str:
        if not report.risk_estimates:
            return ""
        rows = ""
        for re_ in report.risk_estimates:
            # Color code by loss magnitude
            high = re_.loss_range_high
            if high >= 1_000_000:
                row_class = ' class="risk-critical"'
            elif high >= 500_000:
                row_class = ' class="risk-high"'
            elif high >= 100_000:
                row_class = ' class="risk-medium"'
            else:
                row_class = ""
            freq_color = "#9CA3AF"
            freq = re_.frequency.lower()
            if "certain" in freq or "likely" in freq:
                freq_color = "#EF4444"
            elif "possible" in freq:
                freq_color = "#F59E0B"
            rows += (
                f'<tr{row_class}>'
                f'<td style="font-weight:600;">{_e(re_.finding_summary)}</td>'
                f'<td class="num">${re_.loss_range_low:,.0f} — ${re_.loss_range_high:,.0f}</td>'
                f'<td style="color:{freq_color};font-weight:600;">{_e(re_.frequency)}</td>'
                f'<td style="color:#9CA3AF;font-size:12px;">{_e(re_.rationale or "—")}</td>'
                f'</tr>'
            )
        return f"""
<div id="risk-estimates" class="card" style="margin-top:24px;">
  <div class="card-title">Risk Estimates (FAIR)</div>
  <table>
    <thead><tr>
      <th>Finding</th><th>Annual Loss Range</th><th>Frequency</th><th>Rationale</th>
    </tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>"""

    # ------------------------------------------------------------------
    # Architecture section
    # ------------------------------------------------------------------

    def _architecture_section(self, report: AssessmentReport) -> str:
        if not report.architecture_recommendations:
            return ""
        rows = ""
        for rec in report.architecture_recommendations:
            prio_color = {"Critical": "#EF4444", "High": "#F97316",
                          "Medium": "#F59E0B", "Low": "#10B981"}.get(rec.priority, "#9CA3AF")
            rows += (
                f'<tr>'
                f'<td style="color:#9CA3AF;font-size:12px;">{_e(rec.layer)}</td>'
                f'<td style="font-weight:600;">{_e(rec.component)}</td>'
                f'<td><span class="badge" style="background:{prio_color}20;color:{prio_color};'
                f'border:1px solid {prio_color}40;">{_e(rec.priority)}</span></td>'
                f'<td style="font-size:13px;">{_e(rec.description)}</td>'
                f'<td style="color:#9CA3AF;font-size:12px;">{_e(rec.implementation_effort)}</td>'
                f'</tr>'
            )
        return f"""
<div id="architecture" class="card" style="margin-top:24px;">
  <div class="card-title">Architecture Recommendations</div>
  <div class="arch-placeholder">
    <div style="font-size:14px;margin-bottom:4px;">Architecture Diagram</div>
    <div style="font-size:12px;">Generated separately by architect.py — see SVG output</div>
  </div>
  <table>
    <thead><tr>
      <th>Layer</th><th>Component</th><th>Priority</th><th>Description</th><th>Effort</th>
    </tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>"""

    # ------------------------------------------------------------------
    # Artifact appendix
    # ------------------------------------------------------------------

    def _artifact_appendix(self, report: AssessmentReport) -> str:
        if not report.artifacts_collected:
            return ""
        rows = ""
        for a in report.artifacts_collected:
            atype = a.artifact_type
            pill = f'<span class="pill pill-{atype}">{_e(atype)}</span>'
            readable = "Yes" if a.readable else '<span style="color:#EF4444;">No (binary)</span>'
            findings_count = len(a.scan_findings)
            findings_color = "#EF4444" if findings_count > 0 else "#555"
            rows += (
                f'<tr>'
                f'<td style="font-family:monospace;font-size:12px;color:#9CA3AF;">{_e(a.name)}</td>'
                f'<td>{pill}</td>'
                f'<td class="num">{a.size_bytes:,}</td>'
                f'<td class="num" style="font-size:11px;color:#555;">{_e(a.content_hash[:16])}...</td>'
                f'<td>{readable}</td>'
                f'<td class="num" style="color:{findings_color};font-weight:600;">{findings_count}</td>'
                f'</tr>'
            )
        return f"""
<div id="artifacts" class="card" style="margin-top:24px;">
  <div class="card-title">Appendix — Artifact Inventory ({len(report.artifacts_collected)} files)</div>
  <table>
    <thead><tr>
      <th>Filename</th><th>Type</th><th>Size (bytes)</th>
      <th>SHA-256 (prefix)</th><th>Readable</th><th>Findings</th>
    </tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>"""
