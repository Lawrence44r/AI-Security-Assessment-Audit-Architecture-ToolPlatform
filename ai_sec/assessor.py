"""
Assessor — drives the full AI security assessment pipeline.

Pipeline per framework:
  1. Scanner: scan artifact content for keyword/pattern/sensitive-data evidence
  2. Questionnaire: interactive Q&A (or load from JSON / skip)
  3. Scorer: combine scan evidence + questionnaire responses -> scores + maturity
  4. Gap / recommendation generator
  5. Assemble FrameworkReport and AssessmentReport
"""

from __future__ import annotations
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import (
    Artifact, AssessmentReport, ComplianceStatus, ControlAssessment,
    FrameworkId, FrameworkReport, MaturityLevel, QuestionnaireResponse,
    RequirementAssessment, RiskLevel, ScanFinding,
)
from .frameworks.base import ControlDefinition, FrameworkPlugin, RequirementDefinition


# ---------------------------------------------------------------------------
# AI-Specific Sensitive Patterns (like PAN detection in the compliance tool)
# ---------------------------------------------------------------------------

_SENSITIVE_PATTERNS = [
    # OpenAI API key
    (re.compile(r'sk-[a-zA-Z0-9]{20,}'), "sensitive_detected",
     "Possible OpenAI API key detected", -1.0),
    # Anthropic API key
    (re.compile(r'sk-ant-[a-zA-Z0-9]{20,}'), "sensitive_detected",
     "Possible Anthropic API key detected", -1.0),
    # HuggingFace token
    (re.compile(r'hf_[a-zA-Z0-9]{20,}'), "sensitive_detected",
     "Possible HuggingFace token detected", -1.0),
    # Google AI API key
    (re.compile(r'AIza[0-9A-Za-z_-]{35}'), "sensitive_detected",
     "Possible Google AI API key detected", -1.0),
    # Cohere API key
    (re.compile(r'[a-zA-Z0-9]{40}'), None, None, 0),  # too generic, skip
    # Azure OpenAI key pattern
    (re.compile(r'[a-f0-9]{32}', re.IGNORECASE), None, None, 0),  # too generic, skip
    # Exposed system prompt patterns
    (re.compile(r'(?:system[_\s]?prompt|SYSTEM_PROMPT)\s*[=:]\s*["\']', re.IGNORECASE),
     "sensitive_detected", "Possible hardcoded system prompt detected", -0.5),
    # Raw chat template markers exposed in non-policy files
    (re.compile(r'<\|im_start\|>|<\|system\|>|\[INST\]'),
     "sensitive_detected", "Raw LLM template markers exposed", -0.3),
]

# Pickle file detection (checked at artifact level, not regex)
_PICKLE_EXTENSIONS = {".pkl", ".pickle"}


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class Scanner:
    """Scans artifact content against a framework's keyword/pattern database."""

    def __init__(self, plugin: FrameworkPlugin):
        self._plugin = plugin
        self._fid = plugin.framework_id
        self._compiled: Dict[str, List[re.Pattern]] = {}
        for ctrl in plugin.get_all_controls():
            patterns = []
            for p in ctrl.regex_patterns:
                try:
                    patterns.append(re.compile(p, re.IGNORECASE | re.MULTILINE))
                except re.error:
                    pass
            self._compiled[ctrl.control_id] = patterns

    def scan(self, artifacts: List[Artifact]) -> None:
        total = len(artifacts)
        for i, artifact in enumerate(artifacts):
            if not artifact.readable:
                # Still check for pickle risk on model files
                if artifact.path.suffix.lower() in _PICKLE_EXTENSIONS:
                    self._flag_pickle(artifact)
                continue
            print(f"\r  Scanning [{self._plugin.framework_name}] {i+1}/{total}: "
                  f"{artifact.name[:40]:<40}", end="", flush=True)
            findings = self._scan_artifact(artifact)
            artifact.scan_findings.extend(findings)
        if total:
            print()

    def _flag_pickle(self, artifact: Artifact) -> None:
        for req in self._plugin.get_requirements():
            artifact.scan_findings.append(ScanFinding(
                requirement_id=req.requirement_id,
                framework_id=self._fid,
                indicator_type="pickle_risk",
                description=f"CRITICAL: Pickle file '{artifact.name}' detected — arbitrary code execution risk via deserialization",
                line_number=None,
                matched_text="[pickle file]",
                weight=-1.0,
                artifact_path=artifact.short_path,
            ))
            break  # flag once

    def _scan_artifact(self, artifact: Artifact) -> List[ScanFinding]:
        findings: List[ScanFinding] = []
        content_lower = "\n".join(artifact.raw_lines).lower()
        content_full = "\n".join(artifact.raw_lines)

        # Build line-index for locating matches
        line_offsets: List[int] = []
        offset = 0
        for line in artifact.raw_lines:
            line_offsets.append(offset)
            offset += len(line) + 1

        def offset_to_line(pos: int) -> int:
            lo, hi = 0, len(line_offsets) - 1
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if line_offsets[mid] <= pos:
                    lo = mid
                else:
                    hi = mid - 1
            return lo + 1

        for req in self._plugin.get_requirements():
            for ctrl in req.controls:
                cid = ctrl.control_id

                # Keyword hits
                for kw in ctrl.keywords:
                    if kw.lower() in content_lower:
                        findings.append(ScanFinding(
                            requirement_id=req.requirement_id,
                            framework_id=self._fid,
                            indicator_type="keyword_hit",
                            description=f"Found keyword '{kw}' in {artifact.name}",
                            line_number=None,
                            matched_text=kw,
                            weight=0.12,
                            artifact_path=artifact.short_path,
                        ))

                # Regex pattern matches
                for pattern in self._compiled.get(cid, []):
                    for m in pattern.finditer(content_full):
                        line_no = offset_to_line(m.start())
                        snippet = m.group()[:80]
                        findings.append(ScanFinding(
                            requirement_id=req.requirement_id,
                            framework_id=self._fid,
                            indicator_type="pattern_match",
                            description=f"Pattern '{pattern.pattern}' matched in {artifact.name}:{line_no}",
                            line_number=line_no,
                            matched_text=snippet,
                            weight=0.18,
                            artifact_path=artifact.short_path,
                        ))
                        break  # one hit per pattern per file

                # Absence checks
                for absence_kw in ctrl.absence_indicators:
                    if absence_kw.lower() not in content_lower:
                        findings.append(ScanFinding(
                            requirement_id=req.requirement_id,
                            framework_id=self._fid,
                            indicator_type="absence",
                            description=(
                                f"No evidence of '{absence_kw}' found in {artifact.name} "
                                f"— expected for {ctrl.control_id}"
                            ),
                            line_number=None,
                            matched_text="",
                            weight=-0.15,
                            artifact_path=artifact.short_path,
                        ))

        # AI-specific sensitive pattern detection (on non-policy/diagram files)
        if artifact.artifact_type not in ("policy", "diagram", "model", "data"):
            for pat, itype, desc, weight in _SENSITIVE_PATTERNS:
                if itype is None:
                    continue
                for m in pat.finditer(content_full):
                    line_no = offset_to_line(m.start())
                    findings.append(ScanFinding(
                        requirement_id="GLOBAL",
                        framework_id=self._fid,
                        indicator_type=itype,
                        description=f"{desc} in {artifact.name}:{line_no} — CRITICAL",
                        line_number=line_no,
                        matched_text="[REDACTED]",
                        weight=weight,
                        artifact_path=artifact.short_path,
                    ))
                    break  # once per pattern per file

        return findings


# ---------------------------------------------------------------------------
# Questionnaire
# ---------------------------------------------------------------------------

_COLORS = {
    "reset": "\033[0m", "bold": "\033[1m",
    "red": "\033[91m", "green": "\033[92m",
    "yellow": "\033[93m", "cyan": "\033[96m",
    "gray": "\033[90m",
}
_USE_COLOR = sys.stdout.isatty()


def _c(text: str, color: str) -> str:
    return f"{_COLORS[color]}{text}{_COLORS['reset']}" if _USE_COLOR else text


class Questionnaire:
    """Interactive questionnaire driven from framework control definitions."""

    VALID_ANSWERS = {"yes", "no", "partial", "na", "?", "skip"}

    def __init__(
        self,
        plugin: FrameworkPlugin,
        session_file: Optional[Path] = None,
        skip_all: bool = False,
    ):
        self._plugin = plugin
        self._fid = plugin.framework_id
        self._session_file = session_file
        self._skip_all = skip_all

    def run(self) -> List[QuestionnaireResponse]:
        if self._skip_all:
            return self._not_assessed_all()

        existing = self._load_session()
        answered_ids = {(r.requirement_id, r.control_id) for r in (existing or [])}
        responses = list(existing or [])

        print(f"\n{_c('='*70, 'cyan')}")
        print(_c(f"  QUESTIONNAIRE -- {self._plugin.framework_name}", "bold"))
        print(_c('='*70, 'cyan'))
        print(_c("  For each question, type one of these answers:", "gray"))
        print(_c("    yes      = We fully do this", "green"))
        print(_c("    no       = We don't do this", "red"))
        print(_c("    partial  = We partly do this (started but not complete)", "yellow"))
        print(_c("    na       = This doesn't apply to our system", "gray"))
        print(_c("    ?        = Show me a hint / explain this question", "cyan"))
        print(_c("    skip     = Skip this entire section", "gray"))
        print(_c("  You can press Ctrl+C anytime to pause. Your progress is saved automatically.", "gray"))
        print(_c('='*70, 'cyan'))

        try:
            for req in self._plugin.get_requirements():
                skip_req = False
                print(f"\n{_c(f'[{req.requirement_id}] {req.title}', 'bold')}")
                desc = req.description
                print(_c(f"  {desc[:120]}...", "gray") if len(desc) > 120
                      else _c(f"  {desc}", "gray"))

                for ctrl in req.controls:
                    if (req.requirement_id, ctrl.control_id) in answered_ids:
                        continue
                    if skip_req:
                        responses.append(self._make_na(req, ctrl, "skip"))
                        continue

                    for q in ctrl.questions:
                        resp = self._ask(req, ctrl, q)
                        if resp.answer == "skip":
                            skip_req = True
                            responses.append(self._make_na(req, ctrl, "skip"))
                            break
                        responses.append(resp)
                        self._save_session(responses)
        except KeyboardInterrupt:
            print(f"\n{_c('Assessment paused. Progress saved.', 'yellow')}")

        return responses

    def _ask(self, req, ctrl, q) -> QuestionnaireResponse:
        while True:
            print(f"\n  {_c(ctrl.control_id, 'cyan')} -- {_c(q.text, 'bold')}")
            raw = input("  Answer [yes/no/partial/na/?/skip]: ").strip().lower()

            if raw == "?":
                guidance = q.guidance or ctrl.description
                print(_c(f"  Guidance: {guidance}", "gray"))
                continue

            if raw in ("yes", "y"):
                answer = "yes"
            elif raw in ("no", "n"):
                answer = "no"
            elif raw in ("partial", "p"):
                answer = "partial"
            elif raw in ("na", "n/a", "not applicable"):
                answer = "na"
            elif raw == "skip":
                answer = "skip"
            else:
                print(_c("  Please enter: yes / no / partial / na / ? / skip", "yellow"))
                continue

            notes = ""
            if answer in ("no", "partial"):
                notes = input("  Notes (optional, press Enter to skip): ").strip()

            return QuestionnaireResponse(
                framework_id=self._fid,
                requirement_id=req.requirement_id,
                control_id=ctrl.control_id,
                question_text=q.text,
                answer=answer,
                notes=notes,
                weight=q.weight,
            )

    def _make_na(self, req, ctrl, answer: str) -> QuestionnaireResponse:
        return QuestionnaireResponse(
            framework_id=self._fid,
            requirement_id=req.requirement_id,
            control_id=ctrl.control_id,
            question_text="(skipped)",
            answer=answer,
            notes="",
            weight=0.0,
        )

    def _not_assessed_all(self) -> List[QuestionnaireResponse]:
        responses = []
        for req in self._plugin.get_requirements():
            for ctrl in req.controls:
                for q in ctrl.questions:
                    responses.append(QuestionnaireResponse(
                        framework_id=self._fid,
                        requirement_id=req.requirement_id,
                        control_id=ctrl.control_id,
                        question_text=q.text,
                        answer="not_assessed",
                        weight=q.weight,
                    ))
        return responses

    def _save_session(self, responses: List[QuestionnaireResponse]) -> None:
        if not self._session_file:
            return
        data = [
            {
                "framework_id": r.framework_id.value,
                "requirement_id": r.requirement_id,
                "control_id": r.control_id,
                "question_text": r.question_text,
                "answer": r.answer,
                "notes": r.notes,
                "weight": r.weight,
            }
            for r in responses
        ]
        try:
            self._session_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except OSError:
            pass

    def _load_session(self) -> Optional[List[QuestionnaireResponse]]:
        if not self._session_file or not self._session_file.exists():
            return None
        try:
            data = json.loads(self._session_file.read_text(encoding="utf-8"))
            return [
                QuestionnaireResponse(
                    framework_id=FrameworkId(r["framework_id"]),
                    requirement_id=r["requirement_id"],
                    control_id=r["control_id"],
                    question_text=r["question_text"],
                    answer=r["answer"],
                    notes=r.get("notes", ""),
                    weight=r.get("weight", 1.0),
                )
                for r in data
                if r.get("framework_id") == self._fid.value
            ]
        except Exception:
            return None


# ---------------------------------------------------------------------------
# Scoring Engine
# ---------------------------------------------------------------------------

_MATURITY_LEVELS = [
    MaturityLevel.L1_INITIAL,
    MaturityLevel.L2_DEVELOPING,
    MaturityLevel.L3_DEFINED,
    MaturityLevel.L4_MANAGED,
    MaturityLevel.L5_OPTIMIZING,
]


class Scorer:
    """Converts scan findings + questionnaire responses into scored assessments with maturity levels."""

    def score_requirement(
        self,
        req: RequirementDefinition,
        artifacts: List[Artifact],
        responses: List[QuestionnaireResponse],
    ) -> RequirementAssessment:
        req_responses = [r for r in responses if r.requirement_id == req.requirement_id]
        req_findings = [
            f for art in artifacts
            for f in art.scan_findings
            if f.requirement_id == req.requirement_id
        ]
        # Deduplicate
        seen = set()
        deduped: List[ScanFinding] = []
        for f in req_findings:
            key = (f.requirement_id, f.indicator_type, f.matched_text[:30])
            if key not in seen:
                seen.add(key)
                deduped.append(f)
        req_findings = deduped

        evidence_paths = sorted({f.artifact_path for f in req_findings if f.artifact_path})

        ctrl_assessments: List[ControlAssessment] = []
        for ctrl in req.controls:
            ca = self._score_control(ctrl, req, artifacts, req_responses, req_findings)
            ctrl_assessments.append(ca)

        if ctrl_assessments:
            req_score = sum(c.score for c in ctrl_assessments) / len(ctrl_assessments)
        else:
            req_score = 0.0

        # Penalty for sensitive data findings
        sensitive = [f for f in req_findings if f.indicator_type in ("sensitive_detected", "pickle_risk")]
        if sensitive:
            req_score = max(0.0, req_score - 20.0)

        req_score = max(0.0, min(100.0, req_score))
        status = self._status(req_score, req_responses)
        risk = self._adjusted_risk(req.risk_level, status)

        # Aggregate maturity
        if ctrl_assessments:
            mat_indices = [_MATURITY_LEVELS.index(ca.maturity_level) for ca in ctrl_assessments]
            avg_mat = sum(mat_indices) / len(mat_indices)
            maturity = _MATURITY_LEVELS[int(avg_mat)]
        else:
            maturity = MaturityLevel.L1_INITIAL

        gaps = [g for ca in ctrl_assessments for g in ca.gaps]
        recs = [r for ca in ctrl_assessments for r in ca.recommendations]
        if sensitive:
            gaps.insert(0, "CRITICAL: Sensitive AI credentials or system prompts detected in artifacts — immediate remediation required")
            recs.insert(0, "Remove all hardcoded API keys and system prompts from source code; use environment variables or secrets managers")

        return RequirementAssessment(
            requirement_id=req.requirement_id,
            title=req.title,
            description=req.description,
            framework_id=req.controls[0].risk_level.__class__.__module__,  # placeholder
            compliance_status=status,
            score=req_score,
            risk_level=risk,
            maturity_level=maturity,
            control_assessments=ctrl_assessments,
            evidence_artifacts=evidence_paths,
            scan_findings=req_findings,
            questionnaire_responses=req_responses,
            gaps=gaps,
            recommendations=recs,
        )

    def _score_control(
        self,
        ctrl: ControlDefinition,
        req: RequirementDefinition,
        artifacts: List[Artifact],
        responses: List[QuestionnaireResponse],
        req_findings: List[ScanFinding],
    ) -> ControlAssessment:
        # Artifact score (0-50 points)
        ctrl_findings = [f for f in req_findings]
        positive = sum(f.weight for f in ctrl_findings if f.weight > 0)
        negative = sum(abs(f.weight) for f in ctrl_findings if f.weight < 0)
        artifact_score = min(50.0, positive * 10) - negative * 5
        artifact_score = max(0.0, artifact_score)

        # Questionnaire score (0-50 points)
        ctrl_responses = [r for r in responses if r.control_id == ctrl.control_id]
        q_score = 0.0
        if ctrl_responses:
            answered = [r for r in ctrl_responses if r.answer not in ("not_assessed", "na", "skip")]
            if answered:
                yes_pts = sum(r.weight for r in answered if r.answer == "yes")
                partial_pts = sum(r.weight * 0.5 for r in answered if r.answer == "partial")
                total_weight = sum(r.weight for r in answered)
                q_score = (yes_pts + partial_pts) / total_weight * 50 if total_weight else 0.0

        score = min(100.0, artifact_score + q_score)

        # Maturity level derivation
        maturity = self._derive_maturity(ctrl, ctrl_responses, artifact_score)

        # Gaps and recommendations
        gaps: List[str] = []
        recs: List[str] = []
        for r in ctrl_responses:
            if r.answer == "no":
                gaps.append(f"[{ctrl.control_id}] {r.question_text} -- respondent indicated NO")
                recs.append(f"Implement controls to address: {ctrl.description[:120]}")
            elif r.answer == "partial":
                gaps.append(f"[{ctrl.control_id}] {r.question_text} -- partially implemented{': ' + r.notes if r.notes else ''}")
                recs.append(f"Strengthen existing controls for: {ctrl.title}")

        if not artifacts:
            gaps.append(f"[{ctrl.control_id}] No artifacts provided -- cannot verify through document review")

        status = ComplianceStatus.COMPLIANT if score >= 85 else (
            ComplianceStatus.PARTIALLY_COMPLIANT if score >= 60 else
            ComplianceStatus.NON_COMPLIANT if score > 0 else
            ComplianceStatus.NOT_ASSESSED
        )

        return ControlAssessment(
            control_id=ctrl.control_id,
            title=ctrl.title,
            compliance_status=status,
            score=score,
            maturity_level=maturity,
            evidence=[f.description for f in ctrl_findings if f.weight > 0][:5],
            gaps=gaps,
            recommendations=recs,
        )

    def _derive_maturity(
        self,
        ctrl: ControlDefinition,
        responses: List[QuestionnaireResponse],
        artifact_score: float,
    ) -> MaturityLevel:
        """Derive maturity level from responses and evidence strength."""
        if not responses:
            return MaturityLevel.L1_INITIAL

        answered = [r for r in responses if r.answer not in ("not_assessed", "na", "skip")]
        if not answered:
            return MaturityLevel.L1_INITIAL

        yes_count = sum(1 for r in answered if r.answer == "yes")
        partial_count = sum(1 for r in answered if r.answer == "partial")
        total = len(answered)
        yes_ratio = yes_count / total if total else 0
        has_evidence = artifact_score > 10

        if yes_ratio >= 0.9 and has_evidence:
            return MaturityLevel.L5_OPTIMIZING
        elif yes_ratio >= 0.75 and has_evidence:
            return MaturityLevel.L4_MANAGED
        elif yes_ratio >= 0.5 or (partial_count > 0 and has_evidence):
            return MaturityLevel.L3_DEFINED
        elif yes_ratio > 0 or partial_count > 0:
            return MaturityLevel.L2_DEVELOPING
        else:
            return MaturityLevel.L1_INITIAL

    def _status(self, score: float, responses: List[QuestionnaireResponse]) -> ComplianceStatus:
        if not responses or all(r.answer == "not_assessed" for r in responses):
            if score == 0:
                return ComplianceStatus.NOT_ASSESSED
        if all(r.answer == "na" for r in responses) and score < 5:
            return ComplianceStatus.NOT_APPLICABLE
        if score >= 85:
            return ComplianceStatus.COMPLIANT
        if score >= 60:
            return ComplianceStatus.PARTIALLY_COMPLIANT
        return ComplianceStatus.NON_COMPLIANT

    def _adjusted_risk(self, base: RiskLevel, status: ComplianceStatus) -> RiskLevel:
        if status == ComplianceStatus.NON_COMPLIANT and base == RiskLevel.CRITICAL:
            return RiskLevel.CRITICAL
        if status == ComplianceStatus.COMPLIANT:
            levels = [RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.INFO]
            idx = levels.index(base)
            return levels[min(idx + 1, len(levels) - 1)]
        return base


# ---------------------------------------------------------------------------
# Main Assessor
# ---------------------------------------------------------------------------

class Assessor:
    """Orchestrates the full multi-framework AI security assessment."""

    def __init__(
        self,
        plugins: List[FrameworkPlugin],
        interactive: bool = True,
        session_dir: Optional[Path] = None,
        prefilled_responses: Optional[Dict[str, List[QuestionnaireResponse]]] = None,
    ):
        self._plugins = plugins
        self._interactive = interactive
        self._session_dir = session_dir or Path(".")
        self._prefilled = prefilled_responses or {}
        self._scorer = Scorer()

    def assess(
        self,
        artifacts: List[Artifact],
        assessor_name: str,
        organization: str,
        scope: str,
    ) -> AssessmentReport:
        framework_reports: List[FrameworkReport] = []

        for plugin in self._plugins:
            print(f"\n{'-'*70}")
            print(f"  Framework: {plugin.framework_name}")
            print(f"{'-'*70}")

            # 1. Scan
            scanner = Scanner(plugin)
            scanner.scan(artifacts)

            # 2. Questionnaire
            session_file = self._session_dir / f"session_{plugin.framework_id.value}.json"
            pre = self._prefilled.get(plugin.framework_id.value)
            if pre:
                responses = pre
            else:
                q = Questionnaire(
                    plugin=plugin,
                    session_file=session_file,
                    skip_all=not self._interactive,
                )
                responses = q.run()

            # 3. Score
            req_assessments: List[RequirementAssessment] = []
            for req in plugin.get_requirements():
                ra = self._scorer.score_requirement(req, artifacts, responses)
                ra.framework_id = plugin.framework_id
                req_assessments.append(ra)

            # 4. Framework aggregation
            scores = [ra.score for ra in req_assessments]
            overall = sum(scores) / len(scores) if scores else 0.0
            overall_status = self._scorer._status(overall, responses)

            # Maturity aggregation
            mat_indices = [_MATURITY_LEVELS.index(ra.maturity_level) for ra in req_assessments]
            avg_mat = sum(mat_indices) / len(mat_indices) if mat_indices else 0
            overall_maturity = _MATURITY_LEVELS[int(avg_mat)]

            summary = self._build_summary(plugin, req_assessments, overall, overall_maturity)

            framework_reports.append(FrameworkReport(
                framework_id=plugin.framework_id,
                framework_name=plugin.framework_name,
                framework_version=plugin.framework_version,
                overall_score=overall,
                overall_status=overall_status,
                overall_maturity=overall_maturity,
                requirement_assessments=req_assessments,
                executive_summary=summary,
            ))

        return AssessmentReport(
            generated_at=datetime.now(),
            assessor_name=assessor_name,
            organization=organization,
            scope_description=scope,
            framework_reports=framework_reports,
            artifacts_collected=artifacts,
        )

    def _build_summary(
        self,
        plugin: FrameworkPlugin,
        assessments: List[RequirementAssessment],
        overall: float,
        maturity: MaturityLevel,
    ) -> str:
        compliant = sum(1 for a in assessments if a.compliance_status == ComplianceStatus.COMPLIANT)
        partial = sum(1 for a in assessments if a.compliance_status == ComplianceStatus.PARTIALLY_COMPLIANT)
        non_comp = sum(1 for a in assessments if a.compliance_status == ComplianceStatus.NON_COMPLIANT)
        total = len(assessments)

        critical_gaps = [
            a for a in assessments
            if a.compliance_status == ComplianceStatus.NON_COMPLIANT
            and a.risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH)
        ]
        top_gap_titles = [a.title for a in sorted(critical_gaps, key=lambda x: x.score)[:3]]
        gap_txt = "; ".join(top_gap_titles) if top_gap_titles else "no critical gaps identified"

        status_word = (
            "compliant" if overall >= 85 else
            "partially compliant" if overall >= 60 else
            "non-compliant"
        )

        return (
            f"The {plugin.framework_name} assessment yielded an overall score of {overall:.1f}/100 "
            f"with an organizational maturity level of {maturity.value}, "
            f"indicating the organization is currently {status_word} with this framework. "
            f"Of {total} assessed requirement areas, {compliant} are compliant, "
            f"{partial} are partially compliant, and {non_comp} are non-compliant. "
            f"The highest-priority gaps requiring immediate attention are: {gap_txt}. "
            f"A detailed remediation roadmap is provided in the requirement-level findings below."
        )
