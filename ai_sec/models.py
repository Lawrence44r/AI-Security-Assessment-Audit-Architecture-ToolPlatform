"""
Domain models for the AI Security Assessment Audit Architecture ToolPlatform.
Supports: NIST AI RMF | OWASP LLM Top 10 | OWASP Agentic Top 10 | MITRE ATLAS |
           ISO 42001 | EU AI Act | MAESTRO | AI TRiSM | STRATA-8
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import List, Optional, Dict


class FrameworkId(Enum):
    NIST_AI_RMF     = "nist_ai_rmf"
    OWASP_LLM       = "owasp_llm"
    OWASP_AGENTIC   = "owasp_agentic"
    MITRE_ATLAS     = "mitre_atlas"
    ISO_42001       = "iso_42001"
    EU_AI_ACT       = "eu_ai_act"
    MAESTRO         = "maestro"
    AI_TRISM        = "ai_trism"
    STRATA8         = "strata8"


class RiskLevel(Enum):
    CRITICAL = "Critical"
    HIGH     = "High"
    MEDIUM   = "Medium"
    LOW      = "Low"
    INFO     = "Informational"


class ComplianceStatus(Enum):
    COMPLIANT           = "Compliant"
    PARTIALLY_COMPLIANT = "Partially Compliant"
    NON_COMPLIANT       = "Non-Compliant"
    NOT_APPLICABLE      = "Not Applicable"
    NOT_ASSESSED        = "Not Assessed"


class MaturityLevel(Enum):
    L1_INITIAL    = "L1 — Initial"
    L2_DEVELOPING = "L2 — Developing"
    L3_DEFINED    = "L3 — Defined"
    L4_MANAGED    = "L4 — Managed"
    L5_OPTIMIZING = "L5 — Optimizing"


@dataclass
class ScanFinding:
    requirement_id: str
    framework_id: FrameworkId
    indicator_type: str        # "keyword_hit" | "pattern_match" | "absence" | "sensitive_detected" | "pickle_risk"
    description: str
    line_number: Optional[int]
    matched_text: str
    weight: float              # positive = evidence of control; negative = gap
    artifact_path: str = ""


@dataclass
class Artifact:
    path: Path
    artifact_type: str         # "policy"|"config"|"log"|"diagram"|"model"|"data"|"other"
    size_bytes: int
    content_hash: str
    readable: bool
    raw_lines: List[str] = field(default_factory=list)
    scan_findings: List[ScanFinding] = field(default_factory=list)

    @property
    def name(self) -> str:
        return self.path.name

    @property
    def short_path(self) -> str:
        return str(self.path)


@dataclass
class AIBomComponent:
    """AI Bill of Materials entry — an AI supply-chain component detected in artifacts."""
    component_type: str        # "model_file" | "ai_package" | "api_endpoint" | "training_data"
    name: str
    version: str = ""
    source: str = ""           # file where detected
    risk_notes: str = ""


@dataclass
class QuestionnaireResponse:
    framework_id: FrameworkId
    requirement_id: str
    control_id: str
    question_text: str
    answer: str                # "yes" | "no" | "partial" | "na" | "not_assessed"
    notes: str = ""
    weight: float = 1.0


@dataclass
class ControlAssessment:
    control_id: str
    title: str
    compliance_status: ComplianceStatus
    score: float               # 0.0–100.0
    maturity_level: MaturityLevel = MaturityLevel.L1_INITIAL
    evidence: List[str] = field(default_factory=list)
    gaps: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class RequirementAssessment:
    requirement_id: str
    title: str
    description: str
    framework_id: FrameworkId
    compliance_status: ComplianceStatus
    score: float               # 0.0–100.0
    risk_level: RiskLevel
    maturity_level: MaturityLevel = MaturityLevel.L1_INITIAL
    control_assessments: List[ControlAssessment] = field(default_factory=list)
    evidence_artifacts: List[str] = field(default_factory=list)
    scan_findings: List[ScanFinding] = field(default_factory=list)
    questionnaire_responses: List[QuestionnaireResponse] = field(default_factory=list)
    gaps: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)


@dataclass
class RiskEstimate:
    """FAIR-inspired financial risk estimate for a finding."""
    finding_summary: str
    loss_range_low: int        # annual, in USD
    loss_range_high: int
    frequency: str             # "Rare" | "Unlikely" | "Possible" | "Likely" | "Almost Certain"
    rationale: str = ""


@dataclass
class ArchitectureRecommendation:
    """Maps a gap to an architecture layer and remediation component."""
    layer: str                 # e.g., "Tool Integration Layer"
    component: str             # e.g., "MCP Security Gateway"
    priority: str              # "Critical" | "High" | "Medium" | "Low"
    description: str
    addresses_gaps: List[str] = field(default_factory=list)
    implementation_effort: str = "Weeks"  # "Days" | "Weeks" | "Months"


@dataclass
class FrameworkReport:
    framework_id: FrameworkId
    framework_name: str
    framework_version: str
    overall_score: float
    overall_status: ComplianceStatus
    overall_maturity: MaturityLevel = MaturityLevel.L1_INITIAL
    requirement_assessments: List[RequirementAssessment] = field(default_factory=list)
    executive_summary: str = ""

    @property
    def compliant_count(self) -> int:
        return sum(1 for r in self.requirement_assessments
                   if r.compliance_status == ComplianceStatus.COMPLIANT)

    @property
    def partial_count(self) -> int:
        return sum(1 for r in self.requirement_assessments
                   if r.compliance_status == ComplianceStatus.PARTIALLY_COMPLIANT)

    @property
    def non_compliant_count(self) -> int:
        return sum(1 for r in self.requirement_assessments
                   if r.compliance_status == ComplianceStatus.NON_COMPLIANT)


@dataclass
class AssessmentReport:
    generated_at: datetime
    assessor_name: str
    organization: str
    scope_description: str
    mode: str = "full"         # "assess" | "vuln-test" | "regulate" | "architect" | "full"
    org_size: str = "medium"   # "small" | "medium" | "large" | "enterprise"
    framework_reports: List[FrameworkReport] = field(default_factory=list)
    artifacts_collected: List[Artifact] = field(default_factory=list)
    ai_bom: List[AIBomComponent] = field(default_factory=list)
    architecture_recommendations: List[ArchitectureRecommendation] = field(default_factory=list)
    risk_estimates: List[RiskEstimate] = field(default_factory=list)

    @property
    def overall_score(self) -> float:
        if not self.framework_reports:
            return 0.0
        return sum(f.overall_score for f in self.framework_reports) / len(self.framework_reports)

    @property
    def overall_status(self) -> ComplianceStatus:
        score = self.overall_score
        if score >= 85:
            return ComplianceStatus.COMPLIANT
        if score >= 60:
            return ComplianceStatus.PARTIALLY_COMPLIANT
        if score > 0:
            return ComplianceStatus.NON_COMPLIANT
        return ComplianceStatus.NOT_ASSESSED

    @property
    def overall_maturity(self) -> MaturityLevel:
        if not self.framework_reports:
            return MaturityLevel.L1_INITIAL
        levels = [MaturityLevel.L1_INITIAL, MaturityLevel.L2_DEVELOPING,
                  MaturityLevel.L3_DEFINED, MaturityLevel.L4_MANAGED,
                  MaturityLevel.L5_OPTIMIZING]
        indices = [levels.index(fr.overall_maturity) for fr in self.framework_reports]
        avg = sum(indices) / len(indices)
        return levels[int(avg)]
