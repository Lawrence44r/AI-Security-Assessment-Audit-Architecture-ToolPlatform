"""
Shared base types and abstract plugin interface for all AI security frameworks.
Each framework module implements FrameworkPlugin and registers itself.
"""

from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Dict, Optional

from ..models import (
    FrameworkId, RiskLevel, MaturityLevel,
    RequirementAssessment, QuestionnaireResponse, Artifact, ScanFinding,
)


@dataclass
class Question:
    question_id: str
    text: str
    guidance: str = ""
    weight: float = 1.0


@dataclass
class ControlDefinition:
    control_id: str
    title: str
    description: str
    keywords: List[str] = field(default_factory=list)
    regex_patterns: List[str] = field(default_factory=list)
    absence_indicators: List[str] = field(default_factory=list)
    questions: List[Question] = field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    weight: float = 1.0
    architecture_layer: str = ""       # maps to architect.py layer
    vulnerability_class: str = ""      # maps to OWASP/ATLAS category
    maturity_criteria: Dict[str, str] = field(default_factory=dict)
    # maturity_criteria maps "L1"–"L5" to description of what that level means
    # e.g. {"L1": "No process", "L3": "Documented policy", "L5": "Automated & measured"}


@dataclass
class RequirementDefinition:
    requirement_id: str
    title: str
    description: str
    goal: str
    controls: List[ControlDefinition] = field(default_factory=list)
    risk_level: RiskLevel = RiskLevel.MEDIUM
    artifact_types_expected: List[str] = field(default_factory=list)


class FrameworkPlugin(ABC):
    """Abstract base class every AI security framework must implement."""

    @property
    @abstractmethod
    def framework_id(self) -> FrameworkId: ...

    @property
    @abstractmethod
    def framework_name(self) -> str: ...

    @property
    @abstractmethod
    def framework_version(self) -> str: ...

    @abstractmethod
    def get_requirements(self) -> List[RequirementDefinition]: ...

    def get_all_controls(self) -> List[ControlDefinition]:
        return [c for req in self.get_requirements() for c in req.controls]

    def get_all_keywords(self) -> Dict[str, List[str]]:
        return {c.control_id: c.keywords for c in self.get_all_controls()}

    def get_all_patterns(self) -> Dict[str, List[str]]:
        return {c.control_id: c.regex_patterns for c in self.get_all_controls()}
