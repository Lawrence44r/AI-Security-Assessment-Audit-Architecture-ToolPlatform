"""
EU AI Act (Regulation 2024/1689)
Framework plugin for the AI Security Assessment Tool.

Covers the four main areas: Risk Classification & Prohibited Practices,
High-Risk AI System Requirements, Transparency & Limited-Risk Obligations,
and Governance & Conformity Assessment.
"""

from typing import List

from ..models import FrameworkId, RiskLevel
from .base import FrameworkPlugin, RequirementDefinition, ControlDefinition, Question


class EUAIActFramework(FrameworkPlugin):
    """EU AI Act (Regulation 2024/1689)."""

    @property
    def framework_id(self) -> FrameworkId:
        return FrameworkId.EU_AI_ACT

    @property
    def framework_name(self) -> str:
        return "EU AI Act (Regulation 2024/1689)"

    @property
    def framework_version(self) -> str:
        return "2024"

    def get_requirements(self) -> List[RequirementDefinition]:
        return [
            self._risk_classification(),
            self._high_risk_requirements(),
            self._transparency_obligations(),
            self._governance_conformity(),
        ]

    # ------------------------------------------------------------------
    # EUAIA-1 — Risk Classification & Prohibited Practices
    # ------------------------------------------------------------------
    def _risk_classification(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="EUAIA-1",
            title="Risk Classification & Prohibited Practices",
            description=(
                "Classify AI systems by risk level, identify prohibited practices, "
                "and ensure compliance with restrictions on unacceptable-risk AI "
                "and general-purpose AI model obligations."
            ),
            goal=(
                "Establish a clear risk classification for all AI systems and "
                "verify that no prohibited AI practices are in use."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "other"],
            controls=[
                # EUAIA-1.1: AI System Inventory & Classification
                ControlDefinition(
                    control_id="EUAIA-1.1",
                    title="AI System Inventory & Classification",
                    description=(
                        "All AI systems are inventoried and classified according to "
                        "EU AI Act risk tiers: unacceptable, high, limited, and "
                        "minimal risk. Classification considers intended purpose, "
                        "sector, and impact on fundamental rights."
                    ),
                    keywords=[
                        "ai risk classification", "eu ai act", "risk tier",
                        "high-risk ai", "limited risk", "minimal risk",
                        "unacceptable risk", "ai inventory", "ai classification",
                        "risk categorization", "annex iii",
                    ],
                    regex_patterns=[
                        r"(?i)(eu|european)\s+ai\s+act",
                        r"(?i)ai\s+risk\s+(classification|categoriz|tier)",
                        r"(?i)(high|limited|minimal|unacceptable)[- ]risk\s+ai",
                        r"(?i)annex\s+(iii|III|3)",
                        r"(?i)regulation\s+2024/1689",
                    ],
                    absence_indicators=[
                        "no ai risk classification",
                        "ai systems not classified by risk",
                        "eu ai act not addressed",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-1.1-Q1",
                            text=(
                                "Are all AI systems inventoried and classified "
                                "according to the EU AI Act risk categories "
                                "(unacceptable, high, limited, minimal)?"
                            ),
                            guidance=(
                                "Classification should follow Annex III criteria and "
                                "consider intended purpose, deployment context, and "
                                "impact on fundamental rights."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-1.1-Q2",
                            text=(
                                "Is the classification methodology documented and "
                                "applied consistently across the organization?"
                            ),
                            guidance=(
                                "A standardized assessment template ensures consistent "
                                "classification and supports audit readiness."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.2,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Classification Gap",
                    maturity_criteria={
                        "L1": "No AI risk classification performed",
                        "L2": "Partial classification of some AI systems",
                        "L3": "All AI systems classified per EU AI Act tiers",
                        "L4": "Classification integrated into deployment workflows",
                        "L5": "Automated classification with continuous reclassification",
                    },
                ),
                # EUAIA-1.2: Prohibited AI Practices Check
                ControlDefinition(
                    control_id="EUAIA-1.2",
                    title="Prohibited AI Practices Check",
                    description=(
                        "The organization verifies that no AI systems engage in "
                        "prohibited practices as defined in Article 5, including "
                        "subliminal manipulation, exploitation of vulnerabilities, "
                        "social scoring, and certain predictive policing uses."
                    ),
                    keywords=[
                        "prohibited ai", "prohibited practices", "article 5",
                        "subliminal manipulation", "social scoring",
                        "exploitation of vulnerabilities", "unacceptable ai",
                        "banned ai", "ai prohibition",
                    ],
                    regex_patterns=[
                        r"(?i)prohibited\s+(ai\s+)?practices?",
                        r"(?i)article\s+5.*ai\s+act",
                        r"(?i)subliminal\s+(manipulation|technique)",
                        r"(?i)social\s+scoring",
                        r"(?i)(banned|forbidden)\s+ai",
                    ],
                    absence_indicators=[
                        "prohibited practices not checked",
                        "no screening for banned ai",
                        "article 5 compliance not verified",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-1.2-Q1",
                            text=(
                                "Has the organization verified that no AI systems "
                                "engage in prohibited practices per Article 5 of "
                                "the EU AI Act?"
                            ),
                            guidance=(
                                "Prohibited practices include subliminal manipulation, "
                                "exploitation of age/disability, social scoring by "
                                "public authorities, and untargeted scraping for "
                                "facial recognition databases."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-1.2-Q2",
                            text=(
                                "Is there a screening process to evaluate new AI "
                                "systems and use cases against the prohibited "
                                "practices list before deployment?"
                            ),
                            guidance=(
                                "Pre-deployment screening should be mandatory and "
                                "documented for all new AI systems."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.3,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Prohibited Practice Risk",
                    maturity_criteria={
                        "L1": "No prohibited practices screening",
                        "L2": "Informal awareness of prohibited practices",
                        "L3": "Formal screening process for all AI systems",
                        "L4": "Automated screening integrated into deployment gates",
                        "L5": "Continuous monitoring with proactive compliance",
                    },
                ),
                # EUAIA-1.3: High-Risk System Identification
                ControlDefinition(
                    control_id="EUAIA-1.3",
                    title="High-Risk AI System Identification",
                    description=(
                        "AI systems that fall under Annex III high-risk categories "
                        "are identified, including those used in critical "
                        "infrastructure, education, employment, law enforcement, "
                        "migration, and administration of justice."
                    ),
                    keywords=[
                        "high-risk ai", "annex iii", "high risk identification",
                        "critical infrastructure ai", "safety component",
                        "biometric identification", "employment ai",
                        "law enforcement ai", "high risk category",
                    ],
                    regex_patterns=[
                        r"(?i)high[- ]risk\s+ai\s+(system|identification|category)",
                        r"(?i)annex\s+(iii|III|3)\s+(high[- ]risk|categor)",
                        r"(?i)critical\s+infrastructure.*ai",
                        r"(?i)(biometric|employment|education).*ai.*high[- ]risk",
                    ],
                    absence_indicators=[
                        "high-risk ai not identified",
                        "annex iii assessment not performed",
                        "no high-risk classification",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-1.3-Q1",
                            text=(
                                "Are AI systems assessed against Annex III high-risk "
                                "categories to determine if they qualify as high-risk?"
                            ),
                            guidance=(
                                "Categories include biometric identification, critical "
                                "infrastructure management, education, employment, "
                                "essential services, law enforcement, and migration."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-1.3-Q2",
                            text=(
                                "Are high-risk determinations documented with "
                                "rationale and reviewed when system purpose changes?"
                            ),
                            guidance=(
                                "Documentation should explain why a system is or is "
                                "not classified as high-risk and be updated on change."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.1,
                    architecture_layer="Governance Layer",
                    vulnerability_class="High-Risk Identification Gap",
                    maturity_criteria={
                        "L1": "No high-risk identification process",
                        "L2": "Partial assessment of some AI systems",
                        "L3": "Systematic Annex III assessment for all AI systems",
                        "L4": "Automated high-risk screening in deployment pipeline",
                        "L5": "Continuous reclassification with regulatory tracking",
                    },
                ),
                # EUAIA-1.4: General-Purpose AI Model Obligations
                ControlDefinition(
                    control_id="EUAIA-1.4",
                    title="General-Purpose AI Model Obligations",
                    description=(
                        "General-purpose AI (GPAI) models and foundation models are "
                        "identified with compliance obligations including technical "
                        "documentation, copyright compliance, and systemic risk "
                        "assessment for high-capability models."
                    ),
                    keywords=[
                        "general purpose ai", "gpai", "foundation model",
                        "systemic risk", "gpai model", "large language model",
                        "frontier model", "ai model obligations",
                        "copyright compliance", "model provider",
                    ],
                    regex_patterns=[
                        r"(?i)general[- ]purpose\s+ai",
                        r"(?i)gpai\s+(model|obligation|provider)",
                        r"(?i)foundation\s+model",
                        r"(?i)systemic\s+risk.*ai\s+model",
                        r"(?i)frontier\s+model",
                    ],
                    absence_indicators=[
                        "gpai obligations not addressed",
                        "foundation model compliance not assessed",
                        "no general purpose ai governance",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-1.4-Q1",
                            text=(
                                "Are general-purpose AI models identified and "
                                "assessed for compliance with GPAI-specific "
                                "obligations in the EU AI Act?"
                            ),
                            guidance=(
                                "Obligations include technical documentation, "
                                "copyright policy compliance, and content "
                                "summarization for training data."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-1.4-Q2",
                            text=(
                                "For GPAI models with systemic risk, are additional "
                                "obligations met including adversarial testing and "
                                "incident reporting?"
                            ),
                            guidance=(
                                "Systemic risk models (above compute thresholds) "
                                "require red-teaming, cybersecurity measures, and "
                                "serious incident reporting."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="GPAI Compliance Gap",
                    maturity_criteria={
                        "L1": "No GPAI identification or compliance",
                        "L2": "Awareness of GPAI obligations",
                        "L3": "GPAI models identified with compliance documentation",
                        "L4": "Systemic risk assessment for high-capability models",
                        "L5": "Automated GPAI compliance with regulatory reporting",
                    },
                ),
                # EUAIA-1.5: Real-Time Biometric Identification Controls
                ControlDefinition(
                    control_id="EUAIA-1.5",
                    title="Real-Time Biometric Identification Controls",
                    description=(
                        "Controls for real-time remote biometric identification "
                        "systems in publicly accessible spaces, ensuring compliance "
                        "with strict conditions and exceptions defined in the Act."
                    ),
                    keywords=[
                        "biometric identification", "facial recognition",
                        "real-time biometric", "remote biometric",
                        "biometric surveillance", "biometric data",
                        "biometric ai", "live facial recognition",
                    ],
                    regex_patterns=[
                        r"(?i)real[- ]time\s+(remote\s+)?biometric",
                        r"(?i)biometric\s+identification\s+(system|control)",
                        r"(?i)facial\s+recognition.*public",
                        r"(?i)biometric\s+surveillance",
                    ],
                    absence_indicators=[
                        "biometric controls not assessed",
                        "no biometric identification governance",
                        "facial recognition governance absent",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-1.5-Q1",
                            text=(
                                "Are real-time biometric identification systems "
                                "identified and assessed for compliance with EU AI "
                                "Act restrictions?"
                            ),
                            guidance=(
                                "Real-time remote biometric identification in public "
                                "spaces is generally prohibited except for narrowly "
                                "defined law enforcement exceptions."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-1.5-Q2",
                            text=(
                                "If biometric identification systems are used, are "
                                "appropriate safeguards, authorizations, and "
                                "limitations documented?"
                            ),
                            guidance=(
                                "Safeguards include prior authorization, temporal "
                                "and geographic limitations, and fundamental rights "
                                "impact assessments."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.1,
                    architecture_layer="Security Layer",
                    vulnerability_class="Biometric Risk",
                    maturity_criteria={
                        "L1": "No biometric identification governance",
                        "L2": "Awareness of biometric restrictions",
                        "L3": "Biometric systems identified with compliance controls",
                        "L4": "Automated biometric use monitoring and authorization",
                        "L5": "Full compliance with continuous audit trail",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # EUAIA-2 — High-Risk AI System Requirements
    # ------------------------------------------------------------------
    def _high_risk_requirements(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="EUAIA-2",
            title="High-Risk AI System Requirements",
            description=(
                "Ensure that high-risk AI systems meet the mandatory requirements "
                "defined in Chapter III, Section 2 of the EU AI Act covering risk "
                "management, data governance, documentation, transparency, human "
                "oversight, and technical robustness."
            ),
            goal=(
                "Achieve full compliance with mandatory requirements for all "
                "high-risk AI systems before deployment and throughout operation."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "log", "data", "other"],
            controls=[
                # EUAIA-2.1: Risk Management System
                ControlDefinition(
                    control_id="EUAIA-2.1",
                    title="Risk Management System",
                    description=(
                        "A risk management system is established, implemented, "
                        "documented, and maintained for each high-risk AI system "
                        "as a continuous iterative process throughout the lifecycle."
                    ),
                    keywords=[
                        "risk management system", "high-risk ai",
                        "risk management process", "ai risk lifecycle",
                        "iterative risk management", "residual risk",
                        "risk elimination", "risk mitigation",
                    ],
                    regex_patterns=[
                        r"(?i)risk\s+management\s+system.*high[- ]risk",
                        r"(?i)high[- ]risk\s+ai.*risk\s+management",
                        r"(?i)residual\s+risk.*ai",
                        r"(?i)iterative\s+risk.*ai\s+lifecycle",
                    ],
                    absence_indicators=[
                        "no risk management for high-risk ai",
                        "risk management system not established",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-2.1-Q1",
                            text=(
                                "Is a risk management system established and "
                                "maintained for each high-risk AI system as a "
                                "continuous iterative process?"
                            ),
                            guidance=(
                                "The system must identify and analyze known and "
                                "foreseeable risks, estimate and evaluate risks, "
                                "and adopt risk management measures."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-2.1-Q2",
                            text=(
                                "Are residual risks assessed and determined to be "
                                "acceptable for each high-risk AI system?"
                            ),
                            guidance=(
                                "Residual risk must be judged acceptable when "
                                "considering the overall system and its safeguards."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.2,
                    architecture_layer="Risk Management Layer",
                    vulnerability_class="Risk Management Gap",
                    maturity_criteria={
                        "L1": "No risk management system for high-risk AI",
                        "L2": "Initial risk assessment for some systems",
                        "L3": "Documented risk management system per requirement",
                        "L4": "Continuous iterative risk management with metrics",
                        "L5": "Automated risk management with real-time optimization",
                    },
                ),
                # EUAIA-2.2: Data Governance & Quality
                ControlDefinition(
                    control_id="EUAIA-2.2",
                    title="Data Governance & Quality",
                    description=(
                        "Training, validation, and testing datasets for high-risk "
                        "AI systems are subject to data governance and management "
                        "practices ensuring quality, relevance, representativeness, "
                        "and freedom from errors."
                    ),
                    keywords=[
                        "data governance", "data quality", "training data",
                        "validation data", "data representativeness",
                        "data bias", "dataset quality", "data management",
                        "data annotation", "data labeling",
                    ],
                    regex_patterns=[
                        r"(?i)data\s+(governance|quality).*high[- ]risk",
                        r"(?i)(training|validation|testing)\s+data\s+(governance|quality)",
                        r"(?i)data\s+representativeness",
                        r"(?i)data\s+(annotation|labeling)\s+quality",
                    ],
                    absence_indicators=[
                        "no data governance for ai",
                        "data quality not assessed",
                        "training data governance absent",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-2.2-Q1",
                            text=(
                                "Are data governance and management practices in "
                                "place for training, validation, and testing datasets "
                                "of high-risk AI systems?"
                            ),
                            guidance=(
                                "Practices should ensure data is relevant, "
                                "representative, free of errors, and complete "
                                "with appropriate statistical properties."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-2.2-Q2",
                            text=(
                                "Are potential biases in datasets identified and "
                                "addressed through appropriate measures?"
                            ),
                            guidance=(
                                "Bias detection should cover both data collection "
                                "and labeling processes, with documented mitigations."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.1,
                    architecture_layer="Data & Model Layer",
                    vulnerability_class="Data Governance Gap",
                    maturity_criteria={
                        "L1": "No data governance for AI datasets",
                        "L2": "Basic data quality checks",
                        "L3": "Comprehensive data governance with bias assessment",
                        "L4": "Automated data quality monitoring and validation",
                        "L5": "Advanced data governance with continuous quality assurance",
                    },
                ),
                # EUAIA-2.3: Technical Documentation
                ControlDefinition(
                    control_id="EUAIA-2.3",
                    title="Technical Documentation",
                    description=(
                        "Technical documentation is drawn up for each high-risk AI "
                        "system before placement on the market or putting into "
                        "service, demonstrating compliance with requirements."
                    ),
                    keywords=[
                        "technical documentation", "system documentation",
                        "compliance documentation", "design specification",
                        "model documentation", "ai documentation",
                        "CE marking", "conformity documentation",
                    ],
                    regex_patterns=[
                        r"(?i)technical\s+documentation.*high[- ]risk",
                        r"(?i)(design|system)\s+specification.*ai",
                        r"(?i)CE\s+marking.*documentation",
                        r"(?i)conformity\s+documentation.*ai",
                    ],
                    absence_indicators=[
                        "no technical documentation for ai",
                        "compliance documentation not prepared",
                        "design specifications not documented",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-2.3-Q1",
                            text=(
                                "Is comprehensive technical documentation prepared "
                                "for each high-risk AI system before market placement "
                                "or deployment?"
                            ),
                            guidance=(
                                "Documentation must include system description, "
                                "design choices, architecture, algorithms, data "
                                "requirements, and performance metrics."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Documentation Gap",
                    maturity_criteria={
                        "L1": "No technical documentation",
                        "L2": "Partial documentation for some systems",
                        "L3": "Complete documentation per Annex IV requirements",
                        "L4": "Documentation continuously updated and verified",
                        "L5": "Automated documentation generation and validation",
                    },
                ),
                # EUAIA-2.4: Record-Keeping & Logging
                ControlDefinition(
                    control_id="EUAIA-2.4",
                    title="Record-Keeping & Logging",
                    description=(
                        "High-risk AI systems are designed to automatically record "
                        "events (logs) relevant to identifying risks, facilitating "
                        "post-market monitoring, and enabling traceability."
                    ),
                    keywords=[
                        "record keeping", "logging", "audit trail",
                        "event logging", "traceability", "ai logging",
                        "automatic recording", "ai audit log",
                        "post-market monitoring log",
                    ],
                    regex_patterns=[
                        r"(?i)(record[- ]keeping|logging).*high[- ]risk\s+ai",
                        r"(?i)audit\s+trail.*ai",
                        r"(?i)automatic\s+recording.*ai",
                        r"(?i)traceability.*ai\s+system",
                    ],
                    absence_indicators=[
                        "no ai logging implemented",
                        "audit trail not maintained",
                        "traceability not enabled",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-2.4-Q1",
                            text=(
                                "Do high-risk AI systems automatically record "
                                "events that are relevant for traceability and "
                                "post-market monitoring?"
                            ),
                            guidance=(
                                "Logs should capture inputs, outputs, decisions, "
                                "system events, and performance metrics at a level "
                                "enabling incident investigation."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-2.4-Q2",
                            text=(
                                "Are logs retained for an appropriate period and "
                                "protected against tampering?"
                            ),
                            guidance=(
                                "Retention period should align with regulatory "
                                "requirements and organizational policy, with "
                                "integrity protections."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="Logging Gap",
                    maturity_criteria={
                        "L1": "No AI-specific logging",
                        "L2": "Basic operational logging",
                        "L3": "Comprehensive logging with traceability",
                        "L4": "Tamper-proof logging with automated analysis",
                        "L5": "Intelligent logging with anomaly detection",
                    },
                ),
                # EUAIA-2.5: Transparency & User Information
                ControlDefinition(
                    control_id="EUAIA-2.5",
                    title="Transparency & User Information",
                    description=(
                        "High-risk AI systems are designed to be sufficiently "
                        "transparent to enable deployers to interpret outputs and "
                        "use them appropriately, with instructions for use provided."
                    ),
                    keywords=[
                        "transparency obligation", "user information",
                        "instructions for use", "ai transparency",
                        "interpretability", "explainability",
                        "deployer information", "ai disclosure",
                    ],
                    regex_patterns=[
                        r"(?i)transparency\s+(obligation|requirement).*ai",
                        r"(?i)instructions?\s+for\s+use.*ai",
                        r"(?i)(interpretability|explainability).*high[- ]risk",
                        r"(?i)deployer\s+(information|instruction)",
                    ],
                    absence_indicators=[
                        "no transparency measures for ai",
                        "instructions for use not provided",
                        "ai system not interpretable",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-2.5-Q1",
                            text=(
                                "Are high-risk AI systems designed to be sufficiently "
                                "transparent with appropriate instructions for use?"
                            ),
                            guidance=(
                                "Instructions must include provider identity, system "
                                "characteristics, performance, limitations, and "
                                "intended purpose."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-2.5-Q2",
                            text=(
                                "Are deployers provided with sufficient information "
                                "to interpret AI system outputs correctly?"
                            ),
                            guidance=(
                                "Information should enable deployers to understand "
                                "confidence levels, limitations, and appropriate "
                                "use contexts."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Transparency Gap",
                    maturity_criteria={
                        "L1": "No transparency measures",
                        "L2": "Basic system descriptions available",
                        "L3": "Comprehensive instructions for use provided",
                        "L4": "Interactive transparency with explainability tools",
                        "L5": "Real-time explainability integrated into outputs",
                    },
                ),
                # EUAIA-2.6: Human Oversight Mechanisms
                ControlDefinition(
                    control_id="EUAIA-2.6",
                    title="Human Oversight Mechanisms",
                    description=(
                        "High-risk AI systems are designed to enable effective "
                        "human oversight, including the ability to understand, "
                        "monitor, intervene, and override system behavior."
                    ),
                    keywords=[
                        "human oversight", "human in the loop",
                        "human on the loop", "human control",
                        "override mechanism", "intervention capability",
                        "stop button", "human supervision",
                    ],
                    regex_patterns=[
                        r"(?i)human\s+(oversight|in[- ]the[- ]loop|on[- ]the[- ]loop)",
                        r"(?i)human\s+(control|supervision).*ai",
                        r"(?i)(override|intervention)\s+(mechanism|capability).*ai",
                        r"(?i)stop\s+button.*ai",
                    ],
                    absence_indicators=[
                        "no human oversight for ai",
                        "human override not available",
                        "no human in the loop",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-2.6-Q1",
                            text=(
                                "Are high-risk AI systems designed to enable "
                                "effective human oversight, including monitoring, "
                                "intervention, and override capabilities?"
                            ),
                            guidance=(
                                "Human oversight measures should be proportionate "
                                "to risk level and enable meaningful human control "
                                "over system operation."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-2.6-Q2",
                            text=(
                                "Can human operators understand AI system "
                                "capabilities and limitations sufficiently to "
                                "exercise effective oversight?"
                            ),
                            guidance=(
                                "Operators should be trained and provided with tools "
                                "to detect automation bias and anomalous behavior."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.2,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Human Oversight Gap",
                    maturity_criteria={
                        "L1": "No human oversight mechanisms",
                        "L2": "Basic human review of some outputs",
                        "L3": "Designed-in oversight with intervention capabilities",
                        "L4": "Active monitoring with automated alerting to humans",
                        "L5": "Adaptive oversight calibrated to context and risk",
                    },
                ),
                # EUAIA-2.7: Accuracy, Robustness & Cybersecurity
                ControlDefinition(
                    control_id="EUAIA-2.7",
                    title="Accuracy, Robustness & Cybersecurity",
                    description=(
                        "High-risk AI systems achieve appropriate levels of "
                        "accuracy, robustness, and cybersecurity throughout their "
                        "lifecycle, with resilience against errors, faults, and "
                        "adversarial attacks."
                    ),
                    keywords=[
                        "accuracy", "robustness", "cybersecurity",
                        "ai security", "adversarial resilience",
                        "model accuracy", "ai robustness",
                        "cyber resilience", "ai attack resistance",
                    ],
                    regex_patterns=[
                        r"(?i)(accuracy|robustness|cybersecurity).*high[- ]risk\s+ai",
                        r"(?i)adversarial\s+(resilience|resistance|attack).*ai",
                        r"(?i)cyber\s+(resilience|security).*ai",
                        r"(?i)ai\s+attack\s+resistance",
                    ],
                    absence_indicators=[
                        "accuracy requirements not met",
                        "no cybersecurity for ai",
                        "robustness not tested",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-2.7-Q1",
                            text=(
                                "Do high-risk AI systems meet declared accuracy "
                                "levels and are these levels communicated to deployers?"
                            ),
                            guidance=(
                                "Accuracy levels should be measured, documented, "
                                "and clearly communicated in instructions for use."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-2.7-Q2",
                            text=(
                                "Are cybersecurity measures implemented to protect "
                                "high-risk AI systems against adversarial attacks, "
                                "data poisoning, and model manipulation?"
                            ),
                            guidance=(
                                "Measures should address data poisoning, adversarial "
                                "examples, model extraction, and confidentiality "
                                "attacks on training data."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.2,
                    architecture_layer="Security Layer",
                    vulnerability_class="Security Vulnerability",
                    maturity_criteria={
                        "L1": "No accuracy, robustness, or cybersecurity measures",
                        "L2": "Basic accuracy tracking and security controls",
                        "L3": "Comprehensive testing for accuracy, robustness, security",
                        "L4": "Continuous monitoring with adversarial testing",
                        "L5": "Adaptive security with real-time threat response",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # EUAIA-3 — Transparency & Limited-Risk Obligations
    # ------------------------------------------------------------------
    def _transparency_obligations(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="EUAIA-3",
            title="Transparency & Limited-Risk Obligations",
            description=(
                "Ensure transparency obligations are met for AI systems that "
                "interact with humans, generate content, or perform emotion "
                "recognition, including labeling and disclosure requirements."
            ),
            goal=(
                "Enable individuals to be aware when they are interacting with AI "
                "or exposed to AI-generated content through appropriate disclosures."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "config", "other"],
            controls=[
                # EUAIA-3.1: AI-Generated Content Labeling
                ControlDefinition(
                    control_id="EUAIA-3.1",
                    title="AI-Generated Content Labeling",
                    description=(
                        "AI-generated or manipulated content (text, image, audio, "
                        "video) is labeled in a machine-readable format to indicate "
                        "it was artificially generated or manipulated."
                    ),
                    keywords=[
                        "ai generated content", "content labeling",
                        "synthetic content", "ai content marking",
                        "machine readable label", "content provenance",
                        "c2pa", "content authenticity", "watermarking",
                    ],
                    regex_patterns=[
                        r"(?i)ai[- ]generated\s+content\s+(label|mark|disclos)",
                        r"(?i)synthetic\s+content\s+(label|disclosure|mark)",
                        r"(?i)(c2pa|content\s+authenticity|watermark).*ai",
                        r"(?i)content\s+provenance",
                    ],
                    absence_indicators=[
                        "ai content not labeled",
                        "no content provenance marking",
                        "synthetic content not disclosed",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-3.1-Q1",
                            text=(
                                "Is AI-generated or manipulated content labeled in "
                                "a machine-readable format to indicate artificial "
                                "generation?"
                            ),
                            guidance=(
                                "Labeling should use established standards like C2PA "
                                "and be detectable by both humans and machines."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-3.1-Q2",
                            text=(
                                "Are technical measures (watermarking, metadata) "
                                "applied to AI-generated content to ensure "
                                "traceability?"
                            ),
                            guidance=(
                                "Technical measures should be robust against "
                                "reasonable modification attempts."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data & Model Layer",
                    vulnerability_class="Content Provenance Gap",
                    maturity_criteria={
                        "L1": "No AI content labeling",
                        "L2": "Manual labeling of some content",
                        "L3": "Systematic labeling with machine-readable format",
                        "L4": "Automated labeling integrated into content pipelines",
                        "L5": "Advanced provenance tracking with tamper resistance",
                    },
                ),
                # EUAIA-3.2: Chatbot Disclosure
                ControlDefinition(
                    control_id="EUAIA-3.2",
                    title="Chatbot & AI Interaction Disclosure",
                    description=(
                        "Persons interacting with AI systems (chatbots, virtual "
                        "assistants) are informed that they are interacting with "
                        "an AI system unless this is obvious from the circumstances."
                    ),
                    keywords=[
                        "chatbot disclosure", "ai interaction disclosure",
                        "ai notification", "virtual assistant disclosure",
                        "conversational ai disclosure", "bot disclosure",
                        "ai system notification",
                    ],
                    regex_patterns=[
                        r"(?i)(chatbot|bot|virtual\s+assistant)\s+disclosure",
                        r"(?i)ai\s+(interaction|system)\s+(disclosure|notification)",
                        r"(?i)inform.*interacting\s+with\s+(an?\s+)?ai",
                    ],
                    absence_indicators=[
                        "no chatbot disclosure",
                        "ai interaction not disclosed",
                        "users not informed of ai",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-3.2-Q1",
                            text=(
                                "Are users informed when they are interacting with "
                                "an AI system such as a chatbot or virtual assistant?"
                            ),
                            guidance=(
                                "Disclosure should be timely, clear, and provided "
                                "before or at the start of the interaction."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Disclosure Gap",
                    maturity_criteria={
                        "L1": "No chatbot or AI interaction disclosure",
                        "L2": "Disclosure for some AI interactions",
                        "L3": "Systematic disclosure for all AI-facing interactions",
                        "L4": "Contextual disclosure adapted to user needs",
                        "L5": "Proactive transparency with user control options",
                    },
                ),
                # EUAIA-3.3: Emotion Recognition Transparency
                ControlDefinition(
                    control_id="EUAIA-3.3",
                    title="Emotion Recognition Transparency",
                    description=(
                        "Deployers of emotion recognition systems inform individuals "
                        "about the operation of the system and process personal data "
                        "in accordance with applicable regulations."
                    ),
                    keywords=[
                        "emotion recognition", "emotion detection",
                        "sentiment analysis", "affective computing",
                        "emotion ai", "facial emotion", "biometric emotion",
                    ],
                    regex_patterns=[
                        r"(?i)emotion\s+(recognition|detection)\s+(transparency|disclosure)",
                        r"(?i)affective\s+computing\s+(transparency|disclosure)",
                        r"(?i)emotion\s+ai\s+(disclosure|notification)",
                    ],
                    absence_indicators=[
                        "emotion recognition not disclosed",
                        "no transparency for emotion ai",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-3.3-Q1",
                            text=(
                                "If emotion recognition systems are used, are "
                                "individuals informed about the operation of these "
                                "systems?"
                            ),
                            guidance=(
                                "Notification should explain what is being detected, "
                                "how data is processed, and individual rights."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-3.3-Q2",
                            text=(
                                "Is emotion recognition data processed in compliance "
                                "with GDPR and the EU AI Act restrictions?"
                            ),
                            guidance=(
                                "Processing must have a lawful basis and comply with "
                                "workplace and educational context restrictions."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Emotion AI Gap",
                    maturity_criteria={
                        "L1": "No emotion recognition transparency",
                        "L2": "Basic awareness of requirements",
                        "L3": "Transparent notification for all emotion AI uses",
                        "L4": "Automated disclosure with consent management",
                        "L5": "Comprehensive emotion AI governance program",
                    },
                ),
                # EUAIA-3.4: Deepfake Labeling
                ControlDefinition(
                    control_id="EUAIA-3.4",
                    title="Deepfake Labeling",
                    description=(
                        "AI systems that generate or manipulate image, audio, or "
                        "video content constituting deepfakes disclose that the "
                        "content has been artificially generated or manipulated."
                    ),
                    keywords=[
                        "deepfake", "deep fake", "synthetic media",
                        "deepfake labeling", "manipulated content",
                        "ai generated video", "ai generated image",
                        "face swap", "synthetic voice",
                    ],
                    regex_patterns=[
                        r"(?i)deep\s*fake\s+(label|disclos|mark|detect)",
                        r"(?i)synthetic\s+media\s+(label|disclos|governance)",
                        r"(?i)(manipulated|generated)\s+(video|audio|image)\s+disclos",
                    ],
                    absence_indicators=[
                        "deepfakes not labeled",
                        "no deepfake disclosure",
                        "synthetic media not governed",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-3.4-Q1",
                            text=(
                                "Are AI systems that generate deepfake content "
                                "required to disclose that content is artificially "
                                "generated or manipulated?"
                            ),
                            guidance=(
                                "Disclosure must be clear, conspicuous, and include "
                                "machine-readable labeling where technically feasible."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-3.4-Q2",
                            text=(
                                "Are deepfake detection capabilities deployed to "
                                "identify synthetically generated or manipulated "
                                "content?"
                            ),
                            guidance=(
                                "Detection capabilities complement labeling to "
                                "address content from non-compliant sources."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Security Layer",
                    vulnerability_class="Deepfake Risk",
                    maturity_criteria={
                        "L1": "No deepfake governance",
                        "L2": "Awareness of deepfake obligations",
                        "L3": "Systematic deepfake labeling and disclosure",
                        "L4": "Automated deepfake detection and labeling",
                        "L5": "Advanced synthetic media governance with provenance",
                    },
                ),
                # EUAIA-3.5: General-Purpose AI Transparency
                ControlDefinition(
                    control_id="EUAIA-3.5",
                    title="General-Purpose AI Transparency",
                    description=(
                        "Providers of general-purpose AI models comply with "
                        "transparency obligations including model documentation, "
                        "training data summaries, and copyright compliance "
                        "information."
                    ),
                    keywords=[
                        "gpai transparency", "general purpose ai transparency",
                        "model transparency", "training data summary",
                        "copyright compliance", "foundation model transparency",
                        "model card", "model documentation",
                    ],
                    regex_patterns=[
                        r"(?i)g(eneral[- ]purpose\s+)?pai\s+transparency",
                        r"(?i)foundation\s+model\s+transparency",
                        r"(?i)training\s+data\s+summary",
                        r"(?i)copyright\s+compliance.*ai\s+model",
                    ],
                    absence_indicators=[
                        "no gpai transparency measures",
                        "model documentation not provided",
                        "training data not summarized",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-3.5-Q1",
                            text=(
                                "Do general-purpose AI model providers supply "
                                "adequate technical documentation and training "
                                "data summaries?"
                            ),
                            guidance=(
                                "Documentation should include model capabilities, "
                                "limitations, intended uses, and a sufficiently "
                                "detailed summary of training data content."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-3.5-Q2",
                            text=(
                                "Is there a process to verify copyright compliance "
                                "for AI training data as required by the EU AI Act?"
                            ),
                            guidance=(
                                "Providers must have a policy to comply with EU "
                                "copyright law, including the text and data mining "
                                "opt-out provisions."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="GPAI Transparency Gap",
                    maturity_criteria={
                        "L1": "No GPAI transparency measures",
                        "L2": "Basic model documentation available",
                        "L3": "Comprehensive documentation with data summaries",
                        "L4": "Automated transparency reporting and updates",
                        "L5": "Full lifecycle transparency with copyright tracking",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # EUAIA-4 — Governance & Conformity Assessment
    # ------------------------------------------------------------------
    def _governance_conformity(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="EUAIA-4",
            title="Governance & Conformity Assessment",
            description=(
                "Establish governance structures and complete conformity assessment "
                "procedures required for high-risk AI systems, including registration, "
                "post-market monitoring, and incident reporting."
            ),
            goal=(
                "Ensure organizational readiness for EU AI Act compliance through "
                "conformity assessment, registration, monitoring, and enforcement "
                "preparation."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "log", "other"],
            controls=[
                # EUAIA-4.1: Conformity Assessment Procedures
                ControlDefinition(
                    control_id="EUAIA-4.1",
                    title="Conformity Assessment Procedures",
                    description=(
                        "Conformity assessment procedures are completed for high-risk "
                        "AI systems before market placement, including internal "
                        "assessment or third-party assessment as required by the "
                        "risk category."
                    ),
                    keywords=[
                        "conformity assessment", "CE marking",
                        "self-assessment", "third-party assessment",
                        "notified body", "conformity procedure",
                        "declaration of conformity", "compliance assessment",
                    ],
                    regex_patterns=[
                        r"(?i)conformity\s+assessment.*ai",
                        r"(?i)CE\s+marking.*ai",
                        r"(?i)declaration\s+of\s+conformity",
                        r"(?i)notified\s+body.*ai",
                        r"(?i)(self|third[- ]party)[- ]assessment.*ai",
                    ],
                    absence_indicators=[
                        "no conformity assessment performed",
                        "CE marking not obtained",
                        "declaration of conformity not issued",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-4.1-Q1",
                            text=(
                                "Have conformity assessment procedures been completed "
                                "for all high-risk AI systems before market placement "
                                "or deployment?"
                            ),
                            guidance=(
                                "Assessment type (internal or third-party) depends "
                                "on the AI system category as defined in the Act."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-4.1-Q2",
                            text=(
                                "Has a declaration of conformity been issued and "
                                "CE marking affixed for applicable high-risk AI "
                                "systems?"
                            ),
                            guidance=(
                                "The declaration must be kept up to date and made "
                                "available to national authorities on request."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.2,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Conformity Gap",
                    maturity_criteria={
                        "L1": "No conformity assessment performed",
                        "L2": "Assessment planned but not completed",
                        "L3": "Conformity assessment completed with documentation",
                        "L4": "Regular reassessment with change management",
                        "L5": "Automated continuous conformity validation",
                    },
                ),
                # EUAIA-4.2: EU Database Registration
                ControlDefinition(
                    control_id="EUAIA-4.2",
                    title="EU Database Registration",
                    description=(
                        "High-risk AI systems and their providers are registered "
                        "in the EU database before market placement or putting "
                        "into service, with required information maintained."
                    ),
                    keywords=[
                        "eu database", "ai registration", "eu ai database",
                        "system registration", "provider registration",
                        "market placement", "ai registry eu",
                    ],
                    regex_patterns=[
                        r"(?i)eu\s+(ai\s+)?database\s+registration",
                        r"(?i)(provider|system)\s+registration.*eu",
                        r"(?i)ai\s+registry.*eu",
                    ],
                    absence_indicators=[
                        "not registered in eu database",
                        "eu ai registration not completed",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-4.2-Q1",
                            text=(
                                "Are high-risk AI systems registered in the EU "
                                "database before market placement or deployment?"
                            ),
                            guidance=(
                                "Registration requires provider information, system "
                                "description, conformity status, and deployment details."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Registration Gap",
                    maturity_criteria={
                        "L1": "No EU database registration",
                        "L2": "Registration process being established",
                        "L3": "All applicable systems registered",
                        "L4": "Registration maintained with automated updates",
                        "L5": "Integrated registration management system",
                    },
                ),
                # EUAIA-4.3: Post-Market Monitoring
                ControlDefinition(
                    control_id="EUAIA-4.3",
                    title="Post-Market Monitoring",
                    description=(
                        "A post-market monitoring system is established and "
                        "documented for high-risk AI systems to collect, document, "
                        "and analyze relevant data on performance throughout the "
                        "system's lifetime."
                    ),
                    keywords=[
                        "post-market monitoring", "market surveillance",
                        "ai monitoring", "deployed ai monitoring",
                        "production monitoring", "field monitoring",
                        "operational monitoring", "post-deployment monitoring",
                    ],
                    regex_patterns=[
                        r"(?i)post[- ]market\s+monitoring.*ai",
                        r"(?i)market\s+surveillance.*ai",
                        r"(?i)(deployed|production|field)\s+(ai\s+)?monitoring",
                        r"(?i)post[- ]deployment\s+monitoring",
                    ],
                    absence_indicators=[
                        "no post-market monitoring",
                        "deployed ai not monitored",
                        "no production monitoring for ai",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-4.3-Q1",
                            text=(
                                "Is a post-market monitoring system established for "
                                "high-risk AI systems to track performance in "
                                "production?"
                            ),
                            guidance=(
                                "The system should actively and systematically "
                                "collect data on performance, usage, and incidents "
                                "throughout the AI system lifetime."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-4.3-Q2",
                            text=(
                                "Is post-market monitoring data analyzed to identify "
                                "emerging risks, compliance issues, or performance "
                                "degradation?"
                            ),
                            guidance=(
                                "Analysis should trigger corrective actions, updates "
                                "to risk assessment, and regulatory reporting when "
                                "required."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.1,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="Post-Market Gap",
                    maturity_criteria={
                        "L1": "No post-market monitoring",
                        "L2": "Basic production health checks",
                        "L3": "Documented post-market monitoring system",
                        "L4": "Automated monitoring with trend analysis",
                        "L5": "Predictive monitoring with automated compliance reporting",
                    },
                ),
                # EUAIA-4.4: Incident Reporting
                ControlDefinition(
                    control_id="EUAIA-4.4",
                    title="Serious Incident Reporting",
                    description=(
                        "Serious incidents involving high-risk AI systems are "
                        "reported to the relevant market surveillance authority, "
                        "including incidents that constitute a breach of fundamental "
                        "rights obligations."
                    ),
                    keywords=[
                        "incident reporting", "serious incident",
                        "market surveillance authority", "ai incident report",
                        "regulatory reporting", "fundamental rights breach",
                        "incident notification", "ai safety report",
                    ],
                    regex_patterns=[
                        r"(?i)serious\s+incident\s+report.*ai",
                        r"(?i)market\s+surveillance\s+authority",
                        r"(?i)(regulatory|incident)\s+report.*ai",
                        r"(?i)fundamental\s+rights?\s+breach",
                    ],
                    absence_indicators=[
                        "no incident reporting process",
                        "serious incidents not reported",
                        "regulatory reporting not established",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-4.4-Q1",
                            text=(
                                "Is there a process to identify and report serious "
                                "incidents involving high-risk AI systems to the "
                                "relevant market surveillance authority?"
                            ),
                            guidance=(
                                "Serious incidents include those causing death, "
                                "serious health damage, serious disruption of "
                                "critical infrastructure, or fundamental rights "
                                "violations."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-4.4-Q2",
                            text=(
                                "Are incident reporting timelines and procedures "
                                "documented and tested?"
                            ),
                            guidance=(
                                "Reporting must occur without undue delay and within "
                                "the timeframes specified in the regulation."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.1,
                    architecture_layer="Security Layer",
                    vulnerability_class="Incident Reporting Gap",
                    maturity_criteria={
                        "L1": "No incident reporting process",
                        "L2": "General incident handling without regulatory reporting",
                        "L3": "Documented reporting process with authority contacts",
                        "L4": "Tested reporting with defined timelines and escalation",
                        "L5": "Automated incident detection and regulatory reporting",
                    },
                ),
                # EUAIA-4.5: Penalties & Enforcement Readiness
                ControlDefinition(
                    control_id="EUAIA-4.5",
                    title="Penalties & Enforcement Readiness",
                    description=(
                        "The organization is prepared for potential enforcement "
                        "actions, understands the penalty framework, and maintains "
                        "documentation and evidence to demonstrate compliance."
                    ),
                    keywords=[
                        "ai act penalties", "enforcement readiness",
                        "compliance evidence", "audit readiness",
                        "regulatory enforcement", "fine", "sanction",
                        "ai act compliance", "enforcement preparedness",
                    ],
                    regex_patterns=[
                        r"(?i)(penalties?|fines?|sanctions?).*eu\s+ai\s+act",
                        r"(?i)enforcement\s+(readiness|preparedness).*ai",
                        r"(?i)compliance\s+evidence.*ai\s+act",
                        r"(?i)audit\s+readiness.*ai",
                    ],
                    absence_indicators=[
                        "not prepared for enforcement",
                        "compliance evidence not maintained",
                        "audit readiness not assessed",
                    ],
                    questions=[
                        Question(
                            question_id="EUAIA-4.5-Q1",
                            text=(
                                "Is the organization prepared for potential EU AI Act "
                                "enforcement actions with documented compliance "
                                "evidence?"
                            ),
                            guidance=(
                                "Penalties can reach up to 35 million EUR or 7% of "
                                "global annual turnover for prohibited practice "
                                "violations. Evidence preservation is critical."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="EUAIA-4.5-Q2",
                            text=(
                                "Is there a process for responding to regulatory "
                                "inquiries and providing requested documentation "
                                "to authorities?"
                            ),
                            guidance=(
                                "Response procedures should include designated "
                                "contacts, document retrieval processes, and "
                                "communication protocols."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Enforcement Readiness Gap",
                    maturity_criteria={
                        "L1": "No enforcement readiness preparation",
                        "L2": "Basic awareness of penalty framework",
                        "L3": "Documented compliance evidence and response procedures",
                        "L4": "Regular audit readiness assessments and drills",
                        "L5": "Automated compliance evidence with real-time dashboards",
                    },
                ),
            ],
        )
