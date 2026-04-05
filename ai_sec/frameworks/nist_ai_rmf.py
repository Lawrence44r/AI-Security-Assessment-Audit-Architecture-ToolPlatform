"""
NIST AI Risk Management Framework 1.0 + AI 600-1 GenAI Supplement
Framework plugin for the AI Security Assessment Tool.

Covers the four core functions: Govern, Map, Measure, Manage.
Includes GenAI-specific controls from the AI 600-1 supplement.
"""

from typing import List

from ..models import FrameworkId, RiskLevel
from .base import FrameworkPlugin, RequirementDefinition, ControlDefinition, Question


class NISTAIRMFFramework(FrameworkPlugin):
    """NIST AI RMF 1.0 with AI 600-1 GenAI Supplement."""

    @property
    def framework_id(self) -> FrameworkId:
        return FrameworkId.NIST_AI_RMF

    @property
    def framework_name(self) -> str:
        return "NIST AI Risk Management Framework 1.0"

    @property
    def framework_version(self) -> str:
        return "1.0 + AI 600-1"

    def get_requirements(self) -> List[RequirementDefinition]:
        return [
            self._govern(),
            self._map(),
            self._measure(),
            self._manage(),
        ]

    # ------------------------------------------------------------------
    # GOV — Govern
    # ------------------------------------------------------------------
    def _govern(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="GOV",
            title="Govern",
            description=(
                "Establish and maintain AI governance structures, policies, and "
                "accountability mechanisms across the organization. Ensure that "
                "responsible AI principles are embedded in culture and operations."
            ),
            goal=(
                "Create a comprehensive governance foundation that defines roles, "
                "policies, risk appetite, and oversight for all AI systems."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "config", "log", "other"],
            controls=[
                # GOV-1: AI Governance Policies
                ControlDefinition(
                    control_id="GOV-1",
                    title="AI Governance Policies",
                    description=(
                        "Organization has documented policies that define responsible "
                        "AI use, acceptable risk levels, ethical principles, and "
                        "compliance requirements for all AI systems."
                    ),
                    keywords=[
                        "ai policy", "responsible ai", "ai governance",
                        "ai ethics", "acceptable use", "ai principles",
                        "nist ai rmf", "ai risk management", "ai strategy",
                        "trustworthy ai", "ai compliance", "ai regulation",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+(governance|policy|policies)",
                        r"(?i)responsible\s+ai",
                        r"(?i)acceptable\s+use.*ai",
                        r"(?i)ai\s+ethics\s+(policy|framework|principles)",
                        r"(?i)trustworthy\s+ai",
                    ],
                    absence_indicators=[
                        "no ai policy", "no ai governance",
                        "ai governance not established",
                        "no responsible ai framework",
                    ],
                    questions=[
                        Question(
                            question_id="GOV-1-Q1",
                            text=(
                                "Does the organization have a documented AI governance "
                                "policy that defines responsible AI principles and "
                                "acceptable use?"
                            ),
                            guidance=(
                                "Look for a formal policy document covering ethical AI "
                                "principles, risk tolerance, and compliance obligations."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="GOV-1-Q2",
                            text=(
                                "Is the AI governance policy reviewed and updated at "
                                "least annually or when significant changes occur?"
                            ),
                            guidance=(
                                "Annual reviews should be documented with version "
                                "history and approval records."
                            ),
                            weight=0.8,
                        ),
                        Question(
                            question_id="GOV-1-Q3",
                            text=(
                                "Does the policy address generative AI and foundation "
                                "model-specific risks as outlined in NIST AI 600-1?"
                            ),
                            guidance=(
                                "GenAI-specific sections should cover hallucination, "
                                "data provenance, content authenticity, and CBRN risks."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.2,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Governance Gap",
                    maturity_criteria={
                        "L1": "No AI governance policy exists",
                        "L2": "Informal or draft AI policy in progress",
                        "L3": "Documented AI governance policy approved and distributed",
                        "L4": "Policy enforced with regular compliance checks",
                        "L5": "Policy continuously updated with automated compliance monitoring",
                    },
                ),
                # GOV-2: Risk Management Strategy
                ControlDefinition(
                    control_id="GOV-2",
                    title="AI Risk Management Strategy",
                    description=(
                        "A formal AI risk management strategy is defined, documenting "
                        "risk appetite, tolerance thresholds, escalation paths, and "
                        "integration with enterprise risk management."
                    ),
                    keywords=[
                        "ai risk management", "risk appetite", "risk tolerance",
                        "risk strategy", "enterprise risk", "ai risk framework",
                        "risk assessment", "risk register", "ai risk",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+risk\s+(management|strategy|framework)",
                        r"(?i)risk\s+(appetite|tolerance).*ai",
                        r"(?i)enterprise\s+risk.*ai",
                    ],
                    absence_indicators=[
                        "no ai risk management",
                        "risk management not defined for ai",
                        "no risk appetite statement",
                    ],
                    questions=[
                        Question(
                            question_id="GOV-2-Q1",
                            text=(
                                "Has the organization defined a risk management "
                                "strategy specific to AI systems, including risk "
                                "appetite and tolerance levels?"
                            ),
                            guidance=(
                                "The strategy should integrate with enterprise risk "
                                "management and define AI-specific risk categories."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="GOV-2-Q2",
                            text=(
                                "Are escalation paths documented for AI risks that "
                                "exceed defined tolerance thresholds?"
                            ),
                            guidance=(
                                "Clear escalation procedures should name responsible "
                                "parties and timelines for each risk tier."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.1,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Risk Management Gap",
                    maturity_criteria={
                        "L1": "No AI risk strategy defined",
                        "L2": "Informal risk considerations for AI",
                        "L3": "Documented AI risk management strategy with thresholds",
                        "L4": "Strategy integrated with ERM and regularly reviewed",
                        "L5": "Dynamic risk strategy with automated risk scoring",
                    },
                ),
                # GOV-3: Roles & Responsibilities
                ControlDefinition(
                    control_id="GOV-3",
                    title="Roles & Responsibilities",
                    description=(
                        "Clear roles, responsibilities, and accountability structures "
                        "are defined for AI governance, including an AI ethics board "
                        "or committee, AI system owners, and oversight functions."
                    ),
                    keywords=[
                        "ai roles", "ai responsibilities", "ai accountability",
                        "ai ethics board", "ai committee", "ai owner",
                        "ai oversight", "raci", "responsible ai roles",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+(ethics\s+)?(board|committee)",
                        r"(?i)(roles?|responsibilities).*ai",
                        r"(?i)ai\s+(system\s+)?owner",
                        r"(?i)raci.*ai",
                    ],
                    absence_indicators=[
                        "no ai roles defined",
                        "no ai accountability",
                        "no ai ethics board",
                        "ai ownership not assigned",
                    ],
                    questions=[
                        Question(
                            question_id="GOV-3-Q1",
                            text=(
                                "Are roles and responsibilities for AI governance "
                                "clearly defined, including system ownership and "
                                "oversight accountability?"
                            ),
                            guidance=(
                                "Look for RACI matrices, role definitions, and "
                                "organizational charts for AI governance."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="GOV-3-Q2",
                            text=(
                                "Is there an AI ethics board or review committee "
                                "with authority to approve or block AI deployments?"
                            ),
                            guidance=(
                                "The board should have cross-functional representation "
                                "and documented decision-making authority."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Accountability Gap",
                    maturity_criteria={
                        "L1": "No defined AI roles or accountability",
                        "L2": "Informal AI responsibilities assigned",
                        "L3": "Documented roles with RACI matrix",
                        "L4": "Active ethics board with regular reviews",
                        "L5": "Mature governance with continuous oversight and reporting",
                    },
                ),
                # GOV-4: AI System Inventory / Registry
                ControlDefinition(
                    control_id="GOV-4",
                    title="AI System Inventory & Registry",
                    description=(
                        "A comprehensive inventory of all AI systems is maintained, "
                        "including classification by risk level, purpose, data used, "
                        "and deployment status. Covers internal and third-party AI."
                    ),
                    keywords=[
                        "ai inventory", "ai registry", "ai catalog",
                        "ai system register", "model registry", "ai asset management",
                        "model inventory", "ai classification",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+(system\s+)?(inventory|registry|catalog)",
                        r"(?i)model\s+(registry|inventory|catalog)",
                        r"(?i)ai\s+asset\s+management",
                    ],
                    absence_indicators=[
                        "no ai inventory",
                        "ai systems not cataloged",
                        "no model registry",
                        "no ai asset tracking",
                    ],
                    questions=[
                        Question(
                            question_id="GOV-4-Q1",
                            text=(
                                "Does the organization maintain a comprehensive "
                                "inventory of all AI systems, including risk "
                                "classification and deployment status?"
                            ),
                            guidance=(
                                "The inventory should cover internal, vendor, and "
                                "open-source AI components with risk ratings."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="GOV-4-Q2",
                            text=(
                                "Is the AI inventory updated when new systems are "
                                "deployed, modified, or decommissioned?"
                            ),
                            guidance=(
                                "Change management processes should trigger inventory "
                                "updates automatically or through defined workflows."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Asset Management Gap",
                    maturity_criteria={
                        "L1": "No AI inventory exists",
                        "L2": "Partial or ad-hoc AI tracking",
                        "L3": "Complete inventory with risk classification",
                        "L4": "Automated inventory with lifecycle tracking",
                        "L5": "Real-time AI asset management with automated discovery",
                    },
                ),
                # GOV-5: Third-Party AI Governance
                ControlDefinition(
                    control_id="GOV-5",
                    title="Third-Party AI Governance",
                    description=(
                        "Governance controls for third-party AI systems, APIs, and "
                        "models including vendor risk assessment, contractual "
                        "requirements, and ongoing monitoring of external AI services."
                    ),
                    keywords=[
                        "third-party ai", "vendor ai", "ai supply chain",
                        "ai procurement", "vendor risk", "ai vendor assessment",
                        "external ai", "ai api governance", "saas ai",
                    ],
                    regex_patterns=[
                        r"(?i)third[- ]party\s+ai",
                        r"(?i)vendor.*ai\s+(risk|assessment|governance)",
                        r"(?i)ai\s+(supply\s+chain|procurement)",
                        r"(?i)external\s+ai\s+(service|api|model)",
                    ],
                    absence_indicators=[
                        "no third-party ai assessment",
                        "vendor ai not governed",
                        "no ai supply chain controls",
                    ],
                    questions=[
                        Question(
                            question_id="GOV-5-Q1",
                            text=(
                                "Does the organization have a process for assessing "
                                "and governing third-party AI systems and services?"
                            ),
                            guidance=(
                                "Vendor assessment should cover data handling, model "
                                "transparency, security practices, and SLA guarantees."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="GOV-5-Q2",
                            text=(
                                "Are contractual requirements defined for third-party "
                                "AI providers covering security, privacy, and "
                                "performance guarantees?"
                            ),
                            guidance=(
                                "Contracts should include data processing terms, "
                                "audit rights, incident notification, and SLAs."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Supply Chain Risk",
                    maturity_criteria={
                        "L1": "No third-party AI governance",
                        "L2": "Ad-hoc vendor assessments",
                        "L3": "Formal vendor AI assessment process",
                        "L4": "Continuous vendor monitoring with contractual controls",
                        "L5": "Automated supply-chain risk management for AI",
                    },
                ),
                # GOV-6: Workforce AI Security Training
                ControlDefinition(
                    control_id="GOV-6",
                    title="Workforce AI Security Training",
                    description=(
                        "Training and awareness programs ensure that personnel "
                        "understand AI risks, responsible use, security requirements, "
                        "and their governance responsibilities."
                    ),
                    keywords=[
                        "ai training", "ai awareness", "ai security training",
                        "ai literacy", "responsible ai training",
                        "ai workforce", "ai competency", "ai education",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+(security\s+)?training",
                        r"(?i)ai\s+(awareness|literacy|competenc)",
                        r"(?i)responsible\s+ai\s+training",
                        r"(?i)workforce.*ai\s+(training|education)",
                    ],
                    absence_indicators=[
                        "no ai training program",
                        "ai awareness not conducted",
                        "no ai security training",
                    ],
                    questions=[
                        Question(
                            question_id="GOV-6-Q1",
                            text=(
                                "Does the organization provide AI security and "
                                "responsible use training to relevant personnel?"
                            ),
                            guidance=(
                                "Training should cover AI risks, safe usage, data "
                                "handling, and incident reporting procedures."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="GOV-6-Q2",
                            text=(
                                "Is AI training role-specific, covering developers, "
                                "operators, and decision-makers with appropriate depth?"
                            ),
                            guidance=(
                                "Different roles need different training: developers "
                                "need secure AI development, executives need risk "
                                "governance awareness."
                            ),
                            weight=0.7,
                        ),
                        Question(
                            question_id="GOV-6-Q3",
                            text=(
                                "Are training completion rates tracked and is "
                                "refresher training conducted periodically?"
                            ),
                            guidance=(
                                "Completion metrics and periodic refreshers ensure "
                                "sustained awareness as AI risks evolve."
                            ),
                            weight=0.6,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Awareness Gap",
                    maturity_criteria={
                        "L1": "No AI training program",
                        "L2": "Basic AI awareness materials available",
                        "L3": "Formal role-based AI training program",
                        "L4": "Training tracked with completion metrics",
                        "L5": "Adaptive training with continuous skill assessment",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # MAP — Map
    # ------------------------------------------------------------------
    def _map(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="MAP",
            title="Map",
            description=(
                "Identify, document, and categorize AI systems, their contexts, "
                "risks, stakeholders, and potential impacts to establish a clear "
                "understanding of the AI risk landscape."
            ),
            goal=(
                "Build a comprehensive map of AI systems, their risk profiles, "
                "stakeholder impacts, and contextual factors to inform risk management."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "diagram", "other"],
            controls=[
                # MAP-1: AI System Context Documentation
                ControlDefinition(
                    control_id="MAP-1",
                    title="AI System Context Documentation",
                    description=(
                        "Each AI system has documented context including intended "
                        "purpose, operational environment, users, data sources, "
                        "known limitations, and deployment constraints."
                    ),
                    keywords=[
                        "ai context", "system documentation", "intended purpose",
                        "operational environment", "ai limitations",
                        "deployment context", "model card", "system card",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+system\s+(context|documentation)",
                        r"(?i)(model|system)\s+card",
                        r"(?i)intended\s+(purpose|use).*ai",
                        r"(?i)operational\s+environment.*ai",
                    ],
                    absence_indicators=[
                        "no ai system documentation",
                        "no model cards",
                        "system context not documented",
                    ],
                    questions=[
                        Question(
                            question_id="MAP-1-Q1",
                            text=(
                                "Is each AI system documented with its intended "
                                "purpose, operational context, and known limitations?"
                            ),
                            guidance=(
                                "Documentation should include model cards or system "
                                "cards per NIST AI RMF guidance."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MAP-1-Q2",
                            text=(
                                "Are data sources, training data characteristics, and "
                                "potential biases documented for each AI system?"
                            ),
                            guidance=(
                                "Data documentation should cover provenance, quality "
                                "metrics, representativeness, and known gaps."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Data & Model Layer",
                    vulnerability_class="Documentation Gap",
                    maturity_criteria={
                        "L1": "No AI system documentation",
                        "L2": "Informal system descriptions",
                        "L3": "Standardized model/system cards for all AI systems",
                        "L4": "Documentation linked to risk assessments and monitored",
                        "L5": "Automated documentation generation and validation",
                    },
                ),
                # MAP-2: Risk Identification per AI System
                ControlDefinition(
                    control_id="MAP-2",
                    title="Risk Identification per AI System",
                    description=(
                        "Risks are identified and documented for each AI system "
                        "covering technical, ethical, legal, operational, and "
                        "reputational risk categories."
                    ),
                    keywords=[
                        "ai risk identification", "risk assessment",
                        "threat modeling", "ai threats", "risk categories",
                        "ai risk analysis", "risk scoring",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+risk\s+(identification|assessment|analysis)",
                        r"(?i)threat\s+model.*ai",
                        r"(?i)risk\s+categor.*ai",
                    ],
                    absence_indicators=[
                        "no ai risk identification",
                        "risks not assessed per ai system",
                        "no threat modeling for ai",
                    ],
                    questions=[
                        Question(
                            question_id="MAP-2-Q1",
                            text=(
                                "Are risks identified and documented for each AI "
                                "system across technical, ethical, legal, and "
                                "operational categories?"
                            ),
                            guidance=(
                                "Risk identification should be systematic and cover "
                                "the full NIST AI RMF risk taxonomy."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MAP-2-Q2",
                            text=(
                                "Are AI-specific threat models created that account "
                                "for adversarial attacks, data poisoning, and model "
                                "theft?"
                            ),
                            guidance=(
                                "Threat models should reference MITRE ATLAS and "
                                "OWASP LLM/Agentic top-10 where applicable."
                            ),
                            weight=0.9,
                        ),
                        Question(
                            question_id="MAP-2-Q3",
                            text=(
                                "Does risk identification include GenAI-specific "
                                "risks such as hallucination, confabulation, and "
                                "content provenance concerns?"
                            ),
                            guidance=(
                                "NIST AI 600-1 identifies specific GenAI risks "
                                "including CBRN, data privacy, and content integrity."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.1,
                    architecture_layer="Risk Management Layer",
                    vulnerability_class="Risk Identification Gap",
                    maturity_criteria={
                        "L1": "No systematic AI risk identification",
                        "L2": "Ad-hoc risk identification for some systems",
                        "L3": "Structured risk assessment for all AI systems",
                        "L4": "Risk assessments integrated with threat intelligence",
                        "L5": "Continuous automated risk identification and scoring",
                    },
                ),
                # MAP-3: Benefit-Cost Analysis
                ControlDefinition(
                    control_id="MAP-3",
                    title="AI Benefit-Cost Analysis",
                    description=(
                        "Each AI system is evaluated for its benefits relative to "
                        "costs and risks, ensuring that AI deployment decisions are "
                        "justified and documented."
                    ),
                    keywords=[
                        "benefit cost", "cost benefit", "ai value",
                        "ai justification", "roi", "ai business case",
                        "deployment decision", "ai value assessment",
                    ],
                    regex_patterns=[
                        r"(?i)(benefit|cost)\s*(benefit|cost)\s+analysis.*ai",
                        r"(?i)ai\s+(roi|return\s+on\s+investment)",
                        r"(?i)ai\s+(business\s+case|justification|value\s+assessment)",
                    ],
                    absence_indicators=[
                        "no ai cost benefit analysis",
                        "ai deployment not justified",
                        "no business case for ai",
                    ],
                    questions=[
                        Question(
                            question_id="MAP-3-Q1",
                            text=(
                                "Are benefit-cost analyses conducted for AI systems "
                                "before deployment, weighing benefits against risks?"
                            ),
                            guidance=(
                                "Analysis should consider financial costs, risk "
                                "exposure, societal impact, and alternative approaches."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MAP-3-Q2",
                            text=(
                                "Are deployment decisions documented with rationale "
                                "and approval from appropriate governance bodies?"
                            ),
                            guidance=(
                                "Decision records should show who approved, what "
                                "risks were accepted, and what mitigations apply."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Decision Gap",
                    maturity_criteria={
                        "L1": "No benefit-cost analysis for AI",
                        "L2": "Informal evaluation of AI value",
                        "L3": "Formal benefit-cost analysis for all AI deployments",
                        "L4": "Analysis includes societal impact and risk quantification",
                        "L5": "Dynamic value assessment with post-deployment validation",
                    },
                ),
                # MAP-4: Stakeholder Engagement
                ControlDefinition(
                    control_id="MAP-4",
                    title="Stakeholder Engagement",
                    description=(
                        "Relevant stakeholders are identified and engaged throughout "
                        "the AI lifecycle, including affected communities, domain "
                        "experts, and end-users."
                    ),
                    keywords=[
                        "stakeholder engagement", "stakeholder mapping",
                        "affected communities", "user feedback", "ai consultation",
                        "public engagement", "ai transparency",
                    ],
                    regex_patterns=[
                        r"(?i)stakeholder\s+(engagement|mapping|consultation)",
                        r"(?i)affected\s+(communities|parties|individuals)",
                        r"(?i)(user|public)\s+(feedback|engagement).*ai",
                    ],
                    absence_indicators=[
                        "no stakeholder engagement",
                        "affected parties not consulted",
                        "no user feedback mechanism",
                    ],
                    questions=[
                        Question(
                            question_id="MAP-4-Q1",
                            text=(
                                "Are relevant stakeholders identified and engaged "
                                "during AI system design, deployment, and operation?"
                            ),
                            guidance=(
                                "Engagement should include affected communities, "
                                "domain experts, and diverse perspectives."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MAP-4-Q2",
                            text=(
                                "Are mechanisms in place for stakeholders to provide "
                                "feedback and report concerns about AI systems?"
                            ),
                            guidance=(
                                "Feedback mechanisms should be accessible, responsive, "
                                "and connected to governance processes."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Stakeholder Gap",
                    maturity_criteria={
                        "L1": "No stakeholder engagement for AI",
                        "L2": "Limited consultation with select stakeholders",
                        "L3": "Structured stakeholder engagement program",
                        "L4": "Ongoing feedback loops with diverse stakeholders",
                        "L5": "Proactive engagement integrated into AI lifecycle",
                    },
                ),
                # MAP-5: AI Impact Assessments
                ControlDefinition(
                    control_id="MAP-5",
                    title="AI Impact Assessments",
                    description=(
                        "Formal impact assessments are conducted for AI systems "
                        "covering privacy, civil liberties, fairness, safety, and "
                        "environmental impacts."
                    ),
                    keywords=[
                        "ai impact assessment", "impact analysis",
                        "privacy impact", "civil liberties", "fairness assessment",
                        "safety assessment", "environmental impact", "aia",
                        "algorithmic impact", "dpia",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+impact\s+assessment",
                        r"(?i)algorithmic\s+impact",
                        r"(?i)(privacy|fairness|safety)\s+impact.*ai",
                        r"(?i)data\s+protection\s+impact\s+assessment",
                    ],
                    absence_indicators=[
                        "no ai impact assessment",
                        "no privacy impact analysis for ai",
                        "impact not evaluated",
                    ],
                    questions=[
                        Question(
                            question_id="MAP-5-Q1",
                            text=(
                                "Are formal AI impact assessments conducted covering "
                                "privacy, fairness, safety, and civil liberties?"
                            ),
                            guidance=(
                                "Assessments should be proportionate to risk level "
                                "and include mitigation plans for identified impacts."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MAP-5-Q2",
                            text=(
                                "Are impact assessments updated when AI systems are "
                                "significantly modified or their context changes?"
                            ),
                            guidance=(
                                "Trigger conditions for reassessment should be defined "
                                "and monitored through change management."
                            ),
                            weight=0.8,
                        ),
                        Question(
                            question_id="MAP-5-Q3",
                            text=(
                                "Do impact assessments cover environmental and "
                                "sustainability considerations of AI systems?"
                            ),
                            guidance=(
                                "Environmental impact includes compute energy usage, "
                                "carbon footprint, and resource consumption."
                            ),
                            weight=0.6,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Risk Management Layer",
                    vulnerability_class="Impact Assessment Gap",
                    maturity_criteria={
                        "L1": "No AI impact assessments conducted",
                        "L2": "Informal impact evaluation for high-risk systems",
                        "L3": "Formal impact assessments for all AI systems",
                        "L4": "Assessments linked to risk treatment and monitoring",
                        "L5": "Automated impact assessment integrated into CI/CD",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # MEASURE — Measure
    # ------------------------------------------------------------------
    def _measure(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="MEASURE",
            title="Measure",
            description=(
                "Employ metrics, testing, and analysis to quantify AI system "
                "performance, trustworthiness, fairness, robustness, and security."
            ),
            goal=(
                "Establish quantitative and qualitative measures to assess AI "
                "system behavior against defined requirements and thresholds."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["log", "config", "other"],
            controls=[
                # MEASURE-1: Performance Metrics & KPIs
                ControlDefinition(
                    control_id="MEASURE-1",
                    title="Performance Metrics & KPIs",
                    description=(
                        "Key performance indicators and metrics are defined, "
                        "collected, and monitored for each AI system to track "
                        "accuracy, reliability, and fitness for purpose."
                    ),
                    keywords=[
                        "ai metrics", "kpi", "performance metrics",
                        "model accuracy", "ai performance", "model evaluation",
                        "precision", "recall", "f1 score", "ai benchmark",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+(metrics|kpi|performance\s+indicator)",
                        r"(?i)model\s+(accuracy|precision|recall|f1|evaluation)",
                        r"(?i)(performance|quality)\s+metrics.*ai",
                    ],
                    absence_indicators=[
                        "no ai performance metrics",
                        "model accuracy not tracked",
                        "no kpis for ai systems",
                    ],
                    questions=[
                        Question(
                            question_id="MEASURE-1-Q1",
                            text=(
                                "Are performance metrics and KPIs defined and "
                                "monitored for each AI system?"
                            ),
                            guidance=(
                                "Metrics should cover accuracy, precision, recall, "
                                "latency, and domain-specific quality measures."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MEASURE-1-Q2",
                            text=(
                                "Are performance thresholds defined with automated "
                                "alerts when metrics degrade below acceptable levels?"
                            ),
                            guidance=(
                                "Threshold-based alerting enables proactive response "
                                "to model drift and performance degradation."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="Observability Gap",
                    maturity_criteria={
                        "L1": "No AI performance metrics defined",
                        "L2": "Basic metrics tracked informally",
                        "L3": "Standardized KPIs with regular reporting",
                        "L4": "Automated monitoring with threshold alerting",
                        "L5": "Predictive analytics on performance trends",
                    },
                ),
                # MEASURE-2: Bias & Fairness Testing
                ControlDefinition(
                    control_id="MEASURE-2",
                    title="Bias & Fairness Testing",
                    description=(
                        "AI systems are tested for bias and fairness across "
                        "protected groups and demographic categories, with "
                        "documented results and remediation actions."
                    ),
                    keywords=[
                        "bias testing", "fairness testing", "algorithmic fairness",
                        "demographic parity", "equalized odds", "disparate impact",
                        "ai bias", "bias audit", "fairness metrics",
                    ],
                    regex_patterns=[
                        r"(?i)(bias|fairness)\s+(test|audit|assessment|evaluation)",
                        r"(?i)demographic\s+parity",
                        r"(?i)disparate\s+impact",
                        r"(?i)equalized\s+odds",
                        r"(?i)ai\s+bias",
                    ],
                    absence_indicators=[
                        "no bias testing",
                        "fairness not evaluated",
                        "no disparate impact analysis",
                    ],
                    questions=[
                        Question(
                            question_id="MEASURE-2-Q1",
                            text=(
                                "Are AI systems tested for bias and fairness across "
                                "relevant demographic and protected groups?"
                            ),
                            guidance=(
                                "Testing should use appropriate fairness metrics "
                                "such as demographic parity, equalized odds, etc."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MEASURE-2-Q2",
                            text=(
                                "Are bias testing results documented and remediation "
                                "actions tracked when unacceptable bias is found?"
                            ),
                            guidance=(
                                "Documentation should include test methodology, "
                                "results, and corrective actions taken."
                            ),
                            weight=0.9,
                        ),
                        Question(
                            question_id="MEASURE-2-Q3",
                            text=(
                                "Is bias testing repeated regularly, especially "
                                "after model updates or data changes?"
                            ),
                            guidance=(
                                "Bias can emerge or shift over time due to data "
                                "drift, requiring periodic re-evaluation."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.1,
                    architecture_layer="Testing Layer",
                    vulnerability_class="Bias Vulnerability",
                    maturity_criteria={
                        "L1": "No bias or fairness testing",
                        "L2": "Ad-hoc bias checks on select systems",
                        "L3": "Standardized bias testing for all AI systems",
                        "L4": "Automated bias monitoring with remediation tracking",
                        "L5": "Continuous fairness monitoring integrated into pipelines",
                    },
                ),
                # MEASURE-3: Reliability & Robustness Testing
                ControlDefinition(
                    control_id="MEASURE-3",
                    title="Reliability & Robustness Testing",
                    description=(
                        "AI systems are tested for reliability under expected "
                        "operating conditions and robustness to distributional "
                        "shifts, edge cases, and degraded inputs."
                    ),
                    keywords=[
                        "reliability testing", "robustness testing",
                        "model robustness", "stress testing", "edge case",
                        "distribution shift", "out of distribution",
                        "model degradation", "chaos testing",
                    ],
                    regex_patterns=[
                        r"(?i)(reliability|robustness)\s+test",
                        r"(?i)(stress|chaos)\s+test.*ai",
                        r"(?i)(distribution|data)\s+shift",
                        r"(?i)out[- ]of[- ]distribution",
                        r"(?i)edge\s+case\s+test",
                    ],
                    absence_indicators=[
                        "no reliability testing",
                        "robustness not tested",
                        "no stress testing for ai",
                    ],
                    questions=[
                        Question(
                            question_id="MEASURE-3-Q1",
                            text=(
                                "Are AI systems tested for reliability under normal "
                                "operating conditions and robustness to edge cases?"
                            ),
                            guidance=(
                                "Testing should include out-of-distribution inputs, "
                                "adversarial examples, and degraded data quality."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MEASURE-3-Q2",
                            text=(
                                "Are mechanisms in place to detect and respond to "
                                "model drift and data distribution shifts?"
                            ),
                            guidance=(
                                "Drift detection should trigger alerts and defined "
                                "response procedures including retraining."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Testing Layer",
                    vulnerability_class="Robustness Vulnerability",
                    maturity_criteria={
                        "L1": "No reliability or robustness testing",
                        "L2": "Basic functional testing only",
                        "L3": "Structured robustness testing with edge cases",
                        "L4": "Automated drift detection and alerting",
                        "L5": "Continuous robustness monitoring with auto-remediation",
                    },
                ),
                # MEASURE-4: Adversarial Security Testing
                ControlDefinition(
                    control_id="MEASURE-4",
                    title="Adversarial Security Testing",
                    description=(
                        "AI systems undergo adversarial security testing including "
                        "red-teaming, prompt injection testing, model extraction "
                        "resistance, and data poisoning resilience."
                    ),
                    keywords=[
                        "adversarial testing", "red team", "red teaming",
                        "prompt injection", "model extraction", "data poisoning",
                        "ai penetration testing", "ai red team", "evasion attack",
                        "adversarial attack", "adversarial robustness",
                    ],
                    regex_patterns=[
                        r"(?i)adversarial\s+(test|attack|security|robustness)",
                        r"(?i)red\s+team.*ai",
                        r"(?i)prompt\s+injection\s+test",
                        r"(?i)(model\s+extraction|data\s+poisoning)\s+test",
                        r"(?i)ai\s+(penetration|pentest|pen\s+test)",
                    ],
                    absence_indicators=[
                        "no adversarial testing",
                        "no ai red teaming",
                        "prompt injection not tested",
                        "no ai penetration testing",
                    ],
                    questions=[
                        Question(
                            question_id="MEASURE-4-Q1",
                            text=(
                                "Are AI systems subjected to adversarial security "
                                "testing, including red-teaming and prompt injection "
                                "attacks?"
                            ),
                            guidance=(
                                "Testing should cover OWASP LLM Top 10, MITRE ATLAS "
                                "techniques, and GenAI-specific attack vectors."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MEASURE-4-Q2",
                            text=(
                                "Are findings from adversarial testing tracked and "
                                "remediated with verified fixes?"
                            ),
                            guidance=(
                                "A vulnerability management process should track "
                                "findings from discovery to verified remediation."
                            ),
                            weight=0.9,
                        ),
                        Question(
                            question_id="MEASURE-4-Q3",
                            text=(
                                "Is adversarial testing performed before deployment "
                                "and repeated periodically or after significant changes?"
                            ),
                            guidance=(
                                "Pre-deployment testing should be mandatory, with "
                                "periodic retesting as threats evolve."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.2,
                    architecture_layer="Security Layer",
                    vulnerability_class="Adversarial Vulnerability",
                    maturity_criteria={
                        "L1": "No adversarial security testing",
                        "L2": "Ad-hoc adversarial testing on critical systems",
                        "L3": "Structured red-teaming program for all AI systems",
                        "L4": "Continuous adversarial testing with automated tools",
                        "L5": "Adaptive red-teaming integrated into CI/CD pipeline",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # MANAGE — Manage
    # ------------------------------------------------------------------
    def _manage(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="MANAGE",
            title="Manage",
            description=(
                "Implement risk treatment, continuous monitoring, incident response, "
                "and lifecycle management to maintain AI system trustworthiness "
                "throughout operation and decommissioning."
            ),
            goal=(
                "Ensure AI risks are actively treated, systems are continuously "
                "monitored, incidents are handled effectively, and end-of-life "
                "processes are defined."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "config", "log", "other"],
            controls=[
                # MANAGE-1: Risk Treatment Plans
                ControlDefinition(
                    control_id="MANAGE-1",
                    title="Risk Treatment Plans",
                    description=(
                        "Documented risk treatment plans define how identified AI "
                        "risks will be mitigated, transferred, accepted, or avoided, "
                        "with assigned owners and timelines."
                    ),
                    keywords=[
                        "risk treatment", "risk mitigation", "risk response",
                        "remediation plan", "risk acceptance", "risk transfer",
                        "mitigation strategy", "corrective action",
                    ],
                    regex_patterns=[
                        r"(?i)risk\s+treatment\s+plan",
                        r"(?i)risk\s+(mitigation|response|remediation).*ai",
                        r"(?i)corrective\s+action.*ai\s+risk",
                    ],
                    absence_indicators=[
                        "no risk treatment plan",
                        "risks not mitigated",
                        "no remediation plan for ai risks",
                    ],
                    questions=[
                        Question(
                            question_id="MANAGE-1-Q1",
                            text=(
                                "Are documented risk treatment plans in place for "
                                "all identified AI risks with assigned owners and "
                                "timelines?"
                            ),
                            guidance=(
                                "Plans should specify treatment approach (mitigate, "
                                "accept, transfer, avoid) and track implementation."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MANAGE-1-Q2",
                            text=(
                                "Are risk treatment plans reviewed and updated "
                                "when risk levels change or new risks emerge?"
                            ),
                            guidance=(
                                "Dynamic risk environments require regular plan "
                                "reassessment aligned with risk monitoring."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Risk Management Layer",
                    vulnerability_class="Risk Treatment Gap",
                    maturity_criteria={
                        "L1": "No risk treatment plans",
                        "L2": "Informal mitigation actions for critical risks",
                        "L3": "Documented plans for all identified AI risks",
                        "L4": "Plans tracked with metrics and regular reviews",
                        "L5": "Automated risk treatment with continuous optimization",
                    },
                ),
                # MANAGE-2: Continuous Monitoring
                ControlDefinition(
                    control_id="MANAGE-2",
                    title="Continuous Monitoring",
                    description=(
                        "AI systems are continuously monitored for performance "
                        "degradation, security events, drift, anomalous behavior, "
                        "and compliance deviations."
                    ),
                    keywords=[
                        "continuous monitoring", "ai monitoring", "model monitoring",
                        "drift detection", "anomaly detection", "ai observability",
                        "model drift", "performance monitoring", "ai telemetry",
                    ],
                    regex_patterns=[
                        r"(?i)continuous\s+monitoring.*ai",
                        r"(?i)ai\s+(model\s+)?(monitoring|observability)",
                        r"(?i)(drift|anomaly)\s+detection",
                        r"(?i)ai\s+telemetry",
                    ],
                    absence_indicators=[
                        "no continuous monitoring for ai",
                        "ai systems not monitored",
                        "no drift detection",
                        "no ai observability",
                    ],
                    questions=[
                        Question(
                            question_id="MANAGE-2-Q1",
                            text=(
                                "Are AI systems continuously monitored for "
                                "performance, security, and compliance?"
                            ),
                            guidance=(
                                "Monitoring should cover model outputs, data drift, "
                                "security events, and operational metrics."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MANAGE-2-Q2",
                            text=(
                                "Are automated alerts configured for anomalous AI "
                                "behavior, performance degradation, and security events?"
                            ),
                            guidance=(
                                "Alert thresholds should be tuned to balance "
                                "sensitivity and noise reduction."
                            ),
                            weight=0.9,
                        ),
                        Question(
                            question_id="MANAGE-2-Q3",
                            text=(
                                "Is monitoring data retained and analyzed for trend "
                                "identification and proactive risk management?"
                            ),
                            guidance=(
                                "Historical monitoring data enables trend analysis "
                                "and predictive maintenance of AI systems."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.1,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="Monitoring Gap",
                    maturity_criteria={
                        "L1": "No AI monitoring in place",
                        "L2": "Basic health checks and logging",
                        "L3": "Comprehensive monitoring with alerting",
                        "L4": "Advanced observability with trend analysis",
                        "L5": "Predictive monitoring with automated response",
                    },
                ),
                # MANAGE-3: AI Incident Response
                ControlDefinition(
                    control_id="MANAGE-3",
                    title="AI Incident Response",
                    description=(
                        "A documented AI incident response plan defines procedures "
                        "for detecting, responding to, and recovering from AI-related "
                        "incidents including model failures, security breaches, and "
                        "safety events."
                    ),
                    keywords=[
                        "ai incident response", "ai incident", "model failure",
                        "ai breach", "ai safety event", "incident management",
                        "ai recovery", "ai kill switch", "model rollback",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+incident\s+(response|management|plan)",
                        r"(?i)(model|ai)\s+(failure|breach|safety\s+event)",
                        r"(?i)(kill\s+switch|model\s+rollback)",
                        r"(?i)ai\s+recovery\s+plan",
                    ],
                    absence_indicators=[
                        "no ai incident response plan",
                        "ai incidents not covered",
                        "no model rollback capability",
                    ],
                    questions=[
                        Question(
                            question_id="MANAGE-3-Q1",
                            text=(
                                "Is there a documented AI incident response plan "
                                "covering detection, containment, eradication, "
                                "and recovery?"
                            ),
                            guidance=(
                                "The plan should address AI-specific scenarios "
                                "like model poisoning, adversarial exploitation, "
                                "and safety failures."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MANAGE-3-Q2",
                            text=(
                                "Are kill switches or rapid rollback mechanisms "
                                "available for AI systems in production?"
                            ),
                            guidance=(
                                "Critical AI systems should have immediate shutdown "
                                "or fallback capabilities tested regularly."
                            ),
                            weight=0.9,
                        ),
                        Question(
                            question_id="MANAGE-3-Q3",
                            text=(
                                "Are AI incident response procedures tested through "
                                "tabletop exercises or simulations?"
                            ),
                            guidance=(
                                "Regular exercises validate response readiness and "
                                "identify process gaps before real incidents."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.2,
                    architecture_layer="Security Layer",
                    vulnerability_class="Incident Response Gap",
                    maturity_criteria={
                        "L1": "No AI incident response plan",
                        "L2": "General IR plan without AI-specific procedures",
                        "L3": "Documented AI-specific incident response plan",
                        "L4": "Regularly tested IR with kill switches and rollback",
                        "L5": "Automated detection and response with continuous drills",
                    },
                ),
                # MANAGE-4: AI System Decommissioning
                ControlDefinition(
                    control_id="MANAGE-4",
                    title="AI System Decommissioning",
                    description=(
                        "Processes are defined for safely decommissioning AI systems "
                        "including data disposal, model artifact removal, dependency "
                        "notification, and archival of compliance records."
                    ),
                    keywords=[
                        "ai decommissioning", "model retirement", "ai end of life",
                        "model disposal", "data disposal", "ai archival",
                        "ai sunset", "model deprecation",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+(decommission|retirement|end[- ]of[- ]life|sunset)",
                        r"(?i)model\s+(disposal|deprecation|retirement)",
                        r"(?i)ai\s+(archival|archive)",
                    ],
                    absence_indicators=[
                        "no ai decommissioning process",
                        "model retirement not defined",
                        "no end of life plan for ai",
                    ],
                    questions=[
                        Question(
                            question_id="MANAGE-4-Q1",
                            text=(
                                "Are decommissioning procedures defined for AI "
                                "systems covering data disposal, artifact removal, "
                                "and record archival?"
                            ),
                            guidance=(
                                "Procedures should ensure secure disposal of model "
                                "artifacts, training data, and associated credentials."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="MANAGE-4-Q2",
                            text=(
                                "Are dependent systems and stakeholders notified "
                                "when AI systems are scheduled for decommissioning?"
                            ),
                            guidance=(
                                "A notification process ensures downstream consumers "
                                "can plan for transitions or replacements."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Lifecycle Gap",
                    maturity_criteria={
                        "L1": "No decommissioning process for AI",
                        "L2": "Ad-hoc removal of AI systems",
                        "L3": "Documented decommissioning procedures",
                        "L4": "Automated decommissioning with compliance verification",
                        "L5": "Full lifecycle management with automated transitions",
                    },
                ),
            ],
        )
