"""
ISO/IEC 42001:2023 — AI Management System (AIMS)
Framework plugin for the AI Security Assessment Tool.

Covers the six core clauses of the AI management system standard:
Context, Leadership, Planning, Support & Operation, Performance Evaluation,
and Improvement.
"""

from typing import List

from ..models import FrameworkId, RiskLevel
from .base import FrameworkPlugin, RequirementDefinition, ControlDefinition, Question


class ISO42001Framework(FrameworkPlugin):
    """ISO/IEC 42001:2023 AI Management System."""

    @property
    def framework_id(self) -> FrameworkId:
        return FrameworkId.ISO_42001

    @property
    def framework_name(self) -> str:
        return "ISO/IEC 42001:2023"

    @property
    def framework_version(self) -> str:
        return "2023"

    def get_requirements(self) -> List[RequirementDefinition]:
        return [
            self._context_of_organization(),
            self._leadership(),
            self._planning(),
            self._support_and_operation(),
            self._performance_evaluation(),
            self._improvement(),
        ]

    # ------------------------------------------------------------------
    # ISMS-AI-4 — Context of the Organization
    # ------------------------------------------------------------------
    def _context_of_organization(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="ISMS-AI-4",
            title="Context of the Organization",
            description=(
                "Understand the organization's context, interested parties, scope, "
                "and establish the AI management system boundaries and applicability."
            ),
            goal=(
                "Define the internal and external factors, stakeholder requirements, "
                "and scope that shape the AI management system."
            ),
            risk_level=RiskLevel.MEDIUM,
            artifact_types_expected=["policy", "other"],
            controls=[
                # ISMS-AI-4.1
                ControlDefinition(
                    control_id="ISMS-AI-4.1",
                    title="Understanding the Organization and Its Context",
                    description=(
                        "The organization determines external and internal issues "
                        "relevant to its purpose and that affect its ability to "
                        "achieve the intended outcomes of the AI management system."
                    ),
                    keywords=[
                        "organizational context", "internal issues",
                        "external issues", "aims context", "iso 42001",
                        "ai management system", "strategic context",
                    ],
                    regex_patterns=[
                        r"(?i)organizational?\s+context.*ai",
                        r"(?i)(internal|external)\s+issues?.*ai\s+management",
                        r"(?i)iso\s*42001",
                        r"(?i)ai\s+management\s+system\s+context",
                    ],
                    absence_indicators=[
                        "organizational context not defined",
                        "no context analysis for ai management",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-4.1-Q1",
                            text=(
                                "Has the organization identified internal and external "
                                "issues relevant to the AI management system?"
                            ),
                            guidance=(
                                "Issues may include regulatory environment, market "
                                "conditions, technological landscape, and organizational "
                                "culture regarding AI."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-4.1-Q2",
                            text=(
                                "Is the organizational context reviewed periodically "
                                "to account for changes in the AI landscape?"
                            ),
                            guidance=(
                                "Context should be reassessed at planned intervals "
                                "and when significant changes occur."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Context Gap",
                    maturity_criteria={
                        "L1": "No organizational context analysis for AI",
                        "L2": "Informal understanding of AI context",
                        "L3": "Documented context analysis with issue register",
                        "L4": "Context regularly reviewed and linked to strategy",
                        "L5": "Dynamic context monitoring with automated updates",
                    },
                ),
                # ISMS-AI-4.2
                ControlDefinition(
                    control_id="ISMS-AI-4.2",
                    title="Understanding Interested Parties",
                    description=(
                        "Interested parties relevant to the AI management system "
                        "are identified along with their needs and expectations, "
                        "including regulatory requirements."
                    ),
                    keywords=[
                        "interested parties", "stakeholders", "stakeholder needs",
                        "regulatory requirements", "compliance requirements",
                        "customer expectations", "ai stakeholders",
                    ],
                    regex_patterns=[
                        r"(?i)interested\s+parties.*ai",
                        r"(?i)stakeholder\s+(needs|expectations|requirements)",
                        r"(?i)regulatory\s+requirements.*ai",
                    ],
                    absence_indicators=[
                        "interested parties not identified",
                        "no stakeholder analysis for ai",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-4.2-Q1",
                            text=(
                                "Are interested parties and their requirements "
                                "identified for the AI management system?"
                            ),
                            guidance=(
                                "Parties include regulators, customers, employees, "
                                "affected communities, and supply chain partners."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Stakeholder Gap",
                    maturity_criteria={
                        "L1": "No stakeholder identification",
                        "L2": "Key stakeholders informally known",
                        "L3": "Documented stakeholder register with requirements",
                        "L4": "Regular stakeholder engagement and review",
                        "L5": "Proactive stakeholder management with feedback loops",
                    },
                ),
                # ISMS-AI-4.3
                ControlDefinition(
                    control_id="ISMS-AI-4.3",
                    title="Scope of the AI Management System",
                    description=(
                        "The scope of the AIMS is defined, considering internal and "
                        "external issues, interested party requirements, and "
                        "organizational boundaries."
                    ),
                    keywords=[
                        "aims scope", "management system scope", "ai scope",
                        "scope statement", "applicability", "system boundary",
                    ],
                    regex_patterns=[
                        r"(?i)scope.*ai\s+management\s+system",
                        r"(?i)aims\s+scope",
                        r"(?i)ai\s+(system\s+)?boundary",
                    ],
                    absence_indicators=[
                        "no aims scope defined",
                        "ai management scope not documented",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-4.3-Q1",
                            text=(
                                "Is the scope of the AI management system clearly "
                                "defined and documented?"
                            ),
                            guidance=(
                                "Scope should specify which AI systems, processes, "
                                "locations, and organizational units are covered."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-4.3-Q2",
                            text=(
                                "Does the scope consider all relevant regulatory "
                                "and contractual requirements?"
                            ),
                            guidance=(
                                "Regulatory requirements such as EU AI Act, sector-"
                                "specific rules, and contractual AI obligations "
                                "should be reflected in scope."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Scope Gap",
                    maturity_criteria={
                        "L1": "No AIMS scope defined",
                        "L2": "Informal scope understanding",
                        "L3": "Documented and approved scope statement",
                        "L4": "Scope reviewed and adjusted with changes",
                        "L5": "Dynamic scope with automated boundary management",
                    },
                ),
                # ISMS-AI-4.4
                ControlDefinition(
                    control_id="ISMS-AI-4.4",
                    title="AI Management System",
                    description=(
                        "The organization establishes, implements, maintains, and "
                        "continually improves the AI management system including "
                        "processes and their interactions."
                    ),
                    keywords=[
                        "ai management system", "aims", "management system",
                        "process interactions", "aims implementation",
                        "ai management framework", "iso 42001 implementation",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+management\s+system",
                        r"(?i)aims\s+(implementation|establishment)",
                        r"(?i)iso\s*42001\s+implementation",
                    ],
                    absence_indicators=[
                        "no ai management system established",
                        "aims not implemented",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-4.4-Q1",
                            text=(
                                "Has the organization established and implemented "
                                "an AI management system with defined processes?"
                            ),
                            guidance=(
                                "The AIMS should have documented processes, their "
                                "interactions, required resources, and responsibilities."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-4.4-Q2",
                            text=(
                                "Is the AI management system subject to continual "
                                "improvement processes?"
                            ),
                            guidance=(
                                "Improvement mechanisms include management reviews, "
                                "internal audits, and corrective actions."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Management System Gap",
                    maturity_criteria={
                        "L1": "No AIMS established",
                        "L2": "AIMS in planning stage",
                        "L3": "AIMS implemented with documented processes",
                        "L4": "AIMS regularly reviewed and optimized",
                        "L5": "AIMS fully mature with continuous improvement cycle",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # ISMS-AI-5 — Leadership
    # ------------------------------------------------------------------
    def _leadership(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="ISMS-AI-5",
            title="Leadership",
            description=(
                "Top management demonstrates leadership and commitment to the AI "
                "management system through policy, roles, and resource allocation."
            ),
            goal=(
                "Ensure executive sponsorship, clear policy direction, and "
                "organizational commitment to responsible AI management."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "other"],
            controls=[
                # ISMS-AI-5.1
                ControlDefinition(
                    control_id="ISMS-AI-5.1",
                    title="Leadership Commitment",
                    description=(
                        "Top management demonstrates leadership and commitment to "
                        "the AI management system by ensuring policy, objectives, "
                        "resources, and integration with business processes."
                    ),
                    keywords=[
                        "leadership commitment", "executive sponsorship",
                        "management commitment", "ai leadership", "top management",
                        "board commitment", "ai sponsorship",
                    ],
                    regex_patterns=[
                        r"(?i)(leadership|management|executive)\s+commitment.*ai",
                        r"(?i)top\s+management.*ai\s+management",
                        r"(?i)board.*ai\s+(oversight|commitment)",
                    ],
                    absence_indicators=[
                        "no leadership commitment to ai",
                        "executive sponsorship lacking",
                        "ai not on board agenda",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-5.1-Q1",
                            text=(
                                "Does top management demonstrate visible commitment "
                                "to the AI management system?"
                            ),
                            guidance=(
                                "Evidence includes executive communications, resource "
                                "allocation, and participation in AI governance."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-5.1-Q2",
                            text=(
                                "Is the AI management system integrated with the "
                                "organization's business processes and strategic "
                                "direction?"
                            ),
                            guidance=(
                                "Integration means AI governance is embedded in "
                                "existing decision-making, not a bolt-on activity."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.1,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Leadership Gap",
                    maturity_criteria={
                        "L1": "No leadership commitment to AI management",
                        "L2": "Informal executive awareness of AI",
                        "L3": "Documented leadership commitment and resource allocation",
                        "L4": "Active executive participation in AI governance",
                        "L5": "AI integrated into corporate strategy with board oversight",
                    },
                ),
                # ISMS-AI-5.2
                ControlDefinition(
                    control_id="ISMS-AI-5.2",
                    title="AI Policy",
                    description=(
                        "An AI policy is established that is appropriate to the "
                        "organization's purpose, provides a framework for objectives, "
                        "and commits to compliance and continual improvement."
                    ),
                    keywords=[
                        "ai policy", "aims policy", "ai management policy",
                        "responsible ai policy", "ai use policy",
                        "ai principles", "ai commitment",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+(management\s+)?policy",
                        r"(?i)aims\s+policy",
                        r"(?i)responsible\s+ai\s+policy",
                    ],
                    absence_indicators=[
                        "no ai policy established",
                        "ai policy not documented",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-5.2-Q1",
                            text=(
                                "Has the organization established a documented AI "
                                "policy that is communicated and available to "
                                "interested parties?"
                            ),
                            guidance=(
                                "The policy should be approved by top management, "
                                "communicated internally, and available to relevant "
                                "external parties."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Policy Gap",
                    maturity_criteria={
                        "L1": "No AI policy exists",
                        "L2": "Draft AI policy in development",
                        "L3": "Approved AI policy communicated to organization",
                        "L4": "Policy enforced with compliance monitoring",
                        "L5": "Policy continuously updated based on lessons learned",
                    },
                ),
                # ISMS-AI-5.3
                ControlDefinition(
                    control_id="ISMS-AI-5.3",
                    title="Organizational Roles, Responsibilities & Authorities",
                    description=(
                        "Roles, responsibilities, and authorities for the AI "
                        "management system are assigned and communicated, including "
                        "reporting on AIMS performance."
                    ),
                    keywords=[
                        "ai roles", "ai responsibilities", "ai authorities",
                        "aims roles", "organizational roles", "raci",
                        "ai accountability", "reporting structure",
                    ],
                    regex_patterns=[
                        r"(?i)(roles?|responsibilities|authorities).*ai\s+management",
                        r"(?i)aims\s+(roles?|responsibilities)",
                        r"(?i)raci.*ai",
                    ],
                    absence_indicators=[
                        "ai roles not assigned",
                        "no aims responsibilities defined",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-5.3-Q1",
                            text=(
                                "Are roles, responsibilities, and authorities for "
                                "the AI management system assigned and communicated?"
                            ),
                            guidance=(
                                "Assignments should cover AIMS oversight, operations, "
                                "compliance monitoring, and reporting to top management."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-5.3-Q2",
                            text=(
                                "Is there a defined reporting structure for AIMS "
                                "performance to top management?"
                            ),
                            guidance=(
                                "Regular reporting ensures management visibility "
                                "into AIMS effectiveness and emerging issues."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Accountability Gap",
                    maturity_criteria={
                        "L1": "No AI-specific roles assigned",
                        "L2": "Informal role assignments",
                        "L3": "Documented roles with clear authorities",
                        "L4": "Regular performance reporting to management",
                        "L5": "Dynamic role management with competency tracking",
                    },
                ),
                # ISMS-AI-5.4
                ControlDefinition(
                    control_id="ISMS-AI-5.4",
                    title="Resources & Competence",
                    description=(
                        "The organization provides adequate resources and ensures "
                        "personnel have the necessary competence for AI management "
                        "system roles."
                    ),
                    keywords=[
                        "ai resources", "ai competence", "ai skills",
                        "ai training", "personnel competence", "resource allocation",
                        "ai capability", "talent management",
                    ],
                    regex_patterns=[
                        r"(?i)(resources?|competence|skills?).*ai\s+management",
                        r"(?i)ai\s+(talent|capability|competenc)",
                        r"(?i)resource\s+allocation.*ai",
                    ],
                    absence_indicators=[
                        "inadequate ai resources",
                        "ai competence not assessed",
                        "no ai training program",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-5.4-Q1",
                            text=(
                                "Does the organization allocate adequate resources "
                                "for the AI management system?"
                            ),
                            guidance=(
                                "Resources include budget, personnel, tools, and "
                                "infrastructure for AI governance and operations."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-5.4-Q2",
                            text=(
                                "Is personnel competence assessed and maintained "
                                "for AI management system roles?"
                            ),
                            guidance=(
                                "Competence assessment should cover technical AI "
                                "skills, governance knowledge, and ethical awareness."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Resource Gap",
                    maturity_criteria={
                        "L1": "No dedicated AI resources or competence assessment",
                        "L2": "Limited resources assigned informally",
                        "L3": "Documented resource plan with competence requirements",
                        "L4": "Regular competence assessment and development",
                        "L5": "Optimized resource management with skills forecasting",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # ISMS-AI-6 — Planning
    # ------------------------------------------------------------------
    def _planning(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="ISMS-AI-6",
            title="Planning",
            description=(
                "Plan actions to address AI risks and opportunities, conduct "
                "impact assessments, and set measurable AI management objectives."
            ),
            goal=(
                "Establish a risk-based planning framework that addresses AI-specific "
                "risks, opportunities, and measurable improvement objectives."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "other"],
            controls=[
                # ISMS-AI-6.1
                ControlDefinition(
                    control_id="ISMS-AI-6.1",
                    title="Risk Assessment",
                    description=(
                        "The organization defines and applies an AI risk assessment "
                        "process that identifies, analyzes, and evaluates AI-specific "
                        "risks."
                    ),
                    keywords=[
                        "ai risk assessment", "risk identification",
                        "risk analysis", "risk evaluation", "risk criteria",
                        "risk register", "ai risk process",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+risk\s+assessment",
                        r"(?i)risk\s+(identification|analysis|evaluation).*ai",
                        r"(?i)risk\s+register.*ai",
                    ],
                    absence_indicators=[
                        "no ai risk assessment process",
                        "risks not identified for ai",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-6.1-Q1",
                            text=(
                                "Does the organization have a defined AI risk "
                                "assessment process that identifies, analyzes, and "
                                "evaluates risks?"
                            ),
                            guidance=(
                                "The process should cover AI-specific risk categories "
                                "including technical, ethical, legal, and societal risks."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-6.1-Q2",
                            text=(
                                "Are risk assessment results documented and maintained "
                                "in a risk register?"
                            ),
                            guidance=(
                                "The register should track risk owners, ratings, "
                                "treatment status, and review dates."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.1,
                    architecture_layer="Risk Management Layer",
                    vulnerability_class="Risk Assessment Gap",
                    maturity_criteria={
                        "L1": "No AI risk assessment process",
                        "L2": "Ad-hoc risk identification",
                        "L3": "Defined risk assessment process with register",
                        "L4": "Regular reassessment integrated with operations",
                        "L5": "Continuous automated risk assessment",
                    },
                ),
                # ISMS-AI-6.2
                ControlDefinition(
                    control_id="ISMS-AI-6.2",
                    title="Risk Treatment",
                    description=(
                        "The organization selects and implements risk treatment "
                        "options for AI risks, producing a risk treatment plan "
                        "and statement of applicability."
                    ),
                    keywords=[
                        "risk treatment", "risk mitigation", "statement of applicability",
                        "risk treatment plan", "control selection",
                        "risk response", "ai risk treatment",
                    ],
                    regex_patterns=[
                        r"(?i)risk\s+treatment\s+(plan|option)",
                        r"(?i)statement\s+of\s+applicability",
                        r"(?i)control\s+selection.*ai",
                    ],
                    absence_indicators=[
                        "no risk treatment plan",
                        "no statement of applicability",
                        "risks not treated",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-6.2-Q1",
                            text=(
                                "Are risk treatment options selected and implemented "
                                "for identified AI risks with a documented plan?"
                            ),
                            guidance=(
                                "Treatment options include controls from ISO 42001 "
                                "Annex A and additional organization-specific measures."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Risk Management Layer",
                    vulnerability_class="Risk Treatment Gap",
                    maturity_criteria={
                        "L1": "No risk treatment planning",
                        "L2": "Informal risk mitigation for critical items",
                        "L3": "Documented risk treatment plan with SoA",
                        "L4": "Treatment effectiveness measured and tracked",
                        "L5": "Automated treatment validation and optimization",
                    },
                ),
                # ISMS-AI-6.3
                ControlDefinition(
                    control_id="ISMS-AI-6.3",
                    title="AI System Impact Assessment",
                    description=(
                        "Impact assessments are conducted for AI systems to evaluate "
                        "potential effects on individuals, groups, and society, "
                        "including bias, privacy, and safety impacts."
                    ),
                    keywords=[
                        "ai impact assessment", "impact evaluation",
                        "societal impact", "bias impact", "privacy impact",
                        "safety impact", "ai system impact", "ethical impact",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+(system\s+)?impact\s+assessment",
                        r"(?i)(societal|ethical|bias|safety)\s+impact.*ai",
                        r"(?i)impact\s+evaluation.*ai\s+system",
                    ],
                    absence_indicators=[
                        "no ai impact assessment",
                        "impact not evaluated for ai systems",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-6.3-Q1",
                            text=(
                                "Are AI system impact assessments conducted to "
                                "evaluate effects on individuals and society?"
                            ),
                            guidance=(
                                "Assessments should cover bias, privacy, safety, "
                                "accessibility, and environmental impacts."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-6.3-Q2",
                            text=(
                                "Are impact assessment results used to inform risk "
                                "treatment and system design decisions?"
                            ),
                            guidance=(
                                "Assessment outcomes should feed into risk treatment "
                                "plans and system requirements."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Risk Management Layer",
                    vulnerability_class="Impact Assessment Gap",
                    maturity_criteria={
                        "L1": "No AI impact assessments",
                        "L2": "Informal impact consideration",
                        "L3": "Formal impact assessment for high-risk AI systems",
                        "L4": "Comprehensive assessments for all AI with tracking",
                        "L5": "Automated impact assessment integrated into lifecycle",
                    },
                ),
                # ISMS-AI-6.4
                ControlDefinition(
                    control_id="ISMS-AI-6.4",
                    title="AI Objectives & Planning to Achieve Them",
                    description=(
                        "Measurable AI management objectives are established at "
                        "relevant functions and levels, with plans to achieve them "
                        "including resources, timelines, and evaluation methods."
                    ),
                    keywords=[
                        "ai objectives", "ai goals", "management objectives",
                        "ai targets", "improvement plan", "aims objectives",
                        "performance objectives", "measurable objectives",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+(management\s+)?objectives?",
                        r"(?i)aims\s+objectives?",
                        r"(?i)measurable.*ai.*objectives?",
                    ],
                    absence_indicators=[
                        "no ai objectives defined",
                        "aims objectives not established",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-6.4-Q1",
                            text=(
                                "Are measurable AI management objectives established "
                                "with plans, resources, and timelines?"
                            ),
                            guidance=(
                                "Objectives should be SMART (specific, measurable, "
                                "achievable, relevant, time-bound) and aligned with "
                                "the AI policy."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Objective Gap",
                    maturity_criteria={
                        "L1": "No AI objectives defined",
                        "L2": "Informal AI goals without measurement",
                        "L3": "Documented SMART objectives with plans",
                        "L4": "Objectives tracked with regular progress reviews",
                        "L5": "Dynamic objectives with automated progress tracking",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # ISMS-AI-7 — Support & Operation
    # ------------------------------------------------------------------
    def _support_and_operation(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="ISMS-AI-7",
            title="Support & Operation",
            description=(
                "Provide supporting resources, manage documentation, and operate "
                "AI systems through their lifecycle with proper data management "
                "and supply-chain controls."
            ),
            goal=(
                "Ensure operational excellence in AI system management through "
                "proper documentation, lifecycle processes, data governance, "
                "and third-party oversight."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "config", "log", "data", "other"],
            controls=[
                # ISMS-AI-7.1
                ControlDefinition(
                    control_id="ISMS-AI-7.1",
                    title="Documented Information",
                    description=(
                        "The AI management system includes documented information "
                        "required by ISO 42001 and determined necessary for AIMS "
                        "effectiveness, with proper creation, update, and control."
                    ),
                    keywords=[
                        "documented information", "document control",
                        "record management", "aims documentation",
                        "version control", "document retention",
                    ],
                    regex_patterns=[
                        r"(?i)documented\s+information.*ai",
                        r"(?i)document\s+control.*aims",
                        r"(?i)record\s+management.*ai",
                    ],
                    absence_indicators=[
                        "no documented information for aims",
                        "document control not established",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-7.1-Q1",
                            text=(
                                "Is documented information for the AI management "
                                "system properly created, controlled, and maintained?"
                            ),
                            guidance=(
                                "Documentation should include version control, "
                                "access controls, retention policies, and disposal "
                                "procedures."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-7.1-Q2",
                            text=(
                                "Are AI system design, development, and operational "
                                "records maintained as documented information?"
                            ),
                            guidance=(
                                "Records should trace decisions, changes, test "
                                "results, and operational events throughout the "
                                "AI system lifecycle."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Documentation Gap",
                    maturity_criteria={
                        "L1": "No systematic documentation",
                        "L2": "Ad-hoc documentation without controls",
                        "L3": "Documented information with version control",
                        "L4": "Integrated document management system",
                        "L5": "Automated documentation with lifecycle management",
                    },
                ),
                # ISMS-AI-7.2
                ControlDefinition(
                    control_id="ISMS-AI-7.2",
                    title="AI System Lifecycle Management",
                    description=(
                        "AI systems are managed through a defined lifecycle covering "
                        "design, development, testing, deployment, operation, "
                        "monitoring, and decommissioning."
                    ),
                    keywords=[
                        "ai lifecycle", "mlops", "model lifecycle",
                        "ai development lifecycle", "ai deployment",
                        "model development", "ai pipeline", "ci/cd ai",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+(system\s+)?lifecycle",
                        r"(?i)mlops",
                        r"(?i)model\s+(development\s+)?lifecycle",
                        r"(?i)(ci|cd).*ai\s+(pipeline|model)",
                    ],
                    absence_indicators=[
                        "no ai lifecycle management",
                        "no mlops process",
                        "ai development lifecycle not defined",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-7.2-Q1",
                            text=(
                                "Is there a defined lifecycle process for AI systems "
                                "from design through decommissioning?"
                            ),
                            guidance=(
                                "The lifecycle should include gates, reviews, and "
                                "approval steps at each phase transition."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-7.2-Q2",
                            text=(
                                "Are AI system changes managed through a formal "
                                "change management process?"
                            ),
                            guidance=(
                                "Change management should cover model updates, data "
                                "changes, and configuration modifications."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data & Model Layer",
                    vulnerability_class="Lifecycle Gap",
                    maturity_criteria={
                        "L1": "No defined AI lifecycle process",
                        "L2": "Informal development and deployment",
                        "L3": "Documented lifecycle with phase gates",
                        "L4": "Automated MLOps pipeline with governance",
                        "L5": "Fully automated lifecycle with continuous validation",
                    },
                ),
                # ISMS-AI-7.3
                ControlDefinition(
                    control_id="ISMS-AI-7.3",
                    title="Data Management",
                    description=(
                        "Data used in AI systems is managed with appropriate "
                        "governance covering quality, provenance, privacy, bias "
                        "assessment, and lifecycle management."
                    ),
                    keywords=[
                        "data management", "data governance", "data quality",
                        "data provenance", "data lineage", "training data",
                        "data privacy", "data bias", "data lifecycle",
                    ],
                    regex_patterns=[
                        r"(?i)data\s+(management|governance).*ai",
                        r"(?i)(data\s+quality|data\s+provenance|data\s+lineage)",
                        r"(?i)training\s+data\s+(management|governance|quality)",
                    ],
                    absence_indicators=[
                        "no data governance for ai",
                        "data quality not managed",
                        "data provenance unknown",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-7.3-Q1",
                            text=(
                                "Is data used in AI systems managed with documented "
                                "governance covering quality, provenance, and privacy?"
                            ),
                            guidance=(
                                "Data governance should address collection, labeling, "
                                "storage, access, quality assurance, and disposal."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-7.3-Q2",
                            text=(
                                "Are data bias assessments conducted for training "
                                "and evaluation datasets?"
                            ),
                            guidance=(
                                "Bias assessment should examine representativeness, "
                                "labeling quality, and potential discrimination."
                            ),
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.1,
                    architecture_layer="Data & Model Layer",
                    vulnerability_class="Data Governance Gap",
                    maturity_criteria={
                        "L1": "No data governance for AI",
                        "L2": "Basic data management without AI-specific controls",
                        "L3": "Documented data governance with quality and provenance",
                        "L4": "Automated data quality monitoring and lineage tracking",
                        "L5": "Advanced data governance with automated bias detection",
                    },
                ),
                # ISMS-AI-7.4
                ControlDefinition(
                    control_id="ISMS-AI-7.4",
                    title="Third-Party & Supply Chain Management",
                    description=(
                        "Third-party AI components, services, and supply chain "
                        "elements are governed with risk assessment, contractual "
                        "controls, and ongoing monitoring."
                    ),
                    keywords=[
                        "third-party ai", "ai supply chain", "vendor management",
                        "supplier assessment", "outsourced ai", "ai procurement",
                        "supply chain risk", "vendor ai governance",
                    ],
                    regex_patterns=[
                        r"(?i)third[- ]party.*ai\s+(management|governance|risk)",
                        r"(?i)ai\s+supply\s+chain",
                        r"(?i)(vendor|supplier)\s+(assessment|management).*ai",
                    ],
                    absence_indicators=[
                        "no third-party ai governance",
                        "ai supply chain not managed",
                        "vendor ai risk not assessed",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-7.4-Q1",
                            text=(
                                "Are third-party AI components and services governed "
                                "with risk assessment and contractual controls?"
                            ),
                            guidance=(
                                "Governance should cover vendor selection, risk "
                                "assessment, contractual terms, and performance "
                                "monitoring."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-7.4-Q2",
                            text=(
                                "Is the AI supply chain mapped and monitored for "
                                "risks including model provenance and data sourcing?"
                            ),
                            guidance=(
                                "Supply chain mapping should track origins of models, "
                                "datasets, libraries, and AI services used."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Supply Chain Gap",
                    maturity_criteria={
                        "L1": "No third-party AI governance",
                        "L2": "Basic vendor awareness without formal assessment",
                        "L3": "Documented vendor assessment and contractual controls",
                        "L4": "Continuous vendor monitoring with risk tracking",
                        "L5": "Automated supply chain risk management",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # ISMS-AI-8 — Performance Evaluation
    # ------------------------------------------------------------------
    def _performance_evaluation(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="ISMS-AI-8",
            title="Performance Evaluation",
            description=(
                "Monitor, measure, audit, and review the AI management system "
                "and AI system performance to ensure effectiveness and identify "
                "improvement opportunities."
            ),
            goal=(
                "Establish evaluation mechanisms that provide evidence of AIMS "
                "effectiveness and AI system performance."
            ),
            risk_level=RiskLevel.MEDIUM,
            artifact_types_expected=["log", "other"],
            controls=[
                # ISMS-AI-8.1
                ControlDefinition(
                    control_id="ISMS-AI-8.1",
                    title="Monitoring, Measurement, Analysis & Evaluation",
                    description=(
                        "The organization determines what needs to be monitored and "
                        "measured, the methods, when monitoring shall be performed, "
                        "and when results shall be analyzed and evaluated."
                    ),
                    keywords=[
                        "monitoring", "measurement", "ai metrics",
                        "performance evaluation", "kpi tracking",
                        "aims monitoring", "effectiveness measurement",
                    ],
                    regex_patterns=[
                        r"(?i)(monitoring|measurement).*ai\s+management",
                        r"(?i)aims\s+(monitoring|measurement|evaluation)",
                        r"(?i)ai\s+performance\s+evaluation",
                    ],
                    absence_indicators=[
                        "no aims monitoring",
                        "ai management not measured",
                        "no performance evaluation for aims",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-8.1-Q1",
                            text=(
                                "Are monitoring and measurement activities defined "
                                "for the AI management system with clear methods "
                                "and schedules?"
                            ),
                            guidance=(
                                "Activities should measure both AIMS process "
                                "effectiveness and AI system performance."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-8.1-Q2",
                            text=(
                                "Are monitoring results analyzed and used to drive "
                                "management decisions and improvements?"
                            ),
                            guidance=(
                                "Analysis should identify trends, anomalies, and "
                                "areas requiring corrective action."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="Monitoring Gap",
                    maturity_criteria={
                        "L1": "No AIMS monitoring or measurement",
                        "L2": "Basic operational monitoring",
                        "L3": "Defined monitoring plan with scheduled evaluations",
                        "L4": "Automated monitoring with trend analysis",
                        "L5": "Predictive analytics informing proactive decisions",
                    },
                ),
                # ISMS-AI-8.2
                ControlDefinition(
                    control_id="ISMS-AI-8.2",
                    title="Internal Audit",
                    description=(
                        "Internal audits are conducted at planned intervals to "
                        "determine whether the AI management system conforms to "
                        "requirements and is effectively maintained."
                    ),
                    keywords=[
                        "internal audit", "aims audit", "ai audit",
                        "audit program", "audit plan", "compliance audit",
                        "conformity assessment", "audit findings",
                    ],
                    regex_patterns=[
                        r"(?i)internal\s+audit.*ai",
                        r"(?i)aims\s+audit",
                        r"(?i)ai\s+(management\s+)?audit",
                        r"(?i)audit\s+program.*ai",
                    ],
                    absence_indicators=[
                        "no internal audit for aims",
                        "ai management not audited",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-8.2-Q1",
                            text=(
                                "Are internal audits conducted at planned intervals "
                                "for the AI management system?"
                            ),
                            guidance=(
                                "Audits should assess conformity with ISO 42001 "
                                "requirements and organizational AIMS requirements."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Audit Gap",
                    maturity_criteria={
                        "L1": "No internal audits for AI management",
                        "L2": "Ad-hoc audits without formal program",
                        "L3": "Planned audit program with defined scope",
                        "L4": "Regular audits with finding tracking",
                        "L5": "Continuous audit with automated compliance checking",
                    },
                ),
                # ISMS-AI-8.3
                ControlDefinition(
                    control_id="ISMS-AI-8.3",
                    title="Management Review",
                    description=(
                        "Top management reviews the AI management system at planned "
                        "intervals to ensure its continuing suitability, adequacy, "
                        "and effectiveness."
                    ),
                    keywords=[
                        "management review", "executive review",
                        "aims review", "governance review",
                        "top management review", "strategic review",
                    ],
                    regex_patterns=[
                        r"(?i)management\s+review.*ai",
                        r"(?i)aims\s+review",
                        r"(?i)executive\s+review.*ai\s+management",
                    ],
                    absence_indicators=[
                        "no management review for aims",
                        "executive review not conducted",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-8.3-Q1",
                            text=(
                                "Does top management conduct periodic reviews of "
                                "the AI management system?"
                            ),
                            guidance=(
                                "Reviews should cover AIMS performance, audit results, "
                                "risk status, and improvement opportunities."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-8.3-Q2",
                            text=(
                                "Are management review outputs documented, including "
                                "decisions and action items?"
                            ),
                            guidance=(
                                "Outputs should include improvement decisions, "
                                "resource needs, and any changes to the AIMS."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Review Gap",
                    maturity_criteria={
                        "L1": "No management reviews",
                        "L2": "Informal management briefings",
                        "L3": "Planned management reviews with documented outputs",
                        "L4": "Reviews driving strategic AI decisions",
                        "L5": "Real-time executive dashboards with continuous oversight",
                    },
                ),
                # ISMS-AI-8.4
                ControlDefinition(
                    control_id="ISMS-AI-8.4",
                    title="AI System Performance Evaluation",
                    description=(
                        "Individual AI system performance is evaluated against "
                        "defined objectives, including accuracy, fairness, "
                        "robustness, and safety metrics."
                    ),
                    keywords=[
                        "ai system performance", "model performance",
                        "accuracy metrics", "fairness metrics",
                        "robustness evaluation", "safety metrics",
                        "ai evaluation", "model evaluation",
                    ],
                    regex_patterns=[
                        r"(?i)ai\s+system\s+performance\s+evaluation",
                        r"(?i)model\s+performance\s+(evaluation|metrics)",
                        r"(?i)(accuracy|fairness|robustness|safety)\s+metrics?.*ai",
                    ],
                    absence_indicators=[
                        "no ai system performance evaluation",
                        "model performance not tracked",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-8.4-Q1",
                            text=(
                                "Is each AI system's performance evaluated against "
                                "defined accuracy, fairness, and robustness objectives?"
                            ),
                            guidance=(
                                "Evaluation should use standardized metrics and "
                                "benchmarks appropriate to each system's purpose."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-8.4-Q2",
                            text=(
                                "Are performance evaluation results compared across "
                                "time periods to identify degradation trends?"
                            ),
                            guidance=(
                                "Trend analysis helps detect model drift and "
                                "performance degradation before impact occurs."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="Performance Gap",
                    maturity_criteria={
                        "L1": "No AI system performance evaluation",
                        "L2": "Basic accuracy tracking for some systems",
                        "L3": "Comprehensive evaluation across multiple dimensions",
                        "L4": "Automated evaluation with degradation alerting",
                        "L5": "Continuous evaluation with predictive quality assurance",
                    },
                ),
            ],
        )

    # ------------------------------------------------------------------
    # ISMS-AI-9 — Improvement
    # ------------------------------------------------------------------
    def _improvement(self) -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="ISMS-AI-9",
            title="Improvement",
            description=(
                "Drive continual improvement of the AI management system through "
                "corrective actions, incident handling, and lessons learned."
            ),
            goal=(
                "Establish a culture of continuous improvement for AI management "
                "through systematic handling of nonconformities, incidents, and "
                "lessons learned."
            ),
            risk_level=RiskLevel.MEDIUM,
            artifact_types_expected=["policy", "log", "other"],
            controls=[
                # ISMS-AI-9.1
                ControlDefinition(
                    control_id="ISMS-AI-9.1",
                    title="Nonconformity & Corrective Action",
                    description=(
                        "When nonconformities occur, the organization reacts, "
                        "evaluates the need for corrective action, implements "
                        "changes, and reviews effectiveness."
                    ),
                    keywords=[
                        "nonconformity", "corrective action", "non-conformance",
                        "root cause analysis", "corrective measure",
                        "ncr", "non-compliance", "remediation",
                    ],
                    regex_patterns=[
                        r"(?i)nonconformity.*ai",
                        r"(?i)corrective\s+action.*ai",
                        r"(?i)root\s+cause\s+analysis.*ai",
                        r"(?i)non[- ]conform",
                    ],
                    absence_indicators=[
                        "no corrective action process",
                        "nonconformities not tracked",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-9.1-Q1",
                            text=(
                                "Is there a defined process for handling "
                                "nonconformities in the AI management system, "
                                "including root cause analysis and corrective action?"
                            ),
                            guidance=(
                                "Process should cover identification, root cause "
                                "analysis, corrective action, and effectiveness "
                                "verification."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-9.1-Q2",
                            text=(
                                "Are corrective actions tracked to completion with "
                                "effectiveness verified?"
                            ),
                            guidance=(
                                "Tracking should include action owners, deadlines, "
                                "and verification steps."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Corrective Action Gap",
                    maturity_criteria={
                        "L1": "No corrective action process",
                        "L2": "Reactive fixes without root cause analysis",
                        "L3": "Formal corrective action process with tracking",
                        "L4": "Systematic root cause analysis and prevention",
                        "L5": "Predictive nonconformity prevention",
                    },
                ),
                # ISMS-AI-9.2
                ControlDefinition(
                    control_id="ISMS-AI-9.2",
                    title="Continual Improvement",
                    description=(
                        "The organization continually improves the suitability, "
                        "adequacy, and effectiveness of the AI management system."
                    ),
                    keywords=[
                        "continual improvement", "continuous improvement",
                        "improvement program", "pdca", "kaizen",
                        "aims improvement", "maturity improvement",
                    ],
                    regex_patterns=[
                        r"(?i)continual\s+improvement.*ai",
                        r"(?i)continuous\s+improvement.*aims",
                        r"(?i)pdca.*ai",
                        r"(?i)improvement\s+program.*ai",
                    ],
                    absence_indicators=[
                        "no improvement process for aims",
                        "continual improvement not established",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-9.2-Q1",
                            text=(
                                "Does the organization have mechanisms for continual "
                                "improvement of the AI management system?"
                            ),
                            guidance=(
                                "Mechanisms include PDCA cycles, improvement "
                                "initiatives, and maturity assessments."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Improvement Gap",
                    maturity_criteria={
                        "L1": "No improvement mechanisms",
                        "L2": "Informal improvements based on feedback",
                        "L3": "Formal improvement program with PDCA",
                        "L4": "Data-driven improvement with metrics",
                        "L5": "Self-optimizing management system",
                    },
                ),
                # ISMS-AI-9.3
                ControlDefinition(
                    control_id="ISMS-AI-9.3",
                    title="AI-Specific Incident Handling",
                    description=(
                        "AI-specific incidents are identified, reported, "
                        "investigated, and resolved with procedures that account "
                        "for the unique characteristics of AI failures."
                    ),
                    keywords=[
                        "ai incident", "ai failure", "model incident",
                        "ai incident handling", "ai event", "ai breach",
                        "ai safety incident", "ai incident report",
                    ],
                    regex_patterns=[
                        r"(?i)ai[- ](specific\s+)?incident",
                        r"(?i)(model|ai)\s+failure\s+(handling|response|report)",
                        r"(?i)ai\s+safety\s+incident",
                    ],
                    absence_indicators=[
                        "no ai incident handling process",
                        "ai incidents not tracked",
                        "ai failures not reported",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-9.3-Q1",
                            text=(
                                "Is there a defined process for handling AI-specific "
                                "incidents, including detection, investigation, and "
                                "resolution?"
                            ),
                            guidance=(
                                "AI incidents include model failures, unexpected "
                                "outputs, bias events, security breaches, and safety "
                                "incidents."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-9.3-Q2",
                            text=(
                                "Are AI incidents classified by severity and root "
                                "cause to enable trend analysis?"
                            ),
                            guidance=(
                                "Classification should distinguish between data "
                                "issues, model issues, operational issues, and "
                                "security events."
                            ),
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Security Layer",
                    vulnerability_class="Incident Handling Gap",
                    maturity_criteria={
                        "L1": "No AI incident handling process",
                        "L2": "General incident handling without AI specifics",
                        "L3": "AI-specific incident handling procedures",
                        "L4": "Automated incident detection and response",
                        "L5": "Predictive incident prevention with AI",
                    },
                ),
                # ISMS-AI-9.4
                ControlDefinition(
                    control_id="ISMS-AI-9.4",
                    title="Lessons Learned",
                    description=(
                        "Lessons from AI incidents, audits, reviews, and operational "
                        "experience are captured, shared, and applied to improve "
                        "the AI management system."
                    ),
                    keywords=[
                        "lessons learned", "post-incident review",
                        "post-mortem", "retrospective", "knowledge management",
                        "best practices", "ai lessons", "experience capture",
                    ],
                    regex_patterns=[
                        r"(?i)lessons?\s+learned.*ai",
                        r"(?i)post[- ](incident|mortem)\s+review.*ai",
                        r"(?i)retrospective.*ai",
                        r"(?i)knowledge\s+management.*ai",
                    ],
                    absence_indicators=[
                        "no lessons learned process",
                        "post-incident reviews not conducted",
                        "ai knowledge not shared",
                    ],
                    questions=[
                        Question(
                            question_id="ISMS-AI-9.4-Q1",
                            text=(
                                "Are lessons learned from AI incidents, audits, and "
                                "operations captured and shared across the organization?"
                            ),
                            guidance=(
                                "A lessons learned repository should be accessible "
                                "and feed into process improvements and training."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="ISMS-AI-9.4-Q2",
                            text=(
                                "Are lessons learned actively applied to prevent "
                                "recurrence and improve AI management practices?"
                            ),
                            guidance=(
                                "Application should be tracked through updated "
                                "procedures, controls, and training materials."
                            ),
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.LOW,
                    weight=0.7,
                    architecture_layer="Governance Layer",
                    vulnerability_class="Knowledge Gap",
                    maturity_criteria={
                        "L1": "No lessons learned process",
                        "L2": "Informal knowledge sharing",
                        "L3": "Formal lessons learned repository and process",
                        "L4": "Lessons systematically applied to improvements",
                        "L5": "AI-assisted knowledge management and prediction",
                    },
                ),
            ],
        )
