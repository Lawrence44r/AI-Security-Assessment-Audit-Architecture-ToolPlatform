"""
Gartner AI TRiSM (Trust, Risk, and Security Management) framework plugin.

AI TRiSM provides a four-pillar approach to managing trust, risk, and security
in AI systems: Explainability, ModelOps, AI Privacy, and AI Security.
"""

from typing import List

from ..models import FrameworkId, RiskLevel
from .base import FrameworkPlugin, RequirementDefinition, ControlDefinition, Question


class AITRiSMFramework(FrameworkPlugin):
    """AI TRiSM (Trust, Risk, Security Management) 2024 — 4 pillars, 18 controls, 28 questions."""

    @property
    def framework_id(self) -> FrameworkId:
        return FrameworkId.AI_TRISM

    @property
    def framework_name(self) -> str:
        return "AI TRiSM (Trust, Risk, Security Management)"

    @property
    def framework_version(self) -> str:
        return "2024"

    # ------------------------------------------------------------------
    # Pillar helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _explainability() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="TR.EXP",
            title="Explainability",
            description=(
                "Ensure AI systems produce interpretable, auditable, and transparent "
                "decisions with appropriate user-facing explanations."
            ),
            goal=(
                "Build trust through transparent AI decision-making with clear "
                "explanations, bias visibility, and auditable decision trails."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "config", "log", "other"],
            controls=[
                ControlDefinition(
                    control_id="TR.EXP.01",
                    title="Model Interpretability Methods",
                    description=(
                        "Implement and document model interpretability methods appropriate "
                        "to the use case, such as SHAP, LIME, attention visualization, "
                        "or inherently interpretable model architectures."
                    ),
                    keywords=[
                        "interpretability", "explainability", "SHAP", "LIME",
                        "attention visualization", "feature importance", "model explanation",
                        "XAI", "explainable AI",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?interpret",
                        r"(?i)(?:SHAP|LIME)[\s_-]?(?:value|explain)",
                        r"(?i)explainable[\s_-]?AI",
                        r"(?i)XAI",
                    ],
                    absence_indicators=[
                        "no interpretability methods",
                        "model is a black box",
                        "no explainability",
                    ],
                    questions=[
                        Question(
                            question_id="TR.EXP.01.Q1",
                            text="Are model interpretability methods (e.g., SHAP, LIME, attention maps) implemented and documented?",
                            guidance="Check for XAI tooling, feature importance reports, and interpretability documentation.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="TR.EXP.01.Q2",
                            text="Are interpretability methods appropriate for the risk level and use case of the AI system?",
                            guidance="Higher-risk use cases (healthcare, finance) require more rigorous interpretability approaches.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Explainability",
                    vulnerability_class="Transparency",
                    maturity_criteria={
                        "L1": "No interpretability methods implemented",
                        "L2": "Ad-hoc feature importance analysis",
                        "L3": "Documented XAI methods integrated into model pipeline",
                        "L4": "Automated interpretability reporting for all models",
                        "L5": "Continuous interpretability monitoring with stakeholder dashboards",
                    },
                ),
                ControlDefinition(
                    control_id="TR.EXP.02",
                    title="Decision Audit Trail",
                    description=(
                        "Maintain a complete audit trail of AI decisions including inputs, "
                        "model version, reasoning factors, and outputs for accountability."
                    ),
                    keywords=[
                        "decision audit", "decision trail", "decision log",
                        "AI accountability", "decision record", "reasoning log",
                    ],
                    regex_patterns=[
                        r"(?i)decision[\s_-]?audit[\s_-]?trail",
                        r"(?i)AI[\s_-]?decision[\s_-]?log",
                        r"(?i)decision[\s_-]?record",
                    ],
                    absence_indicators=[
                        "no decision audit trail",
                        "AI decisions not logged",
                    ],
                    questions=[
                        Question(
                            question_id="TR.EXP.02.Q1",
                            text="Is there a complete audit trail for AI decisions including inputs, model version, and outputs?",
                            guidance="Check for structured decision logging, model version tracking, and input/output capture.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Explainability",
                    vulnerability_class="Accountability",
                    maturity_criteria={
                        "L1": "No decision audit trail",
                        "L2": "Basic output logging",
                        "L3": "Complete decision logging with model version and inputs",
                        "L4": "Centralized decision audit with search and replay",
                        "L5": "Real-time decision analytics with compliance dashboards",
                    },
                ),
                ControlDefinition(
                    control_id="TR.EXP.03",
                    title="User-Facing Explanations & AI Disclosure",
                    description=(
                        "Provide clear, understandable explanations to end users about "
                        "AI-driven decisions and disclose when AI is being used."
                    ),
                    keywords=[
                        "AI disclosure", "user explanation", "transparency notice",
                        "AI notification", "decision explanation", "user-facing",
                    ],
                    regex_patterns=[
                        r"(?i)AI[\s_-]?disclos",
                        r"(?i)user[\s_-]?(?:facing[\s_-]?)?explanation",
                        r"(?i)transparency[\s_-]?notice",
                    ],
                    absence_indicators=[
                        "no AI disclosure",
                        "users not informed of AI use",
                        "no user explanations",
                    ],
                    questions=[
                        Question(
                            question_id="TR.EXP.03.Q1",
                            text="Are users informed when AI is involved in decisions that affect them?",
                            guidance="Check for AI disclosure notices, transparency statements, and user notification mechanisms.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="TR.EXP.03.Q2",
                            text="Are AI decision explanations provided in plain language accessible to non-technical users?",
                            guidance="Look for plain-language explanation templates, user feedback mechanisms, and accessibility testing.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Explainability",
                    vulnerability_class="Transparency",
                    maturity_criteria={
                        "L1": "No AI disclosure or user explanations",
                        "L2": "Basic AI disclosure in terms of service",
                        "L3": "Contextual AI disclosure with plain-language explanations",
                        "L4": "Interactive explanation interfaces with user feedback loops",
                        "L5": "Personalized, adaptive explanations with satisfaction tracking",
                    },
                ),
                ControlDefinition(
                    control_id="TR.EXP.04",
                    title="Bias Metrics Transparency",
                    description=(
                        "Measure, report, and make transparent the bias metrics of AI systems, "
                        "including demographic parity, equal opportunity, and fairness indicators."
                    ),
                    keywords=[
                        "bias metrics", "fairness metrics", "demographic parity",
                        "equal opportunity", "disparate impact", "bias reporting",
                        "algorithmic fairness", "AI bias",
                    ],
                    regex_patterns=[
                        r"(?i)bias[\s_-]?metric",
                        r"(?i)fairness[\s_-]?(?:metric|indicator|report)",
                        r"(?i)demographic[\s_-]?parity",
                        r"(?i)disparate[\s_-]?impact",
                    ],
                    absence_indicators=[
                        "no bias metrics",
                        "fairness not measured",
                        "no bias reporting",
                    ],
                    questions=[
                        Question(
                            question_id="TR.EXP.04.Q1",
                            text="Are bias and fairness metrics measured and reported for AI systems?",
                            guidance="Check for bias testing reports, fairness dashboards, and demographic parity metrics.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Explainability",
                    vulnerability_class="Fairness & Bias",
                    maturity_criteria={
                        "L1": "No bias metrics measured",
                        "L2": "Ad-hoc bias testing before deployment",
                        "L3": "Documented bias metrics with regular reporting",
                        "L4": "Automated bias monitoring with alerting on threshold breaches",
                        "L5": "Continuous fairness optimization with automated bias remediation",
                    },
                ),
            ],
        )

    @staticmethod
    def _modelops() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="TR.MOP",
            title="ModelOps",
            description=(
                "Operationalize AI model lifecycle management including versioning, "
                "performance monitoring, drift detection, and ML CI/CD."
            ),
            goal=(
                "Maintain reliable, reproducible, and well-governed AI model operations "
                "throughout the full model lifecycle."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log", "model"],
            controls=[
                ControlDefinition(
                    control_id="TR.MOP.01",
                    title="Model Lifecycle Management",
                    description=(
                        "Manage the full AI model lifecycle from development through "
                        "deployment, monitoring, and retirement with documented governance."
                    ),
                    keywords=[
                        "model lifecycle", "MLOps", "model governance",
                        "model retirement", "model development", "model deployment",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?lifecycle[\s_-]?manag",
                        r"(?i)MLOps[\s_-]?(?:govern|process)",
                        r"(?i)model[\s_-]?(?:retirement|decommission)",
                    ],
                    absence_indicators=[
                        "no model lifecycle management",
                        "ad-hoc model deployment",
                    ],
                    questions=[
                        Question(
                            question_id="TR.MOP.01.Q1",
                            text="Is there a documented model lifecycle management process from development through retirement?",
                            guidance="Check for MLOps governance policies, stage gates, and retirement procedures.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="TR.MOP.01.Q2",
                            text="Are model lifecycle transitions (development, staging, production, retirement) governed with approvals?",
                            guidance="Look for stage gate reviews, approval workflows, and lifecycle state tracking.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="ModelOps",
                    vulnerability_class="Operational Risk",
                    maturity_criteria={
                        "L1": "No model lifecycle management",
                        "L2": "Informal model development and deployment process",
                        "L3": "Documented lifecycle with stage gates and approvals",
                        "L4": "Automated lifecycle management with policy enforcement",
                        "L5": "Fully automated, metrics-driven model lifecycle optimization",
                    },
                ),
                ControlDefinition(
                    control_id="TR.MOP.02",
                    title="Model Versioning & Registry",
                    description=(
                        "Maintain a centralized model registry with versioning, metadata, "
                        "and lineage tracking for all deployed models."
                    ),
                    keywords=[
                        "model registry", "model versioning", "model catalog",
                        "model metadata", "MLflow", "model lineage", "model repository",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?registry",
                        r"(?i)model[\s_-]?version[\w]*",
                        r"(?i)model[\s_-]?catalog",
                        r"(?i)MLflow",
                    ],
                    absence_indicators=[
                        "no model registry",
                        "models not versioned",
                    ],
                    questions=[
                        Question(
                            question_id="TR.MOP.02.Q1",
                            text="Is a centralized model registry maintained with versioning and metadata?",
                            guidance="Check for model registry tools (e.g., MLflow), version control, and metadata tracking.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="ModelOps",
                    vulnerability_class="Operational Risk",
                    maturity_criteria={
                        "L1": "No model versioning or registry",
                        "L2": "Manual model tracking in spreadsheets",
                        "L3": "Centralized model registry with versioning and metadata",
                        "L4": "Automated registry with lineage tracking and dependency graphs",
                        "L5": "Self-service registry with automated governance and impact analysis",
                    },
                ),
                ControlDefinition(
                    control_id="TR.MOP.03",
                    title="Model Performance Monitoring",
                    description=(
                        "Continuously monitor model performance in production, including "
                        "accuracy, latency, throughput, and error rates."
                    ),
                    keywords=[
                        "model performance", "model monitoring", "accuracy monitoring",
                        "latency monitoring", "model metrics", "production monitoring",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?performance[\s_-]?monitor",
                        r"(?i)model[\s_-]?(?:accuracy|latency)[\s_-]?track",
                        r"(?i)production[\s_-]?model[\s_-]?metric",
                    ],
                    absence_indicators=[
                        "no model performance monitoring",
                        "model metrics not tracked",
                    ],
                    questions=[
                        Question(
                            question_id="TR.MOP.03.Q1",
                            text="Is model performance continuously monitored in production?",
                            guidance="Check for performance dashboards, metric tracking, and alerting on degradation.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="TR.MOP.03.Q2",
                            text="Are performance thresholds defined with automated alerts on breaches?",
                            guidance="Look for SLOs/SLAs on model performance, alert rules, and escalation procedures.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="ModelOps",
                    vulnerability_class="Operational Risk",
                    maturity_criteria={
                        "L1": "No model performance monitoring",
                        "L2": "Manual periodic performance checks",
                        "L3": "Continuous monitoring with dashboards and alerting",
                        "L4": "Automated performance trend analysis with predictive alerts",
                        "L5": "Self-tuning models with automated performance optimization",
                    },
                ),
                ControlDefinition(
                    control_id="TR.MOP.04",
                    title="Model Drift Detection",
                    description=(
                        "Detect and respond to model drift including data drift, concept "
                        "drift, and prediction drift that degrades model reliability."
                    ),
                    keywords=[
                        "model drift", "data drift", "concept drift",
                        "prediction drift", "distribution shift", "drift detection",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?drift[\s_-]?detect",
                        r"(?i)data[\s_-]?drift",
                        r"(?i)concept[\s_-]?drift",
                        r"(?i)distribution[\s_-]?shift",
                    ],
                    absence_indicators=[
                        "no drift detection",
                        "model drift not monitored",
                    ],
                    questions=[
                        Question(
                            question_id="TR.MOP.04.Q1",
                            text="Is model drift (data drift, concept drift, prediction drift) actively detected?",
                            guidance="Check for drift detection tools, statistical tests, and alerting on distribution shifts.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="ModelOps",
                    vulnerability_class="Model Reliability",
                    maturity_criteria={
                        "L1": "No drift detection",
                        "L2": "Manual periodic data distribution checks",
                        "L3": "Automated drift detection with statistical tests",
                        "L4": "Real-time drift monitoring with automated retraining triggers",
                        "L5": "Adaptive drift management with self-healing model pipelines",
                    },
                ),
                ControlDefinition(
                    control_id="TR.MOP.05",
                    title="CI/CD for ML Pipelines",
                    description=(
                        "Implement continuous integration and delivery practices for ML "
                        "pipelines including automated testing, validation, and deployment."
                    ),
                    keywords=[
                        "ML CI/CD", "ML pipeline", "model testing",
                        "model validation", "automated ML", "pipeline automation",
                    ],
                    regex_patterns=[
                        r"(?i)ML[\s_-]?CI[\s/_-]?CD",
                        r"(?i)ML[\s_-]?pipeline[\s_-]?(?:automat|test)",
                        r"(?i)model[\s_-]?(?:test|valid)[\w]*[\s_-]?pipeline",
                    ],
                    absence_indicators=[
                        "no ML CI/CD",
                        "manual model deployment",
                    ],
                    questions=[
                        Question(
                            question_id="TR.MOP.05.Q1",
                            text="Are ML pipelines automated with CI/CD practices including testing and validation?",
                            guidance="Check for ML pipeline automation, model testing suites, and deployment gates.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="ModelOps",
                    vulnerability_class="Operational Risk",
                    maturity_criteria={
                        "L1": "No ML pipeline automation",
                        "L2": "Basic scripts for model training and deployment",
                        "L3": "Automated ML pipelines with testing and validation stages",
                        "L4": "Full ML CI/CD with canary deployments and rollback",
                        "L5": "Self-optimizing ML pipelines with continuous experimentation",
                    },
                ),
            ],
        )

    @staticmethod
    def _ai_privacy() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="TR.PRV",
            title="AI Privacy",
            description=(
                "Protect privacy in AI systems through data minimization, consent "
                "management, PII protection, and privacy-preserving techniques."
            ),
            goal=(
                "Ensure AI systems respect user privacy, comply with data protection "
                "regulations, and minimize personal data exposure."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "config", "data", "log"],
            controls=[
                ControlDefinition(
                    control_id="TR.PRV.01",
                    title="Data Minimization for AI",
                    description=(
                        "Apply data minimization principles to AI systems, collecting and "
                        "retaining only data necessary for the intended purpose."
                    ),
                    keywords=[
                        "data minimization", "purpose limitation", "data retention",
                        "minimal data", "need to know", "data lifecycle",
                    ],
                    regex_patterns=[
                        r"(?i)data[\s_-]?minimi[sz]ation[\s_-]?(?:AI|model)?",
                        r"(?i)purpose[\s_-]?limitation",
                        r"(?i)data[\s_-]?retention[\s_-]?(?:AI|model|policy)",
                    ],
                    absence_indicators=[
                        "no data minimization for AI",
                        "excessive data collection",
                    ],
                    questions=[
                        Question(
                            question_id="TR.PRV.01.Q1",
                            text="Are data minimization principles applied to AI training and inference data?",
                            guidance="Check for data collection policies, retention limits, and purpose limitation documentation.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="TR.PRV.01.Q2",
                            text="Is there a data retention policy specific to AI system data (prompts, outputs, feedback)?",
                            guidance="Look for AI-specific data retention schedules, deletion procedures, and compliance evidence.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="AI Privacy",
                    vulnerability_class="Privacy",
                    maturity_criteria={
                        "L1": "No data minimization for AI",
                        "L2": "General data retention policies applied to AI",
                        "L3": "AI-specific data minimization with documented retention",
                        "L4": "Automated data lifecycle management with minimization enforcement",
                        "L5": "Continuous data minimization optimization with privacy impact metrics",
                    },
                ),
                ControlDefinition(
                    control_id="TR.PRV.02",
                    title="Consent Management for AI Training Data",
                    description=(
                        "Manage consent for data used in AI training, ensuring appropriate "
                        "legal basis and opt-out mechanisms."
                    ),
                    keywords=[
                        "consent management", "data consent", "opt-out",
                        "legal basis", "GDPR consent", "training consent",
                        "data subject rights",
                    ],
                    regex_patterns=[
                        r"(?i)consent[\s_-]?manag[\w]*[\s_-]?(?:AI|training)",
                        r"(?i)opt[\s_-]?out[\s_-]?(?:AI|training|model)",
                        r"(?i)training[\s_-]?data[\s_-]?consent",
                    ],
                    absence_indicators=[
                        "no consent management for AI data",
                        "training data consent not tracked",
                    ],
                    questions=[
                        Question(
                            question_id="TR.PRV.02.Q1",
                            text="Is consent properly managed for data used in AI training and fine-tuning?",
                            guidance="Check for consent records, legal basis documentation, and opt-out mechanisms.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="TR.PRV.02.Q2",
                            text="Can individuals exercise data subject rights (access, deletion, opt-out) for AI training data?",
                            guidance="Look for data subject request workflows, deletion mechanisms, and compliance tracking.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="AI Privacy",
                    vulnerability_class="Privacy",
                    maturity_criteria={
                        "L1": "No consent management for AI training data",
                        "L2": "General privacy notices mentioning AI",
                        "L3": "Specific consent mechanisms for AI data with opt-out",
                        "L4": "Automated consent tracking with data subject request handling",
                        "L5": "Real-time consent enforcement with automated compliance verification",
                    },
                ),
                ControlDefinition(
                    control_id="TR.PRV.03",
                    title="PII Protection in AI Systems",
                    description=(
                        "Detect, protect, and manage personally identifiable information "
                        "within AI systems, including training data, prompts, and outputs."
                    ),
                    keywords=[
                        "PII protection", "PII detection", "personal data",
                        "data masking", "redaction", "sensitive data",
                        "data classification",
                    ],
                    regex_patterns=[
                        r"(?i)PII[\s_-]?(?:protect|detect|mask|redact)",
                        r"(?i)personal[\s_-]?data[\s_-]?(?:protect|AI)",
                        r"(?i)(?:data[\s_-]?)?mask[\w]*[\s_-]?(?:AI|model|PII)",
                    ],
                    absence_indicators=[
                        "no PII protection in AI",
                        "PII in training data unprotected",
                    ],
                    questions=[
                        Question(
                            question_id="TR.PRV.03.Q1",
                            text="Is PII detected and protected in AI training data, prompts, and outputs?",
                            guidance="Check for PII scanning tools, data masking, redaction policies, and DLP integration.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="TR.PRV.03.Q2",
                            text="Are there controls to prevent AI models from memorizing and leaking PII?",
                            guidance="Look for memorization testing, output filtering, and PII extraction prevention.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="AI Privacy",
                    vulnerability_class="LLM02 — Sensitive Information Disclosure",
                    maturity_criteria={
                        "L1": "No PII protection in AI systems",
                        "L2": "Manual PII review of training data",
                        "L3": "Automated PII detection and masking in data pipelines",
                        "L4": "Real-time PII protection with output filtering and monitoring",
                        "L5": "Comprehensive PII management with memorization prevention and leakage detection",
                    },
                ),
                ControlDefinition(
                    control_id="TR.PRV.04",
                    title="Differential Privacy & Anonymization",
                    description=(
                        "Apply differential privacy, anonymization, or other privacy-preserving "
                        "techniques to AI training and inference to protect individual privacy."
                    ),
                    keywords=[
                        "differential privacy", "anonymization", "privacy-preserving",
                        "federated learning", "k-anonymity", "data anonymization",
                        "synthetic data", "privacy budget",
                    ],
                    regex_patterns=[
                        r"(?i)differential[\s_-]?privacy",
                        r"(?i)(?:data[\s_-]?)?anonymi[sz]ation[\s_-]?(?:AI|model)?",
                        r"(?i)federated[\s_-]?learning",
                        r"(?i)synthetic[\s_-]?data[\s_-]?(?:generat|privacy)",
                    ],
                    absence_indicators=[
                        "no differential privacy",
                        "data not anonymized",
                        "no privacy-preserving techniques",
                    ],
                    questions=[
                        Question(
                            question_id="TR.PRV.04.Q1",
                            text="Are privacy-preserving techniques (differential privacy, anonymization, federated learning) applied?",
                            guidance="Check for differential privacy implementations, anonymization pipelines, or federated approaches.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=0.9,
                    architecture_layer="AI Privacy",
                    vulnerability_class="Privacy",
                    maturity_criteria={
                        "L1": "No privacy-preserving techniques applied",
                        "L2": "Basic anonymization of training data",
                        "L3": "Formal privacy-preserving methods with documented privacy budgets",
                        "L4": "Automated privacy-preserving pipelines with budget management",
                        "L5": "Advanced privacy techniques with provable guarantees and continuous optimization",
                    },
                ),
            ],
        )

    @staticmethod
    def _ai_security() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="TR.SEC",
            title="AI Security",
            description=(
                "Protect AI systems against adversarial attacks, supply chain threats, "
                "and AI-specific security incidents."
            ),
            goal=(
                "Establish robust AI-specific security controls including adversarial "
                "robustness, runtime protection, threat modeling, and incident response."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "log", "other"],
            controls=[
                ControlDefinition(
                    control_id="TR.SEC.01",
                    title="Adversarial Robustness Testing",
                    description=(
                        "Test AI models for robustness against adversarial attacks including "
                        "evasion, poisoning, extraction, and inference attacks."
                    ),
                    keywords=[
                        "adversarial robustness", "adversarial testing", "evasion attack",
                        "poisoning attack", "model extraction", "membership inference",
                        "red team", "adversarial ML",
                    ],
                    regex_patterns=[
                        r"(?i)adversarial[\s_-]?robust[\w]*[\s_-]?test",
                        r"(?i)adversarial[\s_-]?(?:attack|ML)",
                        r"(?i)model[\s_-]?extraction[\s_-]?(?:attack|test|prevent)",
                        r"(?i)(?:evasion|poisoning)[\s_-]?attack",
                    ],
                    absence_indicators=[
                        "no adversarial testing",
                        "robustness not tested",
                    ],
                    questions=[
                        Question(
                            question_id="TR.SEC.01.Q1",
                            text="Are AI models tested for adversarial robustness against known attack types?",
                            guidance="Check for adversarial testing reports, red-team exercises, and robustness benchmarks.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="TR.SEC.01.Q2",
                            text="Is adversarial testing performed regularly and before each major model update?",
                            guidance="Look for testing schedules, pre-deployment gates, and continuous robustness monitoring.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="AI Security",
                    vulnerability_class="Adversarial ML",
                    maturity_criteria={
                        "L1": "No adversarial robustness testing",
                        "L2": "Ad-hoc manual adversarial testing",
                        "L3": "Scheduled adversarial testing with documented results",
                        "L4": "Automated adversarial testing in CI/CD pipeline",
                        "L5": "Continuous adversarial monitoring with adaptive test generation",
                    },
                ),
                ControlDefinition(
                    control_id="TR.SEC.02",
                    title="Runtime AI Protection",
                    description=(
                        "Implement runtime protections for AI systems including input "
                        "validation, output filtering, and real-time attack detection."
                    ),
                    keywords=[
                        "runtime protection", "input validation", "output filtering",
                        "guardrails", "content filtering", "runtime defense",
                        "AI firewall",
                    ],
                    regex_patterns=[
                        r"(?i)runtime[\s_-]?AI[\s_-]?protect",
                        r"(?i)AI[\s_-]?(?:firewall|guardrail)",
                        r"(?i)(?:input[\s_-]?valid|output[\s_-]?filter)[\w]*[\s_-]?(?:AI|model)?",
                    ],
                    absence_indicators=[
                        "no runtime AI protection",
                        "no guardrails",
                        "no input validation for AI",
                    ],
                    questions=[
                        Question(
                            question_id="TR.SEC.02.Q1",
                            text="Are runtime protections (input validation, output filtering, guardrails) in place for AI systems?",
                            guidance="Check for AI guardrail frameworks, content filters, and input sanitization.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="TR.SEC.02.Q2",
                            text="Can runtime protections detect and block attacks in real-time?",
                            guidance="Look for real-time detection capabilities, blocking rules, and response times.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="AI Security",
                    vulnerability_class="LLM01 — Prompt Injection",
                    maturity_criteria={
                        "L1": "No runtime AI protections",
                        "L2": "Basic input length and format validation",
                        "L3": "Comprehensive guardrails with content filtering and input validation",
                        "L4": "Real-time attack detection with automated blocking",
                        "L5": "Adaptive runtime protection with ML-based threat detection",
                    },
                ),
                ControlDefinition(
                    control_id="TR.SEC.03",
                    title="AI-Specific Threat Modeling",
                    description=(
                        "Conduct threat modeling specifically for AI systems, considering "
                        "AI-specific attack vectors and threat actors."
                    ),
                    keywords=[
                        "AI threat model", "threat modeling", "STRIDE",
                        "attack tree", "AI threat", "threat landscape",
                        "attack surface", "MAESTRO",
                    ],
                    regex_patterns=[
                        r"(?i)AI[\s_-]?(?:specific[\s_-]?)?threat[\s_-]?model",
                        r"(?i)(?:STRIDE|PASTA|LINDDUN)[\s_-]?(?:AI|model)?",
                        r"(?i)AI[\s_-]?attack[\s_-]?(?:surface|tree|vector)",
                    ],
                    absence_indicators=[
                        "no AI threat model",
                        "AI-specific threats not modeled",
                    ],
                    questions=[
                        Question(
                            question_id="TR.SEC.03.Q1",
                            text="Has AI-specific threat modeling been conducted covering AI attack vectors?",
                            guidance="Check for AI threat models, attack trees, and AI-specific STRIDE/PASTA analysis.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="AI Security",
                    vulnerability_class="Threat Modeling",
                    maturity_criteria={
                        "L1": "No AI-specific threat modeling",
                        "L2": "General threat model includes some AI considerations",
                        "L3": "Dedicated AI threat model with AI-specific attack vectors",
                        "L4": "Regular threat model updates with automated attack surface analysis",
                        "L5": "Continuous threat modeling with real-time threat intelligence integration",
                    },
                ),
                ControlDefinition(
                    control_id="TR.SEC.04",
                    title="Supply Chain Security for AI",
                    description=(
                        "Secure the AI supply chain including model sources, training data "
                        "provenance, library dependencies, and third-party components."
                    ),
                    keywords=[
                        "AI supply chain", "model provenance", "dependency scanning",
                        "SBOM", "AI BOM", "model source", "library security",
                        "third-party AI",
                    ],
                    regex_patterns=[
                        r"(?i)AI[\s_-]?supply[\s_-]?chain[\s_-]?secur",
                        r"(?i)model[\s_-]?provenance",
                        r"(?i)(?:AI|ML)[\s_-]?(?:SBOM|BOM|bill[\s_-]?of[\s_-]?material)",
                    ],
                    absence_indicators=[
                        "no AI supply chain security",
                        "model provenance not tracked",
                    ],
                    questions=[
                        Question(
                            question_id="TR.SEC.04.Q1",
                            text="Is the AI supply chain secured with provenance tracking and dependency scanning?",
                            guidance="Check for AI BOM, model provenance, dependency scanning (e.g., for pickle risks), and SBOM.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="TR.SEC.04.Q2",
                            text="Are third-party AI components (models, APIs, libraries) vetted for security?",
                            guidance="Look for vendor security assessments, component inventories, and risk ratings.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="AI Security",
                    vulnerability_class="Supply Chain",
                    maturity_criteria={
                        "L1": "No AI supply chain security",
                        "L2": "Basic inventory of AI components",
                        "L3": "AI BOM with provenance tracking and dependency scanning",
                        "L4": "Automated supply chain security with vulnerability alerting",
                        "L5": "Continuous supply chain monitoring with automated risk-based governance",
                    },
                ),
                ControlDefinition(
                    control_id="TR.SEC.05",
                    title="AI Security Incident Response",
                    description=(
                        "Establish incident response procedures specific to AI security "
                        "incidents including model compromise, data poisoning, and adversarial attacks."
                    ),
                    keywords=[
                        "AI incident response", "incident management", "AI compromise",
                        "model incident", "AI CSIRT", "security incident",
                        "incident playbook",
                    ],
                    regex_patterns=[
                        r"(?i)AI[\s_-]?(?:security[\s_-]?)?incident[\s_-]?respon",
                        r"(?i)AI[\s_-]?(?:CSIRT|incident[\s_-]?team)",
                        r"(?i)model[\s_-]?(?:compromise|incident)[\s_-]?(?:respon|playbook)",
                    ],
                    absence_indicators=[
                        "no AI incident response",
                        "no AI-specific incident playbook",
                    ],
                    questions=[
                        Question(
                            question_id="TR.SEC.05.Q1",
                            text="Are AI-specific incident response procedures documented, tested, and staffed with designated responders?",
                            guidance="Check for AI incident playbooks, response procedures, tabletop exercises, and AI CSIRT membership.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="AI Security",
                    vulnerability_class="Incident Response",
                    maturity_criteria={
                        "L1": "No AI-specific incident response",
                        "L2": "General incident response covers AI incidents informally",
                        "L3": "Documented AI incident response playbooks with assigned roles",
                        "L4": "Regular AI incident response drills with automated triage",
                        "L5": "AI-augmented incident response with predictive threat detection",
                    },
                ),
            ],
        )

    def get_requirements(self) -> List[RequirementDefinition]:
        return [
            self._explainability(),
            self._modelops(),
            self._ai_privacy(),
            self._ai_security(),
        ]
