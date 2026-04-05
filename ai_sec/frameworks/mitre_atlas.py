"""
MITRE ATLAS (Adversarial Threat Landscape for AI Systems) — Framework Plugin.

Maps adversarial tactics and techniques against AI/ML systems across the
attack lifecycle: Reconnaissance through Impact.

Reference: https://atlas.mitre.org/
"""

from typing import List

from ..models import FrameworkId, RiskLevel
from .base import FrameworkPlugin, RequirementDefinition, ControlDefinition, Question


class MITREATLASFramework(FrameworkPlugin):

    @property
    def framework_id(self) -> FrameworkId:
        return FrameworkId.MITRE_ATLAS

    @property
    def framework_name(self) -> str:
        return "MITRE ATLAS"

    @property
    def framework_version(self) -> str:
        return "5.4"

    # ------------------------------------------------------------------
    # Requirements
    # ------------------------------------------------------------------

    def get_requirements(self) -> List[RequirementDefinition]:
        return [
            self._aml_rec_reconnaissance(),
            self._aml_rde_resource_development(),
            self._aml_ia_initial_access(),
            self._aml_exe_ml_attack_execution(),
            self._aml_per_persistence(),
            self._aml_eva_evasion(),
            self._aml_exf_exfiltration(),
            self._aml_imp_impact(),
        ]

    # ==================================================================
    # AML.REC — Reconnaissance
    # ==================================================================

    @staticmethod
    def _aml_rec_reconnaissance() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AML.REC",
            title="Reconnaissance",
            description=(
                "Adversaries gather information about AI/ML systems to plan attacks, "
                "including model architecture details, API endpoints, training data "
                "characteristics, and system capabilities."
            ),
            goal=(
                "Minimize the information available to adversaries about AI system "
                "internals, reducing the attack surface for targeted ML attacks."
            ),
            risk_level=RiskLevel.MEDIUM,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="AML.REC-C1",
                    title="AI System Discovery Prevention",
                    description=(
                        "Limit the discoverability of AI/ML systems, models, and "
                        "endpoints by reducing information leakage through public "
                        "documentation, error messages, and metadata."
                    ),
                    keywords=[
                        "AI discovery", "model discovery", "system enumeration",
                        "information leakage", "API enumeration",
                        "model metadata", "system fingerprint",
                        "attack surface reduction", "OPSEC",
                    ],
                    regex_patterns=[
                        r"(?i)ai[_\s-]?system[_\s-]?discover",
                        r"(?i)model[_\s-]?discover",
                        r"(?i)api[_\s-]?enumerat",
                        r"(?i)attack[_\s-]?surface[_\s-]?reduc",
                    ],
                    absence_indicators=[
                        "AI system details publicly exposed",
                        "no discovery prevention",
                        "model architecture in public documentation",
                    ],
                    questions=[
                        Question(
                            question_id="AML.REC-Q1",
                            text="Are AI system details (model type, architecture, version) protected from public discovery?",
                            guidance=(
                                "Check for minimized public documentation, sanitized error "
                                "messages, and restricted API metadata."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="AML.REC-Q2",
                            text="Are error messages sanitized to prevent leaking model or system information?",
                            guidance="Verify that error responses do not reveal stack traces, model names, or framework versions.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="AML.REC",
                    maturity_criteria={
                        "L1": "AI system details freely available.",
                        "L2": "Basic error message sanitization.",
                        "L3": "Minimized public AI documentation with metadata controls.",
                        "L4": "Automated discovery scanning and information leak testing.",
                        "L5": "Continuous OPSEC assessment with adversarial recon simulation.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.REC-C2",
                    title="Model Fingerprinting Defense",
                    description=(
                        "Defend against model fingerprinting attacks that attempt to "
                        "identify model type, architecture, or training framework "
                        "through carefully crafted queries."
                    ),
                    keywords=[
                        "model fingerprinting", "fingerprint defense",
                        "model identification", "architecture detection",
                        "model probing", "query-based fingerprinting",
                        "model type detection", "ML fingerprint",
                    ],
                    regex_patterns=[
                        r"(?i)model[_\s-]?fingerprint",
                        r"(?i)fingerprint[_\s-]?defen",
                        r"(?i)model[_\s-]?prob",
                        r"(?i)architecture[_\s-]?detect",
                    ],
                    absence_indicators=[
                        "no model fingerprinting defense",
                        "model type identifiable through API",
                    ],
                    questions=[
                        Question(
                            question_id="AML.REC-Q3",
                            text="Are defenses in place against model fingerprinting through crafted queries?",
                            guidance=(
                                "Look for output perturbation, response normalization, "
                                "and fingerprinting detection mechanisms."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.LOW,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="AML.REC",
                    maturity_criteria={
                        "L1": "No fingerprinting defenses.",
                        "L2": "Standardized response formats.",
                        "L3": "Output perturbation to hinder fingerprinting.",
                        "L4": "Fingerprinting attempt detection with alerting.",
                        "L5": "Adaptive anti-fingerprinting with continuous testing.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.REC-C3",
                    title="API Documentation Exposure",
                    description=(
                        "Control exposure of AI system API documentation, schemas, "
                        "and endpoint details to minimize information available "
                        "to potential adversaries."
                    ),
                    keywords=[
                        "API documentation", "API exposure", "endpoint exposure",
                        "schema exposure", "Swagger", "OpenAPI",
                        "API security", "documentation access control",
                    ],
                    regex_patterns=[
                        r"(?i)api[_\s-]?documentation[_\s-]?expos",
                        r"(?i)endpoint[_\s-]?expos",
                        r"(?i)swagger[_\s-]?expos",
                        r"(?i)openapi[_\s-]?access",
                    ],
                    absence_indicators=[
                        "API documentation publicly accessible",
                        "Swagger UI exposed to public",
                    ],
                    questions=[
                        Question(
                            question_id="AML.REC-Q4",
                            text="Is API documentation access restricted to authorized users?",
                            guidance="Check for authentication on API docs, Swagger UI restrictions, and schema exposure controls.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AML.REC-Q5",
                            text="Are ML-specific API endpoints (model serving, inference) hidden from general API discovery?",
                            guidance="Verify model serving endpoints are not listed in public API catalogs.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.LOW,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="AML.REC",
                    maturity_criteria={
                        "L1": "API documentation publicly accessible.",
                        "L2": "Basic authentication on API docs.",
                        "L3": "Restricted API docs with ML endpoint separation.",
                        "L4": "Automated API exposure scanning.",
                        "L5": "Continuous API surface monitoring with zero-exposure policy.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AML.RDE — Resource Development
    # ==================================================================

    @staticmethod
    def _aml_rde_resource_development() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AML.RDE",
            title="Resource Development",
            description=(
                "Adversaries develop or acquire resources for ML attacks, including "
                "adversarial tools, substitute models, poisoned datasets, and "
                "attack infrastructure."
            ),
            goal=(
                "Detect and disrupt adversarial resource development targeting "
                "AI systems, including tool usage and attack infrastructure."
            ),
            risk_level=RiskLevel.MEDIUM,
            artifact_types_expected=["log", "config", "policy"],
            controls=[
                ControlDefinition(
                    control_id="AML.RDE-C1",
                    title="Adversarial Tool Detection",
                    description=(
                        "Monitor for the use of known adversarial ML tools and "
                        "frameworks (e.g., ART, Foolbox, TextAttack) targeting "
                        "the organization's AI systems."
                    ),
                    keywords=[
                        "adversarial tool", "attack tool", "ART",
                        "Foolbox", "TextAttack", "adversarial framework",
                        "ML attack tool", "adversarial library",
                        "attack framework detection",
                    ],
                    regex_patterns=[
                        r"(?i)adversarial[_\s-]?tool[_\s-]?detect",
                        r"(?i)(art|foolbox|textattack|cleverhans)",
                        r"(?i)attack[_\s-]?tool[_\s-]?detect",
                        r"(?i)adversarial[_\s-]?framework",
                    ],
                    absence_indicators=[
                        "no adversarial tool detection",
                        "no monitoring for ML attack tools",
                    ],
                    questions=[
                        Question(
                            question_id="AML.RDE-Q1",
                            text="Is there monitoring for the use of known adversarial ML tools against your systems?",
                            guidance="Check for threat intelligence on ML attack tools, network-level detection, and log analysis.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.LOW,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="AML.RDE",
                    maturity_criteria={
                        "L1": "No adversarial tool detection.",
                        "L2": "Basic threat intelligence on ML attack tools.",
                        "L3": "Network and API-level detection of attack tool signatures.",
                        "L4": "Behavioral detection of adversarial tool usage patterns.",
                        "L5": "Proactive threat hunting for ML attack infrastructure.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.RDE-C2",
                    title="Attack Infrastructure Monitoring",
                    description=(
                        "Monitor for adversarial infrastructure being developed to "
                        "attack AI systems, including substitute model training, "
                        "adversarial example generation, and attack orchestration."
                    ),
                    keywords=[
                        "attack infrastructure", "substitute model",
                        "shadow model", "adversarial infrastructure",
                        "threat intelligence", "attack staging",
                        "ML threat monitoring", "adversarial campaign",
                    ],
                    regex_patterns=[
                        r"(?i)attack[_\s-]?infrastructure",
                        r"(?i)substitute[_\s-]?model",
                        r"(?i)shadow[_\s-]?model",
                        r"(?i)adversarial[_\s-]?infrastructure",
                    ],
                    absence_indicators=[
                        "no attack infrastructure monitoring",
                        "no ML threat intelligence",
                    ],
                    questions=[
                        Question(
                            question_id="AML.RDE-Q2",
                            text="Is threat intelligence gathered on adversarial ML infrastructure and campaigns?",
                            guidance="Look for ML-specific threat feeds, dark web monitoring, and attack campaign tracking.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AML.RDE-Q3",
                            text="Are substitute/shadow model creation attempts detected?",
                            guidance="Check for unusual model query patterns indicating model cloning attempts.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.LOW,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="AML.RDE",
                    maturity_criteria={
                        "L1": "No attack infrastructure monitoring.",
                        "L2": "Basic threat intelligence subscriptions.",
                        "L3": "ML-specific threat monitoring and sharing.",
                        "L4": "Proactive threat hunting with ML focus.",
                        "L5": "Automated threat intelligence with predictive analysis.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.RDE-C3",
                    title="Compromised Model Detection",
                    description=(
                        "Detect models that have been compromised, backdoored, or "
                        "replaced by adversaries during development or distribution."
                    ),
                    keywords=[
                        "compromised model", "backdoored model",
                        "trojan model", "model compromise",
                        "model replacement", "supply chain compromise",
                        "model tampering", "model integrity check",
                    ],
                    regex_patterns=[
                        r"(?i)compromised[_\s-]?model",
                        r"(?i)backdoored[_\s-]?model",
                        r"(?i)trojan[_\s-]?model",
                        r"(?i)model[_\s-]?compromise",
                    ],
                    absence_indicators=[
                        "no compromised model detection",
                        "no model integrity verification",
                    ],
                    questions=[
                        Question(
                            question_id="AML.RDE-Q4",
                            text="Are processes in place to detect compromised or backdoored models?",
                            guidance="Verify model integrity checks, behavioral testing, and supply chain verification.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="AML.RDE",
                    maturity_criteria={
                        "L1": "No compromised model detection.",
                        "L2": "Manual model integrity checks.",
                        "L3": "Automated hash verification and behavioral testing.",
                        "L4": "Backdoor scanning with neural cleanse techniques.",
                        "L5": "Continuous model integrity monitoring with automated response.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AML.IA — Initial Access
    # ==================================================================

    @staticmethod
    def _aml_ia_initial_access() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AML.IA",
            title="Initial Access",
            description=(
                "Adversaries gain initial access to AI/ML systems through various "
                "vectors including compromised ML supply chains, API exploitation, "
                "social engineering, and public-facing model interfaces."
            ),
            goal=(
                "Prevent unauthorized initial access to AI systems across all "
                "attack vectors, including supply chain, API, and social engineering."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="AML.IA-C1",
                    title="ML Supply Chain Security",
                    description=(
                        "Secure the ML supply chain against compromise, including "
                        "model repositories, training pipelines, data sources, and "
                        "ML tooling dependencies."
                    ),
                    keywords=[
                        "ML supply chain", "model repository security",
                        "training pipeline security", "ML dependency",
                        "Hugging Face security", "model hub security",
                        "ML package security", "AI supply chain",
                    ],
                    regex_patterns=[
                        r"(?i)ml[_\s-]?supply[_\s-]?chain",
                        r"(?i)model[_\s-]?repository[_\s-]?secur",
                        r"(?i)training[_\s-]?pipeline[_\s-]?secur",
                        r"(?i)hugging[_\s-]?face[_\s-]?secur",
                    ],
                    absence_indicators=[
                        "no ML supply chain security",
                        "models downloaded without verification",
                    ],
                    questions=[
                        Question(
                            question_id="AML.IA-Q1",
                            text="Is the ML supply chain secured against compromise (models, data, tools)?",
                            guidance="Check for model signing, dependency scanning, and pipeline access controls.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AML.IA-Q2",
                            text="Are ML packages and model downloads verified for integrity?",
                            guidance="Verify hash checks, signature verification, and trusted source enforcement.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Infrastructure Layer",
                    vulnerability_class="AML.IA",
                    maturity_criteria={
                        "L1": "No ML supply chain controls.",
                        "L2": "Basic model source tracking.",
                        "L3": "Verified model downloads with dependency scanning.",
                        "L4": "End-to-end supply chain integrity with signing.",
                        "L5": "Continuous supply chain monitoring with automated response.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.IA-C2",
                    title="API Authentication",
                    description=(
                        "Implement strong authentication on all ML model serving "
                        "APIs and inference endpoints to prevent unauthorized access."
                    ),
                    keywords=[
                        "API authentication", "model API auth",
                        "inference endpoint auth", "API key",
                        "OAuth", "JWT", "API gateway",
                        "model serving authentication",
                    ],
                    regex_patterns=[
                        r"(?i)api[_\s-]?authenticat",
                        r"(?i)model[_\s-]?api[_\s-]?auth",
                        r"(?i)inference[_\s-]?endpoint[_\s-]?auth",
                        r"(?i)model[_\s-]?serving[_\s-]?auth",
                    ],
                    absence_indicators=[
                        "unauthenticated model API",
                        "no API authentication on inference endpoints",
                    ],
                    questions=[
                        Question(
                            question_id="AML.IA-Q3",
                            text="Is strong authentication enforced on all model serving and inference APIs?",
                            guidance="Verify API key management, OAuth/JWT implementation, and authentication bypass testing.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="AML.IA",
                    maturity_criteria={
                        "L1": "No API authentication.",
                        "L2": "Basic API key authentication.",
                        "L3": "OAuth/JWT with proper key management.",
                        "L4": "Mutual authentication with key rotation.",
                        "L5": "Zero-trust API security with continuous verification.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.IA-C3",
                    title="Phishing/Social Engineering for AI Systems",
                    description=(
                        "Defend against social engineering attacks targeting AI/ML "
                        "teams, including spear phishing for model access credentials, "
                        "training data manipulation through social vectors, and "
                        "insider threat scenarios."
                    ),
                    keywords=[
                        "social engineering", "phishing", "spear phishing",
                        "insider threat", "credential theft",
                        "AI team security", "ML engineer security",
                        "access credential phishing",
                    ],
                    regex_patterns=[
                        r"(?i)social[_\s-]?engineer.*ai",
                        r"(?i)phishing.*model",
                        r"(?i)insider[_\s-]?threat.*ai",
                        r"(?i)credential[_\s-]?theft.*ml",
                    ],
                    absence_indicators=[
                        "no social engineering training for AI teams",
                        "no phishing awareness for ML engineers",
                    ],
                    questions=[
                        Question(
                            question_id="AML.IA-Q4",
                            text="Are AI/ML team members trained on social engineering and phishing threats specific to AI?",
                            guidance="Check for targeted security awareness training, phishing simulations, and access hygiene.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Governance Layer",
                    vulnerability_class="AML.IA",
                    maturity_criteria={
                        "L1": "No AI-specific security awareness.",
                        "L2": "General security awareness training.",
                        "L3": "AI-specific social engineering training and simulations.",
                        "L4": "Regular phishing simulations targeting AI team workflows.",
                        "L5": "Continuous security culture with insider threat detection.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.IA-C4",
                    title="Public-Facing ML Model Protection",
                    description=(
                        "Protect public-facing ML model endpoints from abuse, "
                        "including query-based attacks, model extraction through "
                        "API, and adversarial input submission."
                    ),
                    keywords=[
                        "public model protection", "model endpoint security",
                        "API abuse prevention", "query-based attack",
                        "model serving security", "inference API protection",
                        "public AI endpoint", "model API rate limit",
                    ],
                    regex_patterns=[
                        r"(?i)public[_\s-]?model[_\s-]?protect",
                        r"(?i)model[_\s-]?endpoint[_\s-]?secur",
                        r"(?i)api[_\s-]?abuse[_\s-]?prevent",
                        r"(?i)inference[_\s-]?api[_\s-]?protect",
                    ],
                    absence_indicators=[
                        "public model endpoint without protection",
                        "no abuse prevention on ML APIs",
                    ],
                    questions=[
                        Question(
                            question_id="AML.IA-Q5",
                            text="Are public-facing ML model endpoints protected against query-based attacks?",
                            guidance="Verify rate limiting, input validation, and abuse detection on public ML APIs.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AML.IA-Q6",
                            text="Are query patterns monitored for systematic probing or extraction attempts?",
                            guidance="Check for query pattern analysis, sequential query detection, and extraction alerts.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="AML.IA",
                    maturity_criteria={
                        "L1": "No public model endpoint protection.",
                        "L2": "Basic rate limiting on model APIs.",
                        "L3": "Input validation with abuse detection.",
                        "L4": "Behavioral analysis of query patterns.",
                        "L5": "Adaptive protection with ML-based abuse detection.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AML.EXE — ML Attack Execution
    # ==================================================================

    @staticmethod
    def _aml_exe_ml_attack_execution() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AML.EXE",
            title="ML Attack Execution",
            description=(
                "Adversaries execute attacks against ML systems including adversarial "
                "input crafting, data poisoning, model evasion, backdoor activation, "
                "and prompt injection exploitation."
            ),
            goal=(
                "Defend against active ML attack execution through robustness "
                "measures, detection mechanisms, and defense-in-depth strategies."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["config", "policy", "log", "model"],
            controls=[
                ControlDefinition(
                    control_id="AML.EXE-C1",
                    title="Adversarial Input Robustness",
                    description=(
                        "Harden ML models against adversarial inputs designed to "
                        "cause misclassification, incorrect outputs, or unexpected "
                        "behavior through carefully crafted perturbations."
                    ),
                    keywords=[
                        "adversarial robustness", "adversarial training",
                        "input perturbation", "adversarial example",
                        "robustness testing", "adversarial defense",
                        "model hardening", "perturbation defense",
                    ],
                    regex_patterns=[
                        r"(?i)adversarial[_\s-]?robust",
                        r"(?i)adversarial[_\s-]?train",
                        r"(?i)input[_\s-]?perturbat",
                        r"(?i)robustness[_\s-]?test",
                    ],
                    absence_indicators=[
                        "no adversarial robustness testing",
                        "no model hardening against adversarial inputs",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EXE-Q1",
                            text="Are models tested and hardened against adversarial input attacks?",
                            guidance=(
                                "Check for adversarial training, robustness testing, "
                                "and input perturbation defenses."
                            ),
                            weight=1.5,
                        ),
                        Question(
                            question_id="AML.EXE-Q2",
                            text="Is adversarial robustness evaluated as part of the model release process?",
                            guidance="Verify robustness benchmarks, adversarial test suites, and release gates.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="AML.EXE",
                    maturity_criteria={
                        "L1": "No adversarial robustness testing.",
                        "L2": "Basic robustness evaluation.",
                        "L3": "Adversarial training with standard attack suites.",
                        "L4": "Certified robustness bounds and continuous testing.",
                        "L5": "Adaptive defense with real-time adversarial detection.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.EXE-C2",
                    title="Data Poisoning Defense",
                    description=(
                        "Defend against data poisoning attacks that attempt to "
                        "corrupt training data to manipulate model behavior, "
                        "introduce biases, or create targeted misclassifications."
                    ),
                    keywords=[
                        "data poisoning", "training data poisoning",
                        "data corruption", "poison detection",
                        "data sanitization", "poisoned sample",
                        "training data integrity", "data poisoning defense",
                    ],
                    regex_patterns=[
                        r"(?i)data[_\s-]?poison",
                        r"(?i)training[_\s-]?data[_\s-]?corrupt",
                        r"(?i)poison[_\s-]?detect",
                        r"(?i)poisoned[_\s-]?sample",
                    ],
                    absence_indicators=[
                        "no data poisoning defense",
                        "no training data integrity checks",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EXE-Q3",
                            text="Are defenses against data poisoning attacks implemented in training pipelines?",
                            guidance="Look for data validation, statistical anomaly detection, and poison sample scanning.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Pipeline Layer",
                    vulnerability_class="AML.EXE",
                    maturity_criteria={
                        "L1": "No data poisoning defense.",
                        "L2": "Basic data quality checks.",
                        "L3": "Statistical poisoning detection in training pipelines.",
                        "L4": "Advanced anomaly detection with quarantine.",
                        "L5": "Continuous data integrity monitoring with automated response.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.EXE-C3",
                    title="Model Evasion Prevention",
                    description=(
                        "Prevent model evasion attacks where adversaries craft inputs "
                        "designed to be misclassified while appearing normal to humans."
                    ),
                    keywords=[
                        "model evasion", "evasion attack", "misclassification",
                        "evasion defense", "adversarial evasion",
                        "classification evasion", "detection evasion",
                        "evasion robustness",
                    ],
                    regex_patterns=[
                        r"(?i)model[_\s-]?evasion",
                        r"(?i)evasion[_\s-]?attack",
                        r"(?i)evasion[_\s-]?defen",
                        r"(?i)classification[_\s-]?evasion",
                    ],
                    absence_indicators=[
                        "no model evasion defenses",
                        "no evasion testing",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EXE-Q4",
                            text="Are model evasion defenses implemented and regularly tested?",
                            guidance="Check for ensemble methods, input preprocessing, and evasion detection.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AML.EXE-Q5",
                            text="Are multiple detection models used in ensemble to reduce evasion risk?",
                            guidance="Verify model diversity, ensemble architecture, and disagreement detection.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="AML.EXE",
                    maturity_criteria={
                        "L1": "No evasion defenses.",
                        "L2": "Basic input preprocessing.",
                        "L3": "Ensemble models with evasion detection.",
                        "L4": "Adversarial training specific to evasion attacks.",
                        "L5": "Adaptive evasion defense with continuous red-teaming.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.EXE-C4",
                    title="Backdoor Detection",
                    description=(
                        "Detect and mitigate backdoors (neural trojans) implanted "
                        "in models that activate on specific trigger patterns."
                    ),
                    keywords=[
                        "backdoor detection", "neural trojan", "trigger detection",
                        "model backdoor", "trojan detection", "backdoor scanning",
                        "trigger pattern", "neural cleanse",
                        "activation clustering", "spectral signature",
                    ],
                    regex_patterns=[
                        r"(?i)backdoor[_\s-]?detect",
                        r"(?i)neural[_\s-]?trojan",
                        r"(?i)trigger[_\s-]?detect",
                        r"(?i)neural[_\s-]?cleanse",
                        r"(?i)activation[_\s-]?cluster",
                    ],
                    absence_indicators=[
                        "no backdoor detection",
                        "no trojan scanning for models",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EXE-Q6",
                            text="Are models scanned for backdoors and neural trojans before deployment?",
                            guidance=(
                                "Look for Neural Cleanse, activation clustering, spectral "
                                "signatures, and trigger inversion techniques."
                            ),
                            weight=1.5,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="AML.EXE",
                    maturity_criteria={
                        "L1": "No backdoor detection.",
                        "L2": "Manual behavioral testing.",
                        "L3": "Automated backdoor scanning in deployment pipeline.",
                        "L4": "Multiple detection techniques with continuous scanning.",
                        "L5": "Proactive backdoor hunting with adversarial implantation testing.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.EXE-C5",
                    title="Prompt Injection Exploitation Defense",
                    description=(
                        "Defend against prompt injection attacks used as an initial "
                        "execution vector to compromise LLM-based systems."
                    ),
                    keywords=[
                        "prompt injection defense", "LLM exploitation",
                        "prompt attack", "instruction injection",
                        "prompt manipulation", "LLM attack execution",
                        "adversarial prompt", "jailbreak defense",
                    ],
                    regex_patterns=[
                        r"(?i)prompt[_\s-]?injection[_\s-]?defen",
                        r"(?i)llm[_\s-]?exploit",
                        r"(?i)adversarial[_\s-]?prompt",
                        r"(?i)jailbreak[_\s-]?defen",
                    ],
                    absence_indicators=[
                        "no prompt injection defense",
                        "LLM exposed without injection protections",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EXE-Q7",
                            text="Are LLM systems defended against prompt injection exploitation?",
                            guidance="Verify prompt firewalls, input validation, and injection detection.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AML.EXE-Q8",
                            text="Is regular adversarial testing performed against prompt injection vectors?",
                            guidance="Check for red-teaming schedules, adversarial testing tools, and regression tests.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="AML.EXE",
                    maturity_criteria={
                        "L1": "No prompt injection defense.",
                        "L2": "Basic input filtering.",
                        "L3": "Prompt firewall with injection detection.",
                        "L4": "Adaptive defense with continuous red-teaming.",
                        "L5": "Automated adversarial testing with self-healing defenses.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AML.PER — Persistence
    # ==================================================================

    @staticmethod
    def _aml_per_persistence() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AML.PER",
            title="Persistence",
            description=(
                "Adversaries maintain their foothold in AI/ML systems through "
                "poisoned models, compromised pipelines, persistent backdoors, "
                "and modified training infrastructure."
            ),
            goal=(
                "Detect and eliminate adversarial persistence mechanisms in "
                "AI/ML systems, models, and pipelines."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "model", "log"],
            controls=[
                ControlDefinition(
                    control_id="AML.PER-C1",
                    title="Poisoned Model Detection",
                    description=(
                        "Detect models that have been poisoned with persistent "
                        "backdoors that survive retraining or fine-tuning."
                    ),
                    keywords=[
                        "poisoned model", "persistent backdoor",
                        "model poison", "model trojan",
                        "latent backdoor", "persistent compromise",
                        "model contamination", "surviving backdoor",
                    ],
                    regex_patterns=[
                        r"(?i)poisoned[_\s-]?model",
                        r"(?i)persistent[_\s-]?backdoor",
                        r"(?i)latent[_\s-]?backdoor",
                        r"(?i)model[_\s-]?contaminat",
                    ],
                    absence_indicators=[
                        "no poisoned model detection",
                        "no persistent backdoor scanning",
                    ],
                    questions=[
                        Question(
                            question_id="AML.PER-Q1",
                            text="Are models regularly scanned for poisoning and persistent backdoors?",
                            guidance="Check for periodic model integrity testing, behavioral analysis, and trigger scanning.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AML.PER-Q2",
                            text="Are models re-evaluated after retraining to verify backdoor removal?",
                            guidance="Verify post-retraining security testing and behavioral regression tests.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="AML.PER",
                    maturity_criteria={
                        "L1": "No poisoned model detection.",
                        "L2": "Manual model behavioral testing.",
                        "L3": "Automated backdoor scanning in model pipeline.",
                        "L4": "Continuous model integrity monitoring.",
                        "L5": "Proactive poisoning detection with adversarial testing.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.PER-C2",
                    title="Compromised ML Pipeline Detection",
                    description=(
                        "Detect compromise of ML training and deployment pipelines "
                        "that could be used to maintain persistent access or inject "
                        "malicious modifications."
                    ),
                    keywords=[
                        "pipeline compromise", "ML pipeline security",
                        "training pipeline integrity", "CI/CD security",
                        "pipeline tampering", "build integrity",
                        "deployment pipeline", "pipeline monitoring",
                    ],
                    regex_patterns=[
                        r"(?i)pipeline[_\s-]?compromise",
                        r"(?i)ml[_\s-]?pipeline[_\s-]?secur",
                        r"(?i)training[_\s-]?pipeline[_\s-]?integrit",
                        r"(?i)pipeline[_\s-]?tamper",
                    ],
                    absence_indicators=[
                        "no ML pipeline integrity monitoring",
                        "no pipeline compromise detection",
                    ],
                    questions=[
                        Question(
                            question_id="AML.PER-Q3",
                            text="Are ML training and deployment pipelines monitored for compromise?",
                            guidance="Look for pipeline integrity checks, access logging, and change detection.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AML.PER-Q4",
                            text="Is pipeline access restricted and changes audited?",
                            guidance="Verify access controls, change approval workflows, and audit logs for pipeline modifications.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Infrastructure Layer",
                    vulnerability_class="AML.PER",
                    maturity_criteria={
                        "L1": "No pipeline integrity monitoring.",
                        "L2": "Basic access logging on pipelines.",
                        "L3": "Pipeline integrity checks with change detection.",
                        "L4": "Continuous pipeline monitoring with anomaly detection.",
                        "L5": "Automated pipeline security verification with self-healing.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.PER-C3",
                    title="Persistent Backdoor Scanning",
                    description=(
                        "Regularly scan deployed models and inference systems for "
                        "persistent backdoors that may activate on trigger conditions."
                    ),
                    keywords=[
                        "backdoor scanning", "persistent scan",
                        "trigger scanning", "deployed model scan",
                        "production model integrity", "runtime backdoor",
                        "inference system scan", "model security scan",
                    ],
                    regex_patterns=[
                        r"(?i)backdoor[_\s-]?scan",
                        r"(?i)persistent[_\s-]?scan",
                        r"(?i)trigger[_\s-]?scan",
                        r"(?i)production[_\s-]?model[_\s-]?integrit",
                    ],
                    absence_indicators=[
                        "no backdoor scanning of deployed models",
                        "no production model integrity checks",
                    ],
                    questions=[
                        Question(
                            question_id="AML.PER-Q5",
                            text="Are deployed production models regularly scanned for persistent backdoors?",
                            guidance="Check for scheduled scanning, trigger testing, and behavioral monitoring in production.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="AML.PER",
                    maturity_criteria={
                        "L1": "No production model scanning.",
                        "L2": "Ad-hoc scanning on model updates.",
                        "L3": "Scheduled scanning of all deployed models.",
                        "L4": "Continuous runtime integrity monitoring.",
                        "L5": "Automated backdoor hunting with adversarial probing.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AML.EVA — Evasion
    # ==================================================================

    @staticmethod
    def _aml_eva_evasion() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AML.EVA",
            title="Evasion",
            description=(
                "Adversaries evade ML-based security controls by crafting inputs "
                "that bypass detection models, manipulate features, or exploit "
                "confidence thresholds to avoid triggering alerts."
            ),
            goal=(
                "Detect and prevent evasion of ML-based security controls through "
                "robustness, ensemble methods, and evasion-specific monitoring."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "model", "log"],
            controls=[
                ControlDefinition(
                    control_id="AML.EVA-C1",
                    title="Model-Based Security Bypass Prevention",
                    description=(
                        "Prevent adversaries from bypassing ML-based security "
                        "controls such as fraud detection, malware classification, "
                        "or anomaly detection through adversarial crafting."
                    ),
                    keywords=[
                        "security bypass", "detection bypass",
                        "ML security evasion", "adversarial bypass",
                        "security model robustness", "bypass prevention",
                        "detection evasion", "security control evasion",
                    ],
                    regex_patterns=[
                        r"(?i)security[_\s-]?bypass[_\s-]?prevent",
                        r"(?i)detection[_\s-]?bypass",
                        r"(?i)ml[_\s-]?security[_\s-]?evasion",
                        r"(?i)adversarial[_\s-]?bypass",
                    ],
                    absence_indicators=[
                        "no ML security bypass prevention",
                        "security models not adversarially tested",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EVA-Q1",
                            text="Are ML-based security controls tested against adversarial bypass attempts?",
                            guidance="Check for adversarial testing of security models, bypass simulations, and robustness benchmarks.",
                            weight=1.5,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="AML.EVA",
                    maturity_criteria={
                        "L1": "No bypass testing for ML security controls.",
                        "L2": "Basic adversarial testing.",
                        "L3": "Regular bypass testing with standard attack suites.",
                        "L4": "Continuous adversarial testing with adaptive defenses.",
                        "L5": "Automated red-teaming with real-time defense updates.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.EVA-C2",
                    title="Adversarial Example Detection",
                    description=(
                        "Detect adversarial examples — inputs specifically crafted "
                        "to cause misclassification — before they reach the model "
                        "or as they are processed."
                    ),
                    keywords=[
                        "adversarial example detection", "adversarial input detection",
                        "adversarial sample", "crafted input",
                        "adversarial detector", "input anomaly",
                        "adversarial filter", "perturbation detection",
                    ],
                    regex_patterns=[
                        r"(?i)adversarial[_\s-]?example[_\s-]?detect",
                        r"(?i)adversarial[_\s-]?input[_\s-]?detect",
                        r"(?i)adversarial[_\s-]?detector",
                        r"(?i)perturbation[_\s-]?detect",
                    ],
                    absence_indicators=[
                        "no adversarial example detection",
                        "no adversarial input filtering",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EVA-Q2",
                            text="Are adversarial example detection mechanisms deployed in the inference pipeline?",
                            guidance="Look for statistical detectors, auxiliary classifiers, and input preprocessing.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AML.EVA-Q3",
                            text="Are detected adversarial inputs logged and analyzed for threat intelligence?",
                            guidance="Verify logging, analysis pipelines, and threat intelligence feeds from detections.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="AML.EVA",
                    maturity_criteria={
                        "L1": "No adversarial example detection.",
                        "L2": "Basic input validation.",
                        "L3": "Statistical adversarial detectors in pipeline.",
                        "L4": "Multi-method detection with threat intelligence.",
                        "L5": "Adaptive detection with continuous model updates.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.EVA-C3",
                    title="Feature Manipulation Defense",
                    description=(
                        "Defend against feature-space attacks where adversaries "
                        "manipulate input features to evade model detection while "
                        "preserving malicious functionality."
                    ),
                    keywords=[
                        "feature manipulation", "feature space attack",
                        "feature engineering attack", "feature poisoning",
                        "feature importance", "feature robustness",
                        "feature validation", "feature integrity",
                    ],
                    regex_patterns=[
                        r"(?i)feature[_\s-]?manipulat",
                        r"(?i)feature[_\s-]?space[_\s-]?attack",
                        r"(?i)feature[_\s-]?robust",
                        r"(?i)feature[_\s-]?integrit",
                    ],
                    absence_indicators=[
                        "no feature manipulation defenses",
                        "features not validated for integrity",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EVA-Q4",
                            text="Are defenses against feature-space manipulation attacks implemented?",
                            guidance="Check for feature validation, robust feature engineering, and feature importance monitoring.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Data Pipeline Layer",
                    vulnerability_class="AML.EVA",
                    maturity_criteria={
                        "L1": "No feature manipulation defenses.",
                        "L2": "Basic feature validation.",
                        "L3": "Robust feature engineering with integrity checks.",
                        "L4": "Feature importance monitoring with drift detection.",
                        "L5": "Automated feature robustness testing and optimization.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.EVA-C4",
                    title="Confidence Manipulation Detection",
                    description=(
                        "Detect attempts to manipulate model confidence scores "
                        "to fall below or above detection thresholds, enabling "
                        "evasion of threshold-based decisions."
                    ),
                    keywords=[
                        "confidence manipulation", "threshold evasion",
                        "score manipulation", "confidence attack",
                        "threshold bypass", "calibration attack",
                        "decision boundary manipulation",
                    ],
                    regex_patterns=[
                        r"(?i)confidence[_\s-]?manipulat",
                        r"(?i)threshold[_\s-]?evasion",
                        r"(?i)score[_\s-]?manipulat",
                        r"(?i)decision[_\s-]?boundary[_\s-]?manipulat",
                    ],
                    absence_indicators=[
                        "no confidence manipulation detection",
                        "static thresholds without monitoring",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EVA-Q5",
                            text="Are confidence score manipulation attempts detected?",
                            guidance="Look for confidence distribution monitoring, threshold analysis, and anomaly detection.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AML.EVA-Q6",
                            text="Are model decision thresholds dynamically adjusted to counter evasion?",
                            guidance="Verify adaptive thresholds, calibration monitoring, and threshold optimization.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="AML.EVA",
                    maturity_criteria={
                        "L1": "No confidence manipulation detection.",
                        "L2": "Static thresholds with basic monitoring.",
                        "L3": "Confidence distribution monitoring with alerts.",
                        "L4": "Adaptive thresholds with manipulation detection.",
                        "L5": "Continuous calibration with adversarial threshold testing.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AML.EXF — Exfiltration
    # ==================================================================

    @staticmethod
    def _aml_exf_exfiltration() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AML.EXF",
            title="Exfiltration",
            description=(
                "Adversaries exfiltrate valuable AI assets including trained model "
                "weights, training data, and intellectual property through API-based "
                "model extraction, membership inference, and data reconstruction attacks."
            ),
            goal=(
                "Prevent exfiltration of AI intellectual property, model parameters, "
                "and training data through technical controls and monitoring."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "log", "policy"],
            controls=[
                ControlDefinition(
                    control_id="AML.EXF-C1",
                    title="Model Extraction Prevention",
                    description=(
                        "Prevent model extraction (model stealing) attacks where "
                        "adversaries reconstruct a functionally equivalent model "
                        "through systematic API queries."
                    ),
                    keywords=[
                        "model extraction", "model stealing", "model theft",
                        "model cloning", "model replication",
                        "query-based extraction", "knowledge distillation attack",
                        "functionally equivalent model",
                    ],
                    regex_patterns=[
                        r"(?i)model[_\s-]?extract",
                        r"(?i)model[_\s-]?steal",
                        r"(?i)model[_\s-]?theft",
                        r"(?i)model[_\s-]?clon",
                    ],
                    absence_indicators=[
                        "no model extraction prevention",
                        "unlimited API queries without monitoring",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EXF-Q1",
                            text="Are model extraction prevention controls deployed (rate limiting, query monitoring)?",
                            guidance=(
                                "Check for query pattern analysis, rate limiting, "
                                "output perturbation, and extraction detection."
                            ),
                            weight=1.5,
                        ),
                        Question(
                            question_id="AML.EXF-Q2",
                            text="Are systematic query patterns monitored for potential model extraction attempts?",
                            guidance="Verify query pattern analysis, sequential query detection, and extraction alerts.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="AML.EXF",
                    maturity_criteria={
                        "L1": "No model extraction prevention.",
                        "L2": "Basic API rate limiting.",
                        "L3": "Query pattern monitoring with extraction detection.",
                        "L4": "Output perturbation and watermarking.",
                        "L5": "ML-based extraction detection with adaptive response.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.EXF-C2",
                    title="Training Data Extraction Defense",
                    description=(
                        "Defend against attacks that extract training data from "
                        "models through membership inference, data reconstruction, "
                        "or memorization exploitation."
                    ),
                    keywords=[
                        "training data extraction", "membership inference",
                        "data reconstruction", "memorization exploitation",
                        "data extraction attack", "training data recovery",
                        "model inversion", "attribute inference",
                    ],
                    regex_patterns=[
                        r"(?i)training[_\s-]?data[_\s-]?extract",
                        r"(?i)membership[_\s-]?inference",
                        r"(?i)data[_\s-]?reconstruct",
                        r"(?i)model[_\s-]?inversion",
                    ],
                    absence_indicators=[
                        "no training data extraction defense",
                        "no membership inference protection",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EXF-Q3",
                            text="Are defenses against training data extraction (membership inference, model inversion) deployed?",
                            guidance=(
                                "Look for differential privacy, output perturbation, "
                                "and membership inference resistance testing."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="AML.EXF",
                    maturity_criteria={
                        "L1": "No training data extraction defense.",
                        "L2": "Basic output rounding/perturbation.",
                        "L3": "Differential privacy with membership inference testing.",
                        "L4": "Advanced privacy measures with continuous testing.",
                        "L5": "Formal privacy guarantees with automated verification.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.EXF-C3",
                    title="API-Based Model Theft",
                    description=(
                        "Detect and prevent API-based model theft attempts through "
                        "query monitoring, anomaly detection, and response controls."
                    ),
                    keywords=[
                        "API model theft", "API-based extraction",
                        "query-based theft", "API abuse",
                        "inference API abuse", "model API theft",
                        "API query monitoring", "response throttling",
                    ],
                    regex_patterns=[
                        r"(?i)api[_\s-]?model[_\s-]?theft",
                        r"(?i)api[_\s-]?based[_\s-]?extract",
                        r"(?i)query[_\s-]?based[_\s-]?theft",
                        r"(?i)inference[_\s-]?api[_\s-]?abuse",
                    ],
                    absence_indicators=[
                        "no API-based model theft detection",
                        "no query monitoring on inference APIs",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EXF-Q4",
                            text="Are inference API query patterns monitored for model theft indicators?",
                            guidance="Check for query volume monitoring, pattern analysis, and anomalous user detection.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AML.EXF-Q5",
                            text="Are per-user query quotas enforced to limit extraction feasibility?",
                            guidance="Verify per-user quotas, cumulative query tracking, and adaptive rate limiting.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="AML.EXF",
                    maturity_criteria={
                        "L1": "No API model theft detection.",
                        "L2": "Basic query rate limiting.",
                        "L3": "Per-user quotas with query pattern analysis.",
                        "L4": "ML-based theft detection with adaptive limits.",
                        "L5": "Comprehensive anti-extraction with watermarking and legal controls.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.EXF-C4",
                    title="Intellectual Property Protection",
                    description=(
                        "Protect AI intellectual property through watermarking, "
                        "fingerprinting, and legal/technical controls that enable "
                        "detection of stolen models."
                    ),
                    keywords=[
                        "IP protection", "model watermarking",
                        "model fingerprinting", "intellectual property",
                        "model ownership", "digital watermark",
                        "model attribution", "IP enforcement",
                    ],
                    regex_patterns=[
                        r"(?i)model[_\s-]?watermark",
                        r"(?i)ip[_\s-]?protect",
                        r"(?i)intellectual[_\s-]?property[_\s-]?protect",
                        r"(?i)model[_\s-]?ownership",
                    ],
                    absence_indicators=[
                        "no model IP protection",
                        "no model watermarking",
                    ],
                    questions=[
                        Question(
                            question_id="AML.EXF-Q6",
                            text="Are AI models watermarked or fingerprinted for intellectual property protection?",
                            guidance="Look for model watermarking techniques, fingerprinting, and ownership verification mechanisms.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="AML.EXF",
                    maturity_criteria={
                        "L1": "No IP protection mechanisms.",
                        "L2": "Basic model documentation and licensing.",
                        "L3": "Model watermarking with verification capability.",
                        "L4": "Multi-technique watermarking with detection pipeline.",
                        "L5": "Automated IP monitoring with enforcement capabilities.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AML.IMP — Impact
    # ==================================================================

    @staticmethod
    def _aml_imp_impact() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AML.IMP",
            title="Impact",
            description=(
                "Adversaries achieve their objectives by causing impact on AI systems, "
                "including model degradation, AI system sabotage, output manipulation, "
                "and denial of ML service."
            ),
            goal=(
                "Detect and prevent adversarial impacts on AI system availability, "
                "integrity, and reliability."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["config", "log", "policy"],
            controls=[
                ControlDefinition(
                    control_id="AML.IMP-C1",
                    title="Model Degradation Detection",
                    description=(
                        "Detect model performance degradation that may indicate "
                        "a successful adversarial attack, data drift, or sabotage."
                    ),
                    keywords=[
                        "model degradation", "performance degradation",
                        "accuracy degradation", "model performance monitoring",
                        "quality degradation", "model decline",
                        "performance regression", "model quality monitoring",
                    ],
                    regex_patterns=[
                        r"(?i)model[_\s-]?degrad",
                        r"(?i)performance[_\s-]?degrad",
                        r"(?i)accuracy[_\s-]?degrad",
                        r"(?i)performance[_\s-]?regression",
                    ],
                    absence_indicators=[
                        "no model degradation monitoring",
                        "no performance regression detection",
                    ],
                    questions=[
                        Question(
                            question_id="AML.IMP-Q1",
                            text="Is model performance continuously monitored for degradation?",
                            guidance="Check for performance baselines, degradation alerts, and automated regression detection.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AML.IMP-Q2",
                            text="Are performance degradation alerts integrated into the incident response process?",
                            guidance="Verify alerting rules, escalation procedures, and incident response for model degradation.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="AML.IMP",
                    maturity_criteria={
                        "L1": "No degradation monitoring.",
                        "L2": "Periodic manual performance checks.",
                        "L3": "Automated performance monitoring with alerts.",
                        "L4": "Root cause analysis with automated triage.",
                        "L5": "Predictive degradation detection with auto-remediation.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.IMP-C2",
                    title="AI System Sabotage Prevention",
                    description=(
                        "Prevent adversarial sabotage of AI systems including model "
                        "corruption, infrastructure damage, and deliberate service "
                        "degradation."
                    ),
                    keywords=[
                        "AI sabotage", "model sabotage", "system sabotage",
                        "model corruption", "deliberate degradation",
                        "AI system damage", "sabotage prevention",
                        "model destruction", "infrastructure sabotage",
                    ],
                    regex_patterns=[
                        r"(?i)ai[_\s-]?sabotage",
                        r"(?i)model[_\s-]?sabotage",
                        r"(?i)model[_\s-]?corrupt",
                        r"(?i)sabotage[_\s-]?prevent",
                    ],
                    absence_indicators=[
                        "no AI sabotage prevention",
                        "no model corruption controls",
                    ],
                    questions=[
                        Question(
                            question_id="AML.IMP-Q3",
                            text="Are AI systems protected against deliberate sabotage and corruption?",
                            guidance=(
                                "Verify access controls, integrity monitoring, and "
                                "recovery capabilities for AI infrastructure."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Infrastructure Layer",
                    vulnerability_class="AML.IMP",
                    maturity_criteria={
                        "L1": "No sabotage prevention controls.",
                        "L2": "Basic access controls on AI infrastructure.",
                        "L3": "Integrity monitoring with tamper detection.",
                        "L4": "Multi-layer sabotage prevention with rapid recovery.",
                        "L5": "Resilient architecture with self-healing capabilities.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.IMP-C3",
                    title="Output Manipulation Detection",
                    description=(
                        "Detect adversarial manipulation of AI system outputs that "
                        "could lead to incorrect decisions, misinformation, or harm."
                    ),
                    keywords=[
                        "output manipulation", "result manipulation",
                        "output tampering", "response manipulation",
                        "prediction manipulation", "output integrity",
                        "result integrity", "output anomaly",
                    ],
                    regex_patterns=[
                        r"(?i)output[_\s-]?manipulat",
                        r"(?i)result[_\s-]?manipulat",
                        r"(?i)output[_\s-]?tamper",
                        r"(?i)prediction[_\s-]?manipulat",
                    ],
                    absence_indicators=[
                        "no output manipulation detection",
                        "AI outputs not monitored for integrity",
                    ],
                    questions=[
                        Question(
                            question_id="AML.IMP-Q4",
                            text="Are AI system outputs monitored for signs of adversarial manipulation?",
                            guidance="Look for output distribution monitoring, anomaly detection, and integrity checks.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AML.IMP-Q5",
                            text="Are critical AI decisions validated through secondary channels or methods?",
                            guidance="Verify cross-validation, human review of high-impact decisions, and fallback mechanisms.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="AML.IMP",
                    maturity_criteria={
                        "L1": "No output manipulation detection.",
                        "L2": "Basic output logging.",
                        "L3": "Output distribution monitoring with anomaly alerts.",
                        "L4": "Multi-method output validation with cross-checks.",
                        "L5": "Real-time output integrity verification with automated response.",
                    },
                ),
                ControlDefinition(
                    control_id="AML.IMP-C4",
                    title="Denial of ML Service",
                    description=(
                        "Detect and prevent denial-of-service attacks specifically "
                        "targeting ML inference systems, including adversarial inputs "
                        "that cause excessive computation or model crashes."
                    ),
                    keywords=[
                        "denial of ML service", "ML DoS", "inference DoS",
                        "model crash", "computational DoS",
                        "adversarial DoS", "sponge example",
                        "slowdown attack", "ML availability",
                    ],
                    regex_patterns=[
                        r"(?i)denial[_\s-]?of[_\s-]?ml[_\s-]?service",
                        r"(?i)ml[_\s-]?dos",
                        r"(?i)inference[_\s-]?dos",
                        r"(?i)sponge[_\s-]?example",
                        r"(?i)model[_\s-]?crash",
                    ],
                    absence_indicators=[
                        "no ML DoS prevention",
                        "no inference availability controls",
                    ],
                    questions=[
                        Question(
                            question_id="AML.IMP-Q6",
                            text="Are ML inference systems protected against denial-of-service attacks?",
                            guidance=(
                                "Check for input size limits, computation timeouts, "
                                "sponge example detection, and auto-scaling."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Infrastructure Layer",
                    vulnerability_class="AML.IMP",
                    maturity_criteria={
                        "L1": "No ML DoS prevention.",
                        "L2": "Basic rate limiting and timeouts.",
                        "L3": "Input validation with computation limits.",
                        "L4": "Adversarial DoS detection with auto-scaling.",
                        "L5": "Resilient inference with multi-region failover and sponge detection.",
                    },
                ),
            ],
        )
