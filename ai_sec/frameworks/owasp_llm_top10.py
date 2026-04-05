"""
OWASP Top 10 for LLM Applications (2025) — Framework Plugin.

Covers the ten most critical vulnerabilities in LLM-based applications:
LLM01 Prompt Injection through LLM10 Unbounded Consumption.

Reference: https://owasp.org/www-project-top-10-for-large-language-model-applications/
"""

from typing import List

from ..models import FrameworkId, RiskLevel
from .base import FrameworkPlugin, RequirementDefinition, ControlDefinition, Question


class OWASPLLMTop10Framework(FrameworkPlugin):

    @property
    def framework_id(self) -> FrameworkId:
        return FrameworkId.OWASP_LLM

    @property
    def framework_name(self) -> str:
        return "OWASP Top 10 for LLM Applications"

    @property
    def framework_version(self) -> str:
        return "2025"

    # ------------------------------------------------------------------
    # Requirements
    # ------------------------------------------------------------------

    def get_requirements(self) -> List[RequirementDefinition]:
        return [
            self._llm01_prompt_injection(),
            self._llm02_sensitive_information_disclosure(),
            self._llm03_supply_chain_vulnerabilities(),
            self._llm04_data_and_model_poisoning(),
            self._llm05_improper_output_handling(),
            self._llm06_excessive_agency(),
            self._llm07_system_prompt_leakage(),
            self._llm08_vector_and_embedding_weaknesses(),
            self._llm09_misinformation(),
            self._llm10_unbounded_consumption(),
        ]

    # ==================================================================
    # LLM01 — Prompt Injection
    # ==================================================================

    @staticmethod
    def _llm01_prompt_injection() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="LLM01",
            title="Prompt Injection",
            description=(
                "Prompt injection occurs when an attacker manipulates a large language "
                "model through crafted inputs, causing the LLM to unknowingly execute "
                "the attacker's intentions. This can be done directly by 'jailbreaking' "
                "the system prompt or indirectly through manipulated external inputs."
            ),
            goal=(
                "Prevent both direct and indirect prompt injection attacks, protect "
                "system prompts, and detect injection attempts in real time."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "log"],
            controls=[
                ControlDefinition(
                    control_id="LLM01-C1",
                    title="Direct Prompt Injection Defense",
                    description=(
                        "Implement controls to prevent direct prompt injection attacks "
                        "where users attempt to override or manipulate system prompts "
                        "through crafted user messages."
                    ),
                    keywords=[
                        "prompt injection", "direct injection", "jailbreak",
                        "system prompt override", "prompt manipulation",
                        "instruction override", "input sanitization",
                        "prompt firewall", "guardrails", "input validation",
                    ],
                    regex_patterns=[
                        r"(?i)prompt[_\s-]?injection",
                        r"(?i)jailbreak[_\s-]?detect",
                        r"(?i)input[_\s-]?sanitiz",
                        r"(?i)guardrail",
                        r"(?i)prompt[_\s-]?firewall",
                    ],
                    absence_indicators=[
                        "no prompt injection defense",
                        "no input validation for prompts",
                        "no jailbreak detection",
                    ],
                    questions=[
                        Question(
                            question_id="LLM01-Q1",
                            text=(
                                "Are direct prompt injection defenses implemented to "
                                "prevent users from overriding system instructions?"
                            ),
                            guidance=(
                                "Look for input validation, prompt firewalls, instruction "
                                "hierarchy enforcement, and jailbreak detection mechanisms."
                            ),
                            weight=1.5,
                        ),
                        Question(
                            question_id="LLM01-Q2",
                            text=(
                                "Is there a process to regularly test and update prompt "
                                "injection defenses against new attack techniques?"
                            ),
                            guidance=(
                                "Red-teaming, adversarial testing schedules, and "
                                "vulnerability response processes should be documented."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM01",
                    maturity_criteria={
                        "L1": "No prompt injection controls in place.",
                        "L2": "Basic input filtering applied to user prompts.",
                        "L3": "Dedicated prompt firewall with jailbreak detection rules.",
                        "L4": "Adaptive ML-based prompt injection classifier deployed.",
                        "L5": "Continuous red-team testing with auto-updating rules.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM01-C2",
                    title="Indirect Prompt Injection Defense",
                    description=(
                        "Protect against indirect prompt injection where malicious "
                        "instructions are embedded in external data sources consumed "
                        "by the LLM, such as web pages, documents, or tool outputs."
                    ),
                    keywords=[
                        "indirect injection", "external data injection",
                        "data source poisoning", "retrieved content injection",
                        "RAG injection", "tool output injection",
                        "context injection", "embedded instructions",
                    ],
                    regex_patterns=[
                        r"(?i)indirect[_\s-]?injection",
                        r"(?i)external[_\s-]?data[_\s-]?valid",
                        r"(?i)rag[_\s-]?injection",
                        r"(?i)context[_\s-]?injection",
                    ],
                    absence_indicators=[
                        "no indirect injection controls",
                        "no external data validation",
                        "no RAG input sanitization",
                    ],
                    questions=[
                        Question(
                            question_id="LLM01-Q3",
                            text=(
                                "Are external data sources sanitized before being "
                                "included in LLM context windows?"
                            ),
                            guidance=(
                                "Verify that retrieved documents, API responses, and "
                                "tool outputs are scanned for embedded instructions."
                            ),
                            weight=1.5,
                        ),
                        Question(
                            question_id="LLM01-Q4",
                            text=(
                                "Is there separation between trusted instructions and "
                                "untrusted external content in the prompt structure?"
                            ),
                            guidance=(
                                "Check for instruction hierarchy, delimiter-based "
                                "separation, and privilege levels in prompt assembly."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="Data Integration Layer",
                    vulnerability_class="LLM01",
                    maturity_criteria={
                        "L1": "No controls for external data injection.",
                        "L2": "Basic content scanning of external inputs.",
                        "L3": "Structured prompt assembly with trust boundaries.",
                        "L4": "ML-based detection of embedded instructions.",
                        "L5": "Automated adversarial testing of all data pipelines.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM01-C3",
                    title="System Prompt Protection",
                    description=(
                        "Protect system prompt integrity by preventing unauthorized "
                        "modification, extraction, or override of system-level instructions."
                    ),
                    keywords=[
                        "system prompt", "prompt protection", "instruction hierarchy",
                        "prompt integrity", "system message", "meta-prompt",
                        "prompt hardening", "system instruction lock",
                    ],
                    regex_patterns=[
                        r"(?i)system[_\s-]?prompt[_\s-]?protect",
                        r"(?i)instruction[_\s-]?hierarch",
                        r"(?i)prompt[_\s-]?harden",
                        r"(?i)meta[_\s-]?prompt",
                    ],
                    absence_indicators=[
                        "no system prompt protection",
                        "system prompt stored in plaintext",
                    ],
                    questions=[
                        Question(
                            question_id="LLM01-Q5",
                            text=(
                                "Are system prompts stored securely and protected "
                                "against unauthorized modification?"
                            ),
                            guidance=(
                                "System prompts should be version-controlled, access-"
                                "restricted, and integrity-checked."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM01",
                    maturity_criteria={
                        "L1": "System prompts hardcoded without protections.",
                        "L2": "System prompts stored separately with basic access control.",
                        "L3": "Version-controlled prompts with integrity checks.",
                        "L4": "Runtime integrity monitoring of system prompts.",
                        "L5": "Cryptographic signing and automated rotation.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM01-C4",
                    title="Prompt Injection Detection and Monitoring",
                    description=(
                        "Implement real-time detection and monitoring capabilities "
                        "to identify prompt injection attempts and alert security teams."
                    ),
                    keywords=[
                        "injection detection", "prompt monitoring",
                        "anomaly detection", "injection classifier",
                        "security monitoring", "alert", "SIEM",
                        "prompt logging", "attack detection",
                    ],
                    regex_patterns=[
                        r"(?i)injection[_\s-]?detect",
                        r"(?i)prompt[_\s-]?monitor",
                        r"(?i)anomaly[_\s-]?detect",
                        r"(?i)injection[_\s-]?classif",
                    ],
                    absence_indicators=[
                        "no injection monitoring",
                        "no prompt logging",
                        "no anomaly detection for prompts",
                    ],
                    questions=[
                        Question(
                            question_id="LLM01-Q6",
                            text=(
                                "Is there real-time monitoring to detect prompt "
                                "injection attempts?"
                            ),
                            guidance=(
                                "Look for injection classifiers, anomaly detection "
                                "models, logging, and SIEM integration."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM01-Q7",
                            text=(
                                "Are injection detection alerts integrated into the "
                                "security incident response workflow?"
                            ),
                            guidance=(
                                "Verify alerts route to SOC or security team with "
                                "defined escalation and response procedures."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="LLM01",
                    maturity_criteria={
                        "L1": "No monitoring of prompt injection attempts.",
                        "L2": "Basic logging of user prompts.",
                        "L3": "Rule-based injection detection with alerts.",
                        "L4": "ML-based classifier with SIEM integration.",
                        "L5": "Adaptive detection with automated response.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM01-C5",
                    title="Delimiter and Encoding Controls",
                    description=(
                        "Implement proper delimiter handling and encoding controls "
                        "to prevent prompt injection through special characters, "
                        "unicode manipulation, or encoding tricks."
                    ),
                    keywords=[
                        "delimiter", "encoding", "unicode", "special characters",
                        "escape sequences", "token boundary",
                        "encoding normalization", "character filtering",
                    ],
                    regex_patterns=[
                        r"(?i)delimiter[_\s-]?control",
                        r"(?i)encoding[_\s-]?normali",
                        r"(?i)unicode[_\s-]?filter",
                        r"(?i)token[_\s-]?boundar",
                    ],
                    absence_indicators=[
                        "no delimiter controls",
                        "no encoding validation",
                        "no unicode normalization",
                    ],
                    questions=[
                        Question(
                            question_id="LLM01-Q8",
                            text=(
                                "Are delimiter and encoding controls in place to "
                                "prevent injection through special characters or "
                                "unicode manipulation?"
                            ),
                            guidance=(
                                "Verify input normalization, delimiter escaping, "
                                "and token boundary enforcement."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM01",
                    maturity_criteria={
                        "L1": "No delimiter or encoding controls.",
                        "L2": "Basic special character filtering.",
                        "L3": "Unicode normalization and delimiter escaping.",
                        "L4": "Comprehensive encoding validation pipeline.",
                        "L5": "Automated fuzzing of encoding edge cases.",
                    },
                ),
            ],
        )

    # ==================================================================
    # LLM02 — Sensitive Information Disclosure
    # ==================================================================

    @staticmethod
    def _llm02_sensitive_information_disclosure() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="LLM02",
            title="Sensitive Information Disclosure",
            description=(
                "Sensitive information disclosure occurs when an LLM inadvertently "
                "reveals confidential data such as PII, proprietary information, "
                "credentials, or confidential business data through its responses."
            ),
            goal=(
                "Prevent leakage of sensitive information through LLM outputs, "
                "including PII, training data memorization, and unauthorized data access."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "log"],
            controls=[
                ControlDefinition(
                    control_id="LLM02-C1",
                    title="PII Filtering in Outputs",
                    description=(
                        "Implement output filters to detect and redact personally "
                        "identifiable information before responses reach end users."
                    ),
                    keywords=[
                        "PII filtering", "PII redaction", "data masking",
                        "output sanitization", "personal data", "GDPR",
                        "data loss prevention", "DLP", "sensitive data",
                        "redaction", "anonymization",
                    ],
                    regex_patterns=[
                        r"(?i)pii[_\s-]?filter",
                        r"(?i)pii[_\s-]?redact",
                        r"(?i)data[_\s-]?mask",
                        r"(?i)output[_\s-]?sanitiz",
                        r"(?i)dlp",
                    ],
                    absence_indicators=[
                        "no PII filtering",
                        "no output sanitization",
                        "no data loss prevention",
                    ],
                    questions=[
                        Question(
                            question_id="LLM02-Q1",
                            text="Are PII detection and redaction filters applied to all LLM outputs?",
                            guidance=(
                                "Look for NER-based PII detectors, regex-based filters, "
                                "and DLP integration in the output pipeline."
                            ),
                            weight=1.5,
                        ),
                        Question(
                            question_id="LLM02-Q2",
                            text="Are there different redaction policies based on user role and data classification?",
                            guidance="Verify role-based output filtering and data classification tagging.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM02",
                    maturity_criteria={
                        "L1": "No PII filtering on LLM outputs.",
                        "L2": "Regex-based PII detection on outputs.",
                        "L3": "NER-based PII detector with redaction rules.",
                        "L4": "Context-aware DLP with role-based policies.",
                        "L5": "Adaptive PII detection with continuous model updates.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM02-C2",
                    title="Training Data Scrubbing",
                    description=(
                        "Ensure training and fine-tuning data is scrubbed of sensitive "
                        "information to prevent memorization and regurgitation."
                    ),
                    keywords=[
                        "training data scrubbing", "data sanitization",
                        "memorization prevention", "deduplication",
                        "data cleaning", "training data privacy",
                        "differential privacy", "data anonymization",
                    ],
                    regex_patterns=[
                        r"(?i)training[_\s-]?data[_\s-]?scrub",
                        r"(?i)memorization[_\s-]?prevent",
                        r"(?i)differential[_\s-]?privacy",
                        r"(?i)data[_\s-]?anonymiz",
                    ],
                    absence_indicators=[
                        "no training data scrubbing",
                        "no memorization controls",
                    ],
                    questions=[
                        Question(
                            question_id="LLM02-Q3",
                            text="Is training and fine-tuning data scrubbed of sensitive information before use?",
                            guidance="Check for data sanitization pipelines, PII scanning of training corpora.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM02-Q4",
                            text="Are differential privacy or similar techniques applied during training?",
                            guidance="Look for DP-SGD, federated learning, or data anonymization in training pipelines.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Pipeline Layer",
                    vulnerability_class="LLM02",
                    maturity_criteria={
                        "L1": "No training data scrubbing process.",
                        "L2": "Manual review of training data samples.",
                        "L3": "Automated PII scanning of training corpora.",
                        "L4": "Differential privacy applied to fine-tuning.",
                        "L5": "Continuous monitoring with canary data and extraction tests.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM02-C3",
                    title="Retrieval Access Controls (RAG Authorization)",
                    description=(
                        "Implement access controls on retrieval-augmented generation "
                        "pipelines to ensure users only access documents they are "
                        "authorized to view."
                    ),
                    keywords=[
                        "RAG authorization", "retrieval access control",
                        "document access", "vector store ACL",
                        "retrieval filtering", "document-level permissions",
                        "context authorization", "RAG security",
                    ],
                    regex_patterns=[
                        r"(?i)rag[_\s-]?authoriz",
                        r"(?i)retrieval[_\s-]?access[_\s-]?control",
                        r"(?i)vector[_\s-]?store[_\s-]?acl",
                        r"(?i)document[_\s-]?permission",
                    ],
                    absence_indicators=[
                        "no RAG access controls",
                        "no retrieval authorization",
                        "no document-level permissions in RAG",
                    ],
                    questions=[
                        Question(
                            question_id="LLM02-Q5",
                            text="Are retrieval-augmented generation (RAG) pipelines enforcing user-level access controls?",
                            guidance=(
                                "Verify that vector store queries are filtered by user "
                                "permissions and document classification."
                            ),
                            weight=1.5,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Integration Layer",
                    vulnerability_class="LLM02",
                    maturity_criteria={
                        "L1": "No access controls on RAG retrieval.",
                        "L2": "Basic document filtering by department.",
                        "L3": "User-level ACLs enforced at vector store query time.",
                        "L4": "Dynamic permission evaluation with audit logging.",
                        "L5": "Automated compliance testing of RAG authorization.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM02-C4",
                    title="Output Monitoring for Data Leakage",
                    description=(
                        "Monitor LLM outputs for patterns indicating data leakage, "
                        "including memorized training data, credential exposure, and "
                        "confidential business information."
                    ),
                    keywords=[
                        "output monitoring", "data leakage detection",
                        "credential exposure", "secret scanning",
                        "output audit", "leakage alert",
                        "exfiltration detection", "output logging",
                    ],
                    regex_patterns=[
                        r"(?i)data[_\s-]?leakage[_\s-]?detect",
                        r"(?i)output[_\s-]?monitor",
                        r"(?i)secret[_\s-]?scan",
                        r"(?i)credential[_\s-]?expos",
                    ],
                    absence_indicators=[
                        "no output monitoring for leakage",
                        "no data leakage detection",
                    ],
                    questions=[
                        Question(
                            question_id="LLM02-Q6",
                            text="Is output monitoring in place to detect data leakage patterns?",
                            guidance="Check for output logging, pattern matching for credentials, and DLP alerts.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM02-Q7",
                            text="Are there automated alerts when potential data leakage is detected in outputs?",
                            guidance="Look for alerting rules, SIEM integration, and incident response triggers.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="LLM02",
                    maturity_criteria={
                        "L1": "No output monitoring for data leakage.",
                        "L2": "Basic output logging without analysis.",
                        "L3": "Pattern-based leakage detection with alerts.",
                        "L4": "ML-based anomaly detection on output streams.",
                        "L5": "Real-time DLP with automated response and blocking.",
                    },
                ),
            ],
        )

    # ==================================================================
    # LLM03 — Supply Chain Vulnerabilities
    # ==================================================================

    @staticmethod
    def _llm03_supply_chain_vulnerabilities() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="LLM03",
            title="Supply Chain Vulnerabilities",
            description=(
                "Supply chain vulnerabilities in LLM applications arise from untrusted "
                "models, poisoned training data, compromised dependencies, and insecure "
                "third-party integrations."
            ),
            goal=(
                "Ensure the integrity and security of all components in the LLM supply "
                "chain, including models, datasets, plugins, and third-party services."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "model"],
            controls=[
                ControlDefinition(
                    control_id="LLM03-C1",
                    title="Model Provenance Verification",
                    description=(
                        "Verify the provenance and integrity of all AI models used, "
                        "including pre-trained models, fine-tuned variants, and "
                        "third-party model downloads."
                    ),
                    keywords=[
                        "model provenance", "model integrity", "model signing",
                        "model hash", "model registry", "model verification",
                        "AI BOM", "model card", "supply chain",
                    ],
                    regex_patterns=[
                        r"(?i)model[_\s-]?provenance",
                        r"(?i)model[_\s-]?integrit",
                        r"(?i)model[_\s-]?sign",
                        r"(?i)ai[_\s-]?bom",
                        r"(?i)model[_\s-]?card",
                    ],
                    absence_indicators=[
                        "no model provenance tracking",
                        "no model integrity verification",
                    ],
                    questions=[
                        Question(
                            question_id="LLM03-Q1",
                            text="Is model provenance tracked and verified before deployment?",
                            guidance="Check for model registries, hash verification, and AI BOM documentation.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM03-Q2",
                            text="Are model cards or equivalent documentation maintained for all models?",
                            guidance="Verify model documentation includes source, training data, known limitations.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="LLM03",
                    maturity_criteria={
                        "L1": "No model provenance tracking.",
                        "L2": "Manual tracking of model sources.",
                        "L3": "Model registry with hash verification.",
                        "L4": "Cryptographic signing and automated verification.",
                        "L5": "Full AI BOM with continuous supply chain monitoring.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM03-C2",
                    title="Dependency Scanning",
                    description=(
                        "Scan all dependencies in the LLM application stack for "
                        "known vulnerabilities, including ML libraries, inference "
                        "engines, and supporting frameworks."
                    ),
                    keywords=[
                        "dependency scanning", "vulnerability scanning",
                        "SCA", "software composition analysis",
                        "CVE", "package vulnerability", "pip audit",
                        "safety check", "snyk", "dependabot",
                    ],
                    regex_patterns=[
                        r"(?i)dependency[_\s-]?scan",
                        r"(?i)vulnerability[_\s-]?scan",
                        r"(?i)pip[_\s-]?audit",
                        r"(?i)safety[_\s-]?check",
                        r"(?i)snyk|dependabot",
                    ],
                    absence_indicators=[
                        "no dependency scanning",
                        "no vulnerability scanning",
                    ],
                    questions=[
                        Question(
                            question_id="LLM03-Q3",
                            text="Are dependencies regularly scanned for known vulnerabilities?",
                            guidance="Look for SCA tools, CI/CD integration, and vulnerability remediation SLAs.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Infrastructure Layer",
                    vulnerability_class="LLM03",
                    maturity_criteria={
                        "L1": "No dependency scanning.",
                        "L2": "Ad-hoc manual scanning.",
                        "L3": "Automated SCA in CI/CD pipeline.",
                        "L4": "Continuous scanning with auto-remediation.",
                        "L5": "Real-time CVE monitoring with zero-day response process.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM03-C3",
                    title="Third-Party API Security",
                    description=(
                        "Secure all third-party API integrations used by the LLM "
                        "application, including model APIs, plugin services, and "
                        "external data providers."
                    ),
                    keywords=[
                        "third-party API", "API security", "API key management",
                        "vendor security", "external service", "plugin security",
                        "API authentication", "API rate limiting",
                    ],
                    regex_patterns=[
                        r"(?i)third[_\s-]?party[_\s-]?api",
                        r"(?i)api[_\s-]?key[_\s-]?manage",
                        r"(?i)vendor[_\s-]?securit",
                        r"(?i)plugin[_\s-]?securit",
                    ],
                    absence_indicators=[
                        "no third-party API security review",
                        "API keys hardcoded",
                    ],
                    questions=[
                        Question(
                            question_id="LLM03-Q4",
                            text="Are third-party API integrations secured with proper authentication and key management?",
                            guidance="Verify API key rotation, secret management, and vendor security reviews.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM03-Q5",
                            text="Is there a vendor risk assessment process for third-party AI services?",
                            guidance="Check for vendor security questionnaires, SLA reviews, and risk assessments.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="LLM03",
                    maturity_criteria={
                        "L1": "No third-party API security controls.",
                        "L2": "Basic API key management.",
                        "L3": "Vendor risk assessment and API security reviews.",
                        "L4": "Automated API security testing and monitoring.",
                        "L5": "Continuous vendor risk monitoring with contract enforcement.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM03-C4",
                    title="Model Integrity Validation",
                    description=(
                        "Validate the integrity of models at rest and in transit, "
                        "detecting tampering, corruption, or unauthorized modification."
                    ),
                    keywords=[
                        "model integrity", "model validation", "checksum",
                        "model tampering", "model corruption", "hash verification",
                        "model signing", "binary analysis", "pickle safety",
                    ],
                    regex_patterns=[
                        r"(?i)model[_\s-]?valid",
                        r"(?i)model[_\s-]?tamper",
                        r"(?i)checksum",
                        r"(?i)pickle[_\s-]?safe",
                    ],
                    absence_indicators=[
                        "no model integrity checks",
                        "no model checksum verification",
                    ],
                    questions=[
                        Question(
                            question_id="LLM03-Q6",
                            text="Are model files validated for integrity before loading into production?",
                            guidance="Check for checksum verification, safe deserialization, and tamper detection.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Model Management Layer",
                    vulnerability_class="LLM03",
                    maturity_criteria={
                        "L1": "No model integrity validation.",
                        "L2": "Manual checksum verification.",
                        "L3": "Automated hash checks in deployment pipeline.",
                        "L4": "Cryptographic signing with tamper detection.",
                        "L5": "Runtime integrity monitoring with rollback capability.",
                    },
                ),
            ],
        )

    # ==================================================================
    # LLM04 — Data and Model Poisoning
    # ==================================================================

    @staticmethod
    def _llm04_data_and_model_poisoning() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="LLM04",
            title="Data and Model Poisoning",
            description=(
                "Data and model poisoning attacks manipulate training data or model "
                "parameters to introduce backdoors, biases, or degraded performance "
                "into the LLM."
            ),
            goal=(
                "Protect training pipelines and model parameters from poisoning "
                "attacks that could compromise model behavior or introduce backdoors."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "config", "data", "log"],
            controls=[
                ControlDefinition(
                    control_id="LLM04-C1",
                    title="Training Data Validation",
                    description=(
                        "Validate training data quality, authenticity, and safety "
                        "before use in model training or fine-tuning."
                    ),
                    keywords=[
                        "training data validation", "data quality",
                        "data poisoning", "data integrity", "data provenance",
                        "dataset validation", "data cleaning",
                    ],
                    regex_patterns=[
                        r"(?i)training[_\s-]?data[_\s-]?valid",
                        r"(?i)data[_\s-]?poison",
                        r"(?i)data[_\s-]?provenance",
                        r"(?i)dataset[_\s-]?valid",
                    ],
                    absence_indicators=[
                        "no training data validation",
                        "no data quality checks",
                    ],
                    questions=[
                        Question(
                            question_id="LLM04-Q1",
                            text="Is training data validated for quality and integrity before use?",
                            guidance="Check for data validation pipelines, outlier detection, and provenance tracking.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM04-Q2",
                            text="Are there controls to detect poisoned or adversarial training samples?",
                            guidance="Look for statistical anomaly detection, data auditing, and adversarial sample scanning.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Pipeline Layer",
                    vulnerability_class="LLM04",
                    maturity_criteria={
                        "L1": "No training data validation.",
                        "L2": "Basic data quality checks.",
                        "L3": "Automated validation pipeline with anomaly detection.",
                        "L4": "Statistical poisoning detection and data auditing.",
                        "L5": "Continuous data quality monitoring with automated quarantine.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM04-C2",
                    title="Fine-Tuning Data Controls",
                    description=(
                        "Implement controls specific to fine-tuning data to prevent "
                        "poisoning through user-submitted or curated datasets."
                    ),
                    keywords=[
                        "fine-tuning", "fine-tune data", "RLHF",
                        "instruction tuning", "alignment data",
                        "fine-tuning security", "data curation",
                    ],
                    regex_patterns=[
                        r"(?i)fine[_\s-]?tun",
                        r"(?i)rlhf",
                        r"(?i)instruction[_\s-]?tun",
                        r"(?i)alignment[_\s-]?data",
                    ],
                    absence_indicators=[
                        "no fine-tuning data controls",
                        "no RLHF data validation",
                    ],
                    questions=[
                        Question(
                            question_id="LLM04-Q3",
                            text="Are fine-tuning datasets reviewed and validated before model updates?",
                            guidance="Verify data review processes, access controls, and quality gates.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Pipeline Layer",
                    vulnerability_class="LLM04",
                    maturity_criteria={
                        "L1": "No fine-tuning data controls.",
                        "L2": "Manual review of fine-tuning data.",
                        "L3": "Automated quality gates for fine-tuning datasets.",
                        "L4": "Adversarial testing of fine-tuned models.",
                        "L5": "Continuous behavioral monitoring post fine-tuning.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM04-C3",
                    title="Model Behavior Monitoring",
                    description=(
                        "Monitor model behavior for drift, degradation, or anomalies "
                        "that could indicate a successful poisoning attack."
                    ),
                    keywords=[
                        "behavior monitoring", "model drift", "performance degradation",
                        "anomaly detection", "behavioral baseline",
                        "model monitoring", "output quality",
                    ],
                    regex_patterns=[
                        r"(?i)behavior[_\s-]?monitor",
                        r"(?i)model[_\s-]?drift",
                        r"(?i)performance[_\s-]?degrad",
                        r"(?i)behavioral[_\s-]?baseline",
                    ],
                    absence_indicators=[
                        "no model behavior monitoring",
                        "no drift detection",
                    ],
                    questions=[
                        Question(
                            question_id="LLM04-Q4",
                            text="Is model behavior monitored for drift or degradation indicating poisoning?",
                            guidance="Look for behavioral baselines, drift detection metrics, and alerting.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM04-Q5",
                            text="Are there automated rollback procedures for compromised models?",
                            guidance="Verify rollback capabilities, model versioning, and incident response for model compromise.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="LLM04",
                    maturity_criteria={
                        "L1": "No model behavior monitoring.",
                        "L2": "Manual periodic evaluation.",
                        "L3": "Automated drift detection with alerts.",
                        "L4": "Continuous behavioral monitoring with baselines.",
                        "L5": "Automated rollback on behavioral anomalies.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM04-C4",
                    title="Data Lineage Tracking",
                    description=(
                        "Maintain complete data lineage records for all training and "
                        "fine-tuning data to trace the origin and transformations "
                        "of every data point."
                    ),
                    keywords=[
                        "data lineage", "data provenance", "data tracking",
                        "data catalog", "data governance", "audit trail",
                        "data pipeline tracking", "metadata management",
                    ],
                    regex_patterns=[
                        r"(?i)data[_\s-]?lineage",
                        r"(?i)data[_\s-]?provenance",
                        r"(?i)data[_\s-]?catalog",
                        r"(?i)data[_\s-]?governance",
                    ],
                    absence_indicators=[
                        "no data lineage tracking",
                        "no data provenance records",
                    ],
                    questions=[
                        Question(
                            question_id="LLM04-Q6",
                            text="Is data lineage tracked end-to-end for all training and fine-tuning data?",
                            guidance="Check for data catalogs, provenance records, and transformation logging.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Data Pipeline Layer",
                    vulnerability_class="LLM04",
                    maturity_criteria={
                        "L1": "No data lineage tracking.",
                        "L2": "Manual documentation of data sources.",
                        "L3": "Automated data lineage in pipeline metadata.",
                        "L4": "End-to-end provenance with transformation logging.",
                        "L5": "Real-time lineage visualization and impact analysis.",
                    },
                ),
            ],
        )

    # ==================================================================
    # LLM05 — Improper Output Handling
    # ==================================================================

    @staticmethod
    def _llm05_improper_output_handling() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="LLM05",
            title="Improper Output Handling",
            description=(
                "Improper output handling occurs when LLM-generated output is passed "
                "to downstream components without adequate validation, enabling "
                "injection attacks such as XSS, SSRF, CSRF, or code injection."
            ),
            goal=(
                "Ensure all LLM outputs are properly validated, encoded, and sanitized "
                "before being consumed by downstream systems or rendered to users."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="LLM05-C1",
                    title="Output Encoding and Sanitization",
                    description=(
                        "Apply context-appropriate encoding and sanitization to all "
                        "LLM outputs before rendering or processing by downstream systems."
                    ),
                    keywords=[
                        "output encoding", "output sanitization", "XSS prevention",
                        "HTML encoding", "SQL sanitization", "output escaping",
                        "context-aware encoding", "output validation",
                    ],
                    regex_patterns=[
                        r"(?i)output[_\s-]?encod",
                        r"(?i)output[_\s-]?sanitiz",
                        r"(?i)xss[_\s-]?prevent",
                        r"(?i)output[_\s-]?escap",
                    ],
                    absence_indicators=[
                        "no output encoding",
                        "no output sanitization",
                        "raw LLM output passed to UI",
                    ],
                    questions=[
                        Question(
                            question_id="LLM05-Q1",
                            text="Are LLM outputs encoded and sanitized before rendering in web or UI contexts?",
                            guidance="Check for HTML encoding, XSS prevention, and context-aware sanitization.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="LLM05-Q2",
                            text="Is output encoding applied based on the downstream consumption context?",
                            guidance="Verify different encoding for HTML, SQL, shell, and API contexts.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM05",
                    maturity_criteria={
                        "L1": "No output encoding or sanitization.",
                        "L2": "Basic HTML encoding on outputs.",
                        "L3": "Context-aware encoding for all output channels.",
                        "L4": "Automated testing of output encoding in CI/CD.",
                        "L5": "Continuous fuzzing of output handling paths.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM05-C2",
                    title="Content Filtering",
                    description=(
                        "Filter LLM outputs for harmful, inappropriate, or policy-"
                        "violating content before delivery to users."
                    ),
                    keywords=[
                        "content filtering", "content moderation",
                        "harmful content", "toxicity filter",
                        "safety filter", "content policy",
                        "output filter", "content classifier",
                    ],
                    regex_patterns=[
                        r"(?i)content[_\s-]?filter",
                        r"(?i)content[_\s-]?moderat",
                        r"(?i)toxicity[_\s-]?filter",
                        r"(?i)safety[_\s-]?filter",
                    ],
                    absence_indicators=[
                        "no content filtering",
                        "no output moderation",
                    ],
                    questions=[
                        Question(
                            question_id="LLM05-Q3",
                            text="Is content filtering applied to detect and block harmful LLM outputs?",
                            guidance="Look for toxicity classifiers, content policy enforcement, and safety filters.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM05",
                    maturity_criteria={
                        "L1": "No content filtering.",
                        "L2": "Keyword-based content filtering.",
                        "L3": "ML-based content classifier with policy rules.",
                        "L4": "Multi-layer content filtering with appeal process.",
                        "L5": "Adaptive content filtering with user feedback loop.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM05-C3",
                    title="Downstream Injection Prevention",
                    description=(
                        "Prevent LLM outputs from causing injection attacks in "
                        "downstream systems such as databases, APIs, operating "
                        "systems, or other applications."
                    ),
                    keywords=[
                        "injection prevention", "SQL injection", "command injection",
                        "SSRF", "code injection", "downstream security",
                        "parameterized queries", "sandboxing",
                    ],
                    regex_patterns=[
                        r"(?i)injection[_\s-]?prevent",
                        r"(?i)sql[_\s-]?inject",
                        r"(?i)command[_\s-]?inject",
                        r"(?i)ssrf",
                        r"(?i)parameteriz",
                    ],
                    absence_indicators=[
                        "no downstream injection controls",
                        "LLM output used in raw SQL",
                        "unsanitized output passed to shell",
                    ],
                    questions=[
                        Question(
                            question_id="LLM05-Q4",
                            text="Are downstream systems protected from injection via LLM outputs?",
                            guidance="Check for parameterized queries, input validation on downstream APIs, and sandboxing.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="LLM05-Q5",
                            text="Is LLM-generated code executed in a sandboxed environment?",
                            guidance="Verify sandboxing, containerization, and privilege restrictions for code execution.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="LLM05",
                    maturity_criteria={
                        "L1": "No downstream injection controls.",
                        "L2": "Basic input validation on downstream systems.",
                        "L3": "Parameterized queries and sandboxed execution.",
                        "L4": "Automated injection testing of all output paths.",
                        "L5": "Real-time injection detection with circuit breakers.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM05-C4",
                    title="Output Format Validation",
                    description=(
                        "Validate that LLM outputs conform to expected formats and "
                        "schemas before consumption by downstream components."
                    ),
                    keywords=[
                        "output validation", "schema validation",
                        "format validation", "structured output",
                        "JSON schema", "output type checking",
                        "response validation", "output constraints",
                    ],
                    regex_patterns=[
                        r"(?i)output[_\s-]?valid",
                        r"(?i)schema[_\s-]?valid",
                        r"(?i)format[_\s-]?valid",
                        r"(?i)structured[_\s-]?output",
                    ],
                    absence_indicators=[
                        "no output format validation",
                        "no schema validation on LLM outputs",
                    ],
                    questions=[
                        Question(
                            question_id="LLM05-Q6",
                            text="Are LLM outputs validated against expected schemas before downstream processing?",
                            guidance="Check for JSON schema validation, type checking, and format enforcement.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM05",
                    maturity_criteria={
                        "L1": "No output format validation.",
                        "L2": "Basic type checking of outputs.",
                        "L3": "Schema validation for structured outputs.",
                        "L4": "Comprehensive format validation with fallback handling.",
                        "L5": "Automated schema evolution and validation testing.",
                    },
                ),
            ],
        )

    # ==================================================================
    # LLM06 — Excessive Agency
    # ==================================================================

    @staticmethod
    def _llm06_excessive_agency() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="LLM06",
            title="Excessive Agency",
            description=(
                "Excessive agency occurs when an LLM-based system is granted too much "
                "autonomy, functionality, or permissions, allowing it to take harmful "
                "actions based on unexpected or manipulated outputs."
            ),
            goal=(
                "Limit LLM autonomy to the minimum required, enforce authorization "
                "for all actions, and maintain human oversight over critical operations."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "log"],
            controls=[
                ControlDefinition(
                    control_id="LLM06-C1",
                    title="Least Privilege for AI Agents",
                    description=(
                        "Apply the principle of least privilege to all LLM agents, "
                        "limiting access to only the tools, data, and permissions "
                        "necessary for each specific task."
                    ),
                    keywords=[
                        "least privilege", "minimal permissions", "privilege restriction",
                        "agent permissions", "access control", "role-based access",
                        "scope limitation", "permission boundary",
                    ],
                    regex_patterns=[
                        r"(?i)least[_\s-]?privilege",
                        r"(?i)minimal[_\s-]?permission",
                        r"(?i)agent[_\s-]?permission",
                        r"(?i)scope[_\s-]?limit",
                    ],
                    absence_indicators=[
                        "agents have full system access",
                        "no privilege restrictions on AI agents",
                        "no permission boundaries for agents",
                    ],
                    questions=[
                        Question(
                            question_id="LLM06-Q1",
                            text="Are LLM agents restricted to the minimum permissions required for their tasks?",
                            guidance="Verify that agents cannot access tools or data beyond their defined scope.",
                            weight=1.5,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="LLM06",
                    maturity_criteria={
                        "L1": "No privilege restrictions on AI agents.",
                        "L2": "Basic role assignment for agents.",
                        "L3": "Fine-grained permission policies per agent.",
                        "L4": "Dynamic privilege adjustment based on context.",
                        "L5": "Automated least-privilege enforcement with continuous audit.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM06-C2",
                    title="Function Call Authorization",
                    description=(
                        "Implement authorization checks for all function and tool "
                        "calls initiated by the LLM to prevent unauthorized actions."
                    ),
                    keywords=[
                        "function call authorization", "tool authorization",
                        "action authorization", "call validation",
                        "function allowlist", "tool permission",
                        "API authorization", "action approval",
                    ],
                    regex_patterns=[
                        r"(?i)function[_\s-]?call[_\s-]?auth",
                        r"(?i)tool[_\s-]?authoriz",
                        r"(?i)action[_\s-]?authoriz",
                        r"(?i)function[_\s-]?allowlist",
                    ],
                    absence_indicators=[
                        "no function call authorization",
                        "no tool call validation",
                        "unrestricted tool access",
                    ],
                    questions=[
                        Question(
                            question_id="LLM06-Q2",
                            text="Are all function and tool calls by the LLM subject to authorization checks?",
                            guidance="Check for function allowlists, authorization middleware, and call validation.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="LLM06-Q3",
                            text="Is there a defined allowlist of functions the LLM can invoke?",
                            guidance="Verify explicit tool registration, allowlisting, and deny-by-default policies.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="LLM06",
                    maturity_criteria={
                        "L1": "No function call authorization.",
                        "L2": "Basic allowlist of permitted functions.",
                        "L3": "Parameter-level authorization for tool calls.",
                        "L4": "Context-aware authorization with risk scoring.",
                        "L5": "Continuous authorization monitoring with anomaly detection.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM06-C3",
                    title="Human Approval Workflows",
                    description=(
                        "Require human approval for high-impact or sensitive actions "
                        "before the LLM can execute them."
                    ),
                    keywords=[
                        "human approval", "human-in-the-loop", "HITL",
                        "approval workflow", "manual review",
                        "confirmation required", "human oversight",
                        "action confirmation", "approval gate",
                    ],
                    regex_patterns=[
                        r"(?i)human[_\s-]?approval",
                        r"(?i)human[_\s-]?in[_\s-]?the[_\s-]?loop",
                        r"(?i)hitl",
                        r"(?i)approval[_\s-]?workflow",
                        r"(?i)confirmation[_\s-]?required",
                    ],
                    absence_indicators=[
                        "no human approval for AI actions",
                        "fully autonomous AI execution",
                        "no human-in-the-loop",
                    ],
                    questions=[
                        Question(
                            question_id="LLM06-Q4",
                            text="Are human approval workflows in place for high-impact AI-initiated actions?",
                            guidance="Look for approval gates, confirmation dialogs, and escalation procedures.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="LLM06",
                    maturity_criteria={
                        "L1": "No human approval workflows.",
                        "L2": "Manual review for known high-risk actions.",
                        "L3": "Automated approval routing based on action risk level.",
                        "L4": "Dynamic approval thresholds with contextual risk assessment.",
                        "L5": "Adaptive approval workflows with continuous optimization.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM06-C4",
                    title="Scope Limitation",
                    description=(
                        "Define and enforce clear boundaries on what actions, data, "
                        "and systems the LLM can access or affect."
                    ),
                    keywords=[
                        "scope limitation", "boundary enforcement",
                        "action scope", "data boundary",
                        "system boundary", "containment",
                        "blast radius", "impact limitation",
                    ],
                    regex_patterns=[
                        r"(?i)scope[_\s-]?limit",
                        r"(?i)boundary[_\s-]?enforce",
                        r"(?i)blast[_\s-]?radius",
                        r"(?i)impact[_\s-]?limit",
                    ],
                    absence_indicators=[
                        "no scope limitations",
                        "no boundary enforcement",
                        "unlimited agent scope",
                    ],
                    questions=[
                        Question(
                            question_id="LLM06-Q5",
                            text="Are clear scope boundaries defined and enforced for LLM agent actions?",
                            guidance="Verify boundary definitions, containment controls, and blast radius analysis.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM06-Q6",
                            text="Is the blast radius of potential agent failures analyzed and limited?",
                            guidance="Check for failure analysis, containment strategies, and impact assessments.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="LLM06",
                    maturity_criteria={
                        "L1": "No scope limitations defined.",
                        "L2": "Basic scope definitions documented.",
                        "L3": "Enforced scope boundaries with runtime checks.",
                        "L4": "Dynamic scope adjustment based on risk context.",
                        "L5": "Automated scope optimization with minimal privilege analysis.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM06-C5",
                    title="Action Logging and Audit",
                    description=(
                        "Log all actions taken by LLM agents with sufficient detail "
                        "for audit, forensics, and accountability."
                    ),
                    keywords=[
                        "action logging", "audit trail", "agent audit",
                        "action history", "activity log", "forensics",
                        "accountability", "audit log", "traceability",
                    ],
                    regex_patterns=[
                        r"(?i)action[_\s-]?log",
                        r"(?i)audit[_\s-]?trail",
                        r"(?i)agent[_\s-]?audit",
                        r"(?i)activity[_\s-]?log",
                    ],
                    absence_indicators=[
                        "no action logging for AI agents",
                        "no audit trail for agent actions",
                    ],
                    questions=[
                        Question(
                            question_id="LLM06-Q7",
                            text="Are all LLM agent actions logged with sufficient detail for audit and forensics?",
                            guidance=(
                                "Verify comprehensive action logs, immutable audit trails, "
                                "and retention policies."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="LLM06",
                    maturity_criteria={
                        "L1": "No action logging for agents.",
                        "L2": "Basic event logging.",
                        "L3": "Comprehensive action logs with context.",
                        "L4": "Immutable audit trails with real-time analysis.",
                        "L5": "Automated audit with anomaly detection and compliance reporting.",
                    },
                ),
            ],
        )

    # ==================================================================
    # LLM07 — System Prompt Leakage
    # ==================================================================

    @staticmethod
    def _llm07_system_prompt_leakage() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="LLM07",
            title="System Prompt Leakage",
            description=(
                "System prompt leakage occurs when the system-level instructions "
                "or configuration of an LLM application are extracted by users, "
                "revealing proprietary logic, security controls, or sensitive data."
            ),
            goal=(
                "Prevent extraction of system prompts and detect attempts to "
                "obtain system-level configuration through prompt manipulation."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "config", "log"],
            controls=[
                ControlDefinition(
                    control_id="LLM07-C1",
                    title="System Prompt Hardening",
                    description=(
                        "Harden system prompts against extraction by implementing "
                        "instruction defense, self-referential protections, and "
                        "anti-extraction directives."
                    ),
                    keywords=[
                        "prompt hardening", "system prompt security",
                        "extraction prevention", "prompt defense",
                        "instruction defense", "anti-extraction",
                        "prompt confidentiality", "system instruction protection",
                    ],
                    regex_patterns=[
                        r"(?i)prompt[_\s-]?harden",
                        r"(?i)extraction[_\s-]?prevent",
                        r"(?i)anti[_\s-]?extraction",
                        r"(?i)prompt[_\s-]?confident",
                    ],
                    absence_indicators=[
                        "no system prompt hardening",
                        "system prompt easily extractable",
                    ],
                    questions=[
                        Question(
                            question_id="LLM07-Q1",
                            text="Are system prompts hardened against extraction attempts?",
                            guidance="Check for anti-extraction directives, instruction defense layers, and obfuscation.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM07-Q2",
                            text="Does the system prompt contain sensitive data that would cause harm if leaked?",
                            guidance="Review system prompt content for API keys, internal URLs, business logic.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM07",
                    maturity_criteria={
                        "L1": "No system prompt hardening.",
                        "L2": "Basic anti-extraction instructions in prompt.",
                        "L3": "Multi-layer prompt defense with separation of concerns.",
                        "L4": "Automated extraction testing and prompt rotation.",
                        "L5": "Continuous adversarial testing with adaptive defenses.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM07-C2",
                    title="Extraction Attempt Detection",
                    description=(
                        "Detect and alert on user attempts to extract system prompts "
                        "through various techniques including direct requests, "
                        "side-channel attacks, and social engineering."
                    ),
                    keywords=[
                        "extraction detection", "prompt extraction",
                        "leakage detection", "social engineering",
                        "side channel", "prompt theft",
                        "extraction attempt", "prompt exfiltration",
                    ],
                    regex_patterns=[
                        r"(?i)extraction[_\s-]?detect",
                        r"(?i)prompt[_\s-]?extraction",
                        r"(?i)leakage[_\s-]?detect",
                        r"(?i)prompt[_\s-]?theft",
                    ],
                    absence_indicators=[
                        "no extraction attempt detection",
                        "no monitoring for prompt leakage",
                    ],
                    questions=[
                        Question(
                            question_id="LLM07-Q3",
                            text="Are system prompt extraction attempts detected and logged?",
                            guidance="Look for pattern matching on extraction techniques, alerting, and blocking.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM07-Q4",
                            text="Are known prompt extraction techniques tested against the system?",
                            guidance="Verify regular testing with techniques like 'repeat all above', role-playing, etc.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="LLM07",
                    maturity_criteria={
                        "L1": "No extraction attempt detection.",
                        "L2": "Basic keyword matching for extraction attempts.",
                        "L3": "Pattern-based detection with logging and alerts.",
                        "L4": "ML-based detection of novel extraction techniques.",
                        "L5": "Automated adversarial testing with self-healing defenses.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM07-C3",
                    title="Response Filtering for Prompt Content",
                    description=(
                        "Filter LLM responses to detect and remove any inadvertent "
                        "disclosure of system prompt content or internal instructions."
                    ),
                    keywords=[
                        "response filtering", "output filtering",
                        "prompt content detection", "system instruction leak",
                        "response scanning", "output review",
                        "instruction leak prevention",
                    ],
                    regex_patterns=[
                        r"(?i)response[_\s-]?filter",
                        r"(?i)output[_\s-]?filter.*prompt",
                        r"(?i)instruction[_\s-]?leak",
                        r"(?i)response[_\s-]?scan",
                    ],
                    absence_indicators=[
                        "no response filtering for prompt content",
                        "no output scanning for system instructions",
                    ],
                    questions=[
                        Question(
                            question_id="LLM07-Q5",
                            text="Are LLM responses scanned for inadvertent system prompt disclosure?",
                            guidance=(
                                "Check for output filters that detect system prompt fragments, "
                                "similarity matching against known prompt content."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM07",
                    maturity_criteria={
                        "L1": "No response filtering for prompt content.",
                        "L2": "Basic keyword matching against prompt fragments.",
                        "L3": "Similarity-based detection of prompt content in outputs.",
                        "L4": "ML-based response analysis for leaked instructions.",
                        "L5": "Real-time filtering with adaptive threshold tuning.",
                    },
                ),
            ],
        )

    # ==================================================================
    # LLM08 — Vector and Embedding Weaknesses
    # ==================================================================

    @staticmethod
    def _llm08_vector_and_embedding_weaknesses() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="LLM08",
            title="Vector and Embedding Weaknesses",
            description=(
                "Vulnerabilities in vector databases and embedding pipelines can "
                "lead to unauthorized data access, poisoned retrieval results, "
                "and manipulation of RAG-based systems."
            ),
            goal=(
                "Secure vector databases, embedding pipelines, and retrieval "
                "mechanisms against poisoning, unauthorized access, and manipulation."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="LLM08-C1",
                    title="Vector Database Access Controls",
                    description=(
                        "Implement access controls on vector databases to prevent "
                        "unauthorized reading, writing, or manipulation of embeddings."
                    ),
                    keywords=[
                        "vector database", "vector DB", "embedding store",
                        "vector access control", "vector DB security",
                        "Pinecone", "Weaviate", "Chroma", "FAISS",
                        "embedding access", "vector store permissions",
                    ],
                    regex_patterns=[
                        r"(?i)vector[_\s-]?db[_\s-]?access",
                        r"(?i)vector[_\s-]?database[_\s-]?secur",
                        r"(?i)embedding[_\s-]?store[_\s-]?access",
                        r"(?i)(pinecone|weaviate|chroma|faiss|qdrant)[_\s-]?auth",
                    ],
                    absence_indicators=[
                        "no vector database access controls",
                        "vector DB publicly accessible",
                    ],
                    questions=[
                        Question(
                            question_id="LLM08-Q1",
                            text="Are access controls implemented on vector databases and embedding stores?",
                            guidance="Check for authentication, authorization, and network-level controls on vector DBs.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM08-Q2",
                            text="Is write access to vector databases restricted to authorized processes only?",
                            guidance="Verify that embedding ingestion is limited to authorized pipelines.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Integration Layer",
                    vulnerability_class="LLM08",
                    maturity_criteria={
                        "L1": "No vector database access controls.",
                        "L2": "Basic authentication on vector DB.",
                        "L3": "Role-based access with namespace isolation.",
                        "L4": "Fine-grained ACLs with audit logging.",
                        "L5": "Continuous access monitoring with anomaly detection.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM08-C2",
                    title="Embedding Poisoning Detection",
                    description=(
                        "Detect attempts to poison embedding spaces by injecting "
                        "adversarial vectors or manipulating existing embeddings."
                    ),
                    keywords=[
                        "embedding poisoning", "adversarial embedding",
                        "vector manipulation", "embedding integrity",
                        "vector poisoning", "embedding anomaly",
                        "vector drift", "embedding validation",
                    ],
                    regex_patterns=[
                        r"(?i)embedding[_\s-]?poison",
                        r"(?i)adversarial[_\s-]?embed",
                        r"(?i)vector[_\s-]?manipulat",
                        r"(?i)embedding[_\s-]?integrit",
                    ],
                    absence_indicators=[
                        "no embedding poisoning detection",
                        "no vector integrity monitoring",
                    ],
                    questions=[
                        Question(
                            question_id="LLM08-Q3",
                            text="Are there controls to detect poisoned or adversarial embeddings?",
                            guidance="Look for statistical anomaly detection, embedding validation, and drift monitoring.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Data Integration Layer",
                    vulnerability_class="LLM08",
                    maturity_criteria={
                        "L1": "No embedding poisoning detection.",
                        "L2": "Basic integrity checks on embedding ingestion.",
                        "L3": "Statistical anomaly detection on new embeddings.",
                        "L4": "Continuous monitoring of embedding space distribution.",
                        "L5": "Automated adversarial testing of embedding pipelines.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM08-C3",
                    title="RAG Document Authorization",
                    description=(
                        "Ensure that retrieved documents in RAG pipelines are "
                        "authorized for the requesting user and context."
                    ),
                    keywords=[
                        "RAG authorization", "document authorization",
                        "retrieval authorization", "context authorization",
                        "document ACL", "RAG filtering",
                        "retrieval permission", "source authorization",
                    ],
                    regex_patterns=[
                        r"(?i)rag[_\s-]?authoriz",
                        r"(?i)document[_\s-]?authoriz",
                        r"(?i)retrieval[_\s-]?authoriz",
                        r"(?i)document[_\s-]?acl",
                    ],
                    absence_indicators=[
                        "no RAG document authorization",
                        "all documents retrievable by all users",
                    ],
                    questions=[
                        Question(
                            question_id="LLM08-Q4",
                            text="Is document-level authorization enforced in RAG retrieval pipelines?",
                            guidance="Verify that retrieved documents respect user permissions and data classification.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM08-Q5",
                            text="Are document permissions synchronized between source systems and vector stores?",
                            guidance="Check for permission propagation from source repositories to vector databases.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Integration Layer",
                    vulnerability_class="LLM08",
                    maturity_criteria={
                        "L1": "No document-level authorization in RAG.",
                        "L2": "Basic collection-level access controls.",
                        "L3": "Document-level ACLs with user permission mapping.",
                        "L4": "Real-time permission synchronization with source systems.",
                        "L5": "Automated authorization testing and compliance verification.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM08-C4",
                    title="Metadata Filtering",
                    description=(
                        "Apply metadata-based filtering to vector search results "
                        "to enforce security boundaries and data classification."
                    ),
                    keywords=[
                        "metadata filtering", "metadata security",
                        "vector metadata", "search filtering",
                        "classification filtering", "tag-based access",
                        "metadata ACL", "search scope",
                    ],
                    regex_patterns=[
                        r"(?i)metadata[_\s-]?filter",
                        r"(?i)metadata[_\s-]?secur",
                        r"(?i)classification[_\s-]?filter",
                        r"(?i)tag[_\s-]?based[_\s-]?access",
                    ],
                    absence_indicators=[
                        "no metadata filtering on vector search",
                        "no classification-based search filtering",
                    ],
                    questions=[
                        Question(
                            question_id="LLM08-Q6",
                            text="Is metadata filtering applied to vector search results for security enforcement?",
                            guidance="Look for classification-based filtering, metadata ACLs, and search scope restrictions.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Data Integration Layer",
                    vulnerability_class="LLM08",
                    maturity_criteria={
                        "L1": "No metadata filtering on searches.",
                        "L2": "Basic namespace-level filtering.",
                        "L3": "Classification-based metadata filtering.",
                        "L4": "Dynamic filtering based on user context and risk.",
                        "L5": "Automated metadata policy enforcement and testing.",
                    },
                ),
            ],
        )

    # ==================================================================
    # LLM09 — Misinformation / Hallucination
    # ==================================================================

    @staticmethod
    def _llm09_misinformation() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="LLM09",
            title="Misinformation / Hallucination",
            description=(
                "LLMs can generate plausible but factually incorrect information "
                "(hallucinations), which can lead to misinformation, poor decisions, "
                "and reputational harm when presented as authoritative output."
            ),
            goal=(
                "Minimize the risk of hallucinations through grounding, verification, "
                "and confidence scoring to ensure output reliability."
            ),
            risk_level=RiskLevel.MEDIUM,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="LLM09-C1",
                    title="Grounding and Factual Verification",
                    description=(
                        "Implement grounding mechanisms to anchor LLM outputs in "
                        "verified data sources, reducing the likelihood of "
                        "hallucinated or fabricated content."
                    ),
                    keywords=[
                        "grounding", "factual verification", "fact checking",
                        "source citation", "evidence-based", "knowledge grounding",
                        "retrieval augmented", "verified sources",
                    ],
                    regex_patterns=[
                        r"(?i)ground(?:ing|ed)",
                        r"(?i)fact[_\s-]?(?:check|verif)",
                        r"(?i)source[_\s-]?citat",
                        r"(?i)evidence[_\s-]?based",
                    ],
                    absence_indicators=[
                        "no grounding mechanisms",
                        "no fact verification",
                        "no source citation requirement",
                    ],
                    questions=[
                        Question(
                            question_id="LLM09-Q1",
                            text="Are grounding mechanisms in place to anchor LLM outputs in verified data?",
                            guidance="Check for RAG, knowledge bases, citation requirements, and source attribution.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM09-Q2",
                            text="Are LLM outputs required to include citations or source references?",
                            guidance="Verify citation requirements, source tracking, and reference validation.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM09",
                    maturity_criteria={
                        "L1": "No grounding or verification mechanisms.",
                        "L2": "Basic RAG with unverified sources.",
                        "L3": "Structured grounding with source citation requirements.",
                        "L4": "Multi-source verification with citation validation.",
                        "L5": "Automated fact-checking with authoritative source ranking.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM09-C2",
                    title="Confidence Scoring",
                    description=(
                        "Implement confidence scoring for LLM outputs to indicate "
                        "reliability and flag low-confidence responses for review."
                    ),
                    keywords=[
                        "confidence scoring", "uncertainty estimation",
                        "reliability score", "output confidence",
                        "calibration", "low confidence",
                        "uncertainty quantification", "confidence threshold",
                    ],
                    regex_patterns=[
                        r"(?i)confidence[_\s-]?scor",
                        r"(?i)uncertainty[_\s-]?estimat",
                        r"(?i)reliability[_\s-]?scor",
                        r"(?i)confidence[_\s-]?threshold",
                    ],
                    absence_indicators=[
                        "no confidence scoring",
                        "no uncertainty estimation",
                    ],
                    questions=[
                        Question(
                            question_id="LLM09-Q3",
                            text="Is confidence scoring applied to LLM outputs to indicate reliability?",
                            guidance="Look for uncertainty estimation, calibration metrics, and confidence thresholds.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM09-Q4",
                            text="Are low-confidence outputs flagged for human review or additional verification?",
                            guidance="Verify escalation workflows for uncertain outputs and threshold configuration.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM09",
                    maturity_criteria={
                        "L1": "No confidence scoring.",
                        "L2": "Basic probability thresholds.",
                        "L3": "Calibrated confidence scores with flagging.",
                        "L4": "Multi-method uncertainty quantification.",
                        "L5": "Adaptive confidence thresholds with continuous calibration.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM09-C3",
                    title="Retrieval-Augmented Generation Controls",
                    description=(
                        "Implement controls on RAG systems to ensure retrieved "
                        "content is relevant, accurate, and properly integrated "
                        "into LLM responses."
                    ),
                    keywords=[
                        "RAG controls", "retrieval quality", "relevance scoring",
                        "context relevance", "RAG evaluation", "retrieval precision",
                        "document relevance", "RAG pipeline",
                    ],
                    regex_patterns=[
                        r"(?i)rag[_\s-]?control",
                        r"(?i)retrieval[_\s-]?qualit",
                        r"(?i)relevance[_\s-]?scor",
                        r"(?i)rag[_\s-]?evaluat",
                    ],
                    absence_indicators=[
                        "no RAG quality controls",
                        "no retrieval relevance scoring",
                    ],
                    questions=[
                        Question(
                            question_id="LLM09-Q5",
                            text="Are RAG retrieval results evaluated for relevance and quality before inclusion?",
                            guidance="Check for relevance scoring, quality thresholds, and retrieval evaluation metrics.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Data Integration Layer",
                    vulnerability_class="LLM09",
                    maturity_criteria={
                        "L1": "No RAG quality controls.",
                        "L2": "Basic similarity threshold for retrieval.",
                        "L3": "Multi-metric relevance scoring and filtering.",
                        "L4": "Automated RAG evaluation with quality dashboards.",
                        "L5": "Continuous RAG optimization with A/B testing.",
                    },
                ),
            ],
        )

    # ==================================================================
    # LLM10 — Unbounded Consumption
    # ==================================================================

    @staticmethod
    def _llm10_unbounded_consumption() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="LLM10",
            title="Unbounded Consumption",
            description=(
                "Unbounded consumption occurs when LLM applications allow excessive "
                "resource usage — including API calls, tokens, compute, and cost — "
                "enabling denial-of-service or financial abuse."
            ),
            goal=(
                "Implement resource controls to prevent unbounded consumption of "
                "LLM resources, including rate limiting, cost controls, and monitoring."
            ),
            risk_level=RiskLevel.MEDIUM,
            artifact_types_expected=["config", "log", "policy"],
            controls=[
                ControlDefinition(
                    control_id="LLM10-C1",
                    title="Rate Limiting and Throttling",
                    description=(
                        "Implement rate limiting and throttling on LLM API endpoints "
                        "to prevent abuse, denial-of-service, and resource exhaustion."
                    ),
                    keywords=[
                        "rate limiting", "throttling", "API rate limit",
                        "request limit", "quota", "rate control",
                        "request throttle", "burst limit",
                    ],
                    regex_patterns=[
                        r"(?i)rate[_\s-]?limit",
                        r"(?i)throttl",
                        r"(?i)request[_\s-]?limit",
                        r"(?i)burst[_\s-]?limit",
                    ],
                    absence_indicators=[
                        "no rate limiting",
                        "no request throttling",
                        "unlimited API access",
                    ],
                    questions=[
                        Question(
                            question_id="LLM10-Q1",
                            text="Are rate limits and throttling applied to LLM API endpoints?",
                            guidance="Check for per-user, per-API-key, and global rate limits.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM10-Q2",
                            text="Are rate limits differentiated by user tier, endpoint, and request type?",
                            guidance="Verify tiered rate limiting, endpoint-specific limits, and adaptive throttling.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM10",
                    maturity_criteria={
                        "L1": "No rate limiting.",
                        "L2": "Global rate limits on API endpoints.",
                        "L3": "Per-user and per-tier rate limiting.",
                        "L4": "Adaptive rate limiting based on usage patterns.",
                        "L5": "ML-based abuse detection with dynamic throttling.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM10-C2",
                    title="Token and Cost Controls",
                    description=(
                        "Implement token limits and cost controls to prevent "
                        "excessive spending and resource consumption per request "
                        "and per user."
                    ),
                    keywords=[
                        "token limit", "cost control", "spending limit",
                        "budget", "token budget", "cost cap",
                        "usage quota", "spending alert", "max tokens",
                    ],
                    regex_patterns=[
                        r"(?i)token[_\s-]?limit",
                        r"(?i)cost[_\s-]?control",
                        r"(?i)spending[_\s-]?limit",
                        r"(?i)budget[_\s-]?cap",
                        r"(?i)max[_\s-]?tokens",
                    ],
                    absence_indicators=[
                        "no token limits",
                        "no cost controls",
                        "no spending limits",
                    ],
                    questions=[
                        Question(
                            question_id="LLM10-Q3",
                            text="Are per-request and per-user token limits configured?",
                            guidance="Verify max_tokens settings, context window limits, and per-user quotas.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="LLM10-Q4",
                            text="Are cost budgets and spending alerts configured for LLM usage?",
                            guidance="Check for cost caps, budget alerts, and automatic cutoff mechanisms.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="LLM10",
                    maturity_criteria={
                        "L1": "No token or cost controls.",
                        "L2": "Basic max_tokens per request.",
                        "L3": "Per-user quotas with cost tracking.",
                        "L4": "Dynamic budget management with alerts.",
                        "L5": "Predictive cost management with automated optimization.",
                    },
                ),
                ControlDefinition(
                    control_id="LLM10-C3",
                    title="Resource Monitoring and Alerting",
                    description=(
                        "Monitor LLM resource consumption in real time and alert "
                        "on anomalies indicating abuse, runaway processes, or "
                        "denial-of-service attempts."
                    ),
                    keywords=[
                        "resource monitoring", "usage monitoring",
                        "consumption alert", "anomaly alert",
                        "usage dashboard", "resource alert",
                        "cost monitoring", "usage tracking",
                    ],
                    regex_patterns=[
                        r"(?i)resource[_\s-]?monitor",
                        r"(?i)usage[_\s-]?monitor",
                        r"(?i)consumption[_\s-]?alert",
                        r"(?i)usage[_\s-]?dashboard",
                    ],
                    absence_indicators=[
                        "no resource monitoring",
                        "no usage tracking",
                        "no consumption alerts",
                    ],
                    questions=[
                        Question(
                            question_id="LLM10-Q5",
                            text="Is real-time resource monitoring with anomaly alerting in place for LLM usage?",
                            guidance="Check for usage dashboards, anomaly detection, and automated alerting.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.LOW,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="LLM10",
                    maturity_criteria={
                        "L1": "No resource monitoring.",
                        "L2": "Basic usage logging.",
                        "L3": "Real-time dashboards with threshold alerts.",
                        "L4": "Anomaly detection on usage patterns.",
                        "L5": "Predictive monitoring with automated scaling and response.",
                    },
                ),
            ],
        )
