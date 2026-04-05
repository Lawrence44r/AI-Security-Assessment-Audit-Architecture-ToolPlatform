"""
MAESTRO Agentic AI Threat Model framework plugin.

The MAESTRO framework provides a 7-layer threat model for agentic AI systems,
addressing security concerns from foundation models through observability.
Each layer maps to a distinct architecture surface for AI agent deployments.
"""

from typing import List

from ..models import FrameworkId, RiskLevel
from .base import FrameworkPlugin, RequirementDefinition, ControlDefinition, Question


class MAESTROFramework(FrameworkPlugin):
    """MAESTRO Agentic AI Threat Model v1.0 — 7 layers, 31 controls, 51 questions."""

    @property
    def framework_id(self) -> FrameworkId:
        return FrameworkId.MAESTRO

    @property
    def framework_name(self) -> str:
        return "MAESTRO Agentic AI Threat Model"

    @property
    def framework_version(self) -> str:
        return "1.0"

    # ------------------------------------------------------------------
    # Layer helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _foundation_model_layer() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="M.FDN",
            title="Foundation Model Layer",
            description=(
                "Security assessment of the base foundation model including selection, "
                "vulnerability scanning, and lifecycle management."
            ),
            goal=(
                "Ensure the foundation model is vetted, free of known vulnerabilities, "
                "and kept up to date with security patches."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "config", "model", "log"],
            controls=[
                ControlDefinition(
                    control_id="M.FDN.01",
                    title="Base Model Security Assessment",
                    description=(
                        "Perform a comprehensive security assessment of the foundation model "
                        "prior to deployment, including evaluation of training data provenance, "
                        "known model vulnerabilities, and alignment properties."
                    ),
                    keywords=[
                        "model security", "foundation model", "base model", "model assessment",
                        "model evaluation", "LLM security", "model card", "model risk",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?security[\s_-]?assess",
                        r"(?i)foundation[\s_-]?model[\s_-]?eval",
                        r"(?i)base[\s_-]?model[\s_-]?review",
                    ],
                    absence_indicators=[
                        "no model security assessment",
                        "model not evaluated",
                        "no model card",
                    ],
                    questions=[
                        Question(
                            question_id="M.FDN.01.Q1",
                            text="Has a formal security assessment been performed on the foundation model before deployment?",
                            guidance="Look for documented model evaluation reports, red-teaming results, and model cards.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.FDN.01.Q2",
                            text="Is the training data provenance of the foundation model documented and reviewed?",
                            guidance="Training data lineage should be traceable; check for data cards or provenance records.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Foundation Model Layer",
                    vulnerability_class="LLM01 — Prompt Injection",
                    maturity_criteria={
                        "L1": "No model security assessment performed",
                        "L2": "Ad-hoc model review before deployment",
                        "L3": "Documented model assessment process with checklist",
                        "L4": "Automated model scanning integrated into pipeline",
                        "L5": "Continuous model security monitoring with red-team exercises",
                    },
                ),
                ControlDefinition(
                    control_id="M.FDN.02",
                    title="Model Selection Criteria",
                    description=(
                        "Define and enforce criteria for selecting foundation models based on "
                        "security posture, licensing, support, and alignment guarantees."
                    ),
                    keywords=[
                        "model selection", "model criteria", "model policy", "approved models",
                        "model registry", "model licensing", "model governance",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?selection[\s_-]?criter",
                        r"(?i)approved[\s_-]?model[\s_-]?list",
                        r"(?i)model[\s_-]?governance[\s_-]?policy",
                    ],
                    absence_indicators=[
                        "no model selection criteria",
                        "no approved model list",
                    ],
                    questions=[
                        Question(
                            question_id="M.FDN.02.Q1",
                            text="Are there documented criteria for selecting and approving foundation models?",
                            guidance="Look for model governance policies, approved vendor/model lists.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.FDN.02.Q2",
                            text="Do selection criteria include security posture, licensing terms, and alignment properties?",
                            guidance="Criteria should cover security evaluations, open-source license compliance, and safety benchmarks.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Foundation Model Layer",
                    vulnerability_class="Supply Chain",
                    maturity_criteria={
                        "L1": "No selection criteria defined",
                        "L2": "Informal model selection discussions",
                        "L3": "Documented model selection policy with approval workflow",
                        "L4": "Automated model registry with governance checks",
                        "L5": "Continuous model benchmarking and re-evaluation programme",
                    },
                ),
                ControlDefinition(
                    control_id="M.FDN.03",
                    title="Model Vulnerability Scanning",
                    description=(
                        "Scan foundation models for known vulnerabilities including adversarial "
                        "attack surfaces, jailbreak susceptibility, and data extraction risks."
                    ),
                    keywords=[
                        "model scanning", "vulnerability scan", "adversarial testing",
                        "jailbreak", "prompt injection", "model robustness", "red team",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?vuln[\w]*[\s_-]?scan",
                        r"(?i)adversarial[\s_-]?test",
                        r"(?i)jailbreak[\s_-]?test",
                        r"(?i)red[\s_-]?team",
                    ],
                    absence_indicators=[
                        "no vulnerability scanning",
                        "no adversarial testing",
                        "no red teaming",
                    ],
                    questions=[
                        Question(
                            question_id="M.FDN.03.Q1",
                            text="Are foundation models scanned for known vulnerabilities before and during deployment?",
                            guidance="Check for adversarial robustness testing, jailbreak testing, and automated scanning tools.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Foundation Model Layer",
                    vulnerability_class="LLM01 — Prompt Injection",
                    maturity_criteria={
                        "L1": "No model vulnerability scanning",
                        "L2": "Manual ad-hoc adversarial testing",
                        "L3": "Scheduled vulnerability scans with documented results",
                        "L4": "Automated scanning in CI/CD with blocking gates",
                        "L5": "Continuous adversarial monitoring with adaptive test suites",
                    },
                ),
                ControlDefinition(
                    control_id="M.FDN.04",
                    title="Model Update & Patching",
                    description=(
                        "Maintain a process for updating or replacing foundation models when "
                        "security vulnerabilities are discovered or newer, safer versions are available."
                    ),
                    keywords=[
                        "model update", "model patching", "model versioning",
                        "model replacement", "model rollback", "model lifecycle",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?update[\s_-]?proc",
                        r"(?i)model[\s_-]?patch",
                        r"(?i)model[\s_-]?version[\s_-]?manag",
                    ],
                    absence_indicators=[
                        "no model update process",
                        "no model patching",
                    ],
                    questions=[
                        Question(
                            question_id="M.FDN.04.Q1",
                            text="Is there a process for updating or replacing models when security issues are identified?",
                            guidance="Look for model lifecycle management policies, rollback procedures, and update cadence.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.FDN.04.Q2",
                            text="Can model updates be rolled back if a new version introduces regressions?",
                            guidance="Check for model versioning, rollback runbooks, and canary deployment strategies.",
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Foundation Model Layer",
                    vulnerability_class="Supply Chain",
                    maturity_criteria={
                        "L1": "No model update process",
                        "L2": "Manual model updates on an ad-hoc basis",
                        "L3": "Documented model update and rollback procedures",
                        "L4": "Automated model update pipeline with testing gates",
                        "L5": "Continuous model lifecycle management with automated risk-based updates",
                    },
                ),
            ],
        )

    @staticmethod
    def _data_operations_layer() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="M.DAT",
            title="Data Operations Layer",
            description=(
                "Security of data flows feeding AI agents, including training data, "
                "RAG sources, vector databases, and data pipelines."
            ),
            goal=(
                "Protect the integrity, confidentiality, and availability of all data "
                "consumed or produced by agentic AI systems."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["policy", "config", "data", "log"],
            controls=[
                ControlDefinition(
                    control_id="M.DAT.01",
                    title="Training Data Security",
                    description=(
                        "Protect training and fine-tuning data from poisoning, unauthorized "
                        "access, and ensure data provenance."
                    ),
                    keywords=[
                        "training data", "data poisoning", "data provenance",
                        "fine-tuning data", "data integrity", "data lineage",
                    ],
                    regex_patterns=[
                        r"(?i)training[\s_-]?data[\s_-]?secur",
                        r"(?i)data[\s_-]?poison",
                        r"(?i)fine[\s_-]?tun[\w]*[\s_-]?data",
                    ],
                    absence_indicators=[
                        "no training data controls",
                        "data provenance not tracked",
                    ],
                    questions=[
                        Question(
                            question_id="M.DAT.01.Q1",
                            text="Are training and fine-tuning datasets protected against poisoning and unauthorized modification?",
                            guidance="Check for data integrity verification, access controls on training data stores, and provenance tracking.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.DAT.01.Q2",
                            text="Is training data provenance documented with lineage tracking?",
                            guidance="Look for data lineage tools, metadata catalogs, and data cards.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Operations Layer",
                    vulnerability_class="LLM03 — Training Data Poisoning",
                    maturity_criteria={
                        "L1": "No training data security controls",
                        "L2": "Basic access controls on training data",
                        "L3": "Documented data provenance and integrity checks",
                        "L4": "Automated data validation pipeline with anomaly detection",
                        "L5": "Continuous data quality monitoring with automated remediation",
                    },
                ),
                ControlDefinition(
                    control_id="M.DAT.02",
                    title="RAG Data Source Validation",
                    description=(
                        "Validate and sanitize data sources used in Retrieval-Augmented Generation "
                        "to prevent injection of malicious content."
                    ),
                    keywords=[
                        "RAG", "retrieval augmented", "data source validation",
                        "document ingestion", "knowledge base", "embedding",
                    ],
                    regex_patterns=[
                        r"(?i)RAG[\s_-]?data[\s_-]?valid",
                        r"(?i)retrieval[\s_-]?augmented",
                        r"(?i)knowledge[\s_-]?base[\s_-]?secur",
                    ],
                    absence_indicators=[
                        "RAG sources not validated",
                        "no document ingestion controls",
                    ],
                    questions=[
                        Question(
                            question_id="M.DAT.02.Q1",
                            text="Are RAG data sources validated and sanitized before ingestion?",
                            guidance="Check for input validation on document ingestion pipelines and source trustworthiness verification.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Operations Layer",
                    vulnerability_class="LLM06 — Excessive Agency",
                    maturity_criteria={
                        "L1": "No RAG source validation",
                        "L2": "Manual review of RAG data sources",
                        "L3": "Automated source validation with allowlists",
                        "L4": "Content scanning and sanitization pipeline for all RAG sources",
                        "L5": "Real-time RAG source monitoring with anomaly detection and auto-quarantine",
                    },
                ),
                ControlDefinition(
                    control_id="M.DAT.03",
                    title="Vector Database Security",
                    description=(
                        "Secure vector databases against unauthorized access, injection attacks, "
                        "and ensure embedding integrity."
                    ),
                    keywords=[
                        "vector database", "vector store", "embedding security",
                        "chromadb", "pinecone", "weaviate", "milvus", "pgvector",
                    ],
                    regex_patterns=[
                        r"(?i)vector[\s_-]?db[\s_-]?secur",
                        r"(?i)vector[\s_-]?store[\s_-]?access",
                        r"(?i)embedding[\s_-]?integr",
                    ],
                    absence_indicators=[
                        "vector database not secured",
                        "no embedding access controls",
                    ],
                    questions=[
                        Question(
                            question_id="M.DAT.03.Q1",
                            text="Are vector databases secured with authentication, authorization, and encryption?",
                            guidance="Check for access controls, encryption at rest/transit, and injection prevention on vector stores.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.DAT.03.Q2",
                            text="Is the integrity of embeddings verified to prevent poisoned vector injection?",
                            guidance="Look for checksum verification, anomaly detection on embedding distributions.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Operations Layer",
                    vulnerability_class="LLM03 — Training Data Poisoning",
                    maturity_criteria={
                        "L1": "No vector database security controls",
                        "L2": "Basic authentication on vector stores",
                        "L3": "Role-based access controls and encryption for vector databases",
                        "L4": "Automated embedding integrity verification and access auditing",
                        "L5": "Real-time vector anomaly detection with automated remediation",
                    },
                ),
                ControlDefinition(
                    control_id="M.DAT.04",
                    title="Data Pipeline Integrity",
                    description=(
                        "Ensure integrity of all data pipelines feeding AI agents, including "
                        "ETL processes, data transformations, and data delivery mechanisms."
                    ),
                    keywords=[
                        "data pipeline", "ETL", "data integrity", "pipeline security",
                        "data transformation", "data delivery", "data flow",
                    ],
                    regex_patterns=[
                        r"(?i)data[\s_-]?pipeline[\s_-]?integr",
                        r"(?i)ETL[\s_-]?secur",
                        r"(?i)data[\s_-]?flow[\s_-]?valid",
                    ],
                    absence_indicators=[
                        "no data pipeline integrity checks",
                        "ETL not monitored",
                    ],
                    questions=[
                        Question(
                            question_id="M.DAT.04.Q1",
                            text="Are data pipeline integrity checks in place to detect tampering or corruption?",
                            guidance="Look for checksums, schema validation, and monitoring on ETL/data pipelines.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Data Operations Layer",
                    vulnerability_class="Data Integrity",
                    maturity_criteria={
                        "L1": "No data pipeline integrity checks",
                        "L2": "Manual spot-checks on data pipelines",
                        "L3": "Automated schema validation and checksums on pipelines",
                        "L4": "Continuous pipeline monitoring with alerting",
                        "L5": "Self-healing pipelines with automated integrity remediation",
                    },
                ),
                ControlDefinition(
                    control_id="M.DAT.05",
                    title="Data Access Controls",
                    description=(
                        "Enforce least-privilege access controls on all data stores consumed "
                        "or produced by AI agents."
                    ),
                    keywords=[
                        "data access", "access control", "least privilege",
                        "data authorization", "data permissions", "RBAC",
                    ],
                    regex_patterns=[
                        r"(?i)data[\s_-]?access[\s_-]?control",
                        r"(?i)data[\s_-]?authori[sz]",
                        r"(?i)least[\s_-]?privilege[\s_-]?data",
                    ],
                    absence_indicators=[
                        "no data access controls",
                        "open data access",
                    ],
                    questions=[
                        Question(
                            question_id="M.DAT.05.Q1",
                            text="Are data access controls enforced with least-privilege principles for AI agents?",
                            guidance="Check for RBAC/ABAC on data stores, scoped read/write permissions, and access logging.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.DAT.05.Q2",
                            text="Are data access patterns logged and auditable?",
                            guidance="Look for access logs, audit trails, and data access monitoring dashboards.",
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Operations Layer",
                    vulnerability_class="LLM06 — Excessive Agency",
                    maturity_criteria={
                        "L1": "No data access controls for AI agents",
                        "L2": "Basic authentication on data stores",
                        "L3": "Role-based data access with documented policies",
                        "L4": "Automated access control enforcement with audit logging",
                        "L5": "Dynamic, context-aware data access controls with real-time monitoring",
                    },
                ),
            ],
        )

    @staticmethod
    def _agent_core_layer() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="M.AGT",
            title="Agent Core Layer",
            description=(
                "Security of the agent's reasoning engine, planning mechanisms, "
                "memory systems, and context management."
            ),
            goal=(
                "Prevent manipulation of agent reasoning, protect agent memory from "
                "tampering, and ensure safe goal-directed behavior."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "log"],
            controls=[
                ControlDefinition(
                    control_id="M.AGT.01",
                    title="Reasoning Engine Security",
                    description=(
                        "Protect the agent's reasoning engine from prompt injection, "
                        "goal hijacking, and manipulation of chain-of-thought processes."
                    ),
                    keywords=[
                        "reasoning engine", "chain of thought", "prompt injection",
                        "goal hijacking", "reasoning manipulation", "agent reasoning",
                    ],
                    regex_patterns=[
                        r"(?i)reason[\w]*[\s_-]?engine[\s_-]?secur",
                        r"(?i)chain[\s_-]?of[\s_-]?thought[\s_-]?protect",
                        r"(?i)goal[\s_-]?hijack",
                    ],
                    absence_indicators=[
                        "no reasoning engine protection",
                        "prompt injection not addressed",
                    ],
                    questions=[
                        Question(
                            question_id="M.AGT.01.Q1",
                            text="Are there protections against prompt injection and goal hijacking in the reasoning engine?",
                            guidance="Check for input sanitization, system prompt hardening, and reasoning validation.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.AGT.01.Q2",
                            text="Is chain-of-thought reasoning monitored for anomalous patterns?",
                            guidance="Look for reasoning trace logging and anomaly detection on agent thought processes.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Agent Core Layer",
                    vulnerability_class="LLM01 — Prompt Injection",
                    maturity_criteria={
                        "L1": "No reasoning engine security controls",
                        "L2": "Basic input sanitization on agent prompts",
                        "L3": "System prompt hardening with documented threat mitigations",
                        "L4": "Automated reasoning validation with anomaly detection",
                        "L5": "Continuous reasoning monitoring with adaptive defenses",
                    },
                ),
                ControlDefinition(
                    control_id="M.AGT.02",
                    title="Planning & Goal Safety",
                    description=(
                        "Ensure agent planning and goal-setting mechanisms cannot be subverted "
                        "to pursue unintended or harmful objectives."
                    ),
                    keywords=[
                        "planning safety", "goal safety", "agent goals", "agent planning",
                        "objective alignment", "goal validation", "plan verification",
                    ],
                    regex_patterns=[
                        r"(?i)planning[\s_-]?safe",
                        r"(?i)goal[\s_-]?valid",
                        r"(?i)objective[\s_-]?align",
                    ],
                    absence_indicators=[
                        "no goal safety controls",
                        "planning not validated",
                    ],
                    questions=[
                        Question(
                            question_id="M.AGT.02.Q1",
                            text="Are agent goals and plans validated against safety constraints before execution?",
                            guidance="Check for goal validation rules, plan review mechanisms, and safety boundaries.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.AGT.02.Q2",
                            text="Are there guardrails preventing agents from pursuing objectives outside their defined scope?",
                            guidance="Look for scope limitation policies, boundary enforcement, and escalation triggers.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Agent Core Layer",
                    vulnerability_class="LLM06 — Excessive Agency",
                    maturity_criteria={
                        "L1": "No planning or goal safety controls",
                        "L2": "Basic scope limitations documented",
                        "L3": "Automated goal validation with safety constraints",
                        "L4": "Real-time plan monitoring with automatic scope enforcement",
                        "L5": "Adaptive safety boundaries with continuous alignment verification",
                    },
                ),
                ControlDefinition(
                    control_id="M.AGT.03",
                    title="Agent Memory Protection",
                    description=(
                        "Protect agent memory (short-term, long-term, episodic) from "
                        "tampering, poisoning, and unauthorized access."
                    ),
                    keywords=[
                        "agent memory", "memory protection", "memory poisoning",
                        "conversation history", "memory tampering", "memory access",
                    ],
                    regex_patterns=[
                        r"(?i)agent[\s_-]?memory[\s_-]?protect",
                        r"(?i)memory[\s_-]?poison",
                        r"(?i)conversation[\s_-]?history[\s_-]?secur",
                    ],
                    absence_indicators=[
                        "no memory protection",
                        "agent memory not secured",
                    ],
                    questions=[
                        Question(
                            question_id="M.AGT.03.Q1",
                            text="Is agent memory (short-term and long-term) protected against tampering and poisoning?",
                            guidance="Check for memory integrity verification, access controls on memory stores, and poisoning detection.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Agent Core Layer",
                    vulnerability_class="Memory Manipulation",
                    maturity_criteria={
                        "L1": "No agent memory protection",
                        "L2": "Basic access controls on memory stores",
                        "L3": "Memory integrity verification and access logging",
                        "L4": "Automated memory poisoning detection with alerting",
                        "L5": "Continuous memory integrity monitoring with self-healing",
                    },
                ),
                ControlDefinition(
                    control_id="M.AGT.04",
                    title="Context Window Security",
                    description=(
                        "Protect the agent's context window from overflow attacks, context "
                        "manipulation, and ensure context integrity throughout conversations."
                    ),
                    keywords=[
                        "context window", "context overflow", "context manipulation",
                        "token limit", "context poisoning", "context integrity",
                    ],
                    regex_patterns=[
                        r"(?i)context[\s_-]?window[\s_-]?secur",
                        r"(?i)context[\s_-]?overflow",
                        r"(?i)token[\s_-]?limit[\s_-]?enforce",
                    ],
                    absence_indicators=[
                        "no context window protection",
                        "context overflow not addressed",
                    ],
                    questions=[
                        Question(
                            question_id="M.AGT.04.Q1",
                            text="Are context window limits enforced to prevent overflow and manipulation attacks?",
                            guidance="Check for token limits, context truncation policies, and overflow detection.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.AGT.04.Q2",
                            text="Is context integrity maintained across multi-turn agent interactions?",
                            guidance="Look for context validation, conversation state integrity checks, and context isolation.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=0.9,
                    architecture_layer="Agent Core Layer",
                    vulnerability_class="LLM01 — Prompt Injection",
                    maturity_criteria={
                        "L1": "No context window security controls",
                        "L2": "Basic token limits configured",
                        "L3": "Context validation and overflow detection implemented",
                        "L4": "Automated context integrity monitoring",
                        "L5": "Adaptive context management with real-time threat detection",
                    },
                ),
            ],
        )

    @staticmethod
    def _tool_integration_layer() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="M.TOL",
            title="Tool Integration Layer",
            description=(
                "Security of tool integrations including MCP servers, function calling, "
                "and external service connections."
            ),
            goal=(
                "Ensure tools are authenticated, authorized, validated, and their results "
                "sanitized before agent consumption."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="M.TOL.01",
                    title="MCP Server Authentication",
                    description=(
                        "Authenticate MCP servers and tool providers before allowing agent "
                        "connections, preventing man-in-the-middle and impersonation attacks."
                    ),
                    keywords=[
                        "MCP authentication", "MCP server", "tool authentication",
                        "server identity", "tool provider", "MCP security",
                    ],
                    regex_patterns=[
                        r"(?i)MCP[\s_-]?server[\s_-]?auth",
                        r"(?i)tool[\s_-]?provider[\s_-]?auth",
                        r"(?i)MCP[\s_-]?secur",
                    ],
                    absence_indicators=[
                        "MCP servers not authenticated",
                        "no tool provider verification",
                    ],
                    questions=[
                        Question(
                            question_id="M.TOL.01.Q1",
                            text="Are MCP servers and tool providers authenticated before agent connections?",
                            guidance="Check for mTLS, API key management, OAuth flows for MCP/tool connections.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.TOL.01.Q2",
                            text="Is there a process for verifying and registering trusted tool providers?",
                            guidance="Look for tool provider allowlists, certificate pinning, and registration workflows.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="Tool Poisoning",
                    maturity_criteria={
                        "L1": "No MCP server authentication",
                        "L2": "Basic API key authentication for tool servers",
                        "L3": "mTLS and certificate-based authentication for all tool servers",
                        "L4": "Automated tool provider verification with trust chain validation",
                        "L5": "Zero-trust tool authentication with continuous verification",
                    },
                ),
                ControlDefinition(
                    control_id="M.TOL.02",
                    title="Tool Schema Validation",
                    description=(
                        "Validate tool schemas and API contracts before allowing agent invocation "
                        "to prevent schema poisoning and rug-pull attacks."
                    ),
                    keywords=[
                        "tool schema", "schema validation", "API contract",
                        "tool definition", "schema poisoning", "rug pull",
                    ],
                    regex_patterns=[
                        r"(?i)tool[\s_-]?schema[\s_-]?valid",
                        r"(?i)schema[\s_-]?poison",
                        r"(?i)API[\s_-]?contract[\s_-]?valid",
                    ],
                    absence_indicators=[
                        "tool schemas not validated",
                        "no schema verification",
                    ],
                    questions=[
                        Question(
                            question_id="M.TOL.02.Q1",
                            text="Are tool schemas and API contracts validated before and during agent use?",
                            guidance="Check for schema pinning, version control, and change detection on tool definitions.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="Tool Poisoning",
                    maturity_criteria={
                        "L1": "No tool schema validation",
                        "L2": "Manual review of tool schemas",
                        "L3": "Automated schema validation with version pinning",
                        "L4": "Real-time schema change detection with automatic blocking",
                        "L5": "Continuous schema integrity monitoring with drift alerting",
                    },
                ),
                ControlDefinition(
                    control_id="M.TOL.03",
                    title="Function Call Authorization",
                    description=(
                        "Authorize function calls from agents based on context, user permissions, "
                        "and defined policies to prevent unauthorized actions."
                    ),
                    keywords=[
                        "function call", "tool authorization", "call authorization",
                        "tool permissions", "function permissions", "tool policy",
                    ],
                    regex_patterns=[
                        r"(?i)function[\s_-]?call[\s_-]?auth",
                        r"(?i)tool[\s_-]?authori[sz]",
                        r"(?i)tool[\s_-]?permission",
                    ],
                    absence_indicators=[
                        "no function call authorization",
                        "unrestricted tool access",
                    ],
                    questions=[
                        Question(
                            question_id="M.TOL.03.Q1",
                            text="Are agent function calls authorized based on user context and defined policies?",
                            guidance="Check for per-user tool permissions, contextual authorization rules, and policy enforcement.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.TOL.03.Q2",
                            text="Can function call permissions be dynamically scoped based on the task at hand?",
                            guidance="Look for dynamic permission scoping, just-in-time access, and task-based authorization.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="LLM06 — Excessive Agency",
                    maturity_criteria={
                        "L1": "No function call authorization",
                        "L2": "Static tool allowlists per agent",
                        "L3": "Role-based function call authorization with logging",
                        "L4": "Dynamic, context-aware authorization with policy engine",
                        "L5": "Adaptive authorization with risk-based decision making",
                    },
                ),
                ControlDefinition(
                    control_id="M.TOL.04",
                    title="Tool Result Sanitization",
                    description=(
                        "Sanitize and validate all tool results before they are consumed "
                        "by the agent to prevent indirect prompt injection and data poisoning."
                    ),
                    keywords=[
                        "tool result", "result sanitization", "output validation",
                        "indirect injection", "tool output", "result filtering",
                    ],
                    regex_patterns=[
                        r"(?i)tool[\s_-]?result[\s_-]?saniti",
                        r"(?i)indirect[\s_-]?(?:prompt[\s_-]?)?inject",
                        r"(?i)tool[\s_-]?output[\s_-]?valid",
                    ],
                    absence_indicators=[
                        "tool results not sanitized",
                        "no indirect injection protection",
                    ],
                    questions=[
                        Question(
                            question_id="M.TOL.04.Q1",
                            text="Are tool results sanitized and validated before being consumed by the agent?",
                            guidance="Check for output filtering, content scanning, and indirect injection detection on tool results.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.TOL.04.Q2",
                            text="Is there protection against indirect prompt injection via tool results?",
                            guidance="Look for instruction detection in tool outputs, content boundary enforcement, and taint tracking.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="LLM01 — Prompt Injection",
                    maturity_criteria={
                        "L1": "No tool result sanitization",
                        "L2": "Basic output length and format validation",
                        "L3": "Content scanning and instruction detection on tool results",
                        "L4": "Automated taint tracking with injection detection",
                        "L5": "Real-time adaptive result sanitization with ML-based detection",
                    },
                ),
                ControlDefinition(
                    control_id="M.TOL.05",
                    title="Tool Scope Limitation",
                    description=(
                        "Limit the scope and capabilities of tools available to agents, "
                        "enforcing least-privilege on tool access."
                    ),
                    keywords=[
                        "tool scope", "tool limitation", "tool allowlist",
                        "tool restriction", "least privilege", "capability restriction",
                    ],
                    regex_patterns=[
                        r"(?i)tool[\s_-]?scope[\s_-]?limit",
                        r"(?i)tool[\s_-]?allowlist",
                        r"(?i)tool[\s_-]?restrict",
                    ],
                    absence_indicators=[
                        "tools not scoped",
                        "no tool restrictions",
                        "unrestricted tool access",
                    ],
                    questions=[
                        Question(
                            question_id="M.TOL.05.Q1",
                            text="Are tools available to agents limited to the minimum required for their tasks?",
                            guidance="Check for tool allowlists, capability restrictions, and scope limitation policies.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=0.9,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="LLM06 — Excessive Agency",
                    maturity_criteria={
                        "L1": "No tool scope limitations",
                        "L2": "Manual tool selection for agents",
                        "L3": "Documented tool allowlists per agent role",
                        "L4": "Automated tool scope enforcement with policy engine",
                        "L5": "Dynamic tool scoping based on task context and risk level",
                    },
                ),
            ],
        )

    @staticmethod
    def _access_control_layer() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="M.ACL",
            title="Access Control Layer",
            description=(
                "Identity and access management for AI agents, including authentication, "
                "authorization, credential management, and delegation."
            ),
            goal=(
                "Ensure agents operate under well-defined identities with least-privilege "
                "access and auditable delegation chains."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "log"],
            controls=[
                ControlDefinition(
                    control_id="M.ACL.01",
                    title="Agent Identity Management",
                    description=(
                        "Provision and manage unique identities for AI agents, enabling "
                        "attribution, auditing, and access control."
                    ),
                    keywords=[
                        "agent identity", "agent ID", "machine identity",
                        "service account", "agent provisioning", "identity management",
                    ],
                    regex_patterns=[
                        r"(?i)agent[\s_-]?identity",
                        r"(?i)machine[\s_-]?identity",
                        r"(?i)agent[\s_-]?service[\s_-]?account",
                    ],
                    absence_indicators=[
                        "no agent identity management",
                        "agents share identities",
                    ],
                    questions=[
                        Question(
                            question_id="M.ACL.01.Q1",
                            text="Do AI agents have unique, managed identities for attribution and access control?",
                            guidance="Check for agent identity provisioning, unique service accounts, and identity lifecycle management.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.ACL.01.Q2",
                            text="Is there an identity lifecycle process (creation, rotation, revocation) for agents?",
                            guidance="Look for identity provisioning workflows, credential rotation, and decommissioning procedures.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Access Control Layer",
                    vulnerability_class="Identity & Access",
                    maturity_criteria={
                        "L1": "Agents share identities or use default credentials",
                        "L2": "Unique agent identities provisioned manually",
                        "L3": "Documented identity lifecycle with rotation policies",
                        "L4": "Automated identity provisioning and rotation",
                        "L5": "Dynamic identity management integrated with zero-trust architecture",
                    },
                ),
                ControlDefinition(
                    control_id="M.ACL.02",
                    title="RBAC/ABAC for Agents",
                    description=(
                        "Implement role-based or attribute-based access controls for AI agents "
                        "to enforce appropriate permissions."
                    ),
                    keywords=[
                        "RBAC", "ABAC", "role-based", "attribute-based",
                        "agent permissions", "agent roles", "access policy",
                    ],
                    regex_patterns=[
                        r"(?i)RBAC[\s_-]?(?:for[\s_-]?)?agent",
                        r"(?i)ABAC[\s_-]?(?:for[\s_-]?)?agent",
                        r"(?i)agent[\s_-]?role[\s_-]?based",
                    ],
                    absence_indicators=[
                        "no RBAC for agents",
                        "no role-based access for AI",
                    ],
                    questions=[
                        Question(
                            question_id="M.ACL.02.Q1",
                            text="Are RBAC or ABAC controls implemented for AI agent access decisions?",
                            guidance="Check for role definitions, attribute-based policies, and permission enforcement.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Access Control Layer",
                    vulnerability_class="Identity & Access",
                    maturity_criteria={
                        "L1": "No role-based access for agents",
                        "L2": "Basic static role assignments",
                        "L3": "Documented RBAC/ABAC policies with regular reviews",
                        "L4": "Policy-as-code with automated enforcement",
                        "L5": "Dynamic, context-aware access decisions with continuous evaluation",
                    },
                ),
                ControlDefinition(
                    control_id="M.ACL.03",
                    title="Token & Credential Management",
                    description=(
                        "Securely manage tokens, API keys, and credentials used by AI agents, "
                        "including storage, rotation, and revocation."
                    ),
                    keywords=[
                        "token management", "credential management", "API key",
                        "secret management", "vault", "key rotation", "credential storage",
                    ],
                    regex_patterns=[
                        r"(?i)agent[\s_-]?token[\s_-]?manag",
                        r"(?i)credential[\s_-]?(?:manag|rotat|vault)",
                        r"(?i)secret[\s_-]?(?:manag|vault|store)",
                    ],
                    absence_indicators=[
                        "credentials hardcoded",
                        "no secret management",
                        "API keys in code",
                    ],
                    questions=[
                        Question(
                            question_id="M.ACL.03.Q1",
                            text="Are agent credentials stored securely using a secrets management solution?",
                            guidance="Check for vault integration, encrypted credential storage, and no hardcoded secrets.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.ACL.03.Q2",
                            text="Are agent tokens and credentials rotated regularly and revocable?",
                            guidance="Look for rotation schedules, revocation procedures, and short-lived token usage.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Access Control Layer",
                    vulnerability_class="Credential Management",
                    maturity_criteria={
                        "L1": "Credentials hardcoded or stored in plaintext",
                        "L2": "Basic encrypted credential storage",
                        "L3": "Secrets vault with documented rotation policy",
                        "L4": "Automated credential rotation with short-lived tokens",
                        "L5": "Dynamic credential issuance with just-in-time access and automatic revocation",
                    },
                ),
                ControlDefinition(
                    control_id="M.ACL.04",
                    title="Least Privilege Enforcement",
                    description=(
                        "Enforce least-privilege principles for all agent operations, "
                        "ensuring agents only have permissions necessary for their current task."
                    ),
                    keywords=[
                        "least privilege", "minimal permissions", "privilege escalation",
                        "permission scoping", "just in time", "JIT access",
                    ],
                    regex_patterns=[
                        r"(?i)least[\s_-]?privilege[\s_-]?(?:enforce|agent)",
                        r"(?i)privilege[\s_-]?escalat",
                        r"(?i)JIT[\s_-]?access",
                    ],
                    absence_indicators=[
                        "agents have excessive permissions",
                        "no least privilege",
                        "overprivileged agents",
                    ],
                    questions=[
                        Question(
                            question_id="M.ACL.04.Q1",
                            text="Are agent permissions scoped to the minimum required for each task?",
                            guidance="Check for task-based permission scoping, regular permission audits, and privilege escalation detection.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.ACL.04.Q2",
                            text="Is privilege escalation detected and prevented for AI agents?",
                            guidance="Look for escalation detection rules, permission boundary enforcement, and alerting.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Access Control Layer",
                    vulnerability_class="LLM06 — Excessive Agency",
                    maturity_criteria={
                        "L1": "Agents have broad, static permissions",
                        "L2": "Permissions manually scoped per agent",
                        "L3": "Documented least-privilege policy with regular audits",
                        "L4": "Automated permission scoping with escalation detection",
                        "L5": "Dynamic just-in-time permissions with continuous evaluation",
                    },
                ),
                ControlDefinition(
                    control_id="M.ACL.05",
                    title="Delegation Controls",
                    description=(
                        "Control and audit delegation chains when agents invoke other agents "
                        "or delegate tasks, preventing unauthorized delegation."
                    ),
                    keywords=[
                        "delegation", "agent delegation", "sub-agent", "agent chain",
                        "multi-agent", "delegation chain", "task delegation",
                    ],
                    regex_patterns=[
                        r"(?i)agent[\s_-]?delegat",
                        r"(?i)delegation[\s_-]?chain",
                        r"(?i)sub[\s_-]?agent[\s_-]?(?:control|auth)",
                    ],
                    absence_indicators=[
                        "no delegation controls",
                        "unrestricted agent delegation",
                    ],
                    questions=[
                        Question(
                            question_id="M.ACL.05.Q1",
                            text="Are delegation chains between agents controlled, limited, and auditable?",
                            guidance="Check for delegation policies, chain depth limits, and audit trails for multi-agent delegation.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=0.9,
                    architecture_layer="Access Control Layer",
                    vulnerability_class="Multi-Agent Security",
                    maturity_criteria={
                        "L1": "No delegation controls between agents",
                        "L2": "Basic delegation logging",
                        "L3": "Documented delegation policies with chain depth limits",
                        "L4": "Automated delegation enforcement with audit trails",
                        "L5": "Dynamic delegation controls with risk-based approval workflows",
                    },
                ),
            ],
        )

    @staticmethod
    def _deployment_layer() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="M.DPL",
            title="Deployment Layer",
            description=(
                "Security of the deployment environment for AI agents, including "
                "containerization, runtime environment, API gateways, and CI/CD pipelines."
            ),
            goal=(
                "Ensure AI agents run in secure, isolated environments with controlled "
                "deployment pipelines and protected API surfaces."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log", "diagram"],
            controls=[
                ControlDefinition(
                    control_id="M.DPL.01",
                    title="Container/Sandbox Isolation",
                    description=(
                        "Run AI agents in isolated containers or sandboxes to prevent "
                        "lateral movement and contain potential compromises."
                    ),
                    keywords=[
                        "container isolation", "sandbox", "Docker", "Kubernetes",
                        "microVM", "gVisor", "Firecracker", "agent isolation",
                    ],
                    regex_patterns=[
                        r"(?i)container[\s_-]?isolat",
                        r"(?i)sandbox[\s_-]?(?:agent|AI|isolat)",
                        r"(?i)(?:gVisor|Firecracker|microVM)",
                    ],
                    absence_indicators=[
                        "no container isolation",
                        "agents not sandboxed",
                    ],
                    questions=[
                        Question(
                            question_id="M.DPL.01.Q1",
                            text="Are AI agents deployed in isolated containers or sandboxes?",
                            guidance="Check for container orchestration, sandbox configurations, and isolation policies.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.DPL.01.Q2",
                            text="Are container images hardened and regularly scanned for vulnerabilities?",
                            guidance="Look for image scanning, minimal base images, and CIS benchmark compliance.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Deployment Layer",
                    vulnerability_class="Infrastructure",
                    maturity_criteria={
                        "L1": "Agents run on shared hosts without isolation",
                        "L2": "Basic container isolation for agents",
                        "L3": "Hardened containers with security scanning",
                        "L4": "MicroVM or gVisor-level isolation with automated hardening",
                        "L5": "Dynamic isolation with adaptive security boundaries",
                    },
                ),
                ControlDefinition(
                    control_id="M.DPL.02",
                    title="Runtime Environment Security",
                    description=(
                        "Secure the runtime environment including OS hardening, dependency "
                        "management, and runtime protection mechanisms."
                    ),
                    keywords=[
                        "runtime security", "OS hardening", "dependency management",
                        "runtime protection", "RASP", "system hardening",
                    ],
                    regex_patterns=[
                        r"(?i)runtime[\s_-]?(?:environment[\s_-]?)?secur",
                        r"(?i)OS[\s_-]?harden",
                        r"(?i)RASP",
                    ],
                    absence_indicators=[
                        "no runtime hardening",
                        "default OS configuration",
                    ],
                    questions=[
                        Question(
                            question_id="M.DPL.02.Q1",
                            text="Is the runtime environment hardened with security best practices?",
                            guidance="Check for OS hardening, dependency pinning, vulnerability scanning, and RASP.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Deployment Layer",
                    vulnerability_class="Infrastructure",
                    maturity_criteria={
                        "L1": "Default runtime configuration",
                        "L2": "Basic OS hardening applied",
                        "L3": "Documented hardening baseline with dependency pinning",
                        "L4": "Automated compliance scanning with runtime protection",
                        "L5": "Continuous runtime security posture management",
                    },
                ),
                ControlDefinition(
                    control_id="M.DPL.03",
                    title="API Gateway Controls",
                    description=(
                        "Secure API gateway endpoints used by AI agents with rate limiting, "
                        "authentication, input validation, and threat protection."
                    ),
                    keywords=[
                        "API gateway", "rate limiting", "API security",
                        "throttling", "API authentication", "WAF",
                    ],
                    regex_patterns=[
                        r"(?i)API[\s_-]?gateway[\s_-]?(?:secur|control)",
                        r"(?i)rate[\s_-]?limit[\w]*[\s_-]?(?:API|agent)",
                        r"(?i)API[\s_-]?(?:auth|throttl)",
                    ],
                    absence_indicators=[
                        "no API gateway protection",
                        "no rate limiting",
                    ],
                    questions=[
                        Question(
                            question_id="M.DPL.03.Q1",
                            text="Are API endpoints for AI agents protected with gateway controls including rate limiting?",
                            guidance="Check for API gateway configuration, rate limits, authentication, and WAF rules.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.DPL.03.Q2",
                            text="Is API input validated and sanitized at the gateway level?",
                            guidance="Look for request validation, payload inspection, and schema enforcement at the gateway.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Deployment Layer",
                    vulnerability_class="API Security",
                    maturity_criteria={
                        "L1": "No API gateway controls",
                        "L2": "Basic rate limiting on API endpoints",
                        "L3": "Full API gateway with authentication, validation, and rate limiting",
                        "L4": "Automated threat detection and adaptive rate limiting",
                        "L5": "AI-aware API gateway with behavioral analysis and dynamic controls",
                    },
                ),
                ControlDefinition(
                    control_id="M.DPL.04",
                    title="Deployment Pipeline Security",
                    description=(
                        "Secure the CI/CD pipeline for deploying AI agents, including "
                        "artifact signing, pipeline integrity, and deployment approvals."
                    ),
                    keywords=[
                        "deployment pipeline", "CI/CD", "pipeline security",
                        "artifact signing", "deployment approval", "SLSA",
                    ],
                    regex_patterns=[
                        r"(?i)deployment[\s_-]?pipeline[\s_-]?secur",
                        r"(?i)CI[\s/_-]?CD[\s_-]?(?:secur|protect)",
                        r"(?i)artifact[\s_-]?sign",
                    ],
                    absence_indicators=[
                        "no pipeline security",
                        "no deployment approvals",
                    ],
                    questions=[
                        Question(
                            question_id="M.DPL.04.Q1",
                            text="Is the deployment pipeline for AI agents secured with integrity checks and approval gates?",
                            guidance="Check for CI/CD security, artifact signing, deployment approvals, and SLSA compliance.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Deployment Layer",
                    vulnerability_class="Supply Chain",
                    maturity_criteria={
                        "L1": "No deployment pipeline security",
                        "L2": "Basic CI/CD with manual deployments",
                        "L3": "Automated pipeline with artifact signing and approval gates",
                        "L4": "SLSA Level 3+ compliance with automated security checks",
                        "L5": "Fully attested, reproducible deployment pipeline with provenance tracking",
                    },
                ),
            ],
        )

    @staticmethod
    def _observability_layer() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="M.OBS",
            title="Observability Layer",
            description=(
                "Logging, monitoring, anomaly detection, and audit capabilities "
                "specific to AI agent operations."
            ),
            goal=(
                "Achieve comprehensive visibility into agent behavior with complete "
                "audit trails and real-time anomaly detection."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["log", "config", "policy", "diagram"],
            controls=[
                ControlDefinition(
                    control_id="M.OBS.01",
                    title="AI-Specific Logging",
                    description=(
                        "Implement comprehensive logging of AI agent actions including "
                        "prompts, tool calls, decisions, and outputs."
                    ),
                    keywords=[
                        "AI logging", "agent logging", "prompt logging",
                        "tool call logging", "decision logging", "LLM observability",
                    ],
                    regex_patterns=[
                        r"(?i)AI[\s_-]?(?:specific[\s_-]?)?log",
                        r"(?i)agent[\s_-]?(?:action[\s_-]?)?log",
                        r"(?i)prompt[\s_-]?log",
                        r"(?i)tool[\s_-]?call[\s_-]?log",
                    ],
                    absence_indicators=[
                        "no AI-specific logging",
                        "agent actions not logged",
                    ],
                    questions=[
                        Question(
                            question_id="M.OBS.01.Q1",
                            text="Are AI agent actions comprehensively logged including prompts, tool calls, and decisions?",
                            guidance="Check for structured logging of all agent interactions, tool invocations, and reasoning traces.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.OBS.01.Q2",
                            text="Are logs stored securely with appropriate retention and tamper protection?",
                            guidance="Look for immutable log storage, encryption, access controls, and retention policies.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Observability Layer",
                    vulnerability_class="Monitoring & Detection",
                    maturity_criteria={
                        "L1": "No AI-specific logging",
                        "L2": "Basic application-level logging",
                        "L3": "Structured AI-specific logging with prompt and tool call capture",
                        "L4": "Centralized log aggregation with search and correlation",
                        "L5": "Real-time log analysis with ML-based insight generation",
                    },
                ),
                ControlDefinition(
                    control_id="M.OBS.02",
                    title="Anomaly Detection",
                    description=(
                        "Detect anomalous agent behavior including unusual tool usage patterns, "
                        "output deviations, and resource consumption spikes."
                    ),
                    keywords=[
                        "anomaly detection", "behavioral analysis", "unusual activity",
                        "agent anomaly", "deviation detection", "behavioral baseline",
                    ],
                    regex_patterns=[
                        r"(?i)anomaly[\s_-]?detect[\w]*[\s_-]?(?:agent|AI)?",
                        r"(?i)behavio[\w]*[\s_-]?analys",
                        r"(?i)agent[\s_-]?anomal",
                    ],
                    absence_indicators=[
                        "no anomaly detection",
                        "no behavioral monitoring",
                    ],
                    questions=[
                        Question(
                            question_id="M.OBS.02.Q1",
                            text="Is anomaly detection implemented for AI agent behavior?",
                            guidance="Check for behavioral baselines, statistical anomaly detection, and ML-based monitoring.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.OBS.02.Q2",
                            text="Are anomaly detection rules tuned for AI-specific threat patterns?",
                            guidance="Look for prompt injection detection, tool abuse patterns, and output deviation rules.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Observability Layer",
                    vulnerability_class="Monitoring & Detection",
                    maturity_criteria={
                        "L1": "No anomaly detection for AI agents",
                        "L2": "Basic threshold-based alerts",
                        "L3": "Statistical anomaly detection with AI-specific rules",
                        "L4": "ML-based behavioral analysis with automated response",
                        "L5": "Adaptive anomaly detection with self-tuning baselines",
                    },
                ),
                ControlDefinition(
                    control_id="M.OBS.03",
                    title="Audit Trail Completeness",
                    description=(
                        "Maintain complete, tamper-proof audit trails of all agent actions "
                        "sufficient for forensic investigation and compliance."
                    ),
                    keywords=[
                        "audit trail", "audit log", "forensic", "tamper-proof",
                        "compliance logging", "accountability", "traceability",
                    ],
                    regex_patterns=[
                        r"(?i)audit[\s_-]?trail[\s_-]?complet",
                        r"(?i)tamper[\s_-]?proof[\s_-]?(?:log|audit)",
                        r"(?i)forensic[\s_-]?(?:log|trail|investigat)",
                    ],
                    absence_indicators=[
                        "incomplete audit trails",
                        "no forensic logging",
                    ],
                    questions=[
                        Question(
                            question_id="M.OBS.03.Q1",
                            text="Are audit trails complete and tamper-proof for all agent actions?",
                            guidance="Check for immutable logs, complete action capture, and forensic readiness.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="M.OBS.03.Q2",
                            text="Can agent actions be fully reconstructed from audit trails for forensic investigation?",
                            guidance="Look for sufficient log detail, correlation IDs, and replay capability.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Observability Layer",
                    vulnerability_class="Monitoring & Detection",
                    maturity_criteria={
                        "L1": "No audit trail for agent actions",
                        "L2": "Partial logging of agent actions",
                        "L3": "Complete audit trails with tamper protection",
                        "L4": "Centralized audit with correlation and automated compliance reporting",
                        "L5": "Real-time audit analytics with predictive compliance monitoring",
                    },
                ),
                ControlDefinition(
                    control_id="M.OBS.04",
                    title="Real-Time Monitoring & Alerting",
                    description=(
                        "Implement real-time monitoring and alerting for AI agent operations "
                        "with appropriate escalation procedures."
                    ),
                    keywords=[
                        "real-time monitoring", "alerting", "SIEM", "SOC",
                        "incident detection", "escalation", "dashboard",
                    ],
                    regex_patterns=[
                        r"(?i)real[\s_-]?time[\s_-]?monitor[\w]*[\s_-]?(?:AI|agent)?",
                        r"(?i)AI[\s_-]?(?:agent[\s_-]?)?alert",
                        r"(?i)SIEM[\s_-]?(?:integrat|AI)",
                    ],
                    absence_indicators=[
                        "no real-time monitoring",
                        "no alerting for AI agents",
                    ],
                    questions=[
                        Question(
                            question_id="M.OBS.04.Q1",
                            text="Is real-time monitoring and alerting implemented for AI agent operations?",
                            guidance="Check for monitoring dashboards, alert rules, SIEM integration, and escalation procedures.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=0.9,
                    architecture_layer="Observability Layer",
                    vulnerability_class="Monitoring & Detection",
                    maturity_criteria={
                        "L1": "No real-time monitoring for AI agents",
                        "L2": "Basic health check monitoring",
                        "L3": "Real-time monitoring with AI-specific alert rules",
                        "L4": "SIEM-integrated monitoring with automated triage",
                        "L5": "Predictive monitoring with automated incident response",
                    },
                ),
            ],
        )

    def get_requirements(self) -> List[RequirementDefinition]:
        return [
            self._foundation_model_layer(),
            self._data_operations_layer(),
            self._agent_core_layer(),
            self._tool_integration_layer(),
            self._access_control_layer(),
            self._deployment_layer(),
            self._observability_layer(),
        ]
