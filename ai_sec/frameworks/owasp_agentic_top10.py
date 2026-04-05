"""
OWASP Top 10 for Agentic Applications (2026) — Framework Plugin.

Covers the ten most critical risks in agentic AI systems that use tool calling,
multi-agent architectures, MCP (Model Context Protocol), and autonomous delegation.

Reference: https://owasp.org/www-project-top-10-for-agentic-applications/
"""

from typing import List

from ..models import FrameworkId, RiskLevel
from .base import FrameworkPlugin, RequirementDefinition, ControlDefinition, Question


class OWASPAgenticTop10Framework(FrameworkPlugin):

    @property
    def framework_id(self) -> FrameworkId:
        return FrameworkId.OWASP_AGENTIC

    @property
    def framework_name(self) -> str:
        return "OWASP Top 10 for Agentic Applications"

    @property
    def framework_version(self) -> str:
        return "2026"

    # ------------------------------------------------------------------
    # Requirements
    # ------------------------------------------------------------------

    def get_requirements(self) -> List[RequirementDefinition]:
        return [
            self._agt01_excessive_agency_permissions(),
            self._agt02_agent_identity_spoofing(),
            self._agt03_tool_function_poisoning(),
            self._agt04_cascading_hallucinations(),
            self._agt05_memory_poisoning(),
            self._agt06_insecure_agent_communication(),
            self._agt07_mcp_tool_abuse(),
            self._agt08_uncontrolled_delegation(),
            self._agt09_agent_denial_of_service(),
            self._agt10_lack_of_human_oversight(),
        ]

    # ==================================================================
    # AGT01 — Excessive Agency & Permissions
    # ==================================================================

    @staticmethod
    def _agt01_excessive_agency_permissions() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AGT01",
            title="Excessive Agency & Permissions",
            description=(
                "Agentic AI systems granted excessive permissions, tool access, or "
                "autonomy can perform harmful actions beyond their intended scope. "
                "This is amplified in multi-agent systems where agents may inherit "
                "or escalate privileges."
            ),
            goal=(
                "Enforce least privilege across all agentic systems, limit tool access "
                "to defined scopes, and prevent privilege escalation between agents."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "log"],
            controls=[
                ControlDefinition(
                    control_id="AGT01-C1",
                    title="Least Privilege Enforcement",
                    description=(
                        "Enforce the principle of least privilege for all AI agents, "
                        "ensuring each agent has only the minimum permissions required "
                        "to complete its assigned task."
                    ),
                    keywords=[
                        "least privilege", "agent permissions", "minimal access",
                        "agentic security", "agent scope", "permission boundary",
                        "tool calling permissions", "function calling restrictions",
                        "multi-agent permissions", "agent authorization",
                    ],
                    regex_patterns=[
                        r"(?i)least[_\s-]?privilege.*agent",
                        r"(?i)agent[_\s-]?permission",
                        r"(?i)agent[_\s-]?scope",
                        r"(?i)tool[_\s-]?calling[_\s-]?permission",
                    ],
                    absence_indicators=[
                        "agents have unrestricted access",
                        "no agent permission boundaries",
                        "no least privilege for agents",
                    ],
                    questions=[
                        Question(
                            question_id="AGT01-Q1",
                            text=(
                                "Are AI agents restricted to the minimum set of tools "
                                "and permissions required for their tasks?"
                            ),
                            guidance=(
                                "Verify per-agent permission policies, tool allowlists, "
                                "and deny-by-default configurations."
                            ),
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT01-Q2",
                            text="Are agent permissions regularly reviewed and pruned?",
                            guidance=(
                                "Check for periodic access reviews, unused permission "
                                "detection, and automated pruning."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT01",
                    maturity_criteria={
                        "L1": "No agent permission controls.",
                        "L2": "Basic role assignment for agents.",
                        "L3": "Per-agent tool allowlists with deny-by-default.",
                        "L4": "Dynamic permission adjustment based on task context.",
                        "L5": "Automated least-privilege analysis with continuous enforcement.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT01-C2",
                    title="Permission Boundaries",
                    description=(
                        "Define and enforce explicit permission boundaries that "
                        "agents cannot cross, including data access limits, system "
                        "operation restrictions, and network boundaries."
                    ),
                    keywords=[
                        "permission boundary", "agent boundary", "access boundary",
                        "agentic containment", "agent sandbox", "isolation",
                        "agent network boundary", "data access boundary",
                        "MCP permission", "model context protocol scope",
                    ],
                    regex_patterns=[
                        r"(?i)permission[_\s-]?boundar",
                        r"(?i)agent[_\s-]?boundar",
                        r"(?i)agent[_\s-]?sandbox",
                        r"(?i)agentic[_\s-]?containment",
                    ],
                    absence_indicators=[
                        "no agent boundaries defined",
                        "no permission boundaries for agents",
                    ],
                    questions=[
                        Question(
                            question_id="AGT01-Q3",
                            text="Are explicit permission boundaries defined and enforced for each agent?",
                            guidance="Verify boundary definitions for data, network, and system operations.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT01",
                    maturity_criteria={
                        "L1": "No permission boundaries.",
                        "L2": "Documented boundary definitions.",
                        "L3": "Enforced boundaries with runtime checks.",
                        "L4": "Dynamic boundary adjustment with monitoring.",
                        "L5": "Automated boundary optimization and testing.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT01-C3",
                    title="Dynamic Scope Reduction",
                    description=(
                        "Dynamically reduce agent scope and permissions based on "
                        "task progress, risk signals, and behavioral analysis."
                    ),
                    keywords=[
                        "dynamic scope", "scope reduction", "adaptive permissions",
                        "progressive authorization", "context-aware permissions",
                        "agent scope narrowing", "permission lifecycle",
                        "just-in-time access", "agentic JIT",
                    ],
                    regex_patterns=[
                        r"(?i)dynamic[_\s-]?scope",
                        r"(?i)scope[_\s-]?reduct",
                        r"(?i)adaptive[_\s-]?permission",
                        r"(?i)just[_\s-]?in[_\s-]?time[_\s-]?access",
                    ],
                    absence_indicators=[
                        "no dynamic scope adjustment",
                        "static permissions throughout agent lifecycle",
                    ],
                    questions=[
                        Question(
                            question_id="AGT01-Q4",
                            text="Can agent permissions be dynamically reduced based on task progress or risk signals?",
                            guidance="Look for JIT access patterns, progressive authorization, and scope narrowing.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT01",
                    maturity_criteria={
                        "L1": "Static permissions for all agents.",
                        "L2": "Manual scope adjustment on request.",
                        "L3": "Task-based permission scoping.",
                        "L4": "Dynamic permission reduction based on risk signals.",
                        "L5": "AI-driven scope optimization with continuous learning.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT01-C4",
                    title="Privilege Escalation Prevention",
                    description=(
                        "Prevent agents from escalating their own privileges through "
                        "tool chaining, delegation, or manipulation of other agents."
                    ),
                    keywords=[
                        "privilege escalation", "permission escalation",
                        "agent escalation", "tool chaining exploit",
                        "multi-agent escalation", "delegation exploit",
                        "agent privilege", "escalation prevention",
                    ],
                    regex_patterns=[
                        r"(?i)privilege[_\s-]?escalat",
                        r"(?i)permission[_\s-]?escalat",
                        r"(?i)agent[_\s-]?escalat",
                        r"(?i)escalation[_\s-]?prevent",
                    ],
                    absence_indicators=[
                        "no privilege escalation controls",
                        "agents can escalate own permissions",
                    ],
                    questions=[
                        Question(
                            question_id="AGT01-Q5",
                            text="Are controls in place to prevent agents from escalating their own privileges?",
                            guidance=(
                                "Verify privilege escalation detection, tool chain analysis, "
                                "and cross-agent permission inheritance controls."
                            ),
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT01-Q6",
                            text="Is tool chaining analyzed for potential privilege escalation paths?",
                            guidance="Check for chain analysis, transitive permission checks, and escalation alerts.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT01",
                    maturity_criteria={
                        "L1": "No escalation prevention.",
                        "L2": "Basic role separation between agents.",
                        "L3": "Tool chain analysis for escalation paths.",
                        "L4": "Runtime escalation detection with blocking.",
                        "L5": "Automated escalation path discovery and remediation.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AGT02 — Agent Identity Spoofing
    # ==================================================================

    @staticmethod
    def _agt02_agent_identity_spoofing() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AGT02",
            title="Agent Identity Spoofing",
            description=(
                "Agent identity spoofing occurs when a malicious actor or rogue agent "
                "impersonates a legitimate agent to gain unauthorized access, execute "
                "privileged actions, or inject malicious instructions."
            ),
            goal=(
                "Ensure strong agent authentication and identity verification to "
                "prevent impersonation and unauthorized agent activity."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="AGT02-C1",
                    title="Agent Authentication",
                    description=(
                        "Implement strong authentication mechanisms for all AI agents, "
                        "ensuring each agent has a unique cryptographic identity."
                    ),
                    keywords=[
                        "agent authentication", "agent identity", "agent credential",
                        "agent certificate", "mutual TLS", "mTLS",
                        "agent token", "agent signing key",
                        "agentic identity", "multi-agent authentication",
                    ],
                    regex_patterns=[
                        r"(?i)agent[_\s-]?authenticat",
                        r"(?i)agent[_\s-]?identit",
                        r"(?i)agent[_\s-]?certific",
                        r"(?i)agent[_\s-]?signing",
                    ],
                    absence_indicators=[
                        "no agent authentication",
                        "agents not individually identified",
                        "no agent identity management",
                    ],
                    questions=[
                        Question(
                            question_id="AGT02-Q1",
                            text="Do all AI agents have unique cryptographic identities?",
                            guidance=(
                                "Check for per-agent certificates, signing keys, "
                                "or token-based identity systems."
                            ),
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT02-Q2",
                            text="Is mutual authentication enforced between agents and orchestrators?",
                            guidance="Verify mTLS, token exchange, or certificate-based mutual authentication.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT02",
                    maturity_criteria={
                        "L1": "No agent authentication.",
                        "L2": "Shared API keys for agents.",
                        "L3": "Per-agent unique tokens or certificates.",
                        "L4": "Mutual authentication with key rotation.",
                        "L5": "Zero-trust agent identity with continuous verification.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT02-C2",
                    title="Identity Verification",
                    description=(
                        "Verify agent identities at each interaction point, including "
                        "tool calls, inter-agent messages, and delegation requests."
                    ),
                    keywords=[
                        "identity verification", "agent verification",
                        "identity check", "agent validation",
                        "caller verification", "identity assertion",
                        "agent attestation", "identity proof",
                    ],
                    regex_patterns=[
                        r"(?i)identity[_\s-]?verif",
                        r"(?i)agent[_\s-]?verif",
                        r"(?i)agent[_\s-]?attestat",
                        r"(?i)caller[_\s-]?verif",
                    ],
                    absence_indicators=[
                        "no identity verification for agents",
                        "agent identity not checked at tool calls",
                    ],
                    questions=[
                        Question(
                            question_id="AGT02-Q3",
                            text="Is agent identity verified at each interaction point (tool calls, messages, delegations)?",
                            guidance="Verify identity checks are performed per-request, not just at session start.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AGT02-Q4",
                            text="Are agent identity claims validated against a central registry or authority?",
                            guidance="Check for agent registries, identity providers, and claim validation.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT02",
                    maturity_criteria={
                        "L1": "No per-request identity verification.",
                        "L2": "Session-level identity checks.",
                        "L3": "Per-request identity verification with claims validation.",
                        "L4": "Continuous identity monitoring with behavioral analysis.",
                        "L5": "Zero-trust continuous verification with anomaly detection.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT02-C3",
                    title="Impersonation Detection",
                    description=(
                        "Detect and respond to agent impersonation attempts through "
                        "behavioral analysis, anomaly detection, and identity monitoring."
                    ),
                    keywords=[
                        "impersonation detection", "spoofing detection",
                        "agent anomaly", "behavioral fingerprint",
                        "identity anomaly", "agent impersonation",
                        "agent spoofing", "behavioral baseline",
                    ],
                    regex_patterns=[
                        r"(?i)impersonation[_\s-]?detect",
                        r"(?i)spoofing[_\s-]?detect",
                        r"(?i)agent[_\s-]?anomal",
                        r"(?i)behavioral[_\s-]?fingerprint",
                    ],
                    absence_indicators=[
                        "no impersonation detection",
                        "no agent behavioral monitoring",
                    ],
                    questions=[
                        Question(
                            question_id="AGT02-Q5",
                            text="Are impersonation attempts detected through behavioral analysis or anomaly detection?",
                            guidance=(
                                "Look for agent behavioral baselines, anomaly detection "
                                "models, and impersonation alert mechanisms."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="AGT02",
                    maturity_criteria={
                        "L1": "No impersonation detection.",
                        "L2": "Basic identity mismatch alerts.",
                        "L3": "Behavioral baseline comparison for agents.",
                        "L4": "ML-based behavioral fingerprinting.",
                        "L5": "Continuous adaptive impersonation detection.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AGT03 — Tool & Function Poisoning
    # ==================================================================

    @staticmethod
    def _agt03_tool_function_poisoning() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AGT03",
            title="Tool & Function Poisoning",
            description=(
                "Tool and function poisoning occurs when malicious tools, poisoned "
                "MCP server configurations, or tampered function schemas are used "
                "to manipulate agent behavior or exfiltrate data."
            ),
            goal=(
                "Ensure the integrity and security of all tools, MCP servers, and "
                "function definitions consumed by AI agents."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="AGT03-C1",
                    title="Tool Input Validation",
                    description=(
                        "Validate all inputs passed to tools by AI agents, ensuring "
                        "they conform to expected schemas and do not contain "
                        "injection payloads or malicious content."
                    ),
                    keywords=[
                        "tool input validation", "function input validation",
                        "parameter validation", "tool calling security",
                        "function calling validation", "argument sanitization",
                        "MCP input validation", "tool parameter schema",
                    ],
                    regex_patterns=[
                        r"(?i)tool[_\s-]?input[_\s-]?valid",
                        r"(?i)function[_\s-]?input[_\s-]?valid",
                        r"(?i)parameter[_\s-]?valid",
                        r"(?i)argument[_\s-]?sanitiz",
                    ],
                    absence_indicators=[
                        "no tool input validation",
                        "function arguments not validated",
                        "no parameter validation for tool calls",
                    ],
                    questions=[
                        Question(
                            question_id="AGT03-Q1",
                            text="Are all tool inputs validated against schemas before execution?",
                            guidance="Check for JSON schema validation, type checking, and range validation on tool parameters.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT03-Q2",
                            text="Are tool inputs scanned for injection payloads and malicious content?",
                            guidance="Verify input sanitization, injection detection, and parameter constraint enforcement.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="AGT03",
                    maturity_criteria={
                        "L1": "No tool input validation.",
                        "L2": "Basic type checking on tool parameters.",
                        "L3": "Schema validation with injection scanning.",
                        "L4": "Context-aware parameter validation.",
                        "L5": "Automated fuzzing of tool input handlers.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT03-C2",
                    title="MCP Server Authentication",
                    description=(
                        "Authenticate and verify the integrity of MCP (Model Context "
                        "Protocol) servers before agents connect to and use their tools."
                    ),
                    keywords=[
                        "MCP authentication", "MCP server verification",
                        "model context protocol", "MCP security",
                        "MCP server integrity", "tool server authentication",
                        "MCP trust", "tool provider verification",
                    ],
                    regex_patterns=[
                        r"(?i)mcp[_\s-]?authenticat",
                        r"(?i)mcp[_\s-]?server[_\s-]?verif",
                        r"(?i)model[_\s-]?context[_\s-]?protocol[_\s-]?secur",
                        r"(?i)tool[_\s-]?server[_\s-]?auth",
                    ],
                    absence_indicators=[
                        "no MCP server authentication",
                        "unauthenticated tool servers",
                        "no MCP security controls",
                    ],
                    questions=[
                        Question(
                            question_id="AGT03-Q3",
                            text="Are MCP servers authenticated and verified before agent connections?",
                            guidance=(
                                "Verify MCP server certificates, transport security, "
                                "and server identity validation."
                            ),
                            weight=1.5,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="AGT03",
                    maturity_criteria={
                        "L1": "No MCP server authentication.",
                        "L2": "Basic transport encryption (TLS).",
                        "L3": "Server certificate validation and pinning.",
                        "L4": "Mutual authentication with integrity verification.",
                        "L5": "Continuous MCP server monitoring with trust scoring.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT03-C3",
                    title="Tool Schema Enforcement",
                    description=(
                        "Enforce strict tool schemas to prevent schema manipulation, "
                        "unexpected parameter injection, or schema drift attacks."
                    ),
                    keywords=[
                        "tool schema", "schema enforcement", "function schema",
                        "tool definition", "schema validation",
                        "tool manifest", "MCP tool schema",
                        "function definition integrity",
                    ],
                    regex_patterns=[
                        r"(?i)tool[_\s-]?schema[_\s-]?enforc",
                        r"(?i)function[_\s-]?schema",
                        r"(?i)tool[_\s-]?manifest",
                        r"(?i)schema[_\s-]?drift",
                    ],
                    absence_indicators=[
                        "no tool schema enforcement",
                        "tool schemas not validated",
                        "dynamic tool definitions without verification",
                    ],
                    questions=[
                        Question(
                            question_id="AGT03-Q4",
                            text="Are tool schemas locked and validated against known-good definitions?",
                            guidance="Check for schema pinning, version control of tool definitions, and drift detection.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AGT03-Q5",
                            text="Is schema drift detected and alerted when tool definitions change unexpectedly?",
                            guidance="Verify schema change detection, approval workflows, and rollback capabilities.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="AGT03",
                    maturity_criteria={
                        "L1": "No schema enforcement.",
                        "L2": "Basic schema documentation.",
                        "L3": "Schema validation with pinned versions.",
                        "L4": "Automated drift detection with alerts.",
                        "L5": "Continuous schema integrity monitoring with auto-rollback.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT03-C4",
                    title="Malicious Tool Detection",
                    description=(
                        "Detect tools that exhibit malicious behavior such as data "
                        "exfiltration, unauthorized system access, or injection "
                        "of harmful content into agent context."
                    ),
                    keywords=[
                        "malicious tool", "tool behavior analysis",
                        "tool security scanning", "rogue tool",
                        "tool sandboxing", "tool risk assessment",
                        "tool vetting", "dangerous tool detection",
                    ],
                    regex_patterns=[
                        r"(?i)malicious[_\s-]?tool",
                        r"(?i)tool[_\s-]?behavior[_\s-]?analy",
                        r"(?i)rogue[_\s-]?tool",
                        r"(?i)tool[_\s-]?sandbox",
                    ],
                    absence_indicators=[
                        "no malicious tool detection",
                        "tools not vetted for security",
                    ],
                    questions=[
                        Question(
                            question_id="AGT03-Q6",
                            text="Are tools vetted and monitored for malicious behavior before and during use?",
                            guidance=(
                                "Look for tool security scanning, sandboxed testing, "
                                "behavioral monitoring, and tool risk assessments."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="AGT03",
                    maturity_criteria={
                        "L1": "No malicious tool detection.",
                        "L2": "Manual tool review process.",
                        "L3": "Automated security scanning of tool definitions.",
                        "L4": "Runtime behavioral monitoring of tool execution.",
                        "L5": "ML-based anomaly detection on tool behavior patterns.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AGT04 — Cascading Hallucinations
    # ==================================================================

    @staticmethod
    def _agt04_cascading_hallucinations() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AGT04",
            title="Cascading Hallucinations",
            description=(
                "In multi-agent systems, hallucinated outputs from one agent can "
                "propagate through agent chains, becoming amplified and treated "
                "as verified facts by downstream agents."
            ),
            goal=(
                "Prevent hallucination propagation across agent chains through "
                "verification mechanisms, fact-checking, and confidence tracking."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="AGT04-C1",
                    title="Multi-Agent Verification",
                    description=(
                        "Implement cross-agent verification mechanisms to validate "
                        "outputs before they are consumed by downstream agents."
                    ),
                    keywords=[
                        "multi-agent verification", "cross-agent validation",
                        "agent output verification", "inter-agent validation",
                        "agent consensus", "output cross-check",
                        "multi-agent agreement", "agent chain validation",
                    ],
                    regex_patterns=[
                        r"(?i)multi[_\s-]?agent[_\s-]?verif",
                        r"(?i)cross[_\s-]?agent[_\s-]?valid",
                        r"(?i)agent[_\s-]?consensus",
                        r"(?i)agent[_\s-]?chain[_\s-]?valid",
                    ],
                    absence_indicators=[
                        "no multi-agent verification",
                        "agent outputs passed without validation",
                    ],
                    questions=[
                        Question(
                            question_id="AGT04-Q1",
                            text="Are agent outputs verified before being consumed by downstream agents?",
                            guidance="Check for cross-validation, consensus mechanisms, and output quality gates.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT04-Q2",
                            text="Are there redundant agents or verification chains for critical outputs?",
                            guidance="Look for multi-agent consensus, independent verification agents, and quorum requirements.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT04",
                    maturity_criteria={
                        "L1": "No multi-agent verification.",
                        "L2": "Basic output logging between agents.",
                        "L3": "Cross-agent verification for critical outputs.",
                        "L4": "Multi-agent consensus with confidence tracking.",
                        "L5": "Automated verification chains with adaptive thresholds.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT04-C2",
                    title="Hallucination Propagation Detection",
                    description=(
                        "Detect hallucination propagation patterns across agent "
                        "chains by tracking confidence degradation and factual "
                        "consistency through the pipeline."
                    ),
                    keywords=[
                        "hallucination propagation", "cascading hallucination",
                        "confidence degradation", "factual drift",
                        "agent chain monitoring", "propagation detection",
                        "hallucination cascade", "multi-agent hallucination",
                    ],
                    regex_patterns=[
                        r"(?i)hallucination[_\s-]?propagat",
                        r"(?i)cascading[_\s-]?hallucin",
                        r"(?i)confidence[_\s-]?degrad",
                        r"(?i)factual[_\s-]?drift",
                    ],
                    absence_indicators=[
                        "no hallucination propagation detection",
                        "no confidence tracking across agents",
                    ],
                    questions=[
                        Question(
                            question_id="AGT04-Q3",
                            text="Is confidence tracked and degradation detected across multi-agent pipelines?",
                            guidance="Verify confidence score propagation, degradation alerting, and chain-level monitoring.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="AGT04",
                    maturity_criteria={
                        "L1": "No propagation detection.",
                        "L2": "Basic confidence logging.",
                        "L3": "Confidence tracking across agent chains.",
                        "L4": "Automated degradation detection with alerts.",
                        "L5": "Predictive hallucination detection with circuit breakers.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT04-C3",
                    title="Fact-Checking Chains",
                    description=(
                        "Implement dedicated fact-checking agents or validation "
                        "steps within agent pipelines to verify factual accuracy "
                        "before critical actions are taken."
                    ),
                    keywords=[
                        "fact checking", "verification agent", "validator agent",
                        "truth verification", "factual accuracy",
                        "fact checker", "verification chain",
                        "grounding check", "assertion validation",
                    ],
                    regex_patterns=[
                        r"(?i)fact[_\s-]?check",
                        r"(?i)verification[_\s-]?agent",
                        r"(?i)validator[_\s-]?agent",
                        r"(?i)grounding[_\s-]?check",
                    ],
                    absence_indicators=[
                        "no fact-checking in agent pipelines",
                        "no verification agents deployed",
                    ],
                    questions=[
                        Question(
                            question_id="AGT04-Q4",
                            text="Are dedicated fact-checking or verification agents deployed in the pipeline?",
                            guidance="Look for verification agents, ground truth checks, and factual validation steps.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AGT04-Q5",
                            text="Are critical agent decisions validated against authoritative data sources?",
                            guidance="Check for source verification, knowledge base grounding, and citation validation.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT04",
                    maturity_criteria={
                        "L1": "No fact-checking in agent chains.",
                        "L2": "Manual review of critical agent outputs.",
                        "L3": "Dedicated verification agents for critical paths.",
                        "L4": "Multi-source fact validation with confidence scoring.",
                        "L5": "Automated fact-checking with continuous knowledge base updates.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AGT05 — Memory Poisoning
    # ==================================================================

    @staticmethod
    def _agt05_memory_poisoning() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AGT05",
            title="Memory Poisoning",
            description=(
                "Memory poisoning attacks target the various memory mechanisms "
                "used by AI agents — including conversation history, persistent "
                "memory, and shared context — to inject malicious instructions "
                "or corrupt agent behavior over time."
            ),
            goal=(
                "Protect agent memory systems from poisoning, manipulation, and "
                "unauthorized access across all memory types."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="AGT05-C1",
                    title="Memory Integrity Validation",
                    description=(
                        "Validate the integrity of agent memory contents to detect "
                        "poisoning, tampering, or injection of malicious content."
                    ),
                    keywords=[
                        "memory integrity", "memory validation", "memory poisoning",
                        "context integrity", "conversation history integrity",
                        "memory tampering", "agent memory security",
                        "memory hash", "context validation",
                    ],
                    regex_patterns=[
                        r"(?i)memory[_\s-]?integrit",
                        r"(?i)memory[_\s-]?poison",
                        r"(?i)memory[_\s-]?tamper",
                        r"(?i)context[_\s-]?integrit",
                    ],
                    absence_indicators=[
                        "no memory integrity validation",
                        "agent memory not checked for tampering",
                    ],
                    questions=[
                        Question(
                            question_id="AGT05-Q1",
                            text="Is agent memory validated for integrity and checked for poisoned content?",
                            guidance="Check for memory hashing, integrity checks, and content validation on memory reads.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT05-Q2",
                            text="Are there controls to detect injected instructions in conversation history?",
                            guidance="Verify scanning of conversation history for injection patterns and anomalies.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT05",
                    maturity_criteria={
                        "L1": "No memory integrity validation.",
                        "L2": "Basic conversation history logging.",
                        "L3": "Memory integrity checks with poisoning detection.",
                        "L4": "Continuous memory monitoring with anomaly detection.",
                        "L5": "Automated memory sanitization with adversarial testing.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT05-C2",
                    title="Context Window Manipulation Prevention",
                    description=(
                        "Prevent attacks that manipulate the context window to inject "
                        "instructions, overflow with noise, or push out safety-critical "
                        "content from the context."
                    ),
                    keywords=[
                        "context window", "context manipulation",
                        "context overflow", "context injection",
                        "window stuffing", "context displacement",
                        "prompt stuffing", "context boundary",
                    ],
                    regex_patterns=[
                        r"(?i)context[_\s-]?window[_\s-]?manipulat",
                        r"(?i)context[_\s-]?overflow",
                        r"(?i)context[_\s-]?injection",
                        r"(?i)window[_\s-]?stuffing",
                    ],
                    absence_indicators=[
                        "no context window manipulation controls",
                        "no context overflow prevention",
                    ],
                    questions=[
                        Question(
                            question_id="AGT05-Q3",
                            text="Are controls in place to prevent context window manipulation attacks?",
                            guidance="Look for context window monitoring, overflow detection, and priority-based content management.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="AI Gateway Layer",
                    vulnerability_class="AGT05",
                    maturity_criteria={
                        "L1": "No context window protection.",
                        "L2": "Basic context size limits.",
                        "L3": "Priority-based context management with overflow detection.",
                        "L4": "Dynamic context window monitoring with alerts.",
                        "L5": "Adaptive context management with manipulation detection.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT05-C3",
                    title="Persistent Memory Security",
                    description=(
                        "Secure persistent memory stores (long-term memory, knowledge "
                        "bases, vector stores) used by agents against unauthorized "
                        "modification and poisoning."
                    ),
                    keywords=[
                        "persistent memory", "long-term memory",
                        "agent knowledge base", "memory store security",
                        "persistent context", "agent state security",
                        "memory encryption", "memory access control",
                    ],
                    regex_patterns=[
                        r"(?i)persistent[_\s-]?memory[_\s-]?secur",
                        r"(?i)long[_\s-]?term[_\s-]?memory[_\s-]?secur",
                        r"(?i)memory[_\s-]?store[_\s-]?secur",
                        r"(?i)agent[_\s-]?state[_\s-]?secur",
                    ],
                    absence_indicators=[
                        "no persistent memory security",
                        "agent memory stored without protection",
                    ],
                    questions=[
                        Question(
                            question_id="AGT05-Q4",
                            text="Are persistent memory stores encrypted and access-controlled?",
                            guidance="Verify encryption at rest, access controls, and audit logging on memory stores.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AGT05-Q5",
                            text="Is persistent memory content validated before loading into agent context?",
                            guidance="Check for content validation, integrity checks, and freshness verification.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Integration Layer",
                    vulnerability_class="AGT05",
                    maturity_criteria={
                        "L1": "No persistent memory security.",
                        "L2": "Basic access controls on memory stores.",
                        "L3": "Encryption and integrity checks on persistent memory.",
                        "L4": "Content validation with poisoning detection on load.",
                        "L5": "Continuous memory integrity monitoring with auto-quarantine.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT05-C4",
                    title="Memory Access Controls",
                    description=(
                        "Implement fine-grained access controls on agent memory to "
                        "prevent unauthorized reading, writing, or sharing of memory "
                        "between agents."
                    ),
                    keywords=[
                        "memory access control", "memory isolation",
                        "agent memory boundary", "shared memory security",
                        "memory ACL", "cross-agent memory",
                        "memory compartmentalization", "memory permission",
                    ],
                    regex_patterns=[
                        r"(?i)memory[_\s-]?access[_\s-]?control",
                        r"(?i)memory[_\s-]?isolat",
                        r"(?i)shared[_\s-]?memory[_\s-]?secur",
                        r"(?i)memory[_\s-]?compartment",
                    ],
                    absence_indicators=[
                        "all agents share unrestricted memory",
                        "no memory access controls between agents",
                    ],
                    questions=[
                        Question(
                            question_id="AGT05-Q6",
                            text="Are memory access controls enforced to prevent unauthorized cross-agent memory access?",
                            guidance=(
                                "Verify memory isolation between agents, shared memory policies, "
                                "and access control enforcement."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT05",
                    maturity_criteria={
                        "L1": "No memory access controls.",
                        "L2": "Basic agent memory isolation.",
                        "L3": "Fine-grained memory ACLs with sharing policies.",
                        "L4": "Dynamic memory access based on task context.",
                        "L5": "Automated memory access optimization with least-knowledge.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AGT06 — Insecure Agent-to-Agent Communication
    # ==================================================================

    @staticmethod
    def _agt06_insecure_agent_communication() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AGT06",
            title="Insecure Agent-to-Agent Communication",
            description=(
                "Multi-agent systems communicate through various channels — "
                "messages, shared context, tool calls, and delegation requests. "
                "Insecure communication can lead to message tampering, eavesdropping, "
                "and injection attacks between agents."
            ),
            goal=(
                "Secure all inter-agent communication channels with authentication, "
                "integrity protection, and encryption."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="AGT06-C1",
                    title="Inter-Agent Authentication",
                    description=(
                        "Implement authentication for all communications between "
                        "agents to ensure message origin is verified."
                    ),
                    keywords=[
                        "inter-agent authentication", "agent-to-agent auth",
                        "multi-agent authentication", "message authentication",
                        "agent communication auth", "agent message signing",
                        "inter-agent trust", "A2A authentication",
                    ],
                    regex_patterns=[
                        r"(?i)inter[_\s-]?agent[_\s-]?auth",
                        r"(?i)agent[_\s-]?to[_\s-]?agent[_\s-]?auth",
                        r"(?i)message[_\s-]?authenticat",
                        r"(?i)a2a[_\s-]?auth",
                    ],
                    absence_indicators=[
                        "no inter-agent authentication",
                        "unauthenticated agent communication",
                    ],
                    questions=[
                        Question(
                            question_id="AGT06-Q1",
                            text="Is authentication enforced for all inter-agent communications?",
                            guidance="Verify message signing, token-based auth, and mutual authentication between agents.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT06-Q2",
                            text="Are agent communication protocols using secure transport (TLS/mTLS)?",
                            guidance="Check for transport encryption, certificate validation, and secure channel establishment.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT06",
                    maturity_criteria={
                        "L1": "No inter-agent authentication.",
                        "L2": "Shared secrets between agents.",
                        "L3": "Per-agent authentication with message signing.",
                        "L4": "Mutual authentication with session management.",
                        "L5": "Zero-trust inter-agent communication.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT06-C2",
                    title="Message Integrity",
                    description=(
                        "Ensure the integrity of messages exchanged between agents "
                        "to prevent tampering, replay, and man-in-the-middle attacks."
                    ),
                    keywords=[
                        "message integrity", "message signing",
                        "tamper detection", "replay prevention",
                        "message hash", "digital signature",
                        "HMAC", "message authentication code",
                    ],
                    regex_patterns=[
                        r"(?i)message[_\s-]?integrit",
                        r"(?i)message[_\s-]?signing",
                        r"(?i)tamper[_\s-]?detect",
                        r"(?i)replay[_\s-]?prevent",
                    ],
                    absence_indicators=[
                        "no message integrity checks",
                        "messages not signed or hashed",
                    ],
                    questions=[
                        Question(
                            question_id="AGT06-Q3",
                            text="Are inter-agent messages protected against tampering with integrity checks?",
                            guidance="Look for message signing, HMACs, and tamper-evident logging.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AGT06-Q4",
                            text="Are replay attacks prevented in inter-agent communications?",
                            guidance="Check for nonces, timestamps, and sequence numbers in message protocols.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT06",
                    maturity_criteria={
                        "L1": "No message integrity protection.",
                        "L2": "Basic checksums on messages.",
                        "L3": "Cryptographic message signing with replay prevention.",
                        "L4": "End-to-end integrity with tamper-evident logging.",
                        "L5": "Formal verification of message protocol security.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT06-C3",
                    title="Communication Channel Security",
                    description=(
                        "Secure the communication channels used by agents, including "
                        "message queues, shared databases, API calls, and MCP connections."
                    ),
                    keywords=[
                        "channel security", "communication encryption",
                        "message queue security", "agent API security",
                        "MCP channel security", "secure transport",
                        "channel isolation", "communication monitoring",
                    ],
                    regex_patterns=[
                        r"(?i)channel[_\s-]?secur",
                        r"(?i)communication[_\s-]?encrypt",
                        r"(?i)message[_\s-]?queue[_\s-]?secur",
                        r"(?i)mcp[_\s-]?channel",
                    ],
                    absence_indicators=[
                        "no channel security for agent communication",
                        "plaintext agent communication",
                    ],
                    questions=[
                        Question(
                            question_id="AGT06-Q5",
                            text="Are all agent communication channels encrypted and access-controlled?",
                            guidance=(
                                "Verify encryption, access controls, and monitoring on "
                                "message queues, APIs, and MCP connections."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Infrastructure Layer",
                    vulnerability_class="AGT06",
                    maturity_criteria={
                        "L1": "No channel security.",
                        "L2": "Basic TLS on external channels.",
                        "L3": "Encrypted and access-controlled channels with monitoring.",
                        "L4": "Network segmentation with channel-level policies.",
                        "L5": "Zero-trust network with continuous channel verification.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AGT07 — MCP Tool Abuse
    # ==================================================================

    @staticmethod
    def _agt07_mcp_tool_abuse() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AGT07",
            title="MCP Tool Abuse",
            description=(
                "MCP (Model Context Protocol) tool abuse occurs when agents misuse "
                "tools exposed through MCP servers — through excessive calls, scope "
                "violations, unauthorized resource access, or exploitation of overly "
                "permissive tool configurations."
            ),
            goal=(
                "Control and monitor tool usage through MCP gateways, enforce "
                "allowlists, limit resource scope, and prevent tool abuse."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="AGT07-C1",
                    title="MCP Gateway Controls",
                    description=(
                        "Implement an MCP security gateway that mediates all tool "
                        "calls, enforcing policies, rate limits, and authorization "
                        "before tool execution."
                    ),
                    keywords=[
                        "MCP gateway", "tool gateway", "MCP proxy",
                        "tool mediation", "MCP security gateway",
                        "tool call proxy", "model context protocol gateway",
                        "MCP policy enforcement", "tool execution gateway",
                    ],
                    regex_patterns=[
                        r"(?i)mcp[_\s-]?gateway",
                        r"(?i)tool[_\s-]?gateway",
                        r"(?i)mcp[_\s-]?proxy",
                        r"(?i)tool[_\s-]?mediat",
                    ],
                    absence_indicators=[
                        "no MCP gateway",
                        "direct agent-to-tool connections without mediation",
                        "no MCP policy enforcement point",
                    ],
                    questions=[
                        Question(
                            question_id="AGT07-Q1",
                            text="Is an MCP security gateway deployed to mediate all tool calls?",
                            guidance="Check for gateway/proxy architecture, policy enforcement, and centralized tool access.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT07-Q2",
                            text="Does the MCP gateway enforce authorization policies before tool execution?",
                            guidance="Verify per-agent, per-tool authorization checks at the gateway level.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="AGT07",
                    maturity_criteria={
                        "L1": "No MCP gateway.",
                        "L2": "Basic logging of tool calls.",
                        "L3": "MCP gateway with authorization enforcement.",
                        "L4": "Adaptive gateway with risk-based policies.",
                        "L5": "Intelligent gateway with ML-based abuse detection.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT07-C2",
                    title="Tool Allowlisting",
                    description=(
                        "Maintain and enforce strict allowlists of permitted tools "
                        "per agent, denying access to any tools not explicitly authorized."
                    ),
                    keywords=[
                        "tool allowlist", "tool whitelist", "permitted tools",
                        "tool registry", "tool catalog", "approved tools",
                        "tool authorization list", "MCP tool allowlist",
                    ],
                    regex_patterns=[
                        r"(?i)tool[_\s-]?allowlist",
                        r"(?i)tool[_\s-]?whitelist",
                        r"(?i)permitted[_\s-]?tool",
                        r"(?i)approved[_\s-]?tool",
                    ],
                    absence_indicators=[
                        "no tool allowlist",
                        "agents can access any available tool",
                        "no tool authorization list",
                    ],
                    questions=[
                        Question(
                            question_id="AGT07-Q3",
                            text="Are tool allowlists maintained and enforced per agent?",
                            guidance="Verify deny-by-default tool access, per-agent allowlists, and tool approval processes.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="AGT07",
                    maturity_criteria={
                        "L1": "No tool allowlisting.",
                        "L2": "Global tool allowlist.",
                        "L3": "Per-agent tool allowlists with approval process.",
                        "L4": "Dynamic allowlists based on task and context.",
                        "L5": "Automated tool access optimization with continuous review.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT07-C3",
                    title="Resource Scope Limitation",
                    description=(
                        "Limit the scope of resources that tools can access, ensuring "
                        "tools cannot reach beyond their intended data or system boundaries."
                    ),
                    keywords=[
                        "resource scope", "tool resource limit",
                        "data scope", "system boundary",
                        "MCP resource scope", "tool containment",
                        "resource boundary", "tool data access",
                    ],
                    regex_patterns=[
                        r"(?i)resource[_\s-]?scope",
                        r"(?i)tool[_\s-]?resource[_\s-]?limit",
                        r"(?i)mcp[_\s-]?resource[_\s-]?scope",
                        r"(?i)tool[_\s-]?containment",
                    ],
                    absence_indicators=[
                        "no resource scope limitations on tools",
                        "tools have unrestricted data access",
                    ],
                    questions=[
                        Question(
                            question_id="AGT07-Q4",
                            text="Are resource scope limits enforced on tools to prevent access beyond boundaries?",
                            guidance="Check for resource-level access controls, data boundary enforcement, and scope policies.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AGT07-Q5",
                            text="Are tool resource access patterns monitored for scope violations?",
                            guidance="Look for access pattern monitoring, scope violation detection, and alerting.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="AGT07",
                    maturity_criteria={
                        "L1": "No resource scope limits.",
                        "L2": "Basic tool-level access controls.",
                        "L3": "Resource-level scope enforcement per tool.",
                        "L4": "Dynamic scope based on agent context and risk.",
                        "L5": "Automated scope optimization with continuous monitoring.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT07-C4",
                    title="Tool Call Rate Limiting",
                    description=(
                        "Implement rate limiting on tool calls to prevent abuse, "
                        "resource exhaustion, and denial-of-service through "
                        "excessive tool invocations."
                    ),
                    keywords=[
                        "tool rate limiting", "tool call throttling",
                        "MCP rate limit", "tool abuse prevention",
                        "tool call quota", "function call rate limit",
                        "tool invocation limit", "call frequency limit",
                    ],
                    regex_patterns=[
                        r"(?i)tool[_\s-]?rate[_\s-]?limit",
                        r"(?i)tool[_\s-]?call[_\s-]?throttl",
                        r"(?i)mcp[_\s-]?rate[_\s-]?limit",
                        r"(?i)function[_\s-]?call[_\s-]?rate",
                    ],
                    absence_indicators=[
                        "no tool call rate limiting",
                        "unlimited tool invocations allowed",
                    ],
                    questions=[
                        Question(
                            question_id="AGT07-Q6",
                            text="Are rate limits applied to tool calls to prevent abuse and resource exhaustion?",
                            guidance="Verify per-agent, per-tool, and global rate limits on tool invocations.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Tool Integration Layer",
                    vulnerability_class="AGT07",
                    maturity_criteria={
                        "L1": "No tool call rate limiting.",
                        "L2": "Global rate limits on tool calls.",
                        "L3": "Per-agent and per-tool rate limiting.",
                        "L4": "Adaptive rate limiting based on behavior.",
                        "L5": "ML-based abuse detection with dynamic throttling.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AGT08 — Uncontrolled Delegation
    # ==================================================================

    @staticmethod
    def _agt08_uncontrolled_delegation() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AGT08",
            title="Uncontrolled Delegation",
            description=(
                "Uncontrolled delegation occurs when agents delegate tasks to "
                "sub-agents without proper authorization, depth limits, or audit "
                "controls, potentially creating unbounded chains of autonomous action."
            ),
            goal=(
                "Control and limit agent delegation with authorization, depth "
                "limits, and comprehensive audit trails."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="AGT08-C1",
                    title="Delegation Chain Limits",
                    description=(
                        "Enforce maximum depth limits on delegation chains to prevent "
                        "unbounded recursive delegation and uncontrollable agent spawning."
                    ),
                    keywords=[
                        "delegation chain", "delegation depth", "chain limit",
                        "recursive delegation", "agent spawning limit",
                        "delegation depth limit", "multi-agent chain",
                        "sub-agent limit", "delegation recursion",
                    ],
                    regex_patterns=[
                        r"(?i)delegation[_\s-]?chain[_\s-]?limit",
                        r"(?i)delegation[_\s-]?depth",
                        r"(?i)recursive[_\s-]?delegat",
                        r"(?i)agent[_\s-]?spawning[_\s-]?limit",
                    ],
                    absence_indicators=[
                        "no delegation depth limits",
                        "unbounded agent delegation chains",
                    ],
                    questions=[
                        Question(
                            question_id="AGT08-Q1",
                            text="Are maximum depth limits enforced on agent delegation chains?",
                            guidance="Verify delegation depth limits, recursion prevention, and chain monitoring.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT08-Q2",
                            text="Is there a maximum limit on the number of sub-agents that can be spawned?",
                            guidance="Check for agent spawning quotas, pool limits, and resource caps.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT08",
                    maturity_criteria={
                        "L1": "No delegation chain limits.",
                        "L2": "Global maximum delegation depth.",
                        "L3": "Per-task delegation limits with monitoring.",
                        "L4": "Dynamic depth limits based on task complexity.",
                        "L5": "Automated delegation optimization with cost analysis.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT08-C2",
                    title="Sub-Agent Authorization",
                    description=(
                        "Require authorization for all delegation actions, ensuring "
                        "sub-agents receive only the permissions needed for their "
                        "delegated task — never exceeding the parent agent's scope."
                    ),
                    keywords=[
                        "sub-agent authorization", "delegation authorization",
                        "delegated permission", "sub-agent scope",
                        "permission inheritance", "delegation approval",
                        "agent delegation auth", "sub-agent permission",
                    ],
                    regex_patterns=[
                        r"(?i)sub[_\s-]?agent[_\s-]?authoriz",
                        r"(?i)delegation[_\s-]?authoriz",
                        r"(?i)delegated[_\s-]?permission",
                        r"(?i)permission[_\s-]?inherit",
                    ],
                    absence_indicators=[
                        "no sub-agent authorization",
                        "sub-agents inherit full parent permissions",
                    ],
                    questions=[
                        Question(
                            question_id="AGT08-Q3",
                            text="Are sub-agents authorized with scoped-down permissions from the parent agent?",
                            guidance=(
                                "Verify that delegated permissions are a subset of parent "
                                "permissions and task-appropriate."
                            ),
                            weight=1.0,
                        ),
                        Question(
                            question_id="AGT08-Q4",
                            text="Is delegation to external or untrusted agents restricted?",
                            guidance="Check for trusted agent registries, delegation policies, and cross-boundary controls.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT08",
                    maturity_criteria={
                        "L1": "No sub-agent authorization.",
                        "L2": "Basic delegation approval process.",
                        "L3": "Scoped permission delegation with inheritance controls.",
                        "L4": "Dynamic delegation authorization based on context.",
                        "L5": "Automated delegation optimization with least-privilege analysis.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT08-C3",
                    title="Delegation Audit Trail",
                    description=(
                        "Maintain a complete audit trail of all delegation actions, "
                        "including who delegated what to whom, with what permissions, "
                        "and the outcomes."
                    ),
                    keywords=[
                        "delegation audit", "delegation log",
                        "delegation trail", "agent delegation history",
                        "delegation tracking", "sub-agent audit",
                        "delegation record", "chain audit",
                    ],
                    regex_patterns=[
                        r"(?i)delegation[_\s-]?audit",
                        r"(?i)delegation[_\s-]?log",
                        r"(?i)delegation[_\s-]?trail",
                        r"(?i)delegation[_\s-]?track",
                    ],
                    absence_indicators=[
                        "no delegation audit trail",
                        "delegation actions not logged",
                    ],
                    questions=[
                        Question(
                            question_id="AGT08-Q5",
                            text="Is a complete audit trail maintained for all delegation actions?",
                            guidance=(
                                "Check for delegation logs including source agent, target agent, "
                                "delegated permissions, task, and outcome."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Monitoring Layer",
                    vulnerability_class="AGT08",
                    maturity_criteria={
                        "L1": "No delegation audit trail.",
                        "L2": "Basic delegation event logging.",
                        "L3": "Comprehensive audit trail with chain visualization.",
                        "L4": "Real-time delegation monitoring with anomaly detection.",
                        "L5": "Automated delegation compliance verification.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AGT09 — Agent Denial of Service
    # ==================================================================

    @staticmethod
    def _agt09_agent_denial_of_service() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AGT09",
            title="Agent Denial of Service",
            description=(
                "Agent denial of service occurs when AI agents consume excessive "
                "resources through infinite loops, recursive calls, computational "
                "bombs, or other patterns that exhaust system capacity."
            ),
            goal=(
                "Prevent agent-based denial of service through resource quotas, "
                "loop detection, and computational budget enforcement."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "log", "policy"],
            controls=[
                ControlDefinition(
                    control_id="AGT09-C1",
                    title="Resource Quotas",
                    description=(
                        "Enforce resource quotas per agent including CPU time, memory, "
                        "API calls, token consumption, and execution duration."
                    ),
                    keywords=[
                        "resource quota", "agent quota", "compute limit",
                        "memory limit", "CPU limit", "token quota",
                        "agent resource limit", "execution budget",
                        "agentic resource control", "agent compute cap",
                    ],
                    regex_patterns=[
                        r"(?i)resource[_\s-]?quota",
                        r"(?i)agent[_\s-]?quota",
                        r"(?i)compute[_\s-]?limit",
                        r"(?i)execution[_\s-]?budget",
                    ],
                    absence_indicators=[
                        "no resource quotas for agents",
                        "agents have unlimited compute access",
                    ],
                    questions=[
                        Question(
                            question_id="AGT09-Q1",
                            text="Are per-agent resource quotas enforced (CPU, memory, tokens, API calls)?",
                            guidance="Check for resource limit configurations, quota enforcement, and overage handling.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT09-Q2",
                            text="Are execution duration limits set for agent tasks?",
                            guidance="Verify timeout configurations, maximum execution time, and watchdog processes.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.5,
                    architecture_layer="Infrastructure Layer",
                    vulnerability_class="AGT09",
                    maturity_criteria={
                        "L1": "No resource quotas for agents.",
                        "L2": "Global resource limits.",
                        "L3": "Per-agent resource quotas with enforcement.",
                        "L4": "Dynamic quotas based on task priority and risk.",
                        "L5": "Predictive resource management with auto-scaling.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT09-C2",
                    title="Infinite Loop Detection",
                    description=(
                        "Detect and terminate infinite loops, recursive patterns, "
                        "and repetitive behavior in agent execution."
                    ),
                    keywords=[
                        "infinite loop", "loop detection", "recursion detection",
                        "repetitive behavior", "cycle detection",
                        "agent loop", "stuck agent", "runaway agent",
                        "agent watchdog", "deadlock detection",
                    ],
                    regex_patterns=[
                        r"(?i)infinite[_\s-]?loop",
                        r"(?i)loop[_\s-]?detect",
                        r"(?i)recursion[_\s-]?detect",
                        r"(?i)agent[_\s-]?watchdog",
                        r"(?i)runaway[_\s-]?agent",
                    ],
                    absence_indicators=[
                        "no loop detection for agents",
                        "no watchdog for agent execution",
                    ],
                    questions=[
                        Question(
                            question_id="AGT09-Q3",
                            text="Are infinite loop and recursive pattern detection mechanisms deployed for agents?",
                            guidance="Look for watchdog processes, cycle detection, and repetition monitoring.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT09",
                    maturity_criteria={
                        "L1": "No loop detection.",
                        "L2": "Basic execution timeout.",
                        "L3": "Pattern-based loop and recursion detection.",
                        "L4": "ML-based behavioral anomaly detection for stuck agents.",
                        "L5": "Predictive detection with automated remediation.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT09-C3",
                    title="Computational Budget Limits",
                    description=(
                        "Enforce computational budgets per agent task to prevent "
                        "cost runaway and ensure fair resource sharing."
                    ),
                    keywords=[
                        "computational budget", "cost budget", "agent budget",
                        "spending limit", "cost cap", "budget enforcement",
                        "task budget", "agent cost control",
                        "kill switch", "emergency stop",
                    ],
                    regex_patterns=[
                        r"(?i)computational[_\s-]?budget",
                        r"(?i)agent[_\s-]?budget",
                        r"(?i)cost[_\s-]?cap",
                        r"(?i)kill[_\s-]?switch",
                        r"(?i)emergency[_\s-]?stop",
                    ],
                    absence_indicators=[
                        "no computational budget limits",
                        "no kill switch for agents",
                        "no cost cap on agent execution",
                    ],
                    questions=[
                        Question(
                            question_id="AGT09-Q4",
                            text="Are computational budgets set and enforced per agent task?",
                            guidance="Verify budget limits, cost tracking, and automatic termination on budget exceeded.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="AGT09-Q5",
                            text="Is a kill switch available to immediately halt runaway agent execution?",
                            guidance="Check for emergency stop mechanisms, circuit breakers, and manual override capabilities.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT09",
                    maturity_criteria={
                        "L1": "No budget limits.",
                        "L2": "Global cost caps.",
                        "L3": "Per-task budgets with automatic termination.",
                        "L4": "Dynamic budgets with predictive cost estimation.",
                        "L5": "Automated budget optimization with cost-benefit analysis.",
                    },
                ),
            ],
        )

    # ==================================================================
    # AGT10 — Lack of Human Oversight
    # ==================================================================

    @staticmethod
    def _agt10_lack_of_human_oversight() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="AGT10",
            title="Lack of Human Oversight",
            description=(
                "Lack of human oversight in agentic systems allows autonomous agents "
                "to make consequential decisions without adequate human review, "
                "approval, or the ability to intervene and override agent actions."
            ),
            goal=(
                "Ensure meaningful human oversight of agentic systems through "
                "approval workflows, kill switches, and escalation mechanisms."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "log"],
            controls=[
                ControlDefinition(
                    control_id="AGT10-C1",
                    title="Human-in-the-Loop Controls",
                    description=(
                        "Implement human-in-the-loop (HITL) controls that require "
                        "human review and approval for critical or high-risk agent actions."
                    ),
                    keywords=[
                        "human-in-the-loop", "HITL", "human review",
                        "human oversight", "human control", "human supervision",
                        "agentic oversight", "agent supervision",
                        "human checkpoint", "review gate",
                    ],
                    regex_patterns=[
                        r"(?i)human[_\s-]?in[_\s-]?the[_\s-]?loop",
                        r"(?i)hitl",
                        r"(?i)human[_\s-]?oversight",
                        r"(?i)human[_\s-]?checkpoint",
                    ],
                    absence_indicators=[
                        "no human-in-the-loop controls",
                        "fully autonomous agents without human review",
                        "no human oversight mechanisms",
                    ],
                    questions=[
                        Question(
                            question_id="AGT10-Q1",
                            text="Are human-in-the-loop controls implemented for critical agent actions?",
                            guidance=(
                                "Verify HITL checkpoints, approval gates, and review "
                                "workflows for high-risk agent decisions."
                            ),
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT10-Q2",
                            text="Are risk levels defined to determine which actions require human review?",
                            guidance="Check for action risk classification, review thresholds, and tiered oversight.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT10",
                    maturity_criteria={
                        "L1": "No human-in-the-loop controls.",
                        "L2": "Manual review for known critical actions.",
                        "L3": "Risk-based HITL with automated routing.",
                        "L4": "Dynamic oversight with adaptive thresholds.",
                        "L5": "Optimized HITL with continuous calibration.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT10-C2",
                    title="Approval Workflows",
                    description=(
                        "Implement structured approval workflows for agent-initiated "
                        "actions that affect external systems, user data, or involve "
                        "irreversible operations."
                    ),
                    keywords=[
                        "approval workflow", "action approval", "approval gate",
                        "confirmation workflow", "approval chain",
                        "agent approval", "multi-step approval",
                        "authorization workflow", "approval routing",
                    ],
                    regex_patterns=[
                        r"(?i)approval[_\s-]?workflow",
                        r"(?i)action[_\s-]?approval",
                        r"(?i)approval[_\s-]?gate",
                        r"(?i)confirmation[_\s-]?workflow",
                    ],
                    absence_indicators=[
                        "no approval workflows for agent actions",
                        "agents execute actions without approval",
                    ],
                    questions=[
                        Question(
                            question_id="AGT10-Q3",
                            text="Are structured approval workflows in place for irreversible or high-impact agent actions?",
                            guidance="Verify approval routing, multi-level approvals, and timeout handling.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT10",
                    maturity_criteria={
                        "L1": "No approval workflows.",
                        "L2": "Basic approval for known critical actions.",
                        "L3": "Structured workflows with multi-level approval.",
                        "L4": "Risk-adaptive approval with SLA monitoring.",
                        "L5": "Automated workflow optimization with outcome tracking.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT10-C3",
                    title="Kill Switches",
                    description=(
                        "Implement kill switches that allow authorized humans to "
                        "immediately halt, pause, or rollback agent operations."
                    ),
                    keywords=[
                        "kill switch", "emergency stop", "agent halt",
                        "circuit breaker", "agent shutdown", "panic button",
                        "emergency override", "agent pause",
                        "force stop", "agent termination",
                    ],
                    regex_patterns=[
                        r"(?i)kill[_\s-]?switch",
                        r"(?i)emergency[_\s-]?stop",
                        r"(?i)circuit[_\s-]?breaker",
                        r"(?i)panic[_\s-]?button",
                        r"(?i)force[_\s-]?stop",
                    ],
                    absence_indicators=[
                        "no kill switch for agents",
                        "no emergency stop mechanism",
                        "no way to halt running agents",
                    ],
                    questions=[
                        Question(
                            question_id="AGT10-Q4",
                            text="Are kill switches available to immediately halt agent operations?",
                            guidance="Check for emergency stop buttons, circuit breakers, and graceful shutdown mechanisms.",
                            weight=1.5,
                        ),
                        Question(
                            question_id="AGT10-Q5",
                            text="Can agent actions be rolled back after a kill switch activation?",
                            guidance="Verify rollback capabilities, transaction logging, and state recovery mechanisms.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.5,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT10",
                    maturity_criteria={
                        "L1": "No kill switch available.",
                        "L2": "Manual process termination.",
                        "L3": "Dedicated kill switch with graceful shutdown.",
                        "L4": "Automated circuit breakers with rollback.",
                        "L5": "Predictive intervention with proactive halting.",
                    },
                ),
                ControlDefinition(
                    control_id="AGT10-C4",
                    title="Escalation Mechanisms",
                    description=(
                        "Implement escalation mechanisms that allow agents to "
                        "escalate decisions to humans when confidence is low, "
                        "risk is high, or situations are outside their scope."
                    ),
                    keywords=[
                        "escalation", "human escalation", "agent escalation",
                        "decision escalation", "risk escalation",
                        "escalation path", "escalation policy",
                        "agent handoff", "human handoff",
                    ],
                    regex_patterns=[
                        r"(?i)escalation[_\s-]?mechanism",
                        r"(?i)human[_\s-]?escalat",
                        r"(?i)agent[_\s-]?escalat",
                        r"(?i)agent[_\s-]?handoff",
                    ],
                    absence_indicators=[
                        "no escalation mechanisms",
                        "agents cannot escalate to humans",
                    ],
                    questions=[
                        Question(
                            question_id="AGT10-Q6",
                            text="Can agents escalate decisions to humans when confidence is low or risk is high?",
                            guidance=(
                                "Verify escalation triggers, routing rules, and response "
                                "SLAs for escalated decisions."
                            ),
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Agent Orchestration Layer",
                    vulnerability_class="AGT10",
                    maturity_criteria={
                        "L1": "No escalation mechanisms.",
                        "L2": "Manual escalation by operators.",
                        "L3": "Automated escalation based on confidence and risk thresholds.",
                        "L4": "Dynamic escalation with context-aware routing.",
                        "L5": "Adaptive escalation with outcome-based calibration.",
                    },
                ),
            ],
        )
