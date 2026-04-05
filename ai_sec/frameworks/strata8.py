"""
STRATA-8 Bottom-Up Agent Security Architecture framework plugin.

STRATA-8 defines eight security strata from infrastructure through human oversight,
providing a layered defense-in-depth model for securing AI agent deployments.
"""

from typing import List

from ..models import FrameworkId, RiskLevel
from .base import FrameworkPlugin, RequirementDefinition, ControlDefinition, Question


class STRATA8Framework(FrameworkPlugin):
    """STRATA-8 Agent Security Architecture v1.0 — 8 strata, 26 controls, 42 questions."""

    @property
    def framework_id(self) -> FrameworkId:
        return FrameworkId.STRATA8

    @property
    def framework_name(self) -> str:
        return "STRATA-8 Agent Security Architecture"

    @property
    def framework_version(self) -> str:
        return "1.0"

    # ------------------------------------------------------------------
    # Stratum helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _infrastructure_stratum() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="S8.INF",
            title="Infrastructure Stratum",
            description=(
                "Foundational compute and network infrastructure security for AI agent "
                "workloads including isolation, segmentation, and hardware security."
            ),
            goal=(
                "Ensure AI agent infrastructure is securely isolated, segmented, and "
                "hardened against attacks targeting compute and network layers."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "diagram"],
            controls=[
                ControlDefinition(
                    control_id="S8.INF.01",
                    title="Compute Isolation",
                    description=(
                        "Isolate AI agent compute workloads from other services and tenants "
                        "using hardware or hypervisor-level isolation."
                    ),
                    keywords=[
                        "compute isolation", "workload isolation", "tenant isolation",
                        "hypervisor", "hardware isolation", "dedicated hosts",
                        "confidential computing",
                    ],
                    regex_patterns=[
                        r"(?i)compute[\s_-]?isolat",
                        r"(?i)workload[\s_-]?isolat[\w]*[\s_-]?(?:AI|agent)?",
                        r"(?i)confidential[\s_-]?comput",
                    ],
                    absence_indicators=[
                        "no compute isolation",
                        "shared compute without isolation",
                    ],
                    questions=[
                        Question(
                            question_id="S8.INF.01.Q1",
                            text="Are AI agent compute workloads isolated from other services and tenants?",
                            guidance="Check for dedicated hosts, hypervisor-level isolation, or confidential computing.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.INF.01.Q2",
                            text="Is isolation verified and tested, not just configured?",
                            guidance="Look for isolation testing results, penetration test reports, and escape prevention.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Infrastructure Stratum",
                    vulnerability_class="Infrastructure",
                    maturity_criteria={
                        "L1": "No compute isolation for AI workloads",
                        "L2": "Basic container-level isolation",
                        "L3": "Hypervisor or hardware-level isolation with documentation",
                        "L4": "Confidential computing with verified isolation",
                        "L5": "Dynamic isolation with continuous escape detection and prevention",
                    },
                ),
                ControlDefinition(
                    control_id="S8.INF.02",
                    title="Network Segmentation for AI",
                    description=(
                        "Segment network traffic for AI agent workloads with micro-segmentation, "
                        "restricting lateral movement and controlling ingress/egress."
                    ),
                    keywords=[
                        "network segmentation", "micro-segmentation", "network isolation",
                        "firewall rules", "zero trust network", "ingress egress",
                    ],
                    regex_patterns=[
                        r"(?i)network[\s_-]?segment[\w]*[\s_-]?(?:AI|agent)?",
                        r"(?i)micro[\s_-]?segment",
                        r"(?i)zero[\s_-]?trust[\s_-]?network",
                    ],
                    absence_indicators=[
                        "no network segmentation for AI",
                        "flat network",
                    ],
                    questions=[
                        Question(
                            question_id="S8.INF.02.Q1",
                            text="Is network traffic for AI agents segmented with micro-segmentation or zero-trust networking?",
                            guidance="Check for network policies, firewall rules, and micro-segmentation configurations.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.INF.02.Q2",
                            text="Are ingress and egress controls enforced for AI agent network communication?",
                            guidance="Look for network ACLs, egress filtering, and allowed destination lists.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Infrastructure Stratum",
                    vulnerability_class="Network Security",
                    maturity_criteria={
                        "L1": "No network segmentation for AI workloads",
                        "L2": "Basic VLAN or subnet segmentation",
                        "L3": "Micro-segmentation with documented network policies",
                        "L4": "Zero-trust networking with automated policy enforcement",
                        "L5": "Adaptive network controls with real-time threat-driven segmentation",
                    },
                ),
                ControlDefinition(
                    control_id="S8.INF.03",
                    title="GPU/TPU Security",
                    description=(
                        "Secure GPU and TPU accelerators used for AI workloads, including "
                        "memory isolation, side-channel protection, and firmware integrity."
                    ),
                    keywords=[
                        "GPU security", "TPU security", "accelerator security",
                        "GPU memory", "side-channel", "GPU isolation",
                        "CUDA security", "GPU firmware",
                    ],
                    regex_patterns=[
                        r"(?i)GPU[\s_-]?secur",
                        r"(?i)TPU[\s_-]?secur",
                        r"(?i)accelerator[\s_-]?(?:secur|isolat)",
                        r"(?i)GPU[\s_-]?memory[\s_-]?(?:isolat|protect)",
                    ],
                    absence_indicators=[
                        "no GPU/TPU security controls",
                        "GPU memory not isolated",
                    ],
                    questions=[
                        Question(
                            question_id="S8.INF.03.Q1",
                            text="Are GPU/TPU accelerators secured with memory isolation and firmware integrity checks?",
                            guidance="Check for GPU memory isolation (MIG), firmware verification, and side-channel mitigations.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Infrastructure Stratum",
                    vulnerability_class="Hardware Security",
                    maturity_criteria={
                        "L1": "No GPU/TPU security controls",
                        "L2": "Basic GPU resource isolation",
                        "L3": "GPU MIG or equivalent with firmware verification",
                        "L4": "Comprehensive accelerator security with side-channel mitigations",
                        "L5": "Full hardware security module integration with confidential AI compute",
                    },
                ),
            ],
        )

    @staticmethod
    def _runtime_stratum() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="S8.RUN",
            title="Runtime Stratum",
            description=(
                "Runtime execution environment security for AI agents including sandboxing, "
                "container isolation, and integrity monitoring."
            ),
            goal=(
                "Execute AI agents in secure, monitored runtime environments that "
                "contain failures and prevent compromise propagation."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="S8.RUN.01",
                    title="Sandbox Environments",
                    description=(
                        "Execute AI agent code and tool calls in sandboxed environments "
                        "that restrict system access and prevent escape."
                    ),
                    keywords=[
                        "sandbox", "sandboxing", "code sandbox",
                        "execution sandbox", "restricted execution", "jail",
                    ],
                    regex_patterns=[
                        r"(?i)sandbox[\s_-]?(?:environment|execut|agent)",
                        r"(?i)code[\s_-]?sandbox",
                        r"(?i)restricted[\s_-]?execut",
                    ],
                    absence_indicators=[
                        "no sandbox environment",
                        "agent code runs unrestricted",
                    ],
                    questions=[
                        Question(
                            question_id="S8.RUN.01.Q1",
                            text="Are AI agents and their tool calls executed in sandboxed environments?",
                            guidance="Check for sandbox configurations, execution restrictions, and escape prevention.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.RUN.01.Q2",
                            text="Are sandbox escape attempts detected and blocked?",
                            guidance="Look for escape detection rules, monitoring, and containment mechanisms.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Runtime Stratum",
                    vulnerability_class="Runtime Security",
                    maturity_criteria={
                        "L1": "No sandbox for agent execution",
                        "L2": "Basic process-level sandboxing",
                        "L3": "Comprehensive sandbox with documented restrictions",
                        "L4": "Hardened sandbox with escape detection and automated response",
                        "L5": "Adaptive sandbox with dynamic restriction adjustment based on risk",
                    },
                ),
                ControlDefinition(
                    control_id="S8.RUN.02",
                    title="MicroVM/Container Isolation",
                    description=(
                        "Use microVMs or hardened containers to provide strong isolation "
                        "boundaries for each AI agent instance."
                    ),
                    keywords=[
                        "microVM", "Firecracker", "gVisor", "Kata Containers",
                        "container hardening", "OCI", "container isolation",
                    ],
                    regex_patterns=[
                        r"(?i)micro[\s_-]?VM",
                        r"(?i)(?:Firecracker|gVisor|Kata[\s_-]?Container)",
                        r"(?i)container[\s_-]?(?:harden|isolat)[\w]*[\s_-]?(?:agent|AI)?",
                    ],
                    absence_indicators=[
                        "no microVM or hardened containers",
                        "standard containers without hardening",
                    ],
                    questions=[
                        Question(
                            question_id="S8.RUN.02.Q1",
                            text="Are AI agents deployed using microVMs or hardened containers for strong isolation?",
                            guidance="Check for Firecracker, gVisor, Kata Containers, or equivalent hardened runtimes.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Runtime Stratum",
                    vulnerability_class="Runtime Security",
                    maturity_criteria={
                        "L1": "Standard containers without hardening",
                        "L2": "Containers with security profiles (seccomp, AppArmor)",
                        "L3": "MicroVM or gVisor isolation for agent workloads",
                        "L4": "Verified isolation with regular breakout testing",
                        "L5": "Dynamic runtime selection based on risk classification",
                    },
                ),
                ControlDefinition(
                    control_id="S8.RUN.03",
                    title="Runtime Integrity Monitoring",
                    description=(
                        "Monitor runtime environments for integrity violations including "
                        "unauthorized modifications, rootkits, and runtime tampering."
                    ),
                    keywords=[
                        "runtime integrity", "runtime monitoring", "file integrity",
                        "rootkit detection", "runtime tampering", "HIDS",
                    ],
                    regex_patterns=[
                        r"(?i)runtime[\s_-]?integr[\w]*[\s_-]?monitor",
                        r"(?i)file[\s_-]?integrity[\s_-]?monitor",
                        r"(?i)rootkit[\s_-]?detect",
                    ],
                    absence_indicators=[
                        "no runtime integrity monitoring",
                        "no file integrity monitoring",
                    ],
                    questions=[
                        Question(
                            question_id="S8.RUN.03.Q1",
                            text="Is runtime integrity monitoring in place to detect unauthorized modifications?",
                            guidance="Check for file integrity monitoring, runtime verification, and tamper detection.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.RUN.03.Q2",
                            text="Are runtime integrity violations automatically detected and responded to?",
                            guidance="Look for automated alerting, containment actions, and incident response triggers.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Runtime Stratum",
                    vulnerability_class="Runtime Security",
                    maturity_criteria={
                        "L1": "No runtime integrity monitoring",
                        "L2": "Basic logging of runtime events",
                        "L3": "File integrity monitoring with alerting",
                        "L4": "Comprehensive runtime integrity with automated response",
                        "L5": "Continuous runtime attestation with real-time remediation",
                    },
                ),
            ],
        )

    @staticmethod
    def _identity_stratum() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="S8.IDN",
            title="Identity Stratum",
            description=(
                "Identity management for AI agents including provisioning, credentials, "
                "certificate-based authentication, and federation."
            ),
            goal=(
                "Provide robust, verifiable identities for all AI agents with secure "
                "credential management and federation support."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="S8.IDN.01",
                    title="Agent Identity Provisioning",
                    description=(
                        "Provision unique, verifiable identities for each AI agent with "
                        "full lifecycle management from creation to decommissioning."
                    ),
                    keywords=[
                        "agent identity", "identity provisioning", "agent registration",
                        "unique identity", "machine identity", "agent lifecycle",
                    ],
                    regex_patterns=[
                        r"(?i)agent[\s_-]?identity[\s_-]?provision",
                        r"(?i)agent[\s_-]?registr",
                        r"(?i)machine[\s_-]?identity[\s_-]?(?:provision|lifecycle)",
                    ],
                    absence_indicators=[
                        "no agent identity provisioning",
                        "agents share identities",
                    ],
                    questions=[
                        Question(
                            question_id="S8.IDN.01.Q1",
                            text="Are AI agents provisioned with unique, verifiable identities?",
                            guidance="Check for identity provisioning workflows, unique agent IDs, and identity stores.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.IDN.01.Q2",
                            text="Is agent identity lifecycle managed from creation through decommissioning?",
                            guidance="Look for provisioning, rotation, suspension, and decommissioning procedures.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Identity Stratum",
                    vulnerability_class="Identity & Access",
                    maturity_criteria={
                        "L1": "No agent identity provisioning",
                        "L2": "Manual agent identity creation",
                        "L3": "Automated provisioning with documented lifecycle",
                        "L4": "Full identity lifecycle automation with governance",
                        "L5": "Dynamic identity management with zero-trust principles",
                    },
                ),
                ControlDefinition(
                    control_id="S8.IDN.02",
                    title="Credential Management",
                    description=(
                        "Manage agent credentials securely including secrets, tokens, "
                        "and API keys using a centralized vault with rotation."
                    ),
                    keywords=[
                        "credential management", "secret vault", "token management",
                        "API key rotation", "credential rotation", "HashiCorp Vault",
                        "AWS Secrets Manager",
                    ],
                    regex_patterns=[
                        r"(?i)credential[\s_-]?manag[\w]*[\s_-]?(?:agent|AI)?",
                        r"(?i)secret[\s_-]?vault",
                        r"(?i)(?:token|key)[\s_-]?rotation[\s_-]?(?:agent|AI)?",
                    ],
                    absence_indicators=[
                        "credentials hardcoded",
                        "no credential vault",
                        "no credential rotation",
                    ],
                    questions=[
                        Question(
                            question_id="S8.IDN.02.Q1",
                            text="Are agent credentials managed in a centralized vault with automated rotation?",
                            guidance="Check for vault integration, rotation schedules, and no hardcoded credentials.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Identity Stratum",
                    vulnerability_class="Credential Management",
                    maturity_criteria={
                        "L1": "Credentials hardcoded or in environment variables",
                        "L2": "Encrypted credential files",
                        "L3": "Centralized vault with manual rotation",
                        "L4": "Automated credential rotation with short-lived tokens",
                        "L5": "Dynamic credential issuance with just-in-time access",
                    },
                ),
                ControlDefinition(
                    control_id="S8.IDN.03",
                    title="Certificate-Based Authentication",
                    description=(
                        "Implement certificate-based (mTLS) authentication for agent-to-service "
                        "and agent-to-agent communication."
                    ),
                    keywords=[
                        "certificate authentication", "mTLS", "mutual TLS",
                        "X.509", "certificate authority", "PKI",
                        "agent certificate",
                    ],
                    regex_patterns=[
                        r"(?i)certificate[\s_-]?(?:based[\s_-]?)?auth[\w]*[\s_-]?(?:agent|AI)?",
                        r"(?i)mTLS[\s_-]?(?:agent|AI)?",
                        r"(?i)mutual[\s_-]?TLS",
                    ],
                    absence_indicators=[
                        "no certificate-based auth",
                        "no mTLS",
                        "agents use shared tokens",
                    ],
                    questions=[
                        Question(
                            question_id="S8.IDN.03.Q1",
                            text="Is certificate-based (mTLS) authentication used for agent communications?",
                            guidance="Check for mTLS configuration, PKI infrastructure, and certificate management.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.IDN.03.Q2",
                            text="Are agent certificates automatically rotated and revocable?",
                            guidance="Look for certificate rotation, CRL/OCSP, and automated cert management.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Identity Stratum",
                    vulnerability_class="Authentication",
                    maturity_criteria={
                        "L1": "No certificate-based authentication",
                        "L2": "Self-signed certificates for some services",
                        "L3": "CA-issued certificates with mTLS for all agent communication",
                        "L4": "Automated certificate lifecycle with rotation and revocation",
                        "L5": "SPIFFE/SPIRE-based identity with automatic attestation",
                    },
                ),
                ControlDefinition(
                    control_id="S8.IDN.04",
                    title="Identity Federation",
                    description=(
                        "Support identity federation across multi-agent systems and "
                        "organizational boundaries with standardized protocols."
                    ),
                    keywords=[
                        "identity federation", "OIDC", "SAML", "OAuth",
                        "federated identity", "cross-organization", "SSO",
                    ],
                    regex_patterns=[
                        r"(?i)identity[\s_-]?federat[\w]*[\s_-]?(?:agent|AI)?",
                        r"(?i)(?:OIDC|SAML|OAuth)[\s_-]?(?:agent|AI|federat)",
                        r"(?i)federated[\s_-]?(?:agent|AI)[\s_-]?identity",
                    ],
                    absence_indicators=[
                        "no identity federation",
                        "siloed agent identities",
                    ],
                    questions=[
                        Question(
                            question_id="S8.IDN.04.Q1",
                            text="Is identity federation supported for multi-agent and cross-organization scenarios?",
                            guidance="Check for federation protocols (OIDC, SAML), trust relationships, and cross-org policies.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.8,
                    architecture_layer="Identity Stratum",
                    vulnerability_class="Identity & Access",
                    maturity_criteria={
                        "L1": "No identity federation for agents",
                        "L2": "Basic API key sharing between systems",
                        "L3": "Standard federation protocols (OIDC/SAML) for agents",
                        "L4": "Automated trust establishment with cross-org governance",
                        "L5": "Dynamic federation with risk-based trust evaluation",
                    },
                ),
            ],
        )

    @staticmethod
    def _data_stratum() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="S8.DAT",
            title="Data Stratum",
            description=(
                "Data security for AI agents including isolation between agents, "
                "vector database controls, and encryption."
            ),
            goal=(
                "Protect data consumed and produced by AI agents with isolation, "
                "access controls, and encryption at rest and in transit."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "data"],
            controls=[
                ControlDefinition(
                    control_id="S8.DAT.01",
                    title="Data Isolation Between Agents",
                    description=(
                        "Enforce strict data isolation between AI agents to prevent "
                        "unauthorized data sharing and cross-contamination."
                    ),
                    keywords=[
                        "data isolation", "agent isolation", "data boundary",
                        "data separation", "cross-contamination", "tenant isolation",
                    ],
                    regex_patterns=[
                        r"(?i)data[\s_-]?isolat[\w]*[\s_-]?(?:between[\s_-]?)?agent",
                        r"(?i)agent[\s_-]?data[\s_-]?(?:boundary|separat)",
                        r"(?i)cross[\s_-]?(?:agent[\s_-]?)?contamina",
                    ],
                    absence_indicators=[
                        "no data isolation between agents",
                        "agents share data freely",
                    ],
                    questions=[
                        Question(
                            question_id="S8.DAT.01.Q1",
                            text="Is data strictly isolated between different AI agents?",
                            guidance="Check for data boundary enforcement, namespace isolation, and access controls between agents.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.DAT.01.Q2",
                            text="Are data sharing channels between agents controlled and audited?",
                            guidance="Look for explicit data sharing policies, controlled APIs, and sharing audit logs.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Stratum",
                    vulnerability_class="Data Isolation",
                    maturity_criteria={
                        "L1": "No data isolation between agents",
                        "L2": "Basic namespace separation",
                        "L3": "Enforced data boundaries with documented sharing policies",
                        "L4": "Automated data isolation with cross-agent sharing auditing",
                        "L5": "Dynamic data isolation with information flow control",
                    },
                ),
                ControlDefinition(
                    control_id="S8.DAT.02",
                    title="Vector DB Access Controls",
                    description=(
                        "Implement fine-grained access controls on vector databases, "
                        "restricting which agents can query or modify specific collections."
                    ),
                    keywords=[
                        "vector database access", "vector DB RBAC", "collection access",
                        "embedding access", "vector permissions", "vector store RBAC",
                    ],
                    regex_patterns=[
                        r"(?i)vector[\s_-]?(?:DB|database)[\s_-]?access[\s_-]?control",
                        r"(?i)vector[\s_-]?(?:store[\s_-]?)?RBAC",
                        r"(?i)collection[\s_-]?(?:access|permission)",
                    ],
                    absence_indicators=[
                        "no vector DB access controls",
                        "open access to vector stores",
                    ],
                    questions=[
                        Question(
                            question_id="S8.DAT.02.Q1",
                            text="Are fine-grained access controls enforced on vector databases per agent?",
                            guidance="Check for collection-level permissions, agent-specific access policies, and query filtering.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Stratum",
                    vulnerability_class="Data Access",
                    maturity_criteria={
                        "L1": "No access controls on vector databases",
                        "L2": "Database-level authentication only",
                        "L3": "Collection-level RBAC with per-agent policies",
                        "L4": "Row/document-level access controls with audit logging",
                        "L5": "Dynamic access controls with real-time policy evaluation",
                    },
                ),
                ControlDefinition(
                    control_id="S8.DAT.03",
                    title="Data Encryption at Rest/Transit",
                    description=(
                        "Encrypt all AI agent data at rest and in transit using "
                        "industry-standard encryption algorithms and key management."
                    ),
                    keywords=[
                        "encryption at rest", "encryption in transit", "TLS",
                        "AES-256", "key management", "KMS", "data encryption",
                    ],
                    regex_patterns=[
                        r"(?i)encrypt[\w]*[\s_-]?(?:at[\s_-]?)?rest",
                        r"(?i)encrypt[\w]*[\s_-]?(?:in[\s_-]?)?transit",
                        r"(?i)(?:AES|TLS)[\s_-]?(?:256|1\.[23])",
                        r"(?i)(?:KMS|key[\s_-]?manag[\w]*[\s_-]?service)",
                    ],
                    absence_indicators=[
                        "data not encrypted at rest",
                        "no TLS",
                        "unencrypted communication",
                    ],
                    questions=[
                        Question(
                            question_id="S8.DAT.03.Q1",
                            text="Is all AI agent data encrypted at rest and in transit?",
                            guidance="Check for TLS configuration, encryption-at-rest settings, and key management.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.DAT.03.Q2",
                            text="Is encryption key management handled by a dedicated KMS with rotation?",
                            guidance="Look for KMS integration, key rotation schedules, and key access controls.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Data Stratum",
                    vulnerability_class="Data Protection",
                    maturity_criteria={
                        "L1": "Data not encrypted at rest or in transit",
                        "L2": "TLS for transit; default encryption at rest",
                        "L3": "Customer-managed keys with documented rotation",
                        "L4": "Automated KMS with envelope encryption and audit logging",
                        "L5": "Hardware-backed key management with confidential computing integration",
                    },
                ),
            ],
        )

    @staticmethod
    def _model_stratum() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="S8.MOD",
            title="Model Stratum",
            description=(
                "Security of AI model artifacts including weight integrity, signing, "
                "provenance, and safe serialization formats."
            ),
            goal=(
                "Protect AI model integrity from tampering, ensure provenance, "
                "and eliminate unsafe serialization attack vectors."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["model", "config", "policy"],
            controls=[
                ControlDefinition(
                    control_id="S8.MOD.01",
                    title="Model Weight Integrity Verification",
                    description=(
                        "Verify the integrity of model weights before loading to detect "
                        "tampering, corruption, or unauthorized modifications."
                    ),
                    keywords=[
                        "model weight", "weight integrity", "model checksum",
                        "model hash", "weight verification", "model tampering",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?weight[\s_-]?integr",
                        r"(?i)weight[\s_-]?(?:checksum|hash|verif)",
                        r"(?i)model[\s_-]?(?:checksum|hash|tamper)",
                    ],
                    absence_indicators=[
                        "no model weight verification",
                        "model integrity not checked",
                    ],
                    questions=[
                        Question(
                            question_id="S8.MOD.01.Q1",
                            text="Are model weights verified for integrity (checksum/hash) before loading?",
                            guidance="Check for SHA-256 checksums, hash verification scripts, and integrity checks in model loading.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.MOD.01.Q2",
                            text="Is there a process for detecting and responding to model tampering?",
                            guidance="Look for tampering detection mechanisms, alerting, and incident response procedures.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Model Stratum",
                    vulnerability_class="Model Integrity",
                    maturity_criteria={
                        "L1": "No model weight integrity verification",
                        "L2": "Manual checksum verification before deployment",
                        "L3": "Automated integrity verification in model loading pipeline",
                        "L4": "Cryptographic verification with tamper detection and alerting",
                        "L5": "Hardware-attested model integrity with continuous monitoring",
                    },
                ),
                ControlDefinition(
                    control_id="S8.MOD.02",
                    title="Model Signing & Provenance",
                    description=(
                        "Sign model artifacts cryptographically and maintain provenance "
                        "records from training through deployment."
                    ),
                    keywords=[
                        "model signing", "model provenance", "model attestation",
                        "code signing", "model supply chain", "Sigstore",
                        "model origin",
                    ],
                    regex_patterns=[
                        r"(?i)model[\s_-]?sign[\w]*",
                        r"(?i)model[\s_-]?provenance",
                        r"(?i)model[\s_-]?attestat",
                        r"(?i)(?:Sigstore|cosign)[\s_-]?model",
                    ],
                    absence_indicators=[
                        "models not signed",
                        "no model provenance",
                    ],
                    questions=[
                        Question(
                            question_id="S8.MOD.02.Q1",
                            text="Are model artifacts cryptographically signed with provenance records?",
                            guidance="Check for digital signatures, Sigstore/cosign, and provenance metadata.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Model Stratum",
                    vulnerability_class="Supply Chain",
                    maturity_criteria={
                        "L1": "Models not signed; no provenance",
                        "L2": "Manual signing for production models",
                        "L3": "Automated model signing with provenance in model registry",
                        "L4": "SLSA-compliant model provenance with attestation chain",
                        "L5": "End-to-end verifiable model supply chain with continuous attestation",
                    },
                ),
                ControlDefinition(
                    control_id="S8.MOD.03",
                    title="Safe Serialization (Safetensors over Pickle)",
                    description=(
                        "Use safe serialization formats (e.g., safetensors) instead of "
                        "pickle to eliminate arbitrary code execution during model loading."
                    ),
                    keywords=[
                        "safetensors", "pickle", "serialization", "deserialization",
                        "safe format", "model format", "arbitrary code execution",
                    ],
                    regex_patterns=[
                        r"(?i)safetensor",
                        r"(?i)pickle[\s_-]?(?:risk|danger|unsafe|secur)",
                        r"(?i)safe[\s_-]?seriali[sz]ation",
                        r"(?i)(?:avoid|ban|block)[\s_-]?pickle",
                    ],
                    absence_indicators=[
                        "pickle used for models",
                        "no safe serialization policy",
                        "unsafe model formats",
                    ],
                    questions=[
                        Question(
                            question_id="S8.MOD.03.Q1",
                            text="Are safe serialization formats (e.g., safetensors) used instead of pickle for model storage?",
                            guidance="Check for safetensors usage, pickle detection/blocking, and serialization policies.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.MOD.03.Q2",
                            text="Is there scanning or blocking of pickle files in model loading pipelines?",
                            guidance="Look for pickle scanning tools, loading restrictions, and format enforcement.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Model Stratum",
                    vulnerability_class="Deserialization",
                    maturity_criteria={
                        "L1": "Pickle used without restrictions",
                        "L2": "Awareness of pickle risks; ad-hoc safetensors use",
                        "L3": "Policy requiring safetensors with pickle scanning",
                        "L4": "Automated format enforcement blocking pickle in pipeline",
                        "L5": "Comprehensive serialization security with format attestation",
                    },
                ),
            ],
        )

    @staticmethod
    def _tooling_stratum() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="S8.TLS",
            title="Tooling Stratum",
            description=(
                "Security of tools and external integrations available to AI agents, "
                "including MCP gateways, allowlists, and permission scoping."
            ),
            goal=(
                "Control and secure all tool integrations available to AI agents "
                "with gateways, allowlists, scoped permissions, and audit logging."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="S8.TLS.01",
                    title="MCP Gateway Security",
                    description=(
                        "Deploy a security gateway for MCP protocol traffic that inspects, "
                        "validates, and controls all tool invocations."
                    ),
                    keywords=[
                        "MCP gateway", "tool gateway", "MCP proxy",
                        "tool proxy", "MCP security", "tool security gateway",
                    ],
                    regex_patterns=[
                        r"(?i)MCP[\s_-]?gateway[\s_-]?secur",
                        r"(?i)tool[\s_-]?(?:security[\s_-]?)?gateway",
                        r"(?i)MCP[\s_-]?proxy",
                    ],
                    absence_indicators=[
                        "no MCP gateway",
                        "direct tool access without proxy",
                    ],
                    questions=[
                        Question(
                            question_id="S8.TLS.01.Q1",
                            text="Is a security gateway deployed for MCP protocol traffic and tool invocations?",
                            guidance="Check for MCP proxy/gateway configurations, traffic inspection, and validation rules.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.TLS.01.Q2",
                            text="Does the gateway inspect and validate all tool requests and responses?",
                            guidance="Look for request/response inspection, schema validation, and content filtering.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Tooling Stratum",
                    vulnerability_class="Tool Poisoning",
                    maturity_criteria={
                        "L1": "No MCP gateway; direct tool access",
                        "L2": "Basic proxy with logging",
                        "L3": "Security gateway with request/response validation",
                        "L4": "Advanced gateway with threat detection and automated blocking",
                        "L5": "Adaptive gateway with ML-based anomaly detection and policy learning",
                    },
                ),
                ControlDefinition(
                    control_id="S8.TLS.02",
                    title="Tool Allowlisting",
                    description=(
                        "Maintain and enforce an allowlist of approved tools for each "
                        "agent, blocking access to unapproved tools."
                    ),
                    keywords=[
                        "tool allowlist", "tool whitelist", "approved tools",
                        "tool inventory", "tool approval", "tool catalog",
                    ],
                    regex_patterns=[
                        r"(?i)tool[\s_-]?allowlist",
                        r"(?i)approved[\s_-]?tool[\s_-]?(?:list|catalog)",
                        r"(?i)tool[\s_-]?(?:approval|inventory)",
                    ],
                    absence_indicators=[
                        "no tool allowlist",
                        "unrestricted tool access",
                    ],
                    questions=[
                        Question(
                            question_id="S8.TLS.02.Q1",
                            text="Is a tool allowlist maintained and enforced for each agent?",
                            guidance="Check for tool catalogs, per-agent allowlists, and approval workflows.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Tooling Stratum",
                    vulnerability_class="LLM06 — Excessive Agency",
                    maturity_criteria={
                        "L1": "No tool allowlisting",
                        "L2": "Informal list of recommended tools",
                        "L3": "Enforced per-agent allowlists with approval workflow",
                        "L4": "Automated allowlist enforcement with compliance monitoring",
                        "L5": "Dynamic allowlisting based on task context and risk level",
                    },
                ),
                ControlDefinition(
                    control_id="S8.TLS.03",
                    title="Dynamic Permission Scoping",
                    description=(
                        "Dynamically scope tool permissions based on the current task, "
                        "user context, and risk level rather than static assignments."
                    ),
                    keywords=[
                        "dynamic permissions", "permission scoping", "contextual access",
                        "adaptive permissions", "just-in-time", "dynamic authorization",
                    ],
                    regex_patterns=[
                        r"(?i)dynamic[\s_-]?(?:tool[\s_-]?)?permission[\s_-]?scop",
                        r"(?i)contextual[\s_-]?(?:tool[\s_-]?)?access",
                        r"(?i)just[\s_-]?in[\s_-]?time[\s_-]?tool",
                    ],
                    absence_indicators=[
                        "static tool permissions only",
                        "no dynamic scoping",
                    ],
                    questions=[
                        Question(
                            question_id="S8.TLS.03.Q1",
                            text="Are tool permissions dynamically scoped based on task context and risk level?",
                            guidance="Check for dynamic authorization, context-aware permission engines, and JIT access.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.TLS.03.Q2",
                            text="Do elevated tool permissions expire automatically after task completion?",
                            guidance="Look for time-bound permissions, automatic revocation, and permission expiry.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=0.9,
                    architecture_layer="Tooling Stratum",
                    vulnerability_class="LLM06 — Excessive Agency",
                    maturity_criteria={
                        "L1": "Static tool permissions only",
                        "L2": "Manual permission adjustments per task",
                        "L3": "Rule-based dynamic scoping with documentation",
                        "L4": "Automated context-aware permission engine",
                        "L5": "AI-driven adaptive permission scoping with risk scoring",
                    },
                ),
                ControlDefinition(
                    control_id="S8.TLS.04",
                    title="Tool Call Logging",
                    description=(
                        "Log all tool calls with complete details including agent identity, "
                        "parameters, results, and timing for audit and forensics."
                    ),
                    keywords=[
                        "tool call logging", "tool audit", "function call log",
                        "tool invocation log", "tool tracing", "tool observability",
                    ],
                    regex_patterns=[
                        r"(?i)tool[\s_-]?call[\s_-]?log",
                        r"(?i)tool[\s_-]?(?:audit|trac|invocation[\s_-]?log)",
                        r"(?i)function[\s_-]?call[\s_-]?(?:log|audit)",
                    ],
                    absence_indicators=[
                        "tool calls not logged",
                        "no tool audit trail",
                    ],
                    questions=[
                        Question(
                            question_id="S8.TLS.04.Q1",
                            text="Are all tool calls logged with agent identity, parameters, results, and timing?",
                            guidance="Check for structured tool call logging, trace correlation, and log completeness.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Tooling Stratum",
                    vulnerability_class="Monitoring & Detection",
                    maturity_criteria={
                        "L1": "No tool call logging",
                        "L2": "Basic tool invocation logging",
                        "L3": "Comprehensive tool call logging with parameters and results",
                        "L4": "Centralized tool audit with correlation and analysis",
                        "L5": "Real-time tool call analytics with anomaly detection",
                    },
                ),
            ],
        )

    @staticmethod
    def _policy_stratum() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="S8.POL",
            title="Policy Stratum",
            description=(
                "Policy enforcement layer including guardrails, output validation, "
                "content filtering, and abuse prevention for AI agents."
            ),
            goal=(
                "Enforce safety and security policies on AI agent inputs and outputs "
                "to prevent harmful content, abuse, and policy violations."
            ),
            risk_level=RiskLevel.HIGH,
            artifact_types_expected=["config", "policy", "log"],
            controls=[
                ControlDefinition(
                    control_id="S8.POL.01",
                    title="Guardrails & Content Filtering",
                    description=(
                        "Implement guardrails and content filtering to prevent AI agents "
                        "from generating or consuming harmful, toxic, or policy-violating content."
                    ),
                    keywords=[
                        "guardrails", "content filtering", "safety filter",
                        "toxicity filter", "harmful content", "content moderation",
                        "NeMo Guardrails", "Guardrails AI",
                    ],
                    regex_patterns=[
                        r"(?i)guardrail[\w]*[\s_-]?(?:AI|agent|content)?",
                        r"(?i)content[\s_-]?filter[\w]*[\s_-]?(?:AI|agent)?",
                        r"(?i)(?:toxic|harmful)[\s_-]?content[\s_-]?(?:filter|prevent|block)",
                    ],
                    absence_indicators=[
                        "no guardrails",
                        "no content filtering",
                        "no safety filters",
                    ],
                    questions=[
                        Question(
                            question_id="S8.POL.01.Q1",
                            text="Are guardrails and content filtering implemented for AI agent inputs and outputs?",
                            guidance="Check for guardrail frameworks, content classification, and filtering rules.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.POL.01.Q2",
                            text="Are guardrails tested for bypass resistance and regularly updated?",
                            guidance="Look for guardrail testing, bypass attempt monitoring, and rule update procedures.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Policy Stratum",
                    vulnerability_class="Content Safety",
                    maturity_criteria={
                        "L1": "No guardrails or content filtering",
                        "L2": "Basic keyword-based content filtering",
                        "L3": "ML-based guardrails with content classification",
                        "L4": "Multi-layer guardrails with bypass testing and monitoring",
                        "L5": "Adaptive guardrails with continuous learning and zero-day protection",
                    },
                ),
                ControlDefinition(
                    control_id="S8.POL.02",
                    title="Output Validation Rules",
                    description=(
                        "Validate AI agent outputs against defined rules to ensure "
                        "compliance with policies, accuracy requirements, and safety constraints."
                    ),
                    keywords=[
                        "output validation", "output rules", "response validation",
                        "output policy", "output compliance", "response filtering",
                    ],
                    regex_patterns=[
                        r"(?i)output[\s_-]?valid[\w]*[\s_-]?rule",
                        r"(?i)(?:response|output)[\s_-]?(?:valid|filter|polic)",
                        r"(?i)agent[\s_-]?output[\s_-]?(?:check|valid|comply)",
                    ],
                    absence_indicators=[
                        "no output validation",
                        "outputs not validated",
                    ],
                    questions=[
                        Question(
                            question_id="S8.POL.02.Q1",
                            text="Are AI agent outputs validated against defined rules and safety constraints?",
                            guidance="Check for output validation pipelines, rule definitions, and compliance checks.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.POL.02.Q2",
                            text="Are output validation failures logged and escalated appropriately?",
                            guidance="Look for failure logging, escalation procedures, and violation tracking.",
                            weight=0.7,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Policy Stratum",
                    vulnerability_class="Output Safety",
                    maturity_criteria={
                        "L1": "No output validation",
                        "L2": "Basic format validation on outputs",
                        "L3": "Comprehensive output validation with safety and compliance rules",
                        "L4": "Automated output validation with violation tracking and escalation",
                        "L5": "Adaptive output validation with continuous rule optimization",
                    },
                ),
                ControlDefinition(
                    control_id="S8.POL.03",
                    title="Rate Limiting & Abuse Prevention",
                    description=(
                        "Implement rate limiting and abuse prevention controls on AI agent "
                        "operations to prevent resource exhaustion and denial-of-service."
                    ),
                    keywords=[
                        "rate limiting", "abuse prevention", "throttling",
                        "denial of service", "resource exhaustion", "usage limits",
                        "cost controls",
                    ],
                    regex_patterns=[
                        r"(?i)rate[\s_-]?limit[\w]*[\s_-]?(?:agent|AI)?",
                        r"(?i)abuse[\s_-]?prevent[\w]*[\s_-]?(?:agent|AI)?",
                        r"(?i)(?:resource[\s_-]?exhaust|denial[\s_-]?of[\s_-]?service)[\s_-]?(?:AI|agent)?",
                    ],
                    absence_indicators=[
                        "no rate limiting",
                        "no abuse prevention",
                        "unlimited agent usage",
                    ],
                    questions=[
                        Question(
                            question_id="S8.POL.03.Q1",
                            text="Are rate limiting and abuse prevention controls in place for AI agent operations?",
                            guidance="Check for rate limit configurations, usage quotas, and cost controls on agent operations.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.MEDIUM,
                    weight=0.9,
                    architecture_layer="Policy Stratum",
                    vulnerability_class="Availability",
                    maturity_criteria={
                        "L1": "No rate limiting or abuse prevention",
                        "L2": "Basic rate limits on API endpoints",
                        "L3": "Per-agent rate limits with usage quotas and cost controls",
                        "L4": "Adaptive rate limiting with anomaly-based throttling",
                        "L5": "Intelligent abuse prevention with predictive resource management",
                    },
                ),
            ],
        )

    @staticmethod
    def _human_oversight_stratum() -> RequirementDefinition:
        return RequirementDefinition(
            requirement_id="S8.HUM",
            title="Human Oversight Stratum",
            description=(
                "Human oversight mechanisms for AI agents including approval workflows, "
                "emergency controls, and escalation procedures."
            ),
            goal=(
                "Maintain meaningful human control over AI agent actions through "
                "approval loops, kill switches, and escalation mechanisms."
            ),
            risk_level=RiskLevel.CRITICAL,
            artifact_types_expected=["policy", "config", "log"],
            controls=[
                ControlDefinition(
                    control_id="S8.HUM.01",
                    title="Approval Loops for High-Risk Actions",
                    description=(
                        "Require human approval before AI agents execute high-risk actions "
                        "such as financial transactions, data deletion, or external communications."
                    ),
                    keywords=[
                        "human approval", "approval loop", "human-in-the-loop",
                        "HITL", "approval workflow", "high-risk action",
                        "confirmation required",
                    ],
                    regex_patterns=[
                        r"(?i)(?:human[\s_-]?)?approval[\s_-]?loop[\s_-]?(?:agent|AI)?",
                        r"(?i)human[\s_-]?in[\s_-]?the[\s_-]?loop",
                        r"(?i)HITL[\s_-]?(?:agent|AI|approval)?",
                        r"(?i)high[\s_-]?risk[\s_-]?(?:action[\s_-]?)?(?:approval|confirm)",
                    ],
                    absence_indicators=[
                        "no human approval for high-risk actions",
                        "fully autonomous without oversight",
                    ],
                    questions=[
                        Question(
                            question_id="S8.HUM.01.Q1",
                            text="Are human approval loops required for high-risk agent actions?",
                            guidance="Check for HITL configurations, approval workflows, and high-risk action definitions.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.HUM.01.Q2",
                            text="Are high-risk action categories clearly defined and maintained?",
                            guidance="Look for risk classification of actions, approval thresholds, and category documentation.",
                            weight=0.8,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Human Oversight Stratum",
                    vulnerability_class="Human Oversight",
                    maturity_criteria={
                        "L1": "No human approval loops",
                        "L2": "Ad-hoc manual review of some agent actions",
                        "L3": "Defined high-risk categories with mandatory approval workflows",
                        "L4": "Automated risk classification with intelligent routing to approvers",
                        "L5": "Adaptive approval with risk-based automation and continuous trust calibration",
                    },
                ),
                ControlDefinition(
                    control_id="S8.HUM.02",
                    title="Kill Switch / Emergency Stop",
                    description=(
                        "Implement emergency stop mechanisms to immediately halt AI agent "
                        "operations when unsafe behavior is detected."
                    ),
                    keywords=[
                        "kill switch", "emergency stop", "emergency shutdown",
                        "agent halt", "circuit breaker", "panic button",
                        "immediate termination",
                    ],
                    regex_patterns=[
                        r"(?i)kill[\s_-]?switch[\s_-]?(?:agent|AI)?",
                        r"(?i)emergency[\s_-]?stop[\s_-]?(?:agent|AI)?",
                        r"(?i)circuit[\s_-]?breaker[\s_-]?(?:agent|AI)?",
                        r"(?i)emergency[\s_-]?shutdown",
                    ],
                    absence_indicators=[
                        "no kill switch",
                        "no emergency stop",
                        "agents cannot be halted",
                    ],
                    questions=[
                        Question(
                            question_id="S8.HUM.02.Q1",
                            text="Is there a kill switch or emergency stop mechanism to immediately halt agent operations?",
                            guidance="Check for emergency stop buttons, circuit breakers, and rapid shutdown procedures.",
                            weight=1.0,
                        ),
                        Question(
                            question_id="S8.HUM.02.Q2",
                            text="Is the kill switch tested regularly and accessible to authorized personnel?",
                            guidance="Look for testing schedules, access controls on kill switch, and response time SLAs.",
                            weight=0.9,
                        ),
                    ],
                    risk_level=RiskLevel.CRITICAL,
                    weight=1.0,
                    architecture_layer="Human Oversight Stratum",
                    vulnerability_class="Human Oversight",
                    maturity_criteria={
                        "L1": "No kill switch or emergency stop",
                        "L2": "Manual process to stop agents (e.g., restart servers)",
                        "L3": "Dedicated kill switch with documented procedures",
                        "L4": "Automated circuit breakers with tested emergency procedures",
                        "L5": "Multi-level emergency controls with automated containment and recovery",
                    },
                ),
                ControlDefinition(
                    control_id="S8.HUM.03",
                    title="Escalation Mechanisms",
                    description=(
                        "Establish clear escalation paths for AI agents to route uncertain, "
                        "ambiguous, or high-stakes decisions to human operators."
                    ),
                    keywords=[
                        "escalation", "human escalation", "agent escalation",
                        "escalation path", "uncertainty handling", "human handoff",
                        "operator notification",
                    ],
                    regex_patterns=[
                        r"(?i)escalat[\w]*[\s_-]?(?:mechanism|path|procedure)[\s_-]?(?:agent|AI)?",
                        r"(?i)human[\s_-]?(?:escalat|handoff)",
                        r"(?i)agent[\s_-]?(?:escalat|uncertain[\w]*[\s_-]?handl)",
                    ],
                    absence_indicators=[
                        "no escalation mechanisms",
                        "agents do not escalate to humans",
                    ],
                    questions=[
                        Question(
                            question_id="S8.HUM.03.Q1",
                            text="Are escalation mechanisms in place for agents to route decisions to human operators?",
                            guidance="Check for escalation rules, routing logic, and human handoff procedures.",
                            weight=1.0,
                        ),
                    ],
                    risk_level=RiskLevel.HIGH,
                    weight=1.0,
                    architecture_layer="Human Oversight Stratum",
                    vulnerability_class="Human Oversight",
                    maturity_criteria={
                        "L1": "No escalation mechanisms",
                        "L2": "Agents log uncertainties but do not escalate",
                        "L3": "Defined escalation rules with human notification",
                        "L4": "Automated escalation with SLA tracking and intelligent routing",
                        "L5": "Adaptive escalation with confidence calibration and feedback loops",
                    },
                ),
            ],
        )

    def get_requirements(self) -> List[RequirementDefinition]:
        return [
            self._infrastructure_stratum(),
            self._runtime_stratum(),
            self._identity_stratum(),
            self._data_stratum(),
            self._model_stratum(),
            self._tooling_stratum(),
            self._policy_stratum(),
            self._human_oversight_stratum(),
        ]
