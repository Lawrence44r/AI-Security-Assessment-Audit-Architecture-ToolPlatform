#!/usr/bin/env python3
"""
Generates the comprehensive User Guide for the AI Security Assessment
Audit Architecture ToolPlatform as a Microsoft Word (.docx) document.
"""

from docx import Document
from docx.shared import Inches, Pt, Cm, RGBColor, Emu
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.style import WD_STYLE_TYPE
from docx.oxml.ns import qn, nsdecls
from docx.oxml import parse_xml
import os

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def set_cell_shading(cell, color_hex):
    """Apply background shading to a table cell."""
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{color_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def add_table_row(table, cells, bold=False, shading=None):
    row = table.add_row()
    for i, text in enumerate(cells):
        cell = row.cells[i]
        cell.text = ""
        p = cell.paragraphs[0]
        run = p.add_run(str(text))
        run.font.name = "Calibri"
        run.font.size = Pt(9)
        if bold:
            run.bold = True
            run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        if shading:
            set_cell_shading(cell, shading)
    return row


def set_table_header(table, headers, color="1A1A2E"):
    hdr = table.rows[0]
    for i, text in enumerate(headers):
        cell = hdr.cells[i]
        cell.text = ""
        p = cell.paragraphs[0]
        run = p.add_run(text)
        run.bold = True
        run.font.name = "Calibri"
        run.font.size = Pt(9)
        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        set_cell_shading(cell, color)


def add_bullet(doc, text, level=0, bold_prefix=""):
    p = doc.add_paragraph(style="List Bullet")
    p.paragraph_format.left_indent = Cm(1.27 + level * 0.63)
    if bold_prefix:
        run = p.add_run(bold_prefix)
        run.bold = True
        run.font.name = "Calibri"
        run.font.size = Pt(10)
        rest = p.add_run(text)
        rest.font.name = "Calibri"
        rest.font.size = Pt(10)
    else:
        run = p.add_run(text)
        run.font.name = "Calibri"
        run.font.size = Pt(10)
    return p


def add_code_block(doc, code_text):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(1.0)
    p.paragraph_format.space_before = Pt(4)
    p.paragraph_format.space_after = Pt(4)
    run = p.add_run(code_text)
    run.font.name = "Consolas"
    run.font.size = Pt(9)
    run.font.color.rgb = RGBColor(0x20, 0x20, 0x20)
    # Light gray background effect via shading on the paragraph
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="F0F0F0" w:val="clear"/>')
    p._p.get_or_add_pPr().append(shading)
    return p


def add_heading(doc, text, level=1):
    h = doc.add_heading(text, level=level)
    for run in h.runs:
        run.font.name = "Calibri"
        run.font.color.rgb = RGBColor(0x1A, 0x1A, 0x2E)
    return h


def add_para(doc, text, bold=False, italic=False, size=10):
    p = doc.add_paragraph()
    run = p.add_run(text)
    run.font.name = "Calibri"
    run.font.size = Pt(size)
    run.bold = bold
    run.italic = italic
    return p


# ---------------------------------------------------------------------------
# Main document generation
# ---------------------------------------------------------------------------

def build_guide():
    doc = Document()

    # -- Set default font globally --
    style = doc.styles["Normal"]
    font = style.font
    font.name = "Calibri"
    font.size = Pt(10)
    font.color.rgb = RGBColor(0x1A, 0x1A, 0x1A)

    # Fix heading styles to Calibri
    for i in range(1, 5):
        hs = doc.styles[f"Heading {i}"]
        hs.font.name = "Calibri"
        hs.font.color.rgb = RGBColor(0x1A, 0x1A, 0x2E)

    # ======================================================================
    # COVER PAGE
    # ======================================================================
    for _ in range(6):
        doc.add_paragraph()

    title_p = doc.add_paragraph()
    title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title_p.add_run("AI Security Assessment\nAudit Architecture ToolPlatform")
    run.font.name = "Calibri"
    run.font.size = Pt(28)
    run.bold = True
    run.font.color.rgb = RGBColor(0xFF, 0x45, 0x00)

    sub_p = doc.add_paragraph()
    sub_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = sub_p.add_run("Comprehensive User Guide")
    run.font.name = "Calibri"
    run.font.size = Pt(18)
    run.font.color.rgb = RGBColor(0x33, 0x33, 0x33)

    doc.add_paragraph()

    ver_p = doc.add_paragraph()
    ver_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = ver_p.add_run("Version 1.0  |  April 2026")
    run.font.name = "Calibri"
    run.font.size = Pt(12)
    run.font.color.rgb = RGBColor(0x66, 0x66, 0x66)

    doc.add_paragraph()

    author_p = doc.add_paragraph()
    author_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = author_p.add_run("Powered by Laurel Shield")
    run.font.name = "Calibri"
    run.font.size = Pt(14)
    run.bold = True
    run.font.color.rgb = RGBColor(0xFF, 0x45, 0x00)

    doc.add_page_break()

    # ======================================================================
    # TABLE OF CONTENTS (field-based)
    # ======================================================================
    add_heading(doc, "Table of Contents", level=1)
    add_para(doc, "(To update: right-click this section in Word and select 'Update Field')", italic=True, size=9)

    # Insert a TOC field
    p = doc.add_paragraph()
    run = p.add_run()
    fld_char_begin = parse_xml(f'<w:fldChar {nsdecls("w")} w:fldCharType="begin"/>')
    run._r.append(fld_char_begin)
    run2 = p.add_run()
    instr = parse_xml(f'<w:instrText {nsdecls("w")} xml:space="preserve"> TOC \\o "1-3" \\h \\z \\u </w:instrText>')
    run2._r.append(instr)
    run3 = p.add_run()
    fld_char_separate = parse_xml(f'<w:fldChar {nsdecls("w")} w:fldCharType="separate"/>')
    run3._r.append(fld_char_separate)
    run4 = p.add_run("[Right-click and Update Field to generate Table of Contents]")
    run4.font.name = "Calibri"
    run4.font.size = Pt(10)
    run4.font.color.rgb = RGBColor(0x99, 0x99, 0x99)
    run5 = p.add_run()
    fld_char_end = parse_xml(f'<w:fldChar {nsdecls("w")} w:fldCharType="end"/>')
    run5._r.append(fld_char_end)

    doc.add_page_break()

    # ======================================================================
    # 1. INTRODUCTION
    # ======================================================================
    add_heading(doc, "1. Introduction", level=1)

    add_heading(doc, "1.1 Purpose", level=2)
    add_para(doc,
        "The AI Security Assessment Audit Architecture ToolPlatform (AI SEC ASSESS) is a "
        "professional-grade, command-line security assessment tool designed to evaluate an "
        "organization's AI and machine learning systems against nine internationally recognized "
        "security frameworks. It provides comprehensive governance compliance assessment, "
        "vulnerability testing, regulatory readiness evaluation, and architecture gap analysis "
        "for AI systems, large language models (LLMs), and agentic AI deployments."
    )
    add_para(doc,
        "The tool is built with pure Python (standard library only — no pip installations required), "
        "making it portable, auditable, and deployable in air-gapped or restricted environments."
    )

    add_heading(doc, "1.2 Who Should Use This Tool", level=2)
    add_bullet(doc, "AI Security Engineers and Architects")
    add_bullet(doc, "Chief Information Security Officers (CISOs) and security leadership")
    add_bullet(doc, "Compliance and GRC (Governance, Risk, Compliance) professionals")
    add_bullet(doc, "AI/ML Engineers responsible for securing AI deployments")
    add_bullet(doc, "Internal and external auditors assessing AI security posture")
    add_bullet(doc, "Penetration testers conducting AI red team engagements")
    add_bullet(doc, "Data Protection Officers (DPOs) evaluating EU AI Act compliance")

    add_heading(doc, "1.3 Key Capabilities", level=2)
    add_bullet(doc, "Assessment across 9 AI security frameworks (244 controls, 412 questions)", bold_prefix="Multi-Framework Coverage: ")
    add_bullet(doc, "Compliance scoring (0-100) plus CMM-style maturity levels (L1-L5)", bold_prefix="Dual Scoring: ")
    add_bullet(doc, "Five operating modes: Assess, Vuln-Test, Regulate, Architect, Full", bold_prefix="Operating Modes: ")
    add_bullet(doc, "HTML (dark-themed interactive report), JSON, SARIF, CSV", bold_prefix="Multi-Format Export: ")
    add_bullet(doc, "Keyword, regex, and sensitive pattern scanning of project artifacts", bold_prefix="Artifact Scanning: ")
    add_bullet(doc, "Interactive questionnaire with session save/resume", bold_prefix="Questionnaire Engine: ")
    add_bullet(doc, "FAIR-inspired financial loss estimation by organization size", bold_prefix="Risk Quantification: ")
    add_bullet(doc, "Layered security architecture diagram and gap-based recommendations", bold_prefix="Architecture Builder: ")
    add_bullet(doc, "Automatic detection of AI models, packages, training data, and API keys", bold_prefix="AI Bill of Materials: ")
    add_bullet(doc, "Compare current assessment against a previous baseline for trend analysis", bold_prefix="Diff/Delta Reports: ")

    doc.add_page_break()

    # ======================================================================
    # 2. SYSTEM REQUIREMENTS & INSTALLATION
    # ======================================================================
    add_heading(doc, "2. System Requirements and Installation", level=1)

    add_heading(doc, "2.1 Prerequisites", level=2)
    add_bullet(doc, "Python 3.8 or higher (3.10+ recommended)")
    add_bullet(doc, "No additional packages required (pure standard library)")
    add_bullet(doc, "Windows, macOS, or Linux operating system")
    add_bullet(doc, "Terminal/command prompt access")

    add_heading(doc, "2.2 Installation", level=2)
    add_para(doc, "No installation step is required. Simply clone or copy the project directory:")
    add_code_block(doc,
        "git clone https://github.com/your-org/AI-Security-Assessment-Audit-Architecture-ToolPlatform.git\n"
        "cd AI-Security-Assessment-Audit-Architecture-ToolPlatform"
    )
    add_para(doc, "Verify the installation:")
    add_code_block(doc, "python ai_sec.py --version\n# Output: ai_sec.py 1.0.0")

    add_heading(doc, "2.3 Directory Structure", level=2)
    add_code_block(doc,
        "AI-Security-Assessment-Audit-Architecture-ToolPlatform/\n"
        "    ai_sec.py                    # CLI entry point\n"
        "    ai_sec/\n"
        "        __init__.py              # Package exports\n"
        "        models.py                # Data models and enums\n"
        "        artifact_collector.py    # File discovery + AI-BOM detection\n"
        "        assessor.py              # Scanner + Questionnaire + Scorer\n"
        "        architect.py             # Architecture Builder + SVG diagram\n"
        "        reporter.py              # Dark-themed HTML report generator\n"
        "        exporters.py             # JSON, SARIF, CSV export\n"
        "        risk_quantifier.py       # FAIR-inspired risk estimation\n"
        "        diff_engine.py           # Baseline comparison engine\n"
        "        frameworks/\n"
        "            __init__.py           # Framework plugin registry\n"
        "            base.py               # Abstract base class\n"
        "            nist_ai_rmf.py        # NIST AI RMF 1.0\n"
        "            owasp_llm_top10.py    # OWASP LLM Top 10 (2025)\n"
        "            owasp_agentic_top10.py# OWASP Agentic Top 10 (2026)\n"
        "            mitre_atlas.py        # MITRE ATLAS v5.4\n"
        "            iso_42001.py          # ISO/IEC 42001:2023\n"
        "            eu_ai_act.py          # EU AI Act (2024/1689)\n"
        "            maestro.py            # MAESTRO Agentic AI\n"
        "            ai_trism.py           # AI TRiSM (Gartner)\n"
        "            strata8.py            # STRATA-8 Agent Security"
    )

    doc.add_page_break()

    # ======================================================================
    # 3. FRAMEWORKS
    # ======================================================================
    add_heading(doc, "3. Supported AI Security Frameworks", level=1)

    add_para(doc,
        "The tool assesses AI security posture against nine frameworks, organized into three "
        "categories: Governance & Compliance, Vulnerability & Threat Testing, and Architecture & Maturity."
    )

    # Frameworks summary table
    fw_table = doc.add_table(rows=1, cols=6)
    fw_table.style = "Table Grid"
    fw_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_header(fw_table, ["#", "Framework", "Source", "Reqs", "Controls", "Questions"])
    frameworks = [
        ("1", "NIST AI RMF 1.0 + AI 600-1", "NIST", "4", "19", "46"),
        ("2", "OWASP Top 10 for LLM Applications", "OWASP", "10", "39", "61"),
        ("3", "OWASP Top 10 for Agentic Applications", "OWASP", "10", "35", "55"),
        ("4", "MITRE ATLAS v5.4", "MITRE", "8", "30", "46"),
        ("5", "ISO/IEC 42001:2023", "ISO", "6", "24", "42"),
        ("6", "EU AI Act (Regulation 2024/1689)", "EU", "4", "22", "41"),
        ("7", "MAESTRO Agentic AI Threat Model", "Community", "7", "31", "51"),
        ("8", "AI TRiSM", "Gartner", "4", "18", "28"),
        ("9", "STRATA-8 Agent Security Architecture", "Community", "8", "26", "42"),
    ]
    for fw in frameworks:
        add_table_row(fw_table, fw)
    add_table_row(fw_table, ("", "TOTALS", "", "61", "244", "412"), bold=True, shading="E8E8E8")

    doc.add_paragraph()

    # -- 3.1-3.9 Framework Details --
    fw_details = [
        ("3.1", "NIST AI Risk Management Framework (AI RMF) 1.0", "nist_ai_rmf",
         "Published by the National Institute of Standards and Technology, the AI RMF provides a structured approach to managing AI risks. The tool assesses the four core functions: Govern (AI policies, roles, inventory), Map (risk identification, stakeholder engagement), Measure (bias testing, security testing, reliability), and Manage (risk treatment, incident response, decommissioning). The GenAI supplement (AI 600-1) adds controls specific to generative AI risks including hallucination, data privacy, and content provenance."),
        ("3.2", "OWASP Top 10 for LLM Applications (2025)", "owasp_llm",
         "The OWASP Foundation's definitive taxonomy of LLM vulnerabilities. Covers: LLM01 Prompt Injection (direct/indirect), LLM02 Sensitive Information Disclosure, LLM03 Supply Chain Vulnerabilities, LLM04 Data and Model Poisoning, LLM05 Improper Output Handling, LLM06 Excessive Agency, LLM07 System Prompt Leakage, LLM08 Vector and Embedding Weaknesses, LLM09 Misinformation/Hallucination, and LLM10 Unbounded Consumption."),
        ("3.3", "OWASP Top 10 for Agentic Applications (2026)", "owasp_agentic",
         "Dedicated to agent-specific security risks: AGT01 Excessive Agency & Permissions, AGT02 Agent Identity Spoofing, AGT03 Tool & Function Poisoning, AGT04 Cascading Hallucinations, AGT05 Memory Poisoning, AGT06 Insecure Agent-to-Agent Communication, AGT07 MCP Tool Abuse, AGT08 Uncontrolled Delegation, AGT09 Agent Denial of Service, AGT10 Lack of Human Oversight."),
        ("3.4", "MITRE ATLAS v5.4", "mitre_atlas",
         "The Adversarial Threat Landscape for AI Systems (ATLAS) maps adversarial techniques against AI/ML systems using the MITRE ATT&CK-style matrix. Covers eight tactic categories: Reconnaissance, Resource Development, Initial Access, ML Attack Execution, Persistence, Evasion, Exfiltration, and Impact. Each tactic contains techniques that map to defensive controls."),
        ("3.5", "ISO/IEC 42001:2023", "iso_42001",
         "The international standard for AI Management Systems (AIMS). Structured around the ISO management system model: Context of the Organization, Leadership, Planning, Support & Operation, Performance Evaluation, and Improvement. Organizations pursuing ISO 42001 certification can use this tool to identify gaps and track readiness."),
        ("3.6", "EU AI Act (Regulation 2024/1689)", "eu_ai_act",
         "The European Union's comprehensive AI regulation. The tool assesses compliance across four areas: Risk Classification & Prohibited Practices, High-Risk AI System Requirements (risk management, data governance, documentation, logging, transparency, human oversight, accuracy/robustness/cybersecurity), Transparency & Limited-Risk Obligations, and Governance & Conformity Assessment. Penalties for non-compliance can reach 7% of global annual revenue."),
        ("3.7", "MAESTRO Agentic AI Threat Model", "maestro",
         "A layered threat model for agentic AI systems with seven security layers: Foundation Model, Data Operations, Agent Core, Tool Integration (including MCP security), Access Control, Deployment, and Observability. Each layer maps directly to the Architecture Builder for generating security architecture recommendations."),
        ("3.8", "AI TRiSM (Trust, Risk, Security Management)", "ai_trism",
         "Gartner's framework for enterprise AI governance organized into four pillars: Explainability (model interpretability, decision audit trails), ModelOps (lifecycle management, drift detection), AI Privacy (data minimization, consent, PII protection), and AI Security (adversarial robustness, runtime protection, threat modeling)."),
        ("3.9", "STRATA-8 Agent Security Architecture", "strata8",
         "A bottom-up security architecture for AI agents with eight strata: Infrastructure, Runtime, Identity, Data, Model, Tooling (MCP security), Policy/Guardrails, and Human Oversight. Each stratum represents a security boundary that maps to concrete architecture components."),
    ]

    for num, name, fid, desc in fw_details:
        add_heading(doc, f"{num} {name}", level=2)
        add_para(doc, f"Framework ID: {fid}", italic=True, size=9)
        add_para(doc, desc)

    doc.add_page_break()

    # ======================================================================
    # 4. OPERATING MODES
    # ======================================================================
    add_heading(doc, "4. Operating Modes", level=1)

    add_para(doc,
        "The tool supports five operating modes, each auto-selecting relevant frameworks. "
        "Modes can be overridden with manual framework selection using the -f flag."
    )

    mode_table = doc.add_table(rows=1, cols=4)
    mode_table.style = "Table Grid"
    set_table_header(mode_table, ["Mode Flag", "Name", "Frameworks", "Use Case"])
    modes = [
        ("--assess", "Governance", "NIST AI RMF + ISO 42001 + AI TRiSM", "Evaluate AI governance policies, risk management, and maturity"),
        ("--vuln-test", "Vulnerability", "OWASP LLM + OWASP Agentic + MITRE ATLAS", "Test for LLM and agentic AI vulnerabilities"),
        ("--regulate", "Regulatory", "EU AI Act + ISO 42001 + NIST AI RMF", "Assess readiness for AI regulations"),
        ("--architect", "Architecture", "MAESTRO + STRATA-8", "Identify architecture gaps and generate remediation diagram"),
        ("--full", "Full (default)", "All 9 frameworks", "Comprehensive assessment across all dimensions"),
    ]
    for m in modes:
        add_table_row(mode_table, m)

    doc.add_paragraph()

    add_heading(doc, "4.1 Mode Examples", level=2)
    add_para(doc, "Run a governance assessment:")
    add_code_block(doc, 'python ai_sec.py --assess --dirs ./docs --org "Acme Corp" --assessor "Jane Smith"')
    add_para(doc, "Run vulnerability testing with artifact scan only (no questionnaire):")
    add_code_block(doc, "python ai_sec.py --vuln-test --dirs ./src --no-questionnaire")
    add_para(doc, "Check EU AI Act regulatory readiness:")
    add_code_block(doc, 'python ai_sec.py --regulate --dirs ./compliance-docs --org "EU Corp"')
    add_para(doc, "Generate architecture gap analysis:")
    add_code_block(doc, "python ai_sec.py --architect --dirs ./infra --output-dir ./reports")

    doc.add_page_break()

    # ======================================================================
    # 5. COMMAND-LINE REFERENCE
    # ======================================================================
    add_heading(doc, "5. Command-Line Reference", level=1)

    add_heading(doc, "5.1 Basic Syntax", level=2)
    add_code_block(doc, "python ai_sec.py [MODE] [OPTIONS]")

    add_heading(doc, "5.2 All Options", level=2)

    opt_table = doc.add_table(rows=1, cols=4)
    opt_table.style = "Table Grid"
    set_table_header(opt_table, ["Option", "Argument", "Default", "Description"])
    options = [
        ("--assess", "", "", "Governance assessment mode"),
        ("--vuln-test", "", "", "Vulnerability testing mode"),
        ("--regulate", "", "", "Regulatory readiness mode"),
        ("--architect", "", "", "Architecture gap analysis mode"),
        ("--full", "", "(default)", "All 9 frameworks"),
        ("-f, --framework", "FRAMEWORK [...]", "", "Specific frameworks (overrides mode)"),
        ("--all-frameworks", "", "", "Run all 9 frameworks explicitly"),
        ("--files", "FILE [...]", "", "Specific artifact files to include"),
        ("--dirs", "DIR [...]", "", "Directories to scan for artifacts"),
        ("--no-recursive", "", "recursive", "Do not recurse into subdirectories"),
        ("--extensions", "EXT [...]", "", "Filter by file extensions (e.g., .py .yaml)"),
        ("--org", "NAME", "[Not Specified]", "Organization name"),
        ("--assessor", "NAME", "[Not Specified]", "Assessor name"),
        ("--scope", "TEXT", "Full AI security assessment", "Scope description"),
        ("--org-size", "{small,medium,large,enterprise}", "medium", "Organization size for risk quantification"),
        ("--no-questionnaire", "", "", "Skip interactive questionnaire"),
        ("--answers", "FILE", "", "JSON file with pre-filled answers"),
        ("--session-dir", "DIR", ".", "Directory for session save/resume files"),
        ("--output-dir", "DIR", ".", "Directory for generated reports"),
        ("--format", "{html,json,sarif,csv} [...]", "html", "Output format(s) — multiple allowed"),
        ("--baseline", "FILE", "", "Previous JSON report for diff analysis"),
        ("--verbose, -v", "", "", "Verbose output"),
        ("--version", "", "", "Show version number"),
    ]
    for opt in options:
        add_table_row(opt_table, opt)

    add_heading(doc, "5.3 Framework ID Reference", level=2)
    fid_table = doc.add_table(rows=1, cols=2)
    fid_table.style = "Table Grid"
    set_table_header(fid_table, ["Framework ID", "Framework Name"])
    fids = [
        ("nist_ai_rmf", "NIST AI Risk Management Framework 1.0"),
        ("owasp_llm", "OWASP Top 10 for LLM Applications (2025)"),
        ("owasp_agentic", "OWASP Top 10 for Agentic Applications (2026)"),
        ("mitre_atlas", "MITRE ATLAS v5.4"),
        ("iso_42001", "ISO/IEC 42001:2023"),
        ("eu_ai_act", "EU AI Act (Regulation 2024/1689)"),
        ("maestro", "MAESTRO Agentic AI Threat Model"),
        ("ai_trism", "AI TRiSM (Trust, Risk, Security Management)"),
        ("strata8", "STRATA-8 Agent Security Architecture"),
    ]
    for fid in fids:
        add_table_row(fid_table, fid)

    doc.add_page_break()

    # ======================================================================
    # 6. ASSESSMENT PIPELINE
    # ======================================================================
    add_heading(doc, "6. Assessment Pipeline", level=1)

    add_para(doc,
        "The tool follows a four-step pipeline for each selected framework. Understanding "
        "this pipeline helps you configure the tool for optimal results."
    )

    add_heading(doc, "6.1 Step 1 — Artifact Collection", level=2)
    add_para(doc,
        "The collector discovers and classifies files from the directories or file paths you specify. "
        "Files are classified by extension into artifact types: policy documents, configuration/code, "
        "logs, diagrams, AI model files, and training data. Duplicate files are automatically "
        "deduplicated by SHA-256 hash."
    )
    add_para(doc, "Recognized file types:", bold=True)

    art_table = doc.add_table(rows=1, cols=2)
    art_table.style = "Table Grid"
    set_table_header(art_table, ["Artifact Type", "File Extensions"])
    art_types = [
        ("Policy/Document", ".txt, .md, .rst, .doc, .docx"),
        ("Configuration/Code", ".py, .js, .ts, .go, .rs, .java, .yaml, .yml, .json, .toml, .xml, .conf, .cfg, .ini, .env, .tf, .hcl, .proto, .graphql, .sh, .bat, .ps1, .ipynb, .dockerfile"),
        ("Logs", ".log, .audit, .syslog"),
        ("Diagrams (presence-only)", ".pdf, .png, .jpg, .svg, .vsd, .drawio, .pptx"),
        ("AI Model Files (presence-only)", ".onnx, .pt, .pth, .h5, .hdf5, .pkl, .safetensors, .gguf, .ggml, .bin, .mlmodel, .tflite"),
        ("AI Training Data (presence-only)", ".parquet, .jsonl, .npy, .npz, .csv, .arrow"),
    ]
    for at in art_types:
        add_table_row(art_table, at)

    doc.add_paragraph()

    add_heading(doc, "6.1.1 AI Bill of Materials (AI-BOM) Detection", level=3)
    add_para(doc,
        "During collection, the tool automatically detects AI supply chain components:"
    )
    add_bullet(doc, "Model files (.pt, .h5, .onnx, .safetensors, .pkl) are cataloged with risk notes", bold_prefix="Model Files: ")
    add_bullet(doc, "requirements.txt and pyproject.toml are scanned for 50+ AI packages (OpenAI, Anthropic, LangChain, HuggingFace, ChromaDB, etc.)", bold_prefix="AI Packages: ")
    add_bullet(doc, ".jsonl, .parquet, .csv files are flagged as potential training data", bold_prefix="Training Data: ")
    add_bullet(doc, "Pickle (.pkl) files are flagged as CRITICAL risk — arbitrary code execution via deserialization", bold_prefix="Security Risks: ")

    add_heading(doc, "6.2 Step 2 — Scanning", level=2)
    add_para(doc,
        "The scanner searches readable artifacts for evidence relevant to each framework's controls "
        "using three detection methods:"
    )
    add_bullet(doc, "Case-insensitive substring matching against framework-specific terms (e.g., 'prompt injection', 'guardrails', 'model registry'). Weight: +0.12 per hit.", bold_prefix="Keyword Matching: ")
    add_bullet(doc, "Regular expression matching for structured patterns (e.g., API key formats, configuration patterns). Weight: +0.18 per match.", bold_prefix="Regex Pattern Matching: ")
    add_bullet(doc, "Detection of missing expected terms, indicating potential gaps. Weight: -0.15 per absence.", bold_prefix="Absence Detection: ")

    add_para(doc, "Sensitive Pattern Detection:", bold=True)
    add_para(doc,
        "The scanner also detects AI-specific security risks in code and configuration files:"
    )

    sens_table = doc.add_table(rows=1, cols=3)
    sens_table.style = "Table Grid"
    set_table_header(sens_table, ["Pattern", "Description", "Weight"])
    sens_patterns = [
        ("sk-[a-zA-Z0-9]{20,}", "OpenAI API key", "-1.0 (CRITICAL)"),
        ("sk-ant-[a-zA-Z0-9]{20,}", "Anthropic API key", "-1.0 (CRITICAL)"),
        ("hf_[a-zA-Z0-9]{20,}", "HuggingFace token", "-1.0 (CRITICAL)"),
        ("AIza[0-9A-Za-z_-]{35}", "Google AI API key", "-1.0 (CRITICAL)"),
        ("system_prompt = \"...", "Hardcoded system prompt", "-0.5"),
        ("<|im_start|>, [INST]", "Raw LLM template markers", "-0.3"),
        (".pkl / .pickle files", "Pickle deserialization risk", "-1.0 (CRITICAL)"),
    ]
    for sp in sens_patterns:
        add_table_row(sens_table, sp)

    doc.add_paragraph()

    add_heading(doc, "6.3 Step 3 — Questionnaire", level=2)
    add_para(doc,
        "The interactive questionnaire walks through each framework's controls, presenting "
        "questions with guidance. The assessor answers each question to evaluate the organization's "
        "implementation of security controls."
    )
    add_para(doc, "Answer options:", bold=True)

    ans_table = doc.add_table(rows=1, cols=3)
    ans_table.style = "Table Grid"
    set_table_header(ans_table, ["Answer", "Meaning", "Score Impact"])
    answers = [
        ("yes / y", "Control is fully implemented", "Full weight toward score"),
        ("no / n", "Control is not implemented", "Zero — generates gap finding"),
        ("partial / p", "Control is partially implemented", "50% weight — generates gap"),
        ("na / n/a", "Control is not applicable", "Excluded from scoring"),
        ("?", "Show guidance for this question", "No impact (informational)"),
        ("skip", "Skip entire requirement", "All controls marked N/A"),
    ]
    for a in answers:
        add_table_row(ans_table, a)

    doc.add_paragraph()
    add_para(doc, "Questionnaire modes:", bold=True)
    add_bullet(doc, "Default mode. Walks through all questions with save/resume capability.", bold_prefix="Interactive (default): ")
    add_bullet(doc, "Uses --no-questionnaire flag. Only artifact scanning contributes to scores.", bold_prefix="Skip: ")
    add_bullet(doc, "Uses --answers FILE. Loads responses from a JSON file for repeatable assessments.", bold_prefix="Pre-filled: ")
    add_bullet(doc, "Uses --session-dir. Progress is saved automatically; resume by re-running.", bold_prefix="Resume: ")

    add_heading(doc, "6.4 Step 4 — Scoring", level=2)
    add_para(doc, "Dual Scoring System:", bold=True)
    add_para(doc,
        "Each control receives two scores: a compliance score (0-100) and a maturity level (L1-L5)."
    )

    add_para(doc, "Compliance Scoring (0-100):", bold=True)
    add_bullet(doc, "Positive findings x 10, minus negative findings x 5, capped at 50", bold_prefix="Artifact Score (0-50 pts): ")
    add_bullet(doc, "(yes_weight + partial_weight x 0.5) / total_weight x 50", bold_prefix="Questionnaire Score (0-50 pts): ")
    add_bullet(doc, "min(100, artifact_score + questionnaire_score)", bold_prefix="Combined: ")

    add_para(doc, "Compliance Status Thresholds:", bold=True)
    status_table = doc.add_table(rows=1, cols=2)
    status_table.style = "Table Grid"
    set_table_header(status_table, ["Score Range", "Status"])
    statuses = [
        ("85-100", "Compliant"),
        ("60-84", "Partially Compliant"),
        ("1-59", "Non-Compliant"),
        ("0", "Not Assessed"),
    ]
    for s in statuses:
        add_table_row(status_table, s)

    doc.add_paragraph()
    add_para(doc, "Maturity Level Derivation:", bold=True)
    mat_table = doc.add_table(rows=1, cols=3)
    mat_table.style = "Table Grid"
    set_table_header(mat_table, ["Level", "Description", "Criteria"])
    mats = [
        ("L1 — Initial", "Ad hoc, no formal process", "No positive answers or evidence"),
        ("L2 — Developing", "Some processes defined but inconsistent", "Some yes/partial answers, limited evidence"),
        ("L3 — Defined", "Documented, standardized processes", "50%+ yes answers or partial with evidence"),
        ("L4 — Managed", "Measured, controlled, metrics-driven", "75%+ yes answers with artifact evidence"),
        ("L5 — Optimizing", "Continuous improvement, automated", "90%+ yes answers with strong artifact evidence"),
    ]
    for m in mats:
        add_table_row(mat_table, m)

    doc.add_page_break()

    # ======================================================================
    # 7. OUTPUT FORMATS
    # ======================================================================
    add_heading(doc, "7. Output Formats and Reports", level=1)

    add_heading(doc, "7.1 HTML Report", level=2)
    add_para(doc,
        "The primary output is a self-contained HTML file with a professional dark theme "
        "(black background, orange accents matching the Laurel Shield brand). The report "
        "requires no external dependencies — all CSS, JavaScript, and SVG charts are inline."
    )
    add_para(doc, "Report sections:", bold=True)
    add_bullet(doc, "Organization, assessor, date, scope, overall score donut, maturity badge", bold_prefix="Header Card: ")
    add_bullet(doc, "Risk posture summary, top 5 critical findings, maturity description", bold_prefix="Executive Summary: ")
    add_bullet(doc, "Grid of score cards with donut charts per framework", bold_prefix="Framework Score Cards: ")
    add_bullet(doc, "SVG polygon radar chart comparing all framework scores", bold_prefix="Radar Chart: ")
    add_bullet(doc, "Color-coded tabs with expandable requirement details, control tables, gaps, and recommendations", bold_prefix="Framework Tabs: ")
    add_bullet(doc, "Table of detected AI models, packages, training data with risk indicators", bold_prefix="AI Bill of Materials: ")
    add_bullet(doc, "FAIR-inspired annual loss range estimates by finding severity", bold_prefix="Risk Estimates: ")
    add_bullet(doc, "Layered architecture SVG diagram and prioritized recommendation table (architect mode)", bold_prefix="Architecture Section: ")
    add_bullet(doc, "Complete list of all scanned files with metadata", bold_prefix="Artifact Appendix: ")

    add_heading(doc, "7.2 JSON Export", level=2)
    add_para(doc,
        "Full structured JSON containing all assessment data — framework reports, control assessments, "
        "AI-BOM, risk estimates, and architecture recommendations. Useful for SIEM ingestion, "
        "automation pipelines, and as a baseline for diff reports."
    )
    add_code_block(doc, "python ai_sec.py --full --no-questionnaire --dirs ./src --format json")

    add_heading(doc, "7.3 SARIF Export", level=2)
    add_para(doc,
        "OASIS SARIF 2.1.0 format for integration with developer tools. Supported natively by "
        "GitHub Code Scanning, VS Code, Azure DevOps, and SonarQube. Each control becomes a rule "
        "and each gap becomes a result with severity level mapping."
    )
    sarif_table = doc.add_table(rows=1, cols=2)
    sarif_table.style = "Table Grid"
    set_table_header(sarif_table, ["Compliance Status", "SARIF Level"])
    sarif_maps = [
        ("Non-Compliant", "error"),
        ("Partially Compliant", "warning"),
        ("Compliant", "note"),
        ("Not Applicable / Not Assessed", "none"),
    ]
    for sm in sarif_maps:
        add_table_row(sarif_table, sm)

    doc.add_paragraph()

    add_heading(doc, "7.4 CSV Export", level=2)
    add_para(doc,
        "Flat CSV file with one row per control assessment. Columns: Framework, Requirement ID, "
        "Requirement Title, Control ID, Control Title, Score, Status, Maturity, Risk Level, Gaps, "
        "Recommendations. Useful for spreadsheet analysis and pivot tables."
    )

    add_heading(doc, "7.5 Multiple Format Export", level=2)
    add_para(doc, "Generate all four formats simultaneously:")
    add_code_block(doc, "python ai_sec.py --full --dirs ./src --format html json sarif csv --output-dir ./reports")

    doc.add_page_break()

    # ======================================================================
    # 8. ADVANCED FEATURES
    # ======================================================================
    add_heading(doc, "8. Advanced Features", level=1)

    add_heading(doc, "8.1 Risk Quantification (FAIR-Inspired)", level=2)
    add_para(doc,
        "For each Critical or High risk finding that is non-compliant or partially compliant, "
        "the tool generates a financial risk estimate using a simplified FAIR (Factor Analysis of "
        "Information Risk) methodology. Loss ranges are calibrated by organization size."
    )

    risk_table = doc.add_table(rows=1, cols=4)
    risk_table.style = "Table Grid"
    set_table_header(risk_table, ["Org Size", "Annual Loss Low", "Annual Loss High", "Multiplier"])
    risk_rows = [
        ("Small", "$10,000", "$100,000", "1.0x"),
        ("Medium", "$50,000", "$500,000", "2.5x"),
        ("Large", "$200,000", "$2,000,000", "5.0x"),
        ("Enterprise", "$1,000,000", "$10,000,000", "10.0x"),
    ]
    for rr in risk_rows:
        add_table_row(risk_table, rr)

    doc.add_paragraph()
    add_para(doc, "Risk level multipliers: CRITICAL = 3.0x, HIGH = 1.5x. Frequency is derived from the control score (lower scores indicate higher likelihood).")
    add_code_block(doc, 'python ai_sec.py --full --dirs ./src --org-size enterprise --org "Big Corp"')

    add_heading(doc, "8.2 Architecture Builder", level=2)
    add_para(doc,
        "The Architecture Builder analyzes assessment gaps from MAESTRO and STRATA-8 frameworks "
        "and maps them to eight canonical security architecture layers. It generates a prioritized "
        "remediation roadmap and an inline SVG layered diagram color-coded by assessment score."
    )
    add_para(doc, "Architecture layers (bottom-up):", bold=True)

    arch_table = doc.add_table(rows=1, cols=3)
    arch_table.style = "Table Grid"
    set_table_header(arch_table, ["Layer", "Components", "Focus Area"])
    arch_rows = [
        ("1. Infrastructure", "Compute, network, isolation", "Physical and virtual infrastructure security"),
        ("2. Runtime", "Sandboxes, MicroVMs, containers", "Execution environment hardening"),
        ("3. Data", "Vector DBs, RAG stores, pipelines", "Data isolation and pipeline integrity"),
        ("4. Model", "Foundation models, fine-tuned weights", "Model integrity and provenance"),
        ("5. Agent Core", "Reasoning, planning, memory", "Agent logic and memory protection"),
        ("6. Tool Integration", "MCP, function calling, APIs", "Tool authorization and sanitization"),
        ("7. Policy / Guardrails", "Input/output filtering, rate limits", "Content moderation and abuse prevention"),
        ("8. Human Oversight", "Approval loops, kill switches", "Human control and escalation"),
    ]
    for ar in arch_rows:
        add_table_row(arch_table, ar)

    doc.add_paragraph()
    add_code_block(doc, "python ai_sec.py --architect --dirs ./infra --output-dir ./reports")

    add_heading(doc, "8.3 Diff/Delta Reports", level=2)
    add_para(doc,
        "Compare a current assessment against a previous baseline to track improvement over time. "
        "First, generate a JSON baseline, then run a subsequent assessment with the --baseline flag."
    )
    add_code_block(doc,
        "# Step 1: Generate baseline\n"
        "python ai_sec.py --full --dirs ./src --format json --output-dir ./reports\n\n"
        "# Step 2: (After remediation work) Run diff against baseline\n"
        "python ai_sec.py --full --dirs ./src --baseline ./reports/ai_security_report_20260401_100000.json"
    )
    add_para(doc, "The diff report shows: overall score change, per-framework score deltas, "
             "new gaps introduced, gaps resolved, maturity level progressions, and trend indicators "
             "(improving/stable/declining).")

    add_heading(doc, "8.4 Pre-Filled Questionnaire Answers", level=2)
    add_para(doc,
        "For repeatable assessments, create a JSON file with pre-filled answers:"
    )
    add_code_block(doc,
        '[\n'
        '  {\n'
        '    "framework_id": "owasp_llm",\n'
        '    "requirement_id": "LLM01",\n'
        '    "control_id": "LLM01.1",\n'
        '    "question_text": "Are direct prompt injection defenses implemented?",\n'
        '    "answer": "yes",\n'
        '    "notes": "Using Guardrails AI + custom input filter",\n'
        '    "weight": 1.0\n'
        '  },\n'
        '  ...\n'
        ']'
    )
    add_code_block(doc, "python ai_sec.py --full --dirs ./src --answers ./answers.json")

    add_heading(doc, "8.5 Session Save and Resume", level=2)
    add_para(doc,
        "Long assessments (412 questions across all frameworks) can be interrupted with Ctrl+C "
        "and resumed later. Session files are saved automatically to the --session-dir directory."
    )
    add_code_block(doc,
        "# Start assessment (Ctrl+C to pause)\n"
        "python ai_sec.py --full --dirs ./src --session-dir ./sessions\n\n"
        "# Resume later (automatically picks up where you left off)\n"
        "python ai_sec.py --full --dirs ./src --session-dir ./sessions"
    )

    doc.add_page_break()

    # ======================================================================
    # 9. USAGE EXAMPLES
    # ======================================================================
    add_heading(doc, "9. Usage Examples", level=1)

    add_heading(doc, "9.1 Quick Start — Full Assessment", level=2)
    add_code_block(doc,
        '# Full assessment with all 9 frameworks, interactive questionnaire\n'
        'python ai_sec.py --full --dirs ./my-ai-project --org "Acme Corp" --assessor "Jane Smith"'
    )

    add_heading(doc, "9.2 Artifact-Only Scan (No Questionnaire)", level=2)
    add_code_block(doc,
        "# Scan source code for vulnerabilities without questionnaire\n"
        "python ai_sec.py --vuln-test --dirs ./src ./config --no-questionnaire --verbose"
    )

    add_heading(doc, "9.3 Single Framework Assessment", level=2)
    add_code_block(doc,
        "# Assess only against OWASP LLM Top 10\n"
        'python ai_sec.py -f owasp_llm --dirs ./src --org "Startup Inc"'
    )

    add_heading(doc, "9.4 EU AI Act Compliance Check", level=2)
    add_code_block(doc,
        "# Regulatory readiness for EU operations\n"
        'python ai_sec.py --regulate --dirs ./docs ./policies --org "EU Corp" --assessor "DPO Name"'
    )

    add_heading(doc, "9.5 Enterprise Assessment with All Exports", level=2)
    add_code_block(doc,
        "# Full assessment, enterprise risk profile, all export formats\n"
        "python ai_sec.py --full \\\n"
        "    --dirs ./src ./docs ./infra \\\n"
        '    --org "Global Corp" \\\n'
        '    --assessor "Security Team" \\\n'
        "    --org-size enterprise \\\n"
        "    --format html json sarif csv \\\n"
        "    --output-dir ./reports"
    )

    add_heading(doc, "9.6 CI/CD Integration", level=2)
    add_para(doc,
        "The tool returns exit code 0 if all controls are compliant/not-assessed, and exit code 1 "
        "if any control is non-compliant or partially compliant. This enables CI/CD gate checks:"
    )
    add_code_block(doc,
        "# GitHub Actions example\n"
        "- name: AI Security Assessment\n"
        "  run: |\n"
        "    python ai_sec.py --vuln-test --dirs ./src \\\n"
        "      --no-questionnaire --format sarif \\\n"
        "      --output-dir ./results\n\n"
        "- name: Upload SARIF\n"
        "  uses: github/codeql-action/upload-sarif@v3\n"
        "  with:\n"
        "    sarif_file: ./results/*.sarif"
    )

    add_heading(doc, "9.7 Tracking Improvement Over Time", level=2)
    add_code_block(doc,
        "# Quarterly assessment cycle\n"
        "# Q1: Initial baseline\n"
        "python ai_sec.py --full --dirs ./src --format json --output-dir ./baselines\n\n"
        "# Q2: Compare against Q1 baseline\n"
        "python ai_sec.py --full --dirs ./src --baseline ./baselines/ai_security_report_Q1.json"
    )

    doc.add_page_break()

    # ======================================================================
    # 10. SCORING METHODOLOGY
    # ======================================================================
    add_heading(doc, "10. Scoring Methodology Deep Dive", level=1)

    add_heading(doc, "10.1 Scoring Flow", level=2)
    add_para(doc,
        "The scoring engine processes each framework independently through a hierarchical "
        "aggregation: Control -> Requirement -> Framework -> Overall."
    )
    add_bullet(doc, "Artifact evidence (0-50 pts) + Questionnaire responses (0-50 pts) = Combined score (0-100). Maturity level derived from answer ratios and evidence strength.", bold_prefix="Control Level: ")
    add_bullet(doc, "Average of all control scores within the requirement. Maturity = average of control maturities.", bold_prefix="Requirement Level: ")
    add_bullet(doc, "Average of all requirement scores. Maturity = average of requirement maturities.", bold_prefix="Framework Level: ")
    add_bullet(doc, "Average of all framework scores. Maturity = average of framework maturities.", bold_prefix="Overall: ")

    add_heading(doc, "10.2 Risk Level Adjustment", level=2)
    add_para(doc,
        "Risk levels are dynamically adjusted based on compliance status:"
    )
    add_bullet(doc, "Risk level is downgraded by one tier (e.g., HIGH becomes MEDIUM)", bold_prefix="Compliant controls: ")
    add_bullet(doc, "Risk level is maintained at its base level", bold_prefix="Non-compliant controls: ")
    add_bullet(doc, "Critical risk is preserved even for base-CRITICAL non-compliant items", bold_prefix="Critical + Non-compliant: ")

    add_heading(doc, "10.3 Sensitive Data Penalties", level=2)
    add_para(doc,
        "Detection of exposed API keys, system prompts, or pickle files triggers a -20 point "
        "penalty on the affected requirement score, in addition to generating critical gap findings. "
        "This ensures that sensitive data exposure is treated with appropriate severity."
    )

    doc.add_page_break()

    # ======================================================================
    # 11. TROUBLESHOOTING
    # ======================================================================
    add_heading(doc, "11. Troubleshooting", level=1)

    issues = [
        ("No frameworks available to run",
         "This occurs when framework plugins haven't loaded. Verify Python 3.8+ and that the ai_sec/ directory structure is intact. Run: python -c \"from ai_sec.frameworks import REGISTRY; print(len(REGISTRY))\""),
        ("Empty report (all scores 0.0, Not Assessed)",
         "This is expected when running with --no-questionnaire and no artifact directories. Provide --dirs pointing to your AI project files, or run the interactive questionnaire."),
        ("Assessment paused / Ctrl+C",
         "Progress is saved automatically. Re-run the same command with the same --session-dir to resume where you left off."),
        ("Large file warnings",
         "Files over 10 MB trigger a warning. They will still be processed but may slow scanning. Use --extensions to filter to relevant file types."),
        ("SARIF file not recognized by GitHub",
         "Ensure the SARIF file is valid JSON and under 10 MB. GitHub Code Scanning has a 5000 result limit per file."),
        ("Diff report shows no changes",
         "The baseline JSON must have been generated by this tool's export_json function. Ensure the frameworks in both runs match."),
    ]

    for issue, solution in issues:
        add_para(doc, issue, bold=True)
        add_para(doc, solution)
        doc.add_paragraph()

    doc.add_page_break()

    # ======================================================================
    # 12. REFERENCES
    # ======================================================================
    add_heading(doc, "12. References", level=1)

    references = [
        ("NIST AI RMF 1.0", "National Institute of Standards and Technology", "AI Risk Management Framework (AI 100-1), January 2023", "https://airc.nist.gov/AI_RMF_Interactivity"),
        ("NIST AI 600-1", "NIST", "Generative AI Profile (Companion to AI RMF 1.0), July 2024", "https://airc.nist.gov/Docs/1"),
        ("OWASP Top 10 for LLM Applications", "OWASP Foundation", "Version 2025", "https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/"),
        ("OWASP Top 10 for Agentic Applications", "OWASP Foundation", "Version 2026", "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"),
        ("MITRE ATLAS", "MITRE Corporation", "Adversarial Threat Landscape for AI Systems, v5.4", "https://atlas.mitre.org/"),
        ("ISO/IEC 42001:2023", "International Organization for Standardization", "Information Technology — Artificial Intelligence — Management System", "https://www.iso.org/standard/81230.html"),
        ("EU AI Act", "European Union", "Regulation (EU) 2024/1689 — Artificial Intelligence Act", "https://eur-lex.europa.eu/eli/reg/2024/1689/oj"),
        ("MAESTRO", "Community Framework", "Multi-Agent Environment Security Threat Response and Operations", "Referenced in Tahir, Valdez Ladd, BJ Edward Taduran publications"),
        ("AI TRiSM", "Gartner", "Trust, Risk, and Security Management for AI", "https://www.gartner.com/en/articles/what-is-ai-trism"),
        ("STRATA-8", "Community Framework", "Bottom-Up Agent Security Architecture (8 Strata)", "Referenced in Towards AI publications"),
        ("FAIR", "FAIR Institute", "Factor Analysis of Information Risk — Quantitative Risk Analysis Standard", "https://www.fairinstitute.org/"),
        ("SARIF 2.1.0", "OASIS", "Static Analysis Results Interchange Format", "https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html"),
        ("CycloneDX ML-BOM", "OWASP", "Machine Learning Bill of Materials Specification", "https://cyclonedx.org/capabilities/mlbom/"),
        ("NIST CSF 2.0", "NIST", "Cybersecurity Framework Version 2.0, February 2024", "https://www.nist.gov/cyberframework"),
        ("US Executive Order 14110", "White House", "Safe, Secure, and Trustworthy Development and Use of AI, October 2023", "https://www.whitehouse.gov/briefing-room/presidential-actions/2023/10/30/executive-order-on-the-safe-secure-and-trustworthy-development-and-use-of-artificial-intelligence/"),
    ]

    ref_table = doc.add_table(rows=1, cols=4)
    ref_table.style = "Table Grid"
    set_table_header(ref_table, ["Reference", "Publisher", "Description", "URL / Source"])
    for ref in references:
        add_table_row(ref_table, ref)

    doc.add_page_break()

    # ======================================================================
    # 13. GLOSSARY
    # ======================================================================
    add_heading(doc, "13. Glossary", level=1)

    glossary = [
        ("AI-BOM", "AI Bill of Materials — an inventory of AI supply chain components (models, packages, data, APIs) detected in project artifacts."),
        ("AI-SPM", "AI Security Posture Management — continuous monitoring and assessment of an organization's AI security stance."),
        ("AIMS", "AI Management System — as defined by ISO/IEC 42001:2023."),
        ("ATLAS", "Adversarial Threat Landscape for AI Systems — MITRE's knowledge base of adversarial ML techniques."),
        ("Compliance Score", "A 0-100 numerical score indicating the degree of compliance with a specific control, requirement, or framework."),
        ("FAIR", "Factor Analysis of Information Risk — a quantitative risk analysis methodology used for financial risk estimation."),
        ("Guardrails", "Input/output filtering mechanisms that constrain AI behavior within acceptable boundaries."),
        ("LLM", "Large Language Model — a type of AI model trained on large text corpora (e.g., GPT, Claude, Gemini)."),
        ("MAESTRO", "Multi-Agent Environment Security Threat Response and Operations — a layered threat model for agentic AI."),
        ("Maturity Level", "A CMM-style assessment of process maturity from L1 (Initial) to L5 (Optimizing)."),
        ("MCP", "Model Context Protocol — a protocol for AI agents to interact with external tools and data sources."),
        ("Prompt Injection", "An attack where adversarial input is crafted to override an LLM's system instructions."),
        ("RAG", "Retrieval-Augmented Generation — a pattern where LLMs retrieve external documents to ground their responses."),
        ("SARIF", "Static Analysis Results Interchange Format — an OASIS standard for reporting security analysis results."),
        ("STRATA-8", "An 8-layer bottom-up security architecture model for AI agents."),
        ("TRiSM", "Trust, Risk, and Security Management — Gartner's framework for responsible AI governance."),
        ("Vector Database", "A database optimized for storing and querying vector embeddings (e.g., ChromaDB, Pinecone, Weaviate)."),
    ]

    gloss_table = doc.add_table(rows=1, cols=2)
    gloss_table.style = "Table Grid"
    set_table_header(gloss_table, ["Term", "Definition"])
    for term, defn in glossary:
        add_table_row(gloss_table, (term, defn))

    doc.add_page_break()

    # ======================================================================
    # 14. DOCUMENT HISTORY
    # ======================================================================
    add_heading(doc, "14. Document History", level=1)

    hist_table = doc.add_table(rows=1, cols=4)
    hist_table.style = "Table Grid"
    set_table_header(hist_table, ["Version", "Date", "Author", "Changes"])
    add_table_row(hist_table, ("1.0", "April 2026", "Laurel Shield", "Initial release — 9 frameworks, 244 controls, 412 questions"))

    doc.add_paragraph()
    doc.add_paragraph()

    # Footer
    footer_p = doc.add_paragraph()
    footer_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = footer_p.add_run("AI Security Assessment Audit Architecture ToolPlatform v1.0")
    run.font.name = "Calibri"
    run.font.size = Pt(8)
    run.font.color.rgb = RGBColor(0x99, 0x99, 0x99)
    run2 = footer_p.add_run("\nPowered by Laurel Shield  |  https://security.laurelshield.com")
    run2.font.name = "Calibri"
    run2.font.size = Pt(8)
    run2.font.color.rgb = RGBColor(0xFF, 0x45, 0x00)

    # ======================================================================
    # SAVE
    # ======================================================================
    output_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "AI-SEC-ASSESS-User-Guide.docx"
    )
    doc.save(output_path)
    print(f"Guide generated: {output_path}")
    return output_path


if __name__ == "__main__":
    build_guide()
