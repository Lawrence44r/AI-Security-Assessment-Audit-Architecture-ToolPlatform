#!/usr/bin/env python3
"""
Generates the comprehensive User Guide for the AI Security Assessment
Audit Architecture ToolPlatform as a Microsoft Word (.docx) document.

Designed to be beginner-friendly — a 10-year-old should be able to follow
every step. Includes evidence-to-framework mapping, real-world recipes,
and day-to-day usage walkthroughs.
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


def add_numbered(doc, text, level=0, bold_prefix=""):
    p = doc.add_paragraph(style="List Number")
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


def add_tip_box(doc, text):
    """Add a visually distinct tip/note paragraph."""
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.5)
    run = p.add_run("TIP: ")
    run.bold = True
    run.font.name = "Calibri"
    run.font.size = Pt(10)
    run.font.color.rgb = RGBColor(0xFF, 0x45, 0x00)
    run2 = p.add_run(text)
    run2.font.name = "Calibri"
    run2.font.size = Pt(10)
    run2.italic = True
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="FFF8F0" w:val="clear"/>')
    p._p.get_or_add_pPr().append(shading)
    return p


def add_warning_box(doc, text):
    """Add a visually distinct warning paragraph."""
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.5)
    run = p.add_run("WARNING: ")
    run.bold = True
    run.font.name = "Calibri"
    run.font.size = Pt(10)
    run.font.color.rgb = RGBColor(0xCC, 0x00, 0x00)
    run2 = p.add_run(text)
    run2.font.name = "Calibri"
    run2.font.size = Pt(10)
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="FFF0F0" w:val="clear"/>')
    p._p.get_or_add_pPr().append(shading)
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
    run = sub_p.add_run("Step-by-Step User Guide")
    run.font.name = "Calibri"
    run.font.size = Pt(18)
    run.font.color.rgb = RGBColor(0x33, 0x33, 0x33)

    doc.add_paragraph()

    tagline = doc.add_paragraph()
    tagline.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = tagline.add_run("Everything you need to know to assess any AI system's security.\nWritten so anyone can follow along.")
    run.font.name = "Calibri"
    run.font.size = Pt(11)
    run.italic = True
    run.font.color.rgb = RGBColor(0x55, 0x55, 0x55)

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
    # TABLE OF CONTENTS
    # ======================================================================
    add_heading(doc, "Table of Contents", level=1)
    add_para(doc, "(To update: right-click this section in Word and select 'Update Field')", italic=True, size=9)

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
    # 1. WHAT IS THIS TOOL? (Plain English)
    # ======================================================================
    add_heading(doc, "1. What Is This Tool?", level=1)

    add_para(doc,
        "Imagine you built a robot that uses AI (artificial intelligence) to help people. "
        "Before you let people use it, you need to check: Is it safe? Could someone trick it? "
        "Does it follow the rules? This tool helps you answer all of those questions."
    )
    add_para(doc,
        "The AI Security Assessment Tool checks your AI project against 9 different security "
        "checklists (called \"frameworks\") created by world-class organizations like NIST, OWASP, "
        "MITRE, ISO, and the European Union. Think of it like a doctor doing a full check-up on your AI system."
    )

    add_heading(doc, "1.1 What It Does (In Simple Terms)", level=2)
    add_numbered(doc, "It looks at your project files (code, configuration, documents, AI models).")
    add_numbered(doc, "It searches for security problems like leaked passwords or unsafe settings.")
    add_numbered(doc, "It asks you questions about how your AI system works.")
    add_numbered(doc, "It gives you a score (0 to 100) and a maturity grade (Level 1 to Level 5).")
    add_numbered(doc, "It creates a beautiful report showing what's good and what needs fixing.")
    add_numbered(doc, "It tells you how much money you could lose if you don't fix the problems.")
    add_numbered(doc, "It draws a security architecture diagram showing what layers you need.")

    add_heading(doc, "1.2 Who Can Use This Tool?", level=2)
    add_para(doc,
        "Anyone! You don't need to be a security expert. The tool guides you step by step. "
        "Here's how different people use it:"
    )
    add_bullet(doc, "Use it to make sure your AI chatbot, agent, or model is safe before launching it.", bold_prefix="Developers and Engineers: ")
    add_bullet(doc, "Use it to check if your company follows AI security laws and standards.", bold_prefix="Compliance Officers: ")
    add_bullet(doc, "Use it to see the big picture — your AI risk level and what it could cost.", bold_prefix="Managers and Executives: ")
    add_bullet(doc, "Use it as a structured checklist to audit AI systems.", bold_prefix="Auditors: ")
    add_bullet(doc, "Use it to find vulnerabilities in AI systems you're testing.", bold_prefix="Penetration Testers: ")
    add_bullet(doc, "Use it to learn about AI security by exploring the 9 frameworks.", bold_prefix="Students and Learners: ")

    add_heading(doc, "1.3 What You Need Before Starting", level=2)
    add_para(doc, "Before you run the tool, make sure you have:")
    add_numbered(doc, "A computer (Windows, Mac, or Linux).")
    add_numbered(doc, "Python installed (version 3.8 or newer). If you're not sure, open your terminal and type: python --version")
    add_numbered(doc, "The tool files downloaded to your computer.")
    add_numbered(doc, "The folder(s) containing the AI project you want to assess (your code, documents, configs, etc.).")

    add_tip_box(doc, "No extra software needed! This tool uses only Python's built-in features. You don't need to install anything else.")

    doc.add_page_break()

    # ======================================================================
    # 2. GETTING STARTED — YOUR FIRST ASSESSMENT IN 5 MINUTES
    # ======================================================================
    add_heading(doc, "2. Getting Started — Your First Assessment in 5 Minutes", level=1)

    add_para(doc,
        "Let's run your very first security assessment. Follow these steps exactly — "
        "copy and paste the commands into your terminal."
    )

    add_heading(doc, "Step 1: Open Your Terminal", level=2)
    add_bullet(doc, "Press the Windows key, type \"cmd\" or \"PowerShell\", and press Enter.", bold_prefix="Windows: ")
    add_bullet(doc, "Open Finder, go to Applications > Utilities > Terminal.", bold_prefix="Mac: ")
    add_bullet(doc, "Press Ctrl + Alt + T.", bold_prefix="Linux: ")

    add_heading(doc, "Step 2: Go to the Tool Folder", level=2)
    add_para(doc, "Type this command and press Enter:")
    add_code_block(doc, "cd path/to/AI-Security-Assessment-Audit-Architecture-ToolPlatform")
    add_para(doc, "Replace \"path/to/\" with the actual location on your computer. For example:")
    add_code_block(doc, "cd C:\\Users\\YourName\\Documents\\AI-Security-Assessment-Audit-Architecture-ToolPlatform")

    add_heading(doc, "Step 3: Check That It Works", level=2)
    add_para(doc, "Type this command to make sure everything is set up:")
    add_code_block(doc, "python ai_sec.py --version")
    add_para(doc, "You should see:  ai_sec.py 1.0.0")
    add_para(doc, "If you see an error, check that Python is installed and you're in the right folder.")

    add_heading(doc, "Step 4: Run Your First Scan", level=2)
    add_para(doc, "Now point the tool at your AI project and run it. This example skips the questionnaire so you get instant results:")
    add_code_block(doc,
        "python ai_sec.py --full --dirs C:\\path\\to\\your-ai-project --no-questionnaire"
    )
    add_para(doc, "What happens:")
    add_numbered(doc, "The tool scans all files in your AI project folder.")
    add_numbered(doc, "It checks for security issues across all 9 frameworks.")
    add_numbered(doc, "It creates an HTML report file in the current folder.")
    add_numbered(doc, "It shows a summary in your terminal with scores and issues found.")

    add_heading(doc, "Step 5: Open Your Report", level=2)
    add_para(doc,
        "The tool creates a file named something like: ai_security_report_20260405_143022.html. "
        "Double-click it to open in your web browser. You'll see a beautiful dark-themed dashboard "
        "with charts, scores, and detailed findings."
    )

    add_tip_box(doc, "Want the full assessment with questions? Remove --no-questionnaire and the tool will walk you through each question one by one.")

    doc.add_page_break()

    # ======================================================================
    # 3. THE 9 FRAMEWORKS — PLAIN ENGLISH GUIDE
    # ======================================================================
    add_heading(doc, "3. The 9 Security Frameworks — What They Are and When to Use Each One", level=1)

    add_para(doc,
        "The tool includes 9 security checklists (\"frameworks\"). Each one looks at your AI system "
        "from a different angle. You don't always need all 9 — below is a plain-English explanation "
        "of each one, so you can pick the right ones for your situation."
    )

    fw_simple = [
        ("3.1", "NIST AI RMF", "nist_ai_rmf",
         "Think of this as the \"government rulebook\" for AI safety.",
         "Created by the U.S. National Institute of Standards and Technology, this framework helps you set up proper AI governance. It checks 4 areas:\n\n"
         "  GOVERN — Do you have AI policies, assigned roles, and an inventory of all AI systems?\n"
         "  MAP — Have you identified what could go wrong and who is affected?\n"
         "  MEASURE — Do you test your AI for bias, errors, and security weaknesses?\n"
         "  MANAGE — If something goes wrong, do you have a plan to fix it?",
         "You work at a company that uses AI and your boss asks: \"Are we managing AI risks properly?\"",
         "Policy documents (.docx, .pdf, .md), risk assessment spreadsheets, governance procedures, AI inventory lists, incident response plans"),

        ("3.2", "OWASP Top 10 for LLM Applications", "owasp_llm",
         "Think of this as the \"hacker's checklist\" for chatbots and language models.",
         "Created by OWASP (the same people behind web security standards), this lists the 10 most dangerous attacks against AI chatbots and language models:\n\n"
         "  LLM01 — Prompt Injection: Someone tricks your AI into ignoring its rules\n"
         "  LLM02 — Sensitive Info Disclosure: Your AI accidentally reveals secrets\n"
         "  LLM03 — Supply Chain: A third-party model or library has hidden dangers\n"
         "  LLM04 — Data Poisoning: Someone corrupts the data your AI learned from\n"
         "  LLM05 — Improper Output Handling: Your AI's responses are used unsafely\n"
         "  LLM06 — Excessive Agency: Your AI can do too many things without permission\n"
         "  LLM07 — System Prompt Leakage: Someone extracts your AI's secret instructions\n"
         "  LLM08 — Vector/Embedding Weaknesses: Your AI's memory database has flaws\n"
         "  LLM09 — Misinformation: Your AI confidently states things that are wrong\n"
         "  LLM10 — Unbounded Consumption: Your AI uses too many resources (costs money!)",
         "You built a chatbot (using OpenAI, Claude, Gemini, etc.) and want to make sure no one can hack it.",
         "Source code (.py, .js, .ts), config files (.yaml, .json, .env, .toml), API integration code, prompt templates, requirements.txt"),

        ("3.3", "OWASP Top 10 for Agentic Applications", "owasp_agentic",
         "Think of this as the \"safety checklist\" for AI agents that take actions.",
         "This is for AI systems that don't just chat — they actually DO things (send emails, run code, browse the web, use tools). The 10 risks:\n\n"
         "  AGT01 — Excessive Agency: The agent can do more than it should\n"
         "  AGT02 — Identity Spoofing: Someone pretends to be the agent (or vice versa)\n"
         "  AGT03 — Tool Poisoning: The tools the agent uses have been tampered with\n"
         "  AGT04 — Cascading Hallucinations: The agent's mistakes multiply across a chain\n"
         "  AGT05 — Memory Poisoning: Someone corrupts the agent's memory/context\n"
         "  AGT06 — Insecure Agent-to-Agent Communication: Agents talking to each other unsafely\n"
         "  AGT07 — MCP Tool Abuse: Model Context Protocol tools are misused\n"
         "  AGT08 — Uncontrolled Delegation: The agent passes tasks to others without checks\n"
         "  AGT09 — Agent Denial of Service: Someone makes the agent crash or get stuck\n"
         "  AGT10 — No Human Oversight: No human can stop or review the agent's actions",
         "You have an AI agent that uses tools, calls APIs, runs code, or makes decisions on its own.",
         "Agent code, tool definitions, MCP server configs, function-calling code, agent workflow files, permission configs"),

        ("3.4", "MITRE ATLAS", "mitre_atlas",
         "Think of this as the \"attack encyclopedia\" — every known way to attack AI systems.",
         "MITRE ATLAS is like a dictionary of AI attacks. It organizes attacks into 8 stages, just like how a burglar plans a break-in:\n\n"
         "  1. Reconnaissance — The attacker studies your AI system\n"
         "  2. Resource Development — They prepare their attack tools\n"
         "  3. Initial Access — They find a way in\n"
         "  4. ML Attack Execution — They attack the AI model itself\n"
         "  5. Persistence — They make sure they can come back\n"
         "  6. Evasion — They hide their tracks\n"
         "  7. Exfiltration — They steal your model or data\n"
         "  8. Impact — They cause damage",
         "You want to understand ALL the ways an attacker could target your AI system, or you're doing a red team exercise.",
         "Model files (.pt, .h5, .onnx, .safetensors), training data, API configs, deployment configs (.tf, .yaml), monitoring/logging configs"),

        ("3.5", "ISO/IEC 42001:2023", "iso_42001",
         "Think of this as the \"official certification\" standard for AI management.",
         "ISO 42001 is an international standard that says: \"Here is the RIGHT way to manage AI in an organization.\" It covers 6 areas:\n\n"
         "  1. Context — Understanding your organization and its AI use\n"
         "  2. Leadership — Management commitment and responsibility\n"
         "  3. Planning — Risk assessment and treatment\n"
         "  4. Support & Operations — Running AI systems properly\n"
         "  5. Performance Evaluation — Measuring how well you're doing\n"
         "  6. Improvement — Continuously getting better",
         "Your company wants ISO 42001 certification, or a customer/partner requires it.",
         "AI policies, management review documents, risk registers, training records, audit reports, process documentation (.docx, .pdf, .md)"),

        ("3.6", "EU AI Act", "eu_ai_act",
         "Think of this as the \"law book\" — actual legal requirements for AI in Europe.",
         "The EU AI Act is a real law (not just a guideline) that applies to anyone deploying AI for European users. It classifies AI into risk tiers:\n\n"
         "  UNACCEPTABLE RISK — Banned AI (social scoring, mass surveillance)\n"
         "  HIGH RISK — Strictly regulated (hiring AI, credit scoring, medical AI)\n"
         "  LIMITED RISK — Must tell users they're talking to AI\n"
         "  MINIMAL RISK — Few requirements\n\n"
         "Penalties for breaking this law: up to 7% of your company's GLOBAL annual revenue!",
         "Your AI product is used by anyone in Europe, or your company operates in the EU.",
         "Risk classification documents, data governance policies, technical documentation, transparency disclosures, human oversight procedures, conformity declarations"),

        ("3.7", "MAESTRO", "maestro",
         "Think of this as the \"layer cake\" — 7 security layers for AI agents.",
         "MAESTRO looks at AI agents from bottom to top, like layers of a cake:\n\n"
         "  Layer 1 — Foundation Model: Is your base AI model secure?\n"
         "  Layer 2 — Data Operations: Is your data pipeline safe?\n"
         "  Layer 3 — Agent Core: Is the agent's brain protected?\n"
         "  Layer 4 — Tool Integration: Are the agent's tools trustworthy?\n"
         "  Layer 5 — Access Control: Who can use what?\n"
         "  Layer 6 — Deployment: Is it deployed safely?\n"
         "  Layer 7 — Observability: Can you see what the agent is doing?",
         "You're building or running AI agents and want to make sure every layer is secure.",
         "Agent architecture docs, deployment configs (.yaml, .tf, .dockerfile), monitoring setups, access control policies, tool integration configs"),

        ("3.8", "AI TRiSM", "ai_trism",
         "Think of this as the \"trust checklist\" — can people trust your AI?",
         "Gartner's AI TRiSM framework focuses on 4 pillars that make AI trustworthy:\n\n"
         "  1. Explainability — Can you explain WHY your AI made a decision?\n"
         "  2. ModelOps — Do you manage your AI models properly (versioning, monitoring, updates)?\n"
         "  3. AI Privacy — Does your AI protect personal data?\n"
         "  4. AI Security — Is your AI protected against attacks?",
         "Your organization wants to build trust in its AI systems, especially for customer-facing AI.",
         "Model documentation, monitoring dashboards, privacy policies, bias testing reports, model cards, data processing agreements"),

        ("3.9", "STRATA-8", "strata8",
         "Think of this as the \"building blocks\" — 8 security layers from the ground up.",
         "STRATA-8 builds security from the bottom up, like stacking building blocks:\n\n"
         "  Stratum 1 — Infrastructure: Servers, networks, isolation\n"
         "  Stratum 2 — Runtime: Sandboxes and containers\n"
         "  Stratum 3 — Identity: Who is who? Authentication.\n"
         "  Stratum 4 — Data: Data protection and isolation\n"
         "  Stratum 5 — Model: Model integrity and provenance\n"
         "  Stratum 6 — Tooling: MCP and tool security\n"
         "  Stratum 7 — Policy/Guardrails: Input/output filtering\n"
         "  Stratum 8 — Human Oversight: Kill switches and approvals",
         "You want to design or review the security architecture of an AI agent system.",
         "Infrastructure diagrams, Dockerfiles, Kubernetes configs, network policies, IAM configs, guardrail definitions, approval workflow docs"),
    ]

    for num, name, fid, analogy, description, when_to_use, evidence_types in fw_simple:
        add_heading(doc, f"{num} {name}", level=2)
        add_para(doc, analogy, bold=True, size=10)
        add_para(doc, f"Framework ID (for commands):  {fid}", italic=True, size=9)
        add_para(doc, description)
        p = doc.add_paragraph()
        run = p.add_run("When to use it: ")
        run.bold = True
        run.font.name = "Calibri"
        run.font.size = Pt(10)
        run.font.color.rgb = RGBColor(0xFF, 0x45, 0x00)
        run2 = p.add_run(when_to_use)
        run2.font.name = "Calibri"
        run2.font.size = Pt(10)
        p2 = doc.add_paragraph()
        run3 = p2.add_run("What evidence/files to give it: ")
        run3.bold = True
        run3.font.name = "Calibri"
        run3.font.size = Pt(10)
        run3.font.color.rgb = RGBColor(0x1A, 0x1A, 0x2E)
        run4 = p2.add_run(evidence_types)
        run4.font.name = "Calibri"
        run4.font.size = Pt(10)

    doc.add_page_break()

    # ======================================================================
    # 4. WHICH FRAMEWORK DO I NEED? — THE DECISION GUIDE
    # ======================================================================
    add_heading(doc, "4. Which Framework Do I Need? — The Decision Guide", level=1)

    add_para(doc,
        "Not sure which framework to use? Follow this simple guide. "
        "Find your situation in the left column and use the recommended framework(s) on the right."
    )

    add_heading(doc, "4.1 Pick by Your Situation", level=2)

    sit_table = doc.add_table(rows=1, cols=3)
    sit_table.style = "Table Grid"
    sit_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_header(sit_table, ["Your Situation", "Use This Mode", "Command to Run"])
    situations = [
        ("I just want to check everything", "--full (default)", "python ai_sec.py --full --dirs ./my-project"),
        ("I built a chatbot and want to find vulnerabilities", "--vuln-test", "python ai_sec.py --vuln-test --dirs ./src"),
        ("My company needs to follow AI laws (EU AI Act)", "--regulate", "python ai_sec.py --regulate --dirs ./docs"),
        ("My boss wants to know if we manage AI risks properly", "--assess", "python ai_sec.py --assess --dirs ./docs"),
        ("I need a security architecture diagram", "--architect", "python ai_sec.py --architect --dirs ./src"),
        ("I'm auditing an AI system for certification", "--full", "python ai_sec.py --full --dirs ./project"),
        ("I want to test just one specific framework", "-f <name>", "python ai_sec.py -f owasp_llm --dirs ./src"),
    ]
    for s in situations:
        add_table_row(sit_table, s)

    doc.add_paragraph()

    add_heading(doc, "4.2 Pick by What Files/Evidence You Have", level=2)
    add_para(doc,
        "Look at what's in your project folder. The type of files you have tells you which framework gives the best results:"
    )

    ev_table = doc.add_table(rows=1, cols=3)
    ev_table.style = "Table Grid"
    ev_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_header(ev_table, ["What You Have", "Best Framework(s)", "Framework ID(s)"])
    evidence_map = [
        ("Python/JS source code with OpenAI/Claude API calls", "OWASP LLM Top 10", "owasp_llm"),
        ("AI agent code with tool-calling / MCP", "OWASP Agentic + MAESTRO", "owasp_agentic, maestro"),
        ("AI model files (.pt, .h5, .onnx, .safetensors)", "MITRE ATLAS + STRATA-8", "mitre_atlas, strata8"),
        ("Pickle files (.pkl) — dangerous!", "MITRE ATLAS (critical finding)", "mitre_atlas"),
        ("Config files (.yaml, .json, .env, .toml)", "OWASP LLM + STRATA-8", "owasp_llm, strata8"),
        ("Policy documents, risk assessments (.docx, .pdf)", "NIST AI RMF + ISO 42001", "nist_ai_rmf, iso_42001"),
        ("EU compliance docs, risk classifications", "EU AI Act", "eu_ai_act"),
        ("Privacy policies, data processing agreements", "AI TRiSM + EU AI Act", "ai_trism, eu_ai_act"),
        ("Infrastructure configs (Docker, K8s, Terraform)", "STRATA-8 + MAESTRO", "strata8, maestro"),
        ("Monitoring/logging configs", "MAESTRO + AI TRiSM", "maestro, ai_trism"),
        ("requirements.txt or pyproject.toml (with AI packages)", "OWASP LLM (supply chain)", "owasp_llm"),
        ("Training data (.jsonl, .parquet, .csv)", "MITRE ATLAS + NIST AI RMF", "mitre_atlas, nist_ai_rmf"),
        ("Everything / mixed project", "Use --full (all 9 frameworks)", "all"),
    ]
    for e in evidence_map:
        add_table_row(ev_table, e)

    doc.add_paragraph()

    add_heading(doc, "4.3 Pick by Your Industry", level=2)

    ind_table = doc.add_table(rows=1, cols=3)
    ind_table.style = "Table Grid"
    set_table_header(ind_table, ["Your Industry", "Most Important Frameworks", "Why"])
    industries = [
        ("Healthcare / Medical AI", "EU AI Act + ISO 42001 + NIST AI RMF", "Medical AI is \"high-risk\" under EU AI Act; regulators require formal governance"),
        ("Finance / Banking", "EU AI Act + NIST AI RMF + OWASP LLM", "Credit scoring AI is high-risk; financial regulators expect NIST alignment"),
        ("Technology / SaaS", "OWASP LLM + OWASP Agentic + STRATA-8", "Your product IS the AI — vulnerability testing is priority #1"),
        ("Government / Public Sector", "NIST AI RMF + ISO 42001", "US government requires NIST alignment; international bodies use ISO"),
        ("Retail / E-commerce", "OWASP LLM + AI TRiSM + EU AI Act", "Customer-facing chatbots need trust + legal compliance"),
        ("Education", "NIST AI RMF + AI TRiSM", "Fairness, bias, and privacy are top concerns"),
        ("Defense / Military", "MITRE ATLAS + MAESTRO + STRATA-8", "Adversarial threat modeling is critical; architecture must be hardened"),
        ("Startup (any industry)", "OWASP LLM + --full scan", "Start with vulnerability testing; use full scan before funding rounds"),
    ]
    for ind in industries:
        add_table_row(ind_table, ind)

    doc.add_page_break()

    # ======================================================================
    # 5. STEP-BY-STEP WALKTHROUGHS FOR COMMON TASKS
    # ======================================================================
    add_heading(doc, "5. Step-by-Step Walkthroughs for Everyday Tasks", level=1)

    add_para(doc,
        "This section walks you through the most common things you'll do with this tool. "
        "Each walkthrough is numbered step-by-step — just follow along."
    )

    # -- 5.1 Quick scan --
    add_heading(doc, "5.1 Quick Scan: \"Is My AI Project Safe?\" (5 minutes)", level=2)
    add_para(doc, "Use this when you just want a fast answer without answering questions.", bold=True)
    add_numbered(doc, "Open your terminal.")
    add_numbered(doc, "Navigate to the tool folder:")
    add_code_block(doc, "cd path/to/AI-Security-Assessment-Audit-Architecture-ToolPlatform")
    add_numbered(doc, "Run the scan (replace the path with YOUR project folder):")
    add_code_block(doc, "python ai_sec.py --full --dirs C:\\my-ai-project --no-questionnaire")
    add_numbered(doc, "Look at the terminal output. You'll see scores like:")
    add_code_block(doc,
        "  [PASS] 85.0  NIST AI RMF 1.0              L4 Managed\n"
        "  [PART] 62.0  OWASP LLM Top 10 2025        L3 Defined\n"
        "  [FAIL] 38.0  EU AI Act                     L2 Developing"
    )
    add_numbered(doc, "Open the HTML report (the .html file created in the current folder) in your browser.")
    add_numbered(doc, "Focus on anything marked [FAIL] — those are your highest-priority issues.")
    add_tip_box(doc, "PASS = You're doing great (85+). PART = Needs improvement (60-84). FAIL = Serious gaps (below 60).")

    # -- 5.2 Full assessment --
    add_heading(doc, "5.2 Full Assessment with Questions (30-60 minutes)", level=2)
    add_para(doc, "Use this when you want the most accurate and complete results.", bold=True)
    add_numbered(doc, "Open your terminal and navigate to the tool folder.")
    add_numbered(doc, "Run the full assessment:")
    add_code_block(doc,
        'python ai_sec.py --full --dirs C:\\my-ai-project --org "My Company" --assessor "Your Name"'
    )
    add_numbered(doc, "The tool will ask you questions one by one. For each question, type one of these answers:")

    ans_table = doc.add_table(rows=1, cols=3)
    ans_table.style = "Table Grid"
    set_table_header(ans_table, ["Type This", "What It Means", "When to Use It"])
    answers = [
        ("yes  (or just y)", "We fully do this", "When the security control is completely in place"),
        ("no  (or just n)", "We don't do this", "When you haven't implemented this at all"),
        ("partial  (or just p)", "We partly do this", "When it's started but not finished"),
        ("na", "Doesn't apply to us", "When the question is irrelevant to your system"),
        ("?", "Show me a hint", "When you don't understand the question"),
        ("skip", "Skip this whole section", "When an entire area doesn't apply"),
    ]
    for a in answers:
        add_table_row(ans_table, a)

    doc.add_paragraph()
    add_numbered(doc, "You can stop anytime by pressing Ctrl+C. Your answers are saved automatically!")
    add_numbered(doc, "To continue later, just run the exact same command again. It picks up where you left off.")
    add_numbered(doc, "When finished, open the HTML report for your full results.")
    add_tip_box(doc, "If you don't know the answer to a question, type ? to see guidance. If you're still unsure, type partial — it's better than guessing.")

    # -- 5.3 Scanning a single framework --
    add_heading(doc, "5.3 Scan for One Specific Thing", level=2)
    add_para(doc, "Use this when you only care about one framework.", bold=True)
    add_para(doc, "Here are some common single-framework commands:")
    add_para(doc, "Check for LLM vulnerabilities only:", bold=True)
    add_code_block(doc, "python ai_sec.py -f owasp_llm --dirs ./src --no-questionnaire")
    add_para(doc, "Check EU AI Act compliance only:", bold=True)
    add_code_block(doc, "python ai_sec.py -f eu_ai_act --dirs ./docs ./policies")
    add_para(doc, "Check for known AI attack techniques only:", bold=True)
    add_code_block(doc, "python ai_sec.py -f mitre_atlas --dirs ./src ./models")
    add_para(doc, "Check agent security only:", bold=True)
    add_code_block(doc, "python ai_sec.py -f owasp_agentic --dirs ./agents")
    add_para(doc, "Check two frameworks together:", bold=True)
    add_code_block(doc, "python ai_sec.py -f owasp_llm mitre_atlas --dirs ./src")

    # -- 5.4 Architecture diagram --
    add_heading(doc, "5.4 Get a Security Architecture Diagram", level=2)
    add_para(doc, "Use this when you need a visual diagram of your security layers.", bold=True)
    add_numbered(doc, "Run the architect mode:")
    add_code_block(doc, "python ai_sec.py --architect --dirs C:\\my-ai-project --no-questionnaire")
    add_numbered(doc, "Open the HTML report. Scroll down to the \"Architecture\" section.")
    add_numbered(doc, "You'll see an SVG diagram showing 8 security layers, color-coded:")
    add_bullet(doc, "The layer is well-covered (score 70+)", bold_prefix="Green: ")
    add_bullet(doc, "The layer needs work (score 40-69)", bold_prefix="Yellow: ")
    add_bullet(doc, "The layer has serious gaps (score below 40)", bold_prefix="Red: ")
    add_numbered(doc, "Below the diagram, you'll find a table of specific recommendations for each weak layer.")

    # -- 5.5 Export for different audiences --
    add_heading(doc, "5.5 Export Results for Different People", level=2)
    add_para(doc, "Different people need different formats. Here's what to use:", bold=True)

    exp_table = doc.add_table(rows=1, cols=3)
    exp_table.style = "Table Grid"
    set_table_header(exp_table, ["Who Needs It", "Format", "Command to Add"])
    exports = [
        ("Your boss / executives / board", "HTML (beautiful visual report)", "--format html  (this is the default)"),
        ("Developers / GitHub", "SARIF (shows in GitHub Code Scanning)", "--format sarif"),
        ("Data analysts / spreadsheets", "CSV (open in Excel)", "--format csv"),
        ("Automation / CI/CD / SIEM", "JSON (machine-readable)", "--format json"),
        ("Everyone (all formats at once)", "All four", "--format html json sarif csv"),
    ]
    for e in exports:
        add_table_row(exp_table, e)

    doc.add_paragraph()
    add_para(doc, "Example: generate all four formats at once:")
    add_code_block(doc,
        "python ai_sec.py --full --dirs ./src --format html json sarif csv --output-dir ./reports"
    )

    # -- 5.6 Track improvement --
    add_heading(doc, "5.6 Track Your Progress Over Time", level=2)
    add_para(doc, "Use this to show how your security improves month over month.", bold=True)
    add_para(doc, "FIRST TIME — Create a baseline:", bold=True)
    add_code_block(doc,
        "python ai_sec.py --full --dirs ./src --format json --output-dir ./baselines"
    )
    add_para(doc, "NEXT TIME — Compare against the baseline:", bold=True)
    add_code_block(doc,
        "python ai_sec.py --full --dirs ./src --baseline ./baselines/ai_security_report_20260401_100000.json"
    )
    add_para(doc, "The report will show:")
    add_bullet(doc, "Score went up or down for each framework")
    add_bullet(doc, "Which gaps were fixed since last time")
    add_bullet(doc, "Which new gaps appeared")
    add_bullet(doc, "Maturity level changes (e.g., L2 -> L3)")
    add_bullet(doc, "Trend arrows: improving / stable / declining")

    # -- 5.7 CI/CD --
    add_heading(doc, "5.7 Add to Your CI/CD Pipeline (Automated Checks)", level=2)
    add_para(doc, "Use this to automatically check AI security every time code is pushed.", bold=True)
    add_para(doc, "The tool returns exit code 0 (success) if everything passes, and exit code 1 (failure) if any control fails. This lets CI/CD systems gate deployments.")
    add_para(doc, "GitHub Actions example:", bold=True)
    add_code_block(doc,
        "- name: AI Security Assessment\n"
        "  run: |\n"
        "    python ai_sec.py --vuln-test --dirs ./src \\\n"
        "      --no-questionnaire --format sarif \\\n"
        "      --output-dir ./results\n\n"
        "- name: Upload SARIF to GitHub\n"
        "  uses: github/codeql-action/upload-sarif@v3\n"
        "  with:\n"
        "    sarif_file: ./results/*.sarif"
    )

    doc.add_page_break()

    # ======================================================================
    # 6. UNDERSTANDING YOUR REPORT
    # ======================================================================
    add_heading(doc, "6. Understanding Your Report — What Everything Means", level=1)

    add_heading(doc, "6.1 The Scores", level=2)
    add_para(doc, "Every control, requirement, and framework gets TWO scores:")
    add_para(doc, "Compliance Score (0 to 100):", bold=True)
    add_bullet(doc, "You're doing great. Keep it up.", bold_prefix="85-100 = COMPLIANT: ")
    add_bullet(doc, "You're on the right track but have gaps to fill.", bold_prefix="60-84 = PARTIALLY COMPLIANT: ")
    add_bullet(doc, "Serious problems. Fix these first.", bold_prefix="1-59 = NON-COMPLIANT: ")
    add_bullet(doc, "Not enough evidence to score (provide more files or answer questions).", bold_prefix="0 = NOT ASSESSED: ")

    add_para(doc, "Maturity Level (L1 to L5):", bold=True)
    mat_table = doc.add_table(rows=1, cols=3)
    mat_table.style = "Table Grid"
    set_table_header(mat_table, ["Level", "Name", "What It Means (Simply)"])
    mats = [
        ("L1", "Initial", "You're winging it. No real process exists."),
        ("L2", "Developing", "You've started thinking about it but it's inconsistent."),
        ("L3", "Defined", "You have documented processes that people follow."),
        ("L4", "Managed", "You measure and track how well it works."),
        ("L5", "Optimizing", "You continuously improve and automate."),
    ]
    for m in mats:
        add_table_row(mat_table, m)

    doc.add_paragraph()
    add_tip_box(doc, "Most organizations start at L1-L2. Getting to L3 is a big achievement. L4-L5 is world-class.")

    add_heading(doc, "6.2 How Scores Are Calculated", level=2)
    add_para(doc, "Each control gets up to 100 points from two sources:")
    add_bullet(doc, "The tool scans your files looking for security keywords, patterns, and problems. This gives 0-50 points based on what it finds.", bold_prefix="File Scanning (up to 50 points): ")
    add_bullet(doc, "Your answers to the questionnaire give 0-50 points. \"Yes\" = full points. \"Partial\" = half points. \"No\" = zero.", bold_prefix="Questionnaire (up to 50 points): ")
    add_bullet(doc, "File score + Questionnaire score = Total (capped at 100).", bold_prefix="Total: ")
    add_warning_box(doc, "If the scanner finds exposed API keys or dangerous pickle files, it deducts 20 points from the affected requirement. This is intentional — leaked secrets are a critical risk.")

    add_heading(doc, "6.3 The HTML Report Sections", level=2)
    add_para(doc, "When you open the HTML report in your browser, here's what each section shows:")
    add_numbered(doc, "Your organization name, assessor name, date, overall score donut chart, and maturity badge.", bold_prefix="Header Card: ")
    add_numbered(doc, "A plain-language summary for executives — top 5 issues and what to fix first.", bold_prefix="Executive Summary: ")
    add_numbered(doc, "A card for each framework showing its score as a donut chart.", bold_prefix="Score Cards: ")
    add_numbered(doc, "A spider/radar chart comparing all frameworks at a glance.", bold_prefix="Radar Chart: ")
    add_numbered(doc, "Click a framework tab to see every requirement, control, gap, and recommendation.", bold_prefix="Framework Tabs: ")
    add_numbered(doc, "A list of all AI models, packages, and training data detected in your project.", bold_prefix="AI Bill of Materials: ")
    add_numbered(doc, "How much money you could lose if problems aren't fixed (based on your org size).", bold_prefix="Risk Estimates: ")
    add_numbered(doc, "A color-coded layered diagram of your AI security architecture (architect mode only).", bold_prefix="Architecture Diagram: ")

    doc.add_page_break()

    # ======================================================================
    # 7. WHAT THE TOOL LOOKS FOR IN YOUR FILES
    # ======================================================================
    add_heading(doc, "7. What the Tool Looks For in Your Files", level=1)

    add_para(doc,
        "When you point the tool at a folder, it scans your files looking for specific things. "
        "Here's exactly what it looks for and why."
    )

    add_heading(doc, "7.1 File Types It Understands", level=2)

    ft_table = doc.add_table(rows=1, cols=3)
    ft_table.style = "Table Grid"
    set_table_header(ft_table, ["File Type", "Extensions", "What the Tool Does with It"])
    file_types = [
        ("Policy Documents", ".txt, .md, .rst, .doc, .docx", "Reads them and searches for governance keywords (policy, risk, audit, etc.)"),
        ("Source Code", ".py, .js, .ts, .go, .rs, .java", "Reads them and searches for security patterns (API keys, prompts, configs, etc.)"),
        ("Config Files", ".yaml, .yml, .json, .toml, .xml, .env, .conf, .cfg, .ini", "Reads them and looks for AI settings, API endpoints, security configs"),
        ("Infrastructure", ".tf, .hcl, .dockerfile, .sh, .bat, .ps1", "Checks for deployment security, container configs, scripts"),
        ("Notebooks", ".ipynb", "Searches Jupyter notebooks for AI/ML code patterns"),
        ("Logs", ".log, .audit, .syslog", "Checks for monitoring and logging evidence"),
        ("Diagrams", ".pdf, .png, .jpg, .svg, .drawio, .pptx", "Notes their presence (proves documentation exists) but doesn't read content"),
        ("AI Models", ".pt, .pth, .h5, .onnx, .safetensors, .gguf, .ggml, .pkl", "Notes their presence for the AI Bill of Materials. Flags .pkl as CRITICAL risk"),
        ("Training Data", ".parquet, .jsonl, .npy, .npz, .csv, .arrow", "Notes presence as AI training data evidence"),
    ]
    for ft in file_types:
        add_table_row(ft_table, ft)

    doc.add_paragraph()

    add_heading(doc, "7.2 Dangerous Things It Catches", level=2)
    add_para(doc, "The scanner automatically detects these critical security problems:")

    danger_table = doc.add_table(rows=1, cols=3)
    danger_table.style = "Table Grid"
    set_table_header(danger_table, ["What It Finds", "Why It's Dangerous", "What to Do"])
    dangers = [
        ("OpenAI API key (sk-...)", "Anyone who gets this key can use your OpenAI account and rack up charges", "Move the key to a secure vault (like AWS Secrets Manager) and remove it from code"),
        ("Anthropic API key (sk-ant-...)", "Same as above — full access to your Claude/Anthropic account", "Use environment variables instead of hardcoding keys"),
        ("HuggingFace token (hf_...)", "Someone could access your private models and datasets", "Rotate the token and use .env files (add .env to .gitignore)"),
        ("Google AI key (AIza...)", "Access to Google's AI services on your account", "Move to a key management service"),
        ("Hardcoded system prompt", "Attackers can extract and study your AI's instructions to find weaknesses", "Load system prompts from a secure config, not hardcoded in source"),
        ("Raw LLM template markers", "Shows your AI's prompt structure, making prompt injection easier", "Use a prompt templating library and don't expose raw templates"),
        ("Pickle files (.pkl)", "Pickle files can run ANY code when loaded — a major attack vector", "Use .safetensors or .onnx instead. Never load untrusted pickle files"),
    ]
    for d in dangers:
        add_table_row(danger_table, d)

    doc.add_paragraph()

    add_heading(doc, "7.3 AI Packages It Recognizes", level=2)
    add_para(doc,
        "When the tool finds a requirements.txt or pyproject.toml, it checks for 50+ AI-related packages. "
        "These are added to your AI Bill of Materials. Examples include:"
    )
    add_bullet(doc, "openai, anthropic, google-generativeai, cohere, replicate", bold_prefix="LLM Providers: ")
    add_bullet(doc, "langchain, llama-index, autogen, crewai, semantic-kernel", bold_prefix="Agent Frameworks: ")
    add_bullet(doc, "chromadb, pinecone-client, weaviate-client, qdrant-client, faiss-cpu", bold_prefix="Vector Databases: ")
    add_bullet(doc, "transformers, torch, tensorflow, keras, scikit-learn, xgboost", bold_prefix="ML/AI Libraries: ")
    add_bullet(doc, "guardrails-ai, nemo-guardrails, rebuff", bold_prefix="Safety Tools: ")

    doc.add_page_break()

    # ======================================================================
    # 8. ALL COMMAND OPTIONS EXPLAINED
    # ======================================================================
    add_heading(doc, "8. All Command Options Explained", level=1)

    add_para(doc, "Here is every option you can use, explained in plain English.")

    add_heading(doc, "8.1 The Basic Command Shape", level=2)
    add_code_block(doc, "python ai_sec.py [MODE] [OPTIONS]")
    add_para(doc, "Everything in [brackets] is optional. If you don't specify anything, it runs --full by default.")

    add_heading(doc, "8.2 Mode Options (Pick ONE)", level=2)
    add_para(doc, "These tell the tool WHAT kind of assessment to run:")

    mode_table = doc.add_table(rows=1, cols=3)
    mode_table.style = "Table Grid"
    set_table_header(mode_table, ["Option", "What It Does", "Frameworks It Uses"])
    modes = [
        ("--full", "Runs ALL 9 frameworks (this is the default)", "All 9"),
        ("--assess", "Checks your AI governance and policies", "NIST AI RMF + ISO 42001 + AI TRiSM"),
        ("--vuln-test", "Hunts for security vulnerabilities in your AI", "OWASP LLM + OWASP Agentic + MITRE ATLAS"),
        ("--regulate", "Checks if you follow AI regulations", "EU AI Act + ISO 42001 + NIST AI RMF"),
        ("--architect", "Analyzes your security architecture + draws a diagram", "MAESTRO + STRATA-8"),
    ]
    for m in modes:
        add_table_row(mode_table, m)

    doc.add_paragraph()

    add_heading(doc, "8.3 Telling the Tool Where Your Files Are", level=2)

    dir_table = doc.add_table(rows=1, cols=3)
    dir_table.style = "Table Grid"
    set_table_header(dir_table, ["Option", "What It Does", "Example"])
    dir_opts = [
        ("--dirs FOLDER1 FOLDER2 ...", "Scan these folders (and their subfolders)", "--dirs ./src ./docs ./config"),
        ("--files FILE1 FILE2 ...", "Scan these specific files only", "--files ./config.yaml ./main.py"),
        ("--no-recursive", "Don't look inside subfolders", "--dirs ./src --no-recursive"),
        ("--extensions .py .yaml ...", "Only scan files with these extensions", "--extensions .py .yaml .json"),
    ]
    for d in dir_opts:
        add_table_row(dir_table, d)

    doc.add_paragraph()

    add_heading(doc, "8.4 Framework Selection", level=2)

    fw_table = doc.add_table(rows=1, cols=3)
    fw_table.style = "Table Grid"
    set_table_header(fw_table, ["Option", "What It Does", "Example"])
    fw_opts = [
        ("-f FRAMEWORK ...", "Run specific framework(s) by ID", "-f owasp_llm mitre_atlas"),
        ("--all-frameworks", "Explicitly run all 9 frameworks", "--all-frameworks"),
    ]
    for f in fw_opts:
        add_table_row(fw_table, f)

    doc.add_paragraph()
    add_para(doc, "Framework IDs you can use with -f:", bold=True)
    fid_table = doc.add_table(rows=1, cols=2)
    fid_table.style = "Table Grid"
    set_table_header(fid_table, ["Type This", "You Get This Framework"])
    fids = [
        ("nist_ai_rmf", "NIST AI Risk Management Framework"),
        ("owasp_llm", "OWASP Top 10 for LLM Applications"),
        ("owasp_agentic", "OWASP Top 10 for Agentic Applications"),
        ("mitre_atlas", "MITRE ATLAS (AI attack techniques)"),
        ("iso_42001", "ISO/IEC 42001 (AI management certification)"),
        ("eu_ai_act", "EU AI Act (European law)"),
        ("maestro", "MAESTRO (agent threat model)"),
        ("ai_trism", "AI TRiSM (trust & risk management)"),
        ("strata8", "STRATA-8 (agent security architecture)"),
    ]
    for fid in fids:
        add_table_row(fid_table, fid)

    doc.add_paragraph()

    add_heading(doc, "8.5 Output Options", level=2)

    out_table = doc.add_table(rows=1, cols=3)
    out_table.style = "Table Grid"
    set_table_header(out_table, ["Option", "What It Does", "Example"])
    out_opts = [
        ("--format html json sarif csv", "Choose output format(s). Default is html. You can pick multiple.", "--format html json"),
        ("--output-dir FOLDER", "Save reports to this folder. Default is current folder.", "--output-dir ./reports"),
        ("--org NAME", "Add your organization name to the report", '--org "My Company"'),
        ("--assessor NAME", "Add the assessor's name to the report", '--assessor "Jane Smith"'),
        ("--scope TEXT", "Describe what you're assessing", '--scope "Production chatbot v2.1"'),
    ]
    for o in out_opts:
        add_table_row(out_table, o)

    doc.add_paragraph()

    add_heading(doc, "8.6 Questionnaire Options", level=2)

    q_table = doc.add_table(rows=1, cols=3)
    q_table.style = "Table Grid"
    set_table_header(q_table, ["Option", "What It Does", "When to Use"])
    q_opts = [
        ("--no-questionnaire", "Skip all questions, only scan files", "Quick scans, CI/CD pipelines, initial triage"),
        ("--answers FILE", "Load answers from a JSON file", "Repeatable assessments, team-wide standards"),
        ("--session-dir FOLDER", "Save/resume questionnaire progress", "Long assessments done over multiple sessions"),
    ]
    for q in q_opts:
        add_table_row(q_table, q)

    doc.add_paragraph()

    add_heading(doc, "8.7 Advanced Options", level=2)

    adv_table = doc.add_table(rows=1, cols=3)
    adv_table.style = "Table Grid"
    set_table_header(adv_table, ["Option", "What It Does", "Example"])
    adv_opts = [
        ("--org-size small|medium|large|enterprise", "Your org size (affects risk dollar estimates)", "--org-size enterprise"),
        ("--baseline FILE", "Compare against a previous JSON report", "--baseline ./baseline.json"),
        ("--verbose / -v", "Show extra detail during scanning", "-v"),
        ("--version", "Show the tool version", "--version"),
    ]
    for a in adv_opts:
        add_table_row(adv_table, a)

    doc.add_page_break()

    # ======================================================================
    # 9. REAL-WORLD RECIPES — COPY-PASTE COMMANDS
    # ======================================================================
    add_heading(doc, "9. Real-World Recipes — Copy-Paste Commands", level=1)

    add_para(doc,
        "Here are ready-to-use commands for common situations. Just copy, paste, and "
        "change the folder paths to match your project."
    )

    recipes = [
        ("9.1", "\"I just built a chatbot with OpenAI and want to check it's safe\"",
         'python ai_sec.py --vuln-test --dirs ./src --no-questionnaire --org "My Startup"',
         "Scans your source code for the top 10 LLM vulnerabilities, agent risks, and known AI attack patterns. No questions asked — instant results."),

        ("9.2", "\"My company needs to prove EU AI Act compliance before our audit\"",
         'python ai_sec.py --regulate --dirs ./docs ./policies ./src --org "EU Corp" --assessor "DPO Name"',
         "Checks EU AI Act + ISO 42001 + NIST AI RMF. Asks detailed compliance questions. Generates a report suitable for auditors."),

        ("9.3", "\"I want to scan my entire AI project and generate every report format\"",
         'python ai_sec.py --full --dirs ./my-ai-project --format html json sarif csv --output-dir ./reports --org "Acme" --org-size large',
         "Full 9-framework assessment with all 4 export formats. HTML for humans, JSON for automation, SARIF for GitHub, CSV for Excel."),

        ("9.4", "\"I'm a penetration tester and need to test this AI system for attacks\"",
         "python ai_sec.py -f mitre_atlas owasp_llm owasp_agentic --dirs ./target-system -v",
         "Runs the three most attack-focused frameworks with verbose output showing every finding."),

        ("9.5", "\"I need a security architecture diagram for my AI agent\"",
         "python ai_sec.py --architect --dirs ./agent-project --no-questionnaire --output-dir ./diagrams",
         "Generates an 8-layer security architecture SVG diagram color-coded by your current security coverage."),

        ("9.6", "\"I want to show my boss we've improved since last quarter\"",
         "python ai_sec.py --full --dirs ./src --baseline ./reports/q1_baseline.json --format html --output-dir ./reports",
         "Compares against your Q1 baseline and shows improvement trends, resolved gaps, and score changes."),

        ("9.7", "\"I want to use pre-filled answers so my whole team gives the same answers\"",
         "python ai_sec.py --full --dirs ./src --answers ./standard-answers.json --format html json",
         "Loads answers from a JSON file so every team member produces consistent results."),

        ("9.8", "\"I just want to check one thing — are there leaked API keys in my code?\"",
         "python ai_sec.py -f owasp_llm --dirs ./src --no-questionnaire -v",
         "Even a single-framework scan checks for all sensitive patterns (API keys, system prompts, pickle files)."),

        ("9.9", "\"I need to assess an AI project but I can only work on it 15 minutes at a time\"",
         "python ai_sec.py --full --dirs ./src --session-dir ./my-session",
         "Start answering questions. Press Ctrl+C when you need to stop. Run the same command later to continue exactly where you left off."),

        ("9.10", "\"I want to check just my model files and training data\"",
         "python ai_sec.py -f mitre_atlas strata8 --dirs ./models ./data --extensions .pt .h5 .onnx .safetensors .pkl .jsonl .parquet",
         "Focuses only on model and data files. The AI-BOM section will show all detected models and training data."),
    ]

    for num, title, command, explanation in recipes:
        add_heading(doc, f"{num} {title}", level=2)
        add_code_block(doc, command)
        add_para(doc, explanation, italic=True)

    doc.add_page_break()

    # ======================================================================
    # 10. RISK ESTIMATES — UNDERSTANDING THE MONEY NUMBERS
    # ======================================================================
    add_heading(doc, "10. Risk Estimates — Understanding the Money Numbers", level=1)

    add_para(doc,
        "For every serious problem the tool finds, it estimates how much money your organization could "
        "lose per year if you don't fix it. This helps you explain to management WHY security matters."
    )

    add_heading(doc, "10.1 How It Works", level=2)
    add_para(doc, "The tool uses your organization size (set with --org-size) to estimate losses:")

    risk_table = doc.add_table(rows=1, cols=3)
    risk_table.style = "Table Grid"
    set_table_header(risk_table, ["Org Size", "Base Loss Range (per issue)", "When to Use"])
    risk_rows = [
        ("small", "$10,000 - $100,000 / year", "Startups, small teams (under 50 people)"),
        ("medium (default)", "$50,000 - $500,000 / year", "Mid-size companies (50-500 people)"),
        ("large", "$200,000 - $2,000,000 / year", "Large companies (500-5,000 people)"),
        ("enterprise", "$1,000,000 - $10,000,000 / year", "Global enterprises (5,000+ people)"),
    ]
    for r in risk_rows:
        add_table_row(risk_table, r)

    doc.add_paragraph()
    add_para(doc,
        "Critical problems get a 3x multiplier (tripled). High-severity problems get a 1.5x multiplier. "
        "Lower scores also indicate higher likelihood of the problem actually happening."
    )
    add_tip_box(doc, "These numbers are estimates, not predictions. They're based on the FAIR (Factor Analysis of Information Risk) methodology, used by Fortune 500 companies for risk analysis.")

    doc.add_page_break()

    # ======================================================================
    # 11. THE ARCHITECTURE BUILDER — EXPLAINED
    # ======================================================================
    add_heading(doc, "11. The Architecture Builder — How It Works", level=1)

    add_para(doc,
        "When you run --architect mode, the tool doesn't just tell you what's wrong — it shows you "
        "what a secure AI system looks like and what pieces you're missing."
    )

    add_heading(doc, "11.1 The 8 Security Layers", level=2)
    add_para(doc,
        "Every secure AI system needs these 8 layers, from the bottom up. Think of them like "
        "floors in a building — each one supports the ones above it:"
    )

    arch_table = doc.add_table(rows=1, cols=4)
    arch_table.style = "Table Grid"
    set_table_header(arch_table, ["Layer", "Name", "What It Protects", "Example Components"])
    arch_rows = [
        ("8 (top)", "Human Oversight", "Humans can review, approve, and stop the AI", "Approval workflows, kill switches, audit logs"),
        ("7", "Policy / Guardrails", "AI inputs and outputs are filtered", "Content filters, rate limits, output sanitization"),
        ("6", "Tool Integration", "Tools the AI uses are trustworthy", "MCP security, API auth, function whitelisting"),
        ("5", "Agent Core", "The AI's brain and memory are protected", "Prompt injection defense, memory encryption"),
        ("4", "Model", "The AI model itself is secure", "Model signing, provenance tracking, access control"),
        ("3", "Data", "Training and runtime data is protected", "Encryption, access control, data validation"),
        ("2", "Runtime", "The execution environment is hardened", "Containers, sandboxes, resource limits"),
        ("1 (bottom)", "Infrastructure", "Servers and networks are secure", "Network isolation, firewalls, TLS"),
    ]
    for a in arch_rows:
        add_table_row(arch_table, a)

    doc.add_paragraph()
    add_para(doc,
        "The SVG diagram in the report shows all 8 layers. Green = well-covered, Yellow = needs work, "
        "Red = serious gaps. Below the diagram, you'll find specific recommendations for each weak layer."
    )

    doc.add_page_break()

    # ======================================================================
    # 12. TROUBLESHOOTING — COMMON PROBLEMS AND FIXES
    # ======================================================================
    add_heading(doc, "12. Troubleshooting — Common Problems and Fixes", level=1)

    add_para(doc, "Something not working? Find your problem below.")

    issues = [
        ("\"python\" is not recognized as a command",
         "Python isn't installed or isn't in your system PATH.\n"
         "Fix: Download Python from python.org and check \"Add Python to PATH\" during installation. "
         "On some systems, try \"python3\" instead of \"python\"."),

        ("The tool says \"No frameworks available to run\"",
         "The framework files might be missing or corrupted.\n"
         "Fix: Check that the ai_sec/frameworks/ folder contains all 9 .py files. "
         "Run this to verify: python -c \"from ai_sec.frameworks import REGISTRY; print(len(REGISTRY))\" — it should print 9."),

        ("All my scores are 0 (Not Assessed)",
         "This happens when you use --no-questionnaire AND don't provide any files to scan.\n"
         "Fix: Make sure --dirs points to a folder that actually contains your AI project files. "
         "Or remove --no-questionnaire to answer the questions."),

        ("The report is empty / boring",
         "You probably pointed at a folder with no relevant files.\n"
         "Fix: Point --dirs at the root of your AI project where the source code, configs, and docs live."),

        ("I pressed Ctrl+C and lost my progress",
         "Good news: your progress was saved automatically!\n"
         "Fix: Run the exact same command again. If you used --session-dir, it will pick up where you left off."),

        ("The HTML report doesn't open",
         "Your browser might not be set as the default for .html files.\n"
         "Fix: Right-click the .html file > Open With > choose your web browser (Chrome, Firefox, Edge)."),

        ("SARIF file isn't showing in GitHub",
         "GitHub has a 5,000-result limit and 10 MB file size limit for SARIF.\n"
         "Fix: Run a single-framework scan to reduce results, or use --format json for large assessments."),

        ("The diff report shows no changes",
         "The baseline file must be a JSON export from this tool, and the frameworks must match.\n"
         "Fix: Make sure you're comparing --full to --full (or the same -f selection both times)."),

        ("I get a UnicodeError on Windows",
         "Your terminal doesn't support the color characters.\n"
         "Fix: Use Windows Terminal (built into Windows 11) or PowerShell 7 instead of the old cmd.exe."),

        ("I don't know how to answer a question",
         "Type ? and press Enter — the tool will show you guidance for that specific question. "
         "If you're still unsure, type partial. You can always re-run the assessment later with better answers."),
    ]

    for issue, solution in issues:
        add_para(doc, issue, bold=True)
        add_para(doc, solution)
        doc.add_paragraph()

    doc.add_page_break()

    # ======================================================================
    # 13. PRE-FILLED ANSWERS FILE FORMAT
    # ======================================================================
    add_heading(doc, "13. Creating a Pre-Filled Answers File", level=1)

    add_para(doc,
        "If you want to skip the interactive questionnaire but still include questionnaire scores, "
        "you can create a JSON file with your answers ahead of time. This is great for:"
    )
    add_bullet(doc, "Running the same assessment across multiple projects with standard answers")
    add_bullet(doc, "Sharing a baseline set of answers across your team")
    add_bullet(doc, "Automating assessments in CI/CD pipelines")

    add_heading(doc, "13.1 The File Format", level=2)
    add_para(doc, "Create a .json file with this structure:")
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
        '  {\n'
        '    "framework_id": "owasp_llm",\n'
        '    "requirement_id": "LLM01",\n'
        '    "control_id": "LLM01.2",\n'
        '    "question_text": "Are indirect prompt injection mitigations in place?",\n'
        '    "answer": "partial",\n'
        '    "notes": "Working on it, partial implementation done",\n'
        '    "weight": 1.0\n'
        '  }\n'
        ']'
    )

    add_heading(doc, "13.2 Valid Answer Values", level=2)
    add_bullet(doc, "\"yes\" — The control is fully implemented")
    add_bullet(doc, "\"no\" — The control is not implemented")
    add_bullet(doc, "\"partial\" — The control is partially implemented")
    add_bullet(doc, "\"na\" — The control doesn't apply to your system")

    add_heading(doc, "13.3 How to Use It", level=2)
    add_code_block(doc, "python ai_sec.py --full --dirs ./src --answers ./my-answers.json --format html json")

    doc.add_page_break()

    # ======================================================================
    # 14. DAILY WORKFLOW CHEAT SHEET
    # ======================================================================
    add_heading(doc, "14. Daily Workflow Cheat Sheet", level=1)

    add_para(doc, "Print this page and keep it at your desk for quick reference.", bold=True)

    add_heading(doc, "Quick Commands", level=2)
    commands = [
        ("Full scan (no questions)", "python ai_sec.py --full --dirs ./project --no-questionnaire"),
        ("Full assessment (with questions)", 'python ai_sec.py --full --dirs ./project --org "My Org"'),
        ("Just LLM vulnerabilities", "python ai_sec.py -f owasp_llm --dirs ./src --no-questionnaire"),
        ("Just agent security", "python ai_sec.py -f owasp_agentic maestro --dirs ./agents"),
        ("EU AI Act compliance", "python ai_sec.py --regulate --dirs ./docs"),
        ("Architecture diagram", "python ai_sec.py --architect --dirs ./project --no-questionnaire"),
        ("All export formats", "python ai_sec.py --full --dirs ./project --format html json sarif csv"),
        ("Compare to baseline", "python ai_sec.py --full --dirs ./project --baseline ./old-report.json"),
        ("Enterprise risk estimates", "python ai_sec.py --full --dirs ./project --org-size enterprise"),
        ("Resume interrupted session", "python ai_sec.py --full --dirs ./project --session-dir ./sessions"),
    ]

    cheat_table = doc.add_table(rows=1, cols=2)
    cheat_table.style = "Table Grid"
    set_table_header(cheat_table, ["What You Want to Do", "Command"])
    for desc, cmd in commands:
        add_table_row(cheat_table, (desc, cmd))

    doc.add_paragraph()

    add_heading(doc, "Score Quick Reference", level=2)
    score_table = doc.add_table(rows=1, cols=3)
    score_table.style = "Table Grid"
    set_table_header(score_table, ["Score", "Status", "What It Means"])
    scores = [
        ("85-100", "COMPLIANT [PASS]", "You're in great shape. Minor improvements only."),
        ("60-84", "PARTIALLY COMPLIANT [PART]", "Good progress but gaps remain. Prioritize the red items."),
        ("1-59", "NON-COMPLIANT [FAIL]", "Serious issues. Address these before your next audit or launch."),
        ("0", "NOT ASSESSED [???]", "Not enough evidence. Provide more files or answer questions."),
    ]
    for s in scores:
        add_table_row(score_table, s)

    doc.add_paragraph()

    add_heading(doc, "Maturity Quick Reference", level=2)
    mlvl_table = doc.add_table(rows=1, cols=2)
    mlvl_table.style = "Table Grid"
    set_table_header(mlvl_table, ["Level", "What It Means"])
    mlvls = [
        ("L1 Initial", "No real process. You're figuring it out as you go."),
        ("L2 Developing", "Some processes exist but they're not consistent."),
        ("L3 Defined", "Documented and standardized. People follow the process."),
        ("L4 Managed", "You measure results and use data to improve."),
        ("L5 Optimizing", "Continuous improvement. Automated. Best-in-class."),
    ]
    for m in mlvls:
        add_table_row(mlvl_table, m)

    doc.add_page_break()

    # ======================================================================
    # 15. REFERENCES
    # ======================================================================
    add_heading(doc, "15. References and Further Reading", level=1)

    add_para(doc, "Want to learn more about the frameworks? Here are the official sources:")

    references = [
        ("NIST AI RMF 1.0", "NIST", "The U.S. government's AI risk management framework", "https://airc.nist.gov/AI_RMF_Interactivity"),
        ("NIST AI 600-1", "NIST", "Supplement for Generative AI risks", "https://airc.nist.gov/Docs/1"),
        ("OWASP Top 10 for LLM Apps", "OWASP", "Top 10 LLM security risks (2025 edition)", "https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/"),
        ("OWASP Agentic Top 10", "OWASP", "Top 10 risks for AI agents (2026 edition)", "https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/"),
        ("MITRE ATLAS", "MITRE", "Encyclopedia of AI attack techniques", "https://atlas.mitre.org/"),
        ("ISO/IEC 42001:2023", "ISO", "International standard for AI management systems", "https://www.iso.org/standard/81230.html"),
        ("EU AI Act", "European Union", "The EU's comprehensive AI regulation (law)", "https://eur-lex.europa.eu/eli/reg/2024/1689/oj"),
        ("MAESTRO Framework", "Community", "Layered threat model for AI agents", "Community publications"),
        ("AI TRiSM", "Gartner", "Trust, Risk, and Security Management for AI", "https://www.gartner.com/en/articles/what-is-ai-trism"),
        ("STRATA-8", "Community", "Bottom-up security architecture for AI agents", "Community publications"),
        ("FAIR Institute", "FAIR", "Risk quantification methodology", "https://www.fairinstitute.org/"),
        ("SARIF Standard", "OASIS", "Format for security tool output (GitHub compatible)", "https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html"),
        ("CycloneDX ML-BOM", "OWASP", "Bill of Materials for ML components", "https://cyclonedx.org/capabilities/mlbom/"),
        ("NIST CSF 2.0", "NIST", "Cybersecurity Framework (general, for context)", "https://www.nist.gov/cyberframework"),
        ("US EO 14110", "White House", "Executive Order on Safe AI (October 2023)", "https://www.whitehouse.gov/briefing-room/presidential-actions/2023/10/30/executive-order-on-the-safe-secure-and-trustworthy-development-and-use-of-artificial-intelligence/"),
    ]

    ref_table = doc.add_table(rows=1, cols=4)
    ref_table.style = "Table Grid"
    set_table_header(ref_table, ["Name", "Publisher", "What It Is", "URL / Source"])
    for ref in references:
        add_table_row(ref_table, ref)

    doc.add_page_break()

    # ======================================================================
    # 16. GLOSSARY — EVERY TERM EXPLAINED
    # ======================================================================
    add_heading(doc, "16. Glossary — Every Term Explained Simply", level=1)

    add_para(doc, "If you see a word you don't understand, look it up here.")

    glossary = [
        ("Agent", "An AI system that can take actions on its own — not just chat, but actually DO things like send emails, run code, or browse the web."),
        ("AI-BOM", "AI Bill of Materials. A list of all AI components in your project: models, libraries, training data. Like an ingredient list on food packaging."),
        ("API Key", "A secret password that lets your code talk to an AI service (like OpenAI or Claude). If someone steals it, they can use your account."),
        ("Artifact", "Any file the tool scans — code, documents, configs, model files, etc."),
        ("ATLAS", "Adversarial Threat Landscape for AI Systems. MITRE's database of ways attackers can target AI."),
        ("Baseline", "A previous assessment you save so you can compare it to future assessments and track improvement."),
        ("Compliance", "Following a set of rules or standards. \"Compliant\" means you follow them. \"Non-compliant\" means you don't."),
        ("Framework", "A structured checklist of security requirements created by experts. This tool includes 9 of them."),
        ("Guardrails", "Filters that check what goes INTO and comes OUT OF an AI model. They prevent harmful or unwanted content."),
        ("Hallucination", "When an AI confidently says something that is completely wrong. Like making up a fact."),
        ("LLM", "Large Language Model. The type of AI behind ChatGPT, Claude, Gemini, etc. It generates human-like text."),
        ("MCP", "Model Context Protocol. A way for AI agents to connect to external tools and data sources."),
        ("Maturity Level", "How organized and advanced your security processes are, from L1 (winging it) to L5 (world-class)."),
        ("Pickle (.pkl)", "A Python file format that can run ANY code when loaded. Very dangerous if you get one from an untrusted source."),
        ("Prompt Injection", "An attack where someone tricks an AI into ignoring its rules by putting special instructions in the input."),
        ("RAG", "Retrieval-Augmented Generation. A technique where the AI looks up real documents before answering, to give more accurate responses."),
        ("SARIF", "A standard file format that lets you upload security findings to GitHub, VS Code, or other developer tools."),
        ("Scoring (Compliance)", "A number from 0 to 100. Higher is better. 85+ is \"compliant\", 60-84 is \"partially compliant\", below 60 is \"non-compliant\"."),
        ("Scoring (Maturity)", "A level from L1 to L5. L1 = no process. L3 = documented process. L5 = automated, continuously improving."),
        ("Supply Chain", "All the external software, models, and data your AI depends on. A supply chain attack poisons one of these dependencies."),
        ("System Prompt", "The secret instructions given to an AI model that tell it how to behave. If leaked, attackers can study and bypass them."),
        ("Vector Database", "A special database that stores AI \"memories\" (embeddings). Used in RAG systems. Examples: ChromaDB, Pinecone, Weaviate."),
    ]

    gloss_table = doc.add_table(rows=1, cols=2)
    gloss_table.style = "Table Grid"
    set_table_header(gloss_table, ["Term", "What It Means"])
    for term, defn in glossary:
        add_table_row(gloss_table, (term, defn))

    doc.add_page_break()

    # ======================================================================
    # 17. DOCUMENT HISTORY
    # ======================================================================
    add_heading(doc, "17. Document History", level=1)

    hist_table = doc.add_table(rows=1, cols=4)
    hist_table.style = "Table Grid"
    set_table_header(hist_table, ["Version", "Date", "Author", "Changes"])
    add_table_row(hist_table, ("1.0", "April 2026", "Laurel Shield", "Initial release — 9 frameworks, 244 controls, 412 questions"))
    add_table_row(hist_table, ("1.1", "April 2026", "Laurel Shield", "Rewritten for clarity — beginner-friendly language, evidence-to-framework mapping, step-by-step walkthroughs, daily workflow cheat sheet"))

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
