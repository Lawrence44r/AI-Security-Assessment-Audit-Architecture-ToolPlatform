#!/usr/bin/env python3
"""
AI Security Assessment Audit Architecture ToolPlatform
Usage: python ai_sec.py --help
"""

from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from ai_sec.models import FrameworkId, ComplianceStatus, RiskLevel, MaturityLevel
from ai_sec.artifact_collector import Collector
from ai_sec.assessor import Assessor
from ai_sec.frameworks import REGISTRY

# ANSI colors
_TTY = sys.stdout.isatty()
def _bold(s):   return f"\033[1m{s}\033[0m"  if _TTY else s
def _cyan(s):   return f"\033[96m{s}\033[0m" if _TTY else s
def _green(s):  return f"\033[92m{s}\033[0m" if _TTY else s
def _red(s):    return f"\033[91m{s}\033[0m" if _TTY else s
def _yellow(s): return f"\033[93m{s}\033[0m" if _TTY else s
def _gray(s):   return f"\033[90m{s}\033[0m" if _TTY else s
def _purple(s): return f"\033[95m{s}\033[0m" if _TTY else s

BANNER = r"""
  ==========================================================================================================
   AI SEC ASSESS -- AI Security Assessment Audit Architecture ToolPlatform  v1.0     Powered by Laurel Shield
   Frameworks: NIST AI RMF | OWASP LLM Top 10 | OWASP Agentic Top 10 | MITRE ATLAS |
               ISO 42001 | EU AI Act | MAESTRO | AI TRiSM | STRATA-8
  ==========================================================================================================
"""

_FW_CHOICES = {
    "nist_ai_rmf":    FrameworkId.NIST_AI_RMF,
    "owasp_llm":      FrameworkId.OWASP_LLM,
    "owasp_agentic":  FrameworkId.OWASP_AGENTIC,
    "mitre_atlas":    FrameworkId.MITRE_ATLAS,
    "iso_42001":      FrameworkId.ISO_42001,
    "eu_ai_act":      FrameworkId.EU_AI_ACT,
    "maestro":        FrameworkId.MAESTRO,
    "ai_trism":       FrameworkId.AI_TRISM,
    "strata8":        FrameworkId.STRATA8,
}

# Mode -> auto-selected frameworks
_MODE_FRAMEWORKS = {
    "assess":    [FrameworkId.NIST_AI_RMF, FrameworkId.ISO_42001, FrameworkId.AI_TRISM],
    "vuln-test": [FrameworkId.OWASP_LLM, FrameworkId.OWASP_AGENTIC, FrameworkId.MITRE_ATLAS],
    "regulate":  [FrameworkId.EU_AI_ACT, FrameworkId.ISO_42001, FrameworkId.NIST_AI_RMF],
    "architect": [FrameworkId.MAESTRO, FrameworkId.STRATA8],
    "full":      list(FrameworkId),
}

_STATUS_SYMBOL = {
    ComplianceStatus.COMPLIANT:           ("[PASS]", _green),
    ComplianceStatus.PARTIALLY_COMPLIANT: ("[PART]", _yellow),
    ComplianceStatus.NON_COMPLIANT:       ("[FAIL]", _red),
    ComplianceStatus.NOT_APPLICABLE:      ("[N/A] ", _gray),
    ComplianceStatus.NOT_ASSESSED:        ("[???] ", _gray),
}

_RISK_SYMBOL = {
    RiskLevel.CRITICAL: _red,
    RiskLevel.HIGH:     _yellow,
    RiskLevel.MEDIUM:   _yellow,
    RiskLevel.LOW:      _green,
    RiskLevel.INFO:     _gray,
}

_MATURITY_SYMBOL = {
    MaturityLevel.L1_INITIAL:    _red,
    MaturityLevel.L2_DEVELOPING: _yellow,
    MaturityLevel.L3_DEFINED:    _yellow,
    MaturityLevel.L4_MANAGED:    _green,
    MaturityLevel.L5_OPTIMIZING: _cyan,
}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ai_sec.py",
        description="AI Security Assessment Audit Architecture ToolPlatform — "
                    "assess your AI system's security across 9 frameworks (244 controls).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
MODES (pick one):
  --full         All 9 frameworks — comprehensive check (default)
  --assess       Governance & policies (NIST AI RMF + ISO 42001 + AI TRiSM)
  --vuln-test    Vulnerability hunting (OWASP LLM + OWASP Agentic + MITRE ATLAS)
  --regulate     Regulatory readiness (EU AI Act + ISO 42001 + NIST AI RMF)
  --architect    Architecture gaps + SVG diagram (MAESTRO + STRATA-8)
  --suggest      Analyze your files and suggest the best framework(s) to use

QUICK START — just 3 common recipes:

  # Recipe 1: Fast scan (no questions, instant results)
  python ai_sec.py --full --dirs ./my-ai-project --no-questionnaire

  # Recipe 2: Full interactive assessment (most accurate)
  python ai_sec.py --full --dirs ./project --org "My Company" --assessor "Name"

  # Recipe 3: Not sure which framework? Let the tool suggest
  python ai_sec.py --suggest --dirs ./my-ai-project

MORE EXAMPLES:

  # Single framework (vulnerability testing only)
  python ai_sec.py -f owasp_llm --dirs ./src --no-questionnaire

  # EU AI Act compliance check
  python ai_sec.py --regulate --dirs ./docs --org "EU Corp"

  # All export formats (HTML + JSON + SARIF + CSV)
  python ai_sec.py --full --dirs ./src --format html json sarif csv

  # Track improvement over time (compare to previous scan)
  python ai_sec.py --full --dirs ./src --baseline ./previous_report.json

  # Get a security architecture diagram
  python ai_sec.py --architect --dirs ./infra --output-dir ./reports

NEED HELP?  See the User Guide: AI-SEC-ASSESS-User-Guide.docx
""",
    )

    # Mode selection
    mode_group = p.add_mutually_exclusive_group()
    mode_group.add_argument("--assess", action="store_const", const="assess", dest="mode",
                            help="Governance & policy assessment (NIST AI RMF + ISO 42001 + AI TRiSM)")
    mode_group.add_argument("--vuln-test", action="store_const", const="vuln-test", dest="mode",
                            help="Find vulnerabilities in your AI (OWASP LLM + Agentic + MITRE ATLAS)")
    mode_group.add_argument("--regulate", action="store_const", const="regulate", dest="mode",
                            help="Check regulatory compliance (EU AI Act + ISO 42001 + NIST AI RMF)")
    mode_group.add_argument("--architect", action="store_const", const="architect", dest="mode",
                            help="Architecture gap analysis + SVG diagram (MAESTRO + STRATA-8)")
    mode_group.add_argument("--full", action="store_const", const="full", dest="mode",
                            help="Run all 9 frameworks — the most thorough check (default)")
    mode_group.add_argument("--suggest", action="store_const", const="suggest", dest="mode",
                            help="Analyze your files and suggest the best framework(s) to use")

    # Framework selection (overrides mode)
    fw_group = p.add_mutually_exclusive_group()
    fw_group.add_argument(
        "-f", "--framework",
        nargs="+",
        choices=list(_FW_CHOICES.keys()),
        metavar="FRAMEWORK",
        dest="frameworks",
        help="Pick specific framework(s): nist_ai_rmf, owasp_llm, owasp_agentic, "
             "mitre_atlas, iso_42001, eu_ai_act, maestro, ai_trism, strata8",
    )
    fw_group.add_argument(
        "--all-frameworks",
        action="store_true",
        help="Run all 9 frameworks explicitly",
    )

    # Artifact sources
    p.add_argument("--files", nargs="+", metavar="FILE",
                   help="Specific files to scan (e.g. --files main.py config.yaml)")
    p.add_argument("--dirs", nargs="+", metavar="DIR",
                   help="Folders to scan (e.g. --dirs ./src ./docs ./config)")
    p.add_argument("--no-recursive", action="store_true",
                   help="Only scan the top-level folder, not subfolders")
    p.add_argument("--extensions", nargs="+", metavar="EXT",
                   help="Only scan files with these extensions (e.g. --extensions .py .yaml)")

    # Assessment metadata
    p.add_argument("--org", default="[Organization Not Specified]",
                   metavar="NAME", help="Your organization name (appears in the report)")
    p.add_argument("--assessor", default="[Assessor Not Specified]",
                   metavar="NAME", help="Your name / the assessor's name")
    p.add_argument("--scope", default="Full AI security assessment",
                   metavar="TEXT", help="What you're assessing (e.g. 'Production chatbot v2')")
    p.add_argument("--org-size", choices=["small", "medium", "large", "enterprise"],
                   default="medium",
                   help="Your organization size — affects risk dollar estimates (default: medium)")

    # Questionnaire options
    q_group = p.add_mutually_exclusive_group()
    q_group.add_argument("--no-questionnaire", action="store_true",
                         help="Skip questions — only scan files (fastest, but less accurate)")
    q_group.add_argument("--answers", metavar="FILE",
                         help="Load pre-filled answers from a JSON file (for repeatable assessments)")

    # Session
    p.add_argument("--session-dir", metavar="DIR", default=".",
                   help="Save/resume questionnaire progress to this folder (for long assessments)")

    # Output
    p.add_argument("--output-dir", metavar="DIR", default=".",
                   help="Save reports to this folder (default: current folder)")
    p.add_argument("--format", nargs="+", choices=["html", "json", "sarif", "csv"],
                   default=["html"], dest="formats",
                   help="Report format(s): html (visual), json (data), sarif (GitHub), csv (Excel)")
    p.add_argument("--baseline", metavar="FILE",
                   help="Compare against a previous JSON report to show improvement over time")

    p.add_argument("--verbose", "-v", action="store_true",
                   help="Show detailed scan output for debugging")
    p.add_argument("--version", action="version", version="%(prog)s 1.0.0")

    return p


def run_suggest_mode(args) -> None:
    """Analyze the target directory and suggest the best frameworks to run."""
    from collections import Counter

    print(f"\n{_bold(_cyan('  FRAMEWORK SUGGESTION ENGINE'))}")
    print(_cyan("  " + "="*50))
    print(f"  Analyzing your files to recommend the best framework(s)...\n")

    if not args.files and not args.dirs:
        print(f"  {_red('ERROR')}: --suggest requires --dirs or --files to analyze.")
        print(f"  Example: python ai_sec.py --suggest --dirs ./my-ai-project")
        sys.exit(1)

    collector = Collector(verbose=False)
    artifacts = collector.collect(
        paths=args.files,
        directories=args.dirs,
        recursive=not args.no_recursive,
        extensions=args.extensions,
    )

    print(f"  Found {_bold(str(len(artifacts)))} file(s) to analyze.\n")

    # Categorize what we found
    evidence = {
        "source_code": 0,
        "config_files": 0,
        "policy_docs": 0,
        "model_files": 0,
        "training_data": 0,
        "infra_files": 0,
        "log_files": 0,
        "notebooks": 0,
        "ai_packages": len(collector.ai_bom),
        "has_agent_code": False,
        "has_llm_code": False,
        "has_eu_docs": False,
    }

    _CODE_EXT = {".py", ".js", ".ts", ".go", ".rs", ".java", ".rb", ".php"}
    _CONFIG_EXT = {".yaml", ".yml", ".json", ".toml", ".xml", ".conf", ".cfg", ".ini", ".env"}
    _POLICY_EXT = {".md", ".txt", ".rst", ".doc", ".docx", ".pdf"}
    _MODEL_EXT = {".pt", ".pth", ".h5", ".hdf5", ".onnx", ".safetensors", ".gguf", ".ggml", ".pkl", ".pickle", ".bin", ".mlmodel", ".tflite"}
    _DATA_EXT = {".parquet", ".jsonl", ".npy", ".npz", ".csv", ".arrow"}
    _INFRA_EXT = {".tf", ".hcl", ".dockerfile", ".sh", ".bat", ".ps1"}
    _LOG_EXT = {".log", ".audit", ".syslog"}

    agent_keywords = {"agent", "tool_call", "function_call", "mcp", "crewai", "autogen", "langchain", "langgraph"}
    llm_keywords = {"openai", "anthropic", "claude", "gpt", "llm", "prompt", "chat_completion", "embedding"}
    eu_keywords = {"eu ai act", "high-risk", "conformity", "transparency obligation", "gdpr", "data protection"}

    for art in artifacts:
        ext = art.path.suffix.lower()
        if ext in _CODE_EXT:
            evidence["source_code"] += 1
        elif ext in _CONFIG_EXT:
            evidence["config_files"] += 1
        elif ext in _POLICY_EXT:
            evidence["policy_docs"] += 1
        elif ext in _MODEL_EXT:
            evidence["model_files"] += 1
        elif ext in _DATA_EXT:
            evidence["training_data"] += 1
        elif ext in _INFRA_EXT:
            evidence["infra_files"] += 1
        elif ext in _LOG_EXT:
            evidence["log_files"] += 1
        elif ext == ".ipynb":
            evidence["notebooks"] += 1

        if art.readable:
            content_lower = "\n".join(art.raw_lines).lower()
            if any(kw in content_lower for kw in agent_keywords):
                evidence["has_agent_code"] = True
            if any(kw in content_lower for kw in llm_keywords):
                evidence["has_llm_code"] = True
            if any(kw in content_lower for kw in eu_keywords):
                evidence["has_eu_docs"] = True

    # Print what we found
    print(f"  {_bold('What we found in your project:')}")
    findings = [
        ("source_code", "Source code files", "(.py, .js, .ts, etc.)"),
        ("config_files", "Configuration files", "(.yaml, .json, .env, etc.)"),
        ("policy_docs", "Policy/governance documents", "(.md, .docx, .pdf, etc.)"),
        ("model_files", "AI model files", "(.pt, .h5, .onnx, .safetensors, etc.)"),
        ("training_data", "Training data files", "(.parquet, .jsonl, .csv, etc.)"),
        ("infra_files", "Infrastructure files", "(.tf, .dockerfile, .sh, etc.)"),
        ("log_files", "Log files", "(.log, .audit, etc.)"),
        ("notebooks", "Jupyter notebooks", "(.ipynb)"),
    ]
    for key, label, hint in findings:
        count = evidence[key]
        if count > 0:
            print(f"    {_green('+')} {count} {label} {_gray(hint)}")

    if evidence["ai_packages"] > 0:
        print(f"    {_green('+')} {evidence['ai_packages']} AI package(s) in requirements {_gray('(openai, langchain, etc.)')}")
    if evidence["has_llm_code"]:
        print(f"    {_green('+')} LLM API usage detected {_gray('(OpenAI, Anthropic, etc.)')}")
    if evidence["has_agent_code"]:
        print(f"    {_green('+')} AI agent code detected {_gray('(tool calling, MCP, agent frameworks)')}")
    if evidence["has_eu_docs"]:
        print(f"    {_green('+')} EU AI Act-related content detected")

    # Build recommendations
    recommendations = []

    if evidence["has_llm_code"] or evidence["ai_packages"] > 0 or evidence["source_code"] > 0:
        recommendations.append({
            "framework": "owasp_llm",
            "name": "OWASP Top 10 for LLM Applications",
            "reason": "You have source code with LLM/AI API usage — check for the top 10 LLM vulnerabilities",
            "priority": "HIGH",
        })

    if evidence["has_agent_code"]:
        recommendations.append({
            "framework": "owasp_agentic",
            "name": "OWASP Top 10 for Agentic Applications",
            "reason": "Agent/tool-calling code detected — check for agent-specific security risks",
            "priority": "HIGH",
        })
        recommendations.append({
            "framework": "maestro",
            "name": "MAESTRO Agentic AI Threat Model",
            "reason": "AI agent detected — assess all 7 security layers of your agent architecture",
            "priority": "HIGH",
        })

    if evidence["model_files"] > 0 or evidence["training_data"] > 0:
        recommendations.append({
            "framework": "mitre_atlas",
            "name": "MITRE ATLAS",
            "reason": "AI model/training data files found — check for known AI attack techniques",
            "priority": "HIGH",
        })

    if evidence["policy_docs"] > 0:
        recommendations.append({
            "framework": "nist_ai_rmf",
            "name": "NIST AI Risk Management Framework",
            "reason": "Governance documents found — assess your AI risk management posture",
            "priority": "MEDIUM",
        })
        recommendations.append({
            "framework": "iso_42001",
            "name": "ISO/IEC 42001:2023",
            "reason": "Policy documents found — check against the international AI management standard",
            "priority": "MEDIUM",
        })

    if evidence["has_eu_docs"] or evidence["policy_docs"] > 2:
        recommendations.append({
            "framework": "eu_ai_act",
            "name": "EU AI Act",
            "reason": "EU-related content or substantial policy docs — check regulatory compliance",
            "priority": "HIGH" if evidence["has_eu_docs"] else "MEDIUM",
        })

    if evidence["infra_files"] > 0 or evidence["config_files"] > 3:
        recommendations.append({
            "framework": "strata8",
            "name": "STRATA-8 Agent Security Architecture",
            "reason": "Infrastructure/config files found — assess your security architecture layers",
            "priority": "MEDIUM",
        })

    if evidence["ai_packages"] > 3 or evidence["source_code"] > 5:
        recommendations.append({
            "framework": "ai_trism",
            "name": "AI TRiSM (Trust, Risk, Security Management)",
            "reason": "Significant AI project — assess explainability, privacy, and security management",
            "priority": "MEDIUM",
        })

    if not recommendations:
        recommendations.append({
            "framework": "full",
            "name": "Full Assessment (all 9 frameworks)",
            "reason": "No strong signal for specific frameworks — run the full assessment for comprehensive coverage",
            "priority": "RECOMMENDED",
        })

    # Print recommendations
    print(f"\n  {_bold('Recommended framework(s) for your project:')}\n")

    _prio_color = {"HIGH": _red, "MEDIUM": _yellow, "RECOMMENDED": _cyan}

    fw_ids = []
    for rec in recommendations:
        prio_fn = _prio_color.get(rec["priority"], _gray)
        print(f"    {prio_fn(rec['priority']):>14}  {_bold(rec['name'])}")
        print(f"                  {_gray(rec['reason'])}")
        if rec["framework"] != "full":
            fw_ids.append(rec["framework"])

    # Print the suggested command
    print(f"\n  {_bold('Suggested command:')}\n")
    dirs_str = " ".join(args.dirs) if args.dirs else "./project"
    if fw_ids:
        fw_str = " ".join(fw_ids)
        print(f"    {_green(f'python ai_sec.py -f {fw_str} --dirs {dirs_str}')}")
    else:
        print(f"    {_green(f'python ai_sec.py --full --dirs {dirs_str}')}")

    print(f"\n    {_gray('Add --no-questionnaire for a quick scan, or omit it for the full interactive assessment.')}")
    print(f"    {_gray('Add --format html json sarif csv to get all report formats.')}")
    print()

    # Also show what NOT to waste time on
    unused = []
    recommended_ids = {r["framework"] for r in recommendations}
    all_fw_map = {
        "nist_ai_rmf": "NIST AI RMF",
        "owasp_llm": "OWASP LLM Top 10",
        "owasp_agentic": "OWASP Agentic Top 10",
        "mitre_atlas": "MITRE ATLAS",
        "iso_42001": "ISO 42001",
        "eu_ai_act": "EU AI Act",
        "maestro": "MAESTRO",
        "ai_trism": "AI TRiSM",
        "strata8": "STRATA-8",
    }
    for fid, fname in all_fw_map.items():
        if fid not in recommended_ids:
            unused.append(fname)

    if unused and len(unused) < 7:
        print(f"  {_gray('Lower priority for your project (no matching evidence found):')}")
        for name in unused:
            print(f"    {_gray('-')} {_gray(name)}")
        print()

    print(_cyan("  " + "="*50))


def resolve_frameworks(args) -> list:
    """Resolve which frameworks to run based on mode + framework args."""
    if args.all_frameworks:
        framework_ids = list(FrameworkId)
    elif args.frameworks:
        framework_ids = [_FW_CHOICES[f] for f in args.frameworks]
    else:
        mode = args.mode or "full"
        framework_ids = list(_MODE_FRAMEWORKS.get(mode, _MODE_FRAMEWORKS["full"]))

    # --architect mode always forces MAESTRO + STRATA-8
    if args.mode == "architect":
        for fid in [FrameworkId.MAESTRO, FrameworkId.STRATA8]:
            if fid not in framework_ids:
                framework_ids.append(fid)

    # Filter to only available (registered) frameworks
    available = [fid for fid in framework_ids if fid in REGISTRY]
    unavailable = [fid for fid in framework_ids if fid not in REGISTRY]
    if unavailable:
        names = ", ".join(fid.value for fid in unavailable)
        print(f"{_yellow('WARNING')}: Framework(s) not yet implemented: {names}")
        print(f"  Available: {', '.join(fid.value for fid in REGISTRY.keys())}")

    return available


def load_prefilled_answers(path: str):
    from ai_sec.models import QuestionnaireResponse
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        result = {}
        for entry in data:
            fid_key = entry.get("framework_id", "")
            if fid_key not in result:
                result[fid_key] = []
            result[fid_key].append(
                QuestionnaireResponse(
                    framework_id=FrameworkId(fid_key),
                    requirement_id=entry.get("requirement_id", ""),
                    control_id=entry.get("control_id", ""),
                    question_text=entry.get("question_text", ""),
                    answer=entry.get("answer", "not_assessed"),
                    notes=entry.get("notes", ""),
                    weight=entry.get("weight", 1.0),
                )
            )
        return result
    except Exception as e:
        print(f"{_red('ERROR')}: Could not load answers file: {e}", file=sys.stderr)
        sys.exit(1)


def print_summary(report) -> None:
    print(f"\n{_bold(_cyan('='*80))}")
    print(_bold("  AI SECURITY ASSESSMENT SUMMARY"))
    print(_cyan('='*80))
    print(f"  Organization : {report.organization}")
    print(f"  Assessor     : {report.assessor_name}")
    print(f"  Date         : {report.generated_at.strftime('%Y-%m-%d %H:%M')}")
    print(f"  Artifacts    : {len(report.artifacts_collected)}")
    print(f"  AI-BOM Items : {len(report.ai_bom)}")
    print(f"  Overall Score: {_bold(f'{report.overall_score:.1f}/100')}")

    mat_fn = _MATURITY_SYMBOL.get(report.overall_maturity, _gray)
    print(f"  Maturity     : {mat_fn(report.overall_maturity.value)}")
    print()

    for fr in report.framework_reports:
        sym, sym_color = _STATUS_SYMBOL.get(fr.overall_status, ("?", _gray))
        mat_fn = _MATURITY_SYMBOL.get(fr.overall_maturity, _gray)

        print(f"  {sym_color(sym)} {_bold(fr.framework_name)}")
        print(f"    Score    : {fr.overall_score:.1f}/100  |  {sym_color(fr.overall_status.value)}")
        print(f"    Maturity : {mat_fn(fr.overall_maturity.value)}")
        print(f"    Pass: {_green(str(fr.compliant_count))}  "
              f"Partial: {_yellow(str(fr.partial_count))}  "
              f"Fail: {_red(str(fr.non_compliant_count))}")

        top_risks = sorted(
            [ra for ra in fr.requirement_assessments
             if ra.compliance_status in (ComplianceStatus.NON_COMPLIANT,
                                          ComplianceStatus.PARTIALLY_COMPLIANT)],
            key=lambda x: (x.risk_level.value, x.score)
        )[:3]
        if top_risks:
            print(f"    Top gaps:")
            for ra in top_risks:
                risk_fn = _RISK_SYMBOL.get(ra.risk_level, _gray)
                print(f"      {risk_fn('*')} [{ra.requirement_id}] {ra.title} "
                      f"({ra.score:.0f}%) -- {ra.risk_level.value}")
        print()

    # AI-BOM summary
    if report.ai_bom:
        print(f"  {_bold('AI Bill of Materials (AI-BOM):')}")
        for comp in report.ai_bom[:10]:
            risk_tag = f" {_red('[RISK]')}" if comp.risk_notes and "CRITICAL" in comp.risk_notes else ""
            print(f"    - {comp.component_type}: {comp.name}{' v' + comp.version if comp.version else ''}{risk_tag}")
        if len(report.ai_bom) > 10:
            print(f"    ... and {len(report.ai_bom) - 10} more (see full report)")
        print()

    print(_cyan('='*80))

    # Post-assessment guidance
    _print_next_steps(report)


def _print_next_steps(report) -> None:
    """Print actionable guidance based on assessment results."""
    print(f"\n{_bold('  WHAT TO DO NEXT:')}\n")

    # Count issues by severity
    critical = 0
    high = 0
    partial = 0
    for fr in report.framework_reports:
        for ra in fr.requirement_assessments:
            if ra.compliance_status == ComplianceStatus.NON_COMPLIANT:
                if ra.risk_level == RiskLevel.CRITICAL:
                    critical += 1
                elif ra.risk_level == RiskLevel.HIGH:
                    high += 1
            elif ra.compliance_status == ComplianceStatus.PARTIALLY_COMPLIANT:
                partial += 1

    if critical > 0:
        print(f"  {_red('1. FIX CRITICAL ISSUES FIRST')}")
        print(f"     You have {critical} critical finding(s). These represent immediate security risks")
        print(f"     (e.g., leaked API keys, unsafe pickle files, missing access controls).")
        print(f"     Open the HTML report and look for items marked {_red('[FAIL]')} with CRITICAL risk.\n")
    elif high > 0:
        print(f"  {_yellow('1. ADDRESS HIGH-PRIORITY GAPS')}")
        print(f"     You have {high} high-severity gap(s). These should be your top priority.")
        print(f"     Open the HTML report and look for items marked {_red('[FAIL]')} with HIGH risk.\n")
    else:
        print(f"  {_green('1. LOOKING GOOD!')}")
        print(f"     No critical or high-severity issues found. Focus on the partially compliant items.\n")

    if partial > 0:
        print(f"  2. {partial} item(s) are {_yellow('partially compliant')} — these are in progress but need completion.")
        print(f"     Review these in the report to see what's missing.\n")

    # Suggest next actions based on mode
    mode = getattr(report, "mode", "full")
    if mode == "vuln-test":
        print(f"  3. {_gray('Want to check governance too?')}  python ai_sec.py --assess --dirs <same-dirs>")
    elif mode == "assess":
        print(f"  3. {_gray('Want to find vulnerabilities?')}  python ai_sec.py --vuln-test --dirs <same-dirs>")
    elif mode == "regulate":
        print(f"  3. {_gray('Want the full picture?')}  python ai_sec.py --full --dirs <same-dirs>")

    if report.overall_score < 60:
        print(f"\n  {_gray('TIP: Your overall score is below 60. Consider running with the full questionnaire')}")
        print(f"  {_gray('     (remove --no-questionnaire) for more accurate results and specific guidance.')}")
    elif report.overall_score >= 85:
        print(f"\n  {_gray('TIP: Strong score! Save this as a baseline to track future improvements:')}")
        print(f"  {_gray('     python ai_sec.py --full --dirs <dirs> --format json  (save baseline)')}")
        print(f"  {_gray('     python ai_sec.py --full --dirs <dirs> --baseline <file.json>  (compare later)')}")

    print()


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    print(_cyan(BANNER))

    # Handle --suggest mode separately
    if args.mode == "suggest":
        run_suggest_mode(args)
        sys.exit(0)

    # If user ran with zero arguments, show a friendly getting-started guide
    if len(sys.argv) == 1:
        print(f"  {_bold('Welcome! Here is how to get started:')}\n")
        print(f"  {_green('1.')} Quick scan (no questions — fastest):")
        print(f"     python ai_sec.py --full --dirs /path/to/your-ai-project --no-questionnaire\n")
        print(f"  {_green('2.')} Not sure which framework to use? Let the tool suggest:")
        print(f"     python ai_sec.py --suggest --dirs /path/to/your-ai-project\n")
        print(f"  {_green('3.')} Full interactive assessment (most accurate):")
        print(f"     python ai_sec.py --full --dirs /path/to/your-ai-project --org \"My Company\"\n")
        print(f"  {_green('4.')} Try with the included sample project:")
        print(f"     python ai_sec.py --suggest --dirs ./examples/sample-ai-project\n")
        print(f"  {_gray('Run python ai_sec.py --help for all options.')}")
        print(f"  {_gray('See AI-SEC-ASSESS-User-Guide.docx for the full step-by-step guide.')}\n")
        sys.exit(0)

    # Resolve frameworks
    framework_ids = resolve_frameworks(args)
    if not framework_ids:
        print(f"{_red('ERROR')}: No frameworks available to run.")
        print(f"\n  {_bold('Not sure what to do? Try one of these:')}")
        print(f"    python ai_sec.py --suggest --dirs ./your-project   {_gray('(let the tool recommend frameworks)')}")
        print(f"    python ai_sec.py --full --dirs ./your-project      {_gray('(run all 9 frameworks)')}")
        print(f"    python ai_sec.py --help                            {_gray('(see all options)')}")
        sys.exit(1)

    plugins = [REGISTRY[fid] for fid in framework_ids]
    mode = args.mode or "full"
    print(f"  Mode       : {_bold(mode.upper())}")
    print(f"  Frameworks : {', '.join(p.framework_name for p in plugins)}")
    print(f"  Org        : {args.org}")
    print(f"  Org Size   : {args.org_size}")

    if not args.files and not args.dirs:
        print(f"\n{_yellow('HINT')}: No files or folders specified — only the questionnaire will contribute to scores.")
        print(f"  For better results, point the tool at your AI project:")
        print(f"    python ai_sec.py {('--' + mode) if mode != 'full' else '--full'} --dirs /path/to/your-ai-project")
        print(f"  Or if you're not sure which framework to use:")
        print(f"    python ai_sec.py --suggest --dirs /path/to/your-ai-project")
        print()

    # Step 1: Collect artifacts
    print(f"\n{_bold('Step 1 -- Collecting artifacts...')}")
    collector = Collector(verbose=args.verbose)
    artifacts = collector.collect(
        paths=args.files,
        directories=args.dirs,
        recursive=not args.no_recursive,
        extensions=args.extensions,
    )
    print(f"  Collected {len(artifacts)} artifact(s) "
          f"({sum(1 for a in artifacts if a.readable)} readable, "
          f"{sum(1 for a in artifacts if not a.readable)} binary/unreadable)")
    if collector.ai_bom:
        print(f"  AI-BOM: detected {len(collector.ai_bom)} AI supply chain component(s)")

    # Step 2: Questionnaire
    interactive = not args.no_questionnaire and not args.answers
    prefilled = load_prefilled_answers(args.answers) if args.answers else {}

    if args.no_questionnaire:
        print(f"\n{_bold('Step 2 -- Questionnaire: SKIPPED (--no-questionnaire)')}")
    elif args.answers:
        print(f"\n{_bold('Step 2 -- Questionnaire: loading pre-filled answers from')} {args.answers}")
    else:
        print(f"\n{_bold('Step 2 -- Interactive Questionnaire')}")

    # Step 3: Assessment
    print(f"\n{_bold('Step 3 -- Running AI security assessment...')}")
    assessor = Assessor(
        plugins=plugins,
        interactive=interactive,
        session_dir=Path(args.session_dir),
        prefilled_responses=prefilled,
    )
    report = assessor.assess(
        artifacts=artifacts,
        assessor_name=args.assessor,
        organization=args.org,
        scope=args.scope,
    )
    report.mode = mode
    report.org_size = args.org_size
    report.ai_bom = collector.ai_bom

    # Step 4: Generate reports
    print(f"\n{_bold('Step 4 -- Generating reports...')}")
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    for fmt in args.formats:
        if fmt == "html":
            try:
                from ai_sec.reporter import Reporter
                reporter = Reporter(output_dir=output_dir)
                path = reporter.generate(report)
                print(f"  {_green('HTML report:')} {path}")
            except ImportError:
                print(f"  {_yellow('HTML reporter not yet implemented')}")
        elif fmt == "json":
            try:
                from ai_sec.exporters import export_json
                path = export_json(report, output_dir)
                print(f"  {_green('JSON export:')} {path}")
            except ImportError:
                print(f"  {_yellow('JSON exporter not yet implemented')}")
        elif fmt == "sarif":
            try:
                from ai_sec.exporters import export_sarif
                path = export_sarif(report, output_dir)
                print(f"  {_green('SARIF export:')} {path}")
            except ImportError:
                print(f"  {_yellow('SARIF exporter not yet implemented')}")
        elif fmt == "csv":
            try:
                from ai_sec.exporters import export_csv
                path = export_csv(report, output_dir)
                print(f"  {_green('CSV export:')} {path}")
            except ImportError:
                print(f"  {_yellow('CSV exporter not yet implemented')}")

    # Step 5: Diff report (if baseline provided)
    if args.baseline:
        try:
            from ai_sec.diff_engine import generate_diff
            diff = generate_diff(args.baseline, report)
            print(f"\n  {_bold('Diff report generated')} (vs baseline: {args.baseline})")
        except ImportError:
            print(f"  {_yellow('Diff engine not yet implemented')}")

    # Step 6: Architecture recommendations (if architect mode)
    if mode == "architect" or mode == "full":
        try:
            from ai_sec.architect import build_architecture
            recs = build_architecture(report)
            report.architecture_recommendations = recs
            if recs:
                print(f"\n  {_bold('Architecture recommendations:')} {len(recs)} generated")
        except ImportError:
            pass

    # Print text summary
    print_summary(report)

    # Exit code
    any_issues = any(
        ra.compliance_status in (ComplianceStatus.NON_COMPLIANT,
                                  ComplianceStatus.PARTIALLY_COMPLIANT)
        for fr in report.framework_reports
        for ra in fr.requirement_assessments
    )
    sys.exit(1 if any_issues else 0)


if __name__ == "__main__":
    main()
