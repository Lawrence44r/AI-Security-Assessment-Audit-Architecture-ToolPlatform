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
        description="AI Security Assessment Audit Architecture ToolPlatform",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Modes:
  --assess       Governance assessment (NIST AI RMF + ISO 42001 + AI TRiSM)
  --vuln-test    Vulnerability testing (OWASP LLM + OWASP Agentic + MITRE ATLAS)
  --regulate     Regulatory readiness (EU AI Act + ISO 42001 + NIST AI RMF)
  --architect    Architecture gap analysis (MAESTRO + STRATA-8)
  --full         All 9 frameworks (default)

Examples:
  # Full assessment against a directory of AI project files
  python ai_sec.py --full --dirs ./my-ai-project --org "Acme Corp" --assessor "Jane Smith"

  # Vulnerability testing only, skip questionnaire (artifact scan only)
  python ai_sec.py --vuln-test --dirs ./src --no-questionnaire

  # Regulatory readiness for EU AI Act
  python ai_sec.py --regulate --dirs ./docs --org "EU Corp"

  # Architecture assessment with output to reports directory
  python ai_sec.py --architect --dirs ./infra --output-dir ./reports

  # Specific frameworks, multiple export formats
  python ai_sec.py -f owasp_llm mitre_atlas --dirs ./src --format html json sarif

  # Diff report against a previous assessment baseline
  python ai_sec.py --full --dirs ./src --baseline ./previous_report.json
""",
    )

    # Mode selection
    mode_group = p.add_mutually_exclusive_group()
    mode_group.add_argument("--assess", action="store_const", const="assess", dest="mode",
                            help="Governance assessment mode")
    mode_group.add_argument("--vuln-test", action="store_const", const="vuln-test", dest="mode",
                            help="Vulnerability testing mode")
    mode_group.add_argument("--regulate", action="store_const", const="regulate", dest="mode",
                            help="Regulatory readiness mode")
    mode_group.add_argument("--architect", action="store_const", const="architect", dest="mode",
                            help="Architecture gap analysis mode")
    mode_group.add_argument("--full", action="store_const", const="full", dest="mode",
                            help="Full assessment — all 9 frameworks (default)")

    # Framework selection (overrides mode)
    fw_group = p.add_mutually_exclusive_group()
    fw_group.add_argument(
        "-f", "--framework",
        nargs="+",
        choices=list(_FW_CHOICES.keys()),
        metavar="FRAMEWORK",
        dest="frameworks",
        help="Specific frameworks to assess (overrides mode)",
    )
    fw_group.add_argument(
        "--all-frameworks",
        action="store_true",
        help="Run all 9 frameworks",
    )

    # Artifact sources
    p.add_argument("--files", nargs="+", metavar="FILE",
                   help="Specific artifact files to include")
    p.add_argument("--dirs", nargs="+", metavar="DIR",
                   help="Directories to scan for artifacts")
    p.add_argument("--no-recursive", action="store_true",
                   help="Do not recurse into subdirectories")
    p.add_argument("--extensions", nargs="+", metavar="EXT",
                   help="File extensions to include (e.g. .py .yaml .json)")

    # Assessment metadata
    p.add_argument("--org", default="[Organization Not Specified]",
                   metavar="NAME", help="Organization name")
    p.add_argument("--assessor", default="[Assessor Not Specified]",
                   metavar="NAME", help="Assessor name")
    p.add_argument("--scope", default="Full AI security assessment",
                   metavar="TEXT", help="Scope description")
    p.add_argument("--org-size", choices=["small", "medium", "large", "enterprise"],
                   default="medium", help="Organization size for risk quantification")

    # Questionnaire options
    q_group = p.add_mutually_exclusive_group()
    q_group.add_argument("--no-questionnaire", action="store_true",
                         help="Skip interactive questionnaire (artifact scan only)")
    q_group.add_argument("--answers", metavar="FILE",
                         help="JSON file with pre-filled questionnaire answers")

    # Session
    p.add_argument("--session-dir", metavar="DIR", default=".",
                   help="Directory to store/resume questionnaire session files")

    # Output
    p.add_argument("--output-dir", metavar="DIR", default=".",
                   help="Directory for reports (default: current dir)")
    p.add_argument("--format", nargs="+", choices=["html", "json", "sarif", "csv"],
                   default=["html"], dest="formats",
                   help="Output formats (default: html)")
    p.add_argument("--baseline", metavar="FILE",
                   help="Previous JSON report for diff/delta analysis")

    p.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    p.add_argument("--version", action="version", version="%(prog)s 1.0.0")

    return p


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


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    print(_cyan(BANNER))

    # Resolve frameworks
    framework_ids = resolve_frameworks(args)
    if not framework_ids:
        print(f"{_red('ERROR')}: No frameworks available to run.")
        print("  Frameworks are implemented in phases. Check --help for available options.")
        sys.exit(1)

    plugins = [REGISTRY[fid] for fid in framework_ids]
    mode = args.mode or "full"
    print(f"  Mode       : {_bold(mode.upper())}")
    print(f"  Frameworks : {', '.join(p.framework_name for p in plugins)}")
    print(f"  Org        : {args.org}")
    print(f"  Org Size   : {args.org_size}")

    if not args.files and not args.dirs:
        print(f"\n{_yellow('WARNING')}: No artifact files or directories specified.")
        print("  Assessment will proceed based on questionnaire responses only.")
        print("  Use --files or --dirs to include AI project artifacts for scanning.")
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
