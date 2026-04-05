# AI Security Assessment Audit Architecture ToolPlatform

**Professional-grade AI security assessment across 9 frameworks — pure Python, no dependencies.**

```
python ai_sec.py --full --dirs ./your-ai-project
```

---

## Quick Start (5 Minutes)

```bash
# 1. Clone and enter the project
git clone https://github.com/Lawrence44r/AI-Security-Assessment-Audit-Architecture-ToolPlatform.git
cd AI-Security-Assessment-Audit-Architecture-ToolPlatform

# 2. Verify it works (Python 3.8+ required, no pip installs needed)
python ai_sec.py --version

# 3. Run your first scan (replace with your AI project path)
python ai_sec.py --full --dirs /path/to/your-ai-project --no-questionnaire

# 4. Open the HTML report in your browser
#    (file name is printed in the terminal output)
```

---

## Which Mode Should I Use?

| Your Situation | Command | What It Does |
|---|---|---|
| **Check everything** | `python ai_sec.py --full --dirs ./project` | All 9 frameworks, 244 controls |
| **Find vulnerabilities in my chatbot** | `python ai_sec.py --vuln-test --dirs ./src` | OWASP LLM + Agentic + MITRE ATLAS |
| **Check if I follow AI laws (EU)** | `python ai_sec.py --regulate --dirs ./docs` | EU AI Act + ISO 42001 + NIST AI RMF |
| **Evaluate AI governance** | `python ai_sec.py --assess --dirs ./docs` | NIST AI RMF + ISO 42001 + AI TRiSM |
| **Get a security architecture diagram** | `python ai_sec.py --architect --dirs ./src` | MAESTRO + STRATA-8 + SVG diagram |
| **Not sure? Let the tool suggest** | `python ai_sec.py --suggest --dirs ./project` | Analyzes files and recommends frameworks |

---

## Which Framework Fits My Files?

| What You Have | Best Framework(s) | Command |
|---|---|---|
| Python/JS code calling OpenAI/Claude APIs | OWASP LLM Top 10 | `-f owasp_llm` |
| AI agent code with tool-calling / MCP | OWASP Agentic + MAESTRO | `-f owasp_agentic maestro` |
| Model files (.pt, .h5, .onnx, .safetensors) | MITRE ATLAS + STRATA-8 | `-f mitre_atlas strata8` |
| Policy/governance documents (.docx, .pdf) | NIST AI RMF + ISO 42001 | `-f nist_ai_rmf iso_42001` |
| EU compliance documentation | EU AI Act | `-f eu_ai_act` |
| Infrastructure configs (Docker, K8s, Terraform) | STRATA-8 + MAESTRO | `-f strata8 maestro` |
| Privacy policies, data agreements | AI TRiSM + EU AI Act | `-f ai_trism eu_ai_act` |
| requirements.txt with AI packages | OWASP LLM (supply chain) | `-f owasp_llm` |
| Mixed / everything | All 9 frameworks | `--full` |

---

## The 9 Frameworks

| # | Framework | What It Checks | Controls |
|---|---|---|---|
| 1 | **NIST AI RMF 1.0** | AI governance, risk management, policies | 19 |
| 2 | **OWASP LLM Top 10 (2025)** | LLM vulnerabilities (prompt injection, data leaks, etc.) | 39 |
| 3 | **OWASP Agentic Top 10 (2026)** | AI agent risks (tool poisoning, identity spoofing, etc.) | 35 |
| 4 | **MITRE ATLAS v5.4** | Known AI attack techniques (ATT&CK-style) | 30 |
| 5 | **ISO/IEC 42001:2023** | AI management system certification | 24 |
| 6 | **EU AI Act (2024/1689)** | European AI regulation compliance | 22 |
| 7 | **MAESTRO** | Agentic AI layered threat model (7 layers) | 31 |
| 8 | **AI TRiSM** | Trust, risk, security management (Gartner) | 18 |
| 9 | **STRATA-8** | Agent security architecture (8 layers) | 26 |

**Total: 61 requirements, 244 controls, 412 questions**

---

## Output Formats

| Format | Flag | Best For |
|---|---|---|
| HTML (dark-themed dashboard) | `--format html` (default) | Executives, auditors, presentations |
| JSON (structured data) | `--format json` | Automation, SIEM, baselines |
| SARIF 2.1.0 | `--format sarif` | GitHub Code Scanning, VS Code |
| CSV (flat table) | `--format csv` | Excel, pivot tables, data analysis |

Generate all at once: `--format html json sarif csv`

---

## Key Features

- **Dual Scoring**: Compliance (0-100) + Maturity Level (L1-L5)
- **AI-BOM Detection**: Automatically catalogs AI models, packages, and training data
- **Sensitive Pattern Detection**: Catches leaked API keys (OpenAI, Anthropic, HuggingFace, Google), hardcoded system prompts, dangerous pickle files
- **Risk Quantification**: FAIR-inspired financial loss estimates by org size (`--org-size small|medium|large|enterprise`)
- **Architecture Builder**: 8-layer security diagram with gap-based recommendations
- **Diff/Delta Reports**: Compare against a baseline (`--baseline previous.json`) to track improvement
- **Session Save/Resume**: Pause with Ctrl+C, resume later — progress is saved automatically
- **Pure Python**: No pip installs, no external dependencies — works in air-gapped environments

---

## Common Recipes

```bash
# Full scan, no questions (fastest)
python ai_sec.py --full --dirs ./project --no-questionnaire

# Full interactive assessment
python ai_sec.py --full --dirs ./project --org "My Company" --assessor "Jane Smith"

# Just check for leaked API keys and vulnerabilities
python ai_sec.py -f owasp_llm --dirs ./src --no-questionnaire -v

# Enterprise assessment with all exports
python ai_sec.py --full --dirs ./src ./docs --org-size enterprise --format html json sarif csv

# Architecture diagram
python ai_sec.py --architect --dirs ./project --no-questionnaire

# Track improvement over time
python ai_sec.py --full --dirs ./src --format json  # first run (baseline)
python ai_sec.py --full --dirs ./src --baseline ./ai_security_report_*.json  # compare
```

---

## Detailed User Guide

See **AI-SEC-ASSESS-User-Guide.docx** for the full step-by-step guide with:
- Plain-English explanation of every framework
- Evidence-to-framework decision tables
- Industry-specific recommendations
- Copy-paste recipes for every scenario
- Scoring methodology explained simply
- Troubleshooting guide

---

## Requirements

- Python 3.8+ (3.10+ recommended)
- No pip installs needed (pure stdlib)
- Windows, macOS, or Linux

---

*Powered by Laurel Shield*
