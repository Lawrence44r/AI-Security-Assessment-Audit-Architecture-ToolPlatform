# Example: Sample AI Project

This folder contains a sample AI project you can use to **test the tool immediately**.

## Try It Now

```bash
# From the project root:

# 1. Quick scan (no questions — instant results)
python ai_sec.py --full --dirs ./examples/sample-ai-project --no-questionnaire

# 2. Let the tool suggest which frameworks to use
python ai_sec.py --suggest --dirs ./examples/sample-ai-project

# 3. Scan for LLM vulnerabilities only
python ai_sec.py -f owasp_llm --dirs ./examples/sample-ai-project --no-questionnaire

# 4. Generate all report formats
python ai_sec.py --full --dirs ./examples/sample-ai-project --no-questionnaire --format html json sarif csv
```

## What's in the Sample Project

| File | What It Is | What the Tool Finds |
|------|-----------|-------------------|
| `app.py` | Python chatbot using OpenAI API | LLM API usage, system prompt, tool calling, agent code |
| `config.yaml` | AI project configuration | Guardrails, rate limiting, MCP config, RAG settings |
| `requirements.txt` | Python dependencies | AI packages (openai, langchain, chromadb, guardrails-ai) |
| `ai-policy.md` | AI governance policy | Governance keywords, risk assessment, bias testing, compliance |

The sample project is designed to produce a mix of PASS, PARTIAL, and FAIL results across multiple frameworks so you can see how the reports look with real findings.
