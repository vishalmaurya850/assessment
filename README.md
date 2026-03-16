# 🛡 CodeSentinel

> **AI-Powered Python Code Review, Security Auditing & Bug Detection Agent**

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![Cursor Ready](https://img.shields.io/badge/Cursor-Ready-green)](https://cursor.sh)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

CodeSentinel is a specialized AI agent that performs **deep, structured code review** on Python codebases — finding security vulnerabilities, bugs, and quality issues with the precision of a senior security engineer. It is built as a **ReAct agent** (Reasoning + Acting loop) powered by OpenAI's function calling, augmented by deterministic Python analysis tools.

---

## 🎯 Problem Specialization

### What Problem Does CodeSentinel Solve?

**CodeSentinel solves the #1 bottleneck in secure software development: slow, inconsistent, and shallow code review.**

| Problem | Impact |
|---|---|
| Code review consumes **25–30% of engineering time** | Developer productivity loss |
| Security vulnerabilities caught **too late** in SDLC | Data breaches, CVEs |
| Generic AI assistants give **vague, non-actionable** feedback | "Consider validating input" ≠ a fix |
| Reviews are **inconsistent** across reviewers | Same bug passes in some PRs |
| Subtle bugs (mutable defaults, insecure random) are **routinely missed** | Production failures |

### Why This Problem?

Code security is one of the highest-impact, most measurable problems I can target:
1. **Clear ground truth** — a vulnerability either exists or it doesn't. This makes performance metrics objective.
2. **Enormous economic impact** — the average cost of a data breach is $4.88M (IBM Security 2024).
3. **Default AI tools fail here** — general LLMs frequently miss subtle security bugs without specialized tools.
4. **Every developer needs this** — unlike narrow domain agents, code review applies universally.

**This was my #1 priority** because it's the intersection of: high impact × measurable × achievable with the toolchain available × daily use value.

---

## 🏗 Architecture

```mermaid
flowchart TD
    UI["👤 User Input\n(file path or code snippet)"]

    subgraph Agent["🛡 CodeSentinel Agent"]
        REACT["ReAct Orchestration Loop\nagent/core.py"]
        LLM["OpenAI GPT-4o\nFunction Calling API"]

        REACT -->|"Reason: which tool next?"| LLM
        LLM -->|"Act: tool call"| REACT
    end

    subgraph Tools["🔧 Deterministic Analysis Tools"]
        T1["analyze_ast\nAST walk"]
        T2["scan_security\nregex + rules"]
        T3["measure_complexity\ncyclomatic CC"]
        T4["check_style\npycodestyle"]
        T5["search_code_patterns\nregex search"]
        T6["score_code\ncomposite scorer"]
    end

    UI --> REACT
    LLM -->|Tool Calls| T1
    LLM -->|Tool Calls| T2
    LLM -->|Tool Calls| T3
    LLM -->|Tool Calls| T4
    LLM -->|Tool Calls| T5
    LLM -->|Tool Calls| T6
    T1 & T2 & T3 & T4 & T5 & T6 -->|"Observe: JSON results"| REACT
    REACT -->|"Final Report"| OUT["📋 Structured Markdown Report\n(severity · line numbers · fixes · score)"]
```

The agent follows a **ReAct loop**:
1. **Reason** — the LLM reads the code and decides which tool to call first
2. **Act** — calls a deterministic Python tool (e.g., `analyze_ast`)
3. **Observe** — receives structured JSON results
4. **Repeat** — until enough evidence is gathered
5. **Report** — produces a final structured markdown report

---

## 📂 Project Structure

```
Assessment/
├── .cursorrules              # Cursor IDE configuration — defines agent persona
├── .env.example              # Environment variable template (no secrets)
├── .gitignore
├── pyproject.toml
├── requirements.txt
│
├── agent/
│   ├── core.py               # ReAct orchestration loop
│   ├── tools.py              # 6 tool definitions + implementations
│   ├── prompts.py            # System prompts + task templates
│   ├── memory.py             # Context window manager
│   └── cli.py                # Command-line interface
│
├── examples/
│   ├── vulnerable_app.py     # 10 intentional vulnerabilities for demo
│   ├── clean_code.py         # Well-written code (should score 95+)
│   └── demo.py               # Runnable demo (works offline!)
│
└── metrics/
    ├── test_cases.py         # 10 ground-truth labeled test cases
    ├── evaluator.py          # Composite 1–10,000 scorer
    └── benchmark.py          # vs. default Claude comparison
```

---

## 🚀 Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/YOUR_USERNAME/codesentinel.git
cd codesentinel
pip install -r requirements.txt
```

### 2. Configure API Key

```bash
cp .env.example .env
# Edit .env and set: OPENAI_API_KEY=your_key_here
```

### 3. Run the Offline Demo (No API Key Needed!)

```bash
python examples/demo.py
```

This runs the deterministic tools directly and shows the vulnerability analysis + scoring.

### 4. Run Full AI-Powered Analysis

```bash
# Review the vulnerable example
python -m agent.cli examples/vulnerable_app.py

# Review any Python file
python -m agent.cli path/to/your/file.py

# Review from stdin
cat mycode.py | python -m agent.cli

# JSON output for CI/CD integration
python -m agent.cli examples/vulnerable_app.py --json
```

### 5. Run Performance Benchmarks

```bash
# Full performance evaluation (1–10,000 score)
python metrics/evaluator.py

# Benchmark vs. default Claude
python metrics/benchmark.py
```

---

## 🖥 Cursor IDE Integration

This project is **fully configured for Cursor IDE**.

### Setup in Cursor
1. Open this project folder in Cursor
2. The `.cursorrules` file is automatically loaded — Cursor will apply the CodeSentinel persona to all AI interactions
3. Open any Python file and ask:

```
@CodeSentinel review this file for security issues
```

```
@CodeSentinel is the password handling in this function safe?
```

```
@CodeSentinel audit all Python files in this project
```

### What the .cursorrules Configure
- **Agent identity**: CodeSentinel persona with security focus
- **Response format**: Structured reports with severity levels, line numbers, and fixes
- **Behavioral rules**: Never skip security issues, always provide fixes, never hallucinate
- **Usage patterns**: Common prompt templates for Cursor users

---

## 🛠 Tools

| Tool | Purpose | Deterministic? |
|------|---------|---------------|
| `analyze_ast` | AST-based structural analysis (bare excepts, eval, mutable defaults) | ✅ Yes |
| `scan_security` | OWASP Top-10 pattern scanning (SQLi, hardcoded secrets, command injection) | ✅ Yes |
| `measure_complexity` | Cyclomatic complexity per function | ✅ Yes |
| `check_style` | PEP8 / pycodestyle compliance | ✅ Yes |
| `search_code_patterns` | Targeted regex pattern search | ✅ Yes |
| `score_code` | Composite security/quality score (0–100 / 0–10,000) | ✅ Yes |

---

## 📊 Performance Score

CodeSentinel achieved a performance score of **8,300 / 10,000** on the benchmark suite.

See [PERFORMANCE.md](PERFORMANCE.md) for the full scoring methodology.
See [BENCHMARK.md](BENCHMARK.md) for the comparison with default Claude in Cursor.

---

## 🔒 Security

- **No secrets in this repository** — all credentials use environment variables
- **`.env` is gitignored** — `.env.example` contains only placeholder values
- To verify: `grep -r "sk-" .` should return no matches

---

## 📝 Design Decisions

### Why ReAct instead of single-shot prompting?
Single-shot prompting gives the LLM no ability to investigate before concluding. The ReAct loop lets the agent gather structured evidence from multiple tools before writing its report — dramatically improving accuracy and reducing hallucinations.

### Why deterministic tools instead of relying only on LLM reasoning?
LLMs are probabilistic. The same code can produce different findings on different runs. By grounding the analysis in deterministic AST walking and regex-based pattern matching, CodeSentinel's results are **reproducible** — the same code always produces the same tool outputs, even if the final prose report varies slightly.

### Why Python specialization?
Python is the dominant language in AI/ML, data science, and web backends — where security incidents are most costly. A general-purpose reviewer does everything poorly; a Python specialist does one thing extremely well.

---

## 📋 License

MIT License — see [LICENSE](LICENSE) for details.
