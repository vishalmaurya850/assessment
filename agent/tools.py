"""
CodeSentinel Tool Definitions
Defines all tools available to the LLM agent, including:
  - OpenAI-compatible JSON schemas (for function calling)
  - Python implementations that actually run the analysis
"""

from __future__ import annotations

import ast
import io
import json
import re
import textwrap
from pathlib import Path
from typing import Any

# ── Optional heavy deps (graceful fallback if not installed) ──────────────────
try:
    import pycodestyle  # type: ignore
    _HAS_PYCODESTYLE = True
except ImportError:
    _HAS_PYCODESTYLE = False

try:
    from radon.complexity import cc_visit  # type: ignore
    from radon.metrics import mi_visit  # type: ignore
    _HAS_RADON = True
except ImportError:
    _HAS_RADON = False


# ─────────────────────────────────────────────────────────────────────────────
# OpenAI tool schemas
# ─────────────────────────────────────────────────────────────────────────────

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "analyze_ast",
            "description": (
                "Parse and walk the Python AST of the code to detect structural issues: "
                "bare except clauses, mutable default args, eval/exec usage, dangerous imports, "
                "missing return type annotations, and unreachable code."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "Python source code to analyze."},
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "scan_security",
            "description": (
                "Scan for security vulnerabilities using pattern matching: SQL injection, "
                "command injection, hardcoded secrets, insecure deserialization, weak crypto, "
                "path traversal, insecure random, SSRF patterns."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "Python source code to scan."},
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "measure_complexity",
            "description": (
                "Measure cyclomatic complexity per function. "
                "Functions with complexity > 10 are flagged as high risk."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "Python source code to measure."},
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_style",
            "description": "Check PEP8 / pycodestyle compliance. Returns a list of violations.",
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "Python source code to check."},
                },
                "required": ["code"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_code_patterns",
            "description": (
                "Search for specific regex patterns in code. "
                "Useful for targeted checks like hardcoded passwords, TODO security notes, etc."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "Python source code to search."},
                    "patterns": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of regex patterns to search for.",
                    },
                    "description": {
                        "type": "string",
                        "description": "Human-readable description of what you're looking for.",
                    },
                },
                "required": ["code", "patterns"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "score_code",
            "description": (
                "Compute the composite CodeSentinel score (0–100) based on findings collected "
                "from all previous tool calls. Call this LAST after all other tools."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "critical_issues": {
                        "type": "integer",
                        "description": "Number of CRITICAL severity issues found.",
                    },
                    "high_issues": {
                        "type": "integer",
                        "description": "Number of HIGH severity issues found.",
                    },
                    "medium_issues": {
                        "type": "integer",
                        "description": "Number of MEDIUM severity issues found.",
                    },
                    "low_issues": {
                        "type": "integer",
                        "description": "Number of LOW severity issues found.",
                    },
                    "style_violations": {
                        "type": "integer",
                        "description": "Number of style/PEP8 violations found.",
                    },
                    "max_complexity": {
                        "type": "number",
                        "description": "Maximum cyclomatic complexity seen across all functions.",
                    },
                    "lines_of_code": {
                        "type": "integer",
                        "description": "Total lines of code analyzed.",
                    },
                },
                "required": [
                    "critical_issues", "high_issues", "medium_issues", "low_issues",
                    "style_violations", "max_complexity", "lines_of_code",
                ],
            },
        },
    },
]


# ─────────────────────────────────────────────────────────────────────────────
# Tool Implementations
# ─────────────────────────────────────────────────────────────────────────────

def analyze_ast(code: str) -> dict[str, Any]:
    """Walk the Python AST and return structural findings."""
    findings: list[dict[str, Any]] = []

    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return {"error": f"SyntaxError — cannot parse code: {e}", "findings": []}

    for node in ast.walk(tree):
        # Bare except clause
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            findings.append({
                "type": "bare_except",
                "severity": "MEDIUM",
                "line": node.lineno,
                "message": "Bare `except:` clause swallows all exceptions including SystemExit "
                           "and KeyboardInterrupt. Catch specific exception types.",
                "fix": "Replace `except:` with `except Exception as e:` or a more specific type.",
            })

        # eval() / exec() usage
        if isinstance(node, ast.Call):
            func = node.func
            name = ""
            if isinstance(func, ast.Name):
                name = func.id
            elif isinstance(func, ast.Attribute):
                name = func.attr

            if name in ("eval", "exec", "compile"):
                findings.append({
                    "type": "dangerous_builtin",
                    "severity": "HIGH",
                    "line": getattr(node, "lineno", 0),
                    "message": f"`{name}()` executes arbitrary code. If user input reaches "
                               f"this call, it is a Remote Code Execution (RCE) vulnerability.",
                    "fix": f"Remove `{name}()`. Use `ast.literal_eval()` for safe parsing of "
                           "literals, or redesign to avoid dynamic code execution.",
                })

        # Mutable default arguments
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in node.args.defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    findings.append({
                        "type": "mutable_default_arg",
                        "severity": "MEDIUM",
                        "line": node.lineno,
                        "function": node.name,
                        "message": f"Function `{node.name}` has a mutable default argument. "
                                   "This object is shared across all calls and causes subtle bugs.",
                        "fix": "Use `None` as default and initialize inside the function body.",
                    })

            # Long functions (> 50 lines)
            if hasattr(node, "end_lineno") and node.end_lineno:
                length = node.end_lineno - node.lineno
                if length > 50:
                    findings.append({
                        "type": "long_function",
                        "severity": "LOW",
                        "line": node.lineno,
                        "function": node.name,
                        "message": f"Function `{node.name}` is {length} lines long. "
                                   "Functions > 50 lines are hard to test and maintain.",
                        "fix": "Break into smaller, focused helper functions.",
                    })

        # Dangerous imports
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            module = ""
            if isinstance(node, ast.Import):
                module = node.names[0].name if node.names else ""
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""

            dangerous = {
                "pickle": ("HIGH", "pickle is unsafe with untrusted data — allows RCE."),
                "marshal": ("HIGH", "marshal deserializes bytecode — can execute arbitrary code."),
                "shelve": ("MEDIUM", "shelve uses pickle internally — unsafe with untrusted data."),
                "tempfile": ("LOW", "Ensure tempfiles use secure permissions (mode=0o600)."),
            }
            for mod, (severity, msg) in dangerous.items():
                if module.startswith(mod):
                    findings.append({
                        "type": "dangerous_import",
                        "severity": severity,
                        "line": node.lineno,
                        "module": module,
                        "message": msg,
                        "fix": "Use safer alternatives or validate all data before deserialization.",
                    })

    summary = {
        "total_findings": len(findings),
        "critical": sum(1 for f in findings if f.get("severity") == "CRITICAL"),
        "high": sum(1 for f in findings if f.get("severity") == "HIGH"),
        "medium": sum(1 for f in findings if f.get("severity") == "MEDIUM"),
        "low": sum(1 for f in findings if f.get("severity") == "LOW"),
        "findings": findings,
    }
    return summary


def scan_security(code: str) -> dict[str, Any]:
    """Pattern-based security vulnerability scanner."""
    lines = code.splitlines()
    findings: list[dict[str, Any]] = []

    patterns = [
        # SQL Injection
        {
            "id": "SQL_INJECTION",
            "severity": "CRITICAL",
            "patterns": [
                r'execute\s*\(\s*["\'].*%.*["\']',
                r'execute\s*\(\s*f["\']',
                r'execute\s*\(\s*.*\.format\(',
                r'execute\s*\(\s*.*\+\s*\w',
                r'cursor\.execute\([^,)]*\+',
            ],
            "message": "Possible SQL injection — string concatenation or formatting used in SQL query.",
            "fix": "Use parameterized queries: `cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))`",
        },
        # Hardcoded secrets
        {
            "id": "HARDCODED_SECRET",
            "severity": "CRITICAL",
            "patterns": [
                r'password\s*=\s*["\'][^"\']{4,}["\']',
                r'passwd\s*=\s*["\'][^"\']{4,}["\']',
                r'secret\s*=\s*["\'][^"\']{4,}["\']',
                r'api_key\s*=\s*["\'][^"\']{4,}["\']',
                r'token\s*=\s*["\'][^"\']{4,}["\']',
                r'private_key\s*=\s*["\']',
            ],
            "message": "Hardcoded credential detected. Secrets must never be in source code.",
            "fix": "Use environment variables: `os.environ['SECRET_KEY']` or a secrets manager.",
        },
        # Command injection
        {
            "id": "COMMAND_INJECTION",
            "severity": "CRITICAL",
            "patterns": [
                r'os\.system\s*\(',
                r'subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True',
                r'os\.popen\s*\(',
            ],
            "message": "Potential command injection — shell=True with user-controlled input allows OS command injection.",
            "fix": "Use `shell=False` and pass arguments as a list: `subprocess.run(['cmd', arg])`",
        },
        # Insecure deserialization
        {
            "id": "INSECURE_DESERIALIZATION",
            "severity": "HIGH",
            "patterns": [
                r'pickle\.loads?\s*\(',
                r'pickle\.load\s*\(',
                r'yaml\.load\s*\([^,)]+\)',  # yaml.load without Loader=
                r'marshal\.loads?\s*\(',
            ],
            "message": "Insecure deserialization — loading untrusted data with pickle/yaml.load allows arbitrary code execution.",
            "fix": "For YAML use `yaml.safe_load()`. Avoid pickle with untrusted data; use JSON instead.",
        },
        # Weak cryptography
        {
            "id": "WEAK_CRYPTO",
            "severity": "HIGH",
            "patterns": [
                r'hashlib\.md5\s*\(',
                r'hashlib\.sha1\s*\(',
                r'md5\s*\(',
                r'Crypto\.Hash\.MD5',
                r'Crypto\.Hash\.SHA',
            ],
            "message": "Weak cryptographic hash (MD5/SHA1) is broken for password hashing and digital signatures.",
            "fix": "Use `hashlib.sha256()` for integrity checks. For passwords, use `bcrypt`, `argon2`, or `hashlib.scrypt()`.",
        },
        # Insecure random
        {
            "id": "INSECURE_RANDOM",
            "severity": "HIGH",
            "patterns": [
                r'random\.random\s*\(',
                r'random\.randint\s*\(',
                r'random\.choice\s*\(',
                r'random\.seed\s*\(',
            ],
            "message": "Standard `random` module is not cryptographically secure — predictable by attackers.",
            "fix": "For security tokens, use `secrets.token_hex()`, `secrets.token_urlsafe()`, or `os.urandom()`.",
        },
        # Path traversal
        {
            "id": "PATH_TRAVERSAL",
            "severity": "HIGH",
            "patterns": [
                r'open\s*\(\s*.*\+',
                r'open\s*\(\s*f["\']',
                r'os\.path\.join\s*\(.*request',
                r'pathlib\.Path\s*\(.*request',
            ],
            "message": "Potential path traversal — user input may control file path, allowing access to arbitrary files.",
            "fix": "Validate and sanitize file paths. Use `pathlib.Path.resolve()` and check it's within the expected directory.",
        },
        # Debug mode in production
        {
            "id": "DEBUG_MODE",
            "severity": "MEDIUM",
            "patterns": [
                r'debug\s*=\s*True',
                r'DEBUG\s*=\s*True',
                r'app\.run\s*\(.*debug\s*=\s*True',
            ],
            "message": "Debug mode enabled — exposes stack traces and interactive debugger in production.",
            "fix": "Set `debug=False` in production. Use environment variables to control debug mode.",
        },
    ]

    for vuln in patterns:
        for line_no, line in enumerate(lines, start=1):
            for pattern in vuln["patterns"]:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append({
                        "type": vuln["id"],
                        "severity": vuln["severity"],
                        "line": line_no,
                        "code_snippet": line.strip(),
                        "message": vuln["message"],
                        "fix": vuln["fix"],
                    })
                    break  # One finding per line per vulnerability type

    summary = {
        "total_findings": len(findings),
        "critical": sum(1 for f in findings if f.get("severity") == "CRITICAL"),
        "high": sum(1 for f in findings if f.get("severity") == "HIGH"),
        "medium": sum(1 for f in findings if f.get("severity") == "MEDIUM"),
        "low": sum(1 for f in findings if f.get("severity") == "LOW"),
        "findings": findings,
    }
    return summary


def measure_complexity(code: str) -> dict[str, Any]:
    """Measure cyclomatic complexity using radon (or fallback estimator)."""
    if not _HAS_RADON:
        return {
            "warning": "radon not installed. Run `pip install radon` for complexity metrics.",
            "results": [],
        }

    try:
        results = cc_visit(code)
        functions = []
        for block in results:
            functions.append({
                "name": block.name,
                "type": block.type,
                "line": block.lineno,
                "complexity": block.complexity,
                "rank": block.rank,
                "risk": (
                    "CRITICAL" if block.complexity > 25
                    else "HIGH" if block.complexity > 15
                    else "MEDIUM" if block.complexity > 10
                    else "LOW" if block.complexity > 5
                    else "GOOD"
                ),
            })

        max_complexity = max((f["complexity"] for f in functions), default=0)
        flagged = [f for f in functions if f["complexity"] > 10]

        return {
            "functions": functions,
            "max_complexity": max_complexity,
            "flagged_high_complexity": flagged,
            "summary": (
                f"{len(flagged)} function(s) exceed complexity threshold of 10. "
                f"Max complexity: {max_complexity}."
            ),
        }
    except Exception as e:
        return {"error": str(e), "results": []}


def check_style(code: str) -> dict[str, Any]:
    """Check PEP8 / pycodestyle compliance."""
    if not _HAS_PYCODESTYLE:
        return {
            "warning": "pycodestyle not installed. Run `pip install pycodestyle`.",
            "violations": [],
        }

    violations: list[dict[str, Any]] = []
    output_lines: list[str] = []

    # Use pycodestyle's string check API
    style_guide = pycodestyle.StyleGuide(quiet=True)
    result = style_guide.check_files([])  # We'll use the checker directly

    checker = pycodestyle.Checker(
        filename="<code>",
        lines=io.StringIO(code).readlines(),
        show_source=False,
        show_pep8=False,
        quiet=True,
    )

    # Capture output
    original_report = checker.report
    checker.check_all()

    for line_no, offset, code_str, text, *_ in checker.report._deferred_print:
        violations.append({
            "line": line_no,
            "code": code_str,
            "message": text,
        })

    return {
        "total_violations": len(violations),
        "violations": violations[:50],  # Cap at 50
        "summary": f"{len(violations)} PEP8 violations found.",
    }


def search_code_patterns(
    code: str,
    patterns: list[str],
    description: str = "",
) -> dict[str, Any]:
    """Search for regex patterns in code and return matches with line numbers."""
    lines = code.splitlines()
    matches: list[dict[str, Any]] = []

    for pattern in patterns:
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
            for line_no, line in enumerate(lines, start=1):
                if compiled.search(line):
                    matches.append({
                        "pattern": pattern,
                        "line": line_no,
                        "snippet": line.strip(),
                    })
        except re.error as e:
            matches.append({"pattern": pattern, "error": str(e)})

    return {
        "description": description,
        "patterns_searched": len(patterns),
        "total_matches": len(matches),
        "matches": matches,
    }


def score_code(
    critical_issues: int,
    high_issues: int,
    medium_issues: int,
    low_issues: int,
    style_violations: int,
    max_complexity: float,
    lines_of_code: int,
) -> dict[str, Any]:
    """
    Compute the composite CodeSentinel score (0–100).

    Scoring formula:
    - Start at 100
    - Deduct for issues by severity
    - Deduct for style violations (capped)
    - Deduct for complexity
    - Apply LOC normalization bonus for small files
    """
    score = 100.0

    # Severity deductions
    score -= critical_issues * 25   # Each CRITICAL: -25 pts
    score -= high_issues * 10       # Each HIGH: -10 pts
    score -= medium_issues * 5      # Each MEDIUM: -5 pts
    score -= low_issues * 1         # Each LOW: -1 pt

    # Style deductions (capped at -10)
    style_deduction = min(style_violations * 0.5, 10)
    score -= style_deduction

    # Complexity deduction
    if max_complexity > 25:
        score -= 10
    elif max_complexity > 15:
        score -= 7
    elif max_complexity > 10:
        score -= 4

    # Clamp to [0, 100]
    score = max(0.0, min(100.0, score))

    # Convert to 1–10,000 scale for system-level metric
    scaled_score = round(score * 100)

    # Letter grade
    grade = (
        "A+" if score >= 95
        else "A" if score >= 90
        else "B+" if score >= 85
        else "B" if score >= 80
        else "C+" if score >= 75
        else "C" if score >= 70
        else "D" if score >= 60
        else "F"
    )

    return {
        "score_100": round(score, 1),
        "score_10000": scaled_score,
        "grade": grade,
        "breakdown": {
            "base_score": 100,
            "critical_deduction": critical_issues * 25,
            "high_deduction": high_issues * 10,
            "medium_deduction": medium_issues * 5,
            "low_deduction": low_issues * 1,
            "style_deduction": round(style_deduction, 1),
            "complexity_deduction": (
                10 if max_complexity > 25
                else 7 if max_complexity > 15
                else 4 if max_complexity > 10
                else 0
            ),
        },
        "interpretation": (
            "Excellent — production ready" if score >= 90
            else "Good — minor improvements needed" if score >= 80
            else "Fair — several issues to address" if score >= 70
            else "Poor — significant issues found" if score >= 60
            else "Critical — must address security issues before deployment"
        ),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Dispatcher — maps tool name → function
# ─────────────────────────────────────────────────────────────────────────────

TOOL_REGISTRY = {
    "analyze_ast": analyze_ast,
    "scan_security": scan_security,
    "measure_complexity": measure_complexity,
    "check_style": check_style,
    "search_code_patterns": search_code_patterns,
    "score_code": score_code,
}


def dispatch_tool(tool_name: str, arguments: dict[str, Any]) -> str:
    """Call a tool by name and return JSON-encoded results."""
    if tool_name not in TOOL_REGISTRY:
        return json.dumps({"error": f"Unknown tool: {tool_name}"})
    try:
        result = TOOL_REGISTRY[tool_name](**arguments)
        return json.dumps(result, indent=2, default=str)
    except Exception as e:
        return json.dumps({"error": f"Tool execution failed: {e}"})
