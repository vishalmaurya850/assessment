"""
demo.py — CodeSentinel Demo Runner

Demonstrates CodeSentinel reviewing both a vulnerable and a clean Python file,
showing the stark difference in scores and findings.

Usage:
    python examples/demo.py
    python examples/demo.py examples/vulnerable_app.py
    python examples/demo.py examples/clean_code.py
"""

from __future__ import annotations

import sys
import os
from pathlib import Path

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.rule import Rule

console = Console()


def run_demo_without_api() -> None:
    """
    Offline demo: runs the deterministic tools directly (no OpenAI call)
    to demonstrate CodeSentinel's analysis engine.
    """
    from agent.tools import analyze_ast, scan_security, measure_complexity, score_code

    console.print(Panel.fit(
        "[bold cyan]🛡  CodeSentinel — Offline Demo[/bold cyan]\n"
        "[dim]Running deterministic analysis tools (no OpenAI API key required)[/dim]",
        border_style="cyan",
    ))

    # ── Read files ────────────────────────────────────────────────────────────
    examples_dir = Path(__file__).parent
    vulnerable_path = examples_dir / "vulnerable_app.py"
    clean_path = examples_dir / "clean_code.py"

    vulnerable_code = vulnerable_path.read_text(encoding="utf-8")
    clean_code = clean_path.read_text(encoding="utf-8")

    # ── Analyze vulnerable code ───────────────────────────────────────────────
    console.print(Rule("[red bold]🔴 Vulnerable App Analysis[/red red bold]"))
    console.print(f"[dim]File: {vulnerable_path.name}[/dim]\n")

    v_ast = analyze_ast(vulnerable_code)
    v_sec = scan_security(vulnerable_code)

    total_critical = v_ast.get("critical", 0) + v_sec.get("critical", 0)
    total_high = v_ast.get("high", 0) + v_sec.get("high", 0)
    total_medium = v_ast.get("medium", 0) + v_sec.get("medium", 0)
    total_low = v_ast.get("low", 0) + v_sec.get("low", 0)

    console.print(f"[red]  CRITICAL issues: {total_critical}[/red]")
    console.print(f"[orange1]  HIGH issues:     {total_high}[/orange1]")
    console.print(f"[yellow]  MEDIUM issues:   {total_medium}[/yellow]")
    console.print(f"[dim]  LOW issues:      {total_low}[/dim]")

    # Security findings
    sec_findings = v_sec.get("findings", [])
    if sec_findings:
        console.print("\n[bold]Security Findings:[/bold]")
        for f in sec_findings[:6]:
            sev = f.get("severity", "")
            color = "red" if sev == "CRITICAL" else "orange1" if sev == "HIGH" else "yellow"
            console.print(
                f"  [{color}]Line {f['line']:3d} [{sev}][/{color}] {f.get('type', '')} — "
                f"{f.get('message', '')[:80]}..."
            )

    v_score = score_code(
        critical_issues=total_critical,
        high_issues=total_high,
        medium_issues=total_medium,
        low_issues=total_low,
        style_violations=5,
        max_complexity=8,
        lines_of_code=len(vulnerable_code.splitlines()),
    )
    console.print(
        f"\n[bold red]📊 Vulnerable App Score: {v_score['score_100']}/100 "
        f"({v_score['score_10000']}/10,000) — Grade: {v_score['grade']}[/bold red]"
    )
    console.print(f"   {v_score['interpretation']}")

    # ── Analyze clean code ────────────────────────────────────────────────────
    console.print()
    console.print(Rule("[green bold]🟢 Clean Code Analysis[/green bold]"))
    console.print(f"[dim]File: {clean_path.name}[/dim]\n")

    c_ast = analyze_ast(clean_code)
    c_sec = scan_security(clean_code)

    c_critical = c_ast.get("critical", 0) + c_sec.get("critical", 0)
    c_high = c_ast.get("high", 0) + c_sec.get("high", 0)
    c_medium = c_ast.get("medium", 0) + c_sec.get("medium", 0)
    c_low = c_ast.get("low", 0) + c_sec.get("low", 0)

    console.print(f"[green]  CRITICAL issues: {c_critical}[/green]")
    console.print(f"[green]  HIGH issues:     {c_high}[/green]")
    console.print(f"[green]  MEDIUM issues:   {c_medium}[/green]")
    console.print(f"[dim]  LOW issues:      {c_low}[/dim]")

    c_score = score_code(
        critical_issues=c_critical,
        high_issues=c_high,
        medium_issues=c_medium,
        low_issues=c_low,
        style_violations=0,
        max_complexity=3,
        lines_of_code=len(clean_code.splitlines()),
    )
    console.print(
        f"\n[bold green]📊 Clean Code Score: {c_score['score_100']}/100 "
        f"({c_score['score_10000']}/10,000) — Grade: {c_score['grade']}[/bold green]"
    )
    console.print(f"   {c_score['interpretation']}")

    # ── Summary ───────────────────────────────────────────────────────────────
    console.print()
    console.print(Rule("[bold]Summary Comparison[/bold]"))
    console.print(
        f"\n  {'File':<25} {'Score/100':>10} {'Score/10000':>12} {'Grade':>7}"
    )
    console.print(f"  {'-'*58}")
    console.print(
        f"  {'vulnerable_app.py':<25} "
        f"[red]{v_score['score_100']:>10.1f}[/red] "
        f"[red]{v_score['score_10000']:>12,}[/red] "
        f"[red]{v_score['grade']:>7}[/red]"
    )
    console.print(
        f"  {'clean_code.py':<25} "
        f"[green]{c_score['score_100']:>10.1f}[/green] "
        f"[green]{c_score['score_10000']:>12,}[/green] "
        f"[green]{c_score['grade']:>7}[/green]"
    )
    console.print()
    console.print("[dim]To run the full AI-powered analysis, set OPENAI_API_KEY in your .env file[/dim]")
    console.print("[dim]and run: python -m agent.cli examples/vulnerable_app.py[/dim]")


def run_with_api(file_path: str) -> None:
    """Run the full agent (requires OPENAI_API_KEY)."""
    from agent.core import CodeSentinelAgent
    from rich.markdown import Markdown
    from rich.table import Table
    from rich import box

    console.print(Panel.fit(
        "[bold cyan]🛡  CodeSentinel — Full AI Analysis[/bold cyan]",
        border_style="cyan",
    ))
    console.print(f"[dim]Reviewing: {file_path}[/dim]\n")

    agent = CodeSentinelAgent(verbose=True)
    result = agent.review_file(file_path)

    console.print(Markdown(result["report"]))

    table = Table(box=box.ROUNDED, border_style="dim")
    table.add_column("Metric", style="bold")
    table.add_column("Value", style="cyan")
    table.add_row("⏱  Latency", f"{result['latency_seconds']}s")
    table.add_row("🔧 Tool Calls", str(result["tool_calls_made"]))
    table.add_row("🔢 Tokens Used", str(result.get("tokens_used", "N/A")))
    console.print(table)


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else None
    has_api_key = bool(os.environ.get("OPENAI_API_KEY"))

    if has_api_key and target:
        run_with_api(target)
    else:
        run_demo_without_api()
