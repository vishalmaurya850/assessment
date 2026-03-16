"""
CodeSentinel CLI — command-line interface for the agent.

Usage:
    python -m agent.cli <path/to/file.py>
    python -m agent.cli --help
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table
from rich import box

from agent.core import CodeSentinelAgent

console = Console()


def _print_banner() -> None:
    console.print(Panel.fit(
        "[bold cyan]🛡  CodeSentinel[/bold cyan]\n"
        "[dim]AI-Powered Python Code Review & Security Audit Agent[/dim]",
        border_style="cyan",
    ))


def _print_report(result: dict) -> None:
    report = result.get("report", "")
    console.print(Markdown(report))
    console.print()

    # Stats table
    table = Table(box=box.ROUNDED, border_style="dim")
    table.add_column("Metric", style="bold")
    table.add_column("Value", style="cyan")
    table.add_row("⏱  Latency", f"{result['latency_seconds']}s")
    table.add_row("🔧 Tool Calls", str(result["tool_calls_made"]))
    table.add_row("🔢 Tokens Used", str(result.get("tokens_used", "N/A")))
    table.add_row("🔄 Iterations", str(result.get("iterations", "N/A")))
    console.print(table)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="codesentinel",
        description="CodeSentinel — AI-powered Python code review agent",
    )
    parser.add_argument(
        "file",
        nargs="?",
        help="Python file to review (reads from stdin if not provided)",
    )
    parser.add_argument(
        "--model", default=None,
        help="OpenAI model to use (default: gpt-4o)",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Enable verbose logging",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Output raw JSON instead of pretty-printed report",
    )
    args = parser.parse_args(argv)

    _print_banner()

    try:
        agent_kwargs = {"verbose": args.verbose}
        if args.model:
            agent_kwargs["model"] = args.model

        agent = CodeSentinelAgent(**agent_kwargs)

        if args.file:
            path = Path(args.file)
            console.print(f"[dim]Reviewing:[/dim] [bold]{path}[/bold]\n")
            result = agent.review_file(path)
        else:
            console.print("[dim]Reading from stdin...[/dim]\n")
            code = sys.stdin.read()
            result = agent.review(code=code)

        if args.json:
            print(json.dumps(result, indent=2))
        else:
            _print_report(result)

        return 0

    except EnvironmentError as e:
        console.print(f"[red]❌ Configuration Error:[/red] {e}")
        return 1
    except FileNotFoundError as e:
        console.print(f"[red]❌ File Not Found:[/red] {e}")
        return 1
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/yellow]")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
