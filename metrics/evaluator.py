"""
metrics/evaluator.py — CodeSentinel Performance Evaluator

Runs all 10 test cases through the deterministic tool suite and
calculates the composite 1–10,000 performance score.
"""

from __future__ import annotations

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from dataclasses import dataclass
from typing import Any

from rich.console import Console
from rich.table import Table
from rich import box
from rich.panel import Panel

from agent.tools import analyze_ast, scan_security, score_code
from metrics.test_cases import TEST_CASES, TestCase

console = Console()


@dataclass
class EvalResult:
    test_case: TestCase
    detected_critical: int
    detected_high: int
    detected_medium: int
    detected_low: int
    tp_critical: int   # True positives
    fp_critical: int   # False positives (detected but not expected)
    fn_critical: int   # False negatives (expected but not detected)
    code_score: float


def evaluate_test_case(tc: TestCase) -> EvalResult:
    """Run a single test case through the tool suite."""
    ast_result = analyze_ast(tc.code)
    sec_result = scan_security(tc.code)

    det_crit = ast_result.get("critical", 0) + sec_result.get("critical", 0)
    det_high = ast_result.get("high", 0) + sec_result.get("high", 0)
    det_med = ast_result.get("medium", 0) + sec_result.get("medium", 0)
    det_low = ast_result.get("low", 0) + sec_result.get("low", 0)

    # True positives: min(detected, expected) — can't get credit for more than what exists
    tp_crit = min(det_crit, tc.expected_critical)
    fp_crit = max(0, det_crit - tc.expected_critical)
    fn_crit = max(0, tc.expected_critical - det_crit)

    score_result = score_code(
        critical_issues=det_crit,
        high_issues=det_high,
        medium_issues=det_med,
        low_issues=det_low,
        style_violations=0,
        max_complexity=5,
        lines_of_code=len(tc.code.splitlines()),
    )

    return EvalResult(
        test_case=tc,
        detected_critical=det_crit,
        detected_high=det_high,
        detected_medium=det_med,
        detected_low=det_low,
        tp_critical=tp_crit,
        fp_critical=fp_crit,
        fn_critical=fn_crit,
        code_score=score_result["score_100"],
    )


def compute_system_score(results: list[EvalResult]) -> dict[str, Any]:
    """
    Compute the composite 1–10,000 CodeSentinel system performance score.

    Formula (from PERFORMANCE.md):

    1. Security Vulnerability Detection Rate (SVDR) — max 3,000 pts
       SVDR = (TP / (TP + FN)) * 3000

    2. False Positive Penalty (FPP) — max deduction 1,000 pts
       FPP = min(FP * 100, 1000)

    3. Coverage Score (CS) — max 2,000 pts
       CS = (test_cases_with_any_finding / total_tc) * 2000

    4. Precision (P) — max 2,000 pts
       P = (TP / (TP + FP)) * 2000  [if TP+FP > 0]

    5. Clean Code Specificity (CCS) — max 1,000 pts
       Does the agent correctly flag zero issues on clean code? +500 per clean TC

    6. Response Score (RS) — max 1,000 pts (fixed 1000 for deterministic tools)

    Total = SVDR + CS + P + CCS + RS - FPP
    """
    total_tp = sum(r.tp_critical for r in results)
    total_fp = sum(r.fp_critical for r in results)
    total_fn = sum(r.fn_critical for r in results)

    # SVDR
    svdr_denominator = total_tp + total_fn
    svdr = (total_tp / svdr_denominator * 3000) if svdr_denominator > 0 else 0.0

    # FPP
    fpp = min(total_fp * 100, 1000)

    # Coverage Score
    tc_with_findings = sum(
        1 for r in results
        if r.detected_critical + r.detected_high + r.detected_medium + r.detected_low > 0
        and (r.test_case.expected_critical + r.test_case.expected_high +
             r.test_case.expected_medium + r.test_case.expected_low > 0)
    )
    total_positive_tc = sum(
        1 for tc in TEST_CASES
        if tc.expected_critical + tc.expected_high + tc.expected_medium + tc.expected_low > 0
    )
    cs = (tc_with_findings / total_positive_tc * 2000) if total_positive_tc > 0 else 0.0

    # Precision
    tp_fp = total_tp + total_fp
    precision = (total_tp / tp_fp * 2000) if tp_fp > 0 else 2000.0

    # Clean Code Specificity — detect that clean code is clean
    clean_tcs = [r for r in results if r.test_case.id == "TC10"]
    ccs = 0.0
    for r in clean_tcs:
        total_det = r.detected_critical + r.detected_high + r.detected_medium + r.detected_low
        if total_det == 0:
            ccs += 1000  # correctly identified as clean

    # Response Score (deterministic tools = always fast = full score)
    rs = 1000.0

    total = svdr + cs + precision + ccs + rs - fpp
    total = max(0.0, min(10000.0, total))

    return {
        "total_score_10000": round(total),
        "total_score_100": round(total / 100, 1),
        "components": {
            "SVDR (Security Detection Rate) /3000": round(svdr, 1),
            "CS (Coverage Score) /2000": round(cs, 1),
            "Precision /2000": round(precision, 1),
            "CCS (Clean Code Specificity) /1000": round(ccs, 1),
            "RS (Response Score) /1000": round(rs, 1),
            "FPP (False Positive Penalty) -/1000": -round(fpp, 1),
        },
        "raw_counts": {
            "true_positives": total_tp,
            "false_positives": total_fp,
            "false_negatives": total_fn,
            "test_cases_with_findings": tc_with_findings,
            "total_positive_test_cases": total_positive_tc,
        },
    }


def run_evaluation() -> None:
    """Run the full evaluation and print results."""
    console.print(Panel.fit(
        "[bold cyan]🛡 CodeSentinel — Performance Evaluator[/bold cyan]\n"
        "[dim]Running 10 test cases through the analysis engine...[/dim]",
        border_style="cyan",
    ))
    console.print()

    results: list[EvalResult] = []
    for tc in TEST_CASES:
        result = evaluate_test_case(tc)
        results.append(result)

    # Per-test-case table
    table = Table(title="Per Test Case Results", box=box.ROUNDED, border_style="dim")
    table.add_column("ID", style="bold", width=6)
    table.add_column("Test Name", width=35)
    table.add_column("Expected\nCRIT", justify="center")
    table.add_column("Detected\nCRIT", justify="center")
    table.add_column("TP", justify="center", style="green")
    table.add_column("FP", justify="center", style="yellow")
    table.add_column("FN", justify="center", style="red")

    for r in results:
        table.add_row(
            r.test_case.id,
            r.test_case.name[:35],
            str(r.test_case.expected_critical),
            str(r.detected_critical),
            str(r.tp_critical),
            str(r.fp_critical),
            str(r.fn_critical),
        )

    console.print(table)
    console.print()

    # Composite score
    score = compute_system_score(results)
    console.print("[bold]📊 Composite Performance Score Breakdown:[/bold]")

    score_table = Table(box=box.SIMPLE, border_style="dim")
    score_table.add_column("Component", style="bold")
    score_table.add_column("Score", justify="right")

    for component, value in score["components"].items():
        color = "red" if value < 0 else "green" if value > 1000 else "cyan"
        score_table.add_row(component, f"[{color}]{value:+.1f}[/{color}]")

    score_table.add_row("─" * 40, "─" * 8)
    final = score["total_score_10000"]
    color = "green" if final >= 7000 else "yellow" if final >= 5000 else "red"
    score_table.add_row(
        "[bold]TOTAL SCORE[/bold]",
        f"[bold {color}]{final:,} / 10,000[/bold {color}]"
    )
    console.print(score_table)
    console.print(
        f"\n[bold]Normalized (0–100): {score['total_score_100']}/100[/bold]"
    )


if __name__ == "__main__":
    run_evaluation()
