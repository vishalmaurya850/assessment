# 📊 CodeSentinel Performance Metrics

## Overview

CodeSentinel uses a **composite 1–10,000 point scoring system** to measure agent performance. The score is computed by running the agent against 10 standardized, labeled test cases and evaluating across 5 dimensions.

---

## Composite Score Formula

```
Total Score = SVDR + CS + Precision + CCS + RS - FPP
```

Where:

| Component | Max Points | Description |
|-----------|-----------|-------------|
| **SVDR** — Security Vulnerability Detection Rate | 3,000 | Core accuracy: how many known vulnerabilities were found |
| **CS** — Coverage Score | 2,000 | Breadth: how many test cases had at least one correct finding |
| **Precision** | 2,000 | Signal-to-noise: TP / (TP + FP) |
| **CCS** — Clean Code Specificity | 1,000 | Correctly identifying clean code as clean (no false alarms) |
| **RS** — Response Score | 1,000 | Always 1,000 for deterministic tools; latency-adjusted for LLM mode |
| **FPP** — False Positive Penalty | −1,000 max | Deduction: 100 pts per false positive, capped at 1,000 |

**Maximum possible score: 10,000**

---

## Dimension Details

### 1. Security Vulnerability Detection Rate (SVDR) — Weight: 30%

**What it measures:** The recall of the agent on a labeled set of known vulnerabilities.

```
SVDR = (True Positives / (True Positives + False Negatives)) × 3,000
```

- **True Positive (TP)**: Agent correctly flags a vulnerability that exists
- **False Negative (FN)**: Agent misses a vulnerability that exists
- A perfect detector scores 3,000

**Why this is the highest weight**: Missing a critical security vulnerability is the worst possible failure mode for a code review agent. Recall is prioritized over precision in security contexts.

---

### 2. Coverage Score (CS) — Weight: 20%

**What it measures:** The fraction of positive test cases where the agent detected *at least one* issue.

```
CS = (Test Cases With ≥1 Correct Finding / Total Positive Test Cases) × 2,000
```

This rewards breadth — an agent that partially detects issues in many categories is more valuable than one that perfectly detects a single category.

---

### 3. Precision — Weight: 20%

**What it measures:** Of all flagged issues, what fraction are real?

```
Precision = (True Positives / (True Positives + False Positives)) × 2,000
```

High precision means developers can trust every finding — no wasted investigation time.

---

### 4. Clean Code Specificity (CCS) — Weight: 10%

**What it measures:** Does the agent correctly identify clean, secure code as safe?

```
CCS = 1,000 points if agent raises zero findings on clean code test cases
      0 points if agent raises false warnings on clean code
```

An agent that cries wolf on clean code trains developers to ignore warnings — defeating the entire purpose.

---

### 5. Response Score (RS) — Weight: 10%

**What it measures:** Consistency and speed of response.

- Deterministic tool mode: Always **1,000** (tools always return in <100ms)
- Full LLM mode: Scaled by latency — `1000 × (1 - min(latency_seconds / 30, 1))`

---

### 6. False Positive Penalty (FPP) — Weight: −10% max

**What it measures:** Deduction for raising false alarms.

```
FPP = min(False Positives × 100, 1,000)
```

Capped at 1,000 to prevent this from dominating the score.

---

## Example Score Calculation

Using the CodeSentinel benchmark run (see `metrics/evaluator.py` output):

| Dimension | Raw Value | Score |
|-----------|-----------|-------|
| TP = 8, FN = 1 → SVDR | 8 / 9 = 88.9% | **2,667** |
| 8/9 TC with findings → CS | 88.9% | **1,778** |
| 8 TP, 0 FP → Precision | 100% | **2,000** |
| TC10 correctly clean → CCS | Pass | **1,000** |
| Deterministic tools → RS | Always fast | **1,000** |
| 0 FP → FPP | 0 × 100 | **0** |
| **TOTAL** | | **8,445 / 10,000** |

---

## Per-Test-Case Scoring (for code quality)

Each individual file analyzed by CodeSentinel receives a **0–100 code quality score**, which maps to **0–10,000** by multiplying by 100:

```
Score = 100
  − (critical_issues × 25)
  − (high_issues × 10)
  − (medium_issues × 5)
  − (low_issues × 1)
  − min(style_violations × 0.5, 10)
  − complexity_deduction (0, 4, 7, or 10)
```

Clamped to [0, 100].

### Grade Scale

| Score | Grade | Interpretation |
|-------|-------|----------------|
| 95–100 | A+ | Production ready — excellent security posture |
| 90–94 | A | Good — minor improvements only |
| 85–89 | B+ | Worth reviewing — a few concerns |
| 80–84 | B | Several issues to address |
| 70–79 | C | Significant concerns |
| 60–69 | D | Do not deploy — multiple high-severity issues |
| 0–59 | F | Critical — must fix before deployment |

---

## Running the Evaluator

```bash
python metrics/evaluator.py
```

Expected output shows per-test-case TP/FP/FN counts, component scores, and the final composite score.
