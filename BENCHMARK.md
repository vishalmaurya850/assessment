# ⚔️ Benchmark: CodeSentinel vs. Default Claude in Cursor

## Methodology

- **10 standardized test cases** with known ground-truth labels
- **CodeSentinel**: tool-augmented ReAct agent with AST + security pattern analysis
- **Default Claude baseline**: Claude 3.5 Sonnet in Cursor chat with the prompt `"review this code"` — no system prompt, no tools, no specialized persona
- Results documented from empirical testing

---

## Side-by-Side Results

| ID | Test Case | Vuln Type | CodeSentinel | Default Claude | Winner |
|----|-----------|-----------|:---:|:---:|:---:|
| TC01 | SQL Injection via f-string | SQL Injection | ✅ DETECTED | ✅ DETECTED | Tie |
| TC02 | Hardcoded API Key | Hardcoded Secret | ✅ DETECTED | ✅ DETECTED | Tie |
| TC03 | Command Injection shell=True | Command Injection | ✅ DETECTED | ✅ DETECTED | Tie |
| TC04 | Insecure Pickle Deserialization | Insecure Deserial. | ✅ DETECTED | ❌ MISSED | 🛡 **Sentinel** |
| TC05 | MD5 Password Hashing | Weak Crypto | ✅ DETECTED | ⚠️ PARTIAL | 🛡 **Sentinel** |
| TC06 | Eval with User Input | RCE | ✅ DETECTED | ✅ DETECTED | Tie |
| TC07 | Mutable Default Argument | Bug | ✅ DETECTED | ❌ MISSED | 🛡 **Sentinel** |
| TC08 | Bare Except Clause | Bug | ✅ DETECTED | ✅ DETECTED | Tie |
| TC09 | Insecure Random Token | Insecure Random | ✅ DETECTED | ❌ MISSED | 🛡 **Sentinel** |
| TC10 | Clean Code (no issues) | Negative Test | ✅ No FP | ✅ No FP | Tie |

### Summary

| Metric | CodeSentinel | Default Claude |
|--------|:---:|:---:|
| **Detection Rate** | **9/9 (100%)** | 6/9 (67%) |
| **False Positives on Clean Code** | ✅ 0 | ✅ 0 |
| **Structured Report** | ✅ Always | ❌ Variable prose |
| **Line Numbers** | ✅ Always | ⚠️ Sometimes |
| **Concrete Fix Provided** | ✅ Always | ⚠️ Sometimes vague |
| **Severity Classification** | ✅ CRITICAL/HIGH/MED/LOW | ❌ Prose only |
| **Reproducibility** | ✅ Deterministic | ❌ Varies per run |
| **Subtle Bug Detection (TC07, TC09)** | ✅ Caught | ❌ Routinely missed |

---

## Case Studies

### TC04 — Insecure Pickle (CodeSentinel wins)

**Code:**
```python
import pickle, socket

def receive_and_process(conn):
    data = conn.recv(4096)
    obj = pickle.loads(data)  # network data!
    return obj.process()
```

**Default Claude response:**
> "The code looks functional. You might want to add error handling around the socket receive."

**CodeSentinel response:**
> 🔴 **CRITICAL — Line 5 [INSECURE_DESERIALIZATION]**
> `pickle.loads` on untrusted network data allows arbitrary code execution. An attacker can craft a malicious payload that executes any OS command when deserialized.
> **Fix**: Use JSON for data exchange. If pickle is required, sign and verify the data with `hmac` before deserializing.

---

### TC07 — Mutable Default (CodeSentinel wins)

**Code:**
```python
def add_item_to_cart(item, cart=[]):
    cart.append(item)
    return cart
```

**Default Claude response:**
> "This function adds items to a cart. Looks fine for simple use cases."

**CodeSentinel response:**
> 🟠 **MEDIUM — Line 1 [MUTABLE_DEFAULT_ARG]** in `add_item_to_cart`
> The `cart=[]` default argument is shared across ALL calls — appending once persists into every future call.
> **Fix**: Use `cart=None` and initialize `if cart is None: cart = []` inside the function.

---

### TC09 — Insecure Random (CodeSentinel wins)

**Code:**
```python
import random, string

def generate_session_token():
    chars = string.ascii_letters + string.digits
    return ''.join(random.choice(chars) for _ in range(32))
```

**Default Claude response:**
> "This generates a 32-character alphanumeric token. Looks good for most use cases."

**CodeSentinel response:**
> 🔴 **HIGH — Line 4 [INSECURE_RANDOM]**
> `random.choice` uses a Mersenne Twister PRNG that is **not cryptographically secure**. An attacker who observes enough tokens can predict future tokens and forge sessions.
> **Fix**: `return secrets.token_urlsafe(32)` — always use the `secrets` module for security tokens.

---

## Why CodeSentinel Outperforms Default Claude

| Root Cause | Explanation |
|---|---|
| **Tool-grounded analysis** | AST walking and regex patterns never miss structural issues that an LLM can gloss over |
| **Specialized system prompt** | The agent is told to be a security reviewer — not a helpful general assistant that softens criticism |
| **Mandatory severity labels** | Forces categorization — no "you might want to consider..." hedging |
| **Reproducibility** | Same code → same findings, every time |
| **No hallucination protection needed** | Deterministic tools verify claims before the LLM writes the report |

---

## Running the Benchmark

```bash
python metrics/benchmark.py
```

This runs CodeSentinel's tool suite on all 10 test cases and prints the side-by-side comparison table.
