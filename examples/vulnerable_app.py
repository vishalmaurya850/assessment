"""
vulnerable_app.py — Deliberately Vulnerable Python Application

WARNING: This file is intentionally insecure for demonstration purposes.
DO NOT use any of these patterns in production code.
It exists solely to demonstrate CodeSentinel's vulnerability detection capabilities.
"""

import pickle
import hashlib
import random
import os
import sqlite3
import subprocess
from typing import Any


# ─── 1. HARDCODED CREDENTIALS (CRITICAL) ────────────────────────────────────
# Never do this — secrets belong in environment variables.
DATABASE_PASSWORD = "supersecret123"
API_KEY = "sk-abcdef1234567890abcdef1234567890"
SECRET_TOKEN = "my_jwt_secret_key_hardcoded"


# ─── 2. SQL INJECTION (CRITICAL) ─────────────────────────────────────────────
def get_user(username: str) -> Any:
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # VULNERABLE: string formatting in SQL — attacker can inject ' OR '1'='1
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()


def delete_user(user_id: str) -> None:
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # VULNERABLE: concatenation in SQL
    cursor.execute("DELETE FROM users WHERE id = " + user_id)
    conn.commit()


# ─── 3. COMMAND INJECTION (CRITICAL) ─────────────────────────────────────────
def ping_host(host: str) -> str:
    # VULNERABLE: shell=True with user-controlled input allows OS command injection
    # e.g., host = "google.com; rm -rf /"
    result = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return result.stdout


def list_files(directory: str) -> str:
    # VULNERABLE: os.system with user input
    os.system(f"ls {directory}")
    return ""


# ─── 4. INSECURE DESERIALIZATION (HIGH) ──────────────────────────────────────
def load_user_session(session_data: bytes) -> Any:
    # VULNERABLE: pickle.loads with untrusted data allows arbitrary code execution
    return pickle.loads(session_data)


# ─── 5. WEAK CRYPTOGRAPHY (HIGH) ─────────────────────────────────────────────
def hash_password(password: str) -> str:
    # VULNERABLE: MD5 is broken for password hashing
    return hashlib.md5(password.encode()).hexdigest()


def generate_token() -> str:
    # VULNERABLE: random is not cryptographically secure
    return str(random.randint(100000, 999999))


# ─── 6. PATH TRAVERSAL (HIGH) ────────────────────────────────────────────────
def read_file(filename: str) -> str:
    # VULNERABLE: user-controlled filename allows reading arbitrary files
    # e.g., filename = "../../../../etc/passwd"
    with open(f"/var/www/uploads/{filename}") as f:
        return f.read()


# ─── 7. EVAL / RCE (HIGH) ────────────────────────────────────────────────────
def calculate(expression: str) -> Any:
    # VULNERABLE: eval with user input = Remote Code Execution
    return eval(expression)


# ─── 8. MUTABLE DEFAULT ARGUMENT (MEDIUM) ────────────────────────────────────
def add_item_to_cart(item: str, cart: list = []) -> list:
    # BUG: mutable default — shared across all calls!
    cart.append(item)
    return cart


# ─── 9. BARE EXCEPT (MEDIUM) ─────────────────────────────────────────────────
def safe_divide(a: float, b: float) -> float:
    try:
        return a / b
    except:  # noqa: E722 — bare except swallows everything
        return 0.0


# ─── 10. DEBUG MODE (MEDIUM) ─────────────────────────────────────────────────
DEBUG = True

if __name__ == "__main__":
    # Demo run
    print(get_user("admin"))
    print(hash_password("password123"))
    print(generate_token())
