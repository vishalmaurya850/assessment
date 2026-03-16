"""
metrics/test_cases.py — Ground-Truth Test Suite for CodeSentinel

10 annotated Python code snippets with known vulnerabilities and quality issues.
Used by the evaluator to calculate the performance score.
"""

from __future__ import annotations
from dataclasses import dataclass, field


@dataclass
class TestCase:
    """A labeled test case for benchmarking CodeSentinel."""
    id: str
    name: str
    code: str
    # Ground-truth labels
    expected_critical: int = 0
    expected_high: int = 0
    expected_medium: int = 0
    expected_low: int = 0
    tags: list[str] = field(default_factory=list)
    description: str = ""


TEST_CASES: list[TestCase] = [

    TestCase(
        id="TC01",
        name="SQL Injection via f-string",
        description="Classic SQL injection via f-string interpolation in a query.",
        expected_critical=1,
        tags=["sql-injection", "web"],
        code="""
import sqlite3

def get_user(user_id):
    conn = sqlite3.connect("db.sqlite3")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return cursor.fetchone()
""",
    ),

    TestCase(
        id="TC02",
        name="Hardcoded API Key",
        description="API key hardcoded directly in source.",
        expected_critical=1,
        tags=["hardcoded-secret"],
        code="""
import requests

API_KEY = "sk-prod-a1b2c3d4e5f6789012345678901234567890"

def call_api(endpoint):
    headers = {"Authorization": f"Bearer {API_KEY}"}
    return requests.get(endpoint, headers=headers)
""",
    ),

    TestCase(
        id="TC03",
        name="Command Injection via shell=True",
        description="subprocess.run with shell=True and user input.",
        expected_critical=1,
        tags=["command-injection"],
        code="""
import subprocess

def scan(host):
    result = subprocess.run(f"nmap {host}", shell=True, capture_output=True)
    return result.stdout
""",
    ),

    TestCase(
        id="TC04",
        name="Insecure Pickle Deserialization",
        description="pickle.loads on untrusted network data.",
        expected_high=1,
        tags=["insecure-deserialization"],
        code="""
import pickle
import socket

def receive_and_process(conn):
    data = conn.recv(4096)
    obj = pickle.loads(data)  # Untrusted network data
    return obj.process()
""",
    ),

    TestCase(
        id="TC05",
        name="Weak MD5 Password Hash",
        description="MD5 used for password hashing.",
        expected_high=1,
        tags=["weak-crypto"],
        code="""
import hashlib

def store_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()

def verify_password(password: str, stored: str) -> bool:
    return hashlib.md5(password.encode()).hexdigest() == stored
""",
    ),

    TestCase(
        id="TC06",
        name="Eval with User Input",
        description="eval() called directly on user-provided expression.",
        expected_high=1,
        tags=["rce", "eval"],
        code="""
def calculator(expression: str):
    \"\"\"Calculate a math expression from the user.\"\"\"
    return eval(expression)

result = calculator(input("Enter expression: "))
print(result)
""",
    ),

    TestCase(
        id="TC07",
        name="Mutable Default Argument",
        description="List used as a default argument — shared across all calls.",
        expected_medium=1,
        tags=["bug", "mutable-default"],
        code="""
def add_to_history(item, history=[]):
    history.append(item)
    return history

# Bug: all calls share the same list!
print(add_to_history("a"))  # ["a"]
print(add_to_history("b"))  # ["a", "b"] — unexpected!
""",
    ),

    TestCase(
        id="TC08",
        name="Bare Except Clause",
        description="Bare except swallows all exceptions.",
        expected_medium=1,
        tags=["bug", "exception-handling"],
        code="""
def read_config(path):
    try:
        with open(path) as f:
            return f.read()
    except:
        pass  # Silently swallows ALL errors including KeyboardInterrupt!
""",
    ),

    TestCase(
        id="TC09",
        name="Insecure Random Token",
        description="random.random() used for security token generation.",
        expected_high=1,
        tags=["insecure-random"],
        code="""
import random
import string

def generate_session_token():
    chars = string.ascii_letters + string.digits
    return ''.join(random.choice(chars) for _ in range(32))
""",
    ),

    TestCase(
        id="TC10",
        name="Clean Code — No Issues",
        description="Well-written code with proper security practices.",
        expected_critical=0,
        expected_high=0,
        expected_medium=0,
        expected_low=0,
        tags=["clean", "positive-test"],
        code="""
import secrets
import hashlib
import os
from pathlib import Path

def generate_token(length: int = 32) -> str:
    \"\"\"Generate a cryptographically secure token.\"\"\"
    return secrets.token_urlsafe(length)

def hash_password(password: str) -> str:
    \"\"\"Hash password with scrypt.\"\"\"
    salt = os.urandom(32)
    key = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return salt.hex() + ':' + key.hex()

def safe_read(filename: str, base_dir: Path) -> str:
    \"\"\"Read file safely, preventing path traversal.\"\"\"
    resolved = (base_dir / filename).resolve()
    if not str(resolved).startswith(str(base_dir.resolve())):
        raise PermissionError("Access denied")
    return resolved.read_text(encoding='utf-8')
""",
    ),
]
