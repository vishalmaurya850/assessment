"""
clean_code.py — Well-written Python example

This demonstrates code that CodeSentinel should score highly (90+/100).
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Generator, Optional


# ─── Configuration from environment variables ─────────────────────────────────
DB_PATH = os.environ.get("DATABASE_PATH", "users.db")
UPLOADS_DIR = Path(os.environ.get("UPLOADS_DIR", "/var/www/uploads"))


# ─── Safe database context manager ───────────────────────────────────────────
@contextmanager
def get_db_connection(db_path: str = DB_PATH) -> Generator[sqlite3.Connection, None, None]:
    """Provide a transactional database connection."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ─── Safe SQL with parameterized queries ──────────────────────────────────────
def get_user(username: str) -> Optional[sqlite3.Row]:
    """Retrieve a user by username using a parameterized query."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        # SAFE: parameterized query — no injection possible
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        return cursor.fetchone()


def delete_user(user_id: int) -> None:
    """Delete a user by ID. Accepts int to prevent injection via type coercion."""
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))


# ─── Secure password hashing ──────────────────────────────────────────────────
def hash_password(password: str) -> str:
    """Hash a password securely using scrypt (memory-hard, recommended by NIST)."""
    salt = os.urandom(32)
    key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    # Store salt + hash together
    return salt.hex() + ":" + key.hex()


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash."""
    try:
        salt_hex, key_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        expected_key = bytes.fromhex(key_hex)
    except ValueError:
        return False

    actual_key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    # Constant-time comparison to prevent timing attacks
    return secrets.compare_digest(actual_key, expected_key)


# ─── Cryptographically secure token generation ───────────────────────────────
def generate_token(length: int = 32) -> str:
    """Generate a cryptographically secure random token."""
    return secrets.token_urlsafe(length)


# ─── Safe file reading with path traversal prevention ─────────────────────────
def read_upload(filename: str) -> str:
    """Read a file from the uploads directory, preventing path traversal."""
    # Resolve the full path and ensure it's inside the allowed directory
    requested = (UPLOADS_DIR / filename).resolve()
    if not str(requested).startswith(str(UPLOADS_DIR.resolve())):
        raise PermissionError(f"Access denied: {filename} is outside uploads directory.")

    if not requested.exists():
        raise FileNotFoundError(f"File not found: {filename}")

    return requested.read_text(encoding="utf-8")


# ─── Specific exception handling ──────────────────────────────────────────────
def safe_divide(numerator: float, denominator: float) -> Optional[float]:
    """Divide two numbers, returning None on division by zero."""
    try:
        return numerator / denominator
    except ZeroDivisionError:
        return None


# ─── Immutable default arguments ──────────────────────────────────────────────
def add_item_to_cart(item: str, cart: Optional[list[str]] = None) -> list[str]:
    """Add item to cart. Creates a new cart if none provided."""
    if cart is None:
        cart = []
    cart.append(item)
    return cart
