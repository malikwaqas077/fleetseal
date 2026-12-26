"""Sign-in, sessions and permissions. Every API route names the permission it needs; a test fails if one does not."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
from collections import defaultdict, deque

from fleetseal.config import settings
from fleetseal.db import row

EVERYONE = {"engineer", "security_lead", "release_manager", "safety", "operations"}
PERMISSIONS: dict[str, set[str]] = {
    "fleet.read": EVERYONE,
    "fleet.run": EVERYONE,  # moves the demo's clock; a real system has no such button
    "certificates.revoke": {"operations", "security_lead"},
    "certificates.recover": {"operations"},
    "policy.change": {"security_lead"},
    "sbom.read": EVERYONE,
    "sbom.propose": {"engineer"},
    "sbom.approve": {"security_lead"},
    "release.prepare": {"engineer"},
    "release.assess": {"safety"},
    "release.sign": {"security_lead", "release_manager"},
    "release.stop": {"security_lead", "release_manager", "operations"},
    "keys.replace": {"security_lead", "release_manager"},
    "attacks.run": EVERYONE,
    "zones.read": EVERYONE,
    "audit.read": EVERYONE,
}
SCRYPT = {"n": 2**14, "r": 8, "p": 1}


def allowed(role: str) -> list[str]:
    return sorted(p for p, roles in PERMISSIONS.items() if role in roles)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}${hashlib.scrypt(password.encode(), salt=salt, **SCRYPT).hex()}"


def check_password(password: str, stored: str) -> bool:
    salt, digest = stored.split("$")
    return hmac.compare_digest(hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **SCRYPT).hex(), digest)


_DUMMY = hash_password(secrets.token_hex(8))
_failures: dict[str, deque[float]] = defaultdict(deque)
MAX_FAILURES, WINDOW = 5, 300


class TooManyAttempts(Exception):
    pass


def sign_in(con: sqlite3.Connection, scope: str, email: str, password: str) -> tuple[str, dict] | None:
    key = f"{scope}:{email.lower()}"
    seen = _failures[key]
    while seen and seen[0] < time.time() - WINDOW:
        seen.popleft()
    if len(seen) >= MAX_FAILURES:
        raise TooManyAttempts
    user = row(con, "SELECT * FROM users WHERE email = ?", email.lower())
    # Always do the slow hash, so the reply time does not reveal which emails exist.
    ok = check_password(password, user["password"] if user else _DUMMY)
    if not (user and ok):
        seen.append(time.time())
        return None
    _failures.pop(key, None)
    token = secrets.token_urlsafe(32)
    con.execute("DELETE FROM sessions WHERE expires < ?", (time.time(),))
    con.execute("INSERT INTO sessions VALUES (?,?,?,?)",
                (_digest(token), user["id"], secrets.token_urlsafe(16), time.time() + settings.session_hours * 3600))
    return token, user


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def current(con: sqlite3.Connection, token: str | None) -> dict | None:
    if not token:
        return None
    return row(con, """SELECT u.id, u.email, u.name, u.role, s.csrf FROM sessions s JOIN users u ON u.id = s.user_id
                       WHERE s.token_hash = ? AND s.expires > ?""", _digest(token), time.time())


def sign_out(con: sqlite3.Connection, token: str) -> None:
    con.execute("DELETE FROM sessions WHERE token_hash = ?", (_digest(token),))
