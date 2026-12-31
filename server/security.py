"""Password hashing (Argon2), JWT access tokens, input rules, and login rate limiting."""
import hashlib
import os
import re
import secrets
import time
from collections import defaultdict

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

ACCESS_TTL = 15 * 60                  # access tokens live 15 minutes
REFRESH_TTL_REMEMBER = 30 * 86400     # "remember me": 30 days
REFRESH_TTL_SESSION = 12 * 3600       # without "remember me": 12 hours
RESET_TTL = 30 * 60                   # password reset links: 30 minutes
LOGIN_LIMIT, LOGIN_WINDOW = 5, 15 * 60

_env_secret = os.getenv("JWT_SECRET", "")
JWT_SECRET_IS_EPHEMERAL = len(_env_secret) < 32
JWT_SECRET = _env_secret if not JWT_SECRET_IS_EPHEMERAL else secrets.token_urlsafe(48)
_ph = PasswordHasher()

EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")
PHONE_RE = re.compile(r"^\+?[0-9 ()-]{7,20}$")


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def digest(value: str) -> str:
    """Store only SHA-256 digests of random tokens, never the tokens themselves."""
    return hashlib.sha256(value.encode()).hexdigest()


def new_secret() -> str:
    return secrets.token_urlsafe(32)


def make_access_token(user_id: int, role: str) -> str:
    now = int(time.time())
    claims = {"sub": str(user_id), "role": role, "typ": "access", "iat": now, "exp": now + ACCESS_TTL}
    return jwt.encode(claims, JWT_SECRET, algorithm="HS256")


def read_access_token(token: str) -> dict:
    claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"], options={"require": ["exp", "sub", "iat"]})
    if claims.get("typ") != "access":
        raise jwt.InvalidTokenError("wrong token type")
    return claims


def password_problems(password: str, email: str) -> list[str]:
    problems = []
    if len(password) < 10:
        problems.append("Use at least 10 characters.")
    if len(password) > 128:
        problems.append("Use at most 128 characters.")
    if not re.search(r"[A-Za-z]", password) or not re.search(r"[0-9]", password):
        problems.append("Use both letters and numbers.")
    local = email.split("@")[0].lower()
    if len(local) >= 4 and local in password.lower():
        problems.append("Do not include your email name in the password.")
    return problems


class RateLimiter:
    """Sliding-window counter kept in memory. Run one worker process, or move this to shared storage."""

    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self.events = defaultdict(list)

    def _recent(self, key: str) -> list:
        now = time.time()
        self.events[key] = [t for t in self.events[key] if now - t < self.window]
        return self.events[key]

    def blocked(self, key: str) -> bool:
        return len(self._recent(key)) >= self.limit

    def fail(self, key: str) -> None:
        self._recent(key).append(time.time())

    def reset(self, key: str) -> None:
        self.events.pop(key, None)


login_limiter = RateLimiter(LOGIN_LIMIT, LOGIN_WINDOW)
register_limiter = RateLimiter(30, 3600)
