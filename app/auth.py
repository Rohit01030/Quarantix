"""Authentication, Argon2 password hashing, signed sessions, and CSRF helpers."""

from __future__ import annotations

import hmac
import secrets
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import Request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from core.config import Settings
from core.models import User

_hasher = PasswordHasher()
SESSION_COOKIE_NAME = "quarantix_session"
CSRF_COOKIE_NAME = "quarantix_csrf"


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _hasher.hash(password)


def verify_password(password_hash: str, candidate: str) -> bool:
    """Verify a candidate password against an Argon2 hash."""
    try:
        return _hasher.verify(password_hash, candidate)
    except VerifyMismatchError:
        return False


def bootstrap_admin_user(session: Session, settings: Settings) -> User | None:
    """Create the initial analyst account if no users exist yet."""
    count = session.execute(select(func.count()).select_from(User)).scalar_one()
    if count > 0:
        return None
    user = User(
        username=settings.admin_username,
        password_hash=hash_password(settings.admin_password),
        is_active=True,
    )
    session.add(user)
    session.commit()
    return user


def _session_serializer(secret_key: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret_key=secret_key, salt="quarantix-session")


def create_session_token(username: str, secret_key: str) -> str:
    """Sign a session payload containing username and nonce."""
    return _session_serializer(secret_key).dumps(
        {"u": username, "n": secrets.token_hex(8)}
    )


def read_session_token(token: str, secret_key: str, max_age: int) -> str | None:
    """Validate a signed session token and return the username if valid."""
    try:
        data: Any = _session_serializer(secret_key).loads(token, max_age=max_age)
    except (BadSignature, SignatureExpired):
        return None
    if not isinstance(data, dict):
        return None
    username = data.get("u")
    return username if isinstance(username, str) and username else None


def get_current_user(request: Request, session: Session, settings: Settings) -> User | None:
    """Return the authenticated active User for the current request, or None."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    username = read_session_token(token, settings.secret_key, settings.session_ttl_seconds)
    if not username:
        return None
    user = session.execute(select(User).where(User.username == username)).scalar_one_or_none()
    if user is None or not user.is_active:
        return None
    return user


def generate_csrf_token() -> str:
    """Return a random CSRF token."""
    return secrets.token_urlsafe(32)


def verify_csrf_token(request: Request, submitted_token: str | None) -> bool:
    """Verify submitted CSRF token matches the request's CSRF cookie."""
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    if not cookie_token or not submitted_token:
        return False
    return hmac.compare_digest(cookie_token, submitted_token)
