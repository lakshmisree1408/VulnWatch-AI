"""Argon2id, cryptographically random sessions and synchronizer-token CSRF."""

import hashlib
import secrets
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.assistant.errors import AssistantError
from app.db.models import AuthSession, User
from app.db.session import get_session

hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1, type=Type.ID)
DUMMY_HASH = hasher.hash(secrets.token_urlsafe(32))


def now():
    return datetime.now(timezone.utc)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def cookie_name(settings):
    return (
        "__Host-vulnwatch_session"
        if settings.environment == "production"
        else "vulnwatch_session"
    )


def public_user(user):
    return (
        {"id": user.id, "username": user.username, "is_admin": user.is_admin}
        if user
        else None
    )


def verify_password(encoded, password):
    try:
        return hasher.verify(encoded, password)
    except (VerificationError, InvalidHashError):
        return False


def lookup(request, session):
    raw = request.cookies.get(cookie_name(request.app.state.settings), "")
    if not 20 <= len(raw) <= 128:
        return None
    value = session.get(AuthSession, digest(raw))
    if not value or value.revoked_at:
        return None
    expiry = value.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return value if expiry > now() else None


def csrf(request, value):
    origin = request.headers.get("origin")
    if origin and origin not in request.app.state.settings.cors_origins:
        raise HTTPException(403, "Request origin is not allowed.")
    supplied = request.headers.get("x-csrf-token", "")
    if (
        not value
        or len(supplied) > 128
        or not secrets.compare_digest(value.csrf_token.encode(), supplied.encode())
    ):
        raise HTTPException(
            403, "CSRF verification failed. Reload the session and retry."
        )


def current_user(request: Request, session: Session = Depends(get_session)):
    value = lookup(request, session)
    user = session.get(User, value.user_id) if value and value.user_id else None
    if not user or not user.is_active:
        raise HTTPException(401, "Your session is missing or expired. Please sign in.")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        csrf(request, value)
    request.state.user_id = user.id
    return user


def administrator(user: User = Depends(current_user)):
    if not user.is_admin:
        raise HTTPException(
            403,
            "Administrator permission is required for shared monitoring configuration.",
        )
    return user


def issue(request, response, session, user=None, previous=None):
    settings = request.app.state.settings
    if previous:
        previous.revoked_at = now()
    raw = secrets.token_urlsafe(32)
    value = AuthSession(
        token_hash=digest(raw),
        user_id=user.id if user else None,
        csrf_token=secrets.token_urlsafe(32),
        expires_at=now() + timedelta(hours=settings.session_hours)
        if user
        else now() + timedelta(minutes=15),
    )
    session.add(value)
    session.commit()
    response.set_cookie(
        cookie_name(settings),
        raw,
        max_age=settings.session_hours * 3600 if user else 900,
        httponly=True,
        secure=settings.environment == "production" or settings.session_cookie_secure,
        samesite="lax",
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"
    return {
        "user": public_user(user),
        "csrf_token": value.csrf_token,
        "expires_at": value.expires_at,
    }


def new_user(username, password):
    return User(
        id=str(uuid4()),
        username=username,
        password_hash=hasher.hash(password),
        is_admin=False,
        is_active=True,
    )


@contextmanager
def auth_attempt(request, username=None):
    try:
        with request.app.state.auth_limiter.admit(
            request.client.host if request.client else "local"
        ):
            if username is None:
                yield
            else:
                with request.app.state.auth_account_limiter.admit(digest(username)):
                    yield
    except AssistantError as exc:
        raise HTTPException(
            429,
            "Too many authentication requests. Try again shortly.",
            headers={"Retry-After": str(exc.retry_after or 60)},
        ) from None
