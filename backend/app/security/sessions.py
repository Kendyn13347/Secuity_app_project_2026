"""Server-side sessions.

The browser gets a random token in an HttpOnly cookie; the database stores only
its SHA-256 hash. Because the session lives in the database, logout, "sign out
everywhere" and admin locks take effect immediately (unlike a stateless JWT).

CSRF: each session also has a random csrf_token. It is given to the browser in
a readable (non-HttpOnly) cookie and must be echoed back in the X-CSRF-Token
header on every state-changing request.
"""
import secrets
from datetime import timedelta

from fastapi import Response
from sqlalchemy import update
from sqlalchemy.orm import Session

from ..config import Settings
from ..db import utcnow
from ..models import User, UserSession
from .tokens import hash_token, new_token


def cookie_names(settings: Settings) -> tuple[str, str]:
    # The __Host- prefix makes browsers refuse the cookie unless it is Secure,
    # host-only and Path=/, which blocks subdomain cookie-injection attacks.
    if settings.cookie_secure:
        return "__Host-session", "__Host-csrf"
    return "session", "csrf"


def create_session(db: Session, user: User, settings: Settings, ip: str | None, user_agent: str | None):
    token = new_token()
    now = utcnow()
    absolute = now + timedelta(hours=settings.session_absolute_hours)
    sess = UserSession(
        token_hash=hash_token(token),
        csrf_token=secrets.token_urlsafe(32),
        user_id=user.id,
        expires_at=min(now + timedelta(minutes=settings.session_idle_minutes), absolute),
        absolute_expires_at=absolute,
        ip=ip,
        user_agent=(user_agent or "")[:255],
    )
    db.add(sess)
    return token, sess


def set_session_cookies(response: Response, token: str, csrf_token: str, settings: Settings) -> None:
    session_name, csrf_name = cookie_names(settings)
    max_age = settings.session_absolute_hours * 3600
    response.set_cookie(session_name, token, max_age=max_age, path="/", httponly=True,
                        secure=settings.cookie_secure, samesite="lax")
    response.set_cookie(csrf_name, csrf_token, max_age=max_age, path="/", httponly=False,
                        secure=settings.cookie_secure, samesite="strict")


def clear_session_cookies(response: Response, settings: Settings) -> None:
    for name in cookie_names(settings):
        response.delete_cookie(name, path="/", secure=settings.cookie_secure,
                               httponly=name.endswith("session"), samesite="lax")


def find_valid_session(db: Session, token: str, settings: Settings) -> UserSession | None:
    sess = db.query(UserSession).filter_by(token_hash=hash_token(token)).one_or_none()
    now = utcnow()
    if sess is None or sess.revoked_at is not None or sess.expires_at <= now:
        return None
    if sess.user.is_locked:
        return None
    # Sliding idle timeout, capped by the absolute lifetime.
    sess.expires_at = min(now + timedelta(minutes=settings.session_idle_minutes), sess.absolute_expires_at)
    return sess


def revoke_all_sessions(db: Session, user_id: int) -> None:
    db.execute(
        update(UserSession)
        .where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
