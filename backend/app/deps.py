"""Shared FastAPI dependencies: DB session, current user, CSRF, role checks."""
import hmac
from collections.abc import Iterator
from dataclasses import dataclass

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from .config import Settings
from .errors import ApiError
from .models import User, UserSession
from .security.sessions import cookie_names, find_valid_session
from .services import audit

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    db = request.app.state.SessionLocal()
    try:
        yield db
    finally:
        db.close()


def client_ip(request: Request) -> str | None:
    # Behind a reverse proxy, run uvicorn with --proxy-headers so this is the real client IP.
    return request.client.host if request.client else None


@dataclass
class AuthContext:
    user: User
    session: UserSession


def get_auth(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    session_cookie, _ = cookie_names(settings)
    token = request.cookies.get(session_cookie)
    sess = find_valid_session(db, token, settings) if token else None
    if sess is None:
        raise ApiError(401, "not_authenticated", "Please sign in.")

    # CSRF check on every state-changing request made with a session cookie.
    if request.method not in SAFE_METHODS:
        sent = request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(sent.encode(), sess.csrf_token.encode()):
            raise ApiError(403, "csrf_failed", "Missing or invalid CSRF token.")

    return AuthContext(user=sess.user, session=sess)


def get_current_user(auth: AuthContext = Depends(get_auth)) -> User:
    return auth.user


def require_admin(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Server-side role check. Hiding admin buttons in the UI is NOT enough."""
    if user.role != "admin":
        audit.record(db, "authz.denied", success=False, actor_user_id=user.id,
                     ip=client_ip(request), details={"path": request.url.path})
        db.commit()
        raise ApiError(403, "forbidden", "You do not have permission to do that.")
    return user


def require_verified_student(user: User = Depends(get_current_user)) -> User:
    """Guard for ride booking. Other teams: add `Depends(require_verified_student)`
    to any endpoint that needs an eligible (verified) student."""
    link = user.student_link
    if link is None:
        raise ApiError(403, "student_id_not_verified",
                       "You must link and verify your student ID before booking a ride.")
    if link.status != "verified":
        # e.g. on leave, graduated, suspended or withdrawn per the registrar record
        raise ApiError(403, "not_transport_eligible",
                       "Your student record isn't currently eligible for transportation. Contact student services.")
    return user
