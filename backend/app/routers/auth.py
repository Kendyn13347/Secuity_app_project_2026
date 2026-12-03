"""Registration, login, logout, password reset.

Login flow is a small state machine so 2FA can be added without a rewrite:

    check password  ->  (2FA enabled?)  -> yes: return {"status": "2fa_required", challenge}
                                         -> no:  issue session, return {"status": "authenticated"}

Only the "no" branch exists today; the 2FA branch would add one endpoint
(/auth/login/2fa) that verifies a TOTP code and then calls _issue_session().
"""
from datetime import timedelta

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config import Settings
from ..db import utcnow
from ..deps import AuthContext, client_ip, get_auth, get_db, get_settings
from ..errors import ApiError
from ..models import PasswordResetToken, User
from ..security import passwords
from ..security.sessions import (clear_session_cookies, create_session, revoke_all_sessions,
                                 set_session_cookies)
from ..security.tokens import hash_token, new_token
from ..services import audit

router = APIRouter(prefix="/auth", tags=["auth"])

GENERIC_LOGIN_ERROR = "Invalid email or password."
SCHOOL_EMAIL_ERROR = "Please enter a correct school email"


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class ResetRequestIn(BaseModel):
    email: EmailStr


class ResetConfirmIn(BaseModel):
    token: str = Field(min_length=20, max_length=100)
    new_password: str = Field(min_length=1, max_length=256)


def user_out(user: User) -> dict:
    link = user.student_link
    return {
        "id": user.id,
        "email": user.email,
        "role": user.role,
        "student_id_verified": bool(link and link.status == "verified"),
    }


def _check_password_rules(password: str, email: str) -> None:
    problems = passwords.password_problems(password, email)
    if problems:
        raise ApiError(422, "weak_password", " ".join(problems))


@router.post("/register", status_code=201)
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)):
    request.app.state.rate_limiter.hit(f"register-ip:{client_ip(request)}", 10, 3600)
    email = body.email.lower()
    # Students must sign up with a school email. (Admins are created with the CLI instead.)
    if not email.endswith(".edu"):
        raise ApiError(422, "school_email_required", SCHOOL_EMAIL_ERROR)
    _check_password_rules(body.password, email)
    user = User(email=email, password_hash=passwords.hash_password(body.password))
    db.add(user)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ApiError(409, "email_taken", "An account with that email already exists.")
    audit.record(db, "auth.register", actor_user_id=user.id, target_user_id=user.id, ip=client_ip(request))
    db.commit()
    return {"user": user_out(user)}


def _issue_session(db: Session, user: User, request: Request, response: Response, settings: Settings) -> dict:
    token, sess = create_session(db, user, settings, client_ip(request), request.headers.get("user-agent"))
    set_session_cookies(response, token, sess.csrf_token, settings)
    return {"status": "authenticated", "user": user_out(user), "csrf_token": sess.csrf_token}


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response,
          db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    ip = client_ip(request)
    request.app.state.rate_limiter.hit(f"login-ip:{ip}", settings.login_rate_limit_per_ip,
                                       settings.login_rate_window_seconds)
    email = body.email.lower()
    user = db.query(User).filter_by(email=email).one_or_none()
    now = utcnow()

    if user is None:
        passwords.burn_time(body.password)  # same timing as a real check
        audit.record(db, "auth.login.failure", success=False, ip=ip, details={"reason": "unknown_email"})
        db.commit()
        raise ApiError(401, "invalid_credentials", GENERIC_LOGIN_ERROR)

    password_ok = passwords.verify_password(user.password_hash, body.password)
    temp_locked = user.locked_until is not None and user.locked_until > now

    if user.is_locked or temp_locked:
        # Same message as a wrong password so lock status doesn't reveal the account exists.
        audit.record(db, "auth.login.failure", success=False, target_user_id=user.id, ip=ip,
                     details={"reason": "admin_locked" if user.is_locked else "temporarily_locked"})
        db.commit()
        raise ApiError(401, "invalid_credentials", GENERIC_LOGIN_ERROR)

    if not password_ok:
        user.failed_login_count += 1
        details = {"reason": "bad_password", "failed_count": user.failed_login_count}
        if user.failed_login_count >= settings.login_max_failures:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_count = 0
            audit.record(db, "auth.lockout", success=False, target_user_id=user.id, ip=ip,
                         details={"minutes": settings.lockout_minutes})
        audit.record(db, "auth.login.failure", success=False, target_user_id=user.id, ip=ip, details=details)
        db.commit()
        raise ApiError(401, "invalid_credentials", GENERIC_LOGIN_ERROR)

    if user.must_reset_password:
        # Password was right, so it's safe to say why. Support forced a reset.
        audit.record(db, "auth.login.failure", success=False, target_user_id=user.id, ip=ip,
                     details={"reason": "reset_required"})
        db.commit()
        raise ApiError(403, "password_reset_required",
                       "Your password must be reset before you can sign in. Use 'Forgot password'.")

    user.failed_login_count = 0
    user.locked_until = None
    if passwords.needs_rehash(user.password_hash):
        user.password_hash = passwords.hash_password(body.password)

    # --- 2FA hook point (Could Have): if user.totp_secret_encrypted: return a challenge here. ---

    result = _issue_session(db, user, request, response, settings)
    audit.record(db, "auth.login.success", actor_user_id=user.id, target_user_id=user.id, ip=ip)
    db.commit()
    return result


@router.post("/logout")
def logout(request: Request, response: Response, auth: AuthContext = Depends(get_auth),
           db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    auth.session.revoked_at = utcnow()
    audit.record(db, "auth.logout", actor_user_id=auth.user.id, target_user_id=auth.user.id, ip=client_ip(request))
    db.commit()
    clear_session_cookies(response, settings)
    return {"status": "signed_out"}


@router.post("/logout-all")
def logout_all(request: Request, response: Response, auth: AuthContext = Depends(get_auth),
               db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    revoke_all_sessions(db, auth.user.id)
    audit.record(db, "auth.logout_all", actor_user_id=auth.user.id, target_user_id=auth.user.id,
                 ip=client_ip(request))
    db.commit()
    clear_session_cookies(response, settings)
    return {"status": "signed_out_everywhere"}


@router.get("/me")
def me(auth: AuthContext = Depends(get_auth)):
    return {"user": user_out(auth.user), "csrf_token": auth.session.csrf_token}


# ---------------- password reset ----------------

def issue_reset_token(db: Session, user: User, settings: Settings, mailer) -> None:
    """Create a single-use, expiring reset token and email it. Old tokens are invalidated."""
    now = utcnow()
    db.query(PasswordResetToken).filter(
        PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None)
    ).update({"used_at": now})
    token = new_token()
    db.add(PasswordResetToken(token_hash=hash_token(token), user_id=user.id,
                              expires_at=now + timedelta(minutes=settings.password_reset_ttl_minutes)))
    # Token goes in the URL *fragment* (#...), which browsers never send to servers,
    # so it can't end up in server logs, proxies or Referer headers.
    link = f"{settings.public_base_url}/reset.html#token={token}"
    mailer.send(user.email, "Reset your password",
                f"Use this link within {settings.password_reset_ttl_minutes} minutes: {link}\n"
                "If you didn't ask for this, you can ignore this email.")


@router.post("/password-reset/request", status_code=202)
def password_reset_request(body: ResetRequestIn, request: Request, db: Session = Depends(get_db),
                           settings: Settings = Depends(get_settings)):
    ip = client_ip(request)
    request.app.state.rate_limiter.hit(f"reset-ip:{ip}", 5, 900)
    user = db.query(User).filter_by(email=body.email.lower()).one_or_none()
    if user is not None and not user.is_locked:
        issue_reset_token(db, user, settings, request.app.state.mailer)
        audit.record(db, "auth.password_reset.requested", target_user_id=user.id, ip=ip)
        db.commit()
    # Same answer whether or not the account exists.
    return {"status": "If that email has an account, a reset link has been sent."}


@router.post("/password-reset/confirm")
def password_reset_confirm(body: ResetConfirmIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    request.app.state.rate_limiter.hit(f"reset-confirm-ip:{ip}", 10, 900)
    record = db.query(PasswordResetToken).filter_by(token_hash=hash_token(body.token)).one_or_none()
    now = utcnow()
    if record is None or record.used_at is not None or record.expires_at <= now:
        audit.record(db, "auth.password_reset.failure", success=False, ip=ip,
                     target_user_id=record.user_id if record else None)
        db.commit()
        raise ApiError(400, "invalid_token", "This reset link is invalid or has expired.")

    user = db.get(User, record.user_id)
    if user.is_locked:
        raise ApiError(400, "invalid_token", "This reset link is invalid or has expired.")
    _check_password_rules(body.new_password, user.email)

    record.used_at = now
    user.password_hash = passwords.hash_password(body.new_password)
    user.password_changed_at = now
    user.must_reset_password = False
    user.failed_login_count = 0
    user.locked_until = None
    revoke_all_sessions(db, user.id)  # anyone using the old password is kicked out
    audit.record(db, "auth.password_changed", actor_user_id=user.id, target_user_id=user.id, ip=ip,
                 details={"method": "reset_token"})
    db.commit()
    return {"status": "Password updated. Please sign in."}
