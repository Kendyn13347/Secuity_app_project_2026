"""Customer-support / breach-response tools (Story 4, criterion B).

Every route here depends on require_admin, a server-side role check, so a
student calling these URLs directly gets 403 even if the UI hides the buttons.
Every action is written to the audit log with the admin as the actor.
"""
from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..config import Settings
from ..deps import client_ip, get_db, get_settings, require_admin
from ..errors import ApiError
from ..models import AuditEvent, PaymentMethod, User
from ..security.sessions import revoke_all_sessions
from ..services import audit
from .auth import issue_reset_token
from .payments import card_out, remove_card

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(require_admin)])


class ReasonIn(BaseModel):
    reason: str = Field(default="", max_length=200)


def _target(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise ApiError(404, "not_found", "User not found.")
    return user


def _summary(db: Session, user: User) -> dict:
    cards = db.query(PaymentMethod).filter(PaymentMethod.user_id == user.id,
                                           PaymentMethod.status != "removed").all()
    link = user.student_link
    return {
        "id": user.id, "email": user.email, "role": user.role, "is_locked": user.is_locked,
        "temporarily_locked_until": user.locked_until.isoformat() + "Z" if user.locked_until else None,
        "must_reset_password": user.must_reset_password,
        "student_id_linked": link is not None,
        "payment_methods": [card_out(c) for c in cards],
    }


def _log(db, request, admin: User, target: User, action: str, reason: str = "") -> None:
    audit.record(db, f"admin.{action}", actor_user_id=admin.id, target_user_id=target.id,
                 ip=client_ip(request), details={"reason": reason})


class FindUserIn(BaseModel):
    email: str = Field(min_length=3, max_length=254)


@router.post("/users/search")
def find_user(body: FindUserIn, db: Session = Depends(get_db)):
    # POST with a JSON body (not ?email=) so personal data stays out of URLs and access logs.
    user = db.query(User).filter_by(email=body.email.strip().lower()).one_or_none()
    if user is None:
        raise ApiError(404, "not_found", "User not found.")
    return _summary(db, user)


@router.post("/users/{user_id}/lock")
def lock_account(user_id: int, body: ReasonIn, request: Request,
                 admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    user = _target(db, user_id)
    if user.id == admin.id:
        raise ApiError(409, "cannot_lock_self", "You can't lock your own account.")
    user.is_locked = True
    revoke_all_sessions(db, user.id)
    _log(db, request, admin, user, "lock_account", body.reason)
    db.commit()
    return _summary(db, user)


@router.post("/users/{user_id}/unlock")
def unlock_account(user_id: int, body: ReasonIn, request: Request,
                   admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    user = _target(db, user_id)
    user.is_locked = False
    user.locked_until = None
    user.failed_login_count = 0
    _log(db, request, admin, user, "unlock_account", body.reason)
    db.commit()
    return _summary(db, user)


@router.post("/users/{user_id}/force-password-reset")
def force_password_reset(user_id: int, body: ReasonIn, request: Request,
                         admin: User = Depends(require_admin), db: Session = Depends(get_db),
                         settings: Settings = Depends(get_settings)):
    user = _target(db, user_id)
    user.must_reset_password = True
    revoke_all_sessions(db, user.id)
    if not user.is_locked:
        issue_reset_token(db, user, settings, request.app.state.mailer)
    _log(db, request, admin, user, "force_password_reset", body.reason)
    db.commit()
    return _summary(db, user)


@router.post("/users/{user_id}/revoke-sessions")
def revoke_sessions(user_id: int, body: ReasonIn, request: Request,
                    admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    user = _target(db, user_id)
    revoke_all_sessions(db, user.id)
    _log(db, request, admin, user, "revoke_sessions", body.reason)
    db.commit()
    return {"status": "All sessions for this user were signed out."}


@router.post("/users/{user_id}/payment-methods/disable")
def disable_payment_methods(user_id: int, body: ReasonIn, request: Request,
                            admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Freeze every stored card (can't be used to pay) without deleting history."""
    user = _target(db, user_id)
    count = db.query(PaymentMethod).filter(PaymentMethod.user_id == user.id,
                                           PaymentMethod.status == "active").update({"status": "disabled"})
    _log(db, request, admin, user, "disable_payment_methods", body.reason)
    db.commit()
    return {"disabled": count, **_summary(db, user)}


@router.delete("/users/{user_id}/payment-methods/{card_id}")
def remove_payment_method(user_id: int, card_id: int, request: Request,
                          admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    user = _target(db, user_id)
    pm = db.query(PaymentMethod).filter(PaymentMethod.id == card_id, PaymentMethod.user_id == user.id,
                                        PaymentMethod.status != "removed").one_or_none()
    if pm is None:
        raise ApiError(404, "not_found", "Payment method not found.")
    remove_card(db, request.app.state.gateway, pm)
    _log(db, request, admin, user, "remove_payment_method")
    db.commit()
    return {"status": "removed"}


@router.get("/audit")
def audit_log(user_id: int | None = None, event_type: str | None = Query(default=None, max_length=60),
              limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)):
    q = db.query(AuditEvent)
    if user_id is not None:
        q = q.filter((AuditEvent.target_user_id == user_id) | (AuditEvent.actor_user_id == user_id))
    if event_type:
        q = q.filter(AuditEvent.event_type == event_type)
    events = q.order_by(AuditEvent.id.desc()).limit(limit).all()
    return {"events": [
        {"id": e.id, "at": e.created_at.isoformat() + "Z", "type": e.event_type, "success": e.success,
         "actor_user_id": e.actor_user_id, "target_user_id": e.target_user_id, "ip": e.ip, "details": e.details}
        for e in events
    ]}
