"""Payment methods: add / list / update / remove (Story 4, criterion A).

Every query is filtered by the signed-in user's id, so a user can never see or
use someone else's card. A card that isn't yours returns 404 (not 403) so the
API doesn't even confirm that the id exists.
"""
from datetime import date

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..deps import client_ip, get_current_user, get_db
from ..errors import ApiError
from ..models import PaymentMethod, User
from ..services import audit
from ..services.stripe_gateway import PaymentError

router = APIRouter(prefix="/payment-methods", tags=["payment-methods"])


class AddCardIn(BaseModel):
    # The token Stripe.js gave the browser, e.g. "pm_1Nx...". Never a card number.
    payment_method_id: str = Field(pattern=r"^pm_[A-Za-z0-9_]{1,250}$")
    make_default: bool = False


class UpdateCardIn(BaseModel):
    exp_month: int | None = Field(default=None, ge=1, le=12)
    exp_year: int | None = Field(default=None, ge=2000, le=2100)
    is_default: bool | None = None


def card_out(pm: PaymentMethod) -> dict:
    return {"id": pm.id, "brand": pm.brand, "last4": pm.last4, "exp_month": pm.exp_month,
            "exp_year": pm.exp_year, "is_default": pm.is_default, "status": pm.status}


def is_expired(pm: PaymentMethod, today: date | None = None) -> bool:
    today = today or date.today()
    return (pm.exp_year, pm.exp_month) < (today.year, today.month)


def get_owned_card(db: Session, user: User, card_id: int) -> PaymentMethod:
    pm = db.query(PaymentMethod).filter(
        PaymentMethod.id == card_id, PaymentMethod.user_id == user.id, PaymentMethod.status != "removed"
    ).one_or_none()
    if pm is None:
        raise ApiError(404, "not_found", "Payment method not found.")
    return pm


def _set_default(db: Session, user: User, pm: PaymentMethod) -> None:
    db.query(PaymentMethod).filter(PaymentMethod.user_id == user.id).update({"is_default": False})
    pm.is_default = True


@router.get("")
def list_cards(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    cards = db.query(PaymentMethod).filter(
        PaymentMethod.user_id == user.id, PaymentMethod.status != "removed"
    ).order_by(PaymentMethod.id).all()
    return {"payment_methods": [card_out(c) for c in cards]}


@router.post("", status_code=201)
def add_card(body: AddCardIn, request: Request, user: User = Depends(get_current_user),
             db: Session = Depends(get_db)):
    gateway = request.app.state.gateway
    if user.stripe_customer_id is None:
        user.stripe_customer_id = gateway.create_customer(user.email, user.id)
        db.flush()
    try:
        info = gateway.attach_card(body.payment_method_id, user.stripe_customer_id)
    except PaymentError as e:
        audit.record(db, "payment_method.add.failure", success=False, actor_user_id=user.id,
                     target_user_id=user.id, ip=client_ip(request), details={"reason": e.code})
        db.commit()
        raise ApiError(422, e.code, e.message)

    pm = PaymentMethod(user_id=user.id, stripe_payment_method_id=body.payment_method_id,
                       brand=info.brand, last4=info.last4, exp_month=info.exp_month, exp_year=info.exp_year)
    db.add(pm)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ApiError(409, "already_added", "That payment method has already been added.")
    has_other = db.query(PaymentMethod).filter(
        PaymentMethod.user_id == user.id, PaymentMethod.status == "active", PaymentMethod.id != pm.id
    ).count()
    if body.make_default or not has_other:
        _set_default(db, user, pm)
    audit.record(db, "payment_method.added", actor_user_id=user.id, target_user_id=user.id,
                 ip=client_ip(request), details={"payment_method": pm.id, "brand": pm.brand, "last4": pm.last4})
    db.commit()
    return card_out(pm)


@router.put("/{card_id}")
def update_card(card_id: int, body: UpdateCardIn, request: Request,
                user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    pm = get_owned_card(db, user, card_id)
    if pm.status != "active":
        raise ApiError(409, "payment_method_disabled", "This payment method was disabled by support.")
    changed = []
    if body.exp_month is not None or body.exp_year is not None:
        month = body.exp_month or pm.exp_month
        year = body.exp_year or pm.exp_year
        try:
            request.app.state.gateway.update_card_expiry(pm.stripe_payment_method_id, month, year)
        except PaymentError as e:
            raise ApiError(422, e.code, e.message)
        pm.exp_month, pm.exp_year = month, year
        changed.append("expiry")
    if body.is_default:
        _set_default(db, user, pm)
        changed.append("default")
    audit.record(db, "payment_method.updated", actor_user_id=user.id, target_user_id=user.id,
                 ip=client_ip(request), details={"payment_method": pm.id, "changed": ",".join(changed)})
    db.commit()
    return card_out(pm)


def remove_card(db: Session, gateway, pm: PaymentMethod) -> None:
    """Detach from Stripe and soft-delete (keeps charge history intact)."""
    gateway.detach_card(pm.stripe_payment_method_id)
    pm.status = "removed"
    pm.is_default = False


@router.delete("/{card_id}")
def delete_card(card_id: int, request: Request, user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    pm = get_owned_card(db, user, card_id)
    remove_card(db, request.app.state.gateway, pm)
    audit.record(db, "payment_method.removed", actor_user_id=user.id, target_user_id=user.id,
                 ip=client_ip(request), details={"payment_method": pm.id})
    db.commit()
    return {"status": "removed"}
