"""Idempotent charging.

The client sends an Idempotency-Key header (a fresh random UUID per "Pay" click
session). We guarantee at most one real charge per (user, key):

1. A UNIQUE(user_id, idempotency_key) row is inserted *before* calling Stripe.
   A double-click's second request hits the constraint and is answered from the
   stored result (or told "in progress") instead of charging again.
2. The same key is passed to Stripe as its idempotency key, so even a network
   retry between us and Stripe can't create a second PaymentIntent.
3. Reusing a key with different details (another ride/card/amount) is rejected.
"""
import hashlib
import re

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..errors import ApiError
from ..models import Charge, PaymentMethod, User
from ..routers.payments import get_owned_card, is_expired
from . import audit
from .stripe_gateway import PaymentError, PaymentGateway

_KEY_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,100}$")


def validate_idempotency_key(key: str | None) -> str:
    if not key or not _KEY_PATTERN.match(key):
        raise ApiError(422, "idempotency_key_required",
                       "Send an Idempotency-Key header (8-100 letters, digits, '-' or '_').")
    return key


def _fingerprint(ride_reference: str, card_id: int, amount_cents: int, currency: str) -> str:
    return hashlib.sha256(f"{ride_reference}|{card_id}|{amount_cents}|{currency}".encode()).hexdigest()


def _result(charge: Charge, pm: PaymentMethod, replayed: bool) -> dict:
    if charge.status == "failed":
        raise ApiError(402, charge.failure_code or "payment_failed",
                       "The payment was declined. Try another card." if not replayed
                       else "This payment attempt already failed. Start a new payment.")
    if charge.status == "processing":
        raise ApiError(409, "payment_in_progress", "This payment is already being processed.")
    return {
        "charge": {"id": charge.id, "status": charge.status, "amount_cents": charge.amount_cents,
                   "currency": charge.currency, "ride_reference": charge.ride_reference,
                   "card": {"brand": pm.brand, "last4": pm.last4}},
        "replayed": replayed,
    }


def charge_for_ride(db: Session, gateway: PaymentGateway, user: User, *, card_id: int, amount_cents: int,
                    ride_reference: str, idempotency_key: str, ip: str | None, currency: str = "usd") -> dict:
    """Charge the user's own card for a ride. `amount_cents` must come from the
    server (ride pricing), never from the client."""
    pm = get_owned_card(db, user, card_id)  # ownership check -> 404 if not theirs
    fp = _fingerprint(ride_reference, pm.id, amount_cents, currency)

    existing = db.query(Charge).filter_by(user_id=user.id, idempotency_key=idempotency_key).one_or_none()
    if existing is not None:
        return _replay(existing, fp, pm)

    if pm.status != "active":
        raise ApiError(422, "payment_method_disabled", "This payment method can't be used. Add another card.")
    if is_expired(pm):
        raise ApiError(422, "card_expired", "This card has expired. Update it or add another card.")

    charge = Charge(user_id=user.id, payment_method_id=pm.id, idempotency_key=idempotency_key,
                    request_fingerprint=fp, ride_reference=ride_reference, amount_cents=amount_cents,
                    currency=currency, status="processing")
    db.add(charge)
    try:
        db.commit()  # claim the key before talking to Stripe
    except IntegrityError:  # a concurrent request with the same key won the race
        db.rollback()
        existing = db.query(Charge).filter_by(user_id=user.id, idempotency_key=idempotency_key).one()
        return _replay(existing, fp, pm)

    try:
        result = gateway.charge(
            amount_cents=amount_cents, currency=currency, customer_id=user.stripe_customer_id,
            payment_method_id=pm.stripe_payment_method_id,
            idempotency_key=f"charge-u{user.id}-{idempotency_key}",
            description=f"Ride {ride_reference}",
        )
    except PaymentError as e:
        charge.status, charge.failure_code = "failed", e.code
        audit.record(db, "payment.charge.failure", success=False, actor_user_id=user.id,
                     target_user_id=user.id, ip=ip, details={"charge": charge.id, "reason": e.code})
        db.commit()
        raise ApiError(402, e.code, e.message)

    charge.stripe_payment_intent_id = result.payment_intent_id
    if result.status != "succeeded":
        # e.g. requires_action (3-D Secure). Out of scope for the MVP: treat as failed.
        charge.status, charge.failure_code = "failed", result.status
        audit.record(db, "payment.charge.failure", success=False, actor_user_id=user.id,
                     target_user_id=user.id, ip=ip, details={"charge": charge.id, "reason": result.status})
        db.commit()
        raise ApiError(402, "payment_not_completed", "The payment needs extra verification and was not completed.")

    charge.status = "succeeded"
    audit.record(db, "payment.charge.success", actor_user_id=user.id, target_user_id=user.id, ip=ip,
                 details={"charge": charge.id, "amount_cents": amount_cents, "ride": ride_reference})
    db.commit()
    return _result(charge, pm, replayed=False)


def _replay(existing: Charge, fp: str, pm: PaymentMethod) -> dict:
    if existing.request_fingerprint != fp:
        raise ApiError(422, "idempotency_key_reused",
                       "This Idempotency-Key was already used for a different payment.")
    return _result(existing, pm, replayed=True)
