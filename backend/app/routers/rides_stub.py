"""STUB ride booking, owned by the ride-selection team.

This exists only so Team 2 can demonstrate and test the security rules:
  * booking requires a verified student ID  (Depends(require_verified_student))
  * the price comes from the server, never from the client
  * payment is verified (charged, idempotently) before the ride is confirmed

The ride team should replace STUB_RIDES / this endpoint with their real
ride lookup, keeping the guard and the charge_for_ride() call.
"""
from fastapi import APIRouter, Depends, Header, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..deps import client_ip, get_db, require_verified_student
from ..errors import ApiError
from ..models import User
from ..services.charges import charge_for_ride, validate_idempotency_key

router = APIRouter(prefix="/rides", tags=["rides (stub)"])

STUB_RIDES = {
    "campus-shuttle": {"name": "Campus shuttle (one way)", "price_cents": 250},
    "downtown": {"name": "Campus to downtown", "price_cents": 600},
    "airport": {"name": "Campus to airport", "price_cents": 1800},
}


class BookIn(BaseModel):
    ride_id: str = Field(max_length=50)
    payment_method_id: int


@router.get("/options")
def ride_options():
    return {"rides": [{"id": k, **v} for k, v in STUB_RIDES.items()]}


@router.post("/book", status_code=201)
def book_ride(body: BookIn, request: Request,
              idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
              user: User = Depends(require_verified_student), db: Session = Depends(get_db)):
    key = validate_idempotency_key(idempotency_key)
    ride = STUB_RIDES.get(body.ride_id)
    if ride is None:
        raise ApiError(404, "ride_not_found", "That ride doesn't exist.")
    result = charge_for_ride(db, request.app.state.gateway, user, card_id=body.payment_method_id,
                             amount_cents=ride["price_cents"], ride_reference=body.ride_id,
                             idempotency_key=key, ip=client_ip(request))
    # Payment verified -> ride confirmed.
    result["booking"] = {"id": f"BK-{result['charge']['id']}", "ride_id": body.ride_id,
                         "ride_name": ride["name"], "status": "confirmed"}
    return result
