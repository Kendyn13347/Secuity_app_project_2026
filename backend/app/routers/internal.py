"""Internal API for other verticals (server-to-server only, never the browser).

POST /api/internal/students/lookup
    Authorization: Bearer <service token>
    X-Correlation-ID: <optional, reused in our logs and responses>
    {"student_id": "STU-123456", "fields": ["eligible"]}     # fields optional

Returns only the fields the caller's vertical is allowed to see (rule 20).
Asking for a field outside that set is refused with 403. The student ID goes in
the JSON body, not the URL, so it never lands in access logs. Lookups are
rate-limited per vertical (rule 25).
"""
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..deps import client_ip, get_db
from ..errors import ApiError
from ..models import PaymentMethod, StudentLink
from ..security.service_auth import ALL_FIELDS, ServiceCaller, require_service_token
from ..services import audit
from .student_id import check_student_id_format

router = APIRouter(prefix="/internal", tags=["internal (service-to-service)"])


class LookupIn(BaseModel):
    student_id: str = Field(max_length=50)
    fields: list[str] | None = Field(default=None, max_length=20)


def _all_values(db: Session, link: StudentLink) -> dict:
    user = link.user
    active = not user.is_locked
    cards = db.query(PaymentMethod).filter(PaymentMethod.user_id == user.id,
                                           PaymentMethod.status == "active").all()
    default = next((c for c in cards if c.is_default), cards[0] if cards else None)
    return {
        "student_id": link.student_id,
        "eligible": link.status == "verified" and active,
        "account_active": active,
        "has_payment_method": bool(cards),
        "default_card_brand": default.brand if default else None,
        "default_card_last4": default.last4 if default else None,
    }


@router.post("/students/lookup")
def lookup_student(body: LookupIn, request: Request, caller: ServiceCaller = Depends(require_service_token),
                   db: Session = Depends(get_db)):
    settings = request.app.state.settings
    request.app.state.rate_limiter.hit(f"service-lookup:{caller.vertical}",
                                       settings.service_lookups_per_minute, 60)
    check_student_id_format(body.student_id)

    requested = set(body.fields) if body.fields else set(caller.allowed_fields)
    unknown = requested - ALL_FIELDS
    if unknown:
        raise ApiError(422, "unknown_field", f"Unknown fields: {', '.join(sorted(unknown))}.")
    forbidden = requested - caller.allowed_fields
    if forbidden:
        audit.record(db, "service.lookup.denied", success=False, ip=client_ip(request),
                     details={"vertical": caller.vertical, "fields": ",".join(sorted(forbidden))})
        db.commit()
        raise ApiError(403, "field_not_allowed",
                       f"The {caller.vertical} service token can't read: {', '.join(sorted(forbidden))}.")

    link = db.query(StudentLink).filter_by(student_id=body.student_id).one_or_none()
    audit.record(db, "service.lookup", success=link is not None, ip=client_ip(request),
                 target_user_id=link.user_id if link else None,
                 details={"vertical": caller.vertical, "fields": ",".join(sorted(requested))})
    db.commit()
    if link is None:
        raise ApiError(404, "not_found", "No account is linked to that student ID.")

    values = _all_values(db, link)
    return {"vertical": caller.vertical, "student": {f: values[f] for f in sorted(requested)}}
