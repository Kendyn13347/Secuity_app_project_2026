"""Student ID linking.

MVP verification method: the student enters their student ID and date of
birth; both must match a record in the (mock) registrar table. Checking the DOB
stops someone from claiming another student's ID just by knowing the number.

We store only: user <-> student ID, status and verification time.
The DOB is used for the check and then discarded. No ID photos.
"""
import re
from datetime import date

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config import Settings
from ..deps import client_ip, get_current_user, get_db, get_settings
from ..errors import ApiError
from ..models import RegistrarRecord, StudentLink, User
from ..services import audit

router = APIRouter(prefix="/student-id", tags=["student-id"])

# Rule 22: exactly "STU-" followed by six digits. Anything else is rejected.
STUDENT_ID_PATTERN = re.compile(r"^STU-\d{6}$")
STUDENT_ID_FORMAT_ERROR = "Student ID must be in the format STU-###### (STU- followed by 6 digits)."
NOT_VERIFIED_MSG = "We couldn't verify that student ID. Check the ID and date of birth."


class LinkIn(BaseModel):
    student_id: str = Field(max_length=50)
    date_of_birth: date


def check_student_id_format(student_id: str) -> None:
    if not STUDENT_ID_PATTERN.fullmatch(student_id):
        raise ApiError(422, "invalid_student_id_format", STUDENT_ID_FORMAT_ERROR)


def mask(student_id: str) -> str:
    return "STU-***" + student_id[-3:]


def link_out(link: StudentLink | None) -> dict:
    if link is None:
        return {"linked": False}
    return {"linked": True, "student_id": mask(link.student_id), "status": link.status,
            "verified_at": link.verified_at.isoformat() + "Z"}


@router.get("")
def get_link(user: User = Depends(get_current_user)):
    return link_out(user.student_link)


@router.post("/link", status_code=201)
def link_student_id(body: LinkIn, request: Request, user: User = Depends(get_current_user),
                    db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    check_student_id_format(body.student_id)
    ip = client_ip(request)
    # Rule 25: limit ID lookups per account AND per IP, so making many accounts doesn't help a guesser.
    limiter = request.app.state.rate_limiter
    try:
        limiter.hit(f"student-link-ip:{ip}", settings.student_link_max_attempts_per_ip,
                    settings.student_link_window_seconds)
        limiter.hit(f"student-link:{user.id}", settings.student_link_max_attempts,
                    settings.student_link_window_seconds)
    except ApiError:
        audit.record(db, "student_id.lookup.rate_limited", success=False, actor_user_id=user.id,
                     target_user_id=user.id, ip=ip)
        db.commit()
        raise
    if user.student_link is not None:
        raise ApiError(409, "already_linked", "Your account already has a linked student ID.")

    record = db.get(RegistrarRecord, body.student_id)
    if record is None or not record.is_active or record.date_of_birth != body.date_of_birth:
        audit.record(db, "student_id.link.failure", success=False, actor_user_id=user.id,
                     target_user_id=user.id, ip=ip, details={"reason": "not_verified"})
        db.commit()
        raise ApiError(422, "student_id_not_verified", NOT_VERIFIED_MSG)

    link = StudentLink(user_id=user.id, student_id=record.student_id, status="verified")
    db.add(link)
    try:
        db.flush()
    except IntegrityError:  # unique(student_id): already linked to another account
        db.rollback()
        audit.record(db, "student_id.link.failure", success=False, actor_user_id=user.id,
                     target_user_id=user.id, ip=ip, details={"reason": "id_already_linked"})
        db.commit()
        raise ApiError(409, "student_id_in_use",
                       "This student ID is already linked to another account. Contact support if this is wrong.")
    audit.record(db, "student_id.link.success", actor_user_id=user.id, target_user_id=user.id, ip=ip,
                 details={"school": record.school})
    db.commit()
    db.refresh(user)
    return link_out(link)
