"""Import student accounts from the class seed file (backend/seed/students_seed.csv).

The seed file is treated as the school registrar's record, so each account is
created already linked to its student ID:
  * transport_eligible TRUE  -> link status "verified"   (can book rides)
  * transport_eligible FALSE -> link status "ineligible" (on leave, graduated,
    suspended, withdrawn: account works, booking is blocked)

Data minimisation: only student_id, email and eligibility are used. Names and
other teams' columns are never read or stored.

Safe to re-run: existing accounts are left alone (password untouched), and
eligibility is refreshed from the file.
"""
import csv
import re
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.orm import Session

from ..models import RegistrarRecord, StudentLink, User
from ..security.passwords import hash_password
from . import audit

STUDENT_ID = re.compile(r"^STU-\d{6}$")
REQUIRED_COLUMNS = {"student_id", "email", "transport_eligible"}


@dataclass
class ImportResult:
    created: list = field(default_factory=list)
    existing: list = field(default_factory=list)
    eligible: list = field(default_factory=list)
    ineligible: list = field(default_factory=list)
    skipped: list = field(default_factory=list)  # (student_id or row number, reason)


def read_rows(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"Seed file is missing columns: {', '.join(sorted(missing))}")
        return list(reader)


def import_students(db: Session, rows: list[dict], password: str) -> ImportResult:
    result = ImportResult()
    password_hash = hash_password(password)  # one hash, reused (argon2 is slow on purpose)

    for n, row in enumerate(rows, start=2):  # row 1 is the header
        sid = (row.get("student_id") or "").strip()
        email = (row.get("email") or "").strip().lower()
        eligible_raw = (row.get("transport_eligible") or "").strip().upper()

        if not STUDENT_ID.fullmatch(sid):
            result.skipped.append((f"row {n}", "student_id is not STU-######"))
            continue
        if not email.endswith(".edu") or "@" not in email:
            result.skipped.append((sid, "email is not a school (.edu) address"))
            continue
        if eligible_raw not in ("TRUE", "FALSE"):
            result.skipped.append((sid, "transport_eligible must be TRUE or FALSE"))
            continue
        status = "verified" if eligible_raw == "TRUE" else "ineligible"

        existing_link = db.query(StudentLink).filter_by(student_id=sid).one_or_none()
        user = db.query(User).filter_by(email=email).one_or_none()

        if existing_link and (user is None or existing_link.user_id != user.id):
            result.skipped.append((sid, "student ID already linked to a different account"))
            continue
        if user and user.student_link and user.student_link.student_id != sid:
            result.skipped.append((sid, "this email's account is linked to a different student ID"))
            continue

        if user is None:
            user = User(email=email, password_hash=password_hash, role="student")
            db.add(user)
            db.flush()
            audit.record(db, "account.imported", target_user_id=user.id, details={"source": "seed"})
            result.created.append(sid)
        else:
            result.existing.append(sid)

        if existing_link is None:
            db.add(StudentLink(user_id=user.id, student_id=sid, status=status))
        elif existing_link.status != status:
            existing_link.status = status
        audit.record(db, "student_id.link.imported", target_user_id=user.id, details={"status": status})

        # Old made-up demo registrar rows with these IDs are no longer meaningful.
        demo = db.get(RegistrarRecord, sid)
        if demo is not None:
            db.delete(demo)

        (result.eligible if status == "verified" else result.ineligible).append(sid)

    db.commit()
    return result
