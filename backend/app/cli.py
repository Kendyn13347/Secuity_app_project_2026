"""Admin command line (run from backend/):

    python -m app.cli seed-registrar          # load demo student IDs into the mock registrar
    python -m app.cli create-admin EMAIL      # create (or promote) a support/admin account

There is deliberately no HTTP endpoint for creating admins.
"""
import argparse
import datetime as dt
import getpass
import sys

from .config import get_settings
from .db import Base, make_engine, make_sessionmaker
from .models import RegistrarRecord, User
from .security.passwords import hash_password, password_problems

DEMO_REGISTRAR = [
    ("S1001", dt.date(2004, 5, 17), "State University"),
    ("S1002", dt.date(2003, 11, 2), "State University"),
    ("S1003", dt.date(2005, 1, 30), "State University"),
    ("CC-2001", dt.date(2002, 8, 9), "Community College"),
    ("CC-2002", dt.date(2006, 3, 14), "Community College"),
]


def _db():
    engine = make_engine(get_settings().database_url)
    Base.metadata.create_all(engine)
    return make_sessionmaker(engine)()


def seed_registrar() -> None:
    db = _db()
    added = 0
    for sid, dob, school in DEMO_REGISTRAR:
        if db.get(RegistrarRecord, sid) is None:
            db.add(RegistrarRecord(student_id=sid, date_of_birth=dob, school=school))
            added += 1
    db.commit()
    print(f"Registrar seeded ({added} new records).")


def create_admin(email: str) -> None:
    db = _db()
    email = email.strip().lower()
    user = db.query(User).filter_by(email=email).one_or_none()
    if user is None:
        password = getpass.getpass("New admin password: ")
        problems = password_problems(password, email)
        if problems:
            sys.exit(" ".join(problems))
        if password != getpass.getpass("Repeat password: "):
            sys.exit("Passwords did not match.")
        user = User(email=email, password_hash=hash_password(password))
        db.add(user)
    user.role = "admin"
    db.commit()
    print(f"{email} is now an admin.")


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed-registrar")
    p = sub.add_parser("create-admin")
    p.add_argument("email")
    args = parser.parse_args()
    if args.cmd == "seed-registrar":
        seed_registrar()
    else:
        create_admin(args.email)


if __name__ == "__main__":
    main()
