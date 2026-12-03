"""Admin command line (run from backend/):

    python -m app.cli seed-registrar          # load demo student IDs into the mock registrar
    python -m app.cli create-admin EMAIL      # create (or promote) a support/admin account
    python -m app.cli new-service-token       # print a random token for SERVICE_TOKENS
    python -m app.cli import-students [FILE]  # create accounts from seed/students_seed.csv

There is deliberately no HTTP endpoint for creating admins.
"""
import argparse
import datetime as dt
import getpass
import sys
from pathlib import Path

from .config import get_settings
from .db import Base, make_engine, make_sessionmaker
from .models import RegistrarRecord, User
from .security.passwords import hash_password, password_problems

# Extra made-up IDs for practising the self-service "link my student ID" flow.
# (STU-1000xx IDs come from the class seed file instead; see import-students.)
DEMO_REGISTRAR = [
    ("STU-900001", dt.date(2004, 5, 17), "Demo University"),
    ("STU-900002", dt.date(2003, 11, 2), "Demo University"),
    ("STU-900003", dt.date(2005, 1, 30), "Demo University"),
]
DEFAULT_SEED_FILE = Path(__file__).resolve().parents[1] / "seed" / "students_seed.csv"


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


def import_students_cmd(path: Path) -> None:
    from .services.student_import import import_students, read_rows
    if get_settings().app_env == "prod":
        sys.exit("Refusing to import seed accounts with a shared password in prod.")
    rows = read_rows(path)
    print(f"Importing {len(rows)} students from {path.name}.")
    print("All NEW accounts get the same demo password (dev/testing only).")
    password = getpass.getpass("Demo password for imported students: ")
    problems = password_problems(password)
    if problems:
        sys.exit(" ".join(problems))
    if password != getpass.getpass("Repeat password: "):
        sys.exit("Passwords did not match.")
    result = import_students(_db(), rows, password)
    print(f"Created {len(result.created)} accounts, {len(result.existing)} already existed.")
    print(f"Eligible for rides: {len(result.eligible)}. Not eligible (booking blocked): {len(result.ineligible)}.")
    for ref, reason in result.skipped:
        print(f"  skipped {ref}: {reason}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed-registrar")
    p = sub.add_parser("create-admin")
    p.add_argument("email")
    sub.add_parser("new-service-token")
    p_imp = sub.add_parser("import-students")
    p_imp.add_argument("file", nargs="?", type=Path, default=DEFAULT_SEED_FILE)
    args = parser.parse_args()
    if args.cmd == "seed-registrar":
        seed_registrar()
    elif args.cmd == "import-students":
        import_students_cmd(args.file)
    elif args.cmd == "new-service-token":
        import secrets
        print(secrets.token_urlsafe(48))
    else:
        create_admin(args.email)


if __name__ == "__main__":
    main()
