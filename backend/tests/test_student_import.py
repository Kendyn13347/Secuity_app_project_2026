from pathlib import Path

from app.cli import DEFAULT_SEED_FILE
from app.models import RegistrarRecord, StudentLink, User
from app.services.student_import import import_students, read_rows
from tests.conftest import STRONG_PW, csrf, login, make_client, register, seed_registrar
from tests.test_payments import add_card, book

PW = "seed demo passphrase 2026"


def test_seed_file_imports_all_30_students(app, db):
    result = import_students(db, read_rows(DEFAULT_SEED_FILE), PW)
    assert len(result.created) == 30 and not result.skipped
    assert len(result.eligible) == 18 and len(result.ineligible) == 12
    assert db.query(User).count() == 30
    assert db.query(StudentLink).filter_by(status="verified").count() == 18
    jordan = db.query(User).filter_by(email="jordan.pierce0@morehouse.edu").one()
    assert jordan.student_link.student_id == "STU-100001"
    assert jordan.password_hash.startswith("$argon2id$")


def test_only_minimum_columns_stored():
    # Names and other teams' fields never enter our database.
    columns = set(User.__table__.columns.keys()) | set(StudentLink.__table__.columns.keys())
    assert not columns & {"first_name", "last_name", "billing_account_ref", "accessibility_needs",
                          "location_sharing_consent", "emergency_contact_on_file"}


def test_imported_eligible_student_can_sign_in_and_book(app, db):
    import_students(db, read_rows(DEFAULT_SEED_FILE), PW)
    c = make_client(app)
    assert login(c, "jordan.pierce0@morehouse.edu", PW).status_code == 200
    card = add_card(c).json()
    assert book(c, card["id"]).status_code == 201


def test_imported_ineligible_student_cannot_book(app, db):
    import_students(db, read_rows(DEFAULT_SEED_FILE), PW)
    c = make_client(app)  # STU-100005 Tariq: ON_LEAVE, not eligible
    assert login(c, "tariq.johnson4@morehouse.edu", PW).status_code == 200
    card = add_card(c).json()
    r = book(c, card["id"])
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "not_transport_eligible"


def test_import_is_safe_to_rerun(app, db):
    rows = read_rows(DEFAULT_SEED_FILE)
    import_students(db, rows, PW)
    again = import_students(db, rows, "a different passphrase entirely")
    assert len(again.created) == 0 and len(again.existing) == 30
    c = make_client(app)  # original password still works
    assert login(c, "jordan.pierce0@morehouse.edu", PW).status_code == 200


def test_import_does_not_steal_an_already_linked_id(app, db):
    seed_registrar(db, "STU-100001")
    c = make_client(app)
    register(c, "someone.else@school.edu")
    login(c, "someone.else@school.edu")
    c.post("/api/student-id/link", json={"student_id": "STU-100001", "date_of_birth": "2004-05-17"},
           headers=csrf(c))
    result = import_students(db, read_rows(DEFAULT_SEED_FILE), PW)
    assert ("STU-100001", "student ID already linked to a different account") in result.skipped
    assert db.query(StudentLink).filter_by(student_id="STU-100001").one().user.email == "someone.else@school.edu"


def test_import_removes_stale_demo_registrar_rows(app, db):
    seed_registrar(db, "STU-100002")
    import_students(db, read_rows(DEFAULT_SEED_FILE), PW)
    assert db.get(RegistrarRecord, "STU-100002") is None


def test_bad_rows_are_skipped(db, tmp_path):
    f = tmp_path / "bad.csv"
    f.write_text("student_id,email,transport_eligible\n"
                 "S1001,a@x.edu,TRUE\n"
                 "STU-123456,a@gmail.com,TRUE\n"
                 "STU-123457,b@x.edu,MAYBE\n"
                 "STU-123458,c@x.edu,TRUE\n")
    result = import_students(db, read_rows(f), PW)
    assert result.created == ["STU-123458"]
    assert len(result.skipped) == 3


def test_missing_columns_rejected(tmp_path):
    import pytest
    f = tmp_path / "bad.csv"
    f.write_text("student_id,first_name\nSTU-100001,Jordan\n")
    with pytest.raises(ValueError):
        read_rows(f)
