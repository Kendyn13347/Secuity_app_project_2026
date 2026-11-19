from app.models import StudentLink
from tests.conftest import csrf, link_student, seed_registrar, signed_in


def test_link_success(app, db):
    seed_registrar(db)
    c = signed_in(app)
    r = link_student(c)
    assert r.status_code == 201
    assert r.json()["linked"] is True
    assert r.json()["student_id"] == "**001"  # masked in responses
    assert c.get("/api/auth/me").json()["user"]["student_id_verified"] is True


def test_link_normalises_case_and_whitespace(app, db):
    seed_registrar(db, student_id="AB-1234")
    c = signed_in(app)
    assert link_student(c, student_id="  ab-1234 ").status_code == 201


def test_invalid_id_rejected(app, db):
    seed_registrar(db)
    c = signed_in(app)
    r = link_student(c, student_id="S9999")
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "student_id_not_verified"


def test_wrong_dob_rejected_with_same_message(app, db):
    seed_registrar(db)
    c = signed_in(app)
    wrong_dob = link_student(c, dob="2001-01-01")
    unknown = link_student(c, student_id="S9999")
    assert wrong_dob.status_code == 422
    assert wrong_dob.json() == unknown.json()  # doesn't reveal which part was wrong


def test_inactive_registrar_record_rejected(app, db):
    seed_registrar(db, active=False)
    c = signed_in(app)
    assert link_student(c).status_code == 422


def test_malformed_id_is_422(app, db):
    c = signed_in(app)
    r = link_student(c, student_id="'; DROP TABLE users;--")
    assert r.status_code == 422


def test_duplicate_id_cannot_link_to_second_account(app, db):
    seed_registrar(db)
    alice = signed_in(app, "alice@school.edu")
    assert link_student(alice).status_code == 201
    bob = signed_in(app, "bob@school.edu")
    r = link_student(bob)
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "student_id_in_use"
    assert db.query(StudentLink).count() == 1


def test_account_can_only_link_one_id(app, db):
    seed_registrar(db, "S1001")
    seed_registrar(db, "S1002")
    c = signed_in(app)
    assert link_student(c, "S1001").status_code == 201
    r = link_student(c, "S1002")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_linked"


def test_link_attempts_rate_limited(app, db, settings):
    seed_registrar(db)
    c = signed_in(app)
    for _ in range(settings.student_link_max_attempts):
        link_student(c, dob="2000-01-01")
    assert link_student(c).status_code == 429  # even the right DOB, once over the limit


def test_link_requires_login(client):
    r = client.post("/api/student-id/link", json={"student_id": "S1001", "date_of_birth": "2004-05-17"})
    assert r.status_code == 401


def test_get_link_status(app, db):
    seed_registrar(db)
    c = signed_in(app)
    assert c.get("/api/student-id").json() == {"linked": False}
    link_student(c)
    assert c.get("/api/student-id").json()["linked"] is True


def test_dob_not_stored_on_link(app, db):
    seed_registrar(db)
    c = signed_in(app)
    link_student(c)
    assert not hasattr(StudentLink, "date_of_birth")
