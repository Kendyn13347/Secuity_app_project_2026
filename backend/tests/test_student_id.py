import pytest

from app.models import StudentLink
from tests.conftest import csrf, link_student, seed_registrar, signed_in, without_cid


def test_link_success(app, db):
    seed_registrar(db)
    c = signed_in(app)
    r = link_student(c)
    assert r.status_code == 201
    assert r.json()["linked"] is True
    assert r.json()["student_id"] == "STU-***001"  # masked in responses
    assert c.get("/api/auth/me").json()["user"]["student_id_verified"] is True


@pytest.mark.parametrize("bad_id", ["S1001", "STU-12345", "STU-1234567", "stu-100001", "STU100001",
                                    " STU-100001", "STU-10000A", "ABC-100001", "STU-100001\n", ""])
def test_student_id_must_match_stu_format(app, db, bad_id):
    seed_registrar(db)
    c = signed_in(app)
    r = link_student(c, student_id=bad_id)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "invalid_student_id_format"
    assert "STU-######" in r.json()["error"]["message"]


def test_invalid_id_rejected(app, db):
    seed_registrar(db)
    c = signed_in(app)
    r = link_student(c, student_id="STU-999999")
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "student_id_not_verified"


def test_wrong_dob_rejected_with_same_message(app, db):
    seed_registrar(db)
    c = signed_in(app)
    wrong_dob = link_student(c, dob="2001-01-01")
    unknown = link_student(c, student_id="STU-999999")
    assert wrong_dob.status_code == 422
    assert without_cid(wrong_dob) == without_cid(unknown)  # doesn't reveal which part was wrong


def test_inactive_registrar_record_rejected(app, db):
    seed_registrar(db, active=False)
    c = signed_in(app)
    assert link_student(c).status_code == 422


def test_malformed_id_is_422(app, db):
    c = signed_in(app)
    r = link_student(c, student_id="'; DROP TABLE users;--")
    assert r.status_code == 422


def test_lookups_rate_limited_per_ip_across_accounts(app, db, settings):
    # Making lots of accounts doesn't get around the limit (rule 25).
    seed_registrar(db)
    per_account = settings.student_link_max_attempts
    attempts = 0
    n = 0
    while attempts < settings.student_link_max_attempts_per_ip:
        c = signed_in(app, f"guesser{n}@school.edu")
        n += 1
        for _ in range(min(per_account, settings.student_link_max_attempts_per_ip - attempts)):
            assert link_student(c, dob="2000-01-01").status_code == 422
            attempts += 1
    fresh = signed_in(app, "fresh@school.edu")
    assert link_student(fresh).status_code == 429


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
    seed_registrar(db, "STU-100001")
    seed_registrar(db, "STU-100002")
    c = signed_in(app)
    assert link_student(c, "STU-100001").status_code == 201
    r = link_student(c, "STU-100002")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "already_linked"


def test_link_attempts_rate_limited(app, db, settings):
    seed_registrar(db)
    c = signed_in(app)
    for _ in range(settings.student_link_max_attempts):
        link_student(c, dob="2000-01-01")
    assert link_student(c).status_code == 429  # even the right DOB, once over the limit


def test_link_requires_login(client):
    r = client.post("/api/student-id/link", json={"student_id": "STU-100001", "date_of_birth": "2004-05-17"})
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
