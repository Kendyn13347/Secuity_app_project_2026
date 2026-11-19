import pytest

from app.models import AuditEvent, PaymentMethod, User
from tests.conftest import STRONG_PW, csrf, login, make_admin, make_client, signed_in
from tests.test_payments import add_card, book, verified_student


@pytest.fixture
def admin(app, db):
    c = signed_in(app, "support@school.edu")
    make_admin(db, "support@school.edu")
    return c


def uid(db, email="alice@school.edu"):
    return db.query(User).filter_by(email=email).one().id


ADMIN_ACTIONS = [
    ("post", "/api/admin/users/{id}/lock"),
    ("post", "/api/admin/users/{id}/unlock"),
    ("post", "/api/admin/users/{id}/force-password-reset"),
    ("post", "/api/admin/users/{id}/revoke-sessions"),
    ("post", "/api/admin/users/{id}/payment-methods/disable"),
    ("delete", "/api/admin/users/{id}/payment-methods/1"),
    ("get", "/api/admin/audit"),
    ("post", "/api/admin/users/search"),
]


@pytest.mark.parametrize("method,path", ADMIN_ACTIONS)
def test_student_cannot_use_admin_endpoints(app, db, method, path):
    student = signed_in(app)
    kwargs = {"headers": csrf(student)}
    if method == "post":
        kwargs["json"] = {"email": "alice@school.edu"}
    r = getattr(student, method)(path.format(id=uid(db)), **kwargs)
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "forbidden"


@pytest.mark.parametrize("method,path", ADMIN_ACTIONS)
def test_admin_endpoints_require_login(client, method, path):
    kwargs = {"json": {}} if method == "post" else {}
    assert getattr(client, method)(path.format(id=1), **kwargs).status_code == 401


def test_denied_admin_attempt_is_audited(app, db):
    student = signed_in(app)
    student.get("/api/admin/audit")
    assert db.query(AuditEvent).filter_by(event_type="authz.denied").count() == 1


def test_lock_kicks_user_out_and_blocks_login_until_unlock(app, db, admin):
    victim = signed_in(app)
    r = admin.post(f"/api/admin/users/{uid(db)}/lock", json={"reason": "reported breach"}, headers=csrf(admin))
    assert r.status_code == 200 and r.json()["is_locked"] is True
    assert victim.get("/api/auth/me").status_code == 401
    assert login(make_client(app)).status_code == 401

    admin.post(f"/api/admin/users/{uid(db)}/unlock", json={}, headers=csrf(admin))
    assert login(make_client(app)).status_code == 200


def test_admin_cannot_lock_self(admin, db):
    r = admin.post(f"/api/admin/users/{uid(db, 'support@school.edu')}/lock", json={}, headers=csrf(admin))
    assert r.status_code == 409


def test_force_password_reset(app, db, admin, mailer):
    victim = signed_in(app)
    r = admin.post(f"/api/admin/users/{uid(db)}/force-password-reset", json={}, headers=csrf(admin))
    assert r.status_code == 200
    assert victim.get("/api/auth/me").status_code == 401
    r = login(make_client(app))
    assert r.status_code == 403 and r.json()["error"]["code"] == "password_reset_required"
    assert mailer.sent[-1]["to"] == "alice@school.edu"


def test_revoke_sessions(app, db, admin):
    victim = signed_in(app)
    assert admin.post(f"/api/admin/users/{uid(db)}/revoke-sessions", json={}, headers=csrf(admin)).status_code == 200
    assert victim.get("/api/auth/me").status_code == 401
    assert login(make_client(app)).status_code == 200  # account still usable


def test_disable_payment_methods_blocks_charges(app, db, admin, gateway):
    student = verified_student(app, db)
    card = add_card(student).json()
    r = admin.post(f"/api/admin/users/{uid(db)}/payment-methods/disable", json={}, headers=csrf(admin))
    assert r.json()["disabled"] == 1
    assert book(student, card["id"]).status_code == 422
    assert gateway.charges == []


def test_admin_remove_payment_method(app, db, admin, gateway):
    student = signed_in(app)
    card = add_card(student).json()
    r = admin.delete(f"/api/admin/users/{uid(db)}/payment-methods/{card['id']}", headers=csrf(admin))
    assert r.status_code == 200
    assert db.get(PaymentMethod, card["id"]).status == "removed"
    assert student.get("/api/payment-methods").json()["payment_methods"] == []


def test_admin_actions_and_security_events_are_audited(app, db, admin):
    student = verified_student(app, db)
    add_card(student)
    login(make_client(app), password="wrong password guess")
    admin.post(f"/api/admin/users/{uid(db)}/lock", json={"reason": "test"}, headers=csrf(admin))

    events = admin.get(f"/api/admin/audit?user_id={uid(db)}").json()["events"]
    types = {e["type"] for e in events}
    for expected in ("auth.register", "auth.login.success", "auth.login.failure",
                     "student_id.link.success", "payment_method.added", "admin.lock_account"):
        assert expected in types
    lock = next(e for e in events if e["type"] == "admin.lock_account")
    assert lock["actor_user_id"] == uid(db, "support@school.edu")


def test_audit_details_scrub_sensitive_keys(db):
    from app.services import audit
    audit.record(db, "test.event", details={"password": "x", "reset_token": "y", "card_number": "4242",
                                            "cvc": "123", "brand": "visa"})
    db.commit()
    assert db.query(AuditEvent).filter_by(event_type="test.event").one().details == {"brand": "visa"}


def test_admin_find_user(app, db, admin):
    signed_in(app)
    r = admin.post("/api/admin/users/search", json={"email": "ALICE@school.edu"}, headers=csrf(admin))
    assert r.status_code == 200 and r.json()["email"] == "alice@school.edu"
    r = admin.post("/api/admin/users/search", json={"email": "ghost@school.edu"}, headers=csrf(admin))
    assert r.status_code == 404
