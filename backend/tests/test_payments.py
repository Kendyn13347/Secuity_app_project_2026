import uuid

from app.models import Charge, PaymentMethod
from tests.conftest import csrf, link_student, seed_registrar, signed_in


def add_card(c, pm="pm_card_visa", **extra):
    return c.post("/api/payment-methods", json={"payment_method_id": pm, **extra}, headers=csrf(c))


def book(c, card_id, key=None, ride="campus-shuttle"):
    headers = {**csrf(c), "Idempotency-Key": key or str(uuid.uuid4())}
    return c.post("/api/rides/book", json={"ride_id": ride, "payment_method_id": card_id}, headers=headers)


def verified_student(app, db, email="alice@school.edu", sid="STU-100001"):
    seed_registrar(db, sid)
    c = signed_in(app, email)
    assert link_student(c, sid).status_code == 201
    return c


# ---------- add / list / update / remove ----------

def test_add_card_with_test_token_stores_only_safe_fields(app, db, gateway):
    c = signed_in(app)
    r = add_card(c)
    assert r.status_code == 201
    body = r.json()
    assert body["brand"] == "visa" and body["last4"] == "4242" and body["is_default"] is True
    row = db.query(PaymentMethod).one()
    columns = set(PaymentMethod.__table__.columns.keys())
    assert not columns & {"number", "card_number", "cvc", "cvv"}
    assert row.stripe_payment_method_id == "pm_card_visa"
    assert gateway.attached["pm_card_visa"].startswith("cus_")


def test_raw_card_number_rejected(app):
    c = signed_in(app)
    r = c.post("/api/payment-methods", json={"payment_method_id": "4242424242424242"}, headers=csrf(c))
    assert r.status_code == 422


def test_invalid_token_rejected(app):
    c = signed_in(app)
    r = add_card(c, pm="pm_not_a_real_card")
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "invalid_payment_method"


def test_list_update_and_remove_card(app, gateway):
    c = signed_in(app)
    first = add_card(c).json()
    second = add_card(c, pm="pm_card_mastercard").json()
    assert second["is_default"] is False

    r = c.put(f"/api/payment-methods/{second['id']}", json={"is_default": True, "exp_year": 2035}, headers=csrf(c))
    assert r.status_code == 200 and r.json()["is_default"] is True and r.json()["exp_year"] == 2035
    cards = {x["id"]: x for x in c.get("/api/payment-methods").json()["payment_methods"]}
    assert cards[first["id"]]["is_default"] is False

    assert c.delete(f"/api/payment-methods/{first['id']}", headers=csrf(c)).status_code == 200
    remaining = c.get("/api/payment-methods").json()["payment_methods"]
    assert [x["id"] for x in remaining] == [second["id"]]
    assert "pm_card_visa" not in gateway.attached  # detached at Stripe too


def test_update_rejects_bad_month(app):
    c = signed_in(app)
    card = add_card(c).json()
    r = c.put(f"/api/payment-methods/{card['id']}", json={"exp_month": 13}, headers=csrf(c))
    assert r.status_code == 422


def test_payment_methods_require_login(client):
    assert client.get("/api/payment-methods").status_code == 401


# ---------- ownership ----------

def test_user_cannot_see_or_touch_another_users_cards(app, db):
    alice = signed_in(app, "alice@school.edu")
    alice_card = add_card(alice).json()
    bob = signed_in(app, "bob@school.edu")

    assert bob.get("/api/payment-methods").json()["payment_methods"] == []
    assert bob.put(f"/api/payment-methods/{alice_card['id']}", json={"is_default": True},
                   headers=csrf(bob)).status_code == 404
    assert bob.delete(f"/api/payment-methods/{alice_card['id']}", headers=csrf(bob)).status_code == 404
    assert db.get(PaymentMethod, alice_card["id"]).status == "active"


def test_user_cannot_pay_with_another_users_card(app, db, gateway):
    alice = signed_in(app, "alice@school.edu")
    alice_card = add_card(alice).json()
    bob = verified_student(app, db, "bob@school.edu", "STU-200002")
    r = book(bob, alice_card["id"])
    assert r.status_code == 404
    assert gateway.charges == []


def test_cannot_attach_a_card_token_already_owned_by_someone_else(app):
    alice = signed_in(app, "alice@school.edu")
    add_card(alice, pm="pm_card_visa_shared")
    bob = signed_in(app, "bob@school.edu")
    assert add_card(bob, pm="pm_card_visa_shared").status_code == 422


# ---------- booking + charge ----------

def test_booking_blocked_without_verified_student_id(app, gateway):
    c = signed_in(app)
    card = add_card(c).json()
    r = book(c, card["id"])
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "student_id_not_verified"
    assert gateway.charges == []


def test_booking_charges_then_confirms(app, db, gateway):
    c = verified_student(app, db)
    card = add_card(c).json()
    r = book(c, card["id"], ride="airport")
    assert r.status_code == 201
    body = r.json()
    assert body["booking"]["status"] == "confirmed"
    assert body["charge"]["amount_cents"] == 1800  # server-side price
    assert len(gateway.charges) == 1


def test_charge_is_idempotent_on_double_click(app, db, gateway):
    c = verified_student(app, db)
    card = add_card(c).json()
    key = str(uuid.uuid4())
    first = book(c, card["id"], key=key)
    second = book(c, card["id"], key=key)
    assert first.status_code == second.status_code == 201
    assert second.json()["replayed"] is True
    assert first.json()["charge"]["id"] == second.json()["charge"]["id"]
    assert len(gateway.charges) == 1
    assert db.query(Charge).count() == 1


def test_idempotency_key_reuse_with_different_ride_rejected(app, db, gateway):
    c = verified_student(app, db)
    card = add_card(c).json()
    key = str(uuid.uuid4())
    book(c, card["id"], key=key, ride="campus-shuttle")
    r = book(c, card["id"], key=key, ride="airport")
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "idempotency_key_reused"
    assert len(gateway.charges) == 1


def test_different_keys_are_separate_charges(app, db, gateway):
    c = verified_student(app, db)
    card = add_card(c).json()
    book(c, card["id"])
    book(c, card["id"])
    assert len(gateway.charges) == 2


def test_missing_idempotency_key_rejected(app, db):
    c = verified_student(app, db)
    card = add_card(c).json()
    r = c.post("/api/rides/book", json={"ride_id": "airport", "payment_method_id": card["id"]}, headers=csrf(c))
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "idempotency_key_required"


def test_declined_card_does_not_confirm_ride(app, db, gateway):
    c = verified_student(app, db)
    card = add_card(c, pm="pm_card_chargeDeclined").json()
    r = book(c, card["id"])
    assert r.status_code == 402
    assert "booking" not in r.json()
    assert db.query(Charge).one().status == "failed"


def test_expired_card_rejected(app, db):
    c = verified_student(app, db)
    card = add_card(c).json()
    pm = db.get(PaymentMethod, card["id"])
    pm.exp_year = 2020
    db.commit()
    r = book(c, card["id"])
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "card_expired"


def test_unknown_ride_404(app, db):
    c = verified_student(app, db)
    card = add_card(c).json()
    assert book(c, card["id"], ride="moon").status_code == 404
