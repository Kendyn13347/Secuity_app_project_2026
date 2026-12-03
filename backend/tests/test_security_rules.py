"""Tests for security rules 20-25 (service tokens, correlation IDs, log redaction)."""
import logging

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.models import AuditEvent
from app.observability import redact
from app.services.mailer import MemoryMailer
from app.services.stripe_gateway import FakeStripeGateway
from tests.conftest import STRONG_PW, csrf, link_student, login, register, seed_registrar, signed_in
from tests.test_payments import add_card

RIDES_TOKEN = "r" * 40
PAYMENTS_TOKEN = "p" * 40
UI_TOKEN = "u" * 40


@pytest.fixture
def settings(tmp_path):
    # Overrides conftest's settings so the shared `app`/`client` fixtures get service tokens.
    return Settings(_env_file=None, app_env="test", database_url=f"sqlite:///{tmp_path}/t.db", cookie_secure=True,
                    service_tokens={"rides": RIDES_TOKEN, "payments": PAYMENTS_TOKEN, "ui": UI_TOKEN},
                    service_lookups_per_minute=5)


def lookup(client, token, student_id="STU-100001", fields=None, **headers):
    body = {"student_id": student_id}
    if fields is not None:
        body["fields"] = fields
    return client.post("/api/internal/students/lookup", json=body,
                       headers={"Authorization": f"Bearer {token}", **headers})


@pytest.fixture
def linked_student(app, db):
    seed_registrar(db)
    c = signed_in(app)
    assert link_student(c).status_code == 201
    add_card(c)
    return c


# ---------- rule 20: service tokens ----------

def test_service_lookup_requires_token(client):
    r = client.post("/api/internal/students/lookup", json={"student_id": "STU-100001"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "service_token_required"


def test_wrong_service_token_rejected(client):
    assert lookup(client, "x" * 40).status_code == 401


def test_user_session_cookie_is_not_a_service_token(app, linked_student):
    r = linked_student.post("/api/internal/students/lookup", json={"student_id": "STU-100001"})
    assert r.status_code == 401


def test_each_token_only_sees_its_verticals_fields(client, linked_student):
    rides = lookup(client, RIDES_TOKEN).json()
    assert rides["vertical"] == "rides"
    assert set(rides["student"]) == {"student_id", "eligible", "account_active"}
    assert rides["student"]["eligible"] is True

    payments = lookup(client, PAYMENTS_TOKEN).json()["student"]
    assert payments["has_payment_method"] is True
    assert payments["default_card_last4"] == "4242"

    assert set(lookup(client, UI_TOKEN).json()["student"]) == {"student_id", "eligible"}


def test_token_cannot_request_another_verticals_fields(client, db, linked_student):
    r = lookup(client, RIDES_TOKEN, fields=["eligible", "default_card_last4"])
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "field_not_allowed"
    assert "default_card_last4" not in str(r.json().get("student"))
    assert db.query(AuditEvent).filter_by(event_type="service.lookup.denied").count() == 1


def test_lookup_can_narrow_fields(client, linked_student):
    r = lookup(client, PAYMENTS_TOKEN, fields=["eligible"])
    assert r.json()["student"] == {"eligible": True}


def test_lookup_unknown_student_404(client):
    assert lookup(client, RIDES_TOKEN, student_id="STU-999999").status_code == 404


def test_lookup_rejects_bad_student_id_format(client):
    r = lookup(client, RIDES_TOKEN, student_id="S1001")
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "invalid_student_id_format"


def test_service_lookups_rate_limited_per_vertical(client, settings):
    for _ in range(settings.service_lookups_per_minute):
        lookup(client, RIDES_TOKEN, student_id="STU-999999")
    assert lookup(client, RIDES_TOKEN).status_code == 429
    # Another vertical has its own budget.
    assert lookup(client, UI_TOKEN, student_id="STU-999999").status_code == 404


def test_short_or_shared_service_tokens_refused_at_startup(tmp_path):
    with pytest.raises(ValueError):
        Settings(_env_file=None, service_tokens={"rides": "short"})
    with pytest.raises(ValueError):
        Settings(_env_file=None, service_tokens={"rides": "a" * 40, "ui": "a" * 40})


def test_unknown_vertical_refused_at_startup(tmp_path):
    s = Settings(_env_file=None, app_env="test", database_url=f"sqlite:///{tmp_path}/x.db",
                 service_tokens={"marketing": "m" * 40})
    with pytest.raises(ValueError):
        create_app(s, gateway=FakeStripeGateway(), mailer=MemoryMailer())


# ---------- rule 23: correlation IDs ----------

@pytest.mark.parametrize("call", [
    lambda c: c.get("/api/auth/me"),                                           # 401
    lambda c: c.get("/api/nope"),                                              # 404
    lambda c: c.post("/api/auth/register", json={"email": "bad"}),             # 422
    lambda c: c.post("/api/auth/login", content="x", headers={"Content-Type": "text/plain"}),  # 415
    lambda c: lookup(c, "wrong" * 10),                                         # 401 service
])
def test_every_error_has_correlation_id(client, call):
    r = call(client)
    assert r.status_code >= 400
    cid = r.json()["error"]["correlation_id"]
    assert len(cid) >= 8
    assert r.headers["X-Correlation-ID"] == cid


def test_incoming_correlation_id_is_reused(client):
    r = client.get("/api/auth/me", headers={"X-Correlation-ID": "rides-team-abc12345"})
    assert r.json()["error"]["correlation_id"] == "rides-team-abc12345"


def test_malformed_incoming_correlation_id_replaced(client):
    r = client.get("/api/auth/me", headers={"X-Correlation-ID": "<script>"})
    assert r.json()["error"]["correlation_id"] != "<script>"


def test_success_responses_also_carry_correlation_header(client):
    assert "X-Correlation-ID" in client.get("/api/health").headers


def test_unhandled_error_returns_500_with_correlation_id(app):
    def boom(*args, **kwargs):
        raise RuntimeError("secret detail alice@school.edu")
    app.state.gateway.create_customer = boom  # simulate an unexpected crash

    c = TestClient(app, base_url="https://testserver", raise_server_exceptions=False)
    assert register(c).status_code == 201 and login(c).status_code == 200
    r = c.post("/api/payment-methods", json={"payment_method_id": "pm_card_visa"}, headers=csrf(c))
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "server_error"
    assert r.json()["error"]["correlation_id"]
    assert "alice" not in r.text


# ---------- rule 24: logs never contain tokens, emails or names ----------

def test_redact_function():
    text = ("user alice.smith+x@school.edu token=abc Authorization: Bearer eyJhbGciOi.xyz "
            "pm_card_visa_123 sk_test_51Habc " + "A" * 43)
    out = redact(text)
    for secret in ("alice.smith", "school.edu", "eyJhbGciOi", "pm_card_visa_123", "sk_test_51Habc", "A" * 43):
        assert secret not in out


def test_logs_have_no_emails_or_tokens_during_full_flow(app, db, caplog):
    caplog.set_level(logging.DEBUG)
    c = signed_in(app)
    session_token = c.cookies.get("__Host-session")
    login(c, password="wrong password guess")
    c.post("/api/auth/password-reset/request", json={"email": "alice@school.edu"})
    seed_registrar(db)
    link_student(c)
    add_card(c)
    lookup(c, RIDES_TOKEN)
    c.get("/api/auth/me", headers={"X-Correlation-ID": "trace-12345678"})
    logging.getLogger("app").info("debug alice@school.edu %s", session_token)  # a careless log line

    all_logs = "\n".join(r.getMessage() for r in caplog.records)
    for forbidden in ("alice@school.edu", session_token, STRONG_PW, RIDES_TOKEN, "pm_card_visa"):
        assert forbidden not in all_logs


def test_audit_log_has_no_emails_or_names(app, db):
    from app.services import audit
    audit.record(db, "test.event", details={"email": "a@b.edu", "full_name": "Alice Smith",
                                            "reason": "user a@b.edu reported fraud"})
    db.commit()
    details = db.query(AuditEvent).filter_by(event_type="test.event").one().details
    assert details == {"reason": "user [email] reported fraud"}
