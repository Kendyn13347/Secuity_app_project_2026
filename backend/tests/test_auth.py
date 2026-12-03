import re
from datetime import timedelta

from app.db import utcnow
from app.models import AuditEvent, PasswordResetToken, User, UserSession
from tests.conftest import STRONG_PW, csrf, login, make_client, register, without_cid


# ---------- registration ----------

def test_register_stores_hash_not_plaintext(client, db):
    r = register(client)
    assert r.status_code == 201
    user = db.query(User).filter_by(email="alice@school.edu").one()
    assert user.password_hash.startswith("$argon2id$")
    assert STRONG_PW not in user.password_hash


def test_register_rejects_weak_password(client):
    r = register(client, password="short")
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "weak_password"


def test_register_requires_school_email(client):
    for email in ("alice@gmail.com", "alice@school.edu.com"):
        r = register(client, email=email)
        assert r.status_code == 422
        assert r.json()["error"]["code"] == "school_email_required"
        assert r.json()["error"]["message"] == "Please enter a correct school email"
    assert register(client, email="Alice@School.EDU").status_code == 201


def test_register_duplicate_email_conflict(client):
    register(client)
    r = register(client, email="ALICE@school.edu")  # case-insensitive
    assert r.status_code == 409


def test_validation_error_does_not_echo_password(client):
    r = client.post("/api/auth/register", json={"email": "not-an-email", "password": "SuperSecretValue123"})
    assert r.status_code == 422
    assert "SuperSecretValue123" not in r.text


# ---------- login / logout ----------

def test_login_success_sets_secure_cookies(client):
    register(client)
    r = login(client)
    assert r.status_code == 200
    assert r.json()["status"] == "authenticated"
    cookies = r.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("__Host-session="))
    assert "HttpOnly" in session_cookie and "Secure" in session_cookie
    assert "samesite=lax" in session_cookie.lower()
    assert client.get("/api/auth/me").status_code == 200


def test_session_token_stored_hashed(client, db):
    register(client)
    login(client)
    raw = client.cookies.get("__Host-session")
    assert db.query(UserSession).filter_by(token_hash=raw).count() == 0
    assert db.query(UserSession).count() == 1


def test_login_failure_messages_are_generic(client):
    register(client)
    wrong_pw = login(client, password="totally wrong password")
    no_user = login(client, email="nobody@school.edu")
    assert wrong_pw.status_code == no_user.status_code == 401
    assert without_cid(wrong_pw) == without_cid(no_user)
    assert wrong_pw.json()["error"]["message"] == "Invalid email or password."


def test_me_requires_login(client):
    assert client.get("/api/auth/me").status_code == 401


def test_logout_ends_session_server_side(client):
    register(client)
    login(client)
    stolen = client.cookies.get("__Host-session")
    assert client.post("/api/auth/logout", headers=csrf(client)).status_code == 200
    # Even if someone kept a copy of the cookie, the session is dead.
    other = make_client(client.app)
    other.cookies.set("__Host-session", stolen)
    assert other.get("/api/auth/me").status_code == 401


def test_state_change_without_csrf_token_rejected(client):
    register(client)
    login(client)
    r = client.post("/api/auth/logout")
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "csrf_failed"


def test_expired_session_rejected(client, db):
    register(client)
    login(client)
    sess = db.query(UserSession).one()
    sess.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert client.get("/api/auth/me").status_code == 401


def test_invalid_session_token_rejected(client):
    client.cookies.set("__Host-session", "made-up-token")
    assert client.get("/api/auth/me").status_code == 401


def test_logout_all_revokes_every_session(app):
    a = make_client(app)
    register(a)
    login(a)
    b = make_client(app)
    login(b)
    assert a.post("/api/auth/logout-all", headers=csrf(a)).status_code == 200
    assert b.get("/api/auth/me").status_code == 401


# ---------- lockout / rate limiting ----------

def test_lockout_after_repeated_failures(client, db, settings):
    register(client)
    for _ in range(settings.login_max_failures):
        assert login(client, password="wrong password guess").status_code == 401
    # Correct password is now refused, with the same generic message.
    r = login(client)
    assert r.status_code == 401
    assert r.json()["error"]["message"] == "Invalid email or password."
    assert db.query(AuditEvent).filter_by(event_type="auth.lockout").count() == 1

    # After the lockout window passes, the right password works again.
    user = db.query(User).one()
    user.locked_until = utcnow() - timedelta(seconds=1)
    db.commit()
    assert login(client).status_code == 200


def test_ip_rate_limit(client, settings):
    for _ in range(settings.login_rate_limit_per_ip):
        login(client, email="nobody@school.edu")
    r = login(client, email="nobody@school.edu")
    assert r.status_code == 429
    assert "Retry-After" in r.headers


# ---------- password reset ----------

def _reset_token_from(mailer) -> str:
    return re.search(r"#token=([\w-]+)", mailer.sent[-1]["body"]).group(1)


def test_password_reset_flow(client, mailer, db):
    register(client)
    login(client)
    r = client.post("/api/auth/password-reset/request", json={"email": "alice@school.edu"})
    assert r.status_code == 202
    token = _reset_token_from(mailer)
    assert db.query(PasswordResetToken).filter_by(token_hash=token).count() == 0  # stored hashed

    new_pw = "a brand new long passphrase"
    r = client.post("/api/auth/password-reset/confirm", json={"token": token, "new_password": new_pw})
    assert r.status_code == 200
    assert client.get("/api/auth/me").status_code == 401  # old sessions revoked
    assert login(client).status_code == 401
    assert login(client, password=new_pw).status_code == 200


def test_reset_token_is_single_use(client, mailer):
    register(client)
    client.post("/api/auth/password-reset/request", json={"email": "alice@school.edu"})
    token = _reset_token_from(mailer)
    body = {"token": token, "new_password": "a brand new long passphrase"}
    assert client.post("/api/auth/password-reset/confirm", json=body).status_code == 200
    body["new_password"] = "yet another long passphrase"
    r = client.post("/api/auth/password-reset/confirm", json=body)
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_token"


def test_reset_token_expires(client, mailer, db):
    register(client)
    client.post("/api/auth/password-reset/request", json={"email": "alice@school.edu"})
    token = _reset_token_from(mailer)
    rec = db.query(PasswordResetToken).one()
    rec.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    r = client.post("/api/auth/password-reset/confirm",
                    json={"token": token, "new_password": "a brand new long passphrase"})
    assert r.status_code == 400


def test_invalid_reset_token(client):
    r = client.post("/api/auth/password-reset/confirm",
                    json={"token": "x" * 43, "new_password": "a brand new long passphrase"})
    assert r.status_code == 400


def test_reset_request_same_response_for_unknown_email(client, mailer):
    register(client)
    known = client.post("/api/auth/password-reset/request", json={"email": "alice@school.edu"})
    unknown = client.post("/api/auth/password-reset/request", json={"email": "ghost@school.edu"})
    assert known.status_code == unknown.status_code == 202
    assert known.json() == unknown.json()
    assert len(mailer.sent) == 1


def test_new_reset_request_invalidates_old_token(client, mailer):
    register(client)
    client.post("/api/auth/password-reset/request", json={"email": "alice@school.edu"})
    first = _reset_token_from(mailer)
    client.post("/api/auth/password-reset/request", json={"email": "alice@school.edu"})
    r = client.post("/api/auth/password-reset/confirm",
                    json={"token": first, "new_password": "a brand new long passphrase"})
    assert r.status_code == 400


def test_audit_log_never_contains_password(client, db):
    register(client)
    login(client)
    login(client, password="wrong password guess")
    for ev in db.query(AuditEvent).all():
        assert STRONG_PW not in str(ev.details)
        assert "wrong password guess" not in str(ev.details)


def test_login_expires_after_one_hour(client, db, settings):
    from app.models import UserSession
    assert settings.session_lifetime_minutes == 60
    register(client)
    r = login(client)
    sess = db.query(UserSession).one()
    lifetime = sess.expires_at - sess.created_at
    assert timedelta(minutes=59) < lifetime <= timedelta(minutes=60)
    assert "Max-Age=3600" in r.headers["set-cookie"]
    # Activity doesn't extend it.
    client.get("/api/auth/me")
    db.refresh(sess)
    assert sess.expires_at - sess.created_at <= timedelta(minutes=60)


def test_session_lifetime_cannot_be_configured_above_one_hour(tmp_path):
    import pytest
    from pydantic import ValidationError
    from app.config import Settings
    with pytest.raises(ValidationError):
        Settings(_env_file=None, session_lifetime_minutes=61)
