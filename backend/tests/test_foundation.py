from app.security.passwords import hash_password, password_problems, verify_password


def test_password_hash_is_argon2id_and_not_plaintext():
    h = hash_password("correct horse battery staple")
    assert h.startswith("$argon2id$")
    assert "correct horse" not in h
    assert verify_password(h, "correct horse battery staple")
    assert not verify_password(h, "wrong password entirely")


def test_same_password_hashes_differently():  # random salt per hash
    assert hash_password("correct horse battery staple") != hash_password("correct horse battery staple")


def test_verify_handles_garbage_hash():
    assert verify_password("not-a-hash", "whatever") is False


def test_password_rules():
    assert password_problems("short") != []
    assert password_problems("password1234") != []
    assert password_problems("aaaaaaaaaaaaaaa") != []
    assert password_problems("alice-is-great-2026", email="alice@school.edu") != []
    assert password_problems("correct horse battery staple", email="alice@school.edu") == []


def test_security_headers(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    for header in ("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"):
        assert header in r.headers
    assert r.headers["Cache-Control"] == "no-store"


def test_error_format_404(client):
    r = client.get("/api/does-not-exist")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"


def test_non_json_body_rejected(client):
    r = client.post("/api/health", content="a=b", headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 415
    assert r.json()["error"]["code"] == "unsupported_media_type"
