import datetime as dt

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.services.mailer import MemoryMailer
from app.services.stripe_gateway import FakeStripeGateway

STRONG_PW = "correct horse battery staple"


@pytest.fixture
def settings(tmp_path):
    return Settings(
        _env_file=None,
        app_env="test",
        database_url=f"sqlite:///{tmp_path}/test.db",
        cookie_secure=True,
    )


@pytest.fixture
def gateway():
    return FakeStripeGateway()


@pytest.fixture
def mailer():
    return MemoryMailer()


@pytest.fixture
def app(settings, gateway, mailer):
    return create_app(settings, gateway=gateway, mailer=mailer)


def make_client(app) -> TestClient:
    # https base URL so Secure cookies are sent back, as a browser would.
    return TestClient(app, base_url="https://testserver")


@pytest.fixture
def client(app):
    return make_client(app)


@pytest.fixture
def db(app):
    s = app.state.SessionLocal()
    yield s
    s.close()


# ---------- helpers used across test files ----------

def register(client, email="alice@school.edu", password=STRONG_PW):
    return client.post("/api/auth/register", json={"email": email, "password": password})


def login(client, email="alice@school.edu", password=STRONG_PW):
    return client.post("/api/auth/login", json={"email": email, "password": password})


def csrf(client) -> dict:
    return {"X-CSRF-Token": client.cookies.get("__Host-csrf")}


def signed_in(app, email="alice@school.edu", password=STRONG_PW) -> TestClient:
    c = make_client(app)
    assert register(c, email, password).status_code == 201
    assert login(c, email, password).status_code == 200
    return c


def seed_registrar(db, student_id="STU-100001", dob=dt.date(2004, 5, 17), active=True):
    from app.models import RegistrarRecord
    db.add(RegistrarRecord(student_id=student_id, date_of_birth=dob, school="State University", is_active=active))
    db.commit()


def link_student(c, student_id="STU-100001", dob="2004-05-17"):
    return c.post("/api/student-id/link", json={"student_id": student_id, "date_of_birth": dob}, headers=csrf(c))


def make_admin(db, email):
    from app.models import User
    u = db.query(User).filter_by(email=email).one()
    u.role = "admin"
    db.commit()


def without_cid(response) -> dict:
    """Error body minus the per-request correlation_id, for comparing two errors."""
    body = response.json()
    body["error"].pop("correlation_id", None)
    return body
