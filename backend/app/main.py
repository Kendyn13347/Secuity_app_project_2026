"""App factory. Run locally (from backend/):  uvicorn app.main:create_app --factory --reload"""
import logging
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles

from .config import Settings, get_settings
from .db import Base, make_engine, make_sessionmaker
from .errors import error_response, install_error_handlers
from .observability import CORRELATION_HEADER, install_log_redaction, new_correlation_id
from .security.rate_limit import RateLimiter
from .services.mailer import DevOutboxMailer, Mailer
from .services.stripe_gateway import FakeStripeGateway, PaymentGateway, StripeGateway

FRONTEND_DIR = Path(__file__).resolve().parents[2] / "frontend"

CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self' https://js.stripe.com",
    "frame-src https://js.stripe.com https://hooks.stripe.com",
    "connect-src 'self' https://api.stripe.com",
    "img-src 'self' data:",
    "style-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])


def create_app(
    settings: Settings | None = None,
    gateway: PaymentGateway | None = None,
    mailer: Mailer | None = None,
) -> FastAPI:
    settings = settings or get_settings()
    install_log_redaction()  # rule 24
    from .security.service_auth import VERTICAL_FIELDS
    unknown = set(settings.service_tokens) - set(VERTICAL_FIELDS)
    if unknown:
        raise ValueError(f"SERVICE_TOKENS has unknown verticals: {sorted(unknown)}")
    app = FastAPI(
        title="Student Transport Portal - Security & Payments",
        # Hide interactive docs in prod to reduce attack surface.
        docs_url=None if settings.app_env == "prod" else "/api/docs",
        redoc_url=None,
        openapi_url=None if settings.app_env == "prod" else "/api/openapi.json",
    )

    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)
    app.state.settings = settings
    app.state.engine = engine
    app.state.SessionLocal = make_sessionmaker(engine)
    app.state.rate_limiter = RateLimiter()
    app.state.mailer = mailer or DevOutboxMailer()
    if gateway is None:
        if settings.use_fake_stripe:
            logging.getLogger("app").warning("STRIPE_SECRET_KEY not set: using FAKE payment gateway")
            gateway = FakeStripeGateway()
        else:
            gateway = StripeGateway(settings.stripe_secret_key)
    app.state.gateway = gateway

    install_error_handlers(app)

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        cid = request.state.correlation_id = new_correlation_id(request)  # rule 23
        # Only accept JSON bodies on the API. Cross-site HTML forms can't send
        # application/json without a CORS preflight (which we never allow), so this
        # is an extra layer of CSRF defence for the pre-login endpoints.
        if (request.url.path.startswith("/api/") and request.method in {"POST", "PUT", "PATCH", "DELETE"}
                and request.headers.get("content-length", "0") not in ("", "0")):
            ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
            if ctype != "application/json":
                return error_response(request, 415, "unsupported_media_type", "Send JSON (application/json).")

        response = await call_next(request)
        h = response.headers
        h[CORRELATION_HEADER] = cid
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        if not request.url.path.startswith("/api/docs"):
            h["Content-Security-Policy"] = CSP
        if request.url.path.startswith("/api/"):
            h["Cache-Control"] = "no-store"
        if settings.app_env == "prod":
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    from .routers import ROUTERS
    for router in ROUTERS:
        app.include_router(router, prefix="/api")

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/config")
    def public_config():
        # Publishable key is designed to be public; the secret key never leaves the server.
        return {"stripe_publishable_key": settings.stripe_publishable_key,
                "fake_payments": settings.use_fake_stripe}

    if FRONTEND_DIR.is_dir():
        app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
    return app
