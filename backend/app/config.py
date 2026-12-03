"""Application settings.

Every secret (database URL, Stripe keys) is read from environment variables
(or a local, git-ignored .env file). Nothing secret is hard-coded here.
"""
from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: Literal["dev", "test", "prod"] = "dev"
    database_url: str = "sqlite:///./dev.db"

    # Stripe (test mode keys start with sk_test_ / pk_test_)
    stripe_secret_key: str = ""
    stripe_publishable_key: str = ""

    # Sessions. Rule 21: student logins expire after 1 hour (fixed, not sliding).
    # Can be lowered for testing but never raised above 60.
    session_lifetime_minutes: int = Field(default=60, ge=1, le=60)
    # Only ever set to false for local http:// development in browsers that refuse
    # Secure cookies on localhost. Forced to true in prod.
    cookie_secure: bool = True

    # Login protection
    login_max_failures: int = 5
    lockout_minutes: int = 15
    login_rate_limit_per_ip: int = 20  # attempts per window
    login_rate_window_seconds: int = 300

    # Password reset
    password_reset_ttl_minutes: int = 30
    public_base_url: str = "http://localhost:8000"

    # Student ID linking: attempts per user per window (stops DOB guessing)
    student_link_max_attempts: int = 5
    student_link_window_seconds: int = 900
    # Rule 25: per-IP cap on student ID lookups, across all accounts on that IP
    student_link_max_attempts_per_ip: int = 20

    # Rule 20: service tokens for other verticals, as JSON {"vertical": "token"}.
    # e.g. SERVICE_TOKENS={"rides": "<64 random chars>", "payments": "<64 random chars>"}
    service_tokens: dict[str, str] = {}
    service_lookups_per_minute: int = 60

    @model_validator(mode="after")
    def _check_prod(self) -> "Settings":
        for vertical, token in self.service_tokens.items():
            if len(token) < 32:
                raise ValueError(f"Service token for '{vertical}' must be at least 32 characters")
        if len(set(self.service_tokens.values())) != len(self.service_tokens):
            raise ValueError("Each vertical needs its own service token")
        if self.app_env == "prod":
            if not self.stripe_secret_key.startswith(("sk_test_", "sk_live_", "rk_")):
                raise ValueError("STRIPE_SECRET_KEY must be set in prod")
            if not self.cookie_secure:
                raise ValueError("COOKIE_SECURE cannot be disabled in prod")
            if not self.public_base_url.startswith("https://"):
                raise ValueError("PUBLIC_BASE_URL must be https:// in prod")
        return self

    @property
    def use_fake_stripe(self) -> bool:
        return self.app_env == "test" or not self.stripe_secret_key


@lru_cache
def get_settings() -> Settings:
    return Settings()
