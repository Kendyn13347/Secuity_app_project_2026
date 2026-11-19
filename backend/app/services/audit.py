"""Security audit log.

Events are written to the audit_events table. `details` is scrubbed so a
careless caller can't put a password, token or card data into the log.
"""
from sqlalchemy.orm import Session

from ..models import AuditEvent

_FORBIDDEN_KEY_PARTS = ("password", "token", "secret", "card", "cvc", "cvv", "number", "dob", "birth")


def _scrub(details: dict | None) -> dict:
    clean = {}
    for key, value in (details or {}).items():
        if any(part in key.lower() for part in _FORBIDDEN_KEY_PARTS):
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            clean[key] = value if not isinstance(value, str) else value[:200]
    return clean


def record(
    db: Session,
    event_type: str,
    *,
    success: bool = True,
    actor_user_id: int | None = None,
    target_user_id: int | None = None,
    ip: str | None = None,
    details: dict | None = None,
) -> None:
    """Add an audit event to the current transaction (caller commits)."""
    db.add(AuditEvent(
        event_type=event_type,
        success=success,
        actor_user_id=actor_user_id,
        target_user_id=target_user_id,
        ip=ip,
        details=_scrub(details),
    ))
