"""Security audit log.

Events are written to the audit_events table. `details` is scrubbed so a
careless caller can't put a password, token or card data into the log.
"""
from sqlalchemy.orm import Session

from ..models import AuditEvent
from ..observability import redact

# Rule 24: no tokens, emails or names. Plus passwords and card data.
_FORBIDDEN_KEY_PARTS = ("password", "token", "secret", "card", "cvc", "cvv", "number", "dob", "birth",
                        "email", "name")


def _scrub(details: dict | None) -> dict:
    clean = {}
    for key, value in (details or {}).items():
        if any(part in key.lower() for part in _FORBIDDEN_KEY_PARTS):
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            # Values are scrubbed too, in case an email or token sneaks into a free-text field.
            clean[key] = value if not isinstance(value, str) else redact(value[:200])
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
