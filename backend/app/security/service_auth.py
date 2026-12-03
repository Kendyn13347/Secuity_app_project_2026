"""Service tokens for requests between verticals (rule 20).

Other teams' servers call our internal API with:

    Authorization: Bearer <their vertical's service token>

Each vertical has its OWN token (set in the SERVICE_TOKENS env var), and each
token only unlocks the fields listed for that vertical below. A token for
"rides" can never read payment fields, for example.

>>> Confirm these vertical names and field lists with the other teams. <<<
"""
import hmac
from dataclasses import dataclass

from fastapi import Request

from ..errors import ApiError

# vertical name -> fields that vertical's token may read
VERTICAL_FIELDS: dict[str, frozenset[str]] = {
    # Ride selection/booking: only needs to know if the student may ride.
    "rides": frozenset({"student_id", "eligible", "account_active"}),
    # Payments (shared Story 4 work): eligibility plus non-sensitive card summary.
    "payments": frozenset({"student_id", "eligible", "account_active", "has_payment_method",
                           "default_card_brand", "default_card_last4"}),
    # UI/front-end team: just what's needed to show a "verified" badge.
    "ui": frozenset({"student_id", "eligible"}),
}

ALL_FIELDS = frozenset().union(*VERTICAL_FIELDS.values())


@dataclass(frozen=True)
class ServiceCaller:
    vertical: str
    allowed_fields: frozenset[str]


def require_service_token(request: Request) -> ServiceCaller:
    header = request.headers.get("Authorization", "")
    scheme, _, presented = header.partition(" ")
    if scheme.lower() != "bearer" or not presented:
        raise ApiError(401, "service_token_required", "A service token is required.")

    match = None
    # Compare against every token in constant time (no early exit that leaks timing).
    for vertical, token in request.app.state.settings.service_tokens.items():
        if hmac.compare_digest(presented.encode(), token.encode()):
            match = vertical
    if match is None:
        raise ApiError(401, "invalid_service_token", "The service token is not valid.")
    return ServiceCaller(vertical=match, allowed_fields=VERTICAL_FIELDS[match])
