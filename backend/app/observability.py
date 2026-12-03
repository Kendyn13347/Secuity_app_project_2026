"""Correlation IDs (rule 23) and log redaction (rule 24).

Correlation ID: every request gets one. If another vertical sends a valid
X-Correlation-ID header we reuse it, so one user action can be traced across
every team's logs. It is returned in the X-Correlation-ID response header and
in the body of every error.

Redaction: a logging filter rewrites every log record, including uvicorn's
access log, replacing emails and anything that looks like a token or key.
We also never log names, request bodies or cookies in the first place.
"""
import logging
import re
import uuid

from starlette.requests import Request

CORRELATION_HEADER = "X-Correlation-ID"
_VALID_INCOMING_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")

_REDACTIONS = [
    (re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+"), "[email]"),
    (re.compile(r"(?i)\bbearer\s+\S+"), "Bearer [token]"),
    (re.compile(r"\b(?:sk|pk|rk)_(?:test|live)_\w+"), "[token]"),
    (re.compile(r"\b(?:pm|cus|pi|seti|tok)_\w+"), "[token]"),
    (re.compile(r"(?i)(token|password|secret)=[^&\s]+"), r"\1=[redacted]"),
    (re.compile(r"[A-Za-z0-9_-]{32,}"), "[token]"),  # long opaque strings (session/reset tokens)
]


def redact(text: str) -> str:
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact(record.msg)
        if isinstance(record.args, tuple):
            # Keep the tuple shape: uvicorn's access formatter unpacks it.
            record.args = tuple(redact(a) if isinstance(a, str) else a for a in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: redact(v) if isinstance(v, str) else v for k, v in record.args.items()}
        return True


_FILTER = RedactingFilter()
_LOGGERS = ("", "app", "uvicorn", "uvicorn.error", "uvicorn.access", "fastapi")


def install_log_redaction() -> None:
    app_logger = logging.getLogger("app")
    if not app_logger.handlers:  # print our log lines (with correlation IDs) to the console
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s:     [app] %(message)s"))
        app_logger.addHandler(handler)
        app_logger.setLevel(logging.INFO)
        app_logger.propagate = False
    for name in _LOGGERS:
        logger = logging.getLogger(name)
        if _FILTER not in logger.filters:
            logger.addFilter(_FILTER)
        for handler in logger.handlers:
            if _FILTER not in handler.filters:
                handler.addFilter(_FILTER)


def new_correlation_id(request: Request) -> str:
    incoming = request.headers.get(CORRELATION_HEADER, "")
    return incoming if _VALID_INCOMING_ID.match(incoming) else uuid.uuid4().hex


def correlation_id(request: Request) -> str:
    cid = getattr(request.state, "correlation_id", None)
    if cid is None:
        cid = request.state.correlation_id = new_correlation_id(request)
    return cid
