"""One JSON error shape for the whole API:

    {"error": {"code": "machine_readable_code", "message": "Human readable text",
               "correlation_id": "..."}}

Every error carries a correlation_id (rule 23), also sent as the
X-Correlation-ID header, so a report from a user or another team can be
matched to our logs.
"""
import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .observability import CORRELATION_HEADER, correlation_id

log = logging.getLogger("app")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict | None = None):
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers


def error_body(code: str, message: str, **extra) -> dict:
    body = {"error": {"code": code, "message": message}}
    body["error"].update(extra)
    return body


def error_response(request: Request, status: int, code: str, message: str,
                   headers: dict | None = None, **extra) -> JSONResponse:
    cid = correlation_id(request)
    # Log only safe fields: status, code, method and path (paths hold numeric ids only).
    log.info("error status=%s code=%s method=%s path=%s correlation_id=%s",
             status, code, request.method, request.url.path, cid)
    return JSONResponse(
        error_body(code, message, correlation_id=cid, **extra),
        status_code=status,
        headers={**(headers or {}), CORRELATION_HEADER: cid},
    )


_DEFAULT_CODES = {
    400: "bad_request", 401: "not_authenticated", 403: "forbidden", 404: "not_found",
    405: "method_not_allowed", 409: "conflict", 415: "unsupported_media_type",
    422: "invalid_input", 429: "rate_limited",
}


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError):
        return error_response(request, exc.status, exc.code, exc.message, exc.headers)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        code = _DEFAULT_CODES.get(exc.status_code, "error")
        message = exc.detail if isinstance(exc.detail, str) else "Request failed."
        return error_response(request, exc.status_code, code, message)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        # Report WHICH field is wrong and why, but never echo the submitted value
        # back (it could be a password or card-related data).
        fields = [
            {"field": ".".join(str(p) for p in e.get("loc", []) if p != "body"), "issue": e.get("msg", "")}
            for e in exc.errors()
        ]
        return error_response(request, 422, "invalid_input", "Some fields are missing or invalid.",
                              fields=fields)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.error("unhandled exception type=%s correlation_id=%s", type(exc).__name__, correlation_id(request))
        return error_response(request, 500, "server_error", "Something went wrong.")
