from __future__ import annotations

import hmac
import secrets

from flask import Request, Response, session

CSRF_SESSION_KEY = "_corvus_csrf_token"
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none'"
)


class CSRFError(Exception):
    def __init__(self, message: str = "Invalid or missing CSRF token") -> None:
        super().__init__(message)
        self.message = message


def get_csrf_token() -> str:
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def validate_csrf_request(request: Request) -> None:
    if request.method not in STATE_CHANGING_METHODS:
        return
    expected = session.get(CSRF_SESSION_KEY)
    provided = request.headers.get("X-CSRFToken") or request.form.get("_csrf_token") or ""
    if not expected or not provided or not hmac.compare_digest(str(expected), str(provided)):
        raise CSRFError("Invalid or missing CSRF token")


def apply_security_headers(response: Response, *, is_static: bool = False) -> Response:
    response.headers["Content-Security-Policy"] = STRICT_CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"

    if not is_static:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
    return response
