"""Dual Bearer authentication plane for /api/v1/* (MachineAccount tokens + User PATs)."""
from __future__ import annotations

from flask import Request
from sqlalchemy import Engine

from corvus.auth.machine_token import (
    TOKEN_PREFIX_TAG as MA_PREFIX_TAG,
    AuthenticationError,
    authenticate_machine_token,
    parse_bearer_token,
)
from corvus.auth.personal_token import (
    PAT_PREFIX_TAG,
    authenticate_personal_token,
)
from corvus.db.rls import RLSContext


def authenticate_api_bearer(request: Request, engine: Engine) -> tuple[RLSContext, str, str]:
    """Authenticate an /api/v1/* request strictly via Authorization: Bearer token.

    Never accepts session cookies or oauth2-proxy headers.
    Returns (RLSContext, auth_method, token_prefix).
    """
    auth_header = request.headers.get("Authorization", "").strip()
    if not auth_header.startswith("Bearer "):
        raise AuthenticationError("Missing Authorization: Bearer token")

    raw_token = auth_header[7:].strip()
    if raw_token.startswith(MA_PREFIX_TAG):
        _raw, prefix = parse_bearer_token(request)
        ctx = authenticate_machine_token(request, engine)
        return ctx, "machine_account", prefix

    if raw_token.startswith(PAT_PREFIX_TAG):
        ctx, prefix = authenticate_personal_token(request, engine)
        return ctx, "pat", prefix

    raise AuthenticationError(
        "Invalid Bearer token format; expected a machine account (corvus_ma_...) or personal access token (corvus_pat_...)"
    )
