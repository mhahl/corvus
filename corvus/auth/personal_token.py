"""Personal Access Token (PAT) generation and Argon2id Bearer authentication with live OIDC group sync."""
from __future__ import annotations

import secrets
from datetime import datetime, timezone

from argon2.exceptions import InvalidHashError, VerifyMismatchError
from flask import Request
from sqlalchemy import Engine, text

from corvus.auth.machine_token import AuthenticationError, _HASHER
from corvus.db.rls import RLSContext

PAT_PREFIX_TAG = "corvus_pat_"


def generate_personal_token() -> tuple[str, str, str]:
    """Generate a Personal Access Token: (full_token, token_prefix, argon2id_hash)."""
    prefix = secrets.token_hex(4)  # 8 hex chars
    secret_part = secrets.token_urlsafe(32)
    full_token = f"{PAT_PREFIX_TAG}{prefix}_{secret_part}"
    token_hash = _HASHER.hash(full_token)
    return full_token, prefix, token_hash


def parse_personal_token(raw_token: str) -> tuple[str, str]:
    """Validate format of a raw 'corvus_pat_<8hex>_<secret>' token and return (raw_token, prefix)."""
    if not raw_token.startswith(PAT_PREFIX_TAG):
        raise AuthenticationError("Invalid personal access token format")
    remainder = raw_token[len(PAT_PREFIX_TAG) :]
    if "_" not in remainder:
        raise AuthenticationError("Malformed personal access token")
    prefix, secret_part = remainder.split("_", 1)
    if len(prefix) != 8 or not secret_part:
        raise AuthenticationError("Malformed personal access token prefix")
    return raw_token, prefix


def authenticate_personal_token(request: Request, engine: Engine) -> tuple[RLSContext, str]:
    """Authenticate a User Personal Access Token Bearer header and hydrate live synced OIDC groups."""
    auth_header = request.headers.get("Authorization", "").strip()
    if not auth_header.startswith("Bearer "):
        raise AuthenticationError("Missing Authorization: Bearer token")
    raw_token, prefix = parse_personal_token(auth_header[7:].strip())

    with engine.begin() as conn:
        row = conn.execute(
            text(
                """
                SELECT id, user_subject_id, display_name, token_hash, expires_at, revoked_at, groups
                FROM app.lookup_pat_for_auth(:prefix)
                """
            ),
            {"prefix": prefix},
        ).mappings().first()

    if not row or not row["token_hash"]:
        raise AuthenticationError("Invalid personal access token")

    try:
        _HASHER.verify(row["token_hash"], raw_token)
    except (VerifyMismatchError, InvalidHashError) as exc:
        raise AuthenticationError("Invalid personal access token") from exc

    if row["revoked_at"] is not None:
        raise AuthenticationError("Personal access token has been revoked")

    expires_at = row["expires_at"]
    if expires_at is not None and expires_at <= datetime.now(timezone.utc):
        raise AuthenticationError("Personal access token has expired")

    with engine.begin() as conn:
        conn.execute(
            text("SELECT app.touch_pat_last_used(:id)"),
            {"id": row["id"]},
        )

    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    source_ip = forwarded.split(",")[0].strip()[:64] if forwarded else (request.remote_addr or "unknown")[:64]

    raw_groups = row["groups"] or []
    groups = tuple(str(g) for g in raw_groups if str(g).strip())

    ctx = RLSContext(
        subject_type="user",
        subject_id=str(row["user_subject_id"]),
        groups=groups,
        display_name=str(row["display_name"] or row["user_subject_id"]),
        source_ip=source_ip,
    )
    return ctx, prefix
