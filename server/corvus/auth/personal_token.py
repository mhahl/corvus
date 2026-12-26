"""Personal Access Token (PAT) generation, creation, and Argon2id Bearer authentication with live OIDC group sync."""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from argon2.exceptions import InvalidHashError, VerifyMismatchError
from flask import Request
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from corvus.audit.logger import get_logger
from corvus.auth.machine_token import AuthenticationError, _HASHER
from corvus.db.models import PersonalAccessToken
from corvus.db.rls import RLSContext
from corvus.secrets.service import CorvusError, PermissionDeniedError

_log = get_logger("corvus.auth.pat")

PAT_PREFIX_TAG = "corvus_pat_"
PAT_DEFAULT_EXPIRES_DAYS = 90
PAT_MAX_EXPIRES_DAYS = 365
_PAT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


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


def create_personal_access_token(
    session: Session,
    *,
    ctx: RLSContext,
    name: str,
    description: str = "",
    expires_days: Any = None,
    max_expires_days: int | None = None,
) -> tuple[PersonalAccessToken, str]:
    """Validate identity, PAT name, uniqueness, and mandatory 1-365d expiry before minting."""
    if ctx.subject_type != "user":
        raise PermissionDeniedError("Only human user identities can mint personal access tokens")

    clean_name = (name or "").strip()
    if not clean_name or not _PAT_NAME_RE.match(clean_name):
        raise CorvusError(
            "Valid 'name' is required (alphanumeric start, '.', '_', '-', max 128 chars)",
            status_code=400,
        )

    effective_max = (
        min(PAT_MAX_EXPIRES_DAYS, max_expires_days)
        if max_expires_days is not None and max_expires_days > 0
        else PAT_MAX_EXPIRES_DAYS
    )
    if expires_days in (None, ""):
        if max_expires_days is not None and max_expires_days > 0:
            raise CorvusError(
                f"Expiration days is required (maximum {effective_max} days)",
                status_code=400,
            )
        days = PAT_DEFAULT_EXPIRES_DAYS
    else:
        try:
            days = int(expires_days)
        except (TypeError, ValueError) as exc:
            raise CorvusError("Expiration days must be a positive integer", status_code=400) from exc
        if days < 1 or days > effective_max:
            raise CorvusError(
                f"Expiration days must be between 1 and {effective_max}",
                status_code=400,
            )

    existing = session.scalar(
        select(PersonalAccessToken).where(
            PersonalAccessToken.user_subject_id == ctx.subject_id,
            PersonalAccessToken.name == clean_name,
            PersonalAccessToken.revoked_at.is_(None),
        )
    )
    if existing:
        raise CorvusError(f"Active personal access token '{clean_name}' already exists", status_code=409)

    expires_at = datetime.now(timezone.utc) + timedelta(days=days)
    full_token, prefix, token_hash = generate_personal_token()
    pat = PersonalAccessToken(
        user_subject_id=ctx.subject_id,
        name=clean_name,
        description=(description or "").strip()[:500],
        token_prefix=prefix,
        token_hash=token_hash,
        expires_at=expires_at,
    )
    session.add(pat)
    session.flush()
    return pat, full_token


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
        _log.debug("pat_auth_rejected", reason="unknown_prefix", token_prefix=prefix)
        raise AuthenticationError("Invalid personal access token")

    try:
        _HASHER.verify(row["token_hash"], raw_token)
    except (VerifyMismatchError, InvalidHashError) as exc:
        _log.debug("pat_auth_rejected", reason="hash_mismatch", token_prefix=prefix)
        raise AuthenticationError("Invalid personal access token") from exc

    if row["revoked_at"] is not None:
        _log.debug("pat_auth_rejected", reason="revoked", subject_id=str(row["user_subject_id"]), token_prefix=prefix)
        raise AuthenticationError("Personal access token has been revoked")

    expires_at = row["expires_at"]
    if expires_at is not None and expires_at <= datetime.now(timezone.utc):
        _log.debug("pat_auth_rejected", reason="expired", subject_id=str(row["user_subject_id"]), token_prefix=prefix)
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
    _log.debug(
        "pat_auth_ok",
        subject_id=ctx.subject_id,
        group_count=len(ctx.groups),
        token_prefix=prefix,
        source_ip=source_ip,
    )
    return ctx, prefix
