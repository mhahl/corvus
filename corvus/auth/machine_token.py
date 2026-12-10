from __future__ import annotations

import secrets
from datetime import datetime, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from flask import Request
from sqlalchemy import Engine, text

from corvus.db.rls import RLSContext

TOKEN_PREFIX_TAG = "corvus_ma_"
_HASHER = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=1)


class AuthenticationError(Exception):
    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__(message)
        self.message = message


def generate_machine_token() -> tuple[str, str, str]:
    """Generate a scoped MachineAccount token: (full_token, token_prefix, argon2id_hash)."""
    prefix = secrets.token_hex(4)  # 8 hex chars
    secret_part = secrets.token_urlsafe(32)
    full_token = f"{TOKEN_PREFIX_TAG}{prefix}_{secret_part}"
    token_hash = hash_machine_token(full_token)
    return full_token, prefix, token_hash


def hash_machine_token(full_token: str) -> str:
    return _HASHER.hash(full_token)


def parse_bearer_token(request: Request) -> tuple[str, str]:
    auth_header = request.headers.get("Authorization", "").strip()
    if not auth_header.startswith("Bearer "):
        raise AuthenticationError("Missing Authorization: Bearer token")
    raw_token = auth_header[7:].strip()
    if not raw_token.startswith(TOKEN_PREFIX_TAG):
        raise AuthenticationError("Invalid machine account token format")
    remainder = raw_token[len(TOKEN_PREFIX_TAG) :]
    if "_" not in remainder:
        raise AuthenticationError("Malformed machine account token")
    prefix, _secret = remainder.split("_", 1)
    if len(prefix) != 8:
        raise AuthenticationError("Malformed machine account token prefix")
    return raw_token, prefix


def authenticate_machine_token(request: Request, engine: Engine) -> RLSContext:
    """Authenticate an External Secrets Operator (ESO) MachineAccount Bearer token."""
    raw_token, prefix = parse_bearer_token(request)

    with engine.begin() as conn:
        row = conn.execute(
            text("SELECT id, name, token_hash, enabled, expires_at FROM app.lookup_machine_account_for_auth(:prefix)"),
            {"prefix": prefix},
        ).mappings().first()

    if not row or not row["token_hash"]:
        raise AuthenticationError("Invalid machine account token")

    try:
        _HASHER.verify(row["token_hash"], raw_token)
    except (VerifyMismatchError, InvalidHashError) as exc:
        raise AuthenticationError("Invalid machine account token") from exc

    if not row["enabled"]:
        raise AuthenticationError("Machine account is disabled")

    expires_at = row["expires_at"]
    if expires_at is not None and expires_at <= datetime.now(timezone.utc):
        raise AuthenticationError("Machine account token has expired")

    with engine.begin() as conn:
        conn.execute(
            text("SELECT app.touch_machine_account_last_used(:id)"),
            {"id": row["id"]},
        )

    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    source_ip = forwarded.split(",")[0].strip()[:64] if forwarded else (request.remote_addr or "unknown")[:64]

    return RLSContext(
        subject_type="machine_account",
        subject_id=str(row["name"]),
        groups=(),
        display_name=str(row["name"]),
        source_ip=source_ip,
    )
