from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from flask import Request
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

from corvus.audit.logger import get_logger
from corvus.db.models import MachineAccount
from corvus.db.rls import RLSContext
from corvus.metrics.registry import record_machine_token_cache
from corvus.secrets.service import CorvusError, NotFoundError, PermissionDeniedError, has_permission

_log = get_logger("corvus.auth.machine")

TOKEN_PREFIX_TAG = "corvus_ma_"
_HASHER = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=1)
_MA_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

_AUTH_CACHE_TTL_SECONDS = 60.0
_AUTH_CACHE_MAX_ENTRIES = 512
_AUTH_CACHE_LOCK = threading.Lock()
_AUTH_VERIFY_CACHE: dict[tuple[str, str], tuple[str, float]] = {}


class AuthenticationError(Exception):
    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__(message)
        self.message = message


def clear_machine_token_cache() -> None:
    """Clear the in-process MachineAccount Argon2id verification cache (used in tests)."""
    with _AUTH_CACHE_LOCK:
        _AUTH_VERIFY_CACHE.clear()


def _cache_token_digest(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _verify_cached_or_argon2(prefix: str, raw_token: str, stored_hash: str) -> None:
    """Verify raw_token against stored_hash with a short-TTL cache tied to the exact stored_hash.

    The database is always queried first for enabled/expires_at/token_hash, so disabling,
    expiring, or rotating a MachineAccount takes effect immediately with zero staleness.
    """
    digest = _cache_token_digest(raw_token)
    cache_key = (prefix, digest)
    now_mono = time.monotonic()

    with _AUTH_CACHE_LOCK:
        cached = _AUTH_VERIFY_CACHE.get(cache_key)
        if cached is not None:
            cached_hash, expires_mono = cached
            if expires_mono > now_mono and hmac.compare_digest(cached_hash, stored_hash):
                record_machine_token_cache(hit=True)
                _log.debug("machine_auth_cache_hit", token_prefix=prefix)
                return
            _AUTH_VERIFY_CACHE.pop(cache_key, None)

    record_machine_token_cache(hit=False)
    try:
        _HASHER.verify(stored_hash, raw_token)
    except (VerifyMismatchError, InvalidHashError) as exc:
        _log.debug("machine_auth_rejected", reason="hash_mismatch", token_prefix=prefix)
        raise AuthenticationError("Invalid machine account token") from exc

    with _AUTH_CACHE_LOCK:
        if len(_AUTH_VERIFY_CACHE) >= _AUTH_CACHE_MAX_ENTRIES:
            expired_keys = [k for k, (_h, exp) in _AUTH_VERIFY_CACHE.items() if exp <= now_mono]
            for k in expired_keys:
                _AUTH_VERIFY_CACHE.pop(k, None)
            if len(_AUTH_VERIFY_CACHE) >= _AUTH_CACHE_MAX_ENTRIES:
                _AUTH_VERIFY_CACHE.clear()
        _AUTH_VERIFY_CACHE[cache_key] = (stored_hash, now_mono + _AUTH_CACHE_TTL_SECONDS)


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
    prefix, secret_part = remainder.split("_", 1)
    if len(prefix) != 8 or not secret_part:
        raise AuthenticationError("Malformed machine account token prefix")
    return raw_token, prefix


def authenticate_machine_token(request: Request, engine: Engine) -> RLSContext:
    """Authenticate a MachineAccount Bearer token against live DB state."""
    raw_token, prefix = parse_bearer_token(request)

    with engine.begin() as conn:
        row = conn.execute(
            text("SELECT id, name, token_hash, enabled, expires_at FROM app.lookup_machine_account_for_auth(:prefix)"),
            {"prefix": prefix},
        ).mappings().first()

    if not row or not row["token_hash"]:
        _log.debug("machine_auth_rejected", reason="unknown_prefix", token_prefix=prefix)
        raise AuthenticationError("Invalid machine account token")

    _verify_cached_or_argon2(prefix, raw_token, str(row["token_hash"]))

    if not row["enabled"]:
        _log.debug("machine_auth_rejected", reason="disabled", account_name=str(row["name"]), token_prefix=prefix)
        raise AuthenticationError("Machine account is disabled")

    expires_at = row["expires_at"]
    if expires_at is not None and expires_at <= datetime.now(timezone.utc):
        _log.debug("machine_auth_rejected", reason="expired", account_name=str(row["name"]), token_prefix=prefix)
        raise AuthenticationError("Machine account token has expired")

    with engine.begin() as conn:
        conn.execute(
            text("SELECT app.touch_machine_account_last_used(:id)"),
            {"id": row["id"]},
        )

    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    source_ip = forwarded.split(",")[0].strip()[:64] if forwarded else (request.remote_addr or "unknown")[:64]

    ctx = RLSContext(
        subject_type="machine_account",
        subject_id=str(row["name"]),
        groups=(),
        display_name=str(row["name"]),
        source_ip=source_ip,
    )
    _log.debug(
        "machine_auth_ok",
        account_name=ctx.subject_id,
        token_prefix=prefix,
        source_ip=source_ip,
    )
    return ctx


def _parse_ma_expires_at(expires_days: Any) -> datetime | None:
    if expires_days in (None, ""):
        return None
    try:
        days = int(expires_days)
    except (TypeError, ValueError) as exc:
        raise CorvusError("Expiration days must be a positive integer", status_code=400) from exc
    if days < 1 or days > 3650:
        raise CorvusError("Expiration days must be between 1 and 3650", status_code=400)
    return datetime.now(timezone.utc) + timedelta(days=days)


def create_machine_account(
    session: Session,
    *,
    name: str,
    description: str = "",
    expires_days: Any = None,
    enabled: bool = True,
    created_by: str,
) -> tuple[MachineAccount, str]:
    """Validate permissions, inputs, and uniqueness before minting a new MachineAccount."""
    if not has_permission(session, None, "machineAccounts", "create"):
        raise PermissionDeniedError("Not permitted to create MachineAccounts")

    clean_name = (name or "").strip()
    if not clean_name or not _MA_NAME_RE.match(clean_name):
        raise CorvusError(
            "Valid 'name' is required (alphanumeric start, '.', '_', '-', max 128 chars)",
            status_code=400,
        )
    if session.scalar(select(MachineAccount).where(MachineAccount.name == clean_name)):
        raise CorvusError(f"MachineAccount '{clean_name}' already exists", status_code=409)

    expires_at = _parse_ma_expires_at(expires_days)
    full_token, prefix, token_hash = generate_machine_token()

    ma = MachineAccount(
        name=clean_name,
        description=(description or "").strip()[:500],
        token_prefix=prefix,
        token_hash=token_hash,
        expires_at=expires_at,
        enabled=enabled,
        created_by=created_by,
    )
    session.add(ma)
    session.flush()
    return ma, full_token


def rotate_machine_account(
    session: Session,
    *,
    ma_id: uuid.UUID,
    expires_days: Any = None,
) -> tuple[MachineAccount, str]:
    """Validate permissions and target existence before rotating a MachineAccount token."""
    if not has_permission(session, None, "machineAccounts", "update"):
        raise PermissionDeniedError("Not permitted to rotate MachineAccount tokens")

    ma = session.get(MachineAccount, ma_id)
    if not ma:
        raise NotFoundError("MachineAccount not found")

    expires_at = _parse_ma_expires_at(expires_days)
    old_prefix = ma.token_prefix
    full_token, prefix, token_hash = generate_machine_token()

    session.execute(
        text(
            """
            UPDATE machine_accounts
            SET token_prefix = :prefix, token_hash = :hash, expires_at = :expires_at
            WHERE id = :id
            """
        ),
        {"prefix": prefix, "hash": token_hash, "expires_at": expires_at, "id": ma.id},
    )
    session.flush()
    session.expire(ma)
    ma_refreshed = session.get(MachineAccount, ma_id)
    assert ma_refreshed is not None

    if old_prefix:
        with _AUTH_CACHE_LOCK:
            for k in [k for k in _AUTH_VERIFY_CACHE if k[0] == old_prefix]:
                _AUTH_VERIFY_CACHE.pop(k, None)

    return ma_refreshed, full_token
