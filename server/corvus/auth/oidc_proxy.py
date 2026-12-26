from __future__ import annotations

import hmac
import json
import time

from flask import Request, session as flask_session
from sqlalchemy import Engine, text

from corvus.audit.logger import get_logger
from corvus.auth.machine_token import AuthenticationError
from corvus.config import CorvusConfig
from corvus.db.rls import RLSContext

OIDC_SYNC_TTL_SECONDS = 300
_log = get_logger("corvus.auth.oidc")


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return (request.remote_addr or "unknown")[:64]


def authenticate_oidc_proxy(request: Request, config: CorvusConfig) -> RLSContext:
    """Authenticate human OIDC users strictly via verified oauth2-proxy headers."""
    if config.require_proxy_secret:
        provided = request.headers.get("X-Corvus-Proxy-Secret", "")
        if not provided or not hmac.compare_digest(provided, config.proxy_secret):
            _log.debug(
                "oidc_proxy_auth_rejected",
                reason="invalid_or_missing_proxy_header",
                header_present=bool(provided),
                source_ip=get_client_ip(request),
            )
            raise AuthenticationError("Untrusted request: invalid or missing proxy secret header")

    email = request.headers.get("X-Forwarded-Email", "").strip()
    user = request.headers.get("X-Forwarded-User", "").strip()
    preferred = request.headers.get("X-Forwarded-Preferred-Username", "").strip()

    subject_id = email or user or preferred
    if not subject_id:
        _log.debug(
            "oidc_proxy_auth_rejected",
            reason="missing_identity_headers",
            source_ip=get_client_ip(request),
        )
        raise AuthenticationError("Missing OIDC identity headers from oauth2-proxy")

    groups_headers = request.headers.getlist("X-Forwarded-Groups")
    raw_groups: list[str] = []
    for hdr in groups_headers:
        for g in hdr.split(","):
            cleaned = g.strip()
            if cleaned:
                raw_groups.append(cleaned)
    groups = tuple(dict.fromkeys(raw_groups))

    ctx = RLSContext(
        subject_type="user",
        subject_id=subject_id,
        groups=groups,
        display_name=preferred or email or user,
        source_ip=get_client_ip(request),
    )
    _log.debug(
        "oidc_proxy_auth_ok",
        subject_id=ctx.subject_id,
        group_count=len(ctx.groups),
        source_ip=ctx.source_ip,
    )
    return ctx


def sync_oidc_identity_if_needed(engine: Engine, ctx: RLSContext, *, email: str = "") -> None:
    """Persist verified OIDC user and group memberships into PostgreSQL (debounced per session)."""
    if ctx.subject_type != "user" or not ctx.subject_id:
        return
    fingerprint = f"{ctx.subject_id}|{','.join(sorted(ctx.groups))}"
    now = int(time.time())
    last_fp = flask_session.get("_corvus_oidc_sync_fp")
    last_ts = int(flask_session.get("_corvus_oidc_sync_ts") or 0)
    if last_fp == fingerprint and (now - last_ts) < OIDC_SYNC_TTL_SECONDS:
        return

    with engine.begin() as conn:
        conn.execute(
            text(
                """
                SELECT app.sync_oidc_identity(
                    :subject_id,
                    :display_name,
                    :email,
                    CAST(:groups AS jsonb)
                )
                """
            ),
            {
                "subject_id": ctx.subject_id,
                "display_name": ctx.display_name or ctx.subject_id,
                "email": email or (ctx.subject_id if "@" in ctx.subject_id else ""),
                "groups": json.dumps(list(ctx.groups)),
            },
        )
    flask_session["_corvus_oidc_sync_fp"] = fingerprint
    flask_session["_corvus_oidc_sync_ts"] = now
    _log.debug(
        "oidc_identity_synced",
        subject_id=ctx.subject_id,
        group_count=len(ctx.groups),
    )
