from __future__ import annotations

import uuid
from typing import Any

import structlog
from flask import Blueprint, current_app, g, jsonify, request
from sqlalchemy import select, text

from corvus.audit.logger import get_logger, write_audit_event
from corvus.auth.machine_token import AuthenticationError, authenticate_machine_token
from corvus.auth.oidc_proxy import get_client_ip
from corvus.db.models import Node
from corvus.db.rls import rls_session
from corvus.metrics.registry import record_auth_attempt, record_secret_operation
from corvus.secrets.expiry import evaluate_expiry
from corvus.settings import get_runtime_settings
from corvus.secrets.service import (
    CorvusError,
    PermissionDeniedError,
    decrypt_secret_version,
    normalize_path,
)

eso_bp = Blueprint("eso", __name__, url_prefix="/api/v1/eso")
_log = get_logger("corvus.eso")


def _extract_params() -> dict[str, Any]:
    if request.method == "POST":
        body = request.get_json(silent=True)
        if body is None:
            body = request.get_json(force=True, silent=True)
        if isinstance(body, dict):
            merged = dict(request.args)
            merged.update(body)
            return merged
    return dict(request.args)


@eso_bp.route("/webhook", methods=["GET", "POST"])
def eso_webhook():
    """External Secrets Operator (ESO) Webhook provider endpoint (single-secret only).

    Strictly authenticates via read-only MachineAccount Bearer tokens (never proxy headers/cookies/PATs).
    Supports:
      - ?path=/prod/app/db (optional &version=<int>)
      - ?id=<uuid> (optional &version=<int>)
    """
    engine = current_app.extensions["corvus_engine"]
    session_factory = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    cfg = current_app.extensions["corvus_config"]
    runtime = get_runtime_settings(engine, cfg)
    warning_days = runtime.expiry_warning_days
    dedupe_seconds = runtime.eso_audit_dedupe_seconds
    source_ip = get_client_ip(request)

    try:
        ctx = authenticate_machine_token(request, engine)
    except AuthenticationError as exc:
        record_auth_attempt(plane="eso", method="machine_account", result="deny")
        _log.warning("eso_auth_denied", source_ip=source_ip, reason=exc.message)
        write_audit_event(
            engine,
            actor_type="machine_account",
            actor_id="unauthenticated",
            action="auth_failure",
            resource_type="eso_webhook",
            status="deny",
            source_ip=source_ip,
            details={"reason": exc.message},
        )
        return jsonify({"error": exc.message}), 401

    record_auth_attempt(plane="eso", method="machine_account", result="allow")

    g.rls_ctx = ctx
    structlog.contextvars.bind_contextvars(
        actor_type=ctx.subject_type,
        actor_id=ctx.subject_id,
    )

    params = _extract_params()
    path_param = str(params.get("path") or "").strip()
    id_param = str(params.get("id") or "").strip()
    property_param = str(params.get("property") or "").strip()
    prefix_param = str(params.get("prefix") or "").strip()
    selector_param = str(params.get("selector") or "").strip()

    if prefix_param or selector_param:
        return (
            jsonify(
                {
                    "error": (
                        "Bulk 'prefix' and 'selector' queries are not supported on the ESO webhook; "
                        "query a single secret via 'path' or 'id'"
                    )
                }
            ),
            400,
        )

    version_raw = params.get("version")
    version_int: int | None = None
    if version_raw not in (None, ""):
        try:
            version_int = int(version_raw)
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid 'version' parameter; must be an integer"}), 400
        if version_int < 1:
            return jsonify({"error": "Invalid 'version' parameter; must be >= 1"}), 400

    if not path_param and not id_param:
        return jsonify({"error": "Provide 'path' or 'id'"}), 400

    try:
        with rls_session(session_factory, ctx) as session:
            target_node: Node | None = None
            if id_param:
                try:
                    target_uuid = uuid.UUID(id_param)
                except ValueError:
                    return jsonify({"error": "Invalid UUID in 'id' parameter"}), 400
                target_node = session.scalar(
                    select(Node).where(
                        Node.id == target_uuid,
                        Node.node_type == "secret",
                        Node.deleted_at.is_(None),
                    )
                )
            else:
                clean_path = normalize_path(path_param)
                target_node = session.scalar(
                    select(Node).where(
                        Node.full_path == clean_path,
                        Node.node_type == "secret",
                        Node.deleted_at.is_(None),
                    )
                )

            if not target_node:
                record_secret_operation(action="eso_fetch", result="not_found")
                write_audit_event(
                    engine,
                    actor_type=ctx.subject_type,
                    actor_id=ctx.subject_id,
                    action="eso_fetch",
                    resource_type="secrets",
                    resource_id=id_param or None,
                    resource_path=path_param or None,
                    status="deny",
                    source_ip=source_ip,
                    details={"reason": "not_found_or_rls_hidden"},
                )
                return jsonify({"error": "Secret not found or access denied"}), 404

            n, sec, sv, payload = decrypt_secret_version(
                session, crypto, node_id=target_node.id, version=version_int
            )
            if property_param and property_param not in payload:
                record_secret_operation(action="eso_fetch", result="not_found")
                write_audit_event(
                    engine,
                    actor_type=ctx.subject_type,
                    actor_id=ctx.subject_id,
                    action="eso_fetch",
                    resource_type="secrets",
                    resource_id=str(n.id),
                    resource_path=n.full_path,
                    status="deny",
                    source_ip=source_ip,
                    details={"reason": "property_not_found", "property": property_param},
                )
                return jsonify({"error": f"Property '{property_param}' not found on secret '{n.full_path}'"}), 404

            exp = evaluate_expiry(sec.expires_at, warning_days=warning_days)

            should_log = bool(
                session.execute(
                    text(
                        """
                        SELECT app.should_log_eso_fetch(
                            :actor_id, :resource_id, :version, :source_ip, :dedupe_seconds
                        )
                        """
                    ),
                    {
                        "actor_id": ctx.subject_id,
                        "resource_id": str(n.id),
                        "version": sv.version,
                        "source_ip": source_ip,
                        "dedupe_seconds": dedupe_seconds,
                    },
                ).scalar_one()
            )
            if should_log:
                write_audit_event(
                    engine,
                    actor_type=ctx.subject_type,
                    actor_id=ctx.subject_id,
                    action="eso_fetch",
                    resource_type="secrets",
                    resource_id=str(n.id),
                    resource_path=n.full_path,
                    status="allow",
                    source_ip=source_ip,
                    details={
                        "mode": "single",
                        "version": sv.version,
                        "expired": exp.is_expired,
                        "expires_at": exp.isoformat,
                    },
                )

            record_secret_operation(action="eso_fetch", result="ok")
            return jsonify(
                {
                    "id": str(n.id),
                    "path": n.full_path,
                    "name": n.name,
                    "type": sec.secret_type.name,
                    "version": sv.version,
                    "data": payload,
                    "metadata": {
                        "created_by": n.created_by,
                        "created_at": n.created_at.isoformat() if n.created_at else None,
                        "updated_at": n.updated_at.isoformat() if n.updated_at else None,
                        "expires_at": exp.isoformat,
                        "expired": exp.is_expired,
                        "days_remaining": exp.days_remaining,
                        "non_sensitive": sec.non_sensitive_meta,
                        "labels": sec.custom_metadata or {},
                    },
                }
            )
    except PermissionDeniedError as exc:
        record_secret_operation(action="eso_fetch", result="denied")
        write_audit_event(
            engine,
            actor_type=ctx.subject_type,
            actor_id=ctx.subject_id,
            action="eso_fetch",
            resource_type="secrets",
            resource_path=path_param or id_param or None,
            status="deny",
            source_ip=source_ip,
            details={"reason": exc.message},
        )
        return jsonify({"error": exc.message}), 403
    except CorvusError as exc:
        record_secret_operation(action="eso_fetch", result="error")
        return jsonify({"error": exc.message}), exc.status_code
