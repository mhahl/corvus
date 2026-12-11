from __future__ import annotations

import uuid
from typing import Any

from flask import Blueprint, current_app, jsonify, request
from sqlalchemy import select, text
from sqlalchemy.orm import joinedload

from corvus.audit.logger import write_audit_event
from corvus.auth.machine_token import AuthenticationError, authenticate_machine_token
from corvus.auth.oidc_proxy import get_client_ip
from corvus.db.models import Node, Secret
from corvus.db.rls import rls_session
from corvus.eso.manifests import flatten_prefix_secrets
from corvus.secrets.expiry import evaluate_expiry
from corvus.secrets.metadata import parse_selector_expression
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    decrypt_secret_version,
    normalize_path,
)

eso_bp = Blueprint("eso", __name__, url_prefix="/api/v1/eso")


def _extract_params() -> dict[str, Any]:
    if request.method == "POST" and request.is_json:
        body = request.get_json(silent=True) or {}
        if isinstance(body, dict):
            return body
    return dict(request.args)


@eso_bp.route("/webhook", methods=["GET", "POST"])
def eso_webhook():
    """External Secrets Operator (ESO) Webhook provider endpoint.

    Strictly authenticates via MachineAccount Bearer tokens only (never proxy headers/cookies).
    Supports:
      - Single secret: ?path=/prod/app/db or ?id=<uuid> (optional &version=<int>)
      - Directory bulk fetch: ?prefix=/prod/app/
    """
    engine = current_app.extensions["corvus_engine"]
    session_factory = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    warning_days = current_app.extensions["corvus_config"].expiry_warning_days
    source_ip = get_client_ip(request)

    try:
        ctx = authenticate_machine_token(request, engine)
    except AuthenticationError as exc:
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

    params = _extract_params()
    path_param = (params.get("path") or "").strip()
    id_param = (params.get("id") or "").strip()
    prefix_param = (params.get("prefix") or "").strip()
    selector_param = (params.get("selector") or "").strip()
    version_raw = params.get("version")
    version_int: int | None = None
    if version_raw not in (None, ""):
        try:
            version_int = int(version_raw)
        except (TypeError, ValueError):
            return jsonify({"error": "Invalid 'version' parameter; must be an integer"}), 400

    selector_clauses: list[tuple[str, str | None]] = []
    if selector_param:
        try:
            selector_clauses = parse_selector_expression(selector_param)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    if not path_param and not id_param and not prefix_param:
        return jsonify({"error": "Provide 'path', 'id', or 'prefix'"}), 400

    try:
        with rls_session(session_factory, ctx) as session:
            if prefix_param:
                clean_prefix = normalize_path(prefix_param).rstrip("/")
                like_pattern = f"{clean_prefix}/%" if clean_prefix else "/%"
                stmt = (
                    select(Node)
                    .join(Secret, Secret.node_id == Node.id)
                    .options(joinedload(Node.secret).joinedload(Secret.secret_type))
                    .where(
                        Node.node_type == "secret",
                        Node.deleted_at.is_(None),
                        Node.full_path.like(like_pattern),
                    )
                )
                for sel_k, sel_v in selector_clauses:
                    if sel_v is None:
                        stmt = stmt.where(Secret.custom_metadata.has_key(sel_k))
                    else:
                        stmt = stmt.where(Secret.custom_metadata.contains({sel_k: sel_v}))

                nodes = list(session.scalars(stmt.order_by(Node.full_path.asc())))
                results: dict[str, Any] = {}
                for node in nodes:
                    try:
                        n, sec, sv, payload = decrypt_secret_version(
                            session, crypto, node_id=node.id
                        )
                        exp = evaluate_expiry(sec.expires_at, warning_days=warning_days)
                        results[n.full_path] = {
                            "id": str(n.id),
                            "name": n.name,
                            "type": sec.secret_type.name,
                            "version": sv.version,
                            "data": payload,
                            "expires_at": exp.isoformat,
                            "expired": exp.is_expired,
                            "days_remaining": exp.days_remaining,
                            "metadata": sec.non_sensitive_meta,
                            "labels": sec.custom_metadata or {},
                        }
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
                                "mode": "prefix",
                                "prefix": clean_prefix,
                                "selector": selector_param or None,
                                "version": sv.version,
                                "expired": exp.is_expired,
                                "expires_at": exp.isoformat,
                            },
                        )
                    except (PermissionDeniedError, NotFoundError):
                        continue

                flat_data = flatten_prefix_secrets(clean_prefix, results)
                return jsonify(
                    {
                        "prefix": clean_prefix or "/",
                        "selector": selector_param or None,
                        "count": len(results),
                        "secrets": results,
                        "flat_data": flat_data,
                    }
                )

            # Single secret resolution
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
            exp = evaluate_expiry(sec.expires_at, warning_days=warning_days)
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
        write_audit_event(
            engine,
            actor_type=ctx.subject_type,
            actor_id=ctx.subject_id,
            action="eso_fetch",
            resource_type="secrets",
            resource_path=path_param or prefix_param or None,
            status="deny",
            source_ip=source_ip,
            details={"reason": exc.message},
        )
        return jsonify({"error": exc.message}), 403
    except CorvusError as exc:
        return jsonify({"error": exc.message}), exc.status_code
