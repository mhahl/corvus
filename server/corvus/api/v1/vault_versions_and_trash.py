from __future__ import annotations

import uuid
from datetime import datetime, timezone

from flask import jsonify, request
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from corvus.api.v1 import (
    api_audit,
    api_ctx,
    api_v1_bp,
    json_body,
    parse_bool_param,
    serialize_secret,
    serialize_version,
)
from corvus.api.v1.vault_helpers import _crypto, _sf, _warning_days
from corvus.crd.engine import (
    apply_secret_yaml,
    export_secret_redacted_yaml,
    export_secret_unredacted_yaml,
)
from corvus.db.models import Node, Secret, SecretVersion
from corvus.db.rls import rls_session
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    decrypt_secret_version,
    diff_secret_versions,
    has_permission,
    list_expiring_secrets,
    purge_all_trash,
    purge_node,
    restore_node,
    restore_secret_version,
)


@api_v1_bp.route("/secrets/<uuid:node_id>/yaml", methods=["GET"])
def export_secret_yaml_api(node_id: uuid.UUID):
    unredact = parse_bool_param(request.args.get("unredact"), default=False)
    with rls_session(_sf(), api_ctx()) as session:
        if unredact:
            node, sec, sv, payload = decrypt_secret_version(session, _crypto(), node_id=node_id)
            yaml_text = export_secret_unredacted_yaml(node, sec, payload)
            api_audit(
                "reveal_secret",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"purpose": "api_yaml_unredact", "version": sv.version},
            )
            return jsonify({"id": str(node.id), "path": node.full_path, "redacted": False, "yaml": yaml_text})

        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        yaml_text = export_secret_redacted_yaml(node, node.secret)
        return jsonify({"id": str(node.id), "path": node.full_path, "redacted": True, "yaml": yaml_text})


@api_v1_bp.route("/secrets/<uuid:node_id>/yaml", methods=["POST"])
def apply_secret_yaml_api(node_id: uuid.UUID):
    if request.is_json:
        body = json_body(required=True)
        yaml_text = str(body.get("yaml") or "")
        dry_run = parse_bool_param(body.get("dry_run"), default=parse_bool_param(request.args.get("dry_run"), default=False))
        change_note = (body.get("change_note") or "").strip() or None
    else:
        yaml_text = request.get_data(as_text=True)
        dry_run = parse_bool_param(request.args.get("dry_run"), default=False)
        change_note = None

    if not yaml_text.strip():
        raise CorvusError("YAML payload is required", status_code=400)

    with rls_session(_sf(), api_ctx()) as session:
        summary = apply_secret_yaml(
            session,
            _crypto(),
            node_id=node_id,
            yaml_text=yaml_text,
            actor_id=api_ctx().subject_id,
            dry_run=dry_run,
            change_note=change_note,
        )
        api_audit(
            "yaml_dry_run" if dry_run else "update",
            "secrets",
            resource_id=str(node_id),
            resource_path=summary.final_path,
            details={
                "via": "yaml",
                "changed_fields": summary.changed_fields,
                "preserved_secret_fields": summary.preserved_secret_fields,
                "expiry_changed": summary.expiry_changed,
                "metadata_changed": summary.metadata_changed,
                "metadata_diff": summary.metadata_diff if summary.metadata_changed else None,
                "version": summary.new_version,
            },
        )
        return jsonify(
            {
                "dry_run": summary.dry_run,
                "has_changes": summary.has_changes,
                "id": str(summary.node_id),
                "path": summary.final_path,
                "renamed_from": summary.renamed_from,
                "renamed_to": summary.renamed_to,
                "new_version": summary.new_version,
                "changed_fields": summary.changed_fields,
                "preserved_secret_fields": summary.preserved_secret_fields,
                "expiry_changed": summary.expiry_changed,
                "old_expires_at": summary.old_expires_at,
                "new_expires_at": summary.new_expires_at,
                "metadata_changed": summary.metadata_changed,
                "metadata_diff": summary.metadata_diff,
            }
        )


@api_v1_bp.route("/secrets/<uuid:node_id>/versions", methods=["GET"])
def list_secret_versions_api(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found or access denied")
        if not has_permission(session, node.ancestor_ltree, "secrets", "read_secret_value"):
            raise PermissionDeniedError("Missing secrets:read_secret_value permission")
        versions = list(
            session.scalars(
                select(SecretVersion)
                .where(SecretVersion.node_id == node.id)
                .order_by(SecretVersion.version.desc())
            )
        )
        return jsonify(
            {
                "id": str(node.id),
                "path": node.full_path,
                "current_version": node.secret.current_version,
                "versions": [serialize_version(v) for v in versions],
            }
        )


@api_v1_bp.route("/secrets/<uuid:node_id>/versions/<int:version>", methods=["GET"])
def inspect_secret_version_api(node_id: uuid.UUID, version: int):
    with rls_session(_sf(), api_ctx()) as session:
        node, sec, sv, payload = decrypt_secret_version(
            session, _crypto(), node_id=node_id, version=version
        )
        api_audit(
            "reveal_secret",
            "secrets",
            resource_id=str(node.id),
            resource_path=node.full_path,
            details={"version": sv.version, "purpose": "api_version_inspect"},
        )
        return jsonify(
            {
                "id": str(node.id),
                "path": node.full_path,
                "secret_type": sec.secret_type.name,
                "version": serialize_version(sv),
                "data": payload,
            }
        )


@api_v1_bp.route("/secrets/<uuid:node_id>/versions/<int:version>/diff", methods=["GET"])
def diff_secret_version_api(node_id: uuid.UUID, version: int):
    target_raw = (request.args.get("target") or "").strip()
    target_int: int | None = None
    if target_raw:
        try:
            target_int = int(target_raw)
        except ValueError:
            raise CorvusError("Invalid 'target' version parameter", status_code=400)
    reveal = parse_bool_param(request.args.get("reveal"), default=False)

    with rls_session(_sf(), api_ctx()) as session:
        diff = diff_secret_versions(
            session,
            _crypto(),
            node_id=node_id,
            source_version=version,
            target_version=target_int,
            reveal_secrets=reveal,
        )
        api_audit(
            "reveal_secret" if reveal else "diff_secret_versions",
            "secrets",
            resource_id=str(node_id),
            resource_path=diff["node"].full_path,
            details={
                "source_version": diff["source_sv"].version,
                "target_version": diff["target_sv"].version,
                "reveal_secrets": reveal,
            },
        )
        return jsonify(
            {
                "id": str(diff["node"].id),
                "path": diff["node"].full_path,
                "source_version": serialize_version(diff["source_sv"]),
                "target_version": serialize_version(diff["target_sv"]),
                "changed_count": diff["changed_count"],
                "reveal_secrets": diff["reveal_secrets"],
                "rows": diff["rows"],
            }
        )


@api_v1_bp.route("/secrets/<uuid:node_id>/versions/<int:version>/restore", methods=["POST"])
def restore_secret_version_api(node_id: uuid.UUID, version: int):
    body = json_body(required=False)
    change_note = (body.get("change_note") or "").strip() or None
    with rls_session(_sf(), api_ctx()) as session:
        sv = restore_secret_version(
            session,
            _crypto(),
            node_id=node_id,
            source_version=version,
            updated_by=api_ctx().subject_id,
            change_note=change_note,
        )
        node = session.get(Node, node_id)
        api_audit(
            "restore_version",
            "secrets",
            resource_id=str(node_id),
            resource_path=node.full_path if node else None,
            details={"restored_from": version, "new_version": sv.version, "change_note": sv.change_note},
        )
        return jsonify({"restored_from": version, "version": serialize_version(sv)}), 201


@api_v1_bp.route("/expiring", methods=["GET"])
def list_expiring_api():
    window = (request.args.get("window") or "all").strip().lower()
    if window not in {"all", "expired", "7", "30", "90"}:
        raise CorvusError("window must be one of: all, expired, 7, 30, 90", status_code=400)
    now = datetime.now(timezone.utc)
    expired_only = window == "expired"
    within_days = int(window) if window in {"7", "30", "90"} else None

    with rls_session(_sf(), api_ctx()) as session:
        rows = list_expiring_secrets(
            session, within_days=within_days, expired_only=expired_only, now=now
        )
        items = [
            serialize_secret(n, sec, warning_days=_warning_days(), include_fields=False)
            for n, sec in rows
        ]
        return jsonify({"window": window, "count": len(items), "secrets": items})


@api_v1_bp.route("/trash", methods=["GET"])
def list_trash_api():
    with rls_session(_sf(), api_ctx()) as session:
        deleted_nodes = list(
            session.scalars(
                select(Node)
                .where(Node.deleted_at.is_not(None))
                .order_by(Node.deleted_at.desc())
            )
        )
        items = [
            {
                "id": str(n.id),
                "name": n.name,
                "node_type": n.node_type,
                "path": n.full_path,
                "deleted_by": n.deleted_by,
                "deleted_at": n.deleted_at.isoformat() if n.deleted_at else None,
            }
            for n in deleted_nodes
        ]
        return jsonify({"count": len(items), "items": items})


@api_v1_bp.route("/trash/<uuid:node_id>/restore", methods=["POST"])
def restore_trash_node_api(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        restored = restore_node(session, node_id=node_id)
        node = restored[0]
        res = "directories" if node.node_type == "directory" else "secrets"
        api_audit("restore", res, resource_id=str(node.id), resource_path=node.full_path, details={"count": len(restored)})
        return jsonify(
            {
                "restored": True,
                "id": str(node.id),
                "path": node.full_path,
                "node_type": node.node_type,
                "count": len(restored),
            }
        )


@api_v1_bp.route("/trash/<uuid:node_id>", methods=["DELETE"])
def purge_trash_node_api(node_id: uuid.UUID):
    with rls_session(_sf(), api_ctx()) as session:
        node = purge_node(session, node_id=node_id)
        res = "directories" if node.node_type == "directory" else "secrets"
        api_audit("purge", res, resource_id=str(node_id), resource_path=node.full_path)
        return jsonify({"purged": True, "id": str(node_id), "path": node.full_path})


@api_v1_bp.route("/trash", methods=["DELETE"])
def empty_trash_api():
    with rls_session(_sf(), api_ctx()) as session:
        purged = purge_all_trash(session)
        api_audit("purge", "trash", details={"purged_count": len(purged), "paths": purged[:50]})
        return jsonify({"purged_count": len(purged), "paths": purged})
