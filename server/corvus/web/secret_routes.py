from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

from flask import current_app, flash, redirect, render_template, request, url_for
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from corvus.crd.engine import (
    apply_secret_yaml,
    create_secret_from_yaml,
    export_secret_redacted_yaml,
    export_secret_unredacted_yaml,
)
from corvus.db.models import Node, Secret, SecretType
from corvus.db.rls import rls_session
from corvus.settings import get_runtime_settings
from corvus.secrets.expiry import parse_expiry_input
from corvus.secrets.metadata import (
    diff_custom_metadata,
    has_metadata_diff,
    parse_metadata_form_json,
)
from corvus.secrets.schemas import SecretTypeSchemaSpec
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    create_secret,
    decrypt_secret_version,
    diff_secret_versions,
    has_permission,
    restore_secret_version,
    update_secret_expiry,
    update_secret_metadata,
    update_secret_value,
)
from corvus.web.helpers import (
    _audit,
    _ctx,
    _extract_metadata_form,
    _extract_secret_form_payload,
    _htmx_form_error,
    _htmx_or_flash_error,
    _htmx_redirect,
    _is_htmx,
    web_bp,
)


@web_bp.route("/secrets/fields-partial", methods=["GET"])
def secret_fields_partial():
    sf = current_app.extensions["corvus_session_factory"]
    type_id_raw = request.args.get("secret_type_id", "").strip()
    raw_prefix = request.args.get("prefix", "htmx_").strip()
    safe_prefix = "".join(ch for ch in raw_prefix if ch.isalnum() or ch in {"_", "-"})[:32] or "htmx_"
    if not type_id_raw:
        return ""
    with rls_session(sf, _ctx()) as session:
        st = session.get(SecretType, uuid.UUID(type_id_raw))
        if not st:
            return ""
        schema = SecretTypeSchemaSpec.model_validate(st.schema_spec)
        return render_template(
            "partials/secret_type_fields.html",
            schema=schema,
            values={},
            is_edit=False,
            show_plain_secrets=False,
            field_id_prefix=safe_prefix,
        )


@web_bp.route("/secrets", methods=["POST"])
def create_secret_route():
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    name = request.form.get("name", "")
    parent_raw = request.form.get("parent_id", "").strip()
    parent_id = uuid.UUID(parent_raw) if parent_raw else None
    secret_type_id = uuid.UUID(request.form["secret_type_id"])
    raw_payload: dict[str, Any] = {}
    change_note = request.form.get("change_note", "").strip() or None

    try:
        raw_payload = _extract_secret_form_payload(request.form)
        expires_at = parse_expiry_input(request.form.get("expires_at"))
        _has_meta, custom_metadata = _extract_metadata_form(request.form)
        with rls_session(sf, _ctx()) as session:
            node = create_secret(
                session,
                crypto,
                name=name,
                parent_id=parent_id,
                secret_type_id=secret_type_id,
                raw_payload=raw_payload,
                created_by=_ctx().subject_id,
                expires_at=expires_at,
                change_note=change_note,
                custom_metadata=custom_metadata,
            )
            effective_exp = node.secret.expires_at if node.secret else None
            audit_details: dict[str, Any] = {
                "expires_at": effective_exp.isoformat() if effective_exp else None,
                "change_note": change_note,
            }
            if custom_metadata:
                audit_details["labels"] = custom_metadata
            _audit(
                "create",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details=audit_details,
            )
            flash(f"Secret '{node.full_path}' created and encrypted.", "success")
            return _htmx_redirect(url_for("web.node_detail", node_id=node.id))
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit("create", "secrets", status="deny" if status_code == 403 else "error", details={"name": name, "error": msg})
        fallback = url_for("web.node_detail", node_id=parent_id) if parent_id else url_for("web.index")
        return _htmx_or_flash_error(msg, fallback, status_code=status_code)


@web_bp.route("/secrets/<uuid:node_id>/duplicate", methods=["POST"])
def duplicate_secret_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    ctx = _ctx()
    new_name = (request.form.get("name") or "").strip()
    dest_raw = (request.form.get("destination_parent_id") or "").strip()
    change_note_raw = (request.form.get("change_note") or "").strip()

    try:
        with rls_session(sf, ctx) as session:
            source_node, source_sec, _sv, payload = decrypt_secret_version(
                session,
                crypto,
                node_id=node_id,
            )
            if not dest_raw:
                dest_parent_id = source_node.parent_id
            elif dest_raw == "__ROOT__":
                dest_parent_id = None
            else:
                dest_parent_id = uuid.UUID(dest_raw)

            new_node = create_secret(
                session,
                crypto,
                name=new_name,
                parent_id=dest_parent_id,
                secret_type_id=source_sec.secret_type_id,
                raw_payload=payload,
                created_by=ctx.subject_id,
                expires_at=source_sec.expires_at,
                change_note=change_note_raw or f"Duplicated from {source_node.full_path}",
                custom_metadata=dict(source_sec.custom_metadata or {}),
            )
            _audit(
                "duplicate",
                "secrets",
                resource_id=str(new_node.id),
                resource_path=new_node.full_path,
                details={
                    "source_node_id": str(source_node.id),
                    "source_path": source_node.full_path,
                },
            )
            flash(f"Secret duplicated to '{new_node.full_path}'.", "success")
            return _htmx_redirect(url_for("web.node_detail", node_id=new_node.id))
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit(
            "duplicate",
            "secrets",
            resource_id=str(node_id),
            status="deny" if status_code == 403 else "error",
            details={"name": new_name, "error": msg},
        )
        return _htmx_or_flash_error(msg, url_for("web.node_detail", node_id=node_id), status_code=status_code)


@web_bp.route("/secrets/from-yaml", methods=["POST"])
def create_secret_yaml_route():
    """Dry-run or create an encrypted Secret from a single-Secret YAML manifest under PostgreSQL RLS."""
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    yaml_text = request.form.get("yaml_text", "")
    mode = (request.form.get("mode") or "apply").strip().lower()
    dry_run = mode == "dry_run"
    change_note = request.form.get("change_note", "").strip() or None

    try:
        with rls_session(sf, _ctx()) as session:
            summary = create_secret_from_yaml(
                session,
                crypto,
                yaml_text=yaml_text,
                actor_id=_ctx().subject_id,
                dry_run=dry_run,
                change_note=change_note,
            )
            _audit(
                "yaml_dry_run" if dry_run else "create",
                "secrets",
                resource_id=str(summary.node_id) if summary.node_id else None,
                resource_path=summary.full_path,
                details={
                    "source": "yaml",
                    "secret_type": summary.secret_type,
                    "expires_at": summary.expires_at,
                    "label_count": summary.label_count,
                },
            )
            if dry_run:
                return render_template("partials/secret_yaml_feedback.html", create_summary=summary)

            assert summary.node_id is not None
            flash(f"Secret '{summary.full_path}' created and encrypted from YAML.", "success")
            return _htmx_redirect(url_for("web.node_detail", node_id=summary.node_id))
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit(
            "yaml_dry_run" if dry_run else "create",
            "secrets",
            status="deny" if isinstance(exc, PermissionDeniedError) or status_code == 403 else "error",
            details={"source": "yaml", "error": msg},
        )
        if dry_run or _is_htmx():
            return render_template("partials/secret_yaml_feedback.html", error_message=msg), status_code
        flash(msg, "error")
        return redirect(url_for("web.index"))


@web_bp.route("/secrets/<uuid:node_id>/update", methods=["POST"])
def update_secret_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    change_note = request.form.get("change_note", "").strip() or None

    clear_expiry = request.form.get("clear_expiry") in {"1", "true", "on"}
    raw_expires = request.form.get("expires_at", "").strip()

    try:
        raw_payload = _extract_secret_form_payload(request.form)
        expires_at = None if clear_expiry else parse_expiry_input(raw_expires)
        has_meta, custom_metadata = _extract_metadata_form(request.form)
        with rls_session(sf, _ctx()) as session:
            existing_sec = session.get(Secret, node_id)
            old_meta = dict(existing_sec.custom_metadata or {}) if existing_sec else {}
            sv = update_secret_value(
                session,
                crypto,
                node_id=node_id,
                raw_payload=raw_payload,
                updated_by=_ctx().subject_id,
                preserve_blank_secrets=True,
                expires_at=expires_at,
                update_expiry=bool(raw_expires) and not clear_expiry,
                clear_expiry=clear_expiry,
                change_note=change_note,
                custom_metadata=custom_metadata,
                update_metadata=has_meta,
            )
            node = session.get(Node, node_id)
            effective_exp = node.secret.expires_at if (node and node.secret) else None
            audit_details: dict[str, Any] = {
                "version": sv.version,
                "expires_at": effective_exp.isoformat() if effective_exp else None,
                "change_note": change_note,
            }
            if has_meta:
                meta_diff = diff_custom_metadata(old_meta, custom_metadata)
                if has_metadata_diff(meta_diff):
                    audit_details["metadata_diff"] = meta_diff
            _audit(
                "update",
                "secrets",
                resource_id=str(node_id),
                resource_path=node.full_path if node else None,
                details=audit_details,
            )
            flash(f"Saved new secret version v{sv.version}.", "success")
            return _htmx_redirect(url_for("web.node_detail", node_id=node_id))
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit("update", "secrets", resource_id=str(node_id), status="deny" if status_code == 403 else "error", details={"error": msg})
        return _htmx_or_flash_error(msg, url_for("web.node_detail", node_id=node_id) + "#edit", status_code=status_code)


@web_bp.route("/secrets/<uuid:node_id>/expiry", methods=["POST"])
def update_secret_expiry_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    clear_expiry = request.form.get("clear_expiry") in {"1", "true", "on"}
    raw_expires = request.form.get("expires_at", "").strip()

    try:
        new_expires_at = None if (clear_expiry or not raw_expires) else parse_expiry_input(raw_expires)
        with rls_session(sf, _ctx()) as session:
            node, old_expires_at = update_secret_expiry(
                session,
                node_id=node_id,
                expires_at=new_expires_at,
            )
            _audit(
                "update_expiry",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={
                    "old_expires_at": old_expires_at.isoformat() if old_expires_at else None,
                    "new_expires_at": new_expires_at.isoformat() if new_expires_at else None,
                },
            )
            if new_expires_at:
                flash(
                    f"Updated expiry for '{node.full_path}' to {new_expires_at.strftime('%Y-%m-%d %H:%M UTC')}.",
                    "success",
                )
            else:
                flash(f"Cleared expiry date for '{node.full_path}'.", "success")
            return _htmx_redirect(url_for("web.node_detail", node_id=node_id))
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit(
            "update_expiry",
            "secrets",
            resource_id=str(node_id),
            status="deny" if isinstance(exc, PermissionDeniedError) else "error",
            details={"error": msg},
        )
        return _htmx_or_flash_error(msg, url_for("web.node_detail", node_id=node_id), status_code=status_code)


@web_bp.route("/secrets/<uuid:node_id>/metadata", methods=["POST"])
def update_secret_metadata_route(node_id: uuid.UUID):
    """Update secret KV metadata labels in-place without creating a new encrypted version."""
    sf = current_app.extensions["corvus_session_factory"]
    try:
        new_meta = parse_metadata_form_json(request.form.get("custom_metadata_json"))
        with rls_session(sf, _ctx()) as session:
            node, old_meta = update_secret_metadata(
                session,
                node_id=node_id,
                custom_metadata=new_meta,
            )
            diff = diff_custom_metadata(old_meta, new_meta)
            _audit(
                "update_metadata",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={
                    "added": diff["added"],
                    "updated": diff["updated"],
                    "removed": diff["removed"],
                    "count": len(new_meta),
                },
            )
            if has_metadata_diff(diff):
                flash(
                    f"Updated metadata labels for '{node.full_path}' ({len(new_meta)} label(s)).",
                    "success",
                )
            else:
                flash(f"No metadata label changes for '{node.full_path}'.", "success")
            return _htmx_redirect(url_for("web.node_detail", node_id=node_id))
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit(
            "update_metadata",
            "secrets",
            resource_id=str(node_id),
            status="deny" if isinstance(exc, PermissionDeniedError) else "error",
            details={"error": msg},
        )
        return _htmx_or_flash_error(msg, url_for("web.node_detail", node_id=node_id), status_code=status_code)


@web_bp.route("/secrets/<uuid:node_id>/yaml/unredact", methods=["POST"])
def unredact_secret_yaml_route(node_id: uuid.UUID):
    """Audited HTMX endpoint returning the Secret CRD YAML editor with decrypted plaintext values."""
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    timeout = get_runtime_settings(
        current_app.extensions["corvus_engine"],
        current_app.extensions["corvus_config"],
    ).reveal_timeout_seconds
    try:
        with rls_session(sf, _ctx()) as session:
            node, sec, sv, payload = decrypt_secret_version(session, crypto, node_id=node_id)
            unredacted = export_secret_unredacted_yaml(node, sec, payload)
            redacted = export_secret_redacted_yaml(node, sec)
            perms = SimpleNamespace(
                reveal=True,
                update=has_permission(session, node.ancestor_ltree, "secrets", "update"),
                delete=has_permission(session, node.ancestor_ltree, "secrets", "delete"),
            )
            _audit(
                "reveal_secret",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"purpose": "yaml_unredact", "version": sv.version},
            )
            return render_template(
                "partials/secret_yaml_panel.html",
                selected_node=node,
                secret=sec,
                perms=perms,
                yaml_content=unredacted,
                redacted_yaml=redacted,
                is_unredacted=True,
                timeout=timeout,
            )
    except CorvusError as exc:
        _audit(
            "reveal_secret",
            "secrets",
            resource_id=str(node_id),
            status="deny" if exc.status_code == 403 else "error",
            details={"purpose": "yaml_unredact", "reason": exc.message},
        )
        return render_template("partials/secret_yaml_feedback.html", error_message=exc.message), exc.status_code


@web_bp.route("/secrets/<uuid:node_id>/yaml/redact", methods=["POST"])
def redact_secret_yaml_route(node_id: uuid.UUID):
    """HTMX endpoint restoring the Secret CRD YAML editor back to redacted mode (zero decryption)."""
    sf = current_app.extensions["corvus_session_factory"]
    timeout = get_runtime_settings(
        current_app.extensions["corvus_engine"],
        current_app.extensions["corvus_config"],
    ).reveal_timeout_seconds
    try:
        with rls_session(sf, _ctx()) as session:
            node = session.scalar(
                select(Node)
                .options(joinedload(Node.secret).joinedload(Secret.secret_type))
                .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
            )
            if not node or not node.secret:
                raise NotFoundError("Secret not found")
            redacted = export_secret_redacted_yaml(node, node.secret)
            perms = SimpleNamespace(
                reveal=has_permission(session, node.ancestor_ltree, "secrets", "read_secret_value"),
                update=has_permission(session, node.ancestor_ltree, "secrets", "update"),
                delete=has_permission(session, node.ancestor_ltree, "secrets", "delete"),
            )
            return render_template(
                "partials/secret_yaml_panel.html",
                selected_node=node,
                secret=node.secret,
                perms=perms,
                yaml_content=redacted,
                redacted_yaml=redacted,
                is_unredacted=False,
                timeout=timeout,
            )
    except CorvusError as exc:
        return render_template("partials/secret_yaml_feedback.html", error_message=exc.message), exc.status_code


@web_bp.route("/secrets/<uuid:node_id>/yaml/apply", methods=["POST"])
def apply_secret_yaml_route(node_id: uuid.UUID):
    """Dry-run or apply edited single-Secret CRD YAML under PostgreSQL RLS."""
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    yaml_text = request.form.get("yaml_text", "")
    mode = (request.form.get("mode") or "apply").strip().lower()
    dry_run = mode == "dry_run"

    try:
        with rls_session(sf, _ctx()) as session:
            summary = apply_secret_yaml(
                session,
                crypto,
                node_id=node_id,
                yaml_text=yaml_text,
                actor_id=_ctx().subject_id,
                dry_run=dry_run,
            )
            audit_details: dict[str, Any] = {
                "source": "yaml",
                "changed_fields": summary.changed_fields,
                "preserved_secret_fields": summary.preserved_secret_fields,
                "expiry_changed": summary.expiry_changed,
                "metadata_changed": summary.metadata_changed,
            }
            if summary.metadata_changed:
                audit_details["metadata_diff"] = summary.metadata_diff
            if summary.new_version is not None:
                audit_details["version"] = summary.new_version
            if summary.renamed_to is not None:
                audit_details["renamed_from"] = summary.renamed_from
                audit_details["renamed_to"] = summary.renamed_to

            _audit(
                "yaml_dry_run" if dry_run else "update",
                "secrets",
                resource_id=str(node_id),
                resource_path=summary.final_path,
                details=audit_details,
            )

            if dry_run:
                return render_template("partials/secret_yaml_feedback.html", summary=summary)

            parts: list[str] = []
            if summary.renamed_to:
                parts.append(f"renamed to '{summary.renamed_to}'")
            if summary.new_version is not None:
                parts.append(f"saved as v{summary.new_version}")
            if summary.expiry_changed:
                parts.append("updated expiry" if summary.new_expires_at else "cleared expiry")
            if summary.metadata_changed:
                parts.append("updated metadata labels")
            if parts:
                flash("Applied Secret YAML: " + ", ".join(parts) + ".", "success")
            else:
                flash("Secret YAML validated with no changes.", "success")
            return _htmx_redirect(url_for("web.node_detail", node_id=node_id) + "#yaml")
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit(
            "yaml_dry_run" if dry_run else "update",
            "secrets",
            resource_id=str(node_id),
            status="deny" if isinstance(exc, PermissionDeniedError) else "error",
            details={"source": "yaml", "error": msg},
        )
        if dry_run or _is_htmx():
            return render_template("partials/secret_yaml_feedback.html", error_message=msg), status_code
        flash(msg, "error")
        return redirect(url_for("web.node_detail", node_id=node_id))


@web_bp.route("/nodes/<uuid:node_id>/edit-form", methods=["POST"])
def preload_secret_edit_form(node_id: uuid.UUID):
    """Audited HTMX endpoint pre-filling all current decrypted fields into the Edit & Save form."""
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    try:
        with rls_session(sf, _ctx()) as session:
            node, sec, sv, payload = decrypt_secret_version(session, crypto, node_id=node_id)
            schema = SecretTypeSchemaSpec.model_validate(sec.secret_type.schema_spec)
            _audit(
                "reveal_secret",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"purpose": "edit_preload", "version": sv.version},
            )
            return render_template(
                "partials/secret_type_fields.html",
                schema=schema,
                values=payload,
                kv_keys=sorted(payload.keys()) if schema.inputs.allow_extra_fields else [],
                is_edit=True,
                show_plain_secrets=True,
                field_id_prefix="edit_",
                fields_grid_mode=True,
            )
    except CorvusError as exc:
        _audit(
            "reveal_secret",
            "secrets",
            resource_id=str(node_id),
            status="deny",
            details={"purpose": "edit_preload", "reason": exc.message},
        )
        return _htmx_form_error(exc.message, status_code=exc.status_code)


@web_bp.route("/secrets/<uuid:node_id>/versions/<int:version>/inspect", methods=["POST"])
def inspect_secret_version_route(node_id: uuid.UUID, version: int):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    try:
        with rls_session(sf, _ctx()) as session:
            node, _sec, sv, payload = decrypt_secret_version(
                session, crypto, node_id=node_id, version=version
            )
            _audit(
                "reveal_secret",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"purpose": "version_inspect", "version": sv.version},
            )
            return render_template(
                "partials/version_inspect.html",
                node_id=node.id,
                version=sv.version,
                payload=payload,
                timeout=get_runtime_settings(
                    current_app.extensions["corvus_engine"],
                    current_app.extensions["corvus_config"],
                ).reveal_timeout_seconds,
            )
    except CorvusError as exc:
        return _htmx_form_error(exc.message, status_code=exc.status_code)


@web_bp.route("/secrets/<uuid:node_id>/versions/<int:version>/diff", methods=["POST"])
def diff_secret_version_route(node_id: uuid.UUID, version: int):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    reveal_secrets = request.form.get("reveal") in {"1", "true", "on"}
    try:
        with rls_session(sf, _ctx()) as session:
            diff_data = diff_secret_versions(
                session,
                crypto,
                node_id=node_id,
                source_version=version,
                reveal_secrets=reveal_secrets,
            )
            _audit(
                "reveal_secret",
                "secrets",
                resource_id=str(diff_data["node"].id),
                resource_path=diff_data["node"].full_path,
                details={
                    "purpose": "version_diff_reveal" if reveal_secrets else "version_diff",
                    "source_version": diff_data["source_sv"].version,
                    "target_version": diff_data["target_sv"].version,
                },
            )
            return render_template(
                "partials/version_diff.html",
                node_id=diff_data["node"].id,
                diff=diff_data,
                timeout=get_runtime_settings(
                    current_app.extensions["corvus_engine"],
                    current_app.extensions["corvus_config"],
                ).reveal_timeout_seconds,
            )
    except CorvusError as exc:
        return _htmx_form_error(exc.message, status_code=exc.status_code)


@web_bp.route("/secrets/<uuid:node_id>/versions/<int:version>/restore", methods=["POST"])
def restore_secret_version_route(node_id: uuid.UUID, version: int):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    change_note = request.form.get("change_note", "").strip() or None
    target_url = url_for("web.node_detail", node_id=node_id) + "#versions"
    try:
        with rls_session(sf, _ctx()) as session:
            sv = restore_secret_version(
                session,
                crypto,
                node_id=node_id,
                source_version=version,
                updated_by=_ctx().subject_id,
                change_note=change_note,
            )
            node = session.get(Node, node_id)
            _audit(
                "update",
                "secrets",
                resource_id=str(node_id),
                resource_path=node.full_path if node else None,
                details={
                    "restored_from_version": version,
                    "new_version": sv.version,
                    "change_note": sv.change_note,
                },
            )
            flash(f"Restored v{version} as new active version v{sv.version}.", "success")
            return _htmx_redirect(target_url)
    except CorvusError as exc:
        return _htmx_or_flash_error(exc.message, target_url, status_code=exc.status_code)


@web_bp.route("/nodes/<uuid:node_id>/reveal/<field_id>", methods=["POST"])
def reveal_secret_field(node_id: uuid.UUID, field_id: str):
    sf = current_app.extensions["corvus_session_factory"]
    crypto = current_app.extensions["corvus_crypto"]
    version_raw = request.form.get("version") or request.args.get("version")
    version_int = int(version_raw) if version_raw else None

    try:
        with rls_session(sf, _ctx()) as session:
            node, _sec, sv, payload = decrypt_secret_version(
                session, crypto, node_id=node_id, version=version_int
            )
            value = payload.get(field_id, "")
            _audit(
                "reveal_secret",
                "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"field_id": field_id, "version": sv.version},
            )
            return render_template(
                "partials/revealed_field.html",
                node_id=node.id,
                field_id=field_id,
                value=str(value),
                version=sv.version,
                timeout=get_runtime_settings(
                    current_app.extensions["corvus_engine"],
                    current_app.extensions["corvus_config"],
                ).reveal_timeout_seconds,
            )
    except CorvusError as exc:
        _audit(
            "reveal_secret",
            "secrets",
            resource_id=str(node_id),
            status="deny",
            details={"field_id": field_id, "reason": exc.message},
        )
        return _htmx_form_error(exc.message, status_code=exc.status_code)
