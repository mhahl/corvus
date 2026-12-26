from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.models import Node, Secret, SecretType, SecretVersion, node_uuid_to_ltree_label
from corvus.metrics.registry import record_secret_operation
from corvus.secrets.errors import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    has_permission,
    record_node_access,
    validate_node_name,
)
from corvus.secrets.expiry import extract_cert_not_after
from corvus.secrets.inspectors import extract_non_sensitive_metadata
from corvus.secrets.metadata import validate_custom_metadata
from corvus.secrets.schemas import SecretTypeSchemaSpec, validate_secret_payload


def create_secret(
    session: Session,
    crypto: EnvelopeCrypto,
    *,
    name: str,
    parent_id: uuid.UUID | None,
    secret_type_id: uuid.UUID,
    raw_payload: dict[str, Any],
    created_by: str,
    expires_at: datetime | None = None,
    change_note: str | None = None,
    custom_metadata: dict[str, Any] | None = None,
) -> Node:
    clean_name = validate_node_name(name)
    secret_type = session.get(SecretType, secret_type_id)
    if not secret_type:
        raise NotFoundError("Secret type not found")

    cleaned_payload = validate_secret_payload(secret_type.schema_spec, raw_payload)
    clean_custom_meta = validate_custom_metadata(custom_metadata)

    node_id = uuid.uuid4()
    label = node_uuid_to_ltree_label(node_id)

    if parent_id is not None:
        parent = session.get(Node, parent_id)
        if not parent or parent.deleted_at is not None or parent.node_type != "directory":
            raise NotFoundError("Parent directory not found")
        full_path = f"{parent.full_path.rstrip('/')}/{clean_name}"
        ancestor_ltree = f"{parent.ancestor_ltree}.{label}"
    else:
        full_path = f"/{clean_name}"
        ancestor_ltree = label

    if not has_permission(session, ancestor_ltree, "secrets", "create"):
        record_secret_operation(action="create", result="denied")
        raise PermissionDeniedError(f"Not permitted to create secret at {full_path}")

    existing = session.scalar(
        select(Node).where(Node.full_path == full_path, Node.deleted_at.is_(None))
    )
    if existing:
        raise CorvusError(f"A node already exists at '{full_path}'", status_code=409)

    meta = extract_non_sensitive_metadata(secret_type.name, secret_type.schema_spec, cleaned_payload)
    blob = crypto.encrypt_secret(
        cleaned_payload,
        node_id=node_id,
        secret_type_id=secret_type.id,
        version=1,
    )

    effective_expires_at = expires_at if expires_at is not None else extract_cert_not_after(meta)

    now = datetime.now(timezone.utc)
    node = Node(
        id=node_id,
        parent_id=parent_id,
        name=clean_name,
        node_type="secret",
        full_path=full_path,
        ancestor_ltree=ancestor_ltree,
        created_by=created_by,
        created_at=now,
        updated_at=now,
    )
    secret = Secret(
        node_id=node_id,
        secret_type_id=secret_type.id,
        current_version=1,
        non_sensitive_meta=meta,
        custom_metadata=clean_custom_meta,
        expires_at=effective_expires_at,
    )
    clean_note = change_note.strip()[:500] if change_note and change_note.strip() else None
    version = SecretVersion(
        node_id=node_id,
        version=1,
        encrypted_payload=blob.encrypted_payload,
        wrapped_dek=blob.wrapped_dek,
        key_version=blob.key_version,
        change_note=clean_note,
        created_by=created_by,
        created_at=now,
    )
    session.add_all([node, secret, version])
    session.flush()
    record_secret_operation(action="create", result="ok")
    return node


def update_secret_value(
    session: Session,
    crypto: EnvelopeCrypto,
    *,
    node_id: uuid.UUID,
    raw_payload: dict[str, Any],
    updated_by: str,
    preserve_blank_secrets: bool = False,
    expires_at: datetime | None = None,
    update_expiry: bool = False,
    clear_expiry: bool = False,
    change_note: str | None = None,
    custom_metadata: dict[str, Any] | None = None,
    update_metadata: bool = False,
) -> SecretVersion:
    node = session.scalar(
        select(Node)
        .options(joinedload(Node.secret).joinedload(Secret.secret_type))
        .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
    )
    if not node or not node.secret:
        record_secret_operation(action="update", result="not_found")
        raise NotFoundError("Secret not found")

    if not has_permission(session, node.ancestor_ltree, "secrets", "update"):
        record_secret_operation(action="update", result="denied")
        raise PermissionDeniedError("Not permitted to update this secret")

    secret_type = node.secret.secret_type
    merged_payload = dict(raw_payload)

    if preserve_blank_secrets:
        schema = SecretTypeSchemaSpec.model_validate(secret_type.schema_spec)
        secret_ids = schema.secret_field_ids()
        blank_secret_ids = [
            fid for fid in secret_ids if merged_payload.get(fid) in (None, "")
        ]
        if schema.inputs.allow_extra_fields:
            static_ids = {f.id for f in schema.inputs.fields}
            for k, v in merged_payload.items():
                if k not in static_ids and v in (None, ""):
                    blank_secret_ids.append(k)
        if blank_secret_ids:
            prev_sv = session.scalar(
                select(SecretVersion).where(
                    SecretVersion.node_id == node.id,
                    SecretVersion.version == node.secret.current_version,
                )
            )
            if prev_sv is not None:
                prev_payload = crypto.decrypt_secret(
                    prev_sv.encrypted_payload,
                    prev_sv.wrapped_dek,
                    prev_sv.key_version,
                    node_id=node.id,
                    secret_type_id=secret_type.id,
                    version=prev_sv.version,
                )
                for fid in blank_secret_ids:
                    if fid in prev_payload:
                        merged_payload[fid] = prev_payload[fid]

    cleaned_payload = validate_secret_payload(secret_type.schema_spec, merged_payload)
    clean_custom_meta = validate_custom_metadata(custom_metadata) if update_metadata else None
    next_version = node.secret.current_version + 1

    blob = crypto.encrypt_secret(
        cleaned_payload,
        node_id=node.id,
        secret_type_id=secret_type.id,
        version=next_version,
    )
    prev_cert_not_after = extract_cert_not_after(node.secret.non_sensitive_meta)
    meta = extract_non_sensitive_metadata(secret_type.name, secret_type.schema_spec, cleaned_payload)
    new_cert_not_after = extract_cert_not_after(meta)

    now = datetime.now(timezone.utc)
    clean_note = change_note.strip()[:500] if change_note and change_note.strip() else None
    sv = SecretVersion(
        node_id=node.id,
        version=next_version,
        encrypted_payload=blob.encrypted_payload,
        wrapped_dek=blob.wrapped_dek,
        key_version=blob.key_version,
        change_note=clean_note,
        created_by=updated_by,
        created_at=now,
    )
    node.secret.current_version = next_version
    node.secret.non_sensitive_meta = meta
    if update_metadata and clean_custom_meta is not None:
        node.secret.custom_metadata = clean_custom_meta
    if clear_expiry:
        node.secret.expires_at = None
    elif update_expiry and expires_at is not None:
        node.secret.expires_at = expires_at
    elif new_cert_not_after is not None and (
        node.secret.expires_at is None or node.secret.expires_at == prev_cert_not_after
    ):
        node.secret.expires_at = new_cert_not_after
    node.updated_at = now
    session.add(sv)
    session.flush()
    record_secret_operation(action="update", result="ok")
    return sv


def update_secret_value_if_changed(
    session: Session,
    crypto: EnvelopeCrypto,
    *,
    node_id: uuid.UUID,
    raw_payload: dict[str, Any],
    updated_by: str,
    preserve_blank_secrets: bool = False,
    expires_at: datetime | None = None,
    update_expiry: bool = False,
    clear_expiry: bool = False,
    change_note: str | None = None,
    custom_metadata: dict[str, Any] | None = None,
    update_metadata: bool = False,
    skip_unchanged: bool = False,
) -> tuple[SecretVersion, bool]:
    """Update a secret, optionally skipping version creation when payload, labels, and expiry are identical.

    Returns (secret_version, changed). When skip_unchanged=True and the caller lacks
    secrets:read_secret_value (write-only role), gracefully falls back to writing a new version.
    """
    if skip_unchanged:
        node = session.scalar(
            select(Node)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
        )
        if not node or not node.secret:
            raise NotFoundError("Secret not found")
        if not has_permission(session, node.ancestor_ltree, "secrets", "update"):
            raise PermissionDeniedError("Not permitted to update this secret")

        prev_sv = session.scalar(
            select(SecretVersion).where(
                SecretVersion.node_id == node.id,
                SecretVersion.version == node.secret.current_version,
            )
        )
        if prev_sv is not None:
            secret_type = node.secret.secret_type
            prev_payload = crypto.decrypt_secret(
                prev_sv.encrypted_payload,
                prev_sv.wrapped_dek,
                prev_sv.key_version,
                node_id=node.id,
                secret_type_id=secret_type.id,
                version=prev_sv.version,
            )
            candidate_payload = dict(raw_payload)
            if preserve_blank_secrets:
                schema = SecretTypeSchemaSpec.model_validate(secret_type.schema_spec)
                static_ids = {f.id for f in schema.inputs.fields}
                for fid in schema.secret_field_ids():
                    if candidate_payload.get(fid) in (None, "") and fid in prev_payload:
                        candidate_payload[fid] = prev_payload[fid]
                if schema.inputs.allow_extra_fields:
                    for k, v in list(candidate_payload.items()):
                        if k not in static_ids and v in (None, "") and k in prev_payload:
                            candidate_payload[k] = prev_payload[k]

            cleaned_payload = validate_secret_payload(secret_type.schema_spec, candidate_payload)
            clean_custom_meta = (
                validate_custom_metadata(custom_metadata) if update_metadata else None
            )

            prev_cert_not_after = extract_cert_not_after(node.secret.non_sensitive_meta)
            new_meta = extract_non_sensitive_metadata(
                secret_type.name, secret_type.schema_spec, cleaned_payload
            )
            new_cert_not_after = extract_cert_not_after(new_meta)
            target_expires_at = node.secret.expires_at
            if clear_expiry:
                target_expires_at = None
            elif update_expiry and expires_at is not None:
                target_expires_at = expires_at
            elif new_cert_not_after is not None and (
                node.secret.expires_at is None or node.secret.expires_at == prev_cert_not_after
            ):
                target_expires_at = new_cert_not_after

            payload_same = prev_payload == cleaned_payload
            labels_same = (not update_metadata) or (
                dict(node.secret.custom_metadata or {}) == (clean_custom_meta or {})
            )
            expiry_same = target_expires_at == node.secret.expires_at

            if payload_same and labels_same and expiry_same:
                return prev_sv, False

    sv = update_secret_value(
        session,
        crypto,
        node_id=node_id,
        raw_payload=raw_payload,
        updated_by=updated_by,
        preserve_blank_secrets=preserve_blank_secrets,
        expires_at=expires_at,
        update_expiry=update_expiry,
        clear_expiry=clear_expiry,
        change_note=change_note,
        custom_metadata=custom_metadata,
        update_metadata=update_metadata,
    )
    return sv, True


def update_secret_expiry(
    session: Session,
    *,
    node_id: uuid.UUID,
    expires_at: datetime | None,
) -> tuple[Node, datetime | None]:
    """Update or clear a secret's expiry timestamp in-place without creating a new encrypted version."""
    node = session.scalar(
        select(Node)
        .options(joinedload(Node.secret).joinedload(Secret.secret_type))
        .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
    )
    if not node or not node.secret:
        record_secret_operation(action="update", result="not_found")
        raise NotFoundError("Secret not found")

    if not has_permission(session, node.ancestor_ltree, "secrets", "update"):
        record_secret_operation(action="update", result="denied")
        raise PermissionDeniedError("Not permitted to update this secret")

    previous = node.secret.expires_at
    node.secret.expires_at = expires_at
    node.updated_at = datetime.now(timezone.utc)
    session.flush()
    return node, previous


def update_secret_metadata(
    session: Session,
    *,
    node_id: uuid.UUID,
    custom_metadata: dict[str, Any] | None,
) -> tuple[Node, dict[str, str]]:
    """Update a secret's custom KV metadata labels in-place without creating a new encrypted version."""
    node = session.scalar(
        select(Node)
        .options(joinedload(Node.secret).joinedload(Secret.secret_type))
        .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
    )
    if not node or not node.secret:
        record_secret_operation(action="update", result="not_found")
        raise NotFoundError("Secret not found")

    if not has_permission(session, node.ancestor_ltree, "secrets", "update"):
        record_secret_operation(action="update", result="denied")
        raise PermissionDeniedError("Not permitted to update this secret")

    clean_meta = validate_custom_metadata(custom_metadata)
    previous = dict(node.secret.custom_metadata or {})
    node.secret.custom_metadata = clean_meta
    node.updated_at = datetime.now(timezone.utc)
    session.flush()
    return node, previous


def decrypt_secret_version(
    session: Session,
    crypto: EnvelopeCrypto,
    *,
    node_id: uuid.UUID,
    version: int | None = None,
) -> tuple[Node, Secret, SecretVersion, dict[str, Any]]:
    node = session.scalar(
        select(Node)
        .options(joinedload(Node.secret).joinedload(Secret.secret_type))
        .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
    )
    if not node or not node.secret:
        record_secret_operation(action="read_value", result="not_found")
        raise NotFoundError("Secret not found")

    if not has_permission(session, node.ancestor_ltree, "secrets", "read_secret_value"):
        record_secret_operation(action="read_value", result="denied")
        raise PermissionDeniedError("Missing secrets:read_secret_value permission")

    target_version = version or node.secret.current_version
    sv = session.scalar(
        select(SecretVersion).where(
            SecretVersion.node_id == node.id,
            SecretVersion.version == target_version,
        )
    )
    if not sv:
        record_secret_operation(action="read_value", result="not_found")
        raise NotFoundError(f"Secret version v{target_version} not found or inaccessible")

    payload = crypto.decrypt_secret(
        sv.encrypted_payload,
        sv.wrapped_dek,
        sv.key_version,
        node_id=node.id,
        secret_type_id=node.secret.secret_type_id,
        version=sv.version,
    )
    record_node_access(session, node.id)
    record_secret_operation(action="read_value", result="ok")
    return node, node.secret, sv, payload


def restore_secret_version(
    session: Session,
    crypto: EnvelopeCrypto,
    *,
    node_id: uuid.UUID,
    source_version: int,
    updated_by: str,
    change_note: str | None = None,
) -> SecretVersion:
    """Restore an older SecretVersion by creating a new immutable version with its decrypted payload."""
    _node, _sec, _sv, old_payload = decrypt_secret_version(
        session, crypto, node_id=node_id, version=source_version
    )
    sv = update_secret_value(
        session,
        crypto,
        node_id=node_id,
        raw_payload=old_payload,
        updated_by=updated_by,
        preserve_blank_secrets=False,
        change_note=change_note or f"Restored from v{source_version}",
    )
    record_secret_operation(action="restore_version", result="ok")
    return sv


def diff_secret_versions(
    session: Session,
    crypto: EnvelopeCrypto,
    *,
    node_id: uuid.UUID,
    source_version: int,
    target_version: int | None = None,
    reveal_secrets: bool = False,
) -> dict[str, Any]:
    """Compare two versions of a secret under PostgreSQL RLS without leaking secret values unless requested."""
    node, sec, src_sv, src_payload = decrypt_secret_version(
        session, crypto, node_id=node_id, version=source_version
    )
    tgt_ver = target_version if target_version is not None else sec.current_version
    _node2, _sec2, tgt_sv, tgt_payload = decrypt_secret_version(
        session, crypto, node_id=node_id, version=tgt_ver
    )

    schema = SecretTypeSchemaSpec.model_validate(sec.secret_type.schema_spec)
    field_meta = {f.id: f for f in schema.inputs.fields}
    ordered_ids = [f.id for f in schema.inputs.fields]
    for k in list(src_payload.keys()) + list(tgt_payload.keys()):
        if k not in field_meta and k not in ordered_ids:
            ordered_ids.append(k)

    rows: list[dict[str, Any]] = []
    changed_count = 0
    for fid in ordered_ids:
        fspec = field_meta.get(fid)
        is_secret = bool(fspec.secret) if fspec else True
        label = fspec.label if fspec else fid

        in_old = fid in src_payload and src_payload.get(fid) not in (None, "")
        in_new = fid in tgt_payload and tgt_payload.get(fid) not in (None, "")
        old_raw = "" if src_payload.get(fid) is None else str(src_payload.get(fid))
        new_raw = "" if tgt_payload.get(fid) is None else str(tgt_payload.get(fid))

        if not in_old and not in_new:
            status = "unchanged"
        elif not in_old and in_new:
            status = "added"
            changed_count += 1
        elif in_old and not in_new:
            status = "removed"
            changed_count += 1
        elif old_raw != new_raw:
            status = "modified"
            changed_count += 1
        else:
            status = "unchanged"

        if is_secret and not reveal_secrets:
            old_display = "••••••••" if in_old else "-"
            new_display = "••••••••" if in_new else "-"
        else:
            old_display = old_raw if in_old else "-"
            new_display = new_raw if in_new else "-"

        rows.append(
            {
                "id": fid,
                "label": label,
                "is_secret": is_secret,
                "status": status,
                "old_display": old_display,
                "new_display": new_display,
            }
        )

    return {
        "node": node,
        "source_sv": src_sv,
        "target_sv": tgt_sv,
        "rows": rows,
        "changed_count": changed_count,
        "reveal_secrets": reveal_secrets,
    }


def get_masked_secret_fields(
    secret_type: SecretType,
    non_sensitive_meta: dict[str, Any],
) -> list[dict[str, Any]]:
    """Build display field metadata without decrypting secret values."""
    schema = SecretTypeSchemaSpec.model_validate(secret_type.schema_spec)
    result: list[dict[str, Any]] = []
    static_ids: set[str] = set()
    for field in schema.inputs.fields:
        static_ids.add(field.id)
        display_val = None if field.secret else non_sensitive_meta.get(f"field_{field.id}", "")
        result.append(
            {
                "id": field.id,
                "label": field.label,
                "type": field.type,
                "secret": field.secret,
                "multiline": field.multiline,
                "help_text": field.help_text,
                "required": field.id in schema.inputs.required,
                "value": display_val,
            }
        )
    if schema.inputs.allow_extra_fields:
        kv_keys = (non_sensitive_meta or {}).get("kv_keys") or []
        for k in kv_keys:
            if isinstance(k, str) and k not in static_ids:
                result.append(
                    {
                        "id": k,
                        "label": k,
                        "type": "string",
                        "secret": True,
                        "multiline": False,
                        "help_text": "",
                        "required": False,
                        "value": None,
                    }
                )
    return result
