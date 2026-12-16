from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from corvus.crd.exporters import SECRET_REDACTED_SENTINEL
from corvus.crd.models import API_VERSION
from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.models import Node, Secret, SecretType, SecretVersion
from corvus.secrets.expiry import parse_expiry_input
from corvus.secrets.metadata import (
    diff_custom_metadata,
    has_metadata_diff,
    validate_custom_metadata,
)
from corvus.secrets.schemas import SecretTypeSchemaSpec, validate_secret_payload
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    create_secret,
    has_permission,
    normalize_path,
    rename_or_move_node,
    update_secret_expiry,
    update_secret_metadata,
    update_secret_value,
    validate_node_name,
)


@dataclass
class SecretYamlApplySummary:
    dry_run: bool
    node_id: uuid.UUID
    final_path: str
    renamed_from: str | None = None
    renamed_to: str | None = None
    expiry_changed: bool = False
    old_expires_at: str | None = None
    new_expires_at: str | None = None
    metadata_changed: bool = False
    metadata_diff: dict[str, Any] = field(default_factory=lambda: {"added": {}, "updated": {}, "removed": {}})
    new_version: int | None = None
    changed_fields: list[str] = field(default_factory=list)
    preserved_secret_fields: list[str] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(self.renamed_to or self.expiry_changed or self.metadata_changed or self.changed_fields)


@dataclass
class SecretYamlCreateSummary:
    dry_run: bool
    node_id: uuid.UUID | None
    full_path: str
    secret_type: str
    expires_at: str | None = None
    label_count: int = 0
    field_ids: list[str] = field(default_factory=list)


def _parse_single_secret_doc(yaml_text: str) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        docs = [d for d in yaml.safe_load_all(yaml_text) if d is not None]
    except yaml.YAMLError as exc:
        raise CorvusError(f"Invalid YAML syntax: {exc}") from exc

    if len(docs) != 1 or not isinstance(docs[0], dict):
        raise CorvusError("Expected a single YAML document with kind: Secret")

    doc = docs[0]
    if doc.get("apiVersion") != API_VERSION:
        raise CorvusError(f"Unsupported apiVersion '{doc.get('apiVersion')}'; expected '{API_VERSION}'")
    if doc.get("kind") != "Secret":
        raise CorvusError(f"Expected kind 'Secret', got '{doc.get('kind')}'")

    metadata = doc.get("metadata") or {}
    if not isinstance(metadata, dict):
        raise CorvusError("metadata must be a mapping")

    spec = doc.get("spec")
    if not isinstance(spec, dict):
        raise CorvusError("spec must be a mapping")

    return metadata, spec


def _parse_optional_expires_at(raw_exp: Any) -> datetime | None:
    if raw_exp is None or (isinstance(raw_exp, str) and not raw_exp.strip()):
        return None
    if isinstance(raw_exp, datetime):
        return (
            raw_exp.replace(tzinfo=timezone.utc)
            if raw_exp.tzinfo is None
            else raw_exp.astimezone(timezone.utc)
        )
    try:
        return parse_expiry_input(str(raw_exp))
    except ValueError as exc:
        raise CorvusError(str(exc)) from exc


def create_secret_from_yaml(
    session: Session,
    crypto: EnvelopeCrypto,
    *,
    yaml_text: str,
    actor_id: str,
    dry_run: bool = False,
    change_note: str | None = None,
) -> SecretYamlCreateSummary:
    """Validate and encrypt a new Secret from a single-Secret YAML document under PostgreSQL RLS."""
    metadata, spec = _parse_single_secret_doc(yaml_text)

    raw_path = metadata.get("path")
    raw_name = metadata.get("name")
    raw_dir = metadata.get("directoryPath") or spec.get("directoryPath")

    if raw_path not in (None, ""):
        norm_path = normalize_path(str(raw_path))
        if norm_path == "/":
            raise CorvusError("metadata.path must include a secret name (e.g. /prod/my-secret)")
        parent_prefix, path_name = norm_path.rsplit("/", 1)
        secret_name = validate_node_name(path_name)
        if raw_name not in (None, "") and validate_node_name(str(raw_name)) != secret_name:
            raise CorvusError(
                f"metadata.name '{raw_name}' does not match secret name '{secret_name}' in metadata.path '{norm_path}'"
            )
    elif raw_name not in (None, ""):
        secret_name = validate_node_name(str(raw_name))
        parent_prefix = ""
        if raw_dir not in (None, ""):
            norm_dir = normalize_path(str(raw_dir))
            parent_prefix = "" if norm_dir == "/" else norm_dir
    else:
        raise CorvusError("Secret YAML requires metadata.path (e.g. /prod/my-secret) or metadata.name")

    parent_id: uuid.UUID | None = None
    if parent_prefix:
        parent_dir = session.scalar(
            select(Node).where(
                Node.full_path == parent_prefix,
                Node.node_type == "directory",
                Node.deleted_at.is_(None),
            )
        )
        if not parent_dir:
            raise NotFoundError(f"Parent directory '{parent_prefix}' not found")
        parent_id = parent_dir.id

    spec_type_name = str(spec.get("secretType") or "").strip()
    if not spec_type_name:
        raise CorvusError("spec.secretType is required (e.g. text, account, certificate, ssh-key)")

    secret_type = session.scalar(select(SecretType).where(SecretType.name == spec_type_name))
    if not secret_type:
        raise NotFoundError(f"SecretType '{spec_type_name}' not found")

    schema = SecretTypeSchemaSpec.model_validate(secret_type.schema_spec)
    valid_field_ids = {f.id for f in schema.inputs.fields}

    parsed_labels: dict[str, str] = {}
    if "labels" in metadata and metadata.get("labels") is not None:
        try:
            parsed_labels = validate_custom_metadata(metadata.get("labels"))
        except ValueError as exc:
            raise CorvusError(str(exc)) from exc

    parsed_expires = _parse_optional_expires_at(spec.get("expiresAt")) if "expiresAt" in spec else None

    raw_data = spec.get("data")
    if raw_data is None or not isinstance(raw_data, dict):
        raise CorvusError("spec.data must be a mapping of field IDs to values")

    if not schema.inputs.allow_extra_fields:
        unknown_keys = [k for k in raw_data.keys() if k not in valid_field_ids]
        if unknown_keys:
            raise CorvusError(
                f"Unknown field(s) in spec.data for secretType '{secret_type.name}': {', '.join(sorted(unknown_keys))}"
            )

    payload: dict[str, Any] = {}
    for f in schema.inputs.fields:
        if f.id in raw_data:
            val = raw_data[f.id]
            if isinstance(val, (dict, list)):
                raise CorvusError(f"Field '{f.id}' must be a scalar string value")
            str_val = "" if val is None else str(val)
            if f.secret and str_val == SECRET_REDACTED_SENTINEL:
                raise CorvusError(
                    f"Cannot create a secret with '{SECRET_REDACTED_SENTINEL}' placeholder for '{f.id}'; provide a plaintext value."
                )
            payload[f.id] = str_val

    if schema.inputs.allow_extra_fields:
        for k, val in raw_data.items():
            if k in valid_field_ids:
                continue
            if isinstance(val, (dict, list)):
                raise CorvusError(f"Key '{k}' must be a scalar string value")
            str_val = "" if val is None else ("true" if val is True else ("false" if val is False else str(val)))
            if str_val == SECRET_REDACTED_SENTINEL:
                raise CorvusError(
                    f"Cannot create a secret with '{SECRET_REDACTED_SENTINEL}' placeholder for '{k}'; provide a plaintext value."
                )
            payload[k] = str_val

    full_path = f"{parent_prefix}/{secret_name}" if parent_prefix else f"/{secret_name}"
    provided_fields = [k for k in payload.keys() if payload.get(k) != ""]

    if dry_run:
        nested = session.begin_nested()
        try:
            node = create_secret(
                session,
                crypto,
                name=secret_name,
                parent_id=parent_id,
                secret_type_id=secret_type.id,
                raw_payload=payload,
                created_by=actor_id,
                expires_at=parsed_expires,
                change_note=change_note or "Created via Secret YAML",
                custom_metadata=parsed_labels,
            )
            eff_exp = node.secret.expires_at.isoformat() if (node.secret and node.secret.expires_at) else None
            return SecretYamlCreateSummary(
                dry_run=True,
                node_id=None,
                full_path=node.full_path,
                secret_type=secret_type.name,
                expires_at=eff_exp,
                label_count=len(parsed_labels),
                field_ids=provided_fields,
            )
        finally:
            nested.rollback()

    node = create_secret(
        session,
        crypto,
        name=secret_name,
        parent_id=parent_id,
        secret_type_id=secret_type.id,
        raw_payload=payload,
        created_by=actor_id,
        expires_at=parsed_expires,
        change_note=change_note or "Created via Secret YAML",
        custom_metadata=parsed_labels,
    )
    eff_exp = node.secret.expires_at.isoformat() if (node.secret and node.secret.expires_at) else None
    return SecretYamlCreateSummary(
        dry_run=False,
        node_id=node.id,
        full_path=full_path,
        secret_type=secret_type.name,
        expires_at=eff_exp,
        label_count=len(parsed_labels),
        field_ids=provided_fields,
    )


def apply_secret_yaml(
    session: Session,
    crypto: EnvelopeCrypto,
    *,
    node_id: uuid.UUID,
    yaml_text: str,
    actor_id: str,
    dry_run: bool = False,
    change_note: str | None = None,
) -> SecretYamlApplySummary:
    """Validate and apply an edited single-Secret CRD YAML document under PostgreSQL RLS."""
    metadata, spec = _parse_single_secret_doc(yaml_text)

    node = session.scalar(
        select(Node)
        .options(joinedload(Node.secret).joinedload(Secret.secret_type))
        .where(Node.id == node_id, Node.node_type == "secret", Node.deleted_at.is_(None))
    )
    if not node or not node.secret:
        raise NotFoundError("Secret not found")

    if not has_permission(session, node.ancestor_ltree, "secrets", "update"):
        raise PermissionDeniedError("Not permitted to update this secret")

    sec = node.secret
    secret_type = sec.secret_type
    schema = SecretTypeSchemaSpec.model_validate(secret_type.schema_spec)

    spec_type = spec.get("secretType")
    if spec_type is not None and str(spec_type).strip() != secret_type.name:
        raise CorvusError(
            f"Cannot change spec.secretType from '{secret_type.name}' to '{spec_type}' via YAML edit"
        )

    raw_name = metadata.get("name")
    target_name = validate_node_name(str(raw_name)) if raw_name not in (None, "") else node.name
    current_parent_prefix = node.full_path.rsplit("/", 1)[0]
    raw_path = metadata.get("path")
    if raw_path not in (None, ""):
        norm_path = normalize_path(str(raw_path))
        submitted_parent = norm_path.rsplit("/", 1)[0]
        if submitted_parent != current_parent_prefix:
            raise CorvusError(
                "Moving a secret to a different directory is not supported in YAML edit; use Actions -> Rename / move."
            )
    renamed_from = node.name if target_name != node.name else None
    renamed_to = target_name if target_name != node.name else None

    has_labels_key = "labels" in metadata
    old_labels = dict(sec.custom_metadata or {})
    parsed_labels: dict[str, str] = old_labels
    if has_labels_key:
        try:
            parsed_labels = validate_custom_metadata(metadata.get("labels"))
        except ValueError as exc:
            raise CorvusError(str(exc)) from exc
    metadata_diff = diff_custom_metadata(old_labels, parsed_labels) if has_labels_key else {
        "added": {},
        "updated": {},
        "removed": {},
    }
    metadata_changed = has_labels_key and has_metadata_diff(metadata_diff)

    has_expires_key = "expiresAt" in spec
    old_expires_at = sec.expires_at
    parsed_expires: datetime | None = old_expires_at
    if has_expires_key:
        parsed_expires = _parse_optional_expires_at(spec.get("expiresAt"))
    expiry_changed = has_expires_key and (parsed_expires != old_expires_at)

    raw_data = spec.get("data")
    if raw_data is not None and not isinstance(raw_data, dict):
        raise CorvusError("spec.data must be a mapping of field IDs to values")

    valid_field_ids = {f.id for f in schema.inputs.fields}

    prev_payload: dict[str, Any] | None = None
    prev_sv = session.scalar(
        select(SecretVersion).where(
            SecretVersion.node_id == node.id,
            SecretVersion.version == sec.current_version,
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

    preserved_secret_fields: list[str] = []
    changed_fields: list[str] = []
    merged_payload: dict[str, Any] = {}

    if raw_data is not None:
        if not schema.inputs.allow_extra_fields:
            unknown_keys = [k for k in raw_data.keys() if k not in valid_field_ids]
            if unknown_keys:
                raise CorvusError(
                    f"Unknown field(s) in spec.data for secretType '{secret_type.name}': {', '.join(sorted(unknown_keys))}"
                )

        for f in schema.inputs.fields:
            fid = f.id
            if fid in raw_data:
                val = raw_data[fid]
                if isinstance(val, (dict, list)):
                    raise CorvusError(f"Field '{fid}' must be a scalar string value")
                str_val = "" if val is None else str(val)
                if f.secret and str_val == SECRET_REDACTED_SENTINEL:
                    if prev_payload is None:
                        raise CorvusError(
                            f"Cannot preserve '{SECRET_REDACTED_SENTINEL}' for '{fid}' "
                            "without secrets:read_secret_value permission; provide an explicit value."
                        )
                    merged_payload[fid] = prev_payload.get(fid, "")
                    preserved_secret_fields.append(fid)
                else:
                    merged_payload[fid] = str_val
            else:
                if f.secret and prev_payload is not None and fid in prev_payload:
                    merged_payload[fid] = prev_payload[fid]
                    preserved_secret_fields.append(fid)
                elif not f.secret:
                    merged_payload[fid] = (sec.non_sensitive_meta or {}).get(f"field_{fid}", "")

        if schema.inputs.allow_extra_fields:
            for k, val in raw_data.items():
                if k in valid_field_ids:
                    continue
                if isinstance(val, (dict, list)):
                    raise CorvusError(f"Key '{k}' must be a scalar string value")
                str_val = "" if val is None else ("true" if val is True else ("false" if val is False else str(val)))
                if str_val == SECRET_REDACTED_SENTINEL:
                    if prev_payload is None:
                        raise CorvusError(
                            f"Cannot preserve '{SECRET_REDACTED_SENTINEL}' for '{k}' "
                            "without secrets:read_secret_value permission; provide an explicit value."
                        )
                    if k not in prev_payload:
                        raise CorvusError(
                            f"Cannot preserve '{SECRET_REDACTED_SENTINEL}' for unknown key '{k}'; provide a plaintext value."
                        )
                    merged_payload[k] = prev_payload[k]
                    preserved_secret_fields.append(k)
                else:
                    merged_payload[k] = str_val

        try:
            cleaned_payload = validate_secret_payload(secret_type.schema_spec, merged_payload)
        except ValueError as exc:
            raise CorvusError(str(exc)) from exc

        all_compare_keys = list(dict.fromkeys(
            [f.id for f in schema.inputs.fields]
            + sorted(cleaned_payload.keys())
            + (sorted(prev_payload.keys()) if prev_payload is not None else [])
        ))
        for fid in all_compare_keys:
            in_new = fid in cleaned_payload
            new_v = cleaned_payload.get(fid, "")
            if prev_payload is not None:
                in_old = fid in prev_payload
                old_v = prev_payload.get(fid, "")
                if in_new != in_old or new_v != old_v:
                    changed_fields.append(fid)
            else:
                if fid in raw_data and fid not in preserved_secret_fields:
                    changed_fields.append(fid)
    else:
        cleaned_payload = None

    summary = SecretYamlApplySummary(
        dry_run=dry_run,
        node_id=node.id,
        final_path=f"{current_parent_prefix}/{target_name}" if current_parent_prefix else f"/{target_name}",
        renamed_from=renamed_from,
        renamed_to=renamed_to,
        expiry_changed=expiry_changed,
        old_expires_at=old_expires_at.isoformat() if old_expires_at else None,
        new_expires_at=parsed_expires.isoformat() if parsed_expires else None,
        metadata_changed=metadata_changed,
        metadata_diff=metadata_diff,
        changed_fields=changed_fields,
        preserved_secret_fields=preserved_secret_fields,
    )

    def _execute() -> None:
        if renamed_to is not None:
            updated_node = rename_or_move_node(session, node_id=node.id, new_name=renamed_to)
            summary.final_path = updated_node.full_path

        if changed_fields and cleaned_payload is not None:
            sv = update_secret_value(
                session,
                crypto,
                node_id=node.id,
                raw_payload=cleaned_payload,
                updated_by=actor_id,
                preserve_blank_secrets=False,
                expires_at=parsed_expires,
                update_expiry=expiry_changed and parsed_expires is not None,
                clear_expiry=expiry_changed and parsed_expires is None,
                change_note=change_note or "Updated via CRD YAML",
                custom_metadata=parsed_labels,
                update_metadata=metadata_changed,
            )
            summary.new_version = sv.version
            if node.secret and node.secret.expires_at != old_expires_at:
                summary.expiry_changed = True
                summary.new_expires_at = (
                    node.secret.expires_at.isoformat() if node.secret.expires_at else None
                )
        else:
            if expiry_changed:
                update_secret_expiry(session, node_id=node.id, expires_at=parsed_expires)
            if metadata_changed:
                update_secret_metadata(session, node_id=node.id, custom_metadata=parsed_labels)

    if dry_run:
        nested = session.begin_nested()
        try:
            _execute()
        finally:
            nested.rollback()
        return summary

    _execute()
    return summary
