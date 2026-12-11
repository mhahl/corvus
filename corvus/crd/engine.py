from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
import uuid

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from corvus.crd.models import (
    API_VERSION,
    ClusterRoleBindingCRD,
    ClusterRoleCRD,
    DirectoryCRD,
    MachineAccountCRD,
    RoleBindingCRD,
    RoleCRD,
    SecretTypeCRD,
    parse_crd_document,
)
from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.models import MachineAccount, Node, Role, RoleBinding, Secret, SecretType, SecretVersion
from corvus.rbac.service import create_or_update_role, create_or_update_role_binding
from corvus.secrets.expiry import evaluate_expiry, parse_expiry_input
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
    create_directory,
    has_permission,
    normalize_path,
    rename_or_move_node,
    update_secret_expiry,
    update_secret_metadata,
    update_secret_value,
    validate_node_name,
)

SECRET_REDACTED_SENTINEL = "<REDACTED>"


class _LiteralBlockDumper(yaml.SafeDumper):
    """YAML SafeDumper that renders multiline strings using clean literal '|' blocks."""


def _represent_str_literal(dumper: yaml.SafeDumper, data: str) -> yaml.ScalarNode:
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


_LiteralBlockDumper.add_representer(str, _represent_str_literal)


def _dump_secret_yaml(doc: dict[str, Any]) -> str:
    return yaml.dump(doc, Dumper=_LiteralBlockDumper, sort_keys=False, default_flow_style=False, allow_unicode=True)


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
class ApplyResult:
    kind: str
    name: str
    action: str  # "created" | "updated" | "unchanged"
    dry_run: bool = False


def _ensure_directory_path(
    session: Session,
    path: str,
    *,
    actor_id: str,
    enforce_rbac: bool,
) -> tuple[Node, bool]:
    clean = normalize_path(path)
    if clean == "/":
        raise CorvusError("Directory path cannot be '/'")
    segments = [seg for seg in clean.split("/") if seg]
    parent: Node | None = None
    created_any = False
    running = ""
    for seg in segments:
        running = f"{running}/{seg}"
        existing = session.scalar(
            select(Node).where(Node.full_path == running, Node.deleted_at.is_(None))
        )
        if existing:
            if existing.node_type != "directory":
                raise CorvusError(f"Path '{running}' exists as a secret, not a directory", status_code=409)
            parent = existing
        else:
            if enforce_rbac:
                parent = create_directory(
                    session,
                    name=seg,
                    parent_id=parent.id if parent else None,
                    created_by=actor_id,
                )
            else:
                import uuid
                from corvus.db.models import node_uuid_to_ltree_label

                nid = uuid.uuid4()
                label = node_uuid_to_ltree_label(nid)
                ltree_val = f"{parent.ancestor_ltree}.{label}" if parent else label
                node = Node(
                    id=nid,
                    parent_id=parent.id if parent else None,
                    name=seg,
                    node_type="directory",
                    full_path=running,
                    ancestor_ltree=ltree_val,
                    created_by=actor_id,
                )
                session.add(node)
                session.flush()
                parent = node
            created_any = True
    assert parent is not None
    return parent, created_any


def _apply_single_crd(
    session: Session,
    crd: Any,
    *,
    actor_id: str,
    is_seeder: bool,
) -> ApplyResult:
    enforce_rbac = not is_seeder

    if isinstance(crd, (ClusterRoleCRD, RoleCRD)):
        scope = "cluster" if isinstance(crd, ClusterRoleCRD) else "directory"
        role, created = create_or_update_role(
            session,
            name=crd.metadata.name,
            scope=scope,
            description=crd.metadata.description,
            rules=[r.model_dump() for r in crd.rules],
            actor_id=actor_id,
            is_builtin=is_seeder,
            enforce_rbac=enforce_rbac,
        )
        return ApplyResult(kind=crd.kind, name=role.name, action="created" if created else "updated")

    if isinstance(crd, (ClusterRoleBindingCRD, RoleBindingCRD)):
        scope_node_id = None
        if isinstance(crd, RoleBindingCRD):
            dir_path = crd.metadata.directoryPath
            if not dir_path:
                raise CorvusError("RoleBinding requires metadata.directoryPath")
            clean_dir = normalize_path(dir_path)
            target_dir = session.scalar(
                select(Node).where(
                    Node.full_path == clean_dir,
                    Node.node_type == "directory",
                    Node.deleted_at.is_(None),
                )
            )
            if not target_dir:
                raise NotFoundError(f"Directory '{clean_dir}' not found for RoleBinding '{crd.metadata.name}'")
            scope_node_id = target_dir.id

        binding, created = create_or_update_role_binding(
            session,
            name=crd.metadata.name,
            role_name=crd.roleRef.name,
            scope_node_id=scope_node_id,
            subjects=[s.model_dump() for s in crd.subjects],
            actor_id=actor_id,
            is_builtin=is_seeder,
            enforce_rbac=enforce_rbac,
        )
        return ApplyResult(kind=crd.kind, name=binding.name, action="created" if created else "updated")

    if isinstance(crd, SecretTypeCRD):
        schema_spec = {"inputs": crd.spec.inputs.model_dump()}
        existing = session.scalar(select(SecretType).where(SecretType.name == crd.metadata.name))
        if existing:
            if enforce_rbac and not has_permission(session, None, "secretTypes", "update"):
                raise PermissionDeniedError("Not permitted to update SecretTypes")
            existing.display_name = crd.spec.displayName
            existing.description = crd.spec.description
            existing.schema_spec = schema_spec
            existing.updated_at = datetime.now(timezone.utc)
            if is_seeder:
                existing.is_builtin = True
            session.flush()
            return ApplyResult(kind="SecretType", name=existing.name, action="updated")
        if enforce_rbac and not has_permission(session, None, "secretTypes", "create"):
            raise PermissionDeniedError("Not permitted to create SecretTypes")
        st = SecretType(
            name=crd.metadata.name,
            display_name=crd.spec.displayName,
            description=crd.spec.description,
            is_builtin=is_seeder,
            schema_spec=schema_spec,
            created_by=actor_id,
        )
        session.add(st)
        session.flush()
        return ApplyResult(kind="SecretType", name=st.name, action="created")

    if isinstance(crd, DirectoryCRD):
        node, created = _ensure_directory_path(
            session, crd.spec.path, actor_id=actor_id, enforce_rbac=enforce_rbac
        )
        return ApplyResult(
            kind="Directory",
            name=node.full_path,
            action="created" if created else "unchanged",
        )

    if isinstance(crd, MachineAccountCRD):
        existing = session.scalar(select(MachineAccount).where(MachineAccount.name == crd.metadata.name))
        if existing:
            if enforce_rbac and not has_permission(session, None, "machineAccounts", "update"):
                raise PermissionDeniedError("Not permitted to update MachineAccounts")
            existing.description = crd.spec.description
            existing.enabled = crd.spec.enabled
            session.flush()
            return ApplyResult(kind="MachineAccount", name=existing.name, action="updated")
        if enforce_rbac and not has_permission(session, None, "machineAccounts", "create"):
            raise PermissionDeniedError("Not permitted to create MachineAccounts")
        ma = MachineAccount(
            name=crd.metadata.name,
            description=crd.spec.description,
            enabled=crd.spec.enabled,
            created_by=actor_id,
        )
        session.add(ma)
        session.flush()
        return ApplyResult(kind="MachineAccount", name=ma.name, action="created")

    raise CorvusError(f"Unhandled CRD object: {type(crd).__name__}")


def apply_yaml_documents(
    session: Session,
    yaml_text: str,
    *,
    actor_id: str,
    dry_run: bool = False,
    is_seeder: bool = False,
) -> list[ApplyResult]:
    """Parse and apply multi-document Kubernetes CRD-style YAML (corvus.io/v1alpha1)."""
    try:
        raw_docs = [doc for doc in yaml.safe_load_all(yaml_text) if doc is not None]
    except yaml.YAMLError as exc:
        raise CorvusError(f"Invalid YAML syntax: {exc}") from exc

    if not raw_docs:
        raise CorvusError("No YAML documents found")

    parsed = []
    for idx, raw in enumerate(raw_docs, start=1):
        try:
            parsed.append(parse_crd_document(raw))
        except Exception as exc:
            raise CorvusError(f"Document #{idx} validation failed: {exc}") from exc

    results: list[ApplyResult] = []
    if dry_run:
        nested = session.begin_nested()
        try:
            for crd in parsed:
                res = _apply_single_crd(session, crd, actor_id=actor_id, is_seeder=is_seeder)
                res.dry_run = True
                results.append(res)
        finally:
            nested.rollback()
        return results

    for crd in parsed:
        results.append(_apply_single_crd(session, crd, actor_id=actor_id, is_seeder=is_seeder))
    return results


def _dump_yaml(docs: list[dict[str, Any]]) -> str:
    if not docs:
        return ""
    if len(docs) == 1:
        return yaml.safe_dump(docs[0], sort_keys=False, default_flow_style=False)
    return yaml.safe_dump_all(docs, sort_keys=False, default_flow_style=False)


def export_role_yaml(role: Role) -> str:
    doc = {
        "apiVersion": API_VERSION,
        "kind": "ClusterRole" if role.scope == "cluster" else "Role",
        "metadata": {
            "name": role.name,
            "description": role.description,
            "labels": {"corvus.io/builtin": str(role.is_builtin).lower()},
        },
        "rules": role.rules,
    }
    return _dump_yaml([doc])


def export_role_binding_yaml(binding: RoleBinding) -> str:
    is_cluster = binding.scope_node_id is None
    metadata: dict[str, Any] = {"name": binding.name}
    if not is_cluster and binding.scope_node is not None:
        metadata["directoryPath"] = binding.scope_node.full_path
    doc = {
        "apiVersion": API_VERSION,
        "kind": "ClusterRoleBinding" if is_cluster else "RoleBinding",
        "metadata": metadata,
        "roleRef": {
            "kind": "ClusterRole" if binding.role.scope == "cluster" else "Role",
            "name": binding.role.name,
        },
        "subjects": binding.subjects,
    }
    return _dump_yaml([doc])


def export_secret_type_yaml(st: SecretType) -> str:
    doc = {
        "apiVersion": API_VERSION,
        "kind": "SecretType",
        "metadata": {
            "name": st.name,
            "labels": {"corvus.io/builtin": str(st.is_builtin).lower()},
        },
        "spec": {
            "displayName": st.display_name,
            "description": st.description,
            "inputs": st.schema_spec.get("inputs", {}),
        },
    }
    return _dump_yaml([doc])


def export_directory_yaml(node: Node) -> str:
    doc = {
        "apiVersion": API_VERSION,
        "kind": "Directory",
        "metadata": {
            "name": node.name,
        },
        "spec": {
            "path": node.full_path,
        },
        "status": {
            "createdBy": node.created_by,
            "createdAt": node.created_at.isoformat() if node.created_at else None,
            "updatedAt": node.updated_at.isoformat() if node.updated_at else None,
            "lastAccessedAt": node.last_accessed_at.isoformat() if node.last_accessed_at else None,
        },
    }
    return _dump_yaml([doc])


def _build_secret_yaml_doc(
    node: Node,
    secret: Secret,
    *,
    data_map: dict[str, Any],
    redacted: bool,
) -> dict[str, Any]:
    exp = evaluate_expiry(secret.expires_at)
    return {
        "apiVersion": API_VERSION,
        "kind": "Secret",
        "metadata": {
            "name": node.name,
            "path": node.full_path,
            "labels": dict(sorted((secret.custom_metadata or {}).items())),
        },
        "spec": {
            "secretType": secret.secret_type.name,
            "expiresAt": exp.isoformat,
            "data": data_map,
        },
        "status": {
            "redacted": redacted,
            "currentVersion": secret.current_version,
            "expiryStatus": exp.status,
            "expired": exp.is_expired,
            "daysRemaining": exp.days_remaining,
            "createdBy": node.created_by,
            "createdAt": node.created_at.isoformat() if node.created_at else None,
            "updatedAt": node.updated_at.isoformat() if node.updated_at else None,
            "lastAccessedAt": node.last_accessed_at.isoformat() if node.last_accessed_at else None,
        },
    }


def export_secret_redacted_yaml(node: Node, secret: Secret) -> str:
    """Editable CRD YAML view for a Secret with encrypted fields replaced by '<REDACTED>'."""
    schema = SecretTypeSchemaSpec.model_validate(secret.secret_type.schema_spec)
    meta = secret.non_sensitive_meta or {}
    data_map: dict[str, Any] = {}
    for f in schema.inputs.fields:
        if f.secret:
            data_map[f.id] = SECRET_REDACTED_SENTINEL
        else:
            data_map[f.id] = meta.get(f"field_{f.id}", "")
    doc = _build_secret_yaml_doc(node, secret, data_map=data_map, redacted=True)
    return _dump_secret_yaml(doc)


def export_secret_unredacted_yaml(
    node: Node,
    secret: Secret,
    payload: dict[str, Any],
) -> str:
    """Audited unredacted CRD YAML view for a Secret (multiline fields formatted with '|')."""
    schema = SecretTypeSchemaSpec.model_validate(secret.secret_type.schema_spec)
    data_map: dict[str, Any] = {}
    for f in schema.inputs.fields:
        val = payload.get(f.id, "")
        data_map[f.id] = "" if val is None else str(val)
    doc = _build_secret_yaml_doc(node, secret, data_map=data_map, redacted=False)
    return _dump_secret_yaml(doc)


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

    metadata = doc.get("metadata") or {}
    if not isinstance(metadata, dict):
        raise CorvusError("metadata must be a mapping")

    spec = doc.get("spec")
    if not isinstance(spec, dict):
        raise CorvusError("spec must be a mapping")

    # Reject changing secretType
    spec_type = spec.get("secretType")
    if spec_type is not None and str(spec_type).strip() != secret_type.name:
        raise CorvusError(
            f"Cannot change spec.secretType from '{secret_type.name}' to '{spec_type}' via YAML edit"
        )

    # Validate metadata.name (rename allowed in current directory) & reject moving parent path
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

    # Parse metadata.labels (omitting key preserves existing labels; {} or null clears all labels)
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

    # Parse spec.expiresAt (if key present)
    has_expires_key = "expiresAt" in spec
    old_expires_at = sec.expires_at
    parsed_expires: datetime | None = old_expires_at
    if has_expires_key:
        raw_exp = spec.get("expiresAt")
        if raw_exp is None or (isinstance(raw_exp, str) and not raw_exp.strip()):
            parsed_expires = None
        elif isinstance(raw_exp, datetime):
            parsed_expires = (
                raw_exp.replace(tzinfo=timezone.utc)
                if raw_exp.tzinfo is None
                else raw_exp.astimezone(timezone.utc)
            )
        else:
            try:
                parsed_expires = parse_expiry_input(str(raw_exp))
            except ValueError as exc:
                raise CorvusError(str(exc)) from exc
    expiry_changed = has_expires_key and (parsed_expires != old_expires_at)

    # Validate & merge spec.data
    raw_data = spec.get("data")
    if raw_data is not None and not isinstance(raw_data, dict):
        raise CorvusError("spec.data must be a mapping of field IDs to values")

    valid_field_ids = {f.id for f in schema.inputs.fields}
    secret_field_ids = schema.secret_field_ids()

    # Load current decrypted payload if caller has read_secret_value (used to preserve <REDACTED> and diff fields)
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
                            f"Cannot preserve '{SECRET_REDACTED_SENTINEL}' for '{fid}' without secrets:read_secret_value permission; provide an explicit value."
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

        try:
            cleaned_payload = validate_secret_payload(secret_type.schema_spec, merged_payload)
        except ValueError as exc:
            raise CorvusError(str(exc)) from exc

        for f in schema.inputs.fields:
            fid = f.id
            new_v = cleaned_payload.get(fid, "")
            if prev_payload is not None:
                old_v = prev_payload.get(fid, "")
                if new_v != old_v:
                    changed_fields.append(fid)
            else:
                # Without prior secret visibility, any explicitly provided field counts as changed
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


def export_machine_account_yaml(ma: MachineAccount) -> str:
    doc = {
        "apiVersion": API_VERSION,
        "kind": "MachineAccount",
        "metadata": {"name": ma.name},
        "spec": {
            "description": ma.description,
            "enabled": ma.enabled,
        },
        "status": {
            "hasActiveToken": bool(ma.token_prefix),
            "tokenPrefix": ma.token_prefix,
            "expiresAt": ma.expires_at.isoformat() if ma.expires_at else None,
            "lastUsedAt": ma.last_used_at.isoformat() if ma.last_used_at else None,
        },
    }
    return _dump_yaml([doc])


def export_all_config_yaml(session: Session) -> str:
    """Export all accessible configuration CRDs (never plaintext secret values) as multi-doc YAML."""
    docs: list[dict[str, Any]] = []

    roles = session.scalars(select(Role).order_by(Role.scope.asc(), Role.name.asc())).all()
    for role in roles:
        docs.append(yaml.safe_load(export_role_yaml(role)))

    types = session.scalars(select(SecretType).order_by(SecretType.name.asc())).all()
    for st in types:
        docs.append(yaml.safe_load(export_secret_type_yaml(st)))

    dirs = session.scalars(
        select(Node)
        .where(Node.node_type == "directory", Node.deleted_at.is_(None))
        .order_by(Node.full_path.asc())
    ).all()
    for d in dirs:
        docs.append(
            {
                "apiVersion": API_VERSION,
                "kind": "Directory",
                "metadata": {"name": d.name},
                "spec": {"path": d.full_path},
            }
        )

    bindings = session.scalars(
        select(RoleBinding)
        .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
        .order_by(RoleBinding.name.asc())
    ).all()
    for b in bindings:
        docs.append(yaml.safe_load(export_role_binding_yaml(b)))

    mas = session.scalars(select(MachineAccount).order_by(MachineAccount.name.asc())).all()
    for ma in mas:
        docs.append(
            {
                "apiVersion": API_VERSION,
                "kind": "MachineAccount",
                "metadata": {"name": ma.name},
                "spec": {"description": ma.description, "enabled": ma.enabled},
            }
        )

    return _dump_yaml(docs)
