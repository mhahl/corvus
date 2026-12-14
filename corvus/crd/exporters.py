from __future__ import annotations

from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from corvus.crd.models import API_VERSION
from corvus.db.models import MachineAccount, Node, Role, RoleBinding, Secret, SecretType
from corvus.secrets.expiry import evaluate_expiry
from corvus.secrets.schemas import SecretTypeSchemaSpec

SECRET_REDACTED_SENTINEL = "<REDACTED>"


class _LiteralBlockDumper(yaml.SafeDumper):
    """YAML SafeDumper that renders multiline strings using clean literal '|' blocks."""


def _represent_str_literal(dumper: yaml.SafeDumper, data: str) -> yaml.ScalarNode:
    if "\n" in data:
        return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
    return dumper.represent_scalar("tag:yaml.org,2002:str", data)


_LiteralBlockDumper.add_representer(str, _represent_str_literal)


def _dump_secret_yaml(doc: dict[str, Any]) -> str:
    return yaml.dump(
        doc,
        Dumper=_LiteralBlockDumper,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=True,
    )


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
    static_ids: set[str] = set()
    for f in schema.inputs.fields:
        static_ids.add(f.id)
        if f.secret:
            data_map[f.id] = SECRET_REDACTED_SENTINEL
        else:
            data_map[f.id] = meta.get(f"field_{f.id}", "")
    if schema.inputs.allow_extra_fields:
        for k in meta.get("kv_keys") or []:
            if isinstance(k, str) and k not in static_ids:
                data_map[k] = SECRET_REDACTED_SENTINEL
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
    static_ids: set[str] = set()
    for f in schema.inputs.fields:
        static_ids.add(f.id)
        val = payload.get(f.id, "")
        data_map[f.id] = "" if val is None else str(val)
    if schema.inputs.allow_extra_fields:
        for k in sorted(payload.keys()):
            if k not in static_ids:
                val = payload.get(k, "")
                data_map[k] = "" if val is None else str(val)
    doc = _build_secret_yaml_doc(node, secret, data_map=data_map, redacted=False)
    return _dump_secret_yaml(doc)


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
