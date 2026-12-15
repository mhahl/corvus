from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import yaml
from sqlalchemy import select
from sqlalchemy.orm import Session

from corvus.crd.models import (
    ClusterRoleBindingCRD,
    ClusterRoleCRD,
    DirectoryCRD,
    MachineAccountCRD,
    RoleBindingCRD,
    RoleCRD,
    SecretTypeCRD,
    parse_crd_document,
)
from corvus.db.models import MachineAccount, Node, SecretType
from corvus.rbac.service import create_or_update_role, create_or_update_role_binding
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    ensure_directory_hierarchy,
    has_permission,
    normalize_path,
)


@dataclass
class ApplyResult:
    kind: str
    name: str
    action: str  # "created" | "updated" | "unchanged"
    dry_run: bool = False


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
        node, created = ensure_directory_hierarchy(
            session, crd.spec.path, created_by=actor_id, enforce_rbac=enforce_rbac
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
