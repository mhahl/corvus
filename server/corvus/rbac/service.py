from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from corvus.db.models import Node, Role, RoleBinding
from corvus.secrets.service import CorvusError, NotFoundError, PermissionDeniedError, has_permission

ALL_RESOURCES: tuple[str, ...] = (
    "directories",
    "secrets",
    "secretTypes",
    "roles",
    "roleBindings",
    "machineAccounts",
    "auditLogs",
)

ALL_VERBS: tuple[str, ...] = (
    "get",
    "list",
    "create",
    "update",
    "delete",
    "restore",
    "purge",
    "read_secret_value",
    "bind",
    "escalate",
    "view_audit",
)


def validate_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not rules:
        raise CorvusError("Role must define at least one RBAC rule")
    normalized: list[dict[str, Any]] = []
    valid_resources = set(ALL_RESOURCES) | {"*"}
    valid_verbs = set(ALL_VERBS) | {"*"}
    for idx, rule in enumerate(rules):
        resources = rule.get("resources") or []
        verbs = rule.get("verbs") or []
        api_groups = rule.get("apiGroups") or ["corvus.io"]
        if not resources or not verbs:
            raise CorvusError(f"Rule #{idx + 1} must include non-empty 'resources' and 'verbs'")
        bad_res = [r for r in resources if r not in valid_resources]
        if bad_res:
            raise CorvusError(f"Unknown RBAC resource(s): {', '.join(bad_res)}")
        bad_verbs = [v for v in verbs if v not in valid_verbs]
        if bad_verbs:
            raise CorvusError(f"Unknown RBAC verb(s): {', '.join(bad_verbs)}")
        normalized.append(
            {
                "apiGroups": list(api_groups),
                "resources": list(dict.fromkeys(resources)),
                "verbs": list(dict.fromkeys(verbs)),
            }
        )
    return normalized


def validate_subjects(subjects: list[dict[str, str]]) -> list[dict[str, str]]:
    if not subjects:
        raise CorvusError("RoleBinding must specify at least one subject")
    cleaned: list[dict[str, str]] = []
    for subj in subjects:
        kind = (subj.get("kind") or "").strip()
        name = (subj.get("name") or "").strip()
        if kind not in {"User", "Group", "MachineAccount"}:
            raise CorvusError(f"Invalid subject kind '{kind}' (must be User, Group, or MachineAccount)")
        if not name:
            raise CorvusError("Subject name must not be empty")
        cleaned.append({"kind": kind, "name": name})
    return cleaned


def _caller_covers_rules(
    session: Session,
    rules: list[dict[str, Any]],
    scope_ltree: str | None,
) -> list[str]:
    """Return list of (resource:verb) pairs in `rules` that the caller does NOT hold at `scope_ltree`."""
    missing: list[str] = []
    for rule in rules:
        resources = ALL_RESOURCES if "*" in rule["resources"] else tuple(rule["resources"])
        verbs = ALL_VERBS if "*" in rule["verbs"] else tuple(rule["verbs"])
        for res in resources:
            for verb in verbs:
                if not has_permission(session, scope_ltree, res, verb):
                    missing.append(f"{res}:{verb}")
    return missing


def assert_no_role_escalation(
    session: Session,
    rules: list[dict[str, Any]],
) -> None:
    """Kubernetes-style anti-escalation check for creating/updating Roles."""
    if has_permission(session, None, "roles", "escalate"):
        return
    missing = _caller_covers_rules(session, rules, None)
    if missing:
        sample = ", ".join(missing[:6])
        suffix = f" (+{len(missing) - 6} more)" if len(missing) > 6 else ""
        raise PermissionDeniedError(
            f"Privilege escalation blocked: cannot grant permissions you do not hold ({sample}{suffix}) without 'roles:escalate'"
        )


def assert_no_binding_escalation(
    session: Session,
    role: Role,
    scope_ltree: str | None,
) -> None:
    """Kubernetes-style anti-escalation check for binding a Role at `scope_ltree`."""
    if has_permission(session, scope_ltree, "roles", "bind") or has_permission(
        session, scope_ltree, "roleBindings", "bind"
    ):
        return
    missing = _caller_covers_rules(session, role.rules, scope_ltree)
    if missing:
        sample = ", ".join(missing[:6])
        suffix = f" (+{len(missing) - 6} more)" if len(missing) > 6 else ""
        raise PermissionDeniedError(
            f"Privilege escalation blocked: cannot bind role '{role.name}' granting permissions "
            f"you do not hold ({sample}{suffix}) without 'roleBindings:bind'"
        )


def create_or_update_role(
    session: Session,
    *,
    name: str,
    scope: str,
    description: str,
    rules: list[dict[str, Any]],
    actor_id: str,
    is_builtin: bool = False,
    enforce_rbac: bool = True,
) -> tuple[Role, bool]:
    if scope not in {"cluster", "directory"}:
        raise CorvusError("Role scope must be 'cluster' or 'directory'")
    clean_name = name.strip()
    if not clean_name:
        raise CorvusError("Role name is required")
    clean_rules = validate_rules(rules)

    existing = session.scalar(select(Role).where(Role.name == clean_name))
    if existing:
        if enforce_rbac:
            if existing.is_builtin:
                raise PermissionDeniedError(f"Built-in role '{clean_name}' cannot be modified")
            if not has_permission(session, None, "roles", "update"):
                raise PermissionDeniedError("Not permitted to update roles")
            assert_no_role_escalation(session, clean_rules)
        existing.scope = scope
        existing.description = description
        existing.rules = clean_rules
        existing.updated_at = datetime.now(timezone.utc)
        if not enforce_rbac:
            existing.is_builtin = is_builtin
        session.flush()
        return existing, False

    if enforce_rbac:
        if not has_permission(session, None, "roles", "create"):
            raise PermissionDeniedError("Not permitted to create roles")
        assert_no_role_escalation(session, clean_rules)

    role = Role(
        name=clean_name,
        scope=scope,
        description=description,
        rules=clean_rules,
        is_builtin=is_builtin if not enforce_rbac else False,
        created_by=actor_id,
    )
    session.add(role)
    session.flush()
    return role, True


def delete_role(session: Session, role_id: uuid.UUID) -> Role:
    role = session.get(Role, role_id)
    if not role:
        raise NotFoundError("Role not found")
    if role.is_builtin:
        raise PermissionDeniedError("Built-in roles cannot be deleted")
    if not has_permission(session, None, "roles", "delete"):
        raise PermissionDeniedError("Not permitted to delete roles")
    in_use = session.scalar(select(RoleBinding.id).where(RoleBinding.role_id == role.id).limit(1))
    if in_use:
        raise CorvusError("Cannot delete a Role that is still referenced by RoleBindings", status_code=409)
    session.delete(role)
    session.flush()
    return role


def create_or_update_role_binding(
    session: Session,
    *,
    name: str,
    role_name: str,
    scope_node_id: uuid.UUID | None,
    subjects: list[dict[str, str]],
    actor_id: str,
    is_builtin: bool = False,
    enforce_rbac: bool = True,
) -> tuple[RoleBinding, bool]:
    clean_name = name.strip()
    if not clean_name:
        raise CorvusError("RoleBinding name is required")
    clean_subjects = validate_subjects(subjects)

    role = session.scalar(select(Role).where(Role.name == role_name))
    if not role:
        raise NotFoundError(f"Role '{role_name}' not found")

    scope_ltree: str | None = None
    if scope_node_id is not None:
        node = session.get(Node, scope_node_id)
        if not node or node.deleted_at is not None or node.node_type != "directory":
            raise NotFoundError("Target directory for RoleBinding not found")
        scope_ltree = node.ancestor_ltree
    elif role.scope == "directory":
        raise CorvusError(
            f"Directory-scoped Role '{role.name}' cannot be bound at cluster scope; specify a directory"
        )

    existing = session.scalar(select(RoleBinding).where(RoleBinding.name == clean_name))
    if existing:
        if enforce_rbac:
            if not has_permission(session, existing.scope_ltree, "roleBindings", "update"):
                raise PermissionDeniedError("Not permitted to update this RoleBinding")
            if scope_ltree != existing.scope_ltree and not has_permission(
                session, scope_ltree, "roleBindings", "create"
            ):
                raise PermissionDeniedError("Not permitted to move RoleBinding to target directory")
            assert_no_binding_escalation(session, role, scope_ltree)
        existing.role_id = role.id
        existing.scope_node_id = scope_node_id
        existing.scope_ltree = scope_ltree
        existing.subjects = clean_subjects
        existing.updated_at = datetime.now(timezone.utc)
        if not enforce_rbac:
            existing.is_builtin = is_builtin
        session.flush()
        return existing, False

    if enforce_rbac:
        if not has_permission(session, scope_ltree, "roleBindings", "create"):
            raise PermissionDeniedError("Not permitted to create RoleBinding at this scope")
        assert_no_binding_escalation(session, role, scope_ltree)
        name_taken = bool(
            session.execute(
                text("SELECT app.role_binding_name_exists(:name)"),
                {"name": clean_name},
            ).scalar_one()
        )
        if name_taken:
            raise CorvusError(
                f"RoleBinding name '{clean_name}' is already in use",
                status_code=409,
            )

    binding = RoleBinding(
        name=clean_name,
        role_id=role.id,
        scope_node_id=scope_node_id,
        scope_ltree=scope_ltree,
        subjects=clean_subjects,
        is_builtin=is_builtin if not enforce_rbac else False,
        created_by=actor_id,
    )
    session.add(binding)
    session.flush()
    return binding, True


def update_role_by_id(
    session: Session,
    *,
    role_id: uuid.UUID,
    scope: str,
    description: str,
    rules: list[dict[str, Any]],
) -> Role:
    if scope not in {"cluster", "directory"}:
        raise CorvusError("Role scope must be 'cluster' or 'directory'")
    role = session.get(Role, role_id)
    if not role:
        raise NotFoundError("Role not found")
    if role.is_builtin:
        raise PermissionDeniedError(f"Built-in role '{role.name}' cannot be modified")
    if not has_permission(session, None, "roles", "update"):
        raise PermissionDeniedError("Not permitted to update roles")
    clean_rules = validate_rules(rules)
    assert_no_role_escalation(session, clean_rules)
    # Prevent switching a ClusterRole that has cluster-wide bindings to directory-scoped
    if role.scope == "cluster" and scope == "directory":
        cluster_binding = session.scalar(
            select(RoleBinding.id).where(
                RoleBinding.role_id == role.id,
                RoleBinding.scope_node_id.is_(None),
            ).limit(1)
        )
        if cluster_binding:
            raise CorvusError(
                "Cannot change scope to 'directory' while cluster-wide RoleBindings reference this role",
                status_code=409,
            )
    role.scope = scope
    role.description = description.strip()
    role.rules = clean_rules
    role.updated_at = datetime.now(timezone.utc)
    session.flush()
    return role


def update_role_binding_by_id(
    session: Session,
    *,
    binding_id: uuid.UUID,
    role_name: str,
    scope_node_id: uuid.UUID | None,
    subjects: list[dict[str, str]],
) -> RoleBinding:
    binding = session.get(RoleBinding, binding_id)
    if not binding:
        raise NotFoundError("RoleBinding not found")
    clean_subjects = validate_subjects(subjects)
    role = session.scalar(select(Role).where(Role.name == role_name))
    if not role:
        raise NotFoundError(f"Role '{role_name}' not found")

    scope_ltree: str | None = None
    if scope_node_id is not None:
        node = session.get(Node, scope_node_id)
        if not node or node.deleted_at is not None or node.node_type != "directory":
            raise NotFoundError("Target directory for RoleBinding not found")
        scope_ltree = node.ancestor_ltree
    elif role.scope == "directory":
        raise CorvusError(
            f"Directory-scoped Role '{role.name}' cannot be bound at cluster scope; specify a directory"
        )

    if not has_permission(session, binding.scope_ltree, "roleBindings", "update"):
        raise PermissionDeniedError("Not permitted to update this RoleBinding")
    if scope_ltree != binding.scope_ltree and not has_permission(
        session, scope_ltree, "roleBindings", "create"
    ):
        raise PermissionDeniedError("Not permitted to move RoleBinding to target directory")
    assert_no_binding_escalation(session, role, scope_ltree)

    binding.role_id = role.id
    binding.scope_node_id = scope_node_id
    binding.scope_ltree = scope_ltree
    binding.subjects = clean_subjects
    binding.updated_at = datetime.now(timezone.utc)
    session.flush()
    return binding


def delete_role_binding(session: Session, binding_id: uuid.UUID) -> RoleBinding:
    binding = session.get(RoleBinding, binding_id)
    if not binding:
        raise NotFoundError("RoleBinding not found")
    if not has_permission(session, binding.scope_ltree, "roleBindings", "delete"):
        raise PermissionDeniedError("Not permitted to delete this RoleBinding")
    session.delete(binding)
    session.flush()
    return binding
