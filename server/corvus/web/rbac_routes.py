from __future__ import annotations

import json
import uuid
from typing import Any

from flask import current_app, flash, redirect, render_template, request, url_for
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from corvus.crd.engine import export_role_binding_yaml, export_role_yaml
from corvus.db.models import Node, OidcGroup, OidcGroupMembership, OidcUser, Role, RoleBinding
from corvus.db.rls import rls_session
from corvus.rbac.service import (
    ALL_RESOURCES,
    ALL_VERBS,
    create_or_update_role,
    create_or_update_role_binding,
    delete_role,
    delete_role_binding,
    update_role_binding_by_id,
    update_role_by_id,
)
from corvus.secrets.service import CorvusError, has_permission
from corvus.web.helpers import (
    _audit,
    _ctx,
    _has_any_permission,
    _htmx_or_flash_error,
    _htmx_redirect,
    _join_yaml_docs,
    _nav_permissions,
    web_bp,
)


@web_bp.route("/groups", methods=["GET"])
def groups_view():
    sf = current_app.extensions["corvus_session_factory"]
    caller = _ctx()
    with rls_session(sf, caller) as session:
        nav_perms = _nav_permissions(session)
        synced_groups = list(session.scalars(select(OidcGroup).order_by(OidcGroup.name.asc())))
        memberships = list(
            session.scalars(
                select(OidcGroupMembership)
                .options(joinedload(OidcGroupMembership.user))
                .order_by(OidcGroupMembership.group_name.asc(), OidcGroupMembership.user_subject_id.asc())
            )
        )
        all_users_count = len(list(session.scalars(select(OidcUser.subject_id))))
        bindings = list(
            session.scalars(
                select(RoleBinding)
                .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
                .order_by(RoleBinding.name.asc())
            )
        )
        roles = list(session.scalars(select(Role).order_by(Role.name.asc())))
        dirs = list(
            session.scalars(
                select(Node)
                .where(Node.node_type == "directory", Node.deleted_at.is_(None))
                .order_by(Node.full_path.asc())
            )
        )

        members_by_group: dict[str, list[OidcUser]] = {}
        for m in memberships:
            if m.user is not None:
                members_by_group.setdefault(m.group_name, []).append(m.user)

        bindings_by_group: dict[str, list[RoleBinding]] = {}
        group_bindings_unique: list[RoleBinding] = []
        seen_binding_ids: set[uuid.UUID] = set()
        for b in bindings:
            has_group_subj = False
            for s in b.subjects:
                if s.get("kind") == "Group" and s.get("name"):
                    bindings_by_group.setdefault(s["name"], []).append(b)
                    has_group_subj = True
            if has_group_subj and b.id not in seen_binding_ids:
                seen_binding_ids.add(b.id)
                group_bindings_unique.append(b)

        synced_map = {g.name: g for g in synced_groups}
        all_group_names = sorted(
            set(synced_map.keys()) | set(bindings_by_group.keys()) | set(caller.groups)
        )

        groups_data = []
        for gname in all_group_names:
            sg = synced_map.get(gname)
            groups_data.append(
                {
                    "name": gname,
                    "is_member": gname in caller.groups,
                    "synced_from_oidc": sg is not None,
                    "last_seen_at": sg.last_seen_at if sg else None,
                    "members": members_by_group.get(gname, []),
                    "bindings": bindings_by_group.get(gname, []),
                }
            )

        groups_yaml = _join_yaml_docs([export_role_binding_yaml(b) for b in group_bindings_unique])
        if not groups_yaml:
            groups_yaml = (
                "apiVersion: corvus.io/v1alpha1\n"
                "kind: RoleBinding\n"
                "metadata:\n"
                "  name: developers-prod-viewer\n"
                "  directoryPath: /prod\n"
                "roleRef:\n"
                "  kind: ClusterRole\n"
                "  name: secret-viewer\n"
                "subjects:\n"
                "  - kind: Group\n"
                "    name: developers\n"
            )

        can_create_cluster_binding = has_permission(session, None, "roleBindings", "create")
        can_manage_bindings = can_create_cluster_binding or _has_any_permission(session, "roleBindings", "create")
        can_delete_bindings = has_permission(session, None, "roleBindings", "delete") or _has_any_permission(
            session, "roleBindings", "delete"
        )
        return render_template(
            "groups.html",
            active_nav="groups",
            ctx=caller,
            nav_perms=nav_perms,
            groups_data=groups_data,
            total_synced_users=all_users_count,
            total_group_bindings=len(group_bindings_unique),
            roles=roles,
            dirs=dirs,
            groups_yaml=groups_yaml,
            can_manage_bindings=can_manage_bindings,
            can_create_cluster_binding=can_create_cluster_binding,
            can_delete_bindings=can_delete_bindings,
            yaml_editable=can_manage_bindings,
            initial_filter=request.args.get("q", "").strip(),
        )


@web_bp.route("/rbac", methods=["GET"])
def rbac_view():
    sf = current_app.extensions["corvus_session_factory"]
    with rls_session(sf, _ctx()) as session:
        nav_perms = _nav_permissions(session)
        roles = list(session.scalars(select(Role).order_by(Role.scope.asc(), Role.name.asc())))
        bindings = list(
            session.scalars(
                select(RoleBinding)
                .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
                .order_by(RoleBinding.name.asc())
            )
        )
        dirs = list(
            session.scalars(
                select(Node)
                .where(Node.node_type == "directory", Node.deleted_at.is_(None))
                .order_by(Node.full_path.asc())
            )
        )
        role_yamls = {str(r.id): export_role_yaml(r) for r in roles}
        binding_yamls = {str(b.id): export_role_binding_yaml(b) for b in bindings}
        rbac_all_yaml = _join_yaml_docs(
            [role_yamls[str(r.id)] for r in roles] + [binding_yamls[str(b.id)] for b in bindings]
        )
        roles_json_map = {
            str(r.id): json.dumps(
                {
                    "id": str(r.id),
                    "name": r.name,
                    "scope": r.scope,
                    "description": r.description,
                    "rules": r.rules,
                    "update_url": url_for("web.update_role_route", role_id=r.id),
                }
            )
            for r in roles
        }
        bindings_json_map = {
            str(b.id): json.dumps(
                {
                    "id": str(b.id),
                    "name": b.name,
                    "role_name": b.role.name,
                    "scope_node_id": str(b.scope_node_id) if b.scope_node_id else "",
                    "subjects": b.subjects,
                    "update_url": url_for("web.update_binding_route", binding_id=b.id),
                }
            )
            for b in bindings
        }
        can_create_role = has_permission(session, None, "roles", "create")
        can_update_role = has_permission(session, None, "roles", "update")
        can_delete_role = has_permission(session, None, "roles", "delete")
        can_create_cluster_binding = has_permission(session, None, "roleBindings", "create")
        can_create_binding = can_create_cluster_binding or _has_any_permission(session, "roleBindings", "create")
        can_update_binding = has_permission(session, None, "roleBindings", "update") or _has_any_permission(
            session, "roleBindings", "update"
        )
        can_delete_binding = has_permission(session, None, "roleBindings", "delete") or _has_any_permission(
            session, "roleBindings", "delete"
        )
        return render_template(
            "rbac.html",
            active_nav="rbac",
            ctx=_ctx(),
            nav_perms=nav_perms,
            roles=roles,
            bindings=bindings,
            dirs=dirs,
            role_yamls=role_yamls,
            binding_yamls=binding_yamls,
            roles_json_map=roles_json_map,
            bindings_json_map=bindings_json_map,
            rbac_all_yaml=rbac_all_yaml,
            all_resources=ALL_RESOURCES,
            all_verbs=ALL_VERBS,
            can_create_role=can_create_role,
            can_update_role=can_update_role,
            can_delete_role=can_delete_role,
            can_create_cluster_binding=can_create_cluster_binding,
            can_create_binding=can_create_binding,
            can_update_binding=can_update_binding,
            can_delete_binding=can_delete_binding,
            yaml_editable=can_create_role or can_update_role or can_create_binding or can_update_binding,
            initial_filter=request.args.get("q", "").strip(),
        )


def _parse_role_rules_from_form(form) -> list[dict[str, Any]]:
    rules_json_raw = form.get("rules_json", "").strip()
    if rules_json_raw:
        try:
            parsed = json.loads(rules_json_raw)
        except json.JSONDecodeError as exc:
            raise CorvusError(f"Invalid rules JSON: {exc}") from exc
        if not isinstance(parsed, list):
            raise CorvusError("Role rules must be a JSON list")
        rules: list[dict[str, Any]] = []
        for item in parsed:
            if not isinstance(item, dict):
                continue
            res = [str(r).strip() for r in (item.get("resources") or []) if str(r).strip()]
            verbs = [str(v).strip() for v in (item.get("verbs") or []) if str(v).strip()]
            if res or verbs:
                rules.append({"apiGroups": ["corvus.io"], "resources": res, "verbs": verbs})
        return rules
    resources = form.getlist("resources")
    verbs = form.getlist("verbs")
    return [{"apiGroups": ["corvus.io"], "resources": resources, "verbs": verbs}]


def _parse_subjects_from_form(form) -> list[dict[str, str]]:
    subjects_json_raw = form.get("subjects_json", "").strip()
    if subjects_json_raw:
        try:
            parsed = json.loads(subjects_json_raw)
        except json.JSONDecodeError as exc:
            raise CorvusError(f"Invalid subjects JSON: {exc}") from exc
        if isinstance(parsed, list):
            return [
                {"kind": str(s.get("kind", "Group")).strip(), "name": str(s.get("name", "")).strip()}
                for s in parsed
                if isinstance(s, dict) and str(s.get("name", "")).strip()
            ]
    subject_kind = form.get("subject_kind", "Group")
    subject_names = [s.strip() for s in form.get("subject_names", "").split(",") if s.strip()]
    return [{"kind": subject_kind, "name": s} for s in subject_names]


@web_bp.route("/rbac/roles", methods=["POST"])
def create_role_route():
    sf = current_app.extensions["corvus_session_factory"]
    name = request.form.get("name", "")
    scope = request.form.get("scope", "directory")
    description = request.form.get("description", "")

    try:
        rules = _parse_role_rules_from_form(request.form)
        with rls_session(sf, _ctx()) as session:
            role, created = create_or_update_role(
                session,
                name=name,
                scope=scope,
                description=description,
                rules=rules,
                actor_id=_ctx().subject_id,
            )
            _audit("create" if created else "update", "roles", resource_id=str(role.id), resource_path=role.name)
            flash(f"Role '{role.name}' saved.", "success")
            return _htmx_redirect(url_for("web.rbac_view") + "#roles")
    except CorvusError as exc:
        _audit("create", "roles", status="deny" if exc.status_code == 403 else "error", details={"name": name, "error": exc.message})
        return _htmx_or_flash_error(exc.message, url_for("web.rbac_view") + "#roles", status_code=exc.status_code)


@web_bp.route("/rbac/roles/<uuid:role_id>/update", methods=["POST"])
def update_role_route(role_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    scope = request.form.get("scope", "directory")
    description = request.form.get("description", "")
    try:
        rules = _parse_role_rules_from_form(request.form)
        with rls_session(sf, _ctx()) as session:
            role = update_role_by_id(
                session,
                role_id=role_id,
                scope=scope,
                description=description,
                rules=rules,
            )
            _audit("update", "roles", resource_id=str(role.id), resource_path=role.name)
            flash(f"Role '{role.name}' updated.", "success")
            return _htmx_redirect(url_for("web.rbac_view") + "#roles")
    except CorvusError as exc:
        _audit(
            "update",
            "roles",
            resource_id=str(role_id),
            status="deny" if exc.status_code == 403 else "error",
            details={"error": exc.message},
        )
        return _htmx_or_flash_error(exc.message, url_for("web.rbac_view") + "#roles", status_code=exc.status_code)


@web_bp.route("/rbac/roles/<uuid:role_id>/delete", methods=["POST"])
def delete_role_route(role_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            role = delete_role(session, role_id)
            _audit("delete", "roles", resource_id=str(role_id), resource_path=role.name)
            flash(f"Role '{role.name}' deleted.", "success")
    except CorvusError as exc:
        _audit("delete", "roles", resource_id=str(role_id), status="deny", details={"error": exc.message})
        flash(exc.message, "error")
    return redirect(url_for("web.rbac_view") + "#roles")


@web_bp.route("/rbac/bindings", methods=["POST"])
def create_binding_route():
    sf = current_app.extensions["corvus_session_factory"]
    name = request.form.get("name", "")
    role_name = request.form.get("role_name", "")
    scope_node_raw = request.form.get("scope_node_id", "").strip()
    redirect_node = request.form.get("redirect_node_id", "").strip()
    redirect_to = request.form.get("redirect_to", "").strip()

    def _target() -> str:
        if redirect_node:
            return url_for("web.node_detail", node_id=uuid.UUID(redirect_node)) + "#permissions"
        if redirect_to == "groups":
            return url_for("web.groups_view")
        return url_for("web.rbac_view")

    try:
        scope_node_id = uuid.UUID(scope_node_raw) if scope_node_raw else None
        subjects = _parse_subjects_from_form(request.form)
        with rls_session(sf, _ctx()) as session:
            binding, created = create_or_update_role_binding(
                session,
                name=name,
                role_name=role_name,
                scope_node_id=scope_node_id,
                subjects=subjects,
                actor_id=_ctx().subject_id,
            )
            _audit("create" if created else "update", "roleBindings", resource_id=str(binding.id), resource_path=binding.name)
            flash(f"RoleBinding '{binding.name}' saved.", "success")
            return _htmx_redirect(_target())
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit("create", "roleBindings", status="deny" if status_code == 403 else "error", details={"name": name, "error": msg})
        return _htmx_or_flash_error(msg, _target(), status_code=status_code)


@web_bp.route("/rbac/bindings/<uuid:binding_id>/update", methods=["POST"])
def update_binding_route(binding_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    role_name = request.form.get("role_name", "")
    scope_node_raw = request.form.get("scope_node_id", "").strip()
    try:
        scope_node_id = uuid.UUID(scope_node_raw) if scope_node_raw else None
        subjects = _parse_subjects_from_form(request.form)
        with rls_session(sf, _ctx()) as session:
            binding = update_role_binding_by_id(
                session,
                binding_id=binding_id,
                role_name=role_name,
                scope_node_id=scope_node_id,
                subjects=subjects,
            )
            _audit("update", "roleBindings", resource_id=str(binding.id), resource_path=binding.name)
            flash(f"RoleBinding '{binding.name}' updated.", "success")
            return _htmx_redirect(url_for("web.rbac_view"))
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit(
            "update",
            "roleBindings",
            resource_id=str(binding_id),
            status="deny" if status_code == 403 else "error",
            details={"error": msg},
        )
        return _htmx_or_flash_error(msg, url_for("web.rbac_view"), status_code=status_code)


@web_bp.route("/rbac/bindings/<uuid:binding_id>/delete", methods=["POST"])
def delete_binding_route(binding_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    redirect_node = request.form.get("redirect_node_id", "").strip()
    redirect_to = request.form.get("redirect_to", "").strip()
    try:
        with rls_session(sf, _ctx()) as session:
            binding = delete_role_binding(session, binding_id)
            _audit("delete", "roleBindings", resource_id=str(binding_id), resource_path=binding.name)
            flash(f"RoleBinding '{binding.name}' deleted.", "success")
    except CorvusError as exc:
        _audit("delete", "roleBindings", resource_id=str(binding_id), status="deny", details={"error": exc.message})
        flash(exc.message, "error")

    if redirect_node:
        return redirect(url_for("web.node_detail", node_id=uuid.UUID(redirect_node)) + "#permissions")
    if redirect_to == "groups":
        return redirect(url_for("web.groups_view"))
    return redirect(url_for("web.rbac_view") + "#roles")
