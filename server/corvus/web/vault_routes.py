from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from flask import current_app, flash, jsonify, redirect, render_template, request, url_for
from sqlalchemy import func, or_, select

from corvus.db.models import MachineAccount, Node, SecretType
from corvus.db.rls import rls_session
from corvus.secrets.expiry import evaluate_expiry
from corvus.settings import get_runtime_settings
from corvus.secrets.schemas import SecretTypeSchemaSpec
from corvus.secrets.service import (
    CorvusError,
    build_accessible_tree,
    create_directory,
    escape_sql_like,
    has_permission,
    list_expiring_secrets,
    purge_all_trash,
    purge_node,
    rename_or_move_node,
    restore_node,
    search_vault,
    soft_delete_node,
)
from corvus.web.helpers import (
    _audit,
    _ctx,
    _htmx_or_flash_error,
    _htmx_redirect,
    _is_htmx,
    _load_node_detail_context,
    _nav_permissions,
    web_bp,
)


@web_bp.route("/", methods=["GET"])
def index():
    sf = current_app.extensions["corvus_session_factory"]
    with rls_session(sf, _ctx()) as session:
        tree = build_accessible_tree(session)
        nav_perms = _nav_permissions(session)
        secret_types = list(session.scalars(select(SecretType).order_by(SecretType.display_name.asc())))
        default_secret_schema = (
            SecretTypeSchemaSpec.model_validate(secret_types[0].schema_spec) if secret_types else None
        )
        all_dirs = list(
            session.scalars(
                select(Node)
                .where(Node.node_type == "directory", Node.deleted_at.is_(None))
                .order_by(Node.full_path.asc())
            )
        )
        secret_count = int(
            session.scalar(
                select(func.count())
                .select_from(Node)
                .where(Node.node_type == "secret", Node.deleted_at.is_(None))
            )
            or 0
        )
        return render_template(
            "tree.html",
            active_nav="secrets",
            ctx=_ctx(),
            nav_perms=nav_perms,
            tree=tree,
            selected_node=None,
            secret_types=secret_types,
            default_secret_schema=default_secret_schema,
            all_dirs=all_dirs,
            secret_count=secret_count,
            expiring_secrets_count=nav_perms["expiring_soon_count"],
            expired_secrets_count=nav_perms["expired_count"],
        )


@web_bp.route("/expiring", methods=["GET"])
def expiring_view():
    sf = current_app.extensions["corvus_session_factory"]
    warning_days = get_runtime_settings(
        current_app.extensions["corvus_engine"],
        current_app.extensions["corvus_config"],
    ).expiry_warning_days
    window = (request.args.get("window") or "all").strip().lower()
    if window not in {"all", "expired", "7", "30", "90"}:
        window = "all"

    now = datetime.now(timezone.utc)
    with rls_session(sf, _ctx()) as session:
        nav_perms = _nav_permissions(session)
        all_tracked = list_expiring_secrets(session, now=now)

        expired_count = 0
        within_7_count = 0
        within_30_count = 0
        items: list[dict[str, Any]] = []

        for node, sec in all_tracked:
            info = evaluate_expiry(sec.expires_at, warning_days=warning_days, now=now)
            if info.is_expired:
                expired_count += 1
            elif info.days_remaining is not None:
                if info.days_remaining <= 7:
                    within_7_count += 1
                if info.days_remaining <= 30:
                    within_30_count += 1

            include = True
            if window == "expired":
                include = info.is_expired
            elif window in {"7", "30", "90"}:
                limit_days = int(window)
                include = info.is_expired or (
                    info.days_remaining is not None and info.days_remaining <= limit_days
                )
            if include:
                items.append(
                    {
                        "node": node,
                        "secret": sec,
                        "expiry": info,
                        "can_update": has_permission(session, node.ancestor_ltree, "secrets", "update"),
                    }
                )

        return render_template(
            "expiring.html",
            active_nav="expiring",
            ctx=_ctx(),
            nav_perms=nav_perms,
            window=window,
            items=items,
            total_tracked=len(all_tracked),
            expired_count=expired_count,
            within_7_count=within_7_count,
            within_30_count=within_30_count,
        )


@web_bp.route("/tree/partial", methods=["GET"])
def tree_partial():
    sf = current_app.extensions["corvus_session_factory"]
    selected_id = request.args.get("selected", "")
    with rls_session(sf, _ctx()) as session:
        tree = build_accessible_tree(session)
        nav_perms = _nav_permissions(session)
        return render_template("partials/tree_sidebar.html", tree=tree, selected_id=selected_id, nav_perms=nav_perms)


@web_bp.route("/nodes/<uuid:node_id>", methods=["GET"])
def node_detail(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            detail = _load_node_detail_context(session, node_id)
            _audit(
                "read",
                "directories" if detail["selected_node"].node_type == "directory" else "secrets",
                resource_id=str(node_id),
                resource_path=detail["selected_node"].full_path,
            )
            if _is_htmx():
                tpl = (
                    "partials/directory_detail.html"
                    if detail["selected_node"].node_type == "directory"
                    else "partials/secret_detail.html"
                )
                return render_template(tpl, ctx=_ctx(), **detail)

            tree = build_accessible_tree(session)
            nav_perms = _nav_permissions(session)
            secret_count = int(
                session.scalar(
                    select(func.count())
                    .select_from(Node)
                    .where(Node.node_type == "secret", Node.deleted_at.is_(None))
                )
                or 0
            )
            return render_template(
                "tree.html",
                active_nav="secrets",
                ctx=_ctx(),
                nav_perms=nav_perms,
                tree=tree,
                secret_count=secret_count,
                **detail,
            )
    except CorvusError as exc:
        return render_template("error.html", code=exc.status_code, title="Access error", message=exc.message), exc.status_code


@web_bp.route("/directories", methods=["POST"])
def create_directory_route():
    sf = current_app.extensions["corvus_session_factory"]
    name = request.form.get("name", "")
    parent_raw = request.form.get("parent_id", "").strip()
    parent_id: uuid.UUID | None = None

    try:
        parent_id = uuid.UUID(parent_raw) if parent_raw else None
        with rls_session(sf, _ctx()) as session:
            node = create_directory(session, name=name, parent_id=parent_id, created_by=_ctx().subject_id)
            _audit("create", "directories", resource_id=str(node.id), resource_path=node.full_path)
            flash(f"Directory '{node.full_path}' created.", "success")
            return _htmx_redirect(url_for("web.node_detail", node_id=node.id))
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit("create", "directories", status="deny" if status_code == 403 else "error", details={"name": name, "error": msg})
        fallback = url_for("web.node_detail", node_id=parent_id) if parent_id else url_for("web.index")
        return _htmx_or_flash_error(msg, fallback, status_code=status_code)


@web_bp.route("/nodes/<uuid:node_id>/rename-move", methods=["POST"])
def rename_move_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    new_name = request.form.get("new_name", "").strip() or None
    dest_raw = request.form.get("destination_parent_id", "").strip()
    move_to_root = dest_raw == "__ROOT__"
    new_parent_id = None if (not dest_raw or move_to_root) else uuid.UUID(dest_raw)

    try:
        with rls_session(sf, _ctx()) as session:
            node = rename_or_move_node(
                session,
                node_id=node_id,
                new_name=new_name,
                new_parent_id=new_parent_id,
                move_to_root=move_to_root,
            )
            _audit(
                "update",
                "directories" if node.node_type == "directory" else "secrets",
                resource_id=str(node.id),
                resource_path=node.full_path,
                details={"operation": "rename_or_move"},
            )
            flash(f"Updated path to '{node.full_path}'.", "success")
            return _htmx_redirect(url_for("web.node_detail", node_id=node_id))
    except (CorvusError, ValueError) as exc:
        msg = exc.message if isinstance(exc, CorvusError) else str(exc)
        status_code = exc.status_code if isinstance(exc, CorvusError) else 400
        _audit("update", "nodes", resource_id=str(node_id), status="deny" if status_code == 403 else "error", details={"error": msg})
        return _htmx_or_flash_error(msg, url_for("web.node_detail", node_id=node_id), status_code=status_code)


@web_bp.route("/nodes/<uuid:node_id>/delete", methods=["POST"])
def delete_node_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    recursive = request.form.get("recursive") == "true"
    parent_redirect = None

    try:
        with rls_session(sf, _ctx()) as session:
            node = session.get(Node, node_id)
            parent_redirect = node.parent_id if node else None
            path_before = node.full_path if node else None
            affected = soft_delete_node(
                session,
                node_id=node_id,
                deleted_by=_ctx().subject_id,
                recursive=recursive,
            )
            _audit(
                "delete",
                "directories" if affected[0].node_type == "directory" else "secrets",
                resource_id=str(node_id),
                resource_path=path_before,
                details={"soft_delete": True, "affected_count": len(affected)},
            )
            flash(f"Moved {len(affected)} item(s) to Trash.", "success")
            return _htmx_redirect(url_for("web.node_detail", node_id=parent_redirect) if parent_redirect else url_for("web.index"))
    except CorvusError as exc:
        _audit(
            "delete",
            "nodes",
            resource_id=str(node_id),
            status="deny" if exc.status_code == 403 else "error",
            details={"error": exc.message},
        )
        return _htmx_or_flash_error(exc.message, url_for("web.node_detail", node_id=node_id), status_code=exc.status_code)


@web_bp.route("/api/search", methods=["GET"])
def global_search_api():
    """RLS-enforced JSON search endpoint powering the Cmd+K / Ctrl+K command palette."""
    sf = current_app.extensions["corvus_session_factory"]
    q = request.args.get("q", "").strip()
    with rls_session(sf, _ctx()) as session:
        nav_perms = _nav_permissions(session)
        res = search_vault(session, query=q, caller_groups=_ctx().groups)
        for item in res["secrets"]:
            item["url"] = url_for("web.node_detail", node_id=uuid.UUID(item["id"]))
        for item in res["directories"]:
            item["url"] = url_for("web.node_detail", node_id=uuid.UUID(item["id"]))
        for item in res["roles"]:
            item["url"] = url_for("web.rbac_view", q=item["name"]) + "#roles"
        for item in res["groups"]:
            item["url"] = url_for("web.groups_view", q=item["name"])

        machine_accounts_out: list[dict[str, Any]] = []
        secret_types_out: list[dict[str, Any]] = []
        if q:
            like_pat = f"%{escape_sql_like(q)}%"
            st_rows = session.scalars(
                select(SecretType)
                .where(
                    or_(
                        SecretType.name.ilike(like_pat, escape="\\"),
                        SecretType.display_name.ilike(like_pat, escape="\\"),
                        SecretType.description.ilike(like_pat, escape="\\"),
                    )
                )
                .order_by(SecretType.display_name.asc())
                .limit(10)
            ).all()
            for st in st_rows:
                secret_types_out.append(
                    {
                        "id": str(st.id),
                        "name": st.name,
                        "display_name": st.display_name,
                        "url": url_for("web.secret_types_view", q=st.name),
                    }
                )

            if nav_perms["can_view_machine_accounts"]:
                ma_rows = session.scalars(
                    select(MachineAccount)
                    .where(
                        or_(
                            MachineAccount.name.ilike(like_pat, escape="\\"),
                            MachineAccount.description.ilike(like_pat, escape="\\"),
                        )
                    )
                    .order_by(MachineAccount.name.asc())
                    .limit(10)
                ).all()
                for ma in ma_rows:
                    machine_accounts_out.append(
                        {
                            "id": str(ma.id),
                            "name": ma.name,
                            "description": ma.description,
                            "enabled": ma.enabled,
                            "url": url_for("web.machine_accounts_view", q=ma.name),
                        }
                    )

        all_pages = [
            {
                "title": "Secrets",
                "subtitle": "Browse vault directories and encrypted secrets",
                "url": url_for("web.index"),
                "keywords": "vault tree folders",
            },
            {
                "title": "Expiring secrets",
                "subtitle": "Rotation deadlines and expired secrets",
                "url": url_for("web.expiring_view"),
                "keywords": "expiry certificates ttl",
            },
        ]
        if nav_perms["can_view_trash"]:
            all_pages.append(
                {
                    "title": "Trash",
                    "subtitle": "Restore or purge soft-deleted items",
                    "url": url_for("web.trash_view"),
                    "keywords": "deleted purge restore",
                }
            )
        all_pages.append(
            {
                "title": "Groups",
                "subtitle": "Synced OIDC identity groups and directory access",
                "url": url_for("web.groups_view"),
                "keywords": "oidc members",
            }
        )
        if nav_perms["can_view_rbac"]:
            all_pages.append(
                {
                    "title": "Roles & permissions",
                    "subtitle": "Manage roles and access bindings",
                    "url": url_for("web.rbac_view"),
                    "keywords": "rbac clusterrole rolebinding",
                }
            )
        if nav_perms["can_view_machine_accounts"]:
            all_pages.append(
                {
                    "title": "Machine accounts",
                    "subtitle": "Read-only service and ESO identities",
                    "url": url_for("web.machine_accounts_view"),
                    "keywords": "eso service tokens",
                }
            )
        all_pages.append(
            {
                "title": "Secret types",
                "subtitle": "Built-in and custom secret schemas",
                "url": url_for("web.secret_types_view"),
                "keywords": "schemas fields templates",
            }
        )
        if nav_perms["can_view_audit"]:
            all_pages.append(
                {
                    "title": "Audit logs",
                    "subtitle": "Immutable record of access and changes",
                    "url": url_for("web.audit_view"),
                    "keywords": "events security csv",
                }
            )
        all_pages.extend(
            [
                {
                    "title": "Profile",
                    "subtitle": "Account details and effective access",
                    "url": url_for("web.profile_view"),
                    "keywords": "user whoami",
                },
                {
                    "title": "Copy login command",
                    "subtitle": "Generate a ready-to-paste corvus CLI login command",
                    "url": url_for("web.cli_login_view"),
                    "keywords": "cli login token oc command terminal",
                },
                {
                    "title": "API tokens",
                    "subtitle": "Manage personal access tokens (/api/v1)",
                    "url": url_for("web.profile_view") + "#tokens",
                    "keywords": "pat bearer cli",
                },
                {
                    "title": "Settings",
                    "subtitle": "Theme, workspace preferences, and platform status",
                    "url": url_for("web.settings_view"),
                    "keywords": "dark light theme kek",
                },
            ]
        )

        if q:
            q_tokens = [tok for tok in q.lower().split() if tok]
            pages_out = [
                {k: v for k, v in p.items() if k != "keywords"}
                for p in all_pages
                if all(tok in f"{p['title']} {p['subtitle']} {p['keywords']}".lower() for tok in q_tokens)
            ]
        else:
            pages_out = [{k: v for k, v in p.items() if k != "keywords"} for p in all_pages]

        res["machine_accounts"] = machine_accounts_out
        res["secret_types"] = secret_types_out
        res["pages"] = pages_out
        return jsonify(res)


@web_bp.route("/trash", methods=["GET"])
def trash_view():
    sf = current_app.extensions["corvus_session_factory"]
    with rls_session(sf, _ctx()) as session:
        nav_perms = _nav_permissions(session)
        deleted_nodes = list(
            session.scalars(
                select(Node)
                .where(Node.deleted_at.is_not(None))
                .order_by(Node.deleted_at.desc())
            )
        )
        return render_template(
            "trash.html",
            active_nav="trash",
            ctx=_ctx(),
            nav_perms=nav_perms,
            deleted_nodes=deleted_nodes,
        )


@web_bp.route("/trash/<uuid:node_id>/restore", methods=["POST"])
def restore_node_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            restored = restore_node(session, node_id=node_id)
            _audit("restore", "nodes", resource_id=str(node_id), resource_path=restored[0].full_path, details={"count": len(restored)})
            flash(f"Restored {len(restored)} item(s) at '{restored[0].full_path}'.", "success")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.trash_view"))


@web_bp.route("/trash/<uuid:node_id>/purge", methods=["POST"])
def purge_node_route(node_id: uuid.UUID):
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            node = purge_node(session, node_id=node_id)
            _audit("purge", "nodes", resource_id=str(node_id), resource_path=node.full_path)
            flash(f"Permanently purged '{node.full_path}'.", "success")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.trash_view"))


@web_bp.route("/trash/empty", methods=["POST"])
def empty_trash_route():
    sf = current_app.extensions["corvus_session_factory"]
    try:
        with rls_session(sf, _ctx()) as session:
            purged = purge_all_trash(session)
            _audit("purge", "nodes", details={"action": "empty_trash", "count": len(purged), "paths": purged[:50]})
            if purged:
                flash(f"Permanently purged {len(purged)} item(s) from Trash.", "success")
            else:
                flash("No soft-deleted items were eligible to purge.", "warning")
    except CorvusError as exc:
        flash(exc.message, "error")
    return redirect(url_for("web.trash_view"))
