from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import String, and_, cast, or_, select, text
from sqlalchemy.orm import Session, joinedload

from corvus.db.models import Node, OidcGroup, Role, Secret, SecretType
from corvus.secrets.errors import escape_sql_like, has_permission
from corvus.secrets.metadata import format_label_chip, parse_search_tokens


@dataclass
class TreeNodeView:
    node: Node
    is_traversal_only: bool
    children: list["TreeNodeView"]


def build_accessible_tree(session: Session) -> list[TreeNodeView]:
    """Fetch all active nodes visible under PostgreSQL RLS and organize them into a nested tree."""
    rows = session.execute(
        select(
            Node,
            text(
                """
                CASE
                    WHEN nodes.node_type = 'directory'
                         AND NOT app.has_permission(nodes.ancestor_ltree, 'directories', 'get')
                         AND NOT app.has_permission(nodes.ancestor_ltree, 'directories', 'list')
                    THEN true
                    ELSE false
                END AS is_traversal_only
                """
            ),
        )
        .options(joinedload(Node.secret))
        .where(Node.deleted_at.is_(None))
        .order_by(Node.node_type.asc(), Node.name.asc())
    ).all()

    by_id: dict[uuid.UUID, TreeNodeView] = {}
    for node, is_traversal in rows:
        by_id[node.id] = TreeNodeView(node=node, is_traversal_only=bool(is_traversal), children=[])

    roots: list[TreeNodeView] = []
    for _node_id, view in by_id.items():
        parent_id = view.node.parent_id
        if parent_id and parent_id in by_id:
            by_id[parent_id].children.append(view)
        else:
            roots.append(view)

    def _sort_children(items: list[TreeNodeView]) -> None:
        items.sort(key=lambda item: (0 if item.node.node_type == "directory" else 1, item.node.name.lower()))
        for item in items:
            _sort_children(item.children)

    _sort_children(roots)
    return roots


def list_expiring_secrets(
    session: Session,
    *,
    within_days: int | None = None,
    expired_only: bool = False,
    now: datetime | None = None,
) -> list[tuple[Node, Secret]]:
    """List RLS-visible active secrets that have an expiry date, ordered soonest-first."""
    ref_now = now if now is not None else datetime.now(timezone.utc)
    stmt = (
        select(Node, Secret)
        .join(Secret, Secret.node_id == Node.id)
        .options(joinedload(Secret.secret_type))
        .where(
            Node.node_type == "secret",
            Node.deleted_at.is_(None),
            Secret.expires_at.is_not(None),
        )
    )
    if expired_only:
        stmt = stmt.where(Secret.expires_at <= ref_now)
    elif within_days is not None:
        cutoff = ref_now + timedelta(days=within_days)
        stmt = stmt.where(Secret.expires_at <= cutoff)

    stmt = stmt.order_by(Secret.expires_at.asc(), Node.full_path.asc())
    return [(n, s) for n, s in session.execute(stmt).all()]


def count_expiring_alerts(
    session: Session,
    *,
    warning_days: int = 30,
    now: datetime | None = None,
) -> tuple[int, int]:
    """Return (expired_count, expiring_soon_count) for RLS-visible active secrets."""
    ref_now = now if now is not None else datetime.now(timezone.utc)
    cutoff = ref_now + timedelta(days=warning_days)
    rows = session.execute(
        select(Secret.expires_at)
        .join(Node, Node.id == Secret.node_id)
        .where(
            Node.node_type == "secret",
            Node.deleted_at.is_(None),
            Secret.expires_at.is_not(None),
            Secret.expires_at <= cutoff,
        )
    ).scalars().all()
    expired = 0
    soon = 0
    for ts in rows:
        aware = ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
        if aware <= ref_now:
            expired += 1
        else:
            soon += 1
    return expired, soon


def search_vault(
    session: Session,
    *,
    query: str,
    caller_groups: list[str],
    limit: int = 20,
) -> dict[str, list[dict[str, Any]]]:
    """RLS-enforced global search across secrets (metadata labels + non-sensitive metadata), directories, roles, and groups."""
    q = query.strip()
    if not q:
        return {"secrets": [], "directories": [], "roles": [], "groups": []}

    label_tokens, text_tokens = parse_search_tokens(q)

    sec_conditions = [
        Node.node_type == "secret",
        Node.deleted_at.is_(None),
    ]
    for lk, lv in label_tokens:
        if lv == "":
            sec_conditions.append(Secret.custom_metadata.has_key(lk))
        else:
            sec_conditions.append(
                or_(
                    Secret.custom_metadata.contains({lk: lv}),
                    Secret.custom_metadata[lk].astext.ilike(f"%{escape_sql_like(lv)}%", escape="\\"),
                )
            )
    for tok in text_tokens:
        tok_pat = f"%{escape_sql_like(tok)}%"
        sec_conditions.append(
            or_(
                Node.name.ilike(tok_pat, escape="\\"),
                Node.full_path.ilike(tok_pat, escape="\\"),
                SecretType.name.ilike(tok_pat, escape="\\"),
                SecretType.display_name.ilike(tok_pat, escape="\\"),
                cast(Secret.non_sensitive_meta, String).ilike(tok_pat, escape="\\"),
                cast(Secret.custom_metadata, String).ilike(tok_pat, escape="\\"),
            )
        )

    sec_rows = session.execute(
        select(Node, Secret, SecretType)
        .join(Secret, Secret.node_id == Node.id)
        .join(SecretType, SecretType.id == Secret.secret_type_id)
        .where(and_(*sec_conditions))
        .order_by(Node.full_path.asc())
        .limit(limit)
    ).all()

    secrets_out: list[dict[str, Any]] = []
    q_lower = q.lower()
    for n, sec, st in sec_rows:
        meta_hints: list[str] = []
        custom_meta = sec.custom_metadata or {}
        matched_labels: list[str] = []
        other_labels: list[str] = []
        label_query_keys = {lk for lk, _ in label_tokens}
        for lk, lv in sorted(custom_meta.items()):
            chip = format_label_chip(lk, lv)
            if lk in label_query_keys or any(t.lower() in chip.lower() for t in text_tokens):
                matched_labels.append(chip)
            else:
                other_labels.append(chip)
        for chip in (matched_labels + other_labels)[:2]:
            meta_hints.append(chip)

        meta = sec.non_sensitive_meta or {}
        for key in ("subject_cn", "field_username", "field_host", "fingerprint_sha256"):
            if len(meta_hints) >= 3:
                break
            val = meta.get(key)
            if val:
                meta_hints.append(str(val))
        secrets_out.append(
            {
                "id": str(n.id),
                "name": n.name,
                "path": n.full_path,
                "secret_type": st.display_name,
                "labels": custom_meta,
                "hint": " · ".join(meta_hints[:3]),
            }
        )

    if label_tokens:
        return {
            "secrets": secrets_out,
            "directories": [],
            "roles": [],
            "groups": [],
        }

    pat = f"%{escape_sql_like(q)}%"

    dir_rows = session.scalars(
        select(Node)
        .where(
            Node.node_type == "directory",
            Node.deleted_at.is_(None),
            or_(Node.name.ilike(pat, escape="\\"), Node.full_path.ilike(pat, escape="\\")),
        )
        .order_by(Node.full_path.asc())
        .limit(10)
    ).all()
    dirs_out = [{"id": str(d.id), "name": d.name, "path": d.full_path} for d in dir_rows]

    roles_out: list[dict[str, Any]] = []
    if has_permission(session, None, "roles", "list"):
        role_rows = session.scalars(
            select(Role)
            .where(or_(Role.name.ilike(pat, escape="\\"), Role.description.ilike(pat, escape="\\")))
            .order_by(Role.name.asc())
            .limit(8)
        ).all()
        roles_out = [
            {"id": str(r.id), "name": r.name, "scope": r.scope, "description": r.description}
            for r in role_rows
        ]

    groups_set: set[str] = set()
    for gname in caller_groups:
        if q_lower in gname.lower():
            groups_set.add(gname)
    if has_permission(session, None, "roleBindings", "list"):
        grp_rows = session.scalars(
            select(OidcGroup.name).where(OidcGroup.name.ilike(pat, escape="\\")).order_by(OidcGroup.name.asc()).limit(8)
        ).all()
        for gname in grp_rows:
            groups_set.add(gname)
    groups_out = [{"name": gname} for gname in sorted(groups_set)[:8]]

    return {
        "secrets": secrets_out,
        "directories": dirs_out,
        "roles": roles_out,
        "groups": groups_out,
    }
