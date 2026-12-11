from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import String, and_, cast, func, or_, select, text
from sqlalchemy.orm import Session, joinedload

from corvus.crypto.envelope import EnvelopeCrypto
from corvus.db.models import (
    Node,
    OidcGroup,
    Role,
    Secret,
    SecretType,
    SecretVersion,
    node_uuid_to_ltree_label,
)
from corvus.secrets.expiry import extract_cert_not_after
from corvus.secrets.inspectors import extract_non_sensitive_metadata
from corvus.secrets.metadata import (
    format_label_chip,
    parse_search_tokens,
    validate_custom_metadata,
)
from corvus.secrets.schemas import SecretTypeSchemaSpec, validate_secret_payload

NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class CorvusError(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class PermissionDeniedError(CorvusError):
    def __init__(self, message: str = "Permission denied") -> None:
        super().__init__(message, status_code=403)


class NotFoundError(CorvusError):
    def __init__(self, message: str = "Resource not found") -> None:
        super().__init__(message, status_code=404)


@dataclass
class TreeNodeView:
    node: Node
    is_traversal_only: bool
    children: list["TreeNodeView"]


def validate_node_name(name: str) -> str:
    cleaned = name.strip()
    if not NODE_NAME_RE.match(cleaned):
        raise CorvusError(
            "Name must start with an alphanumeric character and contain only letters, digits, '.', '_', or '-' (max 128 chars)."
        )
    return cleaned


def normalize_path(path: str) -> str:
    cleaned = "/" + path.strip().strip("/")
    if cleaned == "/":
        return "/"
    return cleaned


def has_permission(
    session: Session,
    target_ltree: str | None,
    resource: str,
    verb: str,
) -> bool:
    result = session.execute(
        text("SELECT app.has_permission(CAST(:ltree AS ltree), :resource, :verb)"),
        {"ltree": target_ltree, "resource": resource, "verb": verb},
    ).scalar_one()
    return bool(result)


def record_node_access(session: Session, node_id: uuid.UUID) -> bool:
    result = session.execute(
        text("SELECT app.record_node_access(:node_id)"),
        {"node_id": node_id},
    ).scalar_one()
    return bool(result)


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
    for node_id, view in by_id.items():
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


def create_directory(
    session: Session,
    *,
    name: str,
    parent_id: uuid.UUID | None,
    created_by: str,
) -> Node:
    clean_name = validate_node_name(name)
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

    if not has_permission(session, ancestor_ltree, "directories", "create"):
        raise PermissionDeniedError(f"Not permitted to create directory at {full_path}")

    existing = session.scalar(
        select(Node).where(Node.full_path == full_path, Node.deleted_at.is_(None))
    )
    if existing:
        raise CorvusError(f"A node already exists at '{full_path}'", status_code=409)

    node = Node(
        id=node_id,
        parent_id=parent_id,
        name=clean_name,
        node_type="directory",
        full_path=full_path,
        ancestor_ltree=ancestor_ltree,
        created_by=created_by,
    )
    session.add(node)
    session.flush()
    return node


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

    node = Node(
        id=node_id,
        parent_id=parent_id,
        name=clean_name,
        node_type="secret",
        full_path=full_path,
        ancestor_ltree=ancestor_ltree,
        created_by=created_by,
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
    )
    session.add_all([node, secret, version])
    session.flush()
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
        raise NotFoundError("Secret not found")

    if not has_permission(session, node.ancestor_ltree, "secrets", "update"):
        raise PermissionDeniedError("Not permitted to update this secret")

    secret_type = node.secret.secret_type
    merged_payload = dict(raw_payload)

    if preserve_blank_secrets:
        schema = SecretTypeSchemaSpec.model_validate(secret_type.schema_spec)
        secret_ids = schema.secret_field_ids()
        blank_secret_ids = [
            fid for fid in secret_ids if merged_payload.get(fid) in (None, "")
        ]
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

    clean_note = change_note.strip()[:500] if change_note and change_note.strip() else None
    sv = SecretVersion(
        node_id=node.id,
        version=next_version,
        encrypted_payload=blob.encrypted_payload,
        wrapped_dek=blob.wrapped_dek,
        key_version=blob.key_version,
        change_note=clean_note,
        created_by=updated_by,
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
    node.updated_at = datetime.now(timezone.utc)
    session.add(sv)
    session.flush()
    return sv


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
        raise NotFoundError("Secret not found")

    if not has_permission(session, node.ancestor_ltree, "secrets", "update"):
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
        raise NotFoundError("Secret not found")

    if not has_permission(session, node.ancestor_ltree, "secrets", "update"):
        raise PermissionDeniedError("Not permitted to update this secret")

    clean_meta = validate_custom_metadata(custom_metadata)
    previous = dict(node.secret.custom_metadata or {})
    node.secret.custom_metadata = clean_meta
    node.updated_at = datetime.now(timezone.utc)
    session.flush()
    return node, previous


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
    return update_secret_value(
        session,
        crypto,
        node_id=node_id,
        raw_payload=old_payload,
        updated_by=updated_by,
        preserve_blank_secrets=False,
        change_note=change_note or f"Restored from v{source_version}",
    )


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

    # 1. Active Secrets (multi-token AND across label selectors and free-text terms)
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
                    Secret.custom_metadata[lk].astext.ilike(f"%{lv}%"),
                )
            )
    for tok in text_tokens:
        tok_pat = f"%{tok}%"
        sec_conditions.append(
            or_(
                Node.name.ilike(tok_pat),
                Node.full_path.ilike(tok_pat),
                SecretType.name.ilike(tok_pat),
                SecretType.display_name.ilike(tok_pat),
                cast(Secret.non_sensitive_meta, String).ilike(tok_pat),
                cast(Secret.custom_metadata, String).ilike(tok_pat),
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
        # Prioritize labels matching the query or present on the secret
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

    # Directories, Roles, and Groups are only searched when the query is not label-scoped
    if label_tokens:
        return {
            "secrets": secrets_out,
            "directories": [],
            "roles": [],
            "groups": [],
        }

    pat = f"%{q}%"

    # 2. Active Directories
    dir_rows = session.scalars(
        select(Node)
        .where(
            Node.node_type == "directory",
            Node.deleted_at.is_(None),
            or_(Node.name.ilike(pat), Node.full_path.ilike(pat)),
        )
        .order_by(Node.full_path.asc())
        .limit(10)
    ).all()
    dirs_out = [{"id": str(d.id), "name": d.name, "path": d.full_path} for d in dir_rows]

    # 3. Roles (only if caller can list roles)
    roles_out: list[dict[str, Any]] = []
    if has_permission(session, None, "roles", "list"):
        role_rows = session.scalars(
            select(Role)
            .where(or_(Role.name.ilike(pat), Role.description.ilike(pat)))
            .order_by(Role.name.asc())
            .limit(8)
        ).all()
        roles_out = [
            {"id": str(r.id), "name": r.name, "scope": r.scope, "description": r.description}
            for r in role_rows
        ]

    # 4. OIDC Groups (caller's own groups + synced groups if permitted to manage bindings)
    groups_set: set[str] = set()
    for gname in caller_groups:
        if q_lower in gname.lower():
            groups_set.add(gname)
    if has_permission(session, None, "roleBindings", "list"):
        grp_rows = session.scalars(
            select(OidcGroup.name).where(OidcGroup.name.ilike(pat)).order_by(OidcGroup.name.asc()).limit(8)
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
        raise NotFoundError("Secret not found")

    if not has_permission(session, node.ancestor_ltree, "secrets", "read_secret_value"):
        raise PermissionDeniedError("Missing secrets:read_secret_value permission")

    target_version = version or node.secret.current_version
    sv = session.scalar(
        select(SecretVersion).where(
            SecretVersion.node_id == node.id,
            SecretVersion.version == target_version,
        )
    )
    if not sv:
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
    return node, node.secret, sv, payload


def get_masked_secret_fields(
    secret_type: SecretType,
    non_sensitive_meta: dict[str, Any],
) -> list[dict[str, Any]]:
    """Build display field metadata without decrypting secret values."""
    schema = SecretTypeSchemaSpec.model_validate(secret_type.schema_spec)
    result: list[dict[str, Any]] = []
    for field in schema.inputs.fields:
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
    return result


def rename_or_move_node(
    session: Session,
    *,
    node_id: uuid.UUID,
    new_name: str | None = None,
    new_parent_id: uuid.UUID | None = None,
    move_to_root: bool = False,
) -> Node:
    node = session.get(Node, node_id)
    if not node or node.deleted_at is not None:
        raise NotFoundError("Node not found")

    resource = "directories" if node.node_type == "directory" else "secrets"
    if not has_permission(session, node.ancestor_ltree, resource, "update"):
        raise PermissionDeniedError(f"Not permitted to update {node.full_path}")

    target_name = validate_node_name(new_name) if new_name is not None else node.name
    label = node_uuid_to_ltree_label(node.id)

    if move_to_root:
        target_parent = None
        new_full_path = f"/{target_name}"
        new_ltree = label
    elif new_parent_id is not None and new_parent_id != node.parent_id:
        target_parent = session.get(Node, new_parent_id)
        if not target_parent or target_parent.deleted_at is not None or target_parent.node_type != "directory":
            raise NotFoundError("Destination parent directory not found")
        # Prevent moving a directory into itself or any descendant
        if node.node_type == "directory":
            is_cycle = session.execute(
                text("SELECT CAST(:dest AS ltree) <@ CAST(:src AS ltree)"),
                {"dest": target_parent.ancestor_ltree, "src": node.ancestor_ltree},
            ).scalar_one()
            if is_cycle:
                raise CorvusError("Cannot move a directory into itself or one of its descendants")
        new_full_path = f"{target_parent.full_path.rstrip('/')}/{target_name}"
        new_ltree = f"{target_parent.ancestor_ltree}.{label}"
    else:
        target_parent = session.get(Node, node.parent_id) if node.parent_id else None
        parent_prefix = target_parent.full_path.rstrip("/") if target_parent else ""
        new_full_path = f"{parent_prefix}/{target_name}"
        new_ltree = node.ancestor_ltree

    # Moving across directories requires create on destination as well as update on source
    if new_ltree != node.ancestor_ltree:
        if not has_permission(session, new_ltree, resource, "create"):
            raise PermissionDeniedError(f"Not permitted to move {resource} into destination path")

    if new_full_path != node.full_path:
        conflict = session.scalar(
            select(Node).where(
                Node.full_path == new_full_path,
                Node.deleted_at.is_(None),
                Node.id != node.id,
            )
        )
        if conflict:
            raise CorvusError(f"Destination path '{new_full_path}' already exists", status_code=409)

    node.name = target_name
    node.parent_id = target_parent.id if target_parent else None
    node.full_path = new_full_path
    node.ancestor_ltree = new_ltree
    node.updated_at = datetime.now(timezone.utc)
    session.flush()
    return node


def soft_delete_node(
    session: Session,
    *,
    node_id: uuid.UUID,
    deleted_by: str,
    recursive: bool = False,
) -> list[Node]:
    node = session.get(Node, node_id)
    if not node or node.deleted_at is not None:
        raise NotFoundError("Node not found")

    resource = "directories" if node.node_type == "directory" else "secrets"
    if not has_permission(session, node.ancestor_ltree, resource, "delete"):
        raise PermissionDeniedError(f"Not permitted to delete {node.full_path}")

    descendants = list(
        session.scalars(
            select(Node).where(
                text("nodes.ancestor_ltree <@ CAST(:ltree AS ltree)"),
                Node.id != node.id,
                Node.deleted_at.is_(None),
            ).params(ltree=node.ancestor_ltree)
        )
    )
    if descendants and not recursive:
        raise CorvusError(
            f"Directory '{node.full_path}' is not empty ({len(descendants)} child item(s)). Confirm recursive deletion to proceed.",
            status_code=409,
        )

    now = datetime.now(timezone.utc)
    affected = [node, *descendants]
    for item in affected:
        item_res = "directories" if item.node_type == "directory" else "secrets"
        if not has_permission(session, item.ancestor_ltree, item_res, "delete"):
            raise PermissionDeniedError(f"Not permitted to delete child {item.full_path}")
        item.deleted_at = now
        item.deleted_by = deleted_by
        item.updated_at = now

    session.flush()
    return affected


def restore_node(session: Session, *, node_id: uuid.UUID) -> list[Node]:
    node = session.get(Node, node_id)
    if not node or node.deleted_at is None:
        raise NotFoundError("Deleted node not found")

    # Ensure parent is active if parent_id is set
    if node.parent_id is not None:
        parent = session.get(Node, node.parent_id)
        if not parent or parent.deleted_at is not None:
            raise CorvusError(
                "Restore the parent directory first before restoring this item.",
                status_code=409,
            )

    conflict = session.scalar(
        select(Node).where(Node.full_path == node.full_path, Node.deleted_at.is_(None))
    )
    if conflict:
        raise CorvusError(
            f"An active node already exists at '{node.full_path}'. Rename or delete it before restoring.",
            status_code=409,
        )

    resource = "directories" if node.node_type == "directory" else "secrets"
    if not has_permission(session, node.ancestor_ltree, resource, "restore"):
        raise PermissionDeniedError(f"Not permitted to restore {node.full_path}")

    # Restore node and any descendants soft-deleted in the same batch (or underneath it)
    descendants = list(
        session.scalars(
            select(Node).where(
                text("nodes.ancestor_ltree <@ CAST(:ltree AS ltree)"),
                Node.id != node.id,
                Node.deleted_at.is_not(None),
            ).params(ltree=node.ancestor_ltree)
        )
    )
    affected = [node, *descendants]
    now = datetime.now(timezone.utc)
    for item in affected:
        item_res = "directories" if item.node_type == "directory" else "secrets"
        if not has_permission(session, item.ancestor_ltree, item_res, "restore"):
            raise PermissionDeniedError(f"Not permitted to restore child {item.full_path}")
        item.deleted_at = None
        item.deleted_by = None
        item.updated_at = now

    session.flush()
    return affected


def purge_node(session: Session, *, node_id: uuid.UUID) -> Node:
    node = session.get(Node, node_id)
    if not node or node.deleted_at is None:
        raise NotFoundError("Soft-deleted node not found")

    resource = "directories" if node.node_type == "directory" else "secrets"
    if not has_permission(session, node.ancestor_ltree, resource, "purge"):
        raise PermissionDeniedError(f"Not permitted to permanently purge {node.full_path}")

    session.delete(node)
    session.flush()
    return node


def purge_all_trash(session: Session) -> list[str]:
    """Permanently purge all RLS-visible soft-deleted items that the caller is permitted to purge."""
    deleted_nodes = list(
        session.scalars(
            select(Node)
            .where(Node.deleted_at.is_not(None))
            .order_by(func.length(Node.full_path).desc())
        )
    )
    purged_paths: list[str] = []
    for node in deleted_nodes:
        resource = "directories" if node.node_type == "directory" else "secrets"
        if not has_permission(session, node.ancestor_ltree, resource, "purge"):
            continue
        # Node may already have been cascade-deleted with a parent
        live = session.get(Node, node.id)
        if live is None:
            continue
        purged_paths.append(live.full_path)
        session.delete(live)
    session.flush()
    return purged_paths
