"""External Secrets Operator (ESO) provisioning, integration listing, and caller-safe RLS access simulation."""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from corvus.auth.machine_token import generate_machine_token
from corvus.db.models import MachineAccount, Node, Role, RoleBinding, Secret, SecretVersion
from corvus.db.rls import RLSContext, rls_session
from corvus.eso.manifests import flatten_prefix_secret_keys, sanitize_k8s_name
from corvus.rbac.service import create_or_update_role_binding
from corvus.secrets.expiry import evaluate_expiry
from corvus.secrets.metadata import parse_selector_expression
from corvus.secrets.schemas import SecretTypeSchemaSpec
from corvus.secrets.service import (
    CorvusError,
    NotFoundError,
    PermissionDeniedError,
    has_permission,
    normalize_path,
)

_MA_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _role_grants_secret_read(rules: list[dict[str, Any]] | None) -> bool:
    for rule in rules or []:
        resources = rule.get("resources") or []
        verbs = rule.get("verbs") or []
        res_ok = "*" in resources or "secrets" in resources
        verb_ok = "*" in verbs or "read_secret_value" in verbs
        if res_ok and verb_ok:
            return True
    return False


def list_eso_integrations(session: Session) -> list[dict[str, Any]]:
    """List visible MachineAccounts paired with their visible RoleBindings and ESO readiness status."""
    accounts = list(session.scalars(select(MachineAccount).order_by(MachineAccount.name.asc())))
    if not accounts:
        return []

    bindings = list(
        session.scalars(
            select(RoleBinding)
            .options(joinedload(RoleBinding.role), joinedload(RoleBinding.scope_node))
            .order_by(RoleBinding.name.asc())
        )
    )

    by_ma_name: dict[str, list[dict[str, Any]]] = {ma.name: [] for ma in accounts}
    for rb in bindings:
        for subj in rb.subjects or []:
            if subj.get("kind") == "MachineAccount":
                sname = subj.get("name", "")
                if sname in by_ma_name:
                    by_ma_name[sname].append(
                        {
                            "id": str(rb.id),
                            "name": rb.name,
                            "role_name": rb.role.name if rb.role else "unknown",
                            "scope_path": rb.scope_node.full_path if rb.scope_node else "Cluster (*)",
                            "scope_node_id": str(rb.scope_node_id) if rb.scope_node_id else None,
                            "grants_secret_read": _role_grants_secret_read(rb.role.rules if rb.role else []),
                        }
                    )

    now = datetime.now(timezone.utc)
    out: list[dict[str, Any]] = []
    for ma in accounts:
        is_expired = bool(ma.expires_at and ma.expires_at <= now)
        ma_bindings = by_ma_name.get(ma.name, [])
        out.append(
            {
                "account": ma,
                "is_expired": is_expired,
                "is_active": bool(ma.enabled and not is_expired),
                "bindings": ma_bindings,
                "has_secret_read_binding": any(b["grants_secret_read"] for b in ma_bindings),
            }
        )
    return out


def list_eso_readable_roles(session: Session) -> list[Role]:
    """List visible Roles that grant secrets:read_secret_value, placing built-in 'eso-reader' first."""
    roles = list(session.scalars(select(Role).order_by(Role.name.asc())))
    eligible = [r for r in roles if _role_grants_secret_read(r.rules)]
    eligible.sort(key=lambda r: (0 if r.name == "eso-reader" else 1, r.name.lower()))
    return eligible


def _unique_binding_name(session: Session, ma_name: str, dir_path: str) -> str:
    dir_slug = sanitize_k8s_name(dir_path.strip("/").replace("/", "-"), fallback="dir", max_len=48)
    ma_slug = sanitize_k8s_name(ma_name, fallback="eso", max_len=48)
    base = f"eso-{ma_slug}-{dir_slug}"[:110].strip("-")
    candidate = base
    suffix = 2
    while session.scalar(select(RoleBinding.id).where(RoleBinding.name == candidate)):
        candidate = f"{base[:100]}-{suffix}"
        suffix += 1
    return candidate


def provision_eso_wizard(
    session: Session,
    *,
    actor_id: str,
    identity_mode: str,
    existing_ma_id: uuid.UUID | None = None,
    new_ma_name: str = "",
    new_ma_description: str = "",
    new_ma_expires_days: int | None = None,
    scope_dir_ids: list[uuid.UUID] | None = None,
    role_name: str = "eso-reader",
) -> dict[str, Any]:
    """Atomically provision MachineAccount (optional) and directory RoleBindings under caller RLS."""
    generated_token: str | None = None
    created_account = False
    ma: MachineAccount | None = None

    if identity_mode == "create":
        if not has_permission(session, None, "machineAccounts", "create"):
            raise PermissionDeniedError("Not permitted to create MachineAccounts")
        clean_name = new_ma_name.strip()
        if not clean_name or not _MA_NAME_RE.match(clean_name):
            raise CorvusError(
                "MachineAccount name must start with an alphanumeric character and contain only letters, digits, '.', '_', or '-' (max 128 chars)."
            )
        if session.scalar(select(MachineAccount).where(MachineAccount.name == clean_name)):
            raise CorvusError(f"MachineAccount '{clean_name}' already exists", status_code=409)

        expires_at = None
        if new_ma_expires_days is not None and new_ma_expires_days > 0:
            expires_at = datetime.now(timezone.utc) + timedelta(days=new_ma_expires_days)

        full_token, prefix, token_hash = generate_machine_token()
        ma = MachineAccount(
            name=clean_name,
            description=new_ma_description.strip()[:500],
            token_prefix=prefix,
            token_hash=token_hash,
            expires_at=expires_at,
            enabled=True,
            created_by=actor_id,
        )
        session.add(ma)
        session.flush()
        generated_token = full_token
        created_account = True
    elif identity_mode == "existing":
        if existing_ma_id is None:
            raise CorvusError("Select an existing MachineAccount or choose Create new MachineAccount")
        ma = session.get(MachineAccount, existing_ma_id)
        if not ma:
            raise NotFoundError("Selected MachineAccount not found or not accessible")
    elif identity_mode == "manifest_only":
        return {
            "machine_account": None,
            "generated_token": None,
            "created_account": False,
            "created_bindings": [],
            "skipped_bindings": [],
        }
    else:
        raise CorvusError(f"Unsupported identity mode '{identity_mode}'")

    assert ma is not None
    clean_role = (role_name or "eso-reader").strip() or "eso-reader"
    created_bindings: list[dict[str, str]] = []
    skipped_bindings: list[dict[str, str]] = []

    unique_dir_ids: list[uuid.UUID] = []
    for did in scope_dir_ids or []:
        if did not in unique_dir_ids:
            unique_dir_ids.append(did)

    if unique_dir_ids:
        target_role = session.scalar(select(Role).where(Role.name == clean_role))
        if not target_role:
            raise NotFoundError(f"Role '{clean_role}' not found")

        for dir_id in unique_dir_ids:
            dir_node = session.get(Node, dir_id)
            if not dir_node or dir_node.deleted_at is not None or dir_node.node_type != "directory":
                raise NotFoundError(f"Target directory '{dir_id}' not found or not accessible")

            # Check if an equivalent RoleBinding already binds this MachineAccount + role on this directory
            existing_bindings = list(
                session.scalars(
                    select(RoleBinding).where(
                        RoleBinding.scope_node_id == dir_node.id,
                        RoleBinding.role_id == target_role.id,
                    )
                )
            )
            already_bound = None
            for rb in existing_bindings:
                for subj in rb.subjects or []:
                    if subj.get("kind") == "MachineAccount" and subj.get("name") == ma.name:
                        already_bound = rb
                        break
                if already_bound:
                    break

            if already_bound is not None:
                skipped_bindings.append(
                    {
                        "name": already_bound.name,
                        "role_name": clean_role,
                        "scope_path": dir_node.full_path,
                    }
                )
                continue

            binding_name = _unique_binding_name(session, ma.name, dir_node.full_path)
            rb, _created = create_or_update_role_binding(
                session,
                name=binding_name,
                role_name=clean_role,
                scope_node_id=dir_node.id,
                subjects=[{"kind": "MachineAccount", "name": ma.name}],
                actor_id=actor_id,
                enforce_rbac=True,
            )
            created_bindings.append(
                {
                    "id": str(rb.id),
                    "name": rb.name,
                    "role_name": clean_role,
                    "scope_path": dir_node.full_path,
                }
            )

    return {
        "machine_account": ma,
        "generated_token": generated_token,
        "created_account": created_account,
        "created_bindings": created_bindings,
        "skipped_bindings": skipped_bindings,
    }


def simulate_eso_access(
    session_factory,
    *,
    caller_session: Session,
    ma_id: uuid.UUID,
    mode: str,
    path: str | None = None,
    prefix: str | None = None,
    selector: str | None = None,
    warning_days: int = 30,
) -> dict[str, Any]:
    """Simulate real PostgreSQL RLS access as a MachineAccount without decrypting plaintext,
    intersecting displayed secret details with the logged-in caller's own RLS visibility."""
    if not has_permission(caller_session, None, "machineAccounts", "list"):
        raise PermissionDeniedError("Not permitted to test MachineAccount access")

    ma = caller_session.get(MachineAccount, ma_id)
    if not ma:
        raise NotFoundError("MachineAccount not found or not accessible")

    clean_mode = (mode or "path").strip().lower()
    if clean_mode not in {"path", "prefix"}:
        raise CorvusError("Test mode must be 'path' or 'prefix'")

    clean_selector = (selector or "").strip()
    selector_clauses: list[tuple[str, str | None]] = []
    if clean_mode == "prefix" and clean_selector:
        try:
            selector_clauses = parse_selector_expression(clean_selector)
        except ValueError as exc:
            return {
                "http_status": 400,
                "ok": False,
                "account_name": ma.name,
                "mode": clean_mode,
                "target": prefix or "/",
                "selector": clean_selector,
                "message": str(exc),
                "remediation": "Use label selector syntax, e.g. env=prod,team=payments or pci-dss=.",
                "resolved_secrets": [],
                "hidden_by_caller_rls_count": 0,
                "total_matched_count": 0,
            }

    now = datetime.now(timezone.utc)
    if not ma.enabled:
        return {
            "http_status": 401,
            "ok": False,
            "account_name": ma.name,
            "mode": clean_mode,
            "target": (path or "") if clean_mode == "path" else (prefix or "/"),
            "selector": clean_selector or None,
            "message": f"MachineAccount '{ma.name}' is disabled; ESO webhook requests will fail with 401 Unauthorized.",
            "remediation": "Enable this MachineAccount on the Machine Accounts page.",
            "resolved_secrets": [],
            "hidden_by_caller_rls_count": 0,
            "total_matched_count": 0,
        }
    if ma.expires_at and ma.expires_at <= now:
        return {
            "http_status": 401,
            "ok": False,
            "account_name": ma.name,
            "mode": clean_mode,
            "target": (path or "") if clean_mode == "path" else (prefix or "/"),
            "selector": clean_selector or None,
            "message": f"MachineAccount '{ma.name}' token expired on {ma.expires_at.strftime('%Y-%m-%d %H:%M UTC')}.",
            "remediation": "Rotate the MachineAccount token and update the Kubernetes Secret.",
            "resolved_secrets": [],
            "hidden_by_caller_rls_count": 0,
            "total_matched_count": 0,
        }

    # Capture active secret IDs visible to the logged-in web user to prevent cross-scope path leakage
    caller_visible_ids = set(
        caller_session.scalars(
            select(Node.id).where(Node.node_type == "secret", Node.deleted_at.is_(None))
        ).all()
    )

    ma_ctx = RLSContext(subject_type="machine_account", subject_id=ma.name, groups=())

    with rls_session(session_factory, ma_ctx) as ma_session:
        if clean_mode == "path":
            raw_path = (path or "").strip()
            if not raw_path:
                raise CorvusError("Provide a secret path to test (e.g. /prod/db-password)")
            clean_path = normalize_path(raw_path)
            target_node = ma_session.scalar(
                select(Node)
                .options(joinedload(Node.secret).joinedload(Secret.secret_type))
                .where(
                    Node.full_path == clean_path,
                    Node.node_type == "secret",
                    Node.deleted_at.is_(None),
                )
            )
            if not target_node or not target_node.secret:
                parent_hint = clean_path.rsplit("/", 1)[0] or "/"
                return {
                    "http_status": 404,
                    "ok": False,
                    "account_name": ma.name,
                    "mode": "path",
                    "target": clean_path,
                    "selector": None,
                    "message": f"Secret '{clean_path}' not found or not accessible for MachineAccount '{ma.name}'.",
                    "remediation": f"Bind the 'eso-reader' Role to MachineAccount:{ma.name} on '{parent_hint}' (or an ancestor directory).",
                    "resolved_secrets": [],
                    "hidden_by_caller_rls_count": 0,
                    "total_matched_count": 0,
                }

            can_read_val = has_permission(ma_session, target_node.ancestor_ltree, "secrets", "read_secret_value")
            ver_count = int(
                ma_session.scalar(
                    select(func.count())
                    .select_from(SecretVersion)
                    .where(
                        SecretVersion.node_id == target_node.id,
                        SecretVersion.version == target_node.secret.current_version,
                    )
                )
                or 0
            )
            if not can_read_val or ver_count == 0:
                return {
                    "http_status": 403,
                    "ok": False,
                    "account_name": ma.name,
                    "mode": "path",
                    "target": clean_path,
                    "selector": None,
                    "message": f"MachineAccount '{ma.name}' can see metadata but lacks 'secrets:read_secret_value' on '{clean_path}'.",
                    "remediation": "Bind a role that includes secrets:read_secret_value (such as built-in 'eso-reader').",
                    "resolved_secrets": [],
                    "hidden_by_caller_rls_count": 0,
                    "total_matched_count": 0,
                }

            if target_node.id not in caller_visible_ids:
                return {
                    "http_status": 200,
                    "ok": True,
                    "account_name": ma.name,
                    "mode": "path",
                    "target": clean_path,
                    "selector": None,
                    "message": "MachineAccount has valid ESO read access, but details are withheld because your user session lacks access to this secret.",
                    "remediation": None,
                    "resolved_secrets": [],
                    "hidden_by_caller_rls_count": 1,
                    "total_matched_count": 1,
                }

            sec = target_node.secret
            schema = SecretTypeSchemaSpec.model_validate(sec.secret_type.schema_spec)
            exp = evaluate_expiry(sec.expires_at, warning_days=warning_days)
            return {
                "http_status": 200,
                "ok": True,
                "account_name": ma.name,
                "mode": "path",
                "target": clean_path,
                "selector": None,
                "message": f"ESO webhook access verified for '{clean_path}' (v{sec.current_version}).",
                "remediation": None,
                "resolved_secrets": [
                    {
                        "path": target_node.full_path,
                        "type": sec.secret_type.display_name,
                        "version": sec.current_version,
                        "expiry": exp,
                        "labels": sec.custom_metadata or {},
                        "field_ids": [f.id for f in schema.inputs.fields],
                        "flat_keys": [],
                    }
                ],
                "hidden_by_caller_rls_count": 0,
                "total_matched_count": 1,
            }

        # Prefix bulk-fetch simulation
        raw_prefix = (prefix or "/").strip() or "/"
        clean_prefix = normalize_path(raw_prefix).rstrip("/")
        like_pattern = f"{clean_prefix}/%" if clean_prefix else "/%"
        stmt = (
            select(Node)
            .join(Secret, Secret.node_id == Node.id)
            .options(joinedload(Node.secret).joinedload(Secret.secret_type))
            .where(
                Node.node_type == "secret",
                Node.deleted_at.is_(None),
                Node.full_path.like(like_pattern),
            )
        )
        for sel_k, sel_v in selector_clauses:
            if sel_v is None:
                stmt = stmt.where(Secret.custom_metadata.has_key(sel_k))
            else:
                stmt = stmt.where(Secret.custom_metadata.contains({sel_k: sel_v}))

        nodes = list(ma_session.scalars(stmt.order_by(Node.full_path.asc())))
        resolved: list[dict[str, Any]] = []
        hidden_count = 0
        total_matched = 0

        for node in nodes:
            if not node.secret:
                continue
            if not has_permission(ma_session, node.ancestor_ltree, "secrets", "read_secret_value"):
                continue
            ver_count = int(
                ma_session.scalar(
                    select(func.count())
                    .select_from(SecretVersion)
                    .where(
                        SecretVersion.node_id == node.id,
                        SecretVersion.version == node.secret.current_version,
                    )
                )
                or 0
            )
            if ver_count == 0:
                continue

            total_matched += 1
            if node.id not in caller_visible_ids:
                hidden_count += 1
                continue

            sec = node.secret
            schema = SecretTypeSchemaSpec.model_validate(sec.secret_type.schema_spec)
            field_ids = [f.id for f in schema.inputs.fields]
            flat_map = flatten_prefix_secret_keys(clean_prefix, node.full_path, field_ids)
            exp = evaluate_expiry(sec.expires_at, warning_days=warning_days)
            resolved.append(
                {
                    "path": node.full_path,
                    "type": sec.secret_type.display_name,
                    "version": sec.current_version,
                    "expiry": exp,
                    "labels": sec.custom_metadata or {},
                    "field_ids": field_ids,
                    "flat_keys": list(flat_map.values()),
                }
            )

        target_display = f"{clean_prefix}/" if clean_prefix else "/"
        if total_matched == 0:
            remediation = (
                f"No secrets matched under '{target_display}'"
                + (f" with selector '{clean_selector}'" if clean_selector else "")
                + f". Verify '{ma.name}' has an 'eso-reader' RoleBinding on '{clean_prefix or '/'}' (or an ancestor) and that secrets match the label selector."
            )
        else:
            remediation = None

        return {
            "http_status": 200,
            "ok": total_matched > 0,
            "account_name": ma.name,
            "mode": "prefix",
            "target": target_display,
            "selector": clean_selector or None,
            "message": f"Resolved {total_matched} secret(s) under '{target_display}'"
            + (f" matching '{clean_selector}'." if clean_selector else "."),
            "remediation": remediation,
            "resolved_secrets": resolved,
            "hidden_by_caller_rls_count": hidden_count,
            "total_matched_count": total_matched,
        }
