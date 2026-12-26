from __future__ import annotations

import json
import re

from sqlalchemy import select

from corvus.auth.machine_token import generate_machine_token
from corvus.db.models import AuditLog, MachineAccount, Node, SecretType, SecretVersion
from corvus.db.rls import RLSContext, rls_session
from corvus.rbac.service import create_or_update_role, create_or_update_role_binding
from corvus.secrets.service import (
    create_directory,
    create_secret,
    decrypt_secret_version,
)

ADMIN_CTX = RLSContext(subject_type="user", subject_id="admin@corvus.local", groups=("admins",))
DEV_CTX = RLSContext(subject_type="user", subject_id="dev@corvus.local", groups=("developers",))
META_CTX = RLSContext(subject_type="user", subject_id="meta@corvus.local", groups=("metadata-only",))
STRANGER_CTX = RLSContext(subject_type="user", subject_id="stranger@corvus.local", groups=("none",))


def _proxy_headers(email: str, groups: str = "") -> dict[str, str]:
    return {
        "X-Corvus-Proxy-Secret": "test-proxy-secret",
        "X-Forwarded-Email": email,
        "X-Forwarded-User": email,
        "X-Forwarded-Groups": groups,
    }


def _extract_csrf(html: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert m, "CSRF meta tag not found"
    return m.group(1)



def test_machine_accounts_ui_eso_removal_audit_dedupe_and_token_cache(pg_app):
    """Verify /machine-accounts RBAC & token badges, complete removal of ESO wizard/snippets/tester,
    ESO audit deduplication, and immediate token cache invalidation on rotation/disable."""
    import yaml

    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    client = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")
    dev_headers = _proxy_headers("dev@corvus.local", "developers")

    with rls_session(sf, ADMIN_CTX) as session:
        prod_dir = create_directory(session, name="prod", parent_id=None, created_by=ADMIN_CTX.subject_id)
        acct_type = session.scalar(select(SecretType).where(SecretType.name == "account"))
        assert acct_type is not None
        s_db = create_secret(
            session,
            crypto,
            name="db-primary",
            parent_id=prod_dir.id,
            secret_type_id=acct_type.id,
            raw_payload={"username": "pay_svc", "password": "SUPER_SECRET_DB_PASSWORD_XYZ"},
            created_by=ADMIN_CTX.subject_id,
        )
        s_db_id = s_db.id
        prod_dir_id = prod_dir.id

    # 1. /machine-accounts requires machineAccounts:list (dev gets 403); /external-access redirects
    assert client.get("/machine-accounts", headers=dev_headers).status_code == 403
    redir = client.get("/external-access", headers=admin_headers)
    assert redir.status_code == 302
    assert redir.headers["Location"].endswith("/machine-accounts")

    # 2. ESO Wizard, Tester, Settings tab, and per-secret/dir integration buttons are completely absent
    ma_page = client.get("/machine-accounts", headers=admin_headers)
    assert ma_page.status_code == 200
    ma_html = ma_page.get_data(as_text=True)
    admin_csrf = _extract_csrf(ma_html)
    assert "External Secrets setup wizard" not in ma_html
    assert "Access Tester" not in ma_html
    assert "eso/wizard" not in ma_html
    assert "eso/test" not in ma_html

    settings_html = client.get("/settings", headers=admin_headers).get_data(as_text=True)
    assert "External Secrets Operator" not in settings_html
    assert "CORVUS_ESO_BASE_URL" not in settings_html

    secret_html = client.get(f"/nodes/{s_db_id}", headers=admin_headers).get_data(as_text=True)
    assert "Connect to Kubernetes" not in secret_html
    assert "ExternalSecret" not in secret_html

    dir_html = client.get(f"/directories/{prod_dir_id}", headers=admin_headers).get_data(as_text=True)
    assert "Sync folder to Kubernetes" not in dir_html
    assert "ExternalSecret" not in dir_html

    assert client.post("/external-access/eso/wizard/provision", data={"_csrf_token": admin_csrf}, headers=admin_headers).status_code == 404
    assert client.post("/external-access/eso/test", data={"_csrf_token": admin_csrf}, headers=admin_headers).status_code == 404

    # 3. YAML-created MachineAccount without token shows "No token" badge with rotate guidance tooltip
    ma_yaml = yaml.safe_dump(
        {
            "apiVersion": "corvus.io/v1alpha1",
            "kind": "MachineAccount",
            "metadata": {"name": "eso-yaml-sa"},
            "spec": {"description": "Tokenless SA via YAML", "enabled": True},
        }
    )
    rb_yaml = yaml.safe_dump(
        {
            "apiVersion": "corvus.io/v1alpha1",
            "kind": "RoleBinding",
            "metadata": {"name": "eso-yaml-sa-reader", "directoryPath": "/prod"},
            "roleRef": {"kind": "ClusterRole", "name": "secret-reader"},
            "subjects": [{"kind": "MachineAccount", "name": "eso-yaml-sa"}],
        }
    )
    r_yaml = client.post(
        "/yaml",
        data={"_csrf_token": admin_csrf, "yaml_text": ma_yaml + "\n---\n" + rb_yaml},
        headers=admin_headers,
    )
    assert r_yaml.status_code == 200
    assert "Applied 2 CRD resource(s)." in r_yaml.get_data(as_text=True)
    ma_html_after = client.get("/machine-accounts", headers=admin_headers).get_data(as_text=True)
    assert "eso-yaml-sa" in ma_html_after
    assert ">No token<" in ma_html_after
    assert "rotate to issue" in ma_html_after

    # Look up MA ID and rotate to issue initial token
    with rls_session(sf, ADMIN_CTX) as session:
        ma = session.scalar(select(MachineAccount).where(MachineAccount.name == "eso-yaml-sa"))
        assert ma is not None
        ma_id = ma.id

    rot1 = client.post(
        f"/machine-accounts/{ma_id}/rotate",
        data={"_csrf_token": admin_csrf, "expires_days": "30"},
        headers=admin_headers,
    )
    assert rot1.status_code == 200
    rot1_html = rot1.get_data(as_text=True)
    assert "mockup-code bg-neutral" in rot1_html
    tok_match = re.search(r"(corvus_ma_[A-Za-z0-9_-]+)", rot1_html)
    assert tok_match is not None
    tok1 = tok_match.group(1)

    ma_html_active = client.get("/machine-accounts", headers=admin_headers).get_data(as_text=True)
    assert ">No token<" not in ma_html_active

    # 4. ESO audit deduplication: two identical fetches within dedupe window create 1 "allow" audit row
    eso_h1 = {"Authorization": f"Bearer {tok1}"}
    assert client.get("/api/v1/eso/webhook?path=/prod/db-primary", headers=eso_h1).status_code == 200
    assert client.get("/api/v1/eso/webhook?path=/prod/db-primary", headers=eso_h1).status_code == 200

    with rls_session(sf, ADMIN_CTX) as session:
        rows = session.scalars(
            select(AuditLog).where(
                AuditLog.action == "eso_fetch",
                AuditLog.status == "allow",
                AuditLog.actor_id == "eso-yaml-sa",
                AuditLog.resource_path == "/prod/db-primary",
            )
        ).all()
        assert len(rows) == 1

    # When dedupe window is disabled (0), identical fetch logs a second row
    cfg = pg_app.extensions["corvus_config"]
    orig_dedupe = cfg.eso_audit_dedupe_seconds
    object.__setattr__(cfg, "eso_audit_dedupe_seconds", 0)
    try:
        assert client.get("/api/v1/eso/webhook?path=/prod/db-primary", headers=eso_h1).status_code == 200
        with rls_session(sf, ADMIN_CTX) as session:
            rows_after = session.scalars(
                select(AuditLog).where(
                    AuditLog.action == "eso_fetch",
                    AuditLog.status == "allow",
                    AuditLog.actor_id == "eso-yaml-sa",
                    AuditLog.resource_path == "/prod/db-primary",
                )
            ).all()
            assert len(rows_after) == 2
    finally:
        object.__setattr__(cfg, "eso_audit_dedupe_seconds", orig_dedupe)

    # 5. Rotating MachineAccount immediately invalidates previous token (no stale cache hit)
    rot2 = client.post(
        f"/machine-accounts/{ma_id}/rotate",
        data={"_csrf_token": admin_csrf, "expires_days": "30"},
        headers=admin_headers,
    )
    assert rot2.status_code == 200
    tok2_match = re.search(r"(corvus_ma_[A-Za-z0-9_-]+)", rot2.get_data(as_text=True))
    assert tok2_match is not None
    tok2 = tok2_match.group(1)
    assert tok2 != tok1

    assert client.get("/api/v1/eso/webhook?path=/prod/db-primary", headers={"Authorization": f"Bearer {tok1}"}).status_code == 401
    assert client.get("/api/v1/eso/webhook?path=/prod/db-primary", headers={"Authorization": f"Bearer {tok2}"}).status_code == 200

    # Disabling MachineAccount immediately rejects tok2 even if cached in-process
    client.post(f"/machine-accounts/{ma_id}/toggle", data={"_csrf_token": admin_csrf}, headers=admin_headers)
    assert client.get("/api/v1/eso/webhook?path=/prod/db-primary", headers={"Authorization": f"Bearer {tok2}"}).status_code == 401


def test_ux_ui_remediation_rbac_gating_htmx_forms_search_and_consistency(pg_app):
    """Verify read-only UI permission gating, inline HTMX modal validation & HX-Redirect/HX-Retarget,
    MachineAccount rotation expiry modal, version restore change_note & #tab redirects,
    audit action filter completeness, and Command Palette /api/search extensions."""
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    client = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")
    dev_headers = _proxy_headers("dev@corvus.local", "developers")
    aud_headers = _proxy_headers("rbacview@corvus.local", "rbac-auditors")

    with rls_session(sf, ADMIN_CTX) as session:
        ux_dir = create_directory(session, name="ux-prod", parent_id=None, created_by=ADMIN_CTX.subject_id)
        acct_type = session.scalar(select(SecretType).where(SecretType.name == "account"))
        assert acct_type is not None
        sec = create_secret(
            session,
            crypto,
            name="api-creds",
            parent_id=ux_dir.id,
            secret_type_id=acct_type.id,
            raw_payload={"username": "svc", "password": "pw-v1"},
            created_by=ADMIN_CTX.subject_id,
            custom_metadata={"env": "prod"},
        )
        create_or_update_role_binding(
            session,
            name="dev-ux-viewer",
            role_name="secret-viewer",
            scope_node_id=ux_dir.id,
            subjects=[{"kind": "Group", "name": "developers"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        # Custom role + read-only RBAC auditor role
        create_or_update_role(
            session,
            name="custom-ux-role",
            scope="directory",
            description="Custom role for RBAC UI check",
            rules=[{"apiGroups": ["corvus.io"], "resources": ["secrets"], "verbs": ["get", "list"]}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role(
            session,
            name="rbac-readonly-auditor",
            scope="cluster",
            description="List roles and bindings only",
            rules=[{"apiGroups": ["corvus.io"], "resources": ["roles", "roleBindings"], "verbs": ["get", "list"]}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="rbac-auditors-binding",
            role_name="rbac-readonly-auditor",
            scope_node_id=None,
            subjects=[{"kind": "Group", "name": "rbac-auditors"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        ux_dir_id = ux_dir.id
        sec_id = sec.id

    # 1. Read-only secret-viewer UI checks
    dev_sec_html = client.get(f"/nodes/{sec_id}", headers=dev_headers).get_data(as_text=True)
    assert "<span>Actions</span>" not in dev_sec_html
    assert 'id="modal-backdrop"' not in dev_sec_html  # uses class="modal-backdrop"
    assert 'class="modal-backdrop"' in dev_sec_html

    dev_dir_html = client.get(f"/nodes/{ux_dir_id}", headers=dev_headers).get_data(as_text=True)
    assert "Remove RoleBinding" not in dev_dir_html
    assert "Read-only YAML export" in dev_dir_html

    dev_yaml_html = client.get("/yaml", headers=dev_headers).get_data(as_text=True)
    assert "Read-only YAML access" in dev_yaml_html
    assert ">Apply YAML<" not in dev_yaml_html

    dev_st_html = client.get("/secret-types", headers=dev_headers).get_data(as_text=True)
    assert "Read-only YAML export" in dev_st_html

    # Read-only RBAC auditor sees custom role & bindings WITHOUT Delete or New binding buttons
    aud_rbac_html = client.get("/rbac", headers=aud_headers).get_data(as_text=True)
    assert 'x-data="rbacTabs"' in aud_rbac_html
    assert "Kind &amp; source" in aud_rbac_html
    assert "badge badge-ghost badge-xs whitespace-nowrap\">Built-in</span>" in aud_rbac_html
    assert "custom-ux-role" in aud_rbac_html
    assert "New binding" not in aud_rbac_html
    assert "Delete role" not in aud_rbac_html
    assert "Delete RoleBinding" not in aud_rbac_html

    # 2. HTMX inline form validation & HX-Redirect / HX-Retarget
    admin_index = client.get("/", headers=admin_headers).get_data(as_text=True)
    admin_csrf = _extract_csrf(admin_index)
    hx_admin = {**admin_headers, "X-CSRFToken": admin_csrf, "HX-Request": "true"}

    # Duplicate directory returns 409 inline feedback partial (no redirect)
    dup_dir = client.post("/directories", data={"_csrf_token": admin_csrf, "name": "ux-prod"}, headers=hx_admin)
    assert dup_dir.status_code == 409
    assert 'role="alert"' in dup_dir.get_data(as_text=True)

    # Valid directory via HTMX returns 200 + HX-Redirect
    ok_dir = client.post("/directories", data={"_csrf_token": admin_csrf, "name": "ux-staging"}, headers=hx_admin)
    assert ok_dir.status_code == 200
    assert "/nodes/" in ok_dir.headers.get("HX-Redirect", "")

    # PAT creation via HTMX: returns HX-Retarget: body and masks $CORVUS_TOKEN in visible curl preview
    pat_hx = client.post(
        "/profile/tokens",
        data={"_csrf_token": admin_csrf, "name": "ux-cli-pat", "expires_days": "30"},
        headers=hx_admin,
    )
    assert pat_hx.status_code == 200
    assert pat_hx.headers.get("HX-Retarget") == "body"
    assert "no-store" in pat_hx.headers.get("Cache-Control", "")
    pat_html = pat_hx.get_data(as_text=True)
    assert "Bearer $CORVUS_TOKEN" in pat_html

    # Duplicate PAT via HTMX returns 409 inline alert
    pat_dup = client.post(
        "/profile/tokens",
        data={"_csrf_token": admin_csrf, "name": "ux-cli-pat", "expires_days": "30"},
        headers=hx_admin,
    )
    assert pat_dup.status_code == 409
    assert 'role="alert"' in pat_dup.get_data(as_text=True)

    # 3. MachineAccount create & #modal-rotate-ma preserving/setting expires_days
    ma_hx = client.post(
        "/machine-accounts",
        data={"_csrf_token": admin_csrf, "name": "ux-ma-eso", "description": "UX ESO SA", "expires_days": "90"},
        headers=hx_admin,
    )
    assert ma_hx.status_code == 200
    assert ma_hx.headers.get("HX-Retarget") == "body"
    ma_body = ma_hx.get_data(as_text=True)
    assert 'id="modal-rotate-ma"' in ma_body

    with rls_session(sf, ADMIN_CTX) as session:
        ux_ma = session.scalar(select(MachineAccount).where(MachineAccount.name == "ux-ma-eso"))
        assert ux_ma is not None
        ux_ma_id = ux_ma.id

    rot_hx = client.post(
        f"/machine-accounts/{ux_ma_id}/rotate",
        data={"_csrf_token": admin_csrf, "expires_days": "45"},
        headers=hx_admin,
    )
    assert rot_hx.status_code == 200
    assert rot_hx.headers.get("HX-Retarget") == "body"
    with rls_session(sf, ADMIN_CTX) as session:
        ux_ma_after = session.get(MachineAccount, ux_ma_id)
        assert ux_ma_after is not None and ux_ma_after.expires_at is not None

    # 4. Version restore with custom change_note -> redirects to #versions; directory RB -> #permissions
    client.post(
        f"/secrets/{sec_id}/update",
        data={"_csrf_token": admin_csrf, "field_username": "svc", "field_password": "pw-v2"},
        headers=admin_headers,
    )
    rest_resp = client.post(
        f"/secrets/{sec_id}/versions/1/restore",
        data={"_csrf_token": admin_csrf, "change_note": "Rollback after outage"},
        headers=admin_headers,
    )
    assert rest_resp.status_code == 302
    assert rest_resp.headers["Location"].endswith(f"/nodes/{sec_id}#versions")
    with rls_session(sf, ADMIN_CTX) as session:
        sv3 = session.scalar(
            select(SecretVersion).where(SecretVersion.node_id == sec_id, SecretVersion.version == 3)
        )
        assert sv3 is not None and sv3.change_note == "Rollback after outage"

    rb_dir_resp = client.post(
        "/rbac/bindings",
        data={
            "_csrf_token": admin_csrf,
            "name": "dir-ux-binding-check",
            "role_name": "secret-viewer",
            "scope_node_id": str(ux_dir_id),
            "redirect_node_id": str(ux_dir_id),
            "subject_kind": "Group",
            "subject_names": "developers",
        },
        headers=admin_headers,
    )
    assert rb_dir_resp.status_code == 302
    assert rb_dir_resp.headers["Location"].endswith(f"/nodes/{ux_dir_id}#permissions")

    # Same-page HTMX fragment redirect (e.g., Bind role on /nodes/<id>#permissions) must set HX-Refresh: true
    rb_dir_hx = client.post(
        "/rbac/bindings",
        data={
            "_csrf_token": admin_csrf,
            "name": "dir-ux-binding-hx-check",
            "role_name": "secret-viewer",
            "scope_node_id": str(ux_dir_id),
            "redirect_node_id": str(ux_dir_id),
            "subject_kind": "Group",
            "subject_names": "developers",
        },
        headers={
            **hx_admin,
            "HX-Current-URL": f"http://localhost/nodes/{ux_dir_id}#permissions",
        },
    )
    assert rb_dir_hx.status_code == 200
    assert rb_dir_hx.headers.get("HX-Redirect", "").endswith(f"/nodes/{ux_dir_id}#permissions")
    assert rb_dir_hx.headers.get("HX-Refresh") == "true"

    # Cross-page HTMX fragment redirect must NOT set HX-Refresh
    rb_dir_cross_hx = client.post(
        "/rbac/bindings",
        data={
            "_csrf_token": admin_csrf,
            "name": "dir-ux-binding-hx-check",
            "role_name": "secret-viewer",
            "scope_node_id": str(ux_dir_id),
            "redirect_node_id": str(ux_dir_id),
            "subject_kind": "Group",
            "subject_names": "developers",
        },
        headers={
            **hx_admin,
            "HX-Current-URL": "http://localhost/rbac",
        },
    )
    assert rb_dir_cross_hx.status_code == 200
    assert rb_dir_cross_hx.headers.get("HX-Redirect", "").endswith(f"/nodes/{ux_dir_id}#permissions")
    assert rb_dir_cross_hx.headers.get("HX-Refresh") is None

    # 5. Audit action filter completeness + /api/search quick pages, machine_accounts & secret_types
    audit_html = client.get("/audit", headers=admin_headers).get_data(as_text=True)
    for expected_action in [
        "update_metadata",
        "revoke",
        "revoke_user_access",
        "api_write_denied",
        "restore_version",
        "diff_secret_versions",
        "export_audit",
    ]:
        assert f'value="{expected_action}"' in audit_html

    admin_empty_search = client.get("/api/search?q=", headers=admin_headers).get_json()
    assert any(p["title"] == "Machine accounts" for p in admin_empty_search["pages"])
    dev_empty_search = client.get("/api/search?q=", headers=dev_headers).get_json()
    assert not any(p["title"] == "Machine accounts" for p in dev_empty_search["pages"])

    ma_search = client.get("/api/search?q=ux-ma", headers=admin_headers).get_json()
    assert len(ma_search["machine_accounts"]) == 1
    assert "q=ux-ma-eso" in ma_search["machine_accounts"][0]["url"]
    assert client.get("/api/search?q=ux-ma", headers=dev_headers).get_json()["machine_accounts"] == []

    st_search = client.get("/api/search?q=account", headers=dev_headers).get_json()
    assert any(st["name"] == "account" and "q=account" in st["url"] for st in st_search["secret_types"])

    # 6. Frontend debug meta tag, sidebar data-delete-has-children, duplicate-secret HTMX error & Secret YAML HTMX apply
    assert '<meta name="corvus-debug" content="0" />' in admin_index
    assert 'data-delete-has-children="true"' in admin_index

    # Duplicate secret with conflicting name via HTMX returns inline 409 error partial (not 500 TypeError)
    dup_sec_hx = client.post(
        f"/secrets/{sec_id}/duplicate",
        data={"_csrf_token": admin_csrf, "name": "api-creds"},
        headers=hx_admin,
    )
    assert dup_sec_hx.status_code == 409
    assert 'role="alert"' in dup_sec_hx.get_data(as_text=True)

    # Secret YAML apply via HTMX returns 200 + HX-Redirect + HX-Refresh on same-page #yaml
    sec_detail_html = client.get(f"/nodes/{sec_id}", headers=admin_headers).get_data(as_text=True)
    assert f'hx-post="/secrets/{sec_id}/yaml/apply"' in sec_detail_html
    yaml_apply_hx = client.post(
        f"/secrets/{sec_id}/yaml/apply",
        data={
            "_csrf_token": admin_csrf,
            "mode": "apply",
            "yaml_text": (
                "apiVersion: corvus.io/v1alpha1\n"
                "kind: Secret\n"
                "metadata:\n"
                "  name: api-creds\n"
                "  path: /ux-prod/api-creds\n"
                "  labels:\n"
                "    env: prod\n"
                "spec:\n"
                "  secretType: account\n"
                "  expiresAt: null\n"
                "  data:\n"
                "    username: svc\n"
                "    password: \"<REDACTED>\"\n"
            ),
        },
        headers={
            **hx_admin,
            "HX-Current-URL": f"http://localhost/nodes/{sec_id}#yaml",
        },
    )
    assert yaml_apply_hx.status_code == 200
    assert yaml_apply_hx.headers.get("HX-Redirect", "").endswith(f"/nodes/{sec_id}#yaml")
    assert yaml_apply_hx.headers.get("HX-Refresh") == "true"

    # 7. X-Request-ID correlation header is generated, echoed when valid, and replaced when malformed
    req_auto = client.get("/healthz")
    assert req_auto.status_code == 200
    assert req_auto.headers.get("X-Request-ID")

    req_echo = client.get("/healthz", headers={"X-Request-ID": "trace-42.ok_1"})
    assert req_echo.headers.get("X-Request-ID") == "trace-42.ok_1"

    req_sanitized = client.get("/healthz", headers={"X-Request-ID": "bad id / with spaces"})
    assert req_sanitized.headers.get("X-Request-ID") not in ("", "bad id / with spaces")


def test_new_secret_from_yaml_dropdown_expired_banner_and_ma_header(pg_app):
    """Verify OpenAPI button removal on Machine Accounts, ESO text removal in expired secret banner,
    sidebar YAML removal, 'New secret' / 'New from YAML' dropdown, and POST /secrets/from-yaml."""
    from datetime import datetime, timedelta, timezone

    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    client = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")
    dev_headers = _proxy_headers("dev@corvus.local", "developers")

    with rls_session(sf, ADMIN_CTX) as session:
        yaml_dir = create_directory(session, name="yaml-secrets", parent_id=None, created_by=ADMIN_CTX.subject_id)
        text_type = session.scalar(select(SecretType).where(SecretType.name == "text"))
        assert text_type is not None
        exp_sec = create_secret(
            session,
            crypto,
            name="old-token",
            parent_id=yaml_dir.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "legacy-val", "notes": ""},
            created_by=ADMIN_CTX.subject_id,
            expires_at=datetime.now(timezone.utc) - timedelta(days=5),
        )
        yaml_dir_id = yaml_dir.id
        exp_sec_id = exp_sec.id

    # 1. Machine accounts page omits OpenAPI schema button (kept on Profile PAT page)
    ma_html = client.get("/machine-accounts", headers=admin_headers).get_data(as_text=True)
    assert "OpenAPI schema" not in ma_html
    profile_html = client.get("/profile", headers=admin_headers).get_data(as_text=True)
    assert "OpenAPI schema" in profile_html

    # 2. Expired secret banner removes ESO reference
    exp_html = client.get(f"/nodes/{exp_sec_id}", headers=admin_headers).get_data(as_text=True)
    assert "Reads continue (warn-only) and are flagged in audit logs." in exp_html
    assert "External Secrets Operator" not in exp_html

    # 3. YAML side nav is removed; New secret dropdown exposes 'New secret' and 'New from YAML'
    home_html = client.get("/", headers=admin_headers).get_data(as_text=True)
    assert 'title="YAML configuration"' not in home_html
    assert "New from YAML" in home_html
    assert 'id="modal-global-new-secret-yaml"' in home_html

    dir_html = client.get(f"/nodes/{yaml_dir_id}", headers=admin_headers).get_data(as_text=True)
    assert "New from YAML" in dir_html
    assert 'data-parent-path="/yaml-secrets"' in dir_html

    # 4. POST /secrets/from-yaml dry-run, apply, <REDACTED> rejection, and RLS permission enforcement
    admin_csrf = _extract_csrf(home_html)
    hx_admin = {**admin_headers, "X-CSRFToken": admin_csrf, "HX-Request": "true"}

    valid_yaml = """apiVersion: corvus.io/v1alpha1
kind: Secret
metadata:
  name: stripe-live
  path: /yaml-secrets/stripe-live
  labels:
    env: prod
    corvus.io/team: billing
spec:
  secretType: account
  expiresAt: "2030-01-15T00:00:00Z"
  data:
    username: acct_live_1
    password: sk_live_super_secret_value
    url: https://api.stripe.com
    notes: Created from YAML modal
"""

    dry_resp = client.post(
        "/secrets/from-yaml",
        data={"_csrf_token": admin_csrf, "mode": "dry_run", "yaml_text": valid_yaml},
        headers=hx_admin,
    )
    assert dry_resp.status_code == 200
    assert "Dry-run validation passed" in dry_resp.get_data(as_text=True)
    assert "/yaml-secrets/stripe-live" in dry_resp.get_data(as_text=True)

    with rls_session(sf, ADMIN_CTX) as session:
        assert session.scalar(select(Node).where(Node.full_path == "/yaml-secrets/stripe-live")) is None

    # Reject <REDACTED> sentinel on new secret creation
    redacted_yaml = valid_yaml.replace("sk_live_super_secret_value", "<REDACTED>")
    red_resp = client.post(
        "/secrets/from-yaml",
        data={"_csrf_token": admin_csrf, "mode": "apply", "yaml_text": redacted_yaml},
        headers=hx_admin,
    )
    assert red_resp.status_code == 400
    assert "&lt;REDACTED&gt;" in red_resp.get_data(as_text=True)

    # Unauthorized dev user cannot create secret via YAML -> 403/404 under RLS
    dev_home = client.get("/", headers=dev_headers).get_data(as_text=True)
    dev_csrf = _extract_csrf(dev_home)
    dev_resp = client.post(
        "/secrets/from-yaml",
        data={"_csrf_token": dev_csrf, "mode": "apply", "yaml_text": valid_yaml},
        headers={**dev_headers, "X-CSRFToken": dev_csrf, "HX-Request": "true"},
    )
    assert dev_resp.status_code in (403, 404)

    # Admin apply creates and envelope-encrypts secret + returns HX-Redirect
    apply_resp = client.post(
        "/secrets/from-yaml",
        data={
            "_csrf_token": admin_csrf,
            "mode": "apply",
            "yaml_text": valid_yaml,
            "change_note": "Initial YAML import",
        },
        headers=hx_admin,
    )
    assert apply_resp.status_code == 200
    assert "/nodes/" in apply_resp.headers.get("HX-Redirect", "")

    with rls_session(sf, ADMIN_CTX) as session:
        created_node = session.scalar(select(Node).where(Node.full_path == "/yaml-secrets/stripe-live"))
        assert created_node is not None
        _n, sec, sv, payload = decrypt_secret_version(session, crypto, node_id=created_node.id)
        assert payload["username"] == "acct_live_1"
        assert payload["password"] == "sk_live_super_secret_value"
        assert sec.custom_metadata == {"corvus.io/team": "billing", "env": "prod"}
        assert sec.expires_at is not None and sec.expires_at.year == 2030
        assert sv.change_note == "Initial YAML import"

    # 5. Sigaint Design System v3.0 UI conformance checks
    assert "global-inspect-drawer" in home_html
    assert "drawer-content" in home_html
    assert home_html.index("drawer-content") < home_html.index("<main ") < home_html.index("drawer-side")
    assert "sg-box-bar" in home_html
    assert "overflow-visible" in home_html
    err_resp = client.get("/machine-accounts", headers=dev_headers)
    assert err_resp.status_code == 403
    assert "HTTP 403" in err_resp.get_data(as_text=True)

    # 6. Flexible kv SecretType Web UI: create via kv_payload_json, reveal dotted key, edit preserving blank, Secret YAML
    with rls_session(sf, ADMIN_CTX) as session:
        kv_type = session.scalar(select(SecretType).where(SecretType.name == "kv"))
        assert kv_type is not None
        kv_type_id = str(kv_type.id)

    create_kv = client.post(
        "/secrets",
        data={
            "_csrf_token": admin_csrf,
            "name": "k8s-kv-bundle",
            "parent_id": "",
            "secret_type_id": kv_type_id,
            "kv_payload_json": json.dumps({"API_KEY": "secret-1", "tls.crt": "PEM-BODY"}),
        },
        headers=admin_headers,
        follow_redirects=False,
    )
    assert create_kv.status_code in (200, 302)
    with rls_session(sf, ADMIN_CTX) as session:
        kv_node = session.scalar(select(Node).where(Node.full_path == "/k8s-kv-bundle"))
        assert kv_node is not None
        kv_node_id = kv_node.id

    kv_detail = client.get(f"/nodes/{kv_node_id}", headers=admin_headers).get_data(as_text=True)
    assert "tls.crt" in kv_detail
    assert "API_KEY" in kv_detail
    assert 'hx-target="#field-val-1"' in kv_detail
    assert "kvSecretEditor" in kv_detail

    rev_dotted = client.post(
        f"/nodes/{kv_node_id}/reveal/tls.crt",
        data={"_csrf_token": admin_csrf},
        headers=admin_headers,
    )
    assert rev_dotted.status_code == 200
    assert "PEM-BODY" in rev_dotted.get_data(as_text=True)

    # Edit kv secret: keep tls.crt blank (preserved), add NEW_KEY, drop API_KEY
    upd_kv = client.post(
        f"/secrets/{kv_node_id}/update",
        data={
            "_csrf_token": admin_csrf,
            "kv_payload_json": json.dumps({"tls.crt": "", "NEW_KEY": "fresh"}),
        },
        headers=admin_headers,
        follow_redirects=False,
    )
    assert upd_kv.status_code in (200, 302)
    with rls_session(sf, ADMIN_CTX) as session:
        _n, _sec, sv, payload = decrypt_secret_version(session, crypto, node_id=kv_node_id)
        assert sv.version == 2
        assert payload == {"tls.crt": "PEM-BODY", "NEW_KEY": "fresh"}

    # MachineAccounts page displays bound RBAC role badges when accounts exist
    _tok, ma_pfx, ma_h = generate_machine_token()
    with rls_session(sf, ADMIN_CTX) as session:
        session.add(
            MachineAccount(
                name="ui-eso-rw",
                description="UI badge check",
                token_prefix=ma_pfx,
                token_hash=ma_h,
                enabled=True,
                created_by=ADMIN_CTX.subject_id,
            )
        )
        session.flush()
        create_or_update_role_binding(
            session,
            name="ui-eso-rw-binding",
            role_name="secret-readwrite",
            scope_node_id=yaml_dir_id,
            subjects=[{"kind": "MachineAccount", "name": "ui-eso-rw"}],
            actor_id=ADMIN_CTX.subject_id,
        )
    ma_page = client.get("/machine-accounts", headers=admin_headers).get_data(as_text=True)
    assert "Roles" in ma_page
    assert "secret-readwrite @ /yaml-secrets" in ma_page
    assert "Token identities for External Secrets Operator and automation." in ma_page

