from __future__ import annotations

import re

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import ProgrammingError

from corvus.auth.machine_token import generate_machine_token
from corvus.crd.engine import apply_yaml_documents, export_all_config_yaml
from corvus.db.models import AuditLog, MachineAccount, Node, Role, RoleBinding, SecretType, SecretVersion
from corvus.db.rls import RLSContext, rls_session
from corvus.rbac.service import create_or_update_role, create_or_update_role_binding
from corvus.secrets.service import (
    PermissionDeniedError,
    build_accessible_tree,
    create_directory,
    create_secret,
    decrypt_secret_version,
    record_node_access,
    rename_or_move_node,
    restore_node,
    soft_delete_node,
    update_secret_value,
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


def test_rls_fail_closed_and_column_restrictions(pg_app):
    engine = pg_app.extensions["corvus_engine"]
    sf = pg_app.extensions["corvus_session_factory"]

    # 1. Fail-closed: querying nodes without RLS context returns 0 rows
    with rls_session(sf, ADMIN_CTX) as session:
        create_directory(session, name="prod", parent_id=None, created_by=ADMIN_CTX.subject_id)

    with engine.connect() as conn:
        rows = conn.execute(text("SELECT id FROM nodes")).fetchall()
        assert rows == []

    # 2. corvus_app cannot SELECT token_hash directly from machine_accounts
    with pytest.raises(ProgrammingError):
        with engine.connect() as conn:
            conn.execute(text("SELECT token_hash FROM machine_accounts")).fetchall()

    # 3. corvus_app cannot UPDATE or DELETE audit_logs
    with pytest.raises(ProgrammingError):
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_logs"))


def test_rls_subtree_inheritance_ancestor_visibility_and_metadata_separation(pg_app):
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]

    with rls_session(sf, ADMIN_CTX) as session:
        prod = create_directory(session, name="prod", parent_id=None, created_by=ADMIN_CTX.subject_id)
        hr = create_directory(session, name="hr", parent_id=prod.id, created_by=ADMIN_CTX.subject_id)
        payments = create_directory(session, name="payments", parent_id=prod.id, created_by=ADMIN_CTX.subject_id)
        db_dir = create_directory(session, name="db", parent_id=payments.id, created_by=ADMIN_CTX.subject_id)

        acct_type = session.scalar(select(SecretType).where(SecretType.name == "account"))
        assert acct_type is not None

        hr_sec = create_secret(
            session, crypto, name="payroll", parent_id=hr.id, secret_type_id=acct_type.id,
            raw_payload={"username": "hr", "password": "hr-password"}, created_by=ADMIN_CTX.subject_id,
        )
        pg_sec = create_secret(
            session, crypto, name="pg-primary", parent_id=db_dir.id, secret_type_id=acct_type.id,
            raw_payload={"username": "pay", "password": "pay-password"}, created_by=ADMIN_CTX.subject_id,
        )

        # Grant developers secret-viewer ONLY on /prod/payments/db
        create_or_update_role_binding(
            session, name="dev-payments-db", role_name="secret-viewer",
            scope_node_id=db_dir.id, subjects=[{"kind": "Group", "name": "developers"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        # Grant metadata-only group secret-metadata-viewer on /prod/payments/db
        create_or_update_role_binding(
            session, name="meta-payments-db", role_name="secret-metadata-viewer",
            scope_node_id=db_dir.id, subjects=[{"kind": "Group", "name": "metadata-only"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        pg_sec_id = pg_sec.id
        hr_sec_id = hr_sec.id

    # Developer sees connected ancestor path (/prod -> /prod/payments -> /prod/payments/db -> pg-primary)
    # but CANNOT see /prod/hr or /prod/hr/payroll!
    with rls_session(sf, DEV_CTX) as session:
        tree = build_accessible_tree(session)
        assert len(tree) == 1
        assert tree[0].node.full_path == "/prod"
        assert tree[0].is_traversal_only is True
        visible_paths = {n.full_path for n in session.scalars(select(Node)).all()}
        assert "/prod/payments/db/pg-primary" in visible_paths
        assert "/prod/hr" not in visible_paths
        assert "/prod/hr/payroll" not in visible_paths
        assert session.get(Node, hr_sec_id) is None

        # Read-only developer can decrypt secret and update last_accessed_at via record_node_access
        _n, _s, _sv, data = decrypt_secret_version(session, crypto, node_id=pg_sec_id)
        assert data["password"] == "pay-password"
        assert record_node_access(session, pg_sec_id) is True

    # Metadata-only user sees the secret Node & Secret metadata, but Postgres RLS hides secret_versions!
    with rls_session(sf, META_CTX) as session:
        assert session.get(Node, pg_sec_id) is not None
        versions = session.scalars(select(SecretVersion).where(SecretVersion.node_id == pg_sec_id)).all()
        assert versions == []
        with pytest.raises(PermissionDeniedError):
            decrypt_secret_version(session, crypto, node_id=pg_sec_id)

    # Stranger sees nothing at all
    with rls_session(sf, STRANGER_CTX) as session:
        assert session.scalars(select(Node)).all() == []


def test_anti_escalation_rbac_and_rename_move_and_soft_delete(pg_app):
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]

    with rls_session(sf, ADMIN_CTX) as session:
        alpha = create_directory(session, name="alpha", parent_id=None, created_by=ADMIN_CTX.subject_id)
        beta = create_directory(session, name="beta", parent_id=None, created_by=ADMIN_CTX.subject_id)
        text_type = session.scalar(select(SecretType).where(SecretType.name == "text"))
        sec = create_secret(
            session, crypto, name="api-key", parent_id=alpha.id, secret_type_id=text_type.id,
            raw_payload={"content": "v1-secret"}, created_by=ADMIN_CTX.subject_id,
        )
        # Bind secret-admin (has roleBindings:create, but NOT cluster-admin/roles:bind) on /alpha
        create_or_update_role_binding(
            session, name="dev-alpha-admin", role_name="secret-admin",
            scope_node_id=alpha.id, subjects=[{"kind": "Group", "name": "developers"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        alpha_id, beta_id, sec_id = alpha.id, beta.id, sec.id

    # Developer is secret-admin on /alpha; trying to bind cluster-admin on /alpha must be blocked (anti-escalation)!
    with rls_session(sf, DEV_CTX) as session:
        with pytest.raises(PermissionDeniedError, match="Privilege escalation blocked"):
            create_or_update_role_binding(
                session, name="escalate-attempt", role_name="cluster-admin",
                scope_node_id=alpha_id, subjects=[{"kind": "Group", "name": "developers"}],
                actor_id=DEV_CTX.subject_id,
            )
        # Binding secret-viewer (subset of secret-admin) succeeds
        create_or_update_role_binding(
            session, name="delegate-viewer", role_name="secret-viewer",
            scope_node_id=alpha_id, subjects=[{"kind": "User", "name": "intern@corvus.local"}],
            actor_id=DEV_CTX.subject_id,
        )

    # Versioning, rename/move, soft-delete & restore
    with rls_session(sf, ADMIN_CTX) as session:
        sv2 = update_secret_value(
            session, crypto, node_id=sec_id, raw_payload={"content": "v2-secret"}, updated_by=ADMIN_CTX.subject_id
        )
        assert sv2.version == 2
        moved = rename_or_move_node(session, node_id=sec_id, new_name="api-key-renamed", new_parent_id=beta_id)
        assert moved.full_path == "/beta/api-key-renamed"

        soft_delete_node(session, node_id=sec_id, deleted_by=ADMIN_CTX.subject_id)
        assert session.get(Node, sec_id).deleted_at is not None
        restore_node(session, node_id=sec_id)
        assert session.get(Node, sec_id).deleted_at is None


def test_eso_webhook_auth_planes_and_web_security(pg_app):
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    client = pg_app.test_client()

    # Setup directory, 2 secrets, and MachineAccount bound to /apps with eso-reader
    full_token, prefix, token_hash = generate_machine_token()
    with rls_session(sf, ADMIN_CTX) as session:
        apps_dir = create_directory(session, name="apps", parent_id=None, created_by=ADMIN_CTX.subject_id)
        other_dir = create_directory(session, name="private", parent_id=None, created_by=ADMIN_CTX.subject_id)
        text_type = session.scalar(select(SecretType).where(SecretType.name == "text"))
        s1 = create_secret(
            session, crypto, name="jwt-key", parent_id=apps_dir.id, secret_type_id=text_type.id,
            raw_payload={"content": "jwt-super-secret"}, created_by=ADMIN_CTX.subject_id,
        )
        s2 = create_secret(
            session, crypto, name="deleted-key", parent_id=apps_dir.id, secret_type_id=text_type.id,
            raw_payload={"content": "should-not-resolve"}, created_by=ADMIN_CTX.subject_id,
        )
        soft_delete_node(session, node_id=s2.id, deleted_by=ADMIN_CTX.subject_id)
        create_secret(
            session, crypto, name="root-ca", parent_id=other_dir.id, secret_type_id=text_type.id,
            raw_payload={"content": "forbidden"}, created_by=ADMIN_CTX.subject_id,
        )

        ma = MachineAccount(
            name="eso-worker", description="test", token_prefix=prefix, token_hash=token_hash,
            enabled=True, created_by=ADMIN_CTX.subject_id,
        )
        session.add(ma)
        session.flush()
        create_or_update_role_binding(
            session, name="eso-apps", role_name="eso-reader",
            scope_node_id=apps_dir.id, subjects=[{"kind": "MachineAccount", "name": "eso-worker"}],
            actor_id=ADMIN_CTX.subject_id,
        )

    # 1. ESO Webhook rejects proxy headers (strict auth plane separation)
    resp = client.get("/api/v1/eso/webhook?path=/apps/jwt-key", headers=_proxy_headers("admin@corvus.local", "admins"))
    assert resp.status_code == 401

    # 2. ESO single-secret fetch succeeds with Cache-Control: no-store
    resp = client.get(
        "/api/v1/eso/webhook?path=/apps/jwt-key",
        headers={"Authorization": f"Bearer {full_token}"},
    )
    assert resp.status_code == 200
    assert "no-store" in resp.headers.get("Cache-Control", "")
    body = resp.get_json()
    assert body["path"] == "/apps/jwt-key"
    assert body["data"]["content"] == "jwt-super-secret"

    # 3. ESO cannot fetch soft-deleted secret or secret outside binding
    assert client.get(
        "/api/v1/eso/webhook?path=/apps/deleted-key",
        headers={"Authorization": f"Bearer {full_token}"},
    ).status_code == 404
    assert client.get(
        "/api/v1/eso/webhook?path=/private/root-ca",
        headers={"Authorization": f"Bearer {full_token}"},
    ).status_code == 404

    # 4. ESO directory bulk prefix fetch returns only active accessible secrets
    resp = client.post(
        "/api/v1/eso/webhook",
        json={"prefix": "/apps/"},
        headers={"Authorization": f"Bearer {full_token}"},
    )
    assert resp.status_code == 200
    bulk = resp.get_json()
    assert bulk["count"] == 1
    assert "/apps/jwt-key" in bulk["secrets"]
    assert "/apps/deleted-key" not in bulk["secrets"]

    # 5. Web UI rejects missing proxy secret
    assert client.get("/").status_code == 401

    # 6. Web UI renders cleanly with strict CSP and zero external CDNs
    ui_resp = client.get("/", headers=_proxy_headers("admin@corvus.local", "admins"))
    assert ui_resp.status_code == 200
    html = ui_resp.get_data(as_text=True)
    assert "script-src 'self'" in ui_resp.headers.get("Content-Security-Policy", "")
    assert "unsafe-eval" not in ui_resp.headers.get("Content-Security-Policy", "")
    assert "cdn.jsdelivr.net" not in html
    assert "unpkg.com" not in html
    assert "sigaint-dark" in html

    # 7. Web UI enforces CSRF on POST
    csrf_fail = client.post(
        "/directories",
        data={"name": "no-csrf"},
        headers=_proxy_headers("admin@corvus.local", "admins"),
    )
    assert csrf_fail.status_code == 403

    csrf_tok = _extract_csrf(html)
    csrf_ok = client.post(
        "/directories",
        data={"name": "with-csrf", "_csrf_token": csrf_tok},
        headers=_proxy_headers("admin@corvus.local", "admins"),
    )
    assert csrf_ok.status_code == 302

    # 8. CRD YAML dry-run & apply + audit log verification (including denied auth_failure!)
    with rls_session(sf, ADMIN_CTX) as session:
        dry_res = apply_yaml_documents(
            session,
            "apiVersion: corvus.io/v1alpha1\nkind: Directory\nmetadata:\n  name: dryrun\nspec:\n  path: /dryrun-dir\n",
            actor_id=ADMIN_CTX.subject_id,
            dry_run=True,
        )
        assert dry_res[0].dry_run is True
        assert session.scalar(select(Node).where(Node.full_path == "/dryrun-dir")) is None

        exported = export_all_config_yaml(session)
        assert "corvus.io/v1alpha1" in exported
        assert "jwt-super-secret" not in exported  # Plaintext never in YAML

        audit_actions = {row.action for row in session.scalars(select(AuditLog)).all()}
        assert "eso_fetch" in audit_actions
        assert "auth_failure" in audit_actions
        assert "csrf_failure" in audit_actions


def test_oidc_group_sync_rls_and_cyberark_navigation_layout(pg_app):
    # 1. Multiple OIDC users authenticate with different groups
    admin_client = pg_app.test_client()
    dev1_client = pg_app.test_client()
    dev2_client = pg_app.test_client()

    admin_home = admin_client.get("/", headers=_proxy_headers("admin@corvus.local", "admins"))
    assert admin_home.status_code == 200
    admin_home_html = admin_home.get_data(as_text=True)
    assert 'id="app-sidenav"' in admin_home_html
    assert 'id="vault-tree-pane"' in admin_home_html

    assert dev1_client.get("/", headers=_proxy_headers("dev1@corvus.local", "developers,platform")).status_code == 200
    assert dev2_client.get("/", headers=_proxy_headers("dev2@corvus.local", "developers")).status_code == 200

    # 2. Admin sees all synced groups & users on /groups, and #vault-tree-pane is ABSENT on non-Secrets pages
    for path in ["/groups", "/rbac", "/secret-types", "/external-access", "/profile", "/settings", "/audit", "/yaml"]:
        resp = admin_client.get(path, headers=_proxy_headers("admin@corvus.local", "admins"))
        assert resp.status_code == 200, f"{path} returned {resp.status_code}"
        page_html = resp.get_data(as_text=True)
        assert 'id="app-sidenav"' in page_html
        assert 'id="vault-tree-pane"' not in page_html

    # Legacy /machine-accounts route removed (now lives under /external-access)
    assert admin_client.get("/machine-accounts", headers=_proxy_headers("admin@corvus.local", "admins")).status_code == 404

    admin_groups_html = admin_client.get("/groups", headers=_proxy_headers("admin@corvus.local", "admins")).get_data(as_text=True)
    assert "admins" in admin_groups_html
    assert "developers" in admin_groups_html
    assert "platform" in admin_groups_html
    assert "dev1@corvus.local" in admin_groups_html
    assert "dev2@corvus.local" in admin_groups_html

    # 3. Regular user (dev1) sees own groups & fellow member dev2, but RLS hides 'admins' & admin@corvus.local
    dev1_groups_html = dev1_client.get("/groups", headers=_proxy_headers("dev1@corvus.local", "developers,platform")).get_data(as_text=True)
    assert "developers" in dev1_groups_html
    assert "platform" in dev1_groups_html
    assert "dev2@corvus.local" in dev1_groups_html
    assert "admin@corvus.local" not in dev1_groups_html

    # 4. When dev1's OIDC groups claim drops 'platform', stale membership is pruned automatically
    dev1_after_html = dev1_client.get("/groups", headers=_proxy_headers("dev1@corvus.local", "developers")).get_data(as_text=True)
    assert "developers" in dev1_after_html
    assert "platform" not in dev1_after_html


def test_full_web_secret_lifecycle_edit_preserve_and_version_restore(pg_app):
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    client = pg_app.test_client()
    headers = _proxy_headers("admin@corvus.local", "admins")

    home = client.get("/", headers=headers)
    csrf = _extract_csrf(home.get_data(as_text=True))

    with rls_session(sf, ADMIN_CTX) as session:
        acct_type = session.scalar(select(SecretType).where(SecretType.name == "account"))
        assert acct_type is not None
        acct_type_id = str(acct_type.id)

    # Create secret via web POST
    create_resp = client.post(
        "/secrets",
        data={
            "_csrf_token": csrf,
            "name": "billing-db",
            "secret_type_id": acct_type_id,
            "field_username": "pgadmin",
            "field_password": "initial-password-123",
            "field_url": "postgres://db.internal:5432",
        },
        headers=headers,
        follow_redirects=True,
    )
    assert create_resp.status_code == 200
    assert "billing-db" in create_resp.get_data(as_text=True)

    with rls_session(sf, ADMIN_CTX) as session:
        node = session.scalar(select(Node).where(Node.full_path == "/billing-db"))
        assert node is not None
        node_id = node.id

    # Update username only, leaving password blank -> preserves encrypted password in v2!
    upd_resp = client.post(
        f"/secrets/{node_id}/update",
        data={
            "_csrf_token": csrf,
            "field_username": "pgadmin_v2",
            "field_password": "",
            "field_url": "postgres://db.internal:5432",
        },
        headers=headers,
    )
    assert upd_resp.status_code == 302

    with rls_session(sf, ADMIN_CTX) as session:
        _n, sec, sv, payload = decrypt_secret_version(session, crypto, node_id=node_id)
        assert sec.current_version == 2
        assert payload["username"] == "pgadmin_v2"
        assert payload["password"] == "initial-password-123"

    # Audited preload edit form returns current decrypted values
    preload_resp = client.post(
        f"/nodes/{node_id}/edit-form",
        headers={**headers, "X-CSRFToken": csrf},
    )
    assert preload_resp.status_code == 200
    assert "initial-password-123" in preload_resp.get_data(as_text=True)

    # Save v3 with rotated password, inspect v1, then restore v1 as v4
    assert client.post(
        f"/secrets/{node_id}/update",
        data={
            "_csrf_token": csrf,
            "field_username": "pgadmin_v3",
            "field_password": "rotated-password-999",
        },
        headers=headers,
    ).status_code == 302

    inspect_v1 = client.post(
        f"/secrets/{node_id}/versions/1/inspect",
        headers={**headers, "X-CSRFToken": csrf},
    )
    assert inspect_v1.status_code == 200
    assert "initial-password-123" in inspect_v1.get_data(as_text=True)

    restore_v1 = client.post(
        f"/secrets/{node_id}/versions/1/restore",
        data={"_csrf_token": csrf},
        headers=headers,
    )
    assert restore_v1.status_code == 302

    with rls_session(sf, ADMIN_CTX) as session:
        _n, sec, sv, payload = decrypt_secret_version(session, crypto, node_id=node_id)
        assert sec.current_version == 4
        assert payload["username"] == "pgadmin"
        assert payload["password"] == "initial-password-123"


def test_secret_expiry_lifecycle_rls_eso_and_cli(pg_app):
    import json
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    now = datetime.now(timezone.utc)

    # Generate a real self-signed X.509 cert expiring in 15 days to verify automatic sync
    cert_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "expiry-test.corvus.local")])
    cert_not_after = (now + timedelta(days=15)).replace(microsecond=0)
    cert_obj = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(cert_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(cert_not_after)
        .sign(cert_key, hashes.SHA256())
    )
    cert_pem = cert_obj.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    key_pem = cert_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode("utf-8")

    with rls_session(sf, ADMIN_CTX) as session:
        hr_dir = create_directory(session, name="hr-exp", parent_id=None, created_by=ADMIN_CTX.subject_id)
        pay_dir = create_directory(session, name="pay-exp", parent_id=None, created_by=ADMIN_CTX.subject_id)

        acct_type = session.scalar(select(SecretType).where(SecretType.name == "account"))
        cert_type = session.scalar(select(SecretType).where(SecretType.name == "certificate"))
        assert acct_type is not None and cert_type is not None

        # Expired secret inside /pay-exp
        expired_node = create_secret(
            session,
            crypto,
            name="expired-api-key",
            parent_id=pay_dir.id,
            secret_type_id=acct_type.id,
            raw_payload={"username": "svc-pay", "password": "expired-secret-value"},
            created_by=ADMIN_CTX.subject_id,
            expires_at=now - timedelta(days=3),
        )
        expired_node_id = expired_node.id

        # Expiring-soon secret inside /hr-exp (hidden from developers)
        hr_exp_node = create_secret(
            session,
            crypto,
            name="hr-token",
            parent_id=hr_dir.id,
            secret_type_id=acct_type.id,
            raw_payload={"username": "hr-bot", "password": "hr-secret-value"},
            created_by=ADMIN_CTX.subject_id,
            expires_at=now + timedelta(days=5),
        )
        assert hr_exp_node.secret is not None

        # Certificate secret with NO explicit expires_at -> auto-syncs from X.509 not_after
        cert_node = create_secret(
            session,
            crypto,
            name="tls-cert",
            parent_id=pay_dir.id,
            secret_type_id=cert_type.id,
            raw_payload={"certificate": cert_pem, "private_key": key_pem},
            created_by=ADMIN_CTX.subject_id,
        )
        assert cert_node.secret is not None
        assert cert_node.secret.expires_at == cert_not_after

        # Grant developers secret-viewer on /pay-exp ONLY (not /hr-exp)
        create_or_update_role_binding(
            session,
            name="dev-pay-exp-viewer",
            role_name="secret-viewer",
            scope_node_id=pay_dir.id,
            subjects=[{"kind": "Group", "name": "developers"}],
            actor_id=ADMIN_CTX.subject_id,
        )

        # Create MachineAccount for ESO webhook warn-only test
        raw_token, prefix, token_hash = generate_machine_token()
        ma = MachineAccount(
            name="eso-expiry-test",
            description="ESO expiry check",
            token_prefix=prefix,
            token_hash=token_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        session.add(ma)
        session.flush()
        create_or_update_role_binding(
            session,
            name="eso-pay-exp-reader",
            role_name="eso-reader",
            scope_node_id=pay_dir.id,
            subjects=[{"kind": "MachineAccount", "name": "eso-expiry-test"}],
            actor_id=ADMIN_CTX.subject_id,
        )

    client = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")
    dev_headers = _proxy_headers("dev@corvus.local", "developers")

    # 1. RLS isolation on /expiring: admin sees both /hr-exp and /pay-exp; dev sees ONLY /pay-exp
    admin_exp_html = client.get("/expiring", headers=admin_headers).get_data(as_text=True)
    assert "/pay-exp/expired-api-key" in admin_exp_html
    assert "/pay-exp/tls-cert" in admin_exp_html
    assert "/hr-exp/hr-token" in admin_exp_html

    dev_exp_html = client.get("/expiring", headers=dev_headers).get_data(as_text=True)
    assert "/pay-exp/expired-api-key" in dev_exp_html
    assert "/pay-exp/tls-cert" in dev_exp_html
    assert "/hr-exp/hr-token" not in dev_exp_html

    # 2. ESO webhook warn-only: expired secret STILL returns 200 OK with metadata.expired=True & audit flag
    eso_resp = client.get(
        "/api/v1/eso/webhook?path=/pay-exp/expired-api-key",
        headers={"Authorization": f"Bearer {raw_token}"},
    )
    assert eso_resp.status_code == 200
    eso_data = eso_resp.get_json()
    assert eso_data["data"]["password"] == "expired-secret-value"
    assert eso_data["metadata"]["expired"] is True
    assert eso_data["metadata"]["expires_at"] is not None

    with rls_session(sf, ADMIN_CTX) as session:
        eso_log = session.scalar(
            select(AuditLog)
            .where(
                AuditLog.action == "eso_fetch",
                AuditLog.resource_path == "/pay-exp/expired-api-key",
            )
            .order_by(AuditLog.id.desc())
        )
        assert eso_log is not None
        assert eso_log.status == "allow"
        assert eso_log.details.get("expired") is True

    # 3. CLI `flask check-expiring --json --fail-on-expired` reports expired & expiring without secret values
    cli = pg_app.test_cli_runner()
    res = cli.invoke(args=["check-expiring", "--days", "30", "--json", "--fail-on-expired"])
    assert res.exit_code == 2
    payload = json.loads(res.output)
    assert payload["expired_count"] >= 1
    assert payload["expiring_count"] >= 2
    assert "expired-secret-value" not in res.output
    paths = [item["path"] for item in payload["secrets"]]
    assert "/pay-exp/expired-api-key" in paths
    assert "/pay-exp/tls-cert" in paths

    # 4. Standalone expiry update in Web UI does NOT increment secret version
    detail_html = client.get(f"/nodes/{expired_node_id}", headers=admin_headers).get_data(as_text=True)
    assert "Secret expired" in detail_html
    csrf = _extract_csrf(detail_html)

    future_str = (now + timedelta(days=60)).strftime("%Y-%m-%dT%H:%M")
    upd_exp_resp = client.post(
        f"/secrets/{expired_node_id}/expiry",
        data={"_csrf_token": csrf, "expires_at": future_str},
        headers=admin_headers,
    )
    assert upd_exp_resp.status_code == 302

    with rls_session(sf, ADMIN_CTX) as session:
        _n, sec, _sv, _p = decrypt_secret_version(session, crypto, node_id=expired_node_id)
        assert sec.current_version == 1
        assert sec.expires_at is not None and sec.expires_at > now + timedelta(days=59)

    # 5. Rotating value + clearing expiry via Edit & Save bumps version to v2 and clears expires_at
    rot_resp = client.post(
        f"/secrets/{expired_node_id}/update",
        data={
            "_csrf_token": csrf,
            "field_username": "svc-pay",
            "field_password": "fresh-password-2026",
            "clear_expiry": "1",
        },
        headers=admin_headers,
    )
    assert rot_resp.status_code == 302

    with rls_session(sf, ADMIN_CTX) as session:
        _n, sec, _sv, dec = decrypt_secret_version(session, crypto, node_id=expired_node_id)
        assert sec.current_version == 2
        assert sec.expires_at is None
        assert dec["password"] == "fresh-password-2026"


def test_settings_identity_self_introspection_and_rls(pg_app):
    engine = pg_app.extensions["corvus_engine"]
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]

    # Seed directory, secret, and scoped RoleBindings for developers & metadata-only
    with rls_session(sf, ADMIN_CTX) as session:
        app_dir = create_directory(session, name="settings-app", parent_id=None, created_by=ADMIN_CTX.subject_id)
        acct_type = session.scalar(select(SecretType).where(SecretType.name == "account"))
        assert acct_type is not None
        sec_node = create_secret(
            session,
            crypto,
            name="db-creds",
            parent_id=app_dir.id,
            secret_type_id=acct_type.id,
            raw_payload={"username": "appuser", "password": "app-secret-value"},
            created_by=ADMIN_CTX.subject_id,
        )
        sec_id = sec_node.id

        create_or_update_role_binding(
            session,
            name="dev-settings-app-viewer",
            role_name="secret-viewer",
            scope_node_id=app_dir.id,
            subjects=[{"kind": "Group", "name": "developers"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="meta-settings-app-viewer",
            role_name="secret-metadata-viewer",
            scope_node_id=app_dir.id,
            subjects=[{"kind": "Group", "name": "metadata-only"}],
            actor_id=ADMIN_CTX.subject_id,
        )

    # 1. Fail-closed checks without session context
    with engine.connect() as conn:
        assert conn.execute(text("SELECT * FROM app.get_my_effective_bindings()")).fetchall() == []
        assert conn.execute(text("SELECT * FROM app.get_my_recent_audit_logs(10)")).fetchall() == []
        assert conn.execute(text("SELECT * FROM app.get_platform_encryption_stats(1)")).fetchall() == []

    # 2. Non-admin developers user can inspect ONLY their own effective bindings and activity
    with rls_session(sf, DEV_CTX) as session:
        assert session.execute(text("SELECT * FROM app.get_platform_encryption_stats(1)")).fetchall() == []

    client = pg_app.test_client()
    dev_headers = _proxy_headers("dev@corvus.local", "developers")
    admin_headers = _proxy_headers("admin@corvus.local", "admins")

    # Dev visits secret detail & triggers an audited reveal event
    sec_page = client.get(f"/nodes/{sec_id}", headers=dev_headers)
    assert sec_page.status_code == 200
    csrf_dev = _extract_csrf(sec_page.get_data(as_text=True))
    rev_resp = client.post(
        f"/nodes/{sec_id}/reveal/password",
        headers={**dev_headers, "X-CSRFToken": csrf_dev},
    )
    assert rev_resp.status_code == 200

    dev_profile = client.get("/profile", headers=dev_headers)
    assert dev_profile.status_code == 200
    dev_html = dev_profile.get_data(as_text=True)

    # Own binding, personal activity, and sign-out shown on /profile; sibling/admin data hidden
    assert "dev-settings-app-viewer" in dev_html
    assert "Group:developers" in dev_html
    assert "/settings-app" in dev_html
    assert "reveal_secret" in dev_html
    assert "/oauth2/sign_out" in dev_html
    assert "meta-settings-app-viewer" not in dev_html
    assert "bootstrap-cluster-admin" not in dev_html

    # Regular user /settings shows Appearance & workspace only (no Platform & security)
    dev_settings = client.get("/settings", headers=dev_headers)
    assert dev_settings.status_code == 200
    assert "Envelope encryption &amp; key versions" not in dev_settings.get_data(as_text=True)

    # 3. Admin user sees Platform & security diagnostics Tab on /settings
    admin_settings = client.get("/settings", headers=admin_headers)
    assert admin_settings.status_code == 200
    admin_html = admin_settings.get_data(as_text=True)
    assert "Platform &amp; security" in admin_html
    assert "Envelope encryption &amp; key versions" in admin_html
    assert "kek-v1" in admin_html
    assert "AES-256-GCM" in admin_html


def test_secret_yaml_editor_unredact_dry_run_apply_and_rls(pg_app):
    import yaml

    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]

    with rls_session(sf, ADMIN_CTX) as session:
        yaml_dir = create_directory(session, name="yaml-sec", parent_id=None, created_by=ADMIN_CTX.subject_id)
        acct_type = session.scalar(select(SecretType).where(SecretType.name == "account"))
        assert acct_type is not None
        sec_node = create_secret(
            session,
            crypto,
            name="db-primary",
            parent_id=yaml_dir.id,
            secret_type_id=acct_type.id,
            raw_payload={
                "username": "db_user_v1",
                "password": "super-secret-password-v1",
                "url": "postgres://db.internal:5432",
            },
            created_by=ADMIN_CTX.subject_id,
        )
        sec_id = sec_node.id

        create_or_update_role_binding(
            session,
            name="meta-yaml-sec-viewer",
            role_name="secret-metadata-viewer",
            scope_node_id=yaml_dir.id,
            subjects=[{"kind": "Group", "name": "metadata-only"}],
            actor_id=ADMIN_CTX.subject_id,
        )

    client = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")
    meta_headers = _proxy_headers("meta@corvus.local", "metadata-only")

    # 1. Default page load shows redacted YAML (<REDACTED>), never plaintext
    page_resp = client.get(f"/nodes/{sec_id}", headers=admin_headers)
    assert page_resp.status_code == 200
    page_html = page_resp.get_data(as_text=True)
    assert "&lt;REDACTED&gt;" in page_html or "<REDACTED>" in page_html
    assert "db_user_v1" in page_html
    assert "super-secret-password-v1" not in page_html
    csrf_admin = _extract_csrf(page_html)

    # 2. metadata-only user is denied unredact (403) and apply (403)
    meta_page = client.get(f"/nodes/{sec_id}", headers=meta_headers)
    assert meta_page.status_code == 200
    csrf_meta = _extract_csrf(meta_page.get_data(as_text=True))

    deny_unredact = client.post(
        f"/secrets/{sec_id}/yaml/unredact",
        headers={**meta_headers, "X-CSRFToken": csrf_meta, "HX-Request": "true"},
    )
    assert deny_unredact.status_code == 403
    assert "super-secret-password-v1" not in deny_unredact.get_data(as_text=True)

    deny_apply = client.post(
        f"/secrets/{sec_id}/yaml/apply",
        data={"_csrf_token": csrf_meta, "mode": "apply", "yaml_text": "apiVersion: corvus.io/v1alpha1\nkind: Secret\nmetadata:\n  name: db-primary\nspec:\n  secretType: account\n  data:\n    username: hacked\n    password: hacked\n"},
        headers={**meta_headers, "X-CSRFToken": csrf_meta, "HX-Request": "true"},
    )
    assert deny_apply.status_code == 403

    # 3. Admin unredact returns plaintext in editor, keeps hidden download source strictly redacted, and audits reveal_secret
    unred_resp = client.post(
        f"/secrets/{sec_id}/yaml/unredact",
        headers={**admin_headers, "X-CSRFToken": csrf_admin, "HX-Request": "true"},
    )
    assert unred_resp.status_code == 200
    unred_html = unred_resp.get_data(as_text=True)
    assert "super-secret-password-v1" in unred_html
    assert 'data-copy-sensitive="1"' in unred_html
    assert "data-yaml-autoredact-seconds=" in unred_html
    # Extract hidden download source and confirm it remains strictly redacted
    dl_match = re.search(
        rf'<pre id="secret-yaml-redacted-src-{sec_id}" class="hidden">(.*?)</pre>',
        unred_html,
        re.DOTALL,
    )
    assert dl_match is not None
    assert "super-secret-password-v1" not in dl_match.group(1)
    assert "REDACTED" in dl_match.group(1)

    with rls_session(sf, ADMIN_CTX) as session:
        reveal_log = session.scalar(
            select(AuditLog)
            .where(AuditLog.action == "reveal_secret", AuditLog.resource_id == str(sec_id))
            .order_by(AuditLog.id.desc())
        )
        assert reveal_log is not None
        assert reveal_log.details.get("purpose") == "yaml_unredact"

    # 4. Redact endpoint restores redacted editor cleanly
    red_resp = client.post(
        f"/secrets/{sec_id}/yaml/redact",
        headers={**admin_headers, "X-CSRFToken": csrf_admin, "HX-Request": "true"},
    )
    assert red_resp.status_code == 200
    assert "super-secret-password-v1" not in red_resp.get_data(as_text=True)

    # 5. Dry-run validates rename + expiry + username change with password="<REDACTED>" without mutating DB
    edited_redacted_yaml = yaml.safe_dump(
        {
            "apiVersion": "corvus.io/v1alpha1",
            "kind": "Secret",
            "metadata": {"name": "db-primary-renamed", "path": "/yaml-sec/db-primary"},
            "spec": {
                "secretType": "account",
                "expiresAt": "2028-03-15T12:00:00+00:00",
                "data": {
                    "username": "db_user_v2",
                    "password": "<REDACTED>",
                    "url": "postgres://db.internal:5432",
                },
            },
        },
        sort_keys=False,
    )
    dry_resp = client.post(
        f"/secrets/{sec_id}/yaml/apply",
        data={"_csrf_token": csrf_admin, "mode": "dry_run", "yaml_text": edited_redacted_yaml},
        headers={**admin_headers, "X-CSRFToken": csrf_admin, "HX-Request": "true"},
    )
    assert dry_resp.status_code == 200
    dry_html = dry_resp.get_data(as_text=True)
    assert "Dry-run validation passed" in dry_html
    assert "db-primary-renamed" in dry_html
    assert "Preserved redacted fields: password" in dry_html

    with rls_session(sf, ADMIN_CTX) as session:
        n_check, s_check, _, _ = decrypt_secret_version(session, crypto, node_id=sec_id)
        assert n_check.name == "db-primary"
        assert s_check.current_version == 1

    # 6. Apply commits rename + expiry + username update while preserving original encrypted password
    apply_resp = client.post(
        f"/secrets/{sec_id}/yaml/apply",
        data={"_csrf_token": csrf_admin, "mode": "apply", "yaml_text": edited_redacted_yaml},
        headers=admin_headers,
    )
    assert apply_resp.status_code == 302

    with rls_session(sf, ADMIN_CTX) as session:
        n_after, s_after, _, dec_after = decrypt_secret_version(session, crypto, node_id=sec_id)
        assert n_after.name == "db-primary-renamed"
        assert n_after.full_path == "/yaml-sec/db-primary-renamed"
        assert s_after.current_version == 2
        assert s_after.expires_at is not None
        assert dec_after["username"] == "db_user_v2"
        assert dec_after["password"] == "super-secret-password-v1"

    # 7. Expiry-only YAML change clears expiry in-place WITHOUT incrementing current_version
    expiry_only_yaml = yaml.safe_dump(
        {
            "apiVersion": "corvus.io/v1alpha1",
            "kind": "Secret",
            "metadata": {"name": "db-primary-renamed"},
            "spec": {
                "secretType": "account",
                "expiresAt": None,
                "data": {
                    "username": "db_user_v2",
                    "password": "<REDACTED>",
                    "url": "postgres://db.internal:5432",
                },
            },
        },
        sort_keys=False,
    )
    exp_resp = client.post(
        f"/secrets/{sec_id}/yaml/apply",
        data={"_csrf_token": csrf_admin, "mode": "apply", "yaml_text": expiry_only_yaml},
        headers=admin_headers,
    )
    assert exp_resp.status_code == 302
    with rls_session(sf, ADMIN_CTX) as session:
        _, s_exp, _, _ = decrypt_secret_version(session, crypto, node_id=sec_id)
        assert s_exp.current_version == 2
        assert s_exp.expires_at is None

    # 8. Changing secretType or moving parent directory via metadata.path is rejected with 400
    bad_type_resp = client.post(
        f"/secrets/{sec_id}/yaml/apply",
        data={
            "_csrf_token": csrf_admin,
            "mode": "dry_run",
            "yaml_text": "apiVersion: corvus.io/v1alpha1\nkind: Secret\nmetadata:\n  name: db-primary-renamed\nspec:\n  secretType: text\n  data:\n    value: hi\n",
        },
        headers={**admin_headers, "X-CSRFToken": csrf_admin, "HX-Request": "true"},
    )
    assert bad_type_resp.status_code == 400

    bad_move_resp = client.post(
        f"/secrets/{sec_id}/yaml/apply",
        data={
            "_csrf_token": csrf_admin,
            "mode": "dry_run",
            "yaml_text": "apiVersion: corvus.io/v1alpha1\nkind: Secret\nmetadata:\n  name: db-primary-renamed\n  path: /other-dir/db-primary-renamed\nspec:\n  secretType: account\n",
        },
        headers={**admin_headers, "X-CSRFToken": csrf_admin, "HX-Request": "true"},
    )
    assert bad_move_resp.status_code == 400

    # 9. Audit logs never contain plaintext secret values
    with rls_session(sf, ADMIN_CTX) as session:
        all_logs = session.scalars(select(AuditLog).where(AuditLog.resource_id == str(sec_id))).all()
        assert len(all_logs) >= 3
        for log in all_logs:
            assert "super-secret-password-v1" not in str(log.details)


def test_review_fixes_and_new_features(pg_app):
    """Verify boolean unchecking, version notes & diff, global RLS search, audit pagination,
    Fairway YAML inline HTMX feedback, RBAC/SecretType GUI edits, and Empty Trash."""
    import json
    from corvus.db.models import Node, Role, RoleBinding, SecretType

    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    client = pg_app.test_client()

    admin_headers = {
        "X-Corvus-Proxy-Secret": "test-proxy-secret",
        "X-Forwarded-User": "admin@corvus.local",
        "X-Forwarded-Email": "admin@corvus.local",
        "X-Forwarded-Groups": "admins",
    }
    bob_headers = {
        "X-Corvus-Proxy-Secret": "test-proxy-secret",
        "X-Forwarded-User": "bob@corvus.local",
        "X-Forwarded-Email": "bob@corvus.local",
        "X-Forwarded-Groups": "nobody",
    }

    def _get_csrf(hdrs):
        resp = client.get("/", headers=hdrs)
        assert resp.status_code == 200
        html = resp.get_data(as_text=True)
        marker = 'name="csrf-token" content="'
        start = html.index(marker) + len(marker)
        return html[start : html.index('"', start)]

    csrf = _get_csrf(admin_headers)

    # 1. Create & edit a Custom SecretType with a boolean field (defaulting false/true)
    st_fields = [
        {"id": "endpoint", "label": "Endpoint", "type": "string", "secret": False, "multiline": False, "required": True},
        {"id": "api_token", "label": "API Token", "type": "string", "secret": True, "multiline": False, "required": True},
        {"id": "tls_verify", "label": "TLS Verify", "type": "boolean", "secret": False, "multiline": False, "required": False},
    ]
    r = client.post(
        "/secret-types",
        data={
            "_csrf_token": csrf,
            "name": "custom-webhook",
            "display_name": "Custom Webhook",
            "description": "Initial description",
            "fields_json": json.dumps(st_fields),
        },
        headers=admin_headers,
    )
    assert r.status_code == 302

    with rls_session(sf, ADMIN_CTX) as session:
        st = session.scalar(select(SecretType).where(SecretType.name == "custom-webhook"))
        assert st is not None
        st_id = st.id

    # Update custom SecretType via GUI edit route
    r = client.post(
        f"/secret-types/{st_id}/update",
        data={
            "_csrf_token": csrf,
            "display_name": "Custom Webhook v2",
            "description": "Updated description",
            "fields_json": json.dumps(st_fields),
        },
        headers=admin_headers,
    )
    assert r.status_code == 302
    with rls_session(sf, ADMIN_CTX) as session:
        st = session.get(SecretType, st_id)
        assert st.display_name == "Custom Webhook v2"
        assert st.description == "Updated description"

    # Verify unique field prefix on /secrets/fields-partial
    fp_resp = client.get(f"/secrets/fields-partial?secret_type_id={st_id}&prefix=dir_", headers=admin_headers)
    assert fp_resp.status_code == 200
    fp_html = fp_resp.get_data(as_text=True)
    assert 'id="dir_field_tls_verify"' in fp_html
    assert 'type="hidden" name="field_tls_verify" value="false"' in fp_html

    # 2. Create secret with boolean=true & change_note, then uncheck boolean (hidden false only) -> saves False!
    r = client.post(
        "/secrets",
        data={
            "_csrf_token": csrf,
            "name": "hook-alpha",
            "secret_type_id": str(st_id),
            "field_endpoint": "https://hooks.example.internal",
            "field_api_token": "tok-secret-111",
            "field_tls_verify": ["false", "true"],
            "change_note": "Initial rollout",
        },
        headers=admin_headers,
    )
    assert r.status_code == 302

    with rls_session(sf, ADMIN_CTX) as session:
        sec_node = session.scalar(select(Node).where(Node.full_path == "/hook-alpha", Node.deleted_at.is_(None)))
        assert sec_node is not None
        sec_id = sec_node.id
        _, _, sv1, p1 = decrypt_secret_version(session, crypto, node_id=sec_id, version=1)
        assert p1["tls_verify"] is True
        assert sv1.change_note == "Initial rollout"

    # Edit secret: uncheck tls_verify (only hidden "false" submitted) + rotate token + change note
    r = client.post(
        f"/secrets/{sec_id}/update",
        data={
            "_csrf_token": csrf,
            "field_endpoint": "https://hooks.example.internal/v2",
            "field_api_token": "tok-secret-222",
            "field_tls_verify": "false",
            "change_note": "Disabled TLS verify for staging",
        },
        headers=admin_headers,
    )
    assert r.status_code == 302
    with rls_session(sf, ADMIN_CTX) as session:
        _, _, sv2, p2 = decrypt_secret_version(session, crypto, node_id=sec_id, version=2)
        assert p2["tls_verify"] is False
        assert sv2.change_note == "Disabled TLS verify for staging"

    # 3. Version diff: masked by default, plaintext when reveal=1
    diff_masked = client.post(
        f"/secrets/{sec_id}/versions/1/diff",
        headers={**admin_headers, "X-CSRFToken": csrf, "HX-Request": "true"},
    )
    assert diff_masked.status_code == 200
    diff_html = diff_masked.get_data(as_text=True)
    assert "3 changed" in diff_html
    assert "tok-secret-111" not in diff_html
    assert "tok-secret-222" not in diff_html
    assert "https://hooks.example.internal/v2" in diff_html

    diff_plain = client.post(
        f"/secrets/{sec_id}/versions/1/diff",
        data={"reveal": "1"},
        headers={**admin_headers, "X-CSRFToken": csrf, "HX-Request": "true"},
    )
    assert diff_plain.status_code == 200
    plain_html = diff_plain.get_data(as_text=True)
    assert "tok-secret-111" in plain_html
    assert "tok-secret-222" in plain_html

    # 4. RLS-enforced Global Search (/api/search)
    search_admin = client.get("/api/search?q=hooks.example.internal", headers=admin_headers)
    assert search_admin.status_code == 200
    s_data = search_admin.get_json()
    assert any(item["path"] == "/hook-alpha" for item in s_data["secrets"])

    search_bob = client.get("/api/search?q=hooks.example.internal", headers=bob_headers)
    assert search_bob.status_code == 200
    assert search_bob.get_json()["secrets"] == []

    # 5. Multi-rule Role Create + Edit & RoleBinding Edit
    multi_rules = [
        {"resources": ["directories"], "verbs": ["get", "list"]},
        {"resources": ["secrets"], "verbs": ["get", "list", "read_secret_value"]},
    ]
    r = client.post(
        "/rbac/roles",
        data={
            "_csrf_token": csrf,
            "name": "multi-rule-reader",
            "scope": "cluster",
            "description": "Two rules",
            "rules_json": json.dumps(multi_rules),
        },
        headers=admin_headers,
    )
    assert r.status_code == 302
    with rls_session(sf, ADMIN_CTX) as session:
        role = session.scalar(select(Role).where(Role.name == "multi-rule-reader"))
        assert role is not None and len(role.rules) == 2
        role_id = role.id

    r = client.post(
        f"/rbac/roles/{role_id}/update",
        data={
            "_csrf_token": csrf,
            "scope": "cluster",
            "description": "Updated multi-rule",
            "rules_json": json.dumps([{"resources": ["secrets"], "verbs": ["get"]}]),
        },
        headers=admin_headers,
    )
    assert r.status_code == 302
    with rls_session(sf, ADMIN_CTX) as session:
        role = session.get(Role, role_id)
        assert role.description == "Updated multi-rule"
        assert len(role.rules) == 1

    r = client.post(
        "/rbac/bindings",
        data={
            "_csrf_token": csrf,
            "name": "multi-reader-binding",
            "role_name": "multi-rule-reader",
            "scope_node_id": "",
            "subject_kind": "Group",
            "subject_names": "qa",
        },
        headers=admin_headers,
    )
    assert r.status_code == 302
    with rls_session(sf, ADMIN_CTX) as session:
        rb = session.scalar(select(RoleBinding).where(RoleBinding.name == "multi-reader-binding"))
        assert rb is not None
        rb_id = rb.id

    r = client.post(
        f"/rbac/bindings/{rb_id}/update",
        data={
            "_csrf_token": csrf,
            "role_name": "multi-rule-reader",
            "scope_node_id": "",
            "subjects_json": json.dumps([
                {"kind": "Group", "name": "qa"},
                {"kind": "User", "name": "bob@corvus.local"},
            ]),
        },
        headers=admin_headers,
    )
    assert r.status_code == 302
    with rls_session(sf, ADMIN_CTX) as session:
        rb = session.get(RoleBinding, rb_id)
        assert len(rb.subjects) == 2

    # 6. Fairway YAML inline HTMX dry-run & validation error (no redirect!)
    bad_yaml = client.post(
        "/yaml",
        data={"_csrf_token": csrf, "mode": "dry_run", "yaml_text": "kind: Secret\napiVersion: corvus.io/v1alpha1\n", "return_url": "/rbac"},
        headers={**admin_headers, "X-CSRFToken": csrf, "HX-Request": "true"},
    )
    assert bad_yaml.status_code == 400
    assert "alert-error" in bad_yaml.get_data(as_text=True)

    # 7. Audit pagination & date-range filtering
    audit_resp = client.get("/audit?page=1&date_from=2020-01-01&date_to=2030-01-01", headers=admin_headers)
    assert audit_resp.status_code == 200
    audit_html = audit_resp.get_data(as_text=True)
    assert "Showing 1–" in audit_html

    # 8. Soft-delete secret and Empty Trash permanently
    r = client.post(f"/nodes/{sec_id}/delete", data={"_csrf_token": csrf}, headers=admin_headers)
    assert r.status_code == 302
    r = client.post("/trash/empty", data={"_csrf_token": csrf}, headers=admin_headers)
    assert r.status_code == 302
    with rls_session(sf, ADMIN_CTX) as session:
        assert session.get(Node, sec_id) is None


def test_secret_custom_metadata_end_to_end_rls_yaml_search_and_eso(pg_app):
    """Verify secret KV metadata across RLS, in-place UI/modal updates, version rotation/restore,
    Secret CRD YAML round-trip, multi-token Cmd+K search, and ESO webhook selector filtering."""
    import json
    import yaml
    from corvus.crd.engine import apply_secret_yaml, export_secret_redacted_yaml
    from corvus.db.models import Secret
    from corvus.secrets.service import (
        CorvusError,
        restore_secret_version,
        search_vault,
        update_secret_metadata,
    )

    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    client = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")
    meta_headers = _proxy_headers("meta@corvus.local", "metadata-only")
    stranger_headers = _proxy_headers("stranger@corvus.local", "none")

    full_token, prefix, token_hash = generate_machine_token()

    with rls_session(sf, ADMIN_CTX) as session:
        prod_dir = create_directory(session, name="prod", parent_id=None, created_by=ADMIN_CTX.subject_id)
        secret_dir = create_directory(session, name="restricted", parent_id=None, created_by=ADMIN_CTX.subject_id)
        text_type = session.scalar(select(SecretType).where(SecretType.name == "text"))
        assert text_type is not None

        s_pay = create_secret(
            session,
            crypto,
            name="payments-db",
            parent_id=prod_dir.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "pay-secret-v1"},
            created_by=ADMIN_CTX.subject_id,
            custom_metadata={"env": "prod", "team": "payments", "pci-dss": ""},
        )
        s_web = create_secret(
            session,
            crypto,
            name="web-token",
            parent_id=prod_dir.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "web-secret-v1"},
            created_by=ADMIN_CTX.subject_id,
            custom_metadata={"env": "prod", "team": "frontend"},
        )
        s_hidden = create_secret(
            session,
            crypto,
            name="vault-master",
            parent_id=secret_dir.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "top-secret"},
            created_by=ADMIN_CTX.subject_id,
            custom_metadata={"env": "prod", "team": "payments"},
        )

        # Grant metadata-only viewer ONLY on /prod (no read_secret_value, no update)
        create_or_update_role_binding(
            session,
            name="meta-prod-viewer",
            role_name="secret-metadata-viewer",
            scope_node_id=prod_dir.id,
            subjects=[{"kind": "Group", "name": "metadata-only"}],
            actor_id=ADMIN_CTX.subject_id,
        )

        # MachineAccount bound ONLY to /prod with eso-reader
        ma = MachineAccount(
            name="eso-label-worker",
            description="label test",
            token_prefix=prefix,
            token_hash=token_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        session.add(ma)
        session.flush()
        create_or_update_role_binding(
            session,
            name="eso-prod-labels",
            role_name="eso-reader",
            scope_node_id=prod_dir.id,
            subjects=[{"kind": "MachineAccount", "name": "eso-label-worker"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        s_pay_id = s_pay.id
        s_web_id = s_web.id
        s_hidden_id = s_hidden.id

    # 1. RLS visibility: META_CTX sees custom_metadata on /prod without read_secret_value, cannot see /restricted
    with rls_session(sf, META_CTX) as session:
        sec_pay = session.get(Secret, s_pay_id)
        assert sec_pay is not None
        assert sec_pay.custom_metadata == {"env": "prod", "pci-dss": "", "team": "payments"}
        assert session.get(Secret, s_hidden_id) is None

        # Cannot update metadata without secrets:update
        with pytest.raises(PermissionDeniedError):
            update_secret_metadata(session, node_id=s_pay_id, custom_metadata={"env": "dev"})

    # 2. Web UI: detail page renders labels for metadata-only user & in-place POST /metadata updates without version bump
    meta_detail = client.get(f"/nodes/{s_pay_id}", headers=meta_headers)
    assert meta_detail.status_code == 200
    meta_html = meta_detail.get_data(as_text=True)
    assert 'data-label-search="env=prod"' in meta_html
    assert 'data-label-search="pci-dss="' in meta_html

    admin_detail = client.get(f"/nodes/{s_pay_id}", headers=admin_headers)
    assert admin_detail.status_code == 200
    csrf = _extract_csrf(admin_detail.get_data(as_text=True))

    # Metadata-only user blocked from POST /secrets/<id>/metadata
    meta_csrf = _extract_csrf(meta_html)
    denied_resp = client.post(
        f"/secrets/{s_pay_id}/metadata",
        data={
            "_csrf_token": meta_csrf,
            "custom_metadata_json": json.dumps([{"key": "env", "value": "hacked"}]),
        },
        headers={**meta_headers, "X-CSRFToken": meta_csrf, "HX-Request": "true"},
    )
    assert denied_resp.status_code == 403

    # Admin updates labels in-place: version stays v1, full KV diff logged in audit_logs
    upd_resp = client.post(
        f"/secrets/{s_pay_id}/metadata",
        data={
            "_csrf_token": csrf,
            "custom_metadata_json": json.dumps(
                [
                    {"key": "env", "value": "prod"},
                    {"key": "team", "value": "checkout"},
                    {"key": "corvus.io/tier", "value": "critical"},
                    {"key": "pci-dss", "value": ""},
                ]
            ),
        },
        headers=admin_headers,
    )
    assert upd_resp.status_code == 302

    with rls_session(sf, ADMIN_CTX) as session:
        sec_pay = session.get(Secret, s_pay_id)
        assert sec_pay is not None
        assert sec_pay.current_version == 1
        assert sec_pay.custom_metadata == {
            "corvus.io/tier": "critical",
            "env": "prod",
            "pci-dss": "",
            "team": "checkout",
        }
        audit_row = session.scalar(
            select(AuditLog)
            .where(AuditLog.action == "update_metadata", AuditLog.resource_id == str(s_pay_id))
            .order_by(AuditLog.id.desc())
        )
        assert audit_row is not None
        assert audit_row.details["added"] == {"corvus.io/tier": "critical"}
        assert audit_row.details["updated"] == {"team": {"old": "payments", "new": "checkout"}}
        assert audit_row.details["removed"] == {}

    # 3. Rotating secret value & restoring older version preserves custom_metadata
    with rls_session(sf, ADMIN_CTX) as session:
        sv2 = update_secret_value(
            session,
            crypto,
            node_id=s_pay_id,
            raw_payload={"content": "pay-secret-v2"},
            updated_by=ADMIN_CTX.subject_id,
        )
        assert sv2.version == 2
        assert session.get(Secret, s_pay_id).custom_metadata["team"] == "checkout"

        sv3 = restore_secret_version(
            session,
            crypto,
            node_id=s_pay_id,
            source_version=1,
            updated_by=ADMIN_CTX.subject_id,
        )
        assert sv3.version == 3
        assert session.get(Secret, s_pay_id).custom_metadata["corvus.io/tier"] == "critical"

    # 4. Secret CRD YAML round-trip: export includes metadata.labels, omit preserves, {} clears, invalid fails
    with rls_session(sf, ADMIN_CTX) as session:
        node_pay = session.get(Node, s_pay_id)
        exported = export_secret_redacted_yaml(node_pay, node_pay.secret)
        parsed_doc = yaml.safe_load(exported)
        assert parsed_doc["metadata"]["labels"] == {
            "corvus.io/tier": "critical",
            "env": "prod",
            "pci-dss": "",
            "team": "checkout",
        }

        # Omitting metadata.labels preserves existing labels
        doc_omit = yaml.safe_load(exported)
        del doc_omit["metadata"]["labels"]
        sum_omit = apply_secret_yaml(
            session, crypto, node_id=s_pay_id, yaml_text=yaml.safe_dump(doc_omit), actor_id=ADMIN_CTX.subject_id
        )
        assert sum_omit.metadata_changed is False
        assert session.get(Secret, s_pay_id).custom_metadata["team"] == "checkout"

        # Editing labels only updates in-place (no new version!)
        doc_edit = yaml.safe_load(exported)
        doc_edit["metadata"]["labels"]["owner"] = "sre"
        del doc_edit["metadata"]["labels"]["corvus.io/tier"]
        dry_sum = apply_secret_yaml(
            session,
            crypto,
            node_id=s_pay_id,
            yaml_text=yaml.safe_dump(doc_edit),
            actor_id=ADMIN_CTX.subject_id,
            dry_run=True,
        )
        assert dry_sum.metadata_changed is True
        assert dry_sum.new_version is None
        assert dry_sum.metadata_diff["added"] == {"owner": "sre"}
        assert dry_sum.metadata_diff["removed"] == {"corvus.io/tier": "critical"}
        # Dry run did not persist
        assert "owner" not in session.get(Secret, s_pay_id).custom_metadata

        apply_sum = apply_secret_yaml(
            session,
            crypto,
            node_id=s_pay_id,
            yaml_text=yaml.safe_dump(doc_edit),
            actor_id=ADMIN_CTX.subject_id,
            dry_run=False,
        )
        assert apply_sum.metadata_changed is True
        assert apply_sum.new_version is None
        assert session.get(Secret, s_pay_id).current_version == 3
        assert session.get(Secret, s_pay_id).custom_metadata["owner"] == "sre"

        # Invalid K8s label rejected
        doc_bad = yaml.safe_load(exported)
        doc_bad["metadata"]["labels"]["bad key"] = "invalid space"
        with pytest.raises(CorvusError):
            apply_secret_yaml(
                session, crypto, node_id=s_pay_id, yaml_text=yaml.safe_dump(doc_bad), actor_id=ADMIN_CTX.subject_id
            )

        # Explicit empty labels clears all labels on s_web
        node_web = session.get(Node, s_web_id)
        doc_clear = yaml.safe_load(export_secret_redacted_yaml(node_web, node_web.secret))
        doc_clear["metadata"]["labels"] = {}
        clear_sum = apply_secret_yaml(
            session, crypto, node_id=s_web_id, yaml_text=yaml.safe_dump(doc_clear), actor_id=ADMIN_CTX.subject_id
        )
        assert clear_sum.metadata_changed is True
        assert session.get(Secret, s_web_id).custom_metadata == {}
        # Restore s_web labels for search/ESO tests
        update_secret_metadata(session, node_id=s_web_id, custom_metadata={"env": "prod", "team": "frontend"})

    # 5. Multi-token Cmd+K search respects RLS and matches labels + text
    r_meta = client.get("/api/search?q=env=prod+team=checkout", headers=meta_headers)
    assert r_meta.status_code == 200
    data_meta = r_meta.get_json()
    assert [s["path"] for s in data_meta["secrets"]] == ["/prod/payments-db"]
    assert data_meta["directories"] == []

    # Marker label search (pci-dss=)
    r_marker = client.get("/api/search?q=pci-dss=", headers=meta_headers)
    assert [s["path"] for s in r_marker.get_json()["secrets"]] == ["/prod/payments-db"]

    # Stranger sees zero results even with matching labels
    r_stranger = client.get("/api/search?q=env=prod", headers=stranger_headers)
    assert r_stranger.get_json()["secrets"] == []

    # Admin sees /restricted/vault-master too when searching env=prod team=payments
    with rls_session(sf, ADMIN_CTX) as session:
        res_admin = search_vault(session, query="env=prod team=payments", caller_groups=["admins"])
        assert [s["path"] for s in res_admin["secrets"]] == ["/restricted/vault-master"]

    # 6. ESO Webhook: single response includes metadata.labels; prefix supports selector= filtering & returns labels
    eso_headers = {"Authorization": f"Bearer {full_token}"}
    single_resp = client.get("/api/v1/eso/webhook?path=/prod/payments-db", headers=eso_headers)
    assert single_resp.status_code == 200
    single_json = single_resp.get_json()
    assert single_json["metadata"]["labels"] == {
        "env": "prod",
        "owner": "sre",
        "pci-dss": "",
        "team": "checkout",
    }

    # Prefix with exact KV selector
    pref_resp = client.get("/api/v1/eso/webhook?prefix=/prod/&selector=env=prod,team=checkout", headers=eso_headers)
    assert pref_resp.status_code == 200
    pref_json = pref_resp.get_json()
    assert pref_json["count"] == 1
    assert pref_json["selector"] == "env=prod,team=checkout"
    assert "/prod/payments-db" in pref_json["secrets"]
    assert pref_json["secrets"]["/prod/payments-db"]["labels"]["owner"] == "sre"

    # Prefix with key-exists selector & empty marker selector
    pref_marker = client.get("/api/v1/eso/webhook?prefix=/prod/&selector=pci-dss=,owner", headers=eso_headers)
    assert pref_marker.status_code == 200
    assert list(pref_marker.get_json()["secrets"].keys()) == ["/prod/payments-db"]

    # Prefix with env=prod returns both /prod secrets (never /restricted/vault-master!)
    pref_all = client.get("/api/v1/eso/webhook?prefix=/prod/&selector=env=prod", headers=eso_headers)
    assert pref_all.status_code == 200
    assert sorted(pref_all.get_json()["secrets"].keys()) == ["/prod/payments-db", "/prod/web-token"]

    # Malformed selector rejected with 400
    bad_sel = client.get("/api/v1/eso/webhook?prefix=/prod/&selector=bad+key=val", headers=eso_headers)
    assert bad_sel.status_code == 400


def test_eso_setup_wizard_flat_data_and_caller_safe_access_tester(pg_app):
    """Verify ESO Settings tab, 4-step Setup Wizard atomic provisioning, flat_data bulk sync,
    anti-escalation enforcement, and caller-RLS-intersected Live Access Tester (zero plaintext)."""
    import re
    import yaml

    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    client = pg_app.test_client()
    admin_headers = _proxy_headers("admin@corvus.local", "admins")
    dev_headers = _proxy_headers("dev@corvus.local", "developers")
    ops_headers = _proxy_headers("ops@corvus.local", "eso-ops")

    with rls_session(sf, ADMIN_CTX) as session:
        prod_dir = create_directory(session, name="prod", parent_id=None, created_by=ADMIN_CTX.subject_id)
        pay_dir = create_directory(session, name="payments", parent_id=prod_dir.id, created_by=ADMIN_CTX.subject_id)
        secret_dir = create_directory(session, name="restricted", parent_id=None, created_by=ADMIN_CTX.subject_id)

        acct_type = session.scalar(select(SecretType).where(SecretType.name == "account"))
        text_type = session.scalar(select(SecretType).where(SecretType.name == "text"))
        assert acct_type is not None and text_type is not None

        s_db = create_secret(
            session,
            crypto,
            name="db-primary",
            parent_id=pay_dir.id,
            secret_type_id=acct_type.id,
            raw_payload={"username": "pay_svc", "password": "SUPER_SECRET_DB_PASSWORD_XYZ"},
            created_by=ADMIN_CTX.subject_id,
            custom_metadata={"env": "prod", "team": "payments"},
        )
        s_hidden = create_secret(
            session,
            crypto,
            name="master-key",
            parent_id=secret_dir.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "RESTRICTED_MASTER_PLAINTEXT_999"},
            created_by=ADMIN_CTX.subject_id,
            custom_metadata={"env": "prod"},
        )

        # Grant developers read-only access on /prod/payments ONLY (no machineAccounts permission)
        create_or_update_role_binding(
            session,
            name="dev-pay-viewer",
            role_name="secret-viewer",
            scope_node_id=pay_dir.id,
            subjects=[{"kind": "Group", "name": "developers"}],
            actor_id=ADMIN_CTX.subject_id,
        )

        # Create an eso-ops role that can list MachineAccounts and view /prod/payments,
        # but CANNOT see /restricted (tests caller-RLS intersection in Live Access Tester!)
        create_or_update_role(
            session,
            name="ma-viewer-only",
            scope="cluster",
            description="List machine accounts only",
            rules=[{"apiGroups": ["corvus.io"], "resources": ["machineAccounts"], "verbs": ["list", "get"]}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="ops-ma-list",
            role_name="ma-viewer-only",
            scope_node_id=None,
            subjects=[{"kind": "Group", "name": "eso-ops"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="ops-pay-viewer",
            role_name="secret-viewer",
            scope_node_id=pay_dir.id,
            subjects=[{"kind": "Group", "name": "eso-ops"}],
            actor_id=ADMIN_CTX.subject_id,
        )

        prod_dir_id = prod_dir.id
        secret_dir_id = secret_dir.id
        s_db_id = s_db.id

    # 1. External access -> External Secrets tab renders for admins & developers; deep-links activate eso tab
    r_admin_default = client.get("/external-access", headers=admin_headers)
    assert r_admin_default.status_code == 200
    assert 'data-initial-tab="machine-accounts"' in r_admin_default.get_data(as_text=True)

    r_dev = client.get(f"/external-access?eso_secret={s_db_id}", headers=dev_headers)
    assert r_dev.status_code == 200
    dev_html = r_dev.get_data(as_text=True)
    assert 'data-initial-tab="eso"' in dev_html
    assert "External Secrets setup wizard" in dev_html
    assert "Manifest generator only" in dev_html
    dev_csrf = _extract_csrf(dev_html)

    # Developer without machineAccounts:create is blocked (403) from creating a MachineAccount
    r_dev_deny = client.post(
        "/external-access/eso/wizard/provision",
        data={
            "_csrf_token": dev_csrf,
            "identity_mode": "create",
            "new_ma_name": "rogue-eso",
            "store_kind": "SecretStore",
            "sync_mode": "single_data",
            "secret_id": str(s_db_id),
        },
        headers={**dev_headers, "X-CSRFToken": dev_csrf, "HX-Request": "true"},
    )
    assert r_dev_deny.status_code == 403

    # Developer CAN use manifest_only mode to generate valid ESO v1 ExternalSecret YAML
    r_dev_ok = client.post(
        "/external-access/eso/wizard/provision",
        data={
            "_csrf_token": dev_csrf,
            "identity_mode": "manifest_only",
            "store_kind": "SecretStore",
            "api_version": "external-secrets.io/v1",
            "store_name": "corvus-webhook",
            "namespace": "payments",
            "sync_mode": "single_data",
            "secret_id": str(s_db_id),
        },
        headers={**dev_headers, "X-CSRFToken": dev_csrf, "HX-Request": "true"},
    )
    assert r_dev_ok.status_code == 200
    dev_out = r_dev_ok.get_data(as_text=True)
    assert "external-secrets.io/v1" in dev_out
    assert "SUPER_SECRET_DB_PASSWORD_XYZ" not in dev_out

    # 2. Admin provisions MachineAccount + binds /prod & /restricted atomically via Setup Wizard
    r_admin = client.get(f"/external-access?eso_dir={prod_dir_id}", headers=admin_headers)
    assert r_admin.status_code == 200
    assert 'data-initial-tab="eso"' in r_admin.get_data(as_text=True)
    admin_csrf = _extract_csrf(r_admin.get_data(as_text=True))

    r_prov = client.post(
        "/external-access/eso/wizard/provision",
        data={
            "_csrf_token": admin_csrf,
            "identity_mode": "create",
            "new_ma_name": "eso-k8s-prod",
            "new_ma_description": "Prod cluster ESO",
            "new_ma_expires_days": "90",
            "role_name": "eso-reader",
            "scope_dir_ids": [str(prod_dir_id), str(secret_dir_id)],
            "store_kind": "ClusterSecretStore",
            "api_version": "external-secrets.io/v1",
            "store_name": "corvus-prod-cluster",
            "namespace": "payments",
            "auth_secret_name": "corvus-eso-token",
            "auth_secret_namespace": "external-secrets",
            "allowed_namespaces": "payments, checkout",
            "refresh_interval": "15m",
            "sync_mode": "prefix_extract",
            "prefix_dir_id": str(prod_dir_id),
            "label_selector": "env=prod",
        },
        headers={**admin_headers, "X-CSRFToken": admin_csrf, "HX-Request": "true"},
    )
    assert r_prov.status_code == 200
    assert "no-store" in r_prov.headers.get("Cache-Control", "")
    prov_html = r_prov.get_data(as_text=True)
    assert "Created MachineAccount: eso-k8s-prod" in prov_html
    assert "Include live token in YAML" in prov_html
    assert "$.flat_data" in prov_html
    assert "external-secrets.io/type: webhook" in prov_html
    assert "Bearer {{ .auth.token }}" in prov_html

    tok_match = re.search(r'<code id="eso-wizard-one-time-token">(corvus_ma_[^<]+)</code>', prov_html)
    assert tok_match is not None, "One-time token not rendered in wizard output"
    minted_token = tok_match.group(1)

    # 3. Minted Bearer token immediately authenticates to /api/v1/eso/webhook and returns flat_data!
    wh_resp = client.get(
        "/api/v1/eso/webhook?prefix=/prod/&selector=env=prod",
        headers={"Authorization": f"Bearer {minted_token}"},
    )
    assert wh_resp.status_code == 200
    wh_json = wh_resp.get_json()
    assert wh_json["count"] == 1
    assert wh_json["flat_data"]["payments_db-primary.username"] == "pay_svc"
    assert wh_json["flat_data"]["payments_db-primary.password"] == "SUPER_SECRET_DB_PASSWORD_XYZ"

    # Re-running wizard with existing account on same dir skips duplicate binding idempotently
    with rls_session(sf, ADMIN_CTX) as session:
        ma = session.scalar(select(MachineAccount).where(MachineAccount.name == "eso-k8s-prod"))
        assert ma is not None
        ma_id = ma.id

    r_idem = client.post(
        "/external-access/eso/wizard/provision",
        data={
            "_csrf_token": admin_csrf,
            "identity_mode": "existing",
            "existing_ma_id": str(ma_id),
            "role_name": "eso-reader",
            "scope_dir_ids": [str(prod_dir_id)],
            "store_kind": "SecretStore",
            "sync_mode": "single_extract",
            "secret_id": str(s_db_id),
        },
        headers={**admin_headers, "X-CSRFToken": admin_csrf, "HX-Request": "true"},
    )
    assert r_idem.status_code == 200
    assert "Already bound: eso-reader on /prod" in r_idem.get_data(as_text=True)

    # 4. Live Access Tester: verifies RLS without decrypting plaintext AND intersects with caller RLS!
    r_test_admin = client.post(
        "/external-access/eso/test",
        data={
            "_csrf_token": admin_csrf,
            "test_ma_id": str(ma_id),
            "test_mode": "prefix",
            "test_prefix": "/",
            "test_selector": "env=prod",
        },
        headers={**admin_headers, "X-CSRFToken": admin_csrf, "HX-Request": "true"},
    )
    assert r_test_admin.status_code == 200
    admin_test_html = r_test_admin.get_data(as_text=True)
    assert "HTTP 200 OK" in admin_test_html
    assert "/prod/payments/db-primary" in admin_test_html
    assert "/restricted/master-key" in admin_test_html
    # Zero plaintext leakage!
    assert "SUPER_SECRET_DB_PASSWORD_XYZ" not in admin_test_html
    assert "RESTRICTED_MASTER_PLAINTEXT_999" not in admin_test_html

    # Caller-RLS intersection: eso-ops can list MachineAccounts & view /prod/payments, NOT /restricted!
    ops_ea = client.get("/external-access", headers=ops_headers)
    assert ops_ea.status_code == 200
    ops_csrf = _extract_csrf(ops_ea.get_data(as_text=True))

    r_test_ops = client.post(
        "/external-access/eso/test",
        data={
            "_csrf_token": ops_csrf,
            "test_ma_id": str(ma_id),
            "test_mode": "prefix",
            "test_prefix": "/",
            "test_selector": "env=prod",
        },
        headers={**ops_headers, "X-CSRFToken": ops_csrf, "HX-Request": "true"},
    )
    assert r_test_ops.status_code == 200
    ops_test_html = r_test_ops.get_data(as_text=True)
    assert "/prod/payments/db-primary" in ops_test_html
    assert "/restricted/master-key" not in ops_test_html
    assert "1 additional secret(s) matched" in ops_test_html

    # Out-of-scope path returns simulated HTTP 404 with remediation hint
    r_test_404 = client.post(
        "/external-access/eso/test",
        data={
            "_csrf_token": admin_csrf,
            "test_ma_id": str(ma_id),
            "test_mode": "path",
            "test_path": "/nonexistent/secret",
        },
        headers={**admin_headers, "X-CSRFToken": admin_csrf, "HX-Request": "true"},
    )
    assert r_test_404.status_code == 200
    assert "HTTP 404" in r_test_404.get_data(as_text=True)

    # Malformed selector returns simulated HTTP 400
    r_test_400 = client.post(
        "/external-access/eso/test",
        data={
            "_csrf_token": admin_csrf,
            "test_ma_id": str(ma_id),
            "test_mode": "prefix",
            "test_prefix": "/prod/",
            "test_selector": "bad key=val",
        },
        headers={**admin_headers, "X-CSRFToken": admin_csrf, "HX-Request": "true"},
    )
    assert r_test_400.status_code == 200
    assert "HTTP 400" in r_test_400.get_data(as_text=True)

    # Disabled MachineAccount returns simulated HTTP 401
    client.post(f"/external-access/machine-accounts/{ma_id}/toggle", data={"_csrf_token": admin_csrf}, headers=admin_headers)
    r_test_401 = client.post(
        "/external-access/eso/test",
        data={
            "_csrf_token": admin_csrf,
            "test_ma_id": str(ma_id),
            "test_mode": "path",
            "test_path": "/prod/payments/db-primary",
        },
        headers={**admin_headers, "X-CSRFToken": admin_csrf, "HX-Request": "true"},
    )
    assert r_test_401.status_code == 200
    assert "HTTP 401" in r_test_401.get_data(as_text=True)
