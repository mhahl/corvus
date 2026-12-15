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


