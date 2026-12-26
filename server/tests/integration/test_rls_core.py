from __future__ import annotations

import re

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import ProgrammingError

from corvus.auth.machine_token import generate_machine_token
from corvus.crd.engine import apply_yaml_documents, export_all_config_yaml
from corvus.db.models import AuditLog, MachineAccount, Node, SecretType, SecretVersion
from corvus.db.rls import RLSContext, rls_session
from corvus.rbac.service import create_or_update_role, create_or_update_role_binding
from corvus.secrets.service import (
    PermissionDeniedError,
    build_accessible_tree,
    create_directory,
    create_secret,
    decrypt_secret_version,
    purge_all_trash,
    purge_node,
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

    # Setup directory, 2 secrets, and MachineAccount bound to /apps with secret-reader
    full_token, prefix, token_hash = generate_machine_token()
    with rls_session(sf, ADMIN_CTX) as session:
        apps_dir = create_directory(session, name="apps", parent_id=None, created_by=ADMIN_CTX.subject_id)
        other_dir = create_directory(session, name="private", parent_id=None, created_by=ADMIN_CTX.subject_id)
        text_type = session.scalar(select(SecretType).where(SecretType.name == "text"))
        create_secret(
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
            session, name="eso-apps", role_name="secret-reader",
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

    # 4. ESO webhook rejects bulk prefix/selector queries (single-secret endpoint only)
    resp = client.post(
        "/api/v1/eso/webhook",
        json={"prefix": "/apps/"},
        headers={"Authorization": f"Bearer {full_token}"},
    )
    assert resp.status_code == 400
    assert "single secret" in resp.get_json()["error"].lower()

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
    for path in ["/groups", "/rbac", "/secret-types", "/machine-accounts", "/profile", "/settings", "/audit", "/yaml"]:
        resp = admin_client.get(path, headers=_proxy_headers("admin@corvus.local", "admins"))
        assert resp.status_code == 200, f"{path} returned {resp.status_code}"
        page_html = resp.get_data(as_text=True)
        assert 'id="app-sidenav"' in page_html
        assert 'id="vault-tree-pane"' not in page_html

    # Legacy /external-access route redirects to /machine-accounts
    redir = admin_client.get("/external-access", headers=_proxy_headers("admin@corvus.local", "admins"))
    assert redir.status_code == 302
    assert redir.headers["Location"].endswith("/machine-accounts")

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


def test_subtree_move_blocks_hidden_descendants_and_allows_authorized_moves(pg_app):
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    mover_ctx = RLSContext(subject_type="user", subject_id="mover@corvus.local", groups=("dir-movers",))

    with rls_session(sf, ADMIN_CTX) as session:
        src_root = create_directory(session, name="src-root", parent_id=None, created_by=ADMIN_CTX.subject_id)
        child_dir = create_directory(session, name="team", parent_id=src_root.id, created_by=ADMIN_CTX.subject_id)
        dest_dir = create_directory(session, name="dest-root", parent_id=None, created_by=ADMIN_CTX.subject_id)

        acct_type = session.scalar(select(SecretType).where(SecretType.name == "account"))
        assert acct_type is not None
        hidden_sec = create_secret(
            session,
            crypto,
            name="hidden-token",
            parent_id=child_dir.id,
            secret_type_id=acct_type.id,
            raw_payload={"username": "svc", "password": "top-secret-value"},
            created_by=ADMIN_CTX.subject_id,
        )

        # Grant dir-movers directory update/create ONLY on src-root, and full read on dest-root (no secrets:update on src)
        create_or_update_role(
            session,
            name="dir-mover",
            scope="directory",
            description="Can move directories without secret permissions",
            rules=[{"resources": ["directories"], "verbs": ["list", "get", "create", "update"]}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="movers-src",
            role_name="dir-mover",
            scope_node_id=src_root.id,
            subjects=[{"kind": "Group", "name": "dir-movers"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="movers-dest-dirs",
            role_name="dir-mover",
            scope_node_id=dest_dir.id,
            subjects=[{"kind": "Group", "name": "dir-movers"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="movers-dest-secrets",
            role_name="secret-viewer",
            scope_node_id=dest_dir.id,
            subjects=[{"kind": "Group", "name": "dir-movers"}],
            actor_id=ADMIN_CTX.subject_id,
        )

        child_dir_id = child_dir.id
        dest_dir_id = dest_dir.id
        dest_ltree = dest_dir.ancestor_ltree
        hidden_sec_id = hidden_sec.id
        orig_sec_path = hidden_sec.full_path

    # 1. Service layer blocks moving /src-root/team containing RLS-hidden secret into /dest-root
    with rls_session(sf, mover_ctx) as session:
        assert session.get(Node, hidden_sec_id) is None
        with pytest.raises(PermissionDeniedError):
            rename_or_move_node(session, node_id=child_dir_id, new_parent_id=dest_dir_id)

    # 2. Raw SQL UPDATE under corvus_app is also blocked by trg_nodes_guard_subtree_move
    with pytest.raises(ProgrammingError):
        with rls_session(sf, mover_ctx) as session:
            child_label = session.execute(
                text("SELECT subpath(ancestor_ltree, nlevel(ancestor_ltree) - 1, 1)::text FROM nodes WHERE id = :id"),
                {"id": child_dir_id},
            ).scalar_one()
            session.execute(
                text(
                    "UPDATE nodes SET parent_id = :dest_id, full_path = :new_path, "
                    "ancestor_ltree = CAST(:new_ltree AS ltree) WHERE id = :id"
                ),
                {
                    "dest_id": dest_dir_id,
                    "new_path": "/dest-root/team",
                    "new_ltree": f"{dest_ltree}.{child_label}",
                    "id": child_dir_id,
                },
            )
            session.flush()

    # 3. Same-parent rename (ancestor_ltree unchanged) still works
    with rls_session(sf, mover_ctx) as session:
        renamed = rename_or_move_node(session, node_id=child_dir_id, new_name="team-renamed")
        assert renamed.full_path == "/src-root/team-renamed"

    # 4. Hidden secret remains unreadable to mover and stayed under /src-root
    with rls_session(sf, mover_ctx) as session:
        assert session.get(Node, hidden_sec_id) is None
    with rls_session(sf, ADMIN_CTX) as session:
        sec_node = session.get(Node, hidden_sec_id)
        assert sec_node is not None
        assert sec_node.full_path == "/src-root/team-renamed/hidden-token"
        assert sec_node.full_path != orig_sec_path

    # 5. Admin with full subtree permissions can still move the directory
    with rls_session(sf, ADMIN_CTX) as session:
        moved = rename_or_move_node(session, node_id=child_dir_id, new_parent_id=dest_dir_id)
        assert moved.full_path == "/dest-root/team-renamed"
        assert session.get(Node, hidden_sec_id).full_path == "/dest-root/team-renamed/hidden-token"


def test_subtree_purge_blocks_hidden_descendants_and_skips_in_empty_trash(pg_app):
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]
    purger_ctx = RLSContext(subject_type="user", subject_id="purger@corvus.local", groups=("dir-purgers",))

    with rls_session(sf, ADMIN_CTX) as session:
        parent_dir = create_directory(session, name="purge-parent", parent_id=None, created_by=ADMIN_CTX.subject_id)
        empty_dir = create_directory(session, name="purge-empty", parent_id=None, created_by=ADMIN_CTX.subject_id)
        acct_type = session.scalar(select(SecretType).where(SecretType.name == "account"))
        assert acct_type is not None
        hidden_sec = create_secret(
            session,
            crypto,
            name="protected-secret",
            parent_id=parent_dir.id,
            secret_type_id=acct_type.id,
            raw_payload={"username": "ops", "password": "must-not-be-purged"},
            created_by=ADMIN_CTX.subject_id,
        )

        # Grant dir-purgers directories:purge (and restore/list) with NO secrets permissions
        create_or_update_role(
            session,
            name="dir-purger",
            scope="directory",
            description="Can purge directories without secret purge permission",
            rules=[{"resources": ["directories"], "verbs": ["list", "get", "restore", "purge"]}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="purgers-parent",
            role_name="dir-purger",
            scope_node_id=parent_dir.id,
            subjects=[{"kind": "Group", "name": "dir-purgers"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="purgers-empty",
            role_name="dir-purger",
            scope_node_id=empty_dir.id,
            subjects=[{"kind": "Group", "name": "dir-purgers"}],
            actor_id=ADMIN_CTX.subject_id,
        )

        soft_delete_node(session, node_id=parent_dir.id, deleted_by=ADMIN_CTX.subject_id, recursive=True)
        soft_delete_node(session, node_id=empty_dir.id, deleted_by=ADMIN_CTX.subject_id, recursive=False)
        parent_dir_id = parent_dir.id
        empty_dir_id = empty_dir.id
        hidden_sec_id = hidden_sec.id

    # 1. purge_node refuses to cascade-delete hidden secret
    with rls_session(sf, purger_ctx) as session:
        assert session.get(Node, hidden_sec_id) is None
        with pytest.raises(PermissionDeniedError):
            purge_node(session, node_id=parent_dir_id)

    # 2. Raw SQL DELETE under corvus_app is also blocked by trg_nodes_guard_subtree_purge
    with pytest.raises(ProgrammingError):
        with rls_session(sf, purger_ctx) as session:
            session.execute(text("DELETE FROM nodes WHERE id = :id"), {"id": parent_dir_id})
            session.flush()

    # 3. purge_all_trash skips /purge-parent (preserving hidden secret) and purges /purge-empty
    with rls_session(sf, purger_ctx) as session:
        purged = purge_all_trash(session)
        assert purged == ["/purge-empty"]

    with rls_session(sf, ADMIN_CTX) as session:
        assert session.get(Node, empty_dir_id) is None
        assert session.get(Node, parent_dir_id) is not None
        assert session.get(Node, hidden_sec_id) is not None

        # 4. Admin with full permissions can purge the remaining subtree
        purge_node(session, node_id=parent_dir_id)

    # Verify in a fresh session so SQLAlchemy's identity map does not return cached pre-cascade rows
    with rls_session(sf, ADMIN_CTX) as session:
        assert session.get(Node, parent_dir_id) is None
        assert session.get(Node, hidden_sec_id) is None



