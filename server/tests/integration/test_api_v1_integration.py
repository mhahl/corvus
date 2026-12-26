from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import ProgrammingError

from corvus.auth.machine_token import generate_machine_token
from corvus.db.models import AuditLog, MachineAccount, Node, PersonalAccessToken, SecretType
from corvus.db.rls import RLSContext, rls_session
from corvus.rbac.service import create_or_update_role_binding
from corvus.secrets.service import create_directory, create_secret

ADMIN_CTX = RLSContext(subject_type="user", subject_id="admin@corvus.local", groups=("admins",))


def _proxy_headers(email: str, groups: str = "") -> dict[str, str]:
    return {
        "X-Corvus-Proxy-Secret": "test-proxy-secret",
        "X-Forwarded-Email": email,
        "X-Forwarded-User": email,
        "X-Forwarded-Groups": groups,
    }


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _extract_csrf(html: str) -> str:
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert m, "CSRF meta tag not found"
    return m.group(1)


def _create_pat_via_ui(client, email: str, groups: str, name: str, expires_days: str = "90") -> str:
    headers = _proxy_headers(email, groups)
    resp = client.get("/profile", headers=headers)
    assert resp.status_code == 200
    csrf = _extract_csrf(resp.get_data(as_text=True))

    post_resp = client.post(
        "/profile/tokens",
        headers=headers,
        data={
            "_csrf_token": csrf,
            "name": name,
            "description": f"PAT for {email}",
            "expires_days": expires_days,
        },
    )
    assert post_resp.status_code == 200
    assert "no-store" in post_resp.headers.get("Cache-Control", "")
    body = post_resp.get_data(as_text=True)
    assert 'data-initial-tab="tokens"' in body
    m = re.search(r"corvus_pat_[0-9a-f]{8}_[A-Za-z0-9_-]+", body)
    assert m, "One-time PAT not rendered in Profile response"
    return m.group(0)


def test_api_v1_auth_plane_separation_and_openapi(pg_app):
    client = pg_app.test_client()
    engine = pg_app.extensions["corvus_engine"]

    # 1. Unauthenticated GET /api/v1/openapi.json returns OpenAPI 3.1.0 JSON
    oa = client.get("/api/v1/openapi.json")
    assert oa.status_code == 200
    oa_data = oa.get_json()
    assert oa_data["openapi"] == "3.1.0"
    assert "/api/v1/secrets/by-path" in oa_data["paths"]

    # 2. /api/v1/* MUST reject oauth2-proxy headers (never uses browser/proxy auth)
    resp = client.get("/api/v1/whoami", headers=_proxy_headers("admin@corvus.local", "admins"))
    assert resp.status_code == 401
    assert "error" in resp.get_json()

    # 3. corvus_app DB role cannot SELECT token_hash from personal_access_tokens
    with pytest.raises(ProgrammingError):
        with engine.connect() as conn:
            conn.execute(text("SELECT token_hash FROM personal_access_tokens")).fetchall()

    # 4. ESO webhook strictly rejects PATs (must remain MachineAccount-only)
    pat = _create_pat_via_ui(client, "admin@corvus.local", "admins", "admin-cli")
    eso_resp = client.get("/api/v1/eso/webhook?path=/any", headers=_bearer(pat))
    assert eso_resp.status_code == 401


def test_api_v1_pat_lifecycle_live_groups_and_admin_revoke(pg_app):
    client = pg_app.test_client()
    sf = pg_app.extensions["corvus_session_factory"]

    # Admin creates a PAT via Settings UI
    admin_pat = _create_pat_via_ui(client, "admin@corvus.local", "admins", "workstation")

    # Authenticate with PAT -> resolves live synced OIDC group "admins"
    who = client.get("/api/v1/whoami", headers=_bearer(admin_pat))
    assert who.status_code == 200
    who_data = who.get_json()
    assert who_data["auth_method"] == "pat"
    assert who_data["subject_type"] == "user"
    assert who_data["subject_id"] == "admin@corvus.local"
    assert "admins" in who_data["groups"]
    assert len(who_data["effective_bindings"]) >= 1

    # Mint a second PAT programmatically via POST /api/v1/tokens
    mint = client.post(
        "/api/v1/tokens",
        headers=_bearer(admin_pat),
        json={"name": "ci-script", "description": "short-lived", "expires_days": 7},
    )
    assert mint.status_code == 201
    mint_data = mint.get_json()
    second_pat = mint_data["token"]
    second_id = mint_data["personal_access_token"]["id"]
    assert second_pat.startswith("corvus_pat_")

    assert client.get("/api/v1/whoami", headers=_bearer(second_pat)).status_code == 200

    # Revoke second PAT -> immediately stops working
    rev = client.delete(f"/api/v1/tokens/{second_id}", headers=_bearer(admin_pat))
    assert rev.status_code == 200
    assert client.get("/api/v1/whoami", headers=_bearer(second_pat)).status_code == 401

    # Dev user creates a PAT via Settings UI -> resolves live group "developers"
    dev_pat = _create_pat_via_ui(client, "dev@corvus.local", "developers", "dev-laptop")
    dev_who = client.get("/api/v1/whoami", headers=_bearer(dev_pat))
    assert dev_who.status_code == 200
    assert dev_who.get_json()["groups"] == ["developers"]

    # Dev cannot see admin's PATs; PATs are strictly self-only even for admins
    dev_list = client.get("/api/v1/tokens?all=true", headers=_bearer(dev_pat))
    assert dev_list.status_code == 200
    assert all(t["user_subject_id"] == "dev@corvus.local" for t in dev_list.get_json()["tokens"])

    admin_list = client.get("/api/v1/tokens?all=true", headers=_bearer(admin_pat))
    assert admin_list.status_code == 200
    assert all(t["user_subject_id"] == "admin@corvus.local" for t in admin_list.get_json()["tokens"])

    # Mandatory expiry enforcement (1..365 days; omitting expires_days defaults to 90d)
    assert client.post("/api/v1/tokens", headers=_bearer(admin_pat), json={"name": "bad-0", "expires_days": 0}).status_code == 400
    assert client.post("/api/v1/tokens", headers=_bearer(admin_pat), json={"name": "bad-366", "expires_days": 366}).status_code == 400

    default_exp = client.post("/api/v1/tokens", headers=_bearer(admin_pat), json={"name": "default-exp"})
    assert default_exp.status_code == 201
    assert default_exp.get_json()["personal_access_token"]["expires_at"] is not None

    # Web UI duplicate active PAT name is gracefully rejected (no 500 error)
    dup_profile = client.get("/profile", headers=_proxy_headers("dev@corvus.local", "developers"))
    dup_csrf = _extract_csrf(dup_profile.get_data(as_text=True))
    dup_post = client.post(
        "/profile/tokens",
        data={"_csrf_token": dup_csrf, "name": "dev-laptop", "expires_days": "30"},
        headers=_proxy_headers("dev@corvus.local", "developers"),
        follow_redirects=True,
    )
    assert dup_post.status_code == 200
    assert "already exists" in dup_post.get_data(as_text=True).lower()

    # Offboarding CLI revokes all active PATs and clears cached group memberships for user
    cli = pg_app.test_cli_runner()
    rev_cli = cli.invoke(args=["revoke-user", "--subject", "dev@corvus.local"])
    assert rev_cli.exit_code == 0
    assert client.get("/api/v1/whoami", headers=_bearer(dev_pat)).status_code == 401

    # Expired PAT is rejected with 401
    exp_mint = client.post(
        "/api/v1/tokens",
        headers=_bearer(admin_pat),
        json={"name": "will-expire", "expires_days": 1},
    )
    assert exp_mint.status_code == 201
    exp_token = exp_mint.get_json()["token"]
    exp_id = exp_mint.get_json()["personal_access_token"]["id"]
    with rls_session(sf, ADMIN_CTX) as session:
        row = session.get(PersonalAccessToken, exp_id)
        assert row is not None
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        session.flush()
    assert client.get("/api/v1/whoami", headers=_bearer(exp_token)).status_code == 401


def test_api_v1_machine_account_rbac_read_write_boundaries(pg_app):
    client = pg_app.test_client()
    sf = pg_app.extensions["corvus_session_factory"]
    crypto = pg_app.extensions["corvus_crypto"]

    ro_token, ro_prefix, ro_hash = generate_machine_token()
    rw_token, rw_prefix, rw_hash = generate_machine_token()

    with rls_session(sf, ADMIN_CTX) as session:
        apps = create_directory(session, name="apps", parent_id=None, created_by=ADMIN_CTX.subject_id)
        restricted = create_directory(session, name="restricted", parent_id=None, created_by=ADMIN_CTX.subject_id)
        text_type = session.scalar(select(SecretType).where(SecretType.name == "text"))
        assert text_type is not None
        create_secret(
            session,
            crypto,
            name="existing-key",
            parent_id=apps.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "hello-apps"},
            created_by=ADMIN_CTX.subject_id,
        )
        create_secret(
            session,
            crypto,
            name="top-secret",
            parent_id=restricted.id,
            secret_type_id=text_type.id,
            raw_payload={"content": "classified"},
            created_by=ADMIN_CTX.subject_id,
        )

        ma_ro = MachineAccount(
            name="ma-ro",
            description="Read-only ESO account",
            token_prefix=ro_prefix,
            token_hash=ro_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        ma_rw = MachineAccount(
            name="ma-rw",
            description="CI/CD writer account",
            token_prefix=rw_prefix,
            token_hash=rw_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        session.add_all([ma_ro, ma_rw])
        session.flush()

        create_or_update_role_binding(
            session,
            name="ma-ro-apps",
            role_name="secret-reader",
            scope_node_id=apps.id,
            subjects=[{"kind": "MachineAccount", "name": "ma-ro"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="ma-rw-apps",
            role_name="secret-editor",
            scope_node_id=apps.id,
            subjects=[{"kind": "MachineAccount", "name": "ma-rw"}],
            actor_id=ADMIN_CTX.subject_id,
        )

    # Read-only MachineAccount (secret-reader): can read /apps/existing-key, cannot write or mint PATs
    who_ro = client.get("/api/v1/whoami", headers=_bearer(ro_token))
    assert who_ro.status_code == 200
    assert who_ro.get_json()["auth_method"] == "machine_account"

    val_ro = client.get("/api/v1/secrets/by-path/value?path=/apps/existing-key", headers=_bearer(ro_token))
    assert val_ro.status_code == 200
    assert val_ro.get_json()["data"]["content"] == "hello-apps"

    # Cannot see /restricted
    assert client.get("/api/v1/secrets/by-path?path=/restricted/top-secret", headers=_bearer(ro_token)).status_code == 404

    # Cannot create, update, or delete under /apps
    assert (
        client.put(
            "/api/v1/secrets/by-path?path=/apps/new-secret&create=true",
            headers=_bearer(ro_token),
            json={"secret_type": "text", "data": {"content": "nope"}},
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/api/v1/secrets/by-path?path=/apps/existing-key",
            headers=_bearer(ro_token),
            json={"data": {"content": "mutated"}},
        ).status_code
        == 403
    )
    assert client.delete("/api/v1/secrets/by-path?path=/apps/existing-key", headers=_bearer(ro_token)).status_code == 403
    assert client.post("/api/v1/tokens", headers=_bearer(ro_token), json={"name": "no"}).status_code == 403

    # MachineAccount bound to secret-editor can create, update, patch, restore version,
    # and soft-delete under /apps per RBAC, while Trash, purge, PAT minting, and admin/RBAC
    # mutations remain hard-blocked (403 + PostgreSQL RLS)!
    rw_val = client.get("/api/v1/secrets/by-path/value?path=/apps/existing-key", headers=_bearer(rw_token))
    assert rw_val.status_code == 200
    assert rw_val.get_json()["data"]["content"] == "hello-apps"

    assert (
        client.post(
            "/api/v1/directories",
            headers=_bearer(rw_token),
            json={"path": "/apps/payments"},
        ).status_code
        == 201
    )
    assert (
        client.put(
            "/api/v1/secrets/by-path?path=/apps/payments/stripe&create=true",
            headers=_bearer(rw_token),
            json={"secret_type": "text", "data": {"content": "sk_live_1"}},
        ).status_code
        == 201
    )
    upd_existing = client.put(
        "/api/v1/secrets/by-path?path=/apps/existing-key",
        headers=_bearer(rw_token),
        json={"data": {"content": "sk_live_2"}},
    )
    assert upd_existing.status_code == 200
    existing_id = upd_existing.get_json()["secret"]["id"]

    # Version restore & rename/move work for RBAC-permitted MachineAccount
    rest_ma = client.post(
        f"/api/v1/secrets/{existing_id}/versions/1/restore",
        headers=_bearer(rw_token),
        json={"change_note": "MA rollback"},
    )
    assert rest_ma.status_code == 201
    assert rest_ma.get_json()["version"]["version"] == 3

    assert (
        client.patch(
            "/api/v1/secrets/by-path/metadata?path=/apps/existing-key",
            headers=_bearer(rw_token),
            json={"labels": {"env": "prod"}},
        ).status_code
        == 200
    )

    # Soft-delete succeeds for secret-editor MachineAccount (moves to Trash)
    del_rw = client.delete("/api/v1/secrets/by-path?path=/apps/existing-key", headers=_bearer(rw_token))
    assert del_rw.status_code == 200
    assert del_rw.get_json()["deleted"] is True

    # Trash viewing, restore, purge, PAT minting, and admin/RBAC mutations remain strictly blocked (403 / empty)
    trash_rw = client.get("/api/v1/trash", headers=_bearer(rw_token))
    assert trash_rw.status_code == 200
    assert trash_rw.get_json()["count"] == 0
    assert client.post(f"/api/v1/trash/{existing_id}/restore", headers=_bearer(rw_token)).status_code == 403
    assert client.delete(f"/api/v1/trash/{existing_id}", headers=_bearer(rw_token)).status_code == 403
    assert client.post("/api/v1/tokens", headers=_bearer(rw_token), json={"name": "no"}).status_code == 403
    assert (
        client.post(
            "/api/v1/roles",
            headers=_bearer(rw_token),
            json={"name": "escalated", "rules": [{"resources": ["*"], "verbs": ["*"]}]},
        ).status_code
        == 403
    )

    # Verify corvus-agent write-only escrow MachineAccount:
    # can inspect metadata & create/rotate secrets, CANNOT decrypt /value or delete
    agent_token, agent_prefix, agent_hash = generate_machine_token()
    with rls_session(sf, ADMIN_CTX) as session:
        hosts_dir = create_directory(session, name="hosts", parent_id=None, created_by=ADMIN_CTX.subject_id)
        node01_dir = create_directory(session, name="node01", parent_id=hosts_dir.id, created_by=ADMIN_CTX.subject_id)
        ma_agent = MachineAccount(
            name="ma-corvus-agent-node01",
            description="Write-only corvus-agent host account",
            token_prefix=agent_prefix,
            token_hash=agent_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        session.add(ma_agent)
        session.flush()
        create_or_update_role_binding(
            session,
            name="ma-agent-node01",
            role_name="secret-escrow",
            scope_node_id=node01_dir.id,
            subjects=[{"kind": "MachineAccount", "name": "ma-corvus-agent-node01"}],
            actor_id=ADMIN_CTX.subject_id,
        )

    up_create = client.put(
        "/api/v1/secrets/by-path?path=/hosts/node01/root-password&create=true",
        headers=_bearer(agent_token),
        json={
            "secret_type": "account",
            "data": {"username": "root", "password": "initial-secret-value"},
            "labels": {"managed-by": "corvus-agent"},
        },
    )
    assert up_create.status_code == 201
    assert up_create.get_json()["secret"]["current_version"] == 1

    up_rotate = client.put(
        "/api/v1/secrets/by-path?path=/hosts/node01/root-password&create=true",
        headers=_bearer(agent_token),
        json={
            "secret_type": "account",
            "data": {"username": "root", "password": "rotated-secret-value"},
        },
    )
    assert up_rotate.status_code == 200
    assert up_rotate.get_json()["secret"]["current_version"] == 2

    meta_get = client.get("/api/v1/secrets/by-path?path=/hosts/node01/root-password", headers=_bearer(agent_token))
    assert meta_get.status_code == 200
    assert meta_get.get_json()["current_version"] == 2
    assert client.get("/api/v1/secrets/by-path/value?path=/hosts/node01/root-password", headers=_bearer(agent_token)).status_code == 403
    assert client.delete("/api/v1/secrets/by-path?path=/hosts/node01/root-password", headers=_bearer(agent_token)).status_code == 403

    # Verify PostgreSQL FORCE ROW LEVEL SECURITY itself still blocks machine_account from
    # viewing Trash, purging deleted nodes, or mutating admin/RBAC tables even if bound to cluster-admin!
    ca_token, ca_prefix, ca_hash = generate_machine_token()
    with rls_session(sf, ADMIN_CTX) as session:
        ma_ca = MachineAccount(
            name="ma-overprivileged",
            description="Overprivileged test account",
            token_prefix=ca_prefix,
            token_hash=ca_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        session.add(ma_ca)
        session.flush()
        create_or_update_role_binding(
            session,
            name="ma-overprivileged-ca",
            role_name="cluster-admin",
            scope_node_id=None,
            subjects=[{"kind": "MachineAccount", "name": "ma-overprivileged"}],
            actor_id=ADMIN_CTX.subject_id,
        )

    ma_ca_ctx = RLSContext(subject_type="machine_account", subject_id="ma-overprivileged")
    with rls_session(sf, ma_ca_ctx) as session:
        # Trash rows are invisible under RLS even with cluster-admin
        deleted_visible = list(session.scalars(select(Node).where(Node.deleted_at.is_not(None))))
        assert deleted_visible == []

    with pytest.raises(ProgrammingError):
        with rls_session(sf, ma_ca_ctx) as session:
            from corvus.db.models import Role
            session.add(
                Role(
                    name="rls-blocked-role",
                    scope="directory",
                    description="must fail",
                    rules=[{"apiGroups": ["corvus.io"], "resources": ["secrets"], "verbs": ["get"]}],
                    created_by="ma-overprivileged",
                )
            )
            session.flush()


def test_api_v1_full_vault_parity_and_audit_tagging(pg_app):
    client = pg_app.test_client()
    sf = pg_app.extensions["corvus_session_factory"]

    pat = _create_pat_via_ui(client, "admin@corvus.local", "admins", "vault-ops")
    pat_prefix = pat.split("_")[2]

    # 1. mkdir -p via POST /api/v1/directories with create_parents=true
    mk = client.post(
        "/api/v1/directories",
        headers=_bearer(pat),
        json={"path": "/prod/payments/api", "create_parents": True},
    )
    assert mk.status_code == 201
    assert mk.get_json()["directory"]["path"] == "/prod/payments/api"

    # Rename directory via by-path
    ren = client.patch(
        "/api/v1/directories/by-path?path=/prod/payments/api",
        headers=_bearer(pat),
        json={"name": "api-v2"},
    )
    assert ren.status_code == 200
    assert ren.get_json()["directory"]["path"] == "/prod/payments/api-v2"

    # 2. Upsert secret by-path (create -> 201, update -> 200)
    up1 = client.put(
        "/api/v1/secrets/by-path?path=/prod/payments/api-v2/stripe&create=true",
        headers=_bearer(pat),
        json={
            "secret_type": "account",
            "data": {"username": "svc", "password": "pw1"},
            "labels": {"env": "prod", "app": "billing"},
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=5)).isoformat(),
        },
    )
    assert up1.status_code == 201
    sec_id = up1.get_json()["secret"]["id"]

    up2 = client.put(
        "/api/v1/secrets/by-path?path=/prod/payments/api-v2/stripe&create=true",
        headers=_bearer(pat),
        json={"data": {"username": "svc", "password": "pw2"}, "change_note": "rotate"},
    )
    assert up2.status_code == 200
    assert up2.get_json()["version"]["version"] == 2

    # 3. Metadata GET rejects ?include_data; plaintext uses /value
    meta_only = client.get("/api/v1/secrets/by-path?path=/prod/payments/api-v2/stripe", headers=_bearer(pat))
    assert meta_only.status_code == 200
    assert "data" not in meta_only.get_json()
    assert meta_only.get_json()["labels"] == {"app": "billing", "env": "prod"}

    assert (
        client.get(
            "/api/v1/secrets/by-path?path=/prod/payments/api-v2/stripe&include_data=true",
            headers=_bearer(pat),
        ).status_code
        == 400
    )
    assert client.get(f"/api/v1/secrets/{sec_id}?include_data=true", headers=_bearer(pat)).status_code == 400

    val = client.get("/api/v1/secrets/by-path/value?path=/prod/payments/api-v2/stripe", headers=_bearer(pat))
    assert val.status_code == 200
    assert val.get_json()["data"]["password"] == "pw2"

    # 4. In-place metadata & expiry updates keep current_version == 2
    p_meta = client.patch(
        "/api/v1/secrets/by-path/metadata?path=/prod/payments/api-v2/stripe",
        headers=_bearer(pat),
        json={"labels": {"env": "prod", "team": "core"}},
    )
    assert p_meta.status_code == 200
    assert p_meta.get_json()["labels"] == {"env": "prod", "team": "core"}

    p_exp = client.patch(
        "/api/v1/secrets/by-path/expiry?path=/prod/payments/api-v2/stripe",
        headers=_bearer(pat),
        json={"expires_at": (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()},
    )
    assert p_exp.status_code == 200

    check_ver = client.get(f"/api/v1/secrets/{sec_id}", headers=_bearer(pat))
    assert check_ver.status_code == 200
    assert check_ver.get_json()["current_version"] == 2

    # 5. List, tree, search, expiring
    lst = client.get("/api/v1/secrets?prefix=/prod/&selector=env=prod,team=core", headers=_bearer(pat))
    assert lst.status_code == 200
    assert len(lst.get_json()["secrets"]) == 1

    tree = client.get("/api/v1/tree", headers=_bearer(pat))
    assert tree.status_code == 200
    assert len(tree.get_json()["items"]) == 1

    srch = client.get("/api/v1/search?q=env=prod stripe", headers=_bearer(pat))
    assert srch.status_code == 200
    assert srch.get_json()["secrets"][0]["path"] == "/prod/payments/api-v2/stripe"

    expg = client.get("/api/v1/expiring", headers=_bearer(pat))
    assert expg.status_code == 200
    assert expg.get_json()["count"] >= 1

    # 6. Versions: list, inspect, diff, restore
    vers = client.get(f"/api/v1/secrets/{sec_id}/versions", headers=_bearer(pat))
    assert vers.status_code == 200
    assert len(vers.get_json()["versions"]) == 2

    v1 = client.get(f"/api/v1/secrets/{sec_id}/versions/1", headers=_bearer(pat))
    assert v1.status_code == 200
    assert v1.get_json()["data"]["password"] == "pw1"

    diff = client.get(f"/api/v1/secrets/{sec_id}/versions/1/diff?target=2&reveal=true", headers=_bearer(pat))
    assert diff.status_code == 200
    assert diff.get_json()["changed_count"] >= 1
    assert any(r["id"] == "password" and r["status"] == "modified" for r in diff.get_json()["rows"])

    rest = client.post(f"/api/v1/secrets/{sec_id}/versions/1/restore", headers=_bearer(pat))
    assert rest.status_code == 201
    assert rest.get_json()["version"]["version"] == 3

    # 7. Single-secret YAML export (redacted by default, ?unredact=true for plaintext)
    yml_red = client.get(f"/api/v1/secrets/{sec_id}/yaml", headers=_bearer(pat))
    assert yml_red.status_code == 200
    assert yml_red.get_json()["redacted"] is True
    assert "REDACTED" in yml_red.get_json()["yaml"]

    yml_unred = client.get(f"/api/v1/secrets/{sec_id}/yaml?unredact=true", headers=_bearer(pat))
    assert yml_unred.status_code == 200
    assert yml_unred.get_json()["redacted"] is False
    assert "pw1" in yml_unred.get_json()["yaml"]

    # 8. Soft-delete, trash list, restore, soft-delete, purge
    assert client.delete(f"/api/v1/secrets/{sec_id}", headers=_bearer(pat)).status_code == 200
    tr = client.get("/api/v1/trash", headers=_bearer(pat))
    assert tr.status_code == 200
    assert any(item["id"] == sec_id for item in tr.get_json()["items"])

    assert client.post(f"/api/v1/trash/{sec_id}/restore", headers=_bearer(pat)).status_code == 200
    assert client.delete(f"/api/v1/secrets/{sec_id}", headers=_bearer(pat)).status_code == 200
    assert client.delete(f"/api/v1/trash/{sec_id}", headers=_bearer(pat)).status_code == 200

    # 9. Verify audit_logs tagged with source="api_v1", auth_method="pat", token_prefix
    with rls_session(sf, ADMIN_CTX) as session:
        api_logs = list(
            session.scalars(
                select(AuditLog).where(AuditLog.actor_id == "admin@corvus.local").order_by(AuditLog.id.desc()).limit(25)
            )
        )
        tagged = [
            row
            for row in api_logs
            if (row.details or {}).get("source") == "api_v1"
            and (row.details or {}).get("auth_method") == "pat"
            and (row.details or {}).get("token_prefix") == pat_prefix
        ]
        assert len(tagged) >= 5


def test_api_v1_admin_parity_rbac_types_ma_audit_yaml_eso(pg_app):
    client = pg_app.test_client()
    pat = _create_pat_via_ui(client, "admin@corvus.local", "admins", "admin-ops")
    dev_pat = _create_pat_via_ui(client, "dev@corvus.local", "developers", "dev-ops")

    # 1. Custom SecretType CRUD
    st_create = client.post(
        "/api/v1/secret-types",
        headers=_bearer(pat),
        json={
            "name": "aws-iam",
            "display_name": "AWS IAM",
            "description": "Access key pair",
            "schema_spec": {
                "inputs": {
                    "fields": [
                        {"id": "access_key", "label": "Access Key", "type": "string", "secret": False},
                        {"id": "secret_key", "label": "Secret Key", "type": "string", "secret": True},
                    ],
                    "required": ["access_key", "secret_key"],
                }
            },
        },
    )
    assert st_create.status_code == 201
    st_id = st_create.get_json()["secret_type"]["id"]
    assert client.get("/api/v1/secret-types", headers=_bearer(pat)).status_code == 200
    assert client.delete(f"/api/v1/secret-types/{st_id}", headers=_bearer(pat)).status_code == 200

    # 2. Roles & RoleBindings CRUD + anti-escalation check
    mk_dir = client.post("/api/v1/directories", headers=_bearer(pat), json={"path": "/team-a"})
    assert mk_dir.status_code == 201
    dir_id = mk_dir.get_json()["directory"]["id"]

    role_resp = client.post(
        "/api/v1/roles",
        headers=_bearer(pat),
        json={
            "name": "custom-reader",
            "scope": "directory",
            "description": "Custom reader",
            "rules": [{"apiGroups": ["corvus.io"], "resources": ["secrets"], "verbs": ["get", "list"]}],
        },
    )
    assert role_resp.status_code == 201
    role_id = role_resp.get_json()["role"]["id"]

    rb_resp = client.post(
        "/api/v1/role-bindings",
        headers=_bearer(pat),
        json={
            "name": "dev-team-a",
            "role_name": "custom-reader",
            "scope_node_id": dir_id,
            "subjects": [{"kind": "Group", "name": "developers"}],
        },
    )
    assert rb_resp.status_code == 201
    rb_id = rb_resp.get_json()["role_binding"]["id"]

    # Unprivileged dev cannot even see cluster-admin role (fail-closed RLS -> 404)
    esc_unpriv = client.post(
        "/api/v1/role-bindings",
        headers=_bearer(dev_pat),
        json={
            "name": "evil-escalate-unpriv",
            "role_name": "cluster-admin",
            "subjects": [{"kind": "Group", "name": "developers"}],
        },
    )
    assert esc_unpriv.status_code == 404

    # Even when granted secret-admin on /team-a (has roleBindings:create),
    # anti-escalation blocks binding cluster-admin -> 403
    sa_rb = client.post(
        "/api/v1/role-bindings",
        headers=_bearer(pat),
        json={
            "name": "dev-team-a-admin",
            "role_name": "secret-admin",
            "scope_node_id": dir_id,
            "subjects": [{"kind": "Group", "name": "developers"}],
        },
    )
    assert sa_rb.status_code == 201
    sa_rb_id = sa_rb.get_json()["role_binding"]["id"]

    esc = client.post(
        "/api/v1/role-bindings",
        headers=_bearer(dev_pat),
        json={
            "name": "evil-escalate",
            "role_name": "cluster-admin",
            "scope_node_id": dir_id,
            "subjects": [{"kind": "Group", "name": "developers"}],
        },
    )
    assert esc.status_code == 403

    # Cross-RLS duplicate RoleBinding name returns 409 Conflict instead of 500
    hidden_rb = client.post(
        "/api/v1/role-bindings",
        headers=_bearer(pat),
        json={
            "name": "admin-only-rb-name",
            "role_name": "secret-viewer",
            "subjects": [{"kind": "Group", "name": "admins"}],
        },
    )
    assert hidden_rb.status_code == 201
    dup_rb = client.post(
        "/api/v1/role-bindings",
        headers=_bearer(dev_pat),
        json={
            "name": "admin-only-rb-name",
            "role_name": "custom-reader",
            "scope_node_id": dir_id,
            "subjects": [{"kind": "Group", "name": "developers"}],
        },
    )
    assert dup_rb.status_code == 409
    assert client.delete(f"/api/v1/role-bindings/{hidden_rb.get_json()['role_binding']['id']}", headers=_bearer(pat)).status_code == 200

    assert client.delete(f"/api/v1/role-bindings/{sa_rb_id}", headers=_bearer(pat)).status_code == 200

    assert client.delete(f"/api/v1/role-bindings/{rb_id}", headers=_bearer(pat)).status_code == 200
    assert client.delete(f"/api/v1/roles/{role_id}", headers=_bearer(pat)).status_code == 200

    # 3. Groups
    grp = client.get("/api/v1/groups", headers=_bearer(pat))
    assert grp.status_code == 200
    assert any(g["name"] == "admins" for g in grp.get_json()["groups"])

    # 4. MachineAccounts CRUD + rotate + ESO access test
    ma_resp = client.post(
        "/api/v1/machine-accounts",
        headers=_bearer(pat),
        json={"name": "eso-ci", "description": "CI ESO", "expires_days": 30},
    )
    assert ma_resp.status_code == 201
    ma_id = ma_resp.get_json()["machine_account"]["id"]
    ma_tok1 = ma_resp.get_json()["token"]
    assert ma_tok1.startswith("corvus_ma_")

    rot = client.post(f"/api/v1/machine-accounts/{ma_id}/rotate", headers=_bearer(pat), json={"expires_days": 60})
    assert rot.status_code == 200
    assert rot.get_json()["token"] != ma_tok1

    # Removed /api/v1/eso/test endpoint returns 404
    assert (
        client.post(
            "/api/v1/eso/test",
            headers=_bearer(pat),
            json={"machine_account_id": ma_id, "mode": "prefix", "prefix": "/team-a/"},
        ).status_code
        == 404
    )

    assert client.delete(f"/api/v1/machine-accounts/{ma_id}", headers=_bearer(pat)).status_code == 200

    # Escaped LIKE prefix query: /prod_1/ does not match /prod-1/
    assert client.post("/api/v1/directories", headers=_bearer(pat), json={"path": "/prod_1"}).status_code == 201
    assert client.post("/api/v1/directories", headers=_bearer(pat), json={"path": "/prod-1"}).status_code == 201
    assert client.post(
        "/api/v1/secrets",
        headers=_bearer(pat),
        json={"parent_path": "/prod_1", "name": "k1", "secret_type": "text", "data": {"content": "1"}},
    ).status_code == 201
    assert client.post(
        "/api/v1/secrets",
        headers=_bearer(pat),
        json={"parent_path": "/prod-1", "name": "k2", "secret_type": "text", "data": {"content": "2"}},
    ).status_code == 201
    pref_esc = client.get("/api/v1/secrets?prefix=/prod_1/", headers=_bearer(pat))
    assert pref_esc.status_code == 200
    assert [s["path"] for s in pref_esc.get_json()["secrets"]] == ["/prod_1/k1"]
    dir_esc = client.get("/api/v1/directories?prefix=/prod_1/", headers=_bearer(pat))
    assert dir_esc.status_code == 200
    assert [d["path"] for d in dir_esc.get_json()["directories"]] == ["/prod_1"]

    # 5. Audit JSON & CSV
    aud_json = client.get("/api/v1/audit?limit=10", headers=_bearer(pat))
    assert aud_json.status_code == 200
    assert len(aud_json.get_json()["items"]) >= 1

    aud_csv = client.get("/api/v1/audit?format=csv&limit=10", headers=_bearer(pat))
    assert aud_csv.status_code == 200
    assert aud_csv.mimetype == "text/csv"
    assert "actor_id" in aud_csv.get_data(as_text=True)

    # 6. Multi-doc YAML export, dry-run, apply
    yml_exp = client.get("/api/v1/yaml", headers=_bearer(pat))
    assert yml_exp.status_code == 200
    assert "apiVersion: corvus.io/v1alpha1" in yml_exp.get_json()["yaml"]

    sample_doc = (
        "apiVersion: corvus.io/v1alpha1\n"
        "kind: Directory\n"
        "metadata:\n"
        "  name: yaml-created\n"
        "spec:\n"
        "  path: /yaml-created\n"
    )
    dry = client.post("/api/v1/yaml?dry_run=true", headers=_bearer(pat), data=sample_doc, content_type="text/yaml")
    assert dry.status_code == 200
    assert dry.get_json()["dry_run"] is True

    app_yml = client.post("/api/v1/yaml", headers=_bearer(pat), data=sample_doc, content_type="text/yaml")
    assert app_yml.status_code == 200
    assert client.get("/api/v1/directories/by-path?path=/yaml-created", headers=_bearer(pat)).status_code == 200


def test_eso_push_secret_kv_structured_and_delete_workflows(pg_app):
    client = pg_app.test_client()
    sf = pg_app.extensions["corvus_session_factory"]

    rw_token, rw_prefix, rw_hash = generate_machine_token()
    wo_token, wo_prefix, wo_hash = generate_machine_token()

    with rls_session(sf, ADMIN_CTX) as session:
        eso_dir = create_directory(session, name="eso-sync", parent_id=None, created_by=ADMIN_CTX.subject_id)
        ma_rw = MachineAccount(
            name="eso-rw-cluster",
            description="ESO read-write cluster",
            token_prefix=rw_prefix,
            token_hash=rw_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        ma_wo = MachineAccount(
            name="eso-writer-cluster",
            description="ESO write-only cluster",
            token_prefix=wo_prefix,
            token_hash=wo_hash,
            enabled=True,
            created_by=ADMIN_CTX.subject_id,
        )
        session.add_all([ma_rw, ma_wo])
        session.flush()
        create_or_update_role_binding(
            session,
            name="eso-rw-binding",
            role_name="secret-readwrite",
            scope_node_id=eso_dir.id,
            subjects=[{"kind": "MachineAccount", "name": "eso-rw-cluster"}],
            actor_id=ADMIN_CTX.subject_id,
        )
        create_or_update_role_binding(
            session,
            name="eso-wo-binding",
            role_name="secret-writer",
            scope_node_id=eso_dir.id,
            subjects=[{"kind": "MachineAccount", "name": "eso-writer-cluster"}],
            actor_id=ADMIN_CTX.subject_id,
        )

    # 1. Push a whole kv secret using format=raw (empty Content-Type tolerated, empty &property= ignored)
    raw_kv = (
        '{"DB_HOST":"pg.internal","DB_PASS":"s3cr3t","EMPTY_VAL":"",'
        '"tls.crt":"-----BEGIN CERTIFICATE-----\\nLINE1\\n-----END CERTIFICATE-----",'
        '".dockerconfigjson":"{\\"auths\\":{}}"}'
    )
    push1 = client.put(
        "/api/v1/secrets/by-path?path=eso-sync/payments/app-config&create=true&secret_type=kv&format=raw&skip_unchanged=true&property=",
        headers=_bearer(rw_token),
        data=raw_kv,
    )
    assert push1.status_code == 201
    p1_json = push1.get_json()
    assert p1_json["created"] is True
    assert p1_json["unchanged"] is False
    assert p1_json["secret"]["secret_type"] == "kv"
    assert p1_json["secret"]["current_version"] == 1
    assert p1_json["secret"]["non_sensitive_meta"]["kv_keys"] == [
        ".dockerconfigjson",
        "DB_HOST",
        "DB_PASS",
        "EMPTY_VAL",
        "tls.crt",
    ]

    # Count audit rows before unchanged no-op push
    from sqlalchemy import func
    from corvus.db.models import AuditLog

    with rls_session(sf, ADMIN_CTX) as session:
        audit_before = int(
            session.scalar(
                select(func.count(AuditLog.id)).where(
                    AuditLog.actor_id == "eso-rw-cluster",
                    AuditLog.resource_path == "/eso-sync/payments/app-config",
                )
            )
            or 0
        )

    # 2. Repeat identical push with skip_unchanged=true -> 200 unchanged=True, no version bump, zero new audit rows
    push_noop = client.put(
        "/api/v1/secrets/by-path?path=/eso-sync/payments/app-config&create=true&secret_type=kv&format=raw&skip_unchanged=true",
        headers=_bearer(rw_token),
        data=raw_kv,
    )
    assert push_noop.status_code == 200
    assert push_noop.get_json()["unchanged"] is True
    assert push_noop.get_json()["secret"]["current_version"] == 1

    with rls_session(sf, ADMIN_CTX) as session:
        audit_after = int(
            session.scalar(
                select(func.count(AuditLog.id)).where(
                    AuditLog.actor_id == "eso-rw-cluster",
                    AuditLog.resource_path == "/eso-sync/payments/app-config",
                )
            )
            or 0
        )
    assert audit_after == audit_before

    # 3. Pull back via ESO webhook (including dotted property validation -> 200 / 404)
    pull_ok = client.get(
        "/api/v1/eso/webhook?path=/eso-sync/payments/app-config&property=tls.crt&version=",
        headers=_bearer(rw_token),
    )
    assert pull_ok.status_code == 200
    assert pull_ok.get_json()["data"]["tls.crt"].startswith("-----BEGIN CERTIFICATE-----")
    assert pull_ok.get_json()["data"][".dockerconfigjson"] == '{"auths":{}}'
    assert pull_ok.get_json()["data"]["EMPTY_VAL"] == ""

    pull_missing_prop = client.get(
        "/api/v1/eso/webhook?path=/eso-sync/payments/app-config&property=DOES_NOT_EXIST",
        headers=_bearer(rw_token),
    )
    assert pull_missing_prop.status_code == 404

    # 4. Explicit secret_type mismatch returns 409 Conflict
    mismatch = client.put(
        "/api/v1/secrets/by-path?path=/eso-sync/payments/app-config&create=true&secret_type=text",
        headers=_bearer(rw_token),
        json={"data": {"content": "wrong-type"}},
    )
    assert mismatch.status_code == 409

    # 5. if_not_exists=true skips overwriting existing secret
    skip_exists = client.put(
        "/api/v1/secrets/by-path?path=/eso-sync/payments/app-config&create=true&secret_type=kv&format=raw&if_not_exists=true",
        headers=_bearer(rw_token),
        json={"DB_HOST": "overwritten"},
    )
    assert skip_exists.status_code == 200
    assert skip_exists.get_json()["skipped"] == "if_not_exists"
    assert skip_exists.get_json()["secret"]["current_version"] == 1

    # 6. Single-field property merge preserves sibling keys (value envelope + ESO remoteKey-keyed body)
    prop_upd = client.put(
        "/api/v1/secrets/by-path?path=/eso-sync/payments/app-config&create=true&skip_unchanged=true&property=DB_PASS",
        headers=_bearer(rw_token),
        json={"value": "rotated-pw"},
    )
    assert prop_upd.status_code == 200
    assert prop_upd.get_json()["unchanged"] is False
    assert prop_upd.get_json()["secret"]["current_version"] == 2

    # Repeat identical property push -> unchanged=True, stays v2
    prop_noop = client.put(
        "/api/v1/secrets/by-path?path=/eso-sync/payments/app-config&create=true&skip_unchanged=true&property=DB_PASS",
        headers=_bearer(rw_token),
        json={"/eso-sync/payments/app-config": "rotated-pw"},
    )
    assert prop_noop.status_code == 200
    assert prop_noop.get_json()["unchanged"] is True
    assert prop_noop.get_json()["secret"]["current_version"] == 2

    pull_after = client.get("/api/v1/eso/webhook?path=/eso-sync/payments/app-config", headers=_bearer(rw_token))
    assert pull_after.get_json()["data"]["DB_PASS"] == "rotated-pw"
    assert pull_after.get_json()["data"]["DB_HOST"] == "pg.internal"

    # 7. Structured account secret created via POST /api/v1/secrets/by-path + single-property merge
    acc_create = client.post(
        "/api/v1/secrets/by-path?path=/eso-sync/db-creds&secret_type=account",
        headers=_bearer(rw_token),
        json={"data": {"username": "svc_user", "password": "pw1", "url": "postgres://db/app"}},
    )
    assert acc_create.status_code == 201
    acc_prop = client.put(
        "/api/v1/secrets/by-path?path=/eso-sync/db-creds&property=password&skip_unchanged=true",
        headers=_bearer(rw_token),
        data="pw2",
        content_type="text/plain",
    )
    assert acc_prop.status_code == 200
    assert acc_prop.get_json()["secret"]["current_version"] == 2
    acc_pull = client.get("/api/v1/eso/webhook?path=/eso-sync/db-creds", headers=_bearer(rw_token))
    assert acc_pull.get_json()["data"]["username"] == "svc_user"
    assert acc_pull.get_json()["data"]["password"] == "pw2"

    # 8. Write-only secret-writer: can push whole secret, falls back on skip_unchanged=true, gets 403 on partial ?property=, can soft-delete
    wo_push1 = client.post(
        "/api/v1/secrets/by-path?path=/eso-sync/wo-item&secret_type=kv&format=raw&skip_unchanged=true",
        headers=_bearer(wo_token),
        json={"K1": "V1"},
    )
    assert wo_push1.status_code == 201
    wo_push2 = client.put(
        "/api/v1/secrets/by-path?path=/eso-sync/wo-item&create=true&secret_type=kv&format=raw&skip_unchanged=true",
        headers=_bearer(wo_token),
        json={"K1": "V1"},
    )
    assert wo_push2.status_code == 200
    assert wo_push2.get_json()["unchanged"] is False
    assert wo_push2.get_json()["secret"]["current_version"] == 2
    assert (
        client.put(
            "/api/v1/secrets/by-path?path=/eso-sync/wo-item&property=K1",
            headers=_bearer(wo_token),
            json={"value": "V2"},
        ).status_code
        == 403
    )
    assert client.delete("/api/v1/secrets/by-path?path=/eso-sync/wo-item", headers=_bearer(wo_token)).status_code == 200

    # 9. DELETE ?property= removes single key, auto soft-deletes when last key is removed, and ignore_not_found=true returns 200
    client.post(
        "/api/v1/secrets/by-path?path=/eso-sync/two-keys&secret_type=kv&format=raw",
        headers=_bearer(rw_token),
        json={"A": "1", "B": "2"},
    )
    del_a = client.delete(
        "/api/v1/secrets/by-path?path=/eso-sync/two-keys&property=A",
        headers=_bearer(rw_token),
    )
    assert del_a.status_code == 200
    assert del_a.get_json()["secret_deleted"] is False
    assert del_a.get_json()["secret"]["non_sensitive_meta"]["kv_keys"] == ["B"]

    del_b = client.delete(
        "/api/v1/secrets/by-path?path=/eso-sync/two-keys&property=B",
        headers=_bearer(rw_token),
    )
    assert del_b.status_code == 200
    assert del_b.get_json()["secret_deleted"] is True

    # Already deleted -> 404 by default, 200 with ignore_not_found=true
    assert client.delete("/api/v1/secrets/by-path?path=/eso-sync/two-keys", headers=_bearer(rw_token)).status_code == 404
    del_ign = client.delete(
        "/api/v1/secrets/by-path?path=/eso-sync/two-keys&ignore_not_found=true",
        headers=_bearer(rw_token),
    )
    assert del_ign.status_code == 200
    assert del_ign.get_json()["not_found"] is True

    # Re-pushing at the same path after soft-delete succeeds while the old node remains in Trash
    repush = client.post(
        "/api/v1/secrets/by-path?path=/eso-sync/two-keys&secret_type=kv&format=raw",
        headers=_bearer(rw_token),
        json={"C": "3"},
    )
    assert repush.status_code == 201
    assert repush.get_json()["secret"]["current_version"] == 1
