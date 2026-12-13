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

    # 6. ESO Webhook: single response includes metadata.labels; bulk prefix/selector rejected with 400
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

    assert client.get("/api/v1/eso/webhook?prefix=/prod/&selector=env=prod", headers=eso_headers).status_code == 400
    assert client.get("/api/v1/eso/webhook?selector=env=prod", headers=eso_headers).status_code == 400
    assert client.get("/api/v1/eso/webhook", headers=eso_headers).status_code == 400


