from __future__ import annotations

import pytest
import yaml

from corvus.eso.manifests import (
    ESOWizardOptions,
    REDACTED_TOKEN_PLACEHOLDER,
    build_auth_secret_manifest,
    build_external_secret_manifest,
    build_secret_store_manifest,
    flatten_prefix_secrets,
    render_default_secret_store_yaml,
    render_eso_manifests,
    render_single_secret_external_secret_yaml,
    sanitize_k8s_name,
)


def test_sanitize_k8s_name():
    assert sanitize_k8s_name("My_Prod.Secret!") == "my-prod-secret"
    assert sanitize_k8s_name("   ---  ", fallback="fallback") == "fallback"
    assert len(sanitize_k8s_name("a" * 100)) == 63


def test_flatten_prefix_secrets_uses_rel_path_dot_field_id():
    results = {
        "/prod/payments/db": {
            "data": {"username": "pay_user", "password": "secret", "ssl": True}
        },
        "/prod/api-key": {
            "data": {"content": "tok_123"}
        },
    }
    flat = flatten_prefix_secrets("/prod", results)
    assert flat == {
        "api-key.content": "tok_123",
        "payments_db.username": "pay_user",
        "payments_db.password": "secret",
        "payments_db.ssl": "true",
    }


def test_secret_store_v1_spec_compliance_and_redaction():
    opts = ESOWizardOptions(
        eso_base_url="https://corvus.internal:8443/",
        api_version="external-secrets.io/v1",
        store_kind="SecretStore",
        store_name="corvus-prod",
        namespace="payments",
        auth_secret_name="corvus-prod-token",
        token_value="corvus_ma_abc_supersecret",
        sync_mode="single_data",
        external_secret_name="payments-db",
        target_secret_name="payments-db-secret",
        secret_path="/prod/payments/db",
        secret_fields=["username", "password"],
        secret_version="3",
    )

    auth_redacted = build_auth_secret_manifest(opts, include_live_token=False)
    assert auth_redacted["metadata"]["labels"] == {"external-secrets.io/type": "webhook"}
    assert auth_redacted["metadata"]["namespace"] == "payments"
    assert auth_redacted["stringData"]["token"] == REDACTED_TOKEN_PLACEHOLDER

    auth_live = build_auth_secret_manifest(opts, include_live_token=True)
    assert auth_live["stringData"]["token"] == "corvus_ma_abc_supersecret"

    store = build_secret_store_manifest(opts)
    assert store["apiVersion"] == "external-secrets.io/v1"
    assert store["kind"] == "SecretStore"
    assert store["metadata"] == {"name": "corvus-prod", "namespace": "payments"}
    wh = store["spec"]["provider"]["webhook"]
    assert wh["url"] == "https://corvus.internal:8443/api/v1/eso/webhook?path={{ .remoteRef.key }}&version={{ .remoteRef.version }}"
    assert wh["headers"]["Authorization"] == "Bearer {{ .auth.token }}"
    assert wh["secrets"] == [{"name": "auth", "secretRef": {"name": "corvus-prod-token"}}]
    assert "key" not in wh["secrets"][0]["secretRef"]
    assert wh["result"]["jsonPath"] == "$.data"
    assert "conditions" not in store["spec"]

    es = build_external_secret_manifest(opts)
    assert es["apiVersion"] == "external-secrets.io/v1"
    assert es["spec"]["secretStoreRef"] == {"name": "corvus-prod", "kind": "SecretStore"}
    assert es["spec"]["data"][0] == {
        "secretKey": "username",
        "remoteRef": {"key": "/prod/payments/db", "property": "username", "version": "3"},
    }

    rendered = render_eso_manifests(opts)
    assert "corvus_ma_abc_supersecret" not in rendered["full_bundle_redacted"]
    assert "corvus_ma_abc_supersecret" not in rendered["store_yaml_redacted"]
    assert "corvus_ma_abc_supersecret" not in rendered["external_secret_yaml"]
    assert "corvus_ma_abc_supersecret" not in rendered["kubectl_secret_cmd_redacted"]
    assert "corvus_ma_abc_supersecret" not in rendered["curl_cmd_redacted"]
    assert "corvus_ma_abc_supersecret" in rendered["full_bundle_live"]
    assert "corvus_ma_abc_supersecret" in rendered["kubectl_secret_cmd_live"]
    assert "external-secrets.io/type=webhook" in rendered["kubectl_secret_cmd_live"]

    # Every rendered YAML string must parse cleanly as valid YAML
    docs = list(yaml.safe_load_all(rendered["full_bundle_redacted"]))
    assert [d["kind"] for d in docs] == ["Secret", "SecretStore", "ExternalSecret"]


def test_cluster_secret_store_conditions_ca_provider_and_prefix_extract():
    opts = ESOWizardOptions(
        eso_base_url="https://corvus.example.com",
        api_version="external-secrets.io/v1beta1",
        store_kind="ClusterSecretStore",
        store_name="corvus-cluster",
        namespace="checkout",
        auth_secret_name="corvus-eso-token",
        auth_secret_namespace="external-secrets",
        allowed_namespaces=["checkout", "payments"],
        sync_mode="prefix_extract",
        prefix_path="/prod/apps",
        label_selector="env=prod,corvus.io/tier=gold",
        external_secret_name="apps-env",
        target_secret_name="apps-env-secret",
        ca_provider_type="ConfigMap",
        ca_provider_name="corvus-root-ca",
        ca_provider_key="ca.crt",
    )

    store = build_secret_store_manifest(opts)
    assert store["apiVersion"] == "external-secrets.io/v1beta1"
    assert store["kind"] == "ClusterSecretStore"
    assert "namespace" not in store["metadata"]
    assert store["spec"]["conditions"] == [{"namespaces": ["checkout", "payments"]}]
    wh = store["spec"]["provider"]["webhook"]
    assert wh["result"]["jsonPath"] == "$.flat_data"
    assert "prefix={{ .remoteRef.key }}" in wh["url"]
    assert "selector=env=prod,corvus.io/tier=gold" in wh["url"]
    assert wh["secrets"][0]["secretRef"] == {"name": "corvus-eso-token", "namespace": "external-secrets"}
    assert wh["caProvider"] == {
        "type": "ConfigMap",
        "name": "corvus-root-ca",
        "key": "ca.crt",
        "namespace": "external-secrets",
    }

    es = build_external_secret_manifest(opts)
    assert es["spec"]["dataFrom"] == [{"extract": {"key": "/prod/apps/"}}]


def test_single_extract_and_validation_errors():
    opts = ESOWizardOptions(
        eso_base_url="https://corvus.example.com",
        sync_mode="single_extract",
        secret_path="/prod/db",
    )
    es = build_external_secret_manifest(opts)
    assert es["spec"]["dataFrom"] == [{"extract": {"key": "/prod/db"}}]

    # Invalid label selector rejected
    with pytest.raises(ValueError):
        ESOWizardOptions(
            eso_base_url="https://corvus.example.com",
            sync_mode="prefix_extract",
            label_selector="bad key=val",
        ).normalized()

    # Missing CA resource name rejected when caProvider enabled
    with pytest.raises(ValueError, match="CA Secret name"):
        ESOWizardOptions(
            eso_base_url="https://corvus.example.com",
            ca_provider_type="Secret",
            ca_provider_name="",
        ).normalized()

    # Invalid pinned version rejected
    with pytest.raises(ValueError, match="positive integer"):
        ESOWizardOptions(
            eso_base_url="https://corvus.example.com",
            secret_version="abc",
        ).normalized()

    # Default helper snippets parse cleanly and follow v1 spec
    default_store = yaml.safe_load(render_default_secret_store_yaml("http://corvus:8080"))
    assert default_store["apiVersion"] == "external-secrets.io/v1"
    assert default_store["spec"]["provider"]["webhook"]["headers"]["Authorization"] == "Bearer {{ .auth.token }}"

    default_es = yaml.safe_load(
        render_single_secret_external_secret_yaml(
            "http://corvus:8080",
            node_name="db_primary",
            full_path="/prod/db_primary",
            field_ids=["username", "password"],
        )
    )
    assert default_es["apiVersion"] == "external-secrets.io/v1"
    assert default_es["metadata"]["name"] == "db-primary"
    assert len(default_es["spec"]["data"]) == 2
