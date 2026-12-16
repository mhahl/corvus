from __future__ import annotations

import pytest
from flask import Flask, request as flask_request

from corvus.api.v1.openapi import build_openapi_spec
from corvus.audit.logger import redact_sensitive_dict
from corvus.auth.api_auth import authenticate_api_bearer
from corvus.auth.machine_token import (
    AuthenticationError,
    _verify_cached_or_argon2,
    clear_machine_token_cache,
    generate_machine_token,
)
from corvus.auth.personal_token import (
    PAT_PREFIX_TAG,
    generate_personal_token,
    parse_personal_token,
)
from corvus.secrets.service import escape_sql_like


def test_generate_and_parse_personal_token():
    full, prefix, token_hash = generate_personal_token()
    assert full.startswith(PAT_PREFIX_TAG)
    assert len(prefix) == 8
    assert token_hash.startswith("$argon2")

    parsed_full, parsed_prefix = parse_personal_token(full)
    assert parsed_prefix == prefix
    assert parsed_full == full

    full2, _, _ = generate_personal_token()
    assert full2 != full


@pytest.mark.parametrize(
    "bad_token",
    [
        "",
        "not-a-token",
        "corvus_ma_12345678_abcdef",
        "corvus_pat_short_abcdef",
        "corvus_pat_12345678_",
        "corvus_pat_12345678",
    ],
)
def test_parse_personal_token_rejects_invalid_formats(bad_token: str):
    with pytest.raises(AuthenticationError):
        parse_personal_token(bad_token)


def test_authenticate_api_bearer_rejects_missing_and_malformed_headers():
    app = Flask(__name__)

    for headers in [
        {},
        {"Authorization": ""},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": "Bearer unknown_token_format"},
    ]:
        with app.test_request_context("/api/v1/whoami", headers=headers):
            with pytest.raises(AuthenticationError):
                authenticate_api_bearer(flask_request, None)  # type: ignore[arg-type]

    ma_full, _, _ = generate_machine_token()
    with pytest.raises(AuthenticationError):
        parse_personal_token(ma_full)


def test_openapi_spec_structure():
    spec = build_openapi_spec()
    assert spec["openapi"] == "3.1.0"
    assert "Corvus" in spec["info"]["title"]
    assert "BearerAuth" in spec["components"]["securitySchemes"]
    assert spec["components"]["securitySchemes"]["BearerAuth"]["scheme"] == "bearer"

    expected_paths = [
        "/api/v1/openapi.json",
        "/api/v1/whoami",
        "/api/v1/tree",
        "/api/v1/search",
        "/api/v1/directories",
        "/api/v1/directories/by-path",
        "/api/v1/directories/{id}",
        "/api/v1/secrets",
        "/api/v1/secrets/by-path",
        "/api/v1/secrets/by-path/value",
        "/api/v1/secrets/by-path/metadata",
        "/api/v1/secrets/by-path/expiry",
        "/api/v1/secrets/{id}",
        "/api/v1/secrets/{id}/value",
        "/api/v1/secrets/{id}/metadata",
        "/api/v1/secrets/{id}/expiry",
        "/api/v1/secrets/{id}/yaml",
        "/api/v1/secrets/{id}/versions",
        "/api/v1/secrets/{id}/versions/{version}",
        "/api/v1/secrets/{id}/versions/{version}/diff",
        "/api/v1/secrets/{id}/versions/{version}/restore",
        "/api/v1/expiring",
        "/api/v1/trash",
        "/api/v1/trash/{id}",
        "/api/v1/trash/{id}/restore",
        "/api/v1/secret-types",
        "/api/v1/secret-types/{id_or_name}",
        "/api/v1/secret-types/{id}",
        "/api/v1/roles",
        "/api/v1/roles/{id}",
        "/api/v1/role-bindings",
        "/api/v1/role-bindings/{id}",
        "/api/v1/groups",
        "/api/v1/machine-accounts",
        "/api/v1/machine-accounts/{id}",
        "/api/v1/machine-accounts/{id}/rotate",
        "/api/v1/tokens",
        "/api/v1/tokens/{id}",
        "/api/v1/audit",
        "/api/v1/yaml",
        "/api/v1/eso/webhook",
    ]
    for path in expected_paths:
        assert path in spec["paths"], f"Missing OpenAPI path: {path}"
    assert "/api/v1/eso/test" not in spec["paths"]

    # Enriched methods, parameters, media types, and component schemas
    for meta_path in [
        "/api/v1/secrets/by-path/metadata",
        "/api/v1/secrets/{id}/metadata",
        "/api/v1/secrets/by-path/expiry",
        "/api/v1/secrets/{id}/expiry",
    ]:
        assert "put" in spec["paths"][meta_path]
        assert "patch" in spec["paths"][meta_path]

    audit_params = {p["name"] for p in spec["paths"]["/api/v1/audit"]["get"]["parameters"]}
    assert {"action", "actor", "status", "path", "date_from", "date_to", "format", "page", "per_page"} <= audit_params
    assert "text/csv" in spec["paths"]["/api/v1/audit"]["get"]["responses"]["200"]["content"]
    assert "application/yaml" in spec["paths"]["/api/v1/yaml"]["get"]["responses"]["200"]["content"]
    assert "include_revoked" in {p["name"] for p in spec["paths"]["/api/v1/tokens"]["get"]["parameters"]}

    # ESO PushSecret & pull consistency parameters
    assert "post" in spec["paths"]["/api/v1/secrets/by-path"]
    by_path_put_params = {p["name"] for p in spec["paths"]["/api/v1/secrets/by-path"]["put"]["parameters"]}
    assert {"path", "create", "secret_type", "format", "property", "skip_unchanged", "if_not_exists"} <= by_path_put_params
    by_path_del_params = {p["name"] for p in spec["paths"]["/api/v1/secrets/by-path"]["delete"]["parameters"]}
    assert {"path", "property", "ignore_not_found"} <= by_path_del_params
    eso_get_params = {p["name"] for p in spec["paths"]["/api/v1/eso/webhook"]["get"]["parameters"]}
    assert {"path", "id", "version", "property"} <= eso_get_params

    for schema_name in [
        "Error",
        "Directory",
        "DirectoryDetail",
        "SecretMetadata",
        "SecretValue",
        "SecretVersion",
        "SecretType",
        "Role",
        "RoleBinding",
        "MachineAccount",
        "PersonalAccessToken",
        "AuditLogEntry",
        "WhoAmIResponse",
        "EsoWebhookResponse",
    ]:
        assert schema_name in spec["components"]["schemas"]


def test_openapi_route_and_method_parity():
    import re
    from corvus.api.eso import eso_bp
    from corvus.api.v1 import api_v1_bp

    app = Flask(__name__)
    app.register_blueprint(eso_bp)
    app.register_blueprint(api_v1_bp)

    spec_paths = build_openapi_spec()["paths"]

    def _normalize_rule(rule: str) -> str:
        id_params = {"node_id", "role_id", "binding_id", "ma_id", "pat_id", "type_id"}
        return re.sub(
            r"<(?:[a-z_]+:)?([a-zA-Z0-9_]+)>",
            lambda m: "{id}" if m.group(1) in id_params else f"{{{m.group(1)}}}",
            rule,
        )

    flask_routes: dict[str, set[str]] = {}
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/v1/"):
            continue
        norm = _normalize_rule(rule.rule)
        methods = {m.lower() for m in (rule.methods or set()) if m not in {"HEAD", "OPTIONS"}}
        flask_routes.setdefault(norm, set()).update(methods)

    spec_routes = {path: {m.lower() for m in ops.keys()} for path, ops in spec_paths.items()}
    assert flask_routes == spec_routes


def test_audit_log_redacts_pat_values_but_preserves_short_token_prefix():
    cleaned = redact_sensitive_dict(
        {
            "source": "api_v1",
            "token_prefix": "a1b2c3d4",
            "raw_note": "leaked corvus_pat_a1b2c3d4_supersecretvalue here",
            "token": "corvus_pat_a1b2c3d4_supersecretvalue",
        }
    )
    assert cleaned["token_prefix"] == "a1b2c3d4"
    assert cleaned["token"] == "[REDACTED]"
    assert cleaned["raw_note"] == "leaked corvus_pat_[REDACTED] here"


def test_audit_log_preserves_safe_secret_type_metadata_keys():
    cleaned = redact_sensitive_dict(
        {
            "secret_type": "database-credential",
            "secret_type_id": "st-123",
            "preserved_secret_fields": ["username", "host"],
            "password": "should-be-redacted",
        }
    )
    assert cleaned["secret_type"] == "database-credential"
    assert cleaned["secret_type_id"] == "st-123"
    assert cleaned["preserved_secret_fields"] == ["username", "host"]
    assert cleaned["password"] == "[REDACTED]"


def test_escape_sql_like_escapes_wildcards():
    assert escape_sql_like(r"/prod_1/100%\team") == r"/prod\_1/100\%\\team"


def test_machine_token_cache_hits_and_invalidates_on_hash_rotation(monkeypatch):
    clear_machine_token_cache()
    full_1, prefix_1, hash_1 = generate_machine_token()
    full_2, _prefix_2, hash_2 = generate_machine_token()

    calls = 0
    from corvus.auth import machine_token as mt_mod

    orig_hasher = mt_mod._HASHER

    class _CountingHasher:
        def verify(self, stored_hash: str, raw_token: str) -> bool:
            nonlocal calls
            calls += 1
            return orig_hasher.verify(stored_hash, raw_token)

    monkeypatch.setattr(mt_mod, "_HASHER", _CountingHasher())

    _verify_cached_or_argon2(prefix_1, full_1, hash_1)
    assert calls == 1
    _verify_cached_or_argon2(prefix_1, full_1, hash_1)
    assert calls == 1

    # Rotating stored_hash immediately invalidates cached digest match
    with pytest.raises(AuthenticationError):
        _verify_cached_or_argon2(prefix_1, full_1, hash_2)
    assert calls == 2

    # Wrong token against original hash also misses cache and fails
    with pytest.raises(AuthenticationError):
        _verify_cached_or_argon2(prefix_1, full_2, hash_1)
    assert calls == 3

    clear_machine_token_cache()
