from __future__ import annotations

import pytest
from flask import Flask, request as flask_request

from corvus.api.v1.openapi import build_openapi_spec
from corvus.audit.logger import redact_sensitive_dict
from corvus.auth.api_auth import authenticate_api_bearer
from corvus.auth.machine_token import AuthenticationError, generate_machine_token
from corvus.auth.personal_token import (
    PAT_PREFIX_TAG,
    generate_personal_token,
    parse_personal_token,
)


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
        "/api/v1/roles",
        "/api/v1/role-bindings",
        "/api/v1/groups",
        "/api/v1/machine-accounts",
        "/api/v1/machine-accounts/{id}/rotate",
        "/api/v1/tokens",
        "/api/v1/tokens/{id}",
        "/api/v1/audit",
        "/api/v1/yaml",
        "/api/v1/eso/test",
    ]
    for path in expected_paths:
        assert path in spec["paths"], f"Missing OpenAPI path: {path}"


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
