"""OpenAPI 3.1.0 specification endpoint (/api/v1/openapi.json)."""
from __future__ import annotations

from typing import Any

from flask import jsonify

from corvus.api.v1 import api_v1_bp


def build_openapi_spec() -> dict[str, Any]:
    """Build the OpenAPI 3.1.0 schema documenting all /api/v1/* automation endpoints."""
    bearer_sec = [{"BearerAuth": []}]
    id_param = {"name": "id", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
    path_query = {"name": "path", "in": "query", "required": True, "schema": {"type": "string"}, "example": "/prod/db"}

    def _op(summary: str, tag: str, *, params: list[dict[str, Any]] | None = None, body: dict[str, Any] | None = None, status: str = "200") -> dict[str, Any]:
        spec: dict[str, Any] = {
            "summary": summary,
            "tags": [tag],
            "security": bearer_sec,
            "responses": {
                status: {"description": "Success", "content": {"application/json": {"schema": {"type": "object"}}}},
                "400": {"description": "Validation error", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
                "401": {"description": "Unauthorized", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
                "403": {"description": "Forbidden", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
                "404": {"description": "Not found", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
            },
        }
        if params:
            spec["parameters"] = params
        if body:
            spec["requestBody"] = {"required": True, "content": {"application/json": {"schema": body}}}
        return spec

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Corvus Secrets Management API",
            "version": "1.0.0",
            "description": (
                "REST API for automating directories, secrets, versions, metadata labels, "
                "expiry, trash, secret types, roles, role bindings, machine accounts, personal access tokens, "
                "audit logs, declarative YAML, and External Secrets Operator webhook integration. "
                "Personal Access Tokens (corvus_pat_...) support read/write operations per RBAC; "
                "MachineAccount tokens (corvus_ma_...) are strictly read-only."
            ),
        },
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "corvus_pat_<prefix>_<secret> (read/write) | corvus_ma_<prefix>_<secret> (read-only)",
                }
            },
            "schemas": {
                "Error": {
                    "type": "object",
                    "properties": {
                        "error": {"type": "string"},
                        "status": {"type": "integer"},
                    },
                    "required": ["error"],
                },
                "CreateDirectoryRequest": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string", "description": "Full path (e.g. /prod/payments)"},
                        "name": {"type": "string"},
                        "parent_id": {"type": "string", "format": "uuid"},
                        "parent_path": {"type": "string"},
                        "create_parents": {"type": "boolean", "default": False},
                    },
                },
                "CreateSecretRequest": {
                    "type": "object",
                    "required": ["secret_type", "data"],
                    "properties": {
                        "path": {"type": "string"},
                        "name": {"type": "string"},
                        "parent_id": {"type": "string", "format": "uuid"},
                        "parent_path": {"type": "string"},
                        "create_parents": {"type": "boolean", "default": False},
                        "secret_type": {"type": "string", "description": "SecretType name or UUID"},
                        "data": {"type": "object", "additionalProperties": True},
                        "labels": {"type": "object", "additionalProperties": {"type": "string"}},
                        "expires_at": {"type": ["string", "null"], "format": "date-time"},
                        "change_note": {"type": "string"},
                    },
                },
                "UpdateSecretRequest": {
                    "type": "object",
                    "required": ["data"],
                    "properties": {
                        "data": {"type": "object", "additionalProperties": True},
                        "preserve_blank_secrets": {"type": "boolean", "default": False},
                        "labels": {"type": "object", "additionalProperties": {"type": "string"}},
                        "expires_at": {"type": ["string", "null"], "format": "date-time"},
                        "clear_expiry": {"type": "boolean", "default": False},
                        "change_note": {"type": "string"},
                    },
                },
            },
        },
        "paths": {
            "/api/v1/openapi.json": {
                "get": {
                    "summary": "Get OpenAPI 3.1 specification",
                    "tags": ["Meta"],
                    "responses": {"200": {"description": "OpenAPI JSON schema"}},
                }
            },
            "/api/v1/whoami": {"get": _op("Inspect authenticated principal and effective bindings", "Identity")},
            "/api/v1/tree": {"get": _op("Get nested accessible vault tree", "Vault")},
            "/api/v1/search": {
                "get": _op(
                    "Search secrets, labels (key=value), directories, roles, and groups",
                    "Vault",
                    params=[
                        {"name": "q", "in": "query", "required": True, "schema": {"type": "string"}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 20}},
                    ],
                )
            },
            "/api/v1/directories": {
                "get": _op(
                    "List accessible directories",
                    "Directories",
                    params=[
                        {"name": "parent_id", "in": "query", "schema": {"type": "string", "format": "uuid"}},
                        {"name": "prefix", "in": "query", "schema": {"type": "string"}},
                    ],
                ),
                "post": _op("Create directory (supports create_parents / mkdir -p)", "Directories", body={"$ref": "#/components/schemas/CreateDirectoryRequest"}, status="201"),
            },
            "/api/v1/directories/by-path": {
                "get": _op("Get directory details, children, and bindings by path", "Directories", params=[path_query]),
                "patch": _op("Rename or move directory by path", "Directories", params=[path_query], body={"type": "object"}),
                "delete": _op("Soft-delete directory by path", "Directories", params=[path_query, {"name": "recursive", "in": "query", "schema": {"type": "boolean"}}]),
            },
            "/api/v1/directories/{id}": {
                "get": _op("Get directory details by UUID", "Directories", params=[id_param]),
                "patch": _op("Rename or move directory by UUID", "Directories", params=[id_param], body={"type": "object"}),
                "delete": _op("Soft-delete directory by UUID", "Directories", params=[id_param, {"name": "recursive", "in": "query", "schema": {"type": "boolean"}}]),
            },
            "/api/v1/secrets": {
                "get": _op(
                    "List accessible secrets (metadata only, supports prefix and label selector)",
                    "Secrets",
                    params=[
                        {"name": "parent_id", "in": "query", "schema": {"type": "string", "format": "uuid"}},
                        {"name": "prefix", "in": "query", "schema": {"type": "string"}},
                        {"name": "selector", "in": "query", "schema": {"type": "string"}},
                        {"name": "secret_type", "in": "query", "schema": {"type": "string"}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 100}},
                        {"name": "offset", "in": "query", "schema": {"type": "integer", "default": 0}},
                    ],
                ),
                "post": _op("Create encrypted secret", "Secrets", body={"$ref": "#/components/schemas/CreateSecretRequest"}, status="201"),
            },
            "/api/v1/secrets/by-path": {
                "get": _op("Get secret metadata by path (never returns plaintext; use /value to decrypt)", "Secrets", params=[path_query]),
                "put": _op("Update or upsert (?create=true) secret values by path", "Secrets", params=[path_query, {"name": "create", "in": "query", "schema": {"type": "boolean"}}], body={"$ref": "#/components/schemas/UpdateSecretRequest"}),
                "patch": _op("Rename or move secret by path", "Secrets", params=[path_query], body={"type": "object"}),
                "delete": _op("Soft-delete secret by path", "Secrets", params=[path_query]),
            },
            "/api/v1/secrets/by-path/value": {
                "get": _op("Audited decrypt of secret values by path", "Secrets", params=[path_query, {"name": "version", "in": "query", "schema": {"type": "integer"}}, {"name": "field", "in": "query", "schema": {"type": "string"}}]),
            },
            "/api/v1/secrets/by-path/metadata": {
                "put": _op("Update KV metadata labels in-place by path", "Secrets", params=[path_query], body={"type": "object", "required": ["labels"], "properties": {"labels": {"type": "object"}}}),
            },
            "/api/v1/secrets/by-path/expiry": {
                "put": _op("Update or clear expiry in-place by path", "Secrets", params=[path_query], body={"type": "object", "required": ["expires_at"], "properties": {"expires_at": {"type": ["string", "null"]}}}),
            },
            "/api/v1/secrets/{id}": {
                "get": _op("Get secret metadata by UUID (never returns plaintext; use /value to decrypt)", "Secrets", params=[id_param]),
                "put": _op("Rotate/update secret values (creates new immutable version)", "Secrets", params=[id_param], body={"$ref": "#/components/schemas/UpdateSecretRequest"}),
                "patch": _op("Rename or move secret by UUID", "Secrets", params=[id_param], body={"type": "object"}),
                "delete": _op("Soft-delete secret by UUID", "Secrets", params=[id_param]),
            },
            "/api/v1/secrets/{id}/value": {
                "get": _op("Audited decrypt of secret values by UUID", "Secrets", params=[id_param, {"name": "version", "in": "query", "schema": {"type": "integer"}}, {"name": "field", "in": "query", "schema": {"type": "string"}}]),
            },
            "/api/v1/secrets/{id}/metadata": {
                "put": _op("Update KV metadata labels in-place by UUID", "Secrets", params=[id_param], body={"type": "object", "required": ["labels"]}),
            },
            "/api/v1/secrets/{id}/expiry": {
                "put": _op("Update or clear expiry in-place by UUID", "Secrets", params=[id_param], body={"type": "object", "required": ["expires_at"]}),
            },
            "/api/v1/secrets/{id}/yaml": {
                "get": _op("Export secret YAML (redacted by default; pass unredact=true for audited plaintext)", "Secrets", params=[id_param, {"name": "unredact", "in": "query", "schema": {"type": "boolean"}}]),
                "post": _op("Dry-run or apply single-secret YAML", "Secrets", params=[id_param, {"name": "dry_run", "in": "query", "schema": {"type": "boolean"}}], body={"type": "object"}),
            },
            "/api/v1/secrets/{id}/versions": {
                "get": _op("List secret version history", "Versions", params=[id_param]),
            },
            "/api/v1/secrets/{id}/versions/{version}": {
                "get": _op("Audited decrypt of specific secret version", "Versions", params=[id_param, {"name": "version", "in": "path", "required": True, "schema": {"type": "integer"}}]),
            },
            "/api/v1/secrets/{id}/versions/{version}/diff": {
                "get": _op("Diff two secret versions (masked by default; pass reveal=true to unmask)", "Versions", params=[id_param, {"name": "version", "in": "path", "required": True, "schema": {"type": "integer"}}, {"name": "target", "in": "query", "schema": {"type": "integer"}}, {"name": "reveal", "in": "query", "schema": {"type": "boolean"}}]),
            },
            "/api/v1/secrets/{id}/versions/{version}/restore": {
                "post": _op("Restore historical version as a new active version", "Versions", params=[id_param, {"name": "version", "in": "path", "required": True, "schema": {"type": "integer"}}], status="201"),
            },
            "/api/v1/expiring": {
                "get": _op("List expiring or expired secrets", "Secrets", params=[{"name": "window", "in": "query", "schema": {"type": "string", "enum": ["all", "expired", "7", "30", "90"]}}]),
            },
            "/api/v1/trash": {
                "get": _op("List soft-deleted items", "Trash"),
                "delete": _op("Permanently purge all accessible soft-deleted items", "Trash"),
            },
            "/api/v1/trash/{id}/restore": {"post": _op("Restore a soft-deleted item", "Trash", params=[id_param])},
            "/api/v1/trash/{id}": {"delete": _op("Permanently purge a soft-deleted item", "Trash", params=[id_param])},
            "/api/v1/secret-types": {
                "get": _op("List secret types", "SecretTypes"),
                "post": _op("Create custom secret type", "SecretTypes", body={"type": "object"}, status="201"),
            },
            "/api/v1/secret-types/{id_or_name}": {
                "get": _op("Get secret type by UUID or name", "SecretTypes", params=[{"name": "id_or_name", "in": "path", "required": True, "schema": {"type": "string"}}]),
                "put": _op("Update custom secret type", "SecretTypes", params=[{"name": "id_or_name", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}], body={"type": "object"}),
                "delete": _op("Delete custom secret type", "SecretTypes", params=[{"name": "id_or_name", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}]),
            },
            "/api/v1/roles": {
                "get": _op("List roles", "RBAC"),
                "post": _op("Create or update role (anti-escalation enforced)", "RBAC", body={"type": "object"}, status="201"),
            },
            "/api/v1/roles/{id}": {
                "get": _op("Get role by UUID", "RBAC", params=[id_param]),
                "put": _op("Update role by UUID", "RBAC", params=[id_param], body={"type": "object"}),
                "delete": _op("Delete custom role by UUID", "RBAC", params=[id_param]),
            },
            "/api/v1/role-bindings": {
                "get": _op("List role bindings", "RBAC"),
                "post": _op("Create or update role binding (anti-escalation enforced)", "RBAC", body={"type": "object"}, status="201"),
            },
            "/api/v1/role-bindings/{id}": {
                "get": _op("Get role binding by UUID", "RBAC", params=[id_param]),
                "put": _op("Update role binding by UUID", "RBAC", params=[id_param], body={"type": "object"}),
                "delete": _op("Delete role binding by UUID", "RBAC", params=[id_param]),
            },
            "/api/v1/groups": {"get": _op("List synced identity groups and members", "Groups")},
            "/api/v1/machine-accounts": {
                "get": _op("List machine accounts", "MachineAccounts"),
                "post": _op("Create machine account and mint one-time token", "MachineAccounts", body={"type": "object"}, status="201"),
            },
            "/api/v1/machine-accounts/{id}": {
                "get": _op("Get machine account by UUID", "MachineAccounts", params=[id_param]),
                "patch": _op("Update machine account description or enabled flag", "MachineAccounts", params=[id_param], body={"type": "object"}),
                "delete": _op("Delete machine account", "MachineAccounts", params=[id_param]),
            },
            "/api/v1/machine-accounts/{id}/rotate": {"post": _op("Rotate machine account token", "MachineAccounts", params=[id_param])},
            "/api/v1/tokens": {
                "get": _op("List visible personal access tokens", "PersonalTokens"),
                "post": _op("Mint a new personal access token (user identities only)", "PersonalTokens", body={"type": "object"}, status="201"),
            },
            "/api/v1/tokens/{id}": {"delete": _op("Revoke personal access token", "PersonalTokens", params=[id_param])},
            "/api/v1/audit": {"get": _op("Query filtered and paginated audit logs (JSON or CSV)", "Audit")},
            "/api/v1/yaml": {
                "get": _op("Export declarative configuration YAML", "YAML"),
                "post": _op("Dry-run or apply multi-document declarative YAML", "YAML", params=[{"name": "dry_run", "in": "query", "schema": {"type": "boolean"}}], body={"type": "object"}),
            },
            "/api/v1/eso/webhook": {
                "get": _op(
                    "External Secrets Operator single-secret webhook endpoint (MachineAccount token only)",
                    "ESO",
                    params=[
                        {"name": "path", "in": "query", "schema": {"type": "string"}, "example": "/prod/db"},
                        {"name": "id", "in": "query", "schema": {"type": "string", "format": "uuid"}},
                        {"name": "version", "in": "query", "schema": {"type": "integer"}},
                    ],
                ),
                "post": _op("External Secrets Operator single-secret webhook endpoint (MachineAccount token only)", "ESO"),
            },
        },
    }


@api_v1_bp.route("/openapi.json", methods=["GET"])
def openapi_spec():
    return jsonify(build_openapi_spec())
