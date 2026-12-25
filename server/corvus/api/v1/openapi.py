"""OpenAPI 3.1.0 specification endpoint (/api/v1/openapi.json)."""
from __future__ import annotations

from typing import Any

from flask import jsonify

from corvus.api.v1 import api_v1_bp


def _schema_ref(name: str) -> dict[str, str]:
    return {"$ref": f"#/components/schemas/{name}"}


def _json_content(schema: dict[str, Any]) -> dict[str, Any]:
    return {"application/json": {"schema": schema}}


def _error_response(description: str) -> dict[str, Any]:
    return {"description": description, "content": _json_content(_schema_ref("Error"))}


def _op(
    summary: str,
    tag: str,
    *,
    description: str | None = None,
    params: list[dict[str, Any]] | None = None,
    body: dict[str, Any] | None = None,
    body_content: dict[str, Any] | None = None,
    body_required: bool = True,
    status: str = "200",
    response_schema: dict[str, Any] | None = None,
    extra_responses: dict[str, Any] | None = None,
    include_conflict: bool = False,
) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "summary": summary,
        "tags": [tag],
        "security": [{"BearerAuth": []}],
        "responses": {
            status: {
                "description": "Success",
                "content": _json_content(response_schema or {"type": "object"}),
            },
            "400": _error_response("Validation or parameter error"),
            "401": _error_response("Missing, invalid, expired, or revoked Bearer token"),
            "403": _error_response("Forbidden by RBAC, anti-escalation, or MachineAccount read-only policy"),
            "404": _error_response("Resource not found or hidden by PostgreSQL RLS"),
        },
    }
    if description:
        spec["description"] = description
    if include_conflict:
        spec["responses"]["409"] = _error_response("Resource conflict or dependency constraint")
    if extra_responses:
        spec["responses"].update(extra_responses)
    if params:
        spec["parameters"] = params
    if body_content:
        spec["requestBody"] = {"required": body_required, "content": body_content}
    elif body:
        spec["requestBody"] = {"required": body_required, "content": _json_content(body)}
    return spec


def _build_schemas() -> dict[str, Any]:
    uuid_or_null = {"type": ["string", "null"], "format": "uuid"}
    dt_or_null = {"type": ["string", "null"], "format": "date-time"}
    label_map = {
        "type": "object",
        "additionalProperties": {"type": "string"},
        "description": "Kubernetes-label-formatted key/value metadata (max 64 entries).",
    }

    return {
        "Error": {
            "type": "object",
            "properties": {
                "error": {"type": "string"},
                "status": {"type": "integer"},
            },
            "required": ["error"],
        },
        "Directory": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "parent_id": uuid_or_null,
                "name": {"type": "string"},
                "node_type": {"type": "string", "enum": ["directory"]},
                "path": {"type": "string"},
                "created_by": {"type": "string"},
                "created_at": dt_or_null,
                "updated_at": dt_or_null,
                "last_accessed_at": dt_or_null,
            },
            "required": ["id", "name", "node_type", "path"],
        },
        "DirectoryDetail": {
            "allOf": [
                _schema_ref("Directory"),
                {
                    "type": "object",
                    "properties": {
                        "children": {"type": "array", "items": {"type": "object"}},
                        "role_bindings": {"type": "array", "items": _schema_ref("RoleBinding")},
                    },
                },
            ]
        },
        "SecretMetadata": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "parent_id": uuid_or_null,
                "name": {"type": "string"},
                "path": {"type": "string"},
                "secret_type": {"type": ["string", "null"]},
                "secret_type_id": {"type": "string", "format": "uuid"},
                "secret_type_display_name": {"type": ["string", "null"]},
                "current_version": {"type": "integer"},
                "labels": label_map,
                "non_sensitive_meta": {"type": "object", "additionalProperties": True},
                "expires_at": dt_or_null,
                "expiry_status": {"type": "string", "enum": ["none", "active", "expiring", "expired"]},
                "expired": {"type": "boolean"},
                "days_remaining": {"type": ["integer", "null"]},
                "created_by": {"type": "string"},
                "created_at": dt_or_null,
                "updated_at": dt_or_null,
                "last_accessed_at": dt_or_null,
                "fields": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["id", "name", "path", "current_version"],
        },
        "SecretValue": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "path": {"type": "string"},
                "secret_type": {"type": "string"},
                "version": {"type": "integer"},
                "data": {"type": "object", "additionalProperties": True},
                "labels": label_map,
                "field": {"type": "string", "description": "Present when ?field=<id> is requested."},
                "value": {"description": "Present when ?field=<id> is requested."},
            },
            "required": ["id", "path", "version"],
        },
        "SecretVersion": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "node_id": {"type": "string", "format": "uuid"},
                "version": {"type": "integer"},
                "key_version": {"type": "integer"},
                "change_note": {"type": ["string", "null"]},
                "created_by": {"type": "string"},
                "created_at": dt_or_null,
            },
            "required": ["id", "node_id", "version", "key_version"],
        },
        "SecretType": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "name": {"type": "string"},
                "display_name": {"type": "string"},
                "description": {"type": "string"},
                "is_builtin": {"type": "boolean"},
                "schema_spec": {"type": "object", "additionalProperties": True},
                "created_by": {"type": "string"},
                "created_at": dt_or_null,
                "updated_at": dt_or_null,
            },
            "required": ["id", "name", "display_name", "is_builtin", "schema_spec"],
        },
        "RBACRule": {
            "type": "object",
            "properties": {
                "apiGroups": {"type": "array", "items": {"type": "string"}, "default": ["corvus.io"]},
                "resources": {"type": "array", "items": {"type": "string"}},
                "verbs": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["resources", "verbs"],
        },
        "RBACSubject": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["User", "Group", "MachineAccount"]},
                "name": {"type": "string"},
            },
            "required": ["kind", "name"],
        },
        "Role": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "name": {"type": "string"},
                "scope": {"type": "string", "enum": ["cluster", "directory"]},
                "description": {"type": "string"},
                "rules": {"type": "array", "items": _schema_ref("RBACRule")},
                "is_builtin": {"type": "boolean"},
                "created_by": {"type": "string"},
                "created_at": dt_or_null,
                "updated_at": dt_or_null,
            },
            "required": ["id", "name", "scope", "rules", "is_builtin"],
        },
        "RoleBinding": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "name": {"type": "string"},
                "role_id": {"type": "string", "format": "uuid"},
                "role_name": {"type": ["string", "null"]},
                "role_scope": {"type": ["string", "null"], "enum": ["cluster", "directory", None]},
                "scope_node_id": uuid_or_null,
                "scope_path": {"type": ["string", "null"]},
                "subjects": {"type": "array", "items": _schema_ref("RBACSubject")},
                "is_builtin": {"type": "boolean"},
                "created_by": {"type": "string"},
                "created_at": dt_or_null,
                "updated_at": dt_or_null,
            },
            "required": ["id", "name", "role_id", "subjects"],
        },
        "MachineAccount": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "name": {"type": "string"},
                "description": {"type": "string"},
                "token_prefix": {"type": ["string", "null"]},
                "enabled": {"type": "boolean"},
                "expires_at": dt_or_null,
                "last_used_at": dt_or_null,
                "created_by": {"type": "string"},
                "created_at": dt_or_null,
            },
            "required": ["id", "name", "enabled"],
        },
        "PersonalAccessToken": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "user_subject_id": {"type": "string"},
                "name": {"type": "string"},
                "description": {"type": "string"},
                "token_prefix": {"type": "string"},
                "expires_at": {"type": "string", "format": "date-time"},
                "revoked_at": dt_or_null,
                "last_used_at": dt_or_null,
                "created_at": dt_or_null,
            },
            "required": ["id", "user_subject_id", "name", "token_prefix", "expires_at"],
        },
        "AuditLogEntry": {
            "type": "object",
            "properties": {
                "id": {"type": "integer"},
                "timestamp": dt_or_null,
                "actor_type": {"type": "string"},
                "actor_id": {"type": "string"},
                "actor_groups": {"type": "array", "items": {"type": "string"}},
                "action": {"type": "string"},
                "resource_type": {"type": "string"},
                "resource_id": {"type": ["string", "null"]},
                "resource_path": {"type": ["string", "null"]},
                "status": {"type": "string", "enum": ["allow", "deny"]},
                "source_ip": {"type": ["string", "null"]},
                "details": {"type": "object", "additionalProperties": True},
            },
            "required": ["id", "actor_type", "actor_id", "action", "resource_type", "status"],
        },
        "WhoAmIResponse": {
            "type": "object",
            "properties": {
                "subject_type": {"type": "string", "enum": ["user", "machine_account"]},
                "subject_id": {"type": "string"},
                "display_name": {"type": "string"},
                "groups": {"type": "array", "items": {"type": "string"}},
                "auth_method": {"type": "string", "enum": ["pat", "machine_account"]},
                "token_prefix": {"type": "string"},
                "effective_bindings": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["subject_type", "subject_id", "auth_method", "effective_bindings"],
        },
        "EsoWebhookResponse": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "format": "uuid"},
                "path": {"type": "string"},
                "name": {"type": "string"},
                "type": {"type": "string"},
                "version": {"type": "integer"},
                "data": {"type": "object", "additionalProperties": True},
                "metadata": {
                    "type": "object",
                    "properties": {
                        "created_by": {"type": "string"},
                        "created_at": dt_or_null,
                        "updated_at": dt_or_null,
                        "expires_at": dt_or_null,
                        "expired": {"type": "boolean"},
                        "days_remaining": {"type": ["integer", "null"]},
                        "non_sensitive": {"type": "object", "additionalProperties": True},
                        "labels": label_map,
                    },
                },
            },
            "required": ["id", "path", "name", "type", "version", "data", "metadata"],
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
        "RenameMoveRequest": {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "parent_id": uuid_or_null,
                "parent_path": {"type": ["string", "null"]},
                "move_to_root": {"type": "boolean", "default": False},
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
                "labels": label_map,
                "expires_at": dt_or_null,
                "change_note": {"type": "string"},
            },
        },
        "UpdateSecretRequest": {
            "type": "object",
            "properties": {
                "data": {"type": "object", "additionalProperties": True},
                "value": {
                    "type": ["string", "number", "boolean", "null"],
                    "description": "Single property value when ?property=<key> is set.",
                },
                "preserve_blank_secrets": {"type": "boolean", "default": False},
                "skip_unchanged": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "When true and caller holds secrets:read_secret_value, return 200 unchanged=true "
                        "without creating a duplicate version if payload, labels, and expiry match."
                    ),
                },
                "if_not_exists": {
                    "type": "boolean",
                    "default": False,
                    "description": "Skip overwriting when the secret (or targeted property) already exists.",
                },
                "labels": label_map,
                "expires_at": dt_or_null,
                "clear_expiry": {"type": "boolean", "default": False},
                "change_note": {"type": "string"},
                "secret_type": {
                    "type": "string",
                    "description": (
                        "SecretType name (e.g. kv, text, account, certificate, ssh-key). "
                        "Returns 409 if explicitly provided and mismatched with an existing secret's type."
                    ),
                },
                "create_parents": {"type": "boolean", "default": True, "description": "Used when upserting via ?create=true."},
            },
            "additionalProperties": True,
        },
        "UpdateLabelsRequest": {
            "type": "object",
            "required": ["labels"],
            "properties": {"labels": label_map},
        },
        "UpdateExpiryRequest": {
            "type": "object",
            "required": ["expires_at"],
            "properties": {"expires_at": dt_or_null},
        },
        "CreateSecretTypeRequest": {
            "type": "object",
            "required": ["name", "display_name"],
            "properties": {
                "name": {"type": "string"},
                "display_name": {"type": "string"},
                "description": {"type": "string"},
                "schema_spec": {"type": "object", "additionalProperties": True},
                "inputs": {"type": "object", "additionalProperties": True},
            },
        },
        "CreateRoleRequest": {
            "type": "object",
            "required": ["name", "rules"],
            "properties": {
                "name": {"type": "string"},
                "scope": {"type": "string", "enum": ["cluster", "directory"], "default": "directory"},
                "description": {"type": "string"},
                "rules": {"type": "array", "items": _schema_ref("RBACRule")},
            },
        },
        "CreateRoleBindingRequest": {
            "type": "object",
            "required": ["name", "role_name", "subjects"],
            "properties": {
                "name": {"type": "string"},
                "role_name": {"type": "string"},
                "scope_node_id": uuid_or_null,
                "scope_path": {"type": ["string", "null"]},
                "subjects": {"type": "array", "items": _schema_ref("RBACSubject")},
            },
        },
        "CreateMachineAccountRequest": {
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": {"type": "string"},
                "description": {"type": "string"},
                "expires_days": {"type": ["integer", "null"], "minimum": 1, "maximum": 3650},
                "enabled": {"type": "boolean", "default": True},
            },
        },
        "CreatePatRequest": {
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": {"type": "string"},
                "description": {"type": "string"},
                "expires_days": {"type": "integer", "minimum": 1, "maximum": 365, "default": 90},
            },
        },
        "YamlApplyRequest": {
            "type": "object",
            "required": ["yaml"],
            "properties": {
                "yaml": {"type": "string"},
                "dry_run": {"type": "boolean", "default": False},
            },
        },
        "SecretYamlApplyRequest": {
            "type": "object",
            "required": ["yaml"],
            "properties": {
                "yaml": {"type": "string"},
                "dry_run": {"type": "boolean", "default": False},
                "change_note": {"type": "string"},
            },
        },
        "EsoWebhookPostRequest": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "example": "/prod/db"},
                "id": {"type": "string", "format": "uuid"},
                "version": {"type": "integer", "minimum": 1},
                "property": {"type": "string", "description": "Optional field/key name; returns 404 if absent from secret data."},
            },
        },
    }


def build_openapi_spec() -> dict[str, Any]:
    """Build the OpenAPI 3.1.0 schema documenting all /api/v1/* automation endpoints."""
    id_param = {"name": "id", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}
    version_param = {"name": "version", "in": "path", "required": True, "schema": {"type": "integer", "minimum": 1}}
    path_query = {"name": "path", "in": "query", "required": True, "schema": {"type": "string"}, "example": "/prod/db"}
    dry_run_query = {"name": "dry_run", "in": "query", "schema": {"type": "boolean", "default": False}}

    yaml_or_json_body = lambda json_schema_name: {  # noqa: E731
        "application/json": {"schema": _schema_ref(json_schema_name)},
        "application/yaml": {"schema": {"type": "string"}},
        "text/plain": {"schema": {"type": "string"}},
    }

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Corvus Secrets Management API",
            "version": "1.0.0",
            "description": (
                "REST API for automating directories, secrets, versions, metadata labels, "
                "expiry, trash, secret types, roles, role bindings, machine accounts, personal access tokens, "
                "audit logs, declarative YAML, and External Secrets Operator (ExternalSecret + PushSecret) integration. "
                "Personal Access Tokens (corvus_pat_...) support full read/write operations per RBAC; "
                "MachineAccount tokens (corvus_ma_...) support RBAC-governed vault reads, writes, merges, and soft-deletes "
                "(e.g. secret-reader, secret-readwrite, secret-writer, secret-escrow) while Trash, purge, "
                "PATs, and admin/RBAC tables remain hard-blocked in PostgreSQL RLS."
            ),
        },
        "tags": [
            {"name": "Meta", "description": "Unauthenticated OpenAPI specification discovery."},
            {"name": "Identity", "description": "Caller identity and effective RBAC binding introspection."},
            {"name": "Vault", "description": "Hierarchical vault tree and unified search."},
            {"name": "Directories", "description": "Directory listing, creation, traversal, rename/move, and soft-delete."},
            {
                "name": "Secrets",
                "description": (
                    "Secret metadata, audited decryption, rotation, ESO PushSecret upserts, "
                    "labels, expiry, and YAML."
                ),
            },
            {"name": "Versions", "description": "Immutable secret version history, inspection, diffing, and restore."},
            {"name": "Trash", "description": "Soft-deleted item listing, restoration, and permanent purge."},
            {"name": "SecretTypes", "description": "AAP-style structured schemas and built-in flexible key-value (kv) type management."},
            {"name": "RBAC", "description": "Cluster/directory Roles and RoleBindings with anti-escalation."},
            {"name": "Groups", "description": "Synced OIDC group membership inspection."},
            {"name": "MachineAccounts", "description": "RBAC-governed MachineAccount lifecycle and token rotation."},
            {"name": "PersonalTokens", "description": "Self-only Personal Access Token management."},
            {"name": "Audit", "description": "Immutable security audit log querying and CSV export."},
            {"name": "YAML", "description": "Multi-document declarative CRD configuration export and apply."},
            {
                "name": "ESO",
                "description": (
                    "External Secrets Operator webhook provider (pull via /api/v1/eso/webhook; "
                    "push/delete via /api/v1/secrets/by-path)."
                ),
            },
        ],
        "components": {
            "securitySchemes": {
                "BearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "corvus_pat_<prefix>_<secret> (user PAT) | corvus_ma_<prefix>_<secret> (MachineAccount)",
                }
            },
            "schemas": _build_schemas(),
        },
        "paths": {
            "/api/v1/openapi.json": {
                "get": {
                    "summary": "Get OpenAPI 3.1 specification",
                    "tags": ["Meta"],
                    "responses": {"200": {"description": "OpenAPI JSON schema", "content": _json_content({"type": "object"})}},
                }
            },
            "/api/v1/whoami": {
                "get": _op(
                    "Inspect authenticated principal and effective bindings",
                    "Identity",
                    response_schema=_schema_ref("WhoAmIResponse"),
                )
            },
            "/api/v1/tree": {"get": _op("Get nested accessible vault tree", "Vault")},
            "/api/v1/search": {
                "get": _op(
                    "Search secrets, labels (key=value), directories, roles, and groups",
                    "Vault",
                    params=[
                        {"name": "q", "in": "query", "required": True, "schema": {"type": "string"}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 20, "minimum": 1, "maximum": 100}},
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
                "post": _op(
                    "Create directory (supports create_parents / mkdir -p)",
                    "Directories",
                    body=_schema_ref("CreateDirectoryRequest"),
                    status="201",
                    include_conflict=True,
                ),
            },
            "/api/v1/directories/by-path": {
                "get": _op(
                    "Get directory details, children, and bindings by path",
                    "Directories",
                    params=[path_query],
                    response_schema=_schema_ref("DirectoryDetail"),
                ),
                "patch": _op(
                    "Rename or move directory by path",
                    "Directories",
                    params=[path_query],
                    body=_schema_ref("RenameMoveRequest"),
                    include_conflict=True,
                ),
                "delete": _op(
                    "Soft-delete directory by path",
                    "Directories",
                    params=[path_query, {"name": "recursive", "in": "query", "schema": {"type": "boolean", "default": False}}],
                ),
            },
            "/api/v1/directories/{id}": {
                "get": _op(
                    "Get directory details by UUID",
                    "Directories",
                    params=[id_param],
                    response_schema=_schema_ref("DirectoryDetail"),
                ),
                "patch": _op(
                    "Rename or move directory by UUID",
                    "Directories",
                    params=[id_param],
                    body=_schema_ref("RenameMoveRequest"),
                    include_conflict=True,
                ),
                "delete": _op(
                    "Soft-delete directory by UUID",
                    "Directories",
                    params=[id_param, {"name": "recursive", "in": "query", "schema": {"type": "boolean", "default": False}}],
                ),
            },
            "/api/v1/secrets": {
                "get": _op(
                    "List accessible secrets (metadata only, supports prefix and label selector)",
                    "Secrets",
                    params=[
                        {"name": "parent_id", "in": "query", "schema": {"type": "string", "format": "uuid"}},
                        {"name": "prefix", "in": "query", "schema": {"type": "string"}},
                        {"name": "selector", "in": "query", "schema": {"type": "string"}, "example": "env=prod,team=payments"},
                        {"name": "secret_type", "in": "query", "schema": {"type": "string"}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 100, "minimum": 1, "maximum": 500}},
                        {"name": "offset", "in": "query", "schema": {"type": "integer", "default": 0, "minimum": 0}},
                    ],
                ),
                "post": _op(
                    "Create encrypted secret",
                    "Secrets",
                    body=_schema_ref("CreateSecretRequest"),
                    status="201",
                    include_conflict=True,
                ),
            },
            "/api/v1/secrets/by-path": {
                "get": _op(
                    "Get secret metadata by path (never returns plaintext; use /value to decrypt; returns 200/404 for ESO SecretExists)",
                    "Secrets",
                    params=[path_query],
                    response_schema=_schema_ref("SecretMetadata"),
                ),
                "put": _op(
                    (
                        "Update or upsert (?create=true) secret values by path "
                        "(supports ESO PushSecret format=raw, property merge, skip_unchanged, if_not_exists)"
                    ),
                    "Secrets",
                    params=[
                        path_query,
                        {"name": "create", "in": "query", "schema": {"type": "boolean", "default": False}},
                        {"name": "secret_type", "in": "query", "schema": {"type": "string"}, "example": "kv"},
                        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["envelope", "raw"], "default": "envelope"}},
                        {
                            "name": "property",
                            "in": "query",
                            "schema": {"type": "string"},
                            "description": "Single field/key to merge into the secret payload.",
                        },
                        {"name": "skip_unchanged", "in": "query", "schema": {"type": "boolean", "default": False}},
                        {"name": "if_not_exists", "in": "query", "schema": {"type": "boolean", "default": False}},
                        {"name": "create_parents", "in": "query", "schema": {"type": "boolean", "default": True}},
                        {"name": "change_note", "in": "query", "schema": {"type": "string"}},
                    ],
                    body_content={
                        "application/json": {"schema": _schema_ref("UpdateSecretRequest")},
                        "text/plain": {"schema": {"type": "string"}},
                    },
                    include_conflict=True,
                    extra_responses={
                        "201": {
                            "description": "Created via ?create=true upsert",
                            "content": _json_content({"type": "object"}),
                        }
                    },
                ),
                "post": _op(
                    "Upsert secret values by path (alias for PUT with create=true default; supports ESO PushSecret)",
                    "Secrets",
                    params=[
                        {"name": "path", "in": "query", "required": False, "schema": {"type": "string"}, "example": "/prod/app-config"},
                        {"name": "create", "in": "query", "schema": {"type": "boolean", "default": True}},
                        {"name": "secret_type", "in": "query", "schema": {"type": "string"}, "example": "kv"},
                        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["envelope", "raw"], "default": "envelope"}},
                        {"name": "property", "in": "query", "schema": {"type": "string"}},
                        {"name": "skip_unchanged", "in": "query", "schema": {"type": "boolean", "default": False}},
                        {"name": "if_not_exists", "in": "query", "schema": {"type": "boolean", "default": False}},
                        {"name": "create_parents", "in": "query", "schema": {"type": "boolean", "default": True}},
                        {"name": "change_note", "in": "query", "schema": {"type": "string"}},
                    ],
                    body_content={
                        "application/json": {"schema": _schema_ref("UpdateSecretRequest")},
                        "text/plain": {"schema": {"type": "string"}},
                    },
                    include_conflict=True,
                    extra_responses={"201": {"description": "Created secret", "content": _json_content({"type": "object"})}},
                ),
                "patch": _op(
                    "Rename or move secret by path",
                    "Secrets",
                    params=[path_query],
                    body=_schema_ref("RenameMoveRequest"),
                    include_conflict=True,
                ),
                "delete": _op(
                    "Soft-delete secret by path, or remove a single ?property=<key> (auto soft-deletes kv secret when removing last key)",
                    "Secrets",
                    params=[
                        path_query,
                        {
                            "name": "property",
                            "in": "query",
                            "schema": {"type": "string"},
                            "description": "Optional single key/field to remove instead of deleting the whole secret.",
                        },
                        {"name": "ignore_not_found", "in": "query", "schema": {"type": "boolean", "default": False}},
                    ],
                ),
            },
            "/api/v1/secrets/by-path/value": {
                "get": _op(
                    "Audited decrypt of secret values by path",
                    "Secrets",
                    params=[
                        path_query,
                        {"name": "version", "in": "query", "schema": {"type": "integer", "minimum": 1}},
                        {"name": "field", "in": "query", "schema": {"type": "string"}},
                    ],
                    response_schema=_schema_ref("SecretValue"),
                )
            },
            "/api/v1/secrets/by-path/metadata": {
                "put": _op(
                    "Update KV metadata labels in-place by path",
                    "Secrets",
                    params=[path_query],
                    body=_schema_ref("UpdateLabelsRequest"),
                ),
                "patch": _op(
                    "Update KV metadata labels in-place by path",
                    "Secrets",
                    params=[path_query],
                    body=_schema_ref("UpdateLabelsRequest"),
                ),
            },
            "/api/v1/secrets/by-path/expiry": {
                "put": _op(
                    "Update or clear expiry in-place by path",
                    "Secrets",
                    params=[path_query],
                    body=_schema_ref("UpdateExpiryRequest"),
                ),
                "patch": _op(
                    "Update or clear expiry in-place by path",
                    "Secrets",
                    params=[path_query],
                    body=_schema_ref("UpdateExpiryRequest"),
                ),
            },
            "/api/v1/secrets/{id}": {
                "get": _op(
                    "Get secret metadata by UUID (never returns plaintext; use /value to decrypt)",
                    "Secrets",
                    params=[id_param],
                    response_schema=_schema_ref("SecretMetadata"),
                ),
                "put": _op(
                    "Rotate/update secret values (creates new immutable version)",
                    "Secrets",
                    params=[id_param],
                    body=_schema_ref("UpdateSecretRequest"),
                ),
                "patch": _op(
                    "Rename or move secret by UUID",
                    "Secrets",
                    params=[id_param],
                    body=_schema_ref("RenameMoveRequest"),
                    include_conflict=True,
                ),
                "delete": _op("Soft-delete secret by UUID", "Secrets", params=[id_param]),
            },
            "/api/v1/secrets/{id}/value": {
                "get": _op(
                    "Audited decrypt of secret values by UUID",
                    "Secrets",
                    params=[
                        id_param,
                        {"name": "version", "in": "query", "schema": {"type": "integer", "minimum": 1}},
                        {"name": "field", "in": "query", "schema": {"type": "string"}},
                    ],
                    response_schema=_schema_ref("SecretValue"),
                )
            },
            "/api/v1/secrets/{id}/metadata": {
                "put": _op(
                    "Update KV metadata labels in-place by UUID",
                    "Secrets",
                    params=[id_param],
                    body=_schema_ref("UpdateLabelsRequest"),
                ),
                "patch": _op(
                    "Update KV metadata labels in-place by UUID",
                    "Secrets",
                    params=[id_param],
                    body=_schema_ref("UpdateLabelsRequest"),
                ),
            },
            "/api/v1/secrets/{id}/expiry": {
                "put": _op(
                    "Update or clear expiry in-place by UUID",
                    "Secrets",
                    params=[id_param],
                    body=_schema_ref("UpdateExpiryRequest"),
                ),
                "patch": _op(
                    "Update or clear expiry in-place by UUID",
                    "Secrets",
                    params=[id_param],
                    body=_schema_ref("UpdateExpiryRequest"),
                ),
            },
            "/api/v1/secrets/{id}/yaml": {
                "get": _op(
                    "Export secret YAML (redacted by default; pass unredact=true for audited plaintext)",
                    "Secrets",
                    params=[id_param, {"name": "unredact", "in": "query", "schema": {"type": "boolean", "default": False}}],
                ),
                "post": _op(
                    "Dry-run or apply single-secret YAML",
                    "Secrets",
                    params=[id_param, dry_run_query],
                    body_content=yaml_or_json_body("SecretYamlApplyRequest"),
                ),
            },
            "/api/v1/secrets/{id}/versions": {
                "get": _op("List secret version history", "Versions", params=[id_param])
            },
            "/api/v1/secrets/{id}/versions/{version}": {
                "get": _op("Audited decrypt of specific secret version", "Versions", params=[id_param, version_param])
            },
            "/api/v1/secrets/{id}/versions/{version}/diff": {
                "get": _op(
                    "Diff two secret versions (masked by default; pass reveal=true to unmask)",
                    "Versions",
                    params=[
                        id_param,
                        version_param,
                        {"name": "target", "in": "query", "schema": {"type": "integer", "minimum": 1}},
                        {"name": "reveal", "in": "query", "schema": {"type": "boolean", "default": False}},
                    ],
                )
            },
            "/api/v1/secrets/{id}/versions/{version}/restore": {
                "post": _op(
                    "Restore historical version as a new active version",
                    "Versions",
                    params=[id_param, version_param],
                    body={"type": "object", "properties": {"change_note": {"type": "string"}}},
                    body_required=False,
                    status="201",
                )
            },
            "/api/v1/expiring": {
                "get": _op(
                    "List expiring or expired secrets",
                    "Secrets",
                    params=[
                        {
                            "name": "window",
                            "in": "query",
                            "schema": {"type": "string", "enum": ["all", "expired", "7", "30", "90"], "default": "all"},
                        }
                    ],
                )
            },
            "/api/v1/trash": {
                "get": _op("List soft-deleted items", "Trash"),
                "delete": _op("Permanently purge all accessible soft-deleted items", "Trash"),
            },
            "/api/v1/trash/{id}/restore": {
                "post": _op("Restore a soft-deleted item", "Trash", params=[id_param], include_conflict=True)
            },
            "/api/v1/trash/{id}": {
                "delete": _op("Permanently purge a soft-deleted item", "Trash", params=[id_param])
            },
            "/api/v1/secret-types": {
                "get": _op("List secret types", "SecretTypes"),
                "post": _op(
                    "Create custom secret type",
                    "SecretTypes",
                    body=_schema_ref("CreateSecretTypeRequest"),
                    status="201",
                    include_conflict=True,
                ),
            },
            "/api/v1/secret-types/{id_or_name}": {
                "get": _op(
                    "Get secret type by UUID or name",
                    "SecretTypes",
                    params=[{"name": "id_or_name", "in": "path", "required": True, "schema": {"type": "string"}}],
                    response_schema=_schema_ref("SecretType"),
                ),
            },
            "/api/v1/secret-types/{id}": {
                "put": _op("Update custom secret type", "SecretTypes", params=[id_param], body=_schema_ref("CreateSecretTypeRequest")),
                "delete": _op("Delete custom secret type", "SecretTypes", params=[id_param], include_conflict=True),
            },
            "/api/v1/roles": {
                "get": _op("List roles", "RBAC"),
                "post": _op(
                    "Create or update role (anti-escalation enforced)",
                    "RBAC",
                    body=_schema_ref("CreateRoleRequest"),
                    status="201",
                ),
            },
            "/api/v1/roles/{id}": {
                "get": _op("Get role by UUID", "RBAC", params=[id_param], response_schema=_schema_ref("Role")),
                "put": _op("Update role by UUID", "RBAC", params=[id_param], body=_schema_ref("CreateRoleRequest"), include_conflict=True),
                "delete": _op("Delete custom role by UUID", "RBAC", params=[id_param], include_conflict=True),
            },
            "/api/v1/role-bindings": {
                "get": _op("List role bindings", "RBAC"),
                "post": _op(
                    "Create or update role binding (anti-escalation enforced)",
                    "RBAC",
                    body=_schema_ref("CreateRoleBindingRequest"),
                    status="201",
                    include_conflict=True,
                ),
            },
            "/api/v1/role-bindings/{id}": {
                "get": _op("Get role binding by UUID", "RBAC", params=[id_param], response_schema=_schema_ref("RoleBinding")),
                "put": _op("Update role binding by UUID", "RBAC", params=[id_param], body=_schema_ref("CreateRoleBindingRequest")),
                "delete": _op("Delete role binding by UUID", "RBAC", params=[id_param]),
            },
            "/api/v1/groups": {"get": _op("List synced identity groups and members", "Groups")},
            "/api/v1/machine-accounts": {
                "get": _op("List machine accounts", "MachineAccounts"),
                "post": _op(
                    "Create machine account and mint one-time token",
                    "MachineAccounts",
                    body=_schema_ref("CreateMachineAccountRequest"),
                    status="201",
                    include_conflict=True,
                ),
            },
            "/api/v1/machine-accounts/{id}": {
                "get": _op(
                    "Get machine account by UUID",
                    "MachineAccounts",
                    params=[id_param],
                    response_schema=_schema_ref("MachineAccount"),
                ),
                "patch": _op(
                    "Update machine account description or enabled flag",
                    "MachineAccounts",
                    params=[id_param],
                    body={"type": "object", "properties": {"description": {"type": "string"}, "enabled": {"type": "boolean"}}},
                ),
                "delete": _op("Delete machine account", "MachineAccounts", params=[id_param]),
            },
            "/api/v1/machine-accounts/{id}/rotate": {
                "post": _op(
                    "Rotate machine account token",
                    "MachineAccounts",
                    params=[id_param],
                    body={"type": "object", "properties": {"expires_days": {"type": ["integer", "null"], "minimum": 1, "maximum": 3650}}},
                    body_required=False,
                )
            },
            "/api/v1/tokens": {
                "get": _op(
                    "List caller's own personal access tokens",
                    "PersonalTokens",
                    params=[{"name": "include_revoked", "in": "query", "schema": {"type": "boolean", "default": False}}],
                ),
                "post": _op(
                    "Mint a new personal access token (user identities only)",
                    "PersonalTokens",
                    body=_schema_ref("CreatePatRequest"),
                    status="201",
                    include_conflict=True,
                ),
            },
            "/api/v1/tokens/{id}": {
                "delete": _op("Revoke personal access token", "PersonalTokens", params=[id_param])
            },
            "/api/v1/audit": {
                "get": _op(
                    "Query filtered and paginated audit logs (JSON or CSV)",
                    "Audit",
                    params=[
                        {"name": "action", "in": "query", "schema": {"type": "string"}},
                        {"name": "actor", "in": "query", "schema": {"type": "string"}},
                        {"name": "status", "in": "query", "schema": {"type": "string", "enum": ["allow", "deny"]}},
                        {"name": "path", "in": "query", "schema": {"type": "string"}},
                        {
                            "name": "date_from",
                            "in": "query",
                            "schema": {"type": "string"},
                            "description": "YYYY-MM-DD or ISO-8601 UTC timestamp",
                        },
                        {
                            "name": "date_to",
                            "in": "query",
                            "schema": {"type": "string"},
                            "description": "YYYY-MM-DD or ISO-8601 UTC timestamp",
                        },
                        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["json", "csv"], "default": "json"}},
                        {"name": "page", "in": "query", "schema": {"type": "integer", "default": 1, "minimum": 1}},
                        {"name": "per_page", "in": "query", "schema": {"type": "integer", "default": 50, "minimum": 1, "maximum": 500}},
                    ],
                    extra_responses={
                        "200": {
                            "description": "Paginated JSON audit logs or CSV export",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "total": {"type": "integer"},
                                            "page": {"type": "integer"},
                                            "per_page": {"type": "integer"},
                                            "items": {"type": "array", "items": _schema_ref("AuditLogEntry")},
                                        },
                                    }
                                },
                                "text/csv": {"schema": {"type": "string"}},
                            },
                        }
                    },
                )
            },
            "/api/v1/yaml": {
                "get": _op(
                    "Export declarative configuration YAML",
                    "YAML",
                    params=[{"name": "format", "in": "query", "schema": {"type": "string", "enum": ["json", "raw"], "default": "json"}}],
                    extra_responses={
                        "200": {
                            "description": "Exported multi-document CRD YAML (JSON wrapper or raw YAML)",
                            "content": {
                                "application/json": {"schema": {"type": "object", "properties": {"yaml": {"type": "string"}}}},
                                "application/yaml": {"schema": {"type": "string"}},
                            },
                        }
                    },
                ),
                "post": _op(
                    "Dry-run or apply multi-document declarative YAML",
                    "YAML",
                    params=[dry_run_query],
                    body_content=yaml_or_json_body("YamlApplyRequest"),
                ),
            },
            "/api/v1/auth/device": {
                "post": {
                    **_op(
                        "Start a CLI OIDC browser device login flow",
                        "Auth",
                        body={
                            "type": "object",
                            "properties": {"client_name": {"type": "string"}},
                        },
                        body_required=False,
                        status="200",
                    ),
                    "security": [],
                },
            },
            "/api/v1/auth/device/token": {
                "post": {
                    **_op(
                        "Poll for an approved CLI device login token",
                        "Auth",
                        body={
                            "type": "object",
                            "required": ["device_code"],
                            "properties": {"device_code": {"type": "string"}},
                        },
                        status="200",
                    ),
                    "security": [],
                },
            },
            "/api/v1/secrets/by-path/duplicate": {
                "post": _op(
                    "Duplicate a secret by path",
                    "Secrets",
                    params=[{"name": "path", "in": "query", "required": True, "schema": {"type": "string"}}],
                    body={
                        "type": "object",
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string"},
                            "destination_parent_path": {"type": "string"},
                            "destination_parent_id": {"type": "string", "format": "uuid"},
                            "move_to_root": {"type": "boolean"},
                            "create_parents": {"type": "boolean"},
                            "change_note": {"type": "string"},
                        },
                    },
                    status="201",
                ),
            },
            "/api/v1/secrets/{id}/duplicate": {
                "post": _op(
                    "Duplicate a secret by UUID",
                    "Secrets",
                    params=[{"name": "id", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}}],
                    body={
                        "type": "object",
                        "required": ["name"],
                        "properties": {
                            "name": {"type": "string"},
                            "destination_parent_path": {"type": "string"},
                            "destination_parent_id": {"type": "string", "format": "uuid"},
                            "move_to_root": {"type": "boolean"},
                            "create_parents": {"type": "boolean"},
                            "change_note": {"type": "string"},
                        },
                    },
                    status="201",
                ),
            },
            "/api/v1/settings/platform": {
                "get": _op("Get runtime platform settings", "Settings"),
                "put": _op("Update runtime platform settings", "Settings", body={"type": "object"}),
                "patch": _op("Partially update runtime platform settings", "Settings", body={"type": "object"}),
            },
            "/api/v1/settings/platform/reset": {
                "post": _op("Reset runtime platform settings to defaults", "Settings", body_required=False),
            },
            "/api/v1/eso/webhook": {
                "get": _op(
                    "External Secrets Operator single-secret pull webhook endpoint (MachineAccount token only)",
                    "ESO",
                    params=[
                        {"name": "path", "in": "query", "schema": {"type": "string"}, "example": "/prod/db"},
                        {"name": "id", "in": "query", "schema": {"type": "string", "format": "uuid"}},
                        {"name": "version", "in": "query", "schema": {"type": "integer", "minimum": 1}},
                        {
                            "name": "property",
                            "in": "query",
                            "schema": {"type": "string"},
                            "description": "Optional field/key name; returns 404 if missing from decrypted data.",
                        },
                    ],
                    response_schema=_schema_ref("EsoWebhookResponse"),
                ),
                "post": _op(
                    "External Secrets Operator single-secret pull webhook endpoint (MachineAccount token only)",
                    "ESO",
                    body=_schema_ref("EsoWebhookPostRequest"),
                    body_required=False,
                    response_schema=_schema_ref("EsoWebhookResponse"),
                ),
            },
        },
    }


@api_v1_bp.route("/openapi.json", methods=["GET"])
def openapi_spec():
    return jsonify(build_openapi_spec())
