# REST API v1 Reference

Corvus exposes a versioned JSON/YAML REST API under `/api/v1/*` and serves its live OpenAPI 3.1.0 specification at `GET /api/v1/openapi.json`.

---

## Authentication & Authorization

All `/api/v1/*` endpoints (except `GET /api/v1/openapi.json` and the CLI device-flow endpoints `POST /api/v1/auth/device` and `POST /api/v1/auth/device/token`) require an `Authorization: Bearer <token>` header. Browser session cookies and `oauth2-proxy` headers are **never** accepted on `/api/v1/*`.

| Token Type | Format | HTTP Methods Allowed | Identity & RBAC |
| --- | --- | --- | --- |
| **Personal Access Token (PAT)** | `corvus_pat_<8hex>_<secret>` | `GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH`, `DELETE` | Authenticates as the owning `user` and hydrates live synced OIDC groups from `oidc_group_memberships`. Mandatory expiry (`1`–`365` days). |
| **MachineAccount Token** | `corvus_ma_<8hex>_<secret>` | `GET`, `HEAD`, `OPTIONS`, plus vault `POST`, `PUT`, `PATCH`, `DELETE` per RBAC (`403` on Trash/Admin/RBAC/PAT/YAML writes) | Authenticates as `machine_account` (no groups). Governed by RBAC `RoleBinding`s (`secret-reader`, `secret-readwrite`, `secret-writer`, `secret-escrow`, `secret-editor`); Trash, purge, PATs, and admin/RBAC tables remain hard-blocked in PostgreSQL RLS. |

### Error Envelope

All `4xx` / `5xx` responses return JSON:

```json
{
  "error": "Human-readable error message",
  "status": 403
}
```

Common status codes: `400` (validation/parameter error), `401` (missing, invalid, expired, or revoked token), `403` (RBAC denial, anti-escalation, or MachineAccount write attempt), `404` (not found or hidden by PostgreSQL RLS), `409` (name conflict or dependency constraint).

### Viewing the Live OpenAPI Spec

`GET /api/v1/openapi.json` is unauthenticated and returns the full OpenAPI 3.1.0 JSON schema. You can load it into any local OpenAPI viewer (Swagger UI, Redoc, Scalar, or Insomnia/Postman).

---

## Endpoint Reference

### Identity, Vault & Search

| Method | Path | Description | Key Params / Body |
| --- | --- | --- | --- |
| `GET` | `/api/v1/openapi.json` | OpenAPI 3.1.0 schema (unauthenticated) | - |
| `POST` | `/api/v1/auth/device` | Start CLI browser OIDC device authorization flow (unauthenticated) | `{"client_name": "corvus-cli@host"}` |
| `POST` | `/api/v1/auth/device/token` | Poll once for approved CLI device PAT (unauthenticated, one-time pickup) | `{"device_code": "..."}` |
| `GET` | `/api/v1/whoami` | Caller principal, groups, auth method, PAT metadata (`pat_id`, `pat_name`, `pat_expires_at`), and effective RBAC bindings | - |
| `GET` | `/api/v1/tree` | Nested accessible vault directory & secret tree | — |
| `GET` | `/api/v1/search` | Search secrets, `key=value` labels, directories, roles, and groups | `?q=<query>&limit=20` |
| `GET` | `/api/v1/expiring` | List expiring or expired secrets | `?window=all\|expired\|7\|30\|90` |

### Directories

| Method | Path | Description | Key Params / Body |
| --- | --- | --- | --- |
| `GET` | `/api/v1/directories` | List accessible directories | `?parent_id=<uuid>&prefix=/prod` |
| `POST` | `/api/v1/directories` | Create directory (`create_parents: true` acts like `mkdir -p`) | `{"path": "/prod/payments", "create_parents": true}` |
| `GET` | `/api/v1/directories/by-path` | Directory details, children, and bindings | `?path=/prod/payments` |
| `PATCH` | `/api/v1/directories/by-path` | Rename or move directory | `?path=/prod/payments`, `{"name": "billing"}` |
| `DELETE` | `/api/v1/directories/by-path` | Soft-delete directory | `?path=/prod/payments&recursive=true` |
| `GET` | `/api/v1/directories/{id}` | Directory details by UUID | — |
| `PATCH` | `/api/v1/directories/{id}` | Rename or move directory by UUID | `{"parent_path": "/archive", "move_to_root": false}` |
| `DELETE` | `/api/v1/directories/{id}` | Soft-delete directory by UUID | `?recursive=true` |

### Secrets, Metadata, Expiry & Versions

> **Security rule:** Metadata `GET` endpoints (`/api/v1/secrets`, `/api/v1/secrets/by-path`, `/api/v1/secrets/{id}`) **never** return plaintext values and reject `?include_data` with `400`. Use `/value` or `/versions/{version}` for audited decryption.

| Method | Path | Description | Key Params / Body |
| --- | --- | --- | --- |
| `GET` | `/api/v1/secrets` | List accessible secret metadata | `?parent_id=&prefix=&selector=env=prod,team=pay&secret_type=&limit=100&offset=0` |
| `POST` | `/api/v1/secrets` | Create encrypted secret | `{"path": "/prod/db", "secret_type": "account", "data": {...}, "labels": {...}, "expires_at": "...", "create_parents": true}` |
| `GET` | `/api/v1/secrets/by-path` | Get secret metadata by path (`200`/`404`, used for ESO `SecretExists`) | `?path=/prod/db` |
| `PUT` / `POST` | `/api/v1/secrets/by-path` | Update or upsert secret by path (`PUT` uses `?create=true`; `POST` defaults `create=true`; supports ESO `PushSecret` `format=raw`, `property` merge, `skip_unchanged`, `if_not_exists`) | `?path=/prod/db&create=true&secret_type=kv&format=raw&skip_unchanged=true` |
| `PATCH` | `/api/v1/secrets/by-path` | Rename or move secret by path | `?path=/prod/db` |
| `DELETE` | `/api/v1/secrets/by-path` | Soft-delete secret by path, or remove a single `?property=<key>` | `?path=/prod/db&property=&ignore_not_found=true` |
| `GET` | `/api/v1/secrets/by-path/value` | Audited decrypt by path | `?path=/prod/db&version=2&field=password` |
| `PUT` / `PATCH` | `/api/v1/secrets/by-path/metadata` | Replace KV labels in-place (no version bump) | `?path=/prod/db`, `{"labels": {"env": "prod"}}` |
| `PUT` / `PATCH` | `/api/v1/secrets/by-path/expiry` | Set or clear (`null`) `expires_at` in-place | `?path=/prod/db`, `{"expires_at": "2027-01-01T00:00:00Z"}` |
| `POST` | `/api/v1/secrets/by-path/duplicate` | Duplicate secret (values, type, labels, expiry) by path | `?path=/prod/db`, `{"name": "db-copy", "destination_parent_path": "/staging"}` |
| `GET` / `PUT` / `PATCH` / `DELETE` | `/api/v1/secrets/{id}` | Get metadata, rotate value, rename/move, or soft-delete by UUID | - |
| `POST` | `/api/v1/secrets/{id}/duplicate` | Duplicate secret by UUID | `{"name": "db-copy", "destination_parent_path": "/staging"}` |
| `GET` | `/api/v1/secrets/{id}/value` | Audited decrypt by UUID | `?version=<int>&field=<id>` |
| `PUT` / `PATCH` | `/api/v1/secrets/{id}/metadata` | Replace KV labels in-place by UUID | `{"labels": {...}}` |
| `PUT` / `PATCH` | `/api/v1/secrets/{id}/expiry` | Set or clear `expires_at` in-place by UUID | `{"expires_at": null}` |
| `GET` | `/api/v1/secrets/{id}/yaml` | Export single-secret YAML (redacted by default) | `?unredact=true` |
| `POST` | `/api/v1/secrets/{id}/yaml` | Dry-run or apply single-secret YAML | `?dry_run=true`, JSON `{"yaml": "...", "dry_run": false}` or raw YAML body |
| `GET` | `/api/v1/secrets/{id}/versions` | List immutable version history | — |
| `GET` | `/api/v1/secrets/{id}/versions/{version}` | Audited decrypt of a specific version | — |
| `GET` | `/api/v1/secrets/{id}/versions/{version}/diff` | Diff two versions (masked by default) | `?target=<int>&reveal=true` |
| `POST` | `/api/v1/secrets/{id}/versions/{version}/restore` | Restore historical version as a new active version | `{"change_note": "Rollback"}` |

### Trash

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/v1/trash` | List soft-deleted directories and secrets |
| `POST` | `/api/v1/trash/{id}/restore` | Restore a soft-deleted node (and its subtree if directory) |
| `DELETE` | `/api/v1/trash/{id}` | Permanently purge a soft-deleted node |
| `DELETE` | `/api/v1/trash` | Permanently purge all accessible items in Trash |

### Platform, RBAC, Tokens, Audit & YAML

| Method | Path | Description | Key Params / Body |
| --- | --- | --- | --- |
| `GET` / `POST` | `/api/v1/secret-types` | List or create custom `SecretType` | `{"name", "display_name", "schema_spec"}` |
| `GET` | `/api/v1/secret-types/{id_or_name}` | Get `SecretType` by UUID or name | — |
| `PUT` / `DELETE` | `/api/v1/secret-types/{id}` | Update or delete custom `SecretType` by UUID | — |
| `GET` / `POST` | `/api/v1/roles` | List or upsert `ClusterRole`/`Role` | `{"name", "scope", "description", "rules"}` |
| `GET` / `PUT` / `DELETE` | `/api/v1/roles/{id}` | Get, update, or delete custom role by UUID | — |
| `GET` / `POST` | `/api/v1/role-bindings` | List or upsert `ClusterRoleBinding`/`RoleBinding` | `{"name", "role_name", "scope_path", "subjects"}` |
| `GET` / `PUT` / `DELETE` | `/api/v1/role-bindings/{id}` | Get, update, or delete binding by UUID | — |
| `GET` | `/api/v1/groups` | List synced OIDC groups and members | — |
| `GET` / `POST` | `/api/v1/machine-accounts` | List or create `MachineAccount` (returns one-time `token`) | `{"name", "description", "expires_days", "enabled"}` |
| `GET` / `PATCH` / `DELETE` | `/api/v1/machine-accounts/{id}` | Get, update `description`/`enabled`, or delete `MachineAccount` | — |
| `POST` | `/api/v1/machine-accounts/{id}/rotate` | Rotate `MachineAccount` token (returns new one-time `token`) | `{"expires_days": 365}` |
| `GET` / `POST` | `/api/v1/tokens` | List caller's own PATs (`?include_revoked=true`) or mint a new PAT | `{"name", "description", "expires_days": 90}` |
| `DELETE` | `/api/v1/tokens/{id}` | Revoke caller's own PAT | — |
| `GET` | `/api/v1/audit` | Query filtered/paginated audit logs or export CSV | `?action=&actor=&status=&path=&date_from=&date_to=&format=json\|csv&page=1&per_page=50` |
| `GET` | `/api/v1/yaml` | Export accessible configuration CRDs (never secret values) | `?format=json\|raw` (or `Accept: application/yaml`) |
| `POST` | `/api/v1/yaml` | Dry-run or apply multi-document `corvus.io/v1alpha1` YAML | `?dry_run=true`, JSON `{"yaml": "...", "dry_run": false}` or raw YAML body |
| `GET` / `PUT` / `PATCH` | `/api/v1/settings/platform` | Read or update runtime platform settings (branding, timeouts, banner, PAT TTL cap, audit retention) | `{"app_name": "Secret Server", "env_banner_text": "PRE-PROD"}` |
| `POST` | `/api/v1/settings/platform/reset` | Reset runtime platform settings to environment defaults | - |
| `GET` / `POST` | `/api/v1/eso/webhook` | ESO single-secret webhook (`MachineAccount` token only) | See [ESO Integration Guide](eso.md) |

---

## `curl` Automation Recipes

Set your base URL and token (using port `8088` for local dev):

```bash
export CORVUS_URL="http://127.0.0.1:8088"
export CORVUS_TOKEN="corvus_pat_<prefix>_<secret>"
```

### 1. Verify Identity & Effective Bindings

```bash
curl -fsS -H "Authorization: Bearer $CORVUS_TOKEN" \
  "$CORVUS_URL/api/v1/whoami" | jq .
```

### 2. Upsert a Secret with Auto-Created Parents, Labels & Expiry

```bash
curl -fsS -X PUT \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "secret_type": "account",
    "create_parents": true,
    "data": {"username": "app_ro", "password": "s3cr3t-value", "url": "postgres://db:5432/app"},
    "labels": {"env": "production", "corvus.io/tier": "gold"},
    "expires_at": "2027-06-01T00:00:00Z",
    "change_note": "Initial seed from CI"
  }' \
  "$CORVUS_URL/api/v1/secrets/by-path?path=/production/payments/db&create=true" | jq .
```

### 3. Audited Decrypt (Full Payload or Single Field)

```bash
# Full payload
curl -fsS -H "Authorization: Bearer $CORVUS_TOKEN" \
  "$CORVUS_URL/api/v1/secrets/by-path/value?path=/production/payments/db" | jq .data

# Single field at a specific version
curl -fsS -H "Authorization: Bearer $CORVUS_TOKEN" \
  "$CORVUS_URL/api/v1/secrets/by-path/value?path=/production/payments/db&field=password&version=1" | jq -r .value
```

### 4. Filter Secrets by Prefix and Label Selector

Selector syntax supports exact match (`k=v`), empty marker match (`marker=`), and key existence (`exists_key`):

```bash
curl -fsS -H "Authorization: Bearer $CORVUS_TOKEN" \
  "$CORVUS_URL/api/v1/secrets?prefix=/production&selector=env=production,corvus.io/tier=gold" | jq .
```

### 5. Update Labels In-Place (Without Creating a New Version)

```bash
curl -fsS -X PATCH \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"labels": {"env": "production", "corvus.io/tier": "platinum", "managed": ""}}' \
  "$CORVUS_URL/api/v1/secrets/by-path/metadata?path=/production/payments/db" | jq .
```

### 6. Dry-Run and Apply Multi-Document CRD YAML

```bash
# Dry-run raw YAML
curl -fsS -X POST \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/yaml" \
  --data-binary @rbac-bundle.yaml \
  "$CORVUS_URL/api/v1/yaml?dry_run=true" | jq .

# Apply raw YAML
curl -fsS -X POST \
  -H "Authorization: Bearer $CORVUS_TOKEN" \
  -H "Content-Type: application/yaml" \
  --data-binary @rbac-bundle.yaml \
  "$CORVUS_URL/api/v1/yaml" | jq .
```

### 7. Export Filtered Audit Logs as CSV

```bash
curl -fsS -H "Authorization: Bearer $CORVUS_TOKEN" \
  "$CORVUS_URL/api/v1/audit?action=reveal_secret&status=allow&date_from=2026-12-01&format=csv" \
  -o reveal-audit.csv
```
