# Security Architecture & Controls

Corvus enforces defense-in-depth across three layers: **isolated authentication planes**, **PostgreSQL 16 `FORCE ROW LEVEL SECURITY`**, and **per-version AES-256-GCM envelope encryption**, backed by **Argon2id token hashing**, **strict HTTP security headers**, and an **append-only audit trail**.

---

## Three-Plane Authentication Isolation

Every entry point into Corvus accepts only the credential type designed for its plane. Credentials from one plane are never accepted on another.

```mermaid
flowchart LR
    Browser["Human Browser<br/>(OIDC Session)"] -->|"HTTPS"| Proxy["oauth2-proxy<br/>(Validates OIDC + Injects Headers)"]
    Proxy -->|"X-Corvus-Proxy-Secret<br/>+ X-Forwarded-* + CSRF"| Web["Web UI Plane<br/>(/* routes)"]

    CLI["CLI / CI / Automation"] -->|"Authorization: Bearer corvus_pat_..."| Api["REST API v1 Plane<br/>(/api/v1/*)"]
    Agent["MachineAccount Client<br/>(ESO PushSecret / corvus-agent)"] -->|"Authorization: Bearer corvus_ma_..."| Api

    ESO["External Secrets Operator<br/>(ExternalSecret Pull)"] -->|"Authorization: Bearer corvus_ma_..."| Webhook["ESO Webhook Plane<br/>(/api/v1/eso/webhook)"]

    Web -->|"rls_session(user)"| PG[("PostgreSQL 16<br/>FORCE RLS (corvus_app)")]
    Api -->|"rls_session(user | machine_account)"| PG
    Webhook -->|"rls_session(machine_account)"| PG
```

| Plane | Routes | Accepted Credentials | Rejected Credentials | Write Access |
| --- | --- | --- | --- | --- |
| **Web UI** | `/*` (non-`/api/v1/`) | `oauth2-proxy` headers (`X-Forwarded-Email`, `X-Forwarded-User`, `X-Forwarded-Preferred-Username`, `X-Forwarded-Groups`) + constant-time `X-Corvus-Proxy-Secret` + CSRF token (`X-CSRFToken` / `_csrf_token`) | Bearer tokens, unauthenticated headers without valid proxy secret | Governed by user/group RBAC |
| **REST API v1** | `/api/v1/*` (except `/api/v1/openapi.json` & `/api/v1/eso/webhook`) | `Authorization: Bearer corvus_pat_<8hex>_<secret>` (User PAT) or `corvus_ma_<8hex>_<secret>` (MachineAccount) | Session cookies, `oauth2-proxy` headers | **PATs:** governed by user/group RBAC. **MachineAccounts:** RBAC-governed vault reads/writes/soft-deletes only; `403` on Trash, purge, PATs, YAML, and admin/RBAC mutations |
| **ESO Webhook** | `/api/v1/eso/webhook` | `Authorization: Bearer corvus_ma_<8hex>_<secret>` (MachineAccount only) | Session cookies, `oauth2-proxy` headers, User PATs (`401`) | Strictly read-only (`GET`/`POST` fetch only; use `/api/v1/secrets/by-path` for `PushSecret`) |
| **Internal Metrics** | `:9090` `GET /metrics` (dedicated port) | NetworkPolicy (`corvus.io/metrics-scraper: "true"`) + optional constant-time `Authorization: Bearer <CORVUS_METRICS_TOKEN>` | All `:8080` Web/API/ESO credentials; non-`/metrics` paths (`404`); mutating methods (`405`) | Strictly read-only Prometheus/OpenMetrics exposition |

### OIDC Identity Sync

On Web UI requests, `sync_oidc_identity_if_needed()` persists the verified user and their `X-Forwarded-Groups` into `oidc_users`, `oidc_groups`, and `oidc_group_memberships` via `app.sync_oidc_identity(...)`, debounced every `300` seconds per Flask session. When a User PAT authenticates on `/api/v1/*`, `app.lookup_pat_for_auth` hydrates the user's live synced groups from `oidc_group_memberships` so group-based RBAC bindings apply identically to API calls.

---

## PostgreSQL 16 `FORCE ROW LEVEL SECURITY`

### Dual Database Roles

Corvus separates runtime database privileges from schema/maintenance privileges at the PostgreSQL role level (`deploy/compose/init-db.sql`):

| Role | PostgreSQL Attributes | Purpose |
| --- | --- | --- |
| `corvus_app` | `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` | Exclusively used by the Flask/Gunicorn runtime. Subject to `FORCE ROW LEVEL SECURITY` on every table. Has column-level `SELECT` on `machine_accounts` and `personal_access_tokens` that **omits `token_hash`**. |
| `corvus_migrator` | `BYPASSRLS` | Exclusively used for Alembic migrations, built-in YAML seeding, Master KEK rotation (`rotate-keys`), user offboarding (`revoke-user`), expiry checks (`check-expiring`), and audit log pruning (`audit-prune`). |

### Transaction-Local RLS Context

Every database request opens an explicit transaction via `rls_session()` (`corvus/db/rls.py`) and binds three transaction-local PostgreSQL settings using parameterized `set_config(..., true)`:

- `app.subject_type`: `'user'` or `'machine_account'`
- `app.subject_id`: user email/subject or `MachineAccount.name`
- `app.groups`: JSON array of group names (always `'[]'` for `machine_account`)

Because `set_config(..., true)` is transaction-local, pooled connections never leak identity context across requests. All RLS policies evaluate `current_setting(..., true)` fail-closed when unset.

### RBAC & `ltree` Policy Evaluation

```mermaid
flowchart TD
    Query["SQL Query on nodes / secrets / secret_versions / admin tables"] --> RLS["PostgreSQL FORCE RLS Policy"]
    RLS -->|"Trash / Purge / PAT / Admin / RBAC write?"| MA{"subject_type == 'machine_account'?"}
    MA -->|"Yes"| Deny["Hard-Denied by RLS"]
    MA -->|"No, or Active Vault Op"| Perm["app.has_permission(node.ancestor_ltree, resource, verb)"]
    Perm --> Match["Match role_bindings where<br/>(scope_ltree IS NULL OR scope_ltree @> node.ancestor_ltree)<br/>AND app.subject_matches_binding(subjects)<br/>AND app.role_allows(role.rules, resource, verb)"]
    Match -->|"Directory tree listing"| Ancestor["nodes_select_active also allows<br/>app.has_descendant_permission(ancestor_ltree)<br/>for ancestor traversal visibility"]
```

### RLS Policy Summary Across All 14 Tables

| Table | `SELECT` Policy | `INSERT` / `UPDATE` / `DELETE` Policy |
| --- | --- | --- |
| `nodes` | Active nodes: `has_permission(ancestor_ltree, resource, get\|list\|read_secret_value)` or `has_descendant_permission(ancestor_ltree)` on directories. Deleted nodes: `subject_type <> 'machine_account'` and `delete\|restore\|purge`. | Active `INSERT`, `UPDATE`, and soft-delete (`nodes_soft_delete`): governed by `has_permission(ancestor_ltree, resource, create\|update\|delete)` for both users and `machine_account`s. Trash `restore` and permanent `purge` (`DELETE`): strictly blocked for `machine_account`. |
| `secrets` | Active secrets: `get\|list\|read_secret_value`. Deleted secrets: `subject_type <> 'machine_account'` and `restore\|purge`. | `INSERT` (`create`) and `UPDATE` (`update`): governed by `has_permission()` on active parent node. Permanent `DELETE` (`purge`): strictly blocked for `machine_account`. |
| `secret_versions` | Requires `secrets:read_secret_value` on active node (or `restore\|purge` for non-`machine_account` on deleted node). | `INSERT` requires `create\|update` on active node; `UPDATE` blocked by immutability trigger (`corvus_migrator` + `app.kek_rewrap = 'on'` for `wrapped_dek`/`key_version` only); `DELETE` (`purge`) strictly blocked for `machine_account`. |
| `secret_types` | Readable by all authenticated principals. | Strictly blocked for `machine_account`. Requires `secretTypes:create\|update\|delete`; built-in types cannot be deleted. |
| `roles` | Readable by all authenticated principals. | Strictly blocked for `machine_account`. Requires `roles:create\|update\|delete`; built-in roles cannot be updated or deleted. |
| `role_bindings` | Cluster-wide (`scope_ltree IS NULL`) or directory-scoped (`roleBindings:get\|list` or `has_descendant_permission`). | Strictly blocked for `machine_account`. Requires `roleBindings:create\|update\|delete` at `scope_ltree`. |
| `machine_accounts` | Requires `machineAccounts:get\|list` (column-level grant omits `token_hash`). | Strictly blocked for `machine_account`. Requires `machineAccounts:create\|update\|delete`. |
| `personal_access_tokens` | Strictly self-only: `subject_type = 'user'` AND `user_subject_id = app.subject_id` (column-level grant omits `token_hash`). | Strictly self-only for `subject_type = 'user'`; `expires_at` is `NOT NULL`. |
| `audit_logs` | Requires `auditLogs:list` or `auditLogs:view_audit`. | Direct `INSERT`/`UPDATE`/`DELETE` blocked for `corvus_app`; writes go through `app.write_audit_log(...)` and trigger `trg_audit_logs_protect` blocks mutations unless `app.audit_prune = 'on'`. |
| `oidc_users`, `oidc_groups`, `oidc_group_memberships` | Visible to authenticated users sharing a group or holding `roles`/`roleBindings` permissions. | Managed exclusively via `app.sync_oidc_identity(...)`. |
| `platform_settings` | Readable by all authenticated principals (non-sensitive runtime UI/policy overrides). | Strictly blocked for `machine_account`. Requires `subject_type = 'user'` AND `roles:update`. |
| `cli_device_codes` | Zero direct table privileges for `corvus_app`; `FORCE ROW LEVEL SECURITY` enabled. | Managed exclusively via scoped `SECURITY DEFINER` helpers (`app.create_cli_device_code`, `app.lookup_cli_device_by_user_code`, `app.approve_cli_device_code`, `app.deny_cli_device_code`, `app.poll_cli_device_code`). |

### Triggers & Narrow `SECURITY DEFINER` Helpers

All `SECURITY DEFINER` functions run with `SET search_path = public, pg_temp` and perform narrow, single-purpose checks:

- **Immutability triggers:** `trg_secret_versions_immutable` remains enabled at all times and blocks `UPDATE` on `secret_versions` unless `current_user = 'corvus_migrator'` AND transaction-local `app.kek_rewrap = 'on'` AND all immutable columns (`id`, `node_id`, `version`, `encrypted_payload`, `change_note`, `created_by`, `created_at`) remain identical — allowing `corvus-maintain rotate-keys` to re-wrap `wrapped_dek` and `key_version` without ever relaxing payload immutability. `trg_audit_logs_protect` blocks `UPDATE` and `DELETE` on `audit_logs` unless `app.audit_prune = 'on'`.
- **Read-only platform stats helpers:** `app.get_platform_encryption_stats(active_ver)` and `app.get_kek_version_distribution()` expose aggregate key-version counts (never ciphertexts or raw keys) to admin/audit roles on `/settings#platform`. `app.get_prometheus_vault_metrics(active_ver, default_warning_days, default_retention_days)` (`REVOKE ALL FROM PUBLIC`, `GRANT EXECUTE TO corvus_app`) exposes strictly aggregate counts, per-KEK version counts, and indexed audit retention timestamps to Corvus's dedicated `:9090` Prometheus collector without ever returning secret values, ciphertexts, paths, names, user identifiers, or tokens.
- **Tree & binding sync triggers:** `trg_nodes_sync_descendants` cascades `full_path` and `ancestor_ltree` updates on directory rename/move; `trg_role_bindings_sync_ltree` keeps `role_bindings.scope_ltree` synchronized with `nodes.ancestor_ltree`.
- **Auth lookup helpers:** `app.lookup_pat_for_auth(prefix)` and `app.lookup_machine_account_for_auth(prefix)` return only the single matching row's verification metadata so `corvus_app` never needs `SELECT` on `token_hash`.
- **Debounced timestamps & dedupe:** `app.record_node_access`, `app.touch_machine_account_last_used`, and `app.touch_pat_last_used` throttle `last_accessed_at` / `last_used_at` writes to at most once per 60 seconds. `app.should_log_eso_fetch` deduplicates identical `eso_fetch` `"allow"` records within `CORVUS_ESO_AUDIT_DEDUPE_SECONDS`.
- **Global uniqueness check:** `app.role_binding_name_exists(name)` checks `role_bindings.name` across all scopes before insert.

---

## AES-256-GCM Envelope Encryption

Every `SecretVersion` row is encrypted in application memory (`corvus/crypto/envelope.py`) before hitting PostgreSQL:

```mermaid
flowchart LR
    Plain["Secret JSON Payload"] -->|"AES-256-GCM<br/>96-bit nonce + AAD:<br/>corvus:v1:{node_id}:{type_id}:{ver}"| EncPayload["encrypted_payload<br/>(nonce || ciphertext || tag)"]
    DEK["Fresh 256-bit DEK<br/>(os.urandom(32))"] --> Plain
    DEK -->|"AES-256-GCM<br/>96-bit nonce + AAD:<br/>corvus:dek:v1:{node_id}:{key_ver}"| WrappedDEK["wrapped_dek<br/>(nonce || ciphertext || tag)"]
    KEK["Active Master KEK<br/>(CORVUS_MASTER_KEYS_JSON /<br/>CORVUS_MASTER_KEY)"] --> WrappedDEK
```

- **Unique DEK per version:** Rotating or updating a secret generates a brand-new 32-byte (`256`-bit) DEK and two fresh 12-byte (`96`-bit) nonces (`NONCE_SIZE = 12`).
- **Cryptographic context binding (AAD):**
  - Payload AAD: `corvus:v1:<node_id>:<secret_type_id>:<version>` prevents ciphertext swapping across secrets, types, or versions.
  - DEK AAD: `corvus:dek:v1:<node_id>:<key_version>` prevents wrapped-DEK transplantation across secrets or key versions.
- **Versioned Master KEK rotation:** `EnvelopeCrypto` loads all configured KEK versions (`CORVUS_MASTER_KEYS_JSON` + `CORVUS_ACTIVE_KEY_VERSION`, or single `CORVUS_MASTER_KEY` as `v1`). `rewrap_dek()` decrypts each `wrapped_dek` with its old KEK and re-wraps it under the active KEK without decrypting or modifying `encrypted_payload`.

---

## Token Cryptography & Caching

- **Format:**
  - Personal Access Tokens: `corvus_pat_<8-hex-prefix>_<urlsafe-32-bytes>` (mandatory expiry `1`–`365` days, default `90` days).
  - MachineAccount Tokens: `corvus_ma_<8-hex-prefix>_<urlsafe-32-bytes>` (optional expiry `1`–`3650` days).
- **Argon2id Hashing:** Both token classes are hashed with `argon2-cffi` (`time_cost=2`, `memory_cost=65536` KiB, `parallelism=1`). Only the 8-hex-character `token_prefix` and Argon2id hash are persisted.
- **MachineAccount Verification Cache:** `corvus/auth/machine_token.py` caches successful Argon2id verifications in-process for `60` seconds (max `512` entries), keyed by `(prefix, sha256(raw_token))` and bound via constant-time `hmac.compare_digest` to the exact `stored_hash` returned by the live database lookup. Because PostgreSQL is always queried first for `enabled`, `expires_at`, and `token_hash`, disabling, expiring, or rotating a MachineAccount takes effect immediately with zero staleness.

---

## Web Hardening & Immutable Audit Logging

### HTTP Security Headers (`corvus/security/headers.py`)

Every response includes:

- `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- Dynamic routes (all non-`/static/` responses): `Cache-Control: no-store, no-cache, must-revalidate, private` and `Pragma: no-cache`
- Session cookies: `HttpOnly=True`, `SameSite=Lax`, and `Secure=True` by default (`CORVUS_CSRF_COOKIE_SECURE`).
- **Zero external CDNs:** Tailwind CSS v4, DaisyUI v5, HTMX, `@alpinejs/csp`, and CodeMirror 6 are compiled and vendored locally into `server/corvus/static/`.

### Immutable Audit Logging & Redaction (`corvus/audit/logger.py`)

- Every security-relevant action (secret reveals, mutations, YAML dry-run/apply, RBAC changes, token mint/revoke/rotate, auth failures, and ESO fetches) is written to `audit_logs` in an independent transaction via `app.write_audit_log(...)` **and** emitted as structured JSON to stdout via `structlog`.
- `redact_sensitive_dict()` recursively redacts keys matching `(password|passwd|secret|private_key|passphrase|token|authorization|proxy_secret|dek|kek|cookie)` (except explicit safe keys: `token_prefix`, `secret_type`, `secret_type_id`, `preserved_secret_fields`) and scrubs any inline `corvus_(ma|pat)_*` token strings.
- On `/api/v1/eso/webhook`, repeated identical `eso_fetch` `"allow"` database records for the same `(machine_account, secret_id, version, source_ip)` are deduplicated within `CORVUS_ESO_AUDIT_DEDUPE_SECONDS` (default `300`, `0` disables deduplication); denials and version/IP changes are always logged immediately.

### Isolated Observability Plane (`:9090` Prometheus Metrics)

- **Port & network separation:** Metrics are served strictly on the dedicated internal `:9090` port (`CORVUS_METRICS_BIND`) from the Gunicorn master process and are never mounted on `:8080` or proxied through `oauth2-proxy`. Kubernetes `NetworkPolicy` isolates `:9090` to namespaces labeled `corvus.io/metrics-scraper: "true"`, preventing Prometheus scrapers from reaching `:8080` API/Web routes.
- **Zero secret or PII leakage in labels:** All Prometheus metric labels are strictly bounded to allowlisted constants or Flask URL rule templates (e.g. `/api/v1/secrets/<uuid:node_id>/value`, `unmatched`). Raw request paths, secret names/values, UUIDs, actor IDs, source IPs, and token prefixes are never emitted as metric labels.
- **Safe auth-failure handling:** When `CORVUS_METRICS_TOKEN` is configured, invalid Bearer attempts on `:9090` are rejected in constant time (`hmac.compare_digest`), logged to structured stdout JSON (with `CORVUS_METRICS_TOKEN` redacted/excluded), and counted in `corvus_metrics_scrapes_total{status="401"}` without writing to PostgreSQL `audit_logs` (preventing unauthenticated DB write amplification).
