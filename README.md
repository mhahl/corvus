# Corvus — PostgreSQL RLS Secrets Management Platform

Corvus is a security-first secrets management platform built with **Python (Flask)**, **PostgreSQL 16 Row-Level Security (RLS)**, **AES-256-GCM envelope encryption**, **Kubernetes-style RBAC & CRD YAML**, **OIDC via `oauth2-proxy`**, **External Secrets Operator (ESO) webhook** support, **HTMX + `@alpinejs/csp`**, and **Sigaint Design System v3.0**.

## Key Security Architecture

- **PostgreSQL `FORCE ROW LEVEL SECURITY`**: The web/API runtime connects as `corvus_app` (`NOSUPERUSER NOBYPASSRLS`), while migrations, YAML seeding, key rotation, user offboarding, and audit pruning run exclusively under `corvus_migrator`. Every request binds transaction-local `app.subject_type`, `app.subject_id`, and `app.groups` via `set_config(..., true)`.
- **Envelope Encryption (AES-256-GCM)**: Each immutable `secret_versions` row uses a fresh 256-bit DEK wrapped by a versioned Master KEK (`CORVUS_MASTER_KEY` / `CORVUS_MASTER_KEYS_JSON`), with AAD binding ciphertexts to `node_id:secret_type_id:version`.
- **Kubernetes-Style RBAC + Anti-Escalation**: Supports `ClusterRole`, `Role`, `ClusterRoleBinding`, and `RoleBinding` with subtree inheritance (`ltree`), ancestor directory traversal visibility, and anti-escalation (`escalate`/`bind` verbs).
- **Strict Auth Plane Separation & Hardening**:
  - **Web UI**: Accepts **only** `oauth2-proxy` OIDC headers verified with `X-Corvus-Proxy-Secret` + CSRF token.
  - **REST API v1 (`/api/v1/*`)**: Accepts Bearer **Personal Access Tokens** (`corvus_pat_<prefix>_<secret>`, self-only, mandatory 1–365 day expiry) for read/write automation per user/group RBAC, and **MachineAccount tokens** (`corvus_ma_<prefix>_<secret>`) strictly for read-only `GET` access.
  - **ESO Webhook (`/api/v1/eso/webhook`)**: Accepts **only** read-only Argon2id-hashed `MachineAccount` Bearer tokens (`corvus_ma_<prefix>_<secret>`) for single-secret fetches (`?path=` or `?id=`).
  - Zero external CDNs, strict CSP (`script-src 'self'` with `@alpinejs/csp`), `Cache-Control: no-store, private`, and append-only `audit_logs`.

## Local Quickstart (Dev OIDC + `oauth2-proxy`)

```bash
./scripts/dev-stack.sh up
# or: docker compose up --build
```

Open `http://localhost:4180` and log in via the local dev OIDC provider (`docker/dev_oidc.py`) using any pre-configured account:

- `admin@corvus.local` (group: `admins` → seeded `cluster-admin`)
- `dev@corvus.local` (group: `developers`)
- `auditor@corvus.local` (group: `auditors`)

## External Secrets Operator (ESO) Integration

See **[docs/eso.md](docs/eso.md)** for complete Kubernetes `Secret`, `SecretStore`, `ClusterSecretStore`, and `ExternalSecret` examples.

Quick webhook check:

```bash
# Single secret (with optional &version=<int>)
curl -fsS -H "Authorization: Bearer corvus_ma_<prefix>_<secret>" \
  "http://localhost:8088/api/v1/eso/webhook?path=/production/db-password"
```

Repeated identical `eso_fetch` `"allow"` audit records are deduplicated per `(machine_account, secret, version, ip)` within `CORVUS_ESO_AUDIT_DEDUPE_SECONDS` (default `300`; set `0` to log every poll).

## Kubernetes Deployment (Kustomize)

- **Development (includes in-cluster PostgreSQL 16 StatefulSet)**:
  ```bash
  kubectl apply -k deploy/kustomize/overlays/dev
  ```
- **Production (assumes external/CloudNativePG PostgreSQL + managed Secrets)**:
  ```bash
  kubectl kustomize deploy/kustomize/overlays/prod
  ```

## CLI Maintenance Commands (Run under `corvus_migrator`)

```bash
flask --app corvus:create_app migrate
flask --app corvus:create_app seed
flask --app corvus:create_app rotate-keys
flask --app corvus:create_app check-expiring --days 30 --fail-on-expired
flask --app corvus:create_app revoke-user --subject dev@corvus.local
flask --app corvus:create_app audit-prune --older-than-days 90
```
