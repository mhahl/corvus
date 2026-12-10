# Corvus — PostgreSQL RLS Secrets Management Platform

Corvus is a security-first secrets management platform built with **Python (Flask)**, **PostgreSQL 16 Row-Level Security (RLS)**, **AES-256-GCM envelope encryption**, **Kubernetes-style RBAC & CRD YAML**, **OIDC via `oauth2-proxy`**, **External Secrets Operator (ESO) webhook** support, **HTMX + `@alpinejs/csp`**, and **Sigaint Design System v3.0**.

## Key Security Architecture

- **PostgreSQL `FORCE ROW LEVEL SECURITY`**: The web/API runtime connects as `corvus_app` (`NOSUPERUSER NOBYPASSRLS`), while migrations, YAML seeding, key rotation, and audit pruning run exclusively under `corvus_migrator`. Every request binds transaction-local `app.subject_type`, `app.subject_id`, and `app.groups` via `set_config(..., true)`.
- **Envelope Encryption (AES-256-GCM)**: Each immutable `secret_versions` row uses a fresh 256-bit DEK wrapped by a versioned Master KEK (`CORVUS_MASTER_KEY` / `CORVUS_MASTER_KEYS_JSON`), with AAD binding ciphertexts to `node_id:secret_type_id:version`.
- **Kubernetes-Style RBAC + Anti-Escalation**: Supports `ClusterRole`, `Role`, `ClusterRoleBinding`, and `RoleBinding` with subtree inheritance (`ltree`), ancestor directory traversal visibility, and anti-escalation (`escalate`/`bind` verbs).
- **Strict Auth Plane Separation & Hardening**:
  - Web UI accepts **only** `oauth2-proxy` OIDC headers verified with `X-Corvus-Proxy-Secret` + CSRF token.
  - `/api/v1/eso/webhook` accepts **only** Argon2id-hashed `MachineAccount` Bearer tokens (`corvus_ma_<prefix>_<secret>`).
  - Zero external CDNs, strict CSP (`script-src 'self'` with `@alpinejs/csp`), `Cache-Control: no-store, private`, and append-only `audit_logs`.

## Local Quickstart (Docker Compose + Dex OIDC)

```bash
docker compose up --build
```

Open `http://localhost:4180` and log in via Dex using any of the pre-configured dev accounts (password: `password`):

- `admin@corvus.local` (group: `admins` → seeded `cluster-admin`)
- `dev@corvus.local` (group: `developers`)
- `auditor@corvus.local` (group: `auditors`)

### Testing the External Secrets Operator (ESO) Webhook

1. Create a MachineAccount in the UI (e.g., `eso-prod`) and copy its one-time Bearer token.
2. Bind the built-in `eso-reader` ClusterRole to `MachineAccount:eso-prod` on a directory (e.g., `/production`).
3. Query a single secret or directory prefix:

```bash
# Single secret
curl -H "Authorization: Bearer corvus_ma_<prefix>_<secret>" \
  "http://localhost:8080/api/v1/eso/webhook?path=/production/db-password"

# Directory bulk fetch
curl -H "Authorization: Bearer corvus_ma_<prefix>_<secret>" \
  "http://localhost:8080/api/v1/eso/webhook?prefix=/production/"
```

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
flask --app corvus:create_app audit-prune --older-than-days 90
```
