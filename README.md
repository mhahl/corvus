# Corvus — PostgreSQL RLS Secrets Management Platform

Corvus is a security-first secrets management platform built with **Python (Flask)**, **PostgreSQL 16 Row-Level Security (`FORCE ROW LEVEL SECURITY`)**, **AES-256-GCM envelope encryption**, **Kubernetes-style RBAC & declarative CRDs**, **OIDC via `oauth2-proxy`**, **REST API v1**, **External Secrets Operator (ESO) webhook** support, **HTMX + `@alpinejs/csp`**, and **Sigaint Design System v3.0**.

---

## System Architecture

```mermaid
flowchart LR
    Browser["Browser (Human User)"] -->|"HTTPS"| Proxy["oauth2-proxy<br/>(OIDC + X-Corvus-Proxy-Secret)"]
    Proxy -->|"Web UI Plane"| App["Corvus (Flask / Gunicorn)"]
    CLI["CLI / CI (corvus_pat_...)"] -->|"REST API v1 Plane"| App
    ESO["External Secrets Operator<br/>(corvus_ma_...)"] -->|"ESO Webhook Plane"| App
    App -->|"corvus_app (NOBYPASSRLS)"| PG[("PostgreSQL 16<br/>FORCE RLS + ltree")]
    Ops["Admin CLI / Jobs<br/>(migrate, seed, rotate-keys)"] -->|"corvus_migrator (BYPASSRLS)"| PG
```

### Core Security Guarantees

- **PostgreSQL `FORCE ROW LEVEL SECURITY`:** Runtime requests connect as `corvus_app` (`NOSUPERUSER NOBYPASSRLS`) with transaction-local `app.subject_type`, `app.subject_id`, and `app.groups` (`set_config(..., true)`). Schema migrations, YAML seeding, key rotation, user offboarding, and audit pruning run exclusively under `corvus_migrator`.
- **AES-256-GCM Envelope Encryption:** Every immutable `SecretVersion` uses a fresh 256-bit DEK wrapped by a versioned Master KEK (`CORVUS_MASTER_KEY` / `CORVUS_MASTER_KEYS_JSON`), with AAD binding ciphertexts to `node_id:secret_type_id:version`.
- **Kubernetes-Style RBAC & Anti-Escalation:** Supports `ClusterRole`, `Role`, `ClusterRoleBinding`, and `RoleBinding` with `ltree` subtree inheritance, ancestor directory traversal visibility, and `escalate`/`bind` anti-escalation checks.
- **Three-Plane Auth Isolation:** Web UI accepts only verified `oauth2-proxy` headers + CSRF; `/api/v1/*` accepts Bearer PATs (`corvus_pat_...`, read/write) and MachineAccount tokens (`corvus_ma_...`, strictly read-only); `/api/v1/eso/webhook` accepts only `MachineAccount` tokens.
- **Zero-CDN Web Hardening & Immutable Audit:** Strict CSP (`script-src 'self'`), `Cache-Control: no-store, private`, and append-only `audit_logs` with structured JSON logging and token redaction.

---

## Monorepo Structure

```text
corvus/
├── server/     # Corvus Flask/PostgreSQL RLS secrets server, frontend assets, migrations, seeds, and tests
├── agent/      # corvus-agent host credential rotator (Linux & FreeBSD, RPM/pkg/tarball/pip)
├── deploy/     # Kubernetes Kustomize overlays (deploy/kustomize) and Compose/DB assets (deploy/compose)
├── docs/       # Architecture, Web UI, RBAC/YAML, REST API, ESO, and operations guides
└── scripts/    # Local dev stack and container test runners
```

---

## Local Quickstart

### Docker Compose

```bash
docker compose up --build
```

### Podman (`scripts/dev-stack.sh`)

```bash
podman build --build-arg INSTALL_DEV=true -t localhost/corvus:dev ./server
./scripts/dev-stack.sh up
```

Open **`http://localhost:4180`** and sign in via the local dev OIDC provider (`http://localhost:5556`) with any pre-configured account:

- `admin@corvus.local` (groups: `admins`, `platform` → seeded `cluster-admin`)
- `dev@corvus.local` (group: `developers`)
- `auditor@corvus.local` (group: `auditors`)

Direct API/ESO access is exposed on `http://127.0.0.1:8088` (for example `/api/v1/openapi.json`, `/api/v1/eso/webhook`, `/healthz`).

---

## Documentation Hub

Start with **[docs/README.md](docs/README.md)** or jump directly to a guide:

| Guide | What It Covers |
| --- | --- |
| **[Security Architecture](docs/security-architecture.md)** | Auth plane isolation, PostgreSQL `FORCE RLS`, AES-256-GCM envelope crypto, Argon2id tokens, CSP, and audit logging |
| **[User & Admin Web UI Guide](docs/user-guide.md)** | Vault tree, `Ctrl+K`/`⌘K` search, secret creation/reveal, `SecretType`s, X.509/SSH inspection, versions, labels, expiry, Trash, and Profile/PATs |
| **[RBAC & Declarative YAML/CRD Reference](docs/rbac-and-yaml.md)** | Roles, bindings, `ltree` inheritance, anti-escalation, `corvus.io/v1alpha1` CRDs, and single-secret YAML |
| **[REST API v1 Reference](docs/api.md)** | PAT & MachineAccount auth, OpenAPI 3.1 (`/api/v1/openapi.json`), endpoint tables, and `curl` recipes |
| **[ESO Integration Guide](docs/eso.md)** | `/api/v1/eso/webhook` schema, `SecretStore`, `ClusterSecretStore`, `ExternalSecret` manifests, and troubleshooting |
| **[Deployment & Operations Runbook](docs/deployment-and-operations.md)** | `CORVUS_*` env vars, PostgreSQL 16 & CloudNativePG, `oauth2-proxy`, Kustomize (`dev`/`prod`), KEK rotation, offboarding, and CLI |
| **[Developer & Testing Guide](docs/development.md)** | Local dev stack, zero-CDN frontend build (`server/`), `pytest` + `./scripts/run-tests.sh`, and migrations |
| **[Corvus Agent (`agent/`)](agent/README.md)** | Automated Linux/FreeBSD host credential & SSH key rotation with escrow-first Corvus sync |

---

## Quick Reference

### ESO Webhook Check

```bash
curl -fsS -H "Authorization: Bearer corvus_ma_<prefix>_<secret>" \
  "http://127.0.0.1:8088/api/v1/eso/webhook?path=/production/db-password"
```

### Kubernetes Deployment (Kustomize)

```bash
# Development (includes in-cluster PostgreSQL 16 StatefulSet)
kubectl apply -k deploy/kustomize/overlays/dev

# Production (assumes external/CloudNativePG PostgreSQL + managed Secrets)
kubectl kustomize deploy/kustomize/overlays/prod
```

### CLI Maintenance Commands (`corvus_migrator`)

```bash
flask --app corvus:create_app migrate
flask --app corvus:create_app seed
flask --app corvus:create_app rotate-keys
flask --app corvus:create_app check-expiring --days 30 --fail-on-expired
flask --app corvus:create_app revoke-user --subject dev@corvus.local
flask --app corvus:create_app audit-prune --older-than-days 90
```
