<div align="center">

<img src="server/corvus/static/logo.svg" alt="Corvus logo" width="76" />

# Corvus

**Self-hosted secrets management built on PostgreSQL Row-Level Security and AES-256-GCM envelope encryption.**

[![Server CI](https://github.com/mhahl/corvus/actions/workflows/server-ci.yml/badge.svg)](https://github.com/mhahl/corvus/actions/workflows/server-ci.yml)
[![Server Image](https://github.com/mhahl/corvus/actions/workflows/server-image.yml/badge.svg)](https://github.com/mhahl/corvus/actions/workflows/server-image.yml)
[![CLI CI](https://github.com/mhahl/corvus/actions/workflows/cli-ci.yml/badge.svg)](https://github.com/mhahl/corvus/actions/workflows/cli-ci.yml)
[![Agent CI](https://github.com/mhahl/corvus/actions/workflows/agent-ci.yml/badge.svg)](https://github.com/mhahl/corvus/actions/workflows/agent-ci.yml)

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-0969DA?style=flat)](https://www.python.org/)
[![PostgreSQL 16](https://img.shields.io/badge/postgresql-16%20RLS-1F2328?style=flat)](https://www.postgresql.org/)
[![Packaging](https://img.shields.io/badge/packages-RPM%20%7C%20FreeBSD%20pkg%20%7C%20OCI-0969DA?style=flat)](https://github.com/mhahl/corvus/releases)
[![Container Registry](https://img.shields.io/badge/ghcr.io-mhahl%2Fcorvus-1F2328?style=flat)](https://github.com/mhahl/corvus/pkgs/container/corvus)
[![License: MIT](https://img.shields.io/badge/license-MIT-2DA44E?style=flat)](LICENSE)

[Features](#features) · [Components](#components) · [Architecture](#architecture) · [Quickstart](#quickstart) · [Documentation](#documentation)

</div>

---

Corvus stores, versions, and distributes credentials for humans, Kubernetes workloads, and Linux/FreeBSD hosts. Access policies are enforced directly inside PostgreSQL 16 using `FORCE ROW LEVEL SECURITY` rather than relying solely on application checks.

## Features

- **Database-Enforced Isolation:** Runtime queries execute as `corvus_app` (`NOBYPASSRLS`) with transaction-local identity and group claims. Migrations, key rotation, and pruning run under a separate `corvus_migrator` role.
- **Envelope Encryption & Versioning:** Every secret version is encrypted with a unique 256-bit DEK (AES-256-GCM) wrapped by a versioned master KEK, bound to its path, type, and version via AAD. Full version history, diffs, restore, and soft-delete Trash are built in.
- **Kubernetes-Style RBAC & CRDs:** Define `ClusterRole`, `Role`, `ClusterRoleBinding`, and `RoleBinding` with hierarchical directory inheritance (`ltree`), anti-escalation checks, and declarative YAML export/apply.
- **OIDC Web UI & Device-Flow CLI:** Runs behind `oauth2-proxy` (FreeIPA, Dex, Keycloak, Okta) with zero external CDNs, strict CSP, and a Python CLI (`corvus` / `corvus-cli`) supporting browser device-flow login.
- **Native ESO & Host Rotation:** Ships an External Secrets Operator webhook (`/api/v1/eso/webhook`) for Kubernetes and `corvus-agent` for escrow-first `root`/user password and SSH key rotation on RHEL, Fedora, and FreeBSD.
- **Typed Secrets & Immutable Audit:** Built-in and custom `SecretType` schemas, automatic X.509/SSH key inspection, label selectors, expiry alerts, and append-only audit logs with CSV/JSON export.

## Components

| Directory | Component | Summary |
| --- | --- | --- |
| **[`server/`](server/)** | Corvus Server & Web UI | Flask + Gunicorn API, Web UI, Alembic migrations, built-in RBAC seeds, and PostgreSQL RLS test suite |
| **[`cli/`](cli/)** | `corvus` / `corvus-cli` | Python CLI with full Web UI parity, OIDC device-flow login, shell completions, and man pages (RHEL 10 / Fedora RPM) |
| **[`agent/`](agent/)** | `corvus-agent` | Host password and SSH key rotator with zero-lockout escrow ordering and man pages (RHEL 9/10, Fedora RPM, FreeBSD pkg) |
| **[`deploy/`](deploy/)** | Deployment Manifests | Kubernetes Kustomize overlays (`dev` / `prod`) and Docker/Podman Compose assets |

## Architecture

```mermaid
flowchart LR
    Browser["Browser (OIDC)"] -->|"HTTPS"| Proxy["oauth2-proxy"]
    Proxy -->|"Web UI + /device"| Server["Corvus Server"]
    CLI["corvus-cli (PAT)"] -->|"REST API v1"| Server
    Agent["corvus-agent (MachineAccount)"] -->|"Escrow API"| Server
    ESO["External Secrets Operator"] -->|"ESO Webhook"| Server
    Server -->|"corvus_app (FORCE RLS)"| PG[("PostgreSQL 16 + ltree")]
```

## Quickstart

### 1. Run the Server Locally

Start PostgreSQL 16, a local OIDC provider, `oauth2-proxy`, and Corvus:

```bash
docker compose up --build
```

Open `http://localhost:4180` and sign in with any local dev account (`admin@corvus.local`, `dev@corvus.local`, or `auditor@corvus.local`). Direct API access is available at `http://127.0.0.1:8088`.

### 2. Sign In with `corvus-cli`

Install the RPM on Fedora or RHEL 10 (with EPEL 10 enabled for `python3-click`):

```bash
sudo dnf install -y ./corvus-cli-*.noarch.rpm

# Authenticate via browser OIDC device flow (or Web UI -> Copy login command)
corvus login --url https://secrets.example.com

# Navigate directories and manage secrets
corvus mkdir prod
corvus cd prod
corvus create db --type kv -f host=db.internal --prompt-field password
corvus ls
corvus get db --field password --copy
```

See `man corvus` or [cli/README.md](cli/README.md) for full CLI documentation.

### 3. Rotate Host Credentials with `corvus-agent`

```bash
sudo dnf install -y ./corvus-agent-*.noarch.rpm
sudo corvus-agent init-config --url https://secrets.example.com --token-file /root/ma.tok
sudo corvus-agent check-config
sudo systemctl enable --now corvus-agent.timer
```

See `man corvus-agent`, `man corvus-agent.toml`, or [agent/README.md](agent/README.md).

### 4. Deploy on Kubernetes

```bash
# Development (includes PostgreSQL 16 StatefulSet)
kubectl apply -k deploy/kustomize/overlays/dev

# Production (external or CloudNativePG PostgreSQL)
kubectl kustomize deploy/kustomize/overlays/prod
```

## Documentation

| Guide | Topics |
| --- | --- |
| **[Security Architecture](docs/security-architecture.md)** | Auth isolation, PostgreSQL `FORCE RLS`, AES-256-GCM crypto, Argon2id tokens, CSP, and audit logging |
| **[User & Admin Web UI Guide](docs/user-guide.md)** | Vault browsing, search, typed secrets, X.509/SSH inspection, versions, labels, expiry, Trash, and PATs |
| **[RBAC & Declarative YAML](docs/rbac-and-yaml.md)** | Roles, bindings, `ltree` inheritance, anti-escalation, and `corvus.io/v1alpha1` CRDs |
| **[REST API v1 Reference](docs/api.md)** | Bearer tokens, OpenAPI 3.1 (`/api/v1/openapi.json`), endpoint tables, and `curl` recipes |
| **[ESO Integration Guide](docs/eso.md)** | Webhook schema, `SecretStore` / `ExternalSecret` manifests, and troubleshooting |
| **[Deployment & Operations](docs/deployment-and-operations.md)** | Environment variables, PostgreSQL 16, `oauth2-proxy`, Kustomize, KEK rotation, and offboarding |
| **[Backup, Restore & DR](docs/disaster-recovery.md)** | Write-only encrypted snapshots (`corvus-maintain`), S3/CNPG PITR, M-of-N Shamir KEK escrow, granular extraction, and DR drills |
| **[Developer & Testing Guide](docs/development.md)** | Local stack, zero-CDN asset builds, PostgreSQL RLS test suite, and migrations |
| **[Contributing](CONTRIBUTING.md)** | Feature-branch/PR workflow, commit conventions, CI/CD matrix, and release tags |
| **[Corvus CLI](cli/README.md)** | Installation, OIDC device-flow login, command reference, and RPM builds |
| **[Corvus Agent](agent/README.md)** | Strictly push-only host password/SSH rotation, KVM-friendly passwords, and Linux/FreeBSD packaging |

## Server Maintenance CLI (`corvus-maintain`)

Run Day-2, KEK rotation, and DR operations under `corvus_migrator` via `corvus-maintain` (also aliased on `flask --app corvus:create_app`):

```bash
corvus-maintain migrate
corvus-maintain seed
corvus-maintain generate-kek --merge-env --output-format env
corvus-maintain kek-status
corvus-maintain rotate-keys --dry-run
corvus-maintain rotate-keys
corvus-maintain check-expiring --days 30 --fail-on-expired
corvus-maintain revoke-user --subject dev@corvus.local
corvus-maintain audit-prune --older-than-days 90
corvus-maintain backup -o /backups/ -o s3://corvus-backups/prod/
corvus-maintain dr-check
```

## License

Released under the [MIT License](LICENSE). See [THIRD_PARTY_LICENCES.md](THIRD_PARTY_LICENCES.md) for the full dependency licence inventory and compliance notes.
