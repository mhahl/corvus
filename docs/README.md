# Corvus Documentation

Welcome to the Corvus documentation suite. Use the guides below based on your role or task.

## Guides by Audience

| Role / Goal | Recommended Reading |
| --- | --- |
| **Vault Users & Team Leads** | [User & Admin Web UI Guide](user-guide.md) → [RBAC & Declarative YAML](rbac-and-yaml.md) |
| **Security & Compliance Reviewers** | [Security Architecture & Controls](security-architecture.md) → [RBAC & Declarative YAML](rbac-and-yaml.md) |
| **API & CI/CD Integrators** | [REST API v1 Reference](api.md) → [RBAC & Declarative YAML](rbac-and-yaml.md) |
| **Kubernetes & ESO Operators** | [ESO Integration Guide](eso.md) → [Deployment & Operations Runbook](deployment-and-operations.md) → [Backup, Restore & DR Manual](disaster-recovery.md) |
| **Contributors & Developers** | [Developer & Testing Guide](development.md) → [Security Architecture & Controls](security-architecture.md) |

## Complete Document Index

- **[Security Architecture & Controls](security-architecture.md)** — Three-plane authentication isolation, PostgreSQL 16 `FORCE ROW LEVEL SECURITY`, dual DB roles, AES-256-GCM envelope encryption, Argon2id token hashing, CSP/HTTP headers, and immutable audit logging.
- **[User & Admin Web UI Guide](user-guide.md)** — Navigation, `Ctrl+K`/`⌘K` Quick Search, creating & revealing secrets, built-in & custom `SecretType`s, automatic X.509/SSH inspection, version history/diffs, KV metadata labels, expiry tracking, Trash, and Profile/PAT management.
- **[RBAC & Declarative YAML/CRD Reference](rbac-and-yaml.md)** — `ClusterRole`, `Role`, `ClusterRoleBinding`, `RoleBinding`, `ltree` inheritance, built-in role matrix, anti-escalation rules, `corvus.io/v1alpha1` multi-doc CRDs, and single-secret YAML editing.
- **[REST API v1 Reference](api.md)** — Bearer authentication (`corvus_pat_...` vs read-only `corvus_ma_...`), OpenAPI 3.1.0 discovery (`/api/v1/openapi.json`), complete endpoint tables, and `curl` recipes.
- **[External Secrets Operator (ESO) Integration](eso.md)** — `/api/v1/eso/webhook` security model, response schema, Kubernetes `SecretStore` / `ClusterSecretStore` / `ExternalSecret` manifests, token rotation, and troubleshooting.
- **[Deployment & Operations Runbook](deployment-and-operations.md)** — All `CORVUS_*` environment variables, PostgreSQL 16 & CloudNativePG setup, production `oauth2-proxy` configuration, Kustomize overlays (`dev` / `prod`), Master KEK rotation, user offboarding, expiry alerting, and audit pruning.
- **[Backup, Restore & Disaster Recovery (DR) Manual](disaster-recovery.md)** — Write-only X25519 encrypted snapshots (`corvus-maintain`), multi-destination S3 & CloudNativePG PITR, offline Master KEK escrow (passphrase kits & M-of-N Shamir's Secret Sharing), granular secret extraction, IdP-down break-glass PATs, full site recovery runbooks, and automated DR drills.
- **[Developer & Testing Guide](development.md)** — Local Docker Compose & Podman dev stack, dev OIDC accounts, zero-CDN frontend build, `pytest` + PostgreSQL RLS test execution, and Alembic migration rules.
- **[Corvus CLI](../cli/README.md)**: Python CLI (`corvus` / `corvus-cli`) with OIDC device-flow login, full Web UI parity, and RHEL 10/Fedora RPM packaging (`cli/`).
- **[Corvus Agent](../agent/README.md)** — Host credential and SSH key rotator for Linux and FreeBSD (`agent/`).
