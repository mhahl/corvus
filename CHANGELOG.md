# Changelog

All notable changes to Corvus are documented in this file.

## [Unreleased]

### Added
- **Corvus Server (`server/`):**
  - PostgreSQL 16 `FORCE ROW LEVEL SECURITY` vault with `ltree` hierarchical directory inheritance and dual DB roles (`corvus_app` / `corvus_migrator`).
  - AES-256-GCM per-version envelope encryption with AAD binding, version history, diffs, restore, soft-delete Trash, KV metadata labels, and expiry tracking.
  - Built-in and custom `SecretType` schemas (`kv`, `text`, `account`, `certificate`, `ssh-key`) with automatic X.509 and OpenSSH inspection.
  - Kubernetes-style RBAC (`ClusterRole`, `Role`, `ClusterRoleBinding`, `RoleBinding`), anti-escalation checks, and declarative `corvus.io/v1alpha1` YAML export/apply.
  - OIDC Web UI behind `oauth2-proxy`, zero-CDN frontend assets, strict CSP, editable runtime platform settings, environment classification banner, and duplicate secret action.
  - REST API v1 with OpenAPI 3.1 (`/api/v1/openapi.json`), External Secrets Operator webhook (`/api/v1/eso/webhook`), OIDC CLI device-flow approval (`/device` + `/api/v1/auth/device*`), and OpenShift-style Copy login command (`/cli-login`).
- **Corvus CLI (`cli/`):**
  - `corvus` / `corvus-cli` Python client with POSIX-style stateful navigation (`pwd`, `cd`, `cd ..`, `cd -`, unified `ls`, `tree`, `mkdir`), relative secret commands (`get`, `set`, `create`, `edit`, `cp`, `mv`, `rm`), and `corvus adm` admin command group.
  - OIDC browser device-flow login, `0600` symlink-checked credential storage, optional Linux Secret Service (`secret-tool`) keyring support, and server-side PAT revocation on `logout`.
  - RHEL 10 and Fedora `noarch` RPM packaging with bash/zsh/fish completions, `corvus(1)` / `corvus-cli(1)` man pages, and local build Makefiles.
- **Corvus Agent (`agent/`):**
  - Automated host password and SSH key rotation (`push` escrow-first and `pull` sync modes) for RHEL 9/10, Fedora, and FreeBSD.
  - Least-privilege `corvus-agent` `MachineAccount` RBAC preflight (`check-config`), systemd timer/service units, FreeBSD `rc.d` service, `corvus-agent(8)` / `corvus-agent.toml(5)` man pages, RPM and FreeBSD `.pkg` builds.
- **Deployment & CI (`deploy/`, `.github/workflows/`):**
  - Docker/Podman local dev stack, Kubernetes Kustomize `base`/`dev`/`prod` overlays, and GitHub Actions workflows for Server CI (`ruff` + PostgreSQL RLS `pytest`), multi-arch Server Container Image (on release tags), CLI CI/RPMs, and Agent CI/RPMs/FreeBSD `.pkg`.
