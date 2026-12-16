# Changelog

All notable changes to Corvus are documented in this file.

## [Unreleased]

## [1.0.0] - 2026-12-17

### Added
- **Corvus Server (`server/`):**
  - PostgreSQL 16 `FORCE ROW LEVEL SECURITY` vault with `ltree` hierarchical directory inheritance and dual DB roles (`corvus_app` / `corvus_migrator`).
  - AES-256-GCM per-version envelope encryption with AAD binding, version history, diffs, restore, soft-delete Trash, KV metadata labels, and expiry tracking.
  - Built-in and custom `SecretType` schemas (`kv`, `text`, `account`, `certificate`, `ssh-key`) with automatic X.509 and OpenSSH inspection.
  - Kubernetes-style RBAC (`ClusterRole`, `Role`, `ClusterRoleBinding`, `RoleBinding`), anti-escalation checks, and declarative `corvus.io/v1alpha1` YAML export/apply.
  - OIDC Web UI behind `oauth2-proxy`, zero-CDN frontend assets, strict CSP, editable runtime platform settings, environment classification banner, and duplicate secret action.
  - REST API v1 with OpenAPI 3.1 (`/api/v1/openapi.json`), External Secrets Operator webhook (`/api/v1/eso/webhook`), OIDC CLI device-flow approval (`/device` + `/api/v1/auth/device*`), and OpenShift-style Copy login command (`/cli-login`).
  - Read-only Crypto & DR observability on `/settings#platform` (per-KEK version breakdown, non-secret `sha256:...` key fingerprints, missing/retirable KEK alerts, collapsible `corvus-maintain` CLI reference, and latest `rotate_keys`/`backup_create`/`backup_restore` audit timestamps) backed by migration `0014_kek_observability_guard`.
- **Server Maintenance & Disaster Recovery (`corvus-maintain`):**
  - Unified 19-command `corvus-maintain` CLI (`server/corvus/maintain/`, aliased on `flask --app corvus:create_app`) running with minimal per-command env vars so Day-2 jobs (`migrate`, `seed`, `backup`, `audit-prune`) never mount `CORVUS_MASTER_KEY` and air-gapped key recovery works with zero `CORVUS_*` env vars.
  - Portable `REPEATABLE READ` encrypted snapshots (`backup`, `restore`, `verify-backup`, `backup-list`, `backup-prune`) with required-by-default chunked AES-256-GCM outer encryption (write-only X25519 public-key and Argon2id passphrase modes), repeatable local/S3-compatible mirrors (`boto3` `[s3]` extra, AWS S3/IRSA, MinIO, Ceph RGW, R2, B2, S3 Object Lock-aware pruning), Prometheus `--metrics-file` output, and staged cross-version Alembic restore (`--auto-migrate`).
  - Unified offline Break-Glass Recovery Kit (`export-recovery-kit`, `recover-keys`) supporting passphrase AEAD kits and pure-Python GF(256) M-of-N Shamir's Secret Sharing custody cards for Master KEKs and X25519 backup private keys.
  - Master KEK lifecycle tooling (`generate-kek`, `kek-status`, batched `rotate-keys` with TTY/`--yes` rollout guard, hardened `corvus_migrator`-only `trg_secret_versions_immutable` check, decrypt verification, and `rotate_keys` audit logging), offline granular `extract-secret`, short-lived audited `mint-breakglass-pat`, and 6-suite live `dr-check`.
- **Corvus CLI (`cli/`):**
  - `corvus` / `corvus-cli` Python client with POSIX-style stateful navigation (`pwd`, `cd`, `cd ..`, `cd -`, unified `ls`, `tree`, `mkdir`), relative secret commands (`get`, `set`, `create`, `edit`, `cp`, `mv`, `rm`), and `corvus adm` admin command group.
  - OIDC browser device-flow login, `0600` symlink-checked credential storage, optional Linux Secret Service (`secret-tool`) keyring support, and server-side PAT revocation on `logout`.
  - RHEL 10 and Fedora `noarch` RPM packaging with bash/zsh/fish completions, `corvus(1)` / `corvus-cli(1)` man pages, and local build Makefiles.
- **Corvus Agent (`agent/`):**
  - Automated host password and SSH key rotation (`push` escrow-first and `pull` sync modes) for RHEL 9/10, Fedora, and FreeBSD.
  - Least-privilege `corvus-agent` `MachineAccount` RBAC preflight (`check-config`), systemd timer/service units, FreeBSD `rc.d` service, `corvus-agent(8)` / `corvus-agent.toml(5)` man pages, RPM and FreeBSD `.pkg` builds.
- **Deployment, DR Automation & CI (`deploy/`, `scripts/`, `.github/workflows/`):**
  - Docker/Podman local dev stack, Compose DR & isolated ephemeral DR drill scripts (`scripts/dr-backup.sh`, `scripts/dr-restore.sh`, `scripts/dr-drill.sh`), Kubernetes Kustomize `base`/`dev`/`prod`/`dr` manifests (least-privilege `job-migrate-seed.yaml`, write-only `cronjob-backup.yaml`, `job-restore.example.yaml`, `job-rotate-keys.example.yaml`, CloudNativePG PITR examples), and full DR manual (`docs/disaster-recovery.md`).
  - GitHub Actions workflows for Server CI (`ruff` + PostgreSQL RLS `pytest`), smoke-tested multi-arch Server Container Image, CLI CI/RPMs, and Agent CI/RPMs/FreeBSD `.pkg`.
