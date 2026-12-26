# Deployment & Operations Runbook

This guide covers configuring Corvus for production, provisioning PostgreSQL 16 and `oauth2-proxy`, deploying via Kustomize, and executing Day-2 maintenance runbooks under `corvus_migrator`.

---

## Environment Variable Reference

Runtime pods mount only `corvus-config` and `corvus-app-secrets` (`CORVUS_DATABASE_URL` as `corvus_app`). Maintenance jobs and CLI commands additionally require `CORVUS_MIGRATOR_DATABASE_URL` (`corvus_migrator`).

| Variable | Required | Default | Scope | Description |
| --- | --- | --- | --- | --- |
| `CORVUS_DATABASE_URL` | Yes | `postgresql+psycopg://corvus_app:corvus_app_dev@localhost:5432/corvus` | Runtime | SQLAlchemy connection string for the `NOBYPASSRLS` `corvus_app` role. |
| `CORVUS_MIGRATOR_DATABASE_URL` | CLI / Jobs | Falls back to `DATABASE_URL`, then local `corvus_migrator` dev URL | Migrator | SQLAlchemy connection string for `corvus_migrator` (`BYPASSRLS`). Never mount on runtime web pods. |
| `CORVUS_FLASK_SECRET_KEY` | **Yes** | — (raises `ValueError` if empty) | Runtime | Flask session signing key (generate ≥ 32 random bytes). |
| `CORVUS_PROXY_SECRET` | When `CORVUS_REQUIRE_PROXY_SECRET=true` | — | Runtime | Shared secret expected in `X-Corvus-Proxy-Secret` from `oauth2-proxy`. |
| `CORVUS_REQUIRE_PROXY_SECRET` | No | `true` | Runtime | Enforce constant-time validation of `X-Corvus-Proxy-Secret` on Web UI requests. |
| `CORVUS_MASTER_KEY` | Either this or `_JSON` | — | Both | Single base64-encoded 32-byte (256-bit) AES-256-GCM Master KEK (`v1`). |
| `CORVUS_MASTER_KEYS_JSON` | Either this or `_KEY` | — | Both | JSON object mapping integer key versions to base64 32-byte KEKs, e.g. `{"1":"...","2":"..."}`. |
| `CORVUS_ACTIVE_KEY_VERSION` | No | Highest key in `CORVUS_MASTER_KEYS_JSON` (or `1`) | Both | Active KEK version used for encrypting new `SecretVersion` DEKs and `rotate-keys`. |
| `CORVUS_BOOTSTRAP_ADMIN_GROUP` | No | `""` | Seed | Comma-separated OIDC group names bound to `cluster-admin` during `seed`. |
| `CORVUS_BOOTSTRAP_ADMIN_USER` | No | `""` | Seed | Comma-separated OIDC user subject IDs bound to `cluster-admin` during `seed`. |
| `CORVUS_REVEAL_TIMEOUT_SECONDS` | No | `60` | Runtime | Auto-masking countdown (seconds) after revealing a secret field in the Web UI. |
| `CORVUS_EXPIRY_WARNING_DAYS` | No | `30` (min `1`) | Both | Threshold (days) for `expiring` status badges, API responses, and `check-expiring`. |
| `CORVUS_CSRF_COOKIE_SECURE` | No | `true` | Runtime | Sets `SESSION_COOKIE_SECURE`. Set `false` only for non-TLS local development. |
| `CORVUS_LOG_LEVEL` | No | `INFO` | Both | Python/`structlog`/Gunicorn log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`). Setting `DEBUG` also enables `<meta name="corvus-debug" content="1">` for browser console debugging. |
| `CORVUS_LOG_FORMAT` | No | `json` | Both | Container log format: `json` (default, structured JSON to stdout) or `console` (human-readable local/container output). |
| `CORVUS_SQL_ECHO` | No | `false` | Runtime | When `true`, enables SQLAlchemy SQL statement echoing for deep database query debugging. |
| `CORVUS_WORKERS` | No | `4` | Runtime | Number of Gunicorn worker processes. |
| `CORVUS_THREADS` | No | `2` | Runtime | Number of Gunicorn threads per worker. |
| `CORVUS_GUNICORN_ACCESS_LOG` | No | `false` | Runtime | When `true`, also enables Gunicorn's raw access log in addition to Corvus's structured `http_request` logs (which include `request_id`, `duration_ms`, and `actor_id`). |
| `CORVUS_ENV` | No | `production` | Both | Environment label (`development`, `production`). |
| `CORVUS_ESO_AUDIT_DEDUPE_SECONDS` | No | `300` (min `0`) | Runtime | Window to deduplicate identical `eso_fetch` `"allow"` DB audit records (`0` logs every poll). |
| `CORVUS_SIGN_OUT_URL` | No | `/oauth2/sign_out` | Runtime | Sign-out redirect URL rendered in the Profile/account UI. |
| `CORVUS_RUN_MIGRATIONS` | No | `false` | Entrypoint | When `true`, `server/entrypoint.sh` runs `migrate` and `seed` before starting Gunicorn. Keep `false` on production runtime pods and use `corvus-migrate-seed` Job instead. |
| `CORVUS_SEEDS_DIR` | No | Auto-detected (`./seeds` or `/app/seeds`) | Seed | Override directory containing built-in `*.yaml` seed files. |

Generate strong secrets for `CORVUS_MASTER_KEY`, `CORVUS_FLASK_SECRET_KEY`, and `CORVUS_PROXY_SECRET`:

```bash
python3 -c "import os, base64; print(base64.b64encode(os.urandom(32)).decode())"
```

---

## PostgreSQL 16 Prerequisites

Corvus requires **PostgreSQL 16** with the `ltree` and `pgcrypto` extensions and two distinct roles (`deploy/compose/init-db.sql`):

- `corvus_migrator` (`BYPASSRLS`) — owns the schema and runs migrations/maintenance.
- `corvus_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`) — runtime role subject to `FORCE ROW LEVEL SECURITY`.

### Production CloudNativePG Example

When using [CloudNativePG](https://cloudnative-pg.io/) in production, bootstrap the `corvus` database with `postInitSQL` and `postInitApplicationSQL` (or a one-time DBA init job) so extensions and least-privilege roles exist before running `corvus-migrate-seed`:

```yaml
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: postgres
  namespace: corvus
spec:
  instances: 3
  imageName: ghcr.io/cloudnative-pg/postgresql:16.6
  storage:
    size: 20Gi
  bootstrap:
    initdb:
      database: corvus
      owner: corvus_migrator
      secret:
        name: postgres-migrator-basic-auth
      postInitApplicationSQL:
        - CREATE EXTENSION IF NOT EXISTS ltree;
        - CREATE EXTENSION IF NOT EXISTS pgcrypto;
        - ALTER ROLE corvus_migrator WITH BYPASSRLS;
        - |
          DO $$
          BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'corvus_app') THEN
              CREATE ROLE corvus_app LOGIN PASSWORD 'REPLACE_WITH_MANAGED_PASSWORD'
                NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
            END IF;
          END $$;
        - GRANT CONNECT ON DATABASE corvus TO corvus_app;
        - GRANT USAGE ON SCHEMA public TO corvus_app;
```

Always enforce TLS (`?sslmode=require` or `verify-full`) in `CORVUS_DATABASE_URL` and `CORVUS_MIGRATOR_DATABASE_URL`.

---

## Production OIDC & `oauth2-proxy` Setup

Corvus delegates human authentication to `oauth2-proxy`, which must:

1. Inject `X-Corvus-Proxy-Secret` matching `CORVUS_PROXY_SECRET` (base64-encoded in `oauth2-proxy` alpha config).
2. Forward `X-Forwarded-Email`, `X-Forwarded-User`, `X-Forwarded-Preferred-Username`, and `X-Forwarded-Groups` from OIDC claims.
3. Bypass OIDC redirects on `/api/v1/` (Bearer tokens) and `/healthz` (Kubernetes probes).

Ready-to-adapt `oauth2-proxy` alpha configuration (`alpha.yaml`):

```yaml
server:
  BindAddress: "0.0.0.0:4180"

upstreamConfig:
  upstreams:
    - id: corvus
      path: /
      uri: http://corvus.corvus.svc.cluster.local:8080

injectRequestHeaders:
  - name: X-Corvus-Proxy-Secret
    values:
      - valueFromEnv: CORVUS_PROXY_SECRET_B64
  - name: X-Forwarded-User
    values:
      - claim: sub
  - name: X-Forwarded-Email
    values:
      - claim: email
  - name: X-Forwarded-Preferred-Username
    values:
      - claim: preferred_username
  - name: X-Forwarded-Groups
    values:
      - claim: groups

providers:
  - id: corporate-oidc
    provider: oidc
    clientID: corvus
    clientSecret: REPLACE_ME
    oidcConfig:
      issuerURL: https://idp.example.com/realms/platform
      emailClaim: email
      groupsClaim: groups
      audienceClaims:
        - aud
    scope: "openid email profile groups"
```

Pass the required `oauth2-proxy` flags:

```text
--alpha-config=/etc/oauth2-proxy/alpha.yaml
--cookie-secure=true
--cookie-httponly=true
--cookie-samesite=lax
--reverse-proxy=true
--skip-provider-button=true
--skip-auth-route=^/api/v1/
--skip-auth-route=^/healthz$
```

---

## Kubernetes Deployment (Kustomize)

Kustomize manifests live under `deploy/kustomize/`:

- **`deploy/kustomize/base/`:**
  - `namespace.yaml` (`corvus`), `serviceaccount.yaml`, `configmap.yaml`, `service.yaml` (ClusterIP `:8080`)
  - `deployment.yaml` (non-root `10001:10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, `/healthz` readiness/liveness probes, `/tmp` `emptyDir`)
  - `job-migrate-seed.yaml` (`corvus-migrate-seed` Job running `corvus-maintain migrate && corvus-maintain seed` — mounts only `corvus-config` and `corvus-migrator-secrets`, never `corvus-app-secrets`)
  - `networkpolicy.yaml` (`corvus-restrict-ingress` allowing `:8080` ingress **only** from pods labeled `app.kubernetes.io/name: oauth2-proxy` in namespaces labeled `corvus.io/oauth2-proxy: "true"`, plus the `external-secrets` namespace; egress limited to DNS `:53` and PostgreSQL `:5432`)
  - `secret.example.yaml` (reference template — replace with ExternalSecrets / SealedSecrets / SOPS)
- **`deploy/kustomize/overlays/dev/`:** Single replica (`CORVUS_ENV=development`, `CORVUS_CSRF_COOKIE_SECURE=false`), in-cluster PostgreSQL 16 StatefulSet, and dev secrets.
- **`deploy/kustomize/overlays/prod/`:** 3 replicas, higher CPU/memory requests/limits, `PodDisruptionBudget` (`minAvailable: 2`), expects external PostgreSQL and managed secrets.

```bash
# Preview production manifests
kubectl kustomize deploy/kustomize/overlays/prod

# Deploy dev overlay
kubectl apply -k deploy/kustomize/overlays/dev
```

> **NetworkPolicy Checklist:** Ensure the namespace hosting `oauth2-proxy` has label `corvus.io/oauth2-proxy: "true"` and your ESO namespace is named `external-secrets` (or adjust `deploy/kustomize/base/networkpolicy.yaml`).

---

## Day-2 Operations & `corvus-maintain` CLI Runbooks

All server maintenance, KEK lifecycle, and Disaster Recovery commands run via **`corvus-maintain`** under `corvus_migrator` (`CORVUS_MIGRATOR_DATABASE_URL` required; each command loads only the env vars it needs, and every command is also aliased on `flask --app corvus:create_app`).

### 1. Bootstrap Migrations & Built-in Seeds

```bash
corvus-maintain migrate
corvus-maintain seed
```

`seed` is idempotent: it applies `seeds/01-cluster-roles.yaml`, `seeds/02-secret-types.yaml`, and upserts the `bootstrap-cluster-admins` `ClusterRoleBinding` from `CORVUS_BOOTSTRAP_ADMIN_GROUP` / `CORVUS_BOOTSTRAP_ADMIN_USER`.

### 2. Zero-Downtime Master KEK Rotation

1. **Generate a new 32-byte base64 key and safely merge it with your current keys:**
   ```bash
   corvus-maintain generate-kek --merge-env --output-format env
   # Or render a Kubernetes Secret patch:
   corvus-maintain generate-kek --merge-env --output-format k8s-secret -o ./dual-kek-secret.yaml
   ```
2. **Deploy dual-KEK config (`CORVUS_MASTER_KEYS_JSON` + `CORVUS_ACTIVE_KEY_VERSION=2`) and roll all Corvus pods** so every runtime pod can decrypt `v1` and encrypt new writes under `v2`.
3. **Inspect live KEK distribution & fingerprints** (via CLI or read-only Web UI **Settings → Platform & security**):
   ```bash
   corvus-maintain kek-status
   ```
4. **Preview and re-wrap all existing `SecretVersion` DEKs** in idempotent batched `corvus_migrator` transactions (ciphertext payloads remain untouched; verifies AES-256-GCM decryptability and writes a `rotate_keys` audit event automatically):
   ```bash
   corvus-maintain rotate-keys --dry-run
   corvus-maintain rotate-keys               # Interactive confirmation prompt
   # For non-interactive Kubernetes Jobs (see deploy/kustomize/dr/job-rotate-keys.example.yaml):
   corvus-maintain rotate-keys --yes --batch-size 500
   ```
5. **Update offline DR recovery kit** (`corvus-maintain export-recovery-kit --mode shamir`) and verify via `corvus-maintain kek-status --fail-on-pending` and Web UI **Settings → Platform & security** that `kek-v1` reports `0` versions (`Ready to retire`) before removing `v1` from runtime `CORVUS_MASTER_KEYS_JSON` in a subsequent rollout (keep `v1` in offline DR escrow until old backups referencing it expire).

### 3. User Offboarding (`revoke-user`)

1. Remove or disable the user in your upstream OIDC Identity Provider so they can no longer obtain `oauth2-proxy` sessions.
2. Immediately revoke all of the user's Personal Access Tokens and purge their cached `oidc_group_memberships`:
   ```bash
   corvus-maintain revoke-user --subject dev@corvus.local
   ```
   This writes a `revoke_user_access` system event to `audit_logs`.

### 4. Automated Expiry Monitoring (`check-expiring`)

Report expired and soon-to-expire secrets (metadata only, never secret values):

```bash
# Human-readable report (defaults to platform setting / CORVUS_EXPIRY_WARNING_DAYS)
corvus-maintain check-expiring --days 30

# Machine-readable JSON for alerting; exits with code 2 if any active secret is expired
corvus-maintain check-expiring --days 30 --json --fail-on-expired
```

Use `--expired-only` to report only already-expired secrets. Suitable for a scheduled Kubernetes `CronJob`.

### 5. Audit Log Retention & Pruning (`audit-prune`)

```bash
corvus-maintain audit-prune --older-than-days 90
```

Sets `app.audit_prune = 'on'` inside the `corvus_migrator` transaction so `trg_audit_logs_protect` permits deleting rows older than the retention window.

### 6. Backup, Restore & Full Disaster Recovery

`corvus-maintain` includes atomic encrypted snapshots, S3-compatible offsite storage, offline Master KEK + backup-key escrow (passphrase kits & M-of-N Shamir's Secret Sharing), granular secret extraction, IdP-down break-glass PATs, and live DR verification:

```bash
# Generate write-only X25519 backup keypair (mount ONLY the public key on backup CronJobs)
corvus-maintain generate-backup-keypair --private-out backup-priv.key --public-out backup-pub.key

# Create an encrypted snapshot to local + offsite S3 (requires ZERO CORVUS_MASTER_KEY access!)
corvus-maintain backup -o /backups/ -o s3://corvus-backups-offsite/prod/ --keep-last 30 --retention-days 90

# Verify archive integrity and 100% AES-256-GCM decryptability offline
corvus-maintain verify-backup -i s3://corvus-backups-offsite/prod/corvus-backup-*.corvus-backup.enc

# Restore atomically with cross-version staged Alembic migration + full post-restore check
corvus-maintain restore -i <ARCHIVE_OR_S3_URI> --auto-migrate --clean --confirm-overwrite

# Verify PostgreSQL 16 extensions, Alembic head, dual roles, FORCE RLS, triggers & KEK decryptability
corvus-maintain dr-check

# Export unified Master KEK + backup private key into offline M-of-N Shamir custody cards
corvus-maintain export-recovery-kit --mode shamir --threshold 3 --shares 5 --backup-private-key-file backup-priv.key -o ./shamir-cards/
```

See the complete **[Backup, Restore & Disaster Recovery (DR) Manual](disaster-recovery.md)** for Kubernetes CronJob & CloudNativePG PITR manifests (`deploy/kustomize/dr/`), Docker/Podman Compose scripts (`scripts/dr-backup.sh`, `scripts/dr-restore.sh`, `scripts/dr-drill.sh`), S3 Object Lock hardening, and step-by-step recovery runbooks.
