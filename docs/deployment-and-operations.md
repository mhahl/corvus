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
| `CORVUS_METRICS_ENABLED` | No | `true` | Runtime | Enables the dedicated internal Prometheus `/metrics` HTTP server in the Gunicorn master process and worker-side instrumentation. |
| `CORVUS_METRICS_BIND` | No | `0.0.0.0:9090` | Runtime | Host and port (`host:port` or `[::]:9090`) for the dedicated internal Prometheus `/metrics` server. Never route this port through `oauth2-proxy`. |
| `CORVUS_METRICS_TOKEN` | No | `""` | Runtime | Optional Bearer token required on `GET /metrics` (`Authorization: Bearer <token>`, constant-time comparison). When unset, rely on Kubernetes `NetworkPolicy`. |
| `CORVUS_METRICS_DB_STATS_ENABLED` | No | `true` | Runtime | Enables on-demand TTL-cached PostgreSQL aggregate inventory/KEK/expiry/audit-retention gauges via `app.get_prometheus_vault_metrics`. Set `false` for zero DB queries during scrapes. |
| `CORVUS_METRICS_DB_CACHE_SECONDS` | No | `15` (`0`–`300`) | Runtime | Cache TTL (seconds) for PostgreSQL aggregate vault metrics per pod. |
| `CORVUS_METRICS_MULTIPROC_DIR` | No | `/tmp/corvus-prometheus-multiproc` | Runtime | Directory for `prometheus-client` multiprocess mmap files (also honors `PROMETHEUS_MULTIPROC_DIR`). Must be writable when `readOnlyRootFilesystem: true`. |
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
  - `namespace.yaml` (`corvus`), `serviceaccount.yaml`, `configmap.yaml`, `service.yaml` (ClusterIP `:8080` + `:9090` metrics)
  - `deployment.yaml` (non-root `10001:10001`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, `/healthz` readiness/liveness probes, `/tmp` `emptyDir`, dedicated `:9090` `metrics` port)
  - `job-migrate-seed.yaml` (`corvus-migrate-seed` Job running `corvus-maintain migrate && corvus-maintain seed` — mounts only `corvus-config` and `corvus-migrator-secrets`, never `corvus-app-secrets`)
  - `networkpolicy.yaml` (`corvus-restrict-ingress` allowing `:8080` ingress **only** from pods labeled `app.kubernetes.io/name: oauth2-proxy` in namespaces labeled `corvus.io/oauth2-proxy: "true"` plus the `external-secrets` namespace, and `:9090` ingress **only** from namespaces labeled `corvus.io/metrics-scraper: "true"`; egress limited to DNS `:53` and PostgreSQL `:5432`)
  - `secret.example.yaml` (reference template — replace with ExternalSecrets / SealedSecrets / SOPS)
  - `servicemonitor.example.yaml` & `prometheusrule.example.yaml` (optional Prometheus Operator `ServiceMonitor` and multi-replica-safe alerting rules)
- **`deploy/kustomize/overlays/dev/`:** Single replica (`CORVUS_ENV=development`, `CORVUS_CSRF_COOKIE_SECURE=false`), in-cluster PostgreSQL 16 StatefulSet, and dev secrets.
- **`deploy/kustomize/overlays/prod/`:** 3 replicas, higher CPU/memory requests/limits, `PodDisruptionBudget` (`minAvailable: 2`), expects external PostgreSQL and managed secrets.

```bash
# Preview production manifests
kubectl kustomize deploy/kustomize/overlays/prod

# Deploy dev overlay
kubectl apply -k deploy/kustomize/overlays/dev
```

> **NetworkPolicy Checklist:** Ensure the namespace hosting `oauth2-proxy` has label `corvus.io/oauth2-proxy: "true"`, your ESO namespace is named `external-secrets`, and your Prometheus namespace has label `corvus.io/metrics-scraper: "true"` (or adjust `deploy/kustomize/base/networkpolicy.yaml`).

---

## Prometheus Metrics & Alerting

Corvus exposes a dedicated, network-isolated Prometheus `/metrics` endpoint on port **`:9090`** (`CORVUS_METRICS_BIND=0.0.0.0:9090`, enabled by default). The endpoint is hosted in the Gunicorn master process and aggregates worker metrics via `prometheus-client` multiprocess mode (`PROMETHEUS_MULTIPROC_DIR=/tmp/corvus-prometheus-multiproc`, compatible with `readOnlyRootFilesystem: true`).

- **Fail-safe startup:** If `:9090` fails to bind at startup, Gunicorn logs a structured `ERROR` (`gunicorn_metrics_server_start_failed`) and continues serving vault traffic on `:8080`.
- **Network isolation & optional Bearer auth:** Never route `:9090` through `oauth2-proxy` or public Ingress. `deploy/kustomize/base/networkpolicy.yaml` allows `:9090` only from namespaces labeled `corvus.io/metrics-scraper: "true"`. For defense-in-depth, set `CORVUS_METRICS_TOKEN` in `corvus-app-secrets` to require `Authorization: Bearer <token>` on `/metrics`.
- **Prometheus Operator integration:** Adapt and apply `deploy/kustomize/base/servicemonitor.example.yaml` and `deploy/kustomize/base/prometheusrule.example.yaml` (left outside `base/kustomization.yaml` so clusters without Prometheus Operator CRDs apply cleanly).
- **Multi-replica PromQL note:** All replicas expose cluster-wide PostgreSQL inventory gauges (`corvus_secrets`, `corvus_secrets_expiry`, `corvus_secret_versions_needing_rewrap`, etc.) with a `15s` TTL cache and `2s` DB timeout. Use **`max(...)`** across pods for DB inventory gauges and **`sum(rate(...))`** for per-pod counters. Set `CORVUS_METRICS_DB_STATS_ENABLED=false` to disable DB inventory queries on scrapes.

### Metric Catalog

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `corvus_build_info` | Gauge | `version`, `environment` | Build/runtime metadata (`1`). |
| `corvus_process_start_time_seconds` | Gauge | — | Unix start timestamp of the Gunicorn master/metrics process. |
| `corvus_active_kek_version` / `corvus_loaded_kek_versions` | Gauge | — | Configured active Master KEK version and total loaded KEKs. |
| `corvus_metrics_scrapes_total` | Counter | `status` | Scrape requests handled on `:9090` (`200`, `401`, `404`, `405`, `500`). |
| `corvus_http_requests_total` | Counter | `method`, `plane`, `route`, `status` | API/ESO/Web HTTP requests (excludes `/healthz` and `/static/*`). |
| `corvus_http_request_duration_seconds` | Histogram | `method`, `plane`, `route` | Request latency histogram (`5ms`–`10s` buckets; excludes `/healthz` and `/static/*`). |
| `corvus_http_requests_in_progress` | Gauge | `plane` | In-flight API/ESO/Web requests summed across live Gunicorn workers. |
| `corvus_auth_attempts_total` | Counter | `plane`, `method`, `result` | Auth & CSRF outcomes across `web`, `api_v1`, `eso`, and `device`. |
| `corvus_machine_token_cache_total` | Counter | `result` | MachineAccount Argon2id verification cache `hit` / `miss`. |
| `corvus_secret_operations_total` | Counter | `action`, `result` | Vault secret lifecycle (`create`, `update`, `read_value`, `restore_version`, `soft_delete`, `restore_trash`, `purge`, `eso_fetch`). |
| `corvus_crypto_operations_total` | Counter | `operation`, `key_version`, `result` | AES-256-GCM envelope `encrypt`, `decrypt`, and `rewrap` outcomes. |
| `corvus_audit_events_total` / `corvus_audit_db_write_failures_total` | Counter | `action`, `status` / — | Audit events emitted and PostgreSQL audit write failures. |
| `corvus_db_pool_connections` | Gauge | `state` | SQLAlchemy runtime pool counts (`pool_size`, `checked_in`, `checked_out`, `overflow`) summed across live workers. |
| `corvus_db_up` / `corvus_metrics_db_scrape_duration_seconds` | Gauge | — | DB aggregate RPC health (`1`/`0`) and query duration. |
| `corvus_secrets` / `corvus_directories` | Gauge | `state` | Active and soft-deleted vault node counts. |
| `corvus_secrets_expiry` / `corvus_expiry_warning_days` | Gauge | `state` / — | Active secrets by expiry state (`expired`, `expiring_soon`, `ok`, `none`) and effective warning threshold. |
| `corvus_secret_versions` / `corvus_secret_versions_needing_rewrap` / `corvus_secret_versions_by_kek` | Gauge | — / — / `key_version` | Total secret versions, versions pending KEK rotation, and per-KEK distribution. |
| `corvus_machine_accounts` / `corvus_personal_access_tokens` | Gauge | `state` | MachineAccount (`active`, `disabled`, `expired`) and PAT (`active`, `revoked`, `expired`) counts. |
| `corvus_roles`, `corvus_role_bindings`, `corvus_secret_types`, `corvus_oidc_users`, `corvus_oidc_groups`, `corvus_cli_device_codes_pending` | Gauge | — | RBAC, synced OIDC directory, and active pending CLI device login counts. |
| `corvus_audit_logs_approx_rows` / `corvus_audit_logs_oldest_timestamp_seconds` / `corvus_audit_retention_days` | Gauge | — | Zero-scan approximate row count (`pg_class.reltuples`), O(log N) indexed oldest audit timestamp, and effective retention policy. |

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
