# Backup, Restore & Disaster Recovery (DR) Manual

This guide defines the complete, end-to-end backup, key escrow, recovery, and disaster-recovery (DR) drill procedures for **Corvus** across both **Kubernetes (CloudNativePG + `corvus-maintain` CronJob)** and **Standalone / Docker & Podman Compose Linux** deployments.

---

## 1. DR Architecture & Separation of Duties

Corvus enforces a strict **two-layer cryptographic separation** between database backups and key escrow so that compromising backup storage or the backup job alone **never** exposes plaintext secrets:

```mermaid
flowchart TB
    subgraph BackupPlane["1. Backup Plane (Write-Only — Zero Master KEK Access)"]
        PG[("PostgreSQL 16<br/>corvus_migrator READ ONLY<br/>REPEATABLE READ")] -->|"AES-256-GCM secret_versions<br/>+ metadata + RBAC + token hashes"| BackupJob["corvus-maintain backup<br/>(K8s CronJob / Linux Timer)<br/>Holds ONLY X25519 Public Key"]
        BackupJob -->|"Chunked AES-256-GCM<br/>+ Per-Table SHA-256 Manifest"| S3Primary["Primary Storage<br/>(S3 / MinIO / Ceph / Local)<br/>Versioning + Object Lock"]
        BackupJob -.->|"Repeatable -o mirror"| S3Offsite["Offsite Secondary S3<br/>(Separate Region / Account)"]
        PG -.->|"Continuous WAL + Base Backups"| CNPG["CloudNativePG Barman<br/>(RPO < 5m PITR)"]
    end

    subgraph KeyCustody["2. Offline Break-Glass Key Custody (Air-Gapped)"]
        KEKs["Master KEKs<br/>(CORVUS_MASTER_KEYS_JSON)<br/>+ X25519 Backup Private Key"] -->|"corvus-maintain export-recovery-kit"| Kit["Passphrase Recovery Kit<br/>(Argon2id + AES-256-GCM)"]
        KEKs -->|"corvus-maintain export-recovery-kit --mode shamir"| Shares["M-of-N Shamir Shares<br/>(GF(256) Custody Cards)"]
    end

    subgraph RecoveryPlane["3. Recovery, Granular Extract & Automated Drills"]
        S3Primary --> Restore["corvus-maintain restore<br/>(--auto-migrate staged schema)"]
        S3Primary --> Extract["corvus-maintain extract-secret<br/>(Offline CRD YAML / JSON)"]
        Kit -.->|"corvus-maintain recover-keys"| Recovered["Reconstructed Keys"]
        Shares -.->|"corvus-maintain recover-keys"| Recovered
        Recovered --> Restore
        Recovered --> Extract
        Restore -->|"Single Atomic Tx"| TargetPG[("DR PostgreSQL 16<br/>ltree + pgcrypto + dual roles")]
        TargetPG --> Verify["corvus-maintain dr-check<br/>(RLS + Schema + 100% Decrypt)"]
        TargetPG -.->|"If OIDC IdP is down"| BreakGlass["corvus-maintain mint-breakglass-pat<br/>(1-24h audited CLI PAT)"]
    end
```

### Core Security Invariants

1. **Zero Plaintext Secrets in Backups:** `corvus-maintain backup` exports `secret_versions.encrypted_payload` and `wrapped_dek` verbatim as base64-encoded ciphertext. It never decrypts secret payloads and does **not** require `CORVUS_MASTER_KEY`.
2. **Write-Only Scheduled Backups (X25519):** Outer archive encryption is **required by default** (fail-closed unless `--allow-unencrypted` is explicitly passed) to protect non-secret metadata (paths, labels, RBAC rules, usernames, token hashes, audit logs). Using an X25519 public key (`CORVUS_BACKUP_RECIPIENT_KEY`) means the scheduled backup pod **cannot decrypt backups it just wrote**.
3. **Zero-Lockout Client Continuity:** Backups preserve Argon2id hashes in `machine_accounts` and `personal_access_tokens` as well as `oidc_group_memberships`. Immediately after DR restore (assuming the same hostname/TLS), External Secrets Operator (`ESO`), `corvus-agent` hosts, and existing CLI user PATs resume working without re-enrollment.
4. **AAD UUID Preservation:** Every `SecretVersion` binds `node_id`, `secret_type_id`, `version`, and `key_version` in AES-256-GCM AAD (`corvus:v1:{node_id}:{secret_type_id}:{version}`). Portable snapshots preserve exact UUIDs verbatim across clusters and PostgreSQL instances.

---

## 2. Complete Asset Inventory & Recovery Matrix

| Asset | Location | Criticality | If Lost | Backup Mechanism |
| --- | --- | --- | --- | --- |
| **PostgreSQL 16 Database** (13 persistent tables; `cli_device_codes` is ephemeral & excluded) | PostgreSQL (`corvus` DB) | **Critical** | Total vault, RBAC, token, and audit loss | Tier 1: CNPG Barman WAL PITR<br/>Tier 2: `corvus-maintain backup` (encrypted S3/local)<br/>Tier 3: `pg_dump -Fc` |
| **Master KEK(s)** (`CORVUS_MASTER_KEY` / `CORVUS_MASTER_KEYS_JSON` + `CORVUS_ACTIVE_KEY_VERSION`) | K8s `corvus-app-secrets` / host env | **Catastrophic (Irreplaceable)** | Permanent cryptographic erasure of all `secret_versions` | Offline `corvus-maintain export-recovery-kit` (M-of-N Shamir shares and/or passphrase kit in separate custody) |
| **X25519 Backup Private Key** (`corvus-bsec-v1:...`) | Offline only (never on backup pod) | **Critical** | Cannot decrypt X25519-encrypted `.corvus-backup.enc` archives | Unified or separate `corvus-maintain export-recovery-kit` (Shamir shares / passphrase kit) |
| **DB Credentials** (`corvus_migrator`, `corvus_app` passwords) | `corvus-migrator-secrets`, `corvus-app-secrets` | Regeneratable | Cannot connect until reset | Provision fresh DB roles via `init-db.sql` / CNPG `bootstrap.initdb` |
| **`CORVUS_FLASK_SECRET_KEY`** | `corvus-app-secrets` | Regeneratable | Active browser sessions sign out (re-login via OIDC) | Regenerate 32 random bytes (`base64`) |
| **`CORVUS_PROXY_SECRET`** | `corvus-app-secrets` & `oauth2-proxy` | Regeneratable | Web UI returns 403 until synced on both sides | Regenerate & update both Corvus and `oauth2-proxy` (`CORVUS_PROXY_SECRET_B64`) |
| **`oauth2-proxy` & OIDC IdP Client** | `alpha.yaml`, `cookie-secret`, IdP client | Regeneratable | Human Web UI login unavailable (CLI PATs still work!) | GitOps manifests + IdP backup |
| **Declarative Configuration CRDs** | `roles`, `role_bindings`, `secret_types`, `nodes` (dirs), `machine_accounts` | High | Rebuilt from DB backup or GitOps | Included in DB backups + `corvus yaml export` / `GET /api/v1/yaml?format=raw` |
| **Clients (`corvus-agent`, ESO, `corvus-cli`)** | Hosts & K8s clusters | Preserved automatically | Continues working as soon as Corvus URL & `machine_accounts`/`personal_access_tokens` are restored | Preserved via DB token hashes |

---

## 3. Backup Tiers & RPO / RTO Targets

Deploy at least **Tier 2** everywhere, and combine **Tier 1 + Tier 2** for production Kubernetes clusters:

| Tier | Mechanism | Target RPO | Target RTO | Strengths |
| --- | --- | --- | --- | --- |
| **Tier 1 (Kubernetes Primary)** | **CloudNativePG Barman Continuous WAL Archiving + Daily Base Backups** (`deploy/kustomize/dr/cnpg-backup-pitr.example.yaml`) | **< 5 minutes** (seconds via WAL) | **< 15 minutes** | Point-in-time recovery (PITR) to the exact second before an incident |
| **Tier 2 (Portable Cross-Site)** | **`corvus-maintain backup`** (K8s `CronJob` or Linux systemd timer / `scripts/dr-backup.sh`) | **<= 24 hours** (daily) or **<= 1 hour** (hourly) | **< 30 minutes** | Write-only X25519 encryption, per-table SHA-256 manifest, cross-version `--auto-migrate`, offline `verify-backup` & `extract-secret`, multi-destination S3 mirroring |
| **Tier 3 (DBA Fallback)** | Native **`pg_dump -Fc`** (`scripts/dr-backup.sh --pg-dump`) | Scheduled | **< 30 minutes** | Standard PostgreSQL binary archive for DBA workflows |
| **Tier 4 (GitOps Config Mirror)** | **`corvus yaml export`** / `GET /api/v1/yaml?format=raw` | Per change / daily | Minutes | Human-readable Git diff of non-secret RBAC, SecretTypes, Directories, and MachineAccounts |

---

## 4. Master KEK & Backup Key Escrow Ceremonies

> **CRITICAL RULE:** Any time you add or rotate a Master KEK (`CORVUS_MASTER_KEYS_JSON` + `rotate-keys`), you **MUST** immediately generate a new Recovery Kit and distribute updated shares. Keep previous KEK versions in escrow until every historical backup archive referencing them has expired!

### 4.1 Generate Write-Only X25519 Backup Keypair

Run on an offline or hardened admin workstation:

```bash
corvus-maintain generate-backup-keypair \
  --private-out ./corvus-backup-private.key \
  --public-out ./corvus-backup-public.key
```

- **Mount ONLY `./corvus-backup-public.key`** (`corvus-bpub-v1:...`) into your backup `CronJob` / host timer as `CORVUS_BACKUP_RECIPIENT_KEY`.
- **NEVER** store `./corvus-backup-private.key` (`corvus-bsec-v1:...`) on the backup pod or in the S3 backup bucket. Escrow it immediately in Step 4.2 or 4.3, then securely shred the local file.

### 4.2 Option A: M-of-N Shamir's Secret Sharing Ceremony (Recommended for Production)

Splits your Master KEK(s) **and** X25519 backup private key into `N` tamper-evident custody cards requiring any `M` custodians to reconstruct (pure Python over $\text{GF}(2^8)$ with inner SHA-256 integrity framing — zero information leaked to $< M$ shares):

```bash
# Unified ceremony (Master KEKs + Backup Private Key in one 3-of-5 split):
export CORVUS_MASTER_KEYS_JSON='{"1":"<BASE64_KEY_1>","2":"<BASE64_KEY_2>"}'
export CORVUS_ACTIVE_KEY_VERSION=2

corvus-maintain export-recovery-kit \
  --mode shamir \
  --threshold 3 \
  --shares 5 \
  --backup-private-key-file ./corvus-backup-private.key \
  --label "prod-us-east-1" \
  -o ./shamir-cards/
```

For strict **dual-custody separation** (different custodian groups for backup decryption vs. Master KEKs), pass `--keys-only` for the KEK ceremony and `--backup-key-only` for the backup private key ceremony:

```bash
corvus-maintain export-recovery-kit --mode shamir --threshold 3 --shares 5 --keys-only -o ./kek-cards/
corvus-maintain export-recovery-kit --mode shamir --threshold 2 --shares 3 --backup-key-only \
  --backup-private-key-file ./corvus-backup-private.key -o ./backup-key-cards/
```

Distribute one `corvus-share-<i>-of-<N>-<kit_id>.txt` card to each custodian (e.g., sealed physical safe, hardware-backed password manager, separate geographical site) and shred the temporary directory.

### 4.3 Option B: Passphrase-Encrypted Offline Recovery Kit

Encrypts the unified payload with **Argon2id** (`128 MiB`, `time_cost=4`) + **AES-256-GCM**:

```bash
corvus-maintain export-recovery-kit \
  --mode passphrase \
  --backup-private-key-file ./corvus-backup-private.key \
  --label "prod-us-east-1" \
  -o ./corvus-recovery-kit.json
```

Store `corvus-recovery-kit.json` and its passphrase in **two independent, offline locations**.

### 4.4 Offline Break-Glass Key Reconstruction (Air-Gapped)

`corvus-maintain recover-keys` requires **zero database connectivity and zero `CORVUS_*` environment variables**:

```bash
# Verify reconstruction & fingerprints without printing secrets to screen:
corvus-maintain recover-keys --shares-file ./collected-cards/ --verify-only

# Reconstruct from Shamir shares into a 0600 shell env file:
corvus-maintain recover-keys \
  --shares-file ./collected-cards/ \
  --output-format env \
  -o ./recovered-keys.env

# Or reconstruct directly into Kubernetes Secret manifests:
corvus-maintain recover-keys \
  --kit-file ./corvus-recovery-kit.json \
  --output-format k8s-secret \
  -o ./recovered-k8s-secrets.yaml
```

---

## 5. Automated Backup Operations

### 5.1 `corvus-maintain` CLI Reference

All database commands run strictly under `corvus_migrator` (`CORVUS_MIGRATOR_DATABASE_URL`). Every command is also registered under `flask --app corvus:create_app <command>`.

| Command | DB Required? | Master KEK Required? | Purpose |
| --- | --- | --- | --- |
| `corvus-maintain generate-kek` | No | Optional (`--merge-env`) | Generate random 256-bit Master KEK + fingerprint (and optional merged dual-KEK config) |
| `corvus-maintain kek-status` | `corvus_migrator` | Optional | Inspect per-KEK version counts, fingerprints, missing keys, and retirement readiness |
| `corvus-maintain rotate-keys` | `corvus_migrator` | Yes | Batched DEK re-wrap to active KEK with TTY/`--yes` rollout guard, verify & audit |
| `corvus-maintain generate-backup-keypair` | No | No | Generate X25519 write-only backup public/private keypair |
| `corvus-maintain backup` | `corvus_migrator` | **No** (recommended!) | Atomic encrypted snapshot to local/S3 (repeatable `-o`) + optional retention pruning & Prometheus metrics |
| `corvus-maintain restore` | `corvus_migrator` | Yes (unless `--skip-key-check`) | Atomic restore with `--auto-migrate` cross-version staging + post-restore `dr-check` |
| `corvus-maintain verify-backup` | No | Optional (`--verify-decrypt`) | Verify outer decryption, SHA-256 digests, row counts, and 100% secret version decryptability |
| `corvus-maintain extract-secret` | No | Yes | Offline read-only decryption of `--path` or `--prefix` into `corvus.io/v1alpha1` CRD YAML or JSON |
| `corvus-maintain backup-list` | No | No | List backups in local directory or `s3://bucket/prefix/` (newest first) |
| `corvus-maintain backup-prune` | No | No | Enforce `--keep-last` / `--older-than-days` (treats S3 Object Lock as a non-fatal warning) |
| `corvus-maintain dr-check` | `corvus_migrator` (+ optional `corvus_app`) | Yes (unless `--skip-decrypt`) | Verify PG 16 extensions, Alembic head, dual roles, `FORCE RLS`, `token_hash` grants, triggers, & decryptability |
| `corvus-maintain export-recovery-kit` | No | Yes (or `--backup-key-only`) | Export unified or split passphrase kit / M-of-N Shamir custody cards |
| `corvus-maintain recover-keys` | No | No | Air-gapped key reconstruction from passphrase kit or Shamir shares |
| `corvus-maintain mint-breakglass-pat` | `corvus_migrator` | No | Mint strictly short-lived (1–24h) audited CLI PAT when OIDC IdP is down |

**Deterministic Exit Codes:** `0` = success/pass, `1` = operational/input error, `2` = verification or DR check failure.

### 5.2 S3-Compatible Storage & Immutability Best Practices

`corvus-maintain` supports AWS S3 (including IRSA / Pod Identity / IMDSv2) as well as **MinIO**, **Ceph RGW**, **Cloudflare R2**, and **Backblaze B2**:

| Environment Variable | Purpose |
| --- | --- |
| `CORVUS_BACKUP_OUTPUTS` | Comma-separated destinations (e.g. `s3://primary/prod/,s3://offsite/prod/`) |
| `CORVUS_BACKUP_RECIPIENT_KEY` | X25519 public key (`corvus-bpub-v1:...`) for write-only encryption |
| `CORVUS_BACKUP_PASSPHRASE` | Symmetric passphrase (alternative to X25519) |
| `CORVUS_BACKUP_S3_ENDPOINT_URL` | Custom S3 endpoint (e.g. `https://minio.internal:9000`) |
| `CORVUS_BACKUP_S3_REGION` | Region (falls back to `AWS_REGION` / `AWS_DEFAULT_REGION`) |
| `CORVUS_BACKUP_S3_PATH_STYLE` | Set `true` for MinIO / Ceph RGW path-style buckets |
| `CORVUS_BACKUP_S3_CA_BUNDLE` | Path to private TLS CA bundle (falls back to `AWS_CA_BUNDLE`) |
| `CORVUS_BACKUP_S3_SSE` | `AES256` or `aws:kms` |
| `CORVUS_BACKUP_S3_KMS_KEY_ID` | KMS key ID/ARN when using `aws:kms` |

**Ransomware Hardening for S3 Buckets:**
- Enable **S3 Versioning** and **S3 Object Lock (Compliance or Governance mode, e.g. 30-day retention)** on your backup bucket(s).
- Restrict the backup CronJob's IAM role to `s3:PutObject` and `s3:ListBucket` only, and use S3 Lifecycle Rules for expiration. When Object Lock blocks `DeleteObject`, `corvus-maintain backup-prune` logs a warning (`skipped_locked`) and exits cleanly without failing the backup job.

### 5.3 Topology 1: Kubernetes (`deploy/kustomize/dr/`)

1. **Tier 1 (Continuous PITR):** Configure CloudNativePG `barmanObjectStore` + `ScheduledBackup` from [cnpg-backup-pitr.example.yaml](../deploy/kustomize/dr/cnpg-backup-pitr.example.yaml).
2. **Tier 2 (Write-Only Portable Snapshots):**
   - Create `corvus-backup-secrets` from [secret-backup.example.yaml](../deploy/kustomize/dr/secret-backup.example.yaml) (using ExternalSecrets / SOPS / SealedSecrets) containing `CORVUS_BACKUP_OUTPUTS` and `CORVUS_BACKUP_RECIPIENT_KEY`.
   - Annotate `ServiceAccount/corvus-backup` with your IRSA / Workload Identity role ARN if using cloud IAM.
   - Deploy the DR CronJob & egress-only NetworkPolicy:
     ```bash
     kubectl apply -k deploy/kustomize/dr
     ```
   - Trigger an immediate test run:
     ```bash
     kubectl -n corvus create job --from=cronjob/corvus-backup corvus-backup-initial
     kubectl -n corvus logs -f job/corvus-backup-initial
     ```

### 5.4 Topology 2: Standalone Linux / Docker & Podman Compose

Use `scripts/dr-backup.sh` (or `make dr-backup`) driven by a `systemd` timer or `cron`:

```bash
export CORVUS_BACKUP_RECIPIENT_KEY="corvus-bpub-v1:..."
export CORVUS_BACKUP_S3_MIRROR="s3://corvus-offsite-backups/host-1/"
export CORVUS_BACKUP_S3_REGION="us-east-1"

./scripts/dr-backup.sh \
  --out-dir /var/backups/corvus \
  --keep-last 30 \
  --retention-days 90 \
  --metrics-file /backups/corvus_backup.prom
```

**Prometheus Monitoring (`--metrics-file`):**
Point `--metrics-file` into your `node_exporter` textfile collector directory to alert if:
- `time() - corvus_backup_last_success_timestamp_seconds > 93600` (missed daily backup)
- `corvus_backup_verify_passed == 0` or `corvus_dr_check_passed == 0`

---

## 6. Full Disaster Recovery Runbooks

### Scenario A: Complete Site / Cluster Loss (Bare-Metal or New Cluster Rebuild)

Follow this end-to-end procedure to rebuild Corvus from scratch into a clean Kubernetes cluster or standalone Linux host:

#### Step 1 — Reconstruct Escrowed Keys Offline
Gather `M` Shamir custody cards (or the passphrase recovery kit) on a trusted admin workstation:

```bash
corvus-maintain recover-keys \
  --shares-file ./collected-cards/ \
  --output-format env \
  -o ./recovered.env
chmod 0600 ./recovered.env
source ./recovered.env
```

Confirm key fingerprints match your documented inventory:
```bash
corvus-maintain recover-keys --shares-file ./collected-cards/ --verify-only
```

#### Step 2 — Provision Fresh PostgreSQL 16 Prerequisites
- **Kubernetes (CloudNativePG):** Deploy a new `Cluster` using `bootstrap.initdb` with `ltree`, `pgcrypto`, `corvus_migrator` (`BYPASSRLS`), and `corvus_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`) — or, if using **Tier 1 CNPG PITR**, deploy the `bootstrap.recovery` manifest in [cnpg-backup-pitr.example.yaml](../deploy/kustomize/dr/cnpg-backup-pitr.example.yaml) and skip directly to **Step 5**.
- **Standalone / Compose:** Start fresh PostgreSQL 16 initialized with [deploy/compose/init-db.sql](../deploy/compose/init-db.sql) (replace dev passwords with strong managed passwords!).

#### Step 3 — Provision Runtime & Migrator Secrets
Create `corvus-app-secrets` (with recovered `CORVUS_MASTER_KEYS_JSON` + `CORVUS_ACTIVE_KEY_VERSION`, new DB password, and new/restored `CORVUS_FLASK_SECRET_KEY` and `CORVUS_PROXY_SECRET`) and `corvus-migrator-secrets`. Keep the Corvus `Deployment` scaled to **`0` replicas** until restore verification passes.

#### Step 4 — Locate & Restore Latest Verified Snapshot
List available snapshots and run a `--dry-run` first:

```bash
corvus-maintain backup-list s3://corvus-backups-primary/prod/

corvus-maintain restore \
  --input s3://corvus-backups-primary/prod/corvus-backup-YYYYMMDDTHHMMSSZ.corvus-backup.enc \
  --auto-migrate \
  --dry-run
```

Execute the atomic restore (for Kubernetes, adapt and apply [job-restore.example.yaml](../deploy/kustomize/dr/job-restore.example.yaml); for standalone/Compose, run `scripts/dr-restore.sh`):

```bash
# Kubernetes / direct CLI:
corvus-maintain restore \
  --input s3://corvus-backups-primary/prod/corvus-backup-YYYYMMDDTHHMMSSZ.corvus-backup.enc \
  --auto-migrate

# Or Docker/Podman Compose host:
./scripts/dr-restore.sh \
  --backup ./backups/corvus-backup-YYYYMMDDTHHMMSSZ.corvus-backup.enc
```

> `--auto-migrate` automatically migrates an empty DB to the backup's exact `schema_revision`, atomically inserts all rows inside a single PostgreSQL transaction, restores `audit_logs_id_seq`, upgrades forward to Alembic `head`, and executes `corvus-maintain dr-check`.

#### Step 5 — Run Full DR Verification (`dr-check`)
Confirm **every check** passes (exit code `0`):

```bash
corvus-maintain dr-check
```

Verify that all 6 suites pass:
- `postgres_prerequisites` (PostgreSQL >= 16, `ltree`, `pgcrypto`, `app` schema)
- `schema_revision` (Alembic `head`)
- `database_roles` (`corvus_app` `NOBYPASSRLS` + `token_hash` column hidden; `corvus_migrator` `BYPASSRLS`)
- `rls_and_triggers` (`FORCE ROW LEVEL SECURITY` on all 14 tables + 4 protection triggers enabled)
- `data_integrity` (`ltree` scopes + `audit_logs_id_seq` continuity)
- `secret_decryptability` (100% of `secret_versions` verified via AES-256-GCM)

#### Step 6 — Start Corvus & Verify All Three Auth Planes
1. Scale Corvus back up (`kubectl -n corvus scale deploy/corvus --replicas=3`) and start `oauth2-proxy`.
2. Delete temporary `corvus-restore-key` Secret / `job/corvus-maintain-restore` and shred `./recovered.env`!
3. Smoke-test all three planes:
   - **Health:** `GET /healthz` returns `200 {"status":"ok"}`.
   - **Web UI:** Sign in via OIDC and reveal a known test secret.
   - **REST API / CLI:** `corvus ls` with an existing PAT.
   - **ESO / `corvus-agent`:** Confirm `ExternalSecret` sync status is `SecretSynced` and run `sudo corvus-agent check-config` on a sample host.

---

### Scenario B: Accidental Permanent Secret Deletion / Logical Corruption

**Always check built-in non-destructive recovery first:**
1. **Trash:** Soft-deleted secrets & directories remain in **Trash** and can be restored in one click (Web UI → Trash, or `corvus trash restore <id>`).
2. **Version History:** Overwritten secrets retain every historical version (`corvus versions <path>` / `corvus rollback <path> --version N`).

**If a secret was permanently purged from Trash**, recover ONLY the affected secret(s) offline **without rolling back the live database**:

```bash
# 1. Extract the purged secret(s) directly from Tuesday's encrypted backup archive:
corvus-maintain extract-secret \
  --input s3://corvus-backups-primary/prod/corvus-backup-20261215T020000Z.corvus-backup.enc \
  --path /prod/database/primary \
  --include-deleted \
  --format yaml \
  -o ./recovered-secret.yaml

# 2. Review ./recovered-secret.yaml, then re-apply safely via corvus-cli or Web UI:
corvus yaml apply -f ./recovered-secret.yaml --dry-run
corvus yaml apply -f ./recovered-secret.yaml
shred -u ./recovered-secret.yaml
```

For bulk point-in-time recovery across many secrets (e.g., rogue script deleted an entire subtree 10 minutes ago), bootstrap a temporary CloudNativePG PITR clone (`recoveryTarget.targetTime`) or run `corvus-maintain extract-secret --prefix /prod/affected-team` against the latest snapshot.

---

### Scenario C: Database Corruption / In-Place Restore

1. Quiesce all writers: `kubectl -n corvus scale deploy/corvus --replicas=0` (or stop `corvus-app` container).
2. Run a pre-flight dry-run:
   ```bash
   corvus-maintain restore --input <ARCHIVE> --clean --confirm-overwrite --auto-migrate --dry-run
   ```
3. Execute atomic in-place replace:
   ```bash
   corvus-maintain restore --input <ARCHIVE> --clean --confirm-overwrite --auto-migrate
   ```
4. Verify `corvus-maintain dr-check` exits `0`, then scale Corvus back up.

---

### Scenario D: Upstream OIDC IdP Outage / Circular-Dependency Break-Glass

If your upstream OIDC provider (FreeIPA, Keycloak, Okta) is also down during a disaster — or its own bootstrap/TLS/DB secrets are stored inside Corvus:

- **Option 1 — Zero-Infrastructure Offline Extraction (Fastest, no Corvus server or DB needed):**
  Use `corvus-maintain recover-keys` + `corvus-maintain extract-secret --path /infra/idp/bootstrap` directly against your latest S3/local backup archive to retrieve the IdP's recovery credentials.
- **Option 2 — Existing Admin PAT:**
  Any non-expired admin `corvus_pat_*` token continues working against `/api/v1/*` immediately after DB restore (using cached `oidc_group_memberships`) with zero dependency on `oauth2-proxy` or the OIDC IdP.
- **Option 3 — Mint a Short-Lived Audited Break-Glass PAT (1–24h max):**
  ```bash
  corvus-maintain mint-breakglass-pat \
    --subject admin@example.com \
    --ttl-hours 4 \
    --reason "INC-2026-042 IdP outage recovery"
  ```
  Use the printed token with `corvus --url https://corvus.internal --token <PAT> get /infra/idp/bootstrap`. The minting event is permanently recorded in `audit_logs` (`action = mint_breakglass_pat`), and the token automatically expires after the configured TTL (or revoke it immediately via `corvus-maintain revoke-user` or `/api/v1/tokens/<id>` once the IdP is restored).

---

### Scenario E: Suspected Master KEK or Backup Compromise

1. **Rotate Master KEK immediately** (zero downtime):
   - Generate and merge new 32-byte key `v(N+1)` (`corvus-maintain generate-kek --merge-env`), deploy dual-KEK config, roll Corvus pods, and run:
     ```bash
     corvus-maintain rotate-keys --yes
     ```
   - Verify 100% of versions report `v(N+1)` via `corvus-maintain kek-status --fail-on-pending` and `corvus-maintain dr-check`, then remove compromised `vN` from `CORVUS_MASTER_KEYS_JSON` and roll pods again.
2. **Rotate X25519 Backup Keypair:** Run `corvus-maintain generate-backup-keypair`, update `CORVUS_BACKUP_RECIPIENT_KEY` on the backup `CronJob`, and re-run the offline Shamir escrow ceremony (`corvus-maintain export-recovery-kit`).
3. **Rotate Credentials Stored in Corvus:** If an attacker obtained **both** a backup archive **and** the Master KEK, treat all stored secret values as compromised and rotate downstream database passwords, API keys, TLS keys, `CORVUS_FLASK_SECRET_KEY`, `CORVUS_PROXY_SECRET`, `MachineAccount` tokens, and active PATs.

---

### Scenario F: Manual `pg_dump` / `pg_restore` DBA Procedure

When using Tier 3 native PostgreSQL dumps:

```bash
# Backup (custom format, schema + data + triggers + RLS policies):
pg_dump -U postgres -d corvus -Fc --no-owner > corvus-$(date -u +%Y%m%dT%H%M%SZ).dump

# Restore into a fresh PostgreSQL 16 database:
# 1. Pre-create extensions and dual roles FIRST:
psql -U postgres -d corvus -f deploy/compose/init-db.sql

# 2. Restore owned by corvus_migrator:
pg_restore -U postgres -d corvus --clean --if-exists --no-owner --role=corvus_migrator corvus-*.dump

# 3. MANDATORY: Verify RLS, column grants, triggers, and KEK decryptability:
corvus-maintain dr-check
```

---

## 7. DR Testing, Automated Drills & Game-Day Schedule

An untested backup is not a backup. Follow this verification cadence:

| Cadence | Check | Command |
| --- | --- | --- |
| **Daily (Automated)** | Verify latest archive integrity + SHA-256 digests | `corvus-maintain verify-backup -i <LATEST_URI> --no-verify-decrypt` |
| **Weekly / Monthly (Automated)** | Full isolated restore + `FORCE RLS` + 100% AES-256-GCM decrypt drill in ephemeral PostgreSQL 16 | `./scripts/dr-drill.sh --backup <LATEST_ARCHIVE>` (or `make dr-drill BACKUP=<ARCHIVE>`) |
| **Quarterly (Human Game-Day)** | Full Shamir M-of-N key ceremony + clean-room DR restore + break-glass PAT test | Custodians present `M` shares -> `corvus-maintain recover-keys --verify-only` -> `dr-drill.sh` |

### Printable DR Drill Sign-Off Checklist

- [ ] **Date / Operator / Environment:** `____-__-__` / `__________` / `__________`
- [ ] **Archive Tested:** URI `____________________________` (Created UTC: `____________`)
- [ ] **Key Escrow Verified:** Reconstructed keys from M-of-N Shamir shares / passphrase kit (`--verify-only` fingerprints matched)
- [ ] **Isolated Restore Succeeded:** `scripts/dr-drill.sh` or staging K8s restore completed with exit code `0`
- [ ] **`corvus-maintain dr-check` Passed:** All 6 suites `PASS` (`100%` of `secret_versions` verified decryptable, `FORCE RLS` on all 14 tables, `token_hash` hidden from `corvus_app`)
- [ ] **Measured RPO:** `_____` minutes (Target: `< 5m` PITR / `<= 24h` snapshot)
- [ ] **Measured RTO:** `_____` minutes (Target: `< 15m` PITR / `< 30m` snapshot)
- [ ] **Cleanup Confirmed:** Ephemeral DB destroyed, temporary recovered key files shredded (`shred -u`), no plaintext secrets retained
