# User & Admin Web UI Guide

This guide covers day-to-day usage and administration of Corvus through the Web UI (served behind `oauth2-proxy`).

---

## Navigation & Workspace

Corvus uses a collapsible navigation rail organized into four sections:

| Section | Item | Route | Visibility |
| --- | --- | --- | --- |
| **Vault** | Secrets | `/` | All authenticated users (tree filtered by RLS) |
| **Vault** | Expiring | `/expiring` | All users (badge shows expired/expiring count) |
| **Vault** | Trash | `/trash` | Users with `delete`, `restore`, or `purge` permissions |
| **Access** | Groups | `/groups` | All users (shows synced OIDC groups) |
| **Access** | RBAC | `/rbac` | Users with `roles` or `roleBindings` permissions |
| **Access** | Machine accounts | `/machine-accounts` | Users with `machineAccounts` permissions |
| **Platform** | Secret types | `/secret-types` | All users (custom type management gated by RBAC) |
| **Platform** | Audit logs | `/audit` | Users with `auditLogs:list` or `auditLogs:view_audit` |
| **Account** | Profile | `/profile` | All users |
| **Account** | Settings | `/settings` | All users |

### Quick Search (`Ctrl+K` / `⌘K`)

Press `Ctrl+K` (or `⌘K` on macOS) from any page to open the command palette. Search supports:

- **Free-text matching:** Matches secret names, paths, directory names, roles, and groups.
- **Label key=value filtering:** Combine label tokens with text tokens using `AND` semantics, e.g.:
  `env=prod corvus.io/tier=gold db`

---

## Directories & Secrets

### Naming & Paths

All directory and secret names must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`. Paths are normalized with a leading `/` (for example `/production/payments/db-password`).

### Creating Secrets

1. **Standard Form:** Select a directory in the Vault tree, click **New secret**, choose a `SecretType`, fill in the fields, optional KV labels, optional expiry, and an optional change note.
2. **New Secret from YAML:** Click **New secret from YAML** (`/secrets/from-yaml`) to paste or edit a single `corvus.io/v1alpha1` `kind: Secret` document with **Dry run** validation before creating.

### Audited Field Reveal & Auto-Masking

Sensitive fields (`secret: true`) remain masked by default. Clicking **Reveal** triggers an audited `POST /nodes/<id>/reveal/<field_id>` request (`reveal_secret` audit event) and displays the plaintext value with an automatic re-masking countdown (`CORVUS_REVEAL_TIMEOUT_SECONDS`, default `60` seconds).

### Rename, Move & Duplicate

Use **Actions → Rename / move** on any directory or secret to rename it or move it to another parent directory (or root `/`). PostgreSQL triggers automatically update `full_path` and `ancestor_ltree` across all descendants. Use **Actions → Duplicate** on any secret to copy its decrypted fields, `SecretType`, labels, and expiry into a new secret in the same or another directory.

---

## Secret Types & Automatic Inspection

Corvus ships with four built-in `SecretType`s (`seeds/02-secret-types.yaml`):

| Type | Fields (`*` = required, `🔒` = encrypted/masked) | Automatic Non-Sensitive Inspection |
| --- | --- | --- |
| `text` | `content`\*🔒, `notes` | — |
| `certificate` | `certificate`\*, `private_key`\*🔒, `ca_chain`, `passphrase`🔒 | Parses X.509 PEM: extracts `subject_cn`, `issuer_cn`, `not_before`, `not_after`, `days_remaining`, `expired`, up to 10 DNS `sans`, and `serial_hex`. Automatically populates secret expiry from `not_after` if no explicit expiry is set. |
| `ssh-key` | `key_type` (`ed25519` \| `rsa` \| `ecdsa`), `public_key`, `private_key`\*🔒, `passphrase`🔒 | Parses OpenSSH public key: extracts `algorithm` (e.g. `ed25519`, `rsa-4096`) and `fingerprint_sha256` (`SHA256:...`). |
| `account` | `username`\*, `password`\*🔒, `url`, `notes` | — |

### Custom Secret Types (`/secret-types`)

Users with `secretTypes:create`/`update`/`delete` can define custom AAP-style schemas with fields of type `string`, `integer`, or `boolean`, optional `choices` (for `string` fields), `secret: true|false`, `multiline: true|false`, `default`, `help_text`, and `required` field lists. Built-in secret types cannot be modified or deleted, and custom types cannot be deleted while referenced by any secret.

---

## Versions, Diffs & Rollback

Every update to a secret's payload creates a new immutable `SecretVersion` encrypted with a fresh 256-bit DEK:

- **History & Inspection:** Open the **Versions** tab on a secret to view version numbers, KEK versions (`v1`, `v2`, …), timestamps, authors, and `change_note`s. Clicking **Inspect** decrypts that historical version (audited).
- **Version Diff:** Compare any two versions side-by-side. Secret fields are masked by default; toggle **Reveal** for an audited unmasked diff (`reveal_secret`).
- **Restore:** Restoring a historical version decrypts its payload and writes it as a **new** active version (never mutating past versions).

---

## KV Metadata Labels

Secrets support up to **64** Kubernetes-label-formatted key/value pairs (`corvus/secrets/metadata.py`) stored in `custom_metadata`:

- **Key format:** Optional lowercase DNS subdomain prefix (≤ 253 chars) + `/` + 1–63 char name (`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`), e.g. `env`, `corvus.io/tier`.
- **Value format:** Empty string `""` (marker label) or 1–63 chars matching the same alphanumeric start/end pattern. Booleans and unquoted numbers in YAML must be quoted strings (e.g. `"true"`, `"123"`).
- **In-place updates:** Editing labels does **not** create a new `SecretVersion` or alter `current_version`.

---

## Expiry Management & Trash

### Expiry Dashboard (`/expiring`)

Secrets with `expires_at` are evaluated against UTC `NOW()` and `CORVUS_EXPIRY_WARNING_DAYS` (default `30`):

- `none`: No `expires_at` set.
- `active`: `expires_at` is more than `warning_days` away.
- `expiring`: `expires_at` is within `warning_days` (including `<24h`).
- `expired`: `expires_at <= NOW()`.

Filter `/expiring` by `all`, `expired`, `7`, `30`, or `90` days. Expired secrets remain readable (warn-only) so automated consumers do not suffer unexpected outages.

### Soft-Delete & Trash (`/trash`)

- Deleting a secret or directory (with optional recursive delete) sets `deleted_at` and moves it to **Trash**.
- Users with `restore` can restore deleted items back to their original path.
- Users with `purge` can permanently delete individual items or **Empty trash**.

---

## Profile, Groups, Settings & Admin Screens

- **Profile (`/profile`):** Shows your OIDC identity, synced groups, effective RBAC bindings (`app.get_my_effective_bindings()`), your 10 most recent audit events, **Personal Access Tokens**, and a **Copy login command** button.
- **Copy login command (`/cli-login`):** OpenShift-style CLI login page accessible from **Profile**, the bottom-left user menu dropdown, and `Ctrl+K` Quick Search. Renders a non-minting **Display token** gate (default 1-day TTL with 1/7/30-day presets, capped by `pat_max_ttl_days`) and generates ready-to-paste `corvus login` commands alongside the zero-clipboard OIDC device-flow command.
- **CLI Device Approval (`/device`):** Browser approval screen for `corvus login` OIDC device flow, displaying the verification code, client host, source IP, and selectable token lifetime before issuing a one-time encrypted PAT.
- **Settings (`/settings`):** Theme and workspace preferences for all users; admins (`roles:update`) can also configure application branding (`app_name`), reveal auto-hide timeout, expiry warning window, ESO audit deduplication window, PAT max TTL cap, audit retention days, sign-out URL, and the global environment classification banner.
- **Groups (`/groups`):** Lists OIDC groups and synced members visible to you.
- **RBAC (`/rbac`):** Create/edit/delete custom `ClusterRole`s, `Role`s, `ClusterRoleBinding`s, and `RoleBinding`s (subject to anti-escalation).
- **Machine accounts (`/machine-accounts`):** Create read-only `MachineAccount`s (`corvus_ma_...`), copy the one-time token, enable/disable accounts, rotate tokens, or delete accounts. Also includes the inline ESO setup helper.
- **YAML Console (`/yaml`):** Export all accessible configuration CRDs or dry-run/apply multi-document `corvus.io/v1alpha1` YAML.
- **Audit logs (`/audit`):** Filter immutable audit events by `action`, `actor`, `status` (`allow`/`deny`), `path`, and UTC date range (`date_from` / `date_to`), and export filtered results to CSV (`/audit/export`).
- **Settings (`/settings`):** Switch between Sigaint Dark/Light themes and view active Master KEK version encryption coverage stats.
