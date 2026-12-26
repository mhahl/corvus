# RBAC & Declarative YAML/CRD Reference

Corvus models authorization using Kubernetes-style **ClusterRoles**, **Roles**, **ClusterRoleBindings**, and **RoleBindings** evaluated inside PostgreSQL Row-Level Security using `ltree` path hierarchies. Platform configuration can be managed declaratively using `apiVersion: corvus.io/v1alpha1` YAML documents.

---

## RBAC Model

### Scopes & Inheritance

| Kind | Scope | Purpose |
| --- | --- | --- |
| `ClusterRole` | `cluster` | Reusable permission template bindable at either cluster scope (`ClusterRoleBinding`) or directory scope (`RoleBinding`). |
| `Role` | `directory` | Permission template restricted to directory-scoped `RoleBinding`s (cannot be bound cluster-wide). |
| `ClusterRoleBinding` | Cluster (`scope_node_id IS NULL`) | Grants a `ClusterRole` across the entire vault and platform resources. |
| `RoleBinding` | Directory (`metadata.directoryPath`) | Grants a `ClusterRole` or `Role` on a target directory and **inherits downward** to all subdirectories and secrets via `ltree` (`scope_ltree @> node.ancestor_ltree`). |

> **Ancestor Traversal Visibility:** When a principal holds permissions on a nested directory (for example `/production/payments`), PostgreSQL RLS (`app.has_descendant_permission`) automatically grants read-only directory visibility to its ancestor path (`/production`) so the tree can be navigated without exposing sibling directories or secrets.

### Subjects

Bindings target one or more subjects in `subjects[]`:

| `kind` | `name` | Notes |
| --- | --- | --- |
| `User` | OIDC subject / email (e.g. `dev@corvus.local`) | Matches `app.subject_type = 'user'` and `app.subject_id = name`. |
| `Group` | OIDC group claim (e.g. `developers`) | Matches `app.subject_type = 'user'` when `name` is in `app.groups`. |
| `MachineAccount` | MachineAccount name (e.g. `eso-prod-cluster`) | Matches `app.subject_type = 'machine_account'` and `app.subject_id = name`. Vault reads, writes, merges, and soft-deletes are governed by bound role verbs; Trash, permanent purge, PATs, and all admin/RBAC tables remain hard-blocked in PostgreSQL RLS. |

### Resources & Verbs Reference

**Valid `resources` (`corvus/rbac/service.py`):**

| Resource | Covers |
| --- | --- |
| `directories` | Vault directories (create, list, get, rename/move, soft-delete, restore, purge) |
| `secrets` | Encrypted secrets, versions, metadata labels, expiry, trash restore/purge |
| `secretTypes` | Custom AAP-style `SecretType` schemas |
| `roles` | Custom `ClusterRole` and `Role` definitions |
| `roleBindings` | `ClusterRoleBinding` and `RoleBinding` assignments |
| `machineAccounts` | `MachineAccount` creation, token rotation, enable/disable, deletion |
| `auditLogs` | Immutable `audit_logs` inspection and CSV export |
| `*` | Wildcard matching all resources |

**Valid `verbs`:**

| Verb | Meaning |
| --- | --- |
| `get`, `list` | Read resource metadata or list collections |
| `create`, `update`, `delete` | Create, modify/rename/move, or soft-delete resources |
| `restore`, `purge` | Restore soft-deleted nodes from Trash or permanently purge them |
| `read_secret_value` | Decrypt secret payloads, inspect/diff/restore versions, unredact YAML, or fetch via ESO webhook |
| `bind` | Bypass binding anti-escalation on `roles` or `roleBindings` |
| `escalate` | Bypass role-rule anti-escalation on `roles` |
| `view_audit` | Inspect and export `auditLogs` |
| `*` | Wildcard matching all verbs |

### Built-in Seeded Roles (`seeds/01-cluster-roles.yaml`)

All built-in roles are `ClusterRole`s marked `is_builtin: true` (immutable via UI/API/YAML):

| Role Name | Resources & Verbs | Intended Audience |
| --- | --- | --- |
| `cluster-admin` | `resources: ["*"]`, `verbs: ["*"]` | Platform administrators |
| `secret-admin` | `directories`, `secrets` (`get`, `list`, `create`, `update`, `delete`, `restore`, `purge`, `read_secret_value`); `roleBindings` (`get`, `list`, `create`, `update`, `delete`) | Directory owners / team leads |
| `secret-editor` | `directories`, `secrets` (`get`, `list`, `create`, `update`, `delete`, `read_secret_value`) | Engineers managing secrets (cannot purge or edit RBAC) |
| `secret-viewer` | `directories` (`get`, `list`); `secrets` (`get`, `list`, `read_secret_value`) | Read-only engineers and services |
| `secret-metadata-viewer` | `directories`, `secrets` (`get`, `list`) | Expiry/inventory viewers without decryption access |
| `secret-reader` | `secrets` (`get`, `list`, `read_secret_value`) | Least-privilege read-only role for workload `MachineAccount`s (e.g. ESO `ExternalSecret`) |
| `secret-readwrite` | `directories` (`get`, `list`, `create`); `secrets` (`get`, `list`, `create`, `update`, `delete`, `read_secret_value`) | Least-privilege read-write role for workload `MachineAccount`s (supports `skip_unchanged`, `property` merges, and soft-delete cleanup without directory deletes) |
| `secret-writer` | `directories` (`get`, `list`, `create`); `secrets` (`get`, `list`, `create`, `update`, `delete`) | Write-only role for workload `MachineAccount`s to push/soft-delete secrets without decrypting existing values |
| `secret-escrow` | `directories` (`get`, `create`); `secrets` (`get`, `create`, `update`) | Strict write-only escrow role for host rotation `MachineAccount`s (e.g. `corvus-agent`) without decrypt, list, or delete |
| `audit-viewer` | `auditLogs` (`get`, `list`, `view_audit`) | Security & compliance auditors |

### Anti-Escalation Rules

Corvus enforces Kubernetes-style anti-escalation in `corvus/rbac/service.py`:

- **Creating or updating a Role:** The caller must hold every `(resource, verb)` pair defined in `rules` (at cluster scope), **unless** the caller holds `roles:escalate`.
- **Creating, updating, or moving a RoleBinding:** The caller must hold every `(resource, verb)` pair granted by the referenced role at the target `scope_ltree`, **unless** the caller holds `roles:bind` or `roleBindings:bind` at that scope.
- **Directory-scoped Role constraint:** A `Role` (`scope: directory`) cannot be referenced by a `ClusterRoleBinding`, and cannot be switched from `cluster` to `directory` while cluster-wide bindings reference it (`409`).

---

## Declarative Configuration CRDs (`corvus.io/v1alpha1`)

Multi-document YAML can be dry-run or applied in the Web UI (**YAML Console** at `/yaml`) or via `POST /api/v1/yaml`, and exported via `GET /api/v1/yaml` (configuration export never includes plaintext secret values).

> **Note:** Plaintext `kind: Secret` documents are **intentionally rejected** on `/yaml` and `POST /api/v1/yaml`. Manage individual secrets via the Web UI, REST API (`/api/v1/secrets`), or the single-secret YAML endpoints (`/secrets/from-yaml`, `/api/v1/secrets/{id}/yaml`).

All 7 supported configuration kinds share `apiVersion: corvus.io/v1alpha1` and `metadata.name` matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`:

### 1. `ClusterRole` & `Role`

```yaml
apiVersion: corvus.io/v1alpha1
kind: Role # or ClusterRole
metadata:
  name: payments-secret-rotator
  description: Rotate secret values under bound directories without delete/purge.
rules:
  - apiGroups: ["corvus.io"]
    resources: ["directories"]
    verbs: ["get", "list"]
  - apiGroups: ["corvus.io"]
    resources: ["secrets"]
    verbs: ["get", "list", "update", "read_secret_value"]
```

### 2. `ClusterRoleBinding` & `RoleBinding`

`RoleBinding` requires `metadata.directoryPath`; `ClusterRoleBinding` omits it.

```yaml
apiVersion: corvus.io/v1alpha1
kind: RoleBinding
metadata:
  name: payments-developers
  directoryPath: /production/payments
roleRef:
  kind: ClusterRole # or Role
  name: secret-editor
subjects:
  - kind: Group
    name: developers
  - kind: User
    name: alice@corvus.local
```

```yaml
apiVersion: corvus.io/v1alpha1
kind: ClusterRoleBinding
metadata:
  name: security-auditors
roleRef:
  kind: ClusterRole
  name: audit-viewer
subjects:
  - kind: Group
    name: auditors
```

### 3. `Directory`

Creates the directory and any missing parent segments (`ensure_directory_hierarchy`), returning `created` or `unchanged`:

```yaml
apiVersion: corvus.io/v1alpha1
kind: Directory
metadata:
  name: payments
spec:
  path: /production/payments
```

### 4. `SecretType`

Defines an AAP-style custom credential schema (or a flexible key-value type using `inputs.allow_extra_fields: true`, as in the built-in `kv` `SecretType`). Supported field `type`s are `string`, `integer`, and `boolean`; `choices` is supported for `string` fields. Built-in types seeded in `seeds/02-secret-types.yaml`: `text`, `certificate`, `ssh-key`, `account`, and `kv`.

```yaml
apiVersion: corvus.io/v1alpha1
kind: SecretType
metadata:
  name: postgres-dsn
spec:
  displayName: PostgreSQL Connection
  description: Host, database, port, TLS mode, and credentials.
  inputs:
    fields:
      - id: host
        label: Hostname
        type: string
        secret: false
      - id: port
        label: Port
        type: integer
        secret: false
        default: 5432
      - id: username
        label: Username
        type: string
        secret: false
      - id: password
        label: Password
        type: string
        secret: true
      - id: sslmode
        label: SSL Mode
        type: string
        secret: false
        choices: ["disable", "require", "verify-full"]
        default: require
    required:
      - host
      - username
      - password
```

### 5. `MachineAccount`

Declaratively creates or updates a `MachineAccount`'s `description` and `enabled` state (tokens are never embedded in YAML; mint/rotate tokens via the UI or `/api/v1/machine-accounts` API):

```yaml
apiVersion: corvus.io/v1alpha1
kind: MachineAccount
metadata:
  name: eso-prod-cluster
spec:
  description: External Secrets Operator reader for prod-us-east
  enabled: true
```

---

## Single-Secret YAML (`kind: Secret`)

Corvus supports viewing, creating, and editing individual secrets as single-document `corvus.io/v1alpha1` `Secret` YAML (`corvus/crd/secret_yaml.py`).

```yaml
apiVersion: corvus.io/v1alpha1
kind: Secret
metadata:
  name: db-credentials
  path: /production/payments/db-credentials
  labels:
    env: production
    corvus.io/tier: gold
spec:
  secretType: account
  expiresAt: "2027-06-01T00:00:00+00:00"
  data:
    username: payments_svc
    password: <REDACTED>
    url: postgres://db.internal:5432/payments
    notes: ""
```

### Creation vs. Edit Semantics

- **Creating from YAML** (`/secrets/from-yaml`):
  - Specify `metadata.path` (e.g. `/production/payments/db-credentials`) **or** `metadata.name` + optional `metadata.directoryPath`. Parent directories must already exist.
  - Rejects `<REDACTED>` placeholders on secret fields — plaintext values must be supplied on creation.
  - Supports `dry_run` validation inside a database savepoint before committing.
- **Exporting Secret YAML** (`GET /api/v1/secrets/{id}/yaml` or Web UI YAML tab):
  - Redacted by default: fields with `secret: true` render as `<REDACTED>`.
  - Passing `?unredact=true` (or clicking **Unredact** in the UI) performs an audited `reveal_secret` decrypt and formats multiline values (such as PEM certificates and SSH private keys) using YAML `|` literal blocks.
- **Applying Edited Secret YAML** (`POST /api/v1/secrets/{id}/yaml` or Web UI **Apply YAML**):
  - **Secret field preservation:** Leaving a secret field as `<REDACTED>` or omitting it from `spec.data` preserves the existing encrypted value (requires `secrets:read_secret_value` permission).
  - **Version bumps vs. in-place edits:** Changing any field in `spec.data` creates a new immutable `SecretVersion`. Updating only `metadata.labels`, `spec.expiresAt`, or `metadata.name` updates the secret in-place without incrementing `current_version`.
  - **Restrictions:** `spec.secretType` cannot be changed via YAML edit, and moving a secret to a different parent directory is rejected (use **Rename / Move** or `PATCH /api/v1/secrets/{id}`).
