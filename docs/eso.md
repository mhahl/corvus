# External Secrets Operator (ESO) Integration

Corvus supports **both directions** of [External Secrets Operator](https://external-secrets.io/) (`external-secrets.io/v1` / `v1alpha1`) via the Generic **Webhook** provider:

- **Pull secrets (`ExternalSecret`):** `GET` / `POST /api/v1/eso/webhook` (single-secret, audit-deduped pull plane with warn-only expiry metadata).
- **Push & clean up secrets (`PushSecret`):** `PUT` / `POST` / `DELETE /api/v1/secrets/by-path` (plus `GET /api/v1/secrets/by-path` for `SecretExists`), supporting both structured Corvus `SecretType`s (`text`, `account`, `certificate`, `ssh-key`, custom) and the built-in flexible key-value **`kv`** type.

---

## Security Model & Built-In Workload Roles

- **RBAC-governed `MachineAccount`s:** Bind each ESO `MachineAccount` (`corvus_ma_<prefix>_<secret>`) to the least-privilege built-in `ClusterRole` required on its target directory subtree:

| Built-In Role | Capabilities | Best For |
| --- | --- | --- |
| `secret-reader` | `secrets`: `get`, `list`, `read_secret_value` | Pull-only `ExternalSecret` consumers |
| `secret-readwrite` | `directories`: `get`, `list`, `create`; `secrets`: `get`, `list`, `create`, `update`, `delete`, `read_secret_value` | Full `ExternalSecret` + `PushSecret` (supports `?skip_unchanged=true`, `?property=` merges, and `deletionPolicy: Delete`) |
| `secret-writer` | `directories`: `get`, `list`, `create`; `secrets`: `get`, `list`, `create`, `update`, `delete` | Write-only `PushSecret` clusters that should push/delete whole secrets without decrypting existing values |

- **PostgreSQL `FORCE ROW LEVEL SECURITY` hard boundaries:** Even when a `MachineAccount` holds `secret-readwrite` or `secret-editor`, PostgreSQL RLS **permanently blocks** `machine_account` principals from viewing Trash, restoring from Trash, permanently purging secret versions, minting PATs, or mutating `roles`, `role_bindings`, `secret_types`, or `machine_accounts`. Soft-deleted secrets pushed with `deletionPolicy: Delete` move to Corvus Trash so human administrators can still audit or recover them.
- **Pull plane isolation:** `/api/v1/eso/webhook` accepts **only** `MachineAccount` Bearer tokens (proxy headers, session cookies, and user PATs are rejected with `401`). Bulk `prefix` and `selector` queries are rejected with `400`.
- **Warn-only expiry:** Expired secrets continue returning `HTTP 200` on pull so scheduled refreshes never cause unexpected cluster outages, while `metadata.expired=true` is recorded in both the response and `audit_logs`.
- **Zero audit / version spam:**
  - Repeated identical `eso_fetch` `"allow"` DB audit records on `/api/v1/eso/webhook` are deduplicated within `CORVUS_ESO_AUDIT_DEDUPE_SECONDS` (default `300`s; `0` logs every poll).
  - Periodic `PushSecret` refreshes using `?skip_unchanged=true` skip creating duplicate `SecretVersion`s and emit no DB audit rows when payload, labels, and expiry are unchanged.

---

## ESO API Contract Summary

### 1. Pull Endpoint: `GET` / `POST /api/v1/eso/webhook`

| Query / JSON Param | Required | Description |
| --- | --- | --- |
| `path` | One of `path` or `id` | Secret path (e.g. `/production/payments/db` or `production/payments/db`). |
| `id` | One of `path` or `id` | Secret UUID. |
| `version` | No | Pin to a specific immutable `SecretVersion` integer (`>= 1`). Empty `&version=` is ignored. |
| `property` | No | Optional field/key name (`{{ .remoteRef.property }}`). Empty `&property=` is ignored. If specified and missing from decrypted `data`, returns `404` (`NoSecretErr`). |

**Response (`200 OK`):**

```json
{
  "id": "b1b7f2f0-3c4a-4e2f-9e1a-123456789abc",
  "path": "/production/payments/db",
  "name": "db",
  "type": "account",
  "version": 2,
  "data": {
    "username": "payments_svc",
    "password": "decrypted-secret-value",
    "url": "postgres://db.internal:5432/payments",
    "notes": ""
  },
  "metadata": {
    "created_by": "admin@corvus.local",
    "created_at": "2026-12-01T10:00:00+00:00",
    "updated_at": "2026-12-10T14:30:00+00:00",
    "expires_at": "2027-06-01T00:00:00+00:00",
    "expired": false,
    "days_remaining": 168,
    "non_sensitive": {
      "field_username": "payments_svc",
      "field_url": "postgres://db.internal:5432/payments"
    },
    "labels": {
      "env": "production"
    }
  }
}
```

### 2. Push / Exists / Delete Endpoint: `/api/v1/secrets/by-path`

| Method | Purpose in ESO | Key Query Parameters | Status Codes |
| --- | --- | --- | --- |
| `GET` | `SecretExists` metadata check (no plaintext decrypted) | `path=<remoteKey>` | `200` (exists), `404` (missing/RLS-hidden) |
| `PUT` / `POST` | `PushSecret` create or update (`POST` defaults `create=true`, `PUT` uses `create=true`) | `path`, `create=true`, `secret_type=kv\|text\|account\|certificate\|ssh-key`, `format=envelope\|raw`, `property=<key>`, `skip_unchanged=true`, `if_not_exists=true`, `create_parents=true`, `change_note=...` | `201` (created), `200` (updated or `unchanged: true`), `400` (invalid schema), `403` (RBAC), `409` (`secret_type` mismatch) |
| `DELETE` | `PushSecret` `deletionPolicy: Delete` (soft-deletes to Trash, or removes one `?property=<key>`) | `path`, `property=<key>` (optional), `ignore_not_found=true` (optional) | `200` (deleted or ignored), `400` (required field), `403` (missing `secrets:delete` / `update`), `404` (missing) |

**Payload formats accepted on `PUT` / `POST /api/v1/secrets/by-path`:**

1. **`?format=raw`** (recommended for ESO `kv` whole-secret pushes with empty `body:`): The entire JSON object body is stored directly as `data` (e.g. `{"DB_HOST": "pg", "tls.crt": "-----BEGIN CERTIFICATE-----\n..."}`). Safely handles multi-line PEMs, quotes, and special characters without Go template escaping.
2. **`?format=envelope`** (default): Standard Corvus envelope `{"secret_type": "account", "data": {...}, "labels": {...}, "expires_at": "...", "change_note": "..."}`.
3. **`?property=<key>`** (single-field merge): Accepts `{"value": "..."}`, `{"data": {"<key>": "..."}}`, `{"<key>": "..."}`, `{"<remoteKey>": "..."}` (ESO's default single-key body), or raw `text/plain`. Merges into the existing secret without overwriting sibling fields (requires `secrets:read_secret_value`).
4. **Empty template params & `Content-Type`:** Empty `&property=`, `&secret_type=`, and `&version=` are ignored automatically, and JSON bodies are parsed even if `Content-Type: application/json` is omitted.

---

## 1. Create & Bind a MachineAccount in Corvus

1. In Corvus, open **Machine accounts** (`/machine-accounts`) and click **New machine account** (e.g. `eso-prod-cluster`), or mint one via `POST /api/v1/machine-accounts` using an admin Personal Access Token.
2. Copy the one-time Bearer token (`corvus_ma_<prefix>_<secret>`). Corvus stores only an Argon2id hash.
3. Bind `secret-reader` (pull-only), `secret-readwrite` (pull + push + soft-delete), or `secret-writer` (write-only push + soft-delete) on the target directory:

```yaml
# Pull-only binding (ExternalSecret only)
apiVersion: corvus.io/v1alpha1
kind: RoleBinding
metadata:
  name: eso-prod-reader
  directoryPath: /production
roleRef:
  kind: ClusterRole
  name: secret-reader
subjects:
  - kind: MachineAccount
    name: eso-prod-reader
---
# Read-write binding (ExternalSecret + PushSecret + deletionPolicy: Delete)
apiVersion: corvus.io/v1alpha1
kind: RoleBinding
metadata:
  name: eso-prod-readwrite
  directoryPath: /production/k8s-synced
roleRef:
  kind: ClusterRole
  name: secret-readwrite
subjects:
  - kind: MachineAccount
    name: eso-prod-cluster
```

> **Note:** Directory bindings inherit downward to all subdirectories and secrets. Never bind `cluster-admin` to an ESO `MachineAccount`.

---

## 2. Create the Kubernetes Auth Secret

The ESO Webhook provider **requires** the label `external-secrets.io/type: webhook` on any Kubernetes `Secret` referenced by `spec.provider.webhook.secrets`:

```bash
kubectl -n external-secrets create secret generic corvus-eso-token \
  --from-literal=token='corvus_ma_<prefix>_<secret>' \
  --dry-run=client -o yaml | kubectl apply -f -

kubectl -n external-secrets label secret corvus-eso-token \
  external-secrets.io/type=webhook --overwrite
```

---

## 3. Pulling Secrets (`ExternalSecret`)

### Reusable Pull `SecretStore` / `ClusterSecretStore`

Notice the **bracket-notation JSONPath** (`$.data['{{ .remoteRef.property }}']`) and `&property={{ .remoteRef.property }}`: this safely supports both standard Corvus fields (`username`, `password`) and Kubernetes `kv` keys containing dots or hyphens (`tls.crt`, `.dockerconfigjson`, `app-config.yaml`), while returning clean `404` (`NoSecretErr`) when a requested property does not exist.

```yaml
apiVersion: external-secrets.io/v1
kind: ClusterSecretStore
metadata:
  name: corvus-pull
spec:
  conditions:
    - namespaces:
        - payments
        - checkout
  provider:
    webhook:
      url: "http://corvus.corvus.svc.cluster.local:8080/api/v1/eso/webhook?path={{ .remoteRef.key }}&version={{ .remoteRef.version }}&property={{ .remoteRef.property }}"
      method: GET
      headers:
        Authorization: "Bearer {{ .auth.token }}"
      secrets:
        - name: auth
          secretRef:
            name: corvus-eso-token
            namespace: external-secrets
      result:
        jsonPath: "{{ if .remoteRef.property }}$.data['{{ .remoteRef.property }}']{{ else }}$.data{{ end }}"
      # Optional custom CA bundle:
      # caProvider:
      #   type: ConfigMap
      #   name: corvus-root-ca
      #   key: ca.crt
      #   namespace: external-secrets
      timeout: "10s"
```

### `ExternalSecret` Examples

#### A. Explicit Field Mapping (`spec.data`)

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: payments-db
  namespace: payments
spec:
  refreshInterval: 15m
  secretStoreRef:
    name: corvus-pull
    kind: ClusterSecretStore
  target:
    name: payments-db-credentials
    creationPolicy: Owner
  data:
    - secretKey: DB_USER
      remoteRef:
        key: /production/payments/db
        property: username
    - secretKey: DB_PASS
      remoteRef:
        key: /production/payments/db
        property: password
        # version: "3"  # Optional: pin to an immutable SecretVersion
```

#### B. Extract All Fields in One Request (`spec.dataFrom`) — Works with `kv` and Structured Types

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: payments-app-config
  namespace: payments
spec:
  refreshInterval: 15m
  secretStoreRef:
    name: corvus-pull
    kind: ClusterSecretStore
  target:
    name: payments-app-config
    creationPolicy: Owner
  dataFrom:
    - extract:
        key: /production/k8s-synced/payments-app-config
```

#### C. TLS Certificate Secret (`kubernetes.io/tls`)

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: ingress-tls
  namespace: payments
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: corvus-pull
    kind: ClusterSecretStore
  target:
    name: ingress-tls
    creationPolicy: Owner
    template:
      type: kubernetes.io/tls
      data:
        tls.crt: "{{ .certificate }}"
        tls.key: "{{ .private_key }}"
        ca.crt: "{{ .ca_chain }}"
  data:
    - secretKey: certificate
      remoteRef:
        key: /production/payments/ingress-cert
        property: certificate
    - secretKey: private_key
      remoteRef:
        key: /production/payments/ingress-cert
        property: private_key
    - secretKey: ca_chain
      remoteRef:
        key: /production/payments/ingress-cert
        property: ca_chain
```

---

## 4. Pushing Secrets (`PushSecret`)

Because ESO's Webhook `SecretStore` defines a single HTTP `method` per store, configure a dedicated **push `SecretStore` / `ClusterSecretStore`** (using `PUT` or `POST` against `/api/v1/secrets/by-path`) alongside your pull store.

### A. Push Whole Kubernetes Secrets as `kv` (Lossless Raw JSON — Recommended)

Omitting `body:` lets ESO JSON-marshal the Kubernetes `Secret` keys directly, avoiding Go template escaping issues on multiline PEMs, quotes, or JSON strings. Adding `&skip_unchanged=true` prevents version spam on periodic `refreshInterval` syncs.

```yaml
apiVersion: external-secrets.io/v1
kind: ClusterSecretStore
metadata:
  name: corvus-push-kv
spec:
  provider:
    webhook:
      url: "http://corvus.corvus.svc.cluster.local:8080/api/v1/secrets/by-path?path={{ .remoteRef.remoteKey }}&create=true&secret_type=kv&format=raw&skip_unchanged=true&property={{ .remoteRef.property }}"
      method: PUT
      headers:
        Content-Type: application/json
        Authorization: "Bearer {{ .auth.token }}"
      secrets:
        - name: auth
          secretRef:
            name: corvus-eso-token
            namespace: external-secrets
      timeout: "10s"
```

**Push an entire Kubernetes Secret (all keys including `tls.crt`, `API_KEY`, `.dockerconfigjson`):**

```yaml
apiVersion: external-secrets.io/v1alpha1
kind: PushSecret
metadata:
  name: push-app-config
  namespace: payments
spec:
  refreshInterval: 15m
  updatePolicy: Replace
  deletionPolicy: Delete # Soft-deletes to Corvus Trash when PushSecret is deleted (requires secret-readwrite or secret-writer)
  secretStoreRefs:
    - name: corvus-push-kv
      kind: ClusterSecretStore
  selector:
    secret:
      name: generated-app-config
  data:
    - match:
        remoteRef:
          remoteKey: /production/k8s-synced/payments-app-config
```

### B. Push a Single Field (`remoteRef.property`) into a Structured or `kv` Secret

Use Sprig's `toJson` function so quotes and newlines are always JSON-escaped cleanly. Corvus merges the pushed property into the existing secret without modifying sibling fields (requires `secret-readwrite`):

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: corvus-push-property
  namespace: payments
spec:
  provider:
    webhook:
      url: "http://corvus.corvus.svc.cluster.local:8080/api/v1/secrets/by-path?path={{ .remoteRef.remoteKey }}&create=true&skip_unchanged=true&property={{ .remoteRef.property }}"
      method: PUT
      headers:
        Content-Type: application/json
        Authorization: "Bearer {{ .auth.token }}"
      body: '{"value": {{ index .remoteRef .remoteRef.remoteKey | toJson }}}'
      secrets:
        - name: auth
          secretRef:
            name: corvus-eso-token
      timeout: "10s"
---
apiVersion: external-secrets.io/v1alpha1
kind: PushSecret
metadata:
  name: push-db-password
  namespace: payments
spec:
  refreshInterval: 1h
  updatePolicy: Replace
  deletionPolicy: None
  secretStoreRefs:
    - name: corvus-push-property
      kind: SecretStore
  selector:
    secret:
      name: postgres-generated-creds
  data:
    - match:
        secretKey: password
        remoteRef:
          remoteKey: /production/k8s-synced/payments-db
          property: password
```

### C. Push a Structured Corvus `certificate` Secret (e.g. from cert-manager)

Push a `cert-manager` TLS secret into Corvus's structured `certificate` `SecretType` so Corvus automatically parses X.509 `Subject CN`, `Issuer`, and `Not After` expiry tracking:

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: corvus-push-cert
  namespace: payments
spec:
  provider:
    webhook:
      url: "http://corvus.corvus.svc.cluster.local:8080/api/v1/secrets/by-path?path={{ .remoteRef.remoteKey }}&create=true&secret_type=certificate&skip_unchanged=true"
      method: PUT
      headers:
        Content-Type: application/json
        Authorization: "Bearer {{ .auth.token }}"
      body: |
        {
          "secret_type": "certificate",
          "data": {
            "certificate": {{ index .remoteRef "tls.crt" | toJson }},
            "private_key": {{ index .remoteRef "tls.key" | toJson }},
            "ca_chain": {{ index .remoteRef "ca.crt" | default "" | toJson }}
          },
          "labels": {"managed-by": "external-secrets"}
        }
      secrets:
        - name: auth
          secretRef:
            name: corvus-eso-token
      timeout: "10s"
```

### D. `updatePolicy: IfNotExists`

Append `&if_not_exists=true` to the push `SecretStore` URL so Corvus skips overwriting an already-populated secret (or already-set `property`) and returns `200 OK` with `{"created": false, "unchanged": true, "skipped": "if_not_exists"}`.

---

## 5. Verification, Rotation & Troubleshooting

### Verify Pull & Push Directly with `curl`

```bash
export CORVUS_URL="https://corvus.example.com"
export MA_TOKEN="corvus_ma_<prefix>_<secret>"

# 1. Push a kv secret (raw Kubernetes Secret map)
curl -fsS -X PUT \
  -H "Authorization: Bearer $MA_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"DB_HOST":"pg.internal","DB_PASS":"s3cr3t","tls.crt":"-----BEGIN CERTIFICATE-----\n..."}' \
  "$CORVUS_URL/api/v1/secrets/by-path?path=/production/k8s-synced/app-config&create=true&secret_type=kv&format=raw&skip_unchanged=true" | jq .

# 2. Repeat identical push -> 200 OK with unchanged: true (no version bump)
curl -fsS -X PUT \
  -H "Authorization: Bearer $MA_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"DB_HOST":"pg.internal","DB_PASS":"s3cr3t","tls.crt":"-----BEGIN CERTIFICATE-----\n..."}' \
  "$CORVUS_URL/api/v1/secrets/by-path?path=/production/k8s-synced/app-config&create=true&secret_type=kv&format=raw&skip_unchanged=true" | jq '{created, unchanged, version: .version.version}'

# 3. Pull back via ESO webhook (whole secret or single dotted property)
curl -fsS -H "Authorization: Bearer $MA_TOKEN" \
  "$CORVUS_URL/api/v1/eso/webhook?path=/production/k8s-synced/app-config&property=tls.crt" | jq .

# 4. Merge a single property without overwriting sibling keys
curl -fsS -X PUT \
  -H "Authorization: Bearer $MA_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"value":"rotated-s3cr3t"}' \
  "$CORVUS_URL/api/v1/secrets/by-path?path=/production/k8s-synced/app-config&create=true&skip_unchanged=true&property=DB_PASS" | jq .

# 5. Soft-delete (moves to Trash; ignore_not_found=true makes retries idempotent)
curl -fsS -X DELETE \
  -H "Authorization: Bearer $MA_TOKEN" \
  "$CORVUS_URL/api/v1/secrets/by-path?path=/production/k8s-synced/app-config&ignore_not_found=true" | jq .
```

### Check ESO Reconciliation Status in Kubernetes

```bash
kubectl -n payments get secretstore,externalsecret,pushsecret
kubectl -n payments describe externalsecret payments-db
kubectl -n payments describe pushsecret push-app-config
```

### Rotating a MachineAccount Token

1. On **Machine accounts** (`/machine-accounts`), choose **Rotate** (or `POST /api/v1/machine-accounts/<id>/rotate`).
2. Update the Kubernetes `corvus-eso-token` secret with the newly issued token (keeping the `external-secrets.io/type: webhook` label).
3. Rotation takes effect immediately in Corvus with no cache staleness.

### Common Issues

- **`SecretStore` cannot read `corvus-eso-token`:** Ensure the Kubernetes `Secret` carries the label `external-secrets.io/type: webhook`.
- **Connection timeout from ESO pods:** Corvus's default `NetworkPolicy` (`deploy/kustomize/base/networkpolicy.yaml`) allows port `8080` ingress only from pods in the `external-secrets` namespace (matched via `kubernetes.io/metadata.name: external-secrets`).
- **`404 Secret not found or access denied`:** Verify the `RoleBinding` binds `secret-reader` or `secret-readwrite` to `MachineAccount:<name>` at or above the secret's directory, and if `?property=` is set, verify the key exists in `data`.
- **`409 Conflict` on push:** An existing secret at `path` has a different `secret_type` than the explicit `secret_type` sent by the push store. Omit `secret_type` to update in its existing type or target a different path.
- **`403` on partial `?property=` merge:** The `MachineAccount` is bound to a write-only role (`secret-writer` / `secret-escrow`). Bind `secret-readwrite` so Corvus can preserve sibling fields safely.
- **Expired secret warnings:** Filter **Audit logs** (`/audit`) or `GET /api/v1/audit?action=eso_fetch` for `details.expired=true`, or run `flask --app corvus:create_app check-expiring` as documented in [Deployment & Operations](deployment-and-operations.md).

---

## Related Documentation

- [Security Architecture](security-architecture.md) — MachineAccount RLS & audit deduplication
- [RBAC & Declarative YAML](rbac-and-yaml.md) — `secret-reader`, `secret-readwrite`, `secret-writer`, `secret-escrow` roles and `kv` `SecretType`
- [REST API v1 Reference](api.md) — Full `/api/v1/secrets/by-path` and `MachineAccount` API reference
- [Deployment & Operations](deployment-and-operations.md) — `NetworkPolicy` and `CORVUS_ESO_AUDIT_DEDUPE_SECONDS`
