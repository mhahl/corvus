# External Secrets Operator (ESO) Integration

Corvus provides a dedicated single-secret webhook endpoint at `GET /api/v1/eso/webhook` (and `POST`) for [External Secrets Operator](https://external-secrets.io/) (`external-secrets.io/v1`).

## Security Model

- **Read-only MachineAccount plane:** `/api/v1/eso/webhook` accepts **only** `MachineAccount` Bearer tokens (`corvus_ma_<prefix>_<secret>`). Browser proxy headers, session cookies, and user Personal Access Tokens (`corvus_pat_...`) are rejected with `401 Unauthorized`.
- **PostgreSQL `FORCE ROW LEVEL SECURITY`:** `machine_account` principals are strictly read-only at both the API and PostgreSQL RLS layers.
- **Single-secret scoping:** Each `ExternalSecret` fetches one Corvus secret by `?path=<full_path>` (or `?id=<uuid>`) with optional `&version=<int>`. Bulk `prefix` and `selector` queries are rejected with `400 Bad Request`.
- **Warn-only expiry:** Expired secrets continue to return `HTTP 200` so scheduled refreshes never cause unexpected cluster outages, while `metadata.expired=true` is recorded in both the webhook response and `audit_logs`.
- **Audit deduplication:** Repeated identical `eso_fetch` `"allow"` DB audit records for the same `(machine_account, secret_id, version, source_ip)` are deduplicated within `CORVUS_ESO_AUDIT_DEDUPE_SECONDS` (default `300` seconds; set `0` to log every poll). Denials and version/IP changes are always logged immediately.

---

## Webhook Request & Response Schema

### Request Modes

- **`GET /api/v1/eso/webhook?path=/production/payments/db&version=2`** (or `?id=<uuid>`)
- **`POST /api/v1/eso/webhook`** with JSON body `{"path": "/production/payments/db", "version": 2}` (or `{"id": "<uuid>"}`)

### Response Payload (`200 OK`)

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

### Status Codes

| Status | Meaning |
| --- | --- |
| `200` | Secret decrypted and returned (check `metadata.expired` for warn-only expiry). |
| `400` | Missing `path`/`id`, invalid `uuid`/`version`, or disallowed bulk `prefix`/`selector`. |
| `401` | Missing, invalid, disabled, expired, or non-`MachineAccount` Bearer token. |
| `403` | `MachineAccount` lacks `secrets:read_secret_value` on the target secret. |
| `404` | Secret not found or hidden by PostgreSQL RLS. |

---

## 1. Create & Bind a MachineAccount in Corvus

1. In Corvus, open **Machine accounts** (`/machine-accounts`) and click **New machine account** (e.g. `eso-prod-cluster`), or mint one via `POST /api/v1/machine-accounts` using an admin Personal Access Token.
2. Copy the one-time Bearer token (`corvus_ma_<prefix>_<secret>`). Corvus stores only an Argon2id hash.
3. Under the target directory (for example `/production`) or on **RBAC** (`/rbac`), bind the built-in `eso-reader` `ClusterRole` to `MachineAccount:<name>`:

```yaml
apiVersion: corvus.io/v1alpha1
kind: RoleBinding
metadata:
  name: eso-prod-reader
  directoryPath: /production
roleRef:
  kind: ClusterRole
  name: eso-reader
subjects:
  - kind: MachineAccount
    name: eso-prod-cluster
```

> **Note:** Directory bindings inherit downward to all subdirectories and secrets. Never bind `secret-admin` or `cluster-admin` to an ESO `MachineAccount`.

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

## 3. Configure a Reusable `SecretStore` or `ClusterSecretStore`

The templated `result.jsonPath` below supports **both** individual field mappings (`spec.data[].remoteRef.property`) and whole-secret extraction (`spec.dataFrom[].extract`) in a single shared store:

```yaml
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata:
  name: corvus-webhook
  namespace: payments
spec:
  provider:
    webhook:
      url: "https://corvus.example.com/api/v1/eso/webhook?path={{ .remoteRef.key }}&version={{ .remoteRef.version }}"
      method: GET
      headers:
        Authorization: "Bearer {{ .auth.token }}"
      secrets:
        - name: auth
          secretRef:
            name: corvus-eso-token
      result:
        jsonPath: "{{ if .remoteRef.property }}$.data.{{ .remoteRef.property }}{{ else }}$.data{{ end }}"
      timeout: "10s"
```

### Cluster-Wide `ClusterSecretStore` (with Namespace Conditions & Custom CA)

For multi-namespace clusters, use a `ClusterSecretStore` with `secretRef.namespace`, optional `spec.conditions[].namespaces`, and optional `caProvider` if Corvus uses an internal TLS CA:

```yaml
apiVersion: external-secrets.io/v1
kind: ClusterSecretStore
metadata:
  name: corvus-webhook
spec:
  conditions:
    - namespaces:
        - payments
        - checkout
  provider:
    webhook:
      url: "http://corvus.corvus.svc.cluster.local:8080/api/v1/eso/webhook?path={{ .remoteRef.key }}&version={{ .remoteRef.version }}"
      method: GET
      headers:
        Authorization: "Bearer {{ .auth.token }}"
      secrets:
        - name: auth
          secretRef:
            name: corvus-eso-token
            namespace: external-secrets
      result:
        jsonPath: "{{ if .remoteRef.property }}$.data.{{ .remoteRef.property }}{{ else }}$.data{{ end }}"
      # Optional custom CA bundle:
      # caProvider:
      #   type: ConfigMap
      #   name: corvus-root-ca
      #   key: ca.crt
      #   namespace: external-secrets
      timeout: "10s"
```

---

## 4. `ExternalSecret` Examples

### A. Explicit Field Mapping (`spec.data`)

Fetch specific fields (`username`, `password`) from an `account` secret, with optional version pinning (`remoteRef.version`):

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: payments-db
  namespace: payments
spec:
  refreshInterval: 15m
  secretStoreRef:
    name: corvus-webhook
    kind: SecretStore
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

### B. Extract All Fields in One Request (`spec.dataFrom`)

Sync every field of a secret into the target Kubernetes `Secret` in a single webhook call:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: payments-db-all
  namespace: payments
spec:
  refreshInterval: 15m
  secretStoreRef:
    name: corvus-webhook
    kind: SecretStore
  target:
    name: payments-db-all
    creationPolicy: Owner
  dataFrom:
    - extract:
        key: /production/payments/db
```

### C. TLS Certificate Secret (`kubernetes.io/tls`)

Map a Corvus `certificate` secret (`certificate`, `private_key`, `ca_chain`) into a native Kubernetes TLS secret:

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: ingress-tls
  namespace: payments
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: corvus-webhook
    kind: SecretStore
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

## 5. Verification, Rotation & Troubleshooting

Verify the webhook endpoint directly before deploying to Kubernetes:

```bash
curl -fsS -H "Authorization: Bearer corvus_ma_<prefix>_<secret>" \
  "https://corvus.example.com/api/v1/eso/webhook?path=/production/payments/db"
```

Check ESO reconciliation status in Kubernetes:

```bash
kubectl -n payments get secretstore,externalsecret
kubectl -n payments describe externalsecret payments-db
```

### Rotating a MachineAccount Token

1. On **Machine accounts** (`/machine-accounts`), choose **Actions → Rotate token** (or `POST /api/v1/machine-accounts/<id>/rotate`).
2. Update the Kubernetes `corvus-eso-token` secret with the newly issued token (keeping the `external-secrets.io/type: webhook` label).
3. Rotation takes effect immediately in Corvus with no cache staleness.

### Common Issues

- **`SecretStore` cannot read `corvus-eso-token`:** Ensure the Kubernetes `Secret` carries the label `external-secrets.io/type: webhook`.
- **Connection timeout from ESO pods:** Corvus's default `NetworkPolicy` (`deploy/kustomize/base/networkpolicy.yaml`) allows port `8080` ingress only from pods in the `external-secrets` namespace (matched via `kubernetes.io/metadata.name: external-secrets`).
- **`404 Secret not found or access denied`:** Verify the `RoleBinding` binds `eso-reader` (or another role with `secrets:read_secret_value`) to `MachineAccount:<name>` at or above the secret's directory.
- **Expired secret warnings:** Filter **Audit logs** (`/audit`) or `GET /api/v1/audit?action=eso_fetch` for `details.expired=true`, or run `flask --app corvus:create_app check-expiring` as documented in [Deployment & Operations](deployment-and-operations.md).

---

## Related Documentation

- [Security Architecture](security-architecture.md) — MachineAccount RLS & audit deduplication
- [RBAC & Declarative YAML](rbac-and-yaml.md) — `eso-reader` role and `RoleBinding` CRD reference
- [REST API v1 Reference](api.md) — Managing `MachineAccount`s via API
- [Deployment & Operations](deployment-and-operations.md) — `NetworkPolicy` and `CORVUS_ESO_AUDIT_DEDUPE_SECONDS`
