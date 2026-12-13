# Developer & Testing Guide

This guide covers setting up a local Corvus development environment, building zero-CDN frontend assets, running the test suite against PostgreSQL 16, and authoring database migrations.

---

## Prerequisites & Repository Layout

- **Python:** `3.12+` (dependencies in `requirements.txt` / `pyproject.toml`)
- **Node.js:** `22+` (for Tailwind CSS v4, DaisyUI v5, `esbuild`, and CodeMirror 6)
- **Container Runtime:** Podman (default in `scripts/`) or Docker / Docker Compose

```text
corvus/
├── corvus/
│   ├── api/            # ESO webhook (/api/v1/eso/webhook) + REST API v1 (/api/v1/*) + OpenAPI 3.1
│   ├── audit/          # Structured JSON logging + immutable audit_logs writer + redaction
│   ├── auth/           # oauth2-proxy header auth, PATs, MachineAccounts (Argon2id + cache)
│   ├── crd/            # Declarative YAML parser, applier, exporter, seeder, single-Secret YAML
│   ├── crypto/         # AES-256-GCM envelope encryption (EnvelopeCrypto)
│   ├── db/             # SQLAlchemy 2.0 models, engines, transaction-local RLS context
│   ├── rbac/           # RBAC rule validation & Kubernetes-style anti-escalation
│   ├── secrets/        # Vault CRUD, schemas, KV labels, X.509/SSH inspectors, expiry, trash
│   ├── security/       # Strict CSP, security headers, CSRF validation
│   ├── static/         # Compiled CSS/JS + vendored HTMX & @alpinejs/csp
│   ├── templates/      # Jinja2 templates + macros + partials
│   └── web/            # Web UI routes (vault, secrets, rbac, account, platform)
├── deploy/kustomize/   # Base + dev/prod Kubernetes Kustomize overlays
├── docker/             # Entrypoint, init-db.sql, dev_oidc.py, oauth2-proxy-alpha.yaml
├── frontend/           # Tailwind v4/DaisyUI v5 CSS & JS sources (app + yaml_editor)
├── migrations/         # Alembic migrations (0001–0008, FORCE RLS + triggers)
├── scripts/            # dev-stack.sh & run-tests.sh
├── seeds/              # Built-in ClusterRoles & SecretTypes YAML
└── tests/              # Unit, crypto, CRD, RLS, API v1, and Web integration tests
```

---

## Running the Local Dev Stack

### Option A: Docker Compose

```bash
docker compose up --build
```

### Option B: Podman (`scripts/dev-stack.sh`)

Build the local image first, then start the stack:

```bash
podman build -t localhost/corvus:dev .
./scripts/dev-stack.sh up
```

Useful `dev-stack.sh` subcommands:

- `./scripts/dev-stack.sh reload-app` — recreate only the `corvus-app` container after rebuilding `localhost/corvus:dev`
- `./scripts/dev-stack.sh status` — show running `corvus-*` containers
- `./scripts/dev-stack.sh logs [container]` — tail logs (defaults to `corvus-app`)
- `./scripts/dev-stack.sh down` — stop and remove containers and network (preserves `corvus-dev-pgdata` volume)

Environment overrides: `CONTAINER_RUNTIME=docker` (defaults to `podman`), `CORVUS_PORT=8088`.

### Local Endpoints & Dev OIDC Accounts

| Endpoint | Purpose |
| --- | --- |
| `http://localhost:4180` | Web UI behind `oauth2-proxy` + local dev OIDC |
| `http://127.0.0.1:8088` | Direct Flask/Gunicorn port (for `/api/v1/*`, `/api/v1/eso/webhook`, `/healthz`) |
| `http://localhost:5556` | Local RS256 dev OIDC provider (`docker/dev_oidc.py`) |

Pre-configured dev OIDC accounts in `docker/dev_oidc.py`:

- `admin@corvus.local` — groups: `admins`, `platform` (`admins` is bound to `cluster-admin` by `seed`)
- `dev@corvus.local` — groups: `developers`
- `auditor@corvus.local` — groups: `auditors`

---

## Frontend Asset Build (Zero-CDN)

All CSS and JavaScript is compiled locally into `corvus/static/` (`package.json`):

```bash
npm install
npm run build
```

What `npm run build` produces:

- `build:css`: compiles `frontend/css/input.css` via `@tailwindcss/cli` + DaisyUI v5 + Sigaint theme into `corvus/static/css/app.css`.
- `build:app`: bundles `frontend/js/app/index.js` via `esbuild` into `corvus/static/js/app.js`.
- `build:editor`: bundles `frontend/js/yaml_editor.js` (CodeMirror 6 + `js-yaml` lint) into `corvus/static/js/yaml-editor.min.js`.
- `copy:js`: copies vendored `htmx.min.js` and `@alpinejs/csp` (`alpine-csp.min.js`) into `corvus/static/js/`.

> **CSP Requirement:** Corvus enforces `script-src 'self'` with no `'unsafe-inline'` or `'unsafe-eval'`. Never add inline `<script>` tags or `onclick=` handlers in Jinja2 templates, and register interactive components using `@alpinejs/csp`-compatible `Alpine.data(...)` modules in `frontend/js/app/`.

---

## Running Tests

### Full Containerized Suite (`./scripts/run-tests.sh`)

Spins up an ephemeral PostgreSQL 16 container initialized with `docker/init-db.sql`, runs `pytest -v` inside `localhost/corvus:dev`, and tears everything down on exit:

```bash
podman build -t localhost/corvus:dev .
./scripts/run-tests.sh
```

Set `CONTAINER_RUNTIME=docker` if using Docker instead of Podman.

### Local `pytest`

Unit tests that do not require PostgreSQL can run directly in a Python 3.12 virtualenv (`pip install -e ".[dev]"`):

```bash
pytest tests/test_api_v1_unit.py tests/test_crd_unit.py tests/test_crypto.py tests/test_expiry.py tests/test_metadata.py
```

To run RLS and integration tests against an existing PostgreSQL 16 instance, export:

```bash
export CORVUS_TEST_DATABASE_URL="postgresql+psycopg://corvus_app:corvus_app_dev@localhost:5432/corvus"
export CORVUS_TEST_MIGRATOR_URL="postgresql+psycopg://corvus_migrator:corvus_migrator_dev@localhost:5432/corvus"
pytest -v
```

### Test Suite Overview

| Test File | Coverage |
| --- | --- |
| `tests/test_crypto.py` | AES-256-GCM envelope encryption, AAD binding, KEK version rotation & DEK re-wrap |
| `tests/test_metadata.py` | Kubernetes label validation, diffing, selector parsing, Cmd+K token parsing |
| `tests/test_expiry.py` | UTC expiry status evaluation, ISO/date parsing, certificate `not_after` extraction |
| `tests/test_crd_unit.py` | CRD Pydantic validation, single-Secret YAML rules, `<REDACTED>` preservation |
| `tests/test_api_v1_unit.py` | PAT/MA token format, `structlog` redaction, MA cache, OpenAPI 3.1 route+method parity |
| `tests/test_rls_core.py` | PostgreSQL `FORCE RLS` isolation, `ltree` inheritance, anti-escalation, immutability triggers |
| `tests/test_api_v1_integration.py` | End-to-end `/api/v1/*` and `/api/v1/eso/webhook` auth planes, CRUD, audit dedupe |
| `tests/test_web_expiry_and_yaml.py` | Web UI expiry dashboard, `check-expiring` CLI, single-secret YAML create/edit |
| `tests/test_web_metadata_and_reviews.py` | Web UI KV label editor, Cmd+K search, version diffs, audit CSV export |
| `tests/test_web_ux_and_machine_accounts.py` | Proxy secret/CSRF enforcement, MachineAccount lifecycle, `revoke-user` CLI |

---

## Authoring Alembic Migrations

When adding migrations under `migrations/versions/`:

1. Maintain `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on every new table.
2. Grant `corvus_app` only the minimum required table/column privileges (never expose `token_hash` or sensitive credentials via table-wide `SELECT`).
3. Keep `machine_account` principals strictly read-only (`current_setting('app.subject_type', true) <> 'machine_account'`) on all mutating RLS policies.
4. Set `SET search_path = public, pg_temp` on any `SECURITY DEFINER` PostgreSQL function.
