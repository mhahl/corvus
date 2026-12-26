# Developer & Testing Guide

This guide covers setting up a local Corvus development environment, building zero-CDN frontend assets, running the test suite against PostgreSQL 16, and authoring database migrations.

---

## Prerequisites & Repository Layout

- **Python:** `3.12+` (server dependencies in `server/pyproject.toml`; agent in `agent/pyproject.toml`)
- **Node.js:** `26+` (matches `server/Dockerfile` and `server-ci.yml` for Tailwind CSS v4, DaisyUI v5, `esbuild`, and CodeMirror 6 in `server/`)
- **Container Runtime:** Podman (default in `scripts/`) or Docker / Docker Compose

```text
corvus/
├── server/
│   ├── corvus/             # Flask app: api, audit, auth, crd, crypto, db, rbac, secrets, security, settings, web
│   ├── frontend/           # Tailwind v4/DaisyUI v5 CSS & JS sources (app + yaml_editor)
│   ├── migrations/         # Alembic migrations (FORCE RLS + triggers)
│   ├── seeds/              # Built-in ClusterRoles & SecretTypes YAML
│   ├── tests/              # unit/ (no DB) and integration/ (PostgreSQL 16 RLS)
│   ├── Dockerfile          # Multi-stage Node 22 asset build + Python 3.12 runtime
│   ├── entrypoint.sh       # Optional migrate + seed entrypoint
│   ├── package.json        # Frontend asset build scripts
│   └── pyproject.toml      # Server Python package & dependencies
├── agent/                  # corvus-agent (Linux & FreeBSD host credential rotator, packaging, scripts, tests)
├── deploy/
│   ├── compose/            # init-db.sql and local dev OIDC / oauth2-proxy configs
│   └── kustomize/          # Base + dev/prod Kubernetes Kustomize overlays
├── docs/                   # Guides and architecture docs
└── scripts/                # dev-stack.sh & run-tests.sh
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
podman build --build-arg INSTALL_DEV=true -t localhost/corvus:dev ./server
./scripts/dev-stack.sh up
```

Useful `dev-stack.sh` subcommands:

- `./scripts/dev-stack.sh reload-app` — recreate only the `corvus-app` container after rebuilding `localhost/corvus:dev`
- `./scripts/dev-stack.sh status` — show running `corvus-*` containers
- `./scripts/dev-stack.sh logs [container]` — tail logs (defaults to `corvus-app`)
- `./scripts/dev-stack.sh down` — stop and remove containers and network (preserves `corvus-dev-pgdata` volume)

Environment overrides: `CONTAINER_RUNTIME=docker` (defaults to `podman`), `CORVUS_PORT=8088`, `CORVUS_METRICS_PORT=9090`.

### Local Endpoints & Dev OIDC Accounts

| Endpoint | Purpose |
| --- | --- |
| `http://localhost:4180` | Web UI behind `oauth2-proxy` + local dev OIDC |
| `http://127.0.0.1:8088` | Direct Flask/Gunicorn port (for `/api/v1/*`, `/api/v1/eso/webhook`, `/healthz`) |
| `http://127.0.0.1:9090/metrics` | Dedicated internal Prometheus `/metrics` endpoint (never routed via `oauth2-proxy`) |
| `http://localhost:5556` | Local RS256 dev OIDC provider (`deploy/compose/dev/dev_oidc.py`) |

Pre-configured dev OIDC accounts in `deploy/compose/dev/dev_oidc.py`:

- `admin@corvus.local` — groups: `admins`, `platform` (`admins` is bound to `cluster-admin` by `seed`)
- `dev@corvus.local` — groups: `developers`
- `auditor@corvus.local` — groups: `auditors`

---

## Frontend Asset Build (Zero-CDN)

All CSS and JavaScript is compiled locally into `server/corvus/static/` (`server/package.json`):

```bash
cd server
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

Spins up an ephemeral PostgreSQL 16 container initialized with `deploy/compose/init-db.sql`, runs `pytest -v` inside `localhost/corvus:dev`, and tears everything down on exit:

```bash
podman build --build-arg INSTALL_DEV=true -t localhost/corvus:dev ./server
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

---

## Contributing & CI Workflow

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the feature-branch/PR workflow, commit conventions, tag-based release builds, and CI trigger matrix (tests run on PRs; full RPM/FreeBSD/multi-arch builds run on tags and packaging PRs).
